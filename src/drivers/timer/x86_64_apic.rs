//! x86_64 TSC clocksource + Local APIC one-shot preemption timer driver.

use alloc::sync::Arc;
use core::{
    cell::SyncUnsafeCell,
    mem::size_of,
    sync::atomic::{AtomicU64, Ordering, fence},
    time::Duration,
};

use libkernel::{
    arch::x86_64::tsc::{
        Cpuid15Leaf, Cpuid16Leaf, MonotonicClockGuard, TscFreqSource, clamp_tsc_delta,
        cycles_to_ns_sat, resolve_tsc_frequency,
    },
    cpu_features::{CpuFeatureFlags, OneShotTimerMode},
    error::{KernelError, Result},
};
use log::{info, warn};

use crate::{
    arch::x86_64::{apic, cpu_ops, memory::IMAGE_BASE},
    drivers::Driver,
    interrupts::{
        ClaimedInterrupt, InterruptConfig, InterruptDescriptor, TriggerMode, get_interrupt_root,
    },
};

use super::{HwTimer, Instant, SYS_TIMER, SysTimer};

/// KVM `MSR_KVM_SYSTEM_TIME_NEW` used for exact TSC frequency discovery under KVM/Firecracker.
const MSR_KVM_SYSTEM_TIME_NEW: u32 = 0x4B56_4D01;
const KVM_FEATURE_CLOCKSOURCE2: u32 = 1 << 3;

const DEFAULT_TSC_FREQ_HZ: u64 = 2_000_000_000;
const DEFAULT_APIC_TICKS_PER_SEC: u64 = 1_000_000_000 / 16;

#[repr(C, align(64))]
struct KvmPvclockVcpuTimeInfo {
    version: u32,
    pad0: u32,
    tsc_timestamp: u64,
    system_time: u64,
    tsc_to_system_mul: u32,
    tsc_shift: i8,
    flags: u8,
    pad: [u8; 2],
}

const _: () = {
    assert!(size_of::<KvmPvclockVcpuTimeInfo>() == 64);
};

static KVM_PVCLOCK: SyncUnsafeCell<KvmPvclockVcpuTimeInfo> =
    SyncUnsafeCell::new(KvmPvclockVcpuTimeInfo {
        version: 0,
        pad0: 0,
        tsc_timestamp: 0,
        system_time: 0,
        tsc_to_system_mul: 0,
        tsc_shift: 0,
        flags: 0,
        pad: [0; 2],
    });

static CALIBRATED_TSC_HZ: AtomicU64 = AtomicU64::new(DEFAULT_TSC_FREQ_HZ);
static BOOT_TSC_ANCHOR: AtomicU64 = AtomicU64::new(0);
static MONOTONIC_NS_GUARD: MonotonicClockGuard = MonotonicClockGuard::new(0);

/// Returns the calibrated TSC frequency in Hz.
#[inline]
pub fn tsc_freq_hz() -> u64 {
    CALIBRATED_TSC_HZ.load(Ordering::Acquire)
}

/// Returns the monotonically clamped uptime in nanoseconds computed from `rdtsc`
/// using `libkernel_arch::x86_64::tsc` (`clamp_tsc_delta`, `cycles_to_ns_sat`,
/// `MonotonicClockGuard`).
#[inline]
pub fn monotonic_uptime_ns() -> Option<u64> {
    let anchor = BOOT_TSC_ANCHOR.load(Ordering::Acquire);
    if anchor == 0 {
        return None;
    }
    let freq = tsc_freq_hz();
    let sample = clamp_tsc_delta(cpu_ops::rdtsc(), anchor, u64::MAX);
    let candidate_ns = cycles_to_ns_sat(sample.delta_cycles, freq);
    Some(MONOTONIC_NS_GUARD.advance_ns(candidate_ns))
}

/// Busy-waits for approximately `us` microseconds using the calibrated TSC.
pub fn delay_us(us: u64) {
    let freq = tsc_freq_hz();
    let ticks = ((freq as u128 * us as u128) / 1_000_000) as u64;
    let start = cpu_ops::rdtsc();
    while cpu_ops::rdtsc().wrapping_sub(start) < ticks {
        cpu_ops::pause();
    }
}

fn is_sane_tsc_hz(hz: u64) -> bool {
    (10_000_000..=100_000_000_000).contains(&hz)
}

fn probe_kvm_pvclock_tsc_hz() -> Option<u64> {
    let leaf1 = cpu_ops::cpuid(1, 0);
    if (leaf1.ecx & (1 << 31)) == 0 {
        return None;
    }

    let hv_id = cpu_ops::cpuid(0x4000_0000, 0);
    let is_kvm = hv_id.ebx == u32::from_le_bytes(*b"KVMK")
        && hv_id.ecx == u32::from_le_bytes(*b"VMKV")
        && hv_id.edx == u32::from_le_bytes(*b"M\0\0\0");
    if !is_kvm {
        return None;
    }

    let kvm_features = cpu_ops::cpuid(0x4000_0001, 0);
    if (kvm_features.eax & KVM_FEATURE_CLOCKSOURCE2) == 0 {
        return None;
    }

    let va = KVM_PVCLOCK.get().addr();
    let pa = (va - IMAGE_BASE.value()) as u64;

    // SAFETY: `KVM_PVCLOCK` is a 64-byte aligned static in higher-half `.bss`; we
    // disable the MSR immediately after reading KVM's calibration factors.
    let (mul, shift) = unsafe {
        cpu_ops::wrmsr(MSR_KVM_SYSTEM_TIME_NEW, pa | 1);
        fence(Ordering::SeqCst);
        let ptr = KVM_PVCLOCK.get();
        let mul = core::ptr::addr_of!((*ptr).tsc_to_system_mul).read_volatile();
        let shift = core::ptr::addr_of!((*ptr).tsc_shift).read_volatile();
        cpu_ops::wrmsr(MSR_KVM_SYSTEM_TIME_NEW, 0);
        (mul, shift)
    };

    if mul == 0 || !(-31..=31).contains(&shift) {
        return None;
    }

    let hz_u128 = if shift >= 0 {
        ((1_000_000_000_u128 << 32) / (mul as u128)) >> (shift as u32)
    } else {
        ((1_000_000_000_u128 << 32) << ((-shift) as u32)) / (mul as u128)
    };
    let hz = u64::try_from(hz_u128).ok()?;
    is_sane_tsc_hz(hz).then_some(hz)
}

/// Discovers `(tsc_freq_hz, optional_apic_bus_hz, source_label)`.
fn detect_frequencies() -> (u64, Option<u64>, &'static str) {
    let leaf1 = cpu_ops::cpuid(1, 0);
    let has_hypervisor = (leaf1.ecx & (1 << 31)) != 0;

    let mut hv_apic_bus_hz = None;
    if has_hypervisor {
        let hv_max = cpu_ops::cpuid(0x4000_0000, 0).eax;
        if hv_max >= 0x4000_0010 {
            let timing = cpu_ops::cpuid(0x4000_0010, 0);
            if timing.ebx != 0 {
                hv_apic_bus_hz = Some((timing.ebx as u64) * 1000);
            }
            if timing.eax != 0 {
                let tsc_hz = (timing.eax as u64) * 1000;
                if is_sane_tsc_hz(tsc_hz) {
                    return (tsc_hz, hv_apic_bus_hz, "CPUID 0x40000010");
                }
            }
        }
    }

    let max_leaf = cpu_ops::cpuid(0, 0).eax;
    let l15 = if max_leaf >= 0x15 {
        let r = cpu_ops::cpuid(0x15, 0);
        Cpuid15Leaf {
            denom_art: r.eax,
            num_tsc: r.ebx,
            crystal_hz: r.ecx,
        }
    } else {
        Cpuid15Leaf::default()
    };
    if let Some(cal) =
        resolve_tsc_frequency(l15, Cpuid16Leaf::default(), probe_kvm_pvclock_tsc_hz())
    {
        let label = match cal.source {
            TscFreqSource::Cpuid15Crystal => "CPUID 0x15",
            TscFreqSource::CalibratedFallback => "KVM pvclock MSR",
            TscFreqSource::Cpuid16Nominal => "CPUID 0x16",
        };
        return (cal.freq_hz, hv_apic_bus_hz, label);
    }

    let l16 = if max_leaf >= 0x16 {
        let r = cpu_ops::cpuid(0x16, 0);
        Cpuid16Leaf {
            base_mhz: r.eax & 0xFFFF,
            ..Cpuid16Leaf::default()
        }
    } else {
        Cpuid16Leaf::default()
    };
    if let Some(cal) = resolve_tsc_frequency(Cpuid15Leaf::default(), l16, Some(DEFAULT_TSC_FREQ_HZ))
    {
        let label = match cal.source {
            TscFreqSource::Cpuid16Nominal => "CPUID 0x16",
            TscFreqSource::CalibratedFallback => "default 2GHz fallback",
            TscFreqSource::Cpuid15Crystal => "CPUID 0x15",
        };
        return (cal.freq_hz, hv_apic_bus_hz, label);
    }

    (DEFAULT_TSC_FREQ_HZ, hv_apic_bus_hz, "default 2GHz fallback")
}

/// Calibrates the Local APIC timer tick rate (at divide-by-16) against the known TSC.
fn calibrate_apic_timer_div16(tsc_freq_hz: u64) -> u64 {
    // 5 ms measurement window (tsc_freq_hz / 200).
    const WINDOW_DIVISOR: u64 = 200;
    let window_tsc = (tsc_freq_hz / WINDOW_DIVISOR).max(1_000);

    apic::start_timer_calibration(u32::MAX);
    let t0 = cpu_ops::rdtsc();
    while cpu_ops::rdtsc().wrapping_sub(t0) < window_tsc {
        cpu_ops::pause();
    }
    let remaining = apic::read_timer_current_count();
    apic::mask_timer();

    let elapsed = u32::MAX.saturating_sub(remaining) as u64;
    let ticks_per_sec = elapsed.saturating_mul(WINDOW_DIVISOR);
    if ticks_per_sec >= 100_000 {
        ticks_per_sec
    } else {
        DEFAULT_APIC_TICKS_PER_SEC
    }
}

struct X86_64ApicTimer {
    tsc_freq_hz: u64,
    apic_ticks_per_sec: u64,
    timer_mode: OneShotTimerMode,
    _interrupt: ClaimedInterrupt,
}

impl Driver for X86_64ApicTimer {
    fn name(&self) -> &'static str {
        "x86_64 TSC + Local APIC Timer"
    }
}

impl HwTimer for X86_64ApicTimer {
    fn now(&self) -> Instant {
        Instant {
            ticks: cpu_ops::rdtsc(),
            freq: self.tsc_freq_hz,
        }
    }

    fn schedule_interrupt(&self, when: Option<Instant>) {
        if self.timer_mode == OneShotTimerMode::TscDeadline {
            let Some(deadline) = when else {
                apic::mask_timer_tsc_deadline();
                return;
            };
            let now_ticks = cpu_ops::rdtsc();
            let target = if deadline.ticks <= now_ticks {
                now_ticks.saturating_add(1)
            } else {
                deadline.ticks
            };
            apic::arm_timer_tsc_deadline(target);
            return;
        }

        let Some(deadline) = when else {
            apic::mask_timer();
            return;
        };

        let now_ticks = cpu_ops::rdtsc();
        if deadline.ticks <= now_ticks {
            apic::arm_timer_oneshot(1);
            return;
        }

        let delta_tsc = deadline.ticks - now_ticks;
        let apic_ticks = ((delta_tsc as u128 * self.apic_ticks_per_sec as u128)
            / self.tsc_freq_hz as u128)
            .clamp(1, u32::MAX as u128) as u32;
        apic::arm_timer_oneshot(apic_ticks);
    }
}

/// Calibrates TSC & Local APIC timer, claims `Ppi(0)` on the root `InterruptManager`,
/// installs `SYS_TIMER`, and arms the first preemption tick on the BSP.
pub fn init_bsp() -> Result<()> {
    let features = cpu_ops::cpu_features();
    let timer_mode = features.select_oneshot_timer_mode();
    let (tsc_freq_hz, hv_apic_bus_hz, tsc_source) = detect_frequencies();
    CALIBRATED_TSC_HZ.store(tsc_freq_hz, Ordering::Release);

    let apic_ticks_per_sec = match hv_apic_bus_hz {
        Some(bus_hz) if bus_hz >= 1_600_000 => bus_hz / 16,
        _ => calibrate_apic_timer_div16(tsc_freq_hz),
    };

    let interrupt_manager = get_interrupt_root().ok_or(KernelError::InvalidValue)?;
    let sys_timer = interrupt_manager.claim_interrupt(
        InterruptConfig {
            descriptor: InterruptDescriptor::Ppi(0),
            trigger: TriggerMode::EdgeRising,
        },
        |claimed_interrupt| {
            let base_driver = Arc::new(X86_64ApicTimer {
                tsc_freq_hz,
                apic_ticks_per_sec,
                timer_mode,
                _interrupt: claimed_interrupt,
            });
            // Arm an initial 10 ms preemption tick on the BSP.
            let anchor_ticks = base_driver.now().ticks().max(1);
            BOOT_TSC_ANCHOR.store(anchor_ticks, Ordering::Release);
            base_driver.schedule_interrupt(Some(base_driver.now() + Duration::from_millis(10)));
            SysTimer::from_driver(base_driver)
        },
    )?;

    if SYS_TIMER.set(sys_timer).is_err() {
        warn!("x86_64 SYS_TIMER was already initialized");
    }

    info!(
        "x86_64 timer online: mode={:?}, TSC={} MHz ({}, invariant={}), APIC(div16)={} kHz, xsave={:?} (xcr0=0x{:x}, bytes={})",
        timer_mode,
        tsc_freq_hz / 1_000_000,
        tsc_source,
        features.flags.contains(CpuFeatureFlags::INVARIANT_TSC),
        apic_ticks_per_sec / 1_000,
        cpu_ops::active_xsave_mode(),
        cpu_ops::active_xcr0(),
        cpu_ops::active_xsave_bytes(),
    );

    Ok(())
}
