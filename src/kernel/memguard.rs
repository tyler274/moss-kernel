//! Per-core MemGuard memory-bandwidth regulation runtime (`RT-M8.1b`, `DAB-250`).
//!
//! Connects [`libkernel_rt::memguard::CoreMonitor`] to platform PMU counter
//! plans from [`libkernel_perf::pmu`], overflow interrupts, periodic timer
//! replenishment, scheduler best-effort throttling, and `/proc/kdebug`.

#![deny(clippy::undocumented_unsafe_blocks)]

use core::{
    fmt::{self, Write},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};

use libkernel::error::{KernelError, Result};
use libkernel_perf::pmu::MemGuardCounterPlan;
use libkernel_rt::{
    RtError,
    memguard::{
        CoreBudget, CoreMonitor, MAX_MEMGUARD_CORES, MemGuardConfig, PmuSupport, Regulation,
    },
};
#[cfg(target_arch = "x86_64")]
use moss_ostd::typed_io::MsrBackend;

use crate::{
    arch::{Arch, ArchImpl},
    drivers::timer::uptime,
    kernel::cpu_id::CpuId,
    sync::SpinLock,
};

#[cfg(target_arch = "x86_64")]
// SAFETY: Used only on Ring-0 x86_64 cores with MSR addresses validated by CPUID
// capability probing (`select_{amd,intel}_memguard_counter`).
const PMU_MSR: crate::arch::x86_64::typed_io::X86Msr =
    unsafe { crate::arch::x86_64::typed_io::X86Msr::new() };

#[cfg(target_arch = "x86_64")]
fn plan_msrs(plan: MemGuardCounterPlan) -> libkernel_rt::memguard::PmuCounterMsrs {
    libkernel_rt::memguard::PmuCounterMsrs {
        counter_index: plan.counter_index,
        ctl_msr: plan.ctl_msr,
        ctr_msr: plan.ctr_msr,
        global_ctl_msr: plan.global_ctl_msr,
        global_status_clr_msr: plan.global_status_clr_msr,
        raw_evtsel: plan.raw_evtsel,
        counter_bits: plan.counter_bits,
    }
}

/// `prctl(PR_MOSS_SET_MEMGUARD, core, budget, period_ns, flags)` flag:
/// enforce throttling on overflow (clear = monitor-only mode).
pub const MEMGUARD_FLAG_REGULATED: u64 = 1 << 0;
/// `prctl(PR_MOSS_SET_MEMGUARD, core, 0, 0, MEMGUARD_FLAG_DISARM)` flag:
/// stop and disarm MemGuard on `core`.
pub const MEMGUARD_FLAG_DISARM: u64 = 1 << 1;

const MEMGUARD_ALLOWED_FLAGS: u64 = MEMGUARD_FLAG_REGULATED | MEMGUARD_FLAG_DISARM;

struct PerCoreMemGuard {
    plan: Option<MemGuardCounterPlan>,
    monitor: Option<CoreMonitor>,
    period_ns: u64,
    regulated: bool,
    overflow_irqs: u64,
    spurious_pmis: u64,
}

impl PerCoreMemGuard {
    const fn new() -> Self {
        Self {
            plan: None,
            monitor: None,
            period_ns: 0,
            regulated: false,
            overflow_irqs: 0,
            spurious_pmis: 0,
        }
    }
}

struct CoreMemGuardSlot {
    armed: AtomicBool,
    throttled: AtomicBool,
    period_end_ns: AtomicU64,
    state: SpinLock<PerCoreMemGuard>,
}

impl CoreMemGuardSlot {
    const fn new() -> Self {
        Self {
            armed: AtomicBool::new(false),
            throttled: AtomicBool::new(false),
            period_end_ns: AtomicU64::new(0),
            state: SpinLock::new(PerCoreMemGuard::new()),
        }
    }
}

static CORES: [CoreMemGuardSlot; MAX_MEMGUARD_CORES] =
    [const { CoreMemGuardSlot::new() }; MAX_MEMGUARD_CORES];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
enum Provenance {
    BareMetal,
    Guest,
    Unknown,
}

impl Provenance {
    const fn as_str(self) -> &'static str {
        match self {
            Self::BareMetal => "bare_metal",
            Self::Guest => "guest",
            Self::Unknown => "unknown",
        }
    }
}

fn detect_provenance() -> Provenance {
    #[cfg(target_arch = "x86_64")]
    {
        let hypervisor = (crate::arch::x86_64::cpu_ops::cpuid(1, 0).ecx & (1 << 31)) != 0;
        if hypervisor {
            Provenance::Guest
        } else {
            Provenance::BareMetal
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        Provenance::Unknown
    }
}

/// Probes the current core's MemGuard PMU counter plan, failing closed to `None`
/// when no architectural LLC-miss/DRAM-fill event counter is advertised.
pub fn probe_platform_plan() -> Option<MemGuardCounterPlan> {
    #[cfg(target_arch = "x86_64")]
    {
        use crate::arch::x86_64::cpu_ops::{cpu_features, cpuid};
        use libkernel::cpu_features::CpuVendor;
        use libkernel_perf::pmu::{
            CPUID_AMD_PERFMON_V2, CPUID_INTEL_ARCH_PMU, IntelArchPmuCapabilities,
            PerfMonV2Capabilities, select_amd_memguard_counter, select_intel_memguard_counter,
        };

        let vendor = cpu_features().vendor;
        match vendor {
            CpuVendor::Amd => {
                let max_ext = cpuid(0x8000_0000, 0).eax;
                if max_ext < CPUID_AMD_PERFMON_V2 {
                    return None;
                }
                let leaf = cpuid(CPUID_AMD_PERFMON_V2, 0);
                let caps =
                    PerfMonV2Capabilities::from_cpuid(leaf.eax, leaf.ebx, leaf.ecx, leaf.edx);
                // x86_64 wires Local APIC LVT_PERF to `APIC_PERF_VECTOR` (Fixed PMI).
                select_amd_memguard_counter(caps, 0, true).ok()
            }
            CpuVendor::Intel => {
                let max_leaf = cpuid(0, 0).eax;
                if max_leaf < CPUID_INTEL_ARCH_PMU {
                    return None;
                }
                let leaf = cpuid(CPUID_INTEL_ARCH_PMU, 0);
                let caps =
                    IntelArchPmuCapabilities::from_cpuid(leaf.eax, leaf.ebx, leaf.ecx, leaf.edx);
                // x86_64 wires Local APIC LVT_PERF to `APIC_PERF_VECTOR` (Fixed PMI).
                select_intel_memguard_counter(caps, 0, true).ok()
            }
            _ => None,
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        use core::arch::asm;
        use libkernel_perf::pmu::{ArmPmuV3Capabilities, select_arm_memguard_counter};

        let dfr0: u64;
        // SAFETY: `ID_AA64DFR0_EL1` is readable at EL1 on all AArch64 cores.
        unsafe {
            asm!("mrs {}, id_aa64dfr0_el1", out(reg) dfr0, options(nomem, nostack, preserves_flags));
        }
        let pmu_ver = ((dfr0 >> 8) & 0xF) as u8;
        if pmu_ver < 1 || pmu_ver == 0xF {
            return None;
        }
        let pmcr: u64;
        let pmceid0: u64;
        let pmceid1: u64;
        // SAFETY: Architectural PMUv3 is advertised by `ID_AA64DFR0_EL1.PMUVer`.
        unsafe {
            asm!("mrs {}, pmcr_el0", out(reg) pmcr, options(nomem, nostack, preserves_flags));
            asm!("mrs {}, pmceid0_el0", out(reg) pmceid0, options(nomem, nostack, preserves_flags));
            asm!("mrs {}, pmceid1_el0", out(reg) pmceid1, options(nomem, nostack, preserves_flags));
        }
        let caps = ArmPmuV3Capabilities::from_sysregs(dfr0, pmcr, pmceid0, pmceid1);
        // No GIC PMU overflow PPI driver is wired on AArch64 yet; report count-only
        // so regulated admission fails closed.
        select_arm_memguard_counter(caps, 0, false).ok()
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        None
    }
}

fn pmu_support_for_plan(plan: Option<MemGuardCounterPlan>) -> PmuSupport {
    match plan {
        None => PmuSupport::Unavailable,
        Some(p) if p.is_regulatable() => PmuSupport::Overflow {
            counter_bits: p.counter_bits,
        },
        Some(p) => PmuSupport::CountOnly {
            counter_bits: p.counter_bits,
        },
    }
}

fn availability_str(pmu: PmuSupport) -> &'static str {
    match pmu {
        PmuSupport::Unavailable => "unavailable",
        PmuSupport::CountOnly { .. } => "count_only",
        PmuSupport::Overflow { .. } => "overflow",
    }
}

fn hw_read_counter(plan: MemGuardCounterPlan) -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let msrs = plan_msrs(plan);
        let raw = PMU_MSR.read_msr(msrs.ctr_msr).unwrap_or(0);
        raw & msrs.counter_mask()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = plan;
        0
    }
}

/// Returns `true` if the platform reports overflow for `plan.counter_index`.
///
/// When no global status MSR is advertised (`0`), conservatively returns `true`
/// so overflow handling fails safe.
fn hw_counter_overflowed(plan: MemGuardCounterPlan) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        if plan.global_status_msr == 0 {
            return true;
        }
        let Ok(status) = PMU_MSR.read_msr(plan.global_status_msr) else {
            return false;
        };
        plan_msrs(plan).counter_overflowed(status)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = plan;
        false
    }
}

fn hw_program_counter(plan: MemGuardCounterPlan, preload: u64, irq_enabled: bool) {
    #[cfg(target_arch = "x86_64")]
    {
        use crate::arch::x86_64::apic;
        let msrs = plan_msrs(plan);
        let (Some(bit), Some(masked_preload)) =
            (msrs.counter_bit(), msrs.validate_program_request(preload))
        else {
            return;
        };
        let evtsel = msrs.effective_evtsel(irq_enabled);
        apic::mask_perf_lvt();
        if msrs.global_ctl_msr != 0
            && let Ok(gctl) = PMU_MSR.read_msr(msrs.global_ctl_msr)
        {
            let _ = PMU_MSR.write_msr(msrs.global_ctl_msr, gctl & !bit);
        }
        let _ = PMU_MSR.write_msr(msrs.ctl_msr, 0);
        let _ = PMU_MSR.write_msr(msrs.ctr_msr, masked_preload);
        if msrs.global_status_clr_msr != 0 {
            let _ = PMU_MSR.write_msr(msrs.global_status_clr_msr, bit);
        }
        let _ = PMU_MSR.write_msr(msrs.ctl_msr, evtsel);
        if irq_enabled {
            apic::unmask_perf_lvt();
        }
        if msrs.global_ctl_msr != 0
            && let Ok(gctl) = PMU_MSR.read_msr(msrs.global_ctl_msr)
        {
            let _ = PMU_MSR.write_msr(msrs.global_ctl_msr, gctl | bit);
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (plan, preload, irq_enabled);
    }
}

fn hw_stop_counter(plan: MemGuardCounterPlan) {
    #[cfg(target_arch = "x86_64")]
    {
        use crate::arch::x86_64::apic;
        let msrs = plan_msrs(plan);
        let Some(bit) = msrs.counter_bit() else {
            return;
        };
        apic::mask_perf_lvt();
        if msrs.global_ctl_msr != 0
            && let Ok(gctl) = PMU_MSR.read_msr(msrs.global_ctl_msr)
        {
            let _ = PMU_MSR.write_msr(msrs.global_ctl_msr, gctl & !bit);
        }
        let _ = PMU_MSR.write_msr(msrs.ctl_msr, 0);
        if msrs.global_status_clr_msr != 0 {
            let _ = PMU_MSR.write_msr(msrs.global_status_clr_msr, bit);
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = plan;
    }
}

#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
fn hw_clear_overflow_and_unmask(plan: MemGuardCounterPlan) {
    #[cfg(target_arch = "x86_64")]
    {
        use crate::arch::x86_64::apic;
        let msrs = plan_msrs(plan);
        let Some(bit) = msrs.counter_bit() else {
            return;
        };
        if msrs.global_status_clr_msr != 0 {
            let _ = PMU_MSR.write_msr(msrs.global_status_clr_msr, bit);
        }
        apic::unmask_perf_lvt();
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = plan;
    }
}

fn map_rt_err(err: RtError) -> KernelError {
    match err {
        RtError::MemGuardUnavailable => KernelError::OpNotSupported,
        RtError::BandwidthExceeded => KernelError::InUse,
        _ => KernelError::InvalidValue,
    }
}

/// Configures or disarms MemGuard on `core` (must match the calling CPU once
/// admitted so the core-local PMU MSRs and Local APIC LVT entry are programmed
/// directly).
///
/// Fails closed with [`KernelError::OpNotSupported`] when no usable PMU counter
/// (or overflow interrupt for regulated mode) is available, before enforcing
/// the calling-CPU restriction.
pub fn configure_core(core: usize, budget: u64, period_ns: u64, flags: u64) -> Result<usize> {
    if (flags & !MEMGUARD_ALLOWED_FLAGS) != 0 {
        return Err(KernelError::InvalidValue);
    }
    let online = ArchImpl::cpu_count().min(MAX_MEMGUARD_CORES);
    if core >= online {
        return Err(KernelError::InvalidValue);
    }
    let slot = &CORES[core];

    if (flags & MEMGUARD_FLAG_DISARM) != 0 {
        if core != CpuId::this().value() {
            return Err(KernelError::InvalidValue);
        }
        let mut st = slot.state.lock_save_irq();
        if let Some(plan) = st.plan.take() {
            hw_stop_counter(plan);
        }
        st.monitor = None;
        st.period_ns = 0;
        st.regulated = false;
        slot.throttled.store(false, Ordering::Release);
        slot.period_end_ns.store(0, Ordering::Release);
        slot.armed.store(false, Ordering::Release);
        return Ok(0);
    }

    let regulated = (flags & MEMGUARD_FLAG_REGULATED) != 0;
    let plan = probe_platform_plan();
    let pmu = pmu_support_for_plan(plan);
    let cfg = MemGuardConfig::new(period_ns, budget, &[CoreBudget { budget, regulated }])
        .map_err(map_rt_err)?;
    let now_ns = uptime().as_nanos() as u64;
    let monitor = CoreMonitor::arm(&cfg, 0, pmu, now_ns).map_err(map_rt_err)?;
    let Some(plan) = plan else {
        return Err(KernelError::OpNotSupported);
    };
    if core != CpuId::this().value() {
        return Err(KernelError::InvalidValue);
    }

    let irq_enabled = regulated && plan.is_regulatable();
    let preload = monitor.programmed();
    let period_end = monitor.period_start_ns().saturating_add(period_ns);

    let mut st = slot.state.lock_save_irq();
    if let Some(prev) = st.plan.take() {
        hw_stop_counter(prev);
    }
    hw_program_counter(plan, preload, irq_enabled);
    st.plan = Some(plan);
    st.monitor = Some(monitor);
    st.period_ns = period_ns;
    st.regulated = regulated;
    slot.throttled.store(false, Ordering::Release);
    slot.period_end_ns.store(period_end, Ordering::Release);
    slot.armed.store(true, Ordering::Release);

    Ok(0)
}

/// Handles a performance-counter overflow interrupt on the calling core.
///
/// On a regulated core, marks the core throttled and stops the counter until the
/// next replenishment period. On a monitor-only core, accounts the reading
/// (recording any overrun) and leaves the core running.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub fn on_overflow_irq() {
    let cpu = CpuId::this().value();
    let Some(slot) = CORES.get(cpu) else {
        return;
    };
    if !slot.armed.load(Ordering::Relaxed) {
        return;
    }
    let mut st = slot.state.lock_save_irq();
    let (Some(plan), Some(mut monitor)) = (st.plan, st.monitor) else {
        return;
    };
    if !hw_counter_overflowed(plan) {
        st.spurious_pmis = st.spurious_pmis.saturating_add(1);
        return;
    }
    let raw = hw_read_counter(plan);
    let res = monitor.overflow(raw);
    st.monitor = Some(monitor);
    st.overflow_irqs = st.overflow_irqs.saturating_add(1);
    match res {
        Regulation::Throttled => {
            hw_stop_counter(plan);
            let period_end = monitor.period_start_ns().saturating_add(st.period_ns);
            slot.period_end_ns.store(period_end, Ordering::Release);
            slot.throttled.store(true, Ordering::Release);
        }
        Regulation::Running | Regulation::Overrun => {
            hw_clear_overflow_and_unmask(plan);
        }
    }
}

/// Advances the calling core's MemGuard monitor at a timer interrupt.
///
/// Returns the duration until the next period boundary when MemGuard is armed on
/// this core, so the timer driver can schedule replenishment promptly.
pub fn on_timer_tick(now_ns: u64) -> Option<Duration> {
    let cpu = CpuId::this().value();
    let slot = CORES.get(cpu)?;
    if !slot.armed.load(Ordering::Relaxed) {
        return None;
    }
    let mut st = slot.state.lock_save_irq();
    let (Some(plan), Some(mut monitor)) = (st.plan, st.monitor) else {
        return None;
    };
    let raw = hw_read_counter(plan);
    // Catch an overflow bit latched with a masked/delayed PMI before checking
    // replenishment so throttling applies promptly inside the current period.
    if plan.global_status_msr != 0 && hw_counter_overflowed(plan) {
        let res = monitor.overflow(raw);
        st.overflow_irqs = st.overflow_irqs.saturating_add(1);
        if res == Regulation::Throttled {
            hw_stop_counter(plan);
            slot.throttled.store(true, Ordering::Release);
        } else {
            hw_clear_overflow_and_unmask(plan);
        }
    }
    if let Some(reload) = monitor.tick(now_ns, raw) {
        let irq_enabled = st.regulated && plan.is_regulatable();
        hw_program_counter(plan, reload, irq_enabled);
        slot.throttled.store(false, Ordering::Release);
    }
    let period_end = monitor.period_start_ns().saturating_add(st.period_ns);
    st.monitor = Some(monitor);
    slot.period_end_ns.store(period_end, Ordering::Release);
    let remaining_ns = period_end.saturating_sub(now_ns).max(1);
    Some(Duration::from_nanos(remaining_ns))
}

/// Lock-free scheduler check: returns `Some(delay)` if `cpu` is currently
/// throttled by MemGuard and must not dispatch best-effort work until
/// replenishment.
#[inline]
pub fn best_effort_throttle_delay(cpu: usize) -> Option<Duration> {
    let slot = CORES.get(cpu)?;
    if !slot.armed.load(Ordering::Relaxed) || !slot.throttled.load(Ordering::Acquire) {
        return None;
    }
    let now_ns = uptime().as_nanos() as u64;
    let period_end = slot.period_end_ns.load(Ordering::Acquire);
    Some(Duration::from_nanos(
        period_end.saturating_sub(now_ns).max(1),
    ))
}

/// Formats MemGuard availability, provenance, and per-core runtime counters for `/proc/kdebug`.
pub fn format_status(w: &mut impl Write) -> fmt::Result {
    let plan = probe_platform_plan();
    let pmu = pmu_support_for_plan(plan);
    let prov = detect_provenance();
    let (backend, event, bits, irq) = match plan {
        Some(p) => (
            p.backend.as_str(),
            p.event_name,
            p.counter_bits,
            p.overflow_irq_supported,
        ),
        None => ("none", "none", 0, false),
    };
    writeln!(
        w,
        "memguard: availability={} provenance={} backend={} event={} counter_bits={} overflow_irq={}",
        availability_str(pmu),
        prov.as_str(),
        backend,
        event,
        bits,
        irq,
    )?;

    let cpus = ArchImpl::cpu_count().min(MAX_MEMGUARD_CORES);
    for (cpu, slot) in CORES.iter().enumerate().take(cpus) {
        let st = slot.state.lock_save_irq();
        if let Some(monitor) = st.monitor {
            let s = monitor.stats();
            let mode = if s.budget.regulated {
                "regulated"
            } else {
                "monitor"
            };
            writeln!(
                w,
                "  mg[{cpu}] mode={mode} budget={} period_ns={} used={} throttled={} throttles={} overruns={} periods={} missed_periods={} overflow_irqs={} spurious_pmis={}",
                s.budget.budget,
                st.period_ns,
                s.used,
                s.throttled,
                s.throttles,
                s.overruns,
                s.periods,
                s.missed_periods,
                st.overflow_irqs,
                st.spurious_pmis,
            )?;
        } else {
            writeln!(
                w,
                "  mg[{cpu}] mode=off budget=0 period_ns=0 used=0 throttled=false throttles=0 overruns=0 periods=0 missed_periods=0 overflow_irqs={} spurious_pmis={}",
                st.overflow_irqs, st.spurious_pmis,
            )?;
        }
    }
    Ok(())
}
