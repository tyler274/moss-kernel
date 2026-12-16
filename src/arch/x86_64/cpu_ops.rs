//! Low-level x86_64 CPU interrupt, MSR, CPUID, TSC, and I/O port primitives.

use core::arch::asm;
use core::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};

use libkernel::{
    arch::x86_64::xsave::{
        Cpuid0dSubleaf0, DEFAULT_MXCSR, DEFAULT_MXCSR_MASK, MOSS_MAX_XSAVE_BYTES,
        XCOMP_BV_COMPACTED_FLAG, ZEN5_USER_COMPONENTS, calc_compacted_area_size, derive_zen5_xcr0,
        prepare_user_restore_frame, sanitize_mxcsr,
    },
    cpu_features::{
        CpuFeatureFlags, CpuFeatures, CpuidRaw, MAX_XSAVE_SIZE, XCR0_SSE, XCR0_X87, XsaveMode,
    },
};

use crate::sync::OnceLock;

/// RFLAGS bit 8: Trap Flag (TF).
pub const RFLAGS_TF: u64 = 1 << 8;
/// RFLAGS bit 9: Interrupt Flag (IF).
pub const RFLAGS_IF: u64 = 1 << 9;
/// RFLAGS bit 10: Direction Flag (DF).
pub const RFLAGS_DF: u64 = 1 << 10;

/// IA32_APIC_BASE MSR.
pub const IA32_APIC_BASE: u32 = 0x0000_001B;
/// IA32_PAT MSR (Page Attribute Table: places WC at PAT index 4).
pub const IA32_PAT: u32 = 0x0000_0277;
/// IA32_TSC_DEADLINE MSR (Local APIC TSC-Deadline one-shot timer).
pub const IA32_TSC_DEADLINE: u32 = 0x0000_06E0;
/// IA32_XSS MSR (Extended Supervisor State mask for `XSAVES`/`XRSTORS`).
pub const IA32_XSS: u32 = 0x0000_0DA0;
/// IA32_EFER MSR (Extended Feature Enable Register).
pub const IA32_EFER: u32 = 0xC000_0080;
/// IA32_STAR MSR (SYSCALL/SYSRET segment selectors).
pub const IA32_STAR: u32 = 0xC000_0081;
/// IA32_LSTAR MSR (64-bit SYSCALL target RIP).
pub const IA32_LSTAR: u32 = 0xC000_0082;
/// IA32_FMASK MSR (SYSCALL RFLAGS mask).
pub const IA32_FMASK: u32 = 0xC000_0084;
/// IA32_FS_BASE MSR (user TLS FS base).
pub const IA32_FS_BASE: u32 = 0xC000_0100;
/// IA32_GS_BASE MSR (active kernel GS base).
pub const IA32_GS_BASE: u32 = 0xC000_0101;
/// IA32_KERNEL_GS_BASE MSR (swapped via `swapgs`).
pub const IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;
/// IA32_TSC_AUX MSR (logical CPU ID returned by `RDTSCP` and `RDPID`).
pub const IA32_TSC_AUX: u32 = 0xC000_0103;
/// IA32_PQR_ASSOC MSR (AMD PQoS / Intel RDT active `CLOSID` + `RMID`).
pub const IA32_PQR_ASSOC: u32 = 0x0000_0C8F;
/// IA32_L3_MASK_0 MSR base (L3 Cache Allocation Technology CBM per CLOS).
pub const IA32_L3_MASK_0: u32 = 0x0000_0C90;

/// IA32_EFER bit 0: System Call Extensions (SCE).
pub const EFER_SCE: u64 = 1 << 0;

/// Reads the current `RFLAGS` register and disables maskable interrupts (`cli`).
#[inline]
pub fn local_irq_save() -> u64 {
    let flags: u64;
    unsafe {
        asm!(
            "pushfq",
            "pop {0}",
            "cli",
            out(reg) flags,
            options(nomem, preserves_flags),
        );
    }
    flags
}

/// Restores the interrupt-enable state from a previous `RFLAGS` snapshot.
#[inline]
pub fn local_irq_restore(flags: u64) {
    if (flags & RFLAGS_IF) != 0 {
        enable_interrupts();
    }
}

/// Disables maskable interrupts (`cli`).
#[inline]
pub fn disable_interrupts() {
    unsafe {
        asm!("cli", options(nomem, nostack, preserves_flags));
    }
}

/// Enables maskable interrupts (`sti`).
#[inline]
pub fn enable_interrupts() {
    unsafe {
        asm!("sti", options(nomem, nostack, preserves_flags));
    }
}

/// Halts the CPU until the next interrupt (`hlt`).
#[inline]
pub fn halt_once() {
    unsafe {
        asm!("hlt", options(nomem, nostack, preserves_flags));
    }
}

/// Executes a spin-loop hint (`pause`).
#[inline]
pub fn pause() {
    core::hint::spin_loop();
}

/// Result of a `CPUID` query.
#[derive(Clone, Copy, Debug, Default)]
pub struct CpuidResult {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}

/// Executes `cpuid` with the given `leaf` (`EAX`) and `subleaf` (`ECX`).
#[inline]
pub fn cpuid(leaf: u32, subleaf: u32) -> CpuidResult {
    let eax: u32;
    let ebx: u32;
    let ecx: u32;
    let edx: u32;
    unsafe {
        // Save/restore RBX because LLVM reserves RBX in some codegen modes.
        asm!(
            "push rbx",
            "cpuid",
            "mov {ebx_out:e}, ebx",
            "pop rbx",
            inout("eax") leaf => eax,
            inout("ecx") subleaf => ecx,
            ebx_out = out(reg) ebx,
            lateout("edx") edx,
            options(nomem, preserves_flags),
        );
    }
    CpuidResult { eax, ebx, ecx, edx }
}

/// Reads the initial 8-bit APIC ID from CPUID leaf 1 (`EBX[31:24]`), or the full
/// 32-bit x2APIC ID from leaf `0x0B` when supported.
#[inline]
pub fn initial_apic_id() -> u32 {
    let max_leaf = cpuid(0, 0).eax;
    if max_leaf >= 0x0B {
        let leaf_b = cpuid(0x0B, 0);
        if leaf_b.ebx != 0 {
            return leaf_b.edx;
        }
    }
    cpuid(1, 0).ebx >> 24
}

/// Attempts to read a 64-bit hardware random number via `RDRAND` (up to 10 retries).
///
/// Returns `None` if `CPUID.01H:ECX[30]` (`RDRAND`) is unsupported or all retries fail.
pub fn rdrand64() -> Option<u64> {
    if (cpuid(1, 0).ecx & (1 << 30)) == 0 {
        return None;
    }
    for _ in 0..10 {
        let val: u64;
        let ok: u8;
        unsafe {
            asm!(
                "rdrand {val}",
                "setc {ok}",
                val = out(reg) val,
                ok = out(reg_byte) ok,
                options(nomem, nostack),
            );
        }
        if ok != 0 {
            return Some(val);
        }
    }
    None
}

/// Reads a 64-bit Model-Specific Register (`rdmsr`).
///
/// # Safety
/// `msr` must be a valid readable MSR on the current CPU.
#[inline]
pub unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags),
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

/// Writes a 64-bit Model-Specific Register (`wrmsr`).
///
/// # Safety
/// `msr` must be a valid writable MSR and `value` must not violate CPU invariants.
#[inline]
pub unsafe fn wrmsr(msr: u32, value: u64) {
    let lo = value as u32;
    let hi = (value >> 32) as u32;
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") lo,
            in("edx") hi,
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Reads the serialized Time-Stamp Counter (`lfence; rdtsc`).
#[inline]
pub fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!(
            "lfence",
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags),
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

/// Reads `(tsc, tsc_aux)` via `RDTSCP` when advertised, falling back to
/// `lfence; rdtsc` with `aux = 0` on CPUs without `RDTSCP`.
#[inline]
pub fn rdtscp() -> (u64, u32) {
    if cpu_features().flags.contains(CpuFeatureFlags::RDTSCP) {
        let lo: u32;
        let hi: u32;
        let aux: u32;
        unsafe {
            asm!(
                "rdtscp",
                out("eax") lo,
                out("edx") hi,
                out("ecx") aux,
                options(nomem, nostack, preserves_flags),
            );
        }
        (((hi as u64) << 32) | (lo as u64), aux)
    } else {
        (rdtsc(), 0)
    }
}

/// Reads the `IA32_TSC_AUX` processor ID via `RDPID` when advertised, or
/// `RDTSCP` / `0` otherwise.
#[inline]
pub fn rdpid() -> u32 {
    if cpu_features().flags.contains(CpuFeatureFlags::RDPID) {
        let pid: u64;
        unsafe {
            asm!(
                "rdpid {0}",
                out(reg) pid,
                options(nomem, nostack, preserves_flags),
            );
        }
        pid as u32
    } else {
        rdtscp().1
    }
}

/// Reads extended control register `idx` (`XCR0` = 0) via `xgetbv`.
///
/// # Safety
/// `CR4.OSXSAVE` must already be set on the current CPU.
#[inline]
pub unsafe fn xgetbv(idx: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!(
            "xgetbv",
            in("ecx") idx,
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags),
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

/// Writes extended control register `idx` (`XCR0` = 0) via `xsetbv`.
///
/// # Safety
/// `CR4.OSXSAVE` must be set and `value` must be a valid hardware-supported
/// `XCR0` bitmask.
#[inline]
pub unsafe fn xsetbv(idx: u32, value: u64) {
    let lo = value as u32;
    let hi = (value >> 32) as u32;
    unsafe {
        asm!(
            "xsetbv",
            in("ecx") idx,
            in("eax") lo,
            in("edx") hi,
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Writes a byte to an x86 I/O port (`out dx, al`).
///
/// # Safety
/// Writing to hardware I/O ports can reconfigure or reset system devices.
#[inline]
pub unsafe fn outb(port: u16, value: u8) {
    unsafe {
        asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Reads the current `IA32_FS_BASE` MSR (user TLS pointer).
#[inline]
pub fn read_fs_base() -> u64 {
    unsafe { rdmsr(IA32_FS_BASE) }
}

/// Writes `IA32_FS_BASE` MSR (user TLS pointer).
#[inline]
pub fn write_fs_base(val: u64) {
    unsafe { wrmsr(IA32_FS_BASE, val) }
}

const XSAVE_MODE_FXSAVE: u8 = 0;
const XSAVE_MODE_XSAVE: u8 = 1;
const XSAVE_MODE_XSAVEOPT: u8 = 2;
const XSAVE_MODE_XSAVES: u8 = 3;

static CPU_FEATURES: OnceLock<CpuFeatures> = OnceLock::new();
static ACTIVE_XCR0: AtomicU64 = AtomicU64::new(0);
static ACTIVE_XSAVE_MODE: AtomicU8 = AtomicU8::new(XSAVE_MODE_FXSAVE);
static ACTIVE_XSAVE_BYTES: AtomicUsize = AtomicUsize::new(512);
static LAST_PQR_ASSOC: [AtomicU64; crate::arch::x86_64::percpu::MAX_CPUS] =
    [const { AtomicU64::new(u64::MAX) }; crate::arch::x86_64::percpu::MAX_CPUS];

/// Probes x86_64 `CPUID` leaves and decodes them through `libkernel::cpu_features`.
pub fn probe_cpu_features() -> CpuFeatures {
    let leaf0 = cpuid(0, 0);
    let max_leaf = leaf0.eax;
    let max_ext_leaf = cpuid(0x8000_0000, 0).eax;

    let leaf1 = if max_leaf >= 1 {
        cpuid(1, 0)
    } else {
        CpuidResult::default()
    };
    let leaf6 = if max_leaf >= 6 {
        cpuid(6, 0)
    } else {
        CpuidResult::default()
    };
    let leaf7 = if max_leaf >= 7 {
        cpuid(7, 0)
    } else {
        CpuidResult::default()
    };
    let has_xsave = (leaf1.ecx & (1 << 26)) != 0;
    let (leaf0d_0, leaf0d_1) = if max_leaf >= 0x0D && has_xsave {
        (cpuid(0x0D, 0), cpuid(0x0D, 1))
    } else {
        (CpuidResult::default(), CpuidResult::default())
    };
    let has_pqm = (leaf7.ebx & (1 << 12)) != 0;
    let leaf0f_0 = if max_leaf >= 0x0F && has_pqm {
        cpuid(0x0F, 0)
    } else {
        CpuidResult::default()
    };
    let has_pqe = (leaf7.ebx & (1 << 15)) != 0;
    let (leaf10_0, leaf10_1, leaf10_3) = if max_leaf >= 0x10 && has_pqe {
        let l0 = cpuid(0x10, 0);
        let l1 = if (l0.ebx & (1 << 1)) != 0 {
            cpuid(0x10, 1)
        } else {
            CpuidResult::default()
        };
        let l3 = if (l0.ebx & (1 << 3)) != 0 {
            cpuid(0x10, 3)
        } else {
            CpuidResult::default()
        };
        (l0, l1, l3)
    } else {
        (
            CpuidResult::default(),
            CpuidResult::default(),
            CpuidResult::default(),
        )
    };
    let ext1 = if max_ext_leaf >= 0x8000_0001 {
        cpuid(0x8000_0001, 0)
    } else {
        CpuidResult::default()
    };
    let ext7 = if max_ext_leaf >= 0x8000_0007 {
        cpuid(0x8000_0007, 0)
    } else {
        CpuidResult::default()
    };
    let ext8 = if max_ext_leaf >= 0x8000_0008 {
        cpuid(0x8000_0008, 0)
    } else {
        CpuidResult::default()
    };

    CpuFeatures::from_cpuid_raw(CpuidRaw {
        max_leaf,
        max_ext_leaf,
        leaf0_ebx: leaf0.ebx,
        leaf0_ecx: leaf0.ecx,
        leaf0_edx: leaf0.edx,
        leaf1_ebx: leaf1.ebx,
        leaf1_ecx: leaf1.ecx,
        leaf1_edx: leaf1.edx,
        leaf6_eax: leaf6.eax,
        leaf7_0_ebx: leaf7.ebx,
        leaf7_0_ecx: leaf7.ecx,
        leaf7_0_edx: leaf7.edx,
        leaf0d_0_eax: leaf0d_0.eax,
        leaf0d_0_ebx: leaf0d_0.ebx,
        leaf0d_0_ecx: leaf0d_0.ecx,
        leaf0d_0_edx: leaf0d_0.edx,
        leaf0d_1_eax: leaf0d_1.eax,
        leaf0d_1_ebx: leaf0d_1.ebx,
        leaf0f_0_ebx: leaf0f_0.ebx,
        leaf0f_0_edx: leaf0f_0.edx,
        leaf10_0_ebx: leaf10_0.ebx,
        leaf10_1_eax: leaf10_1.eax,
        leaf10_1_ecx: leaf10_1.ecx,
        leaf10_1_edx: leaf10_1.edx,
        leaf10_3_eax: leaf10_3.eax,
        leaf10_3_edx: leaf10_3.edx,
        ext8000_0001_edx: ext1.edx,
        ext8000_0007_edx: ext7.edx,
        ext8000_0008_ebx: ext8.ebx,
    })
}

/// Returns the cached BSP-probed [`CpuFeatures`].
#[inline]
pub fn cpu_features() -> CpuFeatures {
    *CPU_FEATURES.get_or_init(probe_cpu_features)
}

/// Returns the active `XCR0` value programmed on all CPUs (`0` if legacy FXSAVE).
#[inline]
pub fn active_xcr0() -> u64 {
    ACTIVE_XCR0.load(Ordering::Relaxed)
}

/// Returns the active [`XsaveMode`] selected during CPU feature bring-up.
#[inline]
pub fn active_xsave_mode() -> XsaveMode {
    let f = cpu_features();
    f.active_xsave_mode(active_xcr0())
}

/// Returns the computed XSAVE save-area byte budget from `libkernel_arch::x86_64::xsave`.
#[inline]
pub fn active_xsave_bytes() -> usize {
    ACTIVE_XSAVE_BYTES.load(Ordering::Relaxed)
}

/// Enables x87/SSE/AVX/AVX-512 (`CR0`/`CR4.OSXSAVE`/`XCR0`/`IA32_XSS`),
/// `CR4.FSGSBASE`/`UMIP`/`SMEP` (gated by `CPUID`), and `IA32_TSC_AUX = cpu_id`
/// on the current CPU.
pub fn enable_cpu_features(cpu_id: usize) {
    const CR0_MP: u64 = 1 << 1;
    const CR0_EM: u64 = 1 << 2;
    const CR0_TS: u64 = 1 << 3;
    const CR0_NE: u64 = 1 << 5;
    const CR4_OSFXSR: u64 = 1 << 9;
    const CR4_OSXMMEXCPT: u64 = 1 << 10;
    const CR4_UMIP: u64 = 1 << 11;
    const CR4_FSGSBASE: u64 = 1 << 16;
    const CR4_OSXSAVE: u64 = 1 << 18;
    const CR4_SMEP: u64 = 1 << 20;
    let default_mxcsr: u32 = sanitize_mxcsr(DEFAULT_MXCSR, DEFAULT_MXCSR_MASK);

    let features = cpu_features();
    let hw_desired = features.desired_xcr0();
    let desired_xcr0 = if hw_desired != 0 && cpuid(0, 0).eax >= 0x0D {
        let l0 = cpuid(0x0D, 0);
        let sub0 = Cpuid0dSubleaf0 {
            eax: l0.eax,
            ebx: l0.ebx,
            ecx: l0.ecx,
            edx: l0.edx,
        };
        let derived = derive_zen5_xcr0(sub0.supported_xcr0(), 0) & hw_desired;
        if derived != 0 { derived } else { hw_desired }
    } else {
        derive_zen5_xcr0(hw_desired, 0)
    };

    unsafe {
        let mut cr0: u64;
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        cr0 = (cr0 & !(CR0_EM | CR0_TS)) | CR0_MP | CR0_NE;
        asm!("mov cr0, {}", in(reg) cr0, options(nomem, nostack, preserves_flags));

        let mut cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        cr4 |= CR4_OSFXSR | CR4_OSXMMEXCPT;
        if features.flags.contains(CpuFeatureFlags::UMIP) {
            cr4 |= CR4_UMIP;
        }
        if features.flags.contains(CpuFeatureFlags::FSGSBASE) {
            cr4 |= CR4_FSGSBASE;
        }
        if desired_xcr0 != 0 {
            cr4 |= CR4_OSXSAVE;
        }
        if features.flags.contains(CpuFeatureFlags::SMEP) {
            cr4 |= CR4_SMEP;
        }
        asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack, preserves_flags));

        if desired_xcr0 != 0 {
            xsetbv(0, desired_xcr0);
            if features.flags.contains(CpuFeatureFlags::XSAVES) {
                // Supervisor XSAVE components unused; keep IA32_XSS = 0.
                wrmsr(IA32_XSS, 0);
            }
        }

        if features.flags.contains(CpuFeatureFlags::RDTSCP)
            || features.flags.contains(CpuFeatureFlags::RDPID)
        {
            wrmsr(IA32_TSC_AUX, cpu_id as u64);
        }

        asm!(
            "fninit",
            "ldmxcsr [{}]",
            in(reg) &raw const default_mxcsr,
            options(nostack, preserves_flags),
        );
    }

    // Program IA32_PAT on every CPU so PAT index 4 maps Write-Combining (WC)
    // matching `libkernel::arch::x86_64::memory::pg_descriptors::MemoryType::WC`.
    if (cpuid(1, 0).edx & (1 << 16)) != 0 {
        unsafe {
            wrmsr(
                IA32_PAT,
                libkernel::arch::x86_64::memory::pg_descriptors::IA32_PAT_DEFAULT_WITH_WC,
            );
        }
    }

    if cpu_id == 0 {
        let live_xcr0 = if desired_xcr0 != 0 {
            unsafe { xgetbv(0) }
        } else {
            0
        };
        ACTIVE_XCR0.store(live_xcr0, Ordering::Release);
        let mode_code = match features.active_xsave_mode(live_xcr0) {
            XsaveMode::FxSave => XSAVE_MODE_FXSAVE,
            XsaveMode::XSave { .. } => XSAVE_MODE_XSAVE,
            XsaveMode::XSaveOpt { .. } => XSAVE_MODE_XSAVEOPT,
            XsaveMode::XSaveS { .. } => XSAVE_MODE_XSAVES,
        };
        ACTIVE_XSAVE_MODE.store(mode_code, Ordering::Release);
        let xsave_bytes = if live_xcr0 != 0 {
            calc_compacted_area_size(
                live_xcr0,
                live_xcr0,
                0,
                &ZEN5_USER_COMPONENTS,
                MOSS_MAX_XSAVE_BYTES,
            )
            .unwrap_or(features.xsave_max_size)
            .min(MAX_XSAVE_SIZE)
        } else {
            512
        };
        ACTIVE_XSAVE_BYTES.store(xsave_bytes, Ordering::Release);
    }
}

/// Applies `M6.5d` `IA32_PQR_ASSOC` (`CLOSID`/`RMID`) on context switch when
/// hardware `PQE` + (`CAT_L3` or `MBA`) is advertised by `CPUID`.
#[inline]
pub fn apply_task_qos(clos_id: u16, rmid: u16) {
    let features = cpu_features();
    let Some(msr_val) = features.encode_pqr_assoc(clos_id, rmid) else {
        return;
    };
    let cpu_id = crate::arch::x86_64::percpu::current_cpu_id();
    if cpu_id >= LAST_PQR_ASSOC.len() {
        return;
    }
    let prev = LAST_PQR_ASSOC[cpu_id].load(Ordering::Relaxed);
    if prev != msr_val {
        LAST_PQR_ASSOC[cpu_id].store(msr_val, Ordering::Relaxed);
        // SAFETY: `encode_pqr_assoc` returned `Some` only when `PQE` + (`CAT_L3`|`MBA`)
        // are set in `CPUID` and `clos_id` is clamped to `[0, cos_max]`.
        unsafe { wrmsr(IA32_PQR_ASSOC, msr_val) };
    }
}

/// Programs per-CLOS `CAT_L3` CBM / `MBA` throttling MSRs and activates
/// `IA32_PQR_ASSOC` on the current CPU, gated strictly on `CpuFeatures`.
pub fn program_qos_policy(
    clos_id: u16,
    rmid: u16,
    cat_l3_cbm: Option<u32>,
    mba_delay_pct: Option<u16>,
) {
    let features = cpu_features();
    if let Some(cbm) = cat_l3_cbm
        && features.flags.contains(CpuFeatureFlags::CAT_L3)
        && clos_id <= features.cat_l3_cos_max
    {
        unsafe { wrmsr(IA32_L3_MASK_0 + (clos_id as u32), cbm as u64) };
    }
    if let Some(delay) = mba_delay_pct
        && let Some(mba_base) = features.mba_msr_base()
        && clos_id <= features.mba_cos_max
    {
        let clamped = delay.min(features.mba_max_delay_pct);
        unsafe { wrmsr(mba_base + (clos_id as u32), clamped as u64) };
    }
    apply_task_qos(clos_id, rmid);
}

/// Initializes the 64-byte XSAVE header (`bytes[512..576]`) for an imminent
/// `save_fpu()` call without zeroing all 3 KiB of `XSaveArea` on every syscall.
#[inline]
pub fn prepare_fpu_save_buffer(bytes: &mut [u8; MAX_XSAVE_SIZE]) {
    let mode = ACTIVE_XSAVE_MODE.load(Ordering::Relaxed);
    if mode != XSAVE_MODE_FXSAVE {
        bytes[512..576].fill(0);
    }
}

/// Initializes an architectural clean FPU/SIMD save buffer matching the active
/// `XSAVES`/`XSAVE`/`FXSAVE` mode (x87 FCW `0x037F`, SSE MXCSR `0x1F80`, and
/// valid compacted `xcomp_bv` header when `XSAVES` is active).
pub fn init_fpu_area(bytes: &mut [u8; MAX_XSAVE_SIZE]) {
    bytes.fill(0);
    bytes[0..2].copy_from_slice(&0x037F_u16.to_le_bytes());
    let mxcsr = sanitize_mxcsr(DEFAULT_MXCSR, DEFAULT_MXCSR_MASK);
    bytes[24..28].copy_from_slice(&mxcsr.to_le_bytes());

    let mode = ACTIVE_XSAVE_MODE.load(Ordering::Relaxed);
    if mode != XSAVE_MODE_FXSAVE {
        let xstate_bv: u64 = XCR0_X87 | XCR0_SSE;
        bytes[512..520].copy_from_slice(&xstate_bv.to_le_bytes());
        if mode == XSAVE_MODE_XSAVES {
            let xcomp_bv: u64 = XCOMP_BV_COMPACTED_FLAG | ACTIVE_XCR0.load(Ordering::Relaxed);
            bytes[520..528].copy_from_slice(&xcomp_bv.to_le_bytes());
        }
    }
}

/// Sanitizes a userspace-supplied FPU/XSAVE buffer (e.g., from `rt_sigreturn` or
/// `PR_MOSS_SET_FAULT_POLICY`) via `libkernel_arch::x86_64::xsave` so
/// `XRSTORS`/`XRSTOR`/`FXRSTOR` can never `#GP` in Ring 0.
pub fn sanitize_fpu_area(bytes: &mut [u8; MAX_XSAVE_SIZE]) {
    let mode = ACTIVE_XSAVE_MODE.load(Ordering::Relaxed);
    if mode == XSAVE_MODE_FXSAVE {
        let raw_mxcsr = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mxcsr = sanitize_mxcsr(raw_mxcsr, DEFAULT_MXCSR_MASK);
        bytes[24..28].copy_from_slice(&mxcsr.to_le_bytes());
        return;
    }

    let active_xcr0 = ACTIVE_XCR0.load(Ordering::Relaxed);
    let compacted_mode = mode == XSAVE_MODE_XSAVES;
    match prepare_user_restore_frame(
        bytes,
        active_xcr0,
        0,
        DEFAULT_MXCSR_MASK,
        compacted_mode,
        true,
    ) {
        Ok(hdr) if !compacted_mode || hdr.compacted => {}
        _ => init_fpu_area(bytes),
    }
}

/// Saves the current CPU's FPU/SIMD state into a 64-byte-aligned
/// [`MAX_XSAVE_SIZE`]-byte buffer using compacted `XSAVES64`, `XSAVEOPT64`,
/// `XSAVE64`, or legacy `FXSAVE64`.
///
/// # Safety
/// `buf` must point to a valid, 64-byte-aligned writable buffer of at least
/// [`MAX_XSAVE_SIZE`] bytes.
#[inline]
pub unsafe fn save_fpu(buf: *mut u8) {
    debug_assert!(buf.addr().is_multiple_of(64));
    let mode = ACTIVE_XSAVE_MODE.load(Ordering::Relaxed);
    if mode == XSAVE_MODE_FXSAVE {
        unsafe {
            asm!("fxsave64 [{}]", in(reg) buf, options(nostack, preserves_flags));
        }
        return;
    }

    let xcr0 = ACTIVE_XCR0.load(Ordering::Relaxed);
    let lo = xcr0 as u32;
    let hi = (xcr0 >> 32) as u32;
    unsafe {
        match mode {
            XSAVE_MODE_XSAVES => asm!(
                "xsaves64 [{buf}]",
                buf = in(reg) buf,
                in("eax") lo,
                in("edx") hi,
                options(nostack, preserves_flags),
            ),
            XSAVE_MODE_XSAVEOPT => asm!(
                "xsaveopt64 [{buf}]",
                buf = in(reg) buf,
                in("eax") lo,
                in("edx") hi,
                options(nostack, preserves_flags),
            ),
            _ => asm!(
                "xsave64 [{buf}]",
                buf = in(reg) buf,
                in("eax") lo,
                in("edx") hi,
                options(nostack, preserves_flags),
            ),
        }
    }
}

/// Restores the current CPU's FPU/SIMD state from a 64-byte-aligned
/// [`MAX_XSAVE_SIZE`]-byte buffer using `XRSTORS64`, `XRSTOR64`, or `FXRSTOR64`.
///
/// # Safety
/// `buf` must point to a valid, 64-byte-aligned buffer of at least
/// [`MAX_XSAVE_SIZE`] bytes with legal MXCSR and XSAVE header bits.
#[inline]
pub unsafe fn restore_fpu(buf: *const u8) {
    debug_assert!(buf.addr().is_multiple_of(64));
    let mode = ACTIVE_XSAVE_MODE.load(Ordering::Relaxed);
    if mode == XSAVE_MODE_FXSAVE {
        unsafe {
            asm!("fxrstor64 [{}]", in(reg) buf, options(nostack, preserves_flags));
        }
        return;
    }

    let xcr0 = ACTIVE_XCR0.load(Ordering::Relaxed);
    let lo = xcr0 as u32;
    let hi = (xcr0 >> 32) as u32;
    unsafe {
        if mode == XSAVE_MODE_XSAVES {
            asm!(
                "xrstors64 [{buf}]",
                buf = in(reg) buf,
                in("eax") lo,
                in("edx") hi,
                options(nostack, preserves_flags),
            );
        } else {
            asm!(
                "xrstor64 [{buf}]",
                buf = in(reg) buf,
                in("eax") lo,
                in("edx") hi,
                options(nostack, preserves_flags),
            );
        }
    }
}

/// Writes a 16-bit word to an x86 I/O port (`out dx, ax`).
///
/// # Safety
/// Writing to hardware I/O ports can reconfigure or reset system devices.
#[inline]
pub unsafe fn outw(port: u16, value: u16) {
    unsafe {
        asm!(
            "out dx, ax",
            in("dx") port,
            in("ax") value,
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Writes a 32-bit dword to an x86 I/O port (`out dx, eax`).
///
/// # Safety
/// Writing to hardware I/O ports can reconfigure or reset system devices.
#[inline]
pub unsafe fn outl(port: u16, value: u32) {
    unsafe {
        asm!(
            "out dx, eax",
            in("dx") port,
            in("eax") value,
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Reads a 32-bit dword from an x86 I/O port (`in eax, dx`).
///
/// # Safety
/// Reading from hardware I/O ports can have device-specific side effects.
#[inline]
pub unsafe fn inl(port: u16) -> u32 {
    let value: u32;
    unsafe {
        asm!(
            "in eax, dx",
            in("dx") port,
            out("eax") value,
            options(nomem, nostack, preserves_flags),
        );
    }
    value
}
