//! Low-level x86_64 CPU interrupt, MSR, CPUID, TSC, and I/O port primitives.

#![deny(clippy::undocumented_unsafe_blocks)]

use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};

use libkernel::{
    arch::x86_64::xsave::{
        Cpuid0dSubleaf0, DEFAULT_MXCSR, DEFAULT_MXCSR_MASK, MOSS_MAX_XSAVE_BYTES,
        XCOMP_BV_COMPACTED_FLAG, ZEN5_USER_COMPONENTS, calc_compacted_area_size, derive_zen5_xcr0,
        prepare_user_restore_frame, sanitize_mxcsr,
    },
    cpu_features::{
        CR4_FSGSBASE, CR4_PCIDE, CR4_SMAP, CR4_SMEP, CR4_UMIP, CpuFeatureFlags, CpuFeatures,
        CpuidRaw, MAX_XSAVE_SIZE, XCR0_SSE, XCR0_X87, XsaveMode,
    },
};
use moss_ostd::typed_io::{Msr, MsrBackend, Ro, Wo};

use crate::arch::x86_64::typed_io::X86Msr;
use crate::sync::OnceLock;

/// RFLAGS bit 8: Trap Flag (TF).
pub const RFLAGS_TF: u64 = 1 << 8;
/// RFLAGS bit 9: Interrupt Flag (IF).
pub const RFLAGS_IF: u64 = 1 << 9;
/// RFLAGS bit 10: Direction Flag (DF).
pub const RFLAGS_DF: u64 = 1 << 10;
/// RFLAGS bit 18: Alignment Check / SMAP access override (AC).
pub const RFLAGS_AC: u64 = 1 << 18;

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
    // SAFETY: Ring-0 kernel context; `pushfq`/`pop` saves `RFLAGS` on the
    // stack and `cli` clears `RFLAGS.IF`. `preserves_flags` is intentionally
    // omitted because `cli` modifies `IF`.
    unsafe {
        asm!(
            "pushfq",
            "pop {0}",
            "cli",
            out(reg) flags,
            options(nomem),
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
    // SAFETY: Ring-0 kernel context; `preserves_flags` is omitted because
    // `cli` clears `RFLAGS.IF`.
    unsafe {
        asm!("cli", options(nomem, nostack));
    }
}

/// Enables maskable interrupts (`sti`).
#[inline]
pub fn enable_interrupts() {
    // SAFETY: Ring-0 kernel context; `preserves_flags` is omitted because
    // `sti` sets `RFLAGS.IF`.
    unsafe {
        asm!("sti", options(nomem, nostack));
    }
}

/// Halts the CPU until the next interrupt (`hlt`).
#[inline]
pub fn halt_once() {
    // SAFETY: Ring-0 kernel context; `hlt` suspends execution until the next
    // enabled interrupt or reset without touching memory, stack, or flags.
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
    // SAFETY: `CPUID` is architecturally guaranteed on x86_64. `RBX` is saved
    // and restored because LLVM may reserve it; `ebx_out` cannot alias `RBX`.
    unsafe {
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
        // SAFETY: `CPUID.01H:ECX[30]` (`RDRAND`) was checked above; `preserves_flags`
        // is omitted because `RDRAND` updates status flags (`CF`).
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

/// Reads a 64-bit conditioned seed via `RDSEED` (up to 32 retries, as the
/// seed source drains faster than `RDRAND`). Returns `None` if `RDSEED` is
/// unsupported or every retry fails.
pub fn rdseed64() -> Option<u64> {
    if !cpu_features().flags.contains(CpuFeatureFlags::RDSEED) {
        return None;
    }
    for _ in 0..32 {
        let val: u64;
        let ok: u8;
        // SAFETY: `CpuFeatureFlags::RDSEED` was checked above; `preserves_flags`
        // is omitted because `RDSEED` updates status flags (`CF`).
        unsafe {
            asm!(
                "rdseed {val}",
                "setc {ok}",
                val = out(reg) val,
                ok = out(reg_byte) ok,
                options(nomem, nostack),
            );
        }
        if ok != 0 {
            return Some(val);
        }
        pause();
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
    // SAFETY: Caller guarantees `msr` is a valid readable MSR on this CPU.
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
    // SAFETY: Caller guarantees `msr` is writable and `value` preserves CPU invariants.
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
    // SAFETY: `LFENCE` and `RDTSC` are architectural on all x86_64 CPUs.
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
        // SAFETY: `CpuFeatureFlags::RDTSCP` was checked above.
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
        // SAFETY: `CpuFeatureFlags::RDPID` was checked above.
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
    // SAFETY: Caller guarantees `CR4.OSXSAVE` is enabled on this CPU.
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
    // SAFETY: Caller guarantees `CR4.OSXSAVE` is set and `value` is valid for `idx`.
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
    // SAFETY: Caller guarantees Ring-0 access to `port` is valid.
    unsafe {
        asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Orders prior weakly ordered stores (`CLZERO`, `MOVDIR64B`) before later ones.
#[inline]
fn sfence() {
    // SAFETY: `SFENCE` is architecturally guaranteed on all x86_64 CPUs.
    unsafe {
        asm!("sfence", options(nostack, preserves_flags));
    }
}

/// Returns an `X86Msr` capability token for Ring-0 MSR operations gated by this
/// module.
///
/// # Safety
/// Caller must run in Ring 0 and access only valid, architecturally supported
/// MSR addresses with invariant-preserving values.
#[inline]
const unsafe fn msr_backend() -> X86Msr {
    // SAFETY: Caller upholds all `X86Msr::new()` preconditions.
    unsafe { X86Msr::new() }
}

/// Reads the user TLS `FS` base, with `RDFSBASE` once `CR4.FSGSBASE` is set
/// and the `IA32_FS_BASE` MSR otherwise.
#[inline]
pub fn read_fs_base() -> u64 {
    if (active_cr4_features() & CR4_FSGSBASE) != 0 {
        let val: u64;
        // SAFETY: `CR4.FSGSBASE` is active in `ACTIVE_CR4_FEATURES`.
        unsafe {
            asm!("rdfsbase {}", out(reg) val, options(nomem, nostack, preserves_flags));
        }
        val
    } else {
        // SAFETY: Ring-0 kernel context; `IA32_FS_BASE` is architectural on x86_64.
        let msr = unsafe { msr_backend() };
        Msr::<IA32_FS_BASE, Ro>::new().read(&msr).unwrap_or(0)
    }
}

/// Writes the user TLS `FS` base, with `WRFSBASE` once `CR4.FSGSBASE` is set
/// and the `IA32_FS_BASE` MSR otherwise. `val` must be canonical.
#[inline]
pub fn write_fs_base(val: u64) {
    if (active_cr4_features() & CR4_FSGSBASE) != 0 {
        // SAFETY: `CR4.FSGSBASE` is active and caller supplies a canonical `val`.
        unsafe {
            asm!("wrfsbase {}", in(reg) val, options(nomem, nostack, preserves_flags));
        }
    } else {
        // SAFETY: Ring-0 kernel context; `IA32_FS_BASE` is architectural and
        // caller supplies a canonical `val`.
        let msr = unsafe { msr_backend() };
        let _ = Msr::<IA32_FS_BASE, Wo>::new().write(&msr, val);
    }
}

/// Returns the CPUID-gated `CR4` feature bits (`UMIP`, `FSGSBASE`, `PCIDE`,
/// `SMEP`, `SMAP`) programmed on every CPU, or `0` before bring-up.
#[inline]
pub fn active_cr4_features() -> u64 {
    ACTIVE_CR4_FEATURES.load(Ordering::Relaxed)
}

/// Returns `true` once `CLZERO` page zeroing is enabled.
#[inline]
pub fn clzero_active() -> bool {
    CLZERO_ACTIVE.load(Ordering::Relaxed)
}

/// Zeroes `buf` with one `CLZERO` per 64-byte line, then `SFENCE`s so the
/// weakly ordered line writes are ordered before later stores.
///
/// Falls back to `fill(0)` when `CLZERO` is disabled or `buf` is not
/// 64-byte aligned and sized.
pub fn zero_lines(buf: &mut [u8]) {
    const LINE: usize = 64;
    if !clzero_active()
        || !buf.as_ptr().addr().is_multiple_of(LINE)
        || !buf.len().is_multiple_of(LINE)
    {
        buf.fill(0);
        return;
    }
    for line in buf.as_chunks_mut::<LINE>().0 {
        // SAFETY: `line` is an exclusively borrowed, 64-byte aligned 64-byte
        // range, so `CLZERO` writes only memory this function owns.
        unsafe {
            asm!("clzero", in("rax") line.as_mut_ptr(), options(nostack, preserves_flags));
        }
    }
    sfence();
}

/// `INVPCID` type 3: invalidates all non-global translations for every PCID.
/// Returns `false` (doing nothing) when `INVPCID` is unsupported.
#[inline]
pub fn invpcid_all_non_global() -> bool {
    if !INVPCID_ACTIVE.load(Ordering::Relaxed) {
        return false;
    }
    let desc = [0u64; 2];
    // SAFETY: `INVPCID` is supported; type 3 ignores the descriptor contents
    // and is valid with `CR4.PCIDE` either clear or set.
    unsafe {
        asm!(
            "invpcid {ty}, [{desc}]",
            ty = in(reg) 3u64,
            desc = in(reg) desc.as_ptr(),
            options(nostack, preserves_flags, readonly),
        );
    }
    true
}

/// Writes `val` to `dst` with a `MOVDIRI` direct store (no write-combining
/// with other stores), as used for device doorbells.
///
/// # Safety
/// `MOVDIRI` must be supported and `dst` must be valid for an aligned
/// 8-byte write.
#[inline]
pub unsafe fn movdiri64(dst: *mut u64, val: u64) {
    // SAFETY: Caller guarantees `MOVDIRI` is supported and `dst` is valid for
    // an aligned 8-byte write.
    unsafe {
        asm!("movdiri [{dst}], {val}", dst = in(reg) dst, val = in(reg) val, options(nostack, preserves_flags));
    }
}

/// Copies 64 bytes from `src` to `dst` with one `MOVDIR64B` atomic direct
/// store, as used for 64-byte device work descriptors.
///
/// # Safety
/// `MOVDIR64B` must be supported, `dst` must be 64-byte aligned and valid
/// for a 64-byte write.
#[inline]
pub unsafe fn movdir64b(dst: *mut [u8; 64], src: &[u8; 64]) {
    // SAFETY: Caller guarantees `MOVDIR64B` is supported and `dst` is 64-byte
    // aligned and valid for a 64-byte write (`src` has 1-byte alignment req).
    unsafe {
        asm!("movdir64b {dst}, [{src}]", dst = in(reg) dst, src = in(reg) src.as_ptr(), options(nostack, preserves_flags));
    }
}

/// Exercises the CPUID-gated Zen 5 primitives once on the BSP and logs which
/// are active, so a boot log records what this CPU actually ran.
pub fn self_test_cpu_features() {
    #[repr(C, align(64))]
    struct Line([u8; 64]);

    let f = cpu_features();
    let plan = f.zen5_fallback_plan();
    let cr4 = active_cr4_features();
    let on = |b: bool| if b { "on" } else { "off" };

    let clzero = if clzero_active() {
        let mut line = Line([0xA5; 64]);
        zero_lines(&mut line.0);
        if line.0.iter().all(|&b| b == 0) {
            "ok"
        } else {
            "FAIL"
        }
    } else {
        "off"
    };
    let rdseed = match (f.flags.contains(CpuFeatureFlags::RDSEED), rdseed64()) {
        (false, _) => "off",
        (true, Some(_)) => "ok",
        (true, None) => "exhausted",
    };
    let movdiri = if f.flags.contains(CpuFeatureFlags::MOVDIRI) {
        let mut word = 0u64;
        // SAFETY: `MOVDIRI` feature bit is set and `&raw mut word` is a valid,
        // naturally aligned stack `u64`.
        unsafe {
            movdiri64(&raw mut word, 0x5A5A_1234_DEAD_BEEF);
            if core::ptr::read_volatile(&raw const word) == 0x5A5A_1234_DEAD_BEEF {
                "ok"
            } else {
                "FAIL"
            }
        }
    } else {
        "off"
    };
    let movdir64b = if f.flags.contains(CpuFeatureFlags::MOVDIR64B) {
        let src = core::array::from_fn::<u8, 64, _>(|i| i as u8);
        let mut dst = Line([0; 64]);
        // SAFETY: `MOVDIR64B` feature bit is set and `dst` is `#[repr(C, align(64))]`.
        unsafe { movdir64b(&raw mut dst.0, &src) };
        sfence();
        // SAFETY: `dst` is a valid, initialized local `Line([u8; 64])`.
        if unsafe { core::ptr::read_volatile(&raw const dst.0) } == src {
            "ok"
        } else {
            "FAIL"
        }
    } else {
        "off"
    };
    let invpcid = if invpcid_all_non_global() {
        "ok"
    } else {
        "off"
    };

    log::info!(
        "x86_64 CPU features: SMEP={} SMAP={} UMIP={} FSGSBASE={} PCIDE={} INVPCID={invpcid} \
         CLZERO={clzero} RDSEED={rdseed} MOVDIRI={movdiri} MOVDIR64B={movdir64b} \
         copy_user rep-movsb-min={:?} CAT_L3={} MBA={} \
         plan=(copy={:?} zero={:?} tls={:?} entropy={:?} tlb={:?} zen5_base={})",
        on((cr4 & CR4_SMEP) != 0),
        on((cr4 & CR4_SMAP) != 0),
        on((cr4 & CR4_UMIP) != 0),
        on((cr4 & CR4_FSGSBASE) != 0),
        on((cr4 & CR4_PCIDE) != 0),
        f.rep_movsb_min_len(),
        on(f.flags.contains(CpuFeatureFlags::CAT_L3)),
        on(f.flags.contains(CpuFeatureFlags::MBA)),
        plan.copy,
        plan.zero_line,
        plan.tls_base,
        plan.entropy,
        plan.tlb_flush,
        on(f.supports_zen5_baseline()),
    );
}

const XSAVE_MODE_FXSAVE: u8 = 0;
const XSAVE_MODE_XSAVE: u8 = 1;
const XSAVE_MODE_XSAVEOPT: u8 = 2;
const XSAVE_MODE_XSAVES: u8 = 3;

static CPU_FEATURES: OnceLock<CpuFeatures> = OnceLock::new();
static ACTIVE_XCR0: AtomicU64 = AtomicU64::new(0);
static ACTIVE_XSAVE_MODE: AtomicU8 = AtomicU8::new(XSAVE_MODE_FXSAVE);
static ACTIVE_XSAVE_BYTES: AtomicUsize = AtomicUsize::new(512);
static ACTIVE_CR4_FEATURES: AtomicU64 = AtomicU64::new(0);
static CLZERO_ACTIVE: AtomicBool = AtomicBool::new(false);
static INVPCID_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Read by `uaccess.S`: non-zero once `CR4.SMAP` is set, so user accesses
/// are bracketed by `STAC`/`CLAC` (which `#UD` on CPUs without SMAP).
#[unsafe(no_mangle)]
static __x86_64_uaccess_smap: AtomicU8 = AtomicU8::new(0);

/// Read by `uaccess.S`: shortest remaining length copied with `REP MOVSB`
/// (`u64::MAX` disables it, the default until `ERMS`/`FSRM` is probed).
#[unsafe(no_mangle)]
static __x86_64_uaccess_rep_movsb_min: AtomicU64 = AtomicU64::new(u64::MAX);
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
/// `CR4.FSGSBASE`/`UMIP`/`SMEP`/`SMAP`/`PCIDE` (each gated by `CPUID`), and
/// `IA32_TSC_AUX = cpu_id` on the current CPU.
///
/// `SMAP` is safe to enable because Ring 0 only touches user virtual
/// addresses inside `uaccess.S`, which brackets them with `STAC`/`CLAC`;
/// other kernel accesses to user pages go through the physical direct map.
/// `PCIDE` is set while `CR3[11:0]` is zero and every `CR3` load uses PCID 0,
/// so TLB flushing behaviour is unchanged.
pub fn enable_cpu_features(cpu_id: usize) {
    const CR0_MP: u64 = 1 << 1;
    const CR0_EM: u64 = 1 << 2;
    const CR0_TS: u64 = 1 << 3;
    const CR0_NE: u64 = 1 << 5;
    const CR4_OSFXSR: u64 = 1 << 9;
    const CR4_OSXMMEXCPT: u64 = 1 << 10;
    const CR4_OSXSAVE: u64 = 1 << 18;
    let default_mxcsr: u32 = sanitize_mxcsr(DEFAULT_MXCSR, DEFAULT_MXCSR_MASK);

    let features = cpu_features();
    let cr4_features = features.supervisor_cr4_bits();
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

    // SAFETY: Ring-0 CPU bring-up; enables x87/SSE/CPUID-gated `CR4` bits
    // (`SMAP` only after `clac`, `PCIDE` only after verifying `CR3[11:0] == 0`),
    // programs `XCR0` once `CR4.OSXSAVE` is set, and initializes x87/MXCSR.
    unsafe {
        let mut cr0: u64;
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        cr0 = (cr0 & !(CR0_EM | CR0_TS)) | CR0_MP | CR0_NE;
        asm!("mov cr0, {}", in(reg) cr0, options(nomem, nostack, preserves_flags));

        let mut cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        cr4 |= CR4_OSFXSR | CR4_OSXMMEXCPT | cr4_features;
        if desired_xcr0 != 0 {
            cr4 |= CR4_OSXSAVE;
        }
        // Clear AC before SMAP takes effect so no stale override survives.
        if (cr4_features & CR4_SMAP) != 0 {
            asm!("clac", options(nomem, nostack));
        }
        // `CR4.PCIDE` may only be set while `CR3[11:0]` (the PCID) is zero.
        if (cr4_features & CR4_PCIDE) != 0 {
            let cr3: u64;
            asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
            assert_eq!(
                cr3 & 0xFFF,
                0,
                "CR3 PCID must be 0 before setting CR4.PCIDE"
            );
        }
        asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack, preserves_flags));

        if desired_xcr0 != 0 {
            xsetbv(0, desired_xcr0);
        }

        asm!(
            "fninit",
            "ldmxcsr [{}]",
            in(reg) &raw const default_mxcsr,
            options(nostack, preserves_flags),
        );
    }

    // SAFETY: Ring-0 CPU bring-up; each MSR write below is strictly gated on
    // the corresponding CPUID feature check (`XSAVES`, `RDTSCP`/`RDPID`, `PAT`).
    let msr = unsafe { msr_backend() };
    if desired_xcr0 != 0 && features.flags.contains(CpuFeatureFlags::XSAVES) {
        // Supervisor XSAVE components unused; keep IA32_XSS = 0.
        let _ = Msr::<IA32_XSS, Wo>::new().write(&msr, 0);
    }
    if features.flags.contains(CpuFeatureFlags::RDTSCP)
        || features.flags.contains(CpuFeatureFlags::RDPID)
    {
        let _ = Msr::<IA32_TSC_AUX, Wo>::new().write(&msr, cpu_id as u64);
    }

    // Program IA32_PAT on every CPU so PAT index 4 maps Write-Combining (WC)
    // matching `libkernel::arch::x86_64::memory::pg_descriptors::MemoryType::WC`.
    if (cpuid(1, 0).edx & (1 << 16)) != 0 {
        let _ = Msr::<IA32_PAT, Wo>::new().write(
            &msr,
            libkernel::arch::x86_64::memory::pg_descriptors::IA32_PAT_DEFAULT_WITH_WC,
        );
    }

    if cpu_id == 0 {
        // Every CPU programs the same BSP-probed bits, so the BSP publishes
        // them once for the runtime fast paths.
        let plan = features.zen5_fallback_plan();
        ACTIVE_CR4_FEATURES.store(cr4_features, Ordering::Relaxed);
        CLZERO_ACTIVE.store(
            matches!(
                plan.zero_line,
                libkernel::cpu_features::ZeroLineStrategy::Clzero64B
            ),
            Ordering::Relaxed,
        );
        INVPCID_ACTIVE.store(
            matches!(
                plan.tlb_flush,
                libkernel::cpu_features::TlbFlushStrategy::InvpcidAllNonGlobal
            ),
            Ordering::Relaxed,
        );
        __x86_64_uaccess_smap.store(u8::from((cr4_features & CR4_SMAP) != 0), Ordering::Relaxed);
        __x86_64_uaccess_rep_movsb_min.store(
            features.rep_movsb_min_len().map_or(u64::MAX, |n| n as u64),
            Ordering::Relaxed,
        );

        let live_xcr0 = if desired_xcr0 != 0 {
            // SAFETY: `CR4.OSXSAVE` was set above whenever `desired_xcr0 != 0`.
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
        let msr = unsafe { msr_backend() };
        let _ = Msr::<IA32_PQR_ASSOC, Wo>::new().write(&msr, msr_val);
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
    // SAFETY: Ring-0 context; each MSR write below is gated on `CPUID` feature
    // flags and bounded to `[0, cos_max]`.
    let msr = unsafe { msr_backend() };
    if let Some(cbm) = cat_l3_cbm
        && features.flags.contains(CpuFeatureFlags::CAT_L3)
        && clos_id <= features.cat_l3_cos_max
    {
        let _ = msr.write_msr(IA32_L3_MASK_0 + (clos_id as u32), cbm as u64);
    }
    if let Some(delay) = mba_delay_pct
        && let Some(mba_base) = features.mba_msr_base()
        && clos_id <= features.mba_cos_max
    {
        let clamped = delay.min(features.mba_max_delay_pct);
        let _ = msr.write_msr(mba_base + (clos_id as u32), clamped as u64);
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
        // SAFETY: Caller guarantees `buf` is valid, 64-byte aligned, and at
        // least `MAX_XSAVE_SIZE` bytes.
        unsafe {
            asm!("fxsave64 [{}]", in(reg) buf, options(nostack, preserves_flags));
        }
        return;
    }

    let xcr0 = ACTIVE_XCR0.load(Ordering::Relaxed);
    let lo = xcr0 as u32;
    let hi = (xcr0 >> 32) as u32;
    // SAFETY: Caller guarantees `buf` is valid, 64-byte aligned, and at least
    // `MAX_XSAVE_SIZE` bytes; `mode` and `xcr0` match probed CPU capabilities.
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
        // SAFETY: Caller guarantees `buf` is valid, 64-byte aligned, at least
        // `MAX_XSAVE_SIZE` bytes, and holds legal MXCSR bits.
        unsafe {
            asm!("fxrstor64 [{}]", in(reg) buf, options(nostack, preserves_flags));
        }
        return;
    }

    let xcr0 = ACTIVE_XCR0.load(Ordering::Relaxed);
    let lo = xcr0 as u32;
    let hi = (xcr0 >> 32) as u32;
    // SAFETY: Caller guarantees `buf` is valid, 64-byte aligned, at least
    // `MAX_XSAVE_SIZE` bytes, and holds sanitized MXCSR/XSAVE header bits.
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

/// Reads a byte from an x86 I/O port (`in al, dx`).
///
/// # Safety
/// Reading from hardware I/O ports can have device-specific side effects.
#[inline]
pub unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    // SAFETY: Caller guarantees Ring-0 access to `port` is valid.
    unsafe {
        asm!(
            "in al, dx",
            in("dx") port,
            out("al") value,
            options(nomem, nostack, preserves_flags),
        );
    }
    value
}

/// Reads a 16-bit word from an x86 I/O port (`in ax, dx`).
///
/// # Safety
/// Reading from hardware I/O ports can have device-specific side effects.
#[inline]
pub unsafe fn inw(port: u16) -> u16 {
    let value: u16;
    // SAFETY: Caller guarantees Ring-0 access to `port` is valid.
    unsafe {
        asm!(
            "in ax, dx",
            in("dx") port,
            out("ax") value,
            options(nomem, nostack, preserves_flags),
        );
    }
    value
}

/// Writes a 16-bit word to an x86 I/O port (`out dx, ax`).
///
/// # Safety
/// Writing to hardware I/O ports can reconfigure or reset system devices.
#[inline]
pub unsafe fn outw(port: u16, value: u16) {
    // SAFETY: Caller guarantees Ring-0 access to `port` is valid.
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
    // SAFETY: Caller guarantees Ring-0 access to `port` is valid.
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
    // SAFETY: Caller guarantees Ring-0 access to `port` is valid.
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
