//! S-mode riscv64gc bring-up for QEMU `virt` on OpenSBI (`fw_dynamic`).
//!
//! The boot hart probes SBI, builds an Sv39 identity map of the kernel image
//! with W^X 4 KiB leaves (every PTE checked by [`Pte64::validate`]), turns on
//! translation, checks that a store to `.rodata` takes a store page fault, then
//! starts every other hart through SBI HSM. Each secondary loads the same root
//! table and reports in. The boot hart prints a single `RISCV64_VIRT_OK` line
//! and powers off through SBI SRST; any failure panics and powers off with
//! `SystemFailure`.

#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::fmt::{self, Write};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use libkernel_riscv64::sbi::{
    SbiError, SbiExtensionId, SbiSpecVersion, Sbiret, SrstReason, SrstType, fid,
};
use libkernel_riscv64::sv_mmu::{
    PTE_A, PTE_D, PTE_G, PTE_R, PTE_V, PTE_W, PTE_X, PageLevel, Pte64, Satp, SatpMode,
    is_canonical_va,
};

/// Harts with an ID at or above this park in `_start` and are never started.
const MAX_HARTS: usize = 8;
const STACK_SIZE: usize = 16 * 1024;
const PAGE_SIZE: usize = 4096;
/// QEMU `virt` timebase (`/cpus/timebase-frequency`).
const TIMEBASE_HZ: u64 = 10_000_000;

global_asm!(
    r#"
    .section .text.entry, "ax"
    .globl _start
_start:
    // OpenSBI: a0 = hartid, a1 = DTB physical address, satp = 0, SIE = 0.
    li      t0, {max_harts}
    bgeu    a0, t0, 2f
    call    .Lset_stack
    la      t0, __bss_start
    la      t1, __bss_end
1:  bgeu    t0, t1, 3f
    sd      zero, 0(t0)
    addi    t0, t0, 8
    j       1b
3:  tail    {boot_main}
2:  wfi
    j       2b

    .globl _secondary_start
    .balign 4
_secondary_start:
    // SBI HSM: a0 = hartid, a1 = opaque (unused).
    call    .Lset_stack
    tail    {secondary_main}

    // sp = __stacks + (a0 + 1) * STACK_SIZE. Uses only t0/t1; ra preserved.
.Lset_stack:
    addi    t0, a0, 1
    li      t1, {stack_size}
    mul     t0, t0, t1
    la      t1, __stacks
    add     sp, t1, t0
    ret

    .section .bss.stack, "aw", @nobits
    .balign 4096
    .globl __stacks
__stacks:
    .space {stacks_bytes}
"#,
    max_harts = const MAX_HARTS,
    stack_size = const STACK_SIZE,
    stacks_bytes = const STACK_SIZE * MAX_HARTS,
    boot_main = sym boot_main,
    secondary_main = sym secondary_main,
);

// ---------------------------------------------------------------------------
// SBI calls
// ---------------------------------------------------------------------------

fn ecall(eid: u32, fid: u32, a0: u64, a1: u64, a2: u64) -> Sbiret {
    let error: i64;
    let value: i64;
    // SAFETY: `ecall` traps to the SBI implementation, which follows the SBI
    // calling convention: it clobbers only a0/a1 and does not touch S-mode
    // memory except where an extension's arguments say so. Every caller here
    // passes either no pointer or a pointer to code this image owns.
    unsafe {
        asm!(
            "ecall",
            inlateout("a0") a0 as i64 => error,
            inlateout("a1") a1 as i64 => value,
            in("a2") a2,
            in("a6") fid,
            in("a7") eid,
            options(nostack),
        );
    }
    Sbiret { error, value }
}

fn sbi_probe(ext: SbiExtensionId) -> bool {
    ecall(
        SbiExtensionId::Base.raw(),
        fid::BASE_PROBE_EXTENSION,
        ext.raw() as u64,
        0,
        0,
    )
    .into_result()
    .is_ok_and(|v| v != 0)
}

fn sbi_shutdown(reason: SrstReason) -> ! {
    ecall(
        SbiExtensionId::Srst.raw(),
        fid::SRST_SYSTEM_RESET,
        SrstType::Shutdown as u64,
        reason as u64,
        0,
    );
    // SRST missing or refused: legacy shutdown (EID 0x08), then park.
    ecall(0x08, 0, 0, 0, 0);
    loop {
        wfi();
    }
}

fn wfi() {
    // SAFETY: `wfi` only stalls the hart until an interrupt is pending.
    unsafe { asm!("wfi", options(nomem, nostack)) }
}

// ---------------------------------------------------------------------------
// Console
// ---------------------------------------------------------------------------

static USE_DBCN: AtomicBool = AtomicBool::new(false);
static CONSOLE_LOCK: AtomicBool = AtomicBool::new(false);

struct SbiConsole;

impl Write for SbiConsole {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let dbcn = USE_DBCN.load(Ordering::Relaxed);
        for b in s.bytes() {
            if dbcn {
                ecall(
                    SbiExtensionId::DebugConsole.raw(),
                    fid::DBCN_WRITE_BYTE,
                    b as u64,
                    0,
                    0,
                );
            } else {
                ecall(
                    SbiExtensionId::LegacyConsolePutchar.raw(),
                    0,
                    b as u64,
                    0,
                    0,
                );
            }
        }
        Ok(())
    }
}

fn print(args: fmt::Arguments) {
    while CONSOLE_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    let _ = SbiConsole.write_fmt(args);
    CONSOLE_LOCK.store(false, Ordering::Release);
}

macro_rules! println {
    ($($arg:tt)*) => { print(format_args!("{}\n", format_args!($($arg)*))) };
}

// ---------------------------------------------------------------------------
// CSRs and traps
// ---------------------------------------------------------------------------

fn read_time() -> u64 {
    let t: u64;
    // SAFETY: reading the `time` CSR has no side effects; OpenSBI delegates it
    // to S-mode on QEMU virt.
    unsafe { asm!("csrr {0}, time", out(reg) t, options(nomem, nostack)) }
    t
}

fn read_satp() -> u64 {
    let v: u64;
    // SAFETY: reading `satp` has no side effects.
    unsafe { asm!("csrr {0}, satp", out(reg) v, options(nomem, nostack)) }
    v
}

/// Installs `satp` and flushes the TLB.
///
/// # Safety
/// The tables rooted at `satp` must identity-map every page this hart touches
/// from here on (code, stack, statics, page tables) with permissions that
/// allow those accesses, and must stay alive and unchanged while installed.
unsafe fn write_satp(satp: Satp) {
    // SAFETY: the caller upholds the mapping contract above.
    unsafe { asm!("csrw satp, {0}", "sfence.vma", in(reg) satp.raw(), options(nostack)) }
}

fn install_trap_vector() {
    // SAFETY: `_trap_entry` is a 4-byte-aligned direct-mode vector that saves
    // and restores all integer registers around `trap_handler`.
    unsafe {
        asm!(
            "la {0}, _trap_entry",
            "csrw stvec, {0}",
            out(reg) _,
            options(nomem, nostack),
        );
    }
}

global_asm!(
    r#"
    .section .text
    .globl _trap_entry
    .balign 4
_trap_entry:
    addi    sp, sp, -256
    sd      ra, 0(sp)
    sd      t0, 8(sp)
    sd      t1, 16(sp)
    sd      t2, 24(sp)
    sd      a0, 32(sp)
    sd      a1, 40(sp)
    sd      a2, 48(sp)
    sd      a3, 56(sp)
    sd      a4, 64(sp)
    sd      a5, 72(sp)
    sd      a6, 80(sp)
    sd      a7, 88(sp)
    sd      t3, 96(sp)
    sd      t4, 104(sp)
    sd      t5, 112(sp)
    sd      t6, 120(sp)
    call    {handler}
    ld      ra, 0(sp)
    ld      t0, 8(sp)
    ld      t1, 16(sp)
    ld      t2, 24(sp)
    ld      a0, 32(sp)
    ld      a1, 40(sp)
    ld      a2, 48(sp)
    ld      a3, 56(sp)
    ld      a4, 64(sp)
    ld      a5, 72(sp)
    ld      a6, 80(sp)
    ld      a7, 88(sp)
    ld      t3, 96(sp)
    ld      t4, 104(sp)
    ld      t5, 112(sp)
    ld      t6, 120(sp)
    addi    sp, sp, 256
    sret
"#,
    handler = sym trap_handler,
);

const SCAUSE_STORE_PAGE_FAULT: u64 = 15;

/// Address the W^X probe stores to; `0` when no probe is armed.
static PROBE_ADDR: AtomicU64 = AtomicU64::new(0);
static PROBE_FAULTS: AtomicU32 = AtomicU32::new(0);

extern "C" fn trap_handler() {
    let (scause, stval, sepc): (u64, u64, u64);
    // SAFETY: reading trap CSRs has no side effects.
    unsafe {
        asm!(
            "csrr {0}, scause",
            "csrr {1}, stval",
            "csrr {2}, sepc",
            out(reg) scause,
            out(reg) stval,
            out(reg) sepc,
            options(nomem, nostack),
        );
    }
    let armed = PROBE_ADDR.load(Ordering::Acquire);
    if armed != 0 && scause == SCAUSE_STORE_PAGE_FAULT && stval == armed {
        PROBE_FAULTS.fetch_add(1, Ordering::AcqRel);
        // SAFETY: the probe store is a 4-byte uncompressed `sd`; skipping it
        // resumes at the next instruction of `wx_probe`.
        unsafe { asm!("csrw sepc, {0}", in(reg) sepc + 4, options(nomem, nostack)) }
        return;
    }
    panic!("unexpected trap: scause={scause:#x} stval={stval:#x} sepc={sepc:#x}");
}

// ---------------------------------------------------------------------------
// Sv39 identity map
// ---------------------------------------------------------------------------

#[repr(C, align(4096))]
struct PageTable([AtomicU64; 512]);

impl PageTable {
    const fn new() -> Self {
        Self([const { AtomicU64::new(0) }; 512])
    }

    fn addr(&self) -> u64 {
        self as *const Self as u64
    }
}

static ROOT: PageTable = PageTable::new();
static L1: PageTable = PageTable::new();
static L0: PageTable = PageTable::new();
static MAPPED_LEAVES: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" {
    static __text_start: u8;
    static __text_end: u8;
    static __rodata_end: u8;
    static __kernel_end: u8;
}

fn sym_addr(s: *const u8) -> u64 {
    s as u64
}

fn set_pte(table: &PageTable, idx: usize, pte: Pte64, level: PageLevel) {
    if let Err(e) = pte.validate(level) {
        panic!("rejected PTE {:#x} at {level:?}: {e:?}", pte.raw());
    }
    table.0[idx].store(pte.raw(), Ordering::Relaxed);
}

fn table_pte(next: &PageTable) -> Pte64 {
    Pte64::from_raw(((next.addr() >> 12) << 10) | PTE_V)
}

fn vpn(va: u64, level: u32) -> usize {
    ((va >> (12 + 9 * level)) & 0x1FF) as usize
}

/// Builds the identity map and returns the `satp` value that installs it.
fn build_sv39_identity_map() -> Satp {
    let text_start = sym_addr(&raw const __text_start);
    let text_end = sym_addr(&raw const __text_end);
    let rodata_end = sym_addr(&raw const __rodata_end);
    let kernel_end = sym_addr(&raw const __kernel_end);

    let mega = text_start & !((1 << 21) - 1);
    assert!(
        kernel_end <= mega + (1 << 21),
        "image crosses its 2 MiB megapage"
    );
    assert!(is_canonical_va(SatpMode::Sv39, text_start));
    assert!(vpn(text_start, 2) == vpn(kernel_end - 1, 2));

    set_pte(&ROOT, vpn(text_start, 2), table_pte(&L1), PageLevel::L2_1G);
    set_pte(&L1, vpn(text_start, 1), table_pte(&L0), PageLevel::L1_2M);

    let mut va = text_start;
    while va < kernel_end {
        let perms = if va < text_end {
            PTE_R | PTE_X | PTE_A
        } else if va < rodata_end {
            PTE_R | PTE_A
        } else {
            PTE_R | PTE_W | PTE_A | PTE_D
        };
        let leaf = Pte64::from_raw(((va >> 12) << 10) | PTE_V | PTE_G | perms);
        set_pte(&L0, vpn(va, 0), leaf, PageLevel::L0_4K);
        MAPPED_LEAVES.fetch_add(1, Ordering::Relaxed);
        va += PAGE_SIZE as u64;
    }

    match Satp::new(SatpMode::Sv39, 0, ROOT.addr() >> 12) {
        Ok(satp) => satp,
        Err(e) => panic!("satp encode failed: {e:?}"),
    }
}

/// Read-only target for the W^X store probe.
static RODATA_PROBE: u64 = 0x5256_3634_5258_4F4B;

/// Stores to a read-only page and returns whether the hardware faulted.
fn wx_probe() -> bool {
    let target = &RODATA_PROBE as *const u64 as u64;
    let before = PROBE_FAULTS.load(Ordering::Acquire);
    PROBE_ADDR.store(target, Ordering::Release);
    // SAFETY: `target` is mapped read-only, so this store must raise a store
    // page fault that `trap_handler` skips. If the mapping were writable the
    // store would overwrite an 8-byte static that is only read for this test.
    unsafe {
        asm!(
            ".option push",
            ".option norvc",
            "sd zero, 0({0})",
            ".option pop",
            in(reg) target,
            options(nostack),
        );
    }
    PROBE_ADDR.store(0, Ordering::Release);
    PROBE_FAULTS.load(Ordering::Acquire) == before + 1
        && core::hint::black_box(&RODATA_PROBE) == &0x5256_3634_5258_4F4B
}

// ---------------------------------------------------------------------------
// Boot and SMP
// ---------------------------------------------------------------------------

static SATP: AtomicU64 = AtomicU64::new(0);
static ONLINE: AtomicU32 = AtomicU32::new(1);

const HSM_STATUS_STOPPED: u64 = 1;

extern "C" fn boot_main(hartid: u64, dtb: u64) -> ! {
    install_trap_vector();
    USE_DBCN.store(sbi_probe(SbiExtensionId::DebugConsole), Ordering::Relaxed);

    let spec = ecall(
        SbiExtensionId::Base.raw(),
        fid::BASE_GET_SPEC_VERSION,
        0,
        0,
        0,
    )
    .into_result()
    .and_then(|raw| SbiSpecVersion::from_raw(raw).map_err(|_| SbiError::Failed));
    let spec = match spec {
        Ok(v) => v,
        Err(e) => panic!("sbi_get_spec_version failed: {e:?}"),
    };
    let impl_id = ecall(SbiExtensionId::Base.raw(), fid::BASE_GET_IMPL_ID, 0, 0, 0)
        .into_result()
        .unwrap_or(u64::MAX);
    println!(
        "moss-riscv64: S-mode entry on hart {hartid}, dtb={dtb:#x}, SBI v{}.{} impl={impl_id} dbcn={}",
        spec.major,
        spec.minor,
        USE_DBCN.load(Ordering::Relaxed)
    );
    for (ext, name) in [(SbiExtensionId::Hsm, "HSM"), (SbiExtensionId::Srst, "SRST")] {
        assert!(sbi_probe(ext), "SBI {name} extension missing");
    }

    let satp = build_sv39_identity_map();
    // SAFETY: `build_sv39_identity_map` mapped the whole image from
    // `__text_start` to `__kernel_end`, which holds all code, statics, page
    // tables and hart stacks; nothing else is touched after this point except
    // through SBI calls, which run in M-mode with their own translation.
    unsafe { write_satp(satp) };
    let installed = read_satp();
    assert_eq!(
        installed,
        satp.raw(),
        "satp write ignored (Sv39 unsupported?)"
    );
    SATP.store(installed, Ordering::Release);
    println!(
        "moss-riscv64: Sv39 on, satp={installed:#x}, {} W^X-validated 4K leaves",
        MAPPED_LEAVES.load(Ordering::Relaxed)
    );

    assert!(wx_probe(), "store to .rodata did not fault under Sv39");
    println!("moss-riscv64: W^X probe faulted on store to .rodata as expected");

    let mut started = 0u32;
    for target in 0..MAX_HARTS as u64 {
        if target == hartid {
            continue;
        }
        let status = ecall(
            SbiExtensionId::Hsm.raw(),
            fid::HSM_HART_GET_STATUS,
            target,
            0,
            0,
        )
        .into_result();
        if status != Ok(HSM_STATUS_STOPPED) {
            continue;
        }
        let entry = _secondary_start as *const () as u64;
        match ecall(
            SbiExtensionId::Hsm.raw(),
            fid::HSM_HART_START,
            target,
            entry,
            0,
        )
        .into_result()
        {
            Ok(_) => started += 1,
            Err(e) => panic!("sbi_hart_start({target}) failed: {e:?}"),
        }
    }

    let deadline = read_time() + 5 * TIMEBASE_HZ;
    while ONLINE.load(Ordering::Acquire) < started + 1 {
        assert!(read_time() < deadline, "secondary harts did not report in");
        core::hint::spin_loop();
    }

    println!(
        "RISCV64_VIRT_OK harts_online={}/{} sv39=on wx_probe=faulted",
        ONLINE.load(Ordering::Acquire),
        started + 1
    );
    sbi_shutdown(SrstReason::NoReason)
}

unsafe extern "C" {
    fn _secondary_start();
}

extern "C" fn secondary_main(hartid: u64) -> ! {
    install_trap_vector();
    let satp = Satp::from_raw(SATP.load(Ordering::Acquire));
    // SAFETY: the boot hart built and installed this map before starting any
    // secondary, and it covers this hart's stack (inside `__stacks`).
    unsafe { write_satp(satp) };
    assert_eq!(read_satp(), satp.raw());
    println!("moss-riscv64: hart {hartid} online (Sv39 shared root)");
    ONLINE.fetch_add(1, Ordering::AcqRel);
    ecall(SbiExtensionId::Hsm.raw(), fid::HSM_HART_STOP, 0, 0, 0);
    loop {
        wfi();
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    // Break a lock held by the panicking hart so the message still prints.
    CONSOLE_LOCK.store(false, Ordering::Release);
    println!("moss-riscv64: PANIC: {info}");
    sbi_shutdown(SrstReason::SystemFailure)
}
