//! S-mode riscv64gc bring-up for QEMU `virt` on OpenSBI (`fw_dynamic`).
//!
//! The boot hart probes SBI, builds an Sv39 identity map of the kernel image
//! with W^X 4 KiB leaves (every PTE checked by [`Pte64::validate`]), turns on
//! translation, checks that a store to `.rodata` takes a store page fault, then
//! starts every other hart through SBI HSM. Each secondary loads the same root
//! table and reports in. The boot hart prints a single `RISCV64_VIRT_OK` line,
//! then loads the embedded `user/init.rs` executable as PID 1 into `PTE_U`
//! pages and drops to U-mode. PID 1 runs on Linux syscall numbers (`write`,
//! `getpid`, `exit`); its `exit` prints `RISCV64_PID1_EXIT` and powers off
//! through SBI SRST, `NoReason` for status 0 and `SystemFailure` otherwise.
//! Any kernel failure or unexpected user trap also powers off with
//! `SystemFailure`.

#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::fmt::{self, Write};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use libkernel_riscv64::elf::parse_exec;
use libkernel_riscv64::sbi::{
    SbiError, SbiExtensionId, SbiSpecVersion, Sbiret, SrstReason, SrstType, fid,
};
use libkernel_riscv64::sv_mmu::{
    PTE_A, PTE_D, PTE_G, PTE_R, PTE_U, PTE_V, PTE_W, PTE_X, PageLevel, Pte64, Satp, SatpMode,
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
    // and restores all integer registers around its handlers. `sscratch` is
    // zero while the hart runs in S-mode, which is how `_trap_entry` tells a
    // kernel trap from a user one.
    unsafe {
        asm!(
            "csrw sscratch, zero",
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
    // From U-mode sscratch holds the kernel stack top; from S-mode it is 0.
    csrrw   sp, sscratch, sp
    bnez    sp, .Luser_trap
    csrrw   sp, sscratch, sp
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

    // sp = kernel stack top, sscratch = user sp. Build a `UserFrame` holding
    // x1..x31 and sepc, run `user_trap`, then resume the (possibly updated)
    // user context with sscratch re-armed for the next trap.
.Luser_trap:
    addi    sp, sp, -{frame}
    sd      x1, 8(sp)
    sd      x3, 24(sp)
    sd      x4, 32(sp)
    sd      x5, 40(sp)
    sd      x6, 48(sp)
    sd      x7, 56(sp)
    sd      x8, 64(sp)
    sd      x9, 72(sp)
    sd      x10, 80(sp)
    sd      x11, 88(sp)
    sd      x12, 96(sp)
    sd      x13, 104(sp)
    sd      x14, 112(sp)
    sd      x15, 120(sp)
    sd      x16, 128(sp)
    sd      x17, 136(sp)
    sd      x18, 144(sp)
    sd      x19, 152(sp)
    sd      x20, 160(sp)
    sd      x21, 168(sp)
    sd      x22, 176(sp)
    sd      x23, 184(sp)
    sd      x24, 192(sp)
    sd      x25, 200(sp)
    sd      x26, 208(sp)
    sd      x27, 216(sp)
    sd      x28, 224(sp)
    sd      x29, 232(sp)
    sd      x30, 240(sp)
    sd      x31, 248(sp)
    csrr    t0, sscratch
    sd      t0, 16(sp)
    csrw    sscratch, zero
    csrr    t0, sepc
    sd      t0, 256(sp)
    mv      a0, sp
    call    {user_handler}
    ld      t0, 256(sp)
    csrw    sepc, t0
    addi    t0, sp, {frame}
    csrw    sscratch, t0
    ld      x1, 8(sp)
    ld      x3, 24(sp)
    ld      x4, 32(sp)
    ld      x5, 40(sp)
    ld      x6, 48(sp)
    ld      x7, 56(sp)
    ld      x8, 64(sp)
    ld      x9, 72(sp)
    ld      x10, 80(sp)
    ld      x11, 88(sp)
    ld      x12, 96(sp)
    ld      x13, 104(sp)
    ld      x14, 112(sp)
    ld      x15, 120(sp)
    ld      x16, 128(sp)
    ld      x17, 136(sp)
    ld      x18, 144(sp)
    ld      x19, 152(sp)
    ld      x20, 160(sp)
    ld      x21, 168(sp)
    ld      x22, 176(sp)
    ld      x23, 184(sp)
    ld      x24, 192(sp)
    ld      x25, 200(sp)
    ld      x26, 208(sp)
    ld      x27, 216(sp)
    ld      x28, 224(sp)
    ld      x29, 232(sp)
    ld      x30, 240(sp)
    ld      x31, 248(sp)
    ld      sp, 16(sp)
    sret

    // a0 = entry, a1 = user sp, a2 = kernel stack top. Drops to U-mode with
    // interrupts off and every other register cleared; never returns.
    .globl _enter_user
    .balign 4
_enter_user:
    csrw    sscratch, a2
    csrw    sepc, a0
    // sstatus: SPP=U, SPIE=0, SUM=0 (the kernel never touches user pages
    // through user addresses), FS=Initial. No S-mode interrupt sources.
    li      t0, (1 << 8) | (1 << 5) | (1 << 18)
    csrc    sstatus, t0
    li      t0, 1 << 13
    csrs    sstatus, t0
    csrw    sie, zero
    sfence.vma
    mv      sp, a1
    li      x1, 0
    li      x3, 0
    li      x4, 0
    li      x5, 0
    li      x6, 0
    li      x7, 0
    li      x8, 0
    li      x9, 0
    li      x10, 0
    li      x11, 0
    li      x12, 0
    li      x13, 0
    li      x14, 0
    li      x15, 0
    li      x16, 0
    li      x17, 0
    li      x18, 0
    li      x19, 0
    li      x20, 0
    li      x21, 0
    li      x22, 0
    li      x23, 0
    li      x24, 0
    li      x25, 0
    li      x26, 0
    li      x27, 0
    li      x28, 0
    li      x29, 0
    li      x30, 0
    li      x31, 0
    sret
"#,
    handler = sym trap_handler,
    user_handler = sym user_trap,
    frame = const core::mem::size_of::<UserFrame>(),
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
// PID 1 in U-mode
// ---------------------------------------------------------------------------

/// Static riscv64 executable built from `user/init.rs` by `build.rs`.
static INIT_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/init"));

/// User virtual window for ELF segments: one L0 table covers `0..2 MiB`.
const USER_LO: u64 = 0x1_0000;
const USER_STACK_TOP: u64 = 0x20_0000;
const USER_STACK_PAGES: u64 = 4;
/// One unmapped guard page sits between the image window and the stack.
const USER_IMAGE_HI: u64 = USER_STACK_TOP - (USER_STACK_PAGES + 1) * PAGE_SIZE as u64;
const USER_FRAMES: usize = 32;

/// Physical frames backing user pages. They live in the kernel image, so the
/// kernel reaches them through its own identity map (without `PTE_U`), and
/// atomics keep kernel accesses well-defined while U-mode also writes them.
#[repr(C, align(4096))]
struct Frame([AtomicU8; PAGE_SIZE]);

static USER_ARENA: [Frame; USER_FRAMES] =
    [const { Frame([const { AtomicU8::new(0) }; PAGE_SIZE]) }; USER_FRAMES];
static NEXT_FRAME: AtomicUsize = AtomicUsize::new(0);
static USER_L1: PageTable = PageTable::new();
static USER_L0: PageTable = PageTable::new();

fn alloc_frame() -> u64 {
    let i = NEXT_FRAME.fetch_add(1, Ordering::Relaxed);
    assert!(i < USER_FRAMES, "user frame arena exhausted");
    &USER_ARENA[i] as *const Frame as u64
}

/// The byte of the user arena at physical address `pa`, if any.
fn arena_byte(pa: u64) -> Option<&'static AtomicU8> {
    let off = pa.checked_sub(USER_ARENA.as_ptr() as u64)? as usize;
    USER_ARENA
        .get(off / PAGE_SIZE)
        .map(|f| &f.0[off % PAGE_SIZE])
}

fn map_user_page(va: u64, perms: u64) -> u64 {
    assert!((USER_LO..USER_STACK_TOP).contains(&va) && va.is_multiple_of(PAGE_SIZE as u64));
    let slot = &USER_L0.0[vpn(va, 0)];
    assert_eq!(
        slot.load(Ordering::Relaxed),
        0,
        "user page {va:#x} mapped twice"
    );
    let pa = alloc_frame();
    let dirty = if perms & PTE_W != 0 { PTE_D } else { 0 };
    let leaf = Pte64::from_raw(((pa >> 12) << 10) | PTE_V | PTE_U | PTE_A | dirty | perms);
    set_pte(&USER_L0, vpn(va, 0), leaf, PageLevel::L0_4K);
    pa
}

/// Translates a user address through the live tables, requiring a valid
/// `PTE_U` leaf with `need` permission bits, exactly as U-mode would see it.
fn user_translate(va: u64, need: u64) -> Option<u64> {
    if !is_canonical_va(SatpMode::Sv39, va) {
        return None;
    }
    let mut table = &ROOT;
    for level in [2, 1, 0] {
        let pte = Pte64::from_raw(table.0[vpn(va, level)].load(Ordering::Acquire));
        if !pte.is_valid() {
            return None;
        }
        if pte.is_leaf() {
            if level != 0 || pte.raw() & (PTE_U | need) != PTE_U | need {
                return None;
            }
            return Some((pte.ppn() << 12) | (va & (PAGE_SIZE as u64 - 1)));
        }
        let next = pte.ppn() << 12;
        table = [&USER_L1, &USER_L0, &L1, &L0]
            .into_iter()
            .find(|t| t.addr() == next)?;
    }
    None
}

/// Loads `INIT_ELF` into a fresh user window and returns its entry point.
fn load_init() -> u64 {
    let exec = match parse_exec(INIT_ELF, USER_LO, USER_IMAGE_HI) {
        Ok(exec) => exec,
        Err(e) => panic!("init ELF rejected: {e:?}"),
    };
    set_pte(&ROOT, 0, table_pte(&USER_L1), PageLevel::L2_1G);
    set_pte(&USER_L1, 0, table_pte(&USER_L0), PageLevel::L1_2M);

    let mut pages = 0;
    for seg in exec.segments() {
        let perms = (if seg.perms.read { PTE_R } else { 0 })
            | (if seg.perms.write { PTE_W } else { 0 })
            | (if seg.perms.exec { PTE_X } else { 0 });
        let mut va = seg.page_start();
        while va < seg.page_end() {
            map_user_page(va, perms);
            pages += 1;
            va += PAGE_SIZE as u64;
        }
        let file = &INIT_ELF[seg.file_offset..seg.file_offset + seg.file_len];
        for (i, &b) in file.iter().enumerate() {
            let pa = user_translate(seg.vaddr + i as u64, 0).expect("segment just mapped");
            arena_byte(pa)
                .expect("user frame")
                .store(b, Ordering::Relaxed);
        }
    }
    for i in 1..=USER_STACK_PAGES {
        map_user_page(USER_STACK_TOP - i * PAGE_SIZE as u64, PTE_R | PTE_W);
        pages += 1;
    }
    println!(
        "moss-riscv64: init ELF loaded, entry={:#x}, {} segments, {pages} user pages",
        exec.entry,
        exec.segments().count()
    );
    exec.entry
}

/// Integer registers (`regs[0]` is unused) and `sepc` saved on a user trap.
/// Built by `.Luser_trap` on the kernel stack; its size keeps `sp` 16-aligned.
#[repr(C)]
struct UserFrame {
    regs: [u64; 32],
    sepc: u64,
    _pad: u64,
}

const SCAUSE_ECALL_U: u64 = 8;
const SYS_WRITE: u64 = 64;
const SYS_EXIT: u64 = 93;
const SYS_EXIT_GROUP: u64 = 94;
const SYS_PRCTL: u64 = libkernel_riscv64::sud::SYS_PRCTL;
const SYS_GETPID: u64 = 172;
const EBADF: i64 = 9;
const EFAULT: i64 = 14;
const EINVAL: i64 = 22;
const ENOSYS: i64 = 38;
const WRITE_MAX: u64 = 4096;

static USER_SYSCALLS: AtomicU32 = AtomicU32::new(0);
static USER_EFAULTS: AtomicU32 = AtomicU32::new(0);
static USER_SUD_DISPATCHES: AtomicU32 = AtomicU32::new(0);
static SUD_ACTIVE: AtomicBool = AtomicBool::new(false);
static SUD_OFFSET: AtomicU64 = AtomicU64::new(0);
static SUD_LEN: AtomicU64 = AtomicU64::new(0);
static SUD_SELECTOR: AtomicU64 = AtomicU64::new(0);

fn load_sud_state() -> libkernel_riscv64::sud::SudState {
    let mut st = libkernel_riscv64::sud::SudState::new();
    if SUD_ACTIVE.load(Ordering::Acquire) {
        let _ = st.configure(
            libkernel_riscv64::sud::PR_SYS_DISPATCH_ON,
            SUD_OFFSET.load(Ordering::Relaxed),
            SUD_LEN.load(Ordering::Relaxed),
            SUD_SELECTOR.load(Ordering::Relaxed),
        );
    }
    st
}

fn sys_prctl_riscv(option: u64, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> i64 {
    if option != libkernel_riscv64::sud::PR_SET_SYSCALL_USER_DISPATCH {
        return -EINVAL;
    }
    let mut st = load_sud_state();
    if st.configure(arg2, arg3, arg4, arg5).is_err() {
        return -EINVAL;
    }
    if st.is_active() {
        SUD_OFFSET.store(arg3, Ordering::Relaxed);
        SUD_LEN.store(arg4, Ordering::Relaxed);
        SUD_SELECTOR.store(arg5, Ordering::Relaxed);
        SUD_ACTIVE.store(true, Ordering::Release);
    } else {
        SUD_ACTIVE.store(false, Ordering::Release);
        SUD_OFFSET.store(0, Ordering::Relaxed);
        SUD_LEN.store(0, Ordering::Relaxed);
        SUD_SELECTOR.store(0, Ordering::Relaxed);
    }
    0
}

fn sys_write(fd: u64, buf: u64, len: u64) -> i64 {
    if fd != 1 && fd != 2 {
        return -EBADF;
    }
    let len = len.min(WRITE_MAX);
    // Check the whole buffer before printing any of it.
    for off in 0..len {
        if buf
            .checked_add(off)
            .and_then(|va| user_translate(va, PTE_R))
            .is_none()
        {
            USER_EFAULTS.fetch_add(1, Ordering::Relaxed);
            return -EFAULT;
        }
    }
    let mut chunk = [0u8; 128];
    let mut off = 0;
    while off < len {
        let n = (len - off).min(chunk.len() as u64) as usize;
        for (i, slot) in chunk[..n].iter_mut().enumerate() {
            let pa = user_translate(buf + off + i as u64, PTE_R).expect("checked above");
            *slot = arena_byte(pa).expect("user frame").load(Ordering::Relaxed);
        }
        print_bytes(&chunk[..n]);
        off += n as u64;
    }
    len as i64
}

fn print_bytes(bytes: &[u8]) {
    for chunk in bytes.utf8_chunks() {
        print(format_args!("{}", chunk.valid()));
        if !chunk.invalid().is_empty() {
            print(format_args!("\u{FFFD}"));
        }
    }
}

/// Handles a trap from U-mode; called by `.Luser_trap` with the saved frame.
extern "C" fn user_trap(frame: &mut UserFrame) {
    let (scause, stval): (u64, u64);
    // SAFETY: reading trap CSRs has no side effects.
    unsafe {
        asm!(
            "csrr {0}, scause",
            "csrr {1}, stval",
            out(reg) scause,
            out(reg) stval,
            options(nomem, nostack),
        );
    }
    if scause != SCAUSE_ECALL_U {
        println!(
            "moss-riscv64: PID 1 killed by trap scause={scause:#x} stval={stval:#x} sepc={:#x}",
            frame.sepc
        );
        sbi_shutdown(SrstReason::SystemFailure);
    }
    USER_SYSCALLS.fetch_add(1, Ordering::Relaxed);
    let ecall_pc = frame.sepc;
    let nr = frame.regs[17];
    frame.sepc += 4;
    let sud = load_sud_state();
    if !sud.bypasses(ecall_pc) {
        let verdict = match sud.selector_va() {
            Some(sel_va) => match user_translate(sel_va, PTE_R).and_then(arena_byte) {
                Some(byte) => {
                    libkernel_riscv64::sud::SudState::selector_verdict(byte.load(Ordering::Relaxed))
                }
                None => {
                    USER_EFAULTS.fetch_add(1, Ordering::Relaxed);
                    println!(
                        "moss-riscv64: SUD selector fault at {sel_va:#x} (SIGSYS nr={nr} sepc={ecall_pc:#x})"
                    );
                    sbi_shutdown(SrstReason::SystemFailure);
                }
            },
            None => libkernel_riscv64::sud::SelectorVerdict::Block,
        };
        if !matches!(verdict, libkernel_riscv64::sud::SelectorVerdict::Allow) {
            USER_SUD_DISPATCHES.fetch_add(1, Ordering::Relaxed);
            println!(
                "moss-riscv64: SUD SIGSYS={} code={} syscall={nr} sepc={ecall_pc:#x} verdict={verdict:?}",
                libkernel_riscv64::sud::SIGSYS,
                libkernel_riscv64::sud::SYS_USER_DISPATCH
            );
            sbi_shutdown(SrstReason::SystemFailure);
        }
    }
    let [a0, a1, a2, a3, a4] = [
        frame.regs[10],
        frame.regs[11],
        frame.regs[12],
        frame.regs[13],
        frame.regs[14],
    ];
    let ret = match nr {
        SYS_GETPID => 1,
        SYS_PRCTL => sys_prctl_riscv(a0, a1, a2, a3, a4),
        SYS_WRITE => sys_write(a0, a1, a2),
        SYS_EXIT | SYS_EXIT_GROUP => {
            let status = a0 as i32;
            println!(
                "RISCV64_PID1_EXIT status={status} syscalls={} efaults={} sud={}",
                USER_SYSCALLS.load(Ordering::Relaxed),
                USER_EFAULTS.load(Ordering::Relaxed),
                USER_SUD_DISPATCHES.load(Ordering::Relaxed)
            );
            sbi_shutdown(if status == 0 {
                SrstReason::NoReason
            } else {
                SrstReason::SystemFailure
            });
        }
        _ => -ENOSYS,
    };
    frame.regs[10] = ret as u64;
}

unsafe extern "C" {
    fn _enter_user(entry: u64, user_sp: u64, kernel_sp: u64) -> !;
    static __stacks: u8;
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
    println!("moss-riscv64: Elysia stack · Miss Pink Elf");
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

    let entry = load_init();
    let kernel_sp = sym_addr(&raw const __stacks) + (hartid + 1) * STACK_SIZE as u64;
    // SAFETY: `load_init` mapped init's segments and stack below
    // `USER_STACK_TOP` as `PTE_U` leaves under the live root, and the kernel
    // image stays mapped without `PTE_U`. `kernel_sp` is the top of this
    // hart's own stack; nothing on it is live because `_enter_user` never
    // returns, so user traps may reuse it from the top.
    unsafe { _enter_user(entry, USER_STACK_TOP, kernel_sp) }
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
