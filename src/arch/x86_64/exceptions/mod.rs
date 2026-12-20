//! x86_64 exception and syscall saved register frame, CPU fault/IRQ handlers,
//! and Ring-3 `SYSCALL`/`SYSRET`/`IRETQ` transition glue.

use core::{
    arch::{asm, global_asm},
    fmt::Display,
    mem::{offset_of, size_of},
    sync::atomic::{AtomicUsize, Ordering},
};

use libkernel::memory::address::VA;

use crate::{
    arch::Arch,
    process::thread_group::signal::SigId,
    sched::{spawn_kernel_work, syscall_ctx::ProcessCtx, uspc_ret::dispatch_userspace_task},
};

use super::{
    X86_64, apic,
    cpu_ops::{self, RFLAGS_TF},
    debug,
    gdt::{USER_CS, USER_DS},
    memory::{
        fault::{handle_user_page_fault, try_handle_kernel_uaccess_pf},
        tlb,
        uaccess::USER_VA_LIMIT,
    },
    serial,
};

pub mod ex_table;
pub mod syscall;

global_asm!(include_str!("stubs.S"), options(att_syntax));

unsafe extern "C" {
    fn __x86_64_enter_userspace(frame: *mut X86_64ExceptionState) -> !;
}

/// 64-byte-aligned FPU/SIMD save area supporting compacted `XSAVES64`/`XRSTORS64`,
/// `XSAVEOPT64`/`XSAVE64`/`XRSTOR64`, and legacy 512-byte `FXSAVE64`/`FXRSTOR64`.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct XSaveArea {
    pub bytes: [u8; libkernel::cpu_features::MAX_XSAVE_SIZE],
}

impl Default for XSaveArea {
    fn default() -> Self {
        let mut bytes = [0u8; libkernel::cpu_features::MAX_XSAVE_SIZE];
        cpu_ops::init_fpu_area(&mut bytes);
        Self { bytes }
    }
}

/// Saved CPU register state across x86_64 interrupts, exceptions, and syscalls.
///
/// Layout mirrors the Linux x86_64 `pt_regs` convention so signal frames and
/// ptrace regsets map directly onto it, followed by the 64-byte-aligned
/// `XSaveArea` (compacted `XSAVES` / `XSAVE` / `FXSAVE`).
#[repr(C, align(64))]
#[derive(Clone, Copy, Default)]
pub struct X86_64ExceptionState {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub orig_rax: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
    pub fs_base: u64,
    pub _fpu_pad: [u64; 2],
    pub fpu: XSaveArea,
}

const _: () = {
    assert!(size_of::<XSaveArea>() == libkernel::cpu_features::MAX_XSAVE_SIZE);
    assert!(core::mem::align_of::<XSaveArea>() == 64);
    assert!(size_of::<X86_64ExceptionState>() == 24 * 8 + libkernel::cpu_features::MAX_XSAVE_SIZE);
    assert!(offset_of!(X86_64ExceptionState, r15) == 0);
    assert!(offset_of!(X86_64ExceptionState, orig_rax) == 15 * 8);
    assert!(offset_of!(X86_64ExceptionState, rip) == 16 * 8);
    assert!(offset_of!(X86_64ExceptionState, cs) == 17 * 8);
    assert!(offset_of!(X86_64ExceptionState, rflags) == 18 * 8);
    assert!(offset_of!(X86_64ExceptionState, rsp) == 19 * 8);
    assert!(offset_of!(X86_64ExceptionState, ss) == 20 * 8);
    assert!(offset_of!(X86_64ExceptionState, fs_base) == 21 * 8);
    assert!(offset_of!(X86_64ExceptionState, fpu) == 24 * 8);
    assert!(offset_of!(X86_64ExceptionState, fpu).is_multiple_of(64));
    assert!(size_of::<X86_64ExceptionState>().is_multiple_of(64));
};

impl crate::arch::UserContextOps for X86_64ExceptionState {
    fn set_return_value(&mut self, val: usize) {
        self.rax = val as u64;
    }

    fn set_tls(&mut self, tls: usize) {
        debug_assert!(super::tls::is_valid_tls_base(tls));
        self.fs_base = tls as u64;
    }

    fn set_stack_pointer(&mut self, sp: usize) {
        self.rsp = sp as u64;
    }
}

impl Display for X86_64ExceptionState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        writeln!(f, "RAX: 0x{:016x}, RBX: 0x{:016x}", self.rax, self.rbx)?;
        writeln!(f, "RCX: 0x{:016x}, RDX: 0x{:016x}", self.rcx, self.rdx)?;
        writeln!(f, "RSI: 0x{:016x}, RDI: 0x{:016x}", self.rsi, self.rdi)?;
        writeln!(f, "RBP: 0x{:016x}, RSP: 0x{:016x}", self.rbp, self.rsp)?;
        writeln!(f, "R8:  0x{:016x}, R9:  0x{:016x}", self.r8, self.r9)?;
        writeln!(f, "R10: 0x{:016x}, R11: 0x{:016x}", self.r10, self.r11)?;
        writeln!(f, "R12: 0x{:016x}, R13: 0x{:016x}", self.r12, self.r13)?;
        writeln!(f, "R14: 0x{:016x}, R15: 0x{:016x}", self.r14, self.r15)?;
        writeln!(
            f,
            "RIP: 0x{:016x}, CS: 0x{:04x}, RFLAGS: 0x{:016x}, SS: 0x{:04x}, FSBASE: 0x{:016x}",
            self.rip, self.cs, self.rflags, self.ss, self.fs_base
        )
    }
}

/// Exact stack frame built by `stubs.S` before invoking `x86_64_exception_handler`.
#[repr(C)]
pub struct X86_64ExceptionFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub vector: u64,
    pub error_code: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

const _: () = {
    assert!(size_of::<X86_64ExceptionFrame>() == 22 * 8);
    assert!(offset_of!(X86_64ExceptionFrame, r15) == 0);
    assert!(offset_of!(X86_64ExceptionFrame, rdi) == 14 * 8);
    assert!(offset_of!(X86_64ExceptionFrame, vector) == 15 * 8);
    assert!(offset_of!(X86_64ExceptionFrame, error_code) == 16 * 8);
    assert!(offset_of!(X86_64ExceptionFrame, rip) == 17 * 8);
    assert!(offset_of!(X86_64ExceptionFrame, cs) == 18 * 8);
};

#[inline]
#[deny(clippy::undocumented_unsafe_blocks)]
fn save_fpu_state(fpu: &mut XSaveArea) {
    cpu_ops::prepare_fpu_save_buffer(&mut fpu.bytes);
    // SAFETY: `XSaveArea` is `#[repr(C, align(64))]` and sized to `MAX_XSAVE_SIZE`.
    unsafe {
        cpu_ops::save_fpu(fpu.bytes.as_mut_ptr());
    }
}

#[inline]
#[deny(clippy::undocumented_unsafe_blocks)]
fn restore_fpu_state(fpu: &XSaveArea) {
    // SAFETY: `XSaveArea` is `#[repr(C, align(64))]`, sized to `MAX_XSAVE_SIZE`,
    // and holds kernel-saved or sanitized XSAVE/FXSAVE state.
    unsafe {
        cpu_ops::restore_fpu(fpu.bytes.as_ptr());
    }
}

#[inline]
fn finish_user_trap(frame: &mut X86_64ExceptionFrame, user_state: &X86_64ExceptionState) {
    cpu_ops::write_fs_base(user_state.fs_base);
    restore_fpu_state(&user_state.fpu);
    frame.apply_user_state(user_state);
    tlb::prepare_return_to_userspace();
}

impl X86_64ExceptionFrame {
    fn to_user_state(&self, fs_base: u64) -> X86_64ExceptionState {
        let mut state = X86_64ExceptionState {
            r15: self.r15,
            r14: self.r14,
            r13: self.r13,
            r12: self.r12,
            rbp: self.rbp,
            rbx: self.rbx,
            r11: self.r11,
            r10: self.r10,
            r9: self.r9,
            r8: self.r8,
            rax: self.rax,
            rcx: self.rcx,
            rdx: self.rdx,
            rsi: self.rsi,
            rdi: self.rdi,
            orig_rax: u64::MAX,
            rip: self.rip,
            cs: self.cs,
            rflags: self.rflags,
            rsp: self.rsp,
            ss: self.ss,
            fs_base,
            _fpu_pad: [0; 2],
            fpu: XSaveArea {
                bytes: [0u8; libkernel::cpu_features::MAX_XSAVE_SIZE],
            },
        };
        save_fpu_state(&mut state.fpu);
        state
    }

    fn apply_user_state(&mut self, state: &X86_64ExceptionState) {
        self.r15 = state.r15;
        self.r14 = state.r14;
        self.r13 = state.r13;
        self.r12 = state.r12;
        self.rbp = state.rbp;
        self.rbx = state.rbx;
        self.r11 = state.r11;
        self.r10 = state.r10;
        self.r9 = state.r9;
        self.r8 = state.r8;
        self.rax = state.rax;
        self.rcx = state.rcx;
        self.rdx = state.rdx;
        self.rsi = state.rsi;
        self.rdi = state.rdi;
        self.rip = state.rip;
        self.cs = state.cs;
        self.rflags = state.rflags;
        self.rsp = state.rsp;
        self.ss = state.ss;
    }
}

static BREAKPOINT_HITS: AtomicUsize = AtomicUsize::new(0);

/// Returns how many `#BP` (`int3`) traps have been handled by the IDT.
pub fn breakpoint_hits() -> usize {
    BREAKPOINT_HITS.load(Ordering::Acquire)
}

#[inline]
#[deny(clippy::undocumented_unsafe_blocks)]
fn read_cr2() -> u64 {
    let cr2: u64;
    // SAFETY: Ring-0 kernel context; reading `CR2` has no side effects.
    unsafe {
        asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags));
    }
    cr2
}

#[inline]
#[deny(clippy::undocumented_unsafe_blocks)]
fn read_cr3() -> u64 {
    let cr3: u64;
    // SAFETY: Ring-0 kernel context; reading `CR3` has no side effects.
    unsafe {
        asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
    }
    cr3
}

/// Drops from Ring 0 into Ring 3 using `frame` (`swapgs` + `iretq`).
///
/// # Safety
/// `frame` must contain valid Ring-3 `cs`/`ss`/`rip`/`rsp`/`rflags` and the
/// target user address space must already be loaded in `CR3`.
#[deny(clippy::undocumented_unsafe_blocks)]
pub unsafe fn enter_userspace(frame: *mut X86_64ExceptionState) -> ! {
    // SAFETY: Caller guarantees `frame` points to a valid initialized
    // `X86_64ExceptionState` with Ring-3 selectors and active user `CR3`.
    unsafe {
        cpu_ops::write_fs_base((*frame).fs_base);
        restore_fpu_state(&(*frame).fpu);
        tlb::prepare_return_to_userspace();
        __x86_64_enter_userspace(frame)
    }
}

/// Rust `SYSCALL` handler invoked from `__x86_64_syscall_entry` (`stubs.S`).
///
/// Returns `1` if the assembly stub may use the fast `sysretq` path, or `0` to
/// return via `iretq` (e.g. after signals, `fork`, `execve`, or preemption).
#[unsafe(no_mangle)]
#[deny(clippy::undocumented_unsafe_blocks)]
extern "C" fn x86_64_syscall_handler(frame_ptr: *mut X86_64ExceptionState) -> u64 {
    tlb::enter_kernel();

    // Capture the user's current `IA32_FS_BASE` and x87/SSE state into the saved frame.
    let fs_base = cpu_ops::read_fs_base();
    // SAFETY: `stubs.S` passes a valid, uniquely owned, 64-byte-aligned
    // `X86_64ExceptionState` on the current task's kernel stack.
    unsafe {
        (*frame_ptr).fs_base = fs_base;
        (*frame_ptr)._fpu_pad = [0; 2];
        save_fpu_state(&mut (*frame_ptr).fpu);
    }

    // SAFETY: Entered from Ring 3; no in-flight kernel work can concurrently access `OwnedTask`.
    let mut ctx = unsafe { ProcessCtx::from_current() };
    ctx.task_mut().ctx.save_user_ctx(frame_ptr);

    // SAFETY: `ctx2` is polled only after `dispatch_userspace_task`, once `ctx`
    // has been moved into `handle_syscall`.
    let mut ctx2 = unsafe { ctx.clone() };
    spawn_kernel_work(&mut ctx2, syscall::handle_syscall(ctx));

    dispatch_userspace_task(frame_ptr);

    // SAFETY: `dispatch_userspace_task` has completed and dropped any mutable
    // access to `*frame_ptr`; reading the updated frame here does not alias.
    let frame = unsafe { &*frame_ptr };
    cpu_ops::write_fs_base(frame.fs_base);
    restore_fpu_state(&frame.fpu);

    // Use fast `sysretq` only when all Intel/AMD safety preconditions hold:
    // canonical lower-half user RIP, standard user CS/SS, no TF, and RCX/R11 match RIP/RFLAGS.
    let can_sysret = frame.rip == frame.rcx
        && frame.rflags == frame.r11
        && frame.cs == USER_CS as u64
        && frame.ss == USER_DS as u64
        && (frame.rflags & RFLAGS_TF) == 0
        && (frame.rip as usize) < USER_VA_LIMIT;

    tlb::prepare_return_to_userspace();
    u64::from(can_sysret)
}

fn exception_name(vector: u64) -> &'static str {
    match vector {
        0 => "#DE Divide Error",
        1 => "#DB Debug",
        2 => "NMI",
        3 => "#BP Breakpoint",
        4 => "#OF Overflow",
        5 => "#BR Bound Range Exceeded",
        6 => "#UD Invalid Opcode",
        7 => "#NM Device Not Available",
        8 => "#DF Double Fault",
        10 => "#TS Invalid TSS",
        11 => "#NP Segment Not Present",
        12 => "#SS Stack-Segment Fault",
        13 => "#GP General Protection Fault",
        14 => "#PF Page Fault",
        16 => "#MF x87 FPU Error",
        17 => "#AC Alignment Check",
        18 => "#MC Machine Check",
        19 => "#XM SIMD Floating-Point",
        _ => "CPU Exception",
    }
}

/// Rust CPU exception and hardware IRQ dispatcher invoked by `stubs.S`.
#[unsafe(no_mangle)]
#[deny(clippy::undocumented_unsafe_blocks)]
extern "C" fn x86_64_exception_handler(frame: &mut X86_64ExceptionFrame) {
    // Fast lock-free cross-CPU TLB shootdown IPI: handle directly without
    // touching scheduler state, locks, or `in_kernel`.
    if frame.vector == apic::APIC_TLB_SHOOTDOWN_VECTOR as u64 {
        tlb::handle_shootdown_ipi();
        apic::send_eoi();
        return;
    }

    let from_user = (frame.cs & 3) != 0;
    if from_user {
        tlb::enter_kernel();
    }

    // Hardware IRQ vectors (>= 32) route to the APIC/IOAPIC dispatcher.
    if frame.vector >= 32 {
        if from_user {
            let mut user_state = frame.to_user_state(cpu_ops::read_fs_base());
            // SAFETY: Entered from Ring 3; no concurrent kernel work owns `OwnedTask`.
            let mut ctx = unsafe { ProcessCtx::from_current() };
            ctx.task_mut().ctx.save_user_ctx(&raw const user_state);

            apic::dispatch_irq(frame.vector as u8);

            dispatch_userspace_task(&raw mut user_state);
            finish_user_trap(frame, &user_state);
        } else {
            apic::dispatch_irq(frame.vector as u8);
        }
        return;
    }

    // Vector 14 (#PF Page Fault): demand paging, CoW, and `.exception_fixups` uaccess.
    if frame.vector == 14 {
        let fault_addr = VA::from_value(read_cr2() as usize);
        if from_user {
            let mut user_state = frame.to_user_state(cpu_ops::read_fs_base());
            // SAFETY: Entered from Ring 3; no concurrent kernel work owns `OwnedTask`.
            let mut ctx = unsafe { ProcessCtx::from_current() };
            ctx.task_mut().ctx.save_user_ctx(&raw const user_state);

            handle_user_page_fault(&mut ctx, fault_addr, frame.error_code);

            dispatch_userspace_task(&raw mut user_state);
            finish_user_trap(frame, &user_state);
            return;
        } else if try_handle_kernel_uaccess_pf(fault_addr, frame.error_code, frame)
            || ex_table::fixup_exception(frame)
        {
            return;
        }
    }

    // Ring-0 #GP (vector 13) fixup via `.__moss_ex_table` (e.g. non-canonical
    // address probed by `moss_ostd::extable::peek_u64`).
    if frame.vector == 13 && !from_user && ex_table::fixup_exception(frame) {
        return;
    }

    // Vector 3 (#BP Breakpoint): log and resume cleanly via `iretq` (kernel early self-test).
    if frame.vector == 3 && !from_user {
        BREAKPOINT_HITS.fetch_add(1, Ordering::AcqRel);
        serial::emergency_write_fmt(format_args!(
            "[moss-x86_64] IDT #BP handled at RIP=0x{:016x}, CS=0x{:04x}, RSP=0x{:016x}\n",
            frame.rip, frame.cs, frame.rsp
        ));
        return;
    }

    // Synchronous Ring-3 CPU traps deliver POSIX signals instead of halting the kernel.
    if from_user {
        let sig = match frame.vector {
            0 | 16 | 19 => SigId::SIGFPE,
            1 | 3 => SigId::SIGTRAP,
            6 => SigId::SIGILL,
            17 => SigId::SIGBUS,
            _ => SigId::SIGSEGV,
        };
        let mut user_state = frame.to_user_state(cpu_ops::read_fs_base());
        // SAFETY: Entered from Ring 3; no concurrent kernel work owns `OwnedTask`.
        let mut ctx = unsafe { ProcessCtx::from_current() };
        if ctx.task().process.tgid.is_init() || debug::debug_faults_enabled() {
            log::warn!(
                "Ring-3 trap on pid={} tid={}: {} (vec={}, err=0x{:x}) at RIP=0x{:x}, RSP=0x{:x}, CR2=0x{:x} -> {:?}",
                ctx.task().process.tgid.value(),
                ctx.task().tid.value(),
                exception_name(frame.vector),
                frame.vector,
                frame.error_code,
                frame.rip,
                frame.rsp,
                read_cr2(),
                sig,
            );
        }
        ctx.task_mut().ctx.save_user_ctx(&raw const user_state);
        {
            let task = ctx.shared();
            match crate::process::partition::try_recover_sync_fault(
                task,
                frame.vector as u32,
                frame.rip,
            ) {
                crate::process::partition::FaultRecoveryOutcome::HandledAndResume => {}
                crate::process::partition::FaultRecoveryOutcome::EscalateFailClosed => {
                    crate::process::exit::kernel_exit_with_signal(task.clone(), sig, true);
                }
                crate::process::partition::FaultRecoveryOutcome::DefaultPosixSignal => {
                    let sig_set: crate::process::thread_group::signal::SigSet = sig.into();
                    let blocked = task.sig_mask.load().contains(sig_set);
                    let ignored = task.process.signals.lock_save_irq().is_ignored(sig);
                    if (blocked || ignored) && !task.process.tgid.is_init() {
                        crate::process::exit::kernel_exit_with_signal(task.clone(), sig, true);
                    } else {
                        const SI_KERNEL: i32 = 0x80;
                        *task.last_fault_info.lock_save_irq() =
                            Some((sig, SI_KERNEL, frame.rip, 0));
                        task.raise_task_signal(sig);
                    }
                }
            }
        }

        dispatch_userspace_task(&raw mut user_state);
        finish_user_trap(frame, &user_state);
        return;
    }

    let cr2 = read_cr2();
    let cr3 = read_cr3();
    serial::emergency_write_fmt(format_args!(
        "\n=== FATAL x86_64 EXCEPTION: {} (vector={}, err=0x{:x}) ===\n",
        exception_name(frame.vector),
        frame.vector,
        frame.error_code
    ));
    serial::emergency_write_fmt(format_args!(
        "RIP: 0x{:016x}  CS:  0x{:04x}  RFLAGS: 0x{:016x}\n",
        frame.rip, frame.cs, frame.rflags
    ));
    serial::emergency_write_fmt(format_args!(
        "RSP: 0x{:016x}  SS:  0x{:04x}  CR2: 0x{:016x}  CR3: 0x{:016x}\n",
        frame.rsp, frame.ss, cr2, cr3
    ));
    serial::emergency_write_fmt(format_args!(
        "RAX: 0x{:016x}  RBX: 0x{:016x}  RCX: 0x{:016x}  RDX: 0x{:016x}\n",
        frame.rax, frame.rbx, frame.rcx, frame.rdx
    ));
    serial::emergency_write_fmt(format_args!(
        "RSI: 0x{:016x}  RDI: 0x{:016x}  RBP: 0x{:016x}  R8:  0x{:016x}\n",
        frame.rsi, frame.rdi, frame.rbp, frame.r8
    ));
    serial::emergency_write_fmt(format_args!(
        "R9:  0x{:016x}  R10: 0x{:016x}  R11: 0x{:016x}  R12: 0x{:016x}\n",
        frame.r9, frame.r10, frame.r11, frame.r12
    ));
    serial::emergency_write_fmt(format_args!(
        "R13: 0x{:016x}  R14: 0x{:016x}  R15: 0x{:016x}\n",
        frame.r13, frame.r14, frame.r15
    ));

    const DUMP_WORDS: usize = 8;
    if frame.rsp != 0
        && (frame.rsp & 0x7) == 0
        && libkernel::arch::x86_64::memory::is_canonical_va_range(
            frame.rsp as usize,
            DUMP_WORDS * size_of::<u64>(),
        )
    {
        serial::emergency_write_fmt(format_args!("Stack dump (RSP=0x{:016x}):\n", frame.rsp));
        let sp = frame.rsp as *const u64;
        for i in 0..DUMP_WORDS {
            // SAFETY: Fatal dump immediately before `power_off()`; `frame.rsp`
            // is non-zero, 8-byte aligned, and `[rsp, rsp + 64)` stays within
            // a single canonical half without wrapping `usize`.
            let val = unsafe { sp.add(i).read_volatile() };
            serial::emergency_write_fmt(format_args!("  [rsp+0x{:02x}] = 0x{:016x}\n", i * 8, val));
        }
    }

    debug::dump_backtrace(frame.rbp, frame.rip);
    debug::dump_heap_health_emergency();

    serial::emergency_write_fmt(format_args!("CURIE_FC_EXIT=1\n"));
    X86_64::power_off();
}
