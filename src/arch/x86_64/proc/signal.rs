//! x86_64 POSIX signal delivery (`do_signal`) and `rt_sigreturn` (`do_signal_return`).
//!
//! Builds the exact Linux x86_64 `siginfo_t` (128 bytes) and `ucontext_t`
//! (968 bytes, including full `gregs[0..23]`, `uc_sigmask`, `uc_stack`, and
//! 512-byte `FXSAVE64` state) on the user stack or `sigaltstack`, enabling
//! `SA_SIGINFO`, `SA_ONSTACK`, `SA_NODEFER`, `SA_RESETHAND`, guard-page
//! recovery, and Wine/Proton-style `REG_RIP`/`REG_RAX` continuation (`RT-M6.2`).

use core::mem::{offset_of, size_of};

use libkernel::{
    arch::x86_64::memory::is_canonical_va,
    error::{KernelError, Result},
    memory::address::TUA,
};

use crate::{
    arch::x86_64::{
        cpu_ops::{self, RFLAGS_IF},
        exceptions::{X86_64ExceptionState, XSaveArea},
        gdt::{USER_CS, USER_DS},
        memory::uaccess::USER_VA_LIMIT,
    },
    memory::uaccess::{UserCopyable, copy_from_user, copy_to_user},
    process::thread_group::signal::{
        SigId, SigSet, ksigaction::UserspaceSigAction, sigaction::SigActionFlags,
    },
    sched::syscall_ctx::ProcessCtx,
};

use super::SIGTRAMP_VA;

/// x86_64 System V ABI red zone below user RSP (128 bytes) that signal delivery
/// must never clobber.
const SYSV_RED_ZONE: usize = 128;

// Linux x86_64 `mcontext_t.gregs` indices (`<sys/ucontext.h>`).
const REG_R8: usize = 0;
const REG_R9: usize = 1;
const REG_R10: usize = 2;
const REG_R11: usize = 3;
const REG_R12: usize = 4;
const REG_R13: usize = 5;
const REG_R14: usize = 6;
const REG_R15: usize = 7;
const REG_RDI: usize = 8;
const REG_RSI: usize = 9;
const REG_RBP: usize = 10;
const REG_RBX: usize = 11;
const REG_RDX: usize = 12;
const REG_RAX: usize = 13;
const REG_RCX: usize = 14;
const REG_RSP: usize = 15;
const REG_RIP: usize = 16;
const REG_EFL: usize = 17;
const REG_CSGSFS: usize = 18;
const REG_ERR: usize = 19;
const REG_TRAPNO: usize = 20;
const REG_OLDMASK: usize = 21;
const REG_CR2: usize = 22;

const SS_ONSTACK: i32 = 1;
const SS_DISABLE: i32 = 2;

/// User-modifiable RFLAGS bits (CF, PF, AF, ZF, SF, DF, OF, AC) permitted across `rt_sigreturn`.
const USER_RFLAGS_MASK: u64 = 0x0004_0DD5;

/// Linux 64-bit `siginfo_t` (128 bytes).
///
/// For `SIGSEGV`/`SIGBUS`/`SIGILL`/`SIGFPE`, `si_addr` resides at offset 16.
/// For `SI_USER` signals, `si_pid` is at offset 16 and `si_uid` is at offset 20.
#[repr(C)]
#[derive(Clone, Copy)]
struct LinuxSigInfo {
    si_signo: i32,
    si_errno: i32,
    si_code: i32,
    _pad0: i32,
    /// Offset 16: `si_addr` (for fault signals) or `(si_pid, si_uid)` (for `SI_USER`).
    field0: u64,
    _rest: [u8; 104],
}

impl LinuxSigInfo {
    const fn zeroed() -> Self {
        Self {
            si_signo: 0,
            si_errno: 0,
            si_code: 0,
            _pad0: 0,
            field0: 0,
            _rest: [0; 104],
        }
    }
}

/// Linux x86_64 `stack_t` (24 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
struct LinuxStackT {
    ss_sp: u64,
    ss_flags: i32,
    _pad: i32,
    ss_size: u64,
}

/// Linux x86_64 `mcontext_t` (256 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
struct LinuxMContext {
    gregs: [u64; 23],
    fpregs: u64,
    __reserved1: [u64; 8],
}

/// Linux x86_64 `ucontext_t` (968 bytes, matching glibc/musl `<sys/ucontext.h>`).
#[repr(C)]
#[derive(Clone, Copy)]
struct LinuxUContext {
    uc_flags: u64,
    uc_link: u64,
    uc_stack: LinuxStackT,
    uc_mcontext: LinuxMContext,
    uc_sigmask: [u64; 16],
    fpregs_mem: [u8; 512],
    _tail: [u8; 32],
}

/// On-stack `rt_sigframe` laid out immediately above the 8-byte restorer slot:
/// `[restorer_ret_addr: u64][RtSigFrame]`.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
struct RtSigFrame {
    info: LinuxSigInfo,
    uc: LinuxUContext,
    saved_fs_base: u64,
    saved_orig_rax: u64,
    saved_fpu: XSaveArea,
}

const _: () = {
    assert!(size_of::<LinuxSigInfo>() == 128);
    assert!(offset_of!(LinuxSigInfo, si_signo) == 0);
    assert!(offset_of!(LinuxSigInfo, si_errno) == 4);
    assert!(offset_of!(LinuxSigInfo, si_code) == 8);
    assert!(offset_of!(LinuxSigInfo, field0) == 16);

    assert!(size_of::<LinuxStackT>() == 24);
    assert!(size_of::<LinuxMContext>() == 256);
    assert!(size_of::<LinuxUContext>() == 968);
    assert!(offset_of!(LinuxUContext, uc_flags) == 0);
    assert!(offset_of!(LinuxUContext, uc_link) == 8);
    assert!(offset_of!(LinuxUContext, uc_stack) == 16);
    assert!(offset_of!(LinuxUContext, uc_mcontext) == 40);
    assert!(offset_of!(LinuxMContext, gregs) == 0);
    assert!(offset_of!(LinuxMContext, fpregs) == 184);
    assert!(offset_of!(LinuxUContext, uc_sigmask) == 296);
    assert!(offset_of!(LinuxUContext, fpregs_mem) == 424);

    assert!(offset_of!(RtSigFrame, info) == 0);
    assert!(offset_of!(RtSigFrame, uc) == 128);
    assert!(size_of::<RtSigFrame>().is_multiple_of(16));
};

// SAFETY: `RtSigFrame` is `#[repr(C, align(16))]` with initialized POD fields only.
unsafe impl UserCopyable for RtSigFrame {}

/// Delivers signal `id` to userspace handler `sa`, populating `siginfo_t` (`RSI`)
/// and `ucontext_t` (`RDX`) on the active stack or `sigaltstack`.
pub async fn do_signal(
    ctx: ProcessCtx,
    id: SigId,
    sa: UserspaceSigAction,
) -> Result<X86_64ExceptionState> {
    let task = ctx.task();
    let saved_state = *task.ctx.user();
    let old_sigmask = task.sig_mask.load();

    // Determine fault metadata (if this signal was triggered by a synchronous trap).
    let fault_info = {
        let mut guard = task.last_fault_info.lock_save_irq();
        match *guard {
            Some((fault_sig, si_code, si_addr)) if fault_sig == id => {
                *guard = None;
                Some((si_code, si_addr))
            }
            _ => None,
        }
    };

    let (uc_stack, frame_addr): (LinuxStackT, TUA<RtSigFrame>) = {
        let mut signals = task.process.signals.lock_save_irq();

        if sa.flags.contains(SigActionFlags::SA_RESETHAND) {
            signals.reset_to_default(id);
        }

        let current_rsp = saved_state.rsp as usize;
        if let Some(alt_stack) = signals.alt_stack.as_ref() {
            let on_alt = alt_stack.contains_sp(current_rsp);
            let stack_info = LinuxStackT {
                ss_sp: alt_stack.range().start_address().value() as u64,
                ss_flags: if on_alt { SS_ONSTACK } else { 0 },
                _pad: 0,
                ss_size: alt_stack.range().size() as u64,
            };

            if sa.flags.contains(SigActionFlags::SA_ONSTACK) && !on_alt {
                let sp = alt_stack.top().saturating_sub(size_of::<RtSigFrame>()) & !0x3F;
                // Require room for both `RtSigFrame` and the 8-byte restorer return address.
                if sp < alt_stack.range().start_address().value().saturating_add(8) {
                    return Err(KernelError::Fault);
                }
                (stack_info, TUA::from_value(sp))
            } else {
                let sp = current_rsp
                    .saturating_sub(SYSV_RED_ZONE)
                    .saturating_sub(size_of::<RtSigFrame>())
                    & !0x3F;
                (stack_info, TUA::from_value(sp))
            }
        } else {
            let stack_info = LinuxStackT {
                ss_sp: 0,
                ss_flags: SS_DISABLE,
                _pad: 0,
                ss_size: 0,
            };
            let sp = current_rsp
                .saturating_sub(SYSV_RED_ZONE)
                .saturating_sub(size_of::<RtSigFrame>())
                & !0x3F;
            (stack_info, TUA::from_value(sp))
        }
    };

    // Apply handler signal mask: block `sa.mask` (and `id` itself unless `SA_NODEFER`).
    let mut new_mask = old_sigmask.union(sa.mask);
    if !sa.flags.contains(SigActionFlags::SA_NODEFER) {
        new_mask.insert(id.into());
    }
    new_mask.remove(SigSet::UNMASKABLE_SIGNALS);
    task.sig_mask.store(new_mask);

    let info_va = frame_addr.value() as u64 + offset_of!(RtSigFrame, info) as u64;
    let uc_va = frame_addr.value() as u64 + offset_of!(RtSigFrame, uc) as u64;
    let fpregs_va = uc_va + offset_of!(LinuxUContext, fpregs_mem) as u64;

    let mut info = LinuxSigInfo::zeroed();
    info.si_signo = id.user_id() as i32;
    info.si_errno = 0;
    let cr2 = if let Some((si_code, si_addr)) = fault_info {
        info.si_code = si_code;
        info.field0 = si_addr;
        si_addr
    } else {
        info.si_code = 0; // SI_USER
        let pid = task.process.tgid.value() as u64;
        let uid: u32 = task.creds.lock_save_irq().uid().into();
        info.field0 = pid | ((uid as u64) << 32);
        0
    };

    let mut gregs = [0u64; 23];
    gregs[REG_R8] = saved_state.r8;
    gregs[REG_R9] = saved_state.r9;
    gregs[REG_R10] = saved_state.r10;
    gregs[REG_R11] = saved_state.r11;
    gregs[REG_R12] = saved_state.r12;
    gregs[REG_R13] = saved_state.r13;
    gregs[REG_R14] = saved_state.r14;
    gregs[REG_R15] = saved_state.r15;
    gregs[REG_RDI] = saved_state.rdi;
    gregs[REG_RSI] = saved_state.rsi;
    gregs[REG_RBP] = saved_state.rbp;
    gregs[REG_RBX] = saved_state.rbx;
    gregs[REG_RDX] = saved_state.rdx;
    gregs[REG_RAX] = saved_state.rax;
    gregs[REG_RCX] = saved_state.rcx;
    gregs[REG_RSP] = saved_state.rsp;
    gregs[REG_RIP] = saved_state.rip;
    gregs[REG_EFL] = saved_state.rflags;
    gregs[REG_CSGSFS] = saved_state.cs & 0xffff;
    gregs[REG_ERR] = 0;
    gregs[REG_TRAPNO] = 0;
    gregs[REG_OLDMASK] = old_sigmask.bits();
    gregs[REG_CR2] = cr2;

    let mut uc_sigmask = [0u64; 16];
    uc_sigmask[0] = old_sigmask.bits();

    let frame = RtSigFrame {
        info,
        uc: LinuxUContext {
            uc_flags: 0,
            uc_link: 0,
            uc_stack,
            uc_mcontext: LinuxMContext {
                gregs,
                fpregs: fpregs_va,
                __reserved1: [0; 8],
            },
            uc_sigmask,
            fpregs_mem: saved_state.fpu.bytes[..512].try_into().unwrap(),
            _tail: [0; 32],
        },
        saved_fs_base: saved_state.fs_base,
        saved_orig_rax: saved_state.orig_rax,
        saved_fpu: saved_state.fpu,
    };

    let restorer = sa
        .restorer
        .map(|va| va.value() as u64)
        .unwrap_or_else(|| SIGTRAMP_VA.value() as u64);

    // Push `RtSigFrame` at `frame_addr` (16-byte aligned) and `restorer` at `frame_addr - 8`.
    let restorer_slot: TUA<u64> = TUA::from_value(frame_addr.value().saturating_sub(8));
    copy_to_user(frame_addr, frame).await?;
    copy_to_user(restorer_slot, restorer).await?;

    let mut new_state = saved_state;
    new_state.rsp = restorer_slot.value() as u64;
    new_state.rip = sa.action.value() as u64;
    new_state.rdi = id.user_id();
    new_state.rsi = info_va;
    new_state.rdx = uc_va;
    new_state.cs = USER_CS as u64;
    new_state.ss = USER_DS as u64;
    new_state.rflags = (saved_state.rflags & !0x400) | RFLAGS_IF | 0x2; // Clear DF, ensure IF=1

    Ok(new_state)
}

/// Restores the pre-signal (or handler-mutated) user register state and signal
/// mask on `SYS_rt_sigreturn` (nr 15).
pub async fn do_signal_return(ctx: ProcessCtx) -> Result<X86_64ExceptionState> {
    let task = ctx.task();

    // After the signal handler executed `ret` into the restorer trampoline,
    // `RSP` points directly at `RtSigFrame`.
    let sig_frame_addr: TUA<RtSigFrame> = TUA::from_value(task.ctx.user().rsp as usize);
    let sig_frame = copy_from_user(sig_frame_addr).await?;

    let gregs = &sig_frame.uc.uc_mcontext.gregs;
    let restored_rip = gregs[REG_RIP] as usize;
    let restored_rsp = gregs[REG_RSP] as usize;
    if !is_canonical_va(restored_rip) || restored_rip >= USER_VA_LIMIT {
        return Err(KernelError::Fault);
    }
    if !is_canonical_va(restored_rsp) || restored_rsp >= USER_VA_LIMIT {
        return Err(KernelError::Fault);
    }

    let mut restored_mask = SigSet::from_bits_truncate(sig_frame.uc.uc_sigmask[0]);
    restored_mask.remove(SigSet::UNMASKABLE_SIGNALS);
    task.sig_mask.store(restored_mask);

    let restored_fs_base = if is_canonical_va(sig_frame.saved_fs_base as usize)
        && (sig_frame.saved_fs_base as usize) < USER_VA_LIMIT
    {
        sig_frame.saved_fs_base
    } else {
        task.ctx.user().fs_base
    };

    let mut restored_fpu = sig_frame.saved_fpu;
    restored_fpu.bytes[..512].copy_from_slice(&sig_frame.uc.fpregs_mem);
    cpu_ops::sanitize_fpu_area(&mut restored_fpu.bytes);

    let restored = X86_64ExceptionState {
        r15: gregs[REG_R15],
        r14: gregs[REG_R14],
        r13: gregs[REG_R13],
        r12: gregs[REG_R12],
        rbp: gregs[REG_RBP],
        rbx: gregs[REG_RBX],
        r11: gregs[REG_R11],
        r10: gregs[REG_R10],
        r9: gregs[REG_R9],
        r8: gregs[REG_R8],
        rax: gregs[REG_RAX],
        rcx: gregs[REG_RCX],
        rdx: gregs[REG_RDX],
        rsi: gregs[REG_RSI],
        rdi: gregs[REG_RDI],
        orig_rax: sig_frame.saved_orig_rax,
        rip: gregs[REG_RIP],
        cs: USER_CS as u64,
        rflags: (gregs[REG_EFL] & USER_RFLAGS_MASK) | RFLAGS_IF | 0x2,
        rsp: gregs[REG_RSP],
        ss: USER_DS as u64,
        fs_base: restored_fs_base,
        _fpu_pad: [0; 2],
        fpu: restored_fpu,
    };

    Ok(restored)
}
