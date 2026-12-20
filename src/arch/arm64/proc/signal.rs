//! AArch64 POSIX signal delivery (`do_signal`) and `rt_sigreturn` (`do_signal_return`).
//!
//! Builds the Linux AArch64 ABI `siginfo_t` (128 bytes) and `ucontext_t`
//! (4560 bytes, including `uc_sigmask`, `uc_stack`, `sigcontext` with
//! `fault_address`, `regs[0..31]`, `sp`, `pc`, `pstate`, and a 528-byte
//! `fpsimd_context` record terminated by `{ magic: 0, size: 0 }`) on the user
//! stack or `sigaltstack` with 16-byte AAPCS64 alignment.

use super::vdso::VDSO_BASE;
use crate::{
    arch::arm64::{
        exceptions::{ExceptionState, FpSimdState},
        memory::USER_VA_LIMIT,
    },
    memory::uaccess::{copy_from_user_slice, copy_to_user_slice},
    process::thread_group::signal::{
        SigId, SigSet, ksigaction::UserspaceSigAction, sigaction::SigActionFlags,
    },
    sched::syscall_ctx::ProcessCtx,
};
use alloc::boxed::Box;
use core::{
    alloc::Layout,
    mem::{offset_of, size_of},
    slice,
};
use libkernel::{
    arm64_sigframe::{
        FpsimdRecord, SIGCONTEXT_RESERVED_LEN, USER_PSTATE_MASK, is_valid_aligned_frame,
        is_valid_user_pc as is_valid_user_pc_with_bounds, is_valid_user_range as is_user_range,
        parse_fpsimd_context as parse_fpsimd_bytes, validate_sigreturn_pstate,
        write_fpsimd_context as write_fpsimd_bytes,
    },
    error::{KernelError, Result},
    memory::{PAGE_SIZE, address::UA},
};

const SS_ONSTACK: i32 = 1;
const SS_DISABLE: i32 = 2;

/// Linux 64-bit `siginfo_t` (128 bytes).
///
/// For `SIGSEGV`/`SIGBUS`/`SIGILL`/`SIGFPE`, `si_addr` resides at offset 16.
/// For `SIGSYS`, `si_call_addr` is at offset 16, `si_syscall` at 24 and
/// `si_arch` at 28. For `SI_USER` signals, `si_pid` is at offset 16 and
/// `si_uid` is at offset 20.
#[repr(C)]
#[derive(Clone, Copy)]
struct LinuxSigInfo {
    si_signo: i32,
    si_errno: i32,
    si_code: i32,
    _pad0: i32,
    field0: u64,
    field1: u64,
    _rest: [u8; 96],
}

/// Linux AArch64 `stack_t` (24 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
struct LinuxStackT {
    ss_sp: u64,
    ss_flags: i32,
    _pad: i32,
    ss_size: u64,
}

/// Linux AArch64 `_aarch64_ctx` record header (8 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
struct Aarch64Ctx {
    magic: u32,
    size: u32,
}

/// Linux AArch64 `struct fpsimd_context` (528 bytes, 16-byte aligned).
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct FpsimdContext {
    head: Aarch64Ctx,
    fpsr: u32,
    fpcr: u32,
    vregs: [[u64; 2]; 32],
}

/// Linux AArch64 `struct sigcontext` / `mcontext_t` (4384 bytes, 16-byte aligned).
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct LinuxSigContext {
    fault_address: u64,
    regs: [u64; 31],
    sp: u64,
    pc: u64,
    pstate: u64,
    _pad: [u8; 8],
    __reserved: [u8; SIGCONTEXT_RESERVED_LEN],
}

/// Linux AArch64 `ucontext_t` (4560 bytes, matching glibc/musl `<sys/ucontext.h>`).
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct LinuxUContext {
    uc_flags: u64,
    uc_link: u64,
    uc_stack: LinuxStackT,
    uc_sigmask: [u64; 16],
    _pad: [u8; 8],
    uc_mcontext: LinuxSigContext,
}

/// On-stack `rt_sigframe` matching Linux AArch64 `(info, uc)` followed by
/// kernel bookkeeping fields.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct RtSigFrame {
    info: LinuxSigInfo,
    uc: LinuxUContext,
    saved_tpid_el0: u64,
    alt_stack_prev_addr: UA,
}

const _: () = {
    assert!(size_of::<LinuxSigInfo>() == 128);
    assert!(offset_of!(LinuxSigInfo, si_signo) == 0);
    assert!(offset_of!(LinuxSigInfo, si_errno) == 4);
    assert!(offset_of!(LinuxSigInfo, si_code) == 8);
    assert!(offset_of!(LinuxSigInfo, field0) == 16);
    assert!(offset_of!(LinuxSigInfo, field1) == 24);

    assert!(size_of::<LinuxStackT>() == 24);
    assert!(offset_of!(LinuxStackT, ss_sp) == 0);
    assert!(offset_of!(LinuxStackT, ss_flags) == 8);
    assert!(offset_of!(LinuxStackT, ss_size) == 16);

    assert!(size_of::<Aarch64Ctx>() == 8);
    assert!(size_of::<FpsimdContext>() == 528);
    assert!(offset_of!(FpsimdContext, head) == 0);
    assert!(offset_of!(FpsimdContext, fpsr) == 8);
    assert!(offset_of!(FpsimdContext, fpcr) == 12);
    assert!(offset_of!(FpsimdContext, vregs) == 16);

    assert!(size_of::<LinuxSigContext>() == 4384);
    assert!(offset_of!(LinuxSigContext, fault_address) == 0);
    assert!(offset_of!(LinuxSigContext, regs) == 8);
    assert!(offset_of!(LinuxSigContext, sp) == 256);
    assert!(offset_of!(LinuxSigContext, pc) == 264);
    assert!(offset_of!(LinuxSigContext, pstate) == 272);
    assert!(offset_of!(LinuxSigContext, __reserved) == 288);

    assert!(size_of::<LinuxUContext>() == 4560);
    assert!(offset_of!(LinuxUContext, uc_flags) == 0);
    assert!(offset_of!(LinuxUContext, uc_link) == 8);
    assert!(offset_of!(LinuxUContext, uc_stack) == 16);
    assert!(offset_of!(LinuxUContext, uc_sigmask) == 40);
    assert!(offset_of!(LinuxUContext, uc_mcontext) == 176);

    assert!(offset_of!(RtSigFrame, info) == 0);
    assert!(offset_of!(RtSigFrame, uc) == 128);
    assert!(offset_of!(RtSigFrame, saved_tpid_el0) == 4688);
    assert!(offset_of!(RtSigFrame, alt_stack_prev_addr) == 4696);
    assert!(size_of::<RtSigFrame>() == 4704);
    assert!(size_of::<RtSigFrame>().is_multiple_of(16));
};

fn boxed_zeroed_frame() -> Box<RtSigFrame> {
    let layout = Layout::new::<RtSigFrame>();
    // SAFETY: `RtSigFrame` is `#[repr(C, align(16))]` POD where all-zero bytes
    // is a valid initialized representation; heap allocation avoids putting the
    // 4704-byte frame on the 32 KiB kernel stack.
    let ptr = unsafe { alloc::alloc::alloc_zeroed(layout) }.cast::<RtSigFrame>();
    if ptr.is_null() {
        alloc::alloc::handle_alloc_error(layout);
    }
    unsafe { Box::from_raw(ptr) }
}

fn frame_as_bytes(frame: &RtSigFrame) -> &[u8] {
    // SAFETY: `RtSigFrame` is fully initialized POD with explicit padding fields.
    unsafe {
        slice::from_raw_parts(
            (frame as *const RtSigFrame).cast::<u8>(),
            size_of::<RtSigFrame>(),
        )
    }
}

fn frame_as_bytes_mut(frame: &mut RtSigFrame) -> &mut [u8] {
    // SAFETY: `RtSigFrame` is `#[repr(C, align(16))]` POD with all bit patterns valid.
    unsafe {
        slice::from_raw_parts_mut(
            (frame as *mut RtSigFrame).cast::<u8>(),
            size_of::<RtSigFrame>(),
        )
    }
}

fn write_fpsimd_context(reserved: &mut [u8; SIGCONTEXT_RESERVED_LEN], fpsimd: &FpSimdState) {
    write_fpsimd_bytes(
        reserved,
        &FpsimdRecord {
            fpsr: fpsimd.fpsr,
            fpcr: fpsimd.fpcr,
            vregs: fpsimd.q,
        },
    );
}

fn parse_fpsimd_context(
    reserved: &[u8; SIGCONTEXT_RESERVED_LEN],
    fallback: &FpSimdState,
) -> Result<FpSimdState> {
    match parse_fpsimd_bytes(reserved).map_err(|_| KernelError::Fault)? {
        Some(fp) => Ok(FpSimdState {
            q: fp.vregs,
            fpcr: fp.fpcr,
            fpsr: fp.fpsr,
            reserved: 0,
        }),
        None => Ok(*fallback),
    }
}

fn is_valid_user_pc(pc: u64) -> bool {
    let vdso_start = VDSO_BASE.value() as u64;
    let vdso_end = vdso_start + PAGE_SIZE as u64;
    is_valid_user_pc_with_bounds(pc, USER_VA_LIMIT, vdso_start, vdso_end)
}

fn is_valid_user_range(addr: usize, len: usize) -> bool {
    is_user_range(addr, len, USER_VA_LIMIT)
}

fn rollback_alt_stack(task: &crate::process::Task, prev: UA) {
    if prev.is_null() {
        return;
    }
    let mut signals = task.process.signals.lock_save_irq();
    if let Some(alt_stack) = signals.alt_stack.as_mut()
        && (prev == alt_stack.range().end_address() || alt_stack.range().contains_address(prev))
    {
        alt_stack.restore_alt_stack(prev);
    }
}

/// Delivers signal `id` to userspace handler `sa`, passing `siginfo_t` in `x1`
/// and `ucontext_t` in `x2` on the user stack or `sigaltstack`.
pub async fn do_signal(
    ctx: ProcessCtx,
    id: SigId,
    sa: UserspaceSigAction,
) -> Result<ExceptionState> {
    let task = ctx.task();
    let saved_state = *task.ctx.user();
    let old_sigmask = task.sig_mask.load();

    let fault_info = {
        let mut guard = task.last_fault_info.lock_save_irq();
        match *guard {
            Some((fault_sig, si_code, si_addr, word3)) if fault_sig == id => {
                *guard = None;
                Some((si_code, si_addr, word3))
            }
            _ => None,
        }
    };

    let (uc_stack, frame_va, alt_stack_prev_addr): (LinuxStackT, usize, UA) = {
        let mut signals = task.process.signals.lock_save_irq();

        let current_sp = saved_state.sp_el0 as usize;
        if let Some(alt_stack) = signals.alt_stack.as_mut() {
            let on_alt = alt_stack.contains_sp(current_sp);
            let stack_info = LinuxStackT {
                ss_sp: alt_stack.range().start_address().value() as u64,
                ss_flags: if on_alt { SS_ONSTACK } else { 0 },
                _pad: 0,
                ss_size: alt_stack.range().size() as u64,
            };

            if sa.flags.contains(SigActionFlags::SA_ONSTACK) && !on_alt {
                let alloc = alt_stack
                    .alloc_alt_stack::<RtSigFrame>()
                    .ok_or(KernelError::Fault)?;
                (stack_info, alloc.data_ptr.value(), alloc.old_ptr)
            } else {
                let sp = current_sp
                    .checked_sub(size_of::<RtSigFrame>())
                    .ok_or(KernelError::Fault)?
                    & !0xf;
                (stack_info, sp, UA::null())
            }
        } else {
            let stack_info = LinuxStackT {
                ss_sp: 0,
                ss_flags: SS_DISABLE,
                _pad: 0,
                ss_size: 0,
            };
            let sp = current_sp
                .checked_sub(size_of::<RtSigFrame>())
                .ok_or(KernelError::Fault)?
                & !0xf;
            (stack_info, sp, UA::null())
        }
    };

    if !is_valid_user_range(frame_va, size_of::<RtSigFrame>()) {
        rollback_alt_stack(task, alt_stack_prev_addr);
        return Err(KernelError::Fault);
    }

    // Compute handler signal mask: block `sa.mask` (and `id` itself unless `SA_NODEFER`).
    // Commit `sig_mask` and `SA_RESETHAND` only after copying the frame to userspace.
    let mut new_mask = old_sigmask.union(sa.mask);
    if !sa.flags.contains(SigActionFlags::SA_NODEFER) {
        new_mask.insert(id.into());
    }
    new_mask.remove(SigSet::UNMASKABLE_SIGNALS);

    let mut frame = boxed_zeroed_frame();
    frame.info.si_signo = id.user_id() as i32;
    let fault_address = if let Some((si_code, si_addr, word3)) = fault_info {
        frame.info.si_code = si_code;
        frame.info.field0 = si_addr;
        frame.info.field1 = word3;
        // `si_addr` for `SIGSYS` is the post-`svc` return PC, not a faulting VA.
        if id == SigId::SIGSYS { 0 } else { si_addr }
    } else {
        frame.info.si_code = 0; // SI_USER
        let pid = task.process.tgid.value() as u64;
        let uid: u32 = task.creds.lock_save_irq().uid().into();
        frame.info.field0 = pid | ((uid as u64) << 32);
        0
    };

    frame.uc.uc_stack = uc_stack;
    frame.uc.uc_sigmask[0] = old_sigmask.bits();
    frame.uc.uc_mcontext.fault_address = fault_address;
    frame.uc.uc_mcontext.regs = saved_state.x;
    frame.uc.uc_mcontext.sp = saved_state.sp_el0;
    frame.uc.uc_mcontext.pc = saved_state.elr_el1;
    frame.uc.uc_mcontext.pstate = saved_state.spsr_el1;
    write_fpsimd_context(&mut frame.uc.uc_mcontext.__reserved, &saved_state.fpsimd);
    frame.saved_tpid_el0 = saved_state.tpid_el0;
    frame.alt_stack_prev_addr = alt_stack_prev_addr;

    if let Err(err) = copy_to_user_slice(frame_as_bytes(&frame), UA::from_value(frame_va)).await {
        rollback_alt_stack(task, alt_stack_prev_addr);
        return Err(err);
    }

    task.sig_mask.store(new_mask);
    if sa.flags.contains(SigActionFlags::SA_RESETHAND) {
        task.process.signals.lock_save_irq().reset_to_default(id);
    }

    // Use the provided restorer trampoline, or the vDSO restorer if none.
    let restorer = sa
        .restorer
        .map(|x| x.value())
        .unwrap_or_else(|| VDSO_BASE.value());

    let mut new_state = saved_state;
    new_state.sp_el0 = frame_va as u64;
    new_state.elr_el1 = sa.action.value() as u64;
    new_state.spsr_el1 = saved_state.spsr_el1 & USER_PSTATE_MASK;
    new_state.x[30] = restorer as u64;
    new_state.x[0] = id.user_id();
    new_state.x[1] = frame_va as u64 + offset_of!(RtSigFrame, info) as u64;
    new_state.x[2] = frame_va as u64 + offset_of!(RtSigFrame, uc) as u64;

    Ok(new_state)
}

/// Restores the pre-signal (or handler-mutated) user register, FPSIMD, and
/// signal mask state on `SYS_rt_sigreturn` (nr 139 / `0x8b`).
pub async fn do_signal_return(ctx: ProcessCtx) -> Result<ExceptionState> {
    let task = ctx.task();
    let frame_va = task.ctx.user().sp_el0 as usize;

    if !is_valid_aligned_frame(frame_va, size_of::<RtSigFrame>(), USER_VA_LIMIT) {
        return Err(KernelError::Fault);
    }

    let mut sig_frame = boxed_zeroed_frame();
    copy_from_user_slice(UA::from_value(frame_va), frame_as_bytes_mut(&mut sig_frame)).await?;

    let mctx = &sig_frame.uc.uc_mcontext;

    if !is_valid_user_pc(mctx.pc) {
        return Err(KernelError::Fault);
    }
    if (mctx.sp as usize) >= USER_VA_LIMIT {
        return Err(KernelError::Fault);
    }
    // Fail closed on any attempt to escalate out of EL0t, switch to AArch32,
    // mask interrupts/debug exceptions, or set illegal/privileged state bits.
    let restored_spsr = validate_sigreturn_pstate(mctx.pstate).map_err(|_| KernelError::Fault)?;

    let restored_fpsimd = parse_fpsimd_context(&mctx.__reserved, &task.ctx.user().fpsimd)?;

    let mut restored_mask = SigSet::from_bits_truncate(sig_frame.uc.uc_sigmask[0]);
    restored_mask.remove(SigSet::UNMASKABLE_SIGNALS);
    task.sig_mask.store(restored_mask);

    rollback_alt_stack(task, sig_frame.alt_stack_prev_addr);

    Ok(ExceptionState {
        x: mctx.regs,
        elr_el1: mctx.pc,
        spsr_el1: restored_spsr,
        sp_el0: mctx.sp,
        tpid_el0: sig_frame.saved_tpid_el0,
        reserved: 0,
        fpsimd: restored_fpsimd,
    })
}
