use super::vdso::VDSO_BASE;
use crate::{
    arch::arm64::exceptions::ExceptionState,
    memory::uaccess::{UserCopyable, copy_from_user, copy_to_user},
    process::thread_group::signal::{
        SigId, ksigaction::UserspaceSigAction, sigaction::SigActionFlags,
    },
    sched::syscall_ctx::ProcessCtx,
};
use core::mem::{offset_of, size_of};
use libkernel::{
    error::Result,
    memory::{
        PAGE_SIZE,
        address::{TUA, UA},
    },
};

/// Linux 64-bit `siginfo_t` (128 bytes).
///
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

impl LinuxSigInfo {
    const fn zeroed() -> Self {
        Self {
            si_signo: 0,
            si_errno: 0,
            si_code: 0,
            _pad0: 0,
            field0: 0,
            field1: 0,
            _rest: [0; 96],
        }
    }
}

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct RtSigFrame {
    info: LinuxSigInfo,
    uctx: ExceptionState,
    alt_stack_prev_addr: UA,
    // Keep SP 16-byte aligned on alternate stacks too, with initialized
    // bytes rather than implicit padding in the frame copied to userspace.
    reserved: u64,
}

const _: () = {
    assert!(size_of::<LinuxSigInfo>() == 128);
    assert!(offset_of!(LinuxSigInfo, si_signo) == 0);
    assert!(offset_of!(LinuxSigInfo, si_errno) == 4);
    assert!(offset_of!(LinuxSigInfo, si_code) == 8);
    assert!(offset_of!(LinuxSigInfo, field0) == 16);
    assert!(offset_of!(LinuxSigInfo, field1) == 24);
    assert!(offset_of!(RtSigFrame, info) == 0);
    assert!(size_of::<RtSigFrame>().is_multiple_of(16));
};

// SAFETY: The signal frame that's copied to user-space only contains
// information regarding this task's context and is made up of PoDs.
unsafe impl UserCopyable for RtSigFrame {}
// SAFETY: `LinuxSigInfo` is `#[repr(C)]` POD with no uninitialized padding
// beyond the explicit `_pad0` and `_rest` fields, which are always zeroed.
unsafe impl UserCopyable for LinuxSigInfo {}

pub async fn do_signal(
    ctx: ProcessCtx,
    id: SigId,
    sa: UserspaceSigAction,
) -> Result<ExceptionState> {
    let task = ctx.task();
    let saved_state = *task.ctx.user();
    let mut new_state = saved_state;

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

    let mut info = LinuxSigInfo::zeroed();
    info.si_signo = id.user_id() as i32;
    if let Some((si_code, si_addr, word3)) = fault_info {
        info.si_code = si_code;
        info.field0 = si_addr;
        info.field1 = word3;
    } else {
        info.si_code = 0; // SI_USER
        let pid = task.process.tgid.value() as u64;
        let uid: u32 = task.creds.lock_save_irq().uid().into();
        info.field0 = pid | ((uid as u64) << 32);
    }

    let mut signal = task.process.signals.lock_save_irq();
    let mut frame = RtSigFrame {
        info,
        uctx: saved_state,
        alt_stack_prev_addr: UA::null(),
        reserved: 0,
    };

    // Use the provided restorer trampoline, or the one provided by the VDSO if
    // not.
    let restorer = sa
        .restorer
        .map(|x| x.value())
        .unwrap_or_else(|| VDSO_BASE.value());

    let addr: TUA<RtSigFrame> = if sa.flags.contains(SigActionFlags::SA_ONSTACK)
        && let Some(alt_stack) = signal.alt_stack.as_mut()
        && let Some(alloc) = alt_stack.alloc_alt_stack::<RtSigFrame>()
    {
        frame.alt_stack_prev_addr = alloc.old_ptr;
        alloc.data_ptr.cast()
    } else {
        TUA::from_value(new_state.sp_el0 as _)
            .sub_objs(1)
            .align(PAGE_SIZE)
    };

    drop(signal);

    copy_to_user(addr, frame).await?;

    new_state.sp_el0 = addr.value() as _;
    new_state.elr_el1 = sa.action.value() as _;
    new_state.x[30] = restorer as _;
    new_state.x[0] = id.user_id();
    new_state.x[1] = addr.value() as u64 + offset_of!(RtSigFrame, info) as u64;
    new_state.x[2] = addr.value() as u64 + offset_of!(RtSigFrame, uctx) as u64;

    Ok(new_state)
}

pub async fn do_signal_return(ctx: ProcessCtx) -> Result<ExceptionState> {
    let task = ctx.task();

    let sig_frame_addr: TUA<RtSigFrame> = TUA::from_value(task.ctx.user().sp_el0 as _);

    let sig_frame = copy_from_user(sig_frame_addr).await?;

    if !sig_frame.alt_stack_prev_addr.is_null() {
        task.process
            .signals
            .lock_save_irq()
            .alt_stack
            .as_mut()
            .expect("Alt stack disappeared during use")
            .restore_alt_stack(sig_frame.alt_stack_prev_addr);
    }

    Ok(sig_frame.uctx)
}
