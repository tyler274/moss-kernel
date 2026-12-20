//! Linux `ptrace(2)` kernel facade backed by the pure-safe
//! `#![forbid(unsafe_code)]` crate [`libkernel_ptrace`].

use super::{
    Task, Tid, find_task_by_tid,
    thread_group::{ThreadGroup, pid::PidT, wait::TraceTrap},
};
use crate::{
    arch::{Arch, ArchImpl},
    fs::syscalls::iov::IoVec,
    memory::uaccess::{copy_from_user, copy_to_user},
    process::thread_group::signal::SigId,
    sched::syscall_ctx::ProcessCtx,
};
use alloc::sync::Arc;
use bitflags::Flags;
use core::{
    future::poll_fn,
    sync::atomic::Ordering,
    task::{Poll, Waker},
};
use libkernel::{
    error::{KernelError, Result},
    memory::address::UA,
};
pub use libkernel_ptrace::{PTraceOptions, PtraceOperation, TracePoint};
use libkernel_ptrace::{PTraceStopState, signal_trap_status_mask, trace_point_status_mask};
use log::warn;

type GpRegs = <ArchImpl as Arch>::PTraceGpRegs;
type PTraceState = PTraceStopState<GpRegs, SigId>;

#[derive(Clone)]
pub struct PTrace {
    break_points: TracePoint,
    state: Option<PTraceState>,
    waker: Option<Waker>,
    tracer: Option<Arc<ThreadGroup>>,
    sysgood: bool,
}

impl PTrace {
    pub fn new() -> Self {
        Self {
            state: None,
            break_points: TracePoint::empty(),
            waker: None,
            tracer: None,
            sysgood: false,
        }
    }

    pub fn is_being_traced(&self) -> bool {
        self.state.is_some()
    }

    pub fn hit_trace_point(
        &mut self,
        point: TracePoint,
        regs: &<ArchImpl as Arch>::UserContext,
    ) -> bool {
        let should_stop = matches!(self.state, Some(PTraceStopState::Running))
            && self.break_points.contains(point);
        if should_stop {
            self.state = Some(PTraceStopState::TracePointHit {
                reg_set: regs.into(),
                hit_point: point,
            });
        }
        should_stop
    }

    #[inline]
    pub fn is_active(&self) -> bool {
        self.state.is_some()
    }

    fn calc_trace_point_mask(&self) -> i32 {
        match self.state {
            None | Some(PTraceStopState::Running) => 0,
            Some(PTraceStopState::SignalTrap { signal, .. }) => {
                signal_trap_status_mask(signal.is_stopping())
            }
            Some(PTraceStopState::TracePointHit { hit_point, .. }) => {
                trace_point_status_mask(hit_point, self.sysgood)
            }
        }
    }

    pub fn notify_tracer_of_trap(&self, task: &Arc<Task>) {
        let Some(trap_signal) = (match self.state {
            Some(PTraceStopState::TracePointHit { hit_point, .. }) => match hit_point {
                TracePoint::Exec => Some(SigId::SIGSTOP),
                _ => Some(SigId::SIGTRAP),
            },
            Some(PTraceStopState::SignalTrap { signal, .. }) => Some(signal),
            _ => None,
        }) else {
            warn!("notification of parent failed when in non-traced state");
            return;
        };

        if let Some(tracer) = self.tracer.as_ref() {
            tracer.child_notifiers.ptrace_notify(
                task.tid,
                TraceTrap::new(trap_signal, self.calc_trace_point_mask()),
            );
            tracer.queue_signal(SigId::SIGCHLD);
        }
    }

    pub fn set_waker(&mut self, waker: Waker) {
        self.waker = Some(waker);
    }

    pub fn trace_signal(&mut self, signal: SigId, regs: &<ArchImpl as Arch>::UserContext) -> bool {
        if signal == SigId::SIGKILL {
            return false;
        }
        let should_stop = matches!(self.state, Some(PTraceStopState::Running));
        if should_stop {
            self.state = Some(PTraceStopState::SignalTrap {
                reg_set: regs.into(),
                signal,
            });
        }
        should_stop
    }

    pub fn regset(&self) -> Option<GpRegs> {
        match self.state.as_ref()? {
            PTraceStopState::Running => None,
            PTraceStopState::TracePointHit { reg_set, .. }
            | PTraceStopState::SignalTrap { reg_set, .. } => Some(*reg_set),
        }
    }

    pub fn is_stopped(&self) -> bool {
        self.regset().is_some()
    }
}

pub fn check_ptrace_or_vm_access(
    caller: &Task,
    target: &Task,
    mode: libkernel_security::ptrace::PtraceMode,
) -> Result<()> {
    if caller.process.tgid == target.process.tgid {
        return Ok(());
    }
    let caller_part = caller.partition_handle.lock_save_irq().id.raw();
    let target_part = target.partition_handle.lock_save_irq().id.raw();
    let caller_snap = caller
        .creds
        .lock_save_irq()
        .snapshot_for_security(caller_part);
    let target_snap = target
        .creds
        .lock_save_irq()
        .snapshot_for_security(target_part);
    let dumpable = libkernel_security::ptrace::DumpableState::from_raw(
        target.dumpable.load(Ordering::Acquire) as u32,
    )
    .unwrap_or(libkernel_security::ptrace::DumpableState::NotDumpable);
    libkernel_security::ptrace::can_ptrace_or_vm_access(&caller_snap, &target_snap, dumpable, mode)
        .map_err(|_| KernelError::NotPermitted)
}

pub async fn ptrace_stop(ctx: &ProcessCtx, point: TracePoint) -> bool {
    let task_sh = ctx.shared();
    if !task_sh.ptrace_active.load(Ordering::Acquire) {
        return false;
    }
    let mut notified = false;
    poll_fn(|cx| {
        let mut ptrace = task_sh.ptrace.lock_save_irq();
        if !notified {
            if !ptrace.hit_trace_point(point, ctx.task().ctx.user()) {
                return Poll::Ready(false);
            }
            notified = true;
            ptrace.set_waker(cx.waker().clone());
            ptrace.notify_tracer_of_trap(task_sh);
            Poll::Pending
        } else if matches!(ptrace.state, Some(PTraceStopState::Running)) {
            Poll::Ready(true)
        } else {
            ptrace.set_waker(cx.waker().clone());
            Poll::Pending
        }
    })
    .await
}

pub async fn sys_ptrace(ctx: &ProcessCtx, op: i32, pid: PidT, addr: UA, data: UA) -> Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    let op = PtraceOperation::from_raw(op).ok_or(KernelError::InvalidValue)?;

    if op == PtraceOperation::TraceMe {
        let current_task = ctx.shared();
        let mut ptrace = current_task.ptrace.lock_save_irq();
        ptrace.state = Some(PTraceStopState::Running);
        current_task.ptrace_active.store(true, Ordering::Release);
        ptrace.tracer = current_task
            .process
            .parent
            .lock_save_irq()
            .as_ref()
            .and_then(|x| x.upgrade());
        ptrace.break_points = TracePoint::Exec;
        return Ok(0);
    }

    let target_task = find_task_by_tid(Tid::from_pid_t(pid)).ok_or(KernelError::NoProcess)?;
    check_ptrace_or_vm_access(
        ctx.shared(),
        &target_task,
        libkernel_security::ptrace::PtraceMode::Attach,
    )?;

    match op {
        PtraceOperation::TraceMe => unreachable!(),
        PtraceOperation::Attach => {
            let mut ptrace = target_task.ptrace.lock_save_irq();
            ptrace.state = Some(PTraceStopState::Running);
            ptrace.tracer = Some(ctx.shared().process.clone());
            target_task.ptrace_active.store(true, Ordering::Release);
            Ok(0)
        }
        PtraceOperation::Detach => {
            let mut ptrace = target_task.ptrace.lock_save_irq();
            ptrace.state = None;
            ptrace.tracer = None;
            target_task.ptrace_active.store(false, Ordering::Release);
            if let Some(waker) = ptrace.waker.take() {
                waker.wake();
            }
            Ok(0)
        }
        PtraceOperation::GetRegSet => {
            let regs = target_task.ptrace.lock_save_irq().regset();
            if addr.value() != 1 {
                return Err(KernelError::InvalidValue);
            }
            let user_iov = data.cast::<IoVec>();
            let mut iov = copy_from_user(user_iov).await?;
            if iov.iov_len < size_of::<GpRegs>() {
                return Err(KernelError::InvalidValue);
            }
            if let Some(regs) = regs {
                copy_to_user(iov.iov_base.cast::<GpRegs>(), regs).await?;
                iov.iov_len = size_of::<GpRegs>();
                copy_to_user(user_iov, iov).await?;
                Ok(0)
            } else {
                Err(KernelError::NoProcess)
            }
        }
        PtraceOperation::SetOptions => {
            let opts = PTraceOptions::from_bits_truncate(data.value());
            let mut ptrace = target_task.ptrace.lock_save_irq();
            ptrace.break_points.clear();
            ptrace.sysgood = false;
            for opt in opts.iter() {
                match opt {
                    PTraceOptions::PTRACE_O_TRACESYSGOOD => ptrace.sysgood = true,
                    PTraceOptions::PTRACE_O_EXITKILL => todo!(),
                    PTraceOptions::PTRACE_O_TRACECLONE => {
                        ptrace.break_points.insert(TracePoint::Clone);
                    }
                    PTraceOptions::PTRACE_O_TRACEEXIT => {
                        ptrace.break_points.insert(TracePoint::Exit);
                    }
                    PTraceOptions::PTRACE_O_TRACEFORK | PTraceOptions::PTRACE_O_TRACEVFORK => {
                        ptrace.break_points.insert(TracePoint::Fork);
                    }
                    PTraceOptions::PTRACE_O_TRACEEXEC => {
                        ptrace.break_points.insert(TracePoint::Exec);
                    }
                    _ => todo!(),
                }
            }
            Ok(0)
        }
        PtraceOperation::Cont => {
            let mut ptrace = target_task.ptrace.lock_save_irq();
            ptrace.state = Some(PTraceStopState::Running);
            target_task.ptrace_active.store(true, Ordering::Release);
            ptrace
                .break_points
                .remove(TracePoint::SyscallEntry | TracePoint::SyscallExit);
            if let Some(waker) = ptrace.waker.take() {
                waker.wake();
            }
            Ok(0)
        }
        PtraceOperation::Syscall => {
            let mut ptrace = target_task.ptrace.lock_save_irq();
            ptrace.state = Some(PTraceStopState::Running);
            target_task.ptrace_active.store(true, Ordering::Release);
            ptrace
                .break_points
                .insert(TracePoint::SyscallEntry | TracePoint::SyscallExit);
            if let Some(waker) = ptrace.waker.take() {
                waker.wake();
            }
            Ok(0)
        }
        PtraceOperation::GetSyscallUserDispatchConfig => {
            use libkernel_security::sud::{PtraceSudConfig, SudConfig};
            if addr.value() != size_of::<PtraceSudConfig>() {
                return Err(KernelError::InvalidValue);
            }
            if !target_task.ptrace.lock_save_irq().is_stopped() {
                return Err(KernelError::NoProcess);
            }
            let cfg = SudConfig::ptrace_config_of(target_task.sud());
            copy_to_user(
                data.cast::<[u64; 4]>(),
                [cfg.mode, cfg.selector, cfg.offset, cfg.len],
            )
            .await?;
            Ok(0)
        }
        PtraceOperation::SetSyscallUserDispatchConfig => {
            use libkernel_security::sud::{PtraceSudConfig, SudConfig};
            if addr.value() != size_of::<PtraceSudConfig>() {
                return Err(KernelError::InvalidValue);
            }
            if !target_task.ptrace.lock_save_irq().is_stopped() {
                return Err(KernelError::NoProcess);
            }
            let [mode, selector, offset, len] = copy_from_user(data.cast::<[u64; 4]>()).await?;
            let parsed = SudConfig::from_ptrace_config(PtraceSudConfig {
                mode,
                selector,
                offset,
                len,
            })
            .map_err(crate::memory::uaccess::map_sec_err)?;
            if !target_task.ptrace.lock_save_irq().is_stopped() {
                return Err(KernelError::NoProcess);
            }
            target_task.set_sud(parsed);
            Ok(0)
        }
        _ => Err(KernelError::InvalidValue),
    }
}
