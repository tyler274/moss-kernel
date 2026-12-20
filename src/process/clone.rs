use super::owned::OwnedTask;
use super::ptrace::{PTrace, TracePoint, ptrace_stop};
use super::{ITimers, Tid, VmHandle};
use super::{
    ctx::Context,
    thread_group::signal::{AtomicSigSet, SigSet},
};
use crate::memory::uaccess::copy_to_user;
use crate::sched::sched_task::Work;
use crate::sched::syscall_ctx::ProcessCtx;
use crate::{
    arch::UserContextOps,
    process::{TASK_LIST, Task},
    sched::{self},
    sync::SpinLock,
};
use alloc::boxed::Box;
use bitflags::bitflags;
use core::sync::atomic::AtomicUsize;
use libkernel::memory::address::TUA;
use libkernel::{
    error::{KernelError, Result},
    memory::address::UA,
    sync::waker_set::WakerSet,
};
use ringbuf::Arc;

pub static NUM_FORKS: AtomicUsize = AtomicUsize::new(0);

bitflags! {
    #[derive(Debug)]
    pub struct CloneFlags: u32 {
        const CLONE_VM = 0x100;
        const CLONE_FS = 0x200;
        const CLONE_FILES = 0x400;
        const CLONE_SIGHAND = 0x800;
        const CLONE_PIDFD = 0x1000;
        const CLONE_PTRACE = 0x2000;
        const CLONE_VFORK = 0x4000;
        const CLONE_PARENT = 0x8000;
        const CLONE_THREAD = 0x10000;
        const CLONE_NEWNS = 0x20000;
        const CLONE_SYSVSEM = 0x40000;
        const CLONE_SETTLS = 0x80000;
        const CLONE_PARENT_SETTID = 0x100000;
        const CLONE_CHILD_CLEARTID = 0x200000;
        const CLONE_DETACHED = 0x400000;
        const CLONE_UNTRACED = 0x800000;
        const CLONE_CHILD_SETTID = 0x01000000;
        const CLONE_NEWCGROUP = 0x02000000;
        const CLONE_NEWUTS = 0x04000000;
        const CLONE_NEWIPC = 0x08000000;
        const CLONE_NEWUSER = 0x10000000;
        const CLONE_NEWPID = 0x20000000;
        const CLONE_NEWNET = 0x40000000;
        const CLONE_IO = 0x80000000;
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
const fn is_valid_clone_tls(tls: usize) -> bool {
    crate::arch::x86_64::tls::is_valid_tls_base(tls)
}

#[cfg(not(target_arch = "x86_64"))]
#[inline]
const fn is_valid_clone_tls(_tls: usize) -> bool {
    true
}

pub async fn sys_clone(
    ctx: &ProcessCtx,
    flags: u32,
    newsp: UA,
    parent_tidptr: TUA<u32>,
    child_tidptr: TUA<u32>,
    tls: usize,
) -> Result<usize> {
    let flags = CloneFlags::from_bits_truncate(flags);

    if flags.contains(CloneFlags::CLONE_PIDFD) && flags.contains(CloneFlags::CLONE_PARENT_SETTID) {
        return Err(KernelError::InvalidValue);
    }

    if flags.contains(CloneFlags::CLONE_SETTLS) && !is_valid_clone_tls(tls) {
        return Err(KernelError::InvalidValue);
    }

    let trace_point = if flags.contains(CloneFlags::CLONE_THREAD) {
        TracePoint::Clone
    } else {
        TracePoint::Fork
    };

    // TODO: differentiate between `TracePoint::Fork`, `TracePoint::Clone` and
    // `TracePoint::VFork`.
    let should_trace_new_tsk = ptrace_stop(ctx, trace_point).await;

    let new_task = {
        let tid = Tid::next_tid();

        let current_task = ctx.task();

        let mut user_ctx = *current_task.ctx.user();

        // The child returns `0` from clone/fork.
        user_ctx.set_return_value(0);

        if flags.contains(CloneFlags::CLONE_SETTLS) {
            user_ctx.set_tls(tls);
        }

        // Per Linux clone(2), a non-null `newsp` sets the child's stack pointer
        // for any clone mode (including `CLONE_VM | CLONE_VFORK` used by glibc
        // `posix_spawn`), not only `CLONE_THREAD`.
        if !newsp.is_null() {
            user_ctx.set_stack_pointer(newsp.value());
        }

        let tg = if flags.contains(CloneFlags::CLONE_THREAD) {
            if !flags.contains(CloneFlags::CLONE_SIGHAND | CloneFlags::CLONE_VM) {
                // CLONE_THREAD requires both CLONE_SIGHAND and CLONE_VM to be
                // set.
                return Err(KernelError::InvalidValue);
            }

            // A new task within this thread group.
            current_task.process.clone()
        } else {
            let tgid_parent = if flags.contains(CloneFlags::CLONE_PARENT) {
                // Use the parent's parent as the new parent.
                current_task
                    .process
                    .parent
                    .lock_save_irq()
                    .clone()
                    .and_then(|p| p.upgrade())
                    // We cannot call CLONE_PARENT on the init process (which
                    // should be the only process which doesn't have a parent).
                    .ok_or(KernelError::InvalidValue)?
            } else {
                current_task.process.clone()
            };

            tgid_parent.new_child(flags.contains(CloneFlags::CLONE_SIGHAND), tid)
        };

        let vm = if flags.contains(CloneFlags::CLONE_VM) {
            if flags.contains(CloneFlags::CLONE_THREAD) {
                current_task.vm.clone()
            } else {
                Arc::new(VmHandle::from_shared(current_task.vm.shared_vm()))
            }
        } else {
            let proc_vm = current_task.vm.shared_vm();
            Arc::new(VmHandle::new(proc_vm.lock_save_irq().clone_as_cow()?))
        };

        let files = if flags.contains(CloneFlags::CLONE_FILES) {
            current_task.fd_table.clone()
        } else {
            Arc::new(SpinLock::new(current_task.fd_table.lock_save_irq().clone()))
        };

        let cwd = if flags.contains(CloneFlags::CLONE_FS) {
            current_task.cwd.clone()
        } else {
            Arc::new(SpinLock::new(current_task.cwd.lock_save_irq().clone()))
        };

        let root = if flags.contains(CloneFlags::CLONE_FS) {
            current_task.root.clone()
        } else {
            Arc::new(SpinLock::new(current_task.root.lock_save_irq().clone()))
        };

        let ptrace = if flags.contains(CloneFlags::CLONE_PTRACE) || should_trace_new_tsk {
            current_task.ptrace.lock_save_irq().clone()
        } else {
            PTrace::new()
        };
        let ptrace_is_active = ptrace.is_active();

        let creds = current_task.creds.lock_save_irq().clone();

        let new_sigmask = AtomicSigSet::new(current_task.sig_mask.load());

        let initial_signals = if should_trace_new_tsk {
            // When we want to trace a new task through one of
            // PTRACE_O_TRACE{FORK,VFORK,CLONE}, stop the child as soon as
            // it is created.
            AtomicSigSet::new(SigSet::SIGSTOP)
        } else {
            AtomicSigSet::empty()
        };

        OwnedTask {
            ctx: Context::from_user_ctx(user_ctx),
            priority: current_task.priority,
            robust_list: None,
            child_tid_ptr: if !child_tidptr.is_null() {
                Some(child_tidptr)
            } else {
                None
            },
            t_shared: Arc::new(Task {
                tid,
                comm: Arc::new(SpinLock::new(*current_task.comm.lock_save_irq())),
                process: tg,
                vm,
                fd_table: files,
                cwd,
                root,
                i_timers: SpinLock::new(ITimers::default()),
                creds: SpinLock::new(creds),
                ptrace: SpinLock::new(ptrace),
                ptrace_active: core::sync::atomic::AtomicBool::new(ptrace_is_active),
                sig_mask: new_sigmask,
                pending_signals: initial_signals,
                signal_notifier: SpinLock::new(WakerSet::new()),
                last_fault_info: SpinLock::new(None),
                landlock: SpinLock::new(current_task.landlock.lock_save_irq().clone()),
                no_new_privs: core::sync::atomic::AtomicBool::new(
                    current_task
                        .no_new_privs
                        .load(core::sync::atomic::Ordering::Acquire),
                ),
                utime: AtomicUsize::new(0),
                stime: AtomicUsize::new(0),
                last_account: AtomicUsize::new(0),
                sched_policy: core::sync::atomic::AtomicU8::new(
                    current_task
                        .sched_policy
                        .load(core::sync::atomic::Ordering::Acquire),
                ),
                rt_priority: core::sync::atomic::AtomicU8::new(
                    current_task
                        .rt_priority
                        .load(core::sync::atomic::Ordering::Acquire),
                ),
                pi_boost_priority: core::sync::atomic::AtomicU8::new(0),
                deadline_params: SpinLock::new(None),
                robust_list: SpinLock::new(None),
                seccomp_mode: core::sync::atomic::AtomicU8::new(
                    current_task
                        .seccomp_mode
                        .load(core::sync::atomic::Ordering::Acquire),
                ),
                seccomp_filters: SpinLock::new(
                    current_task.seccomp_filters.lock_save_irq().clone(),
                ),
                uts_hostname: SpinLock::new(current_task.uts_hostname.lock_save_irq().clone()),
                uts_is_private: core::sync::atomic::AtomicBool::new(
                    current_task
                        .uts_is_private
                        .load(core::sync::atomic::Ordering::Acquire),
                ),
                in_user_ns: core::sync::atomic::AtomicBool::new(
                    current_task
                        .in_user_ns
                        .load(core::sync::atomic::Ordering::Acquire),
                ),
                partition_handle: SpinLock::new(
                    current_task.partition_handle.lock_save_irq().clone(),
                ),
                qos_packed: core::sync::atomic::AtomicU32::new(
                    current_task
                        .qos_packed
                        .load(core::sync::atomic::Ordering::Acquire),
                ),
                fault_recovery: SpinLock::new(super::partition::TaskFaultRecovery::default()),
                mount_ns: SpinLock::new(current_task.mount_ns.lock_save_irq().clone()),
                user_ns: SpinLock::new(current_task.user_ns.lock_save_irq().clone()),
                dumpable: core::sync::atomic::AtomicU8::new(
                    current_task
                        .dumpable
                        .load(core::sync::atomic::Ordering::Acquire),
                ),
                sud_armed: core::sync::atomic::AtomicBool::new(false),
                sud: SpinLock::new(None),
            }),
            in_syscall: false,
        }
    };

    if flags.contains(CloneFlags::CLONE_VFORK) {
        new_task.process.start_vfork();
    }

    let desc = new_task.descriptor();
    let work = Work::new(Box::new(new_task));
    let vfork_process = flags
        .contains(CloneFlags::CLONE_VFORK)
        .then(|| work.process.clone());

    TASK_LIST
        .lock_save_irq()
        .insert(desc.tid(), Arc::downgrade(&work));

    work.process
        .tasks
        .lock_save_irq()
        .insert(desc.tid, Arc::downgrade(&work));

    sched::insert_work_cross_cpu(work);

    NUM_FORKS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);

    // Honour CLONE_PIDFD and CLONE_*SETTID semantics for the parent and child.
    if flags.contains(CloneFlags::CLONE_PIDFD) && !parent_tidptr.is_null() {
        let pidfd_file = crate::process::pidfd::PidFile::new_open_file(
            desc.tid,
            crate::process::pidfd::PidfdFlags::empty(),
        );
        let pidfd = ctx
            .shared()
            .fd_table
            .lock_save_irq()
            .insert_with_flags(pidfd_file, crate::process::fd_table::FdFlags::CLOEXEC)?;
        copy_to_user(parent_tidptr, pidfd.as_raw() as u32).await?;
    } else if flags.contains(CloneFlags::CLONE_PARENT_SETTID) && !parent_tidptr.is_null() {
        copy_to_user(parent_tidptr, desc.tid.value()).await?;
    }
    if flags.contains(CloneFlags::CLONE_CHILD_SETTID) && !child_tidptr.is_null() {
        copy_to_user(child_tidptr, desc.tid.value()).await?;
    }

    if let Some(vfork_process) = vfork_process {
        vfork_process.wait_for_vfork_release().await;
    }

    Ok(desc.tid.value() as _)
}
