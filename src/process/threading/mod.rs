use core::ffi::c_long;
use core::mem::size_of;

use crate::{
    memory::uaccess::copy_to_user,
    process::{Tid, find_task_by_tid, thread_group::pid::PidT},
    sched::syscall_ctx::ProcessCtx,
};
use libkernel::{
    error::{KernelError, Result},
    memory::address::TUA,
};

pub mod futex;

pub fn sys_set_tid_address(ctx: &mut ProcessCtx, tidptr: TUA<u32>) -> Result<usize> {
    let task = ctx.task_mut();

    task.child_tid_ptr = Some(tidptr);

    Ok(task.tid.value() as _)
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RobustList {
    next: TUA<RobustList>,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RobustListHead {
    list: RobustList,
    futex_offset: c_long,
    list_op_pending: RobustList,
}

pub async fn sys_set_robust_list(
    ctx: &mut ProcessCtx,
    head: TUA<RobustListHead>,
    len: usize,
) -> Result<usize> {
    if core::hint::unlikely(len != size_of::<RobustListHead>()) {
        return Err(KernelError::InvalidValue);
    }

    let task = ctx.task_mut();
    task.robust_list.replace(head);
    *task.t_shared.robust_list.lock_save_irq() = Some(head.value() as u64);

    Ok(0)
}

pub async fn sys_get_robust_list(
    ctx: &ProcessCtx,
    pid: PidT,
    head_ptr: TUA<u64>,
    len_ptr: TUA<usize>,
) -> Result<usize> {
    if pid < 0 {
        return Err(KernelError::InvalidValue);
    }

    let target = if pid == 0 {
        ctx.shared().clone()
    } else {
        find_task_by_tid(Tid::from_pid_t(pid))
            .ok_or(KernelError::NoProcess)?
            .task
            .t_shared
            .clone()
    };

    let head = target.robust_list.lock_save_irq().unwrap_or(0);
    copy_to_user(head_ptr, head).await?;
    copy_to_user(len_ptr, size_of::<RobustListHead>()).await?;
    Ok(0)
}
