use crate::arch::{Arch, ArchImpl};
use crate::memory::uaccess::{
    UserCopyable, copy_from_user, copy_from_user_slice, copy_to_user, copy_to_user_slice,
};
use crate::process::thread_group::pid::PidT;
use crate::process::{Tid, find_task_by_tid};
use crate::sched::sched_task::CPU_MASK_SIZE;
use crate::sched::syscall_ctx::ProcessCtx;
use crate::sched::{current_work, request_yield};
use core::sync::atomic::Ordering;
use libkernel::error::{KernelError, Result};
use libkernel::memory::address::{TUA, UA};

/// Linux scheduling policy constants (`<linux/sched.h>`).
pub const SCHED_OTHER: i32 = 0;
pub const SCHED_FIFO: i32 = 1;
pub const SCHED_RR: i32 = 2;
pub const SCHED_BATCH: i32 = 3;
pub const SCHED_IDLE: i32 = 5;
const SCHED_RESET_ON_FORK: i32 = 0x4000_0000;

/// Linux `struct sched_param`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SchedParam {
    pub sched_priority: i32,
}

unsafe impl UserCopyable for SchedParam {}

fn resolve_target_task(pid: PidT) -> Result<alloc::sync::Arc<crate::sched::sched_task::Work>> {
    if pid < 0 {
        return Err(KernelError::InvalidValue);
    }
    if pid == 0 {
        Ok(current_work())
    } else {
        find_task_by_tid(Tid::from_pid_t(pid)).ok_or(KernelError::NoProcess)
    }
}

fn validate_policy_priority(policy: i32, priority: i32) -> Result<u8> {
    match policy {
        SCHED_OTHER | SCHED_BATCH | SCHED_IDLE => {
            if priority != 0 {
                return Err(KernelError::InvalidValue);
            }
            Ok(0)
        }
        SCHED_FIFO | SCHED_RR => {
            if !(1..=99).contains(&priority) {
                return Err(KernelError::InvalidValue);
            }
            Ok(priority as u8)
        }
        _ => Err(KernelError::InvalidValue),
    }
}

pub fn sys_sched_get_priority_max(policy: i32) -> Result<usize> {
    match policy {
        SCHED_OTHER | SCHED_BATCH | SCHED_IDLE => Ok(0),
        SCHED_FIFO | SCHED_RR => Ok(99),
        _ => Err(KernelError::InvalidValue),
    }
}

pub fn sys_sched_get_priority_min(policy: i32) -> Result<usize> {
    match policy {
        SCHED_OTHER | SCHED_BATCH | SCHED_IDLE => Ok(0),
        SCHED_FIFO | SCHED_RR => Ok(1),
        _ => Err(KernelError::InvalidValue),
    }
}

pub fn sys_sched_getscheduler(pid: PidT) -> Result<usize> {
    let task = resolve_target_task(pid)?;
    Ok(task.sched_policy.load(Ordering::Acquire) as usize)
}

pub async fn sys_sched_setscheduler(
    _ctx: &ProcessCtx,
    pid: PidT,
    policy: i32,
    param_ptr: TUA<SchedParam>,
) -> Result<usize> {
    if param_ptr.is_null() {
        return Err(KernelError::InvalidValue);
    }
    let param = copy_from_user(param_ptr).await?;
    let base_policy = policy & !SCHED_RESET_ON_FORK;
    let rt_prio = validate_policy_priority(base_policy, param.sched_priority)?;
    let task = resolve_target_task(pid)?;
    task.sched_policy
        .store(base_policy as u8, Ordering::Release);
    task.rt_priority.store(rt_prio, Ordering::Release);
    Ok(0)
}

pub async fn sys_sched_getparam(
    _ctx: &ProcessCtx,
    pid: PidT,
    param_ptr: TUA<SchedParam>,
) -> Result<usize> {
    if param_ptr.is_null() {
        return Err(KernelError::InvalidValue);
    }
    let task = resolve_target_task(pid)?;
    let param = SchedParam {
        sched_priority: task.rt_priority.load(Ordering::Acquire) as i32,
    };
    copy_to_user(param_ptr, param).await?;
    Ok(0)
}

pub async fn sys_sched_setparam(
    _ctx: &ProcessCtx,
    pid: PidT,
    param_ptr: TUA<SchedParam>,
) -> Result<usize> {
    if param_ptr.is_null() {
        return Err(KernelError::InvalidValue);
    }
    let param = copy_from_user(param_ptr).await?;
    let task = resolve_target_task(pid)?;
    let policy = task.sched_policy.load(Ordering::Acquire) as i32;
    let rt_prio = validate_policy_priority(policy, param.sched_priority)?;
    task.rt_priority.store(rt_prio, Ordering::Release);
    Ok(0)
}

pub fn sys_sched_yield() -> libkernel::error::Result<usize> {
    // The dispatcher is still polling this task's syscall future. Switching
    // here would leave its ProcessCtx pointing at the previous task.
    request_yield();
    Ok(0)
}

pub async fn sys_sched_getaffinity(
    _ctx: &ProcessCtx,
    pid: PidT,
    size: usize,
    mask: UA,
) -> libkernel::error::Result<usize> {
    let cpu_mask = if pid == 0 {
        crate::sched::current_cpu_mask().unwrap_or_else(|| {
            let task = current_work();
            let sched_data = task.sched_data.lock_save_irq();
            sched_data
                .as_ref()
                .map(|data| data.cpu_mask)
                .unwrap_or([u8::MAX; CPU_MASK_SIZE])
        })
    } else {
        let task = resolve_target_task(pid)?;
        let sched_data = task.sched_data.lock_save_irq();
        sched_data
            .as_ref()
            .map(|data| data.cpu_mask)
            .unwrap_or([u8::MAX; CPU_MASK_SIZE])
    };
    let copy_len = core::cmp::min(CPU_MASK_SIZE, size);
    copy_to_user_slice(&cpu_mask[..copy_len], mask).await?;
    Ok(copy_len)
}

pub async fn sys_sched_setaffinity(
    _ctx: &ProcessCtx,
    pid: PidT,
    size: usize,
    mask: UA,
) -> libkernel::error::Result<usize> {
    if size == 0 {
        return Err(KernelError::InvalidValue);
    }
    let copy_len = core::cmp::min(size, CPU_MASK_SIZE);
    let mut cpu_set = [0u8; CPU_MASK_SIZE];
    copy_from_user_slice(mask, &mut cpu_set[..copy_len]).await?;

    // Check if this turns off all CPUs, which is not allowed.
    let mut any_true = false;
    for i in 0..ArchImpl::cpu_count() {
        let byte_index = i / 8;
        let bit_index = i % 8;
        if (cpu_set[byte_index] & (1 << bit_index)) != 0 {
            any_true = true;
            break;
        }
    }
    if !any_true {
        return Err(KernelError::InvalidValue);
    }

    if pid == 0 {
        if !crate::sched::set_current_cpu_mask(cpu_set) {
            let task = current_work();
            let mut sched_data = task.sched_data.lock_save_irq();
            if let Some(sd) = sched_data.as_mut() {
                sd.cpu_mask = cpu_set;
            }
        }
    } else {
        let task = resolve_target_task(pid)?;
        let mut sched_data = task.sched_data.lock_save_irq();
        if let Some(sd) = sched_data.as_mut() {
            sd.cpu_mask = cpu_set;
        }
    }
    Ok(0)
}
