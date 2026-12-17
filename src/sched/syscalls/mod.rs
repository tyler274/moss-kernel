use crate::arch::{Arch, ArchImpl};
use crate::memory::uaccess::{
    UserCopyable, copy_from_user, copy_from_user_slice, copy_to_user, copy_to_user_slice,
};
use crate::process::thread_group::pid::PidT;
use crate::process::{DeadlineState, TASK_LIST, Tid, find_task_by_tid};
use crate::sched::sched_task::CPU_MASK_SIZE;
use crate::sched::syscall_ctx::ProcessCtx;
use crate::sched::{current_work, request_yield};
use core::sync::atomic::Ordering;
use core::time::Duration;
use libkernel::error::{KernelError, Result};
use libkernel::memory::address::{TUA, UA};

/// Linux scheduling policy constants (`<linux/sched.h>`).
pub const SCHED_OTHER: i32 = 0;
pub const SCHED_FIFO: i32 = 1;
pub const SCHED_RR: i32 = 2;
pub const SCHED_BATCH: i32 = 3;
pub const SCHED_IDLE: i32 = 5;
pub const SCHED_DEADLINE: i32 = 6;
const SCHED_RESET_ON_FORK: i32 = 0x4000_0000;
const SCHED_FLAG_RESET_ON_FORK: u64 = 0x01;
const SCHED_ATTR_SIZE_VER0: u32 = 48;

/// Linux `struct sched_attr` (`VER0`, 48 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SchedAttr {
    pub size: u32,
    pub sched_policy: u32,
    pub sched_flags: u64,
    pub sched_nice: i32,
    pub sched_priority: u32,
    pub sched_runtime: u64,
    pub sched_deadline: u64,
    pub sched_period: u64,
}

unsafe impl UserCopyable for SchedAttr {}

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
    *task.deadline_params.lock_save_irq() = None;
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
    if policy == SCHED_DEADLINE {
        return Err(KernelError::InvalidValue);
    }
    let rt_prio = validate_policy_priority(policy, param.sched_priority)?;
    task.rt_priority.store(rt_prio, Ordering::Release);
    Ok(0)
}

pub async fn sys_sched_setattr(
    _ctx: &ProcessCtx,
    pid: PidT,
    attr_ptr: TUA<SchedAttr>,
    flags: u32,
) -> Result<usize> {
    if pid < 0 || attr_ptr.is_null() || flags != 0 {
        return Err(KernelError::InvalidValue);
    }

    let size_val = copy_from_user(TUA::<u32>::from_value(attr_ptr.value())).await?;
    if size_val != 0 && size_val < SCHED_ATTR_SIZE_VER0 {
        return Err(KernelError::InvalidValue);
    }
    if size_val > 4096 {
        return Err(KernelError::InvalidValue);
    }

    let attr = copy_from_user(attr_ptr).await?;
    if (attr.sched_flags & !SCHED_FLAG_RESET_ON_FORK) != 0 {
        return Err(KernelError::InvalidValue);
    }

    let policy = attr.sched_policy as i32;
    let task = resolve_target_task(pid)?;

    if policy == SCHED_DEADLINE {
        if attr.sched_priority != 0 {
            return Err(KernelError::InvalidValue);
        }
        let runtime_ns = attr.sched_runtime;
        let deadline_ns = attr.sched_deadline;
        let period_ns = if attr.sched_period == 0 {
            deadline_ns
        } else {
            attr.sched_period
        };

        // Linux `sched_dl_entity` constraints: runtime >= 1024 ns,
        // runtime <= deadline <= period, and period > 0.
        if runtime_ns < 1024 || deadline_ns < runtime_ns || period_ns < deadline_ns {
            return Err(KernelError::InvalidValue);
        }

        // Global EDF/CBS admission control via `libkernel_rt::cbs`.
        let cpus = ArchImpl::cpu_count().max(1) as u64;
        let new_params = libkernel_rt::cbs::CbsParams {
            runtime_ns,
            period_ns,
        };
        let mut all_params = alloc::vec![libkernel_rt::cbs::CbsParams {
            runtime_ns,
            period_ns: period_ns.saturating_mul(cpus),
        }];
        let tasks: alloc::vec::Vec<_> = TASK_LIST
            .lock_save_irq()
            .values()
            .filter_map(|w| w.upgrade())
            .collect();
        for other in tasks {
            if other.tid == task.tid {
                continue;
            }
            if other.sched_policy.load(Ordering::Acquire) == SCHED_DEADLINE as u8
                && let Some(dl) = *other.deadline_params.lock_save_irq()
                && dl.period_ns > 0
            {
                all_params.push(libkernel_rt::cbs::CbsParams {
                    runtime_ns: dl.runtime_ns,
                    period_ns: dl.period_ns.saturating_mul(cpus),
                });
            }
        }
        libkernel_rt::cbs::admission_check(
            &all_params,
            (libkernel_rt::cbs::CBS_BANDWIDTH_SCALE * 95) / 100,
        )
        .map_err(|_| KernelError::InUse)?;
        if let Ok(srv) = libkernel_rt::cbs::CbsServerState::new(
            new_params,
            u64::try_from(crate::drivers::timer::uptime().as_nanos()).unwrap_or(u64::MAX),
        ) {
            let part = crate::process::partition::partition_for_task(&task);
            let mut server = part.rt_cbs.lock_save_irq();
            if part.rt_budget.replenish(runtime_ns).is_ok() {
                *server = Some(srv);
            }
        }

        let now = crate::drivers::timer::now();
        let dl_state = DeadlineState {
            runtime_ns,
            deadline_ns,
            period_ns,
            remaining_ns: runtime_ns,
            abs_deadline: now.map(|t| t + Duration::from_nanos(deadline_ns)),
            next_period: now.map(|t| t + Duration::from_nanos(period_ns)),
        };

        *task.deadline_params.lock_save_irq() = Some(dl_state);
        task.rt_priority.store(0, Ordering::Release);
        task.sched_policy
            .store(SCHED_DEADLINE as u8, Ordering::Release);
        return Ok(0);
    }

    let prio = i32::try_from(attr.sched_priority).map_err(|_| KernelError::InvalidValue)?;
    let rt_prio = validate_policy_priority(policy, prio)?;
    *task.deadline_params.lock_save_irq() = None;
    task.sched_policy.store(policy as u8, Ordering::Release);
    task.rt_priority.store(rt_prio, Ordering::Release);
    Ok(0)
}

pub async fn sys_sched_getattr(
    _ctx: &ProcessCtx,
    pid: PidT,
    attr_ptr: TUA<SchedAttr>,
    size: u32,
    flags: u32,
) -> Result<usize> {
    if pid < 0 || attr_ptr.is_null() || size < SCHED_ATTR_SIZE_VER0 || flags != 0 {
        return Err(KernelError::InvalidValue);
    }

    let task = resolve_target_task(pid)?;
    let policy = task.sched_policy.load(Ordering::Acquire) as u32;
    let prio = task.rt_priority.load(Ordering::Acquire) as u32;
    let dl = *task.deadline_params.lock_save_irq();

    let attr = SchedAttr {
        size: SCHED_ATTR_SIZE_VER0,
        sched_policy: policy,
        sched_flags: 0,
        sched_nice: 0,
        sched_priority: prio,
        sched_runtime: dl.map_or(0, |d| d.runtime_ns),
        sched_deadline: dl.map_or(0, |d| d.deadline_ns),
        sched_period: dl.map_or(0, |d| d.period_ns),
    };

    copy_to_user(attr_ptr, attr).await?;
    Ok(0)
}

pub async fn sys_sched_yield(ctx: &ProcessCtx) -> libkernel::error::Result<usize> {
    let task = ctx.shared();
    if task.sched_policy.load(Ordering::Acquire) == SCHED_DEADLINE as u8 {
        let now = crate::drivers::timer::now();
        let wake_at = {
            let mut dl = task.deadline_params.lock_save_irq();
            if let (Some(state), Some(now_inst)) = (dl.as_mut(), now) {
                let period = Duration::from_nanos(state.period_ns);
                let mut next = state.next_period.unwrap_or(now_inst + period);
                if next <= now_inst && state.period_ns > 0 {
                    let behind_ns = (now_inst - next).as_nanos();
                    let periods = u64::try_from((behind_ns / state.period_ns as u128) + 1)
                        .unwrap_or(u64::MAX);
                    next = next + Duration::from_nanos(periods.saturating_mul(state.period_ns));
                    if next <= now_inst {
                        next = now_inst + period;
                    }
                }
                state.next_period = Some(next);
                Some(next)
            } else {
                None
            }
        };

        if let Some(when) = wake_at {
            crate::drivers::timer::sleep_until(when).await;
            let mut dl = task.deadline_params.lock_save_irq();
            if let Some(state) = dl.as_mut() {
                let period = Duration::from_nanos(state.period_ns);
                let deadline = Duration::from_nanos(state.deadline_ns);
                state.remaining_ns = state.runtime_ns;
                state.abs_deadline = Some(when + deadline);
                state.next_period = Some(when + period);
            }
            return Ok(0);
        }
    }

    // The dispatcher is still polling this task's syscall future. Switching
    // here would leave its ProcessCtx pointing at the previous task.
    let t0 = crate::drivers::timer::uptime();
    request_yield();
    let elapsed_ns = crate::drivers::timer::uptime()
        .saturating_sub(t0)
        .as_nanos() as u64;
    crate::kernel::perf::record_sched_latency_ns(elapsed_ns, task.tid.value());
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
