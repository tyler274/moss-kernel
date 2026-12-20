use crate::clock::timer::{TimerNamespace, make_timer_id, parse_timer_id};
use crate::drivers::timer::{Instant, now};
use crate::memory::uaccess::{copy_from_user, copy_to_user};
use crate::process::thread_group::signal::SigId;
use crate::process::{ITimer, Task, Tid, find_task_by_tid};
use crate::sched::syscall_ctx::ProcessCtx;
use alloc::boxed::Box;
use core::time::Duration;
use libkernel::{error::KernelError, memory::address::TUA};

#[derive(Copy, Clone, Debug, Default, libkernel::pod::Pod)]
#[pod(crate = libkernel)]
#[repr(C)]
pub struct TimeVal {
    pub tv_sec: i64,
    pub tv_usec: i64,
}

impl TimeVal {
    fn from_duration(d: Duration) -> Self {
        Self {
            tv_sec: d.as_secs() as i64,
            tv_usec: d.subsec_micros() as i64,
        }
    }

    fn to_duration(self) -> libkernel::error::Result<Duration> {
        if self.tv_sec < 0 || self.tv_usec < 0 || self.tv_usec >= 1_000_000 {
            return Err(KernelError::InvalidValue);
        }
        Ok(Duration::new(
            self.tv_sec as u64,
            (self.tv_usec as u32) * 1000,
        ))
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ITimerType {
    Real = 0,
    Virtual = 1,
    Prof = 2,
}

impl TryFrom<i32> for ITimerType {
    type Error = ();

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Real),
            1 => Ok(Self::Virtual),
            2 => Ok(Self::Prof),
            _ => Err(()),
        }
    }
}

#[derive(Copy, Clone, Default, libkernel::pod::Pod)]
#[pod(crate = libkernel)]
#[repr(C)]
pub struct ITimerVal {
    it_interval: TimeVal,
    it_value: TimeVal,
}

impl ITimerVal {
    fn is_disabled(&self) -> bool {
        self.it_value.tv_sec == 0 && self.it_value.tv_usec == 0
    }

    fn is_oneshot(&self) -> bool {
        self.it_interval.tv_sec == 0 && self.it_interval.tv_usec == 0
    }
}

crate::impl_user_copyable_pod!(ITimerVal);

pub fn itimer_irq_handler(tid: Tid, id: u64) -> Option<Instant> {
    let (namespace, ty) = parse_timer_id(id);
    if namespace != TimerNamespace::ITimer {
        return None; // Not an itimer, should not happen
    }
    let ty = match ITimerType::try_from(ty as i32) {
        Ok(ty) => ty,
        Err(_) => return None, // Invalid timer type, should not happen
    };
    let task = find_task_by_tid(tid)?;
    match ty {
        ITimerType::Real => {
            let mut timers = task.i_timers.lock_save_irq();
            if let Some(ref mut timer) = timers.real {
                task.process.deliver_signal(SigId::SIGALRM);

                if let Some(interval) = timer.interval {
                    let now_inst = now().unwrap();
                    let mut next = timer.next + interval;
                    if next <= now_inst {
                        next = now_inst + interval;
                    }
                    timer.next = next;
                    Some(next)
                } else {
                    timers.real = None;
                    None
                }
            } else {
                None
            }
        }
        _ => unimplemented!(),
    }
}

async fn getitimer(current_task: &Task, which: ITimerType) -> libkernel::error::Result<ITimerVal> {
    let now = match which {
        ITimerType::Real => now().unwrap(),
        _ => unimplemented!(),
    };
    Ok(current_task
        .i_timers
        .lock_save_irq()
        .real
        .map(|t| {
            let remaining = t.next - now;
            let interval = t.interval.unwrap_or_default();
            ITimerVal {
                it_interval: TimeVal::from_duration(interval),
                it_value: TimeVal::from_duration(remaining),
            }
        })
        .unwrap_or_default())
}

/// <https://man7.org/linux/man-pages/man2/getitimer.2.html>
pub async fn sys_getitimer(
    ctx: &ProcessCtx,
    which: i32,
    curr_value: TUA<ITimerVal>,
) -> libkernel::error::Result<usize> {
    let timer_type =
        ITimerType::try_from(which).map_err(|_| libkernel::error::KernelError::InvalidValue)?;
    let value = getitimer(ctx.shared(), timer_type).await?;
    copy_to_user(curr_value, value).await?;
    Ok(0)
}

/// <https://man7.org/linux/man-pages/man2/setitimer.2.html>
pub async fn sys_setitimer(
    ctx: &ProcessCtx,
    which: i32,
    new_value: TUA<ITimerVal>,
    old_value: TUA<ITimerVal>,
) -> libkernel::error::Result<usize> {
    let timer_type =
        ITimerType::try_from(which).map_err(|_| libkernel::error::KernelError::InvalidValue)?;
    if !old_value.is_null() {
        let old_timer = getitimer(ctx.shared(), timer_type).await?;
        copy_to_user(old_value, old_timer).await?;
    }
    let new_timer = copy_from_user(new_value).await?;
    match timer_type {
        ITimerType::Real => {
            let interval = if new_timer.is_oneshot() {
                None
            } else {
                Some(new_timer.it_interval.to_duration()?)
            };
            let next = if new_timer.is_disabled() {
                None
            } else {
                Some(now().unwrap() + new_timer.it_value.to_duration()?)
            };
            let current_task = ctx.shared();
            let mut timers = current_task.i_timers.lock_save_irq();
            if timers.real.is_some() {
                crate::drivers::timer::SYS_TIMER
                    .get()
                    .unwrap()
                    .remove_scheduled_timer(
                        current_task.tid(),
                        make_timer_id(TimerNamespace::ITimer, ITimerType::Real as u32),
                    );
            }
            if let Some(next) = next {
                timers.real = Some(ITimer { interval, next });
                crate::drivers::timer::SYS_TIMER
                    .get()
                    .unwrap()
                    .schedule_timer(
                        current_task.tid(),
                        make_timer_id(TimerNamespace::ITimer, ITimerType::Real as u32),
                        Box::new(itimer_irq_handler),
                        next,
                    );
            } else {
                timers.real = None;
            }
        }
        _ => unimplemented!(),
    }
    Ok(0)
}

/// <https://man7.org/linux/man-pages/man2/alarm.2.html>
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub async fn sys_alarm(ctx: &ProcessCtx, seconds: u32) -> libkernel::error::Result<usize> {
    let current_task = ctx.shared();
    let now_instant = now().unwrap();
    let mut timers = current_task.i_timers.lock_save_irq();

    let remaining_secs = timers
        .real
        .map(|t| {
            let rem = t.next - now_instant;
            let secs = rem.as_secs();
            if rem.subsec_nanos() > 0 && secs == 0 {
                1
            } else {
                secs
            }
        })
        .unwrap_or(0);

    if timers.real.is_some() {
        crate::drivers::timer::SYS_TIMER
            .get()
            .unwrap()
            .remove_scheduled_timer(
                current_task.tid(),
                make_timer_id(TimerNamespace::ITimer, ITimerType::Real as u32),
            );
    }

    if seconds == 0 {
        timers.real = None;
    } else {
        let next = now_instant + Duration::from_secs(seconds as u64);
        timers.real = Some(ITimer {
            interval: None,
            next,
        });
        crate::drivers::timer::SYS_TIMER
            .get()
            .unwrap()
            .schedule_timer(
                current_task.tid(),
                make_timer_id(TimerNamespace::ITimer, ITimerType::Real as u32),
                Box::new(itimer_irq_handler),
                next,
            );
    }

    Ok(remaining_secs as usize)
}

/// Disarms all itimers for a task, used when exiting or execve
pub fn cleanup_itimers(task: &Task) {
    let mut timers = task.i_timers.lock_save_irq();
    if timers.real.is_some() {
        crate::drivers::timer::SYS_TIMER
            .get()
            .unwrap()
            .remove_scheduled_timer(
                task.tid(),
                make_timer_id(TimerNamespace::ITimer, ITimerType::Real as u32),
            );
        timers.real = None;
    }
}
