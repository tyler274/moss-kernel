use core::sync::atomic::Ordering;
use core::time::Duration;
use libkernel::{
    error::{KernelError, Result},
    memory::address::TUA,
};

use crate::clock::{ClockId, realtime::date, timespec::TimeSpec};
use crate::drivers::timer::{Instant, now};
use crate::sched::syscall_ctx::ProcessCtx;
use crate::{drivers::timer::uptime, memory::uaccess::copy_to_user};

pub async fn sys_clock_gettime(
    ctx: &ProcessCtx,
    clockid: i32,
    time_spec: TUA<TimeSpec>,
) -> Result<usize> {
    let time = match ClockId::try_from(clockid).map_err(|_| KernelError::InvalidValue)? {
        ClockId::Realtime | ClockId::RealtimeCoarse | ClockId::RealtimeAlarm | ClockId::Tai => {
            date()
        }
        ClockId::Monotonic
        | ClockId::MonotonicRaw
        | ClockId::MonotonicCoarse
        | ClockId::BootTime
        | ClockId::BootTimeAlarm => uptime(),
        ClockId::ProcessCpuTimeId => {
            let task = ctx.shared();
            let total_time = task.process.stime.load(Ordering::Relaxed) as u64
                + task.process.utime.load(Ordering::Relaxed) as u64;
            let last_update = Instant::from_user_normalized(
                task.process.last_account.load(Ordering::Relaxed) as u64,
            );
            let now = now().unwrap();
            let delta = now - last_update;
            Duration::from(Instant::from_user_normalized(total_time)) + delta
        }
        ClockId::ThreadCpuTimeId => {
            let task = ctx.shared();
            let total_time = task.stime.load(Ordering::Relaxed) as u64
                + task.utime.load(Ordering::Relaxed) as u64;
            let last_update =
                Instant::from_user_normalized(task.last_account.load(Ordering::Relaxed) as u64);
            let now = now().unwrap();
            let delta = now - last_update;
            Duration::from(Instant::from_user_normalized(total_time)) + delta
        }
    };

    copy_to_user(time_spec, time.into()).await?;

    Ok(0)
}

pub async fn sys_clock_getres(clockid: i32, res: TUA<TimeSpec>) -> Result<usize> {
    let _ = ClockId::try_from(clockid).map_err(|_| KernelError::InvalidValue)?;
    if !res.is_null() {
        let freq = now().map(|t| t.freq()).unwrap_or(1_000_000_000).max(1);
        let res_ns = (1_000_000_000u64 / freq).max(1);
        copy_to_user(
            res,
            TimeSpec {
                tv_sec: 0,
                tv_nsec: res_ns,
            },
        )
        .await?;
    }
    Ok(0)
}
