use super::thread_group::signal::{InterruptResult, Interruptable};
use crate::{
    clock::{Deadline, timespec::TimeSpec},
    drivers::timer::{now, sleep},
    memory::uaccess::copy_to_user,
};
use core::time::Duration;
use libkernel::{
    error::{KernelError, Result},
    memory::address::TUA,
};

const TIMER_ABSTIME: u32 = 1;
const CLOCK_REALTIME: i32 = 0;

pub async fn sys_nanosleep(rqtp: TUA<TimeSpec>, rmtp: TUA<TimeSpec>) -> Result<usize> {
    let timespec: Duration = TimeSpec::copy_from_user(rqtp).await?.into();
    let started_at = now().unwrap();

    match sleep(timespec).interruptable().await {
        InterruptResult::Interrupted => {
            if !rmtp.is_null() {
                let elapsed = now().unwrap() - started_at;
                copy_to_user(rmtp, (timespec - elapsed).into()).await?;
            }
            Err(KernelError::Interrupted)
        }
        InterruptResult::Uninterrupted(()) => Ok(0),
    }
}

pub async fn sys_clock_nanosleep(
    clock_id: i32,
    flags: u32,
    rqtp: TUA<TimeSpec>,
    rmtp: TUA<TimeSpec>,
) -> Result<usize> {
    if (flags & TIMER_ABSTIME) != 0 {
        let ts: Duration = TimeSpec::copy_from_user(rqtp).await?.into();
        let deadline = if clock_id == CLOCK_REALTIME {
            Deadline::Realtime(ts)
        } else {
            Deadline::Monotonic(ts)
        };
        match deadline.sleep().interruptable().await {
            InterruptResult::Interrupted => Err(KernelError::Interrupted),
            InterruptResult::Uninterrupted(()) => Ok(0),
        }
    } else {
        sys_nanosleep(rqtp, rmtp).await
    }
}
