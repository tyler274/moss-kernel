//! Linux `timerfd` (`timerfd_create`, `timerfd_settime`, `timerfd_gettime`) implementation.
//!
//! Supports `CLOCK_REALTIME`, `CLOCK_MONOTONIC`, `CLOCK_BOOTTIME`,
//! `CLOCK_REALTIME_ALARM`, and `CLOCK_BOOTTIME_ALARM`, relative and absolute
//! deadlines, periodic intervals, `TFD_NONBLOCK`, `TFD_CLOEXEC`,
//! `TFD_TIMER_ABSTIME`, and `TFD_TIMER_CANCEL_ON_SET` (`ECANCELED` on realtime
//! clock steps via [`clock_was_set_since`]).

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::future::{Future, poll_fn};
use core::mem::size_of;
use core::pin::Pin;
use core::task::Poll;
use core::time::Duration;

use futures::FutureExt;
use libkernel::error::{KernelError, Result};
use libkernel::fs::OpenFlags;
use libkernel::memory::address::{TUA, UA};
use libkernel::sync::waker_set::WakerSet;

use crate::clock::realtime::{clock_set_generation, clock_was_set_since, date};
use crate::clock::timespec::TimeSpec;
use crate::clock::{ClockId, Deadline};
use crate::drivers::timer::uptime;
use crate::fs::fops::FileOps;
use crate::fs::open_file::{FileCtx, OpenFile};
use crate::memory::uaccess::copy_to_user;
use crate::process::fd_table::{Fd, FdFlags};
use crate::sched::syscall_ctx::ProcessCtx;
use crate::sync::SpinLock;

const TFD_CLOEXEC: i32 = 0o200_0000;
const TFD_NONBLOCK: i32 = 0o4000;
const TFD_TIMER_ABSTIME: i32 = 1 << 0;
const TFD_TIMER_CANCEL_ON_SET: i32 = 1 << 1;

/// Linux `struct itimerspec` (32 bytes on 64-bit targets).
#[repr(C)]
#[derive(Clone, Copy, Debug, libkernel::pod::Pod)]
#[pod(crate = libkernel)]
pub struct ITimerSpec {
    pub it_interval: TimeSpec,
    pub it_value: TimeSpec,
}

const _: () = {
    assert!(size_of::<ITimerSpec>() == 32);
};

crate::impl_user_copyable_pod!(ITimerSpec);

impl ITimerSpec {
    async fn copy_from_user(src: TUA<Self>) -> Result<Self> {
        let interval = TimeSpec::copy_from_user(TUA::from_value(src.value())).await?;
        let value =
            TimeSpec::copy_from_user(TUA::from_value(src.value() + size_of::<TimeSpec>())).await?;
        Ok(Self {
            it_interval: interval,
            it_value: value,
        })
    }

    fn zero() -> Self {
        Self {
            it_interval: TimeSpec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            it_value: TimeSpec {
                tv_sec: 0,
                tv_nsec: 0,
            },
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TimerClock {
    Realtime,
    Monotonic,
}

impl TimerClock {
    fn from_clock_id(id: ClockId) -> Result<Self> {
        match id {
            ClockId::Realtime | ClockId::RealtimeAlarm => Ok(Self::Realtime),
            ClockId::Monotonic | ClockId::BootTime | ClockId::BootTimeAlarm => Ok(Self::Monotonic),
            _ => Err(KernelError::InvalidValue),
        }
    }

    fn now(self) -> Duration {
        match self {
            Self::Realtime => date(),
            Self::Monotonic => uptime(),
        }
    }

    fn deadline(self, target: Duration) -> Deadline {
        match self {
            Self::Realtime => Deadline::Realtime(target),
            Self::Monotonic => Deadline::Monotonic(target),
        }
    }
}

struct TimerFdState {
    clock: TimerClock,
    expiration: Option<Duration>,
    interval: Duration,
    cancel_on_set: bool,
    clock_gen: u64,
    canceled: bool,
    /// Monotonically incremented whenever `timerfd_settime` updates settings.
    config_gen: u64,
    wakers: WakerSet,
}

impl TimerFdState {
    fn check_clock_cancel(&mut self) -> bool {
        if self.cancel_on_set && self.clock == TimerClock::Realtime {
            let cur_gen = clock_set_generation();
            if cur_gen != self.clock_gen {
                self.clock_gen = cur_gen;
                self.canceled = true;
            }
        }
        self.canceled
    }

    fn is_ready(&mut self) -> bool {
        if self.check_clock_cancel() {
            return true;
        }
        let Some(exp) = self.expiration else {
            return false;
        };
        self.clock.now() >= exp
    }

    fn take_expirations(&mut self) -> Result<u64> {
        if self.check_clock_cancel() {
            self.canceled = false;
            return Err(KernelError::Cancelled);
        }

        let Some(exp) = self.expiration else {
            return Ok(0);
        };

        let now = self.clock.now();
        if now < exp {
            return Ok(0);
        }

        if self.interval.is_zero() {
            self.expiration = None;
            return Ok(1);
        }

        let elapsed_ns = (now - exp).as_nanos();
        let interval_ns = self.interval.as_nanos().max(1);
        let periods = (elapsed_ns / interval_ns) + 1;
        let count = u64::try_from(periods).unwrap_or(u64::MAX);

        let advance_ns = periods.saturating_mul(interval_ns);
        let secs = u64::try_from(advance_ns / 1_000_000_000).unwrap_or(u64::MAX);
        let nanos = (advance_ns % 1_000_000_000) as u32;
        self.expiration = exp.checked_add(Duration::new(secs, nanos));

        Ok(count)
    }

    fn current_spec(&self) -> ITimerSpec {
        let remaining = match self.expiration {
            Some(exp) => exp.saturating_sub(self.clock.now()),
            None => Duration::ZERO,
        };
        ITimerSpec {
            it_interval: TimeSpec::from(self.interval),
            it_value: TimeSpec::from(remaining),
        }
    }
}

struct TimerFdInner {
    state: SpinLock<TimerFdState>,
}

struct ConfigWaitRegistration {
    inner: Arc<TimerFdInner>,
    token: Option<u64>,
}

impl Drop for ConfigWaitRegistration {
    fn drop(&mut self) {
        if let Some(token) = self.token.take() {
            self.inner.state.lock_save_irq().wakers.remove(token);
        }
    }
}

async fn wait_config_change(inner: Arc<TimerFdInner>, seen_gen: u64) {
    let mut reg = ConfigWaitRegistration {
        inner: inner.clone(),
        token: None,
    };

    poll_fn(|cx| {
        let mut st = inner.state.lock_save_irq();
        if st.config_gen != seen_gen {
            return Poll::Ready(());
        }
        if reg.token.is_none() {
            reg.token = Some(st.wakers.register(cx.waker()));
        }
        Poll::Pending
    })
    .await;
}

async fn wait_until_ready(inner: Arc<TimerFdInner>) {
    loop {
        let (ready, deadline, cancel_gen, config_gen) = {
            let mut st = inner.state.lock_save_irq();
            if st.is_ready() {
                (true, None, None, st.config_gen)
            } else {
                let dl = st.expiration.map(|exp| st.clock.deadline(exp));
                let cg = if st.cancel_on_set && st.clock == TimerClock::Realtime {
                    Some(st.clock_gen)
                } else {
                    None
                };
                (false, dl, cg, st.config_gen)
            }
        };

        if ready {
            return;
        }

        match (deadline, cancel_gen) {
            (Some(dl), Some(cg)) => {
                let mut f_dl = core::pin::pin!(dl.sleep().fuse());
                let mut f_cfg =
                    core::pin::pin!(wait_config_change(inner.clone(), config_gen).fuse());
                let mut f_clk = core::pin::pin!(clock_was_set_since(cg).fuse());
                futures::select_biased! {
                    _ = f_dl => {}
                    _ = f_cfg => {}
                    _ = f_clk => {}
                }
            }
            (Some(dl), None) => {
                let mut f_dl = core::pin::pin!(dl.sleep().fuse());
                let mut f_cfg =
                    core::pin::pin!(wait_config_change(inner.clone(), config_gen).fuse());
                futures::select_biased! {
                    _ = f_dl => {}
                    _ = f_cfg => {}
                }
            }
            (None, Some(cg)) => {
                let mut f_cfg =
                    core::pin::pin!(wait_config_change(inner.clone(), config_gen).fuse());
                let mut f_clk = core::pin::pin!(clock_was_set_since(cg).fuse());
                futures::select_biased! {
                    _ = f_cfg => {}
                    _ = f_clk => {}
                }
            }
            (None, None) => {
                wait_config_change(inner.clone(), config_gen).await;
            }
        }
    }
}

pub struct TimerFd {
    inner: Arc<TimerFdInner>,
}

impl TimerFd {
    fn new(clock: TimerClock) -> Self {
        Self {
            inner: Arc::new(TimerFdInner {
                state: SpinLock::new(TimerFdState {
                    clock,
                    expiration: None,
                    interval: Duration::ZERO,
                    cancel_on_set: false,
                    clock_gen: clock_set_generation(),
                    canceled: false,
                    config_gen: 0,
                    wakers: WakerSet::new(),
                }),
            }),
        }
    }

    pub fn settime(&self, flags: i32, new_spec: ITimerSpec) -> Result<ITimerSpec> {
        let allowed = TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET;
        if flags & !allowed != 0 {
            return Err(KernelError::InvalidValue);
        }

        let is_abstime = (flags & TFD_TIMER_ABSTIME) != 0;
        let cancel_on_set = (flags & TFD_TIMER_CANCEL_ON_SET) != 0 && is_abstime;
        let new_val = Duration::from(new_spec.it_value);
        let new_interval = Duration::from(new_spec.it_interval);

        let mut st = self.inner.state.lock_save_irq();
        let old = st.current_spec();

        st.interval = new_interval;
        st.cancel_on_set = cancel_on_set && st.clock == TimerClock::Realtime;
        st.clock_gen = clock_set_generation();
        st.canceled = false;

        if new_val.is_zero() {
            st.expiration = None;
        } else if is_abstime {
            st.expiration = Some(new_val);
        } else {
            st.expiration = Some(st.clock.now().saturating_add(new_val));
        }

        st.config_gen = st.config_gen.wrapping_add(1);
        st.wakers.wake_all();

        Ok(old)
    }

    pub fn gettime(&self) -> ITimerSpec {
        self.inner.state.lock_save_irq().current_spec()
    }

    async fn read_impl(&self, buf: UA, count: usize, nonblock: bool) -> Result<usize> {
        if count < size_of::<u64>() {
            return Err(KernelError::InvalidValue);
        }

        loop {
            let result = self.inner.state.lock_save_irq().take_expirations();
            match result {
                Err(e) => return Err(e),
                Ok(expirations) if expirations > 0 => {
                    copy_to_user(buf.cast::<u64>(), expirations).await?;
                    return Ok(size_of::<u64>());
                }
                Ok(_) => {
                    if nonblock {
                        return Err(KernelError::TryAgain);
                    }
                    wait_until_ready(self.inner.clone()).await;
                }
            }
        }
    }
}

#[async_trait::async_trait]
impl FileOps for TimerFd {
    async fn read(&mut self, ctx: &mut FileCtx, buf: UA, count: usize) -> Result<usize> {
        self.read_impl(buf, count, ctx.flags.contains(OpenFlags::O_NONBLOCK))
            .await
    }

    async fn readat(&mut self, buf: UA, count: usize, _offset: u64) -> Result<usize> {
        self.read_impl(buf, count, false).await
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        let inner = self.inner.clone();
        Box::pin(async move {
            wait_until_ready(inner).await;
            Ok(())
        })
    }

    fn as_timerfd(&mut self) -> Option<&mut TimerFd> {
        Some(self)
    }
}

pub async fn sys_timerfd_create(ctx: &ProcessCtx, clockid: i32, flags: i32) -> Result<usize> {
    let allowed = TFD_CLOEXEC | TFD_NONBLOCK;
    if flags & !allowed != 0 {
        return Err(KernelError::InvalidValue);
    }

    let id = ClockId::try_from(clockid).map_err(|_| KernelError::InvalidValue)?;
    let clock = TimerClock::from_clock_id(id)?;

    let file_flags = if (flags & TFD_NONBLOCK) != 0 {
        OpenFlags::O_NONBLOCK
    } else {
        OpenFlags::empty()
    };
    let fd_flags = if (flags & TFD_CLOEXEC) != 0 {
        FdFlags::CLOEXEC
    } else {
        FdFlags::empty()
    };

    let file = Arc::new(OpenFile::new(Box::new(TimerFd::new(clock)), file_flags));
    let fd = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .insert_with_flags(file, fd_flags)?;
    Ok(fd.as_raw() as usize)
}

pub async fn sys_timerfd_settime(
    ctx: &ProcessCtx,
    fd: Fd,
    flags: i32,
    new_value: TUA<ITimerSpec>,
    old_value: TUA<ITimerSpec>,
) -> Result<usize> {
    if new_value.is_null() {
        return Err(KernelError::Fault);
    }
    let spec = ITimerSpec::copy_from_user(new_value).await?;

    let file = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .get(fd)
        .ok_or(KernelError::BadFd)?;

    let old = {
        let (ops, _) = &mut *file.lock().await;
        let timerfd = ops.as_timerfd().ok_or(KernelError::InvalidValue)?;
        timerfd.settime(flags, spec)?
    };

    if !old_value.is_null() {
        copy_to_user(old_value, old).await?;
    }
    Ok(0)
}

pub async fn sys_timerfd_gettime(
    ctx: &ProcessCtx,
    fd: Fd,
    curr_value: TUA<ITimerSpec>,
) -> Result<usize> {
    if curr_value.is_null() {
        return Err(KernelError::Fault);
    }

    let file = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .get(fd)
        .ok_or(KernelError::BadFd)?;

    let spec = {
        let (ops, _) = &mut *file.lock().await;
        let timerfd = ops.as_timerfd().ok_or(KernelError::InvalidValue)?;
        timerfd.gettime()
    };

    copy_to_user(curr_value, spec).await?;
    Ok(0)
}

#[allow(dead_code)]
fn _zero_spec_check() -> ITimerSpec {
    ITimerSpec::zero()
}
