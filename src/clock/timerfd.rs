//! Linux `timerfd` kernel facade backed by the pure-safe
//! `#![forbid(unsafe_code)]` crate [`libkernel_timerfd`].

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
use libkernel_timerfd::{
    TFD_CLOEXEC, TFD_NONBLOCK, TimerClock, TimerFdCore, TimerFdError, TimerSpec,
    validate_create_flags,
};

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

    fn to_core(self) -> TimerSpec {
        TimerSpec {
            interval: Duration::from(self.it_interval),
            value: Duration::from(self.it_value),
        }
    }

    fn from_core(spec: TimerSpec) -> Self {
        Self {
            it_interval: TimeSpec::from(spec.interval),
            it_value: TimeSpec::from(spec.value),
        }
    }
}

fn clock_from_id(id: ClockId) -> Result<TimerClock> {
    match id {
        ClockId::Realtime | ClockId::RealtimeAlarm => Ok(TimerClock::Realtime),
        ClockId::Monotonic | ClockId::BootTime | ClockId::BootTimeAlarm => {
            Ok(TimerClock::Monotonic)
        }
        _ => Err(KernelError::InvalidValue),
    }
}

fn clock_now(clock: TimerClock) -> Duration {
    match clock {
        TimerClock::Realtime => date(),
        TimerClock::Monotonic => uptime(),
    }
}

fn clock_deadline(clock: TimerClock, target: Duration) -> Deadline {
    match clock {
        TimerClock::Realtime => Deadline::Realtime(target),
        TimerClock::Monotonic => Deadline::Monotonic(target),
    }
}

fn map_err(err: TimerFdError) -> KernelError {
    match err {
        TimerFdError::InvalidValue => KernelError::InvalidValue,
        TimerFdError::Cancelled => KernelError::Cancelled,
    }
}

struct TimerFdState {
    core: TimerFdCore,
    wakers: WakerSet,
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
        if st.core.config_gen() != seen_gen {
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
            let now = clock_now(st.core.clock());
            let cur_gen = clock_set_generation();
            if st.core.is_ready(now, cur_gen) {
                (true, None, None, st.core.config_gen())
            } else {
                let clock = st.core.clock();
                let dl = st.core.expiration().map(|exp| clock_deadline(clock, exp));
                let cg = st.core.cancel_watch_gen();
                (false, dl, cg, st.core.config_gen())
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
                    core: TimerFdCore::new(clock, clock_set_generation()),
                    wakers: WakerSet::new(),
                }),
            }),
        }
    }

    pub fn settime(&self, flags: i32, new_spec: ITimerSpec) -> Result<ITimerSpec> {
        let mut st = self.inner.state.lock_save_irq();
        let now = clock_now(st.core.clock());
        let old = st
            .core
            .settime(flags, new_spec.to_core(), now, clock_set_generation())
            .map_err(map_err)?;
        st.wakers.wake_all();
        Ok(ITimerSpec::from_core(old))
    }

    pub fn gettime(&self) -> ITimerSpec {
        let st = self.inner.state.lock_save_irq();
        ITimerSpec::from_core(st.core.current_spec(clock_now(st.core.clock())))
    }

    async fn read_impl(&self, buf: UA, count: usize, nonblock: bool) -> Result<usize> {
        if count < size_of::<u64>() {
            return Err(KernelError::InvalidValue);
        }

        loop {
            let result = {
                let mut st = self.inner.state.lock_save_irq();
                let now = clock_now(st.core.clock());
                st.core
                    .take_expirations(now, clock_set_generation())
                    .map_err(map_err)
            };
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
    if !validate_create_flags(flags) {
        return Err(KernelError::InvalidValue);
    }
    let id = ClockId::try_from(clockid).map_err(|_| KernelError::InvalidValue)?;
    let clock = clock_from_id(id)?;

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
