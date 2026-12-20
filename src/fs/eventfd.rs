//! Linux `eventfd(2)` / `eventfd2(2)` kernel facade backed by
//! [`libkernel_fs_anon::eventfd`].

use alloc::{boxed::Box, sync::Arc};
use async_trait::async_trait;
use core::{future::poll_fn, mem::size_of, pin::Pin, task::Poll};
use libkernel::{
    error::{KernelError, Result},
    fs::OpenFlags,
    memory::address::UA,
    sync::waker_set::WakerSet,
};
use libkernel_fs_anon::eventfd::{
    EFD_CLOEXEC, EFD_NONBLOCK, EFD_SEMAPHORE, EventFdCore, validate_create_flags,
};

use crate::{
    fs::{
        fops::FileOps,
        open_file::{FileCtx, OpenFile},
    },
    memory::uaccess::{copy_from_user, copy_to_user},
    process::{
        fd_table::FdFlags,
        thread_group::signal::{InterruptResult, Interruptable},
    },
    sched::syscall_ctx::ProcessCtx,
    sync::SpinLock,
};

struct EventFdState {
    core: EventFdCore,
    read_wakers: WakerSet,
    write_wakers: WakerSet,
}

struct EventFdInner {
    state: SpinLock<EventFdState>,
}

pub struct EventFd {
    inner: Arc<EventFdInner>,
}

impl EventFd {
    fn new(initval: u64, semaphore: bool) -> Self {
        Self {
            inner: Arc::new(EventFdInner {
                state: SpinLock::new(EventFdState {
                    core: EventFdCore::new(initval, semaphore),
                    read_wakers: WakerSet::new(),
                    write_wakers: WakerSet::new(),
                }),
            }),
        }
    }

    async fn read_impl(&self, buf: UA, count: usize, nonblock: bool) -> Result<usize> {
        if count < size_of::<u64>() {
            return Err(KernelError::InvalidValue);
        }
        loop {
            let val = {
                let mut st = self.inner.state.lock_save_irq();
                let out = st.core.try_read();
                if out.is_some() {
                    st.write_wakers.wake_all();
                }
                out
            };
            if let Some(v) = val {
                copy_to_user(buf.cast::<u64>(), v).await?;
                return Ok(size_of::<u64>());
            }
            if nonblock {
                return Err(KernelError::TryAgain);
            }
            let inner = self.inner.clone();
            let res = poll_fn(|cx| {
                let mut st = inner.state.lock_save_irq();
                if st.core.is_readable() {
                    Poll::Ready(())
                } else {
                    st.read_wakers.register(cx.waker());
                    Poll::Pending
                }
            })
            .interruptable()
            .await;
            if matches!(res, InterruptResult::Interrupted) {
                return Err(KernelError::Interrupted);
            }
        }
    }

    async fn write_impl(&self, buf: UA, count: usize, nonblock: bool) -> Result<usize> {
        if count < size_of::<u64>() {
            return Err(KernelError::InvalidValue);
        }
        let add: u64 = copy_from_user(buf.cast::<u64>()).await?;
        loop {
            let done = {
                let mut st = self.inner.state.lock_save_irq();
                let ok = st
                    .core
                    .try_write(add)
                    .map_err(|_| KernelError::InvalidValue)?;
                if ok && st.core.is_readable() {
                    st.read_wakers.wake_all();
                }
                ok
            };
            if done {
                return Ok(size_of::<u64>());
            }
            if nonblock {
                return Err(KernelError::TryAgain);
            }
            let inner = self.inner.clone();
            let res = poll_fn(|cx| {
                let mut st = inner.state.lock_save_irq();
                if st.core.try_write(0).is_ok()
                    && add <= libkernel_fs_anon::eventfd::EFD_MAX_COUNTER - st.core.counter()
                {
                    Poll::Ready(())
                } else {
                    st.write_wakers.register(cx.waker());
                    Poll::Pending
                }
            })
            .interruptable()
            .await;
            if matches!(res, InterruptResult::Interrupted) {
                return Err(KernelError::Interrupted);
            }
        }
    }
}

#[async_trait]
impl FileOps for EventFd {
    fn anonymous_name(&self) -> Option<&'static str> {
        Some("anon_inode:[eventfd]")
    }

    async fn read(&mut self, ctx: &mut FileCtx, buf: UA, count: usize) -> Result<usize> {
        self.read_impl(buf, count, ctx.flags.contains(OpenFlags::O_NONBLOCK))
            .await
    }

    async fn readat(&mut self, buf: UA, count: usize, _offset: u64) -> Result<usize> {
        self.read_impl(buf, count, false).await
    }

    async fn write(&mut self, ctx: &mut FileCtx, buf: UA, count: usize) -> Result<usize> {
        self.write_impl(buf, count, ctx.flags.contains(OpenFlags::O_NONBLOCK))
            .await
    }

    async fn writeat(&mut self, buf: UA, count: usize, _offset: u64) -> Result<usize> {
        self.write_impl(buf, count, false).await
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        let inner = self.inner.clone();
        Box::pin(async move {
            poll_fn(|cx| {
                let mut st = inner.state.lock_save_irq();
                if st.core.is_readable() {
                    Poll::Ready(Ok(()))
                } else {
                    st.read_wakers.register(cx.waker());
                    Poll::Pending
                }
            })
            .await
        })
    }

    fn poll_write_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        let inner = self.inner.clone();
        Box::pin(async move {
            poll_fn(|cx| {
                let mut st = inner.state.lock_save_irq();
                if st.core.is_writable() {
                    Poll::Ready(Ok(()))
                } else {
                    st.write_wakers.register(cx.waker());
                    Poll::Pending
                }
            })
            .await
        })
    }
}

pub async fn sys_eventfd2(ctx: &ProcessCtx, initval: u32, flags: u32) -> Result<usize> {
    if !validate_create_flags(flags) {
        return Err(KernelError::InvalidValue);
    }
    let open_flags = if (flags & EFD_NONBLOCK) != 0 {
        OpenFlags::O_RDWR | OpenFlags::O_NONBLOCK
    } else {
        OpenFlags::O_RDWR
    };
    let fd_flags = if (flags & EFD_CLOEXEC) != 0 {
        FdFlags::CLOEXEC
    } else {
        FdFlags::empty()
    };
    let efd = EventFd::new(initval as u64, (flags & EFD_SEMAPHORE) != 0);
    let open_file = Arc::new(OpenFile::new(Box::new(efd), open_flags));
    let fd = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .insert_with_flags(open_file, fd_flags)?;
    Ok(fd.as_raw() as usize)
}
