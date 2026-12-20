//! Linux `epoll` kernel facade backed by the pure-safe `#![forbid(unsafe_code)]`
//! crate [`libkernel_epoll`].

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{
    future::{Future, poll_fn},
    pin::Pin,
    task::Poll,
    time::Duration,
};
use libkernel::{
    error::{FsError, KernelError, Result},
    fs::OpenFlags,
    memory::address::TUA,
};
use libkernel_epoll::{
    EPOLL_CLOEXEC, EpollError, EpollEventDesc, EpollTable, validate_create_flags,
    validate_maxevents,
};
pub use libkernel_epoll::{EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD};

use crate::{
    clock::timespec::TimeSpec,
    drivers::timer::sleep,
    fs::{fops::FileOps, open_file::OpenFile},
    memory::uaccess::{copy_from_user, copy_objs_to_user},
    process::{
        fd_table::{Fd, FdFlags, select::PollFlags},
        thread_group::signal::{InterruptResult, Interruptable, SigSet},
    },
    sched::syscall_ctx::ProcessCtx,
    sync::Mutex,
};

#[cfg_attr(target_arch = "x86_64", repr(C, packed))]
#[cfg_attr(not(target_arch = "x86_64"), repr(C))]
#[derive(Clone, Copy, Debug, libkernel::pod::Pod)]
#[pod(crate = libkernel)]
pub struct EpollEvent {
    pub events: u32,
    #[cfg(not(target_arch = "x86_64"))]
    pub _pad: u32,
    pub data: u64,
}

const _: () = {
    #[cfg(target_arch = "x86_64")]
    assert!(core::mem::size_of::<EpollEvent>() == 12);
    #[cfg(not(target_arch = "x86_64"))]
    assert!(core::mem::size_of::<EpollEvent>() == 16);
};

crate::impl_user_copyable_pod!(EpollEvent);

impl EpollEvent {
    fn to_desc(self) -> EpollEventDesc {
        EpollEventDesc {
            events: self.events,
            data: self.data,
        }
    }

    fn from_desc(desc: EpollEventDesc) -> Self {
        Self {
            events: desc.events,
            #[cfg(not(target_arch = "x86_64"))]
            _pad: 0,
            data: desc.data,
        }
    }
}

fn map_err(err: EpollError) -> KernelError {
    match err {
        EpollError::InvalidValue => KernelError::InvalidValue,
        EpollError::AlreadyExists => FsError::AlreadyExists.into(),
        EpollError::NotFound => FsError::NotFound.into(),
    }
}

pub trait EpollOps: Send + Sync {
    fn get_epoll(&mut self) -> &mut Epoll;
}

pub struct Epoll {
    watches: Mutex<EpollTable<Arc<OpenFile>>>,
}

impl Default for Epoll {
    fn default() -> Self {
        Self::new()
    }
}

impl Epoll {
    pub fn new() -> Self {
        Self {
            watches: Mutex::new(EpollTable::new()),
        }
    }
}

impl EpollOps for Epoll {
    fn get_epoll(&mut self) -> &mut Epoll {
        self
    }
}

#[async_trait::async_trait]
impl FileOps for Epoll {
    async fn readat(
        &mut self,
        _buf: libkernel::memory::address::UA,
        _count: usize,
        _offset: u64,
    ) -> Result<usize> {
        Err(KernelError::NotSupported)
    }

    async fn writeat(
        &mut self,
        _buf: libkernel::memory::address::UA,
        _count: usize,
        _offset: u64,
    ) -> Result<usize> {
        Err(KernelError::NotSupported)
    }

    fn as_epoll(&mut self) -> Option<&mut dyn EpollOps> {
        Some(self)
    }
}

pub async fn sys_epoll_create1(ctx: &ProcessCtx, flags: u32) -> Result<usize> {
    if !validate_create_flags(flags) {
        return Err(KernelError::InvalidValue);
    }
    let task = ctx.shared();
    let file = Arc::new(OpenFile::new(Box::new(Epoll::new()), OpenFlags::empty()));
    let fd_flags = if flags & EPOLL_CLOEXEC != 0 {
        FdFlags::CLOEXEC
    } else {
        FdFlags::empty()
    };
    let fd = task
        .fd_table
        .lock_save_irq()
        .insert_with_flags(file, fd_flags)?;
    Ok(fd.as_raw() as usize)
}

pub async fn sys_epoll_ctl(
    ctx: &ProcessCtx,
    epfd: Fd,
    op: i32,
    fd: Fd,
    event_ptr: TUA<EpollEvent>,
) -> Result<usize> {
    let task = ctx.shared();
    let epoll_file = task
        .fd_table
        .lock_save_irq()
        .get(epfd)
        .ok_or(KernelError::BadFd)?;
    let target_file = task
        .fd_table
        .lock_save_irq()
        .get(fd)
        .ok_or(KernelError::BadFd)?;

    let mut lock = epoll_file.lock().await;
    let ops = &mut lock.0;
    let epoll = ops.as_epoll().ok_or(KernelError::InvalidValue)?.get_epoll();
    let mut watches = epoll.watches.lock().await;

    match op {
        EPOLL_CTL_ADD => {
            if watches.contains(fd.as_raw()) {
                return Err(FsError::AlreadyExists.into());
            }
            let event = copy_from_user(event_ptr).await?;
            watches
                .add(fd.as_raw(), event.to_desc(), target_file)
                .map_err(map_err)?;
        }
        EPOLL_CTL_MOD => {
            if !watches.contains(fd.as_raw()) {
                return Err(FsError::NotFound.into());
            }
            let event = copy_from_user(event_ptr).await?;
            watches
                .modify(fd.as_raw(), event.to_desc(), target_file)
                .map_err(map_err)?;
        }
        EPOLL_CTL_DEL => {
            watches.remove(fd.as_raw()).map_err(map_err)?;
        }
        _ => return Err(KernelError::InvalidValue),
    }
    Ok(0)
}

pub async fn sys_epoll_pwait(
    ctx: &ProcessCtx,
    epfd: Fd,
    events_ptr: TUA<EpollEvent>,
    maxevents: i32,
    timeout: i32,
    sigmask: TUA<SigSet>,
    sigsetsize: usize,
) -> Result<usize> {
    let duration = (timeout >= 0).then(|| Duration::from_millis(timeout as u64));
    epoll_pwait_inner(
        ctx, epfd, events_ptr, maxevents, duration, sigmask, sigsetsize,
    )
    .await
}

pub async fn sys_epoll_pwait2(
    ctx: &ProcessCtx,
    epfd: Fd,
    events_ptr: TUA<EpollEvent>,
    maxevents: i32,
    timeout_ptr: TUA<TimeSpec>,
    sigmask: TUA<SigSet>,
    sigsetsize: usize,
) -> Result<usize> {
    let duration = if timeout_ptr.is_null() {
        None
    } else {
        Some(Duration::from(TimeSpec::copy_from_user(timeout_ptr).await?))
    };
    epoll_pwait_inner(
        ctx, epfd, events_ptr, maxevents, duration, sigmask, sigsetsize,
    )
    .await
}

async fn epoll_pwait_inner(
    ctx: &ProcessCtx,
    epfd: Fd,
    events_ptr: TUA<EpollEvent>,
    maxevents: i32,
    timeout: Option<Duration>,
    sigmask: TUA<SigSet>,
    _sigsetsize: usize,
) -> Result<usize> {
    let max_ev = validate_maxevents(maxevents).ok_or(KernelError::InvalidValue)?;
    let task = ctx.shared();
    let epoll_file = task
        .fd_table
        .lock_save_irq()
        .get(epfd)
        .ok_or(KernelError::BadFd)?;

    let mask = if sigmask.is_null() {
        None
    } else {
        Some(copy_from_user(sigmask).await?)
    };

    let old_sigmask = task.sig_mask.load();
    if let Some(mut m) = mask {
        m.remove(SigSet::UNMASKABLE_SIGNALS);
        task.sig_mask.store(m);
    }

    let immediate = timeout.is_some_and(|d| d.is_zero());
    let mut timeout_fut = timeout.filter(|d| !d.is_zero()).map(|d| Box::pin(sleep(d)));

    let fds_and_events: Vec<(EpollEvent, Arc<OpenFile>, PollFlags)> = {
        let mut lock = epoll_file.lock().await;
        let ops = &mut lock.0;
        let epoll = ops.as_epoll().ok_or(KernelError::InvalidValue)?.get_epoll();
        let watches = epoll.watches.lock().await;
        watches
            .iter()
            .map(|(_fd, desc, file)| {
                let flags = PollFlags::from_bits_truncate(desc.events as _);
                (EpollEvent::from_desc(desc), file.clone(), flags)
            })
            .collect()
    };

    type PollFut = Pin<Box<dyn Future<Output = Result<PollFlags>> + Send>>;
    let mut poll_futs: Vec<(EpollEvent, PollFlags, Option<PollFut>)> =
        Vec::with_capacity(fds_and_events.len());
    for (event, file, poll_flags) in fds_and_events {
        let inner_fut = file.poll(poll_flags).await;
        poll_futs.push((event, poll_flags, Some(Box::pin(inner_fut))));
    }

    let mut ready_events: Vec<EpollEvent> = Vec::new();
    let wait_res = poll_fn(|cx| {
        for (event, poll_flags, fut_slot) in poll_futs.iter_mut() {
            let Some(fut) = fut_slot.as_mut() else {
                continue;
            };
            match fut.as_mut().poll(cx) {
                Poll::Ready(Ok(revents)) => {
                    *fut_slot = None;
                    if revents.intersects(*poll_flags) || !revents.is_empty() {
                        let mut out_event = *event;
                        out_event.events = revents.bits() as u32;
                        ready_events.push(out_event);
                        if ready_events.len() == max_ev {
                            break;
                        }
                    }
                }
                Poll::Ready(Err(_)) => *fut_slot = None,
                Poll::Pending => {}
            }
        }

        if !ready_events.is_empty() {
            return Poll::Ready(true);
        }
        if immediate {
            return Poll::Ready(false);
        }
        if let Some(ref mut t) = timeout_fut
            && t.as_mut().poll(cx).is_ready()
        {
            return Poll::Ready(false);
        }
        Poll::Pending
    })
    .interruptable()
    .await;

    if mask.is_some() {
        task.sig_mask.store(old_sigmask);
    }

    match wait_res {
        InterruptResult::Interrupted => Err(KernelError::Interrupted),
        InterruptResult::Uninterrupted(true) => {
            copy_objs_to_user(&ready_events, events_ptr).await?;
            Ok(ready_events.len())
        }
        InterruptResult::Uninterrupted(false) => Ok(0),
    }
}
