//! Linux `inotify` kernel facade backed by the pure-safe `#![forbid(unsafe_code)]`
//! crate [`libkernel_inotify`].

use alloc::{
    boxed::Box,
    sync::{Arc, Weak},
};
use async_trait::async_trait;
use core::{
    ffi::c_char,
    future::Future,
    mem::size_of,
    pin::Pin,
    sync::atomic::{AtomicU32, AtomicUsize, Ordering},
};
use libkernel::{
    error::{FsError, KernelError, Result},
    fs::{FileType, Inode, InodeId, OpenFlags, attr::AccessMode, path::Path},
    memory::address::{TUA, UA},
};
pub use libkernel_inotify::{
    IN_ACCESS, IN_ATTRIB, IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_DONT_FOLLOW, IN_IGNORED,
    IN_ISDIR, IN_MODIFY, IN_MOVE_SELF, IN_MOVED_FROM, IN_MOVED_TO, IN_ONLYDIR,
};
use libkernel_inotify::{
    InotifyError, InotifyRegistry, InotifyState, PopEventOutcome, validate_watch_mask,
};

use crate::{
    drivers::timer::sleep,
    fs::{
        VFS,
        fops::FileOps,
        open_file::{FileCtx, OpenFile},
    },
    memory::uaccess::{copy_to_user, copy_to_user_slice, cstr::UserCStr},
    process::fd_table::{Fd, FdFlags},
    sched::syscall_ctx::ProcessCtx,
    sync::{Mutex, OnceLock},
};

const INOTIFY_READ_FLAGS: u32 = OpenFlags::O_NONBLOCK.bits() | OpenFlags::O_CLOEXEC.bits();

static NEXT_INOTIFY_INSTANCE_ID: AtomicUsize = AtomicUsize::new(1);
static NEXT_INOTIFY_COOKIE: AtomicU32 = AtomicU32::new(1);
static INOTIFY_REGISTRY: OnceLock<Mutex<InotifyRegistry<Weak<InotifyInner>>>> = OnceLock::new();

fn registry() -> &'static Mutex<InotifyRegistry<Weak<InotifyInner>>> {
    INOTIFY_REGISTRY.get_or_init(|| Mutex::new(InotifyRegistry::new()))
}

fn inode_key(id: InodeId) -> u128 {
    ((id.fs_id() as u128) << 64) | (id.inode_id() as u128)
}

fn map_err(err: InotifyError) -> KernelError {
    match err {
        InotifyError::InvalidValue => KernelError::InvalidValue,
        InotifyError::AlreadyExists => FsError::AlreadyExists.into(),
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default, libkernel::pod::Pod)]
#[pod(crate = libkernel)]
pub struct InotifyEvent {
    pub wd: i32,
    pub mask: u32,
    pub cookie: u32,
    pub len: u32,
}

crate::impl_user_copyable_pod!(InotifyEvent);

pub struct Inotify {
    inner: Arc<InotifyInner>,
}

impl Inotify {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(InotifyInner {
                id: NEXT_INOTIFY_INSTANCE_ID.fetch_add(1, Ordering::Relaxed),
                state: Mutex::new(InotifyState::new()),
            }),
        }
    }

    async fn read_impl(&mut self, buf: UA, count: usize, nonblock: bool) -> Result<usize> {
        if count < size_of::<InotifyEvent>() {
            return Err(KernelError::InvalidValue);
        }

        let mut dst = buf;
        let mut bytes_read = 0usize;

        loop {
            let outcome = self
                .inner
                .state
                .lock()
                .await
                .pop_fitting(count - bytes_read);

            let event = match outcome {
                PopEventOutcome::Event(ev) => ev,
                PopEventOutcome::TooSmall if bytes_read == 0 => {
                    return Err(KernelError::InvalidValue);
                }
                PopEventOutcome::TooSmall => return Ok(bytes_read),
                PopEventOutcome::Empty if bytes_read > 0 => return Ok(bytes_read),
                PopEventOutcome::Empty if nonblock => return Err(KernelError::TryAgain),
                PopEventOutcome::Empty => {
                    sleep(core::time::Duration::from_millis(10)).await;
                    continue;
                }
            };

            let hdr = InotifyEvent {
                wd: event.header.wd,
                mask: event.header.mask,
                cookie: event.header.cookie,
                len: event.header.len,
            };
            copy_to_user(TUA::from_value(dst.value()), hdr).await?;
            dst = dst.add_bytes(size_of::<InotifyEvent>());
            if !event.name.is_empty() {
                copy_to_user_slice(&event.name, dst).await?;
                dst = dst.add_bytes(event.name.len());
            }

            bytes_read += event.total_len();
            if bytes_read == count {
                return Ok(bytes_read);
            }
        }
    }
}

#[async_trait]
impl FileOps for Inotify {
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
            loop {
                if !inner.state.lock().await.is_empty() {
                    return Ok(());
                }
                sleep(core::time::Duration::from_millis(10)).await;
            }
        })
    }

    async fn release(&mut self, _ctx: &FileCtx) -> Result<()> {
        self.inner.release_all_watches().await;
        Ok(())
    }

    fn as_inotify(&mut self) -> Option<&mut crate::process::inotify::Inotify> {
        Some(self)
    }
}

struct InotifyInner {
    id: usize,
    state: Mutex<InotifyState>,
}

impl InotifyInner {
    async fn add_watch(self: &Arc<Self>, inode: Arc<dyn Inode>, mask: u32) -> Result<i32> {
        let key = inode_key(inode.id());
        let outcome = self
            .state
            .lock()
            .await
            .add_or_update_watch(key, mask)
            .map_err(map_err)?;
        if outcome.newly_added {
            registry()
                .lock()
                .await
                .add_watch(key, self.id, outcome.wd, Arc::downgrade(self));
        }
        Ok(outcome.wd)
    }

    async fn rm_watch(&self, wd: i32) -> Result<()> {
        let key = self.state.lock().await.remove_watch(wd).map_err(map_err)?;
        registry().lock().await.remove_watch(key, self.id, wd);
        self.state
            .lock()
            .await
            .enqueue_unconditional(wd, IN_IGNORED, 0, None);
        Ok(())
    }

    async fn release_all_watches(&self) {
        let removed = self.state.lock().await.release_all();
        let mut reg = registry().lock().await;
        for (key, wd) in removed {
            reg.remove_watch(key, self.id, wd);
        }
    }
}

async fn dispatch_event(id: InodeId, mask: u32, cookie: u32, name: Option<&str>) {
    let deliveries = registry()
        .lock()
        .await
        .collect_live(inode_key(id), Weak::upgrade);
    for (wd, inner) in deliveries {
        let _ = inner
            .state
            .lock()
            .await
            .enqueue_filtered(wd, mask, cookie, name);
    }
}

#[expect(unused)]
pub async fn notify_access(id: InodeId) {
    dispatch_event(id, IN_ACCESS, 0, None).await;
}

pub async fn notify_modify(id: InodeId) {
    dispatch_event(id, IN_MODIFY, 0, None).await;
}

pub async fn notify_attrib(id: InodeId) {
    dispatch_event(id, IN_ATTRIB, 0, None).await;
}

pub async fn notify_create(parent_id: InodeId, name: &str, is_dir: bool) {
    let mask = IN_CREATE | if is_dir { IN_ISDIR } else { 0 };
    dispatch_event(parent_id, mask, 0, Some(name)).await;
}

pub async fn notify_delete(parent_id: InodeId, name: &str, is_dir: bool) {
    let mask = IN_DELETE | if is_dir { IN_ISDIR } else { 0 };
    dispatch_event(parent_id, mask, 0, Some(name)).await;
}

pub async fn notify_delete_self(id: InodeId, is_dir: bool) {
    let mask = IN_DELETE_SELF | if is_dir { IN_ISDIR } else { 0 };
    dispatch_event(id, mask, 0, None).await;
}

pub async fn notify_move(
    old_parent_id: InodeId,
    old_name: &str,
    new_parent_id: InodeId,
    new_name: &str,
    target_id: InodeId,
    is_dir: bool,
) {
    let cookie = NEXT_INOTIFY_COOKIE.fetch_add(1, Ordering::Relaxed);
    let dir_flag = if is_dir { IN_ISDIR } else { 0 };
    dispatch_event(
        old_parent_id,
        IN_MOVED_FROM | dir_flag,
        cookie,
        Some(old_name),
    )
    .await;
    dispatch_event(
        new_parent_id,
        IN_MOVED_TO | dir_flag,
        cookie,
        Some(new_name),
    )
    .await;
    dispatch_event(target_id, IN_MOVE_SELF | dir_flag, cookie, None).await;
}

pub async fn sys_inotify_init1(ctx: &ProcessCtx, flags: u32) -> Result<usize> {
    if flags & !INOTIFY_READ_FLAGS != 0 {
        return Err(KernelError::InvalidValue);
    }
    let file_flags = if flags & OpenFlags::O_NONBLOCK.bits() != 0 {
        OpenFlags::O_NONBLOCK
    } else {
        OpenFlags::empty()
    };
    let fd_flags = if flags & OpenFlags::O_CLOEXEC.bits() != 0 {
        FdFlags::CLOEXEC
    } else {
        FdFlags::empty()
    };
    let file = Arc::new(OpenFile::new(Box::new(Inotify::new()), file_flags));
    let fd = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .insert_with_flags(file, fd_flags)?;
    Ok(fd.as_raw() as usize)
}

pub async fn sys_inotify_add_watch(
    ctx: &ProcessCtx,
    fd: Fd,
    pathname: TUA<c_char>,
    mask: u32,
) -> Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    if !validate_watch_mask(mask) {
        return Err(KernelError::InvalidValue);
    }

    let task = ctx.shared().clone();
    let mut buf = [0; 1024];
    let path = Path::new(
        UserCStr::from_ptr(pathname)
            .copy_from_user(&mut buf)
            .await?,
    );
    let cwd = task.cwd.lock_save_irq().0.clone();

    let inode = if mask & IN_DONT_FOLLOW != 0 {
        VFS.resolve_path_nofollow(path, cwd, &task).await?
    } else {
        VFS.resolve_path(path, cwd, &task).await?
    };

    let attr = inode.getattr().await?;
    if mask & IN_ONLYDIR != 0 && attr.file_type != FileType::Directory {
        return Err(FsError::NotADirectory.into());
    }
    {
        let creds = task.creds.lock_save_irq();
        if attr
            .check_access(creds.euid(), creds.egid(), creds.caps(), AccessMode::R_OK)
            .is_err()
        {
            return Err(FsError::PermissionDenied.into());
        }
    }

    let inotify_file = task
        .fd_table
        .lock_save_irq()
        .get(fd)
        .ok_or(KernelError::BadFd)?;
    let (ops, _) = &mut *inotify_file.lock().await;
    let inotify = ops.as_inotify().ok_or(KernelError::InvalidValue)?;
    Ok(inotify.inner.add_watch(inode, mask).await? as usize)
}

pub async fn sys_inotify_rm_watch(ctx: &ProcessCtx, fd: Fd, wd: i32) -> Result<usize> {
    let task = ctx.shared().clone();
    let inotify_file = task
        .fd_table
        .lock_save_irq()
        .get(fd)
        .ok_or(KernelError::BadFd)?;
    let (ops, _) = &mut *inotify_file.lock().await;
    let inotify = ops.as_inotify().ok_or(KernelError::InvalidValue)?;
    inotify.inner.rm_watch(wd).await?;
    Ok(0)
}
