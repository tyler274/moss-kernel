use super::fops::FileOps;
use crate::{
    process::fd_table::select::PollFlags,
    sync::{AsyncMutexGuard, Mutex},
};
use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{
    future,
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    task::Poll,
};
use libkernel::{
    error::Result,
    fs::{Inode, OpenFlags, path::Path, pathbuf::PathBuf},
};

static NEXT_OPEN_FILE_ID: AtomicU64 = AtomicU64::new(1);

pub struct FileCtx {
    pub flags: OpenFlags,
    pub pos: u64,
}

impl FileCtx {
    pub fn new(flags: OpenFlags) -> Self {
        Self { flags, pos: 0 }
    }
}

pub struct OpenFile {
    id: u64,
    has_flock: AtomicBool,
    inode: Option<Arc<dyn Inode>>,
    path: Option<PathBuf>,
    state: Mutex<(Box<dyn FileOps>, FileCtx)>,
}

impl OpenFile {
    pub fn new(ops: Box<dyn FileOps>, flags: OpenFlags) -> Self {
        Self {
            id: NEXT_OPEN_FILE_ID.fetch_add(1, Ordering::Relaxed),
            has_flock: AtomicBool::new(false),
            state: Mutex::new((ops, FileCtx::new(flags))),
            inode: None,
            path: None,
        }
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn mark_flock_held(&self) {
        self.has_flock.store(true, Ordering::Release);
    }

    pub fn clear_flock_held(&self) {
        self.has_flock.store(false, Ordering::Release);
    }

    pub fn update(&mut self, inode: Arc<dyn Inode>, path: PathBuf) {
        self.inode = Some(inode);
        self.path = Some(path);
    }

    /// Attaches an inode for a kernel-created file with no pathname.
    pub fn set_inode(&mut self, inode: Arc<dyn Inode>) {
        self.inode = Some(inode);
    }

    pub fn inode(&self) -> Option<Arc<dyn Inode>> {
        self.inode.clone()
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub async fn flags(&self) -> OpenFlags {
        self.state.lock().await.1.flags
    }

    pub async fn set_status_flags(&self, flags: OpenFlags) {
        // F_SETFL changes supported mutable status bits only. In particular,
        // retain the access mode and PIDFD_THREAD (O_EXCL); O_LARGEFILE added
        // by musl is an immutable open flag, not an invalid status request.
        let mutable = OpenFlags::O_APPEND | OpenFlags::O_NONBLOCK;
        let mut state = self.state.lock().await;
        let merged = libkernel_open_flags::merge_status_flags(
            state.1.flags.bits(),
            flags.bits(),
            mutable.bits(),
        );
        state.1.flags = OpenFlags::from_bits_retain(merged);
    }

    pub async fn lock(&self) -> AsyncMutexGuard<'_, (Box<dyn FileOps>, FileCtx)> {
        self.state.lock().await
    }

    pub async fn poll(
        &self,
        flags: PollFlags,
    ) -> impl Future<Output = Result<PollFlags>> + Send + use<> {
        let mut futs = Vec::new();

        {
            let (ops, _) = &mut *self.lock().await;

            if flags.contains(PollFlags::POLLIN) {
                let read_fut = ops.poll_read_ready();

                futs.push(
                    Box::pin(async move { read_fut.await.map(|_| PollFlags::POLLIN) })
                        as Pin<Box<dyn Future<Output = _> + Send>>,
                );
            }

            if flags.contains(PollFlags::POLLOUT) {
                let write_fut = ops.poll_write_ready();

                futs.push(Box::pin(async move {
                    write_fut.await.map(|_| PollFlags::POLLOUT)
                }));
            }
        }

        future::poll_fn(move |cx| {
            let mut flags = PollFlags::empty();

            // If no events were requested, return immediately.
            if futs.is_empty() {
                return Poll::Ready(Ok(PollFlags::empty()));
            }

            for fut in futs.iter_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Ready(Ok(flag)) => flags.insert(flag),
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => continue,
                }
            }

            if flags.is_empty() {
                Poll::Pending
            } else {
                Poll::Ready(Ok(flags))
            }
        })
    }
}

impl Drop for OpenFile {
    fn drop(&mut self) {
        if *self.has_flock.get_mut() {
            crate::fs::syscalls::flock::release_open_file(self.id);
        }
    }
}
