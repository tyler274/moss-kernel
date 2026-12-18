//! DMA-BUF file descriptors for DRM PRIME buffer sharing.
//!
//! `DRM_IOCTL_PRIME_HANDLE_TO_FD` wraps a GEM object's pages in a dma-buf fd
//! that other processes and devices can `mmap` or import. The fd holds a
//! reference to the pages, so they outlive the exporting GEM handle and DRM
//! file until every dma-buf fd, import and mapping is gone.

use alloc::{
    boxed::Box,
    collections::BTreeMap,
    sync::{Arc, Weak},
};
use async_trait::async_trait;
use core::pin::Pin;
use core::sync::atomic::{AtomicU64, Ordering};
use libkernel::error::{KernelError, Result};
use libkernel::fs::{OpenFlags, SeekFrom};
use libkernel::memory::address::UA;

use crate::fs::fops::FileOps;
use crate::fs::open_file::{FileCtx, OpenFile};
use crate::memory::shared_anon::SharedAnon;
use crate::sync::SpinLock;

/// Pages shared through one exported dma-buf.
pub struct DmaBuf {
    backing: Arc<SharedAnon>,
    size: u64,
    file_id: AtomicU64,
}

impl DmaBuf {
    pub fn backing(&self) -> &Arc<SharedAnon> {
        &self.backing
    }

    pub fn size(&self) -> u64 {
        self.size
    }
}

impl Drop for DmaBuf {
    fn drop(&mut self) {
        let id = *self.file_id.get_mut();
        if id != 0 {
            EXPORTED.lock_save_irq().remove(&id);
        }
    }
}

/// Exported dma-bufs by `OpenFile::id`. Import looks the fd up here rather
/// than locking the file, so importing an fd whose lock the caller already
/// holds (for example the DRM fd itself) fails cleanly instead of deadlocking.
static EXPORTED: SpinLock<BTreeMap<u64, Weak<DmaBuf>>> = SpinLock::new(BTreeMap::new());

struct DmaBufFileOps {
    buf: Arc<DmaBuf>,
}

#[async_trait]
impl FileOps for DmaBufFileOps {
    fn anonymous_name(&self) -> Option<&'static str> {
        Some("anon_inode:dmabuf")
    }

    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        Box::pin(async { Ok(()) })
    }

    /// Like Linux, only `SEEK_SET` and `SEEK_END` with a zero offset are
    /// supported, so userspace can query the buffer size.
    async fn seek(&mut self, ctx: &mut FileCtx, pos: SeekFrom) -> Result<u64> {
        ctx.pos = match pos {
            SeekFrom::Start(0) => 0,
            SeekFrom::End(0) => self.buf.size,
            _ => return Err(KernelError::InvalidValue),
        };
        Ok(ctx.pos)
    }

    fn mmap_shared(&mut self, offset: u64, len: usize) -> Option<Result<(Arc<SharedAnon>, u64)>> {
        let fits = u64::try_from(len)
            .ok()
            .filter(|&len| len != 0)
            .and_then(|len| offset.checked_add(len))
            .is_some_and(|end| end <= self.buf.size);
        Some(if fits {
            Ok((self.buf.backing.clone(), offset))
        } else {
            Err(KernelError::InvalidValue)
        })
    }
}

/// Creates a dma-buf file sharing `size` bytes of `backing`. `flags` carries
/// the access mode and `O_CLOEXEC`; a read-only dma-buf refuses writable
/// shared mappings.
pub fn export(backing: Arc<SharedAnon>, size: u64, flags: OpenFlags) -> Arc<OpenFile> {
    let buf = Arc::new(DmaBuf {
        backing,
        size,
        file_id: AtomicU64::new(0),
    });
    let weak = Arc::downgrade(&buf);
    let file = Arc::new(OpenFile::new(
        Box::new(DmaBufFileOps { buf: buf.clone() }),
        flags,
    ));
    buf.file_id.store(file.id(), Ordering::Relaxed);
    EXPORTED.lock_save_irq().insert(file.id(), weak);
    file
}

/// Returns the dma-buf behind `file`, or `None` if it is not a dma-buf.
pub fn lookup(file: &OpenFile) -> Option<Arc<DmaBuf>> {
    EXPORTED
        .lock_save_irq()
        .get(&file.id())
        .and_then(Weak::upgrade)
}
