//! DMA-BUF file descriptors for DRM PRIME buffer sharing (`virtio-gpu` and
//! `nvidia-drm` GEM object export/import).
//!
//! `DRM_IOCTL_PRIME_HANDLE_TO_FD` wraps a GEM object's pages in a dma-buf fd
//! that other processes and devices can `mmap`, `DMA_BUF_IOCTL_SYNC`, or
//! import. The fd holds a reference to the pages, so they outlive the
//! exporting GEM handle and DRM file until every dma-buf fd, import and
//! mapping is gone.

use alloc::{
    boxed::Box,
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};
use async_trait::async_trait;
use core::mem::{align_of, size_of};
use core::pin::Pin;
use core::sync::atomic::{AtomicU64, Ordering, fence};
use libkernel::error::{FsError, KernelError, Result};
use libkernel::fs::{OpenFlags, SeekFrom};
use libkernel::memory::PAGE_SIZE;
use libkernel::memory::address::{TUA, UA};
use libkernel_security::{SecurityError, toctou::SingleFetchGuard};

use crate::fs::fops::FileOps;
use crate::fs::open_file::{FileCtx, OpenFile};
use crate::memory::shared_anon::SharedAnon;
use crate::memory::uaccess::{UserCopyable, copy_from_user};
use crate::sync::SpinLock;

/// Linux `DMA_BUF_IOCTL_SYNC`: `_IOW('b', 0, struct dma_buf_sync)`.
pub const DMA_BUF_IOCTL_SYNC: usize = 0x4008_6200;
/// `DMA_BUF_SYNC_READ`.
pub const DMA_BUF_SYNC_READ: u64 = 1 << 0;
/// `DMA_BUF_SYNC_WRITE`.
pub const DMA_BUF_SYNC_WRITE: u64 = 1 << 1;
/// `DMA_BUF_SYNC_END`.
pub const DMA_BUF_SYNC_END: u64 = 1 << 2;
/// Mask of valid `dma_buf_sync::flags` bits.
pub const DMA_BUF_SYNC_VALID_FLAGS_MASK: u64 =
    DMA_BUF_SYNC_READ | DMA_BUF_SYNC_WRITE | DMA_BUF_SYNC_END;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DmaBufSync {
    flags: u64,
}

const _: () = {
    assert!(size_of::<DmaBufSync>() == 8);
    assert!(align_of::<DmaBufSync>() == 8);
};

// SAFETY: `DmaBufSync` is a plain `#[repr(C)]` `u64` Linux UAPI struct.
unsafe impl UserCopyable for DmaBufSync {}

/// Provenance metadata describing which DRM driver exported a [`DmaBuf`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaBufOrigin {
    /// Generic dumb/GEM buffer exported via `drm.rs`.
    GenericGem,
    /// `nvidia-drm` GEM buffer exported for an attached `0x10DE` GPU.
    #[allow(dead_code)] // Constructed by `export_nvidia_gem` for `nvidia-drm` PRIME callers.
    NvidiaGem(NvidiaGemMeta),
}

/// Geometry and device identity attached to an exported `nvidia-drm` GEM buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvidiaGemMeta {
    /// Index into attached NVIDIA GPUs (`0` for `/dev/nvidia0`).
    pub gpu_index: u32,
    /// Framebuffer width in pixels.
    pub width: u32,
    /// Framebuffer height in pixels.
    pub height: u32,
    /// Row stride in bytes.
    pub pitch: u32,
    /// DRM fourcc format code (e.g. `DRM_FORMAT_XRGB8888`).
    pub fourcc: u32,
}

/// Callback invoked when an exporter evicts or moves a [`DmaBuf`]'s backing pages.
pub type MoveNotifyFn = Arc<dyn Fn() + Send + Sync>;

/// Pages shared through one exported dma-buf.
pub struct DmaBuf {
    backing: Arc<SharedAnon>,
    size: u64,
    #[allow(dead_code)] // Read via `DmaBuf::origin` by `nvidia-drm` PRIME importers.
    origin: DmaBufOrigin,
    file_id: AtomicU64,
    next_listener_id: AtomicU64,
    move_listeners: SpinLock<BTreeMap<u64, MoveNotifyFn>>,
}

impl DmaBuf {
    pub fn backing(&self) -> &Arc<SharedAnon> {
        &self.backing
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    #[allow(dead_code)] // Public metadata accessor for `nvidia-drm` PRIME importers.
    pub fn origin(&self) -> DmaBufOrigin {
        self.origin
    }

    /// Registers an eviction callback fired by [`DmaBuf::move_notify`].
    /// Returns a unique listener token for [`DmaBuf::unregister_move_notify`].
    pub fn register_move_notify(&self, cb: MoveNotifyFn) -> u64 {
        let id = self.next_listener_id.fetch_add(1, Ordering::Relaxed);
        self.move_listeners.lock_save_irq().insert(id, cb);
        id
    }

    /// Removes a previously registered eviction callback.
    pub fn unregister_move_notify(&self, id: u64) -> bool {
        self.move_listeners.lock_save_irq().remove(&id).is_some()
    }

    /// Notifies all registered importers that backing storage is moving or being evicted.
    ///
    /// Clones callback handles and drops `move_listeners` before invoking any callback
    /// so importers (such as RDMA `DmaGate::revoke`) cannot deadlock on lock nesting.
    #[allow(dead_code)] // Triggered by exporters on eviction and exercised by tests.
    pub fn move_notify(&self) -> usize {
        let callbacks: Vec<MoveNotifyFn> = self
            .move_listeners
            .lock_save_irq()
            .values()
            .cloned()
            .collect();
        let count = callbacks.len();
        for cb in callbacks {
            cb();
        }
        count
    }

    /// Number of currently registered `move_notify` listeners.
    #[allow(dead_code)]
    pub fn move_listener_count(&self) -> usize {
        self.move_listeners.lock_save_irq().len()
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

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        match request {
            DMA_BUF_IOCTL_SYNC => {
                let sync = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<DmaBufSync>::from_value(argp)).await?,
                )
                .validate(|s| {
                    if (s.flags & !DMA_BUF_SYNC_VALID_FLAGS_MASK) != 0 {
                        Err(SecurityError::Einval)
                    } else {
                        Ok(())
                    }
                })
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                let _ = sync.flags;
                // Establish CPU/device visibility ordering across sync boundaries.
                fence(Ordering::AcqRel);
                Ok(0)
            }
            _ => Err(KernelError::NotATty),
        }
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

/// Creates a dma-buf file sharing `size` bytes of `backing` with explicit
/// [`DmaBufOrigin`] metadata.
pub fn export_with_origin(
    backing: Arc<SharedAnon>,
    size: u64,
    flags: OpenFlags,
    origin: DmaBufOrigin,
) -> Arc<OpenFile> {
    let buf = Arc::new(DmaBuf {
        backing,
        size,
        origin,
        file_id: AtomicU64::new(0),
        next_listener_id: AtomicU64::new(1),
        move_listeners: SpinLock::new(BTreeMap::new()),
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

/// Creates a dma-buf file sharing `size` bytes of `backing`. `flags` carries
/// the access mode and `O_CLOEXEC`; a read-only dma-buf refuses writable
/// shared mappings.
pub fn export(backing: Arc<SharedAnon>, size: u64, flags: OpenFlags) -> Arc<OpenFile> {
    export_with_origin(backing, size, flags, DmaBufOrigin::GenericGem)
}

/// Exports an `nvidia-drm` GEM object as a PRIME `dma-buf`.
///
/// Gracefully returns `FsError::NoDevice` when no PCI `0x10DE` GPU is attached
/// (or `meta.gpu_index` is out of range). Validates non-zero, page-aligned
/// `size` and non-zero scanout geometry when provided.
#[allow(dead_code)] // Consumed by `nvidia-drm` PRIME export outside this track's file scope.
pub fn export_nvidia_gem(
    backing: Arc<SharedAnon>,
    size: u64,
    flags: OpenFlags,
    meta: NvidiaGemMeta,
) -> Result<Arc<OpenFile>> {
    let gpu_count = crate::drivers::gpu::nvidia::chardev::attached_gpus().len();
    if (meta.gpu_index as usize) >= gpu_count {
        return Err(FsError::NoDevice.into());
    }
    if size == 0 || !size.is_multiple_of(PAGE_SIZE as u64) {
        return Err(KernelError::InvalidValue);
    }
    if (meta.width == 0) != (meta.height == 0) {
        return Err(KernelError::InvalidValue);
    }
    if meta.width != 0
        && (meta.pitch == 0
            || (meta.pitch as u64)
                .checked_mul(meta.height as u64)
                .is_none_or(|b| b > size))
    {
        return Err(KernelError::InvalidValue);
    }
    Ok(export_with_origin(
        backing,
        size,
        flags,
        DmaBufOrigin::NvidiaGem(meta),
    ))
}

/// Returns the number of live exported dma-buf objects currently tracked.
pub fn exported_count() -> usize {
    EXPORTED
        .lock_save_irq()
        .values()
        .filter(|w| w.strong_count() > 0)
        .count()
}

/// Returns the dma-buf behind `file`, or `None` if it is not a dma-buf.
pub fn lookup(file: &OpenFile) -> Option<Arc<DmaBuf>> {
    EXPORTED
        .lock_save_irq()
        .get(&file.id())
        .and_then(Weak::upgrade)
}
