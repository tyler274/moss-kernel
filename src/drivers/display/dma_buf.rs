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
use libkernel::memory::address::{TUA, UA};
use libkernel_security::{SecurityError, toctou::SingleFetchGuard};
use moss_nv_shim::prime::{
    self, DMA_BUF_NAME_LEN, NvidiaPrimeMeta, PrimeError, sanitize_dmabuf_name, validate_export,
    validate_import, validate_sync_flags,
};

use crate::fs::fops::FileOps;
use crate::fs::open_file::{FileCtx, OpenFile};
use crate::memory::shared_anon::SharedAnon;
use crate::memory::uaccess::{UserCopyable, copy_from_user};
use crate::sync::SpinLock;

/// Maximum buffer size accepted for PRIME `dma-buf` export/import (64 MiB).
pub const MAX_DMA_BUF_BYTES: u64 = 64 * 1024 * 1024;
/// Linux `DMA_BUF_IOCTL_SYNC`: `_IOW('b', 0, struct dma_buf_sync)`.
pub const DMA_BUF_IOCTL_SYNC: usize = prime::DMA_BUF_IOCTL_SYNC as usize;
/// Linux `DMA_BUF_SET_NAME_A`: `_IOW('b', 1, __u32)`.
pub const DMA_BUF_SET_NAME_A: usize = prime::DMA_BUF_SET_NAME_A as usize;
/// Linux `DMA_BUF_SET_NAME_B`: `_IOW('b', 1, __u64)`.
pub const DMA_BUF_SET_NAME_B: usize = prime::DMA_BUF_SET_NAME_B as usize;
/// `DMA_BUF_SYNC_READ`.
#[allow(dead_code)]
pub const DMA_BUF_SYNC_READ: u64 = prime::DMA_BUF_SYNC_READ;
/// `DMA_BUF_SYNC_WRITE`.
#[allow(dead_code)]
pub const DMA_BUF_SYNC_WRITE: u64 = prime::DMA_BUF_SYNC_WRITE;
/// `DMA_BUF_SYNC_END`.
#[allow(dead_code)]
pub const DMA_BUF_SYNC_END: u64 = prime::DMA_BUF_SYNC_END;
/// Mask of valid `dma_buf_sync::flags` bits.
#[allow(dead_code)]
pub const DMA_BUF_SYNC_VALID_FLAGS_MASK: u64 = prime::DMA_BUF_SYNC_VALID_FLAGS_MASK;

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

impl NvidiaGemMeta {
    /// Converts to the pure-safe `moss-nv-shim` validation metadata type.
    pub const fn to_shim(self) -> NvidiaPrimeMeta {
        NvidiaPrimeMeta {
            gpu_index: self.gpu_index,
            width: self.width,
            height: self.height,
            pitch: self.pitch,
            fourcc: self.fourcc,
        }
    }
}

fn map_prime_err(err: PrimeError) -> KernelError {
    match err {
        PrimeError::NoDevice => FsError::NoDevice.into(),
        _ => KernelError::InvalidValue,
    }
}

/// Callback invoked when an exporter evicts or moves a [`DmaBuf`]'s backing pages.
pub type MoveNotifyFn = Arc<dyn Fn() + Send + Sync>;

/// Pages shared through one exported dma-buf.
pub struct DmaBuf {
    backing: Arc<SharedAnon>,
    size: u64,
    #[allow(dead_code)] // Read via `DmaBuf::origin` by `nvidia-drm` PRIME importers.
    origin: DmaBufOrigin,
    name: SpinLock<([u8; DMA_BUF_NAME_LEN], usize)>,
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

    /// Returns a copy of the optional `DMA_BUF_SET_NAME` label and its length.
    #[allow(dead_code)]
    pub fn name(&self) -> ([u8; DMA_BUF_NAME_LEN], usize) {
        *self.name.lock_save_irq()
    }

    /// Replaces the `DMA_BUF_SET_NAME` label after validating ASCII bounds.
    pub fn set_name(&self, raw: &[u8]) -> Result<()> {
        let sanitized = sanitize_dmabuf_name(raw).map_err(map_prime_err)?;
        *self.name.lock_save_irq() = sanitized;
        Ok(())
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
                    if validate_sync_flags(s.flags).is_err() {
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
            DMA_BUF_SET_NAME_A | DMA_BUF_SET_NAME_B => {
                // Read byte-by-byte up to DMA_BUF_NAME_LEN so a short string near
                // a page boundary never faults past its NUL terminator.
                let mut raw = [0u8; DMA_BUF_NAME_LEN];
                for (i, slot) in raw.iter_mut().enumerate() {
                    let addr = argp.checked_add(i).ok_or(KernelError::Fault)?;
                    let byte: u8 = copy_from_user(TUA::<u8>::from_value(addr)).await?;
                    if byte == 0 {
                        break;
                    }
                    *slot = byte;
                }
                self.buf.set_name(&raw)?;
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
        name: SpinLock::new(([0u8; DMA_BUF_NAME_LEN], 0)),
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
    validate_export(gpu_count, size, MAX_DMA_BUF_BYTES, meta.to_shim()).map_err(map_prime_err)?;
    Ok(export_with_origin(
        backing,
        size,
        flags,
        DmaBufOrigin::NvidiaGem(meta),
    ))
}

/// Validates an imported [`DmaBuf`] against DRM size and `nvidia-drm` geometry
/// invariants before inserting a GEM handle.
pub fn validate_import_for_drm(buf: &DmaBuf, max_bytes: u64) -> Result<()> {
    let meta = match buf.origin() {
        DmaBufOrigin::NvidiaGem(m) => Some(m.to_shim()),
        DmaBufOrigin::GenericGem => None,
    };
    validate_import(buf.size(), max_bytes, meta).map_err(map_prime_err)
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
