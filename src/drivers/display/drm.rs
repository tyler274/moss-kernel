use alloc::{boxed::Box, collections::BTreeMap, sync::Arc};
use async_trait::async_trait;
use core::mem::{align_of, size_of};
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, Ordering};
use libkernel::driver::CharDevDescriptor;
use libkernel::error::{FsError, KernelError, Result};
use libkernel::fs::OpenFlags;
use libkernel::fs::attr::FilePermissions;
use libkernel::memory::PAGE_SIZE;
use libkernel::memory::address::{TUA, UA};

use crate::drivers::display::system_display;
use crate::drivers::fs::dev::devfs;
use crate::drivers::init::PlatformBus;
use crate::drivers::{CharDriver, DriverManager, OpenableDevice, ReservedMajors};
use crate::fs::fops::FileOps;
use crate::fs::open_file::{FileCtx, OpenFile};
use crate::kernel_driver;
use crate::memory::shared_anon::SharedAnon;
use crate::memory::uaccess::{
    UserCopyable, copy_from_user, copy_to_user, copy_to_user_slice, validate_user_buf,
};
use crate::sync::SpinLock;
use libkernel_security::{SecurityError, toctou::SingleFetchGuard};

const DRM_IOCTL_VERSION: usize = 0xC040_6400;
const DRM_IOCTL_GEM_CLOSE: usize = 0x4008_6409;
const DRM_IOCTL_GEM_FLINK: usize = 0xC008_640A;
const DRM_IOCTL_GEM_OPEN: usize = 0xC010_640B;
const DRM_IOCTL_GET_CAP: usize = 0xC010_640C;
const DRM_IOCTL_SET_CLIENT_CAP: usize = 0x4010_640D;
const DRM_IOCTL_MODE_GETRESOURCES: usize = 0xC040_64A0;
const DRM_IOCTL_MODE_CREATE_DUMB: usize = 0xC020_64B2;
const DRM_IOCTL_MODE_MAP_DUMB: usize = 0xC010_64B3;
const DRM_IOCTL_MODE_DESTROY_DUMB: usize = 0xC004_64B4;

const DRM_CAP_DUMB_BUFFER: u64 = 1;
const DRM_CAP_TIMESTAMP_MONOTONIC: u64 = 6;

const DEFAULT_CRTC_ID: u32 = 100;
const DEFAULT_CONNECTOR_ID: u32 = 200;
const DEFAULT_ENCODER_ID: u32 = 300;

/// Bound per-fd dumb buffer allocations and single buffer size to prevent OOM.
const MAX_DUMB_BUFFERS_PER_FD: usize = 256;
const MAX_DUMB_BUFFER_BYTES: u64 = 64 * 1024 * 1024;

#[repr(C)]
#[derive(Clone, Copy)]
struct DrmVersion {
    version_major: i32,
    version_minor: i32,
    version_patchlevel: i32,
    _pad0: u32,
    name_len: usize,
    name: usize,
    date_len: usize,
    date: usize,
    desc_len: usize,
    desc: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DrmGetCap {
    capability: u64,
    value: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DrmModeCardRes {
    fb_id_ptr: u64,
    crtc_id_ptr: u64,
    connector_id_ptr: u64,
    encoder_id_ptr: u64,
    count_fbs: u32,
    count_crtcs: u32,
    count_connectors: u32,
    count_encoders: u32,
    min_width: u32,
    max_width: u32,
    min_height: u32,
    max_height: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DrmModeCreateDumb {
    height: u32,
    width: u32,
    bpp: u32,
    flags: u32,
    handle: u32,
    pitch: u32,
    size: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DrmModeMapDumb {
    handle: u32,
    pad: u32,
    offset: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DrmModeDestroyDumb {
    handle: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DrmGemClose {
    handle: u32,
    pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DrmGemFlink {
    handle: u32,
    name: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DrmGemOpen {
    name: u32,
    handle: u32,
    size: u64,
}

const _: () = {
    assert!(size_of::<DrmVersion>() == 64);
    assert!(align_of::<DrmVersion>() == 8);
    assert!(size_of::<DrmGetCap>() == 16);
    assert!(size_of::<DrmModeCardRes>() == 64);
    assert!(size_of::<DrmModeCreateDumb>() == 32);
    assert!(size_of::<DrmModeMapDumb>() == 16);
    assert!(size_of::<DrmModeDestroyDumb>() == 4);
    assert!(size_of::<DrmGemClose>() == 8);
    assert!(size_of::<DrmGemFlink>() == 8);
    assert!(size_of::<DrmGemOpen>() == 16);
};

// SAFETY: Every DRM ABI struct above is `#[repr(C)]`, `Copy`, and plain data.
unsafe impl UserCopyable for DrmVersion {}
unsafe impl UserCopyable for DrmGetCap {}
unsafe impl UserCopyable for DrmModeCardRes {}
unsafe impl UserCopyable for DrmModeCreateDumb {}
unsafe impl UserCopyable for DrmModeMapDumb {}
unsafe impl UserCopyable for DrmModeDestroyDumb {}
unsafe impl UserCopyable for DrmGemClose {}
unsafe impl UserCopyable for DrmGemFlink {}
unsafe impl UserCopyable for DrmGemOpen {}

struct DumbBuffer {
    map_offset: u64,
    size: u64,
    backing: Arc<SharedAnon>,
}

struct DrmFileOps {
    next_handle: u32,
    dumb_buffers: SpinLock<BTreeMap<u32, DumbBuffer>>,
}

impl DrmFileOps {
    fn new() -> Self {
        Self {
            next_handle: 1,
            dumb_buffers: SpinLock::new(BTreeMap::new()),
        }
    }
}

async fn copy_drm_string(ptr: usize, len_field: &mut usize, value: &[u8]) -> Result<()> {
    let user_cap = *len_field;
    *len_field = value.len();
    if ptr != 0 && user_cap > 0 {
        let to_copy = user_cap.min(value.len());
        validate_user_buf(UA::from_value(ptr), to_copy)?;
        copy_to_user_slice(&value[..to_copy], UA::from_value(ptr)).await?;
        if user_cap > to_copy {
            let nul_addr = ptr.checked_add(to_copy).ok_or(KernelError::Fault)?;
            copy_to_user(TUA::<u8>::from_value(nul_addr), 0u8).await?;
        }
    }
    Ok(())
}

#[async_trait]
impl FileOps for DrmFileOps {
    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Ok(0)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        Box::pin(async { Ok(()) })
    }

    fn mmap_shared(&mut self, offset: u64, len: usize) -> Option<Result<(Arc<SharedAnon>, u64)>> {
        if len == 0 {
            return Some(Err(KernelError::InvalidValue));
        }
        let Ok(map_len) = u64::try_from(len) else {
            return Some(Err(KernelError::InvalidValue));
        };
        let Some(end) = offset.checked_add(map_len) else {
            return Some(Err(KernelError::InvalidValue));
        };
        let guard = self.dumb_buffers.lock_save_irq();
        for buf in guard.values() {
            if let Some(buf_end) = buf.map_offset.checked_add(buf.size)
                && offset >= buf.map_offset
                && end <= buf_end
            {
                return Some(Ok((buf.backing.clone(), offset - buf.map_offset)));
            }
        }
        Some(Err(KernelError::InvalidValue))
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        match request {
            DRM_IOCTL_VERSION => {
                let mut ver = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<DrmVersion>::from_value(argp)).await?,
                )
                .validate(|_| Ok(()))
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                ver.version_major = 1;
                ver.version_minor = 0;
                ver.version_patchlevel = 0;
                let has_nvidia = !crate::drivers::gpu::nvidia::chardev::attached_gpus().is_empty();
                let (driver_name, desc) = if has_nvidia {
                    (
                        b"nvidia-drm".as_slice(),
                        b"NVIDIA DRM kernel mode setting".as_slice(),
                    )
                } else if system_display().is_some() {
                    (b"virtio_gpu".as_slice(), b"Moss VirtIO-GPU DRM".as_slice())
                } else {
                    (
                        b"moss_drm".as_slice(),
                        b"Moss DRM Display Driver".as_slice(),
                    )
                };
                copy_drm_string(ver.name, &mut ver.name_len, driver_name).await?;
                copy_drm_string(ver.date, &mut ver.date_len, b"20261216").await?;
                copy_drm_string(ver.desc, &mut ver.desc_len, desc).await?;
                copy_to_user(TUA::<DrmVersion>::from_value(argp), ver).await?;
                Ok(0)
            }
            DRM_IOCTL_GET_CAP => {
                let mut cap = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<DrmGetCap>::from_value(argp)).await?,
                )
                .validate(|_| Ok(()))
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                cap.value = match cap.capability {
                    DRM_CAP_DUMB_BUFFER | DRM_CAP_TIMESTAMP_MONOTONIC => 1,
                    _ => 0,
                };
                copy_to_user(TUA::<DrmGetCap>::from_value(argp), cap).await?;
                Ok(0)
            }
            DRM_IOCTL_SET_CLIENT_CAP => Ok(0),
            DRM_IOCTL_GEM_CLOSE => {
                let req = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<DrmGemClose>::from_value(argp)).await?,
                )
                .validate(|r| {
                    if r.handle == 0 {
                        Err(SecurityError::Einval)
                    } else {
                        Ok(())
                    }
                })
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                if self
                    .dumb_buffers
                    .lock_save_irq()
                    .remove(&req.handle)
                    .is_none()
                {
                    return Err(KernelError::InvalidValue);
                }
                Ok(0)
            }
            DRM_IOCTL_GEM_FLINK => {
                let mut req = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<DrmGemFlink>::from_value(argp)).await?,
                )
                .validate(|r| {
                    if r.handle == 0 {
                        Err(SecurityError::Einval)
                    } else {
                        Ok(())
                    }
                })
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                if !self.dumb_buffers.lock_save_irq().contains_key(&req.handle) {
                    return Err(KernelError::InvalidValue);
                }
                req.name = req.handle;
                copy_to_user(TUA::<DrmGemFlink>::from_value(argp), req).await?;
                Ok(0)
            }
            DRM_IOCTL_GEM_OPEN => {
                let mut req = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<DrmGemOpen>::from_value(argp)).await?,
                )
                .validate(|r| {
                    if r.name == 0 {
                        Err(SecurityError::Einval)
                    } else {
                        Ok(())
                    }
                })
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                let size = self
                    .dumb_buffers
                    .lock_save_irq()
                    .get(&req.name)
                    .map(|b| b.size)
                    .ok_or(FsError::NotFound)?;
                req.handle = req.name;
                req.size = size;
                copy_to_user(TUA::<DrmGemOpen>::from_value(argp), req).await?;
                Ok(0)
            }
            DRM_IOCTL_MODE_GETRESOURCES => {
                let mut res = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<DrmModeCardRes>::from_value(argp)).await?,
                )
                .validate(|_| Ok(()))
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                if res.crtc_id_ptr != 0 && res.count_crtcs >= 1 {
                    copy_to_user(
                        TUA::<u32>::from_value(res.crtc_id_ptr as usize),
                        DEFAULT_CRTC_ID,
                    )
                    .await?;
                }
                if res.connector_id_ptr != 0 && res.count_connectors >= 1 {
                    copy_to_user(
                        TUA::<u32>::from_value(res.connector_id_ptr as usize),
                        DEFAULT_CONNECTOR_ID,
                    )
                    .await?;
                }
                if res.encoder_id_ptr != 0 && res.count_encoders >= 1 {
                    copy_to_user(
                        TUA::<u32>::from_value(res.encoder_id_ptr as usize),
                        DEFAULT_ENCODER_ID,
                    )
                    .await?;
                }
                res.count_fbs = 0;
                res.count_crtcs = 1;
                res.count_connectors = 1;
                res.count_encoders = 1;
                res.min_width = 320;
                res.max_width = 4096;
                res.min_height = 200;
                res.max_height = 4096;
                copy_to_user(TUA::<DrmModeCardRes>::from_value(argp), res).await?;
                Ok(0)
            }
            DRM_IOCTL_MODE_CREATE_DUMB => {
                let mut req = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<DrmModeCreateDumb>::from_value(argp)).await?,
                )
                .validate(|r| {
                    if r.width == 0
                        || r.height == 0
                        || r.bpp == 0
                        || r.bpp > 64
                        || !r.bpp.is_multiple_of(8)
                    {
                        Err(SecurityError::Einval)
                    } else {
                        Ok(())
                    }
                })
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                let bytes_per_px = req.bpp / 8;
                let raw_pitch = req
                    .width
                    .checked_mul(bytes_per_px)
                    .ok_or(KernelError::InvalidValue)?;
                let pitch = raw_pitch
                    .checked_next_multiple_of(64)
                    .ok_or(KernelError::InvalidValue)?;
                let raw_size = (pitch as u64)
                    .checked_mul(req.height as u64)
                    .ok_or(KernelError::InvalidValue)?;
                let aligned_size = raw_size
                    .checked_next_multiple_of(PAGE_SIZE as u64)
                    .ok_or(KernelError::InvalidValue)?;
                if aligned_size == 0 || aligned_size > MAX_DUMB_BUFFER_BYTES {
                    return Err(KernelError::InvalidValue);
                }

                let backing = Arc::new(SharedAnon::new());
                backing.truncate(aligned_size as usize);

                let handle = {
                    let mut buffers = self.dumb_buffers.lock_save_irq();
                    if buffers.len() >= MAX_DUMB_BUFFERS_PER_FD {
                        Err(KernelError::NoMemory)
                    } else {
                        let mut found = 0u32;
                        for _ in 0..=MAX_DUMB_BUFFERS_PER_FD {
                            let cand = self.next_handle;
                            self.next_handle = self.next_handle.wrapping_add(1).max(1);
                            if cand != 0 && !buffers.contains_key(&cand) {
                                found = cand;
                                break;
                            }
                        }
                        if found == 0 {
                            Err(KernelError::NoMemory)
                        } else {
                            // Allocate a unique page-aligned fake offset per dumb buffer handle
                            // so multiple simultaneous `mmap(fd, ..., offset)` regions never collide.
                            let map_offset = (found as u64) << 28;
                            buffers.insert(
                                found,
                                DumbBuffer {
                                    map_offset,
                                    size: aligned_size,
                                    backing,
                                },
                            );
                            Ok(found)
                        }
                    }
                }?;

                req.handle = handle;
                req.pitch = pitch;
                req.size = aligned_size;
                if let Err(e) = copy_to_user(TUA::<DrmModeCreateDumb>::from_value(argp), req).await
                {
                    self.dumb_buffers.lock_save_irq().remove(&handle);
                    return Err(e);
                }
                Ok(0)
            }
            DRM_IOCTL_MODE_MAP_DUMB => {
                let mut req = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<DrmModeMapDumb>::from_value(argp)).await?,
                )
                .validate(|_| Ok(()))
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                let offset = {
                    let buffers = self.dumb_buffers.lock_save_irq();
                    buffers
                        .get(&req.handle)
                        .map(|b| b.map_offset)
                        .ok_or(KernelError::InvalidValue)?
                };
                req.offset = offset;
                copy_to_user(TUA::<DrmModeMapDumb>::from_value(argp), req).await?;
                Ok(0)
            }
            DRM_IOCTL_MODE_DESTROY_DUMB => {
                let req = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<DrmModeDestroyDumb>::from_value(argp)).await?,
                )
                .validate(|_| Ok(()))
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                let removed = self.dumb_buffers.lock_save_irq().remove(&req.handle);
                if removed.is_none() {
                    return Err(KernelError::InvalidValue);
                }
                Ok(0)
            }
            _ => Err(KernelError::NotATty),
        }
    }
}

struct DrmDev;

impl OpenableDevice for DrmDev {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        if system_display().is_none()
            && crate::drivers::gpu::nvidia::chardev::attached_gpus().is_empty()
        {
            return Err(FsError::NotFound.into());
        }
        Ok(Arc::new(OpenFile::new(Box::new(DrmFileOps::new()), flags)))
    }
}

struct DrmCharDev {
    card0: Arc<dyn OpenableDevice>,
}

impl CharDriver for DrmCharDev {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        if minor == 0 {
            Some(self.card0.clone())
        } else {
            None
        }
    }
}

static CARD0_PUBLISHED: AtomicBool = AtomicBool::new(false);

/// Publishes `/dev/dri/card0` once a display backend (`virtio-gpu`) is attached.
pub fn publish_card0() {
    if CARD0_PUBLISHED.swap(true, Ordering::AcqRel) {
        return;
    }
    let _ = devfs().mknod_in_dir(
        "dri",
        "card0",
        CharDevDescriptor {
            major: ReservedMajors::Drm as _,
            minor: 0,
        },
        FilePermissions::from_bits_retain(0o666),
    );
}

pub fn drm_chardev_init(_bus: &mut PlatformBus, dm: &mut DriverManager) -> Result<()> {
    let cdev = Arc::new(DrmCharDev {
        card0: Arc::new(DrmDev),
    });
    dm.register_char_driver(ReservedMajors::Drm as _, cdev)?;
    if system_display().is_some() {
        publish_card0();
    }
    Ok(())
}

kernel_driver!(drm_chardev_init);
