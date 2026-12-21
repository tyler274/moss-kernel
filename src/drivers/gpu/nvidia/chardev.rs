//! Character device nodes for NVIDIA GPU userspace discovery and telemetry:
//! `/dev/nvidiactl` (major `195`, minor `255`), `/dev/nvidia-modeset` (minor
//! `254`), `/dev/nvidia-uvm` (minor `253`), and `/dev/nvidia0` (minor `0`,
//! published when a GPU attaches).

use alloc::{boxed::Box, format, string::String, sync::Arc, vec::Vec};
use async_trait::async_trait;
use core::mem::{align_of, size_of};
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, Ordering};

use libkernel::driver::CharDevDescriptor;
use libkernel::error::{FsError, KernelError, Result};
use libkernel::fs::OpenFlags;
use libkernel::fs::attr::FilePermissions;
use libkernel::memory::address::{TUA, UA};
use libkernel_security::{
    SecurityError,
    toctou::{CopyOnceSlice, SingleFetchGuard},
};

use moss_nv_shim::uvm::{
    UVM_DEINITIALIZE, UVM_DEV_MINOR_DEFAULT, UVM_INITIALIZE, UvmInitializeParams, UvmSession,
};

use crate::drivers::fs::dev::devfs;
use crate::drivers::init::PlatformBus;
use crate::drivers::{CharDriver, DriverManager, OpenableDevice, ReservedMajors};
use crate::fs::fops::FileOps;
use crate::fs::open_file::{FileCtx, OpenFile};
use crate::kernel_driver;
use crate::memory::uaccess::{
    UserCopyable, copy_from_user, copy_from_user_slice, copy_to_user, copy_to_user_slice,
    validate_user_buf,
};
use crate::sync::SpinLock;

const NV_IOCTL_MAGIC: usize = b'F' as usize;
const NV_ESC_RM_FREE: usize = 0x29;
const NV_ESC_RM_CONTROL: usize = 0x2A;
const NV_ESC_RM_ALLOC: usize = 0x2B;
const NV_ESC_CARD_INFO: usize = 200;
const NV_ESC_REGISTER_FD: usize = 201;
const NV_ESC_ALLOC_OS_EVENT: usize = 206;
const NV_ESC_CHECK_VERSION_STR: usize = 210;
const MAX_RM_CTRL_PARAMS: usize = 4096;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NvIoctlCardInfo {
    valid: u32,
    domain: u32,
    bus: u8,
    slot: u8,
    function: u8,
    _pad0: u8,
    vendor_id: u16,
    device_id: u16,
    gpu_id: u32,
    interrupt_line: u32,
    reg_address: u64,
    reg_size: u64,
    fb_address: u64,
    fb_size: u64,
    minor_number: u32,
    _pad1: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NvRmApiVersion {
    cmd: u32,
    reply: u32,
    version_string: [u8; 64],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NvOs54ControlParams {
    h_client: u32,
    h_object: u32,
    cmd: u32,
    flags: u32,
    params: u64,
    params_size: u32,
    status: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NvOs21AllocParams {
    h_root: u32,
    h_object_parent: u32,
    h_object_new: u32,
    h_class: u32,
    params: u64,
    params_size: u32,
    status: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NvOs00FreeParams {
    h_root: u32,
    h_object_parent: u32,
    h_object_old: u32,
    status: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NvUvmInitIoctl {
    flags: u64,
    rm_status: u32,
    _pad: u32,
}

const _: () = {
    assert!(size_of::<NvIoctlCardInfo>() == 64);
    assert!(align_of::<NvIoctlCardInfo>() == 8);
    assert!(size_of::<NvRmApiVersion>() == 72);
    assert!(size_of::<NvOs54ControlParams>() == 32);
    assert!(size_of::<NvOs21AllocParams>() == 32);
    assert!(align_of::<NvOs21AllocParams>() == 8);
    assert!(size_of::<NvOs00FreeParams>() == 16);
    assert!(size_of::<NvUvmInitIoctl>() == size_of::<UvmInitializeParams>());
    assert!(align_of::<NvUvmInitIoctl>() == align_of::<UvmInitializeParams>());
};

// SAFETY: All NVIDIA escape UAPI structures above are `#[repr(C)]` plain POD data.
unsafe impl UserCopyable for NvIoctlCardInfo {}
unsafe impl UserCopyable for NvRmApiVersion {}
unsafe impl UserCopyable for NvOs54ControlParams {}
unsafe impl UserCopyable for NvOs21AllocParams {}
unsafe impl UserCopyable for NvOs00FreeParams {}
unsafe impl UserCopyable for NvUvmInitIoctl {}

/// Linux NVIDIA character-device minor for `/dev/nvidiactl`.
pub const NVIDIA_CTL_MINOR: u64 = 255;
/// Linux NVIDIA character-device minor for `/dev/nvidia-modeset`.
pub const NVIDIA_MODESET_MINOR: u64 = 254;
/// Moss character-device minor for `/dev/nvidia-uvm` (on major `195`).
pub const NVIDIA_UVM_MINOR: u64 = UVM_DEV_MINOR_DEFAULT;
/// Linux NVIDIA character-device minor for `/dev/nvidia0`.
pub const NVIDIA_GPU0_MINOR: u64 = 0;

/// Summary of a probed NVIDIA GPU exposed via `/dev/nvidiactl`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NvidiaGpuSummary {
    pub vendor_id: u16,
    pub device_id: u16,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub chip_id: u16,
    pub arch_name: &'static str,
    pub chip_name: &'static str,
    pub marketing_name: &'static str,
    pub major_rev: u8,
    pub minor_rev: u8,
    pub bar0_size: u64,
    pub bar1_size: u64,
    pub wpr2_present: bool,
    pub gsp_rm_supported: bool,
    pub gsp_boot_token: &'static str,
    pub gsp_boot_phase: &'static str,
    pub gsp_nocat_count: u32,
}

static ATTACHED_GPUS: SpinLock<Vec<NvidiaGpuSummary>> = SpinLock::new(Vec::new());
static NODES_PUBLISHED: AtomicBool = AtomicBool::new(false);
static GPU0_PUBLISHED: AtomicBool = AtomicBool::new(false);

/// Records probed NVIDIA GPUs and publishes `/dev/nvidia0` when non-empty.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub fn set_attached_gpus(gpus: Vec<NvidiaGpuSummary>) {
    let has_gpu = !gpus.is_empty();
    *ATTACHED_GPUS.lock_save_irq() = gpus;
    if has_gpu && NODES_PUBLISHED.load(Ordering::Acquire) {
        publish_gpu0_node();
    }
}

/// Returns a snapshot of attached NVIDIA GPUs (empty when dormant).
pub fn attached_gpus() -> Vec<NvidiaGpuSummary> {
    ATTACHED_GPUS.lock_save_irq().clone()
}

fn format_ctl_status() -> String {
    let gpus = attached_gpus();
    if gpus.is_empty() {
        return String::from("nvidia: dormant (gpus=0)\n");
    }
    let prime_exports = crate::drivers::display::dma_buf::exported_count();
    let mut out = format!("nvidia: active (gpus={})\n", gpus.len());
    for (idx, g) in gpus.iter().enumerate() {
        let rm_objs = super::rm_object_count(idx);
        out.push_str(&format!(
            "nvidia{idx}: {:04x}:{:04x} bdf={:02x}:{:02x}.{} arch={} chip={} (0x{:x} rev {}.{}) name=\"{}\" bar0={}MiB bar1={}MiB wpr2={} gsp_rm={} gsp_queue=checked gsp_boot={} gsp_phase={} nocat={} prime_exports={prime_exports} rm_objs={rm_objs}\n",
            g.vendor_id,
            g.device_id,
            g.bus,
            g.device,
            g.function,
            g.arch_name,
            g.chip_name,
            g.chip_id,
            g.major_rev,
            g.minor_rev,
            g.marketing_name,
            g.bar0_size >> 20,
            g.bar1_size >> 20,
            g.wpr2_present,
            g.gsp_rm_supported,
            g.gsp_boot_token,
            g.gsp_boot_phase,
            g.gsp_nocat_count,
        ));
    }
    out
}

struct NvidiaFileOps {
    minor: u64,
    uvm: UvmSession<4, 16>,
}

#[async_trait]
impl FileOps for NvidiaFileOps {
    async fn readat(&mut self, buf: UA, count: usize, offset: u64) -> Result<usize> {
        let text = match self.minor {
            NVIDIA_CTL_MINOR => format_ctl_status(),
            NVIDIA_MODESET_MINOR => {
                let n = attached_gpus().len();
                let kms = super::modeset_snapshot();
                format!(
                    "nvidia-modeset: gpus={n} crtcs={} connectors={} commits={}\n",
                    kms.active_crtc_count(),
                    kms.connected_count(),
                    kms.commits
                )
            }
            NVIDIA_UVM_MINOR => {
                let n = attached_gpus().len();
                if n == 0 {
                    String::from("nvidia-uvm: dormant (gpus=0)\n")
                } else {
                    format!(
                        "nvidia-uvm: active (gpus={n}) init={} registered={} vas={}\n",
                        self.uvm.is_initialized(),
                        self.uvm.registered_gpu_count(),
                        self.uvm.va_range_count()
                    )
                }
            }
            NVIDIA_GPU0_MINOR => {
                let gpus = attached_gpus();
                let Some(g) = gpus.first() else {
                    return Err(FsError::NotFound.into());
                };
                format!(
                    "nvidia0: {} ({}) chip=0x{:x}\n",
                    g.marketing_name, g.chip_name, g.chip_id
                )
            }
            _ => return Err(FsError::NotFound.into()),
        };

        let bytes = text.as_bytes();
        let Ok(off) = usize::try_from(offset) else {
            return Ok(0);
        };
        if off >= bytes.len() || count == 0 {
            return Ok(0);
        }
        let n = (bytes.len() - off).min(count);
        copy_to_user_slice(&bytes[off..off + n], buf).await?;
        Ok(n)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::NotSupported)
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        Box::pin(async { Ok(()) })
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        if self.minor == NVIDIA_UVM_MINOR {
            let req = u32::try_from(request).map_err(|_| KernelError::NotATty)?;
            return match req {
                UVM_INITIALIZE => {
                    let params = SingleFetchGuard::from_single_copy(
                        copy_from_user(TUA::<NvUvmInitIoctl>::from_value(argp)).await?,
                    )
                    .validate(|p| {
                        if (p.flags & !moss_nv_shim::uvm::UVM_INIT_FLAGS_VALID_MASK) != 0 {
                            Err(SecurityError::Einval)
                        } else {
                            Ok(())
                        }
                    })
                    .map_err(|_| KernelError::InvalidValue)?
                    .consume();
                    if attached_gpus().is_empty() {
                        return Err(FsError::NoDevice.into());
                    }
                    let _ = params.flags;
                    // Live UVM execution requires authenticated GSP-RM INIT_DONE.
                    Err(KernelError::OpNotSupported)
                }
                UVM_DEINITIALIZE => {
                    self.uvm.deinitialize();
                    Ok(0)
                }
                _ => Err(KernelError::OpNotSupported),
            };
        }
        if self.minor == NVIDIA_GPU0_MINOR && attached_gpus().is_empty() {
            return Err(FsError::NotFound.into());
        }
        let ioc_type = (request >> 8) & 0xFF;
        let ioc_nr = request & 0xFF;
        let ioc_size = (request >> 16) & 0x3FFF;
        if ioc_type != NV_IOCTL_MAGIC {
            return Err(KernelError::NotATty);
        }

        match ioc_nr {
            NV_ESC_CARD_INFO => {
                if ioc_size < size_of::<NvIoctlCardInfo>() {
                    return Err(KernelError::InvalidValue);
                }
                let gpus = attached_gpus();
                let slots = (ioc_size / size_of::<NvIoctlCardInfo>()).min(32);
                validate_user_buf(UA::from_value(argp), slots * size_of::<NvIoctlCardInfo>())?;
                for i in 0..slots {
                    let info = if let Some(g) = gpus.get(i) {
                        NvIoctlCardInfo {
                            valid: 1,
                            domain: 0,
                            bus: g.bus,
                            slot: g.device,
                            function: g.function,
                            _pad0: 0,
                            vendor_id: g.vendor_id,
                            device_id: g.device_id,
                            gpu_id: u32::from(g.chip_id),
                            interrupt_line: 0,
                            reg_address: 0,
                            reg_size: g.bar0_size,
                            fb_address: 0,
                            fb_size: g.bar1_size,
                            minor_number: i as u32,
                            _pad1: 0,
                        }
                    } else {
                        NvIoctlCardInfo::default()
                    };
                    let off = argp
                        .checked_add(i * size_of::<NvIoctlCardInfo>())
                        .ok_or(KernelError::Fault)?;
                    copy_to_user(TUA::<NvIoctlCardInfo>::from_value(off), info).await?;
                }
                Ok(0)
            }
            NV_ESC_CHECK_VERSION_STR => {
                if ioc_size != size_of::<NvRmApiVersion>() {
                    return Err(KernelError::InvalidValue);
                }
                let mut ver = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<NvRmApiVersion>::from_value(argp)).await?,
                )
                .validate(|_| Ok(()))
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                ver.reply = 1;
                ver.version_string = [0; 64];
                let tag = b"570.00.00";
                ver.version_string[..tag.len()].copy_from_slice(tag);
                copy_to_user(TUA::<NvRmApiVersion>::from_value(argp), ver).await?;
                Ok(0)
            }
            NV_ESC_REGISTER_FD | NV_ESC_ALLOC_OS_EVENT => {
                if ioc_size < size_of::<u32>() {
                    return Err(KernelError::InvalidValue);
                }
                Err(KernelError::OpNotSupported)
            }
            NV_ESC_RM_CONTROL => {
                if ioc_size != size_of::<NvOs54ControlParams>() {
                    return Err(KernelError::InvalidValue);
                }
                let req = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<NvOs54ControlParams>::from_value(argp)).await?,
                )
                .validate(|p| {
                    if (p.params_size as usize) > MAX_RM_CTRL_PARAMS {
                        Err(SecurityError::Einval)
                    } else {
                        Ok(())
                    }
                })
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                let mut kbuf = alloc::vec![0u8; req.params_size as usize];
                if !kbuf.is_empty() {
                    let p_ua = UA::from_value(req.params as usize);
                    validate_user_buf(p_ua, kbuf.len())?;
                    copy_from_user_slice(p_ua, &mut kbuf).await?;
                }
                let mut snap = CopyOnceSlice::from_kernel_snapshot(&kbuf);
                let params_bytes = snap
                    .take_bytes(req.params_size as usize)
                    .map_err(|_| KernelError::InvalidValue)?;
                super::submit_rm_control(0, req.h_client, req.h_object, req.cmd, params_bytes)?;
                Ok(0)
            }
            NV_ESC_RM_ALLOC => {
                if ioc_size != size_of::<NvOs21AllocParams>() {
                    return Err(KernelError::InvalidValue);
                }
                let req = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<NvOs21AllocParams>::from_value(argp)).await?,
                )
                .validate(|p| {
                    if (p.params_size as usize) > MAX_RM_CTRL_PARAMS {
                        Err(SecurityError::Einval)
                    } else {
                        Ok(())
                    }
                })
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                let mut kbuf = alloc::vec![0u8; req.params_size as usize];
                if !kbuf.is_empty() {
                    let p_ua = UA::from_value(req.params as usize);
                    validate_user_buf(p_ua, kbuf.len())?;
                    copy_from_user_slice(p_ua, &mut kbuf).await?;
                }
                let mut snap = CopyOnceSlice::from_kernel_snapshot(&kbuf);
                let params_bytes = snap
                    .take_bytes(req.params_size as usize)
                    .map_err(|_| KernelError::InvalidValue)?;
                super::submit_rm_alloc(
                    0,
                    req.h_root,
                    req.h_object_parent,
                    req.h_object_new,
                    req.h_class,
                    params_bytes,
                )?;
                Ok(0)
            }
            NV_ESC_RM_FREE => {
                if ioc_size != size_of::<NvOs00FreeParams>() {
                    return Err(KernelError::InvalidValue);
                }
                let req = SingleFetchGuard::from_single_copy(
                    copy_from_user(TUA::<NvOs00FreeParams>::from_value(argp)).await?,
                )
                .validate(|_| Ok(()))
                .map_err(|_| KernelError::InvalidValue)?
                .consume();
                super::submit_rm_free(0, req.h_root, req.h_object_parent, req.h_object_old)?;
                Ok(0)
            }
            _ => Err(KernelError::NotATty),
        }
    }
}

struct NvidiaOpenable {
    minor: u64,
}

impl OpenableDevice for NvidiaOpenable {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        if self.minor == NVIDIA_GPU0_MINOR && attached_gpus().is_empty() {
            return Err(FsError::NotFound.into());
        }
        Ok(Arc::new(OpenFile::new(
            Box::new(NvidiaFileOps {
                minor: self.minor,
                uvm: UvmSession::new(),
            }),
            flags,
        )))
    }
}

struct NvidiaCharDriver {
    ctl: Arc<dyn OpenableDevice>,
    modeset: Arc<dyn OpenableDevice>,
    uvm: Arc<dyn OpenableDevice>,
    gpu0: Arc<dyn OpenableDevice>,
}

impl CharDriver for NvidiaCharDriver {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        match minor {
            NVIDIA_CTL_MINOR => Some(self.ctl.clone()),
            NVIDIA_MODESET_MINOR => Some(self.modeset.clone()),
            NVIDIA_UVM_MINOR => Some(self.uvm.clone()),
            NVIDIA_GPU0_MINOR => Some(self.gpu0.clone()),
            _ => None,
        }
    }
}

fn publish_gpu0_node() {
    if GPU0_PUBLISHED.swap(true, Ordering::AcqRel) {
        return;
    }
    let _ = devfs().mknod(
        String::from("nvidia0"),
        CharDevDescriptor {
            major: ReservedMajors::Nvidia as _,
            minor: NVIDIA_GPU0_MINOR,
        },
        FilePermissions::from_bits_retain(0o666),
    );
}

pub fn nvidia_chardev_init(_bus: &mut PlatformBus, dm: &mut DriverManager) -> Result<()> {
    let drv = Arc::new(NvidiaCharDriver {
        ctl: Arc::new(NvidiaOpenable {
            minor: NVIDIA_CTL_MINOR,
        }),
        modeset: Arc::new(NvidiaOpenable {
            minor: NVIDIA_MODESET_MINOR,
        }),
        uvm: Arc::new(NvidiaOpenable {
            minor: NVIDIA_UVM_MINOR,
        }),
        gpu0: Arc::new(NvidiaOpenable {
            minor: NVIDIA_GPU0_MINOR,
        }),
    });
    dm.register_char_driver(ReservedMajors::Nvidia as _, drv)?;

    let _ = devfs().mknod(
        String::from("nvidiactl"),
        CharDevDescriptor {
            major: ReservedMajors::Nvidia as _,
            minor: NVIDIA_CTL_MINOR,
        },
        FilePermissions::from_bits_retain(0o666),
    );
    let _ = devfs().mknod(
        String::from("nvidia-modeset"),
        CharDevDescriptor {
            major: ReservedMajors::Nvidia as _,
            minor: NVIDIA_MODESET_MINOR,
        },
        FilePermissions::from_bits_retain(0o666),
    );
    let _ = devfs().mknod(
        String::from("nvidia-uvm"),
        CharDevDescriptor {
            major: ReservedMajors::Nvidia as _,
            minor: NVIDIA_UVM_MINOR,
        },
        FilePermissions::from_bits_retain(0o666),
    );
    NODES_PUBLISHED.store(true, Ordering::Release);

    if !attached_gpus().is_empty() {
        publish_gpu0_node();
    }
    Ok(())
}

kernel_driver!(nvidia_chardev_init);
