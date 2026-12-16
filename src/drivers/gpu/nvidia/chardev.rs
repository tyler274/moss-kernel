//! Character device nodes for NVIDIA GPU userspace discovery and telemetry:
//! `/dev/nvidiactl` (major `195`, minor `255`), `/dev/nvidia-modeset` (minor
//! `254`), and `/dev/nvidia0` (minor `0`, published when a GPU attaches).

use alloc::{boxed::Box, format, string::String, sync::Arc, vec::Vec};
use async_trait::async_trait;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, Ordering};

use libkernel::driver::CharDevDescriptor;
use libkernel::error::{FsError, KernelError, Result};
use libkernel::fs::OpenFlags;
use libkernel::fs::attr::FilePermissions;
use libkernel::memory::address::UA;

use crate::drivers::fs::dev::devfs;
use crate::drivers::init::PlatformBus;
use crate::drivers::{CharDriver, DriverManager, OpenableDevice, ReservedMajors};
use crate::fs::fops::FileOps;
use crate::fs::open_file::{FileCtx, OpenFile};
use crate::kernel_driver;
use crate::memory::uaccess::copy_to_user_slice;
use crate::sync::SpinLock;

/// Linux NVIDIA character-device minor for `/dev/nvidiactl`.
pub const NVIDIA_CTL_MINOR: u64 = 255;
/// Linux NVIDIA character-device minor for `/dev/nvidia-modeset`.
pub const NVIDIA_MODESET_MINOR: u64 = 254;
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
    let mut out = format!("nvidia: active (gpus={})\n", gpus.len());
    for (idx, g) in gpus.iter().enumerate() {
        out.push_str(&format!(
            "nvidia{idx}: {:04x}:{:04x} bdf={:02x}:{:02x}.{} arch={} chip={} (0x{:x} rev {}.{}) name=\"{}\" bar0={}MiB bar1={}MiB wpr2={} gsp_rm={}\n",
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
        ));
    }
    out
}

struct NvidiaFileOps {
    minor: u64,
}

#[async_trait]
impl FileOps for NvidiaFileOps {
    async fn readat(&mut self, buf: UA, count: usize, offset: u64) -> Result<usize> {
        let text = match self.minor {
            NVIDIA_CTL_MINOR => format_ctl_status(),
            NVIDIA_MODESET_MINOR => {
                let n = attached_gpus().len();
                format!("nvidia-modeset: gpus={n}\n")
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

    async fn ioctl(&mut self, _ctx: &mut FileCtx, _request: usize, _argp: usize) -> Result<usize> {
        if self.minor == NVIDIA_GPU0_MINOR && attached_gpus().is_empty() {
            return Err(FsError::NotFound.into());
        }
        Err(KernelError::NotATty)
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
            Box::new(NvidiaFileOps { minor: self.minor }),
            flags,
        )))
    }
}

struct NvidiaCharDriver {
    ctl: Arc<dyn OpenableDevice>,
    modeset: Arc<dyn OpenableDevice>,
    gpu0: Arc<dyn OpenableDevice>,
}

impl CharDriver for NvidiaCharDriver {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        match minor {
            NVIDIA_CTL_MINOR => Some(self.ctl.clone()),
            NVIDIA_MODESET_MINOR => Some(self.modeset.clone()),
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
    NODES_PUBLISHED.store(true, Ordering::Release);

    if !attached_gpus().is_empty() {
        publish_gpu0_node();
    }
    Ok(())
}

kernel_driver!(nvidia_chardev_init);
