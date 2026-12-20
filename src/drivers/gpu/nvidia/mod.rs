//! NVIDIA GPU foundation driver (`AD102` / RTX 4090, `GSP-RM` RPC transport,
//! and `/dev/nvidia{0,ctl,-modeset}` character device exposure).
//!
//! Gracefully dormant when no PCI `0x10DE` display GPU is attached.

#[cfg(target_arch = "x86_64")]
pub mod boot;
pub mod chardev;
#[cfg(target_arch = "x86_64")]
pub mod gsp;
#[cfg(target_arch = "x86_64")]
pub mod regs;

#[cfg(target_arch = "x86_64")]
use alloc::vec::Vec;
#[cfg(target_arch = "x86_64")]
use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(target_arch = "x86_64")]
use libkernel::pci::gsp_r620::rm_ctrl::{RmObjectError, RmObjectTable};
#[cfg(target_arch = "x86_64")]
use libkernel::pci::{
    PciBar,
    gsp_r620::{
        boot_seq::GspBootPhase,
        lifecycle::{NV01_DEVICE_0, NV01_ROOT, NV20_SUBDEVICE_0, SystemInfo, si},
    },
    nvidia::{
        NV_PCFG_BASE, NV_PCFG_SIZE, NVIDIA_VENDOR_ID, NvArch, PCI_CLASS_DISPLAY, lookup_pci_device,
    },
};
use libkernel::{
    error::{FsError, KernelError, Result},
    pci::gsp_r620::{
        kms::{DisplayMode, KmsError, ModesetState, ScanoutFb},
        rm_ctrl::RM_CONTROL_MAX_PARAMS,
    },
};

/// PCI config space offsets read for `GSP_INIT`.
#[cfg(target_arch = "x86_64")]
const PCI_REVISION_ID: u16 = 0x08;
#[cfg(target_arch = "x86_64")]
const PCI_SUBSYSTEM_VENDOR_ID: u16 = 0x2c;
#[cfg(target_arch = "x86_64")]
const PCI_SUBSYSTEM_ID: u16 = 0x2e;
#[cfg(target_arch = "x86_64")]
use log::{debug, info, warn};

#[cfg(target_arch = "x86_64")]
use crate::{arch::x86_64::memory::uaccess::USER_VA_LIMIT, drivers::pci, sync::SpinLock};

#[cfg(target_arch = "x86_64")]
struct AttachedNvidiaGpu {
    summary: chardev::NvidiaGpuSummary,
    mmio: regs::NvidiaMmio,
    gsp: gsp::GspRpcChannel,
    /// Per-GPU RM handle table so multi-GPU systems sharing default
    /// `(client, device, subdevice)` handles never collide.
    rm_objects: RmObjectTable<MAX_RM_OBJECTS>,
}

#[cfg(target_arch = "x86_64")]
static NVIDIA_GPUS: SpinLock<Vec<AttachedNvidiaGpu>> = SpinLock::new(Vec::new());
#[cfg(target_arch = "x86_64")]
static NVIDIA_PROBED: AtomicBool = AtomicBool::new(false);

/// Probes PCIe display devices (`vendor = 0x10DE`, `class = 0x03`), maps `BAR0`
/// (UC) and `BAR1` (WC), decodes `NV_PMC_BOOT_0` / `BOOT_42`, allocates GSP-RM
/// command/status DMA queues, and registers `/dev/nvidia0`.
///
/// Returns the number of attached NVIDIA GPUs (`0` when dormant).
#[cfg(target_arch = "x86_64")]
pub fn probe_pci_nvidia() -> usize {
    if NVIDIA_PROBED.swap(true, Ordering::AcqRel) {
        return NVIDIA_GPUS.lock_save_irq().len();
    }

    let pci_devs = pci::devices();
    let mut attached = Vec::new();
    let mut summaries = Vec::new();

    for dev in pci_devs
        .iter()
        .filter(|d| d.vendor_id == NVIDIA_VENDOR_ID && d.class_code == PCI_CLASS_DISPLAY)
    {
        let table_entry = lookup_pci_device(dev.vendor_id, dev.device_id);
        // Discovery does not need DMA. Leave bus mastering and interrupt masks
        // untouched until the driver can authenticate and boot GSP firmware.
        if !pci::memory_space_enabled(dev.bdf) {
            warn!(
                "nvidia: BAR decoding disabled for {:?}; skipping discovery",
                dev.bdf
            );
            continue;
        }

        let (mmio, layout) = match regs::NvidiaMmio::map_from_pci(dev) {
            Ok(mapped) => mapped,
            Err(e) => {
                warn!(
                    "nvidia: failed to map BAR0/BAR1 for {:02x}:{:02x}.{} (0x{:04x}): {e}",
                    dev.bdf.bus, dev.bdf.device, dev.bdf.function, dev.device_id
                );
                continue;
            }
        };

        let Some(chip) = mmio.read_chip_info() else {
            warn!(
                "nvidia: failed to decode NV_PMC_BOOT_0/42 for {:02x}:{:02x}.{} (0x{:04x})",
                dev.bdf.bus, dev.bdf.device, dev.bdf.function, dev.device_id
            );
            continue;
        };

        let wpr2 = mmio.read_wpr2();

        let mut gsp = match gsp::GspRpcChannel::allocate() {
            Ok(ch) => ch,
            Err(e) => {
                warn!("nvidia: failed to allocate GSP-RM DMA channel: {e}");
                continue;
            }
        };

        if let Err(e) = gsp.check_boot_queue() {
            warn!("nvidia: GSP-RM command queue self-check failed: {e}");
            continue;
        }

        let arch = if !matches!(chip.arch, NvArch::Unknown(_)) {
            chip.arch
        } else {
            table_entry.map_or(chip.arch, |e| e.arch)
        };
        let chip_name = table_entry.map_or("GPU", |e| e.chip_name);
        let marketing_name = table_entry.map_or("NVIDIA PCIe GPU", |e| e.marketing_name);

        let boot_snap = gsp.boot_snapshot();
        let summary = chardev::NvidiaGpuSummary {
            vendor_id: dev.vendor_id,
            device_id: dev.device_id,
            bus: dev.bdf.bus,
            device: dev.bdf.device,
            function: dev.bdf.function,
            chip_id: chip.chip_id(),
            arch_name: arch.name(),
            chip_name,
            marketing_name,
            major_rev: chip.major_rev,
            minor_rev: chip.minor_rev,
            bar0_size: layout.bar0_size,
            bar1_size: layout.bar1_size,
            wpr2_present: wpr2.is_some(),
            gsp_rm_supported: arch.supports_gsp_rm(),
            gsp_boot_token: boot_snap.phase.legacy_boot_token(),
            gsp_boot_phase: boot_snap.phase.as_str(),
            gsp_nocat_count: boot_snap.nocat_count,
        };

        info!(
            "nvidia: attached {} ({}) {:02x}:{:02x}.{} dev=0x{:04x} chip=0x{:x} rev={}.{} bar0={}MiB bar1={}MiB wpr2={}",
            summary.marketing_name,
            summary.chip_name,
            summary.bus,
            summary.device,
            summary.function,
            summary.device_id,
            summary.chip_id,
            summary.major_rev,
            summary.minor_rev,
            summary.bar0_size >> 20,
            summary.bar1_size >> 20,
            summary.wpr2_present,
        );

        let _ = (
            mmio.bar1(),
            gsp.libos_args_phys(),
            gsp.cmdq_phys(),
            gsp.statq_phys(),
        );

        // Only a probed GSP-RM capable GPU is brought up. Until the booter
        // is launched this returns at once and touches no registers.
        let mut rm_objects = RmObjectTable::new();
        if summary.gsp_rm_supported {
            let sys = SystemInfo {
                vendor_id: dev.vendor_id,
                device_id: dev.device_id,
                subsystem_vendor_id: pci::config_read16(dev.bdf, PCI_SUBSYSTEM_VENDOR_ID),
                subsystem_id: pci::config_read16(dev.bdf, PCI_SUBSYSTEM_ID),
                revision_id: pci::config_read8(dev.bdf, PCI_REVISION_ID),
                domain: dev.bdf.segment,
                bus: dev.bdf.bus,
                device: dev.bdf.device,
                bar0_phys: layout.bar0_phys,
                fb_phys: layout.bar1_phys,
                inst_phys: match dev.bars[3] {
                    Some(PciBar::Memory { base, .. }) => base,
                    _ => 0,
                },
                max_user_va: USER_VA_LIMIT as u64,
                host_arch: si::HOST_ARCH_X86_64,
                pci_config_mirror_base: NV_PCFG_BASE,
                pci_config_mirror_size: NV_PCFG_SIZE,
            };
            match gsp.bring_up(&mmio, &sys) {
                Ok(Some(objs)) => {
                    if let Err(e) = rm_record_post_init_objects(
                        &mut rm_objects,
                        objs.client,
                        objs.device,
                        objs.subdevice,
                    ) {
                        warn!("nvidia: failed to record post-init RM objects: {e}");
                    }
                    info!("nvidia: GSP-RM ready: {objs:?}");
                }
                Ok(None) => debug!("nvidia: GSP-RM firmware launch not wired; GSP_INIT not sent"),
                Err(e) => {
                    warn!("nvidia: GSP-RM bring-up failed: {e}");
                    continue;
                }
            }
        }
        let mut summary = summary;
        let final_snap = gsp.boot_snapshot();
        summary.gsp_boot_token = final_snap.phase.legacy_boot_token();
        summary.gsp_boot_phase = final_snap.phase.as_str();
        summary.gsp_nocat_count = final_snap.nocat_count;
        summaries.push(summary.clone());
        attached.push(AttachedNvidiaGpu {
            summary,
            mmio,
            gsp,
            rm_objects,
        });
    }

    if attached.is_empty() {
        debug!("nvidia: no PCI 0x10DE display devices present; driver dormant");
        return 0;
    }

    let count = attached.len();
    *NVIDIA_GPUS.lock_save_irq() = attached;
    chardev::set_attached_gpus(summaries);
    count
}

/// Exports an `nvidia-drm` GEM buffer backed by `backing` as a PRIME
/// `dma-buf` file descriptor. Returns `FsError::NoDevice` when no `0x10DE`
/// GPU is attached (gracefully dormant).
#[allow(dead_code)] // Consumed by `nvidia-drm` PRIME export (`drm.rs` outside this track's scope).
pub fn export_prime_gem(
    backing: alloc::sync::Arc<crate::memory::shared_anon::SharedAnon>,
    size: u64,
    flags: libkernel::fs::OpenFlags,
    meta: crate::drivers::display::dma_buf::NvidiaGemMeta,
) -> libkernel::error::Result<alloc::sync::Arc<crate::fs::open_file::OpenFile>> {
    crate::drivers::display::dma_buf::export_nvidia_gem(backing, size, flags, meta)
}

/// Per-GPU cap on tracked RM object handles.
#[cfg(target_arch = "x86_64")]
const MAX_RM_OBJECTS: usize = 64;
/// Pure-safe `nvidia-modeset` atomic KMS state (dormant until a sink attaches).
static KMS_STATE: crate::sync::SpinLock<ModesetState> =
    crate::sync::SpinLock::new(ModesetState::new());

/// Returns a snapshot of the `nvidia-modeset` KMS state.
pub fn modeset_snapshot() -> ModesetState {
    *KMS_STATE.lock_save_irq()
}

/// Validates and commits `(crtc_idx, connector_idx, mode, fb)` to `KMS_STATE`.
pub fn kms_commit_modeset(
    crtc_idx: usize,
    connector_idx: usize,
    mode: DisplayMode,
    fb: ScanoutFb,
) -> core::result::Result<(), KmsError> {
    KMS_STATE
        .lock_save_irq()
        .commit_modeset(crtc_idx, connector_idx, mode, fb)
}

/// Disables `crtc_idx` in `KMS_STATE` and clears its connector binding.
pub fn kms_disable_crtc(crtc_idx: usize) -> core::result::Result<(), KmsError> {
    KMS_STATE.lock_save_irq().disable_crtc(crtc_idx)
}

/// Performs a validated framebuffer swap on an active CRTC in `KMS_STATE`.
pub fn kms_page_flip(crtc_idx: usize, fb: ScanoutFb) -> core::result::Result<(), KmsError> {
    KMS_STATE.lock_save_irq().page_flip(crtc_idx, fb)
}

/// Number of live RM objects tracked for `gpu_idx`.
pub fn rm_object_count(gpu_idx: usize) -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        return NVIDIA_GPUS
            .lock_save_irq()
            .get(gpu_idx)
            .map_or(0, |g| g.rm_objects.len());
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = gpu_idx;
        0
    }
}

#[cfg(target_arch = "x86_64")]
fn map_rm_object_err(err: RmObjectError) -> KernelError {
    match err {
        RmObjectError::ZeroHandle | RmObjectError::InvalidParent => KernelError::InvalidValue,
        RmObjectError::DuplicateHandle => FsError::AlreadyExists.into(),
        RmObjectError::HasChildren => FsError::Busy.into(),
        RmObjectError::NotFound => FsError::NotFound.into(),
        RmObjectError::TableFull => KernelError::NoMemory,
    }
}

#[cfg(target_arch = "x86_64")]
fn rm_record_post_init_objects(
    tbl: &mut RmObjectTable<MAX_RM_OBJECTS>,
    client: u32,
    device: u32,
    subdevice: u32,
) -> Result<()> {
    tbl.alloc(client, 0, client, NV01_ROOT)
        .map_err(map_rm_object_err)?;
    if let Err(e) = tbl.alloc(client, client, device, NV01_DEVICE_0) {
        let _ = tbl.free_client_subtree(client);
        return Err(map_rm_object_err(e));
    }
    if let Err(e) = tbl.alloc(client, device, subdevice, NV20_SUBDEVICE_0) {
        let _ = tbl.free_client_subtree(client);
        return Err(map_rm_object_err(e));
    }
    Ok(())
}

/// A local queue write is not an RM completion. Validates inputs against the
/// pure-safe `rm_ctrl` bounds and the GPU's own `RmObjectTable`, returning
/// `NoDevice` when dormant or `OpNotSupported` until authenticated GSP-RM
/// reaches `INIT_DONE`.
pub fn submit_rm_control(
    gpu_idx: usize,
    h_client: u32,
    h_object: u32,
    cmd: u32,
    params: &[u8],
) -> Result<()> {
    let _ = cmd;
    if h_client == 0 || h_object == 0 || params.len() > RM_CONTROL_MAX_PARAMS {
        return Err(KernelError::InvalidValue);
    }
    #[cfg(target_arch = "x86_64")]
    {
        let gpus = NVIDIA_GPUS.lock_save_irq();
        let Some(gpu) = gpus.get(gpu_idx) else {
            return Err(FsError::NoDevice.into());
        };
        if gpu.gsp.boot_phase() != GspBootPhase::InitDone {
            return Err(KernelError::OpNotSupported);
        }
        if !gpu.rm_objects.has_object(h_client, h_object) {
            return Err(FsError::NotFound.into());
        }
        // RM_CONTROL dispatch over the live GSP-RM channel is wired once
        // authenticated firmware brings the GSP command queue online.
        Err(KernelError::OpNotSupported)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = gpu_idx;
        Err(FsError::NoDevice.into())
    }
}

/// Validates and records an `RM_ALLOC` request in the GPU's `RmObjectTable`
/// once GSP-RM reaches `INIT_DONE`. Returns `NoDevice` when dormant or
/// `OpNotSupported` before authenticated GSP-RM `INIT_DONE`.
pub fn submit_rm_alloc(
    gpu_idx: usize,
    h_client: u32,
    h_parent: u32,
    h_object: u32,
    h_class: u32,
    params: &[u8],
) -> Result<()> {
    if h_client == 0 || h_object == 0 || params.len() > RM_CONTROL_MAX_PARAMS {
        return Err(KernelError::InvalidValue);
    }
    #[cfg(target_arch = "x86_64")]
    {
        let mut gpus = NVIDIA_GPUS.lock_save_irq();
        let Some(gpu) = gpus.get_mut(gpu_idx) else {
            return Err(FsError::NoDevice.into());
        };
        if gpu.gsp.boot_phase() != GspBootPhase::InitDone {
            return Err(KernelError::OpNotSupported);
        }
        gpu.rm_objects
            .alloc(h_client, h_parent, h_object, h_class)
            .map_err(map_rm_object_err)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (gpu_idx, h_parent, h_class);
        Err(FsError::NoDevice.into())
    }
}

/// Validates and removes an `RM_FREE` handle from the GPU's `RmObjectTable`
/// (enforcing parent-child leak protection) once GSP-RM reaches `INIT_DONE`.
/// Returns `NoDevice` when dormant or `OpNotSupported` before `INIT_DONE`.
pub fn submit_rm_free(gpu_idx: usize, h_client: u32, h_parent: u32, h_object: u32) -> Result<()> {
    let _ = h_parent;
    if h_client == 0 || h_object == 0 {
        return Err(KernelError::InvalidValue);
    }
    #[cfg(target_arch = "x86_64")]
    {
        let mut gpus = NVIDIA_GPUS.lock_save_irq();
        let Some(gpu) = gpus.get_mut(gpu_idx) else {
            return Err(FsError::NoDevice.into());
        };
        if gpu.gsp.boot_phase() != GspBootPhase::InitDone {
            return Err(KernelError::OpNotSupported);
        }
        gpu.rm_objects
            .free(h_client, h_object)
            .map_err(map_rm_object_err)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = gpu_idx;
        Err(FsError::NoDevice.into())
    }
}
