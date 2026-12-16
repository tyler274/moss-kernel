//! NVIDIA GPU foundation driver (`AD102` / RTX 4090, `GSP-RM` RPC transport,
//! and `/dev/nvidia{0,ctl,-modeset}` character device exposure).
//!
//! Gracefully dormant when no PCI `0x10DE` display GPU is attached.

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
use libkernel::pci::nvidia::{
    GspEventCode, NVIDIA_VENDOR_ID, NvArch, PCI_CLASS_DISPLAY, lookup_pci_device,
};
#[cfg(target_arch = "x86_64")]
use log::{debug, info, warn};

#[cfg(target_arch = "x86_64")]
use crate::{drivers::pci, sync::SpinLock};

#[cfg(target_arch = "x86_64")]
struct AttachedNvidiaGpu {
    summary: chardev::NvidiaGpuSummary,
    mmio: regs::NvidiaMmio,
    gsp: gsp::GspRpcChannel,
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
        pci::enable_bus_master(dev.bdf);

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

        let _ = mmio.mask_all_interrupts();
        let wpr2 = mmio.read_wpr2();

        let mut gsp = match gsp::GspRpcChannel::allocate() {
            Ok(ch) => ch,
            Err(e) => {
                warn!("nvidia: failed to allocate GSP-RM DMA channel: {e}");
                continue;
            }
        };

        // Stage initial NOP frame in CMDQ to verify checksum & ring framing locally
        // (without touching GSP RISC-V reset until firmware blob loading lands).
        let _ = gsp.enqueue_command(GspEventCode::Nop, &[]);

        let arch = if !matches!(chip.arch, NvArch::Unknown(_)) {
            chip.arch
        } else {
            table_entry.map_or(chip.arch, |e| e.arch)
        };
        let chip_name = table_entry.map_or("GPU", |e| e.chip_name);
        let marketing_name = table_entry.map_or("NVIDIA PCIe GPU", |e| e.marketing_name);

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
            mmio.bar1_va(),
            mmio.bar1_size(),
            gsp.libos_args_phys(),
            gsp.cmdq_phys(),
            gsp.statq_phys(),
        );
        summaries.push(summary.clone());
        attached.push(AttachedNvidiaGpu { summary, mmio, gsp });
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

/// Dispatches an `NV_ESC_RM_CONTROL` request over the attached GPU's
/// `GspRpcChannel`. Fails closed with `FsError::NoDevice` when dormant.
pub fn submit_rm_control(gpu_idx: usize, cmd: u32, params: &[u8]) -> libkernel::error::Result<u32> {
    #[cfg(target_arch = "x86_64")]
    {
        let mut gpus = NVIDIA_GPUS.lock_save_irq();
        let Some(gpu) = gpus.get_mut(gpu_idx) else {
            return Err(libkernel::error::FsError::NoDevice.into());
        };
        let _bar0 = gpu.mmio.bar1_va();
        gpu.gsp.submit_rm_control(cmd, params)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (gpu_idx, cmd, params);
        Err(libkernel::error::FsError::NoDevice.into())
    }
}
