#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports)]

//! AMD Granite Ridge Radeon 610M (`1002:13c0`) UEFI GOP validation and dual-GPU
//! DRM arbitration (`M6.8f`).
//!
//! Built entirely without `unsafe` on top of [`libkernel::pci::amd`]. Probes
//! PCIe display controllers, validates `BAR0`/`BAR2`/`BAR5` apertures and any
//! active UEFI GOP framebuffer descriptor, pairs the companion HDMI/DP HD Audio
//! function (`1002:1640`), and computes a deterministic conflict-free primary
//! KMS / secondary render assignment. Stays gracefully dormant when no AMD
//! Granite Ridge iGPU is attached.

pub use libkernel::pci::amd::{
    AMD_GRANITE_RIDGE_HDA_DEVICE_ID, AMD_GRANITE_RIDGE_IGPU_DEVICE_ID, AMD_VENDOR_ID,
    AmdBarAperture, AmdBarError, AmdBarRole, AmdGpuBarLayout, AmdGpuDeviceInfo, AmdGpuFamily,
    AmdPciMatch, ArbitrationPolicy, DrmNodeAssignment, GopFramebuffer, GopPixelFormat,
    GopValidationError, GpuCandidate, PCI_CLASS_DISPLAY, PCI_SUBCLASS_VGA, ValidatedGopFramebuffer,
    arbitrate_dual_gpu, decode_granite_ridge_bars, is_companion_hda, is_granite_ridge_hda,
    is_granite_ridge_igpu, lookup_amd_pci_device, validate_gop_framebuffer,
};

#[cfg(target_arch = "x86_64")]
mod live {
    use alloc::{format, string::String, vec::Vec};

    use libkernel::pci::{PciBar, PciBdf};
    use log::{debug, info, warn};

    use super::*;
    use crate::{
        drivers::pci::{self, PciDevice},
        sync::SpinLock,
    };

    /// Read-only snapshot of a discovered AMD Granite Ridge Radeon 610M iGPU.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct AmdIgpuSnapshot {
        pub bdf: PciBdf,
        pub info: AmdGpuDeviceInfo,
        pub bars: AmdGpuBarLayout,
        pub companion_hda_bdf: Option<PciBdf>,
        pub memory_space_enabled: bool,
        pub is_primary_kms: bool,
        pub is_secondary_render: bool,
    }

    /// Telemetry snapshot tracking dual-GPU arbitration decisions and transitions.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct DualGpuTelemetry {
        pub total_probes: u64,
        pub invalid_gop_count: u64,
        pub invalid_amd_bar_count: u64,
        pub primary_switches: u64,
        pub secondary_switches: u64,
        pub gop_owner_changes: u64,
        pub policy: ArbitrationPolicy,
        pub primary_kms: Option<PciBdf>,
        pub secondary_render: Option<PciBdf>,
        pub gop_owner: Option<PciBdf>,
        pub igpu_present: bool,
        pub companion_hda_present: bool,
    }

    impl DualGpuTelemetry {
        const fn empty() -> Self {
            Self {
                total_probes: 0,
                invalid_gop_count: 0,
                invalid_amd_bar_count: 0,
                primary_switches: 0,
                secondary_switches: 0,
                gop_owner_changes: 0,
                policy: ArbitrationPolicy::NoGpu,
                primary_kms: None,
                secondary_render: None,
                gop_owner: None,
                igpu_present: false,
                companion_hda_present: false,
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct AmdGopState {
        assignment: DrmNodeAssignment,
        igpu: Option<AmdIgpuSnapshot>,
        validated_gop: Option<ValidatedGopFramebuffer>,
        telemetry: DualGpuTelemetry,
    }

    static AMD_GOP_STATE: SpinLock<Option<AmdGopState>> = SpinLock::new(None);

    fn bar_contains_gop(bar: PciBar, gop: ValidatedGopFramebuffer) -> bool {
        let PciBar::Memory { base, size, .. } = bar else {
            return false;
        };
        let (Some(bar_end), Some(fb_end)) = (
            base.checked_add(size),
            gop.base_phys().checked_add(gop.size_bytes() as u64),
        ) else {
            return false;
        };
        gop.base_phys() >= base && fb_end <= bar_end
    }

    fn device_owns_gop(
        dev: &PciDevice,
        amd_bars: Option<AmdGpuBarLayout>,
        gop: ValidatedGopFramebuffer,
    ) -> bool {
        if let Some(layout) = amd_bars {
            return gop.is_contained_in_bar(layout.vram_bar0);
        }
        dev.bars
            .iter()
            .flatten()
            .copied()
            .any(|bar| bar_contains_gop(bar, gop))
    }

    /// Probes PCIe display controllers, validates any supplied UEFI GOP
    /// framebuffer descriptor, and computes the deterministic dual-GPU DRM
    /// arbitration assignment.
    ///
    /// Leaves device bus mastering and MMIO untouched during discovery; returns
    /// the computed [`DrmNodeAssignment`] (or `Policy::NoGpu` when no display
    /// controller is present).
    pub fn probe_pci_amd_gop(active_gop: Option<GopFramebuffer>) -> DrmNodeAssignment {
        let mut invalid_gop_delta = 0u64;
        let mut invalid_amd_bar_delta = 0u64;

        let validated_gop = match active_gop {
            Some(raw) => match validate_gop_framebuffer(raw) {
                Ok(v) => Some(v),
                Err(e) => {
                    invalid_gop_delta = 1;
                    warn!("amd_gop: ignoring invalid UEFI GOP framebuffer: {e:?}");
                    None
                }
            },
            None => None,
        };

        let pci_devs = pci::devices();
        let mut candidates = Vec::new();
        let mut igpu_entry: Option<(PciDevice, AmdGpuDeviceInfo, AmdGpuBarLayout)> = None;

        for dev in pci_devs
            .iter()
            .filter(|d| d.class_code == PCI_CLASS_DISPLAY)
        {
            let mut amd_bars = None;
            if is_granite_ridge_igpu(dev.vendor_id, dev.device_id) {
                match decode_granite_ridge_bars(dev.bars[0], dev.bars[2], dev.bars[5]) {
                    Ok(layout) => {
                        amd_bars = Some(layout);
                        if igpu_entry.is_none()
                            && let Some(AmdPciMatch::Display(info)) =
                                lookup_amd_pci_device(dev.vendor_id, dev.device_id)
                        {
                            igpu_entry = Some((dev.clone(), info, layout));
                        }
                    }
                    Err(e) => {
                        invalid_amd_bar_delta = invalid_amd_bar_delta.saturating_add(1);
                        warn!(
                            "amd_gop: invalid Granite Ridge BAR layout on {:04x}:{:02x}:{:02x}.{}: {e:?}",
                            dev.bdf.segment, dev.bdf.bus, dev.bdf.device, dev.bdf.function
                        );
                        continue;
                    }
                }
            }

            // `PciDevice` does not carry a separate firmware `boot_vga` flag yet;
            // VGA subclass with memory space enabled is the deterministic proxy.
            let mem_enabled = pci::memory_space_enabled(dev.bdf);
            let boot_vga = dev.subclass == PCI_SUBCLASS_VGA && mem_enabled;
            let has_active_gop =
                validated_gop.is_some_and(|gop| device_owns_gop(dev, amd_bars, gop));

            candidates.push(GpuCandidate {
                bdf: dev.bdf,
                vendor_id: dev.vendor_id,
                device_id: dev.device_id,
                boot_vga,
                has_active_gop,
            });
        }

        let assignment = arbitrate_dual_gpu(&candidates);

        let igpu = igpu_entry.map(|(dev, info, bars)| {
            let companion_hda_bdf = pci_devs
                .iter()
                .find(|d| {
                    is_granite_ridge_hda(d.vendor_id, d.device_id)
                        && is_companion_hda(dev.bdf, d.bdf)
                })
                .map(|d| d.bdf);
            let memory_space_enabled = pci::memory_space_enabled(dev.bdf);
            let is_primary_kms = assignment.primary_kms == Some(dev.bdf);
            let is_secondary_render = assignment.secondary_render == Some(dev.bdf);

            info!(
                "amd_gop: detected {} at {:04x}:{:02x}:{:02x}.{} bar0=0x{:x}+0x{:x} bar2=0x{:x}+0x{:x} bar5=0x{:x}+0x{:x} hda={companion_hda_bdf:?} mem_en={memory_space_enabled} primary={is_primary_kms} secondary={is_secondary_render}",
                info.name,
                dev.bdf.segment,
                dev.bdf.bus,
                dev.bdf.device,
                dev.bdf.function,
                bars.vram_bar0.base,
                bars.vram_bar0.size,
                bars.doorbell_bar2.base,
                bars.doorbell_bar2.size,
                bars.mmio_bar5.base,
                bars.mmio_bar5.size,
            );

            AmdIgpuSnapshot {
                bdf: dev.bdf,
                info,
                bars,
                companion_hda_bdf,
                memory_space_enabled,
                is_primary_kms,
                is_secondary_render,
            }
        });

        if igpu.is_none() {
            debug!(
                "amd_gop: no 1002:13c0 Radeon 610M iGPU present; arbitration policy={:?}",
                assignment.policy
            );
        } else {
            info!(
                "amd_gop: dual-gpu arbitration policy={:?} primary={:?} secondary={:?} gop_owner={:?}",
                assignment.policy,
                assignment.primary_kms,
                assignment.secondary_render,
                assignment.gop_owner,
            );
        }

        let mut guard = AMD_GOP_STATE.lock_save_irq();
        let mut telemetry = guard
            .as_ref()
            .map_or_else(DualGpuTelemetry::empty, |s| s.telemetry);
        let prev_present = guard.is_some();
        telemetry.total_probes = telemetry.total_probes.saturating_add(1);
        telemetry.invalid_gop_count = telemetry
            .invalid_gop_count
            .saturating_add(invalid_gop_delta);
        telemetry.invalid_amd_bar_count = telemetry
            .invalid_amd_bar_count
            .saturating_add(invalid_amd_bar_delta);
        if prev_present {
            if telemetry.primary_kms != assignment.primary_kms {
                telemetry.primary_switches = telemetry.primary_switches.saturating_add(1);
            }
            if telemetry.secondary_render != assignment.secondary_render {
                telemetry.secondary_switches = telemetry.secondary_switches.saturating_add(1);
            }
            if telemetry.gop_owner != assignment.gop_owner {
                telemetry.gop_owner_changes = telemetry.gop_owner_changes.saturating_add(1);
            }
        }
        telemetry.policy = assignment.policy;
        telemetry.primary_kms = assignment.primary_kms;
        telemetry.secondary_render = assignment.secondary_render;
        telemetry.gop_owner = assignment.gop_owner;
        telemetry.igpu_present = igpu.is_some();
        telemetry.companion_hda_present = igpu.is_some_and(|s| s.companion_hda_bdf.is_some());

        *guard = Some(AmdGopState {
            assignment,
            igpu,
            validated_gop,
            telemetry,
        });

        assignment
    }

    /// Returns the most recently computed dual-GPU DRM assignment, if probed.
    pub fn current_assignment() -> Option<DrmNodeAssignment> {
        AMD_GOP_STATE.lock_save_irq().map(|s| s.assignment)
    }

    /// Returns the validated AMD Granite Ridge Radeon 610M snapshot, if present.
    pub fn igpu_snapshot() -> Option<AmdIgpuSnapshot> {
        AMD_GOP_STATE.lock_save_irq().and_then(|s| s.igpu)
    }

    /// Returns the validated UEFI GOP framebuffer descriptor, if supplied and valid.
    pub fn validated_gop() -> Option<ValidatedGopFramebuffer> {
        AMD_GOP_STATE.lock_save_irq().and_then(|s| s.validated_gop)
    }

    /// Returns the current dual-GPU arbitration telemetry snapshot.
    pub fn telemetry() -> DualGpuTelemetry {
        AMD_GOP_STATE
            .lock_save_irq()
            .map_or_else(DualGpuTelemetry::empty, |s| s.telemetry)
    }

    /// Formats dual-GPU arbitration telemetry as a deterministic key=value line.
    pub fn format_telemetry() -> String {
        let t = telemetry();
        format!(
            "probes={} policy={:?} primary={:?} secondary={:?} gop_owner={:?} igpu={} hda={} primary_switches={} secondary_switches={} gop_changes={} invalid_gop={} invalid_bar={}\n",
            t.total_probes,
            t.policy,
            t.primary_kms,
            t.secondary_render,
            t.gop_owner,
            t.igpu_present,
            t.companion_hda_present,
            t.primary_switches,
            t.secondary_switches,
            t.gop_owner_changes,
            t.invalid_gop_count,
            t.invalid_amd_bar_count,
        )
    }
}

#[cfg(target_arch = "x86_64")]
pub use live::{
    AmdIgpuSnapshot, DualGpuTelemetry, current_assignment, format_telemetry, igpu_snapshot,
    probe_pci_amd_gop, telemetry, validated_gop,
};

#[cfg(not(target_arch = "x86_64"))]
pub fn probe_pci_amd_gop(_active_gop: Option<GopFramebuffer>) -> DrmNodeAssignment {
    arbitrate_dual_gpu(&[])
}

#[cfg(not(target_arch = "x86_64"))]
pub fn current_assignment() -> Option<DrmNodeAssignment> {
    None
}

#[cfg(not(target_arch = "x86_64"))]
pub fn validated_gop() -> Option<ValidatedGopFramebuffer> {
    None
}
