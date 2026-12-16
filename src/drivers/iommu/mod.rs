//! x86_64 IOMMU subsystem (`AMD-Vi`).

pub mod amd_vi;

use log::info;

/// Probes platform IOMMU hardware unless disabled via kernel command-line flags.
pub fn probe_x86_64(cmdline: &str) {
    if cmdline
        .split_whitespace()
        .any(|tok| matches!(tok, "iommu=off" | "amd_iommu=off" | "pci=off"))
    {
        info!("iommu: disabled via kernel command line");
        return;
    }

    let _ = amd_vi::probe();
}
