//! Pure-safe `/proc/driver/nvidia/*` entry classification and text formatters.

use core::fmt::{self, Write};

/// Driver version string advertised by `/dev/nvidiactl` and `/proc/driver/nvidia/version`.
pub const DRIVER_VERSION: &str = "570.00.00";

/// Static entries directly inside `/proc/driver/nvidia/`.
pub const NVIDIA_PROC_STATIC_ENTRIES: &[&str] = &["version", "params", "registry", "gpus"];

/// Classified entry under `/proc/driver/nvidia/`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvidiaProcEntry {
    /// `/proc/driver/nvidia/version`.
    Version,
    /// `/proc/driver/nvidia/params`.
    Params,
    /// `/proc/driver/nvidia/registry`.
    Registry,
    /// `/proc/driver/nvidia/gpus/`.
    GpusDir,
}

/// Parses a single path segment directly under `/proc/driver/nvidia/`.
#[must_use]
pub fn parse_nvidia_proc_entry(name: &str) -> Option<NvidiaProcEntry> {
    match name {
        "version" => Some(NvidiaProcEntry::Version),
        "params" => Some(NvidiaProcEntry::Params),
        "registry" => Some(NvidiaProcEntry::Registry),
        "gpus" => Some(NvidiaProcEntry::GpusDir),
        _ => None,
    }
}

/// Snapshot metadata formatted into `/proc/driver/nvidia/gpus/<bdf>/information`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcGpuInfo<'a> {
    /// PCI domain/segment.
    pub domain: u16,
    /// PCI bus number.
    pub bus: u8,
    /// PCI device/slot number.
    pub device: u8,
    /// PCI function number.
    pub function: u8,
    /// PCI vendor ID (`0x10DE`).
    pub vendor_id: u16,
    /// PCI device ID.
    pub device_id: u16,
    /// Decoded NVIDIA chip ID (`AD102`, etc.).
    pub chip_id: u16,
    /// Architecture name (e.g. `"Ada"`).
    pub arch_name: &'a str,
    /// Short silicon name (e.g. `"AD102"`).
    pub chip_name: &'a str,
    /// Marketing model name.
    pub marketing_name: &'a str,
    /// `BAR0` MMIO aperture size in bytes.
    pub bar0_bytes: u64,
    /// `BAR1` VRAM aperture size in bytes.
    pub bar1_bytes: u64,
    /// Whether WPR2 was detected in VRAM.
    pub wpr2_present: bool,
    /// Whether the architecture supports GSP-RM.
    pub gsp_rm_supported: bool,
    /// Current GSP-RM boot phase string.
    pub gsp_boot_phase: &'a str,
}

/// Formats `/proc/driver/nvidia/version`.
pub fn format_version<W: Write>(out: &mut W) -> fmt::Result {
    writeln!(
        out,
        "NVRM version: NVIDIA UNIX Open Kernel Module for x86_64  {DRIVER_VERSION}  Moss"
    )?;
    writeln!(out, "Moss shim: moss-nv-shim (pure-safe, no_std)")
}

/// Formats `/proc/driver/nvidia/params`.
pub fn format_params<W: Write>(out: &mut W, gpu_count: usize) -> fmt::Result {
    writeln!(out, "AttachedGpus: {gpu_count}")?;
    writeln!(out, "EnableGpuFirmware: 1")?;
    writeln!(out, "PreserveVideoMemoryAllocations: 0")?;
    writeln!(out, "OpenRmEnableUnsupportedGpus: 0")
}

/// Formats `/proc/driver/nvidia/registry`.
pub fn format_registry<W: Write>(out: &mut W, gpu_count: usize) -> fmt::Result {
    writeln!(out, "Binary: \"\"")?;
    writeln!(out, "AttachedGpus: {gpu_count}")
}

/// Formats `/proc/driver/nvidia/gpus/<bdf>/information`.
pub fn format_gpu_information<W: Write>(out: &mut W, info: &ProcGpuInfo<'_>) -> fmt::Result {
    writeln!(out, "Model:           {}", info.marketing_name)?;
    writeln!(
        out,
        "Bus Location:    {:04x}:{:02x}:{:02x}.{}",
        info.domain, info.bus, info.device, info.function
    )?;
    writeln!(out, "Vendor ID:       0x{:04x}", info.vendor_id)?;
    writeln!(out, "Device ID:       0x{:04x}", info.device_id)?;
    writeln!(
        out,
        "Chip:            {} ({}, 0x{:x})",
        info.chip_name, info.arch_name, info.chip_id
    )?;
    writeln!(out, "BAR0 Size:       {} MiB", info.bar0_bytes >> 20)?;
    writeln!(out, "BAR1 Size:       {} MiB", info.bar1_bytes >> 20)?;
    writeln!(out, "WPR2 Present:    {}", info.wpr2_present)?;
    writeln!(out, "GSP-RM Support:  {}", info.gsp_rm_supported)?;
    writeln!(out, "GSP Boot Phase:  {}", info.gsp_boot_phase)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Buf<const N: usize> {
        data: [u8; N],
        len: usize,
    }

    impl<const N: usize> Buf<N> {
        const fn new() -> Self {
            Self {
                data: [0; N],
                len: 0,
            }
        }

        fn as_str(&self) -> &str {
            core::str::from_utf8(&self.data[..self.len]).unwrap()
        }
    }

    impl<const N: usize> Write for Buf<N> {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            let b = s.as_bytes();
            if self.len + b.len() > N {
                return Err(fmt::Error);
            }
            self.data[self.len..self.len + b.len()].copy_from_slice(b);
            self.len += b.len();
            Ok(())
        }
    }

    #[test]
    fn parses_entries_and_formats_text() {
        for &name in NVIDIA_PROC_STATIC_ENTRIES {
            assert!(parse_nvidia_proc_entry(name).is_some());
        }
        assert_eq!(parse_nvidia_proc_entry("bogus"), None);

        let mut b: Buf<512> = Buf::new();
        format_version(&mut b).unwrap();
        assert!(b.as_str().contains(DRIVER_VERSION));

        let mut g: Buf<512> = Buf::new();
        format_gpu_information(
            &mut g,
            &ProcGpuInfo {
                domain: 0,
                bus: 1,
                device: 0,
                function: 0,
                vendor_id: 0x10DE,
                device_id: 0x2684,
                chip_id: 0x192,
                arch_name: "Ada",
                chip_name: "AD102",
                marketing_name: "GeForce RTX 4090",
                bar0_bytes: 16 << 20,
                bar1_bytes: 256 << 20,
                wpr2_present: true,
                gsp_rm_supported: true,
                gsp_boot_phase: "not_started",
            },
        )
        .unwrap();
        assert!(g.as_str().contains("0000:01:00.0"));
        assert!(g.as_str().contains("GeForce RTX 4090"));
        assert!(g.as_str().contains("AD102"));
    }
}
