//! Pure-safe `nv_state_t` PCI identity and LinuxKPI BAR window validation.

use libkernel_linuxkpi::errno::LinuxErrno;
use libkernel_linuxkpi::mmio::{BarCacheMode, MmioWindow};

/// NVIDIA PCI vendor ID (`0x10DE`).
pub const NVIDIA_PCI_VENDOR_ID: u16 = 0x10DE;
/// Minimum expected `BAR0` register aperture size (16 MiB).
pub const MIN_BAR0_BYTES: u64 = 16 * 1024 * 1024;

/// PCI bus/device/function tuple mirroring `nv_pci_info_t`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvPciBdf {
    /// PCI segment/domain.
    pub domain: u16,
    /// PCI bus.
    pub bus: u8,
    /// PCI slot/device (`0..32`).
    pub device: u8,
    /// PCI function (`0..8`).
    pub function: u8,
}

impl NvPciBdf {
    /// Validates and constructs a PCI BDF tuple.
    #[must_use]
    pub const fn new(domain: u16, bus: u8, device: u8, function: u8) -> Option<Self> {
        if device < 32 && function < 8 {
            Some(Self {
                domain,
                bus,
                device,
                function,
            })
        } else {
            None
        }
    }
}

/// Validated `nv_state_t` aperture summary backed by LinuxKPI [`MmioWindow`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvShimDeviceState {
    /// PCI location.
    pub bdf: NvPciBdf,
    /// PCI device ID.
    pub device_id: u16,
    /// Uncached `BAR0` MMIO window.
    pub bar0: MmioWindow,
    /// Write-combining `BAR1` aperture window.
    pub bar1: MmioWindow,
}

impl NvShimDeviceState {
    /// Validates vendor ID, BDF fields, and `BAR0` (UC) / `BAR1` (WC) apertures.
    pub const fn validate(
        vendor_id: u16,
        device_id: u16,
        bdf: NvPciBdf,
        bar0_phys: u64,
        bar0_size: u64,
        bar1_phys: u64,
        bar1_size: u64,
    ) -> Result<Self, LinuxErrno> {
        if vendor_id != NVIDIA_PCI_VENDOR_ID || bar0_size < MIN_BAR0_BYTES {
            return Err(LinuxErrno::new(libkernel_linuxkpi::errno::EINVAL).unwrap());
        }
        let bar0 = match MmioWindow::new(bar0_phys, bar0_size, BarCacheMode::Uncached) {
            Ok(w) => w,
            Err(e) => return Err(e),
        };
        let bar1 = match MmioWindow::new(bar1_phys, bar1_size, BarCacheMode::WriteCombining) {
            Ok(w) => w,
            Err(e) => return Err(e),
        };
        Ok(Self {
            bdf,
            device_id,
            bar0,
            bar1,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ad102_bar_windows() {
        let bdf = NvPciBdf::new(0, 1, 0, 0).unwrap();
        assert!(NvPciBdf::new(0, 1, 32, 0).is_none());
        let st = NvShimDeviceState::validate(
            NVIDIA_PCI_VENDOR_ID,
            0x2684,
            bdf,
            0xFC00_0000,
            16 << 20,
            0x70_0000_0000,
            256 << 20,
        )
        .unwrap();
        assert_eq!(st.bar0.cache_mode(), BarCacheMode::Uncached);
        assert_eq!(st.bar1.cache_mode(), BarCacheMode::WriteCombining);
        assert!(
            NvShimDeviceState::validate(
                0x8086,
                0x2684,
                bdf,
                0xFC00_0000,
                16 << 20,
                0x70_0000_0000,
                256 << 20,
            )
            .is_err()
        );
    }
}
