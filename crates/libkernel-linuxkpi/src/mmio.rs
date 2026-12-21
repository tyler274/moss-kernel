//! MMIO BAR cache-mode and `io_remap_pfn_range` window bounds validation.

use crate::errno::{EINVAL, LinuxErrno};

/// Standard 4 KiB page shift for PFN conversions.
pub const MMIO_PAGE_SHIFT: u32 = 12;
/// Standard 4 KiB page size.
pub const MMIO_PAGE_SIZE: u64 = 1 << MMIO_PAGE_SHIFT;

/// Memory cache attribute for an MMIO BAR mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BarCacheMode {
    /// Strongly ordered uncached (`pgprot_noncached` / UC).
    Uncached,
    /// Write-combining (`pgprot_writecombine` / WC).
    WriteCombining,
    /// Normal write-back (`WB`).
    WriteBack,
}

/// Validated physical MMIO window (`struct resource` / `ioremap` region).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MmioWindow {
    base: u64,
    size: u64,
    cache_mode: BarCacheMode,
}

impl MmioWindow {
    /// Validates and constructs an MMIO window with page-aligned non-zero size
    /// and non-overflowing physical end address.
    pub const fn new(base: u64, size: u64, cache_mode: BarCacheMode) -> Result<Self, LinuxErrno> {
        if base == 0 || size == 0 {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        if base & (MMIO_PAGE_SIZE - 1) != 0 || size & (MMIO_PAGE_SIZE - 1) != 0 {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        if base.checked_add(size).is_none() {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        Ok(Self {
            base,
            size,
            cache_mode,
        })
    }

    /// Physical base address.
    #[must_use]
    pub const fn base(self) -> u64 {
        self.base
    }

    /// Aperture size in bytes.
    #[must_use]
    pub const fn size(self) -> u64 {
        self.size
    }

    /// Cache mode assigned to this aperture.
    #[must_use]
    pub const fn cache_mode(self) -> BarCacheMode {
        self.cache_mode
    }

    /// Returns `true` when `[offset, offset + len)` lies entirely within this window.
    #[must_use]
    pub const fn contains_range(self, offset: u64, len: u64) -> bool {
        if len == 0 {
            return false;
        }
        match offset.checked_add(len) {
            Some(end) => end <= self.size,
            None => false,
        }
    }

    /// Validates an `io_remap_pfn_range` slice and returns the starting physical PFN.
    pub const fn remap_pfn(self, offset: u64, len: u64) -> Result<u64, LinuxErrno> {
        if offset & (MMIO_PAGE_SIZE - 1) != 0 || len & (MMIO_PAGE_SIZE - 1) != 0 {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        if !self.contains_range(offset, len) {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        match self.base.checked_add(offset) {
            Some(phys) => Ok(phys >> MMIO_PAGE_SHIFT),
            None => Err(LinuxErrno::new(EINVAL).unwrap()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mmio_window_bounds_and_pfn() {
        let win = MmioWindow::new(0xFC00_0000, 0x0100_0000, BarCacheMode::Uncached).unwrap();
        assert!(win.contains_range(0, 4096));
        assert!(win.contains_range(0x00FF_F000, 4096));
        assert!(!win.contains_range(0x00FF_F000, 8192));
        assert!(!win.contains_range(u64::MAX, 4096));
        assert!(!win.contains_range(0, 0));
        assert_eq!(win.remap_pfn(0x1000, 4096), Ok(0x000F_C001));
        assert_eq!(
            win.remap_pfn(0x1001, 4096),
            Err(LinuxErrno::new(EINVAL).unwrap())
        );
        assert_eq!(
            MmioWindow::new(0, 4096, BarCacheMode::Uncached),
            Err(LinuxErrno::new(EINVAL).unwrap())
        );
        assert_eq!(
            MmioWindow::new(u64::MAX - 4095, 8192, BarCacheMode::WriteCombining),
            Err(LinuxErrno::new(EINVAL).unwrap())
        );
    }
}
