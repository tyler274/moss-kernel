//! Maps device registers into the kernel address space as bounds-checked
//! [`MmioRegion`] windows.
//!
//! The audited accessors live in `moss_ostd::mmio`; this module is the one
//! place that vouches for a fresh MMIO mapping, so drivers never construct a
//! region themselves.

use libkernel::{
    error::Result,
    memory::{
        address::PA,
        address_space::{KernAddressSpace, VirtualMemory},
        region::PhysMemoryRegion,
    },
};
pub use moss_ostd::mmio::MmioRegion;

use crate::arch::ArchImpl;

/// Maps `len` bytes of device registers at physical address `phys` as device
/// (uncached) memory and returns them as an [`MmioRegion`].
pub fn map_mmio_region(phys: PA, len: usize) -> Result<MmioRegion> {
    let va = ArchImpl::kern_address_space()
        .lock_save_irq()
        .map_mmio(PhysMemoryRegion::new(phys, len))?;
    // SAFETY: `map_mmio` just mapped `phys..phys + len` as read/write device
    // memory at `va`, from the kernel's bump-allocated MMIO window, which is
    // never unmapped or reused, so the mapping outlives the region.
    Ok(unsafe { MmioRegion::new(va, len) })
}
