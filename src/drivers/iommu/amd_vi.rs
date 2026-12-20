//! AMD-Vi (AMD I/O Virtualization Technology) IOMMU kernel facade.
//!
//! All protocol, table, ring, and domain lifecycle logic lives in the pure-safe
//! `#![forbid(unsafe_code)]` crate `libkernel_iommu::amd_vi`. This module binds
//! that state machine to kernel MMIO mappings, coherent DMA buffers, PCI config
//! reads, ACPI `IVRS` bytes, and IRQ-safe spinlocks.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use libkernel::{
    error::{KernelError, Result},
    memory::{PAGE_SIZE, address::PA},
    pci::{PciBdf, amd_vi::Dte, amd_vi_domain::DomainRegistry},
};
use libkernel_iommu::amd_vi::{
    self as core_vi, AmdViController, AmdViDomainState, IommuDmaBuf, IommuMmio, IommuPlatform,
    MAX_BOUND_DEVICES,
};
use log::{debug, info, warn};

pub use libkernel_iommu::amd_vi::{AmdViSummary, PASSTHROUGH_DOMAIN_ID};

use crate::{
    arch::x86_64::acpi,
    drivers::{
        dma::DmaBuffer,
        mmio::{MmioRegion, map_mmio_region},
        pci,
    },
    sync::SpinLock,
};

struct KernelDma(DmaBuffer);

impl IommuDmaBuf for KernelDma {
    #[inline]
    fn alloc_zeroed(len: usize) -> Result<Self> {
        DmaBuffer::alloc_zeroed(len).map(Self)
    }

    #[inline]
    fn phys_addr(&self) -> u64 {
        self.0.phys_addr()
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        self.0.as_mut_slice()
    }

    #[inline]
    fn read_volatile_u32(&self, offset: usize) -> Result<u32> {
        self.0.read_volatile(offset)
    }

    #[inline]
    fn read_volatile_u64(&self, offset: usize) -> Result<u64> {
        self.0.read_volatile(offset)
    }

    #[inline]
    fn write_volatile_u64(&mut self, offset: usize, val: u64) -> Result<()> {
        self.0.write_volatile(offset, val)
    }
}

struct KernelMmio(MmioRegion);

impl IommuMmio for KernelMmio {
    #[inline]
    fn read64(&self, offset: usize) -> u64 {
        self.0
            .read::<u64>(offset)
            .expect("AMD-Vi register offset is inside the MMIO window")
    }

    #[inline]
    fn write64(&self, offset: usize, val: u64) {
        self.0
            .write::<u64>(offset, val)
            .expect("AMD-Vi register offset is inside the MMIO window");
    }
}

struct KernelIommuPlatform;

impl IommuPlatform for KernelIommuPlatform {
    type Dma = KernelDma;
    type Mmio = KernelMmio;

    fn map_mmio(phys: u64, len: usize) -> Result<Self::Mmio> {
        map_mmio_region(PA::from_value(phys as usize), len).map(KernelMmio)
    }

    fn config_read32(bdf: PciBdf, offset: u16) -> u32 {
        pci::config_read32(bdf, offset)
    }

    fn enumerated_bdfs() -> Vec<PciBdf> {
        pci::devices().into_iter().map(|d| d.bdf).collect()
    }
}

/// An isolated 4-level AMD-Vi I/O page table domain (`Mode = 4`, 48-bit IOVA).
pub struct AmdViDomain {
    inner: AmdViDomainState<KernelDma>,
}

impl AmdViDomain {
    /// Allocates a fresh 4-level I/O page-table domain with its own domain ID.
    pub fn new() -> Result<Self> {
        let mut domains = DOMAINS.lock_save_irq();
        let inner = AmdViDomainState::new(&mut domains)?;
        Ok(Self { inner })
    }

    #[inline]
    pub fn domain_id(&self) -> u16 {
        self.inner.domain_id()
    }

    #[inline]
    pub fn root_pa(&self) -> u64 {
        self.inner.root_pa()
    }

    /// Builds a translated [`Dte`] pointing to this domain's 4-level root page table.
    #[inline]
    pub fn dte(&self, read: bool, write: bool) -> Result<Dte> {
        self.inner.dte(read, write)
    }

    /// Maps one 4 KiB page `iova -> pa` in this domain's I/O page table.
    #[inline]
    pub fn map_4k(&mut self, iova: u64, pa: u64, read: bool, write: bool) -> Result<()> {
        self.inner.map_4k(iova, pa, read, write)
    }

    /// Unmaps a 4 KiB page at `iova`, returning `true` if a leaf entry was present.
    #[inline]
    pub fn unmap_4k(&mut self, iova: u64) -> Result<bool> {
        self.inner.unmap_4k(iova)
    }

    /// Revokes device access to this domain: points every bound device at a
    /// blocked DTE and flushes the domain's IOTLB entries.
    pub fn revoke(&mut self) -> Result<()> {
        let mut domains = DOMAINS.lock_save_irq();
        core_vi::revoke_domain_locked(
            &mut domains,
            self.inner.domain_id(),
            write_dte_all,
            invalidate_domain_all,
        )
    }
}

impl Drop for AmdViDomain {
    /// Revokes device access before releasing I/O page tables. If revocation
    /// fails, tables and the domain ID are leaked because a device may still
    /// be walking them.
    fn drop(&mut self) {
        if let Err(e) = self.revoke() {
            warn!(
                "amd-vi: leaking domain {} and its I/O page tables: {e}",
                self.inner.domain_id()
            );
            core::mem::forget(self.inner.take_tables());
            return;
        }
        let _ = DOMAINS.lock_save_irq().release(self.inner.domain_id());
    }
}

static AMD_VI_UNITS: SpinLock<Vec<AmdViController<KernelIommuPlatform>>> =
    SpinLock::new(Vec::new());
static AMD_VI_READY: AtomicBool = AtomicBool::new(false);

/// Isolated domain IDs and device bindings. Lock order: `DOMAINS` before
/// `AMD_VI_UNITS`.
static DOMAINS: SpinLock<DomainRegistry<MAX_BOUND_DEVICES>> = SpinLock::new(DomainRegistry::new());

fn write_dte_all(devid: u16, dte: Dte) -> Result<()> {
    if !AMD_VI_READY.load(Ordering::Acquire) {
        return Err(KernelError::NotSupported);
    }
    let mut units = AMD_VI_UNITS.lock_save_irq();
    core_vi::write_dte_all(&mut units, devid, dte)
}

fn read_dte_all(devid: u16) -> Result<Vec<Dte>> {
    let units = AMD_VI_UNITS.lock_save_irq();
    core_vi::read_dte_all(&units, devid)
}

/// Discovers and initializes AMD-Vi IOMMU hardware from ACPI `IVRS`.
pub fn probe() -> bool {
    let Some(raw_ivrs) = acpi::ivrs_bytes() else {
        debug!("amd-vi: no ACPI IVRS bytes captured");
        return false;
    };
    let controllers = core_vi::probe_units::<KernelIommuPlatform>(raw_ivrs);
    if controllers.is_empty() {
        return false;
    }
    *AMD_VI_UNITS.lock_save_irq() = controllers;
    AMD_VI_READY.store(true, Ordering::Release);
    true
}

/// Binds PCIe function `bdf` to translated domain `domain`. Fails with
/// `InUse` if the device is already bound to any isolated domain.
pub fn attach_domain(bdf: PciBdf, domain: &AmdViDomain, read: bool, write: bool) -> Result<()> {
    if !AMD_VI_READY.load(Ordering::Acquire) {
        return Err(KernelError::NotSupported);
    }
    let mut domains = DOMAINS.lock_save_irq();
    core_vi::attach_domain_locked::<KernelDma, MAX_BOUND_DEVICES>(
        &mut domains,
        write_dte_all,
        write_dte_all,
        bdf,
        &domain.inner,
        read,
        write,
    )
}

/// Returns PCIe function `bdf` from `domain` to passthrough domain `1` and
/// flushes the domain's IOTLB entries.
pub fn detach_to_passthrough(bdf: PciBdf, domain: &AmdViDomain) -> Result<()> {
    let mut domains = DOMAINS.lock_save_irq();
    core_vi::detach_to_passthrough_locked::<KernelDma, MAX_BOUND_DEVICES>(
        &mut domains,
        write_dte_all,
        invalidate_domain_all,
        bdf,
        &domain.inner,
    )
}

/// Invalidates a single 4 KiB page mapping of `domain_id` across all active IOMMUs.
pub fn invalidate_domain_page(domain_id: u16, iova: u64) -> Result<()> {
    if !AMD_VI_READY.load(Ordering::Acquire) {
        return Err(KernelError::NotSupported);
    }
    let mut units = AMD_VI_UNITS.lock_save_irq();
    core_vi::invalidate_domain_page(&mut units, domain_id, iova)
}

/// Invalidates all IOTLB/page-walk entries for `domain_id`.
pub fn invalidate_domain_all(domain_id: u16) -> Result<()> {
    if !AMD_VI_READY.load(Ordering::Acquire) {
        return Err(KernelError::NotSupported);
    }
    let mut units = AMD_VI_UNITS.lock_save_irq();
    core_vi::invalidate_domain_all(&mut units, domain_id)
}

/// Drains pending Event Log entries across all active units and returns
/// `(total_events, configuration_error_events)`.
pub fn drain_and_check_events() -> (usize, usize) {
    if !AMD_VI_READY.load(Ordering::Acquire) {
        return (0, 0);
    }
    let mut units = AMD_VI_UNITS.lock_save_irq();
    core_vi::drain_and_check_events(&mut units)
}

/// Exercises 4-level I/O page table allocation + command invalidation +
/// `CompletionWait` on a scratch domain against the live IOMMU hardware without
/// altering any active device DTE.
pub fn run_domain_command_selftest(idle: Option<PciBdf>) -> Result<()> {
    if !AMD_VI_READY.load(Ordering::Acquire) {
        return Err(KernelError::NotSupported);
    }
    let mut domain = AmdViDomain::new()?;
    let dom_id = domain.domain_id();
    let page = DmaBuffer::alloc_zeroed(PAGE_SIZE)?;
    let pa = page.phys_addr();
    let test_iova = 0x0010_0000_0000u64; // distinct L4/L3/L2/L1 indices
    domain.map_4k(test_iova, pa, true, true)?;
    invalidate_domain_page(dom_id, test_iova)?;
    assert!(domain.unmap_4k(test_iova)?);
    invalidate_domain_all(dom_id)?;

    let Some(bdf) = idle else {
        return Ok(());
    };
    let devid = core_vi::segment0_devid(bdf)?;
    let expect = |want: Dte| -> Result<()> {
        if read_dte_all(devid)?.iter().all(|d| *d == want) {
            Ok(())
        } else {
            Err(KernelError::Fault)
        }
    };
    let passthrough = Dte::passthrough(PASSTHROUGH_DOMAIN_ID).ok_or(KernelError::InvalidValue)?;
    let blocked = Dte::blocked(PASSTHROUGH_DOMAIN_ID).ok_or(KernelError::InvalidValue)?;

    attach_domain(bdf, &domain, true, true)?;
    expect(domain.dte(true, true)?)?;
    let other = AmdViDomain::new()?;
    if attach_domain(bdf, &other, true, true) != Err(KernelError::InUse) {
        return Err(KernelError::Fault);
    }
    expect(domain.dte(true, true)?)?;
    drop(other);

    detach_to_passthrough(bdf, &domain)?;
    expect(passthrough)?;
    attach_domain(bdf, &domain, true, false)?;
    drop(domain);
    expect(blocked)?;

    // The dropped domain's ID is free again and the device is unbound.
    let again = AmdViDomain::new()?;
    if again.domain_id() != dom_id {
        return Err(KernelError::Fault);
    }
    attach_domain(bdf, &again, true, true)?;
    detach_to_passthrough(bdf, &again)?;
    expect(passthrough)?;
    info!(
        "amd-vi: domain bind self-test passed on {:02x}:{:02x}.{} (domain {dom_id})",
        bdf.bus, bdf.device, bdf.function
    );
    Ok(())
}

/// Returns a summary of active AMD-Vi units, or `None` if AMD-Vi is dormant.
pub fn summary() -> Option<AmdViSummary> {
    if !AMD_VI_READY.load(Ordering::Acquire) {
        return None;
    }
    let mut units = AMD_VI_UNITS.lock_save_irq();
    core_vi::summary_of(&mut units)
}
