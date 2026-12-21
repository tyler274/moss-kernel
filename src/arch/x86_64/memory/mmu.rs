//! x86_64 kernel address-space management backed by `libkernel::arch::x86_64::memory`.

use core::marker::PhantomData;

use crate::{
    memory::{PageOffsetTranslator, page::ClaimedPage},
    sync::{OnceLock, SpinLock},
};
use libkernel::{
    arch::x86_64::memory::{
        pg_descriptors::{MemoryType, PML4E},
        pg_tables::{MapAttributes, PDPTable, PML4Table, map_range},
        pg_walk::get_pte,
    },
    error::Result,
    memory::{
        address::{PA, TPA, VA},
        address_space::KernAddressSpace,
        paging::{
            PaMapper, PageAllocator, PageTableEntry, PageTableMapper, PagingContext, PgTable,
            PgTableArray, TableMapper, permissions::PtePermissions,
        },
        region::{PhysMemoryRegion, VirtMemoryRegion},
    },
};

use super::{MMIO_BASE, tlb::LocalTlbInvalidator};

pub static KERN_ADDR_SPC: OnceLock<SpinLock<X86_64KernelAddressSpace>> = OnceLock::new();

pub struct PageTableAllocator<'a> {
    _marker: PhantomData<&'a u8>,
}

impl PageTableAllocator<'_> {
    pub const fn new() -> Self {
        Self {
            _marker: PhantomData,
        }
    }
}

impl PageAllocator for PageTableAllocator<'_> {
    fn allocate_page_table<T: PgTable>(&mut self) -> Result<TPA<PgTableArray<T>>> {
        let pg = ClaimedPage::alloc_zeroed_with(crate::arch::x86_64::cpu_ops::zero_lines)?;
        Ok(pg.leak().pa().cast())
    }
}

pub struct PageOffsetPgTableMapper;

impl PageTableMapper for PageOffsetPgTableMapper {
    unsafe fn with_page_table<T: PgTable, R>(
        &mut self,
        pa: TPA<PgTableArray<T>>,
        f: impl FnOnce(*mut PgTableArray<T>) -> R,
    ) -> Result<R> {
        Ok(f(pa.to_va::<PageOffsetTranslator>().as_ptr_mut()))
    }
}

pub struct X86_64KernelAddressSpace {
    kernel_pml4: TPA<PgTableArray<PML4Table>>,
    mmio_ptr: VA,
}

impl X86_64KernelAddressSpace {
    fn do_map(&self, map_attrs: MapAttributes) -> Result<()> {
        let mut allocator = PageTableAllocator::new();
        let mut mapper = PageOffsetPgTableMapper;
        let invalidator = LocalTlbInvalidator::new();
        let mut ctx = PagingContext {
            allocator: &mut allocator,
            mapper: &mut mapper,
            invalidator: &invalidator,
        };

        map_range(self.kernel_pml4, map_attrs, &mut ctx)
    }

    #[allow(dead_code)]
    pub fn translate(&self, va: VA) -> Option<PA> {
        let pg_offset = va.page_offset();
        let mut mapper = PageOffsetPgTableMapper;
        let pte = get_pte(self.kernel_pml4, va, &mut mapper).ok().flatten()?;
        let pa = pte.mapped_address()?;
        Some(pa.add_bytes(pg_offset))
    }

    pub fn pml4_pa(&self) -> TPA<PgTableArray<PML4Table>> {
        self.kernel_pml4
    }

    /// Maps a physical MMIO region with an explicit x86 PAT [`MemoryType`]
    /// (`MemoryType::UC` for device registers, `MemoryType::WC` for prefetchable
    /// PCIe / GPU framebuffers).
    pub fn map_mmio_with_type(
        &mut self,
        phys_range: PhysMemoryRegion,
        mem_type: MemoryType,
    ) -> Result<VA> {
        let phys_mappable_region = phys_range.to_mappable_region();
        let base_va = self.mmio_ptr;
        let virt_range = VirtMemoryRegion::new(base_va, phys_mappable_region.region().size());

        self.do_map(MapAttributes {
            phys: phys_mappable_region.region(),
            virt: virt_range,
            mem_type,
            perms: PtePermissions::rw(false),
        })?;

        self.mmio_ptr =
            VA::from_value(self.mmio_ptr.value() + phys_mappable_region.region().size());

        Ok(VA::from_value(
            base_va.value() + phys_mappable_region.offset(),
        ))
    }

    /// Maps a physical MMIO region with PAT Write-Combining (`MemoryType::WC`).
    pub fn map_mmio_wc(&mut self, phys_range: PhysMemoryRegion) -> Result<VA> {
        self.map_mmio_with_type(phys_range, MemoryType::WC)
    }

    /// Pre-populates the top-level PML4 entry covering `MMIO_BASE` (`512 GiB` window)
    /// so every per-process and idle `X86_64ProcessAddressSpace` created from this
    /// point onward shares the same MMIO PDPT subtree, even for devices mapped later
    /// (IOAPIC, VirtIO-MMIO, VirtIO-PCI).
    pub fn ensure_mmio_root(&mut self) -> Result<()> {
        let mut allocator = PageTableAllocator::new();
        let mut mapper = PageOffsetPgTableMapper;
        let invalidator = LocalTlbInvalidator::new();
        unsafe {
            mapper.with_page_table(self.kernel_pml4, |pml4_va| -> Result<()> {
                let pml4 = PML4Table::from_ptr(pml4_va);
                if !pml4.get_desc(MMIO_BASE).is_valid() {
                    let pdpt_pa = allocator.allocate_page_table::<PDPTable>()?;
                    pml4.set_desc(MMIO_BASE, PML4E::new_next_table(pdpt_pa), &invalidator);
                }
                Ok(())
            })?
        }
    }
}

// SAFETY: Access to `X86_64KernelAddressSpace` is serialized by `KERN_ADDR_SPC`'s SpinLock.
unsafe impl Send for X86_64KernelAddressSpace {}

impl KernAddressSpace for X86_64KernelAddressSpace {
    fn map_normal(
        &mut self,
        phys_range: PhysMemoryRegion,
        virt_range: VirtMemoryRegion,
        perms: PtePermissions,
    ) -> Result<()> {
        self.do_map(MapAttributes {
            phys: phys_range,
            virt: virt_range,
            mem_type: MemoryType::WB,
            perms,
        })
    }

    fn map_mmio(&mut self, phys_range: PhysMemoryRegion) -> Result<VA> {
        let phys_mappable_region = phys_range.to_mappable_region();
        let base_va = self.mmio_ptr;
        let virt_range = VirtMemoryRegion::new(base_va, phys_mappable_region.region().size());

        self.do_map(MapAttributes {
            phys: phys_mappable_region.region(),
            virt: virt_range,
            mem_type: MemoryType::UC,
            perms: PtePermissions::rw(false),
        })?;

        self.mmio_ptr =
            VA::from_value(self.mmio_ptr.value() + phys_mappable_region.region().size());

        Ok(VA::from_value(
            base_va.value() + phys_mappable_region.offset(),
        ))
    }
}

#[allow(dead_code)]
pub fn setup_kern_addr_space(pa: TPA<PgTableArray<PML4Table>>) -> Result<()> {
    let addr_space = SpinLock::new(X86_64KernelAddressSpace {
        kernel_pml4: pa,
        mmio_ptr: MMIO_BASE,
    });

    KERN_ADDR_SPC
        .set(addr_space)
        .map_err(|_| libkernel::error::KernelError::InUse)
}
