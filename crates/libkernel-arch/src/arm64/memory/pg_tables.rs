//! AArch64 page table structures, levels, and mapping logic.

use super::pg_descriptors::{L0Descriptor, L1Descriptor, L2Descriptor, L3Descriptor, MemoryType};
use crate::paging_arch::Arm64Paging;
use crate::pg_ops::{self, define_pgtable};
use libkernel_core::error::Result;
use libkernel_memory::{
    address::{TPA, VA},
    paging::{
        PaMapper, PageAllocator, PageTableMapper, PagingContext, PgTable, PgTableArray,
        TLBInvalidator, TableMapper, TableMapperTable, permissions::PtePermissions,
    },
    region::{PhysMemoryRegion, VirtMemoryRegion},
};

define_pgtable!(
    /// Level 0 page table (512 GiB per entry).
    L0Table,
    desc: L0Descriptor
);

define_pgtable!(
    /// Level 1 page table (1 GiB per entry).
    L1Table,
    desc: L1Descriptor
);

define_pgtable!(
    /// Level 2 page table (2 MiB per entry).
    L2Table,
    desc: L2Descriptor
);

define_pgtable!(
    /// Level 3 page table (4 KiB per entry).
    L3Table,
    desc: L3Descriptor
);

/// Describes the attributes of a memory range to be mapped.
pub struct MapAttributes {
    /// The contiguous physical memory region to be mapped. Must be
    /// page-aligned.
    pub phys: PhysMemoryRegion,
    /// The target virtual memory region. Must be page-aligned and have the same
    /// size as `phys`.
    pub virt: VirtMemoryRegion,
    /// The architecture-specific memory attributes for the mapping.
    pub mem_type: MemoryType,
    /// The access permissions (read/write/execute, user/kernel) for the
    /// mapping.
    pub perms: PtePermissions,
}

/// Maps a contiguous physical memory region to a virtual memory region.
///
/// This function walks the page table hierarchy starting from the provided root
/// (L0) table and creates the necessary page table entries to establish the
/// mapping. It greedily attempts to use the largest possible block sizes (1GiB
/// or 2MiB) to map the region, based on the alignment and size of the remaining
/// memory ranges. If a large block mapping is not possible for a given address,
/// it descends to the next page table level, allocating new tables via the
/// allocator in the provided context as needed.
///
/// # Parameters
///
/// - `l0_table`: The physical address of the root (L0) page table for this
///   address space.
/// - `attrs`: A struct describing all attributes of the desired mapping, including:
///   - `phys`: The contiguous physical memory region to be mapped. Must be
///     page-aligned.
///   - `virt`: The target virtual memory region. Must be page-aligned and have
///     the same size as `phys`.
///   - `mem_type`: The memory attributes (e.g., `MemoryType::Normal`,
///     `MemoryType::Device`).
///   - `perms`: The access permissions (read/write/execute, user/kernel).
/// - `ctx`: The context and services required to perform the mapping, including:
///   - `allocator`: An implementation of `PageAllocator` used to request new,
///     zeroed page tables.
///   - `mapper`: An implementation of `PageTableMapper` that provides safe,
///     temporary CPU access to page tables.
///   - `invalidator`: An object responsible for synchronous TLB maintenance
///     on descriptor changes. Newly allocated tables are ordered ahead of
///     their link through `prepare()`; see `PagingContext`.
///
/// # Returns
///
/// Returns `Ok(())` on successful completion of the entire mapping operation.
///
/// # Errors
///
/// This function will return an error if:
///
/// - `MapError::SizeMismatch`: The sizes of the physical and virtual regions in
///   `attrs` are not equal.
/// - `MapError::TooSmall`: The size of the regions is smaller than `PAGE_SIZE`.
/// - `MapError::PhysNotAligned` or `MapError::VirtNotAligned`: The start addresses of the
///   regions in `attrs` are not page-aligned.
/// - `MapError::OutOfMemory`: The `allocator` in `ctx` fails to provide a new page table when one is needed.
/// - `MapError::AlreadyMapped`: Any part of the virtual range in `attrs` is already covered by a
///   valid page table entry.
///
/// # Panics
///
/// Panics if the logic fails to map a 4KiB page at Level 3 when all alignment
/// and size checks have passed (i.e., `try_map_pa` returns `None` for an L3
/// table). This indicates a logical bug in the mapping algorithm itself.
///
/// # Safety
///
/// Although this function is not marked `unsafe`, it performs low-level
/// manipulation of memory management structures. The caller is responsible for
/// upholding several critical invariants:
///
/// 1. The `l0_table` physical address must point to a valid, initialized L0
///    page table.
/// 2. The `allocator` and `mapper` provided in the `ctx` must be correctly
///    implemented and functional.
/// 3. Concurrency: The caller must ensure that no other CPU core is
///    concurrently accessing or modifying the page tables being manipulated.
///    This typically requires holding a spinlock that guards the entire address
///    space.
/// 4. Memory Lifecycle: The caller is responsible for managing the lifecycle of
///    the physical memory described by `attrs.phys`. This function only creates
///    a *mapping* to the memory; it does not take ownership of it.
pub fn map_range<PA, PM, I>(
    l0_table: TPA<PgTableArray<L0Table>>,
    mut attrs: MapAttributes,
    ctx: &mut PagingContext<'_, PA, PM, I>,
) -> Result<()>
where
    PA: PageAllocator,
    PM: PageTableMapper,
    I: TLBInvalidator,
{
    pg_ops::validate_map_range::<Arm64Paging, _>(attrs.phys, attrs.virt, false)?;

    while attrs.virt.size() > 0 {
        let va = attrs.virt.start_address();

        let l1 = map_at_level(l0_table, va, ctx)?;
        if let Some(pgs_mapped) = try_map_pa(l1, va, attrs.phys, &attrs, ctx)? {
            attrs.virt = attrs.virt.add_pages(pgs_mapped);
            attrs.phys = attrs.phys.add_pages(pgs_mapped);
            continue;
        }

        let l2 = map_at_level(l1, va, ctx)?;
        if let Some(pgs_mapped) = try_map_pa(l2, va, attrs.phys, &attrs, ctx)? {
            attrs.virt = attrs.virt.add_pages(pgs_mapped);
            attrs.phys = attrs.phys.add_pages(pgs_mapped);
            continue;
        }

        let l3 = map_at_level(l2, va, ctx)?;
        try_map_pa(l3, va, attrs.phys, &attrs, ctx)?;

        attrs.virt = attrs.virt.add_pages(1);
        attrs.phys = attrs.phys.add_pages(1);
    }

    Ok(())
}

fn try_map_pa<L, PA, PM, I>(
    table: TPA<PgTableArray<L>>,
    va: VA,
    phys_region: PhysMemoryRegion,
    attrs: &MapAttributes,
    ctx: &mut PagingContext<'_, PA, PM, I>,
) -> Result<Option<usize>>
where
    L: PgTable<Descriptor: PaMapper<MemoryType = MemoryType>>,
    PA: PageAllocator,
    PM: PageTableMapper,
    I: TLBInvalidator,
{
    pg_ops::try_map_pa(table, va, phys_region, attrs.mem_type, attrs.perms, ctx)
}

pub(super) fn map_at_level<L, PA, PM, I>(
    table: TPA<PgTableArray<L>>,
    va: VA,
    ctx: &mut PagingContext<'_, PA, PM, I>,
) -> Result<TPA<PgTableArray<<L::Descriptor as TableMapper>::NextLevel>>>
where
    L: TableMapperTable,
    PA: PageAllocator,
    PM: PageTableMapper,
    I: TLBInvalidator,
{
    pg_ops::map_at_level(table, va, ctx)
}

#[cfg(test)]
#[allow(missing_docs)]
pub mod tests {
    use super::*;
    use crate::arm64::memory::pg_walk::walk_and_modify_region;
    use libkernel_core::error::{KernelError, MapError};
    use libkernel_memory::{
        PAGE_SIZE,
        address::{PA, VA},
        paging::{
            PageTableEntry,
            test::{MockPageAllocator, MockTLBInvalidator, PassthroughMapper},
            walk::WalkContext,
        },
    };

    pub struct Arm64PagingTestHarness {
        pub inner: libkernel_memory::paging::test::TestHarness<L0Table>,
    }

    impl Arm64PagingTestHarness {
        pub fn new(num_pages: usize) -> Self {
            Self {
                inner: libkernel_memory::paging::test::TestHarness::new(num_pages),
            }
        }

        pub fn create_map_ctx(
            &mut self,
        ) -> PagingContext<'_, MockPageAllocator, PassthroughMapper, MockTLBInvalidator> {
            PagingContext {
                allocator: &mut self.inner.allocator,
                mapper: &mut self.inner.mapper,
                invalidator: &self.inner.invalidator,
            }
        }

        /// Helper to map a standard 4K page region
        pub fn map_4k_pages(
            &mut self,
            pa_start: usize,
            va_start: usize,
            num_pages: usize,
            perms: PtePermissions,
        ) -> Result<()> {
            let size = num_pages * PAGE_SIZE;
            map_range(
                self.inner.root_table,
                MapAttributes {
                    phys: PhysMemoryRegion::new(PA::from_value(pa_start), size),
                    virt: VirtMemoryRegion::new(VA::from_value(va_start), size),
                    mem_type: MemoryType::Normal,
                    perms,
                },
                &mut self.create_map_ctx(),
            )
        }

        /// Helper to verify the permissions of a single 4K page
        pub fn verify_perms(&mut self, va: VA, expected_perms: PtePermissions) {
            let mut perms_found = None;
            walk_and_modify_region(
                self.inner.root_table,
                VirtMemoryRegion::new(va, PAGE_SIZE),
                &mut self.inner.create_walk_ctx(),
                &mut |_va, desc: L3Descriptor| {
                    perms_found = desc.permissions();
                    desc // Don't modify
                },
            )
            .unwrap();
            assert_eq!(perms_found, Some(expected_perms));
        }

        pub fn create_walk_ctx(
            &mut self,
        ) -> WalkContext<'_, PassthroughMapper, MockTLBInvalidator> {
            self.inner.create_walk_ctx()
        }
    }

    pub type TestHarness = Arm64PagingTestHarness;

    #[test]
    fn test_pg_index() {
        // AArch64 VA layout with 4KB pages:
        // Bits [47:39]: L0 Index (9 bits)
        // Bits [38:30]: L1 Index (9 bits)
        // Bits [29:21]: L2 Index (9 bits)
        // Bits [20:12]: L3 Index (9 bits)
        // Bits [11:0]:  Page Offset (12 bits)

        const L0_IDX: u64 = 0x1A; // 26
        const L1_IDX: u64 = 0x2B; // 43
        const L2_IDX: u64 = 0x3C; // 60
        const L3_IDX: u64 = 0x4D; // 77
        const OFFSET: u64 = 0x5E; // 94

        // Construct the virtual address from our chosen indices.
        let va_val = (L0_IDX << 39) | (L1_IDX << 30) | (L2_IDX << 21) | (L3_IDX << 12) | OFFSET;

        let va = VA::from_value(va_val as usize);

        // Now, test that our pg_index function can extract the original indices correctly.
        assert_eq!(L0Table::pg_index(va), L0_IDX as usize);
        assert_eq!(L1Table::pg_index(va), L1_IDX as usize);
        assert_eq!(L2Table::pg_index(va), L2_IDX as usize);
        assert_eq!(L3Table::pg_index(va), L3_IDX as usize);

        const MAX_IDX: u64 = 0x1FF; // 511
        let edge_va_val = (MAX_IDX << 39) | (MAX_IDX << 30) | (MAX_IDX << 21) | (MAX_IDX << 12);
        let edge_va = VA::from_value(edge_va_val as usize);

        assert_eq!(L0Table::pg_index(edge_va), MAX_IDX as usize);
        assert_eq!(L1Table::pg_index(edge_va), MAX_IDX as usize);
        assert_eq!(L2Table::pg_index(edge_va), MAX_IDX as usize);
        assert_eq!(L3Table::pg_index(edge_va), MAX_IDX as usize);
    }

    #[test]
    fn test_map_single_4k_page() -> Result<()> {
        let mut harness = TestHarness::new(4);

        let phys = PhysMemoryRegion::new(PA::from_value(0x8_0000), PAGE_SIZE);
        let virt = VirtMemoryRegion::new(VA::from_value(0x1_0000), PAGE_SIZE);

        map_range(
            harness.inner.root_table,
            MapAttributes {
                phys,
                virt,
                mem_type: MemoryType::Normal,
                perms: PtePermissions::rw(false),
            },
            &mut harness.create_map_ctx(),
        )?;

        // Verification: Walk the tables using the mapper
        let va = virt.start_address();

        // 1. Check L0 -> L1
        let l1_tpa = unsafe {
            harness
                .inner
                .mapper
                .with_page_table(harness.inner.root_table, |l0_tbl| {
                    L0Table::from_ptr(l0_tbl)
                        .next_table_pa(va)
                        .expect("L1 table should exist")
                })?
        };
        // 2. Check L1 -> L2
        let l2_tpa = unsafe {
            harness.inner.mapper.with_page_table(l1_tpa, |l1_tbl| {
                L1Table::from_ptr(l1_tbl)
                    .next_table_pa(va)
                    .expect("L2 table should exist")
            })?
        };
        // 3. Check L2 -> L3
        let l3_tpa = unsafe {
            harness.inner.mapper.with_page_table(l2_tpa, |l2_tbl| {
                L2Table::from_ptr(l2_tbl)
                    .next_table_pa(va)
                    .expect("L3 table should exist")
            })?
        };
        // 4. Check L3 descriptor
        let l3_desc = unsafe {
            harness
                .inner
                .mapper
                .with_page_table(l3_tpa, |l3_tbl| L3Table::from_ptr(l3_tbl).get_desc(va))?
        };

        assert!(l3_desc.is_valid());
        assert_eq!(l3_desc.permissions(), Some(PtePermissions::rw(false)));

        // Check that the mapped physical address is correct
        let raw_desc = l3_desc.as_raw();
        let mapped_pa_val = (raw_desc & !((1 << 12) - 1)) & ((1 << 48) - 1);
        assert_eq!(mapped_pa_val, phys.start_address().value() as u64);

        Ok(())
    }

    #[test]
    fn test_map_2mb_block() -> Result<()> {
        let mut harness = TestHarness::new(3);

        let block_size = 1 << 21; // 2MiB

        let phys = PhysMemoryRegion::new(PA::from_value(0x4000_0000), block_size);
        let virt = VirtMemoryRegion::new(VA::from_value(0x2000_0000), block_size);

        let attrs = MapAttributes {
            phys,
            virt,
            mem_type: MemoryType::Normal,
            perms: PtePermissions::rx(true),
        };

        map_range(
            harness.inner.root_table,
            attrs,
            &mut harness.create_map_ctx(),
        )?;

        // Verification: Walk L0 -> L1, then check the L2 descriptor
        let va = virt.start_address();

        // L0 -> L1
        let l1_tpa = unsafe {
            harness
                .inner
                .mapper
                .with_page_table(harness.inner.root_table, |tbl| {
                    L0Table::from_ptr(tbl)
                        .next_table_pa(va)
                        .expect("L1 table should exist")
                })?
        };

        // L1 -> L2
        let l2_tpa = unsafe {
            harness.inner.mapper.with_page_table(l1_tpa, |tbl| {
                L1Table::from_ptr(tbl)
                    .next_table_pa(va)
                    .expect("L2 table should exist")
            })?
        };

        // Check L2 Desc.
        let l2_desc = unsafe {
            harness
                .inner
                .mapper
                .with_page_table(l2_tpa, |l2_tbl| L2Table::from_ptr(l2_tbl).get_desc(va))?
        };

        assert!(l2_desc.is_valid());
        assert!(
            l2_desc.next_table_address().is_none(),
            "L2 entry should be a block, not a table"
        );
        assert_eq!(l2_desc.permissions(), Some(PtePermissions::rx(true)));
        assert_eq!(l2_desc.mapped_address().unwrap(), phys.start_address());

        // Only L0, L1 and L2 tables should have been allocated.
        assert_eq!(harness.inner.allocator.pages_allocated, 3);

        Ok(())
    }

    #[test]
    fn test_map_mixed_sizes() -> Result<()> {
        let mut harness = TestHarness::new(4); // L0, L1, L2, L3

        let block_size = 1 << 21; // 2MiB
        let total_size = block_size + PAGE_SIZE;

        let phys = PhysMemoryRegion::new(PA::from_value(0x4000_0000), total_size);
        let virt = VirtMemoryRegion::new(VA::from_value(0x2000_0000), total_size);

        let attrs = MapAttributes {
            phys,
            virt,
            mem_type: MemoryType::Normal,
            perms: PtePermissions::rw(false),
        };

        map_range(
            harness.inner.root_table,
            attrs,
            &mut harness.create_map_ctx(),
        )?;

        let va1 = virt.start_address();
        let l1_tpa = unsafe {
            harness
                .inner
                .mapper
                .with_page_table(harness.inner.root_table, |tbl| {
                    L0Table::from_ptr(tbl).next_table_pa(va1).unwrap()
                })?
        };

        let l2_tpa = unsafe {
            harness.inner.mapper.with_page_table(l1_tpa, |tbl| {
                L1Table::from_ptr(tbl).next_table_pa(va1).unwrap()
            })?
        };

        let l2_block_desc = unsafe {
            harness
                .inner
                .mapper
                .with_page_table(l2_tpa, |tbl| L2Table::from_ptr(tbl).get_desc(va1))?
        };

        assert!(l2_block_desc.next_table_address().is_none()); // it's a block.
        assert_eq!(
            l2_block_desc.mapped_address().unwrap(),
            phys.start_address()
        );
        assert!(l2_block_desc.permissions().is_some());

        let va2 = VA::from_value(virt.start_address().value() + block_size);
        let l2_tpa = unsafe {
            harness.inner.mapper.with_page_table(l1_tpa, |tbl| {
                L1Table::from_ptr(tbl).next_table_pa(va2).unwrap()
            })?
        };
        let l3_tpa = unsafe {
            harness.inner.mapper.with_page_table(l2_tpa, |tbl| {
                L2Table::from_ptr(tbl).next_table_pa(va2).unwrap()
            })?
        };
        let l3_desc = unsafe {
            harness
                .inner
                .mapper
                .with_page_table(l3_tpa, |tbl| L3Table::from_ptr(tbl).get_desc(va2))?
        };

        assert_eq!(
            l3_desc.mapped_address().unwrap(),
            PA::from_value(phys.start_address().value() + block_size)
        );
        assert!(l3_desc.permissions().is_some());

        Ok(())
    }

    #[test]
    fn test_map_2mb_forced_4k_pages() -> Result<()> {
        // Force page-sized mappings by breaking alignment
        let num_pages = (1 << 21) / PAGE_SIZE; // 512 pages
        let mut harness = TestHarness::new(num_pages + 3); // L0, L1, L2 + 512 L3s

        let phys_base = PA::from_value(0x1000_1000); // Intentionally not 2MiB-aligned
        let virt_base = VA::from_value(0x2000_1000); // Also misaligned

        let size = 1 << 21; // 2MiB
        let phys = PhysMemoryRegion::new(phys_base, size);
        let virt = VirtMemoryRegion::new(virt_base, size);

        let attrs = MapAttributes {
            phys,
            virt,
            mem_type: MemoryType::Normal,
            perms: PtePermissions::rw(true),
        };

        map_range(
            harness.inner.root_table,
            attrs,
            &mut harness.create_map_ctx(),
        )?;

        // Confirm 512 L3 mappings exist
        for i in 0..num_pages {
            let va = VA::from_value(virt.start_address().value() + i * PAGE_SIZE);
            let pa = PA::from_value(phys.start_address().value() + i * PAGE_SIZE);

            let l1_tpa = unsafe {
                harness
                    .inner
                    .mapper
                    .with_page_table(harness.inner.root_table, |tbl| {
                        L0Table::from_ptr(tbl).next_table_pa(va).unwrap()
                    })?
            };
            let l2_tpa = unsafe {
                harness.inner.mapper.with_page_table(l1_tpa, |tbl| {
                    L1Table::from_ptr(tbl).next_table_pa(va).unwrap()
                })?
            };
            let l3_tpa = unsafe {
                harness.inner.mapper.with_page_table(l2_tpa, |tbl| {
                    L2Table::from_ptr(tbl).next_table_pa(va).unwrap()
                })?
            };

            let desc = unsafe {
                harness
                    .inner
                    .mapper
                    .with_page_table(l3_tpa, |tbl| L3Table::from_ptr(tbl).get_desc(va))?
            };

            assert!(desc.is_valid());
            assert_eq!(desc.mapped_address().unwrap(), pa);
        }

        Ok(())
    }

    #[test]
    fn test_map_out_of_memory() {
        // Only provide enough memory for L0 and L1 tables. L2 allocation for a 4k page should fail.
        let mut harness = TestHarness::new(2);

        let attrs = MapAttributes {
            phys: PhysMemoryRegion::new(PA::from_value(0x8_0000), PAGE_SIZE),
            virt: VirtMemoryRegion::new(VA::from_value(0x1_0000), PAGE_SIZE),
            mem_type: MemoryType::Normal,
            perms: PtePermissions::rw(true),
        };

        let result = map_range(
            harness.inner.root_table,
            attrs,
            &mut harness.create_map_ctx(),
        );

        assert!(matches!(result, Err(KernelError::NoMemory)));
        assert_eq!(harness.inner.allocator.pages_allocated, 2); // L0 and L1 were allocated, failed on L2
    }

    #[test]
    fn test_map_unaligned_regions_should_fail() {
        let mut harness = TestHarness::new(1);

        // Phys region is not page-aligned
        let bad_phys = PhysMemoryRegion::new(PA::from_value(0x8003), PAGE_SIZE);
        let virt = VirtMemoryRegion::new(VA::from_value(0x1_0000), PAGE_SIZE);

        let attrs = MapAttributes {
            phys: bad_phys,
            virt,
            mem_type: MemoryType::Normal,
            perms: PtePermissions::rw(true),
        };

        assert!(matches!(
            map_range(
                harness.inner.root_table,
                attrs,
                &mut harness.create_map_ctx()
            ),
            Err(KernelError::MappingError(MapError::PhysNotAligned))
        ));

        // Virt region is not page-aligned
        let phys = PhysMemoryRegion::new(PA::from_value(0x8_0000), PAGE_SIZE);
        let bad_virt = VirtMemoryRegion::new(VA::from_value(0x1_003), PAGE_SIZE);

        let attrs = MapAttributes {
            phys,
            virt: bad_virt,
            mem_type: MemoryType::Normal,
            perms: PtePermissions::rw(true),
        };

        assert!(matches!(
            map_range(
                harness.inner.root_table,
                attrs,
                &mut harness.create_map_ctx()
            ),
            Err(KernelError::MappingError(MapError::VirtNotAligned))
        ));
    }

    #[test]
    fn test_map_mismatched_region_sizes_should_fail() {
        let mut harness = TestHarness::new(1);

        let phys = PhysMemoryRegion::new(PA::from_value(0x8_0000), PAGE_SIZE);
        let virt = VirtMemoryRegion::new(VA::from_value(0x1_0000), PAGE_SIZE * 2);

        let attrs = MapAttributes {
            phys,
            virt,
            mem_type: MemoryType::Normal,
            perms: PtePermissions::rw(true),
        };

        assert!(matches!(
            map_range(
                harness.inner.root_table,
                attrs,
                &mut harness.create_map_ctx()
            ),
            Err(KernelError::MappingError(MapError::SizeMismatch))
        ));
    }

    #[test]
    fn test_remap_fails() -> Result<()> {
        let mut harness = TestHarness::new(4);

        let pa1 = PhysMemoryRegion::new(PA::from_value(0x10000), PAGE_SIZE);
        let pa2 = PhysMemoryRegion::new(PA::from_value(0x20000), PAGE_SIZE);
        let virt = VirtMemoryRegion::new(VA::from_value(0x50000), PAGE_SIZE);

        // First mapping should succeed.
        map_range(
            harness.inner.root_table,
            MapAttributes {
                phys: pa1,
                virt,
                mem_type: MemoryType::Normal,
                perms: PtePermissions::rw(true),
            },
            &mut harness.create_map_ctx(),
        )?;

        // Attempting to map the same VA again should fail.
        let result = map_range(
            harness.inner.root_table,
            MapAttributes {
                phys: pa2,
                virt,
                mem_type: MemoryType::Normal,
                perms: PtePermissions::rw(true),
            },
            &mut harness.create_map_ctx(),
        );

        assert!(matches!(
            result,
            Err(KernelError::MappingError(MapError::AlreadyMapped))
        ));

        Ok(())
    }

    #[test]
    fn test_map_page_over_block_fails() -> Result<()> {
        let mut harness = TestHarness::new(4);

        let block_size = 1 << 21; // 2MiB
        let block_va = VA::from_value(0x400_0000);

        // Map a 2MiB block.
        let phys_block = PhysMemoryRegion::new(PA::from_value(0x8000_0000), block_size);
        let virt_block = VirtMemoryRegion::new(block_va, block_size);

        map_range(
            harness.inner.root_table,
            MapAttributes {
                phys: phys_block,
                virt: virt_block,
                mem_type: MemoryType::Normal,
                perms: PtePermissions::rw(true),
            },
            &mut harness.create_map_ctx(),
        )?;

        // Now, attempt to map a 4k page *inside* that block's virtual address range.
        let phys_page = PhysMemoryRegion::new(PA::from_value(0x90000), PAGE_SIZE);
        let virt_page = VirtMemoryRegion::new(block_va.add_pages(1), PAGE_SIZE);

        let result = map_range(
            harness.inner.root_table,
            MapAttributes {
                phys: phys_page,
                virt: virt_page,
                mem_type: MemoryType::Normal,
                perms: PtePermissions::rw(true),
            },
            &mut harness.create_map_ctx(),
        );

        // This should fail in `map_at_level` when it finds the L2 block descriptor
        // where it expected an invalid entry or an L3 table descriptor.
        assert!(matches!(
            result,
            Err(KernelError::MappingError(MapError::AlreadyMapped))
        ));

        Ok(())
    }

    #[test]
    fn test_map_block_over_page_fails() -> Result<()> {
        let mut harness = TestHarness::new(4);

        let block_size = 1 << 21; // 2MiB
        let block_va = VA::from_value(0x400_0000);

        // Map a single 4k page at the start of where a 2MiB block would be.
        let phys_page = PhysMemoryRegion::new(PA::from_value(0x90000), PAGE_SIZE);
        let virt_page = VirtMemoryRegion::new(block_va, PAGE_SIZE);

        map_range(
            harness.inner.root_table,
            MapAttributes {
                phys: phys_page,
                virt: virt_page,
                mem_type: MemoryType::Normal,
                perms: PtePermissions::rw(true),
            },
            &mut harness.create_map_ctx(),
        )?;

        // Now, attempt to map a 2MiB block over the top of it.
        let phys_block = PhysMemoryRegion::new(PA::from_value(0x8000_0000), block_size);
        let virt_block = VirtMemoryRegion::new(block_va, block_size);

        let result = map_range(
            harness.inner.root_table,
            MapAttributes {
                phys: phys_block,
                virt: virt_block,
                mem_type: MemoryType::Normal,
                perms: PtePermissions::rw(true),
            },
            &mut harness.create_map_ctx(),
        );

        // This should fail in `try_map_pa` at the L2 level, because it will
        // find a valid table descriptor (pointing to the L3 table) where it
        // expected an invalid entry.
        assert!(matches!(
            result,
            Err(KernelError::MappingError(MapError::AlreadyMapped))
        ));

        Ok(())
    }
}
