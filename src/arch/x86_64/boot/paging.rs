//! x86_64 early physical allocator (`smalloc`) and higher-half 4-level paging
//! bring-up using `libkernel::arch::x86_64::memory`.

use libkernel::{
    arch::x86_64::memory::{
        pg_descriptors::MemoryType,
        pg_tables::{MapAttributes, PML4Table, map_range},
    },
    error::{KernelError, Result},
    memory::{
        PAGE_SIZE,
        address::{IdentityTranslator, PA, TPA, VA},
        paging::{
            NullTlbInvalidator, PageAllocator, PageTableMapper, PagingContext, PgTable,
            PgTableArray, permissions::PtePermissions,
        },
        region::{PhysMemoryRegion, VirtMemoryRegion},
    },
};

use crate::{
    arch::x86_64::{
        memory::{IMAGE_BASE, mmu::setup_kern_addr_space, tlb::write_cr3},
        serial,
    },
    memory::{INITAL_ALLOCATOR, PageOffsetTranslator},
};

use super::pvh::{HVM_MEMMAP_TYPE_RAM, PvhBootInfo};

/// Legacy low physical memory floor reserved below the kernel load address (1 MiB).
const LOW_MEM_RESERVE_END: usize = 0x0010_0000;

unsafe extern "C" {
    static __boot_start: u8;
    static __text_start: u8;
    static __text_end: u8;
    static __rodata_start: u8;
    static __rodata_end: u8;
    static __data_start: u8;
    static __image_end: u8;
    static __init_pages_start: u8;
    static __init_pages_end: u8;
}

/// Converts a higher-half kernel image symbol address to its physical address.
#[inline]
fn kernel_va_to_pa(va: usize) -> PA {
    PA::from_value(va - IMAGE_BASE.value())
}

/// Bump allocator carving bootstrap page tables from the linker-reserved
/// `__init_pages_start..__init_pages_end` pool in `.bss`.
struct StaticPageAllocator {
    next_pa: usize,
    end_pa: usize,
}

impl StaticPageAllocator {
    fn from_linker_pool() -> Self {
        let start_va = (&raw const __init_pages_start).addr();
        let end_va = (&raw const __init_pages_end).addr();
        Self {
            next_pa: kernel_va_to_pa(start_va).value(),
            end_pa: kernel_va_to_pa(end_va).value(),
        }
    }
}

impl PageAllocator for StaticPageAllocator {
    fn allocate_page_table<T: PgTable>(&mut self) -> Result<TPA<PgTableArray<T>>> {
        if self.next_pa + PAGE_SIZE > self.end_pa {
            return Err(KernelError::NoMemory);
        }
        let pa = self.next_pa;
        self.next_pa += PAGE_SIZE;
        // Zero via the active higher-half image mapping before handing out.
        let va = (pa + IMAGE_BASE.value()) as *mut u8;
        unsafe { core::ptr::write_bytes(va, 0, PAGE_SIZE) };
        Ok(TPA::from_value(pa))
    }
}

/// Page-table mapper using the active early 1 GiB identity mapping while
/// constructing the permanent higher-half kernel PML4.
struct IdentityPgTableMapper;

impl PageTableMapper for IdentityPgTableMapper {
    unsafe fn with_page_table<T: PgTable, R>(
        &mut self,
        pa: TPA<PgTableArray<T>>,
        f: impl FnOnce(*mut PgTableArray<T>) -> R,
    ) -> Result<R> {
        Ok(f(pa.to_va::<IdentityTranslator>().as_ptr_mut()))
    }
}

/// Summary of early physical memory discovered from PVH `memmap`.
pub struct MemorySetupSummary {
    pub ram_regions: usize,
    pub total_ram_bytes: usize,
    pub kernel_pml4: TPA<PgTableArray<PML4Table>>,
}

/// Initializes `INITAL_ALLOCATOR` (`Smalloc`) from the PVH memory map, constructs
/// a fresh W^X higher-half + `PAGE_OFFSET` 4-level page-table hierarchy via
/// `libkernel::arch::x86_64::memory::pg_tables::map_range`, switches `CR3` onto it
/// (unmapping low identity memory), and registers `KERN_ADDR_SPC`.
///
/// # Safety
/// Must be called once during early single-core BSP boot while `[0, 1 GiB)` is
/// identity-mapped.
pub unsafe fn setup_memory_and_paging(pvh: &PvhBootInfo) -> Result<MemorySetupSummary> {
    let image_phys_start = PA::from_value((&raw const __boot_start).addr());
    let image_phys_end = kernel_va_to_pa((&raw const __image_end).addr());

    let mut ram_regions = 0usize;
    let mut total_ram_bytes = 0usize;

    {
        let mut alloc_guard = INITAL_ALLOCATOR.lock_save_irq();
        let alloc = alloc_guard.as_mut().ok_or(KernelError::NoMemory)?;

        for entry in pvh.memmap_entries() {
            if entry.entry_type != HVM_MEMMAP_TYPE_RAM || entry.size == 0 {
                continue;
            }
            let raw_start = entry.addr as usize;
            let Some(raw_end) = raw_start.checked_add(entry.size as usize) else {
                continue;
            };
            // Keep physical memory >= 1 MiB page-aligned for clean buddy/linear management.
            let start = raw_start
                .max(LOW_MEM_RESERVE_END)
                .next_multiple_of(PAGE_SIZE);
            let end = raw_end & !(PAGE_SIZE - 1);
            if end <= start {
                continue;
            }
            let size = end - start;
            alloc.add_memory(PhysMemoryRegion::new(PA::from_value(start), size))?;
            ram_regions += 1;
            total_ram_bytes += size;
        }

        if alloc.base_ram_base_address().is_none() {
            return Err(KernelError::NoMemory);
        }

        // Reserve the entire kernel physical footprint (boot stub + higher-half image + bss/init_pages/stack).
        alloc.add_reservation(PhysMemoryRegion::from_start_end_address(
            image_phys_start,
            image_phys_end,
        ))?;

        // Reserve PVH metadata pages if any reside above 1 MiB.
        for &(pa, len) in &[
            (pvh.start_info_paddr, PAGE_SIZE),
            (pvh.memmap_paddr, PAGE_SIZE),
            (pvh.cmdline_paddr, pvh.cmdline_bytes_len().max(1)),
        ] {
            if pa >= LOW_MEM_RESERVE_END {
                let start = pa & !(PAGE_SIZE - 1);
                let end = (pa + len).next_multiple_of(PAGE_SIZE);
                let _ = alloc
                    .add_reservation(PhysMemoryRegion::new(PA::from_value(start), end - start));
            }
        }
    }

    // Build the permanent higher-half kernel PML4 (without low identity map PML4[0]).
    let mut pg_alloc = StaticPageAllocator::from_linker_pool();
    let kernel_pml4 = pg_alloc.allocate_page_table::<PML4Table>()?;

    let mut mapper = IdentityPgTableMapper;
    let mut ctx = PagingContext {
        allocator: &mut pg_alloc,
        mapper: &mut mapper,
        invalidator: &NullTlbInvalidator {},
    };

    // 1a. Map low physical memory [0, 1 MiB) at `PAGE_OFFSET` so the BSP can
    //     stage the 16-bit SMP AP SIPI trampoline (0x8000) after CR3 switches,
    //     without exposing low memory to `smalloc`/buddy page allocation.
    let low_mem_region = PhysMemoryRegion::new(PA::from_value(0), LOW_MEM_RESERVE_END);
    map_range(
        kernel_pml4,
        MapAttributes {
            phys: low_mem_region,
            virt: low_mem_region.map_via::<PageOffsetTranslator>(),
            mem_type: MemoryType::WB,
            perms: PtePermissions::rw(false),
        },
        &mut ctx,
    )?;

    // 1b. Linear physical map at `PAGE_OFFSET` for all usable RAM regions.
    {
        let alloc_guard = INITAL_ALLOCATOR.lock_save_irq();
        let alloc = alloc_guard.as_ref().ok_or(KernelError::NoMemory)?;
        for mem_region in alloc.get_memory_list().iter() {
            map_range(
                kernel_pml4,
                MapAttributes {
                    phys: mem_region,
                    virt: mem_region.map_via::<PageOffsetTranslator>(),
                    mem_type: MemoryType::WB,
                    perms: PtePermissions::rw(false),
                },
                &mut ctx,
            )?;
        }
    }

    // 2. Higher-half W^X kernel image mappings.
    let text_start = (&raw const __text_start).addr();
    let text_end = (&raw const __text_end).addr();
    let rodata_start = (&raw const __rodata_start).addr();
    let rodata_end = (&raw const __rodata_end).addr();
    let data_start = (&raw const __data_start).addr();
    let image_end = (&raw const __image_end).addr();

    for (label, va_start, va_end, perms) in [
        (".text", text_start, text_end, PtePermissions::rx(false)),
        (
            ".rodata",
            rodata_start,
            rodata_end,
            PtePermissions::ro(false),
        ),
        (
            ".data+.bss",
            data_start,
            image_end,
            PtePermissions::rw(false),
        ),
    ] {
        if va_end > va_start {
            let size = va_end - va_start;
            map_range(
                kernel_pml4,
                MapAttributes {
                    phys: PhysMemoryRegion::new(kernel_va_to_pa(va_start), size),
                    virt: VirtMemoryRegion::new(VA::from_value(va_start), size),
                    mem_type: MemoryType::WB,
                    perms,
                },
                &mut ctx,
            )?;
            serial::write_fmt(format_args!(
                "[moss-x86_64] mapped {label:<10} VA=0x{va_start:016x}..0x{va_end:016x} PA=0x{:08x} ({size} bytes)\n",
                kernel_va_to_pa(va_start).value()
            ));
        }
    }

    // 3. Switch CR3 onto the new libkernel-constructed PML4, unmapping PML4[0] identity pages.
    unsafe { write_cr3(kernel_pml4.value()) };
    setup_kern_addr_space(kernel_pml4)?;

    Ok(MemorySetupSummary {
        ram_regions,
        total_ram_bytes,
        kernel_pml4,
    })
}
