use crate::arch::arm64::fdt::MAX_FDT_SZ;
use crate::arch::arm64::memory::{
    mmu::{page_mapper::PageOffsetPgTableMapper, smalloc_page_allocator::SmallocPageAlloc},
    set_kimage_start,
};
use crate::drivers::fdt_prober::read_validated_fdt_bytes;
use crate::memory::INITAL_ALLOCATOR;
use core::sync::atomic::{AtomicUsize, Ordering};
use libkernel::{
    arch::arm64::memory::{
        pg_descriptors::MemoryType,
        pg_tables::{L0Table, MapAttributes, map_range},
    },
    error::{KernelError, Result},
    memory::{
        PAGE_SIZE,
        address::{PA, TPA, VA},
        paging::{NullTlbInvalidator, PagingContext, PgTableArray, permissions::PtePermissions},
        region::{PhysMemoryRegion, VirtMemoryRegion},
    },
};
use log::info;

const KERNEL_STACK_SHIFT: usize = 15; // 32KiB.
const KERNEL_STACK_SZ: usize = 1 << KERNEL_STACK_SHIFT;
pub const KERNEL_STACK_PG_ORDER: usize = (KERNEL_STACK_SZ / PAGE_SIZE).ilog2() as usize;

pub const KERNEL_STACK_AREA: VirtMemoryRegion = VirtMemoryRegion::from_start_end_address(
    VA::from_value(0xffff_b800_0000_0000),
    VA::from_value(0xffff_c000_0000_0000),
);

pub fn setup_allocator(dtb_ptr: TPA<u8>, image_start: PA, image_end: PA) -> Result<()> {
    // SAFETY: Early arm64 boot maps the immutable DTB at `dtb_ptr`.
    let fdt_bytes = unsafe { read_validated_fdt_bytes(dtb_ptr.as_ptr(), MAX_FDT_SZ)? };
    let validated_fdt =
        moss_fw_tables::fdt::Fdt::parse(fdt_bytes).map_err(|_| KernelError::InvalidValue)?;
    let dt = fdt_parser::Fdt::from_bytes(fdt_bytes).map_err(|_| KernelError::InvalidValue)?;

    let mut alloc = INITAL_ALLOCATOR.lock_save_irq();
    let alloc = alloc.as_mut().unwrap();

    dt.memory().try_for_each(|mem| -> Result<()> {
        mem.regions().try_for_each(|region| -> Result<()> {
            let start_addr = PA::from_value(region.address.addr());

            info!(
                "Adding memory region from FDT {start_addr} (0x{:x} bytes)",
                region.size
            );

            alloc.add_memory(PhysMemoryRegion::new(start_addr, region.size))?;

            Ok(())
        })
    })?;

    // If we couldn't find any memory regions, we cannot continue.
    if alloc.base_ram_base_address().is_none() {
        return Err(KernelError::NoMemory);
    }

    for res in validated_fdt.reserve_entries() {
        let res = res.map_err(|_| KernelError::InvalidValue)?;
        let start_addr = PA::from_value(res.address as usize);

        info!(
            "Adding reservation from FDT {start_addr} (0x{:x} bytes)",
            res.size
        );

        alloc.add_reservation(PhysMemoryRegion::new(start_addr, res.size as usize))?;
    }

    // Reserve the kernel address.
    info!("Reserving kernel text {image_start} - {image_end}");
    alloc.add_reservation(PhysMemoryRegion::from_start_end_address(
        image_start,
        image_end,
    ))?;

    // Reserve the DTB.
    info!("Reserving FDT {dtb_ptr} (0x{:04x} bytes)", dt.total_size());
    alloc.add_reservation(PhysMemoryRegion::new(dtb_ptr.to_untyped(), dt.total_size()))?;

    // Reserve the initrd.
    if let Some(chosen) = dt.find_nodes("/chosen").next()
        && let Some(start_addr) = chosen
            .find_property("linux,initrd-start")
            .map(|prop| prop.u64())
        && let Some(end_addr) = chosen
            .find_property("linux,initrd-end")
            .map(|prop| prop.u64())
    {
        info!("Reserving initrd 0x{start_addr:X} - 0x{end_addr:X}");
        alloc.add_reservation(PhysMemoryRegion::from_start_end_address(
            PA::from_value(start_addr as _),
            PA::from_value(end_addr as _),
        ))?;
    }

    set_kimage_start(image_start);

    Ok(())
}

pub fn allocate_kstack_region() -> VirtMemoryRegion {
    // Start allocating stacks at the second valid stack slot in
    // `KERNEL_STACK_AREA`. This ensures that the faulting address of a stack
    // overflow on the first allocated stack would still lie within
    // `KERNEL_STACK_AREA`.
    // Add a guard region between allocations, ensuring that the
    // `KERNEL_STACK_SHIFT` bit is set between stacks so stack overflows can be detected.
    static CURRENT_VA: AtomicUsize = AtomicUsize::new(
        KERNEL_STACK_AREA
            .start_address()
            .add_bytes(KERNEL_STACK_SZ * 2)
            .value(),
    );

    let start = CURRENT_VA.fetch_add(KERNEL_STACK_SZ * 2, Ordering::Relaxed);
    VirtMemoryRegion::new(VA::from_value(start), KERNEL_STACK_SZ)
}

// Returns the address that should be loaded into the SP.
pub fn setup_stack_and_heap(pgtbl_base: TPA<PgTableArray<L0Table>>) -> Result<VA> {
    let mut alloc = INITAL_ALLOCATOR.lock_save_irq();
    let alloc = alloc.as_mut().unwrap();

    // allocate the stack.
    let stack = alloc.alloc(KERNEL_STACK_SZ, PAGE_SIZE)?;
    let stack_phys_region = PhysMemoryRegion::new(stack, KERNEL_STACK_SZ);
    let stack_virt_region = allocate_kstack_region();

    let mut pg_alloc = SmallocPageAlloc::new(alloc);
    // Boot is single-core and this address space is not yet live to any
    // page-table walker; see PagingContext::invalidator.
    let mut ctx = PagingContext {
        allocator: &mut pg_alloc,
        mapper: &mut PageOffsetPgTableMapper {},
        invalidator: &NullTlbInvalidator {},
    };

    // Map the stack.
    map_range(
        pgtbl_base,
        MapAttributes {
            phys: stack_phys_region,
            virt: stack_virt_region,
            mem_type: MemoryType::Normal,
            perms: PtePermissions::rw(false),
        },
        &mut ctx,
    )?;

    Ok(stack_virt_region.end_address())
}
