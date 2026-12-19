use core::{
    arch::asm,
    sync::atomic::{AtomicUsize, Ordering},
};

use libkernel::memory::address::{PA, VA};

pub mod address_space;
pub mod fault;
pub mod fixmap;
pub mod heap;
pub mod mmu;
pub mod tlb;
pub mod uaccess;

pub const PAGE_OFFSET: usize = 0xffff_0000_0000_0000;
/// Upper bound (exclusive) of the 48-bit TTBR0 user virtual address space (`T0SZ = 16`).
pub const USER_VA_LIMIT: usize = 0x0001_0000_0000_0000;
pub const IMAGE_BASE: VA = VA::from_value(0xffff_8000_0000_0000);
pub const FIXMAP_BASE: VA = VA::from_value(0xffff_9000_0000_0000);
pub const MMIO_BASE: VA = VA::from_value(0xffff_d000_0000_0000);
pub const EXCEPTION_BASE: VA = VA::from_value(0xffff_e000_0000_0000);

const BOGUS_START: PA = PA::from_value(usize::MAX);
static KIMAGE_START: AtomicUsize = AtomicUsize::new(BOGUS_START.value());

#[macro_export]
macro_rules! ksym_pa {
    ($sym:expr) => {{
        let v = libkernel::memory::address::VA::from_value((&raw const $sym).addr());
        $crate::arch::arm64::memory::translate_kernel_va(v)
    }};
}

#[macro_export]
macro_rules! kfunc_pa {
    ($sym:expr) => {{
        let v = libkernel::memory::address::VA::from_value($sym as usize);
        $crate::arch::arm64::memory::translate_kernel_va(v)
    }};
}

pub fn set_kimage_start(pa: PA) {
    if KIMAGE_START
        .compare_exchange(
            BOGUS_START.value(),
            pa.value(),
            Ordering::Release,
            Ordering::Relaxed,
        )
        .is_err()
    {
        panic!("Attempted to change RAM_START, once set");
    }
}

pub fn get_kimage_start() -> PA {
    let raw = KIMAGE_START.load(Ordering::Acquire);
    if raw == BOGUS_START.value() {
        panic!("attempted to access RAM_START before being set");
    }

    PA::from_value(raw)
}

pub fn translate_kernel_va(addr: VA) -> PA {
    let mut v = addr.value();

    v -= IMAGE_BASE.value();

    PA::from_value(v + get_kimage_start().value())
}

pub fn flush_to_ram<T>(x: *const T) {
    let mut stride: usize = 0;

    // Calc  cache line stride.
    unsafe { asm!("mrs {0}, ctr_el0", out(reg) stride, options(nostack, nomem)) };
    stride = (1 << ((stride >> 16) & 0xf)) * 4;

    let end = unsafe { x.byte_add(size_of::<T>()) } as usize;
    let mut addr = (x as usize) & !(stride - 1); // align down

    while addr < end {
        // Clear the cache line for the given VA.
        unsafe {
            asm!("dc cvac, {0}", in(reg) addr, options(nostack));

            addr += stride;
        }
    }

    // Ensure the cache maintaince op has finished.
    unsafe { asm!("dsb ish", options(nostack)) };
}
