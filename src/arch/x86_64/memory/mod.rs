//! x86_64 higher-half virtual memory layout and paging integration.

use libkernel::{
    arch::x86_64::memory::{UPPER_HALF_MIN, is_canonical_va},
    memory::{PAGE_MASK, address::VA},
};

pub mod address_space;
pub mod heap;
pub mod mmu;
pub mod tlb;

/// Direct physical memory map (linear map) base in the canonical higher half.
/// Mirrors Linux's x86_64 `PAGE_OFFSET` (PML4 index 273).
pub const PAGE_OFFSET: usize = 0xffff_8880_0000_0000;

/// MMIO virtual window base in the canonical higher half (PML4 index 402).
pub const MMIO_BASE: VA = VA::from_value(0xffff_c900_0000_0000);

/// Kernel text/data higher-half image base (`-C code-model=kernel`, top 2 GiB).
pub const IMAGE_BASE: VA = VA::from_value(0xffff_ffff_8000_0000);

const _: () = {
    assert!(is_canonical_va(PAGE_OFFSET));
    assert!(is_canonical_va(MMIO_BASE.value()));
    assert!(is_canonical_va(IMAGE_BASE.value()));
    assert!(PAGE_OFFSET >= UPPER_HALF_MIN);
    assert!(MMIO_BASE.value() > PAGE_OFFSET);
    assert!(IMAGE_BASE.value() > MMIO_BASE.value());
    assert!(PAGE_OFFSET & PAGE_MASK == 0);
    assert!(MMIO_BASE.value() & PAGE_MASK == 0);
    assert!(IMAGE_BASE.value() & PAGE_MASK == 0);
};
