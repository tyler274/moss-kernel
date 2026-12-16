//! Slab allocator for small, fixed-size kernel objects.

use crate::PAGE_SIZE;

// Allocations of order 2 (4 pages) from the FA for slabs.
pub(super) const SLAB_FRAME_ALLOC_ORDER: usize = 2;
pub(super) const SLAB_SIZE_BYTES: usize = PAGE_SIZE << SLAB_FRAME_ALLOC_ORDER;
const SLAB_MAX_OBJ_SHIFT: u32 = SLAB_SIZE_BYTES.ilog2() - 1;

pub mod allocator;
pub mod cache;
pub mod heap;
#[allow(clippy::module_inception)]
pub(super) mod slab;

/// Returns the index into the slab/cache list for a given layout.
pub(super) fn alloc_order(layout: core::alloc::Layout) -> Option<usize> {
    // We must take alignemnt into account too.
    let size = core::cmp::max(layout.size(), layout.align());

    let alloc_order = size.next_power_of_two().ilog2() as usize;

    if alloc_order > SLAB_MAX_OBJ_SHIFT as usize {
        return None;
    }

    // Since slabs use a `u16` as the 'next_free' pointer, our minimum order
    // must be 1.
    Some(if alloc_order == 0 { 1 } else { alloc_order })
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use core::alloc::Layout;

    #[kani::proof]
    fn kani_slab_alloc_order_bounds_and_capacity() {
        let size: usize = kani::any();
        kani::assume(size <= SLAB_SIZE_BYTES * 2);

        let align_shift: u32 = kani::any();
        kani::assume(align_shift <= 14);
        let align = 1usize << align_shift;

        let Ok(layout) = Layout::from_size_align(size, align) else {
            return;
        };

        match alloc_order(layout) {
            Some(order) => {
                assert!(order >= 1);
                assert!(order <= SLAB_MAX_OBJ_SHIFT as usize);
                let obj_bytes = 1usize << order;
                assert!(obj_bytes >= size);
                assert!(obj_bytes >= align);
                let capacity = SLAB_SIZE_BYTES >> order;
                assert!(capacity >= 2);
                assert!(capacity <= u16::MAX as usize);
                assert_eq!(capacity * obj_bytes, SLAB_SIZE_BYTES);
            }
            None => {
                let eff = core::cmp::max(size, align);
                assert!(eff > (1usize << SLAB_MAX_OBJ_SHIFT));
            }
        }
    }
}
