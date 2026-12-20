//! Memory allocators.

mod frame;
pub mod phys;
pub mod slab;
pub mod smalloc;

#[cfg(test)]
mod tests {
    use core::alloc::Layout;

    use super::phys::MAX_ORDER;
    use super::slab::cache::PtrCache;
    use super::slab::{SLAB_SIZE_BYTES, alloc_order};
    use crate::PAGE_SIZE;
    use crate::page::PageFrame;
    use crate::region::PhysMemoryRegion;

    #[test]
    fn miri_ptr_cache_lifo_and_saturation_with_valid_provenance() {
        let mut backing = [0u8; 34 * 16];
        let base = backing.as_mut_ptr();
        let mut cache = PtrCache::new();
        assert!(cache.is_empty());
        assert_eq!(cache.alloc(), None);

        for i in 0..32 {
            // SAFETY: `i * 16 < 32 * 16 < 34 * 16 == backing.len()`, staying within `backing`.
            let slot = unsafe { base.add(i * 16) };
            assert!(cache.free(slot).is_ok());
        }
        assert!(cache.is_full());

        // SAFETY: `32 * 16 < 34 * 16 == backing.len()`, staying within `backing`.
        let extra = unsafe { base.add(32 * 16) };
        assert_eq!(cache.free(extra), Err(extra));

        for i in (0..32).rev() {
            // SAFETY: `i * 16 < 32 * 16 < 34 * 16 == backing.len()`, staying within `backing`.
            let expected = unsafe { base.add(i * 16) };
            assert_eq!(cache.alloc(), Some(expected));
        }
        assert!(cache.is_empty());
        assert_eq!(cache.alloc(), None);
    }

    #[test]
    fn miri_slab_alloc_order_and_buddy_split_coalesce_bounds() {
        for size in [1usize, 8, 64, 512, 4096, 8192, 8193, SLAB_SIZE_BYTES] {
            let layout = Layout::from_size_align(size, 1).unwrap();
            let got = alloc_order(layout);
            if size <= (SLAB_SIZE_BYTES >> 1) {
                let shift = got.expect("size fits in slab");
                assert!((1..=13).contains(&shift));
                assert!((1usize << shift) >= size);
                assert!((SLAB_SIZE_BYTES >> shift) >= 2);
            } else {
                assert_eq!(got, None);
            }
        }

        for order in 1..=MAX_ORDER {
            let pfn = PageFrame::from_pfn(4usize << order);
            let buddy = pfn.buddy(order - 1);
            let parent = PhysMemoryRegion::new(pfn.pa(), (1usize << order) * PAGE_SIZE);
            let left = PhysMemoryRegion::new(pfn.pa(), (1usize << (order - 1)) * PAGE_SIZE);
            let right = PhysMemoryRegion::new(buddy.pa(), (1usize << (order - 1)) * PAGE_SIZE);
            assert!(parent.contains(left));
            assert!(parent.contains(right));
            assert!(left.intersection(right).is_none());
            assert_eq!(left.size() + right.size(), parent.size());
        }
    }
}
