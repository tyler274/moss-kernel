//! Stateful `proptest` model of the buddy frame allocator (`M7.5a`).
//!
//! Random alloc/free/clone sequences are checked for: no overlapping live
//! blocks, natural alignment, page conservation (`free + live == total`) and
//! full coalescing once everything is released.

use super::{MAX_ORDER, PageAllocation, tests::TestFixture};
use crate::PAGE_SIZE;
use libkernel_core::test::MockCpuOps;
use proptest::prelude::*;
use std::collections::BTreeMap;

const POOL_BYTES: usize = 2 << (MAX_ORDER + 12);

#[derive(Clone, Debug)]
enum Op {
    Alloc(u8),
    Free(usize),
    Dup(usize),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        5 => (0u8..=(MAX_ORDER as u8)).prop_map(Op::Alloc),
        5 => (0u8..4).prop_map(Op::Alloc),
        4 => any::<usize>().prop_map(Op::Free),
        1 => any::<usize>().prop_map(Op::Dup),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn buddy_allocator_conserves_pages_and_never_overlaps(ops in proptest::collection::vec(op(), 0..80)) {
        let fixture = TestFixture::new(&[(0, POOL_BYTES)], &[]);
        let alloc = &fixture.allocator;
        let initial_free = alloc.free_pages();
        let snapshot = || -> Vec<usize> {
            let inner = alloc.inner.lock_save_irq();
            (0..=MAX_ORDER).map(|o| inner.free_lists[o].iter().count()).collect()
        };
        let initial_lists = snapshot();
        let mut live: Vec<(PageAllocation<'_, MockCpuOps>, usize)> = Vec::new();

        for op in ops {
            match op {
                Op::Alloc(order) => match alloc.alloc_frames(order) {
                    Ok(a) => {
                        let start = a.region().start_address().value();
                        let pages = 1usize << order;
                        prop_assert_eq!(a.region().size(), pages * PAGE_SIZE);
                        prop_assert_eq!(start % (pages * PAGE_SIZE), 0, "block not naturally aligned");
                        live.push((a, pages));
                    }
                    Err(_) => {
                        // Failure is only legal when no free block of that order exists:
                        // a conservative sufficient check is that free pages < request
                        // or the pool is fragmented; never when everything is free.
                        prop_assert!(!live.is_empty() || (1usize << order) > initial_free);
                    }
                },
                Op::Free(i) if !live.is_empty() => {
                    let idx = i % live.len();
                    live.swap_remove(idx);
                }
                Op::Dup(i) if !live.is_empty() => {
                    let idx = i % live.len();
                    let (a, pages) = &live[idx];
                    live.push((a.clone(), *pages));
                }
                _ => {}
            }

            // Distinct physical blocks (clones share one block) must not overlap and
            // together account for exactly the missing free pages.
            let mut blocks: BTreeMap<usize, usize> = BTreeMap::new();
            for (a, pages) in &live {
                blocks.insert(a.region().start_address().value(), *pages);
            }
            let mut prev_end = 0usize;
            let mut live_pages = 0usize;
            for (&start, &pages) in &blocks {
                prop_assert!(start >= prev_end, "overlapping live allocations");
                prev_end = start + pages * PAGE_SIZE;
                live_pages += pages;
            }
            prop_assert_eq!(alloc.free_pages() + live_pages, initial_free);
        }

        live.clear();
        prop_assert_eq!(alloc.free_pages(), initial_free);
        // Full coalescing: every free list is back to its initial shape.
        prop_assert_eq!(snapshot(), initial_lists);
    }
}
