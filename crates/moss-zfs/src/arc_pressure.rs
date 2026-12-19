//! Pure-safe `#![no_std]` ARC pressure adapter for cooperative watermark reclaim.
//!
//! Wraps [`ZfsArc`] to expose clean/pinned/floor residency snapshots and apply bounded
//! `shrink_clean(target_pages)` directives without introducing cross-crate dependencies
//! or modifying kernel driver entrypoints.

use crate::concurrent::ZfsArc;
use crate::error::ZfsError;

/// Point-in-time ARC memory-pressure snapshot in page units.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ArcPressureSnapshot {
    /// Configured maximum ARC capacity in pages.
    pub capacity_pages: usize,
    /// Total currently resident ARC pages.
    pub resident_pages: usize,
    /// Currently pinned ARC pages (ineligible for reclaim).
    pub pinned_pages: usize,
    /// Unpinned resident ARC pages eligible for clean eviction.
    pub clean_pages: usize,
    /// Protected minimum ARC page floor (`arc_min_pages`).
    pub floor_pages: usize,
}

impl ArcPressureSnapshot {
    /// Pages safely reclaimable right now without breaching `floor_pages` or evicting pinned slots.
    #[must_use]
    pub const fn reclaimable_pages(&self) -> usize {
        let above_floor = self.resident_pages.saturating_sub(self.floor_pages);
        if above_floor < self.clean_pages {
            above_floor
        } else {
            self.clean_pages
        }
    }
}

/// Pure-safe adapter translating cooperative watermark page budgets into bounded [`ZfsArc`] evictions.
#[derive(Debug)]
pub struct ArcPressureAdapter<'a> {
    arc: &'a ZfsArc,
    min_pages: usize,
    pages_per_slot: usize,
}

impl<'a> ArcPressureAdapter<'a> {
    /// Construct an adapter with a `1 page == 1 ARC slot` mapping and protected `min_pages` floor.
    #[must_use]
    pub const fn new(arc: &'a ZfsArc, min_pages: usize) -> Self {
        Self {
            arc,
            min_pages,
            pages_per_slot: 1,
        }
    }

    /// Construct an adapter where each [`ZfsArc`] slot represents `pages_per_slot >= 1` pages.
    pub const fn with_pages_per_slot(
        arc: &'a ZfsArc,
        min_pages: usize,
        pages_per_slot: usize,
    ) -> Result<Self, ZfsError> {
        if pages_per_slot == 0 {
            return Err(ZfsError::InvalidConcurrencyState(
                "ArcPressureAdapter pages_per_slot must be non-zero",
            ));
        }
        Ok(Self {
            arc,
            min_pages,
            pages_per_slot,
        })
    }

    /// Configured protected ARC floor in pages.
    #[must_use]
    pub const fn min_pages(&self) -> usize {
        self.min_pages
    }

    /// Update the protected ARC floor in pages.
    pub const fn set_min_pages(&mut self, min_pages: usize) {
        self.min_pages = min_pages;
    }

    /// Configured page weight of each [`ZfsArc`] slot.
    #[must_use]
    pub const fn pages_per_slot(&self) -> usize {
        self.pages_per_slot
    }

    /// Capture a consistent [`ArcPressureSnapshot`] from the underlying [`ZfsArc`].
    #[must_use]
    pub fn snapshot(&self) -> ArcPressureSnapshot {
        let (resident_slots, pinned_slots, clean_slots) = self.arc.pressure_counts();
        ArcPressureSnapshot {
            capacity_pages: self.arc.capacity().saturating_mul(self.pages_per_slot),
            resident_pages: resident_slots.saturating_mul(self.pages_per_slot),
            pinned_pages: pinned_slots.saturating_mul(self.pages_per_slot),
            clean_pages: clean_slots.saturating_mul(self.pages_per_slot),
            floor_pages: self.min_pages,
        }
    }

    /// Evict up to `target_pages` clean/unpinned ARC pages while strictly obeying `min_pages`.
    ///
    /// Returns the exact number of reclaimed pages (`<= target_pages` when `target_pages` is a
    /// multiple of `pages_per_slot`, and never more than `target_pages`).
    #[must_use]
    pub fn shrink_clean(&self, target_pages: usize) -> usize {
        if target_pages == 0 {
            return 0;
        }
        let max_slots = target_pages / self.pages_per_slot;
        if max_slots == 0 {
            return 0;
        }
        let min_slots = self.min_pages.div_ceil(self.pages_per_slot);
        let evicted_slots = self.arc.shrink_unpinned_above(max_slots, min_slots);
        evicted_slots.saturating_mul(self.pages_per_slot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_and_shrink_clean_respect_floor_and_pins() {
        let arc = ZfsArc::new(8).expect("valid arc");
        // Insert 6 entries: pin keys 0 and 1 (hot metadata), leave keys 2..6 unpinned (clean).
        let (_o0, g0) = arc.insert_miss_and_pin(0, 100).expect("insert 0");
        let (_o1, g1) = arc.insert_miss_and_pin(1, 101).expect("insert 1");
        for k in 2u64..6 {
            let (_o, g) = arc.insert_miss_and_pin(k, 100 + k).expect("insert clean");
            drop(g);
        }

        let adapter = ArcPressureAdapter::new(&arc, 3);
        let snap = adapter.snapshot();
        assert_eq!(snap.capacity_pages, 8);
        assert_eq!(snap.resident_pages, 6);
        assert_eq!(snap.pinned_pages, 2);
        assert_eq!(snap.clean_pages, 4);
        assert_eq!(snap.floor_pages, 3);
        assert_eq!(snap.reclaimable_pages(), 3); // 6 - 3 = 3 <= 4 clean

        // Request shrinking 10 pages -> strictly clamped at floor (3 resident remain).
        let reclaimed = adapter.shrink_clean(10);
        assert_eq!(reclaimed, 3);

        let after = adapter.snapshot();
        assert_eq!(after.resident_pages, 3);
        assert_eq!(after.pinned_pages, 2);
        assert_eq!(after.clean_pages, 1);
        assert_eq!(after.reclaimable_pages(), 0);

        // Further shrink requests while at floor are no-ops.
        assert_eq!(adapter.shrink_clean(4), 0);

        // Pinned keys remain intact.
        drop((g0, g1));
        assert!(arc.lookup_and_pin(0).is_some());
        assert!(arc.lookup_and_pin(1).is_some());
    }

    #[test]
    fn pages_per_slot_scaling_and_zero_rejection() {
        let arc = ZfsArc::new(4).expect("valid arc");
        assert!(ArcPressureAdapter::with_pages_per_slot(&arc, 0, 0).is_err());

        for k in 0u64..4 {
            let (_o, g) = arc.insert_miss_and_pin(k, k).expect("insert");
            drop(g);
        }

        // 4 pages per slot => 16 total pages, floor 6 pages => min_slots = ceil(6/4) = 2.
        let adapter = ArcPressureAdapter::with_pages_per_slot(&arc, 6, 4).expect("valid");
        assert_eq!(adapter.shrink_clean(3), 0); // smaller than one slot
        let reclaimed = adapter.shrink_clean(16);
        assert_eq!(reclaimed, 8); // 2 slots evicted, 2 slots (8 pages >= 6 floor) retained
        let snap = adapter.snapshot();
        assert_eq!(snap.resident_pages, 8);
        assert!(snap.resident_pages >= snap.floor_pages);
    }
}
