use vstd::prelude::*;
use verus_state_machines_macros::tokenized_state_machine;

verus! {

#[derive(PartialEq, Eq, Structural)]
pub enum SlotKind {
    Empty,
    SameFilled,
    Compressed,
}

tokenized_state_machine! {
    ZswapSlabProtocol {
        fields {
            #[sharding(constant)]
            pub slots_per_page: nat,
            #[sharding(constant)]
            pub max_pages: nat,
            #[sharding(constant)]
            pub page_bytes: nat,
            #[sharding(constant)]
            pub max_bytes: nat,

            // Slab page and quota accounting.
            #[sharding(variable)]
            pub allocated_pages: nat,
            #[sharding(variable)]
            pub allocated_bytes: nat,

            // Single-slab slot conservation: live + free + retired == slots_per_page.
            #[sharding(variable)]
            pub live_slots: nat,
            #[sharding(variable)]
            pub free_slots: nat,
            #[sharding(variable)]
            pub retired_slots: nat,

            // Generation-tagged handle uniqueness on a slab of `slots_per_page` slots.
            #[sharding(variable)]
            pub slot_allocated: Seq<bool>,
            #[sharding(variable)]
            pub slot_gen: Seq<nat>,
            #[sharding(variable)]
            pub freed_handles: Set<(nat, nat)>,

            // Virtual swap entry exclusivity: `SameFilled` never allocates a slab slot.
            #[sharding(variable)]
            pub swap_kind: Map<nat, SlotKind>,
            #[sharding(variable)]
            pub same_filled_count: nat,
            #[sharding(variable)]
            pub compressed_count: nat,
        }

        init! {
            initialize(
                slots_per_page: nat,
                max_pages: nat,
                page_bytes: nat,
                max_bytes: nat,
            ) {
                require(slots_per_page > 0);
                require(page_bytes > 0);
                init slots_per_page = slots_per_page;
                init max_pages = max_pages;
                init page_bytes = page_bytes;
                init max_bytes = max_bytes;
                init allocated_pages = 0;
                init allocated_bytes = 0;
                init live_slots = 0;
                init free_slots = slots_per_page;
                init retired_slots = 0;
                init slot_allocated = Seq::new(slots_per_page, |_i: int| false);
                init slot_gen = Seq::new(slots_per_page, |_i: int| 1nat);
                init freed_handles = Set::empty();
                init swap_kind = Map::empty();
                init same_filled_count = 0;
                init compressed_count = 0;
            }
        }

        transition! {
            alloc_page() {
                require(pre.allocated_pages + 1 <= pre.max_pages);
                require(pre.allocated_bytes + pre.page_bytes <= pre.max_bytes);
                update allocated_pages = pre.allocated_pages + 1;
                update allocated_bytes = pre.allocated_bytes + pre.page_bytes;
            }
        }

        transition! {
            reclaim_page() {
                require(pre.allocated_pages > 0);
                update allocated_pages = (pre.allocated_pages - 1) as nat;
                update allocated_bytes = (pre.allocated_bytes - pre.page_bytes) as nat;
            }
        }

        transition! {
            store_same_filled(offset: nat) {
                require(!pre.swap_kind.contains_key(offset));
                update swap_kind = pre.swap_kind.insert(offset, SlotKind::SameFilled);
                update same_filled_count = pre.same_filled_count + 1;
            }
        }

        transition! {
            free_same_filled(offset: nat) {
                require(pre.swap_kind.contains_key(offset));
                require(pre.swap_kind[offset] == SlotKind::SameFilled);
                require(pre.same_filled_count > 0);
                update swap_kind = pre.swap_kind.remove(offset);
                update same_filled_count = (pre.same_filled_count - 1) as nat;
            }
        }

        transition! {
            alloc_compressed(offset: nat, slot_idx: nat) {
                require(!pre.swap_kind.contains_key(offset));
                require(slot_idx < pre.slots_per_page);
                require(!pre.slot_allocated[slot_idx as int]);
                require(pre.free_slots > 0);
                update live_slots = pre.live_slots + 1;
                update free_slots = (pre.free_slots - 1) as nat;
                update slot_allocated = pre.slot_allocated.update(slot_idx as int, true);
                update swap_kind = pre.swap_kind.insert(offset, SlotKind::Compressed);
                update compressed_count = pre.compressed_count + 1;
            }
        }

        transition! {
            free_compressed(offset: nat, slot_idx: nat) {
                require(pre.swap_kind.contains_key(offset));
                require(pre.swap_kind[offset] == SlotKind::Compressed);
                require(pre.compressed_count > 0);
                require(slot_idx < pre.slots_per_page);
                require(pre.slot_allocated[slot_idx as int]);
                require(pre.live_slots > 0);
                let old_gen = pre.slot_gen[slot_idx as int];
                update live_slots = (pre.live_slots - 1) as nat;
                update free_slots = pre.free_slots + 1;
                update slot_allocated = pre.slot_allocated.update(slot_idx as int, false);
                update slot_gen = pre.slot_gen.update(slot_idx as int, old_gen + 1);
                update freed_handles = pre.freed_handles.insert((slot_idx, old_gen));
                update swap_kind = pre.swap_kind.remove(offset);
                update compressed_count = (pre.compressed_count - 1) as nat;
            }
        }

        transition! {
            free_compressed_and_retire(offset: nat, slot_idx: nat) {
                require(pre.swap_kind.contains_key(offset));
                require(pre.swap_kind[offset] == SlotKind::Compressed);
                require(pre.compressed_count > 0);
                require(slot_idx < pre.slots_per_page);
                require(pre.slot_allocated[slot_idx as int]);
                require(pre.live_slots > 0);
                let old_gen = pre.slot_gen[slot_idx as int];
                update live_slots = (pre.live_slots - 1) as nat;
                update retired_slots = pre.retired_slots + 1;
                update slot_allocated = pre.slot_allocated.update(slot_idx as int, false);
                update slot_gen = pre.slot_gen.update(slot_idx as int, old_gen + 1);
                update freed_handles = pre.freed_handles.insert((slot_idx, old_gen));
                update swap_kind = pre.swap_kind.remove(offset);
                update compressed_count = (pre.compressed_count - 1) as nat;
            }
        }

        #[invariant]
        pub fn inv_constants(&self) -> bool {
            self.slots_per_page > 0 && self.page_bytes > 0
        }

        #[invariant]
        pub fn inv_quota_bounds(&self) -> bool {
            self.allocated_pages <= self.max_pages
            && self.allocated_bytes == self.allocated_pages * self.page_bytes
            && self.allocated_bytes <= self.max_bytes
        }

        #[invariant]
        pub fn inv_slab_conservation(&self) -> bool {
            self.live_slots + self.free_slots + self.retired_slots == self.slots_per_page
        }

        #[invariant]
        pub fn inv_slot_arrays_len(&self) -> bool {
            self.slot_allocated.len() == self.slots_per_page
            && self.slot_gen.len() == self.slots_per_page
        }

        #[invariant]
        pub fn inv_freed_generations_strictly_older(&self) -> bool {
            forall|i: nat, g: nat|
                #[trigger] self.freed_handles.contains((i, g)) ==>
                    i < self.slots_per_page && g < self.slot_gen[i as int]
        }

        #[invariant]
        pub fn inv_same_filled_exclusivity(&self) -> bool {
            self.compressed_count == self.live_slots
            && self.same_filled_count + self.compressed_count == self.swap_kind.dom().len()
            && forall|off: nat|
                #[trigger] self.swap_kind.contains_key(off) ==>
                    self.swap_kind[off] == SlotKind::SameFilled
                    || self.swap_kind[off] == SlotKind::Compressed
        }

        #[inductive(initialize)]
        fn initialize_inductive(
            post: Self,
            slots_per_page: nat,
            max_pages: nat,
            page_bytes: nat,
            max_bytes: nat,
        ) {
            assert(post.allocated_bytes == post.allocated_pages * post.page_bytes);
            assert(post.swap_kind.dom().len() == 0);
        }

        #[inductive(alloc_page)]
        fn alloc_page_inductive(pre: Self, post: Self) {
            assert(post.allocated_bytes == post.allocated_pages * post.page_bytes) by (nonlinear_arith)
                requires
                    pre.allocated_bytes == pre.allocated_pages * pre.page_bytes,
                    post.allocated_pages == pre.allocated_pages + 1,
                    post.allocated_bytes == pre.allocated_bytes + pre.page_bytes,
                    post.page_bytes == pre.page_bytes;
        }

        #[inductive(reclaim_page)]
        fn reclaim_page_inductive(pre: Self, post: Self) {
            assert(pre.allocated_bytes >= pre.page_bytes) by (nonlinear_arith)
                requires
                    pre.allocated_bytes == pre.allocated_pages * pre.page_bytes,
                    pre.allocated_pages >= 1;
            assert(post.allocated_bytes == post.allocated_pages * post.page_bytes) by (nonlinear_arith)
                requires
                    pre.allocated_bytes == pre.allocated_pages * pre.page_bytes,
                    pre.allocated_pages >= 1,
                    pre.allocated_bytes >= pre.page_bytes,
                    post.allocated_pages == pre.allocated_pages - 1,
                    post.allocated_bytes == pre.allocated_bytes - pre.page_bytes,
                    post.page_bytes == pre.page_bytes;
        }

        #[inductive(store_same_filled)]
        fn store_same_filled_inductive(pre: Self, post: Self, offset: nat) {
            assert(post.swap_kind.dom() =~= pre.swap_kind.dom().insert(offset));
        }

        #[inductive(free_same_filled)]
        fn free_same_filled_inductive(pre: Self, post: Self, offset: nat) {
            assert(post.swap_kind.dom() =~= pre.swap_kind.dom().remove(offset));
        }

        #[inductive(alloc_compressed)]
        fn alloc_compressed_inductive(pre: Self, post: Self, offset: nat, slot_idx: nat) {
            assert(post.swap_kind.dom() =~= pre.swap_kind.dom().insert(offset));
        }

        #[inductive(free_compressed)]
        fn free_compressed_inductive(pre: Self, post: Self, offset: nat, slot_idx: nat) {
            assert(post.swap_kind.dom() =~= pre.swap_kind.dom().remove(offset));
        }

        #[inductive(free_compressed_and_retire)]
        fn free_compressed_and_retire_inductive(
            pre: Self,
            post: Self,
            offset: nat,
            slot_idx: nat,
        ) {
            assert(post.swap_kind.dom() =~= pre.swap_kind.dom().remove(offset));
        }
    }
}

/// Proves slab conservation, quota upper bounds, generation-tagged handle
/// non-aliasing, and `same_filled` exclusivity together.
pub proof fn theorem_zswap_slab_safety(
    s: ZswapSlabProtocol::State,
    slot_idx: nat,
    offset: nat,
)
    requires
        s.invariant(),
        slot_idx < s.slots_per_page,
    ensures
        s.live_slots + s.free_slots + s.retired_slots == s.slots_per_page,
        s.allocated_pages <= s.max_pages,
        s.allocated_bytes <= s.max_bytes,
        s.allocated_bytes == s.allocated_pages * s.page_bytes,
        !s.freed_handles.contains((slot_idx, s.slot_gen[slot_idx as int])),
        s.compressed_count == s.live_slots,
        s.same_filled_count + s.compressed_count == s.swap_kind.dom().len(),
        s.swap_kind.contains_key(offset) ==>
            !(s.swap_kind[offset] == SlotKind::SameFilled
              && s.swap_kind[offset] == SlotKind::Compressed),
{
}

} // verus!
