use vstd::prelude::*;

verus! {

pub spec const MAX_ORDER: nat = 10;
pub spec const PAGE_SIZE: nat = 4096;
pub spec const SLAB_SIZE_BYTES: nat = 16384;
pub spec const SLAB_MAX_OBJ_SHIFT: nat = 13;

pub open spec fn pow2(n: nat) -> nat
    decreases n,
{
    if n == 0 {
        1
    } else {
        2 * pow2((n - 1) as nat)
    }
}

pub proof fn lemma_pow2_props(n: nat)
    ensures
        pow2(n) >= 1,
        pow2(n + 1) == 2 * pow2(n),
    decreases n,
{
    if n > 0 {
        lemma_pow2_props((n - 1) as nat);
    }
}

// ---------------------------------------------------------------------------
// 1. Buddy Allocator: Power-of-2 Alignment, XOR Involution & Adjacency
// ---------------------------------------------------------------------------

/// Proves that for any valid buddy order `0..=MAX_ORDER` and naturally
/// `2^order`-aligned `pfn`, XOR-ing bit `order` yields a distinct buddy that:
/// - is an involution (`buddy.buddy(order) == pfn`),
/// - preserves `2^order` alignment,
/// - sits at distance exactly `2^order` (`|pfn - buddy| == 2^order`), and
/// - forms a `min(pfn, buddy)` parent strictly aligned to `2^(order + 1)`.
pub proof fn lemma_buddy_xor_involution_and_alignment(pfn: u64, order: u32)
    requires
        order <= 10,
        pfn <= 0xFFFF_FFFFu64,
        (pfn & sub(1u64 << order, 1u64)) == 0u64,
    ensures
        ({
            let block_pages: u64 = 1u64 << order;
            let parent_mask: u64 = sub(1u64 << (order + 1), 1u64);
            let order_mask: u64 = sub(block_pages, 1u64);
            let buddy: u64 = pfn ^ block_pages;
            let merged: u64 = if pfn <= buddy { pfn } else { buddy };
            buddy != pfn
                && (buddy ^ block_pages) == pfn
                && (buddy & order_mask) == 0u64
                && (merged & parent_mask) == 0u64
                && ((pfn < buddy && buddy == add(pfn, block_pages))
                    || (buddy < pfn && pfn == add(buddy, block_pages)))
        }),
{
    assert(order <= 10u32 && pfn <= 0xFFFF_FFFFu64 && (pfn & sub(1u64 << order, 1u64)) == 0u64 ==> ({
        let block_pages: u64 = 1u64 << order;
        let parent_mask: u64 = sub(1u64 << add(order, 1u32), 1u64);
        let order_mask: u64 = sub(block_pages, 1u64);
        let buddy: u64 = pfn ^ block_pages;
        let merged: u64 = if pfn <= buddy { pfn } else { buddy };
        buddy != pfn
            && (buddy ^ block_pages) == pfn
            && (buddy & order_mask) == 0u64
            && (merged & parent_mask) == 0u64
            && ((pfn < buddy && buddy == add(pfn, block_pages))
                || (buddy < pfn && pfn == add(buddy, block_pages)))
    })) by (bit_vector);
}

// ---------------------------------------------------------------------------
// 2. Buddy Free-Page Count Conservation Across Split & Coalesce
// ---------------------------------------------------------------------------

pub struct SpecBuddyPool {
    pub total_pages: nat,
    pub free_counts: Seq<nat>,
    pub allocated_pages: nat,
}

pub open spec fn spec_free_pages_sum(counts: Seq<nat>, start: int) -> nat
    decreases counts.len() - start,
{
    if start < 0 || start >= counts.len() {
        0
    } else {
        counts[start] * pow2(start as nat) + spec_free_pages_sum(counts, start + 1)
    }
}

pub open spec fn spec_buddy_conserved(pool: SpecBuddyPool) -> bool {
    pool.free_counts.len() == MAX_ORDER + 1
        && spec_free_pages_sum(pool.free_counts, 0) + pool.allocated_pages == pool.total_pages
}

proof fn lemma_sum_unchanged_except(a: Seq<nat>, b: Seq<nat>, lo: int, hi: int, start: int)
    requires
        a.len() == b.len(),
        0 <= lo <= hi < a.len(),
        forall|i: int| 0 <= i < a.len() && (i < lo || i > hi) ==> a[i] == b[i],
        start > hi,
    ensures
        spec_free_pages_sum(a, start) == spec_free_pages_sum(b, start),
    decreases a.len() - start,
{
    if 0 <= start < a.len() {
        lemma_sum_unchanged_except(a, b, lo, hi, start + 1);
    }
}

proof fn lemma_sum_step_pair(
    a: Seq<nat>,
    b: Seq<nat>,
    k: int,
    start: int,
)
    requires
        a.len() == b.len(),
        0 <= k && k + 1 < a.len(),
        0 <= start <= k,
        forall|i: int| 0 <= i < a.len() && i != k && i != k + 1 ==> a[i] == b[i],
        a[k] * pow2(k as nat) + a[k + 1] * pow2((k + 1) as nat)
            == b[k] * pow2(k as nat) + b[k + 1] * pow2((k + 1) as nat),
    ensures
        spec_free_pages_sum(a, start) == spec_free_pages_sum(b, start),
    decreases k - start,
{
    if start == k {
        lemma_sum_unchanged_except(a, b, k, k + 1, k + 2);
        assert(spec_free_pages_sum(a, k) == a[k] * pow2(k as nat) + spec_free_pages_sum(a, k + 1));
        assert(spec_free_pages_sum(a, k + 1)
            == a[k + 1] * pow2((k + 1) as nat) + spec_free_pages_sum(a, k + 2));
        assert(spec_free_pages_sum(b, k) == b[k] * pow2(k as nat) + spec_free_pages_sum(b, k + 1));
        assert(spec_free_pages_sum(b, k + 1)
            == b[k + 1] * pow2((k + 1) as nat) + spec_free_pages_sum(b, k + 2));
    } else {
        lemma_sum_step_pair(a, b, k, start + 1);
    }
}

/// Splitting one order-(k+1) block into two order-k buddies preserves total free pages.
pub proof fn lemma_split_step_conserves_pages(counts: Seq<nat>, k: int)
    requires
        0 <= k && k + 1 < counts.len(),
        counts[k + 1] >= 1,
    ensures
        ({
            let next = counts.update(k + 1, (counts[k + 1] - 1) as nat).update(k, counts[k] + 2);
            spec_free_pages_sum(next, 0) == spec_free_pages_sum(counts, 0)
        }),
{
    let mid = counts.update(k + 1, (counts[k + 1] - 1) as nat);
    let next = mid.update(k, counts[k] + 2);
    lemma_pow2_props(k as nat);
    assert(next[k] == counts[k] + 2);
    assert(next[k + 1] == (counts[k + 1] - 1) as nat);
    assert(pow2((k + 1) as nat) == 2 * pow2(k as nat));
    assert(next[k] * pow2(k as nat) + next[k + 1] * pow2((k + 1) as nat)
        == counts[k] * pow2(k as nat) + counts[k + 1] * pow2((k + 1) as nat)) by (nonlinear_arith)
        requires
            counts[k + 1] >= 1,
            pow2((k + 1) as nat) == 2 * pow2(k as nat),
            next[k] == counts[k] + 2,
            next[k + 1] == counts[k + 1] - 1;
    lemma_sum_step_pair(counts, next, k, 0);
}

/// Coalescing two free order-k buddies into one order-(k+1) block preserves total free pages.
pub proof fn lemma_coalesce_step_conserves_pages(counts: Seq<nat>, k: int)
    requires
        0 <= k && k + 1 < counts.len(),
        counts[k] >= 2,
    ensures
        ({
            let next = counts.update(k, (counts[k] - 2) as nat).update(k + 1, counts[k + 1] + 1);
            spec_free_pages_sum(next, 0) == spec_free_pages_sum(counts, 0)
        }),
{
    let mid = counts.update(k, (counts[k] - 2) as nat);
    let next = mid.update(k + 1, counts[k + 1] + 1);
    lemma_pow2_props(k as nat);
    assert(next[k] == (counts[k] - 2) as nat);
    assert(next[k + 1] == counts[k + 1] + 1);
    assert(next[k] * pow2(k as nat) + next[k + 1] * pow2((k + 1) as nat)
        == counts[k] * pow2(k as nat) + counts[k + 1] * pow2((k + 1) as nat)) by (nonlinear_arith)
        requires
            counts[k] >= 2,
            pow2((k + 1) as nat) == 2 * pow2(k as nat),
            next[k] == counts[k] - 2,
            next[k + 1] == counts[k + 1] + 1;
    lemma_sum_step_pair(counts, next, k, 0);
}

proof fn lemma_remove_single_block_reduces_sum(counts: Seq<nat>, order: int, start: int)
    requires
        0 <= start <= order < counts.len(),
        counts[order] >= 1,
    ensures
        ({
            let next = counts.update(order, (counts[order] - 1) as nat);
            spec_free_pages_sum(next, start) + pow2(order as nat)
                == spec_free_pages_sum(counts, start)
        }),
    decreases order - start,
{
    let next = counts.update(order, (counts[order] - 1) as nat);
    if start == order {
        lemma_sum_unchanged_except(counts, next, order, order, order + 1);
        assert(next[order] * pow2(order as nat) + pow2(order as nat)
            == counts[order] * pow2(order as nat)) by (nonlinear_arith)
            requires
                counts[order] >= 1,
                next[order] == counts[order] - 1;
    } else {
        lemma_remove_single_block_reduces_sum(counts, order, start + 1);
    }
}

proof fn lemma_add_single_block_increases_sum(counts: Seq<nat>, order: int, start: int)
    requires
        0 <= start <= order < counts.len(),
    ensures
        ({
            let next = counts.update(order, counts[order] + 1);
            spec_free_pages_sum(next, start)
                == spec_free_pages_sum(counts, start) + pow2(order as nat)
        }),
    decreases order - start,
{
    let next = counts.update(order, counts[order] + 1);
    if start == order {
        lemma_sum_unchanged_except(counts, next, order, order, order + 1);
        assert(next[order] * pow2(order as nat)
            == counts[order] * pow2(order as nat) + pow2(order as nat)) by (nonlinear_arith)
            requires
                next[order] == counts[order] + 1;
    } else {
        lemma_add_single_block_increases_sum(counts, order, start + 1);
    }
}

/// Allocating one block of `order` after any sequence of buddy splits preserves total pages.
pub proof fn lemma_alloc_block_conserves_pages(pool: SpecBuddyPool, order: int)
    requires
        spec_buddy_conserved(pool),
        0 <= order <= MAX_ORDER as int,
        pool.free_counts[order] >= 1,
    ensures
        ({
            let next_counts = pool.free_counts.update(order, (pool.free_counts[order] - 1) as nat);
            let next = SpecBuddyPool {
                total_pages: pool.total_pages,
                free_counts: next_counts,
                allocated_pages: pool.allocated_pages + pow2(order as nat),
            };
            spec_buddy_conserved(next)
        }),
{
    lemma_remove_single_block_reduces_sum(pool.free_counts, order, 0);
}

/// Freeing one block of `order` before any sequence of buddy coalesces preserves total pages.
pub proof fn lemma_free_block_conserves_pages(pool: SpecBuddyPool, order: int)
    requires
        spec_buddy_conserved(pool),
        0 <= order <= MAX_ORDER as int,
        pool.allocated_pages >= pow2(order as nat),
    ensures
        ({
            let next_counts = pool.free_counts.update(order, pool.free_counts[order] + 1);
            let next = SpecBuddyPool {
                total_pages: pool.total_pages,
                free_counts: next_counts,
                allocated_pages: (pool.allocated_pages - pow2(order as nat)) as nat,
            };
            spec_buddy_conserved(next)
        }),
{
    lemma_add_single_block_increases_sum(pool.free_counts, order, 0);
}

// ---------------------------------------------------------------------------
// 3. ElyMalloc-Patterned Slab & Quarantine Generation-Token UAF Rejection
// ---------------------------------------------------------------------------

#[derive(PartialEq, Eq, Structural)]
pub enum SpecSlotState {
    Free { gen: nat },
    Allocated { gen: nat },
    Quarantined { gen: nat },
}

pub struct SpecHandle {
    pub slot_idx: int,
    pub gen: nat,
}

pub struct SpecSlab {
    pub obj_shift: nat,
    pub capacity: nat,
    pub slots: Seq<SpecSlotState>,
    pub free_count: nat,
    pub quarantined_count: nat,
}

pub open spec fn slot_gen(slot: SpecSlotState) -> nat {
    match slot {
        SpecSlotState::Free { gen } => gen,
        SpecSlotState::Allocated { gen } => gen,
        SpecSlotState::Quarantined { gen } => gen,
    }
}

pub open spec fn is_free(slot: SpecSlotState) -> bool {
    matches!(slot, SpecSlotState::Free { .. })
}

pub open spec fn is_quarantined(slot: SpecSlotState) -> bool {
    matches!(slot, SpecSlotState::Quarantined { .. })
}

pub open spec fn count_matching(slots: Seq<SpecSlotState>, want_quarantined: bool, start: int) -> nat
    decreases slots.len() - start,
{
    if start < 0 || start >= slots.len() {
        0
    } else {
        let hit: nat = if want_quarantined {
            if is_quarantined(slots[start]) { 1 } else { 0 }
        } else {
            if is_free(slots[start]) { 1 } else { 0 }
        };
        hit + count_matching(slots, want_quarantined, start + 1)
    }
}

pub open spec fn spec_slab_valid(slab: SpecSlab) -> bool {
    1 <= slab.obj_shift <= SLAB_MAX_OBJ_SHIFT
        && slab.capacity == SLAB_SIZE_BYTES / pow2(slab.obj_shift)
        && slab.capacity >= 2
        && slab.slots.len() == slab.capacity
        && (forall|i: int| 0 <= i < slab.slots.len() ==> slot_gen(#[trigger] slab.slots[i]) >= 1)
        && count_matching(slab.slots, false, 0) == slab.free_count
        && count_matching(slab.slots, true, 0) == slab.quarantined_count
        && slab.free_count + slab.quarantined_count <= slab.capacity
}

pub open spec fn spec_handle_valid(slab: SpecSlab, handle: SpecHandle) -> bool {
    0 <= handle.slot_idx < slab.capacity
        && match slab.slots[handle.slot_idx] {
            SpecSlotState::Allocated { gen } => gen == handle.gen,
            _ => false,
        }
}

pub open spec fn spec_alloc_at(slab: SpecSlab, idx: int) -> SpecSlab
    recommends
        0 <= idx < slab.slots.len(),
        is_free(slab.slots[idx]),
{
    let g = slot_gen(slab.slots[idx]);
    SpecSlab {
        slots: slab.slots.update(idx, SpecSlotState::Allocated { gen: g }),
        free_count: (slab.free_count - 1) as nat,
        ..slab
    }
}

pub open spec fn spec_free_to_quarantine(slab: SpecSlab, handle: SpecHandle) -> Option<SpecSlab> {
    if !spec_handle_valid(slab, handle) {
        None
    } else {
        Some(SpecSlab {
            slots: slab.slots.update(
                handle.slot_idx,
                SpecSlotState::Quarantined { gen: handle.gen },
            ),
            quarantined_count: slab.quarantined_count + 1,
            ..slab
        })
    }
}

pub open spec fn spec_flush_quarantine(slab: SpecSlab, idx: int) -> Option<SpecSlab> {
    if !(0 <= idx < slab.capacity) {
        None
    } else {
        match slab.slots[idx] {
            SpecSlotState::Quarantined { gen } => Some(SpecSlab {
                slots: slab.slots.update(idx, SpecSlotState::Free { gen: gen + 1 }),
                free_count: slab.free_count + 1,
                quarantined_count: (slab.quarantined_count - 1) as nat,
                ..slab
            }),
            _ => None,
        }
    }
}

proof fn lemma_count_matching_update(
    slots: Seq<SpecSlotState>,
    idx: int,
    val: SpecSlotState,
    want_quarantined: bool,
    start: int,
)
    requires
        0 <= start <= idx < slots.len(),
    ensures
        ({
            let old_hit: nat = if want_quarantined {
                if is_quarantined(slots[idx]) { 1 } else { 0 }
            } else {
                if is_free(slots[idx]) { 1 } else { 0 }
            };
            let new_hit: nat = if want_quarantined {
                if is_quarantined(val) { 1 } else { 0 }
            } else {
                if is_free(val) { 1 } else { 0 }
            };
            count_matching(slots.update(idx, val), want_quarantined, start) + old_hit
                == count_matching(slots, want_quarantined, start) + new_hit
        }),
    decreases idx - start,
{
    if start < idx {
        lemma_count_matching_update(slots, idx, val, want_quarantined, start + 1);
    } else {
        assert(slots.update(idx, val).subrange(idx + 1, slots.len() as int)
            =~= slots.subrange(idx + 1, slots.len() as int));
        lemma_count_unchanged_suffix(slots, slots.update(idx, val), idx, idx + 1, want_quarantined);
    }
}

proof fn lemma_count_unchanged_suffix(
    a: Seq<SpecSlotState>,
    b: Seq<SpecSlotState>,
    idx: int,
    start: int,
    want_quarantined: bool,
)
    requires
        a.len() == b.len(),
        idx < start,
        forall|i: int| idx < i < a.len() ==> a[i] == b[i],
    ensures
        count_matching(a, want_quarantined, start) == count_matching(b, want_quarantined, start),
    decreases a.len() - start,
{
    if 0 <= start < a.len() {
        lemma_count_unchanged_suffix(a, b, idx, start + 1, want_quarantined);
    }
}

proof fn lemma_counts_sum_bound(slots: Seq<SpecSlotState>, start: int)
    requires
        0 <= start <= slots.len(),
    ensures
        count_matching(slots, false, start) + count_matching(slots, true, start)
            <= slots.len() - start,
    decreases slots.len() - start,
{
    if start < slots.len() {
        lemma_counts_sum_bound(slots, start + 1);
    }
}

/// Allocating from a free slot yields a valid `SpecHandle` and preserves slab capacity bounds.
pub proof fn lemma_alloc_preserves_valid(slab: SpecSlab, idx: int)
    requires
        spec_slab_valid(slab),
        0 <= idx < slab.capacity,
        is_free(slab.slots[idx]),
    ensures
        ({
            let next = spec_alloc_at(slab, idx);
            let h = SpecHandle { slot_idx: idx, gen: slot_gen(slab.slots[idx]) };
            spec_slab_valid(next) && spec_handle_valid(next, h)
        }),
{
    let g = slot_gen(slab.slots[idx]);
    let val = SpecSlotState::Allocated { gen: g };
    assert(count_matching(slab.slots, false, 0) >= 1) by {
        lemma_count_matching_update(slab.slots, idx, val, false, 0);
    };
    lemma_count_matching_update(slab.slots, idx, val, false, 0);
    lemma_count_matching_update(slab.slots, idx, val, true, 0);
    let next_slots = slab.slots.update(idx, val);
    lemma_counts_sum_bound(next_slots, 0);
}

/// Freeing an allocated handle moves the slot into quarantine (preserving gen) and ensures any
/// double-free or UAF access with that handle fails closed (`None` / `false`).
pub proof fn lemma_free_quarantines_and_rejects_double_free(
    slab: SpecSlab,
    handle: SpecHandle,
)
    requires
        spec_slab_valid(slab),
        spec_handle_valid(slab, handle),
    ensures
        ({
            let next = spec_free_to_quarantine(slab, handle).unwrap();
            spec_slab_valid(next)
                && !spec_handle_valid(next, handle)
                && spec_free_to_quarantine(next, handle).is_none()
        }),
{
    let val = SpecSlotState::Quarantined { gen: handle.gen };
    lemma_count_matching_update(slab.slots, handle.slot_idx, val, false, 0);
    lemma_count_matching_update(slab.slots, handle.slot_idx, val, true, 0);
    let next_slots = slab.slots.update(handle.slot_idx, val);
    lemma_counts_sum_bound(next_slots, 0);
}

/// Flushing a quarantined slot increments its generation token strictly (`gen + 1`), ensuring
/// stale handles remain permanently invalid even after the slot is reallocated.
pub proof fn lemma_quarantine_flush_and_realloc_rejects_stale_uaf(
    slab: SpecSlab,
    stale: SpecHandle,
)
    requires
        spec_slab_valid(slab),
        0 <= stale.slot_idx < slab.capacity,
        slab.slots[stale.slot_idx] == (SpecSlotState::Quarantined { gen: stale.gen }),
    ensures
        ({
            let flushed = spec_flush_quarantine(slab, stale.slot_idx).unwrap();
            let realloc = spec_alloc_at(flushed, stale.slot_idx);
            spec_slab_valid(flushed)
                && spec_slab_valid(realloc)
                && !spec_handle_valid(flushed, stale)
                && !spec_handle_valid(realloc, stale)
                && spec_free_to_quarantine(realloc, stale).is_none()
                && slot_gen(realloc.slots[stale.slot_idx]) == stale.gen + 1
        }),
{
    let free_val = SpecSlotState::Free { gen: stale.gen + 1 };
    assert(count_matching(slab.slots, true, 0) >= 1) by {
        lemma_count_matching_update(slab.slots, stale.slot_idx, free_val, true, 0);
    };
    lemma_count_matching_update(slab.slots, stale.slot_idx, free_val, false, 0);
    lemma_count_matching_update(slab.slots, stale.slot_idx, free_val, true, 0);
    let flushed = spec_flush_quarantine(slab, stale.slot_idx).unwrap();
    lemma_counts_sum_bound(flushed.slots, 0);
    lemma_alloc_preserves_valid(flushed, stale.slot_idx);
}

} // verus!
