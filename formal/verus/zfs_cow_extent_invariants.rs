use vstd::prelude::*;

verus! {

pub struct Extent {
    pub offset: nat,
    pub len: nat,
    pub birth_txg: nat,
}

pub struct DeferredFree {
    pub offset: nat,
    pub len: nat,
    pub birth_txg: nat,
    pub free_txg: nat,
}

pub open spec fn extent_valid(e: Extent) -> bool {
    e.len > 0
}

pub open spec fn extents_disjoint(a: Extent, b: Extent) -> bool {
    a.offset + a.len <= b.offset || b.offset + b.len <= a.offset
}

pub open spec fn all_extents_disjoint(extents: Seq<Extent>) -> bool {
    forall|i: int, j: int|
        0 <= i < extents.len() && 0 <= j < extents.len() && i != j ==>
            extents_disjoint(extents[i], extents[j])
}

pub open spec fn all_births_bounded(extents: Seq<Extent>, current_txg: nat) -> bool {
    forall|i: int| 0 <= i < extents.len() ==> extents[i].birth_txg <= current_txg
}

pub open spec fn deferred_free_safe(df: DeferredFree, synced_txg: nat) -> bool {
    df.len > 0 && df.free_txg > df.birth_txg && df.free_txg > synced_txg
}

pub proof fn lemma_cow_alloc_preserves_disjoint_and_txg(
    extents: Seq<Extent>,
    new_ext: Extent,
    current_txg: nat,
)
    requires
        all_extents_disjoint(extents),
        all_births_bounded(extents, current_txg),
        extent_valid(new_ext),
        new_ext.birth_txg == current_txg,
        forall|i: int| 0 <= i < extents.len() ==> extents_disjoint(extents[i], new_ext),
    ensures
        all_extents_disjoint(extents.push(new_ext)),
        all_births_bounded(extents.push(new_ext), current_txg),
{
    let pushed = extents.push(new_ext);
    assert forall|i: int, j: int|
        0 <= i < pushed.len() && 0 <= j < pushed.len() && i != j
    implies extents_disjoint(pushed[i], pushed[j]) by {
        if i < extents.len() && j < extents.len() {
            assert(extents_disjoint(extents[i], extents[j]));
        } else if i < extents.len() && j == extents.len() {
            assert(extents_disjoint(extents[i], new_ext));
        } else if j < extents.len() && i == extents.len() {
            assert(extents_disjoint(extents[j], new_ext));
        }
    }
}

pub proof fn lemma_deferred_free_not_reusable_before_sync(
    df: DeferredFree,
    synced_txg: nat,
    new_txg: nat,
)
    requires
        deferred_free_safe(df, synced_txg),
        new_txg <= synced_txg,
    ensures
        df.free_txg > new_txg,
        df.free_txg > df.birth_txg,
{
}

} // verus!
