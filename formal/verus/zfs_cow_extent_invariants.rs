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

// In-order traversal of a free tree. Use half-open byte ranges; adjacent
// fragments are permitted while coalescing. Count actual lengths, not a cache.
pub open spec fn free_bytes(xs: Seq<Extent>) -> nat
    decreases xs.len()
{
    if xs.len() == 0 { 0 } else { free_bytes(xs.drop_last()) + xs.last().len }
}

pub proof fn lemma_free_bytes_concat(xs: Seq<Extent>, ys: Seq<Extent>)
    ensures free_bytes(xs + ys) == free_bytes(xs) + free_bytes(ys),
    decreases ys.len()
{
    if ys.len() == 0 {
        assert(xs + ys =~= xs);
    } else {
        assert((xs + ys).drop_last() =~= xs + ys.drop_last());
        lemma_free_bytes_concat(xs, ys.drop_last());
    }
}

pub open spec fn sorted_free(xs: Seq<Extent>) -> bool {
    &&& forall|i: int| 0 <= i < xs.len() ==> extent_valid(xs[i])
    &&& forall|i: int, j: int| 0 <= i < j < xs.len() ==>
        xs[i].offset + xs[i].len <= xs[j].offset
}

// Allocate a nonempty interior range, retaining both alignment padding and
// tail space. Reversing the equality accounts for coalescing on release.
pub proof fn lemma_split_free_extent(
    before: Seq<Extent>, e: Extent, after: Seq<Extent>,
    start: nat, size: nat, allocated: nat, capacity: nat,
)
    requires
        sorted_free(before.push(e) + after),
        e.offset < start, size > 0, start + size < e.offset + e.len,
        free_bytes(before.push(e) + after) + allocated == capacity,
    ensures ({
        let left = Extent { len: (start - e.offset) as nat, ..e };
        let right = Extent { offset: start + size, len: (e.offset + e.len - start - size) as nat, ..e };
        let post = before.push(left).push(right) + after;
        &&& sorted_free(post)
        &&& free_bytes(post) + allocated + size == capacity
        &&& forall|i: int| 0 <= i < post.len() ==>
            post[i].offset + post[i].len <= start || start + size <= post[i].offset
    }),
{
    let left = Extent { len: (start - e.offset) as nat, ..e };
    let right = Extent { offset: start + size, len: (e.offset + e.len - start - size) as nat, ..e };
    let pre = before.push(e) + after;
    let parts = before.push(left).push(right);
    let post = parts + after;
    let k = before.len() as int;
    lemma_free_bytes_concat(before.push(e), after);
    lemma_free_bytes_concat(parts, after);
    assert(before.push(e).drop_last() =~= before);
    assert(parts.drop_last() =~= before.push(left));
    assert(before.push(left).drop_last() =~= before);
    assert(parts.last() == right);
    assert(before.push(left).last() == left);
    assert(before.push(e).last() == e);
    assert(free_bytes(before.push(left)) == free_bytes(before) + left.len);
    assert(free_bytes(parts) + size == free_bytes(before.push(e)));
    assert(pre[k] == e);
    assert forall|i: int| 0 <= i < post.len() implies
        extent_valid(post[i]) && (post[i].offset + post[i].len <= start || start + size <= post[i].offset) by {
        if i < k {
            assert(post[i] == pre[i]);
            assert(pre[i].offset + pre[i].len <= pre[k].offset);
        } else if i > k + 1 {
            assert(post[i] == pre[i-1]);
            assert(pre[k].offset + pre[k].len <= pre[i-1].offset);
        }
    }
    assert forall|i: int, j: int| 0 <= i < j < post.len() implies
        post[i].offset + post[i].len <= post[j].offset by {
        let a = if i <= k { i } else { i - 1 };
        let b = if j <= k { j } else { j - 1 };
        if a < b {
            assert(pre[a].offset + pre[a].len <= pre[b].offset);
            assert(post[i].offset + post[i].len <= pre[a].offset + pre[a].len);
            assert(pre[b].offset <= post[j].offset);
        }
    }
}

} // verus!
