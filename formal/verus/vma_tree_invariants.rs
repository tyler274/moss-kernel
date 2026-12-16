use vstd::prelude::*;

verus! {

pub struct Vma {
    pub start: nat,
    pub end: nat,
    pub writable: bool,
    pub executable: bool,
}

pub open spec fn vma_valid(v: Vma) -> bool {
    v.start < v.end && !(v.writable && v.executable)
}

pub open spec fn vma_disjoint(a: Vma, b: Vma) -> bool {
    a.end <= b.start || b.end <= a.start
}

pub open spec fn vma_tree_invariant(vmas: Seq<Vma>) -> bool {
    (forall|i: int| 0 <= i < vmas.len() ==> vma_valid(vmas[i]))
    && (forall|i: int, j: int|
        0 <= i < vmas.len() && 0 <= j < vmas.len() && i != j ==>
            vma_disjoint(vmas[i], vmas[j]))
}

pub proof fn lemma_mmap_preserves_vma_tree(vmas: Seq<Vma>, new_vma: Vma)
    requires
        vma_tree_invariant(vmas),
        vma_valid(new_vma),
        forall|i: int| 0 <= i < vmas.len() ==> vma_disjoint(vmas[i], new_vma),
    ensures
        vma_tree_invariant(vmas.push(new_vma)),
{
    let pushed = vmas.push(new_vma);
    assert forall|i: int, j: int|
        0 <= i < pushed.len() && 0 <= j < pushed.len() && i != j
    implies vma_disjoint(pushed[i], pushed[j]) by {
        if i < vmas.len() && j < vmas.len() {
            assert(vma_disjoint(vmas[i], vmas[j]));
        } else if i < vmas.len() && j == vmas.len() {
            assert(vma_disjoint(vmas[i], new_vma));
        } else if j < vmas.len() && i == vmas.len() {
            assert(vma_disjoint(vmas[j], new_vma));
        }
    }
}

pub proof fn lemma_munmap_preserves_vma_tree(vmas: Seq<Vma>, idx: int)
    requires
        vma_tree_invariant(vmas),
        0 <= idx < vmas.len(),
    ensures
        vma_tree_invariant(vmas.remove(idx)),
{
    let next = vmas.remove(idx);
    assert forall|i: int| 0 <= i < next.len() implies vma_valid(next[i]) by {
        if i < idx {
            assert(next[i] == vmas[i]);
        } else {
            assert(next[i] == vmas[i + 1]);
        }
    }
    assert forall|i: int, j: int|
        0 <= i < next.len() && 0 <= j < next.len() && i != j
    implies vma_disjoint(next[i], next[j]) by {
        let oi = if i < idx { i } else { i + 1 };
        let oj = if j < idx { j } else { j + 1 };
        assert(oi != oj);
        assert(next[i] == vmas[oi]);
        assert(next[j] == vmas[oj]);
    }
}

pub proof fn lemma_mprotect_preserves_vma_tree(
    vmas: Seq<Vma>,
    idx: int,
    new_writable: bool,
    new_executable: bool,
)
    requires
        vma_tree_invariant(vmas),
        0 <= idx < vmas.len(),
        !(new_writable && new_executable),
    ensures
        vma_tree_invariant(vmas.update(idx, Vma {
            start: vmas[idx].start,
            end: vmas[idx].end,
            writable: new_writable,
            executable: new_executable,
        })),
{
    let next = vmas.update(idx, Vma {
        start: vmas[idx].start,
        end: vmas[idx].end,
        writable: new_writable,
        executable: new_executable,
    });
    assert forall|i: int| 0 <= i < next.len() implies vma_valid(next[i]) by {
        assert(vma_valid(vmas[i]));
    }
    assert forall|i: int, j: int|
        0 <= i < next.len() && 0 <= j < next.len() && i != j
    implies vma_disjoint(next[i], next[j]) by {
        assert(vma_disjoint(vmas[i], vmas[j]));
    }
}

pub proof fn lemma_brk_extend_preserves_vma_tree(
    vmas: Seq<Vma>,
    heap_idx: int,
    new_end: nat,
)
    requires
        vma_tree_invariant(vmas),
        0 <= heap_idx < vmas.len(),
        new_end >= vmas[heap_idx].end,
        forall|i: int| 0 <= i < vmas.len() && i != heap_idx ==>
            (new_end <= vmas[i].start || vmas[i].end <= vmas[heap_idx].start),
    ensures
        vma_tree_invariant(vmas.update(heap_idx, Vma {
            start: vmas[heap_idx].start,
            end: new_end,
            writable: vmas[heap_idx].writable,
            executable: vmas[heap_idx].executable,
        })),
{
}

} // verus!
