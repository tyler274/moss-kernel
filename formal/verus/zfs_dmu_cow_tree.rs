use vstd::prelude::*;

verus! {

pub struct DmuNode {
    pub level: nat,
    pub birth_txg: nat,
    pub child0: nat,
    pub child1: nat,
    pub payload: nat,
}

pub open spec fn store_well_formed(store: Map<nat, DmuNode>, max_txg: nat) -> bool {
    forall|id: nat| store.dom().contains(id) ==> {
        let n = store[id];
        n.level <= 6 && n.birth_txg <= max_txg
        && (n.level > 0 ==> store.dom().contains(n.child0) && store.dom().contains(n.child1)
            && store[n.child0].level < n.level && store[n.child1].level < n.level)
    }
}

pub open spec fn reachable_from(store: Map<nat, DmuNode>, root: nat, target: nat, fuel: nat) -> bool
    decreases fuel
{
    if !store.dom().contains(root) {
        false
    } else if root == target {
        true
    } else if fuel == 0 || store[root].level == 0 {
        false
    } else {
        reachable_from(store, store[root].child0, target, (fuel - 1) as nat)
        || reachable_from(store, store[root].child1, target, (fuel - 1) as nat)
    }
}

pub open spec fn cow_append_only(pre: Map<nat, DmuNode>, post: Map<nat, DmuNode>) -> bool {
    forall|id: nat| #[trigger] pre.dom().contains(id) ==> post.dom().contains(id) && post[id] == pre[id]
}

pub proof fn lemma_cow_preserves_snapshot_reachability(
    pre: Map<nat, DmuNode>,
    post: Map<nat, DmuNode>,
    snap_root: nat,
    target: nat,
    fuel: nat,
)
    requires
        cow_append_only(pre, post),
        reachable_from(pre, snap_root, target, fuel),
    ensures
        reachable_from(post, snap_root, target, fuel),
        post.dom().contains(target) && post[target] == pre[target],
    decreases fuel
{
    assert(pre.dom().contains(snap_root));
    assert(post.dom().contains(snap_root));
    assert(post[snap_root] == pre[snap_root]);
    if snap_root != target && fuel > 0 && pre[snap_root].level > 0 {
        let n = pre[snap_root];
        assert(post[snap_root] == n);
        if reachable_from(pre, n.child0, target, (fuel - 1) as nat) {
            lemma_cow_preserves_snapshot_reachability(pre, post, n.child0, target, (fuel - 1) as nat);
        } else {
            lemma_cow_preserves_snapshot_reachability(pre, post, n.child1, target, (fuel - 1) as nat);
        }
    }
}

pub proof fn lemma_cow_step_allocates_fresh_node(
    pre: Map<nat, DmuNode>,
    new_id: nat,
    new_node: DmuNode,
    new_txg: nat,
)
    requires
        store_well_formed(pre, new_txg),
        !pre.dom().contains(new_id),
        new_node.level <= 6,
        new_node.birth_txg == new_txg,
        new_node.level > 0 ==> (
            pre.dom().contains(new_node.child0)
            && pre.dom().contains(new_node.child1)
            && pre[new_node.child0].level < new_node.level
            && pre[new_node.child1].level < new_node.level
        ),
    ensures
        cow_append_only(pre, pre.insert(new_id, new_node)),
        store_well_formed(pre.insert(new_id, new_node), new_txg),
{
}

} // verus!
