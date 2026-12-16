use vstd::prelude::*;
use verus_state_machines_macros::tokenized_state_machine;

verus! {

pub open spec fn initial_ub_rings() -> Seq<nat> {
    seq![0nat, 0nat, 0nat, 0nat]
}

tokenized_state_machine! {
    ZfsTxgProtocol {
        fields {
            #[sharding(variable)]
            pub open_txg: nat,
            #[sharding(variable)]
            pub quiescing_txg: Option<nat>,
            #[sharding(variable)]
            pub syncing_txg: Option<nat>,
            #[sharding(variable)]
            pub ub_txg: nat,
            #[sharding(variable)]
            pub ub_rings: Seq<nat>,
            #[sharding(variable)]
            pub dirty_open: Set<nat>,
            #[sharding(variable)]
            pub dirty_quiescing: Set<nat>,
            #[sharding(variable)]
            pub dirty_syncing: Set<nat>,
            #[sharding(variable)]
            pub committed: Set<(nat, nat)>,
            // Count a re-dirtied buffer as a distinct obligation in each TXG.
            #[sharding(variable)]
            pub submitted: Set<(nat, nat)>,
        }

        init! {
            initialize() {
                init open_txg = 1;
                init quiescing_txg = None;
                init syncing_txg = None;
                init ub_txg = 0;
                init ub_rings = initial_ub_rings();
                init dirty_open = Set::empty();
                init dirty_quiescing = Set::empty();
                init dirty_syncing = Set::empty();
                init committed = Set::empty();
                init submitted = Set::empty();
            }
        }

        transition! {
            dirty_buffer(buf_id: nat) {
                require(!pre.dirty_open.contains(buf_id));
                require(!pre.dirty_quiescing.contains(buf_id));
                require(!pre.dirty_syncing.contains(buf_id));
                update dirty_open = pre.dirty_open.insert(buf_id);
                update submitted = pre.submitted.insert((pre.open_txg, buf_id));
            }
        }

        transition! {
            begin_quiesce() {
                require(pre.quiescing_txg.is_none());
                update quiescing_txg = Some(pre.open_txg);
                update open_txg = pre.open_txg + 1;
                update dirty_quiescing = pre.dirty_open;
                update dirty_open = Set::empty();
            }
        }

        transition! {
            finish_quiesce_start_sync() {
                require(pre.quiescing_txg.is_some());
                require(pre.syncing_txg.is_none());
                update syncing_txg = pre.quiescing_txg;
                update quiescing_txg = None;
                update dirty_syncing = pre.dirty_quiescing;
                update dirty_quiescing = Set::empty();
            }
        }

        transition! {
            commit_sync_to_uberblock(ring_idx: int) {
                require(pre.syncing_txg.is_some());
                require(0 <= ring_idx < 4);
                let new_ub = pre.syncing_txg.unwrap();
                update ub_txg = new_ub;
                update ub_rings = pre.ub_rings.update(ring_idx, new_ub);
                update syncing_txg = None;
                update committed = pre.committed.union(pre.dirty_syncing.map(|id: nat| (new_ub, id)));
                update dirty_syncing = Set::empty();
            }
        }

        #[invariant]
        pub fn inv_txg_order(&self) -> bool {
            self.ub_txg < self.open_txg
            && match self.quiescing_txg {
                Some(q) => self.ub_txg < q && q < self.open_txg
                    && match self.syncing_txg {
                        Some(s) => self.ub_txg < s && s < q,
                        None => true,
                    },
                None => match self.syncing_txg {
                    Some(s) => self.ub_txg < s && s < self.open_txg,
                    None => true,
                },
            }
        }

        #[invariant]
        pub fn inv_dirty_disjoint(&self) -> bool {
            self.dirty_open.disjoint(self.dirty_quiescing)
            && self.dirty_open.disjoint(self.dirty_syncing)
            && self.dirty_quiescing.disjoint(self.dirty_syncing)
        }

        #[invariant]
        pub fn inv_dirty_accounting(&self) -> bool {
            &&& (self.quiescing_txg.is_none() ==> self.dirty_quiescing.is_empty())
            &&& (self.syncing_txg.is_none() ==> self.dirty_syncing.is_empty())
            &&& (forall|e: (nat, nat)| #[trigger] self.committed.contains(e) ==> e.0 <= self.ub_txg)
            &&& (forall|e: (nat, nat)| #[trigger] self.submitted.contains(e) <==> (
                self.committed.contains(e)
                || (e.0 == self.open_txg && self.dirty_open.contains(e.1))
                || (Some(e.0) == self.quiescing_txg && self.dirty_quiescing.contains(e.1))
                || (Some(e.0) == self.syncing_txg && self.dirty_syncing.contains(e.1))
            ))
        }

        #[invariant]
        pub fn inv_uberblock_rings(&self) -> bool {
            self.ub_rings.len() == 4
            && (forall|i: int| 0 <= i < 4 ==> self.ub_rings[i] <= self.ub_txg)
            && (self.ub_txg > 0 ==> exists|i: int| 0 <= i < 4 && self.ub_rings[i] == self.ub_txg)
        }

        #[inductive(initialize)]
        fn initialize_inductive(post: Self) { }

        #[inductive(dirty_buffer)]
        fn dirty_buffer_inductive(pre: Self, post: Self, buf_id: nat) { }

        #[inductive(begin_quiesce)]
        fn begin_quiesce_inductive(pre: Self, post: Self) { }

        #[inductive(finish_quiesce_start_sync)]
        fn finish_quiesce_start_sync_inductive(pre: Self, post: Self) { }

        #[inductive(commit_sync_to_uberblock)]
        fn commit_sync_to_uberblock_inductive(pre: Self, post: Self, ring_idx: int) {
            assert(post.ub_rings[ring_idx] == post.ub_txg);
        }
    }
}

pub proof fn theorem_zfs_txg_crash_prefix_and_no_loss(s: ZfsTxgProtocol::State)
    requires
        s.invariant(),
    ensures
        s.ub_txg < s.open_txg,
        s.ub_rings.len() == 4,
        forall|i: int| 0 <= i < 4 ==> s.ub_rings[i] <= s.ub_txg,
        s.dirty_open.disjoint(s.dirty_quiescing) && s.dirty_open.disjoint(s.dirty_syncing),
        forall|e: (nat, nat)| #[trigger] s.committed.contains(e) <==>
            s.submitted.contains(e) && e.0 <= s.ub_txg,
{
}

// A logical block write publishes one fresh physical address. `payloads`
// may also contain unrelated writes in the same TXG. Before flush any subset
// can be durable, in any order; after flush any subset of labels can advance.
pub open spec fn read_view(disk: Map<nat, nat>, root: Map<nat, nat>) -> Map<nat, nat> {
    Map::new(root.dom(), |logical: nat| disk[root[logical]])
}

pub open spec fn view_backed(disk: Map<nat, nat>, root: Map<nat, nat>) -> bool {
    forall|i: nat| #[trigger] root.dom().contains(i) ==> disk.dom().contains(root[i])
}

pub proof fn lemma_cow_write_crash_refinement(
    old: Map<nat, nat>, root: Map<nat, nat>, payloads: Map<nat, nat>,
    durable: Set<nat>, flushed: bool, labels: Seq<bool>,
    logical: nat, fresh: nat, value: nat,
)
    requires
        view_backed(old, root),
        old.dom().disjoint(payloads.dom()),
        payloads.dom().contains(fresh), payloads[fresh] == value,
        flushed ==> payloads.dom().subset_of(durable),
        labels.len() == 4,
        forall|i: int| 0 <= i < 4 && labels[i] ==> flushed,
    ensures ({
        let disk = old.union_prefer_right(payloads.restrict(durable));
        let published = exists|i: int| 0 <= i < 4 && labels[i];
        let recovered = if published { root.insert(logical, fresh) } else { root };
        &&& read_view(disk, root) == read_view(old, root)
        &&& view_backed(disk, recovered)
        &&& read_view(disk, recovered) == if published {
            read_view(old, root).insert(logical, value)
        } else { read_view(old, root) }
    }),
{
    let disk = old.union_prefer_right(payloads.restrict(durable));
    assert forall|i: nat| #[trigger] root.dom().contains(i) implies
        disk.dom().contains(root[i]) && disk[root[i]] == old[root[i]] by {
        assert(old.dom().contains(root[i]));
        assert(!payloads.dom().contains(root[i]));
    }
    assert(read_view(disk, root) =~= read_view(old, root));
    if exists|i: int| 0 <= i < 4 && labels[i] {
        assert(flushed);
        assert(durable.contains(fresh));
        assert(disk[fresh] == value);
        assert(read_view(disk, root.insert(logical, fresh)) =~= read_view(old, root).insert(logical, value));
    }
}

} // verus!
