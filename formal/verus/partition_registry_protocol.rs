use vstd::prelude::*;
use verus_state_machines_macros::tokenized_state_machine;

verus! {

pub open spec fn sum_live(s: Set<nat>, live: Map<nat, nat>) -> nat
    decreases s.len()
{
    if s.is_empty() {
        0
    } else {
        let k = s.choose();
        (if live.dom().contains(k) { live[k] } else { 0 }) + sum_live(s.remove(k), live)
    }
}

pub proof fn lemma_sum_live_remove_member(s: Set<nat>, live: Map<nat, nat>, k: nat)
    requires
        s.contains(k),
        forall|x: nat| s.contains(x) ==> live.dom().contains(x),
    ensures
        sum_live(s, live) == live[k] + sum_live(s.remove(k), live),
    decreases s.len()
{
    let c = s.choose();
    if c != k {
        lemma_sum_live_remove_member(s.remove(c), live, k);
        lemma_sum_live_remove_member(s.remove(k), live, c);
        assert(s.remove(c).remove(k) =~= s.remove(k).remove(c));
    }
}

pub proof fn lemma_sum_live_unrelated_insert(
    s: Set<nat>,
    live: Map<nat, nat>,
    k: nat,
    val: nat,
)
    requires
        !s.contains(k),
    ensures
        sum_live(s, live.insert(k, val)) == sum_live(s, live),
    decreases s.len()
{
    if !s.is_empty() {
        let c = s.choose();
        lemma_sum_live_unrelated_insert(s.remove(c), live, k, val);
    }
}

pub proof fn lemma_sum_live_update_member(
    s: Set<nat>,
    live: Map<nat, nat>,
    k: nat,
    val: nat,
)
    requires
        s.contains(k),
        forall|x: nat| s.contains(x) ==> live.dom().contains(x),
    ensures
        sum_live(s, live.insert(k, val)) + live[k] == sum_live(s, live) + val,
{
    lemma_sum_live_remove_member(s, live, k);
    lemma_sum_live_remove_member(s, live.insert(k, val), k);
    lemma_sum_live_unrelated_insert(s.remove(k), live, k, val);
}

tokenized_state_machine! {
    PartitionRegistryProtocol {
        fields {
            #[sharding(variable)]
            pub global_max: nat,
            #[sharding(variable)]
            pub total_live: nat,
            #[sharding(variable)]
            pub active: Set<nat>,
            #[sharding(variable)]
            pub live_bytes: Map<nat, nat>,
            #[sharding(variable)]
            pub quotas: Map<nat, nat>,
        }

        init! {
            initialize(global_max: nat) {
                init global_max = global_max;
                init total_live = 0;
                init active = Set::empty();
                init live_bytes = Map::empty();
                init quotas = Map::empty();
            }
        }

        transition! {
            create_partition(pid: nat, quota: nat) {
                require(!pre.active.contains(pid));
                update active = pre.active.insert(pid);
                update live_bytes = pre.live_bytes.insert(pid, 0);
                update quotas = pre.quotas.insert(pid, quota);
            }
        }

        transition! {
            try_alloc(pid: nat, bytes: nat) {
                require(pre.active.contains(pid));
                require(pre.live_bytes.dom().contains(pid));
                require(pre.quotas.dom().contains(pid));
                require(pre.live_bytes[pid] + bytes <= pre.quotas[pid]);
                require(pre.total_live + bytes <= pre.global_max);
                update total_live = pre.total_live + bytes;
                update live_bytes = pre.live_bytes.insert(pid, pre.live_bytes[pid] + bytes);
            }
        }

        transition! {
            free_bytes(pid: nat, bytes: nat) {
                require(pre.active.contains(pid));
                require(pre.live_bytes.dom().contains(pid));
                require(bytes <= pre.live_bytes[pid]);
                require(bytes <= pre.total_live);
                update total_live = (pre.total_live - bytes) as nat;
                update live_bytes = pre.live_bytes.insert(pid, (pre.live_bytes[pid] - bytes) as nat);
            }
        }

        transition! {
            teardown_partition(pid: nat) {
                require(pre.active.contains(pid));
                require(pre.live_bytes.dom().contains(pid));
                require(pre.live_bytes[pid] <= pre.total_live);
                update total_live = (pre.total_live - pre.live_bytes[pid]) as nat;
                update live_bytes = pre.live_bytes.insert(pid, 0);
                update active = pre.active.remove(pid);
            }
        }

        transition! {
            restart_all() {
                update total_live = 0;
                update active = Set::empty();
                update live_bytes = Map::empty();
                update quotas = Map::empty();
            }
        }

        #[invariant]
        pub fn inv_global_budget(&self) -> bool {
            self.total_live == sum_live(self.active, self.live_bytes)
            && self.total_live <= self.global_max
        }

        #[invariant]
        pub fn inv_per_partition_quota_and_no_leaks(&self) -> bool {
            (forall|pid: nat| self.active.contains(pid) ==>
                self.live_bytes.dom().contains(pid)
                && self.quotas.dom().contains(pid)
                && self.live_bytes[pid] <= self.quotas[pid])
            && (forall|pid: nat| !self.active.contains(pid) && self.live_bytes.dom().contains(pid) ==>
                self.live_bytes[pid] == 0)
        }

        #[inductive(initialize)]
        fn initialize_inductive(post: Self, global_max: nat) { }

        #[inductive(create_partition)]
        fn create_partition_inductive(pre: Self, post: Self, pid: nat, quota: nat) {
            lemma_sum_live_remove_member(post.active, post.live_bytes, pid);
            assert(post.active.remove(pid) =~= pre.active);
            lemma_sum_live_unrelated_insert(pre.active, pre.live_bytes, pid, 0);
        }

        #[inductive(try_alloc)]
        fn try_alloc_inductive(pre: Self, post: Self, pid: nat, bytes: nat) {
            lemma_sum_live_update_member(pre.active, pre.live_bytes, pid, pre.live_bytes[pid] + bytes);
        }

        #[inductive(free_bytes)]
        fn free_bytes_inductive(pre: Self, post: Self, pid: nat, bytes: nat) {
            lemma_sum_live_update_member(
                pre.active,
                pre.live_bytes,
                pid,
                (pre.live_bytes[pid] - bytes) as nat,
            );
        }

        #[inductive(teardown_partition)]
        fn teardown_partition_inductive(pre: Self, post: Self, pid: nat) {
            lemma_sum_live_remove_member(pre.active, pre.live_bytes, pid);
            lemma_sum_live_unrelated_insert(post.active, pre.live_bytes, pid, 0);
        }

        #[inductive(restart_all)]
        fn restart_all_inductive(pre: Self, post: Self) { }
    }
}

pub proof fn theorem_partition_budget_and_zero_leak(s: PartitionRegistryProtocol::State, pid: nat)
    requires
        s.invariant(),
    ensures
        s.total_live == sum_live(s.active, s.live_bytes),
        s.total_live <= s.global_max,
        !s.active.contains(pid) && s.live_bytes.dom().contains(pid) ==> s.live_bytes[pid] == 0,
{
}

} // verus!
