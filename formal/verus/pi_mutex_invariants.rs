use vstd::prelude::*;

verus! {

pub spec const MAX_PI_DEPTH: nat = 8;

pub open spec fn spec_max(a: nat, b: nat) -> nat {
    if a >= b { a } else { b }
}

pub open spec fn spec_max_seq(s: Seq<nat>) -> nat
    decreases s.len(),
{
    if s.len() == 0 {
        0
    } else {
        spec_max(s.last(), spec_max_seq(s.drop_last()))
    }
}

pub open spec fn spec_effective_prio(base_prio: nat, waiters: Seq<nat>) -> nat {
    spec_max(base_prio, spec_max_seq(waiters))
}

pub proof fn lemma_max_seq_ge_elem(s: Seq<nat>, i: int)
    requires
        0 <= i < s.len(),
    ensures
        spec_max_seq(s) >= s[i],
    decreases s.len(),
{
    if i < s.len() - 1 {
        lemma_max_seq_ge_elem(s.drop_last(), i);
    }
}

/// Priority inheritance soundness: donating a waiter priority `w_prio` yields
/// `effective_prio >= base_prio` and `effective_prio >= w_prio`, and equals
/// `max(base_prio, max_{w in waiters} w)`.
pub proof fn lemma_pi_boost_raises_effective_prio(
    base_prio: nat,
    waiters: Seq<nat>,
    w_prio: nat,
)
    ensures
        ({
            let next_waiters = waiters.push(w_prio);
            let next_eff = spec_effective_prio(base_prio, next_waiters);
            next_eff == spec_max(spec_effective_prio(base_prio, waiters), w_prio)
                && next_eff >= base_prio
                && next_eff >= w_prio
        }),
{
    let next_waiters = waiters.push(w_prio);
    assert(next_waiters.last() == w_prio);
    assert(next_waiters.drop_last() =~= waiters);
}

pub open spec fn spec_remove_at(s: Seq<nat>, idx: int) -> Seq<nat>
    recommends
        0 <= idx < s.len(),
{
    s.subrange(0, idx) + s.subrange(idx + 1, s.len() as int)
}

pub proof fn lemma_max_seq_le_bound(s: Seq<nat>, bound: nat)
    requires
        forall|i: int| 0 <= i < s.len() ==> s[i] <= bound,
    ensures
        spec_max_seq(s) <= bound,
    decreases s.len(),
{
    if s.len() > 0 {
        lemma_max_seq_le_bound(s.drop_last(), bound);
    }
}

/// Handoff soundness: `unlock_and_handoff` selects a maximum-priority waiter
/// at `max_idx`, removes it from `waiters`, promotes it to owner with base
/// priority `waiters[max_idx]`, and leaves `effective_prio == next_base >= all remaining`.
/// When `rem` is empty, `spec_max_seq(rem) == 0`.
pub proof fn lemma_handoff_removes_max_and_restores_prio(
    waiters: Seq<nat>,
    max_idx: int,
)
    requires
        0 <= max_idx < waiters.len(),
        forall|i: int| 0 <= i < waiters.len() ==> waiters[max_idx] >= waiters[i],
    ensures
        ({
            let next_base = waiters[max_idx];
            let rem = spec_remove_at(waiters, max_idx);
            rem.len() == waiters.len() - 1
                && spec_effective_prio(next_base, rem) == next_base
                && (forall|i: int| 0 <= i < rem.len() ==> next_base >= rem[i])
                && (rem.len() == 0 ==> spec_max_seq(rem) == 0)
        }),
{
    let next_base = waiters[max_idx];
    let rem = spec_remove_at(waiters, max_idx);
    assert forall|i: int| 0 <= i < rem.len() implies rem[i] <= next_base by {
        if i < max_idx {
            assert(rem[i] == waiters[i]);
        } else {
            assert(rem[i] == waiters[i + 1]);
        }
    };
    lemma_max_seq_le_bound(rem, next_base);
}

/// Multi-lock PI release soundness: if a task holds two PiMutexes with waiter lists
/// `waiters1` and `waiters2`, releasing lock 1 restores `spec_effective_prio(base_prio, waiters2)`
/// without dropping the boost from still-held lock 2 (`>= every waiter in waiters2` and `>= base_prio`).
pub proof fn lemma_multi_lock_release_preserves_other_boost(
    base_prio: nat,
    waiters1: Seq<nat>,
    waiters2: Seq<nat>,
)
    ensures
        ({
            let held_both = spec_max(
                base_prio,
                spec_max(spec_max_seq(waiters1), spec_max_seq(waiters2)),
            );
            let after_release_1 = spec_effective_prio(base_prio, waiters2);
            held_both >= after_release_1
                && after_release_1 >= base_prio
                && after_release_1 >= spec_max_seq(waiters2)
                && (forall|i: int| 0 <= i < waiters2.len() ==> after_release_1 >= waiters2[i])
        }),
{
    let after_release_1 = spec_effective_prio(base_prio, waiters2);
    assert forall|i: int| 0 <= i < waiters2.len() implies after_release_1 >= waiters2[i] by {
        lemma_max_seq_ge_elem(waiters2, i);
    };
}

pub open spec fn spec_no_dups(chain: Seq<nat>) -> bool {
    forall|i: int, j: int| 0 <= i < j < chain.len() ==> chain[i] != chain[j]
}

pub open spec fn spec_wait_chain_valid(chain: Seq<nat>, owner_of: Map<nat, nat>) -> bool {
    chain.len() <= MAX_PI_DEPTH
        && spec_no_dups(chain)
        && (forall|i: int|
            0 <= i < chain.len() - 1 ==> (
                owner_of.dom().contains(#[trigger] chain[i]) && owner_of[chain[i]] == chain[i + 1]
            ))
}

/// Bounded PI chain traversal: extending an acyclic wait-for chain (`chain.len() < MAX_PI_DEPTH`)
/// with a fresh `next_owner` (`!chain.contains(next_owner)`) preserves `spec_wait_chain_valid`,
/// strictly decreases remaining depth `MAX_PI_DEPTH - chain.len()`, and monotonically
/// propagates priority (`next_eff >= prev_eff`). If `next_owner` is already in `chain`,
/// a cycle is detected and traversal halts within `MAX_PI_DEPTH` steps.
pub proof fn lemma_pi_chain_step_preserves_bound_and_boost(
    chain: Seq<nat>,
    owner_of: Map<nat, nat>,
    next_owner: nat,
    donated_prio: nat,
    next_owner_prio: nat,
)
    requires
        chain.len() > 0,
        chain.len() < MAX_PI_DEPTH,
        spec_wait_chain_valid(chain, owner_of),
        owner_of.dom().contains(chain.last()),
        owner_of[chain.last()] == next_owner,
        !chain.contains(next_owner),
    ensures
        ({
            let next_chain = chain.push(next_owner);
            let next_eff = spec_max(next_owner_prio, donated_prio);
            spec_wait_chain_valid(next_chain, owner_of)
                && MAX_PI_DEPTH - next_chain.len() < MAX_PI_DEPTH - chain.len()
                && next_eff >= donated_prio
                && next_eff >= next_owner_prio
        }),
{
    let next_chain = chain.push(next_owner);
    assert forall|i: int, j: int| 0 <= i < j < next_chain.len() implies next_chain[i] != next_chain[j] by {
        if j == next_chain.len() - 1 {
            assert(next_chain[j] == next_owner);
            assert(next_chain[i] == chain[i]);
        }
    };
    assert forall|i: int|
        0 <= i < next_chain.len() - 1 implies (
            owner_of.dom().contains(next_chain[i]) && owner_of[next_chain[i]] == next_chain[i + 1]
        ) by {
        if i == next_chain.len() - 2 {
            assert(next_chain[i] == chain.last());
            assert(next_chain[i + 1] == next_owner);
        } else {
            assert(next_chain[i] == chain[i]);
            assert(next_chain[i + 1] == chain[i + 1]);
        }
    };
}

pub proof fn lemma_pi_chain_cycle_halts(chain: Seq<nat>, next_owner: nat)
    requires
        chain.len() <= MAX_PI_DEPTH,
        spec_no_dups(chain),
        chain.contains(next_owner),
    ensures
        !spec_no_dups(chain.push(next_owner)),
        chain.len() <= MAX_PI_DEPTH,
{
    let k = choose|k: int| 0 <= k < chain.len() && chain[k] == next_owner;
    let next_chain = chain.push(next_owner);
    assert(next_chain[k] == next_chain[chain.len() as int]);
}

pub open spec fn spec_rwlock_valid(readers: nat, writers: nat) -> bool {
    writers <= 1 && (writers > 0 ==> readers == 0)
}

pub proof fn lemma_rwlock_mutual_exclusion(readers: nat, writers: nat)
    requires
        spec_rwlock_valid(readers, writers),
    ensures
        writers > 0 ==> (readers == 0 && writers == 1),
        // Acquire read when writers == 0 preserves invariant.
        writers == 0 ==> spec_rwlock_valid(readers + 1, 0),
        // Release read when readers > 0 preserves invariant.
        (readers > 0 && writers == 0) ==> spec_rwlock_valid((readers - 1) as nat, 0),
        // Acquire write when readers == 0 && writers == 0 preserves invariant.
        (readers == 0 && writers == 0) ==> spec_rwlock_valid(0, 1),
        // Release write when writers == 1 preserves invariant.
        writers == 1 ==> spec_rwlock_valid(0, 0),
{
}

} // verus!
