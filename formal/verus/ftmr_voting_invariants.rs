use vstd::prelude::*;

verus! {

// ---------------------------------------------------------------------------
// Exact 2oo3 voting (`crates/libkernel-ftmr/src/exact.rs`).
// A missing (fail-silent) output is `None` and never counts as a vote.
// ---------------------------------------------------------------------------

pub open spec fn spec_pair_agrees(x: Option<int>, y: Option<int>) -> bool {
    x.is_some() && x == y
}

pub open spec fn spec_tmr_vote(a: Option<int>, b: Option<int>, c: Option<int>) -> Option<int> {
    if spec_pair_agrees(a, b) {
        a
    } else if spec_pair_agrees(a, c) {
        a
    } else if spec_pair_agrees(b, c) {
        b
    } else {
        None
    }
}

pub open spec fn spec_votes_for(a: Option<int>, b: Option<int>, c: Option<int>, v: int) -> nat {
    (if a == Some(v) { 1nat } else { 0nat }) + (if b == Some(v) { 1nat } else { 0nat }) + (
    if c == Some(v) { 1nat } else { 0nat })
}

/// Majority safety: an agreed value always has at least two votes.
pub proof fn lemma_tmr_agreed_value_has_majority(a: Option<int>, b: Option<int>, c: Option<int>)
    ensures
        spec_tmr_vote(a, b, c) matches Some(v) ==> spec_votes_for(a, b, c, v) >= 2,
{
}

/// Majority uniqueness: no two distinct values can both reach two votes.
pub proof fn lemma_tmr_majority_unique(
    a: Option<int>,
    b: Option<int>,
    c: Option<int>,
    v: int,
    w: int,
)
    requires
        spec_votes_for(a, b, c, v) >= 2,
        spec_votes_for(a, b, c, w) >= 2,
    ensures
        v == w,
{
}

/// Single-fault masking: whatever one channel reports (including nothing), the
/// two correct channels' value wins.
pub proof fn lemma_tmr_masks_single_fault(truth: int, faulty: int, bad: Option<int>)
    requires
        0 <= faulty < 3,
    ensures
        ({
            let a = if faulty == 0 { bad } else { Some(truth) };
            let b = if faulty == 1 { bad } else { Some(truth) };
            let c = if faulty == 2 { bad } else { Some(truth) };
            spec_tmr_vote(a, b, c) == Some(truth)
        }),
{
}

/// Zero unsafe pass-through: with two arbitrary faults the vote either fails
/// closed or returns a value backed by two channels.
pub proof fn lemma_tmr_double_fault_fails_closed_or_backed(
    a: Option<int>,
    b: Option<int>,
    c: Option<int>,
)
    ensures
        spec_tmr_vote(a, b, c).is_none() || spec_votes_for(
            a,
            b,
            c,
            spec_tmr_vote(a, b, c)->Some_0,
        ) >= 2,
{
}

/// `2oo2` (`COM/MON`) agrees only on unanimity.
pub proof fn lemma_pair_vote_requires_both(x: Option<int>, y: Option<int>)
    ensures
        spec_pair_agrees(x, y) <==> (x.is_some() && y.is_some() && x->Some_0 == y->Some_0),
{
}

// ---------------------------------------------------------------------------
// Monotone quorum degradation (`crates/libkernel-ftmr/src/quorum.rs`).
// ---------------------------------------------------------------------------

pub struct SpecQuorum {
    pub a: bool,
    pub b: bool,
    pub c: bool,
    pub fail_safe: bool,
}

pub open spec fn spec_healthy_count(q: SpecQuorum) -> nat {
    (if q.a { 1nat } else { 0nat }) + (if q.b { 1nat } else { 0nat }) + (if q.c {
        1nat
    } else {
        0nat
    })
}

pub open spec fn spec_rank_for(healthy: nat, allow_simplex: bool) -> nat {
    if healthy >= 3 {
        3
    } else if healthy == 2 {
        2
    } else if healthy == 1 && allow_simplex {
        1
    } else {
        0
    }
}

pub open spec fn spec_rank(q: SpecQuorum, allow_simplex: bool) -> nat {
    if q.fail_safe {
        0
    } else {
        spec_rank_for(spec_healthy_count(q), allow_simplex)
    }
}

pub open spec fn spec_isolate(q: SpecQuorum, ch: int, allow_simplex: bool) -> SpecQuorum {
    if q.fail_safe {
        q
    } else {
        let n = SpecQuorum {
            a: q.a && ch != 0,
            b: q.b && ch != 1,
            c: q.c && ch != 2,
            fail_safe: false,
        };
        if spec_rank_for(spec_healthy_count(n), allow_simplex) == 0 {
            SpecQuorum { a: false, b: false, c: false, fail_safe: true }
        } else {
            n
        }
    }
}

pub open spec fn spec_trip(q: SpecQuorum) -> SpecQuorum {
    SpecQuorum { a: false, b: false, c: false, fail_safe: true }
}

pub open spec fn spec_subset(n: SpecQuorum, q: SpecQuorum) -> bool {
    (n.a ==> q.a) && (n.b ==> q.b) && (n.c ==> q.c)
}

/// Isolation never raises the rank and never adds a healthy channel.
pub proof fn lemma_isolate_is_monotone(q: SpecQuorum, ch: int, allow_simplex: bool)
    ensures
        spec_rank(spec_isolate(q, ch, allow_simplex), allow_simplex) <= spec_rank(q, allow_simplex),
        spec_subset(spec_isolate(q, ch, allow_simplex), q),
        q.fail_safe ==> spec_isolate(q, ch, allow_simplex).fail_safe,
{
}

/// Tripping `FailSafe` reaches rank 0 and is absorbing.
pub proof fn lemma_trip_is_absorbing(q: SpecQuorum, ch: int, allow_simplex: bool)
    ensures
        spec_rank(spec_trip(q), allow_simplex) == 0,
        spec_isolate(spec_trip(q), ch, allow_simplex).fail_safe,
{
}

/// `1oo1` is reachable only when the system policy permits simplex operation.
pub proof fn lemma_simplex_requires_policy(q: SpecQuorum, ch: int)
    ensures
        spec_rank(spec_isolate(q, ch, false), false) != 1,
{
}

/// Any sequence of isolations and trips is monotone (no silent re-admission).
pub open spec fn spec_run(q: SpecQuorum, ops: Seq<int>, allow_simplex: bool) -> SpecQuorum
    decreases ops.len(),
{
    if ops.len() == 0 {
        q
    } else {
        let op = ops[0];
        let next = if 0 <= op < 3 {
            spec_isolate(q, op, allow_simplex)
        } else {
            spec_trip(q)
        };
        spec_run(next, ops.subrange(1, ops.len() as int), allow_simplex)
    }
}

pub proof fn lemma_run_is_monotone(q: SpecQuorum, ops: Seq<int>, allow_simplex: bool)
    ensures
        spec_rank(spec_run(q, ops, allow_simplex), allow_simplex) <= spec_rank(q, allow_simplex),
        spec_subset(spec_run(q, ops, allow_simplex), q),
        q.fail_safe ==> spec_run(q, ops, allow_simplex).fail_safe,
    decreases ops.len(),
{
    if ops.len() > 0 {
        let op = ops[0];
        let next = if 0 <= op < 3 {
            spec_isolate(q, op, allow_simplex)
        } else {
            spec_trip(q)
        };
        lemma_isolate_is_monotone(q, op, allow_simplex);
        lemma_run_is_monotone(next, ops.subrange(1, ops.len() as int), allow_simplex);
    }
}

// ---------------------------------------------------------------------------
// Mid-Value Select and persistence (`crates/libkernel-ftmr/src/inexact.rs`).
// ---------------------------------------------------------------------------

pub open spec fn spec_min(a: int, b: int) -> int {
    if a <= b {
        a
    } else {
        b
    }
}

pub open spec fn spec_max(a: int, b: int) -> int {
    if a >= b {
        a
    } else {
        b
    }
}

pub open spec fn spec_median3(a: int, b: int, c: int) -> int {
    spec_max(spec_min(a, b), spec_min(spec_max(a, b), c))
}

/// The median is bounded by every pair, so one faulty channel cannot push the
/// output outside the two healthy channels' envelope.
pub proof fn lemma_median_between_every_pair(a: int, b: int, c: int)
    ensures
        spec_min(a, b) <= spec_median3(a, b, c) <= spec_max(a, b),
        spec_min(b, c) <= spec_median3(a, b, c) <= spec_max(b, c),
        spec_min(a, c) <= spec_median3(a, b, c) <= spec_max(a, c),
        spec_median3(a, b, c) == a || spec_median3(a, b, c) == b || spec_median3(a, b, c) == c,
{
}

/// If two channels are within `eps` of the truth, so is the selected value.
pub proof fn lemma_mvs_tracks_healthy_pair(x: int, y: int, wild: int, truth: int, eps: int)
    requires
        truth - eps <= x <= truth + eps,
        truth - eps <= y <= truth + eps,
    ensures
        truth - eps <= spec_median3(x, y, wild) <= truth + eps,
        truth - eps <= spec_median3(x, wild, y) <= truth + eps,
        truth - eps <= spec_median3(wild, x, y) <= truth + eps,
{
    lemma_median_between_every_pair(x, y, wild);
    lemma_median_between_every_pair(x, wild, y);
    lemma_median_between_every_pair(wild, x, y);
}

/// Persistence counter after a run of frames (`true` = in tolerance).
pub open spec fn spec_miscompares(frames: Seq<bool>) -> nat
    decreases frames.len(),
{
    if frames.len() == 0 {
        0
    } else if frames.last() {
        0
    } else {
        spec_miscompares(frames.drop_last()) + 1
    }
}

/// A channel reaches `k` miscompares only after `k` consecutive out-of-tolerance
/// frames, so shorter transients never isolate it.
pub proof fn lemma_persistence_requires_consecutive_misses(frames: Seq<bool>, k: nat)
    requires
        spec_miscompares(frames) >= k,
    ensures
        k <= frames.len(),
        forall|i: int| frames.len() - k <= i < frames.len() ==> !frames[i],
    decreases frames.len(),
{
    if k > 0 {
        assert(!frames.last());
        lemma_persistence_requires_consecutive_misses(frames.drop_last(), (k - 1) as nat);
        assert forall|i: int| frames.len() - k <= i < frames.len() implies !frames[i] by {
            if i < frames.len() - 1 {
                assert(frames.drop_last()[i] == frames[i]);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Byzantine OM(1), N = 4, f = 1 (`crates/libkernel-ftmr/src/consensus.rs`).
// ---------------------------------------------------------------------------

pub open spec fn spec_maj3(a: int, b: int, c: int, dflt: int) -> int {
    if a == b {
        a
    } else if a == c {
        a
    } else if b == c {
        b
    } else {
        dflt
    }
}

/// Lower of the two nodes other than `me` and `s` (requires `me != s`, both in `0..4`).
pub open spec fn spec_relay_lo(me: int, s: int) -> int {
    if me != 0 && s != 0 {
        0
    } else if me != 1 && s != 1 {
        1
    } else {
        2
    }
}

/// Higher of the two nodes other than `me` and `s`.
pub open spec fn spec_relay_hi(me: int, s: int) -> int {
    if me != 3 && s != 3 {
        3
    } else if me != 2 && s != 2 {
        2
    } else {
        1
    }
}

/// Value source `s` sends to node `r`; the faulty node `f` sends arbitrary `lie(r)`.
pub open spec fn spec_sent(
    inputs: spec_fn(int) -> int,
    f: int,
    lie: spec_fn(int) -> int,
    s: int,
    r: int,
) -> int {
    if s == f {
        lie(r)
    } else {
        inputs(s)
    }
}

/// What relay `j` tells `me` about source `s`; the faulty relay says `relay_lie(me, s)`.
pub open spec fn spec_relayed(
    inputs: spec_fn(int) -> int,
    f: int,
    lie: spec_fn(int) -> int,
    relay_lie: spec_fn(int, int) -> int,
    j: int,
    s: int,
    me: int,
) -> int {
    if j == f {
        relay_lie(me, s)
    } else {
        spec_sent(inputs, f, lie, s, j)
    }
}

pub open spec fn spec_om1_decide(
    inputs: spec_fn(int) -> int,
    f: int,
    lie: spec_fn(int) -> int,
    relay_lie: spec_fn(int, int) -> int,
    me: int,
    s: int,
    dflt: int,
) -> int {
    if s == me {
        inputs(me)
    } else {
        spec_maj3(
            spec_sent(inputs, f, lie, s, me),
            spec_relayed(inputs, f, lie, relay_lie, spec_relay_lo(me, s), s, me),
            spec_relayed(inputs, f, lie, relay_lie, spec_relay_hi(me, s), s, me),
            dflt,
        )
    }
}

/// `OM(1)` interactive consistency for `N = 4`, `f = 1`: any two loyal nodes
/// decide the same value for every source (agreement), and that value is the
/// source's input when the source is loyal (validity).
pub proof fn lemma_om1_agreement_and_validity(
    inputs: spec_fn(int) -> int,
    f: int,
    lie: spec_fn(int) -> int,
    relay_lie: spec_fn(int, int) -> int,
    a: int,
    b: int,
    s: int,
    dflt: int,
)
    requires
        0 <= f < 4,
        0 <= a < 4,
        0 <= b < 4,
        0 <= s < 4,
        a != f,
        b != f,
    ensures
        spec_om1_decide(inputs, f, lie, relay_lie, a, s, dflt) == spec_om1_decide(
            inputs,
            f,
            lie,
            relay_lie,
            b,
            s,
            dflt,
        ),
        s != f ==> spec_om1_decide(inputs, f, lie, relay_lie, a, s, dflt) == inputs(s),
{
}

// ---------------------------------------------------------------------------
// Signed SM(1), N = 3, f = 1. Under unforgeable signatures each loyal
// lieutenant's accepted set is a subset of the values the source signed, and
// after one relay round both loyal lieutenants hold the same set.
// ---------------------------------------------------------------------------

pub open spec fn spec_sm1_decide(seen: Set<int>, dflt: int) -> int {
    if seen.len() == 1 {
        seen.choose()
    } else {
        dflt
    }
}

pub proof fn lemma_sm1_agreement_from_equal_views(s1: Set<int>, s2: Set<int>, dflt: int)
    requires
        s1 == s2,
    ensures
        spec_sm1_decide(s1, dflt) == spec_sm1_decide(s2, dflt),
{
}

pub proof fn lemma_sm1_validity_for_loyal_source(v: int, dflt: int)
    ensures
        spec_sm1_decide(set![v], dflt) == v,
{
    assert(set![v].len() == 1);
    assert(set![v].contains(set![v].choose()));
}

} // verus!
