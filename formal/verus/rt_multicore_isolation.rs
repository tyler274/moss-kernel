use vstd::prelude::*;

verus! {

// RT-M8.1 (AMC 20-193) multi-core isolation model mirroring
// `crates/libkernel-rt/src/{multicore,cache_partition,memguard}.rs`.

pub struct SpecCoreWindow {
    pub partition: nat,
    pub cores: Set<nat>,
    pub start_ns: nat,
    pub end_ns: nat,
}

pub open spec fn spec_overlaps(a: SpecCoreWindow, b: SpecCoreWindow) -> bool {
    a.start_ns < b.end_ns && b.start_ns < a.end_ns
}

pub open spec fn spec_active(w: SpecCoreWindow, core: nat, t: nat) -> bool {
    w.cores.contains(core) && w.start_ns <= t && t < w.end_ns
}

/// The admission predicate enforced by `MultiCoreSchedule::new`: no two
/// windows that share a core overlap in time, and no window crosses a
/// minor-frame boundary.
pub open spec fn spec_schedule_ok(windows: Seq<SpecCoreWindow>, mifs: Seq<nat>) -> bool {
    (forall|i: int, j: int| #![auto]
        0 <= i < windows.len() && 0 <= j < windows.len() && i != j
            && spec_overlaps(windows[i], windows[j])
            ==> windows[i].cores.disjoint(windows[j].cores))
        && (forall|i: int, k: int| #![auto]
            0 <= i < windows.len() && 0 <= k < mifs.len()
                ==> windows[i].end_ns <= mifs[k] || windows[i].start_ns >= mifs[k])
}

/// At any instant each core runs at most one partition window.
pub proof fn lemma_one_owner_per_core_instant(
    windows: Seq<SpecCoreWindow>,
    mifs: Seq<nat>,
    i: int,
    j: int,
    core: nat,
    t: nat,
)
    requires
        spec_schedule_ok(windows, mifs),
        0 <= i < windows.len(),
        0 <= j < windows.len(),
        spec_active(windows[i], core, t),
        spec_active(windows[j], core, t),
    ensures
        i == j,
{
    if i != j {
        assert(spec_overlaps(windows[i], windows[j]));
        assert(windows[i].cores.disjoint(windows[j].cores));
        assert(windows[i].cores.contains(core) && windows[j].cores.contains(core));
    }
}

/// Every window is contained in a single minor frame, so a MIF barrier
/// never preempts a window midway and all cores observe the same boundary.
pub proof fn lemma_window_within_one_minor_frame(
    windows: Seq<SpecCoreWindow>,
    mifs: Seq<nat>,
    i: int,
    k: int,
    t: nat,
)
    requires
        spec_schedule_ok(windows, mifs),
        0 <= i < windows.len(),
        0 <= k < mifs.len(),
        windows[i].start_ns <= t && t < windows[i].end_ns,
        mifs[k] <= t,
    ensures
        windows[i].start_ns >= mifs[k],
{
}

// MIF barrier: generation advances exactly once, when the arrival mask
// first covers the participant mask.

pub open spec fn spec_arrive(arrived: Set<nat>, participants: Set<nat>, core: nat) -> (Set<nat>, bool) {
    let next = arrived.insert(core);
    if next =~= participants {
        (Set::empty(), true)
    } else {
        (next, false)
    }
}

pub proof fn lemma_barrier_release_requires_all(
    arrived: Set<nat>,
    participants: Set<nat>,
    core: nat,
)
    requires
        arrived.subset_of(participants),
        participants.contains(core),
        spec_arrive(arrived, participants, core).1,
    ensures
        forall|c: nat| #[trigger] participants.contains(c) ==> arrived.insert(core).contains(c),
{
}

// Cache partitioning: safety partitions own exclusive ways / colours.

pub open spec fn spec_cache_plan_ok(masks: Seq<u32>, safety: Seq<bool>) -> bool {
    masks.len() == safety.len()
        && forall|i: int, j: int|
            0 <= i < masks.len() && 0 <= j < masks.len() && i != j && (safety[i] || safety[j])
                ==> masks[i] & masks[j] == 0
}

pub proof fn lemma_safety_resource_never_shared(
    masks: Seq<u32>,
    safety: Seq<bool>,
    i: int,
    j: int,
    bit: u32,
)
    requires
        spec_cache_plan_ok(masks, safety),
        0 <= i < masks.len(),
        0 <= j < masks.len(),
        i != j,
        safety[i],
        bit < 32,
        masks[i] & (1u32 << bit) != 0,
    ensures
        masks[j] & (1u32 << bit) == 0,
{
    let a = masks[i];
    let b = masks[j];
    assert(a & b == 0);
    lemma_disjoint_bit(a, b, bit);
}

pub proof fn lemma_disjoint_bit(a: u32, b: u32, bit: u32)
    requires
        a & b == 0,
        bit < 32,
        a & (1u32 << bit) != 0,
    ensures
        b & (1u32 << bit) == 0,
{
    assert(a & b == 0 && bit < 32 && a & (1u32 << bit) != 0 ==> b & (1u32 << bit) == 0)
        by (bit_vector);
}

// MemGuard: admitted budgets fit the guaranteed bandwidth, and a regulated
// core cannot be dispatched again in a period after reaching its budget.

pub open spec fn spec_sum(budgets: Seq<nat>) -> nat
    decreases budgets.len(),
{
    if budgets.len() == 0 {
        0
    } else {
        budgets.last() + spec_sum(budgets.drop_last())
    }
}

pub proof fn lemma_sum_bounds_each(budgets: Seq<nat>, i: int)
    requires
        0 <= i < budgets.len(),
    ensures
        budgets[i] <= spec_sum(budgets),
    decreases budgets.len(),
{
    if i < budgets.len() - 1 {
        lemma_sum_bounds_each(budgets.drop_last(), i);
    }
}

pub proof fn lemma_admitted_core_budget_fits(budgets: Seq<nat>, guaranteed: nat, i: int)
    requires
        spec_sum(budgets) <= guaranteed,
        0 <= i < budgets.len(),
    ensures
        budgets[i] <= guaranteed,
{
    lemma_sum_bounds_each(budgets, i);
}

pub struct SpecRegulator {
    pub budget: nat,
    pub used: nat,
    pub throttled: bool,
}

pub open spec fn spec_account(r: SpecRegulator, delta: nat) -> SpecRegulator {
    let used = r.used + delta;
    SpecRegulator { budget: r.budget, used, throttled: r.throttled || used >= r.budget }
}

pub open spec fn spec_run(r: SpecRegulator, deltas: Seq<nat>) -> SpecRegulator
    decreases deltas.len(),
{
    if deltas.len() == 0 {
        r
    } else {
        spec_account(spec_run(r, deltas.drop_last()), deltas.last())
    }
}

pub proof fn lemma_throttle_is_sticky_within_period(r: SpecRegulator, deltas: Seq<nat>)
    requires
        r.throttled,
    ensures
        spec_run(r, deltas).throttled,
    decreases deltas.len(),
{
    if deltas.len() > 0 {
        lemma_throttle_is_sticky_within_period(r, deltas.drop_last());
    }
}

pub proof fn lemma_throttled_iff_budget_consumed(r: SpecRegulator, deltas: Seq<nat>)
    requires
        r.used == 0,
        !r.throttled,
        r.budget > 0,
    ensures
        spec_run(r, deltas).throttled <==> spec_run(r, deltas).used >= r.budget,
        spec_run(r, deltas).budget == r.budget,
    decreases deltas.len(),
{
    if deltas.len() > 0 {
        lemma_throttled_iff_budget_consumed(r, deltas.drop_last());
    }
}

} // verus!
