use vstd::prelude::*;

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RtError {
    InvalidSchedule,
    CapacityExceeded,
    BandwidthExceeded,
    InvalidCoreBinding,
    MemGuardUnavailable,
}

#[path = "../../crates/libkernel-rt/src/memguard.rs"]
pub mod memguard;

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

// Machine-checked 64-bit specification and refinement for
// `crates/libkernel-rt/src/memguard.rs` (`MemGuardConfig`, `CoreRegulator`,
// and `CoreMonitor`). The production module above is verified directly via
// `#[path = "../../crates/libkernel-rt/src/memguard.rs"]` and `verus_spec`
// contracts against the pure specification functions below.

pub open spec fn spec_u64_max() -> nat {
    0xffff_ffff_ffff_ffffnat
}

pub open spec fn spec_sat_add(a: u64, b: u64) -> u64 {
    if a as nat + b as nat > spec_u64_max() {
        u64::MAX
    } else {
        (a + b) as u64
    }
}

pub open spec fn spec_counter_mask(bits: u32) -> u64 {
    u64::MAX >> ((64 - bits) as u64)
}

/// `CoreMonitor::delta`: wrapping difference masked to the counter width.
pub open spec fn spec_delta(raw: u64, last_raw: u64, mask: u64) -> u64 {
    raw.wrapping_sub(last_raw) & mask
}

/// Counter value after `events` increments, masked to the counter width.
pub open spec fn spec_advance(last_raw: u64, events: u64, mask: u64) -> u64 {
    last_raw.wrapping_add(events) & mask
}

pub struct SpecMemGuardConfig {
    pub period_ns: u64,
    pub guaranteed: u64,
    pub cores: Seq<memguard::CoreBudget>,
}

pub open spec fn spec_budget_nats(budgets: Seq<memguard::CoreBudget>) -> Seq<nat> {
    Seq::new(budgets.len(), |i: int| budgets[i].budget as nat)
}

pub open spec fn spec_budgets_prefix_ok(budgets: Seq<memguard::CoreBudget>, n: int) -> bool {
    forall|i: int| 0 <= i < n ==> (#[trigger] budgets[i]).regulated ==> budgets[i].budget > 0
}

pub proof fn lemma_budget_nats_take_snoc(budgets: Seq<memguard::CoreBudget>, i: int)
    requires
        0 <= i < budgets.len(),
    ensures
        spec_sum(spec_budget_nats(budgets.take(i + 1)))
            == budgets[i].budget as nat + spec_sum(spec_budget_nats(budgets.take(i))),
{
    let n1 = spec_budget_nats(budgets.take(i + 1));
    let n0 = spec_budget_nats(budgets.take(i));
    assert(n1.len() == i + 1);
    assert(n1.last() == budgets[i].budget as nat);
    assert(n1.drop_last() =~= n0);
}

pub proof fn lemma_config_error_at_skip(
    budgets: Seq<memguard::CoreBudget>,
    start: int,
    i: int,
)
    requires
        0 <= start <= i <= budgets.len(),
        forall|k: int| start <= k < i ==> !(#[trigger] budgets[k]).regulated || budgets[k].budget > 0,
        forall|k: int| start <= k < i ==> spec_sum(spec_budget_nats(#[trigger] budgets.take(k + 1))) <= u64::MAX as nat,
    ensures
        spec_config_error_at(budgets, start) == spec_config_error_at(budgets, i),
    decreases i - start,
{
    if start < i {
        assert(budgets.take(start + 1) == budgets.take(start + 1));
        lemma_config_error_at_skip(budgets, start + 1, i);
    }
}

pub proof fn lemma_sum_mono_take(budgets: Seq<memguard::CoreBudget>, k: int, n: int)
    requires
        0 <= k <= n <= budgets.len(),
    ensures
        spec_sum(spec_budget_nats(budgets.take(k))) <= spec_sum(spec_budget_nats(budgets.take(n))),
    decreases n - k,
{
    if k < n {
        lemma_budget_nats_take_snoc(budgets, n - 1);
        lemma_sum_mono_take(budgets, k, n - 1);
    }
}

pub proof fn lemma_prefix_sum_fits(budgets: Seq<memguard::CoreBudget>, n: int)
    requires
        0 <= n <= budgets.len(),
        spec_sum(spec_budget_nats(budgets.take(n))) <= u64::MAX as nat,
    ensures
        forall|k: int| 0 <= k < n ==> spec_sum(spec_budget_nats(#[trigger] budgets.take(k + 1))) <= u64::MAX as nat,
{
    assert forall|k: int| 0 <= k < n implies spec_sum(spec_budget_nats(#[trigger] budgets.take(k + 1))) <= u64::MAX as nat by {
        lemma_sum_mono_take(budgets, k + 1, n);
    };
}

pub proof fn lemma_and_idempotent(v: u64, mask: u64)
    ensures
        (v & mask) & mask == (v & mask),
{
    assert((v & mask) & mask == (v & mask)) by (bit_vector);
}

pub open spec fn spec_config_valid(
    period_ns: u64,
    guaranteed: u64,
    budgets: Seq<memguard::CoreBudget>,
) -> bool {
    &&& period_ns > 0
    &&& budgets.len() > 0
    &&& budgets.len() <= memguard::MAX_MEMGUARD_CORES
    &&& spec_budgets_prefix_ok(budgets, budgets.len() as int)
    &&& spec_sum(spec_budget_nats(budgets)) <= u64::MAX as nat
    &&& spec_sum(spec_budget_nats(budgets)) <= guaranteed as nat
}

pub open spec fn spec_config_error_at(
    budgets: Seq<memguard::CoreBudget>,
    i: int,
) -> RtError
    decreases budgets.len() - i,
{
    if i >= budgets.len() {
        RtError::BandwidthExceeded
    } else if budgets[i].regulated && budgets[i].budget == 0 {
        RtError::InvalidSchedule
    } else if spec_sum(spec_budget_nats(budgets.take(i + 1))) > u64::MAX as nat {
        RtError::BandwidthExceeded
    } else {
        spec_config_error_at(budgets, i + 1)
    }
}

pub open spec fn spec_config_error(
    period_ns: u64,
    guaranteed: u64,
    budgets: Seq<memguard::CoreBudget>,
) -> RtError {
    if period_ns == 0 || budgets.len() == 0 {
        RtError::InvalidSchedule
    } else if budgets.len() > memguard::MAX_MEMGUARD_CORES {
        RtError::CapacityExceeded
    } else {
        spec_config_error_at(budgets, 0)
    }
}

pub struct SpecMonRegulator {
    pub budget: u64,
    pub regulated: bool,
    pub used: u64,
    pub throttled: bool,
    pub overrun_this_period: bool,
    pub overruns: u64,
}

pub open spec fn spec_mon_new(budget: u64, regulated: bool) -> SpecMonRegulator {
    SpecMonRegulator {
        budget,
        regulated,
        used: 0,
        throttled: false,
        overrun_this_period: false,
        overruns: 0,
    }
}

pub open spec fn spec_mon_remaining(r: SpecMonRegulator) -> u64 {
    r.budget.saturating_sub(r.used)
}

pub open spec fn spec_mon_account_res(
    r: SpecMonRegulator,
    delta: u64,
) -> (SpecMonRegulator, memguard::Regulation) {
    let used = spec_sat_add(r.used, delta);
    if r.regulated {
        let throttled = r.throttled || used >= r.budget;
        let next = SpecMonRegulator {
            budget: r.budget,
            regulated: r.regulated,
            used,
            throttled,
            overrun_this_period: r.overrun_this_period,
            overruns: r.overruns,
        };
        let res = if throttled {
            memguard::Regulation::Throttled
        } else {
            memguard::Regulation::Running
        };
        (next, res)
    } else if used <= r.budget {
        let next = SpecMonRegulator {
            budget: r.budget,
            regulated: r.regulated,
            used,
            throttled: r.throttled,
            overrun_this_period: r.overrun_this_period,
            overruns: r.overruns,
        };
        (next, memguard::Regulation::Running)
    } else if !r.overrun_this_period {
        let next = SpecMonRegulator {
            budget: r.budget,
            regulated: r.regulated,
            used,
            throttled: r.throttled,
            overrun_this_period: true,
            overruns: spec_sat_add(r.overruns, 1),
        };
        (next, memguard::Regulation::Overrun)
    } else {
        let next = SpecMonRegulator {
            budget: r.budget,
            regulated: r.regulated,
            used,
            throttled: r.throttled,
            overrun_this_period: r.overrun_this_period,
            overruns: r.overruns,
        };
        (next, memguard::Regulation::Overrun)
    }
}

pub open spec fn spec_mon_account(r: SpecMonRegulator, delta: u64) -> SpecMonRegulator {
    spec_mon_account_res(r, delta).0
}

pub open spec fn spec_mon_replenish(r: SpecMonRegulator) -> SpecMonRegulator {
    SpecMonRegulator {
        budget: r.budget,
        regulated: r.regulated,
        used: 0,
        throttled: false,
        overrun_this_period: false,
        overruns: r.overruns,
    }
}

pub open spec fn spec_mon_force_throttle(r: SpecMonRegulator) -> SpecMonRegulator {
    if r.regulated {
        SpecMonRegulator {
            budget: r.budget,
            regulated: r.regulated,
            used: r.used,
            throttled: true,
            overrun_this_period: r.overrun_this_period,
            overruns: r.overruns,
        }
    } else {
        r
    }
}

pub open spec fn spec_overflow_preload(r: SpecMonRegulator, counter_bits: u32) -> Option<u64> {
    if counter_bits == 0 || counter_bits > 64 {
        None
    } else {
        let rem = spec_mon_remaining(r);
        let remaining = if rem == 0 { 1u64 } else { rem };
        let span: u128 = 1u128 << (counter_bits as u128);
        if (remaining as u128) > span {
            None
        } else {
            Some((span - (remaining as u128)) as u64)
        }
    }
}

pub struct SpecMonitor {
    pub regulator: SpecMonRegulator,
    pub counter_mask: u64,
    pub reload: u64,
    pub last_raw: u64,
    pub period_ns: u64,
    pub period_start_ns: u64,
    pub throttles: u64,
    pub periods: u64,
    pub missed_periods: u64,
}

pub open spec fn spec_monitor_wf(m: SpecMonitor) -> bool {
    &&& m.period_ns > 0
    &&& m.reload == (m.reload & m.counter_mask)
    &&& m.last_raw == (m.last_raw & m.counter_mask)
    &&& (!m.regulator.regulated ==> !m.regulator.throttled)
}

pub open spec fn spec_note_throttle(
    throttles: u64,
    was_throttled: bool,
    now_throttled: bool,
) -> u64 {
    if !was_throttled && now_throttled {
        spec_sat_add(throttles, 1)
    } else {
        throttles
    }
}

pub open spec fn spec_arm(
    cfg: SpecMemGuardConfig,
    core: int,
    pmu: memguard::PmuSupport,
    now_ns: u64,
) -> Result<SpecMonitor, RtError> {
    if core < 0 || core >= cfg.cores.len() {
        Err(RtError::InvalidCoreBinding)
    } else {
        let b = cfg.cores[core];
        let reg = spec_mon_new(b.budget, b.regulated);
        match pmu {
            memguard::PmuSupport::Unavailable => Err(RtError::MemGuardUnavailable),
            memguard::PmuSupport::CountOnly { .. } if b.regulated => {
                Err(RtError::MemGuardUnavailable)
            },
            memguard::PmuSupport::CountOnly { counter_bits }
            | memguard::PmuSupport::Overflow { counter_bits } => {
                match spec_overflow_preload(reg, counter_bits) {
                    None => Err(RtError::MemGuardUnavailable),
                    Some(reload) => Ok(SpecMonitor {
                        regulator: reg,
                        counter_mask: spec_counter_mask(counter_bits),
                        reload,
                        last_raw: reload,
                        period_ns: cfg.period_ns,
                        period_start_ns: now_ns,
                        throttles: 0,
                        periods: 0,
                        missed_periods: 0,
                    }),
                }
            },
        }
    }
}

pub open spec fn spec_read_res(m: SpecMonitor, raw: u64) -> (SpecMonitor, memguard::Regulation) {
    let delta = spec_delta(raw, m.last_raw, m.counter_mask);
    let was_throttled = m.regulator.throttled;
    let (reg, res) = spec_mon_account_res(m.regulator, delta);
    let throttles = spec_note_throttle(m.throttles, was_throttled, reg.throttled);
    (
        SpecMonitor {
            regulator: reg,
            counter_mask: m.counter_mask,
            reload: m.reload,
            last_raw: raw & m.counter_mask,
            period_ns: m.period_ns,
            period_start_ns: m.period_start_ns,
            throttles,
            periods: m.periods,
            missed_periods: m.missed_periods,
        },
        res,
    )
}

pub open spec fn spec_read(m: SpecMonitor, raw: u64) -> SpecMonitor {
    spec_read_res(m, raw).0
}

pub open spec fn spec_overflow_res(
    m: SpecMonitor,
    raw: u64,
) -> (SpecMonitor, memguard::Regulation) {
    let (after, res) = spec_read_res(m, raw);
    if !after.regulator.regulated {
        (after, res)
    } else {
        let was_throttled = after.regulator.throttled;
        let reg = spec_mon_force_throttle(after.regulator);
        let throttles = spec_note_throttle(after.throttles, was_throttled, reg.throttled);
        (
            SpecMonitor {
                regulator: reg,
                counter_mask: after.counter_mask,
                reload: after.reload,
                last_raw: after.last_raw,
                period_ns: after.period_ns,
                period_start_ns: after.period_start_ns,
                throttles,
                periods: after.periods,
                missed_periods: after.missed_periods,
            },
            memguard::Regulation::Throttled,
        )
    }
}

pub open spec fn spec_overflow(m: SpecMonitor, raw: u64) -> SpecMonitor {
    spec_overflow_res(m, raw).0
}

pub open spec fn spec_elapsed(now_ns: u64, period_start_ns: u64, period_ns: u64) -> u64 {
    now_ns.saturating_sub(period_start_ns) / period_ns
}

pub open spec fn spec_tick_res(m: SpecMonitor, now_ns: u64, raw: u64) -> (SpecMonitor, Option<u64>) {
    let after = spec_read(m, raw);
    let elapsed = spec_elapsed(now_ns, after.period_start_ns, after.period_ns);
    if elapsed == 0 {
        (after, None)
    } else {
        (
            SpecMonitor {
                regulator: spec_mon_replenish(after.regulator),
                counter_mask: after.counter_mask,
                reload: after.reload,
                last_raw: after.reload,
                period_ns: after.period_ns,
                period_start_ns: (after.period_start_ns + elapsed * after.period_ns) as u64,
                throttles: after.throttles,
                periods: spec_sat_add(after.periods, 1),
                missed_periods: spec_sat_add(after.missed_periods, (elapsed - 1) as u64),
            },
            Some(after.reload),
        )
    }
}

pub open spec fn spec_tick(m: SpecMonitor, now_ns: u64, raw: u64) -> SpecMonitor {
    spec_tick_res(m, now_ns, raw).0
}

pub open spec fn spec_tick_returns(m: SpecMonitor, now_ns: u64, raw: u64) -> Option<u64> {
    spec_tick_res(m, now_ns, raw).1
}

pub open spec fn spec_stats(m: SpecMonitor) -> memguard::MemGuardStats {
    memguard::MemGuardStats {
        budget: memguard::CoreBudget {
            budget: m.regulator.budget,
            regulated: m.regulator.regulated,
        },
        used: m.regulator.used,
        throttled: m.regulator.throttled,
        throttles: m.throttles,
        overruns: m.regulator.overruns,
        periods: m.periods,
        missed_periods: m.missed_periods,
    }
}

pub proof fn lemma_preload_fits_mask(reload: u64, reg: SpecMonRegulator, bits: u32)
    requires
        1 <= bits <= 64,
        spec_overflow_preload(reg, bits) == Some(reload),
    ensures
        reload == (reload & spec_counter_mask(bits)),
{
    if bits == 64 {
        lemma_mask64();
        assert(reload & u64::MAX == reload) by (bit_vector);
    } else {
        lemma_mask_lt64(bits);
        assert(1 <= bits < 64 ==> (1u128 << (bits as u128)) == ((1u64 << (bits as u64)) as u128))
            by (bit_vector);
        let rem = spec_mon_remaining(reg);
        let remaining = if rem == 0 { 1u64 } else { rem };
        assert(remaining >= 1);
        let span: u128 = 1u128 << (bits as u128);
        assert(span == (1u64 << (bits as u64)) as u128);
        assert((remaining as u128) <= span);
        assert(reload == (span - (remaining as u128)) as u64);
        assert(reload <= spec_counter_mask(bits));
        lemma_low_mask_and(reload, bits);
    }
}

pub proof fn lemma_mask64()
    ensures
        spec_counter_mask(64) == u64::MAX,
{
    assert(u64::MAX >> ((64 - 64u32) as u64) == u64::MAX) by (bit_vector);
}

pub proof fn lemma_mask_lt64(bits: u32)
    requires
        1 <= bits < 64,
    ensures
        spec_counter_mask(bits) < u64::MAX,
        spec_counter_mask(bits) == (1u64 << (bits as u64)) - 1,
{
    assert(1 <= bits < 64 ==> (u64::MAX >> ((64 - bits) as u64)) < u64::MAX) by (bit_vector);
    assert(1 <= bits < 64 ==> (u64::MAX >> ((64 - bits) as u64)) == (1u64 << (bits as u64)) - 1)
        by (bit_vector);
}

pub proof fn lemma_and_le(v: u64, mask: u64)
    ensures
        v & mask <= mask,
{
    assert(v & mask <= mask) by (bit_vector);
}

pub proof fn lemma_low_mask_and(v: u64, bits: u32)
    requires
        1 <= bits <= 64,
        v <= spec_counter_mask(bits),
    ensures
        v & spec_counter_mask(bits) == v,
{
    if bits == 64 {
        lemma_mask64();
        assert(v & u64::MAX == v) by (bit_vector);
    } else {
        assert(1 <= bits < 64 && v <= (u64::MAX >> ((64 - bits) as u64))
            ==> v & (u64::MAX >> ((64 - bits) as u64)) == v) by (bit_vector);
    }
}

pub proof fn lemma_masked_le(v: u64, bits: u32)
    requires
        1 <= bits <= 64,
        v == v & spec_counter_mask(bits),
    ensures
        v <= spec_counter_mask(bits),
{
    lemma_and_le(v, spec_counter_mask(bits));
}

pub proof fn lemma_no_wrap_sub64(last_raw: u64, events: u64, bits: u32)
    requires
        1 <= bits < 64,
        last_raw == last_raw & spec_counter_mask(bits),
        events <= spec_counter_mask(bits),
        last_raw as nat + events as nat <= spec_counter_mask(bits) as nat,
    ensures
        ((last_raw + events) as u64).wrapping_sub(last_raw) & spec_counter_mask(bits) == events,
        spec_advance(last_raw, events, spec_counter_mask(bits)) == (last_raw + events) as u64,
{
    let mask = spec_counter_mask(bits);
    let sum = (last_raw + events) as u64;
    lemma_mask_lt64(bits);
    lemma_masked_le(last_raw, bits);
    assert(sum == last_raw + events);
    assert(sum.wrapping_sub(last_raw) == events) by (bit_vector)
        requires
            sum == last_raw + events,
    ;
    lemma_low_mask_and(events, bits);
    lemma_low_mask_and(sum, bits);
    assert(last_raw.wrapping_add(events) == sum) by (bit_vector)
        requires
            sum == last_raw + events,
    ;
}

pub proof fn lemma_one_wrap_sub64(last_raw: u64, events: u64, bits: u32)
    requires
        1 <= bits < 64,
        last_raw == last_raw & spec_counter_mask(bits),
        events <= spec_counter_mask(bits),
        last_raw as nat + events as nat > spec_counter_mask(bits) as nat,
        last_raw as nat + events as nat <= spec_u64_max(),
    ensures
        ((((last_raw + events) as u64) & spec_counter_mask(bits)).wrapping_sub(last_raw)
            & spec_counter_mask(bits))
            == events,
        spec_advance(last_raw, events, spec_counter_mask(bits))
            == ((last_raw + events) as u64) & spec_counter_mask(bits),
{
    let mask = spec_counter_mask(bits);
    let sum = (last_raw + events) as u64;
    lemma_mask_lt64(bits);
    lemma_masked_le(last_raw, bits);
    lemma_and_le(events, mask);
    assert(last_raw as nat + events as nat <= mask as nat + mask as nat);
    assert(sum > mask);
    assert(sum <= mask + mask) by (bit_vector)
        requires
            last_raw <= mask,
            events <= mask,
            sum == last_raw + events,
            mask < u64::MAX,
    ;
    assert(
        1 <= bits < 64
            && mask == (u64::MAX >> ((64 - bits) as u64))
            && last_raw <= mask
            && events <= mask
            && sum == last_raw + events
            && sum > mask
            ==> (((sum & mask).wrapping_sub(last_raw)) & mask) == events
    ) by (bit_vector);
    assert(last_raw.wrapping_add(events) == sum) by (bit_vector)
        requires
            sum == last_raw + events,
    ;
}

/// At most one wrap of a `bits`-wide counter: the masked wrapping delta
/// equals the event count that produced the next reading.
pub proof fn lemma_one_wrap_delta(last_raw: u64, events: u64, bits: u32)
    requires
        1 <= bits <= 64,
        last_raw == last_raw & spec_counter_mask(bits),
        events <= spec_counter_mask(bits),
    ensures
        spec_delta(
            spec_advance(last_raw, events, spec_counter_mask(bits)),
            last_raw,
            spec_counter_mask(bits),
        ) == events,
        spec_advance(last_raw, events, spec_counter_mask(bits))
            == spec_advance(last_raw, events, spec_counter_mask(bits)) & spec_counter_mask(bits),
{
    let mask = spec_counter_mask(bits);
    let raw = spec_advance(last_raw, events, mask);
    if bits == 64 {
        lemma_mask64();
        assert(last_raw.wrapping_add(events).wrapping_sub(last_raw) == events) by (bit_vector);
        assert(events & u64::MAX == events) by (bit_vector);
        assert(last_raw.wrapping_add(events) & u64::MAX == last_raw.wrapping_add(events))
            by (bit_vector);
        assert(raw == last_raw.wrapping_add(events));
        assert(raw.wrapping_sub(last_raw) & mask == events);
    } else {
        lemma_mask_lt64(bits);
        lemma_masked_le(last_raw, bits);
        lemma_and_le(events, mask);
        assert(1 <= bits < 64 ==> (u64::MAX >> ((64 - bits) as u64)) <= 0x7fff_ffff_ffff_ffffu64)
            by (bit_vector);
        assert(mask <= 0x7fff_ffff_ffff_ffffu64);
        assert(last_raw <= mask);
        assert(events <= mask);
        assert(last_raw as nat + events as nat <= spec_u64_max());
        let sum = (last_raw + events) as u64;
        if last_raw as nat + events as nat <= mask as nat {
            lemma_no_wrap_sub64(last_raw, events, bits);
            assert(raw == sum);
            assert(raw.wrapping_sub(last_raw) & mask == events);
        } else {
            lemma_one_wrap_sub64(last_raw, events, bits);
            assert(raw == sum & mask);
            assert(raw.wrapping_sub(last_raw) & mask == events);
        }
        assert(raw & mask == raw) by (bit_vector)
            requires
                raw == last_raw.wrapping_add(events) & mask,
        ;
    }
}

pub proof fn lemma_read_counts_one_wrap(m: SpecMonitor, events: u64, bits: u32)
    requires
        1 <= bits <= 64,
        m.counter_mask == spec_counter_mask(bits),
        m.last_raw == m.last_raw & m.counter_mask,
        events <= m.counter_mask,
    ensures
        spec_read(m, spec_advance(m.last_raw, events, m.counter_mask)).regulator.used
            == spec_sat_add(m.regulator.used, events),
        spec_read(m, spec_advance(m.last_raw, events, m.counter_mask)).last_raw
            == spec_advance(m.last_raw, events, m.counter_mask),
{
    lemma_one_wrap_delta(m.last_raw, events, bits);
}

pub proof fn lemma_account_throttles_at_budget(r: SpecMonRegulator, delta: u64)
    requires
        r.regulated,
        spec_sat_add(r.used, delta) >= r.budget,
    ensures
        spec_mon_account(r, delta).throttled,
{
}

pub proof fn lemma_throttle_sticky_account(r: SpecMonRegulator, delta: u64)
    requires
        r.throttled,
    ensures
        spec_mon_account(r, delta).throttled,
{
}

pub proof fn lemma_read_preserves_throttle(m: SpecMonitor, raw: u64)
    requires
        m.regulator.throttled,
    ensures
        spec_read(m, raw).regulator.throttled,
{
}

pub proof fn lemma_overflow_throttles_regulated(m: SpecMonitor, raw: u64)
    requires
        m.regulator.regulated,
    ensures
        spec_overflow(m, raw).regulator.throttled,
{
}

pub proof fn lemma_tick_before_boundary_keeps_throttle(m: SpecMonitor, now_ns: u64, raw: u64)
    requires
        m.period_ns > 0,
        m.regulator.throttled,
        spec_elapsed(now_ns, m.period_start_ns, m.period_ns) == 0,
    ensures
        spec_tick(m, now_ns, raw).regulator.throttled,
        spec_tick_returns(m, now_ns, raw) is None,
        spec_tick(m, now_ns, raw).period_start_ns == m.period_start_ns,
{
    lemma_read_preserves_throttle(m, raw);
}

/// A regulated core whose usage reaches the budget stays throttled for the
/// rest of the period: later `read`s keep the flag, and a `tick` before the
/// boundary does not replenish.
pub proof fn lemma_budget_reached_then_throttled_until_boundary(
    m: SpecMonitor,
    raw: u64,
    later_raw: u64,
    now_ns: u64,
)
    requires
        m.period_ns > 0,
        m.regulator.regulated,
        spec_read(m, raw).regulator.used >= m.regulator.budget,
        spec_elapsed(now_ns, m.period_start_ns, m.period_ns) == 0,
    ensures
        spec_read(m, raw).regulator.throttled,
        spec_read(spec_read(m, raw), later_raw).regulator.throttled,
        spec_tick(spec_read(m, raw), now_ns, later_raw).regulator.throttled,
        spec_tick_returns(spec_read(m, raw), now_ns, later_raw) is None,
{
    let after = spec_read(m, raw);
    lemma_account_throttles_at_budget(m.regulator, spec_delta(raw, m.last_raw, m.counter_mask));
    lemma_read_preserves_throttle(after, later_raw);
    lemma_tick_before_boundary_keeps_throttle(after, now_ns, later_raw);
}

pub proof fn lemma_elapsed_mul_fits(now_ns: u64, start: u64, period: u64)
    requires
        period > 0,
        now_ns >= start,
    ensures
        spec_elapsed(now_ns, start, period) * period <= now_ns - start,
        start as nat + spec_elapsed(now_ns, start, period) as nat * period as nat <= spec_u64_max(),
{
    let elapsed = spec_elapsed(now_ns, start, period);
    assert(now_ns.saturating_sub(start) == now_ns - start);
    let span = (now_ns as int) - (start as int);
    let p = period as int;
    let e = elapsed as int;
    assert(e == span / p);
    assert(e * p <= span) by (nonlinear_arith)
        requires
            p > 0,
            e == span / p,
    ;
    assert((start as int) + e * p <= (now_ns as int));
}

/// `tick` refills once when at least one period boundary has passed. The
/// new start sits in `(now_ns - period_ns, now_ns]`, so a second `tick` at
/// the same time does not refill again. `periods` rises by one and
/// `missed_periods` by `elapsed - 1`.
pub proof fn lemma_tick_refills_once_per_crossed_boundary(m: SpecMonitor, now_ns: u64, raw: u64)
    requires
        m.period_ns > 0,
        now_ns >= m.period_start_ns,
    ensures
        spec_elapsed(now_ns, m.period_start_ns, m.period_ns) == 0 ==> {
            &&& spec_tick_returns(m, now_ns, raw) is None
            &&& spec_tick(m, now_ns, raw).period_start_ns == m.period_start_ns
            &&& spec_tick(m, now_ns, raw).periods == m.periods
            &&& spec_tick(m, now_ns, raw).missed_periods == m.missed_periods
        },
        spec_elapsed(now_ns, m.period_start_ns, m.period_ns) != 0 ==> {
            &&& spec_tick_returns(m, now_ns, raw) == Some(m.reload)
            &&& spec_tick(m, now_ns, raw).period_start_ns as nat
                == m.period_start_ns as nat
                    + spec_elapsed(now_ns, m.period_start_ns, m.period_ns) as nat
                        * m.period_ns as nat
            &&& spec_tick(m, now_ns, raw).period_start_ns <= now_ns
            &&& now_ns - spec_tick(m, now_ns, raw).period_start_ns < m.period_ns
            &&& spec_tick(m, now_ns, raw).periods == spec_sat_add(m.periods, 1)
            &&& spec_tick(m, now_ns, raw).missed_periods
                == spec_sat_add(
                    m.missed_periods,
                    (spec_elapsed(now_ns, m.period_start_ns, m.period_ns) - 1) as u64,
                )
            &&& spec_tick(m, now_ns, raw).regulator.used == 0
            &&& !spec_tick(m, now_ns, raw).regulator.throttled
            &&& spec_elapsed(
                now_ns,
                spec_tick(m, now_ns, raw).period_start_ns,
                spec_tick(m, now_ns, raw).period_ns,
            ) == 0
        },
{
    let after_read = spec_read(m, raw);
    let elapsed = spec_elapsed(now_ns, m.period_start_ns, m.period_ns);
    lemma_elapsed_mul_fits(now_ns, m.period_start_ns, m.period_ns);
    assert(after_read.period_start_ns == m.period_start_ns);
    assert(after_read.period_ns == m.period_ns);
    if elapsed == 0 {
    } else {
        let new_start = (m.period_start_ns + elapsed * m.period_ns) as u64;
        assert((new_start as nat)
            == (m.period_start_ns as nat) + (elapsed as nat) * (m.period_ns as nat));
        assert(new_start <= now_ns);
        let span = (now_ns as int) - (m.period_start_ns as int);
        let p = m.period_ns as int;
        let e = elapsed as int;
        let rem = (now_ns as int) - (new_start as int);
        assert(e == span / p);
        assert((new_start as int) == (m.period_start_ns as int) + e * p);
        assert(rem == span - e * p);
        assert(rem / p == 0) by (nonlinear_arith)
            requires
                p > 0,
                e == span / p,
                rem == span - e * p,
        ;
        assert(0 <= rem && rem / p == 0 && p > 0 ==> rem < p) by (nonlinear_arith);
        assert(now_ns.saturating_sub(new_start) == now_ns - new_start);
        assert(spec_elapsed(now_ns, new_start, m.period_ns) == 0);
    }
}

pub proof fn lemma_tick_skips_missed_periods(m: SpecMonitor, now_ns: u64, raw: u64, k: u64)
    requires
        m.period_ns > 0,
        now_ns >= m.period_start_ns,
        k >= 2,
        spec_elapsed(now_ns, m.period_start_ns, m.period_ns) == k,
    ensures
        spec_tick(m, now_ns, raw).missed_periods == spec_sat_add(m.missed_periods, (k - 1) as u64),
        spec_tick(m, now_ns, raw).periods == spec_sat_add(m.periods, 1),
        spec_tick_returns(m, now_ns, raw) == Some(m.reload),
{
    lemma_tick_refills_once_per_crossed_boundary(m, now_ns, raw);
}

pub proof fn lemma_clock_before_start_does_not_refill(m: SpecMonitor, now_ns: u64, raw: u64)
    requires
        m.period_ns > 0,
        now_ns < m.period_start_ns,
    ensures
        spec_tick_returns(m, now_ns, raw) is None,
        spec_tick(m, now_ns, raw).period_start_ns == m.period_start_ns,
{
    assert(now_ns.saturating_sub(m.period_start_ns) == 0);
}

/// A monitor-only core is never throttled by `read`, `overflow`, or `tick`,
/// and its throttle counter never advances.
pub proof fn lemma_monitor_only_never_throttled(m: SpecMonitor, now_ns: u64, raw: u64)
    requires
        spec_monitor_wf(m),
        !m.regulator.regulated,
    ensures
        !spec_read(m, raw).regulator.throttled,
        spec_read_res(m, raw).1 != memguard::Regulation::Throttled,
        spec_read(m, raw).throttles == m.throttles,
        !spec_overflow(m, raw).regulator.throttled,
        spec_overflow_res(m, raw).1 != memguard::Regulation::Throttled,
        spec_overflow(m, raw).throttles == m.throttles,
        !spec_tick(m, now_ns, raw).regulator.throttled,
        spec_tick(m, now_ns, raw).throttles == m.throttles,
{
}

/// On a regulated core, an overflow interrupt increments `throttles` at most
/// once, and never double-counts when `read` or an earlier event already
/// latched the throttle flag.
pub proof fn lemma_overflow_counts_throttle_at_most_once(m: SpecMonitor, raw: u64)
    requires
        m.regulator.regulated,
    ensures
        spec_overflow(m, raw).regulator.throttled,
        spec_overflow_res(m, raw).1 == memguard::Regulation::Throttled,
        m.regulator.throttled ==> spec_overflow(m, raw).throttles == m.throttles,
        !m.regulator.throttled ==> spec_overflow(m, raw).throttles == spec_sat_add(m.throttles, 1),
{
}

// Machine-checked refinement wrappers calling the production
// `crates/libkernel-rt/src/memguard.rs` functions directly.

pub fn refine_config_new(
    period_ns: u64,
    guaranteed: u64,
    budgets: &[memguard::CoreBudget],
) -> (ret: Result<memguard::MemGuardConfig, RtError>)
    ensures
        match ret {
            Ok(cfg) => {
                &&& spec_config_valid(period_ns, guaranteed, budgets@)
                &&& cfg.spec_wf()
                &&& cfg.spec_view().period_ns == period_ns
                &&& cfg.spec_view().guaranteed == guaranteed
                &&& cfg.spec_view().cores == budgets@
            },
            Err(e) => {
                &&& !spec_config_valid(period_ns, guaranteed, budgets@)
                &&& e == spec_config_error(period_ns, guaranteed, budgets@)
            },
        },
{
    memguard::MemGuardConfig::new(period_ns, guaranteed, budgets)
}

pub fn refine_regulator_new(budget: memguard::CoreBudget) -> (ret: memguard::CoreRegulator)
    ensures
        ret.spec_view() == spec_mon_new(budget.budget, budget.regulated),
{
    memguard::CoreRegulator::new(budget)
}

pub fn refine_regulator_account(
    r: &mut memguard::CoreRegulator,
    delta: u64,
) -> (ret: memguard::Regulation)
    ensures
        final(r).spec_view() == spec_mon_account_res(old(r).spec_view(), delta).0,
        ret == spec_mon_account_res(old(r).spec_view(), delta).1,
{
    r.account(delta)
}

pub fn refine_regulator_replenish(r: &mut memguard::CoreRegulator)
    ensures
        final(r).spec_view() == spec_mon_replenish(old(r).spec_view()),
{
    r.replenish();
}

pub fn refine_regulator_overflow_preload(
    r: &memguard::CoreRegulator,
    counter_bits: u32,
) -> (ret: Option<u64>)
    ensures
        ret == spec_overflow_preload(r.spec_view(), counter_bits),
{
    r.overflow_preload(counter_bits)
}

pub fn refine_monitor_arm(
    cfg: &memguard::MemGuardConfig,
    core: usize,
    pmu: memguard::PmuSupport,
    now_ns: u64,
) -> (ret: Result<memguard::CoreMonitor, RtError>)
    requires
        cfg.spec_wf(),
        cfg.spec_view().period_ns > 0,
    ensures
        match ret {
            Ok(m) => spec_arm(cfg.spec_view(), core as int, pmu, now_ns) == Ok(m.spec_view())
                && spec_monitor_wf(m.spec_view()),
            Err(e) => spec_arm(cfg.spec_view(), core as int, pmu, now_ns) == Err(e),
        },
{
    memguard::CoreMonitor::arm(cfg, core, pmu, now_ns)
}

pub fn refine_monitor_read(m: &mut memguard::CoreMonitor, raw: u64) -> (ret: memguard::Regulation)
    requires
        spec_monitor_wf(old(m).spec_view()),
    ensures
        final(m).spec_view() == spec_read_res(old(m).spec_view(), raw).0,
        ret == spec_read_res(old(m).spec_view(), raw).1,
        spec_monitor_wf(final(m).spec_view()),
{
    m.read(raw)
}

pub fn refine_monitor_overflow(
    m: &mut memguard::CoreMonitor,
    raw: u64,
) -> (ret: memguard::Regulation)
    requires
        spec_monitor_wf(old(m).spec_view()),
    ensures
        final(m).spec_view() == spec_overflow_res(old(m).spec_view(), raw).0,
        ret == spec_overflow_res(old(m).spec_view(), raw).1,
        spec_monitor_wf(final(m).spec_view()),
{
    m.overflow(raw)
}

pub fn refine_monitor_tick(
    m: &mut memguard::CoreMonitor,
    now_ns: u64,
    raw: u64,
) -> (ret: Option<u64>)
    requires
        spec_monitor_wf(old(m).spec_view()),
    ensures
        final(m).spec_view() == spec_tick_res(old(m).spec_view(), now_ns, raw).0,
        ret == spec_tick_res(old(m).spec_view(), now_ns, raw).1,
        spec_monitor_wf(final(m).spec_view()),
{
    m.tick(now_ns, raw)
}

pub fn refine_monitor_stats(m: &memguard::CoreMonitor) -> (ret: memguard::MemGuardStats)
    ensures
        ret == spec_stats(m.spec_view()),
{
    m.stats()
}

pub fn refine_monitor_delta(m: &memguard::CoreMonitor, raw: u64) -> (ret: u64)
    ensures
        ret == spec_delta(raw, m.spec_view().last_raw, m.spec_view().counter_mask),
{
    m.delta(raw)
}

pub fn refine_monitor_accessors(m: &memguard::CoreMonitor) -> (ret: (u64, u64, bool))
    ensures
        ret.0 == m.spec_view().reload,
        ret.1 == m.spec_view().period_start_ns,
        ret.2 == !m.spec_view().regulator.throttled,
{
    (m.programmed(), m.period_start_ns(), m.may_dispatch_best_effort())
}

} // verus!
