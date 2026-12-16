//! Demand bound for `crates/libkernel-rt/src/cbs.rs::admission_check`.
//! Model only successful returns: validation has passed, `checked_add` is
//! exact, and the final ppm sum is within the configured ceiling. For
//! independent sporadic tasks with relative deadline = period, at most
//! floor(window / period) jobs per task are both released and due in a
//! window. No common period or finite task-count bound is needed.
use vstd::prelude::*;
use vstd::arithmetic::div_mod::{lemma_fundamental_div_mod, lemma_mod_bound};

verus! {

pub struct CbsTask {
    pub runtime: nat,
    pub period: nat,
}

// `task_util_ppm_ceil`: mathematical equivalent of u128::div_ceil.
pub open spec fn charge(t: CbsTask) -> nat {
    let n = t.runtime * 1_000_000;
    n / t.period + (if n % t.period == 0 { 0nat } else { 1nat })
}

pub open spec fn total(ts: Seq<CbsTask>) -> nat
    decreases ts.len()
{
    if ts.len() == 0 { 0 } else { total(ts.drop_last()) + charge(ts.last()) }
}

pub open spec fn demand(ts: Seq<CbsTask>, window: nat) -> nat
    decreases ts.len()
{
    if ts.len() == 0 { 0 } else {
        demand(ts.drop_last(), window) + (window / ts.last().period) * ts.last().runtime
    }
}

proof fn task_bound(t: CbsTask, window: nat)
    requires 0 < t.runtime <= t.period,
    ensures (window / t.period) * t.runtime * 1_000_000 <= window * charge(t),
{
    let n = t.runtime * 1_000_000;
    let p = t.period;
    lemma_fundamental_div_mod(n as int, p as int);
    lemma_mod_bound(n as int, p as int);
    if n % p != 0 {
        assert(p * (n / p + 1) == p * (n / p) + p) by (nonlinear_arith);
    }
    assert(n <= p * charge(t));
    lemma_fundamental_div_mod(window as int, p as int);
    let jobs = window / p;
    assert(p * jobs <= window);
    assert(jobs * (t.runtime * 1_000_000) == jobs * t.runtime * 1_000_000)
        by (nonlinear_arith);
    assert(jobs * n <= window * charge(t)) by (nonlinear_arith)
        requires n <= p * charge(t), p * jobs <= window;
}

proof fn aggregate_bound(ts: Seq<CbsTask>, window: nat)
    requires forall|i: int| 0 <= i < ts.len() ==> 0 < (#[trigger] ts[i]).runtime <= ts[i].period,
    ensures demand(ts, window) * 1_000_000 <= window * total(ts),
    decreases ts.len()
{
    if ts.len() > 0 {
        let prefix = ts.drop_last();
        assert(forall|i: int| 0 <= i < prefix.len() ==> prefix[i] == ts[i]);
        aggregate_bound(prefix, window);
        task_bound(ts.last(), window);
        assert(window * (total(prefix) + charge(ts.last()))
            == window * total(prefix) + window * charge(ts.last())) by (nonlinear_arith);
    }
}

pub proof fn admitted_demand_fits(ts: Seq<CbsTask>, max_ppm: nat, window: nat)
    requires
        forall|i: int| 0 <= i < ts.len() ==> 0 < (#[trigger] ts[i]).runtime <= ts[i].period,
        0 < max_ppm <= 1_000_000,
        total(ts) <= max_ppm,
    ensures
        demand(ts, window) * 1_000_000 <= window * max_ppm,
        demand(ts, window) <= window,
{
    aggregate_bound(ts, window);
    assert(window * total(ts) <= window * max_ppm <= window * 1_000_000)
        by (nonlinear_arith) requires total(ts) <= max_ppm <= 1_000_000;
}

} // verus!
