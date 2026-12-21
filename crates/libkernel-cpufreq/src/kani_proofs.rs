//! Zero-`kani::assume` bounded model-checking proofs for `libkernel-cpufreq`.

use crate::governors::{
    ConservativeGovernor, StealGovernor, map_util_freq, map_util_perf, rate_limit_us_to_ns,
};
use crate::pelt::{
    SCHED_CAPACITY_SCALE, SchedAvg, arch_scale_freq_capacity, decay_load, scale_util_by_freq_inv,
};
use crate::uclamp::{EppHint, UCLAMP_BUCKETS, UclampRange, effective_uclamp_range};
use crate::{FreqRelation, PolicyLimits, resolve_freq};

#[kani::proof]
fn kani_resolve_freq_in_policy_bounds() {
    let min_khz: u32 = kani::any();
    let max_khz: u32 = kani::any();
    let target_khz: u32 = kani::any();
    let Ok(limits) = PolicyLimits::new(min_khz, max_khz) else {
        assert!(max_khz == 0 || min_khz > max_khz);
        return;
    };
    let resolved = resolve_freq(target_khz, limits, FreqRelation::Closest).unwrap();
    assert!(resolved >= limits.min_khz && resolved <= limits.max_khz);
}

#[kani::proof]
fn kani_schedutil_rate_limit_no_u32_overflow() {
    let rate_limit_us: u32 = kani::any();
    let ns = rate_limit_us_to_ns(rate_limit_us);
    assert_eq!(ns, (rate_limit_us as u64) * 1_000);
    assert!(ns >= rate_limit_us as u64);

    let util: u32 = kani::any();
    let max_freq: u32 = kani::any();
    let max_cap: u32 = kani::any();
    assert!(map_util_perf(util) <= SCHED_CAPACITY_SCALE);
    let f = map_util_freq(util, max_freq, max_cap);
    assert!(f <= max_freq);
}

#[kani::proof]
fn kani_pelt_accumulate_sum_and_period_u64() {
    let delta_ns: u64 = kani::any();
    let load: u64 = kani::any();
    let runnable: u64 = kani::any();
    let running: bool = kani::any();
    let freq_scale: u32 = kani::any();

    let mut avg = SchedAvg::new();
    let periods = avg.accumulate_sum(delta_ns, load, runnable, running, freq_scale);
    assert!(avg.period_contrib < SCHED_CAPACITY_SCALE);
    if periods > 0 {
        avg.recompute_averages();
        assert!(avg.util_avg <= SCHED_CAPACITY_SCALE);
    }

    let val: u64 = kani::any();
    let n: u64 = kani::any();
    assert!(decay_load(val, n) <= val);
}

#[kani::proof]
fn kani_fie_scale_bounded_and_safe() {
    let cur: u32 = kani::any();
    let ref_f: u32 = kani::any();
    let raw: u64 = kani::any();
    let cpu_cap: u32 = kani::any();

    let fs = arch_scale_freq_capacity(cur, ref_f);
    assert!(fs <= SCHED_CAPACITY_SCALE);
    let scaled = scale_util_by_freq_inv(raw, fs, cpu_cap);
    assert!(scaled <= raw);
}

#[kani::proof]
fn kani_uclamp_range_and_tg_restrict_sound() {
    let t_min: u32 = kani::any();
    let t_max: u32 = kani::any();
    let g_min: u32 = kani::any();
    let g_max: u32 = kani::any();
    let s_min: u32 = kani::any();
    let s_max: u32 = kani::any();
    let util: u32 = kani::any();

    let Ok(task) = UclampRange::new(t_min, t_max) else {
        return;
    };
    let Ok(tg) = UclampRange::new(g_min, g_max) else {
        return;
    };
    let Ok(sys) = UclampRange::new(s_min, s_max) else {
        return;
    };
    let eff = effective_uclamp_range(task, tg, sys);
    assert!(eff.min <= eff.max);
    assert!(eff.max <= SCHED_CAPACITY_SCALE);
    let clamped = eff.clamp(util);
    assert!(clamped >= eff.min && clamped <= eff.max);
    assert!(UclampRange::bucket_id(clamped) < UCLAMP_BUCKETS);
}

#[kani::proof]
fn kani_epp_roundtrip_and_target_in_bounds() {
    let raw: u8 = kani::any();
    let min_khz: u32 = kani::any();
    let max_khz: u32 = kani::any();
    let hint = EppHint::from_raw(raw);
    assert_eq!(hint.to_raw(), raw);
    let target = hint.target_freq_khz(min_khz, max_khz);
    let (lo, hi) = if min_khz <= max_khz {
        (min_khz, max_khz)
    } else {
        (max_khz, min_khz)
    };
    assert!(target >= lo && target <= hi);
}

#[kani::proof]
fn kani_conservative_v74_no_downscale_on_high_load() {
    let min_khz: u32 = kani::any();
    let max_khz: u32 = kani::any();
    let cur_khz: u32 = kani::any();
    let idle_periods: u32 = kani::any();
    let decision_load: u32 = kani::any();
    let sample_load: u32 = kani::any();

    let Ok(limits) = PolicyLimits::new(min_khz, max_khz) else {
        return;
    };
    let clamped_cur = resolve_freq(cur_khz, limits, FreqRelation::Closest).unwrap();
    let mut gov = ConservativeGovernor::new(clamped_cur);
    let next = gov
        .update(
            limits,
            clamped_cur,
            decision_load,
            sample_load,
            idle_periods,
        )
        .unwrap();
    assert!(next >= limits.min_khz && next <= limits.max_khz);
    // When sample load is outside the downscaling region and decision load requests boost,
    // deferred idle periods must never cause a net frequency reduction.
    if sample_load >= gov.down_threshold && decision_load > gov.up_threshold {
        assert!(next >= clamped_cur);
    }
}

#[kani::proof]
fn kani_steal_governor_preferred_invariants() {
    let active_mask: u64 = kani::any();
    let now_ns: u64 = kani::any();
    let total_steal_ns: u64 = kani::any();
    let init_pref: u64 = kani::any();

    let mut sg = StealGovernor::new(init_pref);
    let _ = sg.evaluate(now_ns, total_steal_ns, active_mask);
    assert!(sg.invariants_hold(active_mask));
}
