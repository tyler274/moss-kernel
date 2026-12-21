//! Pure-safe `#![no_std]` cpufreq governor, `PELT`, `FIE`, `uclamp`, `EPP`, and
//! Linux `v7.4` `steal_governor` policy models for Moss.
//!
//! Zero heap allocation, zero floats, zero `unsafe`. Every Linux `v7.4` fix is backed
//! by unit tests, strict-provenance Miri, and zero-`kani::assume` Kani proofs.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod governors;
pub mod pelt;
pub mod uclamp;

#[cfg(kani)]
mod kani_proofs;

pub use governors::{
    ConservativeGovernor, DEF_CONSERVATIVE_DOWN_THRESHOLD, DEF_CONSERVATIVE_FREQ_STEP_PCT,
    DEF_CONSERVATIVE_SAMPLING_DOWN_FACTOR, DEF_CONSERVATIVE_UP_THRESHOLD,
    DEF_STEAL_HIGH_THRESHOLD_BP, DEF_STEAL_INTERVAL_MS, DEF_STEAL_LOW_THRESHOLD_BP,
    IOWAIT_BOOST_MIN, MAX_CONSERVATIVE_SAMPLING_DOWN_FACTOR, MAX_STEAL_INTERVAL_MS,
    MIN_STEAL_INTERVAL_MS, NSEC_PER_USEC, STEAL_BP_SCALE, SchedutilGovernor, StealDecision,
    StealGovernor, eval_performance, eval_powersave, eval_userspace, map_util_freq, map_util_perf,
    rate_limit_us_to_ns,
};
pub use pelt::{
    FrequencyInvarianceState, LOAD_AVG_MAX, LOAD_AVG_PERIOD, PELT_MIN_DIVIDER, PELT_PERIOD_NS,
    RUNNABLE_AVG_Y_N_INV, SCHED_CAPACITY_SCALE, SCHED_CAPACITY_SHIFT, SchedAvg,
    accumulate_pelt_segments, arch_scale_freq_capacity, decay_load, scale_util_by_freq_inv,
};
pub use uclamp::{
    EppHint, UCLAMP_BUCKET_DELTA, UCLAMP_BUCKETS, UclampId, UclampRange, effective_uclamp_range,
};

/// Explicit error returned by cpufreq policy and governor validators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpufreqError {
    /// Policy frequency limits are invalid (`min_khz > max_khz` or `max_khz == 0`).
    InvalidLimits,
    /// Utilization clamp bounds are invalid (`min > max` or `> SCHED_CAPACITY_SCALE`).
    InvalidClamp,
    /// Unrecognized Energy Performance Preference (`EPP`) name.
    InvalidEpp,
    /// Governor tunable parameter is out of range or inconsistent.
    InvalidConfig,
    /// Unknown governor name.
    UnknownGovernor,
}

/// Frequency bounds for a cpufreq policy domain (in kHz).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyLimits {
    /// Minimum allowed frequency in kHz.
    pub min_khz: u32,
    /// Maximum allowed frequency in kHz.
    pub max_khz: u32,
    /// Hardware minimum frequency in kHz.
    pub hw_min_khz: u32,
    /// Hardware maximum frequency in kHz.
    pub hw_max_khz: u32,
}

impl PolicyLimits {
    /// Constructs a policy with matching hardware and software bounds.
    pub const fn new(min_khz: u32, max_khz: u32) -> Result<Self, CpufreqError> {
        if max_khz == 0 || min_khz > max_khz {
            return Err(CpufreqError::InvalidLimits);
        }
        Ok(Self {
            min_khz,
            max_khz,
            hw_min_khz: min_khz,
            hw_max_khz: max_khz,
        })
    }

    /// Validates that software bounds lie within hardware bounds and `min <= max`.
    pub const fn validate(self) -> Result<(), CpufreqError> {
        if self.hw_max_khz == 0
            || self.max_khz == 0
            || self.hw_min_khz > self.hw_max_khz
            || self.min_khz > self.max_khz
            || self.min_khz < self.hw_min_khz
            || self.max_khz > self.hw_max_khz
        {
            return Err(CpufreqError::InvalidLimits);
        }
        Ok(())
    }
}

/// Frequency selection rounding relation (mirrors Linux `CPUFREQ_RELATION_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreqRelation {
    /// Lowest frequency at or above target (`CPUFREQ_RELATION_L`).
    Low,
    /// Highest frequency at or below target (`CPUFREQ_RELATION_H`).
    High,
    /// Closest frequency clamped to policy limits (`CPUFREQ_RELATION_C`).
    Closest,
}

/// Supported cpufreq governor kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GovernorKind {
    /// Scheduler-driven `schedutil` governor.
    Schedutil,
    /// Fixed maximum frequency `performance` governor.
    Performance,
    /// Fixed minimum frequency `powersave` governor.
    Powersave,
    /// Stepwise load-threshold `conservative` governor.
    Conservative,
    /// Caller-controlled `userspace` governor.
    Userspace,
}

impl GovernorKind {
    /// Parses a Linux sysfs `scaling_governor` string.
    pub fn parse_name(name: &str) -> Result<Self, CpufreqError> {
        match name {
            "schedutil" => Ok(Self::Schedutil),
            "performance" => Ok(Self::Performance),
            "powersave" => Ok(Self::Powersave),
            "conservative" => Ok(Self::Conservative),
            "userspace" => Ok(Self::Userspace),
            _ => Err(CpufreqError::UnknownGovernor),
        }
    }

    /// Returns the canonical sysfs `scaling_governor` name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Schedutil => "schedutil",
            Self::Performance => "performance",
            Self::Powersave => "powersave",
            Self::Conservative => "conservative",
            Self::Userspace => "userspace",
        }
    }
}

/// Clamps `target_khz` strictly into `[limits.min_khz, limits.max_khz]`.
#[inline]
pub const fn resolve_freq(
    target_khz: u32,
    limits: PolicyLimits,
    _relation: FreqRelation,
) -> Result<u32, CpufreqError> {
    if let Err(e) = limits.validate() {
        return Err(e);
    }
    if target_khz < limits.min_khz {
        Ok(limits.min_khz)
    } else if target_khz > limits.max_khz {
        Ok(limits.max_khz)
    } else {
        Ok(target_khz)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn governor_and_epp_name_roundtrip() {
        for gov in [
            GovernorKind::Schedutil,
            GovernorKind::Performance,
            GovernorKind::Powersave,
            GovernorKind::Conservative,
            GovernorKind::Userspace,
        ] {
            assert_eq!(GovernorKind::parse_name(gov.as_str()), Ok(gov));
        }
        assert_eq!(
            GovernorKind::parse_name("ondemand_bogus"),
            Err(CpufreqError::UnknownGovernor)
        );

        for epp in [
            EppHint::Performance,
            EppHint::BalancePerformance,
            EppHint::BalancePower,
            EppHint::Power,
        ] {
            assert_eq!(EppHint::parse_name(epp.as_str()), Ok(epp));
            assert_eq!(EppHint::from_raw(epp.to_raw()), epp);
        }
        assert_eq!(
            EppHint::parse_name("default"),
            Ok(EppHint::BalancePerformance)
        );
        assert_eq!(
            EppHint::parse_name("invalid"),
            Err(CpufreqError::InvalidEpp)
        );
        assert_eq!(
            EppHint::Performance.target_freq_khz(800_000, 5_700_000),
            5_700_000
        );
        assert_eq!(EppHint::Power.target_freq_khz(800_000, 5_700_000), 800_000);
    }

    #[test]
    fn pelt_v74_fixes_no_u32_overflow_or_period_truncation() {
        // Linux v7.4 da4a6f99fd04: large load/runnable does not wrap u32.
        let mut avg = SchedAvg::new();
        let p = avg.accumulate_sum(5_000_000, 1_024, 1_024, true, SCHED_CAPACITY_SCALE);
        assert!(p > 0);
        assert!(avg.runnable_sum > u32::MAX as u64);
        assert!(avg.load_sum > 0);

        // Linux v7.4 a0c755e574e3: 2^32 periods do NOT truncate to 0.
        let mut huge = SchedAvg::new();
        let delta_ns = (1u64 << 32) * (SCHED_CAPACITY_SCALE as u64) * 1_000;
        let periods = huge.accumulate_sum(delta_ns, 512, 512, true, SCHED_CAPACITY_SCALE);
        assert_eq!(periods, 1u64 << 32);

        // FIE scaling: half frequency halves delta; ref_freq == 0 fails safe.
        let fie = FrequencyInvarianceState::new(4_000_000, 2_000_000, SCHED_CAPACITY_SCALE);
        assert_eq!(fie.freq_scale(), SCHED_CAPACITY_SCALE / 2);
        assert_eq!(fie.scale_delta(2_000), 1_000);
        assert_eq!(arch_scale_freq_capacity(2_000_000, 0), SCHED_CAPACITY_SCALE);

        // decay_load half-life check (32 periods halves value).
        let decayed = decay_load(1_000, 32);
        assert_eq!(decayed, 500);
        assert_eq!(decay_load(1_000, 32 * 63), 0);
    }

    #[test]
    fn uclamp_range_and_tg_restrict() {
        assert_eq!(UclampRange::new(600, 500), Err(CpufreqError::InvalidClamp));
        assert_eq!(UclampRange::new(0, 1025), Err(CpufreqError::InvalidClamp));
        let task = UclampRange::new(200, 900).unwrap();
        let tg = UclampRange::new(300, 700).unwrap();
        let sys = UclampRange::new(0, 1024).unwrap();
        let eff = effective_uclamp_range(task, tg, sys);
        assert_eq!(eff, UclampRange { min: 300, max: 700 });
        assert_eq!(eff.clamp(100), 300);
        assert_eq!(eff.clamp(850), 700);
        assert_eq!(UclampRange::bucket_id(0), 0);
        assert_eq!(UclampRange::bucket_id(1024), UCLAMP_BUCKETS - 1);
    }

    #[test]
    fn schedutil_rate_limit_v74_and_iowait_boost() {
        // Linux v7.4 3bff8f8e95fd: 4_294_968 us -> 4_294_968_000 ns (not 704 ns!).
        assert_eq!(rate_limit_us_to_ns(4_294_968), 4_294_968_000);
        let limits = PolicyLimits::new(800_000, 5_000_000).unwrap();
        let mut sugov = SchedutilGovernor::new(1_000);
        let f1 = sugov
            .update(1_000_000, 512, UclampRange::DEFAULT, 1024, limits, false, 1)
            .unwrap()
            .unwrap();
        assert!(f1 >= limits.min_khz && f1 <= limits.max_khz);
        // Rate-limited immediately after update.
        assert_eq!(
            sugov
                .update(
                    1_100_000,
                    1024,
                    UclampRange::DEFAULT,
                    1024,
                    limits,
                    false,
                    1
                )
                .unwrap(),
            None
        );
        // iowait boost starts at 128 and doubles up to 1024.
        sugov.update_iowait_boost(true, 1);
        assert_eq!(sugov.iowait_boost, IOWAIT_BOOST_MIN);
        sugov.update_iowait_boost(true, 1);
        assert_eq!(sugov.iowait_boost, IOWAIT_BOOST_MIN * 2);

        assert_eq!(eval_performance(limits), Ok(5_000_000));
        assert_eq!(eval_powersave(limits), Ok(800_000));
        assert_eq!(eval_userspace(9_000_000, limits), Ok(5_000_000));
        assert_eq!(eval_userspace(100_000, limits), Ok(800_000));
    }

    #[test]
    fn conservative_v74_deferred_downscale_fix_repro() {
        // Exact Linux v7.4 0fa55c553917 scenario:
        // policy max 2.6 GHz, 5% step (130 MHz), decision_load=100, max_sample_load=100,
        // idle_periods=7 (from idle sibling CPU 3 on shared policy).
        let limits = PolicyLimits::new(500_000, 2_600_000).unwrap();
        let mut gov = ConservativeGovernor::new(1_500_000);
        let next = gov.update(limits, 1_500_000, 100, 100, 7).unwrap();
        assert_eq!(next, 1_630_000);

        // When policy sample load IS below down_threshold (10 < 20), deferred down steps apply.
        let down = gov.update(limits, 1_630_000, 10, 10, 3).unwrap();
        // 3 deferred steps (390 MHz) + 1 normal down step (130 MHz) = 520 MHz reduction.
        assert_eq!(down, 1_110_000);

        assert_eq!(
            gov.configure(20, 80, 5, 1),
            Err(CpufreqError::InvalidConfig)
        );
        assert_eq!(
            gov.configure(80, 20, 5, 11),
            Err(CpufreqError::InvalidConfig)
        );
    }

    #[test]
    fn steal_governor_hysteresis_and_invariants() {
        let active = 0b1111u64;
        let mut sg = StealGovernor::new(active);
        assert!(sg.invariants_hold(active));
        assert_eq!(sg.configure(50, 500, 200), Err(CpufreqError::InvalidConfig));
        assert_eq!(
            sg.configure(1_000, 10_000, 200),
            Err(CpufreqError::InvalidConfig)
        );
        assert_eq!(
            sg.configure(1_000, 200, 200),
            Err(CpufreqError::InvalidConfig)
        );

        // 10% steal across 4 active CPUs over 1s -> shrink preferred mask by 1 CPU.
        let d1 = sg.evaluate(1_000_000_000, 400_000_000, active);
        assert_eq!(d1, StealDecision::DecreasePreferred);
        assert_eq!(sg.preferred_mask.count_ones(), 3);
        assert!(sg.invariants_hold(active));

        // Repeated high steal never drops below 1 preferred CPU.
        let _ = sg.evaluate(2_000_000_000, 800_000_000, active);
        let _ = sg.evaluate(3_000_000_000, 1_200_000_000, active);
        let _ = sg.evaluate(4_000_000_000, 1_600_000_000, active);
        let _ = sg.evaluate(5_000_000_000, 2_000_000_000, active);
        assert_eq!(sg.preferred_mask.count_ones(), 1);
        assert!(sg.invariants_hold(active));

        // 0% steal -> expand preferred mask back up.
        let d2 = sg.evaluate(6_000_000_000, 2_000_000_000, active);
        assert_eq!(d2, StealDecision::IncreasePreferred);
        assert_eq!(sg.preferred_mask.count_ones(), 2);
        assert!(sg.invariants_hold(active));

        // 3% steal sits between 2% and 5% -> Hold.
        let d3 = sg.evaluate(7_000_000_000, 2_120_000_000, active);
        assert_eq!(d3, StealDecision::Hold);
        assert_eq!(sg.preferred_mask.count_ones(), 2);
    }
}
