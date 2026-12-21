//! Cpufreq governors (`schedutil`, `performance`, `powersave`, `conservative`, `userspace`)
//! and Linux `v7.4` paravirt `steal_governor`.
//!
//! Linux `v7.4` fixes incorporated (verified against `/home/luluco/code/linux`):
//! - `3bff8f8e95fd` (`cpufreq: schedutil: Fix rate limit overflow`):
//!   widens `rate_limit_us` to `u64` before multiplying by `1_000` (`NSEC_PER_USEC`).
//! - `0fa55c553917` (`cpufreq: conservative: Restrict deferred downscaling to low load`):
//!   applies deferred `idle_periods` down steps only when `max_sample_load < down_threshold`.
//! - `drivers/virt/steal_governor.c`:
//!   hysteresis-based preferred CPU shrinking/expansion keeping at least one active CPU preferred
//!   and `preferred_mask` strictly a subset of `active_mask`.

#![forbid(unsafe_code)]

use crate::pelt::SCHED_CAPACITY_SCALE;
use crate::uclamp::UclampRange;
use crate::{CpufreqError, FreqRelation, PolicyLimits, resolve_freq};

/// Nanoseconds per microsecond (`NSEC_PER_USEC`).
pub const NSEC_PER_USEC: u64 = 1_000;

/// Minimum `iowait_boost` applied by `schedutil` (`SCHED_CAPACITY_SCALE / 8 == 128`).
pub const IOWAIT_BOOST_MIN: u32 = SCHED_CAPACITY_SCALE / 8;

/// Default `conservative` up-threshold percentage (`80%`).
pub const DEF_CONSERVATIVE_UP_THRESHOLD: u32 = 80;

/// Default `conservative` down-threshold percentage (`20%`).
pub const DEF_CONSERVATIVE_DOWN_THRESHOLD: u32 = 20;

/// Default `conservative` frequency step percentage (`5%`).
pub const DEF_CONSERVATIVE_FREQ_STEP_PCT: u32 = 5;

/// Default `conservative` `sampling_down_factor` (`1`).
pub const DEF_CONSERVATIVE_SAMPLING_DOWN_FACTOR: u32 = 1;

/// Maximum `conservative` `sampling_down_factor` (`10`, matching Linux).
pub const MAX_CONSERVATIVE_SAMPLING_DOWN_FACTOR: u32 = 10;

/// Default `steal_governor` sampling interval in milliseconds (`1000 ms`).
pub const DEF_STEAL_INTERVAL_MS: u32 = 1_000;

/// Minimum valid `steal_governor` sampling interval (`100 ms`).
pub const MIN_STEAL_INTERVAL_MS: u32 = 100;

/// Maximum valid `steal_governor` sampling interval (`100_000 ms`).
pub const MAX_STEAL_INTERVAL_MS: u32 = 100_000;

/// Default `steal_governor` high threshold in basis points (`500` == `5.00%`).
pub const DEF_STEAL_HIGH_THRESHOLD_BP: u32 = 500;

/// Default `steal_governor` low threshold in basis points (`200` == `2.00%`).
pub const DEF_STEAL_LOW_THRESHOLD_BP: u32 = 200;

/// Basis-points denominator (`10_000` == `100.00%`).
pub const STEAL_BP_SCALE: u32 = 10_000;

/// Applies `schedutil`'s 1.25x performance headroom (`map_util_perf`), clamped to `SCHED_CAPACITY_SCALE`.
#[inline]
pub const fn map_util_perf(util: u32) -> u32 {
    let boosted = util.saturating_add(util >> 2);
    if boosted > SCHED_CAPACITY_SCALE {
        SCHED_CAPACITY_SCALE
    } else {
        boosted
    }
}

/// Maps utilization `util` onto frequency `[0, max_freq_khz]` relative to `cpu_max_cap`.
///
/// Uses `u128` widening to prevent overflow on high frequencies.
#[inline]
pub const fn map_util_freq(util: u32, max_freq_khz: u32, cpu_max_cap: u32) -> u32 {
    if cpu_max_cap == 0 || max_freq_khz == 0 {
        return 0;
    }
    let eff_util = map_util_perf(util);
    let freq = ((max_freq_khz as u128) * (eff_util as u128)) / (cpu_max_cap as u128);
    if freq > max_freq_khz as u128 {
        max_freq_khz
    } else {
        freq as u32
    }
}

/// Converts `rate_limit_us` to nanoseconds without 32-bit multiplication overflow
/// (Linux `v7.4` commit `3bff8f8e95fd`: `sugov_update_rate_limit_us()`).
#[inline]
pub const fn rate_limit_us_to_ns(rate_limit_us: u32) -> u64 {
    (rate_limit_us as u64) * NSEC_PER_USEC
}

/// `schedutil` frequency governor driven by scheduler PELT utilization and `uclamp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchedutilGovernor {
    /// Configured update rate limit in microseconds.
    pub rate_limit_us: u32,
    /// Widened update delay in nanoseconds (`rate_limit_us as u64 * 1_000`).
    pub freq_update_delay_ns: u64,
    /// Timestamp of the last committed frequency update in nanoseconds.
    pub last_freq_update_time: u64,
    /// Most recently selected target frequency in kHz.
    pub next_freq_khz: u32,
    /// Current `iowait` boost level (`0` or `IOWAIT_BOOST_MIN..=SCHED_CAPACITY_SCALE`).
    pub iowait_boost: u32,
    /// Whether policy limits changed since the last evaluation.
    pub limits_changed: bool,
    /// Whether a deadline/RT request bypasses the rate limit.
    pub ignore_dl_rate_limit: bool,
}

impl Default for SchedutilGovernor {
    fn default() -> Self {
        Self::new(500)
    }
}

impl SchedutilGovernor {
    /// Constructs a new `schedutil` governor with `rate_limit_us`.
    pub const fn new(rate_limit_us: u32) -> Self {
        Self {
            rate_limit_us,
            freq_update_delay_ns: rate_limit_us_to_ns(rate_limit_us),
            last_freq_update_time: 0,
            next_freq_khz: 0,
            iowait_boost: 0,
            limits_changed: false,
            ignore_dl_rate_limit: false,
        }
    }

    /// Updates `rate_limit_us` and recomputes `freq_update_delay_ns` in 64-bit arithmetic.
    pub fn set_rate_limit_us(&mut self, rate_limit_us: u32) {
        self.rate_limit_us = rate_limit_us;
        self.freq_update_delay_ns = rate_limit_us_to_ns(rate_limit_us);
    }

    /// Returns whether a frequency update is allowed at `now_ns`.
    pub const fn should_update_freq(&self, now_ns: u64) -> bool {
        if self.limits_changed || self.ignore_dl_rate_limit {
            return true;
        }
        if now_ns < self.last_freq_update_time {
            return false;
        }
        (now_ns - self.last_freq_update_time) >= self.freq_update_delay_ns
    }

    /// Advances `iowait_boost` based on whether the current update carries `iowait` pressure.
    pub fn update_iowait_boost(&mut self, iowait_active: bool, periods_elapsed: u64) {
        if iowait_active {
            if self.iowait_boost == 0 {
                self.iowait_boost = IOWAIT_BOOST_MIN;
            } else {
                let doubled = self.iowait_boost.saturating_mul(2);
                self.iowait_boost = if doubled > SCHED_CAPACITY_SCALE {
                    SCHED_CAPACITY_SCALE
                } else {
                    doubled
                };
            }
        } else if periods_elapsed > 0 && self.iowait_boost > 0 {
            let dec = self.iowait_boost >> 1;
            self.iowait_boost = if dec < IOWAIT_BOOST_MIN { 0 } else { dec };
        }
    }

    /// Evaluates the next target frequency in kHz given raw PELT `util`, `uclamp`, and `limits`.
    ///
    /// Returns `Ok(Some(freq))` when a new frequency should be committed, or `Ok(None)` when
    /// rate-limited or unchanged.
    #[allow(clippy::too_many_arguments)]
    pub fn update(
        &mut self,
        now_ns: u64,
        raw_util: u32,
        uclamp: UclampRange,
        cpu_max_cap: u32,
        limits: PolicyLimits,
        iowait_active: bool,
        periods_elapsed: u64,
    ) -> Result<Option<u32>, CpufreqError> {
        limits.validate()?;
        if !self.should_update_freq(now_ns) {
            return Ok(None);
        }
        self.update_iowait_boost(iowait_active, periods_elapsed);
        let boosted_util = if self.iowait_boost > raw_util {
            self.iowait_boost
        } else {
            raw_util
        };
        let clamped_util = uclamp.clamp(boosted_util.min(SCHED_CAPACITY_SCALE));
        let raw_freq = map_util_freq(clamped_util, limits.max_khz, cpu_max_cap);
        let target = resolve_freq(raw_freq, limits, FreqRelation::Closest)?;
        let changed =
            self.limits_changed || self.ignore_dl_rate_limit || target != self.next_freq_khz;
        self.limits_changed = false;
        self.ignore_dl_rate_limit = false;
        if !changed {
            return Ok(None);
        }
        self.next_freq_khz = target;
        self.last_freq_update_time = now_ns;
        Ok(Some(target))
    }
}

/// `performance` governor: always requests `policy.max_khz`.
#[inline]
pub const fn eval_performance(limits: PolicyLimits) -> Result<u32, CpufreqError> {
    if limits.min_khz > limits.max_khz || limits.max_khz == 0 {
        return Err(CpufreqError::InvalidLimits);
    }
    Ok(limits.max_khz)
}

/// `powersave` governor: always requests `policy.min_khz`.
#[inline]
pub const fn eval_powersave(limits: PolicyLimits) -> Result<u32, CpufreqError> {
    if limits.min_khz > limits.max_khz || limits.max_khz == 0 {
        return Err(CpufreqError::InvalidLimits);
    }
    Ok(limits.min_khz)
}

/// `userspace` governor: clamps a caller-supplied target frequency into `[min_khz, max_khz]`.
#[inline]
pub const fn eval_userspace(requested_khz: u32, limits: PolicyLimits) -> Result<u32, CpufreqError> {
    resolve_freq(requested_khz, limits, FreqRelation::Closest)
}

/// `conservative` governor incorporating Linux `v7.4` commit `0fa55c553917`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConservativeGovernor {
    /// Load threshold (`0..=100`) above which frequency increases by one step.
    pub up_threshold: u32,
    /// Load threshold (`0..=100`) below which frequency decreases by one step.
    pub down_threshold: u32,
    /// Frequency step size as a percentage of `policy.max_khz` (`0..=100`).
    pub freq_step_pct: u32,
    /// Number of consecutive low-load samples before downscaling (`1..=10`).
    pub sampling_down_factor: u32,
    /// Current skip counter for `sampling_down_factor`.
    pub down_skip: u32,
    /// Most recently requested frequency in kHz.
    pub requested_freq_khz: u32,
}

impl Default for ConservativeGovernor {
    fn default() -> Self {
        Self::new(0)
    }
}

impl ConservativeGovernor {
    /// Constructs a `conservative` governor with Linux default thresholds (`80/20`, `5%` step).
    pub const fn new(initial_freq_khz: u32) -> Self {
        Self {
            up_threshold: DEF_CONSERVATIVE_UP_THRESHOLD,
            down_threshold: DEF_CONSERVATIVE_DOWN_THRESHOLD,
            freq_step_pct: DEF_CONSERVATIVE_FREQ_STEP_PCT,
            sampling_down_factor: DEF_CONSERVATIVE_SAMPLING_DOWN_FACTOR,
            down_skip: 0,
            requested_freq_khz: initial_freq_khz,
        }
    }

    /// Validates and updates `up_threshold`, `down_threshold`, `freq_step_pct`, and `sampling_down_factor`.
    pub fn configure(
        &mut self,
        up_threshold: u32,
        down_threshold: u32,
        freq_step_pct: u32,
        sampling_down_factor: u32,
    ) -> Result<(), CpufreqError> {
        if up_threshold > 100
            || down_threshold > 100
            || down_threshold >= up_threshold
            || freq_step_pct > 100
            || sampling_down_factor == 0
            || sampling_down_factor > MAX_CONSERVATIVE_SAMPLING_DOWN_FACTOR
        {
            return Err(CpufreqError::InvalidConfig);
        }
        self.up_threshold = up_threshold;
        self.down_threshold = down_threshold;
        self.freq_step_pct = freq_step_pct;
        self.sampling_down_factor = sampling_down_factor;
        Ok(())
    }

    /// Computes one frequency step in kHz (matching Linux `get_freq_step()`).
    pub const fn freq_step_khz(&self, max_khz: u32) -> u32 {
        let step = ((self.freq_step_pct as u64) * (max_khz as u64) / 100) as u32;
        if step == 0 {
            DEF_CONSERVATIVE_FREQ_STEP_PCT
        } else {
            step
        }
    }

    /// Evaluates one `conservative` update step.
    ///
    /// **Linux `v7.4` `0fa55c553917`**: deferred `idle_periods` downscaling is applied
    /// **only** when `max_sample_load < self.down_threshold`. When updates are sparse on
    /// a shared policy (e.g. CPU 2 busy under `SCHED_EXT` while CPU 3 accumulates idle periods),
    /// deferred down steps must never outweigh an up step when sample load is outside the
    /// downscaling region.
    pub fn update(
        &mut self,
        limits: PolicyLimits,
        cur_freq_khz: u32,
        decision_load: u32,
        max_sample_load: u32,
        idle_periods: u32,
    ) -> Result<u32, CpufreqError> {
        limits.validate()?;
        if self.freq_step_pct == 0 {
            return resolve_freq(cur_freq_khz, limits, FreqRelation::Closest);
        }
        if self.requested_freq_khz > limits.max_khz || self.requested_freq_khz < limits.min_khz {
            self.requested_freq_khz = resolve_freq(cur_freq_khz, limits, FreqRelation::Closest)?;
        }

        let freq_step = self.freq_step_khz(limits.max_khz);

        // Linux v7.4 0fa55c553917: restrict deferred downscaling strictly to low sample load.
        if max_sample_load < self.down_threshold && idle_periods < u32::MAX && idle_periods > 0 {
            let freq_steps = idle_periods.saturating_mul(freq_step);
            if self.requested_freq_khz > limits.min_khz.saturating_add(freq_steps) {
                self.requested_freq_khz -= freq_steps;
            } else {
                self.requested_freq_khz = limits.min_khz;
            }
        }

        if decision_load > self.up_threshold {
            self.down_skip = 0;
            let next = self
                .requested_freq_khz
                .saturating_add(freq_step)
                .min(limits.max_khz);
            let resolved = resolve_freq(next, limits, FreqRelation::High)?;
            self.requested_freq_khz = resolved;
            return Ok(resolved);
        }

        self.down_skip = self.down_skip.saturating_add(1);
        if self.down_skip < self.sampling_down_factor {
            return Ok(self.requested_freq_khz);
        }
        self.down_skip = 0;

        if decision_load < self.down_threshold {
            let next = if self.requested_freq_khz > limits.min_khz.saturating_add(freq_step) {
                self.requested_freq_khz - freq_step
            } else {
                limits.min_khz
            };
            let resolved = resolve_freq(next, limits, FreqRelation::Low)?;
            self.requested_freq_khz = resolved;
            return Ok(resolved);
        }

        Ok(self.requested_freq_khz)
    }
}

/// Decision emitted by [`StealGovernor::evaluate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StealDecision {
    /// Steal ratio exceeds `high_threshold`; shrink preferred CPU mask by one active CPU.
    DecreasePreferred,
    /// Steal ratio falls below `low_threshold`; expand preferred CPU mask by one active CPU.
    IncreasePreferred,
    /// Steal ratio sits in the hysteresis band; keep preferred CPU mask unchanged.
    Hold,
}

/// Paravirtualized steal-time governor matching Linux `v7.4` `drivers/virt/steal_governor.c`.
///
/// Tracks a 64-CPU `preferred_mask` and enforces:
/// - `preferred_mask` is always a subset of `active_mask`;
/// - at least one active CPU remains preferred whenever `active_mask != 0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StealGovernor {
    /// Sampling interval in milliseconds (`100..=100_000`).
    pub interval_ms: u32,
    /// High steal threshold in basis points (`< 10_000`, default `500` == `5.00%`).
    pub high_threshold_bp: u32,
    /// Low steal threshold in basis points (`< high_threshold_bp`, default `200` == `2.00%`).
    pub low_threshold_bp: u32,
    /// Previous collective steal time sample in nanoseconds.
    pub prev_steal_ns: u64,
    /// Previous wall-clock timestamp in nanoseconds.
    pub prev_time_ns: u64,
    /// Bitmask of CPUs currently marked preferred.
    pub preferred_mask: u64,
}

impl Default for StealGovernor {
    fn default() -> Self {
        Self::new(0b1)
    }
}

impl StealGovernor {
    /// Constructs a [`StealGovernor`] with Linux defaults (`1000 ms`, `5%`/`2%`).
    pub const fn new(initial_active_mask: u64) -> Self {
        Self {
            interval_ms: DEF_STEAL_INTERVAL_MS,
            high_threshold_bp: DEF_STEAL_HIGH_THRESHOLD_BP,
            low_threshold_bp: DEF_STEAL_LOW_THRESHOLD_BP,
            prev_steal_ns: 0,
            prev_time_ns: 0,
            preferred_mask: initial_active_mask,
        }
    }

    /// Validates and updates sampling interval and basis-point thresholds.
    pub fn configure(
        &mut self,
        interval_ms: u32,
        high_threshold_bp: u32,
        low_threshold_bp: u32,
    ) -> Result<(), CpufreqError> {
        if !(MIN_STEAL_INTERVAL_MS..=MAX_STEAL_INTERVAL_MS).contains(&interval_ms)
            || high_threshold_bp >= STEAL_BP_SCALE
            || low_threshold_bp >= high_threshold_bp
        {
            return Err(CpufreqError::InvalidConfig);
        }
        self.interval_ms = interval_ms;
        self.high_threshold_bp = high_threshold_bp;
        self.low_threshold_bp = low_threshold_bp;
        Ok(())
    }

    /// Computes collective steal ratio in basis points (`0..=10_000`).
    pub const fn steal_ratio_bp(delta_steal_ns: u64, delta_time_ns: u64, active_cpus: u32) -> u32 {
        if delta_time_ns == 0 || active_cpus == 0 {
            return 0;
        }
        let denom = (delta_time_ns as u128) * (active_cpus as u128);
        let bp = ((delta_steal_ns as u128) * (STEAL_BP_SCALE as u128)) / denom;
        if bp > STEAL_BP_SCALE as u128 {
            STEAL_BP_SCALE
        } else {
            bp as u32
        }
    }

    /// Evaluates one steal sample and updates `self.preferred_mask` preserving invariants.
    pub fn evaluate(
        &mut self,
        now_ns: u64,
        total_steal_ns: u64,
        active_mask: u64,
    ) -> StealDecision {
        // Keep preferred strictly a subset of active.
        self.preferred_mask &= active_mask;
        if active_mask == 0 {
            return StealDecision::Hold;
        }
        // Guarantee at least one active CPU stays preferred.
        if self.preferred_mask == 0 {
            let lowest = active_mask.isolate_lowest_one();
            self.preferred_mask = lowest;
        }

        let delta_time = now_ns.saturating_sub(self.prev_time_ns);
        let delta_steal = total_steal_ns.saturating_sub(self.prev_steal_ns);
        self.prev_time_ns = now_ns;
        self.prev_steal_ns = total_steal_ns;

        let active_cpus = active_mask.count_ones();
        let ratio_bp = Self::steal_ratio_bp(delta_steal, delta_time, active_cpus);

        if ratio_bp > self.high_threshold_bp {
            if self.preferred_mask.count_ones() > 1 {
                let highest_bit = 1u64 << (63 - self.preferred_mask.leading_zeros());
                self.preferred_mask &= !highest_bit;
            }
            StealDecision::DecreasePreferred
        } else if ratio_bp < self.low_threshold_bp {
            let missing = active_mask & !self.preferred_mask;
            if missing != 0 {
                let lowest_missing = missing.isolate_lowest_one();
                self.preferred_mask |= lowest_missing;
            }
            StealDecision::IncreasePreferred
        } else {
            StealDecision::Hold
        }
    }

    /// Returns `true` if `preferred_mask` satisfies subset and non-empty-when-active invariants.
    #[inline]
    pub const fn invariants_hold(&self, active_mask: u64) -> bool {
        let subset = (self.preferred_mask & !active_mask) == 0;
        let non_empty = active_mask == 0 || self.preferred_mask != 0;
        subset && non_empty
    }
}
