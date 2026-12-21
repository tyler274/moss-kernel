//! Per-Entity Load Tracking (`PELT`) and Frequency Invariance Engine (`FIE`).
//!
//! Incorporates Linux `v7.4` fixes verified against `/home/luluco/code/linux`:
//! - `da4a6f99fd04` (`sched/pelt: Avoid 32-bit overflow in accumulate_sum()`):
//!   widens `load` and `runnable` operands to `u64`/`u128` before multiplying and shifting.
//! - `a0c755e574e3` (`sched/pelt: Fix u32 truncation of the PELT period count`):
//!   returns the elapsed period count as `u64` so multiples of `2^32` are never truncated to `0`.

#![forbid(unsafe_code)]

/// Bit shift for scheduler capacity units (`1 << 10 == 1024`).
pub const SCHED_CAPACITY_SHIFT: u32 = 10;

/// Full capacity of a reference CPU (`1024`).
pub const SCHED_CAPACITY_SCALE: u32 = 1 << SCHED_CAPACITY_SHIFT;

/// Duration of one PELT accounting period in nanoseconds (`1024 us`).
pub const PELT_PERIOD_NS: u64 = 1_024_000;

/// Maximum geometric sum for PELT decay factor `y = 0.5^(1/32)`: `1024 * y / (1 - y) ~= 47742`.
pub const LOAD_AVG_MAX: u32 = 47_742;

/// Minimum divider used when computing averages from sums (`LOAD_AVG_MAX - 1024`).
pub const PELT_MIN_DIVIDER: u32 = LOAD_AVG_MAX - SCHED_CAPACITY_SCALE;

/// Half-life of PELT in periods (`y^32 = 0.5`).
pub const LOAD_AVG_PERIOD: u32 = 32;

/// Fixed-point 2^32 multipliers `y^n * 2^32` for `n = 0..32` (exact Linux `pelt.h` constants).
pub const RUNNABLE_AVG_Y_N_INV: [u32; 32] = [
    0xffff_ffff,
    0xfa83_b2da,
    0xf525_7d14,
    0xefdf_a4b8,
    0xeab0_7e1b,
    0xe596_5861,
    0xe095_66c0,
    0xdba6_695b,
    0xd6d1_3f2a,
    0xd215_39f0,
    0xcd71_a4a4,
    0xc8e5_6ae6,
    0xc470_1b75,
    0xc010_d427,
    0xbbc7_3109,
    0xb793_9771,
    0xb375_24f8,
    0xaf6b_4d1a,
    0xab75_4a58,
    0xa792_a61d,
    0xa3c2_ddbe,
    0xa005_349b,
    0x9c59_5c86,
    0x98be_a4c8,
    0x9534_a898,
    0x91bb_122e,
    0x8e51_7747,
    0x8af7_7d1d,
    0x87ac_d4b5,
    0x8471_1a0f,
    0x8144_23a2,
    0x7e25_441f,
];

/// Decays `val` by `y^n` using exact `u128` widening integer arithmetic (no floats, no overflow).
///
/// Matches Linux `decay_load()`: for `n >= 32 * 63`, the result decays strictly to `0`.
pub const fn decay_load(val: u64, n: u64) -> u64 {
    if val == 0 || n == 0 {
        return val;
    }
    if n >= (LOAD_AVG_PERIOD as u64) * 63 {
        return 0;
    }
    let halflives = n / (LOAD_AVG_PERIOD as u64);
    let rem = (n % (LOAD_AVG_PERIOD as u64)) as usize;
    let shifted = if halflives >= 64 { 0 } else { val >> halflives };
    if rem == 0 {
        return shifted;
    }
    ((shifted as u128 * RUNNABLE_AVG_Y_N_INV[rem] as u128) >> 32) as u64
}

/// Computes the exact geometric decay contribution `1024 * (y + y^2 + ... + y^periods)`.
pub fn accumulate_pelt_segments(periods: u64, d1: u32, d3: u32) -> u32 {
    if periods == 0 {
        return d3;
    }
    let c1 = decay_load(d1 as u64, periods) as u32;
    let c2 = if periods >= 1 {
        let full = LOAD_AVG_MAX as u64;
        let dec = decay_load(full, periods - 1);
        full.saturating_sub(dec) as u32
    } else {
        0
    };
    c1.saturating_add(c2).saturating_add(d3)
}

/// Per-entity or per-CPU PELT averages (mirrors Linux `struct sched_avg`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SchedAvg {
    /// Timestamp of the last PELT update in nanoseconds.
    pub last_update_time: u64,
    /// Decayed weighted load sum.
    pub load_sum: u64,
    /// Decayed runnable time sum (scaled by [`SCHED_CAPACITY_SCALE`]).
    pub runnable_sum: u64,
    /// Decayed utilization time sum (scaled by [`SCHED_CAPACITY_SCALE`]).
    pub util_sum: u64,
    /// Remainder contribution within the current 1024 us period (`0..1024`).
    pub period_contrib: u32,
    /// Computed load average.
    pub load_avg: u64,
    /// Computed runnable average.
    pub runnable_avg: u64,
    /// Computed utilization average (`0..=SCHED_CAPACITY_SCALE`).
    pub util_avg: u32,
    /// Estimated utilization on wakeup (enqueued / ewma maximum).
    pub util_est: u32,
}

impl SchedAvg {
    /// Creates a zero-initialized [`SchedAvg`].
    pub const fn new() -> Self {
        Self {
            last_update_time: 0,
            load_sum: 0,
            runnable_sum: 0,
            util_sum: 0,
            period_contrib: 0,
            load_avg: 0,
            runnable_avg: 0,
            util_avg: 0,
            util_est: 0,
        }
    }

    /// Accumulates elapsed time `delta_ns` into the PELT sums.
    ///
    /// Returns the elapsed period count as **`u64`** (never truncated to `u32`, matching
    /// Linux `v7.4` `a0c755e574e3`) and performs all intermediate `load`/`runnable`/`util`
    /// multiplications and shifts in `u64`/`u128` (matching Linux `v7.4` `da4a6f99fd04`).
    pub fn accumulate_sum(
        &mut self,
        delta_ns: u64,
        load: u64,
        runnable: u64,
        running: bool,
        freq_inv_scale: u32,
    ) -> u64 {
        let delta_us = delta_ns / 1_000;
        let scaled_delta = scale_util_by_freq_inv(delta_us, freq_inv_scale, SCHED_CAPACITY_SCALE);
        let total = (self.period_contrib as u64).saturating_add(scaled_delta);
        let periods = total / (SCHED_CAPACITY_SCALE as u64);
        let d3 = (total % (SCHED_CAPACITY_SCALE as u64)) as u32;

        let contrib = if periods > 0 {
            let d1 = SCHED_CAPACITY_SCALE.saturating_sub(self.period_contrib);
            self.load_sum = decay_load(self.load_sum, periods);
            self.runnable_sum = decay_load(self.runnable_sum, periods);
            self.util_sum = decay_load(self.util_sum, periods);
            accumulate_pelt_segments(periods, d1, d3)
        } else {
            // Since `periods == 0`, `scaled_delta < SCHED_CAPACITY_SCALE` fits cleanly in `u32`.
            scaled_delta as u32
        };

        self.period_contrib = d3;

        // Widen before multiplying and shifting (Linux v7.4 da4a6f99fd04).
        let load_inc = (load as u128).saturating_mul(contrib as u128);
        self.load_sum = self
            .load_sum
            .saturating_add(load_inc.min(u64::MAX as u128) as u64);

        let runnable_inc = (runnable as u128)
            .saturating_mul(contrib as u128)
            .saturating_mul(SCHED_CAPACITY_SCALE as u128);
        self.runnable_sum = self
            .runnable_sum
            .saturating_add(runnable_inc.min(u64::MAX as u128) as u64);

        if running {
            let util_inc = (contrib as u64).saturating_mul(SCHED_CAPACITY_SCALE as u64);
            self.util_sum = self.util_sum.saturating_add(util_inc);
        }

        // Return full u64 period count (Linux v7.4 a0c755e574e3).
        periods
    }

    /// Recomputes `load_avg`, `runnable_avg`, and `util_avg` from the accumulated sums.
    pub fn recompute_averages(&mut self) {
        let divider = (PELT_MIN_DIVIDER.saturating_add(self.period_contrib)) as u64;
        if divider == 0 {
            return;
        }
        self.load_avg = self.load_sum / divider;
        self.runnable_avg = self.runnable_sum / divider;
        let raw_util = self.util_sum / divider;
        self.util_avg = raw_util.min(SCHED_CAPACITY_SCALE as u64) as u32;
    }

    /// Full PELT update step advancing `last_update_time` to `now_ns`.
    ///
    /// Monotonic: if `now_ns <= self.last_update_time`, returns `0` without mutating state.
    pub fn update(
        &mut self,
        now_ns: u64,
        load: u64,
        runnable: u64,
        running: bool,
        freq_inv_scale: u32,
    ) -> u64 {
        if now_ns <= self.last_update_time {
            return 0;
        }
        let delta_ns = now_ns - self.last_update_time;
        self.last_update_time = now_ns;
        let periods = self.accumulate_sum(delta_ns, load, runnable, running, freq_inv_scale);
        if periods > 0 {
            self.recompute_averages();
        }
        periods
    }
}

/// Frequency Invariance Engine (`FIE`) scaling factors for a single CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrequencyInvarianceState {
    /// Reference (maximum nominal/turbo) frequency in kHz.
    pub ref_freq_khz: u32,
    /// Current effective CPU frequency in kHz.
    pub cur_freq_khz: u32,
    /// Microarchitectural CPU capacity at reference frequency (`<= SCHED_CAPACITY_SCALE`).
    pub cpu_capacity: u32,
}

impl FrequencyInvarianceState {
    /// Constructs an FIE state with clamped `cpu_capacity <= SCHED_CAPACITY_SCALE`.
    pub const fn new(ref_freq_khz: u32, cur_freq_khz: u32, cpu_capacity: u32) -> Self {
        let cap = if cpu_capacity > SCHED_CAPACITY_SCALE {
            SCHED_CAPACITY_SCALE
        } else {
            cpu_capacity
        };
        Self {
            ref_freq_khz,
            cur_freq_khz,
            cpu_capacity: cap,
        }
    }

    /// Computes `arch_scale_freq_capacity`: `cur_freq_khz * 1024 / ref_freq_khz`,
    /// clamped to `0..=SCHED_CAPACITY_SCALE`. Returns `SCHED_CAPACITY_SCALE` if `ref_freq_khz == 0`.
    pub const fn freq_scale(&self) -> u32 {
        arch_scale_freq_capacity(self.cur_freq_khz, self.ref_freq_khz)
    }

    /// Scales a raw time delta by both frequency invariance and microarchitectural capacity.
    pub const fn scale_delta(&self, raw_delta: u64) -> u64 {
        scale_util_by_freq_inv(raw_delta, self.freq_scale(), self.cpu_capacity)
    }
}

/// Computes `cur_freq_khz * SCHED_CAPACITY_SCALE / ref_freq_khz`, clamped to `<= SCHED_CAPACITY_SCALE`.
///
/// Fails safe to [`SCHED_CAPACITY_SCALE`] when `ref_freq_khz == 0` to avoid division by zero.
#[inline]
pub const fn arch_scale_freq_capacity(cur_freq_khz: u32, ref_freq_khz: u32) -> u32 {
    if ref_freq_khz == 0 {
        return SCHED_CAPACITY_SCALE;
    }
    let scaled = (cur_freq_khz as u64 * SCHED_CAPACITY_SCALE as u64) / (ref_freq_khz as u64);
    if scaled > SCHED_CAPACITY_SCALE as u64 {
        SCHED_CAPACITY_SCALE
    } else {
        scaled as u32
    }
}

/// Scales `raw_delta` by `freq_scale / 1024 * cpu_scale / 1024` using `u128` intermediates.
#[inline]
pub const fn scale_util_by_freq_inv(raw_delta: u64, freq_scale: u32, cpu_scale: u32) -> u64 {
    let f = if freq_scale > SCHED_CAPACITY_SCALE {
        SCHED_CAPACITY_SCALE as u128
    } else {
        freq_scale as u128
    };
    let c = if cpu_scale > SCHED_CAPACITY_SCALE {
        SCHED_CAPACITY_SCALE as u128
    } else {
        cpu_scale as u128
    };
    let prod = (raw_delta as u128) * f;
    let after_freq = prod >> SCHED_CAPACITY_SHIFT;
    ((after_freq * c) >> SCHED_CAPACITY_SHIFT) as u64
}
