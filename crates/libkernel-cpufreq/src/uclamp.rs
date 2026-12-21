//! Utilization clamping (`uclamp`) and Energy Performance Preference (`EPP`).

#![forbid(unsafe_code)]

use crate::CpufreqError;
use crate::pelt::SCHED_CAPACITY_SCALE;

/// Number of `uclamp` aggregation buckets (`0..=20`, matching Linux `CONFIG_UCLAMP_BUCKETS_COUNT`).
pub const UCLAMP_BUCKETS: usize = 20;

/// Width of each `uclamp` bucket in capacity units (`1024 / 20 == 51`).
pub const UCLAMP_BUCKET_DELTA: u32 = SCHED_CAPACITY_SCALE / (UCLAMP_BUCKETS as u32);

/// Clamp kind matching Linux `enum uclamp_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UclampId {
    /// Minimum performance floor (`uclamp_min`).
    Min,
    /// Maximum performance ceiling (`uclamp_max`).
    Max,
}

/// Validated utilization clamp pair enforcing `0 <= min <= max <= SCHED_CAPACITY_SCALE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UclampRange {
    /// Lower utilization clamp (`0..=SCHED_CAPACITY_SCALE`).
    pub min: u32,
    /// Upper utilization clamp (`0..=SCHED_CAPACITY_SCALE`).
    pub max: u32,
}

impl Default for UclampRange {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl UclampRange {
    /// Unconstrained default range (`0..=1024`).
    pub const DEFAULT: Self = Self {
        min: 0,
        max: SCHED_CAPACITY_SCALE,
    };

    /// Validates and constructs a [`UclampRange`].
    pub const fn new(min: u32, max: u32) -> Result<Self, CpufreqError> {
        if min > SCHED_CAPACITY_SCALE || max > SCHED_CAPACITY_SCALE || min > max {
            return Err(CpufreqError::InvalidClamp);
        }
        Ok(Self { min, max })
    }

    /// Clamps `util` strictly into `[self.min, self.max]`.
    #[inline]
    pub const fn clamp(self, util: u32) -> u32 {
        if util < self.min {
            self.min
        } else if util > self.max {
            self.max
        } else {
            util
        }
    }

    /// Maps a clamp value to its bucket index (`0..=UCLAMP_BUCKETS - 1`).
    #[inline]
    pub const fn bucket_id(value: u32) -> usize {
        if value >= SCHED_CAPACITY_SCALE {
            return UCLAMP_BUCKETS - 1;
        }
        let idx = (value / UCLAMP_BUCKET_DELTA) as usize;
        if idx >= UCLAMP_BUCKETS {
            UCLAMP_BUCKETS - 1
        } else {
            idx
        }
    }
}

/// Computes the effective task `uclamp` range under cgroup (`tg`) and system restrictions.
///
/// Mirrors Linux `uclamp_tg_restrict()`:
/// - Both `task.min` and `task.max` are capped by `tg.max` and `sys.max`.
/// - `eff_min` is bounded below by `tg.min` (up to the effective ceiling).
/// - Always guarantees `0 <= eff.min <= eff.max <= SCHED_CAPACITY_SCALE`.
pub const fn effective_uclamp_range(
    task: UclampRange,
    tg: UclampRange,
    sys: UclampRange,
) -> UclampRange {
    let cap_max = min_u32(min_u32(task.max, tg.max), sys.max);
    let raised_min = max_u32(task.min, tg.min);
    let bounded_min = min_u32(max_u32(raised_min, sys.min), cap_max);
    let safe_max = if cap_max > SCHED_CAPACITY_SCALE {
        SCHED_CAPACITY_SCALE
    } else {
        cap_max
    };
    let safe_min = if bounded_min > safe_max {
        safe_max
    } else {
        bounded_min
    };
    UclampRange {
        min: safe_min,
        max: safe_max,
    }
}

#[inline]
const fn min_u32(a: u32, b: u32) -> u32 {
    if a < b { a } else { b }
}

#[inline]
const fn max_u32(a: u32, b: u32) -> u32 {
    if a > b { a } else { b }
}

/// Energy Performance Preference (`EPP`) hint (`0` = max performance, `255` = max power saving).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EppHint {
    /// `0x00`: maximum performance (`"performance"`).
    Performance,
    /// `0x80`: balanced performance (`"balance_performance"` / `"default"`).
    BalancePerformance,
    /// `0xC0`: balanced power saving (`"balance_power"`).
    BalancePower,
    /// `0xFF`: maximum power saving (`"power"`).
    Power,
    /// Raw custom EPP byte (`0..=255`).
    Custom(u8),
}

impl EppHint {
    /// Returns the architectural 8-bit EPP register value (`0` = perf, `255` = power).
    #[inline]
    pub const fn to_raw(self) -> u8 {
        match self {
            Self::Performance => 0x00,
            Self::BalancePerformance => 0x80,
            Self::BalancePower => 0xC0,
            Self::Power => 0xFF,
            Self::Custom(v) => v,
        }
    }

    /// Parses a raw 8-bit EPP value into the canonical variant.
    #[inline]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0x00 => Self::Performance,
            0x80 => Self::BalancePerformance,
            0xC0 => Self::BalancePower,
            0xFF => Self::Power,
            other => Self::Custom(other),
        }
    }

    /// Parses a sysfs `energy_performance_preference` string.
    pub fn parse_name(name: &str) -> Result<Self, CpufreqError> {
        match name {
            "performance" => Ok(Self::Performance),
            "balance_performance" | "default" => Ok(Self::BalancePerformance),
            "balance_power" => Ok(Self::BalancePower),
            "power" => Ok(Self::Power),
            _ => Err(CpufreqError::InvalidEpp),
        }
    }

    /// Returns the canonical sysfs string for standard presets (or `"custom"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Performance => "performance",
            Self::BalancePerformance => "balance_performance",
            Self::BalancePower => "balance_power",
            Self::Power => "power",
            Self::Custom(_) => "custom",
        }
    }

    /// Linearly maps this EPP preference onto `[min_khz, max_khz]`.
    ///
    /// `0x00` yields `max_khz`; `0xFF` yields `min_khz`. Always returns a value in `[min_khz, max_khz]`.
    pub const fn target_freq_khz(self, min_khz: u32, max_khz: u32) -> u32 {
        let (lo, hi) = if min_khz <= max_khz {
            (min_khz, max_khz)
        } else {
            (max_khz, min_khz)
        };
        let span = (hi - lo) as u64;
        let perf_weight = (255u8 - self.to_raw()) as u64;
        lo + ((span * perf_weight) / 255) as u32
    }
}
