//! Pure-safe `#![no_std]` Linux `v7.4` `uclamp`, `sched_attr` (`VER0`/`VER1`),
//! per-CPU `cpufreq` sysfs policy, and `amd_x3d_mode` state/validation primitives (`DAB-533`).

/// Maximum scheduler utilization/capacity scale (`SCHED_CAPACITY_SCALE = 1024`).
pub const SCHED_CAPACITY_SCALE: u32 = 1024;
/// `sizeof(struct sched_attr)` for `VER0` (without `util_{min,max}`).
pub const SCHED_ATTR_SIZE_VER0: u32 = 48;
/// `sizeof(struct sched_attr)` for `VER1` (with `util_{min,max}`).
pub const SCHED_ATTR_SIZE_VER1: u32 = 56;
/// Reset-on-fork scheduling flag (`SCHED_FLAG_RESET_ON_FORK`).
pub const SCHED_FLAG_RESET_ON_FORK: u64 = 0x01;
/// Keep existing scheduling policy (`SCHED_FLAG_KEEP_POLICY`).
pub const SCHED_FLAG_KEEP_POLICY: u64 = 0x08;
/// Keep existing scheduling parameters (`SCHED_FLAG_KEEP_PARAMS`).
pub const SCHED_FLAG_KEEP_PARAMS: u64 = 0x10;
/// Update `sched_util_min` (`SCHED_FLAG_UTIL_CLAMP_MIN`).
pub const SCHED_FLAG_UTIL_CLAMP_MIN: u64 = 0x20;
/// Update `sched_util_max` (`SCHED_FLAG_UTIL_CLAMP_MAX`).
pub const SCHED_FLAG_UTIL_CLAMP_MAX: u64 = 0x40;
/// Keep both policy and parameters (`SCHED_FLAG_KEEP_ALL`).
pub const SCHED_FLAG_KEEP_ALL: u64 = SCHED_FLAG_KEEP_POLICY | SCHED_FLAG_KEEP_PARAMS;
/// Update utilization clamp flags (`SCHED_FLAG_UTIL_CLAMP`).
pub const SCHED_FLAG_UTIL_CLAMP: u64 = SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX;
/// All `sched_flags` bits accepted by Moss `sched_setattr(2)`.
pub const SCHED_FLAG_ALL_SUPPORTED: u64 =
    SCHED_FLAG_RESET_ON_FORK | SCHED_FLAG_KEEP_ALL | SCHED_FLAG_UTIL_CLAMP;
/// Reset sentinel (`-1`) for `sched_util_min` / `sched_util_max`.
pub const UCLAMP_NONE: u32 = u32::MAX;
/// Fixed-point basis-point scale for cgroup v2 `cpu.uclamp.{min,max}` (`100.00% = 10_000`).
pub const UCLAMP_PERCENT_SCALE: u32 = 10_000;

/// Supported `cpufreq` governor names exposed via `scaling_available_governors`.
pub const AVAILABLE_GOVERNORS: &str = "performance powersave schedutil conservative userspace";
/// Supported AMD P-State EPP names exposed via `energy_performance_available_preferences`.
pub const AVAILABLE_EPPS: &str = "default performance balance_performance balance_power power";

/// Validation errors for `uclamp`, `cpufreq`, and `amd_x3d_mode` controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UclampError {
    /// Out-of-range value, malformed percent string, or violated ordering (`EINVAL`).
    InvalidValue,
}

/// Utilization clamp pair `(min, max)` in `[0..=SCHED_CAPACITY_SCALE]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UclampPair {
    /// Minimum utilization clamp (`0` = unrestricted floor).
    pub min: u32,
    /// Maximum utilization clamp (`1024` = unrestricted ceiling).
    pub max: u32,
}

impl Default for UclampPair {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl UclampPair {
    /// Unrestricted default clamp (`min = 0, max = 1024`).
    pub const DEFAULT: Self = Self {
        min: 0,
        max: SCHED_CAPACITY_SCALE,
    };

    /// Validates `min <= max <= SCHED_CAPACITY_SCALE`.
    #[inline]
    pub const fn new(min: u32, max: u32) -> Result<Self, UclampError> {
        if min > SCHED_CAPACITY_SCALE || max > SCHED_CAPACITY_SCALE || min > max {
            return Err(UclampError::InvalidValue);
        }
        Ok(Self { min, max })
    }

    /// Validates and applies a `sched_setattr(2)` `VER1` `uclamp` update onto `current`.
    ///
    /// Matches Linux `v7.4` semantics:
    /// - `SCHED_FLAG_UTIL_CLAMP_MIN` / `MAX` select which field(s) update.
    /// - `UCLAMP_NONE` (`u32::MAX`) resets `min` to `0` or `max` to `1024`.
    /// - Values above `1024` (other than `UCLAMP_NONE`) fail with `EINVAL`.
    /// - Final `min > max` fails with `EINVAL`.
    #[inline]
    pub const fn apply_sched_attr(
        current: Self,
        sched_flags: u64,
        req_min: u32,
        req_max: u32,
    ) -> Result<Self, UclampError> {
        let mut next_min = current.min;
        let mut next_max = current.max;

        if (sched_flags & SCHED_FLAG_UTIL_CLAMP_MIN) != 0 {
            next_min = if req_min == UCLAMP_NONE {
                0
            } else if req_min <= SCHED_CAPACITY_SCALE {
                req_min
            } else {
                return Err(UclampError::InvalidValue);
            };
        }

        if (sched_flags & SCHED_FLAG_UTIL_CLAMP_MAX) != 0 {
            next_max = if req_max == UCLAMP_NONE {
                SCHED_CAPACITY_SCALE
            } else if req_max <= SCHED_CAPACITY_SCALE {
                req_max
            } else {
                return Err(UclampError::InvalidValue);
            };
        }

        Self::new(next_min, next_max)
    }

    /// Computes a task's effective clamp restricted by its cgroup `[tg_min, tg_max]`
    /// matching Linux `v7.4` `uclamp_tg_restrict` (`kernel/sched/core.c:1742`).
    #[inline]
    pub const fn effective_in_group(self, tg: Self) -> Self {
        let lo = if tg.min <= SCHED_CAPACITY_SCALE {
            tg.min
        } else {
            0
        };
        let hi = if tg.max <= SCHED_CAPACITY_SCALE && tg.max >= lo {
            tg.max
        } else {
            SCHED_CAPACITY_SCALE
        };
        let tmin = if self.min < lo {
            lo
        } else if self.min > hi {
            hi
        } else {
            self.min
        };
        let tmax = if self.max < lo {
            lo
        } else if self.max > hi {
            hi
        } else {
            self.max
        };
        let eff_max = if tmax < tmin { tmin } else { tmax };
        Self {
            min: tmin,
            max: eff_max,
        }
    }
}

/// Converts basis points (`0..=10_000`, representing `0.00%..=100.00%`) to
/// `[0..=SCHED_CAPACITY_SCALE]` with round-to-nearest integer math.
#[inline]
pub const fn uclamp_bps_to_scale(bps: u32) -> Result<u32, UclampError> {
    if bps > UCLAMP_PERCENT_SCALE {
        return Err(UclampError::InvalidValue);
    }
    let scaled = ((bps as u64) * (SCHED_CAPACITY_SCALE as u64) + (UCLAMP_PERCENT_SCALE as u64 / 2))
        / (UCLAMP_PERCENT_SCALE as u64);
    Ok(if scaled > SCHED_CAPACITY_SCALE as u64 {
        SCHED_CAPACITY_SCALE
    } else {
        scaled as u32
    })
}

/// Converts `[0..=SCHED_CAPACITY_SCALE]` to basis points (`0..=10_000`).
#[inline]
pub const fn uclamp_scale_to_bps(scale: u32) -> u32 {
    let clamped = if scale > SCHED_CAPACITY_SCALE {
        SCHED_CAPACITY_SCALE
    } else {
        scale
    };
    (((clamped as u64) * (UCLAMP_PERCENT_SCALE as u64) + (SCHED_CAPACITY_SCALE as u64 / 2))
        / (SCHED_CAPACITY_SCALE as u64)) as u32
}

/// Parses a cgroup v2 `cpu.uclamp.{min,max}` string (`"max"` or `"0"`..`"100.00"`).
///
/// Returns `(scale_value, bps)` so callers can render the exact requested percent
/// back on read (matching Linux `v7.4` `cpu_uclamp_print`).
pub fn parse_uclamp_percent(input: &str) -> Result<(u32, u32), UclampError> {
    let s = input.trim_ascii();
    if s.is_empty() {
        return Err(UclampError::InvalidValue);
    }
    if s == "max" {
        return Ok((SCHED_CAPACITY_SCALE, UCLAMP_PERCENT_SCALE));
    }

    let bytes = s.as_bytes();
    let mut dot = None;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'.' {
            if dot.is_some() {
                return Err(UclampError::InvalidValue);
            }
            dot = Some(i);
        } else if !b.is_ascii_digit() {
            return Err(UclampError::InvalidValue);
        }
    }

    let (int_bytes, frac_bytes) = match dot {
        Some(idx) => (&bytes[..idx], &bytes[idx + 1..]),
        None => (bytes, &[][..]),
    };
    if int_bytes.is_empty() || int_bytes.len() > 3 || frac_bytes.len() > 2 {
        return Err(UclampError::InvalidValue);
    }
    if dot.is_some() && frac_bytes.is_empty() {
        return Err(UclampError::InvalidValue);
    }

    let mut int_part: u32 = 0;
    for &b in int_bytes {
        int_part = int_part * 10 + u32::from(b - b'0');
    }
    let frac_part: u32 = match frac_bytes.len() {
        0 => 0,
        1 => u32::from(frac_bytes[0] - b'0') * 10,
        2 => u32::from(frac_bytes[0] - b'0') * 10 + u32::from(frac_bytes[1] - b'0'),
        _ => return Err(UclampError::InvalidValue),
    };

    let bps = int_part * 100 + frac_part;
    if bps > UCLAMP_PERCENT_SCALE {
        return Err(UclampError::InvalidValue);
    }
    let scale = uclamp_bps_to_scale(bps)?;
    Ok((scale, bps))
}

/// Formats a `cpu.uclamp.{min,max}` value into a caller-provided stack buffer.
///
/// Emits `"max\n"` when `scale == SCHED_CAPACITY_SCALE`, else `"<int>.<frac2>\n"`.
#[must_use]
pub fn format_uclamp_percent_into(scale: u32, bps: u32, out: &mut [u8; 8]) -> usize {
    if scale >= SCHED_CAPACITY_SCALE {
        out[..4].copy_from_slice(b"max\n");
        return 4;
    }
    let clamped_bps = if bps > UCLAMP_PERCENT_SCALE {
        UCLAMP_PERCENT_SCALE
    } else {
        bps
    };
    let int_part = clamped_bps / 100;
    let frac_part = clamped_bps % 100;
    let mut pos = 0usize;
    if int_part >= 100 {
        out[pos] = b'1';
        pos += 1;
        out[pos] = b'0';
        pos += 1;
        out[pos] = b'0';
        pos += 1;
    } else if int_part >= 10 {
        out[pos] = b'0' + (int_part / 10) as u8;
        pos += 1;
        out[pos] = b'0' + (int_part % 10) as u8;
        pos += 1;
    } else {
        out[pos] = b'0' + int_part as u8;
        pos += 1;
    }
    out[pos] = b'.';
    pos += 1;
    out[pos] = b'0' + (frac_part / 10) as u8;
    pos += 1;
    out[pos] = b'0' + (frac_part % 10) as u8;
    pos += 1;
    out[pos] = b'\n';
    pos + 1
}

/// AMD 3D V-Cache optimizer mode (`drivers/platform/x86/amd/x3d_vcache.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AmdX3dMode {
    /// Prioritize cores on the higher-frequency CCD (`"frequency"`).
    Frequency = 0,
    /// Prioritize cores on the larger 3D V-Cache CCD (`"cache"`).
    Cache = 1,
}

impl AmdX3dMode {
    /// Returns the Linux `sysfs` string representation without trailing newline.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Frequency => "frequency",
            Self::Cache => "cache",
        }
    }

    /// Parses `"frequency"` or `"cache"` (ignoring surrounding ASCII whitespace).
    #[inline]
    pub fn parse(input: &str) -> Result<Self, UclampError> {
        match input.trim_ascii() {
            "frequency" => Ok(Self::Frequency),
            "cache" => Ok(Self::Cache),
            _ => Err(UclampError::InvalidValue),
        }
    }
}

/// Pure-safe per-CPU `/sys/devices/system/cpu/cpuN/cpufreq/*` policy state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpufreqPolicyState {
    /// Hardware minimum frequency in kHz (`cpuinfo_min_freq`).
    pub cpuinfo_min_freq: u32,
    /// Hardware maximum frequency in kHz (`cpuinfo_max_freq`).
    pub cpuinfo_max_freq: u32,
    /// Active policy minimum frequency in kHz (`scaling_min_freq`).
    pub scaling_min_freq: u32,
    /// Active policy maximum frequency in kHz (`scaling_max_freq`).
    pub scaling_max_freq: u32,
    /// Current target frequency in kHz (`scaling_cur_freq`).
    pub scaling_cur_freq: u32,
    /// Active governor index into supported governor list.
    governor_idx: u8,
    /// Active EPP index into supported EPP list.
    epp_idx: u8,
}

const GOVERNOR_NAMES: [&str; 5] = [
    "performance",
    "powersave",
    "schedutil",
    "conservative",
    "userspace",
];

const EPP_NAMES: [&str; 5] = [
    "default",
    "performance",
    "balance_performance",
    "balance_power",
    "power",
];

impl CpufreqPolicyState {
    /// Creates a new valid cpufreq policy clamped so `min <= max`.
    #[inline]
    pub const fn new(cpuinfo_min_freq: u32, cpuinfo_max_freq: u32) -> Self {
        let hi = if cpuinfo_max_freq >= cpuinfo_min_freq {
            cpuinfo_max_freq
        } else {
            cpuinfo_min_freq
        };
        Self {
            cpuinfo_min_freq,
            cpuinfo_max_freq: hi,
            scaling_min_freq: cpuinfo_min_freq,
            scaling_max_freq: hi,
            scaling_cur_freq: hi,
            governor_idx: 2, // schedutil
            epp_idx: 2,      // balance_performance
        }
    }

    /// Updates `scaling_min_freq`, enforcing `cpuinfo_min <= min <= scaling_max`.
    #[inline]
    pub fn set_scaling_min_freq(&mut self, freq_khz: u32) -> Result<(), UclampError> {
        if freq_khz < self.cpuinfo_min_freq || freq_khz > self.scaling_max_freq {
            return Err(UclampError::InvalidValue);
        }
        self.scaling_min_freq = freq_khz;
        if self.scaling_cur_freq < freq_khz {
            self.scaling_cur_freq = freq_khz;
        }
        Ok(())
    }

    /// Updates `scaling_max_freq`, enforcing `scaling_min <= max <= cpuinfo_max`.
    #[inline]
    pub fn set_scaling_max_freq(&mut self, freq_khz: u32) -> Result<(), UclampError> {
        if freq_khz < self.scaling_min_freq || freq_khz > self.cpuinfo_max_freq {
            return Err(UclampError::InvalidValue);
        }
        self.scaling_max_freq = freq_khz;
        if self.scaling_cur_freq > freq_khz {
            self.scaling_cur_freq = freq_khz;
        }
        Ok(())
    }

    /// Returns the active governor name (`scaling_governor`).
    #[inline]
    pub fn governor(&self) -> &'static str {
        GOVERNOR_NAMES[(self.governor_idx as usize).min(GOVERNOR_NAMES.len() - 1)]
    }

    /// Validates and updates `scaling_governor`.
    pub fn set_governor(&mut self, raw: &str) -> Result<(), UclampError> {
        let name = raw.trim_ascii();
        let idx = GOVERNOR_NAMES
            .iter()
            .position(|&g| g == name)
            .ok_or(UclampError::InvalidValue)?;
        self.governor_idx = idx as u8;
        Ok(())
    }

    /// Returns the active EPP string (`energy_performance_preference`).
    #[inline]
    pub fn epp(&self) -> &'static str {
        EPP_NAMES[(self.epp_idx as usize).min(EPP_NAMES.len() - 1)]
    }

    /// Validates and updates `energy_performance_preference`.
    pub fn set_epp(&mut self, raw: &str) -> Result<(), UclampError> {
        let name = raw.trim_ascii();
        let idx = EPP_NAMES
            .iter()
            .position(|&e| e == name)
            .ok_or(UclampError::InvalidValue)?;
        self.epp_idx = idx as u8;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uclamp_sched_attr_validation_and_tg_restrict() {
        let d = UclampPair::DEFAULT;
        assert_eq!(
            UclampPair::apply_sched_attr(d, SCHED_FLAG_UTIL_CLAMP_MIN, 256, 0),
            Ok(UclampPair {
                min: 256,
                max: 1024
            })
        );
        assert_eq!(
            UclampPair::apply_sched_attr(
                UclampPair { min: 256, max: 512 },
                SCHED_FLAG_UTIL_CLAMP_MAX,
                0,
                128
            ),
            Err(UclampError::InvalidValue)
        );
        assert_eq!(
            UclampPair::apply_sched_attr(d, SCHED_FLAG_UTIL_CLAMP_MAX, 0, 1025),
            Err(UclampError::InvalidValue)
        );
        assert_eq!(
            UclampPair::apply_sched_attr(
                UclampPair { min: 300, max: 700 },
                SCHED_FLAG_UTIL_CLAMP,
                UCLAMP_NONE,
                UCLAMP_NONE
            ),
            Ok(UclampPair::DEFAULT)
        );

        let task = UclampPair { min: 100, max: 900 };
        let tg = UclampPair { min: 200, max: 600 };
        assert_eq!(
            task.effective_in_group(tg),
            UclampPair { min: 200, max: 600 }
        );
    }

    #[test]
    fn uclamp_percent_parse_and_format() {
        assert_eq!(parse_uclamp_percent("max\n"), Ok((1024, 10_000)));
        assert_eq!(parse_uclamp_percent("0"), Ok((0, 0)));
        assert_eq!(parse_uclamp_percent("50.00"), Ok((512, 5000)));
        assert_eq!(parse_uclamp_percent("12.5"), Ok((128, 1250)));
        assert_eq!(parse_uclamp_percent("100"), Ok((1024, 10_000)));
        assert_eq!(
            parse_uclamp_percent("100.01"),
            Err(UclampError::InvalidValue)
        );
        assert_eq!(
            parse_uclamp_percent("12.345"),
            Err(UclampError::InvalidValue)
        );
        assert_eq!(parse_uclamp_percent("12."), Err(UclampError::InvalidValue));
        assert_eq!(parse_uclamp_percent("-1"), Err(UclampError::InvalidValue));
        assert_eq!(parse_uclamp_percent(""), Err(UclampError::InvalidValue));

        let mut buf = [0u8; 8];
        let n = format_uclamp_percent_into(1024, 10_000, &mut buf);
        assert_eq!(&buf[..n], b"max\n");
        let n = format_uclamp_percent_into(512, 5000, &mut buf);
        assert_eq!(&buf[..n], b"50.00\n");
        let n = format_uclamp_percent_into(5, 49, &mut buf);
        assert_eq!(&buf[..n], b"0.49\n");
        assert_eq!(uclamp_scale_to_bps(512), 5000);
    }

    #[test]
    fn amd_x3d_mode_and_cpufreq_policy_state() {
        assert_eq!(AmdX3dMode::parse("frequency\n"), Ok(AmdX3dMode::Frequency));
        assert_eq!(AmdX3dMode::parse("cache"), Ok(AmdX3dMode::Cache));
        assert_eq!(AmdX3dMode::Frequency.as_str(), "frequency");
        assert_eq!(AmdX3dMode::Cache.as_str(), "cache");
        assert_eq!(
            AmdX3dMode::parse("balanced"),
            Err(UclampError::InvalidValue)
        );

        let mut p = CpufreqPolicyState::new(600_000, 5_700_000);
        assert_eq!(p.governor(), "schedutil");
        assert_eq!(p.epp(), "balance_performance");
        assert_eq!(
            p.set_scaling_min_freq(500_000),
            Err(UclampError::InvalidValue)
        );
        assert_eq!(
            p.set_scaling_max_freq(6_000_000),
            Err(UclampError::InvalidValue)
        );
        p.set_scaling_max_freq(4_000_000).unwrap();
        assert_eq!(p.scaling_cur_freq, 4_000_000);
        assert_eq!(
            p.set_scaling_min_freq(4_100_000),
            Err(UclampError::InvalidValue)
        );
        p.set_scaling_min_freq(1_200_000).unwrap();
        p.set_governor("performance\n").unwrap();
        p.set_epp("power").unwrap();
        assert_eq!(p.governor(), "performance");
        assert_eq!(p.epp(), "power");
        assert_eq!(p.set_governor("turbo"), Err(UclampError::InvalidValue));
        assert_eq!(p.set_epp("max"), Err(UclampError::InvalidValue));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::solver(cadical)]
    fn kani_uclamp_validate_and_effective_ordered() {
        let cur_min: u32 = kani::any();
        let cur_max: u32 = kani::any();
        let flags: u64 = kani::any();
        let req_min: u32 = kani::any();
        let req_max: u32 = kani::any();
        let tg_min: u32 = kani::any();
        let tg_max: u32 = kani::any();

        if let Ok(cur) = UclampPair::new(cur_min, cur_max) {
            if let Ok(next) = UclampPair::apply_sched_attr(cur, flags, req_min, req_max) {
                assert!(next.min <= next.max && next.max <= SCHED_CAPACITY_SCALE);
                let eff = next.effective_in_group(UclampPair {
                    min: tg_min,
                    max: tg_max,
                });
                assert!(eff.min <= eff.max && eff.max <= SCHED_CAPACITY_SCALE);
            }
        }
    }

    #[kani::proof]
    #[kani::solver(cadical)]
    fn kani_uclamp_bps_conversion_bounded() {
        let bps: u32 = kani::any();
        if let Ok(scale) = uclamp_bps_to_scale(bps) {
            assert!(bps <= UCLAMP_PERCENT_SCALE);
            assert!(scale <= SCHED_CAPACITY_SCALE);
        } else {
            assert!(bps > UCLAMP_PERCENT_SCALE);
        }
        let s: u32 = kani::any();
        assert!(uclamp_scale_to_bps(s) <= UCLAMP_PERCENT_SCALE);
    }

    #[kani::proof]
    #[kani::solver(cadical)]
    fn kani_cpufreq_policy_bounds_preserved() {
        let hw_min: u32 = kani::any();
        let hw_max: u32 = kani::any();
        let new_min: u32 = kani::any();
        let new_max: u32 = kani::any();

        let mut p = CpufreqPolicyState::new(hw_min, hw_max);
        let _ = p.set_scaling_max_freq(new_max);
        let _ = p.set_scaling_min_freq(new_min);
        assert!(p.cpuinfo_min_freq <= p.scaling_min_freq);
        assert!(p.scaling_min_freq <= p.scaling_cur_freq);
        assert!(p.scaling_cur_freq <= p.scaling_max_freq);
        assert!(p.scaling_max_freq <= p.cpuinfo_max_freq);
    }
}
