//! Device Tree `capacity-dmips-mhz` normalizer (`drivers/base/arch_topology.c`).
//!
//! Normalizes per-hart raw DMIPS/MHz × frequency values into the scheduler's
//! `[1, SCHED_CAPACITY_SCALE]` (`1..=1024`) range using overflow-free `u128` math.

use crate::RvCpufreqError;

/// Linux `SCHED_CAPACITY_SHIFT` (`10`).
pub const SCHED_CAPACITY_SHIFT: u32 = 10;
/// Linux `SCHED_CAPACITY_SCALE` (`1 << 10 = 1024`).
pub const SCHED_CAPACITY_SCALE: u64 = 1u64 << SCHED_CAPACITY_SHIFT;

/// Per-hart raw DT capacity input (`capacity-dmips-mhz` and reference clock in kHz).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuRawCapacity {
    /// Logical hart/CPU index.
    pub cpu_id: u32,
    /// Raw DT `capacity-dmips-mhz` property value (must be non-zero).
    pub dmips_mhz: u32,
    /// Reference frequency in kHz (`0` treats all harts as sharing the same frequency).
    pub freq_khz: u64,
}

/// Fill `out` with the uniform fallback capacity (`SCHED_CAPACITY_SCALE = 1024`).
pub fn fallback_uniform(out: &mut [u64]) {
    for slot in out {
        *slot = SCHED_CAPACITY_SCALE;
    }
}

/// Normalize `raw` capacities into `out` (`out.len() >= raw.len()`).
///
/// Mirrors `drivers/base/arch_topology.c`:
/// - Uses `raw_capacity[i] * max(freq_khz[i], 1)` when frequencies are provided.
/// - Returns `capacity_scale` (the maximum raw product across `raw`).
/// - Rejects empty input, insufficient `out`, or any entry with `dmips_mhz == 0`.
pub fn normalize_capacities(
    raw: &[CpuRawCapacity],
    out: &mut [u64],
) -> Result<u128, RvCpufreqError> {
    if raw.is_empty() || out.len() < raw.len() {
        return Err(RvCpufreqError::InvalidParam);
    }

    let any_freq = raw.iter().any(|c| c.freq_khz > 0);
    let mut max_raw: u128 = 0;

    for c in raw {
        if c.dmips_mhz == 0 {
            return Err(RvCpufreqError::InvalidParam);
        }
        let freq = if any_freq { c.freq_khz.max(1) } else { 1 };
        let prod = u128::from(c.dmips_mhz) * u128::from(freq);
        if prod > max_raw {
            max_raw = prod;
        }
    }

    for (i, c) in raw.iter().enumerate() {
        let freq = if any_freq { c.freq_khz.max(1) } else { 1 };
        let prod = u128::from(c.dmips_mhz) * u128::from(freq);
        let scaled = if prod == max_raw {
            SCHED_CAPACITY_SCALE
        } else {
            ((prod << SCHED_CAPACITY_SHIFT) / max_raw) as u64
        };
        out[i] = scaled.clamp(1, SCHED_CAPACITY_SCALE);
    }

    Ok(max_raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_big_little_and_rejects_partial_zero() {
        let raw = [
            CpuRawCapacity {
                cpu_id: 0,
                dmips_mhz: 512,
                freq_khz: 1_500_000,
            },
            CpuRawCapacity {
                cpu_id: 1,
                dmips_mhz: 1024,
                freq_khz: 3_000_000,
            },
        ];
        let mut out = [0u64; 2];
        let max_raw = normalize_capacities(&raw, &mut out).unwrap();
        assert_eq!(max_raw, 1024u128 * 3_000_000u128);
        assert_eq!(out[0], 256);
        assert_eq!(out[1], SCHED_CAPACITY_SCALE);

        // Missing frequency (`0`) normalizes purely by `capacity-dmips-mhz`.
        let no_freq = [
            CpuRawCapacity {
                cpu_id: 0,
                dmips_mhz: 512,
                freq_khz: 0,
            },
            CpuRawCapacity {
                cpu_id: 1,
                dmips_mhz: 1024,
                freq_khz: 0,
            },
        ];
        normalize_capacities(&no_freq, &mut out).unwrap();
        assert_eq!(out, [512, 1024]);

        // Rejects zero dmips_mhz and empty input.
        let bad = [CpuRawCapacity {
            cpu_id: 0,
            dmips_mhz: 0,
            freq_khz: 1_000_000,
        }];
        assert_eq!(
            normalize_capacities(&bad, &mut out),
            Err(RvCpufreqError::InvalidParam)
        );
        assert_eq!(
            normalize_capacities(&[], &mut out),
            Err(RvCpufreqError::InvalidParam)
        );

        fallback_uniform(&mut out);
        assert_eq!(out, [SCHED_CAPACITY_SCALE, SCHED_CAPACITY_SCALE]);
    }
}
