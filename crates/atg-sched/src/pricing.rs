//! Certified Q16.16 Cauchy mean-width cluster pricing mapped to advisory
//! [`EppHint`] values.

use libkernel_atg::{AtgError, Point2D, convex_hull, mean_width_bounds, verify_convex_hull};
use libkernel_cpufreq::EppHint;

use crate::AtgSchedError;

/// Maximum demand samples accepted by [`price_cluster_envelope`].
pub const MAX_PRICE_SAMPLES: usize = 16;

/// Monotone Q16.16 mean-width thresholds mapping demand dispersion to [`EppHint`].
///
/// Must satisfy `bal_power <= bal_perf <= perf`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PriceThresholds {
    /// At or above this Q16.16 width, recommend [`EppHint::BalancePower`].
    pub bal_power_q16: u64,
    /// At or above this Q16.16 width, recommend [`EppHint::BalancePerformance`].
    pub bal_perf_q16: u64,
    /// At or above this Q16.16 width, recommend [`EppHint::Performance`].
    pub perf_q16: u64,
}

impl PriceThresholds {
    /// Validates threshold ordering (`bal_power <= bal_perf <= perf`).
    pub const fn validate(self) -> Result<(), AtgSchedError> {
        if self.bal_power_q16 > self.bal_perf_q16 || self.bal_perf_q16 > self.perf_q16 {
            return Err(AtgSchedError::InvalidThresholds);
        }
        Ok(())
    }

    /// Default thresholds calibrated in Q16.16 units.
    pub const DEFAULT: Self = Self {
        bal_power_q16: 64u64 << 16,
        bal_perf_q16: 256u64 << 16,
        perf_q16: 512u64 << 16,
    };
}

impl Default for PriceThresholds {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Output of [`price_cluster_envelope`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtgPriceHint {
    /// Certified lower bound on Cauchy mean width (Q16.16).
    pub w_lo_q16: u64,
    /// Certified upper bound on Cauchy mean width (Q16.16).
    pub w_hi_q16: u64,
    /// Number of extreme vertices on the verified convex hull.
    pub hull_vertices: usize,
    /// Advisory Energy Performance Preference derived from `w_hi_q16`.
    pub recommended_epp: EppHint,
}

/// Maps a certified upper mean-width bound `w_hi_q16` to an advisory [`EppHint`].
#[inline]
pub const fn epp_for_width_hi(
    w_hi_q16: u64,
    thresholds: PriceThresholds,
) -> Result<EppHint, AtgSchedError> {
    match thresholds.validate() {
        Ok(()) => {
            if w_hi_q16 >= thresholds.perf_q16 {
                Ok(EppHint::Performance)
            } else if w_hi_q16 >= thresholds.bal_perf_q16 {
                Ok(EppHint::BalancePerformance)
            } else if w_hi_q16 >= thresholds.bal_power_q16 {
                Ok(EppHint::BalancePower)
            } else {
                Ok(EppHint::Power)
            }
        }
        Err(e) => Err(e),
    }
}

/// Computes and post-hoc verifies the convex hull and Q16.16 mean-width price
/// bracket for a bounded cluster demand envelope.
pub fn price_cluster_envelope(
    samples: &[Point2D],
    thresholds: PriceThresholds,
) -> Result<AtgPriceHint, AtgSchedError> {
    thresholds.validate()?;
    if samples.len() > MAX_PRICE_SAMPLES {
        return Err(AtgSchedError::CapacityExceeded);
    }
    let hull = convex_hull::<MAX_PRICE_SAMPLES>(samples)?;
    verify_convex_hull(&hull, samples)?;
    let bounds = mean_width_bounds(&hull)?;
    let w_lo_q16 = u64::try_from(bounds.mean_width_lo_q16)
        .map_err(|_| AtgSchedError::Atg(AtgError::Overflow))?;
    let w_hi_q16 = u64::try_from(bounds.mean_width_hi_q16)
        .map_err(|_| AtgSchedError::Atg(AtgError::Overflow))?;
    let recommended_epp = epp_for_width_hi(w_hi_q16, thresholds)?;
    Ok(AtgPriceHint {
        w_lo_q16,
        w_hi_q16,
        hull_vertices: hull.len(),
        recommended_epp,
    })
}
