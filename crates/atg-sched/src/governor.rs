//! [`TwoErrorBound`]-guarded wrapper around [`SchedutilGovernor`].
//!
//! Whenever total certified estimation error `eps_stat + eps_approx` overflows
//! or exceeds `max_error_q16`, the governor **fails closed conservatively** to
//! `limits.max_khz` with [`EppHint::Performance`], ensuring uncertified ATG
//! estimates can never under-provision CPU frequency.

use libkernel_atg::TwoErrorBound;
use libkernel_cpufreq::{EppHint, PolicyLimits, SchedutilGovernor, UclampRange};

use crate::AtgSchedError;
use crate::pricing::AtgPriceHint;

/// Fixed-point fractional bit width used for [`TwoErrorBound`] error budgets.
pub const ERROR_Q_SHIFT: u32 = 16;

/// Configuration for [`AtgGovernorState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtgGovernorConfig {
    /// Maximum allowed total telemetry/pricing error `eps_stat + eps_approx` (Q16.16).
    pub max_error_q16: u64,
    /// Fallback `EppHint` used when no [`AtgPriceHint`] is supplied.
    pub default_epp: EppHint,
}

impl Default for AtgGovernorConfig {
    fn default() -> Self {
        Self {
            max_error_q16: 1u64 << (ERROR_Q_SHIFT - 2), // 0.25
            default_epp: EppHint::BalancePerformance,
        }
    }
}

/// Output of [`AtgGovernorState::evaluate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtgGovernorDecision {
    /// Target frequency in kHz (if an update should be committed).
    pub target_khz: Option<u32>,
    /// Advisory Energy Performance Preference.
    pub epp: EppHint,
    /// Total certified error `eps_stat + eps_approx` (or `None` on overflow).
    pub error_total_q16: Option<u64>,
    /// True when the error budget check passed.
    pub error_budget_ok: bool,
    /// True when conservative fail-closed `max_khz` fallback was engaged.
    pub fallback_conservative: bool,
}

/// Stateful ATG-assisted `schedutil` governor.
#[derive(Clone, Debug)]
pub struct AtgGovernorState {
    config: AtgGovernorConfig,
    schedutil: SchedutilGovernor,
}

impl AtgGovernorState {
    /// Creates a new governor wrapper from validated `config` and `schedutil`.
    pub const fn new(config: AtgGovernorConfig, schedutil: SchedutilGovernor) -> Self {
        Self { config, schedutil }
    }

    /// Evaluates the next target frequency and advisory [`EppHint`].
    ///
    /// When `error_bound.total()` overflows or exceeds `config.max_error_q16`,
    /// fails closed to `Some(limits.max_khz)` and [`EppHint::Performance`].
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate(
        &mut self,
        now_ns: u64,
        raw_util: u32,
        uclamp: UclampRange,
        cpu_max_cap: u32,
        limits: PolicyLimits,
        iowait_active: bool,
        periods_elapsed: u64,
        error_bound: TwoErrorBound<ERROR_Q_SHIFT>,
        price_hint: Option<AtgPriceHint>,
    ) -> Result<AtgGovernorDecision, AtgSchedError> {
        limits.validate()?;
        let total = error_bound.total();
        let budget_ok = matches!(total, Some(t) if t <= self.config.max_error_q16);
        if !budget_ok {
            return Ok(AtgGovernorDecision {
                target_khz: Some(limits.max_khz),
                epp: EppHint::Performance,
                error_total_q16: total,
                error_budget_ok: false,
                fallback_conservative: true,
            });
        }
        let target_khz = self.schedutil.update(
            now_ns,
            raw_util,
            uclamp,
            cpu_max_cap,
            limits,
            iowait_active,
            periods_elapsed,
        )?;
        let epp = match price_hint {
            Some(hint) => hint.recommended_epp,
            None => self.config.default_epp,
        };
        Ok(AtgGovernorDecision {
            target_khz,
            epp,
            error_total_q16: total,
            error_budget_ok: true,
            fallback_conservative: false,
        })
    }
}
