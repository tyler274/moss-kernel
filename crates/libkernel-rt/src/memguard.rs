//! PMU-driven MemGuard memory-bandwidth regulation model (`RT-M8.1`, AMC 20-193).
//!
//! Each core gets a budget of memory transactions (for example LLC misses) per
//! regulation period, normally one minor frame. The kernel programs a PMU counter
//! to overflow when the budget is spent; on the overflow interrupt a regulated core
//! is throttled until the next period. Safety cores are monitored but never
//! throttled, and their budget is reserved at admission.
//!
//! Admission keeps the sum of all budgets at or below the DRAM bandwidth the
//! platform can guarantee per period, so as long as each throttled core stops
//! within its PMU skid, the total demand stays inside the guaranteed bandwidth.
//!
//! Event selection, counter programming and the throttle mechanism are kernel work.

use crate::RtError;

/// Maximum number of cores a [`MemGuardConfig`] covers.
pub const MAX_MEMGUARD_CORES: usize = 32;

/// Per-core MemGuard budget.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CoreBudget {
    /// Memory transactions allowed per regulation period.
    pub budget: u64,
    /// Whether the core is throttled when the budget runs out (`false` = monitor only).
    pub regulated: bool,
}

/// Validated MemGuard configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemGuardConfig {
    period_ns: u64,
    guaranteed: u64,
    cores: [CoreBudget; MAX_MEMGUARD_CORES],
    num_cores: usize,
}

impl MemGuardConfig {
    /// Validates per-core budgets against `guaranteed` transactions per `period_ns`.
    ///
    /// Fails with `BandwidthExceeded` if the budgets sum above `guaranteed`.
    pub fn new(period_ns: u64, guaranteed: u64, budgets: &[CoreBudget]) -> Result<Self, RtError> {
        if period_ns == 0 || budgets.is_empty() {
            return Err(RtError::InvalidSchedule);
        }
        if budgets.len() > MAX_MEMGUARD_CORES {
            return Err(RtError::CapacityExceeded);
        }
        let mut total: u64 = 0;
        for b in budgets {
            if b.regulated && b.budget == 0 {
                return Err(RtError::InvalidSchedule);
            }
            total = total
                .checked_add(b.budget)
                .ok_or(RtError::BandwidthExceeded)?;
        }
        if total > guaranteed {
            return Err(RtError::BandwidthExceeded);
        }
        let mut cores = [CoreBudget::default(); MAX_MEMGUARD_CORES];
        cores[..budgets.len()].copy_from_slice(budgets);
        Ok(Self {
            period_ns,
            guaranteed,
            cores,
            num_cores: budgets.len(),
        })
    }

    /// Regulation period in nanoseconds.
    #[inline]
    pub const fn period_ns(&self) -> u64 {
        self.period_ns
    }

    /// Guaranteed transactions per period.
    #[inline]
    pub const fn guaranteed(&self) -> u64 {
        self.guaranteed
    }

    /// Validated per-core budgets.
    #[inline]
    pub fn budgets(&self) -> &[CoreBudget] {
        &self.cores[..self.num_cores]
    }

    /// Regulator for `core`, or `None` if out of range.
    pub fn regulator(&self, core: usize) -> Option<CoreRegulator> {
        self.budgets().get(core).map(|b| CoreRegulator::new(*b))
    }
}

/// Regulation state reported after accounting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Regulation {
    /// The core may keep running.
    Running,
    /// The regulated core spent its budget and must stop until the next period.
    Throttled,
    /// A monitor-only core overran its reserved budget; report it, but do not throttle.
    Overrun,
}

/// Per-core MemGuard state, owned by the core it regulates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoreRegulator {
    budget: CoreBudget,
    used: u64,
    throttled: bool,
    overrun_this_period: bool,
    overruns: u64,
}

impl CoreRegulator {
    /// Creates a regulator at the start of a period.
    pub const fn new(budget: CoreBudget) -> Self {
        Self {
            budget,
            used: 0,
            throttled: false,
            overrun_this_period: false,
            overruns: 0,
        }
    }

    /// Transactions counted so far this period.
    #[inline]
    pub const fn used(&self) -> u64 {
        self.used
    }

    /// Whether the core is throttled.
    #[inline]
    pub const fn is_throttled(&self) -> bool {
        self.throttled
    }

    /// Periods in which a monitor-only core exceeded its budget.
    #[inline]
    pub const fn overruns(&self) -> u64 {
        self.overruns
    }

    /// Remaining transactions before throttling (or overrun reporting).
    #[inline]
    pub const fn remaining(&self) -> u64 {
        self.budget.budget.saturating_sub(self.used)
    }

    /// Adds `delta` transactions read from the PMU.
    ///
    /// A regulated core is throttled once its usage reaches the budget. A
    /// monitor-only core is reported once usage exceeds the budget, counting at
    /// most one overrun per period.
    pub fn account(&mut self, delta: u64) -> Regulation {
        self.used = self.used.saturating_add(delta);
        if self.budget.regulated {
            if self.used >= self.budget.budget {
                self.throttled = true;
            }
            return if self.throttled {
                Regulation::Throttled
            } else {
                Regulation::Running
            };
        }
        if self.used <= self.budget.budget {
            return Regulation::Running;
        }
        if !self.overrun_this_period {
            self.overrun_this_period = true;
            self.overruns = self.overruns.saturating_add(1);
        }
        Regulation::Overrun
    }

    /// Starts a new period: clears usage and lifts throttling.
    pub fn replenish(&mut self) {
        self.used = 0;
        self.throttled = false;
        self.overrun_this_period = false;
    }

    /// Counter preload so a `counter_bits`-wide up-counter overflows after the remaining budget.
    ///
    /// Returns `None` for a zero or oversized counter width, or a remaining budget
    /// the counter cannot represent.
    pub fn overflow_preload(&self, counter_bits: u32) -> Option<u64> {
        if counter_bits == 0 || counter_bits > 64 {
            return None;
        }
        let remaining = self.remaining().max(1);
        let span: u128 = 1u128 << counter_bits;
        if u128::from(remaining) > span {
            return None;
        }
        Some((span - u128::from(remaining)) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAFETY: CoreBudget = CoreBudget {
        budget: 400,
        regulated: false,
    };
    const BEST_EFFORT: CoreBudget = CoreBudget {
        budget: 300,
        regulated: true,
    };

    #[test]
    fn admission_reserves_guaranteed_bandwidth() {
        assert!(MemGuardConfig::new(1_000_000, 1000, &[SAFETY, BEST_EFFORT, BEST_EFFORT]).is_ok());
        assert_eq!(
            MemGuardConfig::new(1_000_000, 999, &[SAFETY, BEST_EFFORT, BEST_EFFORT]),
            Err(RtError::BandwidthExceeded)
        );
        let huge = CoreBudget {
            budget: u64::MAX,
            regulated: true,
        };
        assert_eq!(
            MemGuardConfig::new(1, u64::MAX, &[huge, BEST_EFFORT]),
            Err(RtError::BandwidthExceeded)
        );
        let zero = CoreBudget {
            budget: 0,
            regulated: true,
        };
        assert_eq!(
            MemGuardConfig::new(1, 10, &[zero]),
            Err(RtError::InvalidSchedule)
        );
        assert_eq!(
            MemGuardConfig::new(0, 10, &[SAFETY]),
            Err(RtError::InvalidSchedule)
        );
    }

    #[test]
    fn regulated_core_throttles_until_replenish() {
        let cfg = MemGuardConfig::new(1_000_000, 1000, &[SAFETY, BEST_EFFORT]).unwrap();
        let mut r = cfg.regulator(1).unwrap();
        assert_eq!(r.account(299), Regulation::Running);
        assert_eq!(r.remaining(), 1);
        assert_eq!(r.account(1), Regulation::Throttled);
        assert!(r.is_throttled());
        assert_eq!(r.account(0), Regulation::Throttled);
        r.replenish();
        assert!(!r.is_throttled());
        assert_eq!(r.account(10), Regulation::Running);
        assert!(cfg.regulator(2).is_none());
    }

    #[test]
    fn safety_core_is_never_throttled_but_overruns_are_counted() {
        let mut r = CoreRegulator::new(SAFETY);
        assert_eq!(r.account(400), Regulation::Running);
        assert_eq!(r.account(1), Regulation::Overrun);
        assert_eq!(r.account(50), Regulation::Overrun);
        assert!(!r.is_throttled());
        assert_eq!(r.overruns(), 1);
        r.replenish();
        assert_eq!(r.account(401), Regulation::Overrun);
        assert_eq!(r.overruns(), 2);
    }

    #[test]
    fn overflow_preload_counts_remaining_budget() {
        let mut r = CoreRegulator::new(BEST_EFFORT);
        assert_eq!(r.overflow_preload(48), Some((1u64 << 48) - 300));
        r.account(100);
        assert_eq!(r.overflow_preload(48), Some((1u64 << 48) - 200));
        assert_eq!(r.overflow_preload(64), Some(u64::MAX - 199));
        assert_eq!(r.overflow_preload(0), None);
        assert_eq!(r.overflow_preload(65), None);
        assert_eq!(r.overflow_preload(7), None);
        r.account(500);
        assert_eq!(r.overflow_preload(48), Some((1u64 << 48) - 1));
    }
}
