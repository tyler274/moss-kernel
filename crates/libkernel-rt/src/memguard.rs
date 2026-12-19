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
//! [`CoreMonitor`] models one core's PMU counter: it arms only when the platform
//! can count (and, for a regulated core, interrupt on overflow), turns raw
//! counter readings into usage, throttles on overflow and replenishes at each
//! period boundary. Event selection, counter programming and the throttle
//! mechanism are kernel work.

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

    /// Throttles a regulated core regardless of counted usage; a monitor-only
    /// core is left running.
    fn force_throttle(&mut self) {
        if self.budget.regulated {
            self.throttled = true;
        }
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

/// What a core's PMU offers MemGuard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PmuSupport {
    /// No counter can count a memory-access event.
    Unavailable,
    /// A `counter_bits`-wide counter counts the event, but cannot interrupt on overflow.
    CountOnly {
        /// Counter width in bits.
        counter_bits: u32,
    },
    /// A `counter_bits`-wide counter counts the event and interrupts on overflow.
    Overflow {
        /// Counter width in bits.
        counter_bits: u32,
    },
}

/// Per-core MemGuard figures for reporting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemGuardStats {
    /// Admitted budget and whether the core is regulated.
    pub budget: CoreBudget,
    /// Transactions counted so far this period.
    pub used: u64,
    /// Whether the core is throttled now.
    pub throttled: bool,
    /// Periods in which a regulated core was throttled.
    pub throttles: u64,
    /// Periods in which a monitor-only core exceeded its budget.
    pub overruns: u64,
    /// Replenishments so far.
    pub periods: u64,
    /// Period boundaries that passed without a replenishment of their own.
    pub missed_periods: u64,
}

/// One core's MemGuard PMU counter and regulator.
///
/// The kernel writes [`CoreMonitor::programmed`] into the counter after arming
/// and the value returned by [`CoreMonitor::tick`] after each replenishment, and
/// passes raw counter readings back in. Readings are taken modulo the counter
/// width, so one wrap between readings is counted correctly; more than one
/// whole wrap between readings is not, so a monitor-only core must be read at
/// least once per `2^counter_bits` events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoreMonitor {
    regulator: CoreRegulator,
    counter_mask: u64,
    reload: u64,
    last_raw: u64,
    period_ns: u64,
    period_start_ns: u64,
    throttles: u64,
    periods: u64,
    missed_periods: u64,
}

impl CoreMonitor {
    /// Arms the monitor for `core` of `cfg`, with the first period starting at `now_ns`.
    ///
    /// Fails closed with [`RtError::MemGuardUnavailable`] when the PMU cannot
    /// count, when a regulated core's PMU cannot interrupt on overflow, or when
    /// the counter is too narrow to hold the core's budget. Fails with
    /// [`RtError::InvalidCoreBinding`] for a core outside `cfg`.
    pub fn arm(
        cfg: &MemGuardConfig,
        core: usize,
        pmu: PmuSupport,
        now_ns: u64,
    ) -> Result<Self, RtError> {
        let regulator = cfg.regulator(core).ok_or(RtError::InvalidCoreBinding)?;
        let counter_bits = match pmu {
            PmuSupport::Unavailable => return Err(RtError::MemGuardUnavailable),
            PmuSupport::CountOnly { .. } if regulator.budget.regulated => {
                return Err(RtError::MemGuardUnavailable);
            }
            PmuSupport::CountOnly { counter_bits } | PmuSupport::Overflow { counter_bits } => {
                counter_bits
            }
        };
        let reload = regulator
            .overflow_preload(counter_bits)
            .ok_or(RtError::MemGuardUnavailable)?;
        Ok(Self {
            regulator,
            counter_mask: u64::MAX >> (64 - counter_bits),
            reload,
            last_raw: reload,
            period_ns: cfg.period_ns(),
            period_start_ns: now_ns,
            throttles: 0,
            periods: 0,
            missed_periods: 0,
        })
    }

    /// Value the counter was last programmed with.
    #[inline]
    pub const fn programmed(&self) -> u64 {
        self.reload
    }

    /// Start of the current period.
    #[inline]
    pub const fn period_start_ns(&self) -> u64 {
        self.period_start_ns
    }

    /// Whether best-effort work may be dispatched on this core.
    #[inline]
    pub const fn may_dispatch_best_effort(&self) -> bool {
        !self.regulator.is_throttled()
    }

    /// Transactions between the previous reading and `raw`, modulo the counter width.
    #[inline]
    pub const fn delta(&self, raw: u64) -> u64 {
        raw.wrapping_sub(self.last_raw) & self.counter_mask
    }

    /// Accounts a raw counter reading.
    pub fn read(&mut self, raw: u64) -> Regulation {
        let delta = self.delta(raw);
        self.last_raw = raw & self.counter_mask;
        let was_throttled = self.regulator.is_throttled();
        let res = self.regulator.account(delta);
        self.note_throttle(was_throttled);
        res
    }

    /// Handles the counter's overflow interrupt, with `raw` read in the handler.
    ///
    /// The counter was preloaded to overflow once the budget is spent, so a
    /// regulated core is throttled even if `raw` under-counts. A monitor-only
    /// core only accounts the reading.
    pub fn overflow(&mut self, raw: u64) -> Regulation {
        let res = self.read(raw);
        if !self.regulator.budget.regulated {
            return res;
        }
        let was_throttled = self.regulator.is_throttled();
        self.regulator.force_throttle();
        self.note_throttle(was_throttled);
        Regulation::Throttled
    }

    /// Accounts `raw`, then replenishes if `now_ns` has reached the period boundary.
    ///
    /// Replenishment skips any whole periods that passed unnoticed and returns
    /// the value to program into the counter. Before the boundary, or if the
    /// clock reads earlier than the period start, nothing is replenished.
    pub fn tick(&mut self, now_ns: u64, raw: u64) -> Option<u64> {
        self.read(raw);
        let elapsed = now_ns.saturating_sub(self.period_start_ns) / self.period_ns;
        if elapsed == 0 {
            return None;
        }
        // `elapsed * period_ns <= now_ns - period_start_ns`, so neither step overflows.
        self.period_start_ns += elapsed * self.period_ns;
        self.missed_periods = self.missed_periods.saturating_add(elapsed - 1);
        self.periods = self.periods.saturating_add(1);
        self.regulator.replenish();
        self.last_raw = self.reload;
        Some(self.reload)
    }

    /// Current figures for reporting.
    pub const fn stats(&self) -> MemGuardStats {
        MemGuardStats {
            budget: self.regulator.budget,
            used: self.regulator.used(),
            throttled: self.regulator.is_throttled(),
            throttles: self.throttles,
            overruns: self.regulator.overruns(),
            periods: self.periods,
            missed_periods: self.missed_periods,
        }
    }

    fn note_throttle(&mut self, was_throttled: bool) {
        if !was_throttled && self.regulator.is_throttled() {
            self.throttles = self.throttles.saturating_add(1);
        }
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

    fn config() -> MemGuardConfig {
        MemGuardConfig::new(1000, 1000, &[SAFETY, BEST_EFFORT]).unwrap()
    }

    #[test]
    fn arming_fails_closed_without_a_usable_pmu() {
        let cfg = config();
        let count_only = PmuSupport::CountOnly { counter_bits: 48 };
        let overflow = PmuSupport::Overflow { counter_bits: 48 };
        for core in [0, 1] {
            assert_eq!(
                CoreMonitor::arm(&cfg, core, PmuSupport::Unavailable, 0),
                Err(RtError::MemGuardUnavailable)
            );
            assert!(CoreMonitor::arm(&cfg, core, overflow, 0).is_ok());
        }
        assert!(CoreMonitor::arm(&cfg, 0, count_only, 0).is_ok());
        assert_eq!(
            CoreMonitor::arm(&cfg, 1, count_only, 0),
            Err(RtError::MemGuardUnavailable)
        );
        let narrow = PmuSupport::Overflow { counter_bits: 8 };
        assert_eq!(
            CoreMonitor::arm(&cfg, 1, narrow, 0),
            Err(RtError::MemGuardUnavailable)
        );
        assert_eq!(
            CoreMonitor::arm(&cfg, 1, PmuSupport::Overflow { counter_bits: 0 }, 0),
            Err(RtError::MemGuardUnavailable)
        );
        assert_eq!(
            CoreMonitor::arm(&cfg, 2, overflow, 0),
            Err(RtError::InvalidCoreBinding)
        );
    }

    #[test]
    fn counter_wrap_is_counted_once() {
        let pmu = PmuSupport::Overflow { counter_bits: 16 };
        let mut m = CoreMonitor::arm(&config(), 1, pmu, 0).unwrap();
        assert_eq!(m.programmed(), 0x1_0000 - 300);
        assert_eq!(m.read(0xffff), Regulation::Running);
        assert_eq!(m.stats().used, 299);
        // The counter wrapped past zero: one more event spends the budget.
        assert_eq!(m.read(0x1_0000), Regulation::Throttled);
        assert_eq!(m.stats().used, 300);
        assert!(!m.may_dispatch_best_effort());
    }

    #[test]
    fn overflow_throttles_regulated_core_until_the_period_ends() {
        let pmu = PmuSupport::Overflow { counter_bits: 48 };
        let mut m = CoreMonitor::arm(&config(), 1, pmu, 5_000).unwrap();
        let start = m.programmed();
        // Skid: the handler reads fewer events than the budget, yet the core stops.
        assert_eq!(m.overflow(start + 10), Regulation::Throttled);
        assert!(!m.may_dispatch_best_effort());
        assert_eq!(m.tick(5_999, start + 20), None);
        assert!(!m.may_dispatch_best_effort());
        assert_eq!(m.tick(6_000, start + 30), Some(start));
        assert!(m.may_dispatch_best_effort());
        assert_eq!(m.period_start_ns(), 6_000);
        let s = m.stats();
        assert_eq!(
            (s.used, s.throttles, s.periods, s.missed_periods),
            (0, 1, 1, 0)
        );
        // A second tick in the same period does not replenish again.
        assert_eq!(m.tick(6_500, start), None);
    }

    #[test]
    fn monitor_only_core_is_never_throttled() {
        let pmu = PmuSupport::CountOnly { counter_bits: 48 };
        let mut m = CoreMonitor::arm(&config(), 0, pmu, 0).unwrap();
        let start = m.programmed();
        assert_eq!(m.overflow(start + 401), Regulation::Overrun);
        assert_eq!(m.overflow(start + 900), Regulation::Overrun);
        assert!(m.may_dispatch_best_effort());
        assert_eq!(m.stats().overruns, 1);
        assert_eq!(m.stats().throttles, 0);
        m.tick(1_000, start + 900);
        assert_eq!(m.read(start + 401), Regulation::Overrun);
        assert_eq!(m.stats().overruns, 2);
    }

    #[test]
    fn late_tick_skips_missed_periods() {
        let pmu = PmuSupport::Overflow { counter_bits: 48 };
        let mut m = CoreMonitor::arm(&config(), 1, pmu, 0).unwrap();
        let start = m.programmed();
        assert_eq!(m.tick(3_500, start), Some(start));
        assert_eq!(m.period_start_ns(), 3_000);
        assert_eq!(m.stats().missed_periods, 2);
        // A clock reading before the period start replenishes nothing.
        assert_eq!(m.tick(100, start), None);
        assert_eq!(m.period_start_ns(), 3_000);
    }
}
