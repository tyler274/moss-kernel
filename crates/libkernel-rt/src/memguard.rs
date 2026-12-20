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

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Maximum number of cores a [`MemGuardConfig`] covers.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_MEMGUARD_CORES: usize = 32;

/// Per-core MemGuard budget.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CoreBudget {
    /// Memory transactions allowed per regulation period.
    pub budget: u64,
    /// Whether the core is throttled when the budget runs out (`false` = monitor only).
    pub regulated: bool,
}

/// Validated MemGuard configuration.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemGuardConfig {
    period_ns: u64,
    guaranteed: u64,
    cores: [CoreBudget; MAX_MEMGUARD_CORES],
    num_cores: usize,
}

#[cfg(verus_keep_ghost)]
verus! {
    impl MemGuardConfig {
        pub closed spec fn spec_wf(self) -> bool {
            self.num_cores <= MAX_MEMGUARD_CORES
        }

        pub closed spec fn spec_view(self) -> crate::SpecMemGuardConfig {
            crate::SpecMemGuardConfig {
                period_ns: self.period_ns,
                guaranteed: self.guaranteed,
                cores: self.cores@.take(self.num_cores as int),
            }
        }
    }

    pub open spec fn spec_sum_loop_inv(
        period_ns: u64,
        budgets: &[CoreBudget],
        i: usize,
        total: u64,
    ) -> bool {
        &&& period_ns > 0
        &&& budgets.len() > 0
        &&& i <= budgets.len()
        &&& budgets.len() <= MAX_MEMGUARD_CORES
        &&& total as nat == crate::spec_sum(crate::spec_budget_nats(budgets@.take(i as int)))
        &&& crate::spec_budgets_prefix_ok(budgets@, i as int)
    }

    pub open spec fn spec_copy_loop_inv(
        cores: &[CoreBudget; MAX_MEMGUARD_CORES],
        budgets: &[CoreBudget],
        j: usize,
    ) -> bool {
        &&& j <= budgets.len()
        &&& budgets.len() <= MAX_MEMGUARD_CORES
        &&& cores@.take(j as int) =~= budgets@.take(j as int)
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl MemGuardConfig {
    /// Validates per-core budgets against `guaranteed` transactions per `period_ns`.
    ///
    /// Fails with `BandwidthExceeded` if the budgets sum above `guaranteed`.
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            match ret {
                Ok(cfg) => {
                    &&& crate::spec_config_valid(period_ns, guaranteed, budgets@)
                    &&& cfg.spec_wf()
                    &&& cfg.spec_view().period_ns == period_ns
                    &&& cfg.spec_view().guaranteed == guaranteed
                    &&& cfg.spec_view().cores == budgets@
                },
                Err(e) => {
                    &&& !crate::spec_config_valid(period_ns, guaranteed, budgets@)
                    &&& e == crate::spec_config_error(period_ns, guaranteed, budgets@)
                },
            }
    ))]
    pub fn new(period_ns: u64, guaranteed: u64, budgets: &[CoreBudget]) -> Result<Self, RtError> {
        if period_ns == 0 || budgets.is_empty() {
            return Err(RtError::InvalidSchedule);
        }
        if budgets.len() > MAX_MEMGUARD_CORES {
            return Err(RtError::CapacityExceeded);
        }
        let mut total: u64 = 0;
        let mut i: usize = 0;
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(budgets@.take(0int) =~= Seq::empty());
        }
        while i < budgets.len() {
            #[cfg(verus_keep_ghost)]
            invariant(spec_sum_loop_inv(period_ns, budgets, i, total));
            #[cfg(verus_keep_ghost)]
            decreases(budgets.len() - i);
            let b = budgets[i];
            if b.regulated && b.budget == 0 {
                #[cfg(verus_keep_ghost)]
                proof! {
                    crate::lemma_prefix_sum_fits(budgets@, i as int);
                    crate::lemma_config_error_at_skip(budgets@, 0, i as int);
                }
                return Err(RtError::InvalidSchedule);
            }
            #[cfg(verus_keep_ghost)]
            proof! {
                crate::lemma_budget_nats_take_snoc(budgets@, i as int);
            }
            total = match total.checked_add(b.budget) {
                Some(t) => t,
                None => {
                    #[cfg(verus_keep_ghost)]
                    proof! {
                        crate::lemma_prefix_sum_fits(budgets@, i as int);
                        crate::lemma_config_error_at_skip(budgets@, 0, i as int);
                        crate::lemma_sum_mono_take(budgets@, (i + 1) as int, budgets.len() as int);
                        assert(budgets@.take(budgets.len() as int) =~= budgets@);
                        assert(crate::spec_config_error_at(budgets@, i as int) == RtError::BandwidthExceeded);
                    }
                    return Err(RtError::BandwidthExceeded);
                }
            };
            i += 1;
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(budgets@.take(budgets.len() as int) =~= budgets@);
        }
        if total > guaranteed {
            #[cfg(verus_keep_ghost)]
            proof! {
                crate::lemma_prefix_sum_fits(budgets@, budgets.len() as int);
                crate::lemma_config_error_at_skip(budgets@, 0, budgets.len() as int);
            }
            return Err(RtError::BandwidthExceeded);
        }
        let mut cores = [CoreBudget::default(); MAX_MEMGUARD_CORES];
        let mut j: usize = 0;
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(cores@.take(0int) =~= budgets@.take(0int));
        }
        while j < budgets.len() {
            #[cfg(verus_keep_ghost)]
            invariant(spec_copy_loop_inv(&cores, budgets, j));
            #[cfg(verus_keep_ghost)]
            decreases(budgets.len() - j);
            cores[j] = budgets[j];
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(cores@.take((j + 1) as int) =~= budgets@.take((j + 1) as int));
            }
            j += 1;
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(cores@.take(budgets.len() as int) =~= budgets@);
        }
        Ok(Self {
            period_ns,
            guaranteed,
            cores,
            num_cores: budgets.len(),
        })
    }

    /// Regulation period in nanoseconds.
    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret => ensures ret == self.spec_view().period_ns))]
    pub const fn period_ns(&self) -> u64 {
        self.period_ns
    }

    /// Guaranteed transactions per period.
    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret => ensures ret == self.spec_view().guaranteed))]
    pub const fn guaranteed(&self) -> u64 {
        self.guaranteed
    }

    /// Validated per-core budgets.
    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires self.spec_wf(),
        ensures ret@ == self.spec_view().cores,
    ))]
    pub fn budgets(&self) -> &[CoreBudget] {
        &self.cores[..self.num_cores]
    }

    /// Regulator for `core`, or `None` if out of range.
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires self.spec_wf(),
        ensures
            match ret {
                Some(r) => core < self.spec_view().cores.len()
                    && r.spec_view() == crate::spec_mon_new(
                        self.spec_view().cores[core as int].budget,
                        self.spec_view().cores[core as int].regulated,
                    ),
                None => core >= self.spec_view().cores.len(),
            }
    ))]
    pub fn regulator(&self, core: usize) -> Option<CoreRegulator> {
        if core < self.num_cores {
            Some(CoreRegulator::new(self.cores[core]))
        } else {
            None
        }
    }
}

/// Regulation state reported after accounting.
#[cfg_attr(verus_keep_ghost, verus_verify)]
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
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoreRegulator {
    budget: CoreBudget,
    used: u64,
    throttled: bool,
    overrun_this_period: bool,
    overruns: u64,
}

#[cfg(verus_keep_ghost)]
verus! {
    impl CoreRegulator {
        pub closed spec fn spec_view(self) -> crate::SpecMonRegulator {
            crate::SpecMonRegulator {
                budget: self.budget.budget,
                regulated: self.budget.regulated,
                used: self.used,
                throttled: self.throttled,
                overrun_this_period: self.overrun_this_period,
                overruns: self.overruns,
            }
        }
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl CoreRegulator {
    /// Creates a regulator at the start of a period.
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures ret.spec_view() == crate::spec_mon_new(budget.budget, budget.regulated)
    ))]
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
    #[cfg_attr(verus_keep_ghost, verus_spec(ret => ensures ret == self.spec_view().used))]
    pub const fn used(&self) -> u64 {
        self.used
    }

    /// Whether the core is throttled.
    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret => ensures ret == self.spec_view().throttled))]
    pub const fn is_throttled(&self) -> bool {
        self.throttled
    }

    /// Periods in which a monitor-only core exceeded its budget.
    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret => ensures ret == self.spec_view().overruns))]
    pub const fn overruns(&self) -> u64 {
        self.overruns
    }

    /// Remaining transactions before throttling (or overrun reporting).
    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures ret == crate::spec_mon_remaining(self.spec_view())
    ))]
    pub const fn remaining(&self) -> u64 {
        self.budget.budget.saturating_sub(self.used)
    }

    /// Adds `delta` transactions read from the PMU.
    ///
    /// A regulated core is throttled once its usage reaches the budget. A
    /// monitor-only core is reported once usage exceeds the budget, counting at
    /// most one overrun per period.
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            final(self).spec_view() == crate::spec_mon_account_res(old(self).spec_view(), delta).0,
            ret == crate::spec_mon_account_res(old(self).spec_view(), delta).1,
    ))]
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
    #[cfg_attr(verus_keep_ghost, verus_spec(
        ensures final(self).spec_view() == crate::spec_mon_replenish(old(self).spec_view())
    ))]
    pub fn replenish(&mut self) {
        self.used = 0;
        self.throttled = false;
        self.overrun_this_period = false;
    }

    /// Throttles a regulated core regardless of counted usage; a monitor-only
    /// core is left running.
    #[cfg_attr(verus_keep_ghost, verus_spec(
        ensures final(self).spec_view() == crate::spec_mon_force_throttle(old(self).spec_view())
    ))]
    fn force_throttle(&mut self) {
        if self.budget.regulated {
            self.throttled = true;
        }
    }

    /// Counter preload so a `counter_bits`-wide up-counter overflows after the remaining budget.
    ///
    /// Returns `None` for a zero or oversized counter width, or a remaining budget
    /// the counter cannot represent.
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures ret == crate::spec_overflow_preload(self.spec_view(), counter_bits)
    ))]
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
#[cfg_attr(verus_keep_ghost, verus_verify)]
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
#[cfg_attr(verus_keep_ghost, verus_verify)]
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
#[cfg_attr(verus_keep_ghost, verus_verify)]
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

#[cfg(verus_keep_ghost)]
verus! {
    impl CoreMonitor {
        pub closed spec fn spec_view(self) -> crate::SpecMonitor {
            crate::SpecMonitor {
                regulator: self.regulator.spec_view(),
                counter_mask: self.counter_mask,
                reload: self.reload,
                last_raw: self.last_raw,
                period_ns: self.period_ns,
                period_start_ns: self.period_start_ns,
                throttles: self.throttles,
                periods: self.periods,
                missed_periods: self.missed_periods,
            }
        }
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl CoreMonitor {
    /// Arms the monitor for `core` of `cfg`, with the first period starting at `now_ns`.
    ///
    /// Fails closed with [`RtError::MemGuardUnavailable`] when the PMU cannot
    /// count, when a regulated core's PMU cannot interrupt on overflow, or when
    /// the counter is too narrow to hold the core's budget. Fails with
    /// [`RtError::InvalidCoreBinding`] for a core outside `cfg`.
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires
            cfg.spec_wf(),
            cfg.spec_view().period_ns > 0,
        ensures
            match ret {
                Ok(m) => crate::spec_arm(cfg.spec_view(), core as int, pmu, now_ns)
                    == Ok(m.spec_view())
                    && crate::spec_monitor_wf(m.spec_view()),
                Err(e) => crate::spec_arm(cfg.spec_view(), core as int, pmu, now_ns) == Err(e),
            }
    ))]
    pub fn arm(
        cfg: &MemGuardConfig,
        core: usize,
        pmu: PmuSupport,
        now_ns: u64,
    ) -> Result<Self, RtError> {
        let regulator = match cfg.regulator(core) {
            Some(r) => r,
            None => return Err(RtError::InvalidCoreBinding),
        };
        let counter_bits = match pmu {
            PmuSupport::Unavailable => return Err(RtError::MemGuardUnavailable),
            PmuSupport::CountOnly { .. } if regulator.budget.regulated => {
                return Err(RtError::MemGuardUnavailable);
            }
            PmuSupport::CountOnly { counter_bits } | PmuSupport::Overflow { counter_bits } => {
                counter_bits
            }
        };
        let reload = match regulator.overflow_preload(counter_bits) {
            Some(pre) => pre,
            None => return Err(RtError::MemGuardUnavailable),
        };
        let counter_mask = u64::MAX >> (64 - counter_bits);
        #[cfg(verus_keep_ghost)]
        proof! {
            crate::lemma_preload_fits_mask(reload, regulator.spec_view(), counter_bits);
        }
        Ok(Self {
            regulator,
            counter_mask,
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
    #[cfg_attr(verus_keep_ghost, verus_spec(ret => ensures ret == self.spec_view().reload))]
    pub const fn programmed(&self) -> u64 {
        self.reload
    }

    /// Start of the current period.
    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret => ensures ret == self.spec_view().period_start_ns))]
    pub const fn period_start_ns(&self) -> u64 {
        self.period_start_ns
    }

    /// Whether best-effort work may be dispatched on this core.
    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret => ensures ret == !self.spec_view().regulator.throttled))]
    pub const fn may_dispatch_best_effort(&self) -> bool {
        !self.regulator.is_throttled()
    }

    /// Transactions between the previous reading and `raw`, modulo the counter width.
    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures ret == crate::spec_delta(raw, self.spec_view().last_raw, self.spec_view().counter_mask)
    ))]
    pub const fn delta(&self, raw: u64) -> u64 {
        raw.wrapping_sub(self.last_raw) & self.counter_mask
    }

    /// Accounts a raw counter reading.
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            final(self).spec_view() == crate::spec_read_res(old(self).spec_view(), raw).0,
            ret == crate::spec_read_res(old(self).spec_view(), raw).1,
            crate::spec_monitor_wf(old(self).spec_view())
                ==> crate::spec_monitor_wf(final(self).spec_view()),
    ))]
    pub fn read(&mut self, raw: u64) -> Regulation {
        let delta = self.delta(raw);
        #[cfg(verus_keep_ghost)]
        proof! {
            crate::lemma_and_idempotent(raw, self.counter_mask);
        }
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
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures
            final(self).spec_view() == crate::spec_overflow_res(old(self).spec_view(), raw).0,
            ret == crate::spec_overflow_res(old(self).spec_view(), raw).1,
            crate::spec_monitor_wf(old(self).spec_view())
                ==> crate::spec_monitor_wf(final(self).spec_view()),
    ))]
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
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        requires old(self).spec_view().period_ns > 0,
        ensures
            final(self).spec_view() == crate::spec_tick_res(old(self).spec_view(), now_ns, raw).0,
            ret == crate::spec_tick_res(old(self).spec_view(), now_ns, raw).1,
            crate::spec_monitor_wf(old(self).spec_view())
                ==> crate::spec_monitor_wf(final(self).spec_view()),
    ))]
    pub fn tick(&mut self, now_ns: u64, raw: u64) -> Option<u64> {
        self.read(raw);
        let elapsed = now_ns.saturating_sub(self.period_start_ns) / self.period_ns;
        if elapsed == 0 {
            return None;
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            crate::lemma_elapsed_mul_fits(now_ns, self.period_start_ns, self.period_ns);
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
    #[cfg_attr(verus_keep_ghost, verus_spec(ret =>
        ensures ret == crate::spec_stats(self.spec_view())
    ))]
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

    #[cfg_attr(verus_keep_ghost, verus_spec(
        ensures
            final(self).regulator == old(self).regulator,
            final(self).counter_mask == old(self).counter_mask,
            final(self).reload == old(self).reload,
            final(self).last_raw == old(self).last_raw,
            final(self).period_ns == old(self).period_ns,
            final(self).period_start_ns == old(self).period_start_ns,
            final(self).periods == old(self).periods,
            final(self).missed_periods == old(self).missed_periods,
            final(self).throttles == crate::spec_note_throttle(
                old(self).throttles,
                was_throttled,
                old(self).regulator.spec_view().throttled,
            ),
    ))]
    fn note_throttle(&mut self, was_throttled: bool) {
        if !was_throttled && self.regulator.is_throttled() {
            self.throttles = self.throttles.saturating_add(1);
        }
    }
}

/// Base MSR for AMD `PerfMonV2` `PERF_CTL` event selectors (`0xC001_0200 + 2 * idx`).
pub const AMD_PERFMON_V2_CTL_BASE: u32 = 0xC001_0200;
/// Base MSR for AMD `PerfMonV2` `PERF_CTR` counters (`0xC001_0201 + 2 * idx`).
pub const AMD_PERFMON_V2_CTR_BASE: u32 = 0xC001_0201;
/// Number of core performance counters in AMD Zen 5 `PerfMonV2` (`0..=5`).
pub const AMD_PERFMON_V2_NUM_COUNTERS: u8 = 6;
/// `PerfEvtSel` bit enabling APIC performance-monitoring interrupt (PMI) on overflow.
pub const PERF_EVT_SEL_IRQ_ENABLE: u64 = 1u64 << 20;
/// `PerfEvtSel` bit enabling counting on the selected hardware counter.
pub const PERF_EVT_SEL_ENABLE: u64 = 1u64 << 22;

/// Pure-safe hardware MSR descriptor for a single MemGuard PMU counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PmuCounterMsrs {
    /// Architectural counter slot index (`0..64`).
    pub counter_index: u8,
    /// `PerfEvtSel` / `PERF_CTL` MSR address.
    pub ctl_msr: u32,
    /// `PerfCtr` / `PERF_CTR` MSR address.
    pub ctr_msr: u32,
    /// Optional global enable control MSR (`0` if unused).
    pub global_ctl_msr: u32,
    /// Optional global overflow status-clear MSR (`0` if unused).
    pub global_status_clr_msr: u32,
    /// Pre-validated raw `PerfEvtSel` selector word.
    pub raw_evtsel: u64,
    /// Architectural counter width in bits (`1..=64`).
    pub counter_bits: u32,
}

impl PmuCounterMsrs {
    /// Returns the AMD Zen 5 `PerfMonV2` `(PERF_CTL, PERF_CTR)` MSR pair for
    /// `index`, or `None` if `index >= AMD_PERFMON_V2_NUM_COUNTERS`.
    #[inline]
    pub const fn zen5_msr_pair(index: u8) -> Option<(u32, u32)> {
        if index >= AMD_PERFMON_V2_NUM_COUNTERS {
            return None;
        }
        let offset = (index as u32) * 2;
        Some((
            AMD_PERFMON_V2_CTL_BASE + offset,
            AMD_PERFMON_V2_CTR_BASE + offset,
        ))
    }

    /// Returns the bitmask matching the low `counter_bits` bits of the counter,
    /// or `0` if `counter_bits` is outside `1..=64`.
    #[inline]
    pub const fn counter_mask(self) -> u64 {
        if self.counter_bits == 0 || self.counter_bits > 64 {
            0
        } else {
            u64::MAX >> (64 - self.counter_bits)
        }
    }

    /// Returns the single-bit mask `1 << counter_index` for global control/status
    /// MSRs, or `None` if `counter_index >= 64`.
    #[inline]
    pub const fn counter_bit(self) -> Option<u64> {
        if self.counter_index >= 64 {
            None
        } else {
            Some(1u64 << self.counter_index)
        }
    }

    /// Returns `raw_evtsel` with `PERF_EVT_SEL_IRQ_ENABLE` (bit 20) set or
    /// cleared according to `irq_enabled`, leaving all other bits unchanged.
    #[inline]
    pub const fn effective_evtsel(self, irq_enabled: bool) -> u64 {
        if irq_enabled {
            self.raw_evtsel | PERF_EVT_SEL_IRQ_ENABLE
        } else {
            self.raw_evtsel & !PERF_EVT_SEL_IRQ_ENABLE
        }
    }

    /// Validates counter geometry and returns `preload` masked to
    /// [`Self::counter_mask`], or `None` if `counter_index >= 64` or
    /// `counter_bits` is outside `1..=64`.
    #[inline]
    pub const fn validate_program_request(self, preload: u64) -> Option<u64> {
        if self.counter_index >= 64 || self.counter_bits == 0 || self.counter_bits > 64 {
            return None;
        }
        Some(preload & self.counter_mask())
    }

    /// Returns `true` iff `global_status` reports an overflow for
    /// `self.counter_index`. Fails closed (`false`) if `counter_index >= 64`.
    #[inline]
    pub const fn counter_overflowed(self, global_status: u64) -> bool {
        match self.counter_bit() {
            Some(bit) => (global_status & bit) != 0,
            None => false,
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

    #[test]
    fn zen5_pmu_msr_helpers_validate_bounds_and_toggle_irq() {
        for idx in 0..AMD_PERFMON_V2_NUM_COUNTERS {
            assert_eq!(
                PmuCounterMsrs::zen5_msr_pair(idx),
                Some((
                    AMD_PERFMON_V2_CTL_BASE + u32::from(idx) * 2,
                    AMD_PERFMON_V2_CTR_BASE + u32::from(idx) * 2,
                ))
            );
        }
        assert_eq!(PmuCounterMsrs::zen5_msr_pair(6), None);
        assert_eq!(PmuCounterMsrs::zen5_msr_pair(u8::MAX), None);

        let desc = PmuCounterMsrs {
            counter_index: 3,
            ctl_msr: AMD_PERFMON_V2_CTL_BASE + 6,
            ctr_msr: AMD_PERFMON_V2_CTR_BASE + 6,
            global_ctl_msr: 0xC001_0300,
            global_status_clr_msr: 0xC001_0302,
            raw_evtsel: PERF_EVT_SEL_ENABLE | 0x0041,
            counter_bits: 48,
        };
        assert_eq!(desc.counter_bit(), Some(1 << 3));
        assert_eq!(desc.counter_mask(), (1u64 << 48) - 1);
        assert_eq!(
            desc.effective_evtsel(true),
            desc.raw_evtsel | PERF_EVT_SEL_IRQ_ENABLE
        );
        assert_eq!(
            desc.effective_evtsel(false),
            desc.raw_evtsel & !PERF_EVT_SEL_IRQ_ENABLE
        );
        assert_eq!(
            desc.validate_program_request(u64::MAX),
            Some((1u64 << 48) - 1)
        );

        let bad_idx = PmuCounterMsrs {
            counter_index: 64,
            ..desc
        };
        assert_eq!(bad_idx.counter_bit(), None);
        assert_eq!(bad_idx.validate_program_request(123), None);

        let bad_bits = PmuCounterMsrs {
            counter_bits: 0,
            ..desc
        };
        assert_eq!(bad_bits.counter_mask(), 0);
        assert_eq!(bad_bits.validate_program_request(123), None);
        let wide_bits = PmuCounterMsrs {
            counter_bits: 65,
            ..desc
        };
        assert_eq!(wide_bits.counter_mask(), 0);
        assert_eq!(wide_bits.validate_program_request(123), None);

        assert!(desc.counter_overflowed(1 << 3));
        assert!(!desc.counter_overflowed(1 << 2));
        assert!(!desc.counter_overflowed(0));
        assert!(!bad_idx.counter_overflowed(u64::MAX));
    }
}
