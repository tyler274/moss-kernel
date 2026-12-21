//! Opt-in SEGV recovery scope (`catch_segv`), anti-livelock budget, and
//! monotone quarantine controller.

use crate::abi::{FaultReport, MossFaultPolicy, RecoverError};
use crate::cow::{CowError, CowVmaRegion, RollbackStats};

/// Recovery decision returned by [`RecoverController::on_fault`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultDisposition {
    /// Terminate immediately (fail-closed default or exhausted budget).
    EscalateFailClosed,
    /// Deliver fault report to opt-in POSIX `SIGSEGV` handler.
    DeliverSigsegv,
    /// Deliver fault report to opt-in `userfaultfd(2)` supervisor.
    DeliverUserfaultfd,
    /// Roll back to armed checkpoint within budget.
    ResumeCheckpoint {
        /// 1-based attempt counter inside the current window.
        attempt: u32,
    },
    /// Trigger a warm partition restart.
    RestartWarm {
        /// 1-based attempt counter inside the current window.
        attempt: u32,
    },
    /// Trigger a cold partition restart.
    RestartCold {
        /// 1-based attempt counter inside the current window.
        attempt: u32,
    },
    /// Scope is permanently quarantined due to prior exhaustion or fatal kill.
    Quarantined,
}

/// Anti-livelock rate limiter bounding recoveries per nanosecond window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryBudget {
    max_faults: u32,
    window_ns: u64,
    count: u32,
    window_start_ns: u64,
}

impl RecoveryBudget {
    /// Creates a budget allowing at most `max_faults` recoveries per `window_ns`
    /// nanoseconds (`window_ns == 0` enforces a lifetime cap until reset).
    #[must_use]
    pub const fn new(max_faults: u32, window_ns: u64) -> Self {
        Self {
            max_faults,
            window_ns,
            count: 0,
            window_start_ns: 0,
        }
    }

    /// Creates a fail-closed zero-recovery budget.
    #[must_use]
    pub const fn fail_closed() -> Self {
        Self::new(0, 0)
    }

    /// Maximum recoveries allowed per window.
    #[must_use]
    pub const fn max_faults(&self) -> u32 {
        self.max_faults
    }

    /// Recoveries consumed in the current window.
    #[must_use]
    pub const fn count(&self) -> u32 {
        self.count
    }

    /// Records a fault at `now_ns`, returning `Some(attempt)` if permitted or
    /// `None` if exhausted.
    pub fn try_consume(&mut self, now_ns: u64) -> Option<u32> {
        if self.max_faults == 0 {
            return None;
        }
        if self.window_ns > 0 && now_ns.saturating_sub(self.window_start_ns) >= self.window_ns {
            self.window_start_ns = now_ns;
            self.count = 0;
        }
        if self.count >= self.max_faults {
            return None;
        }
        self.count += 1;
        Some(self.count)
    }

    /// Resets the counter and active window start timestamp.
    pub fn reset(&mut self, now_ns: u64) {
        self.count = 0;
        self.window_start_ns = now_ns;
    }
}

/// Pure-safe per-scope SEGV recovery controller (`RT-M6`).
///
/// Defaults strictly to [`MossFaultPolicy::FailClosed`] and escalates
/// monotonically to permanent quarantine when the recovery budget is exhausted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoverController {
    policy: MossFaultPolicy,
    budget: RecoveryBudget,
    cold_restart: bool,
    quarantined: bool,
    total_faults: u64,
    last_report: Option<FaultReport>,
}

impl Default for RecoverController {
    fn default() -> Self {
        Self::fail_closed()
    }
}

impl RecoverController {
    /// Creates a strictly fail-closed controller (zero recoveries permitted).
    #[must_use]
    pub const fn fail_closed() -> Self {
        Self {
            policy: MossFaultPolicy::FailClosed,
            budget: RecoveryBudget::fail_closed(),
            cold_restart: false,
            quarantined: false,
            total_faults: 0,
            last_report: None,
        }
    }

    /// Creates an opt-in recovery controller with explicit policy and budget.
    #[must_use]
    pub const fn new(policy: MossFaultPolicy, budget: RecoveryBudget, cold_restart: bool) -> Self {
        Self {
            policy,
            budget,
            cold_restart,
            quarantined: false,
            total_faults: 0,
            last_report: None,
        }
    }

    /// Returns the active [`MossFaultPolicy`].
    #[must_use]
    pub const fn policy(&self) -> MossFaultPolicy {
        self.policy
    }

    /// Returns `true` if permanently quarantined.
    #[must_use]
    pub const fn is_quarantined(&self) -> bool {
        self.quarantined
    }

    /// Returns total faults recorded by this controller.
    #[must_use]
    pub const fn total_faults(&self) -> u64 {
        self.total_faults
    }

    /// Returns the most recent validated [`FaultReport`].
    #[must_use]
    pub const fn last_report(&self) -> Option<&FaultReport> {
        self.last_report.as_ref()
    }

    /// Processes a fault report and updates quarantine/budget state.
    pub fn on_fault(&mut self, mut report: FaultReport) -> Result<FaultDisposition, RecoverError> {
        report.validate()?;
        self.total_faults = self.total_faults.saturating_add(1);
        if self.quarantined {
            self.last_report = Some(report);
            return Ok(FaultDisposition::Quarantined);
        }
        if !self.policy.allows_recovery() {
            self.quarantined = true;
            self.last_report = Some(report);
            return Ok(FaultDisposition::EscalateFailClosed);
        }
        let Some(attempt) = self.budget.try_consume(report.timestamp_ns) else {
            self.quarantined = true;
            self.last_report = Some(report);
            return Ok(FaultDisposition::Quarantined);
        };
        report.attempt = attempt;
        self.last_report = Some(report);
        Ok(match self.policy {
            MossFaultPolicy::FailClosed => FaultDisposition::EscalateFailClosed,
            MossFaultPolicy::PosixSigsegv => FaultDisposition::DeliverSigsegv,
            MossFaultPolicy::Userfaultfd => FaultDisposition::DeliverUserfaultfd,
            MossFaultPolicy::SafeResumeCheckpoint => FaultDisposition::ResumeCheckpoint { attempt },
            MossFaultPolicy::RestartPartition => {
                if self.cold_restart {
                    FaultDisposition::RestartCold { attempt }
                } else {
                    FaultDisposition::RestartWarm { attempt }
                }
            }
        })
    }
}

/// Outcome returned by [`catch_segv`] and [`catch_segv_with_cow`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoverOutcome<T> {
    /// Protected closure completed cleanly without faulting.
    Completed(T),
    /// Fault occurred and was recovered within budget.
    Recovered {
        /// Fault metadata recorded when the fault tripped.
        report: FaultReport,
        /// Disposition returned by [`RecoverController::on_fault`].
        disposition: FaultDisposition,
        /// Optional `VMA_CHECKPOINT_COW` rollback statistics.
        rollback: Option<RollbackStats>,
    },
    /// Fault escalated fail-closed (default policy, invalid report, or quarantined).
    Escalated {
        /// Fault metadata recorded at escalation.
        report: FaultReport,
        /// Final disposition (`EscalateFailClosed` or `Quarantined`).
        disposition: FaultDisposition,
        /// Optional `VMA_CHECKPOINT_COW` rollback statistics.
        rollback: Option<RollbackStats>,
    },
}

/// Executes `f` under `ctrl` (`catch_unwind` model for SEGV).
///
/// When `f` returns `Ok(value)`, returns [`RecoverOutcome::Completed`]. When `f`
/// signals a captured [`FaultReport`] via `Err(report)`, `ctrl` enforces policy,
/// budget, and monotone quarantine escalation.
pub fn catch_segv<T, F>(
    ctrl: &mut RecoverController,
    f: F,
) -> Result<RecoverOutcome<T>, RecoverError>
where
    F: FnOnce() -> Result<T, FaultReport>,
{
    if ctrl.is_quarantined() {
        return Err(RecoverError::Quarantined);
    }
    match f() {
        Ok(val) => Ok(RecoverOutcome::Completed(val)),
        Err(report) => {
            let disp = ctrl.on_fault(report)?;
            let final_report = ctrl.last_report().copied().unwrap_or(report);
            match disp {
                FaultDisposition::EscalateFailClosed | FaultDisposition::Quarantined => {
                    Ok(RecoverOutcome::Escalated {
                        report: final_report,
                        disposition: disp,
                        rollback: None,
                    })
                }
                _ => Ok(RecoverOutcome::Recovered {
                    report: final_report,
                    disposition: disp,
                    rollback: None,
                }),
            }
        }
    }
}

/// Error returned by [`catch_segv_with_cow`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopedRecoverError {
    /// Recovery ABI/policy error.
    Recover(RecoverError),
    /// `VMA_CHECKPOINT_COW` region error.
    Cow(CowError),
}

impl From<RecoverError> for ScopedRecoverError {
    fn from(e: RecoverError) -> Self {
        Self::Recover(e)
    }
}

impl From<CowError> for ScopedRecoverError {
    fn from(e: CowError) -> Self {
        Self::Cow(e)
    }
}

/// Executes `f` inside a `VMA_CHECKPOINT_COW` scope, automatically committing on
/// `Ok(val)` and rolling back all dirtied pages on `Err(report)` before
/// returning [`RecoverOutcome::Recovered`] or [`RecoverOutcome::Escalated`].
pub fn catch_segv_with_cow<T, F>(
    ctrl: &mut RecoverController,
    region: &mut CowVmaRegion,
    scope_id: u64,
    max_dirty_pages: usize,
    f: F,
) -> Result<RecoverOutcome<T>, ScopedRecoverError>
where
    F: FnOnce(&mut CowVmaRegion) -> Result<T, FaultReport>,
{
    if ctrl.is_quarantined() {
        return Err(ScopedRecoverError::Recover(RecoverError::Quarantined));
    }
    region.begin_checkpoint(scope_id, max_dirty_pages)?;
    match f(region) {
        Ok(val) => {
            region.commit()?;
            Ok(RecoverOutcome::Completed(val))
        }
        Err(report) => {
            let stats = region.rollback()?;
            let disp = ctrl.on_fault(report)?;
            let final_report = ctrl.last_report().copied().unwrap_or(report);
            match disp {
                FaultDisposition::EscalateFailClosed | FaultDisposition::Quarantined => {
                    Ok(RecoverOutcome::Escalated {
                        report: final_report,
                        disposition: disp,
                        rollback: Some(stats),
                    })
                }
                _ => Ok(RecoverOutcome::Recovered {
                    report: final_report,
                    disposition: disp,
                    rollback: Some(stats),
                }),
            }
        }
    }
}
