//! Pure-safe `#![no_std]` INTEGRITY Separation Kernel real-time primitives
//! for Moss (`RT-M2`–`RT-M5` / `M9`):
//! - [`partition`]: major-frame time-partition schedule validation & IPC ACL matrix.
//! - [`cbs`]: overflow-safe integer EDF/CBS admission control & budget enforcement.
//! - [`fault_policy`]: `RT-M6.4` bounded fault-recovery & quarantine state machine.
//! - [`multicore`]: `RT-M8.1` AMP/BMP/SMP major/minor-frame schedule and MIF barrier.
//! - [`cache_partition`]: `RT-M8.1` L3 CAT/CDP and page-colouring isolation plans.
//! - [`memguard`]: `RT-M8.1` PMU-driven MemGuard bandwidth admission and regulation.
//! - [`sched_ext`]: `M7.12e` nested `sched_ext` sub-scheduler hierarchy, watchdog, and hard-RT isolation.
//! - [`scx_cpuperf`]: `M6.10` `sched_ext` `cpuperf` kfuncs and Linux `v7.4` lazy preemption / proxy execution hooks.
//! - [`zen5_qos`]: `RT-M8` AMD Zen 5 L3 CAT/CDP and MBA register encoders/validators.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cache_partition;
pub mod cbs;
pub mod fault_policy;
pub mod memguard;
pub mod multicore;
pub mod partition;
pub mod sched_ext;
pub mod scx_cpuperf;
pub mod zen5_qos;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, not(miri), not(loom)))]
mod proptest_tests;

#[cfg(loom)]
mod loom_tests;

/// Unified error type returned by `libkernel-rt` validators and state machines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RtError {
    /// Invalid major-frame duration, empty schedule, or malformed parameter.
    InvalidSchedule,
    /// Two time windows overlap or are not strictly monotonic.
    OverlappingWindow,
    /// A time window has `start_ns >= end_ns`.
    ZeroDurationWindow,
    /// The same `PartitionId` appears in multiple windows.
    DuplicatePartitionId,
    /// A window's `end_ns` exceeds `major_frame_ns`.
    WindowExceedsMajorFrame,
    /// Partition or window capacity exceeded.
    CapacityExceeded,
    /// Requested CBS utilization exceeds the admission ceiling.
    BandwidthExceeded,
    /// Invalid CBS parameters (`runtime_ns == 0`, `period_ns == 0`, or `runtime > period`).
    InvalidCbsParams,
    /// Cross-partition IPC denied by the INTEGRITY ACL matrix.
    CrossPartitionDenied,
    /// Partition is permanently quarantined after exceeding fault budget.
    Quarantined,
    /// Invalid fault policy configuration (`window_ns == 0`).
    InvalidFaultPolicy,
    /// A core set is empty, out of range, or inconsistent with the partition's AMP/BMP/SMP binding.
    InvalidCoreBinding,
    /// A multi-core window straddles a minor-frame boundary.
    WindowCrossesMinorFrame,
    /// A cache allocation mask, colour set or LLC geometry is malformed.
    InvalidCachePlan,
    /// A safety partition's cache share overlaps another partition's.
    CacheIsolationViolated,
    /// A CLOS already carries a different capacity bitmask.
    ClosMaskConflict,
    /// The platform cannot enforce the requested cache allocation.
    CacheIsolationUnenforceable,
    /// The core's PMU cannot count memory traffic, or cannot interrupt on
    /// overflow for a regulated core, so MemGuard cannot be enforced.
    MemGuardUnavailable,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbs::{
        CBS_BANDWIDTH_SCALE, CbsParams, CbsServerState, admission_check, pair_fits_exact,
    };
    use crate::fault_policy::{
        AtomicPartitionBudget, FaultAction, FaultOutcome, FaultPolicyConfig, PartitionFaultState,
    };
    use crate::partition::{MajorFrameSchedule, PartitionAclMatrix, PartitionId, TimeWindow};

    #[test]
    fn schedule_and_acl_enforce_isolation() {
        let p0 = PartitionId::new(0).unwrap();
        let p1 = PartitionId::new(1).unwrap();
        let sched = MajorFrameSchedule::new(
            1000,
            &[
                TimeWindow {
                    partition: p0,
                    start_ns: 0,
                    end_ns: 400,
                },
                TimeWindow {
                    partition: p1,
                    start_ns: 500,
                    end_ns: 900,
                },
            ],
        )
        .unwrap();
        assert_eq!(sched.active_partition_at(0), Some(p0));
        assert_eq!(sched.active_partition_at(450), None);
        assert_eq!(sched.active_partition_at(700), Some(p1));
        assert_eq!(sched.active_partition_at(1000), None);

        assert_eq!(
            MajorFrameSchedule::new(
                1000,
                &[
                    TimeWindow {
                        partition: p0,
                        start_ns: 0,
                        end_ns: 500,
                    },
                    TimeWindow {
                        partition: p1,
                        start_ns: 400,
                        end_ns: 800,
                    },
                ],
            ),
            Err(RtError::OverlappingWindow)
        );

        let mut acl = PartitionAclMatrix::deny_all();
        assert!(acl.can_ipc(p0, p0));
        assert_eq!(acl.check_ipc(p0, p1), Err(RtError::CrossPartitionDenied));
        acl.authorize(p0, p1).unwrap();
        assert_eq!(acl.check_ipc(p0, p1), Ok(()));
        assert_eq!(acl.check_ipc(p1, p0), Err(RtError::CrossPartitionDenied));
    }

    #[test]
    fn cbs_admission_and_budget_enforcement() {
        let t1 = CbsParams {
            runtime_ns: 200,
            period_ns: 1000,
        };
        let t2 = CbsParams {
            runtime_ns: 700,
            period_ns: 1000,
        };
        assert_eq!(admission_check(&[t1, t2], CBS_BANDWIDTH_SCALE), Ok(900_000));
        assert_eq!(pair_fits_exact(t1, t2, CBS_BANDWIDTH_SCALE), Ok(true));

        let t3 = CbsParams {
            runtime_ns: 200,
            period_ns: 1000,
        };
        assert_eq!(
            admission_check(&[t1, t2, t3], CBS_BANDWIDTH_SCALE),
            Err(RtError::BandwidthExceeded)
        );

        let mut srv = CbsServerState::new(t1, 1000).unwrap();
        assert!(!srv.consume_and_check_throttle(150, 1150));
        assert_eq!(srv.remaining_budget_ns, 50);
        assert!(srv.consume_and_check_throttle(50, 1200));
        assert!(srv.throttled);
        srv.on_job_arrival(2000);
        assert!(!srv.throttled);
        assert_eq!(srv.remaining_budget_ns, 200);
        assert_eq!(srv.deadline_ns, 3000);

        // Multi-period gap replenishment must advance deadline past now_ns (no catch-up burst).
        assert!(!srv.consume_and_check_throttle(200, 10_000));
        assert_eq!(srv.deadline_ns, 11_000);
        assert_eq!(srv.remaining_budget_ns, 200);
    }

    #[test]
    fn fault_policy_escalates_and_atomic_budget_quarantines() {
        let cfg = FaultPolicyConfig {
            action: FaultAction::RestartPartition,
            max_recoveries_in_window: 2,
            window_ns: 1000,
        };
        let mut st = PartitionFaultState::new(cfg, 100).unwrap();
        assert_eq!(st.record_fault(110), FaultOutcome::Restarted { attempt: 1 });
        assert_eq!(st.record_fault(120), FaultOutcome::Restarted { attempt: 2 });
        assert_eq!(st.record_fault(130), FaultOutcome::Quarantined);
        assert!(st.is_quarantined());
        assert_eq!(st.record_fault(5000), FaultOutcome::Quarantined);

        let budget = AtomicPartitionBudget::new(100);
        assert_eq!(budget.try_consume(30), Ok(70));
        budget.replenish(90).unwrap();
        let clamped = AtomicPartitionBudget::new(1u64 << 63);
        assert_eq!(clamped.snapshot(), ((1u64 << 63) - 1, false));
        clamped.replenish(u64::MAX).unwrap();
        assert_eq!(clamped.snapshot(), ((1u64 << 63) - 1, false));
        budget.quarantine();
        assert_eq!(budget.try_consume(10), Err(RtError::Quarantined));
        assert_eq!(budget.replenish(100), Err(RtError::Quarantined));
    }
}
