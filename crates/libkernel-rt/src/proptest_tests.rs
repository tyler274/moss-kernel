//! Property-based tests for `libkernel-rt` (`RT-M2`–`RT-M5`).

use crate::cbs::{CBS_BANDWIDTH_SCALE, CbsParams, admission_check, pair_fits_exact};
use crate::fault_policy::{FaultAction, FaultOutcome, FaultPolicyConfig, PartitionFaultState};
use crate::partition::{MajorFrameSchedule, PartitionAclMatrix, PartitionId, TimeWindow};
use proptest::prelude::*;

proptest! {
    #[test]
    fn schedule_rejects_any_overlap_or_zero_duration(
        major in 1u64..10_000,
        s0 in 0u64..10_000,
        e0 in 0u64..10_000,
        s1 in 0u64..10_000,
        e1 in 0u64..10_000,
        p0 in 0u16..32,
        p1 in 0u16..32,
        probe in 0u64..10_000,
    ) {
        let windows = [
            TimeWindow { partition: PartitionId(p0), start_ns: s0, end_ns: e0 },
            TimeWindow { partition: PartitionId(p1), start_ns: s1, end_ns: e1 },
        ];
        let res = MajorFrameSchedule::new(major, &windows);
        let expect_ok = s0 < e0 && e0 <= s1 && s1 < e1 && e1 <= major && p0 != p1;
        prop_assert_eq!(res.is_ok(), expect_ok);
        if let Ok(sched) = res {
            let active = sched.active_partition_at(probe);
            if probe >= s0 && probe < e0 {
                prop_assert_eq!(active, Some(PartitionId(p0)));
            } else if probe >= s1 && probe < e1 {
                prop_assert_eq!(active, Some(PartitionId(p1)));
            } else {
                prop_assert_eq!(active, None);
            }
        }
    }

    #[test]
    fn acl_matrix_is_strictly_fail_closed(
        s in 0u16..40,
        d in 0u16..40,
        auth_s in 0u16..32,
        auth_d in 0u16..32,
    ) {
        let mut acl = PartitionAclMatrix::deny_all();
        acl.authorize(PartitionId(auth_s), PartitionId(auth_d)).unwrap();
        let allowed = acl.can_ipc(PartitionId(s), PartitionId(d));
        let expect = s < 32 && d < 32 && (s == d || (s == auth_s && d == auth_d));
        prop_assert_eq!(allowed, expect);
    }

    #[test]
    fn cbs_admission_never_admits_overutilized_pair(
        r1 in 1u64..1_000_000,
        p1 in 1u64..1_000_000,
        r2 in 1u64..1_000_000,
        p2 in 1u64..1_000_000,
        max_ppm in 1u64..=CBS_BANDWIDTH_SCALE,
    ) {
        prop_assume!(r1 <= p1 && r2 <= p2);
        let a = CbsParams { runtime_ns: r1, period_ns: p1 };
        let b = CbsParams { runtime_ns: r2, period_ns: p2 };
        if admission_check(&[a, b], max_ppm).is_ok() {
            prop_assert_eq!(pair_fits_exact(a, b, max_ppm), Ok(true));
        }
    }

    // Cross-check formal/verus/cbs_admission.rs against the production loop.
    #[test]
    fn cbs_admitted_demand_fits_window(
        tasks in prop::collection::vec((1u64..=1_000, 1u64..=10_000).prop_map(|(runtime_ns, slack)| {
            CbsParams { runtime_ns, period_ns: runtime_ns + slack }
        }), 0..16),
        window in any::<u64>(),
        max_ppm in 1u64..=CBS_BANDWIDTH_SCALE,
    ) {
        let scale = u128::from(CBS_BANDWIDTH_SCALE);
        let charge: u128 = tasks.iter().map(|t| {
            let n = u128::from(t.runtime_ns) * scale;
            let p = u128::from(t.period_ns);
            n / p + u128::from(n % p != 0)
        }).sum();
        let result = admission_check(&tasks, max_ppm);
        prop_assert_eq!(result.is_ok(), charge <= u128::from(max_ppm));
        if let Ok(total) = result {
            prop_assert_eq!(u128::from(total), charge);
            let demand: u128 = tasks.iter().map(|t| {
                u128::from(window / t.period_ns) * u128::from(t.runtime_ns)
            }).sum();
            prop_assert!(demand * scale <= u128::from(window) * charge);
        }
    }

    #[test]
    fn fault_loop_always_quarantines_after_max_recoveries(
        max_rec in 0u32..8,
        win in 1u64..10_000,
        step in 0u64..50,
    ) {
        prop_assume!((max_rec as u64) * step < win);
        let cfg = FaultPolicyConfig {
            action: FaultAction::RestartPartition,
            max_recoveries_in_window: max_rec,
            window_ns: win,
        };
        let mut st = PartitionFaultState::new(cfg, 100).unwrap();
        for i in 0..max_rec {
            let out = st.record_fault(100 + (i as u64) * step);
            prop_assert_eq!(out, FaultOutcome::Restarted { attempt: i + 1 });
            prop_assert!(!st.is_quarantined());
        }
        let escalated = st.record_fault(100 + (max_rec as u64) * step);
        prop_assert_eq!(escalated, FaultOutcome::Quarantined);
        prop_assert!(st.is_quarantined());
        // Monotone: stays quarantined even far in the future.
        prop_assert_eq!(st.record_fault(100 + win * 10), FaultOutcome::Quarantined);
    }
}
