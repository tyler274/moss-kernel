//! Stateful `proptest` differential suites for `PartitionQuota`,
//! `RecoveryBudget`, `HealthStatus` and the `ExTable` helpers (`M7.5a`).
//!
//! Each test drives a random operation sequence against the production type
//! and an independent, deliberately naive reference model, then compares every
//! observable after every step.

use crate::fault_recovery::{ExTable, ExTableEntry, RecoveryBudget, RecoveryDecision};
use crate::partition::{HealthStatus, PartitionQuota, PartitionState};
use proptest::prelude::*;

#[derive(Clone, Debug)]
enum QuotaOp {
    Charge(u64),
    Reclaim,
}

fn quota_op() -> impl Strategy<Value = QuotaOp> {
    prop_oneof![
        4 => prop_oneof![0u64..64, any::<u64>(), Just(u64::MAX)].prop_map(QuotaOp::Charge),
        1 => Just(QuotaOp::Reclaim),
    ]
}

proptest! {
    /// `PartitionQuota` matches a wide-integer reference model and never
    /// exceeds its limit; reclaimed bytes are conserved.
    #[test]
    fn quota_matches_reference_model(
        limit in prop_oneof![0u64..256, any::<u64>(), Just(u64::MAX)],
        ops in proptest::collection::vec(quota_op(), 0..64),
    ) {
        let mut q = PartitionQuota::bounded(limit);
        let (mut used, mut reclaimed) = (0u128, 0u128); // `reclaimed` saturates at u64::MAX like the field
        let mut total_charged = 0u128;
        for op in ops {
            match op {
                QuotaOp::Charge(bytes) => {
                    let expect = used + u128::from(bytes) <= u128::from(limit);
                    prop_assert_eq!(q.try_charge(bytes), expect);
                    if expect {
                        used += u128::from(bytes);
                        total_charged += u128::from(bytes);
                    }
                }
                QuotaOp::Reclaim => {
                    prop_assert_eq!(u128::from(q.reclaim_all()), used);
                    reclaimed = (reclaimed + used).min(u128::from(u64::MAX));
                    used = 0;
                }
            }
            prop_assert_eq!(u128::from(q.heap_used_bytes), used);
            prop_assert!(q.heap_used_bytes <= q.heap_limit_bytes);
            prop_assert_eq!(u128::from(q.heap_reclaimed_bytes), reclaimed);
            // Conservation: everything ever charged is either live or reclaimed.
            if reclaimed < u128::from(u64::MAX) {
                prop_assert_eq!(total_charged, used + reclaimed);
            } else {
                prop_assert!(total_charged >= used + reclaimed);
            }
        }
    }

    /// An unbounded quota only refuses charges that overflow `u64`.
    #[test]
    fn unbounded_quota_refuses_only_on_overflow(a in any::<u64>(), b in any::<u64>()) {
        let mut q = PartitionQuota::unbounded();
        prop_assert!(q.try_charge(a));
        prop_assert_eq!(q.try_charge(b), a.checked_add(b).is_some());
    }

    /// `RecoveryBudget` equals a fixed-window reference model and never allows
    /// more than `max_faults` recoveries inside one window.
    #[test]
    fn recovery_budget_matches_fixed_window_model(
        max_faults in 0u32..6,
        window_ns in prop_oneof![Just(0u64), 1u64..1_000],
        steps in proptest::collection::vec((0u64..400, any::<bool>()), 0..64),
    ) {
        let mut b = RecoveryBudget::new(max_faults, window_ns);
        let (mut count, mut start) = (0u32, 0u64);
        let mut now = 0u64;
        for (delta, reset) in steps {
            if reset && delta % 7 == 0 {
                b.reset();
                count = 0;
                start = 0;
            }
            now += delta;
            let expect_allow = if max_faults == 0 {
                false
            } else {
                if count > 0 && window_ns > 0 && now.saturating_sub(start) >= window_ns {
                    count = 0;
                }
                if count == 0 {
                    start = now;
                }
                if count < max_faults {
                    count += 1;
                    true
                } else {
                    false
                }
            };
            let got = b.record_fault(now);
            prop_assert_eq!(got == RecoveryDecision::Allow, expect_allow);
            prop_assert_eq!(b.count(), count);
            prop_assert!(b.count() <= b.max_faults());
        }
    }

    /// `HealthStatus` counters are monotone and each transition lands in the
    /// documented state.
    #[test]
    fn health_status_counters_are_monotone(
        ops in proptest::collection::vec((0u8..4, any::<u32>(), any::<u64>(), any::<u64>()), 0..64),
    ) {
        let mut h = HealthStatus::default();
        for (kind, vector, addr, now) in ops {
            let before = h;
            match kind {
                0 => {
                    h.record_recovery(vector, addr, now);
                    prop_assert_eq!(h.state, PartitionState::Degraded);
                }
                1 => {
                    h.record_escalation(vector, addr, now);
                    prop_assert_eq!(h.state, PartitionState::Faulted);
                    prop_assert_eq!(h.escalations, before.escalations.saturating_add(1));
                }
                _ => {
                    let cold = kind == 3;
                    h.record_restart(cold, vector, addr, now);
                    prop_assert_eq!(h.state, PartitionState::Active);
                    prop_assert_eq!(
                        h.cold_restarts,
                        before.cold_restarts.saturating_add(u64::from(cold) as _)
                    );
                }
            }
            prop_assert!(h.fault_recoveries >= before.fault_recoveries);
            prop_assert!(h.escalations >= before.escalations);
            prop_assert_eq!(h.last_fault_vector, vector);
            prop_assert_eq!(h.last_fault_addr, addr);
            prop_assert_eq!(h.last_transition_ns, now);
        }
    }

    /// `ExTable::lookup` agrees with a linear scan for sorted and unsorted
    /// tables, and sorting yields a sorted permutation.
    #[test]
    fn extable_lookup_matches_linear_scan(
        raw in proptest::collection::vec((0u64..64, any::<u64>()), 0..24),
        probe in 0u64..64,
    ) {
        let mut entries: Vec<ExTableEntry> = raw
            .iter()
            .map(|&(i, f)| ExTableEntry { insn_rip: i, fixup_rip: f })
            .collect();
        fn linear_hit(e: &[ExTableEntry], probe: u64) -> Option<&ExTableEntry> {
            e.iter().find(|x| x.insn_rip == probe)
        }

        // Unsorted input: `lookup` falls back to the first exact match.
        let got = ExTable::lookup(&entries, probe);
        if ExTable::is_sorted(&entries) {
            prop_assert_eq!(got.is_some(), linear_hit(&entries, probe).is_some());
        } else {
            prop_assert_eq!(got, linear_hit(&entries, probe).map(|x| x.fixup_rip));
        }

        let mut sorted_keys: Vec<u64> = entries.iter().map(|e| e.insn_rip).collect();
        sorted_keys.sort_unstable();
        ExTable::sort_in_place(&mut entries);
        prop_assert!(ExTable::is_sorted(&entries));
        prop_assert_eq!(entries.iter().map(|e| e.insn_rip).collect::<Vec<_>>(), sorted_keys);
        let hit = ExTable::lookup_sorted(&entries, probe);
        prop_assert_eq!(hit.is_some(), linear_hit(&entries, probe).is_some());
        if let Some(fixup) = hit {
            prop_assert!(entries.iter().any(|e| e.insn_rip == probe && e.fixup_rip == fixup));
        }
    }
}
