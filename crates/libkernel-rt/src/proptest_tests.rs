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

mod rt_m8_1 {
    use crate::cache_partition::{
        CatCapabilities, CatEnforcement, ClosMasks, ClosMember, ClosRequest, ColourPlan,
        ColourRequest, Criticality, LlcGeometry,
    };
    use crate::memguard::{
        CoreBudget, CoreMonitor, CoreRegulator, MemGuardConfig, PmuSupport, Regulation,
    };
    use crate::multicore::{
        BarrierArrival, CoreBinding, CoreMask, CoreWindow, MifBarrier, MultiCoreSchedule,
    };
    use crate::partition::PartitionId;
    use proptest::prelude::*;

    fn window() -> impl Strategy<Value = CoreWindow> {
        (0u16..4, 0u8..3, 1u32..16, 0u64..1000, 1u64..400).prop_map(|(p, b, c, s, len)| {
            CoreWindow {
                partition: PartitionId(p),
                binding: match b {
                    0 => CoreBinding::Amp,
                    1 => CoreBinding::Bmp,
                    _ => CoreBinding::Smp,
                },
                cores: CoreMask(c),
                start_ns: s,
                end_ns: s + len,
            }
        })
    }

    proptest! {
        #[test]
        fn accepted_schedule_has_one_partition_per_core_instant(
            windows in proptest::collection::vec(window(), 1..8),
            mif in 1u64..1000,
            core in 0usize..4,
            t in 0u64..1000,
        ) {
            if let Ok(s) = MultiCoreSchedule::new(1000, 4, &[0, mif], &windows) {
                let owners = windows
                    .iter()
                    .filter(|w| w.cores.contains(core) && w.start_ns <= t && t < w.end_ns)
                    .count();
                prop_assert!(owners <= 1);
                prop_assert_eq!(s.active_on(core, t).is_some(), owners == 1);
                for w in &windows {
                    prop_assert!(w.end_ns <= mif || w.start_ns >= mif);
                }
                prop_assert!(s.next_barrier_ns(t) == mif || s.next_barrier_ns(t) == 1000);
            }
        }

        #[test]
        fn barrier_releases_exactly_when_last_participant_arrives(
            participants in 1u32..256,
            order in Just((0usize..8).collect::<Vec<_>>()).prop_shuffle(),
        ) {
            let b = MifBarrier::new(CoreMask(participants)).unwrap();
            let mut releases = 0;
            let mut seen = 0u32;
            for core in order {
                let r = b.arrive(core, 0);
                if participants & (1 << core) == 0 {
                    prop_assert_eq!(r, BarrierArrival::NotParticipant);
                    continue;
                }
                seen |= 1 << core;
                if seen == participants {
                    prop_assert_eq!(r, BarrierArrival::Released);
                    releases += 1;
                } else {
                    prop_assert_eq!(r, BarrierArrival::Waiting);
                }
            }
            prop_assert_eq!(releases, 1);
            prop_assert_eq!(b.generation(), 1);
        }

        #[test]
        fn colour_plan_never_shares_safety_frames(
            a in 1u64..=u64::from(u32::MAX),
            b in 1u64..=u64::from(u32::MAX),
            safety_a: bool,
            paddr: u64,
        ) {
            let geo = LlcGeometry { size_bytes: 2 << 20, ways: 16, page_bytes: 4096 };
            let crit = |s| if s { Criticality::Safety } else { Criticality::BestEffort };
            let reqs = [
                ColourRequest { partition: PartitionId(0), criticality: crit(safety_a), colours: a },
                ColourRequest { partition: PartitionId(1), criticality: Criticality::BestEffort, colours: b },
            ];
            match ColourPlan::new(geo, &reqs) {
                Ok(plan) => {
                    if safety_a {
                        prop_assert!(
                            !(plan.frame_allowed(PartitionId(0), paddr)
                                && plan.frame_allowed(PartitionId(1), paddr))
                        );
                    }
                }
                Err(_) => prop_assert!(safety_a && a & b != 0),
            }
        }

        #[test]
        fn memguard_throttle_matches_cumulative_usage(
            budget in 1u64..10_000,
            deltas in proptest::collection::vec(0u64..2_000, 0..16),
        ) {
            let cfg = MemGuardConfig::new(1000, budget, &[CoreBudget { budget, regulated: true }]).unwrap();
            let mut r = cfg.regulator(0).unwrap();
            let mut total = 0u64;
            for d in deltas {
                total += d;
                let res = r.account(d);
                prop_assert_eq!(res == Regulation::Throttled, total >= budget);
            }
        }

        #[test]
        fn monitor_only_core_counts_at_most_one_overrun_per_period(
            budget in 0u64..1000,
            periods in proptest::collection::vec(proptest::collection::vec(0u64..500, 0..8), 1..6),
        ) {
            let mut r = CoreRegulator::new(CoreBudget { budget, regulated: false });
            let mut expected = 0u64;
            for period in periods {
                let total: u64 = period.iter().sum();
                for d in period {
                    prop_assert_ne!(r.account(d), Regulation::Throttled);
                }
                if total > budget {
                    expected += 1;
                }
                r.replenish();
            }
            prop_assert_eq!(r.overruns(), expected);
        }

        /// Drives a regulated core's monitor with a narrow, wrapping counter
        /// across ticks and checks it against a reference count of events.
        #[test]
        fn memguard_monitor_matches_reference_across_periods(
            budget in 1u64..200,
            steps in proptest::collection::vec((0u64..150, 0u64..400, any::<bool>()), 1..40),
        ) {
            let period = 100u64;
            let cfg = MemGuardConfig::new(period, budget, &[CoreBudget { budget, regulated: true }]).unwrap();
            let pmu = PmuSupport::Overflow { counter_bits: 8 };
            let mut m = CoreMonitor::arm(&cfg, 0, pmu, 0).unwrap();
            let mask = 0xffu64;
            let mut raw = m.programmed();
            let mut used = 0u64;
            let mut throttled = false;
            let mut now = 0u64;
            let mut period_start = 0u64;
            let mut periods = 0u64;
            for (events, advance, overflow) in steps {
                // At most one wrap between readings.
                raw = (raw + events.min(mask)) & mask;
                used += events.min(mask);
                if overflow {
                    prop_assert_eq!(m.overflow(raw), Regulation::Throttled);
                    throttled = true;
                } else {
                    let res = m.read(raw);
                    throttled |= used >= budget;
                    prop_assert_eq!(res == Regulation::Throttled, throttled);
                }
                prop_assert_eq!(m.stats().used, used);
                prop_assert_eq!(m.may_dispatch_best_effort(), !throttled);
                now += advance;
                let replenished = m.tick(now, raw);
                if now - period_start >= period {
                    prop_assert_eq!(replenished, Some(m.programmed()));
                    period_start = now - (now - period_start) % period;
                    periods += 1;
                    used = 0;
                    throttled = false;
                    raw = m.programmed();
                } else {
                    prop_assert_eq!(replenished, None);
                }
                prop_assert_eq!(m.period_start_ns(), period_start);
                prop_assert_eq!(m.stats().periods, periods);
                prop_assert_eq!(m.may_dispatch_best_effort(), !throttled);
            }
        }

        /// Replays random QoS calls through `ClosMasks` the way the kernel does
        /// (admit, then record what was programmed) and checks after every step
        /// that no safety CLOS shares a way with CLOS 0 or any other used CLOS.
        #[test]
        fn clos_admission_keeps_safety_ways_exclusive(
            steps in proptest::collection::vec(
                (0usize..4, 0u16..6, proptest::option::of(0u32..16), 0u32..16, any::<bool>()),
                1..24,
            ),
        ) {
            let caps = CatCapabilities { cbm_len: 8, num_clos: 6, contiguous_cbm: true, cdp: false };
            let crit = |s| if s { Criticality::Safety } else { Criticality::BestEffort };
            let mut masks = ClosMasks::new();
            // Four partitions: (clos, safety).
            let mut parts = [(0u16, false); 4];
            for (who, clos, lo, len, safety) in steps {
                // `len` 0 means "keep the CLOS's mask"; otherwise a contiguous run.
                let cbm = lo.filter(|_| len != 0).map(|lo| ((1u32 << len.min(8)) - 1) << (lo % 8));
                let req = ClosRequest { clos, cbm, criticality: crit(safety) };
                let others: Vec<ClosMember> = parts
                    .iter()
                    .enumerate()
                    .filter(|&(i, _)| i != who)
                    .map(|(_, &(c, s))| ClosMember { clos: c, criticality: crit(s) })
                    .collect();
                let enforcement = CatEnforcement::SingleDomainUntested;
                if let Ok(mask) = masks.admit(caps, enforcement, req, &others) {
                    if let Some(m) = cbm {
                        prop_assert_eq!(mask, m);
                        masks.record(clos, m);
                    }
                    parts[who] = (clos, safety);
                }
                for (i, &(c, s)) in parts.iter().enumerate() {
                    if !s || c == 0 {
                        continue;
                    }
                    let mine = masks.effective(c, caps);
                    prop_assert_eq!(mine & masks.effective(0, caps), 0);
                    for (j, &(oc, _)) in parts.iter().enumerate() {
                        if i == j || oc == 0 {
                            continue;
                        }
                        prop_assert_ne!(oc, c);
                        prop_assert_eq!(mine & masks.effective(oc, caps), 0);
                    }
                }
            }
        }
    }
}
