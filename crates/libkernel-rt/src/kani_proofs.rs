//! Bounded Kani formal verification proofs for `libkernel-rt` (`RT-M2`–`RT-M5`).

use crate::cbs::{
    CBS_BANDWIDTH_SCALE, CbsParams, CbsServerState, admission_check, pair_fits_exact,
};
use crate::fault_policy::{FaultAction, FaultOutcome, FaultPolicyConfig, PartitionFaultState};
use crate::partition::{MajorFrameSchedule, PartitionAclMatrix, PartitionId, TimeWindow};

#[kani::proof]
#[kani::unwind(4)]
fn kani_major_frame_schedule_rejects_overlap_and_disjoint_lookup() {
    let major: u64 = kani::any();
    let s0: u64 = kani::any();
    let e0: u64 = kani::any();
    let s1: u64 = kani::any();
    let e1: u64 = kani::any();
    let p0: u16 = kani::any();
    let p1: u16 = kani::any();
    let t: u64 = kani::any();

    let windows = [
        TimeWindow {
            partition: PartitionId(p0),
            start_ns: s0,
            end_ns: e0,
        },
        TimeWindow {
            partition: PartitionId(p1),
            start_ns: s1,
            end_ns: e1,
        },
    ];
    if let Ok(sched) = MajorFrameSchedule::new(major, &windows) {
        assert!(major > 0);
        assert!(s0 < e0 && e0 <= s1 && s1 < e1 && e1 <= major);
        assert!(p0 != p1);
        let active = sched.active_partition_at(t);
        if t >= s0 && t < e0 {
            assert_eq!(active, Some(PartitionId(p0)));
        } else if t >= s1 && t < e1 {
            assert_eq!(active, Some(PartitionId(p1)));
        } else {
            assert_eq!(active, None);
        }
    }
}

#[kani::proof]
fn kani_partition_acl_matrix_fail_closed_unless_authorized() {
    let mut acl = PartitionAclMatrix::deny_all();
    let s: u16 = kani::any();
    let d: u16 = kani::any();
    let auth_s: u16 = kani::any();
    let auth_d: u16 = kani::any();

    let _ = acl.authorize(PartitionId(auth_s), PartitionId(auth_d));
    let allowed = acl.can_ipc(PartitionId(s), PartitionId(d));
    if s >= 32 || d >= 32 {
        assert!(!allowed);
    } else if s == d {
        assert!(allowed);
    } else if s == auth_s && d == auth_d {
        assert!(allowed);
    } else {
        assert!(!allowed);
    }
}

#[kani::proof]
fn kani_cbs_pair_fits_exact_no_overflow() {
    let r1: u64 = kani::any();
    let r2: u64 = kani::any();
    let p1 = 1000u64;
    let p2 = 1000u64;
    let max_ppm = if kani::any() {
        500_000
    } else {
        CBS_BANDWIDTH_SCALE
    };
    kani::assume(r1 > 0 && r1 <= p1 && r2 > 0 && r2 <= p2);

    let a = CbsParams {
        runtime_ns: r1,
        period_ns: p1,
    };
    let b = CbsParams {
        runtime_ns: r2,
        period_ns: p2,
    };
    let fits = pair_fits_exact(a, b, max_ppm).unwrap();
    assert_eq!(fits, (r1 + r2) * 1000 <= max_ppm);
}

#[kani::proof]
fn kani_cbs_admission_check_enforces_max_util() {
    let r1: u64 = kani::any();
    let r2: u64 = kani::any();
    let p1: u64 = if kani::any() { 1000 } else { 500 };
    let p2: u64 = if kani::any() { 1000 } else { 250 };
    let max_ppm: u64 = (kani::any::<u16>() as u64) * 16;
    kani::assume(r1 <= 1000 && r2 <= 1000);

    let a = CbsParams {
        runtime_ns: r1,
        period_ns: p1,
    };
    let b = CbsParams {
        runtime_ns: r2,
        period_ns: p2,
    };
    if let Ok(total_ppm) = admission_check(&[a, b], max_ppm) {
        assert!(max_ppm > 0 && max_ppm <= CBS_BANDWIDTH_SCALE);
        assert!(total_ppm <= max_ppm);
    }
}

#[kani::proof]
fn kani_cbs_budget_throttle_hard_isolation() {
    let runtime: u64 = kani::any();
    let period: u64 = kani::any();
    let now: u64 = kani::any();
    let elapsed: u64 = kani::any();
    let later: u64 = kani::any();
    kani::assume(runtime > 0 && runtime <= period);
    kani::assume(now < now.saturating_add(period));
    kani::assume(later >= now && later < u64::MAX - period);

    let params = CbsParams {
        runtime_ns: runtime,
        period_ns: period,
    };
    let mut srv = CbsServerState::new(params, now).unwrap();
    let initial_deadline = srv.deadline_ns;
    let throttled = srv.consume_and_check_throttle(elapsed, later);
    assert!(srv.remaining_budget_ns <= runtime);
    if elapsed >= runtime && later < initial_deadline {
        assert!(throttled);
        assert_eq!(srv.remaining_budget_ns, 0);
    } else if elapsed >= runtime && later >= initial_deadline {
        assert!(!throttled);
        assert!(srv.deadline_ns > later);
    }
}

#[kani::proof]
fn kani_fault_policy_quarantine_is_monotone() {
    let max_rec: u32 = kani::any();
    let win: u64 = kani::any();
    let t0: u64 = kani::any();
    let t1: u64 = kani::any();
    kani::assume(max_rec <= 3 && win > 0);

    let cfg = FaultPolicyConfig {
        action: FaultAction::RestartPartition,
        max_recoveries_in_window: max_rec,
        window_ns: win,
    };
    let mut st = PartitionFaultState::new(cfg, t0).unwrap();
    if max_rec == 0 {
        assert_eq!(st.record_fault(t0), FaultOutcome::Quarantined);
        assert!(st.is_quarantined());
        assert_eq!(st.record_fault(t1), FaultOutcome::Quarantined);
        assert!(st.is_quarantined());
    }
}

mod rt_m8_1 {
    use crate::RtError;
    use crate::cache_partition::{
        CatCapabilities, CatEnforcement, CatPlan, CatRequest, ClosMasks, ClosMember, ClosRequest,
        ColourPlan, ColourRequest, Criticality, LlcGeometry, WayMask,
    };
    use crate::memguard::{
        CoreBudget, CoreMonitor, CoreRegulator, MemGuardConfig, PmuSupport, Regulation,
    };
    use crate::multicore::{CoreBinding, CoreMask, CoreWindow, MultiCoreSchedule};
    use crate::partition::PartitionId;

    fn any_window(p: u16) -> CoreWindow {
        let binding = match kani::any::<u8>() % 3 {
            0 => CoreBinding::Amp,
            1 => CoreBinding::Bmp,
            _ => CoreBinding::Smp,
        };
        CoreWindow {
            partition: PartitionId(p),
            binding,
            cores: CoreMask(kani::any::<u32>() & 0b111),
            start_ns: kani::any::<u64>() & 0xff,
            end_ns: kani::any::<u64>() & 0xff,
        }
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_multicore_schedule_isolates_cores_and_minor_frames() {
        let p0: u16 = kani::any();
        let p1: u16 = kani::any();
        kani::assume(p0 < 2 && p1 < 2);
        let windows = [any_window(p0), any_window(p1)];
        let mif: u64 = kani::any();
        kani::assume(mif > 0 && mif < 0x100);
        if let Ok(s) = MultiCoreSchedule::new(0x100, 3, &[0, mif], &windows) {
            let [a, b] = windows;
            // Core-sharing windows never overlap in time.
            if a.cores.intersects(b.cores) {
                assert!(a.end_ns <= b.start_ns || b.end_ns <= a.start_ns);
            }
            // No window straddles the MIF barrier.
            for w in windows {
                assert!(w.end_ns <= mif || w.start_ns >= mif);
                if w.binding == CoreBinding::Amp {
                    assert_eq!(w.cores.len(), 1);
                }
            }
            if a.partition == b.partition && a.binding != CoreBinding::Smp {
                assert_eq!(a.cores, b.cores);
            }
            if a.partition != b.partition
                && (a.binding == CoreBinding::Amp || b.binding == CoreBinding::Amp)
            {
                assert!(!a.cores.intersects(b.cores));
            }
            let core: usize = kani::any();
            let t: u64 = kani::any();
            kani::assume(core < 3 && t < 0x100);
            if let Some(p) = s.active_on(core, t) {
                assert!(windows.iter().any(|w| w.partition == p
                    && w.cores.contains(core)
                    && w.start_ns <= t
                    && t < w.end_ns));
            }
        }
    }

    /// An admitted safety CLOS never overlaps `CLOS 0` or another member's CLOS,
    /// and nothing is admitted as safety where CAT cannot enforce it.
    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_clos_admission_safety_exclusive() {
        let caps = CatCapabilities {
            cbm_len: 8,
            num_clos: 4,
            contiguous_cbm: kani::any(),
            cdp: false,
        };
        let enforcement = match kani::any::<u8>() % 4 {
            0 => CatEnforcement::Unavailable,
            1 => CatEnforcement::Guest,
            2 => CatEnforcement::LocalDomainOnly,
            _ => CatEnforcement::SingleDomainUntested,
        };
        let crit = |s: bool| {
            if s {
                Criticality::Safety
            } else {
                Criticality::BestEffort
            }
        };
        let mut masks = ClosMasks::new();
        let other_clos: u16 = kani::any();
        kani::assume(other_clos < 4);
        masks.record(0, kani::any::<u32>() & 0xff);
        masks.record(other_clos, kani::any::<u32>() & 0xff);
        let other = ClosMember {
            clos: other_clos,
            criticality: crit(kani::any()),
        };
        let req = ClosRequest {
            clos: kani::any(),
            cbm: if kani::any() { Some(kani::any()) } else { None },
            criticality: crit(kani::any()),
        };
        if let Ok(mine) = masks.admit(caps, enforcement, req, &[other]) {
            if let Some(m) = req.cbm {
                assert_eq!(mine, m);
            }
            if req.criticality == Criticality::Safety {
                assert!(enforcement.enforces_exclusivity());
                assert!(req.clos != 0);
                assert_eq!(mine & masks.effective(0, caps), 0);
                if other.clos != 0 {
                    assert!(other.clos != req.clos);
                    assert_eq!(mine & masks.effective(other.clos, caps), 0);
                }
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(3)]
    fn kani_cat_plan_safety_ways_exclusive() {
        let caps = CatCapabilities {
            cbm_len: if kani::any() { 8 } else { 32 },
            num_clos: 4,
            contiguous_cbm: kani::any(),
            cdp: kani::any(),
        };
        let mk = |p: u16| CatRequest {
            partition: PartitionId(p),
            criticality: if kani::any() {
                Criticality::Safety
            } else {
                Criticality::BestEffort
            },
            ways: if kani::any() {
                WayMask::Unified(kani::any::<u32>())
            } else {
                WayMask::Split {
                    code: kani::any::<u32>() & 0x1ff,
                    data: kani::any::<u32>() & 0x1ff,
                }
            },
        };
        let reqs = [mk(0), mk(1)];
        if let Ok(plan) = CatPlan::new(caps, &reqs) {
            let [a, b] = reqs;
            let full = if caps.cbm_len >= 32 {
                u32::MAX
            } else {
                (1u32 << caps.cbm_len) - 1
            };
            assert!(a.ways.footprint() != 0 && a.ways.footprint() & !full == 0);
            if a.criticality == Criticality::Safety || b.criticality == Criticality::Safety {
                assert_eq!(a.ways.footprint() & b.ways.footprint(), 0);
            }
            if let WayMask::Split { .. } = a.ways {
                assert!(caps.cdp);
            }
            assert_eq!(plan.clos_for(PartitionId(1)).map(|c| c.0), Some(2));
        }
    }

    #[kani::proof]
    #[kani::unwind(3)]
    fn kani_colour_plan_safety_frames_exclusive() {
        let geo = LlcGeometry {
            size_bytes: 1 << 20,
            ways: 16,
            page_bytes: 4096,
        };
        let mk = |p: u16| ColourRequest {
            partition: PartitionId(p),
            criticality: if kani::any() {
                Criticality::Safety
            } else {
                Criticality::BestEffort
            },
            colours: kani::any(),
        };
        let reqs = [mk(0), mk(1)];
        if let Ok(plan) = ColourPlan::new(geo, &reqs) {
            let paddr: u64 = kani::any();
            let a = plan.frame_allowed(PartitionId(0), paddr);
            let b = plan.frame_allowed(PartitionId(1), paddr);
            if reqs[0].criticality == Criticality::Safety
                || reqs[1].criticality == Criticality::Safety
            {
                assert!(!(a && b));
            }
            assert!(!plan.frame_allowed(PartitionId(2), paddr));
            assert!(plan.colour_of(paddr) < 16);
        }
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_memguard_admission_conserves_bandwidth() {
        let budgets = [
            CoreBudget {
                budget: kani::any(),
                regulated: kani::any(),
            },
            CoreBudget {
                budget: kani::any(),
                regulated: kani::any(),
            },
            CoreBudget {
                budget: kani::any(),
                regulated: kani::any(),
            },
        ];
        let guaranteed: u64 = kani::any();
        if let Ok(cfg) = MemGuardConfig::new(1, guaranteed, &budgets) {
            let total = budgets.iter().map(|b| u128::from(b.budget)).sum::<u128>();
            assert!(total <= u128::from(guaranteed));
            assert_eq!(cfg.budgets().len(), 3);
        }
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_memguard_regulated_core_stops_at_budget() {
        let budget: u64 = kani::any();
        kani::assume(budget > 0);
        let mut r = CoreRegulator::new(CoreBudget {
            budget,
            regulated: true,
        });
        for _ in 0..3 {
            let d: u64 = kani::any();
            let before = r.used();
            let throttled_before = r.is_throttled();
            let res = r.account(d);
            assert_eq!(
                res == Regulation::Throttled,
                r.used() >= budget || throttled_before
            );
            assert!(r.used() >= before);
            assert!(res != Regulation::Overrun);
        }
        r.replenish();
        assert!(!r.is_throttled());
        assert_eq!(r.used(), 0);
    }

    #[kani::proof]
    fn kani_memguard_preload_overflows_after_remaining() {
        let budget: u64 = kani::any();
        let used: u64 = kani::any();
        let bits: u32 = kani::any();
        let mut r = CoreRegulator::new(CoreBudget {
            budget,
            regulated: true,
        });
        r.account(used);
        if let Some(pre) = r.overflow_preload(bits) {
            assert!(bits >= 1 && bits <= 64);
            let span = 1u128 << bits;
            assert!(u128::from(pre) < span);
            assert_eq!(span - u128::from(pre), u128::from(r.remaining().max(1)));
        }
    }

    fn any_pmu() -> PmuSupport {
        let counter_bits: u32 = kani::any();
        match kani::any::<u8>() % 3 {
            0 => PmuSupport::Unavailable,
            1 => PmuSupport::CountOnly { counter_bits },
            _ => PmuSupport::Overflow { counter_bits },
        }
    }

    #[kani::proof]
    #[kani::unwind(2)]
    fn kani_memguard_monitor_arms_only_on_usable_pmu() {
        let budget = CoreBudget {
            budget: kani::any(),
            regulated: kani::any(),
        };
        let pmu = any_pmu();
        let Ok(cfg) = MemGuardConfig::new(kani::any(), u64::MAX, &[budget]) else {
            return;
        };
        if let Ok(m) = CoreMonitor::arm(&cfg, 0, pmu, kani::any()) {
            let bits = match pmu {
                PmuSupport::Unavailable => panic!("armed without a counter"),
                PmuSupport::CountOnly { counter_bits } => {
                    assert!(!budget.regulated);
                    counter_bits
                }
                PmuSupport::Overflow { counter_bits } => counter_bits,
            };
            assert!(bits >= 1 && bits <= 64);
            assert!(m.may_dispatch_best_effort());
            assert_eq!(m.stats().used, 0);
        } else if pmu == PmuSupport::Unavailable {
            assert_eq!(
                CoreMonitor::arm(&cfg, 0, pmu, 0),
                Err(RtError::MemGuardUnavailable)
            );
        }
    }

    #[kani::proof]
    #[kani::unwind(2)]
    fn kani_memguard_monitor_counts_across_a_wrap() {
        let budget: u64 = kani::any();
        let bits: u32 = kani::any();
        let pmu = PmuSupport::Overflow { counter_bits: bits };
        let regulated = CoreBudget {
            budget,
            regulated: true,
        };
        let Ok(cfg) = MemGuardConfig::new(1, u64::MAX, &[regulated]) else {
            return;
        };
        let Ok(mut m) = CoreMonitor::arm(&cfg, 0, pmu, 0) else {
            return;
        };
        let events: u64 = kani::any();
        let span = 1u128 << bits;
        if u128::from(events) >= span {
            return;
        }
        // The counter advances by `events` from its preload and may wrap.
        let raw = ((u128::from(m.programmed()) + u128::from(events)) & (span - 1)) as u64;
        assert_eq!(m.delta(raw), events);
        let res = m.read(raw);
        assert_eq!(m.stats().used, events);
        assert_eq!(res == Regulation::Throttled, events >= budget);
        assert_eq!(m.may_dispatch_best_effort(), events < budget);
    }

    #[kani::proof]
    #[kani::unwind(2)]
    fn kani_memguard_monitor_throttles_until_period_boundary() {
        // Times are bounded to 8 bits so CBMC can solve the period division.
        let budget: u64 = kani::any();
        let period: u64 = kani::any::<u64>() & 0xff;
        let start: u64 = kani::any::<u64>() & 0xff;
        let regulated = CoreBudget {
            budget,
            regulated: true,
        };
        let Ok(cfg) = MemGuardConfig::new(period, u64::MAX, &[regulated]) else {
            return;
        };
        let pmu = PmuSupport::Overflow { counter_bits: 64 };
        let Ok(mut m) = CoreMonitor::arm(&cfg, 0, pmu, start) else {
            return;
        };
        assert_eq!(m.overflow(kani::any()), Regulation::Throttled);
        assert!(!m.may_dispatch_best_effort());

        let now: u64 = kani::any::<u64>() & 0x3ff;
        let raw: u64 = kani::any();
        let boundary = u128::from(start) + u128::from(period);
        match m.tick(now, raw) {
            None => {
                assert!(u128::from(now) < boundary);
                assert!(!m.may_dispatch_best_effort());
                assert_eq!(m.period_start_ns(), start);
            }
            Some(reload) => {
                assert!(u128::from(now) >= boundary);
                assert_eq!(reload, m.programmed());
                assert!(m.may_dispatch_best_effort());
                assert_eq!(m.stats().used, 0);
                // The new period contains `now`, so a second tick at `now` is a no-op.
                let s = m.period_start_ns();
                assert!(s <= now && u128::from(now) < u128::from(s) + u128::from(period));
                assert!(s > start && (s - start) % period == 0);
                assert_eq!(m.tick(now, m.programmed()), None);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(2)]
    fn kani_memguard_monitor_only_core_is_never_throttled() {
        let budget: u64 = kani::any();
        let monitor = CoreBudget {
            budget,
            regulated: false,
        };
        let Ok(cfg) = MemGuardConfig::new(1, u64::MAX, &[monitor]) else {
            return;
        };
        let pmu = PmuSupport::CountOnly { counter_bits: 64 };
        let Ok(mut m) = CoreMonitor::arm(&cfg, 0, pmu, 0) else {
            return;
        };
        let a = m.overflow(kani::any());
        let b = m.read(kani::any());
        assert!(a != Regulation::Throttled && b != Regulation::Throttled);
        assert!(m.may_dispatch_best_effort());
        assert!(m.stats().overruns <= 1);
        assert_eq!(m.stats().throttles, 0);
    }
}
