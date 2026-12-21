//! End-to-end integration tests for `atg-sched` (`DAB-583`, Wave 20 Track `20N`).

use atg_sched::{
    AtgGovernorConfig, AtgGovernorState, AtgSchedError, CandidateSite, ERROR_Q_SHIFT,
    MAX_PRICE_SAMPLES, PriceThresholds, epp_for_width_hi, price_cluster_envelope,
    score_interference_cut_rank, select_atg_cpu,
};
use libkernel_asym_sched::{
    ArbitrationCandidate, CoreDescriptor, CoreKind, TaskDemand, WorkloadClass,
};
use libkernel_atg::{Point2D, TwoErrorBound};
use libkernel_cpufreq::{EppHint, PolicyLimits, SchedutilGovernor, UclampRange};

#[test]
fn mean_width_pricing_brackets_and_epp_mapping() {
    let square = [
        Point2D { x: 0, y: 0 },
        Point2D { x: 200, y: 0 },
        Point2D { x: 200, y: 200 },
        Point2D { x: 0, y: 200 },
        Point2D { x: 100, y: 100 }, // interior point dropped
    ];
    let thresholds = PriceThresholds::DEFAULT;
    let hint = price_cluster_envelope(&square, thresholds).expect("valid square hull");
    assert_eq!(hint.hull_vertices, 4);
    assert!(hint.w_lo_q16 <= hint.w_hi_q16);
    assert!(hint.w_lo_q16 > 0);
    // Perimeter = 800, 800 / pi ~= 254.65 -> BalancePower (< 256)
    assert_eq!(hint.recommended_epp, EppHint::BalancePower);

    // Invalid threshold ordering rejected.
    let bad = PriceThresholds {
        bal_power_q16: 300,
        bal_perf_q16: 200,
        perf_q16: 400,
    };
    assert_eq!(
        epp_for_width_hi(250, bad),
        Err(AtgSchedError::InvalidThresholds)
    );

    // Capacity exceeded rejected.
    let too_many = [Point2D { x: 0, y: 0 }; MAX_PRICE_SAMPLES + 1];
    assert_eq!(
        price_cluster_envelope(&too_many, thresholds),
        Err(AtgSchedError::CapacityExceeded)
    );
}

#[test]
fn cat0_placement_respects_rt_isolation_and_spectral_interference() {
    let sites = [
        (Point2D { x: 100, y: 0 }, 4),
        (Point2D { x: 100, y: 20 }, 4),
    ];
    let task = TaskDemand {
        util: 250,
        uclamp_min: 0,
        uclamp_max: 1024,
        workload_class: WorkloadClass::Scalar,
        prev_cpu: 0,
        prev_cluster_id: 0,
    };

    // CPU 0 is closest to (100, 10) but RT-isolated -> must pick CPU 1 or 2.
    // CPU 1 and CPU 2 have identical descriptors and positions; CPU 2 carries
    // a verified spectral interference penalty -> CPU 1 wins.
    let cands = [
        CandidateSite {
            candidate: ArbitrationCandidate {
                core: CoreDescriptor::new(0, 0, 0, 0, CoreKind::Frequency, 1024, 200, 100)
                    .with_rt_isolated(true),
                allowed: true,
                current_util: 0,
                delta_energy: 1,
            },
            position: Point2D { x: 100, y: 10 },
            interference_penalty: 0,
        },
        CandidateSite {
            candidate: ArbitrationCandidate {
                core: CoreDescriptor::new(1, 0, 1, 1, CoreKind::Frequency, 1024, 200, 100),
                allowed: true,
                current_util: 100,
                delta_energy: 50,
            },
            position: Point2D { x: 90, y: 10 },
            interference_penalty: 0,
        },
        CandidateSite {
            candidate: ArbitrationCandidate {
                core: CoreDescriptor::new(2, 0, 1, 1, CoreKind::Frequency, 1024, 200, 100),
                allowed: true,
                current_util: 100,
                delta_energy: 50,
            },
            position: Point2D { x: 90, y: 10 },
            interference_penalty: 25,
        },
    ];
    let dec = select_atg_cpu(&task, &sites, &cands, 0).expect("eligible core exists");
    assert_eq!(dec.arbitration.cpu_id, 1);
    assert!(dec.barycenter_verified);
    assert_eq!(dec.barycenter, Some(Point2D { x: 100, y: 10 }));
    assert_eq!(dec.chosen_dist_sq, Some(100));

    // When every core is RT-isolated, fail closed with NoEligibleCore.
    let all_rt = [CandidateSite {
        candidate: ArbitrationCandidate {
            core: cands[0].candidate.core,
            allowed: true,
            current_util: 0,
            delta_energy: 0,
        },
        position: Point2D { x: 0, y: 0 },
        interference_penalty: 0,
    }];
    assert_eq!(
        select_atg_cpu(&task, &sites, &all_rt, 0),
        Err(AtgSchedError::NoEligibleCore)
    );
}

#[test]
fn spectral_cut_rank_detects_isolated_vs_interfering_subsets() {
    // Disconnected two-pair graph: (0-1) and (2-3).
    let adj = [0b0010u64, 0b0001, 0b1000, 0b0100];
    let iso = score_interference_cut_rank(&adj, 4, 0b0011).expect("valid graph");
    assert_eq!(iso.cut_rank, 0);
    assert!(iso.isolated);

    let cross = score_interference_cut_rank(&adj, 4, 0b0101).expect("valid graph");
    assert_eq!(cross.cut_rank, 2);
    assert!(!cross.isolated);
    assert!(cross.cut_rank <= cross.max_possible);

    // Asymmetric adjacency rejected.
    let asym = [0b0010u64, 0b0000];
    assert!(score_interference_cut_rank(&asym, 2, 0b01).is_err());
}

#[test]
fn governor_two_error_bound_fails_closed_conservatively() {
    let limits = PolicyLimits::new(800_000, 4_000_000).expect("valid limits");
    let cfg = AtgGovernorConfig {
        max_error_q16: 1u64 << 14, // 0.25
        default_epp: EppHint::BalancePerformance,
    };
    let mut gov = AtgGovernorState::new(cfg, SchedutilGovernor::new(0));

    // Within error budget: delegates to SchedutilGovernor and applies price hint EPP.
    let ok_bound = TwoErrorBound::<ERROR_Q_SHIFT>::new(1u64 << 12, 1u64 << 12).expect("valid");
    let hint = price_cluster_envelope(
        &[Point2D { x: 0, y: 0 }, Point2D { x: 1000, y: 0 }],
        PriceThresholds::DEFAULT,
    )
    .expect("line segment hull");
    let dec_ok = gov
        .evaluate(
            10_000,
            512,
            UclampRange::DEFAULT,
            1024,
            limits,
            false,
            0,
            ok_bound,
            Some(hint),
        )
        .expect("ok eval");
    assert!(dec_ok.error_budget_ok);
    assert!(!dec_ok.fallback_conservative);
    assert_eq!(dec_ok.epp, hint.recommended_epp);
    let freq = dec_ok.target_khz.expect("first update produces freq");
    assert!(freq >= limits.min_khz && freq <= limits.max_khz);

    // Over budget -> conservative fail-closed to max_khz + Performance.
    let over_bound = TwoErrorBound::<ERROR_Q_SHIFT>::new(1u64 << 15, 0).expect("valid");
    let dec_over = gov
        .evaluate(
            20_000,
            100,
            UclampRange::DEFAULT,
            1024,
            limits,
            false,
            0,
            over_bound,
            Some(hint),
        )
        .expect("over eval");
    assert!(!dec_over.error_budget_ok);
    assert!(dec_over.fallback_conservative);
    assert_eq!(dec_over.target_khz, Some(limits.max_khz));
    assert_eq!(dec_over.epp, EppHint::Performance);

    // Overflowing TwoErrorBound -> conservative fail-closed.
    let ovf_bound = TwoErrorBound::<ERROR_Q_SHIFT>::new(u64::MAX, 1).expect("valid");
    let dec_ovf = gov
        .evaluate(
            30_000,
            100,
            UclampRange::DEFAULT,
            1024,
            limits,
            false,
            0,
            ovf_bound,
            None,
        )
        .expect("ovf eval");
    assert!(!dec_ovf.error_budget_ok);
    assert!(dec_ovf.fallback_conservative);
    assert_eq!(dec_ovf.error_total_q16, None);
    assert_eq!(dec_ovf.target_khz, Some(limits.max_khz));
}
