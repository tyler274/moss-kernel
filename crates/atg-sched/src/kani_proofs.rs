//! Bounded zero-`kani::assume` formal proofs for `atg-sched`.

use libkernel_asym_sched::{
    ArbitrationCandidate, CoreDescriptor, CoreKind, TaskDemand, WorkloadClass,
};
use libkernel_atg::{Point2D, TwoErrorBound};
use libkernel_cpufreq::{EppHint, PolicyLimits, SchedutilGovernor, UclampRange};

use crate::governor::{AtgGovernorConfig, AtgGovernorState, ERROR_Q_SHIFT};
use crate::placement::{CandidateSite, score_interference_cut_rank, select_atg_cpu};
use crate::pricing::{PriceThresholds, epp_for_width_hi};

#[kani::proof]
fn kani_atg_price_epp_respects_thresholds() {
    let w_hi: u64 = kani::any();
    let t0: u64 = kani::any();
    let t1: u64 = kani::any();
    let t2: u64 = kani::any();
    let thresholds = PriceThresholds {
        bal_power_q16: t0,
        bal_perf_q16: t1,
        perf_q16: t2,
    };
    if let Ok(epp) = epp_for_width_hi(w_hi, thresholds) {
        assert!(t0 <= t1 && t1 <= t2);
        if w_hi >= t2 {
            assert_eq!(epp, EppHint::Performance);
        } else if w_hi >= t1 {
            assert_eq!(epp, EppHint::BalancePerformance);
        } else if w_hi >= t0 {
            assert_eq!(epp, EppHint::BalancePower);
        } else {
            assert_eq!(epp, EppHint::Power);
        }
    } else {
        assert!(t0 > t1 || t1 > t2);
    }
}

#[kani::proof]
fn kani_atg_governor_fails_closed_on_error_budget_exceeded() {
    let eps_stat: u64 = kani::any();
    let eps_approx: u64 = kani::any();
    let max_error_q16: u64 = kani::any();
    let min_khz: u32 = kani::any();
    let max_khz: u32 = kani::any();

    if let Ok(limits) = PolicyLimits::new(min_khz, max_khz) {
        let bound = TwoErrorBound::<ERROR_Q_SHIFT>::new(eps_stat, eps_approx).expect("Q=16 valid");
        let cfg = AtgGovernorConfig {
            max_error_q16,
            default_epp: EppHint::BalancePerformance,
        };
        let mut state = AtgGovernorState::new(cfg, SchedutilGovernor::new(0));
        let dec = state
            .evaluate(
                1000,
                100,
                UclampRange::DEFAULT,
                1024,
                limits,
                false,
                0,
                bound,
                None,
            )
            .expect("valid limits");
        match bound.total() {
            Some(total) if total <= max_error_q16 => {
                assert!(dec.error_budget_ok);
                assert!(!dec.fallback_conservative);
                if let Some(freq) = dec.target_khz {
                    assert!(freq >= limits.min_khz && freq <= limits.max_khz);
                }
            }
            _ => {
                assert!(!dec.error_budget_ok);
                assert!(dec.fallback_conservative);
                assert_eq!(dec.target_khz, Some(limits.max_khz));
                assert_eq!(dec.epp, EppHint::Performance);
            }
        }
    }
}

#[kani::proof]
fn kani_atg_placement_never_selects_rt_isolated_or_disallowed() {
    let rt0: bool = kani::any();
    let allow0: bool = kani::any();
    let rt1: bool = kani::any();
    let allow1: bool = kani::any();
    let pen0: u64 = kani::any();
    let pen1: u64 = kani::any();

    let cands = [
        CandidateSite {
            candidate: ArbitrationCandidate {
                core: CoreDescriptor::new(0, 0, 0, 0, CoreKind::VCache, 1024, 200, 100)
                    .with_rt_isolated(rt0),
                allowed: allow0,
                current_util: 100,
                delta_energy: 10,
            },
            position: Point2D { x: 0, y: 0 },
            interference_penalty: pen0,
        },
        CandidateSite {
            candidate: ArbitrationCandidate {
                core: CoreDescriptor::new(1, 0, 1, 1, CoreKind::Frequency, 1024, 200, 100)
                    .with_rt_isolated(rt1),
                allowed: allow1,
                current_util: 100,
                delta_energy: 20,
            },
            position: Point2D { x: 10, y: 0 },
            interference_penalty: pen1,
        },
    ];
    let task = TaskDemand {
        util: 200,
        uclamp_min: 0,
        uclamp_max: 1024,
        workload_class: WorkloadClass::Scalar,
        prev_cpu: 0,
        prev_cluster_id: 0,
    };
    let ok0 = allow0 && !rt0;
    let ok1 = allow1 && !rt1;
    match select_atg_cpu(&task, &[], &cands, 0) {
        Ok(dec) => {
            assert!(ok0 || ok1);
            if dec.arbitration.cpu_id == 0 {
                assert!(ok0);
            } else {
                assert_eq!(dec.arbitration.cpu_id, 1);
                assert!(ok1);
            }
        }
        Err(_) => assert!(!ok0 && !ok1),
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_atg_interference_penalty_bounded() {
    let subset: u64 = kani::any();
    // Fixed 4-node path graph 0-1-2-3.
    let adj = [0b0010u64, 0b0101, 0b1010, 0b0100];
    let score = score_interference_cut_rank(&adj, 4, subset).expect("valid 4-node path");
    assert!(score.cut_rank <= score.max_possible);
    assert!(score.max_possible <= 2);
    assert_eq!(score.isolated, score.cut_rank == 0);
}
