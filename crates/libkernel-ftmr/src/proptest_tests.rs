//! Property-based tests for `libkernel-ftmr` (`RT-M8.2`).

use crate::bus_guardian::{BusGuardian, ChannelSlot, GuardianSchedule};
use crate::channel::{ChannelId, ChannelSet};
use crate::clock_sync::{CliqueVerdict, detect_clique, fault_tolerant_midpoint};
use crate::consensus::{Sm1View, om1_vector};
use crate::exact::{ExactVote, vote};
use crate::inexact::{InexactConfig, InexactVote, MidValueSelectVoter, Tolerance, median3};
use crate::quorum::{DegradationPolicy, QuorumMode, QuorumState, ReintegrationEvidence};
use proptest::prelude::*;

#[derive(Clone, Copy, Debug)]
enum Op {
    Isolate(u8),
    Trip,
    Reintegrate(u8, u32),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        8 => (0u8..3).prop_map(Op::Isolate),
        1 => Just(Op::Trip),
        3 => (0u8..3, 0u32..6).prop_map(|(c, r)| Op::Reintegrate(c, r)),
    ]
}

proptest! {
    #[test]
    fn rank_only_rises_through_evidenced_reintegration(
        allow_simplex: bool,
        rounds in 1u32..5,
        ops in proptest::collection::vec(op(), 0..32),
    ) {
        let policy = DegradationPolicy { allow_simplex, reintegration_rounds: rounds };
        let mut q = QuorumState::new(policy).unwrap();
        let mut latched = false;
        for op in ops {
            let before = q;
            match op {
                Op::Isolate(c) => q.isolate(ChannelId::new(c).unwrap()),
                Op::Trip => q.trip_fail_safe(),
                Op::Reintegrate(c, r) => {
                    let ev = ReintegrationEvidence { channel: ChannelId::new(c).unwrap(), clean_rounds: r };
                    if q.reintegrate(ev).is_ok() {
                        prop_assert!(r >= rounds);
                        prop_assert!(!latched);
                        prop_assert_eq!(q.healthy().len(), before.healthy().len() + 1);
                        continue;
                    }
                    prop_assert_eq!(q, before);
                }
            }
            prop_assert!(q.mode().rank() <= before.mode().rank());
            latched |= q.mode() == QuorumMode::FailSafe;
            if latched {
                prop_assert_eq!(q.mode(), QuorumMode::FailSafe);
            }
            prop_assert_eq!(q.mode(), QuorumMode::for_healthy(q.healthy(), policy));
        }
    }

    #[test]
    fn tmr_single_fault_is_masked(truth: u64, faulty in 0u8..3, wrong: Option<u64>) {
        let mut q = QuorumState::new(DegradationPolicy::STRICT).unwrap();
        let ch = ChannelId::new(faulty).unwrap();
        let mut outputs = [Some(truth); 3];
        outputs[ch.index()] = wrong;
        let out = vote(&mut q, outputs);
        let isolated = if wrong == Some(truth) { ChannelSet::EMPTY } else { ChannelSet::EMPTY.with(ch) };
        prop_assert_eq!(out, ExactVote::Agreed { value: truth, isolated });
    }

    #[test]
    fn pair_vote_agrees_only_on_unanimity(a: Option<u8>, b: Option<u8>, c: Option<u8>) {
        let mut q = QuorumState::com_mon(DegradationPolicy::STRICT).unwrap();
        let out = vote(&mut q, [a, b, c]);
        if a.is_some() && a == b {
            prop_assert_eq!(out, ExactVote::Agreed { value: a.unwrap(), isolated: ChannelSet::EMPTY });
        } else {
            prop_assert_eq!(out, ExactVote::FailSafe);
            prop_assert_eq!(q.mode(), QuorumMode::FailSafe);
        }
    }

    #[test]
    fn mvs_output_bounded_by_healthy_pair(
        truth in -1_000_000i64..1_000_000,
        noise in proptest::collection::vec((-5i64..=5, -5i64..=5, any::<i64>(), 0u8..3), 1..24),
    ) {
        let cfg = InexactConfig {
            tolerance: Tolerance { absolute: 10, relative_ppm: 0 },
            persistence: 3,
        };
        let mut q = QuorumState::new(DegradationPolicy::STRICT).unwrap();
        let mut v = MidValueSelectVoter::new(cfg).unwrap();
        // The same channel is faulty for the whole run; the other two track `truth`.
        let faulty = ChannelId::new(noise[0].3).unwrap();
        for (n1, n2, wild, _) in noise {
            let mut healthy = [truth + n1, truth + n2].into_iter();
            let samples = ChannelId::TMR.map(|ch| {
                if ch == faulty { Some(wild) } else { healthy.next() }
            });
            match v.select(&mut q, samples) {
                InexactVote::Selected { value, isolated } => {
                    prop_assert!((value - truth).abs() <= 5);
                    prop_assert!(isolated.is_subset_of(ChannelSet::EMPTY.with(faulty)));
                }
                other => prop_assert!(false, "unexpected {:?}", other),
            }
            prop_assert!(q.mode() != QuorumMode::FailSafe);
        }
    }

    #[test]
    fn median_is_an_input_between_every_pair(a: i64, b: i64, c: i64) {
        let m = median3(a, b, c);
        prop_assert!(m == a || m == b || m == c);
        for (x, y) in [(a, b), (b, c), (a, c)] {
            prop_assert!(x.min(y) <= m && m <= x.max(y));
        }
    }

    #[test]
    fn om1_loyal_nodes_agree(
        inputs: [u8; 4],
        faulty in 0usize..4,
        lies_direct: [u8; 4],
        lies_relay: [[u8; 4]; 4],
    ) {
        let view = |me: usize| {
            let mut direct = [None; 4];
            let mut relayed = [[None; 4]; 4];
            for s in 0..4 {
                if s != me {
                    direct[s] = Some(if s == faulty { lies_direct[me] } else { inputs[s] });
                }
            }
            for j in 0..4 {
                for s in 0..4 {
                    if j != me && j != s {
                        relayed[j][s] = Some(if j == faulty {
                            lies_relay[me][s]
                        } else if s == faulty {
                            lies_direct[j]
                        } else {
                            inputs[s]
                        });
                    }
                }
            }
            om1_vector(me, inputs[me], direct, relayed, 0)
        };
        let loyal: Vec<usize> = (0..4).filter(|&n| n != faulty).collect();
        let reference = view(loyal[0]);
        for &n in &loyal {
            let v = view(n);
            prop_assert_eq!(v, reference);
            for &s in &loyal {
                prop_assert_eq!(v[s], inputs[s]);
            }
        }
    }

    #[test]
    fn sm1_agreement_for_any_signed_pair(x: u8, y: u8, z: Option<u8>) {
        let mut l1 = Sm1View::new();
        let mut l2 = Sm1View::new();
        let mut relay_to_2 = l1.accept(x).then_some(x);
        let mut relay_to_1 = l2.accept(y).then_some(y);
        // A faulty relay may only forward values it holds a valid signature for.
        if let Some(z) = z.filter(|z| *z == x || *z == y) {
            l2.accept(z);
        }
        while relay_to_1.is_some() || relay_to_2.is_some() {
            let to_1 = relay_to_1.take();
            let to_2 = relay_to_2.take();
            if let Some(v) = to_2
                && l2.accept(v)
            {
                relay_to_1 = Some(v);
            }
            if let Some(v) = to_1
                && l1.accept(v)
            {
                relay_to_2 = Some(v);
            }
        }
        prop_assert_eq!(l1.decide(0), l2.decide(0));
    }
}

/// Spread between the slowest and fastest correct clock.
fn precision(clocks: &[i64]) -> u64 {
    let lo = clocks.iter().copied().min().unwrap();
    let hi = clocks.iter().copied().max().unwrap();
    hi.abs_diff(lo)
}

/// One resynchronisation round on `n = 3f + 1` nodes whose last `f` are
/// Byzantine. Each correct node reads every correct clock with error at most
/// `eps`, reads arbitrary per-receiver values from the faulty nodes, and
/// adopts the Fault-Tolerant Midpoint.
fn ftm_round(clocks: &[i64], f: usize, errors: &[i64], lies: &[i64]) -> Vec<i64> {
    let correct = clocks.len();
    let n = correct + f;
    (0..correct)
        .map(|me| {
            let mut readings = Vec::with_capacity(n);
            for (j, &c) in clocks.iter().enumerate() {
                readings.push(if j == me { c } else { c + errors[me * n + j] });
            }
            for k in 0..f {
                readings.push(lies[me * f + k]);
            }
            fault_tolerant_midpoint(&readings, f).unwrap()
        })
        .collect()
}

/// `(f, correct clocks, eps, rho, reading errors, Byzantine values, drift)`.
type ConvergenceCase = (usize, Vec<i64>, i64, i64, Vec<i64>, Vec<i64>, Vec<i64>);

fn convergence_case() -> impl Strategy<Value = ConvergenceCase> {
    (1usize..=3, 0i64..=1_000, 0i64..=1_000).prop_flat_map(|(f, eps, rho)| {
        let n = 3 * f + 1;
        let correct = n - f;
        (
            Just(f),
            proptest::collection::vec(-1_000_000_000i64..=1_000_000_000, correct),
            Just(eps),
            Just(rho),
            proptest::collection::vec(-eps..=eps, correct * n * ROUNDS),
            proptest::collection::vec(any::<i64>(), correct * f * ROUNDS),
            proptest::collection::vec(-rho..=rho, correct * ROUNDS),
        )
    })
}

const ROUNDS: usize = 24;

proptest! {
    #[test]
    fn ftm_lies_within_correct_clocks(
        correct in proptest::collection::vec(any::<i64>(), 3..=10),
        lies in proptest::collection::vec(any::<i64>(), 0..=3),
    ) {
        let f = lies.len().min((correct.len() - 1) / 2);
        let mut readings = correct.clone();
        readings.extend_from_slice(&lies[..f]);
        let m = fault_tolerant_midpoint(&readings, f).unwrap();
        prop_assert!(*correct.iter().min().unwrap() <= m && m <= *correct.iter().max().unwrap());
    }

    /// Precision at least halves per round up to reading error, drift and
    /// rounding (`pi' <= pi / 2 + 2 eps + 2 rho + 1`), so it shrinks every
    /// round until it reaches the `4 eps + 4 rho + 2` fixed point and stays
    /// there, whatever the Byzantine clocks send.
    #[test]
    fn ftm_precision_shrinks_under_bounded_drift(
        (f, mut clocks, eps, rho, errors, lies, drift) in convergence_case(),
    ) {
        let correct = clocks.len();
        let n = correct + f;
        let floor = (4 * eps + 4 * rho + 2) as u64;
        for r in 0..ROUNDS {
            let before = precision(&clocks);
            clocks = ftm_round(
                &clocks,
                f,
                &errors[r * correct * n..(r + 1) * correct * n],
                &lies[r * correct * f..(r + 1) * correct * f],
            );
            for (c, d) in clocks.iter_mut().zip(&drift[r * correct..(r + 1) * correct]) {
                *c += d;
            }
            let after = precision(&clocks);
            prop_assert!(after <= before / 2 + (2 * eps + 2 * rho + 1) as u64);
            if before > floor {
                prop_assert!(after < before);
            } else {
                prop_assert!(after <= floor);
            }
        }
        prop_assert!(precision(&clocks) <= floor);
    }

    #[test]
    fn clique_detection_flags_split_clusters(
        base in -1_000_000i64..1_000_000,
        gap in 1_000u64..1_000_000,
        jitter in proptest::collection::vec(0i64..10, 4),
    ) {
        // Two pairs `gap` apart: no `n - f = 3` clocks agree within 10 ticks.
        let readings = [
            base + jitter[0],
            base + jitter[1],
            base + gap as i64 + jitter[2],
            base + gap as i64 + jitter[3],
        ];
        for local in 0..4 {
            let r = detect_clique(&readings, local, 1, 10).unwrap();
            prop_assert_eq!(r.verdict, CliqueVerdict::NoQuorum);
        }
    }

    #[test]
    fn babbler_never_changes_other_channel_outcomes(
        babbler in 0usize..3,
        offset in 1usize..3,
        frames in proptest::collection::vec((any::<bool>(), 0u64..400, 0u32..80), 0..64),
    ) {
        let victim = (babbler + offset) % 3;
        let s = |start, end| ChannelSlot { start, end, budget: 100 };
        let schedule = GuardianSchedule::new(30, [s(0, 10), s(10, 20), s(20, 30)]).unwrap();
        let mut shared = BusGuardian::new(schedule);
        let mut alone = BusGuardian::new(schedule);
        for (from_babbler, now, len) in frames {
            if from_babbler {
                let _ = shared.admit(babbler, now, len);
            } else {
                prop_assert_eq!(shared.admit(victim, now, len), alone.admit(victim, now, len));
            }
            prop_assert_eq!(shared.channel(victim), alone.channel(victim));
        }
    }
}
