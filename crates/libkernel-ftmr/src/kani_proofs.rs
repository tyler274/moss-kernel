//! Bounded Kani formal verification proofs for `libkernel-ftmr` (`RT-M8.2`).

use crate::channel::{ChannelId, ChannelSet};
use crate::consensus::{Sm1View, om1_vector};
use crate::exact::{ExactVote, majority, vote};
use crate::inexact::{
    ComMonComparator, ComMonVerdict, InexactConfig, InexactVote, MidValueSelectVoter, Tolerance,
    median3,
};
use crate::quorum::{DegradationPolicy, QuorumMode, QuorumState, ReintegrationEvidence};

fn any_channel() -> ChannelId {
    let i: u8 = kani::any();
    kani::assume(i < 3);
    ChannelId::new(i).unwrap()
}

fn any_policy() -> DegradationPolicy {
    let rounds: u32 = kani::any();
    kani::assume(rounds >= 1);
    DegradationPolicy {
        allow_simplex: kani::any(),
        reintegration_rounds: rounds,
    }
}

fn any_output() -> Option<u8> {
    let v: u8 = kani::any();
    kani::assume(v < 4);
    if kani::any() { Some(v) } else { None }
}

#[kani::proof]
#[kani::unwind(5)]
fn kani_degradation_is_monotone_without_reintegration() {
    let mut q = QuorumState::new(any_policy()).unwrap();
    for _ in 0..4 {
        let before = q;
        if kani::any() {
            q.isolate(any_channel());
        } else {
            q.trip_fail_safe();
        }
        assert!(q.mode().rank() <= before.mode().rank());
        assert!(q.healthy().is_subset_of(before.healthy()));
        if before.mode() == QuorumMode::FailSafe {
            assert_eq!(q.mode(), QuorumMode::FailSafe);
        }
        if q.mode() == QuorumMode::OneOutOfOne {
            assert!(q.policy().allow_simplex);
        }
    }
}

#[kani::proof]
fn kani_reintegration_requires_evidence_and_adds_one_channel() {
    let mut q = QuorumState::new(any_policy()).unwrap();
    q.isolate(any_channel());
    if kani::any() {
        q.isolate(any_channel());
    }
    let before = q;
    let ev = ReintegrationEvidence {
        channel: any_channel(),
        clean_rounds: kani::any(),
    };
    match q.reintegrate(ev) {
        Ok(_) => {
            assert!(before.mode() != QuorumMode::FailSafe);
            assert!(ev.clean_rounds >= before.policy().reintegration_rounds);
            assert!(!before.healthy().contains(ev.channel));
            assert_eq!(q.healthy(), before.healthy().with(ev.channel));
        }
        Err(_) => assert_eq!(q, before),
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_tmr_masks_any_single_fault() {
    let mut q = QuorumState::new(DegradationPolicy::STRICT).unwrap();
    let truth: u8 = kani::any();
    let faulty = any_channel();
    let mut outputs = [Some(truth); 3];
    outputs[faulty.index()] = any_output();
    match vote(&mut q, outputs) {
        ExactVote::Agreed { value, isolated } => {
            assert_eq!(value, truth);
            assert!(isolated.is_subset_of(ChannelSet::EMPTY.with(faulty)));
        }
        ExactVote::FailSafe => panic!("single fault must be masked"),
    }
    assert!(
        q.healthy()
            .contains(ChannelId::new(((faulty.index() + 1) % 3) as u8).unwrap())
    );
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_exact_vote_never_passes_unsupported_value() {
    let mut q = QuorumState::new(any_policy()).unwrap();
    if kani::any() {
        q.isolate(any_channel());
    }
    if kani::any() {
        q.isolate(any_channel());
    }
    let before = q;
    let outputs = [any_output(), any_output(), any_output()];
    if let ExactVote::Agreed { value, .. } = vote(&mut q, outputs) {
        let mut support = 0usize;
        for ch in ChannelId::TMR {
            if before.healthy().contains(ch) && outputs[ch.index()] == Some(value) {
                support += 1;
            }
        }
        match before.mode() {
            QuorumMode::TwoOutOfThree | QuorumMode::TwoOutOfTwo => assert!(support >= 2),
            QuorumMode::OneOutOfOne => assert!(support >= 1),
            QuorumMode::FailSafe => panic!("fail-safe never agrees"),
        }
    }
    assert!(q.mode().rank() <= before.mode().rank());
}

#[kani::proof]
#[kani::unwind(5)]
fn kani_majority_is_unique() {
    let outputs = [any_output(), any_output(), any_output()];
    if let Some(v) = majority(ChannelSet::ALL, &outputs) {
        let votes = outputs.iter().filter(|o| **o == Some(v)).count();
        assert!(votes >= 2);
        for w in 0u8..4 {
            if w != v {
                assert!(outputs.iter().filter(|o| **o == Some(w)).count() < 2);
            }
        }
    }
}

#[kani::proof]
fn kani_median_lies_between_healthy_pair() {
    let a: i64 = kani::any();
    let b: i64 = kani::any();
    let c: i64 = kani::any();
    let m = median3(a, b, c);
    assert!(m == a || m == b || m == c);
    // Whichever channel is faulty, the median is bounded by the other two.
    for (x, y) in [(a, b), (b, c), (a, c)] {
        assert!(x.min(y) <= m && m <= x.max(y));
    }
}

#[kani::proof]
fn kani_tolerance_accepts_reference_and_never_overflows() {
    let t = Tolerance {
        absolute: kani::any(),
        relative_ppm: kani::any(),
    };
    let r: i64 = kani::any();
    let v: i64 = kani::any();
    assert!(t.accepts(r, r));
    let _ = t.accepts(v, r);
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_mvs_single_frame_transient_never_isolates() {
    let persistence: u32 = kani::any();
    kani::assume(persistence >= 2);
    let cfg = InexactConfig {
        tolerance: Tolerance {
            absolute: kani::any(),
            relative_ppm: 0,
        },
        persistence,
    };
    let mut q = QuorumState::new(DegradationPolicy::STRICT).unwrap();
    let mut v = MidValueSelectVoter::new(cfg).unwrap();
    let samples = [Some(kani::any()), Some(kani::any()), Some(kani::any())];
    match v.select(&mut q, samples) {
        InexactVote::Selected { isolated, .. } => assert!(isolated.is_empty()),
        _ => panic!("complete 2oo3 frame always selects"),
    }
    assert_eq!(q.mode(), QuorumMode::TwoOutOfThree);
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_com_mon_latch_is_absorbing() {
    let cfg = InexactConfig {
        tolerance: Tolerance {
            absolute: kani::any(),
            relative_ppm: kani::any(),
        },
        persistence: 1,
    };
    let mut c = ComMonComparator::new(cfg).unwrap();
    let first = c.compare(kani::any(), kani::any());
    if first == ComMonVerdict::FailSafe {
        assert_eq!(c.compare(kani::any(), kani::any()), ComMonVerdict::FailSafe);
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn kani_om1_loyal_agreement_single_traitor() {
    let inputs: [u8; 4] = kani::any();
    let faulty: usize = kani::any();
    kani::assume(faulty < 4);
    // Arbitrary values the traitor sends directly and as a relay.
    let lies_direct: [u8; 4] = kani::any();
    let lies_relay: [[u8; 4]; 4] = kani::any();

    let view = |me: usize| -> [u8; 4] {
        let mut direct = [None; 4];
        let mut relayed = [[None; 4]; 4];
        for s in 0..4 {
            if s != me {
                direct[s] = Some(if s == faulty {
                    lies_direct[me]
                } else {
                    inputs[s]
                });
            }
        }
        for j in 0..4 {
            for s in 0..4 {
                if j == me || j == s {
                    continue;
                }
                relayed[j][s] = Some(if j == faulty {
                    lies_relay[me][s]
                } else if s == faulty {
                    lies_direct[j]
                } else {
                    inputs[s]
                });
            }
        }
        om1_vector(me, inputs[me], direct, relayed, 0)
    };

    let a = (faulty + 1) % 4;
    let b = (faulty + 2) % 4;
    let va = view(a);
    let vb = view(b);
    assert_eq!(va, vb);
    assert_eq!(va[a], inputs[a]);
    assert_eq!(va[b], inputs[b]);
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_sm1_lieutenants_agree_after_relay() {
    let x: u8 = kani::any();
    let y: u8 = kani::any();
    let mut l1 = Sm1View::new();
    let mut l2 = Sm1View::new();
    if l1.accept(x) {
        l2.accept(x);
    }
    if l2.accept(y) {
        l1.accept(y);
    }
    assert_eq!(l1.decide(0), l2.decide(0));
    if x == y {
        assert_eq!(l1.decide(0), x);
    }
}
