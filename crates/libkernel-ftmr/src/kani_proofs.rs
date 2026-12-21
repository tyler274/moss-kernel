//! Bounded Kani formal verification proofs for `libkernel-ftmr` (`RT-M8.2`).

use crate::bus_guardian::{Admission, BusGuardian, ChannelSlot, GuardianSchedule};
use crate::channel::{ChannelId, ChannelSet};
use crate::clock_sync::{
    CliqueVerdict, MAX_CLOCKS, detect_clique, fault_tolerant_midpoint, tolerates,
};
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

/// Up to `f` readings (chosen by `faulty`) take arbitrary values; the rest are
/// correct clocks. The midpoint must lie within the range of the correct ones.
fn check_ftm_within_correct_clocks<const N: usize>(readings: [i64; N]) {
    let f: usize = kani::any();
    kani::assume(tolerates(N, f));
    let faulty: u16 = kani::any();
    kani::assume(faulty.count_ones() as usize <= f && faulty < (1 << N));
    let mut lo = i64::MAX;
    let mut hi = i64::MIN;
    for (i, &r) in readings.iter().enumerate() {
        if faulty & (1 << i) == 0 {
            lo = lo.min(r);
            hi = hi.max(r);
        }
    }
    let m = fault_tolerant_midpoint(&readings, f).unwrap();
    assert!(lo <= m && m <= hi);
}

#[kani::proof]
#[kani::unwind(5)]
fn kani_ftm_within_correct_clocks_n4() {
    // `f <= 1` over the full `i64` range.
    check_ftm_within_correct_clocks::<4>(kani::any());
}

#[kani::proof]
#[kani::unwind(8)]
fn kani_ftm_within_correct_clocks_n7() {
    // `f <= 2`. Readings are sign-extended `i8`s to bound solver time; the
    // comparisons and midpoint are the same `i64` code, and the full-range
    // case is covered by the `n = 4` harness and the proptests.
    let small: [i8; 7] = kani::any();
    check_ftm_within_correct_clocks::<7>(small.map(i64::from));
}

#[kani::proof]
fn kani_ftm_tolerates_exactly_byzantine_bound() {
    let n: usize = kani::any();
    let f: usize = kani::any();
    kani::assume(f <= usize::MAX / 3);
    assert_eq!(tolerates(n, f), n >= 1 && n <= MAX_CLOCKS && n > 3 * f);
}

#[kani::proof]
#[kani::unwind(5)]
fn kani_ftm_rejects_unmaskable_configs() {
    let n: usize = kani::any();
    let f: usize = kani::any();
    kani::assume(n <= 4 && !tolerates(n, f));
    assert_eq!(
        fault_tolerant_midpoint(&[0; 4][..n], f),
        Err(crate::FtmrError::InvalidConfig)
    );
}

#[kani::proof]
#[kani::unwind(5)]
fn kani_clique_verdict_matches_synchronized_set() {
    let readings: [i64; 4] = kani::any();
    let local: usize = kani::any();
    kani::assume(local < 4);
    let r = detect_clique(&readings, local, 1, kani::any()).unwrap();
    let in_set = r.synchronized & (1 << local) != 0;
    assert!(r.synchronized < 1 << 4);
    match r.verdict {
        CliqueVerdict::Synchronized => assert!(in_set && r.synchronized_count() >= 3),
        CliqueVerdict::LocalOutOfSync => assert!(!in_set && r.synchronized_count() >= 3),
        CliqueVerdict::NoQuorum => assert!(r.synchronized_count() < 3),
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn kani_clique_correct_cluster_is_synchronized() {
    // When the three correct clocks lie within `precision` of each other, every
    // correct node is synchronised whatever the one faulty clock reads. The
    // midpoint does not depend on reading order, so the correct clocks are
    // taken sorted with the faulty clock last.
    let a: i64 = kani::any();
    let b: i64 = kani::any();
    let c: i64 = kani::any();
    kani::assume(a <= b && b <= c);
    let precision: u64 = kani::any();
    kani::assume(c.abs_diff(a) <= precision);
    let readings = [a, b, c, kani::any()];
    let r = detect_clique(&readings, 0, 1, precision).unwrap();
    assert_eq!(r.verdict, CliqueVerdict::Synchronized);
    assert_eq!(r.synchronized & 0b0111, 0b0111);
}

fn any_slot() -> ChannelSlot {
    ChannelSlot {
        start: kani::any(),
        end: kani::any(),
        budget: kani::any(),
    }
}

fn any_schedule() -> GuardianSchedule<3> {
    let schedule = GuardianSchedule::new(kani::any(), [any_slot(), any_slot(), any_slot()]);
    kani::assume(schedule.is_ok());
    schedule.unwrap()
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_babbler_frame_never_touches_other_channels() {
    // From any reachable state, any frame from `babbler` leaves every other
    // channel's window, budget usage, fault counters and latch unchanged.
    let schedule = any_schedule();
    let mut g = BusGuardian::any_reachable(schedule);
    let before = g;
    let babbler: usize = kani::any();
    kani::assume(babbler < 3);
    let _ = g.admit_at(babbler, kani::any(), kani::any(), kani::any());
    assert_eq!(g.schedule(), before.schedule());
    for ch in 0..3 {
        if ch != babbler {
            assert_eq!(g.channel(ch), before.channel(ch));
        }
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_channel_outcome_depends_only_on_own_state() {
    // Two guardians that agree on `victim`'s state but differ arbitrarily on
    // every other channel (whatever babblers did to them) give `victim` the
    // same admission and the same next state. With the previous harness, by
    // induction no sequence of babbler frames changes what `victim` sees.
    let schedule = any_schedule();
    let mut g = BusGuardian::any_reachable(schedule);
    let mut h = BusGuardian::any_reachable(schedule);
    let victim: usize = kani::any();
    kani::assume(victim < 3);
    kani::assume(g.channel(victim) == h.channel(victim));
    let cycle: u64 = kani::any();
    let offset: u64 = kani::any();
    let len: u32 = kani::any();
    assert_eq!(
        g.admit_at(victim, cycle, offset, len),
        h.admit_at(victim, cycle, offset, len)
    );
    assert_eq!(g.channel(victim), h.channel(victim));
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_admitted_frames_respect_window_and_budget() {
    let schedule = any_schedule();
    let mut g = BusGuardian::any_reachable(schedule);
    let ch: usize = kani::any();
    kani::assume(ch < 3);
    let slot = schedule.slot(ch).unwrap();
    let before = *g.channel(ch).unwrap();
    let cycle: u64 = kani::any();
    let offset: u64 = kani::any();
    match g.admit_at(ch, cycle, offset, kani::any()).unwrap() {
        Admission::Admitted => {
            assert!(slot.start <= offset && offset < slot.end);
            assert!(cycle >= before.cycle());
        }
        Admission::Dropped(_) => {
            let after = g.channel(ch).unwrap();
            assert_eq!(
                (after.used(), after.cycle()),
                (before.used(), before.cycle())
            );
            assert!(after.is_faulted());
        }
    }
    assert!(g.channel(ch).unwrap().used() <= slot.budget);
}

#[kani::proof]
fn kani_replica_word_roundtrip_lossless() {
    use crate::replica_ring::ReplicaWord;

    let a: i64 = kani::any();
    assert_eq!(i64::from_word(a.to_word()), a);
    let b: i32 = kani::any();
    assert_eq!(i32::from_word(b.to_word()), b);
    let c: u32 = kani::any();
    assert_eq!(u32::from_word(c.to_word()), c);
    let d: u16 = kani::any();
    assert_eq!(u16::from_word(d.to_word()), d);
    let e: u8 = kani::any();
    assert_eq!(u8::from_word(e.to_word()), e);
    let f: bool = kani::any();
    assert_eq!(bool::from_word(f.to_word()), f);
}

#[kani::proof]
fn kani_replica_ring_push_pop_preserves_bounded_fifo() {
    use crate::replica_ring::{ChannelReplicaRing, ReplicaRingError};

    let ring = ChannelReplicaRing::<u64, 2>::new().expect("power-of-two capacity");
    let v1: u64 = kani::any();
    let v2: u64 = kani::any();
    let v3: u64 = kani::any();
    assert_eq!(ring.pop(), None);
    assert_eq!(ring.push(v1), Ok(()));
    assert_eq!(ring.push(v2), Ok(()));
    assert_eq!(ring.push(v3), Err(ReplicaRingError::Full));
    assert_eq!(ring.pop(), Some(v1));
    assert_eq!(ring.push(v3), Ok(()));
    assert_eq!(ring.pop(), Some(v2));
    assert_eq!(ring.pop(), Some(v3));
    assert_eq!(ring.pop(), None);
}
