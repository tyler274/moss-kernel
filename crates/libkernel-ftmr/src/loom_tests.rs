//! Loom DPOR concurrency tests for `libkernel-ftmr` (`AtomicQuorum`).

use crate::channel::{ChannelId, ChannelSet};
use crate::quorum::{AtomicQuorum, DegradationPolicy, QuorumMode, QuorumState};
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_concurrent_isolations_commute_to_fail_safe() {
    loom::model(|| {
        let q = QuorumState::new(DegradationPolicy::STRICT).unwrap();
        let shared = Arc::new(AtomicQuorum::new(&q));
        let s1 = Arc::clone(&shared);
        let s2 = Arc::clone(&shared);

        let t1 = thread::spawn(move || s1.isolate(ChannelId::A));
        let t2 = thread::spawn(move || s2.isolate(ChannelId::B));

        let m1 = t1.join().unwrap();
        let m2 = t2.join().unwrap();
        // Exactly one isolation observes the pair and the other the final latch.
        assert!(
            (m1 == QuorumMode::TwoOutOfTwo && m2 == QuorumMode::FailSafe)
                || (m1 == QuorumMode::FailSafe && m2 == QuorumMode::TwoOutOfTwo)
        );
        assert_eq!(shared.snapshot(), (ChannelSet::EMPTY, QuorumMode::FailSafe));
    });
}

#[test]
fn loom_fail_safe_latch_survives_racing_isolation() {
    loom::model(|| {
        let q = QuorumState::new(DegradationPolicy::STRICT).unwrap();
        let shared = Arc::new(AtomicQuorum::new(&q));
        let s1 = Arc::clone(&shared);
        let s2 = Arc::clone(&shared);

        let t1 = thread::spawn(move || s1.trip_fail_safe());
        let t2 = thread::spawn(move || s2.isolate(ChannelId::C));

        t1.join().unwrap();
        let _ = t2.join().unwrap();
        assert_eq!(shared.snapshot(), (ChannelSet::EMPTY, QuorumMode::FailSafe));
    });
}

#[test]
fn loom_reader_never_observes_rank_increase() {
    loom::model(|| {
        let q = QuorumState::new(DegradationPolicy::STRICT).unwrap();
        let shared = Arc::new(AtomicQuorum::new(&q));
        let writer = Arc::clone(&shared);

        let t = thread::spawn(move || {
            writer.isolate(ChannelId::A);
            writer.isolate(ChannelId::B);
        });
        let first = shared.snapshot().1.rank();
        let second = shared.snapshot().1.rank();
        assert!(second <= first);
        t.join().unwrap();
        assert_eq!(shared.snapshot().1, QuorumMode::FailSafe);
    });
}
