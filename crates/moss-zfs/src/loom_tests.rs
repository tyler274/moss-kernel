//! Exhaustive Loom DPOR concurrency models for [`crate::concurrent`] (`#![forbid(unsafe_code)]`).
//!
//! Run with:
//! `RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo test --release --lib loom_tests`

#![cfg(all(test, loom))]

use loom::sync::Arc;
use loom::thread;

use crate::concurrent::{
    ArcInsertOutcome, MetaslabTxgGuard, TXG_RING_SLOTS, TxgCoordinator, ZfsArc, ZioChildCompletion,
    ZioFanIn,
};
use crate::error::ZfsError;

#[test]
fn loom_txg_3phase_concurrent_dirty_and_sync() {
    loom::model(|| {
        let coord = Arc::new(TxgCoordinator::new(10).expect("init coordinator"));

        let c1 = Arc::clone(&coord);
        let w1 = thread::spawn(move || {
            let ticket = c1.assign_tx().expect("w1 assign");
            let t = ticket.txg();
            assert!((11..=13).contains(&t));
            c1.finish_tx(ticket, 1, 512).expect("w1 finish");
            t
        });

        let c2 = Arc::clone(&coord);
        let w2 = thread::spawn(move || {
            let ticket = c2.assign_tx().expect("w2 assign");
            let t = ticket.txg();
            assert!((11..=13).contains(&t));
            c2.finish_tx(ticket, 2, 1024).expect("w2 finish");
            t
        });

        let cs = Arc::clone(&coord);
        let syncer = thread::spawn(move || {
            let mut total_ops = 0u64;
            let mut total_bytes = 0u64;
            let mut next_sync = 11u64;

            for _ in 0..2 {
                let q = cs.begin_quiesce().expect("quiesce");
                assert_eq!(q, next_sync);
                while !cs.try_start_sync(q).expect("try_start_sync") {
                    loom::thread::yield_now();
                }
                let rec = cs.complete_sync(q).expect("complete_sync");
                total_ops += rec.dirty_count;
                total_bytes += rec.dirty_bytes;
                next_sync += 1;
            }
            (total_ops, total_bytes)
        });

        let t1 = w1.join().expect("w1 join");
        let t2 = w2.join().expect("w2 join");
        let (mut ops, mut bytes) = syncer.join().expect("syncer join");

        // Any write assigned to TXG 13 after the two concurrent rollovers remains safely buffered
        // in the open TXG and flushes cleanly on the subsequent rollover.
        if t1 == 13 || t2 == 13 {
            let q = coord.begin_quiesce().expect("quiesce 13");
            assert_eq!(q, 13);
            assert!(coord.try_start_sync(13).expect("try_start_sync 13"));
            let rec = coord.complete_sync(13).expect("complete_sync 13");
            ops += rec.dirty_count;
            bytes += rec.dirty_bytes;
            assert_eq!(coord.committed_txg(), 13);
        } else {
            assert_eq!(coord.committed_txg(), 12);
        }

        // Zero lost dirty buffers across arbitrary concurrent TXG rollovers.
        assert_eq!(ops, 3);
        assert_eq!(bytes, 1536);
        let _ = TXG_RING_SLOTS;
    });
}

#[test]
fn loom_zio_fanin_and_dva_retry_race() {
    loom::model(|| {
        let fanin = Arc::new(ZioFanIn::new());
        let g1 = fanin.dispatch_attempt(2).expect("dispatch g1");

        // Child 0 of attempt 1 fails with checksum/IO error.
        let f_c0 = Arc::clone(&fanin);
        let c0 = thread::spawn(move || f_c0.complete_child(g1, 0, false).expect("complete c0 g1"));

        // Child 1 of attempt 1 arrives concurrently with failover retry to attempt 2.
        let f_c1 = Arc::clone(&fanin);
        let c1 = thread::spawn(move || f_c1.complete_child(g1, 1, true).expect("complete c1 g1"));

        let f_retry = Arc::clone(&fanin);
        let failover = thread::spawn(move || {
            let g2 = f_retry.dispatch_attempt(2).expect("dispatch g2");
            assert_eq!(g2, g1 + 1);
            let r0 = f_retry.complete_child(g2, 0, true).expect("c0 g2");
            let r1 = f_retry.complete_child(g2, 1, true).expect("c1 g2");
            (g2, r0, r1)
        });

        let r_c0 = c0.join().expect("c0 join");
        let r_c1 = c1.join().expect("c1 join");
        let (g2, r2_0, r2_1) = failover.join().expect("failover join");

        // Attempt 1 completions either stayed within g1 or were cleanly ignored as stale!
        assert!(matches!(
            r_c0,
            ZioChildCompletion::StaleIgnored
                | ZioChildCompletion::Pending { .. }
                | ZioChildCompletion::LastChildWinner { .. }
        ));
        assert!(matches!(
            r_c1,
            ZioChildCompletion::StaleIgnored
                | ZioChildCompletion::Pending { .. }
                | ZioChildCompletion::LastChildWinner { .. }
        ));
        assert_eq!(r2_0, ZioChildCompletion::Pending { remaining: 1 });
        assert_eq!(
            r2_1,
            ZioChildCompletion::LastChildWinner {
                ok_mask: 0b11,
                err_mask: 0,
            }
        );

        let final_out = fanin.outcome();
        assert_eq!(final_out.generation, g2);
        assert!(final_out.done);
        assert_eq!(final_out.remaining, 0);
        assert_eq!(final_out.ok_mask, 0b11);
        assert_eq!(final_out.err_mask, 0);
        assert_eq!(final_out.winner_count, 1);
    });
}

#[test]
fn loom_arc_concurrent_hit_and_evict() {
    loom::model(|| {
        let arc = Arc::new(ZfsArc::new(2).expect("arc init"));

        let a1 = Arc::clone(&arc);
        let t1 = thread::spawn(move || {
            if let Some((lu, g)) = a1.lookup_and_pin(10) {
                assert_eq!(lu.tag, 100);
                drop(g);
            } else if let Ok((_out, g)) = a1.insert_miss_and_pin(10, 100) {
                drop(g);
            }

            if let Some((lu, g)) = a1.lookup_and_pin(20) {
                assert_eq!(lu.tag, 200);
                drop(g);
            } else if let Ok((out, g)) = a1.insert_miss_and_pin(20, 200) {
                assert!(matches!(
                    out,
                    ArcInsertOutcome::InsertedMru | ArcInsertOutcome::HitExisting
                ));
                drop(g);
            }
        });

        let a2 = Arc::clone(&arc);
        let t2 = thread::spawn(move || {
            if let Some((lu, g)) = a2.lookup_and_pin(20) {
                assert_eq!(lu.tag, 200);
                drop(g);
            } else if let Ok((_out, g)) = a2.insert_miss_and_pin(20, 200) {
                drop(g);
            }

            if let Some((lu, g)) = a2.lookup_and_pin(30) {
                assert_eq!(lu.tag, 300);
                drop(g);
            } else if let Ok((_out, g)) = a2.insert_miss_and_pin(30, 300) {
                drop(g);
            }
        });

        t1.join().expect("t1 join");
        t2.join().expect("t2 join");

        let st = arc.stats();
        assert!(st.mru_len + st.mfu_len <= 2);
        assert_eq!(st.unique_resident_keys, st.mru_len + st.mfu_len);
        assert_eq!(st.pinned_slots, 0);
        assert!(st.hits + st.misses >= 4);
    });
}

#[test]
fn loom_metaslab_alloc_vs_deferred_free_txg() {
    loom::model(|| {
        let guard = Arc::new(MetaslabTxgGuard::new(2, 10).expect("guard init"));
        let e0 = guard.alloc_extent(11).expect("pre-alloc e0");
        let e1 = guard.alloc_extent(11).expect("pre-alloc e1");
        assert_ne!(e0, e1);

        let g_free = Arc::clone(&guard);
        let freer = thread::spawn(move || match g_free.defer_free(e0, 11) {
            Ok(()) => true,
            Err(ZfsError::InvalidConcurrencyState(_)) => false,
            Err(other) => panic!("unexpected defer_free error: {other:?}"),
        });

        let g_sync = Arc::clone(&guard);
        let syncer = thread::spawn(move || {
            // Only promote once TXG 11 commits.
            g_sync.promote_committed_txg(11).expect("promote 11")
        });

        let g_alloc = Arc::clone(&guard);
        let allocator = thread::spawn(move || {
            let res = g_alloc.alloc_extent(12);
            match res {
                Ok(idx) => {
                    // An allocated extent in TXG 12 must NEVER be deferred or already occupied e1!
                    assert_eq!(idx, e0);
                    assert_eq!(g_alloc.stats().committed_txg, 11);
                }
                Err(ZfsError::NoSpace) => {}
                Err(other) => panic!("unexpected alloc error: {other:?}"),
            }
            res
        });

        let deferred_ok = freer.join().expect("freer join");
        let promoted = syncer.join().expect("syncer join");
        let alloc_res = allocator.join().expect("allocator join");

        let st = guard.stats();
        assert_eq!(st.committed_txg, 11);
        assert_eq!(st.free_count + st.allocated_count + st.deferred_count, 2);
        assert_eq!(st.deferred_count, 0);
        if deferred_ok {
            assert_eq!(promoted, 1);
            if alloc_res.is_ok() {
                assert_eq!(st.allocated_count, 2);
                assert_eq!(st.free_count, 0);
            } else {
                assert_eq!(st.allocated_count, 1);
                assert_eq!(st.free_count, 1);
            }
        } else {
            assert_eq!(promoted, 0);
            assert!(matches!(alloc_res, Err(ZfsError::NoSpace)));
            assert_eq!(st.allocated_count, 2);
        }
    });
}
