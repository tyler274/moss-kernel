//! Loom exhaustive concurrency models for the DMA gate and pin accounting.

extern crate alloc;

use crate::RdmaError;
use crate::pin::{DmaGate, PinPhase};
use crate::quota::MemlockAccount;
use loom::sync::Arc;
use loom::thread;

/// A completion worker admitting DMA races with deregistration. Whatever the interleaving,
/// the region is released only after the worker's ticket is gone, and a ticket is only
/// ever issued while the gate is mapped.
#[test]
fn loom_dereg_vs_inflight_dma_never_releases_early() {
    loom::model(|| {
        let gate = alloc::sync::Arc::new(DmaGate::new());
        gate.complete_map().unwrap();
        let worker_gate = alloc::sync::Arc::clone(&gate);
        let done = Arc::new(loom::sync::atomic::AtomicBool::new(false));
        let worker_done = Arc::clone(&done);

        let worker = thread::spawn(move || {
            if let Ok(ticket) = worker_gate.try_begin_dma() {
                let phase = worker_gate.phase();
                assert!(phase < PinPhase::Quiesced, "DMA ran in {phase:?}");
                drop(ticket);
            }
            worker_done.store(true, loom::sync::atomic::Ordering::Release);
        });

        assert!(gate.revoke());
        gate.complete_unmap().unwrap();
        loop {
            match gate.try_quiesce() {
                Ok(()) => break,
                Err(RdmaError::Busy) => thread::yield_now(),
                Err(err) => panic!("unexpected quiesce error {err:?}"),
            }
        }
        gate.release().unwrap();
        assert_eq!(gate.inflight(), 0);
        worker.join().unwrap();
        assert!(done.load(loom::sync::atomic::Ordering::Acquire));
        assert!(worker_gate_is_closed(&gate));
    });
}

fn worker_gate_is_closed(gate: &alloc::sync::Arc<DmaGate>) -> bool {
    gate.try_begin_dma().is_err() && gate.phase() == PinPhase::Released
}

/// Deregistration and a `dma-buf` exporter's eviction revoke the same gate concurrently:
/// exactly one wins.
#[test]
fn loom_concurrent_revoke_has_one_winner() {
    loom::model(|| {
        let gate = Arc::new(DmaGate::new());
        gate.complete_map().unwrap();
        let other = Arc::clone(&gate);
        let evict = thread::spawn(move || other.revoke());
        let dereg = gate.revoke();
        let evicted = evict.join().unwrap();
        assert!(dereg ^ evicted);
        assert_eq!(gate.phase(), PinPhase::Revoking);
    });
}

/// Two registrations race for the last memlock pages; the limit is never exceeded.
#[test]
fn loom_concurrent_memlock_charge_respects_limit() {
    use crate::quota::{PAGE_SIZE, PinCharge, PinLimits};
    use elymalloc_core::{ArenaConfig, ArenaQuota};

    loom::model(|| {
        let memlock = alloc::sync::Arc::new(MemlockAccount::new());
        let partition = alloc::sync::Arc::new(ArenaQuota::new(ArenaConfig::partition(
            16 * PAGE_SIZE as usize,
        )));
        let limits = PinLimits {
            memlock_bytes: Some(3 * PAGE_SIZE),
            cap_ipc_lock: false,
        };
        let (m, p) = (
            alloc::sync::Arc::clone(&memlock),
            alloc::sync::Arc::clone(&partition),
        );
        let t = thread::spawn(move || PinCharge::try_new(&m, &p, 2, limits));
        let here = PinCharge::try_new(&memlock, &partition, 2, limits);
        let there = t.join().unwrap();
        assert!(here.is_ok() ^ there.is_ok());
        assert_eq!(memlock.pinned_pages(), 2);
        drop((here, there));
        assert_eq!(memlock.pinned_pages(), 0);
    });
}
