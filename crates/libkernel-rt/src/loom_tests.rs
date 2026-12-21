//! Loom DPOR concurrency tests for `libkernel-rt` (`AtomicPartitionBudget`).

use crate::RtError;
use crate::fault_policy::AtomicPartitionBudget;
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_concurrent_consume_and_quarantine_latch() {
    loom::model(|| {
        let budget = Arc::new(AtomicPartitionBudget::new(100));
        let b1 = Arc::clone(&budget);
        let b2 = Arc::clone(&budget);

        let t1 = thread::spawn(move || b1.try_consume(40));
        let t2 = thread::spawn(move || {
            b2.quarantine();
            b2.try_consume(10)
        });

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        assert_eq!(r2, Err(RtError::Quarantined));
        let (rem, quarantined) = budget.snapshot();
        assert!(quarantined);
        assert_eq!(rem, 0);
        if let Ok(left) = r1 {
            assert_eq!(left, 60);
        }
    });
}

#[test]
fn loom_concurrent_consume_and_replenish_preserves_non_negative_budget() {
    loom::model(|| {
        let budget = Arc::new(AtomicPartitionBudget::new(50));
        let b1 = Arc::clone(&budget);
        let b2 = Arc::clone(&budget);

        let t1 = thread::spawn(move || b1.try_consume(30));
        let t2 = thread::spawn(move || b2.replenish(80));

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        assert!(r1.is_ok());
        assert!(r2.is_ok());
        let (rem, quarantined) = budget.snapshot();
        assert!(!quarantined);
        assert!(rem == 50 || rem == 80);
    });
}

#[test]
fn loom_mif_barrier_releases_exactly_once() {
    use crate::multicore::{BarrierArrival, CoreMask, MifBarrier};

    loom::model(|| {
        let barrier = Arc::new(MifBarrier::new(CoreMask(0b11)).unwrap());
        let b0 = Arc::clone(&barrier);
        let b1 = Arc::clone(&barrier);

        let t0 = thread::spawn(move || b0.arrive(0, 0));
        let t1 = thread::spawn(move || b1.arrive(1, 0));

        let r0 = t0.join().unwrap();
        let r1 = t1.join().unwrap();
        let released = [r0, r1]
            .iter()
            .filter(|r| **r == BarrierArrival::Released)
            .count();
        assert_eq!(released, 1);
        assert!(r0 == BarrierArrival::Waiting || r1 == BarrierArrival::Waiting);
        assert_eq!(barrier.generation(), 1);
    });
}

#[test]
fn loom_mif_dispatcher_advances_generation_and_counts_overrun() {
    use crate::multicore::{
        BarrierArrival, CoreBinding, CoreMask, CoreWindow, MifDispatcher, MultiCoreSchedule,
    };
    use crate::partition::PartitionId;

    loom::model(|| {
        let sched = MultiCoreSchedule::new(
            1000,
            2,
            &[0, 500],
            &[
                CoreWindow {
                    partition: PartitionId(1),
                    binding: CoreBinding::Amp,
                    cores: CoreMask::single(0).unwrap(),
                    start_ns: 0,
                    end_ns: 400,
                },
                CoreWindow {
                    partition: PartitionId(2),
                    binding: CoreBinding::Amp,
                    cores: CoreMask::single(1).unwrap(),
                    start_ns: 0,
                    end_ns: 400,
                },
            ],
        )
        .unwrap();
        let disp = Arc::new(MifDispatcher::new(sched, 100).unwrap());
        let d0 = Arc::clone(&disp);
        let d1 = Arc::clone(&disp);

        let t0 = thread::spawn(move || d0.enter_barrier(0, 0, 620, 600));
        let t1 = thread::spawn(move || d1.enter_barrier(1, 0, 590, 600));

        let r0 = t0.join().unwrap();
        let r1 = t1.join().unwrap();
        assert_eq!(
            [r0, r1]
                .iter()
                .filter(|r| **r == BarrierArrival::Released)
                .count(),
            1
        );
        assert_eq!(disp.barrier_generation(), 1);
        assert_eq!(disp.overrun_count(), 1);
    });
}
