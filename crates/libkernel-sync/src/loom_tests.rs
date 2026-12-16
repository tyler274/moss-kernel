use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};

use libkernel_core::test::MockCpuOps;
use loom::future::block_on;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool as LoomAtomicBool, AtomicUsize, Ordering};
use loom::thread;

use crate::condvar::{CondVar, WakeupType};
use crate::mpsc;
use crate::mutex::Mutex;
use crate::once_lock::OnceLock;
use crate::rwlock::Rwlock;
use crate::smp_cores::{KmsgRing, PiMutex, TaskState, TaskStateCell};
use crate::spinlock::SpinLockIrq;

#[test]
fn loom_spinlock_irq_mutual_exclusion_and_visibility() {
    loom::model(|| {
        let lock = Arc::new(SpinLockIrq::<(usize, usize), MockCpuOps>::new((0, 0)));

        let l1 = Arc::clone(&lock);
        let t1 = thread::spawn(move || {
            let mut guard = l1.lock_save_irq();
            let (a, b) = *guard;
            guard.0 = a + 1;
            guard.1 = b + 1;
        });

        let l2 = Arc::clone(&lock);
        let t2 = thread::spawn(move || {
            let mut guard = l2.lock_save_irq();
            let (a, b) = *guard;
            guard.0 = a + 1;
            guard.1 = b + 1;
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let guard = lock.lock_save_irq();
        assert_eq!(*guard, (2, 2));
    });
}

#[test]
fn loom_once_lock_single_init_race() {
    loom::model(|| {
        let cell = Arc::new(OnceLock::<usize, MockCpuOps>::new());
        let init_count = Arc::new(AtomicUsize::new(0));

        let c1 = Arc::clone(&cell);
        let i1 = Arc::clone(&init_count);
        let t1 = thread::spawn(move || {
            *c1.get_or_init(|| {
                i1.fetch_add(1, Ordering::Relaxed);
                42
            })
        });

        let c2 = Arc::clone(&cell);
        let i2 = Arc::clone(&init_count);
        let t2 = thread::spawn(move || {
            *c2.get_or_init(|| {
                i2.fetch_add(1, Ordering::Relaxed);
                99
            })
        });

        let v1 = t1.join().unwrap();
        let v2 = t2.join().unwrap();

        assert_eq!(init_count.load(Ordering::Relaxed), 1);
        assert_eq!(v1, v2);
        assert!(v1 == 42 || v1 == 99);
        assert_eq!(cell.get().copied(), Some(v1));
    });
}

#[test]
fn loom_wait_until_condvar_no_lost_wakeup() {
    loom::model(|| {
        let cv = Arc::new(CondVar::<bool, MockCpuOps>::new(false));

        let cv_prod = Arc::clone(&cv);
        let producer = thread::spawn(move || {
            cv_prod.update(|ready| {
                *ready = true;
                WakeupType::One
            });
        });

        let cv_cons = Arc::clone(&cv);
        let consumer = thread::spawn(move || {
            block_on(cv_cons.wait_until(|ready| if *ready { Some(77usize) } else { None }))
        });

        producer.join().unwrap();
        assert_eq!(consumer.join().unwrap(), 77);
    });
}

#[test]
fn loom_async_mutex_contention_and_cancel_drop() {
    loom::model(|| {
        let mutex = Arc::new(Mutex::<usize, MockCpuOps>::new(0));

        // Hold the lock, poll a second future once so it registers a waker,
        // then drop that future (cancellation) before releasing the lock.
        let m1 = Arc::clone(&mutex);
        let t1 = thread::spawn(move || {
            let guard = block_on(m1.lock());
            {
                let mut cancelled = pin!(m1.lock());
                let mut cx = Context::from_waker(Waker::noop());
                assert!(matches!(cancelled.as_mut().poll(&mut cx), Poll::Pending));
            }
            drop(guard);

            let mut guard = block_on(m1.lock());
            *guard += 1;
        });

        let m2 = Arc::clone(&mutex);
        let t2 = thread::spawn(move || {
            let mut guard = block_on(m2.lock());
            *guard += 1;
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let guard = block_on(mutex.lock());
        assert_eq!(*guard, 2);
    });
}

#[test]
fn loom_async_rwlock_readers_writers_exclusion() {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(1);
    builder.max_branches = 10_000;
    builder.check(|| {
        let rw = Arc::new(Rwlock::<(usize, usize), MockCpuOps>::new((0, 0)));

        let r1 = Arc::clone(&rw);
        let reader1 = thread::spawn(move || {
            let guard = block_on(r1.read());
            assert_eq!(guard.0, guard.1);
        });

        let w = Arc::clone(&rw);
        let writer = thread::spawn(move || {
            let mut guard = block_on(w.write());
            guard.0 += 1;
            guard.1 += 1;
        });

        {
            let guard = block_on(rw.read());
            assert_eq!(guard.0, guard.1);
        }

        reader1.join().unwrap();
        writer.join().unwrap();

        let guard = block_on(rw.read());
        assert_eq!(*guard, (1, 1));
    });
}

#[test]
fn loom_mpsc_concurrent_send_recv_close() {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(1);
    builder.max_branches = 10_000;
    builder.check(|| {
        let (tx1, rx) = mpsc::channel::<usize, MockCpuOps>();
        let tx2 = tx1.clone();

        let s1 = thread::spawn(move || {
            tx1.send(1);
            drop(tx1);
        });

        let s2 = thread::spawn(move || {
            tx2.send(2);
            drop(tx2);
        });

        let mut sum = 0;
        let mut count = 0;
        while let Some(v) = block_on(rx.recv()) {
            sum += v;
            count += 1;
        }

        s1.join().unwrap();
        s2.join().unwrap();
        assert_eq!((sum, count), (3, 2));
    });
}

#[test]
fn loom_smp_task_state_sleep_wake_no_lost_wakeup() {
    loom::model(|| {
        let cell = Arc::new(TaskStateCell::new(TaskState::Running));
        let event = Arc::new(LoomAtomicBool::new(false));

        let c_waker = Arc::clone(&cell);
        let e_waker = Arc::clone(&event);
        let waker = thread::spawn(move || {
            e_waker.store(true, Ordering::Release);
            let _ = c_waker.wake_up();
        });

        if !event.load(Ordering::Acquire) {
            let _ = cell.try_sleep();
        }

        waker.join().unwrap();
        // Because `event` is true before `wake_up()`, the task must NEVER remain Sleeping.
        assert_ne!(cell.load(), TaskState::Sleeping);
    });
}

#[test]
fn loom_kmsg_ring_concurrent_writers_and_wrap_reader() {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(1);
    builder.max_branches = 10_000;
    builder.check(|| {
        let ring = Arc::new(KmsgRing::<2>::new());

        let r1 = Arc::clone(&ring);
        let w1 = thread::spawn(move || {
            r1.push(1);
            r1.push(2);
        });

        let r2 = Arc::clone(&ring);
        let w2 = thread::spawn(move || {
            r2.push(3);
        });

        let mut popped_total = 0usize;
        if let Some(v) = ring.try_pop() {
            assert!(v == 1 || v == 2 || v == 3);
            popped_total += 1;
        }

        w1.join().unwrap();
        w2.join().unwrap();

        while let Some(v) = ring.try_pop() {
            assert!(v == 1 || v == 2 || v == 3);
            popped_total += 1;
        }
        assert!(popped_total >= 2);
        assert!(ring.is_empty());
        assert_eq!(ring.try_pop(), None);
    });
}

#[test]
fn loom_pi_mutex_priority_boost_and_handoff() {
    loom::model(|| {
        let mu = Arc::new(PiMutex::<MockCpuOps>::new());
        assert!(mu.try_lock_or_donate(1, 10));

        let m_high = Arc::clone(&mu);
        let t_high = thread::spawn(move || {
            let acquired = m_high.try_lock_or_donate(2, 90);
            if acquired {
                assert_eq!(m_high.owner_effective_prio(), 90);
                assert_eq!(m_high.unlock_and_handoff(), None);
            }
            acquired
        });

        let handoff = mu.unlock_and_handoff();
        let acquired_directly = t_high.join().unwrap();

        if acquired_directly {
            assert_eq!(handoff, None);
        } else {
            assert_eq!(handoff, Some((2, 90)));
            assert_eq!(mu.owner_effective_prio(), 90);
            assert_eq!(mu.unlock_and_handoff(), None);
        }
        assert_eq!(mu.owner_effective_prio(), 0);
    });
}

#[test]
fn loom_pi_mutex_multi_lock_and_three_thread_handoff() {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(1);
    builder.max_branches = 10_000;
    builder.check(|| {
        let m1 = Arc::new(PiMutex::<MockCpuOps>::new());
        let m2 = Arc::new(PiMutex::<MockCpuOps>::new());
        assert!(m1.try_lock_or_donate(1, 10));
        assert!(m2.try_lock_or_donate(1, 10));

        let m1_a = Arc::clone(&m1);
        let t_med = thread::spawn(move || m1_a.try_lock_or_donate(2, 50));

        let m1_b = Arc::clone(&m1);
        let m2_b = Arc::clone(&m2);
        let t_high = thread::spawn(move || {
            assert!(!m2_b.try_lock_or_donate(3, 95));
            m1_b.try_lock_or_donate(3, 95)
        });

        // Concurrently unlock & hand off m1 while t_med and t_high contend on m1
        // and while task 1 still holds m2.
        let handoff = m1.unlock_and_handoff();
        let acq_med = t_med.join().unwrap();
        let acq_high = t_high.join().unwrap();

        match handoff {
            None => assert!(acq_med ^ acq_high),
            Some((winner, prio)) => {
                assert!(!acq_med && !acq_high);
                assert!(winner == 2 || winner == 3);
                assert!(prio == 50 || prio == 95);
            }
        }
        assert_eq!(m1.owner_effective_prio(), 95);
        assert_eq!(m2.owner_effective_prio(), 95);

        while m1.unlock_and_handoff().is_some() {}
        assert_eq!(m1.owner_effective_prio(), 0);
        // Draining m1 leaves m2's boost (95) intact.
        assert_eq!(m2.owner_effective_prio(), 95);
        assert_eq!(m2.unlock_and_handoff(), Some((3, 95)));
        assert_eq!(m2.unlock_and_handoff(), None);
        assert_eq!(m2.owner_effective_prio(), 0);
    });
}
