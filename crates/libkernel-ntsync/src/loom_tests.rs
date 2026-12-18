//! Loom check of the driver's wait protocol: the device sits behind one lock,
//! a waiter checks its outcome and sleeps on a condition variable under that
//! lock, and a releaser notifies after handing an object over. Loom runs
//! every interleaving; a lost wakeup shows up as a deadlock.

use loom::sync::{Arc, Condvar, Mutex};
use loom::thread;

use crate::device::NtsyncDevice;
use crate::object::ObjState;
use crate::uapi::{NtsyncMutexArgs, NtsyncSemArgs};

struct Shared {
    dev: Mutex<NtsyncDevice>,
    cv: Condvar,
}

fn wait_any(shared: &Shared, owner: u32, objs: &[u64]) -> crate::device::WaitOutcome {
    let mut dev = shared.dev.lock().unwrap();
    let wid = dev.begin_wait(owner, objs, None, false).unwrap();
    while dev.outcome(wid).is_none() {
        dev = shared.cv.wait(dev).unwrap();
    }
    dev.end_wait(wid).unwrap()
}

#[test]
fn wait_any_vs_concurrent_release_never_loses_a_wakeup() {
    loom::model(|| {
        let mut dev = NtsyncDevice::new();
        dev.insert(
            1,
            ObjState::new_sem(NtsyncSemArgs { count: 0, max: 1 }).unwrap(),
        )
        .unwrap();
        let shared = Arc::new(Shared {
            dev: Mutex::new(dev),
            cv: Condvar::new(),
        });

        let waiter = {
            let shared = shared.clone();
            thread::spawn(move || wait_any(&shared, 5, &[1]))
        };

        let woke = shared.dev.lock().unwrap().sem_release(1, 1).unwrap().woke;
        if woke {
            shared.cv.notify_all();
        }

        assert_eq!(waiter.join().unwrap().index, 0);
        assert_eq!(shared.dev.lock().unwrap().sem_read(1).unwrap().count, 0);
    });
}

#[test]
fn abandoned_mutex_reaches_concurrent_waiter() {
    loom::model(|| {
        let mut dev = NtsyncDevice::new();
        dev.insert(
            1,
            ObjState::new_mutex(NtsyncMutexArgs { owner: 9, count: 1 }).unwrap(),
        )
        .unwrap();
        let shared = Arc::new(Shared {
            dev: Mutex::new(dev),
            cv: Condvar::new(),
        });

        let waiter = {
            let shared = shared.clone();
            thread::spawn(move || wait_any(&shared, 5, &[1]))
        };

        let woke = shared.dev.lock().unwrap().mutex_kill(1, 9).unwrap().woke;
        if woke {
            shared.cv.notify_all();
        }

        assert!(waiter.join().unwrap().ownerdead);
    });
}
