//! Exhaustive interleaving model of the driver's wait protocol, checking that
//! no wait-any or wait-all is left asleep after a concurrent release.
//!
//! Each step below is one critical section of the moss driver, which runs
//! every device call under the `CondVar` lock:
//! - a waiter queues itself ([`NtsyncDevice::begin_wait`]) and wakes all;
//! - a waiter checks its outcome and, if unsatisfied, registers to sleep in
//!   the same critical section (`CondVar::wait_until`);
//! - a sleeping waiter can only run again once woken;
//! - a releaser changes state and wakes every sleeper if any waiter was
//!   handed an object.
//!
//! The model walks every ordering of these steps across threads and fails if
//! it reaches a state where nothing can run but a waiter is still asleep (a
//! lost wakeup), or where objects were created or lost.

use std::collections::HashSet;
use std::string::String;
use std::vec::Vec;

use crate::device::{NtsyncDevice, ObjId, WaitId, WaitOutcome};
use crate::object::ObjState;
use crate::uapi::{NtsyncEventArgs, NtsyncMutexArgs, NtsyncSemArgs};

#[derive(Clone, Copy, Debug)]
enum Op {
    SemRelease(ObjId, u32),
    MutexUnlock(ObjId, u32),
    MutexKill(ObjId, u32),
    EventSet(ObjId),
}

#[derive(Clone, Debug)]
struct WaiterSpec {
    owner: u32,
    objs: Vec<ObjId>,
    alert: Option<ObjId>,
    all: bool,
}

#[derive(Clone, Copy, Debug)]
enum WaiterPc {
    Start,
    /// Queued and runnable.
    Queued(WaitId),
    /// Registered to sleep; `woken` is set by a wake-all.
    Asleep {
        wid: WaitId,
        woken: bool,
    },
    Done(Option<WaitOutcome>),
}

#[derive(Clone)]
struct World {
    dev: NtsyncDevice,
    waiters: Vec<WaiterPc>,
    next_op: usize,
}

impl World {
    fn wake_all(&mut self) {
        for w in &mut self.waiters {
            if let WaiterPc::Asleep { woken, .. } = w {
                *woken = true;
            }
        }
    }
}

fn apply(dev: &mut NtsyncDevice, op: Op) -> bool {
    let res = match op {
        Op::SemRelease(id, n) => dev.sem_release(id, n).map(|c| c.woke),
        Op::MutexUnlock(id, o) => dev.mutex_unlock(id, o).map(|c| c.woke),
        Op::MutexKill(id, o) => dev.mutex_kill(id, o).map(|c| c.woke),
        Op::EventSet(id) => dev.event_set(id).map(|c| c.woke),
    };
    res.expect("model ops are valid")
}

/// Walks every interleaving and runs `check` on each terminal state. Worlds
/// already visited are skipped, since their futures were already walked.
/// Returns the number of distinct states and of distinct terminal states.
fn explore(
    release_wakes: bool,
    init: &NtsyncDevice,
    specs: &[WaiterSpec],
    ops: &[Op],
    check: &dyn Fn(&NtsyncDevice, &[Option<WaitOutcome>]),
) -> (usize, usize) {
    let start = World {
        dev: init.clone(),
        waiters: vec![WaiterPc::Start; specs.len()],
        next_op: 0,
    };
    let mut stack = vec![start];
    let mut seen: HashSet<String> = HashSet::new();
    let mut terminals = 0;
    while let Some(world) = stack.pop() {
        if !seen.insert(std::format!(
            "{:?}{:?}{}",
            world.dev,
            world.waiters,
            world.next_op
        )) {
            continue;
        }
        let mut progressed = false;

        // The releaser runs its ops in program order.
        if world.next_op < ops.len() {
            let mut w = world.clone();
            if apply(&mut w.dev, ops[w.next_op]) && release_wakes {
                w.wake_all();
            }
            w.next_op += 1;
            stack.push(w);
            progressed = true;
        }

        for (i, pc) in world.waiters.iter().enumerate() {
            let mut w = world.clone();
            match *pc {
                WaiterPc::Start => {
                    let s = &specs[i];
                    let wid = w.dev.begin_wait(s.owner, &s.objs, s.alert, s.all).unwrap();
                    w.waiters[i] = WaiterPc::Queued(wid);
                    w.wake_all();
                }
                WaiterPc::Queued(wid) | WaiterPc::Asleep { wid, woken: true } => {
                    w.waiters[i] = if w.dev.outcome(wid).is_some() {
                        WaiterPc::Done(w.dev.end_wait(wid))
                    } else {
                        WaiterPc::Asleep { wid, woken: false }
                    };
                }
                WaiterPc::Asleep { woken: false, .. } | WaiterPc::Done(_) => continue,
            }
            stack.push(w);
            progressed = true;
        }

        if !progressed {
            terminals += 1;
            let outs: Vec<_> = world
                .waiters
                .iter()
                .map(|pc| match *pc {
                    WaiterPc::Done(o) => o,
                    _ => None,
                })
                .collect();
            check(&world.dev, &outs);
        }
    }
    (seen.len(), terminals)
}

fn sem(count: u32, max: u32) -> ObjState {
    ObjState::new_sem(NtsyncSemArgs { count, max }).unwrap()
}

fn mutex(owner: u32, count: u32) -> ObjState {
    ObjState::new_mutex(NtsyncMutexArgs { owner, count }).unwrap()
}

fn auto_event() -> ObjState {
    ObjState::new_event(NtsyncEventArgs {
        manual: 0,
        signaled: 0,
    })
}

fn any(owner: u32, objs: &[ObjId], alert: Option<ObjId>) -> WaiterSpec {
    WaiterSpec {
        owner,
        objs: objs.to_vec(),
        alert,
        all: false,
    }
}

#[test]
fn wait_any_vs_concurrent_sem_release_never_loses_a_wakeup() {
    let mut dev = NtsyncDevice::new();
    dev.insert(1, sem(0, 2)).unwrap();
    let specs = [any(5, &[1], None), any(6, &[1], None)];
    let ops = [Op::SemRelease(1, 1), Op::SemRelease(1, 1)];
    let (states, n) = explore(true, &dev, &specs, &ops, &|dev, outs| {
        assert!(outs.iter().all(Option::is_some), "lost wakeup: {outs:?}");
        assert_eq!(dev.sem_read(1).unwrap().count, 0, "acquired == released");
        assert_eq!(dev.waiter_count(), 0);
    });
    assert!(n > 0 && states > 50, "explored {states} states");
    std::println!("sem wait-any model: {states} states, {n} terminal states");
}

#[test]
fn wait_any_over_mixed_objects_and_alert_never_loses_a_wakeup() {
    let mut dev = NtsyncDevice::new();
    dev.insert(1, sem(0, 1)).unwrap();
    dev.insert(2, mutex(9, 1)).unwrap();
    dev.insert(3, auto_event()).unwrap();
    let specs = [
        any(5, &[1, 2], Some(3)),
        any(6, &[2, 1], None),
        any(7, &[3], None),
    ];
    // Three hand-offs (abandoned mutex, one sem count, one auto-reset event
    // set) for three waiters. A second event set only lands if the first was
    // already consumed, so the event may end signaled.
    let ops = [
        Op::MutexKill(2, 9),
        Op::SemRelease(1, 1),
        Op::EventSet(3),
        Op::EventSet(3),
    ];
    let (states, n) = explore(true, &dev, &specs, &ops, &|dev, outs| {
        assert!(outs.iter().all(Option::is_some), "lost wakeup: {outs:?}");
        let ownerdead = outs.iter().flatten().filter(|o| o.ownerdead).count();
        assert_eq!(ownerdead, 1, "exactly one waiter sees the abandonment");
        assert_ne!(dev.mutex_read(2).unwrap().0.owner, 9);
        assert_eq!(dev.waiter_count(), 0);
    });
    assert!(n > 0 && states > 1000, "explored {states} states");
    std::println!("mixed wait-any + alert model: {states} states, {n} terminal states");
}

#[test]
fn wait_all_vs_concurrent_releases_never_loses_a_wakeup() {
    let mut dev = NtsyncDevice::new();
    dev.insert(1, sem(0, 2)).unwrap();
    dev.insert(2, mutex(9, 1)).unwrap();
    let specs = [
        WaiterSpec {
            owner: 5,
            objs: vec![1, 2],
            alert: None,
            all: true,
        },
        any(6, &[1], None),
    ];
    let ops = [
        Op::MutexUnlock(2, 9),
        Op::SemRelease(1, 1),
        Op::SemRelease(1, 1),
    ];
    let (states, n) = explore(true, &dev, &specs, &ops, &|dev, outs| {
        assert!(outs.iter().all(Option::is_some), "lost wakeup: {outs:?}");
        assert_eq!(dev.sem_read(1).unwrap().count, 0);
        assert_eq!(dev.mutex_read(2).unwrap().0.owner, 5);
    });
    assert!(n > 0 && states > 50, "explored {states} states");
    std::println!("wait-all model: {states} states, {n} terminal states");
}

#[test]
#[should_panic(expected = "lost wakeup")]
fn model_detects_a_release_that_does_not_wake() {
    let mut dev = NtsyncDevice::new();
    dev.insert(1, sem(0, 1)).unwrap();
    explore(
        false,
        &dev,
        &[any(5, &[1], None)],
        &[Op::SemRelease(1, 1)],
        &|_, outs| {
            assert!(outs.iter().all(Option::is_some), "lost wakeup: {outs:?}");
        },
    );
}
