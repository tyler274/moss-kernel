//! Kani proofs over arbitrary valid object states.

use crate::NtsyncError;
use crate::object::{ObjState, acquire_all};

fn any_state() -> ObjState {
    let state = match kani::any::<u8>() % 3 {
        0 => ObjState::Sem {
            count: kani::any(),
            max: kani::any(),
        },
        1 => ObjState::Mutex {
            owner: kani::any(),
            count: kani::any(),
            ownerdead: kani::any(),
        },
        _ => ObjState::Event {
            manual: kani::any(),
            signaled: kani::any(),
        },
    };
    kani::assume(state.is_valid());
    state
}

/// `WAIT_ALL` takes every object or none: on failure no state changes, and on
/// success every object was signaled for the owner beforehand and has been
/// acquired exactly as a single acquisition would.
#[kani::proof]
fn wait_all_acquires_all_or_nothing() {
    let owner: u32 = kani::any();
    kani::assume(owner != 0);
    let before = [any_state(), any_state(), any_state()];
    let mut after = before;
    match acquire_all(&mut after, owner) {
        None => {
            assert!(after == before);
            assert!(before.iter().any(|s| !s.is_signaled(owner)));
        }
        Some(acq) => {
            let mut ownerdead = false;
            for i in 0..before.len() {
                assert!(before[i].is_signaled(owner));
                let mut single = before[i];
                let one = single.try_acquire(owner).unwrap();
                ownerdead |= one.ownerdead;
                assert!(after[i] == single);
                assert!(after[i].is_valid());
            }
            assert!(acq.ownerdead == ownerdead);
        }
    }
}

/// No mutex operation underflows or overflows its count, and every one
/// preserves `owner == 0 <=> count == 0`.
#[kani::proof]
fn mutex_count_never_underflows() {
    let owner: u32 = kani::any();
    let count: u32 = kani::any();
    let mut m = ObjState::Mutex {
        owner,
        count,
        ownerdead: kani::any(),
    };
    kani::assume(m.is_valid());
    let who: u32 = kani::any();
    let before = m;
    match kani::any::<u8>() % 3 {
        0 => match m.mutex_unlock(who) {
            Ok(prev) => {
                assert!(prev == count && prev >= 1 && who == owner && who != 0);
                let ObjState::Mutex { count: c, .. } = m else {
                    unreachable!()
                };
                assert!(c == prev - 1);
            }
            Err(e) => {
                assert!(m == before);
                assert!(
                    e == if who == 0 {
                        NtsyncError::InvalidArgument
                    } else {
                        NtsyncError::NotOwner
                    }
                );
            }
        },
        1 => {
            if m.try_acquire(who).is_none() {
                assert!(m == before);
            }
        }
        _ => {
            if m.mutex_kill(who).is_err() {
                assert!(m == before);
            }
        }
    }
    assert!(m.is_valid());
}

/// After `MUTEX_KILL`, the next acquirer, through wait-any or wait-all, is
/// told the mutex was abandoned, and only that acquirer is.
#[kani::proof]
fn abandoned_mutex_reports_ownerdead_to_next_waiter() {
    let owner: u32 = kani::any();
    let count: u32 = kani::any();
    kani::assume(owner != 0 && count != 0);
    let mut m = ObjState::Mutex {
        owner,
        count,
        ownerdead: false,
    };
    assert!(m.mutex_kill(owner).is_ok());
    assert!(m.mutex_read().unwrap().1);

    let next: u32 = kani::any();
    kani::assume(next != 0);
    let first = if kani::any() {
        m.try_acquire(next).unwrap()
    } else {
        let mut all = [
            m,
            ObjState::Event {
                manual: true,
                signaled: true,
            },
        ];
        let acq = acquire_all(&mut all, next).unwrap();
        m = all[0];
        acq
    };
    assert!(first.ownerdead);
    assert!(!m.mutex_read().unwrap().1);
    assert!(!m.try_acquire(next).unwrap().ownerdead);
}

/// A semaphore never exceeds its maximum or goes below zero.
#[kani::proof]
fn semaphore_stays_in_range() {
    let mut s = any_state();
    kani::assume(matches!(s, ObjState::Sem { .. }));
    let before = s;
    if kani::any() {
        if s.sem_release(kani::any()).is_err() {
            assert!(s == before);
        }
    } else {
        let _ = s.try_acquire(kani::any());
    }
    assert!(s.is_valid());
}
