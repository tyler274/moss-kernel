use crate::NtsyncError;
use crate::device::{NtsyncDevice, WaitOutcome};
use crate::object::{ObjState, acquire_all};
use crate::uapi::{NtsyncEventArgs, NtsyncMutexArgs, NtsyncSemArgs};

fn sem(count: u32, max: u32) -> ObjState {
    ObjState::new_sem(NtsyncSemArgs { count, max }).unwrap()
}

fn mutex(owner: u32, count: u32) -> ObjState {
    ObjState::new_mutex(NtsyncMutexArgs { owner, count }).unwrap()
}

fn event(manual: bool, signaled: bool) -> ObjState {
    ObjState::new_event(NtsyncEventArgs {
        manual: manual.into(),
        signaled: signaled.into(),
    })
}

const fn hit(index: u32) -> Option<WaitOutcome> {
    Some(WaitOutcome {
        index,
        ownerdead: false,
    })
}

#[test]
fn create_validation_matches_linux() {
    assert_eq!(
        ObjState::new_sem(NtsyncSemArgs { count: 3, max: 2 }),
        Err(NtsyncError::InvalidArgument)
    );
    assert!(ObjState::new_sem(NtsyncSemArgs { count: 0, max: 0 }).is_ok());
    for (owner, count, ok) in [(0, 0, true), (1, 1, true), (0, 1, false), (1, 0, false)] {
        assert_eq!(
            ObjState::new_mutex(NtsyncMutexArgs { owner, count }).is_ok(),
            ok
        );
    }
    assert_eq!(
        ObjState::new_event(NtsyncEventArgs {
            manual: 7,
            signaled: 9
        }),
        event(true, true)
    );
}

#[test]
fn errno_values_match_linux() {
    assert_eq!(NtsyncError::InvalidArgument.errno(), 22);
    assert_eq!(NtsyncError::NotOwner.errno(), 1);
    assert_eq!(NtsyncError::Overflow.errno(), 75);
    assert_eq!(crate::EOWNERDEAD, 130);
}

#[test]
fn semaphore_release_and_overflow() {
    let mut s = sem(1, 3);
    assert_eq!(s.sem_release(2), Ok(1));
    assert_eq!(s.sem_read().unwrap(), NtsyncSemArgs { count: 3, max: 3 });
    assert_eq!(s.sem_release(1), Err(NtsyncError::Overflow));
    let mut big = sem(1, u32::MAX);
    assert_eq!(big.sem_release(u32::MAX), Err(NtsyncError::Overflow));
    assert_eq!(s.sem_release(0), Ok(3));
    assert!(s.try_acquire(5).is_some());
    assert_eq!(s.sem_read().unwrap().count, 2);
}

#[test]
fn wrong_type_is_einval() {
    let mut e = event(false, false);
    assert_eq!(e.sem_release(1), Err(NtsyncError::InvalidArgument));
    assert_eq!(e.mutex_unlock(1), Err(NtsyncError::InvalidArgument));
    assert_eq!(e.mutex_kill(1), Err(NtsyncError::InvalidArgument));
    assert_eq!(e.sem_read(), Err(NtsyncError::InvalidArgument));
    assert_eq!(e.mutex_read(), Err(NtsyncError::InvalidArgument));
    let mut s = sem(0, 1);
    assert_eq!(s.event_store(true), Err(NtsyncError::InvalidArgument));
    assert_eq!(s.event_read(), Err(NtsyncError::InvalidArgument));
}

#[test]
fn mutex_recursion_unlock_and_eperm() {
    let mut m = mutex(0, 0);
    assert_eq!(m.mutex_unlock(0), Err(NtsyncError::InvalidArgument));
    assert_eq!(m.mutex_unlock(4), Err(NtsyncError::NotOwner));
    assert!(m.try_acquire(4).is_some());
    assert!(m.try_acquire(4).is_some());
    assert!(m.try_acquire(5).is_none(), "other owner must not acquire");
    assert_eq!(m.mutex_unlock(5), Err(NtsyncError::NotOwner));
    assert_eq!(m.mutex_unlock(4), Ok(2));
    assert_eq!(m.mutex_unlock(4), Ok(1));
    assert_eq!(
        m.mutex_read().unwrap(),
        (NtsyncMutexArgs { owner: 0, count: 0 }, false)
    );
    assert_eq!(m.mutex_unlock(4), Err(NtsyncError::NotOwner));
}

#[test]
fn mutex_recursion_saturates_at_u32_max() {
    let mut m = mutex(9, u32::MAX);
    assert!(!m.is_signaled(9));
    assert!(m.try_acquire(9).is_none());
}

#[test]
fn mutex_kill_abandons_once() {
    let mut m = mutex(3, 2);
    assert_eq!(m.mutex_kill(0), Err(NtsyncError::InvalidArgument));
    assert_eq!(m.mutex_kill(4), Err(NtsyncError::NotOwner));
    assert_eq!(m.mutex_kill(3), Ok(()));
    assert_eq!(
        m.mutex_read().unwrap(),
        (NtsyncMutexArgs { owner: 0, count: 0 }, true)
    );
    assert!(m.try_acquire(8).unwrap().ownerdead);
    assert!(!m.mutex_read().unwrap().1);
    assert_eq!(m.mutex_unlock(8), Ok(1));
    assert!(!m.try_acquire(8).unwrap().ownerdead);
}

#[test]
fn events_auto_and_manual() {
    let mut auto = event(false, true);
    assert!(auto.try_acquire(1).is_some());
    assert!(auto.try_acquire(1).is_none());
    let mut manual = event(true, true);
    assert!(manual.try_acquire(1).is_some());
    assert!(manual.try_acquire(1).is_some());
    assert_eq!(manual.event_store(false), Ok(true));
    assert_eq!(manual.event_store(false), Ok(false));
}

#[test]
fn acquire_all_is_all_or_nothing() {
    let mut states = [sem(1, 1), mutex(0, 0), event(false, false)];
    let before = states;
    assert!(acquire_all(&mut states, 7).is_none());
    assert_eq!(states, before);
    states[2] = event(false, true);
    assert!(acquire_all(&mut states, 7).is_some());
    assert_eq!(states, [sem(0, 1), mutex(7, 1), event(false, false)]);
}

#[test]
fn wait_any_picks_lowest_signaled_index_then_alert() {
    let mut dev = NtsyncDevice::new();
    dev.insert(1, sem(0, 2)).unwrap();
    dev.insert(2, event(true, true)).unwrap();
    dev.insert(3, event(false, true)).unwrap();
    let w = dev.begin_wait(5, &[1, 2], Some(3), false).unwrap();
    assert_eq!(dev.end_wait(w), hit(1));
    assert_eq!(dev.event_read(3).unwrap().signaled, 1, "alert untouched");

    dev.event_reset(2).unwrap();
    let w = dev.begin_wait(5, &[1, 2], Some(3), false).unwrap();
    assert_eq!(dev.end_wait(w), hit(2), "alert index is count");
    assert_eq!(dev.event_read(3).unwrap().signaled, 0);
    assert_eq!(dev.waiter_count(), 0);
}

#[test]
fn wait_any_queued_then_released() {
    let mut dev = NtsyncDevice::new();
    dev.insert(1, sem(0, 2)).unwrap();
    let a = dev.begin_wait(5, &[1], None, false).unwrap();
    let b = dev.begin_wait(6, &[1], None, false).unwrap();
    assert_eq!(dev.outcome(a), None);
    let c = dev.sem_release(1, 1).unwrap();
    assert!(c.woke);
    assert_eq!(c.value, 0);
    assert_eq!(dev.outcome(a), hit(0), "FIFO: first waiter wins");
    assert_eq!(dev.outcome(b), None);
    assert_eq!(dev.sem_read(1).unwrap().count, 0);
    assert_eq!(dev.end_wait(a), hit(0));
    assert_eq!(dev.end_wait(b), None, "timed out waiter gets nothing");
}

#[test]
fn wait_all_validation() {
    let mut dev = NtsyncDevice::new();
    dev.insert(1, sem(1, 1)).unwrap();
    dev.insert(2, event(true, true)).unwrap();
    assert_eq!(
        dev.begin_wait(5, &[1, 1], None, true),
        Err(NtsyncError::InvalidArgument)
    );
    assert_eq!(
        dev.begin_wait(5, &[1], Some(1), true),
        Err(NtsyncError::InvalidArgument)
    );
    assert_eq!(
        dev.begin_wait(0, &[1], None, true),
        Err(NtsyncError::InvalidArgument)
    );
    assert_eq!(
        dev.begin_wait(5, &[9], None, false),
        Err(NtsyncError::InvalidArgument)
    );
    let w = dev.begin_wait(5, &[1, 1], None, false).unwrap();
    assert_eq!(dev.end_wait(w), hit(0), "wait-any may repeat objects");
    let w = dev.begin_wait(5, &[], None, true).unwrap();
    assert_eq!(dev.end_wait(w), hit(0), "empty wait-all succeeds");
    assert_eq!(dev.waiter_count(), 0);
}

#[test]
fn wait_all_queued_acquires_atomically() {
    let mut dev = NtsyncDevice::new();
    dev.insert(1, sem(1, 1)).unwrap();
    dev.insert(2, mutex(0, 0)).unwrap();
    dev.insert(3, event(false, false)).unwrap();
    let w = dev.begin_wait(7, &[1, 2, 3], None, true).unwrap();
    assert_eq!(dev.outcome(w), None);
    assert_eq!(dev.sem_read(1).unwrap().count, 1, "nothing taken yet");
    assert!(dev.event_set(3).unwrap().woke);
    assert_eq!(dev.end_wait(w), hit(0));
    assert_eq!(dev.sem_read(1).unwrap().count, 0);
    assert_eq!(dev.mutex_read(2).unwrap().0.owner, 7);
    assert_eq!(dev.event_read(3).unwrap().signaled, 0);
}

#[test]
fn wait_all_takes_priority_over_wait_any() {
    let mut dev = NtsyncDevice::new();
    dev.insert(1, sem(0, 1)).unwrap();
    dev.insert(2, event(true, true)).unwrap();
    let any = dev.begin_wait(5, &[1], None, false).unwrap();
    let all = dev.begin_wait(6, &[1, 2], None, true).unwrap();
    dev.sem_release(1, 1).unwrap();
    assert_eq!(dev.outcome(all), hit(0));
    assert_eq!(dev.outcome(any), None);
}

#[test]
fn wait_all_alert_wakes_without_taking_objects() {
    let mut dev = NtsyncDevice::new();
    dev.insert(1, sem(1, 1)).unwrap();
    dev.insert(2, event(false, false)).unwrap();
    dev.insert(3, event(false, false)).unwrap();
    let w = dev.begin_wait(5, &[1, 2], Some(3), true).unwrap();
    assert!(dev.event_set(3).unwrap().woke);
    assert_eq!(dev.end_wait(w), hit(2));
    assert_eq!(dev.sem_read(1).unwrap().count, 1);
}

#[test]
fn abandoned_mutex_reports_ownerdead_to_queued_waiter() {
    let mut dev = NtsyncDevice::new();
    dev.insert(1, mutex(3, 1)).unwrap();
    let w = dev.begin_wait(8, &[1], None, false).unwrap();
    assert_eq!(dev.mutex_kill(1, 4), Err(NtsyncError::NotOwner));
    assert!(dev.mutex_kill(1, 3).unwrap().woke);
    assert_eq!(
        dev.end_wait(w),
        Some(WaitOutcome {
            index: 0,
            ownerdead: true
        })
    );
    assert_eq!(
        dev.mutex_read(1).unwrap(),
        (NtsyncMutexArgs { owner: 8, count: 1 }, false)
    );
}

#[test]
fn pulse_wakes_present_waiters_and_leaves_event_reset() {
    let mut dev = NtsyncDevice::new();
    dev.insert(1, event(true, false)).unwrap();
    dev.insert(2, event(false, false)).unwrap();
    let m1 = dev.begin_wait(5, &[1], None, false).unwrap();
    let m2 = dev.begin_wait(6, &[1], None, false).unwrap();
    let a1 = dev.begin_wait(5, &[2], None, false).unwrap();
    let a2 = dev.begin_wait(6, &[2], None, false).unwrap();
    assert!(!dev.event_pulse(1).unwrap().value);
    assert!(!dev.event_pulse(2).unwrap().value);
    assert_eq!(dev.outcome(m1), hit(0));
    assert_eq!(dev.outcome(m2), hit(0), "manual pulse wakes everyone");
    assert_eq!(dev.outcome(a1), hit(0));
    assert_eq!(dev.outcome(a2), None, "auto pulse wakes one");
    assert_eq!(dev.event_read(1).unwrap().signaled, 0);
    assert_eq!(dev.event_read(2).unwrap().signaled, 0);
    // A pulse with no waiters is lost.
    for w in [m1, m2, a1, a2] {
        dev.end_wait(w);
    }
    dev.event_pulse(2).unwrap();
    let late = dev.begin_wait(5, &[2], None, false).unwrap();
    assert_eq!(dev.end_wait(late), None);
}

#[test]
fn closed_object_lives_until_waiters_leave() {
    let mut dev = NtsyncDevice::new();
    dev.insert(1, sem(0, 1)).unwrap();
    let w = dev.begin_wait(5, &[1], None, false).unwrap();
    dev.close(1);
    assert!(dev.contains(1));
    assert_eq!(dev.end_wait(w), None);
    assert!(!dev.contains(1));
    assert_eq!(dev.insert(1, sem(0, 1)), Ok(()));
    assert_eq!(dev.insert(1, sem(0, 1)), Err(NtsyncError::InvalidArgument));
}
