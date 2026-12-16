//! Stateful `proptest` differential suites for `TaskStateCell` and
//! `KmsgRing` (`M7.5a`).
//!
//! Single-threaded op sequences are compared against a sequential reference
//! model; the concurrent interleavings stay covered by the Loom suite.

use crate::smp_cores::{KmsgRing, TaskState, TaskStateCell};
use proptest::prelude::*;
use std::collections::VecDeque;

#[derive(Clone, Copy, Debug)]
enum TaskOp {
    Schedule,
    TrySleep,
    WakeUp,
}

fn task_state() -> impl Strategy<Value = TaskState> {
    prop_oneof![
        Just(TaskState::Running),
        Just(TaskState::Runnable),
        Just(TaskState::Sleeping),
        Just(TaskState::Waking),
    ]
}

fn task_op() -> impl Strategy<Value = TaskOp> {
    prop_oneof![
        Just(TaskOp::Schedule),
        Just(TaskOp::TrySleep),
        Just(TaskOp::WakeUp),
    ]
}

/// Reference transition table for the SMP sleep/wake protocol.
fn model_step(state: TaskState, op: TaskOp) -> (TaskState, bool) {
    use TaskState::*;
    match (op, state) {
        (TaskOp::Schedule, Runnable) => (Running, true),
        (TaskOp::Schedule, s) => (s, false),
        (TaskOp::TrySleep, Running) => (Sleeping, true),
        (TaskOp::TrySleep, Waking) => (Runnable, false),
        (TaskOp::TrySleep, s) => (s, false),
        (TaskOp::WakeUp, Sleeping) => (Runnable, true),
        (TaskOp::WakeUp, Running) => (Waking, false),
        (TaskOp::WakeUp, s) => (s, false),
    }
}

proptest! {
    /// `TaskStateCell` follows the reference transition table from every
    /// initial state, so a wakeup is never lost: `Sleeping` is only ever
    /// entered from `Running` with no pending `Waking` mark.
    #[test]
    fn task_state_cell_matches_transition_table(
        init in task_state(),
        ops in proptest::collection::vec(task_op(), 0..64),
    ) {
        let cell = TaskStateCell::new(init);
        let mut model = init;
        for op in ops {
            let (next, ret) = model_step(model, op);
            let got = match op {
                TaskOp::Schedule => cell.schedule(),
                TaskOp::TrySleep => cell.try_sleep(),
                TaskOp::WakeUp => cell.wake_up(),
            };
            prop_assert_eq!(got, ret, "{:?} from {:?}", op, model);
            prop_assert_eq!(cell.load(), next);
            model = next;
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum RingOp {
    Push(u16),
    Pop,
}

fn ring_op() -> impl Strategy<Value = RingOp> {
    prop_oneof![
        3 => any::<u16>().prop_map(RingOp::Push),
        2 => Just(RingOp::Pop),
    ]
}

fn check_ring<const N: usize>(ops: &[RingOp]) -> Result<(), TestCaseError> {
    let ring = KmsgRing::<N>::new();
    // Reference: bounded FIFO that drops the oldest entry when full, which is
    // exactly the documented overwrite-on-lap behaviour for a lone writer.
    let mut model: VecDeque<u16> = VecDeque::new();
    for op in ops {
        match *op {
            RingOp::Push(v) => {
                ring.push(v);
                if model.len() == N {
                    model.pop_front();
                }
                model.push_back(v);
            }
            RingOp::Pop => {
                prop_assert_eq!(ring.try_pop(), model.pop_front());
            }
        }
        prop_assert_eq!(ring.is_empty(), model.is_empty());
        prop_assert!(model.len() <= N);
    }
    // Drain: remaining items come out in FIFO order, then the ring is empty.
    while let Some(expect) = model.pop_front() {
        prop_assert_eq!(ring.try_pop(), Some(expect));
    }
    prop_assert_eq!(ring.try_pop(), None);
    prop_assert!(ring.is_empty());
    Ok(())
}

proptest! {
    /// `KmsgRing` is a lossy-on-lap FIFO: pops return pushed payloads in
    /// order, the oldest are dropped on overflow, and nothing is fabricated.
    #[test]
    fn kmsg_ring_matches_bounded_fifo(ops in proptest::collection::vec(ring_op(), 0..96)) {
        check_ring::<1>(&ops)?;
        check_ring::<2>(&ops)?;
        check_ring::<5>(&ops)?;
        check_ring::<16>(&ops)?;
    }
}
