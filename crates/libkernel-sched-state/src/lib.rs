//! Pure-safe task lifecycle state machine and EEVDF fixed-point virtual clock
//! arithmetic.
//!
//! Hardware timers and runqueue locking live in the kernel facade; this crate
//! enforces lock-free transition invariants on [`TaskStateMachine`] and
//! 65.63 fixed-point virtual-time math in [`VClockCore`].

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use atomic_enum::atomic_enum;
use core::{fmt::Display, sync::atomic::Ordering};

/// Fixed-point shift for virtual-time accounting (65 integer bits, 63 fractional bits).
pub const VT_FIXED_SHIFT: u32 = 63;

/// One integer unit in 65.63 fixed-point virtual time.
pub const VT_ONE: u128 = 1u128 << VT_FIXED_SHIFT;

/// Tolerance used when comparing virtual-time values for task eligibility.
pub const VCLOCK_EPSILON: u128 = VT_ONE;

/// Base scheduler weight added to a task's priority to obtain a strictly positive weight.
pub const SCHED_WEIGHT_BASE: i32 = 1024;

/// Lifecycle state of a schedulable task.
#[atomic_enum]
#[derive(PartialEq, Eq)]
pub enum TaskState {
    /// Currently executing on a CPU.
    Running,
    /// Ready to run on a runqueue.
    Runnable,
    /// Woken concurrently before deactivation completed.
    Woken,
    /// Stopped by signal or ptrace.
    Stopped,
    /// Blocked waiting for an event.
    Sleeping,
    /// Exited and awaiting reaping/cleanup.
    Finished,
    /// Wants to sleep but its `RunnableTask` is still on the runqueue.
    PendingSleep,
    /// Wants to stop but its `RunnableTask` is still on the runqueue.
    PendingStop,
}

impl Display for TaskState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let state_str = match self {
            TaskState::Running => "R",
            TaskState::Runnable => "R",
            TaskState::Woken => "W",
            TaskState::Stopped => "T",
            TaskState::Sleeping => "S",
            TaskState::Finished => "Z",
            TaskState::PendingSleep => "S",
            TaskState::PendingStop => "T",
        };
        write!(f, "{state_str}")
    }
}

impl TaskState {
    /// Returns `true` if the task has transitioned to [`TaskState::Finished`].
    #[must_use]
    pub fn is_finished(self) -> bool {
        matches!(self, Self::Finished)
    }
}

/// Action the caller must take after [`TaskStateMachine::wake`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WakerAction {
    /// Task moved from `Sleeping`/`Stopped` to `Runnable`; safe to enqueue.
    Enqueue,
    /// Task moved from `Running`/`Runnable`/`Pending*` to `Woken`; sleep prevented.
    PreventedSleep,
    /// No action needed (already `Woken`/`Finished`, or lost CAS to another CPU).
    None,
}

/// Lock-free state machine wrapper around `AtomicTaskState`.
///
/// Only exposes named transition methods so every wake/sleep/stop race preserves
/// the scheduler's lost-wakeup invariants.
pub struct TaskStateMachine(AtomicTaskState);

impl Default for TaskStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl TaskStateMachine {
    /// Creates a new state machine starting in [`TaskState::Runnable`].
    #[must_use]
    pub fn new() -> Self {
        Self(AtomicTaskState::new(TaskState::Runnable))
    }

    /// Reads the current task state with the supplied atomic `ordering`.
    #[must_use]
    pub fn load(&self, ordering: Ordering) -> TaskState {
        self.0.load(ordering)
    }

    /// Marks a runnable task as executing (`Runnable` -> `Running`).
    ///
    /// Preserves concurrent `Woken` and `Finished` transitions from other CPUs.
    pub fn activate(&self) {
        let _ = self.0.compare_exchange(
            TaskState::Runnable,
            TaskState::Running,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    /// Places an executing task back onto a runqueue (`Running` -> `Runnable`).
    ///
    /// Preserves concurrent `Woken` and `Finished` transitions from other CPUs.
    pub fn mark_runnable(&self) {
        let _ = self.0.compare_exchange(
            TaskState::Running,
            TaskState::Runnable,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    /// Finalizes deactivation after dropping `RunnableTask`.
    ///
    /// Transitions `PendingSleep` -> `Sleeping` or `PendingStop` -> `Stopped`.
    /// Returns `true` if deactivated, or `false` if concurrently woken (caller
    /// should re-enqueue).
    #[must_use]
    pub fn finalize_deactivation(&self) -> bool {
        let state = self.0.load(Ordering::Acquire);
        let target = match state {
            TaskState::PendingSleep => TaskState::Sleeping,
            TaskState::PendingStop => TaskState::Stopped,
            _ => return false,
        };

        self.0
            .compare_exchange(state, target, Ordering::Release, Ordering::Acquire)
            .is_ok()
    }

    /// Attempts to initiate sleep (`Running`/`Runnable` -> `PendingSleep`).
    ///
    /// Returns `true` if sleep was initiated (or the task is finished), or
    /// `false` if a concurrent wake cleared `Woken` back to `Running`.
    #[must_use]
    pub fn try_pending_sleep(&self) -> bool {
        let state = self.0.load(Ordering::Acquire);
        match state {
            TaskState::Running | TaskState::Runnable => {
                match self.0.compare_exchange(
                    state,
                    TaskState::PendingSleep,
                    Ordering::Release,
                    Ordering::Acquire,
                ) {
                    Ok(_) => true,
                    Err(TaskState::Woken) => {
                        self.0.store(TaskState::Running, Ordering::Release);
                        false
                    }
                    Err(TaskState::Finished) => true,
                    Err(s) => {
                        unreachable!("Unexpected task state {s:?} during pending_sleep transition")
                    }
                }
            }
            TaskState::Woken => {
                self.0.store(TaskState::Running, Ordering::Release);
                false
            }
            TaskState::Finished => true,
            s => unreachable!("Unexpected task state {s:?} during pending_sleep transition"),
        }
    }

    /// Attempts to initiate a ptrace/signal stop (`Running`/`Runnable` -> `PendingStop`).
    ///
    /// Returns `true` if the stop was initiated (or already stopped/sleeping/finished),
    /// or `false` if a concurrent wake cleared `Woken` back to `Running`.
    #[must_use]
    pub fn try_pending_stop(&self) -> bool {
        let state = self.0.load(Ordering::Acquire);
        match state {
            TaskState::Running | TaskState::Runnable => self
                .0
                .compare_exchange(
                    state,
                    TaskState::PendingStop,
                    Ordering::Release,
                    Ordering::Acquire,
                )
                .is_ok(),
            TaskState::Woken => {
                self.0.store(TaskState::Running, Ordering::Release);
                false
            }
            _ => true,
        }
    }

    /// Wakes the task and returns what action the waker should perform.
    #[must_use]
    pub fn wake(&self) -> WakerAction {
        loop {
            let state = self.0.load(Ordering::Acquire);
            match state {
                TaskState::Sleeping | TaskState::Stopped => {
                    if self
                        .0
                        .compare_exchange(
                            state,
                            TaskState::Runnable,
                            Ordering::Release,
                            Ordering::Relaxed,
                        )
                        .is_ok()
                    {
                        return WakerAction::Enqueue;
                    }
                    return WakerAction::None;
                }
                TaskState::Running
                | TaskState::Runnable
                | TaskState::PendingSleep
                | TaskState::PendingStop => {
                    if self
                        .0
                        .compare_exchange(
                            state,
                            TaskState::Woken,
                            Ordering::Release,
                            Ordering::Relaxed,
                        )
                        .is_ok()
                    {
                        return WakerAction::PreventedSleep;
                    }
                    continue;
                }
                _ => return WakerAction::None,
            }
        }
    }

    /// Marks the task as [`TaskState::Finished`].
    pub fn finish(&self) {
        self.0.store(TaskState::Finished, Ordering::Release);
    }

    /// Returns `true` if the task is finished.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.0.load(Ordering::Acquire).is_finished()
    }
}

/// Converts a real-time delta in nanoseconds and positive scheduler `weight`
/// into 65.63 fixed-point virtual-time units.
///
/// Returns `0` when `weight == 0`. Uses saturating shift to avoid overflow on
/// extreme durations.
#[must_use]
pub const fn virtual_time_delta(delta_nanos: u128, weight: u64) -> u128 {
    if weight == 0 {
        return 0;
    }
    let max_unshifted = u128::MAX >> VT_FIXED_SHIFT;
    let scaled = if delta_nanos > max_unshifted {
        u128::MAX
    } else {
        delta_nanos << VT_FIXED_SHIFT
    };
    scaled / weight as u128
}

/// Hardware-independent 65.63 fixed-point EEVDF virtual clock core.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VClockCore {
    clk: u128,
}

impl VClockCore {
    /// Creates a new virtual clock initialized to zero.
    #[must_use]
    pub const fn new() -> Self {
        Self { clk: 0 }
    }

    /// Returns the current virtual clock timestamp.
    #[must_use]
    pub const fn now(&self) -> u128 {
        self.clk
    }

    /// Returns `true` when a task with eligible virtual time `v_eligible` is
    /// eligible to run under [`VCLOCK_EPSILON`].
    #[must_use]
    pub const fn is_eligible(&self, v_eligible: u128) -> bool {
        v_eligible.saturating_sub(self.clk) <= VCLOCK_EPSILON
    }

    /// Sets the virtual clock directly to `new_clk`.
    pub fn fast_forward(&mut self, new_clk: u128) {
        self.clk = new_clk;
    }

    /// Advances the virtual clock by `delta_nanos` weighted across `weight`.
    pub fn advance_by_delta(&mut self, delta_nanos: u128, weight: u64) {
        if weight > 0 {
            let delta_vt = virtual_time_delta(delta_nanos, weight);
            self.clk = self.clk.saturating_add(delta_vt);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sleep_and_wake_round_trip() {
        let sm = TaskStateMachine::new();
        assert_eq!(sm.load(Ordering::Acquire), TaskState::Runnable);
        sm.activate();
        assert_eq!(sm.load(Ordering::Acquire), TaskState::Running);
        assert!(sm.try_pending_sleep());
        assert_eq!(sm.load(Ordering::Acquire), TaskState::PendingSleep);
        assert!(sm.finalize_deactivation());
        assert_eq!(sm.load(Ordering::Acquire), TaskState::Sleeping);
        assert_eq!(sm.wake(), WakerAction::Enqueue);
        assert_eq!(sm.load(Ordering::Acquire), TaskState::Runnable);
    }

    #[test]
    fn wake_prevents_pending_sleep_and_stop() {
        let sm = TaskStateMachine::new();
        sm.activate();
        assert!(sm.try_pending_sleep());
        assert_eq!(sm.wake(), WakerAction::PreventedSleep);
        assert!(!sm.finalize_deactivation());
        assert!(!sm.try_pending_sleep());
        assert_eq!(sm.load(Ordering::Acquire), TaskState::Running);

        assert!(sm.try_pending_stop());
        assert_eq!(sm.wake(), WakerAction::PreventedSleep);
        assert!(!sm.try_pending_stop());
        assert_eq!(sm.load(Ordering::Acquire), TaskState::Running);
    }

    #[test]
    fn wake_while_already_woken_or_finished_is_noop() {
        let sm = TaskStateMachine::new();
        assert_eq!(sm.wake(), WakerAction::PreventedSleep);
        assert_eq!(sm.wake(), WakerAction::None);
        sm.finish();
        assert!(sm.is_finished());
        assert_eq!(sm.wake(), WakerAction::None);
        assert!(sm.try_pending_sleep());
        assert!(sm.try_pending_stop());
    }

    #[test]
    fn stop_and_wake_transitions() {
        let sm = TaskStateMachine::new();
        sm.activate();
        sm.mark_runnable();
        assert_eq!(sm.load(Ordering::Acquire), TaskState::Runnable);
        assert!(sm.try_pending_stop());
        assert!(sm.finalize_deactivation());
        assert_eq!(sm.load(Ordering::Acquire), TaskState::Stopped);
        assert_eq!(sm.wake(), WakerAction::Enqueue);
        assert_eq!(sm.load(Ordering::Acquire), TaskState::Runnable);
    }

    #[test]
    fn vclock_fixed_point_math_and_eligibility() {
        let mut vc = VClockCore::new();
        assert_eq!(vc.now(), 0);
        assert!(vc.is_eligible(0));
        assert!(vc.is_eligible(VCLOCK_EPSILON));
        assert!(!vc.is_eligible(VCLOCK_EPSILON + 1));

        vc.advance_by_delta(1024, 0);
        assert_eq!(vc.now(), 0);

        vc.advance_by_delta(2048, 1024);
        assert_eq!(vc.now(), 2 * VT_ONE);
        assert!(vc.is_eligible(3 * VT_ONE));
        assert!(!vc.is_eligible(3 * VT_ONE + 1));

        vc.advance_by_delta(u128::MAX, 1);
        assert_eq!(vc.now(), u128::MAX);
        vc.fast_forward(42);
        assert_eq!(vc.now(), 42);
    }

    #[test]
    fn task_state_display_codes() {
        use core::fmt::Write;

        struct Buf {
            bytes: [u8; 4],
            len: usize,
        }
        impl Write for Buf {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let src = s.as_bytes();
                self.bytes[self.len..self.len + src.len()].copy_from_slice(src);
                self.len += src.len();
                Ok(())
            }
        }
        let fmt_state = |s: TaskState| {
            let mut buf = Buf {
                bytes: [0; 4],
                len: 0,
            };
            write!(&mut buf, "{s}").unwrap();
            (buf.bytes, buf.len)
        };
        let check = |s: TaskState, expected: &str| {
            let (bytes, len) = fmt_state(s);
            assert_eq!(&bytes[..len], expected.as_bytes());
        };

        check(TaskState::Running, "R");
        check(TaskState::Runnable, "R");
        check(TaskState::Woken, "W");
        check(TaskState::Stopped, "T");
        check(TaskState::PendingStop, "T");
        check(TaskState::Sleeping, "S");
        check(TaskState::PendingSleep, "S");
        check(TaskState::Finished, "Z");
    }
}
