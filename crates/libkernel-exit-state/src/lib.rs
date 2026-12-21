//! Pure-safe process and thread-group exit transition decisions.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Action taken when a thread calls `exit_group(2)`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupExitDecision {
    /// Transition the group to exiting and perform group teardown.
    BeginTeardown,
    /// Another thread already started teardown; only finish this thread.
    FinishThreadOnly,
}

/// Action taken when a single thread calls `exit(2)`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreadExitDecision {
    /// Last live thread: escalate to `exit_group` teardown.
    EscalateToGroupExit,
    /// Peer threads remain: detach and finish only this thread.
    FinishSingleThread,
}

/// Decides whether `exit_group` performs teardown or yields to an in-flight exit.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        ret == if is_running {
            GroupExitDecision::BeginTeardown
        } else {
            GroupExitDecision::FinishThreadOnly
        }
))]
#[must_use]
pub const fn decide_group_exit(is_running: bool) -> GroupExitDecision {
    if is_running {
        GroupExitDecision::BeginTeardown
    } else {
        GroupExitDecision::FinishThreadOnly
    }
}

/// Decides whether a departing thread must escalate to `do_exit_group`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        ret == if live_tasks <= 1 {
            ThreadExitDecision::EscalateToGroupExit
        } else {
            ThreadExitDecision::FinishSingleThread
        }
))]
#[must_use]
pub const fn decide_thread_exit(live_tasks: usize) -> ThreadExitDecision {
    if live_tasks <= 1 {
        ThreadExitDecision::EscalateToGroupExit
    } else {
        ThreadExitDecision::FinishSingleThread
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_exit_starts_teardown_only_when_running() {
        assert_eq!(decide_group_exit(true), GroupExitDecision::BeginTeardown);
        assert_eq!(
            decide_group_exit(false),
            GroupExitDecision::FinishThreadOnly
        );
    }

    #[test]
    fn thread_exit_escalates_for_zero_or_one_live_task() {
        assert_eq!(
            decide_thread_exit(0),
            ThreadExitDecision::EscalateToGroupExit
        );
        assert_eq!(
            decide_thread_exit(1),
            ThreadExitDecision::EscalateToGroupExit
        );
        assert_eq!(
            decide_thread_exit(2),
            ThreadExitDecision::FinishSingleThread
        );
        assert_eq!(
            decide_thread_exit(usize::MAX),
            ThreadExitDecision::FinishSingleThread
        );
    }

    #[test]
    fn exit_decisions_are_total() {
        let g = decide_group_exit(true);
        assert_ne!(g, decide_group_exit(false));
    }

    #[test]
    fn thread_exit_boundary_at_two() {
        assert_ne!(decide_thread_exit(1), decide_thread_exit(2));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_exit_decisions_exact() {
        let running: bool = kani::any();
        assert_eq!(
            decide_group_exit(running) == GroupExitDecision::BeginTeardown,
            running
        );
        let live: usize = kani::any();
        assert_eq!(
            decide_thread_exit(live) == ThreadExitDecision::EscalateToGroupExit,
            live <= 1
        );
    }
}
