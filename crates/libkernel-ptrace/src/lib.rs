//! Pure-safe Linux `ptrace` constants, options, request decoder, and trap
//! state machine parameterized over architecture register sets, signal ids,
//! and wakers.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// `PTRACE_EVENT_FORK` stop code.
pub const PTRACE_EVENT_FORK: usize = 1;
/// `PTRACE_EVENT_VFORK` stop code.
pub const PTRACE_EVENT_VFORK: usize = 2;
/// `PTRACE_EVENT_CLONE` stop code.
pub const PTRACE_EVENT_CLONE: usize = 3;
/// `PTRACE_EVENT_EXEC` stop code.
pub const PTRACE_EVENT_EXEC: usize = 4;
/// `PTRACE_EVENT_VFORK_DONE` stop code.
pub const PTRACE_EVENT_VFORK_DONE: usize = 5;
/// `PTRACE_EVENT_EXIT` stop code.
pub const PTRACE_EVENT_EXIT: usize = 6;
/// `PTRACE_EVENT_SECCOMP` stop code.
pub const PTRACE_EVENT_SECCOMP: usize = 7;
/// `PTRACE_EVENT_STOP` stop code.
pub const PTRACE_EVENT_STOP: usize = 128;

bitflags::bitflags! {
    /// Linux `PTRACE_O_*` option flags.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct PTraceOptions: usize {
        /// Set bit `0x80` in signal number for syscall-stop traps.
        const PTRACE_O_TRACESYSGOOD    = 1;
        /// Stop on `fork(2)`.
        const PTRACE_O_TRACEFORK       = 1 << PTRACE_EVENT_FORK;
        /// Stop on `vfork(2)`.
        const PTRACE_O_TRACEVFORK      = 1 << PTRACE_EVENT_VFORK;
        /// Stop on `clone(2)`.
        const PTRACE_O_TRACECLONE      = 1 << PTRACE_EVENT_CLONE;
        /// Stop on `execve(2)`.
        const PTRACE_O_TRACEEXEC       = 1 << PTRACE_EVENT_EXEC;
        /// Stop when `vfork(2)` finishes.
        const PTRACE_O_TRACEVFORK_DONE = 1 << PTRACE_EVENT_VFORK_DONE;
        /// Stop on task exit.
        const PTRACE_O_TRACEEXIT       = 1 << PTRACE_EVENT_EXIT;
        /// Stop on seccomp trace event.
        const PTRACE_O_TRACESECCOMP    = 1 << PTRACE_EVENT_SECCOMP;
        /// Deliver `SIGKILL` to tracee if tracer exits.
        const PTRACE_O_EXITKILL        = 1 << 20;
        /// Suspend seccomp filters while tracing.
        const PTRACE_O_SUSPEND_SECCOMP = 1 << 21;
    }

    /// Active breakpoint bitmask tracked on a tracee.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct TracePoint: u32 {
        /// Stop on syscall entry.
        const SyscallEntry = 0x01;
        /// Stop on syscall exit.
        const SyscallExit  = 0x02;
        /// Stop after `execve(2)`.
        const Exec         = 0x08;
        /// Stop on `clone(2)`.
        const Clone        = 0x10;
        /// Stop on task exit.
        const Exit         = 0x20;
        /// Stop on `fork(2)`.
        const Fork         = 0x40;
    }
}

/// Decoded `ptrace(2)` request code.
#[repr(i32)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PtraceOperation {
    /// `PTRACE_TRACEME`.
    TraceMe = 0,
    /// `PTRACE_PEEKTEXT`.
    PeekText = 1,
    /// `PTRACE_PEEKDATA`.
    PeekData = 2,
    /// `PTRACE_CONT`.
    Cont = 7,
    /// `PTRACE_ATTACH`.
    Attach = 16,
    /// `PTRACE_DETACH`.
    Detach = 17,
    /// `PTRACE_SYSCALL`.
    Syscall = 24,
    /// `PTRACE_SETOPTIONS`.
    SetOptions = 0x4200,
    /// `PTRACE_GETREGSET`.
    GetRegSet = 0x4204,
    /// `PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG`.
    SetSyscallUserDispatchConfig = libkernel_security::sud::PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG,
    /// `PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG`.
    GetSyscallUserDispatchConfig = libkernel_security::sud::PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG,
}

impl PtraceOperation {
    /// Decodes a raw `ptrace(2)` request number.
    #[must_use]
    pub const fn from_raw(value: i32) -> Option<Self> {
        match value {
            0 => Some(Self::TraceMe),
            1 => Some(Self::PeekText),
            2 => Some(Self::PeekData),
            7 => Some(Self::Cont),
            16 => Some(Self::Attach),
            17 => Some(Self::Detach),
            24 => Some(Self::Syscall),
            0x4200 => Some(Self::SetOptions),
            0x4204 => Some(Self::GetRegSet),
            libkernel_security::sud::PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG => {
                Some(Self::SetSyscallUserDispatchConfig)
            }
            libkernel_security::sud::PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG => {
                Some(Self::GetSyscallUserDispatchConfig)
            }
            _ => None,
        }
    }
}

/// Computes the extra `wait(2)` status mask bits for a ptrace trap.
#[must_use]
pub const fn trace_point_status_mask(hit_point: TracePoint, sysgood: bool) -> i32 {
    if hit_point.contains(TracePoint::SyscallEntry) || hit_point.contains(TracePoint::SyscallExit) {
        if sysgood { 0x80 } else { 0 }
    } else if hit_point.contains(TracePoint::Exec) {
        (PTRACE_EVENT_EXEC as i32) << 8
    } else if hit_point.contains(TracePoint::Clone) {
        (PTRACE_EVENT_CLONE as i32) << 8
    } else if hit_point.contains(TracePoint::Exit) {
        (PTRACE_EVENT_EXIT as i32) << 8
    } else if hit_point.contains(TracePoint::Fork) {
        (PTRACE_EVENT_FORK as i32) << 8
    } else {
        0
    }
}

/// Computes the `wait(2)` status mask bits for a signal trap.
#[must_use]
pub const fn signal_trap_status_mask(is_stopping: bool) -> i32 {
    if is_stopping {
        (PTRACE_EVENT_STOP as i32) << 8
    } else {
        0
    }
}

/// Current execution/stop state of a traced task.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PTraceStopState<R, S> {
    /// Tracee is running until it hits an armed [`TracePoint`] or signal.
    Running,
    /// Tracee stopped at a kernel trace point.
    TracePointHit {
        /// Saved general-purpose register snapshot.
        reg_set: R,
        /// Triggering trace point.
        hit_point: TracePoint,
    },
    /// Tracee stopped awaiting tracer approval for a signal.
    SignalTrap {
        /// Saved general-purpose register snapshot.
        reg_set: R,
        /// Pending signal identifier.
        signal: S,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operation_decoding_and_status_masks() {
        assert_eq!(PtraceOperation::from_raw(0), Some(PtraceOperation::TraceMe));
        assert_eq!(PtraceOperation::from_raw(16), Some(PtraceOperation::Attach));
        assert_eq!(
            PtraceOperation::from_raw(24),
            Some(PtraceOperation::Syscall)
        );
        assert_eq!(
            PtraceOperation::from_raw(0x4200),
            Some(PtraceOperation::SetOptions)
        );
        assert_eq!(
            PtraceOperation::from_raw(0x4204),
            Some(PtraceOperation::GetRegSet)
        );
        assert_eq!(PtraceOperation::from_raw(9999), None);

        assert_eq!(trace_point_status_mask(TracePoint::SyscallEntry, false), 0);
        assert_eq!(
            trace_point_status_mask(TracePoint::SyscallEntry, true),
            0x80
        );
        assert_eq!(trace_point_status_mask(TracePoint::SyscallExit, true), 0x80);
        assert_eq!(
            trace_point_status_mask(TracePoint::Exec, true),
            (PTRACE_EVENT_EXEC as i32) << 8
        );
        assert_eq!(
            trace_point_status_mask(TracePoint::Fork, false),
            (PTRACE_EVENT_FORK as i32) << 8
        );
        assert_eq!(signal_trap_status_mask(false), 0);
        assert_eq!(
            signal_trap_status_mask(true),
            (PTRACE_EVENT_STOP as i32) << 8
        );
    }

    #[test]
    fn options_and_trace_point_bitflags() {
        let opts = PTraceOptions::PTRACE_O_TRACESYSGOOD | PTraceOptions::PTRACE_O_TRACEEXEC;
        assert!(opts.contains(PTraceOptions::PTRACE_O_TRACESYSGOOD));
        assert!(!opts.contains(PTraceOptions::PTRACE_O_EXITKILL));
        let st: PTraceStopState<u64, u32> = PTraceStopState::TracePointHit {
            reg_set: 0xDEAD,
            hit_point: TracePoint::Clone,
        };
        assert!(matches!(
            st,
            PTraceStopState::TracePointHit {
                reg_set: 0xDEAD,
                ..
            }
        ));
    }
}
