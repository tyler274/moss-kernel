//! Pure-safe Linux `clone(2)` and `unshare(2)` flag definitions, sharing
//! semantics, and argument validation.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use bitflags::bitflags;

bitflags! {
    /// Linux `clone(2)` / `unshare(2)` creation flags.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct CloneFlags: u32 {
        /// Share virtual memory space.
        const CLONE_VM = 0x100;
        /// Share filesystem info (`cwd`, `root`).
        const CLONE_FS = 0x200;
        /// Share file descriptor table.
        const CLONE_FILES = 0x400;
        /// Share signal handlers.
        const CLONE_SIGHAND = 0x800;
        /// Return a pidfd via `parent_tidptr`.
        const CLONE_PIDFD = 0x1000;
        /// Continue tracing the child.
        const CLONE_PTRACE = 0x2000;
        /// Suspend parent until child calls `execve` or `_exit`.
        const CLONE_VFORK = 0x4000;
        /// Parent of the new task is the caller's parent.
        const CLONE_PARENT = 0x8000;
        /// Place child in the caller's thread group.
        const CLONE_THREAD = 0x10000;
        /// Unshare mount namespace.
        const CLONE_NEWNS = 0x20000;
        /// Share SysV undo values.
        const CLONE_SYSVSEM = 0x40000;
        /// Set thread-local storage descriptor.
        const CLONE_SETTLS = 0x80000;
        /// Write child TID to `parent_tidptr`.
        const CLONE_PARENT_SETTID = 0x100000;
        /// Clear `child_tidptr` on exit and wake futex.
        const CLONE_CHILD_CLEARTID = 0x200000;
        /// Unused historical flag.
        const CLONE_DETACHED = 0x400000;
        /// Prevent tracer from forcing `CLONE_PTRACE`.
        const CLONE_UNTRACED = 0x800000;
        /// Write child TID to `child_tidptr`.
        const CLONE_CHILD_SETTID = 0x0100_0000;
        /// Unshare cgroup namespace.
        const CLONE_NEWCGROUP = 0x0200_0000;
        /// Unshare UTS namespace.
        const CLONE_NEWUTS = 0x0400_0000;
        /// Unshare IPC namespace.
        const CLONE_NEWIPC = 0x0800_0000;
        /// Unshare user namespace.
        const CLONE_NEWUSER = 0x1000_0000;
        /// Unshare PID namespace.
        const CLONE_NEWPID = 0x2000_0000;
        /// Unshare network namespace.
        const CLONE_NEWNET = 0x4000_0000;
        /// Share I/O context.
        const CLONE_IO = 0x8000_0000;
    }
}

/// Bitmask of flags supported by `unshare(2)`.
pub const SUPPORTED_UNSHARE_FLAGS: u32 = CloneFlags::CLONE_FILES.bits()
    | CloneFlags::CLONE_FS.bits()
    | CloneFlags::CLONE_SYSVSEM.bits()
    | CloneFlags::CLONE_NEWNS.bits()
    | CloneFlags::CLONE_NEWCGROUP.bits()
    | CloneFlags::CLONE_NEWUTS.bits()
    | CloneFlags::CLONE_NEWIPC.bits()
    | CloneFlags::CLONE_NEWUSER.bits()
    | CloneFlags::CLONE_NEWPID.bits()
    | CloneFlags::CLONE_NEWNET.bits();

/// Validation error mapped to `EINVAL`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloneError {
    /// Incompatible or unsupported flag combination (`EINVAL`).
    InvalidValue,
}

/// Ptrace tracepoint selected for a `clone(2)` call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloneTraceKind {
    /// `CLONE_THREAD` was set.
    Clone,
    /// Process creation (`fork` / `vfork` / non-thread `clone`).
    Fork,
}

/// Validated `clone(2)` resource-sharing plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClonePlan {
    /// Truncated validated flags.
    pub flags: CloneFlags,
    /// Trace point reported to ptrace.
    pub trace_kind: CloneTraceKind,
}

impl ClonePlan {
    /// Validates raw `clone(2)` flags and TLS validity.
    pub fn validate(raw_flags: u32, tls_is_valid: bool) -> Result<Self, CloneError> {
        let flags = CloneFlags::from_bits_truncate(raw_flags);

        if flags.contains(CloneFlags::CLONE_PIDFD)
            && flags.contains(CloneFlags::CLONE_PARENT_SETTID)
        {
            return Err(CloneError::InvalidValue);
        }

        if flags.contains(CloneFlags::CLONE_SETTLS) && !tls_is_valid {
            return Err(CloneError::InvalidValue);
        }

        if flags.contains(CloneFlags::CLONE_THREAD)
            && !flags.contains(CloneFlags::CLONE_SIGHAND | CloneFlags::CLONE_VM)
        {
            return Err(CloneError::InvalidValue);
        }

        let trace_kind = if flags.contains(CloneFlags::CLONE_THREAD) {
            CloneTraceKind::Clone
        } else {
            CloneTraceKind::Fork
        };

        Ok(Self { flags, trace_kind })
    }

    /// Returns `true` if the child joins the caller's thread group.
    #[must_use]
    pub const fn share_thread_group(self) -> bool {
        self.flags.contains(CloneFlags::CLONE_THREAD)
    }

    /// Returns `true` if the child shares the caller's address space.
    #[must_use]
    pub const fn share_vm(self) -> bool {
        self.flags.contains(CloneFlags::CLONE_VM)
    }

    /// Returns `true` if the child shares the caller's fd table.
    #[must_use]
    pub const fn share_files(self) -> bool {
        self.flags.contains(CloneFlags::CLONE_FILES)
    }

    /// Returns `true` if the child shares `cwd` and `root`.
    #[must_use]
    pub const fn share_fs(self) -> bool {
        self.flags.contains(CloneFlags::CLONE_FS)
    }

    /// Returns `true` if the child shares signal handlers.
    #[must_use]
    pub const fn share_sighand(self) -> bool {
        self.flags.contains(CloneFlags::CLONE_SIGHAND)
    }

    /// Returns `true` if the child inherits the caller's parent.
    #[must_use]
    pub const fn inherit_parent(self) -> bool {
        self.flags.contains(CloneFlags::CLONE_PARENT)
    }

    /// Returns `true` if the parent must suspend until `execve` / exit.
    #[must_use]
    pub const fn is_vfork(self) -> bool {
        self.flags.contains(CloneFlags::CLONE_VFORK)
    }

    /// Returns `true` if `CLONE_SETTLS` was requested.
    #[must_use]
    pub const fn set_tls(self) -> bool {
        self.flags.contains(CloneFlags::CLONE_SETTLS)
    }
}

/// Validates `unshare(2)` flags against [`SUPPORTED_UNSHARE_FLAGS`].
pub fn validate_unshare_flags(raw_flags: u32) -> Result<CloneFlags, CloneError> {
    if (raw_flags & !SUPPORTED_UNSHARE_FLAGS) != 0 {
        return Err(CloneError::InvalidValue);
    }
    Ok(CloneFlags::from_bits_truncate(raw_flags))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clone_plan_validation_and_rules() {
        assert_eq!(
            ClonePlan::validate(
                (CloneFlags::CLONE_PIDFD | CloneFlags::CLONE_PARENT_SETTID).bits(),
                true
            ),
            Err(CloneError::InvalidValue)
        );
        assert_eq!(
            ClonePlan::validate(CloneFlags::CLONE_SETTLS.bits(), false),
            Err(CloneError::InvalidValue)
        );
        assert_eq!(
            ClonePlan::validate(CloneFlags::CLONE_THREAD.bits(), true),
            Err(CloneError::InvalidValue)
        );
        assert_eq!(
            ClonePlan::validate(
                (CloneFlags::CLONE_THREAD | CloneFlags::CLONE_VM).bits(),
                true
            ),
            Err(CloneError::InvalidValue)
        );

        let plan = ClonePlan::validate(
            (CloneFlags::CLONE_THREAD
                | CloneFlags::CLONE_VM
                | CloneFlags::CLONE_SIGHAND
                | CloneFlags::CLONE_FILES
                | CloneFlags::CLONE_SETTLS)
                .bits(),
            true,
        )
        .unwrap();
        assert_eq!(plan.trace_kind, CloneTraceKind::Clone);
        assert!(plan.share_thread_group());
        assert!(plan.share_vm());
        assert!(plan.share_files());
        assert!(plan.share_sighand());
        assert!(plan.set_tls());
        assert!(!plan.is_vfork());
    }

    #[test]
    fn unshare_flag_gate() {
        let f = validate_unshare_flags(
            (CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWUTS | CloneFlags::CLONE_NEWNS).bits(),
        )
        .unwrap();
        assert!(f.contains(CloneFlags::CLONE_NEWUSER));
        assert_eq!(
            validate_unshare_flags(CloneFlags::CLONE_VM.bits()),
            Err(CloneError::InvalidValue)
        );
    }
}
