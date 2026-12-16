//! Linux `ptrace_may_access` and `INTEGRITY` partition-confinement checks.

use crate::SecurityError;

/// Linux `PR_GET_DUMPABLE` / `PR_SET_DUMPABLE` state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DumpableState {
    /// `SUID_DUMP_DISABLE` (`0`): non-dumpable (`PR_SET_DUMPABLE=0`).
    NotDumpable = 0,
    /// `SUID_DUMP_USER` (`1`): normal dumpable process.
    User = 1,
    /// `SUID_DUMP_ROOT` (`2`): suidsafe (privileged-only).
    Suidsafe = 2,
}

impl DumpableState {
    /// Decodes a raw `u32` dumpable flag.
    #[inline]
    pub const fn from_raw(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::NotDumpable),
            1 => Some(Self::User),
            2 => Some(Self::Suidsafe),
            _ => None,
        }
    }
}

/// Requested `ptrace` / `process_vm_*` access mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PtraceMode {
    /// `PTRACE_MODE_READ`: inspect proc/memory state.
    Read,
    /// `PTRACE_MODE_ATTACH`: attach/modify target state.
    Attach,
}

/// Credential & partition snapshot used for access-control evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CredSnapshot {
    /// Real UID.
    pub uid: u32,
    /// Effective UID.
    pub euid: u32,
    /// Saved set-UID.
    pub suid: u32,
    /// Real GID.
    pub gid: u32,
    /// Effective GID.
    pub egid: u32,
    /// Saved set-GID.
    pub sgid: u32,
    /// Whether caller holds `CAP_SYS_PTRACE`.
    pub cap_sys_ptrace: bool,
    /// `INTEGRITY` partition identifier (`0` = root partition).
    pub partition_id: u32,
}

impl CredSnapshot {
    /// Builds an unprivileged credential snapshot with matching real/effective/saved IDs.
    #[inline]
    pub const fn unprivileged(uid: u32, gid: u32, partition_id: u32) -> Self {
        Self {
            uid,
            euid: uid,
            suid: uid,
            gid,
            egid: gid,
            sgid: gid,
            cap_sys_ptrace: false,
            partition_id,
        }
    }
}

/// Evaluates whether `caller` may inspect or attach to `target` (`ptrace` /
/// `process_vm_readv` / `process_vm_writev`).
///
/// Fails closed with [`SecurityError::Eperm`] when:
/// - `caller` and `target` are in different `INTEGRITY` partitions without `CAP_SYS_PTRACE`;
/// - `target_dumpable != DumpableState::User` (e.g. `PR_SET_DUMPABLE=0`) without `CAP_SYS_PTRACE`;
/// - caller's real UID/GID do not match target's real/effective/saved UID/GID without `CAP_SYS_PTRACE`.
#[inline]
pub const fn can_ptrace_or_vm_access(
    caller: &CredSnapshot,
    target: &CredSnapshot,
    target_dumpable: DumpableState,
    _mode: PtraceMode,
) -> Result<(), SecurityError> {
    if caller.cap_sys_ptrace {
        return Ok(());
    }
    if caller.partition_id != target.partition_id {
        return Err(SecurityError::Eperm);
    }
    if !matches!(target_dumpable, DumpableState::User) {
        return Err(SecurityError::Eperm);
    }
    let uid_ok = caller.uid == target.uid && caller.uid == target.euid && caller.uid == target.suid;
    let gid_ok = caller.gid == target.gid && caller.gid == target.egid && caller.gid == target.sgid;
    if uid_ok && gid_ok {
        Ok(())
    } else {
        Err(SecurityError::Eperm)
    }
}
