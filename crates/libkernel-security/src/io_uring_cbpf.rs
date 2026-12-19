//! Pure-safe `#![no_std]` `io_uring` cBPF SQE opcode filter (Linux 7.0 parity)
//! and `binfmt_misc` BPF dispatch policy model (Linux 7.3 parity)
//! (`DAB-468` / `M7.12e`).
//!
//! - [`IoUringOpcodePolicy`] reuses [`crate::seccomp::SeccompAction`] and
//!   [`crate::seccomp::ValidatedSeccompProgram`] to enforce monotone,
//!   fail-closed filtering of `io_uring` submission queue entry (SQE) opcodes.
//!   Unknown or out-of-range opcodes never evaluate to `Allow` or `Log`.
//! - [`BinfmtPolicy`] matches executable header magic/mask/offset and filename
//!   extension rules to dynamic interpreter targets (`NixOS` relocatable loader,
//!   `Wine`/`Proton`, `FEX`, `Rosetta`, or custom target IDs), enforces the
//!   allowed-target bitmask, and rejects recursive interpreter loops exceeding
//!   [`MAX_BINFMT_DEPTH`] with [`BinfmtError::DepthExceeded`].

use crate::seccomp::{SeccompAction, SeccompData, ValidatedSeccompProgram};

/// `IORING_OP_NOP`.
pub const IORING_OP_NOP: u8 = 0;
/// `IORING_OP_READV`.
pub const IORING_OP_READV: u8 = 1;
/// `IORING_OP_WRITEV`.
pub const IORING_OP_WRITEV: u8 = 2;
/// `IORING_OP_FSYNC`.
pub const IORING_OP_FSYNC: u8 = 3;
/// `IORING_OP_READ_FIXED`.
pub const IORING_OP_READ_FIXED: u8 = 4;
/// `IORING_OP_WRITE_FIXED`.
pub const IORING_OP_WRITE_FIXED: u8 = 5;
/// `IORING_OP_POLL_ADD`.
pub const IORING_OP_POLL_ADD: u8 = 6;
/// `IORING_OP_POLL_REMOVE`.
pub const IORING_OP_POLL_REMOVE: u8 = 7;
/// `IORING_OP_SYNC_FILE_RANGE`.
pub const IORING_OP_SYNC_FILE_RANGE: u8 = 8;
/// `IORING_OP_SENDMSG`.
pub const IORING_OP_SENDMSG: u8 = 9;
/// `IORING_OP_RECVMSG`.
pub const IORING_OP_RECVMSG: u8 = 10;
/// `IORING_OP_TIMEOUT`.
pub const IORING_OP_TIMEOUT: u8 = 11;
/// `IORING_OP_TIMEOUT_REMOVE`.
pub const IORING_OP_TIMEOUT_REMOVE: u8 = 12;
/// `IORING_OP_ACCEPT`.
pub const IORING_OP_ACCEPT: u8 = 13;
/// `IORING_OP_ASYNC_CANCEL`.
pub const IORING_OP_ASYNC_CANCEL: u8 = 14;
/// `IORING_OP_LINK_TIMEOUT`.
pub const IORING_OP_LINK_TIMEOUT: u8 = 15;
/// `IORING_OP_CONNECT`.
pub const IORING_OP_CONNECT: u8 = 16;
/// `IORING_OP_FALLOCATE`.
pub const IORING_OP_FALLOCATE: u8 = 17;
/// `IORING_OP_OPENAT`.
pub const IORING_OP_OPENAT: u8 = 18;
/// `IORING_OP_CLOSE`.
pub const IORING_OP_CLOSE: u8 = 19;
/// `IORING_OP_FILES_UPDATE`.
pub const IORING_OP_FILES_UPDATE: u8 = 20;
/// `IORING_OP_STATX`.
pub const IORING_OP_STATX: u8 = 21;
/// `IORING_OP_READ`.
pub const IORING_OP_READ: u8 = 22;
/// `IORING_OP_WRITE`.
pub const IORING_OP_WRITE: u8 = 23;
/// `IORING_OP_FADVISE`.
pub const IORING_OP_FADVISE: u8 = 24;
/// `IORING_OP_MADVISE`.
pub const IORING_OP_MADVISE: u8 = 25;
/// `IORING_OP_SEND`.
pub const IORING_OP_SEND: u8 = 26;
/// `IORING_OP_RECV`.
pub const IORING_OP_RECV: u8 = 27;
/// `IORING_OP_OPENAT2`.
pub const IORING_OP_OPENAT2: u8 = 28;
/// `IORING_OP_EPOLL_CTL`.
pub const IORING_OP_EPOLL_CTL: u8 = 29;
/// `IORING_OP_SPLICE`.
pub const IORING_OP_SPLICE: u8 = 30;
/// `IORING_OP_PROVIDE_BUFFERS`.
pub const IORING_OP_PROVIDE_BUFFERS: u8 = 31;
/// `IORING_OP_REMOVE_BUFFERS`.
pub const IORING_OP_REMOVE_BUFFERS: u8 = 32;
/// `IORING_OP_TEE`.
pub const IORING_OP_TEE: u8 = 33;
/// `IORING_OP_SHUTDOWN`.
pub const IORING_OP_SHUTDOWN: u8 = 34;
/// `IORING_OP_RENAMEAT`.
pub const IORING_OP_RENAMEAT: u8 = 35;
/// `IORING_OP_UNLINKAT`.
pub const IORING_OP_UNLINKAT: u8 = 36;
/// `IORING_OP_MKDIRAT`.
pub const IORING_OP_MKDIRAT: u8 = 37;
/// `IORING_OP_SYMLINKAT`.
pub const IORING_OP_SYMLINKAT: u8 = 38;
/// `IORING_OP_LINKAT`.
pub const IORING_OP_LINKAT: u8 = 39;
/// `IORING_OP_MSG_RING`.
pub const IORING_OP_MSG_RING: u8 = 40;
/// `IORING_OP_FSETXATTR`.
pub const IORING_OP_FSETXATTR: u8 = 41;
/// `IORING_OP_SETXATTR`.
pub const IORING_OP_SETXATTR: u8 = 42;
/// `IORING_OP_FGETXATTR`.
pub const IORING_OP_FGETXATTR: u8 = 43;
/// `IORING_OP_GETXATTR`.
pub const IORING_OP_GETXATTR: u8 = 44;
/// `IORING_OP_SOCKET`.
pub const IORING_OP_SOCKET: u8 = 45;
/// `IORING_OP_URING_CMD`.
pub const IORING_OP_URING_CMD: u8 = 46;
/// `IORING_OP_SEND_ZC`.
pub const IORING_OP_SEND_ZC: u8 = 47;
/// `IORING_OP_SENDMSG_ZC`.
pub const IORING_OP_SENDMSG_ZC: u8 = 48;
/// `IORING_OP_READ_MULTISHOT`.
pub const IORING_OP_READ_MULTISHOT: u8 = 49;
/// `IORING_OP_WAITID`.
pub const IORING_OP_WAITID: u8 = 50;
/// `IORING_OP_FUTEX_WAIT`.
pub const IORING_OP_FUTEX_WAIT: u8 = 51;
/// `IORING_OP_FUTEX_WAKE`.
pub const IORING_OP_FUTEX_WAKE: u8 = 52;
/// `IORING_OP_FUTEX_WAITV`.
pub const IORING_OP_FUTEX_WAITV: u8 = 53;
/// `IORING_OP_FIXED_FD_INSTALL`.
pub const IORING_OP_FIXED_FD_INSTALL: u8 = 54;
/// `IORING_OP_FTRUNCATE`.
pub const IORING_OP_FTRUNCATE: u8 = 55;
/// `IORING_OP_BIND`.
pub const IORING_OP_BIND: u8 = 56;
/// `IORING_OP_LISTEN`.
pub const IORING_OP_LISTEN: u8 = 57;
/// `IORING_OP_RECV_ZC`.
pub const IORING_OP_RECV_ZC: u8 = 58;
/// `IORING_OP_EPOLL_WAIT`.
pub const IORING_OP_EPOLL_WAIT: u8 = 59;
/// `IORING_OP_READV_FIXED`.
pub const IORING_OP_READV_FIXED: u8 = 60;
/// `IORING_OP_WRITEV_FIXED`.
pub const IORING_OP_WRITEV_FIXED: u8 = 61;
/// `IORING_OP_PIPE`.
pub const IORING_OP_PIPE: u8 = 62;
/// Exclusive upper bound of recognized `io_uring` SQE opcodes (`0..IORING_OP_LAST`).
pub const IORING_OP_LAST: u8 = 63;
/// Bitmask covering all recognized `io_uring` opcodes (`0..63`).
pub const IORING_KNOWN_OP_MASK: u64 = (1u64 << IORING_OP_LAST) - 1;

/// Recognized `io_uring` SQE opcodes modeled by the cBPF filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IoUringOp {
    /// No-op SQE.
    Nop = IORING_OP_NOP,
    /// Vectored read.
    Readv = IORING_OP_READV,
    /// Vectored write.
    Writev = IORING_OP_WRITEV,
    /// File sync.
    Fsync = IORING_OP_FSYNC,
    /// Registered-buffer read.
    ReadFixed = IORING_OP_READ_FIXED,
    /// Registered-buffer write.
    WriteFixed = IORING_OP_WRITE_FIXED,
    /// Add poll interest.
    PollAdd = IORING_OP_POLL_ADD,
    /// Remove poll interest.
    PollRemove = IORING_OP_POLL_REMOVE,
    /// Sync file byte range.
    SyncFileRange = IORING_OP_SYNC_FILE_RANGE,
    /// Send socket message.
    SendMsg = IORING_OP_SENDMSG,
    /// Receive socket message.
    RecvMsg = IORING_OP_RECVMSG,
    /// Timeout SQE.
    Timeout = IORING_OP_TIMEOUT,
    /// Cancel/update timeout.
    TimeoutRemove = IORING_OP_TIMEOUT_REMOVE,
    /// Accept socket connection.
    Accept = IORING_OP_ACCEPT,
    /// Cancel in-flight request.
    AsyncCancel = IORING_OP_ASYNC_CANCEL,
    /// Timeout linked to previous SQE.
    LinkTimeout = IORING_OP_LINK_TIMEOUT,
    /// Connect socket.
    Connect = IORING_OP_CONNECT,
    /// Allocate file space.
    Fallocate = IORING_OP_FALLOCATE,
    /// Open file relative to dirfd.
    Openat = IORING_OP_OPENAT,
    /// Close file descriptor.
    Close = IORING_OP_CLOSE,
    /// Update registered file table.
    FilesUpdate = IORING_OP_FILES_UPDATE,
    /// Extended stat query.
    Statx = IORING_OP_STATX,
    /// Non-vectored read.
    Read = IORING_OP_READ,
    /// Non-vectored write.
    Write = IORING_OP_WRITE,
    /// File access advice.
    Fadvise = IORING_OP_FADVISE,
    /// Memory access advice.
    Madvise = IORING_OP_MADVISE,
    /// Send bytes on socket.
    Send = IORING_OP_SEND,
    /// Receive bytes on socket.
    Recv = IORING_OP_RECV,
    /// Open file with `open_how`.
    Openat2 = IORING_OP_OPENAT2,
    /// Modify epoll interest list.
    EpollCtl = IORING_OP_EPOLL_CTL,
    /// Splice data between descriptors.
    Splice = IORING_OP_SPLICE,
    /// Provide registered buffers.
    ProvideBuffers = IORING_OP_PROVIDE_BUFFERS,
    /// Remove registered buffers.
    RemoveBuffers = IORING_OP_REMOVE_BUFFERS,
    /// Duplicate pipe data.
    Tee = IORING_OP_TEE,
    /// Shut down socket half.
    Shutdown = IORING_OP_SHUTDOWN,
    /// Rename file relative to dirfds.
    Renameat = IORING_OP_RENAMEAT,
    /// Unlink file relative to dirfd.
    Unlinkat = IORING_OP_UNLINKAT,
    /// Create directory relative to dirfd.
    Mkdirat = IORING_OP_MKDIRAT,
    /// Create symbolic link relative to dirfd.
    Symlinkat = IORING_OP_SYMLINKAT,
    /// Create hard link relative to dirfds.
    Linkat = IORING_OP_LINKAT,
    /// Pass message across rings.
    MsgRing = IORING_OP_MSG_RING,
    /// Set extended attribute on fd.
    Fsetxattr = IORING_OP_FSETXATTR,
    /// Set extended attribute by path.
    Setxattr = IORING_OP_SETXATTR,
    /// Get extended attribute on fd.
    Fgetxattr = IORING_OP_FGETXATTR,
    /// Get extended attribute by path.
    Getxattr = IORING_OP_GETXATTR,
    /// Create socket.
    Socket = IORING_OP_SOCKET,
    /// Driver/device passthrough command.
    UringCmd = IORING_OP_URING_CMD,
    /// Zero-copy send.
    SendZc = IORING_OP_SEND_ZC,
    /// Zero-copy sendmsg.
    SendMsgZc = IORING_OP_SENDMSG_ZC,
    /// Multishot read.
    ReadMultishot = IORING_OP_READ_MULTISHOT,
    /// Wait for child state change.
    Waitid = IORING_OP_WAITID,
    /// Futex wait.
    FutexWait = IORING_OP_FUTEX_WAIT,
    /// Futex wake.
    FutexWake = IORING_OP_FUTEX_WAKE,
    /// Vectored futex wait.
    FutexWaitv = IORING_OP_FUTEX_WAITV,
    /// Install fixed descriptor into fd table.
    FixedFdInstall = IORING_OP_FIXED_FD_INSTALL,
    /// Truncate file by descriptor.
    Ftruncate = IORING_OP_FTRUNCATE,
    /// Bind socket address.
    Bind = IORING_OP_BIND,
    /// Listen on socket.
    Listen = IORING_OP_LISTEN,
    /// Zero-copy receive.
    RecvZc = IORING_OP_RECV_ZC,
    /// Wait on epoll descriptor.
    EpollWait = IORING_OP_EPOLL_WAIT,
    /// Vectored read into fixed buffers.
    ReadvFixed = IORING_OP_READV_FIXED,
    /// Vectored write from fixed buffers.
    WritevFixed = IORING_OP_WRITEV_FIXED,
    /// Create pipe pair.
    Pipe = IORING_OP_PIPE,
}

impl IoUringOp {
    /// Parses a raw SQE opcode byte into a known [`IoUringOp`].
    #[inline]
    pub const fn from_u8(op: u8) -> Option<Self> {
        Some(match op {
            IORING_OP_NOP => Self::Nop,
            IORING_OP_READV => Self::Readv,
            IORING_OP_WRITEV => Self::Writev,
            IORING_OP_FSYNC => Self::Fsync,
            IORING_OP_READ_FIXED => Self::ReadFixed,
            IORING_OP_WRITE_FIXED => Self::WriteFixed,
            IORING_OP_POLL_ADD => Self::PollAdd,
            IORING_OP_POLL_REMOVE => Self::PollRemove,
            IORING_OP_SYNC_FILE_RANGE => Self::SyncFileRange,
            IORING_OP_SENDMSG => Self::SendMsg,
            IORING_OP_RECVMSG => Self::RecvMsg,
            IORING_OP_TIMEOUT => Self::Timeout,
            IORING_OP_TIMEOUT_REMOVE => Self::TimeoutRemove,
            IORING_OP_ACCEPT => Self::Accept,
            IORING_OP_ASYNC_CANCEL => Self::AsyncCancel,
            IORING_OP_LINK_TIMEOUT => Self::LinkTimeout,
            IORING_OP_CONNECT => Self::Connect,
            IORING_OP_FALLOCATE => Self::Fallocate,
            IORING_OP_OPENAT => Self::Openat,
            IORING_OP_CLOSE => Self::Close,
            IORING_OP_FILES_UPDATE => Self::FilesUpdate,
            IORING_OP_STATX => Self::Statx,
            IORING_OP_READ => Self::Read,
            IORING_OP_WRITE => Self::Write,
            IORING_OP_FADVISE => Self::Fadvise,
            IORING_OP_MADVISE => Self::Madvise,
            IORING_OP_SEND => Self::Send,
            IORING_OP_RECV => Self::Recv,
            IORING_OP_OPENAT2 => Self::Openat2,
            IORING_OP_EPOLL_CTL => Self::EpollCtl,
            IORING_OP_SPLICE => Self::Splice,
            IORING_OP_PROVIDE_BUFFERS => Self::ProvideBuffers,
            IORING_OP_REMOVE_BUFFERS => Self::RemoveBuffers,
            IORING_OP_TEE => Self::Tee,
            IORING_OP_SHUTDOWN => Self::Shutdown,
            IORING_OP_RENAMEAT => Self::Renameat,
            IORING_OP_UNLINKAT => Self::Unlinkat,
            IORING_OP_MKDIRAT => Self::Mkdirat,
            IORING_OP_SYMLINKAT => Self::Symlinkat,
            IORING_OP_LINKAT => Self::Linkat,
            IORING_OP_MSG_RING => Self::MsgRing,
            IORING_OP_FSETXATTR => Self::Fsetxattr,
            IORING_OP_SETXATTR => Self::Setxattr,
            IORING_OP_FGETXATTR => Self::Fgetxattr,
            IORING_OP_GETXATTR => Self::Getxattr,
            IORING_OP_SOCKET => Self::Socket,
            IORING_OP_URING_CMD => Self::UringCmd,
            IORING_OP_SEND_ZC => Self::SendZc,
            IORING_OP_SENDMSG_ZC => Self::SendMsgZc,
            IORING_OP_READ_MULTISHOT => Self::ReadMultishot,
            IORING_OP_WAITID => Self::Waitid,
            IORING_OP_FUTEX_WAIT => Self::FutexWait,
            IORING_OP_FUTEX_WAKE => Self::FutexWake,
            IORING_OP_FUTEX_WAITV => Self::FutexWaitv,
            IORING_OP_FIXED_FD_INSTALL => Self::FixedFdInstall,
            IORING_OP_FTRUNCATE => Self::Ftruncate,
            IORING_OP_BIND => Self::Bind,
            IORING_OP_LISTEN => Self::Listen,
            IORING_OP_RECV_ZC => Self::RecvZc,
            IORING_OP_EPOLL_WAIT => Self::EpollWait,
            IORING_OP_READV_FIXED => Self::ReadvFixed,
            IORING_OP_WRITEV_FIXED => Self::WritevFixed,
            IORING_OP_PIPE => Self::Pipe,
            _ => return None,
        })
    }

    /// Returns the raw UAPI opcode byte.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns the single-bit mask representing this opcode.
    #[inline]
    pub const fn bit(self) -> u64 {
        1u64 << (self as u8)
    }
}

/// Extracted `io_uring` SQE fields presented to cBPF opcode filters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoUringSqeInfo {
    /// Raw SQE opcode byte (`IORING_OP_*`).
    pub opcode: u8,
    /// SQE flags (`IOSQE_*`).
    pub flags: u8,
    /// Target file descriptor (or `-1` / fixed index).
    pub fd: i32,
    /// `AUDIT_ARCH_*` architecture identifier.
    pub arch: u32,
    /// Buffer length or count field from SQE.
    pub len: u32,
    /// Operation-specific flags (`rw_flags`, `open_flags`, etc.).
    pub rw_flags: u32,
}

impl IoUringSqeInfo {
    /// Encodes this SQE into [`SeccompData`] (`nr = opcode`) for evaluation by
    /// existing cBPF [`ValidatedSeccompProgram`] filters.
    #[inline]
    pub const fn to_seccomp_data(&self) -> SeccompData {
        SeccompData {
            nr: self.opcode as i32,
            arch: self.arch,
            instruction_pointer: 0,
            args: [
                self.flags as u64,
                self.fd as u32 as u64,
                self.len as u64,
                self.rw_flags as u64,
                0,
                0,
            ],
        }
    }
}

#[inline]
const fn clamp_fail_closed(action: SeccompAction) -> SeccompAction {
    if action.is_allow() {
        SeccompAction::KillProcess
    } else {
        action
    }
}

/// Fail-closed `io_uring` SQE opcode filter policy built on [`SeccompAction`].
///
/// Any unknown or out-of-range opcode (`>= IORING_OP_LAST`) is unconditionally
/// rejected with `unknown_action`, which is clamped so it can never be `Allow`
/// or `Log`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoUringOpcodePolicy {
    allowed_ops: u64,
    logged_ops: u64,
    denied_ops: u64,
    deny_action: SeccompAction,
    unknown_action: SeccompAction,
}

impl IoUringOpcodePolicy {
    /// Constructs a default-deny policy rejecting all opcodes with
    /// [`SeccompAction::KillProcess`].
    #[inline]
    pub const fn deny_all() -> Self {
        Self {
            allowed_ops: 0,
            logged_ops: 0,
            denied_ops: 0,
            deny_action: SeccompAction::KillProcess,
            unknown_action: SeccompAction::KillProcess,
        }
    }

    /// Constructs a policy from explicit opcode bitmasks, masking off any
    /// unrecognized bits `>= IORING_OP_LAST` and clamping `deny_action` and
    /// `unknown_action` so neither can ever permit execution.
    #[inline]
    pub const fn from_masks(
        allowed_ops: u64,
        logged_ops: u64,
        denied_ops: u64,
        deny_action: SeccompAction,
        unknown_action: SeccompAction,
    ) -> Self {
        Self {
            allowed_ops: allowed_ops & IORING_KNOWN_OP_MASK,
            logged_ops: logged_ops & IORING_KNOWN_OP_MASK,
            denied_ops: denied_ops & IORING_KNOWN_OP_MASK,
            deny_action: clamp_fail_closed(deny_action),
            unknown_action: clamp_fail_closed(unknown_action),
        }
    }

    /// Builds an allowlist policy permitting only `ops` and rejecting all
    /// others with `deny_action` (clamped fail-closed).
    pub fn allow_only(ops: &[IoUringOp], deny_action: SeccompAction) -> Self {
        let mut allowed = 0u64;
        for &op in ops {
            allowed |= op.bit();
        }
        Self::from_masks(allowed, 0, 0, deny_action, deny_action)
    }

    /// Marks `ops` as audit-logged (`SeccompAction::Log`) if allowed.
    pub fn with_logged(mut self, ops: &[IoUringOp]) -> Self {
        for &op in ops {
            self.logged_ops |= op.bit();
        }
        self.logged_ops &= IORING_KNOWN_OP_MASK;
        self
    }

    /// Explicitly denies `ops` with `deny_action` (overrides allowlist).
    pub fn with_denied(mut self, ops: &[IoUringOp]) -> Self {
        for &op in ops {
            self.denied_ops |= op.bit();
        }
        self.denied_ops &= IORING_KNOWN_OP_MASK;
        self
    }

    /// Returns the bitmask of known allowed opcodes.
    #[inline]
    pub const fn allowed_mask(&self) -> u64 {
        self.allowed_ops
    }

    /// Returns the fail-closed action used for unknown or unlisted opcodes.
    #[inline]
    pub const fn unknown_action(&self) -> SeccompAction {
        self.unknown_action
    }

    /// Evaluates a raw SQE opcode byte against this policy.
    ///
    /// Unknown or out-of-range opcodes strictly fail closed.
    #[inline]
    pub const fn evaluate(&self, opcode: u8) -> SeccompAction {
        if opcode >= IORING_OP_LAST || IoUringOp::from_u8(opcode).is_none() {
            return clamp_fail_closed(self.unknown_action);
        }
        let bit = 1u64 << opcode;
        if (self.denied_ops & bit) != 0 {
            return clamp_fail_closed(self.deny_action);
        }
        if (self.allowed_ops & bit) != 0 {
            if (self.logged_ops & bit) != 0 {
                SeccompAction::Log
            } else {
                SeccompAction::Allow
            }
        } else {
            clamp_fail_closed(self.unknown_action)
        }
    }

    /// Evaluates an SQE against both this opcode policy and a pre-validated
    /// cBPF seccomp program, stacking the verdicts monotonically. Any cBPF
    /// runtime error fails closed to [`SeccompAction::KillProcess`].
    pub fn evaluate_with_cbpf(
        &self,
        sqe: &IoUringSqeInfo,
        filter: &ValidatedSeccompProgram<'_>,
    ) -> SeccompAction {
        let base = self.evaluate(sqe.opcode);
        let cbpf = match filter.eval(&sqe.to_seccomp_data()) {
            Ok(raw) => SeccompAction::from_raw(raw),
            Err(_) => SeccompAction::KillProcess,
        };
        base.stack(cbpf)
    }

    /// Monotonically stacks two opcode policies, taking the intersection of
    /// allowed opcodes and the most restrictive verdict actions.
    #[inline]
    pub const fn stack(&self, other: &Self) -> Self {
        let allowed_ops = (self.allowed_ops & other.allowed_ops) & IORING_KNOWN_OP_MASK;
        let denied_ops = (self.denied_ops | other.denied_ops) & IORING_KNOWN_OP_MASK;
        let logged_ops = (self.logged_ops | other.logged_ops) & allowed_ops;
        let unknown_action = clamp_fail_closed(self.unknown_action.stack(other.unknown_action));
        // Include both unknown actions in the stacked deny action so an opcode
        // denied in one policy and unlisted in the other never weakens verdict rank.
        let deny_action = clamp_fail_closed(
            self.deny_action
                .stack(other.deny_action)
                .stack(unknown_action),
        );
        Self {
            allowed_ops,
            logged_ops,
            denied_ops,
            deny_action,
            unknown_action,
        }
    }
}

/// Maximum number of `binfmt_misc` dispatch rules in a [`BinfmtPolicy`].
pub const MAX_BINFMT_RULES: usize = 16;
/// Maximum byte length of a `binfmt_misc` magic/mask pattern.
pub const MAX_BINFMT_MAGIC: usize = 32;
/// Maximum byte length of a `binfmt_misc` filename extension match.
pub const MAX_BINFMT_EXT: usize = 16;
/// Maximum recursive interpreter re-exec depth (`BINPRM_MAX_RECURSION`).
pub const MAX_BINFMT_DEPTH: usize = 4;

/// Dynamic interpreter target selected by a `binfmt_misc` BPF dispatch rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinfmtTarget {
    /// Relocatable `NixOS` dynamic loader / shim.
    NixOsRelocatableLoader,
    /// `Wine` / `Proton` PE loader.
    WineProton,
    /// `FEX` x86/x86_64 translator on `aarch64`.
    Fex,
    /// `Rosetta` translation runtime.
    Rosetta,
    /// Custom interpreter identifier.
    Custom(u16),
}

impl BinfmtTarget {
    /// Bitmask bit representing this target class in [`BinfmtPolicy`].
    #[inline]
    pub const fn policy_bit(self) -> u8 {
        match self {
            Self::NixOsRelocatableLoader => 1 << 0,
            Self::WineProton => 1 << 1,
            Self::Fex => 1 << 2,
            Self::Rosetta => 1 << 3,
            Self::Custom(_) => 1 << 4,
        }
    }

    /// Mask permitting all defined [`BinfmtTarget`] classes.
    pub const ALL_MASK: u8 = 0x1F;
}

/// Errors returned by `binfmt_misc` rule construction and dispatch matching.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinfmtError {
    /// Interpreter recursion reached or exceeded [`MAX_BINFMT_DEPTH`].
    DepthExceeded,
    /// Rule parameters are empty, oversized, or overflow offsets.
    InvalidRule,
    /// Rule table capacity ([`MAX_BINFMT_RULES`]) is full.
    CapacityExceeded,
    /// Matched target class is denied by the active BPF dispatch policy.
    PolicyDenied,
}

/// Matching predicate for a [`BinfmtRule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinfmtMatchKind {
    /// Masked header-byte match at a fixed byte `offset`.
    Magic {
        /// Byte offset into the executable header.
        offset: usize,
        /// Number of significant bytes in `magic` and `mask` (`1..=MAX_BINFMT_MAGIC`).
        len: u8,
        /// Expected magic byte sequence.
        magic: [u8; MAX_BINFMT_MAGIC],
        /// Per-byte bitmask applied to both header and magic bytes.
        mask: [u8; MAX_BINFMT_MAGIC],
    },
    /// Exact match on filename extension after the last `.` in the basename.
    Extension {
        /// Number of significant bytes in `ext` (`1..=MAX_BINFMT_EXT`).
        len: u8,
        /// Expected extension bytes (without leading `.`).
        ext: [u8; MAX_BINFMT_EXT],
    },
}

/// A single `binfmt_misc` BPF dispatch rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BinfmtRule {
    /// Caller-assigned rule identifier.
    pub id: u16,
    /// Whether this rule participates in matching.
    pub enabled: bool,
    /// Preserve original `argv[0]` (`P` flag).
    pub preserve_argv0: bool,
    /// Open binary descriptor before invoking interpreter (`O` flag).
    pub open_binary: bool,
    /// Pin interpreter binary at registration time (`F` flag).
    pub fix_binary: bool,
    /// Derive credentials from binary rather than interpreter (`C` flag).
    pub credentials: bool,
    /// Interpreter target to dispatch to on match.
    pub target: BinfmtTarget,
    /// Header magic or filename extension matcher.
    pub matcher: BinfmtMatchKind,
}

impl BinfmtRule {
    /// Constructs a magic/mask/offset rule targeting `target`.
    pub fn new_magic(
        id: u16,
        offset: usize,
        magic_bytes: &[u8],
        mask_bytes: Option<&[u8]>,
        target: BinfmtTarget,
    ) -> Result<Self, BinfmtError> {
        if magic_bytes.is_empty() || magic_bytes.len() > MAX_BINFMT_MAGIC {
            return Err(BinfmtError::InvalidRule);
        }
        if offset.checked_add(magic_bytes.len()).is_none() {
            return Err(BinfmtError::InvalidRule);
        }
        let mut magic = [0u8; MAX_BINFMT_MAGIC];
        let mut mask = [0xFFu8; MAX_BINFMT_MAGIC];
        if let Some(m) = mask_bytes {
            if m.len() != magic_bytes.len() {
                return Err(BinfmtError::InvalidRule);
            }
            mask[..m.len()].copy_from_slice(m);
        }
        magic[..magic_bytes.len()].copy_from_slice(magic_bytes);
        Ok(Self {
            id,
            enabled: true,
            preserve_argv0: false,
            open_binary: false,
            fix_binary: false,
            credentials: false,
            target,
            matcher: BinfmtMatchKind::Magic {
                offset,
                len: magic_bytes.len() as u8,
                magic,
                mask,
            },
        })
    }

    /// Constructs a basename extension rule (without leading `.`) targeting `target`.
    pub fn new_extension(
        id: u16,
        ext_bytes: &[u8],
        target: BinfmtTarget,
    ) -> Result<Self, BinfmtError> {
        if ext_bytes.is_empty() || ext_bytes.len() > MAX_BINFMT_EXT {
            return Err(BinfmtError::InvalidRule);
        }
        if ext_bytes.iter().any(|&b| b == 0 || b == b'/' || b == b'.') {
            return Err(BinfmtError::InvalidRule);
        }
        let mut ext = [0u8; MAX_BINFMT_EXT];
        ext[..ext_bytes.len()].copy_from_slice(ext_bytes);
        Ok(Self {
            id,
            enabled: true,
            preserve_argv0: false,
            open_binary: false,
            fix_binary: false,
            credentials: false,
            target,
            matcher: BinfmtMatchKind::Extension {
                len: ext_bytes.len() as u8,
                ext,
            },
        })
    }

    /// Validates rule invariants (useful if a rule was built directly).
    pub const fn is_valid(&self) -> bool {
        match self.matcher {
            BinfmtMatchKind::Magic { offset, len, .. } => {
                len > 0
                    && (len as usize) <= MAX_BINFMT_MAGIC
                    && offset.checked_add(len as usize).is_some()
            }
            BinfmtMatchKind::Extension { len, .. } => len > 0 && (len as usize) <= MAX_BINFMT_EXT,
        }
    }

    /// Tests whether `(filename, header)` matches this rule without panicking.
    pub fn matches(&self, filename: &[u8], header: &[u8]) -> bool {
        if !self.enabled || !self.is_valid() {
            return false;
        }
        match self.matcher {
            BinfmtMatchKind::Magic {
                offset,
                len,
                magic,
                mask,
            } => {
                let n = len as usize;
                let Some(end) = offset.checked_add(n) else {
                    return false;
                };
                if end > header.len() {
                    return false;
                }
                let mut i = 0;
                while i < n {
                    if (header[offset + i] & mask[i]) != (magic[i] & mask[i]) {
                        return false;
                    }
                    i += 1;
                }
                true
            }
            BinfmtMatchKind::Extension { len, ext } => {
                let n = len as usize;
                let base = match filename.iter().rposition(|&b| b == b'/') {
                    Some(pos) => match filename.get(pos + 1..) {
                        Some(rest) => rest,
                        None => return false,
                    },
                    None => filename,
                };
                let Some(dot) = base.iter().rposition(|&b| b == b'.') else {
                    return false;
                };
                let Some(actual) = base.get(dot + 1..) else {
                    return false;
                };
                actual.len() == n && actual == &ext[..n]
            }
        }
    }
}

/// Dispatch result produced when a `binfmt_misc` rule matches an executable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BinfmtDispatch {
    /// Matched rule identifier.
    pub rule_id: u16,
    /// Selected interpreter target.
    pub target: BinfmtTarget,
    /// Resulting recursion depth (`<= MAX_BINFMT_DEPTH`).
    pub next_depth: usize,
}

/// Bounded `binfmt_misc` BPF dispatch policy table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BinfmtPolicy {
    rules: [Option<BinfmtRule>; MAX_BINFMT_RULES],
    allowed_targets_mask: u8,
    max_depth: usize,
}

impl BinfmtPolicy {
    /// Creates an empty policy permitting target classes in
    /// `allowed_targets_mask`, clamping `max_depth` to `1..=MAX_BINFMT_DEPTH`.
    #[inline]
    pub const fn new(allowed_targets_mask: u8, max_depth: usize) -> Self {
        let clamped_depth = if max_depth > MAX_BINFMT_DEPTH {
            MAX_BINFMT_DEPTH
        } else {
            max_depth
        };
        Self {
            rules: [None; MAX_BINFMT_RULES],
            allowed_targets_mask: allowed_targets_mask & BinfmtTarget::ALL_MASK,
            max_depth: clamped_depth,
        }
    }

    /// Creates a policy permitting all built-in targets up to [`MAX_BINFMT_DEPTH`].
    #[inline]
    pub const fn allow_all_targets() -> Self {
        Self::new(BinfmtTarget::ALL_MASK, MAX_BINFMT_DEPTH)
    }

    /// Returns the effective recursion depth limit (`<= MAX_BINFMT_DEPTH`).
    #[inline]
    pub const fn max_depth(&self) -> usize {
        self.max_depth
    }

    /// Registers `rule` in the first free slot.
    pub fn register(&mut self, rule: BinfmtRule) -> Result<usize, BinfmtError> {
        if !rule.is_valid() {
            return Err(BinfmtError::InvalidRule);
        }
        let mut i = 0;
        while i < MAX_BINFMT_RULES {
            if self.rules[i].is_none() {
                self.rules[i] = Some(rule);
                return Ok(i);
            }
            i += 1;
        }
        Err(BinfmtError::CapacityExceeded)
    }

    /// Matches `(filename, header)` at recursion depth `current_depth`.
    ///
    /// Fails closed with [`BinfmtError::DepthExceeded`] when
    /// `current_depth >= self.max_depth` (or `>= MAX_BINFMT_DEPTH`), and with
    /// [`BinfmtError::PolicyDenied`] if the matched rule's target class is not
    /// permitted by `allowed_targets_mask`.
    pub fn match_binary(
        &self,
        filename: &[u8],
        header: &[u8],
        current_depth: usize,
    ) -> Result<Option<BinfmtDispatch>, BinfmtError> {
        let limit = if self.max_depth < MAX_BINFMT_DEPTH {
            self.max_depth
        } else {
            MAX_BINFMT_DEPTH
        };
        if current_depth >= limit {
            return Err(BinfmtError::DepthExceeded);
        }
        let mut i = 0;
        while i < MAX_BINFMT_RULES {
            if let Some(rule) = &self.rules[i]
                && rule.matches(filename, header)
            {
                if (self.allowed_targets_mask & rule.target.policy_bit()) == 0 {
                    return Err(BinfmtError::PolicyDenied);
                }
                return Ok(Some(BinfmtDispatch {
                    rule_id: rule.id,
                    target: rule.target,
                    next_depth: current_depth + 1,
                }));
            }
            i += 1;
        }
        Ok(None)
    }

    /// Validates a sequence of interpreter re-exec `(filename, header)` steps,
    /// returning the final [`BinfmtDispatch`] when a native image terminates the
    /// chain or [`BinfmtError::DepthExceeded`] if the chain loops or exceeds
    /// [`MAX_BINFMT_DEPTH`].
    pub fn validate_chain(
        &self,
        chain: &[(&[u8], &[u8])],
    ) -> Result<Option<BinfmtDispatch>, BinfmtError> {
        let mut depth = 0usize;
        let mut last = None;
        for &(filename, header) in chain {
            match self.match_binary(filename, header, depth)? {
                Some(dispatch) => {
                    last = Some(dispatch);
                    depth = dispatch.next_depth;
                }
                None => return Ok(last),
            }
        }
        if last.is_some() {
            let limit = if self.max_depth < MAX_BINFMT_DEPTH {
                self.max_depth
            } else {
                MAX_BINFMT_DEPTH
            };
            if depth >= limit {
                return Err(BinfmtError::DepthExceeded);
            }
        }
        Ok(last)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seccomp::{
        AUDIT_ARCH_X86_64, BPF_ABS, BPF_JEQ, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W,
        SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS, SockFilter,
    };

    #[test]
    fn seccomp_action_roundtrip_and_unknown_fails_closed() {
        assert_eq!(
            SeccompAction::from_raw(SECCOMP_RET_ALLOW),
            SeccompAction::Allow
        );
        assert_eq!(
            SeccompAction::from_raw(SECCOMP_RET_ERRNO | 1),
            SeccompAction::Errno(1)
        );
        // Unknown action word must fail closed to KillProcess.
        assert_eq!(
            SeccompAction::from_raw(0x1234_0000),
            SeccompAction::KillProcess
        );
        assert_eq!(
            SeccompAction::Allow.stack(SeccompAction::Errno(13)),
            SeccompAction::Errno(13)
        );
    }

    #[test]
    fn io_uring_opcode_filter_allow_deny_kill_and_unknown_fail_closed() {
        let policy = IoUringOpcodePolicy::allow_only(
            &[
                IoUringOp::Nop,
                IoUringOp::Readv,
                IoUringOp::Writev,
                IoUringOp::Openat,
                IoUringOp::Socket,
                IoUringOp::Connect,
                IoUringOp::Close,
            ],
            SeccompAction::Errno(1),
        )
        .with_logged(&[IoUringOp::Openat, IoUringOp::Socket])
        .with_denied(&[IoUringOp::Connect]);

        assert_eq!(policy.evaluate(IORING_OP_NOP), SeccompAction::Allow);
        assert_eq!(policy.evaluate(IORING_OP_READV), SeccompAction::Allow);
        assert_eq!(policy.evaluate(IORING_OP_WRITEV), SeccompAction::Allow);
        assert_eq!(policy.evaluate(IORING_OP_OPENAT), SeccompAction::Log);
        assert_eq!(policy.evaluate(IORING_OP_SOCKET), SeccompAction::Log);
        assert_eq!(policy.evaluate(IORING_OP_CONNECT), SeccompAction::Errno(1));
        assert_eq!(policy.evaluate(IORING_OP_CLOSE), SeccompAction::Allow);
        // Unlisted valid opcode fails closed.
        assert_eq!(
            policy.evaluate(IORING_OP_URING_CMD),
            SeccompAction::Errno(1)
        );
        // Out-of-range / unknown opcodes fail closed.
        assert_eq!(policy.evaluate(IORING_OP_LAST), SeccompAction::Errno(1));
        assert_eq!(policy.evaluate(255), SeccompAction::Errno(1));

        // Misconfigured policy trying to pass Allow for unknown/deny is clamped to KillProcess.
        let clamped = IoUringOpcodePolicy::from_masks(
            u64::MAX,
            0,
            IoUringOp::Socket.bit(),
            SeccompAction::Allow,
            SeccompAction::Log,
        );
        assert_eq!(
            clamped.evaluate(IORING_OP_SOCKET),
            SeccompAction::KillProcess
        );
        assert_eq!(clamped.evaluate(IORING_OP_LAST), SeccompAction::KillProcess);
        assert_eq!(clamped.evaluate(200), SeccompAction::KillProcess);

        // Stack with a cBPF filter that kills IORING_OP_OPENAT.
        let prog = [
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: 0, // SeccompData::nr == opcode
            },
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 1,
                k: IORING_OP_OPENAT as u32,
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_KILL_PROCESS,
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            },
        ];
        let filter = ValidatedSeccompProgram::validate_and_wrap(&prog).unwrap();
        let sqe_open = IoUringSqeInfo {
            opcode: IORING_OP_OPENAT,
            flags: 0,
            fd: -1,
            arch: AUDIT_ARCH_X86_64,
            len: 0,
            rw_flags: 0,
        };
        let sqe_nop = IoUringSqeInfo {
            opcode: IORING_OP_NOP,
            ..sqe_open
        };
        assert_eq!(
            policy.evaluate_with_cbpf(&sqe_open, &filter),
            SeccompAction::KillProcess
        );
        assert_eq!(
            policy.evaluate_with_cbpf(&sqe_nop, &filter),
            SeccompAction::Allow
        );

        // Monotonic policy stacking narrows allowed ops and keeps stricter deny action.
        let stricter = IoUringOpcodePolicy::allow_only(
            &[IoUringOp::Nop, IoUringOp::Readv],
            SeccompAction::KillProcess,
        );
        let stacked = policy.stack(&stricter);
        assert_eq!(stacked.evaluate(IORING_OP_NOP), SeccompAction::Allow);
        assert_eq!(
            stacked.evaluate(IORING_OP_WRITEV),
            SeccompAction::KillProcess
        );

        // Stacking when an opcode is unlisted (KillProcess) in one policy and
        // explicitly denied (Errno(1)) in the other must keep KillProcess.
        let unlisted_kill = IoUringOpcodePolicy::from_masks(
            IoUringOp::Nop.bit(),
            0,
            0,
            SeccompAction::Errno(1),
            SeccompAction::KillProcess,
        );
        let denied_errno = IoUringOpcodePolicy::from_masks(
            IoUringOp::Nop.bit() | IoUringOp::Socket.bit(),
            0,
            IoUringOp::Socket.bit(),
            SeccompAction::Errno(1),
            SeccompAction::Errno(1),
        );
        assert_eq!(
            unlisted_kill
                .stack(&denied_errno)
                .evaluate(IORING_OP_SOCKET),
            SeccompAction::KillProcess
        );
    }

    #[test]
    fn binfmt_misc_magic_mask_extension_policy_and_recursion_limit() {
        let mut policy = BinfmtPolicy::allow_all_targets();

        // Wine/Proton: PE "MZ" header at offset 0.
        let wine = BinfmtRule::new_magic(1, 0, b"MZ", None, BinfmtTarget::WineProton).unwrap();
        // FEX: masked ELF e_machine x86_64 (offset 18, LE 0x3e 0x00 with mask).
        let fex = BinfmtRule::new_magic(
            2,
            0,
            &[0x7F, b'E', b'L', b'F', 0x02],
            Some(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFE]),
            BinfmtTarget::Fex,
        )
        .unwrap();
        // Rosetta: Mach-O 64-bit magic at offset 0.
        let rosetta =
            BinfmtRule::new_magic(3, 0, &[0xCF, 0xFA, 0xED, 0xFE], None, BinfmtTarget::Rosetta)
                .unwrap();
        // NixOS relocatable loader: custom magic at offset 4.
        let nixos =
            BinfmtRule::new_magic(4, 4, b"NIXL", None, BinfmtTarget::NixOsRelocatableLoader)
                .unwrap();
        // Extension rule for ".exe".
        let exe_ext = BinfmtRule::new_extension(5, b"exe", BinfmtTarget::WineProton).unwrap();

        policy.register(wine).unwrap();
        policy.register(fex).unwrap();
        policy.register(rosetta).unwrap();
        policy.register(nixos).unwrap();
        policy.register(exe_ext).unwrap();

        // Magic matches.
        assert_eq!(
            policy
                .match_binary(b"app", b"MZ\x90\x00", 0)
                .unwrap()
                .unwrap()
                .target,
            BinfmtTarget::WineProton
        );
        // Masked match allows LSB difference (0x03 matches 0x02 under mask 0xFE).
        assert_eq!(
            policy
                .match_binary(b"x64", &[0x7F, b'E', b'L', b'F', 0x03], 0)
                .unwrap()
                .unwrap()
                .target,
            BinfmtTarget::Fex
        );
        assert_eq!(
            policy
                .match_binary(b"mach", &[0xCF, 0xFA, 0xED, 0xFE, 0], 0)
                .unwrap()
                .unwrap()
                .target,
            BinfmtTarget::Rosetta
        );
        assert_eq!(
            policy
                .match_binary(b"wrapped", b"\x00\x00\x00\x00NIXL", 0)
                .unwrap()
                .unwrap()
                .target,
            BinfmtTarget::NixOsRelocatableLoader
        );
        // Extension match ignores dots in parent directories.
        assert_eq!(
            policy.match_binary(b"/dir.exe/plain", b"NO", 0).unwrap(),
            None
        );
        assert_eq!(
            policy
                .match_binary(b"/dir/game.exe", b"NO", 0)
                .unwrap()
                .unwrap()
                .target,
            BinfmtTarget::WineProton
        );
        // Short header / offset overflow never panic.
        assert_eq!(policy.match_binary(b"short", b"M", 0).unwrap(), None);
        assert_eq!(
            BinfmtRule::new_magic(99, usize::MAX - 1, b"ABCD", None, BinfmtTarget::Fex),
            Err(BinfmtError::InvalidRule)
        );
        assert_eq!(
            BinfmtRule::new_extension(100, b"", BinfmtTarget::Fex),
            Err(BinfmtError::InvalidRule)
        );

        // Policy denying Wine/Proton rejects matching binary.
        let mut restricted = BinfmtPolicy::new(BinfmtTarget::Fex.policy_bit(), MAX_BINFMT_DEPTH);
        restricted.register(wine).unwrap();
        assert_eq!(
            restricted.match_binary(b"app.exe", b"MZ\x90\x00", 0),
            Err(BinfmtError::PolicyDenied)
        );

        // Valid chain terminating on native image succeeds.
        let ok_chain: &[(&[u8], &[u8])] = &[
            (b"a", b"\x00\x00\x00\x00NIXL"),
            (b"b", b"MZ\x90\x00"),
            (b"wine64", b"NATIVE"),
        ];
        assert_eq!(
            policy.validate_chain(ok_chain).unwrap().unwrap().target,
            BinfmtTarget::WineProton
        );

        // Recursive interpreter loop hits DepthExceeded.
        let loop_chain: &[(&[u8], &[u8])] = &[
            (b"a", b"MZ\x00\x00"),
            (b"b", b"MZ\x00\x00"),
            (b"c", b"MZ\x00\x00"),
            (b"d", b"MZ\x00\x00"),
            (b"e", b"MZ\x00\x00"),
        ];
        assert_eq!(
            policy.validate_chain(loop_chain),
            Err(BinfmtError::DepthExceeded)
        );
        // Exact boundary depth == MAX_BINFMT_DEPTH fails closed.
        assert_eq!(
            policy.match_binary(b"native", b"NATIVE", MAX_BINFMT_DEPTH),
            Err(BinfmtError::DepthExceeded)
        );
    }
}
