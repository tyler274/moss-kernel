//! Pinned `RT-M6` `struct moss_fault_info` ([`FaultReport`]) ABI and Moss
//! `prctl(2)` fault-recovery constants matching `include/moss/recover.h`.

use core::fmt;
use core::mem::{align_of, offset_of, size_of};

/// `prctl(2)` operation installing a fault-recovery policy and optional checkpoint.
pub const PR_MOSS_SET_FAULT_POLICY: u64 = 0x4D4F_5353;
/// `prctl(2)` operation querying the active fault-recovery policy.
pub const PR_MOSS_GET_FAULT_POLICY: u64 = 0x4D4F_5354;
/// `prctl(2)` operation arming a task recovery checkpoint (`libkernel-prctl`).
pub const PR_MOSS_SET_CHECKPOINT: u64 = 0x4D4F_5355;
/// `prctl(2)` operation managing `VMA_CHECKPOINT_COW` scoped dirty-page checkpoints.
///
/// Assigned the next free slot after `PR_MOSS_SET_MEMGUARD` (`0x4D4F_5365`).
pub const PR_MOSS_CHECKPOINT_COW: u64 = 0x4D4F_5366;

/// Return value when `PR_MOSS_SET_FAULT_POLICY` initially arms a policy.
pub const MOSS_RECOVER_ARMED: i64 = 0;
/// Return value observed when rolling back to a `SafeResumeCheckpoint`.
pub const MOSS_RECOVER_CHECKPOINT: i64 = 1;
/// Return value observed on a warm `RestartPartition` recovery.
pub const MOSS_RECOVER_RESTART_WARM: i64 = 2;
/// Return value observed on a cold `RestartPartition` recovery.
pub const MOSS_RECOVER_RESTART_COLD: i64 = 3;

/// VMA flag enabling scoped copy-on-write dirty-page checkpointing.
pub const VMA_CHECKPOINT_COW: u64 = 1 << 20;
/// VMA flag indicating an active uncommitted checkpoint scope.
pub const VMA_CHECKPOINT_ACTIVE: u64 = 1 << 21;
/// VMA flag indicating the most recent checkpoint scope committed cleanly.
pub const VMA_CHECKPOINT_COMMITTED: u64 = 1 << 22;

/// Pinned schema version of [`FaultReport`] (`struct moss_fault_info`).
pub const MOSS_FAULT_INFO_VERSION: u32 = 1;
/// Exact encoded byte size of [`FaultReport`] (`struct moss_fault_info`).
pub const MOSS_FAULT_INFO_SIZE: usize = 64;

/// All defined access-flag bits in [`FaultAccessFlags`].
pub const MOSS_FAULT_ACCESS_MASK: u32 = 0x0F;

/// Errors returned by `moss-recover` ABI codecs and policy checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoverError {
    /// Provided buffer is shorter than [`MOSS_FAULT_INFO_SIZE`].
    BufferTooShort,
    /// `version` does not match [`MOSS_FAULT_INFO_VERSION`].
    VersionMismatch,
    /// `struct_size` does not match [`MOSS_FAULT_INFO_SIZE`].
    InvalidStructSize,
    /// `fault_kind` discriminant is unrecognized.
    InvalidFaultKind,
    /// `policy` discriminant is unrecognized.
    InvalidPolicy,
    /// `access_flags` contains unknown reserved bits.
    InvalidAccessFlags,
    /// `reserved` field is non-zero.
    NonZeroReserved,
    /// Scope was already quarantined or policy forbids recovery.
    Quarantined,
    /// Nested checkpoint attempted while a checkpoint is already active.
    AlreadyCheckpointed,
    /// Commit/rollback requested with no active checkpoint scope.
    NoActiveCheckpoint,
}

impl fmt::Display for RecoverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooShort => f.write_str("fault info buffer shorter than 64 bytes"),
            Self::VersionMismatch => f.write_str("unsupported moss_fault_info version"),
            Self::InvalidStructSize => f.write_str("invalid moss_fault_info struct_size"),
            Self::InvalidFaultKind => f.write_str("unknown fault_kind discriminant"),
            Self::InvalidPolicy => f.write_str("unknown fault policy discriminant"),
            Self::InvalidAccessFlags => f.write_str("unknown bits in access_flags"),
            Self::NonZeroReserved => f.write_str("non-zero reserved field in moss_fault_info"),
            Self::Quarantined => f.write_str("recovery scope is permanently quarantined"),
            Self::AlreadyCheckpointed => f.write_str("checkpoint scope already active"),
            Self::NoActiveCheckpoint => f.write_str("no active checkpoint scope"),
        }
    }
}

/// Opt-in memory-fault recovery policy matching `libkernel-cpu::fault_recovery::FaultPolicy`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MossFaultPolicy {
    /// Strict fail-closed termination (default; never recovers).
    #[default]
    FailClosed = 0,
    /// Opt-in POSIX `SIGSEGV` delivery with `SA_SIGINFO`/`ucontext_t`.
    PosixSigsegv = 1,
    /// Opt-in signal-free `userfaultfd(2)` handling.
    Userfaultfd = 2,
    /// Opt-in checkpoint rollback within a bounded recovery budget.
    SafeResumeCheckpoint = 3,
    /// Opt-in warm/cold partition restart.
    RestartPartition = 4,
}

impl MossFaultPolicy {
    /// Decodes a raw `u32` policy discriminant, rejecting unknown values.
    #[inline]
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::FailClosed),
            1 => Some(Self::PosixSigsegv),
            2 => Some(Self::Userfaultfd),
            3 => Some(Self::SafeResumeCheckpoint),
            4 => Some(Self::RestartPartition),
            _ => None,
        }
    }

    /// Returns `true` only when the policy explicitly opts into recovery.
    #[inline]
    pub const fn allows_recovery(self) -> bool {
        !matches!(self, Self::FailClosed)
    }
}

/// Memory/CPU fault classification matching `MOSS_FAULT_KIND_*` in `<moss/recover.h>`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FaultKind {
    /// Unclassified fault.
    #[default]
    Unknown = 0,
    /// Address not mapped (`SEGV_MAPERR`).
    SegvMapErr = 1,
    /// Invalid permissions for mapped object (`SEGV_ACCERR`).
    SegvAccErr = 2,
    /// Hit guard page protecting stack or allocation boundary.
    GuardPage = 3,
    /// Null-pointer dereference.
    NullDeref = 4,
    /// Stack overflow fault.
    StackOverflow = 5,
    /// Illegal instruction (`SIGILL`).
    IllegalInsn = 6,
    /// Division by zero / arithmetic exception (`SIGFPE`).
    DivZero = 7,
    /// Alignment or bus error (`SIGBUS`).
    BusError = 8,
}

impl FaultKind {
    /// Decodes a raw `u32` fault-kind discriminant.
    #[inline]
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Unknown),
            1 => Some(Self::SegvMapErr),
            2 => Some(Self::SegvAccErr),
            3 => Some(Self::GuardPage),
            4 => Some(Self::NullDeref),
            5 => Some(Self::StackOverflow),
            6 => Some(Self::IllegalInsn),
            7 => Some(Self::DivZero),
            8 => Some(Self::BusError),
            _ => None,
        }
    }
}

/// Bitmask describing the faulting memory access (`MOSS_FAULT_ACCESS_*`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FaultAccessFlags(u32);

impl FaultAccessFlags {
    /// Read access bit.
    pub const READ: u32 = 1 << 0;
    /// Write access bit.
    pub const WRITE: u32 = 1 << 1;
    /// Instruction-fetch / execute access bit.
    pub const EXEC: u32 = 1 << 2;
    /// User-mode access bit.
    pub const USER: u32 = 1 << 3;

    /// Constructs validated flags, rejecting any unknown reserved bits.
    #[inline]
    pub const fn from_bits(bits: u32) -> Result<Self, RecoverError> {
        if (bits & !MOSS_FAULT_ACCESS_MASK) != 0 {
            Err(RecoverError::InvalidAccessFlags)
        } else {
            Ok(Self(bits))
        }
    }

    /// Returns the raw bitmask.
    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }
}

/// Pinned 64-byte `#[repr(C)]` ABI matching `struct moss_fault_info` in
/// `<moss/recover.h>`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FaultReport {
    /// Schema version (must equal [`MOSS_FAULT_INFO_VERSION`]).
    pub version: u32,
    /// Struct size in bytes (must equal [`MOSS_FAULT_INFO_SIZE`]).
    pub struct_size: u32,
    /// Raw [`FaultKind`] discriminant.
    pub fault_kind: u32,
    /// Raw [`MossFaultPolicy`] discriminant active when the fault occurred.
    pub policy: u32,
    /// Faulting linear address (`CR2` / `FAR_EL1`).
    pub fault_addr: u64,
    /// Faulting instruction pointer (`RIP` / `ELR_EL1`).
    pub fault_ip: u64,
    /// Faulting stack pointer (`RSP` / `SP_EL0`).
    pub fault_sp: u64,
    /// Access bitmask ([`FaultAccessFlags`]).
    pub access_flags: u32,
    /// 1-based recovery attempt counter inside the active window.
    pub attempt: u32,
    /// Monotonic kernel timestamp in nanoseconds.
    pub timestamp_ns: u64,
    /// Reserved for future ABI extension; must be `0`.
    pub reserved: u64,
}

const _: () = {
    assert!(size_of::<FaultReport>() == MOSS_FAULT_INFO_SIZE);
    assert!(align_of::<FaultReport>() == 8);
    assert!(offset_of!(FaultReport, version) == 0x00);
    assert!(offset_of!(FaultReport, struct_size) == 0x04);
    assert!(offset_of!(FaultReport, fault_kind) == 0x08);
    assert!(offset_of!(FaultReport, policy) == 0x0C);
    assert!(offset_of!(FaultReport, fault_addr) == 0x10);
    assert!(offset_of!(FaultReport, fault_ip) == 0x18);
    assert!(offset_of!(FaultReport, fault_sp) == 0x20);
    assert!(offset_of!(FaultReport, access_flags) == 0x28);
    assert!(offset_of!(FaultReport, attempt) == 0x2C);
    assert!(offset_of!(FaultReport, timestamp_ns) == 0x30);
    assert!(offset_of!(FaultReport, reserved) == 0x38);
};

impl FaultReport {
    /// Creates a new validated [`FaultReport`].
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        kind: FaultKind,
        policy: MossFaultPolicy,
        fault_addr: u64,
        fault_ip: u64,
        fault_sp: u64,
        access: FaultAccessFlags,
        attempt: u32,
        timestamp_ns: u64,
    ) -> Self {
        Self {
            version: MOSS_FAULT_INFO_VERSION,
            struct_size: MOSS_FAULT_INFO_SIZE as u32,
            fault_kind: kind as u32,
            policy: policy as u32,
            fault_addr,
            fault_ip,
            fault_sp,
            access_flags: access.bits(),
            attempt,
            timestamp_ns,
            reserved: 0,
        }
    }

    /// Validates header version, size, discriminants, access flags, and reserved field.
    pub const fn validate(&self) -> Result<(), RecoverError> {
        if self.version != MOSS_FAULT_INFO_VERSION {
            return Err(RecoverError::VersionMismatch);
        }
        if self.struct_size != MOSS_FAULT_INFO_SIZE as u32 {
            return Err(RecoverError::InvalidStructSize);
        }
        if FaultKind::from_raw(self.fault_kind).is_none() {
            return Err(RecoverError::InvalidFaultKind);
        }
        if MossFaultPolicy::from_raw(self.policy).is_none() {
            return Err(RecoverError::InvalidPolicy);
        }
        if (self.access_flags & !MOSS_FAULT_ACCESS_MASK) != 0 {
            return Err(RecoverError::InvalidAccessFlags);
        }
        if self.reserved != 0 {
            return Err(RecoverError::NonZeroReserved);
        }
        Ok(())
    }

    /// Encodes this report into a 64-byte little-endian buffer after validation.
    pub fn encode(&self, out: &mut [u8]) -> Result<(), RecoverError> {
        self.validate()?;
        if out.len() < MOSS_FAULT_INFO_SIZE {
            return Err(RecoverError::BufferTooShort);
        }
        out[0x00..0x04].copy_from_slice(&self.version.to_le_bytes());
        out[0x04..0x08].copy_from_slice(&self.struct_size.to_le_bytes());
        out[0x08..0x0C].copy_from_slice(&self.fault_kind.to_le_bytes());
        out[0x0C..0x10].copy_from_slice(&self.policy.to_le_bytes());
        out[0x10..0x18].copy_from_slice(&self.fault_addr.to_le_bytes());
        out[0x18..0x20].copy_from_slice(&self.fault_ip.to_le_bytes());
        out[0x20..0x28].copy_from_slice(&self.fault_sp.to_le_bytes());
        out[0x28..0x2C].copy_from_slice(&self.access_flags.to_le_bytes());
        out[0x2C..0x30].copy_from_slice(&self.attempt.to_le_bytes());
        out[0x30..0x38].copy_from_slice(&self.timestamp_ns.to_le_bytes());
        out[0x38..0x40].copy_from_slice(&self.reserved.to_le_bytes());
        Ok(())
    }

    /// Decodes and strictly validates a 64-byte little-endian [`FaultReport`].
    pub fn decode(buf: &[u8]) -> Result<Self, RecoverError> {
        if buf.len() < MOSS_FAULT_INFO_SIZE {
            return Err(RecoverError::BufferTooShort);
        }
        let report = Self {
            version: read_le_u32(buf, 0x00),
            struct_size: read_le_u32(buf, 0x04),
            fault_kind: read_le_u32(buf, 0x08),
            policy: read_le_u32(buf, 0x0C),
            fault_addr: read_le_u64(buf, 0x10),
            fault_ip: read_le_u64(buf, 0x18),
            fault_sp: read_le_u64(buf, 0x20),
            access_flags: read_le_u32(buf, 0x28),
            attempt: read_le_u32(buf, 0x2C),
            timestamp_ns: read_le_u64(buf, 0x30),
            reserved: read_le_u64(buf, 0x38),
        };
        report.validate()?;
        Ok(report)
    }
}

#[inline]
fn read_le_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_le_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}
