//! Pure-safe `#![no_std]` RDMA control plane for Moss (`M6.6a`):
//! - [`handle`]: generation-checked typed handles and 16+16-bit `lkey`/`rkey` encoding.
//! - [`table`]: acyclic verbs resource DAG
//!   `Device -> Context -> Pd -> {Mr, Cq, Srq, Ah, Job} -> {Mw, Qp}` with dependent counts.
//! - [`pin`]: monotone revoke-before-free DMA/IOMMU pin state machine for `FOLL_LONGTERM`
//!   user pages and imported `dma-buf` attachments, gated by a lock-free [`pin::DmaGate`].
//! - [`sge`]: single-fetch `ib_uverbs_sge` decoding and overflow-checked SGE/IOVA bounds.
//! - [`quota`]: `RLIMIT_MEMLOCK` plus per-partition `ArenaQuota` pin accounting.
//! - [`loopback`]: pure-safe RoCEv2 software loopback transport (`BTH`/`RETH`/`ICRC`),
//!   CQ/QP state, and `POST_SEND` WR decoding.
//! - [`uapi`]: Linux `ib_user_verbs.h` layouts and the legacy write-ABI command decoder.
//! - [`uverbs`]: per-file uverbs objects and command execution for a software device.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod access;
pub mod handle;
pub mod loopback;
pub mod pin;
pub mod quota;
pub mod rdma_core;
pub mod sge;
pub mod table;
pub mod uapi;
pub mod uverbs;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

#[cfg(all(test, not(target_os = "none"), not(loom), not(miri)))]
mod proptest_tests;

#[cfg(all(test, not(loom)))]
mod tests;

#[cfg(all(test, not(loom)))]
mod uapi_tests;

#[cfg(all(test, not(loom)))]
mod uverbs_tests;

/// Error returned by `libkernel-rdma` validators and state machines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RdmaError {
    /// Handle or key is stale, out of range, or names an object of the wrong kind.
    InvalidHandle,
    /// Object still has live dependents, in-flight DMA, or an unfinished revoke.
    Busy,
    /// Pin state machine transition is not allowed from the current phase.
    InvalidTransition,
    /// Scatter-gather entry, IOVA range, or message length is out of bounds.
    OutOfBounds,
    /// Access flags are unknown, inconsistent, or do not permit the operation.
    AccessDenied,
    /// Two objects belong to different protection domains or contexts.
    CrossDomain,
    /// `RLIMIT_MEMLOCK` or partition `ArenaQuota` pin budget exhausted.
    QuotaExceeded,
    /// Resource table has no free slot.
    TableFull,
    /// Malformed userspace argument or arithmetic overflow.
    InvalidArgument,
}

impl RdmaError {
    /// Linux errno (positive) returned to userspace for this error.
    pub const fn errno(self) -> i32 {
        const EINVAL: i32 = 22;
        const EBUSY: i32 = 16;
        const EACCES: i32 = 13;
        const ENOMEM: i32 = 12;
        const ENFILE: i32 = 23;
        match self {
            Self::InvalidHandle
            | Self::InvalidTransition
            | Self::OutOfBounds
            | Self::CrossDomain
            | Self::InvalidArgument => EINVAL,
            Self::Busy => EBUSY,
            Self::AccessDenied => EACCES,
            Self::QuotaExceeded => ENOMEM,
            Self::TableFull => ENFILE,
        }
    }
}

impl From<libkernel_security::SecurityError> for RdmaError {
    fn from(err: libkernel_security::SecurityError) -> Self {
        match err {
            libkernel_security::SecurityError::Eperm => Self::AccessDenied,
            libkernel_security::SecurityError::Efault
            | libkernel_security::SecurityError::Einval => Self::InvalidArgument,
        }
    }
}
