//! Pure-safe `#![no_std]` `RT-M6` SEGV recovery SDK for Moss.
//!
//! Provides:
//! - [`abi`]: pinned 64-byte `#[repr(C)]` [`FaultReport`] (`struct moss_fault_info`)
//!   matching `include/moss/recover.h`, `PR_MOSS_*` `prctl(2)` constants, and
//!   `VMA_CHECKPOINT_COW` flags.
//! - [`scope`]: opt-in fail-closed [`RecoverController`] and [`catch_segv`] /
//!   [`catch_segv_with_cow`] (`catch_unwind` model for SEGV) with bounded
//!   rate-limit windows and monotone quarantine escalation.
//! - [`cow`]: pure-safe [`CowVmaRegion`] scoped dirty-page snapshot/rollback
//!   model implementing `VMA_CHECKPOINT_COW` semantics with strict dirty-page
//!   quotas and atomic commit/rollback guarantees.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod abi;
pub mod cow;
pub mod scope;

#[cfg(kani)]
mod kani_proofs;

pub use abi::{
    FaultAccessFlags, FaultKind, FaultReport, MOSS_FAULT_ACCESS_MASK, MOSS_FAULT_INFO_SIZE,
    MOSS_FAULT_INFO_VERSION, MOSS_RECOVER_ARMED, MOSS_RECOVER_CHECKPOINT,
    MOSS_RECOVER_RESTART_COLD, MOSS_RECOVER_RESTART_WARM, MossFaultPolicy, PR_MOSS_CHECKPOINT_COW,
    PR_MOSS_GET_FAULT_POLICY, PR_MOSS_SET_CHECKPOINT, PR_MOSS_SET_FAULT_POLICY, RecoverError,
    VMA_CHECKPOINT_ACTIVE, VMA_CHECKPOINT_COMMITTED, VMA_CHECKPOINT_COW,
};
pub use cow::{CowError, CowVmaRegion, RollbackStats};
pub use scope::{
    FaultDisposition, RecoverController, RecoverOutcome, RecoveryBudget, catch_segv,
    catch_segv_with_cow,
};
