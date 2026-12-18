//! Pure-safe `#![no_std]` NT synchronization object semantics matching Linux
//! `drivers/misc/ntsync.c` and its `<linux/ntsync.h>` uAPI:
//! - [`uapi`]: argument structs and ioctl numbers.
//! - [`object`]: semaphore, mutex (owner, recursion count, abandonment) and
//!   manual/auto-reset event state transitions, plus all-or-nothing
//!   `WAIT_ALL` acquisition.
//! - [`device`]: one `/dev/ntsync` instance with queued wait-any, wait-all
//!   and alert waiters that state changes hand objects to directly.
//!
//! Nothing here locks, sleeps or touches user memory; the kernel driver
//! serializes calls and does the copying, sleeping and timeouts.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod device;
pub mod object;
pub mod uapi;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, not(loom)))]
mod tests;

#[cfg(all(test, not(loom)))]
mod model_tests;

#[cfg(all(test, loom))]
mod loom_tests;

/// Errors with the errno Linux `ntsync` returns for them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NtsyncError {
    /// `EINVAL`: bad arguments, wrong object type, or an unknown object.
    InvalidArgument,
    /// `EPERM`: the caller does not own the mutex.
    NotOwner,
    /// `EOVERFLOW`: a semaphore release would exceed its maximum.
    Overflow,
}

impl NtsyncError {
    /// The positive Linux errno.
    pub const fn errno(self) -> i32 {
        match self {
            Self::InvalidArgument => 22,
            Self::NotOwner => 1,
            Self::Overflow => 75,
        }
    }
}

/// Positive Linux `EOWNERDEAD`, returned by a successful wait that acquired
/// an abandoned mutex and by `NTSYNC_IOC_MUTEX_READ` on one.
pub const EOWNERDEAD: i32 = 130;
