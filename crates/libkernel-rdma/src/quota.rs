//! Pin accounting against `RLIMIT_MEMLOCK` and the partition `ArenaQuota`.
//!
//! A [`PinCharge`] is taken before any page is pinned and refunds both budgets when it is
//! dropped. The per-`mm` memlock account mirrors Linux `mm->pinned_vm` checked against
//! `RLIMIT_MEMLOCK` (bypassed by `CAP_IPC_LOCK`); the partition quota is the same
//! `ArenaQuota` that bounds the partition's allocations, so one tenant cannot pin memory
//! another partition was promised.

extern crate alloc;

use crate::RdmaError;
use alloc::sync::Arc;
use core::fmt;
use elymalloc_core::ArenaQuota;

#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering};

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, Ordering};

/// Page size used for pin accounting.
pub const PAGE_SIZE: u64 = 4096;

/// Per-`mm` pinned page counter checked against `RLIMIT_MEMLOCK`.
#[derive(Debug)]
pub struct MemlockAccount {
    pinned_pages: AtomicU64,
}

impl Default for MemlockAccount {
    fn default() -> Self {
        Self::new()
    }
}

impl MemlockAccount {
    /// Creates an account with nothing pinned.
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Self {
            pinned_pages: AtomicU64::new(0),
        }
    }

    /// Creates an account with nothing pinned.
    #[cfg(loom)]
    pub fn new() -> Self {
        Self {
            pinned_pages: AtomicU64::new(0),
        }
    }

    /// Pages currently charged.
    pub fn pinned_pages(&self) -> u64 {
        self.pinned_pages.load(Ordering::Acquire)
    }

    fn try_charge(&self, pages: u64, limit_pages: Option<u64>) -> bool {
        let mut cur = self.pinned_pages.load(Ordering::Relaxed);
        loop {
            let Some(next) = cur.checked_add(pages) else {
                return false;
            };
            if limit_pages.is_some_and(|limit| next > limit) {
                return false;
            }
            match self
                .pinned_pages
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    fn release(&self, pages: u64) {
        let prev = self.pinned_pages.fetch_sub(pages, Ordering::AcqRel);
        debug_assert!(prev >= pages, "MemlockAccount underflow");
    }
}

/// Limits applied to one pin request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinLimits {
    /// `RLIMIT_MEMLOCK` in bytes; `None` for `RLIM_INFINITY`.
    pub memlock_bytes: Option<u64>,
    /// Caller holds `CAP_IPC_LOCK`, which bypasses `RLIMIT_MEMLOCK` but not the partition
    /// quota.
    pub cap_ipc_lock: bool,
}

impl PinLimits {
    fn memlock_pages(self) -> Option<u64> {
        if self.cap_ipc_lock {
            return None;
        }
        self.memlock_bytes.map(|bytes| bytes / PAGE_SIZE)
    }
}

/// Converts a page count to bytes, failing on overflow or a count `usize` cannot hold.
pub fn pages_to_bytes(pages: u64) -> Result<usize, RdmaError> {
    let bytes = pages
        .checked_mul(PAGE_SIZE)
        .ok_or(RdmaError::QuotaExceeded)?;
    usize::try_from(bytes).map_err(|_| RdmaError::QuotaExceeded)
}

/// Charge for `pages` pinned pages against both budgets. Dropping it refunds both.
pub struct PinCharge {
    memlock: Arc<MemlockAccount>,
    partition: Arc<ArenaQuota>,
    pages: u64,
}

impl fmt::Debug for PinCharge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinCharge")
            .field("pages", &self.pages)
            .finish_non_exhaustive()
    }
}

impl PinCharge {
    /// Charges `pages` against `memlock` and `partition`. Either budget failing leaves
    /// both unchanged.
    pub fn try_new(
        memlock: &Arc<MemlockAccount>,
        partition: &Arc<ArenaQuota>,
        pages: u64,
        limits: PinLimits,
    ) -> Result<Self, RdmaError> {
        if pages == 0 {
            return Err(RdmaError::InvalidArgument);
        }
        let bytes = pages_to_bytes(pages)?;
        if !memlock.try_charge(pages, limits.memlock_pages()) {
            return Err(RdmaError::QuotaExceeded);
        }
        if !partition.try_charge(bytes) {
            memlock.release(pages);
            return Err(RdmaError::QuotaExceeded);
        }
        Ok(Self {
            memlock: Arc::clone(memlock),
            partition: Arc::clone(partition),
            pages,
        })
    }

    /// Number of pages charged.
    pub fn pages(&self) -> u64 {
        self.pages
    }
}

impl Drop for PinCharge {
    fn drop(&mut self) {
        self.memlock.release(self.pages);
        if let Ok(bytes) = pages_to_bytes(self.pages) {
            self.partition.release(bytes);
        }
    }
}
