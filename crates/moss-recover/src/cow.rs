//! `VMA_CHECKPOINT_COW` scoped dirty-page snapshot and rollback model.
//!
//! Pure-safe `#![no_std]` transactional memory model:
//! - Writes inside an active checkpoint snapshot each touched page's original
//!   pre-checkpoint bytes **once** before mutation.
//! - Exceeding `max_dirty_pages` fails closed with [`CowError::DirtyQuotaExceeded`]
//!   without modifying the target page.
//! - [`CowVmaRegion::rollback`] deterministically restores every dirtied page
//!   byte-for-byte to its exact pre-checkpoint state.
//! - [`CowVmaRegion::commit`] discards undo snapshots and retains all writes.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::abi::{VMA_CHECKPOINT_ACTIVE, VMA_CHECKPOINT_COMMITTED, VMA_CHECKPOINT_COW};

/// Errors returned by [`CowVmaRegion`] checkpoint operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CowError {
    /// Page size is zero or not a power of two, or page count is zero.
    InvalidGeometry,
    /// Offset/length range overflows or extends beyond the VMA backing region.
    OutOfBounds,
    /// A checkpoint scope is already active (nesting refused).
    AlreadyActive,
    /// No checkpoint scope is currently active.
    NotActive,
    /// Touching another page would exceed the configured `max_dirty_pages` quota.
    DirtyQuotaExceeded,
}

impl fmt::Display for CowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidGeometry => f.write_str("invalid VMA_CHECKPOINT_COW geometry"),
            Self::OutOfBounds => f.write_str("VMA access out of bounds"),
            Self::AlreadyActive => f.write_str("VMA checkpoint scope already active"),
            Self::NotActive => f.write_str("no active VMA checkpoint scope"),
            Self::DirtyQuotaExceeded => f.write_str("VMA dirty-page checkpoint quota exceeded"),
        }
    }
}

/// Summary returned by [`CowVmaRegion::rollback`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollbackStats {
    /// Scope ID that was rolled back.
    pub scope_id: u64,
    /// Number of unique pages restored from COW snapshots.
    pub restored_pages: usize,
    /// Total bytes restored (`restored_pages * page_size`).
    pub restored_bytes: usize,
}

/// Scoped copy-on-write dirty-page region implementing `VMA_CHECKPOINT_COW`.
pub struct CowVmaRegion {
    page_size: usize,
    num_pages: usize,
    memory: Vec<u8>,
    flags: u64,
    active_scope: Option<u64>,
    max_dirty_pages: usize,
    dirty_pages: usize,
    snapshots: Vec<Option<Vec<u8>>>,
}

impl CowVmaRegion {
    /// Allocates a zero-initialized `num_pages * page_size` VMA region.
    pub fn new(page_size: usize, num_pages: usize) -> Result<Self, CowError> {
        if page_size == 0 || !page_size.is_power_of_two() || num_pages == 0 {
            return Err(CowError::InvalidGeometry);
        }
        let total = page_size
            .checked_mul(num_pages)
            .ok_or(CowError::InvalidGeometry)?;
        Ok(Self {
            page_size,
            num_pages,
            memory: vec![0u8; total],
            flags: VMA_CHECKPOINT_COW,
            active_scope: None,
            max_dirty_pages: 0,
            dirty_pages: 0,
            snapshots: vec![None; num_pages],
        })
    }

    /// Returns the VMA flag bits (`VMA_CHECKPOINT_*`).
    #[must_use]
    pub const fn flags(&self) -> u64 {
        self.flags
    }

    /// Returns the configured page size in bytes.
    #[must_use]
    pub const fn page_size(&self) -> usize {
        self.page_size
    }

    /// Returns the total byte capacity of the region.
    #[must_use]
    pub fn len(&self) -> usize {
        self.memory.len()
    }

    /// Returns `true` if the backing region is empty (always `false` for valid regions).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.memory.is_empty()
    }

    /// Returns the number of unique pages snapshotted in the active checkpoint.
    #[must_use]
    pub const fn dirty_page_count(&self) -> usize {
        self.dirty_pages
    }

    /// Returns `true` when an uncommitted checkpoint scope is active.
    #[must_use]
    pub const fn is_checkpoint_active(&self) -> bool {
        self.active_scope.is_some()
    }

    /// Begins a new `VMA_CHECKPOINT_COW` scope capped at `max_dirty_pages` pages.
    pub fn begin_checkpoint(
        &mut self,
        scope_id: u64,
        max_dirty_pages: usize,
    ) -> Result<(), CowError> {
        if self.active_scope.is_some() {
            return Err(CowError::AlreadyActive);
        }
        self.active_scope = Some(scope_id);
        self.max_dirty_pages = max_dirty_pages;
        self.dirty_pages = 0;
        self.snapshots.fill(None);
        self.flags = (self.flags & !VMA_CHECKPOINT_COMMITTED) | VMA_CHECKPOINT_ACTIVE;
        Ok(())
    }

    /// Reads bytes from `[offset, offset + out.len())`.
    pub fn read_slice(&self, offset: usize, out: &mut [u8]) -> Result<(), CowError> {
        let end = offset.checked_add(out.len()).ok_or(CowError::OutOfBounds)?;
        if end > self.memory.len() {
            return Err(CowError::OutOfBounds);
        }
        out.copy_from_slice(&self.memory[offset..end]);
        Ok(())
    }

    /// Writes `data` at `offset`, snapshotting any newly dirtied pages first.
    ///
    /// Atomic with respect to `max_dirty_pages`: if the write would exceed the
    /// quota, no page is snapshotted and no byte in `self.memory` is modified.
    pub fn write_slice(&mut self, offset: usize, data: &[u8]) -> Result<(), CowError> {
        let end = offset
            .checked_add(data.len())
            .ok_or(CowError::OutOfBounds)?;
        if end > self.memory.len() {
            return Err(CowError::OutOfBounds);
        }
        if data.is_empty() {
            return Ok(());
        }

        if self.active_scope.is_some() {
            let first_page = offset / self.page_size;
            let last_page = (end - 1) / self.page_size;
            if last_page >= self.num_pages {
                return Err(CowError::OutOfBounds);
            }

            // Pre-flight quota check before taking any snapshots or mutating bytes.
            let mut new_pages = 0usize;
            let mut p = first_page;
            while p <= last_page {
                if self.snapshots[p].is_none() {
                    new_pages = new_pages
                        .checked_add(1)
                        .ok_or(CowError::DirtyQuotaExceeded)?;
                }
                p += 1;
            }
            let projected = self
                .dirty_pages
                .checked_add(new_pages)
                .ok_or(CowError::DirtyQuotaExceeded)?;
            if projected > self.max_dirty_pages {
                return Err(CowError::DirtyQuotaExceeded);
            }

            p = first_page;
            while p <= last_page {
                if self.snapshots[p].is_none() {
                    let base = p * self.page_size;
                    let saved = self.memory[base..base + self.page_size].to_vec();
                    self.snapshots[p] = Some(saved);
                    self.dirty_pages += 1;
                }
                p += 1;
            }
        }

        self.memory[offset..end].copy_from_slice(data);
        Ok(())
    }

    /// Commits the active checkpoint, discarding undo snapshots and keeping all writes.
    pub fn commit(&mut self) -> Result<u64, CowError> {
        let scope_id = self.active_scope.take().ok_or(CowError::NotActive)?;
        self.snapshots.fill(None);
        self.dirty_pages = 0;
        self.max_dirty_pages = 0;
        self.flags = (self.flags & !VMA_CHECKPOINT_ACTIVE) | VMA_CHECKPOINT_COMMITTED;
        Ok(scope_id)
    }

    /// Rolls back the active checkpoint, restoring every dirtied page verbatim.
    pub fn rollback(&mut self) -> Result<RollbackStats, CowError> {
        let scope_id = self.active_scope.take().ok_or(CowError::NotActive)?;
        let restored_pages = self.dirty_pages;
        let restored_bytes = restored_pages.saturating_mul(self.page_size);
        let mut p = 0usize;
        while p < self.num_pages {
            if let Some(saved) = self.snapshots[p].take() {
                let base = p * self.page_size;
                self.memory[base..base + self.page_size].copy_from_slice(&saved);
            }
            p += 1;
        }
        self.dirty_pages = 0;
        self.max_dirty_pages = 0;
        self.flags &= !VMA_CHECKPOINT_ACTIVE;
        Ok(RollbackStats {
            scope_id,
            restored_pages,
            restored_bytes,
        })
    }

    /// Borrows the raw backing slice (for read-only inspection and tests).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.memory
    }
}
