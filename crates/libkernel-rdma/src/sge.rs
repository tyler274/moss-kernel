//! Single-fetch scatter-gather decoding and overflow-checked IOVA bounds.

use crate::RdmaError;
use crate::handle::Key;
use libkernel_security::toctou::CopyOnceSlice;
use libkernel_security::uaccess::validate_user_slice;

/// Largest scatter-gather list accepted per work request.
pub const MAX_SGE: usize = 32;

/// Largest message length (`2^31` bytes, the InfiniBand limit).
pub const MAX_MSG_LEN: u64 = 1 << 31;

/// Size of `struct ib_uverbs_sge` (`u64 addr; u32 length; u32 lkey`).
pub const UVERBS_SGE_SIZE: usize = 16;

/// One `ib_uverbs_sge`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sge {
    /// Start IOVA.
    pub addr: u64,
    /// Length in bytes.
    pub length: u32,
    /// Local key of the region the entry must lie in.
    pub lkey: Key,
}

impl Sge {
    /// Reads one `ib_uverbs_sge` from a kernel-owned snapshot.
    pub fn take(src: &mut CopyOnceSlice<'_>) -> Result<Self, RdmaError> {
        Ok(Self {
            addr: src.take_u64_le()?,
            length: src.take_u32_le()?,
            lkey: Key(src.take_u32_le()?),
        })
    }

    /// Exclusive end IOVA, failing on overflow.
    pub const fn end(self) -> Result<u64, RdmaError> {
        match self.addr.checked_add(self.length as u64) {
            Some(end) => Ok(end),
            None => Err(RdmaError::OutOfBounds),
        }
    }
}

/// IOVA range covered by a registered region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IovaRange {
    start: u64,
    len: u64,
}

impl IovaRange {
    /// Builds a range, rejecting zero length and wraparound past `u64::MAX`.
    pub const fn new(start: u64, len: u64) -> Result<Self, RdmaError> {
        if len == 0 || start.checked_add(len).is_none() {
            return Err(RdmaError::OutOfBounds);
        }
        Ok(Self { start, len })
    }

    /// Validates a user virtual range for `ibv_reg_mr` through the shared uaccess checks.
    pub fn user(start: u64, len: u64) -> Result<Self, RdmaError> {
        let len_usize = usize::try_from(len).map_err(|_| RdmaError::OutOfBounds)?;
        validate_user_slice(start, len_usize).map_err(|_| RdmaError::OutOfBounds)?;
        Self::new(start, len)
    }

    /// First IOVA.
    pub const fn start(self) -> u64 {
        self.start
    }

    /// Length in bytes.
    pub const fn len(self) -> u64 {
        self.len
    }

    /// Always `false`: zero-length ranges are rejected on construction.
    pub const fn is_empty(self) -> bool {
        false
    }

    /// Exclusive end. Cannot overflow by construction.
    pub const fn end(self) -> u64 {
        self.start + self.len
    }

    /// True if `[addr, addr + len)` lies within the range. A zero-length access is
    /// accepted only at an address inside or at the end of the range.
    pub const fn contains(self, addr: u64, len: u64) -> bool {
        match addr.checked_add(len) {
            Some(end) => addr >= self.start && end <= self.end(),
            None => false,
        }
    }

    /// Number of `PAGE_SIZE` pages spanned, counting partial first and last pages.
    pub const fn pages(self) -> u64 {
        let first = self.start / crate::quota::PAGE_SIZE;
        let last = (self.end() - 1) / crate::quota::PAGE_SIZE;
        last - first + 1
    }
}

/// Decodes `num_sge` entries from a snapshot and returns the summed message length.
/// Rejects more than [`MAX_SGE`] entries, per-entry IOVA wraparound, and totals above
/// [`MAX_MSG_LEN`]. `out` receives the decoded entries.
pub fn decode_sge_list(
    src: &mut CopyOnceSlice<'_>,
    num_sge: u32,
    out: &mut [Sge; MAX_SGE],
) -> Result<(usize, u64), RdmaError> {
    let count = usize::try_from(num_sge).map_err(|_| RdmaError::InvalidArgument)?;
    if count > MAX_SGE {
        return Err(RdmaError::InvalidArgument);
    }
    let mut total: u64 = 0;
    for slot in out.iter_mut().take(count) {
        let sge = Sge::take(src)?;
        sge.end()?;
        total = total
            .checked_add(u64::from(sge.length))
            .ok_or(RdmaError::OutOfBounds)?;
        if total > MAX_MSG_LEN {
            return Err(RdmaError::OutOfBounds);
        }
        *slot = sge;
    }
    Ok((count, total))
}
