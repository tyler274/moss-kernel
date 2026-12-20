//! Pure-safe Linux `copy_file_range(2)` argument validation, chunk sizing,
//! saturating offset advancement, and partial-progress error handling.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Error returned by `copy_file_range(2)` validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyRangeError {
    /// Non-zero flags, negative offset, or identical source/destination (`EINVAL`).
    InvalidValue,
}

/// Validates `copy_file_range(2)` flags (must be zero on Linux).
pub const fn validate_flags(flags: u32) -> Result<(), CopyRangeError> {
    if flags != 0 {
        return Err(CopyRangeError::InvalidValue);
    }
    Ok(())
}

/// Validates a signed file offset pointer value and converts it to `u64`.
pub const fn validate_signed_offset(raw: i64) -> Result<u64, CopyRangeError> {
    if raw < 0 {
        return Err(CopyRangeError::InvalidValue);
    }
    Ok(raw as u64)
}

/// Rejects copying a file descriptor onto itself.
pub const fn reject_same_file(same: bool) -> Result<(), CopyRangeError> {
    if same {
        return Err(CopyRangeError::InvalidValue);
    }
    Ok(())
}

/// Computes the next transfer chunk size bounded by `pipe_capacity`.
#[must_use]
pub const fn chunk_size_for_pipe(pipe_capacity: usize, remaining: usize) -> usize {
    if pipe_capacity < remaining {
        pipe_capacity
    } else {
        remaining
    }
}

/// Advances a file offset without wrapping past `u64::MAX`.
#[must_use]
pub const fn advance_offset(offset: u64, delta: usize) -> u64 {
    offset.saturating_add(delta as u64)
}

/// Resolves an I/O error after `total_written` bytes were already copied.
///
/// Linux returns the partial byte count when forward progress occurred and only
/// surfaces the error when zero bytes were transferred.
pub fn resolve_transfer_error<E>(total_written: usize, err: E) -> Result<usize, E> {
    if total_written > 0 {
        Ok(total_written)
    } else {
        Err(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_flags_offsets_and_same_file() {
        assert_eq!(validate_flags(0), Ok(()));
        assert_eq!(validate_flags(1), Err(CopyRangeError::InvalidValue));
        assert_eq!(validate_signed_offset(0), Ok(0));
        assert_eq!(validate_signed_offset(128), Ok(128));
        assert_eq!(
            validate_signed_offset(-1),
            Err(CopyRangeError::InvalidValue)
        );
        assert_eq!(reject_same_file(false), Ok(()));
        assert_eq!(reject_same_file(true), Err(CopyRangeError::InvalidValue));
    }

    #[test]
    fn chunking_offset_and_partial_progress() {
        assert_eq!(chunk_size_for_pipe(4096, 1024), 1024);
        assert_eq!(chunk_size_for_pipe(4096, 10_000), 4096);
        assert_eq!(advance_offset(u64::MAX - 2, 10), u64::MAX);
        assert_eq!(resolve_transfer_error(0, "io"), Err("io"));
        assert_eq!(resolve_transfer_error(64, "io"), Ok(64));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_chunk_size_bounded() {
        let cap: usize = kani::any();
        let rem: usize = kani::any();
        let chunk = chunk_size_for_pipe(cap, rem);
        assert!(chunk <= cap);
        assert!(chunk <= rem);
    }

    #[kani::proof]
    fn kani_advance_offset_monotonic() {
        let off: u64 = kani::any();
        let delta: usize = kani::any();
        assert!(advance_offset(off, delta) >= off);
    }
}
