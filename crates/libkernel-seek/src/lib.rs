//! Pure-safe regular-file seek arithmetic, append cursor selection, and
//! page/splice transfer chunk sizing.
//!
//! Fixes the signed negation overflow (`-i64::MIN`) by using `unsigned_abs()`
//! for negative relative offsets, proven panic-free under Kani.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Default splice scratch buffer size for regular files.
pub const SPLICE_BUF_SZ: usize = 32;

/// Origin used to resolve a new file cursor position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeekOrigin {
    /// Absolute offset from byte 0 (`SEEK_SET`).
    Start(u64),
    /// Signed offset relative to the current end of file (`SEEK_END`).
    End(i64),
    /// Signed offset relative to the current cursor (`SEEK_CUR`).
    Current(i64),
}

/// Adds a signed offset to an unsigned cursor with saturation and zero risk of
/// signed negation overflow on `i64::MIN`.
#[must_use]
pub const fn saturating_add_signed(base: u64, delta: i64) -> u64 {
    if delta >= 0 {
        base.saturating_add(delta as u64)
    } else {
        base.saturating_sub(delta.unsigned_abs())
    }
}

/// Computes the updated cursor position for a seek request.
#[must_use]
pub const fn resolve_seek(current_pos: u64, file_size: u64, origin: SeekOrigin) -> u64 {
    match origin {
        SeekOrigin::Start(pos) => pos,
        SeekOrigin::End(delta) => saturating_add_signed(file_size, delta),
        SeekOrigin::Current(delta) => saturating_add_signed(current_pos, delta),
    }
}

/// Returns the bounded chunk size `min(limit, remaining)`.
#[must_use]
pub const fn bounded_chunk_size(limit: usize, remaining: usize) -> usize {
    if limit < remaining { limit } else { remaining }
}

/// Selects the starting offset for a write under optional `O_APPEND`.
#[must_use]
pub const fn write_start_pos(current_pos: u64, file_size: u64, append: bool) -> u64 {
    if append { file_size } else { current_pos }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saturating_add_signed_handles_extremes() {
        assert_eq!(saturating_add_signed(10, 5), 15);
        assert_eq!(saturating_add_signed(10, -4), 6);
        assert_eq!(saturating_add_signed(10, -50), 0);
        assert_eq!(saturating_add_signed(u64::MAX - 2, 10), u64::MAX);
        assert_eq!(saturating_add_signed(100, i64::MIN), 0);
        assert_eq!(saturating_add_signed(u64::MAX, i64::MIN), (i64::MAX) as u64);
    }

    #[test]
    fn resolve_seek_modes() {
        assert_eq!(resolve_seek(50, 200, SeekOrigin::Start(7)), 7);
        assert_eq!(resolve_seek(50, 200, SeekOrigin::End(-20)), 180);
        assert_eq!(resolve_seek(50, 200, SeekOrigin::End(20)), 220);
        assert_eq!(resolve_seek(50, 200, SeekOrigin::Current(-10)), 40);
        assert_eq!(resolve_seek(50, 200, SeekOrigin::Current(i64::MIN)), 0);
    }

    #[test]
    fn chunk_size_bounds() {
        assert_eq!(bounded_chunk_size(SPLICE_BUF_SZ, 10), 10);
        assert_eq!(bounded_chunk_size(SPLICE_BUF_SZ, 100), SPLICE_BUF_SZ);
        assert_eq!(bounded_chunk_size(4096, 0), 0);
    }

    #[test]
    fn write_start_pos_respects_append() {
        assert_eq!(write_start_pos(12, 99, false), 12);
        assert_eq!(write_start_pos(12, 99, true), 99);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_saturating_add_signed_panic_free_and_directional() {
        let base: u64 = kani::any();
        let delta: i64 = kani::any();
        let out = saturating_add_signed(base, delta);
        if delta >= 0 {
            assert!(out >= base);
        } else {
            assert!(out <= base);
        }
    }

    #[kani::proof]
    fn kani_bounded_chunk_size_respects_both() {
        let limit: usize = kani::any();
        let rem: usize = kani::any();
        let c = bounded_chunk_size(limit, rem);
        assert!(c <= limit && c <= rem);
    }
}
