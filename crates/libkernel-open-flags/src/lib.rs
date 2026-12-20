//! Pure-safe open-file status flag (`F_SETFL`) merging helpers.
//!
//! Ensures immutable open flags (access mode, `PIDFD_THREAD` / `O_EXCL`,
//! `O_LARGEFILE`) are never clobbered when userspace calls `fcntl(F_SETFL)`.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Merges `requested` bits into `current`, updating only the bits in `mutable`.
#[must_use]
pub const fn merge_status_flags(current: u32, requested: u32, mutable: u32) -> u32 {
    (current & !mutable) | (requested & mutable)
}

/// Returns `true` if `current` and `requested` agree on all immutable bits.
#[must_use]
pub const fn immutable_bits_preserved(before: u32, after: u32, mutable: u32) -> bool {
    (before & !mutable) == (after & !mutable)
}

#[cfg(test)]
mod tests {
    use super::*;

    const O_APPEND: u32 = 0o2000;
    const O_NONBLOCK: u32 = 0o4000;
    const O_LARGEFILE: u32 = 0o100000;
    const O_RDWR: u32 = 0o2;
    const MUTABLE: u32 = O_APPEND | O_NONBLOCK;

    #[test]
    fn merges_only_mutable_bits() {
        let cur = O_RDWR | O_APPEND | O_LARGEFILE;
        let next = merge_status_flags(cur, O_NONBLOCK, MUTABLE);
        assert_eq!(next, O_RDWR | O_NONBLOCK | O_LARGEFILE);
        assert!(immutable_bits_preserved(cur, next, MUTABLE));
    }

    #[test]
    fn clears_mutable_bits_when_omitted() {
        let cur = O_RDWR | O_APPEND | O_NONBLOCK;
        let next = merge_status_flags(cur, O_LARGEFILE, MUTABLE);
        assert_eq!(next, O_RDWR);
        assert!(immutable_bits_preserved(cur, next, MUTABLE));
    }

    #[test]
    fn detects_immutable_bit_change() {
        assert!(!immutable_bits_preserved(O_RDWR, O_LARGEFILE, MUTABLE));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_merge_status_flags_preserves_immutable() {
        let current: u32 = kani::any();
        let requested: u32 = kani::any();
        let mutable: u32 = kani::any();
        let out = merge_status_flags(current, requested, mutable);
        assert!(immutable_bits_preserved(current, out, mutable));
        assert_eq!(out & mutable, requested & mutable);
    }
}
