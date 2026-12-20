//! Pure-safe POSIX `stat(2)` / `newfstatat(2)` mode composition and timestamp
//! conversion helpers.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use core::time::Duration;

/// Expected `sizeof(struct stat)` on Linux `x86_64`.
pub const STAT_SIZE_X86_64: usize = 144;
/// Expected `offsetof(struct stat, st_nlink)` on Linux `x86_64`.
pub const STAT_OFF_NLINK_X86_64: usize = 16;
/// Expected `offsetof(struct stat, st_mode)` on Linux `x86_64`.
pub const STAT_OFF_MODE_X86_64: usize = 24;
/// Expected `offsetof(struct stat, st_size)` on Linux `x86_64`.
pub const STAT_OFF_SIZE_X86_64: usize = 48;
/// Expected `offsetof(struct stat, st_atime)` on Linux `x86_64`.
pub const STAT_OFF_ATIME_X86_64: usize = 72;

/// Combines POSIX permission bits and file-type bits into `st_mode`.
#[must_use]
pub const fn combine_stat_mode(perm_bits: u16, file_type_bits: u32) -> u32 {
    (perm_bits as u32) | file_type_bits
}

/// Converts a [`Duration`] into `(tv_sec, tv_nsec)` suitable for `struct stat`.
#[must_use]
pub const fn duration_to_stat_ts(duration: Duration) -> (i64, u64) {
    (duration.as_secs() as i64, duration.subsec_nanos() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combines_file_type_and_permissions() {
        assert_eq!(combine_stat_mode(0o644, 0o100_000), 0o100_644);
        assert_eq!(combine_stat_mode(0o755, 0o040_000), 0o040_755);
    }

    #[test]
    fn converts_duration_to_timespec_pair() {
        assert_eq!(duration_to_stat_ts(Duration::ZERO), (0, 0));
        assert_eq!(
            duration_to_stat_ts(Duration::new(123, 999_999_999)),
            (123, 999_999_999)
        );
    }

    #[test]
    fn x86_64_layout_constants_ordered() {
        const {
            assert!(STAT_OFF_NLINK_X86_64 < STAT_OFF_MODE_X86_64);
            assert!(STAT_OFF_MODE_X86_64 < STAT_OFF_SIZE_X86_64);
            assert!(STAT_OFF_SIZE_X86_64 < STAT_OFF_ATIME_X86_64);
            assert!(STAT_OFF_ATIME_X86_64 < STAT_SIZE_X86_64);
        }
    }

    #[test]
    fn mode_preserves_low_bits() {
        let mode = combine_stat_mode(0o4750, 0o100_000);
        assert_eq!(mode & 0o7777, 0o4750);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_combine_stat_mode_preserves_perms() {
        let perms: u16 = kani::any();
        let ftype: u32 = kani::any();
        let mode = combine_stat_mode(perms, ftype);
        assert_eq!(mode & (perms as u32), perms as u32);
        assert_eq!(mode & ftype, ftype);
    }
}
