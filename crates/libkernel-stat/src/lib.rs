//! Pure-safe Linux `statx(2)` and `statfs(2)` bitmasks, attributes, `fsid`
//! splitting, fragment-size fallback, and timestamp conversion.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use bitflags::bitflags;
use core::time::Duration;

bitflags! {
    /// Request and reply bitmask for `statx(2)`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct StatXMask: u32 {
        /// File type bits in `stx_mode`.
        const STATX_TYPE = 0x0001;
        /// Permission bits in `stx_mode`.
        const STATX_MODE = 0x0002;
        /// Link count (`stx_nlink`).
        const STATX_NLINK = 0x0004;
        /// Owner user ID (`stx_uid`).
        const STATX_UID = 0x0008;
        /// Owner group ID (`stx_gid`).
        const STATX_GID = 0x0010;
        /// Last access time (`stx_atime`).
        const STATX_ATIME = 0x0020;
        /// Last modification time (`stx_mtime`).
        const STATX_MTIME = 0x0040;
        /// Last status change time (`stx_ctime`).
        const STATX_CTIME = 0x0080;
        /// Inode number (`stx_ino`).
        const STATX_INO = 0x0100;
        /// Logical file size (`stx_size`).
        const STATX_SIZE = 0x0200;
        /// Allocated 512-byte blocks (`stx_blocks`).
        const STATX_BLOCKS = 0x0400;
        /// All basic POSIX stat fields.
        const STATX_BASIC_STATS = 0x07ff;
        /// Creation/birth time (`stx_btime`).
        const STATX_BTIME = 0x0800;
        /// Basic stats plus birth time.
        const STATX_ALL = 0x0fff;
        /// Mount ID (`stx_mnt_id`).
        const STATX_MNT_ID = 0x1000;
        /// Direct I/O alignment fields.
        const STATX_DIOALIGN = 0x2000;
        /// Unique 64-bit mount ID.
        const STATX_MNT_ID_UNIQUE = 0x4000;
        /// Subvolume ID (`stx_subvol`).
        const STATX_SUBVOL = 0x8000;
        /// Atomic write capabilities.
        const STATX_WRITE_ATOMIC = 0x10000;
    }

    /// Attribute flags reported by `statx(2)`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct StatXAttr: u64 {
        /// File is compressed.
        const STATX_ATTR_COMPRESSED = 0x0004;
        /// File is immutable.
        const STATX_ATTR_IMMUTABLE = 0x0010;
        /// File is append-only.
        const STATX_ATTR_APPEND = 0x0020;
        /// File is excluded from backup dumps.
        const STATX_ATTR_NODUMP = 0x0040;
        /// File is encrypted.
        const STATX_ATTR_ENCRYPTED = 0x0800;
        /// Directory is an automount point.
        const STATX_ATTR_AUTOMOUNT = 0x1000;
        /// Entry is the root of a mount.
        const STATX_ATTR_MOUNT_ROOT = 0x2000;
        /// File is protected by fs-verity.
        const STATX_ATTR_VERITY = 0x100000;
        /// File uses DAX direct access.
        const STATX_ATTR_DAX = 0x200000;
        /// File bypasses security checks.
        const STATX_ATTR_NOSECURITY = 0x00400000;
    }
}

/// Splits a 64-bit filesystem ID into Linux `fsid_t` `[low, high]` words.
#[must_use]
pub const fn fsid_words(value: u64) -> [i32; 2] {
    [value as u32 as i32, (value >> 32) as u32 as i32]
}

/// Returns `fragment_size`, falling back to `block_size` when zero.
#[must_use]
pub const fn effective_frsize(block_size: u64, fragment_size: u64) -> u64 {
    if fragment_size == 0 {
        block_size
    } else {
        fragment_size
    }
}

/// Converts a [`Duration`] into `(tv_sec, tv_nsec)` matching `struct statx_timestamp`.
#[must_use]
pub const fn duration_to_statx_ts(duration: Duration) -> (i64, u32) {
    (duration.as_secs() as i64, duration.subsec_nanos())
}

/// Combines `stx_mode` file-type and permission bits according to `mask`.
#[must_use]
pub const fn statx_mode_for_mask(
    mask: StatXMask,
    file_type_bits: u32,
    perm_bits: u32,
) -> (u32, u16) {
    let mut out_mask = 0u32;
    let mut out_mode = 0u16;
    if mask.contains(StatXMask::STATX_TYPE) {
        out_mask |= StatXMask::STATX_TYPE.bits();
        out_mode = file_type_bits as u16;
    }
    if mask.contains(StatXMask::STATX_MODE) {
        out_mask |= StatXMask::STATX_MODE.bits();
        out_mode |= perm_bits as u16;
    }
    (out_mask, out_mode)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fsid_and_frsize_helpers() {
        assert_eq!(
            fsid_words(0x89ab_cdef_0123_4567),
            [0x0123_4567, 0x89ab_cdefu32 as i32]
        );
        assert_eq!(effective_frsize(4096, 0), 4096);
        assert_eq!(effective_frsize(4096, 512), 512);
        assert_eq!(duration_to_statx_ts(Duration::new(12, 345)), (12, 345));
    }

    #[test]
    fn statx_mode_mask_selection() {
        let (m, mode) = statx_mode_for_mask(StatXMask::STATX_TYPE, 0o100000, 0o644);
        assert_eq!(m, StatXMask::STATX_TYPE.bits());
        assert_eq!(mode, 0o100000u32 as u16);

        let (m, mode) = statx_mode_for_mask(
            StatXMask::STATX_TYPE | StatXMask::STATX_MODE,
            0o100000,
            0o644,
        );
        assert_eq!(m, (StatXMask::STATX_TYPE | StatXMask::STATX_MODE).bits());
        assert_eq!(mode, (0o100000u32 | 0o644) as u16);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_fsid_round_trip() {
        let id: u64 = kani::any();
        let [lo, hi] = fsid_words(id);
        let rebuilt = (lo as u32 as u64) | ((hi as u32 as u64) << 32);
        assert_eq!(rebuilt, id);
    }

    #[kani::proof]
    fn kani_effective_frsize_non_zero_when_block_non_zero() {
        let bs: u64 = kani::any();
        let fs: u64 = kani::any();
        let eff = effective_frsize(bs, fs);
        if fs == 0 {
            assert_eq!(eff, bs);
        } else {
            assert_eq!(eff, fs);
        }
    }
}
