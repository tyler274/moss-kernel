//! Pure-safe Linux `asm-generic/statfs.h` 64-bit ABI layout constants and
//! `f_frsize`/`f_fsid` normalization helpers (`statfs(2)` / `fstatfs(2)`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Size in bytes of Linux 64-bit `struct statfs`.
pub const STATFS_SIZE_BYTES: usize = 120;
/// Alignment in bytes of Linux 64-bit `struct statfs`.
pub const STATFS_ALIGN_BYTES: usize = 8;
/// Byte offset of `f_type`.
pub const STATFS_OFF_TYPE: usize = 0;
/// Byte offset of `f_bsize`.
pub const STATFS_OFF_BSIZE: usize = 8;
/// Byte offset of `f_blocks`.
pub const STATFS_OFF_BLOCKS: usize = 16;
/// Byte offset of `f_fsid`.
pub const STATFS_OFF_FSID: usize = 56;
/// Byte offset of `f_namelen`.
pub const STATFS_OFF_NAMELEN: usize = 64;
/// Byte offset of `f_flags`.
pub const STATFS_OFF_FLAGS: usize = 80;
/// Byte offset of `f_spare`.
pub const STATFS_OFF_SPARE: usize = 88;

/// Returns `fragment_size` when non-zero, otherwise falls back to `block_size`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        ret == if fragment_size == 0 { block_size } else { fragment_size }
))]
#[must_use]
pub const fn normalize_frsize(block_size: u64, fragment_size: u64) -> u64 {
    if fragment_size == 0 {
        block_size
    } else {
        fragment_size
    }
}

/// Splits a 64-bit filesystem ID into Linux's `f_fsid.val: [i32; 2]` pair.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        ret[0] == id as i32,
        ret[1] == (id >> 32) as i32,
))]
#[must_use]
pub const fn split_fsid_i32(id: u64) -> [i32; 2] {
    [id as i32, (id >> 32) as i32]
}

/// Joins Linux's `f_fsid.val: [i32; 2]` pair back into a 64-bit filesystem ID.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        ret == ((((words[1] as u32) as u64) << 32) | ((words[0] as u32) as u64)),
))]
#[must_use]
pub const fn join_fsid_i32(words: [i32; 2]) -> u64 {
    (((words[1] as u32) as u64) << 32) | ((words[0] as u32) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_offsets_are_strictly_ordered() {
        const {
            assert!(STATFS_OFF_TYPE < STATFS_OFF_BSIZE);
            assert!(STATFS_OFF_BSIZE < STATFS_OFF_BLOCKS);
            assert!(STATFS_OFF_BLOCKS < STATFS_OFF_FSID);
            assert!(STATFS_OFF_FSID < STATFS_OFF_NAMELEN);
            assert!(STATFS_OFF_NAMELEN < STATFS_OFF_FLAGS);
            assert!(STATFS_OFF_FLAGS < STATFS_OFF_SPARE);
            assert!(STATFS_OFF_SPARE < STATFS_SIZE_BYTES);
            assert!(STATFS_SIZE_BYTES.is_multiple_of(STATFS_ALIGN_BYTES));
        }
    }

    #[test]
    fn normalize_frsize_falls_back_to_block_size() {
        assert_eq!(normalize_frsize(4096, 0), 4096);
        assert_eq!(normalize_frsize(4096, 512), 512);
    }

    #[test]
    fn fsid_round_trip_preserves_all_bits() {
        for id in [0u64, 1, 0x89ab_cdef_0123_4567, u64::MAX] {
            let words = split_fsid_i32(id);
            assert_eq!(join_fsid_i32(words), id);
        }
    }

    #[test]
    fn fsid_word_order_matches_linux_abi() {
        let words = split_fsid_i32(0x89ab_cdef_0123_4567);
        assert_eq!(words, [0x0123_4567, 0x89ab_cdefu32 as i32]);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_statfs_fsid_and_frsize_sound() {
        let id: u64 = kani::any();
        assert_eq!(join_fsid_i32(split_fsid_i32(id)), id);
        let bsize: u64 = kani::any();
        let frsize: u64 = kani::any();
        let eff = normalize_frsize(bsize, frsize);
        if frsize == 0 {
            assert_eq!(eff, bsize);
        } else {
            assert_eq!(eff, frsize);
        }
    }
}
