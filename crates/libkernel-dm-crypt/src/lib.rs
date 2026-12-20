//! Pure-safe `#![no_std]` `dm-crypt` (`aes-xts-plain64`), LUKS2 header &
//! keyslot validator, and read-only XFS superblock/AG header validator.
//!
//! Targets Cyrene's encrypted storage layout:
//! - [`CYRENE_SWAP_BYTES`]: 512 GiB encrypted swap (`aes-xts-plain64`)
//! - [`CYRENE_SCRATCH_XFS_BYTES`]: 1.3 TiB encrypted XFS scratch volume
//!
//! Modules:
//! - [`crypto`]: pure-safe [`SecretKey`], [`zeroize_bytes`], [`ct_eq`],
//!   FIPS-197 [`Aes128`]/[`Aes256`], and FIPS 180-4 [`Sha256`]/[`Sha512`].
//! - [`xts`]: IEEE P1619 `aes-xts-plain64` sector cipher with GF(2^128) tweak
//!   doubling, ciphertext stealing, and overflow-checked sector ranges.
//! - [`luks2`]: LUKS2 binary header (`LUKS\xba\xbe` / `SKUL\xba\xbe` v2),
//!   SHA-256/SHA-512 checksum check, zero-alloc JSON metadata validator, and
//!   [`KeyslotTable`] with explicit zeroization on revoke/drop.
//! - [`dm`]: Linux `device-mapper` ioctl codec (`DM_VERSION`, `DM_TABLE_LOAD`,
//!   `DM_DEV_SUSPEND`), `"crypt"` target parser, and [`DmCryptSession`].
//! - [`xfs`]: read-only XFS `XFSB` superblock, `AGF`/`AGI`/`AGFL` headers,
//!   v2/v3 inode, extent, shortform directory, and CRC32C/bounds validator.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod crypto;
pub mod dm;
pub mod luks2;
pub mod xfs;
pub mod xts;

#[cfg(kani)]
mod kani_proofs;

pub use crypto::{Aes128, Aes256, SecretKey, Sha256, Sha512, ct_eq, is_all_zero, zeroize_bytes};
pub use dm::{
    CryptTargetParams, DM_ACTIVE_PRESENT_FLAG, DM_DEV_CREATE, DM_DEV_REMOVE, DM_DEV_STATUS,
    DM_DEV_SUSPEND, DM_INACTIVE_PRESENT_FLAG, DM_IOCTL_SIZE, DM_IOCTL_TYPE, DM_MAX_TYPE_NAME,
    DM_NAME_LEN, DM_READONLY_FLAG, DM_SUSPEND_FLAG, DM_TABLE_CLEAR, DM_TABLE_LOAD,
    DM_TARGET_SPEC_SIZE, DM_UUID_LEN, DM_VERSION, DM_VERSION_MAJOR, DM_VERSION_MINOR,
    DM_VERSION_PATCHLEVEL, DmCryptSession, DmCryptTable, DmIoctlError, DmIoctlHeader,
    DmTargetSpecHeader, dm_iowr, parse_crypt_target_params, wipe_param_buf,
};
pub use luks2::{
    KEYSLOT_AREA_ALIGN, KEYSLOTS_SIZE_ALIGN, KeyslotArea, KeyslotEntry, KeyslotTable,
    LUKS2_BIN_HDR_SIZE, LUKS2_CSUM_LEN, LUKS2_CSUM_OFFSET, LUKS2_MAGIC_PRIMARY,
    LUKS2_MAGIC_SECONDARY, LUKS2_MAX_HDR_SIZE, LUKS2_MIN_HDR_SIZE, LUKS2_VERSION,
    Luks2BinaryHeader, Luks2ChecksumAlg, Luks2Error, Luks2HeaderRole, Luks2MetadataSummary,
    MAX_JSON_DEPTH, MAX_KEYSLOTS, compute_header_checksum, is_valid_hdr_size, validate_header_pair,
    validate_json_metadata,
};
pub use xfs::{
    BlockDirIter, SfDirIter, XFS_AGF_CRC_OFFSET, XFS_AGF_MAGIC, XFS_AGFL_CRC_OFFSET,
    XFS_AGFL_MAGIC, XFS_AGFL_V5_HDR_LEN, XFS_AGI_CRC_OFFSET, XFS_AGI_MAGIC, XFS_BMAP_CRC_MAGIC,
    XFS_BMAP_EXTENT_BYTES, XFS_BMAP_MAGIC, XFS_BMBT_CRC_OFFSET, XFS_BMBT_LBLOCK_CRC_LEN,
    XFS_BMBT_LBLOCK_LEN, XFS_BMDR_HDR_LEN, XFS_BTREE_MAXLEVELS, XFS_DINODE_CRC_OFFSET,
    XFS_DINODE_MAGIC, XFS_DINODE_V2_LIT_OFFSET, XFS_DINODE_V3_LIT_OFFSET, XFS_DIR2_BLOCK_MAGIC,
    XFS_DIR2_BLOCK_TAIL_LEN, XFS_DIR2_DATA_HDR_LEN, XFS_DIR2_DATA_UNUSED_TAG,
    XFS_DIR2_LEAF_ENTRY_LEN, XFS_DIR3_BLOCK_MAGIC, XFS_DIR3_DATA_CRC_OFFSET, XFS_DIR3_DATA_HDR_LEN,
    XFS_MAX_BLOCK_SIZE, XFS_MAX_SECTOR_SIZE, XFS_MIN_BLOCK_SIZE, XFS_MIN_SECTOR_SIZE, XFS_S_IFDIR,
    XFS_S_IFLNK, XFS_S_IFMT, XFS_S_IFREG, XFS_SB_CRC_OFFSET, XFS_SB_FEAT_INCOMPAT_FTYPE,
    XFS_SB_FEAT_INCOMPAT_META_UUID, XFS_SB_FEAT_RO_COMPAT_FINOBT, XFS_SB_MAGIC, XfsAgfHeader,
    XfsAgflHeader, XfsAgiHeader, XfsBmbtBlock, XfsBmdrRoot, XfsDirEntry, XfsError, XfsExtent,
    XfsInoFormat, XfsInode, XfsSuperblock, crc32c, crc32c_update, decode_bmx_extent,
    encode_bmx_extent, fsblock_to_ag_and_agbno, fsblock_to_byte_offset, fsblock_to_daddr,
    inode_to_byte_offset, lookup_extent_in_fork, validate_ag_group, xfs_compute_cksum,
    xfs_verify_cksum,
};
pub use xts::{
    AES_BLOCK_BYTES, GF128_FEEDBACK, MAX_SECTOR_SIZE, MIN_SECTOR_SIZE, XtsAes, XtsError,
    decode_plain64_tweak, encode_plain64_tweak, gf128_mul_x, is_valid_sector_size,
    validate_sector_range,
};

/// Cyrene encrypted swap partition size (512 GiB).
pub const CYRENE_SWAP_BYTES: u64 = 512 * 1024 * 1024 * 1024;

/// Cyrene encrypted XFS scratch volume size (1.3 TiB = 1331.2 GiB ≈ 1,300 GiB).
///
/// Exact integer byte count for `1300 GiB` aligned to 4096-byte sectors.
pub const CYRENE_SCRATCH_XFS_BYTES: u64 = 1300 * 1024 * 1024 * 1024;

/// Returns the number of `sector_size`-byte sectors in `byte_len`, rejecting
/// unsupported sector sizes or unaligned capacities.
#[must_use]
pub const fn cyrene_sector_count(byte_len: u64, sector_size: usize) -> Option<u64> {
    if !is_valid_sector_size(sector_size) {
        return None;
    }
    let s = sector_size as u64;
    if !byte_len.is_multiple_of(s) {
        return None;
    }
    Some(byte_len / s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cyrene_storage_geometry_is_sector_aligned() {
        assert_eq!(cyrene_sector_count(CYRENE_SWAP_BYTES, 512), Some(1 << 30));
        assert_eq!(cyrene_sector_count(CYRENE_SWAP_BYTES, 4096), Some(1 << 27));
        assert_eq!(
            cyrene_sector_count(CYRENE_SCRATCH_XFS_BYTES, 4096),
            Some(1300 * (1 << 18))
        );
        assert_eq!(cyrene_sector_count(CYRENE_SWAP_BYTES, 256), None);
    }
}
