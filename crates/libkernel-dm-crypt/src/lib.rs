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
//! - [`xfs`]: read-only XFS `XFSB` superblock, `AGF`/`AGI`/`AGFL` headers, and
//!   CRC32C/bounds validator.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod crypto;
pub mod luks2;
pub mod xfs;
pub mod xts;

#[cfg(kani)]
mod kani_proofs;

pub use crypto::{Aes128, Aes256, SecretKey, Sha256, Sha512, ct_eq, is_all_zero, zeroize_bytes};
pub use luks2::{
    KEYSLOT_AREA_ALIGN, KEYSLOTS_SIZE_ALIGN, KeyslotArea, KeyslotEntry, KeyslotTable,
    LUKS2_BIN_HDR_SIZE, LUKS2_CSUM_LEN, LUKS2_CSUM_OFFSET, LUKS2_MAGIC_PRIMARY,
    LUKS2_MAGIC_SECONDARY, LUKS2_MAX_HDR_SIZE, LUKS2_MIN_HDR_SIZE, LUKS2_VERSION,
    Luks2BinaryHeader, Luks2ChecksumAlg, Luks2Error, Luks2HeaderRole, Luks2MetadataSummary,
    MAX_JSON_DEPTH, MAX_KEYSLOTS, compute_header_checksum, is_valid_hdr_size, validate_header_pair,
    validate_json_metadata,
};
pub use xfs::{
    XFS_AGF_CRC_OFFSET, XFS_AGF_MAGIC, XFS_AGFL_CRC_OFFSET, XFS_AGFL_MAGIC, XFS_AGFL_V5_HDR_LEN,
    XFS_AGI_CRC_OFFSET, XFS_AGI_MAGIC, XFS_BTREE_MAXLEVELS, XFS_MAX_BLOCK_SIZE,
    XFS_MAX_SECTOR_SIZE, XFS_MIN_BLOCK_SIZE, XFS_MIN_SECTOR_SIZE, XFS_SB_CRC_OFFSET,
    XFS_SB_FEAT_INCOMPAT_META_UUID, XFS_SB_FEAT_RO_COMPAT_FINOBT, XFS_SB_MAGIC, XfsAgfHeader,
    XfsAgflHeader, XfsAgiHeader, XfsError, XfsSuperblock, crc32c, crc32c_update, validate_ag_group,
    xfs_compute_cksum, xfs_verify_cksum,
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
