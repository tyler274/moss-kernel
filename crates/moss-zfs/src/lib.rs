//! `moss-zfs` — Pure-Rust `#![no_std]` + `alloc` OpenZFS implementation for Moss.
//!
//! - **ZFS-M1**: On-disk vdev labels (`L0..L3`), XDR `nvlist`, uberblock election,
//!   128-byte `Blkptr`, and checksums (`fletcher2`, `fletcher4`, `sha256`, `blake3`, `zio_eck_t`).
//! - **ZFS-M2**: ZIO block-read pipeline (multi-DVA failover, gang blocks, embedded BPs),
//!   pure `no_std` decompression (`lz4`, `zle`, `zstd`), native OpenZFS `aes-256-gcm`
//!   encryption (`PBKDF2-HMAC-SHA1`, `HKDF-SHA512`/`HKDF-SHA256`, `DSL_CRYPTO_KEY` unwrapping,
//!   dnode/normal decryption, `objset_phys_t` HMAC verification), and MOS/ZAP traversal.
//! - **ZFS-M3a**: Full MOS/DSL dataset & snapshot/clone traversal, System Attributes (`SA`)
//!   bonus/spill & `xattr=sa` decoding, and read-only POSIX ZPL filesystem (`readdir`, `lookup`,
//!   `resolve_path`, `stat`, sparse/multi-block `read_file`, `readlink`, `xattrs`).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod blkptr;
pub mod checksum;
pub mod compress;
pub mod crypto;
pub mod dmu;
pub mod error;
pub mod label;
pub mod nvlist;
pub mod pool;
pub mod sa;
pub mod uberblock;
pub mod verify;
pub mod zio;
pub mod zpl;

pub use blkptr::{Blkptr, CompressionAlgo, Dva, EmbeddedType, dmu_ot_is_encrypted};
pub use checksum::{
    ChecksumAlgorithm, Endianness, ZEC_MAGIC, ZioCksum, ZioEck, compute_block_checksum,
    fletcher2_byteswap, fletcher2_native, fletcher4_byteswap, fletcher4_native,
    verify_embedded_tail, verify_label_eck, zio_checksum_blake3_byteswap,
    zio_checksum_blake3_native, zio_checksum_sha256,
};
pub use compress::{
    ZLE_DEFAULT_N, ZstdHeaderMeta, decompress, lz4_decompress_block, zfs_lz4_decompress,
    zfs_zle_decompress, zfs_zstd_decompress, zfs_zstd_parse_header, zstd_decompress_frame,
};
pub use crypto::{
    WrappedKeyParams, WrappingKey, ZioCryptKey, ZioCryptSuite, aes_gcm_decrypt, aes_gcm_encrypt,
    hkdf_sha256, hkdf_sha512, hmac_sha1, hmac_sha256, hmac_sha512, pbkdf2_hmac_sha1,
};
pub use dmu::{
    DnodePhys, DslDatasetPhys, DslDirPhys, ObjsetPhys, OnDiskCryptoKey, ZapEntry,
    parse_fat_zap_leaf, parse_micro_zap, read_dnode, read_dnode_block, read_dnode_spill,
    read_mos_directory_info, read_zap_entries, resolve_dnode_blkptr, zap_lookup,
};
pub use error::ZfsError;
pub use label::{
    ParsedVdevLabel, UberblockScanStats, VDEV_LABEL_END_SIZE, VDEV_LABEL_SIZE,
    VDEV_LABEL_START_SIZE, VDEV_LABELS, VdevProbe, aligned_vdev_size, probe_vdev,
    probe_vdev_with_max_txg, read_vdev_label, scan_and_elect_uberblock, vdev_label_bases,
    vdev_label_offset,
};
pub use nvlist::{
    MAX_RECURSION_DEPTH, NvDataType, NvList, NvPair, NvValue, VdevLabelConfig, VdevTreeConfig,
    decode_xdr_nvlist, encode_xdr_nvlist,
};
pub use pool::{DatasetInfo, DatasetKey, OpenedDataset, SnapshotInfo, ZfsPool};
pub use sa::{
    DMU_OT_SA, DMU_OT_ZNODE, SA_HDR_MIN_SIZE, SA_MAGIC, SaAttrDef, SaDecoded, SaTable, ZplSaAttrs,
    decode_sa_dxattrs,
};
pub use uberblock::{
    ElectedUberblock, MMP_MAGIC, SPA_VERSION_FEATURES, UBERBLOCK_MAGIC, Uberblock,
    compare_uberblocks, elect_best_uberblock, uberblock_count_for_ashift,
    uberblock_shift_for_ashift, uberblock_size_for_ashift,
};
pub use zio::{
    MAX_GANG_DEPTH, ZioReadContext, ZioReadResult, format_gang_header, read_block,
    read_embedded_bp, verify_bp_checksum,
};
pub use zpl::{
    DT_BLK, DT_CHR, DT_DIR, DT_FIFO, DT_LNK, DT_REG, DT_SOCK, DT_UNKNOWN, MAX_SYMLINK_DEPTH,
    S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK, ZplDirEntry,
    ZplFilesystem, ZplNodeType, ZplStat, decode_zpl_dirent, encode_zpl_dirent,
};

/// Read-only random-access block device abstraction used by `moss-zfs`.
///
/// Works identically in `no_std` kernels (backed by `virtio-blk` / NVMe / RAM disks)
/// and on host test runners (backed by slices or files).
pub trait BlockDevice {
    /// Total byte capacity of the underlying block device.
    fn size(&self) -> u64;

    /// Read exactly `buf.len()` bytes starting at byte `offset`.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ZfsError>;
}

/// In-memory [`BlockDevice`] backed by a byte slice (`no_std`).
#[derive(Debug, Clone, Copy)]
pub struct SliceDevice<'a> {
    data: &'a [u8],
}

impl<'a> SliceDevice<'a> {
    /// Wrap a byte slice as a read-only [`BlockDevice`].
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// Return the underlying slice.
    #[must_use]
    pub const fn as_slice(&self) -> &'a [u8] {
        self.data
    }
}

impl BlockDevice for SliceDevice<'_> {
    fn size(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ZfsError> {
        let device_size = self.size();
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(ZfsError::OutOfBounds {
                offset,
                len: buf.len(),
                device_size,
            })?;
        if end > device_size {
            return Err(ZfsError::OutOfBounds {
                offset,
                len: buf.len(),
                device_size,
            });
        }
        let start = offset as usize;
        let stop = end as usize;
        buf.copy_from_slice(&self.data[start..stop]);
        Ok(())
    }
}

/// Host file-backed [`BlockDevice`] (available with the `std` feature).
#[cfg(feature = "std")]
#[derive(Debug)]
pub struct FileDevice {
    file: std::fs::File,
    len: u64,
}

#[cfg(feature = "std")]
impl FileDevice {
    /// Open an existing file (such as an OpenZFS loopback `.img`) as a read-only [`BlockDevice`].
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self, ZfsError> {
        let file = std::fs::File::open(path)
            .map_err(|e| ZfsError::IoError(e.raw_os_error().unwrap_or(-1)))?;
        let len = file
            .metadata()
            .map_err(|e| ZfsError::IoError(e.raw_os_error().unwrap_or(-1)))?
            .len();
        Ok(Self { file, len })
    }
}

#[cfg(feature = "std")]
impl BlockDevice for FileDevice {
    fn size(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ZfsError> {
        use std::os::unix::fs::FileExt;
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(ZfsError::OutOfBounds {
                offset,
                len: buf.len(),
                device_size: self.len,
            })?;
        if end > self.len {
            return Err(ZfsError::OutOfBounds {
                offset,
                len: buf.len(),
                device_size: self.len,
            });
        }
        self.file
            .read_exact_at(buf, offset)
            .map_err(|e| ZfsError::IoError(e.raw_os_error().unwrap_or(-1)))
    }
}
