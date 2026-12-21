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
//! - **ZFS-M4a**: CoW TXG writer, metaslab/log-spacemap extent allocator, ZPL mutator
//!   (`create_file`, `write_file`, `create_dir`, `unlink`, `rename`), and ZIL block framing.
//! - **ZFS-M5 & ZFS-FV**: Snapshot & CoW clone creation, dirty-pool ZIL replay, online
//!   self-healing scrub across vdev labels `L0..L3` & multi-DVA mirrors, and 22 bounded Kani proofs.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod accel;
pub mod acl_xattr;
pub mod arc_pressure;
pub mod blkptr;
pub mod bookmark;
pub mod boot_key;
pub mod casefold;
pub mod checksum;
pub mod codec_ddt;
pub mod compress;
pub mod concurrent;
pub mod crypto;
pub mod crypto_keys;
pub mod delegation_vdev;
pub mod dmu;
pub mod error;
pub mod inject;
pub mod label;
#[cfg(all(test, loom))]
pub mod loom_tests;
pub mod metrics;
pub mod mirror;
pub mod mos;
pub mod nvlist;
pub mod pool;
pub mod pool_ops;
pub mod props;
#[cfg(all(test, not(target_os = "none"), not(miri), not(loom)))]
mod proptest_tests;
pub mod quota;
pub mod raidz;
pub mod sa;
pub mod scrub;
pub mod send_recv;
pub mod spacemap;
mod sync_prim;
pub mod txg;
pub mod uberblock;
pub mod verify;
pub mod zil;
pub mod zio;
pub mod zpl;
pub mod zvol;

pub use accel::{ScalarAccel, ZfsAccel};
pub use arc_pressure::{ArcPressureAdapter, ArcPressureSnapshot};
pub use blkptr::{Blkptr, CompressionAlgo, Dva, EmbeddedType, dmu_ot_is_encrypted};
pub use boot_key::{
    BOOT_KEY_FLAG_ERROR, BOOT_KEY_FLAG_SEALED_TPM, BOOT_KEY_MAGIC, BOOT_KEY_MAX_DATASET_LEN,
    BOOT_KEY_RAW_LEN, BOOT_KEY_VERSION, BootKeyError, BootKeySource, RawBootKeyHandoff,
    RootMountDecision, SealedRootKey, TPM2_PERSISTENT_MAX, TPM2_PERSISTENT_MIN,
    check_encrypted_root_mount_policy, consume_and_zeroize_handoff, parse_tpm_handle,
    reject_cmdline_key_material, validate_root_dataset_name, validate_tpm_handle,
    verify_encrypted_root_key,
};
pub use casefold::{
    MAX_ZAP_CASEFOLD_LEN, ZFS_CASE_INSENSITIVE, ZFS_CASE_MIXED, ZFS_CASE_SENSITIVE, ZfsCaseLookup,
    ZfsCaseSensitivity, fold_char, fold_zap_name_into, resolve_dir_entry_casefold,
    resolve_zpl_dirent_casefold,
};
pub use checksum::{
    ChecksumAlgorithm, Endianness, ZEC_MAGIC, ZioCksum, ZioEck, compute_block_checksum,
    compute_block_checksum_with_accel, fletcher2_byteswap, fletcher2_native, fletcher4_byteswap,
    fletcher4_native, verify_embedded_tail, verify_label_eck, zio_checksum_blake3_byteswap,
    zio_checksum_blake3_native, zio_checksum_sha256,
};
pub use compress::{
    ZLE_DEFAULT_N, ZstdHeaderMeta, decompress, lz4_decompress_block, zfs_lz4_decompress,
    zfs_zle_decompress, zfs_zstd_decompress, zfs_zstd_parse_header, zstd_decompress_frame,
};
pub use concurrent::{
    ArcInsertOutcome, ArcLookupOutcome, ArcPinGuard, ArcStats, MetaslabGuardStats,
    MetaslabTxgGuard, TXG_RING_SLOTS, TxgCoordinator, TxgPhase, TxgSyncRecord, TxgWriteTicket,
    ZfsArc, ZioChildCompletion, ZioFanIn, ZioFanInOutcome,
};
pub use crypto::{
    IvNonceGenerator, WrappedKeyParams, WrappingKey, ZioCryptKey, ZioCryptSuite, aes_gcm_decrypt,
    aes_gcm_encrypt, decode_bp_crypt_params, encode_bp_crypt_params, encode_bp_mac, hkdf_sha256,
    hkdf_sha512, hmac_sha1, hmac_sha256, hmac_sha512, pbkdf2_hmac_sha1,
};
pub use dmu::{
    DnodePhys, DslDatasetPhys, DslDirPhys, FatZapValue, ObjsetPhys, OnDiskCryptoKey, ZapEntry,
    encode_fat_zap, parse_fat_zap_leaf, parse_micro_zap, read_dnode, read_dnode_block,
    read_dnode_spill, read_mos_directory_info, read_zap_entries, resolve_dnode_blkptr, zap_hash,
    zap_lookup,
};
pub use error::ZfsError;
pub use label::{
    ParsedVdevLabel, UberblockScanStats, VDEV_LABEL_END_SIZE, VDEV_LABEL_SIZE,
    VDEV_LABEL_START_SIZE, VDEV_LABELS, VdevProbe, aligned_vdev_size, probe_vdev,
    probe_vdev_with_max_txg, read_vdev_label, scan_and_elect_uberblock, vdev_label_bases,
    vdev_label_offset,
};
pub use metrics::{
    ZIO_HIST_BUCKETS, ZfsTelemetryCounters, ZfsTelemetrySnapshot, ZioLatencyHistogram,
    ZioLatencyHistogramSnapshot, zio_bucket_upper_bound, zio_latency_bucket,
};
pub use mirror::{MAX_MIRROR_CHILDREN, MirrorVdev, is_mirror_label};
pub use nvlist::{
    MAX_RECURSION_DEPTH, NvDataType, NvList, NvPair, NvValue, VdevLabelConfig, VdevTreeConfig,
    decode_xdr_nvlist, encode_xdr_nvlist,
};
pub use pool::{DatasetInfo, DatasetKey, OpenedDataset, SnapshotInfo, ZfsPool};
pub use props::{
    DatasetPropValue, ZFS_FEATURE_GUIDS, ZPROP_MAX_COMMENT, encode_dataset_prop, encode_pool_prop,
    feature_guid_for_short_name, format_pool_prop_entry, format_prop_entry,
    is_supported_dataset_prop, is_supported_pool_prop, read_dataset_props, read_pool_features,
    read_pool_props,
};
pub use raidz::{
    MAX_RAIDZ_DATA_COLS, RaidzCol, RaidzFailurePattern, RaidzGeometry, RaidzMap, RaidzParity,
    RaidzVdev, RaidzVerifyReport, gf256_inv, gf256_mul, gf256_mul2, gf256_pow2, open_raidz_slices,
    raidz_generate_byte_parity, raidz_generate_parity, raidz_map_geometry,
    raidz_reconstruct_byte_stripe, raidz_reconstruct_slices, vdev_raidz_map_alloc,
};
pub use sa::{
    DMU_OT_SA, DMU_OT_ZNODE, SA_HDR_MIN_SIZE, SA_MAGIC, SaAttrDef, SaDecoded, SaTable, ZplSaAttrs,
    decode_sa_dxattrs,
};
pub use scrub::{
    ScrubReport, evaluate_bp_scrub_outcome, scrub_pool, scrub_pool_with_keys,
    scrub_pool_with_probe, scrub_raidz_pool,
};
pub use spacemap::{
    BoundedCowAllocator, BoundedExtentSet, Extent, ExtentTree, MetaslabAllocator, MetaslabState,
    PendingSpaceOp, SPACE_MAP_HISTOGRAM_SIZE, SpaceMapEntry, SpaceMapOp, SpaceMapPhys,
    decode_spacemap_stream, decode_spacemap_word_pair, encode_sm_debug, encode_sm1, encode_sm2,
};
pub use txg::{
    AtomicTxgCrashModel, CloneCommitSummary, DatasetCreateSummary, DestroySummary, HoldSummary,
    KeyChangeSummary, PromoteSummary, RenameSummary, RollbackCommitSummary, SnapshotCommitSummary,
    TxgCommitSummary, TxgCrashStage, ZfsDatasetWriter, ZilReplaySummary, should_free_replaced_bp,
};
pub use uberblock::{
    ElectedUberblock, MMP_MAGIC, SPA_VERSION_FEATURES, UBERBLOCK_MAGIC, Uberblock,
    compare_uberblocks, elect_best_uberblock, uberblock_count_for_ashift,
    uberblock_shift_for_ashift, uberblock_size_for_ashift,
};
pub use zil::{
    OBJSET_ZIL_HEADER_OFFSET, TX_COMMIT, TX_CREATE, TX_LINK, TX_MKDIR, TX_MKXATTR, TX_REMOVE,
    TX_RENAME, TX_RMDIR, TX_SETATTR, TX_SYMLINK, TX_TRUNCATE, TX_WRITE, ZIL_CHAIN_SIZE,
    ZIL_CLAIM_LR_SEQ_VALID, ZIL_HEADER_SIZE, ZIL_LR_HEADER_SIZE, ZilHeader, ZilIntent, ZilRecord,
    ZilRecordHeader, format_zil_block, parse_and_verify_zil_block, scan_zil_chain,
};
#[cfg(feature = "std")]
pub use zio::ConcurrentZfsArcCache;
pub use zio::{
    ArcCachedRead, MAX_GANG_DEPTH, ZfsArcCache, ZioReadContext, ZioReadResult, blkptr_cache_key,
    format_gang_header, read_block, read_block_with_accel, read_embedded_bp, verify_bp_checksum,
    verify_bp_checksum_with_accel,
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

    /// Optional checksum-validated DVA read hook for compound vdevs (such as RAIDZ1/RAIDZ2)
    /// that can reconstruct missing or silently corrupted columns via parity.
    ///
    /// Returning `None` uses the standard [`BlockDevice::read_at`] path at `dva.physical_offset()`.
    fn read_dva_validated(
        &self,
        dva: &Dva,
        psize: usize,
        verify: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Option<Result<alloc::vec::Vec<u8>, ZfsError>> {
        let _ = (dva, psize, verify);
        None
    }
}

impl<D: BlockDevice + ?Sized> BlockDevice for &D {
    fn size(&self) -> u64 {
        (**self).size()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ZfsError> {
        (**self).read_at(offset, buf)
    }

    fn read_dva_validated(
        &self,
        dva: &Dva,
        psize: usize,
        verify: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Option<Result<alloc::vec::Vec<u8>, ZfsError>> {
        (**self).read_dva_validated(dva, psize, verify)
    }
}

/// Per-DVA column-level scrub & repair telemetry returned by compound vdevs
/// (such as [`RaidzVdev`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DvaScrubOutcome {
    /// Reconstructed and verified raw physical payload for this DVA.
    pub payload: alloc::vec::Vec<u8>,
    /// Number of column I/O failures (absent/faulted/unreadable leaf columns).
    pub io_errors: u64,
    /// Number of column data/parity mismatches detected on readable leaf columns.
    pub checksum_errors: u64,
    /// Number of mismatched columns successfully written back and read-back verified.
    pub repaired_cols: u64,
    /// Physical bytes written across repaired leaf columns.
    pub repaired_bytes: u64,
}

/// Mutable random-access block device abstraction for Copy-on-Write TXG commits.
pub trait BlockDeviceMut: BlockDevice {
    /// Write `data` starting at byte `offset`.
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), ZfsError>;

    /// Flush / persist all previously written bytes to stable storage before uberblock commit.
    fn flush(&mut self) -> Result<(), ZfsError> {
        Ok(())
    }

    /// Whether writes are mapped as RAIDZ parity stripes (`RaidzVdev::write_at` pads/maps
    /// columns directly without trailing single-disk zero-padding writes).
    fn is_raidz(&self) -> bool {
        false
    }

    /// Write an uberblock ring slot (`L0..L3`), broadcasting across child leaves for
    /// compound vdevs (`RaidzVdev`) even when virtual DVA space overlaps `L2`/`L3` offsets.
    fn write_uberblock(&mut self, slot_off: u64, data: &[u8]) -> Result<(), ZfsError> {
        self.write_at(slot_off, data)
    }

    /// Optional column-level scrub and self-healing repair hook for compound vdevs
    /// (such as [`RaidzVdev`]). Returning `None` uses the standard single-vdev path.
    fn scrub_dva_bytes(
        &mut self,
        dva: &Dva,
        psize: usize,
        repair: bool,
        verify: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Option<Result<DvaScrubOutcome, ZfsError>> {
        let _ = (dva, psize, repair, verify);
        None
    }
}

/// In-memory mutable [`BlockDeviceMut`] backed by a `&mut [u8]` slice (`no_std`).
#[derive(Debug)]
pub struct SliceDeviceMut<'a> {
    data: &'a mut [u8],
}

impl<'a> SliceDeviceMut<'a> {
    /// Wrap a mutable byte slice as a [`BlockDeviceMut`].
    #[must_use]
    pub fn new(data: &'a mut [u8]) -> Self {
        Self { data }
    }

    /// Borrow the underlying byte slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.data
    }
}

impl BlockDevice for SliceDeviceMut<'_> {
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
        buf.copy_from_slice(&self.data[offset as usize..end as usize]);
        Ok(())
    }
}

impl BlockDeviceMut for SliceDeviceMut<'_> {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), ZfsError> {
        let device_size = self.size();
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(ZfsError::OutOfBounds {
                offset,
                len: data.len(),
                device_size,
            })?;
        if end > device_size {
            return Err(ZfsError::OutOfBounds {
                offset,
                len: data.len(),
                device_size,
            });
        }
        self.data[offset as usize..end as usize].copy_from_slice(data);
        Ok(())
    }
}

/// Owned in-memory mutable [`BlockDeviceMut`] backed by `alloc::vec::Vec<u8>` (`no_std` + `alloc`).
#[derive(Debug, Clone)]
pub struct VecDevice {
    data: alloc::vec::Vec<u8>,
}

impl VecDevice {
    /// Wrap an owned byte buffer as a mutable [`BlockDeviceMut`].
    #[must_use]
    pub const fn new(data: alloc::vec::Vec<u8>) -> Self {
        Self { data }
    }

    /// Borrow the underlying bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// Consume and return the underlying byte buffer.
    #[must_use]
    pub fn into_inner(self) -> alloc::vec::Vec<u8> {
        self.data
    }
}

impl BlockDevice for VecDevice {
    fn size(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ZfsError> {
        SliceDevice::new(&self.data).read_at(offset, buf)
    }
}

impl BlockDeviceMut for VecDevice {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), ZfsError> {
        SliceDeviceMut::new(&mut self.data).write_at(offset, data)
    }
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

/// Host read-write file-backed [`BlockDeviceMut`] (available with the `std` feature).
#[cfg(feature = "std")]
#[derive(Debug)]
pub struct FileDeviceMut {
    file: std::fs::File,
    len: u64,
}

#[cfg(feature = "std")]
impl FileDeviceMut {
    /// Open an existing file read-write as a [`BlockDeviceMut`].
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self, ZfsError> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| ZfsError::IoError(e.raw_os_error().unwrap_or(-1)))?;
        let len = file
            .metadata()
            .map_err(|e| ZfsError::IoError(e.raw_os_error().unwrap_or(-1)))?
            .len();
        Ok(Self { file, len })
    }
}

#[cfg(feature = "std")]
impl BlockDevice for FileDeviceMut {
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

#[cfg(feature = "std")]
impl BlockDeviceMut for FileDeviceMut {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), ZfsError> {
        use std::os::unix::fs::FileExt;
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(ZfsError::OutOfBounds {
                offset,
                len: data.len(),
                device_size: self.len,
            })?;
        if end > self.len {
            return Err(ZfsError::OutOfBounds {
                offset,
                len: data.len(),
                device_size: self.len,
            });
        }
        self.file
            .write_all_at(data, offset)
            .map_err(|e| ZfsError::IoError(e.raw_os_error().unwrap_or(-1)))
    }

    fn flush(&mut self) -> Result<(), ZfsError> {
        self.file
            .sync_all()
            .map_err(|e| ZfsError::IoError(e.raw_os_error().unwrap_or(-1)))
    }
}
