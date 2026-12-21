//! Pure-Rust `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` OpenZFS Copy-on-Write
//! Transaction Group (TXG) Writer, Snapshots, Clones, ZIL Replay, and ZPL Mutator
//! (`ZFS-M4a` / `ZFS-M5`).
//!
//! Performs atomic Copy-on-Write updates against real OpenZFS 2.4.x pools:
//! - Never overwrites any live block belonging to the committed TXG.
//! - Respects snapshot immutability (`should_free_replaced_bp`: `logical_birth > prev_snap_txg`).
//! - Pre-allocates MOS/space-map/rootbp CoW DVAs before serializing space map
//!   entries so `zdb -bbcc` sees exact zero-leak space-map parity.
//! - Commits atomically by flushing data/metadata/MOS, then stamping the new
//!   `txg + 1` uberblock with `zio_eck_t` across all 4 vdev labels (`L0..L3`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::accel::{ScalarAccel, ZfsAccel};
use crate::blkptr::{
    BLKPTR_SIZE, Blkptr, CompressionAlgo, DMU_OT_DNODE, DMU_OT_INTENT_LOG, DMU_OT_OBJSET, Dva,
    SPA_MINBLOCKSIZE, dmu_ot_is_encrypted,
};
use crate::bookmark::{
    BookmarkRecord, BookmarkSummary, DS_FIELD_BOOKMARK_NAMES, ZfsBookmarkPhys,
    validate_bookmark_short_name,
};
use crate::checksum::{ChecksumAlgorithm, Endianness, ZioCksum, compute_block_checksum_with_accel};
use crate::concurrent::{MetaslabTxgGuard, TxgCoordinator};
use crate::crypto::{
    IvNonceGenerator, WrappedKeyParams, WrappingKey, ZIO_DATA_IV_LEN, ZIO_DATA_MAC_LEN,
    ZioCryptKey, encode_bp_crypt_params, encode_bp_mac,
};
use crate::dmu::{
    DMU_POOL_DIRECTORY_OBJECT, DNODE_SIZE, DnodePhys, DslDatasetPhys, DslDirPhys, FatZapValue,
    ObjsetPhys, OnDiskCryptoKey, ZBT_HEADER, ZBT_MICRO, encode_fat_zap, encode_micro_zap,
    parse_micro_zap, read_dnode, read_dnode_block, read_zap_entries, resolve_dnode_blkptr,
    zap_lookup,
};
use crate::error::ZfsError;
use crate::label::{VdevProbe, probe_vdev, vdev_label_bases};
use crate::mos;
use crate::pool::{DatasetKey, ZfsPool};
use crate::props::{DatasetPropValue, encode_dataset_prop, encode_pool_prop};
use crate::sa::{DMU_OT_SA, SA_MAGIC, SaTable, ZplSaAttrs};
use crate::send_recv::{SendOptions, SendPlan, emit_objset_send_stream};
use crate::spacemap::{MetaslabAllocator, SpaceMapPhys};
use crate::uberblock::{Uberblock, uberblock_count_for_ashift, uberblock_size_for_ashift};
use crate::zil::{
    OBJSET_ZIL_HEADER_OFFSET, ZIL_CLAIM_LR_SEQ_VALID, ZIL_HEADER_SIZE, ZIL_REPLAY_NEEDED,
    ZilHeader, ZilIntent, ZilRecord, format_zil_block, parse_and_verify_zil_block,
};
use crate::zio::{ZioReadContext, read_block_with_accel};
use crate::zpl::{DT_DIR, DT_REG, S_IFDIR, S_IFREG, decode_zpl_dirent, encode_zpl_dirent};
use crate::{BlockDevice, BlockDeviceMut};

/// `DMU_OT_DSL_DIR` (`12`).
const DMU_OT_DSL_DIR: u8 = 12;
/// `DMU_OT_DSL_DIR_CHILD_MAP` (`13`).
const DMU_OT_DSL_DIR_CHILD_MAP: u8 = 13;
/// `DMU_OT_DSL_DATASET_SNAP_MAP` (`14`).
const DMU_OT_DSL_DATASET_SNAP_MAP: u8 = 14;
/// `DMU_OT_DSL_PROPS` (`15`).
const DMU_OT_DSL_PROPS: u8 = 15;
/// `DMU_OT_DSL_DATASET` (`16`).
const DMU_OT_DSL_DATASET: u8 = 16;
/// `DMU_OT_PLAIN_FILE_CONTENTS` (`19`).
const DMU_OT_PLAIN_FILE_CONTENTS: u8 = 19;
/// `DMU_OT_DIRECTORY_CONTENTS` (`20`).
const DMU_OT_DIRECTORY_CONTENTS: u8 = 20;
/// `DMU_OT_MASTER_NODE` (`21`).
const DMU_OT_MASTER_NODE: u8 = 21;
/// `DMU_OT_NEXT_CLONES` (`37`).
const DMU_OT_NEXT_CLONES: u8 = 37;
/// `DMU_OT_SA_MASTER_NODE` (`45`).
const DMU_OT_SA_MASTER_NODE: u8 = 45;
/// `DMU_OT_SA_ATTR_REGISTRATION` (`46`).
const DMU_OT_SA_ATTR_REGISTRATION: u8 = 46;
/// `DMU_OT_SA_ATTR_LAYOUTS` (`47`).
const DMU_OT_SA_ATTR_LAYOUTS: u8 = 47;
/// `DMU_OT_DEADLIST` (`50`).
const DMU_OT_DEADLIST: u8 = 50;
/// `DMU_OST_ZFS` (`2`).
const DMU_OST_ZFS: u64 = 2;
/// `DMU_OT_DEADLIST_HDR` (`51`).
const DMU_OT_DEADLIST_HDR: u8 = 51;
/// `DMU_OT_DSL_CLONES` (`52`).
const DMU_OT_DSL_CLONES: u8 = 52;
/// `DMU_OT_USERREFS` (`41`, OpenZFS `include/sys/dmu.h:224`).
const DMU_OT_USERREFS: u8 = 41;
/// `DMU_OTN_ZAP_METADATA` (`0xC4 = 196`), used by MOS `DSL_CRYPTO_KEY` and encrypted `DSL_DIR` ZAPs.
const DMU_OTN_ZAP_METADATA: u8 = 196;
/// `DNODE_FLAG_USED_BYTES` (`1 << 0`).
const DNODE_FLAG_USED_BYTES: u8 = 1 << 0;
/// `VDEV_LABEL_UBERBLOCK_OFFSET` (`128 KiB` inside each 256 KiB vdev label).
const UBERBLOCK_ARRAY_OFFSET: u64 = 128 * 1024;
/// Default data block size for newly created regular files (`128 KiB`, matching OpenZFS `recordsize=128K`).
const DEFAULT_FILE_BLOCK_SIZE: usize = 128 * 1024;
/// Default ZIL log block size (`4 KiB`).
const DEFAULT_ZIL_BLOCK_SIZE: usize = 4096;

/// Snapshot immutability predicate (`ZFS-FV` single source of truth):
///
/// A replaced block pointer may only have its physical DVAs freed when its logical
/// birth TXG is strictly greater than the dataset's most recent snapshot creation TXG
/// (`prev_snap_txg`). Any block with `bp_logical_birth <= prev_snap_txg` is still
/// pinned by at least one snapshot (or origin snapshot) and MUST NOT be freed.
#[must_use]
pub const fn should_free_replaced_bp(bp_logical_birth: u64, prev_snap_txg: u64) -> bool {
    bp_logical_birth > prev_snap_txg
}

/// Phase progression for atomic TXG crash-prefix verification (`ZFS-FV`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxgCrashStage {
    /// Open TXG has staged nothing on disk yet; only `old_txg` is reachable.
    Idle,
    /// New CoW blocks/space-maps/MOS written exclusively to disjoint free DVAs.
    CowPayloadsWritten,
    /// `BlockDeviceMut::flush()` persisted all new CoW payloads before any uberblock write.
    PayloadsFlushed,
    /// Atomic uberblock ring update in progress (`written_labels` out of `0..=4`).
    UberblockUpdating,
    /// All 4 vdev labels (`L0..L3`) updated and flushed to `new_txg`.
    Committed,
}

/// Zero-allocation model of [`ZfsDatasetWriter::commit_txg`]'s atomic commit barrier.
///
/// Proves that crashing at any prefix of TXG commit (before or during uberblock writes)
/// preserves every block of `old_txg` un-overwritten and elects strictly valid `old_txg`
/// before `UberblockUpdating`, or either intact `old_txg` or complete `new_txg` once
/// uberblock label updates begin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtomicTxgCrashModel {
    pub old_txg: u64,
    pub new_txg: u64,
    pub stage: TxgCrashStage,
    pub disjoint_from_old: bool,
    pub old_tree_intact: bool,
    pub new_tree_complete_on_disk: bool,
    pub labels_at_new_txg: u8,
}

impl AtomicTxgCrashModel {
    /// Initialize a crash-safety model transitioning from `old_txg` to `old_txg + 1`.
    #[must_use]
    pub const fn new(old_txg: u64) -> Self {
        Self {
            old_txg,
            new_txg: old_txg + 1,
            stage: TxgCrashStage::Idle,
            disjoint_from_old: true,
            old_tree_intact: true,
            new_tree_complete_on_disk: false,
            labels_at_new_txg: 0,
        }
    }

    /// Record Phase 1..4 CoW payload writes. Fails if writes overlap `old_txg` blocks.
    pub const fn write_cow_payloads(&mut self, disjoint_from_old: bool) -> Result<(), ZfsError> {
        if !disjoint_from_old {
            return Err(ZfsError::InvalidSpaceMap("CoW write overlapped old TXG"));
        }
        if !matches!(self.stage, TxgCrashStage::Idle) {
            return Err(ZfsError::InvalidDmuObject("invalid TXG stage"));
        }
        self.disjoint_from_old = true;
        self.new_tree_complete_on_disk = true;
        self.stage = TxgCrashStage::CowPayloadsWritten;
        Ok(())
    }

    /// Record `dev.flush()` barrier after CoW payloads and before uberblock writes.
    pub const fn flush_payloads(&mut self) -> Result<(), ZfsError> {
        if !matches!(self.stage, TxgCrashStage::CowPayloadsWritten) {
            return Err(ZfsError::InvalidDmuObject("must write CoW payloads first"));
        }
        self.stage = TxgCrashStage::PayloadsFlushed;
        Ok(())
    }

    /// Advance one vdev label uberblock slot (`1..=4`). Rejects if payloads were not flushed!
    pub const fn stamp_uberblock_label(&mut self) -> Result<(), ZfsError> {
        if !matches!(
            self.stage,
            TxgCrashStage::PayloadsFlushed | TxgCrashStage::UberblockUpdating
        ) || !self.new_tree_complete_on_disk
            || !self.disjoint_from_old
        {
            return Err(ZfsError::InvalidDmuObject(
                "cannot stamp uberblock before CoW flush barrier",
            ));
        }
        if self.labels_at_new_txg < 4 {
            self.labels_at_new_txg += 1;
        }
        self.stage = if self.labels_at_new_txg == 4 {
            TxgCrashStage::Committed
        } else {
            TxgCrashStage::UberblockUpdating
        };
        Ok(())
    }

    /// Observable highest-TXG uberblock elected on recovery after a power loss right now.
    #[must_use]
    pub const fn elected_txg(&self) -> u64 {
        if self.labels_at_new_txg > 0 {
            self.new_txg
        } else {
            self.old_txg
        }
    }

    /// Safety invariant: whatever TXG is elected after a crash has a 100% intact,
    /// uncorrupted, complete on-disk block tree.
    #[must_use]
    pub const fn crash_recovery_is_consistent(&self) -> bool {
        let elected = self.elected_txg();
        if elected == self.old_txg {
            self.old_tree_intact && self.labels_at_new_txg == 0
        } else {
            elected == self.new_txg
                && self.new_tree_complete_on_disk
                && self.disjoint_from_old
                && self.old_tree_intact
        }
    }
}

/// Count total allocated physical bytes across all valid DVAs of `bp`.
///
/// Respects `bp.is_encrypted()` so `dva[2]` (`salt`/`iv1`) is never counted as a DVA.
fn bp_asize_total(bp: &Blkptr) -> u64 {
    bp.asize(bp.is_encrypted())
}

/// Count number of valid DVA copies in `bp` (`1..=2` for encrypted level-0 blocks, `1..=3` otherwise).
fn bp_copy_count(bp: &Blkptr, default_copies: usize) -> usize {
    let max_copies = if bp.is_encrypted() { 2 } else { 3 };
    if bp.is_hole() || bp.is_embedded() {
        return default_copies.clamp(1, max_copies);
    }
    let n = bp.ndvas(bp.is_encrypted());
    if n == 0 {
        default_copies.clamp(1, max_copies)
    } else {
        n.min(max_copies)
    }
}

/// Allocate `copies` (`1..=3`) DVAs from `allocator` as a fixed `[Dva; 3]` array.
fn alloc_dva_array(
    allocator: &mut MetaslabAllocator,
    psize: u64,
    copies: usize,
) -> Result<[Dva; 3], ZfsError> {
    let vec = allocator.alloc_dvas(psize, copies)?;
    let mut arr = [Dva::new(0, 0); 3];
    for (i, d) in vec.into_iter().take(3).enumerate() {
        arr[i] = d;
    }
    Ok(arr)
}

/// Queue deferred CoW frees for all valid DVAs in `bp` (skipping `dva[2]` when `bp.is_encrypted()`).
fn queue_free_bp_dvas(allocator: &mut MetaslabAllocator, bp: &Blkptr) -> Result<(), ZfsError> {
    if bp.is_hole() || bp.is_embedded() {
        return Ok(());
    }
    let max_dvas = if bp.is_encrypted() { 2 } else { 3 };
    for &dva in &bp.dva[..max_dvas] {
        allocator.defer_free_dva(dva)?;
    }
    Ok(())
}

/// Write `payload` to all valid DVAs in `dvas` (zero-padding to `dva.asize()` if needed).
fn write_payload_to_dvas<D: BlockDeviceMut>(
    dev: &mut D,
    dvas: &[Dva; 3],
    payload: &[u8],
) -> Result<(), ZfsError> {
    for dva in dvas {
        if !dva.is_valid() {
            continue;
        }
        let phys = dva.physical_offset().ok_or(ZfsError::OutOfBounds {
            offset: dva.offset(),
            len: payload.len(),
            device_size: dev.size(),
        })?;
        let asize = dva.asize() as usize;
        if payload.len() > asize {
            return Err(ZfsError::InvalidBufferLength {
                expected: asize,
                actual: payload.len(),
            });
        }
        dev.write_at(phys, payload)?;
        if !dev.is_raidz() && asize > payload.len() {
            let pad = vec![0u8; asize - payload.len()];
            dev.write_at(phys + payload.len() as u64, &pad)?;
        }
    }
    Ok(())
}

/// Mix a 64-bit integer deterministically (SplitMix64) for non-zero per-session HKDF salts.
#[must_use]
const fn mix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Build an uncompressed `Blkptr` for `payload` already written to `dvas`.
#[allow(clippy::too_many_arguments)]
fn build_blkptr<A: ZfsAccel + ?Sized>(
    dvas: [Dva; 3],
    payload: &[u8],
    otype: u8,
    level: u8,
    cksum_algo: ChecksumAlgorithm,
    txg: u64,
    fill: u64,
    endian: Endianness,
    checksum_salt: Option<&[u8; 32]>,
    accel: &A,
) -> Result<Blkptr, ZfsError> {
    let lsize = payload.len() as u64;
    let cksum =
        compute_block_checksum_with_accel(cksum_algo, endian, payload, checksum_salt, accel)?;
    let mut bp = Blkptr::zero();
    bp.dva = dvas;
    bp.prop = Blkptr::pack_prop(
        lsize,
        lsize,
        CompressionAlgo::Off,
        cksum_algo,
        otype,
        level,
        false,
        false,
        endian,
    );
    bp.birth_word = [0, txg];
    bp.fill = fill;
    bp.cksum = cksum;
    Ok(bp)
}

/// Build a `BP_USES_CRYPT` `Blkptr` (encrypted level-0, authenticated level-0,
/// indirect MAC block, or `DMU_OT_OBJSET`) for `on_disk_payload` already written to `dvas`.
#[allow(clippy::too_many_arguments)]
fn build_crypt_blkptr<A: ZfsAccel + ?Sized>(
    dvas: [Dva; 3],
    on_disk_payload: &[u8],
    otype: u8,
    level: u8,
    cksum_algo: ChecksumAlgorithm,
    txg: u64,
    fill: u64,
    endian: Endianness,
    checksum_salt: Option<&[u8; 32]>,
    accel: &A,
    crypt_params: Option<(&[u8; 8], &[u8; 12], &[u8; ZIO_DATA_MAC_LEN])>,
    mac_only: Option<&[u8; ZIO_DATA_MAC_LEN]>,
) -> Result<Blkptr, ZfsError> {
    let lsize = on_disk_payload.len() as u64;
    let mut cksum = compute_block_checksum_with_accel(
        cksum_algo,
        endian,
        on_disk_payload,
        checksum_salt,
        accel,
    )?;
    if otype != DMU_OT_OBJSET {
        let is_dedup_strong = matches!(
            cksum_algo,
            ChecksumAlgorithm::Sha256
                | ChecksumAlgorithm::Sha512
                | ChecksumAlgorithm::Skein
                | ChecksumAlgorithm::Blake3
        );
        if !is_dedup_strong {
            cksum.words[0] ^= cksum.words[2];
            cksum.words[1] ^= cksum.words[3];
        }
        cksum.words[2] = 0;
        cksum.words[3] = 0;
    }

    let mut bp = Blkptr::zero();
    bp.dva = dvas;
    bp.prop = Blkptr::pack_prop(
        lsize,
        lsize,
        CompressionAlgo::Off,
        cksum_algo,
        otype,
        level,
        true,
        false,
        endian,
    );
    bp.birth_word = [0, txg];
    bp.fill = fill;
    bp.cksum = cksum;
    if let Some((salt, iv, mac)) = crypt_params {
        encode_bp_crypt_params(&mut bp, salt, iv, mac);
    } else if let Some(mac) = mac_only {
        encode_bp_mac(&mut bp, mac);
    }
    Ok(bp)
}

/// Write `plaintext` as an unencrypted or encrypted/authenticated dataset block, returning its `Blkptr`.
#[allow(clippy::too_many_arguments)]
fn write_dataset_block_raw<D: BlockDeviceMut, A: ZfsAccel + ?Sized>(
    dev: &mut D,
    allocator: &mut MetaslabAllocator,
    crypt_key: Option<&ZioCryptKey>,
    iv_gen: &mut IvNonceGenerator,
    accel: &A,
    payload: &[u8],
    otype: u8,
    level: u8,
    cksum_algo: ChecksumAlgorithm,
    copies: usize,
    txg: u64,
    fill: u64,
    endian: Endianness,
    checksum_salt: Option<&[u8; 32]>,
) -> Result<Blkptr, ZfsError> {
    let Some(key) = crypt_key else {
        let dvas = alloc_dva_array(allocator, payload.len() as u64, copies.clamp(1, 3))?;
        write_payload_to_dvas(dev, &dvas, payload)?;
        return build_blkptr(
            dvas,
            payload,
            otype,
            level,
            cksum_algo,
            txg,
            fill,
            endian,
            checksum_salt,
            accel,
        );
    };

    if otype == DMU_OT_OBJSET {
        let dvas = alloc_dva_array(allocator, payload.len() as u64, copies.clamp(1, 3))?;
        write_payload_to_dvas(dev, &dvas, payload)?;
        return build_crypt_blkptr(
            dvas,
            payload,
            otype,
            level,
            cksum_algo,
            txg,
            fill,
            endian,
            checksum_salt,
            accel,
            None,
            None,
        );
    }

    if level > 0 {
        let mac = key.compute_indirect_mac(payload, endian)?;
        let dvas = alloc_dva_array(allocator, payload.len() as u64, copies.clamp(1, 3))?;
        write_payload_to_dvas(dev, &dvas, payload)?;
        return build_crypt_blkptr(
            dvas,
            payload,
            otype,
            level,
            cksum_algo,
            txg,
            fill,
            endian,
            checksum_salt,
            accel,
            None,
            Some(&mac),
        );
    }

    if dmu_ot_is_encrypted(otype) {
        let (salt, iv) = iv_gen.next_salt_and_iv()?;
        let (cipher, mac) = if otype == DMU_OT_DNODE {
            key.encrypt_dnode_block_with_accel(&salt, &iv, endian, payload, accel)?
        } else {
            key.encrypt_normal_block_with_accel(&salt, &iv, payload, accel)?
        };
        let dvas = alloc_dva_array(allocator, cipher.len() as u64, copies.clamp(1, 2))?;
        write_payload_to_dvas(dev, &dvas, &cipher)?;
        return build_crypt_blkptr(
            dvas,
            &cipher,
            otype,
            0,
            cksum_algo,
            txg,
            fill,
            endian,
            checksum_salt,
            accel,
            Some((&salt, &iv, &mac)),
            None,
        );
    }

    // Level-0 unencrypted authenticated metadata block (`BP_IS_AUTHENTICATED`).
    let mac = key.compute_authenticated_mac(payload);
    let dvas = alloc_dva_array(allocator, payload.len() as u64, copies.clamp(1, 3))?;
    write_payload_to_dvas(dev, &dvas, payload)?;
    build_crypt_blkptr(
        dvas,
        payload,
        otype,
        0,
        cksum_algo,
        txg,
        fill,
        endian,
        checksum_salt,
        accel,
        None,
        Some(&mac),
    )
}

/// Accounting deltas accumulated during a single TXG on a dataset.
#[derive(Debug, Default, Clone, Copy)]
struct SpaceDelta {
    asize_added: u64,
    asize_freed: u64,
    asize_freed_unique: u64,
    psize_added: u64,
    psize_freed: u64,
    lsize_added: u64,
    lsize_freed: u64,
}

impl SpaceDelta {
    fn record_alloc(&mut self, bp: &Blkptr) {
        self.asize_added += bp_asize_total(bp);
        self.psize_added += bp.psize();
        self.lsize_added += bp.lsize();
    }

    fn record_free(&mut self, bp: &Blkptr, is_unique: bool) {
        if bp.is_hole() || bp.is_embedded() {
            return;
        }
        let a = bp_asize_total(bp);
        self.asize_freed += a;
        if is_unique {
            self.asize_freed_unique += a;
        }
        self.psize_freed += bp.psize();
        self.lsize_freed += bp.lsize();
    }

    fn apply_to_u64(base: u64, added: u64, freed: u64) -> u64 {
        base.saturating_add(added).saturating_sub(freed)
    }
}

type DirReadResult = (DnodePhys, u64, Vec<(String, u64)>);

/// Summary returned by [`ZfsDatasetWriter::commit_txg`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxgCommitSummary {
    pub committed_txg: u64,
    pub new_rootbp: Blkptr,
    pub new_dataset_bp: Blkptr,
    pub uberblock_slot: usize,
    pub total_allocated_bytes: u64,
}

/// Summary returned by [`ZfsDatasetWriter::create_snapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotCommitSummary {
    pub txg_summary: TxgCommitSummary,
    pub snap_obj: u64,
    pub snap_deadlist_obj: u64,
    pub new_head_deadlist_obj: u64,
}

/// Summary returned by [`ZfsDatasetWriter::create_clone`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloneCommitSummary {
    pub txg_summary: TxgCommitSummary,
    pub origin_snap_obj: u64,
    pub clone_dir_obj: u64,
    pub clone_head_obj: u64,
}

/// Summary returned by [`ZfsDatasetWriter::replay_zil`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZilReplaySummary {
    pub claimed_txg: u64,
    pub records_replayed: usize,
    pub zil_blocks_freed: usize,
}

/// Summary returned by [`ZfsDatasetWriter::change_key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyChangeSummary {
    /// Committed TXG summary carrying the rewrapped `DSL_CRYPTO_KEY`.
    pub txg_summary: TxgCommitSummary,
    /// MOS object ID of the updated `DSL_CRYPTO_KEY` FatZAP.
    pub dck_obj: u64,
    /// Monotonically incremented key-change epoch for this session.
    pub key_epoch: u64,
    /// OpenZFS `zfs_keyformat_t` (`1` = raw, `2` = hex, `3` = passphrase).
    pub new_keyformat: u64,
    /// Fresh 96-bit AES-GCM wrapping IV stored in `DSL_CRYPTO_IV`.
    pub new_wrap_iv: [u8; ZIO_DATA_IV_LEN],
}

/// Summary returned by [`ZfsDatasetWriter::rollback_to_snapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollbackCommitSummary {
    /// Committed TXG summary of the atomic rollback transaction.
    pub txg_summary: TxgCommitSummary,
    /// MOS object ID of the target snapshot rolled back to.
    pub target_snap_obj: u64,
    /// Number of newer snapshots destroyed during rollback (`0` when rolling back to latest).
    pub destroyed_snapshots: usize,
    /// Number of unique dataset/ZIL blocks freed by the rollback.
    pub freed_blocks: usize,
}

/// Summary returned by [`ZfsDatasetWriter::create_dataset`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatasetCreateSummary {
    /// Committed TXG summary of the dataset creation.
    pub txg_summary: TxgCommitSummary,
    /// MOS object ID of the new `dsl_dir`.
    pub child_dir_obj: u64,
    /// MOS object ID of the new `dsl_dataset` head object.
    pub child_head_obj: u64,
}

/// Summary returned by [`ZfsDatasetWriter::destroy_dataset`] and [`ZfsDatasetWriter::destroy_snapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DestroySummary {
    /// Committed TXG summary of the destruction.
    pub txg_summary: TxgCommitSummary,
    /// MOS object ID of the destroyed `dsl_dir` or snapshot `dsl_dataset`.
    pub destroyed_obj: u64,
    /// Number of unique blocks freed by the destruction.
    pub freed_blocks: usize,
}

/// Summary returned by [`ZfsDatasetWriter::rename_dataset`] and [`ZfsDatasetWriter::rename_snapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenameSummary {
    /// Committed TXG summary of the rename.
    pub txg_summary: TxgCommitSummary,
    /// MOS object ID of the renamed `dsl_dir` or snapshot `dsl_dataset`.
    pub obj: u64,
}

/// Summary returned by [`ZfsDatasetWriter::promote_clone`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromoteSummary {
    /// Committed TXG summary of the promotion.
    pub txg_summary: TxgCommitSummary,
    /// MOS object ID of the origin snapshot moved onto the clone.
    pub origin_snap_obj: u64,
    /// MOS object ID of the former origin `dsl_dir` (now dependent on `origin_snap_obj`).
    pub origin_dir_obj: u64,
    /// MOS object ID of the promoted clone `dsl_dir`.
    pub clone_dir_obj: u64,
}

/// Summary returned by [`ZfsDatasetWriter::hold_snapshot`] and [`ZfsDatasetWriter::release_snapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HoldSummary {
    /// Committed TXG summary of the hold/release.
    pub txg_summary: TxgCommitSummary,
    /// MOS object ID of the snapshot `dsl_dataset`.
    pub snap_obj: u64,
    /// MOS object ID of the snapshot's `DMU_OT_USERREFS` microZAP.
    pub userrefs_obj: u64,
    /// Remaining active hold count on the snapshot after the commit.
    pub hold_count: usize,
}

/// Internal commit hook passed through [`ZfsDatasetWriter::commit_txg_with_action`].
enum CommitAction {
    Normal,
    WriteDirtyZil(ZilHeader),
    CreateDataset {
        child_name: String,
    },
    DestroyDataset {
        child_name: String,
    },
    DestroySnapshot {
        snap_name: String,
    },
    RenameDataset {
        old_name: String,
        new_name: String,
    },
    RenameSnapshot {
        old_snap: String,
        new_snap: String,
    },
    CreateSnapshot {
        snap_name: String,
    },
    CreateClone {
        snap_name: String,
        clone_name: String,
    },
    PromoteClone,
    HoldSnapshot {
        snap_name: String,
        tag: String,
    },
    ReleaseSnapshot {
        snap_name: String,
        tag: String,
    },
    CreateBookmark {
        snap_name: String,
        bookmark_name: String,
    },
    DestroyBookmark {
        bookmark_name: String,
    },
    ChangeKey {
        new_wkey: WrappingKey,
        new_keyformat: u64,
        new_pbkdf2_salt: Option<u64>,
        new_pbkdf2_iters: Option<u64>,
        new_wrap_iv: [u8; ZIO_DATA_IV_LEN],
        dck_obj: u64,
    },
    Rollback {
        snap_name: String,
        recursive: bool,
    },
    SetProp {
        prop_name: String,
        prop_value: DatasetPropValue,
    },
    InheritProp {
        prop_name: String,
        received: bool,
    },
    SetPoolProp {
        prop_name: String,
        prop_value: Option<DatasetPropValue>,
    },
}

/// Mutable Copy-on-Write TXG session targeting a ZPL dataset (unencrypted or
/// native `AES-*-GCM` encrypted) inside an OpenZFS pool.
pub struct ZfsDatasetWriter<D: BlockDeviceMut, A: ZfsAccel = ScalarAccel> {
    dev: D,
    accel: A,
    probe: VdevProbe,
    mos_raw: Vec<u8>,
    mos: ObjsetPhys,
    mos_endian: Endianness,
    mos_cksum_algo: ChecksumAlgorithm,
    checksum_salt: Option<[u8; 32]>,
    allocator: MetaslabAllocator,

    // Target dataset state
    dataset_name: String,
    dsl_dir_obj: u64,
    dataset_obj: u64,
    dsl_dataset: DslDatasetPhys,
    ds_raw: Vec<u8>,
    ds_objset: ObjsetPhys,
    ds_endian: Endianness,
    ds_cksum_algo: ChecksumAlgorithm,
    ds_copies: usize,
    sa_table: SaTable,
    root_dir_ino: u64,
    template_file_bonus: Vec<u8>,
    template_dir_bonus: Vec<u8>,

    // Native encryption state (`None` for unencrypted datasets)
    crypt_key: Option<ZioCryptKey>,
    wrapping_key: Option<WrappingKey>,
    crypto_root_ddobj: u64,
    crypto_keyformat: u64,
    crypto_pbkdf2_salt: Option<u64>,
    crypto_pbkdf2_iters: Option<u64>,
    key_epoch: u64,
    iv_gen: IvNonceGenerator,

    // Open TXG staging buffers (dataset-level)
    next_txg: u64,
    dirty_dnodes: BTreeMap<u64, DnodePhys>,
    dirty_blocks: BTreeMap<(u64, u64), Vec<u8>>,
    freed_dnodes: BTreeSet<u64>,
    pending_zil_free_bps: Vec<Blkptr>,
    next_alloc_ino_hint: u64,
    telemetry: crate::sync_prim::Arc<crate::metrics::ZfsTelemetryCounters>,
}

impl<D: BlockDeviceMut> ZfsDatasetWriter<D, ScalarAccel> {
    /// Open an existing unencrypted ZPL dataset (`dataset_name`, e.g. `"plain"`)
    /// for atomic Copy-on-Write TXG mutations.
    pub fn open(dev: D, dataset_name: &str) -> Result<Self, ZfsError> {
        Self::open_with_key(dev, dataset_name, DatasetKey::None)
    }

    /// Open an existing ZPL dataset (unencrypted or encrypted with `key`) for
    /// atomic Copy-on-Write TXG mutations.
    pub fn open_with_key(
        dev: D,
        dataset_name: &str,
        key: DatasetKey<'_>,
    ) -> Result<Self, ZfsError> {
        let probe = probe_vdev(&dev)?;
        let rootbp = probe.active_uberblock.uberblock.rootbp;
        let mos_endian = rootbp.byte_order();
        let mos_cksum_algo = rootbp.checksum().unwrap_or(ChecksumAlgorithm::Fletcher4);
        let base_ctx = ZioReadContext::default();
        let mos_raw = read_block_with_accel(&dev, &rootbp, &base_ctx, &ScalarAccel)?.data;
        let mos = ObjsetPhys::parse(&mos_raw, mos_endian)?;

        let allocator = MetaslabAllocator::load(&dev, &probe, &mos)?;

        // Locate dataset via ZfsPool (handles encryption-root PBKDF2 inheritance & HMAC checks).
        let pool = ZfsPool::open(&dev)?;
        let opened = pool.open_dataset(dataset_name, key)?;
        if opened.is_snapshot() {
            return Err(ZfsError::ReadOnlyDataset);
        }

        let checksum_salt = opened.checksum_salt;
        let dsl_dir_obj = opened.dsl_dir_obj;
        let dataset_obj = opened.dataset_obj;
        let dsl_dataset = opened.dsl_dataset;
        let crypt_key = opened.crypt_key.clone();

        // Derive/retain wrapping key & on-disk crypto metadata when dataset is encrypted.
        let mut wrapping_key = None;
        let mut crypto_root_ddobj = dsl_dir_obj;
        let mut crypto_keyformat = 1u64;
        let mut crypto_pbkdf2_salt = None;
        let mut crypto_pbkdf2_iters = None;
        if crypt_key.is_some() {
            let mos_ctx = pool.mos_context();
            let on_disk = OnDiskCryptoKey::load_for_dsl_dir(&dev, &mos, dsl_dir_obj, &mos_ctx)?;
            crypto_root_ddobj = on_disk.root_ddobj;
            crypto_keyformat = on_disk.keyformat;
            crypto_pbkdf2_salt = on_disk.pbkdf2_salt;
            crypto_pbkdf2_iters = on_disk.pbkdf2_iters;
            if (crypto_pbkdf2_salt.is_none() || crypto_pbkdf2_iters.is_none())
                && crypto_root_ddobj != dsl_dir_obj
                && let Ok(root_on_disk) =
                    OnDiskCryptoKey::load_for_dsl_dir(&dev, &mos, crypto_root_ddobj, &mos_ctx)
            {
                if crypto_pbkdf2_salt.is_none() {
                    crypto_pbkdf2_salt = root_on_disk.pbkdf2_salt;
                }
                if crypto_pbkdf2_iters.is_none() {
                    crypto_pbkdf2_iters = root_on_disk.pbkdf2_iters;
                }
            }
            wrapping_key = match key {
                DatasetKey::None => return Err(ZfsError::MissingEncryptionKey),
                DatasetKey::Raw(raw) => Some(WrappingKey::from_raw_slice(raw)?),
                DatasetKey::Wrapping(wk) => Some((*wk).clone()),
                DatasetKey::Passphrase(pass) => {
                    let s = crypto_pbkdf2_salt.ok_or(ZfsError::MissingConfigField("pbkdf2salt"))?;
                    let it =
                        crypto_pbkdf2_iters.ok_or(ZfsError::MissingConfigField("pbkdf2iters"))?;
                    Some(WrappingKey::from_passphrase(pass, s, it)?)
                }
            };
        }

        let ds_bp = dsl_dataset.bp;
        let ds_endian = ds_bp.byte_order();
        let ds_cksum_algo = ds_bp.checksum().unwrap_or(if crypt_key.is_some() {
            ChecksumAlgorithm::Sha256
        } else {
            ChecksumAlgorithm::Fletcher4
        });
        let ds_copies = bp_copy_count(&ds_bp, 2);
        let ds_ctx = ZioReadContext {
            checksum_salt,
            crypt_key: crypt_key.as_ref(),
        };
        let ds_raw = read_block_with_accel(&dev, &ds_bp, &ds_ctx, &ScalarAccel)?.data;
        let ds_objset = ObjsetPhys::parse(&ds_raw, ds_endian)?;
        let sa_table = SaTable::load(&dev, &ds_objset, &ds_ctx)?;

        let master_dn = read_dnode(&dev, &ds_objset.meta_dnode, 1, &ds_ctx)?;
        let root_dir_ino = zap_lookup(&dev, &master_dn, "ROOT", &ds_ctx)?.as_u64()?;
        let root_dn = read_dnode(&dev, &ds_objset.meta_dnode, root_dir_ino, &ds_ctx)?;
        let template_dir_bonus = root_dn.bonus.clone();

        // Find a plain regular file in ROOT without xattr/symlink SA fields (else fall back to root_dn bonus).
        let mut template_file_bonus = template_dir_bonus.clone();
        if let Ok(entries) = crate::dmu::read_zap_entries(&dev, &root_dn, &ds_ctx) {
            for ent in entries {
                if let Ok(raw) = ent.as_u64() {
                    let (ino, dtype) = decode_zpl_dirent(raw);
                    if dtype == DT_REG
                        && let Ok(fdn) = read_dnode(&dev, &ds_objset.meta_dnode, ino, &ds_ctx)
                        && fdn.dn_bonustype == DMU_OT_SA
                        && !fdn.bonus.is_empty()
                        && let Ok(attrs) = sa_table.decode_dnode_zpl_attrs(&dev, &fdn, &ds_ctx)
                        && attrs.dxattr_raw.is_none()
                        && attrs.symlink.is_none()
                    {
                        template_file_bonus = fdn.bonus;
                        break;
                    }
                }
            }
        }

        let next_txg = probe.active_uberblock.uberblock.txg + 1;
        // Derive a non-zero per-(dataset_guid, session_start_txg) salt so (salt, iv)
        // never repeats across separate writer sessions on the same dataset.
        let initial_salt = mix64(next_txg ^ dsl_dataset.guid.rotate_left(17)) | 1;
        let iv_gen = IvNonceGenerator::new(initial_salt, 1)?;

        drop(pool);

        Ok(Self {
            dev,
            accel: ScalarAccel,
            probe,
            mos_raw,
            mos,
            mos_endian,
            mos_cksum_algo,
            checksum_salt,
            allocator,
            dataset_name: String::from(dataset_name),
            dsl_dir_obj,
            dataset_obj,
            dsl_dataset,
            ds_raw,
            ds_objset,
            ds_endian,
            ds_cksum_algo,
            ds_copies,
            sa_table,
            root_dir_ino,
            template_file_bonus,
            template_dir_bonus,
            crypt_key,
            wrapping_key,
            crypto_root_ddobj,
            crypto_keyformat,
            crypto_pbkdf2_salt,
            crypto_pbkdf2_iters,
            key_epoch: 1,
            iv_gen,
            next_txg,
            dirty_dnodes: BTreeMap::new(),
            dirty_blocks: BTreeMap::new(),
            freed_dnodes: BTreeSet::new(),
            pending_zil_free_bps: Vec::new(),
            next_alloc_ino_hint: root_dir_ino + 1,
            telemetry: crate::sync_prim::Arc::new(crate::metrics::ZfsTelemetryCounters::new()),
        })
    }
}

impl<D: BlockDeviceMut, A: ZfsAccel> ZfsDatasetWriter<D, A> {
    /// Attach a [`ZfsAccel`] backend (such as `moss_zfs_simd::SimdAccel`) to accelerate
    /// checksums and AES-256-GCM encryption/decryption during TXG commits.
    #[must_use]
    pub fn with_accel<B: ZfsAccel>(self, accel: B) -> ZfsDatasetWriter<D, B> {
        ZfsDatasetWriter {
            dev: self.dev,
            accel,
            probe: self.probe,
            mos_raw: self.mos_raw,
            mos: self.mos,
            mos_endian: self.mos_endian,
            mos_cksum_algo: self.mos_cksum_algo,
            checksum_salt: self.checksum_salt,
            allocator: self.allocator,
            dataset_name: self.dataset_name,
            dsl_dir_obj: self.dsl_dir_obj,
            dataset_obj: self.dataset_obj,
            dsl_dataset: self.dsl_dataset,
            ds_raw: self.ds_raw,
            ds_objset: self.ds_objset,
            ds_endian: self.ds_endian,
            ds_cksum_algo: self.ds_cksum_algo,
            ds_copies: self.ds_copies,
            sa_table: self.sa_table,
            root_dir_ino: self.root_dir_ino,
            template_file_bonus: self.template_file_bonus,
            template_dir_bonus: self.template_dir_bonus,
            crypt_key: self.crypt_key,
            wrapping_key: self.wrapping_key,
            crypto_root_ddobj: self.crypto_root_ddobj,
            crypto_keyformat: self.crypto_keyformat,
            crypto_pbkdf2_salt: self.crypto_pbkdf2_salt,
            crypto_pbkdf2_iters: self.crypto_pbkdf2_iters,
            key_epoch: self.key_epoch,
            iv_gen: self.iv_gen,
            next_txg: self.next_txg,
            dirty_dnodes: self.dirty_dnodes,
            dirty_blocks: self.dirty_blocks,
            freed_dnodes: self.freed_dnodes,
            pending_zil_free_bps: self.pending_zil_free_bps,
            next_alloc_ino_hint: self.next_alloc_ino_hint,
            telemetry: self.telemetry,
        }
    }

    /// Attach caller-supplied shared [`crate::metrics::ZfsTelemetryCounters`] to this writer.
    #[must_use]
    pub fn with_telemetry(
        mut self,
        telemetry: crate::sync_prim::Arc<crate::metrics::ZfsTelemetryCounters>,
    ) -> Self {
        self.telemetry = telemetry;
        self
    }

    /// Shared observability counters tracking TXG syncs and aborts on this writer.
    #[must_use]
    pub const fn telemetry(&self) -> &crate::sync_prim::Arc<crate::metrics::ZfsTelemetryCounters> {
        &self.telemetry
    }

    /// Whether the targeted dataset uses native OpenZFS encryption.
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        self.crypt_key.is_some()
    }

    /// Current monotonic AES-GCM `(salt, IV)` nonce generator state.
    #[must_use]
    pub const fn iv_nonce_generator(&self) -> IvNonceGenerator {
        self.iv_gen
    }

    /// Monotonic key-wrapping epoch (`1` on open, incremented atomically on [`Self::change_key`]).
    #[must_use]
    pub const fn key_epoch(&self) -> u64 {
        self.key_epoch
    }

    /// Root directory inode number (`ROOT` in ZPL Master Node).
    #[must_use]
    pub const fn root_ino(&self) -> u64 {
        self.root_dir_ino
    }

    /// Next TXG number that will be committed by [`Self::commit_txg`].
    #[must_use]
    pub const fn next_txg(&self) -> u64 {
        self.next_txg
    }

    /// Current metaslab allocator reference (for diagnostics & free-space inspection).
    #[must_use]
    pub const fn allocator(&self) -> &MetaslabAllocator {
        &self.allocator
    }

    /// Consume the writer and return the underlying mutable block device.
    #[must_use]
    pub fn into_device(self) -> D {
        self.dev
    }

    fn ds_zio_ctx(&self) -> ZioReadContext<'_> {
        ZioReadContext {
            checksum_salt: self.checksum_salt,
            crypt_key: self.crypt_key.as_ref(),
        }
    }

    /// Load a dnode from staged `dirty_dnodes` or on-disk dataset `meta_dnode`.
    fn get_dnode(&self, ino: u64) -> Result<DnodePhys, ZfsError> {
        if let Some(dn) = self.dirty_dnodes.get(&ino) {
            return Ok(dn.clone());
        }
        read_dnode(
            &self.dev,
            &self.ds_objset.meta_dnode,
            ino,
            &self.ds_zio_ctx(),
        )
    }

    /// Load a level-0 data block of `ino` from staged `dirty_blocks` or disk.
    fn get_dnode_block(&self, ino: u64, dn: &DnodePhys, blkid: u64) -> Result<Vec<u8>, ZfsError> {
        if let Some(blk) = self.dirty_blocks.get(&(ino, blkid)) {
            return Ok(blk.clone());
        }
        read_dnode_block(&self.dev, dn, blkid, &self.ds_zio_ctx())
    }

    /// Find the first unused (`dn_type == 0`) dnode slot inside the dataset's existing `meta_dnode` blocks,
    /// or allocate at `preferred_ino` if specified and unoccupied.
    fn alloc_free_ino_with_preference(&mut self, preferred: Option<u64>) -> Result<u64, ZfsError> {
        let blk_sz = self.ds_objset.meta_dnode.data_block_size();
        let dnodes_per_blk = (blk_sz / DNODE_SIZE) as u64;
        let max_blkid = self.ds_objset.meta_dnode.dn_maxblkid;
        let max_ino = (max_blkid + 1) * dnodes_per_blk;
        let ctx = self.ds_zio_ctx();

        if let Some(p) = preferred
            && p >= 2
            && p < max_ino
            && !self.dirty_dnodes.contains_key(&p)
            && !self.freed_dnodes.contains(&p)
        {
            let blkid = p / dnodes_per_blk;
            let bp = resolve_dnode_blkptr(&self.dev, &self.ds_objset.meta_dnode, blkid, &ctx)?;
            if !bp.is_hole() {
                let dn = read_dnode(&self.dev, &self.ds_objset.meta_dnode, p, &ctx)?;
                if dn.dn_type == 0 {
                    if p >= self.next_alloc_ino_hint {
                        self.next_alloc_ino_hint = p + 1;
                    }
                    return Ok(p);
                }
            }
        }

        let start_ino = self.next_alloc_ino_hint.max(2);
        let start_blkid = start_ino / dnodes_per_blk;
        for blkid in start_blkid..=max_blkid {
            let bp = resolve_dnode_blkptr(&self.dev, &self.ds_objset.meta_dnode, blkid, &ctx)?;
            if bp.is_hole() {
                continue;
            }
            let blk = read_block_with_accel(&self.dev, &bp, &ctx, &self.accel)?.data;
            let mut slot = 0usize;
            while slot < dnodes_per_blk as usize {
                let off = slot * DNODE_SIZE;
                let on_disk_type = blk[off];
                if on_disk_type != 0 {
                    let extra = blk[off + 12] as usize;
                    slot += 1 + extra;
                    continue;
                }
                let candidate = blkid * dnodes_per_blk + slot as u64;
                if candidate >= start_ino
                    && !self.dirty_dnodes.contains_key(&candidate)
                    && !self.freed_dnodes.contains(&candidate)
                {
                    self.next_alloc_ino_hint = candidate + 1;
                    return Ok(candidate);
                }
                slot += 1;
            }
        }
        Err(ZfsError::NoSpace)
    }

    /// Read microZAP entries of directory `dir_ino` (including staged edits).
    fn read_dir_entries(&self, dir_ino: u64) -> Result<DirReadResult, ZfsError> {
        let dn = self.get_dnode(dir_ino)?;
        if dn.dn_type != DMU_OT_DIRECTORY_CONTENTS {
            return Err(ZfsError::NotADirectory);
        }
        let blk = self.get_dnode_block(dir_ino, &dn, 0)?;
        let zbt = dn.endian.read_u64(blk[0..8].try_into().unwrap());
        if zbt != crate::dmu::ZBT_MICRO {
            return Err(ZfsError::InvalidDmuObject(
                "ZFS-M4a directory mutation currently supports microZAP directories",
            ));
        }
        let salt = dn.endian.read_u64(blk[8..16].try_into().unwrap());
        let parsed = parse_micro_zap(&blk, dn.endian)?;
        let mut pairs = Vec::with_capacity(parsed.len());
        for ent in parsed {
            let val = ent.as_u64()?;
            pairs.push((ent.name, val));
        }
        Ok((dn, salt, pairs))
    }

    /// Stage updated microZAP entries into `dir_ino` (growing microZAP block size up to 16 KiB if needed).
    fn stage_dir_entries(
        &mut self,
        dir_ino: u64,
        mut dn: DnodePhys,
        salt: u64,
        entries: &[(String, u64)],
    ) -> Result<(), ZfsError> {
        let mut blk_sz = dn.data_block_size().max(512);
        while (blk_sz - 64) / 64 < entries.len() {
            blk_sz = blk_sz.checked_mul(2).ok_or(ZfsError::NoSpace)?;
            if blk_sz > 16384 {
                return Err(ZfsError::InvalidDmuObject(
                    "directory exceeds 16 KiB microZAP capacity",
                ));
            }
        }
        let borrowed: Vec<(&str, u64)> = entries.iter().map(|(k, v)| (k.as_str(), *v)).collect();
        let encoded = encode_micro_zap(&borrowed, salt, blk_sz, dn.endian)?;
        dn.dn_datablkszsec = (blk_sz / SPA_MINBLOCKSIZE as usize) as u16;
        dn.dn_maxblkid = 0;

        // Update directory ZPL_SIZE = entries.len() + 2 (POSIX '.' and '..' convention in OpenZFS)
        let mut attrs = self
            .sa_table
            .decode_dnode_zpl_attrs(&self.dev, &dn, &self.ds_zio_ctx())?;
        attrs.size = (entries.len() as u64) + 2;
        let ts = self.probe.active_uberblock.uberblock.timestamp + 1;
        attrs.mtime = [ts, 0];
        attrs.ctime = [ts, 0];
        self.sa_table
            .patch_zpl_bonus(&mut dn.bonus, dn.endian, &attrs)?;

        self.dirty_blocks.insert((dir_ino, 0), encoded);
        self.dirty_dnodes.insert(dir_ino, dn);
        Ok(())
    }

    /// Create a new regular file named `name` inside `parent_ino` with `data`,
    /// returning the newly allocated inode number.
    pub fn create_file(
        &mut self,
        parent_ino: u64,
        name: &str,
        mode_perms: u32,
        uid: u64,
        gid: u64,
        data: &[u8],
    ) -> Result<u64, ZfsError> {
        self.create_file_at(parent_ino, name, mode_perms, uid, gid, data, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn create_file_at(
        &mut self,
        parent_ino: u64,
        name: &str,
        mode_perms: u32,
        uid: u64,
        gid: u64,
        data: &[u8],
        preferred_ino: Option<u64>,
    ) -> Result<u64, ZfsError> {
        let (parent_dn, salt, mut entries) = self.read_dir_entries(parent_ino)?;
        if entries.iter().any(|(k, _)| k == name) {
            return Err(ZfsError::AlreadyExists);
        }

        let ino = self.alloc_free_ino_with_preference(preferred_ino)?;
        let ts = self.probe.active_uberblock.uberblock.timestamp + 1;
        let mut bonus = self.template_file_bonus.clone();
        let attrs = ZplSaAttrs {
            mode: u64::from(S_IFREG | (mode_perms & 0o7777)),
            size: data.len() as u64,
            links: 1,
            uid,
            gid,
            parent: parent_ino,
            generation: self.next_txg,
            atime: [ts, 0],
            mtime: [ts, 0],
            ctime: [ts, 0],
            crtime: [ts, 0],
            ..ZplSaAttrs::default()
        };
        self.sa_table
            .patch_zpl_bonus(&mut bonus, self.ds_endian, &attrs)?;

        // Choose block size: for small single-block files, round up to 512B (OpenZFS dynamic blocksize);
        // for multi-block files, use DEFAULT_FILE_BLOCK_SIZE (128 KiB).
        let blk_sz = if data.is_empty() {
            512
        } else if data.len() <= DEFAULT_FILE_BLOCK_SIZE {
            ((data.len() + 511) & !511).max(512)
        } else {
            DEFAULT_FILE_BLOCK_SIZE
        };
        let nblocks = if data.is_empty() {
            0usize
        } else {
            data.len().div_ceil(blk_sz)
        };
        if nblocks > 3 {
            return Err(ZfsError::InvalidDmuObject(
                "ZFS-M4a single-level file creation supports up to 3 blocks (384 KiB)",
            ));
        }

        let dn = DnodePhys {
            dn_type: DMU_OT_PLAIN_FILE_CONTENTS,
            dn_indblkshift: 17,
            dn_nlevels: 1,
            dn_nblkptr: 1,
            dn_bonustype: DMU_OT_SA,
            dn_checksum: 0, // inherit
            dn_compress: 0, // inherit
            dn_flags: DNODE_FLAG_USED_BYTES,
            dn_datablkszsec: (blk_sz / SPA_MINBLOCKSIZE as usize) as u16,
            dn_bonuslen: bonus.len() as u16,
            dn_extra_slots: 0,
            dn_maxblkid: if nblocks == 0 {
                0
            } else {
                (nblocks - 1) as u64
            },
            dn_used: 0,
            blkptrs: vec![Blkptr::zero(); 1],
            bonus,
            spill_bp: None,
            endian: self.ds_endian,
        };
        let mut dn = dn;
        if nblocks > 1 {
            // Note: max 1 blkptr if bonus > 192 bytes, else up to 3 blkptrs.
            let avail_for_bps = DNODE_SIZE - 64 - dn.bonus.len();
            let max_bps = avail_for_bps / BLKPTR_SIZE;
            if nblocks > max_bps {
                return Err(ZfsError::InvalidDmuObject(
                    "multi-block file exceeds inline dnode blkptr slots",
                ));
            }
            dn.dn_nblkptr = nblocks as u8;
            dn.blkptrs = vec![Blkptr::zero(); nblocks];
        }

        for b in 0..nblocks {
            let start = b * blk_sz;
            let end = (start + blk_sz).min(data.len());
            let mut blk = vec![0u8; blk_sz];
            blk[..end - start].copy_from_slice(&data[start..end]);
            self.dirty_blocks.insert((ino, b as u64), blk);
        }

        self.dirty_dnodes.insert(ino, dn);
        entries.push((String::from(name), encode_zpl_dirent(ino, DT_REG)));
        self.stage_dir_entries(parent_ino, parent_dn, salt, &entries)?;
        Ok(ino)
    }

    /// Overwrite or extend a regular file's contents starting at `offset`.
    pub fn write_file(&mut self, ino: u64, offset: u64, data: &[u8]) -> Result<(), ZfsError> {
        let mut dn = self.get_dnode(ino)?;
        if dn.dn_type != DMU_OT_PLAIN_FILE_CONTENTS {
            return Err(ZfsError::NotARegularFile);
        }
        let mut attrs = self
            .sa_table
            .decode_dnode_zpl_attrs(&self.dev, &dn, &self.ds_zio_ctx())?;

        let end_off = offset
            .checked_add(data.len() as u64)
            .ok_or(ZfsError::NoSpace)?;

        let mut blk_sz = dn.data_block_size().max(512);
        // If single-block file needs to grow within 128 KiB, grow its block size cleanly.
        if dn.dn_nlevels == 1
            && dn.dn_maxblkid == 0
            && (end_off as usize) > blk_sz
            && (end_off as usize) <= DEFAULT_FILE_BLOCK_SIZE
        {
            let mut old_blk = if attrs.size > 0 {
                self.get_dnode_block(ino, &dn, 0)?
            } else {
                Vec::new()
            };
            blk_sz = ((end_off as usize) + 511) & !511;
            old_blk.resize(blk_sz, 0);
            dn.dn_datablkszsec = (blk_sz / SPA_MINBLOCKSIZE as usize) as u16;
            self.dirty_blocks.insert((ino, 0), old_blk);
        }

        let mut written = 0usize;
        while written < data.len() {
            let cur_off = offset + written as u64;
            let blkid = cur_off / blk_sz as u64;
            let in_blk = (cur_off % blk_sz as u64) as usize;
            let take = (blk_sz - in_blk).min(data.len() - written);

            let mut blk = self.get_dnode_block(ino, &dn, blkid)?;
            if blk.len() < blk_sz {
                blk.resize(blk_sz, 0);
            }
            blk[in_blk..in_blk + take].copy_from_slice(&data[written..written + take]);
            self.dirty_blocks.insert((ino, blkid), blk);
            if blkid > dn.dn_maxblkid {
                dn.dn_maxblkid = blkid;
            }
            written += take;
        }

        if end_off > attrs.size {
            attrs.size = end_off;
        }
        let ts = self.probe.active_uberblock.uberblock.timestamp + 1;
        attrs.mtime = [ts, 0];
        attrs.ctime = [ts, 0];
        self.sa_table
            .patch_zpl_bonus(&mut dn.bonus, dn.endian, &attrs)?;
        self.dirty_dnodes.insert(ino, dn);
        Ok(())
    }

    /// Create a new subdirectory named `name` inside `parent_ino`, returning its inode number.
    pub fn create_dir(
        &mut self,
        parent_ino: u64,
        name: &str,
        mode_perms: u32,
        uid: u64,
        gid: u64,
    ) -> Result<u64, ZfsError> {
        self.create_dir_at(parent_ino, name, mode_perms, uid, gid, None)
    }

    fn create_dir_at(
        &mut self,
        parent_ino: u64,
        name: &str,
        mode_perms: u32,
        uid: u64,
        gid: u64,
        preferred_ino: Option<u64>,
    ) -> Result<u64, ZfsError> {
        let (mut parent_dn, salt, mut entries) = self.read_dir_entries(parent_ino)?;
        if entries.iter().any(|(k, _)| k == name) {
            return Err(ZfsError::AlreadyExists);
        }

        let ino = self.alloc_free_ino_with_preference(preferred_ino)?;
        let ts = self.probe.active_uberblock.uberblock.timestamp + 1;
        let mut bonus = self.template_dir_bonus.clone();
        let attrs = ZplSaAttrs {
            mode: u64::from(S_IFDIR | (mode_perms & 0o7777)),
            size: 2, // '.' and '..'
            links: 2,
            uid,
            gid,
            parent: parent_ino,
            generation: self.next_txg,
            atime: [ts, 0],
            mtime: [ts, 0],
            ctime: [ts, 0],
            crtime: [ts, 0],
            ..ZplSaAttrs::default()
        };
        self.sa_table
            .patch_zpl_bonus(&mut bonus, self.ds_endian, &attrs)?;

        let dir_dn = DnodePhys {
            dn_type: DMU_OT_DIRECTORY_CONTENTS,
            dn_indblkshift: 17,
            dn_nlevels: 1,
            dn_nblkptr: 1,
            dn_bonustype: DMU_OT_SA,
            dn_checksum: 0,
            dn_compress: 0,
            dn_flags: DNODE_FLAG_USED_BYTES,
            dn_datablkszsec: 1, // 512B microZAP
            dn_bonuslen: bonus.len() as u16,
            dn_extra_slots: 0,
            dn_maxblkid: 0,
            dn_used: 0,
            blkptrs: vec![Blkptr::zero(); 1],
            bonus,
            spill_bp: None,
            endian: self.ds_endian,
        };
        let empty_zap = encode_micro_zap(&[], 0x5a46_5334_0000_0001u64 ^ ino, 512, self.ds_endian)?;
        self.dirty_blocks.insert((ino, 0), empty_zap);
        self.dirty_dnodes.insert(ino, dir_dn);

        // Increment parent ZPL_LINKS for new subdirectory '..'
        let mut pattrs =
            self.sa_table
                .decode_dnode_zpl_attrs(&self.dev, &parent_dn, &self.ds_zio_ctx())?;
        pattrs.links += 1;
        self.sa_table
            .patch_zpl_bonus(&mut parent_dn.bonus, parent_dn.endian, &pattrs)?;

        entries.push((String::from(name), encode_zpl_dirent(ino, DT_DIR)));
        self.stage_dir_entries(parent_ino, parent_dn, salt, &entries)?;
        Ok(ino)
    }

    /// Unlink a regular file (or empty directory) named `name` from `parent_ino`.
    pub fn unlink(&mut self, parent_ino: u64, name: &str) -> Result<u64, ZfsError> {
        let (mut parent_dn, salt, mut entries) = self.read_dir_entries(parent_ino)?;
        let pos = entries
            .iter()
            .position(|(k, _)| k == name)
            .ok_or(ZfsError::PathNotFound)?;
        let (_, raw_val) = entries.remove(pos);
        let (target_ino, dtype) = decode_zpl_dirent(raw_val);

        let mut target_dn = self.get_dnode(target_ino)?;
        let mut tattrs =
            self.sa_table
                .decode_dnode_zpl_attrs(&self.dev, &target_dn, &self.ds_zio_ctx())?;

        if dtype == DT_DIR {
            let (_, _, sub_entries) = self.read_dir_entries(target_ino)?;
            if !sub_entries.is_empty() {
                return Err(ZfsError::DirectoryNotEmpty);
            }
            let mut pattrs =
                self.sa_table
                    .decode_dnode_zpl_attrs(&self.dev, &parent_dn, &self.ds_zio_ctx())?;
            pattrs.links = pattrs.links.saturating_sub(1);
            self.sa_table
                .patch_zpl_bonus(&mut parent_dn.bonus, parent_dn.endian, &pattrs)?;
            self.freed_dnodes.insert(target_ino);
            self.dirty_dnodes.remove(&target_ino);
            self.dirty_blocks.retain(|&(ino, _), _| ino != target_ino);
        } else if tattrs.links <= 1 {
            self.freed_dnodes.insert(target_ino);
            self.dirty_dnodes.remove(&target_ino);
            self.dirty_blocks.retain(|&(ino, _), _| ino != target_ino);
        } else {
            tattrs.links -= 1;
            let ts = self.probe.active_uberblock.uberblock.timestamp + 1;
            tattrs.ctime = [ts, 0];
            self.sa_table
                .patch_zpl_bonus(&mut target_dn.bonus, target_dn.endian, &tattrs)?;
            self.dirty_dnodes.insert(target_ino, target_dn);
        }

        self.stage_dir_entries(parent_ino, parent_dn, salt, &entries)?;
        Ok(target_ino)
    }

    /// Atomically rename `(old_parent_ino, old_name)` to `(new_parent_ino, new_name)`.
    pub fn rename(
        &mut self,
        old_parent_ino: u64,
        old_name: &str,
        new_parent_ino: u64,
        new_name: &str,
    ) -> Result<u64, ZfsError> {
        if old_parent_ino == new_parent_ino && old_name == new_name {
            let (_, _, entries) = self.read_dir_entries(old_parent_ino)?;
            let (_, raw) = entries
                .iter()
                .find(|(k, _)| k == old_name)
                .ok_or(ZfsError::PathNotFound)?;
            return Ok(decode_zpl_dirent(*raw).0);
        }

        if old_parent_ino == new_parent_ino {
            let (parent_dn, salt, mut entries) = self.read_dir_entries(old_parent_ino)?;
            if entries.iter().any(|(k, _)| k == new_name) {
                return Err(ZfsError::AlreadyExists);
            }
            let pos = entries
                .iter()
                .position(|(k, _)| k == old_name)
                .ok_or(ZfsError::PathNotFound)?;
            let (_, raw_val) = entries.remove(pos);
            let (target_ino, _) = decode_zpl_dirent(raw_val);
            entries.push((String::from(new_name), raw_val));
            self.stage_dir_entries(old_parent_ino, parent_dn, salt, &entries)?;
            return Ok(target_ino);
        }

        let (mut old_dn, old_salt, mut old_entries) = self.read_dir_entries(old_parent_ino)?;
        let (mut new_dn, new_salt, mut new_entries) = self.read_dir_entries(new_parent_ino)?;
        if new_entries.iter().any(|(k, _)| k == new_name) {
            return Err(ZfsError::AlreadyExists);
        }
        let pos = old_entries
            .iter()
            .position(|(k, _)| k == old_name)
            .ok_or(ZfsError::PathNotFound)?;
        let (_, raw_val) = old_entries.remove(pos);
        let (target_ino, dtype) = decode_zpl_dirent(raw_val);
        new_entries.push((String::from(new_name), raw_val));

        // Update ZPL_PARENT on moved object
        let mut target_dn = self.get_dnode(target_ino)?;
        let mut tattrs =
            self.sa_table
                .decode_dnode_zpl_attrs(&self.dev, &target_dn, &self.ds_zio_ctx())?;
        tattrs.parent = new_parent_ino;
        let ts = self.probe.active_uberblock.uberblock.timestamp + 1;
        tattrs.ctime = [ts, 0];
        self.sa_table
            .patch_zpl_bonus(&mut target_dn.bonus, target_dn.endian, &tattrs)?;
        self.dirty_dnodes.insert(target_ino, target_dn);

        if dtype == DT_DIR {
            let mut oattrs =
                self.sa_table
                    .decode_dnode_zpl_attrs(&self.dev, &old_dn, &self.ds_zio_ctx())?;
            oattrs.links = oattrs.links.saturating_sub(1);
            self.sa_table
                .patch_zpl_bonus(&mut old_dn.bonus, old_dn.endian, &oattrs)?;

            let mut nattrs =
                self.sa_table
                    .decode_dnode_zpl_attrs(&self.dev, &new_dn, &self.ds_zio_ctx())?;
            nattrs.links += 1;
            self.sa_table
                .patch_zpl_bonus(&mut new_dn.bonus, new_dn.endian, &nattrs)?;
        }

        self.stage_dir_entries(old_parent_ino, old_dn, old_salt, &old_entries)?;
        self.stage_dir_entries(new_parent_ino, new_dn, new_salt, &new_entries)?;
        Ok(target_ino)
    }

    /// Free an old dataset `Blkptr` if and only if it is not pinned by a snapshot
    /// (`should_free_replaced_bp`), recording accounting deltas in `delta`.
    fn maybe_free_dataset_bp(
        allocator: &mut MetaslabAllocator,
        bp: &Blkptr,
        prev_snap_txg: u64,
        delta: &mut SpaceDelta,
    ) -> Result<(), ZfsError> {
        if bp.is_hole() || bp.is_embedded() {
            return Ok(());
        }
        let is_unique = should_free_replaced_bp(bp.logical_birth(), prev_snap_txg);
        delta.record_free(bp, is_unique);
        if is_unique {
            queue_free_bp_dvas(allocator, bp)?;
        }
        Ok(())
    }

    /// Recursively free all blocks referenced by a dataset dnode being deleted (`unlink`).
    fn free_dnode_tree(
        dev: &D,
        allocator: &mut MetaslabAllocator,
        dn: &DnodePhys,
        prev_snap_txg: u64,
        ctx: &ZioReadContext<'_>,
        accel: &A,
        delta: &mut SpaceDelta,
    ) -> Result<(), ZfsError> {
        fn free_bp_recursive<D: BlockDevice, A: ZfsAccel>(
            dev: &D,
            allocator: &mut MetaslabAllocator,
            bp: &Blkptr,
            prev_snap_txg: u64,
            ctx: &ZioReadContext<'_>,
            accel: &A,
            delta: &mut SpaceDelta,
        ) -> Result<(), ZfsError> {
            if bp.is_hole() || bp.is_embedded() {
                return Ok(());
            }
            if bp.level() > 0 {
                let ind = read_block_with_accel(dev, bp, ctx, accel)?.data;
                let bo = bp.byte_order();
                for chunk in ind.as_chunks::<BLKPTR_SIZE>().0 {
                    let child = Blkptr::from_bytes(chunk, bo);
                    free_bp_recursive(dev, allocator, &child, prev_snap_txg, ctx, accel, delta)?;
                }
            }
            ZfsDatasetWriter::<crate::VecDevice, ScalarAccel>::maybe_free_dataset_bp_static(
                allocator,
                bp,
                prev_snap_txg,
                delta,
            )
        }

        for bp in &dn.blkptrs {
            free_bp_recursive(dev, allocator, bp, prev_snap_txg, ctx, accel, delta)?;
        }
        if let Some(spill) = &dn.spill_bp {
            Self::maybe_free_dataset_bp(allocator, spill, prev_snap_txg, delta)?;
        }
        Ok(())
    }

    fn maybe_free_dataset_bp_static(
        allocator: &mut MetaslabAllocator,
        bp: &Blkptr,
        prev_snap_txg: u64,
        delta: &mut SpaceDelta,
    ) -> Result<(), ZfsError> {
        Self::maybe_free_dataset_bp(allocator, bp, prev_snap_txg, delta)
    }

    /// CoW-update a single level-0 block pointer inside `dn` at `blkid`,
    /// rewriting any parent indirect blocks bottom-up and returning the updated `DnodePhys`.
    #[allow(clippy::too_many_arguments)]
    fn cow_update_dnode_bp(
        dev: &mut D,
        allocator: &mut MetaslabAllocator,
        crypt_key: Option<&ZioCryptKey>,
        iv_gen: &mut IvNonceGenerator,
        accel: &A,
        dn: &mut DnodePhys,
        blkid: u64,
        new_leaf_bp: Blkptr,
        prev_snap_txg: u64,
        txg: u64,
        cksum_algo: ChecksumAlgorithm,
        checksum_salt: Option<&[u8; 32]>,
        ctx: &ZioReadContext<'_>,
        delta: &mut SpaceDelta,
    ) -> Result<(), ZfsError> {
        let levels = dn.dn_nlevels as usize;
        if levels == 0 {
            return Err(ZfsError::InvalidDmuObject("dnode has 0 levels"));
        }
        if levels == 1 {
            let idx = blkid as usize;
            if idx >= dn.blkptrs.len() {
                return Err(ZfsError::InvalidDmuObject(
                    "blkid exceeds level-1 dnode blkptr count",
                ));
            }
            let old_bp = dn.blkptrs[idx];
            let old_used = bp_asize_total(&old_bp);
            let new_used = bp_asize_total(&new_leaf_bp);
            Self::maybe_free_dataset_bp(allocator, &old_bp, prev_snap_txg, delta)?;
            dn.blkptrs[idx] = new_leaf_bp;
            if (dn.dn_flags & DNODE_FLAG_USED_BYTES) != 0 {
                dn.dn_used = dn.dn_used.saturating_add(new_used).saturating_sub(old_used);
            } else {
                dn.dn_used = dn
                    .dn_used
                    .saturating_add(new_used >> 9)
                    .saturating_sub(old_used >> 9);
            }
            return Ok(());
        }

        // Multi-level indirect CoW path (levels >= 2)
        let shift = (dn.dn_indblkshift as u32)
            .checked_sub(7)
            .ok_or(ZfsError::InvalidDmuObject("invalid dn_indblkshift"))?;
        let epb_mask = (1u64 << shift) - 1;
        let top_idx = (blkid >> (shift * (levels as u32 - 1))) as usize;
        if top_idx >= dn.blkptrs.len() {
            return Err(ZfsError::InvalidDmuObject(
                "top indirect index out of range",
            ));
        }

        // Read existing chain top-down
        let mut chain_bps: Vec<Blkptr> = Vec::with_capacity(levels);
        let mut chain_data: Vec<Vec<u8>> = Vec::with_capacity(levels - 1);
        let mut chain_idx: Vec<usize> = Vec::with_capacity(levels - 1);
        let ind_sz = 1usize << dn.dn_indblkshift;

        let mut cur_bp = dn.blkptrs[top_idx];
        for lvl in (1..levels).rev() {
            chain_bps.push(cur_bp);
            let idx = ((blkid >> (shift * (lvl as u32 - 1))) & epb_mask) as usize;
            chain_idx.push(idx);
            let data = if cur_bp.is_hole() {
                vec![0u8; ind_sz]
            } else {
                read_block_with_accel(dev, &cur_bp, ctx, accel)?.data
            };
            let off = idx * BLKPTR_SIZE;
            let mut raw = [0u8; BLKPTR_SIZE];
            raw.copy_from_slice(&data[off..off + BLKPTR_SIZE]);
            let next_bp = Blkptr::from_bytes(&raw, dn.endian);
            chain_data.push(data);
            cur_bp = next_bp;
        }

        // Free replaced leaf BP
        let mut used_added = bp_asize_total(&new_leaf_bp);
        let mut used_freed = bp_asize_total(&cur_bp);
        Self::maybe_free_dataset_bp(allocator, &cur_bp, prev_snap_txg, delta)?;

        // Rebuild indirect blocks bottom-up
        let mut child_bp = new_leaf_bp;
        for step in (0..levels - 1).rev() {
            let lvl = (levels - 1 - step) as u8;
            let old_ind_bp = chain_bps[step];
            let idx = chain_idx[step];
            let mut ind_bytes = core::mem::take(&mut chain_data[step]);
            let off = idx * BLKPTR_SIZE;
            ind_bytes[off..off + BLKPTR_SIZE].copy_from_slice(&child_bp.to_bytes(dn.endian));

            // Recompute exact indirect bp_fill = sum of child logical fill counts
            let mut fill_sum = 0u64;
            for chunk in ind_bytes.as_chunks::<BLKPTR_SIZE>().0 {
                let cbp = Blkptr::from_bytes(chunk, dn.endian);
                if !cbp.is_hole() {
                    fill_sum += cbp.fill_count(cbp.is_encrypted());
                }
            }

            let copies = bp_copy_count(&old_ind_bp, 2);
            let new_ind_bp = write_dataset_block_raw(
                dev,
                allocator,
                crypt_key,
                iv_gen,
                accel,
                &ind_bytes,
                dn.dn_type,
                lvl,
                cksum_algo,
                copies,
                txg,
                fill_sum,
                dn.endian,
                checksum_salt,
            )?;
            delta.record_alloc(&new_ind_bp);
            used_added += bp_asize_total(&new_ind_bp);
            used_freed += bp_asize_total(&old_ind_bp);
            Self::maybe_free_dataset_bp(allocator, &old_ind_bp, prev_snap_txg, delta)?;
            child_bp = new_ind_bp;
        }

        dn.blkptrs[top_idx] = child_bp;
        if (dn.dn_flags & DNODE_FLAG_USED_BYTES) != 0 {
            dn.dn_used = dn
                .dn_used
                .saturating_add(used_added)
                .saturating_sub(used_freed);
        } else {
            dn.dn_used = dn
                .dn_used
                .saturating_add(used_added >> 9)
                .saturating_sub(used_freed >> 9);
        }
        Ok(())
    }

    /// Atomically commit all staged mutations as `txg = old_txg + 1`:
    /// 1. CoW-write all dirty dataset data blocks, dnode blocks, and dataset `objset_phys_t`.
    /// 2. Update `dsl_dataset_phys_t` and `dsl_dir_phys_t` accounting in MOS (fixing `dd_used_breakdown`
    ///    offsets `104`/`120`, and optionally creating a snapshot or CoW clone).
    /// 3. Flush dirty MOS ZAP/deadlist blocks and pre-allocate CoW DVAs for dirty metaslab space map
    ///    blocks, MOS `meta_dnode` blocks, and MOS `objset_phys_t` (`rootbp`), so 100% of TXG
    ///    allocs/frees are captured in one exact zero-leak pass!
    /// 4. Write space map blocks -> MOS dnode blocks -> MOS `objset_phys_t` -> `flush()`.
    /// 5. Stamp new `Uberblock` (`txg + 1`) across all 4 vdev labels `L0..L3` -> `flush()`.
    pub fn commit_txg(&mut self) -> Result<TxgCommitSummary, ZfsError> {
        let (txg_summary, _, _, _) = self.commit_txg_with_action(CommitAction::Normal)?;
        Ok(txg_summary)
    }

    /// Commit a plain head and verify that a fresh import selects exactly its MOS and ZPL.
    /// On error the publication point may already have passed. Discard this writer;
    /// retrying a partially drained TXG is not safe.
    pub fn commit_and_reopen(&mut self) -> Result<crate::OpenedDataset, ZfsError> {
        if self.crypt_key.is_some() && self.wrapping_key.is_none() {
            return Err(ZfsError::MissingEncryptionKey);
        }
        let summary = self.commit_txg()?;
        let key = match (&self.crypt_key, &self.wrapping_key) {
            (Some(_), Some(wkey)) => DatasetKey::Wrapping(wkey),
            _ => DatasetKey::None,
        };
        let pool = ZfsPool::open(&self.dev)?;
        if pool.txg() != summary.committed_txg
            || pool.probe().active_uberblock.uberblock.rootbp != summary.new_rootbp
        {
            return Err(ZfsError::InvalidDmuObject("unexpected committed MOS"));
        }
        let dataset = pool.open_dataset(&self.dataset_name, key)?;
        if dataset.dsl_dataset.bp != summary.new_dataset_bp
            || crate::ZplFilesystem::open(&self.dev, &dataset)?.root_ino() != self.root_dir_ino
        {
            return Err(ZfsError::InvalidDmuObject("unexpected committed dataset"));
        }
        Ok(dataset)
    }

    /// Execute an atomic CoW TXG commit while driving [`TxgCoordinator`] through its
    /// 3-phase `Open -> Quiescing -> Syncing -> Committed` rollover and promoting any
    /// deferred-free extents in `metaslab_guard` after uberblock persistence succeeds.
    pub fn commit_txg_coordinated(
        &mut self,
        coord: &TxgCoordinator,
        metaslab_guard: Option<&MetaslabTxgGuard>,
        dirty_ops: u64,
        dirty_bytes: u64,
    ) -> Result<TxgCommitSummary, ZfsError> {
        let ticket = coord.assign_tx()?;
        if ticket.txg() != self.next_txg {
            let _ = coord.finish_tx(ticket, 0, 0);
            return Err(ZfsError::InvalidConcurrencyState(
                "TxgCoordinator open TXG does not match ZfsDatasetWriter next_txg",
            ));
        }
        coord.finish_tx(ticket, dirty_ops, dirty_bytes)?;
        let q_txg = coord.begin_quiesce()?;
        if !coord.try_start_sync(q_txg)? {
            return Err(ZfsError::InvalidConcurrencyState(
                "TxgCoordinator sync blocked by active writers",
            ));
        }
        let summary = match self.commit_txg() {
            Ok(s) => s,
            Err(e) => {
                let _ = coord.abort_sync(q_txg);
                return Err(e);
            }
        };
        let _sync_rec = coord.complete_sync(q_txg)?;
        if let Some(guard) = metaslab_guard {
            guard.promote_committed_txg(summary.committed_txg)?;
        }
        Ok(summary)
    }

    /// Write an on-disk `DMU_OT_INTENT_LOG` ZIL block linked from `os_zil_header.zh_log`
    /// with `ZIL_REPLAY_NEEDED`, simulating synchronous ZIL persistence before ZPL TXG sync.
    ///
    /// Re-opening the dataset and calling [`Self::replay_zil`] + [`Self::commit_txg`]
    /// replays all intents cleanly, frees the ZIL chain DVAs, and clears `zh_log`.
    pub fn write_dirty_zil(&mut self, intents: &[ZilIntent]) -> Result<TxgCommitSummary, ZfsError> {
        let txg = self.next_txg;
        let mut records = Vec::with_capacity(intents.len());
        for (i, intent) in intents.iter().enumerate() {
            records.push(ZilRecord {
                txg,
                seq: (i as u64) + 1,
                intent: intent.clone(),
            });
        }
        let verifier = ZioCksum::new([self.dsl_dataset.guid, 1, txg, 0]);
        let zil_blk = format_zil_block(
            &records,
            Blkptr::zero(),
            DEFAULT_ZIL_BLOCK_SIZE,
            verifier,
            self.ds_endian,
        )?;
        let copies = self.ds_copies.clamp(1, 3);
        let zil_dvas = alloc_dva_array(&mut self.allocator, zil_blk.len() as u64, copies)?;
        write_payload_to_dvas(&mut self.dev, &zil_dvas, &zil_blk)?;

        let mut zil_bp = Blkptr::zero();
        zil_bp.dva = zil_dvas;
        zil_bp.prop = Blkptr::pack_prop(
            DEFAULT_ZIL_BLOCK_SIZE as u64,
            DEFAULT_ZIL_BLOCK_SIZE as u64,
            CompressionAlgo::Off,
            ChecksumAlgorithm::Zilog2,
            DMU_OT_INTENT_LOG,
            0,
            false,
            false,
            self.ds_endian,
        );
        zil_bp.birth_word = [0, txg];
        zil_bp.cksum = verifier;

        let zh = ZilHeader {
            zh_claim_txg: txg,
            zh_replay_seq: 0,
            zh_log: zil_bp,
            zh_claim_blk_seq: 1,
            zh_flags: ZIL_REPLAY_NEEDED | ZIL_CLAIM_LR_SEQ_VALID,
            zh_claim_lr_seq: records.len() as u64,
            zh_pad: [0; 3],
        };
        let (txg_summary, _, _, _) =
            self.commit_txg_with_action(CommitAction::WriteDirtyZil(zh))?;
        Ok(txg_summary)
    }

    /// Parse `os_zil_header`, verify and replay any un-synced `ZilIntent` records
    /// into the open TXG, and queue the replayed ZIL chain block(s) for deferred CoW
    /// freeing on the next [`Self::commit_txg`].
    pub fn replay_zil(&mut self) -> Result<ZilReplaySummary, ZfsError> {
        let hdr = ZilHeader::parse(
            &self.ds_raw[OBJSET_ZIL_HEADER_OFFSET..OBJSET_ZIL_HEADER_OFFSET + ZIL_HEADER_SIZE],
            self.ds_endian,
        )?;
        if !hdr.has_active_log() {
            return Ok(ZilReplaySummary {
                claimed_txg: hdr.zh_claim_txg,
                records_replayed: 0,
                zil_blocks_freed: 0,
            });
        }

        let mut cur_bp = hdr.zh_log;
        let mut zil_bps = Vec::new();
        let mut records = Vec::new();
        let mut steps = 0usize;
        while !cur_bp.is_hole() && steps < 1024 {
            steps += 1;
            if cur_bp.object_type() != DMU_OT_INTENT_LOG {
                return Err(ZfsError::InvalidZil("non-ZIL block in zh_log chain"));
            }
            let psize = cur_bp.psize() as usize;
            let mut decoded = None;
            let mut last_err = ZfsError::AllDvasFailed;
            for dva in cur_bp.dva {
                if !dva.is_valid() {
                    continue;
                }
                let Some(phys) = dva.physical_offset() else {
                    continue;
                };
                let mut raw = vec![0u8; psize];
                if let Err(e) = self.dev.read_at(phys, &mut raw) {
                    last_err = e;
                    continue;
                }
                match parse_and_verify_zil_block(&raw, cur_bp.cksum, cur_bp.byte_order()) {
                    Ok(pair) => {
                        decoded = Some(pair);
                        break;
                    }
                    Err(e) => last_err = e,
                }
            }
            let (next_bp, blk_recs) = decoded.ok_or(last_err)?;
            zil_bps.push(cur_bp);
            for rec in blk_recs {
                if hdr.needs_replay(rec.seq) {
                    records.push(rec);
                }
            }
            cur_bp = next_bp;
        }

        let mut ino_remap: BTreeMap<u64, u64> = BTreeMap::new();
        let mut records_replayed = 0usize;
        for rec in records {
            match rec.intent {
                ZilIntent::CreateFile {
                    parent_ino,
                    ino,
                    mode,
                    uid,
                    gid,
                    name,
                } => {
                    let actual_parent = ino_remap.get(&parent_ino).copied().unwrap_or(parent_ino);
                    let (_, _, existing) = self.read_dir_entries(actual_parent)?;
                    if let Some((_, raw)) = existing.iter().find(|(k, _)| k == &name) {
                        ino_remap.insert(ino, decode_zpl_dirent(*raw).0);
                    } else {
                        let actual_ino = self.create_file_at(
                            actual_parent,
                            &name,
                            mode as u32,
                            uid,
                            gid,
                            &[],
                            Some(ino),
                        )?;
                        ino_remap.insert(ino, actual_ino);
                    }
                    records_replayed += 1;
                }
                ZilIntent::Mkdir {
                    parent_ino,
                    ino,
                    mode,
                    uid,
                    gid,
                    name,
                } => {
                    let actual_parent = ino_remap.get(&parent_ino).copied().unwrap_or(parent_ino);
                    let (_, _, existing) = self.read_dir_entries(actual_parent)?;
                    if let Some((_, raw)) = existing.iter().find(|(k, _)| k == &name) {
                        ino_remap.insert(ino, decode_zpl_dirent(*raw).0);
                    } else {
                        let actual_ino = self.create_dir_at(
                            actual_parent,
                            &name,
                            mode as u32,
                            uid,
                            gid,
                            Some(ino),
                        )?;
                        ino_remap.insert(ino, actual_ino);
                    }
                    records_replayed += 1;
                }
                ZilIntent::Write { ino, offset, data } => {
                    let actual_ino = ino_remap.get(&ino).copied().unwrap_or(ino);
                    self.write_file(actual_ino, offset, &data)?;
                    records_replayed += 1;
                }
                ZilIntent::Remove { parent_ino, name } => {
                    let actual_parent = ino_remap.get(&parent_ino).copied().unwrap_or(parent_ino);
                    match self.unlink(actual_parent, &name) {
                        Ok(_) | Err(ZfsError::PathNotFound) => {}
                        Err(e) => return Err(e),
                    }
                    records_replayed += 1;
                }
                ZilIntent::Rmdir { parent_ino, name } => {
                    let actual_parent = ino_remap.get(&parent_ino).copied().unwrap_or(parent_ino);
                    match self.unlink(actual_parent, &name) {
                        Ok(_) | Err(ZfsError::PathNotFound) => {}
                        Err(e) => return Err(e),
                    }
                    records_replayed += 1;
                }
                ZilIntent::Rename {
                    src_dir,
                    dst_dir,
                    src_name,
                    dst_name,
                } => {
                    let sdir = ino_remap.get(&src_dir).copied().unwrap_or(src_dir);
                    let ddir = ino_remap.get(&dst_dir).copied().unwrap_or(dst_dir);
                    self.rename(sdir, &src_name, ddir, &dst_name)?;
                    records_replayed += 1;
                }
                ZilIntent::Commit => {
                    records_replayed += 1;
                }
            }
        }

        let zil_blocks_freed = zil_bps.len();
        self.pending_zil_free_bps.extend(zil_bps);
        Ok(ZilReplaySummary {
            claimed_txg: hdr.zh_claim_txg,
            records_replayed,
            zil_blocks_freed,
        })
    }

    /// Replay any active ZIL chain (`replay_zil`) and commit atomically (`commit_txg`).
    pub fn replay_zil_and_commit(
        &mut self,
    ) -> Result<(ZilReplaySummary, TxgCommitSummary), ZfsError> {
        let replay = self.replay_zil()?;
        let txg = self.commit_txg()?;
        Ok((replay, txg))
    }

    /// Atomically create a writable, empty, unencrypted child ZPL filesystem
    /// `<dataset>/<child_name>` in the next TXG.
    pub fn create_dataset(&mut self, child_name: &str) -> Result<DatasetCreateSummary, ZfsError> {
        if !is_valid_zfs_leaf_name(child_name) {
            return Err(ZfsError::InvalidDmuObject("invalid child dataset name"));
        }
        if self.crypt_key.is_some() {
            return Err(ZfsError::InvalidDmuObject(
                "creating child datasets under an encrypted dataset is not yet supported",
            ));
        }
        let (txg_summary, _, create_info, _) =
            self.commit_txg_with_action(CommitAction::CreateDataset {
                child_name: String::from(child_name),
            })?;
        let (_, child_dir_obj, child_head_obj) =
            create_info.expect("CreateDataset always produces dataset metadata");
        Ok(DatasetCreateSummary {
            txg_summary,
            child_dir_obj,
            child_head_obj,
        })
    }

    /// Atomically destroy an empty child filesystem `<dataset>/<child_name>` in the next TXG.
    ///
    /// Fails closed if the child does not exist, has child datasets, has snapshots,
    /// is a clone (non-zero `dd_origin_obj`), or is encrypted.
    pub fn destroy_dataset(&mut self, child_name: &str) -> Result<DestroySummary, ZfsError> {
        if child_name.is_empty()
            || child_name.contains('/')
            || child_name.contains('@')
            || child_name.len() >= 50
        {
            return Err(ZfsError::InvalidDmuObject("invalid child dataset name"));
        }
        let (txg_summary, _, _, destroy_info) =
            self.commit_txg_with_action(CommitAction::DestroyDataset {
                child_name: String::from(child_name),
            })?;
        let (destroyed_obj, _, freed_blocks) =
            destroy_info.expect("DestroyDataset always produces destroy metadata");
        Ok(DestroySummary {
            txg_summary,
            destroyed_obj,
            freed_blocks,
        })
    }

    /// Atomically destroy a single snapshot `<dataset>@<snap_name>` in the next TXG.
    ///
    /// Fails closed if the snapshot does not exist, has dependent clones, or involves
    /// non-empty deadlists. Blocks uniquely owned by the snapshot (not referenced by its
    /// successor snapshot/head) are freed cleanly in the metaslab space map.
    pub fn destroy_snapshot(&mut self, snap_name: &str) -> Result<DestroySummary, ZfsError> {
        if snap_name.is_empty()
            || snap_name.contains('/')
            || snap_name.contains('@')
            || snap_name.len() >= 50
        {
            return Err(ZfsError::SnapshotNotFound);
        }
        let (txg_summary, _, _, destroy_info) =
            self.commit_txg_with_action(CommitAction::DestroySnapshot {
                snap_name: String::from(snap_name),
            })?;
        let (destroyed_obj, _, freed_blocks) =
            destroy_info.expect("DestroySnapshot always produces destroy metadata");
        Ok(DestroySummary {
            txg_summary,
            destroyed_obj,
            freed_blocks,
        })
    }

    /// Atomically rename a child dataset `<dataset>/<old_name>` to `<dataset>/<new_name>`
    /// within the same parent directory in the next TXG.
    pub fn rename_dataset(
        &mut self,
        old_name: &str,
        new_name: &str,
    ) -> Result<RenameSummary, ZfsError> {
        if old_name.is_empty()
            || old_name.contains('/')
            || old_name.contains('@')
            || old_name.len() >= 50
            || !is_valid_zfs_leaf_name(new_name)
            || old_name == new_name
        {
            return Err(ZfsError::InvalidDmuObject("invalid dataset rename name"));
        }
        let (txg_summary, _, _, rename_info) =
            self.commit_txg_with_action(CommitAction::RenameDataset {
                old_name: String::from(old_name),
                new_name: String::from(new_name),
            })?;
        let (obj, _, _) = rename_info.expect("RenameDataset always produces rename metadata");
        Ok(RenameSummary { txg_summary, obj })
    }

    /// Atomically rename a snapshot `<dataset>@<old_snap>` to `<dataset>@<new_snap>`
    /// in the next TXG.
    pub fn rename_snapshot(
        &mut self,
        old_snap: &str,
        new_snap: &str,
    ) -> Result<RenameSummary, ZfsError> {
        if old_snap.is_empty()
            || old_snap.contains('/')
            || old_snap.contains('@')
            || old_snap.len() >= 50
            || !is_valid_zfs_leaf_name(new_snap)
            || old_snap == new_snap
        {
            return Err(ZfsError::InvalidDmuObject("invalid snapshot rename name"));
        }
        let (txg_summary, _, _, rename_info) =
            self.commit_txg_with_action(CommitAction::RenameSnapshot {
                old_snap: String::from(old_snap),
                new_snap: String::from(new_snap),
            })?;
        let (obj, _, _) = rename_info.expect("RenameSnapshot always produces rename metadata");
        Ok(RenameSummary { txg_summary, obj })
    }

    /// Atomically create a read-only CoW snapshot `<dataset>@<snap_name>` in the next TXG.
    ///
    /// Flushes any staged ZPL edits first so the snapshot captures the latest dataset state,
    /// updates the `snapnames_zapobj` and `prev_snap` chain, allocates a fresh deadlist for head,
    /// and commits atomically across MOS and all 4 vdev labels.
    pub fn create_snapshot(&mut self, snap_name: &str) -> Result<SnapshotCommitSummary, ZfsError> {
        if !is_valid_zfs_leaf_name(snap_name) {
            return Err(ZfsError::InvalidDmuObject("invalid snapshot name"));
        }
        let (txg_summary, snap_info, _, _) =
            self.commit_txg_with_action(CommitAction::CreateSnapshot {
                snap_name: String::from(snap_name),
            })?;
        let (snap_obj, snap_deadlist_obj, new_head_deadlist_obj) =
            snap_info.expect("CreateSnapshot always produces snapshot metadata");
        Ok(SnapshotCommitSummary {
            txg_summary,
            snap_obj,
            snap_deadlist_obj,
            new_head_deadlist_obj,
        })
    }

    /// Atomically create a writable CoW clone dataset `<dataset>/<clone_name>` rooted at
    /// `<dataset>@<snap_name>` in the next TXG.
    pub fn create_clone(
        &mut self,
        snap_name: &str,
        clone_name: &str,
    ) -> Result<CloneCommitSummary, ZfsError> {
        if !is_valid_zfs_leaf_name(clone_name) {
            return Err(ZfsError::InvalidDmuObject("invalid clone dataset name"));
        }
        let (txg_summary, _, clone_info, _) =
            self.commit_txg_with_action(CommitAction::CreateClone {
                snap_name: String::from(snap_name),
                clone_name: String::from(clone_name),
            })?;
        let (origin_snap_obj, clone_dir_obj, clone_head_obj) =
            clone_info.expect("CreateClone always produces clone metadata");
        Ok(CloneCommitSummary {
            txg_summary,
            origin_snap_obj,
            clone_dir_obj,
            clone_head_obj,
        })
    }

    /// Atomically promote this clone dataset so it owns its single origin snapshot
    /// and the former origin dataset becomes a clone of this dataset.
    ///
    /// Fails closed if the dataset is not a clone, is encrypted, its origin is itself a clone,
    /// the origin snapshot has multiple clones or additional origin snapshots, or the clone
    /// already has a snapshot with the same name.
    pub fn promote_clone(&mut self) -> Result<PromoteSummary, ZfsError> {
        let (txg_summary, _, promote_info, _) =
            self.commit_txg_with_action(CommitAction::PromoteClone)?;
        let (origin_snap_obj, origin_dir_obj, clone_dir_obj) =
            promote_info.expect("PromoteClone always produces promote metadata");
        Ok(PromoteSummary {
            txg_summary,
            origin_snap_obj,
            origin_dir_obj,
            clone_dir_obj,
        })
    }

    /// Atomically attach a user hold `tag` to `<dataset>@<snap_name>` in the next TXG.
    ///
    /// Prevents [`Self::destroy_snapshot`] from destroying the snapshot until all holds
    /// are released via [`Self::release_snapshot`].
    pub fn hold_snapshot(&mut self, snap_name: &str, tag: &str) -> Result<HoldSummary, ZfsError> {
        if !is_valid_zfs_leaf_name(snap_name) || !is_valid_hold_tag(tag) {
            return Err(ZfsError::InvalidDmuObject("invalid snapshot or hold tag"));
        }
        let (txg_summary, _, _, hold_info) =
            self.commit_txg_with_action(CommitAction::HoldSnapshot {
                snap_name: String::from(snap_name),
                tag: String::from(tag),
            })?;
        let (snap_obj, hold_count, userrefs_lo) =
            hold_info.expect("HoldSnapshot always produces hold metadata");
        Ok(HoldSummary {
            txg_summary,
            snap_obj,
            userrefs_obj: userrefs_lo as u64,
            hold_count,
        })
    }

    /// Atomically release a user hold `tag` from `<dataset>@<snap_name>` in the next TXG.
    pub fn release_snapshot(
        &mut self,
        snap_name: &str,
        tag: &str,
    ) -> Result<HoldSummary, ZfsError> {
        if !is_valid_zfs_leaf_name(snap_name) || !is_valid_hold_tag(tag) {
            return Err(ZfsError::InvalidDmuObject("invalid snapshot or hold tag"));
        }
        let (txg_summary, _, _, hold_info) =
            self.commit_txg_with_action(CommitAction::ReleaseSnapshot {
                snap_name: String::from(snap_name),
                tag: String::from(tag),
            })?;
        let (snap_obj, hold_count, userrefs_lo) =
            hold_info.expect("ReleaseSnapshot always produces hold metadata");
        Ok(HoldSummary {
            txg_summary,
            snap_obj,
            userrefs_obj: userrefs_lo as u64,
            hold_count,
        })
    }

    /// Atomically create a persistent OpenZFS bookmark `<dataset>#<bookmark_name>`
    /// referencing `<dataset>@<snap_name>` (`com.delphix:bookmarks` ZAP on the head dataset).
    pub fn create_bookmark(
        &mut self,
        snap_name: &str,
        bookmark_name: &str,
    ) -> Result<BookmarkSummary, ZfsError> {
        if !is_valid_zfs_leaf_name(snap_name) {
            return Err(ZfsError::InvalidDmuObject("invalid snapshot name"));
        }
        validate_bookmark_short_name(bookmark_name)?;
        let mos_ctx = ZioReadContext::default();
        let snap_zap_dn = read_dnode(
            &self.dev,
            &self.mos.meta_dnode,
            self.dsl_dataset.snapnames_zapobj,
            &mos_ctx,
        )?;
        let snap_obj = zap_lookup(&self.dev, &snap_zap_dn, snap_name, &mos_ctx)
            .map_err(|e| match e {
                ZfsError::ZapKeyNotFound => ZfsError::SnapshotNotFound,
                other => other,
            })?
            .as_u64()?;
        let snap_dn = read_dnode(&self.dev, &self.mos.meta_dnode, snap_obj, &mos_ctx)?;
        let snap_phys = DslDatasetPhys::parse(&snap_dn.bonus, snap_dn.endian)?;

        let (txg_summary, _, _, bm_info) =
            self.commit_txg_with_action(CommitAction::CreateBookmark {
                snap_name: String::from(snap_name),
                bookmark_name: String::from(bookmark_name),
            })?;
        let (bookmarks_obj, bookmark_count, _) =
            bm_info.expect("CreateBookmark always produces bookmark metadata");
        Ok(BookmarkSummary {
            bookmarks_obj,
            guid: snap_phys.guid,
            creation_txg: snap_phys.creation_txg,
            bookmark_count,
            txg: txg_summary.committed_txg,
        })
    }

    /// Atomically remove a persistent OpenZFS bookmark `<dataset>#<bookmark_name>`.
    pub fn destroy_bookmark(&mut self, bookmark_name: &str) -> Result<BookmarkSummary, ZfsError> {
        validate_bookmark_short_name(bookmark_name)?;
        let (txg_summary, _, _, bm_info) =
            self.commit_txg_with_action(CommitAction::DestroyBookmark {
                bookmark_name: String::from(bookmark_name),
            })?;
        let (bookmarks_obj, bookmark_count, _) =
            bm_info.expect("DestroyBookmark always produces bookmark metadata");
        Ok(BookmarkSummary {
            bookmarks_obj,
            guid: 0,
            creation_txg: 0,
            bookmark_count,
            txg: txg_summary.committed_txg,
        })
    }

    /// Read all persistent OpenZFS bookmarks attached to this head dataset.
    pub fn read_bookmarks(&self) -> Result<Vec<BookmarkRecord>, ZfsError> {
        let mos_ctx = ZioReadContext::default();
        let ds_dn = read_dnode(&self.dev, &self.mos.meta_dnode, self.dataset_obj, &mos_ctx)?;
        if ds_dn.dn_type != DMU_OTN_ZAP_METADATA {
            return Ok(Vec::new());
        }
        let bm_obj = match zap_lookup(&self.dev, &ds_dn, DS_FIELD_BOOKMARK_NAMES, &mos_ctx) {
            Ok(ent) => ent.as_u64()?,
            Err(ZfsError::ZapKeyNotFound) => return Ok(Vec::new()),
            Err(other) => return Err(other),
        };
        if bm_obj == 0 {
            return Ok(Vec::new());
        }
        let bm_dn = read_dnode(&self.dev, &self.mos.meta_dnode, bm_obj, &mos_ctx)?;
        let entries = read_zap_entries(&self.dev, &bm_dn, &mos_ctx)?;
        let mut out = Vec::with_capacity(entries.len());
        for ent in entries {
            let phys = ZfsBookmarkPhys::decode_from_zap_entry(&ent)?;
            out.push(BookmarkRecord {
                name: ent.name,
                phys,
            });
        }
        Ok(out)
    }

    /// Emit an OpenZFS `2.4.5` DRR send stream for the current head dataset objset.
    pub fn export_send_stream(
        &self,
        tosnap: &str,
        from_txg: u64,
        fromguid: u64,
    ) -> Result<Vec<u8>, ZfsError> {
        let plan = SendPlan::new(
            String::from(tosnap),
            self.dsl_dataset.guid,
            fromguid,
            from_txg,
            SendOptions::default(),
        )?;
        let ds_ctx = ZioReadContext {
            checksum_salt: None,
            crypt_key: self.crypt_key.as_ref(),
        };
        emit_objset_send_stream(
            &self.dev,
            &self.ds_objset,
            &ds_ctx,
            &plan,
            self.dsl_dataset.creation_time,
        )
    }

    /// Emit an OpenZFS `2.4.5` DRR send stream for a named snapshot of this dataset.
    pub fn export_snapshot_send_stream(
        &self,
        snap_name: &str,
        tosnap: &str,
        from_txg: u64,
        fromguid: u64,
    ) -> Result<Vec<u8>, ZfsError> {
        if !is_valid_zfs_leaf_name(snap_name) || self.dsl_dataset.snapnames_zapobj == 0 {
            return Err(ZfsError::SnapshotNotFound);
        }
        let mos_ctx = ZioReadContext::default();
        let snap_zap_dn = read_dnode(
            &self.dev,
            &self.mos.meta_dnode,
            self.dsl_dataset.snapnames_zapobj,
            &mos_ctx,
        )?;
        let snap_obj = zap_lookup(&self.dev, &snap_zap_dn, snap_name, &mos_ctx)
            .map_err(|e| match e {
                ZfsError::ZapKeyNotFound => ZfsError::SnapshotNotFound,
                other => other,
            })?
            .as_u64()?;
        let snap_dn = read_dnode(&self.dev, &self.mos.meta_dnode, snap_obj, &mos_ctx)?;
        let snap_phys = DslDatasetPhys::parse(&snap_dn.bonus, snap_dn.endian)?;
        let ds_ctx = ZioReadContext {
            checksum_salt: None,
            crypt_key: self.crypt_key.as_ref(),
        };
        let os_res = read_block_with_accel(&self.dev, &snap_phys.bp, &ds_ctx, &self.accel)?;
        let snap_objset = ObjsetPhys::parse(&os_res.data, snap_phys.bp.byte_order())?;
        let plan = SendPlan::new(
            String::from(tosnap),
            snap_phys.guid,
            fromguid,
            from_txg,
            SendOptions::default(),
        )?;
        emit_objset_send_stream(
            &self.dev,
            &snap_objset,
            &ds_ctx,
            &plan,
            snap_phys.creation_time,
        )
    }

    /// Re-wrap this encrypted dataset's master and HMAC keys under `new_key` with a strictly
    /// fresh 96-bit `DSL_CRYPTO_IV`, atomically committing the updated `DSL_CRYPTO_KEY` FatZAP
    /// and advancing [`Self::key_epoch`].
    pub fn change_key(&mut self, new_key: DatasetKey<'_>) -> Result<KeyChangeSummary, ZfsError> {
        if self.crypt_key.is_none() {
            return Err(ZfsError::MissingEncryptionKey);
        }
        let mos_ctx = ZioReadContext::default();
        let on_disk =
            OnDiskCryptoKey::load_for_dsl_dir(&self.dev, &self.mos, self.dsl_dir_obj, &mos_ctx)?;
        let (new_wkey, new_keyformat, new_pbkdf2_salt, new_pbkdf2_iters) = match new_key {
            DatasetKey::None => return Err(ZfsError::MissingEncryptionKey),
            DatasetKey::Raw(raw) => (WrappingKey::from_raw_slice(raw)?, 1u64, None, None),
            DatasetKey::Wrapping(wk) => (
                (*wk).clone(),
                self.crypto_keyformat,
                self.crypto_pbkdf2_salt,
                self.crypto_pbkdf2_iters,
            ),
            DatasetKey::Passphrase(pass) => {
                let (s_bytes, _) = self.iv_gen.next_salt_and_iv()?;
                let s_u64 = u64::from_le_bytes(s_bytes);
                let pb_salt =
                    mix64(s_u64 ^ self.dsl_dataset.guid ^ self.next_txg ^ self.key_epoch) | 1;
                let pb_iters = self
                    .crypto_pbkdf2_iters
                    .filter(|&it| it >= 100_000 && it <= u32::MAX as u64)
                    .unwrap_or(100_000);
                (
                    WrappingKey::from_passphrase(pass, pb_salt, pb_iters)?,
                    3u64,
                    Some(pb_salt),
                    Some(pb_iters),
                )
            }
        };

        let mut new_wrap_iv = [0u8; ZIO_DATA_IV_LEN];
        for attempt in 0u64..8 {
            let (ws, wi) = self.iv_gen.next_salt_and_iv()?;
            let lo = mix64(
                u64::from_le_bytes(ws)
                    ^ u64::from_le_bytes(wi[0..8].try_into().unwrap())
                    ^ self.key_epoch.rotate_left(17)
                    ^ self.next_txg.rotate_left(29)
                    ^ attempt,
            ) | 1;
            let hi = mix64(
                self.dsl_dataset.guid
                    ^ on_disk.dck_obj.rotate_left(11)
                    ^ u64::from(u32::from_le_bytes(wi[8..12].try_into().unwrap()))
                    ^ lo,
            );
            new_wrap_iv[0..8].copy_from_slice(&lo.to_le_bytes());
            new_wrap_iv[8..12].copy_from_slice(&(hi as u32).to_le_bytes());
            if new_wrap_iv != on_disk.wrapped.iv {
                break;
            }
        }
        if new_wrap_iv == on_disk.wrapped.iv {
            return Err(ZfsError::InvalidDmuObject(
                "failed to derive distinct wrapping IV",
            ));
        }

        let (txg_summary, _, _, _) = self.commit_txg_with_action(CommitAction::ChangeKey {
            new_wkey: new_wkey.clone(),
            new_keyformat,
            new_pbkdf2_salt,
            new_pbkdf2_iters,
            new_wrap_iv,
            dck_obj: on_disk.dck_obj,
        })?;
        self.wrapping_key = Some(new_wkey);
        self.crypto_root_ddobj = self.dsl_dir_obj;
        self.crypto_keyformat = new_keyformat;
        self.crypto_pbkdf2_salt = new_pbkdf2_salt;
        self.crypto_pbkdf2_iters = new_pbkdf2_iters;
        self.key_epoch += 1;

        Ok(KeyChangeSummary {
            txg_summary,
            dck_obj: on_disk.dck_obj,
            key_epoch: self.key_epoch,
            new_keyformat,
            new_wrap_iv,
        })
    }

    /// Atomically persist a dataset property in `dsl_dir.dd_props_zapobj` in the next TXG.
    ///
    /// Numeric/index properties (`compression`, `atime`, `readonly`, `xattr`) preserve microZAP
    /// when existing entries fit in 512 bytes; string properties (`mountpoint` and user
    /// properties `ns:key`) store NUL-terminated bytes and upgrade microZAP to a 16 KiB FatZAP
    /// when needed.
    pub fn set_property(
        &mut self,
        prop_name: &str,
        value: &str,
    ) -> Result<TxgCommitSummary, ZfsError> {
        let encoded = encode_dataset_prop(prop_name, value)?;
        let (summary, _, _, _) = self.commit_txg_with_action(CommitAction::SetProp {
            prop_name: String::from(prop_name),
            prop_value: encoded,
        })?;
        Ok(summary)
    }

    /// Atomically clear a local dataset property from `dsl_dir.dd_props_zapobj` so it inherits
    /// from its parent or default value.
    ///
    /// Returns `Ok(None)` without writing a TXG if the property is not set locally.
    pub fn inherit_property(
        &mut self,
        prop_name: &str,
        received: bool,
    ) -> Result<Option<TxgCommitSummary>, ZfsError> {
        if !crate::props::is_supported_dataset_prop(prop_name) {
            return Err(ZfsError::InvalidDmuObject("unsupported dataset property"));
        }
        let mos_ctx = ZioReadContext::default();
        let dd_dn = read_dnode(&self.dev, &self.mos.meta_dnode, self.dsl_dir_obj, &mos_ctx)?;
        let dd_phys = DslDirPhys::parse(&dd_dn.bonus, dd_dn.endian)?;
        if dd_phys.props_zapobj == 0 {
            return Ok(None);
        }
        let props_dn = read_dnode(
            &self.dev,
            &self.mos.meta_dnode,
            dd_phys.props_zapobj,
            &mos_ctx,
        )?;
        let existing = read_zap_entries(&self.dev, &props_dn, &mos_ctx)?;
        let inherit_key = alloc::format!("{prop_name}$inherit");
        let iuv_key = alloc::format!("{prop_name}$iuv");
        let recvd_key = alloc::format!("{prop_name}$recvd");
        let has_any = existing
            .iter()
            .any(|e| e.name == prop_name || e.name == inherit_key || e.name == iuv_key);
        let needs_inherit_marker = !received
            && existing.iter().any(|e| e.name == recvd_key)
            && !existing.iter().any(|e| e.name == inherit_key);
        if !has_any && !needs_inherit_marker {
            return Ok(None);
        }
        let (summary, _, _, _) = self.commit_txg_with_action(CommitAction::InheritProp {
            prop_name: String::from(prop_name),
            received,
        })?;
        Ok(Some(summary))
    }

    /// Atomically persist a pool property in the MOS `pool_props` ZAP (`DMU_POOL_PROPS`)
    /// in the next TXG. Passing `""` for `comment` or a user property removes the entry.
    pub fn set_pool_property(
        &mut self,
        prop_name: &str,
        value: &str,
    ) -> Result<TxgCommitSummary, ZfsError> {
        let encoded = encode_pool_prop(prop_name, value)?;
        let (summary, _, _, _) = self.commit_txg_with_action(CommitAction::SetPoolProp {
            prop_name: String::from(prop_name),
            prop_value: encoded,
        })?;
        Ok(summary)
    }

    /// Atomically roll the dataset head back to `<dataset>@<snap_name>` in the next TXG.
    ///
    /// - Discards uncommitted staged mutations and frees all post-snapshot dataset/ZIL blocks
    ///   without mutating blocks pinned by `snap_name` or earlier snapshots.
    /// - Fails closed if `snap_name` is missing, if newer snapshots exist and `recursive` is
    ///   `false`, or if any newer snapshot to be destroyed has dependent clones.
    /// - When `recursive == true`, destroys newer intermediate snapshots atomically and relinks
    ///   `snap_name` as the head dataset's `prev_snap`.
    pub fn rollback_to_snapshot(
        &mut self,
        snap_name: &str,
        recursive: bool,
    ) -> Result<RollbackCommitSummary, ZfsError> {
        if snap_name.is_empty()
            || snap_name.contains('/')
            || snap_name.contains('@')
            || snap_name.len() >= 50
        {
            return Err(ZfsError::SnapshotNotFound);
        }
        let (txg_summary, _, _, rollback_info) =
            self.commit_txg_with_action(CommitAction::Rollback {
                snap_name: String::from(snap_name),
                recursive,
            })?;
        let (target_snap_obj, destroyed_snapshots, freed_blocks) =
            rollback_info.expect("Rollback always produces rollback metadata");
        Ok(RollbackCommitSummary {
            txg_summary,
            target_snap_obj,
            destroyed_snapshots,
            freed_blocks,
        })
    }

    #[allow(clippy::type_complexity)]
    fn commit_txg_with_action(
        &mut self,
        action: CommitAction,
    ) -> Result<
        (
            TxgCommitSummary,
            Option<(u64, u64, u64)>,
            Option<(u64, u64, u64)>,
            Option<(u64, usize, usize)>,
        ),
        ZfsError,
    > {
        let res = self.commit_txg_with_action_inner(action);
        match &res {
            Ok(_) => self.telemetry.record_txg_sync(),
            Err(_) => self.telemetry.record_txg_abort(),
        }
        res
    }

    #[allow(clippy::type_complexity)]
    fn commit_txg_with_action_inner(
        &mut self,
        action: CommitAction,
    ) -> Result<
        (
            TxgCommitSummary,
            Option<(u64, u64, u64)>,
            Option<(u64, u64, u64)>,
            Option<(u64, usize, usize)>,
        ),
        ZfsError,
    > {
        let txg = self.next_txg;
        let prev_snap_txg = self.dsl_dataset.prev_snap_txg;
        let ds_ctx = ZioReadContext {
            checksum_salt: self.checksum_salt,
            crypt_key: self.crypt_key.as_ref(),
        };
        let mos_ctx = ZioReadContext::default();
        let mut ds_delta = SpaceDelta::default();
        let mut rollback_plan: Option<RollbackPreflight> = None;
        let mut destroy_ds_plan: Option<DestroyDatasetPreflight> = None;
        let mut destroy_snap_plan: Option<DestroySnapshotPreflight> = None;
        let mut rename_plan: Option<RenameZapPreflight> = None;
        let mut promote_plan: Option<PromoteClonePreflight> = None;
        let mut hold_plan: Option<HoldPreflight> = None;
        let mut bookmark_plan: Option<BookmarkPreflight> = None;

        // Preflight validate snapshot/clone/rollback preconditions before mutating dataset
        // state or writing Phase 1 blocks so failures remain 100% atomic.
        match &action {
            CommitAction::Normal
            | CommitAction::WriteDirtyZil(_)
            | CommitAction::ChangeKey { .. }
            | CommitAction::SetProp { .. }
            | CommitAction::InheritProp { .. }
            | CommitAction::SetPoolProp { .. } => {}
            CommitAction::CreateDataset { child_name } => {
                if self.crypt_key.is_some() {
                    return Err(ZfsError::InvalidDmuObject(
                        "creating child datasets under an encrypted dataset is not yet supported",
                    ));
                }
                let parent_dir_dn =
                    read_dnode(&self.dev, &self.mos.meta_dnode, self.dsl_dir_obj, &mos_ctx)?;
                let parent_dir_phys =
                    DslDirPhys::parse(&parent_dir_dn.bonus, parent_dir_dn.endian)?;
                let parent_child_dn = read_dnode(
                    &self.dev,
                    &self.mos.meta_dnode,
                    parent_dir_phys.child_dir_zapobj,
                    &mos_ctx,
                )?;
                let existing = read_zap_entries(&self.dev, &parent_child_dn, &mos_ctx)?;
                if existing.iter().any(|ent| ent.name == *child_name) {
                    return Err(ZfsError::AlreadyExists);
                }
            }
            CommitAction::DestroyDataset { child_name } => {
                let parent_dir_dn =
                    read_dnode(&self.dev, &self.mos.meta_dnode, self.dsl_dir_obj, &mos_ctx)?;
                let parent_dir_phys =
                    DslDirPhys::parse(&parent_dir_dn.bonus, parent_dir_dn.endian)?;
                let parent_child_dn = read_dnode(
                    &self.dev,
                    &self.mos.meta_dnode,
                    parent_dir_phys.child_dir_zapobj,
                    &mos_ctx,
                )?;
                let pchild_blk = read_dnode_block(&self.dev, &parent_child_dn, 0, &mos_ctx)?;
                let pchild_zbt = parent_child_dn
                    .endian
                    .read_u64(pchild_blk[0..8].try_into().unwrap());
                if pchild_zbt != ZBT_MICRO {
                    return Err(ZfsError::InvalidDmuObject(
                        "parent child_dir_zapobj must be microZAP",
                    ));
                }
                let pchild_salt = parent_child_dn
                    .endian
                    .read_u64(pchild_blk[8..16].try_into().unwrap());
                let pchild_entries = parse_micro_zap(&pchild_blk, parent_child_dn.endian)?;
                let mut child_dir_obj = None;
                let mut remaining_children = Vec::with_capacity(pchild_entries.len());
                for ent in pchild_entries {
                    let v = ent.as_u64()?;
                    if ent.name == *child_name {
                        child_dir_obj = Some(v);
                    } else {
                        remaining_children.push((ent.name, v));
                    }
                }
                let child_dir_obj = child_dir_obj.ok_or(ZfsError::DatasetNotFound)?;
                let child_dir_dn =
                    read_dnode(&self.dev, &self.mos.meta_dnode, child_dir_obj, &mos_ctx)?;
                let child_dir_phys = DslDirPhys::parse(&child_dir_dn.bonus, child_dir_dn.endian)?;
                if child_dir_phys.origin_obj != 0 {
                    return Err(ZfsError::InvalidDmuObject(
                        "destroying clone datasets is not yet supported",
                    ));
                }
                // Refuse encrypted child datasets so we never mis-handle crypto key objects.
                if let Some(bp0) = child_dir_dn.blkptrs.first()
                    && !bp0.is_hole()
                    && zap_lookup(
                        &self.dev,
                        &child_dir_dn,
                        "com.datto:crypto_key_obj",
                        &mos_ctx,
                    )
                    .is_ok()
                {
                    return Err(ZfsError::InvalidDmuObject(
                        "destroying encrypted child datasets is not yet supported",
                    ));
                }
                if child_dir_phys.child_dir_zapobj != 0 {
                    let cchild_dn = read_dnode(
                        &self.dev,
                        &self.mos.meta_dnode,
                        child_dir_phys.child_dir_zapobj,
                        &mos_ctx,
                    )?;
                    if !read_zap_entries(&self.dev, &cchild_dn, &mos_ctx)?.is_empty() {
                        return Err(ZfsError::InvalidDmuObject(
                            "dataset has children; destroy children first",
                        ));
                    }
                }
                let child_head_obj = child_dir_phys.head_dataset_obj;
                let child_head_dn =
                    read_dnode(&self.dev, &self.mos.meta_dnode, child_head_obj, &mos_ctx)?;
                let child_head_phys =
                    DslDatasetPhys::parse(&child_head_dn.bonus, child_head_dn.endian)?;
                if child_head_phys.bp.is_encrypted() {
                    return Err(ZfsError::InvalidDmuObject(
                        "destroying encrypted child datasets is not yet supported",
                    ));
                }
                if child_head_phys.prev_snap_obj != 0 {
                    let prev_dn = read_dnode(
                        &self.dev,
                        &self.mos.meta_dnode,
                        child_head_phys.prev_snap_obj,
                        &mos_ctx,
                    )?;
                    let prev_phys = DslDatasetPhys::parse(&prev_dn.bonus, prev_dn.endian)?;
                    if prev_phys.dir_obj == child_dir_obj {
                        return Err(ZfsError::InvalidDmuObject(
                            "dataset has snapshots; destroy snapshots first",
                        ));
                    }
                }
                if child_head_phys.snapnames_zapobj != 0 {
                    let csnap_dn = read_dnode(
                        &self.dev,
                        &self.mos.meta_dnode,
                        child_head_phys.snapnames_zapobj,
                        &mos_ctx,
                    )?;
                    if !read_zap_entries(&self.dev, &csnap_dn, &mos_ctx)?.is_empty() {
                        return Err(ZfsError::InvalidDmuObject(
                            "dataset has snapshots; destroy snapshots first",
                        ));
                    }
                }
                if child_head_phys.deadlist_obj != 0
                    && deadlist_has_entries(
                        &self.dev,
                        &self.mos,
                        child_head_phys.deadlist_obj,
                        &mos_ctx,
                    )?
                {
                    return Err(ZfsError::InvalidDmuObject("dataset has non-empty deadlist"));
                }
                let mut seen_dvas = BTreeSet::new();
                let mut free_bps = Vec::new();
                collect_objset_bps_after(
                    &self.dev,
                    &child_head_phys.bp,
                    0,
                    &mos_ctx,
                    &self.accel,
                    &mut seen_dvas,
                    &mut free_bps,
                )?;
                destroy_ds_plan = Some(DestroyDatasetPreflight {
                    parent_child_dn,
                    parent_child_zapobj: parent_dir_phys.child_dir_zapobj,
                    pchild_salt,
                    remaining_children,
                    child_dir_obj,
                    child_dir_dn,
                    child_dir_phys,
                    child_head_obj,
                    child_head_dn,
                    child_head_phys,
                    free_bps,
                });
            }
            CommitAction::RenameDataset { old_name, new_name } => {
                let parent_dir_dn =
                    read_dnode(&self.dev, &self.mos.meta_dnode, self.dsl_dir_obj, &mos_ctx)?;
                let parent_dir_phys =
                    DslDirPhys::parse(&parent_dir_dn.bonus, parent_dir_dn.endian)?;
                rename_plan = Some(preflight_micro_zap_rename(
                    &self.dev,
                    &self.mos,
                    parent_dir_phys.child_dir_zapobj,
                    old_name,
                    new_name,
                    ZfsError::DatasetNotFound,
                    &mos_ctx,
                )?);
            }
            CommitAction::RenameSnapshot { old_snap, new_snap } => {
                if self.dsl_dataset.snapnames_zapobj == 0 {
                    return Err(ZfsError::SnapshotNotFound);
                }
                rename_plan = Some(preflight_micro_zap_rename(
                    &self.dev,
                    &self.mos,
                    self.dsl_dataset.snapnames_zapobj,
                    old_snap,
                    new_snap,
                    ZfsError::SnapshotNotFound,
                    &mos_ctx,
                )?);
            }
            CommitAction::DestroySnapshot { snap_name } => {
                if self.dsl_dataset.snapnames_zapobj == 0 {
                    return Err(ZfsError::SnapshotNotFound);
                }
                let snap_zap_dn = read_dnode(
                    &self.dev,
                    &self.mos.meta_dnode,
                    self.dsl_dataset.snapnames_zapobj,
                    &mos_ctx,
                )?;
                let snap_zap_blk = read_dnode_block(&self.dev, &snap_zap_dn, 0, &mos_ctx)?;
                let sz_zbt = snap_zap_dn
                    .endian
                    .read_u64(snap_zap_blk[0..8].try_into().unwrap());
                if sz_zbt != ZBT_MICRO {
                    return Err(ZfsError::InvalidDmuObject("snapshot ZAP must be microZAP"));
                }
                let zap_salt = snap_zap_dn
                    .endian
                    .read_u64(snap_zap_blk[8..16].try_into().unwrap());
                let snap_entries = parse_micro_zap(&snap_zap_blk, snap_zap_dn.endian)?;
                let mut remaining_snaps = Vec::with_capacity(snap_entries.len());
                let mut target_snap_obj = None;
                for ent in snap_entries {
                    let obj = ent.as_u64()?;
                    if ent.name == *snap_name {
                        target_snap_obj = Some(obj);
                    } else {
                        remaining_snaps.push((ent.name, obj));
                    }
                }
                let target_snap_obj = target_snap_obj.ok_or(ZfsError::SnapshotNotFound)?;

                // Walk prev_snap_obj chain backwards from head to locate target and its successor.
                let mut successor: Option<(u64, DnodePhys, DslDatasetPhys)> = None;
                let mut found_target: Option<(DnodePhys, DslDatasetPhys)> = None;
                let mut other_snaps: Vec<DslDatasetPhys> = Vec::new();
                let mut cur_obj = self.dsl_dataset.prev_snap_obj;
                let mut chain_steps = 0usize;
                while cur_obj != 0 && chain_steps < 4096 {
                    chain_steps += 1;
                    let s_dn = read_dnode(&self.dev, &self.mos.meta_dnode, cur_obj, &mos_ctx)?;
                    let s_phys = DslDatasetPhys::parse(&s_dn.bonus, s_dn.endian)?;
                    if s_phys.dir_obj != self.dsl_dir_obj {
                        break;
                    }
                    if cur_obj == target_snap_obj {
                        found_target = Some((s_dn, s_phys));
                    } else {
                        if found_target.is_none() {
                            successor = Some((cur_obj, s_dn, s_phys));
                        }
                        other_snaps.push(s_phys);
                    }
                    cur_obj = s_phys.prev_snap_obj;
                }
                let (target_snap_dn, target_snap_phys) =
                    found_target.ok_or(ZfsError::SnapshotNotFound)?;

                // Reject if snapshot has active user holds (`ds_userrefs_obj`).
                if target_snap_phys.userrefs_obj != 0 {
                    let ur_dn = read_dnode(
                        &self.dev,
                        &self.mos.meta_dnode,
                        target_snap_phys.userrefs_obj,
                        &mos_ctx,
                    )?;
                    if !read_zap_entries(&self.dev, &ur_dn, &mos_ctx)?.is_empty() {
                        return Err(ZfsError::InvalidDmuObject("snapshot has active holds"));
                    }
                }

                // Reject if snapshot has dependent clones.
                if target_snap_phys.num_children > 1 {
                    return Err(ZfsError::InvalidDmuObject("snapshot has dependent clones"));
                }
                if target_snap_phys.next_clones_obj != 0 {
                    let nc_dn = read_dnode(
                        &self.dev,
                        &self.mos.meta_dnode,
                        target_snap_phys.next_clones_obj,
                        &mos_ctx,
                    )?;
                    if !read_zap_entries(&self.dev, &nc_dn, &mos_ctx)?.is_empty() {
                        return Err(ZfsError::InvalidDmuObject("snapshot has dependent clones"));
                    }
                }

                // Fail closed if target or successor carries non-empty deadlists.
                if target_snap_phys.deadlist_obj != 0
                    && deadlist_has_entries(
                        &self.dev,
                        &self.mos,
                        target_snap_phys.deadlist_obj,
                        &mos_ctx,
                    )?
                {
                    return Err(ZfsError::InvalidDmuObject(
                        "destroying snapshots with non-empty deadlists is not yet supported",
                    ));
                }
                let succ_dl_obj = successor
                    .as_ref()
                    .map_or(self.dsl_dataset.deadlist_obj, |(_, _, p)| p.deadlist_obj);
                if succ_dl_obj != 0
                    && deadlist_has_entries(&self.dev, &self.mos, succ_dl_obj, &mos_ctx)?
                {
                    return Err(ZfsError::InvalidDmuObject(
                        "destroying snapshots when successor has a non-empty deadlist is not yet supported",
                    ));
                }

                let mut surviving_dl_bpobjs = BTreeSet::new();
                if self.dsl_dataset.deadlist_obj != 0 {
                    collect_deadlist_bpobjs(
                        &self.dev,
                        &self.mos,
                        self.dsl_dataset.deadlist_obj,
                        &mos_ctx,
                        &mut surviving_dl_bpobjs,
                    )?;
                }
                for o_phys in &other_snaps {
                    if o_phys.deadlist_obj != 0 {
                        collect_deadlist_bpobjs(
                            &self.dev,
                            &self.mos,
                            o_phys.deadlist_obj,
                            &mos_ctx,
                            &mut surviving_dl_bpobjs,
                        )?;
                    }
                }

                // Determine blocks uniquely owned by target_snap (born > target.prev_snap_txg
                // and absent from successor's objset tree).
                let min_txg = target_snap_phys.prev_snap_txg;
                let succ_bp = successor
                    .as_ref()
                    .map_or(self.dsl_dataset.bp, |(_, _, p)| p.bp);
                let mut succ_seen = BTreeSet::new();
                let mut succ_bps = Vec::new();
                collect_objset_bps_after(
                    &self.dev,
                    &succ_bp,
                    min_txg,
                    &ds_ctx,
                    &self.accel,
                    &mut succ_seen,
                    &mut succ_bps,
                )?;

                let mut target_seen = BTreeSet::new();
                let mut target_bps = Vec::new();
                collect_objset_bps_after(
                    &self.dev,
                    &target_snap_phys.bp,
                    min_txg,
                    &ds_ctx,
                    &self.accel,
                    &mut target_seen,
                    &mut target_bps,
                )?;
                let free_bps: Vec<Blkptr> = target_bps
                    .into_iter()
                    .filter(|bp| dva_dedup_key(bp).is_none_or(|k| !succ_seen.contains(&k)))
                    .collect();

                let newly_unique_head_asize = if successor.is_none() {
                    succ_bps
                        .iter()
                        .filter(|bp| bp.logical_birth() <= target_snap_phys.creation_txg)
                        .map(bp_asize_total)
                        .sum()
                } else {
                    0
                };

                destroy_snap_plan = Some(DestroySnapshotPreflight {
                    snap_zap_dn,
                    zap_salt,
                    remaining_snaps,
                    target_snap_obj,
                    target_snap_dn,
                    target_snap_phys,
                    successor,
                    surviving_dl_bpobjs,
                    free_bps,
                    newly_unique_head_asize,
                });
            }
            CommitAction::Rollback {
                snap_name,
                recursive,
            } => {
                if self.dsl_dataset.snapnames_zapobj == 0 {
                    return Err(ZfsError::SnapshotNotFound);
                }
                let snap_zap_dn = read_dnode(
                    &self.dev,
                    &self.mos.meta_dnode,
                    self.dsl_dataset.snapnames_zapobj,
                    &mos_ctx,
                )?;
                let snap_entries = read_zap_entries(&self.dev, &snap_zap_dn, &mos_ctx)?;
                let mut name_by_obj: BTreeMap<u64, String> = BTreeMap::new();
                let mut obj_by_name: BTreeMap<String, u64> = BTreeMap::new();
                for ent in snap_entries {
                    let obj = ent.as_u64()?;
                    name_by_obj.insert(obj, ent.name.clone());
                    obj_by_name.insert(ent.name, obj);
                }
                let target_snap_obj = obj_by_name
                    .get(snap_name)
                    .copied()
                    .ok_or(ZfsError::SnapshotNotFound)?;

                // Walk prev_snap_obj chain backwards from head until target_snap_obj.
                let mut newer_snaps: Vec<(u64, DnodePhys, DslDatasetPhys)> = Vec::new();
                let mut found_target: Option<(DnodePhys, DslDatasetPhys)> = None;
                let mut cur_obj = self.dsl_dataset.prev_snap_obj;
                let mut chain_steps = 0usize;
                while cur_obj != 0 && chain_steps < 4096 {
                    chain_steps += 1;
                    let s_dn = read_dnode(&self.dev, &self.mos.meta_dnode, cur_obj, &mos_ctx)?;
                    let s_phys = DslDatasetPhys::parse(&s_dn.bonus, s_dn.endian)?;
                    if s_phys.dir_obj != self.dsl_dir_obj {
                        break;
                    }
                    if cur_obj == target_snap_obj {
                        found_target = Some((s_dn, s_phys));
                        break;
                    }
                    newer_snaps.push((cur_obj, s_dn, s_phys));
                    cur_obj = s_phys.prev_snap_obj;
                }
                let (target_snap_dn, target_snap_phys) =
                    found_target.ok_or(ZfsError::SnapshotNotFound)?;

                if !newer_snaps.is_empty() {
                    if !*recursive {
                        return Err(ZfsError::InvalidDmuObject(
                            "newer snapshots exist on dataset; recursive rollback required",
                        ));
                    }
                    for (ns_obj, _, ns_phys) in &newer_snaps {
                        if !name_by_obj.contains_key(ns_obj) {
                            return Err(ZfsError::SnapshotNotFound);
                        }
                        if ns_phys.num_children > 1 {
                            return Err(ZfsError::InvalidDmuObject(
                                "newer snapshot has active clones",
                            ));
                        }
                        if ns_phys.next_clones_obj != 0 {
                            let nc_dn = read_dnode(
                                &self.dev,
                                &self.mos.meta_dnode,
                                ns_phys.next_clones_obj,
                                &mos_ctx,
                            )?;
                            if !read_zap_entries(&self.dev, &nc_dn, &mos_ctx)?.is_empty() {
                                return Err(ZfsError::InvalidDmuObject(
                                    "newer snapshot has active clones",
                                ));
                            }
                        }
                    }
                }

                // Collect bpobj IDs referenced by target_snap and older snapshots so we never free shared bpobjs.
                let mut surviving_dl_bpobjs: BTreeSet<u64> = BTreeSet::new();
                if target_snap_phys.deadlist_obj != 0 {
                    collect_deadlist_bpobjs(
                        &self.dev,
                        &self.mos,
                        target_snap_phys.deadlist_obj,
                        &mos_ctx,
                        &mut surviving_dl_bpobjs,
                    )?;
                }
                let mut old_cur = target_snap_phys.prev_snap_obj;
                let mut old_steps = 0usize;
                while old_cur != 0 && old_steps < 4096 {
                    old_steps += 1;
                    let o_dn = read_dnode(&self.dev, &self.mos.meta_dnode, old_cur, &mos_ctx)?;
                    let o_phys = DslDatasetPhys::parse(&o_dn.bonus, o_dn.endian)?;
                    if o_phys.dir_obj != self.dsl_dir_obj {
                        break;
                    }
                    if o_phys.deadlist_obj != 0 {
                        collect_deadlist_bpobjs(
                            &self.dev,
                            &self.mos,
                            o_phys.deadlist_obj,
                            &mos_ctx,
                            &mut surviving_dl_bpobjs,
                        )?;
                    }
                    old_cur = o_phys.prev_snap_obj;
                }

                // Validate target snapshot objset, SA table, and ROOT directory BEFORE mutating anything.
                let target_raw =
                    read_block_with_accel(&self.dev, &target_snap_phys.bp, &ds_ctx, &self.accel)?
                        .data;
                let target_endian = target_snap_phys.bp.byte_order();
                let target_objset = ObjsetPhys::parse(&target_raw, target_endian)?;
                let target_sa = SaTable::load(&self.dev, &target_objset, &ds_ctx)?;
                let target_master_dn =
                    read_dnode(&self.dev, &target_objset.meta_dnode, 1, &ds_ctx)?;
                let target_root_ino =
                    zap_lookup(&self.dev, &target_master_dn, "ROOT", &ds_ctx)?.as_u64()?;

                // Collect deduplicated post-target_snap dataset/ZIL blocks across committed head and destroyed newer snaps.
                let min_txg = target_snap_phys.creation_txg;
                let mut seen_dvas: BTreeSet<(u64, u64, u64)> = BTreeSet::new();
                let mut free_bps: Vec<Blkptr> = Vec::new();
                collect_objset_bps_after(
                    &self.dev,
                    &self.dsl_dataset.bp,
                    min_txg,
                    &ds_ctx,
                    &self.accel,
                    &mut seen_dvas,
                    &mut free_bps,
                )?;
                for zbp in &self.pending_zil_free_bps {
                    if !zbp.is_hole()
                        && !zbp.is_embedded()
                        && zbp.logical_birth() > min_txg
                        && let Some(k) = dva_dedup_key(zbp)
                        && seen_dvas.insert(k)
                    {
                        free_bps.push(*zbp);
                    }
                }
                for (_, _, ns_phys) in &newer_snaps {
                    collect_objset_bps_after(
                        &self.dev,
                        &ns_phys.bp,
                        min_txg,
                        &ds_ctx,
                        &self.accel,
                        &mut seen_dvas,
                        &mut free_bps,
                    )?;
                }

                rollback_plan = Some(RollbackPreflight {
                    target_snap_obj,
                    target_snap_dn,
                    target_snap_phys,
                    target_raw,
                    target_objset,
                    target_endian,
                    target_sa,
                    target_root_ino,
                    newer_snaps,
                    name_by_obj,
                    surviving_dl_bpobjs,
                    free_bps,
                    head_freed_asize: 0,
                    snap_freed_asize: 0,
                });
            }
            CommitAction::CreateSnapshot { snap_name } => {
                if self.dsl_dataset.snapnames_zapobj == 0 {
                    return Err(ZfsError::SnapshotNotFound);
                }
                let snap_zap_dn = read_dnode(
                    &self.dev,
                    &self.mos.meta_dnode,
                    self.dsl_dataset.snapnames_zapobj,
                    &mos_ctx,
                )?;
                let snap_zap_blk = read_dnode_block(&self.dev, &snap_zap_dn, 0, &mos_ctx)?;
                let zbt = snap_zap_dn
                    .endian
                    .read_u64(snap_zap_blk[0..8].try_into().unwrap());
                if zbt != ZBT_MICRO {
                    return Err(ZfsError::InvalidDmuObject("snapshot ZAP must be microZAP"));
                }
                if parse_micro_zap(&snap_zap_blk, snap_zap_dn.endian)?
                    .into_iter()
                    .any(|ent| ent.name == *snap_name)
                {
                    return Err(ZfsError::AlreadyExists);
                }
            }
            CommitAction::CreateClone {
                snap_name,
                clone_name,
            } => {
                if self.dsl_dataset.snapnames_zapobj == 0 {
                    return Err(ZfsError::SnapshotNotFound);
                }
                let snap_zap_dn = read_dnode(
                    &self.dev,
                    &self.mos.meta_dnode,
                    self.dsl_dataset.snapnames_zapobj,
                    &mos_ctx,
                )?;
                let snap_zap_blk = read_dnode_block(&self.dev, &snap_zap_dn, 0, &mos_ctx)?;
                let snap_entries = parse_micro_zap(&snap_zap_blk, snap_zap_dn.endian)?;
                if !snap_entries.iter().any(|e| e.name == *snap_name) {
                    return Err(ZfsError::SnapshotNotFound);
                }
                let parent_dir_dn =
                    read_dnode(&self.dev, &self.mos.meta_dnode, self.dsl_dir_obj, &mos_ctx)?;
                let parent_dir_phys =
                    DslDirPhys::parse(&parent_dir_dn.bonus, parent_dir_dn.endian)?;
                let parent_child_dn = read_dnode(
                    &self.dev,
                    &self.mos.meta_dnode,
                    parent_dir_phys.child_dir_zapobj,
                    &mos_ctx,
                )?;
                let pchild_blk = read_dnode_block(&self.dev, &parent_child_dn, 0, &mos_ctx)?;
                if parse_micro_zap(&pchild_blk, parent_child_dn.endian)?
                    .into_iter()
                    .any(|ent| ent.name == *clone_name)
                {
                    return Err(ZfsError::AlreadyExists);
                }
            }
            CommitAction::PromoteClone => {
                if self.crypt_key.is_some() {
                    return Err(ZfsError::InvalidDmuObject(
                        "promoting encrypted clones is not yet supported",
                    ));
                }
                let clone_dir_dn =
                    read_dnode(&self.dev, &self.mos.meta_dnode, self.dsl_dir_obj, &mos_ctx)?;
                if is_dir_encrypted(&self.dev, &clone_dir_dn, &mos_ctx) {
                    return Err(ZfsError::InvalidDmuObject(
                        "promoting encrypted clones is not yet supported",
                    ));
                }
                let clone_dir_phys = DslDirPhys::parse(&clone_dir_dn.bonus, clone_dir_dn.endian)?;
                let snap_obj = clone_dir_phys.origin_obj;
                if snap_obj == 0 {
                    return Err(ZfsError::InvalidDmuObject("dataset is not a clone"));
                }
                let snap_dn = read_dnode(&self.dev, &self.mos.meta_dnode, snap_obj, &mos_ctx)?;
                let snap_phys = DslDatasetPhys::parse(&snap_dn.bonus, snap_dn.endian)?;
                if snap_phys.num_children != 2
                    || snap_phys.next_snap_obj == 0
                    || snap_phys.next_clones_obj == 0
                {
                    return Err(ZfsError::InvalidDmuObject(
                        "promote requires a single clone on the origin snapshot",
                    ));
                }
                let origin_dir_obj = snap_phys.dir_obj;
                let origin_dir_dn =
                    read_dnode(&self.dev, &self.mos.meta_dnode, origin_dir_obj, &mos_ctx)?;
                if is_dir_encrypted(&self.dev, &origin_dir_dn, &mos_ctx) {
                    return Err(ZfsError::InvalidDmuObject(
                        "promoting encrypted origin datasets is not yet supported",
                    ));
                }
                let origin_dir_phys =
                    DslDirPhys::parse(&origin_dir_dn.bonus, origin_dir_dn.endian)?;
                if origin_dir_phys.origin_obj != 0 {
                    return Err(ZfsError::InvalidDmuObject(
                        "promoting a clone whose origin is also a clone is not yet supported",
                    ));
                }
                let origin_head_obj = origin_dir_phys.head_dataset_obj;
                if snap_phys.next_snap_obj != origin_head_obj {
                    return Err(ZfsError::InvalidDmuObject(
                        "promoting across multiple origin snapshots is not yet supported",
                    ));
                }
                let origin_head_dn =
                    read_dnode(&self.dev, &self.mos.meta_dnode, origin_head_obj, &mos_ctx)?;
                let origin_head_phys =
                    DslDatasetPhys::parse(&origin_head_dn.bonus, origin_head_dn.endian)?;
                let MicroZapState {
                    dn: orig_snap_zap_dn,
                    salt: orig_snap_salt,
                    entries: orig_snap_entries,
                } = read_micro_zap_state(
                    &self.dev,
                    &self.mos,
                    origin_head_phys.snapnames_zapobj,
                    &mos_ctx,
                )?;
                if orig_snap_entries.len() != 1 {
                    return Err(ZfsError::InvalidDmuObject(
                        "promoting across multiple origin snapshots is not yet supported",
                    ));
                }
                let (snap_name, snap_val) = &orig_snap_entries[0];
                if *snap_val != snap_obj {
                    return Err(ZfsError::InvalidDmuObject(
                        "origin snapshot ZAP does not match dd_origin_obj",
                    ));
                }
                if self.dsl_dataset.snapnames_zapobj == 0 {
                    return Err(ZfsError::InvalidDmuObject("clone missing snapnames_zapobj"));
                }
                let MicroZapState {
                    dn: clone_snap_zap_dn,
                    salt: clone_snap_salt,
                    entries: clone_snap_entries,
                } = read_micro_zap_state(
                    &self.dev,
                    &self.mos,
                    self.dsl_dataset.snapnames_zapobj,
                    &mos_ctx,
                )?;
                if clone_snap_entries.iter().any(|(k, _)| k == snap_name) {
                    return Err(ZfsError::AlreadyExists);
                }
                let MicroZapState {
                    dn: nc_dn,
                    salt: nc_salt,
                    entries: nc_entries,
                } = read_micro_zap_state(
                    &self.dev,
                    &self.mos,
                    snap_phys.next_clones_obj,
                    &mos_ctx,
                )?;
                if nc_entries.len() != 1 || !nc_entries.iter().any(|(_, v)| *v == self.dataset_obj)
                {
                    return Err(ZfsError::InvalidDmuObject(
                        "origin snapshot next_clones_obj does not match single clone head",
                    ));
                }
                let orig_dd_clones_obj = if origin_dir_dn.bonus.len() >= 152 {
                    origin_dir_dn
                        .endian
                        .read_u64(origin_dir_dn.bonus[144..152].try_into().unwrap())
                } else {
                    0
                };
                let orig_dd_clones = if orig_dd_clones_obj != 0 {
                    let state =
                        read_micro_zap_state(&self.dev, &self.mos, orig_dd_clones_obj, &mos_ctx)?;
                    Some((orig_dd_clones_obj, state))
                } else {
                    None
                };
                let clone_dd_clones_obj = if clone_dir_dn.bonus.len() >= 152 {
                    clone_dir_dn
                        .endian
                        .read_u64(clone_dir_dn.bonus[144..152].try_into().unwrap())
                } else {
                    0
                };
                let clone_dd_clones = if clone_dd_clones_obj != 0 {
                    let state =
                        read_micro_zap_state(&self.dev, &self.mos, clone_dd_clones_obj, &mos_ctx)?;
                    Some((clone_dd_clones_obj, state))
                } else {
                    None
                };
                promote_plan = Some(PromoteClonePreflight {
                    snap_obj,
                    snap_dn,
                    snap_phys,
                    snap_name: snap_name.clone(),
                    origin_dir_obj,
                    origin_dir_dn,
                    origin_dir_phys,
                    origin_head_obj,
                    origin_head_phys,
                    clone_dir_dn,
                    orig_snap_zap_dn,
                    orig_snap_salt,
                    clone_snap_zap_dn,
                    clone_snap_salt,
                    clone_snap_entries,
                    nc_dn,
                    nc_salt,
                    nc_entries,
                    orig_dd_clones,
                    clone_dd_clones,
                });
            }
            CommitAction::HoldSnapshot { snap_name, tag }
            | CommitAction::ReleaseSnapshot { snap_name, tag } => {
                let is_hold = matches!(action, CommitAction::HoldSnapshot { .. });
                if self.dsl_dataset.snapnames_zapobj == 0 {
                    return Err(ZfsError::SnapshotNotFound);
                }
                let snap_zap_dn = read_dnode(
                    &self.dev,
                    &self.mos.meta_dnode,
                    self.dsl_dataset.snapnames_zapobj,
                    &mos_ctx,
                )?;
                let snap_obj = zap_lookup(&self.dev, &snap_zap_dn, snap_name, &mos_ctx)
                    .map_err(|e| match e {
                        ZfsError::ZapKeyNotFound => ZfsError::SnapshotNotFound,
                        other => other,
                    })?
                    .as_u64()?;
                let snap_dn = read_dnode(&self.dev, &self.mos.meta_dnode, snap_obj, &mos_ctx)?;
                let snap_phys = DslDatasetPhys::parse(&snap_dn.bonus, snap_dn.endian)?;
                let existing_ur = if snap_phys.userrefs_obj != 0 {
                    let state = read_micro_zap_state(
                        &self.dev,
                        &self.mos,
                        snap_phys.userrefs_obj,
                        &mos_ctx,
                    )?;
                    Some((snap_phys.userrefs_obj, state))
                } else {
                    None
                };
                if is_hold {
                    if let Some((_, ref ur)) = existing_ur
                        && ur.entries.iter().any(|(k, _)| k == tag)
                    {
                        return Err(ZfsError::AlreadyExists);
                    }
                } else {
                    let Some((_, ref ur)) = existing_ur else {
                        return Err(ZfsError::InvalidDmuObject("hold tag not found"));
                    };
                    if !ur.entries.iter().any(|(k, _)| k == tag) {
                        return Err(ZfsError::InvalidDmuObject("hold tag not found"));
                    }
                }
                hold_plan = Some(HoldPreflight {
                    snap_obj,
                    snap_dn,
                    existing_ur,
                    tag: tag.clone(),
                    is_hold,
                });
            }
            CommitAction::CreateBookmark {
                snap_name,
                bookmark_name,
            } => {
                if self.dsl_dataset.snapnames_zapobj == 0 {
                    return Err(ZfsError::SnapshotNotFound);
                }
                let snap_zap_dn = read_dnode(
                    &self.dev,
                    &self.mos.meta_dnode,
                    self.dsl_dataset.snapnames_zapobj,
                    &mos_ctx,
                )?;
                let snap_obj = zap_lookup(&self.dev, &snap_zap_dn, snap_name, &mos_ctx)
                    .map_err(|e| match e {
                        ZfsError::ZapKeyNotFound => ZfsError::SnapshotNotFound,
                        other => other,
                    })?
                    .as_u64()?;
                let snap_dn = read_dnode(&self.dev, &self.mos.meta_dnode, snap_obj, &mos_ctx)?;
                let snap_phys = DslDatasetPhys::parse(&snap_dn.bonus, snap_dn.endian)?;
                let ds_dn =
                    read_dnode(&self.dev, &self.mos.meta_dnode, self.dataset_obj, &mos_ctx)?;
                let existing_bm_obj = if ds_dn.dn_type == DMU_OTN_ZAP_METADATA {
                    match zap_lookup(&self.dev, &ds_dn, DS_FIELD_BOOKMARK_NAMES, &mos_ctx) {
                        Ok(ent) => Some(ent.as_u64()?),
                        Err(ZfsError::ZapKeyNotFound) => None,
                        Err(other) => return Err(other),
                    }
                } else {
                    None
                };
                let mut entries = Vec::new();
                if let Some(bm_obj) = existing_bm_obj
                    && bm_obj != 0
                {
                    let bm_dn = read_dnode(&self.dev, &self.mos.meta_dnode, bm_obj, &mos_ctx)?;
                    for ent in read_zap_entries(&self.dev, &bm_dn, &mos_ctx)? {
                        if ent.name == *bookmark_name {
                            return Err(ZfsError::AlreadyExists);
                        }
                        let phys = ZfsBookmarkPhys::decode_from_zap_entry(&ent)?;
                        entries.push((ent.name, phys));
                    }
                }
                entries.push((
                    bookmark_name.clone(),
                    ZfsBookmarkPhys::from_snapshot_phys(&snap_phys),
                ));
                bookmark_plan = Some(BookmarkPreflight {
                    ds_dn,
                    existing_bm_obj,
                    entries,
                });
            }
            CommitAction::DestroyBookmark { bookmark_name } => {
                let ds_dn =
                    read_dnode(&self.dev, &self.mos.meta_dnode, self.dataset_obj, &mos_ctx)?;
                if ds_dn.dn_type != DMU_OTN_ZAP_METADATA {
                    return Err(ZfsError::SnapshotNotFound);
                }
                let bm_obj = zap_lookup(&self.dev, &ds_dn, DS_FIELD_BOOKMARK_NAMES, &mos_ctx)
                    .map_err(|e| match e {
                        ZfsError::ZapKeyNotFound => ZfsError::SnapshotNotFound,
                        other => other,
                    })?
                    .as_u64()?;
                let bm_dn = read_dnode(&self.dev, &self.mos.meta_dnode, bm_obj, &mos_ctx)?;
                let mut entries = Vec::new();
                let mut found = false;
                for ent in read_zap_entries(&self.dev, &bm_dn, &mos_ctx)? {
                    if ent.name == *bookmark_name {
                        found = true;
                        continue;
                    }
                    let phys = ZfsBookmarkPhys::decode_from_zap_entry(&ent)?;
                    entries.push((ent.name, phys));
                }
                if !found {
                    return Err(ZfsError::SnapshotNotFound);
                }
                bookmark_plan = Some(BookmarkPreflight {
                    ds_dn,
                    existing_bm_obj: Some(bm_obj),
                    entries,
                });
            }
        }

        // -------------------------------------------------------------------
        // Phase 1: Flush dataset dirty blocks & dnodes -> new dataset objset
        // -------------------------------------------------------------------
        let is_rollback = rollback_plan.is_some();
        let is_destroy_snap = destroy_snap_plan.is_some();
        let is_promote = promote_plan.is_some();
        let is_hold_op = hold_plan.is_some();
        let is_bookmark_op = bookmark_plan.is_some();
        let active_zil = ZilHeader::parse(
            &self.ds_raw[OBJSET_ZIL_HEADER_OFFSET..OBJSET_ZIL_HEADER_OFFSET + ZIL_HEADER_SIZE],
            self.ds_endian,
        )
        .map(|h| h.has_active_log())
        .unwrap_or(false);
        let need_ds_sync = !is_rollback
            && !is_destroy_snap
            && !is_promote
            && !is_hold_op
            && !is_bookmark_op
            && (!self.dirty_blocks.is_empty()
                || !self.dirty_dnodes.is_empty()
                || !self.freed_dnodes.is_empty()
                || !self.pending_zil_free_bps.is_empty()
                || active_zil
                || matches!(action, CommitAction::WriteDirtyZil(_)));

        let new_ds_bp = if let Some(ref mut rb) = rollback_plan {
            for bp in &rb.free_bps {
                let is_head_unique = should_free_replaced_bp(bp.logical_birth(), prev_snap_txg);
                ds_delta.record_free(bp, true);
                if is_head_unique {
                    rb.head_freed_asize += bp_asize_total(bp);
                } else {
                    rb.snap_freed_asize += bp_asize_total(bp);
                }
                queue_free_bp_dvas(&mut self.allocator, bp)?;
            }
            rb.target_snap_phys.bp
        } else if need_ds_sync {
            let dirty_blocks = core::mem::take(&mut self.dirty_blocks);
            for ((ino, blkid), payload) in dirty_blocks {
                if self.freed_dnodes.contains(&ino) {
                    continue;
                }
                let mut dn = self.get_dnode(ino)?;
                let old_bp = resolve_dnode_blkptr(&self.dev, &dn, blkid, &ds_ctx)?;
                let default_copies = if dn.dn_type == DMU_OT_DIRECTORY_CONTENTS {
                    2
                } else {
                    1
                };
                let copies = bp_copy_count(&old_bp, default_copies);
                let new_bp = write_dataset_block_raw(
                    &mut self.dev,
                    &mut self.allocator,
                    self.crypt_key.as_ref(),
                    &mut self.iv_gen,
                    &self.accel,
                    &payload,
                    dn.dn_type,
                    0,
                    self.ds_cksum_algo,
                    copies,
                    txg,
                    1,
                    self.ds_endian,
                    self.checksum_salt.as_ref(),
                )?;
                ds_delta.record_alloc(&new_bp);

                Self::cow_update_dnode_bp(
                    &mut self.dev,
                    &mut self.allocator,
                    self.crypt_key.as_ref(),
                    &mut self.iv_gen,
                    &self.accel,
                    &mut dn,
                    blkid,
                    new_bp,
                    prev_snap_txg,
                    txg,
                    self.ds_cksum_algo,
                    self.checksum_salt.as_ref(),
                    &ds_ctx,
                    &mut ds_delta,
                )?;
                self.dirty_dnodes.insert(ino, dn);
            }

            // Free blocks of unlinked dnodes
            let freed_dnodes = core::mem::take(&mut self.freed_dnodes);
            for ino in &freed_dnodes {
                let old_dn = read_dnode(&self.dev, &self.ds_objset.meta_dnode, *ino, &ds_ctx)?;
                if old_dn.dn_type != 0 {
                    Self::free_dnode_tree(
                        &self.dev,
                        &mut self.allocator,
                        &old_dn,
                        prev_snap_txg,
                        &ds_ctx,
                        &self.accel,
                        &mut ds_delta,
                    )?;
                }
            }

            // Free replayed ZIL chain block DVAs cleanly via deferred CoW freeing
            for zil_bp in core::mem::take(&mut self.pending_zil_free_bps) {
                queue_free_bp_dvas(&mut self.allocator, &zil_bp)?;
            }

            // Group modified + freed dataset dnodes by meta_dnode block ID
            let ds_meta_blk_sz = self.ds_objset.meta_dnode.data_block_size();
            let ds_dnodes_per_blk = (ds_meta_blk_sz / DNODE_SIZE) as u64;
            let mut dirty_ds_meta_blks: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
            for &ino in self.dirty_dnodes.keys().chain(freed_dnodes.iter()) {
                dirty_ds_meta_blks
                    .entry(ino / ds_dnodes_per_blk)
                    .or_default()
                    .push(ino);
            }

            let dirty_dnodes = core::mem::take(&mut self.dirty_dnodes);
            let mut ds_fill_delta: i64 = 0;

            for (meta_blkid, inos) in dirty_ds_meta_blks {
                let old_meta_bp = resolve_dnode_blkptr(
                    &self.dev,
                    &self.ds_objset.meta_dnode,
                    meta_blkid,
                    &ds_ctx,
                )?;
                let mut blk = if old_meta_bp.is_hole() {
                    vec![0u8; ds_meta_blk_sz]
                } else {
                    read_block_with_accel(&self.dev, &old_meta_bp, &ds_ctx, &self.accel)?.data
                };
                let old_fill = old_meta_bp.fill_count(old_meta_bp.is_encrypted()) as i64;

                for ino in inos {
                    let slot = (ino % ds_dnodes_per_blk) as usize;
                    let off = slot * DNODE_SIZE;
                    if freed_dnodes.contains(&ino) {
                        blk[off..off + DNODE_SIZE].fill(0);
                    } else if let Some(dn) = dirty_dnodes.get(&ino) {
                        dn.write_to(&mut blk[off..off + DNODE_SIZE])?;
                    }
                }

                // Count allocated dnodes in this dnode block for exact bp_fill
                let mut new_fill = 0u64;
                let mut slot = 0usize;
                while slot < ds_dnodes_per_blk as usize {
                    let off = slot * DNODE_SIZE;
                    if blk[off] != 0 {
                        new_fill += 1;
                        let extra = blk[off + 12] as usize;
                        slot += 1 + extra;
                    } else {
                        slot += 1;
                    }
                }
                ds_fill_delta += (new_fill as i64) - old_fill;

                let copies = bp_copy_count(&old_meta_bp, 2);
                let new_meta_bp = write_dataset_block_raw(
                    &mut self.dev,
                    &mut self.allocator,
                    self.crypt_key.as_ref(),
                    &mut self.iv_gen,
                    &self.accel,
                    &blk,
                    DMU_OT_DNODE,
                    0,
                    self.ds_cksum_algo,
                    copies,
                    txg,
                    new_fill,
                    self.ds_endian,
                    self.checksum_salt.as_ref(),
                )?;
                ds_delta.record_alloc(&new_meta_bp);

                Self::cow_update_dnode_bp(
                    &mut self.dev,
                    &mut self.allocator,
                    self.crypt_key.as_ref(),
                    &mut self.iv_gen,
                    &self.accel,
                    &mut self.ds_objset.meta_dnode,
                    meta_blkid,
                    new_meta_bp,
                    prev_snap_txg,
                    txg,
                    self.ds_cksum_algo,
                    self.checksum_salt.as_ref(),
                    &ds_ctx,
                    &mut ds_delta,
                )?;
            }

            // Write updated dataset objset_phys_t (with requested ZIL header or clean empty ZIL)
            self.ds_objset
                .meta_dnode
                .write_to(&mut self.ds_raw[..DNODE_SIZE])?;
            let zh_bytes = match &action {
                CommitAction::WriteDirtyZil(zh) => zh.to_bytes(self.ds_endian),
                _ => ZilHeader::empty().to_bytes(self.ds_endian),
            };
            self.ds_raw[OBJSET_ZIL_HEADER_OFFSET..OBJSET_ZIL_HEADER_OFFSET + ZIL_HEADER_SIZE]
                .copy_from_slice(&zh_bytes);
            if let Some(ref key) = self.crypt_key {
                key.update_objset_hmacs(&mut self.ds_raw, self.ds_endian)?;
            }

            let old_ds_bp = self.dsl_dataset.bp;
            let new_ds_fill = ((old_ds_bp.fill as i64) + ds_fill_delta).max(1) as u64;
            let bp = write_dataset_block_raw(
                &mut self.dev,
                &mut self.allocator,
                self.crypt_key.as_ref(),
                &mut self.iv_gen,
                &self.accel,
                &self.ds_raw,
                DMU_OT_OBJSET,
                0,
                self.ds_cksum_algo,
                self.ds_copies,
                txg,
                new_ds_fill,
                self.ds_endian,
                self.checksum_salt.as_ref(),
            )?;
            ds_delta.record_alloc(&bp);
            Self::maybe_free_dataset_bp(
                &mut self.allocator,
                &old_ds_bp,
                prev_snap_txg,
                &mut ds_delta,
            )?;
            bp
        } else {
            self.dsl_dataset.bp
        };

        // -------------------------------------------------------------------
        // Phase 2: Stage MOS updates (dsl_dataset, dsl_dir, snapshots, clones)
        // -------------------------------------------------------------------
        let mut mos_dirty_dnodes: BTreeMap<u64, DnodePhys> = BTreeMap::new();
        let mut mos_dirty_blocks: BTreeMap<(u64, u64), Vec<u8>> = BTreeMap::new();
        let mut mos_allocated_objs: BTreeSet<u64> = BTreeSet::new();
        let mut mos_freed_dnodes: BTreeSet<u64> = BTreeSet::new();

        let new_ref = SpaceDelta::apply_to_u64(
            self.dsl_dataset.referenced_bytes,
            ds_delta.asize_added,
            ds_delta.asize_freed,
        );
        let new_comp = SpaceDelta::apply_to_u64(
            self.dsl_dataset.compressed_bytes,
            ds_delta.psize_added,
            ds_delta.psize_freed,
        );
        let new_uncomp = SpaceDelta::apply_to_u64(
            self.dsl_dataset.uncompressed_bytes,
            ds_delta.lsize_added,
            ds_delta.lsize_freed,
        );
        let new_uniq = SpaceDelta::apply_to_u64(
            self.dsl_dataset.unique_bytes,
            ds_delta.asize_added,
            ds_delta.asize_freed_unique,
        );

        let mut ds_mos_dn =
            read_dnode(&self.dev, &self.mos.meta_dnode, self.dataset_obj, &mos_ctx)?;
        if need_ds_sync {
            let e = ds_mos_dn.endian;
            ds_mos_dn.bonus[72..80].copy_from_slice(&e.write_u64(new_ref));
            ds_mos_dn.bonus[80..88].copy_from_slice(&e.write_u64(new_comp));
            ds_mos_dn.bonus[88..96].copy_from_slice(&e.write_u64(new_uncomp));
            ds_mos_dn.bonus[96..104].copy_from_slice(&e.write_u64(new_uniq));
            ds_mos_dn.bonus[128..128 + BLKPTR_SIZE].copy_from_slice(&new_ds_bp.to_bytes(e));
            mos_dirty_dnodes.insert(self.dataset_obj, ds_mos_dn.clone());

            self.dsl_dataset.referenced_bytes = new_ref;
            self.dsl_dataset.compressed_bytes = new_comp;
            self.dsl_dataset.uncompressed_bytes = new_uncomp;
            self.dsl_dataset.unique_bytes = new_uniq;
            self.dsl_dataset.bp = new_ds_bp;

            // Walk up dsl_dir ancestor chain updating used/compressed/uncompressed bytes
            let mut cur_dir_obj = self.dsl_dir_obj;
            let mut is_leaf_dir = true;
            while cur_dir_obj != 0 {
                let mut dir_dn =
                    read_dnode(&self.dev, &self.mos.meta_dnode, cur_dir_obj, &mos_ctx)?;
                let dir_phys = DslDirPhys::parse(&dir_dn.bonus, dir_dn.endian)?;
                let de = dir_dn.endian;
                let u = SpaceDelta::apply_to_u64(
                    dir_phys.used_bytes,
                    ds_delta.asize_added,
                    ds_delta.asize_freed_unique,
                );
                let c = SpaceDelta::apply_to_u64(
                    dir_phys.compressed_bytes,
                    ds_delta.psize_added,
                    ds_delta.psize_freed,
                );
                let unc = SpaceDelta::apply_to_u64(
                    dir_phys.uncompressed_bytes,
                    ds_delta.lsize_added,
                    ds_delta.lsize_freed,
                );
                dir_dn.bonus[40..48].copy_from_slice(&de.write_u64(u));
                dir_dn.bonus[48..56].copy_from_slice(&de.write_u64(c));
                dir_dn.bonus[56..64].copy_from_slice(&de.write_u64(unc));
                // OpenZFS `dsl_dir_phys_t` breakdown offsets: HEAD=104, SNAP=112, CHILD=120
                let bd_off = if is_leaf_dir { 104 } else { 120 };
                if dir_dn.bonus.len() >= bd_off + 8 {
                    let old_bd = de.read_u64(dir_dn.bonus[bd_off..bd_off + 8].try_into().unwrap());
                    let new_bd = SpaceDelta::apply_to_u64(
                        old_bd,
                        ds_delta.asize_added,
                        ds_delta.asize_freed_unique,
                    );
                    dir_dn.bonus[bd_off..bd_off + 8].copy_from_slice(&de.write_u64(new_bd));
                }
                mos_dirty_dnodes.insert(cur_dir_obj, dir_dn);
                cur_dir_obj = dir_phys.parent_obj;
                is_leaf_dir = false;
            }
        }

        // Helper closures for MOS staging during Snapshot / Clone creation
        let mos_meta_blk_sz = self.mos.meta_dnode.data_block_size();
        let mos_dnodes_per_blk = (mos_meta_blk_sz / DNODE_SIZE) as u64;
        let mos_max_blkid_limit = if self.mos.meta_dnode.dn_indblkshift >= 8 {
            mos::max_blkid_for_levels(
                mos::MOS_MAX_DNODE_LEVELS,
                self.mos.meta_dnode.dn_nblkptr,
                self.mos.meta_dnode.dn_indblkshift,
            )?
        } else {
            u64::from(self.mos.meta_dnode.dn_nblkptr).saturating_sub(1)
        };
        let alloc_mos_obj = |dirty_dnodes: &BTreeMap<u64, DnodePhys>,
                             allocated_objs: &mut BTreeSet<u64>|
         -> Result<u64, ZfsError> {
            let max_blkid = self.mos.meta_dnode.dn_maxblkid;
            // First reuse free slots in existing non-hole MOS meta_dnode blocks.
            for blkid in 0..=max_blkid {
                let bp = resolve_dnode_blkptr(&self.dev, &self.mos.meta_dnode, blkid, &mos_ctx)?;
                if bp.is_hole() {
                    continue;
                }
                let blk = read_dnode_block(&self.dev, &self.mos.meta_dnode, blkid, &mos_ctx)?;
                if let Some(obj) = mos::first_free_dnode_slot_in_block(
                    &blk,
                    blkid,
                    mos_dnodes_per_blk,
                    mos::MOS_RESERVED_OBJ_START,
                    |o| dirty_dnodes.contains_key(&o) || allocated_objs.contains(&o),
                ) {
                    allocated_objs.insert(obj);
                    return Ok(obj);
                }
            }
            // Grow into hole blocks (first within 0..=max_blkid, then extending upward to L3).
            for blkid in 0..=mos_max_blkid_limit {
                if blkid <= max_blkid {
                    let bp =
                        resolve_dnode_blkptr(&self.dev, &self.mos.meta_dnode, blkid, &mos_ctx)?;
                    if !bp.is_hole() {
                        continue;
                    }
                }
                if let Some(obj) = mos::first_free_slot_in_hole_block(
                    blkid,
                    mos_dnodes_per_blk,
                    mos::MOS_RESERVED_OBJ_START,
                    |o| dirty_dnodes.contains_key(&o) || allocated_objs.contains(&o),
                ) {
                    allocated_objs.insert(obj);
                    return Ok(obj);
                }
            }
            Err(ZfsError::NoSpace)
        };

        let mut snap_out: Option<(u64, u64, u64)> = None;
        let mut clone_out: Option<(u64, u64, u64)> = None;
        let mut rollback_out: Option<(u64, usize, usize)> = None;

        let get_or_create_empty_bpobj = |dirty_dnodes: &mut BTreeMap<u64, DnodePhys>,
                                         dirty_blocks: &mut BTreeMap<(u64, u64), Vec<u8>>,
                                         allocated_objs: &mut BTreeSet<u64>|
         -> Result<u64, ZfsError> {
            let dir_dn = read_dnode(
                &self.dev,
                &self.mos.meta_dnode,
                DMU_POOL_DIRECTORY_OBJECT,
                &mos_ctx,
            )?;
            match zap_lookup(&self.dev, &dir_dn, "empty_bpobj", &mos_ctx) {
                Ok(ent) => ent.as_u64(),
                Err(ZfsError::ZapKeyNotFound) => {
                    let eb_obj = alloc_mos_obj(dirty_dnodes, allocated_objs)?;
                    let eb_dn = DnodePhys {
                        dn_type: 5, // DMU_OT_BPOBJ
                        dn_indblkshift: 17,
                        dn_nlevels: 1,
                        dn_nblkptr: 1,
                        dn_bonustype: 6, // DMU_OT_BPOBJ_HDR
                        dn_checksum: 0,
                        dn_compress: 0,
                        dn_flags: DNODE_FLAG_USED_BYTES,
                        dn_datablkszsec: 256,
                        dn_bonuslen: 48,
                        dn_extra_slots: 0,
                        dn_maxblkid: 0,
                        dn_used: 0,
                        blkptrs: vec![Blkptr::zero(); 1],
                        bonus: vec![0u8; 48],
                        spill_bp: None,
                        endian: self.mos_endian,
                    };
                    dirty_dnodes.insert(eb_obj, eb_dn);

                    if let Ok(dir_blk) = read_dnode_block(&self.dev, &dir_dn, 0, &mos_ctx)
                        && dir_blk.len() >= 16
                        && dir_dn.endian.read_u64(dir_blk[0..8].try_into().unwrap()) == ZBT_MICRO
                    {
                        let dir_salt = dir_dn.endian.read_u64(dir_blk[8..16].try_into().unwrap());
                        let mut pairs: Vec<(String, u64)> =
                            parse_micro_zap(&dir_blk, dir_dn.endian)?
                                .into_iter()
                                .map(|e| {
                                    let v = e.as_u64()?;
                                    Ok((e.name, v))
                                })
                                .collect::<Result<Vec<_>, ZfsError>>()?;
                        pairs.push((String::from("empty_bpobj"), eb_obj));
                        let mut blk_sz = dir_dn.data_block_size().max(512);
                        while (blk_sz - 64) / 64 < pairs.len() {
                            blk_sz = blk_sz.checked_mul(2).ok_or(ZfsError::NoSpace)?;
                        }
                        let borrowed: Vec<(&str, u64)> =
                            pairs.iter().map(|(k, v)| (k.as_str(), *v)).collect();
                        let encoded = encode_micro_zap(&borrowed, dir_salt, blk_sz, dir_dn.endian)?;
                        let mut upd_dir_dn = dir_dn;
                        upd_dir_dn.dn_datablkszsec = (blk_sz / SPA_MINBLOCKSIZE as usize) as u16;
                        dirty_blocks.insert((DMU_POOL_DIRECTORY_OBJECT, 0), encoded);
                        dirty_dnodes.insert(DMU_POOL_DIRECTORY_OBJECT, upd_dir_dn);
                    }
                    Ok(eb_obj)
                }
                Err(e) => Err(e),
            }
        };

        match &action {
            CommitAction::Normal | CommitAction::WriteDirtyZil(_) => {}
            CommitAction::CreateDataset { child_name } => {
                let parent_dir_dn = if let Some(d) = mos_dirty_dnodes.get(&self.dsl_dir_obj) {
                    d.clone()
                } else {
                    read_dnode(&self.dev, &self.mos.meta_dnode, self.dsl_dir_obj, &mos_ctx)?
                };
                let parent_dir_phys =
                    DslDirPhys::parse(&parent_dir_dn.bonus, parent_dir_dn.endian)?;
                let parent_child_dn = read_dnode(
                    &self.dev,
                    &self.mos.meta_dnode,
                    parent_dir_phys.child_dir_zapobj,
                    &mos_ctx,
                )?;
                let pchild_blk = read_dnode_block(&self.dev, &parent_child_dn, 0, &mos_ctx)?;
                let pchild_salt = parent_child_dn
                    .endian
                    .read_u64(pchild_blk[8..16].try_into().unwrap());
                let pchild_parsed = parse_micro_zap(&pchild_blk, parent_child_dn.endian)?;
                let mut pchild_entries: Vec<(String, u64)> =
                    Vec::with_capacity(pchild_parsed.len() + 1);
                for ent in pchild_parsed {
                    if ent.name == *child_name {
                        return Err(ZfsError::AlreadyExists);
                    }
                    let val = ent.as_u64()?;
                    pchild_entries.push((ent.name, val));
                }

                // Allocate MOS objects for the new empty dataset.
                let child_dir_obj = alloc_mos_obj(&mos_dirty_dnodes, &mut mos_allocated_objs)?;
                let child_props_obj = alloc_mos_obj(&mos_dirty_dnodes, &mut mos_allocated_objs)?;
                let child_child_obj = alloc_mos_obj(&mos_dirty_dnodes, &mut mos_allocated_objs)?;
                let child_head_obj = alloc_mos_obj(&mos_dirty_dnodes, &mut mos_allocated_objs)?;
                let child_snap_obj = alloc_mos_obj(&mos_dirty_dnodes, &mut mos_allocated_objs)?;
                let child_dl_obj = alloc_mos_obj(&mos_dirty_dnodes, &mut mos_allocated_objs)?;
                let empty_bpobj = get_or_create_empty_bpobj(
                    &mut mos_dirty_dnodes,
                    &mut mos_dirty_blocks,
                    &mut mos_allocated_objs,
                )?;

                let ts = self.probe.active_uberblock.uberblock.timestamp + 1;
                let (ds_bp, child_used) = write_empty_zpl_objset(
                    &mut self.dev,
                    &mut self.allocator,
                    &self.accel,
                    self.ds_cksum_algo,
                    txg,
                    ts,
                    self.mos_endian,
                )?;

                let make_simple_zap_dn = |dn_type: u8, bonuslen: u16| DnodePhys {
                    dn_type,
                    dn_indblkshift: 17,
                    dn_nlevels: 1,
                    dn_nblkptr: 1,
                    dn_bonustype: if bonuslen > 0 { DMU_OT_DEADLIST_HDR } else { 0 },
                    dn_checksum: 0,
                    dn_compress: 0,
                    dn_flags: DNODE_FLAG_USED_BYTES,
                    dn_datablkszsec: 1,
                    dn_bonuslen: bonuslen,
                    dn_extra_slots: 0,
                    dn_maxblkid: 0,
                    dn_used: 0,
                    blkptrs: vec![Blkptr::zero(); 1],
                    bonus: vec![0u8; bonuslen as usize],
                    spill_bp: None,
                    endian: self.mos_endian,
                };

                let props_blk = encode_micro_zap(
                    &[],
                    0x5a46_5344_0001 ^ child_props_obj,
                    512,
                    self.mos_endian,
                )?;
                mos_dirty_blocks.insert((child_props_obj, 0), props_blk);
                mos_dirty_dnodes.insert(child_props_obj, make_simple_zap_dn(DMU_OT_DSL_PROPS, 0));

                let cdir_map_blk = encode_micro_zap(
                    &[],
                    0x5a46_5344_0002 ^ child_child_obj,
                    512,
                    self.mos_endian,
                )?;
                mos_dirty_blocks.insert((child_child_obj, 0), cdir_map_blk);
                mos_dirty_dnodes.insert(
                    child_child_obj,
                    make_simple_zap_dn(DMU_OT_DSL_DIR_CHILD_MAP, 0),
                );

                let csnap_blk =
                    encode_micro_zap(&[], 0x5a46_5344_0003 ^ child_snap_obj, 512, self.mos_endian)?;
                mos_dirty_blocks.insert((child_snap_obj, 0), csnap_blk);
                mos_dirty_dnodes.insert(
                    child_snap_obj,
                    make_simple_zap_dn(DMU_OT_DSL_DATASET_SNAP_MAP, 0),
                );

                let dl_blk = encode_micro_zap(
                    &[("0", empty_bpobj)],
                    0x5a46_5344_0004 ^ child_dl_obj,
                    512,
                    self.mos_endian,
                )?;
                mos_dirty_blocks.insert((child_dl_obj, 0), dl_blk);
                mos_dirty_dnodes.insert(child_dl_obj, make_simple_zap_dn(DMU_OT_DEADLIST, 320));

                let e = self.mos_endian;
                // OpenZFS requires every dataset on a pool with `$ORIGIN@origin` to link
                // `ds_prev_snap_obj` to `dp->dp_origin_snap` (module/zfs/dsl_dataset.c:774).
                let origin_snap = find_pool_origin_snap(&self.dev, &self.mos, &mos_ctx)?;
                let (origin_snap_obj, origin_snap_txg) = origin_snap.unwrap_or((0, 0));
                let ds_fsid =
                    self.dsl_dataset.fsid_guid ^ 0x4453_4352_0000_0000 ^ txg ^ child_head_obj;
                let ds_guid = mix64(self.dsl_dataset.guid ^ child_head_obj ^ (txg << 32)) | 1;
                let mut chead_bonus = vec![0u8; 320];
                chead_bonus[0..8].copy_from_slice(&e.write_u64(child_dir_obj));
                chead_bonus[8..16].copy_from_slice(&e.write_u64(origin_snap_obj));
                chead_bonus[16..24].copy_from_slice(&e.write_u64(origin_snap_txg));
                chead_bonus[32..40].copy_from_slice(&e.write_u64(child_snap_obj));
                chead_bonus[48..56].copy_from_slice(&e.write_u64(ts));
                chead_bonus[56..64].copy_from_slice(&e.write_u64(txg));
                chead_bonus[64..72].copy_from_slice(&e.write_u64(child_dl_obj));
                chead_bonus[72..80].copy_from_slice(&e.write_u64(child_used));
                chead_bonus[80..88].copy_from_slice(&e.write_u64(child_used));
                chead_bonus[88..96].copy_from_slice(&e.write_u64(child_used));
                chead_bonus[96..104].copy_from_slice(&e.write_u64(child_used));
                chead_bonus[104..112].copy_from_slice(&e.write_u64(ds_fsid));
                chead_bonus[112..120].copy_from_slice(&e.write_u64(ds_guid));
                chead_bonus[128..128 + BLKPTR_SIZE].copy_from_slice(&ds_bp.to_bytes(e));
                let chead_dn = DnodePhys {
                    dn_type: DMU_OT_DSL_DATASET,
                    dn_indblkshift: 17,
                    dn_nlevels: 1,
                    dn_nblkptr: 1,
                    dn_bonustype: DMU_OT_DSL_DATASET,
                    dn_checksum: 0,
                    dn_compress: 0,
                    dn_flags: DNODE_FLAG_USED_BYTES,
                    dn_datablkszsec: 1,
                    dn_bonuslen: 320,
                    dn_extra_slots: 0,
                    dn_maxblkid: 0,
                    dn_used: 0,
                    blkptrs: vec![Blkptr::zero(); 1],
                    bonus: chead_bonus,
                    spill_bp: None,
                    endian: e,
                };
                mos_dirty_dnodes.insert(child_head_obj, chead_dn);

                let mut cdir_bonus = vec![0u8; 256];
                cdir_bonus[0..8].copy_from_slice(&e.write_u64(ts));
                cdir_bonus[8..16].copy_from_slice(&e.write_u64(child_head_obj));
                cdir_bonus[16..24].copy_from_slice(&e.write_u64(self.dsl_dir_obj));
                cdir_bonus[32..40].copy_from_slice(&e.write_u64(child_child_obj));
                cdir_bonus[40..48].copy_from_slice(&e.write_u64(child_used));
                cdir_bonus[48..56].copy_from_slice(&e.write_u64(child_used));
                cdir_bonus[56..64].copy_from_slice(&e.write_u64(child_used));
                cdir_bonus[80..88].copy_from_slice(&e.write_u64(child_props_obj));
                cdir_bonus[96..104].copy_from_slice(&e.write_u64(1)); // DD_FLAG_USED_BREAKDOWN
                cdir_bonus[104..112].copy_from_slice(&e.write_u64(child_used)); // DD_USED_HEAD
                let cdir_dn = DnodePhys {
                    dn_type: DMU_OT_DSL_DIR,
                    dn_indblkshift: 17,
                    dn_nlevels: 1,
                    dn_nblkptr: 1,
                    dn_bonustype: DMU_OT_DSL_DIR,
                    dn_checksum: 0,
                    dn_compress: 0,
                    dn_flags: DNODE_FLAG_USED_BYTES,
                    dn_datablkszsec: 1,
                    dn_bonuslen: 256,
                    dn_extra_slots: 0,
                    dn_maxblkid: 0,
                    dn_used: 0,
                    blkptrs: vec![Blkptr::zero(); 1],
                    bonus: cdir_bonus,
                    spill_bp: None,
                    endian: e,
                };
                mos_dirty_dnodes.insert(child_dir_obj, cdir_dn);

                // Register child_dir_obj in parent's child_dir_zapobj.
                pchild_entries.push((child_name.clone(), child_dir_obj));
                let mut pc_blk_sz = parent_child_dn.data_block_size().max(512);
                while (pc_blk_sz - 64) / 64 < pchild_entries.len() {
                    pc_blk_sz = pc_blk_sz.checked_mul(2).ok_or(ZfsError::NoSpace)?;
                }
                let borrowed: Vec<(&str, u64)> = pchild_entries
                    .iter()
                    .map(|(k, v)| (k.as_str(), *v))
                    .collect();
                let pc_encoded =
                    encode_micro_zap(&borrowed, pchild_salt, pc_blk_sz, parent_child_dn.endian)?;
                let mut pc_dn = parent_child_dn;
                pc_dn.dn_datablkszsec = (pc_blk_sz / SPA_MINBLOCKSIZE as usize) as u16;
                mos_dirty_blocks.insert((parent_dir_phys.child_dir_zapobj, 0), pc_encoded);
                mos_dirty_dnodes.insert(parent_dir_phys.child_dir_zapobj, pc_dn);

                // Add child_used to parent + ancestor dsl_dir accounting (DD_USED_CHILD = offset 120).
                let mut cur_dir_obj = self.dsl_dir_obj;
                while cur_dir_obj != 0 {
                    let mut dir_dn = if let Some(d) = mos_dirty_dnodes.get(&cur_dir_obj) {
                        d.clone()
                    } else {
                        read_dnode(&self.dev, &self.mos.meta_dnode, cur_dir_obj, &mos_ctx)?
                    };
                    let dir_phys = DslDirPhys::parse(&dir_dn.bonus, dir_dn.endian)?;
                    let de = dir_dn.endian;
                    dir_dn.bonus[40..48].copy_from_slice(
                        &de.write_u64(dir_phys.used_bytes.saturating_add(child_used)),
                    );
                    dir_dn.bonus[48..56].copy_from_slice(
                        &de.write_u64(dir_phys.compressed_bytes.saturating_add(child_used)),
                    );
                    dir_dn.bonus[56..64].copy_from_slice(
                        &de.write_u64(dir_phys.uncompressed_bytes.saturating_add(child_used)),
                    );
                    if dir_dn.bonus.len() >= 128 {
                        let old_child = de.read_u64(dir_dn.bonus[120..128].try_into().unwrap());
                        dir_dn.bonus[120..128]
                            .copy_from_slice(&de.write_u64(old_child.saturating_add(child_used)));
                    }
                    mos_dirty_dnodes.insert(cur_dir_obj, dir_dn);
                    cur_dir_obj = dir_phys.parent_obj;
                }
                let _ = parent_dir_dn;

                clone_out = Some((0, child_dir_obj, child_head_obj));
            }
            CommitAction::DestroyDataset { .. } => {
                let plan = destroy_ds_plan
                    .take()
                    .expect("DestroyDataset preflight must succeed before Phase 2");
                let freed_count = plan.free_bps.len();
                for bp in &plan.free_bps {
                    queue_free_bp_dvas(&mut self.allocator, bp)?;
                }

                // Decrement feature refcounts recorded on child head dnode ZAP block (if any).
                if let Some(bp0) = plan.child_head_dn.blkptrs.first()
                    && !bp0.is_hole()
                    && let Ok(zblk) = read_block_with_accel(&self.dev, bp0, &mos_ctx, &self.accel)
                    && zblk.data.len() >= 64
                    && plan
                        .child_head_dn
                        .endian
                        .read_u64(zblk.data[0..8].try_into().unwrap())
                        == ZBT_MICRO
                    && let Ok(entries) = parse_micro_zap(&zblk.data, plan.child_head_dn.endian)
                {
                    let mut feature_deltas: BTreeMap<String, i64> = BTreeMap::new();
                    for ent in entries {
                        if ent.name != "com.datto:ivset_guid" {
                            *feature_deltas.entry(ent.name).or_insert(0) -= 1;
                        }
                    }
                    adjust_mos_feature_refcounts(
                        &self.dev,
                        &self.mos,
                        &mut mos_dirty_dnodes,
                        &mut mos_dirty_blocks,
                        &mos_ctx,
                        &feature_deltas,
                    )?;
                }

                let empty_bpobj = get_or_create_empty_bpobj(
                    &mut mos_dirty_dnodes,
                    &mut mos_dirty_blocks,
                    &mut mos_allocated_objs,
                )?;
                if plan.child_dir_phys.props_zapobj != 0 {
                    let dn = read_dnode(
                        &self.dev,
                        &self.mos.meta_dnode,
                        plan.child_dir_phys.props_zapobj,
                        &mos_ctx,
                    )?;
                    collect_dnode_mos_free(&self.dev, &mut self.allocator, &dn, &mos_ctx)?;
                    mos_freed_dnodes.insert(plan.child_dir_phys.props_zapobj);
                }
                if plan.child_dir_phys.child_dir_zapobj != 0 {
                    let dn = read_dnode(
                        &self.dev,
                        &self.mos.meta_dnode,
                        plan.child_dir_phys.child_dir_zapobj,
                        &mos_ctx,
                    )?;
                    collect_dnode_mos_free(&self.dev, &mut self.allocator, &dn, &mos_ctx)?;
                    mos_freed_dnodes.insert(plan.child_dir_phys.child_dir_zapobj);
                }
                if plan.child_head_phys.snapnames_zapobj != 0 {
                    let dn = read_dnode(
                        &self.dev,
                        &self.mos.meta_dnode,
                        plan.child_head_phys.snapnames_zapobj,
                        &mos_ctx,
                    )?;
                    collect_dnode_mos_free(&self.dev, &mut self.allocator, &dn, &mos_ctx)?;
                    mos_freed_dnodes.insert(plan.child_head_phys.snapnames_zapobj);
                }
                if plan.child_head_phys.deadlist_obj != 0 {
                    let dl_dn = read_dnode(
                        &self.dev,
                        &self.mos.meta_dnode,
                        plan.child_head_phys.deadlist_obj,
                        &mos_ctx,
                    )?;
                    let mut surviving = BTreeSet::new();
                    surviving.insert(empty_bpobj);
                    free_deadlist_bpobjs_if_unshared(
                        &self.dev,
                        &self.mos,
                        &mut self.allocator,
                        &dl_dn,
                        empty_bpobj,
                        &surviving,
                        &mos_ctx,
                        &mut mos_freed_dnodes,
                    )?;
                    collect_dnode_mos_free(&self.dev, &mut self.allocator, &dl_dn, &mos_ctx)?;
                    mos_freed_dnodes.insert(plan.child_head_phys.deadlist_obj);
                }
                collect_dnode_mos_free(
                    &self.dev,
                    &mut self.allocator,
                    &plan.child_head_dn,
                    &mos_ctx,
                )?;
                mos_freed_dnodes.insert(plan.child_head_obj);
                collect_dnode_mos_free(
                    &self.dev,
                    &mut self.allocator,
                    &plan.child_dir_dn,
                    &mos_ctx,
                )?;
                mos_freed_dnodes.insert(plan.child_dir_obj);

                // Remove child_name from parent's child_dir_zapobj.
                let mut pc_blk_sz = plan.parent_child_dn.data_block_size().max(512);
                while (pc_blk_sz - 64) / 64 < plan.remaining_children.len() {
                    pc_blk_sz = pc_blk_sz.checked_mul(2).ok_or(ZfsError::NoSpace)?;
                }
                let borrowed: Vec<(&str, u64)> = plan
                    .remaining_children
                    .iter()
                    .map(|(k, v)| (k.as_str(), *v))
                    .collect();
                let pc_encoded = encode_micro_zap(
                    &borrowed,
                    plan.pchild_salt,
                    pc_blk_sz,
                    plan.parent_child_dn.endian,
                )?;
                let mut pc_dn = plan.parent_child_dn;
                for bp in pc_dn.blkptrs.iter().skip(1) {
                    queue_free_bp_dvas(&mut self.allocator, bp)?;
                }
                pc_dn.dn_nlevels = 1;
                pc_dn.dn_nblkptr = 1;
                pc_dn.dn_maxblkid = 0;
                pc_dn.blkptrs.truncate(1);
                pc_dn.dn_datablkszsec = (pc_blk_sz / SPA_MINBLOCKSIZE as usize) as u16;
                mos_dirty_blocks.insert((plan.parent_child_zapobj, 0), pc_encoded);
                mos_dirty_dnodes.insert(plan.parent_child_zapobj, pc_dn);

                // Subtract child's space accounting from parent + ancestors.
                let mut cur_dir_obj = self.dsl_dir_obj;
                while cur_dir_obj != 0 {
                    let mut dir_dn = if let Some(d) = mos_dirty_dnodes.get(&cur_dir_obj) {
                        d.clone()
                    } else {
                        read_dnode(&self.dev, &self.mos.meta_dnode, cur_dir_obj, &mos_ctx)?
                    };
                    let dir_phys = DslDirPhys::parse(&dir_dn.bonus, dir_dn.endian)?;
                    let de = dir_dn.endian;
                    dir_dn.bonus[40..48].copy_from_slice(
                        &de.write_u64(
                            dir_phys
                                .used_bytes
                                .saturating_sub(plan.child_dir_phys.used_bytes),
                        ),
                    );
                    dir_dn.bonus[48..56].copy_from_slice(
                        &de.write_u64(
                            dir_phys
                                .compressed_bytes
                                .saturating_sub(plan.child_dir_phys.compressed_bytes),
                        ),
                    );
                    dir_dn.bonus[56..64].copy_from_slice(
                        &de.write_u64(
                            dir_phys
                                .uncompressed_bytes
                                .saturating_sub(plan.child_dir_phys.uncompressed_bytes),
                        ),
                    );
                    if dir_dn.bonus.len() >= 128 {
                        let old_child = de.read_u64(dir_dn.bonus[120..128].try_into().unwrap());
                        dir_dn.bonus[120..128].copy_from_slice(
                            &de.write_u64(old_child.saturating_sub(plan.child_dir_phys.used_bytes)),
                        );
                    }
                    mos_dirty_dnodes.insert(cur_dir_obj, dir_dn);
                    cur_dir_obj = dir_phys.parent_obj;
                }

                rollback_out = Some((plan.child_dir_obj, 0, freed_count));
            }
            CommitAction::DestroySnapshot { .. } => {
                let mut plan = destroy_snap_plan
                    .take()
                    .expect("DestroySnapshot preflight must succeed before Phase 2");
                let freed_count = plan.free_bps.len();
                let freed_asize: u64 = plan.free_bps.iter().map(bp_asize_total).sum();
                for bp in &plan.free_bps {
                    queue_free_bp_dvas(&mut self.allocator, bp)?;
                }

                let empty_bpobj = get_or_create_empty_bpobj(
                    &mut mos_dirty_dnodes,
                    &mut mos_dirty_blocks,
                    &mut mos_allocated_objs,
                )?;

                // Decrement feature refcounts recorded on snapshot dnode block 0 (if any).
                if let Some(bp0) = plan.target_snap_dn.blkptrs.first()
                    && !bp0.is_hole()
                    && let Ok(zblk) = read_block_with_accel(&self.dev, bp0, &mos_ctx, &self.accel)
                    && zblk.data.len() >= 64
                    && plan
                        .target_snap_dn
                        .endian
                        .read_u64(zblk.data[0..8].try_into().unwrap())
                        == ZBT_MICRO
                    && let Ok(entries) = parse_micro_zap(&zblk.data, plan.target_snap_dn.endian)
                {
                    let mut feature_deltas: BTreeMap<String, i64> = BTreeMap::new();
                    for ent in entries {
                        if ent.name != "com.datto:ivset_guid" {
                            *feature_deltas.entry(ent.name).or_insert(0) -= 1;
                        }
                    }
                    adjust_mos_feature_refcounts(
                        &self.dev,
                        &self.mos,
                        &mut mos_dirty_dnodes,
                        &mut mos_dirty_blocks,
                        &mos_ctx,
                        &feature_deltas,
                    )?;
                }

                collect_dnode_mos_free(
                    &self.dev,
                    &mut self.allocator,
                    &plan.target_snap_dn,
                    &mos_ctx,
                )?;
                mos_freed_dnodes.insert(plan.target_snap_obj);
                if plan.target_snap_phys.props_obj != 0 {
                    let p_dn = read_dnode(
                        &self.dev,
                        &self.mos.meta_dnode,
                        plan.target_snap_phys.props_obj,
                        &mos_ctx,
                    )?;
                    collect_dnode_mos_free(&self.dev, &mut self.allocator, &p_dn, &mos_ctx)?;
                    mos_freed_dnodes.insert(plan.target_snap_phys.props_obj);
                }
                if plan.target_snap_phys.next_clones_obj != 0 {
                    let nc_dn = read_dnode(
                        &self.dev,
                        &self.mos.meta_dnode,
                        plan.target_snap_phys.next_clones_obj,
                        &mos_ctx,
                    )?;
                    collect_dnode_mos_free(&self.dev, &mut self.allocator, &nc_dn, &mos_ctx)?;
                    mos_freed_dnodes.insert(plan.target_snap_phys.next_clones_obj);
                }
                if plan.target_snap_phys.userrefs_obj != 0 {
                    let ur_dn = read_dnode(
                        &self.dev,
                        &self.mos.meta_dnode,
                        plan.target_snap_phys.userrefs_obj,
                        &mos_ctx,
                    )?;
                    collect_dnode_mos_free(&self.dev, &mut self.allocator, &ur_dn, &mos_ctx)?;
                    mos_freed_dnodes.insert(plan.target_snap_phys.userrefs_obj);
                }
                if plan.target_snap_phys.deadlist_obj != 0 {
                    let dl_dn = read_dnode(
                        &self.dev,
                        &self.mos.meta_dnode,
                        plan.target_snap_phys.deadlist_obj,
                        &mos_ctx,
                    )?;
                    free_deadlist_bpobjs_if_unshared(
                        &self.dev,
                        &self.mos,
                        &mut self.allocator,
                        &dl_dn,
                        empty_bpobj,
                        &plan.surviving_dl_bpobjs,
                        &mos_ctx,
                        &mut mos_freed_dnodes,
                    )?;
                    collect_dnode_mos_free(&self.dev, &mut self.allocator, &dl_dn, &mos_ctx)?;
                    mos_freed_dnodes.insert(plan.target_snap_phys.deadlist_obj);
                }

                // Relink successor -> target.prev_snap_obj
                let new_next_obj = if let Some((succ_obj, ref mut succ_dn, _)) = plan.successor {
                    let se = succ_dn.endian;
                    succ_dn.bonus[8..16]
                        .copy_from_slice(&se.write_u64(plan.target_snap_phys.prev_snap_obj));
                    succ_dn.bonus[16..24]
                        .copy_from_slice(&se.write_u64(plan.target_snap_phys.prev_snap_txg));
                    mos_dirty_dnodes.insert(succ_obj, succ_dn.clone());
                    succ_obj
                } else {
                    let he = ds_mos_dn.endian;
                    let new_uniq = self
                        .dsl_dataset
                        .unique_bytes
                        .saturating_add(plan.newly_unique_head_asize);
                    ds_mos_dn.bonus[8..16]
                        .copy_from_slice(&he.write_u64(plan.target_snap_phys.prev_snap_obj));
                    ds_mos_dn.bonus[16..24]
                        .copy_from_slice(&he.write_u64(plan.target_snap_phys.prev_snap_txg));
                    ds_mos_dn.bonus[96..104].copy_from_slice(&he.write_u64(new_uniq));
                    mos_dirty_dnodes.insert(self.dataset_obj, ds_mos_dn);
                    self.dsl_dataset.prev_snap_obj = plan.target_snap_phys.prev_snap_obj;
                    self.dsl_dataset.prev_snap_txg = plan.target_snap_phys.prev_snap_txg;
                    self.dsl_dataset.unique_bytes = new_uniq;
                    self.dataset_obj
                };

                // Relink predecessor -> new_next_obj
                if plan.target_snap_phys.prev_snap_obj != 0 {
                    let mut prev_dn = read_dnode(
                        &self.dev,
                        &self.mos.meta_dnode,
                        plan.target_snap_phys.prev_snap_obj,
                        &mos_ctx,
                    )?;
                    let prev_phys = DslDatasetPhys::parse(&prev_dn.bonus, prev_dn.endian)?;
                    let pe = prev_dn.endian;
                    if prev_phys.dir_obj == self.dsl_dir_obj {
                        prev_dn.bonus[24..32].copy_from_slice(&pe.write_u64(new_next_obj));
                        mos_dirty_dnodes.insert(plan.target_snap_phys.prev_snap_obj, prev_dn);
                    } else if prev_phys.next_clones_obj != 0 {
                        let nc_dn = read_dnode(
                            &self.dev,
                            &self.mos.meta_dnode,
                            prev_phys.next_clones_obj,
                            &mos_ctx,
                        )?;
                        let nc_blk = read_dnode_block(&self.dev, &nc_dn, 0, &mos_ctx)?;
                        let nc_salt = nc_dn.endian.read_u64(nc_blk[8..16].try_into().unwrap());
                        let nc_parsed = parse_micro_zap(&nc_blk, nc_dn.endian)?;
                        let old_hex = format!("{:x}", plan.target_snap_obj);
                        let new_hex = format!("{new_next_obj:x}");
                        let mut nc_pairs: Vec<(String, u64)> = Vec::new();
                        let mut replaced = false;
                        for ent in nc_parsed {
                            let v = ent.as_u64()?;
                            if ent.name == old_hex && v == plan.target_snap_obj {
                                nc_pairs.push((new_hex.clone(), new_next_obj));
                                replaced = true;
                            } else {
                                nc_pairs.push((ent.name, v));
                            }
                        }
                        if replaced {
                            let borrowed: Vec<(&str, u64)> =
                                nc_pairs.iter().map(|(k, v)| (k.as_str(), *v)).collect();
                            let encoded = encode_micro_zap(
                                &borrowed,
                                nc_salt,
                                nc_dn.data_block_size().max(512),
                                nc_dn.endian,
                            )?;
                            mos_dirty_blocks.insert((prev_phys.next_clones_obj, 0), encoded);
                        }
                    }
                }

                // Remove snapshot from snapnames_zapobj.
                let mut sz_blk_sz = plan.snap_zap_dn.data_block_size().max(512);
                while (sz_blk_sz - 64) / 64 < plan.remaining_snaps.len() {
                    sz_blk_sz = sz_blk_sz.checked_mul(2).ok_or(ZfsError::NoSpace)?;
                }
                let borrowed: Vec<(&str, u64)> = plan
                    .remaining_snaps
                    .iter()
                    .map(|(k, v)| (k.as_str(), *v))
                    .collect();
                let sz_encoded =
                    encode_micro_zap(&borrowed, plan.zap_salt, sz_blk_sz, plan.snap_zap_dn.endian)?;
                let mut sz_dn = plan.snap_zap_dn;
                for bp in sz_dn.blkptrs.iter().skip(1) {
                    queue_free_bp_dvas(&mut self.allocator, bp)?;
                }
                sz_dn.dn_nlevels = 1;
                sz_dn.dn_nblkptr = 1;
                sz_dn.dn_maxblkid = 0;
                sz_dn.blkptrs.truncate(1);
                sz_dn.dn_datablkszsec = (sz_blk_sz / SPA_MINBLOCKSIZE as usize) as u16;
                mos_dirty_blocks.insert((self.dsl_dataset.snapnames_zapobj, 0), sz_encoded);
                mos_dirty_dnodes.insert(self.dsl_dataset.snapnames_zapobj, sz_dn);

                if freed_asize > 0 {
                    let mut cur_dir_obj = self.dsl_dir_obj;
                    let mut is_leaf = true;
                    while cur_dir_obj != 0 {
                        let mut dir_dn = if let Some(d) = mos_dirty_dnodes.get(&cur_dir_obj) {
                            d.clone()
                        } else {
                            read_dnode(&self.dev, &self.mos.meta_dnode, cur_dir_obj, &mos_ctx)?
                        };
                        let dir_phys = DslDirPhys::parse(&dir_dn.bonus, dir_dn.endian)?;
                        let de = dir_dn.endian;
                        dir_dn.bonus[40..48].copy_from_slice(
                            &de.write_u64(dir_phys.used_bytes.saturating_sub(freed_asize)),
                        );
                        let bd_off = if is_leaf { 112 } else { 120 };
                        if dir_dn.bonus.len() >= bd_off + 8 {
                            let old_bd =
                                de.read_u64(dir_dn.bonus[bd_off..bd_off + 8].try_into().unwrap());
                            dir_dn.bonus[bd_off..bd_off + 8]
                                .copy_from_slice(&de.write_u64(old_bd.saturating_sub(freed_asize)));
                        }
                        mos_dirty_dnodes.insert(cur_dir_obj, dir_dn);
                        cur_dir_obj = dir_phys.parent_obj;
                        is_leaf = false;
                    }
                }

                rollback_out = Some((plan.target_snap_obj, 1, freed_count));
            }
            CommitAction::RenameDataset { .. } | CommitAction::RenameSnapshot { .. } => {
                let plan = rename_plan
                    .take()
                    .expect("Rename preflight must succeed before Phase 2");
                let is_snap = usize::from(matches!(action, CommitAction::RenameSnapshot { .. }));
                let mut zap_blk_sz = plan.zap_dn.data_block_size().max(512);
                while (zap_blk_sz - 64) / 64 < plan.renamed_entries.len() {
                    zap_blk_sz = zap_blk_sz.checked_mul(2).ok_or(ZfsError::NoSpace)?;
                }
                let borrowed: Vec<(&str, u64)> = plan
                    .renamed_entries
                    .iter()
                    .map(|(k, v)| (k.as_str(), *v))
                    .collect();
                let zap_encoded =
                    encode_micro_zap(&borrowed, plan.zap_salt, zap_blk_sz, plan.zap_dn.endian)?;
                let mut zap_dn = plan.zap_dn;
                for bp in zap_dn.blkptrs.iter().skip(1) {
                    queue_free_bp_dvas(&mut self.allocator, bp)?;
                }
                zap_dn.dn_nlevels = 1;
                zap_dn.dn_nblkptr = 1;
                zap_dn.dn_maxblkid = 0;
                zap_dn.blkptrs.truncate(1);
                zap_dn.dn_datablkszsec = (zap_blk_sz / SPA_MINBLOCKSIZE as usize) as u16;
                mos_dirty_blocks.insert((plan.zap_obj, 0), zap_encoded);
                mos_dirty_dnodes.insert(plan.zap_obj, zap_dn);
                rollback_out = Some((plan.target_obj, is_snap, 0));
            }
            CommitAction::PromoteClone => {
                let mut plan = promote_plan
                    .take()
                    .expect("PromoteClone preflight must succeed before Phase 2");
                let clone_head_obj = self.dataset_obj;
                let clone_dir_obj = self.dsl_dir_obj;
                let origin_head_obj = plan.origin_head_obj;
                let origin_dir_obj = plan.origin_dir_obj;
                let snap_obj = plan.snap_obj;

                // 1. Move origin snapshot ownership from origin_dir -> clone_dir and swap next_snap.
                let se = plan.snap_dn.endian;
                plan.snap_dn.bonus[0..8].copy_from_slice(&se.write_u64(clone_dir_obj));
                plan.snap_dn.bonus[24..32].copy_from_slice(&se.write_u64(clone_head_obj));
                mos_dirty_dnodes.insert(snap_obj, plan.snap_dn);

                // 2. Replace clone_head -> origin_head in origin snapshot's next_clones_obj.
                let clone_hex = format!("{clone_head_obj:x}");
                let origin_hex = format!("{origin_head_obj:x}");
                let mut new_nc: Vec<(String, u64)> = plan
                    .nc_entries
                    .into_iter()
                    .filter(|(_, v)| *v != clone_head_obj)
                    .collect();
                new_nc.push((origin_hex.clone(), origin_head_obj));
                write_micro_zap_single_block(
                    &mut self.allocator,
                    &mut mos_dirty_dnodes,
                    &mut mos_dirty_blocks,
                    plan.snap_phys.next_clones_obj,
                    plan.nc_dn,
                    plan.nc_salt,
                    &new_nc,
                )?;

                // 3. Swap dd_origin_obj on clone_dir and origin_dir.
                let ce = plan.clone_dir_dn.endian;
                if plan.clone_dir_dn.bonus.len() < 152 {
                    plan.clone_dir_dn.bonus.resize(256, 0);
                }
                plan.clone_dir_dn.bonus[24..32]
                    .copy_from_slice(&ce.write_u64(plan.origin_dir_phys.origin_obj));
                let oe = plan.origin_dir_dn.endian;
                if plan.origin_dir_dn.bonus.len() < 152 {
                    plan.origin_dir_dn.bonus.resize(256, 0);
                }
                plan.origin_dir_dn.bonus[24..32].copy_from_slice(&oe.write_u64(snap_obj));

                // 4. Update dd_clones on origin_dir (remove clone_head) and clone_dir (add origin_head).
                if let Some((orig_cl_obj, orig_cl)) = plan.orig_dd_clones {
                    let updated: Vec<(String, u64)> = orig_cl
                        .entries
                        .into_iter()
                        .filter(|(k, v)| *k != clone_hex && *v != clone_head_obj)
                        .collect();
                    write_micro_zap_single_block(
                        &mut self.allocator,
                        &mut mos_dirty_dnodes,
                        &mut mos_dirty_blocks,
                        orig_cl_obj,
                        orig_cl.dn,
                        orig_cl.salt,
                        &updated,
                    )?;
                }
                if let Some((cl_cl_obj, mut cl_cl)) = plan.clone_dd_clones {
                    if !cl_cl.entries.iter().any(|(_, v)| *v == origin_head_obj) {
                        cl_cl.entries.push((origin_hex.clone(), origin_head_obj));
                    }
                    write_micro_zap_single_block(
                        &mut self.allocator,
                        &mut mos_dirty_dnodes,
                        &mut mos_dirty_blocks,
                        cl_cl_obj,
                        cl_cl.dn,
                        cl_cl.salt,
                        &cl_cl.entries,
                    )?;
                } else {
                    let obj = alloc_mos_obj(&mos_dirty_dnodes, &mut mos_allocated_objs)?;
                    let dc_blk = encode_micro_zap(
                        &[(origin_hex.as_str(), origin_head_obj)],
                        0x5a46_5336_0001 ^ obj,
                        512,
                        self.mos_endian,
                    )?;
                    mos_dirty_blocks.insert((obj, 0), dc_blk);
                    mos_dirty_dnodes.insert(
                        obj,
                        DnodePhys {
                            dn_type: DMU_OT_DSL_CLONES,
                            dn_indblkshift: 17,
                            dn_nlevels: 1,
                            dn_nblkptr: 1,
                            dn_bonustype: 0,
                            dn_checksum: 0,
                            dn_compress: 0,
                            dn_flags: DNODE_FLAG_USED_BYTES,
                            dn_datablkszsec: 1,
                            dn_bonuslen: 0,
                            dn_extra_slots: 0,
                            dn_maxblkid: 0,
                            dn_used: 0,
                            blkptrs: vec![Blkptr::zero(); 1],
                            bonus: Vec::new(),
                            spill_bp: None,
                            endian: self.mos_endian,
                        },
                    );
                    plan.clone_dir_dn.bonus[144..152].copy_from_slice(&ce.write_u64(obj));
                }

                // 5. Move snapshot name entry from origin_head.snapnames_zapobj -> clone_head.snapnames_zapobj.
                write_micro_zap_single_block(
                    &mut self.allocator,
                    &mut mos_dirty_dnodes,
                    &mut mos_dirty_blocks,
                    plan.origin_head_phys.snapnames_zapobj,
                    plan.orig_snap_zap_dn,
                    plan.orig_snap_salt,
                    &[],
                )?;
                let mut new_clone_snaps = plan.clone_snap_entries;
                new_clone_snaps.push((plan.snap_name, snap_obj));
                write_micro_zap_single_block(
                    &mut self.allocator,
                    &mut mos_dirty_dnodes,
                    &mut mos_dirty_blocks,
                    self.dsl_dataset.snapnames_zapobj,
                    plan.clone_snap_zap_dn,
                    plan.clone_snap_salt,
                    &new_clone_snaps,
                )?;

                // 6. Transfer DD_USED_SNAP breakdown and net ancestor deltas without overwriting
                //    `origin_dir_dn` / `clone_dir_dn` when one is an ancestor of the other.
                let used_snap = oe.read_u64(plan.origin_dir_dn.bonus[112..120].try_into().unwrap());
                mos_dirty_dnodes.insert(origin_dir_obj, plan.origin_dir_dn);
                mos_dirty_dnodes.insert(clone_dir_obj, plan.clone_dir_dn);
                if used_snap > 0 {
                    let s = i128::from(used_snap);
                    let mut deltas: BTreeMap<u64, (i128, i128, i128)> = BTreeMap::new();
                    let add_d = |m: &mut BTreeMap<u64, (i128, i128, i128)>,
                                 obj: u64,
                                 b: i128,
                                 sn: i128,
                                 ch: i128| {
                        let e = m.entry(obj).or_insert((0, 0, 0));
                        e.0 += b;
                        e.1 += sn;
                        e.2 += ch;
                    };
                    add_d(&mut deltas, origin_dir_obj, -s, -s, 0);
                    add_d(&mut deltas, clone_dir_obj, s, s, 0);
                    let mut anc = plan.origin_dir_phys.parent_obj;
                    while anc != 0 {
                        add_d(&mut deltas, anc, -s, 0, -s);
                        let adn = if let Some(d) = mos_dirty_dnodes.get(&anc) {
                            d.clone()
                        } else {
                            read_dnode(&self.dev, &self.mos.meta_dnode, anc, &mos_ctx)?
                        };
                        anc = DslDirPhys::parse(&adn.bonus, adn.endian)?.parent_obj;
                    }
                    let mut anc = DslDirPhys::parse(
                        &mos_dirty_dnodes[&clone_dir_obj].bonus,
                        mos_dirty_dnodes[&clone_dir_obj].endian,
                    )?
                    .parent_obj;
                    while anc != 0 {
                        add_d(&mut deltas, anc, s, 0, s);
                        let adn = if let Some(d) = mos_dirty_dnodes.get(&anc) {
                            d.clone()
                        } else {
                            read_dnode(&self.dev, &self.mos.meta_dnode, anc, &mos_ctx)?
                        };
                        anc = DslDirPhys::parse(&adn.bonus, adn.endian)?.parent_obj;
                    }
                    for (obj, (db, dsn, dch)) in deltas {
                        if db == 0 && dsn == 0 && dch == 0 {
                            continue;
                        }
                        let mut dn = if let Some(d) = mos_dirty_dnodes.remove(&obj) {
                            d
                        } else {
                            read_dnode(&self.dev, &self.mos.meta_dnode, obj, &mos_ctx)?
                        };
                        let de = dn.endian;
                        let apply = |old: u64, delta: i128| -> u64 {
                            if delta >= 0 {
                                old.saturating_add(delta as u64)
                            } else {
                                old.saturating_sub((-delta) as u64)
                            }
                        };
                        let old_b = de.read_u64(dn.bonus[40..48].try_into().unwrap());
                        dn.bonus[40..48].copy_from_slice(&de.write_u64(apply(old_b, db)));
                        if dn.bonus.len() >= 128 {
                            let old_sn = de.read_u64(dn.bonus[112..120].try_into().unwrap());
                            dn.bonus[112..120].copy_from_slice(&de.write_u64(apply(old_sn, dsn)));
                            let old_ch = de.read_u64(dn.bonus[120..128].try_into().unwrap());
                            dn.bonus[120..128].copy_from_slice(&de.write_u64(apply(old_ch, dch)));
                        }
                        mos_dirty_dnodes.insert(obj, dn);
                    }
                }
                clone_out = Some((snap_obj, origin_dir_obj, clone_dir_obj));
            }
            CommitAction::HoldSnapshot { .. } | CommitAction::ReleaseSnapshot { .. } => {
                let mut plan = hold_plan
                    .take()
                    .expect("Hold/Release preflight must succeed before Phase 2");
                let ts = self.probe.active_uberblock.uberblock.timestamp + 1;
                let (ur_obj, hold_count) = match plan.existing_ur {
                    Some((obj, mut ur)) => {
                        if plan.is_hold {
                            ur.entries.push((plan.tag, ts));
                        } else {
                            ur.entries.retain(|(k, _)| *k != plan.tag);
                        }
                        let count = ur.entries.len();
                        write_micro_zap_single_block(
                            &mut self.allocator,
                            &mut mos_dirty_dnodes,
                            &mut mos_dirty_blocks,
                            obj,
                            ur.dn,
                            ur.salt,
                            &ur.entries,
                        )?;
                        (obj, count)
                    }
                    None => {
                        // Only `is_hold == true` reaches here (preflight rejects missing tag on release).
                        let obj = alloc_mos_obj(&mos_dirty_dnodes, &mut mos_allocated_objs)?;
                        let blk = encode_micro_zap(
                            &[(plan.tag.as_str(), ts)],
                            0x5a46_5337_0001 ^ obj,
                            512,
                            self.mos_endian,
                        )?;
                        mos_dirty_blocks.insert((obj, 0), blk);
                        mos_dirty_dnodes.insert(
                            obj,
                            DnodePhys {
                                dn_type: DMU_OT_USERREFS,
                                dn_indblkshift: 17,
                                dn_nlevels: 1,
                                dn_nblkptr: 1,
                                dn_bonustype: 0,
                                dn_checksum: 0,
                                dn_compress: 0,
                                dn_flags: DNODE_FLAG_USED_BYTES,
                                dn_datablkszsec: 1,
                                dn_bonuslen: 0,
                                dn_extra_slots: 0,
                                dn_maxblkid: 0,
                                dn_used: 0,
                                blkptrs: vec![Blkptr::zero(); 1],
                                bonus: Vec::new(),
                                spill_bp: None,
                                endian: self.mos_endian,
                            },
                        );
                        if plan.snap_dn.bonus.len() < 280 {
                            plan.snap_dn.bonus.resize(320, 0);
                            plan.snap_dn.dn_bonuslen = plan.snap_dn.dn_bonuslen.max(320);
                        }
                        let se = plan.snap_dn.endian;
                        plan.snap_dn.bonus[272..280].copy_from_slice(&se.write_u64(obj));
                        mos_dirty_dnodes.insert(plan.snap_obj, plan.snap_dn);
                        (obj, 1)
                    }
                };
                rollback_out = Some((plan.snap_obj, hold_count, ur_obj as usize));
            }
            CommitAction::CreateBookmark { .. } | CommitAction::DestroyBookmark { .. } => {
                let mut plan = bookmark_plan
                    .take()
                    .expect("Bookmark preflight must succeed before Phase 2");
                let bm_obj = match plan.existing_bm_obj {
                    Some(obj) if obj != 0 => obj,
                    _ => {
                        let obj = alloc_mos_obj(&mos_dirty_dnodes, &mut mos_allocated_objs)?;
                        let mut ds_entries: Vec<(String, u64)> = Vec::new();
                        let mut ds_salt = 0x5a46_5337_0002 ^ self.dataset_obj;
                        if plan.ds_dn.dn_type == DMU_OTN_ZAP_METADATA
                            && plan.ds_dn.blkptrs.first().is_some_and(|bp| !bp.is_hole())
                        {
                            let old_state = read_micro_zap_state(
                                &self.dev,
                                &self.mos,
                                self.dataset_obj,
                                &mos_ctx,
                            )?;
                            ds_salt = old_state.salt;
                            ds_entries = old_state.entries;
                        }
                        ds_entries.retain(|(k, _)| k != DS_FIELD_BOOKMARK_NAMES);
                        ds_entries.push((String::from(DS_FIELD_BOOKMARK_NAMES), obj));
                        plan.ds_dn.dn_type = DMU_OTN_ZAP_METADATA;
                        write_micro_zap_single_block(
                            &mut self.allocator,
                            &mut mos_dirty_dnodes,
                            &mut mos_dirty_blocks,
                            self.dataset_obj,
                            plan.ds_dn,
                            ds_salt,
                            &ds_entries,
                        )?;
                        obj
                    }
                };
                let bm_count = plan.entries.len();
                let words_vec: Vec<Vec<u64>> =
                    plan.entries.iter().map(|(_, p)| p.to_u64_vec()).collect();
                let fat_entries: Vec<(&str, FatZapValue<'_>)> = plan
                    .entries
                    .iter()
                    .zip(words_vec.iter())
                    .map(|((name, _), words)| (name.as_str(), ZfsBookmarkPhys::as_zap_value(words)))
                    .collect();
                let (hdr_blk, leaf_blk) = encode_fat_zap(
                    &fat_entries,
                    0x5a46_5337_0003 ^ bm_obj,
                    16384,
                    self.mos_endian,
                )?;
                mos_dirty_blocks.insert((bm_obj, 0), hdr_blk);
                mos_dirty_blocks.insert((bm_obj, 1), leaf_blk);
                let bm_dn = if plan.existing_bm_obj.is_some_and(|o| o != 0) {
                    read_dnode(&self.dev, &self.mos.meta_dnode, bm_obj, &mos_ctx)?
                } else {
                    DnodePhys {
                        dn_type: DMU_OTN_ZAP_METADATA,
                        dn_indblkshift: 17,
                        dn_nlevels: 1,
                        dn_nblkptr: 2,
                        dn_bonustype: 0,
                        dn_checksum: 0,
                        dn_compress: 0,
                        dn_flags: DNODE_FLAG_USED_BYTES,
                        dn_datablkszsec: 32,
                        dn_bonuslen: 0,
                        dn_extra_slots: 0,
                        dn_maxblkid: 1,
                        dn_used: 0,
                        blkptrs: vec![Blkptr::zero(); 2],
                        bonus: Vec::new(),
                        spill_bp: None,
                        endian: self.mos_endian,
                    }
                };
                mos_dirty_dnodes.insert(bm_obj, bm_dn);
                rollback_out = Some((bm_obj, bm_count, 0));
            }
            CommitAction::Rollback { .. } => {
                let mut rb = rollback_plan
                    .take()
                    .expect("Rollback preflight must succeed before Phase 2");
                let destroyed_count = rb.newer_snaps.len();
                let freed_count = rb.free_bps.len();

                let empty_bpobj = get_or_create_empty_bpobj(
                    &mut mos_dirty_dnodes,
                    &mut mos_dirty_blocks,
                    &mut mos_allocated_objs,
                )?;

                // Clean or initialize head's deadlist_obj (without touching user DVAs inside it).
                let head_dl_obj = if self.dsl_dataset.deadlist_obj != 0 {
                    let mut dl_dn = read_dnode(
                        &self.dev,
                        &self.mos.meta_dnode,
                        self.dsl_dataset.deadlist_obj,
                        &mos_ctx,
                    )?;
                    free_deadlist_bpobjs_if_unshared(
                        &self.dev,
                        &self.mos,
                        &mut self.allocator,
                        &dl_dn,
                        empty_bpobj,
                        &rb.surviving_dl_bpobjs,
                        &mos_ctx,
                        &mut mos_freed_dnodes,
                    )?;
                    // Free any overflow ZAP leaf blocks if deadlist was previously multi-block
                    for bp in dl_dn.blkptrs.iter().skip(1) {
                        queue_free_bp_dvas(&mut self.allocator, bp)?;
                    }
                    let dl_zap = encode_micro_zap(
                        &[("0", empty_bpobj)],
                        0x5a46_5335_dead_0001u64 ^ self.dsl_dataset.deadlist_obj ^ txg,
                        512,
                        self.mos_endian,
                    )?;
                    dl_dn.dn_type = DMU_OT_DEADLIST;
                    dl_dn.dn_nlevels = 1;
                    dl_dn.dn_nblkptr = 1;
                    dl_dn.dn_datablkszsec = 1;
                    dl_dn.dn_maxblkid = 0;
                    dl_dn.blkptrs.truncate(1);
                    if dl_dn.blkptrs.is_empty() {
                        dl_dn.blkptrs.push(Blkptr::zero());
                    }
                    if !dl_dn.bonus.is_empty() {
                        dl_dn.bonus.fill(0);
                    }
                    mos_dirty_blocks.insert((self.dsl_dataset.deadlist_obj, 0), dl_zap);
                    mos_dirty_dnodes.insert(self.dsl_dataset.deadlist_obj, dl_dn);
                    self.dsl_dataset.deadlist_obj
                } else {
                    let new_dl_obj = alloc_mos_obj(&mos_dirty_dnodes, &mut mos_allocated_objs)?;
                    let dl_zap = encode_micro_zap(
                        &[("0", empty_bpobj)],
                        0x5a46_5335_dead_0001u64 ^ new_dl_obj,
                        512,
                        self.mos_endian,
                    )?;
                    let new_dl_dn = DnodePhys {
                        dn_type: DMU_OT_DEADLIST,
                        dn_indblkshift: 17,
                        dn_nlevels: 1,
                        dn_nblkptr: 1,
                        dn_bonustype: DMU_OT_DEADLIST_HDR,
                        dn_checksum: 0,
                        dn_compress: 0,
                        dn_flags: DNODE_FLAG_USED_BYTES,
                        dn_datablkszsec: 1,
                        dn_bonuslen: 320,
                        dn_extra_slots: 0,
                        dn_maxblkid: 0,
                        dn_used: 0,
                        blkptrs: vec![Blkptr::zero(); 1],
                        bonus: vec![0u8; 320],
                        spill_bp: None,
                        endian: self.mos_endian,
                    };
                    mos_dirty_blocks.insert((new_dl_obj, 0), dl_zap);
                    mos_dirty_dnodes.insert(new_dl_obj, new_dl_dn);
                    new_dl_obj
                };

                // Destroy newer intermediate snapshots (MOS metadata + snapnames_zapobj entries).
                if !rb.newer_snaps.is_empty() {
                    let mut feature_deltas: BTreeMap<String, i64> = BTreeMap::new();
                    let mut destroyed_objs: BTreeSet<u64> = BTreeSet::new();
                    for (ns_obj, ns_dn, ns_phys) in &rb.newer_snaps {
                        destroyed_objs.insert(*ns_obj);
                        if let Some(bp0) = ns_dn.blkptrs.first()
                            && !bp0.is_hole()
                            && let Ok(zblk) =
                                read_block_with_accel(&self.dev, bp0, &mos_ctx, &self.accel)
                            && zblk.data.len() >= 64
                            && ns_dn.endian.read_u64(zblk.data[0..8].try_into().unwrap())
                                == ZBT_MICRO
                            && let Ok(entries) = parse_micro_zap(&zblk.data, ns_dn.endian)
                        {
                            for ent in entries {
                                if ent.name != "com.datto:ivset_guid" {
                                    *feature_deltas.entry(ent.name).or_insert(0) -= 1;
                                }
                            }
                        }
                        collect_dnode_mos_free(&self.dev, &mut self.allocator, ns_dn, &mos_ctx)?;
                        mos_freed_dnodes.insert(*ns_obj);

                        if ns_phys.props_obj != 0 {
                            let props_dn = read_dnode(
                                &self.dev,
                                &self.mos.meta_dnode,
                                ns_phys.props_obj,
                                &mos_ctx,
                            )?;
                            collect_dnode_mos_free(
                                &self.dev,
                                &mut self.allocator,
                                &props_dn,
                                &mos_ctx,
                            )?;
                            mos_freed_dnodes.insert(ns_phys.props_obj);
                        }
                        if ns_phys.next_clones_obj != 0 {
                            let nc_dn = read_dnode(
                                &self.dev,
                                &self.mos.meta_dnode,
                                ns_phys.next_clones_obj,
                                &mos_ctx,
                            )?;
                            collect_dnode_mos_free(
                                &self.dev,
                                &mut self.allocator,
                                &nc_dn,
                                &mos_ctx,
                            )?;
                            mos_freed_dnodes.insert(ns_phys.next_clones_obj);
                        }
                        if ns_phys.deadlist_obj != 0 {
                            let dl_dn = read_dnode(
                                &self.dev,
                                &self.mos.meta_dnode,
                                ns_phys.deadlist_obj,
                                &mos_ctx,
                            )?;
                            free_deadlist_bpobjs_if_unshared(
                                &self.dev,
                                &self.mos,
                                &mut self.allocator,
                                &dl_dn,
                                empty_bpobj,
                                &rb.surviving_dl_bpobjs,
                                &mos_ctx,
                                &mut mos_freed_dnodes,
                            )?;
                            collect_dnode_mos_free(
                                &self.dev,
                                &mut self.allocator,
                                &dl_dn,
                                &mos_ctx,
                            )?;
                            mos_freed_dnodes.insert(ns_phys.deadlist_obj);
                        }
                    }

                    // Remove destroyed snapshots from snapnames_zapobj.
                    let mut snap_zap_dn = read_dnode(
                        &self.dev,
                        &self.mos.meta_dnode,
                        self.dsl_dataset.snapnames_zapobj,
                        &mos_ctx,
                    )?;
                    let snap_zap_blk = read_dnode_block(&self.dev, &snap_zap_dn, 0, &mos_ctx)?;
                    let zap_salt = if snap_zap_blk.len() >= 16 {
                        snap_zap_dn
                            .endian
                            .read_u64(snap_zap_blk[8..16].try_into().unwrap())
                    } else {
                        0x5a46_5335_0007 ^ txg
                    };
                    let remaining: Vec<(String, u64)> = rb
                        .name_by_obj
                        .iter()
                        .filter(|(obj, _)| !destroyed_objs.contains(obj))
                        .map(|(&obj, name)| (name.clone(), obj))
                        .collect();
                    let mut sz_blk_sz = snap_zap_dn.data_block_size().max(512);
                    while (sz_blk_sz - 64) / 64 < remaining.len() {
                        sz_blk_sz = sz_blk_sz.checked_mul(2).ok_or(ZfsError::NoSpace)?;
                    }
                    let borrowed: Vec<(&str, u64)> =
                        remaining.iter().map(|(k, v)| (k.as_str(), *v)).collect();
                    let encoded =
                        encode_micro_zap(&borrowed, zap_salt, sz_blk_sz, snap_zap_dn.endian)?;
                    for bp in snap_zap_dn.blkptrs.iter().skip(1) {
                        queue_free_bp_dvas(&mut self.allocator, bp)?;
                    }
                    snap_zap_dn.dn_nlevels = 1;
                    snap_zap_dn.dn_nblkptr = 1;
                    snap_zap_dn.dn_maxblkid = 0;
                    snap_zap_dn.blkptrs.truncate(1);
                    snap_zap_dn.dn_datablkszsec = (sz_blk_sz / SPA_MINBLOCKSIZE as usize) as u16;
                    mos_dirty_blocks.insert((self.dsl_dataset.snapnames_zapobj, 0), encoded);
                    mos_dirty_dnodes.insert(self.dsl_dataset.snapnames_zapobj, snap_zap_dn);
                    adjust_mos_feature_refcounts(
                        &self.dev,
                        &self.mos,
                        &mut mos_dirty_dnodes,
                        &mut mos_dirty_blocks,
                        &mos_ctx,
                        &feature_deltas,
                    )?;
                }

                // Relink target snapshot next_snap_obj -> head dataset_obj.
                let te = rb.target_snap_dn.endian;
                if rb.target_snap_phys.next_snap_obj != self.dataset_obj {
                    rb.target_snap_dn.bonus[24..32]
                        .copy_from_slice(&te.write_u64(self.dataset_obj));
                    mos_dirty_dnodes.insert(rb.target_snap_obj, rb.target_snap_dn.clone());
                }

                // Restore head dsl_dataset_phys_t to target snapshot's state.
                let he = ds_mos_dn.endian;
                ds_mos_dn.bonus[8..16].copy_from_slice(&he.write_u64(rb.target_snap_obj));
                ds_mos_dn.bonus[16..24]
                    .copy_from_slice(&he.write_u64(rb.target_snap_phys.creation_txg));
                ds_mos_dn.bonus[24..32].copy_from_slice(&he.write_u64(0));
                ds_mos_dn.bonus[64..72].copy_from_slice(&he.write_u64(head_dl_obj));
                ds_mos_dn.bonus[72..80]
                    .copy_from_slice(&he.write_u64(rb.target_snap_phys.referenced_bytes));
                ds_mos_dn.bonus[80..88]
                    .copy_from_slice(&he.write_u64(rb.target_snap_phys.compressed_bytes));
                ds_mos_dn.bonus[88..96]
                    .copy_from_slice(&he.write_u64(rb.target_snap_phys.uncompressed_bytes));
                ds_mos_dn.bonus[96..104].copy_from_slice(&he.write_u64(0)); // unique = 0
                ds_mos_dn.bonus[128..128 + BLKPTR_SIZE]
                    .copy_from_slice(&rb.target_snap_phys.bp.to_bytes(he));
                mos_dirty_dnodes.insert(self.dataset_obj, ds_mos_dn);

                // Walk up dsl_dir ancestor chain decrementing freed post-snapshot bytes.
                let mut cur_dir_obj = self.dsl_dir_obj;
                let mut is_leaf_dir = true;
                while cur_dir_obj != 0 {
                    let mut dir_dn =
                        read_dnode(&self.dev, &self.mos.meta_dnode, cur_dir_obj, &mos_ctx)?;
                    let dir_phys = DslDirPhys::parse(&dir_dn.bonus, dir_dn.endian)?;
                    let de = dir_dn.endian;
                    let u = dir_phys.used_bytes.saturating_sub(ds_delta.asize_freed);
                    let c = dir_phys
                        .compressed_bytes
                        .saturating_sub(ds_delta.psize_freed);
                    let unc = dir_phys
                        .uncompressed_bytes
                        .saturating_sub(ds_delta.lsize_freed);
                    dir_dn.bonus[40..48].copy_from_slice(&de.write_u64(u));
                    dir_dn.bonus[48..56].copy_from_slice(&de.write_u64(c));
                    dir_dn.bonus[56..64].copy_from_slice(&de.write_u64(unc));
                    if is_leaf_dir {
                        if dir_dn.bonus.len() >= 112 {
                            let old_head_bd =
                                de.read_u64(dir_dn.bonus[104..112].try_into().unwrap());
                            dir_dn.bonus[104..112].copy_from_slice(
                                &de.write_u64(old_head_bd.saturating_sub(rb.head_freed_asize)),
                            );
                        }
                        if dir_dn.bonus.len() >= 120 {
                            let old_snap_bd =
                                de.read_u64(dir_dn.bonus[112..120].try_into().unwrap());
                            dir_dn.bonus[112..120].copy_from_slice(
                                &de.write_u64(old_snap_bd.saturating_sub(rb.snap_freed_asize)),
                            );
                        }
                    } else if dir_dn.bonus.len() >= 128 {
                        let old_child_bd = de.read_u64(dir_dn.bonus[120..128].try_into().unwrap());
                        dir_dn.bonus[120..128].copy_from_slice(
                            &de.write_u64(old_child_bd.saturating_sub(ds_delta.asize_freed)),
                        );
                    }
                    mos_dirty_dnodes.insert(cur_dir_obj, dir_dn);
                    cur_dir_obj = dir_phys.parent_obj;
                    is_leaf_dir = false;
                }

                rollback_out = Some((rb.target_snap_obj, destroyed_count, freed_count));
                let rb_obj = rb.target_snap_obj;
                let rb_phys = rb.target_snap_phys;
                rb.newer_snaps.clear();
                rollback_plan = Some(RollbackPreflight {
                    target_snap_obj: rb_obj,
                    target_snap_dn: rb.target_snap_dn,
                    target_snap_phys: DslDatasetPhys {
                        deadlist_obj: head_dl_obj,
                        ..rb_phys
                    },
                    ..rb
                });
            }
            CommitAction::ChangeKey {
                new_wkey,
                new_keyformat,
                new_pbkdf2_salt,
                new_pbkdf2_iters,
                new_wrap_iv,
                dck_obj,
            } => {
                let key = self
                    .crypt_key
                    .as_ref()
                    .ok_or(ZfsError::MissingEncryptionKey)?;
                let mut dck_dn = read_dnode(&self.dev, &self.mos.meta_dnode, *dck_obj, &mos_ctx)?;
                let blk_sz = dck_dn.data_block_size().max(16384);
                let wrapped = key.wrap_with_accel(new_wkey, *new_wrap_iv, &self.accel)?;
                let (dck_hdr, dck_leaf) = encode_dsl_crypto_key_zap(
                    &wrapped,
                    self.dsl_dir_obj,
                    *new_keyformat,
                    new_pbkdf2_salt.unwrap_or(0),
                    new_pbkdf2_iters.unwrap_or(0),
                    mix64(*dck_obj ^ txg ^ self.key_epoch),
                    blk_sz,
                    self.mos_endian,
                )?;
                if dck_dn.blkptrs.len() < 2 {
                    dck_dn.blkptrs.resize(3, Blkptr::zero());
                    dck_dn.dn_nblkptr = 3;
                }
                dck_dn.dn_datablkszsec = (blk_sz / SPA_MINBLOCKSIZE as usize) as u16;
                dck_dn.dn_maxblkid = dck_dn.dn_maxblkid.max(1);
                mos_dirty_dnodes.insert(*dck_obj, dck_dn);
                mos_dirty_blocks.insert((*dck_obj, 0), dck_hdr);
                mos_dirty_blocks.insert((*dck_obj, 1), dck_leaf);
            }
            CommitAction::SetProp {
                prop_name,
                prop_value,
            } => {
                let dd_dn =
                    read_dnode(&self.dev, &self.mos.meta_dnode, self.dsl_dir_obj, &mos_ctx)?;
                let dd_phys = DslDirPhys::parse(&dd_dn.bonus, dd_dn.endian)?;
                if dd_phys.props_zapobj == 0 {
                    return Err(ZfsError::InvalidDmuObject("dataset has no props ZAP"));
                }
                let props_obj = dd_phys.props_zapobj;
                let mut props_dn =
                    read_dnode(&self.dev, &self.mos.meta_dnode, props_obj, &mos_ctx)?;
                let blk0 = read_dnode_block(&self.dev, &props_dn, 0, &mos_ctx)?;
                let zbt = props_dn.endian.read_u64(blk0[0..8].try_into().unwrap());
                let (was_fat, salt) = if zbt == ZBT_MICRO {
                    (
                        false,
                        props_dn.endian.read_u64(blk0[8..16].try_into().unwrap()),
                    )
                } else if zbt == ZBT_HEADER && blk0.len() >= 88 {
                    (
                        true,
                        props_dn.endian.read_u64(blk0[80..88].try_into().unwrap()),
                    )
                } else {
                    return Err(ZfsError::InvalidDmuObject("unknown props ZAP block type"));
                };
                let mut entries: Vec<(String, Vec<u8>, u8)> =
                    read_zap_entries(&self.dev, &props_dn, &mos_ctx)?
                        .into_iter()
                        .filter(|e| {
                            e.name != *prop_name
                                && e.name != alloc::format!("{prop_name}$inherit")
                                && e.name != alloc::format!("{prop_name}$iuv")
                        })
                        .map(|e| (e.name, e.raw_value, e.int_size))
                        .collect();
                match prop_value {
                    DatasetPropValue::U64(v) => {
                        entries.push((prop_name.clone(), v.to_be_bytes().to_vec(), 8));
                    }
                    DatasetPropValue::Str(_) => {
                        let bytes = prop_value.as_nul_bytes().unwrap_or_default();
                        entries.push((prop_name.clone(), bytes, 1));
                    }
                }
                encode_props_zap_into_dirty(
                    props_obj,
                    &mut props_dn,
                    &entries,
                    was_fat,
                    salt,
                    &mut mos_dirty_dnodes,
                    &mut mos_dirty_blocks,
                )?;
            }
            CommitAction::InheritProp {
                prop_name,
                received,
            } => {
                let dd_dn =
                    read_dnode(&self.dev, &self.mos.meta_dnode, self.dsl_dir_obj, &mos_ctx)?;
                let dd_phys = DslDirPhys::parse(&dd_dn.bonus, dd_dn.endian)?;
                if dd_phys.props_zapobj == 0 {
                    return Err(ZfsError::InvalidDmuObject("dataset has no props ZAP"));
                }
                let props_obj = dd_phys.props_zapobj;
                let mut props_dn =
                    read_dnode(&self.dev, &self.mos.meta_dnode, props_obj, &mos_ctx)?;
                let blk0 = read_dnode_block(&self.dev, &props_dn, 0, &mos_ctx)?;
                let zbt = props_dn.endian.read_u64(blk0[0..8].try_into().unwrap());
                let (was_fat, salt) = if zbt == ZBT_MICRO {
                    (
                        false,
                        props_dn.endian.read_u64(blk0[8..16].try_into().unwrap()),
                    )
                } else if zbt == ZBT_HEADER && blk0.len() >= 88 {
                    (
                        true,
                        props_dn.endian.read_u64(blk0[80..88].try_into().unwrap()),
                    )
                } else {
                    return Err(ZfsError::InvalidDmuObject("unknown props ZAP block type"));
                };
                let inherit_key = alloc::format!("{prop_name}$inherit");
                let iuv_key = alloc::format!("{prop_name}$iuv");
                let recvd_key = alloc::format!("{prop_name}$recvd");
                let raw_entries = read_zap_entries(&self.dev, &props_dn, &mos_ctx)?;
                let has_recvd = raw_entries.iter().any(|e| e.name == recvd_key);
                let mut entries: Vec<(String, Vec<u8>, u8)> = raw_entries
                    .into_iter()
                    .filter(|e| e.name != *prop_name && e.name != iuv_key && e.name != inherit_key)
                    .map(|e| (e.name, e.raw_value, e.int_size))
                    .collect();
                if !*received && has_recvd {
                    entries.push((inherit_key, 0u64.to_be_bytes().to_vec(), 8));
                }
                encode_props_zap_into_dirty(
                    props_obj,
                    &mut props_dn,
                    &entries,
                    was_fat,
                    salt,
                    &mut mos_dirty_dnodes,
                    &mut mos_dirty_blocks,
                )?;
            }
            CommitAction::SetPoolProp {
                prop_name,
                prop_value,
            } => {
                let dir_dn = read_dnode(
                    &self.dev,
                    &self.mos.meta_dnode,
                    DMU_POOL_DIRECTORY_OBJECT,
                    &mos_ctx,
                )?;
                let props_obj = zap_lookup(&self.dev, &dir_dn, "pool_props", &mos_ctx)?.as_u64()?;
                if props_obj == 0 {
                    return Err(ZfsError::InvalidDmuObject("pool has no pool_props ZAP"));
                }
                let mut props_dn =
                    read_dnode(&self.dev, &self.mos.meta_dnode, props_obj, &mos_ctx)?;
                let blk0 = read_dnode_block(&self.dev, &props_dn, 0, &mos_ctx)?;
                let (was_fat, salt) = read_zap_kind_and_salt(&blk0, props_dn.endian)?;
                let mut entries: Vec<(String, Vec<u8>, u8)> =
                    read_zap_entries(&self.dev, &props_dn, &mos_ctx)?
                        .into_iter()
                        .filter(|e| e.name != *prop_name)
                        .map(|e| (e.name, e.raw_value, e.int_size))
                        .collect();
                if let Some(val) = prop_value {
                    match val {
                        DatasetPropValue::U64(v) => {
                            entries.push((prop_name.clone(), v.to_be_bytes().to_vec(), 8));
                        }
                        DatasetPropValue::Str(_) => {
                            let bytes = val.as_nul_bytes().unwrap_or_default();
                            entries.push((prop_name.clone(), bytes, 1));
                        }
                    }
                }
                encode_props_zap_into_dirty(
                    props_obj,
                    &mut props_dn,
                    &entries,
                    was_fat,
                    salt,
                    &mut mos_dirty_dnodes,
                    &mut mos_dirty_blocks,
                )?;
            }
            CommitAction::CreateSnapshot { snap_name } => {
                let snap_zap_dn = read_dnode(
                    &self.dev,
                    &self.mos.meta_dnode,
                    self.dsl_dataset.snapnames_zapobj,
                    &mos_ctx,
                )?;
                let mut snap_zap_blk = read_dnode_block(&self.dev, &snap_zap_dn, 0, &mos_ctx)?;
                let zbt = snap_zap_dn
                    .endian
                    .read_u64(snap_zap_blk[0..8].try_into().unwrap());
                if zbt != ZBT_MICRO {
                    return Err(ZfsError::InvalidDmuObject("snapshot ZAP must be microZAP"));
                }
                let zap_salt = snap_zap_dn
                    .endian
                    .read_u64(snap_zap_blk[8..16].try_into().unwrap());
                let parsed = parse_micro_zap(&snap_zap_blk, snap_zap_dn.endian)?;
                let mut snap_entries: Vec<(String, u64)> = Vec::with_capacity(parsed.len() + 1);
                for ent in parsed {
                    if ent.name == *snap_name {
                        return Err(ZfsError::AlreadyExists);
                    }
                    let val = ent.as_u64()?;
                    snap_entries.push((ent.name, val));
                }

                let snap_obj = alloc_mos_obj(&mos_dirty_dnodes, &mut mos_allocated_objs)?;
                let new_deadlist_obj = alloc_mos_obj(&mos_dirty_dnodes, &mut mos_allocated_objs)?;
                let empty_bpobj = get_or_create_empty_bpobj(
                    &mut mos_dirty_dnodes,
                    &mut mos_dirty_blocks,
                    &mut mos_allocated_objs,
                )?;

                // Build new empty deadlist for head
                let dl_zap = encode_micro_zap(
                    &[("0", empty_bpobj)],
                    0x5a46_5335_dead_0001u64 ^ new_deadlist_obj,
                    512,
                    self.mos_endian,
                )?;
                let new_dl_dn = DnodePhys {
                    dn_type: DMU_OT_DEADLIST,
                    dn_indblkshift: 17,
                    dn_nlevels: 1,
                    dn_nblkptr: 1,
                    dn_bonustype: DMU_OT_DEADLIST_HDR,
                    dn_checksum: 0,
                    dn_compress: 0,
                    dn_flags: DNODE_FLAG_USED_BYTES,
                    dn_datablkszsec: 1,
                    dn_bonuslen: 320,
                    dn_extra_slots: 0,
                    dn_maxblkid: 0,
                    dn_used: 0,
                    blkptrs: vec![Blkptr::zero(); 1],
                    bonus: vec![0u8; 320],
                    spill_bp: None,
                    endian: self.mos_endian,
                };
                mos_dirty_blocks.insert((new_deadlist_obj, 0), dl_zap);
                mos_dirty_dnodes.insert(new_deadlist_obj, new_dl_dn);

                // Clone head dataset dnode for snapshot dnode & clone any dataset ZAP metadata block
                let mut snap_dn = ds_mos_dn.clone();
                let ts = self.probe.active_uberblock.uberblock.timestamp + 1;
                let snap_fsid = self.dsl_dataset.fsid_guid ^ 0x534e_4150_0000_0000 ^ txg ^ snap_obj;
                let snap_guid = self.dsl_dataset.guid.rotate_left(13)
                    ^ 0x9e37_79b9_7f4a_7c15
                    ^ snap_obj
                    ^ (txg << 32);
                if let Some(bp0) = ds_mos_dn.blkptrs.first()
                    && !bp0.is_hole()
                {
                    let mut zblk =
                        read_block_with_accel(&self.dev, bp0, &mos_ctx, &self.accel)?.data;
                    let mut feature_deltas: BTreeMap<String, i64> = BTreeMap::new();
                    if zblk.len() >= 64
                        && snap_dn.endian.read_u64(zblk[0..8].try_into().unwrap()) == ZBT_MICRO
                    {
                        let zsalt = snap_dn.endian.read_u64(zblk[8..16].try_into().unwrap());
                        let parsed = parse_micro_zap(&zblk, snap_dn.endian)?;
                        for ent in &parsed {
                            if ent.name != "com.datto:ivset_guid" {
                                *feature_deltas.entry(ent.name.clone()).or_insert(0) += 1;
                            }
                        }
                        if self.crypt_key.is_some() {
                            let mut zpairs: Vec<(String, u64)> = parsed
                                .into_iter()
                                .map(|e| Ok((e.name.clone(), e.as_u64()?)))
                                .collect::<Result<Vec<_>, ZfsError>>()?;
                            if !zpairs.iter().any(|(k, _)| k == "com.datto:ivset_guid") {
                                let ivset_guid = (mix64(snap_guid ^ txg) & ((1u64 << 56) - 1)) | 1;
                                zpairs.push((String::from("com.datto:ivset_guid"), ivset_guid));
                                let mut zsz = zblk.len().max(512);
                                while (zsz - 64) / 64 < zpairs.len() {
                                    zsz = zsz.checked_mul(2).ok_or(ZfsError::NoSpace)?;
                                }
                                let borrowed: Vec<(&str, u64)> =
                                    zpairs.iter().map(|(k, v)| (k.as_str(), *v)).collect();
                                zblk = encode_micro_zap(&borrowed, zsalt, zsz, snap_dn.endian)?;
                                snap_dn.dn_datablkszsec = (zsz / SPA_MINBLOCKSIZE as usize) as u16;
                            }
                        }
                    }
                    adjust_mos_feature_refcounts(
                        &self.dev,
                        &self.mos,
                        &mut mos_dirty_dnodes,
                        &mut mos_dirty_blocks,
                        &mos_ctx,
                        &feature_deltas,
                    )?;
                    snap_dn.dn_used = 0;
                    snap_dn.blkptrs = vec![Blkptr::zero(); 1];
                    snap_dn.dn_nblkptr = 1;
                    mos_dirty_blocks.insert((snap_obj, 0), zblk);
                } else {
                    snap_dn.dn_used = 0;
                    snap_dn.blkptrs = vec![Blkptr::zero(); 1];
                    snap_dn.dn_nblkptr = 1;
                }
                let se = snap_dn.endian;
                if snap_dn.bonus.len() < 272 {
                    snap_dn.bonus.resize(320, 0);
                }
                let old_prev_snap_obj = self.dsl_dataset.prev_snap_obj;
                let old_prev_snap_txg = self.dsl_dataset.prev_snap_txg;
                let old_head_deadlist_obj = self.dsl_dataset.deadlist_obj;

                snap_dn.bonus[0..8].copy_from_slice(&se.write_u64(self.dsl_dir_obj));
                snap_dn.bonus[8..16].copy_from_slice(&se.write_u64(old_prev_snap_obj));
                snap_dn.bonus[16..24].copy_from_slice(&se.write_u64(old_prev_snap_txg));
                snap_dn.bonus[24..32].copy_from_slice(&se.write_u64(self.dataset_obj));
                snap_dn.bonus[32..40].copy_from_slice(&se.write_u64(0)); // ds_snapnames_zapobj = 0
                snap_dn.bonus[40..48].copy_from_slice(&se.write_u64(1)); // ds_num_children = 1 (head)
                snap_dn.bonus[48..56].copy_from_slice(&se.write_u64(ts));
                snap_dn.bonus[56..64].copy_from_slice(&se.write_u64(txg));
                snap_dn.bonus[64..72].copy_from_slice(&se.write_u64(old_head_deadlist_obj));
                snap_dn.bonus[72..80].copy_from_slice(&se.write_u64(new_ref));
                snap_dn.bonus[80..88].copy_from_slice(&se.write_u64(new_comp));
                snap_dn.bonus[88..96].copy_from_slice(&se.write_u64(new_uncomp));
                snap_dn.bonus[96..104].copy_from_slice(&se.write_u64(0)); // ds_unique_bytes = 0
                snap_dn.bonus[104..112].copy_from_slice(&se.write_u64(snap_fsid));
                snap_dn.bonus[112..120].copy_from_slice(&se.write_u64(snap_guid));
                snap_dn.bonus[120..128].copy_from_slice(&se.write_u64(self.dsl_dataset.flags));
                snap_dn.bonus[128..128 + BLKPTR_SIZE].copy_from_slice(&new_ds_bp.to_bytes(se));
                snap_dn.bonus[256..264].copy_from_slice(&se.write_u64(0));
                snap_dn.bonus[264..272].copy_from_slice(&se.write_u64(0));
                mos_dirty_dnodes.insert(snap_obj, snap_dn);

                // Relink previous snapshot or origin's next_clones_obj
                if old_prev_snap_obj != 0 {
                    let mut prev_dn =
                        read_dnode(&self.dev, &self.mos.meta_dnode, old_prev_snap_obj, &mos_ctx)?;
                    let prev_phys = DslDatasetPhys::parse(&prev_dn.bonus, prev_dn.endian)?;
                    let pe = prev_dn.endian;
                    if prev_phys.dir_obj == self.dsl_dir_obj {
                        prev_dn.bonus[24..32].copy_from_slice(&pe.write_u64(snap_obj));
                        mos_dirty_dnodes.insert(old_prev_snap_obj, prev_dn);
                    } else if prev_phys.next_clones_obj != 0 {
                        let nc_dn = read_dnode(
                            &self.dev,
                            &self.mos.meta_dnode,
                            prev_phys.next_clones_obj,
                            &mos_ctx,
                        )?;
                        let nc_blk = read_dnode_block(&self.dev, &nc_dn, 0, &mos_ctx)?;
                        let nc_salt = nc_dn.endian.read_u64(nc_blk[8..16].try_into().unwrap());
                        let nc_parsed = parse_micro_zap(&nc_blk, nc_dn.endian)?;
                        let head_hex = format!("{:x}", self.dataset_obj);
                        let snap_hex = format!("{snap_obj:x}");
                        let mut nc_pairs: Vec<(String, u64)> = Vec::new();
                        let mut replaced = false;
                        for ent in nc_parsed {
                            let v = ent.as_u64()?;
                            if ent.name == head_hex && v == self.dataset_obj {
                                nc_pairs.push((snap_hex.clone(), snap_obj));
                                replaced = true;
                            } else {
                                nc_pairs.push((ent.name, v));
                            }
                        }
                        if replaced {
                            let borrowed: Vec<(&str, u64)> =
                                nc_pairs.iter().map(|(k, v)| (k.as_str(), *v)).collect();
                            let encoded = encode_micro_zap(
                                &borrowed,
                                nc_salt,
                                nc_dn.data_block_size().max(512),
                                nc_dn.endian,
                            )?;
                            mos_dirty_blocks.insert((prev_phys.next_clones_obj, 0), encoded);
                        }
                    }
                }

                // Update head dataset bonus + in-memory mirror
                let he = ds_mos_dn.endian;
                ds_mos_dn.bonus[8..16].copy_from_slice(&he.write_u64(snap_obj));
                ds_mos_dn.bonus[16..24].copy_from_slice(&he.write_u64(txg));
                ds_mos_dn.bonus[64..72].copy_from_slice(&he.write_u64(new_deadlist_obj));
                ds_mos_dn.bonus[96..104].copy_from_slice(&he.write_u64(0)); // unique = 0
                mos_dirty_dnodes.insert(self.dataset_obj, ds_mos_dn);

                self.dsl_dataset.prev_snap_obj = snap_obj;
                self.dsl_dataset.prev_snap_txg = txg;
                self.dsl_dataset.deadlist_obj = new_deadlist_obj;
                self.dsl_dataset.unique_bytes = 0;

                // Update snapnames_zapobj
                snap_entries.push((snap_name.clone(), snap_obj));
                let mut sz_blk_sz = snap_zap_dn.data_block_size().max(512);
                while (sz_blk_sz - 64) / 64 < snap_entries.len() {
                    sz_blk_sz = sz_blk_sz.checked_mul(2).ok_or(ZfsError::NoSpace)?;
                }
                let borrowed: Vec<(&str, u64)> =
                    snap_entries.iter().map(|(k, v)| (k.as_str(), *v)).collect();
                snap_zap_blk =
                    encode_micro_zap(&borrowed, zap_salt, sz_blk_sz, snap_zap_dn.endian)?;
                let mut sz_dn = snap_zap_dn;
                sz_dn.dn_datablkszsec = (sz_blk_sz / SPA_MINBLOCKSIZE as usize) as u16;
                mos_dirty_blocks.insert((self.dsl_dataset.snapnames_zapobj, 0), snap_zap_blk);
                mos_dirty_dnodes.insert(self.dsl_dataset.snapnames_zapobj, sz_dn);

                snap_out = Some((snap_obj, old_head_deadlist_obj, new_deadlist_obj));
            }
            CommitAction::CreateClone {
                snap_name,
                clone_name,
            } => {
                // 1. Resolve origin snapshot in our snapnames_zapobj
                let snap_zap_dn = read_dnode(
                    &self.dev,
                    &self.mos.meta_dnode,
                    self.dsl_dataset.snapnames_zapobj,
                    &mos_ctx,
                )?;
                let snap_obj = zap_lookup(&self.dev, &snap_zap_dn, snap_name, &mos_ctx)?
                    .as_u64()
                    .map_err(|_| ZfsError::SnapshotNotFound)?;
                let mut snap_dn = read_dnode(&self.dev, &self.mos.meta_dnode, snap_obj, &mos_ctx)?;
                let snap_phys = DslDatasetPhys::parse(&snap_dn.bonus, snap_dn.endian)?;

                // 2. Verify clone_name does not exist in self.dsl_dir child_dir_zapobj
                let mut parent_dir_dn = if let Some(d) = mos_dirty_dnodes.get(&self.dsl_dir_obj) {
                    d.clone()
                } else {
                    read_dnode(&self.dev, &self.mos.meta_dnode, self.dsl_dir_obj, &mos_ctx)?
                };
                let parent_dir_phys =
                    DslDirPhys::parse(&parent_dir_dn.bonus, parent_dir_dn.endian)?;
                let parent_child_dn = read_dnode(
                    &self.dev,
                    &self.mos.meta_dnode,
                    parent_dir_phys.child_dir_zapobj,
                    &mos_ctx,
                )?;
                let pchild_blk = read_dnode_block(&self.dev, &parent_child_dn, 0, &mos_ctx)?;
                let pchild_salt = parent_child_dn
                    .endian
                    .read_u64(pchild_blk[8..16].try_into().unwrap());
                let pchild_parsed = parse_micro_zap(&pchild_blk, parent_child_dn.endian)?;
                let mut pchild_entries: Vec<(String, u64)> =
                    Vec::with_capacity(pchild_parsed.len() + 1);
                for ent in pchild_parsed {
                    if ent.name == *clone_name {
                        return Err(ZfsError::AlreadyExists);
                    }
                    let val = ent.as_u64()?;
                    pchild_entries.push((ent.name, val));
                }

                // 3. Allocate MOS objects for the clone
                let clone_dir_obj = alloc_mos_obj(&mos_dirty_dnodes, &mut mos_allocated_objs)?;
                let clone_props_obj = alloc_mos_obj(&mos_dirty_dnodes, &mut mos_allocated_objs)?;
                let clone_child_obj = alloc_mos_obj(&mos_dirty_dnodes, &mut mos_allocated_objs)?;
                let clone_head_obj = alloc_mos_obj(&mos_dirty_dnodes, &mut mos_allocated_objs)?;
                let clone_snap_obj = alloc_mos_obj(&mos_dirty_dnodes, &mut mos_allocated_objs)?;
                let clone_dl_obj = alloc_mos_obj(&mos_dirty_dnodes, &mut mos_allocated_objs)?;
                let empty_bpobj = get_or_create_empty_bpobj(
                    &mut mos_dirty_dnodes,
                    &mut mos_dirty_blocks,
                    &mut mos_allocated_objs,
                )?;

                let make_simple_zap_dn = |dn_type: u8, bonuslen: u16| DnodePhys {
                    dn_type,
                    dn_indblkshift: 17,
                    dn_nlevels: 1,
                    dn_nblkptr: 1,
                    dn_bonustype: if bonuslen > 0 { DMU_OT_DEADLIST_HDR } else { 0 },
                    dn_checksum: 0,
                    dn_compress: 0,
                    dn_flags: DNODE_FLAG_USED_BYTES,
                    dn_datablkszsec: 1,
                    dn_bonuslen: bonuslen,
                    dn_extra_slots: 0,
                    dn_maxblkid: 0,
                    dn_used: 0,
                    blkptrs: vec![Blkptr::zero(); 1],
                    bonus: vec![0u8; bonuslen as usize],
                    spill_bp: None,
                    endian: self.mos_endian,
                };

                let props_blk = encode_micro_zap(
                    &[],
                    0x5a46_5335_0001 ^ clone_props_obj,
                    512,
                    self.mos_endian,
                )?;
                mos_dirty_blocks.insert((clone_props_obj, 0), props_blk);
                mos_dirty_dnodes.insert(clone_props_obj, make_simple_zap_dn(DMU_OT_DSL_PROPS, 0));

                let child_blk = encode_micro_zap(
                    &[],
                    0x5a46_5335_0002 ^ clone_child_obj,
                    512,
                    self.mos_endian,
                )?;
                mos_dirty_blocks.insert((clone_child_obj, 0), child_blk);
                mos_dirty_dnodes.insert(
                    clone_child_obj,
                    make_simple_zap_dn(DMU_OT_DSL_DIR_CHILD_MAP, 0),
                );

                let csnap_blk =
                    encode_micro_zap(&[], 0x5a46_5335_0003 ^ clone_snap_obj, 512, self.mos_endian)?;
                mos_dirty_blocks.insert((clone_snap_obj, 0), csnap_blk);
                mos_dirty_dnodes.insert(
                    clone_snap_obj,
                    make_simple_zap_dn(DMU_OT_DSL_DATASET_SNAP_MAP, 0),
                );

                let dl_blk = encode_micro_zap(
                    &[("0", empty_bpobj)],
                    0x5a46_5335_0004 ^ clone_dl_obj,
                    512,
                    self.mos_endian,
                )?;
                mos_dirty_blocks.insert((clone_dl_obj, 0), dl_blk);
                mos_dirty_dnodes.insert(clone_dl_obj, make_simple_zap_dn(DMU_OT_DEADLIST, 320));

                // Clone head dataset dnode
                let mut chead_dn = snap_dn.clone();
                if let Some(bp0) = snap_dn.blkptrs.first()
                    && !bp0.is_hole()
                {
                    let mut zblk =
                        read_block_with_accel(&self.dev, bp0, &mos_ctx, &self.accel)?.data;
                    let mut feature_deltas: BTreeMap<String, i64> = BTreeMap::new();
                    if zblk.len() >= 64
                        && chead_dn.endian.read_u64(zblk[0..8].try_into().unwrap()) == ZBT_MICRO
                    {
                        let zsalt = chead_dn.endian.read_u64(zblk[8..16].try_into().unwrap());
                        let parsed = parse_micro_zap(&zblk, chead_dn.endian)?;
                        for ent in &parsed {
                            if ent.name != "com.datto:ivset_guid" {
                                *feature_deltas.entry(ent.name.clone()).or_insert(0) += 1;
                            }
                        }
                        if self.crypt_key.is_some() {
                            let zpairs: Vec<(String, u64)> = parsed
                                .into_iter()
                                .filter(|e| e.name != "com.datto:ivset_guid")
                                .map(|e| Ok((e.name.clone(), e.as_u64()?)))
                                .collect::<Result<Vec<_>, ZfsError>>()?;
                            let borrowed: Vec<(&str, u64)> =
                                zpairs.iter().map(|(k, v)| (k.as_str(), *v)).collect();
                            zblk = encode_micro_zap(
                                &borrowed,
                                zsalt,
                                zblk.len().max(512),
                                chead_dn.endian,
                            )?;
                        }
                    }
                    adjust_mos_feature_refcounts(
                        &self.dev,
                        &self.mos,
                        &mut mos_dirty_dnodes,
                        &mut mos_dirty_blocks,
                        &mos_ctx,
                        &feature_deltas,
                    )?;
                    mos_dirty_blocks.insert((clone_head_obj, 0), zblk);
                }
                chead_dn.dn_used = 0;
                chead_dn.blkptrs = vec![Blkptr::zero(); 1];
                chead_dn.dn_nblkptr = 1;
                if chead_dn.bonus.len() < 320 {
                    chead_dn.bonus.resize(320, 0);
                }
                let ce = chead_dn.endian;
                let ts = self.probe.active_uberblock.uberblock.timestamp + 1;
                let clone_fsid = snap_phys.fsid_guid ^ 0x434c_4f4e_0000_0000 ^ txg ^ clone_head_obj;
                let clone_guid = snap_phys.guid.rotate_left(19)
                    ^ 0x517c_c1b7_2722_0a95
                    ^ clone_head_obj
                    ^ (txg << 32);
                chead_dn.bonus[0..8].copy_from_slice(&ce.write_u64(clone_dir_obj));
                chead_dn.bonus[8..16].copy_from_slice(&ce.write_u64(snap_obj));
                chead_dn.bonus[16..24].copy_from_slice(&ce.write_u64(snap_phys.creation_txg));
                chead_dn.bonus[24..32].copy_from_slice(&ce.write_u64(0));
                chead_dn.bonus[32..40].copy_from_slice(&ce.write_u64(clone_snap_obj));
                chead_dn.bonus[40..48].copy_from_slice(&ce.write_u64(0));
                chead_dn.bonus[48..56].copy_from_slice(&ce.write_u64(ts));
                chead_dn.bonus[56..64].copy_from_slice(&ce.write_u64(txg));
                chead_dn.bonus[64..72].copy_from_slice(&ce.write_u64(clone_dl_obj));
                chead_dn.bonus[72..80].copy_from_slice(&ce.write_u64(snap_phys.referenced_bytes));
                chead_dn.bonus[80..88].copy_from_slice(&ce.write_u64(snap_phys.compressed_bytes));
                chead_dn.bonus[88..96].copy_from_slice(&ce.write_u64(snap_phys.uncompressed_bytes));
                chead_dn.bonus[96..104].copy_from_slice(&ce.write_u64(0)); // unique = 0
                chead_dn.bonus[104..112].copy_from_slice(&ce.write_u64(clone_fsid));
                chead_dn.bonus[112..120].copy_from_slice(&ce.write_u64(clone_guid));
                chead_dn.bonus[120..128].copy_from_slice(&ce.write_u64(snap_phys.flags));
                chead_dn.bonus[128..128 + BLKPTR_SIZE].copy_from_slice(&snap_phys.bp.to_bytes(ce));
                chead_dn.bonus[256..264].copy_from_slice(&ce.write_u64(0));
                chead_dn.bonus[264..272].copy_from_slice(&ce.write_u64(0));
                mos_dirty_dnodes.insert(clone_head_obj, chead_dn);

                // If cloning an encrypted dataset, create & wrap a DSL_CRYPTO_KEY FatZAP for the clone
                // and point `clone_dir_obj`'s ZAP at `com.datto:crypto_key_obj`.
                let clone_is_encrypted = self.crypt_key.is_some();
                if let (Some(key), Some(wkey)) = (&self.crypt_key, &self.wrapping_key) {
                    let clone_dck_obj = alloc_mos_obj(&mos_dirty_dnodes, &mut mos_allocated_objs)?;
                    // Derive a globally unique 96-bit wrapping IV across sessions & sibling
                    // datasets sharing `wkey` (per-session `iv_gen` counter resets to 1, which is
                    // only safe for data blocks that also pass an HKDF `salt`).
                    let (wrap_salt, wrap_iv_seed) = self.iv_gen.next_salt_and_iv()?;
                    let salt_u64 = u64::from_le_bytes(wrap_salt);
                    let seed_lo = u64::from_le_bytes(wrap_iv_seed[0..8].try_into().unwrap());
                    let seed_hi =
                        u64::from(u32::from_le_bytes(wrap_iv_seed[8..12].try_into().unwrap()));
                    let lo = mix64(
                        salt_u64 ^ seed_lo ^ clone_dck_obj.rotate_left(13) ^ txg.rotate_left(29),
                    );
                    let hi =
                        mix64(clone_guid ^ self.dsl_dataset.guid.rotate_left(19) ^ seed_hi ^ lo);
                    let mut wrap_iv = [0u8; 12];
                    wrap_iv[0..8].copy_from_slice(&(lo | 1).to_le_bytes());
                    wrap_iv[8..12].copy_from_slice(&(hi as u32).to_le_bytes());
                    let wrapped = key.wrap_with_accel(wkey, wrap_iv, &self.accel)?;
                    let (dck_hdr, dck_leaf) = encode_dsl_crypto_key_zap(
                        &wrapped,
                        self.crypto_root_ddobj,
                        self.crypto_keyformat,
                        self.crypto_pbkdf2_salt.unwrap_or(0),
                        self.crypto_pbkdf2_iters.unwrap_or(0),
                        mix64(clone_dck_obj ^ txg),
                        16384,
                        self.mos_endian,
                    )?;
                    let dck_dn = DnodePhys {
                        dn_type: DMU_OTN_ZAP_METADATA,
                        dn_indblkshift: 17,
                        dn_nlevels: 1,
                        dn_nblkptr: 3,
                        dn_bonustype: 0,
                        dn_checksum: 0,
                        dn_compress: 0,
                        dn_flags: DNODE_FLAG_USED_BYTES,
                        dn_datablkszsec: 32, // 16 KiB
                        dn_bonuslen: 0,
                        dn_extra_slots: 0,
                        dn_maxblkid: 1,
                        dn_used: 0,
                        blkptrs: vec![Blkptr::zero(); 3],
                        bonus: Vec::new(),
                        spill_bp: None,
                        endian: self.mos_endian,
                    };
                    mos_dirty_dnodes.insert(clone_dck_obj, dck_dn);
                    mos_dirty_blocks.insert((clone_dck_obj, 0), dck_hdr);
                    mos_dirty_blocks.insert((clone_dck_obj, 1), dck_leaf);

                    let cdir_zap = encode_micro_zap(
                        &[("com.datto:crypto_key_obj", clone_dck_obj)],
                        0x5a46_5335_0007 ^ clone_dir_obj,
                        512,
                        self.mos_endian,
                    )?;
                    mos_dirty_blocks.insert((clone_dir_obj, 0), cdir_zap);
                }

                // Clone DSL directory dnode
                let mut cdir_bonus = vec![0u8; 256];
                cdir_bonus[0..8].copy_from_slice(&self.mos_endian.write_u64(ts));
                cdir_bonus[8..16].copy_from_slice(&self.mos_endian.write_u64(clone_head_obj));
                cdir_bonus[16..24].copy_from_slice(&self.mos_endian.write_u64(self.dsl_dir_obj));
                cdir_bonus[24..32].copy_from_slice(&self.mos_endian.write_u64(snap_obj));
                cdir_bonus[32..40].copy_from_slice(&self.mos_endian.write_u64(clone_child_obj));
                cdir_bonus[80..88].copy_from_slice(&self.mos_endian.write_u64(clone_props_obj));
                cdir_bonus[96..104].copy_from_slice(&self.mos_endian.write_u64(1)); // DD_FLAG_USED_BREAKDOWN
                let cdir_dn = DnodePhys {
                    dn_type: if clone_is_encrypted {
                        DMU_OTN_ZAP_METADATA
                    } else {
                        DMU_OT_DSL_DIR
                    },
                    dn_indblkshift: 17,
                    dn_nlevels: 1,
                    dn_nblkptr: 1,
                    dn_bonustype: DMU_OT_DSL_DIR,
                    dn_checksum: 0,
                    dn_compress: 0,
                    dn_flags: if clone_is_encrypted {
                        DNODE_FLAG_USED_BYTES
                    } else {
                        0
                    },
                    dn_datablkszsec: 1,
                    dn_bonuslen: 256,
                    dn_extra_slots: 0,
                    dn_maxblkid: 0,
                    dn_used: 0,
                    blkptrs: vec![Blkptr::zero(); 1],
                    bonus: cdir_bonus,
                    spill_bp: None,
                    endian: self.mos_endian,
                };
                mos_dirty_dnodes.insert(clone_dir_obj, cdir_dn);

                // Update origin snapshot ds_num_children and ds_next_clones_obj (hex key = clone_head_obj)
                let clone_hex = format!("{clone_head_obj:x}");
                let sne = snap_dn.endian;
                snap_dn.bonus[40..48].copy_from_slice(&sne.write_u64(snap_phys.num_children + 1));
                let nc_obj = if snap_phys.next_clones_obj != 0 {
                    let obj = snap_phys.next_clones_obj;
                    let nc_dn = read_dnode(&self.dev, &self.mos.meta_dnode, obj, &mos_ctx)?;
                    let nc_blk = read_dnode_block(&self.dev, &nc_dn, 0, &mos_ctx)?;
                    let nc_salt = nc_dn.endian.read_u64(nc_blk[8..16].try_into().unwrap());
                    let mut nc_pairs: Vec<(String, u64)> = parse_micro_zap(&nc_blk, nc_dn.endian)?
                        .into_iter()
                        .map(|e| {
                            let val = e.as_u64()?;
                            Ok((e.name, val))
                        })
                        .collect::<Result<Vec<_>, ZfsError>>()?;
                    nc_pairs.push((clone_hex.clone(), clone_head_obj));
                    let borrowed: Vec<(&str, u64)> =
                        nc_pairs.iter().map(|(k, v)| (k.as_str(), *v)).collect();
                    let encoded = encode_micro_zap(
                        &borrowed,
                        nc_salt,
                        nc_dn.data_block_size().max(512),
                        nc_dn.endian,
                    )?;
                    mos_dirty_blocks.insert((obj, 0), encoded);
                    obj
                } else {
                    let obj = alloc_mos_obj(&mos_dirty_dnodes, &mut mos_allocated_objs)?;
                    let nc_blk = encode_micro_zap(
                        &[(clone_hex.as_str(), clone_head_obj)],
                        0x5a46_5335_0005 ^ obj,
                        512,
                        self.mos_endian,
                    )?;
                    mos_dirty_blocks.insert((obj, 0), nc_blk);
                    mos_dirty_dnodes.insert(obj, make_simple_zap_dn(DMU_OT_NEXT_CLONES, 0));
                    snap_dn.bonus[256..264].copy_from_slice(&sne.write_u64(obj));
                    obj
                };
                let _ = nc_obj;
                mos_dirty_dnodes.insert(snap_obj, snap_dn);

                // Update origin directory dd_clones (offset 144 in dsl_dir_phys_t)
                let pde = parent_dir_dn.endian;
                let existing_dd_clones = if parent_dir_dn.bonus.len() >= 152 {
                    pde.read_u64(parent_dir_dn.bonus[144..152].try_into().unwrap())
                } else {
                    0
                };
                if existing_dd_clones != 0 {
                    let dc_dn = read_dnode(
                        &self.dev,
                        &self.mos.meta_dnode,
                        existing_dd_clones,
                        &mos_ctx,
                    )?;
                    let dc_blk = read_dnode_block(&self.dev, &dc_dn, 0, &mos_ctx)?;
                    let dc_salt = dc_dn.endian.read_u64(dc_blk[8..16].try_into().unwrap());
                    let mut dc_pairs: Vec<(String, u64)> = parse_micro_zap(&dc_blk, dc_dn.endian)?
                        .into_iter()
                        .map(|e| {
                            let val = e.as_u64()?;
                            Ok((e.name, val))
                        })
                        .collect::<Result<Vec<_>, ZfsError>>()?;
                    dc_pairs.push((clone_hex.clone(), clone_head_obj));
                    let borrowed: Vec<(&str, u64)> =
                        dc_pairs.iter().map(|(k, v)| (k.as_str(), *v)).collect();
                    let encoded = encode_micro_zap(
                        &borrowed,
                        dc_salt,
                        dc_dn.data_block_size().max(512),
                        dc_dn.endian,
                    )?;
                    mos_dirty_blocks.insert((existing_dd_clones, 0), encoded);
                } else {
                    let obj = alloc_mos_obj(&mos_dirty_dnodes, &mut mos_allocated_objs)?;
                    let dc_blk = encode_micro_zap(
                        &[(clone_hex.as_str(), clone_head_obj)],
                        0x5a46_5335_0006 ^ obj,
                        512,
                        self.mos_endian,
                    )?;
                    mos_dirty_blocks.insert((obj, 0), dc_blk);
                    mos_dirty_dnodes.insert(obj, make_simple_zap_dn(DMU_OT_DSL_CLONES, 0));
                    if parent_dir_dn.bonus.len() >= 152 {
                        parent_dir_dn.bonus[144..152].copy_from_slice(&pde.write_u64(obj));
                        mos_dirty_dnodes.insert(self.dsl_dir_obj, parent_dir_dn);
                    }
                }

                // Register clone_dir_obj in parent's child_dir_zapobj
                pchild_entries.push((clone_name.clone(), clone_dir_obj));
                let mut pc_blk_sz = parent_child_dn.data_block_size().max(512);
                while (pc_blk_sz - 64) / 64 < pchild_entries.len() {
                    pc_blk_sz = pc_blk_sz.checked_mul(2).ok_or(ZfsError::NoSpace)?;
                }
                let borrowed: Vec<(&str, u64)> = pchild_entries
                    .iter()
                    .map(|(k, v)| (k.as_str(), *v))
                    .collect();
                let pc_encoded =
                    encode_micro_zap(&borrowed, pchild_salt, pc_blk_sz, parent_child_dn.endian)?;
                let mut pc_dn = parent_child_dn;
                pc_dn.dn_datablkszsec = (pc_blk_sz / SPA_MINBLOCKSIZE as usize) as u16;
                mos_dirty_blocks.insert((parent_dir_phys.child_dir_zapobj, 0), pc_encoded);
                mos_dirty_dnodes.insert(parent_dir_phys.child_dir_zapobj, pc_dn);

                clone_out = Some((snap_obj, clone_dir_obj, clone_head_obj));
            }
        }

        // Flush staged MOS data blocks (ZAPs, deadlists, next_clones, dd_clones) NOW in CoW
        // free space so their allocs & deferred frees are recorded BEFORE encoding space maps!
        for ((mos_obj, blkid), payload) in mos_dirty_blocks {
            let mut dn = if let Some(d) = mos_dirty_dnodes.get(&mos_obj) {
                d.clone()
            } else {
                read_dnode(&self.dev, &self.mos.meta_dnode, mos_obj, &mos_ctx)?
            };
            if dn.dn_nlevels != 1 || (blkid as usize) >= dn.blkptrs.len() {
                return Err(ZfsError::InvalidDmuObject(
                    "MOS block mutation requires level-1 dnode",
                ));
            }
            let old_bp = dn.blkptrs[blkid as usize];
            let copies = bp_copy_count(&old_bp, 3);
            let dvas = alloc_dva_array(&mut self.allocator, payload.len() as u64, copies)?;
            write_payload_to_dvas(&mut self.dev, &dvas, &payload)?;
            let new_bp = build_blkptr(
                dvas,
                &payload,
                dn.dn_type,
                0,
                self.mos_cksum_algo,
                txg,
                1,
                dn.endian,
                None,
                &self.accel,
            )?;
            let old_used = bp_asize_total(&old_bp);
            let new_used = bp_asize_total(&new_bp);
            queue_free_bp_dvas(&mut self.allocator, &old_bp)?;
            dn.blkptrs[blkid as usize] = new_bp;
            if blkid > dn.dn_maxblkid {
                dn.dn_maxblkid = blkid;
            }
            if (dn.dn_flags & DNODE_FLAG_USED_BYTES) != 0 {
                dn.dn_used = dn.dn_used.saturating_add(new_used).saturating_sub(old_used);
            } else {
                dn.dn_used = dn
                    .dn_used
                    .saturating_add(new_used >> 9)
                    .saturating_sub(old_used >> 9);
            }
            mos_dirty_dnodes.insert(mos_obj, dn);
        }

        // -------------------------------------------------------------------
        // Phase 3: Pre-allocate CoW DVAs for space maps + MOS dnodes + rootbp
        //          so 100% of TXG allocs/frees are captured in one exact pass!
        // -------------------------------------------------------------------
        // If the pool has an active OpenZFS log space map (`com.delphix:log_spacemap_zap`),
        // append all TXG allocs/frees as SM2 entries to that active log space map (chronologically
        // after all prior TXGs). Otherwise update each initialized metaslab's space map object.
        let active_log_sm = self.allocator.log_spacemap_objs.last().copied();
        let sm_targets: Vec<(Option<usize>, u64)> = if let Some(log_obj) = active_log_sm {
            vec![(None, log_obj)]
        } else {
            self.allocator
                .metaslabs
                .iter()
                .filter(|m| m.sm_object != 0)
                .map(|m| (Some(m.id), m.sm_object))
                .collect()
        };

        // Load space map dnodes & current tail blocks for all target space maps
        struct SmPlan {
            ms_id: Option<usize>,
            sm_obj: u64,
            sm_dn: DnodePhys,
            smp: SpaceMapPhys,
            tail_blkid: u64,
            tail_offset: usize,
            tail_blk: Vec<u8>,
            old_tail_bp: Blkptr,
            new_tail_dvas: [Dva; 3],
            // If space map dnode has dn_nlevels == 2, we also pre-allocate its L1 indirect block
            old_ind_bp: Option<Blkptr>,
            new_ind_dvas: Option<[Dva; 3]>,
        }

        let mut sm_plans: Vec<SmPlan> = Vec::with_capacity(sm_targets.len());
        for (ms_id, sm_obj) in sm_targets {
            let sm_dn = read_dnode(&self.dev, &self.mos.meta_dnode, sm_obj, &mos_ctx)?;
            if sm_dn.dn_nlevels > 2 {
                return Err(ZfsError::InvalidSpaceMap(
                    "space map with >2 indirect levels not supported in ZFS-M4a",
                ));
            }
            let smp = SpaceMapPhys::parse(&sm_dn.bonus, sm_dn.endian)?;
            let blk_sz = sm_dn.data_block_size();
            let tail_blkid = smp.smp_length / blk_sz as u64;
            let tail_offset = (smp.smp_length % blk_sz as u64) as usize;
            let old_tail_bp = resolve_dnode_blkptr(&self.dev, &sm_dn, tail_blkid, &mos_ctx)?;
            let tail_blk = if old_tail_bp.is_hole() {
                vec![0u8; blk_sz]
            } else {
                read_block_with_accel(&self.dev, &old_tail_bp, &mos_ctx, &self.accel)?.data
            };
            let copies = bp_copy_count(&old_tail_bp, 3);
            let new_tail_dvas = alloc_dva_array(&mut self.allocator, blk_sz as u64, copies)?;

            let (old_ind_bp, new_ind_dvas) = if sm_dn.dn_nlevels == 2 {
                let shift = (sm_dn.dn_indblkshift as u32) - 7;
                let top_idx = (tail_blkid >> shift) as usize;
                let oibp = sm_dn.blkptrs[top_idx];
                let ind_sz = 1u64 << sm_dn.dn_indblkshift;
                let icopies = bp_copy_count(&oibp, 3);
                let idvas = alloc_dva_array(&mut self.allocator, ind_sz, icopies)?;
                (Some(oibp), Some(idvas))
            } else {
                (None, None)
            };

            sm_plans.push(SmPlan {
                ms_id,
                sm_obj,
                sm_dn,
                smp,
                tail_blkid,
                tail_offset,
                tail_blk,
                old_tail_bp,
                new_tail_dvas,
                old_ind_bp,
                new_ind_dvas,
            });
        }

        // Determine every dirty MOS meta_dnode block (from dsl_dataset/dsl_dir/snapshots/clones + all sm_plans)
        let mut dirty_mos_blkids: BTreeSet<u64> = BTreeSet::new();
        for &obj in mos_dirty_dnodes.keys() {
            dirty_mos_blkids.insert(obj / mos_dnodes_per_blk);
        }
        for &obj in &mos_freed_dnodes {
            dirty_mos_blkids.insert(obj / mos_dnodes_per_blk);
        }
        for plan in &sm_plans {
            dirty_mos_blkids.insert(plan.sm_obj / mos_dnodes_per_blk);
        }

        let old_nlevels = self.mos.meta_dnode.dn_nlevels;
        if old_nlevels == 0 || old_nlevels > mos::MOS_MAX_DNODE_LEVELS {
            return Err(ZfsError::InvalidDmuObject(
                "MOS meta_dnode with >3 levels not supported",
            ));
        }
        let max_dirty_blkid = dirty_mos_blkids
            .iter()
            .copied()
            .max()
            .unwrap_or(self.mos.meta_dnode.dn_maxblkid);
        let target_max_blkid = self.mos.meta_dnode.dn_maxblkid.max(max_dirty_blkid);
        let target_nlevels = mos::required_nlevels(
            target_max_blkid,
            self.mos.meta_dnode.dn_nblkptr,
            self.mos.meta_dnode.dn_indblkshift,
        )?
        .max(old_nlevels);

        struct MosBlkPlan {
            meta_blkid: u64,
            old_bp: Blkptr,
            new_dvas: [Dva; 3],
        }
        let mut mos_blk_plans: Vec<MosBlkPlan> = Vec::with_capacity(dirty_mos_blkids.len());
        for &meta_blkid in &dirty_mos_blkids {
            let old_bp =
                resolve_dnode_blkptr(&self.dev, &self.mos.meta_dnode, meta_blkid, &mos_ctx)?;
            let copies = bp_copy_count(&old_bp, 3);
            let new_dvas = alloc_dva_array(&mut self.allocator, mos_meta_blk_sz as u64, copies)?;
            mos_blk_plans.push(MosBlkPlan {
                meta_blkid,
                old_bp,
                new_dvas,
            });
        }

        // Pre-allocate dirty indirect blocks across levels `1..target_nlevels` (handling
        // both existing levels and upward tree promotions `1->2`, `2->3`, `1->3`).
        let mut mos_ind_plans_by_lvl: BTreeMap<u8, BTreeMap<u64, (Option<Blkptr>, [Dva; 3])>> =
            BTreeMap::new();
        if target_nlevels > 1 {
            let ind_shift = mos::epb_shift(self.mos.meta_dnode.dn_indblkshift)?;
            let ind_sz = 1u64 << self.mos.meta_dnode.dn_indblkshift;
            let mut dirty_children = dirty_mos_blkids.clone();
            for lvl in 1..target_nlevels {
                let ensure_root_zero = lvl >= old_nlevels;
                let parents =
                    mos::compute_dirty_parent_indices(&dirty_children, ind_shift, ensure_root_zero);
                let mut lvl_map: BTreeMap<u64, (Option<Blkptr>, [Dva; 3])> = BTreeMap::new();
                for &parent_idx in &parents {
                    let old_disk_bp = if lvl < old_nlevels {
                        let bp = mos::resolve_indirect_bp_at_level(
                            &self.dev,
                            &self.mos.meta_dnode,
                            lvl,
                            parent_idx,
                            &mos_ctx,
                        )?;
                        Some(bp)
                    } else {
                        None
                    };
                    let copies = old_disk_bp.as_ref().map_or(3, |bp| bp_copy_count(bp, 3));
                    let new_dvas = alloc_dva_array(&mut self.allocator, ind_sz, copies)?;
                    lvl_map.insert(parent_idx, (old_disk_bp, new_dvas));
                }
                dirty_children = parents;
                mos_ind_plans_by_lvl.insert(lvl, lvl_map);
            }
        }

        // Pre-allocate new MOS objset_phys_t (rootbp)
        let old_rootbp = self.probe.active_uberblock.uberblock.rootbp;
        let root_copies = bp_copy_count(&old_rootbp, 3);
        let new_root_dvas =
            alloc_dva_array(&mut self.allocator, self.mos_raw.len() as u64, root_copies)?;

        // Queue ALL old MOS/space-map/rootbp frees NOW before encoding space maps!
        for plan in &sm_plans {
            queue_free_bp_dvas(&mut self.allocator, &plan.old_tail_bp)?;
            if let Some(oibp) = &plan.old_ind_bp {
                queue_free_bp_dvas(&mut self.allocator, oibp)?;
            }
        }
        for mplan in &mos_blk_plans {
            queue_free_bp_dvas(&mut self.allocator, &mplan.old_bp)?;
        }
        for lvl_map in mos_ind_plans_by_lvl.values() {
            for (old_ibp_opt, _) in lvl_map.values() {
                if let Some(old_ibp) = old_ibp_opt {
                    queue_free_bp_dvas(&mut self.allocator, old_ibp)?;
                }
            }
        }
        queue_free_bp_dvas(&mut self.allocator, &old_rootbp)?;

        // -------------------------------------------------------------------
        // Phase 4: Serialize space maps, write to pre-allocated DVAs, then
        //          write MOS dnode blocks, MOS indirects, and new rootbp!
        // -------------------------------------------------------------------
        for mut plan in sm_plans {
            let endian = plan.sm_dn.endian;
            let (appended, net_delta) = if let Some(ms_id) = plan.ms_id {
                self.allocator
                    .encode_pending_for_metaslab(ms_id, txg, endian)?
            } else {
                self.allocator
                    .encode_pending_for_log_spacemap(txg, endian)?
            };
            let add_bytes = appended.len();
            if plan.tail_offset + add_bytes > plan.tail_blk.len() {
                return Err(ZfsError::InvalidSpaceMap(
                    "space map tail block overflow in single-block sync",
                ));
            }
            plan.tail_blk[plan.tail_offset..plan.tail_offset + add_bytes]
                .copy_from_slice(&appended);

            write_payload_to_dvas(&mut self.dev, &plan.new_tail_dvas, &plan.tail_blk)?;
            let new_tail_bp = build_blkptr(
                plan.new_tail_dvas,
                &plan.tail_blk,
                plan.sm_dn.dn_type,
                0,
                self.mos_cksum_algo,
                txg,
                1,
                endian,
                None,
                &self.accel,
            )?;

            let mut used_added = bp_asize_total(&new_tail_bp);
            let mut used_freed = bp_asize_total(&plan.old_tail_bp);

            if plan.sm_dn.dn_nlevels == 1 {
                plan.sm_dn.blkptrs[plan.tail_blkid as usize] = new_tail_bp;
            } else {
                let shift = (plan.sm_dn.dn_indblkshift as u32) - 7;
                let epb_mask = (1u64 << shift) - 1;
                let top_idx = (plan.tail_blkid >> shift) as usize;
                let slot_idx = (plan.tail_blkid & epb_mask) as usize;
                let old_ibp = plan.old_ind_bp.unwrap();
                let new_idvas = plan.new_ind_dvas.unwrap();
                let ind_sz = 1usize << plan.sm_dn.dn_indblkshift;
                let mut ind_bytes = if old_ibp.is_hole() {
                    vec![0u8; ind_sz]
                } else {
                    read_block_with_accel(&self.dev, &old_ibp, &mos_ctx, &self.accel)?.data
                };
                ind_bytes[slot_idx * BLKPTR_SIZE..(slot_idx + 1) * BLKPTR_SIZE]
                    .copy_from_slice(&new_tail_bp.to_bytes(endian));
                let mut fill_sum = 0u64;
                for chunk in ind_bytes.as_chunks::<BLKPTR_SIZE>().0 {
                    let cbp = Blkptr::from_bytes(chunk, endian);
                    if !cbp.is_hole() {
                        fill_sum += cbp.fill;
                    }
                }
                write_payload_to_dvas(&mut self.dev, &new_idvas, &ind_bytes)?;
                let new_ibp = build_blkptr(
                    new_idvas,
                    &ind_bytes,
                    plan.sm_dn.dn_type,
                    1,
                    self.mos_cksum_algo,
                    txg,
                    fill_sum,
                    endian,
                    None,
                    &self.accel,
                )?;
                used_added += bp_asize_total(&new_ibp);
                used_freed += bp_asize_total(&old_ibp);
                plan.sm_dn.blkptrs[top_idx] = new_ibp;
            }

            if (plan.sm_dn.dn_flags & DNODE_FLAG_USED_BYTES) != 0 {
                plan.sm_dn.dn_used = plan
                    .sm_dn
                    .dn_used
                    .saturating_add(used_added)
                    .saturating_sub(used_freed);
            } else {
                plan.sm_dn.dn_used = plan
                    .sm_dn
                    .dn_used
                    .saturating_add(used_added >> 9)
                    .saturating_sub(used_freed >> 9);
            }
            if plan.tail_blkid > plan.sm_dn.dn_maxblkid {
                plan.sm_dn.dn_maxblkid = plan.tail_blkid;
            }
            plan.smp.smp_length += add_bytes as u64;
            if let Some(ms_id) = plan.ms_id {
                plan.smp.smp_alloc = self.allocator.metaslabs[ms_id].allocated.total_bytes() as i64;
                plan.smp.smp_histogram = self.allocator.metaslabs[ms_id]
                    .free
                    .compute_histogram(self.allocator.ashift);
            } else {
                plan.smp.smp_alloc += net_delta;
            }
            let serialized_smp = plan.smp.serialize(endian);
            let copy_len = serialized_smp.len().min(plan.sm_dn.bonus.len());
            plan.sm_dn.bonus[..copy_len].copy_from_slice(&serialized_smp[..copy_len]);

            mos_dirty_dnodes.insert(plan.sm_obj, plan.sm_dn);
        }

        // Write dirty MOS meta_dnode blocks to their pre-allocated DVAs (recomputing exact bp_fill!)
        let mut updated_mos_leaf_bps: BTreeMap<u64, (Blkptr, Blkptr)> = BTreeMap::new();
        let mut mos_fill_delta: i64 = 0;
        for mplan in mos_blk_plans {
            let mut blk =
                read_dnode_block(&self.dev, &self.mos.meta_dnode, mplan.meta_blkid, &mos_ctx)?;
            for (&obj, dn) in &mos_dirty_dnodes {
                if obj / mos_dnodes_per_blk == mplan.meta_blkid {
                    let slot = (obj % mos_dnodes_per_blk) as usize;
                    let off = slot * DNODE_SIZE;
                    dn.write_to(&mut blk[off..off + DNODE_SIZE])?;
                }
            }
            for &obj in &mos_freed_dnodes {
                if obj / mos_dnodes_per_blk == mplan.meta_blkid {
                    let slot = (obj % mos_dnodes_per_blk) as usize;
                    let off = slot * DNODE_SIZE;
                    let extra = blk[off + 12] as usize;
                    let end_slot = (slot + 1 + extra).min(mos_dnodes_per_blk as usize);
                    blk[off..end_slot * DNODE_SIZE].fill(0);
                }
            }
            let mut new_fill = 0u64;
            let mut slot = 0usize;
            while slot < mos_dnodes_per_blk as usize {
                let off = slot * DNODE_SIZE;
                if blk[off] != 0 {
                    new_fill += 1;
                    let extra = blk[off + 12] as usize;
                    slot += 1 + extra;
                } else {
                    slot += 1;
                }
            }
            mos_fill_delta += (new_fill as i64) - (mplan.old_bp.fill as i64);

            write_payload_to_dvas(&mut self.dev, &mplan.new_dvas, &blk)?;
            let new_bp = build_blkptr(
                mplan.new_dvas,
                &blk,
                DMU_OT_DNODE,
                0,
                self.mos_cksum_algo,
                txg,
                new_fill,
                self.mos_endian,
                None,
                &self.accel,
            )?;
            updated_mos_leaf_bps.insert(mplan.meta_blkid, (mplan.old_bp, new_bp));
        }

        let mut mos_used_added = 0u64;
        let mut mos_used_freed = 0u64;

        let mut curr_level_bps: BTreeMap<u64, Blkptr> = BTreeMap::new();
        for (meta_blkid, (old_bp, new_bp)) in updated_mos_leaf_bps {
            mos_used_added += bp_asize_total(&new_bp);
            mos_used_freed += bp_asize_total(&old_bp);
            curr_level_bps.insert(meta_blkid, new_bp);
        }

        let old_root_blkptrs = self.mos.meta_dnode.blkptrs.clone();
        if target_nlevels == 1 {
            for (meta_blkid, new_bp) in curr_level_bps {
                self.mos.meta_dnode.blkptrs[meta_blkid as usize] = new_bp;
            }
        } else {
            let shift = mos::epb_shift(self.mos.meta_dnode.dn_indblkshift)?;
            let epb_mask = (1u64 << shift) - 1;
            let ind_sz = 1usize << self.mos.meta_dnode.dn_indblkshift;
            for lvl in 1..target_nlevels {
                let lvl_plans = mos_ind_plans_by_lvl
                    .remove(&lvl)
                    .expect("pre-allocated MOS indirect level plan missing");
                let mut next_level_bps: BTreeMap<u64, Blkptr> = BTreeMap::new();
                for (parent_idx, (old_disk_bp_opt, new_idvas)) in lvl_plans {
                    let mut ind_bytes = if let Some(old_ibp) = old_disk_bp_opt {
                        if old_ibp.is_hole() {
                            vec![0u8; ind_sz]
                        } else {
                            read_block_with_accel(&self.dev, &old_ibp, &mos_ctx, &self.accel)?.data
                        }
                    } else if lvl == old_nlevels && parent_idx == 0 {
                        mos::build_promoted_indirect_block(
                            &old_root_blkptrs,
                            ind_sz,
                            self.mos_endian,
                        )?
                    } else {
                        vec![0u8; ind_sz]
                    };
                    let fill_sum = mos::patch_indirect_block_and_sum_fill(
                        &mut ind_bytes,
                        epb_mask,
                        curr_level_bps
                            .iter()
                            .filter(|&(&child_idx, _)| (child_idx >> shift) == parent_idx)
                            .map(|(&child_idx, &bp)| (child_idx, bp)),
                        self.mos_endian,
                    )?;
                    write_payload_to_dvas(&mut self.dev, &new_idvas, &ind_bytes)?;
                    let new_ibp = build_blkptr(
                        new_idvas,
                        &ind_bytes,
                        DMU_OT_DNODE,
                        lvl,
                        self.mos_cksum_algo,
                        txg,
                        fill_sum,
                        self.mos_endian,
                        None,
                        &self.accel,
                    )?;
                    mos_used_added += bp_asize_total(&new_ibp);
                    if let Some(old_ibp) = old_disk_bp_opt {
                        mos_used_freed += bp_asize_total(&old_ibp);
                    }
                    next_level_bps.insert(parent_idx, new_ibp);
                }
                curr_level_bps = next_level_bps;
            }
            if target_nlevels > old_nlevels {
                for slot in &mut self.mos.meta_dnode.blkptrs {
                    *slot = Blkptr::zero();
                }
            }
            for (top_idx, new_top_bp) in curr_level_bps {
                self.mos.meta_dnode.blkptrs[top_idx as usize] = new_top_bp;
            }
            self.mos.meta_dnode.dn_nlevels = target_nlevels;
        }
        self.mos.meta_dnode.dn_maxblkid = target_max_blkid;

        if (self.mos.meta_dnode.dn_flags & DNODE_FLAG_USED_BYTES) != 0 {
            self.mos.meta_dnode.dn_used = self
                .mos
                .meta_dnode
                .dn_used
                .saturating_add(mos_used_added)
                .saturating_sub(mos_used_freed);
        } else {
            self.mos.meta_dnode.dn_used = self
                .mos
                .meta_dnode
                .dn_used
                .saturating_add(mos_used_added >> 9)
                .saturating_sub(mos_used_freed >> 9);
        }

        // Write updated MOS objset_phys_t (rootbp) with exact updated MOS fill
        let new_root_fill = ((old_rootbp.fill as i64) + mos_fill_delta).max(1) as u64;
        self.mos
            .meta_dnode
            .write_to(&mut self.mos_raw[..DNODE_SIZE])?;
        write_payload_to_dvas(&mut self.dev, &new_root_dvas, &self.mos_raw)?;
        let new_rootbp = build_blkptr(
            new_root_dvas,
            &self.mos_raw,
            DMU_OT_OBJSET,
            0,
            self.mos_cksum_algo,
            txg,
            new_root_fill,
            self.mos_endian,
            None,
            &self.accel,
        )?;

        // Flush all data, metadata, space maps, and MOS blocks BEFORE touching uberblocks!
        self.dev.flush()?;

        // -------------------------------------------------------------------
        // Phase 5: Atomic Uberblock Commit across all 4 vdev labels (L0..L3)
        // -------------------------------------------------------------------
        let ashift = self.probe.ashift;
        let ub_size = uberblock_size_for_ashift(ashift);
        let ub_count = uberblock_count_for_ashift(ashift);
        let slot_idx = (txg as usize) % ub_count;

        let mut new_ub: Uberblock = self.probe.active_uberblock.uberblock;
        new_ub.txg = txg;
        new_ub.timestamp = new_ub.timestamp.saturating_add(1);
        new_ub.rootbp = new_rootbp;

        let bases = vdev_label_bases(self.dev.size())?;
        let mut slot_buf = vec![0u8; ub_size];
        for &label_base in &bases {
            let slot_off =
                label_base + UBERBLOCK_ARRAY_OFFSET + (slot_idx as u64) * (ub_size as u64);
            // OpenZFS uberblock verifier uses physical byte offset within the device (`slot_off`),
            // matching `Uberblock::parse_and_verify_slot`.
            new_ub.write_slot(&mut slot_buf, slot_off, self.mos_endian)?;
            self.dev.write_uberblock(slot_off, &slot_buf)?;
        }
        self.dev.flush()?;

        self.allocator.finalize_committed_txg()?;

        // Update in-memory state for subsequent TXGs in the same session
        self.probe.active_uberblock.uberblock = new_ub;
        self.probe.active_uberblock.slot_index = slot_idx;
        self.next_txg = txg + 1;

        if let Some(rb) = rollback_plan {
            self.dsl_dataset.prev_snap_obj = rb.target_snap_obj;
            self.dsl_dataset.prev_snap_txg = rb.target_snap_phys.creation_txg;
            self.dsl_dataset.next_snap_obj = 0;
            self.dsl_dataset.deadlist_obj = rb.target_snap_phys.deadlist_obj;
            self.dsl_dataset.referenced_bytes = rb.target_snap_phys.referenced_bytes;
            self.dsl_dataset.compressed_bytes = rb.target_snap_phys.compressed_bytes;
            self.dsl_dataset.uncompressed_bytes = rb.target_snap_phys.uncompressed_bytes;
            self.dsl_dataset.unique_bytes = 0;
            self.dsl_dataset.bp = rb.target_snap_phys.bp;
            self.ds_raw = rb.target_raw;
            self.ds_objset = rb.target_objset;
            self.ds_endian = rb.target_endian;
            self.ds_cksum_algo = rb
                .target_snap_phys
                .bp
                .checksum()
                .unwrap_or(self.ds_cksum_algo);
            self.ds_copies = bp_copy_count(&rb.target_snap_phys.bp, self.ds_copies);
            self.sa_table = rb.target_sa;
            self.root_dir_ino = rb.target_root_ino;
            self.next_alloc_ino_hint = rb.target_root_ino + 1;
            self.dirty_dnodes.clear();
            self.dirty_blocks.clear();
            self.freed_dnodes.clear();
            self.pending_zil_free_bps.clear();
        }

        Ok((
            TxgCommitSummary {
                committed_txg: txg,
                new_rootbp,
                new_dataset_bp: new_ds_bp,
                uberblock_slot: slot_idx,
                total_allocated_bytes: self.allocator.total_allocated_bytes(),
            },
            snap_out,
            clone_out,
            rollback_out,
        ))
    }

    /// Dataset name targeted by this writer.
    #[must_use]
    pub fn dataset_name(&self) -> &str {
        &self.dataset_name
    }
}

struct RollbackPreflight {
    target_snap_obj: u64,
    target_snap_dn: DnodePhys,
    target_snap_phys: DslDatasetPhys,
    target_raw: Vec<u8>,
    target_objset: ObjsetPhys,
    target_endian: Endianness,
    target_sa: SaTable,
    target_root_ino: u64,
    newer_snaps: Vec<(u64, DnodePhys, DslDatasetPhys)>,
    name_by_obj: BTreeMap<u64, String>,
    surviving_dl_bpobjs: BTreeSet<u64>,
    free_bps: Vec<Blkptr>,
    head_freed_asize: u64,
    snap_freed_asize: u64,
}

struct DestroyDatasetPreflight {
    parent_child_dn: DnodePhys,
    parent_child_zapobj: u64,
    pchild_salt: u64,
    remaining_children: Vec<(String, u64)>,
    child_dir_obj: u64,
    child_dir_dn: DnodePhys,
    child_dir_phys: DslDirPhys,
    child_head_obj: u64,
    child_head_dn: DnodePhys,
    child_head_phys: DslDatasetPhys,
    free_bps: Vec<Blkptr>,
}

struct DestroySnapshotPreflight {
    snap_zap_dn: DnodePhys,
    zap_salt: u64,
    remaining_snaps: Vec<(String, u64)>,
    target_snap_obj: u64,
    target_snap_dn: DnodePhys,
    target_snap_phys: DslDatasetPhys,
    successor: Option<(u64, DnodePhys, DslDatasetPhys)>,
    surviving_dl_bpobjs: BTreeSet<u64>,
    free_bps: Vec<Blkptr>,
    newly_unique_head_asize: u64,
}

struct RenameZapPreflight {
    zap_dn: DnodePhys,
    zap_obj: u64,
    zap_salt: u64,
    target_obj: u64,
    renamed_entries: Vec<(String, u64)>,
}

struct PromoteClonePreflight {
    snap_obj: u64,
    snap_dn: DnodePhys,
    snap_phys: DslDatasetPhys,
    snap_name: String,
    origin_dir_obj: u64,
    origin_dir_dn: DnodePhys,
    origin_dir_phys: DslDirPhys,
    origin_head_obj: u64,
    origin_head_phys: DslDatasetPhys,
    clone_dir_dn: DnodePhys,
    orig_snap_zap_dn: DnodePhys,
    orig_snap_salt: u64,
    clone_snap_zap_dn: DnodePhys,
    clone_snap_salt: u64,
    clone_snap_entries: Vec<(String, u64)>,
    nc_dn: DnodePhys,
    nc_salt: u64,
    nc_entries: Vec<(String, u64)>,
    orig_dd_clones: Option<(u64, MicroZapState)>,
    clone_dd_clones: Option<(u64, MicroZapState)>,
}

struct MicroZapState {
    dn: DnodePhys,
    salt: u64,
    entries: Vec<(String, u64)>,
}

struct HoldPreflight {
    snap_obj: u64,
    snap_dn: DnodePhys,
    existing_ur: Option<(u64, MicroZapState)>,
    tag: String,
    is_hold: bool,
}

struct BookmarkPreflight {
    ds_dn: DnodePhys,
    existing_bm_obj: Option<u64>,
    entries: Vec<(String, ZfsBookmarkPhys)>,
}

fn is_valid_hold_tag(tag: &str) -> bool {
    is_valid_zfs_leaf_name(tag)
}

fn is_dir_encrypted<D: BlockDevice>(
    dev: &D,
    dir_dn: &DnodePhys,
    mos_ctx: &ZioReadContext<'_>,
) -> bool {
    dir_dn.blkptrs.first().is_some_and(|bp0| !bp0.is_hole())
        && zap_lookup(dev, dir_dn, "com.datto:crypto_key_obj", mos_ctx).is_ok()
}

fn read_micro_zap_state<D: BlockDevice>(
    dev: &D,
    mos: &ObjsetPhys,
    zap_obj: u64,
    mos_ctx: &ZioReadContext<'_>,
) -> Result<MicroZapState, ZfsError> {
    let dn = read_dnode(dev, &mos.meta_dnode, zap_obj, mos_ctx)?;
    let blk = read_dnode_block(dev, &dn, 0, mos_ctx)?;
    let zbt = dn.endian.read_u64(blk[0..8].try_into().unwrap());
    if zbt != ZBT_MICRO {
        return Err(ZfsError::InvalidDmuObject("operation requires microZAP"));
    }
    let salt = dn.endian.read_u64(blk[8..16].try_into().unwrap());
    let entries = parse_micro_zap(&blk, dn.endian)?
        .into_iter()
        .map(|ent| {
            let v = ent.as_u64()?;
            Ok((ent.name, v))
        })
        .collect::<Result<Vec<_>, ZfsError>>()?;
    Ok(MicroZapState { dn, salt, entries })
}

fn write_micro_zap_single_block(
    allocator: &mut MetaslabAllocator,
    mos_dirty_dnodes: &mut BTreeMap<u64, DnodePhys>,
    mos_dirty_blocks: &mut BTreeMap<(u64, u64), Vec<u8>>,
    zap_obj: u64,
    mut zap_dn: DnodePhys,
    salt: u64,
    entries: &[(String, u64)],
) -> Result<(), ZfsError> {
    let mut blk_sz = zap_dn.data_block_size().max(512);
    while (blk_sz - 64) / 64 < entries.len() {
        blk_sz = blk_sz.checked_mul(2).ok_or(ZfsError::NoSpace)?;
    }
    let borrowed: Vec<(&str, u64)> = entries.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    let encoded = encode_micro_zap(&borrowed, salt, blk_sz, zap_dn.endian)?;
    for bp in zap_dn.blkptrs.iter().skip(1) {
        queue_free_bp_dvas(allocator, bp)?;
    }
    zap_dn.dn_nlevels = 1;
    zap_dn.dn_nblkptr = 1;
    zap_dn.dn_maxblkid = 0;
    zap_dn.blkptrs.truncate(1);
    zap_dn.dn_datablkszsec = (blk_sz / SPA_MINBLOCKSIZE as usize) as u16;
    mos_dirty_blocks.insert((zap_obj, 0), encoded);
    mos_dirty_dnodes.insert(zap_obj, zap_dn);
    Ok(())
}

fn is_valid_zfs_leaf_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 50
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn preflight_micro_zap_rename<D: BlockDevice>(
    dev: &D,
    mos: &ObjsetPhys,
    zap_obj: u64,
    old_name: &str,
    new_name: &str,
    not_found_err: ZfsError,
    mos_ctx: &ZioReadContext<'_>,
) -> Result<RenameZapPreflight, ZfsError> {
    let zap_dn = read_dnode(dev, &mos.meta_dnode, zap_obj, mos_ctx)?;
    let blk = read_dnode_block(dev, &zap_dn, 0, mos_ctx)?;
    let zbt = zap_dn.endian.read_u64(blk[0..8].try_into().unwrap());
    if zbt != ZBT_MICRO {
        return Err(ZfsError::InvalidDmuObject("rename requires microZAP"));
    }
    let zap_salt = zap_dn.endian.read_u64(blk[8..16].try_into().unwrap());
    let entries = parse_micro_zap(&blk, zap_dn.endian)?;
    let mut target_obj = None;
    let mut renamed_entries = Vec::with_capacity(entries.len());
    for ent in entries {
        let v = ent.as_u64()?;
        if ent.name == new_name {
            return Err(ZfsError::AlreadyExists);
        }
        if ent.name == old_name {
            target_obj = Some(v);
            renamed_entries.push((String::from(new_name), v));
        } else {
            renamed_entries.push((ent.name, v));
        }
    }
    let target_obj = target_obj.ok_or(not_found_err)?;
    Ok(RenameZapPreflight {
        zap_dn,
        zap_obj,
        zap_salt,
        target_obj,
        renamed_entries,
    })
}

/// Locate the pool's internal `$ORIGIN@origin` snapshot (`(snap_obj, creation_txg)`), if present.
fn find_pool_origin_snap<D: BlockDevice>(
    dev: &D,
    mos: &ObjsetPhys,
    mos_ctx: &ZioReadContext<'_>,
) -> Result<Option<(u64, u64)>, ZfsError> {
    let dir_dn = read_dnode(dev, &mos.meta_dnode, DMU_POOL_DIRECTORY_OBJECT, mos_ctx)?;
    let root_dir_obj = match zap_lookup(dev, &dir_dn, "root_dataset", mos_ctx) {
        Ok(ent) => ent.as_u64()?,
        Err(ZfsError::ZapKeyNotFound) => return Ok(None),
        Err(e) => return Err(e),
    };
    let root_dir_dn = read_dnode(dev, &mos.meta_dnode, root_dir_obj, mos_ctx)?;
    let root_dir_phys = DslDirPhys::parse(&root_dir_dn.bonus, root_dir_dn.endian)?;
    if root_dir_phys.child_dir_zapobj == 0 {
        return Ok(None);
    }
    let child_zap_dn = read_dnode(
        dev,
        &mos.meta_dnode,
        root_dir_phys.child_dir_zapobj,
        mos_ctx,
    )?;
    let origin_dir_obj = match zap_lookup(dev, &child_zap_dn, "$ORIGIN", mos_ctx) {
        Ok(ent) => ent.as_u64()?,
        Err(ZfsError::ZapKeyNotFound) => return Ok(None),
        Err(e) => return Err(e),
    };
    let origin_dir_dn = read_dnode(dev, &mos.meta_dnode, origin_dir_obj, mos_ctx)?;
    let origin_dir_phys = DslDirPhys::parse(&origin_dir_dn.bonus, origin_dir_dn.endian)?;
    let origin_head_dn = read_dnode(
        dev,
        &mos.meta_dnode,
        origin_dir_phys.head_dataset_obj,
        mos_ctx,
    )?;
    let origin_head_phys = DslDatasetPhys::parse(&origin_head_dn.bonus, origin_head_dn.endian)?;
    if origin_head_phys.snapnames_zapobj == 0 {
        return Ok(None);
    }
    let snap_zap_dn = read_dnode(
        dev,
        &mos.meta_dnode,
        origin_head_phys.snapnames_zapobj,
        mos_ctx,
    )?;
    let origin_snap_obj = match zap_lookup(dev, &snap_zap_dn, "$ORIGIN", mos_ctx) {
        Ok(ent) => ent.as_u64()?,
        Err(ZfsError::ZapKeyNotFound) => return Ok(None),
        Err(e) => return Err(e),
    };
    let origin_snap_dn = read_dnode(dev, &mos.meta_dnode, origin_snap_obj, mos_ctx)?;
    let origin_snap_phys = DslDatasetPhys::parse(&origin_snap_dn.bonus, origin_snap_dn.endian)?;
    Ok(Some((origin_snap_obj, origin_snap_phys.creation_txg)))
}

/// Returns `true` if a deadlist ZAP references any `bpobj` with entries or sub-objects.
fn deadlist_has_entries<D: BlockDevice>(
    dev: &D,
    mos: &ObjsetPhys,
    dl_obj: u64,
    mos_ctx: &ZioReadContext<'_>,
) -> Result<bool, ZfsError> {
    let dl_dn = read_dnode(dev, &mos.meta_dnode, dl_obj, mos_ctx)?;
    for ent in read_zap_entries(dev, &dl_dn, mos_ctx)? {
        let bpobj_id = ent.as_u64()?;
        if bpobj_id == 0 {
            continue;
        }
        let bpo_dn = read_dnode(dev, &mos.meta_dnode, bpobj_id, mos_ctx)?;
        if bpo_dn.bonus.len() >= 16 {
            let num_blkptrs = bpo_dn
                .endian
                .read_u64(bpo_dn.bonus[0..8].try_into().unwrap());
            if num_blkptrs > 0 {
                return Ok(true);
            }
        }
        if bpo_dn.bonus.len() >= 48 {
            let num_subobjs = bpo_dn
                .endian
                .read_u64(bpo_dn.bonus[40..48].try_into().unwrap());
            if num_subobjs > 0 {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Writes a fresh empty unencrypted ZPL objset (objects 1..=5 + `objset_phys_t`) in CoW free space.
///
/// Returns `(ds_bp, total_allocated_asize)` matching the OpenZFS 2.4.5 layout emitted by `format_pool`.
fn write_empty_zpl_objset<D: BlockDeviceMut, A: ZfsAccel + ?Sized>(
    dev: &mut D,
    allocator: &mut MetaslabAllocator,
    accel: &A,
    cksum_algo: ChecksumAlgorithm,
    txg: u64,
    ts: u64,
    endian: Endianness,
) -> Result<(Blkptr, u64), ZfsError> {
    let mut write_blk = |payload: &[u8], otype: u8, fill: u64| -> Result<Blkptr, ZfsError> {
        let dvas = alloc_dva_array(allocator, payload.len() as u64, 1)?;
        write_payload_to_dvas(dev, &dvas, payload)?;
        build_blkptr(
            dvas, payload, otype, 0, cksum_algo, txg, fill, endian, None, accel,
        )
    };

    let attr_defs: [(&str, u16, u16); 11] = [
        ("ZPL_MODE", 0, 8),
        ("ZPL_SIZE", 1, 8),
        ("ZPL_LINKS", 2, 8),
        ("ZPL_UID", 3, 8),
        ("ZPL_GID", 4, 8),
        ("ZPL_PARENT", 5, 8),
        ("ZPL_GEN", 6, 8),
        ("ZPL_ATIME", 7, 16),
        ("ZPL_MTIME", 8, 16),
        ("ZPL_CTIME", 9, 16),
        ("ZPL_CRTIME", 10, 16),
    ];
    let reg_pairs: Vec<(&str, u64)> = attr_defs
        .iter()
        .map(|&(name, num, len)| (name, (u64::from(len) << 24) | u64::from(num)))
        .collect();
    let reg_blk = encode_micro_zap(&reg_pairs, 0x5a46_5301 ^ txg, 4096, endian)?;
    let reg_bp = write_blk(&reg_blk, DMU_OT_SA_ATTR_REGISTRATION, 1)?;

    let mut layout_bytes = Vec::with_capacity(22);
    for id in 0u16..11u16 {
        layout_bytes.extend_from_slice(&id.to_be_bytes());
    }
    let (lay_hdr, mut lay_leaf) = encode_fat_zap(
        &[("2", FatZapValue::Bytes(&layout_bytes))],
        0x5a46_5302 ^ txg,
        1024,
        endian,
    )?;
    let eoff = 112usize;
    lay_leaf[eoff + 1] = 2;
    let num_ints = match endian {
        Endianness::Little => 11u16.to_le_bytes(),
        Endianness::Big => 11u16.to_be_bytes(),
    };
    lay_leaf[eoff + 10..eoff + 12].copy_from_slice(&num_ints);
    let lay_bp0 = write_blk(&lay_hdr, DMU_OT_SA_ATTR_LAYOUTS, 1)?;
    let lay_bp1 = write_blk(&lay_leaf, DMU_OT_SA_ATTR_LAYOUTS, 1)?;

    let sa_master_blk = encode_micro_zap(
        &[("REGISTRY", 4), ("LAYOUTS", 5)],
        0x5a46_5303 ^ txg,
        512,
        endian,
    )?;
    let sa_master_bp = write_blk(&sa_master_blk, DMU_OT_SA_MASTER_NODE, 1)?;

    let master_blk = encode_micro_zap(
        &[("SA_ATTRS", 2), ("ROOT", 3)],
        0x5a46_5304 ^ txg,
        512,
        endian,
    )?;
    let master_bp = write_blk(&master_blk, DMU_OT_MASTER_NODE, 1)?;

    let root_dir_blk = encode_micro_zap(&[], 0x5a46_5305 ^ txg, 512, endian)?;
    let root_dir_bp = write_blk(&root_dir_blk, DMU_OT_DIRECTORY_CONTENTS, 1)?;

    let make_zap_dn = |otype: u8, bp: Blkptr, blk_sz: usize| DnodePhys {
        dn_type: otype,
        dn_indblkshift: 14,
        dn_nlevels: 1,
        dn_nblkptr: 1,
        dn_bonustype: 0,
        dn_checksum: 0,
        dn_compress: 0,
        dn_flags: DNODE_FLAG_USED_BYTES,
        dn_datablkszsec: (blk_sz / 512) as u16,
        dn_bonuslen: 0,
        dn_extra_slots: 0,
        dn_maxblkid: 0,
        dn_used: bp_asize_total(&bp),
        blkptrs: vec![bp],
        bonus: Vec::new(),
        spill_bp: None,
        endian,
    };

    let mut root_bonus = vec![0u8; 128];
    let magic_bytes = match endian {
        Endianness::Little => SA_MAGIC.to_le_bytes(),
        Endianness::Big => SA_MAGIC.to_be_bytes(),
    };
    let layout_info: u16 = (1 << 10) | 2;
    let info_bytes = match endian {
        Endianness::Little => layout_info.to_le_bytes(),
        Endianness::Big => layout_info.to_be_bytes(),
    };
    root_bonus[0..4].copy_from_slice(&magic_bytes);
    root_bonus[4..6].copy_from_slice(&info_bytes);
    root_bonus[8..16].copy_from_slice(&endian.write_u64(u64::from(S_IFDIR | 0o755)));
    root_bonus[16..24].copy_from_slice(&endian.write_u64(2));
    root_bonus[24..32].copy_from_slice(&endian.write_u64(2));
    root_bonus[48..56].copy_from_slice(&endian.write_u64(3));
    root_bonus[56..64].copy_from_slice(&endian.write_u64(txg));
    for off in [64usize, 80, 96, 112] {
        root_bonus[off..off + 8].copy_from_slice(&endian.write_u64(ts));
    }

    let mut ds_dnodes0 = vec![0u8; 16384];
    let ds_dnodes1 = vec![0u8; 16384];
    make_zap_dn(DMU_OT_MASTER_NODE, master_bp, 512)
        .write_to(&mut ds_dnodes0[DNODE_SIZE..2 * DNODE_SIZE])?;
    make_zap_dn(DMU_OT_SA_MASTER_NODE, sa_master_bp, 512)
        .write_to(&mut ds_dnodes0[2 * DNODE_SIZE..3 * DNODE_SIZE])?;
    let root_dir_dn = DnodePhys {
        dn_type: DMU_OT_DIRECTORY_CONTENTS,
        dn_indblkshift: 14,
        dn_nlevels: 1,
        dn_nblkptr: 1,
        dn_bonustype: DMU_OT_SA,
        dn_checksum: 0,
        dn_compress: 0,
        dn_flags: DNODE_FLAG_USED_BYTES,
        dn_datablkszsec: 1,
        dn_bonuslen: 128,
        dn_extra_slots: 0,
        dn_maxblkid: 0,
        dn_used: bp_asize_total(&root_dir_bp),
        blkptrs: vec![root_dir_bp],
        bonus: root_bonus,
        spill_bp: None,
        endian,
    };
    root_dir_dn.write_to(&mut ds_dnodes0[3 * DNODE_SIZE..4 * DNODE_SIZE])?;
    make_zap_dn(DMU_OT_SA_ATTR_REGISTRATION, reg_bp, 4096)
        .write_to(&mut ds_dnodes0[4 * DNODE_SIZE..5 * DNODE_SIZE])?;
    let mut lay_dn = make_zap_dn(DMU_OT_SA_ATTR_LAYOUTS, lay_bp0, 1024);
    lay_dn.dn_maxblkid = 1;
    lay_dn.blkptrs = vec![lay_bp0, lay_bp1];
    lay_dn.dn_nblkptr = 2;
    lay_dn.dn_used = bp_asize_total(&lay_bp0) + bp_asize_total(&lay_bp1);
    lay_dn.write_to(&mut ds_dnodes0[5 * DNODE_SIZE..6 * DNODE_SIZE])?;

    let ds_meta_bp0 = write_blk(&ds_dnodes0, DMU_OT_DNODE, 5)?;
    let ds_meta_bp1 = write_blk(&ds_dnodes1, DMU_OT_DNODE, 0)?;
    let ds_meta_dn = DnodePhys {
        dn_type: DMU_OT_DNODE,
        dn_indblkshift: 14,
        dn_nlevels: 1,
        dn_nblkptr: 2,
        dn_bonustype: 0,
        dn_checksum: 0,
        dn_compress: 0,
        dn_flags: DNODE_FLAG_USED_BYTES,
        dn_datablkszsec: (16384 / 512) as u16,
        dn_bonuslen: 0,
        dn_extra_slots: 0,
        dn_maxblkid: 1,
        dn_used: bp_asize_total(&ds_meta_bp0) + bp_asize_total(&ds_meta_bp1),
        blkptrs: vec![ds_meta_bp0, ds_meta_bp1],
        bonus: Vec::new(),
        spill_bp: None,
        endian,
    };
    let mut ds_objset = vec![0u8; 4096];
    ds_meta_dn.write_to(&mut ds_objset[..DNODE_SIZE])?;
    ds_objset[704..712].copy_from_slice(&endian.write_u64(DMU_OST_ZFS));
    let ds_bp = write_blk(&ds_objset, DMU_OT_OBJSET, 1)?;

    let total_used = [
        reg_bp,
        lay_bp0,
        lay_bp1,
        sa_master_bp,
        master_bp,
        root_dir_bp,
        ds_meta_bp0,
        ds_meta_bp1,
        ds_bp,
    ]
    .iter()
    .map(bp_asize_total)
    .sum();
    Ok((ds_bp, total_used))
}

fn dva_dedup_key(bp: &Blkptr) -> Option<(u64, u64, u64)> {
    bp.dva
        .iter()
        .find(|d| d.is_valid())
        .map(|d| (u64::from(d.vdev()), d.offset(), d.asize()))
}

fn collect_objset_bps_after<D: BlockDevice, A: ZfsAccel>(
    dev: &D,
    ds_bp: &Blkptr,
    min_txg: u64,
    ds_ctx: &ZioReadContext<'_>,
    accel: &A,
    seen_dvas: &mut BTreeSet<(u64, u64, u64)>,
    out_bps: &mut Vec<Blkptr>,
) -> Result<(), ZfsError> {
    if ds_bp.is_hole() || ds_bp.is_embedded() || ds_bp.logical_birth() <= min_txg {
        return Ok(());
    }
    let ds_raw = read_block_with_accel(dev, ds_bp, ds_ctx, accel)?.data;
    let ds_endian = ds_bp.byte_order();
    if let Ok(hdr) = ZilHeader::parse(
        &ds_raw[OBJSET_ZIL_HEADER_OFFSET..OBJSET_ZIL_HEADER_OFFSET + ZIL_HEADER_SIZE],
        ds_endian,
    ) && hdr.has_active_log()
    {
        let mut cur_bp = hdr.zh_log;
        let mut steps = 0usize;
        while !cur_bp.is_hole() && steps < 1024 {
            steps += 1;
            if cur_bp.object_type() != DMU_OT_INTENT_LOG {
                break;
            }
            let psize = cur_bp.psize() as usize;
            let mut next_bp = Blkptr::zero();
            let mut parsed = false;
            for dva in cur_bp.dva {
                if !dva.is_valid() {
                    continue;
                }
                let Some(phys) = dva.physical_offset() else {
                    continue;
                };
                let mut raw = vec![0u8; psize];
                if dev.read_at(phys, &mut raw).is_err() {
                    continue;
                }
                if let Ok((nbp, _)) =
                    parse_and_verify_zil_block(&raw, cur_bp.cksum, cur_bp.byte_order())
                {
                    next_bp = nbp;
                    parsed = true;
                    break;
                }
            }
            if cur_bp.logical_birth() > min_txg
                && let Some(k) = dva_dedup_key(&cur_bp)
                && seen_dvas.insert(k)
            {
                out_bps.push(cur_bp);
            }
            if !parsed {
                break;
            }
            cur_bp = next_bp;
        }
    }

    if let Some(k) = dva_dedup_key(ds_bp)
        && seen_dvas.insert(k)
    {
        out_bps.push(*ds_bp);
    }

    let objset = ObjsetPhys::parse(&ds_raw, ds_endian)?;
    for top_bp in &objset.meta_dnode.blkptrs {
        collect_bp_tree_after(dev, top_bp, min_txg, ds_ctx, accel, seen_dvas, out_bps)?;
    }
    Ok(())
}

fn collect_bp_tree_after<D: BlockDevice, A: ZfsAccel>(
    dev: &D,
    bp: &Blkptr,
    min_txg: u64,
    ds_ctx: &ZioReadContext<'_>,
    accel: &A,
    seen_dvas: &mut BTreeSet<(u64, u64, u64)>,
    out_bps: &mut Vec<Blkptr>,
) -> Result<(), ZfsError> {
    if bp.is_hole() || bp.is_embedded() || bp.logical_birth() <= min_txg {
        return Ok(());
    }
    if bp.level() > 0 {
        let ind = read_block_with_accel(dev, bp, ds_ctx, accel)?.data;
        let bo = bp.byte_order();
        for chunk in ind.as_chunks::<BLKPTR_SIZE>().0 {
            let child = Blkptr::from_bytes(chunk, bo);
            collect_bp_tree_after(dev, &child, min_txg, ds_ctx, accel, seen_dvas, out_bps)?;
        }
    } else if bp.object_type() == DMU_OT_DNODE {
        let dblk = read_block_with_accel(dev, bp, ds_ctx, accel)?.data;
        let bo = bp.byte_order();
        let total_slots = dblk.len() / DNODE_SIZE;
        let mut slot = 0usize;
        while slot < total_slots {
            let off = slot * DNODE_SIZE;
            if dblk[off] != 0 {
                let dn = DnodePhys::parse(&dblk[off..], bo)?;
                for child_bp in &dn.blkptrs {
                    collect_bp_tree_after(
                        dev, child_bp, min_txg, ds_ctx, accel, seen_dvas, out_bps,
                    )?;
                }
                if let Some(sbp) = &dn.spill_bp {
                    collect_bp_tree_after(dev, sbp, min_txg, ds_ctx, accel, seen_dvas, out_bps)?;
                }
                slot += 1 + dn.dn_extra_slots as usize;
            } else {
                slot += 1;
            }
        }
    }

    if let Some(k) = dva_dedup_key(bp)
        && seen_dvas.insert(k)
    {
        out_bps.push(*bp);
    }
    Ok(())
}

fn collect_bpobj_tree<D: BlockDevice>(
    dev: &D,
    mos: &ObjsetPhys,
    bpobj_id: u64,
    mos_ctx: &ZioReadContext<'_>,
    out_ids: &mut BTreeSet<u64>,
) -> Result<(), ZfsError> {
    if bpobj_id == 0 || !out_ids.insert(bpobj_id) {
        return Ok(());
    }
    let dn = read_dnode(dev, &mos.meta_dnode, bpobj_id, mos_ctx)?;
    if dn.bonus.len() >= 48 {
        let subobjs_id = dn.endian.read_u64(dn.bonus[32..40].try_into().unwrap());
        let num_subobjs = dn.endian.read_u64(dn.bonus[40..48].try_into().unwrap()) as usize;
        if subobjs_id != 0 && num_subobjs > 0 {
            let sub_dn = read_dnode(dev, &mos.meta_dnode, subobjs_id, mos_ctx)?;
            let blk = read_dnode_block(dev, &sub_dn, 0, mos_ctx)?;
            for i in 0..num_subobjs.min(blk.len() / 8) {
                let child_id = sub_dn
                    .endian
                    .read_u64(blk[i * 8..i * 8 + 8].try_into().unwrap());
                collect_bpobj_tree(dev, mos, child_id, mos_ctx, out_ids)?;
            }
        }
    }
    Ok(())
}

fn collect_deadlist_bpobjs<D: BlockDevice>(
    dev: &D,
    mos: &ObjsetPhys,
    dl_obj: u64,
    mos_ctx: &ZioReadContext<'_>,
    out_ids: &mut BTreeSet<u64>,
) -> Result<(), ZfsError> {
    if dl_obj == 0 {
        return Ok(());
    }
    let dl_dn = read_dnode(dev, &mos.meta_dnode, dl_obj, mos_ctx)?;
    for ent in read_zap_entries(dev, &dl_dn, mos_ctx)? {
        if let Ok(bpobj_id) = ent.as_u64() {
            collect_bpobj_tree(dev, mos, bpobj_id, mos_ctx, out_ids)?;
        }
    }
    Ok(())
}

fn collect_dnode_mos_free<D: BlockDevice>(
    dev: &D,
    allocator: &mut MetaslabAllocator,
    dn: &DnodePhys,
    mos_ctx: &ZioReadContext<'_>,
) -> Result<(), ZfsError> {
    fn free_mos_bp_rec<D: BlockDevice>(
        dev: &D,
        allocator: &mut MetaslabAllocator,
        bp: &Blkptr,
        mos_ctx: &ZioReadContext<'_>,
    ) -> Result<(), ZfsError> {
        if bp.is_hole() || bp.is_embedded() {
            return Ok(());
        }
        if bp.level() > 0 {
            let ind = read_block_with_accel(dev, bp, mos_ctx, &ScalarAccel)?.data;
            let bo = bp.byte_order();
            for chunk in ind.as_chunks::<BLKPTR_SIZE>().0 {
                let child = Blkptr::from_bytes(chunk, bo);
                free_mos_bp_rec(dev, allocator, &child, mos_ctx)?;
            }
        }
        queue_free_bp_dvas(allocator, bp)
    }

    for bp in &dn.blkptrs {
        free_mos_bp_rec(dev, allocator, bp, mos_ctx)?;
    }
    if let Some(sbp) = &dn.spill_bp {
        free_mos_bp_rec(dev, allocator, sbp, mos_ctx)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn free_deadlist_bpobjs_if_unshared<D: BlockDevice>(
    dev: &D,
    mos: &ObjsetPhys,
    allocator: &mut MetaslabAllocator,
    dl_dn: &DnodePhys,
    empty_bpobj: u64,
    surviving_dl_bpobjs: &BTreeSet<u64>,
    mos_ctx: &ZioReadContext<'_>,
    mos_freed_dnodes: &mut BTreeSet<u64>,
) -> Result<(), ZfsError> {
    let entries = read_zap_entries(dev, dl_dn, mos_ctx)?;
    for ent in entries {
        if let Ok(bpobj_id) = ent.as_u64()
            && bpobj_id != 0
            && bpobj_id != empty_bpobj
            && !surviving_dl_bpobjs.contains(&bpobj_id)
        {
            free_bpobj_mos_if_unshared(
                dev,
                mos,
                allocator,
                bpobj_id,
                empty_bpobj,
                surviving_dl_bpobjs,
                mos_ctx,
                mos_freed_dnodes,
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn free_bpobj_mos_if_unshared<D: BlockDevice>(
    dev: &D,
    mos: &ObjsetPhys,
    allocator: &mut MetaslabAllocator,
    bpobj_id: u64,
    empty_bpobj: u64,
    surviving_dl_bpobjs: &BTreeSet<u64>,
    mos_ctx: &ZioReadContext<'_>,
    mos_freed_dnodes: &mut BTreeSet<u64>,
) -> Result<(), ZfsError> {
    if bpobj_id == 0
        || bpobj_id == empty_bpobj
        || surviving_dl_bpobjs.contains(&bpobj_id)
        || mos_freed_dnodes.contains(&bpobj_id)
    {
        return Ok(());
    }
    mos_freed_dnodes.insert(bpobj_id);
    let dn = read_dnode(dev, &mos.meta_dnode, bpobj_id, mos_ctx)?;
    if dn.bonus.len() >= 48 {
        let subobjs_id = dn.endian.read_u64(dn.bonus[32..40].try_into().unwrap());
        let num_subobjs = dn.endian.read_u64(dn.bonus[40..48].try_into().unwrap()) as usize;
        if subobjs_id != 0 && num_subobjs > 0 {
            let sub_dn = read_dnode(dev, &mos.meta_dnode, subobjs_id, mos_ctx)?;
            let blk = read_dnode_block(dev, &sub_dn, 0, mos_ctx)?;
            for i in 0..num_subobjs.min(blk.len() / 8) {
                let child_id = sub_dn
                    .endian
                    .read_u64(blk[i * 8..i * 8 + 8].try_into().unwrap());
                free_bpobj_mos_if_unshared(
                    dev,
                    mos,
                    allocator,
                    child_id,
                    empty_bpobj,
                    surviving_dl_bpobjs,
                    mos_ctx,
                    mos_freed_dnodes,
                )?;
            }
            collect_dnode_mos_free(dev, allocator, &sub_dn, mos_ctx)?;
            mos_freed_dnodes.insert(subobjs_id);
        }
    }
    collect_dnode_mos_free(dev, allocator, &dn, mos_ctx)
}

fn adjust_mos_feature_refcounts<D: BlockDevice>(
    dev: &D,
    mos: &ObjsetPhys,
    mos_dirty_dnodes: &mut BTreeMap<u64, DnodePhys>,
    mos_dirty_blocks: &mut BTreeMap<(u64, u64), Vec<u8>>,
    mos_ctx: &ZioReadContext<'_>,
    feature_deltas: &BTreeMap<String, i64>,
) -> Result<(), ZfsError> {
    if feature_deltas.is_empty() || feature_deltas.values().all(|&d| d == 0) {
        return Ok(());
    }
    let dir_dn = if let Some(d) = mos_dirty_dnodes.get(&DMU_POOL_DIRECTORY_OBJECT) {
        d.clone()
    } else {
        read_dnode(dev, &mos.meta_dnode, DMU_POOL_DIRECTORY_OBJECT, mos_ctx)?
    };
    for key_name in ["features_for_read", "features_for_write"] {
        let Ok(ent) = zap_lookup(dev, &dir_dn, key_name, mos_ctx) else {
            continue;
        };
        let Ok(feat_obj) = ent.as_u64() else {
            continue;
        };
        if feat_obj == 0 {
            continue;
        }
        let feat_dn = if let Some(d) = mos_dirty_dnodes.get(&feat_obj) {
            d.clone()
        } else {
            read_dnode(dev, &mos.meta_dnode, feat_obj, mos_ctx)?
        };
        let feat_blk = if let Some(b) = mos_dirty_blocks.get(&(feat_obj, 0)) {
            b.clone()
        } else {
            read_dnode_block(dev, &feat_dn, 0, mos_ctx)?
        };
        if feat_blk.len() < 64
            || feat_dn.endian.read_u64(feat_blk[0..8].try_into().unwrap()) != ZBT_MICRO
        {
            continue;
        }
        let salt = feat_dn.endian.read_u64(feat_blk[8..16].try_into().unwrap());
        let entries = parse_micro_zap(&feat_blk, feat_dn.endian)?;
        let mut updated: Vec<(String, u64)> = Vec::with_capacity(entries.len());
        let mut changed = false;
        for e in entries {
            let mut val = e.as_u64()?;
            if let Some(&delta) = feature_deltas.get(&e.name)
                && delta != 0
            {
                val = ((val as i128) + i128::from(delta)).max(0) as u64;
                changed = true;
            }
            updated.push((e.name, val));
        }
        if changed {
            let borrowed: Vec<(&str, u64)> =
                updated.iter().map(|(k, v)| (k.as_str(), *v)).collect();
            let encoded = encode_micro_zap(&borrowed, salt, feat_blk.len(), feat_dn.endian)?;
            mos_dirty_blocks.insert((feat_obj, 0), encoded);
            mos_dirty_dnodes.insert(feat_obj, feat_dn);
        }
    }
    Ok(())
}

fn read_zap_kind_and_salt(blk0: &[u8], endian: Endianness) -> Result<(bool, u64), ZfsError> {
    if blk0.len() < 16 {
        return Err(ZfsError::InvalidDmuObject("ZAP block 0 too short"));
    }
    let zbt = endian.read_u64(blk0[0..8].try_into().unwrap());
    if zbt == ZBT_MICRO {
        Ok((false, endian.read_u64(blk0[8..16].try_into().unwrap())))
    } else if zbt == ZBT_HEADER && blk0.len() >= 88 {
        Ok((true, endian.read_u64(blk0[80..88].try_into().unwrap())))
    } else {
        Err(ZfsError::InvalidDmuObject("unknown props ZAP block type"))
    }
}

fn encode_props_zap_into_dirty(
    props_obj: u64,
    props_dn: &mut DnodePhys,
    entries: &[(String, Vec<u8>, u8)],
    was_fat: bool,
    salt: u64,
    mos_dirty_dnodes: &mut BTreeMap<u64, DnodePhys>,
    mos_dirty_blocks: &mut BTreeMap<(u64, u64), Vec<u8>>,
) -> Result<(), ZfsError> {
    let can_stay_micro = !was_fat
        && entries.len() <= (SPA_MINBLOCKSIZE as usize - 64) / 64
        && entries
            .iter()
            .all(|(k, v, int_sz)| *int_sz == 8 && v.len() == 8 && !k.is_empty() && k.len() < 50);
    if can_stay_micro {
        let pairs: Vec<(&str, u64)> = entries
            .iter()
            .map(|(k, v, _)| {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(v);
                (k.as_str(), u64::from_be_bytes(arr))
            })
            .collect();
        let blk = encode_micro_zap(&pairs, salt, SPA_MINBLOCKSIZE as usize, props_dn.endian)?;
        mos_dirty_dnodes.insert(props_obj, props_dn.clone());
        mos_dirty_blocks.insert((props_obj, 0), blk);
        return Ok(());
    }
    let blk_sz = props_dn.data_block_size().max(16384);
    let fat_entries: Vec<(&str, FatZapValue<'_>)> = entries
        .iter()
        .map(|(k, v, int_sz)| {
            if *int_sz == 8 && v.len() == 8 {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(v);
                (k.as_str(), FatZapValue::U64(u64::from_be_bytes(arr)))
            } else {
                (k.as_str(), FatZapValue::Bytes(v.as_slice()))
            }
        })
        .collect();
    let (hdr, leaf) = encode_fat_zap(&fat_entries, salt, blk_sz, props_dn.endian)?;
    if props_dn.blkptrs.len() < 2 {
        props_dn.blkptrs.resize(3, Blkptr::zero());
        props_dn.dn_nblkptr = 3;
    }
    props_dn.dn_datablkszsec = (blk_sz / SPA_MINBLOCKSIZE as usize) as u16;
    props_dn.dn_maxblkid = props_dn.dn_maxblkid.max(1);
    mos_dirty_dnodes.insert(props_obj, props_dn.clone());
    mos_dirty_blocks.insert((props_obj, 0), hdr);
    mos_dirty_blocks.insert((props_obj, 1), leaf);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn encode_dsl_crypto_key_zap(
    wrapped: &WrappedKeyParams,
    root_ddobj: u64,
    keyformat: u64,
    pbkdf2_salt: u64,
    pbkdf2_iters: u64,
    zap_salt: u64,
    blk_sz: usize,
    endian: Endianness,
) -> Result<(Vec<u8>, Vec<u8>), ZfsError> {
    encode_fat_zap(
        &[
            ("DSL_CRYPTO_SUITE", FatZapValue::U64(wrapped.suite as u64)),
            ("DSL_CRYPTO_GUID", FatZapValue::U64(wrapped.guid)),
            ("DSL_CRYPTO_VERSION", FatZapValue::U64(wrapped.version)),
            ("DSL_CRYPTO_ROOT_DDOBJ", FatZapValue::U64(root_ddobj)),
            ("DSL_CRYPTO_REFCOUNT", FatZapValue::U64(1)),
            (
                "DSL_CRYPTO_MASTER_KEY_1",
                FatZapValue::Bytes(&wrapped.master_key_enc),
            ),
            (
                "DSL_CRYPTO_HMAC_KEY_1",
                FatZapValue::Bytes(&wrapped.hmac_key_enc),
            ),
            ("DSL_CRYPTO_IV", FatZapValue::Bytes(&wrapped.iv)),
            ("DSL_CRYPTO_MAC", FatZapValue::Bytes(&wrapped.mac)),
            ("keyformat", FatZapValue::U64(keyformat)),
            ("pbkdf2salt", FatZapValue::U64(pbkdf2_salt)),
            ("pbkdf2iters", FatZapValue::U64(pbkdf2_iters)),
        ],
        zap_salt,
        blk_sz,
        endian,
    )
}
