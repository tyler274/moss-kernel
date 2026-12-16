//! Pure-Rust `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` OpenZFS Copy-on-Write
//! Transaction Group (TXG) Writer and ZPL Mutator (`ZFS-M4a`).
//!
//! Performs atomic Copy-on-Write updates against real OpenZFS 2.4.x pools:
//! - Never overwrites any live block belonging to the committed TXG.
//! - Respects snapshot immutability (`old_bp.logical_birth() > prev_snap_txg`).
//! - Pre-allocates MOS/space-map/rootbp CoW DVAs before serializing space map
//!   entries so `zdb -bbcc` sees exact zero-leak space-map parity.
//! - Commits atomically by flushing data/metadata/MOS, then stamping the new
//!   `txg + 1` uberblock with `zio_eck_t` across all 4 vdev labels (`L0..L3`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::blkptr::{
    BLKPTR_SIZE, Blkptr, CompressionAlgo, DMU_OT_DNODE, DMU_OT_OBJSET, Dva, SPA_MINBLOCKSIZE,
};
use crate::checksum::{ChecksumAlgorithm, Endianness, compute_block_checksum};
use crate::dmu::{
    DNODE_SIZE, DnodePhys, DslDatasetPhys, DslDirPhys, ObjsetPhys, encode_micro_zap,
    parse_micro_zap, read_dnode, read_dnode_block, resolve_dnode_blkptr, zap_lookup,
};
use crate::error::ZfsError;
use crate::label::{VdevProbe, probe_vdev, vdev_label_bases};
use crate::pool::{DatasetKey, ZfsPool};
use crate::sa::{DMU_OT_SA, SaTable, ZplSaAttrs};
use crate::spacemap::{MetaslabAllocator, SpaceMapPhys};
use crate::uberblock::{Uberblock, uberblock_count_for_ashift, uberblock_size_for_ashift};
use crate::zil::{OBJSET_ZIL_HEADER_OFFSET, ZIL_HEADER_SIZE, ZilHeader};
use crate::zio::{ZioReadContext, read_block};
use crate::zpl::{DT_DIR, DT_REG, S_IFDIR, S_IFREG, decode_zpl_dirent, encode_zpl_dirent};
use crate::{BlockDevice, BlockDeviceMut};

/// `DMU_OT_PLAIN_FILE_CONTENTS` (`19`).
const DMU_OT_PLAIN_FILE_CONTENTS: u8 = 19;
/// `DMU_OT_DIRECTORY_CONTENTS` (`20`).
const DMU_OT_DIRECTORY_CONTENTS: u8 = 20;
/// `DNODE_FLAG_USED_BYTES` (`1 << 0`).
const DNODE_FLAG_USED_BYTES: u8 = 1 << 0;
/// `VDEV_LABEL_UBERBLOCK_OFFSET` (`128 KiB` inside each 256 KiB vdev label).
const UBERBLOCK_ARRAY_OFFSET: u64 = 128 * 1024;
/// Default data block size for newly created regular files (`128 KiB`, matching OpenZFS `recordsize=128K`).
const DEFAULT_FILE_BLOCK_SIZE: usize = 128 * 1024;

/// Count total allocated physical bytes across all valid DVAs of `bp`.
fn bp_asize_total(bp: &Blkptr) -> u64 {
    if bp.is_hole() || bp.is_embedded() {
        return 0;
    }
    let mut sum = 0u64;
    for dva in &bp.dva {
        if dva.is_valid() {
            sum += dva.asize();
        }
    }
    sum
}

/// Count number of valid DVA copies in `bp` (clamped to `1..=3`, defaulting to `default_copies`).
fn bp_copy_count(bp: &Blkptr, default_copies: usize) -> usize {
    if bp.is_hole() || bp.is_embedded() {
        return default_copies.clamp(1, 3);
    }
    let n = bp.dva.iter().filter(|d| d.is_valid()).count();
    if n == 0 {
        default_copies.clamp(1, 3)
    } else {
        n.min(3)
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

/// Queue deferred CoW frees for all valid DVAs in `dvas`.
fn queue_free_dva_array(
    allocator: &mut MetaslabAllocator,
    dvas: &[Dva; 3],
) -> Result<(), ZfsError> {
    for &dva in dvas {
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
        if asize > payload.len() {
            let pad = vec![0u8; asize - payload.len()];
            dev.write_at(phys + payload.len() as u64, &pad)?;
        }
    }
    Ok(())
}

/// Build an uncompressed `Blkptr` for `payload` already written to `dvas`.
#[allow(clippy::too_many_arguments)]
fn build_blkptr(
    dvas: [Dva; 3],
    payload: &[u8],
    otype: u8,
    level: u8,
    cksum_algo: ChecksumAlgorithm,
    txg: u64,
    fill: u64,
    endian: Endianness,
    checksum_salt: Option<&[u8; 32]>,
) -> Result<Blkptr, ZfsError> {
    let lsize = payload.len() as u64;
    let cksum = compute_block_checksum(cksum_algo, endian, payload, checksum_salt)?;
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

/// Mutable Copy-on-Write TXG session targeting a single unencrypted ZPL dataset
/// inside an OpenZFS pool.
pub struct ZfsDatasetWriter<D: BlockDeviceMut> {
    dev: D,
    probe: VdevProbe,
    mos_raw: Vec<u8>,
    mos: ObjsetPhys,
    mos_endian: Endianness,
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
    ds_copies: usize,
    sa_table: SaTable,
    root_dir_ino: u64,
    template_file_bonus: Vec<u8>,
    template_dir_bonus: Vec<u8>,

    // Open TXG staging buffers (dataset-level)
    next_txg: u64,
    dirty_dnodes: BTreeMap<u64, DnodePhys>,
    dirty_blocks: BTreeMap<(u64, u64), Vec<u8>>,
    freed_dnodes: BTreeSet<u64>,
    next_alloc_ino_hint: u64,
}

impl<D: BlockDeviceMut> ZfsDatasetWriter<D> {
    /// Open an existing unencrypted ZPL dataset (`dataset_name`, e.g. `"plain"`)
    /// for atomic Copy-on-Write TXG mutations.
    pub fn open(dev: D, dataset_name: &str) -> Result<Self, ZfsError> {
        let probe = probe_vdev(&dev)?;
        let rootbp = probe.active_uberblock.uberblock.rootbp;
        let mos_endian = rootbp.byte_order();
        let base_ctx = ZioReadContext::default();
        let mos_raw = read_block(&dev, &rootbp, &base_ctx)?.data;
        let mos = ObjsetPhys::parse(&mos_raw, mos_endian)?;

        let allocator = MetaslabAllocator::load(&dev, &probe, &mos)?;

        // Use ZfsPool to locate the dataset & verify it is not a snapshot or encrypted.
        let pool = ZfsPool::open(&dev)?;
        let opened = pool.open_dataset(dataset_name, DatasetKey::None)?;
        if opened.is_snapshot() {
            return Err(ZfsError::ReadOnlyDataset);
        }
        if opened.crypt_key.is_some() || opened.dsl_dataset.bp.uses_crypt() {
            return Err(ZfsError::ReadOnlyDataset);
        }

        let ds_bp = opened.dsl_dataset.bp;
        let ds_endian = ds_bp.byte_order();
        let ds_copies = bp_copy_count(&ds_bp, 2);
        let ds_ctx = opened.zio_context();
        let ds_raw = read_block(&dev, &ds_bp, &ds_ctx)?.data;
        let ds_objset = ObjsetPhys::parse(&ds_raw, ds_endian)?;
        let sa_table = SaTable::load(&dev, &ds_objset, &ds_ctx)?;

        let master_dn = read_dnode(&dev, &ds_objset.meta_dnode, 1, &ds_ctx)?;
        let root_dir_ino = zap_lookup(&dev, &master_dn, "ROOT", &ds_ctx)?.as_u64()?;
        let root_dn = read_dnode(&dev, &ds_objset.meta_dnode, root_dir_ino, &ds_ctx)?;
        let template_dir_bonus = root_dn.bonus.clone();

        // Find an existing regular file in ROOT (or fall back to root_dn bonus) as SA template.
        let mut template_file_bonus = template_dir_bonus.clone();
        if let Ok(entries) = crate::dmu::read_zap_entries(&dev, &root_dn, &ds_ctx) {
            for ent in entries {
                if let Ok(raw) = ent.as_u64() {
                    let (ino, dtype) = decode_zpl_dirent(raw);
                    if dtype == DT_REG
                        && let Ok(fdn) = read_dnode(&dev, &ds_objset.meta_dnode, ino, &ds_ctx)
                        && fdn.dn_bonustype == DMU_OT_SA
                        && !fdn.bonus.is_empty()
                    {
                        template_file_bonus = fdn.bonus;
                        break;
                    }
                }
            }
        }

        let next_txg = probe.active_uberblock.uberblock.txg + 1;
        let checksum_salt = opened.checksum_salt;
        let dsl_dir_obj = opened.dsl_dir_obj;
        let dataset_obj = opened.dataset_obj;
        let dsl_dataset = opened.dsl_dataset;

        drop(pool);

        Ok(Self {
            dev,
            probe,
            mos_raw,
            mos,
            mos_endian,
            checksum_salt,
            allocator,
            dataset_name: String::from(dataset_name),
            dsl_dir_obj,
            dataset_obj,
            dsl_dataset,
            ds_raw,
            ds_objset,
            ds_endian,
            ds_copies,
            sa_table,
            root_dir_ino,
            template_file_bonus,
            template_dir_bonus,
            next_txg,
            dirty_dnodes: BTreeMap::new(),
            dirty_blocks: BTreeMap::new(),
            freed_dnodes: BTreeSet::new(),
            next_alloc_ino_hint: root_dir_ino + 1,
        })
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
            crypt_key: None,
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

    /// Find the first unused (`dn_type == 0`) dnode slot inside the dataset's existing `meta_dnode` blocks.
    fn alloc_free_ino(&mut self) -> Result<u64, ZfsError> {
        let blk_sz = self.ds_objset.meta_dnode.data_block_size();
        let dnodes_per_blk = (blk_sz / DNODE_SIZE) as u64;
        let max_blkid = self.ds_objset.meta_dnode.dn_maxblkid;
        let max_ino = (max_blkid + 1) * dnodes_per_blk;

        let mut candidate = self.next_alloc_ino_hint.max(2);
        while candidate < max_ino {
            if !self.dirty_dnodes.contains_key(&candidate)
                && !self.freed_dnodes.contains(&candidate)
            {
                let blkid = candidate / dnodes_per_blk;
                let bp = resolve_dnode_blkptr(
                    &self.dev,
                    &self.ds_objset.meta_dnode,
                    blkid,
                    &self.ds_zio_ctx(),
                )?;
                if !bp.is_hole() {
                    let dn = read_dnode(
                        &self.dev,
                        &self.ds_objset.meta_dnode,
                        candidate,
                        &self.ds_zio_ctx(),
                    )?;
                    if dn.dn_type == 0 {
                        self.next_alloc_ino_hint = candidate + 1;
                        return Ok(candidate);
                    }
                }
            }
            candidate += 1;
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
        let (parent_dn, salt, mut entries) = self.read_dir_entries(parent_ino)?;
        if entries.iter().any(|(k, _)| k == name) {
            return Err(ZfsError::AlreadyExists);
        }

        let ino = self.alloc_free_ino()?;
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
        let (mut parent_dn, salt, mut entries) = self.read_dir_entries(parent_ino)?;
        if entries.iter().any(|(k, _)| k == name) {
            return Err(ZfsError::AlreadyExists);
        }

        let ino = self.alloc_free_ino()?;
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
    /// (`logical_birth > prev_snap_txg`), recording accounting deltas in `delta`.
    fn maybe_free_dataset_bp(
        allocator: &mut MetaslabAllocator,
        bp: &Blkptr,
        prev_snap_txg: u64,
        delta: &mut SpaceDelta,
    ) -> Result<(), ZfsError> {
        if bp.is_hole() || bp.is_embedded() {
            return Ok(());
        }
        let is_unique = bp.logical_birth() > prev_snap_txg;
        delta.record_free(bp, is_unique);
        if is_unique {
            queue_free_dva_array(allocator, &bp.dva)?;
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
        delta: &mut SpaceDelta,
    ) -> Result<(), ZfsError> {
        fn free_bp_recursive<D: BlockDevice>(
            dev: &D,
            allocator: &mut MetaslabAllocator,
            bp: &Blkptr,
            prev_snap_txg: u64,
            ctx: &ZioReadContext<'_>,
            delta: &mut SpaceDelta,
        ) -> Result<(), ZfsError> {
            if bp.is_hole() || bp.is_embedded() {
                return Ok(());
            }
            if bp.level() > 0 {
                let ind = read_block(dev, bp, ctx)?.data;
                let bo = bp.byte_order();
                for chunk in ind.as_chunks::<BLKPTR_SIZE>().0 {
                    let child = Blkptr::from_bytes(chunk, bo);
                    free_bp_recursive(dev, allocator, &child, prev_snap_txg, ctx, delta)?;
                }
            }
            ZfsDatasetWriter::<crate::VecDevice>::maybe_free_dataset_bp_static(
                allocator,
                bp,
                prev_snap_txg,
                delta,
            )
        }

        for bp in &dn.blkptrs {
            free_bp_recursive(dev, allocator, bp, prev_snap_txg, ctx, delta)?;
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
                read_block(dev, &cur_bp, ctx)?.data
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

            // Recompute exact indirect bp_fill = sum of child fills
            let mut fill_sum = 0u64;
            for chunk in ind_bytes.as_chunks::<BLKPTR_SIZE>().0 {
                let cbp = Blkptr::from_bytes(chunk, dn.endian);
                if !cbp.is_hole() {
                    fill_sum += cbp.fill;
                }
            }

            let copies = bp_copy_count(&old_ind_bp, 2);
            let dvas = alloc_dva_array(allocator, ind_bytes.len() as u64, copies)?;
            write_payload_to_dvas(dev, &dvas, &ind_bytes)?;
            let new_ind_bp = build_blkptr(
                dvas,
                &ind_bytes,
                dn.dn_type,
                lvl,
                cksum_algo,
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
    /// 2. Update `dsl_dataset_phys_t` and `dsl_dir_phys_t` accounting in MOS.
    /// 3. Pre-allocate CoW DVAs for dirty metaslab space map blocks, MOS `meta_dnode` blocks,
    ///    and MOS `objset_phys_t` (`rootbp`), so 100% of TXG allocs/frees are recorded in the
    ///    space maps with zero leaks!
    /// 4. Write space map blocks -> MOS dnode blocks -> MOS `objset_phys_t` -> `flush()`.
    /// 5. Stamp new `Uberblock` (`txg + 1`) across all 4 vdev labels `L0..L3` -> `flush()`.
    pub fn commit_txg(&mut self) -> Result<TxgCommitSummary, ZfsError> {
        let txg = self.next_txg;
        let prev_snap_txg = self.dsl_dataset.prev_snap_txg;
        let ds_ctx = ZioReadContext {
            checksum_salt: self.checksum_salt,
            crypt_key: None,
        };
        let mos_ctx = ZioReadContext::default();
        let mut ds_delta = SpaceDelta::default();

        // -------------------------------------------------------------------
        // Phase 1: Flush dataset dirty blocks & dnodes -> new dataset objset
        // -------------------------------------------------------------------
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
            let dvas = alloc_dva_array(&mut self.allocator, payload.len() as u64, copies)?;
            write_payload_to_dvas(&mut self.dev, &dvas, &payload)?;
            let new_bp = build_blkptr(
                dvas,
                &payload,
                dn.dn_type,
                0,
                ChecksumAlgorithm::Fletcher4,
                txg,
                1,
                self.ds_endian,
                self.checksum_salt.as_ref(),
            )?;
            ds_delta.record_alloc(&new_bp);

            Self::cow_update_dnode_bp(
                &mut self.dev,
                &mut self.allocator,
                &mut dn,
                blkid,
                new_bp,
                prev_snap_txg,
                txg,
                ChecksumAlgorithm::Fletcher4,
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
                    &mut ds_delta,
                )?;
            }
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
            let old_meta_bp =
                resolve_dnode_blkptr(&self.dev, &self.ds_objset.meta_dnode, meta_blkid, &ds_ctx)?;
            let mut blk =
                read_dnode_block(&self.dev, &self.ds_objset.meta_dnode, meta_blkid, &ds_ctx)?;
            let old_fill = old_meta_bp.fill as i64;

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
            let dvas = alloc_dva_array(&mut self.allocator, blk.len() as u64, copies)?;
            write_payload_to_dvas(&mut self.dev, &dvas, &blk)?;
            let new_meta_bp = build_blkptr(
                dvas,
                &blk,
                DMU_OT_DNODE,
                0,
                ChecksumAlgorithm::Fletcher4,
                txg,
                new_fill,
                self.ds_endian,
                self.checksum_salt.as_ref(),
            )?;
            ds_delta.record_alloc(&new_meta_bp);

            Self::cow_update_dnode_bp(
                &mut self.dev,
                &mut self.allocator,
                &mut self.ds_objset.meta_dnode,
                meta_blkid,
                new_meta_bp,
                prev_snap_txg,
                txg,
                ChecksumAlgorithm::Fletcher4,
                self.checksum_salt.as_ref(),
                &ds_ctx,
                &mut ds_delta,
            )?;
        }

        // Write updated dataset objset_phys_t (with clean empty ZIL header)
        self.ds_objset
            .meta_dnode
            .write_to(&mut self.ds_raw[..DNODE_SIZE])?;
        let clean_zil = ZilHeader::empty().to_bytes(self.ds_endian);
        self.ds_raw[OBJSET_ZIL_HEADER_OFFSET..OBJSET_ZIL_HEADER_OFFSET + ZIL_HEADER_SIZE]
            .copy_from_slice(&clean_zil);

        let old_ds_bp = self.dsl_dataset.bp;
        let new_ds_fill = ((old_ds_bp.fill as i64) + ds_fill_delta).max(1) as u64;
        let ds_dvas = alloc_dva_array(
            &mut self.allocator,
            self.ds_raw.len() as u64,
            self.ds_copies,
        )?;
        write_payload_to_dvas(&mut self.dev, &ds_dvas, &self.ds_raw)?;
        let new_ds_bp = build_blkptr(
            ds_dvas,
            &self.ds_raw,
            DMU_OT_OBJSET,
            0,
            ChecksumAlgorithm::Fletcher4,
            txg,
            new_ds_fill,
            self.ds_endian,
            self.checksum_salt.as_ref(),
        )?;
        ds_delta.record_alloc(&new_ds_bp);
        Self::maybe_free_dataset_bp(
            &mut self.allocator,
            &old_ds_bp,
            prev_snap_txg,
            &mut ds_delta,
        )?;

        // -------------------------------------------------------------------
        // Phase 2: Stage MOS dsl_dataset & dsl_dir updates
        // -------------------------------------------------------------------
        let mut mos_dirty_dnodes: BTreeMap<u64, DnodePhys> = BTreeMap::new();

        // Update dsl_dataset_phys_t bonus buffer
        let mut ds_mos_dn =
            read_dnode(&self.dev, &self.mos.meta_dnode, self.dataset_obj, &mos_ctx)?;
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
        let e = ds_mos_dn.endian;
        ds_mos_dn.bonus[72..80].copy_from_slice(&e.write_u64(new_ref));
        ds_mos_dn.bonus[80..88].copy_from_slice(&e.write_u64(new_comp));
        ds_mos_dn.bonus[88..96].copy_from_slice(&e.write_u64(new_uncomp));
        ds_mos_dn.bonus[96..104].copy_from_slice(&e.write_u64(new_uniq));
        ds_mos_dn.bonus[128..128 + BLKPTR_SIZE].copy_from_slice(&new_ds_bp.to_bytes(e));
        mos_dirty_dnodes.insert(self.dataset_obj, ds_mos_dn);

        self.dsl_dataset.referenced_bytes = new_ref;
        self.dsl_dataset.compressed_bytes = new_comp;
        self.dsl_dataset.uncompressed_bytes = new_uncomp;
        self.dsl_dataset.unique_bytes = new_uniq;
        self.dsl_dataset.bp = new_ds_bp;

        // Walk up dsl_dir ancestor chain updating used/compressed/uncompressed bytes
        let mut cur_dir_obj = self.dsl_dir_obj;
        let mut is_leaf_dir = true;
        while cur_dir_obj != 0 {
            let mut dir_dn = read_dnode(&self.dev, &self.mos.meta_dnode, cur_dir_obj, &mos_ctx)?;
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
            // dd_used_breakdown[DD_USED_HEAD = 0] at offset 128, [DD_USED_CHILD = 2] at offset 144
            let bd_off = if is_leaf_dir { 128 } else { 144 };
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
                read_block(&self.dev, &old_tail_bp, &mos_ctx)?.data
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

        // Determine every dirty MOS meta_dnode block (from dsl_dataset/dsl_dir + all sm_plans)
        let mos_meta_blk_sz = self.mos.meta_dnode.data_block_size();
        let mos_dnodes_per_blk = (mos_meta_blk_sz / DNODE_SIZE) as u64;
        let mut dirty_mos_blkids: BTreeSet<u64> = BTreeSet::new();
        for &obj in mos_dirty_dnodes.keys() {
            dirty_mos_blkids.insert(obj / mos_dnodes_per_blk);
        }
        for plan in &sm_plans {
            dirty_mos_blkids.insert(plan.sm_obj / mos_dnodes_per_blk);
        }

        if self.mos.meta_dnode.dn_nlevels > 2 {
            return Err(ZfsError::InvalidDmuObject(
                "MOS meta_dnode with >2 levels not supported in ZFS-M4a",
            ));
        }

        struct MosBlkPlan {
            meta_blkid: u64,
            old_bp: Blkptr,
            new_dvas: [Dva; 3],
        }
        let mut mos_blk_plans: Vec<MosBlkPlan> = Vec::with_capacity(dirty_mos_blkids.len());
        let mut mos_ind_top_idxs: BTreeSet<usize> = BTreeSet::new();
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
            if self.mos.meta_dnode.dn_nlevels == 2 {
                let shift = (self.mos.meta_dnode.dn_indblkshift as u32) - 7;
                mos_ind_top_idxs.insert((meta_blkid >> shift) as usize);
            }
        }

        // Pre-allocate any dirty L1 indirect blocks of MOS meta_dnode
        let mut mos_ind_plans: BTreeMap<usize, (Blkptr, [Dva; 3])> = BTreeMap::new();
        if self.mos.meta_dnode.dn_nlevels == 2 {
            let ind_sz = 1u64 << self.mos.meta_dnode.dn_indblkshift;
            for top_idx in mos_ind_top_idxs {
                let old_ibp = self.mos.meta_dnode.blkptrs[top_idx];
                let copies = bp_copy_count(&old_ibp, 3);
                let new_dvas = alloc_dva_array(&mut self.allocator, ind_sz, copies)?;
                mos_ind_plans.insert(top_idx, (old_ibp, new_dvas));
            }
        }

        // Pre-allocate new MOS objset_phys_t (rootbp)
        let old_rootbp = self.probe.active_uberblock.uberblock.rootbp;
        let root_copies = bp_copy_count(&old_rootbp, 3);
        let new_root_dvas =
            alloc_dva_array(&mut self.allocator, self.mos_raw.len() as u64, root_copies)?;

        // Queue ALL old MOS/space-map/rootbp frees NOW before encoding space maps!
        for plan in &sm_plans {
            if !plan.old_tail_bp.is_hole() {
                queue_free_dva_array(&mut self.allocator, &plan.old_tail_bp.dva)?;
            }
            if let Some(oibp) = &plan.old_ind_bp
                && !oibp.is_hole()
            {
                queue_free_dva_array(&mut self.allocator, &oibp.dva)?;
            }
        }
        for mplan in &mos_blk_plans {
            if !mplan.old_bp.is_hole() {
                queue_free_dva_array(&mut self.allocator, &mplan.old_bp.dva)?;
            }
        }
        for (old_ibp, _) in mos_ind_plans.values() {
            if !old_ibp.is_hole() {
                queue_free_dva_array(&mut self.allocator, &old_ibp.dva)?;
            }
        }
        if !old_rootbp.is_hole() {
            queue_free_dva_array(&mut self.allocator, &old_rootbp.dva)?;
        }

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
                    "space map tail block overflow in single-block ZFS-M4a sync",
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
                ChecksumAlgorithm::Fletcher4,
                txg,
                1,
                endian,
                None,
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
                    read_block(&self.dev, &old_ibp, &mos_ctx)?.data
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
                    ChecksumAlgorithm::Fletcher4,
                    txg,
                    fill_sum,
                    endian,
                    None,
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

        // Write dirty MOS meta_dnode blocks to their pre-allocated DVAs
        let mut updated_mos_leaf_bps: BTreeMap<u64, (Blkptr, Blkptr)> = BTreeMap::new();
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
            write_payload_to_dvas(&mut self.dev, &mplan.new_dvas, &blk)?;
            let new_bp = build_blkptr(
                mplan.new_dvas,
                &blk,
                DMU_OT_DNODE,
                0,
                ChecksumAlgorithm::Fletcher4,
                txg,
                mplan.old_bp.fill,
                self.mos_endian,
                None,
            )?;
            updated_mos_leaf_bps.insert(mplan.meta_blkid, (mplan.old_bp, new_bp));
        }

        let mut mos_used_added = 0u64;
        let mut mos_used_freed = 0u64;

        if self.mos.meta_dnode.dn_nlevels == 1 {
            for (meta_blkid, (old_bp, new_bp)) in updated_mos_leaf_bps {
                mos_used_added += bp_asize_total(&new_bp);
                mos_used_freed += bp_asize_total(&old_bp);
                self.mos.meta_dnode.blkptrs[meta_blkid as usize] = new_bp;
            }
        } else {
            let shift = (self.mos.meta_dnode.dn_indblkshift as u32) - 7;
            let epb_mask = (1u64 << shift) - 1;
            let ind_sz = 1usize << self.mos.meta_dnode.dn_indblkshift;
            for (top_idx, (old_ibp, new_idvas)) in mos_ind_plans {
                let mut ind_bytes = if old_ibp.is_hole() {
                    vec![0u8; ind_sz]
                } else {
                    read_block(&self.dev, &old_ibp, &mos_ctx)?.data
                };
                for (&meta_blkid, &(old_bp, new_bp)) in &updated_mos_leaf_bps {
                    if (meta_blkid >> shift) as usize == top_idx {
                        let slot = (meta_blkid & epb_mask) as usize;
                        ind_bytes[slot * BLKPTR_SIZE..(slot + 1) * BLKPTR_SIZE]
                            .copy_from_slice(&new_bp.to_bytes(self.mos_endian));
                        mos_used_added += bp_asize_total(&new_bp);
                        mos_used_freed += bp_asize_total(&old_bp);
                    }
                }
                let mut fill_sum = 0u64;
                for chunk in ind_bytes.as_chunks::<BLKPTR_SIZE>().0 {
                    let cbp = Blkptr::from_bytes(chunk, self.mos_endian);
                    if !cbp.is_hole() {
                        fill_sum += cbp.fill;
                    }
                }
                write_payload_to_dvas(&mut self.dev, &new_idvas, &ind_bytes)?;
                let new_ibp = build_blkptr(
                    new_idvas,
                    &ind_bytes,
                    DMU_OT_DNODE,
                    1,
                    ChecksumAlgorithm::Fletcher4,
                    txg,
                    fill_sum,
                    self.mos_endian,
                    None,
                )?;
                mos_used_added += bp_asize_total(&new_ibp);
                mos_used_freed += bp_asize_total(&old_ibp);
                self.mos.meta_dnode.blkptrs[top_idx] = new_ibp;
            }
        }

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

        // Write updated MOS objset_phys_t (rootbp)
        self.mos
            .meta_dnode
            .write_to(&mut self.mos_raw[..DNODE_SIZE])?;
        write_payload_to_dvas(&mut self.dev, &new_root_dvas, &self.mos_raw)?;
        let new_rootbp = build_blkptr(
            new_root_dvas,
            &self.mos_raw,
            DMU_OT_OBJSET,
            0,
            ChecksumAlgorithm::Fletcher4,
            txg,
            old_rootbp.fill,
            self.mos_endian,
            None,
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
            self.dev.write_at(slot_off, &slot_buf)?;
        }
        self.dev.flush()?;

        self.allocator.finalize_committed_txg()?;

        // Update in-memory state for subsequent TXGs in the same session
        self.probe.active_uberblock.uberblock = new_ub;
        self.probe.active_uberblock.slot_index = slot_idx;
        self.next_txg = txg + 1;

        Ok(TxgCommitSummary {
            committed_txg: txg,
            new_rootbp,
            new_dataset_bp: new_ds_bp,
            uberblock_slot: slot_idx,
            total_allocated_bytes: self.allocator.total_allocated_bytes(),
        })
    }

    /// Dataset name targeted by this writer.
    #[must_use]
    pub fn dataset_name(&self) -> &str {
        &self.dataset_name
    }
}
