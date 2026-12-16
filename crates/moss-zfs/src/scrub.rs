//! Online Pool Scrub & Multi-DVA / Vdev-Label Self-Healing Repair
//! (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Traverses every reachable block in the pool (vdev labels `L0..L3`, active uberblock
//! ring slots, MOS, active datasets, snapshots, clones, dnode trees, spill blocks, and
//! active ZIL chains), verifies every valid DVA copy's checksum against `bp.cksum`,
//! and optionally self-heals corrupted vdev labels and DVA copies from healthy siblings
//! with read-back verification.

use alloc::collections::BTreeSet;
use alloc::vec;
use alloc::vec::Vec;

use crate::BlockDeviceMut;
use crate::blkptr::{BLKPTR_SIZE, Blkptr, DMU_OT_DNODE, DMU_OT_OBJSET};
use crate::checksum::stamp_label_eck;
use crate::compress::decompress;
use crate::dmu::{DnodePhys, ObjsetPhys};
use crate::error::ZfsError;
use crate::label::{
    VDEV_LABELS, VDEV_PHYS_OFFSET, VDEV_PHYS_SIZE, VDEV_UBERBLOCK_RING_OFFSET, VdevProbe,
    format_vdev_phys, probe_vdev, read_vdev_label, vdev_label_offset,
};
use crate::pool::{DatasetKey, ZfsPool};
use crate::raidz::RaidzVdev;
use crate::uberblock::{Uberblock, uberblock_size_for_ashift};
use crate::zil::{ZIL_HEADER_SIZE, ZilHeader};
use crate::zio::{ZioReadContext, verify_bp_checksum};

/// Summary returned by [`scrub_pool`] and [`scrub_pool_with_keys`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScrubReport {
    /// Total valid vdev labels (`0..=4`) across `L0..L3` after scrub (including any healed labels).
    pub valid_labels: usize,
    /// Total corrupted vdev labels (`L0..L3`) self-healed from a healthy sibling label.
    pub repaired_labels: usize,
    /// Number of unique non-hole, non-embedded block pointers inspected.
    pub blocks_examined: u64,
    /// Total logical bytes across unique examined blocks.
    pub bytes_examined: u64,
    /// Total individual DVA copies verified across all examined blocks.
    pub dvas_checked: u64,
    /// Total DVA copies that failed checksum verification.
    pub checksum_errors: u64,
    /// Total DVA copies that failed device read I/O.
    pub io_errors: u64,
    /// Total corrupted DVA copies repaired from a healthy sibling DVA.
    pub repaired_dvas: u64,
    /// Total physical bytes written while repairing corrupted labels or DVA copies.
    pub repaired_bytes: u64,
    /// Blocks where zero DVA copies passed verification (cannot be self-healed).
    pub unrecoverable_errors: u64,
    /// Number of user datasets scanned.
    pub datasets_scanned: usize,
    /// Number of snapshots scanned.
    pub snapshots_scanned: usize,
    /// Encrypted datasets and snapshots skipped because no key was supplied.
    pub locked_objsets: usize,
}

impl ScrubReport {
    /// Returns `true` if all 4 labels are valid, no locked objsets were skipped,
    /// and all detected errors were successfully repaired.
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.valid_labels == VDEV_LABELS
            && self.locked_objsets == 0
            && self.unrecoverable_errors == 0
            && self.io_errors == 0
            && self.checksum_errors == self.repaired_dvas
    }

    /// Apply a single block's scrub outcome monotonically to this report.
    ///
    /// Shared single-source-of-truth state transition checked by `ZFS-FV` Kani proofs.
    pub const fn apply_bp_outcome(
        &mut self,
        valid_mask: u8,
        good_mask: u8,
        lsize: u64,
        psize: u64,
        repair: bool,
    ) {
        let (checked, bad_cnt, rep_cnt, unrec) =
            evaluate_bp_scrub_outcome(valid_mask, good_mask, repair);
        if checked == 0 {
            return;
        }
        self.blocks_examined = self.blocks_examined.saturating_add(1);
        self.bytes_examined = self.bytes_examined.saturating_add(lsize);
        self.dvas_checked = self.dvas_checked.saturating_add(checked);
        self.checksum_errors = self.checksum_errors.saturating_add(bad_cnt);
        self.repaired_dvas = self.repaired_dvas.saturating_add(rep_cnt);
        self.repaired_bytes = self
            .repaired_bytes
            .saturating_add(rep_cnt.saturating_mul(psize));
        self.unrecoverable_errors = self.unrecoverable_errors.saturating_add(unrec);
    }

    /// Core monotonicity & soundness invariants that hold after every scrub step.
    #[must_use]
    pub const fn invariants_hold(&self) -> bool {
        self.valid_labels <= VDEV_LABELS
            && self.repaired_labels <= self.valid_labels
            && self.repaired_dvas <= self.checksum_errors
            && self.checksum_errors <= self.dvas_checked
            && self.unrecoverable_errors <= self.blocks_examined
    }
}

/// Pure single-BP scrub transition accounting used by [`scrub_pool`] and Kani
/// `ZFS-FV` monotonicity proofs.
///
/// Given a `valid_mask` (bits `0..3` indicating which DVA slots are valid) and
/// `good_mask` (subset of `valid_mask` indicating which DVA slots pass checksum),
/// returns `(checked, bad, repaired, unrecoverable)`.
#[must_use]
pub const fn evaluate_bp_scrub_outcome(
    valid_mask: u8,
    good_mask: u8,
    repair: bool,
) -> (u64, u64, u64, u64) {
    let valid = valid_mask & 0x07;
    let good = good_mask & valid;
    let bad = valid & !good;

    let checked = valid.count_ones() as u64;
    let bad_count = bad.count_ones() as u64;
    let good_count = good.count_ones() as u64;

    if checked == 0 {
        return (0, 0, 0, 0);
    }
    if good_count == 0 {
        (checked, bad_count, 0, 1)
    } else if repair && bad_count > 0 {
        (checked, bad_count, bad_count, 0)
    } else {
        (checked, bad_count, 0, 0)
    }
}

/// Scrub the pool on `dev`, checking all 4 vdev labels (`L0..L3`), MOS metadata,
/// and all reachable datasets, snapshots, clones, and active ZIL chains.
///
/// When `repair` is `true`, corrupted vdev labels (`L0..L3`) and corrupted DVA
/// copies are overwritten from verified healthy siblings with read-back verification.
pub fn scrub_pool<D: BlockDeviceMut>(dev: &mut D, repair: bool) -> Result<ScrubReport, ZfsError> {
    scrub_pool_with_keys(dev, repair, &[])
}

/// Scrub the pool on `dev` with optional per-dataset decryption keys (allowing
/// encrypted datasets/snapshots to be traversed into their child indirect/dnode blocks).
pub fn scrub_pool_with_keys<D: BlockDeviceMut>(
    dev: &mut D,
    repair: bool,
    keys: &[(&str, DatasetKey<'_>)],
) -> Result<ScrubReport, ZfsError> {
    let probe: VdevProbe = probe_vdev(dev)?;
    scrub_pool_with_probe(dev, &probe, repair, keys)
}

/// Scrub an already-opened [`RaidzVdev`] pool, verifying labels per-leaf (preserving each
/// leaf's canonical child GUID on repair) and auditing/self-healing all data & parity stripes.
pub fn scrub_raidz_pool<D: BlockDeviceMut>(
    raidz: &mut RaidzVdev<D>,
    repair: bool,
    keys: &[(&str, DatasetKey<'_>)],
) -> Result<ScrubReport, ZfsError> {
    let probe = raidz.leaf_probe().clone();
    let (valid_labels, repaired_labels, repaired_label_bytes) =
        raidz.scrub_and_repair_labels(repair)?;
    let mut report = ScrubReport {
        valid_labels,
        repaired_labels,
        repaired_bytes: repaired_label_bytes,
        ..ScrubReport::default()
    };
    scrub_pool_with_probe_and_report(raidz, &probe, repair, false, keys, &mut report)?;
    Ok(report)
}

/// Scrub a pool using a pre-elected [`VdevProbe`] (used for single-vdev and multi-disk RAIDZ pools).
pub fn scrub_pool_with_probe<D: BlockDeviceMut>(
    dev: &mut D,
    probe: &VdevProbe,
    repair: bool,
    keys: &[(&str, DatasetKey<'_>)],
) -> Result<ScrubReport, ZfsError> {
    let mut report = ScrubReport {
        valid_labels: probe.valid_label_count(),
        ..ScrubReport::default()
    };
    scrub_pool_with_probe_and_report(dev, probe, repair, true, keys, &mut report)?;
    Ok(report)
}

fn scrub_pool_with_probe_and_report<D: BlockDeviceMut>(
    dev: &mut D,
    probe: &VdevProbe,
    repair: bool,
    heal_labels_via_dev: bool,
    keys: &[(&str, DatasetKey<'_>)],
    report: &mut ScrubReport,
) -> Result<(), ZfsError> {
    // 0. Optionally self-heal single-vdev labels (RAIDZ pools heal per-leaf prior to this call).
    if repair && heal_labels_via_dev {
        heal_vdev_labels(dev, probe, report)?;
    }

    let mut visited: BTreeSet<(u64, u64, u64)> = BTreeSet::new();
    let rootbp = probe.active_uberblock.uberblock.rootbp;

    // 1. Scrub MOS rootbp and MOS meta_dnode tree.
    let mut mos_ctx = ZioReadContext::default();
    let Some(mos_bytes) =
        scrub_and_decode_bp(dev, &rootbp, &mos_ctx, repair, &mut visited, report)?
    else {
        return Ok(());
    };
    let mos = ObjsetPhys::parse(&mos_bytes, rootbp.byte_order())?;

    // Check pool checksum_salt for any BLAKE3 blocks.
    if let Ok(salt) = crate::dmu::read_mos_directory_info(dev, &mos) {
        mos_ctx.checksum_salt = salt.1;
    }

    scrub_dnode_tree(
        dev,
        &mos.meta_dnode,
        &mos_ctx,
        repair,
        &mut visited,
        report,
        true,
    )?;

    // 2. Discover datasets and snapshots via ZfsPool, then scrub each objset tree.
    let (datasets, snap_specs) = {
        let pool = ZfsPool::open_with_probe(&*dev, probe.clone())?;
        let ds_list = pool.list_datasets()?;
        let mut snaps = Vec::new();
        for ds in &ds_list {
            for snap in pool.list_snapshots(&ds.name)? {
                snaps.push((ds.name.clone(), snap.name));
            }
        }
        (ds_list, snaps)
    };

    let open_for_scrub = |device: &D, name: &str| {
        let lookup = |spec: &str| keys.iter().find(|(n, _)| *n == spec).map(|(_, k)| *k);
        let key = lookup(name)
            .or_else(|| name.split_once('@').and_then(|(base, _)| lookup(base)))
            .unwrap_or_default();
        let pool = ZfsPool::open_with_probe(device, probe.clone())?;
        match pool.open_dataset(name, key) {
            Err(ZfsError::MissingEncryptionKey) if matches!(key, DatasetKey::None) => Ok(None),
            result => result.map(Some),
        }
    };

    for ds in &datasets {
        if let Some(opened) = open_for_scrub(dev, &ds.name)? {
            report.datasets_scanned += 1;
            let ds_ctx = opened.zio_context();
            let ds_bp = opened.dsl_dataset.bp;
            if let Some(ds_bytes) =
                scrub_and_decode_bp(dev, &ds_bp, &ds_ctx, repair, &mut visited, report)?
            {
                let objset = ObjsetPhys::parse(&ds_bytes, ds_bp.byte_order())?;
                if ds_bytes.len() >= 512 + ZIL_HEADER_SIZE
                    && let Ok(zh) =
                        ZilHeader::parse(&ds_bytes[512..512 + ZIL_HEADER_SIZE], ds_bp.byte_order())
                    && zh.has_active_log()
                {
                    let _ = scrub_zil_chain(dev, &zh, repair, &mut visited, report);
                }
                scrub_dnode_tree(
                    dev,
                    &objset.meta_dnode,
                    &ds_ctx,
                    repair,
                    &mut visited,
                    report,
                    true,
                )?;
            }
        } else {
            report.locked_objsets += 1;
        }
    }

    for (ds_name, snap_name) in &snap_specs {
        let spec = alloc::format!("{ds_name}@{snap_name}");
        if let Some(opened) = open_for_scrub(dev, &spec)? {
            report.snapshots_scanned += 1;
            let ds_ctx = opened.zio_context();
            let ds_bp = opened.dsl_dataset.bp;
            if let Some(ds_bytes) =
                scrub_and_decode_bp(dev, &ds_bp, &ds_ctx, repair, &mut visited, report)?
            {
                let objset = ObjsetPhys::parse(&ds_bytes, ds_bp.byte_order())?;
                scrub_dnode_tree(
                    dev,
                    &objset.meta_dnode,
                    &ds_ctx,
                    repair,
                    &mut visited,
                    report,
                    true,
                )?;
            }
        } else {
            report.locked_objsets += 1;
        }
    }

    if report.repaired_dvas > 0 || report.repaired_labels > 0 {
        dev.flush()?;
    }

    Ok(())
}

/// Repair any invalid `vl_vdev_phys` label (`L0..L3`) and any missing/corrupt active
/// uberblock slot across `L0..L3` using the verified `best_label` and `active_uberblock`.
fn heal_vdev_labels<D: BlockDeviceMut>(
    dev: &mut D,
    probe: &VdevProbe,
    report: &mut ScrubReport,
) -> Result<(), ZfsError> {
    let best = probe.best_label();
    let ub = probe.active_uberblock.uberblock;
    let ub_endian = probe.active_uberblock.endian;
    let ub_slot_idx = probe.active_uberblock.slot_index;
    let ub_size = uberblock_size_for_ashift(probe.ashift);

    // Read raw verified sibling `vl_vdev_phys` bytes once so label healing preserves
    // exact on-disk XDR layout & unknown future keys losslessly before re-stamping ECK.
    let mut best_raw_phys = vec![0u8; VDEV_PHYS_SIZE];
    let have_best_raw = dev.read_at(best.phys_offset, &mut best_raw_phys).is_ok();

    for idx in 0..VDEV_LABELS {
        let mut label_healed = false;
        if probe.label_results[idx].is_err() {
            let phys_off = vdev_label_offset(probe.aligned_psize, idx, VDEV_PHYS_OFFSET as u64)?;
            let phys_bytes = if have_best_raw {
                let mut cloned = best_raw_phys.clone();
                stamp_label_eck(&mut cloned, phys_off, best.endian)?;
                cloned
            } else {
                format_vdev_phys(&best.raw_nvlist, phys_off, best.endian)?
            };
            dev.write_at(phys_off, &phys_bytes)?;
            if read_vdev_label(dev, idx).is_ok() {
                label_healed = true;
                report.repaired_labels += 1;
                report.valid_labels += 1;
                report.repaired_bytes += VDEV_PHYS_SIZE as u64;
            }
        }

        // Also ensure the active uberblock slot in this label matches the elected uberblock.
        let slot_inner = (VDEV_UBERBLOCK_RING_OFFSET + ub_slot_idx * ub_size) as u64;
        let slot_off = vdev_label_offset(probe.aligned_psize, idx, slot_inner)?;
        let mut cur_slot = vec![0u8; ub_size];
        let needs_ub_heal = if dev.read_at(slot_off, &mut cur_slot).is_err() {
            true
        } else {
            match Uberblock::parse_and_verify_slot(&cur_slot, slot_off) {
                Ok((parsed, _, _)) => parsed.txg < ub.txg || parsed.rootbp != ub.rootbp,
                Err(_) => true,
            }
        };
        if needs_ub_heal || label_healed {
            let mut new_slot = vec![0u8; ub_size];
            ub.write_slot(&mut new_slot, slot_off, ub_endian)?;
            dev.write_at(slot_off, &new_slot)?;
            report.repaired_bytes += ub_size as u64;
        }
    }
    Ok(())
}

fn scrub_zil_chain<D: BlockDeviceMut>(
    dev: &mut D,
    zh: &ZilHeader,
    repair: bool,
    visited: &mut BTreeSet<(u64, u64, u64)>,
    report: &mut ScrubReport,
) -> Result<(), ZfsError> {
    let mut cur = zh.zh_log;
    let mut steps = 0usize;
    while !cur.is_hole() && steps < 1024 {
        steps += 1;
        let key = (
            cur.dva[0].words[0],
            cur.dva[0].words[1],
            cur.logical_birth(),
        );
        if !visited.insert(key) {
            break;
        }
        let psize = cur.psize() as usize;
        let dva0 = cur.dva[0];
        if !dva0.is_valid() {
            break;
        }
        let Some(phys) = dva0.physical_offset() else {
            break;
        };
        let mut blk = vec![0u8; psize];
        if dev.read_at(phys, &mut blk).is_err() {
            break;
        }
        report.blocks_examined += 1;
        report.bytes_examined += cur.lsize();
        report.dvas_checked += 1;
        let Ok((next_bp, _)) =
            crate::zil::parse_and_verify_zil_block(&blk, cur.cksum, cur.byte_order())
        else {
            // Try DVA[1] failover if present
            if cur.dva[1].is_valid()
                && let Some(p1) = cur.dva[1].physical_offset()
            {
                let mut blk1 = vec![0u8; psize];
                if dev.read_at(p1, &mut blk1).is_ok()
                    && let Ok((nbp, _)) =
                        crate::zil::parse_and_verify_zil_block(&blk1, cur.cksum, cur.byte_order())
                {
                    report.dvas_checked += 1;
                    report.checksum_errors += 1;
                    if repair && dev.write_at(phys, &blk1).is_ok() {
                        report.repaired_dvas += 1;
                        report.repaired_bytes += psize as u64;
                    }
                    cur = nbp;
                    continue;
                }
            }
            break;
        };
        cur = next_bp;
    }
    Ok(())
}

/// Scrub all blocks of `dnode` (indirect levels + level-0 blocks + spill block).
/// When `is_meta_dnode` is `true`, also parses every allocated dnode slot inside
/// each level-0 dnode block and recursively scrubs its block tree.
fn scrub_dnode_tree<D: BlockDeviceMut>(
    dev: &mut D,
    dnode: &DnodePhys,
    ctx: &ZioReadContext<'_>,
    repair: bool,
    visited: &mut BTreeSet<(u64, u64, u64)>,
    report: &mut ScrubReport,
    is_meta_dnode: bool,
) -> Result<(), ZfsError> {
    for &bp in &dnode.blkptrs {
        scrub_bp_recursive(dev, &bp, ctx, repair, visited, report, is_meta_dnode)?;
    }
    if let Some(spill_bp) = &dnode.spill_bp {
        scrub_bp_recursive(dev, spill_bp, ctx, repair, visited, report, false)?;
    }
    Ok(())
}

fn scrub_bp_recursive<D: BlockDeviceMut>(
    dev: &mut D,
    bp: &Blkptr,
    ctx: &ZioReadContext<'_>,
    repair: bool,
    visited: &mut BTreeSet<(u64, u64, u64)>,
    report: &mut ScrubReport,
    is_meta_dnode_leaf: bool,
) -> Result<(), ZfsError> {
    if bp.is_hole() || bp.is_embedded() {
        return Ok(());
    }
    let key = (bp.dva[0].words[0], bp.dva[0].words[1], bp.logical_birth());
    if !visited.insert(key) {
        return Ok(());
    }

    let need_payload = bp.level() > 0 || is_meta_dnode_leaf;
    let decoded = if need_payload {
        scrub_and_decode_bp_no_visit(dev, bp, ctx, repair, report)?
    } else if bp.is_gang() {
        report.blocks_examined += 1;
        report.bytes_examined += bp.lsize();
        report.dvas_checked += 1;
        if crate::zio::read_block(dev, bp, ctx).is_err() {
            report.checksum_errors += 1;
            report.unrecoverable_errors += 1;
        }
        None
    } else {
        scrub_raw_bp_dvas(dev, bp, ctx, repair, report)?;
        None
    };

    if let Some(data) = decoded {
        if bp.level() > 0 {
            let bo = bp.byte_order();
            for chunk in data.as_chunks::<BLKPTR_SIZE>().0 {
                let child_bp = Blkptr::from_bytes(chunk, bo);
                scrub_bp_recursive(
                    dev,
                    &child_bp,
                    ctx,
                    repair,
                    visited,
                    report,
                    is_meta_dnode_leaf,
                )?;
            }
        } else if is_meta_dnode_leaf {
            let bo = bp.byte_order();
            let mut off = 0usize;
            while off + 512 <= data.len() {
                if data[off] != 0
                    && let Ok(dn) = DnodePhys::parse(&data[off..], bo)
                {
                    scrub_dnode_tree(dev, &dn, ctx, repair, visited, report, false)?;
                    off += (dn.dn_extra_slots as usize + 1) * 512;
                    continue;
                }
                off += 512;
            }
        }
    }

    Ok(())
}

fn scrub_and_decode_bp<D: BlockDeviceMut>(
    dev: &mut D,
    bp: &Blkptr,
    ctx: &ZioReadContext<'_>,
    repair: bool,
    visited: &mut BTreeSet<(u64, u64, u64)>,
    report: &mut ScrubReport,
) -> Result<Option<Vec<u8>>, ZfsError> {
    if bp.is_hole() || bp.is_embedded() {
        return Ok(None);
    }
    let key = (bp.dva[0].words[0], bp.dva[0].words[1], bp.logical_birth());
    if !visited.insert(key) {
        return Ok(None);
    }
    scrub_and_decode_bp_no_visit(dev, bp, ctx, repair, report)
}

fn scrub_raw_bp_dvas<D: BlockDeviceMut>(
    dev: &mut D,
    bp: &Blkptr,
    ctx: &ZioReadContext<'_>,
    repair: bool,
    report: &mut ScrubReport,
) -> Result<Option<Vec<u8>>, ZfsError> {
    let psize = bp.psize() as usize;
    let cksum_algo = bp
        .checksum()
        .ok_or_else(|| ZfsError::UnsupportedChecksum(bp.checksum_raw()))?;
    let max_dvas = if bp.is_encrypted() { 2 } else { 3 };

    let mut good_phys: Option<Vec<u8>> = None;
    let mut bad_dvas: Vec<crate::blkptr::Dva> = Vec::new();
    let mut valid_mask = 0u8;
    let mut good_mask = 0u8;

    let mut used_compound_scrub = false;
    let mut compound_checksum_errors = 0u64;
    let mut compound_repaired = 0u64;
    for dva_idx in 0..max_dvas {
        let dva = bp.dva[dva_idx];
        if !dva.is_valid() {
            continue;
        }
        valid_mask |= 1u8 << dva_idx;
        if let Some(res) = dev.scrub_dva_bytes(&dva, psize, repair, &mut |cand| {
            verify_bp_checksum(bp, cksum_algo, cand, ctx.checksum_salt.as_ref()).is_ok()
        }) {
            used_compound_scrub = true;
            match res {
                Ok(out) => {
                    good_mask |= 1u8 << dva_idx;
                    report.io_errors += out.io_errors;
                    compound_checksum_errors += out.checksum_errors;
                    compound_repaired += out.repaired_cols;
                    report.repaired_bytes += out.repaired_bytes;
                    if good_phys.is_none() {
                        good_phys = Some(out.payload);
                    }
                }
                Err(_e) => {
                    compound_checksum_errors += 1;
                    bad_dvas.push(dva);
                }
            }
            continue;
        }
        let Some(phys) = dva.physical_offset() else {
            report.io_errors += 1;
            bad_dvas.push(dva);
            continue;
        };
        let mut buf = vec![0u8; psize];
        if dev.read_at(phys, &mut buf).is_err() {
            report.io_errors += 1;
            bad_dvas.push(dva);
            continue;
        }
        if verify_bp_checksum(bp, cksum_algo, &buf, ctx.checksum_salt.as_ref()).is_err() {
            bad_dvas.push(dva);
            continue;
        }
        good_mask |= 1u8 << dva_idx;
        if good_phys.is_none() {
            good_phys = Some(buf);
        }
    }

    // Track checksum/unrecoverable counts via the pure outcome evaluator.
    let (checked, bad_cnt, _rep_est, unrec) =
        evaluate_bp_scrub_outcome(valid_mask, good_mask, false);
    report.blocks_examined += 1;
    report.bytes_examined += bp.lsize();
    report.dvas_checked += checked;
    if used_compound_scrub {
        report.checksum_errors += compound_checksum_errors;
        report.repaired_dvas += compound_repaired;
    } else {
        report.checksum_errors += bad_cnt;
    }
    report.unrecoverable_errors += unrec;

    if repair
        && !bad_dvas.is_empty()
        && let Some(ref healthy) = good_phys
    {
        for bad in bad_dvas {
            if bad.is_gang() {
                continue;
            }
            if let Some(phys) = bad.physical_offset()
                && dev.write_at(phys, healthy).is_ok()
            {
                let mut verify_buf = vec![0u8; psize];
                let verified = if let Some(res) = dev.read_dva_validated(&bad, psize, &mut |cand| {
                    verify_bp_checksum(bp, cksum_algo, cand, ctx.checksum_salt.as_ref()).is_ok()
                }) {
                    res.is_ok()
                } else {
                    dev.read_at(phys, &mut verify_buf).is_ok()
                        && verify_bp_checksum(
                            bp,
                            cksum_algo,
                            &verify_buf,
                            ctx.checksum_salt.as_ref(),
                        )
                        .is_ok()
                };
                if verified {
                    report.repaired_dvas += 1;
                    report.repaired_bytes += psize as u64;
                }
            }
        }
    }

    Ok(good_phys)
}

fn scrub_and_decode_bp_no_visit<D: BlockDeviceMut>(
    dev: &mut D,
    bp: &Blkptr,
    ctx: &ZioReadContext<'_>,
    repair: bool,
    report: &mut ScrubReport,
) -> Result<Option<Vec<u8>>, ZfsError> {
    if bp.is_gang() {
        report.blocks_examined += 1;
        report.bytes_examined += bp.lsize();
        report.dvas_checked += 1;
        return match crate::zio::read_block(dev, bp, ctx) {
            Ok(res) => Ok(Some(res.data)),
            Err(_) => {
                report.checksum_errors += 1;
                report.unrecoverable_errors += 1;
                Ok(None)
            }
        };
    }

    let Some(phys_bytes) = scrub_raw_bp_dvas(dev, bp, ctx, repair, report)? else {
        return Ok(None);
    };

    let lsize = bp.lsize() as usize;
    let comp_algo = bp
        .compression()
        .ok_or_else(|| ZfsError::UnsupportedCompression(bp.compression_raw()))?;

    let post_crypt = if bp.is_encrypted() {
        let Some(key) = ctx.crypt_key else {
            return Ok(None);
        };
        let (salt, iv, mac) = crate::crypto::decode_bp_crypt_params(bp);
        if bp.object_type() == DMU_OT_DNODE {
            match key.decrypt_dnode_block(&salt, &iv, &mac, bp.byte_order(), &phys_bytes) {
                Ok(v) => v,
                Err(_) => {
                    report.unrecoverable_errors += 1;
                    return Ok(None);
                }
            }
        } else {
            match key.decrypt_normal_block(&salt, &iv, &mac, &phys_bytes) {
                Ok(v) => v,
                Err(_) => {
                    report.unrecoverable_errors += 1;
                    return Ok(None);
                }
            }
        }
    } else if bp.is_authenticated() && bp.object_type() != DMU_OT_OBJSET {
        let Some(key) = ctx.crypt_key else {
            return Ok(None);
        };
        let mac = crate::crypto::decode_bp_mac(bp);
        if key.verify_authenticated_block(&phys_bytes, &mac).is_err() {
            report.unrecoverable_errors += 1;
            return Ok(None);
        }
        phys_bytes
    } else {
        phys_bytes
    };

    let data = decompress(comp_algo, &post_crypt, lsize)?;
    if bp.object_type() == DMU_OT_OBJSET
        && bp.uses_crypt()
        && let Some(key) = ctx.crypt_key
        && key.verify_objset_hmacs(&data, bp.byte_order()).is_err()
    {
        report.unrecoverable_errors += 1;
        return Ok(None);
    }

    Ok(Some(data))
}
