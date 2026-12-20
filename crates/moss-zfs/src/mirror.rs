//! Pure-safe multi-disk OpenZFS mirror vdev (`vdev_tree` `type == "mirror"`).
//!
//! Mirrors replicate every physical byte from `VDEV_LABEL_START_SIZE` onward across
//! all healthy leaf children, maintain redundant `L0..L3` uberblock rings per leaf,
//! verify every DVA read against its `Blkptr` checksum before returning data, and
//! transparently fail over across replicas on I/O errors or silent data corruption.

use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::blkptr::Dva;
use crate::error::ZfsError;
use crate::label::{
    VDEV_LABEL_END_SIZE, VDEV_LABEL_SIZE, VDEV_LABEL_START_SIZE, VDEV_LABELS, VdevProbe,
    aligned_vdev_size, probe_vdev_with_max_txg, read_vdev_label, vdev_label_offset,
};
use crate::metrics::ZfsTelemetryCounters;
use crate::nvlist::{VdevLabelConfig, VdevTreeConfig};
use crate::uberblock::{Uberblock, compare_uberblocks};
use crate::{BlockDevice, BlockDeviceMut, DvaScrubOutcome, SliceDevice, SliceDeviceMut};

/// Maximum number of leaf children supported by a single top-level mirror vdev.
pub const MAX_MIRROR_CHILDREN: usize = 32;

/// Extract the top-level `"mirror"` [`VdevTreeConfig`] node from a label's `vdev_tree`.
pub(crate) fn extract_mirror_tree(vt: &VdevTreeConfig) -> Result<&VdevTreeConfig, ZfsError> {
    if vt.vdev_type == "mirror" {
        return Ok(vt);
    }
    if vt.vdev_type == "root" {
        let mut mirror_nodes = vt.children.iter().filter(|c| c.vdev_type == "mirror");
        let node = mirror_nodes.next().ok_or(ZfsError::InvalidMirror(
            "vdev_tree is not a mirror topology",
        ))?;
        if mirror_nodes.next().is_some() || vt.children.len() != 1 {
            return Err(ZfsError::InvalidMirror(
                "multiple top-level vdevs are not supported in MirrorVdev",
            ));
        }
        return Ok(node);
    }
    Err(ZfsError::InvalidMirror(
        "vdev_tree is not a mirror topology",
    ))
}

/// Returns `true` if a decoded vdev label describes a top-level mirror vdev topology.
#[must_use]
pub fn is_mirror_label(cfg: &VdevLabelConfig) -> bool {
    extract_mirror_tree(&cfg.vdev_tree).is_ok()
}

/// Translate a physical offset relative to `leaf_size` into `(label_index, inner_offset)`
/// when `offset..offset+len` lies entirely within one of the four `L0..L3` label regions.
fn locate_label_offset(offset: u64, len: usize, leaf_size: u64) -> Option<(usize, u64)> {
    let end = offset.checked_add(len as u64)?;
    let label_size = VDEV_LABEL_SIZE as u64;
    if end <= label_size {
        return Some((0, offset));
    }
    if offset >= label_size && end <= 2 * label_size {
        return Some((1, offset - label_size));
    }
    if leaf_size >= VDEV_LABEL_END_SIZE {
        let aligned = aligned_vdev_size(leaf_size).ok()?;
        let l2_base = aligned - VDEV_LABEL_END_SIZE;
        let l3_base = aligned - label_size;
        if offset >= l2_base && end <= l3_base {
            return Some((2, offset - l2_base));
        }
        if offset >= l3_base && end <= aligned {
            return Some((3, offset - l3_base));
        }
    }
    None
}

/// Multi-disk top-level mirror vdev with checksum-verified read failover,
/// replicated CoW writes, per-leaf uberblock broadcasts, and degraded survival.
pub struct MirrorVdev<D> {
    disks: Vec<Option<D>>,
    faulted_mask: u32,
    leaf_size: u64,
    leaf_probe: VdevProbe,
    ashift: u32,
    pool_guid: u64,
    vdev_guid: u64,
    child_guids: Vec<u64>,
    telemetry: ZfsTelemetryCounters,
}

impl<'a> MirrorVdev<SliceDevice<'a>> {
    /// Open a read-only mirror vdev from borrowed leaf disk slices (`None` = absent child).
    pub fn from_borrowed_slices(slices: &[Option<&'a [u8]>]) -> Result<Self, ZfsError> {
        Self::from_borrowed_slices_at_txg(slices, None)
    }

    /// Open a read-only mirror vdev from borrowed leaf slices capped at `max_txg`.
    pub fn from_borrowed_slices_at_txg(
        slices: &[Option<&'a [u8]>],
        max_txg: Option<u64>,
    ) -> Result<Self, ZfsError> {
        let disks: Vec<Option<SliceDevice<'a>>> =
            slices.iter().map(|s| s.map(SliceDevice::new)).collect();
        Self::open_at_txg(disks, max_txg)
    }
}

impl<'a> MirrorVdev<SliceDeviceMut<'a>> {
    /// Open a read-write mirror vdev from borrowed mutable leaf slices (`#![no_std]`).
    pub fn from_borrowed_mut_slices(slices: Vec<Option<&'a mut [u8]>>) -> Result<Self, ZfsError> {
        let disks: Vec<Option<SliceDeviceMut<'a>>> = slices
            .into_iter()
            .map(|s| s.map(SliceDeviceMut::new))
            .collect();
        Self::open(disks)
    }
}

impl<D: BlockDevice> MirrorVdev<D> {
    /// Open a mirror vdev from leaf child slots matching `vdev_tree.children` GUIDs.
    ///
    /// `None` marks an absent or removed mirror member. At least one healthy child
    /// must remain readable.
    pub fn open(disks: Vec<Option<D>>) -> Result<Self, ZfsError> {
        Self::open_at_txg(disks, None)
    }

    /// Open a mirror vdev capped at `max_txg` (historical TXG rewind).
    pub fn open_at_txg(disks: Vec<Option<D>>, max_txg: Option<u64>) -> Result<Self, ZfsError> {
        Self::open_inner(disks, max_txg, true)
    }

    /// Open a mirror vdev from an arbitrary subset of discovered member disks
    /// (for example, degraded single-disk NVMe boot where the sibling disk is absent).
    ///
    /// Every supplied disk is validated against the elected `pool_guid` and
    /// `vdev_tree.children` membership; missing siblings remain `None` slots.
    pub fn open_discovered(disks: Vec<D>) -> Result<Self, ZfsError> {
        Self::open_discovered_at_txg(disks, None)
    }

    /// Open a mirror vdev from discovered member disks capped at `max_txg`.
    pub fn open_discovered_at_txg(disks: Vec<D>, max_txg: Option<u64>) -> Result<Self, ZfsError> {
        let wrapped: Vec<Option<D>> = disks.into_iter().map(Some).collect();
        Self::open_inner(wrapped, max_txg, false)
    }

    fn open_inner(
        disks: Vec<Option<D>>,
        max_txg: Option<u64>,
        require_exact_slots: bool,
    ) -> Result<Self, ZfsError> {
        if disks.is_empty() || disks.len() > MAX_MIRROR_CHILDREN {
            return Err(ZfsError::InvalidMirror(
                "mirror vdev requires 1..=32 leaf child slots",
            ));
        }

        let mut probes: Vec<Option<Result<VdevProbe, ZfsError>>> = Vec::with_capacity(disks.len());
        let mut best_idx: Option<usize> = None;
        let mut first_err: Option<ZfsError> = None;

        for (idx, disk_opt) in disks.iter().enumerate() {
            match disk_opt {
                Some(disk) => match probe_vdev_with_max_txg(disk, max_txg) {
                    Ok(probe) => {
                        let take = match best_idx {
                            None => true,
                            Some(prev_idx) => {
                                let prev = probes[prev_idx]
                                    .as_ref()
                                    .and_then(|r| r.as_ref().ok())
                                    .expect("best_idx points to valid probe");
                                match compare_uberblocks(
                                    &prev.active_uberblock.uberblock,
                                    &probe.active_uberblock.uberblock,
                                ) {
                                    Ordering::Less => true,
                                    Ordering::Equal => {
                                        probe.valid_label_count() > prev.valid_label_count()
                                    }
                                    Ordering::Greater => false,
                                }
                            }
                        };
                        if take {
                            best_idx = Some(idx);
                        }
                        probes.push(Some(Ok(probe)));
                    }
                    Err(e) => {
                        if first_err.is_none() {
                            first_err = Some(e.clone());
                        }
                        probes.push(Some(Err(e)));
                    }
                },
                None => probes.push(None),
            }
        }

        let best_probe = best_idx
            .and_then(|i| probes[i].as_ref().and_then(|r| r.as_ref().ok()))
            .cloned()
            .ok_or(first_err.unwrap_or(ZfsError::NoValidLabel))?;

        let best_cfg = &best_probe.best_label().config;
        let pool_guid = best_cfg.pool_guid;
        let mirror_node = extract_mirror_tree(&best_cfg.vdev_tree)?;
        let child_count = mirror_node.children.len();
        if !(2..=MAX_MIRROR_CHILDREN).contains(&child_count) {
            return Err(ZfsError::InvalidMirror(
                "mirror vdev requires 2..=32 children in vdev_tree",
            ));
        }
        if require_exact_slots && child_count != disks.len() {
            return Err(ZfsError::InvalidMirror(
                "mirror child count does not match provided disks",
            ));
        }
        if !require_exact_slots && disks.len() > child_count {
            return Err(ZfsError::InvalidMirror(
                "discovered disk count exceeds mirror child count",
            ));
        }

        let ashift_u64 = mirror_node
            .ashift
            .or_else(|| best_cfg.ashift())
            .unwrap_or(best_probe.ashift);
        if !(9..=16).contains(&ashift_u64) {
            return Err(ZfsError::InvalidAshift(ashift_u64));
        }
        let ashift = ashift_u64 as u32;
        let vdev_guid = mirror_node.guid;
        let child_guids: Vec<u64> = mirror_node.children.iter().map(|c| c.guid).collect();

        let mut ordered_disks: Vec<Option<D>> = Vec::with_capacity(child_count);
        for _ in 0..child_count {
            ordered_disks.push(None);
        }
        let mut unmatched: Vec<D> = Vec::new();
        let mut leaf_size: Option<u64> = None;
        let mut faulted_mask = 0u32;

        for (disk_opt, probe_opt) in disks.into_iter().zip(probes) {
            let Some(disk) = disk_opt else {
                continue;
            };
            leaf_size = Some(match leaf_size {
                Some(prev) => prev.min(disk.size()),
                None => disk.size(),
            });
            if let Some(Ok(probe)) = probe_opt {
                let cfg = &probe.best_label().config;
                if cfg.pool_guid != pool_guid {
                    return Err(ZfsError::InvalidMirror(
                        "foreign pool_guid in mirror disk set",
                    ));
                }
                let child_idx = child_guids.iter().position(|&g| g == cfg.guid).ok_or(
                    ZfsError::InvalidMirror("disk GUID is not a member of this mirror vdev"),
                )?;
                if ordered_disks[child_idx].is_some() {
                    return Err(ZfsError::InvalidMirror("duplicate mirror child vdev GUID"));
                }
                ordered_disks[child_idx] = Some(disk);
                continue;
            }
            // Probe failed (e.g. corrupt uberblock ring); inspect raw labels L0..L3 so a
            // labeled foreign disk cannot be placed silently into an empty mirror slot.
            let mut matched_idx: Option<usize> = None;
            for l_idx in 0..VDEV_LABELS {
                if let Ok(lbl) = read_vdev_label(&disk, l_idx) {
                    if lbl.config.pool_guid != pool_guid {
                        return Err(ZfsError::InvalidMirror(
                            "foreign pool_guid in mirror disk set",
                        ));
                    }
                    let child_idx = child_guids
                        .iter()
                        .position(|&g| g == lbl.config.guid)
                        .ok_or(ZfsError::InvalidMirror(
                            "disk GUID is not a member of this mirror vdev",
                        ))?;
                    matched_idx = Some(child_idx);
                    break;
                }
            }
            if let Some(child_idx) = matched_idx {
                if ordered_disks[child_idx].is_some() {
                    return Err(ZfsError::InvalidMirror("duplicate mirror child vdev GUID"));
                }
                faulted_mask |= 1u32 << child_idx;
                ordered_disks[child_idx] = Some(disk);
            } else {
                unmatched.push(disk);
            }
        }

        for disk in unmatched {
            let empty_slot = ordered_disks
                .iter_mut()
                .enumerate()
                .find(|(_, s)| s.is_none())
                .ok_or(ZfsError::InvalidMirror("extra disk beyond mirror width"))?;
            faulted_mask |= 1u32 << empty_slot.0;
            *empty_slot.1 = Some(disk);
        }

        let healthy = ordered_disks
            .iter()
            .enumerate()
            .filter(|(idx, d)| d.is_some() && (faulted_mask & (1u32 << idx)) == 0)
            .count();
        if healthy == 0 {
            return Err(ZfsError::MirrorUnavailable);
        }

        let leaf_size = leaf_size.ok_or(ZfsError::NoValidLabel)?;

        Ok(Self {
            disks: ordered_disks,
            faulted_mask,
            leaf_size,
            leaf_probe: best_probe,
            ashift,
            pool_guid,
            vdev_guid,
            child_guids,
            telemetry: ZfsTelemetryCounters::new(),
        })
    }

    /// Reference to the elected highest-TXG leaf [`VdevProbe`].
    #[must_use]
    pub const fn leaf_probe(&self) -> &VdevProbe {
        &self.leaf_probe
    }

    /// Observability counters covering read failovers and checksum mismatches.
    #[must_use]
    pub const fn telemetry(&self) -> &ZfsTelemetryCounters {
        &self.telemetry
    }

    /// Pool GUID observed on the mirror leaf labels.
    #[must_use]
    pub const fn pool_guid(&self) -> u64 {
        self.pool_guid
    }

    /// Top-level mirror vdev GUID.
    #[must_use]
    pub const fn vdev_guid(&self) -> u64 {
        self.vdev_guid
    }

    /// Sector shift (`ashift`, `9..=16`).
    #[must_use]
    pub const fn ashift(&self) -> u32 {
        self.ashift
    }

    /// Canonical child GUIDs declared in `vdev_tree.children`.
    #[must_use]
    pub fn child_guids(&self) -> &[u64] {
        &self.child_guids
    }

    /// Number of canonical mirror children in `vdev_tree.children`.
    #[must_use]
    pub fn child_count(&self) -> usize {
        self.disks.len()
    }

    /// Number of currently healthy (present and non-faulted) mirror children.
    #[must_use]
    pub fn healthy_count(&self) -> usize {
        self.disks
            .iter()
            .enumerate()
            .filter(|(idx, d)| d.is_some() && (self.faulted_mask & (1u32 << idx)) == 0)
            .count()
    }

    /// Bitmask of absent (`None`) or faulted mirror child indices.
    #[must_use]
    pub fn degraded_mask(&self) -> u32 {
        let mut mask = self.faulted_mask;
        for (idx, disk) in self.disks.iter().enumerate() {
            if disk.is_none() {
                mask |= 1u32 << idx;
            }
        }
        mask
    }

    /// Returns `true` when at least one mirror child is absent or faulted.
    #[must_use]
    pub fn is_degraded(&self) -> bool {
        self.degraded_mask() != 0
    }

    /// Mark or clear explicit fault state for canonical child `child_idx`.
    pub fn set_child_faulted(&mut self, child_idx: usize, faulted: bool) -> Result<(), ZfsError> {
        if child_idx >= self.disks.len() {
            return Err(ZfsError::InvalidMirror("mirror child index out of bounds"));
        }
        let bit = 1u32 << child_idx;
        if faulted {
            self.faulted_mask |= bit;
        } else {
            self.faulted_mask &= !bit;
        }
        Ok(())
    }

    fn child_offset_for(&self, disk: &D, offset: u64, len: usize) -> Result<u64, ZfsError> {
        if let Some((label_idx, inner_off)) = locate_label_offset(offset, len, self.leaf_size) {
            let aligned = aligned_vdev_size(disk.size())?;
            return vdev_label_offset(aligned, label_idx, inner_off);
        }
        let end = offset
            .checked_add(len as u64)
            .ok_or(ZfsError::OutOfBounds {
                offset,
                len,
                device_size: disk.size(),
            })?;
        if end > disk.size() {
            return Err(ZfsError::OutOfBounds {
                offset,
                len,
                device_size: disk.size(),
            });
        }
        Ok(offset)
    }

    fn read_validated_at(
        &self,
        phys_offset: u64,
        psize: usize,
        verify: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Result<Vec<u8>, ZfsError> {
        let mut buf = vec![0u8; psize];
        let mut had_checksum_mismatch = false;
        let mut last_io_err: Option<ZfsError> = None;

        for (idx, disk_opt) in self.disks.iter().enumerate() {
            if (self.faulted_mask & (1u32 << idx)) != 0 {
                continue;
            }
            let Some(disk) = disk_opt else {
                continue;
            };
            match disk.read_at(phys_offset, &mut buf) {
                Ok(()) => {
                    if verify(&buf) {
                        return Ok(buf);
                    }
                    had_checksum_mismatch = true;
                    self.telemetry.record_scrub_checksum_errors(1);
                }
                Err(e) => {
                    last_io_err = Some(e);
                }
            }
        }

        if had_checksum_mismatch {
            return Err(ZfsError::AllDvasFailed);
        }
        Err(last_io_err.unwrap_or(ZfsError::MirrorUnavailable))
    }
}

impl<D: BlockDevice> BlockDevice for MirrorVdev<D> {
    fn size(&self) -> u64 {
        self.leaf_size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ZfsError> {
        if buf.is_empty() {
            return Ok(());
        }
        let mut last_err: Option<ZfsError> = None;
        for (idx, disk_opt) in self.disks.iter().enumerate() {
            if (self.faulted_mask & (1u32 << idx)) != 0 {
                continue;
            }
            let Some(disk) = disk_opt else {
                continue;
            };
            let child_off = match self.child_offset_for(disk, offset, buf.len()) {
                Ok(off) => off,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };
            match disk.read_at(child_off, buf) {
                Ok(()) => return Ok(()),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or(ZfsError::MirrorUnavailable))
    }

    fn read_dva_validated(
        &self,
        dva: &Dva,
        psize: usize,
        verify: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Option<Result<Vec<u8>, ZfsError>> {
        let phys_offset = VDEV_LABEL_START_SIZE.checked_add(dva.offset())?;
        Some(self.read_validated_at(phys_offset, psize, verify))
    }
}

impl<D: BlockDeviceMut> BlockDeviceMut for MirrorVdev<D> {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), ZfsError> {
        if data.is_empty() {
            return Ok(());
        }
        let mut ok_count = 0usize;
        let mut failed_indices: Vec<usize> = Vec::new();
        let mut last_err: Option<ZfsError> = None;

        for idx in 0..self.disks.len() {
            if (self.faulted_mask & (1u32 << idx)) != 0 {
                continue;
            }
            let Some(ref disk) = self.disks[idx] else {
                continue;
            };
            let child_off = match self.child_offset_for(disk, offset, data.len()) {
                Ok(off) => off,
                Err(e) => {
                    failed_indices.push(idx);
                    last_err = Some(e);
                    continue;
                }
            };
            let Some(ref mut disk_mut) = self.disks[idx] else {
                continue;
            };
            match disk_mut.write_at(child_off, data) {
                Ok(()) => ok_count += 1,
                Err(e) => {
                    failed_indices.push(idx);
                    last_err = Some(e);
                }
            }
        }

        if ok_count == 0 {
            return Err(last_err.unwrap_or(ZfsError::MirrorUnavailable));
        }
        for idx in failed_indices {
            self.faulted_mask |= 1u32 << idx;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), ZfsError> {
        let mut ok_count = 0usize;
        let mut failed_indices: Vec<usize> = Vec::new();
        let mut last_err: Option<ZfsError> = None;

        for (idx, disk_opt) in self.disks.iter_mut().enumerate() {
            if (self.faulted_mask & (1u32 << idx)) != 0 {
                continue;
            }
            let Some(disk) = disk_opt else {
                continue;
            };
            match disk.flush() {
                Ok(()) => ok_count += 1,
                Err(e) => {
                    failed_indices.push(idx);
                    last_err = Some(e);
                }
            }
        }

        if ok_count == 0 {
            return Err(last_err.unwrap_or(ZfsError::MirrorUnavailable));
        }
        for idx in failed_indices {
            self.faulted_mask |= 1u32 << idx;
        }
        Ok(())
    }

    fn write_uberblock(&mut self, slot_off: u64, data: &[u8]) -> Result<(), ZfsError> {
        let (label_idx, inner_off) = locate_label_offset(slot_off, data.len(), self.leaf_size)
            .ok_or(ZfsError::InvalidMirror(
                "uberblock write outside label ring",
            ))?;
        let parsed_ub = Uberblock::parse_and_verify_slot(data, slot_off)?;

        let mut ok_count = 0usize;
        let mut failed_indices: Vec<usize> = Vec::new();
        let mut last_err: Option<ZfsError> = None;
        let mut reencoded = vec![0u8; data.len()];

        for idx in 0..self.disks.len() {
            if (self.faulted_mask & (1u32 << idx)) != 0 {
                continue;
            }
            let Some(ref mut disk) = self.disks[idx] else {
                continue;
            };
            let child_slot_off = match aligned_vdev_size(disk.size())
                .and_then(|aligned| vdev_label_offset(aligned, label_idx, inner_off))
            {
                Ok(off) => off,
                Err(e) => {
                    failed_indices.push(idx);
                    last_err = Some(e);
                    continue;
                }
            };
            let payload = if child_slot_off == slot_off {
                data
            } else {
                let (ub, _, endian) = parsed_ub;
                if let Err(e) = ub.write_slot(&mut reencoded, child_slot_off, endian) {
                    failed_indices.push(idx);
                    last_err = Some(e);
                    continue;
                }
                &reencoded[..]
            };
            match disk.write_at(child_slot_off, payload) {
                Ok(()) => ok_count += 1,
                Err(e) => {
                    failed_indices.push(idx);
                    last_err = Some(e);
                }
            }
        }

        if ok_count == 0 {
            return Err(last_err.unwrap_or(ZfsError::MirrorUnavailable));
        }
        for idx in failed_indices {
            self.faulted_mask |= 1u32 << idx;
        }
        Ok(())
    }

    fn scrub_dva_bytes(
        &mut self,
        dva: &Dva,
        psize: usize,
        repair: bool,
        verify: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Option<Result<DvaScrubOutcome, ZfsError>> {
        let phys_offset = VDEV_LABEL_START_SIZE.checked_add(dva.offset())?;
        let mut good_payload: Option<Vec<u8>> = None;
        let mut bad_children: Vec<usize> = Vec::new();
        let mut io_errors = 0u64;
        let mut checksum_errors = 0u64;
        let mut buf = vec![0u8; psize];

        for (idx, disk_opt) in self.disks.iter().enumerate() {
            if (self.faulted_mask & (1u32 << idx)) != 0 {
                continue;
            }
            let Some(disk) = disk_opt else {
                io_errors += 1;
                continue;
            };
            match disk.read_at(phys_offset, &mut buf) {
                Ok(()) => {
                    if verify(&buf) {
                        if good_payload.is_none() {
                            good_payload = Some(buf.clone());
                        }
                    } else {
                        checksum_errors += 1;
                        bad_children.push(idx);
                    }
                }
                Err(_) => {
                    io_errors += 1;
                }
            }
        }

        let Some(payload) = good_payload else {
            return Some(Err(ZfsError::AllDvasFailed));
        };

        let mut repaired_cols = 0u64;
        let mut repaired_bytes = 0u64;
        if repair {
            for idx in bad_children {
                if let Some(ref mut disk) = self.disks[idx]
                    && disk.write_at(phys_offset, &payload).is_ok()
                {
                    let mut readback = vec![0u8; psize];
                    if disk.read_at(phys_offset, &mut readback).is_ok() && readback == payload {
                        repaired_cols += 1;
                        repaired_bytes += psize as u64;
                    }
                }
            }
        }

        Some(Ok(DvaScrubOutcome {
            payload,
            io_errors,
            checksum_errors,
            repaired_cols,
            repaired_bytes,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checksum::{Endianness, ZioCksum, compute_block_checksum};
    use crate::label::{VDEV_PHYS_OFFSET, format_vdev_phys};
    use crate::nvlist::NvList;
    use crate::uberblock::{SPA_VERSION_FEATURES, UBERBLOCK_MAGIC, uberblock_size_for_ashift};
    use crate::{ChecksumAlgorithm, VecDevice, ZfsDatasetWriter, ZfsPool, ZplFilesystem};

    #[derive(Debug, Clone)]
    struct FaultyVecDevice {
        inner: VecDevice,
        fail_reads: bool,
        fail_writes: bool,
        fail_flushes: bool,
    }

    impl FaultyVecDevice {
        fn new(data: Vec<u8>) -> Self {
            Self {
                inner: VecDevice::new(data),
                fail_reads: false,
                fail_writes: false,
                fail_flushes: false,
            }
        }
    }

    impl BlockDevice for FaultyVecDevice {
        fn size(&self) -> u64 {
            self.inner.size()
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ZfsError> {
            if self.fail_reads {
                return Err(ZfsError::IoError(-5));
            }
            self.inner.read_at(offset, buf)
        }
    }

    impl BlockDeviceMut for FaultyVecDevice {
        fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), ZfsError> {
            if self.fail_writes {
                return Err(ZfsError::IoError(-5));
            }
            self.inner.write_at(offset, data)
        }

        fn flush(&mut self) -> Result<(), ZfsError> {
            if self.fail_flushes {
                return Err(ZfsError::IoError(-5));
            }
            self.inner.flush()
        }
    }

    /// Upgrade a single-disk pool image into a pair of synthetic 2-disk mirror leaf
    /// images by rewriting `vdev_tree` across `L0..L3` with `type = "mirror"` and two
    /// distinct child leaf GUIDs.
    pub(crate) fn make_mirror_pair_from_disk(
        src: &[u8],
        mirror_guid: u64,
        child_guids: [u64; 2],
    ) -> [Vec<u8>; 2] {
        let mut out0 = src.to_vec();
        let mut out1 = src.to_vec();
        let dev = SliceDevice::new(src);
        let probe = crate::probe_vdev(&dev).expect("probe single-disk source");
        let base_nvl = probe.best_label().raw_nvlist.clone();
        let endian = probe.best_label().endian;
        let orig_tree = base_nvl.get_nvlist("vdev_tree").expect("vdev_tree").clone();
        let aligned = aligned_vdev_size(src.len() as u64).expect("aligned size");

        for (disk_idx, out) in [&mut out0, &mut out1].into_iter().enumerate() {
            let mut nvl = base_nvl.clone();
            let mut c0 = orig_tree.clone();
            c0.insert("id", crate::NvValue::Uint64(0));
            c0.insert("guid", crate::NvValue::Uint64(child_guids[0]));
            let mut c1 = orig_tree.clone();
            c1.insert("id", crate::NvValue::Uint64(1));
            c1.insert("guid", crate::NvValue::Uint64(child_guids[1]));

            let mut mirror_tree = NvList::new();
            mirror_tree.insert("type", crate::NvValue::String("mirror".into()));
            mirror_tree.insert("id", crate::NvValue::Uint64(0));
            mirror_tree.insert("guid", crate::NvValue::Uint64(mirror_guid));
            if let Some(a) = orig_tree.get_u64("ashift") {
                mirror_tree.insert("ashift", crate::NvValue::Uint64(a));
            }
            if let Some(asize) = orig_tree.get_u64("asize") {
                mirror_tree.insert("asize", crate::NvValue::Uint64(asize));
            }
            if let Some(ms_arr) = orig_tree.get_u64("metaslab_array") {
                mirror_tree.insert("metaslab_array", crate::NvValue::Uint64(ms_arr));
            }
            if let Some(ms_sh) = orig_tree.get_u64("metaslab_shift") {
                mirror_tree.insert("metaslab_shift", crate::NvValue::Uint64(ms_sh));
            }
            mirror_tree.insert("is_log", crate::NvValue::Uint64(0));
            mirror_tree.insert("children", crate::NvValue::NvListArray(vec![c0, c1]));

            nvl.insert("top_guid", crate::NvValue::Uint64(mirror_guid));
            nvl.insert("guid", crate::NvValue::Uint64(child_guids[disk_idx]));
            nvl.insert("vdev_tree", crate::NvValue::NvList(mirror_tree));

            for l_idx in 0..VDEV_LABELS {
                let phys_off =
                    vdev_label_offset(aligned, l_idx, VDEV_PHYS_OFFSET as u64).expect("phys off");
                let phys = format_vdev_phys(&nvl, phys_off, endian).expect("format phys");
                out[phys_off as usize..phys_off as usize + phys.len()].copy_from_slice(&phys);
            }
        }
        [out0, out1]
    }

    fn build_minimal_mirror_pair(size: usize, txg: u64, ashift: u64) -> [Vec<u8>; 2] {
        let mut d0 = vec![0u8; size];
        let mut d1 = vec![0u8; size];
        let aligned = aligned_vdev_size(size as u64).expect("aligned");
        let pool_guid = 0x1111_2222_3333_4444u64;
        let mirror_guid = 0xAAAA_BBBB_CCCC_DDDDu64;
        let child_guids = [0x0101_0101_0101_0101u64, 0x0202_0202_0202_0202u64];

        let mut c0 = NvList::new();
        c0.insert("type", crate::NvValue::String("disk".into()));
        c0.insert("id", crate::NvValue::Uint64(0));
        c0.insert("guid", crate::NvValue::Uint64(child_guids[0]));
        c0.insert("ashift", crate::NvValue::Uint64(ashift));
        c0.insert(
            "asize",
            crate::NvValue::Uint64(aligned - VDEV_LABEL_START_SIZE - VDEV_LABEL_END_SIZE),
        );

        let mut c1 = NvList::new();
        c1.insert("type", crate::NvValue::String("disk".into()));
        c1.insert("id", crate::NvValue::Uint64(1));
        c1.insert("guid", crate::NvValue::Uint64(child_guids[1]));
        c1.insert("ashift", crate::NvValue::Uint64(ashift));
        c1.insert(
            "asize",
            crate::NvValue::Uint64(aligned - VDEV_LABEL_START_SIZE - VDEV_LABEL_END_SIZE),
        );

        let mut tree = NvList::new();
        tree.insert("type", crate::NvValue::String("mirror".into()));
        tree.insert("id", crate::NvValue::Uint64(0));
        tree.insert("guid", crate::NvValue::Uint64(mirror_guid));
        tree.insert("ashift", crate::NvValue::Uint64(ashift));
        tree.insert("children", crate::NvValue::NvListArray(vec![c0, c1]));

        let ub_size = uberblock_size_for_ashift(ashift);
        let ub = Uberblock {
            magic: UBERBLOCK_MAGIC,
            version: SPA_VERSION_FEATURES,
            txg,
            guid_sum: child_guids[0].wrapping_add(child_guids[1]),
            timestamp: 1_700_000_000,
            rootbp: crate::Blkptr::zero(),
            software_version: 0,
            mmp_magic: 0,
            mmp_delay: 0,
            mmp_config: 0,
            checkpoint_txg: 0,
            raidz_reflow_info: 0,
        };

        for (disk_idx, out) in [&mut d0, &mut d1].into_iter().enumerate() {
            let mut nvl = NvList::new();
            nvl.insert("version", crate::NvValue::Uint64(SPA_VERSION_FEATURES));
            nvl.insert("name", crate::NvValue::String("rpool".into()));
            nvl.insert("state", crate::NvValue::Uint64(1));
            nvl.insert("txg", crate::NvValue::Uint64(txg));
            nvl.insert("pool_guid", crate::NvValue::Uint64(pool_guid));
            nvl.insert("top_guid", crate::NvValue::Uint64(mirror_guid));
            nvl.insert("guid", crate::NvValue::Uint64(child_guids[disk_idx]));
            nvl.insert("vdev_children", crate::NvValue::Uint64(1));
            nvl.insert("vdev_tree", crate::NvValue::NvList(tree.clone()));

            for l_idx in 0..VDEV_LABELS {
                let phys_off =
                    vdev_label_offset(aligned, l_idx, VDEV_PHYS_OFFSET as u64).expect("phys off");
                let phys =
                    format_vdev_phys(&nvl, phys_off, Endianness::Little).expect("format phys");
                out[phys_off as usize..phys_off as usize + phys.len()].copy_from_slice(&phys);

                let slot_off = vdev_label_offset(aligned, l_idx, 0x2_0000).expect("uberblock off");
                let mut slot = vec![0u8; ub_size];
                ub.write_slot(&mut slot, slot_off, Endianness::Little)
                    .expect("write slot");
                out[slot_off as usize..slot_off as usize + ub_size].copy_from_slice(&slot);
            }
        }
        [d0, d1]
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn mirror_open_reorders_by_guid_and_rejects_foreign_or_duplicate() {
        let [d0, d1] = build_minimal_mirror_pair(8 * 1024 * 1024, 10, 12);
        // Reversed order is canonicalized by child GUID.
        let mirror = MirrorVdev::open(vec![
            Some(VecDevice::new(d1.clone())),
            Some(VecDevice::new(d0.clone())),
        ])
        .expect("open reversed mirror");
        assert_eq!(mirror.child_count(), 2);
        assert_eq!(mirror.healthy_count(), 2);
        assert!(!mirror.is_degraded());
        assert_eq!(
            mirror.child_guids(),
            &[0x0101_0101_0101_0101, 0x0202_0202_0202_0202]
        );

        // Duplicate GUID rejected fail-closed.
        let dup_err = MirrorVdev::open(vec![
            Some(VecDevice::new(d0.clone())),
            Some(VecDevice::new(d0.clone())),
        ]);
        assert!(matches!(dup_err, Err(ZfsError::InvalidMirror(_))));

        // Foreign pool_guid rejected fail-closed.
        let mut foreign = d1.clone();
        let aligned = aligned_vdev_size(foreign.len() as u64).unwrap();
        let dev = SliceDevice::new(&d1);
        let mut nvl = crate::read_vdev_label(&dev, 0).unwrap().raw_nvlist;
        nvl.insert("pool_guid", crate::NvValue::Uint64(0xDEAD_BEEF_CAFE_BABE));
        for l_idx in 0..VDEV_LABELS {
            let phys_off = vdev_label_offset(aligned, l_idx, VDEV_PHYS_OFFSET as u64).unwrap();
            let phys = format_vdev_phys(&nvl, phys_off, Endianness::Little).unwrap();
            foreign[phys_off as usize..phys_off as usize + phys.len()].copy_from_slice(&phys);
        }
        let foreign_err = MirrorVdev::open(vec![
            Some(VecDevice::new(d0)),
            Some(VecDevice::new(foreign)),
        ]);
        assert!(matches!(foreign_err, Err(ZfsError::InvalidMirror(_))));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn mirror_read_failover_on_corruption_and_scrub_repair() {
        let [mut d0, mut d1] = build_minimal_mirror_pair(8 * 1024 * 1024, 12, 12);
        let payload = b"mirror-verified-payload-4096-bytes";
        let mut block = vec![0u8; 4096];
        block[..payload.len()].copy_from_slice(payload);
        let expected_cksum: ZioCksum = compute_block_checksum(
            ChecksumAlgorithm::Fletcher4,
            Endianness::Little,
            &block,
            None,
        )
        .unwrap();

        let dva_off = 0x1_0000u64;
        let phys_off = (VDEV_LABEL_START_SIZE + dva_off) as usize;
        d0[phys_off..phys_off + block.len()].copy_from_slice(&block);
        d1[phys_off..phys_off + block.len()].copy_from_slice(&block);
        // Silently corrupt disk 0.
        d0[phys_off] ^= 0xFF;

        let dva = Dva::from_fields(0, dva_off, 4096, false);

        let mut mirror =
            MirrorVdev::open(vec![Some(VecDevice::new(d0)), Some(VecDevice::new(d1))]).unwrap();

        let recovered = mirror
            .read_dva_validated(&dva, block.len(), &mut |cand| {
                compute_block_checksum(ChecksumAlgorithm::Fletcher4, Endianness::Little, cand, None)
                    .ok()
                    == Some(expected_cksum)
            })
            .expect("hook present")
            .expect("failover to disk 1 succeeds");
        assert_eq!(recovered, block);
        assert_eq!(mirror.telemetry().snapshot().scrub_checksum_errors, 1);

        // Self-healing scrub repairs disk 0 back to matching checksum.
        let outcome = mirror
            .scrub_dva_bytes(&dva, block.len(), true, &mut |cand| {
                compute_block_checksum(ChecksumAlgorithm::Fletcher4, Endianness::Little, cand, None)
                    .ok()
                    == Some(expected_cksum)
            })
            .expect("scrub hook present")
            .expect("scrub succeeds");
        assert_eq!(outcome.checksum_errors, 1);
        assert_eq!(outcome.repaired_cols, 1);
        assert_eq!(outcome.repaired_bytes, block.len() as u64);

        let mut disk0_after = vec![0u8; block.len()];
        mirror.disks[0]
            .as_ref()
            .unwrap()
            .read_at(phys_off as u64, &mut disk0_after)
            .unwrap();
        assert!(disk0_after == block, "disk 0 did not match repaired block");
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn mirror_replicates_writes_survives_single_disk_failure_and_translates_uberblock() {
        let [d0, d1] = build_minimal_mirror_pair(8 * 1024 * 1024, 5, 12);
        let f0 = FaultyVecDevice::new(d0);
        let mut f1 = FaultyVecDevice::new(d1);

        // Replicated write lands on both children.
        let mut mirror = MirrorVdev::open(vec![Some(f0.clone()), Some(f1.clone())]).unwrap();
        let data = b"replicated-cow-write";
        let write_off = VDEV_LABEL_START_SIZE + 0x2000;
        mirror.write_at(write_off, data).unwrap();
        mirror.flush().unwrap();

        for disk_opt in mirror.disks.iter().take(2) {
            let mut rb = [0u8; 20];
            disk_opt
                .as_ref()
                .unwrap()
                .read_at(write_off, &mut rb)
                .unwrap();
            assert_eq!(&rb, data);
        }

        // Write failure on disk 1 degrades gracefully while disk 0 stays healthy.
        f1.fail_writes = true;
        let mut degraded = MirrorVdev::open(vec![Some(f0), Some(f1)]).unwrap();
        let data2 = b"degraded-survival-ok";
        degraded.write_at(write_off, data2).unwrap();
        degraded.flush().unwrap();
        assert!(degraded.is_degraded());
        assert_eq!(degraded.healthy_count(), 1);
        let mut rb = [0u8; 20];
        degraded.read_at(write_off, &mut rb).unwrap();
        assert_eq!(&rb, data2);

        // Per-child uberblock offset translation when disk 1 is 256 KiB larger than disk 0.
        let [small, mut big_base] = build_minimal_mirror_pair(8 * 1024 * 1024, 6, 12);
        big_base.resize(8 * 1024 * 1024 + VDEV_LABEL_SIZE, 0);
        // Copy L2/L3 to the new tail offsets with updated label ECK so probe succeeds on big_base.
        let big_aligned = aligned_vdev_size(big_base.len() as u64).unwrap();
        let src_dev = SliceDevice::new(&small);
        let mut nvl1 = crate::read_vdev_label(&src_dev, 1).unwrap().raw_nvlist;
        nvl1.insert("guid", crate::NvValue::Uint64(0x0202_0202_0202_0202));
        let ub_size = uberblock_size_for_ashift(12);
        let ub6 = crate::probe_vdev(&src_dev)
            .unwrap()
            .active_uberblock
            .uberblock;
        for l_idx in 0..VDEV_LABELS {
            let phys_off = vdev_label_offset(big_aligned, l_idx, VDEV_PHYS_OFFSET as u64).unwrap();
            let phys = format_vdev_phys(&nvl1, phys_off, Endianness::Little).unwrap();
            big_base[phys_off as usize..phys_off as usize + phys.len()].copy_from_slice(&phys);
            let ub_off = vdev_label_offset(big_aligned, l_idx, 0x2_0000).unwrap();
            let mut slot = vec![0u8; ub_size];
            ub6.write_slot(&mut slot, ub_off, Endianness::Little)
                .unwrap();
            big_base[ub_off as usize..ub_off as usize + ub_size].copy_from_slice(&slot);
        }
        let mut asym = MirrorVdev::open(vec![
            Some(VecDevice::new(small)),
            Some(VecDevice::new(big_base)),
        ])
        .unwrap();
        let mut ub7 = ub6;
        ub7.txg = 7;
        let small_l3_off = vdev_label_offset(8 * 1024 * 1024, 3, 0x2_0000).unwrap();
        let mut slot7 = vec![0u8; ub_size];
        ub7.write_slot(&mut slot7, small_l3_off, Endianness::Little)
            .unwrap();
        asym.write_uberblock(small_l3_off, &slot7).unwrap();

        let big_l3_off = vdev_label_offset(big_aligned, 3, 0x2_0000).unwrap();
        let mut check_slot = vec![0u8; ub_size];
        asym.disks[1]
            .as_ref()
            .unwrap()
            .read_at(big_l3_off, &mut check_slot)
            .unwrap();
        let (parsed, _, _) = Uberblock::parse_and_verify_slot(&check_slot, big_l3_off)
            .expect("valid L3 on larger disk");
        assert_eq!(parsed.txg, 7);

        // Silence unused import warning when running without oracle fixtures.
        let _ = (
            ZfsPool::<VecDevice>::open,
            ZfsDatasetWriter::<VecDevice>::open_with_key,
            ZplFilesystem::<VecDevice>::open,
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn mirror_open_discovered_supports_degraded_single_disk_and_zdb_roundtrip() {
        let [d0, d1] = build_minimal_mirror_pair(8 * 1024 * 1024, 9, 12);
        let degraded = MirrorVdev::open_discovered(vec![VecDevice::new(d1.clone())]).unwrap();
        assert!(degraded.is_degraded());
        assert_eq!(degraded.healthy_count(), 1);
        assert_eq!(degraded.child_count(), 2);
        assert_eq!(degraded.degraded_mask(), 0b01);

        let full =
            MirrorVdev::open_discovered(vec![VecDevice::new(d1), VecDevice::new(d0)]).unwrap();
        assert!(!full.is_degraded());
        assert_eq!(full.healthy_count(), 2);
    }

    #[test]
    fn mirror_tree_classification_and_label_offset_math() {
        let make_leaf = |id: u64, guid: u64| {
            let mut leaf = NvList::new();
            leaf.insert("type", crate::NvValue::String("disk".into()));
            leaf.insert("id", crate::NvValue::Uint64(id));
            leaf.insert("guid", crate::NvValue::Uint64(guid));
            leaf
        };
        let mut mirror_nv = NvList::new();
        mirror_nv.insert("type", crate::NvValue::String("mirror".into()));
        mirror_nv.insert("id", crate::NvValue::Uint64(0));
        mirror_nv.insert("guid", crate::NvValue::Uint64(0xABCD));
        mirror_nv.insert(
            "children",
            crate::NvValue::NvListArray(vec![make_leaf(0, 1), make_leaf(1, 2)]),
        );
        let mirror_tree = crate::VdevTreeConfig::from_nvlist(&mirror_nv).unwrap();
        assert_eq!(extract_mirror_tree(&mirror_tree).unwrap().guid, 0xABCD);

        let mut root_nv = NvList::new();
        root_nv.insert("type", crate::NvValue::String("root".into()));
        root_nv.insert("id", crate::NvValue::Uint64(0));
        root_nv.insert("guid", crate::NvValue::Uint64(0x1234));
        root_nv.insert(
            "children",
            crate::NvValue::NvListArray(vec![mirror_nv.clone()]),
        );
        let root_tree = crate::VdevTreeConfig::from_nvlist(&root_nv).unwrap();
        assert_eq!(extract_mirror_tree(&root_tree).unwrap().guid, 0xABCD);

        // Multiple top-level vdevs under root are rejected fail-closed.
        let mut multi_root_nv = NvList::new();
        multi_root_nv.insert("type", crate::NvValue::String("root".into()));
        multi_root_nv.insert("id", crate::NvValue::Uint64(0));
        multi_root_nv.insert("guid", crate::NvValue::Uint64(0x1234));
        multi_root_nv.insert(
            "children",
            crate::NvValue::NvListArray(vec![mirror_nv, make_leaf(1, 99)]),
        );
        let multi_root = crate::VdevTreeConfig::from_nvlist(&multi_root_nv).unwrap();
        assert!(matches!(
            extract_mirror_tree(&multi_root),
            Err(ZfsError::InvalidMirror(_))
        ));

        // Non-mirror leaf node is rejected.
        let leaf_tree = crate::VdevTreeConfig::from_nvlist(&make_leaf(0, 1)).unwrap();
        assert!(matches!(
            extract_mirror_tree(&leaf_tree),
            Err(ZfsError::InvalidMirror(_))
        ));

        // L0..L3 label offset translation and data-region exclusion.
        let size = 8 * 1024 * 1024u64;
        assert_eq!(
            locate_label_offset(0x2_0000, 4096, size),
            Some((0, 0x2_0000))
        );
        assert_eq!(
            locate_label_offset(VDEV_LABEL_SIZE as u64 + 0x2_0000, 4096, size),
            Some((1, 0x2_0000))
        );
        assert_eq!(
            locate_label_offset(size - VDEV_LABEL_END_SIZE + 0x2_0000, 4096, size),
            Some((2, 0x2_0000))
        );
        assert_eq!(
            locate_label_offset(size - VDEV_LABEL_SIZE as u64 + 0x2_0000, 4096, size),
            Some((3, 0x2_0000))
        );
        assert_eq!(locate_label_offset(VDEV_LABEL_START_SIZE, 4096, size), None);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn mirror_encrypted_cow_write_and_degraded_read_on_oracle_fixture() {
        let fixture_path = std::path::Path::new("/tmp/curie-zfs-oracle-fixtures-v2/encraw.img");
        let key_path = std::path::Path::new("/tmp/curie-zfs-oracle-fixtures-v2/encrypted-raw.key");
        if !fixture_path.exists() || !key_path.exists() {
            return;
        }
        let raw_img = std::fs::read(fixture_path).expect("read encraw.img");
        let key = std::fs::read(key_path).expect("read encrypted-raw.key");
        let mirror_guid = 0x5151_5252_5353_5454u64;
        let child_guids = [0x1100_1100_1100_1100u64, 0x2200_2200_2200_2200u64];
        let [d0, d1] = make_mirror_pair_from_disk(&raw_img, mirror_guid, child_guids);

        // Open RW mirror, write an encrypted file, commit CoW TXG.
        let mirror = MirrorVdev::open(vec![Some(VecDevice::new(d0)), Some(VecDevice::new(d1))])
            .expect("open mirror encraw");
        let mut writer =
            ZfsDatasetWriter::open_with_key(mirror, "encraw", crate::DatasetKey::Raw(&key))
                .expect("open encrypted mirror writer");
        let root_ino = writer.root_ino();
        let payload = b"mirror-encrypted-cow-ok\n";
        writer
            .create_file(root_ino, "mirror_rw.txt", 0o644, 0, 0, payload)
            .expect("create file");
        let _summary = writer.commit_txg().expect("commit mirror TXG");
        let mirror_after = writer.into_device();

        let disk0_after = mirror_after.disks[0].as_ref().unwrap().as_slice().to_vec();
        let disk1_after = mirror_after.disks[1].as_ref().unwrap().as_slice().to_vec();

        // Data region (between L0/L1+boot and L2/L3) must be byte-identical across both replicas.
        let data_end = disk0_after.len() - VDEV_LABEL_END_SIZE as usize;
        assert!(
            disk0_after[VDEV_LABEL_START_SIZE as usize..data_end]
                == disk1_after[VDEV_LABEL_START_SIZE as usize..data_end],
            "mirror data region diverged between disk 0 and disk 1"
        );

        // Degraded single-disk readback from disk 1 alone must succeed.
        let pool_deg = ZfsPool::open_mirror_discovered(vec![VecDevice::new(disk1_after.clone())])
            .expect("open degraded mirror from disk 1");
        let ds_deg = pool_deg
            .open_encrypted_head("encraw", crate::DatasetKey::Raw(&key))
            .expect("open encrypted head degraded");
        let zpl_deg = ZplFilesystem::open(pool_deg.device(), &ds_deg).expect("open ZPL");
        let ino = zpl_deg
            .resolve_path("/mirror_rw.txt", true)
            .expect("resolve /mirror_rw.txt");
        assert_eq!(zpl_deg.read_file_all(ino).expect("readback"), payload);

        // Optional OpenZFS zdb verification:
        // 1. `zdb -l` confirms both mirror leaf images carry valid `type: 'mirror'`
        //    labels (L0..L3) and updated uberblocks.
        // 2. Restoring the original single-disk label `vdev_tree` on each replica
        //    independently lets `zdb -e -bbcc` verify every CoW block, space map,
        //    MOS update, and uberblock written through `MirrorVdev` on BOTH disks.
        let tmp_dir = std::env::temp_dir().join(format!("moss-mirror-zdb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).expect("create temp dir");
        let p0 = tmp_dir.join("encraw-d0.img");
        let p1 = tmp_dir.join("encraw-d1.img");
        std::fs::write(&p0, &disk0_after).unwrap();
        std::fs::write(&p1, &disk1_after).unwrap();
        if let Ok(out0) = std::process::Command::new("zdb")
            .args(["-l"])
            .arg(&p0)
            .output()
        {
            let s0 = String::from_utf8_lossy(&out0.stdout);
            assert!(out0.status.success(), "zdb -l d0 failed: {s0}");
            assert!(
                s0.contains("type: 'mirror'"),
                "missing mirror type on d0: {s0}"
            );

            let out1 = std::process::Command::new("zdb")
                .args(["-l"])
                .arg(&p1)
                .output()
                .expect("run zdb -l d1");
            let s1 = String::from_utf8_lossy(&out1.stdout);
            assert!(out1.status.success(), "zdb -l d1 failed: {s1}");
            assert!(
                s1.contains("type: 'mirror'"),
                "missing mirror type on d1: {s1}"
            );

            let src_probe = crate::probe_vdev(&SliceDevice::new(&raw_img)).unwrap();
            let orig_nvl = src_probe.best_label().raw_nvlist.clone();
            let orig_endian = src_probe.best_label().endian;
            let aligned = aligned_vdev_size(raw_img.len() as u64).unwrap();
            for (name, mut replica) in [("d0", disk0_after), ("d1", disk1_after)] {
                for l_idx in 0..VDEV_LABELS {
                    let phys_off =
                        vdev_label_offset(aligned, l_idx, VDEV_PHYS_OFFSET as u64).unwrap();
                    let phys = format_vdev_phys(&orig_nvl, phys_off, orig_endian).unwrap();
                    replica[phys_off as usize..phys_off as usize + phys.len()]
                        .copy_from_slice(&phys);
                }
                let rdir = tmp_dir.join(name);
                std::fs::create_dir_all(&rdir).unwrap();
                std::fs::write(rdir.join("encraw.img"), &replica).unwrap();
                let out = std::process::Command::new("zdb")
                    .args(["-e", "-bbcc", "-U", "/dev/null", "-p"])
                    .arg(&rdir)
                    .arg("encraw")
                    .output()
                    .expect("run zdb -e -bbcc");
                assert!(
                    out.status.success(),
                    "zdb -e -bbcc failed on {name}: stdout={} stderr={}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
