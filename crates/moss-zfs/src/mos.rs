//! Pure-safe multi-level MOS `meta_dnode` addressing, growth, and indirect-tree planning.
//!
//! Lifts the single-level (`dn_maxblkid = 2`, 96-object) MOS `meta_dnode` ceiling by
//! computing exact level promotions (`1 -> 2 -> 3`), allocating new hole leaf blocks,
//! and propagating CoW indirect block pointer updates bottom-up while preserving
//! exact OpenZFS `bp_fill` and `dn_used` accounting.

use alloc::collections::BTreeSet;
use alloc::vec;
use alloc::vec::Vec;

use crate::BlockDevice;
use crate::blkptr::{BLKPTR_SIZE, Blkptr};
use crate::checksum::Endianness;
use crate::dmu::{DNODE_SIZE, DnodePhys};
use crate::error::ZfsError;
use crate::zio::{ZioReadContext, read_block};

/// Maximum `dn_nlevels` supported for MOS `meta_dnode` growth (`L1`, `L2`, `L3`).
///
/// With typical `dn_nblkptr = 3`, `dn_indblkshift = 17` (1024 BPs/block), and
/// 32 dnodes per 16 KiB leaf block, `L3` addresses `3 * 1024^2 * 32 = 100,663,296` objects.
pub const MOS_MAX_DNODE_LEVELS: u8 = 3;

/// First MOS object ID eligible for dynamic user/dataset/snapshot/metadata allocation.
/// Objects `0..64` are reserved for pool-wide directories, space maps, and root metadata.
pub const MOS_RESERVED_OBJ_START: u64 = 64;

/// Number of indirect [`Blkptr`] entries per indirect block (`1 << (dn_indblkshift - 7)`).
pub fn epbs_for_shift(indblkshift: u8) -> Result<u64, ZfsError> {
    if !(8..=30).contains(&indblkshift) {
        return Err(ZfsError::InvalidDmuObject("invalid MOS dn_indblkshift"));
    }
    Ok(1u64 << (indblkshift - 7))
}

/// Bit shift corresponding to [`epbs_for_shift`] (`dn_indblkshift - 7`).
pub fn epb_shift(indblkshift: u8) -> Result<u32, ZfsError> {
    if !(8..=30).contains(&indblkshift) {
        return Err(ZfsError::InvalidDmuObject("invalid MOS dn_indblkshift"));
    }
    Ok(u32::from(indblkshift - 7))
}

/// Maximum addressable level-0 block ID (`inclusive`) for a dnode with
/// `(nlevels, nblkptr, indblkshift)`.
pub fn max_blkid_for_levels(nlevels: u8, nblkptr: u8, indblkshift: u8) -> Result<u64, ZfsError> {
    if nlevels == 0 || nlevels > MOS_MAX_DNODE_LEVELS || nblkptr == 0 {
        return Err(ZfsError::InvalidDmuObject(
            "invalid dnode level or nblkptr count",
        ));
    }
    let mut capacity = u64::from(nblkptr);
    if nlevels > 1 {
        let epb = epbs_for_shift(indblkshift)?;
        for _ in 1..nlevels {
            capacity = capacity.checked_mul(epb).ok_or(ZfsError::NoSpace)?;
        }
    }
    Ok(capacity.saturating_sub(1))
}

/// Return the smallest `dn_nlevels` in `1..=MOS_MAX_DNODE_LEVELS` able to address `max_blkid`.
pub fn required_nlevels(max_blkid: u64, nblkptr: u8, indblkshift: u8) -> Result<u8, ZfsError> {
    if nblkptr == 0 {
        return Err(ZfsError::InvalidDmuObject("dnode has zero nblkptr"));
    }
    for lvl in 1..=MOS_MAX_DNODE_LEVELS {
        if max_blkid <= max_blkid_for_levels(lvl, nblkptr, indblkshift)? {
            return Ok(lvl);
        }
    }
    Err(ZfsError::NoSpace)
}

/// Compute `(top_idx, lower_slots)` addressing leaf `blkid` in a dnode of height `nlevels`.
///
/// `lower_slots[0..nlevels-1]` contains the indirect slot indices from highest indirect
/// level (`nlevels - 1`) down to `L1` (`level = 1`). Unused trailing entries are `0`.
pub fn indirect_slot_path(
    blkid: u64,
    nlevels: u8,
    indblkshift: u8,
) -> Result<(usize, [usize; (MOS_MAX_DNODE_LEVELS - 1) as usize]), ZfsError> {
    if nlevels == 0 || nlevels > MOS_MAX_DNODE_LEVELS {
        return Err(ZfsError::InvalidDmuObject("invalid MOS dn_nlevels"));
    }
    let mut slots = [0usize; (MOS_MAX_DNODE_LEVELS - 1) as usize];
    if nlevels == 1 {
        let top = usize::try_from(blkid).map_err(|_| ZfsError::NoSpace)?;
        return Ok((top, slots));
    }
    let shift = epb_shift(indblkshift)?;
    let mask = (1u64 << shift) - 1;
    let top_shift = shift * u32::from(nlevels - 1);
    let top = if top_shift >= 64 {
        return Err(ZfsError::NoSpace);
    } else {
        usize::try_from(blkid >> top_shift).map_err(|_| ZfsError::NoSpace)?
    };
    for (pos, lvl) in (1..nlevels).rev().enumerate() {
        let s = shift * u32::from(lvl - 1);
        slots[pos] = ((blkid >> s) & mask) as usize;
    }
    Ok((top, slots))
}

/// Find the first free (`dn_type == 0`) dnode slot inside a level-0 dnode block `blk`.
///
/// Honors multi-slot dnodes via `dn_extra_slots` (byte offset `12`), skips object IDs
/// `< min_obj`, and invokes `is_taken(obj)` to avoid colliding with staged or already
/// allocated objects within the same TXG.
pub fn first_free_dnode_slot_in_block(
    blk: &[u8],
    blkid: u64,
    dnodes_per_blk: u64,
    min_obj: u64,
    is_taken: impl Fn(u64) -> bool,
) -> Option<u64> {
    let max_slots = dnodes_per_blk as usize;
    if blk.len() < max_slots.saturating_mul(DNODE_SIZE) {
        return None;
    }
    let base_obj = blkid.checked_mul(dnodes_per_blk)?;
    let mut slot = 0usize;
    while slot < max_slots {
        let off = slot * DNODE_SIZE;
        let on_disk_type = blk[off];
        if on_disk_type != 0 {
            let extra = blk[off + 12] as usize;
            slot = slot.saturating_add(1).saturating_add(extra);
            continue;
        }
        let obj = base_obj.checked_add(slot as u64)?;
        if obj >= min_obj && !is_taken(obj) {
            return Some(obj);
        }
        slot += 1;
    }
    None
}

/// Return the first free object ID in a brand-new (zero-filled / hole) level-0 dnode block.
pub fn first_free_slot_in_hole_block(
    blkid: u64,
    dnodes_per_blk: u64,
    min_obj: u64,
    is_taken: impl Fn(u64) -> bool,
) -> Option<u64> {
    let base_obj = blkid.checked_mul(dnodes_per_blk)?;
    for slot in 0..dnodes_per_blk {
        let obj = base_obj.checked_add(slot)?;
        if obj >= min_obj && !is_taken(obj) {
            return Some(obj);
        }
    }
    None
}

/// Count allocated (`dn_type != 0`) dnodes in a level-0 dnode block, honoring `dn_extra_slots`.
pub fn count_allocated_dnodes_in_block(blk: &[u8], dnodes_per_blk: usize) -> u64 {
    let mut fill = 0u64;
    let mut slot = 0usize;
    while slot < dnodes_per_blk {
        let off = slot * DNODE_SIZE;
        if off + 13 > blk.len() {
            break;
        }
        if blk[off] != 0 {
            fill += 1;
            let extra = blk[off + 12] as usize;
            slot = slot.saturating_add(1).saturating_add(extra);
        } else {
            slot += 1;
        }
    }
    fill
}

/// Compute the set of dirty parent indices at level `lvl` from dirty child indices at `lvl - 1`.
///
/// When `ensure_root_zero` is `true` (promoting the old root pointers up into a new
/// indirect level), index `0` is always included even if no dirty child lands under `0`.
pub fn compute_dirty_parent_indices(
    dirty_children: &BTreeSet<u64>,
    shift: u32,
    ensure_root_zero: bool,
) -> BTreeSet<u64> {
    let mut parents = BTreeSet::new();
    for &child in dirty_children {
        parents.insert(child >> shift);
    }
    if ensure_root_zero {
        parents.insert(0);
    }
    parents
}

/// Materialize a fresh indirect block of size `ind_sz` seeded with `old_root_blkptrs`
/// starting at slot `0` (used when promoting `dn_nlevels` upward by one level).
pub fn build_promoted_indirect_block(
    old_root_blkptrs: &[Blkptr],
    ind_sz: usize,
    endian: Endianness,
) -> Result<Vec<u8>, ZfsError> {
    let needed =
        old_root_blkptrs
            .len()
            .checked_mul(BLKPTR_SIZE)
            .ok_or(ZfsError::InvalidDmuObject(
                "promoted indirect block overflow",
            ))?;
    if needed > ind_sz || !ind_sz.is_multiple_of(BLKPTR_SIZE) {
        return Err(ZfsError::InvalidDmuObject(
            "promoted root blkptrs exceed indirect block size",
        ));
    }
    let mut bytes = vec![0u8; ind_sz];
    for (i, bp) in old_root_blkptrs.iter().enumerate() {
        bytes[i * BLKPTR_SIZE..(i + 1) * BLKPTR_SIZE].copy_from_slice(&bp.to_bytes(endian));
    }
    Ok(bytes)
}

/// Resolve the existing on-disk indirect [`Blkptr`] at `target_level` (`1..dnode.dn_nlevels`)
/// and logical index `idx` within that level.
pub fn resolve_indirect_bp_at_level<D: BlockDevice>(
    dev: &D,
    dnode: &DnodePhys,
    target_level: u8,
    idx: u64,
    ctx: &ZioReadContext<'_>,
) -> Result<Blkptr, ZfsError> {
    if target_level == 0 || target_level >= dnode.dn_nlevels {
        return Err(ZfsError::InvalidDmuObject(
            "target indirect level out of range",
        ));
    }
    let levels = dnode.dn_nlevels;
    if target_level == levels - 1 {
        return Ok(dnode
            .blkptrs
            .get(idx as usize)
            .copied()
            .unwrap_or_else(Blkptr::zero));
    }
    let shift = epb_shift(dnode.dn_indblkshift)?;
    let mask = (1u64 << shift) - 1;
    let top_shift = shift * u32::from(levels - 1 - target_level);
    let top_idx = (idx >> top_shift) as usize;
    let Some(&top_bp) = dnode.blkptrs.get(top_idx) else {
        return Ok(Blkptr::zero());
    };
    let mut bp = top_bp;
    for lvl in (target_level + 1..levels).rev() {
        if bp.is_hole() {
            return Ok(Blkptr::zero());
        }
        let ind_data = read_block(dev, &bp, ctx)?.data;
        let slot_shift = shift * u32::from(lvl - 1 - target_level);
        let slot = ((idx >> slot_shift) & mask) as usize;
        let off = slot * BLKPTR_SIZE;
        if off + BLKPTR_SIZE > ind_data.len() {
            return Err(ZfsError::InvalidDmuObject(
                "indirect bp index out of bounds",
            ));
        }
        let mut raw = [0u8; BLKPTR_SIZE];
        raw.copy_from_slice(&ind_data[off..off + BLKPTR_SIZE]);
        bp = Blkptr::from_bytes(&raw, bp.byte_order());
    }
    Ok(bp)
}

/// Patch child [`Blkptr`] slots inside `ind_bytes` and return the recomputed total `bp_fill`.
pub fn patch_indirect_block_and_sum_fill(
    ind_bytes: &mut [u8],
    epb_mask: u64,
    updates: impl Iterator<Item = (u64, Blkptr)>,
    endian: Endianness,
) -> Result<u64, ZfsError> {
    if !ind_bytes.len().is_multiple_of(BLKPTR_SIZE) {
        return Err(ZfsError::InvalidDmuObject(
            "indirect block size not multiple of BLKPTR_SIZE",
        ));
    }
    for (child_idx, new_bp) in updates {
        let slot = (child_idx & epb_mask) as usize;
        let off = slot * BLKPTR_SIZE;
        if off + BLKPTR_SIZE > ind_bytes.len() {
            return Err(ZfsError::InvalidDmuObject(
                "indirect block update slot out of bounds",
            ));
        }
        ind_bytes[off..off + BLKPTR_SIZE].copy_from_slice(&new_bp.to_bytes(endian));
    }
    let mut fill_sum = 0u64;
    for chunk in ind_bytes.as_chunks::<BLKPTR_SIZE>().0 {
        let cbp = Blkptr::from_bytes(chunk, endian);
        if !cbp.is_hole() {
            fill_sum = fill_sum.saturating_add(cbp.fill);
        }
    }
    Ok(fill_sum)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blkptr::Dva;

    #[test]
    fn level_capacity_and_required_nlevels_match_openzfs_geometry() {
        // Standard OpenZFS MOS meta_dnode: nblkptr=3, indblkshift=17 (1024 BPs/blk).
        assert_eq!(epbs_for_shift(17).unwrap(), 1024);
        assert_eq!(max_blkid_for_levels(1, 3, 17).unwrap(), 2);
        assert_eq!(max_blkid_for_levels(2, 3, 17).unwrap(), 3071);
        assert_eq!(max_blkid_for_levels(3, 3, 17).unwrap(), 3_145_727);

        assert_eq!(required_nlevels(0, 3, 17).unwrap(), 1);
        assert_eq!(required_nlevels(2, 3, 17).unwrap(), 1);
        // Block 3 holds objects 96..127 -> triggers L1 -> L2 promotion!
        assert_eq!(required_nlevels(3, 3, 17).unwrap(), 2);
        assert_eq!(required_nlevels(3071, 3, 17).unwrap(), 2);
        // Block 3072 triggers L2 -> L3 promotion!
        assert_eq!(required_nlevels(3072, 3, 17).unwrap(), 3);
        assert_eq!(required_nlevels(3_145_727, 3, 17).unwrap(), 3);
        assert!(required_nlevels(3_145_728, 3, 17).is_err());

        // Tiny synthetic geometry: nblkptr=3, indblkshift=8 (2 BPs/blk) for L1->L2->L3 tests.
        assert_eq!(max_blkid_for_levels(1, 3, 8).unwrap(), 2);
        assert_eq!(max_blkid_for_levels(2, 3, 8).unwrap(), 5);
        assert_eq!(max_blkid_for_levels(3, 3, 8).unwrap(), 11);
        assert_eq!(required_nlevels(6, 3, 8).unwrap(), 3);
    }

    #[test]
    fn indirect_slot_path_l1_l2_l3() {
        assert_eq!(indirect_slot_path(2, 1, 17).unwrap(), (2, [0, 0]));
        assert_eq!(indirect_slot_path(3, 2, 17).unwrap(), (0, [3, 0]));
        assert_eq!(indirect_slot_path(1025, 2, 17).unwrap(), (1, [1, 0]));
        assert_eq!(indirect_slot_path(3072, 3, 17).unwrap(), (0, [3, 0]));
        assert_eq!(indirect_slot_path(1_048_579, 3, 17).unwrap(), (1, [0, 3]));
    }

    #[test]
    fn free_slot_scanner_skips_reserved_and_extra_slots() {
        let dnodes_per_blk = 4usize;
        let mut blk = vec![0u8; dnodes_per_blk * DNODE_SIZE];
        // Slot 0 (obj 64) occupied with extra_slots = 1 (covers slots 0 and 1).
        blk[0] = 16;
        blk[12] = 1;
        // Slot 2 (obj 66) free, slot 3 (obj 67) free.
        assert_eq!(count_allocated_dnodes_in_block(&blk, dnodes_per_blk), 1);
        assert_eq!(
            first_free_dnode_slot_in_block(&blk, 16, 4, 64, |_| false),
            Some(66)
        );
        assert_eq!(
            first_free_dnode_slot_in_block(&blk, 16, 4, 64, |o| o == 66),
            Some(67)
        );
        assert_eq!(
            first_free_dnode_slot_in_block(&blk, 16, 4, 64, |o| o >= 66),
            None
        );
        assert_eq!(
            first_free_slot_in_hole_block(3, 32, 64, |o| o == 96),
            Some(97)
        );
    }

    #[test]
    fn promote_and_patch_indirect_preserves_old_roots_and_fill() {
        let mut bp0 = Blkptr::zero();
        bp0.dva[0] = Dva::new(0, 100);
        bp0.fill = 10;
        let mut bp1 = Blkptr::zero();
        bp1.dva[0] = Dva::new(0, 200);
        bp1.fill = 20;
        let mut bp2 = Blkptr::zero();
        bp2.dva[0] = Dva::new(0, 300);
        bp2.fill = 30;
        let mut bp3 = Blkptr::zero();
        bp3.dva[0] = Dva::new(0, 400);
        bp3.fill = 5;

        let mut ind =
            build_promoted_indirect_block(&[bp0, bp1, bp2], 8 * BLKPTR_SIZE, Endianness::Little)
                .unwrap();
        let fill = patch_indirect_block_and_sum_fill(
            &mut ind,
            7,
            [(3u64, bp3)].into_iter(),
            Endianness::Little,
        )
        .unwrap();
        assert_eq!(fill, 65);
        let read_back_0 =
            Blkptr::from_bytes(ind[0..BLKPTR_SIZE].try_into().unwrap(), Endianness::Little);
        let read_back_3 = Blkptr::from_bytes(
            ind[3 * BLKPTR_SIZE..4 * BLKPTR_SIZE].try_into().unwrap(),
            Endianness::Little,
        );
        assert_eq!(read_back_0.fill, 10);
        assert_eq!(read_back_3.fill, 5);
    }

    #[test]
    fn compute_dirty_parents_includes_root_zero_on_promotion() {
        let mut children = BTreeSet::new();
        children.insert(1024u64);
        let promoted = compute_dirty_parent_indices(&children, 10, true);
        assert_eq!(promoted, BTreeSet::from([0u64, 1u64]));
        let normal = compute_dirty_parent_indices(&children, 10, false);
        assert_eq!(normal, BTreeSet::from([1u64]));
    }
}
