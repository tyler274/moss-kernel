//! OpenZFS Space Map (`spacemap_v1` / `spacemap_v2`) decoder, encoder,
//! coalescing extent range tree, and CoW metaslab block allocator.
//!
//! Bitfield layouts match OpenZFS 2.4.x `include/sys/space_map.h` and
//! `module/zfs/space_map.c`. Pure `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::BlockDevice;
use crate::blkptr::Dva;
use crate::checksum::Endianness;
use crate::dmu::{
    DMU_POOL_DIRECTORY_OBJECT, ObjsetPhys, read_dnode, read_dnode_block, read_zap_entries,
    zap_lookup,
};
use crate::error::ZfsError;
use crate::label::VdevProbe;
use crate::zio::ZioReadContext;

/// Number of histogram buckets in `space_map_phys_t` (`SPACE_MAP_HISTOGRAM_SIZE`).
pub const SPACE_MAP_HISTOGRAM_SIZE: usize = 32;

/// Minimum `space_map_phys_t` bonus size (legacy v1: `smp_object`, `smp_length`, `smp_alloc`).
pub const SPACE_MAP_PHYS_V1_SIZE: usize = 24;

/// Full `space_map_phys_t` bonus size with histogram (`64 + 32 * 8 = 320` bytes).
pub const SPACE_MAP_PHYS_HIST_SIZE: usize = 320;

/// 2-bit prefix for debug entries (`SM_DEBUG_PREFIX = 0b10`).
pub const SM_DEBUG_PREFIX: u64 = 0b10;

/// 2-bit prefix for two-word `spacemap_v2` entries (`SM2_PREFIX = 0b11`).
pub const SM2_PREFIX: u64 = 0b11;

/// Maximum 1-word `SM1` run length in `1 << sm_shift` units (`(1 << 15)` = 32768).
pub const SM1_MAX_RUN_UNITS: u64 = 1 << 15;

/// Maximum 1-word `SM1` offset in `1 << sm_shift` units (`(1 << 47) - 1`).
pub const SM1_MAX_OFFSET_UNITS: u64 = (1 << 47) - 1;

/// Maximum 2-word `SM2` run length in `1 << sm_shift` units (`1 << 36`).
pub const SM2_MAX_RUN_UNITS: u64 = 1 << 36;

/// Maximum 2-word `SM2` offset in `1 << sm_shift` units (`(1 << 63) - 1`).
pub const SM2_MAX_OFFSET_UNITS: u64 = (1 << 63) - 1;

/// Space map allocation/free operation (`maptype_t`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpaceMapOp {
    Alloc = 0,
    Free = 1,
}

impl SpaceMapOp {
    #[inline]
    pub const fn from_bit(bit: u64) -> Self {
        if (bit & 1) == 0 {
            Self::Alloc
        } else {
            Self::Free
        }
    }
}

/// Decoded OpenZFS space map entry (`SM1`, `SM2`, or `SM_DEBUG`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpaceMapEntry {
    /// 1-word debug / transaction-group sync marker (`prefix == 0b10`).
    Debug {
        action: u8,
        sync_pass: u16,
        txg: u64,
    },
    /// 1-word space map entry (`bit 63 == 0`).
    OneWord {
        op: SpaceMapOp,
        offset_units: u64,
        run_units: u64,
    },
    /// 2-word `spacemap_v2` entry (`word0[63..62] == 0b11`).
    TwoWord {
        vdev_id: u32,
        op: SpaceMapOp,
        offset_units: u64,
        run_units: u64,
    },
}

/// Encode a 1-word `SM_DEBUG` entry (`prefix=0b10`, 2-bit `action`, 10-bit `sync_pass`, 50-bit `txg`).
#[must_use]
pub const fn encode_sm_debug(action: u8, sync_pass: u16, txg: u64) -> u64 {
    (SM_DEBUG_PREFIX << 62)
        | (((action as u64) & 0x3) << 60)
        | (((sync_pass as u64) & 0x3ff) << 50)
        | (txg & ((1u64 << 50) - 1))
}

/// Encode a 1-word `SM1` entry (`bit63=0`, 47-bit `offset_units`, 1-bit `op`, 15-bit `run_units - 1`).
pub const fn encode_sm1(
    op: SpaceMapOp,
    offset_units: u64,
    run_units: u64,
) -> Result<u64, ZfsError> {
    if run_units == 0 || run_units > SM1_MAX_RUN_UNITS {
        return Err(ZfsError::InvalidSpaceMap("SM1 run_units out of range"));
    }
    if offset_units > SM1_MAX_OFFSET_UNITS {
        return Err(ZfsError::InvalidSpaceMap("SM1 offset_units out of range"));
    }
    let word = (offset_units << 16) | ((op as u64) << 15) | ((run_units - 1) & 0x7fff);
    Ok(word)
}

/// Encode a 2-word `spacemap_v2` entry (`SM2_PREFIX = 0b11`).
pub const fn encode_sm2(
    vdev_id: u32,
    op: SpaceMapOp,
    offset_units: u64,
    run_units: u64,
) -> Result<[u64; 2], ZfsError> {
    if run_units == 0 || run_units > SM2_MAX_RUN_UNITS {
        return Err(ZfsError::InvalidSpaceMap("SM2 run_units out of range"));
    }
    if offset_units > SM2_MAX_OFFSET_UNITS {
        return Err(ZfsError::InvalidSpaceMap("SM2 offset_units out of range"));
    }
    if vdev_id > 0x00ff_ffff {
        return Err(ZfsError::InvalidSpaceMap("SM2 vdev_id exceeds 24 bits"));
    }
    let w0 = (SM2_PREFIX << 62)
        | (((run_units - 1) & ((1u64 << 36) - 1)) << 24)
        | ((vdev_id as u64) & 0x00ff_ffff);
    let w1 = ((op as u64) << 63) | offset_units;
    Ok([w0, w1])
}

/// Decode one entry starting at `words[idx]`, returning `(entry, words_consumed)`.
pub const fn decode_spacemap_word_pair(
    w0: u64,
    w1: Option<u64>,
) -> Result<(SpaceMapEntry, usize), ZfsError> {
    if (w0 >> 63) == 0 {
        let offset_units = (w0 >> 16) & SM1_MAX_OFFSET_UNITS;
        let op = SpaceMapOp::from_bit(w0 >> 15);
        let run_units = (w0 & 0x7fff) + 1;
        return Ok((
            SpaceMapEntry::OneWord {
                op,
                offset_units,
                run_units,
            },
            1,
        ));
    }

    let prefix = (w0 >> 62) & 0x3;
    if prefix == SM_DEBUG_PREFIX {
        let action = ((w0 >> 60) & 0x3) as u8;
        let sync_pass = ((w0 >> 50) & 0x3ff) as u16;
        let txg = w0 & ((1u64 << 50) - 1);
        return Ok((
            SpaceMapEntry::Debug {
                action,
                sync_pass,
                txg,
            },
            1,
        ));
    }

    // prefix == SM2_PREFIX (0b11)
    let Some(second) = w1 else {
        return Err(ZfsError::InvalidSpaceMap(
            "truncated two-word spacemap_v2 entry",
        ));
    };
    let vdev_id = (w0 & 0x00ff_ffff) as u32;
    let run_units = ((w0 >> 24) & ((1u64 << 36) - 1)) + 1;
    let op = SpaceMapOp::from_bit(second >> 63);
    let offset_units = second & SM2_MAX_OFFSET_UNITS;
    Ok((
        SpaceMapEntry::TwoWord {
            vdev_id,
            op,
            offset_units,
            run_units,
        },
        2,
    ))
}

/// Decode a raw byte stream of space map entries (up to `valid_bytes`, must be multiple of 8).
pub fn decode_spacemap_stream(
    bytes: &[u8],
    endian: Endianness,
) -> Result<Vec<SpaceMapEntry>, ZfsError> {
    if !bytes.len().is_multiple_of(8) {
        return Err(ZfsError::InvalidSpaceMap(
            "space map byte stream not 8-byte aligned",
        ));
    }
    let word_count = bytes.len() / 8;
    let read_word = |idx: usize| -> u64 {
        let o = idx * 8;
        endian.read_u64([
            bytes[o],
            bytes[o + 1],
            bytes[o + 2],
            bytes[o + 3],
            bytes[o + 4],
            bytes[o + 5],
            bytes[o + 6],
            bytes[o + 7],
        ])
    };

    let mut entries = Vec::new();
    let mut i = 0usize;
    while i < word_count {
        let w0 = read_word(i);
        let w1 = if i + 1 < word_count {
            Some(read_word(i + 1))
        } else {
            None
        };
        let (entry, consumed) = decode_spacemap_word_pair(w0, w1)?;
        entries.push(entry);
        i += consumed;
    }
    Ok(entries)
}

/// Decoded `space_map_phys_t` header stored in a space map dnode's bonus buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceMapPhys {
    pub smp_object: u64,
    /// Byte length of valid entry data stored in this space map object.
    pub smp_length: u64,
    /// Net allocated bytes tracked by this space map (can be negative on flushing/log space maps).
    pub smp_alloc: i64,
    pub smp_pad: [u64; 5],
    pub smp_histogram: [u64; SPACE_MAP_HISTOGRAM_SIZE],
    /// Original bonus length (`24` for v1, `320` for histogram-enabled v2).
    pub raw_len: usize,
}

impl SpaceMapPhys {
    /// Parse a `space_map_phys_t` from a space map dnode's bonus buffer.
    pub fn parse(bonus: &[u8], endian: Endianness) -> Result<Self, ZfsError> {
        if bonus.len() < SPACE_MAP_PHYS_V1_SIZE {
            return Err(ZfsError::InvalidSpaceMap(
                "space_map_phys_t bonus too short",
            ));
        }
        let u64_at = |off: usize| -> u64 {
            endian.read_u64([
                bonus[off],
                bonus[off + 1],
                bonus[off + 2],
                bonus[off + 3],
                bonus[off + 4],
                bonus[off + 5],
                bonus[off + 6],
                bonus[off + 7],
            ])
        };

        let smp_object = u64_at(0);
        let smp_length = u64_at(8);
        let smp_alloc = u64_at(16) as i64;
        let mut smp_pad = [0u64; 5];
        let mut smp_histogram = [0u64; SPACE_MAP_HISTOGRAM_SIZE];

        if bonus.len() >= SPACE_MAP_PHYS_HIST_SIZE {
            for (idx, slot) in smp_pad.iter_mut().enumerate() {
                *slot = u64_at(24 + idx * 8);
            }
            for (idx, slot) in smp_histogram.iter_mut().enumerate() {
                *slot = u64_at(64 + idx * 8);
            }
        }

        Ok(Self {
            smp_object,
            smp_length,
            smp_alloc,
            smp_pad,
            smp_histogram,
            raw_len: bonus.len(),
        })
    }

    /// Serialize `space_map_phys_t` back into a bonus buffer of length `self.raw_len`.
    #[must_use]
    pub fn serialize(&self, endian: Endianness) -> Vec<u8> {
        let len = self.raw_len.max(SPACE_MAP_PHYS_V1_SIZE);
        let mut out = vec![0u8; len];
        let write_u64 = |buf: &mut [u8], off: usize, val: u64| {
            let b = endian.write_u64(val);
            buf[off..off + 8].copy_from_slice(&b);
        };
        write_u64(&mut out, 0, self.smp_object);
        write_u64(&mut out, 8, self.smp_length);
        write_u64(&mut out, 16, self.smp_alloc as u64);
        if len >= SPACE_MAP_PHYS_HIST_SIZE {
            for (idx, &val) in self.smp_pad.iter().enumerate() {
                write_u64(&mut out, 24 + idx * 8, val);
            }
            for (idx, &val) in self.smp_histogram.iter().enumerate() {
                write_u64(&mut out, 64 + idx * 8, val);
            }
        }
        out
    }
}

/// A non-empty half-open byte extent `[start, start + len)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub start: u64,
    pub len: u64,
}

impl Extent {
    #[must_use]
    pub const fn end(self) -> Option<u64> {
        self.start.checked_add(self.len)
    }
}

/// Coalescing sorted set of disjoint, non-adjacent byte extents.
///
/// Invariants maintained after every operation:
/// - Every stored extent has `len > 0` and `start + len` does not overflow `u64`.
/// - For consecutive extents `(s1, l1)` and `(s2, l2)`, `s1 + l1 < s2` (strictly disjoint and coalesced).
/// - `total_bytes` equals the exact sum of all stored extent lengths.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtentTree {
    ranges: BTreeMap<u64, u64>,
    total_bytes: u64,
}

impl ExtentTree {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ranges: BTreeMap::new(),
            total_bytes: 0,
        }
    }

    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Iterate over all stored extents in ascending offset order.
    pub fn iter(&self) -> impl Iterator<Item = Extent> + '_ {
        self.ranges
            .iter()
            .map(|(&start, &len)| Extent { start, len })
    }

    /// Add `[start, start + len)`, coalescing with adjacent neighbors.
    /// Returns an error if `[start, start + len)` overlaps any existing extent.
    pub fn add(&mut self, start: u64, len: u64) -> Result<(), ZfsError> {
        if len == 0 {
            return Ok(());
        }
        let end = start
            .checked_add(len)
            .ok_or(ZfsError::InvalidSpaceMap("extent end overflow"))?;

        let merge_prev =
            if let Some((&prev_start, &prev_len)) = self.ranges.range(..=start).next_back() {
                let prev_end = prev_start + prev_len;
                if prev_end > start {
                    return Err(ZfsError::InvalidSpaceMap(
                        "overlapping extent inserted into range tree",
                    ));
                }
                if prev_end == start {
                    Some((prev_start, prev_len))
                } else {
                    None
                }
            } else {
                None
            };

        let merge_next = if let Some((&next_start, &next_len)) = self.ranges.range(start..).next() {
            if next_start < end {
                return Err(ZfsError::InvalidSpaceMap(
                    "overlapping extent inserted into range tree",
                ));
            }
            if next_start == end {
                Some((next_start, next_len))
            } else {
                None
            }
        } else {
            None
        };

        let mut new_start = start;
        let mut new_end = end;
        if let Some((prev_start, prev_len)) = merge_prev {
            self.ranges.remove(&prev_start);
            self.total_bytes -= prev_len;
            new_start = prev_start;
        }
        if let Some((next_start, next_len)) = merge_next {
            self.ranges.remove(&next_start);
            self.total_bytes -= next_len;
            new_end = next_start + next_len;
        }

        let merged_len = new_end - new_start;
        self.ranges.insert(new_start, merged_len);
        self.total_bytes += merged_len;
        Ok(())
    }

    /// Remove `[start, start + len)` from the tree (must be fully covered by an existing extent).
    pub fn remove(&mut self, start: u64, len: u64) -> Result<(), ZfsError> {
        if len == 0 {
            return Ok(());
        }
        let end = start
            .checked_add(len)
            .ok_or(ZfsError::InvalidSpaceMap("extent remove overflow"))?;

        let Some((&seg_start, &seg_len)) = self.ranges.range(..=start).next_back() else {
            return Err(ZfsError::InvalidSpaceMap(
                "attempted to remove unallocated extent",
            ));
        };
        let seg_end = seg_start + seg_len;
        if seg_end < end {
            return Err(ZfsError::InvalidSpaceMap(
                "extent removal crosses segment boundary",
            ));
        }

        self.ranges.remove(&seg_start);
        self.total_bytes -= seg_len;

        if seg_start < start {
            let left_len = start - seg_start;
            self.ranges.insert(seg_start, left_len);
            self.total_bytes += left_len;
        }
        if end < seg_end {
            let right_len = seg_end - end;
            self.ranges.insert(end, right_len);
            self.total_bytes += right_len;
        }
        Ok(())
    }

    /// Allocate `size` bytes aligned to `align` (must be power of two) using first-fit.
    pub fn alloc_aligned(&mut self, size: u64, align: u64) -> Option<u64> {
        if size == 0 || !align.is_power_of_two() {
            return None;
        }
        let mask = align - 1;
        let mut chosen: Option<u64> = None;
        for (&seg_start, &seg_len) in &self.ranges {
            let aligned = seg_start.checked_add(mask)? & !mask;
            let seg_end = seg_start.checked_add(seg_len)?;
            if aligned <= seg_end && seg_end - aligned >= size {
                chosen = Some(aligned);
                break;
            }
        }
        let start = chosen?;
        self.remove(start, size).ok()?;
        Some(start)
    }

    /// Recompute OpenZFS 32-bucket free-space histogram (`smp_histogram[i]` = count of extents
    /// of size `[2^(i + shift), 2^(i + 1 + shift))`, clamping into bucket 31).
    #[must_use]
    pub fn compute_histogram(&self, shift: u32) -> [u64; SPACE_MAP_HISTOGRAM_SIZE] {
        let mut hist = [0u64; SPACE_MAP_HISTOGRAM_SIZE];
        for &len in self.ranges.values() {
            let units = len >> shift;
            if units == 0 {
                continue;
            }
            let bucket = (63 - units.leading_zeros()) as usize;
            let clamped = bucket.min(SPACE_MAP_HISTOGRAM_SIZE - 1);
            hist[clamped] = hist[clamped].saturating_add(1);
        }
        hist
    }
}

/// Zero-allocation fixed-capacity extent set used by bounded Kani proofs to verify
/// disjointness, alignment, coalescing, and byte conservation without `BTreeMap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundedExtentSet<const N: usize> {
    pub slots: [Extent; N],
    pub count: usize,
    pub total_bytes: u64,
}

impl<const N: usize> BoundedExtentSet<N> {
    pub const fn new_single(start: u64, len: u64) -> Self {
        let mut slots = [Extent { start: 0, len: 0 }; N];
        let count = if len > 0 && N > 0 {
            slots[0] = Extent { start, len };
            1
        } else {
            0
        };
        Self {
            slots,
            count,
            total_bytes: if count == 1 { len } else { 0 },
        }
    }

    pub fn alloc_aligned(&mut self, size: u64, align: u64) -> Option<u64> {
        if size == 0 || !align.is_power_of_two() {
            return None;
        }
        let mask = align - 1;
        let mut idx = 0usize;
        while idx < self.count {
            let seg = self.slots[idx];
            let aligned = seg.start.checked_add(mask)? & !mask;
            let seg_end = seg.start.checked_add(seg.len)?;
            if aligned <= seg_end && seg_end - aligned >= size {
                let left_len = aligned - seg.start;
                let right_start = aligned + size;
                let right_len = seg_end - right_start;

                match (left_len > 0, right_len > 0) {
                    (false, false) => {
                        let mut j = idx;
                        while j + 1 < self.count {
                            self.slots[j] = self.slots[j + 1];
                            j += 1;
                        }
                        self.count -= 1;
                    }
                    (true, false) => {
                        self.slots[idx] = Extent {
                            start: seg.start,
                            len: left_len,
                        };
                    }
                    (false, true) => {
                        self.slots[idx] = Extent {
                            start: right_start,
                            len: right_len,
                        };
                    }
                    (true, true) => {
                        if self.count >= N {
                            return None;
                        }
                        let mut j = self.count;
                        while j > idx + 1 {
                            self.slots[j] = self.slots[j - 1];
                            j -= 1;
                        }
                        self.slots[idx] = Extent {
                            start: seg.start,
                            len: left_len,
                        };
                        self.slots[idx + 1] = Extent {
                            start: right_start,
                            len: right_len,
                        };
                        self.count += 1;
                    }
                }
                self.total_bytes -= size;
                return Some(aligned);
            }
            idx += 1;
        }
        None
    }

    pub fn free_and_coalesce(&mut self, start: u64, len: u64) -> Result<(), ZfsError> {
        if len == 0 {
            return Ok(());
        }
        let end = start
            .checked_add(len)
            .ok_or(ZfsError::InvalidSpaceMap("bounded extent overflow"))?;

        let mut pos = 0usize;
        while pos < self.count && self.slots[pos].start < start {
            pos += 1;
        }

        // Check overlap with predecessor and successor
        let merge_prev = if pos > 0 {
            let prev = self.slots[pos - 1];
            let prev_end = prev.start + prev.len;
            if prev_end > start {
                return Err(ZfsError::InvalidSpaceMap("bounded double free (prev)"));
            }
            prev_end == start
        } else {
            false
        };

        let merge_next = if pos < self.count {
            let next = self.slots[pos];
            if end > next.start {
                return Err(ZfsError::InvalidSpaceMap("bounded double free (next)"));
            }
            end == next.start
        } else {
            false
        };

        match (merge_prev, merge_next) {
            (true, true) => {
                self.slots[pos - 1].len += len + self.slots[pos].len;
                let mut j = pos;
                while j + 1 < self.count {
                    self.slots[j] = self.slots[j + 1];
                    j += 1;
                }
                self.count -= 1;
            }
            (true, false) => {
                self.slots[pos - 1].len += len;
            }
            (false, true) => {
                self.slots[pos].start = start;
                self.slots[pos].len += len;
            }
            (false, false) => {
                if self.count >= N {
                    return Err(ZfsError::InvalidSpaceMap("bounded extent set full"));
                }
                let mut j = self.count;
                while j > pos {
                    self.slots[j] = self.slots[j - 1];
                    j -= 1;
                }
                self.slots[pos] = Extent { start, len };
                self.count += 1;
            }
        }
        self.total_bytes += len;
        Ok(())
    }
}

/// Zero-allocation Copy-on-Write deferred-free allocator model (`ZFS-FV`).
///
/// Mirrors [`MetaslabAllocator`]'s three-phase CoW lifecycle (`alloc_dvas` ->
/// `defer_free_dva` -> `finalize_committed_txg`): any extent deferred-freed during
/// an open TXG is quarantined in `deferred_frees` and CANNOT be re-allocated until
/// [`Self::finalize_txg`] runs strictly after the atomic uberblock commit.
#[derive(Debug, Clone, Copy)]
pub struct BoundedCowAllocator<const N: usize> {
    pub free: BoundedExtentSet<N>,
    pub deferred_frees: [Extent; N],
    pub deferred_count: usize,
    pub deferred_bytes: u64,
}

impl<const N: usize> BoundedCowAllocator<N> {
    /// Construct a new allocator with a single free extent `[start, start + len)`.
    #[must_use]
    pub const fn new_single(start: u64, len: u64) -> Self {
        Self {
            free: BoundedExtentSet::new_single(start, len),
            deferred_frees: [Extent { start: 0, len: 0 }; N],
            deferred_count: 0,
            deferred_bytes: 0,
        }
    }

    /// Allocate an aligned extent from currently free (non-quarantined) space.
    pub fn alloc_in_txg(&mut self, size: u64, align: u64) -> Option<u64> {
        self.free.alloc_aligned(size, align)
    }

    /// Quarantine a replaced extent for deferred release after uberblock commit.
    ///
    /// Does NOT return `[start, start + len)` to `self.free`, guaranteeing no
    /// subsequent [`Self::alloc_in_txg`] within the same TXG can ever overwrite it.
    pub fn defer_free_in_txg(&mut self, start: u64, len: u64) -> Result<(), ZfsError> {
        if len == 0 {
            return Ok(());
        }
        if self.deferred_count >= N {
            return Err(ZfsError::InvalidSpaceMap("deferred free queue full"));
        }
        let end = start
            .checked_add(len)
            .ok_or(ZfsError::InvalidSpaceMap("deferred free overflow"))?;
        // Reject overlap with already-free space or already-deferred frees.
        let mut i = 0usize;
        while i < self.free.count {
            let seg = self.free.slots[i];
            if start < seg.start + seg.len && end > seg.start {
                return Err(ZfsError::InvalidSpaceMap(
                    "deferred free overlaps free space",
                ));
            }
            i += 1;
        }
        let mut j = 0usize;
        while j < self.deferred_count {
            let seg = self.deferred_frees[j];
            if start < seg.start + seg.len && end > seg.start {
                return Err(ZfsError::InvalidSpaceMap("duplicate deferred free"));
            }
            j += 1;
        }
        self.deferred_frees[self.deferred_count] = Extent { start, len };
        self.deferred_count += 1;
        self.deferred_bytes += len;
        Ok(())
    }

    /// Release all quarantined deferred frees back into `self.free` after TXG commit.
    pub fn finalize_txg(&mut self) -> Result<(), ZfsError> {
        let mut i = 0usize;
        while i < self.deferred_count {
            let seg = self.deferred_frees[i];
            self.free.free_and_coalesce(seg.start, seg.len)?;
            i += 1;
        }
        self.deferred_count = 0;
        self.deferred_bytes = 0;
        Ok(())
    }
}

/// A single pending TXG space-map mutation for a specific metaslab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingSpaceOp {
    pub metaslab_id: usize,
    pub op: SpaceMapOp,
    pub offset: u64,
    pub size: u64,
}

/// Loaded state of one metaslab belonging to top-level vdev 0.
#[derive(Debug, Clone)]
pub struct MetaslabState {
    pub id: usize,
    pub start: u64,
    pub size: u64,
    /// MOS object ID of this metaslab's space map (`0` if never allocated).
    pub sm_object: u64,
    /// Decoded `space_map_phys_t` header (if `sm_object != 0`).
    pub sm_phys: Option<SpaceMapPhys>,
    /// Currently allocated extents within `[start, start + size)` as of the loaded TXG.
    pub allocated: ExtentTree,
    /// Currently free extents within `[start, start + size)` available for new TXG allocations.
    pub free: ExtentTree,
}

/// Pool metaslab allocator loaded from a vdev's `metaslab_array` and space maps.
#[derive(Debug, Clone)]
pub struct MetaslabAllocator {
    pub vdev_id: u32,
    pub ashift: u32,
    pub metaslab_shift: u32,
    pub asize: u64,
    pub metaslab_array_obj: u64,
    /// Optional RAIDZ geometry `(parity, dcols)` when backed by a RAIDZ top-level vdev.
    pub raidz: Option<(crate::raidz::RaidzParity, usize)>,
    pub metaslabs: Vec<MetaslabState>,
    /// Log space map objects active in MOS (if `com.delphix:log_spacemap_zap` is present).
    pub log_spacemap_objs: Vec<u64>,
    /// Round-robin rotor for spreading allocations across metaslabs.
    next_ms: usize,
    /// Pending allocations recorded in the currently open TXG.
    pub pending_allocs: Vec<PendingSpaceOp>,
    /// Pending frees recorded in the currently open TXG (deferred — never reused in-TXG).
    pub pending_frees: Vec<PendingSpaceOp>,
}

impl MetaslabAllocator {
    /// Load all metaslabs and space maps (including active log space maps) from the pool MOS.
    pub fn load<D: BlockDevice>(
        dev: &D,
        probe: &VdevProbe,
        mos: &ObjsetPhys,
    ) -> Result<Self, ZfsError> {
        let root_vt = &probe.best_label().config.vdev_tree;
        let vt = crate::raidz::extract_raidz_tree(root_vt).unwrap_or(root_vt);
        let raidz = if vt.vdev_type == "raidz" && !vt.children.is_empty() {
            let nparity = vt.nparity.unwrap_or(1) as usize;
            Some((
                crate::raidz::RaidzParity::from_nparity(nparity)?,
                vt.children.len(),
            ))
        } else {
            None
        };
        let ashift = vt.ashift.unwrap_or(probe.ashift) as u32;
        let metaslab_shift = vt
            .metaslab_shift
            .ok_or(ZfsError::MissingConfigField("vdev_tree.metaslab_shift"))?
            as u32;
        let metaslab_array_obj = vt
            .metaslab_array
            .ok_or(ZfsError::MissingConfigField("vdev_tree.metaslab_array"))?;
        let asize = vt
            .asize
            .ok_or(ZfsError::MissingConfigField("vdev_tree.asize"))?;
        let vdev_id = vt.id as u32;

        let ctx = ZioReadContext::default();
        let ms_array_dn = read_dnode(dev, &mos.meta_dnode, metaslab_array_obj, &ctx)?;
        let ms_count = (asize >> metaslab_shift) as usize;
        if ms_count == 0 {
            return Err(ZfsError::InvalidSpaceMap("vdev has zero metaslabs"));
        }

        // Read metaslab_array object (array of u64 space map object IDs).
        let blk_sz = ms_array_dn.data_block_size();
        let mut sm_objs = Vec::with_capacity(ms_count);
        for ms_idx in 0..ms_count {
            let byte_off = ms_idx * 8;
            let blkid = (byte_off / blk_sz) as u64;
            let off_in_blk = byte_off % blk_sz;
            let blk = read_dnode_block(dev, &ms_array_dn, blkid, &ctx)?;
            if off_in_blk + 8 > blk.len() {
                return Err(ZfsError::InvalidSpaceMap(
                    "metaslab_array index out of bounds",
                ));
            }
            let obj = ms_array_dn.endian.read_u64([
                blk[off_in_blk],
                blk[off_in_blk + 1],
                blk[off_in_blk + 2],
                blk[off_in_blk + 3],
                blk[off_in_blk + 4],
                blk[off_in_blk + 5],
                blk[off_in_blk + 6],
                blk[off_in_blk + 7],
            ]);
            sm_objs.push(obj);
        }

        let ms_size = 1u64 << metaslab_shift;
        let mut metaslabs = Vec::with_capacity(ms_count);

        for (ms_id, &sm_obj) in sm_objs.iter().enumerate() {
            let ms_start = (ms_id as u64) << metaslab_shift;
            let mut allocated = ExtentTree::new();
            let sm_phys = if sm_obj != 0 {
                let sm_dn = read_dnode(dev, &mos.meta_dnode, sm_obj, &ctx)?;
                let phys = SpaceMapPhys::parse(&sm_dn.bonus, sm_dn.endian)?;
                let raw = read_dnode_bytes(dev, &sm_dn, phys.smp_length as usize, &ctx)?;
                let entries = decode_spacemap_stream(&raw, sm_dn.endian)?;
                apply_entries_to_tree(
                    &entries,
                    ashift,
                    vdev_id,
                    ms_start,
                    ms_start + ms_size,
                    &mut allocated,
                )?;
                if allocated.total_bytes() as i64 != phys.smp_alloc {
                    return Err(ZfsError::InvalidSpaceMap(
                        "replayed metaslab allocated bytes != smp_alloc",
                    ));
                }
                Some(phys)
            } else {
                None
            };

            metaslabs.push(MetaslabState {
                id: ms_id,
                start: ms_start,
                size: ms_size,
                sm_object: sm_obj,
                sm_phys,
                allocated,
                free: ExtentTree::new(),
            });
        }

        // Replay pool-wide unflushed log space maps (`com.delphix:log_spacemap_zap`) if present.
        let mut log_spacemap_objs = Vec::new();
        let pool_dir_dn = read_dnode(dev, &mos.meta_dnode, DMU_POOL_DIRECTORY_OBJECT, &ctx)?;
        if let Ok(log_zap_entry) =
            zap_lookup(dev, &pool_dir_dn, "com.delphix:log_spacemap_zap", &ctx)
        {
            let log_zap_obj = log_zap_entry.as_u64()?;
            if log_zap_obj != 0 {
                let log_zap_dn = read_dnode(dev, &mos.meta_dnode, log_zap_obj, &ctx)?;
                let mut pairs: Vec<(u64, u64)> = Vec::new();
                for entry in read_zap_entries(dev, &log_zap_dn, &ctx)? {
                    if let Ok(txg) = u64::from_str_radix(entry.name.as_str(), 16) {
                        pairs.push((txg, entry.as_u64()?));
                    }
                }
                pairs.sort_by_key(|&(txg, _)| txg);
                for (_txg, log_sm_obj) in pairs {
                    log_spacemap_objs.push(log_sm_obj);
                    let log_dn = read_dnode(dev, &mos.meta_dnode, log_sm_obj, &ctx)?;
                    let phys = SpaceMapPhys::parse(&log_dn.bonus, log_dn.endian)?;
                    let raw = read_dnode_bytes(dev, &log_dn, phys.smp_length as usize, &ctx)?;
                    let entries = decode_spacemap_stream(&raw, log_dn.endian)?;
                    for entry in entries {
                        let (evdev, op, off_u, run_u) = match entry {
                            SpaceMapEntry::Debug { .. } => continue,
                            SpaceMapEntry::OneWord {
                                op,
                                offset_units,
                                run_units,
                            } => (vdev_id, op, offset_units, run_units),
                            SpaceMapEntry::TwoWord {
                                vdev_id: ev,
                                op,
                                offset_units,
                                run_units,
                            } => (ev, op, offset_units, run_units),
                        };
                        if evdev != vdev_id {
                            continue;
                        }
                        // OpenZFS pool-wide log space maps use `sm_shift = SPA_MINBLOCKSHIFT` (9, 512B sectors)
                        // and `sm_start = 0` (absolute vdev offsets).
                        let off = off_u
                            .checked_shl(9)
                            .ok_or(ZfsError::InvalidSpaceMap("log spacemap offset overflow"))?;
                        let len = run_u
                            .checked_shl(9)
                            .ok_or(ZfsError::InvalidSpaceMap("log spacemap run overflow"))?;
                        let ms_id = (off >> metaslab_shift) as usize;
                        if let Some(ms) = metaslabs.get_mut(ms_id) {
                            match op {
                                SpaceMapOp::Alloc => ms.allocated.add(off, len)?,
                                SpaceMapOp::Free => ms.allocated.remove(off, len)?,
                            }
                        }
                    }
                }
            }
        }

        // Compute exact free range trees as complement of `allocated` within each metaslab.
        for ms in &mut metaslabs {
            let mut free = ExtentTree::new();
            free.add(ms.start, ms.size)?;
            for ext in ms.allocated.iter() {
                free.remove(ext.start, ext.len)?;
            }
            ms.free = free;
        }

        Ok(Self {
            vdev_id,
            ashift,
            metaslab_shift,
            asize,
            metaslab_array_obj,
            raidz,
            metaslabs,
            log_spacemap_objs,
            next_ms: 0,
            pending_allocs: Vec::new(),
            pending_frees: Vec::new(),
        })
    }

    /// Total currently allocated bytes across all loaded metaslabs (including log space maps).
    #[must_use]
    pub fn total_allocated_bytes(&self) -> u64 {
        self.metaslabs
            .iter()
            .map(|m| m.allocated.total_bytes())
            .sum()
    }

    /// Total free bytes available for allocation across all loaded metaslabs.
    #[must_use]
    pub fn total_free_bytes(&self) -> u64 {
        self.metaslabs.iter().map(|m| m.free.total_bytes()).sum()
    }

    /// Compute the allocated physical size (`asize`) for a `size`-byte block, including
    /// sector rounding and OpenZFS RAIDZ parity/skip padding when backed by a RAIDZ vdev.
    #[must_use]
    pub fn align_asize(&self, size: u64) -> u64 {
        let unit = 1u64 << self.ashift;
        let mask = unit - 1;
        let single = size.max(unit).saturating_add(mask) & !mask;
        if let Some((parity, dcols)) = self.raidz
            && let Ok(geom) =
                crate::raidz::raidz_map_geometry(0, single, self.ashift, dcols, parity)
        {
            return geom.asize;
        }
        single
    }

    /// Allocate `copies` (`1..=3`) distinct CoW DVAs of physical size `psize_bytes`.
    ///
    /// Spreads copies across distinct metaslabs with existing space maps whenever possible
    /// (so dirtying existing space maps never requires creating brand-new MOS space map objects).
    pub fn alloc_dvas(&mut self, psize_bytes: u64, copies: usize) -> Result<Vec<Dva>, ZfsError> {
        if copies == 0 || copies > 3 {
            return Err(ZfsError::InvalidSpaceMap("copies must be 1..=3"));
        }
        let asize = self.align_asize(psize_bytes);
        let align = 1u64 << self.ashift;
        let ms_count = self.metaslabs.len();
        let mut out: Vec<Dva> = Vec::with_capacity(copies);
        let mut used_ms = Vec::with_capacity(copies);

        for _ in 0..copies {
            let mut allocated_slot: Option<(usize, u64)> = None;

            // Pass 1: prefer metaslabs with an existing space map object that haven't been used for this BP yet.
            for step in 0..ms_count {
                let idx = (self.next_ms + step) % ms_count;
                if self.metaslabs[idx].sm_object == 0 || used_ms.contains(&idx) {
                    continue;
                }
                if let Some(off) = self.metaslabs[idx].free.alloc_aligned(asize, align) {
                    allocated_slot = Some((idx, off));
                    self.next_ms = (idx + 1) % ms_count;
                    break;
                }
            }

            // Pass 2: allow reusing a metaslab that already has a space map object.
            if allocated_slot.is_none() {
                for step in 0..ms_count {
                    let idx = (self.next_ms + step) % ms_count;
                    if self.metaslabs[idx].sm_object == 0 {
                        continue;
                    }
                    if let Some(off) = self.metaslabs[idx].free.alloc_aligned(asize, align) {
                        allocated_slot = Some((idx, off));
                        self.next_ms = (idx + 1) % ms_count;
                        break;
                    }
                }
            }

            let Some((ms_id, off)) = allocated_slot else {
                // Roll back any partial copies allocated for this BP.
                for dva in out {
                    let rb_ms = (dva.offset() >> self.metaslab_shift) as usize;
                    let _ = self.metaslabs[rb_ms].free.add(dva.offset(), dva.asize());
                    let _ = self.metaslabs[rb_ms]
                        .allocated
                        .remove(dva.offset(), dva.asize());
                    self.pending_allocs.pop();
                }
                return Err(ZfsError::NoSpace);
            };

            self.metaslabs[ms_id].allocated.add(off, asize)?;
            used_ms.push(ms_id);
            self.pending_allocs.push(PendingSpaceOp {
                metaslab_id: ms_id,
                op: SpaceMapOp::Alloc,
                offset: off,
                size: asize,
            });
            out.push(Dva::from_fields(self.vdev_id, off, asize, false));
        }

        Ok(out)
    }

    /// Record a deferred CoW free for a replaced DVA (not returned to `free` until next TXG
    /// so we NEVER overwrite blocks referenced by the previous TXG before uberblock commit!).
    pub fn defer_free_dva(&mut self, dva: Dva) -> Result<(), ZfsError> {
        if !dva.is_valid() || dva.is_gang() {
            return Ok(());
        }
        let off = dva.offset();
        let asize = dva.asize();
        let ms_id = (off >> self.metaslab_shift) as usize;
        let ms = self
            .metaslabs
            .get_mut(ms_id)
            .ok_or(ZfsError::InvalidSpaceMap("free DVA metaslab out of bounds"))?;
        ms.allocated.remove(off, asize)?;
        self.pending_frees.push(PendingSpaceOp {
            metaslab_id: ms_id,
            op: SpaceMapOp::Free,
            offset: off,
            size: asize,
        });
        Ok(())
    }

    /// Encode all pending allocs & frees for `metaslab_id` in TXG `txg` into OpenZFS space map words.
    pub fn encode_pending_for_metaslab(
        &self,
        metaslab_id: usize,
        txg: u64,
        endian: Endianness,
    ) -> Result<(Vec<u8>, i64), ZfsError> {
        let mut words: Vec<u64> = Vec::new();
        let mut net_delta: i64 = 0;

        let allocs: Vec<PendingSpaceOp> = self
            .pending_allocs
            .iter()
            .copied()
            .filter(|op| op.metaslab_id == metaslab_id)
            .collect();
        let frees: Vec<PendingSpaceOp> = self
            .pending_frees
            .iter()
            .copied()
            .filter(|op| op.metaslab_id == metaslab_id)
            .collect();

        let ms_start = self.metaslabs[metaslab_id].start;
        if !allocs.is_empty() {
            words.push(encode_sm_debug(SpaceMapOp::Alloc as u8, 1, txg));
            for op in &allocs {
                push_encoded_op(
                    &mut words,
                    op.op,
                    op.offset - ms_start,
                    op.size,
                    self.ashift,
                    self.vdev_id,
                )?;
                net_delta += op.size as i64;
            }
        }
        if !frees.is_empty() {
            words.push(encode_sm_debug(SpaceMapOp::Free as u8, 1, txg));
            for op in &frees {
                push_encoded_op(
                    &mut words,
                    op.op,
                    op.offset - ms_start,
                    op.size,
                    self.ashift,
                    self.vdev_id,
                )?;
                net_delta -= op.size as i64;
            }
        }

        let mut bytes = Vec::with_capacity(words.len() * 8);
        for w in words {
            bytes.extend_from_slice(&endian.write_u64(w));
        }
        Ok((bytes, net_delta))
    }

    /// Encode ALL pending allocs & frees across all metaslabs for TXG `txg` into
    /// OpenZFS pool-wide log space map format (`SM2` two-word entries in 512-byte
    /// sectors with `sm_start = 0` and `vdev_id`).
    pub fn encode_pending_for_log_spacemap(
        &self,
        txg: u64,
        endian: Endianness,
    ) -> Result<(Vec<u8>, i64), ZfsError> {
        let mut words: Vec<u64> = Vec::new();
        let mut net_delta: i64 = 0;

        if !self.pending_allocs.is_empty() {
            words.push(encode_sm_debug(SpaceMapOp::Alloc as u8, 1, txg));
            for op in &self.pending_allocs {
                if !op.offset.is_multiple_of(512) || !op.size.is_multiple_of(512) || op.size == 0 {
                    return Err(ZfsError::InvalidSpaceMap(
                        "log spacemap alloc not 512B aligned",
                    ));
                }
                let [w0, w1] = encode_sm2(self.vdev_id, op.op, op.offset >> 9, op.size >> 9)?;
                words.push(w0);
                words.push(w1);
                net_delta += op.size as i64;
            }
        }
        if !self.pending_frees.is_empty() {
            words.push(encode_sm_debug(SpaceMapOp::Free as u8, 1, txg));
            for op in &self.pending_frees {
                if !op.offset.is_multiple_of(512) || !op.size.is_multiple_of(512) || op.size == 0 {
                    return Err(ZfsError::InvalidSpaceMap(
                        "log spacemap free not 512B aligned",
                    ));
                }
                let [w0, w1] = encode_sm2(self.vdev_id, op.op, op.offset >> 9, op.size >> 9)?;
                words.push(w0);
                words.push(w1);
                net_delta -= op.size as i64;
            }
        }

        let mut bytes = Vec::with_capacity(words.len() * 8);
        for w in words {
            bytes.extend_from_slice(&endian.write_u64(w));
        }
        Ok((bytes, net_delta))
    }

    /// Complete a committed TXG: release deferred frees into `free` range trees and clear pending logs.
    pub fn finalize_committed_txg(&mut self) -> Result<(), ZfsError> {
        let frees = core::mem::take(&mut self.pending_frees);
        self.pending_allocs.clear();
        for op in frees {
            self.metaslabs[op.metaslab_id]
                .free
                .add(op.offset, op.size)?;
        }
        Ok(())
    }
}

fn push_encoded_op(
    words: &mut Vec<u64>,
    op: SpaceMapOp,
    offset: u64,
    size: u64,
    ashift: u32,
    vdev_id: u32,
) -> Result<(), ZfsError> {
    let unit = 1u64 << ashift;
    if !offset.is_multiple_of(unit) || !size.is_multiple_of(unit) || size == 0 {
        return Err(ZfsError::InvalidSpaceMap(
            "space map op offset or size not aligned to ashift",
        ));
    }
    let off_u = offset >> ashift;
    let run_u = size >> ashift;
    if off_u <= SM1_MAX_OFFSET_UNITS && run_u <= SM1_MAX_RUN_UNITS {
        words.push(encode_sm1(op, off_u, run_u)?);
    } else {
        let [w0, w1] = encode_sm2(vdev_id, op, off_u, run_u)?;
        words.push(w0);
        words.push(w1);
    }
    Ok(())
}

fn apply_entries_to_tree(
    entries: &[SpaceMapEntry],
    ashift: u32,
    expected_vdev: u32,
    ms_start: u64,
    ms_end: u64,
    allocated: &mut ExtentTree,
) -> Result<(), ZfsError> {
    for &entry in entries {
        let (vdev, op, off_u, run_u) = match entry {
            SpaceMapEntry::Debug { .. } => continue,
            SpaceMapEntry::OneWord {
                op,
                offset_units,
                run_units,
            } => (expected_vdev, op, offset_units, run_units),
            SpaceMapEntry::TwoWord {
                vdev_id,
                op,
                offset_units,
                run_units,
            } => (vdev_id, op, offset_units, run_units),
        };
        if vdev != expected_vdev {
            continue;
        }
        let rel_off = off_u
            .checked_shl(ashift)
            .ok_or(ZfsError::InvalidSpaceMap("space map offset shift overflow"))?;
        let off = ms_start
            .checked_add(rel_off)
            .ok_or(ZfsError::InvalidSpaceMap("space map ms_start add overflow"))?;
        let len = run_u
            .checked_shl(ashift)
            .ok_or(ZfsError::InvalidSpaceMap("space map run shift overflow"))?;
        let end = off
            .checked_add(len)
            .ok_or(ZfsError::InvalidSpaceMap("space map extent end overflow"))?;
        if off < ms_start || end > ms_end {
            return Err(ZfsError::InvalidSpaceMap(
                "space map entry falls outside metaslab bounds",
            ));
        }
        match op {
            SpaceMapOp::Alloc => allocated.add(off, len)?,
            SpaceMapOp::Free => allocated.remove(off, len)?,
        }
    }
    Ok(())
}

/// Read `len` bytes from a multi-block DMU object starting at offset 0.
pub(crate) fn read_dnode_bytes<D: BlockDevice>(
    dev: &D,
    dnode: &crate::dmu::DnodePhys,
    len: usize,
    ctx: &ZioReadContext<'_>,
) -> Result<Vec<u8>, ZfsError> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let blk_sz = dnode.data_block_size();
    if blk_sz == 0 {
        return Err(ZfsError::InvalidDmuObject("dnode has zero data block size"));
    }
    let mut out = Vec::with_capacity(len);
    let mut remaining = len;
    let mut blkid = 0u64;
    while remaining > 0 {
        let blk = read_dnode_block(dev, dnode, blkid, ctx)?;
        let take = remaining.min(blk.len());
        out.extend_from_slice(&blk[..take]);
        remaining -= take;
        blkid += 1;
    }
    Ok(out)
}
