//! Minimal OpenZFS DMU (`objset_phys_t`, `dnode_phys_t`), ZAP (microZAP & fatZAP),
//! and MOS dataset/crypto-key traversal used to validate real OpenZFS 2.4.x pools.

use alloc::string::String;
use alloc::vec::Vec;

use crate::BlockDevice;
use crate::blkptr::{BLKPTR_SIZE, Blkptr, SPA_MINBLOCKSIZE};
use crate::checksum::Endianness;
use crate::crypto::{
    SHA512_HMAC_KEYLEN, WrappedKeyParams, WrappingKey, ZIO_DATA_IV_LEN, ZIO_DATA_MAC_LEN,
    ZioCryptKey, ZioCryptSuite,
};
use crate::error::ZfsError;
use crate::zio::{ZioReadContext, read_block};

/// On-disk size of a single `dnode_phys_t` slot (`512` bytes).
pub const DNODE_SIZE: usize = 512;
/// Fixed header size of `dnode_phys_t` before `dn_blkptr` (`64` bytes).
pub const DNODE_CORE_SIZE: usize = 64;
/// `DNODE_FLAG_SPILL_BLKPTR`.
pub const DNODE_FLAG_SPILL_BLKPTR: u8 = 1 << 2;
/// Minimum `objset_phys_t` size (`OBJSET_PHYS_SIZE_V1 = 1024`).
pub const OBJSET_PHYS_MIN_SIZE: usize = 1024;
/// Object ID of the MOS Object Directory ZAP (`DMU_POOL_DIRECTORY_OBJECT = 1`).
pub const DMU_POOL_DIRECTORY_OBJECT: u64 = 1;
/// ZAP block type: fatZAP leaf (`ZBT_LEAF`).
pub const ZBT_LEAF: u64 = 1u64 << 63;
/// ZAP block type: fatZAP header (`ZBT_HEADER`).
pub const ZBT_HEADER: u64 = (1u64 << 63) + 1;
/// ZAP block type: microZAP (`ZBT_MICRO`).
pub const ZBT_MICRO: u64 = (1u64 << 63) + 3;
/// `ZAP_MAGIC`.
pub const ZAP_MAGIC: u64 = 0x0002_F52A_B2AB_u64;
/// `ZAP_LEAF_MAGIC`.
pub const ZAP_LEAF_MAGIC: u32 = 0x02AB_1EAF;

const ZAP_CHUNK_FREE: u8 = 253;
const ZAP_CHUNK_ENTRY: u8 = 252;
const ZAP_CHUNK_ARRAY: u8 = 251;
const ZAP_LEAF_CHUNKSIZE: usize = 24;
const ZAP_LEAF_ARRAY_BYTES: usize = 21;
const CHAIN_END: u16 = 0xffff;
const ZFS_CRC64_POLY: u64 = 0xC96C_5795_D787_0F42;

/// Decoded on-disk `dnode_phys_t` (512 bytes or `(extra_slots + 1) * 512` bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnodePhys {
    pub dn_type: u8,
    pub dn_indblkshift: u8,
    pub dn_nlevels: u8,
    pub dn_nblkptr: u8,
    pub dn_bonustype: u8,
    pub dn_checksum: u8,
    pub dn_compress: u8,
    pub dn_flags: u8,
    pub dn_datablkszsec: u16,
    pub dn_bonuslen: u16,
    pub dn_extra_slots: u8,
    pub dn_maxblkid: u64,
    pub dn_used: u64,
    pub blkptrs: Vec<Blkptr>,
    pub bonus: Vec<u8>,
    pub spill_bp: Option<Blkptr>,
    pub endian: Endianness,
}

impl DnodePhys {
    /// Parse a `DnodePhys` from a byte slice starting at the dnode's slot.
    pub fn parse(bytes: &[u8], endian: Endianness) -> Result<Self, ZfsError> {
        if bytes.len() < DNODE_SIZE {
            return Err(ZfsError::InvalidDmuObject("dnode shorter than 512 bytes"));
        }
        let extra_slots = bytes[12] as usize;
        let total_size = (extra_slots + 1) * DNODE_SIZE;
        if bytes.len() < total_size {
            return Err(ZfsError::InvalidDmuObject(
                "dnode extra_slots exceeds slice length",
            ));
        }

        let dn_type = bytes[0];
        let dn_indblkshift = bytes[1];
        let dn_nlevels = bytes[2];
        let dn_nblkptr = bytes[3];
        let dn_bonustype = bytes[4];
        let dn_checksum = bytes[5];
        let dn_compress = bytes[6];
        let dn_flags = bytes[7];

        let read_u16 = |off: usize| match endian {
            Endianness::Little => u16::from_le_bytes([bytes[off], bytes[off + 1]]),
            Endianness::Big => u16::from_be_bytes([bytes[off], bytes[off + 1]]),
        };
        let dn_datablkszsec = read_u16(8);
        let dn_bonuslen = read_u16(10);
        let dn_maxblkid = endian.read_u64(bytes[16..24].try_into().unwrap());
        let dn_used = endian.read_u64(bytes[24..32].try_into().unwrap());

        let nblkptr = dn_nblkptr as usize;
        let bp_end = DNODE_CORE_SIZE + nblkptr * BLKPTR_SIZE;
        let has_spill = (dn_flags & DNODE_FLAG_SPILL_BLKPTR) != 0;
        let spill_bytes = if has_spill { BLKPTR_SIZE } else { 0 };
        if bp_end + spill_bytes > total_size {
            return Err(ZfsError::InvalidDmuObject("dnode nblkptr out of bounds"));
        }

        let mut blkptrs = Vec::with_capacity(nblkptr);
        for i in 0..nblkptr {
            let off = DNODE_CORE_SIZE + i * BLKPTR_SIZE;
            let mut raw = [0u8; BLKPTR_SIZE];
            raw.copy_from_slice(&bytes[off..off + BLKPTR_SIZE]);
            blkptrs.push(Blkptr::from_bytes(&raw, endian));
        }

        let max_bonus = total_size - bp_end - spill_bytes;
        let bonus_len = (dn_bonuslen as usize).min(max_bonus);
        let bonus = bytes[bp_end..bp_end + bonus_len].to_vec();

        let spill_bp = if has_spill {
            let mut raw = [0u8; BLKPTR_SIZE];
            raw.copy_from_slice(&bytes[total_size - BLKPTR_SIZE..total_size]);
            Some(Blkptr::from_bytes(&raw, endian))
        } else {
            None
        };

        Ok(Self {
            dn_type,
            dn_indblkshift,
            dn_nlevels,
            dn_nblkptr,
            dn_bonustype,
            dn_checksum,
            dn_compress,
            dn_flags,
            dn_datablkszsec,
            dn_bonuslen,
            dn_extra_slots: bytes[12],
            dn_maxblkid,
            dn_used,
            blkptrs,
            bonus,
            spill_bp,
            endian,
        })
    }

    /// Logical data block size in bytes (`dn_datablkszsec << 9`).
    #[must_use]
    pub const fn data_block_size(&self) -> usize {
        (self.dn_datablkszsec as usize) * (SPA_MINBLOCKSIZE as usize)
    }

    /// Number of indirect block pointers per indirect block (`1 << (dn_indblkshift - 7)`).
    #[must_use]
    pub const fn epbs(&self) -> usize {
        if self.dn_indblkshift < 7 {
            0
        } else {
            1usize << (self.dn_indblkshift - 7)
        }
    }

    /// Serialize this `DnodePhys` into `out` (`>= (dn_extra_slots + 1) * 512` bytes),
    /// preserving any untouched padding bytes outside core/blkptr/bonus/spill regions.
    pub fn write_to(&self, out: &mut [u8]) -> Result<(), ZfsError> {
        let total_size = (self.dn_extra_slots as usize + 1) * DNODE_SIZE;
        if out.len() < total_size {
            return Err(ZfsError::InvalidDmuObject("dnode output buffer too short"));
        }
        let nblkptr = self.dn_nblkptr as usize;
        let bp_end = DNODE_CORE_SIZE + nblkptr * BLKPTR_SIZE;
        let has_spill = (self.dn_flags & DNODE_FLAG_SPILL_BLKPTR) != 0;
        let spill_bytes = if has_spill { BLKPTR_SIZE } else { 0 };
        if bp_end + spill_bytes > total_size || self.blkptrs.len() < nblkptr {
            return Err(ZfsError::InvalidDmuObject("dnode nblkptr out of bounds"));
        }
        let max_bonus = total_size - bp_end - spill_bytes;
        if self.bonus.len() > max_bonus {
            return Err(ZfsError::InvalidDmuObject(
                "dnode bonus exceeds slot capacity",
            ));
        }

        out[0] = self.dn_type;
        out[1] = self.dn_indblkshift;
        out[2] = self.dn_nlevels;
        out[3] = self.dn_nblkptr;
        out[4] = self.dn_bonustype;
        out[5] = self.dn_checksum;
        out[6] = self.dn_compress;
        out[7] = self.dn_flags;

        let write_u16 = |buf: &mut [u8], off: usize, v: u16| {
            let b = match self.endian {
                Endianness::Little => v.to_le_bytes(),
                Endianness::Big => v.to_be_bytes(),
            };
            buf[off..off + 2].copy_from_slice(&b);
        };
        write_u16(out, 8, self.dn_datablkszsec);
        write_u16(out, 10, self.dn_bonuslen);
        out[12] = self.dn_extra_slots;
        out[16..24].copy_from_slice(&self.endian.write_u64(self.dn_maxblkid));
        out[24..32].copy_from_slice(&self.endian.write_u64(self.dn_used));

        for i in 0..nblkptr {
            let off = DNODE_CORE_SIZE + i * BLKPTR_SIZE;
            out[off..off + BLKPTR_SIZE].copy_from_slice(&self.blkptrs[i].to_bytes(self.endian));
        }

        if !self.bonus.is_empty() {
            out[bp_end..bp_end + self.bonus.len()].copy_from_slice(&self.bonus);
        }

        if let Some(spill) = self.spill_bp
            && has_spill
        {
            out[total_size - BLKPTR_SIZE..total_size].copy_from_slice(&spill.to_bytes(self.endian));
        }
        Ok(())
    }
}

/// Decoded on-disk `objset_phys_t`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjsetPhys {
    pub meta_dnode: DnodePhys,
    pub os_type: u64,
    pub os_flags: u64,
    pub portable_mac: [u8; 32],
    pub local_mac: [u8; 32],
    pub endian: Endianness,
}

impl ObjsetPhys {
    /// Parse an `objset_phys_t` from decrypted/decompressed block bytes.
    pub fn parse(bytes: &[u8], endian: Endianness) -> Result<Self, ZfsError> {
        if bytes.len() < OBJSET_PHYS_MIN_SIZE {
            return Err(ZfsError::InvalidDmuObject("objset_phys_t too short"));
        }
        let meta_dnode = DnodePhys::parse(&bytes[..DNODE_SIZE], endian)?;
        let os_type = endian.read_u64(bytes[704..712].try_into().unwrap());
        let os_flags = endian.read_u64(bytes[712..720].try_into().unwrap());
        let portable_mac: [u8; 32] = bytes[720..752].try_into().unwrap();
        let local_mac: [u8; 32] = bytes[752..784].try_into().unwrap();
        Ok(Self {
            meta_dnode,
            os_type,
            os_flags,
            portable_mac,
            local_mac,
            endian,
        })
    }
}

/// Resolve the level-0 [`Blkptr`] for block `blkid` in `dnode` (traversing `dn_nlevels - 1`
/// indirect blocks if needed).
pub fn resolve_dnode_blkptr<D: BlockDevice>(
    dev: &D,
    dnode: &DnodePhys,
    blkid: u64,
    ctx: &ZioReadContext<'_>,
) -> Result<Blkptr, ZfsError> {
    if dnode.dn_nlevels == 0 || dnode.blkptrs.is_empty() {
        return Err(ZfsError::InvalidDmuObject(
            "dnode has zero levels or blkptrs",
        ));
    }
    let levels = dnode.dn_nlevels as usize;
    if levels == 1 {
        return Ok(dnode
            .blkptrs
            .get(blkid as usize)
            .copied()
            .unwrap_or_else(Blkptr::zero));
    }

    let shift = (dnode.dn_indblkshift as u32)
        .checked_sub(7)
        .ok_or(ZfsError::InvalidDmuObject("invalid dn_indblkshift"))?;
    let epb_mask = (1u64 << shift) - 1;

    let top_shift = shift
        .checked_mul((levels - 1) as u32)
        .ok_or(ZfsError::InvalidDmuObject("indirect shift overflow"))?;
    let top_idx = if top_shift >= 64 {
        return Ok(Blkptr::zero());
    } else {
        (blkid >> top_shift) as usize
    };
    let Some(&mut_bp) = dnode.blkptrs.get(top_idx) else {
        return Ok(Blkptr::zero());
    };
    let mut bp = mut_bp;

    for lvl in (1..levels).rev() {
        if bp.is_hole() {
            return Ok(Blkptr::zero());
        }
        let ind_data = read_block(dev, &bp, ctx)?.data;
        let idx = ((blkid >> (shift * (lvl as u32 - 1))) & epb_mask) as usize;
        let off = idx * BLKPTR_SIZE;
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

/// Read level-0 data block `blkid` of `dnode` through the full ZIO pipeline.
pub fn read_dnode_block<D: BlockDevice>(
    dev: &D,
    dnode: &DnodePhys,
    blkid: u64,
    ctx: &ZioReadContext<'_>,
) -> Result<Vec<u8>, ZfsError> {
    let bp = resolve_dnode_blkptr(dev, dnode, blkid, ctx)?;
    if bp.is_hole() {
        return Ok(alloc::vec![0u8; dnode.data_block_size()]);
    }
    Ok(read_block(dev, &bp, ctx)?.data)
}

/// Read `dnode.spill_bp` (if present and non-hole) through the full ZIO pipeline.
pub fn read_dnode_spill<D: BlockDevice>(
    dev: &D,
    dnode: &DnodePhys,
    ctx: &ZioReadContext<'_>,
) -> Result<Option<(Vec<u8>, Endianness)>, ZfsError> {
    let Some(bp) = dnode.spill_bp else {
        return Ok(None);
    };
    if bp.is_hole() {
        return Ok(None);
    }
    let res = read_block(dev, &bp, ctx)?;
    Ok(Some((res.data, bp.byte_order())))
}

/// Read `DnodePhys` for `object_id` from an objset's `meta_dnode`.
pub fn read_dnode<D: BlockDevice>(
    dev: &D,
    meta_dnode: &DnodePhys,
    object_id: u64,
    ctx: &ZioReadContext<'_>,
) -> Result<DnodePhys, ZfsError> {
    let blk_sz = meta_dnode.data_block_size();
    if blk_sz < DNODE_SIZE || !blk_sz.is_multiple_of(DNODE_SIZE) {
        return Err(ZfsError::InvalidDmuObject("invalid metadnode block size"));
    }
    let dnodes_per_blk = (blk_sz / DNODE_SIZE) as u64;
    let blkid = object_id / dnodes_per_blk;
    let slot = (object_id % dnodes_per_blk) as usize;

    let bp = resolve_dnode_blkptr(dev, meta_dnode, blkid, ctx)?;
    let block = read_block(dev, &bp, ctx)?.data;
    let off = slot * DNODE_SIZE;
    DnodePhys::parse(&block[off..], bp.byte_order())
}

// ---------------------------------------------------------------------------
// MicroZAP & FatZAP Reader
// ---------------------------------------------------------------------------

/// A decoded ZAP entry (integer array or raw bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZapEntry {
    pub name: String,
    pub int_size: u8,
    pub raw_value: Vec<u8>,
}

impl ZapEntry {
    /// Interpret this entry as a single `u64` (standard for microZAP and `int_size == 8` fatZAP).
    pub fn as_u64(&self) -> Result<u64, ZfsError> {
        if self.int_size == 8 && self.raw_value.len() >= 8 {
            Ok(u64::from_be_bytes(self.raw_value[..8].try_into().unwrap()))
        } else {
            Err(ZfsError::InvalidDmuObject("ZAP entry is not a u64"))
        }
    }

    /// Interpret this entry as a raw byte slice (`int_size == 1`).
    pub fn as_bytes(&self) -> Result<&[u8], ZfsError> {
        if self.int_size == 1 {
            Ok(&self.raw_value)
        } else {
            Err(ZfsError::InvalidDmuObject("ZAP entry is not a byte array"))
        }
    }

    /// Interpret this entry as an array of `u16` values (`int_size == 2`, big-endian on wire).
    pub fn as_u16_vec(&self) -> Result<Vec<u16>, ZfsError> {
        if self.int_size != 2 || !self.raw_value.len().is_multiple_of(2) {
            return Err(ZfsError::InvalidDmuObject("ZAP entry is not a u16 array"));
        }
        let (chunks, _) = self.raw_value.as_chunks::<2>();
        Ok(chunks.iter().map(|c| u16::from_be_bytes(*c)).collect())
    }

    /// Interpret this entry as an array of `u64` values (`int_size == 8`, big-endian on wire).
    pub fn as_u64_vec(&self) -> Result<Vec<u64>, ZfsError> {
        if self.int_size != 8 || !self.raw_value.len().is_multiple_of(8) {
            return Err(ZfsError::InvalidDmuObject("ZAP entry is not a u64 array"));
        }
        let (chunks, _) = self.raw_value.as_chunks::<8>();
        Ok(chunks.iter().map(|c| u64::from_be_bytes(*c)).collect())
    }
}

/// Read all entries from a microZAP or fatZAP object dnode.
pub fn read_zap_entries<D: BlockDevice>(
    dev: &D,
    dnode: &DnodePhys,
    ctx: &ZioReadContext<'_>,
) -> Result<Vec<ZapEntry>, ZfsError> {
    let bp0 = resolve_dnode_blkptr(dev, dnode, 0, ctx)?;
    if bp0.is_hole() {
        return Ok(Vec::new());
    }
    let endian = bp0.byte_order();
    let blk0 = read_block(dev, &bp0, ctx)?.data;
    if blk0.len() < 64 {
        return Err(ZfsError::InvalidDmuObject("ZAP block 0 too short"));
    }

    let block_type = endian.read_u64(blk0[0..8].try_into().unwrap());
    if block_type == ZBT_MICRO {
        return parse_micro_zap(&blk0, endian);
    }
    if block_type != ZBT_HEADER {
        return Err(ZfsError::InvalidDmuObject("unknown ZAP block type"));
    }

    let magic = endian.read_u64(blk0[8..16].try_into().unwrap());
    if magic != ZAP_MAGIC {
        return Err(ZfsError::InvalidDmuObject("invalid fatZAP magic"));
    }

    // Collect distinct leaf block IDs from the pointer table.
    let ptrtbl_blk = endian.read_u64(blk0[16..24].try_into().unwrap());
    let ptrtbl_numblks = endian.read_u64(blk0[24..32].try_into().unwrap());
    let ptrtbl_shift = endian.read_u64(blk0[32..40].try_into().unwrap());

    let mut leaf_blks: Vec<u64> = Vec::new();
    let mut push_unique = |id: u64| {
        if id != 0 && !leaf_blks.contains(&id) {
            leaf_blks.push(id);
        }
    };

    if ptrtbl_numblks == 0 {
        // Embedded pointer table occupies the second half of block 0.
        let half = blk0.len() / 2;
        let count = (1usize << ptrtbl_shift.min(16)).min(half / 8);
        for i in 0..count {
            let off = half + i * 8;
            let leaf_id = endian.read_u64(blk0[off..off + 8].try_into().unwrap());
            push_unique(leaf_id);
        }
    } else {
        for b in 0..ptrtbl_numblks {
            let pt_blk = read_dnode_block(dev, dnode, ptrtbl_blk + b, ctx)?;
            let (chunks, _) = pt_blk.as_chunks::<8>();
            for c in chunks {
                push_unique(endian.read_u64(*c));
            }
        }
    }

    let mut entries = Vec::new();
    for leaf_id in leaf_blks {
        let leaf_bp = resolve_dnode_blkptr(dev, dnode, leaf_id, ctx)?;
        let leaf_data = read_block(dev, &leaf_bp, ctx)?.data;
        parse_fat_zap_leaf(&leaf_data, leaf_bp.byte_order(), &mut entries)?;
    }
    Ok(entries)
}

/// Look up a key by exact name in a ZAP object.
pub fn zap_lookup<D: BlockDevice>(
    dev: &D,
    dnode: &DnodePhys,
    key: &str,
    ctx: &ZioReadContext<'_>,
) -> Result<ZapEntry, ZfsError> {
    let entries = read_zap_entries(dev, dnode, ctx)?;
    entries
        .into_iter()
        .find(|e| e.name == key)
        .ok_or(ZfsError::ZapKeyNotFound)
}

/// Encode `(name, u64_value)` pairs into an OpenZFS microZAP block (`ZBT_MICRO`).
///
/// `block_size` must be a multiple of 512 bytes (`512..=16384`). Each entry name
/// must be `1..=49` bytes (fits in the 50-byte NUL-terminated `mze_name` field).
pub fn encode_micro_zap(
    entries: &[(&str, u64)],
    salt: u64,
    block_size: usize,
    endian: Endianness,
) -> Result<Vec<u8>, ZfsError> {
    if block_size < 512 || !block_size.is_multiple_of(512) || block_size > 16384 {
        return Err(ZfsError::InvalidDmuObject("invalid microZAP block size"));
    }
    let max_entries = (block_size - 64) / 64;
    if entries.len() > max_entries {
        return Err(ZfsError::InvalidDmuObject(
            "too many entries for microZAP block size",
        ));
    }
    let mut blk = alloc::vec![0u8; block_size];
    blk[0..8].copy_from_slice(&endian.write_u64(ZBT_MICRO));
    blk[8..16].copy_from_slice(&endian.write_u64(salt));

    for (idx, &(name, value)) in entries.iter().enumerate() {
        let nb = name.as_bytes();
        if nb.is_empty() || nb.len() >= 50 {
            return Err(ZfsError::InvalidDmuObject(
                "microZAP entry name must be 1..=49 bytes",
            ));
        }
        let off = 64 + idx * 64;
        blk[off..off + 8].copy_from_slice(&endian.write_u64(value));
        blk[off + 14..off + 14 + nb.len()].copy_from_slice(nb);
        blk[off + 14 + nb.len()] = 0;
    }
    Ok(blk)
}

/// Parse all entries from a microZAP block (`ZBT_MICRO`).
pub fn parse_micro_zap(blk: &[u8], endian: Endianness) -> Result<Vec<ZapEntry>, ZfsError> {
    if blk.len() < 64 {
        return Err(ZfsError::InvalidDmuObject("microZAP block too short"));
    }
    let mut out = Vec::new();
    let mut off = 64usize;
    while off + 64 <= blk.len() {
        let name_bytes = &blk[off + 14..off + 64];
        let nul = name_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_bytes.len());
        if nul > 0 {
            let val = endian.read_u64([
                blk[off],
                blk[off + 1],
                blk[off + 2],
                blk[off + 3],
                blk[off + 4],
                blk[off + 5],
                blk[off + 6],
                blk[off + 7],
            ]);
            let name =
                core::str::from_utf8(&name_bytes[..nul]).map_err(|_| ZfsError::InvalidUtf8)?;
            out.push(ZapEntry {
                name: String::from(name),
                int_size: 8,
                raw_value: val.to_be_bytes().to_vec(),
            });
        }
        off += 64;
    }
    Ok(out)
}

/// Parse all entries from a single fatZAP leaf block (`ZBT_LEAF`).
pub fn parse_fat_zap_leaf(
    leaf: &[u8],
    endian: Endianness,
    out: &mut Vec<ZapEntry>,
) -> Result<(), ZfsError> {
    if leaf.len() < 512 || !leaf.len().is_power_of_two() {
        return Err(ZfsError::InvalidDmuObject("invalid fatZAP leaf size"));
    }
    let btype = endian.read_u64(leaf[0..8].try_into().unwrap());
    let magic = match endian {
        Endianness::Little => u32::from_le_bytes(leaf[24..28].try_into().unwrap()),
        Endianness::Big => u32::from_be_bytes(leaf[24..28].try_into().unwrap()),
    };
    if btype != ZBT_LEAF || magic != ZAP_LEAF_MAGIC {
        return Err(ZfsError::InvalidDmuObject("invalid fatZAP leaf header"));
    }

    let bs = leaf.len().trailing_zeros() as usize;
    let hash_entries = 1usize << (bs - 5);
    let chunks_offset = 48 + hash_entries * 2;
    if chunks_offset >= leaf.len() {
        return Err(ZfsError::InvalidDmuObject(
            "fatZAP chunks offset out of bounds",
        ));
    }
    let num_chunks = (leaf.len() - chunks_offset) / ZAP_LEAF_CHUNKSIZE;

    let read_u16 = |slice: &[u8]| match endian {
        Endianness::Little => u16::from_le_bytes([slice[0], slice[1]]),
        Endianness::Big => u16::from_be_bytes([slice[0], slice[1]]),
    };

    let read_chain = |start_chunk: u16, total_bytes: usize| -> Result<Vec<u8>, ZfsError> {
        let mut buf = Vec::with_capacity(total_bytes);
        let mut cur = start_chunk;
        let mut hops = 0usize;
        while buf.len() < total_bytes {
            if cur == CHAIN_END || (cur as usize) >= num_chunks || hops > num_chunks {
                return Err(ZfsError::InvalidDmuObject("fatZAP array chain broken"));
            }
            let c_off = chunks_offset + (cur as usize) * ZAP_LEAF_CHUNKSIZE;
            if leaf[c_off] != ZAP_CHUNK_ARRAY {
                return Err(ZfsError::InvalidDmuObject("fatZAP expected array chunk"));
            }
            let take = ZAP_LEAF_ARRAY_BYTES.min(total_bytes - buf.len());
            buf.extend_from_slice(&leaf[c_off + 1..c_off + 1 + take]);
            cur = read_u16(&leaf[c_off + 22..c_off + 24]);
            hops += 1;
        }
        Ok(buf)
    };

    for idx in 0..num_chunks {
        let off = chunks_offset + idx * ZAP_LEAF_CHUNKSIZE;
        if leaf[off] != ZAP_CHUNK_ENTRY {
            continue;
        }
        let int_size = leaf[off + 1];
        let name_chunk = read_u16(&leaf[off + 4..off + 6]);
        let name_numints = read_u16(&leaf[off + 6..off + 8]) as usize;
        let value_chunk = read_u16(&leaf[off + 8..off + 10]);
        let value_numints = read_u16(&leaf[off + 10..off + 12]) as usize;

        let name_raw = read_chain(name_chunk, name_numints)?;
        let nul = name_raw
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_raw.len());
        let name = core::str::from_utf8(&name_raw[..nul]).map_err(|_| ZfsError::InvalidUtf8)?;

        let val_bytes = (int_size as usize)
            .checked_mul(value_numints)
            .ok_or(ZfsError::InvalidDmuObject("fatZAP value size overflow"))?;
        let raw_value = read_chain(value_chunk, val_bytes)?;

        out.push(ZapEntry {
            name: String::from(name),
            int_size,
            raw_value,
        });
    }
    Ok(())
}

/// Compute OpenZFS `zap_hash(salt, key)` using `ZFS_CRC64_POLY` (`0xC96C5795D7870F42`),
/// masked to the top 28 bits (`ZAP_HASHBITS = 28`).
#[must_use]
pub fn zap_hash(salt: u64, key: &str) -> u64 {
    let mut crc = salt;
    for &byte in key.as_bytes() {
        let mut x = (crc ^ u64::from(byte)) & 0xff;
        for _ in 0..8 {
            x = (x >> 1) ^ if (x & 1) != 0 { ZFS_CRC64_POLY } else { 0 };
        }
        crc = (crc >> 8) ^ x;
    }
    crc & !((1u64 << (64 - 28)) - 1)
}

/// A typed entry for [`encode_fat_zap`].
#[derive(Debug, Clone, Copy)]
pub enum FatZapValue<'a> {
    /// Single 64-bit unsigned integer (`int_size = 8`, `num_ints = 1`).
    U64(u64),
    /// Raw byte array (`int_size = 1`, `num_ints = bytes.len()`).
    Bytes(&'a [u8]),
    /// Array of 64-bit unsigned integers (`int_size = 8`, `num_ints = vals.len()`).
    U64Array(&'a [u64]),
}

/// Encode `(name, FatZapValue)` entries into a 2-block FatZAP (`header_block`, `leaf_block`)
/// of size `block_size` (typically `16384` bytes, power of two in `1024..=16384`).
///
/// Uses OpenZFS's embedded pointer table in block 0 (`zt_numblks = 0`, all `2^(bs-4)`
/// slots pointing to leaf block `1`) and exact `zap_hash` bucket chains in block 1.
pub fn encode_fat_zap(
    entries: &[(&str, FatZapValue<'_>)],
    salt: u64,
    block_size: usize,
    endian: Endianness,
) -> Result<(Vec<u8>, Vec<u8>), ZfsError> {
    if !(1024..=16384).contains(&block_size) || !block_size.is_power_of_two() {
        return Err(ZfsError::InvalidDmuObject("invalid fatZAP block size"));
    }

    let bs = block_size.trailing_zeros() as usize;
    let ptrtbl_shift = (bs - 4) as u64;
    let ptrtbl_entries = 1usize << (bs - 4);
    let hash_entries = 1usize << (bs - 5);
    let chunks_offset = 48 + hash_entries * 2;
    let num_chunks = (block_size - chunks_offset) / ZAP_LEAF_CHUNKSIZE;

    let write_u16 = |buf: &mut [u8], off: usize, v: u16| {
        let b = match endian {
            Endianness::Little => v.to_le_bytes(),
            Endianness::Big => v.to_be_bytes(),
        };
        buf[off..off + 2].copy_from_slice(&b);
    };
    let write_u32 = |buf: &mut [u8], off: usize, v: u32| {
        let b = match endian {
            Endianness::Little => v.to_le_bytes(),
            Endianness::Big => v.to_be_bytes(),
        };
        buf[off..off + 4].copy_from_slice(&b);
    };

    // Build block 0: zap_phys_t + embedded pointer table (every slot = leaf block 1).
    let mut hdr = alloc::vec![0u8; block_size];
    hdr[0..8].copy_from_slice(&endian.write_u64(ZBT_HEADER));
    hdr[8..16].copy_from_slice(&endian.write_u64(ZAP_MAGIC));
    // zt_blk = 0, zt_numblks = 0, zt_shift = bs - 4, zt_nextblk = 0, zt_blks_copied = 0
    hdr[32..40].copy_from_slice(&endian.write_u64(ptrtbl_shift));
    hdr[56..64].copy_from_slice(&endian.write_u64(2)); // zap_freeblk = 2
    hdr[64..72].copy_from_slice(&endian.write_u64(1)); // zap_num_leafs = 1
    hdr[72..80].copy_from_slice(&endian.write_u64(entries.len() as u64)); // zap_num_entries
    hdr[80..88].copy_from_slice(&endian.write_u64(salt));
    let half = block_size / 2;
    for i in 0..ptrtbl_entries {
        let off = half + i * 8;
        hdr[off..off + 8].copy_from_slice(&endian.write_u64(1));
    }

    // Build block 1: zap_leaf_phys_t.
    let mut leaf = alloc::vec![0u8; block_size];
    leaf[0..8].copy_from_slice(&endian.write_u64(ZBT_LEAF));
    write_u32(&mut leaf, 24, ZAP_LEAF_MAGIC);
    write_u16(&mut leaf, 30, entries.len() as u16); // lh_nentries
    for i in 0..hash_entries {
        write_u16(&mut leaf, 48 + i * 2, CHAIN_END);
    }

    let mut next_free = 0usize;
    let alloc_chain =
        |leaf: &mut [u8], next_free: &mut usize, raw: &[u8]| -> Result<u16, ZfsError> {
            let nchunks = if raw.is_empty() {
                1
            } else {
                raw.len().div_ceil(ZAP_LEAF_ARRAY_BYTES)
            };
            if *next_free + nchunks > num_chunks {
                return Err(ZfsError::InvalidDmuObject("fatZAP leaf capacity exceeded"));
            }
            let first = *next_free as u16;
            for idx in 0..nchunks {
                let c_idx = *next_free + idx;
                let off = chunks_offset + c_idx * ZAP_LEAF_CHUNKSIZE;
                leaf[off] = ZAP_CHUNK_ARRAY;
                let start = idx * ZAP_LEAF_ARRAY_BYTES;
                if start < raw.len() {
                    let take = ZAP_LEAF_ARRAY_BYTES.min(raw.len() - start);
                    leaf[off + 1..off + 1 + take].copy_from_slice(&raw[start..start + take]);
                }
                let next = if idx + 1 < nchunks {
                    (c_idx + 1) as u16
                } else {
                    CHAIN_END
                };
                write_u16(leaf, off + 22, next);
            }
            *next_free += nchunks;
            Ok(first)
        };

    for &(name, val) in entries {
        if name.is_empty() {
            return Err(ZfsError::InvalidDmuObject("fatZAP key must not be empty"));
        }
        if next_free >= num_chunks {
            return Err(ZfsError::InvalidDmuObject("fatZAP leaf capacity exceeded"));
        }
        let entry_chunk = next_free;
        next_free += 1;

        let mut name_nul = Vec::with_capacity(name.len() + 1);
        name_nul.extend_from_slice(name.as_bytes());
        name_nul.push(0);
        let name_chunk = alloc_chain(&mut leaf, &mut next_free, &name_nul)?;

        let (int_size, val_numints, val_bytes): (u8, u16, Vec<u8>) = match val {
            FatZapValue::U64(v) => (8, 1, v.to_be_bytes().to_vec()),
            FatZapValue::Bytes(b) => (1, b.len() as u16, b.to_vec()),
            FatZapValue::U64Array(vals) => {
                let mut buf = Vec::with_capacity(vals.len() * 8);
                for &v in vals {
                    buf.extend_from_slice(&v.to_be_bytes());
                }
                (8, vals.len() as u16, buf)
            }
        };
        let value_chunk = alloc_chain(&mut leaf, &mut next_free, &val_bytes)?;

        let h = zap_hash(salt, name);
        let bucket = (h >> (64 - (bs - 5))) as usize;
        let bucket_off = 48 + bucket * 2;
        let old_head = match endian {
            Endianness::Little => u16::from_le_bytes([leaf[bucket_off], leaf[bucket_off + 1]]),
            Endianness::Big => u16::from_be_bytes([leaf[bucket_off], leaf[bucket_off + 1]]),
        };

        // Compute collision differentiator (cd) if another entry in the bucket shares `h`.
        let mut cd = 0u16;
        let mut cur = old_head;
        while cur != CHAIN_END {
            let coff = chunks_offset + (cur as usize) * ZAP_LEAF_CHUNKSIZE;
            let ch = endian.read_u64(leaf[coff + 16..coff + 24].try_into().unwrap());
            if ch == h {
                let c_cd = match endian {
                    Endianness::Little => u16::from_le_bytes([leaf[coff + 12], leaf[coff + 13]]),
                    Endianness::Big => u16::from_be_bytes([leaf[coff + 12], leaf[coff + 13]]),
                };
                cd = cd.max(c_cd.saturating_add(1));
            }
            cur = match endian {
                Endianness::Little => u16::from_le_bytes([leaf[coff + 2], leaf[coff + 3]]),
                Endianness::Big => u16::from_be_bytes([leaf[coff + 2], leaf[coff + 3]]),
            };
        }

        let eoff = chunks_offset + entry_chunk * ZAP_LEAF_CHUNKSIZE;
        leaf[eoff] = ZAP_CHUNK_ENTRY;
        leaf[eoff + 1] = int_size;
        write_u16(&mut leaf, eoff + 2, old_head);
        write_u16(&mut leaf, eoff + 4, name_chunk);
        write_u16(&mut leaf, eoff + 6, name_nul.len() as u16);
        write_u16(&mut leaf, eoff + 8, value_chunk);
        write_u16(&mut leaf, eoff + 10, val_numints);
        write_u16(&mut leaf, eoff + 12, cd);
        leaf[eoff + 16..eoff + 24].copy_from_slice(&endian.write_u64(h));
        write_u16(&mut leaf, bucket_off, entry_chunk as u16);
    }

    // Link remaining chunks onto freelist.
    let nfree = num_chunks - next_free;
    write_u16(&mut leaf, 28, nfree as u16);
    if nfree == 0 {
        write_u16(&mut leaf, 34, CHAIN_END);
    } else {
        write_u16(&mut leaf, 34, next_free as u16);
        for c_idx in next_free..num_chunks {
            let off = chunks_offset + c_idx * ZAP_LEAF_CHUNKSIZE;
            leaf[off] = ZAP_CHUNK_FREE;
            let next = if c_idx + 1 < num_chunks {
                (c_idx + 1) as u16
            } else {
                CHAIN_END
            };
            write_u16(&mut leaf, off + 22, next);
        }
    }

    Ok((hdr, leaf))
}

// ---------------------------------------------------------------------------
// High-level MOS & Dataset Crypto-Key Helpers
// ---------------------------------------------------------------------------

/// Decoded `dsl_dir_phys_t` fields relevant for traversing datasets, clones, & encryption keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DslDirPhys {
    pub creation_time: u64,
    pub head_dataset_obj: u64,
    pub parent_obj: u64,
    pub origin_obj: u64,
    pub child_dir_zapobj: u64,
    pub used_bytes: u64,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
    pub props_zapobj: u64,
}

impl DslDirPhys {
    pub fn parse(bonus: &[u8], endian: Endianness) -> Result<Self, ZfsError> {
        if bonus.len() < 96 {
            return Err(ZfsError::InvalidDmuObject("dsl_dir_phys_t bonus too short"));
        }
        let u64_at = |off: usize| {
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
        Ok(Self {
            creation_time: u64_at(0),
            head_dataset_obj: u64_at(8),
            parent_obj: u64_at(16),
            origin_obj: u64_at(24),
            child_dir_zapobj: u64_at(32),
            used_bytes: u64_at(40),
            compressed_bytes: u64_at(48),
            uncompressed_bytes: u64_at(56),
            props_zapobj: u64_at(80),
        })
    }
}

/// Decoded `dsl_dataset_phys_t` fields (dataset/snapshot metadata & `ds_bp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DslDatasetPhys {
    pub dir_obj: u64,
    pub prev_snap_obj: u64,
    pub prev_snap_txg: u64,
    pub next_snap_obj: u64,
    pub snapnames_zapobj: u64,
    pub num_children: u64,
    pub creation_time: u64,
    pub creation_txg: u64,
    pub deadlist_obj: u64,
    pub referenced_bytes: u64,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
    pub unique_bytes: u64,
    pub fsid_guid: u64,
    pub guid: u64,
    pub flags: u64,
    pub bp: Blkptr,
    pub next_clones_obj: u64,
    pub props_obj: u64,
    pub userrefs_obj: u64,
}

impl DslDatasetPhys {
    pub fn parse(bonus: &[u8], endian: Endianness) -> Result<Self, ZfsError> {
        if bonus.len() < 128 + BLKPTR_SIZE {
            return Err(ZfsError::InvalidDmuObject(
                "dsl_dataset_phys_t bonus too short",
            ));
        }
        let u64_at = |off: usize| {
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
        let mut bp_raw = [0u8; BLKPTR_SIZE];
        bp_raw.copy_from_slice(&bonus[128..128 + BLKPTR_SIZE]);
        let next_clones_obj = if bonus.len() >= 264 { u64_at(256) } else { 0 };
        let props_obj = if bonus.len() >= 272 { u64_at(264) } else { 0 };
        let userrefs_obj = if bonus.len() >= 280 { u64_at(272) } else { 0 };
        Ok(Self {
            dir_obj: u64_at(0),
            prev_snap_obj: u64_at(8),
            prev_snap_txg: u64_at(16),
            next_snap_obj: u64_at(24),
            snapnames_zapobj: u64_at(32),
            num_children: u64_at(40),
            creation_time: u64_at(48),
            creation_txg: u64_at(56),
            deadlist_obj: u64_at(64),
            referenced_bytes: u64_at(72),
            compressed_bytes: u64_at(80),
            uncompressed_bytes: u64_at(88),
            unique_bytes: u64_at(96),
            fsid_guid: u64_at(104),
            guid: u64_at(112),
            flags: u64_at(120),
            bp: Blkptr::from_bytes(&bp_raw, endian),
            next_clones_obj,
            props_obj,
            userrefs_obj,
        })
    }

    /// Returns `true` if this dataset is a snapshot (`snapnames_zapobj == 0`).
    #[must_use]
    pub const fn is_snapshot(&self) -> bool {
        self.snapnames_zapobj == 0
    }
}

/// Read the pool's optional 32-byte `org.illumos:checksum_salt` (for BLAKE3) and
/// `root_dataset` object ID from the MOS Object Directory (object 1).
pub fn read_mos_directory_info<D: BlockDevice>(
    dev: &D,
    mos: &ObjsetPhys,
) -> Result<(u64, Option<[u8; 32]>), ZfsError> {
    let ctx = ZioReadContext::default();
    let dir_dn = read_dnode(dev, &mos.meta_dnode, DMU_POOL_DIRECTORY_OBJECT, &ctx)?;
    let root_ds = zap_lookup(dev, &dir_dn, "root_dataset", &ctx)?.as_u64()?;
    let salt = match zap_lookup(dev, &dir_dn, "org.illumos:checksum_salt", &ctx) {
        Ok(entry) => {
            let b = entry.as_bytes()?;
            if b.len() == 32 {
                let mut s = [0u8; 32];
                s.copy_from_slice(b);
                Some(s)
            } else {
                None
            }
        }
        Err(ZfsError::ZapKeyNotFound) => None,
        Err(e) => return Err(e),
    };
    Ok((root_ds, salt))
}

/// Read wrapped key parameters + optional PBKDF2 salt/iters from a `dsl_dir`'s
/// `com.datto:crypto_key_obj` ZAP in the MOS.
pub struct OnDiskCryptoKey {
    pub dck_obj: u64,
    pub root_ddobj: u64,
    pub keyformat: u64,
    pub pbkdf2_salt: Option<u64>,
    pub pbkdf2_iters: Option<u64>,
    pub wrapped: WrappedKeyParams,
}

impl OnDiskCryptoKey {
    /// Load wrapped encryption parameters for a `dsl_dir` object in `mos`.
    pub fn load_for_dsl_dir<D: BlockDevice>(
        dev: &D,
        mos: &ObjsetPhys,
        dsl_dir_obj: u64,
        ctx: &ZioReadContext<'_>,
    ) -> Result<Self, ZfsError> {
        let dd_dn = read_dnode(dev, &mos.meta_dnode, dsl_dir_obj, ctx)?;
        let dck_obj = zap_lookup(dev, &dd_dn, "com.datto:crypto_key_obj", ctx)?.as_u64()?;
        let dck_dn = read_dnode(dev, &mos.meta_dnode, dck_obj, ctx)?;

        let suite_raw = zap_lookup(dev, &dck_dn, "DSL_CRYPTO_SUITE", ctx)?.as_u64()?;
        let suite = ZioCryptSuite::from_u64(suite_raw)?;
        let guid = zap_lookup(dev, &dck_dn, "DSL_CRYPTO_GUID", ctx)?.as_u64()?;
        let version = match zap_lookup(dev, &dck_dn, "DSL_CRYPTO_VERSION", ctx) {
            Ok(e) => e.as_u64()?,
            Err(ZfsError::ZapKeyNotFound) => 0,
            Err(e) => return Err(e),
        };

        let master_entry = zap_lookup(dev, &dck_dn, "DSL_CRYPTO_MASTER_KEY_1", ctx)?;
        let master_key_enc = master_entry.as_bytes()?.to_vec();

        let hmac_entry = zap_lookup(dev, &dck_dn, "DSL_CRYPTO_HMAC_KEY_1", ctx)?;
        let hmac_slice = hmac_entry.as_bytes()?;
        if hmac_slice.len() != SHA512_HMAC_KEYLEN {
            return Err(ZfsError::InvalidKeyLength {
                expected: SHA512_HMAC_KEYLEN,
                actual: hmac_slice.len(),
            });
        }
        let mut hmac_key_enc = [0u8; SHA512_HMAC_KEYLEN];
        hmac_key_enc.copy_from_slice(hmac_slice);

        let iv_entry = zap_lookup(dev, &dck_dn, "DSL_CRYPTO_IV", ctx)?;
        let iv_slice = iv_entry.as_bytes()?;
        if iv_slice.len() != ZIO_DATA_IV_LEN {
            return Err(ZfsError::InvalidKeyLength {
                expected: ZIO_DATA_IV_LEN,
                actual: iv_slice.len(),
            });
        }
        let mut iv = [0u8; ZIO_DATA_IV_LEN];
        iv.copy_from_slice(iv_slice);

        let mac_entry = zap_lookup(dev, &dck_dn, "DSL_CRYPTO_MAC", ctx)?;
        let mac_slice = mac_entry.as_bytes()?;
        if mac_slice.len() != ZIO_DATA_MAC_LEN {
            return Err(ZfsError::InvalidKeyLength {
                expected: ZIO_DATA_MAC_LEN,
                actual: mac_slice.len(),
            });
        }
        let mut mac = [0u8; ZIO_DATA_MAC_LEN];
        mac.copy_from_slice(mac_slice);

        // `keyformat`, `pbkdf2salt`, and `pbkdf2iters` live in the encryption root's `dd_props_zapobj`
        // (and/or in the dck ZAP). Check dck ZAP first, then fall back to `dd_props_zapobj`.
        let dd_phys = DslDirPhys::parse(&dd_dn.bonus, dd_dn.endian)?;
        let props_dn = read_dnode(dev, &mos.meta_dnode, dd_phys.props_zapobj, ctx)?;

        let lookup_prop = |name: &str| -> Option<u64> {
            zap_lookup(dev, &dck_dn, name, ctx)
                .or_else(|_| zap_lookup(dev, &props_dn, name, ctx))
                .ok()
                .and_then(|e| e.as_u64().ok())
        };

        let keyformat = lookup_prop("keyformat").unwrap_or(1);
        let pbkdf2_salt = lookup_prop("pbkdf2salt");
        let pbkdf2_iters = lookup_prop("pbkdf2iters");
        let root_ddobj = lookup_prop("DSL_CRYPTO_ROOT_DDOBJ").unwrap_or(dsl_dir_obj);

        Ok(Self {
            dck_obj,
            root_ddobj,
            keyformat,
            pbkdf2_salt,
            pbkdf2_iters,
            wrapped: WrappedKeyParams {
                suite,
                version,
                guid,
                master_key_enc,
                hmac_key_enc,
                iv,
                mac,
            },
        })
    }

    /// Unwrap using a 32-byte raw key (`keyformat=raw`).
    pub fn unwrap_with_raw(&self, raw_key: &[u8]) -> Result<ZioCryptKey, ZfsError> {
        let wkey = WrappingKey::from_raw_slice(raw_key)?;
        ZioCryptKey::unwrap(&wkey, &self.wrapped)
    }

    /// Unwrap using a passphrase (`keyformat=passphrase`) with on-disk `pbkdf2salt` & `pbkdf2iters`.
    pub fn unwrap_with_passphrase(&self, passphrase: &[u8]) -> Result<ZioCryptKey, ZfsError> {
        let salt = self
            .pbkdf2_salt
            .ok_or(ZfsError::MissingConfigField("pbkdf2salt"))?;
        let iters = self
            .pbkdf2_iters
            .ok_or(ZfsError::MissingConfigField("pbkdf2iters"))?;
        let wkey = WrappingKey::from_passphrase(passphrase, salt, iters)?;
        ZioCryptKey::unwrap(&wkey, &self.wrapped)
    }
}

#[cfg(test)]
mod tests {
    use super::{FatZapValue, encode_fat_zap, parse_fat_zap_leaf, zap_hash};
    use crate::checksum::Endianness;

    #[test]
    fn zap_hash_matches_openzfs_object_60() {
        let salt = 0x0155_cec9u64;
        assert_eq!(zap_hash(salt, "DSL_CRYPTO_SUITE"), 0x04b3_eb60_0000_0000);
        assert_eq!(
            zap_hash(salt, "DSL_CRYPTO_ROOT_DDOBJ"),
            0x2ce7_3ff0_0000_0000
        );
        assert_eq!(zap_hash(salt, "DSL_CRYPTO_GUID"), 0x09f1_a950_0000_0000);
    }

    #[test]
    fn encode_fat_zap_roundtrips_through_parse_fat_zap_leaf() {
        let key_bytes = [0xabu8; 32];
        let hmac_bytes = [0xcdu8; 64];
        let (_hdr, leaf) = encode_fat_zap(
            &[
                ("DSL_CRYPTO_SUITE", FatZapValue::U64(8)),
                ("DSL_CRYPTO_MASTER_KEY_1", FatZapValue::Bytes(&key_bytes)),
                ("DSL_CRYPTO_HMAC_KEY_1", FatZapValue::Bytes(&hmac_bytes)),
            ],
            0x1234_5678,
            16384,
            Endianness::Little,
        )
        .unwrap();
        let mut parsed = alloc::vec::Vec::new();
        parse_fat_zap_leaf(&leaf, Endianness::Little, &mut parsed).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].name, "DSL_CRYPTO_SUITE");
        assert_eq!(parsed[0].as_u64().unwrap(), 8);
        assert_eq!(parsed[1].name, "DSL_CRYPTO_MASTER_KEY_1");
        assert_eq!(parsed[1].as_bytes().unwrap(), &key_bytes);
        assert_eq!(parsed[2].name, "DSL_CRYPTO_HMAC_KEY_1");
        assert_eq!(parsed[2].as_bytes().unwrap(), &hmac_bytes);
    }
}
