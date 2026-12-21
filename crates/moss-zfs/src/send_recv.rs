//! OpenZFS `2.4.5` DRR send/receive stream wire codec, verification, and DMU/DSL plans.
//!
//! Matches `include/sys/zfs_ioctl.h`, `include/sys/fs/zfs.h`, and
//! `module/zfs/dmu_send.c:dump_record()` byte-for-byte:
//! - Every `dmu_replay_record_t` header is `312` bytes (`8`-byte header + `304`-byte union),
//!   with the running native-endian Fletcher-4 `drr_checksum` at byte offset `280..312`.
//! - `DRR_BEGIN` carries `DMU_BACKUP_MAGIC = 0x2F5B_ACBA_C`, `drr_versioninfo`, and
//!   a `256`-byte NUL-terminated `drr_toname` without an overlaid `drr_checksum`.
//! - `DRR_END` carries the running Fletcher-4 checksum of the entire preceding stream
//!   (header `0..280` inclusive, and every preceding record & payload).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::BlockDevice;
use crate::checksum::{Fletcher4Hasher, ZioCksum};
use crate::dmu::{
    DNODE_SIZE, DnodePhys, ObjsetPhys, read_dnode, read_dnode_spill, resolve_dnode_blkptr,
};
use crate::error::ZfsError;
use crate::zio::{ZioReadContext, read_block};

/// OpenZFS `ZFS_IOC_RECV` (`0x5A1B`).
pub const ZFS_IOC_RECV: u32 = 0x5A1B;
/// OpenZFS `ZFS_IOC_SEND` (`0x5A1C`).
pub const ZFS_IOC_SEND: u32 = 0x5A1C;
/// OpenZFS `ZFS_IOC_SEND_NEW` (`0x5A40`).
pub const ZFS_IOC_SEND_NEW: u32 = 0x5A40;
/// OpenZFS `ZFS_IOC_RECV_NEW` (`0x5A46`).
pub const ZFS_IOC_RECV_NEW: u32 = 0x5A46;

/// OpenZFS `DMU_BACKUP_MAGIC` (`0x2F5bacbac`).
pub const DMU_BACKUP_MAGIC: u64 = 0x0002_F5BA_CBAC;
/// `DMU_SUBSTREAM` header type (`drr_versioninfo & 0x3`).
pub const DMU_SUBSTREAM: u64 = 0x1;
/// `DMU_COMPOUNDSTREAM` header type (`drr_versioninfo & 0x3`).
pub const DMU_COMPOUNDSTREAM: u64 = 0x2;

/// OpenZFS `DMU_OST_ZFS` (`2`).
pub const DMU_OST_ZFS: u32 = 2;
/// OpenZFS `DMU_OST_ZVOL` (`3`).
pub const DMU_OST_ZVOL: u32 = 3;

/// Fixed size of `dmu_replay_record_t` on 64-bit OpenZFS (`8 + 304 = 312` bytes).
pub const DRR_RECORD_SIZE: usize = 312;
/// Byte offset of `drr_u.drr_checksum.drr_checksum` within `dmu_replay_record_t`.
pub const DRR_CHECKSUM_OFFSET: usize = 280;
/// `MAXNAMELEN` (`drr_toname` buffer capacity).
pub const DRR_MAX_NAMELEN: usize = 256;

/// `ZIO_DATA_SALT_LEN` (`8`).
pub const ZIO_DATA_SALT_LEN: usize = 8;
/// `ZIO_DATA_IV_LEN` (`12`).
pub const ZIO_DATA_IV_LEN: usize = 12;
/// `ZIO_DATA_MAC_LEN` (`16`).
pub const ZIO_DATA_MAC_LEN: usize = 16;

// `DMU_BACKUP_FEATURE_*` bits (shifted left by 2 in `drr_versioninfo`).
pub const DMU_BACKUP_FEATURE_DEDUP: u64 = 1 << 0;
pub const DMU_BACKUP_FEATURE_DEDUPPROPS: u64 = 1 << 1;
pub const DMU_BACKUP_FEATURE_SA_SPILL: u64 = 1 << 2;
pub const DMU_BACKUP_FEATURE_EMBED_DATA: u64 = 1 << 16;
pub const DMU_BACKUP_FEATURE_LZ4: u64 = 1 << 17;
pub const DMU_BACKUP_FEATURE_LARGE_BLOCKS: u64 = 1 << 19;
pub const DMU_BACKUP_FEATURE_RESUMING: u64 = 1 << 20;
pub const DMU_BACKUP_FEATURE_REDACTED: u64 = 1 << 21;
pub const DMU_BACKUP_FEATURE_COMPRESSED: u64 = 1 << 22;
pub const DMU_BACKUP_FEATURE_LARGE_DNODE: u64 = 1 << 23;
pub const DMU_BACKUP_FEATURE_RAW: u64 = 1 << 24;
pub const DMU_BACKUP_FEATURE_ZSTD: u64 = 1 << 25;
pub const DMU_BACKUP_FEATURE_HOLDS: u64 = 1 << 26;
pub const DMU_BACKUP_FEATURE_SWITCH_TO_LARGE_BLOCKS: u64 = 1 << 27;
pub const DMU_BACKUP_FEATURE_LONGNAME: u64 = 1 << 28;
pub const DMU_BACKUP_FEATURE_LARGE_MICROZAP: u64 = 1 << 29;

/// OpenZFS `2.4.5` `DMU_BACKUP_FEATURE_MASK`.
pub const DMU_BACKUP_FEATURE_MASK: u64 = DMU_BACKUP_FEATURE_SA_SPILL
    | DMU_BACKUP_FEATURE_EMBED_DATA
    | DMU_BACKUP_FEATURE_LZ4
    | DMU_BACKUP_FEATURE_RESUMING
    | DMU_BACKUP_FEATURE_LARGE_BLOCKS
    | DMU_BACKUP_FEATURE_COMPRESSED
    | DMU_BACKUP_FEATURE_LARGE_DNODE
    | DMU_BACKUP_FEATURE_RAW
    | DMU_BACKUP_FEATURE_HOLDS
    | DMU_BACKUP_FEATURE_REDACTED
    | DMU_BACKUP_FEATURE_SWITCH_TO_LARGE_BLOCKS
    | DMU_BACKUP_FEATURE_ZSTD
    | DMU_BACKUP_FEATURE_LONGNAME
    | DMU_BACKUP_FEATURE_LARGE_MICROZAP;

// `DRR_BEGIN.drr_flags`
pub const DRR_FLAG_CLONE: u32 = 1 << 0;
pub const DRR_FLAG_CI_DATA: u32 = 1 << 1;
pub const DRR_FLAG_FREERECORDS: u32 = 1 << 2;
pub const DRR_FLAG_SPILL_BLOCK: u32 = 1 << 3;

// Record-level `drr_flags`
pub const DRR_CHECKSUM_DEDUP: u8 = 1 << 0;
pub const DRR_RAW_BYTESWAP: u8 = 1 << 1;
pub const DRR_OBJECT_SPILL: u8 = 1 << 2;
pub const DRR_SPILL_UNMODIFIED: u8 = 1 << 2;

/// Safety cap for a single DRR record payload in `DrrStreamReader` (16 MiB = OpenZFS max blocksize).
pub const DRR_MAX_PAYLOAD_LEN: u32 = 16 * 1024 * 1024;

/// Encode `drr_versioninfo` from stream header type (`DMU_SUBSTREAM` / `DMU_COMPOUNDSTREAM`)
/// and `DMU_BACKUP_FEATURE_*` bitmask.
#[must_use]
pub const fn encode_versioninfo(hdr_type: u64, features: u64) -> u64 {
    (hdr_type & 0x3) | ((features & 0x00FF_FFFF_FFFF_FFFF) << 2)
}

/// Extract header type (`DMU_SUBSTREAM` / `DMU_COMPOUNDSTREAM`) from `drr_versioninfo`.
#[must_use]
pub const fn decode_stream_hdrtype(versioninfo: u64) -> u64 {
    versioninfo & 0x3
}

/// Extract `DMU_BACKUP_FEATURE_*` flags from `drr_versioninfo`.
#[must_use]
pub const fn decode_featureflags(versioninfo: u64) -> u64 {
    (versioninfo >> 2) & 0x00FF_FFFF_FFFF_FFFF
}

/// OpenZFS `dmu_replay_record.drr_type` discriminant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum DrrType {
    Begin = 0,
    Object = 1,
    FreeObjects = 2,
    Write = 3,
    Free = 4,
    End = 5,
    WriteByref = 6,
    Spill = 7,
    WriteEmbedded = 8,
    ObjectRange = 9,
    Redact = 10,
}

impl DrrType {
    /// Parse a wire `u32` discriminant.
    pub const fn from_u32(val: u32) -> Result<Self, ZfsError> {
        match val {
            0 => Ok(Self::Begin),
            1 => Ok(Self::Object),
            2 => Ok(Self::FreeObjects),
            3 => Ok(Self::Write),
            4 => Ok(Self::Free),
            5 => Ok(Self::End),
            6 => Ok(Self::WriteByref),
            7 => Ok(Self::Spill),
            8 => Ok(Self::WriteEmbedded),
            9 => Ok(Self::ObjectRange),
            10 => Ok(Self::Redact),
            _ => Err(ZfsError::InvalidDmuObject("unknown DRR record type")),
        }
    }
}

/// OpenZFS `ddt_key_t` (`40` bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DdtKey {
    pub cksum: [u64; 4],
    pub prop: u64,
}

impl DdtKey {
    fn write_to(&self, out: &mut [u8]) {
        for (i, v) in self.cksum.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&v.to_le_bytes());
        }
        out[32..40].copy_from_slice(&self.prop.to_le_bytes());
    }

    fn read_from(src: &[u8]) -> Self {
        let mut cksum = [0u64; 4];
        for (i, slot) in cksum.iter_mut().enumerate() {
            *slot = u64::from_le_bytes(src[i * 8..(i + 1) * 8].try_into().unwrap());
        }
        let prop = u64::from_le_bytes(src[32..40].try_into().unwrap());
        Self { cksum, prop }
    }
}

/// Decoded `DRR_BEGIN` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrrBegin {
    pub versioninfo: u64,
    pub creation_time: u64,
    pub objset_type: u32,
    pub flags: u32,
    pub toguid: u64,
    pub fromguid: u64,
    pub toname: String,
}

/// Decoded `DRR_END` trailer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrrEnd {
    pub checksum: ZioCksum,
    pub toguid: u64,
}

/// Decoded `DRR_OBJECT` record (with bonus payload padded to 8-byte boundary on wire).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrrObject {
    pub object: u64,
    pub dmu_type: u32,
    pub bonustype: u32,
    pub blksz: u32,
    pub bonuslen: u32,
    pub checksumtype: u8,
    pub compress: u8,
    pub dn_slots: u8,
    pub flags: u8,
    pub raw_bonuslen: u32,
    pub toguid: u64,
    pub indblkshift: u8,
    pub nlevels: u8,
    pub nblkptr: u8,
    pub maxblkid: u64,
    pub bonus: Vec<u8>,
}

/// Decoded `DRR_FREEOBJECTS` record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrrFreeObjects {
    pub firstobj: u64,
    pub numobjs: u64,
    pub toguid: u64,
}

/// Decoded `DRR_WRITE` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrrWrite {
    pub object: u64,
    pub dmu_type: u32,
    pub offset: u64,
    pub logical_size: u64,
    pub toguid: u64,
    pub checksumtype: u8,
    pub flags: u8,
    pub compressiontype: u8,
    pub key: DdtKey,
    pub compressed_size: u64,
    pub salt: [u8; ZIO_DATA_SALT_LEN],
    pub iv: [u8; ZIO_DATA_IV_LEN],
    pub mac: [u8; ZIO_DATA_MAC_LEN],
    pub payload: Vec<u8>,
}

/// Decoded `DRR_FREE` record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrrFree {
    pub object: u64,
    pub offset: u64,
    pub length: u64,
    pub toguid: u64,
}

/// Decoded `DRR_SPILL` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrrSpill {
    pub object: u64,
    pub length: u64,
    pub toguid: u64,
    pub flags: u8,
    pub compressiontype: u8,
    pub compressed_size: u64,
    pub salt: [u8; ZIO_DATA_SALT_LEN],
    pub iv: [u8; ZIO_DATA_IV_LEN],
    pub mac: [u8; ZIO_DATA_MAC_LEN],
    pub dmu_type: u32,
    pub payload: Vec<u8>,
}

/// Decoded `DRR_OBJECT_RANGE` record (raw encrypted send streams).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrrObjectRange {
    pub firstobj: u64,
    pub numslots: u64,
    pub toguid: u64,
    pub salt: [u8; ZIO_DATA_SALT_LEN],
    pub iv: [u8; ZIO_DATA_IV_LEN],
    pub mac: [u8; ZIO_DATA_MAC_LEN],
    pub flags: u8,
}

/// Decoded `DRR_REDACT` record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrrRedact {
    pub object: u64,
    pub offset: u64,
    pub length: u64,
    pub toguid: u64,
}

/// Any decoded DRR record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DrrRecord {
    Begin(DrrBegin),
    Object(DrrObject),
    FreeObjects(DrrFreeObjects),
    Write(DrrWrite),
    Free(DrrFree),
    End(DrrEnd),
    Spill(DrrSpill),
    ObjectRange(DrrObjectRange),
    Redact(DrrRedact),
}

/// Round `len` up to the next multiple of `8`.
#[inline]
const fn align_up_8(len: usize) -> usize {
    (len + 7) & !7
}

fn write_cksum(dst: &mut [u8], ck: ZioCksum) {
    for (i, w) in ck.words.iter().enumerate() {
        dst[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
    }
}

fn read_cksum(src: &[u8]) -> ZioCksum {
    let mut words = [0u64; 4];
    for (i, slot) in words.iter_mut().enumerate() {
        *slot = u64::from_le_bytes(src[i * 8..(i + 1) * 8].try_into().unwrap());
    }
    ZioCksum::new(words)
}

fn read_u32(src: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(src[off..off + 4].try_into().unwrap())
}

fn read_u64(src: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(src[off..off + 8].try_into().unwrap())
}

/// Streaming OpenZFS `2.4.5` DRR writer with exact running Fletcher-4 checksums.
pub struct DrrStreamWriter {
    buf: Vec<u8>,
    hasher: Fletcher4Hasher,
    sent_begin: bool,
    sent_end: bool,
}

impl DrrStreamWriter {
    /// Create a new empty DRR stream writer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: Vec::new(),
            hasher: Fletcher4Hasher::new_native(),
            sent_begin: false,
            sent_end: false,
        }
    }

    /// Consume the writer and return the complete encoded stream bytes.
    pub fn finish(self) -> Result<Vec<u8>, ZfsError> {
        if !self.sent_begin || !self.sent_end {
            return Err(ZfsError::InvalidDmuObject(
                "DRR stream missing DRR_BEGIN or DRR_END",
            ));
        }
        Ok(self.buf)
    }

    fn emit_raw(
        &mut self,
        drr_type: DrrType,
        hdr: &mut [u8; DRR_RECORD_SIZE],
        payload: &[u8],
    ) -> Result<(), ZfsError> {
        if self.sent_end {
            return Err(ZfsError::InvalidDmuObject(
                "cannot emit record after DRR_END",
            ));
        }
        if drr_type != DrrType::Begin && !self.sent_begin {
            return Err(ZfsError::InvalidDmuObject(
                "DRR stream must start with DRR_BEGIN",
            ));
        }
        if !payload.len().is_multiple_of(8) {
            return Err(ZfsError::InvalidDmuObject(
                "DRR payload must be 8-byte aligned",
            ));
        }
        let plen = u32::try_from(payload.len())
            .map_err(|_| ZfsError::InvalidDmuObject("DRR payload too large"))?;
        hdr[0..4].copy_from_slice(&(drr_type as u32).to_le_bytes());
        hdr[4..8].copy_from_slice(&plen.to_le_bytes());

        self.hasher.update(&hdr[0..DRR_CHECKSUM_OFFSET])?;
        if drr_type == DrrType::Begin {
            self.sent_begin = true;
        } else {
            let ck = self.hasher.finalize();
            write_cksum(&mut hdr[DRR_CHECKSUM_OFFSET..DRR_RECORD_SIZE], ck);
        }
        if drr_type == DrrType::End {
            self.sent_end = true;
        }
        self.hasher
            .update(&hdr[DRR_CHECKSUM_OFFSET..DRR_RECORD_SIZE])?;
        if !payload.is_empty() {
            self.hasher.update(payload)?;
        }
        self.buf.extend_from_slice(hdr);
        self.buf.extend_from_slice(payload);
        Ok(())
    }

    /// Emit `DRR_BEGIN`.
    pub fn write_begin(&mut self, b: &DrrBegin) -> Result<(), ZfsError> {
        if self.sent_begin {
            return Err(ZfsError::InvalidDmuObject("duplicate DRR_BEGIN"));
        }
        if b.toname.len() >= DRR_MAX_NAMELEN {
            return Err(ZfsError::InvalidDmuObject(
                "DRR_BEGIN toname exceeds MAXNAMELEN",
            ));
        }
        let mut hdr = [0u8; DRR_RECORD_SIZE];
        let u = &mut hdr[8..];
        u[0..8].copy_from_slice(&DMU_BACKUP_MAGIC.to_le_bytes());
        u[8..16].copy_from_slice(&b.versioninfo.to_le_bytes());
        u[16..24].copy_from_slice(&b.creation_time.to_le_bytes());
        u[24..28].copy_from_slice(&b.objset_type.to_le_bytes());
        u[28..32].copy_from_slice(&b.flags.to_le_bytes());
        u[32..40].copy_from_slice(&b.toguid.to_le_bytes());
        u[40..48].copy_from_slice(&b.fromguid.to_le_bytes());
        u[48..48 + b.toname.len()].copy_from_slice(b.toname.as_bytes());
        self.emit_raw(DrrType::Begin, &mut hdr, &[])
    }

    /// Emit `DRR_OBJECT` (pads `bonus` to an 8-byte boundary unless `raw_bonuslen != 0`).
    pub fn write_object(&mut self, o: &DrrObject) -> Result<(), ZfsError> {
        let mut hdr = [0u8; DRR_RECORD_SIZE];
        let u = &mut hdr[8..];
        u[0..8].copy_from_slice(&o.object.to_le_bytes());
        u[8..12].copy_from_slice(&o.dmu_type.to_le_bytes());
        u[12..16].copy_from_slice(&o.bonustype.to_le_bytes());
        u[16..20].copy_from_slice(&o.blksz.to_le_bytes());
        u[20..24].copy_from_slice(&o.bonuslen.to_le_bytes());
        u[24] = o.checksumtype;
        u[25] = o.compress;
        u[26] = o.dn_slots;
        u[27] = o.flags;
        u[28..32].copy_from_slice(&o.raw_bonuslen.to_le_bytes());
        u[32..40].copy_from_slice(&o.toguid.to_le_bytes());
        u[40] = o.indblkshift;
        u[41] = o.nlevels;
        u[42] = o.nblkptr;
        u[48..56].copy_from_slice(&o.maxblkid.to_le_bytes());

        let payload_len = if o.raw_bonuslen != 0 {
            o.raw_bonuslen as usize
        } else {
            align_up_8(o.bonuslen as usize)
        };
        let mut payload = vec![0u8; align_up_8(payload_len)];
        let copy_len = o.bonus.len().min(payload.len());
        payload[..copy_len].copy_from_slice(&o.bonus[..copy_len]);
        self.emit_raw(DrrType::Object, &mut hdr, &payload)
    }

    /// Emit `DRR_FREEOBJECTS`.
    pub fn write_freeobjects(&mut self, f: &DrrFreeObjects) -> Result<(), ZfsError> {
        let mut hdr = [0u8; DRR_RECORD_SIZE];
        let u = &mut hdr[8..];
        u[0..8].copy_from_slice(&f.firstobj.to_le_bytes());
        u[8..16].copy_from_slice(&f.numobjs.to_le_bytes());
        u[16..24].copy_from_slice(&f.toguid.to_le_bytes());
        self.emit_raw(DrrType::FreeObjects, &mut hdr, &[])
    }

    /// Emit `DRR_WRITE`.
    pub fn write_data(&mut self, w: &DrrWrite) -> Result<(), ZfsError> {
        let expected = if w.compressiontype != 0 {
            w.compressed_size as usize
        } else {
            w.logical_size as usize
        };
        if w.payload.len() != expected {
            return Err(ZfsError::InvalidDmuObject(
                "DRR_WRITE payload length mismatch",
            ));
        }
        let mut hdr = [0u8; DRR_RECORD_SIZE];
        let u = &mut hdr[8..];
        u[0..8].copy_from_slice(&w.object.to_le_bytes());
        u[8..12].copy_from_slice(&w.dmu_type.to_le_bytes());
        u[16..24].copy_from_slice(&w.offset.to_le_bytes());
        u[24..32].copy_from_slice(&w.logical_size.to_le_bytes());
        u[32..40].copy_from_slice(&w.toguid.to_le_bytes());
        u[40] = w.checksumtype;
        u[41] = w.flags;
        u[42] = w.compressiontype;
        w.key.write_to(&mut u[48..88]);
        u[88..96].copy_from_slice(&w.compressed_size.to_le_bytes());
        u[96..104].copy_from_slice(&w.salt);
        u[104..116].copy_from_slice(&w.iv);
        u[116..132].copy_from_slice(&w.mac);
        self.emit_raw(DrrType::Write, &mut hdr, &w.payload)
    }

    /// Emit `DRR_FREE`.
    pub fn write_free(&mut self, f: &DrrFree) -> Result<(), ZfsError> {
        let mut hdr = [0u8; DRR_RECORD_SIZE];
        let u = &mut hdr[8..];
        u[0..8].copy_from_slice(&f.object.to_le_bytes());
        u[8..16].copy_from_slice(&f.offset.to_le_bytes());
        u[16..24].copy_from_slice(&f.length.to_le_bytes());
        u[24..32].copy_from_slice(&f.toguid.to_le_bytes());
        self.emit_raw(DrrType::Free, &mut hdr, &[])
    }

    /// Emit `DRR_SPILL`.
    pub fn write_spill(&mut self, s: &DrrSpill) -> Result<(), ZfsError> {
        let mut hdr = [0u8; DRR_RECORD_SIZE];
        let u = &mut hdr[8..];
        u[0..8].copy_from_slice(&s.object.to_le_bytes());
        u[8..16].copy_from_slice(&s.length.to_le_bytes());
        u[16..24].copy_from_slice(&s.toguid.to_le_bytes());
        u[24] = s.flags;
        u[25] = s.compressiontype;
        u[32..40].copy_from_slice(&s.compressed_size.to_le_bytes());
        u[40..48].copy_from_slice(&s.salt);
        u[48..60].copy_from_slice(&s.iv);
        u[60..76].copy_from_slice(&s.mac);
        u[76..80].copy_from_slice(&s.dmu_type.to_le_bytes());
        self.emit_raw(DrrType::Spill, &mut hdr, &s.payload)
    }

    /// Emit `DRR_OBJECT_RANGE` (raw send streams).
    pub fn write_object_range(&mut self, r: &DrrObjectRange) -> Result<(), ZfsError> {
        let mut hdr = [0u8; DRR_RECORD_SIZE];
        let u = &mut hdr[8..];
        u[0..8].copy_from_slice(&r.firstobj.to_le_bytes());
        u[8..16].copy_from_slice(&r.numslots.to_le_bytes());
        u[16..24].copy_from_slice(&r.toguid.to_le_bytes());
        u[24..32].copy_from_slice(&r.salt);
        u[32..44].copy_from_slice(&r.iv);
        u[44..60].copy_from_slice(&r.mac);
        u[60] = r.flags;
        self.emit_raw(DrrType::ObjectRange, &mut hdr, &[])
    }

    /// Emit `DRR_REDACT`.
    pub fn write_redact(&mut self, r: &DrrRedact) -> Result<(), ZfsError> {
        let mut hdr = [0u8; DRR_RECORD_SIZE];
        let u = &mut hdr[8..];
        u[0..8].copy_from_slice(&r.object.to_le_bytes());
        u[8..16].copy_from_slice(&r.offset.to_le_bytes());
        u[16..24].copy_from_slice(&r.length.to_le_bytes());
        u[24..32].copy_from_slice(&r.toguid.to_le_bytes());
        self.emit_raw(DrrType::Redact, &mut hdr, &[])
    }

    /// Emit `DRR_END` carrying the cumulative Fletcher-4 stream checksum.
    pub fn write_end(&mut self, toguid: u64) -> Result<(), ZfsError> {
        let stream_ck = self.hasher.finalize();
        let mut hdr = [0u8; DRR_RECORD_SIZE];
        let u = &mut hdr[8..];
        write_cksum(&mut u[0..32], stream_ck);
        u[32..40].copy_from_slice(&toguid.to_le_bytes());
        self.emit_raw(DrrType::End, &mut hdr, &[])
    }
}

impl Default for DrrStreamWriter {
    fn default() -> Self {
        Self::new()
    }
}

/// Complete validated plan produced by [`replay_send_stream_to_plan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecvReplayPlan {
    pub begin: DrrBegin,
    pub objects: BTreeMap<u64, DrrObject>,
    pub writes: Vec<DrrWrite>,
    pub freeobjects: Vec<DrrFreeObjects>,
    pub frees: Vec<DrrFree>,
    pub spills: Vec<DrrSpill>,
    pub object_ranges: Vec<DrrObjectRange>,
    pub redacts: Vec<DrrRedact>,
    pub end: DrrEnd,
}

/// Parse and checksum-verify an entire OpenZFS `2.4.5` DRR send stream.
pub fn replay_send_stream_to_plan(stream: &[u8]) -> Result<RecvReplayPlan, ZfsError> {
    let mut off = 0usize;
    let mut hasher = Fletcher4Hasher::new_native();
    let mut begin: Option<DrrBegin> = None;
    let mut end: Option<DrrEnd> = None;
    let mut objects = BTreeMap::new();
    let mut writes = Vec::new();
    let mut freeobjects = Vec::new();
    let mut frees = Vec::new();
    let mut spills = Vec::new();
    let mut object_ranges = Vec::new();
    let mut redacts = Vec::new();

    while off < stream.len() {
        if end.is_some() {
            return Err(ZfsError::InvalidDmuObject(
                "trailing bytes after DRR_END in send stream",
            ));
        }
        if stream.len() - off < DRR_RECORD_SIZE {
            return Err(ZfsError::InvalidDmuObject("truncated DRR record header"));
        }
        let hdr = &stream[off..off + DRR_RECORD_SIZE];
        let drr_type = DrrType::from_u32(read_u32(hdr, 0))?;
        let payload_len = read_u32(hdr, 4);
        if payload_len > DRR_MAX_PAYLOAD_LEN || !payload_len.is_multiple_of(8) {
            return Err(ZfsError::InvalidDmuObject(
                "DRR payload length unaligned or exceeds bound",
            ));
        }
        let pre_end_ck = hasher.finalize();
        hasher.update(&hdr[0..DRR_CHECKSUM_OFFSET])?;
        if drr_type != DrrType::Begin {
            if begin.is_none() {
                return Err(ZfsError::InvalidDmuObject(
                    "DRR stream did not start with DRR_BEGIN",
                ));
            }
            let expected_ck = hasher.finalize();
            let got_ck = read_cksum(&hdr[DRR_CHECKSUM_OFFSET..DRR_RECORD_SIZE]);
            if got_ck != expected_ck {
                return Err(ZfsError::ChecksumMismatch {
                    expected: expected_ck.words,
                    actual: got_ck.words,
                });
            }
        }
        hasher.update(&hdr[DRR_CHECKSUM_OFFSET..DRR_RECORD_SIZE])?;
        off += DRR_RECORD_SIZE;

        let plen = payload_len as usize;
        if stream.len() - off < plen {
            return Err(ZfsError::InvalidDmuObject("truncated DRR payload"));
        }
        let payload = &stream[off..off + plen];
        if plen > 0 {
            hasher.update(payload)?;
        }
        off += plen;

        let u = &hdr[8..];
        match drr_type {
            DrrType::Begin => {
                if begin.is_some() {
                    return Err(ZfsError::InvalidDmuObject("duplicate DRR_BEGIN"));
                }
                let magic = read_u64(u, 0);
                if magic != DMU_BACKUP_MAGIC {
                    return Err(ZfsError::InvalidDmuObject("bad DRR_BEGIN magic"));
                }
                let versioninfo = read_u64(u, 8);
                let features = decode_featureflags(versioninfo);
                if (features & !DMU_BACKUP_FEATURE_MASK) != 0 {
                    return Err(ZfsError::InvalidDmuObject(
                        "unsupported DRR_BEGIN feature flags",
                    ));
                }
                let hdr_type = decode_stream_hdrtype(versioninfo);
                if hdr_type != DMU_SUBSTREAM && hdr_type != DMU_COMPOUNDSTREAM {
                    return Err(ZfsError::InvalidDmuObject("invalid DRR_BEGIN header type"));
                }
                let name_bytes = &u[48..48 + DRR_MAX_NAMELEN];
                let nul = name_bytes
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(DRR_MAX_NAMELEN);
                let toname =
                    core::str::from_utf8(&name_bytes[..nul]).map_err(|_| ZfsError::InvalidUtf8)?;
                begin = Some(DrrBegin {
                    versioninfo,
                    creation_time: read_u64(u, 16),
                    objset_type: read_u32(u, 24),
                    flags: read_u32(u, 28),
                    toguid: read_u64(u, 32),
                    fromguid: read_u64(u, 40),
                    toname: String::from(toname),
                });
            }
            DrrType::Object => {
                let bonuslen = read_u32(u, 20);
                let raw_bonuslen = read_u32(u, 28);
                let expected_plen = if raw_bonuslen != 0 {
                    raw_bonuslen as usize
                } else {
                    align_up_8(bonuslen as usize)
                };
                if payload.len() < expected_plen {
                    return Err(ZfsError::InvalidDmuObject("DRR_OBJECT bonus truncated"));
                }
                let obj = read_u64(u, 0);
                objects.insert(
                    obj,
                    DrrObject {
                        object: obj,
                        dmu_type: read_u32(u, 8),
                        bonustype: read_u32(u, 12),
                        blksz: read_u32(u, 16),
                        bonuslen,
                        checksumtype: u[24],
                        compress: u[25],
                        dn_slots: u[26],
                        flags: u[27],
                        raw_bonuslen,
                        toguid: read_u64(u, 32),
                        indblkshift: u[40],
                        nlevels: u[41],
                        nblkptr: u[42],
                        maxblkid: read_u64(u, 48),
                        bonus: payload[..expected_plen].to_vec(),
                    },
                );
            }
            DrrType::FreeObjects => {
                freeobjects.push(DrrFreeObjects {
                    firstobj: read_u64(u, 0),
                    numobjs: read_u64(u, 8),
                    toguid: read_u64(u, 16),
                });
            }
            DrrType::Write => {
                let logical_size = read_u64(u, 24);
                let compressed_size = read_u64(u, 88);
                let compressiontype = u[42];
                let expected_len = if compressiontype != 0 {
                    compressed_size as usize
                } else {
                    logical_size as usize
                };
                if payload.len() != expected_len {
                    return Err(ZfsError::InvalidDmuObject(
                        "DRR_WRITE payload size mismatch",
                    ));
                }
                let mut salt = [0u8; ZIO_DATA_SALT_LEN];
                let mut iv = [0u8; ZIO_DATA_IV_LEN];
                let mut mac = [0u8; ZIO_DATA_MAC_LEN];
                salt.copy_from_slice(&u[96..104]);
                iv.copy_from_slice(&u[104..116]);
                mac.copy_from_slice(&u[116..132]);
                writes.push(DrrWrite {
                    object: read_u64(u, 0),
                    dmu_type: read_u32(u, 8),
                    offset: read_u64(u, 16),
                    logical_size,
                    toguid: read_u64(u, 32),
                    checksumtype: u[40],
                    flags: u[41],
                    compressiontype,
                    key: DdtKey::read_from(&u[48..88]),
                    compressed_size,
                    salt,
                    iv,
                    mac,
                    payload: payload.to_vec(),
                });
            }
            DrrType::Free => {
                frees.push(DrrFree {
                    object: read_u64(u, 0),
                    offset: read_u64(u, 8),
                    length: read_u64(u, 16),
                    toguid: read_u64(u, 24),
                });
            }
            DrrType::Spill => {
                let mut salt = [0u8; ZIO_DATA_SALT_LEN];
                let mut iv = [0u8; ZIO_DATA_IV_LEN];
                let mut mac = [0u8; ZIO_DATA_MAC_LEN];
                salt.copy_from_slice(&u[40..48]);
                iv.copy_from_slice(&u[48..60]);
                mac.copy_from_slice(&u[60..76]);
                spills.push(DrrSpill {
                    object: read_u64(u, 0),
                    length: read_u64(u, 8),
                    toguid: read_u64(u, 16),
                    flags: u[24],
                    compressiontype: u[25],
                    compressed_size: read_u64(u, 32),
                    salt,
                    iv,
                    mac,
                    dmu_type: read_u32(u, 76),
                    payload: payload.to_vec(),
                });
            }
            DrrType::ObjectRange => {
                let mut salt = [0u8; ZIO_DATA_SALT_LEN];
                let mut iv = [0u8; ZIO_DATA_IV_LEN];
                let mut mac = [0u8; ZIO_DATA_MAC_LEN];
                salt.copy_from_slice(&u[24..32]);
                iv.copy_from_slice(&u[32..44]);
                mac.copy_from_slice(&u[44..60]);
                object_ranges.push(DrrObjectRange {
                    firstobj: read_u64(u, 0),
                    numslots: read_u64(u, 8),
                    toguid: read_u64(u, 16),
                    salt,
                    iv,
                    mac,
                    flags: u[60],
                });
            }
            DrrType::Redact => {
                redacts.push(DrrRedact {
                    object: read_u64(u, 0),
                    offset: read_u64(u, 8),
                    length: read_u64(u, 16),
                    toguid: read_u64(u, 24),
                });
            }
            DrrType::End => {
                let end_ck = read_cksum(&u[0..32]);
                if end_ck != pre_end_ck {
                    return Err(ZfsError::ChecksumMismatch {
                        expected: pre_end_ck.words,
                        actual: end_ck.words,
                    });
                }
                end = Some(DrrEnd {
                    checksum: end_ck,
                    toguid: read_u64(u, 32),
                });
            }
            DrrType::WriteByref | DrrType::WriteEmbedded => {
                // Header & checksum already validated above; payload skipped safely.
            }
        }
    }

    let begin = begin.ok_or(ZfsError::InvalidDmuObject("DRR stream missing DRR_BEGIN"))?;
    let end = end.ok_or(ZfsError::InvalidDmuObject("DRR stream missing DRR_END"))?;
    Ok(RecvReplayPlan {
        begin,
        objects,
        writes,
        freeobjects,
        frees,
        spills,
        object_ranges,
        redacts,
        end,
    })
}

/// Feature options for [`SendPlan::new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SendOptions {
    pub raw: bool,
    pub compressed: bool,
    pub large_blocks: bool,
    pub embed_data: bool,
}

/// Validated request metadata for `ZFS_IOC_SEND` / `ZFS_IOC_SEND_NEW`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendPlan {
    pub tosnap: String,
    pub toguid: u64,
    pub fromguid: u64,
    pub from_txg: u64,
    pub options: SendOptions,
    pub versioninfo: u64,
}

impl SendPlan {
    /// Build a validated send plan for full (`from_txg == 0`, `fromguid == 0`) or incremental send.
    pub fn new(
        tosnap: String,
        toguid: u64,
        fromguid: u64,
        from_txg: u64,
        options: SendOptions,
    ) -> Result<Self, ZfsError> {
        if tosnap.is_empty() || tosnap.len() >= DRR_MAX_NAMELEN || toguid == 0 {
            return Err(ZfsError::InvalidDmuObject(
                "invalid send plan snapshot or guid",
            ));
        }
        let mut features = DMU_BACKUP_FEATURE_SA_SPILL;
        if options.raw {
            features |= DMU_BACKUP_FEATURE_RAW | DMU_BACKUP_FEATURE_LARGE_DNODE;
        }
        if options.compressed {
            features |= DMU_BACKUP_FEATURE_COMPRESSED | DMU_BACKUP_FEATURE_LZ4;
        }
        if options.large_blocks {
            features |= DMU_BACKUP_FEATURE_LARGE_BLOCKS;
        }
        if options.embed_data {
            features |= DMU_BACKUP_FEATURE_EMBED_DATA;
        }
        Ok(Self {
            tosnap,
            toguid,
            fromguid,
            from_txg,
            options,
            versioninfo: encode_versioninfo(DMU_SUBSTREAM, features),
        })
    }
}

/// Validated target match check for `ZFS_IOC_RECV` / `ZFS_IOC_RECV_NEW`.
pub fn validate_recv_against_target(
    plan: &RecvReplayPlan,
    target_snap_guid: Option<u64>,
    force: bool,
) -> Result<(), ZfsError> {
    if plan.begin.fromguid != 0 {
        let Some(existing_guid) = target_snap_guid else {
            return Err(ZfsError::InvalidDmuObject(
                "incremental recv requires matching base snapshot or bookmark",
            ));
        };
        if existing_guid != plan.begin.fromguid {
            return Err(ZfsError::InvalidDmuObject(
                "incremental recv fromguid mismatch",
            ));
        }
    } else if target_snap_guid.is_some() && !force {
        return Err(ZfsError::InvalidDmuObject(
            "full recv target already exists without force",
        ));
    }
    Ok(())
}

/// Emit a complete OpenZFS `2.4.5` DRR send stream for an on-disk dataset `objset`.
///
/// Walks `objset.meta_dnode` starting at object `1` (emitting `DRR_OBJECT`, `DRR_WRITE`,
/// and `DRR_SPILL` records for every block with `birth > plan.from_txg`).
pub fn emit_objset_send_stream<D: BlockDevice>(
    dev: &D,
    objset: &ObjsetPhys,
    ctx: &ZioReadContext<'_>,
    plan: &SendPlan,
    creation_time: u64,
) -> Result<Vec<u8>, ZfsError> {
    let mut writer = DrrStreamWriter::new();
    writer.write_begin(&DrrBegin {
        versioninfo: plan.versioninfo,
        creation_time,
        objset_type: objset.os_type as u32,
        flags: DRR_FLAG_SPILL_BLOCK,
        toguid: plan.toguid,
        fromguid: plan.fromguid,
        toname: plan.tosnap.clone(),
    })?;

    let meta_blk_sz = objset.meta_dnode.data_block_size();
    if meta_blk_sz < DNODE_SIZE || !meta_blk_sz.is_multiple_of(DNODE_SIZE) {
        return Err(ZfsError::InvalidDmuObject(
            "invalid objset meta_dnode block size",
        ));
    }
    let dnodes_per_blk = (meta_blk_sz / DNODE_SIZE) as u64;
    let max_blkid = objset.meta_dnode.dn_maxblkid;

    for blkid in 0..=max_blkid {
        let m_bp = resolve_dnode_blkptr(dev, &objset.meta_dnode, blkid, ctx)?;
        if m_bp.is_hole() {
            continue;
        }
        if plan.from_txg != 0 && m_bp.birth() <= plan.from_txg {
            continue;
        }
        let mut slot = 0u64;
        while slot < dnodes_per_blk {
            let obj = blkid * dnodes_per_blk + slot;
            if obj == 0 {
                slot += 1;
                continue;
            }
            let dn: DnodePhys = read_dnode(dev, &objset.meta_dnode, obj, ctx)?;
            let step = u64::from(dn.dn_extra_slots) + 1;
            if dn.dn_type == 0 {
                slot += step;
                continue;
            }
            let has_spill = dn.spill_bp.as_ref().is_some_and(|bp| !bp.is_hole());
            writer.write_object(&DrrObject {
                object: obj,
                dmu_type: u32::from(dn.dn_type),
                bonustype: u32::from(dn.dn_bonustype),
                blksz: dn.data_block_size() as u32,
                bonuslen: u32::from(dn.dn_bonuslen),
                checksumtype: dn.dn_checksum,
                compress: dn.dn_compress,
                dn_slots: dn.dn_extra_slots + 1,
                flags: if has_spill { DRR_OBJECT_SPILL } else { 0 },
                raw_bonuslen: 0,
                toguid: plan.toguid,
                indblkshift: dn.dn_indblkshift,
                nlevels: dn.dn_nlevels,
                nblkptr: dn.dn_nblkptr,
                maxblkid: dn.dn_maxblkid,
                bonus: dn.bonus.clone(),
            })?;

            let blk_sz = dn.data_block_size() as u64;
            if blk_sz > 0 {
                for data_blkid in 0..=dn.dn_maxblkid {
                    let bp = resolve_dnode_blkptr(dev, &dn, data_blkid, ctx)?;
                    if bp.is_hole() {
                        if plan.from_txg != 0 {
                            writer.write_free(&DrrFree {
                                object: obj,
                                offset: data_blkid * blk_sz,
                                length: blk_sz,
                                toguid: plan.toguid,
                            })?;
                        }
                        continue;
                    }
                    if plan.from_txg != 0 && bp.birth() <= plan.from_txg {
                        continue;
                    }
                    let data = read_block(dev, &bp, ctx)?.data;
                    writer.write_data(&DrrWrite {
                        object: obj,
                        dmu_type: u32::from(dn.dn_type),
                        offset: data_blkid * blk_sz,
                        logical_size: data.len() as u64,
                        toguid: plan.toguid,
                        checksumtype: dn.dn_checksum,
                        flags: 0,
                        compressiontype: 0,
                        key: DdtKey::default(),
                        compressed_size: 0,
                        salt: [0u8; ZIO_DATA_SALT_LEN],
                        iv: [0u8; ZIO_DATA_IV_LEN],
                        mac: [0u8; ZIO_DATA_MAC_LEN],
                        payload: data,
                    })?;
                }
            }

            if has_spill && let Some((spill_data, _)) = read_dnode_spill(dev, &dn, ctx)? {
                let spill_bp = dn.spill_bp.unwrap();
                if plan.from_txg == 0 || spill_bp.birth() > plan.from_txg {
                    writer.write_spill(&DrrSpill {
                        object: obj,
                        length: spill_data.len() as u64,
                        toguid: plan.toguid,
                        flags: 0,
                        compressiontype: 0,
                        compressed_size: 0,
                        salt: [0u8; ZIO_DATA_SALT_LEN],
                        iv: [0u8; ZIO_DATA_IV_LEN],
                        mac: [0u8; ZIO_DATA_MAC_LEN],
                        dmu_type: u32::from(dn.dn_type),
                        payload: spill_data,
                    })?;
                }
            }

            slot += step;
        }
    }

    writer.write_end(plan.toguid)?;
    writer.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_stream() -> Vec<u8> {
        let mut w = DrrStreamWriter::new();
        w.write_begin(&DrrBegin {
            versioninfo: encode_versioninfo(DMU_SUBSTREAM, DMU_BACKUP_FEATURE_SA_SPILL),
            creation_time: 1_700_000_000,
            objset_type: DMU_OST_ZFS,
            flags: DRR_FLAG_SPILL_BLOCK,
            toguid: 0x1234_5678_9ABC_DEF0,
            fromguid: 0,
            toname: String::from("tank/fs@s1"),
        })
        .unwrap();
        w.write_object(&DrrObject {
            object: 2,
            dmu_type: 19,
            bonustype: 44,
            blksz: 512,
            bonuslen: 5,
            checksumtype: 0,
            compress: 0,
            dn_slots: 1,
            flags: 0,
            raw_bonuslen: 0,
            toguid: 0x1234_5678_9ABC_DEF0,
            indblkshift: 17,
            nlevels: 1,
            nblkptr: 1,
            maxblkid: 0,
            bonus: b"hello".to_vec(),
        })
        .unwrap();
        w.write_data(&DrrWrite {
            object: 2,
            dmu_type: 19,
            offset: 0,
            logical_size: 16,
            toguid: 0x1234_5678_9ABC_DEF0,
            checksumtype: 0,
            flags: 0,
            compressiontype: 0,
            key: DdtKey::default(),
            compressed_size: 0,
            salt: [0; 8],
            iv: [0; 12],
            mac: [0; 16],
            payload: b"0123456789ABCDEF".to_vec(),
        })
        .unwrap();
        w.write_free(&DrrFree {
            object: 2,
            offset: 512,
            length: 512,
            toguid: 0x1234_5678_9ABC_DEF0,
        })
        .unwrap();
        w.write_freeobjects(&DrrFreeObjects {
            firstobj: 9,
            numobjs: 3,
            toguid: 0x1234_5678_9ABC_DEF0,
        })
        .unwrap();
        w.write_end(0x1234_5678_9ABC_DEF0).unwrap();
        w.finish().unwrap()
    }

    #[test]
    fn drr_stream_roundtrip_and_single_bit_tamper_rejected() {
        let stream = sample_stream();
        assert_eq!(stream.len() % 8, 0);
        let plan = replay_send_stream_to_plan(&stream).unwrap();
        assert_eq!(plan.begin.toname, "tank/fs@s1");
        assert_eq!(plan.begin.toguid, 0x1234_5678_9ABC_DEF0);
        assert_eq!(plan.objects.len(), 1);
        assert_eq!(plan.objects[&2].bonus[..5], *b"hello");
        assert_eq!(plan.writes.len(), 1);
        assert_eq!(plan.writes[0].payload, *b"0123456789ABCDEF");
        assert_eq!(plan.frees.len(), 1);
        assert_eq!(plan.freeobjects.len(), 1);
        assert_eq!(plan.end.toguid, 0x1234_5678_9ABC_DEF0);

        // Single-bit flip anywhere in header or payload must fail checksum verification.
        let mut bad = stream.clone();
        bad[DRR_RECORD_SIZE + 16] ^= 0x01;
        assert!(replay_send_stream_to_plan(&bad).is_err());

        // Truncated stream must fail.
        assert!(replay_send_stream_to_plan(&stream[..stream.len() - 8]).is_err());

        // Trailing bytes after DRR_END must fail.
        let mut extra = stream.clone();
        extra.extend_from_slice(&[0u8; 8]);
        assert!(replay_send_stream_to_plan(&extra).is_err());
    }

    #[test]
    fn incremental_recv_validation_checks_fromguid_and_force() {
        let mut w = DrrStreamWriter::new();
        w.write_begin(&DrrBegin {
            versioninfo: encode_versioninfo(DMU_SUBSTREAM, DMU_BACKUP_FEATURE_SA_SPILL),
            creation_time: 100,
            objset_type: DMU_OST_ZFS,
            flags: 0,
            toguid: 200,
            fromguid: 100,
            toname: String::from("tank/fs@s2"),
        })
        .unwrap();
        w.write_end(200).unwrap();
        let inc = replay_send_stream_to_plan(&w.finish().unwrap()).unwrap();
        assert!(validate_recv_against_target(&inc, Some(100), false).is_ok());
        assert!(validate_recv_against_target(&inc, Some(99), true).is_err());
        assert!(validate_recv_against_target(&inc, None, true).is_err());

        let full = replay_send_stream_to_plan(&sample_stream()).unwrap();
        assert!(validate_recv_against_target(&full, None, false).is_ok());
        assert!(validate_recv_against_target(&full, Some(1), false).is_err());
        assert!(validate_recv_against_target(&full, Some(1), true).is_ok());
    }
}
