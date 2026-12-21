//! Pure-Rust OpenZFS `zstream` and `zstreamdump` CLI applets (`dump`,
//! `decompress`, `recompress`, `token`, `redup`) over OpenZFS DRR backup
//! stream records (`dmu_replay_record_t`, 312 bytes little-endian).
//!
//! Standalone module wired into the `moss-zfs` multicall dispatcher by `18M`.
//! Zero `unsafe`, zero new dependencies, and zero `kani::assume` proofs.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use clap::{Parser, Subcommand, error::ErrorKind};
use moss_zfs::checksum::fletcher::Fletcher4Hasher;
use moss_zfs::compress::decompress;
use moss_zfs::{
    CompressionAlgo, NvList, NvValue, ZLE_DEFAULT_N, ZioCksum, decode_xdr_nvlist, encode_xdr_nvlist,
};

/// Fixed size of an OpenZFS `dmu_replay_record_t` header in bytes.
pub const DRR_RECORD_SIZE: usize = 312;
/// OpenZFS `DMU_BACKUP_MAGIC` stored at offset 8 of `DRR_BEGIN`.
pub const DMU_BACKUP_MAGIC: u64 = 0x0000_0002_F5BA_CBAC;
/// Maximum accepted DRR payload length (`SPA_MAXBLOCKSIZE` = 16 MiB).
pub const MAX_DRR_PAYLOAD: usize = 16 * 1024 * 1024;
/// Maximum accepted uncompressed resume-token nvlist size (1 MiB).
pub const MAX_TOKEN_NVLIST_SIZE: usize = 1024 * 1024;
/// OpenZFS `ZFS_SEND_RESUME_TOKEN_VERSION`.
pub const ZFS_SEND_RESUME_TOKEN_VERSION: u64 = 1;
/// `DMU_BACKUP_FEATURE_RAW` flag bit in `DRR_BEGIN.drr_versioninfo` (`zfs_ioctl.h:130`).
pub const DMU_BACKUP_FEATURE_RAW: u64 = 1 << 24;
/// `DRR_CHECKSUM_DEDUP` flag bit (`zfs_ioctl.h:212`).
pub const DRR_CHECKSUM_DEDUP: u8 = 1 << 0;
/// `DRR_RAW_BYTESWAP` flag bit (`zfs_ioctl.h:213`).
pub const DRR_RAW_BYTESWAP: u8 = 1 << 1;
/// `DRR_OBJECT_SPILL` flag bit (`zfs_ioctl.h:214`).
pub const DRR_OBJECT_SPILL: u8 = 1 << 2;
/// `DRR_SPILL_UNMODIFIED` flag bit (`zfs_ioctl.h:215`).
pub const DRR_SPILL_UNMODIFIED: u8 = 1 << 2;

/// OpenZFS `dmu_replay_record.drr_type` discriminant values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u32)]
pub enum DrrType {
    /// `DRR_BEGIN` (0)
    Begin = 0,
    /// `DRR_OBJECT` (1)
    Object = 1,
    /// `DRR_FREEOBJECTS` (2)
    FreeObjects = 2,
    /// `DRR_WRITE` (3)
    Write = 3,
    /// `DRR_FREE` (4)
    Free = 4,
    /// `DRR_END` (5)
    End = 5,
    /// `DRR_WRITE_BYREF` (6)
    WriteByref = 6,
    /// `DRR_SPILL` (7)
    Spill = 7,
    /// `DRR_WRITE_EMBEDDED` (8)
    WriteEmbedded = 8,
    /// `DRR_OBJECT_RANGE` (9)
    ObjectRange = 9,
    /// `DRR_REDACT` (10)
    Redact = 10,
}

impl DrrType {
    /// Decode a `u32` wire discriminant into a known [`DrrType`].
    #[must_use]
    pub const fn from_u32(val: u32) -> Option<Self> {
        match val {
            0 => Some(Self::Begin),
            1 => Some(Self::Object),
            2 => Some(Self::FreeObjects),
            3 => Some(Self::Write),
            4 => Some(Self::Free),
            5 => Some(Self::End),
            6 => Some(Self::WriteByref),
            7 => Some(Self::Spill),
            8 => Some(Self::WriteEmbedded),
            9 => Some(Self::ObjectRange),
            10 => Some(Self::Redact),
            _ => None,
        }
    }

    /// OpenZFS display name matching `zstream dump`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Begin => "DRR_BEGIN",
            Self::Object => "DRR_OBJECT",
            Self::FreeObjects => "DRR_FREEOBJECTS",
            Self::Write => "DRR_WRITE",
            Self::Free => "DRR_FREE",
            Self::End => "DRR_END",
            Self::WriteByref => "DRR_WRITE_BYREF",
            Self::Spill => "DRR_SPILL",
            Self::WriteEmbedded => "DRR_WRITE_EMBEDDED",
            Self::ObjectRange => "DRR_OBJECT_RANGE",
            Self::Redact => "DRR_REDACT",
        }
    }
}

/// Errors produced while parsing, transforming, or encoding DRR streams or
/// resume tokens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamError {
    /// Input ended before a complete 312-byte header or declared payload.
    Truncated,
    /// Unknown `drr_type` discriminant.
    UnknownRecordType(u32),
    /// `DRR_BEGIN` magic did not match [`DMU_BACKUP_MAGIC`].
    BadMagic(u64),
    /// Payload exceeded [`MAX_DRR_PAYLOAD`] or was not 4-byte aligned.
    InvalidPayloadLength(u32),
    /// Running Fletcher-4 checksum at `DRR_END` did not match the recorded value.
    ChecksumMismatch {
        /// Checksum recorded in `DRR_END`.
        expected: ZioCksum,
        /// Checksum computed over the stream.
        actual: ZioCksum,
    },
    /// Compression/decompression failure or unsupported algorithm.
    Codec(String),
    /// Malformed or corrupt resume token.
    InvalidToken(String),
    /// Invalid CLI selector or argument.
    InvalidArg(String),
    /// `DRR_WRITE_BYREF` referenced a block absent from the stream.
    MissingByrefTarget {
        /// Referenced object ID.
        object: u64,
        /// Referenced byte offset.
        offset: u64,
    },
}

impl std::fmt::Display for StreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated => f.write_str("unexpected end of stream"),
            Self::UnknownRecordType(t) => write!(f, "unknown DRR record type {t}"),
            Self::BadMagic(m) => write!(f, "invalid DMU_BACKUP_MAGIC: 0x{m:x}"),
            Self::InvalidPayloadLength(len) => write!(f, "invalid DRR payload length: {len}"),
            Self::ChecksumMismatch { expected, actual } => write!(
                f,
                "DRR_END checksum mismatch: expected {:x}/{:x}/{:x}/{:x}, got {:x}/{:x}/{:x}/{:x}",
                expected.words[0],
                expected.words[1],
                expected.words[2],
                expected.words[3],
                actual.words[0],
                actual.words[1],
                actual.words[2],
                actual.words[3],
            ),
            Self::Codec(msg) => write!(f, "codec error: {msg}"),
            Self::InvalidToken(msg) => {
                write!(
                    f,
                    "Unable to parse resume token: resume token is corrupt ({msg})"
                )
            }
            Self::InvalidArg(msg) => write!(f, "{msg}"),
            Self::MissingByrefTarget { object, offset } => {
                write!(
                    f,
                    "unresolved DRR_WRITE_BYREF target object={object} offset={offset}"
                )
            }
        }
    }
}

/// Decoded `DRR_BEGIN` payload fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrrBegin {
    /// `drr_magic` (must equal [`DMU_BACKUP_MAGIC`]).
    pub magic: u64,
    /// `drr_versioninfo`.
    pub versioninfo: u64,
    /// `drr_creation_time`.
    pub creation_time: u64,
    /// `drr_type` (`dmu_objset_type_t`, e.g. `2 = DMU_OST_ZFS`).
    pub ost_type: u32,
    /// `drr_flags`.
    pub flags: u32,
    /// `drr_toguid`.
    pub toguid: u64,
    /// `drr_fromguid`.
    pub fromguid: u64,
    /// `drr_toname` (NUL-terminated, max 256 bytes).
    pub toname: String,
}

/// Decoded `DRR_OBJECT` payload fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrrObject {
    /// Object ID.
    pub object: u64,
    /// `dmu_object_type_t`.
    pub obj_type: u32,
    /// Bonus buffer `dmu_object_type_t`.
    pub bonus_type: u32,
    /// Block size in bytes.
    pub blksz: u32,
    /// Bonus buffer length in bytes.
    pub bonus_len: u32,
    /// `zio_checksum`.
    pub checksum_type: u8,
    /// `zio_compress`.
    pub compress: u8,
    /// `drr_dn_slots` (offset 34).
    pub dn_slots: u8,
    /// `drr_flags` (offset 35).
    pub flags: u8,
    /// `drr_raw_bonuslen` (offset 36..40).
    pub raw_bonuslen: u32,
    /// `drr_toguid` (offset 40..48).
    pub toguid: u64,
    /// `drr_indblkshift` (offset 48).
    pub indblkshift: u8,
    /// `drr_nlevels` (offset 49).
    pub nlevels: u8,
    /// `drr_nblkptr` (offset 50).
    pub nblkptr: u8,
    /// `drr_pad[5]` (offset 51..56).
    pub pad: [u8; 5],
    /// `drr_maxblkid` (offset 56..64).
    pub maxblkid: u64,
}

/// Decoded `DRR_FREEOBJECTS` payload fields (`zfs_ioctl.h:280-284`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrrFreeObjects {
    /// First object ID (offset 8..16).
    pub firstobj: u64,
    /// Number of objects (offset 16..24).
    pub numobjs: u64,
    /// `drr_toguid` (offset 24..32).
    pub toguid: u64,
}

/// Decoded `DRR_WRITE` payload fields (`zfs_ioctl.h:285-305`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrrWrite {
    /// Object ID.
    pub object: u64,
    /// `dmu_object_type_t`.
    pub obj_type: u32,
    /// `drr_pad`.
    pub pad: u32,
    /// Byte offset inside the object.
    pub offset: u64,
    /// Uncompressed logical block size (`drr_logical_size`).
    pub logical_size: u64,
    /// Snapshot GUID (`drr_toguid`).
    pub toguid: u64,
    /// `drr_checksumtype`.
    pub checksum_type: u8,
    /// `drr_flags` (`DRR_CHECKSUM_DEDUP`, `DRR_RAW_BYTESWAP`).
    pub flags: u8,
    /// `drr_compressiontype`.
    pub compress: u8,
    /// `drr_pad2[5]` (offset 51..56).
    pub pad2: [u8; 5],
    /// `drr_compressed_size` (offset 96..104).
    pub compressed_size: u64,
    /// `drr_key.ddk_cksum` (32 bytes at record offset 56..88).
    pub key_cksum: [u8; 32],
    /// `drr_key.ddk_prop` (8 bytes at record offset 88..96).
    pub key_prop: u64,
    /// Encryption salt (`drr_salt`, offset 104..112).
    pub salt: [u8; 8],
    /// Encryption IV (`drr_iv`, offset 112..124).
    pub iv: [u8; 12],
    /// Encryption MAC (`drr_mac`, offset 124..140).
    pub mac: [u8; 16],
}

/// Decoded `DRR_FREE` payload fields (`zfs_ioctl.h:306-311`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrrFree {
    /// Object ID (offset 8..16).
    pub object: u64,
    /// Starting byte offset (offset 16..24).
    pub offset: u64,
    /// Length in bytes (`u64::MAX` for remainder of object, offset 24..32).
    pub length: u64,
    /// `drr_toguid` (offset 32..40).
    pub toguid: u64,
}

/// Decoded `DRR_END` payload fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrrEnd {
    /// Running Fletcher-4 checksum of all preceding records.
    pub checksum: ZioCksum,
    /// Snapshot GUID (`drr_toguid`).
    pub toguid: u64,
}

/// Decoded `DRR_WRITE_BYREF` payload fields (`zfs_ioctl.h:312-327`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrrWriteByref {
    /// Target object ID (offset 8..16).
    pub object: u64,
    /// Target byte offset (offset 16..24).
    pub offset: u64,
    /// Logical byte length (offset 24..32).
    pub length: u64,
    /// Snapshot GUID (offset 32..40).
    pub toguid: u64,
    /// Referenced snapshot GUID (offset 40..48).
    pub refguid: u64,
    /// Referenced object ID (offset 48..56).
    pub refobject: u64,
    /// Referenced byte offset (offset 56..64).
    pub refoffset: u64,
    /// Checksum type (offset 64).
    pub checksum_type: u8,
    /// `drr_flags` (offset 65).
    pub flags: u8,
    /// `drr_pad2[6]` (offset 66..72).
    pub pad2: [u8; 6],
    /// `drr_key.ddk_cksum` (offset 72..104).
    pub key_cksum: [u8; 32],
    /// `drr_key.ddk_prop` (offset 104..112).
    pub key_prop: u64,
}

/// Decoded `DRR_SPILL` payload fields (`zfs_ioctl.h:328-342`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrrSpill {
    /// Object ID (offset 8..16).
    pub object: u64,
    /// Logical spill length (offset 16..24).
    pub length: u64,
    /// Snapshot GUID (offset 24..32).
    pub toguid: u64,
    /// `drr_flags` (offset 32).
    pub flags: u8,
    /// `drr_compressiontype` (offset 33).
    pub compress: u8,
    /// `drr_pad[6]` (offset 34..40).
    pub pad: [u8; 6],
    /// `drr_compressed_size` (offset 40..48).
    pub compressed_size: u64,
    /// `drr_salt[8]` (offset 48..56).
    pub salt: [u8; 8],
    /// `drr_iv[12]` (offset 56..68).
    pub iv: [u8; 12],
    /// `drr_mac[16]` (offset 68..84).
    pub mac: [u8; 16],
    /// `drr_type` (`dmu_object_type_t`, offset 84..88).
    pub obj_type: u32,
}

/// Decoded `DRR_WRITE_EMBEDDED` payload fields (`zfs_ioctl.h:343-355`).
/// Payload bytes follow the 312-byte header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrrWriteEmbedded {
    /// Object ID (offset 8..16).
    pub object: u64,
    /// Byte offset (offset 16..24).
    pub offset: u64,
    /// Logical length (offset 24..32).
    pub length: u64,
    /// Snapshot GUID (offset 32..40).
    pub toguid: u64,
    /// Compression type (offset 40).
    pub compress: u8,
    /// Embedded block type (offset 41).
    pub etype: u8,
    /// `drr_pad[6]` (offset 42..48).
    pub pad: [u8; 6],
    /// Uncompressed size of payload (offset 48..52).
    pub lsize: u32,
    /// Compressed (real) size of payload (offset 52..56).
    pub psize: u32,
}

/// Decoded `DRR_OBJECT_RANGE` payload fields (`zfs_ioctl.h:356-365`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrrObjectRange {
    /// First object ID (offset 8..16).
    pub firstobj: u64,
    /// `drr_numslots` (offset 16..24).
    pub numslots: u64,
    /// Snapshot GUID (offset 24..32).
    pub toguid: u64,
    /// `drr_salt[8]` (offset 32..40).
    pub salt: [u8; 8],
    /// `drr_iv[12]` (offset 40..52).
    pub iv: [u8; 12],
    /// `drr_mac[16]` (offset 52..68).
    pub mac: [u8; 16],
    /// `drr_flags` (offset 68).
    pub flags: u8,
    /// `drr_pad[3]` (offset 69..72).
    pub pad: [u8; 3],
}

/// Decoded `DRR_REDACT` payload fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrrRedact {
    /// Object ID.
    pub object: u64,
    /// Byte offset.
    pub offset: u64,
    /// Byte length.
    pub length: u64,
    /// Snapshot GUID.
    pub toguid: u64,
}

/// One typed DRR record together with its raw header bytes (for lossless
/// re-encoding of fields not modified by transforms) and optional payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrrRecord {
    /// Record discriminant.
    pub drr_type: DrrType,
    /// Decoded body fields.
    pub body: DrrBody,
    /// Trailing payload bytes (`payload_len` bytes).
    pub payload: Vec<u8>,
}

/// Typed DRR record body variants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DrrBody {
    /// `DRR_BEGIN`.
    Begin(DrrBegin),
    /// `DRR_OBJECT`.
    Object(DrrObject),
    /// `DRR_FREEOBJECTS`.
    FreeObjects(DrrFreeObjects),
    /// `DRR_WRITE`.
    Write(DrrWrite),
    /// `DRR_FREE`.
    Free(DrrFree),
    /// `DRR_END`.
    End(DrrEnd),
    /// `DRR_WRITE_BYREF`.
    WriteByref(DrrWriteByref),
    /// `DRR_SPILL`.
    Spill(DrrSpill),
    /// `DRR_WRITE_EMBEDDED`.
    WriteEmbedded(DrrWriteEmbedded),
    /// `DRR_OBJECT_RANGE`.
    ObjectRange(DrrObjectRange),
    /// `DRR_REDACT`.
    Redact(DrrRedact),
}

/// Parsed 8-byte DRR record header prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrrHeaderPrefix {
    /// Record type.
    pub drr_type: DrrType,
    /// Payload length in bytes.
    pub payload_len: u32,
}

/// Parse the 8-byte `(drr_type, drr_payloadlen)` prefix of a DRR record.
pub fn parse_drr_header_prefix(hdr: &[u8]) -> Result<DrrHeaderPrefix, StreamError> {
    if hdr.len() < 8 {
        return Err(StreamError::Truncated);
    }
    let raw_type = read_u32_le(hdr, 0);
    let drr_type = DrrType::from_u32(raw_type).ok_or(StreamError::UnknownRecordType(raw_type))?;
    let payload_len = read_u32_le(hdr, 4);
    if (payload_len as usize) > MAX_DRR_PAYLOAD || !payload_len.is_multiple_of(4) {
        return Err(StreamError::InvalidPayloadLength(payload_len));
    }
    Ok(DrrHeaderPrefix {
        drr_type,
        payload_len,
    })
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[inline]
fn write_u32_le(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

#[inline]
fn write_u64_le(buf: &mut [u8], off: usize, val: u64) {
    buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

fn read_cstr(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

fn decode_body(drr_type: DrrType, hdr: &[u8; DRR_RECORD_SIZE]) -> Result<DrrBody, StreamError> {
    match drr_type {
        DrrType::Begin => {
            let magic = read_u64_le(hdr, 8);
            if magic != DMU_BACKUP_MAGIC {
                return Err(StreamError::BadMagic(magic));
            }
            Ok(DrrBody::Begin(DrrBegin {
                magic,
                versioninfo: read_u64_le(hdr, 16),
                creation_time: read_u64_le(hdr, 24),
                ost_type: read_u32_le(hdr, 32),
                flags: read_u32_le(hdr, 36),
                toguid: read_u64_le(hdr, 40),
                fromguid: read_u64_le(hdr, 48),
                toname: read_cstr(&hdr[56..312]),
            }))
        }
        DrrType::Object => {
            let mut pad = [0u8; 5];
            pad.copy_from_slice(&hdr[51..56]);
            Ok(DrrBody::Object(DrrObject {
                object: read_u64_le(hdr, 8),
                obj_type: read_u32_le(hdr, 16),
                bonus_type: read_u32_le(hdr, 20),
                blksz: read_u32_le(hdr, 24),
                bonus_len: read_u32_le(hdr, 28),
                checksum_type: hdr[32],
                compress: hdr[33],
                dn_slots: hdr[34],
                flags: hdr[35],
                raw_bonuslen: read_u32_le(hdr, 36),
                toguid: read_u64_le(hdr, 40),
                indblkshift: hdr[48],
                nlevels: hdr[49],
                nblkptr: hdr[50],
                pad,
                maxblkid: read_u64_le(hdr, 56),
            }))
        }
        DrrType::FreeObjects => Ok(DrrBody::FreeObjects(DrrFreeObjects {
            firstobj: read_u64_le(hdr, 8),
            numobjs: read_u64_le(hdr, 16),
            toguid: read_u64_le(hdr, 24),
        })),
        DrrType::Write => {
            // Exact OpenZFS 2.4.5 `drr_write` layout (`zfs_ioctl.h:285-305`):
            // 51..56 `drr_pad2[5]`, 56..88 `drr_key.ddk_cksum`,
            // 88..96 `drr_key.ddk_prop`, 96..104 `drr_compressed_size`,
            // 104..112 `drr_salt`, 112..124 `drr_iv`, 124..140 `drr_mac`.
            let mut pad2 = [0u8; 5];
            let mut key_cksum = [0u8; 32];
            let mut salt = [0u8; 8];
            let mut iv = [0u8; 12];
            let mut mac = [0u8; 16];
            pad2.copy_from_slice(&hdr[51..56]);
            key_cksum.copy_from_slice(&hdr[56..88]);
            salt.copy_from_slice(&hdr[104..112]);
            iv.copy_from_slice(&hdr[112..124]);
            mac.copy_from_slice(&hdr[124..140]);
            Ok(DrrBody::Write(DrrWrite {
                object: read_u64_le(hdr, 8),
                obj_type: read_u32_le(hdr, 16),
                pad: read_u32_le(hdr, 20),
                offset: read_u64_le(hdr, 24),
                logical_size: read_u64_le(hdr, 32),
                toguid: read_u64_le(hdr, 40),
                checksum_type: hdr[48],
                flags: hdr[49],
                compress: hdr[50],
                pad2,
                key_cksum,
                key_prop: read_u64_le(hdr, 88),
                compressed_size: read_u64_le(hdr, 96),
                salt,
                iv,
                mac,
            }))
        }
        DrrType::Free => Ok(DrrBody::Free(DrrFree {
            object: read_u64_le(hdr, 8),
            offset: read_u64_le(hdr, 16),
            length: read_u64_le(hdr, 24),
            toguid: read_u64_le(hdr, 32),
        })),
        DrrType::End => Ok(DrrBody::End(DrrEnd {
            checksum: ZioCksum::new([
                read_u64_le(hdr, 8),
                read_u64_le(hdr, 16),
                read_u64_le(hdr, 24),
                read_u64_le(hdr, 32),
            ]),
            toguid: read_u64_le(hdr, 40),
        })),
        DrrType::WriteByref => {
            let mut pad2 = [0u8; 6];
            let mut key_cksum = [0u8; 32];
            pad2.copy_from_slice(&hdr[66..72]);
            key_cksum.copy_from_slice(&hdr[72..104]);
            Ok(DrrBody::WriteByref(DrrWriteByref {
                object: read_u64_le(hdr, 8),
                offset: read_u64_le(hdr, 16),
                length: read_u64_le(hdr, 24),
                toguid: read_u64_le(hdr, 32),
                refguid: read_u64_le(hdr, 40),
                refobject: read_u64_le(hdr, 48),
                refoffset: read_u64_le(hdr, 56),
                checksum_type: hdr[64],
                flags: hdr[65],
                pad2,
                key_cksum,
                key_prop: read_u64_le(hdr, 104),
            }))
        }
        DrrType::Spill => {
            let mut pad = [0u8; 6];
            let mut salt = [0u8; 8];
            let mut iv = [0u8; 12];
            let mut mac = [0u8; 16];
            pad.copy_from_slice(&hdr[34..40]);
            salt.copy_from_slice(&hdr[48..56]);
            iv.copy_from_slice(&hdr[56..68]);
            mac.copy_from_slice(&hdr[68..84]);
            Ok(DrrBody::Spill(DrrSpill {
                object: read_u64_le(hdr, 8),
                length: read_u64_le(hdr, 16),
                toguid: read_u64_le(hdr, 24),
                flags: hdr[32],
                compress: hdr[33],
                pad,
                compressed_size: read_u64_le(hdr, 40),
                salt,
                iv,
                mac,
                obj_type: read_u32_le(hdr, 84),
            }))
        }
        DrrType::WriteEmbedded => {
            let mut pad = [0u8; 6];
            pad.copy_from_slice(&hdr[42..48]);
            Ok(DrrBody::WriteEmbedded(DrrWriteEmbedded {
                object: read_u64_le(hdr, 8),
                offset: read_u64_le(hdr, 16),
                length: read_u64_le(hdr, 24),
                toguid: read_u64_le(hdr, 32),
                compress: hdr[40],
                etype: hdr[41],
                pad,
                lsize: read_u32_le(hdr, 48),
                psize: read_u32_le(hdr, 52),
            }))
        }
        DrrType::ObjectRange => {
            let mut salt = [0u8; 8];
            let mut iv = [0u8; 12];
            let mut mac = [0u8; 16];
            let mut pad = [0u8; 3];
            salt.copy_from_slice(&hdr[32..40]);
            iv.copy_from_slice(&hdr[40..52]);
            mac.copy_from_slice(&hdr[52..68]);
            pad.copy_from_slice(&hdr[69..72]);
            Ok(DrrBody::ObjectRange(DrrObjectRange {
                firstobj: read_u64_le(hdr, 8),
                numslots: read_u64_le(hdr, 16),
                toguid: read_u64_le(hdr, 24),
                salt,
                iv,
                mac,
                flags: hdr[68],
                pad,
            }))
        }
        DrrType::Redact => Ok(DrrBody::Redact(DrrRedact {
            object: read_u64_le(hdr, 8),
            offset: read_u64_le(hdr, 16),
            length: read_u64_le(hdr, 24),
            toguid: read_u64_le(hdr, 32),
        })),
    }
}

/// Encode a single [`DrrRecord`] header into a zeroed 312-byte buffer.
#[must_use]
pub fn encode_drr_header(rec: &DrrRecord) -> [u8; DRR_RECORD_SIZE] {
    let mut hdr = [0u8; DRR_RECORD_SIZE];
    write_u32_le(&mut hdr, 0, rec.drr_type as u32);
    // OpenZFS `DRR_WRITE`/`DRR_OBJECT`/`DRR_SPILL`/`DRR_WRITE_EMBEDDED` leave
    // `drr_payloadlen == 0`; readers derive payload size from body fields.
    let hdr_payload_len = match rec.drr_type {
        DrrType::Write | DrrType::Object | DrrType::Spill | DrrType::WriteEmbedded => 0,
        _ => rec.payload.len() as u32,
    };
    write_u32_le(&mut hdr, 4, hdr_payload_len);
    match &rec.body {
        DrrBody::Begin(b) => {
            write_u64_le(&mut hdr, 8, b.magic);
            write_u64_le(&mut hdr, 16, b.versioninfo);
            write_u64_le(&mut hdr, 24, b.creation_time);
            write_u32_le(&mut hdr, 32, b.ost_type);
            write_u32_le(&mut hdr, 36, b.flags);
            write_u64_le(&mut hdr, 40, b.toguid);
            write_u64_le(&mut hdr, 48, b.fromguid);
            let name_bytes = b.toname.as_bytes();
            let copy_len = name_bytes.len().min(255);
            hdr[56..56 + copy_len].copy_from_slice(&name_bytes[..copy_len]);
        }
        DrrBody::Object(o) => {
            write_u64_le(&mut hdr, 8, o.object);
            write_u32_le(&mut hdr, 16, o.obj_type);
            write_u32_le(&mut hdr, 20, o.bonus_type);
            write_u32_le(&mut hdr, 24, o.blksz);
            write_u32_le(&mut hdr, 28, o.bonus_len);
            hdr[32] = o.checksum_type;
            hdr[33] = o.compress;
            hdr[34] = o.dn_slots;
            hdr[35] = o.flags;
            write_u32_le(&mut hdr, 36, o.raw_bonuslen);
            write_u64_le(&mut hdr, 40, o.toguid);
            hdr[48] = o.indblkshift;
            hdr[49] = o.nlevels;
            hdr[50] = o.nblkptr;
            hdr[51..56].copy_from_slice(&o.pad);
            write_u64_le(&mut hdr, 56, o.maxblkid);
        }
        DrrBody::FreeObjects(fo) => {
            write_u64_le(&mut hdr, 8, fo.firstobj);
            write_u64_le(&mut hdr, 16, fo.numobjs);
            write_u64_le(&mut hdr, 24, fo.toguid);
        }
        DrrBody::Write(w) => {
            write_u64_le(&mut hdr, 8, w.object);
            write_u32_le(&mut hdr, 16, w.obj_type);
            write_u32_le(&mut hdr, 20, w.pad);
            write_u64_le(&mut hdr, 24, w.offset);
            write_u64_le(&mut hdr, 32, w.logical_size);
            write_u64_le(&mut hdr, 40, w.toguid);
            hdr[48] = w.checksum_type;
            hdr[49] = w.flags;
            hdr[50] = w.compress;
            hdr[51..56].copy_from_slice(&w.pad2);
            hdr[56..88].copy_from_slice(&w.key_cksum);
            write_u64_le(&mut hdr, 88, w.key_prop);
            write_u64_le(&mut hdr, 96, w.compressed_size);
            hdr[104..112].copy_from_slice(&w.salt);
            hdr[112..124].copy_from_slice(&w.iv);
            hdr[124..140].copy_from_slice(&w.mac);
        }
        DrrBody::Free(fr) => {
            write_u64_le(&mut hdr, 8, fr.object);
            write_u64_le(&mut hdr, 16, fr.offset);
            write_u64_le(&mut hdr, 24, fr.length);
            write_u64_le(&mut hdr, 32, fr.toguid);
        }
        DrrBody::End(e) => {
            write_u64_le(&mut hdr, 8, e.checksum.words[0]);
            write_u64_le(&mut hdr, 16, e.checksum.words[1]);
            write_u64_le(&mut hdr, 24, e.checksum.words[2]);
            write_u64_le(&mut hdr, 32, e.checksum.words[3]);
            write_u64_le(&mut hdr, 40, e.toguid);
        }
        DrrBody::WriteByref(wb) => {
            write_u64_le(&mut hdr, 8, wb.object);
            write_u64_le(&mut hdr, 16, wb.offset);
            write_u64_le(&mut hdr, 24, wb.length);
            write_u64_le(&mut hdr, 32, wb.toguid);
            write_u64_le(&mut hdr, 40, wb.refguid);
            write_u64_le(&mut hdr, 48, wb.refobject);
            write_u64_le(&mut hdr, 56, wb.refoffset);
            hdr[64] = wb.checksum_type;
            hdr[65] = wb.flags;
            hdr[66..72].copy_from_slice(&wb.pad2);
            hdr[72..104].copy_from_slice(&wb.key_cksum);
            write_u64_le(&mut hdr, 104, wb.key_prop);
        }
        DrrBody::Spill(sp) => {
            write_u64_le(&mut hdr, 8, sp.object);
            write_u64_le(&mut hdr, 16, sp.length);
            write_u64_le(&mut hdr, 24, sp.toguid);
            hdr[32] = sp.flags;
            hdr[33] = sp.compress;
            hdr[34..40].copy_from_slice(&sp.pad);
            write_u64_le(&mut hdr, 40, sp.compressed_size);
            hdr[48..56].copy_from_slice(&sp.salt);
            hdr[56..68].copy_from_slice(&sp.iv);
            hdr[68..84].copy_from_slice(&sp.mac);
            write_u32_le(&mut hdr, 84, sp.obj_type);
        }
        DrrBody::WriteEmbedded(we) => {
            write_u64_le(&mut hdr, 8, we.object);
            write_u64_le(&mut hdr, 16, we.offset);
            write_u64_le(&mut hdr, 24, we.length);
            write_u64_le(&mut hdr, 32, we.toguid);
            hdr[40] = we.compress;
            hdr[41] = we.etype;
            hdr[42..48].copy_from_slice(&we.pad);
            write_u32_le(&mut hdr, 48, we.lsize);
            write_u32_le(&mut hdr, 52, we.psize);
        }
        DrrBody::ObjectRange(or) => {
            write_u64_le(&mut hdr, 8, or.firstobj);
            write_u64_le(&mut hdr, 16, or.numslots);
            write_u64_le(&mut hdr, 24, or.toguid);
            hdr[32..40].copy_from_slice(&or.salt);
            hdr[40..52].copy_from_slice(&or.iv);
            hdr[52..68].copy_from_slice(&or.mac);
            hdr[68] = or.flags;
            hdr[69..72].copy_from_slice(&or.pad);
        }
        DrrBody::Redact(rd) => {
            write_u64_le(&mut hdr, 8, rd.object);
            write_u64_le(&mut hdr, 16, rd.offset);
            write_u64_le(&mut hdr, 24, rd.length);
            write_u64_le(&mut hdr, 32, rd.toguid);
        }
    }
    hdr
}

/// Parse an entire OpenZFS DRR backup stream from `input`, verifying the
/// running Fletcher-4 checksum at every `DRR_END` unless `skip_checksum` is true.
pub fn parse_stream(input: &[u8], skip_checksum: bool) -> Result<Vec<DrrRecord>, StreamError> {
    let mut records = Vec::new();
    let mut pos = 0usize;
    let mut hasher = Fletcher4Hasher::new_native();

    while pos < input.len() {
        let hdr_end = pos
            .checked_add(DRR_RECORD_SIZE)
            .ok_or(StreamError::Truncated)?;
        if hdr_end > input.len() {
            return Err(StreamError::Truncated);
        }
        let mut hdr = [0u8; DRR_RECORD_SIZE];
        hdr.copy_from_slice(&input[pos..hdr_end]);
        let prefix = parse_drr_header_prefix(&hdr)?;
        let body = decode_body(prefix.drr_type, &hdr)?;
        let payload_len = match &body {
            // Match OpenZFS `DRR_WRITE_PAYLOAD_SIZE(w)` (`zfs_ioctl.h:223-226`).
            DrrBody::Write(w) => {
                let raw = if w.compress != 0 {
                    w.compressed_size
                } else {
                    w.logical_size
                };
                if raw > MAX_DRR_PAYLOAD as u64 || !raw.is_multiple_of(4) {
                    return Err(StreamError::InvalidPayloadLength(raw as u32));
                }
                raw as usize
            }
            // Match OpenZFS `DRR_OBJECT_PAYLOAD_SIZE(o)` (`zfs_ioctl.h:230-232`).
            DrrBody::Object(o) => {
                let raw = if prefix.payload_len != 0 {
                    u64::from(prefix.payload_len)
                } else if o.raw_bonuslen != 0 {
                    u64::from(o.raw_bonuslen)
                } else {
                    u64::from(o.bonus_len).next_multiple_of(8)
                };
                if raw > MAX_DRR_PAYLOAD as u64 || !raw.is_multiple_of(4) {
                    return Err(StreamError::InvalidPayloadLength(raw as u32));
                }
                raw as usize
            }
            // Match OpenZFS `DRR_SPILL_PAYLOAD_SIZE(s)` (`zfs_ioctl.h:227-229`).
            DrrBody::Spill(sp) => {
                let raw = if prefix.payload_len != 0 {
                    u64::from(prefix.payload_len)
                } else if sp.compressed_size != 0 {
                    sp.compressed_size
                } else {
                    sp.length
                };
                if raw > MAX_DRR_PAYLOAD as u64 || !raw.is_multiple_of(4) {
                    return Err(StreamError::InvalidPayloadLength(raw as u32));
                }
                raw as usize
            }
            // Match OpenZFS `drr_write_embedded` trailing payload (`P2ROUNDUP(psize, 8)`).
            DrrBody::WriteEmbedded(we) => {
                let raw = if prefix.payload_len != 0 {
                    u64::from(prefix.payload_len)
                } else {
                    u64::from(we.psize).next_multiple_of(8)
                };
                if raw > MAX_DRR_PAYLOAD as u64 || !raw.is_multiple_of(4) {
                    return Err(StreamError::InvalidPayloadLength(raw as u32));
                }
                raw as usize
            }
            _ => prefix.payload_len as usize,
        };
        let payload_end = hdr_end
            .checked_add(payload_len)
            .ok_or(StreamError::Truncated)?;
        if payload_end > input.len() {
            return Err(StreamError::Truncated);
        }
        let payload = input[hdr_end..payload_end].to_vec();

        if let DrrBody::Begin(_) = &body {
            hasher = Fletcher4Hasher::new_native();
        }
        if let DrrBody::End(end_rec) = &body {
            let actual = hasher.finalize();
            if !skip_checksum && actual != end_rec.checksum {
                return Err(StreamError::ChecksumMismatch {
                    expected: end_rec.checksum,
                    actual,
                });
            }
            let _ = hasher.update(&hdr);
        } else {
            let _ = hasher.update(&hdr);
            if !payload.is_empty() {
                let _ = hasher.update(&payload);
            }
        }

        records.push(DrrRecord {
            drr_type: prefix.drr_type,
            body,
            payload,
        });
        pos = payload_end;
    }

    Ok(records)
}

/// Serialize `records` into an OpenZFS DRR byte stream, automatically
/// recomputing the running Fletcher-4 checksum recorded in every `DRR_END`.
pub fn encode_stream(records: &[DrrRecord]) -> Result<Vec<u8>, StreamError> {
    let mut out = Vec::new();
    let mut hasher = Fletcher4Hasher::new_native();

    for rec in records {
        if rec.payload.len() > MAX_DRR_PAYLOAD || !rec.payload.len().is_multiple_of(4) {
            return Err(StreamError::InvalidPayloadLength(rec.payload.len() as u32));
        }
        let mut to_emit = rec.clone();
        if let DrrBody::Begin(_) = &to_emit.body {
            hasher = Fletcher4Hasher::new_native();
        }
        if let DrrBody::End(ref mut end_rec) = to_emit.body {
            end_rec.checksum = hasher.finalize();
        }
        let hdr = encode_drr_header(&to_emit);
        hasher
            .update(&hdr)
            .map_err(|e| StreamError::Codec(e.to_string()))?;
        out.extend_from_slice(&hdr);
        if !to_emit.payload.is_empty() {
            hasher
                .update(&to_emit.payload)
                .map_err(|e| StreamError::Codec(e.to_string()))?;
            out.extend_from_slice(&to_emit.payload);
        }
    }
    Ok(out)
}

/// Pure-Rust OpenZFS Zero-Length Encoding (ZLE) compressor (`n = 64`), exact
/// inverse of [`moss_zfs::compress::zfs_zle_decompress`].
#[must_use]
pub fn zfs_zle_compress(src: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; src.len().saturating_add(src.len() / ZLE_DEFAULT_N + 2)];
    let written = zfs_zle_compress_into(src, &mut out).unwrap_or(0);
    out.truncate(written);
    out
}

/// Zero-allocation OpenZFS ZLE compressor (`n = 64`) writing into `out`.
/// Returns `None` if `out` is too small.
pub fn zfs_zle_compress_into(src: &[u8], out: &mut [u8]) -> Option<usize> {
    let n = ZLE_DEFAULT_N;
    let max_zero_run = 256usize - n;
    let mut i = 0usize;
    let mut op = 0usize;

    while i < src.len() {
        if src[i] == 0 {
            let mut run = 0usize;
            while i + run < src.len() && src[i + run] == 0 && run < max_zero_run {
                run += 1;
            }
            if op >= out.len() {
                return None;
            }
            out[op] = (n + run - 1) as u8;
            op += 1;
            i += run;
        } else {
            let start = i;
            let mut run = 0usize;
            while i + run < src.len() && src[i + run] != 0 && run < n {
                run += 1;
            }
            let end = op.checked_add(1)?.checked_add(run)?;
            if end > out.len() {
                return None;
            }
            out[op] = (run - 1) as u8;
            op += 1;
            let mut k = 0usize;
            while k < run {
                out[op + k] = src[start + k];
                k += 1;
            }
            op += run;
            i += run;
        }
    }
    Some(op)
}

/// Pure-Rust OpenZFS LZ4 block compressor (4-byte BE compressed length prefix
/// followed by a valid raw LZ4 block), exact inverse of
/// [`moss_zfs::compress::zfs_lz4_decompress`].
#[must_use]
pub fn zfs_lz4_compress(src: &[u8]) -> Vec<u8> {
    let mut block = Vec::with_capacity(src.len() + 16);
    let mut hash_table = [u32::MAX; 4096];
    let mut anchor = 0usize;
    let mut pos = 0usize;
    let match_limit = src.len().saturating_sub(12);

    while pos < match_limit {
        let h = lz4_hash4(src, pos);
        let cand = hash_table[h] as usize;
        hash_table[h] = pos as u32;

        if cand < pos && pos - cand <= 65_535 && src[cand..cand + 4] == src[pos..pos + 4] {
            let mut match_len = 4usize;
            while pos + match_len < src.len().saturating_sub(5)
                && src[cand + match_len] == src[pos + match_len]
            {
                match_len += 1;
            }
            emit_lz4_sequence(
                &mut block,
                &src[anchor..pos],
                (pos - cand) as u16,
                match_len,
            );
            pos += match_len;
            anchor = pos;
        } else {
            pos += 1;
        }
    }

    // Trailing literals (no match offset follows).
    let rem = &src[anchor..];
    if !rem.is_empty() {
        let lit_tok = rem.len().min(15) as u8;
        block.push(lit_tok << 4);
        if rem.len() >= 15 {
            let mut extra = rem.len() - 15;
            while extra >= 255 {
                block.push(255);
                extra -= 255;
            }
            block.push(extra as u8);
        }
        block.extend_from_slice(rem);
    }

    let mut out = Vec::with_capacity(4 + block.len());
    out.extend_from_slice(&(block.len() as u32).to_be_bytes());
    out.extend_from_slice(&block);
    out
}

#[inline]
fn lz4_hash4(src: &[u8], off: usize) -> usize {
    let v = u32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]]);
    (v.wrapping_mul(2_654_435_761) >> 20) as usize
}

fn emit_lz4_sequence(out: &mut Vec<u8>, lits: &[u8], offset: u16, match_len: usize) {
    let lit_n = lits.len().min(15) as u8;
    let ml = match_len - 4;
    let match_n = ml.min(15) as u8;
    out.push((lit_n << 4) | match_n);
    if lits.len() >= 15 {
        let mut extra = lits.len() - 15;
        while extra >= 255 {
            out.push(255);
            extra -= 255;
        }
        out.push(extra as u8);
    }
    out.extend_from_slice(lits);
    out.extend_from_slice(&offset.to_le_bytes());
    if ml >= 15 {
        let mut extra = ml - 15;
        while extra >= 255 {
            out.push(255);
            extra -= 255;
        }
        out.push(extra as u8);
    }
}

/// Summary counters produced by [`dump_stream`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DumpSummary {
    /// Record count per [`DrrType`].
    pub counts: BTreeMap<DrrType, u64>,
    /// Payload byte count per [`DrrType`].
    pub bytes: BTreeMap<DrrType, u64>,
    /// Total records seen.
    pub total_records: u64,
    /// Total payload bytes seen.
    pub total_payload: u64,
}

/// Format an OpenZFS DRR stream matching `zstream dump [-vCd]`.
pub fn dump_stream(
    input: &[u8],
    verbose: bool,
    skip_checksum: bool,
    dump_data: bool,
    out: &mut dyn Write,
) -> Result<DumpSummary, StreamError> {
    let records = parse_stream(input, skip_checksum)?;
    let mut summary = DumpSummary::default();

    for rec in &records {
        *summary.counts.entry(rec.drr_type).or_insert(0) += 1;
        *summary.bytes.entry(rec.drr_type).or_insert(0) += rec.payload.len() as u64;
        summary.total_records += 1;
        summary.total_payload += rec.payload.len() as u64;

        match &rec.body {
            DrrBody::Begin(b) => {
                let hdrtype = b.versioninfo & 0xff;
                let features = b.versioninfo >> 32;
                let _ = writeln!(out, "BEGIN record");
                let _ = writeln!(out, "\thdrtype = {hdrtype}");
                let _ = writeln!(out, "\tfeatures = {features:x}");
                let _ = writeln!(out, "\tmagic = {:x}", b.magic);
                let _ = writeln!(out, "\tcreation_time = {:x}", b.creation_time);
                let _ = writeln!(out, "\ttype = {}", b.ost_type);
                let _ = writeln!(out, "\tflags = 0x{:x}", b.flags);
                let _ = writeln!(out, "\ttoguid = {:x}", b.toguid);
                let _ = writeln!(out, "\tfromguid = {:x}", b.fromguid);
                let _ = writeln!(out, "\ttoname = {}", b.toname);
                let _ = writeln!(out, "\tpayloadlen = {}", rec.payload.len());
                let _ = writeln!(out);
            }
            DrrBody::End(e) => {
                let _ = writeln!(
                    out,
                    "END checksum = {:x}/{:x}/{:x}/{:x}",
                    e.checksum.words[0],
                    e.checksum.words[1],
                    e.checksum.words[2],
                    e.checksum.words[3],
                );
            }
            DrrBody::Object(o) if verbose => {
                let _ = writeln!(
                    out,
                    "OBJECT object = {} type = {} bonustype = {} blksz = {} bonuslen = {} cksumtype = {} compress = {}",
                    o.object,
                    o.obj_type,
                    o.bonus_type,
                    o.blksz,
                    o.bonus_len,
                    o.checksum_type,
                    o.compress
                );
            }
            DrrBody::FreeObjects(fo) if verbose => {
                let _ = writeln!(
                    out,
                    "FREEOBJECTS firstobj = {} numobjs = {}",
                    fo.firstobj, fo.numobjs
                );
            }
            DrrBody::Write(w) if verbose => {
                let _ = writeln!(
                    out,
                    "WRITE object = {} type = {} checksumtype = {} offset = {} logical_size = {} compressed_size = {} compress = {} payloadlen = {}",
                    w.object,
                    w.obj_type,
                    w.checksum_type,
                    w.offset,
                    w.logical_size,
                    w.compressed_size,
                    w.compress,
                    rec.payload.len()
                );
                if dump_data && !rec.payload.is_empty() {
                    let preview = rec.payload.len().min(32);
                    let _ = write!(out, "\tdata = ");
                    for byte in &rec.payload[..preview] {
                        let _ = write!(out, "{byte:02x}");
                    }
                    let _ = writeln!(out);
                }
            }
            DrrBody::Free(fr) if verbose => {
                let _ = writeln!(
                    out,
                    "FREE object = {} offset = {} length = {}",
                    fr.object, fr.offset, fr.length
                );
            }
            DrrBody::WriteByref(wb) if verbose => {
                let _ = writeln!(
                    out,
                    "WRITE_BYREF object = {} offset = {} length = {} refobject = {} refoffset = {}",
                    wb.object, wb.offset, wb.length, wb.refobject, wb.refoffset
                );
            }
            DrrBody::Spill(sp) if verbose => {
                let _ = writeln!(
                    out,
                    "SPILL object = {} length = {} compress = {} payloadlen = {}",
                    sp.object,
                    sp.length,
                    sp.compress,
                    rec.payload.len()
                );
            }
            DrrBody::WriteEmbedded(we) if verbose => {
                let _ = writeln!(
                    out,
                    "WRITE_EMBEDDED object = {} offset = {} length = {} lsize = {} psize = {}",
                    we.object, we.offset, we.length, we.lsize, we.psize
                );
            }
            DrrBody::ObjectRange(or) if verbose => {
                let _ = writeln!(
                    out,
                    "OBJECT_RANGE firstobj = {} numslots = {} toguid = {:x} flags = {}",
                    or.firstobj, or.numslots, or.toguid, or.flags
                );
            }
            DrrBody::Redact(rd) if verbose => {
                let _ = writeln!(
                    out,
                    "REDACT object = {} offset = {} length = {}",
                    rd.object, rd.offset, rd.length
                );
            }
            _ => {}
        }
    }

    let overhead = summary.total_records * DRR_RECORD_SIZE as u64;
    let total_len = overhead + summary.total_payload;
    let _ = writeln!(out, "SUMMARY:");
    for dt in [
        DrrType::Begin,
        DrrType::End,
        DrrType::Object,
        DrrType::FreeObjects,
        DrrType::Write,
        DrrType::WriteByref,
        DrrType::WriteEmbedded,
        DrrType::Free,
        DrrType::Spill,
    ] {
        let count = summary.counts.get(&dt).copied().unwrap_or(0);
        let bytes = summary.bytes.get(&dt).copied().unwrap_or(0);
        let _ = writeln!(
            out,
            "\tTotal {} records = {count} ({bytes} bytes)",
            dt.name()
        );
    }
    let _ = writeln!(out, "\tTotal records = {}", summary.total_records);
    let _ = writeln!(
        out,
        "\tTotal payload size = {} (0x{:x})",
        summary.total_payload, summary.total_payload
    );
    let _ = writeln!(out, "\tTotal header overhead = {overhead} (0x{overhead:x})");
    let _ = writeln!(out, "\tTotal stream length = {total_len} (0x{total_len:x})");

    Ok(summary)
}

/// Optional `OBJECT,OFFSET[,TYPE]` selector for `zstream decompress`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecompressFilter {
    /// Target object ID.
    pub object: u64,
    /// Target byte offset.
    pub offset: u64,
    /// Optional record type filter (`WRITE` or `SPILL`).
    pub drr_type: Option<DrrType>,
}

impl DecompressFilter {
    /// Parse a selector of the form `OBJECT,OFFSET[,TYPE]`.
    pub fn parse(spec: &str) -> Result<Self, StreamError> {
        let parts: Vec<&str> = spec.split(',').collect();
        if parts.len() < 2 || parts.len() > 3 {
            return Err(StreamError::InvalidArg(format!(
                "invalid filter '{spec}': expected OBJECT,OFFSET[,TYPE]"
            )));
        }
        let object = parts[0]
            .parse::<u64>()
            .map_err(|_| StreamError::InvalidArg(format!("invalid object ID in '{spec}'")))?;
        let offset = parts[1]
            .parse::<u64>()
            .map_err(|_| StreamError::InvalidArg(format!("invalid offset in '{spec}'")))?;
        let drr_type = match parts.get(2).copied() {
            None => None,
            Some("WRITE") | Some("write") => Some(DrrType::Write),
            Some("SPILL") | Some("spill") => Some(DrrType::Spill),
            Some(other) => {
                return Err(StreamError::InvalidArg(format!(
                    "unsupported record type '{other}' in '{spec}'"
                )));
            }
        };
        Ok(Self {
            object,
            offset,
            drr_type,
        })
    }

    fn matches(&self, drr_type: DrrType, object: u64, offset: u64) -> bool {
        self.object == object
            && self.offset == offset
            && self.drr_type.is_none_or(|t| t == drr_type)
    }
}

fn decompress_payload(
    compress_id: u8,
    payload: &[u8],
    lsize: usize,
) -> Result<Vec<u8>, StreamError> {
    let algo = CompressionAlgo::from_u8(compress_id)
        .ok_or_else(|| StreamError::Codec(format!("unknown compression id {compress_id}")))?;
    if matches!(
        algo,
        CompressionAlgo::Off | CompressionAlgo::Inherit | CompressionAlgo::On
    ) {
        return Ok(payload.to_vec());
    }
    decompress(algo, payload, lsize).map_err(|e| StreamError::Codec(format!("{e:?}")))
}

/// Decompress matching `DRR_WRITE` and `DRR_SPILL` records in `input`,
/// leaving raw encrypted records untouched and recomputing `DRR_END`.
pub fn decompress_stream(
    input: &[u8],
    filters: &[DecompressFilter],
) -> Result<Vec<u8>, StreamError> {
    let mut records = parse_stream(input, false)?;
    let mut in_raw_stream = false;
    for rec in &mut records {
        match &mut rec.body {
            DrrBody::Begin(b) => {
                in_raw_stream = (b.versioninfo & DMU_BACKUP_FEATURE_RAW) != 0;
            }
            DrrBody::End(_) => {
                in_raw_stream = false;
            }
            DrrBody::Write(w) => {
                if !filters.is_empty()
                    && !filters
                        .iter()
                        .any(|f| f.matches(DrrType::Write, w.object, w.offset))
                {
                    continue;
                }
                // Raw encrypted streams are signalled on `DRR_BEGIN.drr_versioninfo`
                // (`DMU_BACKUP_FEATURE_RAW`); `drr_flags` bit 0 is `DRR_CHECKSUM_DEDUP`.
                if in_raw_stream {
                    continue;
                }
                let algo = CompressionAlgo::from_u8(w.compress);
                if matches!(
                    algo,
                    Some(CompressionAlgo::Off | CompressionAlgo::Inherit | CompressionAlgo::On)
                ) || w.compress == 0
                {
                    continue;
                }
                let raw = decompress_payload(w.compress, &rec.payload, w.logical_size as usize)?;
                rec.payload = raw;
                // OpenZFS `DRR_WRITE_COMPRESSED(w)` checks `drr_compressiontype != 0`.
                w.compress = 0;
                w.compressed_size = 0;
            }
            DrrBody::Spill(sp) => {
                if !filters.is_empty()
                    && !filters
                        .iter()
                        .any(|f| f.matches(DrrType::Spill, sp.object, 0))
                {
                    continue;
                }
                if in_raw_stream {
                    continue;
                }
                let algo = CompressionAlgo::from_u8(sp.compress);
                if matches!(
                    algo,
                    Some(CompressionAlgo::Off | CompressionAlgo::Inherit | CompressionAlgo::On)
                ) || sp.compress == 0
                {
                    continue;
                }
                let raw = decompress_payload(sp.compress, &rec.payload, sp.length as usize)?;
                rec.payload = raw;
                sp.compress = 0;
                sp.compressed_size = 0;
            }
            _ => {}
        }
    }
    encode_stream(&records)
}

/// Target compression algorithm parsed for `zstream recompress`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecompressTarget {
    /// Leave blocks uncompressed (`off`).
    Off,
    /// OpenZFS Zero-Length Encoding (`zle`).
    Zle,
    /// OpenZFS LZ4 (`lz4`).
    Lz4,
}

impl RecompressTarget {
    /// Parse a `zstream recompress` compression type string.
    pub fn parse(spec: &str) -> Result<Self, StreamError> {
        match spec.to_ascii_lowercase().as_str() {
            "off" | "uncompressed" => Ok(Self::Off),
            "zle" => Ok(Self::Zle),
            "lz4" => Ok(Self::Lz4),
            other => Err(StreamError::InvalidArg(format!(
                "unsupported recompress algorithm '{other}' (supported: off, zle, lz4)"
            ))),
        }
    }
}

fn pad4(mut buf: Vec<u8>) -> Vec<u8> {
    let rem = buf.len() % 4;
    if rem != 0 {
        buf.resize(buf.len() + (4 - rem), 0);
    }
    buf
}

fn compress_for_target(raw: &[u8], target: RecompressTarget) -> (Vec<u8>, u8, u64) {
    match target {
        RecompressTarget::Off => (raw.to_vec(), 0, 0),
        RecompressTarget::Zle => {
            let enc = pad4(zfs_zle_compress(raw));
            if enc.len() < raw.len() {
                let csz = enc.len() as u64;
                (enc, CompressionAlgo::Zle as u8, csz)
            } else {
                (raw.to_vec(), 0, 0)
            }
        }
        RecompressTarget::Lz4 => {
            let enc = pad4(zfs_lz4_compress(raw));
            if enc.len() < raw.len() {
                let csz = enc.len() as u64;
                (enc, CompressionAlgo::Lz4 as u8, csz)
            } else {
                (raw.to_vec(), 0, 0)
            }
        }
    }
}

/// Recompress all non-raw `DRR_WRITE` and `DRR_SPILL` records in `input` to
/// `target`, keeping original uncompressed data if compression does not shrink
/// the block, and recomputing the running Fletcher-4 checksum at `DRR_END`.
pub fn recompress_stream(input: &[u8], target: RecompressTarget) -> Result<Vec<u8>, StreamError> {
    let mut records = parse_stream(input, false)?;
    let mut in_raw_stream = false;
    for rec in &mut records {
        match &mut rec.body {
            DrrBody::Begin(b) => {
                in_raw_stream = (b.versioninfo & DMU_BACKUP_FEATURE_RAW) != 0;
            }
            DrrBody::End(_) => {
                in_raw_stream = false;
            }
            DrrBody::Write(w) => {
                if in_raw_stream {
                    continue;
                }
                let raw = decompress_payload(w.compress, &rec.payload, w.logical_size as usize)?;
                let (encoded, algo, csz) = compress_for_target(&raw, target);
                rec.payload = encoded;
                w.compress = algo;
                w.compressed_size = csz;
            }
            DrrBody::Spill(sp) => {
                if in_raw_stream {
                    continue;
                }
                let raw = decompress_payload(sp.compress, &rec.payload, sp.length as usize)?;
                let (encoded, algo, csz) = compress_for_target(&raw, target);
                rec.payload = encoded;
                sp.compress = algo;
                sp.compressed_size = csz;
            }
            _ => {}
        }
    }
    encode_stream(&records)
}

/// Rewrite `DRR_WRITE_BYREF` records back into plain `DRR_WRITE` records using
/// earlier `(object, offset)` payloads seen in the stream, recomputing
/// `DRR_END` checksums.
pub fn redup_stream(input: &[u8]) -> Result<(Vec<u8>, usize), StreamError> {
    let records = parse_stream(input, false)?;
    let mut seen: BTreeMap<(u64, u64), (DrrWrite, Vec<u8>)> = BTreeMap::new();
    let mut out_recs = Vec::with_capacity(records.len());
    let mut rewritten = 0usize;

    for rec in records {
        match &rec.body {
            DrrBody::Write(w) => {
                seen.insert((w.object, w.offset), (*w, rec.payload.clone()));
                out_recs.push(rec);
            }
            DrrBody::WriteByref(wb) => {
                let Some((src_w, src_payload)) = seen.get(&(wb.refobject, wb.refoffset)) else {
                    return Err(StreamError::MissingByrefTarget {
                        object: wb.refobject,
                        offset: wb.refoffset,
                    });
                };
                let new_w = DrrWrite {
                    object: wb.object,
                    obj_type: src_w.obj_type,
                    pad: 0,
                    offset: wb.offset,
                    logical_size: wb.length,
                    toguid: wb.toguid,
                    checksum_type: wb.checksum_type,
                    flags: wb.flags,
                    compress: src_w.compress,
                    pad2: [0; 5],
                    compressed_size: src_w.compressed_size,
                    key_cksum: src_w.key_cksum,
                    key_prop: src_w.key_prop,
                    salt: src_w.salt,
                    iv: src_w.iv,
                    mac: src_w.mac,
                };
                out_recs.push(DrrRecord {
                    drr_type: DrrType::Write,
                    body: DrrBody::Write(new_w),
                    payload: src_payload.clone(),
                });
                rewritten += 1;
            }
            _ => out_recs.push(rec),
        }
    }

    Ok((encode_stream(&out_recs)?, rewritten))
}

/// Truncated 4-byte-word Fletcher-4 word 0 matching OpenZFS resume token
/// validation (`fletcher_4_incremental_native` ignoring tail `< 4` bytes).
#[must_use]
pub fn resume_token_checksum(compressed: &[u8]) -> u64 {
    let mut a = 0u64;
    let aligned_len = compressed.len() / 4 * 4;
    for chunk in compressed[..aligned_len].as_chunks::<4>().0 {
        a = a.wrapping_add(u64::from(u32::from_le_bytes(*chunk)));
    }
    a
}

/// Compute RFC 1950 Adler-32 checksum over `data`.
#[must_use]
pub fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for &b in data {
        s1 = (s1 + u32::from(b)) % MOD_ADLER;
        s2 = (s2 + s1) % MOD_ADLER;
    }
    (s2 << 16) | s1
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex(s: &str) -> Result<Vec<u8>, StreamError> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(StreamError::InvalidToken("invalid format".into()));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])
            .ok_or_else(|| StreamError::InvalidToken("invalid format".into()))?;
        let lo = hex_nibble(pair[1])
            .ok_or_else(|| StreamError::InvalidToken("invalid format".into()))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Wrap `raw` in a valid RFC 1950 zlib stream using stored DEFLATE blocks.
fn zlib_compress_stored(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 16);
    // CMF = 0x78 (deflate, 32K window), FLG = 0x01 (check bits: 0x7801 % 31 == 0).
    out.extend_from_slice(&[0x78, 0x01]);
    if raw.is_empty() {
        out.push(0x01); // BFINAL=1, BTYPE=00 (stored)
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0xffffu16.to_le_bytes());
    } else {
        let chunks: Vec<&[u8]> = raw.chunks(65_535).collect();
        for (idx, chunk) in chunks.iter().enumerate() {
            let bfinal = u8::from(idx + 1 == chunks.len());
            out.push(bfinal); // BTYPE = 00
            let len = chunk.len() as u16;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(chunk);
        }
    }
    out.extend_from_slice(&adler32(raw).to_be_bytes());
    out
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_pos: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_pos: 0,
        }
    }

    fn read_bits(&mut self, n: u8) -> Result<u32, StreamError> {
        let mut val = 0u32;
        for i in 0..n {
            if self.byte_pos >= self.data.len() {
                return Err(StreamError::InvalidToken("decompression failed".into()));
            }
            let bit = (self.data[self.byte_pos] >> self.bit_pos) & 1;
            val |= u32::from(bit) << i;
            self.bit_pos += 1;
            if self.bit_pos == 8 {
                self.bit_pos = 0;
                self.byte_pos += 1;
            }
        }
        Ok(val)
    }

    fn align_byte(&mut self) {
        if self.bit_pos != 0 {
            self.bit_pos = 0;
            self.byte_pos += 1;
        }
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], StreamError> {
        self.align_byte();
        let end = self
            .byte_pos
            .checked_add(n)
            .ok_or_else(|| StreamError::InvalidToken("decompression failed".into()))?;
        if end > self.data.len() {
            return Err(StreamError::InvalidToken("decompression failed".into()));
        }
        let s = &self.data[self.byte_pos..end];
        self.byte_pos = end;
        Ok(s)
    }
}

struct HuffmanTable {
    codes: BTreeMap<(u8, u32), u16>,
    max_len: u8,
}

impl HuffmanTable {
    fn build(lengths: &[u8]) -> Result<Self, StreamError> {
        let mut counts = [0u32; 16];
        let mut max_len = 0u8;
        for &l in lengths {
            if l > 15 {
                return Err(StreamError::InvalidToken("decompression failed".into()));
            }
            if l > 0 {
                counts[l as usize] += 1;
                if l > max_len {
                    max_len = l;
                }
            }
        }
        let mut next_code = [0u32; 16];
        let mut code = 0u32;
        for bits in 1..=15 {
            code = (code + counts[bits - 1]) << 1;
            next_code[bits] = code;
        }
        let mut codes = BTreeMap::new();
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let c = next_code[len as usize];
                next_code[len as usize] += 1;
                codes.insert((len, c), sym as u16);
            }
        }
        Ok(Self { codes, max_len })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, StreamError> {
        let mut code = 0u32;
        for len in 1..=self.max_len {
            code = (code << 1) | br.read_bits(1)?;
            if let Some(&sym) = self.codes.get(&(len, code)) {
                return Ok(sym);
            }
        }
        Err(StreamError::InvalidToken("decompression failed".into()))
    }
}

fn inflate_huffman(
    br: &mut BitReader<'_>,
    lit_tbl: &HuffmanTable,
    dist_tbl: &HuffmanTable,
    out: &mut Vec<u8>,
    max_out: usize,
) -> Result<(), StreamError> {
    const LEN_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    loop {
        let sym = lit_tbl.decode(br)?;
        if sym < 256 {
            if out.len() >= max_out {
                return Err(StreamError::InvalidToken("decompression failed".into()));
            }
            out.push(sym as u8);
        } else if sym == 256 {
            return Ok(());
        } else {
            let lidx = (sym - 257) as usize;
            if lidx >= LEN_BASE.len() {
                return Err(StreamError::InvalidToken("decompression failed".into()));
            }
            let length = LEN_BASE[lidx] as usize + br.read_bits(LEN_EXTRA[lidx])? as usize;
            let dsym = dist_tbl.decode(br)? as usize;
            if dsym >= DIST_BASE.len() {
                return Err(StreamError::InvalidToken("decompression failed".into()));
            }
            let dist = DIST_BASE[dsym] as usize + br.read_bits(DIST_EXTRA[dsym])? as usize;
            if dist == 0 || dist > out.len() || out.len().saturating_add(length) > max_out {
                return Err(StreamError::InvalidToken("decompression failed".into()));
            }
            for _ in 0..length {
                let b = out[out.len() - dist];
                out.push(b);
            }
        }
    }
}

/// Pure-Rust RFC 1950/1951 zlib decompressor (stored + fixed + dynamic
/// Huffman blocks + Adler-32 check), zero external dependencies.
fn zlib_decompress(data: &[u8], expected_len: usize) -> Result<Vec<u8>, StreamError> {
    if expected_len > MAX_TOKEN_NVLIST_SIZE || data.len() < 6 {
        return Err(StreamError::InvalidToken("decompression failed".into()));
    }
    let cmf = data[0];
    let flg = data[1];
    if (cmf & 0x0f) != 8 || (cmf >> 4) > 7 || (flg & 0x20) != 0 {
        return Err(StreamError::InvalidToken("decompression failed".into()));
    }
    if ((u16::from(cmf) << 8) | u16::from(flg)) % 31 != 0 {
        return Err(StreamError::InvalidToken("decompression failed".into()));
    }
    let body = &data[2..data.len() - 4];
    let want_adler = u32::from_be_bytes([
        data[data.len() - 4],
        data[data.len() - 3],
        data[data.len() - 2],
        data[data.len() - 1],
    ]);

    let mut br = BitReader::new(body);
    let mut out = Vec::with_capacity(expected_len);

    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                let lens = br.read_bytes(4)?;
                let len = u16::from_le_bytes([lens[0], lens[1]]);
                let nlen = u16::from_le_bytes([lens[2], lens[3]]);
                if len != !nlen || out.len().saturating_add(len as usize) > expected_len {
                    return Err(StreamError::InvalidToken("decompression failed".into()));
                }
                let raw = br.read_bytes(len as usize)?;
                out.extend_from_slice(raw);
            }
            1 => {
                let mut lit_lens = [0u8; 288];
                lit_lens[..144].fill(8);
                lit_lens[144..256].fill(9);
                lit_lens[256..280].fill(7);
                lit_lens[280..288].fill(8);
                let dist_lens = [5u8; 32];
                let lit_tbl = HuffmanTable::build(&lit_lens)?;
                let dist_tbl = HuffmanTable::build(&dist_lens)?;
                inflate_huffman(&mut br, &lit_tbl, &dist_tbl, &mut out, expected_len)?;
            }
            2 => {
                const CL_ORDER: [usize; 19] = [
                    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                ];
                let hlit = br.read_bits(5)? as usize + 257;
                let hdist = br.read_bits(5)? as usize + 1;
                let hclen = br.read_bits(4)? as usize + 4;
                if hlit > 286 || hdist > 30 {
                    return Err(StreamError::InvalidToken("decompression failed".into()));
                }
                let mut cl_lens = [0u8; 19];
                for &idx in &CL_ORDER[..hclen] {
                    cl_lens[idx] = br.read_bits(3)? as u8;
                }
                let cl_tbl = HuffmanTable::build(&cl_lens)?;
                let total = hlit + hdist;
                let mut lens = vec![0u8; total];
                let mut i = 0usize;
                while i < total {
                    let sym = cl_tbl.decode(&mut br)?;
                    match sym {
                        0..=15 => {
                            lens[i] = sym as u8;
                            i += 1;
                        }
                        16 => {
                            if i == 0 {
                                return Err(StreamError::InvalidToken(
                                    "decompression failed".into(),
                                ));
                            }
                            let repeat = br.read_bits(2)? as usize + 3;
                            if i + repeat > total {
                                return Err(StreamError::InvalidToken(
                                    "decompression failed".into(),
                                ));
                            }
                            let prev = lens[i - 1];
                            lens[i..i + repeat].fill(prev);
                            i += repeat;
                        }
                        17 => {
                            let repeat = br.read_bits(3)? as usize + 3;
                            if i + repeat > total {
                                return Err(StreamError::InvalidToken(
                                    "decompression failed".into(),
                                ));
                            }
                            i += repeat;
                        }
                        18 => {
                            let repeat = br.read_bits(7)? as usize + 11;
                            if i + repeat > total {
                                return Err(StreamError::InvalidToken(
                                    "decompression failed".into(),
                                ));
                            }
                            i += repeat;
                        }
                        _ => {
                            return Err(StreamError::InvalidToken("decompression failed".into()));
                        }
                    }
                }
                let lit_tbl = HuffmanTable::build(&lens[..hlit])?;
                let dist_tbl = HuffmanTable::build(&lens[hlit..])?;
                inflate_huffman(&mut br, &lit_tbl, &dist_tbl, &mut out, expected_len)?;
            }
            _ => return Err(StreamError::InvalidToken("decompression failed".into())),
        }
        if bfinal == 1 {
            break;
        }
    }

    if out.len() != expected_len || adler32(&out) != want_adler {
        return Err(StreamError::InvalidToken("decompression failed".into()));
    }
    Ok(out)
}

/// Encode an [`NvList`] into an OpenZFS `2.4.5`-compatible send resume token.
pub fn encode_resume_token(nvl: &NvList) -> Result<String, StreamError> {
    let raw = encode_xdr_nvlist(nvl);
    if raw.len() > MAX_TOKEN_NVLIST_SIZE {
        return Err(StreamError::InvalidToken("nvlist too large".into()));
    }
    let comp = zlib_compress_stored(&raw);
    let cksum = resume_token_checksum(&comp);
    Ok(format!(
        "{ZFS_SEND_RESUME_TOKEN_VERSION:x}-{cksum:x}-{:x}-{}",
        raw.len(),
        encode_hex(&comp)
    ))
}

/// Decode and validate an OpenZFS send resume token into its [`NvList`].
pub fn decode_resume_token(token: &str) -> Result<NvList, StreamError> {
    let parts: Vec<&str> = token.trim().split('-').collect();
    if parts.len() != 4 {
        return Err(StreamError::InvalidToken("invalid format".into()));
    }
    let version = u64::from_str_radix(parts[0], 16)
        .map_err(|_| StreamError::InvalidToken("invalid format".into()))?;
    if version != ZFS_SEND_RESUME_TOKEN_VERSION {
        return Err(StreamError::InvalidToken("unsupported version".into()));
    }
    let expected_cksum = u64::from_str_radix(parts[1], 16)
        .map_err(|_| StreamError::InvalidToken("invalid format".into()))?;
    let raw_len = usize::from_str_radix(parts[2], 16)
        .map_err(|_| StreamError::InvalidToken("invalid format".into()))?;
    if raw_len > MAX_TOKEN_NVLIST_SIZE {
        return Err(StreamError::InvalidToken("invalid format".into()));
    }
    let compressed = decode_hex(parts[3])?;
    let actual_cksum = resume_token_checksum(&compressed);
    if actual_cksum != expected_cksum {
        return Err(StreamError::InvalidToken("incorrect checksum".into()));
    }
    let raw = zlib_decompress(&compressed, raw_len)?;
    let (nvl, _) = decode_xdr_nvlist(&raw)
        .map_err(|_| StreamError::InvalidToken("nvlist_unpack failed".into()))?;
    Ok(nvl)
}

fn format_nvlist(nvl: &NvList, out: &mut dyn Write) {
    let _ = writeln!(out, "resume token contents:");
    for pair in &nvl.pairs {
        match &pair.value {
            NvValue::Uint64(v) => {
                let _ = writeln!(out, "\t{} = {v}", pair.name);
            }
            NvValue::String(s) => {
                let _ = writeln!(out, "\t{} = '{s}'", pair.name);
            }
            NvValue::Boolean => {
                let _ = writeln!(out, "\t{} = true", pair.name);
            }
            NvValue::BooleanValue(v) => {
                let _ = writeln!(out, "\t{} = {v}", pair.name);
            }
            other => {
                let _ = writeln!(out, "\t{} = {other:?}", pair.name);
            }
        }
    }
}

#[derive(Parser, Debug)]
#[command(name = "zstream", disable_help_subcommand = true)]
struct ZstreamCli {
    #[command(subcommand)]
    cmd: ZstreamCmd,
}

#[derive(Subcommand, Debug)]
enum ZstreamCmd {
    /// Dump the contents and summary of a ZFS send stream.
    Dump {
        /// Print per-record details.
        #[arg(short = 'v')]
        verbose: bool,
        /// Do not verify checksums.
        #[arg(short = 'C')]
        skip_checksum: bool,
        /// Print a hex preview of write payload data.
        #[arg(short = 'd')]
        dump_data: bool,
        /// Optional input stream path (reads stdin when omitted).
        file: Option<String>,
    },
    /// Decompress compressed WRITE/SPILL records in a ZFS send stream.
    Decompress {
        /// Print progress details to stderr.
        #[arg(short = 'v')]
        verbose: bool,
        /// Optional `OBJECT,OFFSET[,TYPE]` filters.
        filters: Vec<String>,
    },
    /// Recompress WRITE/SPILL records in a ZFS send stream.
    Recompress {
        /// Optional compression level.
        #[arg(short = 'l')]
        level: Option<u32>,
        /// Target compression type (`off`, `zle`, `lz4`).
        algo: String,
    },
    /// Decode and display an OpenZFS send resume token.
    Token {
        /// Resume token string.
        resume_token: String,
    },
    /// Rewrite `DRR_WRITE_BYREF` records back into `DRR_WRITE` records.
    Redup {
        /// Print reduplication stats to stderr.
        #[arg(short = 'v')]
        verbose: bool,
        /// Optional input stream path (reads stdin when omitted).
        file: Option<String>,
    },
}

#[derive(Parser, Debug)]
#[command(name = "zstreamdump")]
struct ZstreamDumpCli {
    #[arg(short = 'v')]
    verbose: bool,
    #[arg(short = 'C')]
    skip_checksum: bool,
    #[arg(short = 'd')]
    dump_data: bool,
    file: Option<String>,
}

fn read_input(path: Option<&str>, stdin: &[u8]) -> Result<Vec<u8>, String> {
    match path {
        Some(p) if p != "-" => {
            std::fs::read(Path::new(p)).map_err(|e| format!("cannot open '{p}': {e}"))
        }
        _ => Ok(stdin.to_vec()),
    }
}

/// Entry point for the `zstream` CLI applet.
pub fn run_zstream(
    args: &[String],
    stdin: &[u8],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> ExitCode {
    let argv = std::iter::once("zstream").chain(args.iter().map(String::as_str));
    let cli = match ZstreamCli::try_parse_from(argv) {
        Ok(c) => c,
        Err(e) if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) => {
            let _ = write!(out, "{e}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            let _ = write!(err, "{e}");
            return ExitCode::from(2);
        }
    };

    let res = match cli.cmd {
        ZstreamCmd::Dump {
            verbose,
            skip_checksum,
            dump_data,
            file,
        } => read_input(file.as_deref(), stdin)
            .and_then(|buf| {
                dump_stream(&buf, verbose, skip_checksum, dump_data, out).map_err(|e| e.to_string())
            })
            .map(|_| ()),
        ZstreamCmd::Decompress { verbose, filters } => {
            let parsed: Result<Vec<_>, _> =
                filters.iter().map(|s| DecompressFilter::parse(s)).collect();
            parsed
                .and_then(|f| decompress_stream(stdin, &f))
                .map_err(|e| e.to_string())
                .and_then(|bytes| {
                    if verbose {
                        let _ = writeln!(err, "decompressed {} bytes", bytes.len());
                    }
                    out.write_all(&bytes).map_err(|e| e.to_string())
                })
        }
        ZstreamCmd::Recompress { level, algo } => {
            let _ = level;
            RecompressTarget::parse(&algo)
                .and_then(|t| recompress_stream(stdin, t))
                .map_err(|e| e.to_string())
                .and_then(|bytes| out.write_all(&bytes).map_err(|e| e.to_string()))
        }
        ZstreamCmd::Token { resume_token } => decode_resume_token(&resume_token)
            .map(|nvl| format_nvlist(&nvl, out))
            .map_err(|e| e.to_string()),
        ZstreamCmd::Redup { verbose, file } => read_input(file.as_deref(), stdin).and_then(|buf| {
            let (bytes, rewritten) = redup_stream(&buf).map_err(|e| e.to_string())?;
            if verbose {
                let _ = writeln!(err, "reduplicated {rewritten} DRR_WRITE_BYREF records");
            }
            out.write_all(&bytes).map_err(|e| e.to_string())
        }),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            let _ = writeln!(err, "{msg}");
            ExitCode::FAILURE
        }
    }
}

/// Entry point for the `zstreamdump` CLI alias.
pub fn run_zstreamdump(
    args: &[String],
    stdin: &[u8],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> ExitCode {
    let argv = std::iter::once("zstreamdump").chain(args.iter().map(String::as_str));
    let cli = match ZstreamDumpCli::try_parse_from(argv) {
        Ok(c) => c,
        Err(e) if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) => {
            let _ = write!(out, "{e}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            let _ = write!(err, "{e}");
            return ExitCode::from(2);
        }
    };
    match read_input(cli.file.as_deref(), stdin).and_then(|buf| {
        dump_stream(&buf, cli.verbose, cli.skip_checksum, cli.dump_data, out)
            .map_err(|e| e.to_string())
    }) {
        Ok(_) => ExitCode::SUCCESS,
        Err(msg) => {
            let _ = writeln!(err, "{msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_drr_header_prefix_bounds_and_roundtrip() {
        let raw: [u8; 8] = kani::any();
        if let Ok(hdr) = parse_drr_header_prefix(&raw) {
            assert!((hdr.drr_type as u32) <= 10);
            assert!((hdr.payload_len as usize) <= MAX_DRR_PAYLOAD);
            assert!(hdr.payload_len.is_multiple_of(4));
            assert_eq!(DrrType::from_u32(hdr.drr_type as u32), Some(hdr.drr_type));
        }
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_zle_roundtrip_bounded() {
        let src: [u8; 2] = kani::any();
        let mut enc = [0u8; 4];
        let Some(enc_len) = zfs_zle_compress_into(&src, &mut enc) else {
            panic!("enc buffer of 4 bytes must fit 2-byte ZLE output");
        };
        let mut dec = [0u8; 2];
        assert!(moss_zfs::compress::zfs_zle_decompress(&enc[..enc_len], &mut dec).is_ok());
        assert_eq!(dec[0], src[0]);
        assert_eq!(dec[1], src[1]);
    }

    #[kani::proof]
    fn kani_resume_token_hex_and_adler32_safe() {
        let pair: [u8; 2] = kani::any();
        let ok0 = hex_nibble(pair[0]);
        let ok1 = hex_nibble(pair[1]);
        if let Some(n0) = ok0 {
            assert!(n0 < 16);
        }
        if let Some(n1) = ok1 {
            assert!(n1 < 16);
        }
        let sum = adler32(&pair);
        let s1 = sum & 0xffff;
        let s2 = sum >> 16;
        assert!(s1 < 65_521 && s2 < 65_521);
    }
}
