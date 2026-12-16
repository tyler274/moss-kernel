//! OpenZFS `dmu_replay_record_t` (`DRR_*`) send/receive stream ABI & validator.
//!
//! Implements fail-closed parsing and encoding of OpenZFS replication streams
//! (`DRR_BEGIN`, `DRR_OBJECT`, `DRR_FREEOBJECTS`, `DRR_WRITE`, `DRR_FREE`,
//! `DRR_END`) in pure `#![no_std]` safe Rust.

use alloc::string::String;
use alloc::vec::Vec;

/// OpenZFS `DMU_BACKUP_MAGIC` stored in `drr_begin.drr_magic`.
pub const DMU_BACKUP_MAGIC: u64 = 0x0000_0002_F5BA_CBAC;

/// Fixed size in bytes of a serialized `dmu_replay_record_t` header.
pub const DRR_RECORD_SIZE: usize = 312;

/// Maximum `drr_toname` buffer length inside `drr_begin`.
pub const DRR_TONAME_LEN: usize = 256;

/// Maximum single DRR payload accepted by the validator (16 MiB).
pub const MAX_DRR_PAYLOAD_LEN: usize = 16 * 1024 * 1024;

/// OpenZFS `drr_type_t` record discriminant.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrrType {
    /// Stream header (`DRR_BEGIN`).
    Begin = 0,
    /// Dnode object metadata (`DRR_OBJECT`).
    Object = 1,
    /// Free object range (`DRR_FREEOBJECTS`).
    FreeObjects = 2,
    /// Data block write (`DRR_WRITE`).
    Write = 3,
    /// Data block free (`DRR_FREE`).
    Free = 4,
    /// Stream trailer (`DRR_END`).
    End = 5,
}

impl DrrType {
    /// Parses a raw little-endian `u32` into a `DrrType`, failing closed on unknown types.
    pub const fn from_raw(raw: u32) -> Result<Self, DrrError> {
        match raw {
            0 => Ok(Self::Begin),
            1 => Ok(Self::Object),
            2 => Ok(Self::FreeObjects),
            3 => Ok(Self::Write),
            4 => Ok(Self::Free),
            5 => Ok(Self::End),
            _ => Err(DrrError::UnknownRecordType(raw)),
        }
    }
}

/// Errors returned while encoding or validating a ZFS send stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrrError {
    /// Input stream ended mid-record or mid-payload.
    Truncated,
    /// Record discriminant is not a supported `DRR_*` type.
    UnknownRecordType(u32),
    /// `DRR_BEGIN` magic does not match `DMU_BACKUP_MAGIC`.
    BadMagic(u64),
    /// Stream did not start with `DRR_BEGIN`.
    MissingBegin,
    /// Stream contained a duplicate `DRR_BEGIN`.
    DuplicateBegin,
    /// Stream contained records after `DRR_END`.
    TrailingAfterEnd,
    /// Stream ended without `DRR_END`.
    MissingEnd,
    /// `drr_toname` in `DRR_BEGIN` is empty, lacks NUL termination, or is not UTF-8.
    InvalidDatasetName,
    /// Record payload length exceeds `MAX_DRR_PAYLOAD_LEN` or arithmetic bounds.
    PayloadTooLarge(usize),
    /// Record `toguid` does not match `DRR_BEGIN`'s `toguid`.
    GuidMismatch,
    /// Invalid `DRR_WRITE` offset/size.
    InvalidWriteRange,
}

/// Summary produced by validating a complete `DRR_*` send stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrrStreamSummary {
    /// Destination dataset/snapshot name from `DRR_BEGIN.drr_toname`.
    pub toname: String,
    /// Destination snapshot GUID from `DRR_BEGIN.drr_toguid`.
    pub toguid: u64,
    /// Incremental source GUID (`0` for full send).
    pub fromguid: u64,
    /// Number of `DRR_BEGIN` records seen (always `1` on valid streams).
    pub begin_records: u64,
    /// Number of `DRR_OBJECT` records seen.
    pub object_records: u64,
    /// Number of `DRR_FREEOBJECTS` records seen.
    pub freeobjects_records: u64,
    /// Number of `DRR_WRITE` records seen.
    pub write_records: u64,
    /// Number of `DRR_FREE` records seen.
    pub free_records: u64,
    /// Number of `DRR_END` records seen (always `1` on valid streams).
    pub end_records: u64,
    /// Total logical bytes across all `DRR_WRITE` records.
    pub total_write_bytes: u64,
    /// Total stream bytes consumed.
    pub total_stream_bytes: usize,
}

#[inline]
const fn round_up_8(n: usize) -> Option<usize> {
    match n.checked_add(7) {
        Some(v) => Some(v & !7),
        None => None,
    }
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let slice = buf.get(off..end)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let slice = buf.get(off..end)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

/// Validates a complete OpenZFS send stream (`DRR_BEGIN` .. `DRR_END`).
pub fn validate_drr_stream(stream: &[u8]) -> Result<DrrStreamSummary, DrrError> {
    let mut off = 0usize;
    let mut seen_begin = false;
    let mut seen_end = false;
    let mut summary = DrrStreamSummary {
        toname: String::new(),
        toguid: 0,
        fromguid: 0,
        begin_records: 0,
        object_records: 0,
        freeobjects_records: 0,
        write_records: 0,
        free_records: 0,
        end_records: 0,
        total_write_bytes: 0,
        total_stream_bytes: 0,
    };

    while off < stream.len() {
        if seen_end {
            return Err(DrrError::TrailingAfterEnd);
        }
        let rec_end = off
            .checked_add(DRR_RECORD_SIZE)
            .ok_or(DrrError::Truncated)?;
        let rec = stream.get(off..rec_end).ok_or(DrrError::Truncated)?;

        let raw_type = read_u32_le(rec, 0).ok_or(DrrError::Truncated)?;
        let payload_len = read_u32_le(rec, 4).ok_or(DrrError::Truncated)? as usize;
        let drr_type = DrrType::from_raw(raw_type)?;
        if payload_len > MAX_DRR_PAYLOAD_LEN {
            return Err(DrrError::PayloadTooLarge(payload_len));
        }

        let body = &rec[8..];
        match drr_type {
            DrrType::Begin => {
                if seen_begin {
                    return Err(DrrError::DuplicateBegin);
                }
                let magic = read_u64_le(body, 0).ok_or(DrrError::Truncated)?;
                if magic != DMU_BACKUP_MAGIC {
                    return Err(DrrError::BadMagic(magic));
                }
                let toguid = read_u64_le(body, 32).ok_or(DrrError::Truncated)?;
                let fromguid = read_u64_le(body, 40).ok_or(DrrError::Truncated)?;
                let toname_raw = body
                    .get(48..48 + DRR_TONAME_LEN)
                    .ok_or(DrrError::Truncated)?;
                let nul_pos = toname_raw
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or(DrrError::InvalidDatasetName)?;
                if nul_pos == 0 {
                    return Err(DrrError::InvalidDatasetName);
                }
                let name = core::str::from_utf8(&toname_raw[..nul_pos])
                    .map_err(|_| DrrError::InvalidDatasetName)?;
                summary.toname = String::from(name);
                summary.toguid = toguid;
                summary.fromguid = fromguid;
                summary.begin_records += 1;
                seen_begin = true;
            }
            DrrType::Object => {
                if !seen_begin {
                    return Err(DrrError::MissingBegin);
                }
                let toguid = read_u64_le(body, 32).ok_or(DrrError::Truncated)?;
                if toguid != summary.toguid {
                    return Err(DrrError::GuidMismatch);
                }
                summary.object_records += 1;
            }
            DrrType::FreeObjects => {
                if !seen_begin {
                    return Err(DrrError::MissingBegin);
                }
                let toguid = read_u64_le(body, 16).ok_or(DrrError::Truncated)?;
                if toguid != summary.toguid {
                    return Err(DrrError::GuidMismatch);
                }
                summary.freeobjects_records += 1;
            }
            DrrType::Write => {
                if !seen_begin {
                    return Err(DrrError::MissingBegin);
                }
                let logical_size = read_u64_le(body, 24).ok_or(DrrError::Truncated)?;
                let toguid = read_u64_le(body, 32).ok_or(DrrError::Truncated)?;
                if toguid != summary.toguid {
                    return Err(DrrError::GuidMismatch);
                }
                if logical_size == 0 || (payload_len as u64) < logical_size {
                    return Err(DrrError::InvalidWriteRange);
                }
                summary.write_records += 1;
                summary.total_write_bytes = summary.total_write_bytes.saturating_add(logical_size);
            }
            DrrType::Free => {
                if !seen_begin {
                    return Err(DrrError::MissingBegin);
                }
                let toguid = read_u64_le(body, 24).ok_or(DrrError::Truncated)?;
                if toguid != summary.toguid {
                    return Err(DrrError::GuidMismatch);
                }
                summary.free_records += 1;
            }
            DrrType::End => {
                if !seen_begin {
                    return Err(DrrError::MissingBegin);
                }
                let toguid = read_u64_le(body, 32).ok_or(DrrError::Truncated)?;
                if toguid != summary.toguid {
                    return Err(DrrError::GuidMismatch);
                }
                summary.end_records += 1;
                seen_end = true;
            }
        }

        let padded_payload =
            round_up_8(payload_len).ok_or(DrrError::PayloadTooLarge(payload_len))?;
        let next_off = rec_end
            .checked_add(padded_payload)
            .ok_or(DrrError::Truncated)?;
        if next_off > stream.len() {
            return Err(DrrError::Truncated);
        }
        off = next_off;
    }

    if !seen_begin {
        return Err(DrrError::MissingBegin);
    }
    if !seen_end {
        return Err(DrrError::MissingEnd);
    }
    summary.total_stream_bytes = off;
    Ok(summary)
}

/// Deterministic `DRR_*` stream encoder for `zfs send` dry-run / stream synthesis.
#[derive(Clone, Debug)]
pub struct DrrStreamEncoder {
    toguid: u64,
    buf: Vec<u8>,
}

impl DrrStreamEncoder {
    /// Starts a new stream with a `DRR_BEGIN` record.
    pub fn begin(
        toname: &str,
        toguid: u64,
        fromguid: u64,
        creation_time: u64,
    ) -> Result<Self, DrrError> {
        let name_bytes = toname.as_bytes();
        if name_bytes.is_empty() || name_bytes.len() >= DRR_TONAME_LEN || name_bytes.contains(&0) {
            return Err(DrrError::InvalidDatasetName);
        }
        let mut rec = [0u8; DRR_RECORD_SIZE];
        rec[0..4].copy_from_slice(&(DrrType::Begin as u32).to_le_bytes());
        // drr_begin starts at rec[8..]
        rec[8..16].copy_from_slice(&DMU_BACKUP_MAGIC.to_le_bytes());
        rec[24..32].copy_from_slice(&creation_time.to_le_bytes());
        rec[40..48].copy_from_slice(&toguid.to_le_bytes());
        rec[48..56].copy_from_slice(&fromguid.to_le_bytes());
        rec[56..56 + name_bytes.len()].copy_from_slice(name_bytes);

        let mut buf = Vec::new();
        buf.extend_from_slice(&rec);
        Ok(Self { toguid, buf })
    }

    /// Appends a `DRR_OBJECT` record.
    pub fn push_object(
        &mut self,
        object: u64,
        dnode_type: u32,
        blksz: u32,
        bonus: &[u8],
    ) -> Result<(), DrrError> {
        if bonus.len() > MAX_DRR_PAYLOAD_LEN {
            return Err(DrrError::PayloadTooLarge(bonus.len()));
        }
        let mut rec = [0u8; DRR_RECORD_SIZE];
        rec[0..4].copy_from_slice(&(DrrType::Object as u32).to_le_bytes());
        rec[4..8].copy_from_slice(&(bonus.len() as u32).to_le_bytes());
        rec[8..16].copy_from_slice(&object.to_le_bytes());
        rec[16..20].copy_from_slice(&dnode_type.to_le_bytes());
        rec[24..28].copy_from_slice(&blksz.to_le_bytes());
        rec[28..32].copy_from_slice(&(bonus.len() as u32).to_le_bytes());
        rec[40..48].copy_from_slice(&self.toguid.to_le_bytes());
        self.buf.extend_from_slice(&rec);
        self.push_padded_payload(bonus);
        Ok(())
    }

    /// Appends a `DRR_WRITE` record with its payload.
    pub fn push_write(&mut self, object: u64, offset: u64, data: &[u8]) -> Result<(), DrrError> {
        if data.is_empty() {
            return Err(DrrError::InvalidWriteRange);
        }
        if data.len() > MAX_DRR_PAYLOAD_LEN {
            return Err(DrrError::PayloadTooLarge(data.len()));
        }
        let mut rec = [0u8; DRR_RECORD_SIZE];
        rec[0..4].copy_from_slice(&(DrrType::Write as u32).to_le_bytes());
        rec[4..8].copy_from_slice(&(data.len() as u32).to_le_bytes());
        rec[8..16].copy_from_slice(&object.to_le_bytes());
        rec[24..32].copy_from_slice(&offset.to_le_bytes());
        rec[32..40].copy_from_slice(&(data.len() as u64).to_le_bytes());
        rec[40..48].copy_from_slice(&self.toguid.to_le_bytes());
        self.buf.extend_from_slice(&rec);
        self.push_padded_payload(data);
        Ok(())
    }

    /// Appends a `DRR_FREE` record.
    pub fn push_free(&mut self, object: u64, offset: u64, length: u64) {
        let mut rec = [0u8; DRR_RECORD_SIZE];
        rec[0..4].copy_from_slice(&(DrrType::Free as u32).to_le_bytes());
        rec[8..16].copy_from_slice(&object.to_le_bytes());
        rec[16..24].copy_from_slice(&offset.to_le_bytes());
        rec[24..32].copy_from_slice(&length.to_le_bytes());
        rec[32..40].copy_from_slice(&self.toguid.to_le_bytes());
        self.buf.extend_from_slice(&rec);
    }

    /// Appends `DRR_END` and returns the finalized stream bytes.
    pub fn finish(mut self) -> Vec<u8> {
        let mut rec = [0u8; DRR_RECORD_SIZE];
        rec[0..4].copy_from_slice(&(DrrType::End as u32).to_le_bytes());
        rec[40..48].copy_from_slice(&self.toguid.to_le_bytes());
        self.buf.extend_from_slice(&rec);
        self.buf
    }

    fn push_padded_payload(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
        let rem = data.len() & 7;
        if rem != 0 {
            let pad = 8 - rem;
            self.buf.extend_from_slice(&[0u8; 8][..pad]);
        }
    }
}
