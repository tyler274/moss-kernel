//! OpenZFS ZFS Intent Log (`zil_header_t`, `zil_chain_t`, `lr_t` log records)
//! encoder, verifier, and crash-recovery chain scanner.
//!
//! Matches OpenZFS 2.4.x `include/sys/zil.h` and `module/zfs/zil.c`.
//! Pure `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::BlockDevice;
use crate::blkptr::{BLKPTR_SIZE, Blkptr, DMU_OT_INTENT_LOG};
use crate::checksum::{
    ChecksumAlgorithm, Endianness, ZEC_MAGIC, ZIO_ECK_SIZE, ZioCksum, ZioEck,
    compute_block_checksum,
};
use crate::error::ZfsError;

/// Exact byte offset of `os_zil_header` inside `objset_phys_t` (`512` bytes, right after `os_meta_dnode`).
pub const OBJSET_ZIL_HEADER_OFFSET: usize = 512;
/// Exact on-disk size of `zil_header_t` (`192` bytes: `512..704`).
pub const ZIL_HEADER_SIZE: usize = 192;
/// Exact on-disk size of `zil_chain_t` (`8 + 128 + 8 + 40 = 184` bytes).
pub const ZIL_CHAIN_SIZE: usize = 184;
/// Minimum size of any `lr_t` ZIL log record (`32` bytes).
pub const ZIL_LR_HEADER_SIZE: usize = 32;

/// `ZIL_REPLAY_NEEDED` flag in `zh_flags`.
pub const ZIL_REPLAY_NEEDED: u64 = 0x1;
/// `ZIL_CLAIM_LR_SEQ_VALID` flag in `zh_flags`.
pub const ZIL_CLAIM_LR_SEQ_VALID: u64 = 0x2;

/// OpenZFS ZIL transaction types (`include/sys/zil.h`).
pub const TX_CREATE: u64 = 1;
pub const TX_MKDIR: u64 = 2;
pub const TX_MKXATTR: u64 = 3;
pub const TX_SYMLINK: u64 = 4;
pub const TX_REMOVE: u64 = 5;
pub const TX_RMDIR: u64 = 6;
pub const TX_LINK: u64 = 7;
pub const TX_RENAME: u64 = 8;
pub const TX_WRITE: u64 = 9;
pub const TX_TRUNCATE: u64 = 10;
pub const TX_SETATTR: u64 = 11;
pub const TX_COMMIT: u64 = 23;

/// Decoded on-disk `zil_header_t` embedded at offset `512..704` of `objset_phys_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZilHeader {
    pub zh_claim_txg: u64,
    pub zh_replay_seq: u64,
    pub zh_log: Blkptr,
    pub zh_claim_blk_seq: u64,
    pub zh_flags: u64,
    pub zh_claim_lr_seq: u64,
    pub zh_pad: [u64; 3],
}

impl ZilHeader {
    /// Create a clean (empty, synced) `ZilHeader`.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            zh_claim_txg: 0,
            zh_replay_seq: 0,
            zh_log: Blkptr::zero(),
            zh_claim_blk_seq: 0,
            zh_flags: 0,
            zh_claim_lr_seq: 0,
            zh_pad: [0; 3],
        }
    }

    /// Parse `zil_header_t` from a 192-byte slice (e.g. `&objset_bytes[512..704]`).
    pub fn parse(bytes: &[u8], endian: Endianness) -> Result<Self, ZfsError> {
        if bytes.len() < ZIL_HEADER_SIZE {
            return Err(ZfsError::InvalidZil("zil_header_t shorter than 192 bytes"));
        }
        let u64_at = |off: usize| -> u64 {
            endian.read_u64([
                bytes[off],
                bytes[off + 1],
                bytes[off + 2],
                bytes[off + 3],
                bytes[off + 4],
                bytes[off + 5],
                bytes[off + 6],
                bytes[off + 7],
            ])
        };
        let mut bp_raw = [0u8; BLKPTR_SIZE];
        bp_raw.copy_from_slice(&bytes[16..16 + BLKPTR_SIZE]);
        Ok(Self {
            zh_claim_txg: u64_at(0),
            zh_replay_seq: u64_at(8),
            zh_log: Blkptr::from_bytes(&bp_raw, endian),
            zh_claim_blk_seq: u64_at(144),
            zh_flags: u64_at(152),
            zh_claim_lr_seq: u64_at(160),
            zh_pad: [u64_at(168), u64_at(176), u64_at(184)],
        })
    }

    /// Serialize `zil_header_t` into a 192-byte array.
    #[must_use]
    pub fn to_bytes(&self, endian: Endianness) -> [u8; ZIL_HEADER_SIZE] {
        let mut out = [0u8; ZIL_HEADER_SIZE];
        out[0..8].copy_from_slice(&endian.write_u64(self.zh_claim_txg));
        out[8..16].copy_from_slice(&endian.write_u64(self.zh_replay_seq));
        out[16..16 + BLKPTR_SIZE].copy_from_slice(&self.zh_log.to_bytes(endian));
        out[144..152].copy_from_slice(&endian.write_u64(self.zh_claim_blk_seq));
        out[152..160].copy_from_slice(&endian.write_u64(self.zh_flags));
        out[160..168].copy_from_slice(&endian.write_u64(self.zh_claim_lr_seq));
        out[168..176].copy_from_slice(&endian.write_u64(self.zh_pad[0]));
        out[176..184].copy_from_slice(&endian.write_u64(self.zh_pad[1]));
        out[184..192].copy_from_slice(&endian.write_u64(self.zh_pad[2]));
        out
    }

    /// Returns `true` if `zh_log` points to an allocated ZIL chain block.
    #[must_use]
    pub const fn has_active_log(&self) -> bool {
        !self.zh_log.is_hole()
    }

    /// The replay checkpoint includes the record at the checkpoint itself.
    pub(crate) const fn needs_replay(&self, seq: u64) -> bool {
        seq > self.zh_replay_seq
    }
}

/// Common 32-byte OpenZFS `lr_t` ZIL log record header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZilRecordHeader {
    pub lrc_txtype: u64,
    pub lrc_reclen: u64,
    pub lrc_txg: u64,
    pub lrc_seq: u64,
}

impl ZilRecordHeader {
    /// Zero-allocation, loop-free header parser shared by ZIL replay and Kani proofs.
    ///
    /// Enforces `lrc_reclen >= 32`, 8-byte alignment, and `lrc_reclen <= buf.len()`.
    pub fn parse_bounded(buf: &[u8], endian: Endianness) -> Result<Self, ZfsError> {
        if buf.len() < ZIL_LR_HEADER_SIZE {
            return Err(ZfsError::InvalidZil("ZIL record shorter than 32 bytes"));
        }
        let u64_at = |off: usize| -> u64 {
            endian.read_u64([
                buf[off],
                buf[off + 1],
                buf[off + 2],
                buf[off + 3],
                buf[off + 4],
                buf[off + 5],
                buf[off + 6],
                buf[off + 7],
            ])
        };
        let lrc_txtype = u64_at(0);
        let lrc_reclen = u64_at(8);
        let lrc_txg = u64_at(16);
        let lrc_seq = u64_at(24);

        if lrc_reclen < ZIL_LR_HEADER_SIZE as u64 {
            return Err(ZfsError::InvalidZil("ZIL lrc_reclen < 32"));
        }
        if !lrc_reclen.is_multiple_of(8) {
            return Err(ZfsError::InvalidZil("ZIL lrc_reclen not 8-byte aligned"));
        }
        if lrc_reclen > buf.len() as u64 {
            return Err(ZfsError::InvalidZil(
                "ZIL lrc_reclen exceeds remaining block bytes",
            ));
        }
        Ok(Self {
            lrc_txtype,
            lrc_reclen,
            lrc_txg,
            lrc_seq,
        })
    }

    #[must_use]
    pub fn to_bytes(&self, endian: Endianness) -> [u8; ZIL_LR_HEADER_SIZE] {
        let mut out = [0u8; ZIL_LR_HEADER_SIZE];
        out[0..8].copy_from_slice(&endian.write_u64(self.lrc_txtype));
        out[8..16].copy_from_slice(&endian.write_u64(self.lrc_reclen));
        out[16..24].copy_from_slice(&endian.write_u64(self.lrc_txg));
        out[24..32].copy_from_slice(&endian.write_u64(self.lrc_seq));
        out
    }
}

/// High-level ZIL intent log operation encoded in an OpenZFS `lr_t` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZilIntent {
    CreateFile {
        parent_ino: u64,
        ino: u64,
        mode: u64,
        uid: u64,
        gid: u64,
        name: String,
    },
    Mkdir {
        parent_ino: u64,
        ino: u64,
        mode: u64,
        uid: u64,
        gid: u64,
        name: String,
    },
    Write {
        ino: u64,
        offset: u64,
        data: Vec<u8>,
    },
    Remove {
        parent_ino: u64,
        name: String,
    },
    Rmdir {
        parent_ino: u64,
        name: String,
    },
    Rename {
        src_dir: u64,
        dst_dir: u64,
        src_name: String,
        dst_name: String,
    },
    Commit,
}

/// A sequenced ZIL log record (`lr_t` header + decoded payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZilRecord {
    pub txg: u64,
    pub seq: u64,
    pub intent: ZilIntent,
}

#[inline]
const fn align8(n: usize) -> Option<usize> {
    match n.checked_add(7) {
        Some(v) => Some(v & !7),
        None => None,
    }
}

impl ZilRecord {
    /// Encode this `ZilRecord` into an 8-byte-aligned OpenZFS `lr_t` wire byte buffer.
    pub fn encode(&self, endian: Endianness) -> Result<Vec<u8>, ZfsError> {
        let mut body = Vec::new();
        let txtype = match &self.intent {
            ZilIntent::CreateFile {
                parent_ino,
                ino,
                mode,
                uid,
                gid,
                name,
            } => {
                for v in [*parent_ino, *ino, *mode, *uid, *gid, self.txg, 0, 0, 0] {
                    body.extend_from_slice(&endian.write_u64(v));
                }
                body.extend_from_slice(name.as_bytes());
                body.push(0);
                TX_CREATE
            }
            ZilIntent::Mkdir {
                parent_ino,
                ino,
                mode,
                uid,
                gid,
                name,
            } => {
                for v in [*parent_ino, *ino, *mode, *uid, *gid, self.txg, 0, 0, 0] {
                    body.extend_from_slice(&endian.write_u64(v));
                }
                body.extend_from_slice(name.as_bytes());
                body.push(0);
                TX_MKDIR
            }
            ZilIntent::Write { ino, offset, data } => {
                for v in [*ino, *offset, data.len() as u64, 0] {
                    body.extend_from_slice(&endian.write_u64(v));
                }
                body.extend_from_slice(&[0u8; BLKPTR_SIZE]);
                body.extend_from_slice(data);
                TX_WRITE
            }
            ZilIntent::Remove { parent_ino, name } => {
                body.extend_from_slice(&endian.write_u64(*parent_ino));
                body.extend_from_slice(name.as_bytes());
                body.push(0);
                TX_REMOVE
            }
            ZilIntent::Rmdir { parent_ino, name } => {
                body.extend_from_slice(&endian.write_u64(*parent_ino));
                body.extend_from_slice(name.as_bytes());
                body.push(0);
                TX_RMDIR
            }
            ZilIntent::Rename {
                src_dir,
                dst_dir,
                src_name,
                dst_name,
            } => {
                body.extend_from_slice(&endian.write_u64(*src_dir));
                body.extend_from_slice(&endian.write_u64(*dst_dir));
                body.extend_from_slice(src_name.as_bytes());
                body.push(0);
                body.extend_from_slice(dst_name.as_bytes());
                body.push(0);
                TX_RENAME
            }
            ZilIntent::Commit => TX_COMMIT,
        };

        let raw_len = ZIL_LR_HEADER_SIZE + body.len();
        let reclen = align8(raw_len).ok_or(ZfsError::InvalidZil("record length overflow"))?;
        let hdr = ZilRecordHeader {
            lrc_txtype: txtype,
            lrc_reclen: reclen as u64,
            lrc_txg: self.txg,
            lrc_seq: self.seq,
        };
        let mut out = Vec::with_capacity(reclen);
        out.extend_from_slice(&hdr.to_bytes(endian));
        out.extend_from_slice(&body);
        out.resize(reclen, 0);
        Ok(out)
    }

    /// Decode one `ZilRecord` from `buf`, returning `(record, bytes_consumed)`.
    pub fn decode(buf: &[u8], endian: Endianness) -> Result<(Self, usize), ZfsError> {
        let hdr = ZilRecordHeader::parse_bounded(buf, endian)?;
        let reclen = hdr.lrc_reclen as usize;
        let body = &buf[ZIL_LR_HEADER_SIZE..reclen];
        let u64_at = |off: usize| -> Result<u64, ZfsError> {
            if off + 8 > body.len() {
                return Err(ZfsError::InvalidZil("truncated ZIL record payload"));
            }
            Ok(endian.read_u64([
                body[off],
                body[off + 1],
                body[off + 2],
                body[off + 3],
                body[off + 4],
                body[off + 5],
                body[off + 6],
                body[off + 7],
            ]))
        };
        let cstr_at = |off: usize| -> Result<(String, usize), ZfsError> {
            if off >= body.len() {
                return Err(ZfsError::InvalidZil("missing ZIL record name"));
            }
            let slice = &body[off..];
            let nul = slice
                .iter()
                .position(|&b| b == 0)
                .ok_or(ZfsError::InvalidZil("unterminated ZIL record name"))?;
            let s = core::str::from_utf8(&slice[..nul]).map_err(|_| ZfsError::InvalidUtf8)?;
            Ok((String::from(s), off + nul + 1))
        };

        let intent = match hdr.lrc_txtype {
            TX_CREATE | TX_MKDIR => {
                let parent_ino = u64_at(0)?;
                let ino = u64_at(8)?;
                let mode = u64_at(16)?;
                let uid = u64_at(24)?;
                let gid = u64_at(32)?;
                let (name, _) = cstr_at(72)?;
                if hdr.lrc_txtype == TX_CREATE {
                    ZilIntent::CreateFile {
                        parent_ino,
                        ino,
                        mode,
                        uid,
                        gid,
                        name,
                    }
                } else {
                    ZilIntent::Mkdir {
                        parent_ino,
                        ino,
                        mode,
                        uid,
                        gid,
                        name,
                    }
                }
            }
            TX_WRITE => {
                let ino = u64_at(0)?;
                let offset = u64_at(8)?;
                let data_len = u64_at(16)? as usize;
                let data_start = 32 + BLKPTR_SIZE;
                let data_end = data_start
                    .checked_add(data_len)
                    .ok_or(ZfsError::InvalidZil("lr_write data overflow"))?;
                if data_end > body.len() {
                    return Err(ZfsError::InvalidZil("lr_write data truncated"));
                }
                ZilIntent::Write {
                    ino,
                    offset,
                    data: body[data_start..data_end].to_vec(),
                }
            }
            TX_REMOVE => {
                let parent_ino = u64_at(0)?;
                let (name, _) = cstr_at(8)?;
                ZilIntent::Remove { parent_ino, name }
            }
            TX_RMDIR => {
                let parent_ino = u64_at(0)?;
                let (name, _) = cstr_at(8)?;
                ZilIntent::Rmdir { parent_ino, name }
            }
            TX_RENAME => {
                let src_dir = u64_at(0)?;
                let dst_dir = u64_at(8)?;
                let (src_name, next) = cstr_at(16)?;
                let (dst_name, _) = cstr_at(next)?;
                ZilIntent::Rename {
                    src_dir,
                    dst_dir,
                    src_name,
                    dst_name,
                }
            }
            TX_COMMIT => ZilIntent::Commit,
            _ => return Err(ZfsError::InvalidZil("unsupported ZIL lrc_txtype")),
        };

        Ok((
            Self {
                txg: hdr.lrc_txg,
                seq: hdr.lrc_seq,
                intent,
            },
            reclen,
        ))
    }
}

/// Format a ZIL log block (`zil_chain_t` header + encoded `ZilRecord`s) stamped with
/// OpenZFS `ZIO_CHECKSUM_ZILOG2` SHA-256 embedded checksum (`zc_eck`).
pub fn format_zil_block(
    records: &[ZilRecord],
    next_blk: Blkptr,
    block_size: usize,
    bp_verifier: ZioCksum,
    endian: Endianness,
) -> Result<Vec<u8>, ZfsError> {
    if block_size < ZIL_CHAIN_SIZE || !block_size.is_multiple_of(512) {
        return Err(ZfsError::InvalidZil("invalid ZIL block size"));
    }
    let mut blk = vec![0u8; block_size];
    let mut pos = ZIL_CHAIN_SIZE;
    for rec in records {
        let enc = rec.encode(endian)?;
        if pos + enc.len() > block_size {
            return Err(ZfsError::InvalidZil("ZIL records exceed block size"));
        }
        blk[pos..pos + enc.len()].copy_from_slice(&enc);
        pos += enc.len();
    }

    blk[8..8 + BLKPTR_SIZE].copy_from_slice(&next_blk.to_bytes(endian));
    blk[136..144].copy_from_slice(&endian.write_u64(pos as u64));
    let init_eck = ZioEck {
        magic: ZEC_MAGIC,
        cksum: bp_verifier,
    };
    blk[144..144 + ZIO_ECK_SIZE].copy_from_slice(&init_eck.to_bytes(endian));

    let hash = compute_block_checksum(ChecksumAlgorithm::Sha256, endian, &blk[..pos], None)?;
    let final_eck = ZioEck {
        magic: ZEC_MAGIC,
        cksum: hash,
    };
    blk[144..144 + ZIO_ECK_SIZE].copy_from_slice(&final_eck.to_bytes(endian));
    Ok(blk)
}

/// Verify a `ZIO_CHECKSUM_ZILOG2` ZIL block and decode its `zc_next_blk` and `ZilRecord`s.
pub fn parse_and_verify_zil_block(
    blk: &[u8],
    bp_verifier: ZioCksum,
    endian: Endianness,
) -> Result<(Blkptr, Vec<ZilRecord>), ZfsError> {
    if blk.len() < ZIL_CHAIN_SIZE {
        return Err(ZfsError::InvalidZil("ZIL block shorter than zil_chain_t"));
    }
    let (stored_eck, det_endian) = ZioEck::parse_auto(&blk[144..144 + ZIO_ECK_SIZE])?;
    if det_endian != endian {
        return Err(ZfsError::BadEckMagic(stored_eck.magic));
    }

    let nused = endian.read_u64(
        blk[136..144]
            .try_into()
            .map_err(|_| ZfsError::InvalidZil("zc_nused slice"))?,
    ) as usize;
    if nused < ZIL_CHAIN_SIZE || nused > blk.len() || !nused.is_multiple_of(8) {
        return Err(ZfsError::InvalidZil("invalid zil_chain_t zc_nused"));
    }

    let mut check_buf = blk[..nused].to_vec();
    let ver_eck = ZioEck {
        magic: ZEC_MAGIC,
        cksum: bp_verifier,
    };
    check_buf[144..144 + ZIO_ECK_SIZE].copy_from_slice(&ver_eck.to_bytes(endian));
    let actual = compute_block_checksum(ChecksumAlgorithm::Sha256, endian, &check_buf, None)?;
    if actual != stored_eck.cksum {
        return Err(ZfsError::ChecksumMismatch {
            expected: stored_eck.cksum.words,
            actual: actual.words,
        });
    }

    let mut next_raw = [0u8; BLKPTR_SIZE];
    next_raw.copy_from_slice(&blk[8..8 + BLKPTR_SIZE]);
    let next_blk = Blkptr::from_bytes(&next_raw, endian);

    let mut records = Vec::new();
    let mut pos = ZIL_CHAIN_SIZE;
    while pos < nused {
        let (rec, consumed) = ZilRecord::decode(&blk[pos..nused], endian)?;
        records.push(rec);
        pos += consumed;
    }
    Ok((next_blk, records))
}

/// Scan and verify an on-disk ZIL chain starting at `header.zh_log`, returning all
/// committed records (in sequence order) with `seq > header.zh_replay_seq`.
pub fn scan_zil_chain<D: BlockDevice>(
    dev: &D,
    header: &ZilHeader,
    max_blocks: usize,
) -> Result<Vec<ZilRecord>, ZfsError> {
    if !header.has_active_log() {
        return Ok(Vec::new());
    }
    let mut cur_bp = header.zh_log;
    let mut all_records = Vec::new();
    let mut visited = 0usize;

    while !cur_bp.is_hole() && visited < max_blocks {
        if cur_bp.object_type() != DMU_OT_INTENT_LOG {
            break;
        }
        let psize = cur_bp.psize() as usize;
        if psize < ZIL_CHAIN_SIZE {
            break;
        }
        let dva = cur_bp.dva[0];
        if !dva.is_valid() {
            break;
        }
        let Some(phys) = dva.physical_offset() else {
            break;
        };
        let mut raw = vec![0u8; psize];
        if dev.read_at(phys, &mut raw).is_err() {
            break;
        }
        let Ok((next_bp, recs)) =
            parse_and_verify_zil_block(&raw, cur_bp.cksum, cur_bp.byte_order())
        else {
            break;
        };
        for r in recs {
            if header.needs_replay(r.seq) {
                all_records.push(r);
            }
        }
        cur_bp = next_bp;
        visited += 1;
    }

    Ok(all_records)
}
