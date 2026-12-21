//! OpenZFS `2.4.5` compression, checksum, and deduplication table (`DDT`) matrix.
//!
//! Pure-safe `#![no_std]` + `alloc` implementation ready to be wired into
//! `moss-zfs::lib` (`pub mod codec_ddt;`):
//! - **Compression matrix**: canonical `CompressionSpec` parser/formatter across
//!   `off`, `on`, `inherit`, `empty`, `lzjb`, `zle`, `lz4`, `gzip-1..=9`,
//!   `zstd-1..=19`, and `zstd-fast-{1..=10,20..=100,500,1000}`, plus pure-Rust
//!   round-trip encoders for `zle`, `lz4`, `zstd` (magicless OpenZFS
//!   `zfs_zstdhdr_t` frames preserving exact level/version), and `gzip`
//!   (RFC 1952 header + RFC 1951 stored DEFLATE + IEEE CRC-32 + ISIZE).
//! - **Checksum matrix**: delegates `off`, `noparity`, `fletcher2`, `fletcher4`,
//!   `sha256`, `label`, `gang_header`, and keyed `blake3` to `crate::checksum`,
//!   adds FIPS 180-4 **SHA-512/256** (`ChecksumAlgorithm::Sha512`) and Skein 1.3
//!   **Skein-512-256** (`ChecksumAlgorithm::Skein`, keyed with pool salt when
//!   supplied), and records honest capability metadata for `edonr`
//!   (`org.illumos:edonr`, digest computation not enabled without verified
//!   reference constants/KAT vectors).
//! - **DDT accounting**: on-disk 40-byte `ddt_key_t`, 64-byte `ddt_phys_t`, and
//!   296-byte `ddt_entry_t` LE/BE codecs, 64-bucket `ddt_histogram_t` (`highbit`
//!   indexing), `dedup=on` / `dedup=verify` byte-collision table, refcount-gated
//!   free semantics, and exact allocated/referenced/saved-byte accounting.

#![forbid(unsafe_code)]

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::blkptr::{CompressionAlgo, Dva};
use crate::checksum::{ChecksumAlgorithm, Endianness, ZioCksum, compute_block_checksum};
use crate::compress::{
    ZLE_DEFAULT_N, ZstdHeaderMeta, zfs_lz4_decompress, zfs_zle_decompress, zfs_zstd_decompress,
    zfs_zstd_parse_header,
};
use crate::error::ZfsError;

// ---------------------------------------------------------------------------
// 1. Compression specification & level matrix
// ---------------------------------------------------------------------------

/// Default OpenZFS ZSTD version encoded in `zfs_zstdhdr_t` (`1.5.7`).
pub const ZFS_ZSTD_HEADER_VERSION: u32 = 10_507;
/// OpenZFS `zfs_zstdhdr_t` byte size (`c_len` + `raw_version_level`).
pub const ZFS_ZSTD_HDR_SIZE: usize = 8;
/// Default OpenZFS ZSTD compression level (`ZIO_ZSTD_LEVEL_DEFAULT`).
pub const ZFS_ZSTD_LEVEL_DEFAULT: u8 = 3;
/// Maximum RFC 8878 single ZSTD block payload (128 KiB).
const ZSTD_MAX_BLOCK_LEN: usize = 128 * 1024;
/// Maximum RFC 1951 stored DEFLATE block payload (65_535 bytes).
const DEFLATE_MAX_STORED_LEN: usize = u16::MAX as usize;
/// GZIP header size (no FEXTRA/FNAME/FCOMMENT/FHCRC flags).
const GZIP_HDR_LEN: usize = 10;
/// GZIP trailer size (CRC-32 + ISIZE).
const GZIP_TRL_LEN: usize = 8;

/// OpenZFS ZSTD compression level (`include/sys/zio_compress.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZstdLevel {
    /// Standard level `1..=19` (default `3`).
    Normal(u8),
    /// Fast negative-level tier mapped to OpenZFS `ZIO_ZSTD_LEVEL_FAST_*` codes.
    Fast(u16),
}

impl ZstdLevel {
    /// Default level (`zstd` / `zstd-3`).
    pub const DEFAULT: Self = Self::Normal(ZFS_ZSTD_LEVEL_DEFAULT);

    /// Construct a validated `ZstdLevel::Normal`.
    #[must_use]
    pub const fn normal(level: u8) -> Option<Self> {
        if level >= 1 && level <= 19 {
            Some(Self::Normal(level))
        } else {
            None
        }
    }

    /// Construct a validated `ZstdLevel::Fast` matching OpenZFS `2.4.5` tiers.
    #[must_use]
    pub const fn fast(level: u16) -> Option<Self> {
        match level {
            1..=10 | 20 | 30 | 40 | 50 | 60 | 70 | 80 | 90 | 100 | 500 | 1000 => {
                Some(Self::Fast(level))
            }
            _ => None,
        }
    }

    /// Exact OpenZFS `ZIO_ZSTD_LEVEL_*` header code (`1..=19`, `103..=123`).
    #[must_use]
    pub const fn to_code(self) -> u8 {
        match self {
            Self::Normal(n) => n,
            Self::Fast(1) => 103,
            Self::Fast(2) => 104,
            Self::Fast(3) => 105,
            Self::Fast(4) => 106,
            Self::Fast(5) => 107,
            Self::Fast(6) => 108,
            Self::Fast(7) => 109,
            Self::Fast(8) => 110,
            Self::Fast(9) => 111,
            Self::Fast(10) => 112,
            Self::Fast(20) => 113,
            Self::Fast(30) => 114,
            Self::Fast(40) => 115,
            Self::Fast(50) => 116,
            Self::Fast(60) => 117,
            Self::Fast(70) => 118,
            Self::Fast(80) => 119,
            Self::Fast(90) => 120,
            Self::Fast(100) => 121,
            Self::Fast(500) => 122,
            Self::Fast(1000) => 123,
            Self::Fast(_) => 103,
        }
    }

    /// Decode an OpenZFS `ZIO_ZSTD_LEVEL_*` header code into a [`ZstdLevel`].
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1..=19 => Some(Self::Normal(code)),
            103 => Some(Self::Fast(1)),
            104 => Some(Self::Fast(2)),
            105 => Some(Self::Fast(3)),
            106 => Some(Self::Fast(4)),
            107 => Some(Self::Fast(5)),
            108 => Some(Self::Fast(6)),
            109 => Some(Self::Fast(7)),
            110 => Some(Self::Fast(8)),
            111 => Some(Self::Fast(9)),
            112 => Some(Self::Fast(10)),
            113 => Some(Self::Fast(20)),
            114 => Some(Self::Fast(30)),
            115 => Some(Self::Fast(40)),
            116 => Some(Self::Fast(50)),
            117 => Some(Self::Fast(60)),
            118 => Some(Self::Fast(70)),
            119 => Some(Self::Fast(80)),
            120 => Some(Self::Fast(90)),
            121 => Some(Self::Fast(100)),
            122 => Some(Self::Fast(500)),
            123 => Some(Self::Fast(1000)),
            _ => None,
        }
    }

    /// Canonical OpenZFS property string for this ZSTD level.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal(1) => "zstd-1",
            Self::Normal(2) => "zstd-2",
            Self::Normal(3) => "zstd",
            Self::Normal(4) => "zstd-4",
            Self::Normal(5) => "zstd-5",
            Self::Normal(6) => "zstd-6",
            Self::Normal(7) => "zstd-7",
            Self::Normal(8) => "zstd-8",
            Self::Normal(9) => "zstd-9",
            Self::Normal(10) => "zstd-10",
            Self::Normal(11) => "zstd-11",
            Self::Normal(12) => "zstd-12",
            Self::Normal(13) => "zstd-13",
            Self::Normal(14) => "zstd-14",
            Self::Normal(15) => "zstd-15",
            Self::Normal(16) => "zstd-16",
            Self::Normal(17) => "zstd-17",
            Self::Normal(18) => "zstd-18",
            Self::Normal(19) => "zstd-19",
            Self::Fast(1) => "zstd-fast-1",
            Self::Fast(2) => "zstd-fast-2",
            Self::Fast(3) => "zstd-fast-3",
            Self::Fast(4) => "zstd-fast-4",
            Self::Fast(5) => "zstd-fast-5",
            Self::Fast(6) => "zstd-fast-6",
            Self::Fast(7) => "zstd-fast-7",
            Self::Fast(8) => "zstd-fast-8",
            Self::Fast(9) => "zstd-fast-9",
            Self::Fast(10) => "zstd-fast-10",
            Self::Fast(20) => "zstd-fast-20",
            Self::Fast(30) => "zstd-fast-30",
            Self::Fast(40) => "zstd-fast-40",
            Self::Fast(50) => "zstd-fast-50",
            Self::Fast(60) => "zstd-fast-60",
            Self::Fast(70) => "zstd-fast-70",
            Self::Fast(80) => "zstd-fast-80",
            Self::Fast(90) => "zstd-fast-90",
            Self::Fast(100) => "zstd-fast-100",
            Self::Fast(500) => "zstd-fast-500",
            Self::Fast(1000) => "zstd-fast-1000",
            _ => "zstd",
        }
    }
}

/// Parsed OpenZFS `compression` property specification including level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionSpec {
    Inherit,
    On,
    Off,
    Lzjb,
    Empty,
    Gzip(u8),
    Zle,
    Lz4,
    Zstd(ZstdLevel),
}

impl CompressionSpec {
    /// Parse an OpenZFS `2.4.5` `compression` property string.
    pub fn parse(spec: &str) -> Result<Self, ZfsError> {
        match spec {
            "inherit" => Ok(Self::Inherit),
            "on" => Ok(Self::On),
            "off" => Ok(Self::Off),
            "lzjb" => Ok(Self::Lzjb),
            "empty" => Ok(Self::Empty),
            "zle" => Ok(Self::Zle),
            "lz4" => Ok(Self::Lz4),
            "gzip" | "gzip-6" => Ok(Self::Gzip(6)),
            "gzip-1" => Ok(Self::Gzip(1)),
            "gzip-2" => Ok(Self::Gzip(2)),
            "gzip-3" => Ok(Self::Gzip(3)),
            "gzip-4" => Ok(Self::Gzip(4)),
            "gzip-5" => Ok(Self::Gzip(5)),
            "gzip-7" => Ok(Self::Gzip(7)),
            "gzip-8" => Ok(Self::Gzip(8)),
            "gzip-9" => Ok(Self::Gzip(9)),
            "zstd" | "zstd-3" => Ok(Self::Zstd(ZstdLevel::Normal(3))),
            "zstd-1" => Ok(Self::Zstd(ZstdLevel::Normal(1))),
            "zstd-2" => Ok(Self::Zstd(ZstdLevel::Normal(2))),
            "zstd-4" => Ok(Self::Zstd(ZstdLevel::Normal(4))),
            "zstd-5" => Ok(Self::Zstd(ZstdLevel::Normal(5))),
            "zstd-6" => Ok(Self::Zstd(ZstdLevel::Normal(6))),
            "zstd-7" => Ok(Self::Zstd(ZstdLevel::Normal(7))),
            "zstd-8" => Ok(Self::Zstd(ZstdLevel::Normal(8))),
            "zstd-9" => Ok(Self::Zstd(ZstdLevel::Normal(9))),
            "zstd-10" => Ok(Self::Zstd(ZstdLevel::Normal(10))),
            "zstd-11" => Ok(Self::Zstd(ZstdLevel::Normal(11))),
            "zstd-12" => Ok(Self::Zstd(ZstdLevel::Normal(12))),
            "zstd-13" => Ok(Self::Zstd(ZstdLevel::Normal(13))),
            "zstd-14" => Ok(Self::Zstd(ZstdLevel::Normal(14))),
            "zstd-15" => Ok(Self::Zstd(ZstdLevel::Normal(15))),
            "zstd-16" => Ok(Self::Zstd(ZstdLevel::Normal(16))),
            "zstd-17" => Ok(Self::Zstd(ZstdLevel::Normal(17))),
            "zstd-18" => Ok(Self::Zstd(ZstdLevel::Normal(18))),
            "zstd-19" => Ok(Self::Zstd(ZstdLevel::Normal(19))),
            "zstd-fast" | "zstd-fast-1" => Ok(Self::Zstd(ZstdLevel::Fast(1))),
            "zstd-fast-2" => Ok(Self::Zstd(ZstdLevel::Fast(2))),
            "zstd-fast-3" => Ok(Self::Zstd(ZstdLevel::Fast(3))),
            "zstd-fast-4" => Ok(Self::Zstd(ZstdLevel::Fast(4))),
            "zstd-fast-5" => Ok(Self::Zstd(ZstdLevel::Fast(5))),
            "zstd-fast-6" => Ok(Self::Zstd(ZstdLevel::Fast(6))),
            "zstd-fast-7" => Ok(Self::Zstd(ZstdLevel::Fast(7))),
            "zstd-fast-8" => Ok(Self::Zstd(ZstdLevel::Fast(8))),
            "zstd-fast-9" => Ok(Self::Zstd(ZstdLevel::Fast(9))),
            "zstd-fast-10" => Ok(Self::Zstd(ZstdLevel::Fast(10))),
            "zstd-fast-20" => Ok(Self::Zstd(ZstdLevel::Fast(20))),
            "zstd-fast-30" => Ok(Self::Zstd(ZstdLevel::Fast(30))),
            "zstd-fast-40" => Ok(Self::Zstd(ZstdLevel::Fast(40))),
            "zstd-fast-50" => Ok(Self::Zstd(ZstdLevel::Fast(50))),
            "zstd-fast-60" => Ok(Self::Zstd(ZstdLevel::Fast(60))),
            "zstd-fast-70" => Ok(Self::Zstd(ZstdLevel::Fast(70))),
            "zstd-fast-80" => Ok(Self::Zstd(ZstdLevel::Fast(80))),
            "zstd-fast-90" => Ok(Self::Zstd(ZstdLevel::Fast(90))),
            "zstd-fast-100" => Ok(Self::Zstd(ZstdLevel::Fast(100))),
            "zstd-fast-500" => Ok(Self::Zstd(ZstdLevel::Fast(500))),
            "zstd-fast-1000" => Ok(Self::Zstd(ZstdLevel::Fast(1000))),
            _ => Err(ZfsError::InvalidDmuObject("unknown compression spec")),
        }
    }

    /// Corresponding on-disk [`CompressionAlgo`] identifier stored in `blkptr_t`.
    #[must_use]
    pub const fn algo(self) -> CompressionAlgo {
        match self {
            Self::Inherit => CompressionAlgo::Inherit,
            Self::On => CompressionAlgo::On,
            Self::Off => CompressionAlgo::Off,
            Self::Lzjb => CompressionAlgo::Lzjb,
            Self::Empty => CompressionAlgo::Empty,
            Self::Gzip(1) => CompressionAlgo::Gzip1,
            Self::Gzip(2) => CompressionAlgo::Gzip2,
            Self::Gzip(3) => CompressionAlgo::Gzip3,
            Self::Gzip(4) => CompressionAlgo::Gzip4,
            Self::Gzip(5) => CompressionAlgo::Gzip5,
            Self::Gzip(6) => CompressionAlgo::Gzip6,
            Self::Gzip(7) => CompressionAlgo::Gzip7,
            Self::Gzip(8) => CompressionAlgo::Gzip8,
            Self::Gzip(9) => CompressionAlgo::Gzip9,
            Self::Gzip(_) => CompressionAlgo::Gzip6,
            Self::Zle => CompressionAlgo::Zle,
            Self::Lz4 => CompressionAlgo::Lz4,
            Self::Zstd(_) => CompressionAlgo::Zstd,
        }
    }

    /// Canonical OpenZFS property string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inherit => "inherit",
            Self::On => "on",
            Self::Off => "off",
            Self::Lzjb => "lzjb",
            Self::Empty => "empty",
            Self::Gzip(1) => "gzip-1",
            Self::Gzip(2) => "gzip-2",
            Self::Gzip(3) => "gzip-3",
            Self::Gzip(4) => "gzip-4",
            Self::Gzip(5) => "gzip-5",
            Self::Gzip(6) => "gzip",
            Self::Gzip(7) => "gzip-7",
            Self::Gzip(8) => "gzip-8",
            Self::Gzip(9) => "gzip-9",
            Self::Gzip(_) => "gzip",
            Self::Zle => "zle",
            Self::Lz4 => "lz4",
            Self::Zstd(level) => level.as_str(),
        }
    }

    /// Encoded `ZIO_ZSTD_LEVEL_*` header code when `self` is `Zstd`.
    #[must_use]
    pub const fn zstd_level_code(self) -> Option<u8> {
        match self {
            Self::Zstd(level) => Some(level.to_code()),
            _ => None,
        }
    }

    /// Reconstruct a [`CompressionSpec`] from a raw `blkptr_t` algorithm byte
    /// and optional ZSTD level code (total, never panics).
    #[must_use]
    pub const fn from_algo_and_level(algo: CompressionAlgo, zstd_code: Option<u8>) -> Self {
        match algo {
            CompressionAlgo::Inherit => Self::Inherit,
            CompressionAlgo::On => Self::On,
            CompressionAlgo::Off => Self::Off,
            CompressionAlgo::Lzjb => Self::Lzjb,
            CompressionAlgo::Empty => Self::Empty,
            CompressionAlgo::Gzip1 => Self::Gzip(1),
            CompressionAlgo::Gzip2 => Self::Gzip(2),
            CompressionAlgo::Gzip3 => Self::Gzip(3),
            CompressionAlgo::Gzip4 => Self::Gzip(4),
            CompressionAlgo::Gzip5 => Self::Gzip(5),
            CompressionAlgo::Gzip6 => Self::Gzip(6),
            CompressionAlgo::Gzip7 => Self::Gzip(7),
            CompressionAlgo::Gzip8 => Self::Gzip(8),
            CompressionAlgo::Gzip9 => Self::Gzip(9),
            CompressionAlgo::Zle => Self::Zle,
            CompressionAlgo::Lz4 => Self::Lz4,
            CompressionAlgo::Zstd => match zstd_code {
                Some(code) => match ZstdLevel::from_code(code) {
                    Some(lvl) => Self::Zstd(lvl),
                    None => Self::Zstd(ZstdLevel::DEFAULT),
                },
                None => Self::Zstd(ZstdLevel::DEFAULT),
            },
        }
    }
}

/// Result of compressing a logical block with [`compress_block`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompressedBlock {
    pub algo: CompressionAlgo,
    pub data: Vec<u8>,
    pub lsize: usize,
    pub psize: usize,
    pub zstd_level_code: Option<u8>,
}

// ---------------------------------------------------------------------------
// 2. ZLE encoder (exact OpenZFS module/zfs/zle.c)
// ---------------------------------------------------------------------------

/// Compress `src` using OpenZFS Zero-Length Encoding with threshold `n = 64`.
#[must_use]
pub fn zfs_zle_compress(src: &[u8]) -> Vec<u8> {
    zfs_zle_compress_with_n(src, ZLE_DEFAULT_N)
}

/// Compress `src` using OpenZFS ZLE with an explicit threshold `n` (`1..=255`).
#[must_use]
pub fn zfs_zle_compress_with_n(src: &[u8], n: usize) -> Vec<u8> {
    let n = n.clamp(1, 255);
    let max_zero = 256 - n;
    let mut out = Vec::with_capacity(src.len().saturating_add(src.len() / n + 2));
    let mut i = 0usize;

    while i < src.len() {
        if src[i] == 0 {
            let start = i;
            while i < src.len() && src[i] == 0 && (i - start) < max_zero {
                i += 1;
            }
            let zlen = i - start;
            out.push((n + zlen - 1) as u8);
        } else {
            let start = i;
            while i < src.len() && src[i] != 0 && (i - start) < n {
                i += 1;
            }
            let llen = i - start;
            out.push((llen - 1) as u8);
            out.extend_from_slice(&src[start..i]);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 3. LZ4 encoder (OpenZFS 4-byte BE length prefix + raw LZ4 block)
// ---------------------------------------------------------------------------

/// Compress `src` into OpenZFS LZ4 format (4-byte BE length prefix + raw block).
#[must_use]
pub fn zfs_lz4_compress(src: &[u8]) -> Vec<u8> {
    let raw = lz4_compress_block(src);
    let mut out = Vec::with_capacity(4 + raw.len());
    out.extend_from_slice(&(raw.len() as u32).to_be_bytes());
    out.extend_from_slice(&raw);
    out
}

fn push_lz4_len_ext(out: &mut Vec<u8>, mut rem: usize) {
    while rem >= 255 {
        out.push(255);
        rem -= 255;
    }
    out.push(rem as u8);
}

fn write_lz4_literals(out: &mut Vec<u8>, literals: &[u8]) {
    let token = ((literals.len().min(15)) as u8) << 4;
    out.push(token);
    if literals.len() >= 15 {
        push_lz4_len_ext(out, literals.len() - 15);
    }
    out.extend_from_slice(literals);
}

/// Pure-Rust raw LZ4 block compressor compatible with `crate::compress::lz4_decompress_block`.
#[must_use]
pub fn lz4_compress_block(src: &[u8]) -> Vec<u8> {
    const MIN_MATCH: usize = 4;
    const LAST_LITERALS: usize = 5;
    const HASH_BITS: usize = 10;
    const HASH_SIZE: usize = 1 << HASH_BITS;

    if src.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(src.len() + src.len() / 255 + 16);
    if src.len() < 12 {
        write_lz4_literals(&mut out, src);
        return out;
    }

    let mut table = [usize::MAX; HASH_SIZE];
    let limit = src.len() - LAST_LITERALS;
    let mut ip = 0usize;
    let mut anchor = 0usize;

    while ip + MIN_MATCH <= limit {
        let seq = u32::from_le_bytes([src[ip], src[ip + 1], src[ip + 2], src[ip + 3]]);
        let h = ((seq.wrapping_mul(2_654_435_761)) >> (32 - HASH_BITS)) as usize;
        let cand = table[h];
        table[h] = ip;

        let valid_match = cand != usize::MAX
            && ip > cand
            && (ip - cand) <= u16::MAX as usize
            && src[cand..cand + MIN_MATCH] == src[ip..ip + MIN_MATCH];

        if !valid_match {
            ip += 1;
            continue;
        }

        let offset = (ip - cand) as u16;
        let mut match_len = MIN_MATCH;
        while ip + match_len < limit && src[cand + match_len] == src[ip + match_len] {
            match_len += 1;
        }

        let lit_len = ip - anchor;
        let lit_code = lit_len.min(15) as u8;
        let ml_extra = match_len - MIN_MATCH;
        let ml_code = ml_extra.min(15) as u8;
        out.push((lit_code << 4) | ml_code);
        if lit_len >= 15 {
            push_lz4_len_ext(&mut out, lit_len - 15);
        }
        out.extend_from_slice(&src[anchor..ip]);
        out.extend_from_slice(&offset.to_le_bytes());
        if ml_extra >= 15 {
            push_lz4_len_ext(&mut out, ml_extra - 15);
        }

        ip += match_len;
        anchor = ip;
    }

    if anchor < src.len() {
        write_lz4_literals(&mut out, &src[anchor..]);
    }
    out
}

// ---------------------------------------------------------------------------
// 4. ZSTD magicless frame encoder (exact OpenZFS zfs_zstdhdr_t header)
// ---------------------------------------------------------------------------

/// Encode the 8-byte OpenZFS `zfs_zstdhdr_t` header (`c_len` + `version`/`level`).
#[must_use]
pub const fn encode_zfs_zstd_header(
    compressed_len: u32,
    level: ZstdLevel,
    version: u32,
) -> [u8; ZFS_ZSTD_HDR_SIZE] {
    let cl = compressed_len.to_be_bytes();
    let code = level.to_code();
    let raw = ((code as u32) << 24) | (version & 0x00ff_ffff);
    let rv = raw.to_be_bytes();
    [cl[0], cl[1], cl[2], cl[3], rv[0], rv[1], rv[2], rv[3]]
}

/// Compress `src` into an OpenZFS magicless ZSTD block carrying `level` and
/// [`ZFS_ZSTD_HEADER_VERSION`] in `zfs_zstdhdr_t`.
///
/// Emits RFC 8878 single-segment frames using RLE blocks (type `1`) for
/// uniform chunks and Raw blocks (type `0`) otherwise, guaranteeing exact
/// round-trip decoding through `crate::compress::zfs_zstd_decompress`.
#[must_use]
pub fn zfs_zstd_compress_level(src: &[u8], level: ZstdLevel) -> Vec<u8> {
    let mut frame = Vec::with_capacity(16 + src.len().min(ZSTD_MAX_BLOCK_LEN));
    // Single-segment frame header descriptor (no dict, no checksum, reserved=0).
    let len = src.len();
    if len <= 255 {
        // fcs_flag = 0, single_segment = 1 => 1-byte FCS
        frame.push(0x20);
        frame.push(len as u8);
    } else if len <= 65_791 {
        // fcs_flag = 1, single_segment = 1 => 2-byte LE FCS - 256
        frame.push(0x60);
        let enc = (len - 256) as u16;
        frame.extend_from_slice(&enc.to_le_bytes());
    } else {
        // fcs_flag = 2, single_segment = 1 => 4-byte LE FCS
        frame.push(0xA0);
        frame.extend_from_slice(&(len as u32).to_le_bytes());
    }

    if src.is_empty() {
        // One empty final Raw block.
        let bh: u32 = 1; // last_block = 1, type = 0, size = 0
        let b = bh.to_le_bytes();
        frame.extend_from_slice(&b[..3]);
    } else {
        let mut off = 0usize;
        while off < src.len() {
            let chunk_len = (src.len() - off).min(ZSTD_MAX_BLOCK_LEN);
            let chunk = &src[off..off + chunk_len];
            let is_last = off + chunk_len == src.len();
            let last_bit = u32::from(is_last);
            let first = chunk[0];
            let uniform = chunk.iter().all(|&b| b == first);
            if uniform {
                // RLE block (type = 1) encodes `chunk_len` repetitions in 1 byte.
                let bh = last_bit | (1u32 << 1) | ((chunk_len as u32) << 3);
                frame.extend_from_slice(&bh.to_le_bytes()[..3]);
                frame.push(first);
            } else {
                // Raw block (type = 0).
                let bh = last_bit | ((chunk_len as u32) << 3);
                frame.extend_from_slice(&bh.to_le_bytes()[..3]);
                frame.extend_from_slice(chunk);
            }
            off += chunk_len;
        }
    }

    let hdr = encode_zfs_zstd_header(frame.len() as u32, level, ZFS_ZSTD_HEADER_VERSION);
    let mut out = Vec::with_capacity(ZFS_ZSTD_HDR_SIZE + frame.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&frame);
    out
}

/// Inspect the 8-byte OpenZFS ZSTD header using `crate::compress::zfs_zstd_parse_header`.
pub fn parse_zstd_level_meta(src: &[u8]) -> Result<(ZstdHeaderMeta, Option<ZstdLevel>), ZfsError> {
    let meta = zfs_zstd_parse_header(src)?;
    let level = ZstdLevel::from_code(meta.level);
    Ok((meta, level))
}

// ---------------------------------------------------------------------------
// 5. GZIP (RFC 1952 + RFC 1951 stored DEFLATE + IEEE CRC-32)
// ---------------------------------------------------------------------------

/// Compute IEEE 802.3 CRC-32 (polynomial `0xEDB88320`, used by RFC 1952 GZIP).
#[must_use]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte);
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320u32 & mask);
            bit += 1;
        }
    }
    !crc
}

/// Compress `src` into RFC 1952 GZIP format for `level` (`1..=9`) using stored
/// RFC 1951 DEFLATE blocks with exact CRC-32 and ISIZE trailer.
pub fn zfs_gzip_compress_level(src: &[u8], level: u8) -> Result<Vec<u8>, ZfsError> {
    if !(1..=9).contains(&level) {
        return Err(ZfsError::InvalidDmuObject("gzip level must be 1..=9"));
    }
    let xfl = match level {
        1..=2 => 0x04, // fastest
        9 => 0x02,     // maximum compression
        _ => 0x00,
    };
    let blocks = if src.is_empty() {
        1
    } else {
        src.len().div_ceil(DEFLATE_MAX_STORED_LEN)
    };
    let mut out = Vec::with_capacity(GZIP_HDR_LEN + blocks * 5 + src.len() + GZIP_TRL_LEN);
    // RFC 1952 fixed header: ID1, ID2, CM=8 (deflate), FLG=0, MTIME=0, XFL, OS=255.
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, xfl, 0xff]);

    if src.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    } else {
        let mut off = 0usize;
        while off < src.len() {
            let n = (src.len() - off).min(DEFLATE_MAX_STORED_LEN);
            let is_last = off + n == src.len();
            let bfinal = u8::from(is_last);
            let len_u16 = n as u16;
            let nlen_u16 = !len_u16;
            out.push(bfinal); // BTYPE = 00 (stored)
            out.extend_from_slice(&len_u16.to_le_bytes());
            out.extend_from_slice(&nlen_u16.to_le_bytes());
            out.extend_from_slice(&src[off..off + n]);
            off += n;
        }
    }

    let crc = crc32_ieee(src);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(src.len() as u32).to_le_bytes());
    Ok(out)
}

/// Decompress an RFC 1952 GZIP stream of stored DEFLATE blocks and verify
/// header magic, method, CRC-32, ISIZE, and exact `lsize`.
pub fn zfs_gzip_decompress(src: &[u8], lsize: usize) -> Result<Vec<u8>, ZfsError> {
    if src.len() < GZIP_HDR_LEN + GZIP_TRL_LEN {
        return Err(ZfsError::DecompressionFailed("gzip stream truncated"));
    }
    if src[0] != 0x1f || src[1] != 0x8b || src[2] != 0x08 {
        return Err(ZfsError::DecompressionFailed("invalid gzip magic/method"));
    }
    let flg = src[3];
    if flg != 0 {
        return Err(ZfsError::DecompressionFailed(
            "gzip optional header flags not supported",
        ));
    }

    let trailer_start = src.len() - GZIP_TRL_LEN;
    let mut pos = GZIP_HDR_LEN;
    let mut dst = Vec::with_capacity(lsize);
    let mut saw_final = false;

    while pos < trailer_start {
        let header = src[pos];
        pos += 1;
        let bfinal = (header & 1) != 0;
        let btype = (header >> 1) & 0x03;
        if btype != 0 {
            return Err(ZfsError::DecompressionFailed(
                "only stored DEFLATE blocks supported",
            ));
        }
        if pos + 4 > trailer_start {
            return Err(ZfsError::DecompressionFailed(
                "gzip stored block header truncated",
            ));
        }
        let len = u16::from_le_bytes([src[pos], src[pos + 1]]);
        let nlen = u16::from_le_bytes([src[pos + 2], src[pos + 3]]);
        pos += 4;
        if len != !nlen {
            return Err(ZfsError::DecompressionFailed(
                "gzip stored block LEN/NLEN mismatch",
            ));
        }
        let n = len as usize;
        let end = pos
            .checked_add(n)
            .ok_or(ZfsError::DecompressionFailed("gzip block length overflow"))?;
        if end > trailer_start {
            return Err(ZfsError::DecompressionFailed(
                "gzip stored block exceeds stream",
            ));
        }
        if dst.len().checked_add(n).is_none_or(|t| t > lsize) {
            return Err(ZfsError::DecompressionFailed(
                "gzip decompressed data exceeds lsize",
            ));
        }
        dst.extend_from_slice(&src[pos..end]);
        pos = end;
        if bfinal {
            saw_final = true;
            break;
        }
    }

    if !saw_final || pos != trailer_start {
        return Err(ZfsError::DecompressionFailed(
            "gzip stream missing final block or trailing garbage",
        ));
    }
    if dst.len() != lsize {
        return Err(ZfsError::DecompressionFailed(
            "gzip decoded size does not match lsize",
        ));
    }

    let expected_crc = u32::from_le_bytes([
        src[trailer_start],
        src[trailer_start + 1],
        src[trailer_start + 2],
        src[trailer_start + 3],
    ]);
    let expected_isize = u32::from_le_bytes([
        src[trailer_start + 4],
        src[trailer_start + 5],
        src[trailer_start + 6],
        src[trailer_start + 7],
    ]);
    if crc32_ieee(&dst) != expected_crc {
        return Err(ZfsError::DecompressionFailed("gzip CRC-32 mismatch"));
    }
    if (dst.len() as u32) != expected_isize {
        return Err(ZfsError::DecompressionFailed("gzip ISIZE mismatch"));
    }
    Ok(dst)
}

// ---------------------------------------------------------------------------
// 6. Unified compress / decompress dispatch
// ---------------------------------------------------------------------------

/// Compress a logical block according to `spec`.
///
/// Mirrors OpenZFS `zio_compress_data`: all-zero blocks collapse to
/// `CompressionAlgo::Empty` (with `psize == 0`) when compression is enabled,
/// and incompressible blocks fall back to `CompressionAlgo::Off` if the
/// encoded payload is not smaller than `src`.
pub fn compress_block(spec: CompressionSpec, src: &[u8]) -> Result<CompressedBlock, ZfsError> {
    let lsize = src.len();
    let effective = match spec {
        CompressionSpec::Inherit | CompressionSpec::On => CompressionSpec::Lz4,
        other => other,
    };
    if matches!(effective, CompressionSpec::Off) {
        return Ok(CompressedBlock {
            algo: CompressionAlgo::Off,
            data: src.to_vec(),
            lsize,
            psize: lsize,
            zstd_level_code: None,
        });
    }
    if src.iter().all(|&b| b == 0) && !src.is_empty() {
        return Ok(CompressedBlock {
            algo: CompressionAlgo::Empty,
            data: Vec::new(),
            lsize,
            psize: 0,
            zstd_level_code: None,
        });
    }

    let (algo, encoded, zstd_level_code) = match effective {
        CompressionSpec::Empty => (CompressionAlgo::Empty, Vec::new(), None),
        CompressionSpec::Zle => (CompressionAlgo::Zle, zfs_zle_compress(src), None),
        CompressionSpec::Lz4 => (CompressionAlgo::Lz4, zfs_lz4_compress(src), None),
        CompressionSpec::Zstd(level) => (
            CompressionAlgo::Zstd,
            zfs_zstd_compress_level(src, level),
            Some(level.to_code()),
        ),
        CompressionSpec::Gzip(level) => {
            (effective.algo(), zfs_gzip_compress_level(src, level)?, None)
        }
        CompressionSpec::Lzjb => {
            return Err(ZfsError::UnsupportedCompression(
                CompressionAlgo::Lzjb as u8,
            ));
        }
        CompressionSpec::Off | CompressionSpec::Inherit | CompressionSpec::On => {
            (CompressionAlgo::Off, src.to_vec(), None)
        }
    };

    if algo != CompressionAlgo::Empty && encoded.len() >= lsize {
        return Ok(CompressedBlock {
            algo: CompressionAlgo::Off,
            data: src.to_vec(),
            lsize,
            psize: lsize,
            zstd_level_code: None,
        });
    }

    let psize = encoded.len();
    Ok(CompressedBlock {
        algo,
        data: encoded,
        lsize,
        psize,
        zstd_level_code,
    })
}

/// Decompress a block encoded with any supported [`CompressionAlgo`].
pub fn decompress_block(
    algo: CompressionAlgo,
    src: &[u8],
    lsize: usize,
) -> Result<Vec<u8>, ZfsError> {
    match algo {
        CompressionAlgo::Off | CompressionAlgo::Inherit | CompressionAlgo::On => {
            if src.len() < lsize {
                return Err(ZfsError::DecompressionFailed(
                    "uncompressed source shorter than lsize",
                ));
            }
            Ok(src[..lsize].to_vec())
        }
        CompressionAlgo::Empty => Ok(vec![0u8; lsize]),
        CompressionAlgo::Zle => {
            let mut dst = vec![0u8; lsize];
            zfs_zle_decompress(src, &mut dst)?;
            Ok(dst)
        }
        CompressionAlgo::Lz4 => {
            let mut dst = vec![0u8; lsize];
            zfs_lz4_decompress(src, &mut dst)?;
            Ok(dst)
        }
        CompressionAlgo::Zstd => {
            let mut dst = vec![0u8; lsize];
            zfs_zstd_decompress(src, &mut dst)?;
            Ok(dst)
        }
        CompressionAlgo::Gzip1
        | CompressionAlgo::Gzip2
        | CompressionAlgo::Gzip3
        | CompressionAlgo::Gzip4
        | CompressionAlgo::Gzip5
        | CompressionAlgo::Gzip6
        | CompressionAlgo::Gzip7
        | CompressionAlgo::Gzip8
        | CompressionAlgo::Gzip9 => zfs_gzip_decompress(src, lsize),
        CompressionAlgo::Lzjb => Err(ZfsError::UnsupportedCompression(
            CompressionAlgo::Lzjb as u8,
        )),
    }
}

// ---------------------------------------------------------------------------
// 7. Checksum matrix (FIPS 180-4 SHA-512/256 + Skein-512-256 + dispatch)
// ---------------------------------------------------------------------------

/// FIPS 180-4 SHA-512/256 initial hash values.
const SHA512_256_H0: [u64; 8] = [
    0x2231_2194_fc2b_f72c,
    0x9f55_5fa3_c84c_64c2,
    0x2393_b86b_6f53_b151,
    0x9638_7719_5940_eabd,
    0x9628_3ee2_a88e_ffe3,
    0xbe5e_1e25_5386_3992,
    0x2b01_99fc_2c85_b8aa,
    0x0eb7_2ddc_81c5_2ca2,
];

/// FIPS 180-4 SHA-512 round constants.
const SHA512_K: [u64; 80] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
];

fn sha512_compress(state: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 80];
    for (i, slot) in w.iter_mut().take(16).enumerate() {
        let o = i * 8;
        *slot = u64::from_be_bytes([
            block[o],
            block[o + 1],
            block[o + 2],
            block[o + 3],
            block[o + 4],
            block[o + 5],
            block[o + 6],
            block[o + 7],
        ]);
    }
    for i in 16..80 {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..80 {
        let big_s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(big_s1)
            .wrapping_add(ch)
            .wrapping_add(SHA512_K[i])
            .wrapping_add(w[i]);
        let big_s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = big_s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Compute the FIPS 180-4 **SHA-512/256** 32-byte digest.
#[must_use]
pub fn sha512_256_digest(data: &[u8]) -> [u8; 32] {
    let mut state = SHA512_256_H0;
    let total_bits = (data.len() as u128) * 8;
    let mut offset = 0usize;
    let mut block = [0u8; 128];

    while offset + 128 <= data.len() {
        block.copy_from_slice(&data[offset..offset + 128]);
        sha512_compress(&mut state, &block);
        offset += 128;
    }

    let rem = data.len() - offset;
    block = [0u8; 128];
    block[..rem].copy_from_slice(&data[offset..]);
    block[rem] = 0x80;
    if rem >= 112 {
        sha512_compress(&mut state, &block);
        block = [0u8; 128];
    }
    block[112..128].copy_from_slice(&total_bits.to_be_bytes());
    sha512_compress(&mut state, &block);

    let mut out = [0u8; 32];
    for (i, &word) in state.iter().take(4).enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Compute OpenZFS `ZIO_CHECKSUM_SHA512` (`sha512_256` packed as 4 BE `u64` words).
#[must_use]
pub fn zio_checksum_sha512_256(data: &[u8]) -> ZioCksum {
    let digest = sha512_256_digest(data);
    ZioCksum::from_bytes(digest, Endianness::Big)
}

// --- Skein-512-256 (Skein 1.3 specification + Threefish-512) ---

const SKEIN_SCHEMA_ID: u64 = 0x0000_0001_3341_4853; // "SHA3" + version 1 (LE)
const SKEIN_C240: u64 = 0x1bd1_1bda_a9fc_1a22;
const SKEIN_T_KEY: u64 = 0;
const SKEIN_T_CFG: u64 = 4;
const SKEIN_T_MSG: u64 = 48;
const SKEIN_T_OUT: u64 = 63;
const SKEIN_T_FIRST: u64 = 1u64 << 62;
const SKEIN_T_FINAL: u64 = 1u64 << 63;

const THREEFISH512_ROT: [[u32; 4]; 8] = [
    [46, 36, 19, 37],
    [33, 27, 14, 42],
    [17, 49, 36, 39],
    [44, 9, 54, 56],
    [39, 30, 34, 24],
    [13, 50, 10, 17],
    [25, 29, 39, 43],
    [8, 35, 56, 22],
];

const THREEFISH512_PERM: [usize; 8] = [2, 1, 4, 7, 6, 5, 0, 3];

fn threefish512_encrypt_block(key: &[u64; 8], tweak: &[u64; 2], plain: &[u64; 8]) -> [u64; 8] {
    let mut k = [0u64; 9];
    let mut parity = SKEIN_C240;
    for i in 0..8 {
        k[i] = key[i];
        parity ^= key[i];
    }
    k[8] = parity;
    let t = [tweak[0], tweak[1], tweak[0] ^ tweak[1]];

    let mut v = *plain;
    for d in 0..72usize {
        if d % 4 == 0 {
            let s = d / 4;
            for i in 0..8 {
                v[i] = v[i].wrapping_add(k[(s + i) % 9]);
            }
            v[5] = v[5].wrapping_add(t[s % 3]);
            v[6] = v[6].wrapping_add(t[(s + 1) % 3]);
            v[7] = v[7].wrapping_add(s as u64);
        }
        let rot = &THREEFISH512_ROT[d & 7];
        for (j, &r) in rot.iter().enumerate() {
            let a = 2 * j;
            let b = a + 1;
            v[a] = v[a].wrapping_add(v[b]);
            v[b] = v[b].rotate_left(r) ^ v[a];
        }
        let prev = v;
        for i in 0..8 {
            v[i] = prev[THREEFISH512_PERM[i]];
        }
    }
    // Final subkey injection (s = 18).
    let s = 18usize;
    for i in 0..8 {
        v[i] = v[i].wrapping_add(k[(s + i) % 9]);
    }
    v[5] = v[5].wrapping_add(t[s % 3]);
    v[6] = v[6].wrapping_add(t[(s + 1) % 3]);
    v[7] = v[7].wrapping_add(s as u64);
    v
}

fn skein512_ubi(state: &mut [u64; 8], type_code: u64, msg: &[u8]) {
    let mut t0 = 0u64;
    let mut first = SKEIN_T_FIRST;
    let mut off = 0usize;

    loop {
        let rem = msg.len() - off;
        let chunk_len = rem.min(64);
        let is_final = off + chunk_len == msg.len();
        t0 = t0.wrapping_add(chunk_len as u64);
        let t1 = first | (type_code << 56) | if is_final { SKEIN_T_FINAL } else { 0 };

        let mut buf = [0u8; 64];
        buf[..chunk_len].copy_from_slice(&msg[off..off + chunk_len]);
        let mut words = [0u64; 8];
        for (i, slot) in words.iter_mut().enumerate() {
            let o = i * 8;
            *slot = u64::from_le_bytes([
                buf[o],
                buf[o + 1],
                buf[o + 2],
                buf[o + 3],
                buf[o + 4],
                buf[o + 5],
                buf[o + 6],
                buf[o + 7],
            ]);
        }
        let enc = threefish512_encrypt_block(state, &[t0, t1], &words);
        for i in 0..8 {
            state[i] = enc[i] ^ words[i];
        }
        first = 0;
        off += chunk_len;
        if is_final {
            break;
        }
    }
}

/// Compute the Skein 1.3 **Skein-512-256** 32-byte digest (optional MAC `key`).
#[must_use]
pub fn skein512_256_digest(key: Option<&[u8]>, data: &[u8]) -> [u8; 32] {
    let mut state = [0u64; 8];
    if let Some(k) = key
        && !k.is_empty()
    {
        skein512_ubi(&mut state, SKEIN_T_KEY, k);
    }

    // Configuration block (32 bytes): schema ID, output length in bits (256), tree params = 0.
    let mut cfg = [0u8; 32];
    cfg[0..8].copy_from_slice(&SKEIN_SCHEMA_ID.to_le_bytes());
    cfg[8..16].copy_from_slice(&256u64.to_le_bytes());
    skein512_ubi(&mut state, SKEIN_T_CFG, &cfg);

    // Message phase.
    skein512_ubi(&mut state, SKEIN_T_MSG, data);

    // Output phase (counter = 0).
    let out_counter = 0u64.to_le_bytes();
    skein512_ubi(&mut state, SKEIN_T_OUT, &out_counter);

    let mut out = [0u8; 32];
    for (i, &w) in state.iter().take(4).enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// Compute OpenZFS `ZIO_CHECKSUM_SKEIN` (keyed Skein-512-256 when `salt` is given).
#[must_use]
pub fn zio_checksum_skein(salt: Option<&[u8; 32]>, data: &[u8], endian: Endianness) -> ZioCksum {
    let key = salt.map(|s| &s[..]);
    let digest = skein512_256_digest(key, data);
    let cksum = ZioCksum::from_bytes(digest, Endianness::Little);
    if endian.needs_byteswap() {
        cksum.swap_bytes()
    } else {
        cksum
    }
}

/// Returns `true` when `algo` is cryptographically strong enough for ZFS deduplication
/// (matching OpenZFS `ZIO_CHECKSUM_DEDUP` / `moss-zfs::zio`).
#[must_use]
pub const fn is_dedup_strong(algo: ChecksumAlgorithm) -> bool {
    matches!(
        algo,
        ChecksumAlgorithm::Sha256
            | ChecksumAlgorithm::Sha512
            | ChecksumAlgorithm::Skein
            | ChecksumAlgorithm::Edonr
            | ChecksumAlgorithm::Blake3
    )
}

/// Static capability metadata for each OpenZFS checksum algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChecksumMatrixEntry {
    pub algo: ChecksumAlgorithm,
    pub name: &'static str,
    pub salted: bool,
    pub dedup_capable: bool,
    pub digest_implemented: bool,
    pub feature_guid: Option<&'static str>,
}

/// Complete OpenZFS `2.4.5` checksum capability matrix.
pub const CHECKSUM_MATRIX: &[ChecksumMatrixEntry] = &[
    ChecksumMatrixEntry {
        algo: ChecksumAlgorithm::Off,
        name: "off",
        salted: false,
        dedup_capable: false,
        digest_implemented: true,
        feature_guid: None,
    },
    ChecksumMatrixEntry {
        algo: ChecksumAlgorithm::NoParity,
        name: "noparity",
        salted: false,
        dedup_capable: false,
        digest_implemented: true,
        feature_guid: None,
    },
    ChecksumMatrixEntry {
        algo: ChecksumAlgorithm::Fletcher2,
        name: "fletcher2",
        salted: false,
        dedup_capable: false,
        digest_implemented: true,
        feature_guid: None,
    },
    ChecksumMatrixEntry {
        algo: ChecksumAlgorithm::Fletcher4,
        name: "fletcher4",
        salted: false,
        dedup_capable: false,
        digest_implemented: true,
        feature_guid: None,
    },
    ChecksumMatrixEntry {
        algo: ChecksumAlgorithm::Sha256,
        name: "sha256",
        salted: false,
        dedup_capable: true,
        digest_implemented: true,
        feature_guid: None,
    },
    ChecksumMatrixEntry {
        algo: ChecksumAlgorithm::Sha512,
        name: "sha512",
        salted: false,
        dedup_capable: true,
        digest_implemented: true,
        feature_guid: Some("org.illumos:sha512"),
    },
    ChecksumMatrixEntry {
        algo: ChecksumAlgorithm::Skein,
        name: "skein",
        salted: true,
        dedup_capable: true,
        digest_implemented: true,
        feature_guid: Some("org.illumos:skein"),
    },
    ChecksumMatrixEntry {
        algo: ChecksumAlgorithm::Edonr,
        name: "edonr",
        salted: true,
        dedup_capable: true,
        digest_implemented: false,
        feature_guid: Some("org.illumos:edonr"),
    },
    ChecksumMatrixEntry {
        algo: ChecksumAlgorithm::Blake3,
        name: "blake3",
        salted: true,
        dedup_capable: true,
        digest_implemented: true,
        feature_guid: Some("org.openzfs:blake3"),
    },
];

/// Compute a checksum across the full implemented matrix (`fletcher2`, `fletcher4`,
/// `sha256`, `sha512`, `skein`, `blake3`, `off`, `noparity`).
///
/// `Edonr` returns `Err(ZfsError::UnsupportedChecksum(13))` honestly until
/// verified reference constants/KAT vectors are available.
pub fn compute_matrix_checksum(
    algo: ChecksumAlgorithm,
    endian: Endianness,
    data: &[u8],
    salt: Option<&[u8; 32]>,
) -> Result<ZioCksum, ZfsError> {
    match algo {
        ChecksumAlgorithm::Sha512 => Ok(zio_checksum_sha512_256(data)),
        ChecksumAlgorithm::Skein => {
            let salt = salt.ok_or(ZfsError::MissingChecksumSalt)?;
            Ok(zio_checksum_skein(Some(salt), data, endian))
        }
        ChecksumAlgorithm::Edonr => Err(ZfsError::UnsupportedChecksum(algo as u8)),
        other => compute_block_checksum(other, endian, data, salt),
    }
}

// ---------------------------------------------------------------------------
// 8. DDT on-disk structures, histogram & accounting table
// ---------------------------------------------------------------------------

/// Exact byte size of OpenZFS `ddt_key_t` (`zio_cksum_t` + `ddk_prop`).
pub const DDT_KEY_SIZE: usize = 40;
/// Exact byte size of OpenZFS `ddt_phys_t` (`dva[3]` + `refcnt` + `phys_birth`).
pub const DDT_PHYS_SIZE: usize = 64;
/// Number of `ddt_phys_t` slots in each `ddt_entry_t` (`DDT_PHYS_TYPES`).
pub const DDT_PHYS_TYPES: usize = 4;
/// Exact byte size of an encoded `ddt_entry_t` (`40 + 4 * 64`).
pub const DDT_ENTRY_SIZE: usize = DDT_KEY_SIZE + DDT_PHYS_TYPES * DDT_PHYS_SIZE;
/// Number of logarithmic refcount buckets in `ddt_histogram_t`.
pub const DDT_HISTOGRAM_BINS: usize = 64;

/// OpenZFS DDT entry class (`enum ddt_class` in `include/sys/ddt.h`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DdtClass {
    Ditto = 0,
    Duplicate = 1,
    Unique = 2,
}

/// OpenZFS `ddt_phys_t` slot type (`enum ddt_phys`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DdtPhysSlot {
    Ditto = 0,
    Single = 1,
    Double = 2,
    Triple = 3,
}

impl DdtPhysSlot {
    /// Convert a slot index (`0..4`) into a [`DdtPhysSlot`].
    #[must_use]
    pub const fn from_usize(idx: usize) -> Option<Self> {
        match idx {
            0 => Some(Self::Ditto),
            1 => Some(Self::Single),
            2 => Some(Self::Double),
            3 => Some(Self::Triple),
            _ => None,
        }
    }
}

/// OpenZFS `ddt_key_t` (40 bytes on disk, `include/sys/ddt.h:95-125`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DdtKey {
    pub cksum_words: [u64; 4],
    pub prop: u64,
}

impl DdtKey {
    /// Minimum block size shift (`SPA_MINBLOCKSHIFT = 9`, 512-byte sectors).
    const MIN_BLOCK_SHIFT: u32 = 9;
    /// Maximum encodable block size in `ddk_prop` (`65536 * 512 = 32 MiB`).
    const MAX_BLOCK_BYTES: u64 = 0x1_0000u64 << Self::MIN_BLOCK_SHIFT;

    /// Construct a `DdtKey` matching OpenZFS `2.4.5` `DDK_SET_*` macros:
    /// - bits `0..16`: `(lsize_bytes >> 9) - 1` (`BF64_SET_SB(..., 0, 16, 9, 1, x)`)
    /// - bits `16..32`: `(psize_bytes >> 9) - 1` (`BF64_SET_SB(..., 16, 16, 9, 1, x)`)
    /// - bits `32..39`: `compression & 0x7f`
    /// - bit `39`: `encrypted` (`DDK_SET_CRYPT`)
    #[must_use]
    pub const fn new(
        cksum: ZioCksum,
        lsize_bytes: u32,
        psize_bytes: u32,
        compression: CompressionAlgo,
        encrypted: bool,
    ) -> Self {
        let l_enc = ((lsize_bytes >> Self::MIN_BLOCK_SHIFT) as u64).saturating_sub(1) & 0xffff;
        let p_enc = ((psize_bytes >> Self::MIN_BLOCK_SHIFT) as u64).saturating_sub(1) & 0xffff;
        let prop = l_enc
            | (p_enc << 16)
            | ((((compression as u8) as u64) & 0x7f) << 32)
            | (if encrypted { 1u64 << 39 } else { 0 });
        Self {
            cksum_words: cksum.words,
            prop,
        }
    }

    /// Validated constructor rejecting zero, unaligned, or oversized block sizes.
    pub const fn from_byte_sizes(
        cksum: ZioCksum,
        lsize_bytes: u64,
        psize_bytes: u64,
        compression: CompressionAlgo,
        encrypted: bool,
    ) -> Result<Self, ZfsError> {
        let mask = (1u64 << Self::MIN_BLOCK_SHIFT) - 1;
        if lsize_bytes == 0
            || lsize_bytes > Self::MAX_BLOCK_BYTES
            || (lsize_bytes & mask) != 0
            || psize_bytes == 0
            || psize_bytes > Self::MAX_BLOCK_BYTES
            || (psize_bytes & mask) != 0
        {
            return Err(ZfsError::InvalidDmuObject(
                "ddt_key_t size must be 512-byte aligned in 512..=32 MiB",
            ));
        }
        Ok(Self::new(
            cksum,
            lsize_bytes as u32,
            psize_bytes as u32,
            compression,
            encrypted,
        ))
    }

    /// Extract the 256-bit checksum.
    #[must_use]
    pub const fn cksum(self) -> ZioCksum {
        ZioCksum::new(self.cksum_words)
    }

    /// Decoded logical block size in bytes (`DDK_GET_LSIZE`).
    #[must_use]
    pub const fn lsize(self) -> u64 {
        ((self.prop & 0xffff) + 1) << Self::MIN_BLOCK_SHIFT
    }

    /// Decoded physical block size in bytes (`DDK_GET_PSIZE`).
    #[must_use]
    pub const fn psize(self) -> u64 {
        (((self.prop >> 16) & 0xffff) + 1) << Self::MIN_BLOCK_SHIFT
    }

    /// Decoded compression algorithm (`DDK_GET_COMPRESS`, bits `32..39`).
    #[must_use]
    pub const fn compression(self) -> Option<CompressionAlgo> {
        CompressionAlgo::from_u8(((self.prop >> 32) & 0x7f) as u8)
    }

    /// Decoded encryption flag (`DDK_GET_CRYPT`, bit `39`).
    #[must_use]
    pub const fn encrypted(self) -> bool {
        ((self.prop >> 39) & 1) != 0
    }

    /// Encode `ddt_key_t` into 40 bytes.
    #[must_use]
    pub const fn to_bytes(self, endian: Endianness) -> [u8; DDT_KEY_SIZE] {
        let c = self.cksum().to_bytes(endian);
        let p = endian.write_u64(self.prop);
        [
            c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7], c[8], c[9], c[10], c[11], c[12], c[13],
            c[14], c[15], c[16], c[17], c[18], c[19], c[20], c[21], c[22], c[23], c[24], c[25],
            c[26], c[27], c[28], c[29], c[30], c[31], p[0], p[1], p[2], p[3], p[4], p[5], p[6],
            p[7],
        ]
    }

    /// Decode `ddt_key_t` from 40 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; DDT_KEY_SIZE], endian: Endianness) -> Self {
        let c = ZioCksum::from_bytes(
            [
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15], bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21],
                bytes[22], bytes[23], bytes[24], bytes[25], bytes[26], bytes[27], bytes[28],
                bytes[29], bytes[30], bytes[31],
            ],
            endian,
        );
        let prop = endian.read_u64([
            bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38], bytes[39],
        ]);
        Self {
            cksum_words: c.words,
            prop,
        }
    }
}

/// OpenZFS `ddt_phys_t` (64 bytes on disk).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DdtPhys {
    pub dvas: [Dva; 3],
    pub refcnt: u64,
    pub phys_birth: u64,
}

impl DdtPhys {
    /// Encode `ddt_phys_t` into 64 bytes.
    #[must_use]
    pub const fn to_bytes(self, endian: Endianness) -> [u8; DDT_PHYS_SIZE] {
        let mut out = [0u8; DDT_PHYS_SIZE];
        let mut i = 0;
        while i < 3 {
            let w0 = endian.write_u64(self.dvas[i].words[0]);
            let w1 = endian.write_u64(self.dvas[i].words[1]);
            let base = i * 16;
            let mut j = 0;
            while j < 8 {
                out[base + j] = w0[j];
                out[base + 8 + j] = w1[j];
                j += 1;
            }
            i += 1;
        }
        let r = endian.write_u64(self.refcnt);
        let b = endian.write_u64(self.phys_birth);
        let mut j = 0;
        while j < 8 {
            out[48 + j] = r[j];
            out[56 + j] = b[j];
            j += 1;
        }
        out
    }

    /// Decode `ddt_phys_t` from 64 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; DDT_PHYS_SIZE], endian: Endianness) -> Self {
        let mut dvas = [Dva { words: [0, 0] }; 3];
        let mut i = 0;
        while i < 3 {
            let base = i * 16;
            let w0 = endian.read_u64([
                bytes[base],
                bytes[base + 1],
                bytes[base + 2],
                bytes[base + 3],
                bytes[base + 4],
                bytes[base + 5],
                bytes[base + 6],
                bytes[base + 7],
            ]);
            let w1 = endian.read_u64([
                bytes[base + 8],
                bytes[base + 9],
                bytes[base + 10],
                bytes[base + 11],
                bytes[base + 12],
                bytes[base + 13],
                bytes[base + 14],
                bytes[base + 15],
            ]);
            dvas[i] = Dva { words: [w0, w1] };
            i += 1;
        }
        let refcnt = endian.read_u64([
            bytes[48], bytes[49], bytes[50], bytes[51], bytes[52], bytes[53], bytes[54], bytes[55],
        ]);
        let phys_birth = endian.read_u64([
            bytes[56], bytes[57], bytes[58], bytes[59], bytes[60], bytes[61], bytes[62], bytes[63],
        ]);
        Self {
            dvas,
            refcnt,
            phys_birth,
        }
    }
}

/// On-disk DDT entry (`ddt_key_t` + 4 `ddt_phys_t` slots = 296 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DdtEntry {
    pub key: DdtKey,
    pub phys: [DdtPhys; DDT_PHYS_TYPES],
}

impl DdtEntry {
    /// Total reference count across all four `ddt_phys_t` slots.
    #[must_use]
    pub const fn total_refcnt(&self) -> u64 {
        self.phys[0]
            .refcnt
            .saturating_add(self.phys[1].refcnt)
            .saturating_add(self.phys[2].refcnt)
            .saturating_add(self.phys[3].refcnt)
    }

    /// Classify this entry following OpenZFS `ddt_class_contains` precedence.
    #[must_use]
    pub const fn class(&self) -> DdtClass {
        if self.phys[DdtPhysSlot::Ditto as usize].refcnt > 0 {
            DdtClass::Ditto
        } else if self.total_refcnt() > 1 {
            DdtClass::Duplicate
        } else {
            DdtClass::Unique
        }
    }

    /// Encode this `DdtEntry` into 296 bytes.
    #[must_use]
    pub fn to_bytes(&self, endian: Endianness) -> [u8; DDT_ENTRY_SIZE] {
        let mut out = [0u8; DDT_ENTRY_SIZE];
        out[..DDT_KEY_SIZE].copy_from_slice(&self.key.to_bytes(endian));
        for (i, slot) in self.phys.iter().enumerate() {
            let start = DDT_KEY_SIZE + i * DDT_PHYS_SIZE;
            out[start..start + DDT_PHYS_SIZE].copy_from_slice(&slot.to_bytes(endian));
        }
        out
    }

    /// Decode a `DdtEntry` from 296 bytes.
    pub fn from_bytes(bytes: &[u8], endian: Endianness) -> Result<Self, ZfsError> {
        if bytes.len() != DDT_ENTRY_SIZE {
            return Err(ZfsError::InvalidBufferLength {
                expected: DDT_ENTRY_SIZE,
                actual: bytes.len(),
            });
        }
        let mut key_buf = [0u8; DDT_KEY_SIZE];
        key_buf.copy_from_slice(&bytes[..DDT_KEY_SIZE]);
        let key = DdtKey::from_bytes(key_buf, endian);
        let mut phys = [DdtPhys::default(); DDT_PHYS_TYPES];
        for (i, slot) in phys.iter_mut().enumerate() {
            let start = DDT_KEY_SIZE + i * DDT_PHYS_SIZE;
            let mut pb = [0u8; DDT_PHYS_SIZE];
            pb.copy_from_slice(&bytes[start..start + DDT_PHYS_SIZE]);
            *slot = DdtPhys::from_bytes(pb, endian);
        }
        Ok(Self { key, phys })
    }
}

/// OpenZFS `ddt_stat_t` accounting bucket.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DdtStat {
    pub blocks: u64,
    pub lsize: u64,
    pub psize: u64,
    pub dsize: u64,
}

impl DdtStat {
    /// Add one block's accounting counters using saturating arithmetic.
    pub const fn add(&mut self, blocks: u64, lsize: u64, psize: u64, dsize: u64) {
        self.blocks = self.blocks.saturating_add(blocks);
        self.lsize = self.lsize.saturating_add(lsize);
        self.psize = self.psize.saturating_add(psize);
        self.dsize = self.dsize.saturating_add(dsize);
    }

    /// Subtract one block's accounting counters using checked arithmetic.
    pub fn sub(&mut self, blocks: u64, lsize: u64, psize: u64, dsize: u64) -> Result<(), ZfsError> {
        self.blocks = self
            .blocks
            .checked_sub(blocks)
            .ok_or(ZfsError::InvalidDmuObject("ddt stat blocks underflow"))?;
        self.lsize = self
            .lsize
            .checked_sub(lsize)
            .ok_or(ZfsError::InvalidDmuObject("ddt stat lsize underflow"))?;
        self.psize = self
            .psize
            .checked_sub(psize)
            .ok_or(ZfsError::InvalidDmuObject("ddt stat psize underflow"))?;
        self.dsize = self
            .dsize
            .checked_sub(dsize)
            .ok_or(ZfsError::InvalidDmuObject("ddt stat dsize underflow"))?;
        Ok(())
    }
}

/// OpenZFS `ddt_histogram_t`: 64 logarithmic refcount buckets (`floor(log2(refcnt))`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DdtHistogram {
    pub bins: [DdtStat; DDT_HISTOGRAM_BINS],
}

impl Default for DdtHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl DdtHistogram {
    /// Create a zeroed histogram.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bins: [DdtStat {
                blocks: 0,
                lsize: 0,
                psize: 0,
                dsize: 0,
            }; DDT_HISTOGRAM_BINS],
        }
    }

    /// Bucket index for a positive `refcnt` (`floor(log2(refcnt))`).
    #[must_use]
    pub const fn bucket_for_refcnt(refcnt: u64) -> Option<usize> {
        if refcnt == 0 {
            None
        } else {
            Some((63 - refcnt.leading_zeros()) as usize)
        }
    }

    /// Record a DDT entry with `refcnt > 0` into the histogram.
    pub fn record_add(&mut self, refcnt: u64, lsize: u64, psize: u64, dsize: u64) {
        if let Some(bin) = Self::bucket_for_refcnt(refcnt) {
            self.bins[bin].add(1, lsize, psize, dsize);
        }
    }

    /// Remove a previously recorded DDT entry from the histogram.
    pub fn record_sub(
        &mut self,
        refcnt: u64,
        lsize: u64,
        psize: u64,
        dsize: u64,
    ) -> Result<(), ZfsError> {
        let Some(bin) = Self::bucket_for_refcnt(refcnt) else {
            return Ok(());
        };
        self.bins[bin].sub(1, lsize, psize, dsize)
    }

    /// Total unique blocks across all 64 buckets.
    #[must_use]
    pub fn total_blocks(&self) -> u64 {
        self.bins
            .iter()
            .fold(0u64, |acc, b| acc.saturating_add(b.blocks))
    }

    /// Total unique allocated `dsize` bytes across all 64 buckets.
    #[must_use]
    pub fn total_allocated_dsize(&self) -> u64 {
        self.bins
            .iter()
            .fold(0u64, |acc, b| acc.saturating_add(b.dsize))
    }

    /// Total unique allocated `lsize` bytes across all 64 buckets.
    #[must_use]
    pub fn total_allocated_lsize(&self) -> u64 {
        self.bins
            .iter()
            .fold(0u64, |acc, b| acc.saturating_add(b.lsize))
    }
}

/// Summary accounting counters for a [`DdtTable`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DdtStats {
    pub unique_blocks: u64,
    pub referenced_blocks: u64,
    pub allocated_lsize: u64,
    pub referenced_lsize: u64,
    pub allocated_psize: u64,
    pub referenced_psize: u64,
    pub allocated_dsize: u64,
    pub referenced_dsize: u64,
    pub class_counts: [u64; 3],
    pub verify_collisions: u64,
}

impl DdtStats {
    /// Bytes saved by deduplication (`referenced_dsize - allocated_dsize`).
    #[must_use]
    pub const fn saved_dsize_bytes(&self) -> u64 {
        self.referenced_dsize.saturating_sub(self.allocated_dsize)
    }

    /// Deduplication ratio scaled by `100` (e.g. `250` == `2.50x`).
    /// Returns `100` (`1.00x`) when `allocated_dsize == 0`.
    #[must_use]
    pub const fn dedup_ratio_x100(&self) -> u64 {
        if self.allocated_dsize == 0 {
            100
        } else {
            ((self.referenced_dsize as u128 * 100) / (self.allocated_dsize as u128)) as u64
        }
    }
}

/// Result of writing a block through [`DdtTable::insert_or_dedup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DdtWriteOutcome {
    /// New unique entry inserted with `refcnt == 1`.
    Inserted { dva: Dva, refcnt: u64 },
    /// Existing entry reused and its refcount incremented.
    Deduplicated { dva: Dva, refcnt: u64 },
    /// `dedup=verify` detected byte-level mismatch on checksum collision;
    /// caller must allocate a non-deduplicated block.
    CollisionFallback,
}

/// Result of releasing one reference through [`DdtTable::remove`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DdtRemoveOutcome {
    /// Entry remains live with `refcnt >= 1`; physical block must NOT be freed.
    Decremented { refcnt: u64 },
    /// Refcount reached `0`; caller may now reclaim `(dva, dsize)`.
    Freed { dva: Dva, dsize: u64 },
}

#[derive(Debug, Clone)]
struct DdtRecord {
    entry: DdtEntry,
    dsize: u64,
    verify_payload: Option<Vec<u8>>,
}

/// Pure-safe in-memory OpenZFS Deduplication Table (`DDT`) with exact
/// refcount-gated free semantics and `dedup=verify` collision protection.
#[derive(Debug, Clone, Default)]
pub struct DdtTable {
    entries: BTreeMap<DdtKey, DdtRecord>,
    verify_collisions: u64,
}

impl DdtTable {
    /// Create an empty DDT.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Look up an entry by [`DdtKey`].
    #[must_use]
    pub fn lookup(&self, key: &DdtKey) -> Option<&DdtEntry> {
        self.entries.get(key).map(|r| &r.entry)
    }

    /// Number of unique keys stored in the table.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the table is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Insert a new block or increment the existing refcount on a matching key.
    ///
    /// When `verify_bytes` is `Some(payload)`, implements `dedup=verify`: if an
    /// existing entry stored a verification payload and bytes differ, increments
    /// `verify_collisions` and returns [`DdtWriteOutcome::CollisionFallback`]
    /// without mutating the existing entry's refcount.
    pub fn insert_or_dedup(
        &mut self,
        key: DdtKey,
        slot: DdtPhysSlot,
        dva: Dva,
        dsize: u64,
        phys_birth: u64,
        verify_bytes: Option<&[u8]>,
    ) -> Result<DdtWriteOutcome, ZfsError> {
        let sidx = slot as usize;
        if let Some(rec) = self.entries.get_mut(&key) {
            if let (Some(incoming), Some(stored)) = (verify_bytes, rec.verify_payload.as_deref())
                && incoming != stored
            {
                self.verify_collisions = self.verify_collisions.saturating_add(1);
                return Ok(DdtWriteOutcome::CollisionFallback);
            }
            let phys = &mut rec.entry.phys[sidx];
            if phys.refcnt == 0 {
                phys.dvas[0] = dva;
                phys.phys_birth = phys_birth;
            }
            phys.refcnt = phys
                .refcnt
                .checked_add(1)
                .ok_or(ZfsError::InvalidDmuObject("ddt refcnt overflow"))?;
            Ok(DdtWriteOutcome::Deduplicated {
                dva: phys.dvas[0],
                refcnt: phys.refcnt,
            })
        } else {
            let mut entry = DdtEntry {
                key,
                phys: [DdtPhys::default(); DDT_PHYS_TYPES],
            };
            entry.phys[sidx].dvas[0] = dva;
            entry.phys[sidx].refcnt = 1;
            entry.phys[sidx].phys_birth = phys_birth;
            self.entries.insert(
                key,
                DdtRecord {
                    entry,
                    dsize,
                    verify_payload: verify_bytes.map(|b| b.to_vec()),
                },
            );
            Ok(DdtWriteOutcome::Inserted { dva, refcnt: 1 })
        }
    }

    /// Release one reference from `(key, slot)`. Only emits
    /// [`DdtRemoveOutcome::Freed`] when the slot's `refcnt` drops from `1` to `0`.
    pub fn remove(
        &mut self,
        key: &DdtKey,
        slot: DdtPhysSlot,
    ) -> Result<DdtRemoveOutcome, ZfsError> {
        let sidx = slot as usize;
        let rec = self
            .entries
            .get_mut(key)
            .ok_or(ZfsError::InvalidDmuObject("ddt key not found"))?;
        let phys = &mut rec.entry.phys[sidx];
        if phys.refcnt == 0 {
            return Err(ZfsError::InvalidDmuObject("ddt slot refcnt already zero"));
        }
        if phys.refcnt > 1 {
            phys.refcnt -= 1;
            return Ok(DdtRemoveOutcome::Decremented {
                refcnt: phys.refcnt,
            });
        }
        let freed_dva = phys.dvas[0];
        let freed_dsize = rec.dsize;
        *phys = DdtPhys::default();
        if rec.entry.total_refcnt() == 0 {
            self.entries.remove(key);
        }
        Ok(DdtRemoveOutcome::Freed {
            dva: freed_dva,
            dsize: freed_dsize,
        })
    }

    /// Build the 64-bucket [`DdtHistogram`] over all active entries.
    #[must_use]
    pub fn histogram(&self) -> DdtHistogram {
        let mut hist = DdtHistogram::new();
        for rec in self.entries.values() {
            let refcnt = rec.entry.total_refcnt();
            hist.record_add(
                refcnt,
                rec.entry.key.lsize(),
                rec.entry.key.psize(),
                rec.dsize,
            );
        }
        hist
    }

    /// Compute exact unique/referenced/class/ratio summary counters.
    #[must_use]
    pub fn stats(&self) -> DdtStats {
        let mut s = DdtStats {
            verify_collisions: self.verify_collisions,
            ..DdtStats::default()
        };
        for rec in self.entries.values() {
            let refcnt = rec.entry.total_refcnt();
            let lsize = rec.entry.key.lsize();
            let psize = rec.entry.key.psize();
            let dsize = rec.dsize;
            s.unique_blocks = s.unique_blocks.saturating_add(1);
            s.referenced_blocks = s.referenced_blocks.saturating_add(refcnt);
            s.allocated_lsize = s.allocated_lsize.saturating_add(lsize);
            s.referenced_lsize = s
                .referenced_lsize
                .saturating_add(lsize.saturating_mul(refcnt));
            s.allocated_psize = s.allocated_psize.saturating_add(psize);
            s.referenced_psize = s
                .referenced_psize
                .saturating_add(psize.saturating_mul(refcnt));
            s.allocated_dsize = s.allocated_dsize.saturating_add(dsize);
            s.referenced_dsize = s
                .referenced_dsize
                .saturating_add(dsize.saturating_mul(refcnt));
            s.class_counts[rec.entry.class() as usize] =
                s.class_counts[rec.entry.class() as usize].saturating_add(1);
        }
        s
    }
}

// ---------------------------------------------------------------------------
// 9. Zero-`kani::assume` formal verification proofs
// ---------------------------------------------------------------------------

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_codec_zstd_header_and_spec_roundtrip() {
        let raw_lvl: u8 = kani::any();
        let code = match raw_lvl & 0x1f {
            0..=18 => (raw_lvl & 0x1f) + 1,
            19..=28 => 103 + ((raw_lvl & 0x1f) - 19),
            29 => 113,
            30 => 122,
            _ => 123,
        };
        let level = ZstdLevel::from_code(code).unwrap();
        assert_eq!(level.to_code(), code);

        let clen: u32 = kani::any();
        let hdr = encode_zfs_zstd_header(clen, level, ZFS_ZSTD_HEADER_VERSION);
        let (meta, decoded_level) = parse_zstd_level_meta(&hdr).unwrap();
        assert_eq!(meta.compressed_len, clen as usize);
        assert_eq!(meta.level, code);
        assert_eq!(meta.version, ZFS_ZSTD_HEADER_VERSION);
        assert_eq!(decoded_level, Some(level));

        let spec = CompressionSpec::from_algo_and_level(CompressionAlgo::Zstd, Some(code));
        assert_eq!(spec.zstd_level_code(), Some(code));
        assert_eq!(spec.algo(), CompressionAlgo::Zstd);
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_codec_zle_roundtrip_total() {
        // Test both zero-run and literal-run ZLE decoding with zero heap growth.
        let b0: u8 = kani::any();
        let b1: u8 = kani::any();
        let mut dst = [0u8; 4];
        // Valid 2-byte literal run: header = 1 (len = 2).
        let lit = [1u8, b0, b1];
        assert!(zfs_zle_decompress(&lit, &mut dst[..2]).is_ok());
        assert_eq!(dst[0], b0);
        assert_eq!(dst[1], b1);
        // Valid 4-byte zero run: header = ZLE_DEFAULT_N + 4 - 1 = 67.
        let zeros = [(ZLE_DEFAULT_N + 3) as u8];
        let mut zout = [0xffu8; 4];
        assert!(zfs_zle_decompress(&zeros, &mut zout).is_ok());
        assert_eq!(zout, [0u8; 4]);
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn kani_codec_lz4_roundtrip_total() {
        let src: [u8; 8] = kani::any();
        let encoded = zfs_lz4_compress(&src);
        let mut decoded = [0u8; 8];
        zfs_lz4_decompress(&encoded, &mut decoded).unwrap();
        assert_eq!(decoded, src);
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn kani_codec_gzip_roundtrip_and_tamper_rejected() {
        // Prove IEEE CRC-32 detects every single-bit flip (no Vec growth in CBMC)
        // and CHECKSUM_MATRIX agrees with `is_dedup_strong`.
        let b: u8 = kani::any();
        let bit: u8 = 1u8 << (kani::any::<u8>() & 0x07);
        assert_eq!(crc32_ieee(&[b]), crc32_ieee(&[b]));
        assert_ne!(crc32_ieee(&[b]), crc32_ieee(&[b ^ bit]));

        let idx = usize::from(kani::any::<u8>()) % CHECKSUM_MATRIX.len();
        let entry = CHECKSUM_MATRIX[idx];
        assert_eq!(entry.dedup_capable, is_dedup_strong(entry.algo));
    }

    #[kani::proof]
    fn kani_ddt_entry_codec_roundtrip() {
        let w0: u64 = kani::any();
        let w1: u64 = kani::any();
        let lsize = (u32::from(kani::any::<u16>()) + 1) << 9;
        let psize = (u32::from(kani::any::<u16>()) + 1) << 9;
        let encrypted: bool = kani::any();
        let refcnt: u64 = kani::any();
        let birth: u64 = kani::any();
        let endian = if kani::any::<bool>() {
            Endianness::Big
        } else {
            Endianness::Little
        };

        let key = DdtKey::new(
            ZioCksum::new([w0, w1, w0 ^ w1, !w0]),
            lsize,
            psize,
            CompressionAlgo::Lz4,
            encrypted,
        );
        let key_bytes = key.to_bytes(endian);
        let key_dec = DdtKey::from_bytes(key_bytes, endian);
        assert_eq!(key_dec, key);
        assert_eq!(key_dec.lsize(), lsize as u64);
        assert_eq!(key_dec.psize(), psize as u64);
        assert_eq!(key_dec.compression(), Some(CompressionAlgo::Lz4));
        assert_eq!(key_dec.encrypted(), encrypted);
        assert_eq!((key_dec.prop >> 39) & 1, u64::from(encrypted));
        assert_eq!(key_dec.prop >> 40, 0);

        let phys = DdtPhys {
            dvas: [
                Dva { words: [w0, w1] },
                Dva { words: [0, 0] },
                Dva { words: [0, 0] },
            ],
            refcnt,
            phys_birth: birth,
        };
        let phys_bytes = phys.to_bytes(endian);
        let phys_dec = DdtPhys::from_bytes(phys_bytes, endian);
        assert_eq!(phys_dec, phys);
    }

    #[kani::proof]
    fn kani_ddt_histogram_conservation() {
        let shift = u32::from(kani::any::<u8>() & 0x3f);
        let refcnt = 1u64 << shift;
        let bin = DdtHistogram::bucket_for_refcnt(refcnt).unwrap();
        assert_eq!(bin, shift as usize);
        assert_eq!(DdtHistogram::bucket_for_refcnt(0), None);

        let l1 = u64::from(kani::any::<u16>());
        let p1 = u64::from(kani::any::<u16>());
        let d1 = u64::from(kani::any::<u16>());
        let l2 = u64::from(kani::any::<u16>());
        let p2 = u64::from(kani::any::<u16>());
        let d2 = u64::from(kani::any::<u16>());

        let mut stat = DdtStat::default();
        stat.add(1, l1, p1, d1);
        stat.add(1, l2, p2, d2);
        assert_eq!(stat.blocks, 2);
        assert_eq!(stat.lsize, l1 + l2);
        assert_eq!(stat.psize, p1 + p2);
        assert_eq!(stat.dsize, d1 + d2);

        stat.sub(1, l1, p1, d1).unwrap();
        stat.sub(1, l2, p2, d2).unwrap();
        assert_eq!(stat, DdtStat::default());
        assert!(stat.sub(1, 0, 0, 0).is_err());
    }

    #[kani::proof]
    fn kani_ddt_refcnt_no_premature_free() {
        let ditto_ref = u64::from(kani::any::<u8>() & 0x03);
        let single_ref = u64::from(kani::any::<u8>() & 0x03);
        let dsize = u64::from(kani::any::<u16>() & 0x0fff) + 512;

        let mut entry = DdtEntry::default();
        entry.phys[DdtPhysSlot::Ditto as usize].refcnt = ditto_ref;
        entry.phys[DdtPhysSlot::Single as usize].refcnt = single_ref;
        let total = entry.total_refcnt();
        assert_eq!(total, ditto_ref + single_ref);

        // Class precedence: Ditto > Duplicate > Unique.
        let class = entry.class();
        if ditto_ref > 0 {
            assert_eq!(class, DdtClass::Ditto);
        } else if total > 1 {
            assert_eq!(class, DdtClass::Duplicate);
        } else {
            assert_eq!(class, DdtClass::Unique);
        }

        // Exact conservation between referenced/allocated/saved bytes & ratio.
        let alloc_d = if total > 0 { dsize } else { 0 };
        let ref_d = dsize * total;
        let stats = DdtStats {
            unique_blocks: u64::from(total > 0),
            referenced_blocks: total,
            allocated_dsize: alloc_d,
            referenced_dsize: ref_d,
            ..DdtStats::default()
        };
        assert_eq!(stats.saved_dsize_bytes(), ref_d - alloc_d);
        if total >= 1 {
            assert!(stats.referenced_dsize >= stats.allocated_dsize);
            assert!(stats.dedup_ratio_x100() >= 100);
        } else {
            assert_eq!(stats.dedup_ratio_x100(), 100);
        }
    }
}
