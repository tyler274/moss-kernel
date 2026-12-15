//! Pure-Rust `no_std` OpenZFS ZSTD block header parser and RFC 8878 Zstandard frame decoder.
//!
//! OpenZFS ZSTD block header (`include/sys/zstd/zstd.h`):
//! - Bytes `0..4`: `c_len` (big-endian `u32` compressed frame size)
//! - Bytes `4..8`: `raw_version_level` (encoded ZSTD version + compression level)
//! - Bytes `8..8 + c_len`: standard RFC 8878 Zstandard frame (single or multi-block,
//!   Raw/RLE/Compressed blocks, Huffman literals, FSE sequences, repeat offsets).

use alloc::vec;
use alloc::vec::Vec;

use crate::error::ZfsError;

/// OpenZFS `zfs_zstdhdr_t` size in bytes (`c_len` + `raw_version_level`).
pub const ZFS_ZSTD_HEADER_SIZE: usize = 8;
/// RFC 8878 Zstandard frame magic number (`0xFD2FB528`, little-endian on wire).
pub const ZSTD_FRAME_MAGIC: u32 = 0xFD2F_B528;
/// Maximum RFC 8878 compressed block size (128 KiB).
const MAX_BLOCK_SIZE: usize = 128 * 1024;
/// Maximum FSE accuracy log for literals/match lengths.
const MAX_FSE_LOG: u8 = 9;
/// Maximum FSE accuracy log for offsets.
const MAX_OF_FSE_LOG: u8 = 8;
/// Maximum FSE accuracy log for Huffman weights.
const MAX_WEIGHT_FSE_LOG: u8 = 6;
/// Maximum Huffman table log (`11` bits -> 2048 entries).
const MAX_HUFF_LOG: u8 = 11;

/// Parsed metadata from an OpenZFS `zfs_zstdhdr_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZstdHeaderMeta {
    pub compressed_len: usize,
    pub level: u8,
    pub version: u32,
}

/// Parse the 8-byte OpenZFS ZSTD block header (`zfs_get_hdrmeta` in `include/sys/zstd/zstd.h`).
pub fn zfs_zstd_parse_header(src: &[u8]) -> Result<ZstdHeaderMeta, ZfsError> {
    if src.len() < ZFS_ZSTD_HEADER_SIZE {
        return Err(ZfsError::DecompressionFailed("zstd header truncated"));
    }
    let compressed_len = u32::from_be_bytes([src[0], src[1], src[2], src[3]]) as usize;
    let raw = u32::from_be_bytes([src[4], src[5], src[6], src[7]]);

    // Exact OpenZFS `zfs_get_hdrmeta` detection across all 4 historical byte layouts.
    let mut shift = 0u32;
    while shift < 4 {
        if ((raw >> (8 * shift)) & 0xff) == 0 {
            break;
        }
        shift += 1;
    }
    let (level, version) = match shift {
        0 => (
            ((raw >> 24) & 0xff) as u8,
            (raw.swap_bytes() >> 8) & 0x00ff_ffff,
        ),
        1 => ((raw & 0xff) as u8, raw.swap_bytes() & 0x00ff_ffff),
        2 => (((raw >> 24) & 0xff) as u8, raw & 0x00ff_ffff),
        3 => ((raw & 0xff) as u8, (raw >> 8) & 0x00ff_ffff),
        _ => (0, 0),
    };

    Ok(ZstdHeaderMeta {
        compressed_len,
        level,
        version,
    })
}

/// Decompress an OpenZFS ZSTD block (`zfs_zstdhdr_t` + RFC 8878 ZSTD frame) into `dst`.
pub fn zfs_zstd_decompress(src: &[u8], dst: &mut [u8]) -> Result<ZstdHeaderMeta, ZfsError> {
    let meta = zfs_zstd_parse_header(src)?;
    let frame_end = ZFS_ZSTD_HEADER_SIZE
        .checked_add(meta.compressed_len)
        .ok_or(ZfsError::DecompressionFailed("zstd c_len overflow"))?;
    if frame_end > src.len() {
        return Err(ZfsError::DecompressionFailed(
            "zstd c_len exceeds source buffer",
        ));
    }
    let decoded =
        zstd_decompress_magicless_frame(&src[ZFS_ZSTD_HEADER_SIZE..frame_end], dst.len())?;
    if decoded.len() != dst.len() {
        return Err(ZfsError::DecompressionFailed(
            "zstd decoded size does not match lsize",
        ));
    }
    dst.copy_from_slice(&decoded);
    Ok(meta)
}

/// Decompress a single standard RFC 8878 Zstandard frame (starting with the 4-byte magic
/// `0xFD2FB528`) into a `Vec<u8>`, capped at `max_output`.
pub fn zstd_decompress_frame(frame: &[u8], max_output: usize) -> Result<Vec<u8>, ZfsError> {
    if frame.len() < 5 {
        return Err(ZfsError::DecompressionFailed("zstd frame too short"));
    }
    let magic = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]);
    if magic != ZSTD_FRAME_MAGIC {
        return Err(ZfsError::DecompressionFailed("zstd bad frame magic"));
    }
    zstd_decompress_magicless_frame(&frame[4..], max_output)
}

/// Decompress a magicless RFC 8878 Zstandard frame (`ZSTD_f_zstd1_magicless`, used by OpenZFS)
/// starting directly at the `Frame_Header_Descriptor` byte.
pub fn zstd_decompress_magicless_frame(
    frame: &[u8],
    max_output: usize,
) -> Result<Vec<u8>, ZfsError> {
    if frame.is_empty() {
        return Err(ZfsError::DecompressionFailed("zstd frame too short"));
    }

    let fhd = frame[0];
    let fcs_flag = fhd >> 6;
    let single_segment = ((fhd >> 5) & 1) != 0;
    let unused_bit = (fhd >> 4) & 1;
    let reserved_bit = (fhd >> 3) & 1;
    let content_checksum = ((fhd >> 2) & 1) != 0;
    let dict_id_flag = fhd & 0x03;

    let _ = unused_bit;
    if reserved_bit != 0 {
        return Err(ZfsError::DecompressionFailed("zstd reserved FHD bit set"));
    }
    if dict_id_flag != 0 {
        return Err(ZfsError::DecompressionFailed(
            "zstd external dictionary not supported",
        ));
    }

    let mut pos = 1usize;
    if !single_segment {
        if pos >= frame.len() {
            return Err(ZfsError::DecompressionFailed(
                "zstd missing window descriptor",
            ));
        }
        pos += 1;
    }

    let fcs_size: usize = match (fcs_flag, single_segment) {
        (0, false) => 0,
        (0, true) => 1,
        (1, _) => 2,
        (2, _) => 4,
        (3, _) => 8,
        _ => unreachable!(),
    };
    if pos + fcs_size > frame.len() {
        return Err(ZfsError::DecompressionFailed(
            "zstd truncated frame content size",
        ));
    }
    let expected_fcs: Option<u64> = match fcs_size {
        0 => None,
        1 => Some(u64::from(frame[pos])),
        2 => Some(u64::from(u16::from_le_bytes([frame[pos], frame[pos + 1]])) + 256),
        4 => Some(u64::from(u32::from_le_bytes([
            frame[pos],
            frame[pos + 1],
            frame[pos + 2],
            frame[pos + 3],
        ]))),
        8 => Some(u64::from_le_bytes([
            frame[pos],
            frame[pos + 1],
            frame[pos + 2],
            frame[pos + 3],
            frame[pos + 4],
            frame[pos + 5],
            frame[pos + 6],
            frame[pos + 7],
        ])),
        _ => unreachable!(),
    };
    pos += fcs_size;

    if let Some(fcs) = expected_fcs
        && fcs > max_output as u64
    {
        return Err(ZfsError::DecompressionFailed(
            "zstd frame content size exceeds max_output",
        ));
    }

    let initial_cap =
        expected_fcs.map_or(max_output.min(16 * 1024), |v| (v as usize).min(max_output));
    let mut output = Vec::with_capacity(initial_cap);
    let mut state = FrameDecodeState::new();

    loop {
        if pos + 3 > frame.len() {
            return Err(ZfsError::DecompressionFailed("zstd truncated block header"));
        }
        let hdr = u32::from(frame[pos])
            | (u32::from(frame[pos + 1]) << 8)
            | (u32::from(frame[pos + 2]) << 16);
        pos += 3;

        let last_block = (hdr & 1) != 0;
        let block_type = (hdr >> 1) & 0x03;
        let block_size = (hdr >> 3) as usize;

        if block_size > MAX_BLOCK_SIZE {
            return Err(ZfsError::DecompressionFailed("zstd block exceeds 128 KiB"));
        }

        match block_type {
            0 => {
                // Raw_Block
                if pos + block_size > frame.len() || output.len() + block_size > max_output {
                    return Err(ZfsError::DecompressionFailed(
                        "zstd raw block out of bounds",
                    ));
                }
                output.extend_from_slice(&frame[pos..pos + block_size]);
                pos += block_size;
            }
            1 => {
                // RLE_Block
                if pos >= frame.len() || output.len() + block_size > max_output {
                    return Err(ZfsError::DecompressionFailed(
                        "zstd rle block out of bounds",
                    ));
                }
                let byte = frame[pos];
                pos += 1;
                output.resize(output.len() + block_size, byte);
            }
            2 => {
                // Compressed_Block
                if pos + block_size > frame.len() {
                    return Err(ZfsError::DecompressionFailed(
                        "zstd compressed block out of bounds",
                    ));
                }
                decode_compressed_block(
                    &frame[pos..pos + block_size],
                    &mut state,
                    &mut output,
                    max_output,
                )?;
                pos += block_size;
            }
            _ => {
                return Err(ZfsError::DecompressionFailed("zstd reserved block type"));
            }
        }

        if last_block {
            break;
        }
    }

    if content_checksum {
        if pos + 4 > frame.len() {
            return Err(ZfsError::DecompressionFailed(
                "zstd missing content checksum",
            ));
        }
        // Verify trailing 32-bit xxHash64 checksum (low 32 bits of XXH64(output, seed=0)).
        let stored =
            u32::from_le_bytes([frame[pos], frame[pos + 1], frame[pos + 2], frame[pos + 3]]);
        let computed = (xxh64(&output, 0) & 0xffff_ffff) as u32;
        if stored != computed {
            return Err(ZfsError::DecompressionFailed(
                "zstd content checksum mismatch",
            ));
        }
    }

    if let Some(fcs) = expected_fcs
        && output.len() as u64 != fcs
    {
        return Err(ZfsError::DecompressionFailed(
            "zstd output size mismatches frame content size",
        ));
    }

    Ok(output)
}

// ---------------------------------------------------------------------------
// Frame state (Huffman tree, FSE tables, repeat offsets)
// ---------------------------------------------------------------------------

struct FrameDecodeState {
    huff: Option<HuffTable>,
    ll_table: Option<FseTable>,
    of_table: Option<FseTable>,
    ml_table: Option<FseTable>,
    rep: [usize; 3],
}

impl FrameDecodeState {
    const fn new() -> Self {
        Self {
            huff: None,
            ll_table: None,
            of_table: None,
            ml_table: None,
            rep: [1, 4, 8],
        }
    }
}

fn decode_compressed_block(
    block: &[u8],
    state: &mut FrameDecodeState,
    output: &mut Vec<u8>,
    max_output: usize,
) -> Result<(), ZfsError> {
    let (literals, seq_offset) = decode_literals_section(block, &mut state.huff)?;
    if seq_offset > block.len() {
        return Err(ZfsError::DecompressionFailed(
            "zstd literals overflow block",
        ));
    }
    decode_sequences_section(&block[seq_offset..], &literals, state, output, max_output)
}

// ---------------------------------------------------------------------------
// Literals Section (Raw, RLE, Huffman Compressed & Treeless)
// ---------------------------------------------------------------------------

fn decode_literals_section(
    block: &[u8],
    cached_huff: &mut Option<HuffTable>,
) -> Result<(Vec<u8>, usize), ZfsError> {
    if block.is_empty() {
        return Err(ZfsError::DecompressionFailed("zstd empty compressed block"));
    }
    let b0 = block[0];
    let lit_type = b0 & 0x03;
    let size_format = (b0 >> 2) & 0x03;

    match lit_type {
        0 | 1 => {
            // Raw_Literals_Block (0) or RLE_Literals_Block (1)
            let (regen_size, hdr_len) = match size_format {
                0 | 2 => ((b0 >> 3) as usize, 1usize),
                1 => {
                    if block.len() < 2 {
                        return Err(ZfsError::DecompressionFailed("zstd truncated lit header"));
                    }
                    (((b0 >> 4) as usize) | ((block[1] as usize) << 4), 2usize)
                }
                3 => {
                    if block.len() < 3 {
                        return Err(ZfsError::DecompressionFailed("zstd truncated lit header"));
                    }
                    (
                        ((b0 >> 4) as usize)
                            | ((block[1] as usize) << 4)
                            | ((block[2] as usize) << 12),
                        3usize,
                    )
                }
                _ => unreachable!(),
            };
            if regen_size > MAX_BLOCK_SIZE {
                return Err(ZfsError::DecompressionFailed("zstd literals > 128 KiB"));
            }
            if lit_type == 0 {
                if hdr_len + regen_size > block.len() {
                    return Err(ZfsError::DecompressionFailed("zstd raw literals truncated"));
                }
                Ok((
                    block[hdr_len..hdr_len + regen_size].to_vec(),
                    hdr_len + regen_size,
                ))
            } else {
                if hdr_len >= block.len() {
                    return Err(ZfsError::DecompressionFailed("zstd rle literal missing"));
                }
                Ok((vec![block[hdr_len]; regen_size], hdr_len + 1))
            }
        }
        2 | 3 => {
            // Compressed_Literals_Block (2) or Treeless_Literals_Block (3)
            let (single_stream, regen_size, comp_size, hdr_len) = match size_format {
                0 | 1 => {
                    if block.len() < 3 {
                        return Err(ZfsError::DecompressionFailed(
                            "zstd truncated huff lit header",
                        ));
                    }
                    let v = u32::from(block[0])
                        | (u32::from(block[1]) << 8)
                        | (u32::from(block[2]) << 16);
                    let regen = ((v >> 4) & 0x3ff) as usize;
                    let comp = ((v >> 14) & 0x3ff) as usize;
                    (size_format == 0, regen, comp, 3usize)
                }
                2 => {
                    if block.len() < 4 {
                        return Err(ZfsError::DecompressionFailed(
                            "zstd truncated huff lit header",
                        ));
                    }
                    let v = u32::from_le_bytes([block[0], block[1], block[2], block[3]]);
                    let regen = ((v >> 4) & 0x3fff) as usize;
                    let comp = ((v >> 18) & 0x3fff) as usize;
                    (false, regen, comp, 4usize)
                }
                3 => {
                    if block.len() < 5 {
                        return Err(ZfsError::DecompressionFailed(
                            "zstd truncated huff lit header",
                        ));
                    }
                    let v = u64::from(block[0])
                        | (u64::from(block[1]) << 8)
                        | (u64::from(block[2]) << 16)
                        | (u64::from(block[3]) << 24)
                        | (u64::from(block[4]) << 32);
                    let regen = ((v >> 4) & 0x3_ffff) as usize;
                    let comp = ((v >> 22) & 0x3_ffff) as usize;
                    (false, regen, comp, 5usize)
                }
                _ => unreachable!(),
            };

            if regen_size > MAX_BLOCK_SIZE || hdr_len + comp_size > block.len() {
                return Err(ZfsError::DecompressionFailed(
                    "zstd compressed literals out of bounds",
                ));
            }
            let payload = &block[hdr_len..hdr_len + comp_size];
            let streams = if lit_type == 2 {
                let (table, consumed) = HuffTable::decode(payload)?;
                *cached_huff = Some(table);
                &payload[consumed..]
            } else {
                payload
            };

            let table = cached_huff.as_ref().ok_or(ZfsError::DecompressionFailed(
                "zstd treeless literals without prior huffman table",
            ))?;

            let mut out = Vec::with_capacity(regen_size);
            if single_stream {
                table.decode_stream(streams, regen_size, &mut out)?;
            } else {
                if streams.len() < 6 {
                    return Err(ZfsError::DecompressionFailed(
                        "zstd 4-stream jump table truncated",
                    ));
                }
                let s1 = u16::from_le_bytes([streams[0], streams[1]]) as usize;
                let s2 = u16::from_le_bytes([streams[2], streams[3]]) as usize;
                let s3 = u16::from_le_bytes([streams[4], streams[5]]) as usize;
                let o1 = 6usize;
                let o2 = o1
                    .checked_add(s1)
                    .ok_or(ZfsError::DecompressionFailed("zstd jump overflow"))?;
                let o3 = o2
                    .checked_add(s2)
                    .ok_or(ZfsError::DecompressionFailed("zstd jump overflow"))?;
                let o4 = o3
                    .checked_add(s3)
                    .ok_or(ZfsError::DecompressionFailed("zstd jump overflow"))?;
                if o4 > streams.len() {
                    return Err(ZfsError::DecompressionFailed(
                        "zstd 4-stream jump table out of bounds",
                    ));
                }
                let q = regen_size.div_ceil(4);
                let rem = regen_size
                    .checked_sub(3 * q)
                    .ok_or(ZfsError::DecompressionFailed(
                        "zstd 4-stream size underflow",
                    ))?;
                table.decode_stream(&streams[o1..o2], q, &mut out)?;
                table.decode_stream(&streams[o2..o3], q, &mut out)?;
                table.decode_stream(&streams[o3..o4], q, &mut out)?;
                table.decode_stream(&streams[o4..], rem, &mut out)?;
            }

            if out.len() != regen_size {
                return Err(ZfsError::DecompressionFailed(
                    "zstd huffman output length mismatch",
                ));
            }
            Ok((out, hdr_len + comp_size))
        }
        _ => unreachable!(),
    }
}

// ---------------------------------------------------------------------------
// Backward Bitstream Reader (RFC 8878 §4.1.1 / §4.2.2)
// ---------------------------------------------------------------------------

struct ReverseBitReader<'a> {
    data: &'a [u8],
    /// Total unread bits remaining in the stream (reads MSB -> LSB backwards).
    bits_remaining: usize,
}

impl<'a> ReverseBitReader<'a> {
    fn new(data: &'a [u8]) -> Result<Self, ZfsError> {
        if data.is_empty() {
            return Err(ZfsError::DecompressionFailed(
                "zstd empty reverse bitstream",
            ));
        }
        let last = *data.last().unwrap();
        if last == 0 {
            return Err(ZfsError::DecompressionFailed(
                "zstd reverse bitstream missing sentinel bit",
            ));
        }
        let leading_zeros = last.leading_zeros() as usize;
        // Total bits excluding the highest set sentinel bit (and padding above it).
        let bits_remaining = data.len() * 8 - 1 - leading_zeros;
        Ok(Self {
            data,
            bits_remaining,
        })
    }

    /// Read `n` bits (`0..=32`) from the current backward position (MSB-first into value).
    fn read_bits(&mut self, n: u8) -> Result<u32, ZfsError> {
        let n = n as usize;
        if n == 0 {
            return Ok(0);
        }
        if n > self.bits_remaining {
            return Err(ZfsError::DecompressionFailed(
                "zstd reverse bitstream underflow",
            ));
        }
        let mut val = 0u32;
        for _ in 0..n {
            self.bits_remaining -= 1;
            let byte_idx = self.bits_remaining / 8;
            let bit_idx = self.bits_remaining % 8;
            let bit = (self.data[byte_idx] >> bit_idx) & 1;
            val = (val << 1) | u32::from(bit);
        }
        Ok(val)
    }

    /// Read `n` bits, zero-padding if fewer than `n` bits remain (used for Huffman lookup).
    fn peek_bits_zero_padded(&self, n: u8) -> u32 {
        let n = n as usize;
        let mut val = 0u32;
        for i in 0..n {
            if i < self.bits_remaining {
                let pos = self.bits_remaining - 1 - i;
                let bit = (self.data[pos / 8] >> (pos % 8)) & 1;
                val = (val << 1) | u32::from(bit);
            } else {
                val <<= 1;
            }
        }
        val
    }

    fn consume_bits(&mut self, n: u8) -> Result<(), ZfsError> {
        let n = n as usize;
        if n > self.bits_remaining {
            return Err(ZfsError::DecompressionFailed(
                "zstd reverse bitstream over-consume",
            ));
        }
        self.bits_remaining -= n;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Huffman Table (RFC 8878 §4.2)
// ---------------------------------------------------------------------------

struct HuffTable {
    max_bits: u8,
    symbols: Vec<u8>,
    num_bits: Vec<u8>,
}

impl HuffTable {
    fn decode(src: &[u8]) -> Result<(Self, usize), ZfsError> {
        if src.is_empty() {
            return Err(ZfsError::DecompressionFailed(
                "zstd empty huffman description",
            ));
        }
        let hdr = src[0] as usize;
        let mut weights = Vec::new();

        let consumed: usize = if hdr >= 128 {
            let num_weights = hdr - 127;
            let bytes_needed = num_weights.div_ceil(2);
            if 1 + bytes_needed > src.len() {
                return Err(ZfsError::DecompressionFailed(
                    "zstd direct huffman weights truncated",
                ));
            }
            for i in 0..num_weights {
                let b = src[1 + i / 2];
                let w = if i % 2 == 0 { b >> 4 } else { b & 0x0f };
                weights.push(w);
            }
            1 + bytes_needed
        } else {
            let fse_size = hdr;
            if 1 + fse_size > src.len() {
                return Err(ZfsError::DecompressionFailed(
                    "zstd FSE huffman weights truncated",
                ));
            }
            let fse_payload = &src[1..1 + fse_size];
            let (fse_table, hdr_consumed) = FseTable::decode(fse_payload, MAX_WEIGHT_FSE_LOG, 12)?;
            if hdr_consumed >= fse_payload.len() {
                return Err(ZfsError::DecompressionFailed(
                    "zstd FSE huffman weights missing bitstream",
                ));
            }
            let mut br = ReverseBitReader::new(&fse_payload[hdr_consumed..])?;
            let mut st1 = br.read_bits(fse_table.accuracy_log)? as usize;
            let mut st2 = br.read_bits(fse_table.accuracy_log)? as usize;
            loop {
                if weights.len() >= 255 {
                    return Err(ZfsError::DecompressionFailed(
                        "zstd too many huffman weights",
                    ));
                }
                let e1 = fse_table.entry(st1)?;
                weights.push(e1.symbol);
                if br.bits_remaining < e1.num_bits as usize {
                    weights.push(fse_table.entry(st2)?.symbol);
                    break;
                }
                st1 = e1.baseline as usize + br.read_bits(e1.num_bits)? as usize;

                if weights.len() >= 255 {
                    return Err(ZfsError::DecompressionFailed(
                        "zstd too many huffman weights",
                    ));
                }
                let e2 = fse_table.entry(st2)?;
                weights.push(e2.symbol);
                if br.bits_remaining < e2.num_bits as usize {
                    weights.push(fse_table.entry(st1)?.symbol);
                    break;
                }
                st2 = e2.baseline as usize + br.read_bits(e2.num_bits)? as usize;
            }
            1 + fse_size
        };

        if weights.is_empty() || weights.len() > 255 {
            return Err(ZfsError::DecompressionFailed(
                "zstd invalid huffman weight count",
            ));
        }

        let mut weight_sum: u32 = 0;
        for &w in &weights {
            if w > MAX_HUFF_LOG {
                return Err(ZfsError::DecompressionFailed("zstd huffman weight > 11"));
            }
            if w > 0 {
                weight_sum = weight_sum.saturating_add(1u32 << (w - 1));
            }
        }
        if weight_sum == 0 {
            return Err(ZfsError::DecompressionFailed(
                "zstd zero huffman weight sum",
            ));
        }
        let table_log = (32 - weight_sum.leading_zeros()) as u8;
        if table_log == 0 || table_log > MAX_HUFF_LOG {
            return Err(ZfsError::DecompressionFailed(
                "zstd invalid huffman table_log",
            ));
        }
        let target = 1u32 << table_log;
        let rem = target - weight_sum;
        if rem == 0 || !rem.is_power_of_two() {
            return Err(ZfsError::DecompressionFailed(
                "zstd huffman weight sum not completable to power of 2",
            ));
        }
        let last_weight = (rem.trailing_zeros() + 1) as u8;
        weights.push(last_weight);

        // Build flat lookup table of size `1 << table_log`.
        let mut rank_count = [0usize; (MAX_HUFF_LOG as usize) + 2];
        for &w in &weights {
            rank_count[w as usize] += 1;
        }

        let table_size = 1usize << table_log;
        let mut symbols = vec![0u8; table_size];
        let mut num_bits = vec![0u8; table_size];

        let mut rank_start = [0usize; (MAX_HUFF_LOG as usize) + 2];
        let mut next_idx = 0usize;
        for w in 1..=(table_log as usize) {
            rank_start[w] = next_idx;
            next_idx += rank_count[w] * (1usize << (w - 1));
        }
        if next_idx != table_size {
            return Err(ZfsError::DecompressionFailed(
                "zstd huffman table fill mismatch",
            ));
        }

        for (sym, &w) in weights.iter().enumerate() {
            if w == 0 {
                continue;
            }
            let bits = table_log + 1 - w;
            let span = 1usize << (w - 1);
            let start = rank_start[w as usize];
            for i in 0..span {
                symbols[start + i] = sym as u8;
                num_bits[start + i] = bits;
            }
            rank_start[w as usize] += span;
        }

        Ok((
            Self {
                max_bits: table_log,
                symbols,
                num_bits,
            },
            consumed,
        ))
    }

    fn decode_stream(
        &self,
        stream: &[u8],
        expected_len: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), ZfsError> {
        let mut br = ReverseBitReader::new(stream)?;
        for _ in 0..expected_len {
            let idx = br.peek_bits_zero_padded(self.max_bits) as usize;
            let sym = self.symbols[idx];
            let nb = self.num_bits[idx];
            br.consume_bits(nb)?;
            out.push(sym);
        }
        if br.bits_remaining != 0 {
            return Err(ZfsError::DecompressionFailed(
                "zstd huffman stream trailing bits",
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// FSE Table (RFC 8878 §4.1)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct FseEntry {
    symbol: u8,
    num_bits: u8,
    baseline: u16,
}

#[derive(Debug, Clone)]
struct FseTable {
    accuracy_log: u8,
    entries: Vec<FseEntry>,
}

impl FseTable {
    fn rle(symbol: u8) -> Self {
        Self {
            accuracy_log: 0,
            entries: vec![FseEntry {
                symbol,
                num_bits: 0,
                baseline: 0,
            }],
        }
    }

    fn from_distribution(accuracy_log: u8, counts: &[i16]) -> Result<Self, ZfsError> {
        let table_size = 1usize << accuracy_log;
        let mut symbols = vec![0u8; table_size];
        let mut next_state = vec![0u16; counts.len()];
        let mut high_threshold = table_size;

        for (sym, &cnt) in counts.iter().enumerate() {
            if cnt == -1 {
                high_threshold =
                    high_threshold
                        .checked_sub(1)
                        .ok_or(ZfsError::DecompressionFailed(
                            "zstd fse high_threshold underflow",
                        ))?;
                symbols[high_threshold] = sym as u8;
                next_state[sym] = 1;
            } else if cnt > 0 {
                next_state[sym] = cnt as u16;
            }
        }

        let step = (table_size >> 1) + (table_size >> 3) + 3;
        let mask = table_size - 1;
        let mut pos = 0usize;

        for (sym, &cnt) in counts.iter().enumerate() {
            if cnt <= 0 {
                continue;
            }
            for _ in 0..(cnt as usize) {
                symbols[pos] = sym as u8;
                pos = (pos + step) & mask;
                while pos >= high_threshold {
                    pos = (pos + step) & mask;
                }
            }
        }
        if pos != 0 {
            return Err(ZfsError::DecompressionFailed(
                "zstd fse distribution spread mismatch",
            ));
        }

        let mut entries = Vec::with_capacity(table_size);
        for &sym in &symbols {
            let ns = next_state[sym as usize] as usize;
            next_state[sym as usize] = (ns + 1) as u16;
            let nb = accuracy_log - (usize::BITS as u8 - 1 - ns.leading_zeros() as u8);
            let baseline = ((ns << nb) - table_size) as u16;
            entries.push(FseEntry {
                symbol: sym,
                num_bits: nb,
                baseline,
            });
        }

        Ok(Self {
            accuracy_log,
            entries,
        })
    }

    /// Decode a normalized FSE distribution header from `src` (RFC 8878 §4.1.1).
    fn decode(src: &[u8], max_log: u8, max_symbol: usize) -> Result<(Self, usize), ZfsError> {
        if src.is_empty() {
            return Err(ZfsError::DecompressionFailed("zstd empty fse header"));
        }
        let mut bit_pos = 0usize;
        let read_le_bits = |pos: &mut usize, n: usize| -> Result<u32, ZfsError> {
            let mut v = 0u32;
            for i in 0..n {
                let byte_idx = *pos / 8;
                let bit_idx = *pos % 8;
                if byte_idx >= src.len() {
                    return Err(ZfsError::DecompressionFailed("zstd fse header truncated"));
                }
                let bit = (src[byte_idx] >> bit_idx) & 1;
                v |= u32::from(bit) << i;
                *pos += 1;
            }
            Ok(v)
        };

        let accuracy_log = (read_le_bits(&mut bit_pos, 4)? as u8) + 5;
        if accuracy_log > max_log {
            return Err(ZfsError::DecompressionFailed(
                "zstd fse accuracy_log exceeds max",
            ));
        }

        let mut remaining: i32 = (1i32 << accuracy_log) + 1;
        let mut threshold: i32 = 1i32 << accuracy_log;
        let mut nb_bits: usize = (accuracy_log as usize) + 1;
        let mut counts = Vec::new();
        let mut prev_was_zero = false;

        while remaining > 1 && counts.len() <= max_symbol {
            if prev_was_zero {
                loop {
                    let repeat = read_le_bits(&mut bit_pos, 2)? as usize;
                    for _ in 0..repeat {
                        if counts.len() > max_symbol {
                            return Err(ZfsError::DecompressionFailed(
                                "zstd fse zero repeat overflow",
                            ));
                        }
                        counts.push(0);
                    }
                    if repeat < 3 {
                        break;
                    }
                }
                if counts.len() > max_symbol {
                    break;
                }
            }

            let max = (2 * threshold - 1) - remaining;
            let low = read_le_bits(&mut bit_pos, nb_bits - 1)? as i32;
            let val = if low < max {
                low
            } else {
                let hi = read_le_bits(&mut bit_pos, 1)? as i32;
                let full = low | (hi << (nb_bits - 1));
                if full >= threshold { full - max } else { full }
            };

            let count = val - 1;
            if count == -1 {
                remaining -= 1;
            } else {
                remaining -= count;
            }
            if remaining < 1 {
                return Err(ZfsError::DecompressionFailed(
                    "zstd fse distribution sum overflow",
                ));
            }
            counts.push(count as i16);
            prev_was_zero = count == 0;

            while remaining < threshold && nb_bits > 1 {
                nb_bits -= 1;
                threshold >>= 1;
            }
        }

        if remaining != 1 {
            return Err(ZfsError::DecompressionFailed(
                "zstd fse distribution incomplete",
            ));
        }

        let bytes_consumed = bit_pos.div_ceil(8);
        let table = Self::from_distribution(accuracy_log, &counts)?;
        Ok((table, bytes_consumed))
    }

    #[inline]
    fn entry(&self, state: usize) -> Result<FseEntry, ZfsError> {
        self.entries
            .get(state)
            .copied()
            .ok_or(ZfsError::DecompressionFailed("zstd fse state out of range"))
    }
}

// ---------------------------------------------------------------------------
// Predefined RFC 8878 §3.1.1.3.2.2 Distributions & Extra-Bit Tables
// ---------------------------------------------------------------------------

const LL_DEFAULT_DIST: [i16; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1,
];

const ML_DEFAULT_DIST: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];

const OF_DEFAULT_DIST: [i16; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];

const LL_BASELINES: [u32; 36] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64,
    128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
];
const LL_EXTRA_BITS: [u8; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];

const ML_BASELINES: [u32; 53] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027,
    2051, 4099, 8195, 16387, 32771, 65539,
];
const ML_EXTRA_BITS: [u8; 53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];

// ---------------------------------------------------------------------------
// Sequences Section Execution (RFC 8878 §3.1.1.3.2 & §3.1.1.4)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn load_seq_table(
    mode: u8,
    src: &[u8],
    pos: &mut usize,
    cached: &mut Option<FseTable>,
    default_log: u8,
    default_dist: &[i16],
    max_log: u8,
    max_symbol: usize,
) -> Result<(), ZfsError> {
    match mode {
        0 => {
            *cached = Some(FseTable::from_distribution(default_log, default_dist)?);
            Ok(())
        }
        1 => {
            if *pos >= src.len() {
                return Err(ZfsError::DecompressionFailed("zstd truncated RLE seq mode"));
            }
            let sym = src[*pos];
            *pos += 1;
            if sym as usize > max_symbol {
                return Err(ZfsError::DecompressionFailed(
                    "zstd RLE symbol out of range",
                ));
            }
            *cached = Some(FseTable::rle(sym));
            Ok(())
        }
        2 => {
            let (tbl, consumed) = FseTable::decode(&src[*pos..], max_log, max_symbol)?;
            *pos += consumed;
            *cached = Some(tbl);
            Ok(())
        }
        3 => {
            if cached.is_none() {
                return Err(ZfsError::DecompressionFailed(
                    "zstd repeat mode without prior FSE table",
                ));
            }
            Ok(())
        }
        _ => unreachable!(),
    }
}

fn decode_sequences_section(
    sec: &[u8],
    literals: &[u8],
    state: &mut FrameDecodeState,
    output: &mut Vec<u8>,
    max_output: usize,
) -> Result<(), ZfsError> {
    if sec.is_empty() {
        return Err(ZfsError::DecompressionFailed(
            "zstd empty sequences section",
        ));
    }
    let mut pos = 0usize;
    let b0 = sec[pos] as usize;
    pos += 1;

    let num_sequences = if b0 == 0 {
        0
    } else if b0 < 128 {
        b0
    } else if b0 < 255 {
        if pos >= sec.len() {
            return Err(ZfsError::DecompressionFailed(
                "zstd truncated sequence count",
            ));
        }
        let b1 = sec[pos] as usize;
        pos += 1;
        ((b0 - 128) << 8) + b1
    } else {
        if pos + 2 > sec.len() {
            return Err(ZfsError::DecompressionFailed(
                "zstd truncated sequence count",
            ));
        }
        let b1 = sec[pos] as usize;
        let b2 = sec[pos + 1] as usize;
        pos += 2;
        b1 + (b2 << 8) + 0x7f00
    };

    if num_sequences == 0 {
        if output.len() + literals.len() > max_output {
            return Err(ZfsError::DecompressionFailed(
                "zstd output exceeds max_output",
            ));
        }
        output.extend_from_slice(literals);
        return Ok(());
    }

    if pos >= sec.len() {
        return Err(ZfsError::DecompressionFailed(
            "zstd missing sequence compression modes",
        ));
    }
    let modes = sec[pos];
    pos += 1;
    if (modes & 0x03) != 0 {
        return Err(ZfsError::DecompressionFailed(
            "zstd reserved sequence mode bits non-zero",
        ));
    }

    let ll_mode = (modes >> 6) & 0x03;
    let of_mode = (modes >> 4) & 0x03;
    let ml_mode = (modes >> 2) & 0x03;

    load_seq_table(
        ll_mode,
        sec,
        &mut pos,
        &mut state.ll_table,
        6,
        &LL_DEFAULT_DIST,
        MAX_FSE_LOG,
        35,
    )?;
    load_seq_table(
        of_mode,
        sec,
        &mut pos,
        &mut state.of_table,
        5,
        &OF_DEFAULT_DIST,
        MAX_OF_FSE_LOG,
        31,
    )?;
    load_seq_table(
        ml_mode,
        sec,
        &mut pos,
        &mut state.ml_table,
        6,
        &ML_DEFAULT_DIST,
        MAX_FSE_LOG,
        52,
    )?;

    let ll_tbl = state.ll_table.as_ref().unwrap();
    let of_tbl = state.of_table.as_ref().unwrap();
    let ml_tbl = state.ml_table.as_ref().unwrap();

    let mut br = ReverseBitReader::new(&sec[pos..])?;
    let mut ll_state = br.read_bits(ll_tbl.accuracy_log)? as usize;
    let mut of_state = br.read_bits(of_tbl.accuracy_log)? as usize;
    let mut ml_state = br.read_bits(ml_tbl.accuracy_log)? as usize;

    let mut lit_pos = 0usize;

    for seq_idx in 0..num_sequences {
        let ll_e = ll_tbl.entry(ll_state)?;
        let of_e = of_tbl.entry(of_state)?;
        let ml_e = ml_tbl.entry(ml_state)?;

        let ll_code = ll_e.symbol as usize;
        let of_code = of_e.symbol;
        let ml_code = ml_e.symbol as usize;

        if ll_code >= LL_BASELINES.len() || ml_code >= ML_BASELINES.len() || of_code > 31 {
            return Err(ZfsError::DecompressionFailed(
                "zstd sequence symbol code out of range",
            ));
        }

        // RFC 8878 §3.1.1.3.2.1.2: Read extra bits in order: OF -> ML -> LL.
        let of_extra = br.read_bits(of_code)?;
        let ml_extra = br.read_bits(ML_EXTRA_BITS[ml_code])?;
        let ll_extra = br.read_bits(LL_EXTRA_BITS[ll_code])?;

        let lit_len = (LL_BASELINES[ll_code] + ll_extra) as usize;
        let match_len = (ML_BASELINES[ml_code] + ml_extra) as usize;
        let offset_value = ((1u32 << of_code) + of_extra) as usize;

        // Update FSE states for next sequence in order: LL -> ML -> OF.
        if seq_idx + 1 < num_sequences {
            ll_state = ll_e.baseline as usize + br.read_bits(ll_e.num_bits)? as usize;
            ml_state = ml_e.baseline as usize + br.read_bits(ml_e.num_bits)? as usize;
            of_state = of_e.baseline as usize + br.read_bits(of_e.num_bits)? as usize;
        }

        // Resolve offset using repeat-offset history (RFC 8878 §3.1.1.5).
        let offset = if offset_value > 3 {
            let off = offset_value - 3;
            state.rep[2] = state.rep[1];
            state.rep[1] = state.rep[0];
            state.rep[0] = off;
            off
        } else {
            let rep_idx = if lit_len == 0 {
                offset_value
            } else {
                offset_value - 1
            };
            if rep_idx == 3 {
                let off = state.rep[0]
                    .checked_sub(1)
                    .ok_or(ZfsError::DecompressionFailed(
                        "zstd repeat offset underflow",
                    ))?;
                if off == 0 {
                    return Err(ZfsError::DecompressionFailed("zstd zero repeat offset"));
                }
                state.rep[2] = state.rep[1];
                state.rep[1] = state.rep[0];
                state.rep[0] = off;
                off
            } else {
                let off = state.rep[rep_idx];
                if rep_idx == 2 {
                    state.rep[2] = state.rep[1];
                    state.rep[1] = state.rep[0];
                    state.rep[0] = off;
                } else if rep_idx == 1 {
                    state.rep[1] = state.rep[0];
                    state.rep[0] = off;
                }
                off
            }
        };

        // Copy literals.
        let lit_end = lit_pos
            .checked_add(lit_len)
            .ok_or(ZfsError::DecompressionFailed(
                "zstd literal length overflow",
            ))?;
        if lit_end > literals.len() || output.len() + lit_len > max_output {
            return Err(ZfsError::DecompressionFailed(
                "zstd sequence literals out of bounds",
            ));
        }
        output.extend_from_slice(&literals[lit_pos..lit_end]);
        lit_pos = lit_end;

        // Copy match bytes (supporting overlapping offset < match_len).
        if offset == 0 || offset > output.len() || output.len() + match_len > max_output {
            return Err(ZfsError::DecompressionFailed(
                "zstd sequence match out of bounds",
            ));
        }
        let start = output.len() - offset;
        for copy_from in start..start + match_len {
            let b = output[copy_from];
            output.push(b);
        }
    }

    if br.bits_remaining != 0 {
        return Err(ZfsError::DecompressionFailed(
            "zstd sequence bitstream trailing bits",
        ));
    }

    // Trailing literals after the last sequence.
    let rem_lits = &literals[lit_pos..];
    if output.len() + rem_lits.len() > max_output {
        return Err(ZfsError::DecompressionFailed(
            "zstd trailing literals exceed max_output",
        ));
    }
    output.extend_from_slice(rem_lits);
    Ok(())
}

// ---------------------------------------------------------------------------
// XXH64 (used only for optional RFC 8878 Content_Checksum verification)
// ---------------------------------------------------------------------------

const XXH_PRIME64_1: u64 = 0x9E37_79B1_85EB_CA87;
const XXH_PRIME64_2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const XXH_PRIME64_3: u64 = 0x1656_67B1_9E37_79F9;
const XXH_PRIME64_4: u64 = 0x85EB_CA77_C2B2_AE63;
const XXH_PRIME64_5: u64 = 0x27D4_EB2F_1656_67C5;

#[inline]
fn xxh64_round(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(XXH_PRIME64_2))
        .rotate_left(31)
        .wrapping_mul(XXH_PRIME64_1)
}

#[inline]
fn xxh64_merge_round(acc: u64, val: u64) -> u64 {
    (acc ^ xxh64_round(0, val))
        .wrapping_mul(XXH_PRIME64_1)
        .wrapping_add(XXH_PRIME64_4)
}

fn xxh64(data: &[u8], seed: u64) -> u64 {
    let mut pos = 0usize;
    let mut h64: u64;

    if data.len() >= 32 {
        let mut v1 = seed.wrapping_add(XXH_PRIME64_1).wrapping_add(XXH_PRIME64_2);
        let mut v2 = seed.wrapping_add(XXH_PRIME64_2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(XXH_PRIME64_1);

        while pos + 32 <= data.len() {
            let l1 = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
            let l2 = u64::from_le_bytes(data[pos + 8..pos + 16].try_into().unwrap());
            let l3 = u64::from_le_bytes(data[pos + 16..pos + 24].try_into().unwrap());
            let l4 = u64::from_le_bytes(data[pos + 24..pos + 32].try_into().unwrap());
            v1 = xxh64_round(v1, l1);
            v2 = xxh64_round(v2, l2);
            v3 = xxh64_round(v3, l3);
            v4 = xxh64_round(v4, l4);
            pos += 32;
        }

        h64 = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        h64 = xxh64_merge_round(h64, v1);
        h64 = xxh64_merge_round(h64, v2);
        h64 = xxh64_merge_round(h64, v3);
        h64 = xxh64_merge_round(h64, v4);
    } else {
        h64 = seed.wrapping_add(XXH_PRIME64_5);
    }

    h64 = h64.wrapping_add(data.len() as u64);

    while pos + 8 <= data.len() {
        let k1 = xxh64_round(
            0,
            u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap()),
        );
        h64 ^= k1;
        h64 = h64
            .rotate_left(27)
            .wrapping_mul(XXH_PRIME64_1)
            .wrapping_add(XXH_PRIME64_4);
        pos += 8;
    }

    if pos + 4 <= data.len() {
        let lane = u64::from(u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()));
        h64 ^= lane.wrapping_mul(XXH_PRIME64_1);
        h64 = h64
            .rotate_left(23)
            .wrapping_mul(XXH_PRIME64_2)
            .wrapping_add(XXH_PRIME64_3);
        pos += 4;
    }

    while pos < data.len() {
        h64 ^= u64::from(data[pos]).wrapping_mul(XXH_PRIME64_5);
        h64 = h64.rotate_left(11).wrapping_mul(XXH_PRIME64_1);
        pos += 1;
    }

    h64 ^= h64 >> 33;
    h64 = h64.wrapping_mul(XXH_PRIME64_2);
    h64 ^= h64 >> 29;
    h64 = h64.wrapping_mul(XXH_PRIME64_3);
    h64 ^= h64 >> 32;
    h64
}
