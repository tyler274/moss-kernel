//! Pure-Rust `no_std` OpenZFS LZ4 decompression (`module/zfs/lz4_zfs.c`).
//!
//! OpenZFS prefixes every LZ4-compressed block with a 4-byte big-endian
//! compressed payload length (`bufsiz`), followed by `bufsiz` bytes of raw
//! LZ4 block data that must expand to exactly `dst.len()` (`lsize`) bytes.

use crate::error::ZfsError;

/// Decompress an OpenZFS LZ4 block (4-byte BE length prefix + raw LZ4 block)
/// into `dst`. Fails if the decompressed output does not match `dst.len()`.
pub fn zfs_lz4_decompress(src: &[u8], dst: &mut [u8]) -> Result<(), ZfsError> {
    if src.len() < 4 {
        return Err(ZfsError::DecompressionFailed("lz4 header truncated"));
    }
    let comp_len = u32::from_be_bytes([src[0], src[1], src[2], src[3]]) as usize;
    let payload_end = 4usize
        .checked_add(comp_len)
        .ok_or(ZfsError::DecompressionFailed("lz4 length overflow"))?;
    if payload_end > src.len() {
        return Err(ZfsError::DecompressionFailed(
            "lz4 compressed length exceeds source buffer",
        ));
    }
    let decoded = lz4_decompress_block(&src[4..payload_end], dst)?;
    if decoded != dst.len() {
        return Err(ZfsError::DecompressionFailed(
            "lz4 decoded length does not match lsize",
        ));
    }
    Ok(())
}

/// Decompress a raw LZ4 block into `dst`, returning the number of decoded bytes.
///
/// Strictly bounds-checked and panic-free on arbitrary input.
pub fn lz4_decompress_block(src: &[u8], dst: &mut [u8]) -> Result<usize, ZfsError> {
    let mut sp = 0usize;
    let mut dp = 0usize;

    while sp < src.len() {
        let token = src[sp];
        sp += 1;

        // Literal length
        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                if sp >= src.len() {
                    return Err(ZfsError::DecompressionFailed(
                        "lz4 truncated literal length extension",
                    ));
                }
                let b = src[sp];
                sp += 1;
                lit_len = lit_len
                    .checked_add(b as usize)
                    .ok_or(ZfsError::DecompressionFailed("lz4 literal length overflow"))?;
                if b != 255 {
                    break;
                }
            }
        }

        let lit_end = sp
            .checked_add(lit_len)
            .ok_or(ZfsError::DecompressionFailed("lz4 literal end overflow"))?;
        let dst_lit_end = dp
            .checked_add(lit_len)
            .ok_or(ZfsError::DecompressionFailed("lz4 dst literal overflow"))?;
        if lit_end > src.len() || dst_lit_end > dst.len() {
            return Err(ZfsError::DecompressionFailed(
                "lz4 literal copy out of bounds",
            ));
        }
        dst[dp..dst_lit_end].copy_from_slice(&src[sp..lit_end]);
        sp = lit_end;
        dp = dst_lit_end;

        // End of block is reached immediately after the final literal sequence.
        if sp == src.len() {
            break;
        }

        // 2-byte little-endian match offset (must be non-zero and within output so far).
        if sp + 2 > src.len() {
            return Err(ZfsError::DecompressionFailed("lz4 truncated match offset"));
        }
        let offset = u16::from_le_bytes([src[sp], src[sp + 1]]) as usize;
        sp += 2;
        if offset == 0 || offset > dp {
            return Err(ZfsError::DecompressionFailed("lz4 invalid match offset"));
        }

        // Match length (minmatch = 4)
        let mut match_len = ((token & 0x0f) as usize) + 4;
        if (token & 0x0f) == 15 {
            loop {
                if sp >= src.len() {
                    return Err(ZfsError::DecompressionFailed(
                        "lz4 truncated match length extension",
                    ));
                }
                let b = src[sp];
                sp += 1;
                match_len = match_len
                    .checked_add(b as usize)
                    .ok_or(ZfsError::DecompressionFailed("lz4 match length overflow"))?;
                if b != 255 {
                    break;
                }
            }
        }

        let dst_match_end = dp
            .checked_add(match_len)
            .ok_or(ZfsError::DecompressionFailed("lz4 dst match overflow"))?;
        if dst_match_end > dst.len() {
            return Err(ZfsError::DecompressionFailed("lz4 match exceeds dst"));
        }

        // Byte-by-byte copy preserves overlapping RLE matches (offset < match_len).
        let mut copy_src = dp - offset;
        while dp < dst_match_end {
            dst[dp] = dst[copy_src];
            dp += 1;
            copy_src += 1;
        }
    }

    Ok(dp)
}
