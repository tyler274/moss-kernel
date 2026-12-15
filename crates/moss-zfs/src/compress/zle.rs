//! Pure-Rust `no_std` OpenZFS Zero-Length Encoding (ZLE) decompression (`module/zfs/zle.c`).

use crate::error::ZfsError;

/// Default OpenZFS ZLE threshold (`n = 64` in `zio_compress_table[ZIO_COMPRESS_ZLE]`).
pub const ZLE_DEFAULT_N: usize = 64;

/// Decompress an OpenZFS ZLE block into `dst` using the default threshold (`n = 64`).
///
/// Exact OpenZFS `zfs_zle_decompress_buf` semantics:
/// - Read byte `b`; `len = 1 + b`.
/// - If `len <= n`: copy `len` literal bytes from `src` to `dst`.
/// - If `len > n`: emit `len - n` zero bytes to `dst`.
/// - Must fill `dst` completely (`dp == dst.len()`).
pub fn zfs_zle_decompress(src: &[u8], dst: &mut [u8]) -> Result<(), ZfsError> {
    zfs_zle_decompress_with_n(src, dst, ZLE_DEFAULT_N)
}

/// Decompress an OpenZFS ZLE block with an explicit parameter `n` (`1..=255`).
pub fn zfs_zle_decompress_with_n(src: &[u8], dst: &mut [u8], n: usize) -> Result<(), ZfsError> {
    if n == 0 || n >= 256 {
        return Err(ZfsError::DecompressionFailed("invalid zle parameter n"));
    }
    let mut sp = 0usize;
    let mut dp = 0usize;

    while sp < src.len() && dp < dst.len() {
        let len = 1usize + (src[sp] as usize);
        sp += 1;
        if len <= n {
            let src_end = sp
                .checked_add(len)
                .ok_or(ZfsError::DecompressionFailed("zle literal src overflow"))?;
            let dst_end = dp
                .checked_add(len)
                .ok_or(ZfsError::DecompressionFailed("zle literal dst overflow"))?;
            if src_end > src.len() || dst_end > dst.len() {
                return Err(ZfsError::DecompressionFailed(
                    "zle literal run out of bounds",
                ));
            }
            dst[dp..dst_end].copy_from_slice(&src[sp..src_end]);
            sp = src_end;
            dp = dst_end;
        } else {
            let zero_len = len - n;
            let dst_end = dp
                .checked_add(zero_len)
                .ok_or(ZfsError::DecompressionFailed("zle zero dst overflow"))?;
            if dst_end > dst.len() {
                return Err(ZfsError::DecompressionFailed("zle zero run exceeds dst"));
            }
            dst[dp..dst_end].fill(0);
            dp = dst_end;
        }
    }

    if dp != dst.len() {
        return Err(ZfsError::DecompressionFailed(
            "zle output shorter than lsize",
        ));
    }
    Ok(())
}
