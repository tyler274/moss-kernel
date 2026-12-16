//! Pure-Rust `no_std` OpenZFS decompression (`lz4`, `zle`, `zstd`, `empty`, `off`).

pub mod lz4;
pub mod zle;
pub mod zstd;

use alloc::vec;
use alloc::vec::Vec;

use crate::blkptr::CompressionAlgo;
use crate::error::ZfsError;

pub use self::lz4::{lz4_decompress_block, zfs_lz4_decompress};
pub use self::zle::{ZLE_DEFAULT_N, zfs_zle_decompress};
pub use self::zstd::{
    ZstdHeaderMeta, zfs_zstd_decompress, zfs_zstd_parse_header, zstd_decompress_frame,
};

/// Decompress a non-ZSTD OpenZFS block payload (`src`) into caller-supplied `dst`
/// without heap allocation.
pub fn decompress_basic_into(
    algo: CompressionAlgo,
    src: &[u8],
    dst: &mut [u8],
) -> Result<(), ZfsError> {
    match algo {
        CompressionAlgo::Off | CompressionAlgo::Inherit | CompressionAlgo::On => {
            if src.len() < dst.len() {
                return Err(ZfsError::DecompressionFailed(
                    "uncompressed source shorter than lsize",
                ));
            }
            dst.copy_from_slice(&src[..dst.len()]);
            Ok(())
        }
        CompressionAlgo::Empty => {
            dst.fill(0);
            Ok(())
        }
        CompressionAlgo::Lz4 => zfs_lz4_decompress(src, dst),
        CompressionAlgo::Zle => zfs_zle_decompress(src, dst),
        other => Err(ZfsError::UnsupportedCompression(other as u8)),
    }
}

/// Decompress an OpenZFS block payload (`src`) into an exact `lsize`-byte buffer
/// according to `algo`.
pub fn decompress(algo: CompressionAlgo, src: &[u8], lsize: usize) -> Result<Vec<u8>, ZfsError> {
    let mut dst = vec![0u8; lsize];
    if algo == CompressionAlgo::Zstd {
        zfs_zstd_decompress(src, &mut dst)?;
    } else {
        decompress_basic_into(algo, src, &mut dst)?;
    }
    Ok(dst)
}
