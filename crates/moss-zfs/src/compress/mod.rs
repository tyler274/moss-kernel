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

/// Decompress an OpenZFS block payload (`src`) into an exact `lsize`-byte buffer
/// according to `algo`.
pub fn decompress(algo: CompressionAlgo, src: &[u8], lsize: usize) -> Result<Vec<u8>, ZfsError> {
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
        CompressionAlgo::Lz4 => {
            let mut dst = vec![0u8; lsize];
            zfs_lz4_decompress(src, &mut dst)?;
            Ok(dst)
        }
        CompressionAlgo::Zle => {
            let mut dst = vec![0u8; lsize];
            zfs_zle_decompress(src, &mut dst)?;
            Ok(dst)
        }
        CompressionAlgo::Zstd => {
            let mut dst = vec![0u8; lsize];
            zfs_zstd_decompress(src, &mut dst)?;
            Ok(dst)
        }
        other => Err(ZfsError::UnsupportedCompression(other as u8)),
    }
}
