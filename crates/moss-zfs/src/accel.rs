//! Trait-injected cryptographic and checksum acceleration hooks (`ZfsAccel`).
//!
//! Keeps `moss-zfs` 100% `#![forbid(unsafe_code)]`, `#![no_std]`, and
//! dependency-free while allowing external crates such as `moss-zfs-simd` to
//! inject hardware-accelerated Fletcher-4, SHA-256, BLAKE3, and AES-GCM kernels.

use crate::checksum::{
    ZioCksum, blake3_hash, blake3_keyed_hash, fletcher4_byteswap, fletcher4_native, sha256_digest,
    zio_checksum_blake3_byteswap, zio_checksum_blake3_native, zio_checksum_sha256,
};
use crate::crypto::{aes_gcm_decrypt, aes_gcm_encrypt};
use crate::error::ZfsError;

/// Hardware/SIMD acceleration hook interface consumed by `moss-zfs` pipelines.
///
/// Every method defaults to the portable `#![forbid(unsafe_code)]` scalar
/// implementation in `moss-zfs`. Implementations MUST be bit-for-bit identical
/// to [`ScalarAccel`] and preserve all fail-closed error semantics.
pub trait ZfsAccel {
    /// Compute native-endian OpenZFS Fletcher-4 checksum.
    fn fletcher4_native(&self, data: &[u8]) -> Result<ZioCksum, ZfsError> {
        fletcher4_native(data)
    }

    /// Compute byteswapped OpenZFS Fletcher-4 checksum.
    fn fletcher4_byteswap(&self, data: &[u8]) -> Result<ZioCksum, ZfsError> {
        fletcher4_byteswap(data)
    }

    /// Compute raw 32-byte FIPS 180-4 SHA-256 digest.
    fn sha256_digest(&self, data: &[u8]) -> [u8; 32] {
        sha256_digest(data)
    }

    /// Compute OpenZFS `ZIO_CHECKSUM_SHA256`.
    fn zio_checksum_sha256(&self, data: &[u8]) -> ZioCksum {
        zio_checksum_sha256(data)
    }

    /// Compute unkeyed 32-byte BLAKE3 digest.
    fn blake3_hash(&self, data: &[u8]) -> [u8; 32] {
        blake3_hash(data)
    }

    /// Compute keyed 32-byte BLAKE3 digest.
    fn blake3_keyed_hash(&self, key: &[u8; 32], data: &[u8]) -> [u8; 32] {
        blake3_keyed_hash(key, data)
    }

    /// Compute native-endian OpenZFS `ZIO_CHECKSUM_BLAKE3`.
    fn zio_checksum_blake3_native(&self, salt: &[u8; 32], data: &[u8]) -> ZioCksum {
        zio_checksum_blake3_native(salt, data)
    }

    /// Compute byteswapped OpenZFS `ZIO_CHECKSUM_BLAKE3`.
    fn zio_checksum_blake3_byteswap(&self, salt: &[u8; 32], data: &[u8]) -> ZioCksum {
        zio_checksum_blake3_byteswap(salt, data)
    }

    /// Encrypt and authenticate with AES-GCM (128/192/256-bit key).
    fn aes_gcm_encrypt(
        &self,
        key: &[u8],
        iv: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
        ciphertext_out: &mut [u8],
    ) -> Result<[u8; 16], ZfsError> {
        aes_gcm_encrypt(key, iv, aad, plaintext, ciphertext_out)
    }

    /// Authenticate and decrypt with AES-GCM (fail-closed: wipes `plaintext_out` on mismatch).
    fn aes_gcm_decrypt(
        &self,
        key: &[u8],
        iv: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; 16],
        plaintext_out: &mut [u8],
    ) -> Result<(), ZfsError> {
        aes_gcm_decrypt(key, iv, aad, ciphertext, tag, plaintext_out)
    }
}

/// Default portable `#![forbid(unsafe_code)]` scalar implementation of [`ZfsAccel`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScalarAccel;

impl ZfsAccel for ScalarAccel {}

impl<T: ZfsAccel + ?Sized> ZfsAccel for &T {
    fn fletcher4_native(&self, data: &[u8]) -> Result<ZioCksum, ZfsError> {
        (**self).fletcher4_native(data)
    }

    fn fletcher4_byteswap(&self, data: &[u8]) -> Result<ZioCksum, ZfsError> {
        (**self).fletcher4_byteswap(data)
    }

    fn sha256_digest(&self, data: &[u8]) -> [u8; 32] {
        (**self).sha256_digest(data)
    }

    fn zio_checksum_sha256(&self, data: &[u8]) -> ZioCksum {
        (**self).zio_checksum_sha256(data)
    }

    fn blake3_hash(&self, data: &[u8]) -> [u8; 32] {
        (**self).blake3_hash(data)
    }

    fn blake3_keyed_hash(&self, key: &[u8; 32], data: &[u8]) -> [u8; 32] {
        (**self).blake3_keyed_hash(key, data)
    }

    fn zio_checksum_blake3_native(&self, salt: &[u8; 32], data: &[u8]) -> ZioCksum {
        (**self).zio_checksum_blake3_native(salt, data)
    }

    fn zio_checksum_blake3_byteswap(&self, salt: &[u8; 32], data: &[u8]) -> ZioCksum {
        (**self).zio_checksum_blake3_byteswap(salt, data)
    }

    fn aes_gcm_encrypt(
        &self,
        key: &[u8],
        iv: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
        ciphertext_out: &mut [u8],
    ) -> Result<[u8; 16], ZfsError> {
        (**self).aes_gcm_encrypt(key, iv, aad, plaintext, ciphertext_out)
    }

    fn aes_gcm_decrypt(
        &self,
        key: &[u8],
        iv: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; 16],
        plaintext_out: &mut [u8],
    ) -> Result<(), ZfsError> {
        (**self).aes_gcm_decrypt(key, iv, aad, ciphertext, tag, plaintext_out)
    }
}
