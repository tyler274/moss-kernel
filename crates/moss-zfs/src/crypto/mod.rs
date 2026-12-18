//! Native OpenZFS encryption (`aes-256-gcm` / `aes-192-gcm` / `aes-128-gcm`),
//! key derivation (`PBKDF2-HMAC-SHA1`, `HKDF-SHA512`, `HKDF-SHA256`), `dsl_crypto_key_t`
//! unwrapping, dnode/normal block decryption, and `objset_phys_t` HMAC verification.
//!
//! Matches OpenZFS 2.4.4 `module/os/linux/zfs/zio_crypt.c`, `module/zfs/hkdf.c`,
//! and `lib/libzfs/libzfs_crypto.c`.

pub mod aes_gcm;
pub mod sha1;
pub mod sha512;

use alloc::vec;
use alloc::vec::Vec;

use crate::accel::{ScalarAccel, ZfsAccel};
use crate::blkptr::{Blkptr, DMU_OT_OBJSET, SPA_MINBLOCKSIZE, dmu_ot_is_encrypted};
use crate::checksum::Endianness;
use crate::error::ZfsError;

pub use self::aes_gcm::{aes_gcm_decrypt, aes_gcm_encrypt, ct_eq_16, ct_eq_32};
pub use self::sha1::{Sha1, hmac_sha1, pbkdf2_hmac_sha1, sha1_digest};
pub use self::sha512::{
    HmacSha512, Sha512, hkdf_sha256, hkdf_sha512, hmac_sha256, hmac_sha512, sha512_digest,
};

/// OpenZFS wrapping key length (`WRAPPING_KEY_LEN = 32` bytes).
pub const WRAPPING_KEY_LEN: usize = 32;
/// OpenZFS AES-GCM IV length (`ZIO_DATA_IV_LEN = 12` bytes).
pub const ZIO_DATA_IV_LEN: usize = 12;
/// OpenZFS per-block HKDF salt length (`ZIO_DATA_SALT_LEN = 8` bytes).
pub const ZIO_DATA_SALT_LEN: usize = 8;
/// OpenZFS AES-GCM MAC length (`ZIO_DATA_MAC_LEN = 16` bytes).
pub const ZIO_DATA_MAC_LEN: usize = 16;
/// OpenZFS HMAC-SHA512 key length (`SHA512_HMAC_KEYLEN = 64` bytes).
pub const SHA512_HMAC_KEYLEN: usize = 64;
/// OpenZFS `objset_phys_t` MAC length (`ZIO_OBJSET_MAC_LEN = 32` bytes).
pub const ZIO_OBJSET_MAC_LEN: usize = 32;
/// Current OpenZFS `DSL_CRYPTO_VERSION` (`ZIO_CRYPT_KEY_CURRENT_VERSION = 1`).
pub const ZIO_CRYPT_KEY_CURRENT_VERSION: u64 = 1;
/// Maximum 96-bit AES-GCM IV counter value (`(1 << 96) - 1`).
pub const MAX_GCM_IV_96: u128 = (1u128 << 96) - 1;

/// Strictly monotonic `(salt[8], iv[12])` nonce generator preventing AES-256-GCM
/// `(salt, IV)` reuse across encrypted TXG writes (`ZFS-FV` Encrypted IV Non-Reuse).
///
/// Within a salt epoch, the 96-bit IV increments by 1 per generated block and fails
/// closed with [`ZfsError::MacVerificationFailed`] on overflow unless rotated to a
/// fresh 64-bit HKDF `salt` (re-deriving an independent data key).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IvNonceGenerator {
    salt: u64,
    next_iv: u128,
}

impl IvNonceGenerator {
    /// Construct a generator starting at `(initial_salt, initial_iv)`.
    pub const fn new(initial_salt: u64, initial_iv: u128) -> Result<Self, ZfsError> {
        if initial_iv > MAX_GCM_IV_96 {
            return Err(ZfsError::InvalidDmuObject("GCM IV exceeds 96 bits"));
        }
        Ok(Self {
            salt: initial_salt,
            next_iv: initial_iv,
        })
    }

    /// Current 64-bit HKDF salt.
    #[must_use]
    pub const fn salt(&self) -> u64 {
        self.salt
    }

    /// Next 96-bit IV scalar (`<= MAX_GCM_IV_96`, or `MAX_GCM_IV_96 + 1` when exhausted).
    #[must_use]
    pub const fn next_iv_counter(&self) -> u128 {
        self.next_iv
    }

    /// Emit the next monotonic 96-bit IV under the current salt, failing closed if the
    /// 96-bit space is exhausted (never wrapping to 0).
    pub const fn next_iv_strict(&mut self) -> Result<[u8; ZIO_DATA_IV_LEN], ZfsError> {
        if self.next_iv > MAX_GCM_IV_96 {
            return Err(ZfsError::InvalidDmuObject("96-bit GCM IV space exhausted"));
        }
        let val = self.next_iv;
        self.next_iv += 1;
        let le = val.to_le_bytes();
        Ok([
            le[0], le[1], le[2], le[3], le[4], le[5], le[6], le[7], le[8], le[9], le[10], le[11],
        ])
    }

    /// Emit `(salt[8], iv[12])`, rotating `salt` when the 96-bit IV reaches saturation
    /// and failing closed if both `salt` and `iv` are exhausted.
    pub const fn next_salt_and_iv(
        &mut self,
    ) -> Result<([u8; ZIO_DATA_SALT_LEN], [u8; ZIO_DATA_IV_LEN]), ZfsError> {
        if self.next_iv > MAX_GCM_IV_96 {
            if self.salt == u64::MAX {
                return Err(ZfsError::InvalidDmuObject(
                    "encrypted (salt, IV) nonce space exhausted",
                ));
            }
            self.salt += 1;
            self.next_iv = 0;
        }
        let salt_bytes = self.salt.to_le_bytes();
        let iv_bytes = match self.next_iv_strict() {
            Ok(iv) => iv,
            Err(e) => return Err(e),
        };
        Ok((salt_bytes, iv_bytes))
    }
}

const DNODE_SIZE: usize = 512;
const DNODE_CORE_SIZE: usize = 64;
const DNODE_FLAG_SPILL_BLKPTR: u8 = 1 << 2;
const DNODE_CRYPT_PORTABLE_FLAGS_MASK: u8 = DNODE_FLAG_SPILL_BLKPTR;
const OBJSET_FLAG_USERACCOUNTING_COMPLETE: u64 = 1 << 0;

/// OpenZFS `enum zio_encrypt` values (`include/sys/fs/zfs.h`).
#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZioCryptSuite {
    Aes128Gcm = 6,
    Aes192Gcm = 7,
    Aes256Gcm = 8,
}

impl ZioCryptSuite {
    /// Convert a raw `DSL_CRYPTO_SUITE` integer to a supported GCM suite.
    pub const fn from_u64(val: u64) -> Result<Self, ZfsError> {
        match val {
            6 => Ok(Self::Aes128Gcm),
            7 => Ok(Self::Aes192Gcm),
            8 => Ok(Self::Aes256Gcm),
            other => Err(ZfsError::UnsupportedCryptoSuite(other)),
        }
    }

    /// Encryption key length in bytes (`16`, `24`, or `32`).
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes192Gcm => 24,
            Self::Aes256Gcm => 32,
        }
    }
}

/// 32-byte user-supplied OpenZFS wrapping key (`dsl_wrapping_key_t`).
#[derive(Clone)]
pub struct WrappingKey {
    bytes: [u8; WRAPPING_KEY_LEN],
}

impl WrappingKey {
    /// Create a wrapping key from a 32-byte raw key (`keyformat=raw`).
    #[must_use]
    pub const fn from_raw(bytes: [u8; WRAPPING_KEY_LEN]) -> Self {
        Self { bytes }
    }

    /// Create a wrapping key from a slice (must be exactly 32 bytes).
    pub fn from_raw_slice(slice: &[u8]) -> Result<Self, ZfsError> {
        if slice.len() != WRAPPING_KEY_LEN {
            return Err(ZfsError::InvalidKeyLength {
                expected: WRAPPING_KEY_LEN,
                actual: slice.len(),
            });
        }
        let mut bytes = [0u8; WRAPPING_KEY_LEN];
        bytes.copy_from_slice(slice);
        Ok(Self { bytes })
    }

    /// Derive a 32-byte wrapping key from a passphrase using OpenZFS's exact
    /// `PKCS5_PBKDF2_HMAC_SHA1` parameters (`salt = LE_64(pbkdf2salt)`).
    pub fn from_passphrase(
        passphrase: &[u8],
        pbkdf2_salt: u64,
        pbkdf2_iters: u64,
    ) -> Result<Self, ZfsError> {
        if pbkdf2_iters == 0 || pbkdf2_iters > u32::MAX as u64 {
            return Err(ZfsError::InvalidDmuObject("invalid pbkdf2 iterations"));
        }
        let mut bytes = [0u8; WRAPPING_KEY_LEN];
        let salt_le = pbkdf2_salt.to_le_bytes();
        pbkdf2_hmac_sha1(passphrase, &salt_le, pbkdf2_iters as u32, &mut bytes);
        Ok(Self { bytes })
    }

    /// Return the wrapping key slice truncated to `suite.key_len()` (OpenZFS passes `wk_key`
    /// with length `WRAPPING_KEY_LEN` for AES-256-GCM; AES-128/192 use the prefix).
    #[must_use]
    pub fn key_for_suite(&self, suite: ZioCryptSuite) -> &[u8] {
        &self.bytes[..suite.key_len()]
    }

    /// Raw 32-byte wrapping key material.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; WRAPPING_KEY_LEN] {
        &self.bytes
    }
}

impl Drop for WrappingKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.bytes);
    }
}

/// Overwrite key material with zeros in a way the optimizer cannot elide.
pub(crate) fn zeroize_bytes(bytes: &mut [u8]) {
    bytes.fill(0);
    core::hint::black_box(&*bytes);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// On-disk wrapped key parameters read from a `DSL_CRYPTO_KEY` ZAP object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedKeyParams {
    pub suite: ZioCryptSuite,
    pub version: u64,
    pub guid: u64,
    pub master_key_enc: Vec<u8>,
    pub hmac_key_enc: [u8; SHA512_HMAC_KEYLEN],
    pub iv: [u8; ZIO_DATA_IV_LEN],
    pub mac: [u8; ZIO_DATA_MAC_LEN],
}

/// Unwrapped OpenZFS dataset encryption key (`zio_crypt_key_t`).
#[derive(Clone)]
pub struct ZioCryptKey {
    pub suite: ZioCryptSuite,
    pub version: u64,
    pub guid: u64,
    master_key: [u8; WRAPPING_KEY_LEN],
    hmac_key: [u8; SHA512_HMAC_KEYLEN],
}

impl ZioCryptKey {
    /// Construct directly from unwrapped master + HMAC key material (useful for tests).
    #[must_use]
    pub const fn from_unwrapped(
        suite: ZioCryptSuite,
        version: u64,
        guid: u64,
        master_key: [u8; WRAPPING_KEY_LEN],
        hmac_key: [u8; SHA512_HMAC_KEYLEN],
    ) -> Self {
        Self {
            suite,
            version,
            guid,
            master_key,
            hmac_key,
        }
    }

    /// Unwrap an on-disk `DSL_CRYPTO_KEY` using `wkey` (exact `zio_crypt_key_unwrap`).
    ///
    /// Fails closed with [`ZfsError::MacVerificationFailed`] on wrong wrapping key
    /// or any tampered key/AAD/MAC byte.
    pub fn unwrap(wkey: &WrappingKey, params: &WrappedKeyParams) -> Result<Self, ZfsError> {
        Self::unwrap_with_accel(wkey, params, &ScalarAccel)
    }

    /// Unwrap an on-disk `DSL_CRYPTO_KEY` using `wkey` and a caller-supplied [`ZfsAccel`].
    pub fn unwrap_with_accel<A: ZfsAccel + ?Sized>(
        wkey: &WrappingKey,
        params: &WrappedKeyParams,
        accel: &A,
    ) -> Result<Self, ZfsError> {
        let key_len = params.suite.key_len();
        if params.master_key_enc.len() != key_len {
            return Err(ZfsError::InvalidKeyLength {
                expected: key_len,
                actual: params.master_key_enc.len(),
            });
        }
        if params.version > ZIO_CRYPT_KEY_CURRENT_VERSION {
            return Err(ZfsError::InvalidDmuObject(
                "unsupported dsl crypto key version",
            ));
        }

        // Ciphertext = master_key_enc || hmac_key_enc
        let mut cipher = Vec::with_capacity(key_len + SHA512_HMAC_KEYLEN);
        cipher.extend_from_slice(&params.master_key_enc);
        cipher.extend_from_slice(&params.hmac_key_enc);

        // AAD = LE_64(guid) [|| LE_64(crypt) || LE_64(version)]
        let mut aad = [0u8; 24];
        let aad_len = if params.version == 0 {
            aad[0..8].copy_from_slice(&params.guid.to_le_bytes());
            8
        } else {
            aad[0..8].copy_from_slice(&params.guid.to_le_bytes());
            aad[8..16].copy_from_slice(&(params.suite as u64).to_le_bytes());
            aad[16..24].copy_from_slice(&params.version.to_le_bytes());
            24
        };

        let mut plain = vec![0u8; cipher.len()];
        accel.aes_gcm_decrypt(
            wkey.key_for_suite(params.suite),
            &params.iv,
            &aad[..aad_len],
            &cipher,
            &params.mac,
            &mut plain,
        )?;

        let mut master_key = [0u8; WRAPPING_KEY_LEN];
        master_key[..key_len].copy_from_slice(&plain[..key_len]);
        let mut hmac_key = [0u8; SHA512_HMAC_KEYLEN];
        hmac_key.copy_from_slice(&plain[key_len..key_len + SHA512_HMAC_KEYLEN]);
        zeroize_bytes(&mut plain);

        Ok(Self {
            suite: params.suite,
            version: params.version,
            guid: params.guid,
            master_key,
            hmac_key,
        })
    }

    /// Wrap this key with `wkey` and `iv`, returning on-disk [`WrappedKeyParams`].
    pub fn wrap(
        &self,
        wkey: &WrappingKey,
        iv: [u8; ZIO_DATA_IV_LEN],
    ) -> Result<WrappedKeyParams, ZfsError> {
        self.wrap_with_accel(wkey, iv, &ScalarAccel)
    }

    /// Wrap this key with `wkey` and `iv` using a caller-supplied [`ZfsAccel`].
    pub fn wrap_with_accel<A: ZfsAccel + ?Sized>(
        &self,
        wkey: &WrappingKey,
        iv: [u8; ZIO_DATA_IV_LEN],
        accel: &A,
    ) -> Result<WrappedKeyParams, ZfsError> {
        let key_len = self.suite.key_len();
        let mut plain = Vec::with_capacity(key_len + SHA512_HMAC_KEYLEN);
        plain.extend_from_slice(&self.master_key[..key_len]);
        plain.extend_from_slice(&self.hmac_key);

        let mut aad = [0u8; 24];
        let aad_len = if self.version == 0 {
            aad[0..8].copy_from_slice(&self.guid.to_le_bytes());
            8
        } else {
            aad[0..8].copy_from_slice(&self.guid.to_le_bytes());
            aad[8..16].copy_from_slice(&(self.suite as u64).to_le_bytes());
            aad[16..24].copy_from_slice(&self.version.to_le_bytes());
            24
        };

        let mut cipher = vec![0u8; plain.len()];
        let mac = accel.aes_gcm_encrypt(
            wkey.key_for_suite(self.suite),
            &iv,
            &aad[..aad_len],
            &plain,
            &mut cipher,
        );
        zeroize_bytes(&mut plain);
        let mac = mac?;

        let mut hmac_key_enc = [0u8; SHA512_HMAC_KEYLEN];
        hmac_key_enc.copy_from_slice(&cipher[key_len..key_len + SHA512_HMAC_KEYLEN]);

        Ok(WrappedKeyParams {
            suite: self.suite,
            version: self.version,
            guid: self.guid,
            master_key_enc: cipher[..key_len].to_vec(),
            hmac_key_enc,
            iv,
            mac,
        })
    }

    /// Derive the per-salt block encryption key via OpenZFS `hkdf_sha512(master, salt=&[], info=block_salt)`.
    pub fn derive_data_key(
        &self,
        salt: &[u8; ZIO_DATA_SALT_LEN],
    ) -> Result<[u8; WRAPPING_KEY_LEN], ZfsError> {
        let key_len = self.suite.key_len();
        let mut out = [0u8; WRAPPING_KEY_LEN];
        hkdf_sha512(&self.master_key[..key_len], &[], salt, &mut out[..key_len])?;
        Ok(out)
    }

    /// Decrypt and authenticate a normal level-0 encrypted block (`zio_crypt_init_uios_normal`, empty AAD).
    pub fn decrypt_normal_block(
        &self,
        salt: &[u8; ZIO_DATA_SALT_LEN],
        iv: &[u8; ZIO_DATA_IV_LEN],
        mac: &[u8; ZIO_DATA_MAC_LEN],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, ZfsError> {
        self.decrypt_normal_block_with_accel(salt, iv, mac, ciphertext, &ScalarAccel)
    }

    /// Decrypt and authenticate a normal level-0 encrypted block using a caller-supplied [`ZfsAccel`].
    pub fn decrypt_normal_block_with_accel<A: ZfsAccel + ?Sized>(
        &self,
        salt: &[u8; ZIO_DATA_SALT_LEN],
        iv: &[u8; ZIO_DATA_IV_LEN],
        mac: &[u8; ZIO_DATA_MAC_LEN],
        ciphertext: &[u8],
        accel: &A,
    ) -> Result<Vec<u8>, ZfsError> {
        let data_key = self.derive_data_key(salt)?;
        let mut plain = vec![0u8; ciphertext.len()];
        accel.aes_gcm_decrypt(
            &data_key[..self.suite.key_len()],
            iv,
            &[],
            ciphertext,
            mac,
            &mut plain,
        )?;
        Ok(plain)
    }

    /// Encrypt a normal level-0 block (empty AAD), returning `(ciphertext, mac)`.
    pub fn encrypt_normal_block(
        &self,
        salt: &[u8; ZIO_DATA_SALT_LEN],
        iv: &[u8; ZIO_DATA_IV_LEN],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, [u8; ZIO_DATA_MAC_LEN]), ZfsError> {
        self.encrypt_normal_block_with_accel(salt, iv, plaintext, &ScalarAccel)
    }

    /// Encrypt a normal level-0 block (empty AAD) using a caller-supplied [`ZfsAccel`].
    pub fn encrypt_normal_block_with_accel<A: ZfsAccel + ?Sized>(
        &self,
        salt: &[u8; ZIO_DATA_SALT_LEN],
        iv: &[u8; ZIO_DATA_IV_LEN],
        plaintext: &[u8],
        accel: &A,
    ) -> Result<(Vec<u8>, [u8; ZIO_DATA_MAC_LEN]), ZfsError> {
        let data_key = self.derive_data_key(salt)?;
        let mut cipher = vec![0u8; plaintext.len()];
        let mac = accel.aes_gcm_encrypt(
            &data_key[..self.suite.key_len()],
            iv,
            &[],
            plaintext,
            &mut cipher,
        )?;
        Ok((cipher, mac))
    }

    /// Compute the 16-byte HMAC-SHA512 MAC for an authenticated (unencrypted) metadata block
    /// (`BP_IS_AUTHENTICATED`), matching `zio_crypt_do_hmac`.
    #[must_use]
    pub fn compute_authenticated_mac(&self, data: &[u8]) -> [u8; ZIO_DATA_MAC_LEN] {
        let digest = hmac_sha512(&self.hmac_key, data);
        let mut actual = [0u8; ZIO_DATA_MAC_LEN];
        actual.copy_from_slice(&digest[..ZIO_DATA_MAC_LEN]);
        actual
    }

    /// Verify an HMAC-SHA512 authenticated (unencrypted) metadata block (`BP_IS_AUTHENTICATED`),
    /// such as `DMU_OT_MASTER_NODE` (truncated to first 16 bytes in `bp.blk_cksum[2..4]`).
    pub fn verify_authenticated_block(
        &self,
        data: &[u8],
        expected_mac: &[u8; ZIO_DATA_MAC_LEN],
    ) -> Result<(), ZfsError> {
        let actual = self.compute_authenticated_mac(data);
        if !ct_eq_16(&actual, expected_mac) {
            return Err(ZfsError::MacVerificationFailed);
        }
        Ok(())
    }

    /// Compute the 16-byte indirect block MAC (`BP_HAS_INDIRECT_MAC_CKSUM`) over an
    /// uncompressed array of child [`Blkptr`] entries (`zio_crypt_do_indirect_mac_checksum_impl`).
    ///
    /// OpenZFS hashes all `blkptr_auth_buf_t` slots (including holes) with unkeyed
    /// `SHA-512` (forming a Merkle tree anchored at the dataset's HMAC-SHA512 objset MACs)
    /// and truncates to 16 bytes.
    pub fn compute_indirect_mac(
        &self,
        ind_bytes: &[u8],
        block_endian: Endianness,
    ) -> Result<[u8; ZIO_DATA_MAC_LEN], ZfsError> {
        if !ind_bytes.len().is_multiple_of(128) {
            return Err(ZfsError::InvalidBufferLength {
                expected: (ind_bytes.len() + 127) & !127,
                actual: ind_bytes.len(),
            });
        }
        let mut hasher = Sha512::new();
        let mut auth_buf = Vec::with_capacity(32);
        let (chunks, _) = ind_bytes.as_chunks::<128>();
        for raw in chunks {
            let bp = Blkptr::from_bytes(raw, block_endian);
            auth_buf.clear();
            append_bp_auth_buf(&mut auth_buf, self.version, &bp);
            hasher.update(&auth_buf);
        }
        let digest = hasher.finalize();
        let mut mac = [0u8; ZIO_DATA_MAC_LEN];
        mac.copy_from_slice(&digest[..ZIO_DATA_MAC_LEN]);
        Ok(mac)
    }

    /// Verify the 16-byte indirect block MAC (`BP_HAS_INDIRECT_MAC_CKSUM`) stored in `bp.cksum[2..4]`.
    pub fn verify_indirect_mac(
        &self,
        ind_bytes: &[u8],
        block_endian: Endianness,
        expected_mac: &[u8; ZIO_DATA_MAC_LEN],
    ) -> Result<(), ZfsError> {
        let actual = self.compute_indirect_mac(ind_bytes, block_endian)?;
        if !ct_eq_16(&actual, expected_mac) {
            return Err(ZfsError::MacVerificationFailed);
        }
        Ok(())
    }

    /// Decrypt and authenticate a `DMU_OT_DNODE` block (`zio_crypt_init_uios_dnode`).
    ///
    /// Core dnode headers, block pointers, and non-encrypted bonus buffers stay in
    /// plaintext and are authenticated via GCM AAD; encrypted bonus buffers are
    /// concatenated as the GCM ciphertext stream and decrypted in place.
    pub fn decrypt_dnode_block(
        &self,
        salt: &[u8; ZIO_DATA_SALT_LEN],
        iv: &[u8; ZIO_DATA_IV_LEN],
        mac: &[u8; ZIO_DATA_MAC_LEN],
        block_endian: Endianness,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, ZfsError> {
        self.decrypt_dnode_block_with_accel(salt, iv, mac, block_endian, ciphertext, &ScalarAccel)
    }

    /// Decrypt and authenticate a `DMU_OT_DNODE` block using a caller-supplied [`ZfsAccel`].
    pub fn decrypt_dnode_block_with_accel<A: ZfsAccel + ?Sized>(
        &self,
        salt: &[u8; ZIO_DATA_SALT_LEN],
        iv: &[u8; ZIO_DATA_IV_LEN],
        mac: &[u8; ZIO_DATA_MAC_LEN],
        block_endian: Endianness,
        ciphertext: &[u8],
        accel: &A,
    ) -> Result<Vec<u8>, ZfsError> {
        let (aad, enc_ranges, enc_concat) =
            collect_dnode_crypt_layout(ciphertext, block_endian, self.version)?;
        let data_key = self.derive_data_key(salt)?;
        let mut dec_concat = vec![0u8; enc_concat.len()];
        accel.aes_gcm_decrypt(
            &data_key[..self.suite.key_len()],
            iv,
            &aad,
            &enc_concat,
            mac,
            &mut dec_concat,
        )?;

        let mut plain = ciphertext.to_vec();
        let mut cursor = 0usize;
        for (start, len) in enc_ranges {
            plain[start..start + len].copy_from_slice(&dec_concat[cursor..cursor + len]);
            cursor += len;
        }
        Ok(plain)
    }

    /// Encrypt and authenticate a `DMU_OT_DNODE` block (`zio_crypt_init_uios_dnode`),
    /// returning `(ciphertext_block, mac)`.
    pub fn encrypt_dnode_block(
        &self,
        salt: &[u8; ZIO_DATA_SALT_LEN],
        iv: &[u8; ZIO_DATA_IV_LEN],
        block_endian: Endianness,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, [u8; ZIO_DATA_MAC_LEN]), ZfsError> {
        self.encrypt_dnode_block_with_accel(salt, iv, block_endian, plaintext, &ScalarAccel)
    }

    /// Encrypt and authenticate a `DMU_OT_DNODE` block using a caller-supplied [`ZfsAccel`].
    pub fn encrypt_dnode_block_with_accel<A: ZfsAccel + ?Sized>(
        &self,
        salt: &[u8; ZIO_DATA_SALT_LEN],
        iv: &[u8; ZIO_DATA_IV_LEN],
        block_endian: Endianness,
        plaintext: &[u8],
        accel: &A,
    ) -> Result<(Vec<u8>, [u8; ZIO_DATA_MAC_LEN]), ZfsError> {
        let (aad, enc_ranges, plain_concat) =
            collect_dnode_crypt_layout(plaintext, block_endian, self.version)?;
        let data_key = self.derive_data_key(salt)?;
        let mut enc_concat = vec![0u8; plain_concat.len()];
        let mac = accel.aes_gcm_encrypt(
            &data_key[..self.suite.key_len()],
            iv,
            &aad,
            &plain_concat,
            &mut enc_concat,
        )?;

        let mut cipher = plaintext.to_vec();
        let mut cursor = 0usize;
        for (start, len) in enc_ranges {
            cipher[start..start + len].copy_from_slice(&enc_concat[cursor..cursor + len]);
            cursor += len;
        }
        Ok((cipher, mac))
    }

    /// Compute `(os_portable_mac, os_local_mac)` for an `objset_phys_t` block
    /// (`zio_crypt_do_objset_hmacs`).
    pub fn compute_objset_hmacs(
        &self,
        objset_bytes: &[u8],
        block_endian: Endianness,
    ) -> Result<([u8; 32], [u8; 32]), ZfsError> {
        if objset_bytes.len() < 1024 {
            return Err(ZfsError::InvalidDmuObject(
                "objset_phys_t shorter than 1024 bytes",
            ));
        }

        let os_type = block_endian.read_u64(objset_bytes[704..712].try_into().unwrap());
        let os_flags = block_endian.read_u64(objset_bytes[712..720].try_into().unwrap());

        let mut pmac = HmacSha512::new(&self.hmac_key);
        pmac.update(&os_type.to_be_bytes());
        pmac.update(&0u64.to_le_bytes()); // OBJSET_CRYPT_PORTABLE_FLAGS_MASK == 0
        hmac_update_dnode(&mut pmac, self.version, block_endian, &objset_bytes[0..512])?;
        let computed_portable: [u8; 32] = pmac.finalize()[..32].try_into().unwrap();

        let uacct_incomplete = (os_flags & OBJSET_FLAG_USERACCOUNTING_COMPLETE) == 0;
        let has_v2 = objset_bytes.len() >= 2048;
        let has_v3 = objset_bytes.len() >= 4096;
        let uu_present = has_v2 && objset_bytes[1024] != 0;
        let gu_present = has_v2 && objset_bytes[1536] != 0;
        let pu_present = has_v3 && objset_bytes[2048] != 0;

        let computed_local: [u8; 32] =
            if uacct_incomplete || (!uu_present && !gu_present && !pu_present) {
                [0u8; 32]
            } else {
                let mut lmac = HmacSha512::new(&self.hmac_key);
                lmac.update(&os_flags.to_le_bytes());
                if uu_present {
                    hmac_update_dnode(
                        &mut lmac,
                        self.version,
                        block_endian,
                        &objset_bytes[1024..1536],
                    )?;
                }
                if gu_present {
                    hmac_update_dnode(
                        &mut lmac,
                        self.version,
                        block_endian,
                        &objset_bytes[1536..2048],
                    )?;
                }
                if pu_present {
                    hmac_update_dnode(
                        &mut lmac,
                        self.version,
                        block_endian,
                        &objset_bytes[2048..2560],
                    )?;
                }
                lmac.finalize()[..32].try_into().unwrap()
            };

        Ok((computed_portable, computed_local))
    }

    /// Recompute and write `os_portable_mac` (`720..752`) and `os_local_mac` (`752..784`)
    /// into a mutable `objset_phys_t` buffer prior to computing its `Blkptr` checksum.
    pub fn update_objset_hmacs(
        &self,
        objset_bytes: &mut [u8],
        block_endian: Endianness,
    ) -> Result<(), ZfsError> {
        let (portable, local) = self.compute_objset_hmacs(objset_bytes, block_endian)?;
        objset_bytes[720..752].copy_from_slice(&portable);
        objset_bytes[752..784].copy_from_slice(&local);
        Ok(())
    }

    /// Compute and verify `os_portable_mac` and `os_local_mac` on a decrypted/read
    /// `objset_phys_t` block (`zio_crypt_do_objset_hmacs`).
    pub fn verify_objset_hmacs(
        &self,
        objset_bytes: &[u8],
        block_endian: Endianness,
    ) -> Result<(), ZfsError> {
        let (computed_portable, computed_local) =
            self.compute_objset_hmacs(objset_bytes, block_endian)?;
        let stored_portable: [u8; 32] = objset_bytes[720..752].try_into().unwrap();
        let stored_local: [u8; 32] = objset_bytes[752..784].try_into().unwrap();
        if !ct_eq_32(&computed_portable, &stored_portable) {
            return Err(ZfsError::MacVerificationFailed);
        }
        if !ct_eq_32(&computed_local, &stored_local) {
            return Err(ZfsError::MacVerificationFailed);
        }
        Ok(())
    }
}

impl Drop for ZioCryptKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.master_key);
        zeroize_bytes(&mut self.hmac_key);
    }
}

type DnodeCryptLayout = (Vec<u8>, Vec<(usize, usize)>, Vec<u8>);

fn collect_dnode_crypt_layout(
    bytes: &[u8],
    block_endian: Endianness,
    version: u64,
) -> Result<DnodeCryptLayout, ZfsError> {
    if !bytes.len().is_multiple_of(DNODE_SIZE) {
        return Err(ZfsError::InvalidDmuObject("dnode block not 512B aligned"));
    }
    let max_dnp = bytes.len() / DNODE_SIZE;
    let mut aad = Vec::with_capacity(bytes.len());
    let mut enc_ranges: Vec<(usize, usize)> = Vec::new();
    let mut enc_concat = Vec::new();

    let mut i = 0usize;
    while i < max_dnp {
        let base = i * DNODE_SIZE;
        let extra_slots = bytes[base + 12] as usize;
        let num_slots = extra_slots + 1;
        if i + num_slots > max_dnp {
            return Err(ZfsError::InvalidDmuObject(
                "dnode extra_slots out of bounds",
            ));
        }
        let dn_size = num_slots * DNODE_SIZE;
        let dn_type = bytes[base];
        let dn_nblkptr = bytes[base + 3] as usize;
        let dn_bonustype = bytes[base + 4];
        let dn_flags = bytes[base + 7];
        let dn_bonuslen = match block_endian {
            Endianness::Little => u16::from_le_bytes([bytes[base + 10], bytes[base + 11]]),
            Endianness::Big => u16::from_be_bytes([bytes[base + 10], bytes[base + 11]]),
        };

        // Authenticate core 64 bytes with non-portable flags & dn_used zeroed.
        let mut core_aad = [0u8; DNODE_CORE_SIZE];
        core_aad.copy_from_slice(&bytes[base..base + DNODE_CORE_SIZE]);
        core_aad[7] &= DNODE_CRYPT_PORTABLE_FLAGS_MASK;
        core_aad[24..32].fill(0); // dn_used = 0
        aad.extend_from_slice(&core_aad);

        let bp_area_end = DNODE_CORE_SIZE + dn_nblkptr * 128;
        let spill_bytes = if (dn_flags & DNODE_FLAG_SPILL_BLKPTR) != 0 {
            128
        } else {
            0
        };
        if bp_area_end + spill_bytes > dn_size {
            return Err(ZfsError::InvalidDmuObject("dnode nblkptr overflows dnode"));
        }

        // Authenticate each blkptr in dn_blkptr[0..dn_nblkptr].
        for j in 0..dn_nblkptr {
            let bp_off = base + DNODE_CORE_SIZE + j * 128;
            let mut bp_raw = [0u8; 128];
            bp_raw.copy_from_slice(&bytes[bp_off..bp_off + 128]);
            let bp = Blkptr::from_bytes(&bp_raw, block_endian);
            append_bp_auth_buf(&mut aad, version, &bp);
        }

        // Authenticate spill blkptr if present.
        if spill_bytes != 0 {
            let spill_off = base + dn_size - 128;
            let mut bp_raw = [0u8; 128];
            bp_raw.copy_from_slice(&bytes[spill_off..spill_off + 128]);
            let bp = Blkptr::from_bytes(&bp_raw, block_endian);
            append_bp_auth_buf(&mut aad, version, &bp);
        }

        let bonus_start = base + bp_area_end;
        let bonus_max_len = dn_size - bp_area_end - spill_bytes;
        let bonus_encrypted = dn_type != 0 && dmu_ot_is_encrypted(dn_bonustype) && dn_bonuslen != 0;
        if bonus_encrypted {
            enc_ranges.push((bonus_start, bonus_max_len));
            enc_concat.extend_from_slice(&bytes[bonus_start..bonus_start + bonus_max_len]);
        } else {
            aad.extend_from_slice(&bytes[bonus_start..bonus_start + bonus_max_len]);
        }

        i += num_slots;
    }

    Ok((aad, enc_ranges, enc_concat))
}

/// Extract `(salt[8], iv[12], mac[16])` from an encrypted `Blkptr` matching
/// `zio_crypt_decode_params_bp` and `zio_crypt_decode_mac_bp`.
#[must_use]
pub fn decode_bp_crypt_params(
    bp: &Blkptr,
) -> (
    [u8; ZIO_DATA_SALT_LEN],
    [u8; ZIO_DATA_IV_LEN],
    [u8; ZIO_DATA_MAC_LEN],
) {
    let bp_endian = bp.byte_order();
    let salt = bp_endian.write_u64(bp.crypt_salt());
    let iv1 = bp_endian.write_u64(bp.crypt_iv1());
    let iv2_bytes = match bp_endian {
        Endianness::Little => bp.crypt_iv2().to_le_bytes(),
        Endianness::Big => bp.crypt_iv2().to_be_bytes(),
    };
    let mut iv = [0u8; ZIO_DATA_IV_LEN];
    iv[0..8].copy_from_slice(&iv1);
    iv[8..12].copy_from_slice(&iv2_bytes);

    let mac = decode_bp_mac(bp);
    (salt, iv, mac)
}

/// Encode `(salt[8], iv[12], mac[16])` into an encrypted `Blkptr` matching
/// OpenZFS `zio_crypt_encode_params_bp` and `zio_crypt_encode_mac_bp`.
pub fn encode_bp_crypt_params(
    bp: &mut Blkptr,
    salt: &[u8; ZIO_DATA_SALT_LEN],
    iv: &[u8; ZIO_DATA_IV_LEN],
    mac: &[u8; ZIO_DATA_MAC_LEN],
) {
    let bp_endian = bp.byte_order();
    bp.dva[2].words[0] = bp_endian.read_u64(*salt);
    let iv1: [u8; 8] = [iv[0], iv[1], iv[2], iv[3], iv[4], iv[5], iv[6], iv[7]];
    let iv2: [u8; 4] = [iv[8], iv[9], iv[10], iv[11]];
    bp.dva[2].words[1] = bp_endian.read_u64(iv1);
    let iv2_u32 = match bp_endian {
        Endianness::Little => u32::from_le_bytes(iv2),
        Endianness::Big => u32::from_be_bytes(iv2),
    };
    bp.fill = (bp.fill & 0xffff_ffff) | (u64::from(iv2_u32) << 32);
    let m0: [u8; 8] = [
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], mac[6], mac[7],
    ];
    let m1: [u8; 8] = [
        mac[8], mac[9], mac[10], mac[11], mac[12], mac[13], mac[14], mac[15],
    ];
    bp.cksum.words[2] = bp_endian.read_u64(m0);
    bp.cksum.words[3] = bp_endian.read_u64(m1);
}

/// Encode a 16-byte MAC into `bp.cksum.words[2..4]` (`zio_crypt_encode_mac_bp`),
/// without overwriting `bp.dva[2]` or `bp.fill` (used for authenticated and indirect blocks).
pub fn encode_bp_mac(bp: &mut Blkptr, mac: &[u8; ZIO_DATA_MAC_LEN]) {
    let bp_endian = bp.byte_order();
    let m0: [u8; 8] = [
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], mac[6], mac[7],
    ];
    let m1: [u8; 8] = [
        mac[8], mac[9], mac[10], mac[11], mac[12], mac[13], mac[14], mac[15],
    ];
    bp.cksum.words[2] = bp_endian.read_u64(m0);
    bp.cksum.words[3] = bp_endian.read_u64(m1);
}

/// Extract the 16-byte MAC from `bp.cksum.words[2..4]` (`zio_crypt_decode_mac_bp`).
#[must_use]
pub fn decode_bp_mac(bp: &Blkptr) -> [u8; ZIO_DATA_MAC_LEN] {
    if bp.object_type() == DMU_OT_OBJSET {
        return [0u8; ZIO_DATA_MAC_LEN];
    }
    let bp_endian = bp.byte_order();
    let m0 = bp_endian.write_u64(bp.cksum.words[2]);
    let m1 = bp_endian.write_u64(bp.cksum.words[3]);
    let mut mac = [0u8; ZIO_DATA_MAC_LEN];
    mac[0..8].copy_from_slice(&m0);
    mac[8..16].copy_from_slice(&m1);
    mac
}

fn zero_nonportable_blkprop(bp: &Blkptr, version: u64) -> u64 {
    let mut prop = bp.prop;
    if version == 0 {
        // Clear dedup (bit 62), checksum (bits 40..48), set psize=512 (bits 16..32 = 0)
        prop &= !((1u64 << 62) | (0xffu64 << 40) | (0xffffu64 << 16));
        return prop;
    }
    if bp.is_hole() {
        return 0;
    }
    if bp.level() != 0 {
        // Clear byteorder (bit 63), compress (bits 32..39), psize=512 (bits 16..32 = 0)
        let _ = SPA_MINBLOCKSIZE;
        prop &= !((1u64 << 63) | (0x7fu64 << 32) | (0xffffu64 << 16));
    }
    // Clear dedup (bit 62) and checksum (bits 40..48)
    prop &= !((1u64 << 62) | (0xffu64 << 40));
    prop
}

/// Append OpenZFS `blkptr_auth_buf_t` (`bab_prop (LE u64) || bab_mac (16B) [|| bab_pad (8B)]`).
fn append_bp_auth_buf(out: &mut Vec<u8>, version: u64, bp: &Blkptr) {
    let mac = decode_bp_mac(bp);
    let prop = zero_nonportable_blkprop(bp, version);
    out.extend_from_slice(&prop.to_le_bytes());
    out.extend_from_slice(&mac);
    if version != 0 {
        out.extend_from_slice(&0u64.to_le_bytes());
    }
}

fn hmac_update_dnode(
    mac: &mut HmacSha512,
    version: u64,
    block_endian: Endianness,
    dnode_bytes: &[u8],
) -> Result<(), ZfsError> {
    if dnode_bytes.len() < DNODE_SIZE {
        return Err(ZfsError::InvalidDmuObject("dnode shorter than 512 bytes"));
    }
    let mut core = [0u8; DNODE_CORE_SIZE];
    core.copy_from_slice(&dnode_bytes[..DNODE_CORE_SIZE]);
    // OpenZFS objset HMAC always hashes core fields in little-endian.
    if block_endian == Endianness::Big {
        core[8..10].reverse(); // dn_datablkszsec
        core[10..12].reverse(); // dn_bonuslen
        core[16..24].reverse(); // dn_maxblkid
    }
    core[7] &= DNODE_CRYPT_PORTABLE_FLAGS_MASK;
    core[24..32].fill(0); // dn_used = 0
    mac.update(&core);

    let dn_nblkptr = dnode_bytes[3] as usize;
    let dn_flags = dnode_bytes[7];
    if DNODE_CORE_SIZE + dn_nblkptr * 128 > DNODE_SIZE {
        return Err(ZfsError::InvalidDmuObject(
            "objset dnode nblkptr out of bounds",
        ));
    }
    let mut bab = Vec::with_capacity(32);
    for i in 0..dn_nblkptr {
        let off = DNODE_CORE_SIZE + i * 128;
        let mut raw = [0u8; 128];
        raw.copy_from_slice(&dnode_bytes[off..off + 128]);
        let bp = Blkptr::from_bytes(&raw, block_endian);
        bab.clear();
        append_bp_auth_buf(&mut bab, version, &bp);
        mac.update(&bab);
    }
    if (dn_flags & DNODE_FLAG_SPILL_BLKPTR) != 0 {
        let mut raw = [0u8; 128];
        raw.copy_from_slice(&dnode_bytes[DNODE_SIZE - 128..DNODE_SIZE]);
        let bp = Blkptr::from_bytes(&raw, block_endian);
        bab.clear();
        append_bp_auth_buf(&mut bab, version, &bp);
        mac.update(&bab);
    }
    Ok(())
}
