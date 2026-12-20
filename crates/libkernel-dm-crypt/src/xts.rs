//! IEEE P1619 `aes-xts-plain64` sector cipher for `libkernel-dm-crypt`.
//!
//! Targets encrypted block storage such as Cyrene's 512 GiB encrypted swap and
//! 1.3 TiB XFS scratch volumes using `plain64` little-endian 64-bit sector
//! tweaks and GF(2^128) doubling modulo `x^128 + x^7 + x^2 + x + 1` (`0x87`).

use core::fmt;

use crate::crypto::{Aes128, Aes256, ct_eq, zeroize_bytes};

/// AES block size in bytes.
pub const AES_BLOCK_BYTES: usize = 16;

/// GF(2^128) reduction constant for IEEE P1619 (`x^128 + x^7 + x^2 + x + 1`).
pub const GF128_FEEDBACK: u8 = 0x87;

/// Minimum supported `dm-crypt` logical sector size (bytes).
pub const MIN_SECTOR_SIZE: usize = 512;

/// Maximum supported `dm-crypt` logical sector size (bytes).
pub const MAX_SECTOR_SIZE: usize = 4096;

/// Errors returned by `aes-xts-plain64` operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XtsError {
    /// Rejects degenerate XTS key pairs where `K1 == K2` (IEEE P1619 / FIPS).
    EqualKeys,
    /// Data unit is shorter than one 16-byte AES block.
    DataUnitTooShort,
    /// Sector size is not a power of two in `512..=4096`.
    InvalidSectorSize,
    /// Buffer length is not a multiple of the configured sector size.
    UnalignedBufferLength,
    /// Sector index arithmetic overflowed `u64`.
    SectorOverflow,
    /// Requested sector range exceeds the backing device capacity.
    OutOfBounds,
}

impl fmt::Display for XtsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EqualKeys => f.write_str("XTS data and tweak keys must not be equal"),
            Self::DataUnitTooShort => f.write_str("XTS data unit must be at least 16 bytes"),
            Self::InvalidSectorSize => f.write_str("sector size must be 512, 1024, 2048, or 4096"),
            Self::UnalignedBufferLength => {
                f.write_str("buffer length must be a multiple of the sector size")
            }
            Self::SectorOverflow => f.write_str("sector index overflowed u64"),
            Self::OutOfBounds => f.write_str("sector range exceeds backing device capacity"),
        }
    }
}

/// Multiplies a 16-byte little-endian GF(2^128) element by `x` in place,
/// reducing modulo `x^128 + x^7 + x^2 + x + 1` (`0x87`).
///
/// Strictly branchless and overflow-free (IEEE P1619-2007 Section 5.1).
#[inline]
pub fn gf128_mul_x(tweak: &mut [u8; AES_BLOCK_BYTES]) {
    let val = u128::from_le_bytes(*tweak);
    let carry = val >> 127;
    let next = (val << 1) ^ (carry.wrapping_neg() & u128::from(GF128_FEEDBACK));
    *tweak = next.to_le_bytes();
}

/// Encodes a 64-bit sector number using the Linux `dm-crypt` `plain64` IV:
/// little-endian `u64` in bytes `0..8`, zeroed in bytes `8..16`.
#[inline]
#[must_use]
pub const fn encode_plain64_tweak(sector: u64) -> [u8; AES_BLOCK_BYTES] {
    let s = sector.to_le_bytes();
    [
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], 0, 0, 0, 0, 0, 0, 0, 0,
    ]
}

/// Decodes a `plain64` tweak back into its 64-bit sector index if bytes
/// `8..16` are zero.
#[inline]
#[must_use]
pub const fn decode_plain64_tweak(tweak: &[u8; AES_BLOCK_BYTES]) -> Option<u64> {
    if (tweak[8] | tweak[9] | tweak[10] | tweak[11] | tweak[12] | tweak[13] | tweak[14] | tweak[15])
        != 0
    {
        return None;
    }
    Some(u64::from_le_bytes([
        tweak[0], tweak[1], tweak[2], tweak[3], tweak[4], tweak[5], tweak[6], tweak[7],
    ]))
}

/// Returns `true` if `sector_size` is a supported `dm-crypt` sector size
/// (`512`, `1024`, `2048`, or `4096`).
#[inline]
#[must_use]
pub const fn is_valid_sector_size(sector_size: usize) -> bool {
    matches!(sector_size, 512 | 1024 | 2048 | 4096)
}

/// Validates that encrypting or decrypting `byte_len` bytes starting at
/// `base_sector` with `sector_size` stays within `0..total_sectors` without
/// overflowing `u64`.
///
/// Returns the number of sectors spanned by `byte_len`.
pub fn validate_sector_range(
    base_sector: u64,
    byte_len: usize,
    sector_size: usize,
    total_sectors: u64,
) -> Result<u64, XtsError> {
    if !is_valid_sector_size(sector_size) {
        return Err(XtsError::InvalidSectorSize);
    }
    if !byte_len.is_multiple_of(sector_size) {
        return Err(XtsError::UnalignedBufferLength);
    }
    let sectors = (byte_len / sector_size) as u64;
    let end_sector = base_sector
        .checked_add(sectors)
        .ok_or(XtsError::SectorOverflow)?;
    if end_sector > total_sectors {
        return Err(XtsError::OutOfBounds);
    }
    Ok(sectors)
}

/// Internal cipher key pair enum supporting both AES-128-XTS and AES-256-XTS.
enum XtsKeys {
    Aes128 { data: Aes128, tweak: Aes128 },
    Aes256 { data: Aes256, tweak: Aes256 },
}

impl XtsKeys {
    #[inline]
    fn encrypt_data_block(&self, block: &mut [u8; AES_BLOCK_BYTES]) {
        match self {
            Self::Aes128 { data, .. } => data.encrypt_block(block),
            Self::Aes256 { data, .. } => data.encrypt_block(block),
        }
    }

    #[inline]
    fn decrypt_data_block(&self, block: &mut [u8; AES_BLOCK_BYTES]) {
        match self {
            Self::Aes128 { data, .. } => data.decrypt_block(block),
            Self::Aes256 { data, .. } => data.decrypt_block(block),
        }
    }

    #[inline]
    fn encrypt_tweak_block(&self, block: &mut [u8; AES_BLOCK_BYTES]) {
        match self {
            Self::Aes128 { tweak, .. } => tweak.encrypt_block(block),
            Self::Aes256 { tweak, .. } => tweak.encrypt_block(block),
        }
    }
}

/// Pure-safe IEEE P1619 `aes-xts-plain64` cipher.
///
/// Key schedules for both `K1` (data key) and `K2` (tweak key) are explicitly
/// zeroized on drop and redacted in [`fmt::Debug`].
pub struct XtsAes {
    keys: XtsKeys,
}

impl XtsAes {
    /// Constructs an `XTS-AES-128` cipher from a 32-byte key (`K1 || K2`).
    ///
    /// Rejects `K1 == K2` in constant time per IEEE P1619 / FIPS key checks.
    pub fn new_aes128(key: &[u8; 32]) -> Result<Self, XtsError> {
        if ct_eq(&key[..16], &key[16..]) {
            return Err(XtsError::EqualKeys);
        }
        Ok(Self::new_aes128_allow_equal(key))
    }

    /// Constructs an `XTS-AES-128` cipher without rejecting `K1 == K2`.
    ///
    /// Intended for IEEE P1619 Annex B known-answer tests (e.g. Vector 1 where
    /// both halves of the key are zero). Prefer [`Self::new_aes128`] for real
    /// volumes.
    #[must_use]
    pub fn new_aes128_allow_equal(key: &[u8; 32]) -> Self {
        let mut k1 = [0u8; 16];
        let mut k2 = [0u8; 16];
        k1.copy_from_slice(&key[..16]);
        k2.copy_from_slice(&key[16..]);
        let keys = XtsKeys::Aes128 {
            data: Aes128::new(&k1),
            tweak: Aes128::new(&k2),
        };
        zeroize_bytes(&mut k1);
        zeroize_bytes(&mut k2);
        Self { keys }
    }

    /// Constructs an `XTS-AES-256` cipher from a 64-byte key (`K1 || K2`).
    ///
    /// Rejects `K1 == K2` in constant time per IEEE P1619 / FIPS key checks.
    pub fn new_aes256(key: &[u8; 64]) -> Result<Self, XtsError> {
        if ct_eq(&key[..32], &key[32..]) {
            return Err(XtsError::EqualKeys);
        }
        Ok(Self::new_aes256_allow_equal(key))
    }

    /// Constructs an `XTS-AES-256` cipher without rejecting `K1 == K2`.
    ///
    /// Intended for known-answer tests; prefer [`Self::new_aes256`] for real
    /// volumes.
    #[must_use]
    pub fn new_aes256_allow_equal(key: &[u8; 64]) -> Self {
        let mut k1 = [0u8; 32];
        let mut k2 = [0u8; 32];
        k1.copy_from_slice(&key[..32]);
        k2.copy_from_slice(&key[32..]);
        let keys = XtsKeys::Aes256 {
            data: Aes256::new(&k1),
            tweak: Aes256::new(&k2),
        };
        zeroize_bytes(&mut k1);
        zeroize_bytes(&mut k2);
        Self { keys }
    }

    /// Encrypts a single IEEE P1619 data unit in place with a 16-byte raw tweak.
    ///
    /// Supports both exact multiples of 16 bytes and ciphertext stealing (CTS)
    /// for any length `>= 16`.
    pub fn encrypt_data_unit(
        &self,
        raw_tweak: &[u8; AES_BLOCK_BYTES],
        buf: &mut [u8],
    ) -> Result<(), XtsError> {
        let len = buf.len();
        if len < AES_BLOCK_BYTES {
            return Err(XtsError::DataUnitTooShort);
        }

        let mut tweak = *raw_tweak;
        self.keys.encrypt_tweak_block(&mut tweak);

        let full_blocks = len / AES_BLOCK_BYTES;
        let rem = len % AES_BLOCK_BYTES;
        let main_blocks = if rem == 0 {
            full_blocks
        } else {
            full_blocks - 1
        };

        for b_idx in 0..main_blocks {
            let off = b_idx * AES_BLOCK_BYTES;
            let mut blk = [0u8; AES_BLOCK_BYTES];
            blk.copy_from_slice(&buf[off..off + AES_BLOCK_BYTES]);
            xor_block(&mut blk, &tweak);
            self.keys.encrypt_data_block(&mut blk);
            xor_block(&mut blk, &tweak);
            buf[off..off + AES_BLOCK_BYTES].copy_from_slice(&blk);
            zeroize_bytes(&mut blk);
            gf128_mul_x(&mut tweak);
        }

        if rem != 0 {
            // IEEE P1619-2007 ciphertext stealing on the final partial block.
            let prev_off = main_blocks * AES_BLOCK_BYTES;
            let last_off = prev_off + AES_BLOCK_BYTES;

            let mut pp = [0u8; AES_BLOCK_BYTES];
            pp.copy_from_slice(&buf[prev_off..last_off]);
            xor_block(&mut pp, &tweak);
            self.keys.encrypt_data_block(&mut pp);
            xor_block(&mut pp, &tweak);

            // Last ciphertext block holds the leading `rem` bytes of `pp`.
            let mut new_last = [0u8; AES_BLOCK_BYTES];
            new_last[..rem].copy_from_slice(&buf[last_off..last_off + rem]);
            new_last[rem..].copy_from_slice(&pp[rem..]);
            buf[last_off..last_off + rem].copy_from_slice(&pp[..rem]);

            gf128_mul_x(&mut tweak);
            xor_block(&mut new_last, &tweak);
            self.keys.encrypt_data_block(&mut new_last);
            xor_block(&mut new_last, &tweak);
            buf[prev_off..last_off].copy_from_slice(&new_last);

            zeroize_bytes(&mut pp);
            zeroize_bytes(&mut new_last);
        }

        zeroize_bytes(&mut tweak);
        Ok(())
    }

    /// Decrypts a single IEEE P1619 data unit in place with a 16-byte raw tweak.
    ///
    /// Supports both exact multiples of 16 bytes and ciphertext stealing (CTS)
    /// for any length `>= 16`.
    pub fn decrypt_data_unit(
        &self,
        raw_tweak: &[u8; AES_BLOCK_BYTES],
        buf: &mut [u8],
    ) -> Result<(), XtsError> {
        let len = buf.len();
        if len < AES_BLOCK_BYTES {
            return Err(XtsError::DataUnitTooShort);
        }

        let mut tweak = *raw_tweak;
        self.keys.encrypt_tweak_block(&mut tweak);

        let full_blocks = len / AES_BLOCK_BYTES;
        let rem = len % AES_BLOCK_BYTES;
        let main_blocks = if rem == 0 {
            full_blocks
        } else {
            full_blocks - 1
        };

        for b_idx in 0..main_blocks {
            let off = b_idx * AES_BLOCK_BYTES;
            let mut blk = [0u8; AES_BLOCK_BYTES];
            blk.copy_from_slice(&buf[off..off + AES_BLOCK_BYTES]);
            xor_block(&mut blk, &tweak);
            self.keys.decrypt_data_block(&mut blk);
            xor_block(&mut blk, &tweak);
            buf[off..off + AES_BLOCK_BYTES].copy_from_slice(&blk);
            zeroize_bytes(&mut blk);
            gf128_mul_x(&mut tweak);
        }

        if rem != 0 {
            // IEEE P1619-2007 ciphertext stealing decrypt uses tweaks in reverse.
            let prev_off = main_blocks * AES_BLOCK_BYTES;
            let last_off = prev_off + AES_BLOCK_BYTES;

            let tweak_m_minus_1 = tweak;
            gf128_mul_x(&mut tweak);
            let tweak_m = tweak;

            let mut cc = [0u8; AES_BLOCK_BYTES];
            cc.copy_from_slice(&buf[prev_off..last_off]);
            xor_block(&mut cc, &tweak_m);
            self.keys.decrypt_data_block(&mut cc);
            xor_block(&mut cc, &tweak_m);

            let mut prev_blk = [0u8; AES_BLOCK_BYTES];
            prev_blk[..rem].copy_from_slice(&buf[last_off..last_off + rem]);
            prev_blk[rem..].copy_from_slice(&cc[rem..]);
            buf[last_off..last_off + rem].copy_from_slice(&cc[..rem]);

            xor_block(&mut prev_blk, &tweak_m_minus_1);
            self.keys.decrypt_data_block(&mut prev_blk);
            xor_block(&mut prev_blk, &tweak_m_minus_1);
            buf[prev_off..last_off].copy_from_slice(&prev_blk);

            zeroize_bytes(&mut cc);
            zeroize_bytes(&mut prev_blk);
        }

        zeroize_bytes(&mut tweak);
        Ok(())
    }

    /// Encrypts `buf` as contiguous `sector_size`-byte sectors starting at
    /// `base_sector` using the `plain64` IV scheme.
    pub fn encrypt_sectors(
        &self,
        base_sector: u64,
        sector_size: usize,
        buf: &mut [u8],
    ) -> Result<(), XtsError> {
        let count = validate_sector_range(base_sector, buf.len(), sector_size, u64::MAX)?;
        for idx in 0..count {
            let sector = base_sector
                .checked_add(idx)
                .ok_or(XtsError::SectorOverflow)?;
            let off = (idx as usize) * sector_size;
            let tweak = encode_plain64_tweak(sector);
            self.encrypt_data_unit(&tweak, &mut buf[off..off + sector_size])?;
        }
        Ok(())
    }

    /// Decrypts `buf` as contiguous `sector_size`-byte sectors starting at
    /// `base_sector` using the `plain64` IV scheme.
    pub fn decrypt_sectors(
        &self,
        base_sector: u64,
        sector_size: usize,
        buf: &mut [u8],
    ) -> Result<(), XtsError> {
        let count = validate_sector_range(base_sector, buf.len(), sector_size, u64::MAX)?;
        for idx in 0..count {
            let sector = base_sector
                .checked_add(idx)
                .ok_or(XtsError::SectorOverflow)?;
            let off = (idx as usize) * sector_size;
            let tweak = encode_plain64_tweak(sector);
            self.decrypt_data_unit(&tweak, &mut buf[off..off + sector_size])?;
        }
        Ok(())
    }
}

impl fmt::Debug for XtsAes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.keys {
            XtsKeys::Aes128 { .. } => f.write_str("XtsAes(Aes128, [REDACTED])"),
            XtsKeys::Aes256 { .. } => f.write_str("XtsAes(Aes256, [REDACTED])"),
        }
    }
}

#[inline]
fn xor_block(dst: &mut [u8; AES_BLOCK_BYTES], src: &[u8; AES_BLOCK_BYTES]) {
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d ^= s;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_bytes<const N: usize>(s: &str) -> [u8; N] {
        assert_eq!(s.len(), N * 2);
        let mut out = [0u8; N];
        let b = s.as_bytes();
        for i in 0..N {
            out[i] = (hex_nibble(b[2 * i]) << 4) | hex_nibble(b[2 * i + 1]);
        }
        out
    }

    fn hex_nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("invalid hex byte"),
        }
    }

    #[test]
    fn gf128_mul_x_basic_and_reduction() {
        let mut t = [0u8; 16];
        t[0] = 0x01;
        gf128_mul_x(&mut t);
        assert_eq!(t[0], 0x02);
        assert!(t[1..].iter().all(|&b| b == 0));

        // Carry across bit 127 reduces by 0x87 into byte 0.
        let mut msb = [0u8; 16];
        msb[15] = 0x80;
        gf128_mul_x(&mut msb);
        assert_eq!(msb[0], GF128_FEEDBACK);
        assert!(msb[1..].iter().all(|&b| b == 0));
    }

    #[test]
    fn ieee_p1619_xts_aes128_vectors() {
        // IEEE Std 1619-2007 Annex B, Vector 1 (32-byte zero PT, zero key, zero tweak).
        let key1 = [0u8; 32];
        let tweak1 = [0u8; 16];
        let expected1 =
            hex_to_bytes::<32>("917cf69ebd68b2ec9b9fe9a3eadda692cd43d2f59598ed858c02c2652fbf922e");
        let xts1 = XtsAes::new_aes128_allow_equal(&key1);
        let mut buf = [0u8; 32];
        xts1.encrypt_data_unit(&tweak1, &mut buf).unwrap();
        assert_eq!(buf, expected1);
        xts1.decrypt_data_unit(&tweak1, &mut buf).unwrap();
        assert_eq!(buf, [0u8; 32]);

        // IEEE Std 1619-2007 Annex B, Vector 2 (32-byte PT, key=0x11.., tweak=0x33..).
        let key2 =
            hex_to_bytes::<32>("1111111111111111111111111111111122222222222222222222222222222222");
        let tweak2 = hex_to_bytes::<16>("33333333330000000000000000000000");
        let pt2 =
            hex_to_bytes::<32>("4444444444444444444444444444444444444444444444444444444444444444");
        let expected2 =
            hex_to_bytes::<32>("c454185e6a16936e39334038acef838bfb186fff7480adc4289382ecd6d394f0");
        let xts2 = XtsAes::new_aes128(&key2).unwrap();
        let mut buf2 = pt2;
        xts2.encrypt_data_unit(&tweak2, &mut buf2).unwrap();
        assert_eq!(buf2, expected2);
        xts2.decrypt_data_unit(&tweak2, &mut buf2).unwrap();
        assert_eq!(buf2, pt2);

        // IEEE Std 1619-2007 Annex B, Vector 15 (XTS-AES-128, 49-byte CTS).
        let key15 =
            hex_to_bytes::<32>("2718281828459045235360287471352631415926535897932384626433832795");
        let tweak15 = hex_to_bytes::<16>("ff000000000000000000000000000000");
        let pt15 = hex_to_bytes::<49>(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
             202122232425262728292a2b2c2d2e2f30",
        );
        let expected15 = hex_to_bytes::<49>(
            "555f52df35547853ce1f81fc4443ed137dce0af67816811ddde3021309edaf66\
             ea1db402f76515cfd3708d55a8966731cc",
        );
        let xts15 = XtsAes::new_aes128(&key15).unwrap();
        let mut buf15 = pt15;
        xts15.encrypt_data_unit(&tweak15, &mut buf15).unwrap();
        assert_eq!(buf15, expected15);
        xts15.decrypt_data_unit(&tweak15, &mut buf15).unwrap();
        assert_eq!(buf15, pt15);
    }

    #[test]
    fn ieee_p1619_xts_aes256_vector_and_cts_roundtrip() {
        // IEEE Std 1619-2007 Annex B, Vector 10 (XTS-AES-256, 32-byte PT).
        let key = hex_to_bytes::<64>(
            "2718281828459045235360287471352662497757247093699959574966967627\
             3141592653589793238462643383279502884197169399375105820974944592",
        );
        let tweak = hex_to_bytes::<16>("ff000000000000000000000000000000");
        let pt =
            hex_to_bytes::<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let expected =
            hex_to_bytes::<32>("1c3b3a102f770386e4836c99e370cf9bea00803f5e482357a4ae12d414a3e63b");
        let xts = XtsAes::new_aes256(&key).unwrap();
        let mut buf = pt;
        xts.encrypt_data_unit(&tweak, &mut buf).unwrap();
        assert_eq!(buf, expected);
        xts.decrypt_data_unit(&tweak, &mut buf).unwrap();
        assert_eq!(buf, pt);

        // Ciphertext stealing round-trip for non-block-aligned lengths.
        for len in [17usize, 23, 31, 33, 47, 50] {
            let mut msg = [0u8; 64];
            for (i, b) in msg[..len].iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(37).wrapping_add(11);
            }
            let orig = msg;
            xts.encrypt_data_unit(&tweak, &mut msg[..len]).unwrap();
            assert_ne!(&msg[..len], &orig[..len]);
            xts.decrypt_data_unit(&tweak, &mut msg[..len]).unwrap();
            assert_eq!(&msg[..len], &orig[..len]);
        }

        assert_eq!(
            xts.encrypt_data_unit(&tweak, &mut [0u8; 15]),
            Err(XtsError::DataUnitTooShort)
        );
    }

    #[test]
    fn rejects_equal_keys_and_handles_plain64_sectors() {
        assert_eq!(
            XtsAes::new_aes128(&[0x42; 32]).unwrap_err(),
            XtsError::EqualKeys
        );
        assert_eq!(
            XtsAes::new_aes256(&[0x99; 64]).unwrap_err(),
            XtsError::EqualKeys
        );

        let mut key = [0u8; 64];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        let xts = XtsAes::new_aes256(&key).unwrap();

        let mut sectors = [0xABu8; 1024];
        let orig = sectors;
        xts.encrypt_sectors(100, 512, &mut sectors).unwrap();
        // Distinct sector tweaks must produce distinct ciphertext blocks even for identical plaintext.
        assert_ne!(&sectors[..512], &sectors[512..]);
        xts.decrypt_sectors(100, 512, &mut sectors).unwrap();
        assert_eq!(sectors, orig);

        assert_eq!(
            xts.encrypt_sectors(u64::MAX, 512, &mut sectors),
            Err(XtsError::SectorOverflow)
        );
        assert_eq!(
            xts.encrypt_sectors(0, 256, &mut sectors),
            Err(XtsError::InvalidSectorSize)
        );
        assert_eq!(
            xts.encrypt_sectors(0, 512, &mut sectors[..600]),
            Err(XtsError::UnalignedBufferLength)
        );
        assert_eq!(
            decode_plain64_tweak(&encode_plain64_tweak(0x0123_4567_89ab_cdef)),
            Some(0x0123_4567_89ab_cdef)
        );
        assert_eq!(
            decode_plain64_tweak(&[0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]),
            None
        );
    }
}
