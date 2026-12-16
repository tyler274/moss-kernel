//! Pure-Rust `no_std` FIPS 197 AES (128/192/256) and NIST SP 800-38D AES-GCM.
//!
//! Zero `unsafe`, constant-time tag comparison, fail-closed decryption (wipes
//! output buffer if authentication fails).

use crate::error::ZfsError;

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// Expanded AES encryption key schedule (supports AES-128, AES-192, AES-256).
#[derive(Clone)]
pub struct AesCipher {
    round_keys: [[u8; 16]; 15],
    rounds: usize,
}

impl AesCipher {
    /// Expand a 16-, 24-, or 32-byte AES key.
    pub fn new(key: &[u8]) -> Result<Self, ZfsError> {
        let (nk, rounds) = match key.len() {
            16 => (4usize, 10usize),
            24 => (6usize, 12usize),
            32 => (8usize, 14usize),
            other => {
                return Err(ZfsError::InvalidKeyLength {
                    expected: 32,
                    actual: other,
                });
            }
        };

        let total_words = 4 * (rounds + 1);
        let mut w = [[0u8; 4]; 60];
        for i in 0..nk {
            w[i].copy_from_slice(&key[i * 4..i * 4 + 4]);
        }

        for i in nk..total_words {
            let mut temp = w[i - 1];
            if i % nk == 0 {
                temp = [
                    SBOX[temp[1] as usize] ^ RCON[i / nk - 1],
                    SBOX[temp[2] as usize],
                    SBOX[temp[3] as usize],
                    SBOX[temp[0] as usize],
                ];
            } else if nk > 6 && i % nk == 4 {
                temp = [
                    SBOX[temp[0] as usize],
                    SBOX[temp[1] as usize],
                    SBOX[temp[2] as usize],
                    SBOX[temp[3] as usize],
                ];
            }
            for j in 0..4 {
                w[i][j] = w[i - nk][j] ^ temp[j];
            }
        }

        let mut round_keys = [[0u8; 16]; 15];
        for r in 0..=rounds {
            for c in 0..4 {
                round_keys[r][c * 4..c * 4 + 4].copy_from_slice(&w[r * 4 + c]);
            }
        }
        Ok(Self { round_keys, rounds })
    }

    /// Encrypt a single 16-byte AES block.
    #[must_use]
    pub fn encrypt_block(&self, block: [u8; 16]) -> [u8; 16] {
        let mut s = block;
        add_round_key(&mut s, &self.round_keys[0]);

        for rk in self.round_keys.iter().take(self.rounds).skip(1) {
            sub_bytes(&mut s);
            shift_rows(&mut s);
            mix_columns(&mut s);
            add_round_key(&mut s, rk);
        }

        sub_bytes(&mut s);
        shift_rows(&mut s);
        add_round_key(&mut s, &self.round_keys[self.rounds]);
        s
    }
}

#[inline]
fn add_round_key(s: &mut [u8; 16], rk: &[u8; 16]) {
    for i in 0..16 {
        s[i] ^= rk[i];
    }
}

#[inline]
fn sub_bytes(s: &mut [u8; 16]) {
    for b in s.iter_mut() {
        *b = SBOX[*b as usize];
    }
}

#[inline]
fn shift_rows(s: &mut [u8; 16]) {
    // Row 1: shift left 1
    let t = s[1];
    s[1] = s[5];
    s[5] = s[9];
    s[9] = s[13];
    s[13] = t;
    // Row 2: shift left 2
    s.swap(2, 10);
    s.swap(6, 14);
    // Row 3: shift left 3 (right 1)
    let t = s[15];
    s[15] = s[11];
    s[11] = s[7];
    s[7] = s[3];
    s[3] = t;
}

#[inline]
fn xtime(x: u8) -> u8 {
    let hi = x >> 7;
    (x << 1) ^ (0x1b & 0u8.wrapping_sub(hi))
}

#[inline]
fn mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let i = c * 4;
        let a0 = s[i];
        let a1 = s[i + 1];
        let a2 = s[i + 2];
        let a3 = s[i + 3];
        let t = a0 ^ a1 ^ a2 ^ a3;
        s[i] ^= t ^ xtime(a0 ^ a1);
        s[i + 1] ^= t ^ xtime(a1 ^ a2);
        s[i + 2] ^= t ^ xtime(a2 ^ a3);
        s[i + 3] ^= t ^ xtime(a3 ^ a0);
    }
}

// ---------------------------------------------------------------------------
// GHASH in GF(2^128) (NIST SP 800-38D §6.3)
// ---------------------------------------------------------------------------

const GHASH_R: u128 = 0xe100_0000_0000_0000_0000_0000_0000_0000;

fn gf128_mul(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    for i in 0..128 {
        let bit = (x >> (127 - i)) & 1;
        z ^= v & 0u128.wrapping_sub(bit);
        let lsb = v & 1;
        v = (v >> 1) ^ (GHASH_R & 0u128.wrapping_sub(lsb));
    }
    z
}

struct Ghash {
    h: u128,
    acc: u128,
}

impl Ghash {
    fn new(h_bytes: [u8; 16]) -> Self {
        Self {
            h: u128::from_be_bytes(h_bytes),
            acc: 0,
        }
    }

    fn update_block(&mut self, block: [u8; 16]) {
        self.acc = gf128_mul(self.acc ^ u128::from_be_bytes(block), self.h);
    }

    fn update_padded(&mut self, data: &[u8]) {
        let (chunks, rem) = data.as_chunks::<16>();
        for chunk in chunks {
            self.update_block(*chunk);
        }
        if !rem.is_empty() {
            let mut last = [0u8; 16];
            last[..rem.len()].copy_from_slice(rem);
            self.update_block(last);
        }
    }

    fn finalize(mut self, aad_len_bytes: usize, cipher_len_bytes: usize) -> [u8; 16] {
        let mut len_blk = [0u8; 16];
        len_blk[0..8].copy_from_slice(&((aad_len_bytes as u64) * 8).to_be_bytes());
        len_blk[8..16].copy_from_slice(&((cipher_len_bytes as u64) * 8).to_be_bytes());
        self.update_block(len_blk);
        self.acc.to_be_bytes()
    }
}

/// Constant-time equality for 16-byte authentication tags.
#[must_use]
pub fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Constant-time equality for 32-byte MACs (such as `objset_phys_t` portable/local MACs).
#[must_use]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn gctr(cipher: &AesCipher, icb: [u8; 16], input: &[u8], output: &mut [u8]) {
    let mut cb = icb;
    let mut pos = 0usize;
    while pos < input.len() {
        let keystream = cipher.encrypt_block(cb);
        let take = 16usize.min(input.len() - pos);
        for i in 0..take {
            output[pos + i] = input[pos + i] ^ keystream[i];
        }
        pos += take;
        // inc_32(cb)
        let ctr = u32::from_be_bytes([cb[12], cb[13], cb[14], cb[15]]).wrapping_add(1);
        cb[12..16].copy_from_slice(&ctr.to_be_bytes());
    }
}

fn j0_from_iv12(iv: &[u8; 12]) -> [u8; 16] {
    let mut j0 = [0u8; 16];
    j0[0..12].copy_from_slice(iv);
    j0[15] = 1;
    j0
}

fn inc32(mut blk: [u8; 16]) -> [u8; 16] {
    let ctr = u32::from_be_bytes([blk[12], blk[13], blk[14], blk[15]]).wrapping_add(1);
    blk[12..16].copy_from_slice(&ctr.to_be_bytes());
    blk
}

/// Encrypt `plaintext` with AES-GCM (128/192/256-bit `key`, 96-bit `iv`, arbitrary `aad`).
/// Writes ciphertext into `ciphertext_out` (must match `plaintext.len()`) and returns the 16-byte tag.
pub fn aes_gcm_encrypt(
    key: &[u8],
    iv: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
    ciphertext_out: &mut [u8],
) -> Result<[u8; 16], ZfsError> {
    if plaintext.len() != ciphertext_out.len() {
        return Err(ZfsError::InvalidBufferLength {
            expected: plaintext.len(),
            actual: ciphertext_out.len(),
        });
    }
    let cipher = AesCipher::new(key)?;
    let h = cipher.encrypt_block([0u8; 16]);
    let j0 = j0_from_iv12(iv);
    let icb = inc32(j0);

    gctr(&cipher, icb, plaintext, ciphertext_out);

    let mut ghash = Ghash::new(h);
    ghash.update_padded(aad);
    ghash.update_padded(ciphertext_out);
    let s = ghash.finalize(aad.len(), ciphertext_out.len());

    let mut tag = [0u8; 16];
    gctr(&cipher, j0, &s, &mut tag);
    Ok(tag)
}

/// Constant-time authentication tag gate used by [`aes_gcm_decrypt`] before
/// releasing plaintext. On any mismatch, zeroes `plaintext_out` and returns
/// `Err(ZfsError::MacVerificationFailed)`.
pub(crate) fn verify_tag_or_zero(
    computed_tag: &[u8; 16],
    expected_tag: &[u8; 16],
    plaintext_out: &mut [u8],
) -> Result<(), ZfsError> {
    if !ct_eq_16(computed_tag, expected_tag) {
        plaintext_out.fill(0);
        return Err(ZfsError::MacVerificationFailed);
    }
    Ok(())
}

/// Decrypt and authenticate `ciphertext` with AES-GCM (fail-closed).
///
/// Verifies `expected_tag` in constant time BEFORE releasing plaintext. On any
/// tag mismatch, zeroes `plaintext_out` and returns `Err(ZfsError::MacVerificationFailed)`.
pub fn aes_gcm_decrypt(
    key: &[u8],
    iv: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    expected_tag: &[u8; 16],
    plaintext_out: &mut [u8],
) -> Result<(), ZfsError> {
    if ciphertext.len() != plaintext_out.len() {
        return Err(ZfsError::InvalidBufferLength {
            expected: ciphertext.len(),
            actual: plaintext_out.len(),
        });
    }
    let cipher = AesCipher::new(key)?;
    let h = cipher.encrypt_block([0u8; 16]);
    let j0 = j0_from_iv12(iv);

    // Compute and verify tag over AAD || ciphertext first (fail-closed!).
    let mut ghash = Ghash::new(h);
    ghash.update_padded(aad);
    ghash.update_padded(ciphertext);
    let s = ghash.finalize(aad.len(), ciphertext.len());

    let mut computed_tag = [0u8; 16];
    gctr(&cipher, j0, &s, &mut computed_tag);

    verify_tag_or_zero(&computed_tag, expected_tag, plaintext_out)?;

    let icb = inc32(j0);
    gctr(&cipher, icb, ciphertext, plaintext_out);
    Ok(())
}
