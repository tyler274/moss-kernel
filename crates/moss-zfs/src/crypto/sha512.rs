//! Pure-Rust `no_std` FIPS 180-4 SHA-512, HMAC-SHA512, HKDF-SHA512, HMAC-SHA256, and HKDF-SHA256.
//!
//! OpenZFS native encryption uses:
//! - `hkdf_sha512` (`module/zfs/hkdf.c`) for per-salt data encryption key derivation.
//! - `HMAC-SHA512` (`SUN_CKM_SHA512_HMAC`) for `objset_phys_t` portable/local MACs
//!   and authenticated unencrypted metadata blocks.
//! - `hkdf_sha256` is additionally provided for standard RFC 5869 callers.

use crate::checksum::sha256::Sha256;
use crate::error::ZfsError;

pub const SHA512_BLOCK_LEN: usize = 128;
pub const SHA512_DIGEST_LEN: usize = 64;
const SHA256_BLOCK_LEN: usize = 64;
const SHA256_DIGEST_LEN: usize = 32;

const H0: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const K: [u64; 80] = [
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

/// Streaming FIPS 180-4 SHA-512 hasher.
#[derive(Debug, Clone)]
pub struct Sha512 {
    state: [u64; 8],
    buf: [u8; SHA512_BLOCK_LEN],
    buf_len: usize,
    total_bits: u128,
}

impl Default for Sha512 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha512 {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: H0,
            buf: [0u8; SHA512_BLOCK_LEN],
            buf_len: 0,
            total_bits: 0,
        }
    }

    pub fn update(&mut self, mut input: &[u8]) {
        self.total_bits = self
            .total_bits
            .wrapping_add((input.len() as u128).wrapping_mul(8));

        if self.buf_len > 0 {
            let need = SHA512_BLOCK_LEN - self.buf_len;
            if input.len() < need {
                self.buf[self.buf_len..self.buf_len + input.len()].copy_from_slice(input);
                self.buf_len += input.len();
                return;
            }
            self.buf[self.buf_len..SHA512_BLOCK_LEN].copy_from_slice(&input[..need]);
            let blk = self.buf;
            compress(&mut self.state, &blk);
            self.buf_len = 0;
            input = &input[need..];
        }

        let (chunks, rem) = input.as_chunks::<SHA512_BLOCK_LEN>();
        for blk in chunks {
            compress(&mut self.state, blk);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    #[must_use]
    pub fn finalize(mut self) -> [u8; SHA512_DIGEST_LEN] {
        let mut pad = [0u8; SHA512_BLOCK_LEN];
        pad[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
        pad[self.buf_len] = 0x80;
        if self.buf_len >= 112 {
            compress(&mut self.state, &pad);
            pad = [0u8; SHA512_BLOCK_LEN];
        }
        pad[112..128].copy_from_slice(&self.total_bits.to_be_bytes());
        compress(&mut self.state, &pad);

        let mut out = [0u8; SHA512_DIGEST_LEN];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

fn compress(state: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 80];
    let (words, _) = block.as_chunks::<8>();
    for (slot, word) in w.iter_mut().take(16).zip(words.iter()) {
        *slot = u64::from_be_bytes(*word);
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
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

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

/// Compute SHA-512 digest over `data`.
#[must_use]
pub fn sha512_digest(data: &[u8]) -> [u8; SHA512_DIGEST_LEN] {
    let mut h = Sha512::new();
    h.update(data);
    h.finalize()
}

/// Streaming HMAC-SHA512 state.
#[derive(Debug, Clone)]
pub struct HmacSha512 {
    inner: Sha512,
    opad: [u8; SHA512_BLOCK_LEN],
}

impl HmacSha512 {
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        let mut key_block = [0u8; SHA512_BLOCK_LEN];
        if key.len() > SHA512_BLOCK_LEN {
            let d = sha512_digest(key);
            key_block[..SHA512_DIGEST_LEN].copy_from_slice(&d);
        } else {
            key_block[..key.len()].copy_from_slice(key);
        }

        let mut ipad = [0x36u8; SHA512_BLOCK_LEN];
        let mut opad = [0x5cu8; SHA512_BLOCK_LEN];
        for i in 0..SHA512_BLOCK_LEN {
            ipad[i] ^= key_block[i];
            opad[i] ^= key_block[i];
        }

        let mut inner = Sha512::new();
        inner.update(&ipad);
        Self { inner, opad }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    #[must_use]
    pub fn finalize(self) -> [u8; SHA512_DIGEST_LEN] {
        let inner_digest = self.inner.finalize();
        let mut outer = Sha512::new();
        outer.update(&self.opad);
        outer.update(&inner_digest);
        outer.finalize()
    }
}

/// One-shot HMAC-SHA512.
#[must_use]
pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; SHA512_DIGEST_LEN] {
    let mut mac = HmacSha512::new(key);
    mac.update(data);
    mac.finalize()
}

/// RFC 5869 HKDF-SHA512 (matches OpenZFS `module/zfs/hkdf.c`).
pub fn hkdf_sha512(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), ZfsError> {
    let n = out.len().div_ceil(SHA512_DIGEST_LEN);
    if n > 255 {
        return Err(ZfsError::InvalidKeyLength {
            expected: 255 * SHA512_DIGEST_LEN,
            actual: out.len(),
        });
    }
    let prk = hmac_sha512(salt, ikm);
    let mut t = [0u8; SHA512_DIGEST_LEN];
    let mut t_len = 0usize;
    let mut pos = 0usize;
    for counter in 1..=(n as u8) {
        let mut mac = HmacSha512::new(&prk);
        mac.update(&t[..t_len]);
        mac.update(info);
        mac.update(&[counter]);
        t = mac.finalize();
        t_len = SHA512_DIGEST_LEN;
        let take = SHA512_DIGEST_LEN.min(out.len() - pos);
        out[pos..pos + take].copy_from_slice(&t[..take]);
        pos += take;
    }
    Ok(())
}

/// One-shot HMAC-SHA256.
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; SHA256_DIGEST_LEN] {
    let mut key_block = [0u8; SHA256_BLOCK_LEN];
    if key.len() > SHA256_BLOCK_LEN {
        let mut h = Sha256::new();
        h.update(key);
        key_block[..SHA256_DIGEST_LEN].copy_from_slice(&h.finalize());
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; SHA256_BLOCK_LEN];
    let mut opad = [0x5cu8; SHA256_BLOCK_LEN];
    for i in 0..SHA256_BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize()
}

/// RFC 5869 HKDF-SHA256.
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), ZfsError> {
    let n = out.len().div_ceil(SHA256_DIGEST_LEN);
    if n > 255 {
        return Err(ZfsError::InvalidKeyLength {
            expected: 255 * SHA256_DIGEST_LEN,
            actual: out.len(),
        });
    }
    let prk = hmac_sha256(salt, ikm);
    let mut t = [0u8; SHA256_DIGEST_LEN];
    let mut t_len = 0usize;
    let mut pos = 0usize;
    for counter in 1..=(n as u8) {
        let mut input_state = Sha256::new();
        let mut key_block = [0u8; SHA256_BLOCK_LEN];
        key_block[..SHA256_DIGEST_LEN].copy_from_slice(&prk);
        let mut ipad = [0x36u8; SHA256_BLOCK_LEN];
        let mut opad = [0x5cu8; SHA256_BLOCK_LEN];
        for i in 0..SHA256_BLOCK_LEN {
            ipad[i] ^= key_block[i];
            opad[i] ^= key_block[i];
        }
        input_state.update(&ipad);
        input_state.update(&t[..t_len]);
        input_state.update(info);
        input_state.update(&[counter]);
        let inner_digest = input_state.finalize();

        let mut outer = Sha256::new();
        outer.update(&opad);
        outer.update(&inner_digest);
        t = outer.finalize();
        t_len = SHA256_DIGEST_LEN;
        let take = SHA256_DIGEST_LEN.min(out.len() - pos);
        out[pos..pos + take].copy_from_slice(&t[..take]);
        pos += take;
    }
    Ok(())
}
