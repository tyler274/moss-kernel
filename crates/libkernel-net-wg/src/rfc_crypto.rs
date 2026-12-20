//! Pure-Rust `#![no_std]` cryptographic backend implementing the real WireGuard
//! ciphersuite (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`):
//! - **RFC 7693** BLAKE2s (`256`-bit hash and `128`-bit keyed MAC) +
//!   HMAC-BLAKE2s Noise `KDF1` / `KDF2` / `KDF3`,
//! - **RFC 7748** X25519 Diffie-Hellman (constant-time Montgomery ladder over
//!   `GF(2^255 - 19)` in `5 × u64` 51-bit limbs, rejecting all-zero shared
//!   secrets),
//! - **RFC 8439** ChaCha20-Poly1305 AEAD (`12`-byte nonce derived from `u64`
//!   counter),
//! - **XChaCha20-Poly1305** AEAD (`HChaCha20` + `24`-byte nonce for cookie
//!   replies).
//!
//! Zero external dependencies and zero `unsafe` code. All temporary key
//! material and accumulator state are explicitly zeroized via [`zeroize_bytes`].

use crate::WgError;
use crate::crypto::{
    ChainingKey, CookieKey, HASH_LEN, KEY_LEN, MAC_LEN, PrivateKey, PublicKey, SecretBytes,
    SymmetricKey, TAG_LEN, WireGuardCrypto, XNONCE_LEN, ct_eq, zeroize_bytes,
};

// ============================================================================
// RFC 7693 — BLAKE2s (hash + keyed MAC + HMAC-BLAKE2s KDF1/2/3)
// ============================================================================

const BLAKE2S_BLOCK_LEN: usize = 64;

const BLAKE2S_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const BLAKE2S_SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// Streaming RFC 7693 BLAKE2s hasher supporting `out_len` in `1..=32` and
/// optional key up to `32` bytes.
pub struct Blake2s {
    h: [u32; 8],
    t: u64,
    buf: [u8; BLAKE2S_BLOCK_LEN],
    buf_len: usize,
    out_len: usize,
}

impl Drop for Blake2s {
    fn drop(&mut self) {
        self.h.fill(0);
        zeroize_bytes(&mut self.buf);
    }
}

impl Blake2s {
    /// Creates a new BLAKE2s state with output length `out_len` (`1..=32`) and
    /// optional key (`key.len() <= 32`).
    pub fn new(out_len: usize, key: &[u8]) -> Result<Self, WgError> {
        if out_len == 0 || out_len > HASH_LEN {
            return Err(WgError::InvalidLength);
        }
        if key.len() > KEY_LEN {
            return Err(WgError::InvalidKey);
        }
        let mut h = BLAKE2S_IV;
        h[0] ^= 0x0101_0000 ^ ((key.len() as u32) << 8) ^ (out_len as u32);
        let mut state = Self {
            h,
            t: 0,
            buf: [0u8; BLAKE2S_BLOCK_LEN],
            buf_len: 0,
            out_len,
        };
        if !key.is_empty() {
            state.buf[..key.len()].copy_from_slice(key);
            state.buf_len = BLAKE2S_BLOCK_LEN;
        }
        Ok(state)
    }

    #[inline]
    fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(12);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(8);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(7);
    }

    fn compress(&mut self, block: &[u8; BLAKE2S_BLOCK_LEN], last: bool) {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            let off = i * 4;
            *word =
                u32::from_le_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
        }
        let mut v = [0u32; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..].copy_from_slice(&BLAKE2S_IV);
        v[12] ^= self.t as u32;
        v[13] ^= (self.t >> 32) as u32;
        if last {
            v[14] = !v[14];
        }
        for s in &BLAKE2S_SIGMA {
            Self::g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            Self::g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            Self::g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            Self::g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            Self::g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            Self::g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            Self::g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            Self::g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
        m.fill(0);
        v.fill(0);
    }

    /// Absorbs additional input bytes.
    pub fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.buf_len == BLAKE2S_BLOCK_LEN {
                self.t = self.t.wrapping_add(BLAKE2S_BLOCK_LEN as u64);
                let block = self.buf;
                self.compress(&block, false);
                self.buf_len = 0;
            }
            let take = (BLAKE2S_BLOCK_LEN - self.buf_len).min(input.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&input[..take]);
            self.buf_len += take;
            input = &input[take..];
        }
    }

    /// Finalizes the digest into `out` (length must be `>= self.out_len`).
    pub fn finalize_into(mut self, out: &mut [u8]) -> Result<(), WgError> {
        if out.len() < self.out_len {
            return Err(WgError::BufferTooSmall);
        }
        self.t = self.t.wrapping_add(self.buf_len as u64);
        self.buf[self.buf_len..].fill(0);
        let block = self.buf;
        self.compress(&block, true);
        let mut full = [0u8; HASH_LEN];
        for (i, word) in self.h.iter().enumerate() {
            full[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        out[..self.out_len].copy_from_slice(&full[..self.out_len]);
        zeroize_bytes(&mut full);
        Ok(())
    }
}

/// Computes unkeyed RFC 7693 `BLAKE2s-256(data)`.
pub fn blake2s_256(data: &[u8]) -> [u8; HASH_LEN] {
    let mut hasher = Blake2s::new(HASH_LEN, &[]).expect("valid blake2s-256 params");
    hasher.update(data);
    let mut out = [0u8; HASH_LEN];
    let _ = hasher.finalize_into(&mut out);
    out
}

/// Computes unkeyed RFC 7693 `BLAKE2s-256(a || b)`.
pub fn blake2s_256_2(a: &[u8], b: &[u8]) -> [u8; HASH_LEN] {
    let mut hasher = Blake2s::new(HASH_LEN, &[]).expect("valid blake2s-256 params");
    hasher.update(a);
    hasher.update(b);
    let mut out = [0u8; HASH_LEN];
    let _ = hasher.finalize_into(&mut out);
    out
}

/// Computes keyed RFC 7693 `BLAKE2s-128(key, msg)` (WireGuard `MAC`).
///
/// If `key.len() > 32`, hashes the key first with `BLAKE2s-256`.
pub fn blake2s_128_mac(key: &[u8], msg: &[u8]) -> [u8; MAC_LEN] {
    let mut folded = [0u8; HASH_LEN];
    let eff_key = if key.len() > KEY_LEN {
        folded = blake2s_256(key);
        &folded[..]
    } else {
        key
    };
    let mut hasher = Blake2s::new(MAC_LEN, eff_key).expect("valid blake2s-128 params");
    hasher.update(msg);
    let mut out = [0u8; MAC_LEN];
    let _ = hasher.finalize_into(&mut out);
    zeroize_bytes(&mut folded);
    out
}

/// Computes `HMAC-BLAKE2s-256(key, input)` per WireGuard whitepaper section 5.4.
pub fn hmac_blake2s(key: &[u8], input: &[u8]) -> [u8; HASH_LEN] {
    let mut k_pad = [0u8; BLAKE2S_BLOCK_LEN];
    if key.len() > BLAKE2S_BLOCK_LEN {
        let kh = blake2s_256(key);
        k_pad[..HASH_LEN].copy_from_slice(&kh);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLAKE2S_BLOCK_LEN];
    let mut opad = [0x5cu8; BLAKE2S_BLOCK_LEN];
    for i in 0..BLAKE2S_BLOCK_LEN {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }

    let mut inner_h = Blake2s::new(HASH_LEN, &[]).expect("valid blake2s-256");
    inner_h.update(&ipad);
    inner_h.update(input);
    let mut inner = [0u8; HASH_LEN];
    let _ = inner_h.finalize_into(&mut inner);

    let mut outer_h = Blake2s::new(HASH_LEN, &[]).expect("valid blake2s-256");
    outer_h.update(&opad);
    outer_h.update(&inner);
    let mut out = [0u8; HASH_LEN];
    let _ = outer_h.finalize_into(&mut out);

    zeroize_bytes(&mut k_pad);
    zeroize_bytes(&mut ipad);
    zeroize_bytes(&mut opad);
    zeroize_bytes(&mut inner);
    out
}

fn hmac_blake2s_2(key: &[u8], a: &[u8], b: &[u8]) -> [u8; HASH_LEN] {
    let mut k_pad = [0u8; BLAKE2S_BLOCK_LEN];
    if key.len() > BLAKE2S_BLOCK_LEN {
        let kh = blake2s_256(key);
        k_pad[..HASH_LEN].copy_from_slice(&kh);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLAKE2S_BLOCK_LEN];
    let mut opad = [0x5cu8; BLAKE2S_BLOCK_LEN];
    for i in 0..BLAKE2S_BLOCK_LEN {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }

    let mut inner_h = Blake2s::new(HASH_LEN, &[]).expect("valid blake2s-256");
    inner_h.update(&ipad);
    inner_h.update(a);
    inner_h.update(b);
    let mut inner = [0u8; HASH_LEN];
    let _ = inner_h.finalize_into(&mut inner);

    let mut outer_h = Blake2s::new(HASH_LEN, &[]).expect("valid blake2s-256");
    outer_h.update(&opad);
    outer_h.update(&inner);
    let mut out = [0u8; HASH_LEN];
    let _ = outer_h.finalize_into(&mut out);

    zeroize_bytes(&mut k_pad);
    zeroize_bytes(&mut ipad);
    zeroize_bytes(&mut opad);
    zeroize_bytes(&mut inner);
    out
}

// ============================================================================
// RFC 7748 — X25519 (constant-time GF(2^255 - 19) Montgomery ladder)
// ============================================================================

const FE_MASK: u64 = (1u64 << 51) - 1;
const X25519_A24: u64 = 121_665;

/// RFC 7748 Curve25519 basepoint (`u = 9`).
pub const X25519_BASEPOINT: [u8; KEY_LEN] = {
    let mut bp = [0u8; KEY_LEN];
    bp[0] = 9;
    bp
};

/// Element of `GF(2^255 - 19)` represented as 5 little-endian 51-bit limbs.
#[derive(Clone, Copy)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0; 5]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    fn zeroize(&mut self) {
        self.0.fill(0);
    }

    fn from_bytes(bytes: &[u8; 32]) -> Self {
        let load8 = |off: usize| -> u64 {
            u64::from_le_bytes([
                bytes[off],
                bytes[off + 1],
                bytes[off + 2],
                bytes[off + 3],
                bytes[off + 4],
                bytes[off + 5],
                bytes[off + 6],
                bytes[off + 7],
            ])
        };
        let t0 = load8(0);
        let t1 = load8(6);
        let t2 = load8(12);
        let t3 = load8(19);
        let t4 = load8(24);
        // RFC 7748 §5: mask bit 255 of the input u-coordinate.
        Self([
            t0 & FE_MASK,
            (t1 >> 3) & FE_MASK,
            (t2 >> 6) & FE_MASK,
            (t3 >> 1) & FE_MASK,
            (t4 >> 12) & FE_MASK,
        ])
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut t = self.0;
        // Full carry chain.
        let mut c = t[0] >> 51;
        t[0] &= FE_MASK;
        t[1] += c;
        c = t[1] >> 51;
        t[1] &= FE_MASK;
        t[2] += c;
        c = t[2] >> 51;
        t[2] &= FE_MASK;
        t[3] += c;
        c = t[3] >> 51;
        t[3] &= FE_MASK;
        t[4] += c;
        c = t[4] >> 51;
        t[4] &= FE_MASK;
        t[0] += c * 19;

        // Second carry pass ensures value < 2*p.
        c = t[0] >> 51;
        t[0] &= FE_MASK;
        t[1] += c;

        // Constant-time conditional subtraction of p = 2^255 - 19.
        let mut q = (t[0] + 19) >> 51;
        q = (t[1] + q) >> 51;
        q = (t[2] + q) >> 51;
        q = (t[3] + q) >> 51;
        q = (t[4] + q) >> 51;

        t[0] += 19 * q;
        c = t[0] >> 51;
        t[0] &= FE_MASK;
        t[1] += c;
        c = t[1] >> 51;
        t[1] &= FE_MASK;
        t[2] += c;
        c = t[2] >> 51;
        t[2] &= FE_MASK;
        t[3] += c;
        c = t[3] >> 51;
        t[3] &= FE_MASK;
        t[4] += c;
        t[4] &= FE_MASK;

        let mut out = [0u8; 32];
        let w0 = t[0] | (t[1] << 51);
        let w1 = (t[1] >> 13) | (t[2] << 38);
        let w2 = (t[2] >> 26) | (t[3] << 25);
        let w3 = (t[3] >> 39) | (t[4] << 12);
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    #[inline]
    fn add(self, other: Self) -> Self {
        Self([
            self.0[0] + other.0[0],
            self.0[1] + other.0[1],
            self.0[2] + other.0[2],
            self.0[3] + other.0[3],
            self.0[4] + other.0[4],
        ])
    }

    #[inline]
    fn sub(self, other: Self) -> Self {
        // Add 2*p to avoid unsigned underflow on limbs up to 2^52.
        const P0: u64 = 0x000f_ffff_ffff_ffda; // 2 * (2^51 - 19)
        const P1: u64 = 0x000f_ffff_ffff_fffe; // 2 * (2^51 - 1)
        Self([
            (self.0[0] + P0) - other.0[0],
            (self.0[1] + P1) - other.0[1],
            (self.0[2] + P1) - other.0[2],
            (self.0[3] + P1) - other.0[3],
            (self.0[4] + P1) - other.0[4],
        ])
    }

    #[inline]
    fn mul_a24(self) -> Self {
        let mut t0 = (self.0[0] as u128) * (X25519_A24 as u128);
        let mut t1 = (self.0[1] as u128) * (X25519_A24 as u128);
        let mut t2 = (self.0[2] as u128) * (X25519_A24 as u128);
        let mut t3 = (self.0[3] as u128) * (X25519_A24 as u128);
        let mut t4 = (self.0[4] as u128) * (X25519_A24 as u128);

        let mut c = t0 >> 51;
        t0 &= FE_MASK as u128;
        t1 += c;
        c = t1 >> 51;
        t1 &= FE_MASK as u128;
        t2 += c;
        c = t2 >> 51;
        t2 &= FE_MASK as u128;
        t3 += c;
        c = t3 >> 51;
        t3 &= FE_MASK as u128;
        t4 += c;
        c = t4 >> 51;
        t4 &= FE_MASK as u128;
        t0 += c * 19;
        c = t0 >> 51;
        t0 &= FE_MASK as u128;
        t1 += c;

        Self([t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64])
    }

    fn mul(self, other: Self) -> Self {
        let a = self.0;
        let b = other.0;
        let a0 = a[0] as u128;
        let a1 = a[1] as u128;
        let a2 = a[2] as u128;
        let a3 = a[3] as u128;
        let a4 = a[4] as u128;
        let b0 = b[0] as u128;
        let b1 = b[1] as u128;
        let b2 = b[2] as u128;
        let b3 = b[3] as u128;
        let b4 = b[4] as u128;
        let b1_19 = b1 * 19;
        let b2_19 = b2 * 19;
        let b3_19 = b3 * 19;
        let b4_19 = b4 * 19;

        let mut t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        let mut c = t0 >> 51;
        t0 &= FE_MASK as u128;
        t1 += c;
        c = t1 >> 51;
        t1 &= FE_MASK as u128;
        t2 += c;
        c = t2 >> 51;
        t2 &= FE_MASK as u128;
        t3 += c;
        c = t3 >> 51;
        t3 &= FE_MASK as u128;
        t4 += c;
        c = t4 >> 51;
        t4 &= FE_MASK as u128;
        t0 += c * 19;
        c = t0 >> 51;
        t0 &= FE_MASK as u128;
        t1 += c;

        Self([t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64])
    }

    #[inline]
    fn sqr(self) -> Self {
        self.mul(self)
    }

    fn sqr_n(mut self, n: usize) -> Self {
        for _ in 0..n {
            self = self.sqr();
        }
        self
    }

    /// Multiplicative inverse in `GF(2^255 - 19)` via `self^(p - 2)`.
    fn inv(self) -> Self {
        let z2 = self.sqr();
        let z9 = z2.sqr().sqr().mul(self);
        let z11 = z9.mul(z2);
        let z_5_0 = z11.sqr().mul(z9);
        let z_10_0 = z_5_0.sqr_n(5).mul(z_5_0);
        let z_20_0 = z_10_0.sqr_n(10).mul(z_10_0);
        let z_40_0 = z_20_0.sqr_n(20).mul(z_20_0);
        let z_50_0 = z_40_0.sqr_n(10).mul(z_10_0);
        let z_100_0 = z_50_0.sqr_n(50).mul(z_50_0);
        let z_200_0 = z_100_0.sqr_n(100).mul(z_100_0);
        let z_250_0 = z_200_0.sqr_n(50).mul(z_50_0);
        z_250_0.sqr_n(5).mul(z11)
    }

    #[inline]
    fn cswap(swap: u64, a: &mut Self, b: &mut Self) {
        let mask = 0u64.wrapping_sub(swap);
        for i in 0..5 {
            let t = mask & (a.0[i] ^ b.0[i]);
            a.0[i] ^= t;
            b.0[i] ^= t;
        }
    }
}

/// Applies RFC 7748 X25519 scalar clamping (`k[0] &= 248`, `k[31] &= 127`, `k[31] |= 64`).
pub const fn clamp_x25519_scalar(mut scalar: [u8; KEY_LEN]) -> [u8; KEY_LEN] {
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
    scalar
}

/// Computes RFC 7748 `X25519(scalar, u_coord)`.
pub fn x25519_raw(scalar: &[u8; KEY_LEN], u_coord: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    let mut k = clamp_x25519_scalar(*scalar);
    let x1 = Fe::from_bytes(u_coord);
    let mut x2 = Fe::ONE;
    let mut z2 = Fe::ZERO;
    let mut x3 = x1;
    let mut z3 = Fe::ONE;
    let mut swap = 0u64;

    for t in (0..255).rev() {
        let k_t = u64::from((k[t / 8] >> (t % 8)) & 1);
        swap ^= k_t;
        Fe::cswap(swap, &mut x2, &mut x3);
        Fe::cswap(swap, &mut z2, &mut z3);
        swap = k_t;

        let a = x2.add(z2);
        let aa = a.sqr();
        let b = x2.sub(z2);
        let bb = b.sqr();
        let e = aa.sub(bb);
        let c = x3.add(z3);
        let d = x3.sub(z3);
        let da = d.mul(a);
        let cb = c.mul(b);
        x3 = da.add(cb).sqr();
        z3 = x1.mul(da.sub(cb).sqr());
        x2 = aa.mul(bb);
        z2 = e.mul(aa.add(e.mul_a24()));
    }
    Fe::cswap(swap, &mut x2, &mut x3);
    Fe::cswap(swap, &mut z2, &mut z3);

    let out = x2.mul(z2.inv()).to_bytes();
    zeroize_bytes(&mut k);
    x2.zeroize();
    z2.zeroize();
    x3.zeroize();
    z3.zeroize();
    out
}

/// Computes X25519 DH and rejects the all-zero low-order shared secret per
/// RFC 7748 §6.1 / WireGuard §5.4.
pub fn x25519_dh(private: &PrivateKey, public: &PublicKey) -> Result<SymmetricKey, WgError> {
    if public.is_zero() {
        return Err(WgError::InvalidKey);
    }
    let shared = x25519_raw(private.as_bytes(), public.as_bytes());
    if ct_eq(&shared, &[0u8; KEY_LEN]) {
        return Err(WgError::InvalidKey);
    }
    Ok(SecretBytes::new(shared))
}

// ============================================================================
// RFC 8439 — ChaCha20, HChaCha20, Poly1305, ChaCha20-Poly1305, XChaCha20-Poly1305
// ============================================================================

const CHACHA_CONST: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[inline]
fn chacha_qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

#[inline]
fn chacha_rounds(state: &mut [u32; 16]) {
    for _ in 0..10 {
        chacha_qr(state, 0, 4, 8, 12);
        chacha_qr(state, 1, 5, 9, 13);
        chacha_qr(state, 2, 6, 10, 14);
        chacha_qr(state, 3, 7, 11, 15);
        chacha_qr(state, 0, 5, 10, 15);
        chacha_qr(state, 1, 6, 11, 12);
        chacha_qr(state, 2, 7, 8, 13);
        chacha_qr(state, 3, 4, 9, 14);
    }
}

fn load_key_words(key: &[u8; KEY_LEN]) -> [u32; 8] {
    let mut w = [0u32; 8];
    for (i, slot) in w.iter_mut().enumerate() {
        let o = i * 4;
        *slot = u32::from_le_bytes([key[o], key[o + 1], key[o + 2], key[o + 3]]);
    }
    w
}

/// Computes a single 64-byte RFC 8439 ChaCha20 keystream block.
pub fn chacha20_block(key: &[u8; KEY_LEN], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut initial = [0u32; 16];
    initial[..4].copy_from_slice(&CHACHA_CONST);
    initial[4..12].copy_from_slice(&load_key_words(key));
    initial[12] = counter;
    initial[13] = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
    initial[14] = u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]);
    initial[15] = u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]);

    let mut working = initial;
    chacha_rounds(&mut working);
    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(initial[i]);
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    initial.fill(0);
    working.fill(0);
    out
}

/// Computes the `HChaCha20` subkey derivation (`draft-irtf-cfrg-xchacha`).
pub fn hchacha20(key: &[u8; KEY_LEN], nonce16: &[u8; 16]) -> [u8; KEY_LEN] {
    let mut state = [0u32; 16];
    state[..4].copy_from_slice(&CHACHA_CONST);
    state[4..12].copy_from_slice(&load_key_words(key));
    state[12] = u32::from_le_bytes([nonce16[0], nonce16[1], nonce16[2], nonce16[3]]);
    state[13] = u32::from_le_bytes([nonce16[4], nonce16[5], nonce16[6], nonce16[7]]);
    state[14] = u32::from_le_bytes([nonce16[8], nonce16[9], nonce16[10], nonce16[11]]);
    state[15] = u32::from_le_bytes([nonce16[12], nonce16[13], nonce16[14], nonce16[15]]);

    chacha_rounds(&mut state);
    let mut out = [0u8; KEY_LEN];
    for i in 0..4 {
        out[i * 4..(i + 1) * 4].copy_from_slice(&state[i].to_le_bytes());
        out[16 + i * 4..16 + (i + 1) * 4].copy_from_slice(&state[12 + i].to_le_bytes());
    }
    state.fill(0);
    out
}

fn chacha20_xor(key: &[u8; KEY_LEN], initial_counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut counter = initial_counter;
    for chunk in data.chunks_mut(64) {
        let mut ks = chacha20_block(key, counter, nonce);
        for (dst, &k) in chunk.iter_mut().zip(ks.iter()) {
            *dst ^= k;
        }
        zeroize_bytes(&mut ks);
        counter = counter.wrapping_add(1);
    }
}

/// Streaming RFC 8439 Poly1305 authenticator in `5 × u64` 26-bit radix limbs.
struct Poly1305 {
    r: [u64; 5],
    s: [u64; 5],
    h: [u64; 5],
    pad: [u32; 4],
    buf: [u8; 16],
    buf_len: usize,
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        self.r.fill(0);
        self.s.fill(0);
        self.h.fill(0);
        self.pad.fill(0);
        zeroize_bytes(&mut self.buf);
    }
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let t0 = u32::from_le_bytes([key[0], key[1], key[2], key[3]]) as u64;
        let t1 = u32::from_le_bytes([key[4], key[5], key[6], key[7]]) as u64;
        let t2 = u32::from_le_bytes([key[8], key[9], key[10], key[11]]) as u64;
        let t3 = u32::from_le_bytes([key[12], key[13], key[14], key[15]]) as u64;

        let r = [
            t0 & 0x03ff_ffff,
            ((t0 >> 26) | (t1 << 6)) & 0x03ff_ff03,
            ((t1 >> 20) | (t2 << 12)) & 0x03ff_c0ff,
            ((t2 >> 14) | (t3 << 18)) & 0x03f0_3fff,
            (t3 >> 8) & 0x000f_ffff,
        ];
        let s = [0, r[1] * 5, r[2] * 5, r[3] * 5, r[4] * 5];
        let pad = [
            u32::from_le_bytes([key[16], key[17], key[18], key[19]]),
            u32::from_le_bytes([key[20], key[21], key[22], key[23]]),
            u32::from_le_bytes([key[24], key[25], key[26], key[27]]),
            u32::from_le_bytes([key[28], key[29], key[30], key[31]]),
        ];
        Self {
            r,
            s,
            h: [0; 5],
            pad,
            buf: [0; 16],
            buf_len: 0,
        }
    }

    fn process_block(&mut self, block: &[u8; 16], hibit: u64) {
        let t0 = u32::from_le_bytes([block[0], block[1], block[2], block[3]]) as u64;
        let t1 = u32::from_le_bytes([block[4], block[5], block[6], block[7]]) as u64;
        let t2 = u32::from_le_bytes([block[8], block[9], block[10], block[11]]) as u64;
        let t3 = u32::from_le_bytes([block[12], block[13], block[14], block[15]]) as u64;

        let mut h0 = self.h[0] + (t0 & 0x03ff_ffff);
        let mut h1 = self.h[1] + (((t0 >> 26) | (t1 << 6)) & 0x03ff_ffff);
        let mut h2 = self.h[2] + (((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff);
        let mut h3 = self.h[3] + (((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff);
        let mut h4 = self.h[4] + (t3 >> 8) + hibit;

        let (r0, r1, r2, r3, r4) = (self.r[0], self.r[1], self.r[2], self.r[3], self.r[4]);
        let (s1, s2, s3, s4) = (self.s[1], self.s[2], self.s[3], self.s[4]);

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = d0 >> 26;
        h0 = d0 & 0x03ff_ffff;
        d1 += c;
        c = d1 >> 26;
        h1 = d1 & 0x03ff_ffff;
        d2 += c;
        c = d2 >> 26;
        h2 = d2 & 0x03ff_ffff;
        d3 += c;
        c = d3 >> 26;
        h3 = d3 & 0x03ff_ffff;
        d4 += c;
        c = d4 >> 26;
        h4 = d4 & 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;

        self.h = [h0, h1, h2, h3, h4];
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.buf_len == 0 && data.len() >= 16 {
                let mut blk = [0u8; 16];
                blk.copy_from_slice(&data[..16]);
                self.process_block(&blk, 1 << 24);
                data = &data[16..];
                continue;
            }
            let take = (16 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 16 {
                let blk = self.buf;
                self.process_block(&blk, 1 << 24);
                self.buf_len = 0;
            }
        }
    }

    fn pad16(&mut self, len: usize) {
        let rem = len & 15;
        if rem != 0 {
            let zeros = [0u8; 16];
            self.update(&zeros[..16 - rem]);
        }
    }

    fn finalize(mut self) -> [u8; TAG_LEN] {
        if self.buf_len > 0 {
            self.buf[self.buf_len] = 1;
            self.buf[self.buf_len + 1..].fill(0);
            let blk = self.buf;
            self.process_block(&blk, 0);
        }

        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;
        let mut c = h1 >> 26;
        h1 &= 0x03ff_ffff;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x03ff_ffff;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x03ff_ffff;
        h4 += c;
        c = h4 >> 26;
        h4 &= 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;

        // Compute h + 5 - 2^130 to conditionally reduce mod 2^130 - 5.
        let mut g0 = h0.wrapping_add(5);
        c = g0 >> 26;
        g0 &= 0x03ff_ffff;
        let mut g1 = h1.wrapping_add(c);
        c = g1 >> 26;
        g1 &= 0x03ff_ffff;
        let mut g2 = h2.wrapping_add(c);
        c = g2 >> 26;
        g2 &= 0x03ff_ffff;
        let mut g3 = h3.wrapping_add(c);
        c = g3 >> 26;
        g3 &= 0x03ff_ffff;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

        let mask = (g4 >> 63).wrapping_sub(1); // all-1s if h >= 2^130 - 5
        g0 &= mask;
        g1 &= mask;
        g2 &= mask;
        g3 &= mask;
        let g4m = g4 & mask;
        let inv = !mask;
        h0 = (h0 & inv) | g0;
        h1 = (h1 & inv) | g1;
        h2 = (h2 & inv) | g2;
        h3 = (h3 & inv) | g3;
        h4 = (h4 & inv) | g4m;

        let f0 = ((h0) | (h1 << 26)) as u32;
        let f1 = ((h1 >> 6) | (h2 << 20)) as u32;
        let f2 = ((h2 >> 12) | (h3 << 14)) as u32;
        let f3 = ((h3 >> 18) | (h4 << 8)) as u32;

        let mut acc = (f0 as u64) + (self.pad[0] as u64);
        let w0 = acc as u32;
        acc = (f1 as u64) + (self.pad[1] as u64) + (acc >> 32);
        let w1 = acc as u32;
        acc = (f2 as u64) + (self.pad[2] as u64) + (acc >> 32);
        let w2 = acc as u32;
        acc = (f3 as u64) + (self.pad[3] as u64) + (acc >> 32);
        let w3 = acc as u32;

        let mut tag = [0u8; TAG_LEN];
        tag[0..4].copy_from_slice(&w0.to_le_bytes());
        tag[4..8].copy_from_slice(&w1.to_le_bytes());
        tag[8..12].copy_from_slice(&w2.to_le_bytes());
        tag[12..16].copy_from_slice(&w3.to_le_bytes());
        tag
    }
}

/// Computes RFC 8439 `Poly1305(key, msg)`.
pub fn poly1305_mac(key: &[u8; 32], msg: &[u8]) -> [u8; TAG_LEN] {
    let mut p = Poly1305::new(key);
    p.update(msg);
    p.finalize()
}

fn poly1305_aead_tag(key: &[u8; 32], ad: &[u8], ct: &[u8]) -> [u8; TAG_LEN] {
    let mut p = Poly1305::new(key);
    p.update(ad);
    p.pad16(ad.len());
    p.update(ct);
    p.pad16(ct.len());
    p.update(&(ad.len() as u64).to_le_bytes());
    p.update(&(ct.len() as u64).to_le_bytes());
    p.finalize()
}

/// Encrypts and authenticates with RFC 8439 ChaCha20-Poly1305.
pub fn chacha20_poly1305_seal(
    key: &[u8; KEY_LEN],
    nonce: &[u8; 12],
    plaintext: &[u8],
    ad: &[u8],
    out: &mut [u8],
) -> Result<usize, WgError> {
    let total = plaintext
        .len()
        .checked_add(TAG_LEN)
        .ok_or(WgError::InvalidLength)?;
    if out.len() < total {
        return Err(WgError::BufferTooSmall);
    }
    let mut block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);
    zeroize_bytes(&mut block0);

    out[..plaintext.len()].copy_from_slice(plaintext);
    chacha20_xor(key, 1, nonce, &mut out[..plaintext.len()]);
    let tag = poly1305_aead_tag(&otk, ad, &out[..plaintext.len()]);
    zeroize_bytes(&mut otk);
    out[plaintext.len()..total].copy_from_slice(&tag);
    Ok(total)
}

/// Validates `ciphertext_and_tag` and `out` buffer lengths for AEAD opening,
/// zeroizing `out` on any bounds failure.
pub fn check_aead_open_bounds(ct_len: usize, out: &mut [u8]) -> Result<usize, WgError> {
    let Some(pt_len) = ct_len.checked_sub(TAG_LEN) else {
        zeroize_bytes(out);
        return Err(WgError::InvalidLength);
    };
    if out.len() < pt_len {
        zeroize_bytes(out);
        return Err(WgError::BufferTooSmall);
    }
    Ok(pt_len)
}

/// Authenticates and decrypts with RFC 8439 ChaCha20-Poly1305.
///
/// Verifies the tag in constant time before decrypting and zeroizes `out` on
/// every failure path.
pub fn chacha20_poly1305_open(
    key: &[u8; KEY_LEN],
    nonce: &[u8; 12],
    ciphertext_and_tag: &[u8],
    ad: &[u8],
    out: &mut [u8],
) -> Result<usize, WgError> {
    let pt_len = check_aead_open_bounds(ciphertext_and_tag.len(), out)?;
    let ct = &ciphertext_and_tag[..pt_len];
    let tag = &ciphertext_and_tag[pt_len..];

    let mut block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);
    zeroize_bytes(&mut block0);

    let expected = poly1305_aead_tag(&otk, ad, ct);
    zeroize_bytes(&mut otk);
    if !ct_eq(tag, &expected) {
        zeroize_bytes(out);
        return Err(WgError::AuthFailed);
    }
    out[..pt_len].copy_from_slice(ct);
    chacha20_xor(key, 1, nonce, &mut out[..pt_len]);
    Ok(pt_len)
}

/// Encrypts and authenticates with XChaCha20-Poly1305 (`24`-byte nonce).
pub fn xchacha20_poly1305_seal(
    key: &[u8; KEY_LEN],
    nonce: &[u8; XNONCE_LEN],
    plaintext: &[u8],
    ad: &[u8],
    out: &mut [u8],
) -> Result<usize, WgError> {
    let mut n16 = [0u8; 16];
    n16.copy_from_slice(&nonce[..16]);
    let mut subkey = hchacha20(key, &n16);
    let mut subnonce = [0u8; 12];
    subnonce[4..12].copy_from_slice(&nonce[16..24]);
    let res = chacha20_poly1305_seal(&subkey, &subnonce, plaintext, ad, out);
    zeroize_bytes(&mut subkey);
    res
}

/// Authenticates and decrypts with XChaCha20-Poly1305 (`24`-byte nonce).
pub fn xchacha20_poly1305_open(
    key: &[u8; KEY_LEN],
    nonce: &[u8; XNONCE_LEN],
    ciphertext_and_tag: &[u8],
    ad: &[u8],
    out: &mut [u8],
) -> Result<usize, WgError> {
    let mut n16 = [0u8; 16];
    n16.copy_from_slice(&nonce[..16]);
    let mut subkey = hchacha20(key, &n16);
    let mut subnonce = [0u8; 12];
    subnonce[4..12].copy_from_slice(&nonce[16..24]);
    let res = chacha20_poly1305_open(&subkey, &subnonce, ciphertext_and_tag, ad, out);
    zeroize_bytes(&mut subkey);
    res
}

/// Production pure-Rust [`WireGuardCrypto`] backend implementing
/// `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` (RFC 7748 + RFC 7693 + RFC 8439 +
/// XChaCha20-Poly1305).
#[derive(Clone, Copy, Debug, Default)]
pub struct RealWireGuardCrypto;

impl RealWireGuardCrypto {
    /// Creates a new zero-sized production crypto provider.
    pub const fn new() -> Self {
        Self
    }

    #[inline]
    fn counter_nonce(counter: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&counter.to_le_bytes());
        nonce
    }
}

impl WireGuardCrypto for RealWireGuardCrypto {
    fn public_key(&self, private: &PrivateKey) -> PublicKey {
        PublicKey(x25519_raw(private.as_bytes(), &X25519_BASEPOINT))
    }

    fn dh(&self, private: &PrivateKey, public: &PublicKey) -> Result<SymmetricKey, WgError> {
        x25519_dh(private, public)
    }

    fn hash(&self, data: &[u8]) -> [u8; HASH_LEN] {
        blake2s_256(data)
    }

    fn hash2(&self, a: &[u8], b: &[u8]) -> [u8; HASH_LEN] {
        blake2s_256_2(a, b)
    }

    fn mac(&self, key: &[u8], msg: &[u8]) -> [u8; MAC_LEN] {
        blake2s_128_mac(key, msg)
    }

    fn kdf1(&self, key: &ChainingKey, input: &[u8]) -> ChainingKey {
        let mut temp = hmac_blake2s(key.as_bytes(), input);
        let t1 = hmac_blake2s(&temp, &[0x01]);
        zeroize_bytes(&mut temp);
        SecretBytes::new(t1)
    }

    fn kdf2(&self, key: &ChainingKey, input: &[u8]) -> (ChainingKey, SymmetricKey) {
        let mut temp = hmac_blake2s(key.as_bytes(), input);
        let t1 = hmac_blake2s(&temp, &[0x01]);
        let t2 = hmac_blake2s_2(&temp, &t1, &[0x02]);
        zeroize_bytes(&mut temp);
        (SecretBytes::new(t1), SecretBytes::new(t2))
    }

    fn kdf3(&self, key: &ChainingKey, input: &[u8]) -> (ChainingKey, SymmetricKey, SymmetricKey) {
        let mut temp = hmac_blake2s(key.as_bytes(), input);
        let t1 = hmac_blake2s(&temp, &[0x01]);
        let t2 = hmac_blake2s_2(&temp, &t1, &[0x02]);
        let t3 = hmac_blake2s_2(&temp, &t2, &[0x03]);
        zeroize_bytes(&mut temp);
        (
            SecretBytes::new(t1),
            SecretBytes::new(t2),
            SecretBytes::new(t3),
        )
    }

    fn aead_seal(
        &self,
        key: &SymmetricKey,
        counter: u64,
        plaintext: &[u8],
        ad: &[u8],
        out: &mut [u8],
    ) -> Result<usize, WgError> {
        let nonce = Self::counter_nonce(counter);
        chacha20_poly1305_seal(key.as_bytes(), &nonce, plaintext, ad, out)
    }

    fn aead_open(
        &self,
        key: &SymmetricKey,
        counter: u64,
        ciphertext_and_tag: &[u8],
        ad: &[u8],
        out: &mut [u8],
    ) -> Result<usize, WgError> {
        let nonce = Self::counter_nonce(counter);
        chacha20_poly1305_open(key.as_bytes(), &nonce, ciphertext_and_tag, ad, out)
    }

    fn xaead_seal(
        &self,
        key: &CookieKey,
        nonce: &[u8; XNONCE_LEN],
        plaintext: &[u8],
        ad: &[u8],
        out: &mut [u8],
    ) -> Result<usize, WgError> {
        xchacha20_poly1305_seal(key.as_bytes(), nonce, plaintext, ad, out)
    }

    fn xaead_open(
        &self,
        key: &CookieKey,
        nonce: &[u8; XNONCE_LEN],
        ciphertext_and_tag: &[u8],
        ad: &[u8],
        out: &mut [u8],
    ) -> Result<usize, WgError> {
        xchacha20_poly1305_open(key.as_bytes(), nonce, ciphertext_and_tag, ad, out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cookie::{CookieCheckResult, CookieChecker, PeerCookieState};
    use crate::crypto::{Keypair, PresharedKey, Tai64n};
    use crate::noise::{HandshakePhase, HandshakeState};

    fn hex_to_bytes<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        let b = s.as_bytes();
        assert_eq!(b.len(), N * 2);
        let nibble = |c: u8| -> u8 {
            match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => panic!("invalid hex char"),
            }
        };
        for i in 0..N {
            out[i] = (nibble(b[2 * i]) << 4) | nibble(b[2 * i + 1]);
        }
        out
    }

    #[test]
    fn rfc7693_blake2s_vectors() {
        // RFC 7693 Appendix A: BLAKE2s-256("abc").
        let expected_abc: [u8; 32] =
            hex_to_bytes("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");
        assert_eq!(blake2s_256(b"abc"), expected_abc);

        // BLAKE2s-256("").
        let expected_empty: [u8; 32] =
            hex_to_bytes("69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9");
        assert_eq!(blake2s_256(b""), expected_empty);

        // WireGuard whitepaper construction hash check (verified via stdlib blake2s).
        let noise_hash = blake2s_256(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s");
        assert_eq!(
            noise_hash,
            hex_to_bytes::<32>("60e26daef327efc02ec335e2a025d2d016eb4206f87277f52d38d1988b78cd36")
        );
    }

    #[test]
    fn rfc7748_x25519_vectors() {
        // RFC 7748 §5.2 Vector 1.
        let s1 =
            hex_to_bytes::<32>("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u1 =
            hex_to_bytes::<32>("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        let r1 =
            hex_to_bytes::<32>("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
        assert_eq!(x25519_raw(&s1, &u1), r1);

        // RFC 7748 §5.2 Vector 2.
        let s2 =
            hex_to_bytes::<32>("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
        let u2 =
            hex_to_bytes::<32>("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
        let r2 =
            hex_to_bytes::<32>("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
        assert_eq!(x25519_raw(&s2, &u2), r2);

        // RFC 7748 §6.1 Alice/Bob key exchange.
        let a_priv = PrivateKey::new(hex_to_bytes(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        ));
        let a_pub = PublicKey::new(hex_to_bytes(
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
        ));
        let b_priv = PrivateKey::new(hex_to_bytes(
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        ));
        let b_pub = PublicKey::new(hex_to_bytes(
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
        ));
        let shared_expected =
            hex_to_bytes::<32>("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

        let crypto = RealWireGuardCrypto;
        assert_eq!(crypto.public_key(&a_priv), a_pub);
        assert_eq!(crypto.public_key(&b_priv), b_pub);
        assert_eq!(
            crypto.dh(&a_priv, &b_pub).unwrap().as_bytes(),
            &shared_expected
        );
        assert_eq!(
            crypto.dh(&b_priv, &a_pub).unwrap().as_bytes(),
            &shared_expected
        );

        // Low-order all-zero point must be rejected.
        assert_eq!(
            crypto.dh(&a_priv, &PublicKey::new([0u8; 32])),
            Err(WgError::InvalidKey)
        );
    }

    #[test]
    fn rfc8439_chacha20_poly1305_and_xchacha_vectors() {
        // RFC 8439 §2.3.2 ChaCha20 block test vector.
        let key: [u8; 32] =
            hex_to_bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let nonce: [u8; 12] = hex_to_bytes("000000090000004a00000000");
        let block = chacha20_block(&key, 1, &nonce);
        let expected_block: [u8; 64] = hex_to_bytes(
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e\
             d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e",
        );
        assert_eq!(block, expected_block);

        // RFC 8439 §2.5.2 Poly1305 vector.
        let poly_key: [u8; 32] =
            hex_to_bytes("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
        let poly_msg = b"Cryptographic Forum Research Group";
        let poly_expected: [u8; 16] = hex_to_bytes("a8061dc1305136c6c22b8baf0c0127a9");
        assert_eq!(poly1305_mac(&poly_key, poly_msg), poly_expected);

        // RFC 8439 §2.8.2 AEAD ChaCha20-Poly1305 vector.
        let aead_key: [u8; 32] =
            hex_to_bytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let aead_nonce: [u8; 12] = hex_to_bytes("070000004041424344454647");
        let aad: [u8; 12] = hex_to_bytes("50515253c0c1c2c3c4c5c6c7");
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct_tag = hex_to_bytes::<130>(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116\
             1ae10b594f09e26a7e902ecbd0600691",
        );
        let mut ct = [0u8; 130];
        let written = chacha20_poly1305_seal(&aead_key, &aead_nonce, pt, &aad, &mut ct).unwrap();
        assert_eq!(written, 130);
        assert_eq!(ct, expected_ct_tag);

        let mut dec = [0xee; 114];
        let dec_len = chacha20_poly1305_open(&aead_key, &aead_nonce, &ct, &aad, &mut dec).unwrap();
        assert_eq!(dec_len, pt.len());
        assert_eq!(&dec, pt);

        // Tamper tag -> error + zeroized output.
        ct[129] ^= 1;
        dec.fill(0xcc);
        assert_eq!(
            chacha20_poly1305_open(&aead_key, &aead_nonce, &ct, &aad, &mut dec),
            Err(WgError::AuthFailed)
        );
        assert!(dec.iter().all(|&b| b == 0));

        // draft-irtf-cfrg-xchacha §2.2.1 HChaCha20 vector.
        let hnonce: [u8; 16] = hex_to_bytes("000000090000004a0000000031415927");
        let hexpected: [u8; 32] =
            hex_to_bytes("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc");
        assert_eq!(hchacha20(&key, &hnonce), hexpected);

        // XChaCha20-Poly1305 roundtrip + tamper rejection.
        let xnonce: [u8; 24] = hex_to_bytes("404142434445464748494a4b4c4d4e4f5051525354555657");
        let xmsg = b"wireguard-cookie";
        let mut xct = [0u8; 16 + TAG_LEN];
        let xw = xchacha20_poly1305_seal(&aead_key, &xnonce, xmsg, b"mac1", &mut xct).unwrap();
        assert_eq!(xw, 32);
        let mut xout = [0xff; 16];
        assert_eq!(
            xchacha20_poly1305_open(&aead_key, &xnonce, &xct, b"mac1", &mut xout),
            Ok(16)
        );
        assert_eq!(&xout, xmsg);
        xct[0] ^= 0x40;
        assert_eq!(
            xchacha20_poly1305_open(&aead_key, &xnonce, &xct, b"mac1", &mut xout),
            Err(WgError::AuthFailed)
        );
        assert!(xout.iter().all(|&b| b == 0));
    }

    #[test]
    fn real_crypto_full_noise_handshake_cookie_and_transport() {
        let crypto = RealWireGuardCrypto::new();
        let alice_static = Keypair::from_private(&crypto, PrivateKey::new([0x11; KEY_LEN]));
        let bob_static = Keypair::from_private(&crypto, PrivateKey::new([0x22; KEY_LEN]));
        let alice_eph = Keypair::from_private(&crypto, PrivateKey::new([0x33; KEY_LEN]));
        let bob_eph = Keypair::from_private(&crypto, PrivateKey::new([0x44; KEY_LEN]));
        let psk = PresharedKey::new([0x55; KEY_LEN]);

        let mut alice_hs = HandshakeState::new();
        let mut bob_hs = HandshakeState::new();
        let ts0 = Tai64n::from_unix_monotonic(1_700_000_000, 1, None);
        let ts1 = Tai64n::from_unix_monotonic(1_700_000_000, 0, Some(&ts0));
        assert!(ts1.is_strictly_after(&ts0));

        let mut init = alice_hs
            .initiate(
                &crypto,
                &alice_static,
                alice_eph,
                &bob_static.public,
                1001,
                ts1,
                100,
            )
            .unwrap();

        // Stamp and verify cookie MAC1/MAC2 under load with real BLAKE2s + XChaCha20-Poly1305.
        let checker = CookieChecker::new(
            &crypto,
            &bob_static.public,
            SymmetricKey::new([0x77; KEY_LEN]),
            100,
        );
        let mut pcookie = PeerCookieState::new(&crypto, &bob_static.public);
        let encoded_init = init.encode();
        let (mac1, mac2) = pcookie.stamp_macs(&crypto, &encoded_init[..116], 100);
        init.mac1 = mac1;
        init.mac2 = mac2;
        assert_eq!(
            checker.verify_macs(
                &crypto,
                &encoded_init[..116],
                &mac1,
                &mac2,
                &[10, 0, 0, 2],
                true
            ),
            CookieCheckResult::NeedCookie
        );
        let reply = checker
            .create_cookie_reply(&crypto, 1001, [0x99; XNONCE_LEN], &mac1, &[10, 0, 0, 2])
            .unwrap();
        pcookie.consume_cookie_reply(&crypto, &reply, 101).unwrap();
        let (mac1_r, mac2_r) = pcookie.stamp_macs(&crypto, &encoded_init[..116], 102);
        assert_eq!(
            checker.verify_macs(
                &crypto,
                &encoded_init[..116],
                &mac1_r,
                &mac2_r,
                &[10, 0, 0, 2],
                true
            ),
            CookieCheckResult::Valid
        );

        let (resp, mut bob_kp) = bob_hs
            .respond(
                &crypto,
                &bob_static,
                &alice_static.public,
                bob_eph,
                &psk,
                2002,
                &init,
                102,
            )
            .unwrap();
        let mut alice_kp = alice_hs
            .finalize_initiator(&crypto, &alice_static, &psk, &resp, 102)
            .unwrap();
        assert_eq!(alice_hs.phase(), HandshakePhase::Established);

        let msg = b"real Noise_IKpsk2 X25519 ChaCha20-Poly1305 BLAKE2s";
        let mut ct = [0u8; 50 + TAG_LEN];
        let (hdr, ct_len) = alice_kp
            .encrypt_transport(&crypto, msg, 102, &mut ct)
            .unwrap();
        let mut out = [0u8; 64];
        let dec = bob_kp
            .decrypt_transport(&crypto, &hdr, &ct[..ct_len], 102, &mut out)
            .unwrap();
        assert_eq!(&out[..dec], msg);
    }
}
