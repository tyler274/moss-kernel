//! Pure-Rust `no_std` FIPS 180-4 SHA-1, HMAC-SHA1, and PBKDF2-HMAC-SHA1 (RFC 2898).
//!
//! Used exclusively for OpenZFS `keyformat=passphrase` wrapping key derivation
//! (`PKCS5_PBKDF2_HMAC_SHA1` in `lib/libzfs/libzfs_crypto.c`).

const SHA1_BLOCK_LEN: usize = 64;
const SHA1_DIGEST_LEN: usize = 20;

const H0: [u32; 5] = [
    0x6745_2301,
    0xEFCD_AB89,
    0x98BA_DCFE,
    0x1032_5476,
    0xC3D2_E1F0,
];

/// Streaming SHA-1 hasher.
#[derive(Debug, Clone)]
pub struct Sha1 {
    state: [u32; 5],
    buf: [u8; SHA1_BLOCK_LEN],
    buf_len: usize,
    total_bits: u64,
}

impl Default for Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha1 {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: H0,
            buf: [0u8; SHA1_BLOCK_LEN],
            buf_len: 0,
            total_bits: 0,
        }
    }

    pub fn update(&mut self, mut input: &[u8]) {
        self.total_bits = self
            .total_bits
            .wrapping_add((input.len() as u64).wrapping_mul(8));

        if self.buf_len > 0 {
            let need = SHA1_BLOCK_LEN - self.buf_len;
            if input.len() < need {
                self.buf[self.buf_len..self.buf_len + input.len()].copy_from_slice(input);
                self.buf_len += input.len();
                return;
            }
            self.buf[self.buf_len..SHA1_BLOCK_LEN].copy_from_slice(&input[..need]);
            let blk = self.buf;
            compress(&mut self.state, &blk);
            self.buf_len = 0;
            input = &input[need..];
        }

        let (chunks, rem) = input.as_chunks::<SHA1_BLOCK_LEN>();
        for blk in chunks {
            compress(&mut self.state, blk);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    #[must_use]
    pub fn finalize(mut self) -> [u8; SHA1_DIGEST_LEN] {
        let mut pad = [0u8; SHA1_BLOCK_LEN];
        pad[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
        pad[self.buf_len] = 0x80;
        if self.buf_len >= 56 {
            compress(&mut self.state, &pad);
            pad = [0u8; SHA1_BLOCK_LEN];
        }
        pad[56..64].copy_from_slice(&self.total_bits.to_be_bytes());
        compress(&mut self.state, &pad);

        let mut out = [0u8; SHA1_DIGEST_LEN];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

fn compress(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0u32; 80];
    let (words, _) = block.as_chunks::<4>();
    for (slot, word) in w.iter_mut().take(16).zip(words.iter()) {
        *slot = u32::from_be_bytes(*word);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }

    let [mut a, mut b, mut c, mut d, mut e] = *state;
    for (i, &wi) in w.iter().enumerate() {
        let (f, k) = match i {
            0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
            20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
            _ => (b ^ c ^ d, 0xCA62_C1D6u32),
        };
        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(wi);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
}

/// Compute SHA-1 digest over `data`.
#[must_use]
pub fn sha1_digest(data: &[u8]) -> [u8; SHA1_DIGEST_LEN] {
    let mut h = Sha1::new();
    h.update(data);
    h.finalize()
}

/// Precomputed HMAC-SHA1 inner/outer state for fast repeated PBKDF2 rounds.
#[derive(Debug, Clone)]
struct HmacSha1Key {
    ipad_state: Sha1,
    opad_state: Sha1,
}

impl HmacSha1Key {
    fn new(key: &[u8]) -> Self {
        let mut key_block = [0u8; SHA1_BLOCK_LEN];
        if key.len() > SHA1_BLOCK_LEN {
            let d = sha1_digest(key);
            key_block[..SHA1_DIGEST_LEN].copy_from_slice(&d);
        } else {
            key_block[..key.len()].copy_from_slice(key);
        }

        let mut ipad = [0x36u8; SHA1_BLOCK_LEN];
        let mut opad = [0x5cu8; SHA1_BLOCK_LEN];
        for i in 0..SHA1_BLOCK_LEN {
            ipad[i] ^= key_block[i];
            opad[i] ^= key_block[i];
        }

        let mut ipad_state = Sha1::new();
        ipad_state.update(&ipad);
        let mut opad_state = Sha1::new();
        opad_state.update(&opad);

        Self {
            ipad_state,
            opad_state,
        }
    }

    fn mac(&self, data: &[u8]) -> [u8; SHA1_DIGEST_LEN] {
        let mut inner = self.ipad_state.clone();
        inner.update(data);
        let inner_digest = inner.finalize();

        let mut outer = self.opad_state.clone();
        outer.update(&inner_digest);
        outer.finalize()
    }

    fn mac_two(&self, a: &[u8], b: &[u8]) -> [u8; SHA1_DIGEST_LEN] {
        let mut inner = self.ipad_state.clone();
        inner.update(a);
        inner.update(b);
        let inner_digest = inner.finalize();

        let mut outer = self.opad_state.clone();
        outer.update(&inner_digest);
        outer.finalize()
    }
}

/// Compute one-shot HMAC-SHA1.
#[must_use]
pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; SHA1_DIGEST_LEN] {
    HmacSha1Key::new(key).mac(data)
}

/// Derive key material with RFC 2898 PBKDF2-HMAC-SHA1.
pub fn pbkdf2_hmac_sha1(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    let prf = HmacSha1Key::new(password);
    let mut block_idx = 1u32;
    let mut offset = 0usize;

    while offset < out.len() {
        let mut u = prf.mac_two(salt, &block_idx.to_be_bytes());
        let mut t = u;
        for _ in 1..iterations {
            u = prf.mac(&u);
            for i in 0..SHA1_DIGEST_LEN {
                t[i] ^= u[i];
            }
        }
        let take = SHA1_DIGEST_LEN.min(out.len() - offset);
        out[offset..offset + take].copy_from_slice(&t[..take]);
        offset += take;
        block_idx = block_idx.wrapping_add(1);
    }
}
