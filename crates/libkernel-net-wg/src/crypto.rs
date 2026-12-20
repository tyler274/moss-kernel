//! Cryptographic primitives, secret-key wrappers, and explicit zeroization for
//! `libkernel-net-wg`.
//!
//! All secret material is stored in [`SecretBytes`], which redacts its `Debug`
//! output, compares in constant time via [`ct_eq`], and clears its storage with
//! [`zeroize_bytes`] on [`Drop`].
//!
//! The protocol state machines are generic over [`WireGuardCrypto`] so the
//! kernel can bind production X25519 / BLAKE2s / ChaCha20-Poly1305 /
//! XChaCha20-Poly1305 / TAI64N implementations while host tests, Miri, and Kani
//! run quickly against [`DeterministicTestCrypto`] with zero external build
//! dependencies.

use core::fmt;
#[cfg(not(kani))]
use core::hint::black_box;
#[cfg(not(kani))]
use core::sync::atomic::{Ordering, compiler_fence};

use crate::WgError;

/// Length of a Curve25519 / symmetric / chaining key in bytes.
pub const KEY_LEN: usize = 32;
/// Length of a BLAKE2s digest / Noise hash in bytes.
pub const HASH_LEN: usize = 32;
/// Length of a WireGuard `MAC1` / `MAC2` tag in bytes.
pub const MAC_LEN: usize = 16;
/// Length of an AEAD authentication tag in bytes.
pub const TAG_LEN: usize = 16;
/// Length of a WireGuard cookie value in bytes.
pub const COOKIE_LEN: usize = 16;
/// Length of an XChaCha20-Poly1305 nonce in bytes.
pub const XNONCE_LEN: usize = 24;
/// Length of a TAI64N timestamp in bytes.
pub const TIMESTAMP_LEN: usize = 12;

/// Explicitly overwrites `buf` with zeros and prevents dead-store elimination.
///
/// Under Kani the per-buffer `black_box` and `compiler_fence` are omitted to
/// avoid unnecessary CBMC pointer escapes while preserving identical zeroing
/// semantics.
pub fn zeroize_bytes(buf: &mut [u8]) {
    buf.fill(0);
    #[cfg(not(kani))]
    {
        black_box(buf);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Constant-time byte-slice equality check.
///
/// Returns `false` if lengths differ. When lengths match, visits every byte
/// without early exit.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Fixed-size secret byte buffer that zeroizes itself on [`Drop`], redacts
/// [`fmt::Debug`], and compares in constant time.
pub struct SecretBytes<const N: usize>([u8; N]);

impl<const N: usize> SecretBytes<N> {
    /// Creates a new secret wrapper from raw bytes.
    pub const fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// Creates an all-zero secret buffer.
    pub const fn zeroed() -> Self {
        Self([0u8; N])
    }

    /// Returns a read-only view of the secret bytes.
    pub const fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }

    /// Returns a mutable view of the secret bytes.
    pub fn as_bytes_mut(&mut self) -> &mut [u8; N] {
        &mut self.0
    }

    /// Returns `true` if every byte is zero (constant-time scan).
    pub fn is_all_zero(&self) -> bool {
        let mut acc = 0u8;
        for &b in &self.0 {
            acc |= b;
        }
        acc == 0
    }

    /// Immediately overwrites the buffer contents with zeros.
    pub fn zeroize(&mut self) {
        zeroize_bytes(&mut self.0);
    }

    /// Copies the bytes into a fresh [`SecretBytes`] without implementing
    /// implicit `Copy`.
    pub fn clone_secret(&self) -> Self {
        Self(self.0)
    }
}

impl<const N: usize> Drop for SecretBytes<N> {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

impl<const N: usize> PartialEq for SecretBytes<N> {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }
}

impl<const N: usize> Eq for SecretBytes<N> {}

impl<const N: usize> fmt::Debug for SecretBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes<{N}>([REDACTED])")
    }
}

/// Static or ephemeral X25519 private key (zeroized on drop).
pub type PrivateKey = SecretBytes<KEY_LEN>;
/// Symmetric AEAD or intermediate DH/KDF key (zeroized on drop).
pub type SymmetricKey = SecretBytes<KEY_LEN>;
/// Optional pre-shared key (`Noise_IKpsk2`, zeroized on drop).
pub type PresharedKey = SecretBytes<KEY_LEN>;
/// Noise chaining key `ck` (zeroized on drop).
pub type ChainingKey = SecretBytes<KEY_LEN>;
/// Cookie `MAC1` / `cookie` symmetric key (zeroized on drop).
pub type CookieKey = SecretBytes<KEY_LEN>;

/// X25519 public key (non-secret identity).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicKey(pub [u8; KEY_LEN]);

impl PublicKey {
    /// Creates a public key from raw bytes.
    pub const fn new(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 32-byte encoding.
    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Returns `true` if the key is all zeros (disallowed WireGuard peer key).
    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|&b| b == 0)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({:02x}{:02x}..)", self.0[0], self.0[1])
    }
}

/// WireGuard static/ephemeral keypair. The private key is zeroized on drop.
pub struct Keypair {
    /// Secret private key.
    pub private: PrivateKey,
    /// Corresponding public key.
    pub public: PublicKey,
}

impl Keypair {
    /// Constructs a keypair by deriving the public key via `crypto`.
    pub fn from_private<C: WireGuardCrypto + ?Sized>(crypto: &C, private: PrivateKey) -> Self {
        let public = crypto.public_key(&private);
        Self { private, public }
    }
}

impl fmt::Debug for Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keypair")
            .field("public", &self.public)
            .field("private", &"[REDACTED]")
            .finish()
    }
}

/// WireGuard TAI64N timestamp (big-endian 8-byte seconds + 4-byte nanoseconds).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Tai64n(pub [u8; TIMESTAMP_LEN]);

impl Tai64n {
    /// Creates a TAI64N timestamp from raw big-endian bytes.
    pub const fn from_bytes(bytes: [u8; TIMESTAMP_LEN]) -> Self {
        Self(bytes)
    }

    /// Builds a deterministic TAI64N value from `(unix_secs, nanos)`.
    pub const fn from_unix(unix_secs: u64, nanos: u32) -> Self {
        // TAI64 epoch offset (2^62 + 10s leap offset) for monotonic ordering.
        let tai_secs = (1u64 << 62).wrapping_add(unix_secs).wrapping_add(10);
        let s = tai_secs.to_be_bytes();
        let n = nanos.to_be_bytes();
        Self([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], n[0], n[1], n[2], n[3],
        ])
    }

    /// Builds a strictly monotonic TAI64N timestamp from `(unix_secs, nanos)`,
    /// incrementing by 1 ns over `prev` if the wall clock did not advance.
    pub fn from_unix_monotonic(unix_secs: u64, nanos: u32, prev: Option<&Self>) -> Self {
        let candidate = Self::from_unix(unix_secs, nanos);
        let Some(p) = prev else {
            return candidate;
        };
        if candidate.is_strictly_after(p) {
            return candidate;
        }
        // Increment big-endian 96-bit value by 1 (saturating on max).
        let mut next = p.0;
        for byte in next.iter_mut().rev() {
            if *byte < u8::MAX {
                *byte += 1;
                break;
            }
            *byte = 0;
        }
        let incremented = Self(next);
        if incremented.is_strictly_after(p) {
            incremented
        } else {
            *p
        }
    }

    /// Returns the raw 12-byte big-endian encoding.
    pub const fn as_bytes(&self) -> &[u8; TIMESTAMP_LEN] {
        &self.0
    }

    /// Returns `true` if `self` is strictly newer than `other`.
    pub fn is_strictly_after(&self, other: &Self) -> bool {
        self.0 > other.0
    }
}

/// Pluggable cryptographic provider required by the WireGuard protocol core.
pub trait WireGuardCrypto {
    /// Derives the X25519 public key for `private`.
    fn public_key(&self, private: &PrivateKey) -> PublicKey;

    /// Computes X25519 Diffie-Hellman shared secret.
    fn dh(&self, private: &PrivateKey, public: &PublicKey) -> Result<SymmetricKey, WgError>;

    /// Computes `HASH(data)` (BLAKE2s-256 in WireGuard).
    fn hash(&self, data: &[u8]) -> [u8; HASH_LEN];

    /// Computes `HASH(a || b)` (BLAKE2s-256 in WireGuard).
    fn hash2(&self, a: &[u8], b: &[u8]) -> [u8; HASH_LEN];

    /// Computes `MAC(key, msg)` (keyed BLAKE2s-128 in WireGuard).
    fn mac(&self, key: &[u8], msg: &[u8]) -> [u8; MAC_LEN];

    /// Noise `KDF1(key, input)` returning `(tau1)`.
    fn kdf1(&self, key: &ChainingKey, input: &[u8]) -> ChainingKey;

    /// Noise `KDF2(key, input)` returning `(tau1, tau2)`.
    fn kdf2(&self, key: &ChainingKey, input: &[u8]) -> (ChainingKey, SymmetricKey);

    /// Noise `KDF3(key, input)` returning `(tau1, tau2, tau3)`.
    fn kdf3(&self, key: &ChainingKey, input: &[u8]) -> (ChainingKey, SymmetricKey, SymmetricKey);

    /// Encrypts `plaintext` with `ad` and writes `plaintext.len() + TAG_LEN` bytes to `out`.
    fn aead_seal(
        &self,
        key: &SymmetricKey,
        counter: u64,
        plaintext: &[u8],
        ad: &[u8],
        out: &mut [u8],
    ) -> Result<usize, WgError>;

    /// Authenticates and decrypts `ciphertext_and_tag` with `ad` into `out`.
    ///
    /// Callers should prefer [`aead_open_strict`] so `out` is always zeroized
    /// on any failure regardless of provider behavior.
    fn aead_open(
        &self,
        key: &SymmetricKey,
        counter: u64,
        ciphertext_and_tag: &[u8],
        ad: &[u8],
        out: &mut [u8],
    ) -> Result<usize, WgError>;

    /// Encrypts a cookie reply with a 24-byte nonce (`XChaCha20-Poly1305` in WireGuard).
    fn xaead_seal(
        &self,
        key: &CookieKey,
        nonce: &[u8; XNONCE_LEN],
        plaintext: &[u8],
        ad: &[u8],
        out: &mut [u8],
    ) -> Result<usize, WgError>;

    /// Authenticates and decrypts a cookie reply with a 24-byte nonce.
    fn xaead_open(
        &self,
        key: &CookieKey,
        nonce: &[u8; XNONCE_LEN],
        ciphertext_and_tag: &[u8],
        ad: &[u8],
        out: &mut [u8],
    ) -> Result<usize, WgError>;
}

/// Fail-closed wrapper around [`WireGuardCrypto::aead_open`].
///
/// Guarantees that `out` is completely zeroized on every error path (short
/// input, short output buffer, or authentication failure), preventing any
/// unauthenticated partial plaintext from escaping.
pub fn aead_open_strict<C: WireGuardCrypto + ?Sized>(
    crypto: &C,
    key: &SymmetricKey,
    counter: u64,
    ciphertext_and_tag: &[u8],
    ad: &[u8],
    out: &mut [u8],
) -> Result<usize, WgError> {
    let Some(expected_pt_len) = ciphertext_and_tag.len().checked_sub(TAG_LEN) else {
        zeroize_bytes(out);
        return Err(WgError::InvalidLength);
    };
    if out.len() < expected_pt_len {
        zeroize_bytes(out);
        return Err(WgError::BufferTooSmall);
    }
    match crypto.aead_open(key, counter, ciphertext_and_tag, ad, out) {
        Ok(written) if written == expected_pt_len => Ok(written),
        Ok(_) => {
            zeroize_bytes(out);
            Err(WgError::AuthFailed)
        }
        Err(err) => {
            zeroize_bytes(out);
            Err(err)
        }
    }
}

/// Fail-closed wrapper around [`WireGuardCrypto::xaead_open`].
///
/// Guarantees that `out` is zeroized on every error path.
pub fn xaead_open_strict<C: WireGuardCrypto + ?Sized>(
    crypto: &C,
    key: &CookieKey,
    nonce: &[u8; XNONCE_LEN],
    ciphertext_and_tag: &[u8],
    ad: &[u8],
    out: &mut [u8],
) -> Result<usize, WgError> {
    let Some(expected_pt_len) = ciphertext_and_tag.len().checked_sub(TAG_LEN) else {
        zeroize_bytes(out);
        return Err(WgError::InvalidLength);
    };
    if out.len() < expected_pt_len {
        zeroize_bytes(out);
        return Err(WgError::BufferTooSmall);
    }
    match crypto.xaead_open(key, nonce, ciphertext_and_tag, ad, out) {
        Ok(written) if written == expected_pt_len => Ok(written),
        Ok(_) => {
            zeroize_bytes(out);
            Err(WgError::AuthFailed)
        }
        Err(err) => {
            zeroize_bytes(out);
            Err(err)
        }
    }
}

/// Non-cryptographic deterministic [`WireGuardCrypto`] implementation intended
/// exclusively for unit tests, Miri, and Kani state-machine verification.
///
/// # Security
///
/// This type provides **zero cryptographic security** and must never be used
/// for real network traffic. It exists solely to exercise handshake, cookie,
/// replay, and fail-closed AEAD paths without external dependencies.
#[derive(Clone, Copy, Debug, Default)]
pub struct DeterministicTestCrypto;

impl DeterministicTestCrypto {
    const fn mix64(mut x: u64) -> u64 {
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }

    fn fold_bytes(seed: u64, slices: &[&[u8]]) -> [u8; HASH_LEN] {
        let mut s = [
            Self::mix64(seed ^ 0x243f_6a88_85a3_08d3),
            Self::mix64(seed ^ 0x1319_8a2e_0370_7344),
            Self::mix64(seed ^ 0xa409_3822_299f_31d0),
            Self::mix64(seed ^ 0x082e_fa98_ec4e_6c89),
        ];
        let mut idx = 0usize;
        for slice in slices {
            for &b in *slice {
                let lane = idx & 3;
                s[lane] = Self::mix64(s[lane] ^ u64::from(b) ^ (idx as u64));
                idx = idx.wrapping_add(1);
            }
            s[0] = Self::mix64(s[0] ^ (slice.len() as u64));
        }
        // Final sponge diffusion across all 4 state words so every lane affects
        // every output byte (including truncated 16-byte MAC tags).
        for round in 0..4 {
            let prev = s[(round + 3) & 3];
            s[round] = Self::mix64(s[round] ^ prev.rotate_left(17));
        }
        for round in 0..4 {
            let prev = s[(round + 3) & 3];
            s[round] = Self::mix64(s[round] ^ prev.rotate_left(29));
        }
        let mut out = [0u8; HASH_LEN];
        for (i, word) in s.iter().enumerate() {
            let final_w = Self::mix64(*word ^ s[(i + 1) & 3] ^ s[(i + 2) & 3]);
            out[i * 8..(i + 1) * 8].copy_from_slice(&final_w.to_le_bytes());
        }
        out
    }

    fn keystream_byte(key: &[u8; KEY_LEN], nonce: &[u8], pos: usize) -> u8 {
        let p = pos as u64;
        let k0 = u64::from_le_bytes([
            key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
        ]);
        let k1 = u64::from_le_bytes([
            key[8], key[9], key[10], key[11], key[12], key[13], key[14], key[15],
        ]);
        let mut st = Self::mix64(k0 ^ p);
        st = Self::mix64(st ^ k1);
        for (i, &b) in nonce.iter().enumerate() {
            st = Self::mix64(st ^ (u64::from(b) << ((i & 7) * 8)));
        }
        (st & 0xff) as u8
    }

    fn tag_for(key: &[u8; KEY_LEN], nonce: &[u8], ad: &[u8], ciphertext: &[u8]) -> [u8; TAG_LEN] {
        let full = Self::fold_bytes(0x5441_4731_4d41_4331, &[key, nonce, ad, ciphertext]);
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&full[..TAG_LEN]);
        tag
    }

    fn seal_inner(
        key: &[u8; KEY_LEN],
        nonce: &[u8],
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
        for (i, &p) in plaintext.iter().enumerate() {
            out[i] = p ^ Self::keystream_byte(key, nonce, i);
        }
        let tag = Self::tag_for(key, nonce, ad, &out[..plaintext.len()]);
        out[plaintext.len()..total].copy_from_slice(&tag);
        Ok(total)
    }

    fn open_inner(
        key: &[u8; KEY_LEN],
        nonce: &[u8],
        ciphertext_and_tag: &[u8],
        ad: &[u8],
        out: &mut [u8],
    ) -> Result<usize, WgError> {
        let pt_len = ciphertext_and_tag
            .len()
            .checked_sub(TAG_LEN)
            .ok_or(WgError::InvalidLength)?;
        if out.len() < pt_len {
            return Err(WgError::BufferTooSmall);
        }
        let ct = &ciphertext_and_tag[..pt_len];
        let tag = &ciphertext_and_tag[pt_len..];
        let expected = Self::tag_for(key, nonce, ad, ct);
        if !ct_eq(tag, &expected) {
            return Err(WgError::AuthFailed);
        }
        for (i, &c) in ct.iter().enumerate() {
            out[i] = c ^ Self::keystream_byte(key, nonce, i);
        }
        Ok(pt_len)
    }
}

impl WireGuardCrypto for DeterministicTestCrypto {
    fn public_key(&self, private: &PrivateKey) -> PublicKey {
        // Invertible-free deterministic tag so distinct private keys map to distinct public keys.
        let mut h = Self::fold_bytes(0x5055_424b_4559_3031, &[private.as_bytes()]);
        // Ensure test public keys are never all-zero.
        if h.iter().all(|&b| b == 0) {
            h[0] = 1;
        }
        PublicKey(h)
    }

    fn dh(&self, private: &PrivateKey, public: &PublicKey) -> Result<SymmetricKey, WgError> {
        if public.is_zero() {
            return Err(WgError::InvalidKey);
        }
        // Commutative combination: sort the two public keys so DH(a, B) == DH(b, A).
        let my_pub = self.public_key(private);
        let (first, second) = if my_pub.0 <= public.0 {
            (&my_pub.0, &public.0)
        } else {
            (&public.0, &my_pub.0)
        };
        Ok(SecretBytes::new(Self::fold_bytes(
            0x4448_5348_4152_4544,
            &[first, second],
        )))
    }

    fn hash(&self, data: &[u8]) -> [u8; HASH_LEN] {
        Self::fold_bytes(0x4841_5348_3130_3030, &[data])
    }

    fn hash2(&self, a: &[u8], b: &[u8]) -> [u8; HASH_LEN] {
        Self::fold_bytes(0x4841_5348_3230_3030, &[a, b])
    }

    fn mac(&self, key: &[u8], msg: &[u8]) -> [u8; MAC_LEN] {
        let full = Self::fold_bytes(0x4d41_4331_3030_3030, &[key, msg]);
        let mut out = [0u8; MAC_LEN];
        out.copy_from_slice(&full[..MAC_LEN]);
        out
    }

    fn kdf1(&self, key: &ChainingKey, input: &[u8]) -> ChainingKey {
        let prk = Self::fold_bytes(0x4b44_4650_524b_3031, &[key.as_bytes(), input]);
        let t1 = Self::fold_bytes(0x4b44_4654_3130_3031, &[&prk, &[1]]);
        SecretBytes::new(t1)
    }

    fn kdf2(&self, key: &ChainingKey, input: &[u8]) -> (ChainingKey, SymmetricKey) {
        let prk = Self::fold_bytes(0x4b44_4650_524b_3032, &[key.as_bytes(), input]);
        let t1 = Self::fold_bytes(0x4b44_4654_3130_3032, &[&prk, &[1]]);
        let t2 = Self::fold_bytes(0x4b44_4654_3230_3032, &[&prk, &t1, &[2]]);
        (SecretBytes::new(t1), SecretBytes::new(t2))
    }

    fn kdf3(&self, key: &ChainingKey, input: &[u8]) -> (ChainingKey, SymmetricKey, SymmetricKey) {
        let prk = Self::fold_bytes(0x4b44_4650_524b_3033, &[key.as_bytes(), input]);
        let t1 = Self::fold_bytes(0x4b44_4654_3130_3033, &[&prk, &[1]]);
        let t2 = Self::fold_bytes(0x4b44_4654_3230_3033, &[&prk, &t1, &[2]]);
        let t3 = Self::fold_bytes(0x4b44_4654_3330_3033, &[&prk, &t2, &[3]]);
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
        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&counter.to_le_bytes());
        Self::seal_inner(key.as_bytes(), &nonce, plaintext, ad, out)
    }

    fn aead_open(
        &self,
        key: &SymmetricKey,
        counter: u64,
        ciphertext_and_tag: &[u8],
        ad: &[u8],
        out: &mut [u8],
    ) -> Result<usize, WgError> {
        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&counter.to_le_bytes());
        Self::open_inner(key.as_bytes(), &nonce, ciphertext_and_tag, ad, out)
    }

    fn xaead_seal(
        &self,
        key: &CookieKey,
        nonce: &[u8; XNONCE_LEN],
        plaintext: &[u8],
        ad: &[u8],
        out: &mut [u8],
    ) -> Result<usize, WgError> {
        Self::seal_inner(key.as_bytes(), nonce, plaintext, ad, out)
    }

    fn xaead_open(
        &self,
        key: &CookieKey,
        nonce: &[u8; XNONCE_LEN],
        ciphertext_and_tag: &[u8],
        ad: &[u8],
        out: &mut [u8],
    ) -> Result<usize, WgError> {
        Self::open_inner(key.as_bytes(), nonce, ciphertext_and_tag, ad, out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeroize_and_secret_debug_redact() {
        let mut secret = PrivateKey::new([0xaa; KEY_LEN]);
        assert!(!secret.is_all_zero());
        let formatted = alloc::format!("{secret:?}");
        assert!(formatted.contains("REDACTED"));
        assert!(!formatted.contains("aa"));
        secret.zeroize();
        assert!(secret.is_all_zero());
    }

    #[test]
    fn ct_eq_basics() {
        assert!(ct_eq(b"wireguard", b"wireguard"));
        assert!(!ct_eq(b"wireguard", b"wireguarx"));
        assert!(!ct_eq(b"short", b"longer"));
    }

    #[test]
    fn aead_roundtrip_and_strict_zeroize_on_tamper() {
        let crypto = DeterministicTestCrypto;
        let key = SymmetricKey::new([0x42; KEY_LEN]);
        let pt = b"secret tunnel payload";
        let ad = b"header";
        let mut ct = [0u8; 21 + TAG_LEN];
        let written = crypto.aead_seal(&key, 7, pt, ad, &mut ct).unwrap();
        assert_eq!(written, pt.len() + TAG_LEN);

        let mut out = [0xee; 32];
        let dec = aead_open_strict(&crypto, &key, 7, &ct, ad, &mut out).unwrap();
        assert_eq!(&out[..dec], pt);

        // Tamper with the tag and confirm out is fully zeroized.
        ct[written - 1] ^= 1;
        out.fill(0xcc);
        let err = aead_open_strict(&crypto, &key, 7, &ct, ad, &mut out);
        assert_eq!(err, Err(WgError::AuthFailed));
        assert!(out.iter().all(|&b| b == 0));
    }
}
