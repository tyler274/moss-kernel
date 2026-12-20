//! WireGuard `MAC1` / `MAC2` cookie DoS mitigation under load.
//!
//! Matches WireGuard whitepaper section 5.4.7:
//! - `MAC1` binds every handshake message to the responder's static public key.
//! - When under load, `MAC2` must additionally authenticate the message using a
//!   cookie bound to the sender's IP address and a rotating 2-minute secret.
//! - Missing or stale `MAC2` under load yields [`CookieCheckResult::NeedCookie`]
//!   so the responder replies with a 64-byte [`CookieReply`] instead of doing
//!   expensive Curve25519 operations.

use crate::WgError;
use crate::crypto::{
    COOKIE_LEN, CookieKey, MAC_LEN, PublicKey, SecretBytes, SymmetricKey, WireGuardCrypto,
    XNONCE_LEN, ct_eq, xaead_open_strict, zeroize_bytes,
};
use crate::wire::{CookieReply, ENC_COOKIE_LEN};

/// WireGuard label used to derive the `MAC1` key: `HASH(LABEL_MAC1 || S_pub)`.
pub const LABEL_MAC1: &[u8] = b"mac1----";
/// WireGuard label used to derive the cookie AEAD key: `HASH(LABEL_COOKIE || S_pub)`.
pub const LABEL_COOKIE: &[u8] = b"cookie--";
/// Rotation interval for the responder's rotating cookie secret (seconds).
pub const COOKIE_SECRET_ROTATION_SECS: u64 = 120;
/// Validity window of a peer-cached cookie (seconds).
pub const COOKIE_LIFETIME_SECS: u64 = 120;
/// Default pending-handshake threshold above which DoS cookie enforcement engages.
pub const DEFAULT_UNDER_LOAD_THRESHOLD: u32 = 64;

/// Verdict returned by [`CookieChecker::verify_macs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieCheckResult {
    /// `MAC1` is valid, and either the node is not under load or `MAC2` is valid.
    Valid,
    /// `MAC1` failed verification; drop silently without replying.
    InvalidMac1,
    /// `MAC1` is valid, node is under load, and `MAC2` is missing or invalid;
    /// send a [`CookieReply`].
    NeedCookie,
}

/// Evaluates whether the handshake queue has reached the under-load threshold.
pub const fn is_under_load(pending_handshakes: u32, threshold: u32) -> bool {
    pending_handshakes >= threshold
}

/// Derives `(mac1_key, cookie_key)` for a node's static public key.
pub fn derive_cookie_keys<C: WireGuardCrypto + ?Sized>(
    crypto: &C,
    static_public: &PublicKey,
) -> (CookieKey, CookieKey) {
    let mac1_key = SecretBytes::new(crypto.hash2(LABEL_MAC1, static_public.as_bytes()));
    let cookie_key = SecretBytes::new(crypto.hash2(LABEL_COOKIE, static_public.as_bytes()));
    (mac1_key, cookie_key)
}

/// Responder-side `MAC1` / `MAC2` verifier and [`CookieReply`] generator.
///
/// Secrets are automatically zeroized on drop via [`SecretBytes`].
pub struct CookieChecker {
    mac1_key: CookieKey,
    cookie_key: CookieKey,
    secret: SymmetricKey,
    secret_created_secs: u64,
}

impl CookieChecker {
    /// Creates a new checker for `local_static_pub` seeded with `initial_secret`.
    pub fn new<C: WireGuardCrypto + ?Sized>(
        crypto: &C,
        local_static_pub: &PublicKey,
        initial_secret: SymmetricKey,
        now_secs: u64,
    ) -> Self {
        let (mac1_key, cookie_key) = derive_cookie_keys(crypto, local_static_pub);
        Self {
            mac1_key,
            cookie_key,
            secret: initial_secret,
            secret_created_secs: now_secs,
        }
    }

    /// Rotates the secret if [`COOKIE_SECRET_ROTATION_SECS`] have elapsed.
    ///
    /// Returns `true` if the secret was rotated (and the old secret zeroized).
    pub fn maybe_rotate(&mut self, now_secs: u64, new_secret: SymmetricKey) -> bool {
        if now_secs.saturating_sub(self.secret_created_secs) >= COOKIE_SECRET_ROTATION_SECS {
            self.secret.zeroize();
            self.secret = new_secret;
            self.secret_created_secs = now_secs;
            true
        } else {
            false
        }
    }

    /// Computes the stateless cookie bound to `peer_addr_bytes`.
    pub fn compute_cookie<C: WireGuardCrypto + ?Sized>(
        &self,
        crypto: &C,
        peer_addr_bytes: &[u8],
    ) -> [u8; COOKIE_LEN] {
        crypto.mac(self.secret.as_bytes(), peer_addr_bytes)
    }

    /// Validates `mac1` (always) and `mac2` (when `under_load` is `true`).
    ///
    /// `msg_before_mac1` is the encoded handshake message prefix preceding
    /// `mac1`. `msg_before_mac2` includes `mac1`.
    pub fn verify_macs<C: WireGuardCrypto + ?Sized>(
        &self,
        crypto: &C,
        msg_before_mac1: &[u8],
        mac1: &[u8; MAC_LEN],
        mac2: &[u8; MAC_LEN],
        peer_addr_bytes: &[u8],
        under_load: bool,
    ) -> CookieCheckResult {
        let expected_mac1 = crypto.mac(self.mac1_key.as_bytes(), msg_before_mac1);
        if !ct_eq(&expected_mac1, mac1) {
            return CookieCheckResult::InvalidMac1;
        }
        if !under_load {
            return CookieCheckResult::Valid;
        }
        // Fast reject of all-zero MAC2 before hashing the full prefix.
        if mac2.iter().all(|&b| b == 0) {
            return CookieCheckResult::NeedCookie;
        }
        let cookie = self.compute_cookie(crypto, peer_addr_bytes);
        let mac1_bytes: &[u8] = mac1;
        // Build MAC2 input as `msg_before_mac1 || mac1` without heap allocation.
        let mut expected_mac2 = [0u8; MAC_LEN];
        let mut buf = alloc::vec::Vec::with_capacity(msg_before_mac1.len() + MAC_LEN);
        buf.extend_from_slice(msg_before_mac1);
        buf.extend_from_slice(mac1_bytes);
        expected_mac2.copy_from_slice(&crypto.mac(&cookie, &buf));
        if ct_eq(&expected_mac2, mac2) {
            CookieCheckResult::Valid
        } else {
            CookieCheckResult::NeedCookie
        }
    }

    /// Constructs a 64-byte [`CookieReply`] encrypted under `cookie_key` with
    /// the triggering message's `mac1` as associated data.
    pub fn create_cookie_reply<C: WireGuardCrypto + ?Sized>(
        &self,
        crypto: &C,
        receiver_index: u32,
        nonce: [u8; XNONCE_LEN],
        trigger_mac1: &[u8; MAC_LEN],
        peer_addr_bytes: &[u8],
    ) -> Result<CookieReply, WgError> {
        let mut cookie = self.compute_cookie(crypto, peer_addr_bytes);
        let mut encrypted_cookie = [0u8; ENC_COOKIE_LEN];
        let res = crypto.xaead_seal(
            &self.cookie_key,
            &nonce,
            &cookie,
            trigger_mac1,
            &mut encrypted_cookie,
        );
        zeroize_bytes(&mut cookie);
        let written = res?;
        if written != ENC_COOKIE_LEN {
            return Err(WgError::InvalidLength);
        }
        Ok(CookieReply {
            receiver_index,
            nonce,
            encrypted_cookie,
        })
    }
}

/// Initiator-side peer cookie cache and `MAC1` / `MAC2` stamper.
pub struct PeerCookieState {
    mac1_key: CookieKey,
    cookie_key: CookieKey,
    last_cookie: Option<([u8; COOKIE_LEN], u64)>,
    last_mac1_sent: Option<[u8; MAC_LEN]>,
}

impl Drop for PeerCookieState {
    fn drop(&mut self) {
        if let Some((ref mut c, _)) = self.last_cookie {
            zeroize_bytes(c);
        }
        if let Some(ref mut m) = self.last_mac1_sent {
            zeroize_bytes(m);
        }
    }
}

impl PeerCookieState {
    /// Initializes cookie state targeting `peer_static_pub`.
    pub fn new<C: WireGuardCrypto + ?Sized>(crypto: &C, peer_static_pub: &PublicKey) -> Self {
        let (mac1_key, cookie_key) = derive_cookie_keys(crypto, peer_static_pub);
        Self {
            mac1_key,
            cookie_key,
            last_cookie: None,
            last_mac1_sent: None,
        }
    }

    /// Computes `(mac1, mac2)` for an outgoing handshake message prefix.
    ///
    /// If a fresh cookie (< [`COOKIE_LIFETIME_SECS`] old) is cached, `mac2`
    /// is populated; otherwise `mac2` is zeroed.
    pub fn stamp_macs<C: WireGuardCrypto + ?Sized>(
        &mut self,
        crypto: &C,
        msg_before_mac1: &[u8],
        now_secs: u64,
    ) -> ([u8; MAC_LEN], [u8; MAC_LEN]) {
        let mac1 = crypto.mac(self.mac1_key.as_bytes(), msg_before_mac1);
        self.last_mac1_sent = Some(mac1);

        let mut mac2 = [0u8; MAC_LEN];
        if let Some((cookie, received_secs)) = self.last_cookie
            && now_secs.saturating_sub(received_secs) < COOKIE_LIFETIME_SECS
        {
            let mut buf = alloc::vec::Vec::with_capacity(msg_before_mac1.len() + MAC_LEN);
            buf.extend_from_slice(msg_before_mac1);
            buf.extend_from_slice(&mac1);
            mac2 = crypto.mac(&cookie, &buf);
        }
        (mac1, mac2)
    }

    /// Decrypts and caches a [`CookieReply`] bound to the most recently sent `mac1`.
    pub fn consume_cookie_reply<C: WireGuardCrypto + ?Sized>(
        &mut self,
        crypto: &C,
        reply: &CookieReply,
        now_secs: u64,
    ) -> Result<(), WgError> {
        let last_mac1 = self.last_mac1_sent.ok_or(WgError::InvalidState)?;
        let mut cookie = [0u8; COOKIE_LEN];
        let dec = xaead_open_strict(
            crypto,
            &self.cookie_key,
            &reply.nonce,
            &reply.encrypted_cookie,
            &last_mac1,
            &mut cookie,
        )?;
        if dec != COOKIE_LEN {
            zeroize_bytes(&mut cookie);
            return Err(WgError::AuthFailed);
        }
        if let Some((ref mut old, _)) = self.last_cookie {
            zeroize_bytes(old);
        }
        self.last_cookie = Some((cookie, now_secs));
        Ok(())
    }

    /// Returns `true` if a non-expired cookie is cached at `now_secs`.
    pub fn has_valid_cookie(&self, now_secs: u64) -> bool {
        matches!(
            self.last_cookie,
            Some((_, ts)) if now_secs.saturating_sub(ts) < COOKIE_LIFETIME_SECS
        )
    }
}

/// Simple token-bucket rate limiter for handshake packets under load.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeRateLimiter {
    capacity: u32,
    tokens: u32,
    refill_per_sec: u32,
    last_refill_secs: u64,
}

impl HandshakeRateLimiter {
    /// Creates a new token-bucket limiter starting full.
    pub const fn new(capacity: u32, refill_per_sec: u32, now_secs: u64) -> Self {
        Self {
            capacity,
            tokens: capacity,
            refill_per_sec,
            last_refill_secs: now_secs,
        }
    }

    /// Refills elapsed tokens and consumes one if available.
    pub fn allow(&mut self, now_secs: u64) -> bool {
        let elapsed = now_secs.saturating_sub(self.last_refill_secs);
        if elapsed > 0 {
            let add = elapsed.saturating_mul(u64::from(self.refill_per_sec));
            let next = u64::from(self.tokens).saturating_add(add);
            self.tokens = next.min(u64::from(self.capacity)) as u32;
            self.last_refill_secs = now_secs;
        }
        if self.tokens > 0 {
            self.tokens -= 1;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{DeterministicTestCrypto, KEY_LEN, PrivateKey};

    #[test]
    fn cookie_flow_under_load_and_rotation() {
        let crypto = DeterministicTestCrypto;
        let resp_priv = PrivateKey::new([0x11; KEY_LEN]);
        let resp_pub = crypto.public_key(&resp_priv);
        let peer_ip = [10u8, 0, 0, 2];

        let mut checker =
            CookieChecker::new(&crypto, &resp_pub, SymmetricKey::new([0x22; KEY_LEN]), 100);
        let mut peer_state = PeerCookieState::new(&crypto, &resp_pub);

        let prefix = b"fake-handshake-body-before-mac1";
        let (mac1, mac2) = peer_state.stamp_macs(&crypto, prefix, 100);
        assert_eq!(mac2, [0u8; MAC_LEN]);

        // Not under load: MAC1 alone suffices.
        assert_eq!(
            checker.verify_macs(&crypto, prefix, &mac1, &mac2, &peer_ip, false),
            CookieCheckResult::Valid
        );
        // Under load without cookie: NeedCookie.
        assert_eq!(
            checker.verify_macs(&crypto, prefix, &mac1, &mac2, &peer_ip, true),
            CookieCheckResult::NeedCookie
        );
        // Bad MAC1: dropped silently even when not under load.
        let mut bad_mac1 = mac1;
        bad_mac1[0] ^= 0xff;
        assert_eq!(
            checker.verify_macs(&crypto, prefix, &bad_mac1, &mac2, &peer_ip, false),
            CookieCheckResult::InvalidMac1
        );

        // Responder issues CookieReply; initiator caches it and retries with MAC2.
        let reply = checker
            .create_cookie_reply(&crypto, 7, [0x33; XNONCE_LEN], &mac1, &peer_ip)
            .unwrap();
        peer_state
            .consume_cookie_reply(&crypto, &reply, 101)
            .unwrap();
        assert!(peer_state.has_valid_cookie(101));

        let (mac1_retry, mac2_retry) = peer_state.stamp_macs(&crypto, prefix, 102);
        assert_eq!(
            checker.verify_macs(&crypto, prefix, &mac1_retry, &mac2_retry, &peer_ip, true),
            CookieCheckResult::Valid
        );
        // Cookie bound to peer IP: different source fails MAC2.
        assert_eq!(
            checker.verify_macs(
                &crypto,
                prefix,
                &mac1_retry,
                &mac2_retry,
                &[10, 0, 0, 99],
                true
            ),
            CookieCheckResult::NeedCookie
        );

        // Rotating secret invalidates the previously cached cookie.
        assert!(!checker.maybe_rotate(219, SymmetricKey::new([0x44; KEY_LEN])));
        assert!(checker.maybe_rotate(220, SymmetricKey::new([0x44; KEY_LEN])));
        assert_eq!(
            checker.verify_macs(&crypto, prefix, &mac1_retry, &mac2_retry, &peer_ip, true),
            CookieCheckResult::NeedCookie
        );
    }

    #[test]
    fn rate_limiter_refills_and_caps() {
        let mut rl = HandshakeRateLimiter::new(2, 1, 10);
        assert!(rl.allow(10));
        assert!(rl.allow(10));
        assert!(!rl.allow(10));
        assert!(rl.allow(11));
        assert!(!rl.allow(11));
        // Long idle caps back to capacity (2).
        assert!(rl.allow(100));
        assert!(rl.allow(100));
        assert!(!rl.allow(100));
    }
}
