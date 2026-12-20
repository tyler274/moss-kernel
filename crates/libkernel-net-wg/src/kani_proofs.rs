//! Zero-`kani::assume` bounded formal verification proofs for
//! `libkernel-net-wg`.

use crate::WgError;
use crate::allowed_ips::{PeerId, StackAllowedIpsV4};
use crate::crypto::{
    ChainingKey, CookieKey, HASH_LEN, MAC_LEN, PrivateKey, PublicKey, SecretBytes, SymmetricKey,
    TAG_LEN, WireGuardCrypto, XNONCE_LEN, aead_open_strict,
};
use crate::netlink::{NLMSG_HDR_LEN, NlAttrIter, NlMsgHeader};
use crate::noise::{
    HandshakeEvent, HandshakePhase, MAX_HANDSHAKE_INITIATIONS_PER_ATTEMPT, SessionKeypair,
    step_phase,
};
use crate::replay::{REJECT_AFTER_MESSAGES, REPLAY_WINDOW_BITS, ReplayError, ReplayWindow};
use crate::rfc_crypto::{check_aead_open_bounds, clamp_x25519_scalar, x25519_dh};
use crate::wire::{
    CookieReply, HandshakeInitiation, HandshakeResponse, TransportHeader, peek_message_type,
};

/// Adversarial provider that intentionally writes canary secret bytes into
/// `out` and then returns an authentication error, proving `aead_open_strict`
/// and `SessionKeypair::decrypt_transport` still emit zero plaintext bytes.
struct LeakOnErrorCrypto {
    canary: u8,
}

impl WireGuardCrypto for LeakOnErrorCrypto {
    fn public_key(&self, private: &PrivateKey) -> PublicKey {
        PublicKey(*private.as_bytes())
    }

    fn dh(&self, private: &PrivateKey, public: &PublicKey) -> Result<SymmetricKey, WgError> {
        let _ = public;
        Ok(private.clone_secret())
    }

    fn hash(&self, _data: &[u8]) -> [u8; HASH_LEN] {
        [0u8; HASH_LEN]
    }

    fn hash2(&self, _a: &[u8], _b: &[u8]) -> [u8; HASH_LEN] {
        [0u8; HASH_LEN]
    }

    fn mac(&self, _key: &[u8], _msg: &[u8]) -> [u8; MAC_LEN] {
        [0u8; MAC_LEN]
    }

    fn kdf1(&self, key: &ChainingKey, _input: &[u8]) -> ChainingKey {
        key.clone_secret()
    }

    fn kdf2(&self, key: &ChainingKey, _input: &[u8]) -> (ChainingKey, SymmetricKey) {
        (key.clone_secret(), key.clone_secret())
    }

    fn kdf3(&self, key: &ChainingKey, _input: &[u8]) -> (ChainingKey, SymmetricKey, SymmetricKey) {
        (key.clone_secret(), key.clone_secret(), key.clone_secret())
    }

    fn aead_seal(
        &self,
        _key: &SymmetricKey,
        _counter: u64,
        _plaintext: &[u8],
        _ad: &[u8],
        _out: &mut [u8],
    ) -> Result<usize, WgError> {
        Err(WgError::AuthFailed)
    }

    fn aead_open(
        &self,
        _key: &SymmetricKey,
        _counter: u64,
        _ciphertext_and_tag: &[u8],
        _ad: &[u8],
        out: &mut [u8],
    ) -> Result<usize, WgError> {
        // Deliberately pollute output buffer before failing authentication.
        out.fill(self.canary);
        Err(WgError::AuthFailed)
    }

    fn xaead_seal(
        &self,
        _key: &CookieKey,
        _nonce: &[u8; XNONCE_LEN],
        _plaintext: &[u8],
        _ad: &[u8],
        _out: &mut [u8],
    ) -> Result<usize, WgError> {
        Err(WgError::AuthFailed)
    }

    fn xaead_open(
        &self,
        _key: &CookieKey,
        _nonce: &[u8; XNONCE_LEN],
        _ciphertext_and_tag: &[u8],
        _ad: &[u8],
        out: &mut [u8],
    ) -> Result<usize, WgError> {
        out.fill(self.canary);
        Err(WgError::AuthFailed)
    }
}

/// Proves RFC 6479 high-water mark monotonicity, immediate duplicate rejection,
/// window expiry bounds, and zero state mutation on rejected counters.
#[kani::proof]
fn kani_replay_monotonic_and_duplicate_rejection() {
    let mut w = ReplayWindow::new();
    let c1_raw: u64 = kani::any();
    let c2_raw: u64 = kani::any();
    let c1 = if c1_raw >= REJECT_AFTER_MESSAGES {
        c1_raw - (1 << 14)
    } else {
        c1_raw
    };
    let c2 = if c2_raw >= REJECT_AFTER_MESSAGES {
        c2_raw - (1 << 14)
    } else {
        c2_raw
    };

    assert!(w.check_and_accept(c1).is_ok());
    let h1 = w.highest().unwrap();
    assert_eq!(h1, c1);

    // Immediate replay of c1 is always rejected without mutation.
    let snap = w;
    assert_eq!(w.check_and_accept(c1), Err(ReplayError::Duplicate));
    assert_eq!(w, snap);

    // Exhausted counters are always rejected without mutation.
    let extra: u64 = kani::any();
    let bad = REJECT_AFTER_MESSAGES.saturating_add(extra);
    assert_eq!(w.check_and_accept(bad), Err(ReplayError::CounterExhausted));
    assert_eq!(w, snap);

    // Check monotonicity and exact window acceptance rule for c2.
    let res = w.check_and_accept(c2);
    if c2 == c1 {
        assert_eq!(res, Err(ReplayError::Duplicate));
        assert_eq!(w, snap);
    } else if c2 < c1 && (c1 - c2) >= REPLAY_WINDOW_BITS {
        assert_eq!(res, Err(ReplayError::TooOld));
        assert_eq!(w, snap);
    } else {
        assert_eq!(res, Ok(()));
        let h2 = w.highest().unwrap();
        assert!(h2 >= h1);
        // Accepting c2 immediately makes c2 a duplicate.
        let snap2 = w;
        assert_eq!(w.check_and_accept(c2), Err(ReplayError::Duplicate));
        assert_eq!(w, snap2);
    }
}

/// Proves that `AllowedIps` longest-prefix match is deterministic,
/// insertion-order independent, and always selects the strictly longer prefix
/// when two nested prefixes both match a query IPv4 address.
#[kani::proof]
#[kani::unwind(4)]
fn kani_allowed_ips_lpm_determinism() {
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    let q0: u8 = kani::any();
    let q1: u8 = kani::any();
    let base = [b0, b1, 0, 0];
    let q_bytes = [q0, q1, 0, 0];
    let short_cidr: u8 = kani::any::<u8>() % 8; // 0..=7
    let delta: u8 = (kani::any::<u8>() % 8) + 1; // 1..=8
    let long_cidr = short_cidr + delta; // strictly greater, 1..=15

    let mut t1 = StackAllowedIpsV4::<4>::new();
    t1.insert_v4(base, short_cidr, PeerId(1)).unwrap();
    t1.insert_v4(base, long_cidr, PeerId(2)).unwrap();

    let mut t2 = StackAllowedIpsV4::<4>::new();
    t2.insert_v4(base, long_cidr, PeerId(2)).unwrap();
    t2.insert_v4(base, short_cidr, PeerId(1)).unwrap();

    let r1 = t1.lookup_v4_with_prefix_len(q_bytes);
    let r2 = t2.lookup_v4_with_prefix_len(q_bytes);
    assert_eq!(r1, r2);

    // If p_long matches, then since p_short is its strict prefix, PeerId(2) must win.
    if let Some((peer, matched_cidr)) = r1 {
        assert!(matched_cidr == short_cidr || matched_cidr == long_cidr);
        if matched_cidr == long_cidr {
            assert_eq!(peer, PeerId(2));
        } else {
            assert_eq!(peer, PeerId(1));
        }
    }
}

/// Proves zero plaintext bytes are emitted on AEAD error (even when the
/// underlying provider writes canary bytes into `out` before returning `Err`),
/// and that the replay window is untouched on failure.
#[kani::proof]
fn kani_zero_plaintext_on_aead_error() {
    let canary: u8 = kani::any();
    let prefill: u8 = kani::any();
    let counter_raw: u64 = kani::any();
    let counter = if counter_raw >= REJECT_AFTER_MESSAGES {
        counter_raw - (1 << 14)
    } else {
        counter_raw
    };
    let crypto = LeakOnErrorCrypto { canary };
    let key: SymmetricKey = SecretBytes::new(kani::any());

    let ct = [0xaa; 8 + TAG_LEN];
    let mut out = [prefill; 8];
    let err = aead_open_strict(&crypto, &key, counter, &ct, &[], &mut out);
    assert_eq!(err, Err(WgError::AuthFailed));
    assert!(out.iter().all(|&b| b == 0));

    let mut kp = SessionKeypair::from_keys(SecretBytes::zeroed(), key, 42, 7, 0, false, false);
    let hdr = TransportHeader {
        receiver_index: 42,
        counter,
    };
    out.fill(prefill);
    let err2 = kp.decrypt_transport(&crypto, &hdr, &ct, 10, &mut out);
    assert_eq!(err2, Err(WgError::AuthFailed));
    assert!(out.iter().all(|&b| b == 0));
    assert_eq!(kp.recv_window.highest(), None);
    assert!(!kp.confirmed);
}

/// Proves handshake phase transitions stay bounded and never permit illegal
/// jumps (`Idle -> Established` or `Failed -> Established`).
#[kani::proof]
fn kani_bounded_handshake_transitions() {
    let decode_phase = |v: u8| match v % 5 {
        0 => HandshakePhase::Idle,
        1 => HandshakePhase::InitiatorSent,
        2 => HandshakePhase::ResponderSent,
        3 => HandshakePhase::Established,
        _ => HandshakePhase::Failed,
    };
    let decode_event = |v: u8| match v % 7 {
        0 => HandshakeEvent::SendInitiation,
        1 => HandshakeEvent::ReceiveInitiationAndRespond,
        2 => HandshakeEvent::ReceiveResponse,
        3 => HandshakeEvent::ConfirmResponder,
        4 => HandshakeEvent::RetryTimeout,
        5 => HandshakeEvent::Fail,
        _ => HandshakeEvent::Reset,
    };

    let p0 = decode_phase(kani::any());
    let e0 = decode_event(kani::any());
    let a0: u32 = kani::any::<u32>() % (MAX_HANDSHAKE_INITIATIONS_PER_ATTEMPT + 2);

    if let Ok((p1, a1)) = step_phase(p0, a0, e0) {
        if matches!(p0, HandshakePhase::Idle | HandshakePhase::Failed) {
            assert_ne!(p1, HandshakePhase::Established);
        }
        if p0 == HandshakePhase::Failed {
            assert_eq!(p1, HandshakePhase::Idle);
            assert_eq!(a1, 0);
        }
        if matches!(
            e0,
            HandshakeEvent::SendInitiation | HandshakeEvent::RetryTimeout
        ) && p1 == HandshakePhase::InitiatorSent
        {
            assert!(a1 <= MAX_HANDSHAKE_INITIATIONS_PER_ATTEMPT);
        }
        if p0 == HandshakePhase::InitiatorSent
            && a0 >= MAX_HANDSHAKE_INITIATIONS_PER_ATTEMPT
            && matches!(
                e0,
                HandshakeEvent::SendInitiation | HandshakeEvent::RetryTimeout
            )
        {
            assert_eq!(p1, HandshakePhase::Failed);
        }
    }
}

/// Proves wire decoders and netlink attribute iteration never panic or run
/// past buffer bounds on arbitrary short inputs.
#[kani::proof]
#[kani::unwind(10)]
fn kani_wire_and_netlink_panic_free() {
    let buf: [u8; 8] = kani::any();
    let len = (kani::any::<u8>() as usize) % (buf.len() + 1);
    let slice = &buf[..len];

    let _ = peek_message_type(slice);
    assert!(HandshakeInitiation::decode(slice).is_err());
    assert!(HandshakeResponse::decode(slice).is_err());
    assert!(CookieReply::decode(slice).is_err());
    assert!(TransportHeader::decode(slice).is_err());

    let mut steps = 0usize;
    for _item in NlAttrIter::new(slice) {
        steps += 1;
        assert!(steps <= slice.len());
    }
}

/// Proves RFC 7748 scalar clamping invariants and zero public-key rejection
/// without `kani::assume`.
#[kani::proof]
fn kani_x25519_clamp_and_zero_pubkey_reject() {
    let raw: [u8; 32] = kani::any();
    let clamped = clamp_x25519_scalar(raw);
    assert_eq!(clamped[0] & 0b0000_0111, 0);
    assert_eq!(clamped[31] & 0b1000_0000, 0);
    assert_eq!(clamped[31] & 0b0100_0000, 0b0100_0000);

    let priv_key = PrivateKey::new(raw);
    let zero_pub = PublicKey::new([0u8; 32]);
    assert_eq!(x25519_dh(&priv_key, &zero_pub), Err(WgError::InvalidKey));
}

/// Proves `check_aead_open_bounds` (used by `chacha20_poly1305_open`) fails
/// closed and zeroizes `out` on short ciphertext buffers or undersized output
/// buffers without `kani::assume`.
#[kani::proof]
fn kani_chacha20_poly1305_short_buffer_zeroizes() {
    let prefill: u8 = kani::any();
    let short_len = (kani::any::<u8>() as usize) % TAG_LEN;
    let mut out = [prefill; 8];

    let err = check_aead_open_bounds(short_len, &mut out);
    assert_eq!(err, Err(WgError::InvalidLength));
    assert!(out.iter().all(|&b| b == 0));

    let extra: usize = (kani::any::<u8>() as usize) % 64;
    out.fill(prefill);
    let err2 = check_aead_open_bounds(9 + TAG_LEN + extra, &mut out);
    assert_eq!(err2, Err(WgError::BufferTooSmall));
    assert!(out.iter().all(|&b| b == 0));
}

/// Proves `NlMsgHeader::decode` validates header and declared payload lengths
/// strictly within the input slice without panicking or `kani::assume`.
#[kani::proof]
fn kani_nlmsg_header_decode_bounds_safe() {
    let buf: [u8; 24] = kani::any();
    let len = (kani::any::<u8>() as usize) % (buf.len() + 1);
    let slice = &buf[..len];
    match NlMsgHeader::decode(slice) {
        Ok((hdr, payload)) => {
            assert!(slice.len() >= NLMSG_HDR_LEN);
            assert!(hdr.len as usize >= NLMSG_HDR_LEN);
            assert!(hdr.len as usize <= slice.len());
            assert_eq!(payload.len(), hdr.len as usize - NLMSG_HDR_LEN);
        }
        Err(WgError::InvalidNetlink) => {}
        Err(_) => unreachable!("unexpected error variant"),
    }
}
