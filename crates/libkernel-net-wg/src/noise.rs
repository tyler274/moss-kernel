//! `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` handshake state machine, WireGuard
//! rekey/keepalive timers, and session key-slot management.
//!
//! Security invariants:
//! - Every ephemeral key, chaining key, handshake hash, and transport key is
//!   explicitly zeroized on drop or eviction.
//! - Transport decryption validates the replay window in read-only mode, runs
//!   [`aead_open_strict`] (zeroizing the output buffer on any error), and only
//!   advances the anti-replay window after authentication succeeds.

use crate::WgError;
use crate::crypto::{
    ChainingKey, HASH_LEN, KEY_LEN, Keypair, PresharedKey, PrivateKey, PublicKey, SecretBytes,
    SymmetricKey, TAG_LEN, TIMESTAMP_LEN, Tai64n, WireGuardCrypto, aead_open_strict, ct_eq,
    zeroize_bytes,
};
use crate::replay::ReplayWindow;
use crate::wire::{
    ENC_STATIC_LEN, ENC_TIMESTAMP_LEN, HandshakeInitiation, HandshakeResponse, TransportHeader,
};

/// WireGuard Noise construction string.
pub const NOISE_CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
/// WireGuard protocol identifier string.
pub const NOISE_IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";

/// Trigger proactive rekey after sending this many messages (`2^60`).
pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
/// Hard-reject sending/receiving beyond this counter (`2^64 - 2^13 - 1`).
pub use crate::replay::REJECT_AFTER_MESSAGES;
/// Trigger proactive rekey after this many seconds (initiator).
pub const REKEY_AFTER_TIME_SECS: u64 = 120;
/// Hard-reject a session keypair after this many seconds.
pub const REJECT_AFTER_TIME_SECS: u64 = 180;
/// Stop retrying unanswered handshake initiations after this many seconds.
pub const REKEY_ATTEMPT_TIME_SECS: u64 = 90;
/// Retry interval between handshake initiations (seconds).
pub const REKEY_TIMEOUT_SECS: u64 = 5;
/// Passive keepalive delay after receiving authenticated data (seconds).
pub const KEEPALIVE_TIMEOUT_SECS: u64 = 10;
/// Maximum handshake initiations permitted per attempt window (`90 / 5 = 18`).
pub const MAX_HANDSHAKE_INITIATIONS_PER_ATTEMPT: u32 =
    (REKEY_ATTEMPT_TIME_SECS / REKEY_TIMEOUT_SECS) as u32;

/// Discrete phase of the `Noise_IKpsk2` handshake state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakePhase {
    /// No handshake in flight.
    Idle,
    /// Initiator has sent message 1 and awaits message 2.
    InitiatorSent,
    /// Responder has processed message 1 and emitted message 2.
    ResponderSent,
    /// Session keys have been derived and installed.
    Established,
    /// Terminal failure requiring explicit reset to [`Self::Idle`].
    Failed,
}

/// Events driving the bounded handshake transition function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeEvent {
    /// Local peer begins a new initiation.
    SendInitiation,
    /// Responder accepts a valid initiation and emits a response.
    ReceiveInitiationAndRespond,
    /// Initiator validates a response and derives transport keys.
    ReceiveResponse,
    /// Responder receives the first authenticated transport packet.
    ConfirmResponder,
    /// Retry timer expired while awaiting response.
    RetryTimeout,
    /// Authentication, replay, or bounds error occurred.
    Fail,
    /// Reset state machine cleanly to [`HandshakePhase::Idle`].
    Reset,
}

/// Pure transition guard enforcing valid `Noise_IKpsk2` lifecycle edges.
pub const fn can_transition(from: HandshakePhase, to: HandshakePhase) -> bool {
    matches!(
        (from, to),
        (HandshakePhase::Idle, HandshakePhase::InitiatorSent)
            | (HandshakePhase::Idle, HandshakePhase::ResponderSent)
            | (HandshakePhase::InitiatorSent, HandshakePhase::InitiatorSent)
            | (HandshakePhase::InitiatorSent, HandshakePhase::Established)
            | (HandshakePhase::InitiatorSent, HandshakePhase::Failed)
            | (HandshakePhase::ResponderSent, HandshakePhase::Established)
            | (HandshakePhase::ResponderSent, HandshakePhase::Failed)
            | (HandshakePhase::Established, HandshakePhase::InitiatorSent)
            | (HandshakePhase::Established, HandshakePhase::ResponderSent)
            | (HandshakePhase::Established, HandshakePhase::Idle)
            | (HandshakePhase::Failed, HandshakePhase::Idle)
            | (HandshakePhase::InitiatorSent, HandshakePhase::Idle)
            | (HandshakePhase::ResponderSent, HandshakePhase::Idle)
    )
}

/// Applies `event` to `(phase, attempts)` while enforcing bounded retries and
/// forbidding illegal jumps (such as `Idle -> Established` or
/// `Failed -> Established`).
pub fn step_phase(
    phase: HandshakePhase,
    attempts: u32,
    event: HandshakeEvent,
) -> Result<(HandshakePhase, u32), WgError> {
    match event {
        HandshakeEvent::Reset => Ok((HandshakePhase::Idle, 0)),
        HandshakeEvent::Fail => {
            if matches!(
                phase,
                HandshakePhase::InitiatorSent | HandshakePhase::ResponderSent
            ) {
                Ok((HandshakePhase::Failed, attempts))
            } else {
                Err(WgError::InvalidState)
            }
        }
        HandshakeEvent::SendInitiation => {
            if !can_transition(phase, HandshakePhase::InitiatorSent) {
                return Err(WgError::InvalidState);
            }
            let next_attempts = if phase == HandshakePhase::InitiatorSent {
                if attempts >= MAX_HANDSHAKE_INITIATIONS_PER_ATTEMPT {
                    return Ok((HandshakePhase::Failed, attempts));
                }
                attempts + 1
            } else {
                1
            };
            Ok((HandshakePhase::InitiatorSent, next_attempts))
        }
        HandshakeEvent::RetryTimeout => {
            if phase != HandshakePhase::InitiatorSent {
                return Err(WgError::InvalidState);
            }
            if attempts >= MAX_HANDSHAKE_INITIATIONS_PER_ATTEMPT {
                Ok((HandshakePhase::Failed, attempts))
            } else {
                Ok((HandshakePhase::InitiatorSent, attempts + 1))
            }
        }
        HandshakeEvent::ReceiveInitiationAndRespond => {
            if !can_transition(phase, HandshakePhase::ResponderSent) {
                return Err(WgError::InvalidState);
            }
            Ok((HandshakePhase::ResponderSent, 0))
        }
        HandshakeEvent::ReceiveResponse => {
            if phase != HandshakePhase::InitiatorSent {
                return Err(WgError::InvalidState);
            }
            Ok((HandshakePhase::Established, 0))
        }
        HandshakeEvent::ConfirmResponder => {
            if phase != HandshakePhase::ResponderSent {
                return Err(WgError::InvalidState);
            }
            Ok((HandshakePhase::Established, 0))
        }
    }
}

/// Computes the initial `(chaining_key, hash)` pair for `Noise_IKpsk2`.
fn init_symmetric_state<C: WireGuardCrypto + ?Sized>(
    crypto: &C,
    responder_static_pub: &PublicKey,
) -> (ChainingKey, [u8; HASH_LEN]) {
    let ck = crypto.hash(NOISE_CONSTRUCTION);
    let h0 = crypto.hash2(&ck, NOISE_IDENTIFIER);
    let h = crypto.hash2(&h0, responder_static_pub.as_bytes());
    (SecretBytes::new(ck), h)
}

/// Active transport session keypair with monotonic send counter and RFC 6479
/// receive anti-replay window. Keys are zeroized on drop.
pub struct SessionKeypair {
    send_key: SymmetricKey,
    recv_key: SymmetricKey,
    /// Local session index expected in incoming `receiver_index`.
    pub local_index: u32,
    /// Peer's session index stamped into outgoing `receiver_index`.
    pub remote_index: u32,
    /// Monotonic outgoing packet counter.
    pub send_counter: u64,
    /// RFC 6479 anti-replay window for incoming packets.
    pub recv_window: ReplayWindow,
    /// Timestamp (seconds) when this keypair was derived.
    pub created_secs: u64,
    /// Whether the local peer acted as initiator.
    pub is_initiator: bool,
    /// Whether the keypair has been confirmed by authenticated peer traffic.
    pub confirmed: bool,
}

impl SessionKeypair {
    /// Internal constructor used by tests and Kani harnesses.
    #[cfg(kani)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_keys(
        send_key: SymmetricKey,
        recv_key: SymmetricKey,
        local_index: u32,
        remote_index: u32,
        created_secs: u64,
        is_initiator: bool,
        confirmed: bool,
    ) -> Self {
        Self {
            send_key,
            recv_key,
            local_index,
            remote_index,
            send_counter: 0,
            recv_window: ReplayWindow::new(),
            created_secs,
            is_initiator,
            confirmed,
        }
    }

    /// Returns `true` if this keypair has reached `REJECT_AFTER_TIME_SECS` or
    /// `REJECT_AFTER_MESSAGES`.
    pub fn is_expired(&self, now_secs: u64) -> bool {
        now_secs.saturating_sub(self.created_secs) >= REJECT_AFTER_TIME_SECS
            || self.send_counter >= REJECT_AFTER_MESSAGES
    }

    /// Returns `true` if a proactive rekey should be triggered.
    pub fn needs_rekey(&self, now_secs: u64) -> bool {
        self.send_counter >= REKEY_AFTER_MESSAGES
            || (self.is_initiator
                && now_secs.saturating_sub(self.created_secs) >= REKEY_AFTER_TIME_SECS)
    }

    /// Encrypts a transport payload, returning `(header, ciphertext_and_tag_len)`.
    pub fn encrypt_transport<C: WireGuardCrypto + ?Sized>(
        &mut self,
        crypto: &C,
        plaintext: &[u8],
        now_secs: u64,
        out: &mut [u8],
    ) -> Result<(TransportHeader, usize), WgError> {
        if self.is_expired(now_secs) {
            return Err(WgError::KeyExpired);
        }
        let counter = self.send_counter;
        let written = crypto.aead_seal(&self.send_key, counter, plaintext, &[], out)?;
        self.send_counter = counter.saturating_add(1);
        Ok((
            TransportHeader {
                receiver_index: self.remote_index,
                counter,
            },
            written,
        ))
    }

    /// Authenticates and decrypts a transport packet.
    ///
    /// Checks the replay window without mutating it, decrypts via
    /// [`aead_open_strict`] (zeroizing `out` on any error), and advances the
    /// replay window strictly after authentication succeeds.
    pub fn decrypt_transport<C: WireGuardCrypto + ?Sized>(
        &mut self,
        crypto: &C,
        header: &TransportHeader,
        ciphertext_and_tag: &[u8],
        now_secs: u64,
        out: &mut [u8],
    ) -> Result<usize, WgError> {
        if header.receiver_index != self.local_index {
            zeroize_bytes(out);
            return Err(WgError::UnknownIndex);
        }
        if now_secs.saturating_sub(self.created_secs) >= REJECT_AFTER_TIME_SECS {
            zeroize_bytes(out);
            return Err(WgError::KeyExpired);
        }
        // Non-mutating pre-check avoids wasting AEAD work on replays.
        self.recv_window.check(header.counter).map_err(|_| {
            zeroize_bytes(out);
            WgError::ReplayRejected
        })?;
        let written = aead_open_strict(
            crypto,
            &self.recv_key,
            header.counter,
            ciphertext_and_tag,
            &[],
            out,
        )?;
        self.recv_window
            .accept_after_auth(header.counter)
            .map_err(|_| {
                zeroize_bytes(out);
                WgError::ReplayRejected
            })?;
        self.confirmed = true;
        Ok(written)
    }

    /// Explicitly zeroizes both transport keys immediately.
    pub fn zeroize(&mut self) {
        self.send_key.zeroize();
        self.recv_key.zeroize();
        self.recv_window.reset();
    }
}

/// WireGuard's 3-slot (`current` / `previous` / `next`) session keypair holder.
#[derive(Default)]
pub struct KeySlotManager {
    /// Currently active keypair for sending and receiving.
    pub current: Option<SessionKeypair>,
    /// Recently rotated keypair retained briefly for in-flight packets.
    pub previous: Option<SessionKeypair>,
    /// Unconfirmed responder keypair waiting for the first initiator packet.
    pub next: Option<SessionKeypair>,
}

impl KeySlotManager {
    /// Creates an empty key-slot manager.
    pub const fn new() -> Self {
        Self {
            current: None,
            previous: None,
            next: None,
        }
    }

    /// Installs a newly established initiator keypair into `current`, rotating
    /// the prior `current` into `previous` and dropping any evicted keypair.
    pub fn install_initiator(&mut self, kp: SessionKeypair) {
        self.previous = self.current.take();
        self.current = Some(kp);
    }

    /// Installs a newly derived responder keypair into `next`.
    pub fn install_responder(&mut self, kp: SessionKeypair) {
        self.next = Some(kp);
    }

    /// Promotes `next` to `current` when the responder authenticates the first
    /// transport packet for `next`.
    pub fn promote_next(&mut self) {
        if let Some(kp) = self.next.take() {
            self.previous = self.current.take();
            self.current = Some(kp);
        }
    }

    /// Finds a mutable keypair matching `receiver_index`.
    pub fn find_by_index_mut(&mut self, receiver_index: u32) -> Option<&mut SessionKeypair> {
        if self
            .current
            .as_ref()
            .is_some_and(|k| k.local_index == receiver_index)
        {
            return self.current.as_mut();
        }
        if self
            .previous
            .as_ref()
            .is_some_and(|k| k.local_index == receiver_index)
        {
            return self.previous.as_mut();
        }
        if self
            .next
            .as_ref()
            .is_some_and(|k| k.local_index == receiver_index)
        {
            return self.next.as_mut();
        }
        None
    }

    /// Drops and zeroizes any keypair that has reached [`REJECT_AFTER_TIME_SECS`].
    pub fn expire_stale(&mut self, now_secs: u64) -> usize {
        let mut evicted = 0usize;
        if self
            .current
            .as_ref()
            .is_some_and(|k| k.is_expired(now_secs))
        {
            self.current = None;
            evicted += 1;
        }
        if self
            .previous
            .as_ref()
            .is_some_and(|k| k.is_expired(now_secs))
        {
            self.previous = None;
            evicted += 1;
        }
        if self.next.as_ref().is_some_and(|k| k.is_expired(now_secs)) {
            self.next = None;
            evicted += 1;
        }
        evicted
    }

    /// Zeroizes and drops all installed keypairs.
    pub fn clear_all(&mut self) {
        self.current = None;
        self.previous = None;
        self.next = None;
    }
}

/// Per-peer `Noise_IKpsk2` handshake state machine.
pub struct HandshakeState {
    chaining_key: ChainingKey,
    hash: [u8; HASH_LEN],
    ephemeral_priv: Option<PrivateKey>,
    local_index: u32,
    remote_index: u32,
    phase: HandshakePhase,
    attempts: u32,
    last_timestamp: Option<Tai64n>,
    attempt_started_secs: u64,
    last_initiation_secs: u64,
}

impl Drop for HandshakeState {
    fn drop(&mut self) {
        self.chaining_key.zeroize();
        zeroize_bytes(&mut self.hash);
        if let Some(ref mut e) = self.ephemeral_priv {
            e.zeroize();
        }
    }
}

impl Default for HandshakeState {
    fn default() -> Self {
        Self::new()
    }
}

impl HandshakeState {
    /// Creates an idle handshake state machine.
    pub const fn new() -> Self {
        Self {
            chaining_key: SecretBytes::zeroed(),
            hash: [0u8; HASH_LEN],
            ephemeral_priv: None,
            local_index: 0,
            remote_index: 0,
            phase: HandshakePhase::Idle,
            attempts: 0,
            last_timestamp: None,
            attempt_started_secs: 0,
            last_initiation_secs: 0,
        }
    }

    /// Returns the current [`HandshakePhase`].
    pub const fn phase(&self) -> HandshakePhase {
        self.phase
    }

    /// Returns the current retry attempt count.
    pub const fn attempts(&self) -> u32 {
        self.attempts
    }

    /// Resets transient handshake material and returns to [`HandshakePhase::Idle`].
    pub fn reset(&mut self) {
        self.chaining_key.zeroize();
        zeroize_bytes(&mut self.hash);
        self.ephemeral_priv = None;
        self.local_index = 0;
        self.remote_index = 0;
        self.phase = HandshakePhase::Idle;
        self.attempts = 0;
    }

    /// Applies an event strictly through [`step_phase`].
    pub fn apply_event(&mut self, event: HandshakeEvent) -> Result<HandshakePhase, WgError> {
        let (next_phase, next_attempts) = step_phase(self.phase, self.attempts, event)?;
        if next_phase == HandshakePhase::Idle {
            self.reset();
        } else {
            self.phase = next_phase;
            self.attempts = next_attempts;
        }
        Ok(self.phase)
    }

    /// Builds a `Noise_IKpsk2` Handshake Initiation message (`type = 1`).
    ///
    /// `mac1` and `mac2` are left zeroed for the caller to stamp with
    /// [`crate::cookie::PeerCookieState::stamp_macs`].
    #[allow(clippy::too_many_arguments)]
    pub fn initiate<C: WireGuardCrypto + ?Sized>(
        &mut self,
        crypto: &C,
        local_static: &Keypair,
        local_ephemeral: Keypair,
        remote_static_pub: &PublicKey,
        sender_index: u32,
        timestamp: Tai64n,
        now_secs: u64,
    ) -> Result<HandshakeInitiation, WgError> {
        if remote_static_pub.is_zero() {
            return Err(WgError::InvalidKey);
        }
        let (next_phase, next_attempts) =
            step_phase(self.phase, self.attempts, HandshakeEvent::SendInitiation)?;
        if next_phase == HandshakePhase::Failed {
            self.phase = HandshakePhase::Failed;
            return Err(WgError::RetryExhausted);
        }

        let (mut ck, mut h) = init_symmetric_state(crypto, remote_static_pub);
        h = crypto.hash2(&h, local_ephemeral.public.as_bytes());
        ck = crypto.kdf1(&ck, local_ephemeral.public.as_bytes());

        let dh_es = crypto.dh(&local_ephemeral.private, remote_static_pub)?;
        let (ck2, key1) = crypto.kdf2(&ck, dh_es.as_bytes());
        ck = ck2;

        let mut encrypted_static = [0u8; ENC_STATIC_LEN];
        let written = crypto.aead_seal(
            &key1,
            0,
            local_static.public.as_bytes(),
            &h,
            &mut encrypted_static,
        )?;
        if written != ENC_STATIC_LEN {
            return Err(WgError::InvalidLength);
        }
        h = crypto.hash2(&h, &encrypted_static);

        let dh_ss = crypto.dh(&local_static.private, remote_static_pub)?;
        let (ck3, key2) = crypto.kdf2(&ck, dh_ss.as_bytes());
        ck = ck3;

        let mut encrypted_timestamp = [0u8; ENC_TIMESTAMP_LEN];
        let written =
            crypto.aead_seal(&key2, 0, timestamp.as_bytes(), &h, &mut encrypted_timestamp)?;
        if written != ENC_TIMESTAMP_LEN {
            return Err(WgError::InvalidLength);
        }
        h = crypto.hash2(&h, &encrypted_timestamp);

        if self.phase != HandshakePhase::InitiatorSent {
            self.attempt_started_secs = now_secs;
        }
        self.last_initiation_secs = now_secs;
        self.chaining_key = ck;
        self.hash = h;
        self.ephemeral_priv = Some(local_ephemeral.private);
        self.local_index = sender_index;
        self.remote_index = 0;
        self.phase = next_phase;
        self.attempts = next_attempts;

        Ok(HandshakeInitiation {
            sender_index,
            unencrypted_ephemeral: local_ephemeral.public.0,
            encrypted_static,
            encrypted_timestamp,
            mac1: [0u8; 16],
            mac2: [0u8; 16],
        })
    }

    /// Consumes a `Noise_IKpsk2` Handshake Initiation (`type = 1`), verifies
    /// the peer static identity and strictly monotonic TAI64N timestamp, and
    /// produces `(HandshakeResponse, SessionKeypair)`.
    #[allow(clippy::too_many_arguments)]
    pub fn respond<C: WireGuardCrypto + ?Sized>(
        &mut self,
        crypto: &C,
        local_static: &Keypair,
        expected_remote_static: &PublicKey,
        local_ephemeral: Keypair,
        psk: &PresharedKey,
        local_index: u32,
        init: &HandshakeInitiation,
        now_secs: u64,
    ) -> Result<(HandshakeResponse, SessionKeypair), WgError> {
        let init_ephemeral = PublicKey::new(init.unencrypted_ephemeral);
        if init_ephemeral.is_zero() || expected_remote_static.is_zero() {
            return Err(WgError::InvalidKey);
        }
        let (mut ck, mut h) = init_symmetric_state(crypto, &local_static.public);
        h = crypto.hash2(&h, init_ephemeral.as_bytes());
        ck = crypto.kdf1(&ck, init_ephemeral.as_bytes());

        let dh_es = crypto.dh(&local_static.private, &init_ephemeral)?;
        let (ck2, key1) = crypto.kdf2(&ck, dh_es.as_bytes());
        ck = ck2;

        let mut remote_static_bytes = [0u8; KEY_LEN];
        let dec_static = aead_open_strict(
            crypto,
            &key1,
            0,
            &init.encrypted_static,
            &h,
            &mut remote_static_bytes,
        )?;
        if dec_static != KEY_LEN || !ct_eq(&remote_static_bytes, expected_remote_static.as_bytes())
        {
            zeroize_bytes(&mut remote_static_bytes);
            return Err(WgError::AuthFailed);
        }
        h = crypto.hash2(&h, &init.encrypted_static);

        let dh_ss = crypto.dh(&local_static.private, expected_remote_static)?;
        let (ck3, key2) = crypto.kdf2(&ck, dh_ss.as_bytes());
        ck = ck3;

        let mut ts_bytes = [0u8; TIMESTAMP_LEN];
        let dec_ts = aead_open_strict(
            crypto,
            &key2,
            0,
            &init.encrypted_timestamp,
            &h,
            &mut ts_bytes,
        )?;
        if dec_ts != TIMESTAMP_LEN {
            zeroize_bytes(&mut ts_bytes);
            return Err(WgError::AuthFailed);
        }
        let ts = Tai64n::from_bytes(ts_bytes);
        if let Some(prev) = self.last_timestamp
            && !ts.is_strictly_after(&prev)
        {
            return Err(WgError::ReplayRejected);
        }
        h = crypto.hash2(&h, &init.encrypted_timestamp);

        // Construct response message 2.
        h = crypto.hash2(&h, local_ephemeral.public.as_bytes());
        ck = crypto.kdf1(&ck, local_ephemeral.public.as_bytes());

        let dh_ee = crypto.dh(&local_ephemeral.private, &init_ephemeral)?;
        ck = crypto.kdf1(&ck, dh_ee.as_bytes());

        let dh_se = crypto.dh(&local_ephemeral.private, expected_remote_static)?;
        ck = crypto.kdf1(&ck, dh_se.as_bytes());

        let (ck4, tau, key3) = crypto.kdf3(&ck, psk.as_bytes());
        ck = ck4;
        h = crypto.hash2(&h, tau.as_bytes());

        let mut encrypted_nothing = [0u8; TAG_LEN];
        let tag_len = crypto.aead_seal(&key3, 0, &[], &h, &mut encrypted_nothing)?;
        if tag_len != TAG_LEN {
            return Err(WgError::InvalidLength);
        }

        // Responder's send/recv keys are inverted relative to initiator.
        let (recv_key, send_key) = crypto.kdf2(&ck, &[]);

        self.last_timestamp = Some(ts);
        self.chaining_key.zeroize();
        zeroize_bytes(&mut self.hash);
        self.ephemeral_priv = None;
        self.local_index = local_index;
        self.remote_index = init.sender_index;
        self.phase = HandshakePhase::ResponderSent;
        self.attempts = 0;

        let resp = HandshakeResponse {
            sender_index: local_index,
            receiver_index: init.sender_index,
            unencrypted_ephemeral: local_ephemeral.public.0,
            encrypted_nothing,
            mac1: [0u8; 16],
            mac2: [0u8; 16],
        };
        let keypair = SessionKeypair {
            send_key,
            recv_key,
            local_index,
            remote_index: init.sender_index,
            send_counter: 0,
            recv_window: ReplayWindow::new(),
            created_secs: now_secs,
            is_initiator: false,
            confirmed: false,
        };
        Ok((resp, keypair))
    }

    /// Consumes a `Noise_IKpsk2` Handshake Response (`type = 2`) and derives
    /// the initiator's [`SessionKeypair`].
    pub fn finalize_initiator<C: WireGuardCrypto + ?Sized>(
        &mut self,
        crypto: &C,
        local_static: &Keypair,
        psk: &PresharedKey,
        resp: &HandshakeResponse,
        now_secs: u64,
    ) -> Result<SessionKeypair, WgError> {
        if self.phase != HandshakePhase::InitiatorSent {
            return Err(WgError::InvalidState);
        }
        if resp.receiver_index != self.local_index {
            return Err(WgError::UnknownIndex);
        }
        let resp_ephemeral = PublicKey::new(resp.unencrypted_ephemeral);
        if resp_ephemeral.is_zero() {
            return Err(WgError::InvalidKey);
        }
        let eph_priv = self.ephemeral_priv.as_ref().ok_or(WgError::InvalidState)?;

        let mut ck = self.chaining_key.clone_secret();
        let mut h = self.hash;

        h = crypto.hash2(&h, resp_ephemeral.as_bytes());
        ck = crypto.kdf1(&ck, resp_ephemeral.as_bytes());

        let dh_ee = crypto.dh(eph_priv, &resp_ephemeral)?;
        ck = crypto.kdf1(&ck, dh_ee.as_bytes());

        let dh_se = crypto.dh(&local_static.private, &resp_ephemeral)?;
        ck = crypto.kdf1(&ck, dh_se.as_bytes());

        let (ck2, tau, key3) = crypto.kdf3(&ck, psk.as_bytes());
        ck = ck2;
        h = crypto.hash2(&h, tau.as_bytes());

        let mut empty = [];
        let dec = aead_open_strict(crypto, &key3, 0, &resp.encrypted_nothing, &h, &mut empty)?;
        if dec != 0 {
            return Err(WgError::AuthFailed);
        }

        let (send_key, recv_key) = crypto.kdf2(&ck, &[]);
        let local_index = self.local_index;
        let remote_index = resp.sender_index;

        // Wipe handshake secrets immediately once transport keys are derived.
        self.chaining_key.zeroize();
        zeroize_bytes(&mut self.hash);
        self.ephemeral_priv = None;
        self.remote_index = remote_index;
        self.phase = HandshakePhase::Established;
        self.attempts = 0;

        Ok(SessionKeypair {
            send_key,
            recv_key,
            local_index,
            remote_index,
            send_counter: 0,
            recv_window: ReplayWindow::new(),
            created_secs: now_secs,
            is_initiator: true,
            confirmed: true,
        })
    }
}

/// Action recommended by [`HandshakeTimers::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimerAction {
    /// No timer action needed yet.
    None,
    /// Transmit a handshake initiation (rekey or retry).
    InitiateHandshake,
    /// Transmit an empty encrypted transport packet as keepalive.
    SendKeepalive,
    /// Stop retrying after [`REKEY_ATTEMPT_TIME_SECS`].
    StopRetrying,
    /// Wipe all session keys (`REJECT_AFTER_TIME_SECS * 3` without progress).
    ZeroAllKeys,
}

/// WireGuard per-peer rekey and keepalive timer tracker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HandshakeTimers {
    /// Last time an authenticated transport packet was sent.
    pub last_data_sent_secs: u64,
    /// Last time an authenticated transport packet was received.
    pub last_data_recv_secs: u64,
    /// Last time a handshake completed.
    pub last_handshake_secs: u64,
    /// Start of the current unanswered rekey attempt window.
    pub rekey_attempt_started_secs: Option<u64>,
    /// Last time an initiation packet was emitted.
    pub last_initiation_sent_secs: Option<u64>,
    /// Optional persistent keepalive interval (`0` disables).
    pub persistent_keepalive_secs: u16,
    /// Whether outbound data is waiting for a valid session keypair.
    pub has_pending_outbound: bool,
}

impl HandshakeTimers {
    /// Evaluates the next timer action at `now_secs`.
    pub fn evaluate(&self, now_secs: u64, active_keypair: Option<&SessionKeypair>) -> TimerAction {
        // Hard key-erasure deadline (3 * REJECT-AFTER-TIME) when no fresh handshake occurs.
        if active_keypair.is_some()
            && now_secs.saturating_sub(self.last_handshake_secs) >= REJECT_AFTER_TIME_SECS * 3
        {
            return TimerAction::ZeroAllKeys;
        }

        // Unanswered initiation retry / timeout handling.
        if let Some(started) = self.rekey_attempt_started_secs {
            if now_secs.saturating_sub(started) >= REKEY_ATTEMPT_TIME_SECS {
                return TimerAction::StopRetrying;
            }
            if self
                .last_initiation_sent_secs
                .is_none_or(|t| now_secs.saturating_sub(t) >= REKEY_TIMEOUT_SECS)
            {
                return TimerAction::InitiateHandshake;
            }
        }

        // Active keypair message or lifetime rekey checks.
        if let Some(kp) = active_keypair {
            if kp.needs_rekey(now_secs) {
                return TimerAction::InitiateHandshake;
            }
        } else if self.has_pending_outbound {
            return TimerAction::InitiateHandshake;
        }

        // Persistent keepalive takes precedence over idle silence.
        if self.persistent_keepalive_secs > 0 {
            let interval = u64::from(self.persistent_keepalive_secs);
            if now_secs.saturating_sub(self.last_data_sent_secs) >= interval {
                return TimerAction::SendKeepalive;
            }
        }

        // Passive keepalive: peer sent data and we have stayed silent for 10s.
        if active_keypair.is_some()
            && self.last_data_recv_secs > self.last_data_sent_secs
            && now_secs.saturating_sub(self.last_data_sent_secs) >= KEEPALIVE_TIMEOUT_SECS
        {
            return TimerAction::SendKeepalive;
        }

        TimerAction::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::DeterministicTestCrypto;

    #[test]
    fn full_noise_ikpsk2_handshake_and_transport_roundtrip() {
        let crypto = DeterministicTestCrypto;
        let alice_static = Keypair::from_private(&crypto, PrivateKey::new([0x01; KEY_LEN]));
        let bob_static = Keypair::from_private(&crypto, PrivateKey::new([0x02; KEY_LEN]));
        let alice_eph = Keypair::from_private(&crypto, PrivateKey::new([0x03; KEY_LEN]));
        let bob_eph = Keypair::from_private(&crypto, PrivateKey::new([0x04; KEY_LEN]));
        let psk = PresharedKey::new([0x55; KEY_LEN]);

        let mut alice_hs = HandshakeState::new();
        let mut bob_hs = HandshakeState::new();

        let init = alice_hs
            .initiate(
                &crypto,
                &alice_static,
                alice_eph,
                &bob_static.public,
                1001,
                Tai64n::from_unix(1_700_000_000, 10),
                100,
            )
            .unwrap();
        assert_eq!(alice_hs.phase(), HandshakePhase::InitiatorSent);

        let (resp, mut bob_kp) = bob_hs
            .respond(
                &crypto,
                &bob_static,
                &alice_static.public,
                bob_eph,
                &psk,
                2002,
                &init,
                100,
            )
            .unwrap();
        assert_eq!(bob_hs.phase(), HandshakePhase::ResponderSent);

        // Replayed initiation with equal timestamp must be rejected.
        let bob_eph_replay = Keypair::from_private(&crypto, PrivateKey::new([0x09; KEY_LEN]));
        let replay_err = bob_hs.respond(
            &crypto,
            &bob_static,
            &alice_static.public,
            bob_eph_replay,
            &psk,
            2003,
            &init,
            101,
        );
        assert!(matches!(replay_err, Err(WgError::ReplayRejected)));

        let mut alice_kp = alice_hs
            .finalize_initiator(&crypto, &alice_static, &psk, &resp, 101)
            .unwrap();
        assert_eq!(alice_hs.phase(), HandshakePhase::Established);

        // Alice -> Bob encrypted transport packet.
        let pt = b"hello wireguard tunnel";
        let mut ct = [0u8; 22 + TAG_LEN];
        let (hdr, ct_len) = alice_kp
            .encrypt_transport(&crypto, pt, 101, &mut ct)
            .unwrap();
        assert_eq!(hdr.receiver_index, 2002);
        assert_eq!(hdr.counter, 0);

        // Tampered packet emits zero plaintext and does NOT consume counter 0.
        let mut bad_ct = ct;
        bad_ct[0] ^= 0x80;
        let mut out = [0xff; 32];
        assert_eq!(
            bob_kp.decrypt_transport(&crypto, &hdr, &bad_ct[..ct_len], 101, &mut out),
            Err(WgError::AuthFailed)
        );
        assert!(out.iter().all(|&b| b == 0));
        assert_eq!(bob_kp.recv_window.highest(), None);

        // Valid packet succeeds and confirms responder keypair.
        let dec = bob_kp
            .decrypt_transport(&crypto, &hdr, &ct[..ct_len], 101, &mut out)
            .unwrap();
        assert_eq!(&out[..dec], pt);
        assert!(bob_kp.confirmed);

        // Replay of counter 0 is rejected and zeroes out.
        out.fill(0xaa);
        assert_eq!(
            bob_kp.decrypt_transport(&crypto, &hdr, &ct[..ct_len], 101, &mut out),
            Err(WgError::ReplayRejected)
        );
        assert!(out.iter().all(|&b| b == 0));
    }

    #[test]
    fn rekey_keepalive_and_zero_all_keys_timers() {
        let mut kp = SessionKeypair {
            send_key: SymmetricKey::new([1; KEY_LEN]),
            recv_key: SymmetricKey::new([2; KEY_LEN]),
            local_index: 1,
            remote_index: 2,
            send_counter: 0,
            recv_window: ReplayWindow::new(),
            created_secs: 100,
            is_initiator: true,
            confirmed: true,
        };
        let mut timers = HandshakeTimers {
            last_data_sent_secs: 100,
            last_data_recv_secs: 105,
            last_handshake_secs: 100,
            rekey_attempt_started_secs: None,
            last_initiation_sent_secs: None,
            persistent_keepalive_secs: 0,
            has_pending_outbound: false,
        };
        assert_eq!(timers.evaluate(109, Some(&kp)), TimerAction::None);
        assert_eq!(timers.evaluate(110, Some(&kp)), TimerAction::SendKeepalive);
        assert_eq!(
            timers.evaluate(220, Some(&kp)),
            TimerAction::InitiateHandshake
        );

        kp.send_counter = REKEY_AFTER_MESSAGES;
        assert_eq!(
            timers.evaluate(105, Some(&kp)),
            TimerAction::InitiateHandshake
        );

        timers.last_handshake_secs = 0;
        assert_eq!(
            timers.evaluate(REJECT_AFTER_TIME_SECS * 3, Some(&kp)),
            TimerAction::ZeroAllKeys
        );
    }

    #[test]
    fn key_slot_manager_rotation_and_expiry() {
        let make_kp = |local, created| SessionKeypair {
            send_key: SymmetricKey::new([local as u8; KEY_LEN]),
            recv_key: SymmetricKey::new([local as u8 + 1; KEY_LEN]),
            local_index: local,
            remote_index: local + 10,
            send_counter: 0,
            recv_window: ReplayWindow::new(),
            created_secs: created,
            is_initiator: true,
            confirmed: true,
        };
        let mut slots = KeySlotManager::new();
        slots.install_initiator(make_kp(1, 10));
        slots.install_initiator(make_kp(2, 100));
        assert!(slots.find_by_index_mut(1).is_some());
        assert!(slots.find_by_index_mut(2).is_some());
        assert_eq!(slots.expire_stale(190), 1); // Slot 1 expired at 10 + 180.
        assert!(slots.find_by_index_mut(1).is_none());
        assert!(slots.find_by_index_mut(2).is_some());
    }
}
