//! Signed BPF bytecode policy (Linux 6.18+), `BPF_TOKEN` mount delegation,
//! and FreeBSD Capsicum-style capability-scoped BPF rights (`RT-M4`).
//!
//! This module is pure-safe `#![no_std]` policy code with zero heap
//! allocation:
//! - [`BpfSigEnforcement`] / [`BpfSigEnvelope`] / [`BpfTrustStore`] govern
//!   signed BPF bytecode verification with explicit `Sprout` `/var/lib/sbctl`
//!   PKI and `M8.6b` `VTL1` attestation flags. No signature is ever accepted
//!   without confirmation from a configured verifier callback.
//! - [`BpfTokenPolicy`] models `BPF_TOKEN` mount delegation using strict
//!   monotonic bitwise intersection across commands, program types, map types,
//!   and attach types.
//! - [`BpfCapRights`] and [`effective_rights`] model Capsicum-style BPF
//!   descriptor rights and fail-closed authorization via [`authorize_bpf`].

use crate::SecurityError;
use crate::capsicum::CapMode;

/// Fixed 4-byte magic prefix for [`BpfSigEnvelope`] wire headers.
pub const BPF_SIG_MAGIC: [u8; 4] = *b"BSIG";
/// Current supported envelope format version.
pub const BPF_SIG_VERSION_V1: u16 = 1;
/// Fixed header byte size of a serialized [`BpfSigEnvelope`]:
/// `magic(4) + version(2) + alg_id(2) + flags(4) + key_id_len(2) + digest_len(2) + sig_len(2)`.
pub const BPF_SIG_HEADER_LEN: usize = 18;
/// Maximum allowed key identifier length in bytes.
pub const BPF_SIG_MAX_KEY_ID: usize = 32;
/// Fixed SHA-256 digest length in bytes.
pub const BPF_SIG_DIGEST_LEN: usize = 32;
/// Maximum allowed signature payload length in bytes.
pub const BPF_SIG_MAX_SIG_LEN: usize = 512;

/// Envelope flag indicating `M8.6b` `VTL1` enforcement attestation.
pub const BPF_SIG_FLAG_VTL1_ATTESTED: u32 = 1 << 0;
/// Envelope flag indicating key origin in the `Sprout` `/var/lib/sbctl` PKI keyring.
pub const BPF_SIG_FLAG_SBCTL_PKI: u32 = 1 << 1;
/// Mask of all defined [`BpfSigEnvelope`] header flag bits.
pub const BPF_SIG_KNOWN_FLAGS: u32 = BPF_SIG_FLAG_VTL1_ATTESTED | BPF_SIG_FLAG_SBCTL_PKI;

/// Keyring origin label for `Sprout` `/var/lib/sbctl` PKI anchors.
pub const SPROUT_SBCTL_KEYRING_LABEL: &str = "sprout:/var/lib/sbctl";

/// Maximum number of anchored keys stored in [`StaticBpfTrustStore`].
pub const MAX_STATIC_BPF_KEYS: usize = 16;

/// Enforcement mode for signed BPF bytecode verification.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BpfSigEnforcement {
    /// Allow all programs regardless of signature status, with no audit event.
    Permissive,
    /// Allow unsigned, malformed, or invalidly signed programs while emitting an audit event.
    Audit,
    /// Fail closed: allow only cryptographically verified programs from trusted keys.
    #[default]
    Enforce,
}

impl BpfSigEnforcement {
    /// Applies this enforcement mode to a verification `status`.
    pub const fn evaluate(self, status: BpfSigStatus) -> BpfSigDecision {
        match status {
            BpfSigStatus::Valid { .. } => BpfSigDecision {
                status,
                allowed: true,
                audit_event: None,
                error: None,
            },
            _ => match self {
                Self::Permissive => BpfSigDecision {
                    status,
                    allowed: true,
                    audit_event: None,
                    error: None,
                },
                Self::Audit => BpfSigDecision {
                    status,
                    allowed: true,
                    audit_event: Some(BpfSigAuditEvent {
                        status,
                        enforcement: self,
                    }),
                    error: None,
                },
                Self::Enforce => BpfSigDecision {
                    status,
                    allowed: false,
                    audit_event: Some(BpfSigAuditEvent {
                        status,
                        enforcement: self,
                    }),
                    error: Some(status_to_error(status)),
                },
            },
        }
    }
}

/// Supported signature algorithms for BPF bytecode envelopes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum BpfSigAlg {
    /// Ed25519 signature over the program digest (64-byte raw signature).
    Ed25519 = 1,
    /// ECDSA P-256 with SHA-256 (64..=72 byte raw/DER signature).
    EcdsaP256Sha256 = 2,
    /// RSA-PSS with SHA-256 (256..=512 byte signature).
    RsaPssSha256 = 3,
}

impl BpfSigAlg {
    /// Decodes a wire algorithm identifier, rejecting unsupported values.
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            1 => Some(Self::Ed25519),
            2 => Some(Self::EcdsaP256Sha256),
            3 => Some(Self::RsaPssSha256),
            _ => None,
        }
    }

    /// Returns whether `sig_len` is within the valid byte bounds for this algorithm.
    pub const fn accepts_sig_len(self, sig_len: usize) -> bool {
        match self {
            Self::Ed25519 => sig_len == 64,
            Self::EcdsaP256Sha256 => sig_len >= 64 && sig_len <= 72,
            Self::RsaPssSha256 => sig_len >= 256 && sig_len <= BPF_SIG_MAX_SIG_LEN,
        }
    }
}

/// Provenance keyring for a trusted BPF signing key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BpfKeyOrigin {
    /// Key imported from `Sprout` `/var/lib/sbctl` Secure Boot PKI.
    SproutSbctl,
    /// Key attested directly by the `M8.6b` `VTL1` isolated enforcement plane.
    Vtl1Attested,
    /// Key anchored in the platform kernel keyring.
    Platform,
}

/// Metadata returned by a [`BpfTrustStore`] for a matching key identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BpfKeyMetadata {
    /// Expected signature algorithm for this key.
    pub alg: BpfSigAlg,
    /// Trust origin keyring.
    pub origin: BpfKeyOrigin,
    /// Whether this key carries `M8.6b` `VTL1` enforcement attestation.
    pub vtl1_attested: bool,
    /// Whether this key has been revoked and must be rejected.
    pub revoked: bool,
}

/// Errors produced when parsing or enforcing signed BPF bytecode envelopes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BpfSigError {
    /// Program had no signature envelope attached.
    Unsigned,
    /// Envelope header or payload was truncated.
    Truncated,
    /// Trailing garbage bytes remained after the declared envelope payload.
    TrailingBytes,
    /// Envelope magic prefix did not match [`BPF_SIG_MAGIC`].
    BadMagic,
    /// Envelope version was not supported.
    UnsupportedVersion,
    /// Signature algorithm identifier was not supported.
    UnsupportedAlgorithm,
    /// Reserved envelope flag bits were set.
    UnknownFlags,
    /// Declared key identifier length was zero or exceeded [`BPF_SIG_MAX_KEY_ID`].
    InvalidKeyIdLen,
    /// Declared digest length did not match [`BPF_SIG_DIGEST_LEN`].
    InvalidDigestLen,
    /// Declared signature length was invalid for the algorithm.
    InvalidSigLen,
    /// Signing key identifier was not present in the trust store.
    UnknownKey,
    /// Signing key is revoked.
    RevokedKey,
    /// Envelope algorithm did not match the anchored key metadata.
    AlgorithmMismatch,
    /// Trust store required `VTL1` attestation that the key or envelope lacked.
    MissingVtl1Attestation,
    /// No cryptographic verifier callback was configured; fail closed.
    NoVerifierConfigured,
    /// Digest mismatch, tampered bytecode, or invalid cryptographic signature.
    InvalidSignature,
}

impl BpfSigError {
    /// Maps this signature error to the crate's unified [`SecurityError`].
    pub const fn to_security_error(self) -> SecurityError {
        match self {
            Self::Truncated
            | Self::TrailingBytes
            | Self::BadMagic
            | Self::UnsupportedVersion
            | Self::UnsupportedAlgorithm
            | Self::UnknownFlags
            | Self::InvalidKeyIdLen
            | Self::InvalidDigestLen
            | Self::InvalidSigLen => SecurityError::Einval,
            Self::Unsigned
            | Self::UnknownKey
            | Self::RevokedKey
            | Self::AlgorithmMismatch
            | Self::MissingVtl1Attestation
            | Self::NoVerifierConfigured
            | Self::InvalidSignature => SecurityError::Eperm,
        }
    }
}

impl From<BpfSigError> for SecurityError {
    fn from(err: BpfSigError) -> Self {
        err.to_security_error()
    }
}

/// Verification outcome classification for a BPF program signature check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BpfSigStatus {
    /// Program digest and signature were confirmed valid against a trusted key.
    Valid {
        /// Verified signature algorithm.
        alg: BpfSigAlg,
        /// Trust origin keyring of the signing key.
        origin: BpfKeyOrigin,
        /// Whether `VTL1` attestation held for both key and envelope.
        vtl1_attested: bool,
    },
    /// No signature envelope was provided.
    Unsigned,
    /// Signature envelope failed deterministic parsing.
    MalformedEnvelope(BpfSigError),
    /// Key ID was not found in the trust store.
    UnknownKey,
    /// Key was found but marked revoked.
    RevokedKey,
    /// Envelope algorithm differed from the trusted key's algorithm.
    AlgorithmMismatch,
    /// Policy required `VTL1` attestation, which was absent.
    MissingVtl1Attestation,
    /// No cryptographic verifier callback was configured.
    NoVerifierConfigured,
    /// Verifier callback rejected the digest/signature against the bytecode.
    InvalidSignature,
}

const fn status_to_error(status: BpfSigStatus) -> BpfSigError {
    match status {
        BpfSigStatus::Valid { .. } => BpfSigError::InvalidSignature,
        BpfSigStatus::Unsigned => BpfSigError::Unsigned,
        BpfSigStatus::MalformedEnvelope(err) => err,
        BpfSigStatus::UnknownKey => BpfSigError::UnknownKey,
        BpfSigStatus::RevokedKey => BpfSigError::RevokedKey,
        BpfSigStatus::AlgorithmMismatch => BpfSigError::AlgorithmMismatch,
        BpfSigStatus::MissingVtl1Attestation => BpfSigError::MissingVtl1Attestation,
        BpfSigStatus::NoVerifierConfigured => BpfSigError::NoVerifierConfigured,
        BpfSigStatus::InvalidSignature => BpfSigError::InvalidSignature,
    }
}

/// Audit record emitted when a non-valid signature is encountered under
/// [`BpfSigEnforcement::Audit`] or [`BpfSigEnforcement::Enforce`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BpfSigAuditEvent {
    /// Verification status that triggered the audit record.
    pub status: BpfSigStatus,
    /// Active enforcement mode when the event occurred.
    pub enforcement: BpfSigEnforcement,
}

/// Result of applying [`BpfSigEnforcement`] to a [`BpfSigStatus`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BpfSigDecision {
    /// Raw verification status.
    pub status: BpfSigStatus,
    /// Whether the program load is allowed to proceed.
    pub allowed: bool,
    /// Optional audit record for security telemetry.
    pub audit_event: Option<BpfSigAuditEvent>,
    /// Failure error when `allowed` is `false`.
    pub error: Option<BpfSigError>,
}

/// Parsed, zero-copy view over a BPF bytecode signature envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BpfSigEnvelope<'a> {
    /// Envelope format version.
    pub version: u16,
    /// Declared signature algorithm.
    pub alg: BpfSigAlg,
    /// Validated envelope flags (`BPF_SIG_FLAG_*`).
    pub flags: u32,
    /// Key identifier slice (`1..=BPF_SIG_MAX_KEY_ID` bytes).
    pub key_id: &'a [u8],
    /// SHA-256 digest of the BPF bytecode.
    pub digest: &'a [u8; BPF_SIG_DIGEST_LEN],
    /// Raw signature bytes bounded by [`BpfSigAlg::accepts_sig_len`].
    pub signature: &'a [u8],
}

impl<'a> BpfSigEnvelope<'a> {
    /// Deterministically parses a complete signature envelope from `raw`.
    ///
    /// Rejects truncated headers or payloads, trailing garbage bytes, bad
    /// magic, unsupported versions or algorithms, unknown flag bits, invalid
    /// key-id/digest lengths, and out-of-range signature lengths.
    pub fn parse(raw: &'a [u8]) -> Result<Self, BpfSigError> {
        if raw.len() < BPF_SIG_HEADER_LEN {
            return Err(BpfSigError::Truncated);
        }
        let magic = &raw[0..4];
        if magic != BPF_SIG_MAGIC {
            return Err(BpfSigError::BadMagic);
        }
        let version = read_u16_le(raw, 4)?;
        if version != BPF_SIG_VERSION_V1 {
            return Err(BpfSigError::UnsupportedVersion);
        }
        let alg_raw = read_u16_le(raw, 6)?;
        let alg = BpfSigAlg::from_u16(alg_raw).ok_or(BpfSigError::UnsupportedAlgorithm)?;
        let flags = read_u32_le(raw, 8)?;
        if flags & !BPF_SIG_KNOWN_FLAGS != 0 {
            return Err(BpfSigError::UnknownFlags);
        }
        let key_id_len = read_u16_le(raw, 12)? as usize;
        if key_id_len == 0 || key_id_len > BPF_SIG_MAX_KEY_ID {
            return Err(BpfSigError::InvalidKeyIdLen);
        }
        let digest_len = read_u16_le(raw, 14)? as usize;
        if digest_len != BPF_SIG_DIGEST_LEN {
            return Err(BpfSigError::InvalidDigestLen);
        }
        let sig_len = read_u16_le(raw, 16)? as usize;
        if !alg.accepts_sig_len(sig_len) {
            return Err(BpfSigError::InvalidSigLen);
        }

        let key_end = BPF_SIG_HEADER_LEN
            .checked_add(key_id_len)
            .ok_or(BpfSigError::Truncated)?;
        let digest_end = key_end
            .checked_add(digest_len)
            .ok_or(BpfSigError::Truncated)?;
        let total_len = digest_end
            .checked_add(sig_len)
            .ok_or(BpfSigError::Truncated)?;

        if raw.len() < total_len {
            return Err(BpfSigError::Truncated);
        }
        if raw.len() > total_len {
            return Err(BpfSigError::TrailingBytes);
        }

        let key_id = &raw[BPF_SIG_HEADER_LEN..key_end];
        let digest: &'a [u8; BPF_SIG_DIGEST_LEN] = raw[key_end..digest_end]
            .try_into()
            .map_err(|_| BpfSigError::InvalidDigestLen)?;
        let signature = &raw[digest_end..total_len];

        Ok(Self {
            version,
            alg,
            flags,
            key_id,
            digest,
            signature,
        })
    }

    /// Returns whether the envelope claims `M8.6b` `VTL1` attestation.
    pub const fn is_vtl1_attested(&self) -> bool {
        (self.flags & BPF_SIG_FLAG_VTL1_ATTESTED) != 0
    }

    /// Returns whether the envelope marks its signing key as `Sprout` `/var/lib/sbctl` PKI.
    pub const fn is_sbctl_pki(&self) -> bool {
        (self.flags & BPF_SIG_FLAG_SBCTL_PKI) != 0
    }
}

fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, BpfSigError> {
    let end = offset.checked_add(2).ok_or(BpfSigError::Truncated)?;
    let slice = buf.get(offset..end).ok_or(BpfSigError::Truncated)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, BpfSigError> {
    let end = offset.checked_add(4).ok_or(BpfSigError::Truncated)?;
    let slice = buf.get(offset..end).ok_or(BpfSigError::Truncated)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Callback signature for a cryptographic digest-and-signature verifier backend.
///
/// Implementations must verify both that `digest` matches the hash of
/// `bytecode` and that `signature` is a valid signature over `digest` for the
/// anchored key identified by `key_id` and `alg`.
pub type BpfVerifyFn = fn(
    alg: BpfSigAlg,
    key_id: &[u8],
    digest: &[u8; BPF_SIG_DIGEST_LEN],
    bytecode: &[u8],
    signature: &[u8],
) -> bool;

/// Trust-store interface for verifying signed BPF bytecode envelopes.
pub trait BpfTrustStore {
    /// Looks up trusted key metadata by raw key identifier bytes.
    fn lookup_key(&self, key_id: &[u8]) -> Option<BpfKeyMetadata>;

    /// Whether every accepted program must carry both a `VTL1`-attested key
    /// and the [`BPF_SIG_FLAG_VTL1_ATTESTED`] envelope flag.
    fn require_vtl1_attestation(&self) -> bool {
        false
    }

    /// Invokes the configured cryptographic verifier callback.
    ///
    /// Returns `None` when no verifier backend is configured so enforcement
    /// fails closed instead of assuming validity.
    fn verify_signature(
        &self,
        _meta: BpfKeyMetadata,
        _key_id: &[u8],
        _alg: BpfSigAlg,
        _digest: &[u8; BPF_SIG_DIGEST_LEN],
        _bytecode: &[u8],
        _signature: &[u8],
    ) -> Option<bool> {
        None
    }
}

/// One anchored signing key entry for [`StaticBpfTrustStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BpfKeyEntry {
    key_id: [u8; BPF_SIG_MAX_KEY_ID],
    key_id_len: u8,
    /// Anchored key metadata.
    pub meta: BpfKeyMetadata,
}

impl BpfKeyEntry {
    /// Builds a key entry, returning `None` if `key_id` is empty or exceeds [`BPF_SIG_MAX_KEY_ID`].
    pub fn new(key_id: &[u8], meta: BpfKeyMetadata) -> Option<Self> {
        if key_id.is_empty() || key_id.len() > BPF_SIG_MAX_KEY_ID {
            return None;
        }
        let mut buf = [0u8; BPF_SIG_MAX_KEY_ID];
        buf[..key_id.len()].copy_from_slice(key_id);
        Some(Self {
            key_id: buf,
            key_id_len: key_id.len() as u8,
            meta,
        })
    }

    /// Anchors a key from the `Sprout` `/var/lib/sbctl` PKI keyring.
    pub fn sprout_sbctl(key_id: &[u8], alg: BpfSigAlg, vtl1_attested: bool) -> Option<Self> {
        Self::new(
            key_id,
            BpfKeyMetadata {
                alg,
                origin: BpfKeyOrigin::SproutSbctl,
                vtl1_attested,
                revoked: false,
            },
        )
    }

    /// Anchors a key attested by the `M8.6b` `VTL1` plane.
    pub fn vtl1_attested(key_id: &[u8], alg: BpfSigAlg) -> Option<Self> {
        Self::new(
            key_id,
            BpfKeyMetadata {
                alg,
                origin: BpfKeyOrigin::Vtl1Attested,
                vtl1_attested: true,
                revoked: false,
            },
        )
    }

    /// Returns the raw key identifier slice.
    pub fn key_id(&self) -> &[u8] {
        &self.key_id[..self.key_id_len as usize]
    }
}

/// Fixed-size, `#![no_std]` trust store backed by anchored `Sprout`/`VTL1` keys
/// and an optional cryptographic verifier callback.
#[derive(Clone, Copy)]
pub struct StaticBpfTrustStore {
    keys: [Option<BpfKeyEntry>; MAX_STATIC_BPF_KEYS],
    require_vtl1: bool,
    verifier: Option<BpfVerifyFn>,
}

impl Default for StaticBpfTrustStore {
    fn default() -> Self {
        Self::empty()
    }
}

impl StaticBpfTrustStore {
    /// Creates an empty trust store with no verifier configured (fails closed under `Enforce`).
    pub const fn empty() -> Self {
        Self {
            keys: [const { None }; MAX_STATIC_BPF_KEYS],
            require_vtl1: false,
            verifier: None,
        }
    }

    /// Requires `M8.6b` `VTL1` attestation on both anchored keys and envelopes.
    pub const fn with_require_vtl1(mut self, require: bool) -> Self {
        self.require_vtl1 = require;
        self
    }

    /// Attaches a cryptographic digest-and-signature verifier callback.
    pub const fn with_verifier(mut self, verifier: Option<BpfVerifyFn>) -> Self {
        self.verifier = verifier;
        self
    }

    /// Inserts or replaces an anchored key entry. Returns `false` if the store is full.
    pub fn insert(&mut self, entry: BpfKeyEntry) -> bool {
        for slot in &mut self.keys {
            if let Some(existing) = slot
                && existing.key_id() == entry.key_id()
            {
                *slot = Some(entry);
                return true;
            }
        }
        for slot in &mut self.keys {
            if slot.is_none() {
                *slot = Some(entry);
                return true;
            }
        }
        false
    }

    /// Revokes an anchored key by identifier. Returns `true` if found.
    pub fn revoke(&mut self, key_id: &[u8]) -> bool {
        for entry in self.keys.iter_mut().flatten() {
            if entry.key_id() == key_id {
                entry.meta.revoked = true;
                return true;
            }
        }
        false
    }
}

impl BpfTrustStore for StaticBpfTrustStore {
    fn lookup_key(&self, key_id: &[u8]) -> Option<BpfKeyMetadata> {
        for entry in self.keys.iter().flatten() {
            if entry.key_id() == key_id {
                return Some(entry.meta);
            }
        }
        None
    }

    fn require_vtl1_attestation(&self) -> bool {
        self.require_vtl1
    }

    fn verify_signature(
        &self,
        _meta: BpfKeyMetadata,
        key_id: &[u8],
        alg: BpfSigAlg,
        digest: &[u8; BPF_SIG_DIGEST_LEN],
        bytecode: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        self.verifier
            .map(|cb| cb(alg, key_id, digest, bytecode, signature))
    }
}

/// Checks a BPF program's bytecode and optional signature envelope against `store`.
pub fn check_program_signature<S: BpfTrustStore + ?Sized>(
    bytecode: &[u8],
    raw_envelope: Option<&[u8]>,
    store: &S,
) -> BpfSigStatus {
    let Some(raw) = raw_envelope else {
        return BpfSigStatus::Unsigned;
    };
    let env = match BpfSigEnvelope::parse(raw) {
        Ok(env) => env,
        Err(err) => return BpfSigStatus::MalformedEnvelope(err),
    };
    let Some(meta) = store.lookup_key(env.key_id) else {
        return BpfSigStatus::UnknownKey;
    };
    if meta.revoked {
        return BpfSigStatus::RevokedKey;
    }
    if meta.alg != env.alg {
        return BpfSigStatus::AlgorithmMismatch;
    }
    let attested = meta.vtl1_attested && env.is_vtl1_attested();
    if store.require_vtl1_attestation() && !attested {
        return BpfSigStatus::MissingVtl1Attestation;
    }
    match store.verify_signature(
        meta,
        env.key_id,
        env.alg,
        env.digest,
        bytecode,
        env.signature,
    ) {
        None => BpfSigStatus::NoVerifierConfigured,
        Some(false) => BpfSigStatus::InvalidSignature,
        Some(true) => BpfSigStatus::Valid {
            alg: env.alg,
            origin: meta.origin,
            vtl1_attested: attested,
        },
    }
}

/// Verifies a BPF program signature and applies `enforcement`.
pub fn verify_program_signature<S: BpfTrustStore + ?Sized>(
    bytecode: &[u8],
    raw_envelope: Option<&[u8]>,
    store: &S,
    enforcement: BpfSigEnforcement,
) -> BpfSigDecision {
    let status = check_program_signature(bytecode, raw_envelope, store);
    enforcement.evaluate(status)
}

/// `BPF_TOKEN` mount delegation policy using fixed-width bitmasks.
///
/// Delegation strictly intersects every mask (`self & requested`), so a child
/// token can never acquire a command, program type, map type, or attach type
/// absent from its parent token.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BpfTokenPolicy {
    /// Bitmask of permitted `bpf(2)` commands (`0..64`).
    pub allowed_cmds: u64,
    /// Bitmask of permitted BPF program types (`0..64`).
    pub allowed_progs: u64,
    /// Bitmask of permitted BPF map types (`0..64`).
    pub allowed_maps: u64,
    /// Bitmask of permitted BPF attach types (`0..128`).
    pub allowed_attachs: u128,
}

impl BpfTokenPolicy {
    /// Empty token policy permitting no commands, program types, map types, or attach types.
    pub const NONE: Self = Self {
        allowed_cmds: 0,
        allowed_progs: 0,
        allowed_maps: 0,
        allowed_attachs: 0,
    };

    /// Full token policy permitting all representable command, program, map, and attach bits.
    pub const ALL: Self = Self {
        allowed_cmds: u64::MAX,
        allowed_progs: u64::MAX,
        allowed_maps: u64::MAX,
        allowed_attachs: u128::MAX,
    };

    /// Constructs a new token policy from explicit bitmasks.
    pub const fn new(
        allowed_cmds: u64,
        allowed_progs: u64,
        allowed_maps: u64,
        allowed_attachs: u128,
    ) -> Self {
        Self {
            allowed_cmds,
            allowed_progs,
            allowed_maps,
            allowed_attachs,
        }
    }

    /// Derives a child token policy via strict monotonic intersection (`self & requested`).
    pub const fn delegate_child(&self, requested: &BpfTokenPolicy) -> BpfTokenPolicy {
        Self {
            allowed_cmds: self.allowed_cmds & requested.allowed_cmds,
            allowed_progs: self.allowed_progs & requested.allowed_progs,
            allowed_maps: self.allowed_maps & requested.allowed_maps,
            allowed_attachs: self.allowed_attachs & requested.allowed_attachs,
        }
    }

    /// Returns whether every bit granted by `self` is also granted by `parent`.
    pub const fn is_subset_of(&self, parent: &BpfTokenPolicy) -> bool {
        (self.allowed_cmds & !parent.allowed_cmds) == 0
            && (self.allowed_progs & !parent.allowed_progs) == 0
            && (self.allowed_maps & !parent.allowed_maps) == 0
            && (self.allowed_attachs & !parent.allowed_attachs) == 0
    }

    /// Returns whether `cmd` is permitted (`false` for `cmd >= 64`).
    pub const fn permits_cmd(&self, cmd: u32) -> bool {
        if cmd >= 64 {
            false
        } else {
            (self.allowed_cmds & (1u64 << cmd)) != 0
        }
    }

    /// Returns whether `prog_type` is permitted (`false` for `prog_type >= 64`).
    pub const fn permits_prog(&self, prog_type: u32) -> bool {
        if prog_type >= 64 {
            false
        } else {
            (self.allowed_progs & (1u64 << prog_type)) != 0
        }
    }

    /// Returns whether `map_type` is permitted (`false` for `map_type >= 64`).
    pub const fn permits_map(&self, map_type: u32) -> bool {
        if map_type >= 64 {
            false
        } else {
            (self.allowed_maps & (1u64 << map_type)) != 0
        }
    }

    /// Returns whether `attach_type` is permitted (`false` for `attach_type >= 128`).
    pub const fn permits_attach(&self, attach_type: u32) -> bool {
        if attach_type >= 128 {
            false
        } else {
            (self.allowed_attachs & (1u128 << attach_type)) != 0
        }
    }
}

/// FreeBSD Capsicum-style capability bitflags scoped specifically to BPF objects (`RT-M4`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BpfCapRights(u64);

impl BpfCapRights {
    /// Load verified BPF programs.
    pub const CAP_BPF_LOAD: Self = Self(1 << 0);
    /// Read values or keys from a BPF map descriptor.
    pub const CAP_BPF_MAP_READ: Self = Self(1 << 1);
    /// Update or delete entries in a BPF map descriptor.
    pub const CAP_BPF_MAP_WRITE: Self = Self(1 << 2);
    /// Attach BPF programs to tracing hooks (kprobe/tracepoint/fentry).
    pub const CAP_BPF_ATTACH_TRACE: Self = Self(1 << 3);
    /// Attach BPF programs to networking hooks (XDP/TC/sockops/cgroup-skb).
    pub const CAP_BPF_ATTACH_NET: Self = Self(1 << 4);
    /// Attach BPF programs to scheduler hooks (`sched_ext`).
    pub const CAP_BPF_ATTACH_SCHED: Self = Self(1 << 5);
    /// Delegate a narrowed `BPF_TOKEN` policy to child mounts or descriptors.
    pub const CAP_BPF_TOKEN_DELEGATE: Self = Self(1 << 6);
    /// Create new BPF maps or sparse arenas via `BPF_MAP_CREATE`.
    pub const CAP_BPF_MAP_CREATE: Self = Self(1 << 7);

    /// Empty BPF rights set.
    pub const NONE: Self = Self(0);
    /// All defined BPF rights bits.
    pub const ALL: Self = Self((1 << 8) - 1);

    /// Conservative default ceiling for processes inside Capsicum capability mode:
    /// allows map I/O and scoped attachment on pre-opened descriptors, while
    /// withholding `CAP_BPF_LOAD`, `CAP_BPF_TOKEN_DELEGATE`, and `CAP_BPF_MAP_CREATE`.
    pub const CAP_MODE_DEFAULT_CEILING: Self = Self(
        Self::CAP_BPF_MAP_READ.0
            | Self::CAP_BPF_MAP_WRITE.0
            | Self::CAP_BPF_ATTACH_TRACE.0
            | Self::CAP_BPF_ATTACH_NET.0
            | Self::CAP_BPF_ATTACH_SCHED.0,
    );

    /// Builds a rights set from raw bits, rejecting undefined bits.
    pub const fn from_bits(bits: u64) -> Option<Self> {
        if bits & !Self::ALL.0 == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Builds a rights set from raw bits, dropping undefined bits.
    pub const fn from_bits_truncate(bits: u64) -> Self {
        Self(bits & Self::ALL.0)
    }

    /// Returns the raw bit representation.
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Returns whether every bit in `other` is also set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns the union of both sets, restricted to defined bits.
    pub const fn union(self, other: Self) -> Self {
        Self((self.0 | other.0) & Self::ALL.0)
    }

    /// Returns the intersection of both sets, restricted to defined bits.
    pub const fn intersect(self, other: Self) -> Self {
        Self((self.0 & other.0) & Self::ALL.0)
    }

    /// Derives narrowed rights via strict monotonic intersection (`self & requested`).
    ///
    /// Guarantees zero amplification: the returned set is always a subset of
    /// both `self` and `requested`, and contains no undefined bits.
    pub const fn derive(&self, requested: BpfCapRights) -> BpfCapRights {
        self.intersect(requested)
    }
}

/// Computes the effective Capsicum BPF rights as the strict three-way
/// intersection `token_rights ∩ fd_caps ∩ process_cap_mode_ceiling`.
pub const fn effective_rights(
    token_rights: BpfCapRights,
    fd_caps: BpfCapRights,
    process_cap_mode_ceiling: BpfCapRights,
) -> BpfCapRights {
    token_rights
        .intersect(fd_caps)
        .intersect(process_cap_mode_ceiling)
}

/// Denial reason produced by [`authorize_bpf`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BpfAuthDenyReason {
    /// Signature verification failed under [`BpfSigEnforcement::Enforce`].
    SignatureRejected(BpfSigError),
    /// `BPF_TOKEN` policy does not permit the command.
    TokenCmdDenied,
    /// `BPF_TOKEN` policy does not permit the program type.
    TokenProgDenied,
    /// `BPF_TOKEN` policy does not permit the map type.
    TokenMapDenied,
    /// `BPF_TOKEN` policy does not permit the attach type.
    TokenAttachDenied,
    /// Capability mode forbids BPF operations under an empty ceiling.
    CapModeDenied,
    /// Effective Capsicum BPF rights omit the returned required bits.
    MissingCapRights(BpfCapRights),
}

/// Inputs evaluated fail-closed by [`authorize_bpf`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BpfAuthRequest<'a> {
    /// `bpf(2)` command number.
    pub cmd: u32,
    /// Optional `bpf_prog_type` identifier for program-scoped operations.
    pub prog_type: Option<u32>,
    /// Optional `bpf_map_type` identifier for map-scoped operations.
    pub map_type: Option<u32>,
    /// Optional `bpf_attach_type` identifier for attach-scoped operations.
    pub attach_type: Option<u32>,
    /// Capsicum BPF rights required by the requested operation.
    pub required_rights: BpfCapRights,
    /// Result of checking the program's signature envelope.
    pub sig_status: BpfSigStatus,
    /// Active signature enforcement mode.
    pub sig_enforcement: BpfSigEnforcement,
    /// Delegated `BPF_TOKEN` policy governing this operation.
    pub token: &'a BpfTokenPolicy,
    /// Rights carried by the `BPF_TOKEN`.
    pub token_rights: BpfCapRights,
    /// Capsicum BPF rights attached to the descriptor.
    pub fd_caps: BpfCapRights,
    /// Process capability mode state.
    pub cap_mode: CapMode,
    /// Ceiling applied when `cap_mode` is [`CapMode::On`].
    pub cap_mode_ceiling: BpfCapRights,
}

/// Outcome of a combined signature + `BPF_TOKEN` + Capsicum authorization check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BpfAuthDecision {
    /// Operation permitted with the computed effective rights.
    Allow {
        /// Effective rights granted for this operation.
        effective: BpfCapRights,
        /// Optional audit record (e.g. under [`BpfSigEnforcement::Audit`]).
        audit_event: Option<BpfSigAuditEvent>,
    },
    /// Operation denied fail-closed.
    Deny {
        /// Specific reason for denial.
        reason: BpfAuthDenyReason,
        /// Effective rights computed before denial.
        effective: BpfCapRights,
        /// Optional audit record from signature evaluation.
        audit_event: Option<BpfSigAuditEvent>,
    },
}

impl BpfAuthDecision {
    /// Returns whether the authorization decision permits the operation.
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }

    /// Returns the computed effective rights mask.
    pub const fn effective(&self) -> BpfCapRights {
        match self {
            Self::Allow { effective, .. } | Self::Deny { effective, .. } => *effective,
        }
    }
}

/// Evaluates signature policy, `BPF_TOKEN` delegation masks, and Capsicum BPF
/// rights fail-closed.
pub fn authorize_bpf(req: &BpfAuthRequest<'_>) -> BpfAuthDecision {
    let ceiling = if req.cap_mode.is_on() {
        req.cap_mode_ceiling
    } else {
        BpfCapRights::ALL
    };
    let effective = effective_rights(req.token_rights, req.fd_caps, ceiling);
    let sig_decision = req.sig_enforcement.evaluate(req.sig_status);

    if !sig_decision.allowed {
        return BpfAuthDecision::Deny {
            reason: BpfAuthDenyReason::SignatureRejected(
                sig_decision.error.unwrap_or(BpfSigError::InvalidSignature),
            ),
            effective,
            audit_event: sig_decision.audit_event,
        };
    }

    if !req.token.permits_cmd(req.cmd) {
        return BpfAuthDecision::Deny {
            reason: BpfAuthDenyReason::TokenCmdDenied,
            effective,
            audit_event: sig_decision.audit_event,
        };
    }
    if let Some(prog_type) = req.prog_type
        && !req.token.permits_prog(prog_type)
    {
        return BpfAuthDecision::Deny {
            reason: BpfAuthDenyReason::TokenProgDenied,
            effective,
            audit_event: sig_decision.audit_event,
        };
    }
    if let Some(map_type) = req.map_type
        && !req.token.permits_map(map_type)
    {
        return BpfAuthDecision::Deny {
            reason: BpfAuthDenyReason::TokenMapDenied,
            effective,
            audit_event: sig_decision.audit_event,
        };
    }
    if let Some(attach_type) = req.attach_type
        && !req.token.permits_attach(attach_type)
    {
        return BpfAuthDecision::Deny {
            reason: BpfAuthDenyReason::TokenAttachDenied,
            effective,
            audit_event: sig_decision.audit_event,
        };
    }
    if req.cap_mode.is_on() && req.cap_mode_ceiling == BpfCapRights::NONE {
        return BpfAuthDecision::Deny {
            reason: BpfAuthDenyReason::CapModeDenied,
            effective,
            audit_event: sig_decision.audit_event,
        };
    }
    let missing = BpfCapRights(req.required_rights.0 & !effective.0);
    if missing != BpfCapRights::NONE {
        return BpfAuthDecision::Deny {
            reason: BpfAuthDenyReason::MissingCapRights(missing),
            effective,
            audit_event: sig_decision.audit_event,
        };
    }

    BpfAuthDecision::Allow {
        effective,
        audit_event: sig_decision.audit_event,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_envelope(
        alg: BpfSigAlg,
        flags: u32,
        key_id: &[u8],
        digest: &[u8; BPF_SIG_DIGEST_LEN],
        signature: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            BPF_SIG_HEADER_LEN + key_id.len() + BPF_SIG_DIGEST_LEN + signature.len(),
        );
        out.extend_from_slice(&BPF_SIG_MAGIC);
        out.extend_from_slice(&BPF_SIG_VERSION_V1.to_le_bytes());
        out.extend_from_slice(&(alg as u16).to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&(key_id.len() as u16).to_le_bytes());
        out.extend_from_slice(&(BPF_SIG_DIGEST_LEN as u16).to_le_bytes());
        out.extend_from_slice(&(signature.len() as u16).to_le_bytes());
        out.extend_from_slice(key_id);
        out.extend_from_slice(digest);
        out.extend_from_slice(signature);
        out
    }

    /// Deterministic test-only digest check that simulates a real crypto backend:
    /// expects `digest[0]` to be XOR-fold of `bytecode` and `signature[0..32]`
    /// to equal `digest`.
    fn test_verifier(
        alg: BpfSigAlg,
        _key_id: &[u8],
        digest: &[u8; BPF_SIG_DIGEST_LEN],
        bytecode: &[u8],
        signature: &[u8],
    ) -> bool {
        if alg != BpfSigAlg::Ed25519 || signature.len() != 64 {
            return false;
        }
        let fold = bytecode.iter().fold(0u8, |acc, &b| acc ^ b);
        digest[0] == fold && &signature[..BPF_SIG_DIGEST_LEN] == digest.as_slice()
    }

    fn make_valid_bundle(bytecode: &[u8], flags: u32, key_id: &[u8]) -> Vec<u8> {
        let fold = bytecode.iter().fold(0u8, |acc, &b| acc ^ b);
        let mut digest = [0xA5u8; BPF_SIG_DIGEST_LEN];
        digest[0] = fold;
        let mut sig = [0u8; 64];
        sig[..BPF_SIG_DIGEST_LEN].copy_from_slice(&digest);
        build_envelope(BpfSigAlg::Ed25519, flags, key_id, &digest, &sig)
    }

    #[test]
    fn envelope_parser_accepts_valid_and_rejects_malformed() {
        let key_id = b"sprout-sbctl-2026";
        let digest = [0x11u8; BPF_SIG_DIGEST_LEN];
        let sig = [0x22u8; 64];
        let raw = build_envelope(
            BpfSigAlg::Ed25519,
            BPF_SIG_FLAG_SBCTL_PKI | BPF_SIG_FLAG_VTL1_ATTESTED,
            key_id,
            &digest,
            &sig,
        );
        let env = BpfSigEnvelope::parse(&raw).unwrap();
        assert_eq!(env.version, BPF_SIG_VERSION_V1);
        assert_eq!(env.alg, BpfSigAlg::Ed25519);
        assert!(env.is_sbctl_pki());
        assert!(env.is_vtl1_attested());
        assert_eq!(env.key_id, key_id);
        assert_eq!(env.digest, &digest);
        assert_eq!(env.signature, &sig);

        // Truncated header & payload
        assert_eq!(
            BpfSigEnvelope::parse(&raw[..BPF_SIG_HEADER_LEN - 1]),
            Err(BpfSigError::Truncated)
        );
        assert_eq!(
            BpfSigEnvelope::parse(&raw[..raw.len() - 1]),
            Err(BpfSigError::Truncated)
        );

        // Trailing garbage bytes
        let mut trailing = raw.clone();
        trailing.push(0x99);
        assert_eq!(
            BpfSigEnvelope::parse(&trailing),
            Err(BpfSigError::TrailingBytes)
        );

        // Bad magic
        let mut bad_magic = raw.clone();
        bad_magic[0] = b'X';
        assert_eq!(
            BpfSigEnvelope::parse(&bad_magic),
            Err(BpfSigError::BadMagic)
        );

        // Unsupported version
        let mut bad_ver = raw.clone();
        bad_ver[4..6].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(
            BpfSigEnvelope::parse(&bad_ver),
            Err(BpfSigError::UnsupportedVersion)
        );

        // Unsupported algorithm
        let mut bad_alg = raw.clone();
        bad_alg[6..8].copy_from_slice(&99u16.to_le_bytes());
        assert_eq!(
            BpfSigEnvelope::parse(&bad_alg),
            Err(BpfSigError::UnsupportedAlgorithm)
        );

        // Unknown flags
        let mut bad_flags = raw.clone();
        bad_flags[8..12].copy_from_slice(&(1u32 << 31).to_le_bytes());
        assert_eq!(
            BpfSigEnvelope::parse(&bad_flags),
            Err(BpfSigError::UnknownFlags)
        );

        // Invalid key_id len (0 and > MAX)
        let mut zero_key = raw.clone();
        zero_key[12..14].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(
            BpfSigEnvelope::parse(&zero_key),
            Err(BpfSigError::InvalidKeyIdLen)
        );
        let big_key = vec![0x42u8; BPF_SIG_MAX_KEY_ID + 1];
        let big_key_raw = build_envelope(BpfSigAlg::Ed25519, 0, &big_key, &digest, &sig);
        assert_eq!(
            BpfSigEnvelope::parse(&big_key_raw),
            Err(BpfSigError::InvalidKeyIdLen)
        );

        // Invalid digest len
        let mut bad_digest = raw.clone();
        bad_digest[14..16].copy_from_slice(&16u16.to_le_bytes());
        assert_eq!(
            BpfSigEnvelope::parse(&bad_digest),
            Err(BpfSigError::InvalidDigestLen)
        );

        // Invalid signature len for Ed25519
        let bad_sig_raw = build_envelope(BpfSigAlg::Ed25519, 0, key_id, &digest, &[0x22u8; 63]);
        assert_eq!(
            BpfSigEnvelope::parse(&bad_sig_raw),
            Err(BpfSigError::InvalidSigLen)
        );

        // Valid bounds for ECDSA P-256 and RSA-PSS
        let ecdsa = build_envelope(BpfSigAlg::EcdsaP256Sha256, 0, key_id, &digest, &[0u8; 70]);
        assert!(BpfSigEnvelope::parse(&ecdsa).is_ok());
        let rsa = build_envelope(BpfSigAlg::RsaPssSha256, 0, key_id, &digest, &[0u8; 256]);
        assert!(BpfSigEnvelope::parse(&rsa).is_ok());
    }

    #[test]
    fn signature_enforcement_matrix_and_fail_closed_without_verifier() {
        let key_id = b"sbctl-prod-key";
        let bytecode = b"\xb7\x00\x00\x00\x00\x00\x00\x00\x95\x00\x00\x00\x00\x00\x00\x00";
        let env = make_valid_bundle(
            bytecode,
            BPF_SIG_FLAG_SBCTL_PKI | BPF_SIG_FLAG_VTL1_ATTESTED,
            key_id,
        );

        // No verifier configured => fail closed under Enforce.
        let mut no_verifier_store = StaticBpfTrustStore::empty();
        assert!(
            no_verifier_store
                .insert(BpfKeyEntry::sprout_sbctl(key_id, BpfSigAlg::Ed25519, true).unwrap())
        );
        let res_no_cb = verify_program_signature(
            bytecode,
            Some(&env),
            &no_verifier_store,
            BpfSigEnforcement::Enforce,
        );
        assert!(!res_no_cb.allowed);
        assert_eq!(res_no_cb.status, BpfSigStatus::NoVerifierConfigured);
        assert_eq!(res_no_cb.error, Some(BpfSigError::NoVerifierConfigured));
        assert!(res_no_cb.audit_event.is_some());

        // Configured verifier accepts valid signed bytecode.
        let mut store = StaticBpfTrustStore::empty()
            .with_require_vtl1(true)
            .with_verifier(Some(test_verifier));
        assert!(store.insert(BpfKeyEntry::sprout_sbctl(key_id, BpfSigAlg::Ed25519, true).unwrap()));

        let ok = verify_program_signature(bytecode, Some(&env), &store, BpfSigEnforcement::Enforce);
        assert!(ok.allowed);
        assert!(ok.audit_event.is_none());
        assert_eq!(
            ok.status,
            BpfSigStatus::Valid {
                alg: BpfSigAlg::Ed25519,
                origin: BpfKeyOrigin::SproutSbctl,
                vtl1_attested: true,
            }
        );

        // Missing VTL1 flag rejected when store requires VTL1 attestation.
        let env_no_vtl1 = make_valid_bundle(bytecode, BPF_SIG_FLAG_SBCTL_PKI, key_id);
        let miss_vtl1 = verify_program_signature(
            bytecode,
            Some(&env_no_vtl1),
            &store,
            BpfSigEnforcement::Enforce,
        );
        assert!(!miss_vtl1.allowed);
        assert_eq!(miss_vtl1.status, BpfSigStatus::MissingVtl1Attestation);

        // Tampered bytecode rejected under Enforce, allowed-with-audit under Audit, allowed under Permissive.
        let mut tampered = bytecode.to_vec();
        tampered[0] ^= 0x01;
        let enf =
            verify_program_signature(&tampered, Some(&env), &store, BpfSigEnforcement::Enforce);
        assert!(!enf.allowed);
        assert_eq!(enf.status, BpfSigStatus::InvalidSignature);
        assert_eq!(enf.error, Some(BpfSigError::InvalidSignature));
        assert!(enf.audit_event.is_some());

        let aud = verify_program_signature(&tampered, Some(&env), &store, BpfSigEnforcement::Audit);
        assert!(aud.allowed);
        assert!(aud.error.is_none());
        assert_eq!(
            aud.audit_event.unwrap().enforcement,
            BpfSigEnforcement::Audit
        );

        let perm =
            verify_program_signature(&tampered, Some(&env), &store, BpfSigEnforcement::Permissive);
        assert!(perm.allowed);
        assert!(perm.audit_event.is_none());

        // Unsigned program rejected under Enforce, allowed with audit under Audit.
        let uns_enf = verify_program_signature(bytecode, None, &store, BpfSigEnforcement::Enforce);
        assert!(!uns_enf.allowed);
        assert_eq!(uns_enf.status, BpfSigStatus::Unsigned);
        let uns_aud = verify_program_signature(bytecode, None, &store, BpfSigEnforcement::Audit);
        assert!(uns_aud.allowed);
        assert!(uns_aud.audit_event.is_some());

        // Revoked key rejected under Enforce.
        assert!(store.revoke(key_id));
        let rev =
            verify_program_signature(bytecode, Some(&env), &store, BpfSigEnforcement::Enforce);
        assert!(!rev.allowed);
        assert_eq!(rev.status, BpfSigStatus::RevokedKey);
    }

    #[test]
    fn token_delegation_is_monotonic_and_bounds_checked() {
        let root = BpfTokenPolicy::new(0b1111, 0b1110, 0b0111, (1u128 << 70) | 0b11);
        let child_req = BpfTokenPolicy::new(0b10110, 0b1101, 0b1101, (1u128 << 70) | (1u128 << 99));
        let child = root.delegate_child(&child_req);
        assert_eq!(child.allowed_cmds, 0b0110);
        assert_eq!(child.allowed_progs, 0b1100);
        assert_eq!(child.allowed_maps, 0b0101);
        assert_eq!(child.allowed_attachs, 1u128 << 70);
        assert!(child.is_subset_of(&root));
        assert!(child.is_subset_of(&child_req));

        assert!(child.permits_cmd(1));
        assert!(!child.permits_cmd(0));
        assert!(!child.permits_cmd(64));
        assert!(!child.permits_prog(64));
        assert!(!child.permits_map(64));
        assert!(child.permits_attach(70));
        assert!(!child.permits_attach(99));
        assert!(!child.permits_attach(128));
    }

    #[test]
    fn capsicum_bpf_rights_and_authorization_fail_closed() {
        let parent = BpfCapRights::CAP_BPF_LOAD
            .union(BpfCapRights::CAP_BPF_MAP_READ)
            .union(BpfCapRights::CAP_BPF_ATTACH_NET);
        let derived = parent.derive(
            BpfCapRights::CAP_BPF_MAP_READ
                .union(BpfCapRights::CAP_BPF_MAP_WRITE)
                .union(BpfCapRights::CAP_BPF_TOKEN_DELEGATE),
        );
        assert_eq!(derived, BpfCapRights::CAP_BPF_MAP_READ);
        assert!(parent.contains(derived));
        assert_eq!(BpfCapRights::from_bits(1 << 8), None);

        let token_rights = BpfCapRights::CAP_BPF_LOAD
            .union(BpfCapRights::CAP_BPF_MAP_READ)
            .union(BpfCapRights::CAP_BPF_MAP_WRITE);
        let fd_caps = BpfCapRights::CAP_BPF_MAP_READ.union(BpfCapRights::CAP_BPF_ATTACH_TRACE);
        let eff = effective_rights(
            token_rights,
            fd_caps,
            BpfCapRights::CAP_MODE_DEFAULT_CEILING,
        );
        assert_eq!(eff, BpfCapRights::CAP_BPF_MAP_READ);

        let token = BpfTokenPolicy::new(1 << 1, 1 << 2, 1 << 3, 1u128 << 4);
        let base_req = BpfAuthRequest {
            cmd: 1,
            prog_type: Some(2),
            map_type: Some(3),
            attach_type: Some(4),
            required_rights: BpfCapRights::CAP_BPF_MAP_READ,
            sig_status: BpfSigStatus::Valid {
                alg: BpfSigAlg::Ed25519,
                origin: BpfKeyOrigin::SproutSbctl,
                vtl1_attested: true,
            },
            sig_enforcement: BpfSigEnforcement::Enforce,
            token: &token,
            token_rights,
            fd_caps,
            cap_mode: CapMode::On,
            cap_mode_ceiling: BpfCapRights::CAP_MODE_DEFAULT_CEILING,
        };
        let allowed = authorize_bpf(&base_req);
        assert!(allowed.is_allowed());
        assert_eq!(allowed.effective(), BpfCapRights::CAP_BPF_MAP_READ);

        // Missing CAP_BPF_MAP_WRITE denied.
        let write_req = BpfAuthRequest {
            required_rights: BpfCapRights::CAP_BPF_MAP_WRITE,
            ..base_req
        };
        assert!(matches!(
            authorize_bpf(&write_req),
            BpfAuthDecision::Deny {
                reason: BpfAuthDenyReason::MissingCapRights(r),
                ..
            } if r == BpfCapRights::CAP_BPF_MAP_WRITE
        ));

        // Disallowed command denied.
        let bad_cmd = BpfAuthRequest { cmd: 5, ..base_req };
        assert!(matches!(
            authorize_bpf(&bad_cmd),
            BpfAuthDecision::Deny {
                reason: BpfAuthDenyReason::TokenCmdDenied,
                ..
            }
        ));

        // Unsigned program denied under Enforce.
        let bad_sig = BpfAuthRequest {
            sig_status: BpfSigStatus::Unsigned,
            ..base_req
        };
        assert!(matches!(
            authorize_bpf(&bad_sig),
            BpfAuthDecision::Deny {
                reason: BpfAuthDenyReason::SignatureRejected(BpfSigError::Unsigned),
                ..
            }
        ));

        // Capability mode with empty ceiling denies even zero-right requests.
        let empty_ceiling = BpfAuthRequest {
            required_rights: BpfCapRights::NONE,
            cap_mode_ceiling: BpfCapRights::NONE,
            ..base_req
        };
        assert!(matches!(
            authorize_bpf(&empty_ceiling),
            BpfAuthDecision::Deny {
                reason: BpfAuthDenyReason::CapModeDenied,
                ..
            }
        ));
    }
}
