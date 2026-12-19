//! General-purpose `VTL1` enclave & Credential/Key Guard runtime (`M8.6c`).
//!
//! Manages generation-stamped [`EnclaveId`] instances and `VTL1`-private key slots across
//! four secret classes ([`SecretClass::ZfsWrapKey`], [`SecretClass::Tpm2HmacKey`],
//! [`SecretClass::SshFido2Token`], and [`SecretClass::SwapEphemeralKey`]).
//!
//! # Security invariants
//!
//! - **Physical isolation:** Key slot backing frames must be page-aligned, owned by
//!   [`PageOwner::Vtl1Private`], unmapped from `VTL0`'s NPT, and disjoint from every
//!   `VTL0`-accessible range. Isolation is re-verified on every operation.
//! - **Opaque handle-only RPCs:** `VTL0` <-> `VTL1` requests and responses travel through
//!   [`BounceChannel`] using typed [`EnclaveRpc`] / [`EnclaveResponse`] frames. Raw key
//!   bytes never cross back into `VTL0`.
//! - **Fail-closed authorization:** Every handle carries an enclave ID/generation, slot
//!   index/generation, [`SecretClass`], [`KeyOpMask`], usage budget, and expiration tick.
//!   Malformed, forged, revoked, expired, exhausted, wrong-class, wrong-operation, or
//!   cross-enclave handles are rejected before touching key material.
//! - **Immediate scrubbing:** Ingress bounce buffers and temporary stack key copies are
//!   zeroized before returning (including on error paths). Revocation and enclave teardown
//!   zeroize slot key bytes and strictly advance generation counters.
//!
//! # Crypto backend note
//!
//! [`EnclaveCrypto`] decouples enclave policy enforcement from concrete primitives.
//! [`ModelTestCipher`] provides a deterministic, **non-cryptographic** keyed AEAD/MAC
//! backend strictly for host/model verification with zero external dependencies.
//! Production deployments plug in hardware/software `AES-256-GCM` and `HMAC-SHA256`
//! through [`EnclaveCrypto`].

#![forbid(unsafe_code)]

use core::fmt;
use core::marker::PhantomData;

use crate::backend::{VbsError, VtlId};
use crate::npt::{PAGE_SIZE, PageOwner, VsmMemoryMap, is_page_aligned, ranges_overlap};
use crate::vmcall::{BounceChannel, VmcallState, zeroize_bytes};
use crate::zfs_vault::{
    BoundedBytes, ModelTestCipher, VAULT_KEY_LEN, VAULT_NONCE_LEN, VAULT_TAG_LEN, VaultCipher,
    VaultError, WrappedKey,
};

/// Length in bytes of a `VTL1`-private enclave key.
pub const ENCLAVE_KEY_LEN: usize = VAULT_KEY_LEN;

/// Length in bytes of an enclave AEAD nonce.
pub const ENCLAVE_NONCE_LEN: usize = VAULT_NONCE_LEN;

/// Length in bytes of an enclave AEAD or MAC authentication tag.
pub const ENCLAVE_TAG_LEN: usize = VAULT_TAG_LEN;

/// Default maximum number of concurrent `VTL1` enclave instances.
pub const DEFAULT_MAX_ENCLAVES: usize = 8;

/// Default maximum number of concurrent `VTL1`-private key slots across all enclaves.
pub const DEFAULT_MAX_ENCLAVE_SLOTS: usize = 16;

/// Default maximum bounded payload length accepted by enclave `Sign` / `Seal` RPCs.
pub const DEFAULT_MAX_ENCLAVE_PAYLOAD: usize = 128;

/// Serialized little-endian wire length of [`EnclaveKeyHandle`]
/// (`8 + 8 + 8 + 8 + 1 + 1 + 2 + 4 + 8`).
pub const ENCLAVE_HANDLE_WIRE_LEN: usize = 48;

/// Serialized little-endian wire length of a `Revoke` acknowledgment (`8 + 8 + 8 + 8`).
pub const ENCLAVE_REVOKED_WIRE_LEN: usize = 32;

/// Secret class assigned to each `VTL1`-private key slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SecretClass {
    /// Moss-ZFS dataset wrapping / master key.
    ZfsWrapKey = 1,
    /// TPM2 HMAC / session binding key.
    Tpm2HmacKey = 2,
    /// SSH or FIDO2 authentication token / private signing key.
    SshFido2Token = 3,
    /// Ephemeral swap-encryption key invalidated on teardown/reboot.
    SwapEphemeralKey = 4,
}

impl SecretClass {
    /// Decodes a raw wire tag into a [`SecretClass`], rejecting unknown values.
    pub const fn from_raw(raw: u8) -> Result<Self, EnclaveError> {
        match raw {
            1 => Ok(Self::ZfsWrapKey),
            2 => Ok(Self::Tpm2HmacKey),
            3 => Ok(Self::SshFido2Token),
            4 => Ok(Self::SwapEphemeralKey),
            _ => Err(EnclaveError::MalformedFrame),
        }
    }

    /// Returns the raw numeric wire tag for this secret class.
    #[inline]
    pub const fn as_raw(self) -> u8 {
        self as u8
    }

    /// Returns the least-privilege default operation mask for this secret class.
    #[inline]
    pub const fn default_ops(self) -> KeyOpMask {
        match self {
            Self::ZfsWrapKey => KeyOpMask::UNWRAP_AND_SEAL,
            Self::Tpm2HmacKey => KeyOpMask::SIGN_ONLY,
            Self::SshFido2Token => KeyOpMask::SIGN_ONLY,
            Self::SwapEphemeralKey => KeyOpMask::SEAL_ONLY,
        }
    }
}

/// Cryptographic operation requested against an [`EnclaveKeyHandle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyOp {
    /// Produce an authentication tag / signature over caller-supplied bytes.
    Sign,
    /// Unwrap an encrypted child key strictly inside `VTL1` and return an opaque handle.
    Unwrap,
    /// Seal (AEAD-encrypt) caller-supplied plaintext bytes inside `VTL1`.
    Seal,
}

impl KeyOp {
    /// Returns the bit flag corresponding to this operation.
    #[inline]
    pub const fn bit(self) -> u8 {
        match self {
            Self::Sign => KeyOpMask::BIT_SIGN,
            Self::Unwrap => KeyOpMask::BIT_UNWRAP,
            Self::Seal => KeyOpMask::BIT_SEAL,
        }
    }
}

/// Bitmask controlling which operations are allowed for a key slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyOpMask(u8);

impl KeyOpMask {
    /// Bit permitting [`KeyOp::Sign`].
    pub const BIT_SIGN: u8 = 1 << 0;
    /// Bit permitting [`KeyOp::Unwrap`].
    pub const BIT_UNWRAP: u8 = 1 << 1;
    /// Bit permitting [`KeyOp::Seal`].
    pub const BIT_SEAL: u8 = 1 << 2;
    /// All recognized operation bits.
    pub const ALL_BITS: u8 = Self::BIT_SIGN | Self::BIT_UNWRAP | Self::BIT_SEAL;

    /// Empty operation mask (no operations permitted).
    pub const NONE: Self = Self(0);
    /// Permit only [`KeyOp::Sign`].
    pub const SIGN_ONLY: Self = Self(Self::BIT_SIGN);
    /// Permit only [`KeyOp::Unwrap`].
    pub const UNWRAP_ONLY: Self = Self(Self::BIT_UNWRAP);
    /// Permit only [`KeyOp::Seal`].
    pub const SEAL_ONLY: Self = Self(Self::BIT_SEAL);
    /// Permit [`KeyOp::Unwrap`] and [`KeyOp::Seal`].
    pub const UNWRAP_AND_SEAL: Self = Self(Self::BIT_UNWRAP | Self::BIT_SEAL);
    /// Permit all defined operations.
    pub const ALL: Self = Self(Self::ALL_BITS);

    /// Constructs a validated [`KeyOpMask`], rejecting unknown or zero bit patterns.
    pub const fn from_bits(bits: u8) -> Result<Self, EnclaveError> {
        if bits == 0 || (bits & !Self::ALL_BITS) != 0 {
            return Err(EnclaveError::InvalidPolicy);
        }
        Ok(Self(bits))
    }

    /// Returns the raw bit representation.
    #[inline]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns `true` if the mask is non-empty and contains only defined bits.
    #[inline]
    pub const fn is_valid(self) -> bool {
        self.0 != 0 && (self.0 & !Self::ALL_BITS) == 0
    }

    /// Returns `true` if `op` is permitted by this mask.
    #[inline]
    pub const fn permits(self, op: KeyOp) -> bool {
        (self.0 & op.bit()) != 0
    }

    /// Returns `true` if `self` grants no operation missing from `parent`.
    #[inline]
    pub const fn is_subset_of(self, parent: Self) -> bool {
        (self.0 & !parent.0) == 0
    }
}

/// Generation-stamped identifier for an isolated `VTL1` enclave instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnclaveId {
    /// Table index inside [`VbsEnclaveRuntime`].
    pub slot: usize,
    /// Monotonically increasing non-zero generation preventing post-teardown aliasing.
    pub generation: u64,
}

/// Opaque, generation-stamped, enclave-scoped capability handle exposed to `VTL0`.
///
/// Contains policy metadata only; raw key bytes are never stored in or derived from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnclaveKeyHandle {
    /// Owning `VTL1` enclave instance.
    pub enclave_id: EnclaveId,
    /// Key slot index inside [`VbsEnclaveRuntime`].
    pub slot: usize,
    /// Monotonically increasing non-zero key-slot generation.
    pub generation: u64,
    /// Secret class bound to this slot.
    pub secret_class: SecretClass,
    /// Permitted cryptographic operations for this handle.
    pub allowed_ops: KeyOpMask,
    /// Maximum number of operations permitted under this handle.
    pub max_uses: u32,
    /// Inclusive expiration tick (`now_tick > expires_at_tick` is rejected).
    pub expires_at_tick: u64,
}

impl EnclaveKeyHandle {
    /// Encodes the opaque handle into its fixed 48-byte little-endian wire format.
    pub fn to_bytes(&self) -> [u8; ENCLAVE_HANDLE_WIRE_LEN] {
        let mut out = [0u8; ENCLAVE_HANDLE_WIRE_LEN];
        out[0..8].copy_from_slice(&(self.enclave_id.slot as u64).to_le_bytes());
        out[8..16].copy_from_slice(&self.enclave_id.generation.to_le_bytes());
        out[16..24].copy_from_slice(&(self.slot as u64).to_le_bytes());
        out[24..32].copy_from_slice(&self.generation.to_le_bytes());
        out[32] = self.secret_class.as_raw();
        out[33] = self.allowed_ops.bits();
        // Bytes 34..36 are reserved zero.
        out[36..40].copy_from_slice(&self.max_uses.to_le_bytes());
        out[40..48].copy_from_slice(&self.expires_at_tick.to_le_bytes());
        out
    }

    /// Decodes an [`EnclaveKeyHandle`] from its exact 48-byte little-endian wire format.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EnclaveError> {
        if bytes.len() != ENCLAVE_HANDLE_WIRE_LEN {
            return Err(EnclaveError::MalformedFrame);
        }
        if bytes[34] != 0 || bytes[35] != 0 {
            return Err(EnclaveError::MalformedFrame);
        }
        let mut u64_buf = [0u8; 8];
        let mut u32_buf = [0u8; 4];

        u64_buf.copy_from_slice(&bytes[0..8]);
        let enclave_slot = usize::try_from(u64::from_le_bytes(u64_buf))
            .map_err(|_| EnclaveError::InvalidHandle)?;
        u64_buf.copy_from_slice(&bytes[8..16]);
        let enclave_generation = u64::from_le_bytes(u64_buf);

        u64_buf.copy_from_slice(&bytes[16..24]);
        let slot = usize::try_from(u64::from_le_bytes(u64_buf))
            .map_err(|_| EnclaveError::InvalidHandle)?;
        u64_buf.copy_from_slice(&bytes[24..32]);
        let generation = u64::from_le_bytes(u64_buf);

        let secret_class = SecretClass::from_raw(bytes[32])?;
        let allowed_ops =
            KeyOpMask::from_bits(bytes[33]).map_err(|_| EnclaveError::MalformedFrame)?;

        u32_buf.copy_from_slice(&bytes[36..40]);
        let max_uses = u32::from_le_bytes(u32_buf);
        u64_buf.copy_from_slice(&bytes[40..48]);
        let expires_at_tick = u64::from_le_bytes(u64_buf);

        Ok(Self {
            enclave_id: EnclaveId {
                slot: enclave_slot,
                generation: enclave_generation,
            },
            slot,
            generation,
            secret_class,
            allowed_ops,
            max_uses,
            expires_at_tick,
        })
    }
}

/// Policy parameters supplied when provisioning a key into a `VTL1` enclave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProvisionParams {
    /// Owning enclave instance.
    pub enclave_id: EnclaveId,
    /// Secret class for the key slot.
    pub secret_class: SecretClass,
    /// Allowed cryptographic operations mask.
    pub allowed_ops: KeyOpMask,
    /// Maximum operations allowed under the issued handle (must be non-zero).
    pub max_uses: u32,
    /// Inclusive expiration tick (`now_tick > expires_at_tick` is rejected).
    pub expires_at_tick: u64,
}

/// Policy parameters constraining a child handle produced by [`EnclaveRpc::Unwrap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnwrapChildPolicy {
    /// Allowed operations mask (must be a non-empty subset of the parent's `allowed_ops`).
    pub allowed_ops: KeyOpMask,
    /// Maximum uses for the child handle (must be `1..=parent.max_uses`).
    pub max_uses: u32,
    /// Inclusive expiration tick (must be `<= parent.expires_at_tick`).
    pub expires_at_tick: u64,
}

/// Explicit errors returned by [`VbsEnclaveRuntime`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnclaveError {
    /// Backing storage is missing, unaligned, not `Vtl1Private`, or mapped into `VTL0`.
    BackingIsolationViolation,
    /// Enclave storage overlapped a `VTL0`-accessible range.
    Vtl0Overlap,
    /// Enclave slot index is out of bounds, inactive, or retired.
    InvalidEnclave,
    /// Enclave generation does not match (enclave was torn down or handle is stale).
    EnclaveTerminated,
    /// Handle belongs to a different enclave instance or generation.
    CrossEnclaveHandle,
    /// Key slot index is out of bounds, inactive, retired, or has generation zero.
    InvalidHandle,
    /// Key slot generation does not match (revoked or stale handle).
    StaleGeneration,
    /// Caller or handle secret class does not match the authoritative slot record.
    SecretClassMismatch,
    /// Requested operation is not permitted by the slot's [`KeyOpMask`].
    OperationNotPermitted,
    /// Handle lifetime has expired (`now_tick > expires_at_tick`).
    HandleExpired,
    /// Handle usage counter reached `max_uses`.
    UsesExhausted,
    /// Handle metadata does not match the authoritative `VTL1` slot record.
    HandleMetadataMismatch,
    /// Invalid policy parameter (e.g. zero `max_uses`, invalid op mask, or privilege escalation).
    InvalidPolicy,
    /// Enclave or key-slot table capacity exceeded.
    CapacityExceeded,
    /// Enclave or key-slot generation counter reached `u64::MAX`.
    GenerationOverflow,
    /// Wire frame, payload length, or bounce state is malformed.
    MalformedFrame,
    /// Payload or response exceeds configured bounded buffer capacity.
    PayloadTooLarge,
    /// AEAD authentication failed during `Unwrap`.
    AuthFailed,
    /// Underlying `VMCALL` / `VsmMemoryMap` error.
    Vbs(VbsError),
    /// Underlying `VaultCipher` error.
    Vault(VaultError),
}

impl From<VbsError> for EnclaveError {
    fn from(err: VbsError) -> Self {
        Self::Vbs(err)
    }
}

impl From<VaultError> for EnclaveError {
    fn from(err: VaultError) -> Self {
        match err {
            VaultError::AuthFailed => Self::AuthFailed,
            VaultError::PayloadTooLarge => Self::PayloadTooLarge,
            other => Self::Vault(other),
        }
    }
}

impl fmt::Display for EnclaveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BackingIsolationViolation => {
                f.write_str("enclave backing frames are not isolated in VTL1")
            }
            Self::Vtl0Overlap => f.write_str("enclave storage overlaps a VTL0-accessible range"),
            Self::InvalidEnclave => f.write_str("invalid or inactive enclave id"),
            Self::EnclaveTerminated => f.write_str("enclave has been torn down"),
            Self::CrossEnclaveHandle => f.write_str("cross-enclave handle use rejected"),
            Self::InvalidHandle => f.write_str("invalid or inactive enclave key handle"),
            Self::StaleGeneration => f.write_str("revoked or stale enclave key handle generation"),
            Self::SecretClassMismatch => f.write_str("enclave secret class mismatch"),
            Self::OperationNotPermitted => f.write_str("operation not permitted by key handle"),
            Self::HandleExpired => f.write_str("enclave key handle expired"),
            Self::UsesExhausted => f.write_str("enclave key handle max_uses exhausted"),
            Self::HandleMetadataMismatch => f.write_str("enclave key handle metadata mismatch"),
            Self::InvalidPolicy => f.write_str("invalid enclave key policy"),
            Self::CapacityExceeded => f.write_str("enclave runtime capacity exceeded"),
            Self::GenerationOverflow => f.write_str("enclave generation counter exhausted"),
            Self::MalformedFrame => f.write_str("malformed enclave RPC frame"),
            Self::PayloadTooLarge => f.write_str("enclave payload exceeds configured bound"),
            Self::AuthFailed => f.write_str("enclave AEAD authentication failed"),
            Self::Vbs(err) => write!(f, "VBS error: {err}"),
            Self::Vault(err) => write!(f, "vault cipher error: {err}"),
        }
    }
}

/// Cryptographic backend for [`VbsEnclaveRuntime`].
///
/// Extends [`VaultCipher`] (`seal` / `open`) with a keyed MAC/signing primitive so
/// policy verification stays independent of concrete hardware/software algorithms.
pub trait EnclaveCrypto: VaultCipher {
    /// Computes a 16-byte authentication tag / signature over `message` using `key` and
    /// domain byte `secret_class`.
    fn mac(
        key: &[u8; ENCLAVE_KEY_LEN],
        secret_class: u8,
        message: &[u8],
        out_tag: &mut [u8; ENCLAVE_TAG_LEN],
    ) -> Result<(), EnclaveError>;
}

impl EnclaveCrypto for ModelTestCipher {
    fn mac(
        key: &[u8; ENCLAVE_KEY_LEN],
        secret_class: u8,
        message: &[u8],
        out_tag: &mut [u8; ENCLAVE_TAG_LEN],
    ) -> Result<(), EnclaveError> {
        // Deterministic non-cryptographic keyed MAC strictly for host/model testing.
        let mut s0 = 0x454e_434c_4d41_4331u64 ^ (secret_class as u64); // "ENCLMAC1"
        let mut s1 = 0x9e37_79b9_7f4a_7c15u64;
        let mut s2 = 0xbf58_476d_1ce4_e5b9u64;
        let mut s3 = 0x94d0_49bb_1331_11ebu64 ^ (message.len() as u64);

        let mut word = [0u8; 8];
        word.copy_from_slice(&key[0..8]);
        s0 = mix64(s0 ^ u64::from_le_bytes(word));
        word.copy_from_slice(&key[8..16]);
        s1 = mix64(s1 ^ u64::from_le_bytes(word));
        word.copy_from_slice(&key[16..24]);
        s2 = mix64(s2 ^ u64::from_le_bytes(word));
        word.copy_from_slice(&key[24..32]);
        s3 = mix64(s3 ^ u64::from_le_bytes(word));

        for (i, &b) in message.iter().enumerate() {
            let v = (b as u64) ^ ((i as u64) << 8);
            match i & 3 {
                0 => s0 = mix64(s0 ^ v),
                1 => s1 = mix64(s1 ^ v),
                2 => s2 = mix64(s2 ^ v),
                _ => s3 = mix64(s3 ^ v),
            }
        }
        out_tag[0..8].copy_from_slice(&mix64(s0 ^ s2).to_le_bytes());
        out_tag[8..16].copy_from_slice(&mix64(s1 ^ s3).to_le_bytes());
        Ok(())
    }
}

/// Typed `VTL0` -> `VTL1` RPC request frames dispatched by [`VbsEnclaveRuntime`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnclaveRpc<const MAX_DATA: usize = DEFAULT_MAX_ENCLAVE_PAYLOAD> {
    /// Provisions a 32-byte key from a single-fetch [`BounceChannel`] ingress buffer and
    /// immediately scrubs the bounce buffer before returning only an opaque handle.
    ProvisionKey {
        /// Policy parameters for the new key slot.
        params: ProvisionParams,
        /// Declared raw key length in bytes (must equal [`ENCLAVE_KEY_LEN`]).
        key_len: usize,
    },
    /// Computes an authentication tag / signature inside `VTL1`.
    Sign {
        /// Calling enclave identity.
        enclave_id: EnclaveId,
        /// Active key handle permitting [`KeyOp::Sign`].
        handle: EnclaveKeyHandle,
        /// Expected secret class (must match both handle and slot).
        expected_class: SecretClass,
        /// Current monotonic tick.
        now_tick: u64,
        /// Bounded message bytes to sign.
        message: BoundedBytes<MAX_DATA>,
    },
    /// Unwraps an encrypted 32-byte child key strictly inside `VTL1`, returning only an
    /// opaque child [`EnclaveKeyHandle`] that cannot escalate parent privileges.
    Unwrap {
        /// Calling enclave identity.
        enclave_id: EnclaveId,
        /// Parent key handle permitting [`KeyOp::Unwrap`].
        handle: EnclaveKeyHandle,
        /// Expected secret class (must match both handle and slot).
        expected_class: SecretClass,
        /// Current monotonic tick.
        now_tick: u64,
        /// 32-byte AEAD associated data digest.
        aad: [u8; 32],
        /// Wrapped child key payload.
        wrapped_key: WrappedKey,
        /// Child handle policy (subset of parent ops, `<=` uses, `<=` expiry).
        child_policy: UnwrapChildPolicy,
    },
    /// AEAD-seals bounded plaintext bytes inside `VTL1`, returning ciphertext + tag only.
    Seal {
        /// Calling enclave identity.
        enclave_id: EnclaveId,
        /// Active key handle permitting [`KeyOp::Seal`].
        handle: EnclaveKeyHandle,
        /// Expected secret class (must match both handle and slot).
        expected_class: SecretClass,
        /// Current monotonic tick.
        now_tick: u64,
        /// 96-bit AEAD nonce.
        nonce: [u8; ENCLAVE_NONCE_LEN],
        /// 32-byte AEAD associated data digest.
        aad: [u8; 32],
        /// Plaintext payload (`len + ENCLAVE_TAG_LEN <= MAX_DATA`).
        plaintext: BoundedBytes<MAX_DATA>,
    },
    /// Revokes an active handle by zeroizing its key slot and advancing generation.
    Revoke {
        /// Calling enclave identity.
        enclave_id: EnclaveId,
        /// Handle to revoke.
        handle: EnclaveKeyHandle,
        /// Expected secret class (must match both handle and slot).
        expected_class: SecretClass,
    },
}

/// Typed `VTL1` -> `VTL0` response frames returned by [`VbsEnclaveRuntime`].
///
/// No variant carries raw key material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnclaveResponse<const MAX_DATA: usize = DEFAULT_MAX_ENCLAVE_PAYLOAD> {
    /// Opaque handle issued by [`EnclaveRpc::ProvisionKey`].
    Provisioned {
        /// Issued enclave key handle.
        handle: EnclaveKeyHandle,
    },
    /// Opaque child handle issued by [`EnclaveRpc::Unwrap`].
    UnwrappedHandle {
        /// Issued child enclave key handle.
        handle: EnclaveKeyHandle,
    },
    /// 16-byte authentication tag / signature produced by [`EnclaveRpc::Sign`].
    Signed {
        /// Computed authentication tag.
        tag: [u8; ENCLAVE_TAG_LEN],
    },
    /// Ciphertext followed by its 16-byte authentication tag produced by [`EnclaveRpc::Seal`].
    Sealed {
        /// Sealed ciphertext and tag.
        ciphertext_and_tag: BoundedBytes<MAX_DATA>,
    },
    /// Revocation acknowledgment confirming key scrub and generation bump.
    Revoked {
        /// Owning enclave identity.
        enclave_id: EnclaveId,
        /// Revoked slot index.
        slot: usize,
        /// New generation invalidating the revoked handle.
        new_generation: u64,
    },
}

impl<const MAX_DATA: usize> EnclaveResponse<MAX_DATA> {
    /// Encodes this response into `out`, returning the number of bytes written.
    pub fn encode_wire(&self, out: &mut [u8]) -> Result<usize, EnclaveError> {
        match self {
            Self::Provisioned { handle } | Self::UnwrappedHandle { handle } => {
                if out.len() < ENCLAVE_HANDLE_WIRE_LEN {
                    return Err(EnclaveError::PayloadTooLarge);
                }
                out[..ENCLAVE_HANDLE_WIRE_LEN].copy_from_slice(&handle.to_bytes());
                Ok(ENCLAVE_HANDLE_WIRE_LEN)
            }
            Self::Signed { tag } => {
                if out.len() < ENCLAVE_TAG_LEN {
                    return Err(EnclaveError::PayloadTooLarge);
                }
                out[..ENCLAVE_TAG_LEN].copy_from_slice(tag);
                Ok(ENCLAVE_TAG_LEN)
            }
            Self::Sealed { ciphertext_and_tag } => {
                let slice = ciphertext_and_tag
                    .as_slice()
                    .map_err(|_| EnclaveError::MalformedFrame)?;
                if out.len() < slice.len() {
                    return Err(EnclaveError::PayloadTooLarge);
                }
                out[..slice.len()].copy_from_slice(slice);
                Ok(slice.len())
            }
            Self::Revoked {
                enclave_id,
                slot,
                new_generation,
            } => {
                if out.len() < ENCLAVE_REVOKED_WIRE_LEN {
                    return Err(EnclaveError::PayloadTooLarge);
                }
                out[0..8].copy_from_slice(&(enclave_id.slot as u64).to_le_bytes());
                out[8..16].copy_from_slice(&enclave_id.generation.to_le_bytes());
                out[16..24].copy_from_slice(&(*slot as u64).to_le_bytes());
                out[24..32].copy_from_slice(&new_generation.to_le_bytes());
                Ok(ENCLAVE_REVOKED_WIRE_LEN)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EnclaveEntry {
    active: bool,
    retired: bool,
    generation: u64,
    measurement: [u8; 32],
}

impl EnclaveEntry {
    const fn empty() -> Self {
        Self {
            active: false,
            retired: false,
            generation: 0,
            measurement: [0u8; 32],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EnclaveKeySlot {
    active: bool,
    retired: bool,
    enclave_slot: usize,
    enclave_generation: u64,
    generation: u64,
    secret_class: SecretClass,
    allowed_ops: KeyOpMask,
    uses: u32,
    max_uses: u32,
    expires_at_tick: u64,
    key: [u8; ENCLAVE_KEY_LEN],
}

impl EnclaveKeySlot {
    const fn empty() -> Self {
        Self {
            active: false,
            retired: false,
            enclave_slot: 0,
            enclave_generation: 0,
            generation: 0,
            secret_class: SecretClass::ZfsWrapKey,
            allowed_ops: KeyOpMask::NONE,
            uses: 0,
            max_uses: 0,
            expires_at_tick: 0,
            key: [0u8; ENCLAVE_KEY_LEN],
        }
    }

    fn scrub_and_advance(&mut self) -> Result<u64, EnclaveError> {
        zeroize_bytes(&mut self.key);
        self.active = false;
        self.enclave_slot = 0;
        self.enclave_generation = 0;
        self.allowed_ops = KeyOpMask::NONE;
        self.uses = 0;
        self.max_uses = 0;
        self.expires_at_tick = 0;
        match self.generation.checked_add(1) {
            Some(next_gen) => {
                self.generation = next_gen;
                Ok(next_gen)
            }
            None => {
                self.retired = true;
                Err(EnclaveError::GenerationOverflow)
            }
        }
    }
}

/// General-purpose `VTL1` enclave & Credential/Key Guard runtime.
#[derive(Debug)]
pub struct VbsEnclaveRuntime<
    const MAX_ENCLAVES: usize = DEFAULT_MAX_ENCLAVES,
    const MAX_SLOTS: usize = DEFAULT_MAX_ENCLAVE_SLOTS,
    const MAX_DATA: usize = DEFAULT_MAX_ENCLAVE_PAYLOAD,
    C: EnclaveCrypto = ModelTestCipher,
> {
    storage_hpa: u64,
    storage_len: u64,
    enclaves: [EnclaveEntry; MAX_ENCLAVES],
    slots: [EnclaveKeySlot; MAX_SLOTS],
    _crypto: PhantomData<C>,
}

impl<const MAX_ENCLAVES: usize, const MAX_SLOTS: usize, const MAX_DATA: usize, C: EnclaveCrypto>
    VbsEnclaveRuntime<MAX_ENCLAVES, MAX_SLOTS, MAX_DATA, C>
{
    /// Constructs a new runtime after verifying that `[storage_hpa, storage_hpa + storage_len)`
    /// is page-aligned, non-empty, large enough for `MAX_SLOTS` keys, strictly owned by
    /// [`PageOwner::Vtl1Private`], and unmapped from `VTL0`'s NPT.
    pub fn new<const M: usize>(
        storage_hpa: u64,
        storage_len: u64,
        mem_map: &VsmMemoryMap<M>,
    ) -> Result<Self, EnclaveError> {
        let min_len = (MAX_SLOTS as u64)
            .checked_mul(ENCLAVE_KEY_LEN as u64)
            .ok_or(EnclaveError::BackingIsolationViolation)?;
        if MAX_ENCLAVES == 0
            || MAX_SLOTS == 0
            || storage_len == 0
            || storage_len < min_len
            || !is_page_aligned(storage_hpa)
            || !is_page_aligned(storage_len)
        {
            return Err(EnclaveError::BackingIsolationViolation);
        }
        storage_hpa
            .checked_add(storage_len)
            .ok_or(EnclaveError::BackingIsolationViolation)?;

        verify_enclave_backing(storage_hpa, storage_len, mem_map)?;

        Ok(Self {
            storage_hpa,
            storage_len,
            enclaves: [EnclaveEntry::empty(); MAX_ENCLAVES],
            slots: [EnclaveKeySlot::empty(); MAX_SLOTS],
            _crypto: PhantomData,
        })
    }

    /// Re-verifies that backing frames remain `Vtl1Private` and unmapped from `VTL0`.
    pub fn verify_backing_isolation<const M: usize>(
        &self,
        mem_map: &VsmMemoryMap<M>,
    ) -> Result<(), EnclaveError> {
        verify_enclave_backing(self.storage_hpa, self.storage_len, mem_map)
    }

    /// Verifies that a `VTL0`-accessible range does not overlap the enclave's private storage.
    pub fn verify_disjoint_from_vtl0<const M: usize>(
        &self,
        vtl0_start: u64,
        vtl0_len: u64,
        mem_map: &VsmMemoryMap<M>,
    ) -> Result<(), EnclaveError> {
        self.verify_backing_isolation(mem_map)?;
        if ranges_overlap(self.storage_hpa, self.storage_len, vtl0_start, vtl0_len)? {
            return Err(EnclaveError::Vtl0Overlap);
        }
        Ok(())
    }

    /// Returns the physical backing address range `(start_hpa, len)` for this runtime.
    #[inline]
    pub const fn backing_range(&self) -> (u64, u64) {
        (self.storage_hpa, self.storage_len)
    }

    /// Returns the number of active enclaves.
    pub fn active_enclaves(&self) -> usize {
        let mut count = 0;
        let mut i = 0;
        while i < MAX_ENCLAVES {
            if self.enclaves[i].active {
                count += 1;
            }
            i += 1;
        }
        count
    }

    /// Returns the number of active key slots across all enclaves.
    pub fn active_slots(&self) -> usize {
        let mut count = 0;
        let mut i = 0;
        while i < MAX_SLOTS {
            if self.slots[i].active {
                count += 1;
            }
            i += 1;
        }
        count
    }

    /// Creates a new isolated `VTL1` enclave instance with the given measurement digest.
    pub fn create_enclave<const M: usize>(
        &mut self,
        measurement: [u8; 32],
        mem_map: &VsmMemoryMap<M>,
    ) -> Result<EnclaveId, EnclaveError> {
        self.verify_backing_isolation(mem_map)?;
        let mut idx = 0;
        while idx < MAX_ENCLAVES {
            if !self.enclaves[idx].active && !self.enclaves[idx].retired {
                let next_gen = match self.enclaves[idx].generation.checked_add(1) {
                    Some(g) => g,
                    None => {
                        self.enclaves[idx].retired = true;
                        idx += 1;
                        continue;
                    }
                };
                self.enclaves[idx].active = true;
                self.enclaves[idx].generation = next_gen;
                self.enclaves[idx].measurement = measurement;
                return Ok(EnclaveId {
                    slot: idx,
                    generation: next_gen,
                });
            }
            idx += 1;
        }
        Err(EnclaveError::CapacityExceeded)
    }

    /// Tears down an enclave, zeroizing all key slots it owns and leaving siblings intact.
    ///
    /// Returns the number of active key slots that were zeroized.
    pub fn teardown_enclave<const M: usize>(
        &mut self,
        enclave_id: EnclaveId,
        mem_map: &VsmMemoryMap<M>,
    ) -> Result<usize, EnclaveError> {
        self.verify_backing_isolation(mem_map)?;
        self.validate_enclave(enclave_id)?;

        let mut zeroized_count = 0;
        let mut i = 0;
        while i < MAX_SLOTS {
            if self.slots[i].active
                && self.slots[i].enclave_slot == enclave_id.slot
                && self.slots[i].enclave_generation == enclave_id.generation
            {
                let _ = self.slots[i].scrub_and_advance();
                zeroized_count += 1;
            }
            i += 1;
        }

        let entry = &mut self.enclaves[enclave_id.slot];
        entry.active = false;
        entry.measurement = [0u8; 32];
        match entry.generation.checked_add(1) {
            Some(next_gen) => entry.generation = next_gen,
            None => entry.retired = true,
        }
        Ok(zeroized_count)
    }

    /// Dispatches a typed [`EnclaveRpc`] over a single-fetch [`BounceChannel`].
    ///
    /// Immediately scrubs the ingress request buffer on every path and writes only typed
    /// non-key wire bytes into the response buffer.
    pub fn dispatch_bounce<const BOUNCE_LEN: usize, const M: usize>(
        &mut self,
        rpc: EnclaveRpc<MAX_DATA>,
        channel: &mut BounceChannel<BOUNCE_LEN>,
        mem_map: &VsmMemoryMap<M>,
    ) -> Result<EnclaveResponse<MAX_DATA>, EnclaveError> {
        if let Err(err) = self.verify_backing_isolation(mem_map) {
            channel.zeroize_request_buf();
            channel.abort();
            return Err(err);
        }
        if channel.state() != VmcallState::RequestCaptured {
            channel.zeroize_request_buf();
            channel.abort();
            return Err(EnclaveError::MalformedFrame);
        }

        let response = match rpc {
            EnclaveRpc::ProvisionKey { params, key_len } => {
                let mut key_copy = [0u8; ENCLAVE_KEY_LEN];
                let copy_ok = {
                    let (_, req_slice) = match channel.enter_vtl1() {
                        Ok(pair) => pair,
                        Err(err) => {
                            channel.zeroize_request_buf();
                            channel.abort();
                            return Err(EnclaveError::Vbs(err));
                        }
                    };
                    if key_len == ENCLAVE_KEY_LEN && req_slice.len() == ENCLAVE_KEY_LEN {
                        key_copy.copy_from_slice(req_slice);
                        true
                    } else {
                        false
                    }
                };
                // Scrub ingress bounce buffer unconditionally before policy checks or handle emission.
                channel.zeroize_request_buf();

                if !copy_ok {
                    zeroize_bytes(&mut key_copy);
                    channel.abort();
                    return Err(EnclaveError::MalformedFrame);
                }

                let res = self.install_key(params, &mut key_copy);
                zeroize_bytes(&mut key_copy);
                match res {
                    Ok(handle) => EnclaveResponse::Provisioned { handle },
                    Err(err) => {
                        channel.abort();
                        return Err(err);
                    }
                }
            }
            other => {
                if let Err(err) = channel.enter_vtl1() {
                    channel.zeroize_request_buf();
                    channel.abort();
                    return Err(EnclaveError::Vbs(err));
                }
                channel.zeroize_request_buf();
                match self.dispatch_non_ingress(other, mem_map) {
                    Ok(resp) => resp,
                    Err(err) => {
                        channel.abort();
                        return Err(err);
                    }
                }
            }
        };

        let mut wire = [0u8; MAX_DATA];
        let wire_len = match response.encode_wire(&mut wire) {
            Ok(n) => n,
            Err(err) => {
                channel.abort();
                return Err(err);
            }
        };
        if let Err(err) = channel.complete_vtl1(VtlId::Vtl1, &wire[..wire_len]) {
            channel.abort();
            return Err(EnclaveError::Vbs(err));
        }
        Ok(response)
    }

    /// Provisions a raw 32-byte key into `VTL1`, scrubbing `raw_key` unconditionally.
    pub fn provision_key<const M: usize>(
        &mut self,
        params: ProvisionParams,
        raw_key: &mut [u8; ENCLAVE_KEY_LEN],
        mem_map: &VsmMemoryMap<M>,
    ) -> Result<EnclaveKeyHandle, EnclaveError> {
        if let Err(err) = self.verify_backing_isolation(mem_map) {
            zeroize_bytes(raw_key);
            return Err(err);
        }
        let res = self.install_key(params, raw_key);
        zeroize_bytes(raw_key);
        res
    }

    /// Computes a 16-byte authentication tag / signature over `message` inside `VTL1`.
    pub fn sign<const M: usize>(
        &mut self,
        enclave_id: EnclaveId,
        handle: EnclaveKeyHandle,
        expected_class: SecretClass,
        now_tick: u64,
        message: BoundedBytes<MAX_DATA>,
        mem_map: &VsmMemoryMap<M>,
    ) -> Result<[u8; ENCLAVE_TAG_LEN], EnclaveError> {
        self.verify_backing_isolation(mem_map)?;
        let msg = message
            .as_slice()
            .map_err(|_| EnclaveError::MalformedFrame)?;
        let slot =
            self.validate_and_consume(enclave_id, handle, expected_class, KeyOp::Sign, now_tick)?;
        let mut tag = [0u8; ENCLAVE_TAG_LEN];
        C::mac(&slot.key, slot.secret_class.as_raw(), msg, &mut tag)?;
        Ok(tag)
    }

    /// Unwraps an encrypted 32-byte child key strictly inside `VTL1` and returns an opaque
    /// child handle whose privileges cannot exceed the parent handle.
    #[allow(clippy::too_many_arguments)]
    pub fn unwrap<const M: usize>(
        &mut self,
        enclave_id: EnclaveId,
        handle: EnclaveKeyHandle,
        expected_class: SecretClass,
        now_tick: u64,
        aad: [u8; 32],
        wrapped_key: WrappedKey,
        child_policy: UnwrapChildPolicy,
        mem_map: &VsmMemoryMap<M>,
    ) -> Result<EnclaveKeyHandle, EnclaveError> {
        self.verify_backing_isolation(mem_map)?;
        if !child_policy.allowed_ops.is_valid() || child_policy.max_uses == 0 {
            return Err(EnclaveError::InvalidPolicy);
        }

        let slot =
            self.validate_and_consume(enclave_id, handle, expected_class, KeyOp::Unwrap, now_tick)?;
        if !child_policy.allowed_ops.is_subset_of(slot.allowed_ops)
            || child_policy.max_uses > slot.max_uses
            || child_policy.expires_at_tick > slot.expires_at_tick
        {
            return Err(EnclaveError::InvalidPolicy);
        }

        let parent_class = slot.secret_class;
        let mut child_key = [0u8; ENCLAVE_KEY_LEN];
        let open_res = C::open(
            &slot.key,
            &wrapped_key.nonce,
            &aad,
            &wrapped_key.ciphertext,
            &wrapped_key.tag,
            &mut child_key,
        );
        if let Err(err) = open_res {
            zeroize_bytes(&mut child_key);
            return Err(EnclaveError::from(err));
        }

        let child_params = ProvisionParams {
            enclave_id,
            secret_class: parent_class,
            allowed_ops: child_policy.allowed_ops,
            max_uses: child_policy.max_uses,
            expires_at_tick: child_policy.expires_at_tick,
        };
        let res = self.install_key(child_params, &mut child_key);
        zeroize_bytes(&mut child_key);
        res
    }

    /// AEAD-seals bounded plaintext bytes inside `VTL1`, returning ciphertext + 16-byte tag.
    #[allow(clippy::too_many_arguments)]
    pub fn seal<const M: usize>(
        &mut self,
        enclave_id: EnclaveId,
        handle: EnclaveKeyHandle,
        expected_class: SecretClass,
        now_tick: u64,
        nonce: [u8; ENCLAVE_NONCE_LEN],
        aad: [u8; 32],
        plaintext: BoundedBytes<MAX_DATA>,
        mem_map: &VsmMemoryMap<M>,
    ) -> Result<BoundedBytes<MAX_DATA>, EnclaveError> {
        self.verify_backing_isolation(mem_map)?;
        let pt = plaintext
            .as_slice()
            .map_err(|_| EnclaveError::MalformedFrame)?;
        let total_len = pt
            .len()
            .checked_add(ENCLAVE_TAG_LEN)
            .ok_or(EnclaveError::PayloadTooLarge)?;
        if total_len > MAX_DATA {
            return Err(EnclaveError::PayloadTooLarge);
        }

        let slot =
            self.validate_and_consume(enclave_id, handle, expected_class, KeyOp::Seal, now_tick)?;
        let mut out = [0u8; MAX_DATA];
        let mut tag = [0u8; ENCLAVE_TAG_LEN];
        C::seal(&slot.key, &nonce, &aad, pt, &mut out[..pt.len()], &mut tag)?;
        out[pt.len()..total_len].copy_from_slice(&tag);
        Ok(BoundedBytes {
            data: out,
            len: total_len,
        })
    }

    /// Revokes an active key handle, zeroizing its key bytes and advancing slot generation.
    pub fn revoke<const M: usize>(
        &mut self,
        enclave_id: EnclaveId,
        handle: EnclaveKeyHandle,
        expected_class: SecretClass,
        mem_map: &VsmMemoryMap<M>,
    ) -> Result<u64, EnclaveError> {
        self.verify_backing_isolation(mem_map)?;
        let slot = self.validate_handle_identity(enclave_id, handle, expected_class)?;
        slot.scrub_and_advance()
    }

    /// Returns raw slot key bytes strictly for test and Kani zeroization assertions.
    #[cfg(any(test, kani))]
    pub(crate) fn slot_key_raw(&self, slot: usize) -> Option<&[u8; ENCLAVE_KEY_LEN]> {
        self.slots.get(slot).map(|s| &s.key)
    }

    /// Returns whether a key slot is currently active strictly for test and Kani assertions.
    #[cfg(any(test, kani))]
    pub(crate) fn slot_is_active(&self, slot: usize) -> bool {
        self.slots.get(slot).is_some_and(|s| s.active)
    }

    fn dispatch_non_ingress<const M: usize>(
        &mut self,
        rpc: EnclaveRpc<MAX_DATA>,
        mem_map: &VsmMemoryMap<M>,
    ) -> Result<EnclaveResponse<MAX_DATA>, EnclaveError> {
        match rpc {
            EnclaveRpc::ProvisionKey { .. } => Err(EnclaveError::MalformedFrame),
            EnclaveRpc::Sign {
                enclave_id,
                handle,
                expected_class,
                now_tick,
                message,
            } => {
                let tag = self.sign(
                    enclave_id,
                    handle,
                    expected_class,
                    now_tick,
                    message,
                    mem_map,
                )?;
                Ok(EnclaveResponse::Signed { tag })
            }
            EnclaveRpc::Unwrap {
                enclave_id,
                handle,
                expected_class,
                now_tick,
                aad,
                wrapped_key,
                child_policy,
            } => {
                let child = self.unwrap(
                    enclave_id,
                    handle,
                    expected_class,
                    now_tick,
                    aad,
                    wrapped_key,
                    child_policy,
                    mem_map,
                )?;
                Ok(EnclaveResponse::UnwrappedHandle { handle: child })
            }
            EnclaveRpc::Seal {
                enclave_id,
                handle,
                expected_class,
                now_tick,
                nonce,
                aad,
                plaintext,
            } => {
                let ciphertext_and_tag = self.seal(
                    enclave_id,
                    handle,
                    expected_class,
                    now_tick,
                    nonce,
                    aad,
                    plaintext,
                    mem_map,
                )?;
                Ok(EnclaveResponse::Sealed { ciphertext_and_tag })
            }
            EnclaveRpc::Revoke {
                enclave_id,
                handle,
                expected_class,
            } => {
                let new_generation = self.revoke(enclave_id, handle, expected_class, mem_map)?;
                Ok(EnclaveResponse::Revoked {
                    enclave_id,
                    slot: handle.slot,
                    new_generation,
                })
            }
        }
    }

    fn validate_enclave(&self, enclave_id: EnclaveId) -> Result<(), EnclaveError> {
        if enclave_id.slot >= MAX_ENCLAVES || enclave_id.generation == 0 {
            return Err(EnclaveError::InvalidEnclave);
        }
        let entry = &self.enclaves[enclave_id.slot];
        if entry.retired {
            return Err(EnclaveError::EnclaveTerminated);
        }
        if !entry.active || entry.generation != enclave_id.generation {
            return Err(EnclaveError::EnclaveTerminated);
        }
        Ok(())
    }

    fn install_key(
        &mut self,
        params: ProvisionParams,
        raw_key: &mut [u8; ENCLAVE_KEY_LEN],
    ) -> Result<EnclaveKeyHandle, EnclaveError> {
        if let Err(err) = self.validate_enclave(params.enclave_id) {
            zeroize_bytes(raw_key);
            return Err(err);
        }
        if params.max_uses == 0 || !params.allowed_ops.is_valid() {
            zeroize_bytes(raw_key);
            return Err(EnclaveError::InvalidPolicy);
        }
        let mut idx = 0;
        while idx < MAX_SLOTS {
            if !self.slots[idx].active && !self.slots[idx].retired {
                let next_gen = match self.slots[idx].generation.checked_add(1) {
                    Some(g) => g,
                    None => {
                        self.slots[idx].retired = true;
                        idx += 1;
                        continue;
                    }
                };
                self.slots[idx].active = true;
                self.slots[idx].enclave_slot = params.enclave_id.slot;
                self.slots[idx].enclave_generation = params.enclave_id.generation;
                self.slots[idx].generation = next_gen;
                self.slots[idx].secret_class = params.secret_class;
                self.slots[idx].allowed_ops = params.allowed_ops;
                self.slots[idx].uses = 0;
                self.slots[idx].max_uses = params.max_uses;
                self.slots[idx].expires_at_tick = params.expires_at_tick;
                self.slots[idx].key.copy_from_slice(raw_key);
                zeroize_bytes(raw_key);
                return Ok(EnclaveKeyHandle {
                    enclave_id: params.enclave_id,
                    slot: idx,
                    generation: next_gen,
                    secret_class: params.secret_class,
                    allowed_ops: params.allowed_ops,
                    max_uses: params.max_uses,
                    expires_at_tick: params.expires_at_tick,
                });
            }
            idx += 1;
        }
        zeroize_bytes(raw_key);
        Err(EnclaveError::CapacityExceeded)
    }

    fn validate_handle_identity(
        &mut self,
        enclave_id: EnclaveId,
        handle: EnclaveKeyHandle,
        expected_class: SecretClass,
    ) -> Result<&mut EnclaveKeySlot, EnclaveError> {
        self.validate_enclave(enclave_id)?;
        if handle.enclave_id != enclave_id {
            return Err(EnclaveError::CrossEnclaveHandle);
        }
        if handle.slot >= MAX_SLOTS || handle.generation == 0 {
            return Err(EnclaveError::InvalidHandle);
        }
        let slot = &mut self.slots[handle.slot];
        if !slot.active || slot.retired {
            return Err(EnclaveError::InvalidHandle);
        }
        if slot.generation != handle.generation {
            return Err(EnclaveError::StaleGeneration);
        }
        if slot.enclave_slot != enclave_id.slot || slot.enclave_generation != enclave_id.generation
        {
            return Err(EnclaveError::CrossEnclaveHandle);
        }
        if slot.secret_class != handle.secret_class || slot.secret_class != expected_class {
            return Err(EnclaveError::SecretClassMismatch);
        }
        if slot.allowed_ops != handle.allowed_ops
            || slot.max_uses != handle.max_uses
            || slot.expires_at_tick != handle.expires_at_tick
        {
            return Err(EnclaveError::HandleMetadataMismatch);
        }
        Ok(slot)
    }

    fn validate_and_consume(
        &mut self,
        enclave_id: EnclaveId,
        handle: EnclaveKeyHandle,
        expected_class: SecretClass,
        op: KeyOp,
        now_tick: u64,
    ) -> Result<&mut EnclaveKeySlot, EnclaveError> {
        let slot = self.validate_handle_identity(enclave_id, handle, expected_class)?;
        if !slot.allowed_ops.permits(op) {
            return Err(EnclaveError::OperationNotPermitted);
        }
        if now_tick > slot.expires_at_tick {
            return Err(EnclaveError::HandleExpired);
        }
        if slot.uses >= slot.max_uses {
            return Err(EnclaveError::UsesExhausted);
        }
        slot.uses = slot
            .uses
            .checked_add(1)
            .ok_or(EnclaveError::UsesExhausted)?;
        Ok(slot)
    }
}

fn verify_enclave_backing<const M: usize>(
    storage_hpa: u64,
    storage_len: u64,
    mem_map: &VsmMemoryMap<M>,
) -> Result<(), EnclaveError> {
    if storage_len == 0 || !is_page_aligned(storage_hpa) || !is_page_aligned(storage_len) {
        return Err(EnclaveError::BackingIsolationViolation);
    }
    if !mem_map.vtl0_isolation_invariant_holds() {
        return Err(EnclaveError::BackingIsolationViolation);
    }
    let end = storage_hpa
        .checked_add(storage_len)
        .ok_or(EnclaveError::BackingIsolationViolation)?;
    // A `VsmMemoryMap<M>` tracks at most `M` distinct 4 KiB frames, so any larger
    // range cannot be wholly owned by `PageOwner::Vtl1Private`. Bounding the loop by
    // `M` preserves exact semantics while giving model checkers a static bound.
    let page_count = storage_len / PAGE_SIZE;
    if page_count > M as u64 {
        return Err(EnclaveError::BackingIsolationViolation);
    }
    let mut addr = storage_hpa;
    let mut checked = 0usize;
    while checked < M && addr < end {
        if mem_map.frame_owner(addr) != Some(PageOwner::Vtl1Private) {
            return Err(EnclaveError::BackingIsolationViolation);
        }
        addr = addr
            .checked_add(PAGE_SIZE)
            .ok_or(EnclaveError::BackingIsolationViolation)?;
        checked += 1;
    }
    if addr != end {
        return Err(EnclaveError::BackingIsolationViolation);
    }
    if mem_map.range_overlaps_private(storage_hpa, storage_len)? != (storage_len > 0) {
        return Err(EnclaveError::BackingIsolationViolation);
    }
    Ok(())
}

#[inline]
fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vmcall::{DEFAULT_BOUNCE_ALIGN, PhysRange, VmcallId, VmcallRequestHeader};
    use crate::zfs_vault::wrap_data_key;

    fn contains_window(haystack: &[u8], needle: &[u8], win: usize) -> bool {
        if needle.len() < win || haystack.len() < win {
            return false;
        }
        needle
            .windows(win)
            .any(|sub| haystack.windows(win).any(|w| w == sub))
    }

    fn setup_mem() -> (VsmMemoryMap<8>, u64, u64, u64, u64) {
        let mut map = VsmMemoryMap::<8>::new();
        let enclave_hpa = 0x7000_0000;
        let bounce_hpa = 0x7000_1000;
        let req_gpa = 0x7000_2000;
        let resp_gpa = 0x7000_3000;
        map.register_frame(enclave_hpa, PageOwner::Vtl1Private)
            .unwrap();
        map.register_frame(bounce_hpa, PageOwner::BounceShared)
            .unwrap();
        map.register_frame(req_gpa, PageOwner::Vtl0Ram).unwrap();
        map.register_frame(resp_gpa, PageOwner::Vtl0Ram).unwrap();
        (map, enclave_hpa, bounce_hpa, req_gpa, resp_gpa)
    }

    fn make_channel(map: &VsmMemoryMap<8>, bounce_hpa: u64) -> BounceChannel<128> {
        BounceChannel::<128>::new(
            128,
            DEFAULT_BOUNCE_ALIGN,
            PhysRange::new(bounce_hpa, 128).unwrap(),
            map,
        )
        .unwrap()
    }

    #[test]
    fn enforces_vtl1_backing_and_vtl0_disjointness() {
        let (mut map, enclave_hpa, bounce_hpa, req_gpa, _resp_gpa) = setup_mem();
        let l0_hpa = 0x7000_4000;
        map.register_frame(l0_hpa, PageOwner::L0Private).unwrap();

        assert_eq!(
            VbsEnclaveRuntime::<4, 4, 128>::new(req_gpa, PAGE_SIZE, &map).unwrap_err(),
            EnclaveError::BackingIsolationViolation
        );
        assert_eq!(
            VbsEnclaveRuntime::<4, 4, 128>::new(l0_hpa, PAGE_SIZE, &map).unwrap_err(),
            EnclaveError::BackingIsolationViolation
        );
        assert_eq!(
            VbsEnclaveRuntime::<4, 4, 128>::new(bounce_hpa, PAGE_SIZE, &map).unwrap_err(),
            EnclaveError::BackingIsolationViolation
        );
        assert_eq!(
            VbsEnclaveRuntime::<4, 4, 128>::new(enclave_hpa + 16, PAGE_SIZE, &map).unwrap_err(),
            EnclaveError::BackingIsolationViolation
        );

        let mut rt: VbsEnclaveRuntime<4, 4, 128> =
            VbsEnclaveRuntime::new(enclave_hpa, PAGE_SIZE, &map).unwrap();
        assert_eq!(
            rt.verify_disjoint_from_vtl0(req_gpa, PAGE_SIZE, &map),
            Ok(())
        );
        assert_eq!(
            rt.verify_disjoint_from_vtl0(enclave_hpa, 64, &map),
            Err(EnclaveError::Vtl0Overlap)
        );

        let enc = rt.create_enclave([0x11; 32], &map).unwrap();
        let mut secret = [0x42; ENCLAVE_KEY_LEN];
        let _h = rt
            .provision_key(
                ProvisionParams {
                    enclave_id: enc,
                    secret_class: SecretClass::Tpm2HmacKey,
                    allowed_ops: KeyOpMask::SIGN_ONLY,
                    max_uses: 2,
                    expires_at_tick: 100,
                },
                &mut secret,
                &map,
            )
            .unwrap();
        assert!(secret.iter().all(|&b| b == 0));

        // Reclaiming backing frame immediately fails closed.
        map.begin_reclaim(enclave_hpa).unwrap();
        assert_eq!(
            rt.create_enclave([0x22; 32], &map),
            Err(EnclaveError::BackingIsolationViolation)
        );
    }

    #[test]
    fn simulated_vtl0_ram_canary_scan_finds_zero_key_bytes() {
        let (map, enclave_hpa, bounce_hpa, req_gpa, resp_gpa) = setup_mem();
        let mut rt: VbsEnclaveRuntime<4, 8, 128> =
            VbsEnclaveRuntime::new(enclave_hpa, PAGE_SIZE, &map).unwrap();
        let mut ch = make_channel(&map, bounce_hpa);
        let enc = rt.create_enclave([0xAA; 32], &map).unwrap();

        let master_secret: [u8; ENCLAVE_KEY_LEN] = [
            0xDE, 0xAD, 0xBE, 0xEF, 0x13, 0x37, 0xCA, 0xFE, 0xBA, 0xBE, 0x01, 0x23, 0x45, 0x67,
            0x89, 0xAB, 0xCD, 0xEF, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0,
            0xB0, 0xC0, 0xD0, 0xE0,
        ];
        let child_secret: [u8; ENCLAVE_KEY_LEN] = [
            0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10, 0x19, 0x28, 0x37, 0x46, 0x55, 0x64,
            0x73, 0x82, 0x91, 0x0A, 0x1B, 0x2C, 0x3D, 0x4E, 0x5F, 0x6A, 0x7B, 0x8C, 0x9D, 0xAE,
            0xBF, 0xC1, 0xD2, 0xE3,
        ];

        // Simulated VTL0 RAM collector holding every response returned to VTL0.
        let mut vtl0_ram = [0u8; 1024];
        let mut cursor = 0usize;

        // 1. Provision master key via bounce channel; verify request buffer scrubbed.
        let hdr = VmcallRequestHeader {
            id: VmcallId::ZfsVaultRpc,
            req_gpa,
            req_len: ENCLAVE_KEY_LEN,
            resp_gpa,
            resp_cap: 128,
        };
        ch.begin_vmcall(VtlId::Vtl0, hdr, &master_secret, &map)
            .unwrap();
        let resp = rt
            .dispatch_bounce(
                EnclaveRpc::ProvisionKey {
                    params: ProvisionParams {
                        enclave_id: enc,
                        secret_class: SecretClass::ZfsWrapKey,
                        allowed_ops: KeyOpMask::ALL,
                        max_uses: 8,
                        expires_at_tick: 500,
                    },
                    key_len: ENCLAVE_KEY_LEN,
                },
                &mut ch,
                &map,
            )
            .unwrap();
        assert!(ch.request_buf_raw().iter().all(|&b| b == 0));
        let master_handle = match resp {
            EnclaveResponse::Provisioned { handle } => handle,
            _ => panic!("expected Provisioned"),
        };
        let n = ch
            .copy_out_response(VtlId::Vtl0, &mut vtl0_ram[cursor..])
            .unwrap();
        cursor += n;

        // 2. Sign with master handle.
        let hdr_empty = VmcallRequestHeader {
            id: VmcallId::ZfsVaultRpc,
            req_gpa,
            req_len: 0,
            resp_gpa,
            resp_cap: 128,
        };
        ch.begin_vmcall(VtlId::Vtl0, hdr_empty, &[], &map).unwrap();
        let _sig = rt
            .dispatch_bounce(
                EnclaveRpc::Sign {
                    enclave_id: enc,
                    handle: master_handle,
                    expected_class: SecretClass::ZfsWrapKey,
                    now_tick: 10,
                    message: BoundedBytes::from_slice(b"auth-challenge-nonce").unwrap(),
                },
                &mut ch,
                &map,
            )
            .unwrap();
        cursor += ch
            .copy_out_response(VtlId::Vtl0, &mut vtl0_ram[cursor..])
            .unwrap();

        // 3. Unwrap child key inside VTL1 and collect only opaque child handle.
        let aad = [0x5A; 32];
        let wrapped = wrap_data_key::<ModelTestCipher>(
            &master_secret,
            [0x12; ENCLAVE_NONCE_LEN],
            &aad,
            &child_secret,
        )
        .unwrap();
        ch.begin_vmcall(VtlId::Vtl0, hdr_empty, &[], &map).unwrap();
        let unwrap_resp = rt
            .dispatch_bounce(
                EnclaveRpc::Unwrap {
                    enclave_id: enc,
                    handle: master_handle,
                    expected_class: SecretClass::ZfsWrapKey,
                    now_tick: 11,
                    aad,
                    wrapped_key: wrapped,
                    child_policy: UnwrapChildPolicy {
                        allowed_ops: KeyOpMask::SEAL_ONLY,
                        max_uses: 4,
                        expires_at_tick: 250,
                    },
                },
                &mut ch,
                &map,
            )
            .unwrap();
        let child_handle = match unwrap_resp {
            EnclaveResponse::UnwrappedHandle { handle } => handle,
            _ => panic!("expected UnwrappedHandle"),
        };
        cursor += ch
            .copy_out_response(VtlId::Vtl0, &mut vtl0_ram[cursor..])
            .unwrap();

        // 4. Seal plaintext using child handle.
        ch.begin_vmcall(VtlId::Vtl0, hdr_empty, &[], &map).unwrap();
        let _sealed = rt
            .dispatch_bounce(
                EnclaveRpc::Seal {
                    enclave_id: enc,
                    handle: child_handle,
                    expected_class: SecretClass::ZfsWrapKey,
                    now_tick: 12,
                    nonce: [0x33; ENCLAVE_NONCE_LEN],
                    aad,
                    plaintext: BoundedBytes::from_slice(b"secret-session-blob").unwrap(),
                },
                &mut ch,
                &map,
            )
            .unwrap();
        cursor += ch
            .copy_out_response(VtlId::Vtl0, &mut vtl0_ram[cursor..])
            .unwrap();

        // 5. Revoke both handles and confirm slot key bytes are zeroized.
        for h in [child_handle, master_handle] {
            ch.begin_vmcall(VtlId::Vtl0, hdr_empty, &[], &map).unwrap();
            let _ = rt
                .dispatch_bounce(
                    EnclaveRpc::Revoke {
                        enclave_id: enc,
                        handle: h,
                        expected_class: SecretClass::ZfsWrapKey,
                    },
                    &mut ch,
                    &map,
                )
                .unwrap();
            cursor += ch
                .copy_out_response(VtlId::Vtl0, &mut vtl0_ram[cursor..])
                .unwrap();
            assert!(!rt.slot_is_active(h.slot));
            assert!(rt.slot_key_raw(h.slot).unwrap().iter().all(|&b| b == 0));
        }

        // Canary scan: no 8-byte window from either secret appears anywhere in VTL0-visible RAM
        // or bounce channel buffers.
        let visible = &vtl0_ram[..cursor];
        assert!(!contains_window(visible, &master_secret, 8));
        assert!(!contains_window(visible, &child_secret, 8));
        assert!(!contains_window(ch.request_buf_raw(), &master_secret, 8));
        assert!(!contains_window(ch.request_buf_raw(), &child_secret, 8));
        assert!(!contains_window(ch.response_buf_raw(), &master_secret, 8));
        assert!(!contains_window(ch.response_buf_raw(), &child_secret, 8));
    }

    #[test]
    fn enforces_cross_enclave_class_op_expiry_and_teardown_isolation() {
        let (map, enclave_hpa, _bounce_hpa, _req_gpa, _resp_gpa) = setup_mem();
        let mut rt: VbsEnclaveRuntime<4, 8, 128> =
            VbsEnclaveRuntime::new(enclave_hpa, PAGE_SIZE, &map).unwrap();

        let enc_a = rt.create_enclave([0x01; 32], &map).unwrap();
        let enc_b = rt.create_enclave([0x02; 32], &map).unwrap();

        let mut k_ssh = [0x71; ENCLAVE_KEY_LEN];
        let h_ssh = rt
            .provision_key(
                ProvisionParams {
                    enclave_id: enc_a,
                    secret_class: SecretClass::SshFido2Token,
                    allowed_ops: KeyOpMask::SIGN_ONLY,
                    max_uses: 2,
                    expires_at_tick: 50,
                },
                &mut k_ssh,
                &map,
            )
            .unwrap();

        let mut k_swap = [0x82; ENCLAVE_KEY_LEN];
        let h_swap = rt
            .provision_key(
                ProvisionParams {
                    enclave_id: enc_b,
                    secret_class: SecretClass::SwapEphemeralKey,
                    allowed_ops: KeyOpMask::SEAL_ONLY,
                    max_uses: 4,
                    expires_at_tick: 100,
                },
                &mut k_swap,
                &map,
            )
            .unwrap();

        let msg = BoundedBytes::<128>::from_slice(b"ssh-auth").unwrap();

        // Cross-enclave handle rejected.
        assert_eq!(
            rt.sign(enc_b, h_ssh, SecretClass::SshFido2Token, 1, msg, &map),
            Err(EnclaveError::CrossEnclaveHandle)
        );
        // Wrong secret class rejected.
        assert_eq!(
            rt.sign(enc_a, h_ssh, SecretClass::Tpm2HmacKey, 1, msg, &map),
            Err(EnclaveError::SecretClassMismatch)
        );
        // Wrong operation rejected.
        assert_eq!(
            rt.seal(
                enc_a,
                h_ssh,
                SecretClass::SshFido2Token,
                1,
                [0; ENCLAVE_NONCE_LEN],
                [0; 32],
                msg,
                &map,
            ),
            Err(EnclaveError::OperationNotPermitted)
        );
        // Forged metadata rejected.
        let mut forged = h_ssh;
        forged.max_uses = 999;
        assert_eq!(
            rt.sign(enc_a, forged, SecretClass::SshFido2Token, 1, msg, &map),
            Err(EnclaveError::HandleMetadataMismatch)
        );
        // Expired rejected.
        assert_eq!(
            rt.sign(enc_a, h_ssh, SecretClass::SshFido2Token, 51, msg, &map),
            Err(EnclaveError::HandleExpired)
        );

        // Two valid signs exhaust max_uses.
        assert!(
            rt.sign(enc_a, h_ssh, SecretClass::SshFido2Token, 10, msg, &map)
                .is_ok()
        );
        assert!(
            rt.sign(enc_a, h_ssh, SecretClass::SshFido2Token, 10, msg, &map)
                .is_ok()
        );
        assert_eq!(
            rt.sign(enc_a, h_ssh, SecretClass::SshFido2Token, 10, msg, &map),
            Err(EnclaveError::UsesExhausted)
        );

        // Teardown enclave A zeroizes A's key and leaves enclave B intact.
        assert_eq!(rt.teardown_enclave(enc_a, &map), Ok(1));
        assert!(rt.slot_key_raw(h_ssh.slot).unwrap().iter().all(|&b| b == 0));
        assert_eq!(
            rt.revoke(enc_a, h_ssh, SecretClass::SshFido2Token, &map),
            Err(EnclaveError::EnclaveTerminated)
        );
        assert!(
            rt.seal(
                enc_b,
                h_swap,
                SecretClass::SwapEphemeralKey,
                10,
                [1; ENCLAVE_NONCE_LEN],
                [2; 32],
                msg,
                &map,
            )
            .is_ok()
        );
    }

    #[test]
    fn unwrap_blocks_child_privilege_escalation() {
        let (map, enclave_hpa, _bounce_hpa, _req_gpa, _resp_gpa) = setup_mem();
        let mut rt: VbsEnclaveRuntime<2, 4, 128> =
            VbsEnclaveRuntime::new(enclave_hpa, PAGE_SIZE, &map).unwrap();
        let enc = rt.create_enclave([0x33; 32], &map).unwrap();

        let mut master = [0x99; ENCLAVE_KEY_LEN];
        let parent = rt
            .provision_key(
                ProvisionParams {
                    enclave_id: enc,
                    secret_class: SecretClass::ZfsWrapKey,
                    allowed_ops: KeyOpMask::UNWRAP_AND_SEAL,
                    max_uses: 5,
                    expires_at_tick: 50,
                },
                &mut master,
                &map,
            )
            .unwrap();
        let wrapped = wrap_data_key::<ModelTestCipher>(
            &[0x99; ENCLAVE_KEY_LEN],
            [0x01; ENCLAVE_NONCE_LEN],
            &[0x02; 32],
            &[0xAB; ENCLAVE_KEY_LEN],
        )
        .unwrap();

        // Attempting to add Sign, raise max_uses, or extend expiry fails closed.
        for bad_policy in [
            UnwrapChildPolicy {
                allowed_ops: KeyOpMask::ALL,
                max_uses: 2,
                expires_at_tick: 25,
            },
            UnwrapChildPolicy {
                allowed_ops: KeyOpMask::SEAL_ONLY,
                max_uses: 6,
                expires_at_tick: 25,
            },
            UnwrapChildPolicy {
                allowed_ops: KeyOpMask::SEAL_ONLY,
                max_uses: 2,
                expires_at_tick: 51,
            },
        ] {
            assert_eq!(
                rt.unwrap(
                    enc,
                    parent,
                    SecretClass::ZfsWrapKey,
                    5,
                    [0x02; 32],
                    wrapped,
                    bad_policy,
                    &map,
                ),
                Err(EnclaveError::InvalidPolicy)
            );
        }
    }

    #[test]
    fn deterministic_malformed_handle_fuzz_rejects_safely() {
        let (map, enclave_hpa, _bounce_hpa, _req_gpa, _resp_gpa) = setup_mem();
        let mut rt: VbsEnclaveRuntime<4, 8, 128> =
            VbsEnclaveRuntime::new(enclave_hpa, PAGE_SIZE, &map).unwrap();
        let enc = rt.create_enclave([0xCC; 32], &map).unwrap();
        let mut secret = [0x5C; ENCLAVE_KEY_LEN];
        let valid = rt
            .provision_key(
                ProvisionParams {
                    enclave_id: enc,
                    secret_class: SecretClass::Tpm2HmacKey,
                    allowed_ops: KeyOpMask::SIGN_ONLY,
                    max_uses: 10,
                    expires_at_tick: 1000,
                },
                &mut secret,
                &map,
            )
            .unwrap();
        let valid_wire = valid.to_bytes();
        assert_eq!(EnclaveKeyHandle::from_bytes(&valid_wire), Ok(valid));

        let msg = BoundedBytes::<128>::from_slice(b"fuzz").unwrap();
        let mut rng = 0x1234_5678_9ABC_DEF0u64;
        let iters = if cfg!(miri) { 64 } else { 2048 };
        for _ in 0..iters {
            rng = mix64(rng.wrapping_add(0x9e37_79b9_7f4a_7c15));
            let mut wire = valid_wire;
            let idx = (rng as usize) % ENCLAVE_HANDLE_WIRE_LEN;
            let mask = ((rng >> 16) as u8) | 1;
            wire[idx] ^= mask;

            if let Ok(mutated) = EnclaveKeyHandle::from_bytes(&wire) {
                assert_ne!(mutated, valid);
                assert!(
                    rt.sign(enc, mutated, SecretClass::Tpm2HmacKey, 1, msg, &map)
                        .is_err()
                );
            }
            // Truncated wire frames are always rejected.
            let trunc_len = (rng as usize) % ENCLAVE_HANDLE_WIRE_LEN;
            assert_eq!(
                EnclaveKeyHandle::from_bytes(&wire[..trunc_len]),
                Err(EnclaveError::MalformedFrame)
            );
        }
    }
}
