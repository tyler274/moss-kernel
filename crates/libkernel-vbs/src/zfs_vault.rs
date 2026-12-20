//! `VTL1` Moss-ZFS key vault and handle-only unwrap RPC (`M8.6c.1`).
//!
//! Raw 32-byte master and unwrapped data keys live exclusively in fixed `VTL1`-private
//! slots whose backing physical frames are verified to be owned by
//! [`PageOwner::Vtl1Private`] and unmapped from [`VsmMemoryMap::vtl0_npt`].
//!
//! All `VTL0` -> `VTL1` RPCs return only opaque [`KeyHandle`] values, authenticated
//! ciphertext+tag blocks, verified plaintext blocks, or revocation acknowledgments —
//! never raw key material.
//!
//! # Cipher backend note
//!
//! [`VaultCipher`] decouples vault policy enforcement from the AEAD primitive.
//! [`ModelTestCipher`] is a deterministic, **non-cryptographic** keyed AEAD primitive
//! provided strictly for host/model testing with zero external dependencies. Production
//! hardware/software `AES-256-GCM` integration is wired through [`VaultCipher`] in the
//! kernel L0 follow-up.

#![forbid(unsafe_code)]

use core::fmt;
use core::marker::PhantomData;

use crate::backend::{VbsError, VtlId};
use crate::npt::{PAGE_SIZE, PageOwner, VsmMemoryMap, is_page_aligned};
use crate::vmcall::{BounceChannel, VmcallState, zeroize_bytes};

/// Length in bytes of a raw Moss-ZFS master or data key.
pub const VAULT_KEY_LEN: usize = 32;

/// Length in bytes of an AEAD nonce (96-bit).
pub const VAULT_NONCE_LEN: usize = 12;

/// Length in bytes of an AEAD authentication tag (128-bit).
pub const VAULT_TAG_LEN: usize = 16;

/// Default maximum number of concurrent key slots inside [`Vtl1ZfsKeyVault`].
pub const DEFAULT_MAX_VAULT_SLOTS: usize = 16;

/// Default maximum block payload length accepted by `EncryptBlock` / `DecryptBlock`.
pub const DEFAULT_MAX_BLOCK_LEN: usize = 128;

/// Serialized wire length of [`KeyHandle`] (`8 + 8 + 32 + 32 + 4 + 8`).
pub const KEY_HANDLE_WIRE_LEN: usize = 92;

/// Serialized wire length of a `RevokeHandle` acknowledgment (`8 + 8`).
pub const REVOKED_WIRE_LEN: usize = 16;

/// Explicit errors returned by [`Vtl1ZfsKeyVault`] policy checks and RPC dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultError {
    /// Vault backing frames are missing, unaligned, not `Vtl1Private`, or mapped into `VTL0`.
    BackingIsolationViolation,
    /// Handle slot index is out of bounds, inactive, or retired.
    InvalidHandle,
    /// Handle generation does not match the authoritative slot generation (revoked or stale).
    StaleGeneration,
    /// Caller or handle `dataset_hash` does not match the key slot's owning dataset.
    DatasetMismatch,
    /// Current measured PCR policy digest does not match the slot's bound policy.
    PcrMismatch,
    /// Handle lifetime has expired (`now_tick > expires_at_tick`).
    HandleExpired,
    /// Handle usage counter reached `max_uses`.
    UsesExhausted,
    /// Handle metadata field does not match the authoritative `VTL1` slot record.
    HandleMetadataMismatch,
    /// `max_uses` was zero where a positive budget is required.
    InvalidPolicy,
    /// No free non-retired key slot remains.
    CapacityExceeded,
    /// Slot generation reached `u64::MAX` and cannot be safely incremented.
    GenerationOverflow,
    /// Bounce request/response length or framing is malformed or oversized.
    MalformedBounce,
    /// Block payload or response exceeds the configured buffer limit.
    PayloadTooLarge,
    /// AEAD authentication tag verification failed.
    AuthFailed,
    /// Underlying `VMCALL` / `VsmMemoryMap` policy error.
    Vbs(VbsError),
}

impl From<VbsError> for VaultError {
    fn from(err: VbsError) -> Self {
        Self::Vbs(err)
    }
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BackingIsolationViolation => {
                f.write_str("vault backing frames are not isolated in VTL1")
            }
            Self::InvalidHandle => f.write_str("invalid or inactive key handle"),
            Self::StaleGeneration => f.write_str("revoked or stale key handle generation"),
            Self::DatasetMismatch => f.write_str("cross-dataset key handle replay rejected"),
            Self::PcrMismatch => f.write_str("PCR policy digest mismatch"),
            Self::HandleExpired => f.write_str("key handle lifetime expired"),
            Self::UsesExhausted => f.write_str("key handle max_uses exhausted"),
            Self::HandleMetadataMismatch => f.write_str("key handle metadata mismatch"),
            Self::InvalidPolicy => f.write_str("invalid key handle policy"),
            Self::CapacityExceeded => f.write_str("key vault slot capacity exceeded"),
            Self::GenerationOverflow => f.write_str("key slot generation exhausted"),
            Self::MalformedBounce => f.write_str("malformed or invalid bounce buffer length"),
            Self::PayloadTooLarge => f.write_str("vault payload exceeds configured bound"),
            Self::AuthFailed => f.write_str("AEAD authentication failed"),
            Self::Vbs(err) => write!(f, "VBS error: {err}"),
        }
    }
}

/// PCR measurement binding for a Moss-ZFS key slot.
///
/// Always binds the `Sprout` TPM2 PCR policy digest, and optionally binds
/// `AMD SKINIT` DRTM PCRs 17–19.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcrBinding {
    /// `Sprout` TPM2 PCR policy digest.
    pub sprout_tpm2_digest: [u8; 32],
    /// Optional `AMD SKINIT` PCR 17–19 digest.
    pub skinit_pcr17_19_digest: Option<[u8; 32]>,
}

impl PcrBinding {
    /// Computes a deterministic domain-separated 32-byte digest binding both
    /// `sprout_tpm2_digest` and the presence/value of `skinit_pcr17_19_digest`.
    pub fn policy_digest(&self) -> [u8; 32] {
        let mut state0 = 0x5350_5254_5043_5231u64; // "SPRTPCR1"
        let mut state1 = 0x534b_494e_4954_3139u64; // "SKINIT19"
        let mut state2 = 0x9e37_79b9_7f4a_7c15u64;
        let mut state3 = match self.skinit_pcr17_19_digest {
            None => 0x00u64,
            Some(_) => 0xa5a5_5a5a_f0f0_0f0fu64,
        };

        absorb_bytes_32(
            &mut state0,
            &mut state1,
            &mut state2,
            &mut state3,
            &self.sprout_tpm2_digest,
        );
        if let Some(skinit) = &self.skinit_pcr17_19_digest {
            state3 = mix64(state3 ^ 0x1718_1917_1819_0001);
            absorb_bytes_32(&mut state0, &mut state1, &mut state2, &mut state3, skinit);
        } else {
            state3 = mix64(state3 ^ 0x0000_0000_cafe_babe);
        }

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&mix64(state0 ^ state3).to_le_bytes());
        out[8..16].copy_from_slice(&mix64(state1 ^ state0).to_le_bytes());
        out[16..24].copy_from_slice(&mix64(state2 ^ state1).to_le_bytes());
        out[24..32].copy_from_slice(&mix64(state3 ^ state2).to_le_bytes());
        out
    }
}

/// Opaque capability handle referencing a key slot held strictly inside `VTL1`.
///
/// Contains metadata for policy binding only; raw key bytes are never stored here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyHandle {
    /// Index into the `VTL1` key slot table.
    pub slot: usize,
    /// Monotonically increasing slot generation (0 is never issued).
    pub generation: u64,
    /// Digest identifying the owning Moss-ZFS dataset.
    pub dataset_hash: [u8; 32],
    /// Policy digest derived from [`PcrBinding::policy_digest`].
    pub pcr_policy_digest: [u8; 32],
    /// Maximum operations permitted under this handle.
    pub max_uses: u32,
    /// Inclusive expiration tick (`now_tick > expires_at_tick` is rejected).
    pub expires_at_tick: u64,
}

impl KeyHandle {
    /// Encodes the opaque handle into its fixed 92-byte little-endian wire format.
    pub fn to_bytes(&self) -> [u8; KEY_HANDLE_WIRE_LEN] {
        let mut out = [0u8; KEY_HANDLE_WIRE_LEN];
        out[0..8].copy_from_slice(&(self.slot as u64).to_le_bytes());
        out[8..16].copy_from_slice(&self.generation.to_le_bytes());
        out[16..48].copy_from_slice(&self.dataset_hash);
        out[48..80].copy_from_slice(&self.pcr_policy_digest);
        out[80..84].copy_from_slice(&self.max_uses.to_le_bytes());
        out[84..92].copy_from_slice(&self.expires_at_tick.to_le_bytes());
        out
    }

    /// Decodes a [`KeyHandle`] from its exact 92-byte little-endian wire format.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() != KEY_HANDLE_WIRE_LEN {
            return Err(VaultError::MalformedBounce);
        }
        let mut u64_buf = [0u8; 8];
        let mut u32_buf = [0u8; 4];
        let mut dataset_hash = [0u8; 32];
        let mut pcr_policy_digest = [0u8; 32];

        u64_buf.copy_from_slice(&bytes[0..8]);
        let slot_u64 = u64::from_le_bytes(u64_buf);
        let slot = usize::try_from(slot_u64).map_err(|_| VaultError::InvalidHandle)?;

        u64_buf.copy_from_slice(&bytes[8..16]);
        let generation = u64::from_le_bytes(u64_buf);

        dataset_hash.copy_from_slice(&bytes[16..48]);
        pcr_policy_digest.copy_from_slice(&bytes[48..80]);

        u32_buf.copy_from_slice(&bytes[80..84]);
        let max_uses = u32::from_le_bytes(u32_buf);

        u64_buf.copy_from_slice(&bytes[84..92]);
        let expires_at_tick = u64::from_le_bytes(u64_buf);

        Ok(Self {
            slot,
            generation,
            dataset_hash,
            pcr_policy_digest,
            max_uses,
            expires_at_tick,
        })
    }
}

/// Policy parameters supplied when sealing a new key into `VTL1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealParams {
    /// Digest identifying the owning Moss-ZFS dataset.
    pub dataset_hash: [u8; 32],
    /// Required `Sprout` TPM2 and optional `AMD SKINIT` PCR policy binding.
    pub pcr_binding: PcrBinding,
    /// Maximum number of operations permitted under the issued handle.
    pub max_uses: u32,
    /// Inclusive expiration tick (`now_tick > expires_at_tick` is rejected).
    pub expires_at_tick: u64,
}

/// Caller authorization context checked against the authoritative `VTL1` key slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaultCallContext {
    /// Caller-asserted Moss-ZFS dataset digest.
    pub dataset_hash: [u8; 32],
    /// Current measured PCR state.
    pub current_pcr: PcrBinding,
    /// Current monotonic tick.
    pub now_tick: u64,
}

/// Authenticated wrapped 32-byte data key sent by `VTL0` to `UnwrapDataKey`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WrappedKey {
    /// 96-bit AEAD nonce used when wrapping the data key.
    pub nonce: [u8; VAULT_NONCE_LEN],
    /// Encrypted 32-byte data key payload.
    pub ciphertext: [u8; VAULT_KEY_LEN],
    /// 128-bit AEAD authentication tag.
    pub tag: [u8; VAULT_TAG_LEN],
}

/// Bounded fixed-capacity byte buffer used in `#![no_std]` vault RPC payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoundedBytes<const N: usize = DEFAULT_MAX_BLOCK_LEN> {
    /// Backing storage (`data[..len]` is active).
    pub data: [u8; N],
    /// Active payload length in bytes (must be `<= N`).
    pub len: usize,
}

impl<const N: usize> BoundedBytes<N> {
    /// Creates an empty zero-filled buffer.
    pub const fn empty() -> Self {
        Self {
            data: [0u8; N],
            len: 0,
        }
    }

    /// Copies `src` into a bounded buffer, rejecting oversized slices fail-closed.
    pub fn from_slice(src: &[u8]) -> Result<Self, VaultError> {
        if src.len() > N {
            return Err(VaultError::PayloadTooLarge);
        }
        let mut data = [0u8; N];
        data[..src.len()].copy_from_slice(src);
        Ok(Self {
            data,
            len: src.len(),
        })
    }

    /// Returns the validated active slice, rejecting malformed `len > N`.
    pub fn as_slice(&self) -> Result<&[u8], VaultError> {
        if self.len > N {
            return Err(VaultError::MalformedBounce);
        }
        Ok(&self.data[..self.len])
    }
}

impl<const N: usize> Default for BoundedBytes<N> {
    fn default() -> Self {
        Self::empty()
    }
}

/// Authenticated cipher interface used by [`Vtl1ZfsKeyVault`].
///
/// Production deployments must plug in a validated `AES-256-GCM` implementation.
pub trait VaultCipher {
    /// Encrypts `plaintext` with `key`, `nonce`, and `aad`, writing ciphertext to
    /// `out_ct[..plaintext.len()]` and the 16-byte authentication tag to `out_tag`.
    fn seal(
        key: &[u8; VAULT_KEY_LEN],
        nonce: &[u8; VAULT_NONCE_LEN],
        aad: &[u8; 32],
        plaintext: &[u8],
        out_ct: &mut [u8],
        out_tag: &mut [u8; VAULT_TAG_LEN],
    ) -> Result<(), VaultError>;

    /// Verifies `tag` and decrypts `ciphertext` with `key`, `nonce`, and `aad`.
    ///
    /// On authentication failure, returns [`VaultError::AuthFailed`] without leaving
    /// unauthenticated plaintext in `out_pt`.
    fn open(
        key: &[u8; VAULT_KEY_LEN],
        nonce: &[u8; VAULT_NONCE_LEN],
        aad: &[u8; 32],
        ciphertext: &[u8],
        tag: &[u8; VAULT_TAG_LEN],
        out_pt: &mut [u8],
    ) -> Result<(), VaultError>;
}

/// Deterministic **non-cryptographic** keyed AEAD primitive for host/model testing only.
///
/// Do NOT use in production. Hardware/software `AES-256-GCM` is wired via [`VaultCipher`]
/// in the kernel L0 follow-up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModelTestCipher;

impl ModelTestCipher {
    fn derive_base_state(
        key: &[u8; VAULT_KEY_LEN],
        nonce: &[u8; VAULT_NONCE_LEN],
        aad: &[u8; 32],
        domain: u64,
    ) -> (u64, u64, u64, u64) {
        let mut s0 = 0x243f_6a88_85a3_08d3u64 ^ domain;
        let mut s1 = 0x1319_8a2e_0370_7344u64;
        let mut s2 = 0xa409_3822_299f_31d0u64;
        let mut s3 = 0x082e_fa98_ec4e_6c89u64;

        absorb_bytes_32(&mut s0, &mut s1, &mut s2, &mut s3, key);
        let mut nonce_padded = [0u8; 32];
        nonce_padded[..VAULT_NONCE_LEN].copy_from_slice(nonce);
        nonce_padded[VAULT_NONCE_LEN] = 0x9c;
        absorb_bytes_32(&mut s0, &mut s1, &mut s2, &mut s3, &nonce_padded);
        absorb_bytes_32(&mut s0, &mut s1, &mut s2, &mut s3, aad);
        (s0, s1, s2, s3)
    }

    fn keystream_byte(state: (u64, u64, u64, u64), index: usize) -> u8 {
        let idx = index as u64;
        let word =
            mix64(state.0 ^ mix64(state.1.wrapping_add(idx)) ^ state.2.rotate_left(17) ^ state.3);
        (word >> ((index & 7) * 8)) as u8
    }

    fn compute_tag(
        key: &[u8; VAULT_KEY_LEN],
        nonce: &[u8; VAULT_NONCE_LEN],
        aad: &[u8; 32],
        ciphertext: &[u8],
    ) -> [u8; VAULT_TAG_LEN] {
        let (mut s0, mut s1, mut s2, mut s3) =
            Self::derive_base_state(key, nonce, aad, 0x5441_475f_444f_4d31); // "TAG_DOM1"
        s0 = mix64(s0 ^ (ciphertext.len() as u64));
        for (i, &b) in ciphertext.iter().enumerate() {
            let v = (b as u64) ^ ((i as u64) << 8);
            match i & 3 {
                0 => s0 = mix64(s0 ^ v),
                1 => s1 = mix64(s1 ^ v),
                2 => s2 = mix64(s2 ^ v),
                _ => s3 = mix64(s3 ^ v),
            }
        }
        let mut tag = [0u8; VAULT_TAG_LEN];
        tag[0..8].copy_from_slice(&mix64(s0 ^ s2).to_le_bytes());
        tag[8..16].copy_from_slice(&mix64(s1 ^ s3).to_le_bytes());
        tag
    }
}

impl VaultCipher for ModelTestCipher {
    fn seal(
        key: &[u8; VAULT_KEY_LEN],
        nonce: &[u8; VAULT_NONCE_LEN],
        aad: &[u8; 32],
        plaintext: &[u8],
        out_ct: &mut [u8],
        out_tag: &mut [u8; VAULT_TAG_LEN],
    ) -> Result<(), VaultError> {
        if out_ct.len() < plaintext.len() {
            return Err(VaultError::PayloadTooLarge);
        }
        let state = Self::derive_base_state(key, nonce, aad, 0x454e_435f_444f_4d31); // "ENC_DOM1"
        for (i, &pt) in plaintext.iter().enumerate() {
            out_ct[i] = pt ^ Self::keystream_byte(state, i);
        }
        *out_tag = Self::compute_tag(key, nonce, aad, &out_ct[..plaintext.len()]);
        Ok(())
    }

    fn open(
        key: &[u8; VAULT_KEY_LEN],
        nonce: &[u8; VAULT_NONCE_LEN],
        aad: &[u8; 32],
        ciphertext: &[u8],
        tag: &[u8; VAULT_TAG_LEN],
        out_pt: &mut [u8],
    ) -> Result<(), VaultError> {
        if out_pt.len() < ciphertext.len() {
            return Err(VaultError::PayloadTooLarge);
        }
        let expected = Self::compute_tag(key, nonce, aad, ciphertext);
        let mut diff = 0u8;
        for (a, b) in expected.iter().zip(tag.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            zeroize_bytes(&mut out_pt[..ciphertext.len()]);
            return Err(VaultError::AuthFailed);
        }
        let state = Self::derive_base_state(key, nonce, aad, 0x454e_435f_444f_4d31);
        for (i, &ct) in ciphertext.iter().enumerate() {
            out_pt[i] = ct ^ Self::keystream_byte(state, i);
        }
        Ok(())
    }
}

/// Wraps a 32-byte data key under `master_key` and `dataset_hash` using cipher `C`.
pub fn wrap_data_key<C: VaultCipher>(
    master_key: &[u8; VAULT_KEY_LEN],
    nonce: [u8; VAULT_NONCE_LEN],
    dataset_hash: &[u8; 32],
    data_key: &[u8; VAULT_KEY_LEN],
) -> Result<WrappedKey, VaultError> {
    let mut ciphertext = [0u8; VAULT_KEY_LEN];
    let mut tag = [0u8; VAULT_TAG_LEN];
    C::seal(
        master_key,
        &nonce,
        dataset_hash,
        data_key,
        &mut ciphertext,
        &mut tag,
    )?;
    Ok(WrappedKey {
        nonce,
        ciphertext,
        tag,
    })
}

/// Bounded `VTL0` -> `VTL1` RPC commands for the Moss-ZFS key vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultRpc<const MAX_BLOCK: usize = DEFAULT_MAX_BLOCK_LEN> {
    /// Registers a raw 32-byte master key from a dedicated single-fetch ingress request.
    ///
    /// Immediately zeroizes the bounce request buffer before returning only the opaque
    /// [`KeyHandle`].
    SealAndRegister {
        /// Digest identifying the owning Moss-ZFS dataset.
        dataset_hash: [u8; 32],
        /// Required `Sprout` TPM2 and optional `AMD SKINIT` PCR binding.
        pcr_binding: PcrBinding,
        /// Maximum number of operations permitted under the issued handle.
        max_uses: u32,
        /// Inclusive expiration tick (`now_tick > expires_at_tick` is rejected).
        expires_at_tick: u64,
        /// Declared raw key length in bytes (must equal [`VAULT_KEY_LEN`]).
        key_len: usize,
    },
    /// Unwraps a wrapped data key strictly inside `VTL1` and returns an opaque child
    /// [`KeyHandle`]. Raw unwrapped key bytes are never returned to `VTL0`.
    UnwrapDataKey {
        /// Parent master/KEK handle.
        handle: KeyHandle,
        /// Caller-asserted dataset digest (must match handle and slot).
        dataset_hash: [u8; 32],
        /// Current measured PCR state.
        current_pcr: PcrBinding,
        /// Current monotonic tick.
        now_tick: u64,
        /// Authenticated wrapped 32-byte data key.
        wrapped_key: WrappedKey,
    },
    /// Encrypts a bounded plaintext block inside `VTL1`, returning ciphertext + tag only.
    EncryptBlock {
        /// Active key handle.
        handle: KeyHandle,
        /// Caller-asserted dataset digest.
        dataset_hash: [u8; 32],
        /// Current measured PCR state.
        current_pcr: PcrBinding,
        /// Current monotonic tick.
        now_tick: u64,
        /// 96-bit AEAD nonce.
        nonce: [u8; VAULT_NONCE_LEN],
        /// Plaintext payload (`len + VAULT_TAG_LEN <= MAX_BLOCK`).
        plaintext: BoundedBytes<MAX_BLOCK>,
    },
    /// Decrypts and authenticates a bounded ciphertext + 16-byte tag block inside `VTL1`.
    DecryptBlock {
        /// Active key handle.
        handle: KeyHandle,
        /// Caller-asserted dataset digest.
        dataset_hash: [u8; 32],
        /// Current measured PCR state.
        current_pcr: PcrBinding,
        /// Current monotonic tick.
        now_tick: u64,
        /// 96-bit AEAD nonce.
        nonce: [u8; VAULT_NONCE_LEN],
        /// Ciphertext followed by its 16-byte authentication tag.
        ciphertext_and_tag: BoundedBytes<MAX_BLOCK>,
    },
    /// Revokes a handle by advancing its slot generation and zeroizing the private key buffer.
    RevokeHandle {
        /// Handle to revoke.
        handle: KeyHandle,
        /// Caller-asserted dataset digest.
        dataset_hash: [u8; 32],
    },
}

/// Response returned from `VTL1` to `VTL0`.
///
/// No variant carries raw key material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultResponse<const MAX_BLOCK: usize = DEFAULT_MAX_BLOCK_LEN> {
    /// Opaque handle issued by [`VaultRpc::SealAndRegister`].
    Registered {
        /// Sealed key handle.
        handle: KeyHandle,
    },
    /// Opaque child handle issued by [`VaultRpc::UnwrapDataKey`].
    UnwrappedHandle {
        /// Unwrapped child data-key handle.
        handle: KeyHandle,
    },
    /// Authenticated ciphertext followed by its 16-byte tag.
    Encrypted {
        /// Ciphertext bytes plus 16-byte tag.
        ciphertext_and_tag: BoundedBytes<MAX_BLOCK>,
    },
    /// Authenticated plaintext bytes.
    Decrypted {
        /// Verified plaintext bytes.
        plaintext: BoundedBytes<MAX_BLOCK>,
    },
    /// Revocation acknowledgment confirming generation bump and key scrub.
    Revoked {
        /// Slot index revoked.
        slot: usize,
        /// New incremented generation invalidating previous handles.
        new_generation: u64,
    },
}

impl<const MAX_BLOCK: usize> VaultResponse<MAX_BLOCK> {
    /// Encodes the response into `out`, returning the written wire length.
    pub fn encode_wire(&self, out: &mut [u8]) -> Result<usize, VaultError> {
        match self {
            Self::Registered { handle } | Self::UnwrappedHandle { handle } => {
                if out.len() < KEY_HANDLE_WIRE_LEN {
                    return Err(VaultError::PayloadTooLarge);
                }
                let bytes = handle.to_bytes();
                out[..KEY_HANDLE_WIRE_LEN].copy_from_slice(&bytes);
                Ok(KEY_HANDLE_WIRE_LEN)
            }
            Self::Encrypted { ciphertext_and_tag } => {
                let slice = ciphertext_and_tag.as_slice()?;
                if out.len() < slice.len() {
                    return Err(VaultError::PayloadTooLarge);
                }
                out[..slice.len()].copy_from_slice(slice);
                Ok(slice.len())
            }
            Self::Decrypted { plaintext } => {
                let slice = plaintext.as_slice()?;
                if out.len() < slice.len() {
                    return Err(VaultError::PayloadTooLarge);
                }
                out[..slice.len()].copy_from_slice(slice);
                Ok(slice.len())
            }
            Self::Revoked {
                slot,
                new_generation,
            } => {
                if out.len() < REVOKED_WIRE_LEN {
                    return Err(VaultError::PayloadTooLarge);
                }
                out[0..8].copy_from_slice(&(*slot as u64).to_le_bytes());
                out[8..16].copy_from_slice(&new_generation.to_le_bytes());
                Ok(REVOKED_WIRE_LEN)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct KeySlot {
    active: bool,
    retired: bool,
    generation: u64,
    dataset_hash: [u8; 32],
    pcr_policy_digest: [u8; 32],
    uses: u32,
    max_uses: u32,
    expires_at_tick: u64,
    key: [u8; VAULT_KEY_LEN],
}

impl KeySlot {
    const fn empty() -> Self {
        Self {
            active: false,
            retired: false,
            generation: 0,
            dataset_hash: [0u8; 32],
            pcr_policy_digest: [0u8; 32],
            uses: 0,
            max_uses: 0,
            expires_at_tick: 0,
            key: [0u8; VAULT_KEY_LEN],
        }
    }

    fn scrub_and_advance(&mut self) -> Result<u64, VaultError> {
        zeroize_bytes(&mut self.key);
        self.active = false;
        self.dataset_hash = [0u8; 32];
        self.pcr_policy_digest = [0u8; 32];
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
                Err(VaultError::GenerationOverflow)
            }
        }
    }
}

/// `VTL1`-private Moss-ZFS key vault backed by verified [`PageOwner::Vtl1Private`] frames.
#[derive(Debug)]
pub struct Vtl1ZfsKeyVault<
    const MAX_SLOTS: usize = DEFAULT_MAX_VAULT_SLOTS,
    const MAX_BLOCK: usize = DEFAULT_MAX_BLOCK_LEN,
    C: VaultCipher = ModelTestCipher,
> {
    storage_hpa: u64,
    storage_len: u64,
    slots: [KeySlot; MAX_SLOTS],
    _cipher: PhantomData<C>,
}

impl<const MAX_SLOTS: usize, const MAX_BLOCK: usize, C: VaultCipher>
    Vtl1ZfsKeyVault<MAX_SLOTS, MAX_BLOCK, C>
{
    /// Constructs a new key vault after verifying that `[storage_hpa, storage_hpa + storage_len)`
    /// is page-aligned, non-empty, large enough for `MAX_SLOTS` keys, strictly owned by
    /// [`PageOwner::Vtl1Private`], and completely unmapped from `VTL0`'s NPT.
    pub fn new<const M: usize>(
        storage_hpa: u64,
        storage_len: u64,
        mem_map: &VsmMemoryMap<M>,
    ) -> Result<Self, VaultError> {
        let min_len = (MAX_SLOTS as u64)
            .checked_mul(VAULT_KEY_LEN as u64)
            .ok_or(VaultError::BackingIsolationViolation)?;
        if MAX_SLOTS == 0
            || storage_len == 0
            || storage_len < min_len
            || !is_page_aligned(storage_hpa)
            || !is_page_aligned(storage_len)
        {
            return Err(VaultError::BackingIsolationViolation);
        }
        storage_hpa
            .checked_add(storage_len)
            .ok_or(VaultError::BackingIsolationViolation)?;

        verify_vtl1_private_unmapped(storage_hpa, storage_len, mem_map)?;

        Ok(Self {
            storage_hpa,
            storage_len,
            slots: [KeySlot::empty(); MAX_SLOTS],
            _cipher: PhantomData,
        })
    }

    /// Re-verifies that the vault's backing frames remain `Vtl1Private` and unmapped from `VTL0`.
    pub fn verify_backing_isolation<const M: usize>(
        &self,
        mem_map: &VsmMemoryMap<M>,
    ) -> Result<(), VaultError> {
        verify_vtl1_private_unmapped(self.storage_hpa, self.storage_len, mem_map)
    }

    /// Returns the physical backing address range registered for this vault.
    #[inline]
    pub const fn backing_range(&self) -> (u64, u64) {
        (self.storage_hpa, self.storage_len)
    }

    /// Returns the number of currently active key slots.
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

    /// Dispatches a `VTL0` -> `VTL1` RPC over a single-fetch [`BounceChannel`].
    ///
    /// For [`VaultRpc::SealAndRegister`], the channel's request buffer is immediately
    /// zeroized after ingesting the 32-byte key (and on every error path) **before**
    /// returning only the opaque [`KeyHandle`].
    pub fn dispatch_bounce<const BOUNCE_LEN: usize, const M: usize>(
        &mut self,
        rpc: VaultRpc<MAX_BLOCK>,
        channel: &mut BounceChannel<BOUNCE_LEN>,
        mem_map: &VsmMemoryMap<M>,
    ) -> Result<VaultResponse<MAX_BLOCK>, VaultError> {
        if let Err(err) = self.verify_backing_isolation(mem_map) {
            channel.zeroize_request_buf();
            channel.abort();
            return Err(err);
        }
        if channel.state() != VmcallState::RequestCaptured {
            channel.zeroize_request_buf();
            channel.abort();
            return Err(VaultError::MalformedBounce);
        }

        let response = match rpc {
            VaultRpc::SealAndRegister {
                dataset_hash,
                pcr_binding,
                max_uses,
                expires_at_tick,
                key_len,
            } => {
                let mut key_copy = [0u8; VAULT_KEY_LEN];
                let copy_ok = {
                    let (_, req_slice) = match channel.enter_vtl1() {
                        Ok(pair) => pair,
                        Err(err) => {
                            channel.zeroize_request_buf();
                            channel.abort();
                            return Err(VaultError::Vbs(err));
                        }
                    };
                    if key_len == VAULT_KEY_LEN && req_slice.len() == VAULT_KEY_LEN {
                        key_copy.copy_from_slice(req_slice);
                        true
                    } else {
                        false
                    }
                };
                // Immediately scrub the BounceChannel ingress request buffer before
                // allocating, checking policy, or constructing any response handle.
                channel.zeroize_request_buf();

                if !copy_ok {
                    zeroize_bytes(&mut key_copy);
                    channel.abort();
                    return Err(VaultError::MalformedBounce);
                }

                let res = self.install_key(
                    dataset_hash,
                    pcr_binding.policy_digest(),
                    max_uses,
                    expires_at_tick,
                    &mut key_copy,
                );
                zeroize_bytes(&mut key_copy);
                match res {
                    Ok(handle) => VaultResponse::Registered { handle },
                    Err(err) => {
                        channel.abort();
                        return Err(err);
                    }
                }
            }
            other => {
                // Non-ingress RPCs carry parameters in `other`; still transition through
                // `enter_vtl1` and immediately scrub the bounce request buffer.
                if let Err(err) = channel.enter_vtl1() {
                    channel.zeroize_request_buf();
                    channel.abort();
                    return Err(VaultError::Vbs(err));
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

        let complete_res = match &response {
            VaultResponse::Registered { handle } | VaultResponse::UnwrappedHandle { handle } => {
                let wire = handle.to_bytes();
                channel.complete_vtl1(VtlId::Vtl1, &wire)
            }
            VaultResponse::Revoked {
                slot,
                new_generation,
            } => {
                let mut wire = [0u8; REVOKED_WIRE_LEN];
                wire[0..8].copy_from_slice(&(*slot as u64).to_le_bytes());
                wire[8..16].copy_from_slice(&new_generation.to_le_bytes());
                channel.complete_vtl1(VtlId::Vtl1, &wire)
            }
            VaultResponse::Encrypted { ciphertext_and_tag } => {
                let slice = match ciphertext_and_tag.as_slice() {
                    Ok(s) => s,
                    Err(err) => {
                        channel.abort();
                        return Err(err);
                    }
                };
                channel.complete_vtl1(VtlId::Vtl1, slice)
            }
            VaultResponse::Decrypted { plaintext } => {
                let slice = match plaintext.as_slice() {
                    Ok(s) => s,
                    Err(err) => {
                        channel.abort();
                        return Err(err);
                    }
                };
                channel.complete_vtl1(VtlId::Vtl1, slice)
            }
        };
        if let Err(err) = complete_res {
            channel.abort();
            return Err(VaultError::Vbs(err));
        }
        Ok(response)
    }

    /// Registers a raw 32-byte key from `ingress_key_buf`, always zeroizing
    /// `ingress_key_buf` immediately before returning only the opaque [`KeyHandle`].
    pub fn seal_and_register<const M: usize>(
        &mut self,
        params: SealParams,
        key_len: usize,
        ingress_key_buf: &mut [u8],
        mem_map: &VsmMemoryMap<M>,
    ) -> Result<KeyHandle, VaultError> {
        let mut key_copy = [0u8; VAULT_KEY_LEN];
        let len_ok = key_len == VAULT_KEY_LEN && ingress_key_buf.len() == VAULT_KEY_LEN;
        if len_ok {
            key_copy.copy_from_slice(ingress_key_buf);
        }
        // Always scrub ingress immediately on both success and failure paths.
        zeroize_bytes(ingress_key_buf);

        if let Err(err) = self.verify_backing_isolation(mem_map) {
            zeroize_bytes(&mut key_copy);
            return Err(err);
        }
        if !len_ok {
            zeroize_bytes(&mut key_copy);
            return Err(VaultError::MalformedBounce);
        }
        let res = self.install_key(
            params.dataset_hash,
            params.pcr_binding.policy_digest(),
            params.max_uses,
            params.expires_at_tick,
            &mut key_copy,
        );
        zeroize_bytes(&mut key_copy);
        res
    }

    /// Unwraps a wrapped 32-byte data key strictly inside `VTL1` and returns an opaque
    /// child [`KeyHandle`]. Never returns raw unwrapped key bytes.
    pub fn unwrap_data_key<const M: usize>(
        &mut self,
        handle: KeyHandle,
        ctx: VaultCallContext,
        wrapped_key: WrappedKey,
        mem_map: &VsmMemoryMap<M>,
    ) -> Result<KeyHandle, VaultError> {
        self.verify_backing_isolation(mem_map)?;
        let (parent_key, child_dataset, child_pcr, child_max_uses, child_expires) = {
            let slot = self.validate_and_consume_use(
                handle,
                ctx.dataset_hash,
                ctx.current_pcr,
                ctx.now_tick,
            )?;
            (
                slot.key,
                slot.dataset_hash,
                slot.pcr_policy_digest,
                slot.max_uses,
                slot.expires_at_tick,
            )
        };

        let mut unwrapped = [0u8; VAULT_KEY_LEN];
        let mut parent_copy = parent_key;
        let open_res = C::open(
            &parent_copy,
            &wrapped_key.nonce,
            &child_dataset,
            &wrapped_key.ciphertext,
            &wrapped_key.tag,
            &mut unwrapped,
        );
        zeroize_bytes(&mut parent_copy);
        if let Err(err) = open_res {
            zeroize_bytes(&mut unwrapped);
            return Err(err);
        }

        let install_res = self.install_key(
            child_dataset,
            child_pcr,
            child_max_uses,
            child_expires,
            &mut unwrapped,
        );
        zeroize_bytes(&mut unwrapped);
        install_res
    }

    /// Encrypts a bounded plaintext block inside `VTL1`, returning ciphertext + 16-byte tag.
    pub fn encrypt_block<const M: usize>(
        &mut self,
        handle: KeyHandle,
        ctx: VaultCallContext,
        nonce: [u8; VAULT_NONCE_LEN],
        plaintext: BoundedBytes<MAX_BLOCK>,
        mem_map: &VsmMemoryMap<M>,
    ) -> Result<BoundedBytes<MAX_BLOCK>, VaultError> {
        self.verify_backing_isolation(mem_map)?;
        let pt = plaintext.as_slice()?;
        let total_len = pt
            .len()
            .checked_add(VAULT_TAG_LEN)
            .ok_or(VaultError::PayloadTooLarge)?;
        if total_len > MAX_BLOCK {
            return Err(VaultError::PayloadTooLarge);
        }

        let slot =
            self.validate_and_consume_use(handle, ctx.dataset_hash, ctx.current_pcr, ctx.now_tick)?;
        let mut out = [0u8; MAX_BLOCK];
        let mut tag = [0u8; VAULT_TAG_LEN];
        C::seal(
            &slot.key,
            &nonce,
            &slot.dataset_hash,
            pt,
            &mut out[..pt.len()],
            &mut tag,
        )?;
        out[pt.len()..total_len].copy_from_slice(&tag);
        Ok(BoundedBytes {
            data: out,
            len: total_len,
        })
    }

    /// Decrypts and authenticates a bounded ciphertext + 16-byte tag block inside `VTL1`.
    pub fn decrypt_block<const M: usize>(
        &mut self,
        handle: KeyHandle,
        ctx: VaultCallContext,
        nonce: [u8; VAULT_NONCE_LEN],
        ciphertext_and_tag: BoundedBytes<MAX_BLOCK>,
        mem_map: &VsmMemoryMap<M>,
    ) -> Result<BoundedBytes<MAX_BLOCK>, VaultError> {
        self.verify_backing_isolation(mem_map)?;
        let combined = ciphertext_and_tag.as_slice()?;
        if combined.len() < VAULT_TAG_LEN {
            return Err(VaultError::MalformedBounce);
        }
        let ct_len = combined.len() - VAULT_TAG_LEN;
        let ct = &combined[..ct_len];
        let mut tag = [0u8; VAULT_TAG_LEN];
        tag.copy_from_slice(&combined[ct_len..]);

        let slot =
            self.validate_and_consume_use(handle, ctx.dataset_hash, ctx.current_pcr, ctx.now_tick)?;
        let mut out = [0u8; MAX_BLOCK];
        C::open(
            &slot.key,
            &nonce,
            &slot.dataset_hash,
            ct,
            &tag,
            &mut out[..ct_len],
        )?;
        Ok(BoundedBytes {
            data: out,
            len: ct_len,
        })
    }

    /// Revokes an active handle by zeroizing its slot key buffer and advancing generation.
    ///
    /// Expired or exhausted handles may still be revoked so long as dataset, slot,
    /// generation, and handle metadata match.
    pub fn revoke_handle<const M: usize>(
        &mut self,
        handle: KeyHandle,
        dataset_hash: [u8; 32],
        mem_map: &VsmMemoryMap<M>,
    ) -> Result<u64, VaultError> {
        self.verify_backing_isolation(mem_map)?;
        let slot = self.validate_handle_identity(handle, dataset_hash)?;
        slot.scrub_and_advance()
    }

    /// Inspects raw key bytes inside a slot strictly for unit-test / Kani scrub verification.
    #[cfg(any(test, kani))]
    pub(crate) fn slot_key_raw(&self, slot: usize) -> Option<&[u8; VAULT_KEY_LEN]> {
        self.slots.get(slot).map(|s| &s.key)
    }

    /// Inspects active flag inside a slot strictly for unit-test / Kani verification.
    #[cfg(any(test, kani))]
    pub(crate) fn slot_is_active(&self, slot: usize) -> bool {
        self.slots.get(slot).is_some_and(|s| s.active)
    }

    fn dispatch_non_ingress<const M: usize>(
        &mut self,
        rpc: VaultRpc<MAX_BLOCK>,
        mem_map: &VsmMemoryMap<M>,
    ) -> Result<VaultResponse<MAX_BLOCK>, VaultError> {
        match rpc {
            VaultRpc::SealAndRegister { .. } => Err(VaultError::MalformedBounce),
            VaultRpc::UnwrapDataKey {
                handle,
                dataset_hash,
                current_pcr,
                now_tick,
                wrapped_key,
            } => {
                let ctx = VaultCallContext {
                    dataset_hash,
                    current_pcr,
                    now_tick,
                };
                let child = self.unwrap_data_key(handle, ctx, wrapped_key, mem_map)?;
                Ok(VaultResponse::UnwrappedHandle { handle: child })
            }
            VaultRpc::EncryptBlock {
                handle,
                dataset_hash,
                current_pcr,
                now_tick,
                nonce,
                plaintext,
            } => {
                let ctx = VaultCallContext {
                    dataset_hash,
                    current_pcr,
                    now_tick,
                };
                let ciphertext_and_tag =
                    self.encrypt_block(handle, ctx, nonce, plaintext, mem_map)?;
                Ok(VaultResponse::Encrypted { ciphertext_and_tag })
            }
            VaultRpc::DecryptBlock {
                handle,
                dataset_hash,
                current_pcr,
                now_tick,
                nonce,
                ciphertext_and_tag,
            } => {
                let ctx = VaultCallContext {
                    dataset_hash,
                    current_pcr,
                    now_tick,
                };
                let plaintext =
                    self.decrypt_block(handle, ctx, nonce, ciphertext_and_tag, mem_map)?;
                Ok(VaultResponse::Decrypted { plaintext })
            }
            VaultRpc::RevokeHandle {
                handle,
                dataset_hash,
            } => {
                let new_generation = self.revoke_handle(handle, dataset_hash, mem_map)?;
                Ok(VaultResponse::Revoked {
                    slot: handle.slot,
                    new_generation,
                })
            }
        }
    }

    fn install_key(
        &mut self,
        dataset_hash: [u8; 32],
        pcr_policy_digest: [u8; 32],
        max_uses: u32,
        expires_at_tick: u64,
        raw_key: &mut [u8; VAULT_KEY_LEN],
    ) -> Result<KeyHandle, VaultError> {
        if max_uses == 0 {
            zeroize_bytes(raw_key);
            return Err(VaultError::InvalidPolicy);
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
                self.slots[idx].generation = next_gen;
                self.slots[idx].dataset_hash = dataset_hash;
                self.slots[idx].pcr_policy_digest = pcr_policy_digest;
                self.slots[idx].uses = 0;
                self.slots[idx].max_uses = max_uses;
                self.slots[idx].expires_at_tick = expires_at_tick;
                self.slots[idx].key.copy_from_slice(raw_key);
                zeroize_bytes(raw_key);
                return Ok(KeyHandle {
                    slot: idx,
                    generation: next_gen,
                    dataset_hash,
                    pcr_policy_digest,
                    max_uses,
                    expires_at_tick,
                });
            }
            idx += 1;
        }
        zeroize_bytes(raw_key);
        Err(VaultError::CapacityExceeded)
    }

    fn validate_handle_identity(
        &mut self,
        handle: KeyHandle,
        dataset_hash: [u8; 32],
    ) -> Result<&mut KeySlot, VaultError> {
        if handle.slot >= MAX_SLOTS || handle.generation == 0 {
            return Err(VaultError::InvalidHandle);
        }
        let slot = &mut self.slots[handle.slot];
        if !slot.active || slot.retired {
            return Err(VaultError::InvalidHandle);
        }
        if slot.generation != handle.generation {
            return Err(VaultError::StaleGeneration);
        }
        if handle.dataset_hash != dataset_hash || slot.dataset_hash != dataset_hash {
            return Err(VaultError::DatasetMismatch);
        }
        if handle.pcr_policy_digest != slot.pcr_policy_digest
            || handle.max_uses != slot.max_uses
            || handle.expires_at_tick != slot.expires_at_tick
        {
            return Err(VaultError::HandleMetadataMismatch);
        }
        Ok(slot)
    }

    fn validate_and_consume_use(
        &mut self,
        handle: KeyHandle,
        dataset_hash: [u8; 32],
        current_pcr: PcrBinding,
        now_tick: u64,
    ) -> Result<&mut KeySlot, VaultError> {
        let slot = self.validate_handle_identity(handle, dataset_hash)?;
        if current_pcr.policy_digest() != slot.pcr_policy_digest {
            return Err(VaultError::PcrMismatch);
        }
        if now_tick > slot.expires_at_tick {
            return Err(VaultError::HandleExpired);
        }
        if slot.uses >= slot.max_uses {
            return Err(VaultError::UsesExhausted);
        }
        slot.uses = slot.uses.checked_add(1).ok_or(VaultError::UsesExhausted)?;
        Ok(slot)
    }
}

fn verify_vtl1_private_unmapped<const M: usize>(
    storage_hpa: u64,
    storage_len: u64,
    mem_map: &VsmMemoryMap<M>,
) -> Result<(), VaultError> {
    if !mem_map.vtl0_isolation_invariant_holds() {
        return Err(VaultError::BackingIsolationViolation);
    }
    let end = storage_hpa
        .checked_add(storage_len)
        .ok_or(VaultError::BackingIsolationViolation)?;
    let mut addr = storage_hpa;
    while addr < end {
        if mem_map.frame_owner(addr) != Some(PageOwner::Vtl1Private) {
            return Err(VaultError::BackingIsolationViolation);
        }
        addr = addr
            .checked_add(PAGE_SIZE)
            .ok_or(VaultError::BackingIsolationViolation)?;
    }
    // Also confirm no VTL0 mapping overlaps any byte of the backing region.
    if mem_map.range_overlaps_private(storage_hpa, storage_len)? != (storage_len > 0) {
        return Err(VaultError::BackingIsolationViolation);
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

fn absorb_bytes_32(s0: &mut u64, s1: &mut u64, s2: &mut u64, s3: &mut u64, bytes: &[u8; 32]) {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&bytes[0..8]);
    *s0 = mix64(*s0 ^ u64::from_le_bytes(buf));
    buf.copy_from_slice(&bytes[8..16]);
    *s1 = mix64(*s1 ^ u64::from_le_bytes(buf));
    buf.copy_from_slice(&bytes[16..24]);
    *s2 = mix64(*s2 ^ u64::from_le_bytes(buf));
    buf.copy_from_slice(&bytes[24..32]);
    *s3 = mix64(*s3 ^ u64::from_le_bytes(buf));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vmcall::{DEFAULT_BOUNCE_ALIGN, PhysRange, VmcallId, VmcallRequestHeader};

    fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        if needle.is_empty() || needle.len() > haystack.len() {
            return false;
        }
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    fn setup_mem_map() -> (VsmMemoryMap<8>, u64, u64, u64, u64) {
        let mut map = VsmMemoryMap::<8>::new();
        let vault_hpa = 0x6000_0000;
        let bounce_hpa = 0x6000_1000;
        let req_gpa = 0x6000_2000;
        let resp_gpa = 0x6000_3000;
        map.register_frame(vault_hpa, PageOwner::Vtl1Private)
            .unwrap();
        map.register_frame(bounce_hpa, PageOwner::BounceShared)
            .unwrap();
        map.register_frame(req_gpa, PageOwner::Vtl0Ram).unwrap();
        map.register_frame(resp_gpa, PageOwner::Vtl0Ram).unwrap();
        (map, vault_hpa, bounce_hpa, req_gpa, resp_gpa)
    }

    fn test_pcr() -> PcrBinding {
        PcrBinding {
            sprout_tpm2_digest: [0x11; 32],
            skinit_pcr17_19_digest: Some([0x22; 32]),
        }
    }

    fn test_dataset() -> [u8; 32] {
        [0xA5; 32]
    }

    fn make_bounce(map: &VsmMemoryMap<8>, bounce_hpa: u64) -> BounceChannel<160> {
        BounceChannel::<160>::new(
            160,
            DEFAULT_BOUNCE_ALIGN,
            PhysRange::new(bounce_hpa, 160).unwrap(),
            map,
        )
        .unwrap()
    }

    #[test]
    fn full_vtl0_memory_scan_zero_key_leakage() {
        let (map, vault_hpa, bounce_hpa, req_gpa, resp_gpa) = setup_mem_map();
        let mut vault: Vtl1ZfsKeyVault<8, 128, ModelTestCipher> =
            Vtl1ZfsKeyVault::new(vault_hpa, PAGE_SIZE, &map).unwrap();
        let mut ch = make_bounce(&map, bounce_hpa);

        // Simulated VTL0 RAM staging responses and payloads observed by VTL0.
        let mut vtl0_ram = [0u8; 1024];
        let mut vtl0_resp = [0u8; 160];

        // Distinctive 32-byte master and data key canaries.
        let master_canary: [u8; 32] = core::array::from_fn(|i| 0xD0u8.wrapping_add(i as u8));
        let data_canary: [u8; 32] = core::array::from_fn(|i| 0x5Au8 ^ ((i as u8) * 7 + 3));
        let dataset = test_dataset();
        let pcr = test_pcr();

        // 1. SealAndRegister over dedicated single-fetch bounce ingress.
        let mut ingress = master_canary;
        let hdr = VmcallRequestHeader {
            id: VmcallId::ZfsVaultRpc,
            req_gpa,
            req_len: VAULT_KEY_LEN,
            resp_gpa,
            resp_cap: 128,
        };
        ch.begin_vmcall(VtlId::Vtl0, hdr, &ingress, &map).unwrap();
        // Dedicated single-fetch handoff immediately scrubs caller staging buffer.
        zeroize_bytes(&mut ingress);

        let reg_resp = vault
            .dispatch_bounce(
                VaultRpc::SealAndRegister {
                    dataset_hash: dataset,
                    pcr_binding: pcr,
                    max_uses: 8,
                    expires_at_tick: 1000,
                    key_len: VAULT_KEY_LEN,
                },
                &mut ch,
                &map,
            )
            .unwrap();
        let master_handle = match reg_resp {
            VaultResponse::Registered { handle } => handle,
            other => panic!("unexpected response: {other:?}"),
        };

        // Request buffer inside BounceChannel must ALREADY be zeroized before copy_out.
        assert!(ch.request_buf_raw().iter().all(|&b| b == 0));
        assert!(!contains_subslice(ch.request_buf_raw(), &master_canary));
        assert!(!contains_subslice(ch.response_buf_raw(), &master_canary));

        let n = ch.copy_out_response(VtlId::Vtl0, &mut vtl0_resp).unwrap();
        assert_eq!(n, KEY_HANDLE_WIRE_LEN);
        vtl0_ram[0..n].copy_from_slice(&vtl0_resp[..n]);
        assert_eq!(
            KeyHandle::from_bytes(&vtl0_resp[..n]).unwrap(),
            master_handle
        );

        // 2. UnwrapDataKey returns ONLY an opaque child handle, never data_canary.
        let wrapped =
            wrap_data_key::<ModelTestCipher>(&master_canary, [0x01; 12], &dataset, &data_canary)
                .unwrap();
        assert!(!contains_subslice(&wrapped.ciphertext, &data_canary));

        let unwrap_hdr = VmcallRequestHeader {
            id: VmcallId::ZfsVaultRpc,
            req_gpa,
            req_len: 0,
            resp_gpa,
            resp_cap: 128,
        };
        ch.begin_vmcall(VtlId::Vtl0, unwrap_hdr, &[], &map).unwrap();
        let unwrap_resp = vault
            .dispatch_bounce(
                VaultRpc::UnwrapDataKey {
                    handle: master_handle,
                    dataset_hash: dataset,
                    current_pcr: pcr,
                    now_tick: 10,
                    wrapped_key: wrapped,
                },
                &mut ch,
                &map,
            )
            .unwrap();
        let data_handle = match unwrap_resp {
            VaultResponse::UnwrappedHandle { handle } => handle,
            other => panic!("unexpected response: {other:?}"),
        };
        assert_ne!(data_handle.slot, master_handle.slot);
        let n = ch.copy_out_response(VtlId::Vtl0, &mut vtl0_resp).unwrap();
        assert_eq!(n, KEY_HANDLE_WIRE_LEN);
        vtl0_ram[128..128 + n].copy_from_slice(&vtl0_resp[..n]);

        // 3. EncryptBlock returns ciphertext + tag only.
        let plaintext =
            BoundedBytes::<128>::from_slice(b"moss-zfs encrypted block payload").unwrap();
        let nonce = [0x42; VAULT_NONCE_LEN];
        ch.begin_vmcall(VtlId::Vtl0, unwrap_hdr, &[], &map).unwrap();
        let enc_resp = vault
            .dispatch_bounce(
                VaultRpc::EncryptBlock {
                    handle: data_handle,
                    dataset_hash: dataset,
                    current_pcr: pcr,
                    now_tick: 20,
                    nonce,
                    plaintext,
                },
                &mut ch,
                &map,
            )
            .unwrap();
        let ct_and_tag = match enc_resp {
            VaultResponse::Encrypted { ciphertext_and_tag } => ciphertext_and_tag,
            other => panic!("unexpected response: {other:?}"),
        };
        let n = ch.copy_out_response(VtlId::Vtl0, &mut vtl0_resp).unwrap();
        assert_eq!(n, plaintext.len + VAULT_TAG_LEN);
        vtl0_ram[256..256 + n].copy_from_slice(&vtl0_resp[..n]);

        // 4. DecryptBlock verifies tag and returns plaintext only.
        ch.begin_vmcall(VtlId::Vtl0, unwrap_hdr, &[], &map).unwrap();
        let dec_resp = vault
            .dispatch_bounce(
                VaultRpc::DecryptBlock {
                    handle: data_handle,
                    dataset_hash: dataset,
                    current_pcr: pcr,
                    now_tick: 21,
                    nonce,
                    ciphertext_and_tag: ct_and_tag,
                },
                &mut ch,
                &map,
            )
            .unwrap();
        let decrypted = match dec_resp {
            VaultResponse::Decrypted { plaintext } => plaintext,
            other => panic!("unexpected response: {other:?}"),
        };
        assert_eq!(
            decrypted.as_slice().unwrap(),
            b"moss-zfs encrypted block payload"
        );
        let n = ch.copy_out_response(VtlId::Vtl0, &mut vtl0_resp).unwrap();
        vtl0_ram[512..512 + n].copy_from_slice(&vtl0_resp[..n]);

        // 5. RevokeHandle bumps generation and zeroizes VTL1 slot buffers.
        ch.begin_vmcall(VtlId::Vtl0, unwrap_hdr, &[], &map).unwrap();
        let rev_resp = vault
            .dispatch_bounce(
                VaultRpc::RevokeHandle {
                    handle: master_handle,
                    dataset_hash: dataset,
                },
                &mut ch,
                &map,
            )
            .unwrap();
        assert!(matches!(rev_resp, VaultResponse::Revoked { .. }));
        let n = ch.copy_out_response(VtlId::Vtl0, &mut vtl0_resp).unwrap();
        vtl0_ram[768..768 + n].copy_from_slice(&vtl0_resp[..n]);
        assert!(
            vault
                .slot_key_raw(master_handle.slot)
                .unwrap()
                .iter()
                .all(|&b| b == 0)
        );

        vault.revoke_handle(data_handle, dataset, &map).unwrap();
        assert!(
            vault
                .slot_key_raw(data_handle.slot)
                .unwrap()
                .iter()
                .all(|&b| b == 0)
        );

        // Full byte scan across simulated VTL0 RAM, caller response, and BounceChannel buffers.
        assert!(ingress.iter().all(|&b| b == 0));
        for canary in [&master_canary[..], &data_canary[..]] {
            assert!(!contains_subslice(&vtl0_ram, canary));
            assert!(!contains_subslice(&vtl0_resp, canary));
            assert!(!contains_subslice(ch.request_buf_raw(), canary));
            assert!(!contains_subslice(ch.response_buf_raw(), canary));
        }
    }

    #[test]
    fn rejects_cross_dataset_expired_exhausted_revoked_and_pcr_mismatch() {
        let (map, vault_hpa, _bounce_hpa, _req_gpa, _resp_gpa) = setup_mem_map();
        let mut vault: Vtl1ZfsKeyVault<4, 128, ModelTestCipher> =
            Vtl1ZfsKeyVault::new(vault_hpa, PAGE_SIZE, &map).unwrap();

        let dataset = test_dataset();
        let other_dataset = [0x5A; 32];
        let pcr = test_pcr();
        let wrong_tpm = PcrBinding {
            sprout_tpm2_digest: [0x99; 32],
            skinit_pcr17_19_digest: pcr.skinit_pcr17_19_digest,
        };
        let wrong_skinit = PcrBinding {
            sprout_tpm2_digest: pcr.sprout_tpm2_digest,
            skinit_pcr17_19_digest: Some([0x77; 32]),
        };
        let missing_skinit = PcrBinding {
            sprout_tpm2_digest: pcr.sprout_tpm2_digest,
            skinit_pcr17_19_digest: None,
        };

        let mut key_buf = [0x33; VAULT_KEY_LEN];
        let handle = vault
            .seal_and_register(
                SealParams {
                    dataset_hash: dataset,
                    pcr_binding: pcr,
                    max_uses: 2,
                    expires_at_tick: 100,
                },
                VAULT_KEY_LEN,
                &mut key_buf,
                &map,
            )
            .unwrap();
        assert!(key_buf.iter().all(|&b| b == 0));

        let pt = BoundedBytes::<128>::from_slice(b"hello").unwrap();
        let nonce = [0x01; VAULT_NONCE_LEN];
        let ctx_ok = VaultCallContext {
            dataset_hash: dataset,
            current_pcr: pcr,
            now_tick: 10,
        };
        let ctx_boundary = VaultCallContext {
            dataset_hash: dataset,
            current_pcr: pcr,
            now_tick: 100,
        };

        // Cross-dataset replay rejected.
        assert_eq!(
            vault.encrypt_block(
                handle,
                VaultCallContext {
                    dataset_hash: other_dataset,
                    ..ctx_ok
                },
                nonce,
                pt,
                &map
            ),
            Err(VaultError::DatasetMismatch)
        );
        assert_eq!(
            vault.revoke_handle(handle, other_dataset, &map),
            Err(VaultError::DatasetMismatch)
        );

        // PCR mismatches (Sprout TPM2, AMD SKINIT value, and missing SKINIT) rejected.
        assert_eq!(
            vault.encrypt_block(
                handle,
                VaultCallContext {
                    current_pcr: wrong_tpm,
                    ..ctx_ok
                },
                nonce,
                pt,
                &map
            ),
            Err(VaultError::PcrMismatch)
        );
        assert_eq!(
            vault.encrypt_block(
                handle,
                VaultCallContext {
                    current_pcr: wrong_skinit,
                    ..ctx_ok
                },
                nonce,
                pt,
                &map
            ),
            Err(VaultError::PcrMismatch)
        );
        assert_eq!(
            vault.encrypt_block(
                handle,
                VaultCallContext {
                    current_pcr: missing_skinit,
                    ..ctx_ok
                },
                nonce,
                pt,
                &map
            ),
            Err(VaultError::PcrMismatch)
        );

        // Expired handle rejected.
        assert_eq!(
            vault.encrypt_block(
                handle,
                VaultCallContext {
                    now_tick: 101,
                    ..ctx_ok
                },
                nonce,
                pt,
                &map
            ),
            Err(VaultError::HandleExpired)
        );

        // Tampered handle metadata rejected.
        let mut forged = handle;
        forged.max_uses = 999;
        assert_eq!(
            vault.encrypt_block(forged, ctx_ok, nonce, pt, &map),
            Err(VaultError::HandleMetadataMismatch)
        );

        // Boundary tick (now_tick == expires_at_tick) succeeds and consumes use 1 of 2.
        let ct = vault
            .encrypt_block(handle, ctx_boundary, nonce, pt, &map)
            .unwrap();
        // Decrypting with tampered tag fails and consumes use 2 of 2.
        let mut bad_ct = ct;
        bad_ct.data[bad_ct.len - 1] ^= 0x01;
        assert_eq!(
            vault.decrypt_block(handle, ctx_boundary, nonce, bad_ct, &map),
            Err(VaultError::AuthFailed)
        );
        // Third use rejected as exhausted.
        assert_eq!(
            vault.encrypt_block(handle, ctx_boundary, nonce, pt, &map),
            Err(VaultError::UsesExhausted)
        );

        // Revoking an exhausted handle still succeeds, bumping generation and zeroizing.
        let new_gen = vault.revoke_handle(handle, dataset, &map).unwrap();
        assert_eq!(new_gen, handle.generation + 1);
        assert!(!vault.slot_is_active(handle.slot));
        assert!(
            vault
                .slot_key_raw(handle.slot)
                .unwrap()
                .iter()
                .all(|&b| b == 0)
        );

        // Re-registering into the same slot yields a higher generation; old handle stays rejected.
        let mut key_buf2 = [0x44; VAULT_KEY_LEN];
        let handle2 = vault
            .seal_and_register(
                SealParams {
                    dataset_hash: dataset,
                    pcr_binding: pcr,
                    max_uses: 4,
                    expires_at_tick: 200,
                },
                VAULT_KEY_LEN,
                &mut key_buf2,
                &map,
            )
            .unwrap();
        assert_eq!(handle2.slot, handle.slot);
        assert!(handle2.generation > handle.generation);
        assert_eq!(
            vault.encrypt_block(
                handle,
                VaultCallContext {
                    now_tick: 50,
                    ..ctx_ok
                },
                nonce,
                pt,
                &map
            ),
            Err(VaultError::StaleGeneration)
        );
        assert_eq!(
            vault.revoke_handle(handle, dataset, &map),
            Err(VaultError::StaleGeneration)
        );
    }

    #[test]
    fn rejects_malformed_bounce_and_backing_isolation_violations() {
        let (mut map, vault_hpa, bounce_hpa, req_gpa, resp_gpa) = setup_mem_map();
        let l0_hpa = 0x6000_4000;
        map.register_frame(l0_hpa, PageOwner::L0Private).unwrap();

        // Backing frame must be Vtl1Private and page-aligned.
        assert_eq!(
            Vtl1ZfsKeyVault::<4, 128>::new(bounce_hpa, PAGE_SIZE, &map).unwrap_err(),
            VaultError::BackingIsolationViolation
        );
        assert_eq!(
            Vtl1ZfsKeyVault::<4, 128>::new(l0_hpa, PAGE_SIZE, &map).unwrap_err(),
            VaultError::BackingIsolationViolation
        );
        assert_eq!(
            Vtl1ZfsKeyVault::<4, 128>::new(vault_hpa + 8, PAGE_SIZE, &map).unwrap_err(),
            VaultError::BackingIsolationViolation
        );

        let mut vault: Vtl1ZfsKeyVault<4, 128, ModelTestCipher> =
            Vtl1ZfsKeyVault::new(vault_hpa, PAGE_SIZE, &map).unwrap();
        let mut ch = make_bounce(&map, bounce_hpa);

        // Wrong bounce length (16 bytes instead of 32) rejected AND scrubbed immediately.
        let short_secret = [0xEE; 16];
        let hdr = VmcallRequestHeader {
            id: VmcallId::ZfsVaultRpc,
            req_gpa,
            req_len: short_secret.len(),
            resp_gpa,
            resp_cap: 128,
        };
        ch.begin_vmcall(VtlId::Vtl0, hdr, &short_secret, &map)
            .unwrap();
        assert_eq!(
            vault.dispatch_bounce(
                VaultRpc::SealAndRegister {
                    dataset_hash: test_dataset(),
                    pcr_binding: test_pcr(),
                    max_uses: 4,
                    expires_at_tick: 100,
                    key_len: VAULT_KEY_LEN,
                },
                &mut ch,
                &map,
            ),
            Err(VaultError::MalformedBounce)
        );
        assert!(ch.request_buf_raw().iter().all(|&b| b == 0));
        assert_eq!(ch.state(), VmcallState::Idle);

        // Oversized plaintext where len + VAULT_TAG_LEN > MAX_BLOCK rejected.
        let mut key_buf = [0x55; VAULT_KEY_LEN];
        let handle = vault
            .seal_and_register(
                SealParams {
                    dataset_hash: test_dataset(),
                    pcr_binding: test_pcr(),
                    max_uses: 4,
                    expires_at_tick: 100,
                },
                VAULT_KEY_LEN,
                &mut key_buf,
                &map,
            )
            .unwrap();
        let ctx = VaultCallContext {
            dataset_hash: test_dataset(),
            current_pcr: test_pcr(),
            now_tick: 1,
        };
        let too_big = BoundedBytes::<128>::from_slice(&[0xAA; 120]).unwrap();
        assert_eq!(
            vault.encrypt_block(handle, ctx, [0; VAULT_NONCE_LEN], too_big, &map),
            Err(VaultError::PayloadTooLarge)
        );
        // Truncated ciphertext shorter than VAULT_TAG_LEN rejected.
        let too_short = BoundedBytes::<128>::from_slice(&[0xBB; 8]).unwrap();
        assert_eq!(
            vault.decrypt_block(handle, ctx, [0; VAULT_NONCE_LEN], too_short, &map),
            Err(VaultError::MalformedBounce)
        );

        // Transitioning backing frame out of Vtl1Private causes immediate fail-closed error.
        map.begin_reclaim(vault_hpa).unwrap();
        assert_eq!(
            vault.encrypt_block(
                handle,
                ctx,
                [0; VAULT_NONCE_LEN],
                BoundedBytes::<128>::empty(),
                &map,
            ),
            Err(VaultError::BackingIsolationViolation)
        );
    }

    #[test]
    fn skinit_none_vs_some_zeros_produce_distinct_digests() {
        let none_binding = PcrBinding {
            sprout_tpm2_digest: [0x11; 32],
            skinit_pcr17_19_digest: None,
        };
        let zero_binding = PcrBinding {
            sprout_tpm2_digest: [0x11; 32],
            skinit_pcr17_19_digest: Some([0x00; 32]),
        };
        assert_ne!(none_binding.policy_digest(), zero_binding.policy_digest());
    }

    #[test]
    fn unwrap_data_key_rejects_invalid_paths_without_allocating_child_slots() {
        let (map, vault_hpa, bounce_hpa, req_gpa, resp_gpa) = setup_mem_map();
        let mut vault: Vtl1ZfsKeyVault<2, 128, ModelTestCipher> =
            Vtl1ZfsKeyVault::new(vault_hpa, PAGE_SIZE, &map).unwrap();
        let mut ch = make_bounce(&map, bounce_hpa);

        let master_key: [u8; VAULT_KEY_LEN] =
            core::array::from_fn(|i| 0xB1u8.wrapping_add(i as u8));
        let data_key: [u8; VAULT_KEY_LEN] =
            core::array::from_fn(|i| 0x2Cu8 ^ (i as u8).wrapping_mul(11));
        let dataset = test_dataset();
        let other_dataset = [0x4D; 32];
        let pcr = test_pcr();
        let other_pcr = PcrBinding {
            sprout_tpm2_digest: [0xFE; 32],
            skinit_pcr17_19_digest: pcr.skinit_pcr17_19_digest,
        };

        let mut ingress = master_key;
        let parent = vault
            .seal_and_register(
                SealParams {
                    dataset_hash: dataset,
                    pcr_binding: pcr,
                    max_uses: 3,
                    expires_at_tick: 50,
                },
                VAULT_KEY_LEN,
                &mut ingress,
                &map,
            )
            .unwrap();
        assert_eq!(vault.active_slots(), 1);

        let valid_wrapped =
            wrap_data_key::<ModelTestCipher>(&master_key, [0x09; 12], &dataset, &data_key).unwrap();
        let ctx_ok = VaultCallContext {
            dataset_hash: dataset,
            current_pcr: pcr,
            now_tick: 10,
        };

        // Cross-dataset unwrap fails without allocating a slot or consuming parent use.
        assert_eq!(
            vault.unwrap_data_key(
                parent,
                VaultCallContext {
                    dataset_hash: other_dataset,
                    ..ctx_ok
                },
                valid_wrapped,
                &map,
            ),
            Err(VaultError::DatasetMismatch)
        );
        assert_eq!(vault.active_slots(), 1);

        // Mismatched PCR fails closed.
        assert_eq!(
            vault.unwrap_data_key(
                parent,
                VaultCallContext {
                    current_pcr: other_pcr,
                    ..ctx_ok
                },
                valid_wrapped,
                &map,
            ),
            Err(VaultError::PcrMismatch)
        );
        assert_eq!(vault.active_slots(), 1);

        // Expired tick fails closed.
        assert_eq!(
            vault.unwrap_data_key(
                parent,
                VaultCallContext {
                    now_tick: 51,
                    ..ctx_ok
                },
                valid_wrapped,
                &map,
            ),
            Err(VaultError::HandleExpired)
        );
        assert_eq!(vault.active_slots(), 1);

        // Tampered tag over bounce channel fails closed, scrubs buffers, and allocates no slot.
        let mut bad_tag = valid_wrapped;
        bad_tag.tag[0] ^= 0x80;
        let hdr = VmcallRequestHeader {
            id: VmcallId::ZfsVaultRpc,
            req_gpa,
            req_len: 0,
            resp_gpa,
            resp_cap: KEY_HANDLE_WIRE_LEN,
        };
        ch.begin_vmcall(VtlId::Vtl0, hdr, &[], &map).unwrap();
        assert_eq!(
            vault.dispatch_bounce(
                VaultRpc::UnwrapDataKey {
                    handle: parent,
                    dataset_hash: dataset,
                    current_pcr: pcr,
                    now_tick: 11,
                    wrapped_key: bad_tag,
                },
                &mut ch,
                &map,
            ),
            Err(VaultError::AuthFailed)
        );
        assert_eq!(ch.state(), VmcallState::Idle);
        assert!(ch.request_buf_raw().iter().all(|&b| b == 0));
        assert!(ch.response_buf_raw().iter().all(|&b| b == 0));
        assert_eq!(vault.active_slots(), 1);

        // Valid unwrap consumes use 2 of 3 and fills slot 2 of 2.
        let child = vault
            .unwrap_data_key(parent, ctx_ok, valid_wrapped, &map)
            .unwrap();
        assert_ne!(child.slot, parent.slot);
        assert_eq!(vault.active_slots(), 2);

        // Full vault rejects another unwrap (use 3 of 3) with CapacityExceeded.
        assert_eq!(
            vault.unwrap_data_key(parent, ctx_ok, valid_wrapped, &map),
            Err(VaultError::CapacityExceeded)
        );
        assert_eq!(vault.active_slots(), 2);

        // Exhausted parent refuses further unwraps even after freeing the child slot.
        vault.revoke_handle(child, dataset, &map).unwrap();
        assert_eq!(vault.active_slots(), 1);
        assert_eq!(
            vault.unwrap_data_key(parent, ctx_ok, valid_wrapped, &map),
            Err(VaultError::UsesExhausted)
        );

        // Revoked parent refuses unwrap.
        vault.revoke_handle(parent, dataset, &map).unwrap();
        assert_eq!(
            vault.unwrap_data_key(parent, ctx_ok, valid_wrapped, &map),
            Err(VaultError::InvalidHandle)
        );
    }

    #[test]
    fn dispatch_bounce_unwrap_data_key_scrubs_and_returns_only_child_handle() {
        let (map, vault_hpa, bounce_hpa, req_gpa, resp_gpa) = setup_mem_map();
        let mut vault: Vtl1ZfsKeyVault<4, 128, ModelTestCipher> =
            Vtl1ZfsKeyVault::new(vault_hpa, PAGE_SIZE, &map).unwrap();
        let mut ch = make_bounce(&map, bounce_hpa);

        let master_canary: [u8; VAULT_KEY_LEN] =
            core::array::from_fn(|i| 0xE2u8.wrapping_sub(i as u8));
        let data_canary: [u8; VAULT_KEY_LEN] =
            core::array::from_fn(|i| 0x33u8 ^ (i as u8).wrapping_mul(13).wrapping_add(5));
        let dataset = test_dataset();
        let pcr = test_pcr();

        let mut ingress = master_canary;
        let parent = vault
            .seal_and_register(
                SealParams {
                    dataset_hash: dataset,
                    pcr_binding: pcr,
                    max_uses: 4,
                    expires_at_tick: 100,
                },
                VAULT_KEY_LEN,
                &mut ingress,
                &map,
            )
            .unwrap();

        let wrapped =
            wrap_data_key::<ModelTestCipher>(&master_canary, [0x77; 12], &dataset, &data_canary)
                .unwrap();

        let hdr = VmcallRequestHeader {
            id: VmcallId::ZfsVaultRpc,
            req_gpa,
            req_len: 0,
            resp_gpa,
            resp_cap: KEY_HANDLE_WIRE_LEN,
        };
        ch.begin_vmcall(VtlId::Vtl0, hdr, &[], &map).unwrap();
        let resp = vault
            .dispatch_bounce(
                VaultRpc::UnwrapDataKey {
                    handle: parent,
                    dataset_hash: dataset,
                    current_pcr: pcr,
                    now_tick: 25,
                    wrapped_key: wrapped,
                },
                &mut ch,
                &map,
            )
            .unwrap();
        let child = match resp {
            VaultResponse::UnwrappedHandle { handle } => handle,
            other => panic!("unexpected response: {other:?}"),
        };

        assert_ne!(child.slot, parent.slot);
        assert_eq!(child.dataset_hash, parent.dataset_hash);
        assert_eq!(child.pcr_policy_digest, parent.pcr_policy_digest);
        assert!(ch.request_buf_raw().iter().all(|&b| b == 0));
        assert_eq!(
            &ch.response_buf_raw()[..KEY_HANDLE_WIRE_LEN],
            &child.to_bytes()
        );
        assert!(!contains_subslice(ch.response_buf_raw(), &master_canary));
        assert!(!contains_subslice(ch.response_buf_raw(), &data_canary));

        let mut out = [0u8; KEY_HANDLE_WIRE_LEN];
        let written = ch.copy_out_response(VtlId::Vtl0, &mut out).unwrap();
        assert_eq!(written, KEY_HANDLE_WIRE_LEN);
        assert_eq!(KeyHandle::from_bytes(&out).unwrap(), child);
    }
}
