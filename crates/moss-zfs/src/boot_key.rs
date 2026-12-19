//! Pure-safe encrypted-root boot key handoff validation and fail-closed mount policy.
//!
//! Validates TPM2-unsealed wrapping-key handoff records passed from early boot
//! (e.g. `moss-uefi` after `EFI_TCG2_PROTOCOL` unseal) into the kernel, rejects
//! key material on the kernel command line, enforces zeroization on every exit
//! path, and guarantees fail-closed behavior with no fallback to an unencrypted
//! root filesystem.

use alloc::string::String;
use core::fmt;

use crate::BlockDevice;
use crate::crypto::{WRAPPING_KEY_LEN, WrappingKey, zeroize_bytes};
use crate::error::ZfsError;
use crate::pool::{DatasetKey, ZfsPool};

/// Magic tag identifying a valid `MossBootKeyHandoff` record (`"MOSSTPMK"`).
pub const BOOT_KEY_MAGIC: u64 = 0x4D4F_5353_5450_4D4B;

/// Handoff format version understood by this kernel.
pub const BOOT_KEY_VERSION: u32 = 1;

/// Flag indicating `key` was unsealed from a TPM 2.0 sealed object prior to `ExitBootServices`.
pub const BOOT_KEY_FLAG_SEALED_TPM: u32 = 1 << 0;

/// Flag indicating early-boot TPM 2.0 unsealing was requested but failed.
pub const BOOT_KEY_FLAG_ERROR: u32 = 1 << 1;

/// Raw wrapping key length in bytes (matches OpenZFS `keyformat=raw`, `WRAPPING_KEY_LEN = 32`).
pub const BOOT_KEY_RAW_LEN: usize = WRAPPING_KEY_LEN;

/// Maximum accepted dataset name length (e.g. `"rpool/root"`).
pub const BOOT_KEY_MAX_DATASET_LEN: usize = 128;

/// Inclusive range of TPM 2.0 persistent object handles (`TPM_HT_PERSISTENT`).
pub const TPM2_PERSISTENT_MIN: u32 = 0x8100_0000;
pub const TPM2_PERSISTENT_MAX: u32 = 0x81FF_FFFF;

/// Command-line tokens whose presence indicates an attempt to pass raw key material
/// or passphrases directly on the kernel command line or bootloader config.
const FORBIDDEN_CMDLINE_PREFIXES: &[&str] = &[
    "zfs.key=",
    "zfs.raw_key=",
    "zfs.passphrase=",
    "moss.zfs.key=",
    "--zfs-key=",
    "--zfs-raw-key=",
    "--zfs-passphrase=",
    "--root-key=",
    "--passphrase=",
    "key=",
    "raw_key=",
    "passphrase=",
    "keylocation=prompt",
];

/// Exact-match command-line flags that would introduce key material in the next token.
const FORBIDDEN_CMDLINE_FLAGS: &[&str] = &[
    "--zfs-key",
    "--zfs-raw-key",
    "--zfs-passphrase",
    "--root-key",
    "--passphrase",
];

/// Provenance of a validated encrypted-root wrapping key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootKeySource {
    /// Unsealed from a TPM 2.0 persistent sealed object before `ExitBootServices`.
    Tpm2SealedObject { handle: u32 },
}

/// Errors produced by boot-key validation, cmdline policy checks, or mount gating.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootKeyError {
    /// Kernel command line contained forbidden key material or passphrase option.
    KeyMaterialInCmdline,
    /// Dataset name was empty, malformed, contained `@`, or exceeded length limits.
    InvalidDatasetName,
    /// TPM 2.0 handle was outside the persistent object range (`0x81000000..=0x81FFFFFF`).
    InvalidTpmHandle,
    /// Boot handoff record was absent when an encrypted root key was required.
    MissingBootKey,
    /// Boot handoff record magic did not match [`BOOT_KEY_MAGIC`].
    BadMagic,
    /// Boot handoff record version did not match [`BOOT_KEY_VERSION`].
    UnsupportedVersion,
    /// Early-boot TPM 2.0 unsealing reported an error (`tpm_rc`).
    TpmUnsealFailed { tpm_rc: u32 },
    /// Handoff flags did not assert [`BOOT_KEY_FLAG_SEALED_TPM`].
    UntrustedKeySource,
    /// Supplied key length was not [`BOOT_KEY_RAW_LEN`] (32 bytes).
    InvalidKeyLength,
    /// Supplied raw key was all zeros (rejected fail-closed).
    ZeroKeyRejected,
    /// Encrypted root was required, but the target dataset on disk is unencrypted.
    UnencryptedRootRejected,
}

impl fmt::Display for BootKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyMaterialInCmdline => {
                f.write_str("refusing key material on kernel command line")
            }
            Self::InvalidDatasetName => f.write_str("invalid ZFS root dataset name"),
            Self::InvalidTpmHandle => f.write_str("invalid TPM2 persistent handle"),
            Self::MissingBootKey => f.write_str("missing TPM-sealed boot key for encrypted root"),
            Self::BadMagic => f.write_str("bad boot key handoff magic"),
            Self::UnsupportedVersion => f.write_str("unsupported boot key handoff version"),
            Self::TpmUnsealFailed { tpm_rc } => {
                write!(f, "TPM2 unseal failed (rc=0x{tpm_rc:08x})")
            }
            Self::UntrustedKeySource => f.write_str("boot key handoff did not originate from TPM"),
            Self::InvalidKeyLength => f.write_str("invalid boot key length (expected 32 bytes)"),
            Self::ZeroKeyRejected => f.write_str("all-zero boot key rejected"),
            Self::UnencryptedRootRejected => {
                f.write_str("encrypted root required, refusing unencrypted dataset")
            }
        }
    }
}

/// Decision returned by [`check_encrypted_root_mount_policy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootMountDecision {
    /// Proceed to authenticate and mount the encrypted root dataset read-write.
    MountEncrypted,
    /// Proceed to mount an unencrypted root dataset (only when neither required nor keyed).
    MountUnencrypted,
}

/// Raw handoff fields decoded from early boot (no `Debug` impl for key bytes).
pub struct RawBootKeyHandoff {
    pub magic: u64,
    pub version: u32,
    pub flags: u32,
    pub key_len: u32,
    pub tpm_handle: u32,
    pub tpm_rc: u32,
    pub key: [u8; BOOT_KEY_RAW_LEN],
}

impl RawBootKeyHandoff {
    /// Immediately overwrite key bytes with zeros so they cannot linger on the stack or heap.
    pub fn zeroize(&mut self) {
        zeroize_bytes(&mut self.key);
        self.key_len = 0;
    }
}

impl Drop for RawBootKeyHandoff {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Validated, zeroizing wrapper around a TPM2-unsealed 32-byte OpenZFS root key.
///
/// Key bytes are redacted in [`fmt::Debug`] and overwritten on [`Drop`].
pub struct SealedRootKey {
    dataset: String,
    source: BootKeySource,
    bytes: [u8; BOOT_KEY_RAW_LEN],
}

impl SealedRootKey {
    /// Target filesystem dataset name (e.g. `"rpool/root"`).
    #[must_use]
    pub fn dataset(&self) -> &str {
        &self.dataset
    }

    /// Key provenance (TPM2 persistent handle).
    #[must_use]
    pub const fn source(&self) -> BootKeySource {
        self.source
    }

    /// Borrow the raw 32-byte key strictly for OpenZFS wrapping-key derivation.
    #[must_use]
    pub const fn raw_bytes(&self) -> &[u8; BOOT_KEY_RAW_LEN] {
        &self.bytes
    }

    /// Explicitly overwrite the key buffer with zeros.
    pub fn zeroize(&mut self) {
        zeroize_bytes(&mut self.bytes);
    }
}

impl fmt::Debug for SealedRootKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedRootKey")
            .field("dataset", &self.dataset)
            .field("source", &self.source)
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

impl Drop for SealedRootKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Reject any kernel command line carrying key material, passphrases, or interactive
/// key prompts. Safe non-secret selectors such as `--zfs-tpm-handle=0x81000001` and
/// `--zfs-root-dataset=rpool/root` are permitted.
pub fn reject_cmdline_key_material(cmdline: &str) -> Result<(), BootKeyError> {
    for tok in cmdline.split_whitespace() {
        let lower_buf_check = tok;
        for &flag in FORBIDDEN_CMDLINE_FLAGS {
            if lower_buf_check.eq_ignore_ascii_case(flag) {
                return Err(BootKeyError::KeyMaterialInCmdline);
            }
        }
        for &prefix in FORBIDDEN_CMDLINE_PREFIXES {
            if tok.len() >= prefix.len() && tok[..prefix.len()].eq_ignore_ascii_case(prefix) {
                return Err(BootKeyError::KeyMaterialInCmdline);
            }
        }
    }
    Ok(())
}

/// Validate a ZFS filesystem dataset name (never empty, never a snapshot `@`,
/// no leading/trailing/double slashes, bounded ASCII charset).
pub fn validate_root_dataset_name(name: &str) -> Result<(), BootKeyError> {
    if name.is_empty() || name.len() > BOOT_KEY_MAX_DATASET_LEN {
        return Err(BootKeyError::InvalidDatasetName);
    }
    if name.contains('@') || name.starts_with('/') || name.ends_with('/') {
        return Err(BootKeyError::InvalidDatasetName);
    }
    for comp in name.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return Err(BootKeyError::InvalidDatasetName);
        }
        if !comp
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
        {
            return Err(BootKeyError::InvalidDatasetName);
        }
    }
    Ok(())
}

/// Validate a TPM 2.0 persistent object handle (`0x81000000..=0x81FFFFFF`).
pub const fn validate_tpm_handle(handle: u32) -> Result<u32, BootKeyError> {
    if handle >= TPM2_PERSISTENT_MIN && handle <= TPM2_PERSISTENT_MAX {
        Ok(handle)
    } else {
        Err(BootKeyError::InvalidTpmHandle)
    }
}

/// Parse a decimal or `0x`-prefixed hexadecimal TPM 2.0 persistent handle string.
pub fn parse_tpm_handle(raw: &str) -> Result<u32, BootKeyError> {
    let val = if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).map_err(|_| BootKeyError::InvalidTpmHandle)?
    } else {
        raw.parse::<u32>()
            .map_err(|_| BootKeyError::InvalidTpmHandle)?
    };
    validate_tpm_handle(val)
}

/// Constant-time check whether a 32-byte key buffer is entirely zero.
#[must_use]
fn is_all_zero_ct(bytes: &[u8; BOOT_KEY_RAW_LEN]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

/// Consume, validate, and unconditionally zeroize a [`RawBootKeyHandoff`] from early boot.
///
/// Even when validation fails (bad magic, TPM error flag, wrong length, zero key,
/// or handle mismatch), `handoff` is zeroized before returning `Err`.
pub fn consume_and_zeroize_handoff(
    mut handoff: RawBootKeyHandoff,
    dataset: &str,
    expected_handle: Option<u32>,
) -> Result<SealedRootKey, BootKeyError> {
    let result = (|| {
        validate_root_dataset_name(dataset)?;
        if handoff.magic != BOOT_KEY_MAGIC {
            return Err(BootKeyError::BadMagic);
        }
        if handoff.version != BOOT_KEY_VERSION {
            return Err(BootKeyError::UnsupportedVersion);
        }
        if (handoff.flags & BOOT_KEY_FLAG_ERROR) != 0 {
            return Err(BootKeyError::TpmUnsealFailed {
                tpm_rc: handoff.tpm_rc,
            });
        }
        if (handoff.flags & BOOT_KEY_FLAG_SEALED_TPM) == 0 {
            return Err(BootKeyError::UntrustedKeySource);
        }
        let handle = validate_tpm_handle(handoff.tpm_handle)?;
        if let Some(exp) = expected_handle
            && handle != exp
        {
            return Err(BootKeyError::InvalidTpmHandle);
        }
        if handoff.key_len as usize != BOOT_KEY_RAW_LEN {
            return Err(BootKeyError::InvalidKeyLength);
        }
        if is_all_zero_ct(&handoff.key) {
            return Err(BootKeyError::ZeroKeyRejected);
        }
        let key_bytes = handoff.key;
        Ok(SealedRootKey {
            dataset: String::from(dataset),
            source: BootKeySource::Tpm2SealedObject { handle },
            bytes: key_bytes,
        })
    })();
    // Always wipe the input handoff buffer regardless of outcome.
    handoff.zeroize();
    result
}

/// Enforce fail-closed root mount policy so a missing key or unencrypted dataset
/// can never silently bypass encrypted-root boot requirements.
pub const fn check_encrypted_root_mount_policy(
    require_encrypted: bool,
    dataset_is_encrypted: bool,
    has_handoff_key: bool,
) -> Result<RootMountDecision, BootKeyError> {
    if require_encrypted || has_handoff_key {
        if !dataset_is_encrypted {
            return Err(BootKeyError::UnencryptedRootRejected);
        }
        if !has_handoff_key {
            return Err(BootKeyError::MissingBootKey);
        }
        return Ok(RootMountDecision::MountEncrypted);
    }
    if dataset_is_encrypted {
        return Err(BootKeyError::MissingBootKey);
    }
    Ok(RootMountDecision::MountUnencrypted)
}

/// Verify that `dataset` in `pool` is encrypted and that `key` both unwraps its
/// on-disk `DSL_CRYPTO_KEY` and authenticates its `objset_phys_t` HMAC.
///
/// Fails closed if `dataset` is unencrypted, absent, or `key` is wrong.
pub fn verify_encrypted_root_key<D: BlockDevice>(
    pool: &ZfsPool<D>,
    dataset: &str,
    key: &SealedRootKey,
) -> Result<WrappingKey, ZfsError> {
    let wkey = match pool.wrapping_key_for(dataset, DatasetKey::Raw(key.raw_bytes()))? {
        Some(wkey) => wkey,
        None => return Err(ZfsError::InvalidDmuObject("encrypted root required")),
    };
    drop(pool.open_encrypted_head(dataset, DatasetKey::Wrapping(&wkey))?);
    Ok(wkey)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    fn sample_handoff(key_byte: u8) -> RawBootKeyHandoff {
        RawBootKeyHandoff {
            magic: BOOT_KEY_MAGIC,
            version: BOOT_KEY_VERSION,
            flags: BOOT_KEY_FLAG_SEALED_TPM,
            key_len: BOOT_KEY_RAW_LEN as u32,
            tpm_handle: 0x8100_0001,
            tpm_rc: 0,
            key: [key_byte; BOOT_KEY_RAW_LEN],
        }
    }

    #[test]
    fn accepts_clean_cmdline_and_rejects_key_material() {
        assert_eq!(
            reject_cmdline_key_material(
                "console=ttyS0 --rootfs=zfs --zfs-root-dataset=rpool/root --zfs-tpm-handle=0x81000001 --zfs-tpm-pcrs=7 --zfs-tpm-require --init=/init"
            ),
            Ok(())
        );
        for bad in [
            "--zfs-key=deadbeef",
            "--zfs-key deadbeef",
            "zfs.raw_key=0123",
            "ZFS.PASSPHRASE=secret",
            "--root-key=/etc/key",
            "passphrase=hunter2",
            "keylocation=prompt",
            "key=001122",
        ] {
            assert_eq!(
                reject_cmdline_key_material(bad),
                Err(BootKeyError::KeyMaterialInCmdline),
                "should reject: {bad}"
            );
        }
    }

    #[test]
    fn validates_dataset_names_and_tpm_handles() {
        assert_eq!(validate_root_dataset_name("rpool/root"), Ok(()));
        assert_eq!(validate_root_dataset_name("rpool/enc/os-1"), Ok(()));
        for bad in [
            "",
            "/rpool",
            "rpool/",
            "rpool//root",
            "rpool/root@snap",
            "rpool/../x",
            "rpool/a b",
        ] {
            assert_eq!(
                validate_root_dataset_name(bad),
                Err(BootKeyError::InvalidDatasetName),
                "should reject: {bad}"
            );
        }
        assert_eq!(parse_tpm_handle("0x81000001"), Ok(0x8100_0001));
        assert_eq!(parse_tpm_handle("0X810000FF"), Ok(0x8100_00FF));
        assert_eq!(
            parse_tpm_handle("0x01000001"),
            Err(BootKeyError::InvalidTpmHandle)
        );
        assert_eq!(
            parse_tpm_handle("0x40000009"),
            Err(BootKeyError::InvalidTpmHandle)
        );
        assert_eq!(
            parse_tpm_handle("not-hex"),
            Err(BootKeyError::InvalidTpmHandle)
        );
    }

    #[test]
    fn validates_handoff_and_redacts_debug() {
        let sealed =
            consume_and_zeroize_handoff(sample_handoff(0xA7), "rpool/root", Some(0x8100_0001))
                .expect("valid handoff");
        assert_eq!(sealed.dataset(), "rpool/root");
        assert_eq!(
            sealed.source(),
            BootKeySource::Tpm2SealedObject {
                handle: 0x8100_0001
            }
        );
        let dbg = format!("{sealed:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("a7"));
        assert!(!dbg.contains("167"));
    }

    #[test]
    fn fails_closed_on_invalid_handoff_variants() {
        let mut h = sample_handoff(0x55);
        h.magic = 0;
        assert_eq!(
            consume_and_zeroize_handoff(h, "rpool/root", None).unwrap_err(),
            BootKeyError::BadMagic
        );

        let mut h = sample_handoff(0x55);
        h.version = 99;
        assert_eq!(
            consume_and_zeroize_handoff(h, "rpool/root", None).unwrap_err(),
            BootKeyError::UnsupportedVersion
        );

        let mut h = sample_handoff(0);
        h.flags = BOOT_KEY_FLAG_ERROR;
        h.tpm_rc = 0x0000_099D;
        assert_eq!(
            consume_and_zeroize_handoff(h, "rpool/root", None).unwrap_err(),
            BootKeyError::TpmUnsealFailed {
                tpm_rc: 0x0000_099D
            }
        );

        let mut h = sample_handoff(0x55);
        h.flags = 0;
        assert_eq!(
            consume_and_zeroize_handoff(h, "rpool/root", None).unwrap_err(),
            BootKeyError::UntrustedKeySource
        );

        let mut h = sample_handoff(0x55);
        h.key_len = 16;
        assert_eq!(
            consume_and_zeroize_handoff(h, "rpool/root", None).unwrap_err(),
            BootKeyError::InvalidKeyLength
        );

        assert_eq!(
            consume_and_zeroize_handoff(sample_handoff(0x00), "rpool/root", None).unwrap_err(),
            BootKeyError::ZeroKeyRejected
        );

        assert_eq!(
            consume_and_zeroize_handoff(sample_handoff(0x55), "rpool/root", Some(0x8100_0002))
                .unwrap_err(),
            BootKeyError::InvalidTpmHandle
        );
    }

    #[test]
    fn explicit_zeroize_wipes_key_material() {
        let mut h = sample_handoff(0xC3);
        h.zeroize();
        assert_eq!(h.key, [0u8; BOOT_KEY_RAW_LEN]);
        assert_eq!(h.key_len, 0);

        let mut sealed =
            consume_and_zeroize_handoff(sample_handoff(0x3C), "rpool/root", None).unwrap();
        sealed.zeroize();
        assert_eq!(*sealed.raw_bytes(), [0u8; BOOT_KEY_RAW_LEN]);
    }

    #[test]
    fn mount_policy_never_falls_back_to_unencrypted_root() {
        assert_eq!(
            check_encrypted_root_mount_policy(true, true, true),
            Ok(RootMountDecision::MountEncrypted)
        );
        assert_eq!(
            check_encrypted_root_mount_policy(true, false, true),
            Err(BootKeyError::UnencryptedRootRejected)
        );
        assert_eq!(
            check_encrypted_root_mount_policy(true, false, false),
            Err(BootKeyError::UnencryptedRootRejected)
        );
        assert_eq!(
            check_encrypted_root_mount_policy(true, true, false),
            Err(BootKeyError::MissingBootKey)
        );
        assert_eq!(
            check_encrypted_root_mount_policy(false, true, true),
            Ok(RootMountDecision::MountEncrypted)
        );
        assert_eq!(
            check_encrypted_root_mount_policy(false, true, false),
            Err(BootKeyError::MissingBootKey)
        );
        assert_eq!(
            check_encrypted_root_mount_policy(false, false, true),
            Err(BootKeyError::UnencryptedRootRejected)
        );
        assert_eq!(
            check_encrypted_root_mount_policy(false, false, false),
            Ok(RootMountDecision::MountUnencrypted)
        );
    }
}
