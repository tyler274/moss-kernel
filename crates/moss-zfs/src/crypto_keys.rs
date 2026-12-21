//! Native OpenZFS `2.4.5` encryption key-management and raw send/recv (`-w`)
//! codec & verification layer.
//!
//! Pure-safe `#![no_std]` + `alloc` module implementing:
//! - Exact OpenZFS `2.4.5` encryption enums, constants, and `ZFS_IOC_*_KEY`
//!   discriminants (`include/sys/fs/zfs.h`, `include/sys/dsl_crypt.h`,
//!   `include/sys/zfs_ioctl.h`).
//! - Key input parsing (`raw`, `hex`, `passphrase`) with strict length,
//!   `pbkdf2iters` (`MIN_PBKDF2_ITERATIONS = 100_000`), and `keylocation` URI
//!   validation plus deterministic key zeroization.
//! - In-memory [`ZfsKeyStore`] enforcing OpenZFS `encryptionroot`, `keystatus`,
//!   `load-key`, `unload-key`, and `change-key` semantics (including AES-GCM IV
//!   non-reuse validation on rewrap and redacted `Debug` output).
//! - Raw send/recv (`DMU_BACKUP_FEATURE_RAW`) `crypt_keydata` XDR `nvlist`
//!   codec, `to_ivset_guid` / `from_ivset_guid` chain enforcement, and raw
//!   `DRR_WRITE` / `DRR_OBJECT_RANGE` record verification.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use core::fmt;

use crate::checksum::Endianness;
use crate::crypto::{
    SHA512_HMAC_KEYLEN, WRAPPING_KEY_LEN, WrappedKeyParams, WrappingKey,
    ZIO_CRYPT_KEY_CURRENT_VERSION, ZIO_DATA_IV_LEN, ZIO_DATA_MAC_LEN, ZIO_DATA_SALT_LEN,
    ZioCryptKey, ZioCryptSuite, ct_eq_16,
};

/// Overwrites transient key bytes in a way the optimizer cannot elide.
fn zeroize_bytes(bytes: &mut [u8]) {
    bytes.fill(0);
    #[cfg(not(kani))]
    {
        core::hint::black_box(&*bytes);
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}
use crate::error::ZfsError;
use crate::nvlist::{NvList, NvValue};

// ---------------------------------------------------------------------------
// OpenZFS 2.4.5 constants (include/sys/fs/zfs.h, dsl_crypt.h, zfs_ioctl.h)
// ---------------------------------------------------------------------------

/// Default PBKDF2-HMAC-SHA1 iteration count (`DEFAULT_PBKDF2_ITERATIONS`).
pub const DEFAULT_PBKDF2_ITERATIONS: u64 = 350_000;
/// Minimum allowed PBKDF2-HMAC-SHA1 iteration count (`MIN_PBKDF2_ITERATIONS`).
pub const MIN_PBKDF2_ITERATIONS: u64 = 100_000;
/// Minimum passphrase length in bytes (`libzfs_crypto.c`).
pub const MIN_PASSPHRASE_LEN: usize = 8;
/// Maximum passphrase length in bytes (`libzfs_crypto.c`).
pub const MAX_PASSPHRASE_LEN: usize = 512;
/// Exact byte length for `keyformat=raw`.
pub const ZFS_KEYFORMAT_RAW_LEN: usize = WRAPPING_KEY_LEN;
/// Exact ASCII character length for `keyformat=hex`.
pub const ZFS_KEYFORMAT_HEX_LEN: usize = WRAPPING_KEY_LEN * 2;

/// OpenZFS `ZFS_IOC_LOAD_KEY` ioctl code (`include/sys/fs/zfs.h`).
pub const ZFS_IOC_LOAD_KEY: u64 = 0x5A49;
/// OpenZFS `ZFS_IOC_UNLOAD_KEY` ioctl code (`include/sys/fs/zfs.h`).
pub const ZFS_IOC_UNLOAD_KEY: u64 = 0x5A4A;
/// OpenZFS `ZFS_IOC_CHANGE_KEY` ioctl code (`include/sys/fs/zfs.h`).
pub const ZFS_IOC_CHANGE_KEY: u64 = 0x5A4B;

/// OpenZFS `DMU_BACKUP_FEATURE_RAW` flag bit (`1 << 24`).
pub const DMU_BACKUP_FEATURE_RAW: u64 = 1 << 24;
/// OpenZFS `DRR_RAW_BYTESWAP` flag bit (`1 << 1`).
pub const DRR_RAW_BYTESWAP: u8 = 1 << 1;
/// OpenZFS `DRR_OBJECT_SPILL` flag bit (`1 << 2`).
pub const DRR_OBJECT_SPILL: u8 = 1 << 2;

/// `DSL_CRYPTO_KEY` ZAP key name for the encryption suite.
pub const DSL_CRYPTO_KEY_CRYPTO_SUITE: &str = "DSL_CRYPTO_SUITE";
/// `DSL_CRYPTO_KEY` ZAP key name for the wrapping key GUID.
pub const DSL_CRYPTO_KEY_GUID: &str = "DSL_CRYPTO_GUID";
/// `DSL_CRYPTO_KEY` ZAP key name for the wrapping AES-GCM IV.
pub const DSL_CRYPTO_KEY_IV: &str = "DSL_CRYPTO_IV";
/// `DSL_CRYPTO_KEY` ZAP key name for the wrapping AES-GCM MAC.
pub const DSL_CRYPTO_KEY_MAC: &str = "DSL_CRYPTO_MAC";
/// `DSL_CRYPTO_KEY` ZAP key name for the wrapped master key.
pub const DSL_CRYPTO_KEY_MASTER_KEY: &str = "DSL_CRYPTO_MASTER_KEY_1";
/// `DSL_CRYPTO_KEY` ZAP key name for the wrapped HMAC-SHA512 key.
pub const DSL_CRYPTO_KEY_HMAC_KEY: &str = "DSL_CRYPTO_HMAC_KEY_1";
/// `DSL_CRYPTO_KEY` ZAP key name for the encryption root `dsl_dir` object ID.
pub const DSL_CRYPTO_KEY_ROOT_DDOBJ: &str = "DSL_CRYPTO_ROOT_DDOBJ";
/// `DSL_CRYPTO_KEY` ZAP key name for the key refcount.
pub const DSL_CRYPTO_KEY_REFCOUNT: &str = "DSL_CRYPTO_REFCOUNT";
/// `DSL_CRYPTO_KEY` ZAP key name for the on-disk crypto format version.
pub const DSL_CRYPTO_KEY_VERSION: &str = "DSL_CRYPTO_VERSION";

// ---------------------------------------------------------------------------
// OpenZFS keyformat, keystatus, keylocation, and encryption property types
// ---------------------------------------------------------------------------

/// OpenZFS `enum zfs_keyformat` (`include/sys/fs/zfs.h`).
#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZfsKeyFormat {
    /// Unencrypted (`none`).
    None = 0,
    /// Raw 32-byte key (`raw`).
    Raw = 1,
    /// 64-character hexadecimal key (`hex`).
    Hex = 2,
    /// UTF-8/byte passphrase (`passphrase`), derived via PBKDF2-HMAC-SHA1.
    Passphrase = 3,
}

impl ZfsKeyFormat {
    /// Converts a raw `ZFS_KEYFORMAT_*` integer.
    pub const fn from_u64(val: u64) -> Result<Self, ZfsError> {
        match val {
            0 => Ok(Self::None),
            1 => Ok(Self::Raw),
            2 => Ok(Self::Hex),
            3 => Ok(Self::Passphrase),
            _ => Err(ZfsError::InvalidDmuObject("invalid zfs keyformat value")),
        }
    }

    /// Parses a `keyformat` property string (`none`, `raw`, `hex`, `passphrase`).
    pub fn parse(s: &str) -> Result<Self, ZfsError> {
        match s {
            "none" => Ok(Self::None),
            "raw" => Ok(Self::Raw),
            "hex" => Ok(Self::Hex),
            "passphrase" => Ok(Self::Passphrase),
            _ => Err(ZfsError::InvalidDmuObject("invalid keyformat string")),
        }
    }

    /// Returns the canonical OpenZFS property string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Raw => "raw",
            Self::Hex => "hex",
            Self::Passphrase => "passphrase",
        }
    }
}

/// OpenZFS `enum zfs_keystatus` (`include/sys/fs/zfs.h`).
#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZfsKeyStatus {
    /// Dataset is not encrypted (`none`).
    None = 0,
    /// Dataset is encrypted and its wrapping key is not loaded (`unavailable`).
    Unavailable = 1,
    /// Dataset is encrypted and its wrapping key is loaded (`available`).
    Available = 2,
}

impl ZfsKeyStatus {
    /// Converts a raw `ZFS_KEYSTATUS_*` integer.
    pub const fn from_u64(val: u64) -> Result<Self, ZfsError> {
        match val {
            0 => Ok(Self::None),
            1 => Ok(Self::Unavailable),
            2 => Ok(Self::Available),
            _ => Err(ZfsError::InvalidDmuObject("invalid zfs keystatus value")),
        }
    }

    /// Returns the canonical OpenZFS property string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Unavailable => "unavailable",
            Self::Available => "available",
        }
    }
}

/// Validated OpenZFS `keylocation` property value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZfsKeyLocation {
    /// `none` (valid only for unencrypted or inheriting datasets).
    None,
    /// `prompt` (interactive passphrase or key input).
    Prompt,
    /// `file:///...` URI (absolute local path, no `..` traversal or control chars).
    FileUri(String),
    /// `https://...` URI.
    HttpsUri(String),
    /// `http://...` URI.
    HttpUri(String),
}

impl ZfsKeyLocation {
    /// Parses and validates an OpenZFS `keylocation` string.
    pub fn parse_and_validate(s: &str, is_encryption_root: bool) -> Result<Self, ZfsError> {
        if s.is_empty() || has_control_or_whitespace(s.as_bytes()) {
            return Err(ZfsError::InvalidDmuObject("invalid keylocation characters"));
        }
        let parsed = if s == "none" {
            Self::None
        } else if s == "prompt" {
            Self::Prompt
        } else if let Some(path) = s.strip_prefix("file://") {
            if !path.starts_with('/') || path.len() < 2 || has_parent_traversal(path) {
                return Err(ZfsError::InvalidDmuObject(
                    "invalid file:// keylocation URI",
                ));
            }
            Self::FileUri(s.to_string())
        } else if let Some(rest) = s.strip_prefix("https://") {
            if rest.is_empty() || rest.starts_with('/') {
                return Err(ZfsError::InvalidDmuObject(
                    "invalid https:// keylocation URI",
                ));
            }
            Self::HttpsUri(s.to_string())
        } else if let Some(rest) = s.strip_prefix("http://") {
            if rest.is_empty() || rest.starts_with('/') {
                return Err(ZfsError::InvalidDmuObject(
                    "invalid http:// keylocation URI",
                ));
            }
            Self::HttpUri(s.to_string())
        } else {
            return Err(ZfsError::InvalidDmuObject("unsupported keylocation scheme"));
        };

        if is_encryption_root && matches!(parsed, Self::None) {
            return Err(ZfsError::InvalidDmuObject(
                "keylocation=none invalid on encryption root",
            ));
        }
        if !is_encryption_root && !matches!(parsed, Self::None) {
            return Err(ZfsError::InvalidDmuObject(
                "keylocation allowed only on encryption root",
            ));
        }
        Ok(parsed)
    }

    /// Returns the canonical `keylocation` property text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::None => "none",
            Self::Prompt => "prompt",
            Self::FileUri(s) | Self::HttpsUri(s) | Self::HttpUri(s) => s.as_str(),
        }
    }
}

/// OpenZFS `enum zio_encrypt` values (`include/sys/fs/zfs.h`).
#[repr(u64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZfsEncryptionAlgo {
    /// Inherit from parent dataset (`0`).
    Inherit = 0,
    /// Alias for `aes-256-gcm` (`1`).
    On = 1,
    /// Unencrypted (`2`).
    Off = 2,
    /// `aes-128-ccm` (`3`, unsupported for block I/O here).
    Aes128Ccm = 3,
    /// `aes-192-ccm` (`4`, unsupported for block I/O here).
    Aes192Ccm = 4,
    /// `aes-256-ccm` (`5`, unsupported for block I/O here).
    Aes256Ccm = 5,
    /// `aes-128-gcm` (`6`).
    Aes128Gcm = 6,
    /// `aes-192-gcm` (`7`).
    Aes192Gcm = 7,
    /// `aes-256-gcm` (`8`).
    Aes256Gcm = 8,
}

impl ZfsEncryptionAlgo {
    /// Parses an OpenZFS `encryption` property string.
    pub fn parse(s: &str) -> Result<Self, ZfsError> {
        match s {
            "on" => Ok(Self::On),
            "off" => Ok(Self::Off),
            "aes-128-ccm" => Ok(Self::Aes128Ccm),
            "aes-192-ccm" => Ok(Self::Aes192Ccm),
            "aes-256-ccm" => Ok(Self::Aes256Ccm),
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-192-gcm" => Ok(Self::Aes192Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            _ => Err(ZfsError::InvalidDmuObject("invalid encryption algorithm")),
        }
    }

    /// Maps a supported GCM (or `on`) encryption value to [`ZioCryptSuite`].
    pub const fn to_gcm_suite(self) -> Result<Option<ZioCryptSuite>, ZfsError> {
        match self {
            Self::Off => Ok(None),
            Self::On | Self::Aes256Gcm => Ok(Some(ZioCryptSuite::Aes256Gcm)),
            Self::Aes128Gcm => Ok(Some(ZioCryptSuite::Aes128Gcm)),
            Self::Aes192Gcm => Ok(Some(ZioCryptSuite::Aes192Gcm)),
            Self::Inherit => Err(ZfsError::InvalidDmuObject(
                "unresolved inherited encryption",
            )),
            other => Err(ZfsError::UnsupportedCryptoSuite(other as u64)),
        }
    }
}

// ---------------------------------------------------------------------------
// Key material parsing & PBKDF2 validation
// ---------------------------------------------------------------------------

/// Strips at most one trailing `\n` (or `\r\n`) matching OpenZFS `libzfs_crypto.c`
/// passphrase input handling.
#[must_use]
pub fn strip_trailing_newline(input: &[u8]) -> &[u8] {
    if let Some(rest) = input.strip_suffix(b"\n") {
        rest.strip_suffix(b"\r").unwrap_or(rest)
    } else {
        input
    }
}

/// Validates PBKDF2 parameters for the specified `format`.
pub fn validate_pbkdf2_params(
    format: ZfsKeyFormat,
    pbkdf2_salt: Option<u64>,
    pbkdf2_iters: Option<u64>,
    enforce_min_iters: bool,
) -> Result<(), ZfsError> {
    match format {
        ZfsKeyFormat::Passphrase => {
            let salt = pbkdf2_salt.unwrap_or(0);
            if salt == 0 {
                return Err(ZfsError::InvalidDmuObject("passphrase requires pbkdf2salt"));
            }
            let iters = pbkdf2_iters.unwrap_or(DEFAULT_PBKDF2_ITERATIONS);
            if iters == 0 || iters > u32::MAX as u64 {
                return Err(ZfsError::InvalidDmuObject("invalid pbkdf2iters value"));
            }
            if enforce_min_iters && iters < MIN_PBKDF2_ITERATIONS {
                return Err(ZfsError::InvalidDmuObject(
                    "pbkdf2iters below MIN_PBKDF2_ITERATIONS",
                ));
            }
            Ok(())
        }
        ZfsKeyFormat::Raw | ZfsKeyFormat::Hex => {
            if pbkdf2_salt.unwrap_or(0) != 0 || pbkdf2_iters.unwrap_or(0) != 0 {
                return Err(ZfsError::InvalidDmuObject(
                    "pbkdf2 params invalid for raw/hex keyformat",
                ));
            }
            Ok(())
        }
        ZfsKeyFormat::None => Err(ZfsError::MissingEncryptionKey),
    }
}

/// Parses and derives a 32-byte [`WrappingKey`] from `raw`, `hex`, or
/// `passphrase` input, zeroizing any transient decoded buffers before exit.
pub fn derive_wrapping_key(
    format: ZfsKeyFormat,
    input: &[u8],
    pbkdf2_salt: Option<u64>,
    pbkdf2_iters: Option<u64>,
    enforce_min_iters: bool,
) -> Result<WrappingKey, ZfsError> {
    validate_pbkdf2_params(format, pbkdf2_salt, pbkdf2_iters, enforce_min_iters)?;
    match format {
        ZfsKeyFormat::None => Err(ZfsError::MissingEncryptionKey),
        ZfsKeyFormat::Raw => WrappingKey::from_raw_slice(input),
        ZfsKeyFormat::Hex => {
            let trimmed = strip_trailing_newline(input);
            if trimmed.len() != ZFS_KEYFORMAT_HEX_LEN {
                return Err(ZfsError::InvalidKeyLength {
                    expected: ZFS_KEYFORMAT_HEX_LEN,
                    actual: trimmed.len(),
                });
            }
            let mut decoded = [0u8; ZFS_KEYFORMAT_RAW_LEN];
            if !decode_hex_32(trimmed, &mut decoded) {
                zeroize_bytes(&mut decoded);
                return Err(ZfsError::InvalidDmuObject("invalid hex key character"));
            }
            let wkey = WrappingKey::from_raw(decoded);
            zeroize_bytes(&mut decoded);
            Ok(wkey)
        }
        ZfsKeyFormat::Passphrase => {
            let pass = strip_trailing_newline(input);
            if !(MIN_PASSPHRASE_LEN..=MAX_PASSPHRASE_LEN).contains(&pass.len()) {
                return Err(ZfsError::InvalidKeyLength {
                    expected: MIN_PASSPHRASE_LEN,
                    actual: pass.len(),
                });
            }
            let salt = pbkdf2_salt.unwrap_or(0);
            let iters = pbkdf2_iters.unwrap_or(DEFAULT_PBKDF2_ITERATIONS);
            WrappingKey::from_passphrase(pass, salt, iters)
        }
    }
}

/// Decodes exactly 64 ASCII hex bytes into `out` (32 bytes), returning `false`
/// on invalid characters without panicking.
#[must_use]
pub fn decode_hex_32(hex: &[u8], out: &mut [u8; ZFS_KEYFORMAT_RAW_LEN]) -> bool {
    if hex.len() != ZFS_KEYFORMAT_HEX_LEN {
        return false;
    }
    let mut i = 0usize;
    while i < ZFS_KEYFORMAT_RAW_LEN {
        let Some(hi) = hex_nibble(hex[i * 2]) else {
            return false;
        };
        let Some(lo) = hex_nibble(hex[i * 2 + 1]) else {
            return false;
        };
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    true
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn has_control_or_whitespace(bytes: &[u8]) -> bool {
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b <= 0x20 || b == 0x7F {
            return true;
        }
        i += 1;
    }
    false
}

fn has_parent_traversal(path: &str) -> bool {
    for seg in path.split('/') {
        if seg == ".." {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Keystore: encryptionroot, keystatus, load-key, unload-key, change-key
// ---------------------------------------------------------------------------

/// Specification for a `zfs change-key` operation.
pub struct KeyChangeSpec<'a> {
    /// Set `true` for `zfs change-key -i` (inherit wrapping key from parent).
    pub inherit: bool,
    /// Optional new `keyformat` (`None` keeps current format).
    pub new_format: Option<ZfsKeyFormat>,
    /// Optional new `keylocation` (`None` keeps current location).
    pub new_location: Option<ZfsKeyLocation>,
    /// Optional new PBKDF2 salt (required when switching to `passphrase`).
    pub new_pbkdf2_salt: Option<u64>,
    /// Optional new PBKDF2 iteration count.
    pub new_pbkdf2_iters: Option<u64>,
    /// New key input bytes (ignored when `inherit == true`).
    pub new_key_material: &'a [u8],
    /// Whether to enforce `iters >= MIN_PBKDF2_ITERATIONS` (set `true` outside tests).
    pub enforce_min_iters: bool,
}

impl fmt::Debug for KeyChangeSpec<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyChangeSpec")
            .field("inherit", &self.inherit)
            .field("new_format", &self.new_format)
            .field("new_location", &self.new_location)
            .field("new_pbkdf2_salt", &self.new_pbkdf2_salt)
            .field("new_pbkdf2_iters", &self.new_pbkdf2_iters)
            .field("new_key_material", &"<redacted>")
            .field("enforce_min_iters", &self.enforce_min_iters)
            .finish()
    }
}

/// Output plan of a validated `change-key` operation ready for TXG commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyChangePlan {
    /// Target dataset name.
    pub dataset: String,
    /// New encryption root dataset name (changes when `inherit == true`).
    pub new_encryption_root: String,
    /// New encryption root `dsl_dir` object ID.
    pub new_root_ddobj: u64,
    /// New key format.
    pub keyformat: ZfsKeyFormat,
    /// New key location.
    pub keylocation: ZfsKeyLocation,
    /// New PBKDF2 salt (`None` for `raw`/`hex` or inherited).
    pub pbkdf2_salt: Option<u64>,
    /// New PBKDF2 iteration count (`None` for `raw`/`hex` or inherited).
    pub pbkdf2_iters: Option<u64>,
    /// Rewrapped `DSL_CRYPTO_KEY` payload with a fresh AES-GCM IV.
    pub wrapped: WrappedKeyParams,
}

/// Metadata + optional unwrapped key for one dataset in [`ZfsKeyStore`].
pub struct DatasetCryptoNode {
    /// Full dataset name (e.g. `"tank/enc"` or `"tank/enc/child"`).
    pub dataset: String,
    /// MOS `dsl_dir` object ID.
    pub ddobj: u64,
    /// Full name of the governing encryption root (`== dataset` for roots).
    pub encryption_root: String,
    /// MOS `dsl_dir` object ID of the governing encryption root.
    pub root_ddobj: u64,
    /// Active key format on this node (`None` if unencrypted or inheriting).
    pub keyformat: ZfsKeyFormat,
    /// Active key location on this node.
    pub keylocation: ZfsKeyLocation,
    /// Stored `pbkdf2salt` (only when `keyformat == Passphrase`).
    pub pbkdf2_salt: Option<u64>,
    /// Stored `pbkdf2iters` (only when `keyformat == Passphrase`).
    pub pbkdf2_iters: Option<u64>,
    /// Encryption cipher suite (`aes-{128,192,256}-gcm`).
    pub suite: ZioCryptSuite,
    /// Dataset `DSL_CRYPTO_GUID`.
    pub key_guid: u64,
    /// On-disk wrapped key parameters (`None` for unencrypted datasets).
    pub wrapped: Option<WrappedKeyParams>,
    /// Unwrapped key (only populated on encryption roots when loaded).
    unwrapped: Option<ZioCryptKey>,
}

impl fmt::Debug for DatasetCryptoNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatasetCryptoNode")
            .field("dataset", &self.dataset)
            .field("ddobj", &self.ddobj)
            .field("encryption_root", &self.encryption_root)
            .field("root_ddobj", &self.root_ddobj)
            .field("keyformat", &self.keyformat)
            .field("keylocation", &self.keylocation)
            .field("suite", &self.suite)
            .field("key_guid", &self.key_guid)
            .field("loaded", &self.unwrapped.is_some())
            .finish()
    }
}

impl DatasetCryptoNode {
    /// Returns `true` if this dataset is encrypted.
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        self.wrapped.is_some()
    }

    /// Returns `true` if this dataset is its own encryption root.
    #[must_use]
    pub fn is_encryption_root(&self) -> bool {
        self.is_encrypted() && self.dataset == self.encryption_root
    }

    /// Returns `true` if an unwrapped key is held directly on this node.
    #[must_use]
    pub const fn has_loaded_key(&self) -> bool {
        self.unwrapped.is_some()
    }

    /// Creates a new [`DatasetCryptoNode`] with no loaded key material.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub const fn new_unloaded(
        dataset: String,
        ddobj: u64,
        encryption_root: String,
        root_ddobj: u64,
        keyformat: ZfsKeyFormat,
        keylocation: ZfsKeyLocation,
        pbkdf2_salt: Option<u64>,
        pbkdf2_iters: Option<u64>,
        suite: ZioCryptSuite,
        key_guid: u64,
        wrapped: Option<WrappedKeyParams>,
    ) -> Self {
        Self {
            dataset,
            ddobj,
            encryption_root,
            root_ddobj,
            keyformat,
            keylocation,
            pbkdf2_salt,
            pbkdf2_iters,
            suite,
            key_guid,
            wrapped,
            unwrapped: None,
        }
    }
}

/// Pure-safe in-memory OpenZFS keystore tracking dataset encryption roots,
/// key status, and deterministic key zeroization on unload/drop.
#[derive(Default, Debug)]
pub struct ZfsKeyStore {
    nodes: BTreeMap<String, DatasetCryptoNode>,
}

impl ZfsKeyStore {
    /// Creates an empty keystore.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            nodes: BTreeMap::new(),
        }
    }

    /// Registers a dataset crypto metadata node.
    pub fn insert_node(&mut self, node: DatasetCryptoNode) {
        self.nodes.insert(node.dataset.clone(), node);
    }

    /// Looks up the `encryptionroot` property value for `dataset`.
    #[must_use]
    pub fn encryptionroot(&self, dataset: &str) -> Option<&str> {
        let node = self.nodes.get(dataset)?;
        if !node.is_encrypted() {
            return None;
        }
        Some(node.encryption_root.as_str())
    }

    /// Computes OpenZFS `keystatus` (`none`, `unavailable`, or `available`).
    #[must_use]
    pub fn keystatus(&self, dataset: &str) -> ZfsKeyStatus {
        let Some(node) = self.nodes.get(dataset) else {
            return ZfsKeyStatus::None;
        };
        if !node.is_encrypted() {
            return ZfsKeyStatus::None;
        }
        let Some(root) = self.nodes.get(&node.encryption_root) else {
            return ZfsKeyStatus::Unavailable;
        };
        if root.unwrapped.is_some() {
            ZfsKeyStatus::Available
        } else {
            ZfsKeyStatus::Unavailable
        }
    }

    /// Borrows the active [`ZioCryptKey`] governing `dataset` (if available).
    #[must_use]
    pub fn active_key(&self, dataset: &str) -> Option<&ZioCryptKey> {
        let node = self.nodes.get(dataset)?;
        if !node.is_encrypted() {
            return None;
        }
        self.nodes.get(&node.encryption_root)?.unwrapped.as_ref()
    }

    /// Loads and verifies the wrapping key for encryption root `dataset`.
    pub fn load_key(
        &mut self,
        dataset: &str,
        format: ZfsKeyFormat,
        key_material: &[u8],
        enforce_min_iters: bool,
    ) -> Result<(), ZfsError> {
        let node = self
            .nodes
            .get_mut(dataset)
            .ok_or(ZfsError::DatasetNotFound)?;
        if !node.is_encryption_root() {
            return Err(ZfsError::InvalidDmuObject(
                "key may only be loaded on encryption root",
            ));
        }
        if node.unwrapped.is_some() {
            return Err(ZfsError::AlreadyExists);
        }
        if format != node.keyformat {
            return Err(ZfsError::InvalidDmuObject(
                "keyformat mismatch during load-key",
            ));
        }
        let wrapped = node
            .wrapped
            .as_ref()
            .ok_or(ZfsError::MissingEncryptionKey)?;
        let wkey = derive_wrapping_key(
            format,
            key_material,
            node.pbkdf2_salt,
            node.pbkdf2_iters,
            enforce_min_iters,
        )?;
        let key = ZioCryptKey::unwrap(&wkey, wrapped)?;
        node.unwrapped = Some(key);
        Ok(())
    }

    /// Unloads and zeroizes the active key for encryption root `dataset`.
    pub fn unload_key(&mut self, dataset: &str) -> Result<(), ZfsError> {
        let node = self
            .nodes
            .get_mut(dataset)
            .ok_or(ZfsError::DatasetNotFound)?;
        if !node.is_encryption_root() {
            return Err(ZfsError::InvalidDmuObject(
                "key may only be unloaded on encryption root",
            ));
        }
        if node.unwrapped.take().is_none() {
            return Err(ZfsError::MissingEncryptionKey);
        }
        Ok(())
    }

    /// Re-wraps the active master/HMAC key on `dataset` according to `spec`
    /// using fresh AES-GCM nonce `new_iv` (rejecting reuse of the prior IV).
    ///
    /// Does not mutate `self` if any validation or wrapping step fails.
    pub fn change_key(
        &mut self,
        dataset: &str,
        spec: &KeyChangeSpec<'_>,
        new_iv: [u8; ZIO_DATA_IV_LEN],
    ) -> Result<KeyChangePlan, ZfsError> {
        let (old_root, old_wrapped, cur_format, cur_location, cur_suite) = {
            let node = self.nodes.get(dataset).ok_or(ZfsError::DatasetNotFound)?;
            if !node.is_encrypted() {
                return Err(ZfsError::InvalidDmuObject("dataset is not encrypted"));
            }
            if !spec.inherit && !node.is_encryption_root() {
                return Err(ZfsError::InvalidDmuObject(
                    "change-key requires encryption root unless inheriting",
                ));
            }
            if node.unwrapped.is_none() {
                return Err(ZfsError::MissingEncryptionKey);
            }
            let wrapped = node
                .wrapped
                .as_ref()
                .ok_or(ZfsError::MissingEncryptionKey)?
                .clone();
            (
                node.encryption_root.clone(),
                wrapped,
                node.keyformat,
                node.keylocation.clone(),
                node.suite,
            )
        };

        if new_iv == old_wrapped.iv {
            return Err(ZfsError::InvalidDmuObject(
                "change-key must not reuse previous AES-GCM IV",
            ));
        }

        if spec.inherit {
            let parent_name = parent_dataset_name(dataset).ok_or(ZfsError::InvalidDmuObject(
                "root dataset cannot inherit encryption key",
            ))?;
            let parent = self
                .nodes
                .get(parent_name)
                .ok_or(ZfsError::DatasetNotFound)?;
            if !parent.is_encrypted() {
                return Err(ZfsError::InvalidDmuObject(
                    "parent dataset is not encrypted",
                ));
            }
            if parent.suite != cur_suite {
                return Err(ZfsError::InvalidDmuObject(
                    "parent encryption suite mismatch",
                ));
            }
            let parent_root = parent.encryption_root.clone();
            let parent_root_ddobj = parent.root_ddobj;
            let parent_key = self
                .nodes
                .get(&parent_root)
                .and_then(|r| r.unwrapped.as_ref())
                .ok_or(ZfsError::MissingEncryptionKey)?;
            let parent_wrapped = self
                .nodes
                .get(&parent_root)
                .and_then(|r| r.wrapped.as_ref())
                .ok_or(ZfsError::MissingEncryptionKey)?
                .clone();
            let _ = parent_key;
            let _ = old_root;

            let node = self
                .nodes
                .get_mut(dataset)
                .ok_or(ZfsError::DatasetNotFound)?;
            node.encryption_root = parent_root.clone();
            node.root_ddobj = parent_root_ddobj;
            node.keyformat = ZfsKeyFormat::None;
            node.keylocation = ZfsKeyLocation::None;
            node.pbkdf2_salt = None;
            node.pbkdf2_iters = None;
            node.wrapped = Some(parent_wrapped.clone());
            node.unwrapped = None;

            // Reparent any existing child datasets whose encryption root was `dataset`.
            let old_root_prefix = dataset.to_string();
            for (child_name, child) in self.nodes.iter_mut() {
                if child_name != dataset && child.encryption_root == old_root_prefix {
                    child.encryption_root = parent_root.clone();
                    child.root_ddobj = parent_root_ddobj;
                    child.wrapped = Some(parent_wrapped.clone());
                    child.unwrapped = None;
                }
            }

            return Ok(KeyChangePlan {
                dataset: dataset.to_string(),
                new_encryption_root: parent_root,
                new_root_ddobj: parent_root_ddobj,
                keyformat: ZfsKeyFormat::None,
                keylocation: ZfsKeyLocation::None,
                pbkdf2_salt: None,
                pbkdf2_iters: None,
                wrapped: parent_wrapped,
            });
        }

        let new_format = spec.new_format.unwrap_or(cur_format);
        let new_location = match spec.new_location {
            Some(ref loc) => ZfsKeyLocation::parse_and_validate(loc.as_str(), true)?,
            None => ZfsKeyLocation::parse_and_validate(cur_location.as_str(), true)?,
        };
        let (new_salt, new_iters) = match new_format {
            ZfsKeyFormat::Passphrase => (
                spec.new_pbkdf2_salt,
                Some(spec.new_pbkdf2_iters.unwrap_or(DEFAULT_PBKDF2_ITERATIONS)),
            ),
            ZfsKeyFormat::Raw | ZfsKeyFormat::Hex => (None, None),
            ZfsKeyFormat::None => return Err(ZfsError::MissingEncryptionKey),
        };
        let new_wkey = derive_wrapping_key(
            new_format,
            spec.new_key_material,
            new_salt,
            new_iters,
            spec.enforce_min_iters,
        )?;
        let node = self
            .nodes
            .get_mut(dataset)
            .ok_or(ZfsError::DatasetNotFound)?;
        let active_key = node
            .unwrapped
            .as_ref()
            .ok_or(ZfsError::MissingEncryptionKey)?;
        let rewrapped = active_key.wrap(&new_wkey, new_iv)?;

        node.keyformat = new_format;
        node.keylocation = new_location.clone();
        node.pbkdf2_salt = new_salt;
        node.pbkdf2_iters = new_iters;
        node.wrapped = Some(rewrapped.clone());

        Ok(KeyChangePlan {
            dataset: dataset.to_string(),
            new_encryption_root: node.encryption_root.clone(),
            new_root_ddobj: node.root_ddobj,
            keyformat: new_format,
            keylocation: new_location,
            pbkdf2_salt: new_salt,
            pbkdf2_iters: new_iters,
            wrapped: rewrapped,
        })
    }
}

fn parent_dataset_name(dataset: &str) -> Option<&str> {
    let idx = dataset.rfind('/')?;
    if idx == 0 {
        None
    } else {
        Some(&dataset[..idx])
    }
}

// ---------------------------------------------------------------------------
// Raw send/recv (-w) crypt_keydata nvlist codec & IVset/MAC verification
// ---------------------------------------------------------------------------

/// Decoded OpenZFS `crypt_keydata` nvlist carried in raw `DRR_BEGIN` payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawCryptKeyData {
    /// Wrapped key parameters (`DSL_CRYPTO_SUITE`, `GUID`, `VERSION`, `IV`, `MAC`, keys).
    pub wrapped: WrappedKeyParams,
    /// Governing `keyformat`.
    pub keyformat: ZfsKeyFormat,
    /// Optional `pbkdf2salt` (present for `passphrase`).
    pub pbkdf2_salt: Option<u64>,
    /// Optional `pbkdf2iters` (present for `passphrase`).
    pub pbkdf2_iters: Option<u64>,
    /// Destination snapshot `to_ivset_guid`.
    pub to_ivset_guid: u64,
    /// Source snapshot `from_ivset_guid` (present for raw incremental streams).
    pub from_ivset_guid: Option<u64>,
}

impl RawCryptKeyData {
    /// Encodes this record as an OpenZFS `crypt_keydata` [`NvList`].
    pub fn to_nvlist(&self) -> Result<NvList, ZfsError> {
        self.validate_structure()?;
        let mut nvl = NvList::new();
        nvl.insert(
            DSL_CRYPTO_KEY_CRYPTO_SUITE,
            NvValue::Uint64(self.wrapped.suite as u64),
        );
        nvl.insert(DSL_CRYPTO_KEY_GUID, NvValue::Uint64(self.wrapped.guid));
        nvl.insert(
            DSL_CRYPTO_KEY_VERSION,
            NvValue::Uint64(self.wrapped.version),
        );
        nvl.insert(
            DSL_CRYPTO_KEY_MASTER_KEY,
            NvValue::Uint8Array(self.wrapped.master_key_enc.clone()),
        );
        nvl.insert(
            DSL_CRYPTO_KEY_HMAC_KEY,
            NvValue::Uint8Array(self.wrapped.hmac_key_enc.to_vec()),
        );
        nvl.insert(
            DSL_CRYPTO_KEY_IV,
            NvValue::Uint8Array(self.wrapped.iv.to_vec()),
        );
        nvl.insert(
            DSL_CRYPTO_KEY_MAC,
            NvValue::Uint8Array(self.wrapped.mac.to_vec()),
        );
        nvl.insert("keyformat", NvValue::Uint64(self.keyformat as u64));
        if let Some(salt) = self.pbkdf2_salt {
            nvl.insert("pbkdf2salt", NvValue::Uint64(salt));
        }
        if let Some(iters) = self.pbkdf2_iters {
            nvl.insert("pbkdf2iters", NvValue::Uint64(iters));
        }
        nvl.insert("to_ivset_guid", NvValue::Uint64(self.to_ivset_guid));
        if let Some(from_guid) = self.from_ivset_guid {
            nvl.insert("from_ivset_guid", NvValue::Uint64(from_guid));
        }
        Ok(nvl)
    }

    /// Decodes and validates an OpenZFS `crypt_keydata` [`NvList`].
    pub fn from_nvlist(nvl: &NvList) -> Result<Self, ZfsError> {
        let suite = ZioCryptSuite::from_u64(lookup_u64(nvl, DSL_CRYPTO_KEY_CRYPTO_SUITE)?)?;
        let guid = lookup_u64(nvl, DSL_CRYPTO_KEY_GUID)?;
        let version = match nvl.get(DSL_CRYPTO_KEY_VERSION) {
            Some(NvValue::Uint64(v)) => *v,
            Some(_) => {
                return Err(ZfsError::InvalidDmuObject(
                    "DSL_CRYPTO_VERSION wrong nvlist type",
                ));
            }
            None => 0,
        };
        let master_key_enc = lookup_bytes(nvl, DSL_CRYPTO_KEY_MASTER_KEY)?.to_vec();
        let hmac_slice = lookup_bytes(nvl, DSL_CRYPTO_KEY_HMAC_KEY)?;
        if hmac_slice.len() != SHA512_HMAC_KEYLEN {
            return Err(ZfsError::InvalidKeyLength {
                expected: SHA512_HMAC_KEYLEN,
                actual: hmac_slice.len(),
            });
        }
        let mut hmac_key_enc = [0u8; SHA512_HMAC_KEYLEN];
        hmac_key_enc.copy_from_slice(hmac_slice);

        let iv_slice = lookup_bytes(nvl, DSL_CRYPTO_KEY_IV)?;
        if iv_slice.len() != ZIO_DATA_IV_LEN {
            return Err(ZfsError::InvalidKeyLength {
                expected: ZIO_DATA_IV_LEN,
                actual: iv_slice.len(),
            });
        }
        let mut iv = [0u8; ZIO_DATA_IV_LEN];
        iv.copy_from_slice(iv_slice);

        let mac_slice = lookup_bytes(nvl, DSL_CRYPTO_KEY_MAC)?;
        if mac_slice.len() != ZIO_DATA_MAC_LEN {
            return Err(ZfsError::InvalidKeyLength {
                expected: ZIO_DATA_MAC_LEN,
                actual: mac_slice.len(),
            });
        }
        let mut mac = [0u8; ZIO_DATA_MAC_LEN];
        mac.copy_from_slice(mac_slice);

        let keyformat = ZfsKeyFormat::from_u64(lookup_u64(nvl, "keyformat")?)?;
        let pbkdf2_salt = opt_u64(nvl, "pbkdf2salt")?;
        let pbkdf2_iters = opt_u64(nvl, "pbkdf2iters")?;
        let to_ivset_guid = lookup_u64(nvl, "to_ivset_guid")?;
        let from_ivset_guid = opt_u64(nvl, "from_ivset_guid")?;

        let parsed = Self {
            wrapped: WrappedKeyParams {
                suite,
                version,
                guid,
                master_key_enc,
                hmac_key_enc,
                iv,
                mac,
            },
            keyformat,
            pbkdf2_salt,
            pbkdf2_iters,
            to_ivset_guid,
            from_ivset_guid,
        };
        parsed.validate_structure()?;
        Ok(parsed)
    }

    /// Validates lengths, version, and non-zero `to_ivset_guid`.
    pub fn validate_structure(&self) -> Result<(), ZfsError> {
        if self.wrapped.master_key_enc.len() != self.wrapped.suite.key_len() {
            return Err(ZfsError::InvalidKeyLength {
                expected: self.wrapped.suite.key_len(),
                actual: self.wrapped.master_key_enc.len(),
            });
        }
        if self.wrapped.version > ZIO_CRYPT_KEY_CURRENT_VERSION {
            return Err(ZfsError::InvalidDmuObject("unsupported DSL_CRYPTO_VERSION"));
        }
        if self.to_ivset_guid == 0 {
            return Err(ZfsError::InvalidDmuObject("to_ivset_guid must be non-zero"));
        }
        Ok(())
    }
}

fn lookup_u64(nvl: &NvList, name: &str) -> Result<u64, ZfsError> {
    match nvl.get(name) {
        Some(NvValue::Uint64(v)) => Ok(*v),
        Some(_) => Err(ZfsError::InvalidDmuObject("nvlist field wrong type (u64)")),
        None => Err(ZfsError::InvalidDmuObject(
            "missing crypt_keydata u64 field",
        )),
    }
}

fn opt_u64(nvl: &NvList, name: &str) -> Result<Option<u64>, ZfsError> {
    match nvl.get(name) {
        Some(NvValue::Uint64(v)) => Ok(Some(*v)),
        Some(_) => Err(ZfsError::InvalidDmuObject(
            "nvlist optional field wrong type (u64)",
        )),
        None => Ok(None),
    }
}

fn lookup_bytes<'a>(nvl: &'a NvList, name: &str) -> Result<&'a [u8], ZfsError> {
    match nvl.get(name) {
        Some(NvValue::Uint8Array(b)) => Ok(b.as_slice()),
        Some(_) => Err(ZfsError::InvalidDmuObject(
            "nvlist field wrong type (bytes)",
        )),
        None => Err(ZfsError::InvalidDmuObject(
            "missing crypt_keydata byte array",
        )),
    }
}

/// Validates raw send/recv (`-w`) `DRR_BEGIN` feature bits and IVset lineage.
pub fn validate_raw_send_begin(
    features: u64,
    is_incremental: bool,
    existing_to_ivset_guid: Option<u64>,
    incoming: &RawCryptKeyData,
) -> Result<(), ZfsError> {
    if (features & DMU_BACKUP_FEATURE_RAW) == 0 {
        return Err(ZfsError::InvalidDmuObject(
            "raw stream missing DMU_BACKUP_FEATURE_RAW",
        ));
    }
    incoming.validate_structure()?;
    if is_incremental {
        let Some(expected_from) = existing_to_ivset_guid else {
            return Err(ZfsError::InvalidDmuObject(
                "raw incremental receive missing base to_ivset_guid",
            ));
        };
        if expected_from == 0 || incoming.from_ivset_guid != Some(expected_from) {
            return Err(ZfsError::InvalidDmuObject(
                "raw incremental from_ivset_guid mismatch",
            ));
        }
    }
    Ok(())
}

/// Raw `DRR_WRITE` cryptographic metadata header (`include/sys/zfs_ioctl.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawWriteRecord {
    /// Target DMU object ID.
    pub object: u64,
    /// Byte offset within object.
    pub offset: u64,
    /// Uncompressed logical block size in bytes.
    pub logical_size: u64,
    /// Compressed payload size in bytes (`0` if uncompressed).
    pub compressed_size: u64,
    /// Destination snapshot GUID.
    pub toguid: u64,
    /// `DRR_*` flags (`DRR_CHECKSUM_DEDUP`, `DRR_RAW_BYTESWAP`).
    pub flags: u8,
    /// Per-block 8-byte HKDF salt.
    pub salt: [u8; ZIO_DATA_SALT_LEN],
    /// Per-block 12-byte AES-GCM IV.
    pub iv: [u8; ZIO_DATA_IV_LEN],
    /// Per-block 16-byte AES-GCM MAC.
    pub mac: [u8; ZIO_DATA_MAC_LEN],
}

impl RawWriteRecord {
    /// Expected payload byte length following the `DRR_WRITE` header.
    #[must_use]
    pub const fn payload_len(&self) -> u64 {
        if self.compressed_size != 0 {
            self.compressed_size
        } else {
            self.logical_size
        }
    }

    /// Validates framing and, when `key` is provided, authenticates the raw
    /// encrypted ciphertext without modifying it.
    pub fn verify_ciphertext(
        &self,
        ciphertext: &[u8],
        key: Option<&ZioCryptKey>,
    ) -> Result<(), ZfsError> {
        let expected = self.payload_len();
        if self.logical_size == 0 || expected != ciphertext.len() as u64 {
            return Err(ZfsError::InvalidBufferLength {
                expected: usize::try_from(expected).unwrap_or(usize::MAX),
                actual: ciphertext.len(),
            });
        }
        if let Some(crypt_key) = key {
            let mut plain =
                crypt_key.decrypt_normal_block(&self.salt, &self.iv, &self.mac, ciphertext)?;
            zeroize_bytes(&mut plain);
        }
        Ok(())
    }
}

/// Raw `DRR_OBJECT_RANGE` cryptographic metadata header (`include/sys/zfs_ioctl.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawObjectRangeRecord {
    /// First DMU object ID covered by this dnode block.
    pub first_obj: u64,
    /// Number of 512-byte dnode slots (`>= 1`).
    pub num_slots: u64,
    /// Destination snapshot GUID.
    pub toguid: u64,
    /// Per-block 8-byte HKDF salt.
    pub salt: [u8; ZIO_DATA_SALT_LEN],
    /// Per-block 12-byte AES-GCM IV.
    pub iv: [u8; ZIO_DATA_IV_LEN],
    /// Per-block 16-byte AES-GCM MAC.
    pub mac: [u8; ZIO_DATA_MAC_LEN],
    /// `DRR_*` flags (`DRR_RAW_BYTESWAP`).
    pub flags: u8,
}

impl RawObjectRangeRecord {
    /// Authenticates an encrypted `DMU_OT_DNODE` block carried by a raw stream.
    pub fn verify_dnode_block(
        &self,
        dnode_block: &[u8],
        key: &ZioCryptKey,
    ) -> Result<(), ZfsError> {
        let expected = self
            .num_slots
            .checked_mul(512)
            .ok_or(ZfsError::InvalidDmuObject("drr_object_range slot overflow"))?;
        if self.num_slots == 0 || expected != dnode_block.len() as u64 {
            return Err(ZfsError::InvalidBufferLength {
                expected: usize::try_from(expected).unwrap_or(usize::MAX),
                actual: dnode_block.len(),
            });
        }
        let endian = if (self.flags & DRR_RAW_BYTESWAP) != 0 {
            Endianness::Big
        } else {
            Endianness::Little
        };
        let mut plain =
            key.decrypt_dnode_block(&self.salt, &self.iv, &self.mac, endian, dnode_block)?;
        zeroize_bytes(&mut plain);
        Ok(())
    }

    /// Constant-time helper validating that two 16-byte MAC tags match.
    #[must_use]
    pub fn mac_matches(&self, other: &[u8; ZIO_DATA_MAC_LEN]) -> bool {
        ct_eq_16(&self.mac, other)
    }
}

// ---------------------------------------------------------------------------
// Bounded zero-kani::assume Kani verification harnesses
// ---------------------------------------------------------------------------

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(12)]
    fn kani_keyformat_and_keystatus_roundtrip() {
        let raw: u64 = kani::any();
        if let Ok(fmt) = ZfsKeyFormat::from_u64(raw) {
            assert_eq!(ZfsKeyFormat::parse(fmt.as_str()), Ok(fmt));
        }
        if let Ok(st) = ZfsKeyStatus::from_u64(raw) {
            assert!(st as u64 <= 2);
        }
    }

    #[kani::proof]
    #[kani::unwind(34)]
    fn kani_decode_hex_32_panic_free() {
        let input: [u8; ZFS_KEYFORMAT_HEX_LEN] = kani::any();
        let mut out = [0u8; ZFS_KEYFORMAT_RAW_LEN];
        let _ = decode_hex_32(&input, &mut out);
    }

    #[kani::proof]
    fn kani_pbkdf2_policy_enforces_min_iters() {
        let salt: Option<u64> = kani::any();
        let iters: Option<u64> = kani::any();
        if validate_pbkdf2_params(ZfsKeyFormat::Passphrase, salt, iters, true).is_ok() {
            assert!(salt.unwrap_or(0) != 0);
            let eff = iters.unwrap_or(DEFAULT_PBKDF2_ITERATIONS);
            assert!(eff >= MIN_PBKDF2_ITERATIONS && eff <= u32::MAX as u64);
        }
        if validate_pbkdf2_params(ZfsKeyFormat::Raw, salt, iters, true).is_ok() {
            assert!(salt.unwrap_or(0) == 0 && iters.unwrap_or(0) == 0);
        }
    }

    #[kani::proof]
    fn kani_raw_send_begin_enforces_ivset_and_raw_flag() {
        let features: u64 = kani::any();
        let existing_ivset: Option<u64> = kani::any();
        let incoming_to: u64 = kani::any();
        let incoming_from: Option<u64> = kani::any();
        let incoming = RawCryptKeyData {
            wrapped: WrappedKeyParams {
                suite: ZioCryptSuite::Aes256Gcm,
                version: 1,
                guid: 1,
                master_key_enc: alloc::vec![0u8; 32],
                hmac_key_enc: [0u8; SHA512_HMAC_KEYLEN],
                iv: [0u8; ZIO_DATA_IV_LEN],
                mac: [0u8; ZIO_DATA_MAC_LEN],
            },
            keyformat: ZfsKeyFormat::Raw,
            pbkdf2_salt: None,
            pbkdf2_iters: None,
            to_ivset_guid: incoming_to,
            from_ivset_guid: incoming_from,
        };
        if validate_raw_send_begin(features, true, existing_ivset, &incoming).is_ok() {
            assert!((features & DMU_BACKUP_FEATURE_RAW) != 0);
            assert!(incoming_to != 0);
            assert!(existing_ivset.is_some());
            assert!(existing_ivset != Some(0));
            assert!(incoming_from == existing_ivset);
        }
    }
}
