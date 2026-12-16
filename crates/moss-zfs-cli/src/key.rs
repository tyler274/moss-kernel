//! Zeroizing key/passphrase material holder (`#![forbid(unsafe_code)]`).

use std::fs;
use std::path::Path;

use moss_zfs::DatasetKey;

/// Key/passphrase bytes zeroized deterministically on [`Drop`].
pub struct SecretKeyMaterial {
    raw_bytes: Option<Vec<u8>>,
    passphrase_bytes: Option<Vec<u8>>,
}

impl SecretKeyMaterial {
    /// No encryption key supplied.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            raw_bytes: None,
            passphrase_bytes: None,
        }
    }

    /// Construct from mutually exclusive `--key` / `--passphrase` CLI options.
    pub fn from_flags(
        raw_key_path: Option<&str>,
        passphrase: Option<&str>,
    ) -> Result<Self, String> {
        match (raw_key_path, passphrase) {
            (Some(_), Some(_)) => Err(String::from(
                "--key and --passphrase are mutually exclusive",
            )),
            (Some(path), None) => Self::from_raw_key_file(path),
            (None, Some(pw)) => Ok(Self::from_passphrase(pw)),
            (None, None) => Ok(Self::none()),
        }
    }

    /// Load a 32-byte raw key from `path` (or hex-encoded 64-char ASCII file), zeroizing the
    /// temporary file buffer on all return paths.
    pub fn from_raw_key_file(path: impl AsRef<Path>) -> Result<Self, String> {
        let mut data = fs::read(path.as_ref())
            .map_err(|e| format!("failed to read key file `{}`: {e}", path.as_ref().display()))?;
        if data.len() == 32 {
            return Ok(Self {
                raw_bytes: Some(data),
                passphrase_bytes: None,
            });
        }

        let res = decode_hex_key_bytes(&data);
        data.fill(0);
        core::hint::black_box(data.as_slice());
        let decoded = res?;
        Ok(Self {
            raw_bytes: Some(decoded),
            passphrase_bytes: None,
        })
    }

    /// Store passphrase bytes.
    #[must_use]
    pub fn from_passphrase(passphrase: &str) -> Self {
        Self {
            raw_bytes: None,
            passphrase_bytes: Some(passphrase.as_bytes().to_vec()),
        }
    }

    /// Borrow as a [`moss_zfs::DatasetKey`].
    #[must_use]
    pub fn as_dataset_key(&self) -> DatasetKey<'_> {
        if let Some(ref raw) = self.raw_bytes {
            DatasetKey::Raw(raw)
        } else if let Some(ref pw) = self.passphrase_bytes {
            DatasetKey::Passphrase(pw)
        } else {
            DatasetKey::None
        }
    }
}

impl Drop for SecretKeyMaterial {
    fn drop(&mut self) {
        if let Some(ref mut raw) = self.raw_bytes {
            raw.fill(0);
            core::hint::black_box(raw.as_slice());
        }
        if let Some(ref mut pw) = self.passphrase_bytes {
            pw.fill(0);
            core::hint::black_box(pw.as_slice());
        }
    }
}

fn decode_hex_key_bytes(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut start = 0;
    let mut end = data.len();
    while start < end && data[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && data[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let trimmed = &data[start..end];
    if trimmed.len() != 64 {
        return Err(format!(
            "expected 32-byte raw key or 64 hex chars, got {} bytes",
            trimmed.len()
        ));
    }
    let mut out = Vec::with_capacity(32);
    let mut i = 0;
    while i < 64 {
        let hi = hex_nibble(trimmed[i])?;
        let lo = hex_nibble(trimmed[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex character `{}`", b as char)),
    }
}
