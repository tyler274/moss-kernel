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

    /// Load a 32-byte raw key from `path` (or hex-encoded 64-char file).
    pub fn from_raw_key_file(path: impl AsRef<Path>) -> Result<Self, String> {
        let data = fs::read(path.as_ref())
            .map_err(|e| format!("failed to read key file `{}`: {e}", path.as_ref().display()))?;
        let trimmed = if data.len() == 32 {
            data
        } else {
            let s = String::from_utf8(data)
                .map_err(|_| String::from("raw key file must be 32 bytes or 64-char hex"))?;
            let s = s.trim();
            if s.len() != 64 {
                return Err(format!(
                    "expected 32-byte raw key or 64 hex chars, got {} chars",
                    s.len()
                ));
            }
            let mut out = Vec::with_capacity(32);
            let bytes = s.as_bytes();
            let mut i = 0;
            while i < 64 {
                let hi = hex_nibble(bytes[i])?;
                let lo = hex_nibble(bytes[i + 1])?;
                out.push((hi << 4) | lo);
                i += 2;
            }
            out
        };
        Ok(Self {
            raw_bytes: Some(trimmed),
            passphrase_bytes: None,
        })
    }

    /// Store passphrase bytes (trimmed of trailing newline if loaded from a file).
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

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex character `{}`", b as char)),
    }
}
