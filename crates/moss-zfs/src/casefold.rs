//! OpenZFS `casesensitivity` dataset property and case-preserving ZAP lookup helpers.
//!
//! Kept standalone inside `moss-zfs` (zero dependency on `libkernel-vfs`) with
//! `#![forbid(unsafe_code)]` and bounded stack buffers so dataset lookups never
//! perform unbounded allocations or silently shadow colliding entries (for example,
//! inside Wine/Proton prefixes stored on Moss-ZFS).

#![forbid(unsafe_code)]

use crate::dmu::ZapEntry;
use crate::error::ZfsError;
use crate::zpl::ZplDirEntry;

/// OpenZFS ZPL numeric code for `casesensitivity=sensitive`.
pub const ZFS_CASE_SENSITIVE: u64 = 0;
/// OpenZFS ZPL numeric code for `casesensitivity=insensitive`.
pub const ZFS_CASE_INSENSITIVE: u64 = 1;
/// OpenZFS ZPL numeric code for `casesensitivity=mixed`.
pub const ZFS_CASE_MIXED: u64 = 2;

/// Maximum byte length accepted for stack-bounded casefold normalization (`MAXNAMELEN - 1`).
pub const MAX_ZAP_CASEFOLD_LEN: usize = 255;

/// OpenZFS dataset `casesensitivity` property value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u64)]
pub enum ZfsCaseSensitivity {
    /// Exact byte-for-byte comparison (`casesensitivity=sensitive`, code `0`).
    #[default]
    Sensitive = ZFS_CASE_SENSITIVE,
    /// Case-folded comparison rejecting ambiguous collisions (`casesensitivity=insensitive`, code `1`).
    Insensitive = ZFS_CASE_INSENSITIVE,
    /// Exact match takes priority; otherwise case-folded matching rejecting ambiguity
    /// (`casesensitivity=mixed`, code `2`).
    Mixed = ZFS_CASE_MIXED,
}

impl ZfsCaseSensitivity {
    /// Parse an OpenZFS `casesensitivity` property string.
    pub fn parse(value: &str) -> Result<Self, ZfsError> {
        match value {
            "sensitive" => Ok(Self::Sensitive),
            "insensitive" => Ok(Self::Insensitive),
            "mixed" => Ok(Self::Mixed),
            _ => Err(ZfsError::InvalidDmuObject(
                "invalid casesensitivity property value",
            )),
        }
    }

    /// Encode this mode as the canonical OpenZFS `casesensitivity` property string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sensitive => "sensitive",
            Self::Insensitive => "insensitive",
            Self::Mixed => "mixed",
        }
    }

    /// Encode this mode as the OpenZFS ZPL numeric constant (`0`, `1`, or `2`).
    #[must_use]
    pub const fn to_zpl_code(self) -> u64 {
        self as u64
    }

    /// Decode an OpenZFS ZPL `casesensitivity` numeric constant (`0`, `1`, or `2`).
    #[must_use]
    pub const fn from_zpl_code(code: u64) -> Option<Self> {
        match code {
            ZFS_CASE_SENSITIVE => Some(Self::Sensitive),
            ZFS_CASE_INSENSITIVE => Some(Self::Insensitive),
            ZFS_CASE_MIXED => Some(Self::Mixed),
            _ => None,
        }
    }
}

/// Outcome of a case-preserving ZAP directory entry lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZfsCaseLookup<'a, T> {
    /// Exact byte match preserving the on-disk entry.
    Exact(&'a T),
    /// Unique case-folded match preserving the original on-disk entry name.
    FoldedMatch(&'a T),
    /// Multiple entries folded to the target name; fails closed to prevent shadowing.
    AmbiguousCollision,
    /// No matching entry was found.
    NotFound,
}

/// Simple, length-preserving, idempotent Unicode/ASCII/Latin-1 casefold map.
///
/// Matches `libkernel_vfs::casefold::fold_char` while keeping `moss-zfs` free of
/// external runtime dependencies.
#[must_use]
pub const fn fold_char(ch: char) -> char {
    let cp = ch as u32;
    let folded = match cp {
        0x0041..=0x005A => cp + 0x0020,
        0x00B5 => 0x03BC,
        0x00C0..=0x00D6 | 0x00D8..=0x00DE => cp + 0x0020,
        0x0178 => 0x00FF,
        0x0391..=0x03A1 | 0x03A3..=0x03AB => cp + 0x0020,
        0x03C2 => 0x03C3,
        0x0400..=0x040F => cp + 0x0050,
        0x0410..=0x042F => cp + 0x0020,
        _ => cp,
    };
    match char::from_u32(folded) {
        Some(c) => c,
        None => ch,
    }
}

/// Normalize a ZAP component name into caller-supplied buffer `out`.
///
/// Rejects components longer than [`MAX_ZAP_CASEFOLD_LEN`] bytes and fails closed
/// if `out` is too small.
pub fn fold_zap_name_into(name: &str, out: &mut [u8]) -> Result<usize, ZfsError> {
    if name.len() > MAX_ZAP_CASEFOLD_LEN {
        return Err(ZfsError::InvalidDmuObject(
            "ZAP name exceeds casefold limit",
        ));
    }
    let mut written = 0usize;
    for ch in name.chars() {
        let folded = fold_char(ch);
        let need = folded.len_utf8();
        let next = written
            .checked_add(need)
            .ok_or(ZfsError::InvalidDmuObject("ZAP casefold length overflow"))?;
        if next > MAX_ZAP_CASEFOLD_LEN || next > out.len() {
            return Err(ZfsError::InvalidBufferLength {
                expected: next,
                actual: out.len().min(MAX_ZAP_CASEFOLD_LEN),
            });
        }
        let mut tmp = [0u8; 4];
        let encoded = folded.encode_utf8(&mut tmp).as_bytes();
        out[written..next].copy_from_slice(encoded);
        written = next;
    }
    Ok(written)
}

fn resolve_named_entry_casefold<'a, T>(
    mode: ZfsCaseSensitivity,
    target: &str,
    entries: &'a [T],
    name_of: impl Fn(&'a T) -> &'a str,
) -> ZfsCaseLookup<'a, T> {
    if mode == ZfsCaseSensitivity::Sensitive {
        for entry in entries {
            if name_of(entry) == target {
                return ZfsCaseLookup::Exact(entry);
            }
        }
        return ZfsCaseLookup::NotFound;
    }

    let mut target_buf = [0u8; MAX_ZAP_CASEFOLD_LEN];
    let target_folded_len = fold_zap_name_into(target, &mut target_buf).ok();

    let mut entry_buf = [0u8; MAX_ZAP_CASEFOLD_LEN];
    let mut folded_match: Option<(&'a T, bool)> = None;
    let mut ambiguous = false;

    for entry in entries {
        let name = name_of(entry);
        let is_exact = name == target;
        if mode == ZfsCaseSensitivity::Mixed && is_exact {
            return ZfsCaseLookup::Exact(entry);
        }

        let Some(tlen) = target_folded_len else {
            continue;
        };

        let is_folded_match = if is_exact {
            true
        } else {
            match fold_zap_name_into(name, &mut entry_buf) {
                Ok(elen) => entry_buf[..elen] == target_buf[..tlen],
                Err(_) => false,
            }
        };

        if is_folded_match {
            if folded_match.is_some() {
                ambiguous = true;
                if mode == ZfsCaseSensitivity::Insensitive {
                    return ZfsCaseLookup::AmbiguousCollision;
                }
            } else {
                folded_match = Some((entry, is_exact));
            }
        }
    }

    if ambiguous {
        ZfsCaseLookup::AmbiguousCollision
    } else if let Some((entry, is_exact)) = folded_match {
        if is_exact {
            ZfsCaseLookup::Exact(entry)
        } else {
            ZfsCaseLookup::FoldedMatch(entry)
        }
    } else {
        ZfsCaseLookup::NotFound
    }
}

/// Resolve `target` against decoded [`ZapEntry`] items using OpenZFS `casesensitivity` rules.
///
/// Preserves the on-disk entry casing in the returned reference. In
/// [`ZfsCaseSensitivity::Mixed`] mode an exact match always takes priority over
/// folded matches; otherwise multiple folded matches return
/// [`ZfsCaseLookup::AmbiguousCollision`].
#[must_use]
pub fn resolve_dir_entry_casefold<'a>(
    mode: ZfsCaseSensitivity,
    target: &str,
    entries: &'a [ZapEntry],
) -> ZfsCaseLookup<'a, ZapEntry> {
    resolve_named_entry_casefold(mode, target, entries, |entry| entry.name.as_str())
}

/// Resolve `target` against decoded [`ZplDirEntry`] items using OpenZFS `casesensitivity` rules.
#[must_use]
pub fn resolve_zpl_dirent_casefold<'a>(
    mode: ZfsCaseSensitivity,
    target: &str,
    entries: &'a [ZplDirEntry],
) -> ZfsCaseLookup<'a, ZplDirEntry> {
    resolve_named_entry_casefold(mode, target, entries, |entry| entry.name.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;

    fn zap(name: &str, val: u64) -> ZapEntry {
        ZapEntry {
            name: name.to_string(),
            int_size: 8,
            raw_value: val.to_be_bytes().to_vec(),
        }
    }

    #[test]
    fn casesensitivity_property_and_code_roundtrip() {
        let cases = [
            (
                "sensitive",
                ZfsCaseSensitivity::Sensitive,
                ZFS_CASE_SENSITIVE,
            ),
            (
                "insensitive",
                ZfsCaseSensitivity::Insensitive,
                ZFS_CASE_INSENSITIVE,
            ),
            ("mixed", ZfsCaseSensitivity::Mixed, ZFS_CASE_MIXED),
        ];

        for (text, mode, code) in cases {
            assert_eq!(ZfsCaseSensitivity::parse(text), Ok(mode));
            assert_eq!(mode.as_str(), text);
            assert_eq!(mode.to_zpl_code(), code);
            assert_eq!(ZfsCaseSensitivity::from_zpl_code(code), Some(mode));
        }

        assert!(ZfsCaseSensitivity::parse("Sensitive").is_err());
        assert!(ZfsCaseSensitivity::parse("formd").is_err());
        assert_eq!(ZfsCaseSensitivity::from_zpl_code(3), None);
        assert_eq!(ZfsCaseSensitivity::from_zpl_code(u64::MAX), None);
    }

    #[test]
    fn zap_lookup_sensitive_insensitive_mixed_and_collisions() {
        let entries = vec![
            zap("KERNEL32.DLL", 10),
            zap("kernel32.dll", 11),
            zap("User32.Dll", 12),
            zap("Café.ini", 13),
        ];

        assert_eq!(
            resolve_dir_entry_casefold(ZfsCaseSensitivity::Sensitive, "kernel32.dll", &entries),
            ZfsCaseLookup::Exact(&entries[1])
        );
        assert_eq!(
            resolve_dir_entry_casefold(ZfsCaseSensitivity::Sensitive, "user32.dll", &entries),
            ZfsCaseLookup::NotFound
        );

        assert_eq!(
            resolve_dir_entry_casefold(ZfsCaseSensitivity::Insensitive, "user32.dll", &entries),
            ZfsCaseLookup::FoldedMatch(&entries[2])
        );
        assert_eq!(
            resolve_dir_entry_casefold(ZfsCaseSensitivity::Insensitive, "CAFÉ.INI", &entries),
            ZfsCaseLookup::FoldedMatch(&entries[3])
        );
        assert_eq!(
            resolve_dir_entry_casefold(ZfsCaseSensitivity::Insensitive, "kernel32.dll", &entries),
            ZfsCaseLookup::AmbiguousCollision
        );

        // Exact match wins in Mixed even when a folded match appears earlier.
        assert_eq!(
            resolve_dir_entry_casefold(ZfsCaseSensitivity::Mixed, "kernel32.dll", &entries),
            ZfsCaseLookup::Exact(&entries[1])
        );
        // No exact match + two folded variants => AmbiguousCollision.
        assert_eq!(
            resolve_dir_entry_casefold(ZfsCaseSensitivity::Mixed, "Kernel32.Dll", &entries),
            ZfsCaseLookup::AmbiguousCollision
        );
        // Case-preserving unique folded match in Mixed.
        assert_eq!(
            resolve_dir_entry_casefold(ZfsCaseSensitivity::Mixed, "user32.dll", &entries),
            ZfsCaseLookup::FoldedMatch(&entries[2])
        );
    }

    #[test]
    fn zpl_dirent_lookup_and_oversized_names() {
        let entries = vec![
            ZplDirEntry {
                name: "Drive_C".to_string(),
                ino: 42,
                d_type: crate::zpl::DT_DIR,
            },
            ZplDirEntry {
                name: "drive_c".to_string(),
                ino: 43,
                d_type: crate::zpl::DT_DIR,
            },
        ];

        assert_eq!(
            resolve_zpl_dirent_casefold(ZfsCaseSensitivity::Mixed, "drive_c", &entries),
            ZfsCaseLookup::Exact(&entries[1])
        );
        assert_eq!(
            resolve_zpl_dirent_casefold(ZfsCaseSensitivity::Mixed, "DRIVE_C", &entries),
            ZfsCaseLookup::AmbiguousCollision
        );
        assert_eq!(
            resolve_zpl_dirent_casefold(ZfsCaseSensitivity::Insensitive, "drive_c", &entries),
            ZfsCaseLookup::AmbiguousCollision
        );

        let oversized = "A".repeat(MAX_ZAP_CASEFOLD_LEN + 1);
        let mut buf = [0u8; MAX_ZAP_CASEFOLD_LEN];
        assert!(fold_zap_name_into(&oversized, &mut buf).is_err());

        let zap_oversized = vec![zap(&oversized, 1)];
        assert_eq!(
            resolve_dir_entry_casefold(ZfsCaseSensitivity::Insensitive, &oversized, &zap_oversized),
            ZfsCaseLookup::NotFound
        );
        assert_eq!(
            resolve_dir_entry_casefold(ZfsCaseSensitivity::Mixed, &oversized, &zap_oversized),
            ZfsCaseLookup::Exact(&zap_oversized[0])
        );
    }

    #[test]
    fn fold_zap_name_idempotent_and_preserves_length() {
        let mut b1 = [0u8; MAX_ZAP_CASEFOLD_LEN];
        let mut b2 = [0u8; MAX_ZAP_CASEFOLD_LEN];
        let samples = ["System32", "CAFÉ-Ø-Þ-µ-Ÿ", "Ελληνικά", "Кириллица", ""];
        for s in samples {
            let n1 = fold_zap_name_into(s, &mut b1).unwrap();
            assert_eq!(n1, s.len());
            let s1 = core::str::from_utf8(&b1[..n1]).unwrap();
            let n2 = fold_zap_name_into(s1, &mut b2).unwrap();
            assert_eq!(&b1[..n1], &b2[..n2]);
        }
    }
}
