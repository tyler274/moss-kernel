//! Pure-safe, bounded-buffer casefold normalization and directory lookup helpers.
//!
//! Designed for `#![no_std]` VFS consumers needing OpenZFS-compatible
//! `casesensitivity` semantics (`sensitive`, `insensitive`, `mixed`) without
//! unbounded heap allocation or panics on malformed UTF-8.

#![forbid(unsafe_code)]

/// Maximum input and output component length (in bytes) accepted by casefold
/// normalization, matching POSIX `NAME_MAX`.
pub const MAX_CASEFOLD_LEN: usize = 255;

/// Directory name comparison mode matching OpenZFS `casesensitivity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CaseSensitivity {
    /// Exact byte-for-byte comparison only (POSIX default).
    #[default]
    Sensitive,
    /// Case-folded comparison; multiple distinct folded matches return
    /// [`CasefoldLookupResult::AmbiguousCollision`].
    Insensitive,
    /// Exact byte match takes priority; otherwise falls back to case-folded
    /// matching with ambiguous collisions rejected.
    Mixed,
}

/// Errors returned by [`fold_component_into`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CasefoldError {
    /// Input bytes are not valid UTF-8.
    InvalidUtf8,
    /// Input component exceeds [`MAX_CASEFOLD_LEN`] bytes.
    NameTooLong,
    /// Caller-supplied output buffer is too small for the folded bytes.
    BufferTooSmall,
}

/// Outcome of resolving a target name against a slice of directory entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CasefoldLookupResult {
    /// Unique exact byte match at the returned entry index.
    Exact(usize),
    /// Unique case-folded (non-exact) match at the returned entry index.
    FoldedMatch(usize),
    /// Multiple entries folded to the target name; lookup fails closed.
    AmbiguousCollision,
    /// No matching entry was found.
    NotFound,
}

/// Simple, length-preserving, idempotent Unicode/ASCII/Latin-1 code-point casefold map.
const fn fold_codepoint(cp: u32) -> u32 {
    match cp {
        0x0041..=0x005A => cp + 0x0020,
        0x00B5 => 0x03BC,
        0x00C0..=0x00D6 | 0x00D8..=0x00DE => cp + 0x0020,
        0x0178 => 0x00FF,
        0x0391..=0x03A1 | 0x03A3..=0x03AB => cp + 0x0020,
        0x03C2 => 0x03C3,
        0x0400..=0x040F => cp + 0x0050,
        0x0410..=0x042F => cp + 0x0020,
        _ => cp,
    }
}

/// Simple, length-preserving, idempotent Unicode/ASCII/Latin-1 casefold map.
///
/// Covers:
/// - ASCII uppercase (`'A'..='Z'`) -> `'a'..='z'`
/// - Latin-1 Supplement uppercase (`U+00C0..=U+00D6`, `U+00D8..=U+00DE`)
/// - Micro sign (`U+00B5`) -> Greek small letter mu (`U+03BC`)
/// - Latin capital letter Y with diaeresis (`U+0178`) -> `U+00FF`
/// - Basic Greek uppercase (`U+0391..=U+03A1`, `U+03A3..=U+03AB`) and final
///   sigma (`U+03C2`) -> `U+03C3`
/// - Basic Cyrillic uppercase (`U+0410..=U+042F`, `U+0400..=U+040F`)
///
/// Every mapping preserves UTF-8 encoded byte length and is idempotent
/// (`fold_char(fold_char(c)) == fold_char(c)`).
#[must_use]
pub const fn fold_char(ch: char) -> char {
    let folded = fold_codepoint(ch as u32);
    // Every mapped code point above is a known valid Unicode scalar value.
    match char::from_u32(folded) {
        Some(c) => c,
        None => ch,
    }
}

/// Decode the next UTF-8 scalar value strictly per RFC 3629 starting at `pos`.
fn decode_next_utf8_cp(bytes: &[u8], pos: usize) -> Result<(u32, usize), CasefoldError> {
    if pos >= bytes.len() {
        return Err(CasefoldError::InvalidUtf8);
    }
    let b0 = bytes[pos];
    if b0 < 0x80 {
        return Ok((u32::from(b0), 1));
    }
    let rem = bytes.len() - pos;
    if matches!(b0, 0xC2..=0xDF) {
        if rem < 2 {
            return Err(CasefoldError::InvalidUtf8);
        }
        let b1 = bytes[pos + 1];
        if (b1 & 0xC0) != 0x80 {
            return Err(CasefoldError::InvalidUtf8);
        }
        let cp = (u32::from(b0 & 0x1F) << 6) | u32::from(b1 & 0x3F);
        return Ok((cp, 2));
    }
    if matches!(b0, 0xE0..=0xEF) {
        if rem < 3 {
            return Err(CasefoldError::InvalidUtf8);
        }
        let b1 = bytes[pos + 1];
        let b2 = bytes[pos + 2];
        let b1_ok = if b0 == 0xE0 {
            matches!(b1, 0xA0..=0xBF)
        } else if b0 == 0xED {
            matches!(b1, 0x80..=0x9F)
        } else {
            (b1 & 0xC0) == 0x80
        };
        if !b1_ok || (b2 & 0xC0) != 0x80 {
            return Err(CasefoldError::InvalidUtf8);
        }
        let cp = (u32::from(b0 & 0x0F) << 12) | (u32::from(b1 & 0x3F) << 6) | u32::from(b2 & 0x3F);
        return Ok((cp, 3));
    }
    if matches!(b0, 0xF0..=0xF4) {
        if rem < 4 {
            return Err(CasefoldError::InvalidUtf8);
        }
        let b1 = bytes[pos + 1];
        let b2 = bytes[pos + 2];
        let b3 = bytes[pos + 3];
        let b1_ok = if b0 == 0xF0 {
            matches!(b1, 0x90..=0xBF)
        } else if b0 == 0xF4 {
            matches!(b1, 0x80..=0x8F)
        } else {
            (b1 & 0xC0) == 0x80
        };
        if !b1_ok || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80 {
            return Err(CasefoldError::InvalidUtf8);
        }
        let cp = (u32::from(b0 & 0x07) << 18)
            | (u32::from(b1 & 0x3F) << 12)
            | (u32::from(b2 & 0x3F) << 6)
            | u32::from(b3 & 0x3F);
        return Ok((cp, 4));
    }
    Err(CasefoldError::InvalidUtf8)
}

#[cfg(test)]
fn decode_next_utf8(bytes: &[u8]) -> Result<(char, usize), CasefoldError> {
    let (cp, len) = decode_next_utf8_cp(bytes, 0)?;
    let ch = char::from_u32(cp).ok_or(CasefoldError::InvalidUtf8)?;
    Ok((ch, len))
}

fn folded_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() > MAX_CASEFOLD_LEN || b.len() > MAX_CASEFOLD_LEN {
        return false;
    }
    let mut ia = 0usize;
    let mut ib = 0usize;
    while ia < a.len() && ib < b.len() {
        let (Ok((ca, na)), Ok((cb, nb))) = (decode_next_utf8_cp(a, ia), decode_next_utf8_cp(b, ib))
        else {
            return false;
        };
        if fold_codepoint(ca) != fold_codepoint(cb) {
            return false;
        }
        ia += na;
        ib += nb;
    }
    ia == a.len() && ib == b.len()
}

fn is_valid_foldable(input: &[u8]) -> bool {
    if input.len() > MAX_CASEFOLD_LEN {
        return false;
    }
    let mut idx = 0usize;
    while idx < input.len() {
        let Ok((_, n)) = decode_next_utf8_cp(input, idx) else {
            return false;
        };
        idx += n;
    }
    true
}

/// Normalize a single path component into caller-supplied buffer `out`.
///
/// Rejects components longer than [`MAX_CASEFOLD_LEN`] bytes before decoding,
/// rejects invalid UTF-8 fail-closed without panicking, and returns
/// [`CasefoldError::BufferTooSmall`] if `out` cannot hold the folded bytes.
pub fn fold_component_into(input: &[u8], out: &mut [u8]) -> Result<usize, CasefoldError> {
    if input.len() > MAX_CASEFOLD_LEN {
        return Err(CasefoldError::NameTooLong);
    }
    let mut read = 0usize;
    let mut written = 0usize;
    while read < input.len() {
        let (cp, consumed) = decode_next_utf8_cp(input, read)?;
        let folded = char::from_u32(fold_codepoint(cp)).ok_or(CasefoldError::InvalidUtf8)?;
        let need = folded.len_utf8();
        let next = written
            .checked_add(need)
            .ok_or(CasefoldError::NameTooLong)?;
        if next > MAX_CASEFOLD_LEN {
            return Err(CasefoldError::NameTooLong);
        }
        if next > out.len() {
            return Err(CasefoldError::BufferTooSmall);
        }
        let mut tmp = [0u8; 4];
        let encoded = folded.encode_utf8(&mut tmp).as_bytes();
        out[written..next].copy_from_slice(encoded);
        read += consumed;
        written = next;
    }
    Ok(written)
}

/// Compare two path component byte slices under `mode`.
///
/// In [`CaseSensitivity::Sensitive`] mode this performs exact byte comparison
/// without requiring valid UTF-8. In [`CaseSensitivity::Insensitive`] and
/// [`CaseSensitivity::Mixed`] modes, invalid UTF-8 or components exceeding
/// [`MAX_CASEFOLD_LEN`] fail closed by returning `false` unless both slices are
/// byte-identical in `Mixed` mode.
#[must_use]
pub fn names_equal_casefold(mode: CaseSensitivity, a: &[u8], b: &[u8]) -> bool {
    match mode {
        CaseSensitivity::Sensitive => a == b,
        CaseSensitivity::Mixed if a == b => true,
        CaseSensitivity::Insensitive | CaseSensitivity::Mixed => folded_eq(a, b),
    }
}

/// Resolve `target` against `entries` under `mode`.
///
/// - [`CaseSensitivity::Sensitive`] — returns [`CasefoldLookupResult::Exact`] on
///   the first exact byte match, or [`CasefoldLookupResult::NotFound`].
/// - [`CaseSensitivity::Insensitive`] — returns
///   [`CasefoldLookupResult::AmbiguousCollision`] if two or more entries fold to
///   `target` (including an exact entry alongside a case-variant entry);
///   otherwise returns [`CasefoldLookupResult::Exact`] if the unique match is
///   byte-identical, [`CasefoldLookupResult::FoldedMatch`] if it matched only
///   after folding, or [`CasefoldLookupResult::NotFound`].
/// - [`CaseSensitivity::Mixed`] — an exact byte match always takes priority over
///   folded matches regardless of slice order; otherwise a unique folded match
///   returns [`CasefoldLookupResult::FoldedMatch`] and two or more folded
///   matches return [`CasefoldLookupResult::AmbiguousCollision`].
///
/// Invalid UTF-8 or oversized names fail closed without panicking.
#[must_use]
pub fn lookup_entry_casefold(
    mode: CaseSensitivity,
    target: &[u8],
    entries: &[&[u8]],
) -> CasefoldLookupResult {
    if mode == CaseSensitivity::Sensitive {
        for (idx, entry) in entries.iter().enumerate() {
            if *entry == target {
                return CasefoldLookupResult::Exact(idx);
            }
        }
        return CasefoldLookupResult::NotFound;
    }

    let target_valid = is_valid_foldable(target);
    let mut folded_match: Option<(usize, bool)> = None;
    let mut ambiguous = false;

    for (idx, entry) in entries.iter().enumerate() {
        let is_exact = *entry == target;
        if mode == CaseSensitivity::Mixed && is_exact {
            return CasefoldLookupResult::Exact(idx);
        }

        if !target_valid {
            continue;
        }

        let is_folded_match = if is_exact {
            true
        } else {
            folded_eq(entry, target)
        };

        if is_folded_match {
            if folded_match.is_some() {
                ambiguous = true;
                if mode == CaseSensitivity::Insensitive {
                    return CasefoldLookupResult::AmbiguousCollision;
                }
            } else {
                folded_match = Some((idx, is_exact));
            }
        }
    }

    if ambiguous {
        CasefoldLookupResult::AmbiguousCollision
    } else if let Some((idx, is_exact)) = folded_match {
        if is_exact {
            CasefoldLookupResult::Exact(idx)
        } else {
            CasefoldLookupResult::FoldedMatch(idx)
        }
    } else {
        CasefoldLookupResult::NotFound
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fold_ascii_and_latin1() {
        let mut out = [0u8; MAX_CASEFOLD_LEN];
        let n = fold_component_into(b"System32", &mut out).unwrap();
        assert_eq!(&out[..n], b"system32");

        let latin_in = "CAFÉ-ÜBER-Straße-Ø-Þ-µ-Ÿ-Ω-Σ-ς-Д-Ѝ".as_bytes();
        let n = fold_component_into(latin_in, &mut out).unwrap();
        assert_eq!(
            core::str::from_utf8(&out[..n]).unwrap(),
            "café-über-straße-ø-þ-μ-ÿ-ω-σ-σ-д-ѝ"
        );
    }

    #[test]
    fn fold_rejects_invalid_utf8_and_oversized_and_small_buf() {
        let mut out = [0u8; MAX_CASEFOLD_LEN];
        assert_eq!(
            fold_component_into(&[0xff, 0xfe], &mut out),
            Err(CasefoldError::InvalidUtf8)
        );
        assert_eq!(
            fold_component_into(b"a\xc3", &mut out),
            Err(CasefoldError::InvalidUtf8)
        );

        let too_long = [b'A'; MAX_CASEFOLD_LEN + 1];
        assert_eq!(
            fold_component_into(&too_long, &mut out),
            Err(CasefoldError::NameTooLong)
        );

        let max_ok = [b'A'; MAX_CASEFOLD_LEN];
        assert_eq!(fold_component_into(&max_ok, &mut out), Ok(MAX_CASEFOLD_LEN));
        assert!(out.iter().all(|&b| b == b'a'));

        let mut tiny = [0u8; 3];
        assert_eq!(
            fold_component_into(b"ABCD", &mut tiny),
            Err(CasefoldError::BufferTooSmall)
        );
    }

    #[test]
    fn fold_is_idempotent_across_bmp_and_samples() {
        for cp in 0u32..=0x0500 {
            if let Some(ch) = char::from_u32(cp) {
                let once = fold_char(ch);
                let twice = fold_char(once);
                assert_eq!(once, twice, "non-idempotent fold at U+{cp:04X}");
                assert_eq!(
                    ch.len_utf8(),
                    once.len_utf8(),
                    "length change at U+{cp:04X}"
                );
            }
        }

        let samples: &[&[u8]] = &[
            b"",
            b"Windows",
            "Program Files (x86)/ÉCOLE".as_bytes(),
            "Ελληνικά".as_bytes(),
            "Кириллица".as_bytes(),
        ];
        let mut b1 = [0u8; MAX_CASEFOLD_LEN];
        let mut b2 = [0u8; MAX_CASEFOLD_LEN];
        for sample in samples {
            let n1 = fold_component_into(sample, &mut b1).unwrap();
            let n2 = fold_component_into(&b1[..n1], &mut b2).unwrap();
            assert_eq!(&b1[..n1], &b2[..n2]);
        }
    }

    #[test]
    fn names_equal_semantics() {
        assert!(!names_equal_casefold(
            CaseSensitivity::Sensitive,
            b"Foo",
            b"foo"
        ));
        assert!(names_equal_casefold(
            CaseSensitivity::Sensitive,
            b"\xff",
            b"\xff"
        ));
        assert!(names_equal_casefold(
            CaseSensitivity::Insensitive,
            "Café".as_bytes(),
            "CAFÉ".as_bytes()
        ));
        assert!(!names_equal_casefold(
            CaseSensitivity::Insensitive,
            b"\xff",
            b"\xff"
        ));
        assert!(names_equal_casefold(CaseSensitivity::Mixed, b"Foo", b"foo"));
        assert!(names_equal_casefold(
            CaseSensitivity::Mixed,
            b"\xff",
            b"\xff"
        ));
        let long = [b'a'; MAX_CASEFOLD_LEN + 1];
        assert!(!names_equal_casefold(
            CaseSensitivity::Insensitive,
            &long,
            &long
        ));
    }

    #[test]
    fn lookup_sensitive_insensitive_mixed_and_collisions() {
        let entries: &[&[u8]] = &[b"README.md", b"readme.md", b"Makefile"];

        assert_eq!(
            lookup_entry_casefold(CaseSensitivity::Sensitive, b"readme.md", entries),
            CasefoldLookupResult::Exact(1)
        );
        assert_eq!(
            lookup_entry_casefold(CaseSensitivity::Sensitive, b"makefile", entries),
            CasefoldLookupResult::NotFound
        );

        assert_eq!(
            lookup_entry_casefold(CaseSensitivity::Insensitive, b"makefile", entries),
            CasefoldLookupResult::FoldedMatch(2)
        );
        assert_eq!(
            lookup_entry_casefold(CaseSensitivity::Insensitive, b"Makefile", entries),
            CasefoldLookupResult::Exact(2)
        );
        assert_eq!(
            lookup_entry_casefold(CaseSensitivity::Insensitive, b"readme.md", entries),
            CasefoldLookupResult::AmbiguousCollision
        );

        // Mixed gives exact match priority even when a folded variant appears earlier.
        assert_eq!(
            lookup_entry_casefold(CaseSensitivity::Mixed, b"readme.md", entries),
            CasefoldLookupResult::Exact(1)
        );
        // Mixed rejects ambiguity when no exact match exists.
        assert_eq!(
            lookup_entry_casefold(CaseSensitivity::Mixed, b"Readme.MD", entries),
            CasefoldLookupResult::AmbiguousCollision
        );
        assert_eq!(
            lookup_entry_casefold(CaseSensitivity::Mixed, b"makefile", entries),
            CasefoldLookupResult::FoldedMatch(2)
        );
        assert_eq!(
            lookup_entry_casefold(CaseSensitivity::Mixed, b"missing", entries),
            CasefoldLookupResult::NotFound
        );

        // Exact match in Mixed still wins even when two other folded variants appear first.
        let tri: &[&[u8]] = &[b"FOO", b"Foo", b"foo"];
        assert_eq!(
            lookup_entry_casefold(CaseSensitivity::Mixed, b"foo", tri),
            CasefoldLookupResult::Exact(2)
        );
        assert_eq!(
            lookup_entry_casefold(CaseSensitivity::Insensitive, b"foo", tri),
            CasefoldLookupResult::AmbiguousCollision
        );

        // Invalid UTF-8 target fails closed in Insensitive; exact match still works in Mixed/Sensitive.
        let raw_entries: &[&[u8]] = &[b"\xff", b"ok"];
        assert_eq!(
            lookup_entry_casefold(CaseSensitivity::Insensitive, b"\xff", raw_entries),
            CasefoldLookupResult::NotFound
        );
        assert_eq!(
            lookup_entry_casefold(CaseSensitivity::Mixed, b"\xff", raw_entries),
            CasefoldLookupResult::Exact(0)
        );
    }

    #[test]
    fn utf8_decoder_matches_core_on_edge_cases() {
        let invalid: &[&[u8]] = &[
            &[0x80],                   // stray continuation
            &[0xC0, 0xAF],             // overlong 2-byte '/'
            &[0xC1, 0xBF],             // overlong 2-byte
            &[0xE0, 0x9F, 0xBF],       // overlong 3-byte
            &[0xED, 0xA0, 0x80],       // UTF-16 surrogate U+D800
            &[0xED, 0xBF, 0xBF],       // UTF-16 surrogate U+DFFF
            &[0xF0, 0x8F, 0xBF, 0xBF], // overlong 4-byte
            &[0xF4, 0x90, 0x80, 0x80], // > U+10FFFF
            &[0xF5, 0x80, 0x80, 0x80], // > U+10FFFF
            &[0xE2, 0x82],             // truncated 3-byte
            &[0xF0, 0x9F, 0x98],       // truncated 4-byte
        ];
        for bytes in invalid {
            assert!(core::str::from_utf8(bytes).is_err());
            assert_eq!(decode_next_utf8(bytes), Err(CasefoldError::InvalidUtf8));
        }

        let valid: &[&str] = &[
            "a",
            "é",
            "€",
            "😀",
            "\u{0080}",
            "\u{07FF}",
            "\u{0800}",
            "\u{D7FF}",
            "\u{E000}",
            "\u{FFFF}",
            "\u{10000}",
            "\u{10FFFF}",
        ];
        for s in valid {
            let expected = s.chars().next().unwrap();
            assert_eq!(decode_next_utf8(s.as_bytes()), Ok((expected, s.len())));
        }
    }
}
