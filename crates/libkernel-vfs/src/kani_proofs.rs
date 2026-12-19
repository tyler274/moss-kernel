//! Zero-escape bounded Kani CBMC harnesses for `libkernel-vfs` casefold helpers.
//!
//! All symbolic inputs are bounded by construction without `kani::assume`.

use crate::casefold::{
    CaseSensitivity, CasefoldError, CasefoldLookupResult, MAX_CASEFOLD_LEN, fold_char,
    fold_component_into, lookup_entry_casefold,
};

fn sym_ascii_alpha_byte() -> u8 {
    // Zero-division bitmask covering all 26 ASCII letters in upper/lower case.
    let raw = kani::any::<u8>() & 0x1F;
    let idx = if raw < 26 { raw } else { raw - 26 };
    if kani::any::<bool>() {
        b'A' + idx
    } else {
        b'a' + idx
    }
}

#[kani::proof]
fn kani_fold_char_idempotent_and_len_preserving() {
    let raw: u32 = kani::any();
    if let Some(ch) = char::from_u32(raw) {
        let once = fold_char(ch);
        let twice = fold_char(once);
        assert_eq!(once, twice);
        assert_eq!(ch.len_utf8(), once.len_utf8());
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_fold_component_into_idempotent_bounded() {
    let raw: [u8; 4] = [
        sym_ascii_alpha_byte(),
        sym_ascii_alpha_byte(),
        sym_ascii_alpha_byte(),
        sym_ascii_alpha_byte(),
    ];
    let mut out1 = [0u8; 4];
    let mut out2 = [0u8; 4];

    match fold_component_into(&raw, &mut out1) {
        Ok(n1) => {
            assert_eq!(n1, raw.len());
            assert!(n1 <= MAX_CASEFOLD_LEN);
            let n2 =
                fold_component_into(&out1[..n1], &mut out2).expect("folded output stays valid");
            assert_eq!(n1, n2);
            assert_eq!(out1[..n1], out2[..n2]);
        }
        Err(CasefoldError::InvalidUtf8) => {}
        Err(_) => unreachable!("4-byte ASCII input with 4-byte buffer cannot overflow"),
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn kani_mixed_exact_match_priority() {
    let e0 = [sym_ascii_alpha_byte()];
    let e1 = [sym_ascii_alpha_byte()];
    let e2 = [sym_ascii_alpha_byte()];
    let target = [sym_ascii_alpha_byte()];
    let entries: [&[u8]; 3] = [&e0, &e1, &e2];

    let result = lookup_entry_casefold(CaseSensitivity::Mixed, &target, &entries);

    let first_exact = if e0 == target {
        Some(0)
    } else if e1 == target {
        Some(1)
    } else if e2 == target {
        Some(2)
    } else {
        None
    };

    if let Some(idx) = first_exact {
        assert_eq!(result, CasefoldLookupResult::Exact(idx));
    } else {
        assert!(!matches!(result, CasefoldLookupResult::Exact(_)));
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_sensitive_exact_only() {
    let e0 = [sym_ascii_alpha_byte()];
    let e1 = [sym_ascii_alpha_byte()];
    let target = [sym_ascii_alpha_byte()];
    let entries: [&[u8]; 2] = [&e0, &e1];

    let sens = lookup_entry_casefold(CaseSensitivity::Sensitive, &target, &entries);
    if e0 == target {
        assert_eq!(sens, CasefoldLookupResult::Exact(0));
    } else if e1 == target {
        assert_eq!(sens, CasefoldLookupResult::Exact(1));
    } else {
        assert_eq!(sens, CasefoldLookupResult::NotFound);
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_insensitive_collision_rejection() {
    let e0 = [sym_ascii_alpha_byte()];
    let e1 = [sym_ascii_alpha_byte()];
    let target = [sym_ascii_alpha_byte()];
    let entries: [&[u8]; 2] = [&e0, &e1];

    let m0 = fold_char(e0[0] as char) == fold_char(target[0] as char);
    let m1 = fold_char(e1[0] as char) == fold_char(target[0] as char);
    let exact0 = e0 == target;
    let exact1 = e1 == target;

    let ins = lookup_entry_casefold(CaseSensitivity::Insensitive, &target, &entries);
    if m0 && m1 {
        assert_eq!(ins, CasefoldLookupResult::AmbiguousCollision);
    } else if m0 {
        assert_eq!(
            ins,
            if exact0 {
                CasefoldLookupResult::Exact(0)
            } else {
                CasefoldLookupResult::FoldedMatch(0)
            }
        );
    } else if m1 {
        assert_eq!(
            ins,
            if exact1 {
                CasefoldLookupResult::Exact(1)
            } else {
                CasefoldLookupResult::FoldedMatch(1)
            }
        );
    } else {
        assert_eq!(ins, CasefoldLookupResult::NotFound);
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_mixed_collision_rejection() {
    let e0 = [sym_ascii_alpha_byte()];
    let e1 = [sym_ascii_alpha_byte()];
    let target = [sym_ascii_alpha_byte()];
    let entries: [&[u8]; 2] = [&e0, &e1];

    let m0 = fold_char(e0[0] as char) == fold_char(target[0] as char);
    let m1 = fold_char(e1[0] as char) == fold_char(target[0] as char);
    let exact0 = e0 == target;
    let exact1 = e1 == target;

    let mix = lookup_entry_casefold(CaseSensitivity::Mixed, &target, &entries);
    if exact0 {
        assert_eq!(mix, CasefoldLookupResult::Exact(0));
    } else if exact1 {
        assert_eq!(mix, CasefoldLookupResult::Exact(1));
    } else if m0 && m1 {
        assert_eq!(mix, CasefoldLookupResult::AmbiguousCollision);
    } else if m0 {
        assert_eq!(mix, CasefoldLookupResult::FoldedMatch(0));
    } else if m1 {
        assert_eq!(mix, CasefoldLookupResult::FoldedMatch(1));
    } else {
        assert_eq!(mix, CasefoldLookupResult::NotFound);
    }
}
