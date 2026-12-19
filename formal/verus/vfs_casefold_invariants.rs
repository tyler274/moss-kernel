//! Formal Verus SMT invariants for VFS and Moss-ZFS casefold normalization and lookup.
//!
//! Mirrors `libkernel_vfs::casefold` and `moss_zfs::casefold` with zero `assume`,
//! zero `admit`, and zero `external_body` escapes.
use vstd::prelude::*;

verus! {

/// Exact code-point mirror of `fold_char`.
pub open spec fn fold_cp(cp: u32) -> u32 {
    if 0x0041 <= cp && cp <= 0x005A {
        (cp + 0x0020) as u32
    } else if cp == 0x00B5 {
        0x03BC
    } else if (0x00C0 <= cp && cp <= 0x00D6) || (0x00D8 <= cp && cp <= 0x00DE) {
        (cp + 0x0020) as u32
    } else if cp == 0x0178 {
        0x00FF
    } else if (0x0391 <= cp && cp <= 0x03A1) || (0x03A3 <= cp && cp <= 0x03AB) {
        (cp + 0x0020) as u32
    } else if cp == 0x03C2 {
        0x03C3
    } else if 0x0400 <= cp && cp <= 0x040F {
        (cp + 0x0050) as u32
    } else if 0x0410 <= cp && cp <= 0x042F {
        (cp + 0x0020) as u32
    } else {
        cp
    }
}

/// UTF-8 encoded byte length class for a Unicode scalar value.
pub open spec fn utf8_len(cp: u32) -> nat {
    if cp <= 0x7F {
        1
    } else if cp <= 0x7FF {
        2
    } else if cp <= 0xFFFF {
        3
    } else {
        4
    }
}

pub proof fn fold_cp_idempotent(cp: u32)
    ensures
        fold_cp(fold_cp(cp)) == fold_cp(cp),
{
}

pub proof fn fold_cp_preserves_utf8_len(cp: u32)
    ensures
        utf8_len(fold_cp(cp)) == utf8_len(cp),
{
}

pub open spec fn fold_seq(s: Seq<u32>) -> Seq<u32> {
    Seq::new(s.len(), |i: int| fold_cp(s[i]))
}

pub proof fn fold_seq_idempotent(s: Seq<u32>)
    ensures
        fold_seq(fold_seq(s)) == fold_seq(s),
{
    assert forall|i: int| 0 <= i < s.len() implies
        fold_seq(fold_seq(s))[i] == fold_seq(s)[i]
    by {
        fold_cp_idempotent(s[i]);
    }
    assert(fold_seq(fold_seq(s)) =~= fold_seq(s));
}

#[derive(PartialEq, Eq)]
pub enum Mode {
    Sensitive,
    Insensitive,
    Mixed,
}

#[derive(PartialEq, Eq)]
pub enum LookupResult {
    Exact(int),
    FoldedMatch(int),
    AmbiguousCollision,
    NotFound,
}

pub open spec fn sensitive_scan(
    target: Seq<u32>,
    entries: Seq<Seq<u32>>,
    idx: nat,
) -> LookupResult
    decreases entries.len() - idx,
{
    if idx >= entries.len() {
        LookupResult::NotFound
    } else if entries[idx as int] == target {
        LookupResult::Exact(idx as int)
    } else {
        sensitive_scan(target, entries, idx + 1)
    }
}

pub open spec fn finish_fold(first: Option<(int, bool)>, ambiguous: bool) -> LookupResult {
    if ambiguous {
        LookupResult::AmbiguousCollision
    } else {
        match first {
            Some((idx, is_exact)) => {
                if is_exact {
                    LookupResult::Exact(idx)
                } else {
                    LookupResult::FoldedMatch(idx)
                }
            }
            None => LookupResult::NotFound,
        }
    }
}

pub open spec fn fold_scan(
    mode: Mode,
    target: Seq<u32>,
    entries: Seq<Seq<u32>>,
    idx: nat,
    first: Option<(int, bool)>,
    ambiguous: bool,
) -> LookupResult
    decreases entries.len() - idx,
{
    if idx >= entries.len() {
        finish_fold(first, ambiguous)
    } else {
        let e = entries[idx as int];
        let is_exact = e == target;
        if mode == Mode::Mixed && is_exact {
            LookupResult::Exact(idx as int)
        } else {
            let is_folded = fold_seq(e) == fold_seq(target);
            if is_folded {
                if first.is_some() {
                    if mode == Mode::Insensitive {
                        LookupResult::AmbiguousCollision
                    } else {
                        fold_scan(mode, target, entries, idx + 1, first, true)
                    }
                } else {
                    fold_scan(mode, target, entries, idx + 1, Some((idx as int, is_exact)), ambiguous)
                }
            } else {
                fold_scan(mode, target, entries, idx + 1, first, ambiguous)
            }
        }
    }
}

pub open spec fn lookup(mode: Mode, target: Seq<u32>, entries: Seq<Seq<u32>>) -> LookupResult {
    if mode == Mode::Sensitive {
        sensitive_scan(target, entries, 0)
    } else {
        fold_scan(mode, target, entries, 0, None, false)
    }
}

proof fn sensitive_scan_spec(target: Seq<u32>, entries: Seq<Seq<u32>>, idx: nat)
    ensures
        match sensitive_scan(target, entries, idx) {
            LookupResult::Exact(k) => {
                idx as int <= k < entries.len() as int
                    && entries[k] == target
                    && forall|j: int| idx as int <= j < k ==> entries[j] != target
            }
            LookupResult::NotFound => {
                forall|j: int| idx as int <= j < entries.len() as int ==> entries[j] != target
            }
            _ => false,
        },
    decreases entries.len() - idx,
{
    if idx < entries.len() && entries[idx as int] != target {
        sensitive_scan_spec(target, entries, idx + 1);
    }
}

pub proof fn sensitive_exact_only(target: Seq<u32>, entries: Seq<Seq<u32>>)
    ensures
        match lookup(Mode::Sensitive, target, entries) {
            LookupResult::Exact(k) => {
                0 <= k < entries.len() as int
                    && entries[k] == target
                    && forall|j: int| 0 <= j < k ==> entries[j] != target
            }
            LookupResult::NotFound => {
                forall|j: int| 0 <= j < entries.len() as int ==> entries[j] != target
            }
            _ => false,
        },
{
    sensitive_scan_spec(target, entries, 0);
}

proof fn mixed_scan_exact_priority(
    target: Seq<u32>,
    entries: Seq<Seq<u32>>,
    idx: nat,
    first: Option<(int, bool)>,
    ambiguous: bool,
    hit: int,
)
    requires
        idx as int <= hit < entries.len() as int,
        entries[hit] == target,
    ensures
        match fold_scan(Mode::Mixed, target, entries, idx, first, ambiguous) {
            LookupResult::Exact(k) => {
                idx as int <= k <= hit
                    && entries[k] == target
                    && forall|j: int| idx as int <= j < k ==> entries[j] != target
            }
            _ => false,
        },
    decreases entries.len() - idx,
{
    if entries[idx as int] != target {
        let e = entries[idx as int];
        if fold_seq(e) == fold_seq(target) {
            if first.is_some() {
                mixed_scan_exact_priority(target, entries, idx + 1, first, true, hit);
            } else {
                mixed_scan_exact_priority(
                    target,
                    entries,
                    idx + 1,
                    Some((idx as int, false)),
                    ambiguous,
                    hit,
                );
            }
        } else {
            mixed_scan_exact_priority(target, entries, idx + 1, first, ambiguous, hit);
        }
    }
}

/// In `Mixed` mode, any exact match strictly preempts earlier folded matches and collisions.
pub proof fn mixed_exact_priority(
    target: Seq<u32>,
    entries: Seq<Seq<u32>>,
    hit: int,
)
    requires
        0 <= hit < entries.len() as int,
        entries[hit] == target,
    ensures
        match lookup(Mode::Mixed, target, entries) {
            LookupResult::Exact(k) => {
                0 <= k <= hit
                    && entries[k] == target
                    && forall|j: int| 0 <= j < k ==> entries[j] != target
            }
            _ => false,
        },
{
    mixed_scan_exact_priority(target, entries, 0, None, false, hit);
}

proof fn fold_scan_collision_one_more(
    mode: Mode,
    target: Seq<u32>,
    entries: Seq<Seq<u32>>,
    idx: nat,
    first: Option<(int, bool)>,
    ambiguous: bool,
    hit: int,
)
    requires
        mode != Mode::Sensitive,
        first.is_some(),
        idx as int <= hit < entries.len() as int,
        fold_seq(entries[hit]) == fold_seq(target),
        mode == Mode::Mixed ==> forall|k: int| idx as int <= k < entries.len() as int ==> entries[k] != target,
    ensures
        fold_scan(mode, target, entries, idx, first, ambiguous) == LookupResult::AmbiguousCollision,
    decreases entries.len() - idx,
{
    if fold_seq(entries[idx as int]) == fold_seq(target) {
        if mode == Mode::Mixed {
            fold_scan_ambiguous_persists(mode, target, entries, idx + 1, first);
        }
    } else {
        fold_scan_collision_one_more(mode, target, entries, idx + 1, first, ambiguous, hit);
    }
}

proof fn fold_scan_ambiguous_persists(
    mode: Mode,
    target: Seq<u32>,
    entries: Seq<Seq<u32>>,
    idx: nat,
    first: Option<(int, bool)>,
)
    requires
        mode == Mode::Mixed,
        forall|k: int| idx as int <= k < entries.len() as int ==> entries[k] != target,
    ensures
        fold_scan(mode, target, entries, idx, first, true) == LookupResult::AmbiguousCollision,
    decreases entries.len() - idx,
{
    if idx < entries.len() {
        let e = entries[idx as int];
        if fold_seq(e) == fold_seq(target) {
            if first.is_some() {
                fold_scan_ambiguous_persists(mode, target, entries, idx + 1, first);
            } else {
                fold_scan_ambiguous_persists(mode, target, entries, idx + 1, Some((idx as int, false)));
            }
        } else {
            fold_scan_ambiguous_persists(mode, target, entries, idx + 1, first);
        }
    }
}

proof fn fold_scan_collision_two(
    mode: Mode,
    target: Seq<u32>,
    entries: Seq<Seq<u32>>,
    idx: nat,
    i: int,
    j: int,
)
    requires
        mode != Mode::Sensitive,
        idx as int <= i < j < entries.len() as int,
        fold_seq(entries[i]) == fold_seq(target),
        fold_seq(entries[j]) == fold_seq(target),
        mode == Mode::Mixed ==> forall|k: int| idx as int <= k < entries.len() as int ==> entries[k] != target,
    ensures
        fold_scan(mode, target, entries, idx, None, false) == LookupResult::AmbiguousCollision,
    decreases entries.len() - idx,
{
    if fold_seq(entries[idx as int]) == fold_seq(target) {
        fold_scan_collision_one_more(
            mode,
            target,
            entries,
            idx + 1,
            Some((idx as int, entries[idx as int] == target)),
            false,
            j,
        );
    } else {
        fold_scan_collision_two(mode, target, entries, idx + 1, i, j);
    }
}

/// In `Insensitive` mode, any two distinct indices folding to `target` yield `AmbiguousCollision`.
pub proof fn insensitive_collision_sound(
    target: Seq<u32>,
    entries: Seq<Seq<u32>>,
    i: int,
    j: int,
)
    requires
        0 <= i < j < entries.len() as int,
        fold_seq(entries[i]) == fold_seq(target),
        fold_seq(entries[j]) == fold_seq(target),
    ensures
        lookup(Mode::Insensitive, target, entries) == LookupResult::AmbiguousCollision,
{
    fold_scan_collision_two(Mode::Insensitive, target, entries, 0, i, j);
}

/// In `Mixed` mode without an exact match, any two distinct folded matches yield `AmbiguousCollision`.
pub proof fn mixed_collision_sound_without_exact(
    target: Seq<u32>,
    entries: Seq<Seq<u32>>,
    i: int,
    j: int,
)
    requires
        0 <= i < j < entries.len() as int,
        fold_seq(entries[i]) == fold_seq(target),
        fold_seq(entries[j]) == fold_seq(target),
        forall|k: int| 0 <= k < entries.len() as int ==> entries[k] != target,
    ensures
        lookup(Mode::Mixed, target, entries) == LookupResult::AmbiguousCollision,
{
    fold_scan_collision_two(Mode::Mixed, target, entries, 0, i, j);
}

}
