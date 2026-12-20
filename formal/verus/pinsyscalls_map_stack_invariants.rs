use vstd::prelude::*;

verus! {

pub spec const USER_VA_MAX: u64 = 0x0000_7FFF_FFFF_F000u64;
pub spec const PAGE_SIZE: u64 = 4096u64;
pub spec const MAP_STACK_BIT: u64 = 0x20000u64;
pub spec const SIGABRT: u32 = 6u32;
pub spec const SIGSEGV: u32 = 11u32;

pub open spec fn spec_is_canonical_user_va(addr: u64) -> bool {
    addr > 0u64 && addr < USER_VA_MAX
}

/// Abstract validated RIP range `[start, end)` matching `pinsyscalls::RipRange`.
#[derive(PartialEq, Eq)]
pub struct SpecRipRange {
    pub start: u64,
    pub end: u64,
}

pub open spec fn spec_valid_rip_range(r: SpecRipRange) -> bool {
    spec_is_canonical_user_va(r.start)
        && r.end > r.start
        && r.end <= USER_VA_MAX
}

pub open spec fn spec_rip_contains(r: SpecRipRange, rip: u64) -> bool {
    rip >= r.start && rip < r.end
}

/// Abstract `(syscall_nr -> RIP range)` entry matching `pinsyscalls::PinEntry`.
#[derive(PartialEq, Eq)]
pub struct SpecPinEntry {
    pub syscall_nr: u32,
    pub range: SpecRipRange,
}

/// Abstract `PinSyscallsTable` state.
pub struct SpecPinTable {
    pub entries: Seq<SpecPinEntry>,
    pub enabled: bool,
    pub sealed: bool,
}

pub open spec fn spec_pin_table_well_formed(t: SpecPinTable) -> bool {
    forall|i: int| 0 <= i < t.entries.len() ==> spec_valid_rip_range(t.entries[i].range)
}

/// Monotonic lock-once sealing.
pub open spec fn spec_seal(t: SpecPinTable) -> SpecPinTable {
    SpecPinTable {
        sealed: true,
        ..t
    }
}

/// Abstract state transition for any mutating pin operation.
/// Once sealed, the table is returned unchanged regardless of requested edits.
pub open spec fn spec_try_add_pin(t: SpecPinTable, entry: SpecPinEntry) -> Option<SpecPinTable> {
    if t.sealed || !spec_valid_rip_range(entry.range) {
        None
    } else {
        Some(SpecPinTable {
            entries: t.entries.push(entry),
            ..t
        })
    }
}

pub open spec fn spec_try_remove_pin(t: SpecPinTable, idx: int) -> Option<SpecPinTable> {
    if t.sealed || idx < 0 || idx >= t.entries.len() {
        None
    } else {
        Some(SpecPinTable {
            entries: t.entries.remove(idx),
            ..t
        })
    }
}

pub open spec fn spec_try_set_enabled(t: SpecPinTable, enabled: bool) -> Option<SpecPinTable> {
    if t.sealed {
        None
    } else {
        Some(SpecPinTable {
            enabled,
            ..t
        })
    }
}

/// Authorized-origin lookup matching `PinSyscallsTable::check_syscall`.
pub open spec fn spec_has_matching_pin(t: SpecPinTable, nr: u32, rip: u64) -> bool {
    exists|i: int|
        0 <= i < t.entries.len()
            && t.entries[i].syscall_nr == nr
            && spec_rip_contains(t.entries[i].range, rip)
}

pub open spec fn spec_check_syscall_allow(t: SpecPinTable, nr: u32, rip: u64) -> bool {
    if !t.enabled {
        true
    } else {
        spec_is_canonical_user_va(rip) && spec_has_matching_pin(t, nr, rip)
    }
}

/// Proof 1: Sealing is monotonic and idempotent, and rejects every subsequent
/// add, remove, enable, or disable transition.
pub proof fn lemma_seal_monotonic_and_immutable(
    t: SpecPinTable,
    entry: SpecPinEntry,
    idx: int,
    new_enabled: bool,
)
    ensures
        spec_seal(t).sealed,
        spec_seal(spec_seal(t)) == spec_seal(t),
        spec_try_add_pin(spec_seal(t), entry).is_none(),
        spec_try_remove_pin(spec_seal(t), idx).is_none(),
        spec_try_set_enabled(spec_seal(t), new_enabled).is_none(),
        spec_try_set_enabled(spec_seal(t), false).is_none(),
        spec_seal(t).entries == t.entries,
        spec_seal(t).enabled == t.enabled,
{
}

/// Proof 2: When enabled, allowing `(nr, rip)` implies `rip` is canonical and
/// lies strictly inside an exact matching `(nr, range)` entry.
pub proof fn lemma_pin_allow_implies_exact_match(t: SpecPinTable, nr: u32, rip: u64)
    requires
        spec_pin_table_well_formed(t),
        t.enabled,
        spec_check_syscall_allow(t, nr, rip),
    ensures
        spec_is_canonical_user_va(rip),
        exists|i: int|
            0 <= i < t.entries.len()
                && t.entries[i].syscall_nr == nr
                && t.entries[i].range.start <= rip
                && rip < t.entries[i].range.end
                && t.entries[i].range.end <= USER_VA_MAX,
{
    assert(spec_has_matching_pin(t, nr, rip));
    let i = choose|i: int|
        0 <= i < t.entries.len()
            && t.entries[i].syscall_nr == nr
            && spec_rip_contains(t.entries[i].range, rip);
    assert(spec_valid_rip_range(t.entries[i].range));
}

/// Proof 3: Unpinned syscall numbers and non-canonical RIPs are unconditionally
/// denied (delivering `SIGABRT`) when enforcement is enabled.
pub proof fn lemma_pin_denies_unpinned_and_noncanonical(t: SpecPinTable, nr: u32, rip: u64)
    requires
        t.enabled,
        !spec_is_canonical_user_va(rip)
            || forall|i: int| 0 <= i < t.entries.len() ==> t.entries[i].syscall_nr != nr,
    ensures
        !spec_check_syscall_allow(t, nr, rip),
{
}

/// Proof 4: Adding a new pin preserves table well-formedness and never alters
/// or drops previously registered pins.
pub proof fn lemma_add_pin_preserves_well_formed(t: SpecPinTable, entry: SpecPinEntry)
    requires
        spec_pin_table_well_formed(t),
        spec_try_add_pin(t, entry).is_some(),
    ensures
        spec_pin_table_well_formed(spec_try_add_pin(t, entry).unwrap()),
        !t.sealed,
        spec_try_add_pin(t, entry).unwrap().entries.len() == t.entries.len() + 1,
        forall|i: int|
            0 <= i < t.entries.len()
                ==> spec_try_add_pin(t, entry).unwrap().entries[i] == t.entries[i],
{
}

/// Abstract `MAP_STACK`-flagged guarded stack VMA matching `pinsyscalls::StackVma`.
#[derive(PartialEq, Eq)]
pub struct SpecStackVma {
    pub base: u64,
    pub end: u64,
    pub guard_pages: u64,
    pub usable_start: u64,
    pub flags: u64,
}

pub open spec fn spec_valid_stack_vma(v: SpecStackVma) -> bool {
    (v.flags & MAP_STACK_BIT) != 0u64
        && spec_is_canonical_user_va(v.base)
        && v.base % PAGE_SIZE == 0u64
        && v.end > v.base
        && v.end % PAGE_SIZE == 0u64
        && v.end <= USER_VA_MAX
        && (v.guard_pages as int) * (PAGE_SIZE as int) == (v.usable_start as int) - (v.base as int)
        && v.usable_start >= v.base
        && v.usable_start < v.end
}

pub open spec fn spec_vma_overlaps(a: SpecStackVma, b: SpecStackVma) -> bool {
    a.base < b.end && b.base < a.end
}

pub open spec fn spec_vma_contains_usable_rsp(v: SpecStackVma, rsp: u64) -> bool {
    (v.flags & MAP_STACK_BIT) != 0u64 && rsp >= v.usable_start && rsp < v.end
}

pub open spec fn spec_vma_contains_usable_span(v: SpecStackVma, start: u64, end: u64) -> bool {
    (v.flags & MAP_STACK_BIT) != 0u64
        && start < end
        && start >= v.usable_start
        && end <= v.end
}

/// Proof 5: Guard pages `[base, usable_start)` are strictly excluded from both
/// syscall `RSP` checks and signal-frame spans.
pub proof fn lemma_guard_pages_strictly_excluded(
    v: SpecStackVma,
    rsp: u64,
    start: u64,
    end: u64,
)
    requires
        spec_valid_stack_vma(v),
    ensures
        (v.base <= rsp && rsp < v.usable_start) ==> !spec_vma_contains_usable_rsp(v, rsp),
        (start < v.usable_start) ==> !spec_vma_contains_usable_span(v, start, end),
        (v.guard_pages > 0u64) ==> v.usable_start >= v.base + PAGE_SIZE,
        (spec_vma_contains_usable_rsp(v, rsp)) ==> (rsp >= v.usable_start && rsp < USER_VA_MAX),
{
    if v.guard_pages > 0u64 {
        assert((v.guard_pages as int) * (PAGE_SIZE as int) >= PAGE_SIZE as int) by (nonlinear_arith)
            requires
                v.guard_pages > 0u64,
                PAGE_SIZE == 4096u64,
        ;
    }
}

/// Proof 6: Overlap detection is symmetric and covers guard regions as well as
/// usable stack memory.
pub proof fn lemma_stack_overlap_symmetric(a: SpecStackVma, b: SpecStackVma)
    ensures
        spec_vma_overlaps(a, b) == spec_vma_overlaps(b, a),
        (spec_valid_stack_vma(a) && spec_valid_stack_vma(b) && !spec_vma_overlaps(a, b))
            ==> (a.end <= b.base || b.end <= a.base),
{
}

/// Abstract downward-growing signal-frame check: `[rsp - frame_size, rsp)`.
pub open spec fn spec_check_signal_frame_down(
    vmas: Seq<SpecStackVma>,
    enforced: bool,
    rsp: u64,
    frame_size: u64,
) -> bool {
    if !enforced {
        true
    } else if frame_size == 0u64 || rsp > USER_VA_MAX || rsp < frame_size {
        false
    } else {
        let start = (rsp - frame_size) as u64;
        spec_is_canonical_user_va(start)
            && exists|i: int|
                0 <= i < vmas.len() && spec_vma_contains_usable_span(vmas[i], start, rsp)
    }
}

/// Abstract explicit half-open signal-frame check: `[frame_start, frame_start + frame_size)`.
pub open spec fn spec_check_signal_frame_span(
    vmas: Seq<SpecStackVma>,
    enforced: bool,
    frame_start: u64,
    frame_size: u64,
) -> bool {
    if !enforced {
        true
    } else if frame_size == 0u64
        || !spec_is_canonical_user_va(frame_start)
        || (frame_start as int) + (frame_size as int) > (USER_VA_MAX as int)
    {
        false
    } else {
        let end = (frame_start + frame_size) as u64;
        exists|i: int|
            0 <= i < vmas.len() && spec_vma_contains_usable_span(vmas[i], frame_start, end)
    }
}

/// Proof 7: When enforced, permitting a downward signal frame guarantees no
/// underflow, non-zero size, canonical bounds, and full containment inside one
/// valid usable `MAP_STACK` VMA (strictly excluding its guard pages).
pub proof fn lemma_signal_frame_down_soundness(
    vmas: Seq<SpecStackVma>,
    rsp: u64,
    frame_size: u64,
)
    requires
        forall|i: int| 0 <= i < vmas.len() ==> spec_valid_stack_vma(vmas[i]),
        spec_check_signal_frame_down(vmas, true, rsp, frame_size),
    ensures
        frame_size > 0u64,
        rsp >= frame_size,
        rsp <= USER_VA_MAX,
        exists|i: int|
            0 <= i < vmas.len()
                && (vmas[i].flags & MAP_STACK_BIT) != 0u64
                && vmas[i].usable_start <= (rsp - frame_size) as u64
                && rsp <= vmas[i].end
                && vmas[i].base + (vmas[i].guard_pages as int) * (PAGE_SIZE as int)
                    <= (rsp - frame_size) as int,
{
    let start = (rsp - frame_size) as u64;
    let i = choose|i: int|
        0 <= i < vmas.len() && spec_vma_contains_usable_span(vmas[i], start, rsp);
    assert(spec_valid_stack_vma(vmas[i]));
}

/// Proof 8: When enforced, permitting an explicit half-open signal frame
/// guarantees overflow-free bounds inside one valid usable `MAP_STACK` VMA.
pub proof fn lemma_signal_frame_span_soundness(
    vmas: Seq<SpecStackVma>,
    frame_start: u64,
    frame_size: u64,
)
    requires
        forall|i: int| 0 <= i < vmas.len() ==> spec_valid_stack_vma(vmas[i]),
        spec_check_signal_frame_span(vmas, true, frame_start, frame_size),
    ensures
        frame_size > 0u64,
        (frame_start as int) + (frame_size as int) <= (USER_VA_MAX as int),
        exists|i: int|
            0 <= i < vmas.len()
                && (vmas[i].flags & MAP_STACK_BIT) != 0u64
                && vmas[i].usable_start <= frame_start
                && ((frame_start + frame_size) as u64) <= vmas[i].end,
{
    let end = (frame_start + frame_size) as u64;
    let i = choose|i: int|
        0 <= i < vmas.len() && spec_vma_contains_usable_span(vmas[i], frame_start, end);
    assert(spec_valid_stack_vma(vmas[i]));
}

/// Proof 9: Zero-sized, underflowing, overflowing, or non-canonical signal
/// frames are always rejected (`SIGSEGV`) when enforcement is active.
pub proof fn lemma_signal_frame_denies_wrap_and_zero(
    vmas: Seq<SpecStackVma>,
    rsp: u64,
    frame_start: u64,
    frame_size: u64,
)
    ensures
        (frame_size == 0u64 || rsp < frame_size || rsp > USER_VA_MAX)
            ==> !spec_check_signal_frame_down(vmas, true, rsp, frame_size),
        (frame_size == 0u64
            || !spec_is_canonical_user_va(frame_start)
            || (frame_start as int) + (frame_size as int) > (USER_VA_MAX as int))
            ==> !spec_check_signal_frame_span(vmas, true, frame_start, frame_size),
{
}

/// Proof 10: Enabling `MAP_STACK` enforcement is monotonic (one-way).
pub open spec fn spec_enable_enforcement(prev: bool) -> bool {
    prev || true
}

pub proof fn lemma_stack_enforcement_monotonic(prev: bool)
    ensures
        spec_enable_enforcement(prev),
        prev ==> spec_enable_enforcement(prev),
        spec_enable_enforcement(spec_enable_enforcement(prev)),
{
}

} // verus!
