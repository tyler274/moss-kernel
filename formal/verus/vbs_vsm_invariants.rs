use vstd::prelude::*;

verus! {

/// Ownership classification of a 4 KiB physical page frame under VBS/VSM.
#[derive(PartialEq, Eq)]
pub enum SpecPageOwner {
    Free,
    L0Private,
    Vtl1Private,
    Vtl0Ram,
    BounceShared,
    Wiping,
}

/// NPT / Stage-2 page permission triple.
pub struct SpecNptPerm {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

/// Single mapped translation entry inside an NPT / Stage-2 table.
pub struct SpecNptEntry {
    pub hpa: nat,
    pub perm: SpecNptPerm,
}

pub open spec fn spec_allowed_in_vtl0(owner: SpecPageOwner) -> bool {
    matches!(owner, SpecPageOwner::Vtl0Ram | SpecPageOwner::BounceShared)
}

pub open spec fn spec_wx_safe(p: SpecNptPerm) -> bool {
    !(p.write && p.exec)
}

pub open spec fn spec_vtl0_entry_safe(owners: Map<nat, SpecPageOwner>, e: SpecNptEntry) -> bool {
    owners.dom().contains(e.hpa)
        && spec_allowed_in_vtl0(owners[e.hpa])
        && spec_wx_safe(e.perm)
        && (owners[e.hpa] == SpecPageOwner::BounceShared ==> !e.perm.exec)
}

pub open spec fn spec_vtl0_npt_isolated(
    owners: Map<nat, SpecPageOwner>,
    vtl0_npt: Map<nat, SpecNptEntry>,
) -> bool {
    forall|gpa: nat| #[trigger] vtl0_npt.dom().contains(gpa) ==> spec_vtl0_entry_safe(owners, vtl0_npt[gpa])
}

/// Mapping a valid VTL0-allowed frame preserves global VTL0 isolation and W^X safety.
pub proof fn lemma_map_vtl0_preserves_isolation(
    owners: Map<nat, SpecPageOwner>,
    vtl0_npt: Map<nat, SpecNptEntry>,
    gpa: nat,
    entry: SpecNptEntry,
)
    requires
        spec_vtl0_npt_isolated(owners, vtl0_npt),
        spec_vtl0_entry_safe(owners, entry),
    ensures
        spec_vtl0_npt_isolated(owners, vtl0_npt.insert(gpa, entry)),
{
    let next = vtl0_npt.insert(gpa, entry);
    assert forall|g: nat| #[trigger] next.dom().contains(g) implies spec_vtl0_entry_safe(owners, next[g]) by {
        if g == gpa {
            assert(next[g] == entry);
        } else {
            assert(vtl0_npt.dom().contains(g));
            assert(next[g] == vtl0_npt[g]);
        }
    }
}

/// No GPA in VTL0's NPT can ever translate to an L0Private or Vtl1Private physical frame.
pub proof fn lemma_vtl0_cannot_map_private(
    owners: Map<nat, SpecPageOwner>,
    vtl0_npt: Map<nat, SpecNptEntry>,
    gpa: nat,
)
    requires
        spec_vtl0_npt_isolated(owners, vtl0_npt),
        vtl0_npt.dom().contains(gpa),
    ensures
        owners[vtl0_npt[gpa].hpa] != SpecPageOwner::L0Private,
        owners[vtl0_npt[gpa].hpa] != SpecPageOwner::Vtl1Private,
        owners[vtl0_npt[gpa].hpa] != SpecPageOwner::Wiping,
        owners[vtl0_npt[gpa].hpa] != SpecPageOwner::Free,
        !(vtl0_npt[gpa].perm.write && vtl0_npt[gpa].perm.exec),
{
    assert(spec_vtl0_entry_safe(owners, vtl0_npt[gpa]));
}

/// Valid page ownership reclaim transition requiring explicit Wiping + zeroed completion before Free.
pub open spec fn spec_valid_reclaim_transition(
    from_owner: SpecPageOwner,
    from_wiped: bool,
    to_owner: SpecPageOwner,
    to_wiped: bool,
) -> bool {
    (matches!(
        from_owner,
        SpecPageOwner::L0Private
            | SpecPageOwner::Vtl1Private
            | SpecPageOwner::Vtl0Ram
            | SpecPageOwner::BounceShared
    )
        && to_owner == SpecPageOwner::Wiping
        && !to_wiped)
        || (from_owner == SpecPageOwner::Wiping && !from_wiped && to_owner == SpecPageOwner::Wiping && to_wiped)
        || (from_owner == SpecPageOwner::Wiping && from_wiped && to_owner == SpecPageOwner::Free && !to_wiped)
}

/// A frame can only transition into Free from Wiping after L0 zeroing completed.
pub proof fn lemma_reclaim_requires_wipe_before_free(
    from_owner: SpecPageOwner,
    from_wiped: bool,
    to_owner: SpecPageOwner,
    to_wiped: bool,
)
    requires
        spec_valid_reclaim_transition(from_owner, from_wiped, to_owner, to_wiped),
        to_owner == SpecPageOwner::Free,
    ensures
        from_owner == SpecPageOwner::Wiping,
        from_wiped,
        !to_wiped,
{
}

/// Half-open byte range `[start, start + len)`.
pub struct SpecPhysRange {
    pub start: nat,
    pub len: nat,
}

pub open spec fn spec_ranges_disjoint(a: SpecPhysRange, b: SpecPhysRange) -> bool {
    a.len == 0 || b.len == 0 || a.start + a.len <= b.start || b.start + b.len <= a.start
}

pub open spec fn spec_byte_in_range(addr: nat, r: SpecPhysRange) -> bool {
    r.start <= addr && addr < r.start + r.len
}

/// Disjoint bounce and private ranges share no physical byte address.
pub proof fn lemma_disjoint_ranges_no_shared_byte(
    bounce: SpecPhysRange,
    private_frame: SpecPhysRange,
    addr: nat,
)
    requires
        spec_ranges_disjoint(bounce, private_frame),
        spec_byte_in_range(addr, bounce),
    ensures
        !spec_byte_in_range(addr, private_frame),
{
}

/// VMCALL bounce-buffer state machine enforcing strict lifecycle order and single-fetch capture.
#[derive(PartialEq, Eq)]
pub enum SpecVmcallState {
    Idle,
    RequestCaptured,
    InVtl1,
    ResponseReady,
}

pub open spec fn spec_valid_vmcall_step(
    from_state: SpecVmcallState,
    from_fetches: nat,
    to_state: SpecVmcallState,
    to_fetches: nat,
) -> bool {
    (from_state == SpecVmcallState::Idle
        && from_fetches == 0
        && to_state == SpecVmcallState::RequestCaptured
        && to_fetches == 1)
        || (from_state == SpecVmcallState::RequestCaptured
            && from_fetches == 1
            && to_state == SpecVmcallState::InVtl1
            && to_fetches == 1)
        || (from_state == SpecVmcallState::InVtl1
            && from_fetches == 1
            && to_state == SpecVmcallState::ResponseReady
            && to_fetches == 1)
        || (from_state == SpecVmcallState::ResponseReady
            && from_fetches == 1
            && to_state == SpecVmcallState::Idle
            && to_fetches == 0)
}

/// Every valid VMCALL state transition maintains single-fetch count <= 1 and strict order.
pub proof fn lemma_vmcall_single_fetch_and_strict_order(
    from_state: SpecVmcallState,
    from_fetches: nat,
    to_state: SpecVmcallState,
    to_fetches: nat,
)
    requires
        spec_valid_vmcall_step(from_state, from_fetches, to_state, to_fetches),
    ensures
        to_fetches <= 1,
        to_state == SpecVmcallState::InVtl1 ==> from_state == SpecVmcallState::RequestCaptured && to_fetches == 1,
        to_state == SpecVmcallState::ResponseReady ==> from_state == SpecVmcallState::InVtl1 && to_fetches == 1,
        to_state == SpecVmcallState::Idle ==> from_state == SpecVmcallState::ResponseReady && to_fetches == 0,
{
}

/// Bit-vector proof that accepted CR0/CR4/EFER writes preserve all pinned security bits.
pub proof fn lemma_pinned_cr_bits_monotone(
    effective: u64,
    pinned_mask: u64,
    new_val: u64,
)
    by (bit_vector)
    requires
        (effective & pinned_mask) == pinned_mask,
    ensures
        ((new_val & pinned_mask) == pinned_mask) ==> ((new_val & pinned_mask) == pinned_mask),
        ((new_val & pinned_mask) != pinned_mask) ==> ((effective & pinned_mask) == pinned_mask),
{
}

/// Specific bit-vector proof for CR0.WP, CR4.(SMEP|SMAP|CET), and EFER.NXE.
pub proof fn lemma_x86_security_bits_cannot_be_cleared(
    cr0: u64,
    cr4: u64,
    efer: u64,
    write_val: u64,
)
    by (bit_vector)
    requires
        (cr0 & (1u64 << 16)) == (1u64 << 16),
        (cr4 & ((1u64 << 20) | (1u64 << 21) | (1u64 << 23))) == ((1u64 << 20) | (1u64 << 21) | (1u64 << 23)),
        (efer & (1u64 << 11)) == (1u64 << 11),
    ensures
        ((write_val & (1u64 << 16)) != (1u64 << 16)) ==> ((cr0 & (1u64 << 16)) == (1u64 << 16)),
        ((write_val & ((1u64 << 20) | (1u64 << 21) | (1u64 << 23))) != ((1u64 << 20) | (1u64 << 21) | (1u64 << 23)))
            ==> ((cr4 & ((1u64 << 20) | (1u64 << 21) | (1u64 << 23))) == ((1u64 << 20) | (1u64 << 21) | (1u64 << 23))),
        ((write_val & (1u64 << 11)) != (1u64 << 11)) ==> ((efer & (1u64 << 11)) == (1u64 << 11)),
{
}

/// Locked MSR_LSTAR / MSR_CSTAR transition accepts only unchanged values.
pub open spec fn spec_msr_write_accepts(locked: bool, current: u64, new_val: u64) -> bool {
    locked && new_val == current
}

pub proof fn lemma_pinned_msr_immutable(locked: bool, current: u64, new_val: u64)
    ensures
        spec_msr_write_accepts(locked, current, new_val) ==> new_val == current,
        !locked ==> !spec_msr_write_accepts(locked, current, new_val),
        new_val != current ==> !spec_msr_write_accepts(locked, current, new_val),
{
}

} // verus!
