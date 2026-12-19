use vstd::prelude::*;

verus! {

/// OpenBSD-style runtime policy governing eBPF execution and JIT hardening.
#[derive(PartialEq, Eq)]
pub enum SpecJitPolicy {
    Strict,
    Fast,
    InterpreterOnly,
    Off,
}

pub open spec fn spec_policy_allows_jit(p: SpecJitPolicy) -> bool {
    matches!(p, SpecJitPolicy::Strict | SpecJitPolicy::Fast)
}

pub open spec fn spec_policy_allows_interp(p: SpecJitPolicy) -> bool {
    matches!(p, SpecJitPolicy::InterpreterOnly)
}

pub open spec fn spec_policy_requires_hardening(p: SpecJitPolicy) -> bool {
    matches!(p, SpecJitPolicy::Strict)
}

/// Prove fail-closed policy gating and mutual exclusivity between JIT and interpreter.
pub proof fn lemma_policy_fail_closed_and_exclusive(p: SpecJitPolicy)
    ensures
        !(spec_policy_allows_jit(p) && spec_policy_allows_interp(p)),
        p == SpecJitPolicy::Off ==> !spec_policy_allows_jit(p) && !spec_policy_allows_interp(p),
        p == SpecJitPolicy::InterpreterOnly ==> !spec_policy_allows_jit(p),
        spec_policy_requires_hardening(p) ==> p == SpecJitPolicy::Strict,
{
}

/// Monotone `W^X` seal lifecycle state for a compiled `JitImage`.
#[derive(PartialEq, Eq)]
pub enum SpecWxSealState {
    Writable,
    SealedRx,
    Rejected,
}

/// Page permission triple implied by a `SpecWxSealState`.
pub struct SpecWxPerms {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

pub open spec fn spec_wx_perms(s: SpecWxSealState) -> SpecWxPerms {
    match s {
        SpecWxSealState::Writable => SpecWxPerms { read: true, write: true, exec: false },
        SpecWxSealState::SealedRx => SpecWxPerms { read: true, write: false, exec: true },
        SpecWxSealState::Rejected => SpecWxPerms { read: false, write: false, exec: false },
    }
}

pub open spec fn spec_valid_seal_transition(from: SpecWxSealState, to: SpecWxSealState) -> bool {
    matches!(
        (from, to),
        (SpecWxSealState::Writable, SpecWxSealState::SealedRx)
            | (SpecWxSealState::Writable, SpecWxSealState::Rejected)
            | (SpecWxSealState::SealedRx, SpecWxSealState::Rejected)
    )
}

/// Prove that no seal state ever grants simultaneous write and execute permissions.
pub proof fn lemma_wx_exclusivity(s: SpecWxSealState)
    ensures
        !(spec_wx_perms(s).write && spec_wx_perms(s).exec),
{
}

/// Prove that valid `W^X` transitions are strictly one-way and never re-enter `Writable`.
pub proof fn lemma_wx_transitions_monotone(from: SpecWxSealState, to: SpecWxSealState)
    requires
        spec_valid_seal_transition(from, to),
    ensures
        to != SpecWxSealState::Writable,
        from != SpecWxSealState::Rejected,
        !(spec_wx_perms(from).write && spec_wx_perms(from).exec),
        !(spec_wx_perms(to).write && spec_wx_perms(to).exec),
        from == SpecWxSealState::SealedRx ==> to == SpecWxSealState::Rejected,
{
}

/// Prove that `SealedRx` images can never transition back to `Writable`.
pub proof fn lemma_sealed_never_rewritable()
    ensures
        !spec_valid_seal_transition(SpecWxSealState::SealedRx, SpecWxSealState::Writable),
        !spec_valid_seal_transition(SpecWxSealState::Rejected, SpecWxSealState::Writable),
        !spec_valid_seal_transition(SpecWxSealState::Rejected, SpecWxSealState::SealedRx),
{
}

/// Bit-vector proof of 32-bit XOR constant-blinding round-trip and hiding.
pub proof fn lemma_blind_xor32_roundtrip(imm: u32, blind: u32)
    by (bit_vector)
    ensures
        ((imm ^ blind) ^ blind) == imm,
        (blind != 0u32) ==> ((imm ^ blind) != imm),
{
}

/// Bit-vector proof of 64-bit XOR constant-blinding round-trip and hiding.
pub proof fn lemma_blind_xor64_roundtrip(imm: u64, blind: u64)
    by (bit_vector)
    ensures
        ((imm ^ blind) ^ blind) == imm,
        (blind != 0u64) ==> ((imm ^ blind) != imm),
{
}

/// Bit-vector proof of 32-bit additive constant-blinding round-trip.
pub proof fn lemma_blind_add32_roundtrip(imm: u32, blind: u32)
    by (bit_vector)
    ensures
        add(sub(imm, blind), blind) == imm,
{
}

/// Signed 32-bit relative branch displacement range predicate.
pub open spec fn spec_branch_disp_fits_i32(from_end: int, to: int) -> bool {
    let disp = to - from_end;
    (i32::MIN as int) <= disp && disp <= (i32::MAX as int)
}

/// Prove that any accepted relative branch displacement reconstructs `to` exactly.
pub proof fn lemma_branch_disp_roundtrip(from_end: int, to: int)
    requires
        spec_branch_disp_fits_i32(from_end, to),
    ensures
        (i32::MIN as int) <= (to - from_end) && (to - from_end) <= (i32::MAX as int),
        from_end + (to - from_end) == to,
{
}

/// Relocation target bounds predicate.
pub open spec fn spec_valid_reloc_target(target_pc: nat, insn_count: nat) -> bool {
    target_pc < insn_count
}

/// Prove relocation targets strictly index inside the program instruction table.
pub proof fn lemma_reloc_target_in_bounds(target_pc: nat, insn_count: nat)
    requires
        spec_valid_reloc_target(target_pc, insn_count),
    ensures
        insn_count > 0,
        target_pc < insn_count,
{
}

} // verus!
