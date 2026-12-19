use vstd::prelude::*;

verus! {

/// Abstract register kind matching `libkernel_bpf::pcc::PccRegKind`.
pub enum SpecPccRegKind {
    NotInit,
    Scalar,
    PtrToCtx,
    PtrToStack,
    PtrToArena { nullable: bool },
    PtrToRef { ref_id: u32, nullable: bool },
    PtrToLock { lock_id: u32, nullable: bool },
}

/// Abstract register fact matching `libkernel_bpf::pcc::PccRegFact`.
pub struct SpecPccRegFact {
    pub kind: SpecPccRegKind,
    pub off: int,
    pub umin: nat,
    pub umax: nat,
    pub smin: int,
    pub smax: int,
}

pub open spec fn spec_pcc_reg_wf(f: SpecPccRegFact) -> bool {
    &&& f.umin <= f.umax
    &&& f.smin <= f.smax
    &&& match f.kind {
        SpecPccRegKind::NotInit => true,
        SpecPccRegKind::Scalar => {
            if f.smin >= 0 && f.smax >= 0 {
                f.smin as nat <= f.umax && f.umin <= f.smax as nat
            } else {
                true
            }
        },
        SpecPccRegKind::PtrToCtx => f.off >= 0,
        SpecPccRegKind::PtrToStack => f.off <= 0,
        SpecPccRegKind::PtrToArena { .. } => true,
        SpecPccRegKind::PtrToRef { ref_id, .. } => ref_id != 0u32,
        SpecPccRegKind::PtrToLock { lock_id, .. } => lock_id != 0u32,
    }
}

/// Lattice subsumption `other <= sup` (`sup` is a sound over-approximation of `other`).
pub open spec fn spec_pcc_subsumes(sup: SpecPccRegFact, other: SpecPccRegFact) -> bool {
    match (sup.kind, other.kind) {
        (SpecPccRegKind::NotInit, _) => true,
        (SpecPccRegKind::Scalar, SpecPccRegKind::Scalar) => {
            sup.umin <= other.umin
                && other.umax <= sup.umax
                && sup.smin <= other.smin
                && other.smax <= sup.smax
        },
        (SpecPccRegKind::PtrToCtx, SpecPccRegKind::PtrToCtx) => sup.off == other.off,
        (SpecPccRegKind::PtrToStack, SpecPccRegKind::PtrToStack) => sup.off == other.off,
        (
            SpecPccRegKind::PtrToArena { nullable: s_null },
            SpecPccRegKind::PtrToArena { nullable: o_null },
        ) => {
            (!o_null || s_null)
                && sup.umin <= other.umin
                && other.umax <= sup.umax
                && sup.smin <= other.smin
                && other.smax <= sup.smax
        },
        (
            SpecPccRegKind::PtrToRef { ref_id: s_id, nullable: s_null },
            SpecPccRegKind::PtrToRef { ref_id: o_id, nullable: o_null },
        ) => s_id == o_id && (!o_null || s_null),
        (
            SpecPccRegKind::PtrToLock { lock_id: s_id, nullable: s_null },
            SpecPccRegKind::PtrToLock { lock_id: o_id, nullable: o_null },
        ) => s_id == o_id && (!o_null || s_null),
        _ => false,
    }
}

/// Prove well-formedness rejects inverted intervals and invalid pointer offsets/IDs.
pub proof fn lemma_pcc_reg_wf_invariants(f: SpecPccRegFact)
    ensures
        f.umin > f.umax ==> !spec_pcc_reg_wf(f),
        f.smin > f.smax ==> !spec_pcc_reg_wf(f),
        (f.kind matches SpecPccRegKind::PtrToCtx && f.off < 0) ==> !spec_pcc_reg_wf(f),
        (f.kind matches SpecPccRegKind::PtrToStack && f.off > 0) ==> !spec_pcc_reg_wf(f),
        (f.kind matches SpecPccRegKind::PtrToRef { ref_id, .. } && ref_id == 0u32)
            ==> !spec_pcc_reg_wf(f),
        (f.kind matches SpecPccRegKind::PtrToLock { lock_id, .. } && lock_id == 0u32)
            ==> !spec_pcc_reg_wf(f),
{
}

/// Prove subsumption is reflexive, transitive, and never narrows nullable to non-null.
pub proof fn lemma_pcc_subsumption_sound(
    a: SpecPccRegFact,
    b: SpecPccRegFact,
    c: SpecPccRegFact,
)
    ensures
        spec_pcc_subsumes(a, a),
        (spec_pcc_subsumes(a, b) && spec_pcc_subsumes(b, c)) ==> spec_pcc_subsumes(a, c),
        (a.kind matches SpecPccRegKind::PtrToArena { nullable: false }
            && b.kind matches SpecPccRegKind::PtrToArena { nullable: true })
            ==> !spec_pcc_subsumes(a, b),
        (a.kind matches SpecPccRegKind::PtrToRef { nullable: false, .. }
            && b.kind matches SpecPccRegKind::PtrToRef { nullable: true, .. })
            ==> !spec_pcc_subsumes(a, b),
        (a.kind matches SpecPccRegKind::PtrToLock { nullable: false, .. }
            && b.kind matches SpecPccRegKind::PtrToLock { nullable: true, .. })
            ==> !spec_pcc_subsumes(a, b),
{
}

/// Private stack bound safety invariant matching `check_mem_access` for `PtrToStack`.
pub open spec fn spec_pcc_stack_access_ok(
    slot_off: int,
    size: nat,
    cert_stack_limit: nat,
    cfg_stack_limit: nat,
) -> bool {
    &&& cert_stack_limit <= cfg_stack_limit
    &&& size > 0
    &&& slot_off < 0
    &&& slot_off + (size as int) <= 0
    &&& slot_off >= -(cert_stack_limit as int)
}

pub proof fn lemma_pcc_stack_access_in_bounds(
    slot_off: int,
    size: nat,
    cert_stack_limit: nat,
    cfg_stack_limit: nat,
)
    requires
        spec_pcc_stack_access_ok(slot_off, size, cert_stack_limit, cfg_stack_limit),
    ensures
        (cfg_stack_limit as int) + slot_off >= 0,
        (cfg_stack_limit as int) + slot_off + (size as int) <= (cfg_stack_limit as int),
        (-slot_off) as nat <= cert_stack_limit,
        cert_stack_limit <= cfg_stack_limit,
{
}

/// Control-flow rank and bounded-loop exit witness check matching `check_rank_edge`.
pub open spec fn spec_pcc_rank_edge_ok(
    pc: nat,
    target: nat,
    cur_rank: nat,
    target_rank: nat,
    has_loop_witness: bool,
    witness_exit_pc: nat,
    witness_bound: nat,
    max_loop_bound: nat,
    guard_is_may_goto: bool,
    timed_cost_positive: bool,
    exit_target: nat,
    exit_rank: nat,
) -> bool {
    if target > pc {
        target_rank < cur_rank
    } else {
        &&& has_loop_witness
        &&& witness_bound >= 1
        &&& witness_bound <= max_loop_bound
        &&& target <= witness_exit_pc
        &&& witness_exit_pc <= pc
        &&& guard_is_may_goto
        &&& timed_cost_positive
        &&& exit_target > pc
        &&& exit_rank < target_rank
    }
}

/// Prove rank checking strictly enforces termination decrease on forward edges and
/// requires a valid, bounded `may_goto`/`timed_may_goto` witness on backward edges.
pub proof fn lemma_pcc_rank_edge_sound(
    pc: nat,
    target: nat,
    cur_rank: nat,
    target_rank: nat,
    has_loop_witness: bool,
    witness_exit_pc: nat,
    witness_bound: nat,
    max_loop_bound: nat,
    guard_is_may_goto: bool,
    timed_cost_positive: bool,
    exit_target: nat,
    exit_rank: nat,
)
    ensures
        (target > pc && target_rank >= cur_rank)
            ==> !spec_pcc_rank_edge_ok(
                pc,
                target,
                cur_rank,
                target_rank,
                has_loop_witness,
                witness_exit_pc,
                witness_bound,
                max_loop_bound,
                guard_is_may_goto,
                timed_cost_positive,
                exit_target,
                exit_rank,
            ),
        (target <= pc && (!has_loop_witness || !guard_is_may_goto || !timed_cost_positive))
            ==> !spec_pcc_rank_edge_ok(
                pc,
                target,
                cur_rank,
                target_rank,
                has_loop_witness,
                witness_exit_pc,
                witness_bound,
                max_loop_bound,
                guard_is_may_goto,
                timed_cost_positive,
                exit_target,
                exit_rank,
            ),
        (target <= pc && (witness_bound == 0 || witness_bound > max_loop_bound || exit_rank >= target_rank))
            ==> !spec_pcc_rank_edge_ok(
                pc,
                target,
                cur_rank,
                target_rank,
                has_loop_witness,
                witness_exit_pc,
                witness_bound,
                max_loop_bound,
                guard_is_may_goto,
                timed_cost_positive,
                exit_target,
                exit_rank,
            ),
        (target > pc && cur_rank == 0)
            ==> !spec_pcc_rank_edge_ok(
                pc,
                target,
                cur_rank,
                target_rank,
                has_loop_witness,
                witness_exit_pc,
                witness_bound,
                max_loop_bound,
                guard_is_may_goto,
                timed_cost_positive,
                exit_target,
                exit_rank,
            ),
{
}

/// Top-level linear PCC certificate header & safety acceptance predicate.
pub open spec fn spec_pcc_cert_header_ok(
    magic_ok: bool,
    version_ok: bool,
    prog_len: nat,
    cert_prog_len: nat,
    ann_len: nat,
    digest_matches: bool,
    cert_stack_limit: nat,
    cfg_stack_limit: nat,
    cert_ctx_limit: nat,
    cfg_ctx_limit: nat,
    cert_arena_limit: nat,
    cfg_arena_limit: nat,
    cert_loop_limit: nat,
    cfg_loop_limit: nat,
) -> bool {
    &&& magic_ok
    &&& version_ok
    &&& prog_len > 0
    &&& cert_prog_len == prog_len
    &&& ann_len == prog_len
    &&& digest_matches
    &&& cert_stack_limit <= cfg_stack_limit
    &&& cert_ctx_limit <= cfg_ctx_limit
    &&& cert_arena_limit <= cfg_arena_limit
    &&& cert_loop_limit <= cfg_loop_limit
}

/// Prove linear PCC checking fails closed on missing, mismatched, digest-tampered, or
/// over-limit certificates.
pub proof fn lemma_pcc_fail_closed_header(
    magic_ok: bool,
    version_ok: bool,
    prog_len: nat,
    cert_prog_len: nat,
    ann_len: nat,
    digest_matches: bool,
    cert_stack_limit: nat,
    cfg_stack_limit: nat,
    cert_ctx_limit: nat,
    cfg_ctx_limit: nat,
    cert_arena_limit: nat,
    cfg_arena_limit: nat,
    cert_loop_limit: nat,
    cfg_loop_limit: nat,
)
    ensures
        (!magic_ok || !version_ok || prog_len == 0 || !digest_matches
            || cert_prog_len != prog_len || ann_len != prog_len
            || cert_stack_limit > cfg_stack_limit
            || cert_ctx_limit > cfg_ctx_limit
            || cert_arena_limit > cfg_arena_limit
            || cert_loop_limit > cfg_loop_limit)
            ==> !spec_pcc_cert_header_ok(
                magic_ok,
                version_ok,
                prog_len,
                cert_prog_len,
                ann_len,
                digest_matches,
                cert_stack_limit,
                cfg_stack_limit,
                cert_ctx_limit,
                cfg_ctx_limit,
                cert_arena_limit,
                cfg_arena_limit,
                cert_loop_limit,
                cfg_loop_limit,
            ),
{
}

/// Prove exit/throw leak-freedom requires zero held resources.
pub open spec fn spec_pcc_exit_or_throw_ok(held_resources: nat, r0_initialized: bool) -> bool {
    held_resources == 0 && r0_initialized
}

pub proof fn lemma_pcc_exit_or_throw_safe(held_resources: nat, r0_initialized: bool)
    ensures
        held_resources > 0 ==> !spec_pcc_exit_or_throw_ok(held_resources, r0_initialized),
        !r0_initialized ==> !spec_pcc_exit_or_throw_ok(held_resources, r0_initialized),
{
}

} // verus!
