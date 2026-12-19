use vstd::prelude::*;

verus! {

/// Defined bitmask covering the 7 Capsicum BPF rights (`CAP_BPF_LOAD` through
/// `CAP_BPF_TOKEN_DELEGATE`).
pub spec const CAP_BPF_ALL: u64 = 0x7fu64;

/// `BPF_TOKEN` mount delegation policy using fixed-width bitmasks.
pub struct SpecBpfToken {
    pub allowed_cmds: u64,
    pub allowed_progs: u64,
    pub allowed_maps: u64,
    pub allowed_attachs: u128,
}

pub open spec fn spec_token_delegate(parent: SpecBpfToken, req: SpecBpfToken) -> SpecBpfToken {
    SpecBpfToken {
        allowed_cmds: parent.allowed_cmds & req.allowed_cmds,
        allowed_progs: parent.allowed_progs & req.allowed_progs,
        allowed_maps: parent.allowed_maps & req.allowed_maps,
        allowed_attachs: parent.allowed_attachs & req.allowed_attachs,
    }
}

pub open spec fn spec_token_subset(child: SpecBpfToken, parent: SpecBpfToken) -> bool {
    (child.allowed_cmds & !parent.allowed_cmds) == 0u64
        && (child.allowed_progs & !parent.allowed_progs) == 0u64
        && (child.allowed_maps & !parent.allowed_maps) == 0u64
        && (child.allowed_attachs & !parent.allowed_attachs) == 0u128
}

proof fn lemma_bv_and_subset_u64(a: u64, b: u64)
    by (bit_vector)
    ensures
        ((a & b) & !a) == 0u64,
        ((a & b) & !b) == 0u64,
{
}

proof fn lemma_bv_and_chain_subset_u64(a: u64, b: u64, c: u64)
    by (bit_vector)
    ensures
        (((a & b) & c) & !a) == 0u64,
        (((a & b) & c) & !b) == 0u64,
        (((a & b) & c) & !c) == 0u64,
{
}

proof fn lemma_bv_and_subset_u128(a: u128, b: u128)
    by (bit_vector)
    ensures
        ((a & b) & !a) == 0u128,
        ((a & b) & !b) == 0u128,
{
}

proof fn lemma_bv_and_chain_subset_u128(a: u128, b: u128, c: u128)
    by (bit_vector)
    ensures
        (((a & b) & c) & !a) == 0u128,
        (((a & b) & c) & !b) == 0u128,
        (((a & b) & c) & !c) == 0u128,
{
}

/// Bit-vector proof that single-step `BPF_TOKEN` delegation strictly narrows
/// (never amplifies) all four permission bitmasks.
pub proof fn lemma_token_delegate_monotonic(parent: SpecBpfToken, req: SpecBpfToken)
    ensures
        spec_token_subset(spec_token_delegate(parent, req), parent),
        spec_token_subset(spec_token_delegate(parent, req), req),
{
    lemma_bv_and_subset_u64(parent.allowed_cmds, req.allowed_cmds);
    lemma_bv_and_subset_u64(parent.allowed_progs, req.allowed_progs);
    lemma_bv_and_subset_u64(parent.allowed_maps, req.allowed_maps);
    lemma_bv_and_subset_u128(parent.allowed_attachs, req.allowed_attachs);
}

/// Bit-vector proof that a two-step `BPF_TOKEN` delegation chain never gains
/// any permission absent from the root or any intermediate request.
pub proof fn lemma_token_chain_no_amplification(
    root: SpecBpfToken,
    req1: SpecBpfToken,
    req2: SpecBpfToken,
)
    ensures
        spec_token_subset(spec_token_delegate(spec_token_delegate(root, req1), req2), root),
        spec_token_subset(spec_token_delegate(spec_token_delegate(root, req1), req2), req1),
        spec_token_subset(spec_token_delegate(spec_token_delegate(root, req1), req2), req2),
{
    lemma_bv_and_chain_subset_u64(root.allowed_cmds, req1.allowed_cmds, req2.allowed_cmds);
    lemma_bv_and_chain_subset_u64(root.allowed_progs, req1.allowed_progs, req2.allowed_progs);
    lemma_bv_and_chain_subset_u64(root.allowed_maps, req1.allowed_maps, req2.allowed_maps);
    lemma_bv_and_chain_subset_u128(root.allowed_attachs, req1.allowed_attachs, req2.allowed_attachs);
}

pub open spec fn spec_permits_u64(mask: u64, id: u32) -> bool {
    if id >= 64u32 {
        false
    } else {
        (mask & (1u64 << id)) != 0u64
    }
}

pub open spec fn spec_permits_u128(mask: u128, id: u32) -> bool {
    if id >= 128u32 {
        false
    } else {
        (mask & (1u128 << id)) != 0u128
    }
}

/// Prove out-of-range command/program/map/attach identifiers are always denied.
pub proof fn lemma_token_out_of_bounds_denied(mask64: u64, mask128: u128, id: u32)
    ensures
        id >= 64u32 ==> !spec_permits_u64(mask64, id),
        id >= 128u32 ==> !spec_permits_u128(mask128, id),
{
}

pub open spec fn spec_cap_derive(parent: u64, requested: u64) -> u64 {
    (parent & requested) & CAP_BPF_ALL
}

pub open spec fn spec_effective_rights(
    token_rights: u64,
    fd_caps: u64,
    ceiling: u64,
) -> u64 {
    ((token_rights & fd_caps) & ceiling) & CAP_BPF_ALL
}

pub open spec fn spec_cap_subset(sub: u64, sup: u64) -> bool {
    (sub & !sup) == 0u64
}

/// Bit-vector proof that Capsicum BPF right derivation never amplifies rights
/// and never sets undefined bits.
pub proof fn lemma_cap_derive_monotonic(parent: u64, requested: u64)
    by (bit_vector)
    ensures
        spec_cap_subset(spec_cap_derive(parent, requested), parent),
        spec_cap_subset(spec_cap_derive(parent, requested), requested),
        spec_cap_subset(spec_cap_derive(parent, requested), CAP_BPF_ALL),
{
}

/// Bit-vector proof that `effective_rights` is confined to the three-way
/// intersection `token_rights ∩ fd_caps ∩ ceiling ∩ CAP_BPF_ALL`.
pub proof fn lemma_effective_rights_confined(
    token_rights: u64,
    fd_caps: u64,
    ceiling: u64,
)
    by (bit_vector)
    ensures
        spec_cap_subset(spec_effective_rights(token_rights, fd_caps, ceiling), token_rights),
        spec_cap_subset(spec_effective_rights(token_rights, fd_caps, ceiling), fd_caps),
        spec_cap_subset(spec_effective_rights(token_rights, fd_caps, ceiling), ceiling),
        spec_cap_subset(spec_effective_rights(token_rights, fd_caps, ceiling), CAP_BPF_ALL),
{
}

/// Enforcement mode for signed BPF bytecode verification.
#[derive(PartialEq, Eq)]
pub enum SpecSigEnforcement {
    Permissive,
    Audit,
    Enforce,
}

/// Verification status for signed BPF bytecode checks.
#[derive(PartialEq, Eq)]
pub enum SpecSigStatus {
    Valid,
    Unsigned,
    MalformedEnvelope,
    UnknownKey,
    RevokedKey,
    AlgorithmMismatch,
    MissingVtl1Attestation,
    NoVerifierConfigured,
    InvalidSignature,
}

pub open spec fn spec_sig_allowed(mode: SpecSigEnforcement, status: SpecSigStatus) -> bool {
    match status {
        SpecSigStatus::Valid => true,
        _ => match mode {
            SpecSigEnforcement::Permissive | SpecSigEnforcement::Audit => true,
            SpecSigEnforcement::Enforce => false,
        },
    }
}

pub open spec fn spec_sig_emits_audit(mode: SpecSigEnforcement, status: SpecSigStatus) -> bool {
    match status {
        SpecSigStatus::Valid => false,
        _ => matches!(mode, SpecSigEnforcement::Audit | SpecSigEnforcement::Enforce),
    }
}

/// Prove that `Enforce` allows only cryptographically verified `Valid` programs
/// and emits an audit record on every rejection.
pub proof fn lemma_sig_enforce_rejects_non_valid(status: SpecSigStatus)
    ensures
        spec_sig_allowed(SpecSigEnforcement::Enforce, status) <==> (status == SpecSigStatus::Valid),
        (status != SpecSigStatus::Valid) ==> spec_sig_emits_audit(SpecSigEnforcement::Enforce, status),
        (status != SpecSigStatus::Valid) ==> spec_sig_allowed(SpecSigEnforcement::Audit, status),
        (status != SpecSigStatus::Valid) ==> spec_sig_emits_audit(SpecSigEnforcement::Audit, status),
        spec_sig_allowed(SpecSigEnforcement::Permissive, status),
        !spec_sig_emits_audit(SpecSigEnforcement::Permissive, status),
{
}

/// Combined signature, `BPF_TOKEN`, and Capsicum BPF authorization predicate.
pub open spec fn spec_authorize_bpf(
    sig_mode: SpecSigEnforcement,
    sig_status: SpecSigStatus,
    token_cmd_ok: bool,
    token_prog_ok: bool,
    token_map_ok: bool,
    token_attach_ok: bool,
    cap_mode_on: bool,
    token_rights: u64,
    fd_caps: u64,
    cap_mode_ceiling: u64,
    required_rights: u64,
) -> bool {
    let ceiling = if cap_mode_on { cap_mode_ceiling } else { CAP_BPF_ALL };
    let eff = spec_effective_rights(token_rights, fd_caps, ceiling);
    spec_sig_allowed(sig_mode, sig_status)
        && token_cmd_ok
        && token_prog_ok
        && token_map_ok
        && token_attach_ok
        && !(cap_mode_on && (cap_mode_ceiling & CAP_BPF_ALL) == 0u64)
        && (required_rights & !eff) == 0u64
}

/// Prove fail-closed behavior of combined authorization across signature,
/// token delegation, capability mode, and effective rights checks.
pub proof fn lemma_authorize_bpf_fail_closed(
    sig_mode: SpecSigEnforcement,
    sig_status: SpecSigStatus,
    token_cmd_ok: bool,
    token_prog_ok: bool,
    token_map_ok: bool,
    token_attach_ok: bool,
    cap_mode_on: bool,
    token_rights: u64,
    fd_caps: u64,
    cap_mode_ceiling: u64,
    required_rights: u64,
)
    ensures
        (sig_mode == SpecSigEnforcement::Enforce && sig_status != SpecSigStatus::Valid)
            ==> !spec_authorize_bpf(
                sig_mode,
                sig_status,
                token_cmd_ok,
                token_prog_ok,
                token_map_ok,
                token_attach_ok,
                cap_mode_on,
                token_rights,
                fd_caps,
                cap_mode_ceiling,
                required_rights,
            ),
        (!token_cmd_ok || !token_prog_ok || !token_map_ok || !token_attach_ok)
            ==> !spec_authorize_bpf(
                sig_mode,
                sig_status,
                token_cmd_ok,
                token_prog_ok,
                token_map_ok,
                token_attach_ok,
                cap_mode_on,
                token_rights,
                fd_caps,
                cap_mode_ceiling,
                required_rights,
            ),
        (cap_mode_on && (cap_mode_ceiling & CAP_BPF_ALL) == 0u64)
            ==> !spec_authorize_bpf(
                sig_mode,
                sig_status,
                token_cmd_ok,
                token_prog_ok,
                token_map_ok,
                token_attach_ok,
                cap_mode_on,
                token_rights,
                fd_caps,
                cap_mode_ceiling,
                required_rights,
            ),
        spec_authorize_bpf(
            sig_mode,
            sig_status,
            token_cmd_ok,
            token_prog_ok,
            token_map_ok,
            token_attach_ok,
            cap_mode_on,
            token_rights,
            fd_caps,
            cap_mode_ceiling,
            required_rights,
        ) ==> spec_cap_subset(
            required_rights,
            spec_effective_rights(
                token_rights,
                fd_caps,
                if cap_mode_on { cap_mode_ceiling } else { CAP_BPF_ALL },
            ),
        ),
{
}

} // verus!
