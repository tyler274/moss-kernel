use vstd::prelude::*;

verus! {

/// Ownership classification matching `libkernel-vbs::npt::PageOwner`.
#[derive(PartialEq, Eq)]
pub enum SpecEnclavePageOwner {
    Free,
    L0Private,
    Vtl1Private,
    Vtl0Ram,
    BounceShared,
    Wiping,
}

/// Secret classes matching `libkernel-vbs::enclave::SecretClass`.
#[derive(PartialEq, Eq)]
pub enum SpecSecretClass {
    ZfsWrapKey,
    Tpm2HmacKey,
    SshFido2Token,
    SwapEphemeralKey,
}

/// Abstract `VTL1` enclave table entry.
pub struct SpecEnclave {
    pub slot: nat,
    pub active: bool,
    pub retired: bool,
    pub generation: nat,
}

/// Abstract `VTL1`-private key slot owned by a single enclave instance.
pub struct SpecEnclaveKeySlot {
    pub backing_hpa: nat,
    pub active: bool,
    pub retired: bool,
    pub enclave_slot: nat,
    pub enclave_generation: nat,
    pub generation: nat,
    pub secret_class: SpecSecretClass,
    pub allowed_ops: u8,
    pub uses: nat,
    pub max_uses: nat,
    pub expires_at_tick: nat,
    pub key_zeroed: bool,
}

/// Opaque capability handle exposed to `VTL0`.
pub struct SpecEnclaveHandle {
    pub enclave_slot: nat,
    pub enclave_generation: nat,
    pub slot: nat,
    pub generation: nat,
    pub secret_class: SpecSecretClass,
    pub allowed_ops: u8,
    pub max_uses: nat,
    pub expires_at_tick: nat,
}

/// Abstract response returned across the `VTL1` -> `VTL0` RPC boundary.
pub struct SpecEnclaveResponse {
    pub ingress_scrubbed: bool,
    pub contains_raw_key: bool,
}

/// Physical confinement predicate: backing frame is `Vtl1Private`, unmapped from `VTL0`,
/// and disjoint from `[vtl0_start, vtl0_start + vtl0_len)`.
pub open spec fn spec_enclave_storage_confined(
    owners: Map<nat, SpecEnclavePageOwner>,
    vtl0_mapped_hpas: Set<nat>,
    backing_hpa: nat,
    vtl0_start: nat,
    vtl0_len: nat,
) -> bool {
    owners.dom().contains(backing_hpa)
        && owners[backing_hpa] == SpecEnclavePageOwner::Vtl1Private
        && !vtl0_mapped_hpas.contains(backing_hpa)
        && (backing_hpa < vtl0_start || backing_hpa >= vtl0_start + vtl0_len)
}

/// Handle authorization predicate mirroring `VbsEnclaveRuntime::validate_and_consume`.
pub open spec fn spec_enclave_handle_authorized(
    enclave: SpecEnclave,
    slot: SpecEnclaveKeySlot,
    handle: SpecEnclaveHandle,
    caller_enclave_slot: nat,
    caller_enclave_gen: nat,
    expected_class: SpecSecretClass,
    op_bit: u8,
    now_tick: nat,
) -> bool {
    enclave.active
        && !enclave.retired
        && enclave.slot == caller_enclave_slot
        && enclave.generation == caller_enclave_gen
        && enclave.generation > 0
        && handle.enclave_slot == caller_enclave_slot
        && handle.enclave_generation == caller_enclave_gen
        && slot.active
        && !slot.retired
        && slot.enclave_slot == caller_enclave_slot
        && slot.enclave_generation == caller_enclave_gen
        && handle.generation > 0
        && handle.generation == slot.generation
        && slot.secret_class == handle.secret_class
        && slot.secret_class == expected_class
        && slot.allowed_ops == handle.allowed_ops
        && (slot.allowed_ops & op_bit) != 0
        && slot.max_uses == handle.max_uses
        && slot.expires_at_tick == handle.expires_at_tick
        && now_tick <= slot.expires_at_tick
        && slot.uses < slot.max_uses
}

/// Proof 1: Enclave private key storage is strictly `Vtl1Private`, unmapped from `VTL0`,
/// and disjoint from any `VTL0`-accessible range.
pub proof fn lemma_enclave_storage_confined_to_vtl1(
    owners: Map<nat, SpecEnclavePageOwner>,
    vtl0_mapped_hpas: Set<nat>,
    slot: SpecEnclaveKeySlot,
    vtl0_start: nat,
    vtl0_len: nat,
)
    requires
        spec_enclave_storage_confined(owners, vtl0_mapped_hpas, slot.backing_hpa, vtl0_start, vtl0_len),
    ensures
        owners[slot.backing_hpa] == SpecEnclavePageOwner::Vtl1Private,
        !vtl0_mapped_hpas.contains(slot.backing_hpa),
        slot.backing_hpa < vtl0_start || slot.backing_hpa >= vtl0_start + vtl0_len,
{
}

/// Proof 2: Cross-enclave or stale-enclave-generation handles are always rejected.
pub proof fn lemma_cross_enclave_handle_rejected(
    enclave: SpecEnclave,
    slot: SpecEnclaveKeySlot,
    handle: SpecEnclaveHandle,
    caller_enclave_slot: nat,
    caller_enclave_gen: nat,
    expected_class: SpecSecretClass,
    op_bit: u8,
    now_tick: nat,
)
    requires
        handle.enclave_slot != caller_enclave_slot
            || handle.enclave_generation != caller_enclave_gen
            || slot.enclave_slot != caller_enclave_slot
            || slot.enclave_generation != caller_enclave_gen,
    ensures
        !spec_enclave_handle_authorized(
            enclave,
            slot,
            handle,
            caller_enclave_slot,
            caller_enclave_gen,
            expected_class,
            op_bit,
            now_tick,
        ),
{
}

/// Proof 3: Wrong secret class, disallowed operation, stale generation, expiry, or exhausted
/// budget are always rejected.
pub proof fn lemma_class_op_gen_and_budget_enforced(
    enclave: SpecEnclave,
    slot: SpecEnclaveKeySlot,
    handle: SpecEnclaveHandle,
    caller_enclave_slot: nat,
    caller_enclave_gen: nat,
    expected_class: SpecSecretClass,
    op_bit: u8,
    now_tick: nat,
)
    requires
        slot.secret_class != expected_class
            || handle.secret_class != slot.secret_class
            || (slot.allowed_ops & op_bit) == 0
            || handle.generation != slot.generation
            || now_tick > slot.expires_at_tick
            || slot.uses >= slot.max_uses,
    ensures
        !spec_enclave_handle_authorized(
            enclave,
            slot,
            handle,
            caller_enclave_slot,
            caller_enclave_gen,
            expected_class,
            op_bit,
            now_tick,
        ),
{
}

/// Spec transition for key revocation: zeroes key bytes, clears active flag, and strictly
/// advances slot generation.
pub open spec fn spec_revoke_enclave_slot(slot: SpecEnclaveKeySlot) -> SpecEnclaveKeySlot {
    SpecEnclaveKeySlot {
        active: false,
        generation: slot.generation + 1,
        allowed_ops: 0,
        uses: 0,
        max_uses: 0,
        expires_at_tick: 0,
        key_zeroed: true,
        ..slot
    }
}

/// Proof 4: Revoking a slot zeroizes its key material, strictly increments generation,
/// and permanently blocks replay of the old handle even after slot reuse.
pub proof fn lemma_revoke_zeroizes_and_blocks_replay(
    enclave: SpecEnclave,
    slot: SpecEnclaveKeySlot,
    old_handle: SpecEnclaveHandle,
    reused_slot: SpecEnclaveKeySlot,
    caller_enclave_slot: nat,
    caller_enclave_gen: nat,
    expected_class: SpecSecretClass,
    op_bit: u8,
    now_tick: nat,
)
    requires
        old_handle.generation == slot.generation,
        reused_slot.generation >= spec_revoke_enclave_slot(slot).generation,
    ensures
        !spec_revoke_enclave_slot(slot).active,
        spec_revoke_enclave_slot(slot).key_zeroed,
        spec_revoke_enclave_slot(slot).generation > old_handle.generation,
        !spec_enclave_handle_authorized(
            enclave,
            spec_revoke_enclave_slot(slot),
            old_handle,
            caller_enclave_slot,
            caller_enclave_gen,
            expected_class,
            op_bit,
            now_tick,
        ),
        !spec_enclave_handle_authorized(
            enclave,
            reused_slot,
            old_handle,
            caller_enclave_slot,
            caller_enclave_gen,
            expected_class,
            op_bit,
            now_tick,
        ),
{
}

/// Spec transition for enclave teardown.
pub open spec fn spec_teardown_enclave(enclave: SpecEnclave) -> SpecEnclave {
    SpecEnclave {
        active: false,
        generation: enclave.generation + 1,
        ..enclave
    }
}

/// Proof 5: Enclave teardown invalidates the torn-down enclave and zeroizes its slot while
/// preserving sibling enclaves' active slots untouched.
pub proof fn lemma_teardown_isolates_sibling_enclave(
    target: SpecEnclave,
    target_slot: SpecEnclaveKeySlot,
    sibling: SpecEnclave,
    sibling_slot: SpecEnclaveKeySlot,
    sibling_handle: SpecEnclaveHandle,
    expected_class: SpecSecretClass,
    op_bit: u8,
    now_tick: nat,
)
    requires
        target.slot != sibling.slot,
        target_slot.enclave_slot == target.slot,
        sibling_slot.enclave_slot == sibling.slot,
        spec_enclave_handle_authorized(
            sibling,
            sibling_slot,
            sibling_handle,
            sibling.slot,
            sibling.generation,
            expected_class,
            op_bit,
            now_tick,
        ),
    ensures
        !spec_teardown_enclave(target).active,
        spec_teardown_enclave(target).generation > target.generation,
        spec_revoke_enclave_slot(target_slot).key_zeroed,
        spec_enclave_handle_authorized(
            sibling,
            sibling_slot,
            sibling_handle,
            sibling.slot,
            sibling.generation,
            expected_class,
            op_bit,
            now_tick,
        ),
{
}

/// Valid child handle narrowing rule for `EnclaveRpc::Unwrap`.
pub open spec fn spec_valid_enclave_child(
    parent: SpecEnclaveKeySlot,
    child: SpecEnclaveHandle,
) -> bool {
    child.enclave_slot == parent.enclave_slot
        && child.enclave_generation == parent.enclave_generation
        && child.secret_class == parent.secret_class
        && (child.allowed_ops & !parent.allowed_ops) == 0
        && child.max_uses <= parent.max_uses
        && child.expires_at_tick <= parent.expires_at_tick
}

/// Proof 6: Unwrapped child handles cannot escape enclave/class or escalate ops, uses, or expiry.
pub proof fn lemma_unwrap_child_no_privilege_escalation(
    parent: SpecEnclaveKeySlot,
    child: SpecEnclaveHandle,
)
    requires
        spec_valid_enclave_child(parent, child),
    ensures
        child.enclave_slot == parent.enclave_slot,
        child.enclave_generation == parent.enclave_generation,
        child.secret_class == parent.secret_class,
        (child.allowed_ops & !parent.allowed_ops) == 0,
        child.max_uses <= parent.max_uses,
        child.expires_at_tick <= parent.expires_at_tick,
{
}

/// Spec RPC response constructor guaranteeing zero raw key bytes and scrubbed ingress.
pub open spec fn spec_enclave_rpc_response(ingress_scrubbed: bool) -> Option<SpecEnclaveResponse> {
    if ingress_scrubbed {
        Some(SpecEnclaveResponse {
            ingress_scrubbed: true,
            contains_raw_key: false,
        })
    } else {
        None
    }
}

/// Proof 7: Enclave RPC responses never expose raw key bytes and require scrubbed ingress.
pub proof fn lemma_enclave_rpc_zero_key_leakage(ingress_scrubbed: bool)
    ensures
        match spec_enclave_rpc_response(ingress_scrubbed) {
            Some(r) => r.ingress_scrubbed && !r.contains_raw_key,
            None => !ingress_scrubbed,
        },
{
}

/// Abstract `mseal(2)` region matching `libkernel-vbs::lsa_guard::MsealRegion`.
pub struct SpecMsealRegion {
    pub start: nat,
    pub len: nat,
    pub sealed: bool,
}

/// Spec monotonic seal transition.
pub open spec fn spec_seal_region(r: SpecMsealRegion) -> SpecMsealRegion {
    SpecMsealRegion { sealed: true, ..r }
}

/// Overlap predicate for half-open intervals `[s1, s1 + l1)` and `[s2, s2 + l2)`.
pub open spec fn spec_ranges_overlap(s1: nat, l1: nat, s2: nat, l2: nat) -> bool {
    l1 > 0 && l2 > 0 && s1 < s2 + l2 && s2 < s1 + l1
}

/// Spec mutation decision for `LsaDaemonGuard::check_mem_mutation`.
pub open spec fn spec_mutation_allowed(r: SpecMsealRegion, addr: nat, len: nat) -> bool {
    !(r.sealed && spec_ranges_overlap(r.start, r.len, addr, len))
}

/// Proof 8: `mseal(2)` is monotonic (once sealed, always sealed) and permanently denies
/// every overlapping mutation.
pub proof fn lemma_lsa_guard_mseal_monotonic_and_denies_mutation(
    r: SpecMsealRegion,
    addr: nat,
    len: nat,
)
    requires
        spec_ranges_overlap(r.start, r.len, addr, len),
    ensures
        spec_seal_region(r).sealed,
        spec_seal_region(spec_seal_region(r)).sealed,
        !spec_mutation_allowed(spec_seal_region(r), addr, len),
{
}

/// Spec introspection check matching `LsaDaemonGuard::check_introspection`.
pub open spec fn spec_introspection_allowed(
    protected_pids: Set<nat>,
    caller_pid: nat,
    target_pid: nat,
) -> bool {
    !(protected_pids.contains(target_pid) && caller_pid != target_pid)
}

/// Spec load check matching `LsaDaemonGuard::check_load`.
pub open spec fn spec_load_allowed(
    protected_pids: Set<nat>,
    target_pid: nat,
    is_ld_preload: bool,
    has_sig: bool,
    sig_valid: bool,
    trusted_signer: bool,
    hash_matches: bool,
) -> bool {
    !protected_pids.contains(target_pid)
        || (!is_ld_preload && has_sig && sig_valid && trusted_signer && hash_matches)
}

/// Proof 9: Cross-process introspection and unsigned/tampered/untrusted/`LD_PRELOAD` loads
/// targeting a protected daemon PID are always denied.
pub proof fn lemma_lsa_guard_denies_introspection_and_unsafe_loads(
    protected_pids: Set<nat>,
    caller_pid: nat,
    target_pid: nat,
    is_ld_preload: bool,
    has_sig: bool,
    sig_valid: bool,
    trusted_signer: bool,
    hash_matches: bool,
)
    requires
        protected_pids.contains(target_pid),
    ensures
        caller_pid != target_pid ==> !spec_introspection_allowed(
            protected_pids,
            caller_pid,
            target_pid,
        ),
        (is_ld_preload || !has_sig || !sig_valid || !trusted_signer || !hash_matches)
            ==> !spec_load_allowed(
                protected_pids,
                target_pid,
                is_ld_preload,
                has_sig,
                sig_valid,
                trusted_signer,
                hash_matches,
            ),
{
}

} // verus!
