use vstd::prelude::*;

verus! {

/// Ownership classification matching `libkernel-vbs::npt::PageOwner`.
#[derive(PartialEq, Eq)]
pub enum SpecVaultPageOwner {
    Free,
    L0Private,
    Vtl1Private,
    Vtl0Ram,
    BounceShared,
    Wiping,
}

/// Abstract key-slot metadata held strictly inside `VTL1`-private storage.
pub struct SpecKeySlot {
    pub backing_hpa: nat,
    pub active: bool,
    pub retired: bool,
    pub generation: nat,
    pub dataset_hash: nat,
    pub pcr_policy_digest: nat,
    pub uses: nat,
    pub max_uses: nat,
    pub expires_at_tick: nat,
    pub key_zeroed: bool,
}

/// Opaque capability handle exposed to `VTL0`.
pub struct SpecKeyHandle {
    pub slot: nat,
    pub generation: nat,
    pub dataset_hash: nat,
    pub pcr_policy_digest: nat,
    pub max_uses: nat,
    pub expires_at_tick: nat,
}

/// Response class returned from `VTL1` to `VTL0` over the bounce channel.
#[derive(PartialEq, Eq)]
pub enum SpecVaultResponseKind {
    RegisteredHandle,
    UnwrappedChildHandle,
    EncryptedCiphertextAndTag,
    DecryptedPlaintext,
    RevokedAck,
}

/// Abstract observable response returned across the `VTL1` -> `VTL0` boundary.
pub struct SpecVaultResponse {
    pub kind: SpecVaultResponseKind,
    pub contains_raw_key: bool,
    pub ingress_scrubbed: bool,
}

/// Backing storage confinement invariant: slot backing frame is `Vtl1Private`
/// and never mapped into `VTL0`'s NPT.
pub open spec fn spec_slot_confined_to_vtl1(
    owners: Map<nat, SpecVaultPageOwner>,
    vtl0_mapped_hpas: Set<nat>,
    slot: SpecKeySlot,
) -> bool {
    owners.dom().contains(slot.backing_hpa)
        && owners[slot.backing_hpa] == SpecVaultPageOwner::Vtl1Private
        && !vtl0_mapped_hpas.contains(slot.backing_hpa)
}

/// Full handle authorization predicate mirroring `Vtl1ZfsKeyVault::validate_and_consume_use`.
pub open spec fn spec_handle_authorized(
    slot: SpecKeySlot,
    handle: SpecKeyHandle,
    caller_dataset: nat,
    current_pcr: nat,
    now_tick: nat,
) -> bool {
    slot.active
        && !slot.retired
        && handle.generation > 0
        && handle.generation == slot.generation
        && handle.dataset_hash == caller_dataset
        && slot.dataset_hash == caller_dataset
        && handle.pcr_policy_digest == slot.pcr_policy_digest
        && current_pcr == slot.pcr_policy_digest
        && handle.max_uses == slot.max_uses
        && handle.expires_at_tick == slot.expires_at_tick
        && now_tick <= slot.expires_at_tick
        && slot.uses < slot.max_uses
}

/// Proof 1: Handle confinement guarantees VTL0 has no NPT mapping to any active key slot.
pub proof fn lemma_handle_confined_to_vtl1_private(
    owners: Map<nat, SpecVaultPageOwner>,
    vtl0_mapped_hpas: Set<nat>,
    slot: SpecKeySlot,
    handle: SpecKeyHandle,
    caller_dataset: nat,
    current_pcr: nat,
    now_tick: nat,
)
    requires
        spec_slot_confined_to_vtl1(owners, vtl0_mapped_hpas, slot),
        spec_handle_authorized(slot, handle, caller_dataset, current_pcr, now_tick),
    ensures
        owners[slot.backing_hpa] == SpecVaultPageOwner::Vtl1Private,
        !vtl0_mapped_hpas.contains(slot.backing_hpa),
{
}

/// Proof 2: Cross-dataset replay is always rejected.
pub proof fn lemma_cross_dataset_replay_rejected(
    slot: SpecKeySlot,
    handle: SpecKeyHandle,
    caller_dataset: nat,
    current_pcr: nat,
    now_tick: nat,
)
    requires
        caller_dataset != slot.dataset_hash || handle.dataset_hash != slot.dataset_hash,
    ensures
        !spec_handle_authorized(slot, handle, caller_dataset, current_pcr, now_tick),
{
}

/// Proof 3: Sprout TPM2 or AMD SKINIT PCR digest mismatch is always rejected.
pub proof fn lemma_pcr_mismatch_rejected(
    slot: SpecKeySlot,
    handle: SpecKeyHandle,
    caller_dataset: nat,
    current_pcr: nat,
    now_tick: nat,
)
    requires
        current_pcr != slot.pcr_policy_digest || handle.pcr_policy_digest != slot.pcr_policy_digest,
    ensures
        !spec_handle_authorized(slot, handle, caller_dataset, current_pcr, now_tick),
{
}

/// Proof 4: Expired lifetime or exhausted usage budget is always rejected.
pub proof fn lemma_expired_or_exhausted_rejected(
    slot: SpecKeySlot,
    handle: SpecKeyHandle,
    caller_dataset: nat,
    current_pcr: nat,
    now_tick: nat,
)
    requires
        now_tick > slot.expires_at_tick || slot.uses >= slot.max_uses,
    ensures
        !spec_handle_authorized(slot, handle, caller_dataset, current_pcr, now_tick),
{
}

/// Spec transition for consuming one handle use.
pub open spec fn spec_consume_use(slot: SpecKeySlot) -> SpecKeySlot {
    SpecKeySlot { uses: slot.uses + 1, ..slot }
}

/// Proof 5: Every accepted operation preserves `uses <= max_uses` and strict monotonicity.
pub proof fn lemma_use_budget_monotonic_and_bounded(
    slot: SpecKeySlot,
    handle: SpecKeyHandle,
    caller_dataset: nat,
    current_pcr: nat,
    now_tick: nat,
)
    requires
        spec_handle_authorized(slot, handle, caller_dataset, current_pcr, now_tick),
    ensures
        spec_consume_use(slot).uses > slot.uses,
        spec_consume_use(slot).uses <= spec_consume_use(slot).max_uses,
        spec_consume_use(slot).generation == slot.generation,
        spec_consume_use(slot).expires_at_tick == slot.expires_at_tick,
{
}

/// Spec transition for `RevokeHandle`: zeroes key material, clears active bit, and
/// strictly advances slot generation.
pub open spec fn spec_revoke_slot(slot: SpecKeySlot) -> SpecKeySlot {
    SpecKeySlot {
        active: false,
        generation: slot.generation + 1,
        dataset_hash: 0,
        pcr_policy_digest: 0,
        uses: 0,
        max_uses: 0,
        expires_at_tick: 0,
        key_zeroed: true,
        ..slot
    }
}

/// Proof 6: Revoking a handle zeroes the private key buffer, strictly advances generation,
/// and permanently rejects the old handle — even if the slot is later re-registered.
pub proof fn lemma_revoke_zeroes_and_prevents_replay(
    slot: SpecKeySlot,
    old_handle: SpecKeyHandle,
    reused_slot: SpecKeySlot,
    caller_dataset: nat,
    current_pcr: nat,
    now_tick: nat,
)
    requires
        old_handle.generation == slot.generation,
        reused_slot.generation >= spec_revoke_slot(slot).generation,
    ensures
        !spec_revoke_slot(slot).active,
        spec_revoke_slot(slot).key_zeroed,
        spec_revoke_slot(slot).generation > old_handle.generation,
        !spec_handle_authorized(
            spec_revoke_slot(slot),
            old_handle,
            caller_dataset,
            current_pcr,
            now_tick,
        ),
        !spec_handle_authorized(reused_slot, old_handle, caller_dataset, current_pcr, now_tick),
{
}

/// Valid child derivation rule for `UnwrapDataKey`.
pub open spec fn spec_valid_child_handle(parent: SpecKeySlot, child: SpecKeyHandle) -> bool {
    child.dataset_hash == parent.dataset_hash
        && child.pcr_policy_digest == parent.pcr_policy_digest
        && child.expires_at_tick <= parent.expires_at_tick
        && child.max_uses <= parent.max_uses
}

/// Proof 7: Child handles unwrapped from a parent cannot escape dataset/PCR binding
/// or extend lifetime/use budget beyond the parent.
pub proof fn lemma_unwrap_child_preserves_policy_and_lifetime(
    parent: SpecKeySlot,
    child: SpecKeyHandle,
)
    requires
        spec_valid_child_handle(parent, child),
    ensures
        child.dataset_hash == parent.dataset_hash,
        child.pcr_policy_digest == parent.pcr_policy_digest,
        child.expires_at_tick <= parent.expires_at_tick,
        child.max_uses <= parent.max_uses,
{
}

/// Response policy: every RPC response scrubs ingress and contains zero raw key bytes.
pub open spec fn spec_response_safe(resp: SpecVaultResponse) -> bool {
    resp.ingress_scrubbed && !resp.contains_raw_key
}

/// Spec constructor for the `SealAndRegister` response.
pub open spec fn spec_seal_response(ingress_scrubbed: bool) -> Option<SpecVaultResponse> {
    if ingress_scrubbed {
        Some(SpecVaultResponse {
            kind: SpecVaultResponseKind::RegisteredHandle,
            contains_raw_key: false,
            ingress_scrubbed: true,
        })
    } else {
        None
    }
}

/// Spec constructor for the `UnwrapDataKey` response (handle-only).
pub open spec fn spec_unwrap_response(ingress_scrubbed: bool) -> Option<SpecVaultResponse> {
    if ingress_scrubbed {
        Some(SpecVaultResponse {
            kind: SpecVaultResponseKind::UnwrappedChildHandle,
            contains_raw_key: false,
            ingress_scrubbed: true,
        })
    } else {
        None
    }
}

/// Proof 8: `SealAndRegister` and `UnwrapDataKey` never leak raw key bytes to `VTL0`
/// and require a scrubbed ingress bounce buffer before emitting any handle.
pub proof fn lemma_zero_key_leakage_to_vtl0(ingress_scrubbed: bool)
    ensures
        match spec_seal_response(ingress_scrubbed) {
            Some(r) => spec_response_safe(r) && r.kind == SpecVaultResponseKind::RegisteredHandle,
            None => !ingress_scrubbed,
        },
        match spec_unwrap_response(ingress_scrubbed) {
            Some(r) => {
                spec_response_safe(r) && r.kind == SpecVaultResponseKind::UnwrappedChildHandle
            },
            None => !ingress_scrubbed,
        },
{
}

} // verus!
