use vstd::prelude::*;

verus! {

/// Hardware Stage-2 execute enforcement model matching `libkernel-vbs::hvci::Stage2ExecModel`.
#[derive(PartialEq, Eq)]
pub enum SpecStage2ExecModel {
    AmdGmet,
    IntelMbec,
    Arm64Stage2Xn,
    SoftwareSplit,
}

/// Guest privilege mode at instruction fetch.
#[derive(PartialEq, Eq)]
pub enum SpecExecPriv {
    Supervisor,
    User,
}

/// Independent supervisor/user Stage-2 execute permissions.
pub struct SpecStage2ExecPerm {
    pub supervisor_exec: bool,
    pub user_exec: bool,
}

/// NPT `R`/`W`/`X` permission triple.
pub struct SpecHvciPerm {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

/// Tracked NPT page granularity for hugepage preservation.
#[derive(PartialEq, Eq)]
pub enum SpecPageSize {
    KiB4,
    MiB2,
    GiB1,
}

/// Logical classification of a tracked HVCI region.
#[derive(PartialEq, Eq)]
pub enum SpecRegionKind {
    KernelText,
    KernelData,
    VramBar,
    DynamicCode,
}

/// HVCI code/data page state machine matching `libkernel-vbs::hvci::CodePageState`.
#[derive(PartialEq, Eq)]
pub enum SpecCodePageState {
    KernelTextRxImmutable,
    DataNx,
    DynamicStagingRwNx,
    DynamicSealedRx,
    Quarantined,
}

/// Signature verification status matching `libkernel-vbs::hvci::SigStatus`.
#[derive(PartialEq, Eq)]
pub enum SpecSigStatus {
    Valid,
    Missing,
    Invalid,
    WrongKeyring,
}

/// Keyring provenance matching `libkernel-vbs::hvci::KeyringOrigin`.
#[derive(PartialEq, Eq)]
pub enum SpecKeyringOrigin {
    SproutSbctl,
    Unknown,
}

/// Authoritative permission triple for each `SpecCodePageState`.
pub open spec fn spec_state_perm(state: SpecCodePageState) -> SpecHvciPerm {
    match state {
        SpecCodePageState::KernelTextRxImmutable | SpecCodePageState::DynamicSealedRx => {
            SpecHvciPerm { read: true, write: false, exec: true }
        },
        SpecCodePageState::DataNx | SpecCodePageState::DynamicStagingRwNx => {
            SpecHvciPerm { read: true, write: true, exec: false }
        },
        SpecCodePageState::Quarantined => {
            SpecHvciPerm { read: false, write: false, exec: false }
        },
    }
}

pub open spec fn spec_wx_safe(p: SpecHvciPerm) -> bool {
    !(p.write && p.exec)
}

pub open spec fn spec_exec_allowed(perm: SpecStage2ExecPerm, mode: SpecExecPriv) -> bool {
    match mode {
        SpecExecPriv::Supervisor => perm.supervisor_exec,
        SpecExecPriv::User => perm.user_exec,
    }
}

/// Access decision modeled as independent of guest `CR3`.
pub open spec fn spec_write_allowed(state: SpecCodePageState, _guest_cr3: nat) -> bool {
    spec_state_perm(state).write
}

pub open spec fn spec_execute_allowed(
    state: SpecCodePageState,
    perm: SpecStage2ExecPerm,
    mode: SpecExecPriv,
    _guest_cr3: nat,
) -> bool {
    spec_state_perm(state).exec && spec_exec_allowed(perm, mode)
}

/// Full authorization predicate required to atomically seal dynamic code.
pub open spec fn spec_can_seal_dynamic(
    caller_is_vtl1: bool,
    from_state: SpecCodePageState,
    blocklisted: bool,
    sig_status: SpecSigStatus,
    keyring: SpecKeyringOrigin,
    signer_matches_pki: bool,
    hash_matches_image: bool,
) -> bool {
    caller_is_vtl1
        && from_state == SpecCodePageState::DynamicStagingRwNx
        && !blocklisted
        && sig_status == SpecSigStatus::Valid
        && keyring == SpecKeyringOrigin::SproutSbctl
        && signer_matches_pki
        && hash_matches_image
}

/// Abstract seal transition matching `HvciPolicyEngine::seal_dynamic_code`.
pub open spec fn spec_seal_step(
    caller_is_vtl1: bool,
    from_state: SpecCodePageState,
    blocklisted: bool,
    sig_status: SpecSigStatus,
    keyring: SpecKeyringOrigin,
    signer_matches_pki: bool,
    hash_matches_image: bool,
) -> SpecCodePageState {
    if !caller_is_vtl1 || from_state != SpecCodePageState::DynamicStagingRwNx {
        from_state
    } else if blocklisted {
        SpecCodePageState::Quarantined
    } else if sig_status == SpecSigStatus::Valid
        && keyring == SpecKeyringOrigin::SproutSbctl
        && signer_matches_pki
        && hash_matches_image
    {
        SpecCodePageState::DynamicSealedRx
    } else {
        SpecCodePageState::Quarantined
    }
}

/// Proof 1: Every HVCI code/data page state strictly satisfies `W^X`.
pub proof fn lemma_all_code_states_wx_safe(state: SpecCodePageState)
    ensures
        spec_wx_safe(spec_state_perm(state)),
{
}

/// Proof 2: Immutable kernel `.text`/`.rodata` rejects every write regardless of guest CR3.
pub proof fn lemma_kernel_text_immutable_no_write(guest_cr3: nat)
    ensures
        !spec_write_allowed(SpecCodePageState::KernelTextRxImmutable, guest_cr3),
        spec_state_perm(SpecCodePageState::KernelTextRxImmutable).read,
        spec_state_perm(SpecCodePageState::KernelTextRxImmutable).exec,
{
}

/// Proof 3: `DataNx` rejects every instruction fetch regardless of guest CR3 or privilege mode.
pub proof fn lemma_data_nx_no_exec_any_cr3(
    perm: SpecStage2ExecPerm,
    mode: SpecExecPriv,
    guest_cr3: nat,
)
    ensures
        !spec_execute_allowed(SpecCodePageState::DataNx, perm, mode, guest_cr3),
{
}

/// Proof 4: Dynamic code can transition to `DynamicSealedRx` only from `DynamicStagingRwNx`
/// under `VTL1` authority with a valid `Sprout`/`sbctl` signature and unblocked SHA-256 hash.
pub proof fn lemma_dynamic_seal_requires_vtl1_valid_sig_and_unblocked(
    caller_is_vtl1: bool,
    from_state: SpecCodePageState,
    blocklisted: bool,
    sig_status: SpecSigStatus,
    keyring: SpecKeyringOrigin,
    signer_matches_pki: bool,
    hash_matches_image: bool,
)
    requires
        spec_seal_step(
            caller_is_vtl1,
            from_state,
            blocklisted,
            sig_status,
            keyring,
            signer_matches_pki,
            hash_matches_image,
        ) == SpecCodePageState::DynamicSealedRx,
        from_state != SpecCodePageState::DynamicSealedRx,
    ensures
        caller_is_vtl1,
        from_state == SpecCodePageState::DynamicStagingRwNx,
        !blocklisted,
        sig_status == SpecSigStatus::Valid,
        keyring == SpecKeyringOrigin::SproutSbctl,
        signer_matches_pki,
        hash_matches_image,
        spec_wx_safe(spec_state_perm(SpecCodePageState::DynamicSealedRx)),
        !spec_state_perm(SpecCodePageState::DynamicSealedRx).write,
{
}

/// Proof 5: Any unsigned, tampered, wrong-keyring, mismatched, or blocklisted staging page
/// attempted by `VTL1` transitions to `Quarantined` with zero permissions.
pub proof fn lemma_unsigned_or_blocklisted_quarantined(
    blocklisted: bool,
    sig_status: SpecSigStatus,
    keyring: SpecKeyringOrigin,
    signer_matches_pki: bool,
    hash_matches_image: bool,
)
    requires
        blocklisted
            || sig_status != SpecSigStatus::Valid
            || keyring != SpecKeyringOrigin::SproutSbctl
            || !signer_matches_pki
            || !hash_matches_image,
    ensures
        spec_seal_step(
            true,
            SpecCodePageState::DynamicStagingRwNx,
            blocklisted,
            sig_status,
            keyring,
            signer_matches_pki,
            hash_matches_image,
        ) == SpecCodePageState::Quarantined,
        !spec_state_perm(SpecCodePageState::Quarantined).read,
        !spec_state_perm(SpecCodePageState::Quarantined).write,
        !spec_state_perm(SpecCodePageState::Quarantined).exec,
{
}

/// Proof 6: `Quarantined` and `KernelTextRxImmutable` are absorbing under `seal_dynamic_code`.
pub proof fn lemma_quarantined_and_kernel_text_absorbing(
    caller_is_vtl1: bool,
    blocklisted: bool,
    sig_status: SpecSigStatus,
    keyring: SpecKeyringOrigin,
    signer_matches_pki: bool,
    hash_matches_image: bool,
)
    ensures
        spec_seal_step(
            caller_is_vtl1,
            SpecCodePageState::Quarantined,
            blocklisted,
            sig_status,
            keyring,
            signer_matches_pki,
            hash_matches_image,
        ) == SpecCodePageState::Quarantined,
        spec_seal_step(
            caller_is_vtl1,
            SpecCodePageState::KernelTextRxImmutable,
            blocklisted,
            sig_status,
            keyring,
            signer_matches_pki,
            hash_matches_image,
        ) == SpecCodePageState::KernelTextRxImmutable,
{
}

/// Proof 7: Supervisor and user execute permissions are independently enforced across
/// AMD `GMET`, Intel `MBEC`, ARM64 Stage-2 `PXN`/`UXN`, and `SoftwareSplit`.
pub proof fn lemma_stage2_exec_mode_independent_priv(
    perm: SpecStage2ExecPerm,
    state: SpecCodePageState,
    guest_cr3: nat,
)
    ensures
        !perm.user_exec ==> !spec_execute_allowed(state, perm, SpecExecPriv::User, guest_cr3),
        !perm.supervisor_exec
            ==> !spec_execute_allowed(state, perm, SpecExecPriv::Supervisor, guest_cr3),
{
}

/// Hugepage split permission predicate matching `HvciPolicyEngine::split_hugepage_for_dynamic`.
pub open spec fn spec_allow_hugepage_split(kind: SpecRegionKind) -> bool {
    kind == SpecRegionKind::KernelData
}

/// Effective page size retained by a region after an optional dynamic-split attempt.
pub open spec fn spec_effective_page_size(
    original: SpecPageSize,
    kind: SpecRegionKind,
    split_requested: bool,
) -> SpecPageSize {
    if split_requested && spec_allow_hugepage_split(kind) {
        SpecPageSize::KiB4
    } else {
        original
    }
}

/// Proof 8: Unsplit `KernelData` / `VramBar` retain their original `MiB2` / `GiB1` size,
/// and GPU `VramBar` hugepages are never split for dynamic code staging.
pub proof fn lemma_hugepage_preservation_and_vram_bar(
    original: SpecPageSize,
    kind: SpecRegionKind,
    split_requested: bool,
)
    requires
        original == SpecPageSize::MiB2 || original == SpecPageSize::GiB1,
    ensures
        !split_requested ==> spec_effective_page_size(original, kind, split_requested) == original,
        kind == SpecRegionKind::VramBar
            ==> spec_effective_page_size(original, kind, split_requested) == original,
        !spec_allow_hugepage_split(SpecRegionKind::VramBar),
        !spec_allow_hugepage_split(SpecRegionKind::KernelText),
{
}

} // verus!
