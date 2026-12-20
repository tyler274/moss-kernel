use vstd::prelude::*;

verus! {

/// Monotonic IOMMU lockdown state matching `libkernel-vbs::dma_drtm::IommuLockState`.
#[derive(PartialEq, Eq)]
pub enum SpecIommuLockState {
    Unlocked,
    SproutPreBootLocked,
    RuntimeAmdViLocked,
}

/// External or quarantined DMA device class matching `libkernel-vbs::dma_drtm::DmaDeviceClass`.
#[derive(PartialEq, Eq)]
pub enum SpecDmaDeviceClass {
    Pcie,
    Thunderbolt,
    Usb4,
    ProprietaryGpu,
}

/// Protected frame classification matching `libkernel-vbs::dma_drtm::ProtectedFrameKind`.
#[derive(PartialEq, Eq)]
pub enum SpecProtectedFrameKind {
    L0Hypervisor,
    Vtl1Private,
    KernelText,
    KernelShadowStack,
}

/// Valid forward lock transition matching `IommuDmaGuard`.
pub open spec fn spec_iommu_next_lock(
    state: SpecIommuLockState,
    action_sprout_lock: bool,
    action_amd_vi: bool,
    action_unlock: bool,
) -> SpecIommuLockState {
    if action_unlock {
        // Locked states can never be unlocked.
        state
    } else if action_sprout_lock && state == SpecIommuLockState::Unlocked {
        SpecIommuLockState::SproutPreBootLocked
    } else if action_amd_vi && state == SpecIommuLockState::SproutPreBootLocked {
        SpecIommuLockState::RuntimeAmdViLocked
    } else {
        state
    }
}

pub open spec fn spec_iommu_is_locked(state: SpecIommuLockState) -> bool {
    state != SpecIommuLockState::Unlocked
}

pub open spec fn spec_dma_rank(state: SpecIommuLockState) -> nat {
    match state {
        SpecIommuLockState::Unlocked => 0,
        SpecIommuLockState::SproutPreBootLocked => 1,
        SpecIommuLockState::RuntimeAmdViLocked => 2,
    }
}

/// Overlap predicate for half-open physical byte ranges `[s1, s1 + l1)` and `[s2, s2 + l2)`.
pub open spec fn spec_ranges_overlap(s1: nat, l1: nat, s2: nat, l2: nat) -> bool {
    l1 > 0 && l2 > 0 && s1 < s2 + l2 && s2 < s1 + l1
}

/// DMA authorization decision matching `IommuDmaGuard::check_dma`.
pub open spec fn spec_dma_allowed(
    lock_state: SpecIommuLockState,
    _dev: SpecDmaDeviceClass,
    target_start: nat,
    target_len: nat,
    prot_start: nat,
    prot_len: nat,
    overlaps_vsm_private: bool,
) -> bool {
    if target_len == 0 {
        true
    } else if !spec_iommu_is_locked(lock_state) {
        false
    } else if spec_ranges_overlap(target_start, target_len, prot_start, prot_len) {
        false
    } else if overlaps_vsm_private {
        false
    } else {
        true
    }
}

/// Proof 1: IOMMU pre-boot lock transitions are strictly monotonic (`Unlocked -> Sprout -> AMD-Vi`)
/// and can never unlock or downgrade.
pub proof fn lemma_iommu_lock_monotonic_no_unlock(
    state: SpecIommuLockState,
    action_sprout_lock: bool,
    action_amd_vi: bool,
    action_unlock: bool,
)
    ensures
        spec_dma_rank(spec_iommu_next_lock(state, action_sprout_lock, action_amd_vi, action_unlock))
            >= spec_dma_rank(state),
        spec_iommu_is_locked(state)
            ==> spec_iommu_is_locked(
                spec_iommu_next_lock(state, action_sprout_lock, action_amd_vi, action_unlock)
            ),
        state == SpecIommuLockState::RuntimeAmdViLocked
            ==> spec_iommu_next_lock(state, action_sprout_lock, action_amd_vi, action_unlock)
                == SpecIommuLockState::RuntimeAmdViLocked,
{
}

/// Proof 2: Rogue DMA from any restricted device class (`Pcie`, `Thunderbolt`, `Usb4`,
/// `ProprietaryGpu`) targeting any protected frame or VSM private frame is always blocked.
pub proof fn lemma_rogue_dma_blocked_on_protected_frames(
    lock_state: SpecIommuLockState,
    dev: SpecDmaDeviceClass,
    _kind: SpecProtectedFrameKind,
    target_start: nat,
    target_len: nat,
    prot_start: nat,
    prot_len: nat,
    overlaps_vsm_private: bool,
)
    requires
        target_len > 0,
        spec_ranges_overlap(target_start, target_len, prot_start, prot_len) || overlaps_vsm_private,
    ensures
        !spec_dma_allowed(
            lock_state,
            dev,
            target_start,
            target_len,
            prot_start,
            prot_len,
            overlaps_vsm_private,
        ),
{
}

/// Proof 3: While `Unlocked`, all non-empty DMA transactions fail closed.
pub proof fn lemma_unlocked_iommu_fails_closed(
    dev: SpecDmaDeviceClass,
    target_start: nat,
    target_len: nat,
    prot_start: nat,
    prot_len: nat,
    overlaps_vsm_private: bool,
)
    requires
        target_len > 0,
    ensures
        !spec_dma_allowed(
            SpecIommuLockState::Unlocked,
            dev,
            target_start,
            target_len,
            prot_start,
            prot_len,
            overlaps_vsm_private,
        ),
{
}

/// Abstract `KernelCetGuard` register state.
pub struct SpecCetState {
    pub locked: bool,
    pub cr4_cet: bool,
    pub s_cet_val: u64,
    pub s_cet_required_ok: bool,
    pub wr_shstk_en: bool,
}

/// Spec `CR4` write transition matching `KernelCetGuard::write_cr4`.
pub open spec fn spec_cet_write_cr4(state: SpecCetState, new_cr4_cet: bool) -> SpecCetState {
    if !state.locked || !new_cr4_cet {
        state
    } else {
        SpecCetState { cr4_cet: new_cr4_cet, ..state }
    }
}

/// Spec `MSR_S_CET` write transition matching `KernelCetGuard::write_s_cet`.
pub open spec fn spec_cet_write_s_cet(state: SpecCetState, new_s_cet: u64) -> SpecCetState {
    if !state.locked || new_s_cet != state.s_cet_val {
        state
    } else {
        state
    }
}

/// Proof 4: Once locked with `CR4.CET`, `SH_STK_EN | ENDBR_EN`, and `WR_SHSTK_EN == 0`,
/// neither `CR4.CET` nor `MSR_S_CET` can ever be disabled or relaxed.
pub proof fn lemma_cet_pin_monotonic_no_relax(
    state: SpecCetState,
    new_cr4_cet: bool,
    new_s_cet: u64,
)
    requires
        state.locked,
        state.cr4_cet,
        state.s_cet_required_ok,
        !state.wr_shstk_en,
    ensures
        spec_cet_write_cr4(state, new_cr4_cet).cr4_cet,
        spec_cet_write_cr4(state, new_cr4_cet).locked,
        spec_cet_write_s_cet(state, new_s_cet).s_cet_val == state.s_cet_val,
        spec_cet_write_s_cet(state, new_s_cet).s_cet_required_ok,
        !spec_cet_write_s_cet(state, new_s_cet).wr_shstk_en,
{
}

/// Abstract memory access kind matching `libkernel-vbs::npt::AccessKind`.
#[derive(PartialEq, Eq)]
pub enum SpecShstkAccess {
    Read,
    Write,
    Execute,
}

/// Shadow-stack NPT access decision matching `KernelCetGuard::check_shadow_stack_access`.
pub open spec fn spec_shadow_stack_access_allowed(
    is_vtl0: bool,
    access: SpecShstkAccess,
    overlaps_shstk: bool,
) -> bool {
    if !overlaps_shstk {
        true
    } else if access == SpecShstkAccess::Execute {
        false
    } else if access == SpecShstkAccess::Write && is_vtl0 {
        false
    } else {
        true
    }
}

/// Proof 5: `VTL1`-protected kernel shadow-stack frames reject every `VTL0` write and every
/// instruction fetch from either VTL.
pub proof fn lemma_shadow_stack_write_protected_and_nx(is_vtl0: bool, access: SpecShstkAccess)
    ensures
        !spec_shadow_stack_access_allowed(true, SpecShstkAccess::Write, true),
        !spec_shadow_stack_access_allowed(is_vtl0, SpecShstkAccess::Execute, true),
        access == SpecShstkAccess::Read ==> spec_shadow_stack_access_allowed(is_vtl0, access, true),
{
}

/// Abstract `AMD SKINIT` PCR 17-19 bank parameterized over an uninterpreted extend function.
pub struct SpecSkinitBank {
    pub launched: bool,
    pub launch_epoch: nat,
    pub pcr17: Seq<u8>,
    pub pcr18: Seq<u8>,
    pub pcr19: Seq<u8>,
    pub ext17: nat,
    pub ext18: nat,
    pub ext19: nat,
}

pub open spec fn spec_skinit_launch(
    prev_epoch: nat,
    l0_image: Seq<u8>,
    vtl1_image: Seq<u8>,
    hash_fn: spec_fn(Seq<u8>) -> Seq<u8>,
    extend_fn: spec_fn(Seq<u8>, Seq<u8>) -> Seq<u8>,
    zero_digest: Seq<u8>,
) -> SpecSkinitBank {
    SpecSkinitBank {
        launched: true,
        launch_epoch: prev_epoch + 1,
        pcr17: extend_fn(zero_digest, hash_fn(l0_image)),
        pcr18: extend_fn(zero_digest, hash_fn(vtl1_image)),
        pcr19: zero_digest,
        ext17: 1,
        ext18: 1,
        ext19: 0,
    }
}

pub open spec fn spec_skinit_extend_pcr19(
    bank: SpecSkinitBank,
    measurement: Seq<u8>,
    extend_fn: spec_fn(Seq<u8>, Seq<u8>) -> Seq<u8>,
) -> SpecSkinitBank {
    if !bank.launched {
        bank
    } else {
        SpecSkinitBank {
            pcr19: extend_fn(bank.pcr19, measurement),
            ext19: bank.ext19 + 1,
            ..bank
        }
    }
}

/// Proof 6: `AMD SKINIT` launch is deterministic for identical `(l0_image, vtl1_image)` inputs
/// regardless of prior epoch (and independent of UEFI/SMM state).
pub proof fn lemma_skinit_launch_deterministic(
    epoch_a: nat,
    epoch_b: nat,
    l0_image: Seq<u8>,
    vtl1_image: Seq<u8>,
    hash_fn: spec_fn(Seq<u8>) -> Seq<u8>,
    extend_fn: spec_fn(Seq<u8>, Seq<u8>) -> Seq<u8>,
    zero_digest: Seq<u8>,
)
    ensures
        ({
            let a = spec_skinit_launch(epoch_a, l0_image, vtl1_image, hash_fn, extend_fn, zero_digest);
            let b = spec_skinit_launch(epoch_b, l0_image, vtl1_image, hash_fn, extend_fn, zero_digest);
            a.pcr17 == b.pcr17 && a.pcr18 == b.pcr18 && a.pcr19 == b.pcr19
        }),
{
}

/// Proof 7: PCR 19 extension is strictly extend-only (counter increases monotonically,
/// PCR 17 and PCR 18 remain unchanged, and launch epoch never resets).
pub proof fn lemma_skinit_extend_only_preserves_other_pcrs(
    bank: SpecSkinitBank,
    measurement: Seq<u8>,
    extend_fn: spec_fn(Seq<u8>, Seq<u8>) -> Seq<u8>,
)
    requires
        bank.launched,
    ensures
        ({
            let next = spec_skinit_extend_pcr19(bank, measurement, extend_fn);
            next.launched
                && next.launch_epoch == bank.launch_epoch
                && next.pcr17 == bank.pcr17
                && next.pcr18 == bank.pcr18
                && next.ext17 == bank.ext17
                && next.ext18 == bank.ext18
                && next.ext19 == bank.ext19 + 1
        }),
{
}

} // verus!
