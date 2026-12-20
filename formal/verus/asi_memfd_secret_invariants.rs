use vstd::prelude::*;

verus! {

/// Operating mode for Kernel Address Space Isolation (ASI).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AsiMode {
    Strict,
    VmmOnly,
    Off,
}

/// Operating mode for speculative-execution mitigations.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SpecMitigationMode {
    Strict,
    Balanced,
    Off,
}

/// Kernel page-table view.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KernelView {
    FullKernel,
    ReducedUntrusted,
}

/// Security classification of a physical frame.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FrameClass {
    KernelText,
    SharedData,
    ZfsKey,
    MemfdSecret,
    TenantRam { owner: nat },
}

/// Execution boundary transition kind.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TransitionKind {
    VmExit,
    GenericIo,
    SyscallEntry,
    SyscallExit,
    TrustedRtFastPath,
}

/// Per-partition fast-path override flags.
pub struct PartitionOverride {
    pub trusted_fast_path: bool,
    pub skip_asi_cr3_switch: bool,
    pub skip_ibpb: bool,
    pub skip_verw: bool,
}

/// Single frame entry in the abstract ASI page-table model.
pub struct AsiFrameEntry {
    pub frame_id: nat,
    pub class: FrameClass,
    pub mapped_full: bool,
    pub mapped_reduced: bool,
}

/// Abstract state of `AsiAddressSpaceModel`.
pub struct AsiModelState {
    pub mode: AsiMode,
    pub active_view: KernelView,
    pub active_tenant: Option<nat>,
    pub frames: Seq<AsiFrameEntry>,
}

/// Class admission predicate for `ReducedUntrusted`.
pub open spec fn class_allowed_in_reduced(class: FrameClass, active_tenant: Option<nat>) -> bool {
    match class {
        FrameClass::KernelText => true,
        FrameClass::SharedData => true,
        FrameClass::ZfsKey => false,
        FrameClass::MemfdSecret => false,
        FrameClass::TenantRam { owner } => match active_tenant {
            Some(t) => t == owner,
            None => false,
        },
    }
}

/// Class admission predicate for `FullKernel`.
pub open spec fn class_allowed_in_full(class: FrameClass) -> bool {
    match class {
        FrameClass::MemfdSecret => false,
        _ => true,
    }
}

/// Single-frame isolation invariant.
pub open spec fn frame_isolation_clean(e: AsiFrameEntry, active_tenant: Option<nat>) -> bool {
    (!e.mapped_full || class_allowed_in_full(e.class))
        && (!e.mapped_reduced || class_allowed_in_reduced(e.class, active_tenant))
}

/// Full address-space isolation invariant over all registered frames.
pub open spec fn asi_isolation_invariant(s: AsiModelState) -> bool {
    forall|i: int|
        0 <= i < s.frames.len() ==>
            frame_isolation_clean(#[trigger] s.frames[i], s.active_tenant)
}

/// Fails closed unless both `trusted_fast_path` and `skip_asi_cr3_switch` hold.
pub open spec fn requires_reduced_view(
    mode: AsiMode,
    transition: TransitionKind,
    ov: PartitionOverride,
) -> bool {
    match mode {
        AsiMode::Off => false,
        AsiMode::Strict => match transition {
            TransitionKind::TrustedRtFastPath => !(ov.trusted_fast_path && ov.skip_asi_cr3_switch),
            _ => true,
        },
        AsiMode::VmmOnly => match transition {
            TransitionKind::VmExit => true,
            _ => false,
        },
    }
}

/// Abstract `enter_transition` that scrubs any frame disallowed in the new
/// tenant's reduced view.
pub open spec fn scrub_reduced_for_tenant(
    frames: Seq<AsiFrameEntry>,
    tenant: Option<nat>,
) -> Seq<AsiFrameEntry> {
    Seq::new(
        frames.len(),
        |i: int| {
            let e = frames[i];
            AsiFrameEntry {
                frame_id: e.frame_id,
                class: e.class,
                mapped_full: e.mapped_full,
                mapped_reduced: e.mapped_reduced && class_allowed_in_reduced(e.class, tenant),
            }
        },
    )
}

/// Proves that `ZfsKey`, `MemfdSecret`, and sibling `TenantRam` are never
/// mapped in `ReducedUntrusted` under any clean ASI state, and `MemfdSecret`
/// is never mapped in `FullKernel`.
pub proof fn lemma_reduced_view_excludes_secrets_and_siblings(
    s: AsiModelState,
    i: int,
)
    requires
        asi_isolation_invariant(s),
        0 <= i < s.frames.len(),
    ensures
        (match s.frames[i].class {
            FrameClass::ZfsKey => !s.frames[i].mapped_reduced,
            FrameClass::MemfdSecret => !s.frames[i].mapped_reduced && !s.frames[i].mapped_full,
            FrameClass::TenantRam { owner } => match s.active_tenant {
                Some(t) => t != owner ==> !s.frames[i].mapped_reduced,
                None => !s.frames[i].mapped_reduced,
            },
            _ => true,
        }),
{
    assert(frame_isolation_clean(s.frames[i], s.active_tenant));
}

/// Proves that registering a validated frame preserves `asi_isolation_invariant`.
pub proof fn lemma_register_frame_preserves_isolation(
    s: AsiModelState,
    frame_id: nat,
    class: FrameClass,
    map_full: bool,
    map_reduced: bool,
)
    requires
        asi_isolation_invariant(s),
        !map_full || class_allowed_in_full(class),
        !map_reduced || class_allowed_in_reduced(class, s.active_tenant),
    ensures
        asi_isolation_invariant(AsiModelState {
            mode: s.mode,
            active_view: s.active_view,
            active_tenant: s.active_tenant,
            frames: s.frames.push(AsiFrameEntry {
                frame_id,
                class,
                mapped_full: map_full,
                mapped_reduced: map_reduced,
            }),
        }),
{
    let entry = AsiFrameEntry {
        frame_id,
        class,
        mapped_full: map_full,
        mapped_reduced: map_reduced,
    };
    let s2 = AsiModelState {
        mode: s.mode,
        active_view: s.active_view,
        active_tenant: s.active_tenant,
        frames: s.frames.push(entry),
    };
    assert forall|i: int| 0 <= i < s2.frames.len() implies
        frame_isolation_clean(#[trigger] s2.frames[i], s2.active_tenant)
    by {
        if i < s.frames.len() {
            assert(frame_isolation_clean(s.frames[i], s.active_tenant));
        } else {
            assert(s2.frames[i] == entry);
        }
    }
}

/// Proves that switching tenants and scrubbing reduced mappings preserves
/// `asi_isolation_invariant` and unmaps the previous tenant's RAM, `ZfsKey`,
/// and `MemfdSecret`.
pub proof fn lemma_transition_scrub_preserves_isolation(
    s: AsiModelState,
    transition: TransitionKind,
    next_tenant: Option<nat>,
    ov: PartitionOverride,
)
    requires
        asi_isolation_invariant(s),
    ensures
        ({
            let use_reduced = requires_reduced_view(s.mode, transition, ov);
            let new_view = if use_reduced { KernelView::ReducedUntrusted } else { KernelView::FullKernel };
            let new_tenant = if use_reduced { next_tenant } else { None };
            let next = AsiModelState {
                mode: s.mode,
                active_view: new_view,
                active_tenant: new_tenant,
                frames: scrub_reduced_for_tenant(s.frames, new_tenant),
            };
            asi_isolation_invariant(next)
                && (s.mode == AsiMode::Strict && !ov.trusted_fast_path
                    ==> next.active_view == KernelView::ReducedUntrusted)
                && (s.mode == AsiMode::VmmOnly && transition == TransitionKind::VmExit
                    ==> next.active_view == KernelView::ReducedUntrusted)
        }),
{
    let use_reduced = requires_reduced_view(s.mode, transition, ov);
    let new_view = if use_reduced { KernelView::ReducedUntrusted } else { KernelView::FullKernel };
    let new_tenant = if use_reduced { next_tenant } else { None };
    let scrubbed = scrub_reduced_for_tenant(s.frames, new_tenant);
    let next = AsiModelState {
        mode: s.mode,
        active_view: new_view,
        active_tenant: new_tenant,
        frames: scrubbed,
    };
    assert forall|i: int| 0 <= i < next.frames.len() implies
        frame_isolation_clean(#[trigger] next.frames[i], next.active_tenant)
    by {
        assert(frame_isolation_clean(s.frames[i], s.active_tenant));
    }
}

/// Proves that `exit_to_full_kernel` clears all tenant-scoped reduced mappings
/// while preserving `asi_isolation_invariant`.
pub proof fn lemma_exit_to_full_preserves_isolation(s: AsiModelState)
    requires
        asi_isolation_invariant(s),
    ensures
        ({
            let next = AsiModelState {
                mode: s.mode,
                active_view: KernelView::FullKernel,
                active_tenant: None,
                frames: scrub_reduced_for_tenant(s.frames, None),
            };
            asi_isolation_invariant(next)
                && (forall|i: int|
                    0 <= i < next.frames.len()
                        ==> (match (#[trigger] next.frames[i]).class {
                            FrameClass::TenantRam { .. } => !next.frames[i].mapped_reduced,
                            _ => true,
                        }))
        }),
{
    let scrubbed = scrub_reduced_for_tenant(s.frames, None);
    let next = AsiModelState {
        mode: s.mode,
        active_view: KernelView::FullKernel,
        active_tenant: None,
        frames: scrubbed,
    };
    assert forall|i: int| 0 <= i < next.frames.len() implies
        frame_isolation_clean(#[trigger] next.frames[i], next.active_tenant)
    by {
        assert(frame_isolation_clean(s.frames[i], s.active_tenant));
    }
}

// ============================================================================
// memfd_secret(2) frame isolation and zeroize-before-reuse invariants
// ============================================================================

/// Allocation state of a single `memfd_secret(2)` frame.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SecretFrameState {
    Free,
    Allocated,
}

/// Abstract state of a single `memfd_secret(2)` backing frame.
pub struct SecretFrame {
    pub pfn: nat,
    pub generation: nat,
    pub state: SecretFrameState,
    pub mapped_in_kva: bool,
    pub direct_mapped: bool,
    pub swappable: bool,
    pub bytes: Seq<u8>,
}

/// All bytes in `bytes` are zero.
pub open spec fn all_zero(bytes: Seq<u8>) -> bool {
    forall|i: int| 0 <= i < bytes.len() ==> bytes[i] == 0u8
}

/// Per-frame `memfd_secret(2)` security invariant: never mapped in KVA or
/// direct map, never swappable, and strictly all-zero whenever free.
pub open spec fn secret_frame_invariant(f: SecretFrame) -> bool {
    !f.mapped_in_kva
        && !f.direct_mapped
        && !f.swappable
        && (f.state == SecretFrameState::Free ==> all_zero(f.bytes))
}

/// Store-wide `memfd_secret(2)` invariant.
pub open spec fn secret_store_invariant(frames: Seq<SecretFrame>) -> bool {
    forall|i: int| 0 <= i < frames.len() ==> secret_frame_invariant(#[trigger] frames[i])
}

/// Abstract wipe transition returning a sequence of identical length filled
/// with zero bytes.
pub open spec fn zeroize_seq(len: nat) -> Seq<u8> {
    Seq::new(len, |_i: int| 0u8)
}

/// Proves that allocating a free secret frame yields an all-zero, KVA-unmapped,
/// direct-map-unmapped, non-swappable frame with a strictly newer generation.
pub proof fn lemma_secret_alloc_yields_zero_isolated_frame(
    frames: Seq<SecretFrame>,
    slot: int,
)
    requires
        secret_store_invariant(frames),
        0 <= slot < frames.len(),
        frames[slot].state == SecretFrameState::Free,
    ensures
        ({
            let old_f = frames[slot];
            let new_f = SecretFrame {
                pfn: old_f.pfn,
                generation: old_f.generation + 1,
                state: SecretFrameState::Allocated,
                mapped_in_kva: false,
                direct_mapped: false,
                swappable: false,
                bytes: old_f.bytes,
            };
            let next = frames.update(slot, new_f);
            secret_store_invariant(next)
                && all_zero(new_f.bytes)
                && new_f.generation > old_f.generation
                && !new_f.mapped_in_kva
                && !new_f.direct_mapped
                && !new_f.swappable
        }),
{
    let old_f = frames[slot];
    assert(secret_frame_invariant(old_f));
    let new_f = SecretFrame {
        pfn: old_f.pfn,
        generation: old_f.generation + 1,
        state: SecretFrameState::Allocated,
        mapped_in_kva: false,
        direct_mapped: false,
        swappable: false,
        bytes: old_f.bytes,
    };
    let next = frames.update(slot, new_f);
    assert forall|i: int| 0 <= i < next.len() implies secret_frame_invariant(#[trigger] next[i])
    by {
        if i == slot {
            assert(secret_frame_invariant(new_f));
        } else {
            assert(next[i] == frames[i]);
            assert(secret_frame_invariant(frames[i]));
        }
    }
}

/// Proves that freeing an allocated secret frame wipes every byte before
/// marking it `Free`, preserving `secret_store_invariant`, rejecting KVA/swap
/// exposure, and guaranteeing subsequent reuse sees only zero bytes.
pub proof fn lemma_secret_free_zeroizes_before_reuse(
    frames: Seq<SecretFrame>,
    slot: int,
    caller_gen: nat,
)
    requires
        secret_store_invariant(frames),
        0 <= slot < frames.len(),
        frames[slot].state == SecretFrameState::Allocated,
        frames[slot].generation == caller_gen,
    ensures
        ({
            let old_f = frames[slot];
            let freed = SecretFrame {
                pfn: old_f.pfn,
                generation: old_f.generation,
                state: SecretFrameState::Free,
                mapped_in_kva: false,
                direct_mapped: false,
                swappable: false,
                bytes: zeroize_seq(old_f.bytes.len()),
            };
            let after_free = frames.update(slot, freed);
            secret_store_invariant(after_free)
                && all_zero(after_free[slot].bytes)
                && after_free[slot].state == SecretFrameState::Free
                && !after_free[slot].mapped_in_kva
                && !after_free[slot].direct_mapped
                && !after_free[slot].swappable
        }),
{
    let old_f = frames[slot];
    let freed = SecretFrame {
        pfn: old_f.pfn,
        generation: old_f.generation,
        state: SecretFrameState::Free,
        mapped_in_kva: false,
        direct_mapped: false,
        swappable: false,
        bytes: zeroize_seq(old_f.bytes.len()),
    };
    assert(all_zero(freed.bytes));
    let after_free = frames.update(slot, freed);
    assert forall|i: int| 0 <= i < after_free.len() implies
        secret_frame_invariant(#[trigger] after_free[i])
    by {
        if i == slot {
            assert(secret_frame_invariant(freed));
        } else {
            assert(after_free[i] == frames[i]);
            assert(secret_frame_invariant(frames[i]));
        }
    }
}

/// Proves that a full free -> realloc cycle always delivers all-zero bytes and
/// invalidates the prior generation handle (preventing stale-handle reuse).
pub proof fn lemma_secret_reuse_always_zero_and_fresh_gen(
    frames: Seq<SecretFrame>,
    slot: int,
    old_gen: nat,
)
    requires
        secret_store_invariant(frames),
        0 <= slot < frames.len(),
        frames[slot].state == SecretFrameState::Allocated,
        frames[slot].generation == old_gen,
    ensures
        ({
            let old_f = frames[slot];
            let freed = SecretFrame {
                pfn: old_f.pfn,
                generation: old_f.generation,
                state: SecretFrameState::Free,
                mapped_in_kva: false,
                direct_mapped: false,
                swappable: false,
                bytes: zeroize_seq(old_f.bytes.len()),
            };
            let after_free = frames.update(slot, freed);
            let reused = SecretFrame {
                pfn: freed.pfn,
                generation: freed.generation + 1,
                state: SecretFrameState::Allocated,
                mapped_in_kva: false,
                direct_mapped: false,
                swappable: false,
                bytes: freed.bytes,
            };
            let after_realloc = after_free.update(slot, reused);
            secret_store_invariant(after_realloc)
                && all_zero(after_realloc[slot].bytes)
                && after_realloc[slot].generation != old_gen
                && !after_realloc[slot].mapped_in_kva
                && !after_realloc[slot].direct_mapped
                && !after_realloc[slot].swappable
        }),
{
    lemma_secret_free_zeroizes_before_reuse(frames, slot, old_gen);
    let old_f = frames[slot];
    let freed = SecretFrame {
        pfn: old_f.pfn,
        generation: old_f.generation,
        state: SecretFrameState::Free,
        mapped_in_kva: false,
        direct_mapped: false,
        swappable: false,
        bytes: zeroize_seq(old_f.bytes.len()),
    };
    let after_free = frames.update(slot, freed);
    lemma_secret_alloc_yields_zero_isolated_frame(after_free, slot);
}

// ============================================================================
// Zen 5 speculative-execution hygiene barrier planning invariants
// ============================================================================

/// Hardware speculative-execution capabilities.
pub struct CpuSpecCaps {
    pub has_ibpb: bool,
    pub has_stibp: bool,
    pub has_srso_no: bool,
    pub has_ibpb_brtype: bool,
    pub has_verw_clear: bool,
}

/// Fallback warnings for policy-required barriers missing on hardware.
pub struct SpecFallbackFlags {
    pub missing_ibpb: bool,
    pub missing_stibp: bool,
    pub missing_srso_mitigation: bool,
    pub missing_verw_clear: bool,
}

/// Planned barrier emission for a boundary transition.
pub struct BarrierPlan {
    pub ibpb: bool,
    pub stibp: bool,
    pub verw: bool,
    pub srso_ibpb_required: bool,
    pub asi_cr3_switch: bool,
    pub fallbacks: SpecFallbackFlags,
}

/// Pure specification matching `Zen5SpecHygiene::plan_transition`.
pub open spec fn plan_transition(
    asi_mode: AsiMode,
    spec_mode: SpecMitigationMode,
    caps: CpuSpecCaps,
    transition: TransitionKind,
    ov: PartitionOverride,
) -> BarrierPlan {
    let asi_cr3_switch = requires_reduced_view(asi_mode, transition, ov);
    let is_trusted_fast = transition == TransitionKind::TrustedRtFastPath && ov.trusted_fast_path;
    let want_ibpb = match spec_mode {
        SpecMitigationMode::Off => false,
        SpecMitigationMode::Strict => if is_trusted_fast { !ov.skip_ibpb } else { true },
        SpecMitigationMode::Balanced => {
            if is_trusted_fast {
                !ov.skip_ibpb
            } else {
                match transition {
                    TransitionKind::VmExit => true,
                    TransitionKind::TrustedRtFastPath => true,
                    TransitionKind::GenericIo => false,
                    TransitionKind::SyscallEntry => !caps.has_srso_no,
                    TransitionKind::SyscallExit => false,
                }
            }
        }
    };
    let want_stibp = match spec_mode {
        SpecMitigationMode::Off => false,
        _ => true,
    };
    let want_verw = match spec_mode {
        SpecMitigationMode::Off => false,
        SpecMitigationMode::Strict => if is_trusted_fast { !ov.skip_verw } else { true },
        SpecMitigationMode::Balanced => {
            if is_trusted_fast {
                !ov.skip_verw
            } else {
                match transition {
                    TransitionKind::SyscallEntry => false,
                    _ => true,
                }
            }
        }
    };
    let want_srso_ibpb = match spec_mode {
        SpecMitigationMode::Off => false,
        SpecMitigationMode::Strict => {
            if is_trusted_fast {
                !caps.has_srso_no && !ov.skip_ibpb
            } else {
                !caps.has_srso_no
            }
        }
        SpecMitigationMode::Balanced => {
            if is_trusted_fast {
                !caps.has_srso_no && !ov.skip_ibpb
            } else {
                match transition {
                    TransitionKind::VmExit => !caps.has_srso_no,
                    TransitionKind::TrustedRtFastPath => !caps.has_srso_no,
                    TransitionKind::SyscallEntry => !caps.has_srso_no,
                    _ => false,
                }
            }
        }
    };
    let ibpb_requested = want_ibpb || want_srso_ibpb;
    BarrierPlan {
        ibpb: ibpb_requested && caps.has_ibpb,
        stibp: want_stibp && caps.has_stibp,
        verw: want_verw && caps.has_verw_clear,
        srso_ibpb_required: want_srso_ibpb,
        asi_cr3_switch,
        fallbacks: SpecFallbackFlags {
            missing_ibpb: ibpb_requested && !caps.has_ibpb,
            missing_stibp: want_stibp && !caps.has_stibp,
            missing_srso_mitigation: want_srso_ibpb && !(caps.has_ibpb && caps.has_ibpb_brtype),
            missing_verw_clear: want_verw && !caps.has_verw_clear,
        },
    }
}

/// Proves that `Strict` mode emits every supported barrier (or reports the
/// exact missing-hardware fallback) on every untrusted transition, including
/// a spoofed `TrustedRtFastPath` without `trusted_fast_path`.
pub proof fn lemma_strict_spec_hygiene_complete_and_sound(
    asi_mode: AsiMode,
    caps: CpuSpecCaps,
    transition: TransitionKind,
    ov: PartitionOverride,
)
    ensures
        ({
            let p = plan_transition(asi_mode, SpecMitigationMode::Strict, caps, transition, ov);
            let untrusted = transition != TransitionKind::TrustedRtFastPath
                || !ov.trusted_fast_path;
            (!caps.has_ibpb ==> !p.ibpb)
                && (!caps.has_stibp ==> !p.stibp)
                && (!caps.has_verw_clear ==> !p.verw)
                && (untrusted ==> (
                    p.ibpb == caps.has_ibpb
                        && p.fallbacks.missing_ibpb == !caps.has_ibpb
                        && p.stibp == caps.has_stibp
                        && p.fallbacks.missing_stibp == !caps.has_stibp
                        && p.verw == caps.has_verw_clear
                        && p.fallbacks.missing_verw_clear == !caps.has_verw_clear
                        && p.srso_ibpb_required == !caps.has_srso_no
                        && p.fallbacks.missing_srso_mitigation
                            == (!caps.has_srso_no && !(caps.has_ibpb && caps.has_ibpb_brtype))
                        && (asi_mode == AsiMode::Strict ==> p.asi_cr3_switch)
                ))
        }),
{
}

/// Proves that an untrusted partition can never silence `IBPB`, `VERW`, or the
/// ASI `CR3` switch under `Strict` mode even if it sets all `skip_*` flags.
pub proof fn lemma_untrusted_override_cannot_weaken_strict(
    caps: CpuSpecCaps,
    transition: TransitionKind,
    ov: PartitionOverride,
)
    requires
        !ov.trusted_fast_path,
    ensures
        ({
            let p = plan_transition(AsiMode::Strict, SpecMitigationMode::Strict, caps, transition, ov);
            p.asi_cr3_switch
                && (p.ibpb || p.fallbacks.missing_ibpb)
                && (p.stibp || p.fallbacks.missing_stibp)
                && (p.verw || p.fallbacks.missing_verw_clear)
        }),
{
}

} // verus!
