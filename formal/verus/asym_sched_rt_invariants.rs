//! Direct Verus-to-crate refinement proofs for the `M6.10` `Moss-RT` hard-RT
//! determinism lock (`DAB-535`), binding `crates/libkernel-rt/src/rt_asym_lock.rs`
//! via `#[path]`.
//!
//! Zero `assume`, zero `admit`, zero `external_body`, zero stubs.

use vstd::prelude::*;

#[path = "../../crates/libkernel-rt/src/rt_asym_lock.rs"]
pub mod rt_asym_lock;

verus! {

/// Proves that `mask_irqs_outside_rt` strips both `rt_isolated_mask` and all
/// offline CPUs while leaving general-purpose online CPUs intact.
pub fn verify_mask_irqs_outside_rt_refinement(
    requested_mask: u64,
    rt_isolated_mask: u64,
    online_cpu_mask: u64,
) -> (masked: u64)
    ensures
        (masked & rt_isolated_mask) == 0u64,
        (masked & !online_cpu_mask) == 0u64,
        masked == (requested_mask & online_cpu_mask & !rt_isolated_mask),
{
    rt_asym_lock::mask_irqs_outside_rt(requested_mask, rt_isolated_mask, online_cpu_mask)
}

/// Proves that `RtDeterminismLock::engage` establishes fixed OPP pinning,
/// online-subset containment, and HFI/thermal IRQ disjointness from RT cores,
/// and fails closed on empty masks, offline RT bits, or zero frequency.
pub fn verify_engage_establishes_rt_isolation(
    online_cpu_mask: u64,
    rt_isolated_mask: u64,
    pinned_opp_level: u32,
    pinned_khz: u32,
    requested_hfi_mask: u64,
    requested_thermal_mask: u64,
) -> (res: Result<rt_asym_lock::RtDeterminismLock, rt_asym_lock::RtAsymLockError>)
    ensures
        match res {
            Ok(lock) =>
                lock.spec_locked()
                    && lock.spec_invariant_holds()
                    && lock.spec_rt_mask() == rt_isolated_mask
                    && lock.spec_pinned_opp_level() == pinned_opp_level
                    && lock.spec_pinned_khz() == pinned_khz
                    && (lock.spec_hfi_mask() & rt_isolated_mask) == 0u64
                    && (lock.spec_thermal_mask() & rt_isolated_mask) == 0u64
                    && (lock.spec_hfi_mask() & !online_cpu_mask) == 0u64
                    && (lock.spec_thermal_mask() & !online_cpu_mask) == 0u64,
            Err(_) =>
                rt_isolated_mask == 0u64
                    || (rt_isolated_mask & !online_cpu_mask) != 0u64
                    || pinned_khz == 0u32,
        }
{
    rt_asym_lock::RtDeterminismLock::engage(
        online_cpu_mask,
        rt_isolated_mask,
        pinned_opp_level,
        pinned_khz,
        requested_hfi_mask,
        requested_thermal_mask,
    )
}

/// Proves that once locked, any OPP change touching `rt_isolated_mask` is
/// denied, while non-inverted OPP changes strictly on general-purpose cores
/// remain allowed.
pub fn verify_opp_lock_and_gp_non_interference(
    lock: &rt_asym_lock::RtDeterminismLock,
    cpu_mask: u64,
    new_min_khz: u32,
    new_max_khz: u32,
) -> (res: Result<(), rt_asym_lock::RtAsymLockError>)
    requires
        lock.spec_locked(),
    ensures
        (cpu_mask & lock.spec_rt_mask()) != 0u64 ==> res.is_err(),
        ((cpu_mask & lock.spec_rt_mask()) == 0u64 && new_min_khz <= new_max_khz)
            ==> res.is_ok(),
{
    lock.check_opp_change(cpu_mask, new_min_khz, new_max_khz)
}

/// Proves that locked RT cores strictly reject both HFI and thermal IRQ routing
/// targeting any isolated RT core, while GP-only targets remain allowed.
pub fn verify_hfi_thermal_irq_routing_disjoint(
    lock: &rt_asym_lock::RtDeterminismLock,
    target_mask: u64,
) -> (res: (
    Result<(), rt_asym_lock::RtAsymLockError>,
    Result<(), rt_asym_lock::RtAsymLockError>,
))
    requires
        lock.spec_locked(),
    ensures
        (target_mask & lock.spec_rt_mask()) != 0u64 ==> (res.0.is_err() && res.1.is_err()),
        (target_mask & lock.spec_rt_mask()) == 0u64 ==> (res.0.is_ok() && res.1.is_ok()),
{
    (
        lock.check_hfi_irq_route(target_mask),
        lock.check_thermal_irq_route(target_mask),
    )
}

/// Proves that observed OPP snapshots on locked RT cores pass only when
/// `min_khz == max_khz == pinned_khz`.
pub fn verify_core_opp_snapshot_pinned(
    lock: &rt_asym_lock::RtDeterminismLock,
    cpu: u32,
    min_khz: u32,
    max_khz: u32,
) -> (res: Result<(), rt_asym_lock::RtAsymLockError>)
    requires
        lock.spec_locked(),
        cpu < 64u32,
        (lock.spec_rt_mask() & (1u64 << cpu)) != 0u64,
    ensures
        res.is_ok() ==> (min_khz == max_khz && min_khz == lock.spec_pinned_khz()),
{
    lock.check_core_opp_snapshot(cpu, min_khz, max_khz)
}

/// Proves that non-RT / asymmetric / EAS task migrations onto any locked
/// isolated RT core are strictly denied, while hard-RT tasks and GP destinations
/// are permitted.
pub fn verify_task_migration_isolation(
    lock: &rt_asym_lock::RtDeterminismLock,
    dst_cpu: u32,
    is_hard_rt_task: bool,
) -> (res: Result<(), rt_asym_lock::RtAsymLockError>)
    requires
        lock.spec_locked(),
        dst_cpu < 64u32,
    ensures
        (!is_hard_rt_task && (lock.spec_rt_mask() & (1u64 << dst_cpu)) != 0u64)
            ==> res.is_err(),
        (is_hard_rt_task || (lock.spec_rt_mask() & (1u64 << dst_cpu)) == 0u64)
            ==> res.is_ok(),
{
    lock.check_task_migration(dst_cpu, is_hard_rt_task)
}

/// Proves that updating `rt_isolated_mask` atomically re-masks HFI and thermal
/// IRQs and preserves every determinism invariant, and that `effective_*_mask`
/// strips all RT and offline bits.
pub fn verify_update_mask_and_disengage_inductive(
    lock: rt_asym_lock::RtDeterminismLock,
    new_rt_mask: u64,
    req_hfi: u64,
    req_thermal: u64,
) -> (res: Result<
    (rt_asym_lock::RtDeterminismLock, u64, u64, rt_asym_lock::RtDeterminismLock),
    rt_asym_lock::RtAsymLockError,
>)
    requires
        lock.spec_locked(),
        lock.spec_invariant_holds(),
    ensures
        match res {
            Ok((updated, eff_hfi, eff_thermal, unlocked)) =>
                updated.spec_locked()
                    && updated.spec_invariant_holds()
                    && updated.spec_rt_mask() == new_rt_mask
                    && (updated.spec_hfi_mask() & new_rt_mask) == 0u64
                    && (updated.spec_thermal_mask() & new_rt_mask) == 0u64
                    && (eff_hfi & new_rt_mask) == 0u64
                    && (eff_thermal & new_rt_mask) == 0u64
                    && !unlocked.spec_locked()
                    && unlocked.spec_rt_mask() == 0u64
                    && unlocked.spec_pinned_khz() == 0u32,
            Err(_) =>
                new_rt_mask == 0u64
                    || (new_rt_mask & !lock.spec_online_mask()) != 0u64,
        }
{
    let updated = lock.with_rt_mask(new_rt_mask)?;
    let eff_hfi = updated.effective_hfi_mask(req_hfi);
    let eff_thermal = updated.effective_thermal_mask(req_thermal);
    let unlocked = updated.disengaged();
    Ok((updated, eff_hfi, eff_thermal, unlocked))
}

/// Algebraic non-interference lemma: for any online CPU mask and RT isolation
/// mask, the GP domain `online & !rt` and RT domain `rt` partition the online
/// CPUs with empty intersection, so any HFI/thermal/DVFS action scoped to GP
/// cores never intersects the locked RT domain.
pub proof fn lemma_gp_and_rt_domains_strictly_disjoint(
    online_cpu_mask: u64,
    rt_isolated_mask: u64,
    gp_action_mask: u64,
)
    requires
        (rt_isolated_mask & !online_cpu_mask) == 0u64,
        (gp_action_mask & !(online_cpu_mask & !rt_isolated_mask)) == 0u64,
    ensures
        ((online_cpu_mask & !rt_isolated_mask) & rt_isolated_mask) == 0u64,
        ((online_cpu_mask & !rt_isolated_mask) | rt_isolated_mask) == online_cpu_mask,
        (gp_action_mask & rt_isolated_mask) == 0u64,
{
    assert(((online_cpu_mask & !rt_isolated_mask) & rt_isolated_mask) == 0u64) by (bit_vector);
    assert(((online_cpu_mask & !rt_isolated_mask) | rt_isolated_mask) == online_cpu_mask) by (bit_vector)
        requires (rt_isolated_mask & !online_cpu_mask) == 0u64;
    assert((gp_action_mask & rt_isolated_mask) == 0u64) by (bit_vector)
        requires (gp_action_mask & !(online_cpu_mask & !rt_isolated_mask)) == 0u64;
}

} // verus!
