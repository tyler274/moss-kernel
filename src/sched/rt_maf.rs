//! Live multi-core MAF/MIF schedule dispatcher and MIF arrival barrier (`RT-M8.1`).
//!
//! Bridges the pure-safe `#![forbid(unsafe_code)]` [`libkernel_rt::multicore`]
//! [`MifDispatcher`] to the kernel monotonic timer and per-CPU ID without adding
//! any overhead or lock contention to non-RT `schedule()` paths when inactive.
//!
//! Zero `unsafe` blocks.

use alloc::sync::Arc;
use libkernel_rt::{
    RtError,
    multicore::{BarrierArrival, MifDispatchSlot, MifDispatcher, MultiCoreSchedule},
    rt_asym_lock::{RtAsymLockError, RtDeterminismLock, mask_irqs_outside_rt},
};

use crate::{drivers::timer::uptime, kernel::cpu_id::CpuId, sync::SpinLock};

static ACTIVE_MAF: SpinLock<Option<Arc<MifDispatcher>>> = SpinLock::new(None);
static RT_ASYM_LOCK: SpinLock<Option<RtDeterminismLock>> = SpinLock::new(None);

fn monotonic_now_ns() -> u64 {
    uptime().as_nanos().min(u64::MAX as u128) as u64
}

/// Installs a validated [`MultiCoreSchedule`] anchored at the current monotonic time
/// (or caller-supplied `epoch_ns`).
///
/// Updates [`super::set_rt_isolated_cpu_mask`] so isolated AMP/BMP/SMP cores are
/// visible to `sched_ext` / eBPF / fault admission guards.
#[allow(dead_code)]
pub fn install_maf_schedule(
    schedule: MultiCoreSchedule,
    epoch_ns: Option<u64>,
) -> Result<Arc<MifDispatcher>, RtError> {
    let epoch = epoch_ns.unwrap_or_else(monotonic_now_ns);
    let mut isolated_mask = 0u64;
    for w in schedule.windows() {
        isolated_mask |= u64::from(w.cores.0);
    }
    let disp = Arc::new(MifDispatcher::new(schedule, epoch)?);
    *ACTIVE_MAF.lock_save_irq() = Some(Arc::clone(&disp));
    super::set_rt_isolated_cpu_mask(isolated_mask);
    Ok(disp)
}

/// Removes the active MAF/MIF schedule and clears the hard-RT isolated CPU mask.
#[allow(dead_code)]
pub fn clear_maf_schedule() {
    *ACTIVE_MAF.lock_save_irq() = None;
    super::set_rt_isolated_cpu_mask(0);
}

/// Returns `true` when a live MAF/MIF schedule is installed.
#[allow(dead_code)]
pub fn is_maf_active() -> bool {
    ACTIVE_MAF.lock_save_irq().is_some()
}

/// Returns the active [`MifDispatcher`] handle, if installed.
#[allow(dead_code)]
pub fn active_maf_dispatcher() -> Option<Arc<MifDispatcher>> {
    ACTIVE_MAF.lock_save_irq().as_ref().map(Arc::clone)
}

/// Evaluates the MAF/MIF dispatch slot for the calling CPU at the current monotonic time.
#[allow(dead_code)]
pub fn dispatch_current_core() -> Option<MifDispatchSlot> {
    let disp = active_maf_dispatcher()?;
    disp.dispatch_at(CpuId::this().value(), monotonic_now_ns())
}

/// Records the calling CPU's arrival at MIF barrier `generation`, checking `deadline_ns`
/// against the current monotonic clock to track deadline overruns.
#[allow(dead_code)]
pub fn enter_mif_barrier(generation: u32, deadline_ns: u64) -> Option<BarrierArrival> {
    let disp = active_maf_dispatcher()?;
    Some(disp.enter_barrier(
        CpuId::this().value(),
        generation,
        monotonic_now_ns(),
        deadline_ns,
    ))
}

/// Returns the current global MIF barrier generation, if a schedule is active.
#[allow(dead_code)]
pub fn active_maf_generation() -> Option<u32> {
    active_maf_dispatcher().map(|d| d.barrier_generation())
}

/// Returns cumulative MIF deadline overruns recorded on the active schedule.
#[allow(dead_code)]
pub fn maf_overrun_count() -> u64 {
    active_maf_dispatcher()
        .map(|d| d.overrun_count())
        .unwrap_or(0)
}

/// Engages the `M6.10` hard-RT determinism lock (`DAB-535`) on `rt_isolated_mask`,
/// pinning fixed OPP `(pinned_opp_level, pinned_khz)` and masking HFI/thermal
/// notification interrupts strictly outside the locked RT cores.
#[allow(dead_code)]
pub fn engage_rt_determinism_lock(
    online_cpu_mask: u64,
    rt_isolated_mask: u64,
    pinned_opp_level: u32,
    pinned_khz: u32,
    requested_hfi_mask: u64,
    requested_thermal_mask: u64,
) -> Result<RtDeterminismLock, RtAsymLockError> {
    let lock = RtDeterminismLock::engage(
        online_cpu_mask,
        rt_isolated_mask,
        pinned_opp_level,
        pinned_khz,
        requested_hfi_mask,
        requested_thermal_mask,
    )?;
    *RT_ASYM_LOCK.lock_save_irq() = Some(lock);
    super::set_rt_isolated_cpu_mask(rt_isolated_mask);
    Ok(lock)
}

/// Disengages the active `M6.10` hard-RT determinism lock.
#[allow(dead_code)]
pub fn disengage_rt_determinism_lock() {
    *RT_ASYM_LOCK.lock_save_irq() = None;
}

/// Returns `true` when the `M6.10` hard-RT determinism lock is engaged.
#[allow(dead_code)]
pub fn is_rt_determinism_locked() -> bool {
    RT_ASYM_LOCK.lock_save_irq().is_some_and(|l| l.is_locked())
}

/// Validates a dynamic OPP change request against the active hard-RT determinism lock.
#[allow(dead_code)]
pub fn check_rt_opp_change(
    cpu_mask: u64,
    new_min_khz: u32,
    new_max_khz: u32,
) -> Result<(), RtAsymLockError> {
    if let Some(lock) = *RT_ASYM_LOCK.lock_save_irq() {
        return lock.check_opp_change(cpu_mask, new_min_khz, new_max_khz);
    }
    if new_min_khz > new_max_khz {
        return Err(RtAsymLockError::InvalidOppRange);
    }
    Ok(())
}

/// Masks a requested HFI or thermal IRQ mask strictly outside `rt_isolated_cpu_mask`.
#[allow(dead_code)]
pub fn mask_hfi_thermal_irqs_outside_rt(requested_mask: u64, online_cpu_mask: u64) -> u64 {
    mask_irqs_outside_rt(
        requested_mask,
        super::rt_isolated_cpu_mask(),
        online_cpu_mask,
    )
}

/// Validates routing an HFI notification IRQ against the active determinism lock.
#[allow(dead_code)]
pub fn check_rt_hfi_irq_route(target_mask: u64) -> Result<(), RtAsymLockError> {
    if let Some(lock) = *RT_ASYM_LOCK.lock_save_irq() {
        return lock.check_hfi_irq_route(target_mask);
    }
    Ok(())
}

/// Validates routing a thermal notification IRQ against the active determinism lock.
#[allow(dead_code)]
pub fn check_rt_thermal_irq_route(target_mask: u64) -> Result<(), RtAsymLockError> {
    if let Some(lock) = *RT_ASYM_LOCK.lock_save_irq() {
        return lock.check_thermal_irq_route(target_mask);
    }
    Ok(())
}

/// Validates migrating a task onto `dst_cpu` against the active determinism lock.
#[allow(dead_code)]
pub fn check_rt_task_migration(dst_cpu: u32, is_hard_rt_task: bool) -> Result<(), RtAsymLockError> {
    if let Some(lock) = *RT_ASYM_LOCK.lock_save_irq() {
        return lock.check_task_migration(dst_cpu, is_hard_rt_task);
    }
    if dst_cpu >= 64 {
        return Err(RtAsymLockError::CoreOutOfRange);
    }
    Ok(())
}
