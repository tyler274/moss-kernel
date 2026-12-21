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
};

use crate::{drivers::timer::uptime, kernel::cpu_id::CpuId, sync::SpinLock};

static ACTIVE_MAF: SpinLock<Option<Arc<MifDispatcher>>> = SpinLock::new(None);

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
