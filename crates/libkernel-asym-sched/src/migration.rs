//! Misfit migration detection and Linux `v7.4` `asym_packing` helpers.

use crate::descriptor::{CoreDescriptor, SCHED_CAPACITY_SCALE};

/// Linux `v7.4` `fits_capacity(util, cap)` margin multiplier (`1024 / 1280 = 0.80`).
///
/// Mirrors `kernel/sched/fair.c:110`: `#define fits_capacity(cap, max) ((cap) * 1280 < (max) * 1024)`.
pub const CAPACITY_MARGIN_NUM: u64 = 1280;

/// Linux `v7.4` `fits_capacity` denominator (`SCHED_CAPACITY_SCALE`).
pub const CAPACITY_MARGIN_DEN: u64 = 1024;

/// Result of checking whether a task's utilization and `uclamp` bounds fit a CPU.
///
/// Variant ordering matches Linux `v7.4` `util_fits_cpu()` (`-1 < 0 < 1`):
/// higher discriminants are strictly better fits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(i8)]
pub enum FitClass {
    /// Real util fits or `uclamp_max` forces fit, yet `uclamp_min` boost exceeds actual capacity (`-1`).
    UclampMinUnmet = -1,
    /// Real utilization exceeds capacity margin and `uclamp_max` does not force a fit (`0`).
    DoesNotFit = 0,
    /// Fits real utilization (or forced by `uclamp_max`) and honors `uclamp_min` (`1`).
    Fits = 1,
}

/// Exact overflow-free Linux `v7.4` `fits_capacity(util, capacity)`.
///
/// Returns `true` iff `util * 1280 < capacity * 1024` (at least 20% headroom).
#[inline]
#[must_use]
pub const fn fits_capacity(util: u32, capacity: u32) -> bool {
    let lhs = (util as u64) * CAPACITY_MARGIN_NUM;
    let rhs = (capacity as u64) * CAPACITY_MARGIN_DEN;
    lhs < rhs
}

/// Check whether `(util, uclamp_min, uclamp_max)` fits a CPU with `(capacity, capacity_orig)`.
///
/// Mirrors Linux `v7.4` `util_fits_cpu()` (`kernel/sched/fair.c:6163-6280`) verbatim:
/// - Returns [`FitClass::Fits`] (`1`) when real utilization fits (`fits_capacity`) or
///   `uclamp_max` forces a fit (`uclamp_max <= capacity_orig`, except when both equal
///   `SCHED_CAPACITY_SCALE`), and any active `uclamp_min` boost fits `capacity`.
/// - Returns [`FitClass::UclampMinUnmet`] (`-1`) when `fits` holds, `util < min(uclamp_min, uclamp_max)`,
///   and the effective `uclamp_min` exceeds `capacity`.
/// - Returns [`FitClass::DoesNotFit`] (`0`) when real utilization does not fit and
///   `uclamp_max` does not force a fit on this core.
#[inline]
#[must_use]
pub const fn util_fits_cpu(
    util: u32,
    uclamp_min: u32,
    uclamp_max: u32,
    capacity: u32,
    capacity_orig: u32,
) -> FitClass {
    let mut fits = fits_capacity(util, capacity);
    let both_max = (capacity_orig == SCHED_CAPACITY_SCALE) && (uclamp_max == SCHED_CAPACITY_SCALE);
    let uclamp_max_fits = !both_max && (uclamp_max <= capacity_orig);
    fits = fits || uclamp_max_fits;

    let eff_min = if uclamp_min < uclamp_max {
        uclamp_min
    } else {
        uclamp_max
    };
    if fits && (util < eff_min) && (eff_min > capacity) {
        FitClass::UclampMinUnmet
    } else if fits {
        FitClass::Fits
    } else {
        FitClass::DoesNotFit
    }
}

/// Compute `rq->misfit_task_load` matching Linux `v7.4` `update_misfit_status()`.
///
/// Returns `0` when the task fits the current CPU, otherwise `task_load.max(1)` so a
/// misfit task is never masked by a zero load weight (`kernel/sched/fair.c:6309-6317`).
#[inline]
#[must_use]
pub const fn misfit_task_load(
    task_util: u32,
    task_load: u64,
    uclamp_min: u32,
    uclamp_max: u32,
    core: &CoreDescriptor,
) -> u64 {
    let fit = util_fits_cpu(
        task_util,
        uclamp_min,
        uclamp_max,
        core.effective_capacity(),
        core.capacity_orig,
    );
    match fit {
        FitClass::Fits => 0,
        FitClass::DoesNotFit | FitClass::UclampMinUnmet => {
            if task_load == 0 {
                1
            } else {
                task_load
            }
        }
    }
}

/// Determine whether a misfit task on `src` should migrate to `dst`.
///
/// Fails closed if `dst` is RT-isolated, disallowed, or throttled to zero capacity.
#[inline]
#[must_use]
pub const fn should_migrate_misfit(
    src: &CoreDescriptor,
    dst: &CoreDescriptor,
    dst_allowed: bool,
    task_util: u32,
    uclamp_min: u32,
    uclamp_max: u32,
) -> bool {
    if !dst_allowed || !dst.is_eligible_for_fair() || src.cpu_id == dst.cpu_id {
        return false;
    }
    let src_fit = util_fits_cpu(
        task_util,
        uclamp_min,
        uclamp_max,
        src.effective_capacity(),
        src.capacity_orig,
    );
    if matches!(src_fit, FitClass::Fits) {
        return false;
    }
    let dst_fit = util_fits_cpu(
        task_util,
        uclamp_min,
        uclamp_max,
        dst.effective_capacity(),
        dst.capacity_orig,
    );
    matches!(dst_fit, FitClass::Fits)
        || (dst_fit as i8 > src_fit as i8)
        || (dst.effective_capacity() > src.effective_capacity())
}

/// Strict asymmetric packing preference relation (`a` preferred over `b`).
///
/// Matches Linux `sched_asym_prefer(a, b)`: higher `asym_priority` wins; equal
/// priority breaks ties in favor of the lower `cpu_id`. The relation is strict,
/// irreflexive, asymmetric, and transitive.
#[inline]
#[must_use]
pub const fn asym_prefer_cpu(a: &CoreDescriptor, b: &CoreDescriptor) -> bool {
    if a.asym_priority != b.asym_priority {
        a.asym_priority > b.asym_priority
    } else {
        a.cpu_id < b.cpu_id
    }
}

/// Candidate CPU state for `asym_packing` pull/push selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackingCandidate {
    /// Core hardware descriptor.
    pub core: CoreDescriptor,
    /// True when the CPU currently has zero runnable fair tasks.
    pub is_idle: bool,
    /// True when the CPU is inside the task's hard affinity mask.
    pub allowed: bool,
    /// Number of runnable fair tasks currently queued on this CPU.
    pub nr_running: u32,
}

/// Select the highest-priority idle eligible destination CPU for `asym_packing`.
///
/// Never targets an RT-isolated, disallowed, zero-capacity, or busy CPU, and only
/// returns a CPU strictly preferred over `src` by [`asym_prefer_cpu`].
#[must_use]
pub fn pick_asym_packing_target(
    src: &CoreDescriptor,
    candidates: &[PackingCandidate],
) -> Option<u16> {
    let mut best: Option<&CoreDescriptor> = None;
    for cand in candidates {
        if !cand.is_idle || !cand.allowed || !cand.core.is_eligible_for_fair() {
            continue;
        }
        if !asym_prefer_cpu(&cand.core, src) {
            continue;
        }
        let better = match best {
            None => true,
            Some(prev) => asym_prefer_cpu(&cand.core, prev),
        };
        if better {
            best = Some(&cand.core);
        }
    }
    best.map(|c| c.cpu_id)
}

/// Return `true` if idle CPU `dst` should pull a runnable task from `src` via `asym_packing`.
#[inline]
#[must_use]
pub const fn should_asym_pull(dst: &PackingCandidate, src: &PackingCandidate) -> bool {
    dst.is_idle
        && dst.allowed
        && dst.core.is_eligible_for_fair()
        && src.nr_running > 0
        && dst.core.cpu_id != src.core.cpu_id
        && asym_prefer_cpu(&dst.core, &src.core)
}
