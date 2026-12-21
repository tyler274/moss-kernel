//! Energy-Aware Scheduling (EAS) integer delta-E model matching Linux `v7.4`.
//!
//! Models `em_cpu_energy()` (`include/linux/energy_model.h:243-310`) and
//! `find_energy_efficient_cpu()` (`kernel/sched/fair.c:9726-9902`) using checked
//! integer arithmetic with zero floating point and zero heap allocation.

use crate::migration::{FitClass, util_fits_cpu};

/// Single operating performance point (OPP) in a performance domain's Energy Model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OppState {
    /// Frequency in kHz.
    pub freq_khz: u32,
    /// Normalized CPU capacity achieved at this OPP (`1..=1024`).
    pub perf: u32,
    /// Precomputed Linux EM energy cost (`power * max_freq / (freq * scale_cpu)`).
    pub cost: u64,
}

/// Per-CPU load snapshot inside a performance domain for EAS evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PdCpuLoad {
    /// Logical CPU identifier.
    pub cpu_id: u16,
    /// Current utilization on this CPU (excluding the waking task).
    pub util: u32,
    /// Effective current capacity (`<= capacity_orig`).
    pub capacity: u32,
    /// Uncapped architectural capacity.
    pub capacity_orig: u32,
    /// True if reserved in `rt_isolated_cpu_mask` (excluded from EAS placement).
    pub rt_isolated: bool,
    /// True if permitted by the task's hard affinity mask.
    pub allowed: bool,
}

/// Result of computing incremental energy for placing a task on one CPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EasDelta {
    /// Performance domain energy without the waking task.
    pub base_energy: u64,
    /// Performance domain energy with the waking task placed on `dst_cpu`.
    pub new_energy: u64,
    /// Incremental energy (`new_energy - base_energy`).
    pub delta_energy: u64,
}

/// Validate that an OPP slice is non-empty and sorted by non-decreasing `perf`.
#[inline]
#[must_use]
pub fn validate_opp_table(states: &[OppState]) -> bool {
    if states.is_empty() {
        return false;
    }
    let mut prev_perf = 0u32;
    for s in states {
        if s.perf == 0 || s.perf < prev_perf {
            return false;
        }
        prev_perf = s.perf;
    }
    true
}

/// Select the lowest OPP whose `perf >= req_perf`, or the highest OPP if capped.
#[inline]
#[must_use]
pub fn efficient_opp_state(states: &[OppState], req_perf: u32) -> Option<OppState> {
    if states.is_empty() {
        return None;
    }
    for s in states {
        if s.perf >= req_perf {
            return Some(*s);
        }
    }
    states.last().copied()
}

/// Estimate performance-domain energy matching Linux `v7.4` `em_cpu_energy()`.
///
/// - Returns `Some(0)` when `sum_util == 0`.
/// - Clamps `max_util` to `allowed_cpu_cap` to reflect thermal/frequency caps.
/// - Returns `None` if `states` is empty or `cost * sum_util` overflows `u64`.
#[inline]
#[must_use]
pub fn em_cpu_energy(
    states: &[OppState],
    max_util: u32,
    sum_util: u32,
    allowed_cpu_cap: u32,
) -> Option<u64> {
    if sum_util == 0 {
        return Some(0);
    }
    let eff_max = if max_util > allowed_cpu_cap {
        allowed_cpu_cap
    } else {
        max_util
    };
    let ps = efficient_opp_state(states, eff_max)?;
    ps.cost.checked_mul(u64::from(sum_util))
}

/// Compute incremental domain energy for placing `task_util` onto `dst_cpu`.
///
/// Returns `None` if `states` is empty, arithmetic overflows, `dst_cpu` is absent,
/// or utilization raced so that `new_energy < base_energy` (matching `fair.c:9853,9877`).
#[must_use]
pub fn evaluate_pd_delta_e(
    states: &[OppState],
    allowed_cpu_cap: u32,
    cpus: &[PdCpuLoad],
    task_util: u32,
    dst_cpu: u16,
) -> Option<EasDelta> {
    if !validate_opp_table(states) {
        return None;
    }
    let mut base_max = 0u32;
    let mut base_sum = 0u32;
    let mut dst_max = 0u32;
    let mut dst_sum = 0u32;
    let mut found_dst = false;

    for cpu in cpus {
        let u = cpu.util;
        if u > base_max {
            base_max = u;
        }
        base_sum = base_sum.checked_add(u)?;

        let u_with = if cpu.cpu_id == dst_cpu {
            found_dst = true;
            u.checked_add(task_util)?
        } else {
            u
        };
        if u_with > dst_max {
            dst_max = u_with;
        }
        dst_sum = dst_sum.checked_add(u_with)?;
    }

    if !found_dst {
        return None;
    }
    let base_energy = em_cpu_energy(states, base_max, base_sum, allowed_cpu_cap)?;
    let new_energy = em_cpu_energy(states, dst_max, dst_sum, allowed_cpu_cap)?;
    if new_energy < base_energy {
        return None;
    }
    Some(EasDelta {
        base_energy,
        new_energy,
        delta_energy: new_energy - base_energy,
    })
}

/// Configuration for [`select_energy_efficient_cpu`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EasConfig {
    /// Minimum energy reduction required to migrate off `prev_cpu` (`0` = Linux `v7.4` parity).
    pub hysteresis_margin: u64,
}

impl Default for EasConfig {
    fn default() -> Self {
        Self::linux_v74()
    }
}

impl EasConfig {
    /// Strict Linux `v7.4` `find_energy_efficient_cpu()` (`best_delta < prev_delta`).
    #[inline]
    #[must_use]
    pub const fn linux_v74() -> Self {
        Self {
            hysteresis_margin: 0,
        }
    }
}

/// Select the most energy-efficient CPU across one or more performance domains.
///
/// Each element of `domains` is `(opp_states, allowed_cpu_cap, cpus_in_domain)`.
/// Falls back to `prev_cpu` when no strictly better eligible candidate exists or
/// when `prev_cpu` is absent from all domains.
#[must_use]
pub fn select_energy_efficient_cpu(
    domains: &[(&[OppState], u32, &[PdCpuLoad])],
    prev_cpu: u16,
    task_util: u32,
    uclamp_min: u32,
    uclamp_max: u32,
    cfg: EasConfig,
) -> u16 {
    let mut best_cpu = prev_cpu;
    let mut best_fit = FitClass::UclampMinUnmet;
    let mut best_delta = u64::MAX;
    let mut best_actual_cap = 0u32;

    let mut prev_fit = FitClass::UclampMinUnmet;
    let mut prev_delta = u64::MAX;
    let mut prev_actual_cap = 0u32;
    let mut prev_seen = false;

    for &(states, allowed_cap, cpus) in domains {
        if !validate_opp_table(states) {
            continue;
        }
        let mut max_spare_cpu: Option<u16> = None;
        let mut max_spare_cap: u32 = 0;
        let mut max_fit = FitClass::UclampMinUnmet;
        let mut max_actual_cap: u32 = 0;
        let mut prev_in_pd = false;

        for cpu in cpus {
            if cpu.rt_isolated || !cpu.allowed || cpu.capacity == 0 {
                continue;
            }
            let fit = util_fits_cpu(
                task_util,
                uclamp_min,
                uclamp_max,
                cpu.capacity,
                cpu.capacity_orig,
            );
            let spare = cpu.capacity.saturating_sub(cpu.util);
            if cpu.cpu_id == prev_cpu {
                prev_in_pd = true;
                prev_seen = true;
                prev_fit = fit;
                prev_actual_cap = cpu.capacity;
                if let Some(d) = evaluate_pd_delta_e(states, allowed_cap, cpus, task_util, prev_cpu)
                {
                    prev_delta = d.delta_energy;
                }
            } else if max_spare_cpu.is_none()
                || fit > max_fit
                || (fit == max_fit && spare > max_spare_cap)
            {
                max_spare_cpu = Some(cpu.cpu_id);
                max_spare_cap = spare;
                max_fit = fit;
                max_actual_cap = cpu.capacity;
            }
        }

        if let Some(cand_cpu) = max_spare_cpu {
            let Some(d) = evaluate_pd_delta_e(states, allowed_cap, cpus, task_util, cand_cpu)
            else {
                continue;
            };
            let wins = if !prev_seen && !prev_in_pd && best_cpu == prev_cpu {
                true
            } else if max_fit != best_fit {
                max_fit > best_fit
            } else if matches!(max_fit, FitClass::UclampMinUnmet) {
                max_actual_cap > best_actual_cap
            } else {
                d.delta_energy < best_delta
            };
            if wins {
                best_cpu = cand_cpu;
                best_fit = max_fit;
                best_delta = d.delta_energy;
                best_actual_cap = max_actual_cap;
            }
        }
    }

    if !prev_seen {
        return best_cpu;
    }
    if best_cpu == prev_cpu {
        return prev_cpu;
    }
    if best_fit > prev_fit {
        return best_cpu;
    }
    if matches!(best_fit, FitClass::Fits)
        && matches!(prev_fit, FitClass::Fits)
        && best_delta.saturating_add(cfg.hysteresis_margin) < prev_delta
    {
        return best_cpu;
    }
    if matches!(best_fit, FitClass::UclampMinUnmet)
        && matches!(prev_fit, FitClass::UclampMinUnmet)
        && best_actual_cap > prev_actual_cap
    {
        return best_cpu;
    }
    prev_cpu
}
