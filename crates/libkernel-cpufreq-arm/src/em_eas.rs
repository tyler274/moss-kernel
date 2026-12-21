//! ARM Energy Model (EM) and Energy-Aware Scheduling (EAS) domain selection.
//!
//! Cost and energy formulas match Linux `v7.4` `include/linux/energy_model.h`.

use crate::amu::SCHED_CAPACITY_SCALE;

/// Flag on [`EmPerfState`] marking an inefficient (strictly dominated) OPP.
pub const EM_PERF_STATE_INEFFICIENT: u32 = 1 << 0;
/// Flag on [`EmPerfDomain`] enabling skipping of inefficient OPPs.
pub const EM_PERF_DOMAIN_SKIP_INEFFICIENCIES: u32 = 1 << 0;

/// One performance state inside an Energy Model performance domain.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EmPerfState {
    /// Operating frequency in kHz.
    pub freq_khz: u32,
    /// Active power in microwatts (or consistent relative unit).
    pub power_uw: u32,
    /// Capacity-normalized performance (`freq * scale_cpu / max_freq`).
    pub performance: u64,
    /// Static cost term (`power * max_freq / (freq * scale_cpu)`).
    pub cost: u64,
    /// `EM_PERF_STATE_*` flags.
    pub flags: u32,
}

/// Bounded Energy Model performance domain (e.g. one big.LITTLE cluster).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmPerfDomain<const N: usize> {
    /// Domain identifier.
    pub id: u32,
    /// Domain CPU capacity (`1..=SCHED_CAPACITY_SCALE`).
    pub cpu_capacity: u64,
    /// `EM_PERF_DOMAIN_*` flags.
    pub flags: u32,
    states: [EmPerfState; N],
    len: usize,
}

impl<const N: usize> EmPerfDomain<N> {
    /// Builds a validated Energy Model domain from strictly ascending frequencies.
    pub fn new(id: u32, cpu_capacity: u64, flags: u32, raw_opps: &[(u32, u32)]) -> Option<Self> {
        if raw_opps.is_empty()
            || raw_opps.len() > N
            || cpu_capacity == 0
            || cpu_capacity > SCHED_CAPACITY_SCALE
        {
            return None;
        }
        let mut states = [EmPerfState::default(); N];
        let mut i = 0;
        while i < raw_opps.len() {
            let (freq_khz, power_uw) = raw_opps[i];
            if freq_khz == 0 || power_uw == 0 {
                return None;
            }
            if i > 0 && freq_khz <= raw_opps[i - 1].0 {
                return None;
            }
            states[i].freq_khz = freq_khz;
            states[i].power_uw = power_uw;
            i += 1;
        }
        let max_freq = raw_opps[raw_opps.len() - 1].0 as u128;
        let cap = cpu_capacity as u128;
        let mut j = 0;
        while j < raw_opps.len() {
            let freq = states[j].freq_khz as u128;
            let power = states[j].power_uw as u128;
            let perf = (freq * cap) / max_freq;
            let den = freq * cap;
            let cost = (power * max_freq) / den;
            states[j].performance = perf as u64;
            states[j].cost = cost as u64;
            j += 1;
        }
        // Mark inefficient OPPs: strictly lower frequency with >= cost than a higher OPP.
        let mut best_cost = u64::MAX;
        let mut k = raw_opps.len();
        while k > 0 {
            k -= 1;
            if states[k].cost >= best_cost {
                states[k].flags |= EM_PERF_STATE_INEFFICIENT;
            } else {
                best_cost = states[k].cost;
            }
        }
        Some(Self {
            id,
            cpu_capacity,
            flags,
            states,
            len: raw_opps.len(),
        })
    }

    /// Number of performance states.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the state at `idx`.
    #[must_use]
    pub fn state(&self, idx: usize) -> Option<EmPerfState> {
        if idx < self.len {
            Some(self.states[idx])
        } else {
            None
        }
    }

    /// Mirrors Linux `em_pd_get_efficient_state`.
    #[must_use]
    pub fn get_efficient_state(&self, max_util: u64) -> usize {
        let skip = (self.flags & EM_PERF_DOMAIN_SKIP_INEFFICIENCIES) != 0;
        let mut i = 0;
        while i < self.len {
            let ps = self.states[i];
            if ps.performance >= max_util {
                if skip && (ps.flags & EM_PERF_STATE_INEFFICIENT) != 0 {
                    i += 1;
                    continue;
                }
                return i;
            }
            i += 1;
        }
        self.len - 1
    }

    /// Mirrors Linux `em_cpu_energy`: `ps.cost * sum_util`, clamping `max_util`
    /// to `allowed_cpu_cap`.
    #[must_use]
    pub fn compute_energy(&self, max_util: u64, sum_util: u64, allowed_cpu_cap: u64) -> u64 {
        if sum_util == 0 {
            return 0;
        }
        let capped = if max_util < allowed_cpu_cap {
            max_util
        } else {
            allowed_cpu_cap
        };
        let idx = self.get_efficient_state(capped);
        self.states[idx].cost.saturating_mul(sum_util)
    }
}

/// Selects the domain index minimizing marginal energy (`delta_E`) for placing
/// a task with utilization `task_util` onto one of the candidate big.LITTLE domains.
#[must_use]
pub fn select_min_energy_domain<const N: usize>(
    domains: &[EmPerfDomain<N>],
    cur_max_util: &[u64],
    cur_sum_util: &[u64],
    allowed_cap: &[u64],
    task_util: u64,
) -> Option<usize> {
    let n = domains.len();
    if n == 0 || cur_max_util.len() != n || cur_sum_util.len() != n || allowed_cap.len() != n {
        return None;
    }
    let mut best_idx: Option<usize> = None;
    let mut best_delta = u64::MAX;
    let mut i = 0;
    while i < n {
        let cap = allowed_cap[i].min(domains[i].cpu_capacity);
        let new_max = cur_max_util[i].max(task_util);
        if new_max <= cap {
            let base_e = domains[i].compute_energy(cur_max_util[i], cur_sum_util[i], cap);
            let new_sum = cur_sum_util[i].saturating_add(task_util);
            let new_e = domains[i].compute_energy(new_max, new_sum, cap);
            let delta = new_e.saturating_sub(base_e);
            if delta < best_delta {
                best_delta = delta;
                best_idx = Some(i);
            }
        }
        i += 1;
    }
    best_idx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn big_little_eas_prefers_little_for_small_task() {
        let little: EmPerfDomain<4> = EmPerfDomain::new(
            0,
            400,
            EM_PERF_DOMAIN_SKIP_INEFFICIENCIES,
            &[
                (800_000, 100_000),
                (1_600_000, 260_000),
                (2_000_000, 420_000),
            ],
        )
        .unwrap();
        let big: EmPerfDomain<4> = EmPerfDomain::new(
            1,
            1024,
            EM_PERF_DOMAIN_SKIP_INEFFICIENCIES,
            &[
                (1_200_000, 500_000),
                (2_400_000, 1_500_000),
                (3_200_000, 3_000_000),
            ],
        )
        .unwrap();
        let domains = [little, big];
        // Small task (util=150) fits on LITTLE with lower delta_E.
        assert_eq!(
            select_min_energy_domain(&domains, &[0, 0], &[0, 0], &[400, 1024], 150),
            Some(0)
        );
        // Heavy task (util=800) only fits on BIG.
        assert_eq!(
            select_min_energy_domain(&domains, &[0, 0], &[0, 0], &[400, 1024], 800),
            Some(1)
        );
        // Zero sum_util always yields 0 energy.
        assert_eq!(little.compute_energy(200, 0, 400), 0);
    }
}
