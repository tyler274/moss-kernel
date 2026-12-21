//! 5-layer strict lexicographic arbitration lattice for asymmetric scheduling.
//!
//! Lower layers strictly dominate higher layers (no higher-layer signal can
//! override a lower-layer constraint):
//! 1. **Affinity & RT isolation** — hard affinity and `rt_isolated_cpu_mask` exclusion.
//! 2. **Capacity & `uclamp` fit** — [`FitClass`] (`Fits > DoesNotFit > UclampMinUnmet`).
//! 3. **Workload class & topology preference** — HFI/AMD-HFI [`ClassRating`], 3D V-Cache
//!    affinity for [`WorkloadClass::CacheSensitive`], and firmware `asym_priority`.
//! 4. **Energy efficiency** — lower EAS `delta_energy` wins among equal-fit, equal-class cores.
//! 5. **Spare capacity, cache locality & `asym_packing` tie-break** — higher spare capacity,
//!    same `prev_cpu` / CCD/cluster, higher `asym_priority`, then lowest `cpu_id`.

use crate::descriptor::{CoreDescriptor, WorkloadClass};
use crate::migration::{FitClass, util_fits_cpu};

/// Identifies which layer of the 5-layer arbitration lattice broke the tie.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ArbitrationLayer {
    /// Layer 1: hard affinity / RT-isolation eligibility.
    AffinityAndRt = 1,
    /// Layer 2: capacity / `uclamp` fit class.
    CapacityFit = 2,
    /// Layer 3: firmware class rating / V-Cache preference.
    ClassAndTopology = 3,
    /// Layer 4: EAS incremental energy (`delta_energy`).
    EnergyEfficiency = 4,
    /// Layer 5: spare capacity, locality, `asym_priority`, and `cpu_id` tie-break.
    LocalityAndPacking = 5,
}

/// Task demand vector fed into the 5-layer arbitration lattice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskDemand {
    /// Estimated task utilization (`0..=1024`).
    pub util: u32,
    /// Minimum performance hint (`uclamp_min`, `0..=1024`).
    pub uclamp_min: u32,
    /// Maximum performance cap (`uclamp_max`, `0..=1024`).
    pub uclamp_max: u32,
    /// Firmware workload classification.
    pub workload_class: WorkloadClass,
    /// Previous logical CPU where the task ran (for cache-locality bias).
    pub prev_cpu: u16,
    /// Previous CCD/cluster ID (for L3-locality bias).
    pub prev_cluster_id: u16,
}

/// Candidate core state evaluated by [`arbitrate_candidates`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArbitrationCandidate {
    /// Hardware descriptor of the candidate CPU.
    pub core: CoreDescriptor,
    /// True if allowed by the task's hard affinity mask.
    pub allowed: bool,
    /// Current utilization on this CPU (excluding the placed task).
    pub current_util: u32,
    /// Precomputed EAS incremental energy (`delta_energy`) for placing the task here.
    pub delta_energy: u64,
}

/// Total, deterministic arbitration key where **smaller is better** (`Ord`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ArbitrationKey {
    /// Layer 1: `0` = eligible, `1` = excluded (disallowed, RT-isolated, or zero capacity).
    pub layer1_excluded: u8,
    /// Layer 2: inverted [`FitClass`] (`0` = Fits, `1` = DoesNotFit, `2` = UclampMinUnmet).
    pub layer2_fit_rank: u8,
    /// Layer 3a: `0` = V-Cache match for `CacheSensitive`, `1` = otherwise.
    pub layer3_vcache_miss: u8,
    /// Layer 3b: inverted effective class score (`u16::MAX - score`; smaller is better).
    pub layer3_inv_class_score: u16,
    /// Layer 4: EAS incremental energy (`delta_energy`; smaller is better).
    pub layer4_delta_energy: u64,
    /// Layer 5a: inverted spare capacity (`u32::MAX - spare`; higher spare wins).
    pub layer5_inv_spare_cap: u32,
    /// Layer 5b: `0` = same `prev_cpu`, `1` = same CCD/cluster, `2` = remote.
    pub layer5_locality_rank: u8,
    /// Layer 5c: inverted `asym_priority` (`u16::MAX - asym_priority`; higher priority wins).
    pub layer5_inv_asym_priority: u16,
    /// Layer 5d: lowest logical `cpu_id` guarantees strict total ordering.
    pub layer5_cpu_id: u16,
}

impl ArbitrationKey {
    /// Build the [`ArbitrationKey`] for placing `task` on `cand`.
    #[inline]
    #[must_use]
    pub const fn compute(task: &TaskDemand, cand: &ArbitrationCandidate) -> Self {
        let eligible = cand.allowed && cand.core.is_eligible_for_fair();
        let layer1_excluded = if eligible { 0 } else { 1 };

        let fit = util_fits_cpu(
            task.util,
            task.uclamp_min,
            task.uclamp_max,
            cand.core.effective_capacity(),
            cand.core.capacity_orig,
        );
        let layer2_fit_rank = match fit {
            FitClass::Fits => 0,
            FitClass::DoesNotFit => 1,
            FitClass::UclampMinUnmet => 2,
        };

        let layer3_vcache_miss = if matches!(task.workload_class, WorkloadClass::CacheSensitive) {
            if cand.core.has_vcache { 0 } else { 1 }
        } else {
            0
        };
        let fallback_score = match task.workload_class {
            WorkloadClass::Background => {
                // Favor lower energy cost when firmware HFI data is missing.
                let eff = if cand.core.capacity_orig > 1024 {
                    1024
                } else {
                    cand.core.capacity_orig
                };
                (1024u32.saturating_sub(eff / 2)) as u16
            }
            WorkloadClass::Scalar
            | WorkloadClass::Vector
            | WorkloadClass::CacheSensitive
            | WorkloadClass::RtPinned => {
                let eff = cand.core.effective_capacity();
                (if eff > 1024 { 1024 } else { eff }) as u16
            }
        };
        let class_score = match task.workload_class {
            WorkloadClass::Background => cand
                .core
                .class_table
                .efficiency_or(task.workload_class, fallback_score),
            WorkloadClass::Scalar
            | WorkloadClass::Vector
            | WorkloadClass::CacheSensitive
            | WorkloadClass::RtPinned => cand
                .core
                .class_table
                .perf_or(task.workload_class, fallback_score),
        };
        let layer3_inv_class_score = u16::MAX - class_score;

        let spare = cand
            .core
            .effective_capacity()
            .saturating_sub(cand.current_util);
        let layer5_inv_spare_cap = u32::MAX - spare;
        let layer5_locality_rank = if cand.core.cpu_id == task.prev_cpu {
            0
        } else if cand.core.ccd_or_cluster_id == task.prev_cluster_id {
            1
        } else {
            2
        };
        let layer5_inv_asym_priority = u16::MAX - cand.core.asym_priority;

        Self {
            layer1_excluded,
            layer2_fit_rank,
            layer3_vcache_miss,
            layer3_inv_class_score,
            layer4_delta_energy: cand.delta_energy,
            layer5_inv_spare_cap,
            layer5_locality_rank,
            layer5_inv_asym_priority,
            layer5_cpu_id: cand.core.cpu_id,
        }
    }

    /// Identify the highest-precedence layer where `self` and `other` differ.
    #[inline]
    #[must_use]
    pub const fn deciding_layer(self, other: Self) -> ArbitrationLayer {
        if self.layer1_excluded != other.layer1_excluded {
            ArbitrationLayer::AffinityAndRt
        } else if self.layer2_fit_rank != other.layer2_fit_rank {
            ArbitrationLayer::CapacityFit
        } else if self.layer3_vcache_miss != other.layer3_vcache_miss
            || self.layer3_inv_class_score != other.layer3_inv_class_score
        {
            ArbitrationLayer::ClassAndTopology
        } else if self.layer4_delta_energy != other.layer4_delta_energy {
            ArbitrationLayer::EnergyEfficiency
        } else {
            ArbitrationLayer::LocalityAndPacking
        }
    }
}

/// Output of [`arbitrate_candidates`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArbitrationDecision {
    /// Winning logical CPU identifier.
    pub cpu_id: u16,
    /// Arbitration key of the winning CPU.
    pub key: ArbitrationKey,
    /// Layer that decided the winner against the runner-up (or `AffinityAndRt` if sole eligible).
    pub decided_by: ArbitrationLayer,
}

/// Run the 5-layer arbitration lattice across `candidates`.
///
/// Returns `None` if no candidate is eligible (e.g. all disallowed, RT-isolated,
/// or thermally capped to zero capacity).
#[must_use]
pub fn arbitrate_candidates(
    task: &TaskDemand,
    candidates: &[ArbitrationCandidate],
) -> Option<ArbitrationDecision> {
    let mut best: Option<ArbitrationKey> = None;
    let mut runner_up: Option<ArbitrationKey> = None;

    for cand in candidates {
        let key = ArbitrationKey::compute(task, cand);
        if key.layer1_excluded != 0 {
            continue;
        }
        match best {
            None => best = Some(key),
            Some(cur) if key < cur => {
                runner_up = Some(cur);
                best = Some(key);
            }
            Some(_) => {
                if runner_up.is_none_or(|r| key < r) {
                    runner_up = Some(key);
                }
            }
        }
    }

    let winner = best?;
    let decided_by = match runner_up {
        Some(second) => winner.deciding_layer(second),
        None => ArbitrationLayer::AffinityAndRt,
    };
    Some(ArbitrationDecision {
        cpu_id: winner.layer5_cpu_id,
        key: winner,
        decided_by,
    })
}
