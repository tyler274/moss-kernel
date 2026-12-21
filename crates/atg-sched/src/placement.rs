//! `CAT(0)` barycenter locality scoring and `GF(2)` cut-rank spectral
//! interference isolation integrated with [`libkernel_asym_sched`].
//!
//! # Hard-RT Guardrail
//!
//! [`select_atg_cpu`] strictly excludes `rt_isolated` and `!allowed` candidates
//! before any ATG scoring runs. ATG distances and cut-rank penalties are
//! strictly bounded advisory terms layered inside the 5-layer arbitration
//! lattice's energy/locality comparison.

use libkernel_asym_sched::{
    ArbitrationCandidate, ArbitrationDecision, TaskDemand, arbitrate_candidates,
};
use libkernel_atg::{
    MAX_CUT_NODES, Point2D, cut_rank_gf2, solve_cat0_barycenter_2d,
    verify_barycenter_not_worse_than_vertices, verify_cut_rank_bound,
};

use crate::AtgSchedError;

/// Maximum number of candidate cores evaluated per [`select_atg_cpu`] call.
pub const MAX_PLACEMENT_CANDIDATES: usize = 32;

/// Verified `GF(2)` cut-rank interference summary for one candidate subset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterferenceScore {
    /// Exact `GF(2)` bipartite cut-rank between `subset` and its complement.
    pub cut_rank: usize,
    /// Trivial upper bound `min(|S|, |V \ S|) <= n`.
    pub max_possible: usize,
    /// True when zero cross-cut interference rank exists (`cut_rank == 0`).
    pub isolated: bool,
}

/// Candidate CPU coupled with its topological 2D coordinate and optional
/// spectral interference penalty (in energy-cost units).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CandidateSite {
    /// Standard asymmetric-scheduler candidate descriptor and load.
    pub candidate: ArbitrationCandidate,
    /// Topological coordinate of this core/CCD in the caller's fixed-point map.
    pub position: Point2D,
    /// Verified cross-cut interference penalty added to `delta_energy` (advisory).
    pub interference_penalty: u64,
}

/// Decision returned by [`select_atg_cpu`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtgPlacementDecision {
    /// Final arbitration decision from [`libkernel_asym_sched::arbitrate_candidates`].
    pub arbitration: ArbitrationDecision,
    /// Verified `CAT(0)` barycenter of the task's peer/data sites, if provided.
    pub barycenter: Option<Point2D>,
    /// True if the barycenter optimality certificate passed post-hoc verification.
    pub barycenter_verified: bool,
    /// Squared distance from the winning core to `barycenter`, if computed.
    pub chosen_dist_sq: Option<u128>,
}

/// Computes and verifies the `GF(2)` cut-rank spectral interference score for
/// placing a workload onto `subset` inside an `n`-node sharing graph.
pub fn score_interference_cut_rank(
    adj: &[u64],
    n: usize,
    subset: u64,
) -> Result<InterferenceScore, AtgSchedError> {
    if n > MAX_CUT_NODES {
        return Err(AtgSchedError::CapacityExceeded);
    }
    let rank = cut_rank_gf2(adj, n, subset)?;
    verify_cut_rank_bound(adj, n, subset, rank)?;
    let mask = if n == 64 { u64::MAX } else { (1u64 << n) - 1 };
    let s = subset & mask;
    let t = (!s) & mask;
    let max_possible = (s.count_ones() as usize).min(t.count_ones() as usize);
    Ok(InterferenceScore {
        cut_rank: rank,
        max_possible,
        isolated: rank == 0,
    })
}

/// Selects an eligible non-RT core using `CAT(0)` barycenter locality and
/// verified interference penalties layered into
/// [`libkernel_asym_sched::arbitrate_candidates`].
///
/// Hard affinity (`allowed`) and `rt_isolated_cpu_mask` (`core.rt_isolated`)
/// are enforced before any ATG computation and can never be overridden.
pub fn select_atg_cpu(
    task: &TaskDemand,
    sites: &[(Point2D, u64)],
    candidates: &[CandidateSite],
    dist_penalty_shift: u32,
) -> Result<AtgPlacementDecision, AtgSchedError> {
    if candidates.len() > MAX_PLACEMENT_CANDIDATES {
        return Err(AtgSchedError::CapacityExceeded);
    }
    if candidates.is_empty() {
        return Err(AtgSchedError::NoEligibleCore);
    }

    // Filter out hard-RT isolated and disallowed cores before any ATG math.
    let mut eligible_count = 0usize;
    for entry in candidates {
        if entry.candidate.allowed && entry.candidate.core.is_eligible_for_fair() {
            eligible_count += 1;
        }
    }
    if eligible_count == 0 {
        return Err(AtgSchedError::NoEligibleCore);
    }

    let (barycenter, barycenter_verified) = if sites.is_empty() {
        (None, false)
    } else {
        let res = solve_cat0_barycenter_2d(sites, 8, 1)?;
        verify_barycenter_not_worse_than_vertices(sites, res.point)?;
        (Some(res.point), true)
    };

    let mut adjusted = [ArbitrationCandidate {
        core: candidates[0].candidate.core,
        allowed: false,
        current_util: 0,
        delta_energy: 0,
    }; MAX_PLACEMENT_CANDIDATES];
    let mut dists = [0u128; MAX_PLACEMENT_CANDIDATES];

    for (i, entry) in candidates.iter().enumerate() {
        if !(entry.candidate.allowed && entry.candidate.core.is_eligible_for_fair()) {
            adjusted[i] = ArbitrationCandidate {
                allowed: false,
                ..entry.candidate
            };
            continue;
        }
        entry.position.validate()?;
        let dist_sq = match barycenter {
            Some(bc) => entry.position.dist_sq(bc),
            None => 0,
        };
        let dist_bias = if dist_penalty_shift >= 128 {
            0u64
        } else {
            let shifted = dist_sq >> dist_penalty_shift;
            if shifted > u64::MAX as u128 {
                u64::MAX
            } else {
                shifted as u64
            }
        };
        let new_delta = entry
            .candidate
            .delta_energy
            .saturating_add(entry.interference_penalty)
            .saturating_add(dist_bias);
        adjusted[i] = ArbitrationCandidate {
            delta_energy: new_delta,
            ..entry.candidate
        };
        dists[i] = dist_sq;
    }

    let len = candidates.len();
    let decision =
        arbitrate_candidates(task, &adjusted[..len]).ok_or(AtgSchedError::NoEligibleCore)?;
    let chosen_dist_sq = barycenter.and_then(|_| {
        adjusted[..len]
            .iter()
            .position(|c| c.allowed && c.core.cpu_id == decision.cpu_id)
            .map(|i| dists[i])
    });

    Ok(AtgPlacementDecision {
        arbitration: decision,
        barycenter,
        barycenter_verified,
        chosen_dist_sq,
    })
}
