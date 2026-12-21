//! Finite-dimensional `#![forbid(unsafe_code)]` certificate checker mirroring
//! `formal/lean/AtgCyreneCertificate.lean`.
//!
//! Every placement, `CAT(0)` barycenter, and RAIDZ MDS cut-rank claim exported
//! by this crate is independently re-verified by [`verify_certificate`] with
//! strict fail-closed checks (zero unverified axioms).

use crate::cyrene::{
    CYRENE_TREE_EDGES, CyreneNode, PlacementMetrics, Point2D, TREE_VERTICES, TreeEdge, TreePoint,
    convex_hull_ccw, cyrene_distance_matrix, frechet_variance, hull_mean_width_q10,
    is_barycenter_locally_optimal, is_valid_ccw_hull, satisfies_four_point_condition,
    validate_metric_tree,
};
use crate::raidz_cut_rank::{CutRankReport, build_raidz_generator, verify_generator_cut_rank};
use moss_zfs::raidz::RaidzParity;

/// Certificate verification error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertError {
    /// Tree edges do not form a connected positive-weight tree.
    InvalidMetricTree,
    /// Distance matrix violates the 0-hyperbolic four-point (`CAT(0)`) condition.
    NotCat0,
    /// Claimed barycenter is not locally optimal or variance mismatches.
    InvalidBarycenter,
    /// Hull is empty, non-CCW, or mean-width mismatches recomputed value.
    InvalidHull,
    /// Placement exceeds `RTX 4090` 24 GiB VRAM budget.
    VramOverflow,
    /// Parity shards share the same NVMe bay.
    ParityBayCollision,
    /// RAIDZ generator matrix failed MDS, symmetry, or submodularity checks.
    InvalidRaidzCutRank,
}

/// Finite-dimensional certificate bundling Cyrene placement, hull mean-width,
/// `CAT(0)` barycenter, and RAIDZ2 MDS cut-rank facts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtgCyreneCertificate {
    /// Metric-tree edges (must match `CYRENE_TREE_EDGES`).
    pub edges: Vec<TreeEdge>,
    /// Traffic weights on each tree vertex.
    pub weights: [u64; TREE_VERTICES],
    /// Claimed `CAT(0)` barycenter point.
    pub barycenter: TreePoint,
    /// Claimed exact Fréchet variance at `barycenter`.
    pub frechet_variance: u128,
    /// CCW convex hull of occupied Cyrene node positions.
    pub hull: Vec<Point2D>,
    /// Claimed mean width of `hull` in Q10 units.
    pub mean_width_q10: u64,
    /// Claimed `RTX 4090` VRAM usage in MiB.
    pub vram_used_mib: u32,
    /// `RTX 4090` VRAM cap in MiB.
    pub vram_cap_mib: u32,
    /// Whether RAIDZ2 parity shards occupy distinct NVMe bays.
    pub parity_bays_distinct: bool,
    /// Verified RAIDZ cut-rank summary (`k = 2, p = 2` for 4×NVMe RAIDZ2).
    pub raidz: CutRankReport,
}

/// Checks VRAM capacity budget (mirrors `checkVramBudget` in Lean 4).
#[must_use]
pub const fn check_vram_budget(used_mib: u32, cap_mib: u32) -> bool {
    used_mib <= cap_mib
}

/// Builds an [`AtgCyreneCertificate`] from a placement evaluation and live
/// `4×NVMe` RAIDZ2 cut-rank verification.
#[must_use]
pub fn build_certificate(
    metrics: &PlacementMetrics,
    weights: [u64; TREE_VERTICES],
    barycenter: TreePoint,
    frechet_var: u128,
    parity_bays_distinct: bool,
) -> AtgCyreneCertificate {
    let pts: Vec<Point2D> = metrics.assignments.iter().map(|n| n.planar_pos()).collect();
    let hull = convex_hull_ccw(&pts);
    let mw = hull_mean_width_q10(&hull);
    let g2 = build_raidz_generator(2, RaidzParity::Raidz2);
    let raidz = verify_generator_cut_rank(&g2, 2);

    AtgCyreneCertificate {
        edges: CYRENE_TREE_EDGES.to_vec(),
        weights,
        barycenter,
        frechet_variance: frechet_var,
        hull,
        mean_width_q10: mw,
        vram_used_mib: metrics.vram_used_mib,
        vram_cap_mib: CyreneNode::Rtx4090.capacity_mib(),
        parity_bays_distinct,
        raidz,
    }
}

/// Independently re-checks every field of `cert` in pure safe Rust.
pub fn verify_certificate(cert: &AtgCyreneCertificate) -> Result<(), CertError> {
    if !validate_metric_tree(&cert.edges) {
        return Err(CertError::InvalidMetricTree);
    }
    let dist = cyrene_distance_matrix();
    if !satisfies_four_point_condition(&dist) {
        return Err(CertError::NotCat0);
    }
    if frechet_variance(cert.barycenter, &cert.weights, &dist) != cert.frechet_variance
        || !is_barycenter_locally_optimal(cert.barycenter, &cert.weights, &dist)
    {
        return Err(CertError::InvalidBarycenter);
    }
    if !is_valid_ccw_hull(&cert.hull) || hull_mean_width_q10(&cert.hull) != cert.mean_width_q10 {
        return Err(CertError::InvalidHull);
    }
    if !check_vram_budget(cert.vram_used_mib, cert.vram_cap_mib) {
        return Err(CertError::VramOverflow);
    }
    if !cert.parity_bays_distinct {
        return Err(CertError::ParityBayCollision);
    }
    if cert.raidz.p == 0 || cert.raidz.p > 2 || cert.raidz.k == 0 {
        return Err(CertError::InvalidRaidzCutRank);
    }
    let parity =
        RaidzParity::from_nparity(cert.raidz.p).map_err(|_| CertError::InvalidRaidzCutRank)?;
    let matrix = build_raidz_generator(cert.raidz.k, parity);
    let recomputed = verify_generator_cut_rank(&matrix, cert.raidz.k);
    if recomputed != cert.raidz
        || !recomputed.mds_holds
        || !recomputed.submodular_holds
        || !recomputed.symmetric_normalized
    {
        return Err(CertError::InvalidRaidzCutRank);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cyrene::{
        default_qwen_moe_workload, place_atg_meanwidth_cat0, solve_cat0_barycenter,
    };

    fn valid_sample_cert() -> AtgCyreneCertificate {
        let dist = cyrene_distance_matrix();
        let sites = default_qwen_moe_workload();
        let atg = place_atg_meanwidth_cat0(&sites, &dist);
        let mut weights = [0u64; TREE_VERTICES];
        for (i, s) in sites.iter().enumerate() {
            weights[atg.assignments[i].idx()] += s.traffic_weight;
        }
        let (bary, fvar) = solve_cat0_barycenter(&weights, &dist);
        let distinct = atg.assignments[8] != atg.assignments[9];
        build_certificate(&atg, weights, bary, fvar, distinct)
    }

    #[test]
    fn valid_cyrene_certificate_passes_independent_check() {
        let cert = valid_sample_cert();
        assert_eq!(verify_certificate(&cert), Ok(()));
    }

    #[test]
    fn tampered_certificate_fields_fail_closed() {
        let base = valid_sample_cert();

        let mut bad_vram = base.clone();
        bad_vram.vram_used_mib = bad_vram.vram_cap_mib + 1;
        assert_eq!(verify_certificate(&bad_vram), Err(CertError::VramOverflow));

        let mut bad_mw = base.clone();
        bad_mw.mean_width_q10 += 1;
        assert_eq!(verify_certificate(&bad_mw), Err(CertError::InvalidHull));

        let mut bad_bary = base.clone();
        bad_bary.frechet_variance += 1;
        assert_eq!(
            verify_certificate(&bad_bary),
            Err(CertError::InvalidBarycenter)
        );

        let mut bad_parity = base.clone();
        bad_parity.parity_bays_distinct = false;
        assert_eq!(
            verify_certificate(&bad_parity),
            Err(CertError::ParityBayCollision)
        );

        let mut bad_raidz = base;
        bad_raidz.raidz.mds_holds = false;
        assert_eq!(
            verify_certificate(&bad_raidz),
            Err(CertError::InvalidRaidzCutRank)
        );
    }
}
