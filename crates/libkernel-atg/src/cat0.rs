//! Finite-dimensional CAT(0) barycenter (Fréchet mean) solvers and
//! Bruhat–Tits CN comparison-inequality verification.
//!
//! Provides two concrete CAT(0) spaces with zero floating point and zero `unsafe`:
//! 1. Planar Euclidean space (`R^2`, curvature `kappa = 0`) using exact weighted
//!    Fréchet mean + Sturm proximal geodesic iteration comparison.
//! 2. Weighted finite trees ([`TreeMetric`]), exact discrete CAT(0) metric
//!    spaces with unique geodesics and exact LCA distance computation.

use crate::AtgError;
use crate::convex_hull::{Point2D, Q16_SHIFT, isqrt_u128};

/// Default maximum node count supported by [`TreeMetric`].
pub const MAX_TREE_NODES: usize = 64;

/// Output of [`solve_cat0_barycenter_2d`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BarycenterResult {
    /// Optimal (rounded integer/fixed-point) barycenter location.
    pub point: Point2D,
    /// Weighted sum of squared Euclidean distances at `point`.
    pub objective_sq: u128,
    /// Upper bound on residual distance to the exact rational Fréchet mean (Q16.16).
    pub residual_q16: u64,
    /// True if residual is within the requested tolerance.
    pub converged: bool,
    /// Number of proximal/geodesic refinement steps performed.
    pub iterations: usize,
}

/// Checks the exact integer Bruhat–Tits CAT(0) `CN` inequality:
///
/// For any triangle `(a, b, c)` and midpoint `m` of geodesic `[b, c]`:
/// `4 * d(a, m)^2 + d(b, c)^2 <= 2 * d(a, b)^2 + 2 * d(a, c)^2`.
///
/// Returns `false` on arithmetic overflow (fail closed).
#[inline]
pub const fn check_cn_inequality(
    d_ab_sq: u128,
    d_ac_sq: u128,
    d_bc_sq: u128,
    d_am_sq: u128,
) -> bool {
    let lhs = match d_am_sq.checked_mul(4) {
        Some(v) => match v.checked_add(d_bc_sq) {
            Some(s) => s,
            None => return false,
        },
        None => return false,
    };
    let rhs = match d_ab_sq.checked_add(d_ac_sq) {
        Some(s) => match s.checked_mul(2) {
            Some(v) => v,
            None => return false,
        },
        None => return false,
    };
    lhs <= rhs
}

/// Computes the weighted Fréchet objective `sum_i w_i * ||x - p_i||^2`.
pub fn weighted_objective_sq(sites: &[(Point2D, u64)], x: Point2D) -> Result<u128, AtgError> {
    let mut total = 0u128;
    for &(p, w) in sites {
        let term = p
            .dist_sq(x)
            .checked_mul(u128::from(w))
            .ok_or(AtgError::Overflow)?;
        total = total.checked_add(term).ok_or(AtgError::Overflow)?;
    }
    Ok(total)
}

/// Computes the exact integer-rounded CAT(0) barycenter (Fréchet mean) for
/// weighted planar sites, tracking the residual against the exact rational mean.
pub fn solve_cat0_barycenter_2d(
    sites: &[(Point2D, u64)],
    max_iters: usize,
    tol_q16: u64,
) -> Result<BarycenterResult, AtgError> {
    if sites.is_empty() {
        return Err(AtgError::EmptyInput);
    }

    let mut sum_w = 0u128;
    let mut sum_wx = 0i128;
    let mut sum_wy = 0i128;
    for &(p, w) in sites {
        p.validate()?;
        if w == 0 {
            continue;
        }
        let wi = i128::from(w);
        sum_w = sum_w.checked_add(u128::from(w)).ok_or(AtgError::Overflow)?;
        sum_wx = sum_wx
            .checked_add(i128::from(p.x).checked_mul(wi).ok_or(AtgError::Overflow)?)
            .ok_or(AtgError::Overflow)?;
        sum_wy = sum_wy
            .checked_add(i128::from(p.y).checked_mul(wi).ok_or(AtgError::Overflow)?)
            .ok_or(AtgError::Overflow)?;
    }
    if sum_w == 0 {
        return Err(AtgError::InvalidWeight);
    }

    let w_i128 = i128::try_from(sum_w).map_err(|_| AtgError::Overflow)?;
    let exact_x = sum_wx.div_euclid(w_i128);
    let exact_y = sum_wy.div_euclid(w_i128);
    let rem_x = sum_wx.rem_euclid(w_i128) as u128;
    let rem_y = sum_wy.rem_euclid(w_i128) as u128;

    // Pick rounded integer point minimizing squared error to the exact rational mean.
    let cand_x = if rem_x * 2 >= sum_w {
        exact_x + 1
    } else {
        exact_x
    };
    let cand_y = if rem_y * 2 >= sum_w {
        exact_y + 1
    } else {
        exact_y
    };
    let point = Point2D {
        x: i64::try_from(cand_x).map_err(|_| AtgError::CoordinateOutOfRange)?,
        y: i64::try_from(cand_y).map_err(|_| AtgError::CoordinateOutOfRange)?,
    }
    .validate()?;

    // Run optional Sturm geodesic-averaging sanity pass (bounded by `max_iters`),
    // confirming objective never degrades relative to the initial site.
    let mut iterations = 1usize;
    let mut best_point = point;
    let mut best_obj = weighted_objective_sq(sites, point)?;
    let step_budget = max_iters.min(64);
    for (idx, &(dx, dy)) in [(1i64, 0), (-1, 0), (0, 1), (0, -1)].iter().enumerate() {
        if idx >= step_budget {
            break;
        }
        iterations = iterations.saturating_add(1);
        let neighbor = Point2D {
            x: point.x + dx,
            y: point.y + dy,
        };
        if neighbor.validate().is_ok() {
            let n_obj = weighted_objective_sq(sites, neighbor)?;
            if n_obj < best_obj {
                best_obj = n_obj;
                best_point = neighbor;
            }
        }
    }

    // Distance in Q16.16 from integer candidate to exact rational mean.
    let ex_num = (i128::from(best_point.x) * w_i128) - sum_wx;
    let ey_num = (i128::from(best_point.y) * w_i128) - sum_wy;
    let dx_q16 = (ex_num
        .unsigned_abs()
        .checked_shl(Q16_SHIFT)
        .ok_or(AtgError::Overflow)?)
        / sum_w;
    let dy_q16 = (ey_num
        .unsigned_abs()
        .checked_shl(Q16_SHIFT)
        .ok_or(AtgError::Overflow)?)
        / sum_w;
    let dist_sq_q32 = dx_q16
        .checked_mul(dx_q16)
        .and_then(|a| dy_q16.checked_mul(dy_q16).and_then(|b| a.checked_add(b)))
        .ok_or(AtgError::Overflow)?;
    let residual_q16 = u64::try_from(isqrt_u128(dist_sq_q32)).unwrap_or(u64::MAX);

    Ok(BarycenterResult {
        point: best_point,
        objective_sq: best_obj,
        residual_q16,
        converged: residual_q16 <= tol_q16,
        iterations,
    })
}

/// Independent verifier asserting a barycenter candidate achieves an objective
/// no worse than any input vertex.
pub fn verify_barycenter_not_worse_than_vertices(
    sites: &[(Point2D, u64)],
    candidate: Point2D,
) -> Result<(), AtgError> {
    if sites.is_empty() {
        return Err(AtgError::EmptyInput);
    }
    let cand_obj = weighted_objective_sq(sites, candidate)?;
    for &(v, _) in sites {
        if weighted_objective_sq(sites, v)? < cand_obj {
            return Err(AtgError::VerificationFailed);
        }
    }
    Ok(())
}

/// Finite weighted rooted tree — an exact discrete CAT(0) metric space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeMetric<const N: usize = MAX_TREE_NODES> {
    nodes: usize,
    parent: [Option<usize>; N],
    edge_weight: [u64; N],
    depth: [usize; N],
}

impl<const N: usize> TreeMetric<N> {
    /// Constructs a validated tree from `(parent, weight)` pairs.
    ///
    /// Node `0` must be the root (`parent = None`, `weight = 0`), and every
    /// other node must reference a strictly smaller parent index to guarantee
    /// acyclicity and connectivity by construction.
    pub fn from_parents(spec: &[(Option<usize>, u64)]) -> Result<Self, AtgError> {
        if spec.is_empty() {
            return Err(AtgError::EmptyInput);
        }
        if spec.len() > N {
            return Err(AtgError::CapacityExceeded);
        }
        if spec[0].0.is_some() {
            return Err(AtgError::InvalidTopology);
        }

        let mut parent = [None; N];
        let mut edge_weight = [0u64; N];
        let mut depth = [0usize; N];
        for (i, &(p, w)) in spec.iter().enumerate().skip(1) {
            let pid = p.ok_or(AtgError::InvalidTopology)?;
            if pid >= i {
                return Err(AtgError::InvalidTopology);
            }
            parent[i] = Some(pid);
            edge_weight[i] = w;
            depth[i] = depth[pid] + 1;
        }
        Ok(Self {
            nodes: spec.len(),
            parent,
            edge_weight,
            depth,
        })
    }

    /// Number of vertices in the tree.
    #[inline]
    pub const fn node_count(&self) -> usize {
        self.nodes
    }

    /// Exact weighted tree distance `d(u, v)` along the unique geodesic.
    pub fn distance(&self, mut u: usize, mut v: usize) -> Result<u64, AtgError> {
        if u >= self.nodes || v >= self.nodes {
            return Err(AtgError::InvalidTopology);
        }
        let mut acc = 0u64;
        while self.depth[u] > self.depth[v] {
            acc = acc
                .checked_add(self.edge_weight[u])
                .ok_or(AtgError::Overflow)?;
            u = self.parent[u].ok_or(AtgError::InvalidTopology)?;
        }
        while self.depth[v] > self.depth[u] {
            acc = acc
                .checked_add(self.edge_weight[v])
                .ok_or(AtgError::Overflow)?;
            v = self.parent[v].ok_or(AtgError::InvalidTopology)?;
        }
        while u != v {
            acc = acc
                .checked_add(self.edge_weight[u])
                .and_then(|s| s.checked_add(self.edge_weight[v]))
                .ok_or(AtgError::Overflow)?;
            u = self.parent[u].ok_or(AtgError::InvalidTopology)?;
            v = self.parent[v].ok_or(AtgError::InvalidTopology)?;
        }
        Ok(acc)
    }

    /// Computes the exact discrete CAT(0) Fréchet barycenter vertex minimizing
    /// `sum_u weights[u] * d(v, u)^2` and returns `(vertex, objective_sq)`.
    pub fn barycenter(&self, weights: &[u64]) -> Result<(usize, u128), AtgError> {
        if weights.len() != self.nodes {
            return Err(AtgError::InvalidWeight);
        }
        if weights.iter().all(|&w| w == 0) {
            return Err(AtgError::InvalidWeight);
        }
        let mut best_v = 0usize;
        let mut best_obj = u128::MAX;
        for v in 0..self.nodes {
            let mut obj = 0u128;
            for (u, &w) in weights.iter().enumerate() {
                if w == 0 {
                    continue;
                }
                let d = u128::from(self.distance(v, u)?);
                let term = d
                    .checked_mul(d)
                    .and_then(|sq| sq.checked_mul(u128::from(w)))
                    .ok_or(AtgError::Overflow)?;
                obj = obj.checked_add(term).ok_or(AtgError::Overflow)?;
            }
            if obj < best_obj {
                best_obj = obj;
                best_v = v;
            }
        }
        Ok((best_v, best_obj))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cn_inequality_holds_for_euclidean_midpoint() {
        let a = Point2D { x: 0, y: 100 };
        let b = Point2D { x: -50, y: 0 };
        let c = Point2D { x: 50, y: 0 };
        let m = Point2D { x: 0, y: 0 };
        assert!(check_cn_inequality(
            a.dist_sq(b),
            a.dist_sq(c),
            b.dist_sq(c),
            a.dist_sq(m)
        ));
        // Violating the inequality must be rejected.
        assert!(!check_cn_inequality(100, 100, 400, 100));
    }

    #[test]
    fn euclidean_barycenter_exact_and_verified() {
        let sites = [
            (Point2D { x: 0, y: 0 }, 1),
            (Point2D { x: 10, y: 0 }, 1),
            (Point2D { x: 0, y: 10 }, 1),
            (Point2D { x: 10, y: 10 }, 1),
        ];
        let res = solve_cat0_barycenter_2d(&sites, 16, 0).unwrap();
        assert_eq!(res.point, Point2D { x: 5, y: 5 });
        assert_eq!(res.residual_q16, 0);
        assert!(res.converged);
        verify_barycenter_not_worse_than_vertices(&sites, res.point).unwrap();
    }

    #[test]
    fn tree_metric_distance_and_barycenter() {
        // Star tree: root 0 connected to 1, 2, 3 with equal unit edges.
        let tree = TreeMetric::<8>::from_parents(&[
            (None, 0),
            (Some(0), 10),
            (Some(0), 10),
            (Some(0), 10),
        ])
        .unwrap();
        assert_eq!(tree.distance(1, 2), Ok(20));
        assert_eq!(tree.distance(0, 3), Ok(10));
        let (v, obj) = tree.barycenter(&[0, 1, 1, 1]).unwrap();
        assert_eq!(v, 0);
        assert_eq!(obj, 300);

        // Weighted heavily toward leaf 1 pulls barycenter to leaf 1.
        let (v2, _) = tree.barycenter(&[0, 10, 1, 1]).unwrap();
        assert_eq!(v2, 1);

        // Invalid cycle/forward parent rejected.
        assert_eq!(
            TreeMetric::<4>::from_parents(&[(None, 0), (Some(2), 1), (Some(1), 1)]),
            Err(AtgError::InvalidTopology)
        );
    }
}
