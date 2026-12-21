//! Pure-safe `#![no_std]` zero-dependency finite-dimensional geometric pricing,
//! CAT(0) barycenter, two-error bound, and subadditive cut-rank algebra
//! primitives (`DAB-582`).
//!
//! # Non-TCB Guardrail
//!
//! This crate never encodes unrefereed preprints as trusted kernel axioms.
//! Every bound exposed here is finite-dimensional, checked with integer /
//! fixed-point arithmetic (zero floating point, zero `unsafe`), and accompanied
//! by runtime verifier functions, bounded Kani harnesses, and zero-`assume`
//! Verus SMT proofs (`formal/verus/atg_geometry_invariants.rs`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cat0;
pub mod convex_hull;
pub mod cut_rank;
pub mod error_bound;

#[cfg(kani)]
mod kani_proofs;

pub use cat0::{
    BarycenterResult, MAX_TREE_NODES, TreeMetric, check_cn_inequality, solve_cat0_barycenter_2d,
    verify_barycenter_not_worse_than_vertices,
};
pub use convex_hull::{
    Hull2D, MAX_COORD, MeanWidthBounds, Point2D, convex_hull, isqrt_u128, mean_width_bounds,
    orient, verify_convex_hull,
};
pub use cut_rank::{
    MAX_CUT_NODES, cut_rank_gf2, cut_weight_weighted, verify_cut_rank_bound,
    verify_gf2_cut_rank_symmetry, verify_subadditivity, verify_submodularity,
};
pub use error_bound::TwoErrorBound;

/// Unified error type returned by checked ATG geometry operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtgError {
    /// Input slice is empty when at least one element is required.
    EmptyInput,
    /// Input exceeds the fixed compile-time capacity bound.
    CapacityExceeded,
    /// Coordinate magnitude exceeds [`MAX_COORD`] (preventing arithmetic overflow).
    CoordinateOutOfRange,
    /// Precision parameter `Q` is outside `1..=30`.
    InvalidPrecision,
    /// Checked integer or fixed-point arithmetic overflowed.
    Overflow,
    /// Invalid graph/tree node index or cycle/disconnected parent link.
    InvalidTopology,
    /// Graph adjacency matrix is not symmetric or has self-loops.
    AsymmetricGraph,
    /// Weight sum is zero or negative where strictly positive mass is required.
    InvalidWeight,
    /// Post-hoc verifier rejected a candidate hull, barycenter, or cut-rank bound.
    VerificationFailed,
}
