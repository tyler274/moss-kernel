//! Zero-`kani::assume` bounded model-checking proofs for `libkernel-atg`.
//!
//! Full unbounded algebraic theorems over `int`/`nat` (`orient` antisymmetry,
//! translation invariance, mean-width interval enclosure, Euclidean 2D CN
//! inequality, and cut submodularity/subadditivity) are proved in Verus at
//! `formal/verus/atg_geometry_invariants.rs`. These harnesses verify the
//! concrete Rust implementation (overflow/bounds safety, fail-closed error
//! handling, and exact finite-instance checks) without `kani::assume`.

use crate::cat0::check_cn_inequality;
use crate::convex_hull::{MAX_COORD, Point2D, isqrt_u128, orient};
use crate::cut_rank::{
    cut_rank_gf2, cut_weight_weighted, validate_gf2_adjacency, verify_cut_rank_bound,
    verify_subadditivity, verify_submodularity,
};
use crate::error_bound::TwoErrorBound;

#[kani::proof]
fn kani_two_error_bound_algebra_sound() {
    let a_stat: u64 = kani::any();
    let a_app: u64 = kani::any();
    let b_stat: u64 = kani::any();
    let b_app: u64 = kani::any();
    let budget: u64 = kani::any();

    let a = TwoErrorBound::<16>::new(a_stat, a_app).unwrap();
    let b = TwoErrorBound::<16>::new(b_stat, b_app).unwrap();

    // Commutativity and monotonicity of checked addition.
    assert_eq!(a.add(b), b.add(a));
    if let Some(s) = a.add(b) {
        assert!(s.dominates(a));
        assert!(s.dominates(b));
    }

    // Fail-closed budget test.
    if a.total().is_none() {
        assert!(a.exceeds_budget(budget));
    } else {
        assert_eq!(a.exceeds_budget(budget), a.total().unwrap() > budget);
    }

    // Parallel composition never exceeds sequential addition.
    if let (Some(p), Some(s)) = (a.compose_parallel(b), a.add(b)) {
        assert!(s.dominates(p));
    }
}

#[kani::proof]
fn kani_point2d_validate_and_extreme_orient_no_overflow() {
    let x: i64 = kani::any();
    let y: i64 = kani::any();
    let p = Point2D { x, y };
    let in_bounds = (-MAX_COORD..=MAX_COORD).contains(&x) && (-MAX_COORD..=MAX_COORD).contains(&y);
    assert_eq!(p.validate().is_ok(), in_bounds);

    // Extreme +/-MAX_COORD triangle stays strictly overflow-free in i128.
    let lo = Point2D {
        x: -MAX_COORD,
        y: -MAX_COORD,
    };
    let hi_x = Point2D {
        x: MAX_COORD,
        y: -MAX_COORD,
    };
    let hi_y = Point2D {
        x: -MAX_COORD,
        y: MAX_COORD,
    };
    let ab = orient(lo, hi_x, hi_y);
    let ba = orient(lo, hi_y, hi_x);
    assert_eq!(ab, -ba);
    assert!(ab > 0);
    assert_eq!(orient(lo, hi_x, hi_x), 0);
    assert!(lo.dist_sq(hi_x) > 0);
}

#[kani::proof]
#[kani::unwind(8)]
fn kani_isqrt_u128_small_domain_exact() {
    // Exhaustive over 0..=255 (keeps CBMC free of wide symbolic 128-bit div).
    let x: u8 = kani::any();
    let n = u128::from(x);
    let r = isqrt_u128(n);
    assert!(r * r <= n);
    assert!((r + 1) * (r + 1) > n);
}

#[kani::proof]
fn kani_cn_inequality_checked_and_fail_closed() {
    let d_ab = u128::from(kani::any::<u64>());
    let d_ac = u128::from(kani::any::<u64>());
    let d_bc = u128::from(kani::any::<u64>());
    let d_am = u128::from(kani::any::<u64>());

    let holds = check_cn_inequality(d_ab, d_ac, d_bc, d_am);
    let lhs = d_am.checked_mul(4).and_then(|v| v.checked_add(d_bc));
    let rhs = d_ab.checked_add(d_ac).and_then(|v| v.checked_mul(2));
    match (lhs, rhs) {
        (Some(l), Some(r)) => assert_eq!(holds, l <= r),
        _ => assert!(!holds),
    }

    // Overflowing inputs fail closed.
    assert!(!check_cn_inequality(u128::MAX, 1, 0, 0));
    assert!(!check_cn_inequality(0, 0, 0, u128::MAX));
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_cut_weight_and_gf2_2node_symmetric_submodular() {
    // Symbolic weighted 3-node undirected graph with bounded non-negative edges.
    let w01 = u64::from(kani::any::<u32>());
    let w02 = u64::from(kani::any::<u32>());
    let w12 = u64::from(kani::any::<u32>());
    let weights = [0, w01, w02, w01, 0, w12, w02, w12, 0];

    let a = u64::from(kani::any::<u8>() & 0x07);
    let b = u64::from(kani::any::<u8>() & 0x07);
    let wa = cut_weight_weighted(&weights, 3, a).unwrap();
    let wa_comp = cut_weight_weighted(&weights, 3, (!a) & 0x07).unwrap();
    assert_eq!(wa, wa_comp);

    let wb = cut_weight_weighted(&weights, 3, b).unwrap();
    let wu = cut_weight_weighted(&weights, 3, a | b).unwrap();
    let wi = cut_weight_weighted(&weights, 3, a & b).unwrap();
    assert!(verify_submodularity(wa, wb, wu, wi));
    assert!(verify_subadditivity(wa, wb, wu));

    // Exact GF(2) validation and cut-rank symmetry over both simple 2-node graphs.
    let edge: bool = kani::any();
    let adj = if edge { [0b10u64, 0b01] } else { [0u64, 0] };
    assert!(validate_gf2_adjacency(&adj, 2).is_ok());
    let s = u64::from(kani::any::<u8>() & 0x03);
    let r_s = cut_rank_gf2(&adj, 2, s).unwrap();
    let r_c = cut_rank_gf2(&adj, 2, (!s) & 0x03).unwrap();
    assert_eq!(r_s, r_c);
    assert!(verify_cut_rank_bound(&adj, 2, s, 1).is_ok());

    // Self-loop and asymmetry fail closed.
    assert!(validate_gf2_adjacency(&[0b01u64], 1).is_err());
    assert!(validate_gf2_adjacency(&[0b10u64, 0], 2).is_err());
}
