use vstd::prelude::*;

verus! {

/// Two-component non-negative error bound matching `libkernel_atg::TwoErrorBound`.
pub struct SpecErrorBound {
    pub eps_stat: nat,
    pub eps_approx: nat,
}

pub open spec fn spec_bound_total(b: SpecErrorBound) -> nat {
    b.eps_stat + b.eps_approx
}

pub open spec fn spec_bound_add(a: SpecErrorBound, b: SpecErrorBound) -> SpecErrorBound {
    SpecErrorBound {
        eps_stat: a.eps_stat + b.eps_stat,
        eps_approx: a.eps_approx + b.eps_approx,
    }
}

pub open spec fn spec_bound_parallel(a: SpecErrorBound, b: SpecErrorBound) -> SpecErrorBound {
    SpecErrorBound {
        eps_stat: if a.eps_stat >= b.eps_stat { a.eps_stat } else { b.eps_stat },
        eps_approx: a.eps_approx + b.eps_approx,
    }
}

pub open spec fn spec_bound_dominates(a: SpecErrorBound, b: SpecErrorBound) -> bool {
    a.eps_stat >= b.eps_stat && a.eps_approx >= b.eps_approx
}

/// Exact integer planar point matching `libkernel_atg::Point2D`.
pub struct SpecPoint2D {
    pub x: int,
    pub y: int,
}

/// Exact signed 2D cross product `(a - o) x (b - o)` matching `libkernel_atg::orient`.
pub open spec fn spec_orient(o: SpecPoint2D, a: SpecPoint2D, b: SpecPoint2D) -> int {
    (a.x - o.x) * (b.y - o.y) - (a.y - o.y) * (b.x - o.x)
}

pub open spec fn spec_dist_sq(p: SpecPoint2D, q: SpecPoint2D) -> int {
    let dx = p.x - q.x;
    let dy = p.y - q.y;
    dx * dx + dy * dy
}

/// Exact 4x-scaled Bruhat-Tits CAT(0) CN inequality matching `libkernel_atg::check_cn_inequality`.
pub open spec fn spec_cn_inequality(d_ab_sq: int, d_ac_sq: int, d_bc_sq: int, d_am_sq: int) -> bool {
    4 * d_am_sq + d_bc_sq <= 2 * d_ab_sq + 2 * d_ac_sq
}

/// Sequential error composition is commutative, associative, and monotone.
pub proof fn lemma_two_error_bound_monotone_comm_assoc(
    a: SpecErrorBound,
    b: SpecErrorBound,
    c: SpecErrorBound,
)
    ensures
        spec_bound_add(a, b) == spec_bound_add(b, a),
        spec_bound_add(spec_bound_add(a, b), c) == spec_bound_add(a, spec_bound_add(b, c)),
        spec_bound_dominates(spec_bound_add(a, b), a),
        spec_bound_dominates(spec_bound_add(a, b), b),
        spec_bound_total(spec_bound_add(a, b)) == spec_bound_total(a) + spec_bound_total(b),
{
}

/// Parallel error composition never exceeds sequential composition and dominates both `eps_stat`.
pub proof fn lemma_two_error_bound_parallel_le_sequential(a: SpecErrorBound, b: SpecErrorBound)
    ensures
        spec_bound_dominates(spec_bound_add(a, b), spec_bound_parallel(a, b)),
        spec_bound_total(spec_bound_parallel(a, b)) <= spec_bound_total(spec_bound_add(a, b)),
        spec_bound_parallel(a, b).eps_stat >= a.eps_stat,
        spec_bound_parallel(a, b).eps_stat >= b.eps_stat,
{
}

/// Exact orientation predicate is antisymmetric and vanishes on repeated points.
pub proof fn lemma_orient_antisymmetric_and_self_zero(
    o: SpecPoint2D,
    a: SpecPoint2D,
    b: SpecPoint2D,
)
    ensures
        spec_orient(o, a, b) == -spec_orient(o, b, a),
        spec_orient(o, a, a) == 0,
        spec_orient(o, o, a) == 0,
{
    assert((a.x - o.x) * (b.y - o.y) - (a.y - o.y) * (b.x - o.x)
        == -((b.x - o.x) * (a.y - o.y) - (b.y - o.y) * (a.x - o.x))) by (nonlinear_arith);
    assert((a.x - o.x) * (a.y - o.y) - (a.y - o.y) * (a.x - o.x) == 0) by (nonlinear_arith);
}

/// Orientation is invariant under arbitrary integer translations.
pub proof fn lemma_orient_translation_invariant(
    o: SpecPoint2D,
    a: SpecPoint2D,
    b: SpecPoint2D,
    dx: int,
    dy: int,
)
    ensures
        spec_orient(
            SpecPoint2D { x: o.x + dx, y: o.y + dy },
            SpecPoint2D { x: a.x + dx, y: a.y + dy },
            SpecPoint2D { x: b.x + dx, y: b.y + dy },
        ) == spec_orient(o, a, b),
{
}

/// Cauchy mean-width rational interval enclosure preserves `mw_lo <= mw_hi`
/// whenever `perim_lo <= perim_hi` and `0 < pi_lo <= pi_hi`.
pub proof fn lemma_mean_width_interval_sound(
    perim_lo: nat,
    perim_hi: nat,
    pi_den: nat,
    pi_lo: nat,
    pi_hi: nat,
)
    requires
        perim_lo <= perim_hi,
        pi_den > 0,
        pi_lo > 0,
        pi_lo <= pi_hi,
    ensures
        (perim_lo * pi_den) / pi_hi <= (((perim_hi * pi_den) + pi_lo - 1) as nat) / pi_lo,
{
    let num_lo = perim_lo * pi_den;
    let num_hi = perim_hi * pi_den;
    assert(num_lo <= num_hi) by (nonlinear_arith)
        requires
            perim_lo <= perim_hi,
            pi_den > 0,
            num_lo == perim_lo * pi_den,
            num_hi == perim_hi * pi_den,
    ;
    // q_lo <= num_lo / pi_hi <= num_hi / pi_lo <= ceil(num_hi / pi_lo)
    let q_lo = num_lo / pi_hi;
    assert(q_lo * pi_hi <= num_lo) by (nonlinear_arith)
        requires
            pi_hi > 0,
            q_lo == num_lo / pi_hi,
    ;
    assert(q_lo * pi_lo <= q_lo * pi_hi) by (nonlinear_arith)
        requires
            pi_lo <= pi_hi,
    ;
    assert(q_lo * pi_lo <= num_hi);
    assert(q_lo <= num_hi / pi_lo) by (nonlinear_arith)
        requires
            pi_lo > 0,
            q_lo * pi_lo <= num_hi,
    ;
    assert(num_hi / pi_lo <= ((num_hi + pi_lo - 1) as nat) / pi_lo) by (nonlinear_arith)
        requires
            pi_lo > 0,
    ;
}

/// Exact Bruhat-Tits CAT(0) CN inequality holds for every triple in `R^2`
/// (with 2x-scaled integer coordinates so the midpoint `m` is exact).
pub proof fn lemma_cat0_cn_inequality_euclidean_2d(
    a: SpecPoint2D,
    b: SpecPoint2D,
    c: SpecPoint2D,
)
    ensures
        spec_cn_inequality(
            spec_dist_sq(SpecPoint2D { x: 2 * a.x, y: 2 * a.y }, SpecPoint2D { x: 2 * b.x, y: 2 * b.y }),
            spec_dist_sq(SpecPoint2D { x: 2 * a.x, y: 2 * a.y }, SpecPoint2D { x: 2 * c.x, y: 2 * c.y }),
            spec_dist_sq(SpecPoint2D { x: 2 * b.x, y: 2 * b.y }, SpecPoint2D { x: 2 * c.x, y: 2 * c.y }),
            spec_dist_sq(SpecPoint2D { x: 2 * a.x, y: 2 * a.y }, SpecPoint2D { x: b.x + c.x, y: b.y + c.y }),
        ),
{
    let ax = a.x;
    let ay = a.y;
    let bx = b.x;
    let by = b.y;
    let cx = c.x;
    let cy = c.y;
    let ux = 2 * ax - (bx + cx);
    let uy = 2 * ay - (by + cy);
    let vx = 2 * bx - 2 * cx;
    let vy = 2 * by - 2 * cy;
    let d_ab = (2 * ax - 2 * bx) * (2 * ax - 2 * bx) + (2 * ay - 2 * by) * (2 * ay - 2 * by);
    let d_ac = (2 * ax - 2 * cx) * (2 * ax - 2 * cx) + (2 * ay - 2 * cy) * (2 * ay - 2 * cy);
    let d_bc = vx * vx + vy * vy;
    let d_am = ux * ux + uy * uy;
    assert(4 * d_am + d_bc == 2 * d_ab + 2 * d_ac) by (nonlinear_arith)
        requires
            ux == 2 * ax - (bx + cx),
            uy == 2 * ay - (by + cy),
            vx == 2 * bx - 2 * cx,
            vy == 2 * by - 2 * cy,
            d_ab == (2 * ax - 2 * bx) * (2 * ax - 2 * bx) + (2 * ay - 2 * by) * (2 * ay - 2 * by),
            d_ac == (2 * ax - 2 * cx) * (2 * ax - 2 * cx) + (2 * ay - 2 * cy) * (2 * ay - 2 * cy),
            d_bc == vx * vx + vy * vy,
            d_am == ux * ux + uy * uy,
    ;
}

/// Non-negative submodularity directly implies subadditivity.
pub proof fn lemma_submodular_implies_subadditive(
    f_a: nat,
    f_b: nat,
    f_union: nat,
    f_inter: nat,
)
    requires
        f_a + f_b >= f_union + f_inter,
    ensures
        f_union <= f_a + f_b,
{
}

/// Contribution of one undirected non-negative edge `(u, v)` to a cut is
/// symmetric and submodular across any two subsets `A` and `B`.
pub proof fn lemma_single_edge_cut_symmetric_and_submodular(
    w: nat,
    u_in_a: bool,
    v_in_a: bool,
    u_in_b: bool,
    v_in_b: bool,
)
    ensures
        (if u_in_a != v_in_a { w } else { 0nat })
            == (if !u_in_a != !v_in_a { w } else { 0nat }),
        (if u_in_a != v_in_a { w } else { 0nat }) + (if u_in_b != v_in_b { w } else { 0nat })
            >= (if (u_in_a || u_in_b) != (v_in_a || v_in_b) { w } else { 0nat })
                + (if (u_in_a && u_in_b) != (v_in_a && v_in_b) { w } else { 0nat }),
{
}

/// Fail-closed cut-rank budget monotonicity.
pub proof fn lemma_cut_rank_budget_monotone(rk_a: nat, rk_b: nat, rk_union: nat, budget_a: nat, budget_b: nat)
    requires
        rk_union <= rk_a + rk_b,
        rk_a <= budget_a,
        rk_b <= budget_b,
    ensures
        rk_union <= budget_a + budget_b,
{
}

} // verus!

fn main() {}
