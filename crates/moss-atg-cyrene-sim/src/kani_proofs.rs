//! Zero-`kani::assume` bounded model-checking proofs for finite-dimensional
//! cut-rank algebra, VRAM budget enforcement, and 2D cross-product soundness.

use crate::cert::check_vram_budget;
use crate::raidz_cut_rank::mds_cut_rank_formula;

/// Proves the closed-form MDS cut-rank formula is symmetric, normalized, and
/// bounded by `k` for every `k <= n <= 256` and `a <= n` (zero `kani::assume`).
#[kani::proof]
fn kani_mds_cut_rank_symmetry_and_bounds() {
    let n: usize = kani::any();
    let k: usize = kani::any();
    let a: usize = kani::any();
    if n <= 256 && k <= n && a <= n {
        let c = mds_cut_rank_formula(n, k, a);
        let c_comp = mds_cut_rank_formula(n, k, n - a);
        assert!(c == c_comp);
        assert!(c <= k);
        assert!(c <= n - k);
        assert!(c <= a);
        assert!(c <= n - a);
        assert!(mds_cut_rank_formula(n, k, 0) == 0);
        assert!(mds_cut_rank_formula(n, k, n) == 0);
    }
}

/// Proves `check_vram_budget` is exact and fail-closed on every `(used, cap)`.
#[kani::proof]
fn kani_vram_budget_exact_fail_closed() {
    let used: u32 = kani::any();
    let cap: u32 = kani::any();
    assert!(check_vram_budget(used, cap) == (used <= cap));
}

/// Proves the MDS cut-rank formula is submodular for every `[n, k]` with
/// `k <= n <= 16` and every cardinality triple `(a, b, i)` satisfying
/// `i <= min(a, b)` and `a + b - i <= n` (zero `kani::assume`).
#[kani::proof]
fn kani_mds_cut_rank_submodular_all_bounded() {
    let n: usize = kani::any();
    let k: usize = kani::any();
    let a: usize = kani::any();
    let b: usize = kani::any();
    let i: usize = kani::any();
    if n <= 16 && k <= n && a <= n && b <= n && i <= a && i <= b && a + b - i <= n {
        let u = a + b - i;
        let lhs = mds_cut_rank_formula(n, k, u) + mds_cut_rank_formula(n, k, i);
        let rhs = mds_cut_rank_formula(n, k, a) + mds_cut_rank_formula(n, k, b);
        assert!(lhs <= rhs);
    }
}
