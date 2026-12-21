//! Subadditive symmetric cut-rank interference algebra over finite graphs
//! (`<= 64` nodes, zero `alloc`, zero `unsafe`).
//!
//! Provides both:
//! - Exact weighted cut weight `cut_weight(S) = sum_{u in S, v not in S} w(u, v)`
//!   (symmetric and submodular, hence subadditive).
//! - Exact bipartite adjacency rank over `GF(2)` (`cut_rank_gf2`), computed by
//!   bit-packed Gaussian elimination over `u64` rows (symmetric and submodular).

use crate::AtgError;

/// Maximum graph vertex count supported by `u64` subset bitmasks.
pub const MAX_CUT_NODES: usize = 64;

/// Computes the valid vertex mask `(1 << n) - 1` safely for `0 <= n <= 64`.
#[inline]
const fn universe_mask(n: usize) -> Result<u64, AtgError> {
    if n > MAX_CUT_NODES {
        return Err(AtgError::CapacityExceeded);
    }
    if n == 64 {
        Ok(u64::MAX)
    } else {
        Ok((1u64 << n) - 1)
    }
}

/// Validates that `adj[..n]` is a symmetric zero-diagonal `GF(2)` adjacency
/// matrix with no out-of-range bits set.
pub fn validate_gf2_adjacency(adj: &[u64], n: usize) -> Result<(), AtgError> {
    if adj.len() != n {
        return Err(AtgError::InvalidTopology);
    }
    let umask = universe_mask(n)?;
    for (i, &row) in adj.iter().enumerate() {
        if (row & !umask) != 0 {
            return Err(AtgError::InvalidTopology);
        }
        if (row & (1u64 << i)) != 0 {
            return Err(AtgError::AsymmetricGraph);
        }
        for (j, &other_row) in adj.iter().enumerate().take(n).skip(i + 1) {
            let ij = (row >> j) & 1;
            let ji = (other_row >> i) & 1;
            if ij != ji {
                return Err(AtgError::AsymmetricGraph);
            }
        }
    }
    Ok(())
}

/// Computes the exact `GF(2)` cut-rank `rank_{GF(2)}(A[S, V \ S])` using
/// bit-packed Gaussian elimination.
///
/// The resulting set function is symmetric (`rk(S) == rk(V \ S)`) and
/// submodular (`rk(A) + rk(B) >= rk(A | B) + rk(A & B)`), hence subadditive.
pub fn cut_rank_gf2(adj: &[u64], n: usize, subset: u64) -> Result<usize, AtgError> {
    validate_gf2_adjacency(adj, n)?;
    let umask = universe_mask(n)?;
    let s = subset & umask;
    let t = (!s) & umask;
    if s == 0 || t == 0 {
        return Ok(0);
    }

    // Store row-echelon basis indexed by pivot column (at most 64 pivots).
    let mut basis = [0u64; MAX_CUT_NODES];
    let mut rank = 0usize;

    for (i, &adj_row) in adj.iter().enumerate().take(n) {
        if (s & (1u64 << i)) == 0 {
            continue;
        }
        let mut row = adj_row & t;
        while row != 0 {
            let pivot = row.trailing_zeros() as usize;
            let existing = basis[pivot];
            if existing == 0 {
                basis[pivot] = row;
                rank += 1;
                break;
            }
            row ^= existing;
        }
    }
    Ok(rank)
}

/// Computes the weighted undirected cut weight `sum_{i in S, j not in S} w(i, j)`
/// from a flat row-major `n x n` symmetric weight slice.
pub fn cut_weight_weighted(weights: &[u64], n: usize, subset: u64) -> Result<u128, AtgError> {
    if n > MAX_CUT_NODES {
        return Err(AtgError::CapacityExceeded);
    }
    let expected = n.checked_mul(n).ok_or(AtgError::Overflow)?;
    if weights.len() != expected {
        return Err(AtgError::InvalidTopology);
    }
    let umask = universe_mask(n)?;
    let s = subset & umask;
    let t = (!s) & umask;
    let mut sum = 0u128;
    for i in 0..n {
        if (s & (1u64 << i)) == 0 {
            continue;
        }
        let row_base = i * n;
        for j in 0..n {
            if (t & (1u64 << j)) != 0 {
                sum = sum
                    .checked_add(u128::from(weights[row_base + j]))
                    .ok_or(AtgError::Overflow)?;
            }
        }
    }
    Ok(sum)
}

/// Verifies `f(A) + f(B) >= f(A ∪ B) + f(A ∩ B)` for arbitrary non-negative
/// set-function evaluations.
#[inline]
pub const fn verify_submodularity(f_a: u128, f_b: u128, f_union: u128, f_inter: u128) -> bool {
    let lhs = match f_a.checked_add(f_b) {
        Some(v) => v,
        None => return false,
    };
    let rhs = match f_union.checked_add(f_inter) {
        Some(v) => v,
        None => return false,
    };
    lhs >= rhs
}

/// Verifies subadditivity `f(A ∪ B) <= f(A) + f(B)`.
#[inline]
pub const fn verify_subadditivity(f_a: u128, f_b: u128, f_union: u128) -> bool {
    match f_a.checked_add(f_b) {
        Some(sum) => f_union <= sum,
        None => false,
    }
}

/// Verifies `cut_rank_gf2(S) == cut_rank_gf2(V \ S)`.
pub fn verify_gf2_cut_rank_symmetry(adj: &[u64], n: usize, subset: u64) -> Result<bool, AtgError> {
    let umask = universe_mask(n)?;
    let r_s = cut_rank_gf2(adj, n, subset)?;
    let r_comp = cut_rank_gf2(adj, n, (!subset) & umask)?;
    Ok(r_s == r_comp)
}

/// Non-TCB verifier checking that `subset` obeys `cut_rank_gf2(subset) <= max_rank`.
pub fn verify_cut_rank_bound(
    adj: &[u64],
    n: usize,
    subset: u64,
    max_rank: usize,
) -> Result<(), AtgError> {
    let rk = cut_rank_gf2(adj, n, subset)?;
    if rk > max_rank {
        return Err(AtgError::VerificationFailed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf2_cut_rank_complete_path_and_symmetry() {
        // Complete graph K4: every non-trivial cut has bipartite matrix of all-1s -> rank 1!
        let k4 = [0b1110u64, 0b1101, 0b1011, 0b0111];
        for s in 1..15u64 {
            assert_eq!(cut_rank_gf2(&k4, 4, s), Ok(1));
            assert_eq!(verify_gf2_cut_rank_symmetry(&k4, 4, s), Ok(true));
        }
        assert_eq!(cut_rank_gf2(&k4, 4, 0), Ok(0));
        assert_eq!(cut_rank_gf2(&k4, 4, 0b1111), Ok(0));

        // 4-path P4: 0-1-2-3. Cut {0,2} vs {1,3} has rank 2.
        let p4 = [0b0010u64, 0b0101, 0b1010, 0b0100];
        assert_eq!(cut_rank_gf2(&p4, 4, 0b0101), Ok(2));
        verify_cut_rank_bound(&p4, 4, 0b0101, 2).unwrap();
        assert_eq!(
            verify_cut_rank_bound(&p4, 4, 0b0101, 1),
            Err(AtgError::VerificationFailed)
        );

        // Verify submodularity and subadditivity across ALL subset pairs of P4.
        for a in 0..16u64 {
            let ra = cut_rank_gf2(&p4, 4, a).unwrap() as u128;
            assert_eq!(verify_gf2_cut_rank_symmetry(&p4, 4, a), Ok(true));
            for b in 0..16u64 {
                let rb = cut_rank_gf2(&p4, 4, b).unwrap() as u128;
                let ru = cut_rank_gf2(&p4, 4, a | b).unwrap() as u128;
                let ri = cut_rank_gf2(&p4, 4, a & b).unwrap() as u128;
                assert!(verify_submodularity(ra, rb, ru, ri));
                assert!(verify_subadditivity(ra, rb, ru));
            }
        }
    }

    #[test]
    fn weighted_cut_and_validation() {
        // Asymmetric matrix rejected.
        let bad = [0b0010u64, 0b0000];
        assert_eq!(cut_rank_gf2(&bad, 2, 1), Err(AtgError::AsymmetricGraph));
        // Self-loop rejected.
        let sl = [0b0001u64];
        assert_eq!(cut_rank_gf2(&sl, 1, 1), Err(AtgError::AsymmetricGraph));

        // 3-node triangle with unit edge weights.
        let w = [0u64, 1, 1, 1, 0, 1, 1, 1, 0];
        assert_eq!(cut_weight_weighted(&w, 3, 0b001), Ok(2));
        assert_eq!(cut_weight_weighted(&w, 3, 0b110), Ok(2));
        assert_eq!(cut_weight_weighted(&w, 3, 0b000), Ok(0));
    }
}
