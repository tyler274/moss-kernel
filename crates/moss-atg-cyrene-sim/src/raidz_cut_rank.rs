//! RAIDZ1 / RAIDZ2 MDS cut-rank verification over `GF(2^8)` cross-checked
//! directly against `moss_zfs::raidz`.
//!
//! For an `[n, k]` linear code with generator matrix `G` (`n` rows by `k`
//! columns over `GF(2^8)`):
//! - The **cut-rank** of a column subset `A ⊆ {0, …, n - 1}` is
//!   `ρ(A) = rank(G_A) + rank(G_{A^c}) - k`.
//! - `ρ` is always normalized (`ρ(∅) = 0`), symmetric (`ρ(A) = ρ(A^c)`), and
//!   submodular (`ρ(A ∪ B) + ρ(A ∩ B) ≤ ρ(A) + ρ(B)`).
//! - For an **MDS** (Maximum Distance Separable) RAIDZ code (`p ∈ {1, 2}`),
//!   every subset `A` satisfies `rank(G_A) = min(|A|, k)` and hence
//!   `ρ(A) = min(|A|, n - |A|, k, n - k)`.

use moss_zfs::error::ZfsError;
use moss_zfs::raidz::{
    RaidzParity, gf256_inv, gf256_mul, gf256_pow2, raidz_generate_byte_parity,
    raidz_reconstruct_slices,
};

/// Builds the exact OpenZFS RAIDZ generator matrix `G` (`n × k` over `GF(2^8)`).
///
/// Row ordering:
/// - `0..k`: identity matrix `I_k` (data columns `D_0 .. D_{k-1}`).
/// - `k`: `P` parity row (`[1, 1, ..., 1]`).
/// - `k + 1` (for `Raidz2`): `Q` parity row (`[2^0, 2^1, ..., 2^{k-1}]`),
///   matching `moss_zfs::raidz::raidz_generate_byte_parity`.
#[must_use]
pub fn build_raidz_generator(k: usize, parity: RaidzParity) -> Vec<Vec<u8>> {
    let p = parity.nparity();
    let mut rows = Vec::with_capacity(k + p);
    for i in 0..k {
        let mut r = vec![0u8; k];
        r[i] = 1;
        rows.push(r);
    }
    rows.push(vec![1u8; k]);
    if p == 2 {
        let mut q = Vec::with_capacity(k);
        for i in 0..k {
            q.push(gf256_pow2(i));
        }
        rows.push(q);
    }
    rows
}

/// Computes the exact rank over `GF(2^8)` of `rows` (each of width `cols`) via
/// Gaussian elimination with nonzero pivot search.
#[must_use]
pub fn gf256_rank(rows: &[Vec<u8>], cols: usize) -> usize {
    let mut mat: Vec<Vec<u8>> = rows.to_vec();
    let mut rank = 0usize;
    for c in 0..cols {
        let Some(piv_rel) = mat[rank..].iter().position(|r| r[c] != 0) else {
            continue;
        };
        let piv = rank + piv_rel;
        mat.swap(rank, piv);
        let inv = gf256_inv(mat[rank][c]);
        for v in &mut mat[rank][c..cols] {
            *v = gf256_mul(*v, inv);
        }
        let pivot_row = mat[rank].clone();
        for (i, row) in mat.iter_mut().enumerate() {
            if i == rank || row[c] == 0 {
                continue;
            }
            let factor = row[c];
            for j in c..cols {
                row[j] ^= gf256_mul(factor, pivot_row[j]);
            }
        }
        rank += 1;
        if rank == mat.len() {
            break;
        }
    }
    rank
}

/// Computes the rank of the submatrix of `gen` selected by bitmask `mask`.
#[must_use]
pub fn subset_rank(matrix: &[Vec<u8>], k: usize, mask: usize) -> usize {
    let mut sub = Vec::new();
    for (i, row) in matrix.iter().enumerate() {
        if (mask & (1usize << i)) != 0 {
            sub.push(row.clone());
        }
    }
    gf256_rank(&sub, k)
}

/// Computes the cut-rank `ρ(mask) = rank(G_mask) + rank(G_{~mask}) - k`.
#[must_use]
pub fn cut_rank(matrix: &[Vec<u8>], k: usize, mask: usize) -> usize {
    let n = matrix.len();
    let full = (1usize << n) - 1;
    let r_a = subset_rank(matrix, k, mask);
    let r_b = subset_rank(matrix, k, full ^ mask);
    r_a.saturating_add(r_b).saturating_sub(k)
}

/// Closed-form MDS cut-rank formula `min(|A|, n - |A|, k, n - k)`.
///
/// Derivation: for an MDS `[n, k]` code, `rank(G_A) = min(|A|, k)` and
/// `rank(G_{A^c}) = min(n - |A|, k)`, so
/// `ρ(A) = min(|A|, k) + min(n - |A|, k) - k = min(|A|, n - |A|, k, n - k)`.
#[must_use]
pub const fn mds_cut_rank_formula(n: usize, k: usize, subset_len: usize) -> usize {
    let r_a = if subset_len < k { subset_len } else { k };
    let rest = n - subset_len;
    let r_b = if rest < k { rest } else { k };
    r_a + r_b - k
}

/// Summary of exhaustive MDS cut-rank and submodularity verification for a
/// generator matrix `gen` of width `k`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CutRankReport {
    /// Total columns `n = k + p`.
    pub n: usize,
    /// Data columns `k`.
    pub k: usize,
    /// Parity columns `p`.
    pub p: usize,
    /// Total subsets checked (`2^n`).
    pub subsets_checked: usize,
    /// Whether `rank(G_A) == min(|A|, k)` and `ρ(A) == min(|A|, n - |A|, k, n - k)`
    /// held for every subset `A`.
    pub mds_holds: bool,
    /// Whether `ρ(A ∪ B) + ρ(A ∩ B) <= ρ(A) + ρ(B)` held for every pair.
    pub submodular_holds: bool,
    /// Whether `ρ(∅) == 0` and `ρ(A) == ρ(A^c)` held for every subset.
    pub symmetric_normalized: bool,
}

/// Exhaustively verifies MDS rank, cut-rank formula, symmetry, normalization,
/// and submodularity for `gen` (`n <= 10`).
#[must_use]
pub fn verify_generator_cut_rank(matrix: &[Vec<u8>], k: usize) -> CutRankReport {
    let n = matrix.len();
    assert!(n <= 10 && k <= n, "exhaustive check expects k <= n <= 10");
    let count = 1usize << n;
    let full = count - 1;
    let mut ranks = vec![0usize; count];
    let mut cuts = vec![0usize; count];

    for (mask, slot) in ranks.iter_mut().enumerate() {
        *slot = subset_rank(matrix, k, mask);
    }

    let mut mds_holds = true;
    let mut symmetric_normalized = cuts[0] == 0;
    for mask in 0..count {
        let sz = mask.count_ones() as usize;
        let c = ranks[mask]
            .saturating_add(ranks[full ^ mask])
            .saturating_sub(k);
        cuts[mask] = c;
        let expected_r = if sz < k { sz } else { k };
        if ranks[mask] != expected_r || c != mds_cut_rank_formula(n, k, sz) {
            mds_holds = false;
        }
    }

    if cuts[0] != 0 || cuts[full] != 0 {
        symmetric_normalized = false;
    }
    for mask in 0..count {
        if cuts[mask] != cuts[full ^ mask] {
            symmetric_normalized = false;
        }
    }

    let mut submodular_holds = true;
    'outer: for a in 0..count {
        for b in 0..count {
            let lhs = cuts[a | b] + cuts[a & b];
            let rhs = cuts[a] + cuts[b];
            if lhs > rhs {
                submodular_holds = false;
                break 'outer;
            }
        }
    }

    CutRankReport {
        n,
        k,
        p: n - k,
        subsets_checked: count,
        mds_holds,
        submodular_holds,
        symmetric_normalized,
    }
}

/// Cross-checks `moss_zfs::raidz::raidz_reconstruct_slices` against exact
/// `GF(2^8)` surviving-subset rank for every failure pattern of `[k + p, k]`.
///
/// For every surviving mask `S` (where bit `0..K` marks data columns `D_i`,
/// bit `K` marks `P`, and bit `K+1` marks `Q` for RAIDZ2):
/// - If `rank(G_S) == k`, zeroing all failed columns and calling
///   `raidz_reconstruct_slices` MUST succeed and recover every original byte
///   (data **and** parity) verbatim.
/// - If `rank(G_S) < k`, reconstruction MUST fail closed (`Err(_)`).
pub fn verify_moss_zfs_raidz_matches_cut_rank<const K: usize>(
    parity: RaidzParity,
    data: [u8; K],
) -> Result<usize, String> {
    let matrix = build_raidz_generator(K, parity);
    let p_count = parity.nparity();
    let n = K + p_count;
    let (p_byte, q_byte) = raidz_generate_byte_parity(data);

    // Build expected stripe in OpenZFS physical order: `[P, (Q), D_0..D_{K-1}]`.
    let mut expected = Vec::with_capacity(n);
    expected.push(p_byte);
    if p_count == 2 {
        expected.push(q_byte);
    }
    for &b in &data {
        expected.push(b);
    }

    let mut checked = 0usize;
    for surv_mask in 0..(1usize << n) {
        let r = subset_rank(&matrix, K, surv_mask);
        let mut work: Vec<[u8; 1]> = expected.iter().map(|&b| [b]).collect();
        let mut failed_cols = Vec::new();
        for i in 0..K {
            if (surv_mask & (1usize << i)) == 0 {
                let phys = p_count + i;
                work[phys][0] = 0xAA ^ (i as u8); // clobber failed column
                failed_cols.push(phys);
            }
        }
        if (surv_mask & (1usize << K)) == 0 {
            work[0][0] = 0x55;
            failed_cols.push(0);
        }
        if p_count == 2 && (surv_mask & (1usize << (K + 1))) == 0 {
            work[1][0] = 0x33;
            failed_cols.push(1);
        }

        let mut refs: Vec<&mut [u8]> = work.iter_mut().map(|b| b.as_mut_slice()).collect();
        let res = raidz_reconstruct_slices(parity, &mut refs, &failed_cols);
        drop(refs);
        if r == K {
            if let Err(e) = res {
                return Err(format!(
                    "surv_mask={surv_mask:#b} has full rank {K}, failed_cols={failed_cols:?}, got Err({e:?})"
                ));
            }
            for i in 0..n {
                if work[i][0] != expected[i] {
                    return Err(format!(
                        "surv_mask={surv_mask:#b} col {i} mismatch: got {:#x}, expected {:#x}",
                        work[i][0], expected[i]
                    ));
                }
            }
        } else if !matches!(
            res,
            Err(ZfsError::RaidzReconstructionFailed | ZfsError::InvalidRaidz(_))
        ) {
            return Err(format!(
                "surv_mask={surv_mask:#b} has deficient rank {r} < {K}, expected fail-closed Err, got {res:?}"
            ));
        }
        checked += 1;
    }

    Ok(checked)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cyrene_4x_nvme_raidz1_and_raidz2_are_mds_and_submodular() {
        let g1 = build_raidz_generator(3, RaidzParity::Raidz1);
        let r1 = verify_generator_cut_rank(&g1, 3);
        assert_eq!(r1.n, 4);
        assert_eq!(r1.k, 3);
        assert_eq!(r1.p, 1);
        assert_eq!(r1.subsets_checked, 16);
        assert!(r1.mds_holds);
        assert!(r1.submodular_holds);
        assert!(r1.symmetric_normalized);

        let g2 = build_raidz_generator(2, RaidzParity::Raidz2);
        let r2 = verify_generator_cut_rank(&g2, 2);
        assert_eq!(r2.n, 4);
        assert_eq!(r2.k, 2);
        assert_eq!(r2.p, 2);
        assert_eq!(r2.subsets_checked, 16);
        assert!(r2.mds_holds);
        assert!(r2.submodular_holds);
        assert!(r2.symmetric_normalized);
    }

    #[test]
    fn wider_raidz2_geometries_are_mds_and_submodular() {
        for (k, parity) in [
            (4, RaidzParity::Raidz1),
            (4, RaidzParity::Raidz2),
            (5, RaidzParity::Raidz2),
        ] {
            let g = build_raidz_generator(k, parity);
            let r = verify_generator_cut_rank(&g, k);
            assert!(r.mds_holds, "k={k} p={} failed MDS", parity.nparity());
            assert!(
                r.submodular_holds,
                "k={k} p={} failed submodularity",
                parity.nparity()
            );
            assert!(r.symmetric_normalized);
        }
    }

    #[test]
    fn broken_duplicate_parity_fails_mds_check() {
        // Replace Q row with a duplicate of P ([1, 1, 1, 1]); must NOT be MDS!
        let mut bad = build_raidz_generator(4, RaidzParity::Raidz2);
        bad[5] = vec![1u8; 4];
        let r = verify_generator_cut_rank(&bad, 4);
        assert!(!r.mds_holds, "duplicate parity row must fail MDS check");
        assert!(
            r.submodular_holds,
            "every linear matroid cut-rank remains submodular"
        );
        assert!(r.symmetric_normalized);
    }

    #[test]
    fn moss_zfs_raidz_reconstruction_matches_gf256_cut_rank() {
        assert_eq!(
            verify_moss_zfs_raidz_matches_cut_rank(RaidzParity::Raidz1, [0x41, 0x54, 0x47])
                .unwrap(),
            16
        );
        assert_eq!(
            verify_moss_zfs_raidz_matches_cut_rank(RaidzParity::Raidz2, [0xC9, 0xE7]).unwrap(),
            16
        );
        assert_eq!(
            verify_moss_zfs_raidz_matches_cut_rank(RaidzParity::Raidz2, [0x11, 0x22, 0x33, 0x44])
                .unwrap(),
            64
        );
    }
}
