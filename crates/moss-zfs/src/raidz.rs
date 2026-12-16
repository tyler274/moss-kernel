//! Pure-Rust `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` OpenZFS RAIDZ1 / RAIDZ2
//! sector mapping (`vdev_raidz_map_alloc`), `GF(2^8)` parity generation, and single/double
//! erasure reconstruction.
//!
//! Matches OpenZFS `module/zfs/vdev_raidz.c` and `module/zfs/vdev_raidz_math_scalar.c`:
//! - Primitive polynomial `0x11d` (`x^8 + x^4 + x^3 + x^2 + 1`) over `GF(2^8)`.
//! - `P` parity: bitwise XOR of all data columns (`D_0 ^ D_1 ^ ... ^ D_{k-1}`).
//! - `Q` parity: `sum_{i=0}^{k-1} 2^i * D_i` in `GF(2^8)` via Horner's rule.
//! - Supports full and partial stripe rows as well as arbitrary 1-disk (RAIDZ1/2)
//!   and 2-disk (RAIDZ2) failure patterns including `(Data, Data)`, `(Data, P)`,
//!   `(Data, Q)`, and `(P, Q)`.

use alloc::vec::Vec;

use crate::error::ZfsError;

/// Maximum data columns supported by `GF(2^8)` (`2` has multiplicative order `255`).
pub const MAX_RAIDZ_DATA_COLS: usize = 254;

/// RAIDZ redundancy level.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RaidzParity {
    /// Single-parity RAIDZ1 (tolerates 1 failed column).
    Raidz1 = 1,
    /// Double-parity RAIDZ2 (tolerates 2 failed columns).
    Raidz2 = 2,
}

impl RaidzParity {
    /// Number of parity columns (`1` or `2`).
    #[must_use]
    pub const fn nparity(self) -> usize {
        self as usize
    }

    /// Construct from raw parity count (`1` or `2`).
    pub const fn from_nparity(nparity: usize) -> Result<Self, ZfsError> {
        match nparity {
            1 => Ok(Self::Raidz1),
            2 => Ok(Self::Raidz2),
            _ => Err(ZfsError::InvalidRaidz("unsupported RAIDZ parity count")),
        }
    }
}

/// A single mapped column I/O descriptor inside a RAIDZ stripe (`raidz_col_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RaidzCol {
    /// Leaf child vdev index (`0..dcols`).
    pub devidx: usize,
    /// Byte offset on child vdev `devidx`.
    pub offset: u64,
    /// Byte length of this column's I/O (a multiple of `1 << ashift`).
    pub size: u64,
}

/// Zero-allocation RAIDZ stripe mapping geometry (`raidz_map_t` header).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RaidzGeometry {
    pub parity: RaidzParity,
    pub dcols: usize,
    pub ashift: u32,
    pub firstdatacol: usize,
    pub scols: usize,
    pub asize: u64,
    pub skipstart: usize,
    pub nskip: usize,
    /// OpenZFS RAIDZ1 odd-1 MiB parity/D0 swap (`rm_firstdatacol == 1 && (offset & (1 << 20)) != 0`).
    pub swap_p_d0: bool,
    first_col: usize,
    row_offset: u64,
    full_rows: u64,
    bc: usize,
}

/// Full mapped RAIDZ stripe descriptor (`raidz_map_t`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RaidzMap {
    /// Active columns: `cols[0..nparity]` are parity (`P`[, `Q`]), `cols[firstdatacol..]` are data.
    pub cols: Vec<RaidzCol>,
    pub firstdatacol: usize,
    pub nparity: usize,
    pub dcols: usize,
    pub ashift: u32,
    /// Total allocated space on the RAIDZ vdev in bytes (including parity and skip sectors).
    pub asize: u64,
    /// Column index where skip padding begins.
    pub skipstart: usize,
    /// Number of skip sectors added for `(nparity + 1)`-sector allocation alignment.
    pub nskip: usize,
}

/// Compute zero-allocation RAIDZ stripe mapping geometry matching OpenZFS `vdev_raidz_map_alloc`.
pub const fn raidz_map_geometry(
    offset: u64,
    size: u64,
    ashift: u32,
    dcols: usize,
    parity: RaidzParity,
) -> Result<RaidzGeometry, ZfsError> {
    if ashift < 9 || ashift > 16 {
        return Err(ZfsError::InvalidAshift(ashift as u64));
    }
    let nparity = parity.nparity();
    if dcols <= nparity || dcols > MAX_RAIDZ_DATA_COLS + nparity {
        return Err(ZfsError::InvalidRaidz("invalid RAIDZ column count"));
    }
    let sector_size = 1u64 << ashift;
    let sector_mask = sector_size - 1;
    if size == 0 || (offset & sector_mask) != 0 || (size & sector_mask) != 0 {
        return Err(ZfsError::InvalidRaidz(
            "RAIDZ offset/size must be non-zero and sector-aligned",
        ));
    }

    let b = offset >> ashift;
    let s = size >> ashift;
    let ndata = (dcols - nparity) as u64;

    let f = (b % (dcols as u64)) as usize;
    let row_idx = b / (dcols as u64);
    let o = match row_idx.checked_shl(ashift) {
        Some(v) => v,
        None => return Err(ZfsError::InvalidRaidz("RAIDZ row offset overflow")),
    };

    let q = s / ndata;
    let r = (s % ndata) as usize;
    let bc = if r == 0 { 0 } else { r + nparity };
    let total_rows = q + if r != 0 { 1 } else { 0 };
    let parity_sectors = match (nparity as u64).checked_mul(total_rows) {
        Some(v) => v,
        None => return Err(ZfsError::InvalidRaidz("RAIDZ parity sector overflow")),
    };
    let tot = match s.checked_add(parity_sectors) {
        Some(v) => v,
        None => return Err(ZfsError::InvalidRaidz("RAIDZ total sector overflow")),
    };

    let scols = if q == 0 { bc } else { dcols };
    let unit = (nparity as u64) + 1;
    let asize_sectors = match tot.checked_add(unit - 1) {
        Some(v) => (v / unit) * unit,
        None => return Err(ZfsError::InvalidRaidz("RAIDZ asize overflow")),
    };
    let asize = match asize_sectors.checked_shl(ashift) {
        Some(v) => v,
        None => return Err(ZfsError::InvalidRaidz("RAIDZ asize byte overflow")),
    };
    let nskip = (asize_sectors - tot) as usize;
    let swap_p_d0 = matches!(parity, RaidzParity::Raidz1) && (offset & (1u64 << 20)) != 0;

    Ok(RaidzGeometry {
        parity,
        dcols,
        ashift,
        firstdatacol: nparity,
        scols,
        asize,
        skipstart: bc,
        nskip,
        swap_p_d0,
        first_col: f,
        row_offset: o,
        full_rows: q,
        bc,
    })
}

impl RaidzGeometry {
    /// Return the mapped [`RaidzCol`] for logical stripe column index `c` (`0..self.scols`).
    pub const fn col_at(&self, c: usize) -> Result<RaidzCol, ZfsError> {
        if c >= self.scols {
            return Err(ZfsError::InvalidRaidz("RAIDZ column index out of bounds"));
        }
        let phys_c = if self.swap_p_d0 && c < 2 && self.scols >= 2 {
            c ^ 1
        } else {
            c
        };
        let devidx = (self.first_col + phys_c) % self.dcols;
        let sector_size = 1u64 << self.ashift;
        let offset = if phys_c < self.dcols - self.first_col {
            self.row_offset
        } else {
            match self.row_offset.checked_add(sector_size) {
                Some(v) => v,
                None => return Err(ZfsError::InvalidRaidz("RAIDZ column offset overflow")),
            }
        };
        let sectors = if c < self.bc {
            self.full_rows + 1
        } else {
            self.full_rows
        };
        let size = match sectors.checked_shl(self.ashift) {
            Some(v) => v,
            None => return Err(ZfsError::InvalidRaidz("RAIDZ column size overflow")),
        };
        Ok(RaidzCol {
            devidx,
            offset,
            size,
        })
    }
}

/// Map a logical `(offset, size)` RAIDZ vdev extent to physical child column descriptors
/// (`vdev_raidz_map_alloc`).
pub fn vdev_raidz_map_alloc(
    offset: u64,
    size: u64,
    ashift: u32,
    dcols: usize,
    parity: RaidzParity,
) -> Result<RaidzMap, ZfsError> {
    let geom = raidz_map_geometry(offset, size, ashift, dcols, parity)?;
    let mut cols = Vec::with_capacity(geom.scols);
    for c in 0..geom.scols {
        cols.push(geom.col_at(c)?);
    }
    Ok(RaidzMap {
        cols,
        firstdatacol: geom.firstdatacol,
        nparity: geom.parity.nparity(),
        dcols: geom.dcols,
        ashift: geom.ashift,
        asize: geom.asize,
        skipstart: geom.skipstart,
        nskip: geom.nskip,
    })
}

/// Multiply by `2` (`x`) in `GF(2^8)` modulo `0x11d` (`x^8 + x^4 + x^3 + x^2 + 1`).
#[must_use]
#[inline]
pub const fn gf256_mul2(x: u8) -> u8 {
    let mask = 0u8.wrapping_sub(x >> 7);
    (x << 1) ^ (0x1d & mask)
}

/// Multiply two elements in `GF(2^8)` modulo `0x11d` in constant time.
#[must_use]
pub const fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc = 0u8;
    let mut bit = 0;
    while bit < 8 {
        let mask = 0u8.wrapping_sub(b & 1);
        acc ^= a & mask;
        a = gf256_mul2(a);
        b >>= 1;
        bit += 1;
    }
    acc
}

/// Compile-time `2^i` lookup table over `GF(2^8)` (`0 <= i < 255`), eliminating runtime
/// and CBMC loop unwinding in `gf256_pow2`.
const GF256_EXP_LUT: [u8; 255] = {
    let mut table = [0u8; 255];
    let mut val = 1u8;
    let mut i = 0usize;
    while i < 255 {
        table[i] = val;
        val = gf256_mul2(val);
        i += 1;
    }
    table
};

/// Compute `2^exp` in `GF(2^8)` modulo `0x11d` in `O(1)` via [`GF256_EXP_LUT`].
#[must_use]
pub const fn gf256_pow2(exp: usize) -> u8 {
    GF256_EXP_LUT[exp % 255]
}

/// Compute the multiplicative inverse of `a` in `GF(2^8)` modulo `0x11d` via `a^254`
/// (constant-time, branchless; returns `0` when `a == 0`).
#[must_use]
pub const fn gf256_inv(a: u8) -> u8 {
    // 254 = 0b1111_1110 = 2 + 4 + 8 + 16 + 32 + 64 + 128
    let a2 = gf256_mul(a, a);
    let a4 = gf256_mul(a2, a2);
    let a8 = gf256_mul(a4, a4);
    let a16 = gf256_mul(a8, a8);
    let a32 = gf256_mul(a16, a16);
    let a64 = gf256_mul(a32, a32);
    let a128 = gf256_mul(a64, a64);
    let t0 = gf256_mul(a2, a4);
    let t1 = gf256_mul(a8, a16);
    let t2 = gf256_mul(a32, a64);
    let t3 = gf256_mul(t0, t1);
    let t4 = gf256_mul(t2, a128);
    gf256_mul(t3, t4)
}

/// Exhaustive algebraic failure pattern for RAIDZ1/2 stripe reconstruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RaidzFailurePattern {
    /// Zero failed columns.
    Healthy,
    /// Only parity column `P` (`col 0`) failed.
    SingleParityP,
    /// Only parity column `Q` (`col 1`, RAIDZ2) failed.
    SingleParityQ,
    /// Single data column `data_idx` (`0..ndata`) failed.
    SingleData { data_idx: usize },
    /// Both `P` and `Q` parity columns failed (RAIDZ2).
    BothParityPQ,
    /// Data column `data_idx` and parity `Q` failed (RAIDZ2).
    DataAndQ { data_idx: usize },
    /// Data column `data_idx` and parity `P` failed (RAIDZ2).
    DataAndP { data_idx: usize },
    /// Two distinct data columns `x < y` failed (RAIDZ2).
    TwoData { x: usize, y: usize },
}

impl RaidzFailurePattern {
    /// Classify `failed_cols` (`0..=nparity` column indices in `0..nparity + ndata`)
    /// into a canonical [`RaidzFailurePattern`], rejecting invalid, duplicate, or
    /// unrecoverable failure counts.
    pub fn from_failed_cols(
        parity: RaidzParity,
        ndata: usize,
        failed_cols: &[usize],
    ) -> Result<Self, ZfsError> {
        let nparity = parity.nparity();
        let total = nparity + ndata;
        if ndata == 0 || ndata > MAX_RAIDZ_DATA_COLS {
            return Err(ZfsError::InvalidRaidz("invalid RAIDZ data column count"));
        }
        if failed_cols.len() > nparity {
            return Err(ZfsError::RaidzReconstructionFailed);
        }
        for &c in failed_cols {
            if c >= total {
                return Err(ZfsError::InvalidRaidz("failed column index out of bounds"));
            }
        }
        match failed_cols {
            [] => Ok(Self::Healthy),
            [c] => Ok(Self::classify_single(parity, *c)),
            [a, b] => {
                if a == b {
                    return Err(ZfsError::InvalidRaidz("duplicate failed column index"));
                }
                let (lo, hi) = if *a < *b { (*a, *b) } else { (*b, *a) };
                Ok(Self::classify_pair(lo, hi))
            }
            _ => Err(ZfsError::RaidzReconstructionFailed),
        }
    }

    const fn classify_single(parity: RaidzParity, col: usize) -> Self {
        match (parity, col) {
            (_, 0) => Self::SingleParityP,
            (RaidzParity::Raidz2, 1) => Self::SingleParityQ,
            (RaidzParity::Raidz1, c) => Self::SingleData { data_idx: c - 1 },
            (RaidzParity::Raidz2, c) => Self::SingleData { data_idx: c - 2 },
        }
    }

    const fn classify_pair(lo: usize, hi: usize) -> Self {
        match (lo, hi) {
            (0, 1) => Self::BothParityPQ,
            (0, c) => Self::DataAndP { data_idx: c - 2 },
            (1, c) => Self::DataAndQ { data_idx: c - 2 },
            (c0, c1) => Self::TwoData {
                x: c0 - 2,
                y: c1 - 2,
            },
        }
    }
}

/// Generate RAIDZ1 (`P`) or RAIDZ2 (`P` and `Q`) parity slices from `data_cols`.
///
/// Shorter trailing `data_cols` (from partial stripe rows) are implicitly zero-padded
/// up to `p_out.len()`, matching OpenZFS `vdev_raidz_generate_parity_pq`.
pub fn raidz_generate_parity(
    parity: RaidzParity,
    data_cols: &[&[u8]],
    p_out: &mut [u8],
    q_out: Option<&mut [u8]>,
) -> Result<(), ZfsError> {
    if data_cols.is_empty() || data_cols.len() > MAX_RAIDZ_DATA_COLS {
        return Err(ZfsError::InvalidRaidz("invalid RAIDZ data column count"));
    }
    let stripe_len = p_out.len();
    for col in data_cols {
        if col.len() > stripe_len {
            return Err(ZfsError::InvalidBufferLength {
                expected: stripe_len,
                actual: col.len(),
            });
        }
    }
    match parity {
        RaidzParity::Raidz1 => {
            p_out.fill(0);
            for col in data_cols {
                for (dst, &src) in p_out.iter_mut().zip(col.iter()) {
                    *dst ^= src;
                }
            }
            if let Some(q) = q_out {
                q.fill(0);
            }
            Ok(())
        }
        RaidzParity::Raidz2 => {
            let q = q_out.ok_or(ZfsError::InvalidRaidz("RAIDZ2 requires Q parity buffer"))?;
            if q.len() != stripe_len {
                return Err(ZfsError::InvalidBufferLength {
                    expected: stripe_len,
                    actual: q.len(),
                });
            }
            for (b_idx, (p_byte, q_byte)) in p_out.iter_mut().zip(q.iter_mut()).enumerate() {
                let mut p = 0u8;
                let mut q_acc = 0u8;
                // Horner's rule from last data column down to 0: Q = sum_{i=0}^{k-1} 2^i * D_i
                for col in data_cols.iter().rev() {
                    let d = col.get(b_idx).copied().unwrap_or(0);
                    p ^= d;
                    q_acc = gf256_mul2(q_acc) ^ d;
                }
                *p_byte = p;
                *q_byte = q_acc;
            }
            Ok(())
        }
    }
}

/// Zero-allocation byte-level RAIDZ1/2 parity generator for bounded `const K` columns
/// (`ZFS-FV` Kani bijection proofs).
#[must_use]
pub const fn raidz_generate_byte_parity<const K: usize>(data: [u8; K]) -> (u8, u8) {
    let mut p = 0u8;
    let mut q = 0u8;
    let mut i = K;
    while i > 0 {
        i -= 1;
        let d = data[i];
        p ^= d;
        q = gf256_mul2(q) ^ d;
    }
    (p, q)
}

/// Zero-allocation byte-level RAIDZ1/2 erasure reconstructor for bounded `const K` data
/// columns (`ZFS-FV` Kani bijection proofs).
pub const fn raidz_reconstruct_byte_stripe<const K: usize>(
    parity: RaidzParity,
    p: &mut u8,
    q: &mut u8,
    data: &mut [u8; K],
    pattern: RaidzFailurePattern,
) -> Result<(), ZfsError> {
    if K == 0 || K > MAX_RAIDZ_DATA_COLS {
        return Err(ZfsError::InvalidRaidz("invalid RAIDZ data column count"));
    }
    match (parity, pattern) {
        (_, RaidzFailurePattern::Healthy) => Ok(()),
        (_, RaidzFailurePattern::SingleParityP) => {
            let (np, _) = raidz_generate_byte_parity(*data);
            *p = np;
            Ok(())
        }
        (RaidzParity::Raidz2, RaidzFailurePattern::SingleParityQ) => {
            let (_, nq) = raidz_generate_byte_parity(*data);
            *q = nq;
            Ok(())
        }
        (RaidzParity::Raidz2, RaidzFailurePattern::BothParityPQ) => {
            let (np, nq) = raidz_generate_byte_parity(*data);
            *p = np;
            *q = nq;
            Ok(())
        }
        (_, RaidzFailurePattern::SingleData { data_idx })
        | (RaidzParity::Raidz2, RaidzFailurePattern::DataAndQ { data_idx }) => {
            if data_idx >= K {
                return Err(ZfsError::InvalidRaidz("data column index out of bounds"));
            }
            let mut acc = *p;
            let mut i = 0usize;
            while i < K {
                if i != data_idx {
                    acc ^= data[i];
                }
                i += 1;
            }
            data[data_idx] = acc;
            if matches!(pattern, RaidzFailurePattern::DataAndQ { .. }) {
                let (_, nq) = raidz_generate_byte_parity(*data);
                *q = nq;
            }
            Ok(())
        }
        (RaidzParity::Raidz2, RaidzFailurePattern::DataAndP { data_idx }) => {
            if data_idx >= K {
                return Err(ZfsError::InvalidRaidz("data column index out of bounds"));
            }
            let mut q_partial = 0u8;
            let mut i = K;
            while i > 0 {
                i -= 1;
                let d = if i == data_idx { 0 } else { data[i] };
                q_partial = gf256_mul2(q_partial) ^ d;
            }
            let rhs = *q ^ q_partial;
            let inv_pow = gf256_inv(gf256_pow2(data_idx));
            data[data_idx] = gf256_mul(inv_pow, rhs);
            let (np, _) = raidz_generate_byte_parity(*data);
            *p = np;
            Ok(())
        }
        (RaidzParity::Raidz2, RaidzFailurePattern::TwoData { x, y }) => {
            if x >= K || y >= K || x >= y {
                return Err(ZfsError::InvalidRaidz("invalid failed data column pair"));
            }
            let mut p_syn = *p;
            let mut q_partial = 0u8;
            let mut i = K;
            while i > 0 {
                i -= 1;
                let d = if i == x || i == y { 0 } else { data[i] };
                p_syn ^= d;
                q_partial = gf256_mul2(q_partial) ^ d;
            }
            let q_syn = *q ^ q_partial;
            let pow_x = gf256_pow2(x);
            let pow_y = gf256_pow2(y);
            let coeff_inv = gf256_inv(pow_x ^ pow_y);
            let d_y = gf256_mul(coeff_inv, q_syn ^ gf256_mul(pow_x, p_syn));
            let d_x = p_syn ^ d_y;
            data[x] = d_x;
            data[y] = d_y;
            Ok(())
        }
        (RaidzParity::Raidz1, _) => Err(ZfsError::RaidzReconstructionFailed),
    }
}

/// Reconstruct failed parity and/or data columns in place inside `stripes`.
///
/// `stripes[0..nparity]` hold the parity slices (`[P]` for RAIDZ1, `[P, Q]` for RAIDZ2),
/// and `stripes[nparity..]` hold the data column slices `D_0..D_{k-1}`.
/// Failed columns are identified by their indices in `0..stripes.len()`.
pub fn raidz_reconstruct_slices(
    parity: RaidzParity,
    stripes: &mut [&mut [u8]],
    failed_cols: &[usize],
) -> Result<(), ZfsError> {
    let nparity = parity.nparity();
    if stripes.len() <= nparity {
        return Err(ZfsError::InvalidRaidz("no data columns in RAIDZ stripe"));
    }
    let ndata = stripes.len() - nparity;
    let pattern = RaidzFailurePattern::from_failed_cols(parity, ndata, failed_cols)?;

    let stripe_len = stripes[0].len();
    if nparity == 2 && stripes[1].len() != stripe_len {
        return Err(ZfsError::InvalidBufferLength {
            expected: stripe_len,
            actual: stripes[1].len(),
        });
    }
    for col in stripes.iter().skip(nparity) {
        if col.len() > stripe_len {
            return Err(ZfsError::InvalidBufferLength {
                expected: stripe_len,
                actual: col.len(),
            });
        }
    }

    match pattern {
        RaidzFailurePattern::Healthy => Ok(()),
        RaidzFailurePattern::SingleParityP => recompute_p_only(stripes, nparity),
        RaidzFailurePattern::SingleParityQ => recompute_q_only(stripes),
        RaidzFailurePattern::BothParityPQ => {
            let (par, data) = stripes.split_at_mut(2);
            let (p_slice, q_slice) = par.split_at_mut(1);
            let data_refs: Vec<&[u8]> = data.iter().map(|s| &**s).collect();
            raidz_generate_parity(
                RaidzParity::Raidz2,
                &data_refs,
                p_slice[0],
                Some(q_slice[0]),
            )
        }
        RaidzFailurePattern::SingleData { data_idx } => {
            recover_data_from_p(stripes, nparity, data_idx)
        }
        RaidzFailurePattern::DataAndQ { data_idx } => {
            recover_data_from_p(stripes, nparity, data_idx)?;
            recompute_q_only(stripes)
        }
        RaidzFailurePattern::DataAndP { data_idx } => {
            let pow_inv = gf256_inv(gf256_pow2(data_idx));
            let target_col = nparity + data_idx;
            let target_len = stripes[target_col].len();
            for b_idx in 0..target_len {
                let mut q_partial = 0u8;
                for (idx, col) in stripes[nparity..].iter().enumerate().rev() {
                    let d = if idx == data_idx {
                        0
                    } else {
                        col.get(b_idx).copied().unwrap_or(0)
                    };
                    q_partial = gf256_mul2(q_partial) ^ d;
                }
                let rhs = stripes[1][b_idx] ^ q_partial;
                stripes[target_col][b_idx] = gf256_mul(pow_inv, rhs);
            }
            recompute_p_only(stripes, nparity)
        }
        RaidzFailurePattern::TwoData { x, y } => {
            let pow_x = gf256_pow2(x);
            let pow_y = gf256_pow2(y);
            let coeff_inv = gf256_inv(pow_x ^ pow_y);
            let col_x = nparity + x;
            let col_y = nparity + y;
            let len_x = stripes[col_x].len();
            let len_y = stripes[col_y].len();
            let max_xy = len_x.max(len_y);

            for b_idx in 0..max_xy {
                let mut p_syn = stripes[0][b_idx];
                let mut q_partial = 0u8;
                for (idx, col) in stripes[nparity..].iter().enumerate().rev() {
                    let d = if idx == x || idx == y {
                        0
                    } else {
                        col.get(b_idx).copied().unwrap_or(0)
                    };
                    p_syn ^= d;
                    q_partial = gf256_mul2(q_partial) ^ d;
                }
                if b_idx >= len_y {
                    // D_y is implicitly zero beyond its partial-row length.
                    stripes[col_x][b_idx] = p_syn;
                } else if b_idx >= len_x {
                    // D_x is implicitly zero beyond its partial-row length.
                    stripes[col_y][b_idx] = p_syn;
                } else {
                    let q_syn = stripes[1][b_idx] ^ q_partial;
                    let d_y = gf256_mul(coeff_inv, q_syn ^ gf256_mul(pow_x, p_syn));
                    let d_x = p_syn ^ d_y;
                    stripes[col_x][b_idx] = d_x;
                    stripes[col_y][b_idx] = d_y;
                }
            }
            Ok(())
        }
    }
}

fn recompute_p_only(stripes: &mut [&mut [u8]], nparity: usize) -> Result<(), ZfsError> {
    let (par, data) = stripes.split_at_mut(nparity);
    let data_refs: Vec<&[u8]> = data.iter().map(|s| &**s).collect();
    raidz_generate_parity(RaidzParity::Raidz1, &data_refs, par[0], None)
}

fn recompute_q_only(stripes: &mut [&mut [u8]]) -> Result<(), ZfsError> {
    let stripe_len = stripes[1].len();
    for b_idx in 0..stripe_len {
        let mut q_acc = 0u8;
        for col in stripes[2..].iter().rev() {
            let d = col.get(b_idx).copied().unwrap_or(0);
            q_acc = gf256_mul2(q_acc) ^ d;
        }
        stripes[1][b_idx] = q_acc;
    }
    Ok(())
}

fn recover_data_from_p(
    stripes: &mut [&mut [u8]],
    nparity: usize,
    data_idx: usize,
) -> Result<(), ZfsError> {
    let target_col = nparity + data_idx;
    let target_len = stripes[target_col].len();
    for b_idx in 0..target_len {
        let mut val = stripes[0][b_idx];
        for (idx, col) in stripes[nparity..].iter().enumerate() {
            if idx != data_idx {
                val ^= col.get(b_idx).copied().unwrap_or(0);
            }
        }
        stripes[target_col][b_idx] = val;
    }
    Ok(())
}
