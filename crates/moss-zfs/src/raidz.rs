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

use alloc::collections::BTreeSet;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::blkptr::{BLKPTR_SIZE, Blkptr, Dva};
use crate::dmu::{DnodePhys, ObjsetPhys, read_mos_directory_info};
use crate::error::ZfsError;
use crate::label::{
    VDEV_LABEL_END_SIZE, VDEV_LABEL_SIZE, VDEV_LABEL_START_SIZE, VDEV_LABELS, VDEV_PHYS_OFFSET,
    VDEV_PHYS_SIZE, VDEV_UBERBLOCK_RING_OFFSET, VdevProbe, aligned_vdev_size, format_vdev_phys,
    probe_vdev_with_max_txg, read_vdev_label, vdev_label_offset,
};
use crate::nvlist::{NvValue, VdevTreeConfig};
use crate::uberblock::{
    ElectedUberblock, Uberblock, compare_uberblocks, uberblock_size_for_ashift,
};
use crate::zio::{ZioReadContext, verify_bp_checksum};
use crate::{
    BlockDevice, BlockDeviceMut, DatasetKey, DvaScrubOutcome, SliceDevice, SliceDeviceMut, ZfsPool,
};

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

type VerifyFn<'a> = &'a mut dyn FnMut(&[u8]) -> bool;

/// Multi-disk OpenZFS RAIDZ1 / RAIDZ2 virtual block device implementing [`BlockDevice`]
/// and [`BlockDeviceMut`] with checksum-guided parity reconstruction and degraded read/scrub
/// tolerance across up to `nparity` missing or silently corrupted leaf disks.
pub struct RaidzVdev<D: BlockDevice> {
    disks: Vec<Option<D>>,
    faulted_mask: u32,
    leaf_size: u64,
    leaf_probe: VdevProbe,
    parity: RaidzParity,
    ashift: u32,
    dcols: usize,
    pool_guid: u64,
    vdev_guid: u64,
    child_guids: Vec<u64>,
    telemetry: crate::metrics::ZfsTelemetryCounters,
    latency_hist: crate::metrics::ZioLatencyHistogram,
}

/// Summary returned by [`RaidzVdev::verify_all_leaves_parity`] (`#![no_std]`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RaidzVerifyReport {
    /// Number of child disk slots that are present and not explicitly faulted.
    pub online_leaves: usize,
    /// Total configured RAIDZ column width (`dcols`).
    pub total_leaves: usize,
    /// Minimum count of valid `L0..L3` labels observed across online leaf disks.
    pub min_valid_labels: usize,
    /// Number of non-hole, non-embedded block pointers verified across reachable objsets.
    pub blocks_verified: u64,
    /// Number of RAIDZ DVA stripes whose data and parity (`P`/`Q`) columns were checked.
    pub stripes_verified: u64,
    /// Number of RAIDZ parity (`P`/`Q`) mismatches detected across leaf disks.
    pub parity_mismatches: u64,
    /// Number of block checksum or erasure reconstruction failures detected.
    pub checksum_errors: u64,
}

impl RaidzVerifyReport {
    /// Returns `true` when all leaves have valid labels, zero parity mismatches, and zero checksum errors.
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.online_leaves == self.total_leaves
            && self.min_valid_labels == VDEV_LABELS
            && self.parity_mismatches == 0
            && self.checksum_errors == 0
    }
}

/// Open a read-only multi-disk RAIDZ1/RAIDZ2 vdev directly from borrowed byte slices (`#![no_std]`).
pub fn open_raidz_slices<'a>(
    slices: &[Option<&'a [u8]>],
) -> Result<RaidzVdev<SliceDevice<'a>>, ZfsError> {
    RaidzVdev::from_borrowed_slices(slices)
}

impl<'a> RaidzVdev<SliceDevice<'a>> {
    /// Open a read-only RAIDZ1/RAIDZ2 vdev from borrowed leaf disk slices (`#![no_std]`),
    /// suitable for bare-metal kernel boot or ramdisk mounts without `std`.
    pub fn from_borrowed_slices(slices: &[Option<&'a [u8]>]) -> Result<Self, ZfsError> {
        Self::from_borrowed_slices_at_txg(slices, None)
    }

    /// Open a read-only RAIDZ1/RAIDZ2 vdev from borrowed leaf disk slices capped at `max_txg`.
    pub fn from_borrowed_slices_at_txg(
        slices: &[Option<&'a [u8]>],
        max_txg: Option<u64>,
    ) -> Result<Self, ZfsError> {
        let disks: Vec<Option<SliceDevice<'a>>> =
            slices.iter().map(|s| s.map(SliceDevice::new)).collect();
        Self::open_at_txg(disks, max_txg)
    }
}

impl<'a> RaidzVdev<SliceDeviceMut<'a>> {
    /// Open a read-write RAIDZ1/RAIDZ2 vdev from borrowed mutable leaf slices (`#![no_std]`).
    pub fn from_borrowed_mut_slices(slices: Vec<Option<&'a mut [u8]>>) -> Result<Self, ZfsError> {
        let disks: Vec<Option<SliceDeviceMut<'a>>> = slices
            .into_iter()
            .map(|s| s.map(SliceDeviceMut::new))
            .collect();
        Self::open(disks)
    }
}

struct StripeReadCols {
    map: RaidzMap,
    col_bufs: Vec<Vec<u8>>,
    io_failed_cols: Vec<usize>,
}

impl<D: BlockDevice> RaidzVdev<D> {
    /// Open a RAIDZ1/RAIDZ2 vdev from leaf child disks (where `None` denotes an absent/offline
    /// disk) matching `vdev_tree.children` GUIDs from healthy leaf vdev labels.
    pub fn open(disks: Vec<Option<D>>) -> Result<Self, ZfsError> {
        Self::open_at_txg(disks, None)
    }

    /// Open a RAIDZ1/RAIDZ2 vdev capped at `max_txg` (historical TXG rewind).
    pub fn open_at_txg(disks: Vec<Option<D>>, max_txg: Option<u64>) -> Result<Self, ZfsError> {
        if disks.is_empty() || disks.len() > 32 {
            return Err(ZfsError::InvalidRaidz(
                "RAIDZ vdev requires 1..=32 leaf child slots",
            ));
        }

        let mut probes: Vec<Option<Result<VdevProbe, ZfsError>>> = Vec::with_capacity(disks.len());
        let mut best_idx: Option<usize> = None;
        let mut first_err: Option<ZfsError> = None;

        for (idx, disk_opt) in disks.iter().enumerate() {
            match disk_opt {
                Some(disk) => match probe_vdev_with_max_txg(disk, max_txg) {
                    Ok(probe) => {
                        let take = match best_idx {
                            None => true,
                            Some(prev_idx) => {
                                let prev = probes[prev_idx]
                                    .as_ref()
                                    .and_then(|r| r.as_ref().ok())
                                    .expect("best_idx points to valid probe");
                                match compare_uberblocks(
                                    &prev.active_uberblock.uberblock,
                                    &probe.active_uberblock.uberblock,
                                ) {
                                    Ordering::Less => true,
                                    Ordering::Equal => {
                                        probe.valid_label_count() > prev.valid_label_count()
                                    }
                                    Ordering::Greater => false,
                                }
                            }
                        };
                        if take {
                            best_idx = Some(idx);
                        }
                        probes.push(Some(Ok(probe)));
                    }
                    Err(e) => {
                        if first_err.is_none() {
                            first_err = Some(e.clone());
                        }
                        probes.push(Some(Err(e)));
                    }
                },
                None => probes.push(None),
            }
        }

        let best_probe = best_idx
            .and_then(|i| probes[i].as_ref().and_then(|r| r.as_ref().ok()))
            .cloned()
            .ok_or(first_err.unwrap_or(ZfsError::NoValidLabel))?;

        let best_cfg = &best_probe.best_label().config;
        let pool_guid = best_cfg.pool_guid;
        let raidz_node = extract_raidz_tree(&best_cfg.vdev_tree)?;
        let nparity = raidz_node.nparity.unwrap_or(1) as usize;
        let parity = RaidzParity::from_nparity(nparity)?;
        let dcols = raidz_node.children.len();
        if dcols == 0 || dcols > 32 || dcols != disks.len() {
            return Err(ZfsError::InvalidRaidz(
                "RAIDZ child count does not match provided disks",
            ));
        }
        let ashift_u64 = raidz_node
            .ashift
            .or_else(|| best_cfg.ashift())
            .unwrap_or(best_probe.ashift);
        if !(9..=16).contains(&ashift_u64) {
            return Err(ZfsError::InvalidAshift(ashift_u64));
        }
        let ashift = ashift_u64 as u32;
        let vdev_guid = raidz_node.guid;
        let child_guids: Vec<u64> = raidz_node.children.iter().map(|c| c.guid).collect();

        // Place each valid-label disk into its exact canonical child column by GUID,
        // reject foreign-pool or non-member labeled disks fail-closed, and assign only
        // genuinely unlabelled/corrupt `Some` disks into remaining unoccupied slots.
        let mut ordered_disks: Vec<Option<D>> = Vec::with_capacity(dcols);
        for _ in 0..dcols {
            ordered_disks.push(None);
        }
        let mut unmatched: Vec<D> = Vec::new();
        let mut leaf_size: Option<u64> = None;

        for (disk_opt, probe_opt) in disks.into_iter().zip(probes) {
            let Some(disk) = disk_opt else {
                continue;
            };
            leaf_size = Some(match leaf_size {
                Some(prev) => prev.min(disk.size()),
                None => disk.size(),
            });
            if let Some(Ok(probe)) = probe_opt {
                let cfg = &probe.best_label().config;
                if cfg.pool_guid != pool_guid {
                    return Err(ZfsError::InvalidRaidz(
                        "foreign pool_guid in RAIDZ disk set",
                    ));
                }
                let col_idx = child_guids.iter().position(|&g| g == cfg.guid).ok_or(
                    ZfsError::InvalidRaidz("disk GUID is not a member of this RAIDZ vdev"),
                )?;
                if ordered_disks[col_idx].is_some() {
                    return Err(ZfsError::InvalidRaidz("duplicate RAIDZ child vdev GUID"));
                }
                ordered_disks[col_idx] = Some(disk);
                continue;
            }
            // Probe failed (e.g. uberblock ring corrupt); inspect raw labels L0..L3 so a
            // labeled foreign disk cannot slip into `unmatched` silently.
            let mut matched_col: Option<usize> = None;
            for l_idx in 0..VDEV_LABELS {
                if let Ok(lbl) = read_vdev_label(&disk, l_idx) {
                    if lbl.config.pool_guid != pool_guid {
                        return Err(ZfsError::InvalidRaidz(
                            "foreign pool_guid in RAIDZ disk set",
                        ));
                    }
                    let col_idx = child_guids
                        .iter()
                        .position(|&g| g == lbl.config.guid)
                        .ok_or(ZfsError::InvalidRaidz(
                            "disk GUID is not a member of this RAIDZ vdev",
                        ))?;
                    matched_col = Some(col_idx);
                    break;
                }
            }
            if let Some(col_idx) = matched_col {
                if ordered_disks[col_idx].is_some() {
                    return Err(ZfsError::InvalidRaidz("duplicate RAIDZ child vdev GUID"));
                }
                ordered_disks[col_idx] = Some(disk);
            } else {
                unmatched.push(disk);
            }
        }

        for disk in unmatched {
            let empty_slot = ordered_disks
                .iter_mut()
                .find(|s| s.is_none())
                .ok_or(ZfsError::InvalidRaidz("extra disk beyond RAIDZ width"))?;
            *empty_slot = Some(disk);
        }

        let missing_count = ordered_disks.iter().filter(|d| d.is_none()).count();
        if missing_count > parity.nparity() {
            return Err(ZfsError::RaidzReconstructionFailed);
        }

        let leaf_size = leaf_size.ok_or(ZfsError::NoValidLabel)?;

        Ok(Self {
            disks: ordered_disks,
            faulted_mask: 0,
            leaf_size,
            leaf_probe: best_probe,
            parity,
            ashift,
            dcols,
            pool_guid,
            vdev_guid,
            child_guids,
            telemetry: crate::metrics::ZfsTelemetryCounters::new(),
            latency_hist: crate::metrics::ZioLatencyHistogram::new(),
        })
    }

    /// Observability counters tracking parity reconstructions, repairs, and checksum mismatches.
    #[must_use]
    pub const fn telemetry(&self) -> &crate::metrics::ZfsTelemetryCounters {
        &self.telemetry
    }

    /// Lock-free log2 latency histogram covering RAIDZ read/write operations (in bytes/sectors work units).
    #[must_use]
    pub const fn latency_hist(&self) -> &crate::metrics::ZioLatencyHistogram {
        &self.latency_hist
    }

    /// Reference to the elected leaf [`VdevProbe`] (labels + highest-TXG uberblock).
    #[must_use]
    pub const fn leaf_probe(&self) -> &VdevProbe {
        &self.leaf_probe
    }

    /// Configured RAIDZ redundancy level (`Raidz1` or `Raidz2`).
    #[must_use]
    pub const fn parity(&self) -> RaidzParity {
        self.parity
    }

    /// Number of leaf child columns (`dcols`).
    #[must_use]
    pub const fn dcols(&self) -> usize {
        self.dcols
    }

    /// Sector shift (`ashift`, `9..=16`).
    #[must_use]
    pub const fn ashift(&self) -> u32 {
        self.ashift
    }

    /// Pool GUID observed on the RAIDZ leaf labels.
    #[must_use]
    pub const fn pool_guid(&self) -> u64 {
        self.pool_guid
    }

    /// Top-level RAIDZ vdev GUID.
    #[must_use]
    pub const fn vdev_guid(&self) -> u64 {
        self.vdev_guid
    }

    /// Mark or clear explicit fault state for canonical column `col_idx` (`0..dcols`).
    pub fn set_col_faulted(&mut self, col_idx: usize, faulted: bool) -> Result<(), ZfsError> {
        if col_idx >= self.dcols {
            return Err(ZfsError::InvalidRaidz("RAIDZ column index out of bounds"));
        }
        let bit = 1u32 << col_idx;
        if faulted {
            self.faulted_mask |= bit;
        } else {
            self.faulted_mask &= !bit;
        }
        Ok(())
    }

    /// Bitmask of absent (`None`) or explicitly faulted columns.
    #[must_use]
    pub fn degraded_mask(&self) -> u32 {
        let mut mask = self.faulted_mask;
        for (idx, disk) in self.disks.iter().enumerate() {
            if disk.is_none() {
                mask |= 1u32 << idx;
            }
        }
        mask
    }

    #[cfg(miri)]
    pub(crate) fn from_parts_for_test(
        disks: Vec<Option<D>>,
        leaf_size: u64,
        leaf_probe: VdevProbe,
        parity: RaidzParity,
        ashift: u32,
    ) -> Self {
        let dcols = disks.len();
        Self {
            disks,
            faulted_mask: 0,
            leaf_size,
            leaf_probe,
            parity,
            ashift,
            dcols,
            pool_guid: 0x5555,
            vdev_guid: 0x9999,
            child_guids: (0..dcols).map(|i| 0x1000 + i as u64).collect(),
            telemetry: crate::metrics::ZfsTelemetryCounters::new(),
            latency_hist: crate::metrics::ZioLatencyHistogram::new(),
        }
    }

    /// Access underlying leaf disk at canonical column `col_idx` (if present).
    #[must_use]
    pub fn disk(&self, col_idx: usize) -> Option<&D> {
        self.disks.get(col_idx).and_then(|d| d.as_ref())
    }

    /// Mutably access underlying leaf disk at canonical column `col_idx` (if present).
    pub fn disk_mut(&mut self, col_idx: usize) -> Option<&mut D> {
        self.disks.get_mut(col_idx).and_then(|d| d.as_mut())
    }

    fn is_label_range(&self, offset: u64, len: usize) -> bool {
        let Some(end) = offset.checked_add(len as u64) else {
            return false;
        };
        end <= VDEV_LABEL_START_SIZE
            || (self.leaf_size >= VDEV_LABEL_END_SIZE
                && offset >= self.leaf_size - VDEV_LABEL_END_SIZE
                && end <= self.leaf_size)
    }

    fn read_stripe_cols(&self, dva_offset: u64, psize: usize) -> Result<StripeReadCols, ZfsError> {
        let sector_size = 1usize << self.ashift;
        let aligned_size = psize
            .div_ceil(sector_size)
            .checked_mul(sector_size)
            .ok_or(ZfsError::InvalidRaidz("RAIDZ stripe size overflow"))?;
        let map = vdev_raidz_map_alloc(
            dva_offset,
            aligned_size as u64,
            self.ashift,
            self.dcols,
            self.parity,
        )?;

        let mut col_bufs: Vec<Vec<u8>> = Vec::with_capacity(map.cols.len());
        let mut io_failed_cols: Vec<usize> = Vec::new();
        for (c_idx, col) in map.cols.iter().enumerate() {
            let mut buf = vec![0u8; col.size as usize];
            let failed = match &self.disks[col.devidx] {
                Some(disk) if (self.faulted_mask & (1u32 << col.devidx)) == 0 => {
                    match VDEV_LABEL_START_SIZE.checked_add(col.offset) {
                        Some(phys) => disk.read_at(phys, &mut buf).is_err(),
                        None => true,
                    }
                }
                _ => true,
            };
            if failed {
                io_failed_cols.push(c_idx);
            }
            col_bufs.push(buf);
        }
        Ok(StripeReadCols {
            map,
            col_bufs,
            io_failed_cols,
        })
    }

    fn verify_dva_stripe_parity(
        &self,
        dva: &Dva,
        psize: usize,
        verify: &mut dyn FnMut(&[u8]) -> bool,
        report: &mut RaidzVerifyReport,
    ) -> Result<Option<Vec<u8>>, ZfsError> {
        report.stripes_verified += 1;
        if psize == 0 {
            return Ok(Some(Vec::new()));
        }
        let StripeReadCols {
            map,
            col_bufs,
            io_failed_cols,
        } = self.read_stripe_cols(dva.offset(), psize)?;
        let nparity = self.parity.nparity();
        if io_failed_cols.len() > nparity {
            report.checksum_errors += 1;
            return Ok(None);
        }
        if io_failed_cols.is_empty() {
            let raw = assemble_raidz_data(&col_bufs, map.firstdatacol, psize);
            if verify(&raw) {
                let data_refs: Vec<&[u8]> = col_bufs[map.firstdatacol..]
                    .iter()
                    .map(Vec::as_slice)
                    .collect();
                let stripe_len = map.cols[0].size as usize;
                let mut exp_p = vec![0u8; stripe_len];
                let mut exp_q = if nparity == 2 {
                    Some(vec![0u8; stripe_len])
                } else {
                    None
                };
                raidz_generate_parity(self.parity, &data_refs, &mut exp_p, exp_q.as_deref_mut())?;
                if col_bufs[0] != exp_p {
                    report.parity_mismatches += 1;
                }
                if let Some(ref eq) = exp_q
                    && col_bufs[1] != *eq
                {
                    report.parity_mismatches += 1;
                }
                return Ok(Some(raw));
            }
        }
        // Missing disk or checksum failure on raw data: fall back to full erasure recovery.
        match self.read_raidz_logical(dva.offset(), psize, Some(verify)) {
            Ok(recovered) => {
                report.checksum_errors += 1;
                Ok(Some(recovered))
            }
            Err(_) => {
                report.checksum_errors += 1;
                Ok(None)
            }
        }
    }

    fn verify_bp_tree_parity(
        &self,
        bp: &Blkptr,
        ctx: &ZioReadContext<'_>,
        visited: &mut BTreeSet<(u64, u64, u64)>,
        report: &mut RaidzVerifyReport,
        is_meta_dnode_leaf: bool,
    ) -> Result<Option<Vec<u8>>, ZfsError> {
        if bp.is_hole() || bp.is_embedded() {
            return Ok(None);
        }
        let key = (bp.dva[0].words[0], bp.dva[0].words[1], bp.logical_birth());
        if !visited.insert(key) {
            return Ok(None);
        }

        report.blocks_verified += 1;
        let need_payload = bp.level() > 0 || is_meta_dnode_leaf;
        let mut decoded_good: Option<Vec<u8>> = None;
        let mut had_valid_dva = false;
        let mut had_good_dva = false;

        if bp.is_gang() {
            if let Ok(read) = crate::zio::read_block(self, bp, ctx) {
                had_good_dva = true;
                if need_payload {
                    decoded_good = Some(read.data);
                }
            } else {
                report.checksum_errors += 1;
            }
            had_valid_dva = true;
        } else {
            let Some(cksum_algo) = bp.checksum() else {
                report.checksum_errors += 1;
                return Ok(None);
            };
            let psize = bp.psize() as usize;
            let salt = ctx.checksum_salt.as_ref();
            for dva in bp.dva {
                if !dva.is_valid() {
                    continue;
                }
                had_valid_dva = true;
                let mut check = |raw: &[u8]| verify_bp_checksum(bp, cksum_algo, raw, salt).is_ok();
                if self
                    .verify_dva_stripe_parity(&dva, psize, &mut check, report)?
                    .is_some()
                {
                    had_good_dva = true;
                }
            }
            if had_good_dva && need_payload {
                decoded_good = crate::zio::read_block(self, bp, ctx).ok().map(|r| r.data);
            }
        }
        if had_valid_dva && !had_good_dva {
            return Ok(None);
        }

        if let Some(ref data) = decoded_good {
            if bp.level() > 0 {
                let bo = bp.byte_order();
                for chunk in data.as_chunks::<BLKPTR_SIZE>().0 {
                    let child_bp = Blkptr::from_bytes(chunk, bo);
                    self.verify_bp_tree_parity(
                        &child_bp,
                        ctx,
                        visited,
                        report,
                        is_meta_dnode_leaf,
                    )?;
                }
            } else if is_meta_dnode_leaf {
                let bo = bp.byte_order();
                let mut off = 0usize;
                while off + 512 <= data.len() {
                    if data[off] != 0
                        && let Ok(dn) = DnodePhys::parse(&data[off..], bo)
                    {
                        for &cbp in &dn.blkptrs {
                            self.verify_bp_tree_parity(&cbp, ctx, visited, report, false)?;
                        }
                        if let Some(ref spill) = dn.spill_bp {
                            self.verify_bp_tree_parity(spill, ctx, visited, report, false)?;
                        }
                        off += (dn.dn_extra_slots as usize + 1) * 512;
                        continue;
                    }
                    off += 512;
                }
            }
        }

        Ok(decoded_good)
    }

    /// Verify all online leaf vdev labels (`L0..L3`) and all reachable MOS, dataset, and
    /// snapshot RAIDZ stripes (`P`/`Q` parity and block checksums) read-only (`#![no_std]`).
    pub fn verify_all_leaves_parity(&self) -> Result<RaidzVerifyReport, ZfsError> {
        let mut online_leaves = 0usize;
        let mut min_valid_labels = VDEV_LABELS;
        for col_idx in 0..self.dcols {
            if (self.faulted_mask & (1u32 << col_idx)) != 0 {
                min_valid_labels = 0;
                continue;
            }
            let Some(ref disk) = self.disks[col_idx] else {
                min_valid_labels = 0;
                continue;
            };
            online_leaves += 1;
            let expected_guid = self.child_guids[col_idx];
            let mut valid = 0usize;
            for l_idx in 0..VDEV_LABELS {
                if let Ok(lbl) = read_vdev_label(disk, l_idx)
                    && lbl.config.pool_guid == self.pool_guid
                    && lbl.config.guid == expected_guid
                {
                    valid += 1;
                }
            }
            min_valid_labels = min_valid_labels.min(valid);
        }
        if self.dcols.saturating_sub(online_leaves) > self.parity.nparity() {
            return Err(ZfsError::RaidzReconstructionFailed);
        }

        let mut report = RaidzVerifyReport {
            online_leaves,
            total_leaves: self.dcols,
            min_valid_labels,
            ..RaidzVerifyReport::default()
        };

        let rootbp = self.leaf_probe.active_uberblock.uberblock.rootbp;
        let mut mos_ctx = ZioReadContext::default();
        let mut visited: BTreeSet<(u64, u64, u64)> = BTreeSet::new();
        let Some(mos_bytes) =
            self.verify_bp_tree_parity(&rootbp, &mos_ctx, &mut visited, &mut report, true)?
        else {
            return Ok(report);
        };
        let mos = ObjsetPhys::parse(&mos_bytes, rootbp.byte_order())?;
        if let Ok(salt) = read_mos_directory_info(self, &mos) {
            mos_ctx.checksum_salt = salt.1;
        }
        for &bp in &mos.meta_dnode.blkptrs {
            self.verify_bp_tree_parity(&bp, &mos_ctx, &mut visited, &mut report, true)?;
        }
        if let Some(ref spill) = mos.meta_dnode.spill_bp {
            self.verify_bp_tree_parity(spill, &mos_ctx, &mut visited, &mut report, false)?;
        }

        let pool = ZfsPool::open_with_probe(self, self.leaf_probe.clone())?;
        let ds_list = pool.list_datasets()?;
        let mut all_specs: Vec<alloc::string::String> =
            ds_list.iter().map(|d| d.name.clone()).collect();
        for ds in &ds_list {
            for snap in pool.list_snapshots(&ds.name)? {
                all_specs.push(alloc::format!("{}@{}", ds.name, snap.name));
            }
        }
        for spec in &all_specs {
            if let Ok(opened) = pool.open_dataset(spec, DatasetKey::None) {
                let ds_ctx = opened.zio_context();
                let ds_bp = opened.dsl_dataset.bp;
                if let Some(ds_bytes) =
                    self.verify_bp_tree_parity(&ds_bp, &ds_ctx, &mut visited, &mut report, true)?
                {
                    let objset = ObjsetPhys::parse(&ds_bytes, ds_bp.byte_order())?;
                    for &bp in &objset.meta_dnode.blkptrs {
                        self.verify_bp_tree_parity(&bp, &ds_ctx, &mut visited, &mut report, true)?;
                    }
                    if let Some(ref spill) = objset.meta_dnode.spill_bp {
                        self.verify_bp_tree_parity(
                            spill,
                            &ds_ctx,
                            &mut visited,
                            &mut report,
                            false,
                        )?;
                    }
                }
            }
        }

        Ok(report)
    }

    fn read_raidz_logical(
        &self,
        dva_offset: u64,
        psize: usize,
        mut verify: Option<VerifyFn<'_>>,
    ) -> Result<Vec<u8>, ZfsError> {
        if psize == 0 {
            return Ok(Vec::new());
        }
        let StripeReadCols {
            map,
            col_bufs,
            io_failed_cols,
        } = self.read_stripe_cols(dva_offset, psize)?;

        if io_failed_cols.len() > self.parity.nparity() {
            return Err(ZfsError::RaidzReconstructionFailed);
        }

        if io_failed_cols.is_empty() {
            let raw = assemble_raidz_data(&col_bufs, map.firstdatacol, psize);
            let Some(check) = verify.as_mut() else {
                return Ok(raw);
            };
            if check(&raw) {
                return Ok(raw);
            }

            // Silent data corruption or wiped/zeroed column with intact device handle:
            // search single-column and (for RAIDZ2) double-column erasures against checksum.
            let scols = map.cols.len();
            for f in map.firstdatacol..scols {
                let mut cand_cols = col_bufs.clone();
                let mut slices: Vec<&mut [u8]> =
                    cand_cols.iter_mut().map(Vec::as_mut_slice).collect();
                if raidz_reconstruct_slices(self.parity, &mut slices, &[f]).is_ok() {
                    let cand = assemble_raidz_data(&cand_cols, map.firstdatacol, psize);
                    if check(&cand) {
                        self.telemetry.record_scrub_checksum_errors(1);
                        self.telemetry.record_raidz_reconstruct(1);
                        return Ok(cand);
                    }
                }
            }
            if matches!(self.parity, RaidzParity::Raidz2) {
                for f1 in 0..scols {
                    for f2 in (f1 + 1)..scols {
                        if f1 < map.firstdatacol && f2 < map.firstdatacol {
                            continue;
                        }
                        let mut cand_cols = col_bufs.clone();
                        let mut slices: Vec<&mut [u8]> =
                            cand_cols.iter_mut().map(Vec::as_mut_slice).collect();
                        if raidz_reconstruct_slices(self.parity, &mut slices, &[f1, f2]).is_ok() {
                            let cand = assemble_raidz_data(&cand_cols, map.firstdatacol, psize);
                            if check(&cand) {
                                self.telemetry.record_scrub_checksum_errors(2);
                                self.telemetry.record_raidz_reconstruct(1);
                                return Ok(cand);
                            }
                        }
                    }
                }
            }
            self.telemetry.record_scrub_checksum_errors(1);
            return Err(ZfsError::RaidzReconstructionFailed);
        }

        // At least one column was absent or returned an I/O error (`1..=nparity`).
        let mut reconstructed = col_bufs.clone();
        {
            let mut slices: Vec<&mut [u8]> =
                reconstructed.iter_mut().map(Vec::as_mut_slice).collect();
            raidz_reconstruct_slices(self.parity, &mut slices, &io_failed_cols)?;
        }
        let cand = assemble_raidz_data(&reconstructed, map.firstdatacol, psize);
        let Some(check) = verify.as_mut() else {
            self.telemetry.record_raidz_reconstruct(1);
            return Ok(cand);
        };
        if check(&cand) {
            self.telemetry.record_raidz_reconstruct(1);
            return Ok(cand);
        }
        // Under RAIDZ2 with 1 missing disk + 1 silently corrupted disk, test pairs.
        if matches!(self.parity, RaidzParity::Raidz2) && io_failed_cols.len() == 1 {
            let f1 = io_failed_cols[0];
            for f2 in 0..map.cols.len() {
                if f2 == f1 || (f1 < map.firstdatacol && f2 < map.firstdatacol) {
                    continue;
                }
                let (lo, hi) = if f1 < f2 { (f1, f2) } else { (f2, f1) };
                let mut cand_cols = col_bufs.clone();
                let mut slices: Vec<&mut [u8]> =
                    cand_cols.iter_mut().map(Vec::as_mut_slice).collect();
                if raidz_reconstruct_slices(self.parity, &mut slices, &[lo, hi]).is_ok() {
                    let cand2 = assemble_raidz_data(&cand_cols, map.firstdatacol, psize);
                    if check(&cand2) {
                        return Ok(cand2);
                    }
                }
            }
        }
        Err(ZfsError::RaidzReconstructionFailed)
    }
}

pub(crate) fn extract_raidz_tree(vt: &VdevTreeConfig) -> Result<&VdevTreeConfig, ZfsError> {
    if vt.vdev_type == "raidz" {
        return Ok(vt);
    }
    if vt.vdev_type == "root"
        && let Some(child) = vt.children.iter().find(|c| c.vdev_type == "raidz")
    {
        return Ok(child);
    }
    Err(ZfsError::InvalidRaidz("vdev_tree is not a RAIDZ topology"))
}

fn assemble_raidz_data(cols: &[Vec<u8>], firstdatacol: usize, psize: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(psize);
    for col in cols.iter().skip(firstdatacol) {
        if out.len() >= psize {
            break;
        }
        let take = (psize - out.len()).min(col.len());
        out.extend_from_slice(&col[..take]);
    }
    out
}

impl<D: BlockDevice> BlockDevice for RaidzVdev<D> {
    fn size(&self) -> u64 {
        self.leaf_size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ZfsError> {
        if buf.is_empty() {
            return Ok(());
        }
        if self.is_label_range(offset, buf.len()) {
            let best_col = self.leaf_probe.best_label().config.guid;
            // Prefer healthy leaf disks, starting from any matching label disk.
            if let Some(pos) = self
                .leaf_probe
                .best_label()
                .config
                .vdev_tree
                .children
                .iter()
                .position(|c| c.guid == best_col)
                && (self.faulted_mask & (1u32 << pos)) == 0
                && let Some(ref d) = self.disks[pos]
                && d.read_at(offset, buf).is_ok()
            {
                return Ok(());
            }
            let mut last_err = ZfsError::NoValidLabel;
            for (idx, disk_opt) in self.disks.iter().enumerate() {
                if (self.faulted_mask & (1u32 << idx)) != 0 {
                    continue;
                }
                if let Some(disk) = disk_opt {
                    match disk.read_at(offset, buf) {
                        Ok(()) => return Ok(()),
                        Err(e) => last_err = e,
                    }
                }
            }
            return Err(last_err);
        }

        if offset < VDEV_LABEL_START_SIZE {
            return Err(ZfsError::OutOfBounds {
                offset,
                len: buf.len(),
                device_size: self.leaf_size,
            });
        }
        let dva_offset = offset - VDEV_LABEL_START_SIZE;
        let data = self.read_raidz_logical(dva_offset, buf.len(), None)?;
        buf.copy_from_slice(&data);
        Ok(())
    }

    fn read_dva_validated(
        &self,
        dva: &Dva,
        psize: usize,
        verify: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Option<Result<Vec<u8>, ZfsError>> {
        Some(self.read_raidz_logical(dva.offset(), psize, Some(verify)))
    }
}

impl<D: BlockDeviceMut> RaidzVdev<D> {
    fn write_repaired_col(&mut self, col: &RaidzCol, expected: &[u8]) -> Result<bool, ZfsError> {
        if (self.faulted_mask & (1u32 << col.devidx)) != 0 {
            return Ok(false);
        }
        let Some(ref mut disk) = self.disks[col.devidx] else {
            return Ok(false);
        };
        let phys = VDEV_LABEL_START_SIZE
            .checked_add(col.offset)
            .ok_or(ZfsError::InvalidRaidz("RAIDZ repair offset overflow"))?;
        if disk.write_at(phys, expected).is_err() {
            return Ok(false);
        }
        let mut rb = vec![0u8; expected.len()];
        Ok(disk.read_at(phys, &mut rb).is_ok() && rb == expected)
    }

    /// Inspect all 4 labels (`L0..L3`) and active uberblock slots across every leaf disk,
    /// returning `(min_valid_labels_per_leaf, repaired_labels, repaired_bytes)` and preserving
    /// each leaf's canonical child `guid` during repair.
    pub(crate) fn scrub_and_repair_labels(
        &mut self,
        repair: bool,
    ) -> Result<(usize, usize, u64), ZfsError> {
        let best = self.leaf_probe.best_label().clone();
        let ub = self.leaf_probe.active_uberblock.uberblock;
        let ub_endian = self.leaf_probe.active_uberblock.endian;
        let ub_slot_idx = self.leaf_probe.active_uberblock.slot_index;
        let ub_size = uberblock_size_for_ashift(self.leaf_probe.ashift);
        let pool_guid = self.pool_guid;
        let dcols = self.dcols;
        let faulted_mask = self.faulted_mask;

        let mut min_valid_per_leaf = VDEV_LABELS;
        let mut total_repaired_labels = 0usize;
        let mut total_repaired_bytes = 0u64;

        for col_idx in 0..dcols {
            let expected_guid = self.child_guids[col_idx];
            if (faulted_mask & (1u32 << col_idx)) != 0 {
                min_valid_per_leaf = 0;
                continue;
            }
            let Some(ref mut disk) = self.disks[col_idx] else {
                min_valid_per_leaf = 0;
                continue;
            };
            let aligned = match aligned_vdev_size(disk.size()) {
                Ok(v) => v,
                Err(_) => {
                    min_valid_per_leaf = 0;
                    continue;
                }
            };

            let mut leaf_labels: [Result<_, ZfsError>; VDEV_LABELS] = [
                read_vdev_label(disk, 0),
                read_vdev_label(disk, 1),
                read_vdev_label(disk, 2),
                read_vdev_label(disk, 3),
            ];
            let mut healthy_nvl = None;
            let mut healthy_endian = best.endian;
            for l in &leaf_labels {
                if let Ok(parsed) = l
                    && parsed.config.pool_guid == pool_guid
                    && parsed.config.guid == expected_guid
                {
                    healthy_nvl = Some(parsed.raw_nvlist.clone());
                    healthy_endian = parsed.endian;
                    break;
                }
            }
            let template_nvl = match healthy_nvl {
                Some(nvl) => nvl,
                None => {
                    let mut cloned = best.raw_nvlist.clone();
                    if let Some(pair) = cloned.pairs.iter_mut().find(|p| p.name == "guid") {
                        pair.value = NvValue::Uint64(expected_guid);
                    } else {
                        cloned.insert("guid", NvValue::Uint64(expected_guid));
                    }
                    cloned
                }
            };

            let mut leaf_valid = 0usize;
            for (l_idx, l_res) in leaf_labels.iter_mut().enumerate() {
                let phys_ok = matches!(
                    l_res,
                    Ok(parsed)
                        if parsed.config.pool_guid == pool_guid
                            && parsed.config.guid == expected_guid
                );
                let mut label_healed = false;
                if !phys_ok && repair {
                    let phys_off = vdev_label_offset(aligned, l_idx, VDEV_PHYS_OFFSET as u64)?;
                    let phys_bytes = format_vdev_phys(&template_nvl, phys_off, healthy_endian)?;
                    if disk.write_at(phys_off, &phys_bytes).is_ok()
                        && let Ok(re_read) = read_vdev_label(disk, l_idx)
                        && re_read.config.pool_guid == pool_guid
                        && re_read.config.guid == expected_guid
                    {
                        *l_res = Ok(re_read);
                        label_healed = true;
                        total_repaired_labels += 1;
                        total_repaired_bytes += VDEV_PHYS_SIZE as u64;
                        self.telemetry.record_raidz_repair(1);
                    }
                }

                let slot_inner = (VDEV_UBERBLOCK_RING_OFFSET + ub_slot_idx * ub_size) as u64;
                let slot_off = vdev_label_offset(aligned, l_idx, slot_inner)?;
                let mut cur_slot = vec![0u8; ub_size];
                let ub_ok = disk.read_at(slot_off, &mut cur_slot).is_ok()
                    && matches!(
                        Uberblock::parse_and_verify_slot(&cur_slot, slot_off),
                        Ok((parsed, _, _)) if parsed.txg >= ub.txg && parsed.rootbp == ub.rootbp
                    );
                if (!ub_ok || label_healed) && repair {
                    let mut new_slot = vec![0u8; ub_size];
                    ub.write_slot(&mut new_slot, slot_off, ub_endian)?;
                    if disk.write_at(slot_off, &new_slot).is_ok() {
                        total_repaired_bytes += ub_size as u64;
                    }
                }

                let phys_final_ok = matches!(
                    l_res,
                    Ok(parsed)
                        if parsed.config.pool_guid == pool_guid
                            && parsed.config.guid == expected_guid
                );
                if phys_final_ok && (ub_ok || repair) {
                    leaf_valid += 1;
                }
            }
            min_valid_per_leaf = min_valid_per_leaf.min(leaf_valid);
        }

        if total_repaired_labels > 0 {
            self.flush()?;
        }

        Ok((
            min_valid_per_leaf,
            total_repaired_labels,
            total_repaired_bytes,
        ))
    }
}

fn is_uberblock_ring_range(offset: u64, len: usize, leaf_size: u64) -> bool {
    let Some(end) = offset.checked_add(len as u64) else {
        return false;
    };
    let label_size = VDEV_LABEL_SIZE as u64;
    let ub_start = VDEV_UBERBLOCK_RING_OFFSET as u64;
    let in_l0 = offset >= ub_start && end <= label_size;
    let in_l1 = offset >= label_size + ub_start && end <= 2 * label_size;
    let tail_base = leaf_size.saturating_sub(VDEV_LABEL_END_SIZE);
    let in_l2 = leaf_size >= VDEV_LABEL_END_SIZE
        && offset >= tail_base + ub_start
        && end <= tail_base + label_size;
    let in_l3 = leaf_size >= VDEV_LABEL_END_SIZE
        && offset >= tail_base + label_size + ub_start
        && end <= tail_base + 2 * label_size;
    in_l0 || in_l1 || in_l2 || in_l3
}

impl<D: BlockDeviceMut> RaidzVdev<D> {
    fn broadcast_uberblock_write(&mut self, offset: u64, data: &[u8]) -> Result<(), ZfsError> {
        let mut wrote_any = false;
        let mut last_err = ZfsError::NoValidLabel;
        for (idx, disk_opt) in self.disks.iter_mut().enumerate() {
            if (self.faulted_mask & (1u32 << idx)) != 0 {
                continue;
            }
            if let Some(disk) = disk_opt {
                match disk.write_at(offset, data) {
                    Ok(()) => wrote_any = true,
                    Err(e) => last_err = e,
                }
            }
        }
        if wrote_any {
            if let Ok((ub, _eck, endian)) = Uberblock::parse_and_verify_slot(data, offset)
                && compare_uberblocks(&ub, &self.leaf_probe.active_uberblock.uberblock)
                    != Ordering::Less
            {
                let ub_size = uberblock_size_for_ashift(self.leaf_probe.ashift) as u64;
                let mut label_slot = None;
                for l_idx in 0..VDEV_LABELS {
                    if let Ok(ring_start) = vdev_label_offset(
                        self.leaf_probe.aligned_psize,
                        l_idx,
                        VDEV_UBERBLOCK_RING_OFFSET as u64,
                    ) {
                        let ring_end =
                            ring_start + (VDEV_LABEL_SIZE - VDEV_UBERBLOCK_RING_OFFSET) as u64;
                        if offset >= ring_start && offset < ring_end {
                            let slot_idx = ((offset - ring_start) / ub_size) as usize;
                            label_slot = Some((l_idx, slot_idx));
                            break;
                        }
                    }
                }
                if let Some((label_index, slot_index)) = label_slot {
                    self.leaf_probe.active_uberblock = ElectedUberblock {
                        label_index,
                        slot_index,
                        physical_offset: offset,
                        endian,
                        uberblock: ub,
                    };
                }
            }
            Ok(())
        } else {
            Err(last_err)
        }
    }
}

impl<D: BlockDeviceMut> BlockDeviceMut for RaidzVdev<D> {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), ZfsError> {
        if data.is_empty() {
            return Ok(());
        }
        if offset < VDEV_LABEL_START_SIZE {
            // Only `L0`/`L1` uberblock slots may broadcast via `write_at`; `L2`/`L3` uberblock
            // commits use `write_uberblock` so virtual DVA offsets >= 4 MiB never collide with `L2`/`L3`.
            if !is_uberblock_ring_range(offset, data.len(), self.leaf_size) {
                return Err(ZfsError::InvalidRaidz(
                    "vl_vdev_phys labels differ per leaf and cannot be broadcast verbatim",
                ));
            }
            return self.broadcast_uberblock_write(offset, data);
        }
        let nparity = self.parity.nparity();
        if (self.degraded_mask().count_ones() as usize) > nparity {
            return Err(ZfsError::RaidzReconstructionFailed);
        }

        let dva_offset = offset - VDEV_LABEL_START_SIZE;
        let sector_size = 1usize << self.ashift;
        let aligned_size = data
            .len()
            .div_ceil(sector_size)
            .checked_mul(sector_size)
            .ok_or(ZfsError::InvalidRaidz("RAIDZ write size overflow"))?;
        let map = vdev_raidz_map_alloc(
            dva_offset,
            aligned_size as u64,
            self.ashift,
            self.dcols,
            self.parity,
        )?;
        let stripe_len = map.cols[0].size as usize;

        let degraded_in_map = map
            .cols
            .iter()
            .filter(|c| {
                (self.faulted_mask & (1u32 << c.devidx)) != 0 || self.disks[c.devidx].is_none()
            })
            .count();
        if degraded_in_map > nparity {
            return Err(ZfsError::RaidzReconstructionFailed);
        }

        let mut data_cols: Vec<Vec<u8>> = Vec::with_capacity(map.cols.len() - map.firstdatacol);
        let mut cursor = 0usize;
        for col in map.cols.iter().skip(map.firstdatacol) {
            let len = col.size as usize;
            let mut col_buf = vec![0u8; len];
            if cursor < data.len() {
                let take = (data.len() - cursor).min(len);
                col_buf[..take].copy_from_slice(&data[cursor..cursor + take]);
                cursor += take;
            }
            data_cols.push(col_buf);
        }
        let data_refs: Vec<&[u8]> = data_cols.iter().map(Vec::as_slice).collect();
        let mut p_buf = vec![0u8; stripe_len];
        let mut q_buf = if nparity == 2 {
            Some(vec![0u8; stripe_len])
        } else {
            None
        };
        raidz_generate_parity(self.parity, &data_refs, &mut p_buf, q_buf.as_deref_mut())?;

        let mut failed_writes = 0usize;
        for (c_idx, col) in map.cols.iter().enumerate() {
            if (self.faulted_mask & (1u32 << col.devidx)) != 0 {
                failed_writes += 1;
                continue;
            }
            let Some(ref mut disk) = self.disks[col.devidx] else {
                failed_writes += 1;
                continue;
            };
            let phys = VDEV_LABEL_START_SIZE
                .checked_add(col.offset)
                .ok_or(ZfsError::InvalidRaidz("RAIDZ write offset overflow"))?;
            let bytes: &[u8] = if c_idx == 0 {
                &p_buf
            } else if nparity == 2 && c_idx == 1 {
                q_buf.as_deref().expect("q_buf present for RAIDZ2")
            } else {
                &data_cols[c_idx - map.firstdatacol]
            };
            if disk.write_at(phys, bytes).is_err() {
                failed_writes += 1;
            }
        }
        if failed_writes > nparity {
            return Err(ZfsError::RaidzReconstructionFailed);
        }
        self.latency_hist.record(map.asize);
        Ok(())
    }

    fn is_raidz(&self) -> bool {
        true
    }

    fn write_uberblock(&mut self, slot_off: u64, data: &[u8]) -> Result<(), ZfsError> {
        if !is_uberblock_ring_range(slot_off, data.len(), self.leaf_size) {
            return Err(ZfsError::InvalidRaidz(
                "uberblock write offset outside vdev uberblock ring",
            ));
        }
        self.broadcast_uberblock_write(slot_off, data)
    }

    fn flush(&mut self) -> Result<(), ZfsError> {
        for (idx, disk_opt) in self.disks.iter_mut().enumerate() {
            if (self.faulted_mask & (1u32 << idx)) != 0 {
                continue;
            }
            if let Some(disk) = disk_opt {
                disk.flush()?;
            }
        }
        Ok(())
    }

    fn scrub_dva_bytes(
        &mut self,
        dva: &Dva,
        psize: usize,
        repair: bool,
        verify: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Option<Result<DvaScrubOutcome, ZfsError>> {
        if psize == 0 {
            return Some(Ok(DvaScrubOutcome {
                payload: Vec::new(),
                io_errors: 0,
                checksum_errors: 0,
                repaired_cols: 0,
                repaired_bytes: 0,
            }));
        }
        let StripeReadCols {
            map,
            col_bufs,
            io_failed_cols,
        } = match self.read_stripe_cols(dva.offset(), psize) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };

        let nparity = self.parity.nparity();
        if io_failed_cols.len() > nparity {
            return Some(Err(ZfsError::RaidzReconstructionFailed));
        }

        let scols = map.cols.len();
        let stripe_len = map.cols[0].size as usize;

        if io_failed_cols.is_empty() {
            let raw = assemble_raidz_data(&col_bufs, map.firstdatacol, psize);
            if verify(&raw) {
                // Data verified clean; also verify parity column(s) against data so a wiped
                // or corrupted parity column is detected and repaired.
                let data_refs: Vec<&[u8]> = col_bufs[map.firstdatacol..]
                    .iter()
                    .map(Vec::as_slice)
                    .collect();
                let mut exp_p = vec![0u8; stripe_len];
                let mut exp_q = if nparity == 2 {
                    Some(vec![0u8; stripe_len])
                } else {
                    None
                };
                if let Err(e) =
                    raidz_generate_parity(self.parity, &data_refs, &mut exp_p, exp_q.as_deref_mut())
                {
                    return Some(Err(e));
                }
                let mut bad_par: Vec<(usize, &[u8])> = Vec::new();
                if col_bufs[0] != exp_p {
                    bad_par.push((0, &exp_p));
                }
                if let Some(ref eq) = exp_q
                    && col_bufs[1] != *eq
                {
                    bad_par.push((1, eq));
                }
                let checksum_errors = bad_par.len() as u64;
                let mut repaired_cols = 0u64;
                let mut repaired_bytes = 0u64;
                if repair {
                    for (p_idx, expected) in bad_par {
                        match self.write_repaired_col(&map.cols[p_idx], expected) {
                            Ok(true) => {
                                repaired_cols += 1;
                                repaired_bytes += expected.len() as u64;
                            }
                            Ok(false) => {}
                            Err(e) => return Some(Err(e)),
                        }
                    }
                }
                return Some(Ok(DvaScrubOutcome {
                    payload: raw,
                    io_errors: 0,
                    checksum_errors,
                    repaired_cols,
                    repaired_bytes,
                }));
            }

            // Data checksum failed with all disks readable: search 1-column and (RAIDZ2)
            // 2-column recoveries until block checksum passes.
            struct RecoveredStripe {
                cols: Vec<Vec<u8>>,
                bad_cols: Vec<usize>,
                payload: Vec<u8>,
            }
            let mut recovered: Option<RecoveredStripe> = None;
            for f in map.firstdatacol..scols {
                let mut cand_cols = col_bufs.clone();
                let mut slices: Vec<&mut [u8]> =
                    cand_cols.iter_mut().map(Vec::as_mut_slice).collect();
                if raidz_reconstruct_slices(self.parity, &mut slices, &[f]).is_ok() {
                    let cand = assemble_raidz_data(&cand_cols, map.firstdatacol, psize);
                    if verify(&cand) {
                        let mut bad_cols = vec![f];
                        // In RAIDZ2, verify Q parity didn't also get wiped alongside data col `f`.
                        if nparity == 2 {
                            let data_refs: Vec<&[u8]> = cand_cols[map.firstdatacol..]
                                .iter()
                                .map(Vec::as_slice)
                                .collect();
                            let mut exp_p = vec![0u8; stripe_len];
                            let mut exp_q = vec![0u8; stripe_len];
                            if raidz_generate_parity(
                                RaidzParity::Raidz2,
                                &data_refs,
                                &mut exp_p,
                                Some(&mut exp_q),
                            )
                            .is_ok()
                                && cand_cols[1] != exp_q
                            {
                                cand_cols[1] = exp_q;
                                bad_cols.push(1);
                            }
                        }
                        recovered = Some(RecoveredStripe {
                            cols: cand_cols,
                            bad_cols,
                            payload: cand,
                        });
                        break;
                    }
                }
            }
            if recovered.is_none() && matches!(self.parity, RaidzParity::Raidz2) {
                'pairs: for f1 in 0..scols {
                    for f2 in (f1 + 1)..scols {
                        if f1 < map.firstdatacol && f2 < map.firstdatacol {
                            continue;
                        }
                        let mut cand_cols = col_bufs.clone();
                        let mut slices: Vec<&mut [u8]> =
                            cand_cols.iter_mut().map(Vec::as_mut_slice).collect();
                        if raidz_reconstruct_slices(self.parity, &mut slices, &[f1, f2]).is_ok() {
                            let cand = assemble_raidz_data(&cand_cols, map.firstdatacol, psize);
                            if verify(&cand) {
                                recovered = Some(RecoveredStripe {
                                    cols: cand_cols,
                                    bad_cols: vec![f1, f2],
                                    payload: cand,
                                });
                                break 'pairs;
                            }
                        }
                    }
                }
            }

            let Some(RecoveredStripe {
                cols: cand_cols,
                bad_cols,
                payload,
            }) = recovered
            else {
                return Some(Err(ZfsError::RaidzReconstructionFailed));
            };
            let checksum_errors = bad_cols.len() as u64;
            let mut repaired_cols = 0u64;
            let mut repaired_bytes = 0u64;
            if repair {
                for &c_idx in &bad_cols {
                    match self.write_repaired_col(&map.cols[c_idx], &cand_cols[c_idx]) {
                        Ok(true) => {
                            repaired_cols += 1;
                            repaired_bytes += cand_cols[c_idx].len() as u64;
                        }
                        Ok(false) => {}
                        Err(e) => return Some(Err(e)),
                    }
                }
            }
            self.telemetry.record_scrub_checksum_errors(checksum_errors);
            self.telemetry.record_raidz_reconstruct(1);
            self.telemetry.record_raidz_repair(repaired_cols);
            return Some(Ok(DvaScrubOutcome {
                payload,
                io_errors: 0,
                checksum_errors,
                repaired_cols,
                repaired_bytes,
            }));
        }

        // `1..=nparity` columns were absent/faulted; reconstruct from remaining parity/data.
        let mut reconstructed = col_bufs.clone();
        {
            let mut slices: Vec<&mut [u8]> =
                reconstructed.iter_mut().map(Vec::as_mut_slice).collect();
            if let Err(e) = raidz_reconstruct_slices(self.parity, &mut slices, &io_failed_cols) {
                return Some(Err(e));
            }
        }
        let cand = assemble_raidz_data(&reconstructed, map.firstdatacol, psize);
        let io_errors = io_failed_cols.len() as u64;
        if verify(&cand) {
            self.telemetry.record_raidz_reconstruct(1);
            return Some(Ok(DvaScrubOutcome {
                payload: cand,
                io_errors,
                checksum_errors: 0,
                repaired_cols: 0,
                repaired_bytes: 0,
            }));
        }

        if matches!(self.parity, RaidzParity::Raidz2) && io_failed_cols.len() == 1 {
            let f1 = io_failed_cols[0];
            for f2 in 0..scols {
                if f2 == f1 || (f1 < map.firstdatacol && f2 < map.firstdatacol) {
                    continue;
                }
                let (lo, hi) = if f1 < f2 { (f1, f2) } else { (f2, f1) };
                let mut cand_cols = col_bufs.clone();
                let mut slices: Vec<&mut [u8]> =
                    cand_cols.iter_mut().map(Vec::as_mut_slice).collect();
                if raidz_reconstruct_slices(self.parity, &mut slices, &[lo, hi]).is_ok() {
                    let cand2 = assemble_raidz_data(&cand_cols, map.firstdatacol, psize);
                    if verify(&cand2) {
                        let mut repaired_cols = 0u64;
                        let mut repaired_bytes = 0u64;
                        if repair {
                            match self.write_repaired_col(&map.cols[f2], &cand_cols[f2]) {
                                Ok(true) => {
                                    repaired_cols = 1;
                                    repaired_bytes = cand_cols[f2].len() as u64;
                                }
                                Ok(false) => {}
                                Err(e) => return Some(Err(e)),
                            }
                        }
                        self.telemetry.record_scrub_checksum_errors(1);
                        self.telemetry.record_raidz_reconstruct(1);
                        self.telemetry.record_raidz_repair(repaired_cols);
                        return Some(Ok(DvaScrubOutcome {
                            payload: cand2,
                            io_errors,
                            checksum_errors: 1,
                            repaired_cols,
                            repaired_bytes,
                        }));
                    }
                }
            }
        }

        Some(Err(ZfsError::RaidzReconstructionFailed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VecDevice;
    use crate::checksum::{ChecksumAlgorithm, Endianness, compute_block_checksum};
    #[cfg(not(miri))]
    use crate::label::format_vdev_phys;
    use crate::label::{VDEV_PHYS_OFFSET, VDEV_UBERBLOCK_RING_OFFSET};
    use crate::nvlist::{NvList, NvValue};
    use crate::uberblock::{MMP_MAGIC, SPA_VERSION_FEATURES, UBERBLOCK_MAGIC, Uberblock};

    #[cfg(not(miri))]
    fn build_synth_raidz2_disks(dcols: usize, dev_size: usize, ashift: u64) -> Vec<Vec<u8>> {
        let mut children_nv = Vec::with_capacity(dcols);
        let child_guids: Vec<u64> = (0..dcols).map(|i| 0x1000 + i as u64).collect();
        for (i, &g) in child_guids.iter().enumerate() {
            let mut c = NvList::new();
            c.insert("type", NvValue::String(alloc::string::String::from("file")));
            c.insert("id", NvValue::Uint64(i as u64));
            c.insert("guid", NvValue::Uint64(g));
            c.insert("ashift", NvValue::Uint64(ashift));
            children_nv.push(c);
        }

        let ub = Uberblock {
            magic: UBERBLOCK_MAGIC,
            version: SPA_VERSION_FEATURES,
            txg: 5,
            guid_sum: 0xdead_beef,
            timestamp: 1_700_000_005,
            rootbp: crate::blkptr::Blkptr::zero(),
            software_version: SPA_VERSION_FEATURES,
            mmp_magic: MMP_MAGIC,
            mmp_delay: 0,
            mmp_config: 0,
            checkpoint_txg: 0,
            raidz_reflow_info: 0,
        };

        let mut disks = Vec::with_capacity(dcols);
        for (idx, &g) in child_guids.iter().enumerate() {
            let mut img = vec![0u8; dev_size];
            // Under Miri debug interpreter, stamp L0+UB only on disk 0 (saving 3x 112 KiB
            // SHA-256 passes while still testing RaidzVdev open, GUID mapping & parity I/O).
            if cfg!(miri) && idx > 0 {
                disks.push(img);
                continue;
            }
            let mut vdev_tree = NvList::new();
            vdev_tree.insert(
                "type",
                NvValue::String(alloc::string::String::from("raidz")),
            );
            vdev_tree.insert("id", NvValue::Uint64(0));
            vdev_tree.insert("guid", NvValue::Uint64(0x9999));
            vdev_tree.insert("ashift", NvValue::Uint64(ashift));
            vdev_tree.insert("nparity", NvValue::Uint64(2));
            vdev_tree.insert("children", NvValue::NvListArray(children_nv.clone()));

            let mut cfg = NvList::new();
            cfg.insert("version", NvValue::Uint64(5000));
            cfg.insert(
                "name",
                NvValue::String(alloc::string::String::from("synth_rz2")),
            );
            cfg.insert("state", NvValue::Uint64(0));
            cfg.insert("txg", NvValue::Uint64(5));
            cfg.insert("pool_guid", NvValue::Uint64(0x5555));
            cfg.insert("top_guid", NvValue::Uint64(0x9999));
            cfg.insert("guid", NvValue::Uint64(g));
            cfg.insert("vdev_tree", NvValue::NvList(vdev_tree));

            let phys_off = VDEV_PHYS_OFFSET as u64;
            let phys = format_vdev_phys(&cfg, phys_off, Endianness::Little).unwrap();
            img[VDEV_PHYS_OFFSET..VDEV_PHYS_OFFSET + phys.len()].copy_from_slice(&phys);

            let ub_off = VDEV_UBERBLOCK_RING_OFFSET as u64;
            let ub_sz = crate::uberblock::uberblock_size_for_ashift(ashift);
            let mut ub_buf = vec![0u8; ub_sz];
            ub.write_slot(&mut ub_buf, ub_off, Endianness::Little)
                .unwrap();
            img[VDEV_UBERBLOCK_RING_OFFSET..VDEV_UBERBLOCK_RING_OFFSET + ub_sz]
                .copy_from_slice(&ub_buf);

            disks.push(img);
        }
        disks
    }

    #[cfg(miri)]
    fn build_miri_synth_probe(dev_size: u64, ashift: u64) -> VdevProbe {
        use crate::checksum::{ZEC_MAGIC, ZioCksum, ZioEck};
        use crate::label::{ParsedVdevLabel, UberblockScanStats};
        use crate::nvlist::VdevLabelConfig;
        use crate::uberblock::ElectedUberblock;

        let mut cfg = NvList::new();
        cfg.insert("version", NvValue::Uint64(5000));
        cfg.insert(
            "name",
            NvValue::String(alloc::string::String::from("synth_rz2")),
        );
        cfg.insert("state", NvValue::Uint64(0));
        cfg.insert("txg", NvValue::Uint64(5));
        cfg.insert("pool_guid", NvValue::Uint64(0x5555));
        cfg.insert("top_guid", NvValue::Uint64(0x9999));
        cfg.insert("guid", NvValue::Uint64(0x1000));
        let mut vt = NvList::new();
        vt.insert(
            "type",
            NvValue::String(alloc::string::String::from("raidz")),
        );
        vt.insert("id", NvValue::Uint64(0));
        vt.insert("guid", NvValue::Uint64(0x9999));
        cfg.insert("vdev_tree", NvValue::NvList(vt));
        let parsed = ParsedVdevLabel {
            label_index: 0,
            phys_offset: VDEV_PHYS_OFFSET as u64,
            endian: Endianness::Little,
            eck: ZioEck {
                magic: ZEC_MAGIC,
                cksum: ZioCksum::default(),
            },
            config: VdevLabelConfig::from_nvlist(&cfg).unwrap(),
            raw_nvlist: cfg,
        };
        VdevProbe {
            aligned_psize: dev_size,
            label_results: [
                Ok(parsed),
                Err(ZfsError::NoValidLabel),
                Err(ZfsError::NoValidLabel),
                Err(ZfsError::NoValidLabel),
            ],
            best_label_index: 0,
            ashift,
            scan_stats: UberblockScanStats::default(),
            active_uberblock: ElectedUberblock {
                label_index: 0,
                slot_index: 0,
                physical_offset: VDEV_UBERBLOCK_RING_OFFSET as u64,
                endian: Endianness::Little,
                uberblock: Uberblock {
                    magic: UBERBLOCK_MAGIC,
                    version: SPA_VERSION_FEATURES,
                    txg: 5,
                    guid_sum: 0xdead_beef,
                    timestamp: 1_700_000_005,
                    rootbp: crate::blkptr::Blkptr::zero(),
                    software_version: SPA_VERSION_FEATURES,
                    mmp_magic: MMP_MAGIC,
                    mmp_delay: 0,
                    mmp_config: 0,
                    checkpoint_txg: 0,
                    raidz_reflow_info: 0,
                },
            },
        }
    }

    #[test]
    fn raidz_vdev_raidz2_write_and_two_disk_recovery() {
        let dev_size = (VDEV_LABEL_START_SIZE as usize) + (1usize << 20) + 64 * 1024;
        #[cfg(miri)]
        let (ashift, payload_len) = (9u64, 1536usize);
        #[cfg(not(miri))]
        let (ashift, payload_len) = (12u64, 12_288usize);

        #[cfg(miri)]
        let mut raidz = RaidzVdev::from_parts_for_test(
            (0..4)
                .map(|_| Some(VecDevice::new(vec![0u8; dev_size])))
                .collect(),
            dev_size as u64,
            build_miri_synth_probe(dev_size as u64, ashift),
            RaidzParity::Raidz2,
            ashift as u32,
        );
        #[cfg(not(miri))]
        let mut raidz = {
            let disks = build_synth_raidz2_disks(4, dev_size, ashift);
            RaidzVdev::open(disks.into_iter().map(|b| Some(VecDevice::new(b))).collect()).unwrap()
        };
        assert_eq!(raidz.parity(), RaidzParity::Raidz2);
        assert_eq!(raidz.dcols(), 4);

        // Write 3 sectors across 2 data cols => partial second row.
        let payload: Vec<u8> = (0..payload_len)
            .map(|i| ((i * 29 + 3) & 0xff) as u8)
            .collect();
        let dva_off = 0x4000u64;
        raidz
            .write_at(VDEV_LABEL_START_SIZE + dva_off, &payload)
            .unwrap();
        let expected_cksum = compute_block_checksum(
            ChecksumAlgorithm::Fletcher4,
            Endianness::Little,
            &payload,
            None,
        )
        .unwrap();

        let dva = Dva::from_fields(0, dva_off, payload_len as u64, false);
        let mut bp = crate::blkptr::Blkptr::zero();
        bp.dva[0] = dva;
        bp.prop = crate::blkptr::Blkptr::pack_prop(
            payload_len as u64,
            payload_len as u64,
            crate::blkptr::CompressionAlgo::Off,
            ChecksumAlgorithm::Fletcher4,
            19,
            0,
            false,
            false,
            Endianness::Little,
        );
        bp.cksum = expected_cksum;

        // Healthy read succeeds.
        let healthy = crate::zio::read_block(&raidz, &bp, &crate::ZioReadContext::default())
            .unwrap()
            .data;
        assert_eq!(healthy, payload);

        // Double fault via explicit set_col_faulted on (f1, f2) pairs succeeds cleanly.
        let pairs: &[(usize, usize)] = if cfg!(miri) {
            &[(2, 3), (0, 2)]
        } else {
            &[(0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3)]
        };
        for &(f1, f2) in pairs {
            raidz.set_col_faulted(f1, true).unwrap();
            raidz.set_col_faulted(f2, true).unwrap();
            let got = crate::zio::read_block(&raidz, &bp, &crate::ZioReadContext::default())
                .unwrap()
                .data;
            assert_eq!(got, payload, "explicit double-fault ({f1},{f2}) failed");
            raidz.set_col_faulted(f1, false).unwrap();
            raidz.set_col_faulted(f2, false).unwrap();
        }

        // Silent corruption on 2 disks (with 0 fault flags) recovers via checksum-guided Q+P solver.
        let corrupt_off = VDEV_LABEL_START_SIZE + 0x1000;
        raidz
            .disk_mut(0)
            .unwrap()
            .write_at(corrupt_off, &[0xAA; 16])
            .unwrap();
        raidz
            .disk_mut(2)
            .unwrap()
            .write_at(corrupt_off, &[0x55; 16])
            .unwrap();
        let healed = crate::zio::read_block(&raidz, &bp, &crate::ZioReadContext::default())
            .unwrap()
            .data;
        assert_eq!(healed, payload);

        // Broadcasting raw `vl_vdev_phys` across leaves must fail closed.
        assert!(matches!(
            raidz.write_at(VDEV_PHYS_OFFSET as u64, &[0u8; 512]),
            Err(ZfsError::InvalidRaidz(_))
        ));

        // Writing when > nparity (3 > 2) columns are faulted must fail closed.
        for col in 0..3 {
            raidz.set_col_faulted(col, true).unwrap();
        }
        assert_eq!(
            raidz.write_at(VDEV_LABEL_START_SIZE + dva_off, &payload),
            Err(ZfsError::RaidzReconstructionFailed)
        );
        for col in 0..3 {
            raidz.set_col_faulted(col, false).unwrap();
        }
    }

    #[cfg(not(miri))]
    #[test]
    fn raidz_borrowed_slices_mount_and_verify_parity_report() {
        let dev_size = (VDEV_LABEL_START_SIZE as usize) + (1usize << 20) + 64 * 1024;
        let disks = build_synth_raidz2_disks(4, dev_size, 12);
        let mut slices: Vec<Option<&[u8]>> = disks.iter().map(|b| Some(b.as_slice())).collect();
        let rz = open_raidz_slices(&slices).expect("open_raidz_slices");
        assert_eq!(rz.parity(), RaidzParity::Raidz2);
        assert_eq!(rz.dcols(), 4);

        // Two missing slices still mount cleanly on RAIDZ2; three must fail closed.
        slices[0] = None;
        slices[2] = None;
        let degraded =
            RaidzVdev::from_borrowed_slices(&slices).expect("dual-degraded RAIDZ2 slice mount");
        assert_eq!(degraded.degraded_mask(), (1 << 0) | (1 << 2));
        slices[1] = None;
        assert_eq!(
            RaidzVdev::from_borrowed_slices(&slices).err(),
            Some(ZfsError::RaidzReconstructionFailed)
        );
    }
}
