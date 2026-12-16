use vstd::prelude::*;

verus! {

/// Maximum data columns supported by `GF(2^8)` RAIDZ2 (`crates/moss-zfs/src/raidz.rs`).
pub spec const MAX_RAIDZ_DATA_COLS: nat = 254;

/// Parity column count (`1` for RAIDZ1, `2` for RAIDZ2).
pub open spec fn spec_valid_nparity(nparity: nat) -> bool {
    nparity == 1 || nparity == 2
}

/// Valid RAIDZ `raidz_map_geometry` parameters matching `crates/moss-zfs/src/raidz.rs`.
pub open spec fn spec_raidz_valid_params(
    ashift: nat,
    dcols: nat,
    nparity: nat,
    offset: nat,
    size: nat,
    sector_size: nat,
) -> bool {
    9 <= ashift <= 16
        && sector_size >= 512
        && spec_valid_nparity(nparity)
        && dcols > nparity
        && dcols <= MAX_RAIDZ_DATA_COLS + nparity
        && size > 0
        && offset % sector_size == 0
        && size % sector_size == 0
}

pub struct RaidzGeometrySpec {
    pub parity_sectors: nat,
    pub total_sectors: nat,
    pub asize_sectors: nat,
    pub asize_bytes: nat,
    pub nskip: nat,
    pub unit: nat,
    pub scols: nat,
    pub swap_p_d0: bool,
}

/// Pure specification of `raidz_map_geometry` in `crates/moss-zfs/src/raidz.rs`.
pub open spec fn spec_raidz_geometry(
    size: nat,
    dcols: nat,
    nparity: nat,
    sector_size: nat,
    swap_p_d0: bool,
) -> RaidzGeometrySpec {
    let s = size / sector_size;
    let ndata = (dcols - nparity) as nat;
    let q = s / ndata;
    let r = s % ndata;
    let bc = if r == 0 { 0nat } else { r + nparity };
    let total_rows = q + if r != 0 { 1nat } else { 0nat };
    let parity_sectors = nparity * total_rows;
    let tot = s + parity_sectors;
    let unit = nparity + 1;
    let asize_sectors = ((((tot + unit - 1) as nat) / unit) * unit) as nat;
    let nskip = (asize_sectors - tot) as nat;
    let scols = if q == 0 { bc } else { dcols };
    RaidzGeometrySpec {
        parity_sectors,
        total_sectors: tot,
        asize_sectors,
        asize_bytes: asize_sectors * sector_size,
        nskip,
        unit,
        scols,
        swap_p_d0,
    }
}

pub proof fn lemma_div_mod_round_up(tot: nat, unit: nat)
    requires
        tot > 0,
        unit >= 2,
    ensures
        ((((tot + unit - 1) as nat) / unit) * unit) >= tot,
        ((((tot + unit - 1) as nat) / unit) * unit) < tot + unit,
        (((((tot + unit - 1) as nat) / unit) * unit) % unit) == 0,
{
    let num = (tot + unit - 1) as nat;
    let aligned = (num / unit) * unit;
    assert(aligned >= tot && aligned < tot + unit) by (nonlinear_arith)
        requires
            tot > 0,
            unit >= 2,
            num == tot + unit - 1,
            aligned == (num / unit) * unit,
    ;
    assert(aligned % unit == 0) by (nonlinear_arith)
        requires
            unit >= 2,
            num == tot + unit - 1,
            aligned == (num / unit) * unit,
    ;
}

/// Proves sector conservation, non-zero parity allocation, skip-padding bounds, and
/// `(nparity + 1) * sector_size` alignment of `raidz_map_geometry`.
pub proof fn lemma_raidz_geometry_invariants(
    ashift: nat,
    dcols: nat,
    nparity: nat,
    offset: nat,
    size: nat,
    sector_size: nat,
    swap_p_d0: bool,
)
    requires
        spec_raidz_valid_params(ashift, dcols, nparity, offset, size, sector_size),
    ensures
        ({
            let g = spec_raidz_geometry(size, dcols, nparity, sector_size, swap_p_d0);
            let s = size / sector_size;
            s >= 1
                && g.parity_sectors >= nparity
                && g.total_sectors == s + g.parity_sectors
                && g.asize_sectors >= g.total_sectors
                && g.nskip < g.unit
                && g.asize_sectors == g.total_sectors + g.nskip
                && g.asize_sectors % g.unit == 0
                && g.asize_bytes >= sector_size * g.unit
                && g.asize_bytes % (g.unit * sector_size) == 0
                && nparity < g.scols
                && g.scols <= dcols
        }),
{
    let g = spec_raidz_geometry(size, dcols, nparity, sector_size, swap_p_d0);
    let s = size / sector_size;
    let ndata = (dcols - nparity) as nat;
    assert(s >= 1) by (nonlinear_arith)
        requires
            size > 0,
            sector_size >= 512,
            size % sector_size == 0,
            s == size / sector_size,
    ;
    let q = s / ndata;
    let r = s % ndata;
    assert(q * ndata + r == s && r < ndata) by (nonlinear_arith)
        requires
            ndata >= 1,
            q == s / ndata,
            r == s % ndata,
    ;
    let total_rows = q + if r != 0 { 1nat } else { 0nat };
    assert(total_rows >= 1);
    assert(g.parity_sectors >= nparity) by (nonlinear_arith)
        requires
            nparity >= 1,
            total_rows >= 1,
            g.parity_sectors == nparity * total_rows,
    ;
    lemma_div_mod_round_up(g.total_sectors, g.unit);
    let num = (g.total_sectors + g.unit - 1) as nat;
    let k = num / g.unit;
    assert(k >= 1) by (nonlinear_arith)
        requires
            g.total_sectors >= 2,
            g.unit >= 2,
            num == g.total_sectors + g.unit - 1,
            k == num / g.unit,
    ;
    let m = g.unit * sector_size;
    assert(g.asize_bytes == k * m && m > 0) by (nonlinear_arith)
        requires
            g.unit >= 2,
            sector_size >= 512,
            g.asize_sectors == k * g.unit,
            g.asize_bytes == g.asize_sectors * sector_size,
            m == g.unit * sector_size,
    ;
    vstd::arithmetic::div_mod::lemma_mod_multiples_basic(k as int, m as int);
    assert(k * m >= m) by (nonlinear_arith)
        requires
            k >= 1,
            m > 0,
    ;
    if q == 0 {
        assert(r == s && r >= 1);
    }
}

/// Physical stripe column after optional RAIDZ1 1 MiB P/D0 swap (`col_at`).
pub open spec fn spec_phys_col(c: nat, scols: nat, swap_p_d0: bool) -> nat {
    if swap_p_d0 && c < 2 && scols >= 2 {
        if c == 0 { 1nat } else { 0nat }
    } else {
        c
    }
}

/// Child disk index assigned to stripe column `c` (`(first_col + phys_c) % dcols`).
pub open spec fn spec_col_devidx(
    first_col: nat,
    c: nat,
    scols: nat,
    dcols: nat,
    swap_p_d0: bool,
) -> nat {
    let phys_c = spec_phys_col(c, scols, swap_p_d0);
    (first_col + phys_c) % dcols
}

/// Proves that `col_at` maps every logical data and parity column in `0..scols` to a
/// strictly distinct physical child device index (`0..dcols`).
pub proof fn lemma_col_mapping_distinct_devices(
    first_col: nat,
    dcols: nat,
    scols: nat,
    c1: nat,
    c2: nat,
    swap_p_d0: bool,
)
    requires
        first_col < dcols,
        scols <= dcols,
        c1 < scols,
        c2 < scols,
        c1 != c2,
    ensures
        spec_phys_col(c1, scols, swap_p_d0) < dcols,
        spec_phys_col(c2, scols, swap_p_d0) < dcols,
        spec_phys_col(c1, scols, swap_p_d0) != spec_phys_col(c2, scols, swap_p_d0),
        spec_col_devidx(first_col, c1, scols, dcols, swap_p_d0)
            != spec_col_devidx(first_col, c2, scols, dcols, swap_p_d0),
{
    let p1 = spec_phys_col(c1, scols, swap_p_d0);
    let p2 = spec_phys_col(c2, scols, swap_p_d0);
    assert(p1 != p2);
    assert(p1 < dcols && p2 < dcols);
    assert((first_col + p1) % dcols != (first_col + p2) % dcols) by (nonlinear_arith)
        requires
            first_col < dcols,
            p1 < dcols,
            p2 < dcols,
            p1 != p2,
    ;
}

/// Pure erasure-threshold specification matching `RaidzFailurePattern::from_failed_cols`.
pub open spec fn spec_erasure_recoverable(
    nparity: nat,
    num_failed: nat,
    all_distinct: bool,
    all_in_bounds: bool,
) -> bool {
    spec_valid_nparity(nparity)
        && num_failed <= nparity
        && all_distinct
        && all_in_bounds
}

/// Proves fail-closed threshold behavior and RAIDZ1 -> RAIDZ2 monotonicity.
pub proof fn lemma_erasure_threshold_monotonic(
    num_failed: nat,
    all_distinct: bool,
    all_in_bounds: bool,
)
    ensures
        num_failed > 2 ==> !spec_erasure_recoverable(2, num_failed, all_distinct, all_in_bounds),
        num_failed > 1 ==> !spec_erasure_recoverable(1, num_failed, all_distinct, all_in_bounds),
        spec_erasure_recoverable(1, num_failed, all_distinct, all_in_bounds)
            ==> spec_erasure_recoverable(2, num_failed, all_distinct, all_in_bounds),
{
}

pub struct MetaslabSpecState {
    pub total_bytes: nat,
    pub free_bytes: nat,
    pub alloc_bytes: nat,
    pub sector_size: nat,
    pub raidz_unit_sectors: nat,
}

pub open spec fn spec_metaslab_valid(st: MetaslabSpecState) -> bool {
    st.sector_size >= 512
        && st.raidz_unit_sectors >= 1
        && st.free_bytes + st.alloc_bytes == st.total_bytes
}

/// Pure specification of `MetaslabAllocator::align_asize` (`crates/moss-zfs/src/spacemap.rs`).
pub open spec fn spec_align_asize(
    req_bytes: nat,
    sector_size: nat,
    raidz_unit_sectors: nat,
) -> nat {
    let unit_bytes = sector_size * raidz_unit_sectors;
    if req_bytes == 0 {
        unit_bytes
    } else {
        ((((req_bytes + unit_bytes - 1) as nat) / unit_bytes) * unit_bytes) as nat
    }
}

/// Proves `MetaslabAllocator` alignment and byte-conservation across CoW allocation and free.
pub proof fn lemma_metaslab_align_and_conservation(
    st: MetaslabSpecState,
    req_bytes: nat,
    freed_bytes: nat,
)
    requires
        spec_metaslab_valid(st),
        spec_align_asize(req_bytes, st.sector_size, st.raidz_unit_sectors) <= st.free_bytes,
        freed_bytes <= st.alloc_bytes,
    ensures
        ({
            let aligned = spec_align_asize(req_bytes, st.sector_size, st.raidz_unit_sectors);
            let unit_bytes = st.sector_size * st.raidz_unit_sectors;
            let after_alloc = MetaslabSpecState {
                free_bytes: (st.free_bytes - aligned) as nat,
                alloc_bytes: st.alloc_bytes + aligned,
                ..st
            };
            let after_free = MetaslabSpecState {
                free_bytes: after_alloc.free_bytes + freed_bytes,
                alloc_bytes: (after_alloc.alloc_bytes - freed_bytes) as nat,
                ..after_alloc
            };
            aligned >= req_bytes
                && aligned >= unit_bytes
                && aligned % unit_bytes == 0
                && spec_metaslab_valid(after_alloc)
                && spec_metaslab_valid(after_free)
        }),
{
    let unit_bytes = st.sector_size * st.raidz_unit_sectors;
    assert(unit_bytes >= 512) by (nonlinear_arith)
        requires
            st.sector_size >= 512,
            st.raidz_unit_sectors >= 1,
            unit_bytes == st.sector_size * st.raidz_unit_sectors,
    ;
    if req_bytes == 0 {
        assert(unit_bytes % unit_bytes == 0) by (nonlinear_arith)
            requires
                unit_bytes >= 512,
        ;
    } else {
        lemma_div_mod_round_up(req_bytes, unit_bytes);
        let num = (req_bytes + unit_bytes - 1) as nat;
        let aligned = (num / unit_bytes) * unit_bytes;
        assert(aligned % unit_bytes == 0);
        assert(aligned >= req_bytes);
        assert(aligned >= unit_bytes) by (nonlinear_arith)
            requires
                req_bytes > 0,
                unit_bytes >= 512,
                aligned >= req_bytes,
                aligned % unit_bytes == 0,
        ;
    }
}

} // verus!
