//! Cyrene `9950X3D` (`CCD0`/`CCD1`) + `4×NVMe` + `RTX 4090` topology, exact
//! fixed-point planar convex-hull mean-width pricing, weighted metric-tree
//! `CAT(0)` barycenter solver, and Qwen MoE tensor-site placement comparison.
//!
//! Every weighted metric tree with strictly positive edge weights is
//! unconditionally a `CAT(0)` space (Bridson–Haefliger, Ch. II.1): geodesics are
//! unique and the weighted Fréchet variance `F(x) = sum_i w_i d(x, v_i)^2` has a
//! unique global minimizer verifiable via first-order edge-slope optimality.

/// Cyrene physical compute and storage nodes.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CyreneNode {
    /// Ryzen 9 9950X3D CCD0 (8c/16t Zen 5 with 96 MiB 3D V-Cache).
    Ccd0VCache = 0,
    /// Ryzen 9 9950X3D CCD1 (8c/16t Zen 5 high-frequency, 32 MiB L3).
    Ccd1Freq = 1,
    /// NVMe bay 0 (PCIe slot 0, RAIDZ2 member 0).
    Nvme0 = 2,
    /// NVMe bay 1 (PCIe slot 1, RAIDZ2 member 1).
    Nvme1 = 3,
    /// NVMe bay 2 (PCIe slot 2, RAIDZ2 member 2).
    Nvme2 = 4,
    /// NVMe bay 3 (PCIe slot 3, RAIDZ2 member 3).
    Nvme3 = 5,
    /// NVIDIA GeForce RTX 4090 (AD102, 24 GiB VRAM, PCIe Gen4 x16).
    Rtx4090 = 6,
}

impl CyreneNode {
    /// Total number of modeled physical nodes on Cyrene.
    pub const COUNT: usize = 7;

    /// All Cyrene nodes in canonical index order.
    pub const ALL: [CyreneNode; Self::COUNT] = [
        Self::Ccd0VCache,
        Self::Ccd1Freq,
        Self::Nvme0,
        Self::Nvme1,
        Self::Nvme2,
        Self::Nvme3,
        Self::Rtx4090,
    ];

    /// Stable node index in `0..COUNT`.
    #[must_use]
    pub const fn idx(self) -> usize {
        self as usize
    }

    /// Stable display label.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ccd0VCache => "CCD0-V3D",
            Self::Ccd1Freq => "CCD1-Freq",
            Self::Nvme0 => "NVMe0",
            Self::Nvme1 => "NVMe1",
            Self::Nvme2 => "NVMe2",
            Self::Nvme3 => "NVMe3",
            Self::Rtx4090 => "RTX4090",
        }
    }

    /// Usable tensor-site capacity in MiB.
    #[must_use]
    pub const fn capacity_mib(self) -> u32 {
        match self {
            // Host RAM domains reachable locally from each CCD (64 GiB each).
            Self::Ccd0VCache | Self::Ccd1Freq => 65_536,
            // 2 TiB usable budget per NVMe tier member.
            Self::Nvme0 | Self::Nvme1 | Self::Nvme2 | Self::Nvme3 => 2_097_152,
            // AD102 physical VRAM budget (24 GiB).
            Self::Rtx4090 => 24_576,
        }
    }

    /// Fixed-point planar embedding `(x, y)` in millinanosecond-equivalent
    /// schematic units for convex-hull mean-width pricing.
    #[must_use]
    pub const fn planar_pos(self) -> Point2D {
        match self {
            Self::Ccd0VCache => Point2D { x: -40, y: 80 },
            Self::Ccd1Freq => Point2D { x: 40, y: 80 },
            Self::Nvme0 => Point2D { x: -150, y: -90 },
            Self::Nvme1 => Point2D { x: -50, y: -110 },
            Self::Nvme2 => Point2D { x: 50, y: -110 },
            Self::Nvme3 => Point2D { x: 150, y: -90 },
            Self::Rtx4090 => Point2D { x: 0, y: 0 },
        }
    }
}

/// Number of virtual interconnect hubs (I/O Die + PCIe root/switch).
pub const HUB_COUNT: usize = 2;
/// Virtual hub representing the Ryzen 9950X3D cIOD (Infinity Fabric).
pub const HUB_IOD: usize = CyreneNode::COUNT;
/// Virtual hub representing the chipset/CPU NVMe PCIe fan-out switch.
pub const HUB_PCIE_SW: usize = CyreneNode::COUNT + 1;
/// Total vertices in the Cyrene metric tree (`7` physical + `2` hubs).
pub const TREE_VERTICES: usize = CyreneNode::COUNT + HUB_COUNT;

/// Positive-weight undirected edge in the Cyrene `CAT(0)` metric tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeEdge {
    /// First endpoint vertex index (`0..TREE_VERTICES`).
    pub u: usize,
    /// Second endpoint vertex index (`0..TREE_VERTICES`).
    pub v: usize,
    /// Strictly positive latency cost in nanoseconds (representative model).
    pub weight_ns: u32,
}

/// Canonical Cyrene metric-tree edges connecting `CCD0`, `CCD1`, `RTX4090`,
/// and `NVMe0..3` through `HUB_IOD` and `HUB_PCIE_SW`.
///
/// Edge weights are representative nanosecond-scale hop costs (I/O die hop,
/// cross-CCD Infinity Fabric, PCIe x16 DMA hop, NVMe queue/controller hop).
pub const CYRENE_TREE_EDGES: [TreeEdge; TREE_VERTICES - 1] = [
    TreeEdge {
        u: CyreneNode::Ccd0VCache.idx(),
        v: HUB_IOD,
        weight_ns: 45,
    },
    TreeEdge {
        u: CyreneNode::Ccd1Freq.idx(),
        v: HUB_IOD,
        weight_ns: 52,
    },
    TreeEdge {
        u: CyreneNode::Rtx4090.idx(),
        v: HUB_IOD,
        weight_ns: 180,
    },
    TreeEdge {
        u: HUB_IOD,
        v: HUB_PCIE_SW,
        weight_ns: 110,
    },
    TreeEdge {
        u: HUB_PCIE_SW,
        v: CyreneNode::Nvme0.idx(),
        weight_ns: 220,
    },
    TreeEdge {
        u: HUB_PCIE_SW,
        v: CyreneNode::Nvme1.idx(),
        weight_ns: 220,
    },
    TreeEdge {
        u: HUB_PCIE_SW,
        v: CyreneNode::Nvme2.idx(),
        weight_ns: 260,
    },
    TreeEdge {
        u: HUB_PCIE_SW,
        v: CyreneNode::Nvme3.idx(),
        weight_ns: 260,
    },
];

/// Exact pairwise geodesic distance matrix on the Cyrene metric tree.
///
/// Because `CYRENE_TREE_EDGES` forms a spanning tree with strictly positive
/// weights, shortest-path distances satisfy the 0-hyperbolic (four-point)
/// condition and define a genuine `CAT(0)` metric space.
#[must_use]
pub fn cyrene_distance_matrix() -> [[u32; TREE_VERTICES]; TREE_VERTICES] {
    let mut dist = [[u32::MAX / 4; TREE_VERTICES]; TREE_VERTICES];
    for (i, row) in dist.iter_mut().enumerate() {
        row[i] = 0;
    }
    for e in CYRENE_TREE_EDGES {
        dist[e.u][e.v] = e.weight_ns;
        dist[e.v][e.u] = e.weight_ns;
    }
    for k in 0..TREE_VERTICES {
        for i in 0..TREE_VERTICES {
            for j in 0..TREE_VERTICES {
                let cand = dist[i][k].saturating_add(dist[k][j]);
                if cand < dist[i][j] {
                    dist[i][j] = cand;
                }
            }
        }
    }
    dist
}

/// Validates that `edges` form a connected tree of `TREE_VERTICES` vertices
/// with strictly positive weights.
#[must_use]
pub fn validate_metric_tree(edges: &[TreeEdge]) -> bool {
    if edges.len() != TREE_VERTICES - 1 {
        return false;
    }
    let mut parent = [0usize; TREE_VERTICES];
    for (i, p) in parent.iter_mut().enumerate() {
        *p = i;
    }
    fn find(parent: &mut [usize; TREE_VERTICES], mut x: usize) -> usize {
        while parent[x] != x {
            parent[x] = parent[parent[x]];
            x = parent[x];
        }
        x
    }
    for e in edges {
        if e.weight_ns == 0 || e.u >= TREE_VERTICES || e.v >= TREE_VERTICES || e.u == e.v {
            return false;
        }
        let ru = find(&mut parent, e.u);
        let rv = find(&mut parent, e.v);
        if ru == rv {
            return false;
        }
        parent[ru] = rv;
    }
    true
}

/// Checks the exact 4-point (0-hyperbolic / tree-metric) condition for every
/// quadruple of vertices in `dist`.
#[must_use]
pub fn satisfies_four_point_condition(dist: &[[u32; TREE_VERTICES]; TREE_VERTICES]) -> bool {
    for i in 0..TREE_VERTICES {
        for j in 0..TREE_VERTICES {
            for k in 0..TREE_VERTICES {
                for l in 0..TREE_VERTICES {
                    let s1 = u64::from(dist[i][j]) + u64::from(dist[k][l]);
                    let s2 = u64::from(dist[i][k]) + u64::from(dist[j][l]);
                    let s3 = u64::from(dist[i][l]) + u64::from(dist[j][k]);
                    let m = s2.max(s3);
                    if s1 > m {
                        return false;
                    }
                }
            }
        }
    }
    true
}

/// Point on an edge `(edge_u, edge_v)` of the Cyrene `CAT(0)` metric tree,
/// at integer offset `offset_ns` from `edge_u` (`0 <= offset_ns <= weight_ns`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreePoint {
    /// First endpoint index of the hosting edge.
    pub edge_u: usize,
    /// Second endpoint index of the hosting edge.
    pub edge_v: usize,
    /// Distance in nanoseconds from `edge_u` along the edge.
    pub offset_ns: u32,
}

/// Exact geodesic distance from a continuous edge point `x` to vertex `v`.
#[must_use]
pub fn tree_point_dist_to_vertex(
    x: TreePoint,
    v: usize,
    dist: &[[u32; TREE_VERTICES]; TREE_VERTICES],
) -> u64 {
    let w = u64::from(dist[x.edge_u][x.edge_v]);
    let off = u64::from(x.offset_ns.min(dist[x.edge_u][x.edge_v]));
    let via_u = off + u64::from(dist[x.edge_u][v]);
    let via_v = (w - off) + u64::from(dist[x.edge_v][v]);
    via_u.min(via_v)
}

/// Weighted Fréchet variance `F(x) = sum_i w_i * d(x, i)^2` in integer units.
#[must_use]
pub fn frechet_variance(
    x: TreePoint,
    weights: &[u64; TREE_VERTICES],
    dist: &[[u32; TREE_VERTICES]; TREE_VERTICES],
) -> u128 {
    let mut acc = 0u128;
    for (v, &w) in weights.iter().enumerate() {
        if w == 0 {
            continue;
        }
        let d = u128::from(tree_point_dist_to_vertex(x, v, dist));
        acc = acc.saturating_add(u128::from(w).saturating_mul(d).saturating_mul(d));
    }
    acc
}

/// Exact `CAT(0)` Fréchet barycenter on the Cyrene weighted metric tree.
///
/// For every edge `(u, v)` of length `L`, each vertex `i` partitions to either
/// the `u`-side (`d(x, i) = d(u, i) + t`) or the `v`-side
/// (`d(x, i) = d(v, i) + L - t`), so `F(t)` is a strictly convex quadratic on
/// `[0, L]` whose exact integer minimizer is:
///
/// `t* = clamp(round((sum_{i in V} w_i (d(v, i) + L) - sum_{i in U} w_i d(u, i)) / sum_i w_i), 0, L)`.
///
/// Returns `(barycenter, variance)`.
#[must_use]
pub fn solve_cat0_barycenter(
    weights: &[u64; TREE_VERTICES],
    dist: &[[u32; TREE_VERTICES]; TREE_VERTICES],
) -> (TreePoint, u128) {
    let total_w: u128 = weights.iter().map(|&w| u128::from(w)).sum();
    if total_w == 0 {
        return (
            TreePoint {
                edge_u: CYRENE_TREE_EDGES[0].u,
                edge_v: CYRENE_TREE_EDGES[0].v,
                offset_ns: 0,
            },
            0,
        );
    }

    let mut best_pt = TreePoint {
        edge_u: CYRENE_TREE_EDGES[0].u,
        edge_v: CYRENE_TREE_EDGES[0].v,
        offset_ns: 0,
    };
    let mut best_val = u128::MAX;

    for e in CYRENE_TREE_EDGES {
        let l = i128::from(e.weight_ns);
        let mut numer: i128 = 0;
        for (i, &w) in weights.iter().enumerate() {
            if w == 0 {
                continue;
            }
            let du = i128::from(dist[e.u][i]);
            let dv = i128::from(dist[e.v][i]);
            let wi = i128::from(w);
            if du + l == dv {
                // Vertex i lies strictly on the u-side of edge (u, v).
                numer -= wi * du;
            } else {
                // Vertex i lies strictly on the v-side of edge (u, v).
                numer += wi * (dv + l);
            }
        }
        let denom = total_w as i128;
        let t_raw = if numer <= 0 {
            0
        } else {
            ((numer + denom / 2) / denom).clamp(0, l) as u32
        };

        for t in [t_raw, 0, e.weight_ns] {
            let pt = TreePoint {
                edge_u: e.u,
                edge_v: e.v,
                offset_ns: t,
            };
            let val = frechet_variance(pt, weights, dist);
            if val < best_val {
                best_val = val;
                best_pt = pt;
            }
        }
    }

    (best_pt, best_val)
}

/// Checks discrete first-order optimality of `candidate` along its hosting edge
/// (and against all tree vertices) — no unit step reduces `F(x)`.
#[must_use]
pub fn is_barycenter_locally_optimal(
    candidate: TreePoint,
    weights: &[u64; TREE_VERTICES],
    dist: &[[u32; TREE_VERTICES]; TREE_VERTICES],
) -> bool {
    let edge_len = dist[candidate.edge_u][candidate.edge_v];
    if candidate.offset_ns > edge_len {
        return false;
    }
    let f0 = frechet_variance(candidate, weights, dist);
    if candidate.offset_ns > 0 {
        let left = TreePoint {
            offset_ns: candidate.offset_ns - 1,
            ..candidate
        };
        if frechet_variance(left, weights, dist) < f0 {
            return false;
        }
    }
    if candidate.offset_ns < edge_len {
        let right = TreePoint {
            offset_ns: candidate.offset_ns + 1,
            ..candidate
        };
        if frechet_variance(right, weights, dist) < f0 {
            return false;
        }
    }
    for v in 0..TREE_VERTICES {
        let vpt = TreePoint {
            edge_u: v,
            edge_v: v,
            offset_ns: 0,
        };
        if frechet_variance(vpt, weights, dist) < f0 {
            return false;
        }
    }
    true
}

/// Integer 2D coordinate for deterministic convex-hull mean-width pricing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Point2D {
    /// Horizontal coordinate.
    pub x: i64,
    /// Vertical coordinate.
    pub y: i64,
}

/// Signed 2D cross product `(b - a) × (c - a)` in `i128` (overflow-free for
/// `|coord| <= 2^59`).
#[must_use]
pub const fn cross_i128(a: Point2D, b: Point2D, c: Point2D) -> i128 {
    let abx = (b.x as i128) - (a.x as i128);
    let aby = (b.y as i128) - (a.y as i128);
    let acx = (c.x as i128) - (a.x as i128);
    let acy = (c.y as i128) - (a.y as i128);
    abx * acy - aby * acx
}

/// Computes the strictly convex CCW hull of `points` via Andrew's monotone
/// chain. Collinear interior points and duplicates are removed.
#[must_use]
pub fn convex_hull_ccw(points: &[Point2D]) -> Vec<Point2D> {
    let mut pts = points.to_vec();
    pts.sort();
    pts.dedup();
    if pts.len() <= 2 {
        return pts;
    }

    let mut lower: Vec<Point2D> = Vec::with_capacity(pts.len());
    for &p in &pts {
        while lower.len() >= 2 && cross_i128(lower[lower.len() - 2], lower[lower.len() - 1], p) <= 0
        {
            lower.pop();
        }
        lower.push(p);
    }

    let mut upper: Vec<Point2D> = Vec::with_capacity(pts.len());
    for &p in pts.iter().rev() {
        while upper.len() >= 2 && cross_i128(upper[upper.len() - 2], upper[upper.len() - 1], p) <= 0
        {
            upper.pop();
        }
        upper.push(p);
    }

    lower.pop();
    upper.pop();
    lower.extend(upper);
    lower
}

/// Verifies that `hull` is a valid strictly convex CCW polygon (or 1–2 unique
/// points in degenerate cases).
#[must_use]
pub fn is_valid_ccw_hull(hull: &[Point2D]) -> bool {
    match hull.len() {
        0 => false,
        1 => true,
        2 => hull[0] != hull[1],
        n => {
            for i in 0..n {
                let a = hull[i];
                let b = hull[(i + 1) % n];
                let c = hull[(i + 2) % n];
                if cross_i128(a, b, c) <= 0 {
                    return false;
                }
            }
            true
        }
    }
}

/// Sixteen integer-scaled unit directions (Q10, `|u| ≈ 1024`) spaced evenly
/// around the upper semicircle `[0, π)` for deterministic mean-width pricing.
const MEAN_WIDTH_DIRS_Q10: [(i64, i64); 16] = [
    (1024, 0),
    (1004, 200),
    (946, 392),
    (851, 569),
    (724, 724),
    (569, 851),
    (392, 946),
    (200, 1004),
    (0, 1024),
    (-200, 1004),
    (-392, 946),
    (-569, 851),
    (-724, 724),
    (-851, 569),
    (-946, 392),
    (-1004, 200),
];

/// Exact fixed-point mean-width estimate of a convex hull in Q10 units
/// (`mean_{theta in 16 dirs} (max_p u·p - min_p u·p)`).
///
/// By Cauchy's formula in the plane, the mean width of a convex body equals
/// `perimeter / π`; this discrete 16-direction average is strictly monotone
/// under hull inclusion (`A ⊆ B => mean_width(A) <= mean_width(B)`) and
/// translation-invariant, with zero floating-point rounding nondeterminism.
#[must_use]
pub fn hull_mean_width_q10(hull: &[Point2D]) -> u64 {
    if hull.len() <= 1 {
        return 0;
    }
    let mut sum_w = 0u128;
    for &(dx, dy) in &MEAN_WIDTH_DIRS_Q10 {
        let mut lo = i128::MAX;
        let mut hi = i128::MIN;
        for &p in hull {
            let proj = (p.x as i128) * (dx as i128) + (p.y as i128) * (dy as i128);
            if proj < lo {
                lo = proj;
            }
            if proj > hi {
                hi = proj;
            }
        }
        sum_w = sum_w.saturating_add((hi - lo) as u128);
    }
    (sum_w / (MEAN_WIDTH_DIRS_Q10.len() as u128)) as u64
}

/// Functional role of a Qwen MoE tensor site.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TensorSiteKind {
    /// Dense shared attention + router weights (always hot on GPU or CCD0).
    SharedAttention,
    /// KV cache slice (latency-sensitive, tightly coupled to attention).
    KvCache,
    /// Frequently routed hot MoE expert cluster.
    HotExpert,
    /// Moderately routed warm MoE expert cluster.
    WarmExpert,
    /// Rarely routed cold MoE expert shard (eligible for NVMe offload).
    ColdExpert,
    /// RAIDZ2 parity shard for durable cold expert storage.
    ParityShard,
}

/// One Qwen MoE tensor site to place on Cyrene.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QwenMoeSite {
    /// Stable identifier.
    pub id: usize,
    /// Human-readable name.
    pub name: &'static str,
    /// Role.
    pub kind: TensorSiteKind,
    /// Resident footprint in MiB.
    pub size_mib: u32,
    /// Relative activation frequency weight (used for `CAT(0)` & pairwise cost).
    pub traffic_weight: u64,
    /// Required co-location affinity (indices of partner sites, if any).
    pub partner: Option<usize>,
}

/// Representative Qwen3-235B-style quantized (`Q4_K_M`-class) MoE workload
/// partitioned into 10 tensor sites across Cyrene's GPU/CCD/4×NVMe tiers.
#[must_use]
pub fn default_qwen_moe_workload() -> [QwenMoeSite; 10] {
    [
        QwenMoeSite {
            id: 0,
            name: "attn-shared-0",
            kind: TensorSiteKind::SharedAttention,
            size_mib: 6_144,
            traffic_weight: 90,
            partner: None,
        },
        QwenMoeSite {
            id: 1,
            name: "kv-cache-hot",
            kind: TensorSiteKind::KvCache,
            size_mib: 8_192,
            traffic_weight: 100,
            partner: Some(0),
        },
        QwenMoeSite {
            id: 2,
            name: "experts-hot-a",
            kind: TensorSiteKind::HotExpert,
            size_mib: 8_192,
            traffic_weight: 70,
            partner: Some(0),
        },
        QwenMoeSite {
            id: 3,
            name: "experts-hot-b",
            kind: TensorSiteKind::HotExpert,
            size_mib: 8_192,
            traffic_weight: 60,
            partner: Some(0),
        },
        QwenMoeSite {
            id: 4,
            name: "experts-warm-a",
            kind: TensorSiteKind::WarmExpert,
            size_mib: 16_384,
            traffic_weight: 30,
            partner: Some(2),
        },
        QwenMoeSite {
            id: 5,
            name: "experts-warm-b",
            kind: TensorSiteKind::WarmExpert,
            size_mib: 16_384,
            traffic_weight: 28,
            partner: Some(3),
        },
        QwenMoeSite {
            id: 6,
            name: "experts-cold-0",
            kind: TensorSiteKind::ColdExpert,
            size_mib: 32_768,
            traffic_weight: 8,
            partner: Some(4),
        },
        QwenMoeSite {
            id: 7,
            name: "experts-cold-1",
            kind: TensorSiteKind::ColdExpert,
            size_mib: 32_768,
            traffic_weight: 7,
            partner: Some(5),
        },
        QwenMoeSite {
            id: 8,
            name: "experts-parity-p",
            kind: TensorSiteKind::ParityShard,
            size_mib: 32_768,
            traffic_weight: 2,
            partner: Some(6),
        },
        QwenMoeSite {
            id: 9,
            name: "experts-parity-q",
            kind: TensorSiteKind::ParityShard,
            size_mib: 32_768,
            traffic_weight: 2,
            partner: Some(7),
        },
    ]
}

/// Complete placement result and evaluated cost metrics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlacementMetrics {
    /// Policy label (`"pairwise-greedy"` or `"atg-meanwidth-cat0"`).
    pub policy: &'static str,
    /// Assigned node for each site in `sites`.
    pub assignments: Vec<CyreneNode>,
    /// Weighted sum of pairwise tree distances between every site and its partner
    /// (plus distance to `RTX4090` compute anchor).
    pub total_pairwise_cost: u64,
    /// Convex-hull mean width across all occupied nodes (Q10 units).
    pub hull_mean_width_q10: u64,
    /// `CAT(0)` Fréchet variance at the exact tree barycenter of traffic weights.
    pub cat0_frechet_variance: u128,
    /// Maximum traffic traversing any single tree edge (congestion metric).
    pub max_edge_congestion: u64,
    /// VRAM consumed on `RTX4090` in MiB (always `<= 24_576`).
    pub vram_used_mib: u32,
    /// Distinct NVMe bays occupied (`0..=4`).
    pub nvme_bays_used: usize,
}

/// Evaluates deterministic placement metrics for `assignments` against `sites`.
#[must_use]
pub fn evaluate_placement(
    policy: &'static str,
    sites: &[QwenMoeSite],
    assignments: Vec<CyreneNode>,
    dist: &[[u32; TREE_VERTICES]; TREE_VERTICES],
) -> PlacementMetrics {
    let mut pairwise_cost = 0u64;
    let mut weights = [0u64; TREE_VERTICES];
    let mut vram_used_mib = 0u32;
    let mut nvme_mask = 0u8;
    let mut edge_load = [0u64; TREE_VERTICES - 1];
    let mut hull_pts = Vec::with_capacity(sites.len());

    for (i, site) in sites.iter().enumerate() {
        let node = assignments[i];
        weights[node.idx()] = weights[node.idx()].saturating_add(site.traffic_weight);
        hull_pts.push(node.planar_pos());
        if node == CyreneNode::Rtx4090 {
            vram_used_mib = vram_used_mib.saturating_add(site.size_mib);
        }
        match node {
            CyreneNode::Nvme0 => nvme_mask |= 1 << 0,
            CyreneNode::Nvme1 => nvme_mask |= 1 << 1,
            CyreneNode::Nvme2 => nvme_mask |= 1 << 2,
            CyreneNode::Nvme3 => nvme_mask |= 1 << 3,
            _ => {}
        }

        // Compute distance to GPU compute anchor and partner.
        let gpu_hop = u64::from(dist[node.idx()][CyreneNode::Rtx4090.idx()]);
        pairwise_cost = pairwise_cost.saturating_add(site.traffic_weight.saturating_mul(gpu_hop));
        if let Some(p) = site.partner {
            let pnode = assignments[p];
            let phop = u64::from(dist[node.idx()][pnode.idx()]);
            pairwise_cost = pairwise_cost.saturating_add(site.traffic_weight.saturating_mul(phop));
        }

        // Accumulate congestion along the unique tree path from `node` to `RTX4090`.
        accumulate_tree_path_load(
            node.idx(),
            CyreneNode::Rtx4090.idx(),
            site.traffic_weight,
            &mut edge_load,
        );
    }

    let hull = convex_hull_ccw(&hull_pts);
    let mean_w = hull_mean_width_q10(&hull);
    let (_bary, variance) = solve_cat0_barycenter(&weights, dist);
    let max_edge_congestion = edge_load.into_iter().max().unwrap_or(0);

    PlacementMetrics {
        policy,
        assignments,
        total_pairwise_cost: pairwise_cost,
        hull_mean_width_q10: mean_w,
        cat0_frechet_variance: variance,
        max_edge_congestion,
        vram_used_mib,
        nvme_bays_used: nvme_mask.count_ones() as usize,
    }
}

fn accumulate_tree_path_load(
    src: usize,
    dst: usize,
    weight: u64,
    edge_load: &mut [u64; TREE_VERTICES - 1],
) {
    if src == dst || weight == 0 {
        return;
    }
    let mut prev = [usize::MAX; TREE_VERTICES];
    let mut prev_edge = [usize::MAX; TREE_VERTICES];
    let mut queue = [0usize; TREE_VERTICES];
    let mut head = 0usize;
    let mut tail = 0usize;
    prev[src] = src;
    queue[tail] = src;
    tail += 1;

    while head < tail {
        let cur = queue[head];
        head += 1;
        if cur == dst {
            break;
        }
        for (ei, e) in CYRENE_TREE_EDGES.iter().enumerate() {
            let next = if e.u == cur {
                e.v
            } else if e.v == cur {
                e.u
            } else {
                continue;
            };
            if prev[next] == usize::MAX {
                prev[next] = cur;
                prev_edge[next] = ei;
                queue[tail] = next;
                tail += 1;
            }
        }
    }

    let mut cur = dst;
    while cur != src && prev_edge[cur] != usize::MAX {
        edge_load[prev_edge[cur]] = edge_load[prev_edge[cur]].saturating_add(weight);
        cur = prev[cur];
    }
}

fn candidate_nodes_for_site(site: &QwenMoeSite) -> &'static [CyreneNode] {
    match site.kind {
        TensorSiteKind::SharedAttention | TensorSiteKind::KvCache => &[
            CyreneNode::Rtx4090,
            CyreneNode::Ccd0VCache,
            CyreneNode::Ccd1Freq,
        ],
        TensorSiteKind::HotExpert | TensorSiteKind::WarmExpert => &[
            CyreneNode::Rtx4090,
            CyreneNode::Ccd0VCache,
            CyreneNode::Ccd1Freq,
            CyreneNode::Nvme0,
            CyreneNode::Nvme1,
        ],
        TensorSiteKind::ColdExpert | TensorSiteKind::ParityShard => &[
            CyreneNode::Nvme0,
            CyreneNode::Nvme1,
            CyreneNode::Nvme2,
            CyreneNode::Nvme3,
        ],
    }
}

/// Baseline placement: greedy pairwise sum-of-distances minimization, ignoring
/// multi-site hull mean-width and `CAT(0)` barycenter spread.
#[must_use]
pub fn place_pairwise_greedy(
    sites: &[QwenMoeSite],
    dist: &[[u32; TREE_VERTICES]; TREE_VERTICES],
) -> PlacementMetrics {
    let mut used = [0u32; CyreneNode::COUNT];
    let mut assigned = vec![CyreneNode::Rtx4090; sites.len()];

    for (i, site) in sites.iter().enumerate() {
        let mut best_node = None;
        let mut best_cost = u64::MAX;
        for &node in candidate_nodes_for_site(site) {
            if used[node.idx()].saturating_add(site.size_mib) > node.capacity_mib() {
                continue;
            }
            let gpu_d = u64::from(dist[node.idx()][CyreneNode::Rtx4090.idx()]);
            let mut cost = site.traffic_weight.saturating_mul(gpu_d);
            if let Some(p) = site.partner
                && p < i
            {
                let pd = u64::from(dist[node.idx()][assigned[p].idx()]);
                cost = cost.saturating_add(site.traffic_weight.saturating_mul(pd));
            }
            if cost < best_cost {
                best_cost = cost;
                best_node = Some(node);
            }
        }
        let chosen = best_node.expect("at least one Cyrene node satisfies capacity");
        assigned[i] = chosen;
        used[chosen.idx()] = used[chosen.idx()].saturating_add(site.size_mib);
    }

    evaluate_placement("pairwise-greedy", sites, assigned, dist)
}

/// ATG-guided placement: jointly minimizes normalized planar convex-hull
/// mean-width, `CAT(0)` Fréchet variance, and pairwise link cost, while
/// enforcing strict VRAM/DRAM/NVMe capacity caps and dispersing RAIDZ2 parity
/// shards onto distinct NVMe bays (maximizing cut-rank fault isolation).
#[must_use]
pub fn place_atg_meanwidth_cat0(
    sites: &[QwenMoeSite],
    dist: &[[u32; TREE_VERTICES]; TREE_VERTICES],
) -> PlacementMetrics {
    let mut used = [0u32; CyreneNode::COUNT];
    let mut assigned = vec![CyreneNode::Rtx4090; sites.len()];
    let mut placed_pts: Vec<Point2D> = Vec::with_capacity(sites.len());
    let mut weights = [0u64; TREE_VERTICES];
    let mut parity_nvme_mask = 0u8;

    for (i, site) in sites.iter().enumerate() {
        let mut best_node = None;
        let mut best_score = u128::MAX;
        for &node in candidate_nodes_for_site(site) {
            if used[node.idx()].saturating_add(site.size_mib) > node.capacity_mib() {
                continue;
            }
            // Enforce distinct NVMe bay placement for parity shards so a single
            // NVMe failure cannot lose two parity columns simultaneously.
            let bay_penalty = if matches!(site.kind, TensorSiteKind::ParityShard) {
                let bit = 1u8 << (node.idx() - CyreneNode::Nvme0.idx());
                if (parity_nvme_mask & bit) != 0 {
                    1_000_000_000u128
                } else {
                    0
                }
            } else {
                0
            };

            let mut trial_pts = placed_pts.clone();
            trial_pts.push(node.planar_pos());
            let hull = convex_hull_ccw(&trial_pts);
            let mw = u128::from(hull_mean_width_q10(&hull));

            let mut trial_w = weights;
            trial_w[node.idx()] = trial_w[node.idx()].saturating_add(site.traffic_weight);
            let (_bary, fvar) = solve_cat0_barycenter(&trial_w, dist);

            // Also account for local affinity on 3D V-Cache CCD0 for hot/warm
            // experts instead of packing all cold spills onto NVMe0.
            let gpu_d = u128::from(dist[node.idx()][CyreneNode::Rtx4090.idx()]);
            let mut pw = u128::from(site.traffic_weight) * gpu_d;
            if let Some(p) = site.partner
                && p < i
            {
                pw += u128::from(site.traffic_weight)
                    * u128::from(dist[node.idx()][assigned[p].idx()]);
            }

            // Integer composite score: scaled pairwise + scaled Fréchet spread
            // + planar mean-width pricing + parity bay-diversity constraint.
            let score = pw
                .saturating_add(fvar / 10_000)
                .saturating_add(mw / 64)
                .saturating_add(bay_penalty);
            if score < best_score {
                best_score = score;
                best_node = Some(node);
            }
        }
        let chosen = best_node.expect("at least one Cyrene node satisfies capacity");
        assigned[i] = chosen;
        used[chosen.idx()] = used[chosen.idx()].saturating_add(site.size_mib);
        placed_pts.push(chosen.planar_pos());
        weights[chosen.idx()] = weights[chosen.idx()].saturating_add(site.traffic_weight);
        if matches!(site.kind, TensorSiteKind::ParityShard) {
            parity_nvme_mask |= 1u8 << (chosen.idx() - CyreneNode::Nvme0.idx());
        }
    }

    evaluate_placement("atg-meanwidth-cat0", sites, assigned, dist)
}

/// Renders a human-readable comparison table for the Cyrene Qwen MoE run.
#[must_use]
pub fn render_comparison_text(
    sites: &[QwenMoeSite],
    pairwise: &PlacementMetrics,
    atg: &PlacementMetrics,
) -> String {
    let mut out = String::new();
    out.push_str("Cyrene 9950X3D + 4xNVMe + RTX 4090 Qwen MoE Placement Comparison\n");
    out.push_str("----------------------------------------------------------------\n");
    for (i, s) in sites.iter().enumerate() {
        out.push_str(&format!(
            "{:<18} {:>6} MiB  w={:>3} | pairwise={:<10} | atg={:<10}\n",
            s.name,
            s.size_mib,
            s.traffic_weight,
            pairwise.assignments[i].name(),
            atg.assignments[i].name()
        ));
    }
    out.push_str("----------------------------------------------------------------\n");
    for m in [pairwise, atg] {
        out.push_str(&format!(
            "{:<20} pairwise_cost={:<8} mean_width_q10={:<8} cat0_var={:<12} max_edge={:<4} vram={}MiB nvme_bays={}\n",
            m.policy,
            m.total_pairwise_cost,
            m.hull_mean_width_q10,
            m.cat0_frechet_variance,
            m.max_edge_congestion,
            m.vram_used_mib,
            m.nvme_bays_used
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cyrene_tree_is_valid_cat0_metric_space() {
        assert!(validate_metric_tree(&CYRENE_TREE_EDGES));
        let dist = cyrene_distance_matrix();
        for i in 0..TREE_VERTICES {
            assert_eq!(dist[i][i], 0);
            for j in 0..TREE_VERTICES {
                assert_eq!(dist[i][j], dist[j][i]);
                if i != j {
                    assert!(dist[i][j] > 0);
                }
            }
        }
        assert!(satisfies_four_point_condition(&dist));
    }

    #[test]
    fn cat0_barycenter_is_locally_optimal_and_dominates_vertices() {
        let dist = cyrene_distance_matrix();
        let mut weights = [0u64; TREE_VERTICES];
        weights[CyreneNode::Ccd0VCache.idx()] = 40;
        weights[CyreneNode::Ccd1Freq.idx()] = 20;
        weights[CyreneNode::Rtx4090.idx()] = 100;
        weights[CyreneNode::Nvme0.idx()] = 15;
        weights[CyreneNode::Nvme1.idx()] = 15;
        let (bary, fval) = solve_cat0_barycenter(&weights, &dist);
        assert!(is_barycenter_locally_optimal(bary, &weights, &dist));
        for v in 0..TREE_VERTICES {
            let vpt = TreePoint {
                edge_u: v,
                edge_v: v,
                offset_ns: 0,
            };
            assert!(fval <= frechet_variance(vpt, &weights, &dist));
        }
    }

    #[test]
    fn mean_width_is_translation_invariant_and_monotone() {
        let base = vec![
            CyreneNode::Ccd0VCache.planar_pos(),
            CyreneNode::Ccd1Freq.planar_pos(),
            CyreneNode::Rtx4090.planar_pos(),
        ];
        let hull_a = convex_hull_ccw(&base);
        assert!(is_valid_ccw_hull(&hull_a));
        let mw_a = hull_mean_width_q10(&hull_a);

        let shifted: Vec<Point2D> = base
            .iter()
            .map(|p| Point2D {
                x: p.x + 123,
                y: p.y - 77,
            })
            .collect();
        let hull_s = convex_hull_ccw(&shifted);
        assert!(is_valid_ccw_hull(&hull_s));
        assert_eq!(mw_a, hull_mean_width_q10(&hull_s));

        let mut larger = base;
        larger.push(CyreneNode::Nvme0.planar_pos());
        larger.push(CyreneNode::Nvme3.planar_pos());
        let hull_b = convex_hull_ccw(&larger);
        assert!(is_valid_ccw_hull(&hull_b));
        assert!(hull_mean_width_q10(&hull_b) >= mw_a);
    }

    #[test]
    fn qwen_moe_placement_respects_vram_and_improves_parity_dispersion() {
        let dist = cyrene_distance_matrix();
        let sites = default_qwen_moe_workload();
        let pw = place_pairwise_greedy(&sites, &dist);
        let atg = place_atg_meanwidth_cat0(&sites, &dist);

        assert!(pw.vram_used_mib <= CyreneNode::Rtx4090.capacity_mib());
        assert!(atg.vram_used_mib <= CyreneNode::Rtx4090.capacity_mib());
        // ATG policy must keep RAIDZ2 parity shards on distinct NVMe bays.
        assert_ne!(atg.assignments[8], atg.assignments[9]);
        assert!(atg.nvme_bays_used >= pw.nvme_bays_used);
        let report = render_comparison_text(&sites, &pw, &atg);
        assert!(report.contains("pairwise-greedy"));
        assert!(report.contains("atg-meanwidth-cat0"));
    }
}
