//! Exact integer 2D convex hull (Andrew's monotone chain) and rigorous
//! Cauchy mean-width pricing bounds (`w_bar(K) = Perimeter(K) / pi`).
//!
//! All orientation checks use exact `i128` cross products over bounded `i64`
//! coordinates (`|c| <= MAX_COORD`). Edge lengths and `1 / pi` divisions emit
//! certified Q16.16 lower/upper interval brackets — zero floating point.

use crate::AtgError;

/// Maximum permitted absolute coordinate magnitude (`2^30`).
///
/// Bounding coordinates to `[-2^30, 2^30]` guarantees that differences fit in
/// `[-2^31, 2^31]` and squared Euclidean distances fit well within `u64`/`u128`
/// even after Q16.16 left-shifting by 32 bits.
pub const MAX_COORD: i64 = 1i64 << 30;

/// Fixed-point shift used for perimeter and mean-width interval outputs.
pub const Q16_SHIFT: u32 = 16;

/// Rational lower bound for `pi * 10^9` (`3.141592653 < pi`).
const PI_LO_NUM: u128 = 3_141_592_653;
/// Rational upper bound for `pi * 10^9` (`pi < 3.141592654`).
const PI_HI_NUM: u128 = 3_141_592_654;
/// Denominator for `PI_LO_NUM` / `PI_HI_NUM`.
const PI_DEN: u128 = 1_000_000_000;

/// Planar point with exact integer (or caller-scaled fixed-point) coordinates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Point2D {
    /// Horizontal coordinate (`|x| <= MAX_COORD`).
    pub x: i64,
    /// Vertical coordinate (`|y| <= MAX_COORD`).
    pub y: i64,
}

impl Point2D {
    /// Validates coordinate bounds against [`MAX_COORD`].
    #[inline]
    pub const fn validate(self) -> Result<Self, AtgError> {
        if self.x < -MAX_COORD || self.x > MAX_COORD || self.y < -MAX_COORD || self.y > MAX_COORD {
            return Err(AtgError::CoordinateOutOfRange);
        }
        Ok(self)
    }

    /// Returns exact squared Euclidean distance in `u128` (overflow-free for
    /// validated points).
    #[inline]
    pub const fn dist_sq(self, other: Self) -> u128 {
        let dx = (self.x as i128) - (other.x as i128);
        let dy = (self.y as i128) - (other.y as i128);
        (dx * dx + dy * dy) as u128
    }
}

/// Exact `i128` signed 2D cross product `(a - o) x (b - o)`.
///
/// Positive for counter-clockwise turn, negative for clockwise, zero if collinear.
#[inline]
pub const fn orient(o: Point2D, a: Point2D, b: Point2D) -> i128 {
    let ax = (a.x as i128) - (o.x as i128);
    let ay = (a.y as i128) - (o.y as i128);
    let bx = (b.x as i128) - (o.x as i128);
    let by = (b.y as i128) - (o.y as i128);
    ax * by - ay * bx
}

/// Exact integer floor square root `floor(sqrt(n))` using Newton's method.
#[inline]
pub const fn isqrt_u128(n: u128) -> u128 {
    if n <= 1 {
        return n;
    }
    // Start at the smallest power-of-two upper bound `2^ceil(bit_len / 2)`.
    let bits = 128 - n.leading_zeros();
    let mut x = 1u128 << bits.div_ceil(2);
    loop {
        let next = (x + n / x) >> 1;
        if next >= x {
            return x;
        }
        x = next;
    }
}

/// Fixed-capacity counter-clockwise convex hull polygon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hull2D<const MAX_PTS: usize> {
    vertices: [Point2D; MAX_PTS],
    len: usize,
}

impl<const MAX_PTS: usize> Hull2D<MAX_PTS> {
    /// Returns the hull vertices in strict counter-clockwise order.
    #[inline]
    pub fn vertices(&self) -> &[Point2D] {
        &self.vertices[..self.len]
    }

    /// Number of extreme vertices on the hull boundary.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the hull contains no vertices.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Computes the strict counter-clockwise convex hull using Andrew's monotone chain.
///
/// Collinear interior points and duplicates are removed. Returns an error on
/// empty input, capacity overflow, or out-of-range coordinates.
pub fn convex_hull<const MAX_PTS: usize>(points: &[Point2D]) -> Result<Hull2D<MAX_PTS>, AtgError> {
    if points.is_empty() {
        return Err(AtgError::EmptyInput);
    }
    if points.len() > MAX_PTS {
        return Err(AtgError::CapacityExceeded);
    }

    let mut sorted = [Point2D::default(); MAX_PTS];
    let n = points.len();
    for (i, &p) in points.iter().enumerate() {
        sorted[i] = p.validate()?;
    }

    // Deterministic in-place insertion sort (lexicographical by x, then y).
    for i in 1..n {
        let key = sorted[i];
        let mut j = i;
        while j > 0 && sorted[j - 1] > key {
            sorted[j] = sorted[j - 1];
            j -= 1;
        }
        sorted[j] = key;
    }

    // Deduplicate identical points.
    let mut unique_len = 0usize;
    for i in 0..n {
        if unique_len == 0 || sorted[i] != sorted[unique_len - 1] {
            sorted[unique_len] = sorted[i];
            unique_len += 1;
        }
    }

    if unique_len <= 2 {
        return Ok(Hull2D {
            vertices: sorted,
            len: unique_len,
        });
    }

    let mut lower = [Point2D::default(); MAX_PTS];
    let mut l_len = 0usize;
    for &p in &sorted[..unique_len] {
        while l_len >= 2 && orient(lower[l_len - 2], lower[l_len - 1], p) <= 0 {
            l_len -= 1;
        }
        lower[l_len] = p;
        l_len += 1;
    }

    let mut upper = [Point2D::default(); MAX_PTS];
    let mut u_len = 0usize;
    for &p in sorted[..unique_len].iter().rev() {
        while u_len >= 2 && orient(upper[u_len - 2], upper[u_len - 1], p) <= 0 {
            u_len -= 1;
        }
        upper[u_len] = p;
        u_len += 1;
    }

    // Combine lower and upper chains without duplicating endpoints.
    let mut vertices = [Point2D::default(); MAX_PTS];
    let mut out = 0usize;
    let l_take = l_len.saturating_sub(1);
    let u_take = u_len.saturating_sub(1);
    for &p in &lower[..l_take] {
        vertices[out] = p;
        out += 1;
    }
    for &p in &upper[..u_take] {
        vertices[out] = p;
        out += 1;
    }

    // Degenerate collinear set collapses to the two extreme endpoints.
    if out < 2 {
        vertices[0] = sorted[0];
        vertices[1] = sorted[unique_len - 1];
        out = 2;
    }

    Ok(Hull2D { vertices, len: out })
}

/// Independent `#![forbid(unsafe_code)]` verifier confirming strict CCW
/// convexity of `hull` and that every point in `source` lies on or inside the
/// hull boundary.
pub fn verify_convex_hull<const MAX_PTS: usize>(
    hull: &Hull2D<MAX_PTS>,
    source: &[Point2D],
) -> Result<(), AtgError> {
    let v = hull.vertices();
    if v.is_empty() {
        return Err(AtgError::VerificationFailed);
    }
    for &p in v {
        p.validate()?;
    }
    if v.len() >= 3 {
        for i in 0..v.len() {
            let a = v[i];
            let b = v[(i + 1) % v.len()];
            let c = v[(i + 2) % v.len()];
            if orient(a, b, c) <= 0 {
                return Err(AtgError::VerificationFailed);
            }
        }
        for &p in source {
            p.validate()?;
            for i in 0..v.len() {
                if orient(v[i], v[(i + 1) % v.len()], p) < 0 {
                    return Err(AtgError::VerificationFailed);
                }
            }
        }
    }
    Ok(())
}

/// Certified Q16.16 interval bounds for perimeter and Cauchy mean width.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeanWidthBounds {
    /// Sound lower bound on `Perimeter(K) * 2^16`.
    pub perimeter_lo_q16: u128,
    /// Sound upper bound on `Perimeter(K) * 2^16`.
    pub perimeter_hi_q16: u128,
    /// Sound lower bound on `(Perimeter(K) / pi) * 2^16`.
    pub mean_width_lo_q16: u128,
    /// Sound upper bound on `(Perimeter(K) / pi) * 2^16`.
    pub mean_width_hi_q16: u128,
    /// Number of extreme vertices on the hull.
    pub vertex_count: usize,
}

/// Computes certified Q16.16 lower/upper bounds on the perimeter and Cauchy
/// mean width `Perimeter(K) / pi` of a convex hull.
///
/// For a single point (`len == 1`), both perimeter and mean width are `0`.
/// For a segment (`len == 2`), Cauchy's perimeter is `2 * length`.
pub fn mean_width_bounds<const MAX_PTS: usize>(
    hull: &Hull2D<MAX_PTS>,
) -> Result<MeanWidthBounds, AtgError> {
    let v = hull.vertices();
    if v.is_empty() {
        return Err(AtgError::EmptyInput);
    }
    if v.len() == 1 {
        return Ok(MeanWidthBounds {
            perimeter_lo_q16: 0,
            perimeter_hi_q16: 0,
            mean_width_lo_q16: 0,
            mean_width_hi_q16: 0,
            vertex_count: 1,
        });
    }

    let mut perim_lo = 0u128;
    let mut perim_hi = 0u128;
    for i in 0..v.len() {
        let a = v[i];
        let b = v[(i + 1) % v.len()];
        let d2 = a.dist_sq(b);
        let scaled = d2.checked_shl(Q16_SHIFT * 2).ok_or(AtgError::Overflow)?;
        let lo = isqrt_u128(scaled);
        let hi = if lo.checked_mul(lo) == Some(scaled) {
            lo
        } else {
            lo.checked_add(1).ok_or(AtgError::Overflow)?
        };
        perim_lo = perim_lo.checked_add(lo).ok_or(AtgError::Overflow)?;
        perim_hi = perim_hi.checked_add(hi).ok_or(AtgError::Overflow)?;
    }

    // Divide by rational bracket PI_LO_NUM / PI_DEN < pi < PI_HI_NUM / PI_DEN.
    let mw_lo_num = perim_lo.checked_mul(PI_DEN).ok_or(AtgError::Overflow)?;
    let mw_lo = mw_lo_num / PI_HI_NUM;

    let mw_hi_num = perim_hi.checked_mul(PI_DEN).ok_or(AtgError::Overflow)?;
    let mw_hi = mw_hi_num.div_ceil(PI_LO_NUM);

    Ok(MeanWidthBounds {
        perimeter_lo_q16: perim_lo,
        perimeter_hi_q16: perim_hi,
        mean_width_lo_q16: mw_lo,
        mean_width_hi_q16: mw_hi,
        vertex_count: v.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isqrt_u128_exact_and_boundaries() {
        for n in [0u128, 1, 2, 3, 4, 15, 16, 17, 1_000_000, u64::MAX as u128] {
            let r = isqrt_u128(n);
            assert!(r * r <= n);
            assert!((r + 1) * (r + 1) > n);
        }
        let max_sq = u64::MAX as u128 * u64::MAX as u128;
        assert_eq!(isqrt_u128(max_sq), u64::MAX as u128);
    }

    #[test]
    fn convex_hull_unit_square_and_mean_width() {
        let s = 1000i64;
        let pts = [
            Point2D { x: 0, y: 0 },
            Point2D { x: s, y: 0 },
            Point2D { x: s, y: s },
            Point2D { x: 0, y: s },
            // Interior & collinear boundary & duplicate points must be dropped.
            Point2D { x: s / 2, y: s / 2 },
            Point2D { x: s / 2, y: 0 },
            Point2D { x: 0, y: 0 },
        ];
        let hull = convex_hull::<16>(&pts).unwrap();
        assert_eq!(hull.len(), 4);
        verify_convex_hull(&hull, &pts).unwrap();

        let b = mean_width_bounds(&hull).unwrap();
        let expected_perim = (4 * s as u128) << Q16_SHIFT;
        assert_eq!(b.perimeter_lo_q16, expected_perim);
        assert_eq!(b.perimeter_hi_q16, expected_perim);
        // 4000 / pi ≈ 1273.2395
        let lo_int = b.mean_width_lo_q16 >> Q16_SHIFT;
        let hi_int = b.mean_width_hi_q16 >> Q16_SHIFT;
        assert_eq!(lo_int, 1273);
        assert_eq!(hi_int, 1273);
        assert!(b.mean_width_lo_q16 <= b.mean_width_hi_q16);
    }

    #[test]
    fn degenerate_and_error_cases() {
        assert_eq!(convex_hull::<8>(&[]), Err(AtgError::EmptyInput));
        let single = [Point2D { x: 5, y: -3 }];
        let h1 = convex_hull::<8>(&single).unwrap();
        assert_eq!(h1.len(), 1);
        assert_eq!(mean_width_bounds(&h1).unwrap().mean_width_hi_q16, 0);

        let collinear = [
            Point2D { x: 0, y: 0 },
            Point2D { x: 10, y: 10 },
            Point2D { x: 20, y: 20 },
        ];
        let h2 = convex_hull::<8>(&collinear).unwrap();
        assert_eq!(h2.len(), 2);
        verify_convex_hull(&h2, &collinear).unwrap();

        let bad = [Point2D {
            x: MAX_COORD + 1,
            y: 0,
        }];
        assert_eq!(convex_hull::<8>(&bad), Err(AtgError::CoordinateOutOfRange));
    }
}
