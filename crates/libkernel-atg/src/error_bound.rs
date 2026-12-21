//! Checked two-component fixed-point error bounds (`eps_stat + eps_approx`).
//!
//! Parameterized by binary fractional precision `Q` (`1 <= Q <= 30`), every
//! component represents `value / 2^Q`. All operations use checked arithmetic
//! and budget checks fail closed on overflow.

use crate::AtgError;

/// Two-component non-negative fixed-point error bound scaled by `2^Q`.
///
/// Separates irreducible statistical/discretization error (`eps_stat`) from
/// algorithmic approximation error (`eps_approx`). Total error is bounded by
/// `eps_stat + eps_approx`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TwoErrorBound<const Q: u32> {
    eps_stat: u64,
    eps_approx: u64,
}

impl<const Q: u32> TwoErrorBound<Q> {
    /// Validates the compile-time precision parameter `Q` (`1..=30`).
    #[inline]
    pub const fn validate_precision() -> Result<(), AtgError> {
        if Q == 0 || Q > 30 {
            return Err(AtgError::InvalidPrecision);
        }
        Ok(())
    }

    /// Fixed-point unit `1.0` represented as `1 << Q`.
    #[inline]
    pub const fn unit() -> u64 {
        if Q >= 64 { 0 } else { 1u64 << Q }
    }

    /// Constructs a validated two-error bound.
    #[inline]
    pub const fn new(eps_stat: u64, eps_approx: u64) -> Result<Self, AtgError> {
        if Q == 0 || Q > 30 {
            return Err(AtgError::InvalidPrecision);
        }
        Ok(Self {
            eps_stat,
            eps_approx,
        })
    }

    /// Constructs the zero error bound `(0, 0)`.
    #[inline]
    pub const fn zero() -> Self {
        Self {
            eps_stat: 0,
            eps_approx: 0,
        }
    }

    /// Returns the statistical/discretization error component (scaled by `2^Q`).
    #[inline]
    pub const fn eps_stat(self) -> u64 {
        self.eps_stat
    }

    /// Returns the algorithmic approximation error component (scaled by `2^Q`).
    #[inline]
    pub const fn eps_approx(self) -> u64 {
        self.eps_approx
    }

    /// Returns the combined bound `eps_stat + eps_approx`, or `None` on overflow.
    #[inline]
    pub const fn total(self) -> Option<u64> {
        self.eps_stat.checked_add(self.eps_approx)
    }

    /// Composes two bounds sequentially by summing both components (triangle inequality).
    #[inline]
    pub const fn add(self, other: Self) -> Option<Self> {
        let eps_stat = match self.eps_stat.checked_add(other.eps_stat) {
            Some(v) => v,
            None => return None,
        };
        let eps_approx = match self.eps_approx.checked_add(other.eps_approx) {
            Some(v) => v,
            None => return None,
        };
        Some(Self {
            eps_stat,
            eps_approx,
        })
    }

    /// Composes two parallel branches sharing a sample budget: takes
    /// `max(eps_stat)` and sums `eps_approx`.
    #[inline]
    pub const fn compose_parallel(self, other: Self) -> Option<Self> {
        let eps_stat = if self.eps_stat >= other.eps_stat {
            self.eps_stat
        } else {
            other.eps_stat
        };
        let eps_approx = match self.eps_approx.checked_add(other.eps_approx) {
            Some(v) => v,
            None => return None,
        };
        Some(Self {
            eps_stat,
            eps_approx,
        })
    }

    /// Returns the component-wise upper envelope `(max(stat), max(approx))`.
    #[inline]
    pub const fn max_component(self, other: Self) -> Self {
        let eps_stat = if self.eps_stat >= other.eps_stat {
            self.eps_stat
        } else {
            other.eps_stat
        };
        let eps_approx = if self.eps_approx >= other.eps_approx {
            self.eps_approx
        } else {
            other.eps_approx
        };
        Self {
            eps_stat,
            eps_approx,
        }
    }

    /// Scales both components down by `2^shift` using ceiling rounding so the
    /// resulting bound remains a valid over-approximation.
    #[inline]
    pub const fn ceil_div_pow2(self, shift: u32) -> Self {
        if shift == 0 {
            return self;
        }
        if shift >= 64 {
            return Self {
                eps_stat: if self.eps_stat == 0 { 0 } else { 1 },
                eps_approx: if self.eps_approx == 0 { 0 } else { 1 },
            };
        }
        let mask = (1u64 << shift) - 1;
        let round_stat = if (self.eps_stat & mask) != 0 { 1 } else { 0 };
        let round_approx = if (self.eps_approx & mask) != 0 { 1 } else { 0 };
        Self {
            eps_stat: (self.eps_stat >> shift) + round_stat,
            eps_approx: (self.eps_approx >> shift) + round_approx,
        }
    }

    /// Returns `true` if `self` is component-wise `>=` `other`.
    #[inline]
    pub const fn dominates(self, other: Self) -> bool {
        self.eps_stat >= other.eps_stat && self.eps_approx >= other.eps_approx
    }

    /// Fail-closed budget test: returns `true` if `eps_stat + eps_approx > budget`
    /// OR if the sum overflows `u64`.
    #[inline]
    pub const fn exceeds_budget(self, budget: u64) -> bool {
        match self.total() {
            Some(total) => total > budget,
            None => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precision_validation_and_arithmetic() {
        assert_eq!(
            TwoErrorBound::<0>::new(1, 2),
            Err(AtgError::InvalidPrecision)
        );
        assert_eq!(
            TwoErrorBound::<31>::new(1, 2),
            Err(AtgError::InvalidPrecision)
        );

        let a = TwoErrorBound::<16>::new(100, 250).unwrap();
        let b = TwoErrorBound::<16>::new(40, 50).unwrap();
        let sum = a.add(b).unwrap();
        assert_eq!(sum.eps_stat(), 140);
        assert_eq!(sum.eps_approx(), 300);
        assert_eq!(sum.total(), Some(440));
        assert!(sum.dominates(a));
        assert!(sum.dominates(b));
        assert!(!sum.exceeds_budget(440));
        assert!(sum.exceeds_budget(439));

        let par = a.compose_parallel(b).unwrap();
        assert_eq!(par.eps_stat(), 100);
        assert_eq!(par.eps_approx(), 300);

        // Overflow fails closed as exceeding any budget.
        let huge = TwoErrorBound::<16>::new(u64::MAX, 1).unwrap();
        assert_eq!(huge.total(), None);
        assert!(huge.exceeds_budget(u64::MAX));
        assert_eq!(huge.add(b), None);

        // Ceiling division preserves sound over-approximation.
        let c = TwoErrorBound::<16>::new(9, 8).unwrap().ceil_div_pow2(2);
        assert_eq!(c.eps_stat(), 3);
        assert_eq!(c.eps_approx(), 2);
    }
}
