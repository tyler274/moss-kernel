//! Tristate numbers (`Tnum`) and sound signed/unsigned 32/64-bit interval bounds (`RegBounds`).

use crate::isa::{
    BPF_ADD, BPF_AND, BPF_ARSH, BPF_DIV, BPF_JEQ, BPF_JGE, BPF_JGT, BPF_JLE, BPF_JLT, BPF_JNE,
    BPF_JSGE, BPF_JSGT, BPF_JSLE, BPF_JSLT, BPF_LSH, BPF_MOD, BPF_MOV, BPF_MUL, BPF_NEG, BPF_OR,
    BPF_RSH, BPF_SUB, BPF_XOR,
};

/// Tristate bit-tracking number: bit `i` is unknown if `mask[i] == 1`, otherwise equals `value[i]`.
///
/// Invariant: `value & mask == 0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tnum {
    /// Known 1-bits (`0` wherever `mask` is `1`).
    pub value: u64,
    /// Unknown bit mask (`1` where the bit may be either `0` or `1`).
    pub mask: u64,
}

impl Default for Tnum {
    fn default() -> Self {
        Self::unknown()
    }
}

impl Tnum {
    /// Construct a constant tristate number representing exactly `value`.
    #[inline]
    pub const fn constant(value: u64) -> Self {
        Self { value, mask: 0 }
    }

    /// Construct a completely unknown tristate number representing all `u64` values.
    #[inline]
    pub const fn unknown() -> Self {
        Self {
            value: 0,
            mask: u64::MAX,
        }
    }

    /// Construct a validated tristate number, returning `None` if `value & mask != 0`.
    #[inline]
    pub const fn new_checked(value: u64, mask: u64) -> Option<Self> {
        if (value & mask) != 0 {
            None
        } else {
            Some(Self { value, mask })
        }
    }

    /// Construct the tightest tristate hull containing every value in `[min, max]`.
    pub const fn range(min: u64, max: u64) -> Self {
        if min > max {
            return Self::unknown();
        }
        let chi = min ^ max;
        if chi == 0 {
            return Self::constant(min);
        }
        // Highest differing bit determines the mask of all lower bits.
        let fls = 64 - chi.leading_zeros();
        let delta = if fls >= 64 {
            u64::MAX
        } else {
            (1u64 << fls) - 1
        };
        Self {
            value: min & !delta,
            mask: delta,
        }
    }

    /// Check the canonical invariant `value & mask == 0`.
    #[inline]
    pub const fn is_well_formed(self) -> bool {
        (self.value & self.mask) == 0
    }

    /// True if all 64 bits are known.
    #[inline]
    pub const fn is_const(self) -> bool {
        self.mask == 0
    }

    /// True if all 64 bits are unknown.
    #[inline]
    pub const fn is_unknown(self) -> bool {
        self.mask == u64::MAX && self.value == 0
    }

    /// True if concrete value `x` is represented by this tristate number.
    #[inline]
    pub const fn contains(self, x: u64) -> bool {
        (x & !self.mask) == self.value
    }

    /// Smallest unsigned value possibly represented by this tristate number.
    #[inline]
    pub const fn min_val(self) -> u64 {
        self.value
    }

    /// Largest unsigned value possibly represented by this tristate number.
    #[inline]
    pub const fn max_val(self) -> u64 {
        self.value | self.mask
    }

    /// Sound 64-bit wrapping addition (exact Linux kernel `tnum_add`).
    #[inline]
    pub const fn add(self, rhs: Self) -> Self {
        let sm = self.mask.wrapping_add(rhs.mask);
        let sv = self.value.wrapping_add(rhs.value);
        let sigma = sm.wrapping_add(sv);
        let chi = sigma ^ sv;
        let mu = chi | self.mask | rhs.mask;
        Self {
            value: sv & !mu,
            mask: mu,
        }
    }

    /// Sound 64-bit wrapping subtraction (exact Linux kernel `tnum_sub`).
    #[inline]
    pub const fn sub(self, rhs: Self) -> Self {
        let dv = self.value.wrapping_sub(rhs.value);
        let alpha = dv.wrapping_add(self.mask);
        let beta = dv.wrapping_sub(rhs.mask);
        let chi = alpha ^ beta;
        let mu = chi | self.mask | rhs.mask;
        Self {
            value: dv & !mu,
            mask: mu,
        }
    }

    /// Sound two's-complement negation.
    #[inline]
    pub const fn neg(self) -> Self {
        Self::constant(0).sub(self)
    }

    /// Sound bitwise AND.
    #[inline]
    pub const fn and(self, rhs: Self) -> Self {
        let alpha = self.value | self.mask;
        let beta = rhs.value | rhs.mask;
        let v = self.value & rhs.value;
        Self {
            value: v,
            mask: alpha & beta & !v,
        }
    }

    /// Sound bitwise OR.
    #[inline]
    pub const fn or(self, rhs: Self) -> Self {
        let v = self.value | rhs.value;
        let mu = self.mask | rhs.mask;
        Self {
            value: v,
            mask: mu & !v,
        }
    }

    /// Sound bitwise XOR.
    #[inline]
    pub const fn xor(self, rhs: Self) -> Self {
        let v = self.value ^ rhs.value;
        let mu = self.mask | rhs.mask;
        Self {
            value: v & !mu,
            mask: mu,
        }
    }

    /// Sound logical left shift by a known shift amount.
    #[inline]
    pub const fn lsh(self, shift: u32) -> Self {
        if shift >= 64 {
            Self::constant(0)
        } else {
            Self {
                value: self.value << shift,
                mask: self.mask << shift,
            }
        }
    }

    /// Sound logical right shift by a known shift amount.
    #[inline]
    pub const fn rsh(self, shift: u32) -> Self {
        if shift >= 64 {
            Self::constant(0)
        } else {
            Self {
                value: self.value >> shift,
                mask: self.mask >> shift,
            }
        }
    }

    /// Sound arithmetic right shift by a known shift amount.
    #[inline]
    pub const fn arsh(self, shift: u32) -> Self {
        if shift == 0 {
            return self;
        }
        let s = if shift >= 64 { 63 } else { shift };
        let value = ((self.value as i64) >> s) as u64;
        let mask = ((self.mask as i64) >> s) as u64;
        Self {
            value: value & !mask,
            mask,
        }
    }

    /// Zero-extend the low 32 bits to 64 bits.
    #[inline]
    pub const fn zext32(self) -> Self {
        Self {
            value: self.value & 0xFFFF_FFFF,
            mask: self.mask & 0xFFFF_FFFF,
        }
    }

    /// Sound sign-extension from `bits` (`8`, `16`, or `32`) to 64 bits.
    pub const fn movsx(self, bits: u16) -> Self {
        match bits {
            8 => {
                let low_v = self.value & 0xFF;
                let low_m = self.mask & 0xFF;
                let sign_bit = 1u64 << 7;
                if (low_m & sign_bit) != 0 {
                    // Sign bit unknown: upper 56 bits are unknown.
                    Self {
                        value: low_v,
                        mask: low_m | !0xFF,
                    }
                } else if (low_v & sign_bit) != 0 {
                    Self {
                        value: low_v | !0xFF,
                        mask: low_m,
                    }
                } else {
                    Self {
                        value: low_v,
                        mask: low_m,
                    }
                }
            }
            16 => {
                let low_v = self.value & 0xFFFF;
                let low_m = self.mask & 0xFFFF;
                let sign_bit = 1u64 << 15;
                if (low_m & sign_bit) != 0 {
                    Self {
                        value: low_v,
                        mask: low_m | !0xFFFF,
                    }
                } else if (low_v & sign_bit) != 0 {
                    Self {
                        value: low_v | !0xFFFF,
                        mask: low_m,
                    }
                } else {
                    Self {
                        value: low_v,
                        mask: low_m,
                    }
                }
            }
            32 => {
                let low_v = self.value & 0xFFFF_FFFF;
                let low_m = self.mask & 0xFFFF_FFFF;
                let sign_bit = 1u64 << 31;
                if (low_m & sign_bit) != 0 {
                    Self {
                        value: low_v,
                        mask: low_m | !0xFFFF_FFFF,
                    }
                } else if (low_v & sign_bit) != 0 {
                    Self {
                        value: low_v | !0xFFFF_FFFF,
                        mask: low_m,
                    }
                } else {
                    Self {
                        value: low_v,
                        mask: low_m,
                    }
                }
            }
            _ => self,
        }
    }

    /// Sound bitwise intersection (meet). Returns `None` if known bits contradict.
    #[inline]
    pub const fn intersect(self, other: Self) -> Option<Self> {
        let v = self.value | other.value;
        let mu = self.mask & other.mask;
        if (v & mu) != 0 {
            return None;
        }
        // Check known-0 vs known-1 disagreement.
        let both_known = !(self.mask | other.mask);
        if ((self.value ^ other.value) & both_known) != 0 {
            return None;
        }
        Some(Self { value: v, mask: mu })
    }

    /// Sound bitwise union (join) over-approximating `self` and `other`.
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        let diff = self.value ^ other.value;
        let mu = self.mask | other.mask | diff;
        Self {
            value: self.value & !mu,
            mask: mu,
        }
    }

    /// True if every value represented by `self` is also represented by `other`.
    #[inline]
    pub const fn is_subset_of(self, other: Self) -> bool {
        (self.mask & !other.mask) == 0 && (self.value & !other.mask) == other.value
    }
}

/// Signed and unsigned 32-bit and 64-bit interval bounds paired with a [`Tnum`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegBounds {
    /// Tristate bit-level knowledge.
    pub var_off: Tnum,
    /// Minimum unsigned 64-bit value.
    pub umin_value: u64,
    /// Maximum unsigned 64-bit value.
    pub umax_value: u64,
    /// Minimum signed 64-bit value.
    pub smin_value: i64,
    /// Maximum signed 64-bit value.
    pub smax_value: i64,
    /// Minimum unsigned 32-bit value.
    pub u32_min_value: u32,
    /// Maximum unsigned 32-bit value.
    pub u32_max_value: u32,
    /// Minimum signed 32-bit value.
    pub s32_min_value: i32,
    /// Maximum signed 32-bit value.
    pub s32_max_value: i32,
}

impl Default for RegBounds {
    fn default() -> Self {
        Self::unknown()
    }
}

impl RegBounds {
    /// Bounds representing a single exact 64-bit constant.
    #[inline]
    pub const fn constant(v: u64) -> Self {
        Self {
            var_off: Tnum::constant(v),
            umin_value: v,
            umax_value: v,
            smin_value: v as i64,
            smax_value: v as i64,
            u32_min_value: v as u32,
            u32_max_value: v as u32,
            s32_min_value: (v as u32) as i32,
            s32_max_value: (v as u32) as i32,
        }
    }

    /// Top element representing all possible 64-bit values.
    #[inline]
    pub const fn unknown() -> Self {
        Self {
            var_off: Tnum::unknown(),
            umin_value: 0,
            umax_value: u64::MAX,
            smin_value: i64::MIN,
            smax_value: i64::MAX,
            u32_min_value: 0,
            u32_max_value: u32::MAX,
            s32_min_value: i32::MIN,
            s32_max_value: i32::MAX,
        }
    }

    /// Construct bounds for an unsigned 64-bit interval `[min, max]`.
    pub fn from_u64_range(min: u64, max: u64) -> Self {
        if min > max {
            return Self::unknown();
        }
        let mut b = Self::unknown();
        b.umin_value = min;
        b.umax_value = max;
        b.var_off = Tnum::range(min, max);
        let _ = b.sync_bounds();
        b
    }

    /// Construct bounds for a signed 64-bit interval `[min, max]`.
    pub fn from_s64_range(min: i64, max: i64) -> Self {
        if min > max {
            return Self::unknown();
        }
        let mut b = Self::unknown();
        b.smin_value = min;
        b.smax_value = max;
        let _ = b.sync_bounds();
        b
    }

    /// Construct bounds from a [`Tnum`], deriving tight interval bounds.
    pub fn from_tnum(t: Tnum) -> Self {
        let mut b = Self::unknown();
        b.var_off = t;
        let _ = b.sync_bounds();
        b
    }

    /// Check internal consistency of `var_off` and all interval min/max pairs.
    #[inline]
    pub const fn is_well_formed(&self) -> bool {
        self.var_off.is_well_formed()
            && self.umin_value <= self.umax_value
            && self.smin_value <= self.smax_value
            && self.u32_min_value <= self.u32_max_value
            && self.s32_min_value <= self.s32_max_value
    }

    /// True if concrete 64-bit value `x` satisfies all tracked constraints.
    #[inline]
    pub const fn contains(&self, x: u64) -> bool {
        let sx = x as i64;
        let x32 = x as u32;
        let sx32 = x32 as i32;
        self.var_off.contains(x)
            && x >= self.umin_value
            && x <= self.umax_value
            && sx >= self.smin_value
            && sx <= self.smax_value
            && x32 >= self.u32_min_value
            && x32 <= self.u32_max_value
            && sx32 >= self.s32_min_value
            && sx32 <= self.s32_max_value
    }

    /// True if this bound represents a single known constant value.
    #[inline]
    pub const fn as_const(&self) -> Option<u64> {
        if self.var_off.is_const() {
            Some(self.var_off.value)
        } else if self.umin_value == self.umax_value {
            Some(self.umin_value)
        } else if self.smin_value == self.smax_value {
            Some(self.smin_value as u64)
        } else {
            None
        }
    }

    /// Mutually refine `var_off`, u64, s64, u32, and s32 bounds. Returns `false` if empty/contradictory.
    pub fn sync_bounds(&mut self) -> bool {
        if !self.var_off.is_well_formed() {
            return false;
        }
        // Two passes suffice for convergence between tnum and signed/unsigned bounds.
        for _ in 0..2 {
            // 1. Tighten u64 from tnum.
            self.umin_value = self.umin_value.max(self.var_off.min_val());
            self.umax_value = self.umax_value.min(self.var_off.max_val());
            if self.umin_value > self.umax_value {
                return false;
            }
            // 2. Tighten s64 from u64 when range does not cross the sign bit.
            if ((self.umin_value as i64) >= 0 && (self.umax_value as i64) >= 0)
                || ((self.umin_value as i64) < 0 && (self.umax_value as i64) < 0)
            {
                self.smin_value = self.smin_value.max(self.umin_value as i64);
                self.smax_value = self.smax_value.min(self.umax_value as i64);
            }
            if self.smin_value > self.smax_value {
                return false;
            }
            // 3. Tighten u64 from s64 when signed range does not cross zero.
            if self.smin_value >= 0 || self.smax_value < 0 {
                self.umin_value = self.umin_value.max(self.smin_value as u64);
                self.umax_value = self.umax_value.min(self.smax_value as u64);
            }
            if self.umin_value > self.umax_value {
                return false;
            }
            // 4. Tighten s64 from tnum when sign bit is known.
            let sign_mask = 1u64 << 63;
            if (self.var_off.mask & sign_mask) == 0 {
                self.smin_value = self.smin_value.max(self.var_off.min_val() as i64);
                self.smax_value = self.smax_value.min(self.var_off.max_val() as i64);
            }
            if self.smin_value > self.smax_value {
                return false;
            }
            // 5. Tighten tnum from u64 hull.
            let hull = Tnum::range(self.umin_value, self.umax_value);
            let Some(inter) = self.var_off.intersect(hull) else {
                return false;
            };
            self.var_off = inter;
            // 6. Sync 32-bit bounds from low 32 bits of tnum and 64-bit bounds when upper 32 bits match.
            let t32_min = (self.var_off.value & 0xFFFF_FFFF) as u32;
            let t32_max = ((self.var_off.value | self.var_off.mask) & 0xFFFF_FFFF) as u32;
            self.u32_min_value = self.u32_min_value.max(t32_min);
            self.u32_max_value = self.u32_max_value.min(t32_max);
            if (self.umin_value >> 32) == (self.umax_value >> 32) {
                self.u32_min_value = self.u32_min_value.max(self.umin_value as u32);
                self.u32_max_value = self.u32_max_value.min(self.umax_value as u32);
            }
            if self.u32_min_value > self.u32_max_value {
                return false;
            }
            if ((self.u32_min_value as i32) >= 0 && (self.u32_max_value as i32) >= 0)
                || ((self.u32_min_value as i32) < 0 && (self.u32_max_value as i32) < 0)
            {
                self.s32_min_value = self.s32_min_value.max(self.u32_min_value as i32);
                self.s32_max_value = self.s32_max_value.min(self.u32_max_value as i32);
            }
            if self.s32_min_value > self.s32_max_value {
                return false;
            }
            if self.s32_min_value >= 0 || self.s32_max_value < 0 {
                self.u32_min_value = self.u32_min_value.max(self.s32_min_value as u32);
                self.u32_max_value = self.u32_max_value.min(self.s32_max_value as u32);
            }
            if self.u32_min_value > self.u32_max_value {
                return false;
            }
            // If u64 is a singleton, lock all fields.
            if self.umin_value == self.umax_value {
                *self = Self::constant(self.umin_value);
                return true;
            }
        }
        true
    }

    /// Sound join (least upper bound) for merging abstract states at CFG join points.
    pub const fn join(&self, other: &Self) -> Self {
        Self {
            var_off: self.var_off.union(other.var_off),
            umin_value: if self.umin_value < other.umin_value {
                self.umin_value
            } else {
                other.umin_value
            },
            umax_value: if self.umax_value > other.umax_value {
                self.umax_value
            } else {
                other.umax_value
            },
            smin_value: if self.smin_value < other.smin_value {
                self.smin_value
            } else {
                other.smin_value
            },
            smax_value: if self.smax_value > other.smax_value {
                self.smax_value
            } else {
                other.smax_value
            },
            u32_min_value: if self.u32_min_value < other.u32_min_value {
                self.u32_min_value
            } else {
                other.u32_min_value
            },
            u32_max_value: if self.u32_max_value > other.u32_max_value {
                self.u32_max_value
            } else {
                other.u32_max_value
            },
            s32_min_value: if self.s32_min_value < other.s32_min_value {
                self.s32_min_value
            } else {
                other.s32_min_value
            },
            s32_max_value: if self.s32_max_value > other.s32_max_value {
                self.s32_max_value
            } else {
                other.s32_max_value
            },
        }
    }

    /// True if every value permitted by `self` is also permitted by `other`.
    #[inline]
    pub const fn is_subsumed_by(&self, other: &Self) -> bool {
        self.var_off.is_subset_of(other.var_off)
            && self.umin_value >= other.umin_value
            && self.umax_value <= other.umax_value
            && self.smin_value >= other.smin_value
            && self.smax_value <= other.smax_value
            && self.u32_min_value >= other.u32_min_value
            && self.u32_max_value <= other.u32_max_value
            && self.s32_min_value >= other.s32_min_value
            && self.s32_max_value <= other.s32_max_value
    }

    /// Zero-extend the low 32 bits to 64 bits (used by all `ALU32` results and `ZEXT`).
    pub fn zext32(self) -> Self {
        let t = self.var_off.zext32();
        let mut out = Self {
            var_off: t,
            umin_value: self.u32_min_value as u64,
            umax_value: self.u32_max_value as u64,
            smin_value: self.u32_min_value as i64,
            smax_value: self.u32_max_value as i64,
            u32_min_value: self.u32_min_value,
            u32_max_value: self.u32_max_value,
            s32_min_value: self.s32_min_value,
            s32_max_value: self.s32_max_value,
        };
        let _ = out.sync_bounds();
        out
    }

    /// Sound 64-bit ALU abstract transfer function.
    pub fn apply_alu64(self, op: u8, rhs: Self, off: i16) -> Self {
        if let (Some(a), Some(b)) = (self.as_const(), rhs.as_const()) {
            let res = match op {
                BPF_ADD => a.wrapping_add(b),
                BPF_SUB => a.wrapping_sub(b),
                BPF_MUL => a.wrapping_mul(b),
                BPF_DIV => {
                    if b == 0 {
                        0
                    } else if off == 1 {
                        let sa = a as i64;
                        let sb = b as i64;
                        if sa == i64::MIN && sb == -1 {
                            i64::MIN as u64
                        } else {
                            (sa / sb) as u64
                        }
                    } else {
                        a / b
                    }
                }
                BPF_MOD => {
                    if b == 0 {
                        a
                    } else if off == 1 {
                        let sa = a as i64;
                        let sb = b as i64;
                        if sa == i64::MIN && sb == -1 {
                            0
                        } else {
                            (sa % sb) as u64
                        }
                    } else {
                        a % b
                    }
                }
                BPF_OR => a | b,
                BPF_AND => a & b,
                BPF_XOR => a ^ b,
                BPF_LSH => a.wrapping_shl((b & 63) as u32),
                BPF_RSH => a.wrapping_shr((b & 63) as u32),
                BPF_ARSH => ((a as i64).wrapping_shr((b & 63) as u32)) as u64,
                BPF_NEG => a.wrapping_neg(),
                BPF_MOV => match off {
                    8 => (b as i8) as i64 as u64,
                    16 => (b as i16) as i64 as u64,
                    32 => (b as i32) as i64 as u64,
                    _ => b,
                },
                _ => return Self::unknown(),
            };
            return Self::constant(res);
        }

        let mut out = Self::unknown();
        match op {
            BPF_ADD => {
                out.var_off = self.var_off.add(rhs.var_off);
                if let (Some(umin), Some(umax)) = (
                    self.umin_value.checked_add(rhs.umin_value),
                    self.umax_value.checked_add(rhs.umax_value),
                ) {
                    out.umin_value = umin;
                    out.umax_value = umax;
                }
                if let (Some(smin), Some(smax)) = (
                    self.smin_value.checked_add(rhs.smin_value),
                    self.smax_value.checked_add(rhs.smax_value),
                ) {
                    out.smin_value = smin;
                    out.smax_value = smax;
                }
            }
            BPF_SUB => {
                out.var_off = self.var_off.sub(rhs.var_off);
                if self.umin_value >= rhs.umax_value {
                    out.umin_value = self.umin_value - rhs.umax_value;
                    out.umax_value = self.umax_value - rhs.umin_value;
                }
                if let (Some(smin), Some(smax)) = (
                    self.smin_value.checked_sub(rhs.smax_value),
                    self.smax_value.checked_sub(rhs.smin_value),
                ) {
                    out.smin_value = smin;
                    out.smax_value = smax;
                }
            }
            BPF_AND => {
                out.var_off = self.var_off.and(rhs.var_off);
                out.umin_value = out.var_off.min_val();
                out.umax_value = self
                    .umax_value
                    .min(rhs.umax_value)
                    .min(out.var_off.max_val());
            }
            BPF_OR => {
                out.var_off = self.var_off.or(rhs.var_off);
                out.umin_value = self
                    .umin_value
                    .max(rhs.umin_value)
                    .max(out.var_off.min_val());
                out.umax_value = out.var_off.max_val();
            }
            BPF_XOR => {
                out.var_off = self.var_off.xor(rhs.var_off);
            }
            BPF_LSH => {
                if let Some(s) = rhs.as_const() {
                    let sh = (s & 63) as u32;
                    out.var_off = self.var_off.lsh(sh);
                    if sh == 0 {
                        return self;
                    }
                    if (self.umax_value >> (64 - sh)) == 0 {
                        out.umin_value = self.umin_value << sh;
                        out.umax_value = self.umax_value << sh;
                    }
                }
            }
            BPF_RSH => {
                if let Some(s) = rhs.as_const() {
                    let sh = (s & 63) as u32;
                    out.var_off = self.var_off.rsh(sh);
                    out.umin_value = self.umin_value >> sh;
                    out.umax_value = self.umax_value >> sh;
                }
            }
            BPF_ARSH => {
                if let Some(s) = rhs.as_const() {
                    let sh = (s & 63) as u32;
                    out.var_off = self.var_off.arsh(sh);
                    out.smin_value = self.smin_value >> sh;
                    out.smax_value = self.smax_value >> sh;
                }
            }
            BPF_NEG => {
                out.var_off = self.var_off.neg();
                if self.smin_value != i64::MIN {
                    out.smin_value = -self.smax_value;
                    out.smax_value = -self.smin_value;
                }
            }
            BPF_MOV => {
                if off == 0 {
                    return rhs;
                }
                out.var_off = rhs.var_off.movsx(off as u16);
                match off {
                    8 => {
                        out.smin_value = i8::MIN as i64;
                        out.smax_value = i8::MAX as i64;
                    }
                    16 => {
                        out.smin_value = i16::MIN as i64;
                        out.smax_value = i16::MAX as i64;
                    }
                    32 => {
                        out.smin_value = rhs.s32_min_value as i64;
                        out.smax_value = rhs.s32_max_value as i64;
                    }
                    _ => {}
                }
            }
            BPF_MUL => {
                if let (Some(umin), Some(umax)) = (
                    self.umin_value.checked_mul(rhs.umin_value),
                    self.umax_value.checked_mul(rhs.umax_value),
                ) {
                    out.umin_value = umin;
                    out.umax_value = umax;
                }
            }
            BPF_DIV if off == 0 && rhs.umin_value > 0 => {
                out.umin_value = self.umin_value / rhs.umax_value;
                out.umax_value = self.umax_value / rhs.umin_value;
            }
            BPF_MOD if off == 0 && rhs.umin_value > 0 && rhs.umax_value > 0 => {
                out.umin_value = 0;
                out.umax_value = self.umax_value.min(rhs.umax_value - 1);
            }
            _ => {}
        }
        if !out.sync_bounds() {
            Self::unknown()
        } else {
            out
        }
    }

    /// Sound 32-bit ALU abstract transfer function (always zero-extends result to 64 bits).
    pub fn apply_alu32(self, op: u8, rhs: Self, off: i16) -> Self {
        if let (Some(a64), Some(b64)) = (self.as_const(), rhs.as_const()) {
            let a = a64 as u32;
            let b = b64 as u32;
            let res: u32 = match op {
                BPF_ADD => a.wrapping_add(b),
                BPF_SUB => a.wrapping_sub(b),
                BPF_MUL => a.wrapping_mul(b),
                BPF_DIV => {
                    if b == 0 {
                        0
                    } else if off == 1 {
                        let sa = a as i32;
                        let sb = b as i32;
                        if sa == i32::MIN && sb == -1 {
                            i32::MIN as u32
                        } else {
                            (sa / sb) as u32
                        }
                    } else {
                        a / b
                    }
                }
                BPF_MOD => {
                    if b == 0 {
                        a
                    } else if off == 1 {
                        let sa = a as i32;
                        let sb = b as i32;
                        if sa == i32::MIN && sb == -1 {
                            0
                        } else {
                            (sa % sb) as u32
                        }
                    } else {
                        a % b
                    }
                }
                BPF_OR => a | b,
                BPF_AND => a & b,
                BPF_XOR => a ^ b,
                BPF_LSH => a.wrapping_shl(b & 31),
                BPF_RSH => a.wrapping_shr(b & 31),
                BPF_ARSH => ((a as i32).wrapping_shr(b & 31)) as u32,
                BPF_NEG => a.wrapping_neg(),
                BPF_MOV => match off {
                    8 => (b as i8) as i32 as u32,
                    16 => (b as i16) as i32 as u32,
                    _ => b,
                },
                _ => return Self::from_u64_range(0, u32::MAX as u64),
            };
            return Self::constant(res as u64);
        }

        let mut out = Self::from_u64_range(0, u32::MAX as u64);
        match op {
            BPF_ADD => {
                out.var_off = self.var_off.zext32().add(rhs.var_off.zext32()).zext32();
                if let (Some(umin), Some(umax)) = (
                    self.u32_min_value.checked_add(rhs.u32_min_value),
                    self.u32_max_value.checked_add(rhs.u32_max_value),
                ) {
                    out.u32_min_value = umin;
                    out.u32_max_value = umax;
                    out.umin_value = umin as u64;
                    out.umax_value = umax as u64;
                }
            }
            BPF_SUB => {
                out.var_off = self.var_off.zext32().sub(rhs.var_off.zext32()).zext32();
                if self.u32_min_value >= rhs.u32_max_value {
                    out.u32_min_value = self.u32_min_value - rhs.u32_max_value;
                    out.u32_max_value = self.u32_max_value - rhs.u32_min_value;
                    out.umin_value = out.u32_min_value as u64;
                    out.umax_value = out.u32_max_value as u64;
                }
            }
            BPF_AND => {
                out.var_off = self.var_off.zext32().and(rhs.var_off.zext32()).zext32();
                out.u32_min_value = out.var_off.min_val() as u32;
                out.u32_max_value = self
                    .u32_max_value
                    .min(rhs.u32_max_value)
                    .min(out.var_off.max_val() as u32);
                out.umin_value = out.u32_min_value as u64;
                out.umax_value = out.u32_max_value as u64;
            }
            BPF_OR => {
                out.var_off = self.var_off.zext32().or(rhs.var_off.zext32()).zext32();
                out.u32_min_value = self
                    .u32_min_value
                    .max(rhs.u32_min_value)
                    .max(out.var_off.min_val() as u32);
                out.u32_max_value = out.var_off.max_val() as u32;
                out.umin_value = out.u32_min_value as u64;
                out.umax_value = out.u32_max_value as u64;
            }
            BPF_XOR => {
                out.var_off = self.var_off.zext32().xor(rhs.var_off.zext32()).zext32();
            }
            BPF_LSH => {
                if let Some(s) = rhs.as_const() {
                    let sh = (s & 31) as u32;
                    out.var_off = self.var_off.zext32().lsh(sh).zext32();
                    if sh == 0 {
                        return self.zext32();
                    }
                    if (self.u32_max_value >> (32 - sh)) == 0 {
                        out.u32_min_value = self.u32_min_value << sh;
                        out.u32_max_value = self.u32_max_value << sh;
                        out.umin_value = out.u32_min_value as u64;
                        out.umax_value = out.u32_max_value as u64;
                    }
                }
            }
            BPF_RSH => {
                if let Some(s) = rhs.as_const() {
                    let sh = (s & 31) as u32;
                    out.var_off = self.var_off.zext32().rsh(sh).zext32();
                    out.u32_min_value = self.u32_min_value >> sh;
                    out.u32_max_value = self.u32_max_value >> sh;
                    out.umin_value = out.u32_min_value as u64;
                    out.umax_value = out.u32_max_value as u64;
                }
            }
            BPF_ARSH => {
                if let Some(s) = rhs.as_const() {
                    let sh = (s & 31) as u32;
                    let sx = self.var_off.movsx(32).arsh(sh).zext32();
                    out.var_off = sx;
                    out.s32_min_value = self.s32_min_value >> sh;
                    out.s32_max_value = self.s32_max_value >> sh;
                }
            }
            BPF_NEG => {
                out.var_off = self.var_off.zext32().neg().zext32();
                if self.s32_min_value != i32::MIN {
                    out.s32_min_value = -self.s32_max_value;
                    out.s32_max_value = -self.s32_min_value;
                }
            }
            BPF_MOV => {
                if off == 0 {
                    return rhs.zext32();
                }
                out.var_off = rhs.var_off.movsx(off as u16).zext32();
            }
            BPF_MOD if off == 0 && rhs.u32_min_value > 0 && rhs.u32_max_value > 0 => {
                out.u32_min_value = 0;
                out.u32_max_value = self.u32_max_value.min(rhs.u32_max_value - 1);
                out.umin_value = 0;
                out.umax_value = out.u32_max_value as u64;
            }
            _ => {}
        }
        if !out.sync_bounds() {
            Self::from_u64_range(0, u32::MAX as u64)
        } else {
            out
        }
    }

    /// Refine `self` for the `(taken, fallthrough)` edges of a conditional branch against `rhs`.
    /// Returns `None` for any branch proven unreachable.
    pub fn refine_branch(self, op: u8, is_jmp32: bool, rhs: &Self) -> (Option<Self>, Option<Self>) {
        if is_jmp32 {
            // Refine 32-bit bounds conservatively; keep full 64-bit safety intact.
            let mut taken = self;
            let mut fall = self;
            let (Some(k),) = (rhs.as_const(),) else {
                return (Some(taken), Some(fall));
            };
            let k32 = k as u32;
            let sk32 = k32 as i32;
            match op {
                BPF_JEQ => {
                    taken.u32_min_value = taken.u32_min_value.max(k32);
                    taken.u32_max_value = taken.u32_max_value.min(k32);
                    taken.s32_min_value = taken.s32_min_value.max(sk32);
                    taken.s32_max_value = taken.s32_max_value.min(sk32);
                    if fall.u32_min_value == k32 && fall.u32_max_value == k32 {
                        return (taken.sync_bounds().then_some(taken), None);
                    }
                }
                BPF_JNE => {
                    fall.u32_min_value = fall.u32_min_value.max(k32);
                    fall.u32_max_value = fall.u32_max_value.min(k32);
                    fall.s32_min_value = fall.s32_min_value.max(sk32);
                    fall.s32_max_value = fall.s32_max_value.min(sk32);
                    if taken.u32_min_value == k32 && taken.u32_max_value == k32 {
                        return (None, fall.sync_bounds().then_some(fall));
                    }
                }
                BPF_JGT => {
                    if let Some(m) = k32.checked_add(1) {
                        taken.u32_min_value = taken.u32_min_value.max(m);
                    } else {
                        return (None, Some(fall));
                    }
                    fall.u32_max_value = fall.u32_max_value.min(k32);
                }
                BPF_JGE => {
                    taken.u32_min_value = taken.u32_min_value.max(k32);
                    if let Some(m) = k32.checked_sub(1) {
                        fall.u32_max_value = fall.u32_max_value.min(m);
                    } else {
                        return (Some(taken), None);
                    }
                }
                BPF_JLT => {
                    if let Some(m) = k32.checked_sub(1) {
                        taken.u32_max_value = taken.u32_max_value.min(m);
                    } else {
                        return (None, Some(fall));
                    }
                    fall.u32_min_value = fall.u32_min_value.max(k32);
                }
                BPF_JLE => {
                    taken.u32_max_value = taken.u32_max_value.min(k32);
                    if let Some(m) = k32.checked_add(1) {
                        fall.u32_min_value = fall.u32_min_value.max(m);
                    } else {
                        return (Some(taken), None);
                    }
                }
                BPF_JSGT => {
                    if let Some(m) = sk32.checked_add(1) {
                        taken.s32_min_value = taken.s32_min_value.max(m);
                    } else {
                        return (None, Some(fall));
                    }
                    fall.s32_max_value = fall.s32_max_value.min(sk32);
                }
                BPF_JSGE => {
                    taken.s32_min_value = taken.s32_min_value.max(sk32);
                    if let Some(m) = sk32.checked_sub(1) {
                        fall.s32_max_value = fall.s32_max_value.min(m);
                    } else {
                        return (Some(taken), None);
                    }
                }
                BPF_JSLT => {
                    if let Some(m) = sk32.checked_sub(1) {
                        taken.s32_max_value = taken.s32_max_value.min(m);
                    } else {
                        return (None, Some(fall));
                    }
                    fall.s32_min_value = fall.s32_min_value.max(sk32);
                }
                BPF_JSLE => {
                    taken.s32_max_value = taken.s32_max_value.min(sk32);
                    if let Some(m) = sk32.checked_add(1) {
                        fall.s32_min_value = fall.s32_min_value.max(m);
                    } else {
                        return (Some(taken), None);
                    }
                }
                _ => {}
            }
            return (
                taken.sync_bounds().then_some(taken),
                fall.sync_bounds().then_some(fall),
            );
        }

        let mut taken = self;
        let mut fall = self;
        match op {
            BPF_JEQ => {
                if let Some(inter) = taken.var_off.intersect(rhs.var_off) {
                    taken.var_off = inter;
                } else {
                    return (None, Some(fall));
                }
                taken.umin_value = taken.umin_value.max(rhs.umin_value);
                taken.umax_value = taken.umax_value.min(rhs.umax_value);
                taken.smin_value = taken.smin_value.max(rhs.smin_value);
                taken.smax_value = taken.smax_value.min(rhs.smax_value);
                if let Some(k) = rhs.as_const()
                    && fall.as_const() == Some(k)
                {
                    return (taken.sync_bounds().then_some(taken), None);
                }
            }
            BPF_JNE => {
                if let Some(inter) = fall.var_off.intersect(rhs.var_off) {
                    fall.var_off = inter;
                } else {
                    return (Some(taken), None);
                }
                fall.umin_value = fall.umin_value.max(rhs.umin_value);
                fall.umax_value = fall.umax_value.min(rhs.umax_value);
                fall.smin_value = fall.smin_value.max(rhs.smin_value);
                fall.smax_value = fall.smax_value.min(rhs.smax_value);
                if let Some(k) = rhs.as_const()
                    && taken.as_const() == Some(k)
                {
                    return (None, fall.sync_bounds().then_some(fall));
                }
            }
            BPF_JGT => {
                if let Some(m) = rhs.umin_value.checked_add(1) {
                    taken.umin_value = taken.umin_value.max(m);
                } else {
                    return (None, Some(fall));
                }
                fall.umax_value = fall.umax_value.min(rhs.umax_value);
            }
            BPF_JGE => {
                taken.umin_value = taken.umin_value.max(rhs.umin_value);
                if let Some(m) = rhs.umax_value.checked_sub(1) {
                    fall.umax_value = fall.umax_value.min(m);
                } else {
                    return (Some(taken), None);
                }
            }
            BPF_JLT => {
                if let Some(m) = rhs.umax_value.checked_sub(1) {
                    taken.umax_value = taken.umax_value.min(m);
                } else {
                    return (None, Some(fall));
                }
                fall.umin_value = fall.umin_value.max(rhs.umin_value);
            }
            BPF_JLE => {
                taken.umax_value = taken.umax_value.min(rhs.umax_value);
                if let Some(m) = rhs.umin_value.checked_add(1) {
                    fall.umin_value = fall.umin_value.max(m);
                } else {
                    return (Some(taken), None);
                }
            }
            BPF_JSGT => {
                if let Some(m) = rhs.smin_value.checked_add(1) {
                    taken.smin_value = taken.smin_value.max(m);
                } else {
                    return (None, Some(fall));
                }
                fall.smax_value = fall.smax_value.min(rhs.smax_value);
            }
            BPF_JSGE => {
                taken.smin_value = taken.smin_value.max(rhs.smin_value);
                if let Some(m) = rhs.smax_value.checked_sub(1) {
                    fall.smax_value = fall.smax_value.min(m);
                } else {
                    return (Some(taken), None);
                }
            }
            BPF_JSLT => {
                if let Some(m) = rhs.smax_value.checked_sub(1) {
                    taken.smax_value = taken.smax_value.min(m);
                } else {
                    return (None, Some(fall));
                }
                fall.smin_value = fall.smin_value.max(rhs.smin_value);
            }
            BPF_JSLE => {
                taken.smax_value = taken.smax_value.min(rhs.smax_value);
                if let Some(m) = rhs.smin_value.checked_add(1) {
                    fall.smin_value = fall.smin_value.max(m);
                } else {
                    return (Some(taken), None);
                }
            }
            _ => {}
        }
        (
            taken.sync_bounds().then_some(taken),
            fall.sync_bounds().then_some(fall),
        )
    }
}
