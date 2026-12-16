//! x86_64 memory management types and page table support.

pub mod pg_descriptors;
pub mod pg_tables;
pub mod pg_tear_down;
pub mod pg_walk;
pub mod tlb_model;

/// Number of significant virtual address bits in 4-level x86_64 paging (48-bit).
pub const CANONICAL_VA_BITS: u32 = 48;

/// Number of sign-extended upper bits in a 4-level canonical x86_64 virtual address.
pub const CANONICAL_SIGN_EXT_BITS: u32 = u64::BITS - CANONICAL_VA_BITS;

/// Highest canonical lower-half virtual address (inclusive).
pub const LOWER_HALF_MAX: usize = (1usize << (CANONICAL_VA_BITS - 1)) - 1;

/// Lowest canonical upper-half virtual address (inclusive).
pub const UPPER_HALF_MIN: usize = !LOWER_HALF_MAX;

/// Returns `true` if `addr` is a canonical 48-bit x86_64 virtual address
/// (bits `[63:48]` are a sign extension of bit 47).
#[inline]
pub const fn is_canonical_va(addr: usize) -> bool {
    const {
        assert!(usize::BITS == 64);
        assert!(CANONICAL_VA_BITS == 48);
        assert!(CANONICAL_SIGN_EXT_BITS == 16);
        assert!(LOWER_HALF_MAX == 0x0000_7FFF_FFFF_FFFF);
        assert!(UPPER_HALF_MIN == 0xFFFF_8000_0000_0000);
    }
    let signed = addr as i64;
    ((signed << CANONICAL_SIGN_EXT_BITS) >> CANONICAL_SIGN_EXT_BITS) == signed
}

/// Sign-extends bit 47 of a 48-bit x86_64 virtual address into bits `[63:48]`
/// to produce a canonical 64-bit virtual address.
#[inline]
pub const fn canonicalize_va(addr: usize) -> usize {
    const {
        assert!(usize::BITS == 64);
        assert!(CANONICAL_SIGN_EXT_BITS == 16);
    }
    (((addr as i64) << CANONICAL_SIGN_EXT_BITS) >> CANONICAL_SIGN_EXT_BITS) as usize
}

/// Returns `true` if `[start, start + size)` lies entirely within a single
/// canonical half (either lower or upper) without wrapping `usize` or crossing
/// the non-canonical hole.
#[inline]
pub const fn is_canonical_va_range(start: usize, size: usize) -> bool {
    if size == 0 {
        return is_canonical_va(start);
    }
    let Some(end_inclusive) = start.checked_add(size - 1) else {
        return false;
    };
    if !is_canonical_va(start) || !is_canonical_va(end_inclusive) {
        return false;
    }
    // Start and end must share bit 47 so the range never bridges the hole.
    ((start ^ end_inclusive) & (1usize << (CANONICAL_VA_BITS - 1))) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_va_boundaries() {
        assert!(is_canonical_va(0));
        assert!(is_canonical_va(LOWER_HALF_MAX));
        assert!(!is_canonical_va(LOWER_HALF_MAX + 1));
        assert!(!is_canonical_va(UPPER_HALF_MIN - 1));
        assert!(is_canonical_va(UPPER_HALF_MIN));
        assert!(is_canonical_va(usize::MAX));
    }

    #[test]
    fn canonicalize_sign_extends_bit_47() {
        assert_eq!(canonicalize_va(0), 0);
        assert_eq!(
            canonicalize_va(0x0000_7FFF_FFFF_F000),
            0x0000_7FFF_FFFF_F000
        );
        assert_eq!(
            canonicalize_va(0x0000_8000_0000_0000),
            0xFFFF_8000_0000_0000
        );
        assert_eq!(
            canonicalize_va(0x0000_FFFF_FFFF_F000),
            0xFFFF_FFFF_FFFF_F000
        );
    }

    #[test]
    fn canonical_va_range_rejects_hole_crossing_and_wrap() {
        assert!(is_canonical_va_range(0x0000_7FFF_FFFF_F000, 0x1000));
        assert!(!is_canonical_va_range(0x0000_7FFF_FFFF_F000, 0x2000));
        assert!(is_canonical_va_range(0xFFFF_8000_0000_0000, 0x1000));
        assert!(is_canonical_va_range(0xFFFF_FFFF_FFFF_F000, 0x1000));
        assert!(!is_canonical_va_range(0xFFFF_FFFF_FFFF_F000, 0x2000));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_canonical_va_bounds_and_hole_rejection() {
        let addr: usize = kani::any();
        let canonical = canonicalize_va(addr);
        assert!(is_canonical_va(canonical));
        assert!(canonical <= LOWER_HALF_MAX || canonical >= UPPER_HALF_MIN);

        let start: usize = kani::any();
        let size: usize = kani::any();
        if is_canonical_va_range(start, size) && size > 0 {
            let end = start + (size - 1);
            assert!(is_canonical_va(start));
            assert!(is_canonical_va(end));
            // Must stay strictly inside one canonical half (never cross the hole).
            assert_eq!(start <= LOWER_HALF_MAX, end <= LOWER_HALF_MAX);
        }
    }
}
