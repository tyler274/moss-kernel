//! Pure-safe scatter/gather `iovec` count, byte-size, and total-length checks
//! (`readv`/`writev`/`preadv2`/`pwritev2`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Errors returned by `iovec` validation helpers.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IovError {
    /// Vector count exceeds the configured limit.
    TooManyVectors,
    /// Computing array or total byte length overflowed `usize`.
    LengthOverflow,
}

/// Checks `count <= max_count`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        match ret {
            Ok(()) => count <= max_count,
            Err(IovError::TooManyVectors) => count > max_count,
            Err(IovError::LengthOverflow) => false,
        }
))]
pub const fn validate_iov_count(count: usize, max_count: usize) -> Result<(), IovError> {
    if count > max_count {
        Err(IovError::TooManyVectors)
    } else {
        Ok(())
    }
}

/// Validates `count <= max_count` and returns the checked byte length `count * elem_size`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        match ret {
            Ok(bytes) => count <= max_count && bytes as int == count as int * elem_size as int,
            Err(IovError::TooManyVectors) => count > max_count,
            Err(IovError::LengthOverflow) => count <= max_count && count as int * elem_size as int > usize::MAX as int,
        }
))]
pub const fn iov_array_byte_len(
    count: usize,
    elem_size: usize,
    max_count: usize,
) -> Result<usize, IovError> {
    if count > max_count {
        return Err(IovError::TooManyVectors);
    }
    match count.checked_mul(elem_size) {
        Some(bytes) => Ok(bytes),
        None => Err(IovError::LengthOverflow),
    }
}

/// Computes the checked sum of individual `iov_len` entries, rejecting overflow.
pub fn checked_total_iov_len(lens: &[usize]) -> Result<usize, IovError> {
    let mut total: usize = 0;
    for &len in lens {
        match total.checked_add(len) {
            Some(next) => total = next,
            None => return Err(IovError::LengthOverflow),
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_within_limit_and_rejects_excess() {
        assert_eq!(validate_iov_count(0, 1024), Ok(()));
        assert_eq!(validate_iov_count(1024, 1024), Ok(()));
        assert_eq!(
            validate_iov_count(1025, 1024),
            Err(IovError::TooManyVectors)
        );
    }

    #[test]
    fn checked_array_byte_len_catches_overflow() {
        assert_eq!(iov_array_byte_len(4, 16, 1024), Ok(64));
        assert_eq!(
            iov_array_byte_len(usize::MAX, 2, usize::MAX),
            Err(IovError::LengthOverflow)
        );
        assert_eq!(
            iov_array_byte_len(2048, 16, 1024),
            Err(IovError::TooManyVectors)
        );
    }

    #[test]
    fn total_iov_len_sums_and_rejects_wrap() {
        assert_eq!(checked_total_iov_len(&[]), Ok(0));
        assert_eq!(checked_total_iov_len(&[10, 20, 30]), Ok(60));
        assert_eq!(
            checked_total_iov_len(&[usize::MAX - 1, 2]),
            Err(IovError::LengthOverflow)
        );
    }

    #[test]
    fn zero_elem_size_never_overflows() {
        assert_eq!(iov_array_byte_len(1024, 0, 1024), Ok(0));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_iov_array_byte_len_sound() {
        let count: usize = kani::any();
        // Use real 64-bit IoVec sizes (16B) and 8B words so CBMC stays fast;
        // arbitrary elem_size multiplication is proven unboundedly in Verus
        // (`formal/verus/crate_refinement_invariants.rs`).
        let elem_size: usize = if kani::any() { 16 } else { 8 };
        let max_count: usize = kani::any();
        match iov_array_byte_len(count, elem_size, max_count) {
            Ok(bytes) => {
                assert!(count <= max_count);
                assert_eq!(count.checked_mul(elem_size), Some(bytes));
            }
            Err(IovError::TooManyVectors) => assert!(count > max_count),
            Err(IovError::LengthOverflow) => {
                assert!(count <= max_count);
                assert!(count.checked_mul(elem_size).is_none());
            }
        }
    }
}
