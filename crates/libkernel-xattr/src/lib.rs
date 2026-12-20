//! Pure-safe Linux extended attribute (`setxattr` / `getxattr` / `listxattr` /
//! `removexattr`) flags, limits, and argument validation.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use bitflags::bitflags;

/// Maximum Linux xattr attribute name length in bytes (excluding NUL).
pub const MAX_XATTR_NAME_LEN: usize = 255;

/// Maximum accepted xattr value payload size (2 MiB).
pub const MAX_XATTR_VALUE_SIZE: usize = 2 * 1024 * 1024;

bitflags! {
    /// Flags accepted by `setxattr(2)`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SetXattrFlags: i32 {
        /// Create attribute only; fail if it already exists (`XATTR_CREATE`).
        const CREATE = 0x1;
        /// Replace attribute only; fail if it does not exist (`XATTR_REPLACE`).
        const REPLACE = 0x2;
    }
}

/// Error classification matching Linux xattr errno semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XattrError {
    /// Unknown or mutually exclusive `setxattr` flags (`EINVAL`).
    InvalidValue,
    /// Empty/overlong attribute name or oversized value payload (`ERANGE`).
    RangeError,
}

/// Decodes raw `setxattr(2)` flags, rejecting unknown bits and `CREATE | REPLACE`.
pub const fn decode_setxattr_flags(raw: i32) -> Result<SetXattrFlags, XattrError> {
    match raw {
        0 => Ok(SetXattrFlags::empty()),
        1 => Ok(SetXattrFlags::CREATE),
        2 => Ok(SetXattrFlags::REPLACE),
        _ => Err(XattrError::InvalidValue),
    }
}

/// Validates an xattr attribute name (`1..=255` bytes).
pub const fn validate_xattr_name_len(len: usize) -> Result<(), XattrError> {
    if len == 0 || len > MAX_XATTR_NAME_LEN {
        return Err(XattrError::RangeError);
    }
    Ok(())
}

/// Validates an xattr value payload size (`<= 2 MiB`).
pub const fn validate_xattr_value_size(size: usize) -> Result<(), XattrError> {
    if size > MAX_XATTR_VALUE_SIZE {
        return Err(XattrError::RangeError);
    }
    Ok(())
}

/// Validates all scalar arguments of a `setxattr(2)` call.
pub const fn validate_setxattr_request(
    name_len: usize,
    value_size: usize,
    flags: i32,
) -> Result<SetXattrFlags, XattrError> {
    let decoded = match decode_setxattr_flags(flags) {
        Ok(f) => f,
        Err(e) => return Err(e),
    };
    if let Err(e) = validate_xattr_name_len(name_len) {
        return Err(e);
    }
    if let Err(e) = validate_xattr_value_size(value_size) {
        return Err(e);
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_valid_and_rejects_invalid_flags() {
        assert_eq!(decode_setxattr_flags(0), Ok(SetXattrFlags::empty()));
        assert_eq!(decode_setxattr_flags(1), Ok(SetXattrFlags::CREATE));
        assert_eq!(decode_setxattr_flags(2), Ok(SetXattrFlags::REPLACE));
        assert_eq!(decode_setxattr_flags(3), Err(XattrError::InvalidValue));
        assert_eq!(decode_setxattr_flags(-1), Err(XattrError::InvalidValue));
    }

    #[test]
    fn validates_name_length_bounds() {
        assert_eq!(validate_xattr_name_len(0), Err(XattrError::RangeError));
        assert_eq!(validate_xattr_name_len(1), Ok(()));
        assert_eq!(validate_xattr_name_len(MAX_XATTR_NAME_LEN), Ok(()));
        assert_eq!(
            validate_xattr_name_len(MAX_XATTR_NAME_LEN + 1),
            Err(XattrError::RangeError)
        );
    }

    #[test]
    fn validates_value_size_bounds() {
        assert_eq!(validate_xattr_value_size(0), Ok(()));
        assert_eq!(validate_xattr_value_size(MAX_XATTR_VALUE_SIZE), Ok(()));
        assert_eq!(
            validate_xattr_value_size(MAX_XATTR_VALUE_SIZE + 1),
            Err(XattrError::RangeError)
        );
    }

    #[test]
    fn combined_request_validation_order() {
        assert_eq!(
            validate_setxattr_request(0, MAX_XATTR_VALUE_SIZE + 1, 3),
            Err(XattrError::InvalidValue)
        );
        assert_eq!(
            validate_setxattr_request(0, 10, 1),
            Err(XattrError::RangeError)
        );
        assert_eq!(
            validate_setxattr_request(12, MAX_XATTR_VALUE_SIZE, 2),
            Ok(SetXattrFlags::REPLACE)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_decode_setxattr_flags_exclusive() {
        let raw: i32 = kani::any();
        match decode_setxattr_flags(raw) {
            Ok(f) => {
                assert!(!(f.contains(SetXattrFlags::CREATE) && f.contains(SetXattrFlags::REPLACE)))
            }
            Err(XattrError::InvalidValue) => assert!(raw < 0 || raw > 2),
            Err(XattrError::RangeError) => unreachable!(),
        }
    }

    #[kani::proof]
    fn kani_validate_setxattr_request_bounds() {
        let name_len: usize = kani::any();
        let val_size: usize = kani::any();
        let flags: i32 = kani::any();
        if validate_setxattr_request(name_len, val_size, flags).is_ok() {
            assert!(name_len >= 1 && name_len <= MAX_XATTR_NAME_LEN);
            assert!(val_size <= MAX_XATTR_VALUE_SIZE);
            assert!((0..=2).contains(&flags));
        }
    }
}
