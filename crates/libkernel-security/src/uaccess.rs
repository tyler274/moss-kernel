//! Fail-closed userspace virtual-address slice and `iovec` validation.

use crate::SecurityError;

/// First non-canonical / guard address above the x86_64 4-level canonical
/// user half (`0x0000_8000_0000_0000`).
pub const CANONICAL_USER_END: u64 = 0x0000_8000_0000_0000;
/// Exclusive upper bound of valid userspace virtual addresses (leaves one
/// 4 KiB guard page below [`CANONICAL_USER_END`]).
pub const USER_VA_MAX: u64 = 0x0000_7FFF_FFFF_F000;
/// Maximum `iovec` entries accepted by `readv`/`writev`/`process_vm_*` (`UIO_MAXIOV`).
pub const MAX_IOV_COUNT: usize = 1024;
/// Maximum cumulative byte length across an `iovec` array (`2 GiB - 4 KiB`).
pub const MAX_IOV_TOTAL_BYTES: usize = 0x7FFF_F000;

/// Validated non-null, canonical, non-wrapping userspace byte range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserSlice {
    start: u64,
    len: usize,
}

impl UserSlice {
    /// Returns the validated starting user virtual address.
    #[inline]
    pub const fn start(self) -> u64 {
        self.start
    }

    /// Returns the validated byte length.
    #[inline]
    pub const fn len(self) -> usize {
        self.len
    }

    /// Returns `true` if `len == 0`.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }

    /// Returns the exclusive end address (`start + len`).
    #[inline]
    pub const fn end(self) -> u64 {
        self.start + (self.len as u64)
    }
}

/// Userspace `struct iovec` descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserIovec {
    /// Userspace buffer base address.
    pub base: u64,
    /// Userspace buffer length in bytes.
    pub len: usize,
}

/// Returns `true` iff `addr` is non-null and strictly below [`USER_VA_MAX`]
/// (and thus in the canonical low-half user address space).
#[inline]
pub const fn is_canonical_user_va(addr: u64) -> bool {
    addr > 0 && addr < USER_VA_MAX
}

/// Validates `[addr, addr + len)` as a safe userspace memory range.
///
/// Fails closed with [`SecurityError::Efault`] if `addr == 0`, `addr + len`
/// overflows `u64`, or `addr + len > USER_VA_MAX` (rejecting kernel pointers
/// and non-canonical addresses).
#[inline]
pub const fn validate_user_slice(addr: u64, len: usize) -> Result<UserSlice, SecurityError> {
    if !is_canonical_user_va(addr) {
        return Err(SecurityError::Efault);
    }
    let Some(end) = addr.checked_add(len as u64) else {
        return Err(SecurityError::Efault);
    };
    if end > USER_VA_MAX {
        return Err(SecurityError::Efault);
    }
    Ok(UserSlice { start: addr, len })
}

/// Validates an array of [`UserIovec`]s, returning total byte length on success.
///
/// Rejects `iovs.len() > MAX_IOV_COUNT` or total bytes `> MAX_IOV_TOTAL_BYTES`
/// with [`SecurityError::Einval`], and any invalid base/range with
/// [`SecurityError::Efault`].
pub fn validate_user_iovecs(iovs: &[UserIovec]) -> Result<usize, SecurityError> {
    if iovs.len() > MAX_IOV_COUNT {
        return Err(SecurityError::Einval);
    }
    let mut total = 0usize;
    for &iov in iovs {
        if iov.len > 0 || iov.base != 0 {
            let _ = validate_user_slice(iov.base, iov.len)?;
        }
        total = total.checked_add(iov.len).ok_or(SecurityError::Einval)?;
        if total > MAX_IOV_TOTAL_BYTES {
            return Err(SecurityError::Einval);
        }
    }
    Ok(total)
}
