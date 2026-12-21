//! Linux negative errno values and `ERR_PTR` range helpers.

/// Maximum magnitude of a Linux error pointer (`-4095..=-1`).
pub const MAX_ERRNO: usize = 4095;

/// Operation not permitted (`-EPERM`).
pub const EPERM: i32 = -1;
/// No such file or directory (`-ENOENT`).
pub const ENOENT: i32 = -2;
/// Input/output error (`-EIO`).
pub const EIO: i32 = -5;
/// No such device or address (`-ENXIO`).
pub const ENXIO: i32 = -6;
/// Try again (`-EAGAIN`).
pub const EAGAIN: i32 = -11;
/// Out of memory (`-ENOMEM`).
pub const ENOMEM: i32 = -12;
/// Permission denied (`-EACCES`).
pub const EACCES: i32 = -13;
/// Bad address (`-EFAULT`).
pub const EFAULT: i32 = -14;
/// Device or resource busy (`-EBUSY`).
pub const EBUSY: i32 = -16;
/// File exists (`-EEXIST`).
pub const EEXIST: i32 = -17;
/// No such device (`-ENODEV`).
pub const ENODEV: i32 = -19;
/// Invalid argument (`-EINVAL`).
pub const EINVAL: i32 = -22;
/// No space left on device (`-ENOSPC`).
pub const ENOSPC: i32 = -28;
/// Resource deadlock would occur (`-EDEADLK`).
pub const EDEADLK: i32 = -35;
/// Function not implemented (`-ENOSYS`).
pub const ENOSYS: i32 = -38;
/// Operation not supported (`-EOPNOTSUPP`).
pub const EOPNOTSUPP: i32 = -95;
/// Connection timed out (`-ETIMEDOUT`).
pub const ETIMEDOUT: i32 = -110;
/// Restart system call (`-ERESTARTSYS`).
pub const ERESTARTSYS: i32 = -512;

/// Validated Linux negative errno value in `-4095..=-1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxErrno(i32);

impl LinuxErrno {
    /// Wraps `code` if it lies in `-MAX_ERRNO..=-1`.
    #[must_use]
    pub const fn new(code: i32) -> Option<Self> {
        if code <= -1 && code >= -(MAX_ERRNO as i32) {
            Some(Self(code))
        } else {
            None
        }
    }

    /// Wraps a positive errno magnitude (e.g. `22` for `EINVAL`).
    #[must_use]
    pub const fn from_positive(mag: u16) -> Option<Self> {
        if mag >= 1 && (mag as usize) <= MAX_ERRNO {
            Some(Self(-(mag as i32)))
        } else {
            None
        }
    }

    /// Returns the signed negative errno value.
    #[must_use]
    pub const fn as_i32(self) -> i32 {
        self.0
    }

    /// Returns the positive errno magnitude.
    #[must_use]
    pub const fn magnitude(self) -> u16 {
        (-self.0) as u16
    }

    /// Encodes this errno as a Linux `ERR_PTR` numeric address value.
    #[must_use]
    pub const fn to_err_ptr_val(self) -> usize {
        (self.0 as isize) as usize
    }
}

/// Returns `true` when `addr` lies in the Linux `IS_ERR_VALUE` range
/// `usize::MAX - MAX_ERRNO + 1 ..= usize::MAX`.
#[must_use]
pub const fn is_err_value(addr: usize) -> bool {
    addr > usize::MAX - MAX_ERRNO
}

/// Decodes a numeric `ERR_PTR` value back into a [`LinuxErrno`].
#[must_use]
pub const fn ptr_err(addr: usize) -> Option<LinuxErrno> {
    if !is_err_value(addr) {
        return None;
    }
    let code = (addr as isize) as i32;
    LinuxErrno::new(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn err_ptr_round_trip_bounds() {
        for mag in [1u16, 2, 12, 22, 95, 512, MAX_ERRNO as u16] {
            let err = LinuxErrno::from_positive(mag).unwrap();
            let val = err.to_err_ptr_val();
            assert!(is_err_value(val));
            assert_eq!(ptr_err(val), Some(err));
            assert_eq!(err.magnitude(), mag);
            assert_eq!(err.as_i32(), -(mag as i32));
        }
        assert_eq!(LinuxErrno::new(0), None);
        assert_eq!(LinuxErrno::new(1), None);
        assert_eq!(LinuxErrno::new(-(MAX_ERRNO as i32) - 1), None);
        assert!(!is_err_value(0));
        assert!(!is_err_value(usize::MAX - MAX_ERRNO));
        assert_eq!(ptr_err(usize::MAX - MAX_ERRNO), None);
    }
}
