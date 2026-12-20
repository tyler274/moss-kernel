//! Pure-safe anonymous file-descriptor state machines (`memfd` seals/seek and
//! `eventfd` counter/semaphore/overflow accounting).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// `memfd` seal management, flag validation, and seek arithmetic.
pub mod memfd {
    /// Close-on-exec flag for `memfd_create`.
    pub const MFD_CLOEXEC: u32 = 0x0001;
    /// Permit `F_ADD_SEALS` / `F_GET_SEALS`.
    pub const MFD_ALLOW_SEALING: u32 = 0x0002;
    /// Request hugetlb backing (accepted flag).
    pub const MFD_HUGETLB: u32 = 0x0004;
    /// Create non-executable memfd with `F_SEAL_EXEC`.
    pub const MFD_NOEXEC_SEAL: u32 = 0x0008;
    /// Create executable memfd.
    pub const MFD_EXEC: u32 = 0x0010;
    /// Hugetlb page-size shift mask.
    pub const MFD_HUGE_MASK: u32 = 0x3f << 26;

    /// Prevent further seals from being added.
    pub const F_SEAL_SEAL: u32 = 0x0001;
    /// Prevent shrinking the file size.
    pub const F_SEAL_SHRINK: u32 = 0x0002;
    /// Prevent growing the file size.
    pub const F_SEAL_GROW: u32 = 0x0004;
    /// Prevent all writes.
    pub const F_SEAL_WRITE: u32 = 0x0008;
    /// Prevent future writes.
    pub const F_SEAL_FUTURE_WRITE: u32 = 0x0010;
    /// Prevent executing the file.
    pub const F_SEAL_EXEC: u32 = 0x0020;

    /// Union of all recognized seal bits.
    pub const KNOWN_SEALS: u32 = F_SEAL_SEAL
        | F_SEAL_SHRINK
        | F_SEAL_GROW
        | F_SEAL_WRITE
        | F_SEAL_FUTURE_WRITE
        | F_SEAL_EXEC;

    /// Errors returned by `memfd` validation and seal checks.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum MemFdError {
        /// Unknown flag, unknown seal, conflicting flags, or offset overflow.
        InvalidValue,
        /// Operation blocked by an active seal (`EPERM`).
        NotPermitted,
    }

    /// Validates `memfd_create` flags and returns `(allow_sealing, noexec_seal)`.
    pub const fn parse_create_flags(flags: u32) -> Result<(bool, bool), MemFdError> {
        let valid = MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_HUGETLB | MFD_NOEXEC_SEAL | MFD_EXEC;
        if flags & !(valid | MFD_HUGE_MASK) != 0 {
            return Err(MemFdError::InvalidValue);
        }
        if (flags & MFD_NOEXEC_SEAL != 0) && (flags & MFD_EXEC != 0) {
            return Err(MemFdError::InvalidValue);
        }
        Ok((
            (flags & MFD_ALLOW_SEALING) != 0,
            (flags & MFD_NOEXEC_SEAL) != 0,
        ))
    }

    /// Computes initial seal bits for a new `memfd`.
    #[must_use]
    pub const fn initial_seals(allow_sealing: bool, noexec_seal: bool) -> u32 {
        let mut seals = if allow_sealing { 0 } else { F_SEAL_SEAL };
        if noexec_seal {
            seals |= F_SEAL_EXEC;
        }
        seals
    }

    /// Validates adding `new_seals` onto `current_seals` and returns the merged mask.
    pub const fn merge_seals(current_seals: u32, new_seals: u32) -> Result<u32, MemFdError> {
        if new_seals & !KNOWN_SEALS != 0 {
            return Err(MemFdError::InvalidValue);
        }
        if current_seals & F_SEAL_SEAL != 0 {
            return Err(MemFdError::NotPermitted);
        }
        Ok(current_seals | new_seals)
    }

    /// Checks whether a write covering `[offset, offset + count)` is allowed.
    pub const fn check_write(
        seals: u32,
        cur_size: usize,
        offset: usize,
        count: usize,
    ) -> Result<Option<usize>, MemFdError> {
        if seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE) != 0 {
            return Err(MemFdError::NotPermitted);
        }
        if count == 0 {
            return Ok(None);
        }
        let Some(end) = offset.checked_add(count) else {
            return Err(MemFdError::InvalidValue);
        };
        if end > cur_size && (seals & F_SEAL_GROW != 0) {
            return Err(MemFdError::NotPermitted);
        }
        if end > cur_size {
            Ok(Some(end))
        } else {
            Ok(None)
        }
    }

    /// Checks whether truncating from `cur_size` to `new_size` is permitted.
    pub const fn check_truncate(
        seals: u32,
        cur_size: usize,
        new_size: usize,
    ) -> Result<(), MemFdError> {
        if seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE) != 0 {
            return Err(MemFdError::NotPermitted);
        }
        if new_size < cur_size && (seals & F_SEAL_SHRINK != 0) {
            return Err(MemFdError::NotPermitted);
        }
        if new_size > cur_size && (seals & F_SEAL_GROW != 0) {
            return Err(MemFdError::NotPermitted);
        }
        Ok(())
    }

    /// Saturating signed-offset addition for `lseek`.
    #[must_use]
    pub const fn saturating_add_signed(base: u64, delta: i64) -> u64 {
        if delta >= 0 {
            base.saturating_add(delta as u64)
        } else {
            base.saturating_sub(delta.unsigned_abs())
        }
    }
}

/// `eventfd` counter, semaphore mode, and overflow-safe read/write state machine.
pub mod eventfd {
    /// Decrement counter by `1` per read instead of draining it to zero.
    pub const EFD_SEMAPHORE: u32 = 0x1;
    /// Non-blocking descriptor flag.
    pub const EFD_NONBLOCK: u32 = 0o4000;
    /// Close-on-exec descriptor flag.
    pub const EFD_CLOEXEC: u32 = 0o200_0000;
    /// Maximum value an `eventfd` counter may hold (`u64::MAX - 1`).
    pub const EFD_MAX_COUNTER: u64 = u64::MAX - 1;

    /// Errors returned by `eventfd` validation.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum EventFdError {
        /// Unknown creation flag or `u64::MAX` addend.
        InvalidValue,
    }

    /// Validates `eventfd2` creation flags.
    #[must_use]
    pub const fn validate_create_flags(flags: u32) -> bool {
        flags & !(EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC) == 0
    }

    /// Pure-safe `eventfd` counter state machine.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct EventFdCore {
        counter: u64,
        semaphore: bool,
    }

    impl EventFdCore {
        /// Creates a new counter initialized to `initval`.
        #[must_use]
        pub const fn new(initval: u64, semaphore: bool) -> Self {
            Self {
                counter: initval,
                semaphore,
            }
        }

        /// Returns the current counter value.
        #[must_use]
        pub const fn counter(&self) -> u64 {
            self.counter
        }

        /// Returns whether a read will succeed without blocking.
        #[must_use]
        pub const fn is_readable(&self) -> bool {
            self.counter > 0
        }

        /// Returns whether at least `1` can be added without blocking.
        #[must_use]
        pub const fn is_writable(&self) -> bool {
            self.counter < EFD_MAX_COUNTER
        }

        /// Consumes the counter according to semaphore mode.
        pub fn try_read(&mut self) -> Option<u64> {
            if self.counter == 0 {
                return None;
            }
            if self.semaphore {
                self.counter -= 1;
                Some(1)
            } else {
                let val = self.counter;
                self.counter = 0;
                Some(val)
            }
        }

        /// Adds `add` if it does not overflow [`EFD_MAX_COUNTER`].
        /// Returns `Ok(true)` on success, `Ok(false)` if it would block.
        pub fn try_write(&mut self, add: u64) -> Result<bool, EventFdError> {
            if add == u64::MAX {
                return Err(EventFdError::InvalidValue);
            }
            if add <= EFD_MAX_COUNTER - self.counter {
                self.counter += add;
                Ok(true)
            } else {
                Ok(false)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{eventfd::*, memfd::*};

    #[test]
    fn memfd_flags_seals_write_truncate_and_seek() {
        assert_eq!(
            parse_create_flags(MFD_CLOEXEC | MFD_ALLOW_SEALING),
            Ok((true, false))
        );
        assert_eq!(
            parse_create_flags(MFD_NOEXEC_SEAL | MFD_EXEC),
            Err(MemFdError::InvalidValue)
        );
        assert_eq!(parse_create_flags(1 << 10), Err(MemFdError::InvalidValue));
        let init = initial_seals(false, true);
        assert_eq!(init, F_SEAL_SEAL | F_SEAL_EXEC);
        assert_eq!(
            merge_seals(init, F_SEAL_GROW),
            Err(MemFdError::NotPermitted)
        );
        assert_eq!(merge_seals(0, 1 << 30), Err(MemFdError::InvalidValue));

        let seals = merge_seals(0, F_SEAL_GROW | F_SEAL_SHRINK).unwrap();
        assert_eq!(check_write(seals, 100, 50, 50), Ok(None));
        assert_eq!(
            check_write(seals, 100, 50, 60),
            Err(MemFdError::NotPermitted)
        );
        assert_eq!(
            check_write(0, 100, usize::MAX, 1),
            Err(MemFdError::InvalidValue)
        );
        assert_eq!(
            check_truncate(seals, 100, 50),
            Err(MemFdError::NotPermitted)
        );
        assert_eq!(
            check_truncate(seals, 100, 150),
            Err(MemFdError::NotPermitted)
        );
        assert_eq!(
            check_truncate(F_SEAL_WRITE, 100, 100),
            Err(MemFdError::NotPermitted)
        );
        assert_eq!(saturating_add_signed(5, -10), 0);
        assert_eq!(saturating_add_signed(u64::MAX - 1, 5), u64::MAX);
    }

    #[test]
    fn eventfd_normal_semaphore_and_overflow_semantics() {
        assert!(validate_create_flags(
            EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC
        ));
        assert!(!validate_create_flags(0x10));

        let mut e = EventFdCore::new(0, false);
        assert!(!e.is_readable() && e.is_writable());
        assert_eq!(e.try_read(), None);
        assert_eq!(e.try_write(u64::MAX), Err(EventFdError::InvalidValue));
        assert_eq!(e.try_write(5), Ok(true));
        assert_eq!(e.try_write(7), Ok(true));
        assert_eq!(e.try_read(), Some(12));
        assert_eq!(e.try_read(), None);

        let mut sem = EventFdCore::new(2, true);
        assert_eq!(sem.try_read(), Some(1));
        assert_eq!(sem.try_read(), Some(1));
        assert_eq!(sem.try_read(), None);
        assert_eq!(sem.try_write(EFD_MAX_COUNTER), Ok(true));
        assert!(!sem.is_writable());
        assert_eq!(sem.try_write(1), Ok(false));
    }
}
