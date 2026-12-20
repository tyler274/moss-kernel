//! Pure-safe Linux `futex(2)` and `futex2` (`futex_wait`, `futex_wake`,
//! `futex_waitv`, `futex_requeue`) argument validation, opcode decoding, and
//! clock/deadline classification.
//!
//! Queue storage, `uaccess`, and async waiter registration remain in the kernel
//! facade; this crate guarantees identical Linux errno classification across
//! legacy and futex2 entry points.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Legacy `FUTEX_WAIT` command.
pub const FUTEX_WAIT: i32 = 0;
/// Legacy `FUTEX_WAKE` command.
pub const FUTEX_WAKE: i32 = 1;
/// Legacy `FUTEX_LOCK_PI` command.
pub const FUTEX_LOCK_PI: i32 = 6;
/// Legacy `FUTEX_UNLOCK_PI` command.
pub const FUTEX_UNLOCK_PI: i32 = 7;
/// Legacy `FUTEX_TRYLOCK_PI` command.
pub const FUTEX_TRYLOCK_PI: i32 = 8;
/// Legacy `FUTEX_WAIT_BITSET` command.
pub const FUTEX_WAIT_BITSET: i32 = 9;
/// Legacy `FUTEX_WAKE_BITSET` command.
pub const FUTEX_WAKE_BITSET: i32 = 10;
/// Legacy `FUTEX_LOCK_PI2` command.
pub const FUTEX_LOCK_PI2: i32 = 13;
/// Legacy `FUTEX_PRIVATE_FLAG` modifier bit.
pub const FUTEX_PRIVATE_FLAG: i32 = 128;
/// Legacy `FUTEX_CLOCK_REALTIME` modifier bit.
pub const FUTEX_CLOCK_REALTIME: i32 = 256;

/// Futex2 32-bit word size flag.
pub const FUTEX2_SIZE_U32: u32 = 0x02;
/// Futex2 word size bitmask.
pub const FUTEX2_SIZE_MASK: u32 = 0x03;
/// Futex2 process-private flag.
pub const FUTEX2_PRIVATE: u32 = 0x80;
/// Mask of all supported futex2 flags.
pub const FUTEX2_VALID_MASK: u32 = FUTEX2_SIZE_MASK | FUTEX2_PRIVATE;

/// Maximum number of waiters accepted by `futex_waitv`.
pub const FUTEX_WAITV_MAX: usize = 128;
/// Default bitset matching any wake bit.
pub const FUTEX_BITSET_MATCH_ANY: u64 = 0xffff_ffff;

/// POSIX `CLOCK_REALTIME` clock ID.
pub const CLOCK_REALTIME: u32 = 0;
/// POSIX `CLOCK_MONOTONIC` clock ID.
pub const CLOCK_MONOTONIC: u32 = 1;

/// Error classification matching Linux futex errno semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FutexError {
    /// `EINVAL` — invalid flags, size, alignment, clockid, mask, or count.
    InvalidValue,
    /// `ENOSYS` — unsupported operation or clock/op combination.
    NotSupported,
    /// `EFAULT` — null userspace address where `EFAULT` is required.
    Fault,
}

/// Decoded legacy `futex(2)` operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedLegacyOp {
    /// Raw command with modifier bits cleared.
    pub cmd: i32,
    /// Whether `FUTEX_PRIVATE_FLAG` was set.
    pub private: bool,
    /// Whether `FUTEX_CLOCK_REALTIME` was set.
    pub use_realtime_clock: bool,
}

/// Decodes a legacy `futex(2)` `op` word and rejects unsupported realtime-clock
/// combinations with [`FutexError::NotSupported`] (`ENOSYS`), matching Linux.
pub const fn decode_legacy_op(op: i32) -> Result<DecodedLegacyOp, FutexError> {
    let cmd = op & !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
    let private = (op & FUTEX_PRIVATE_FLAG) != 0;
    let use_realtime_clock = (op & FUTEX_CLOCK_REALTIME) != 0;

    if use_realtime_clock
        && cmd != FUTEX_WAIT_BITSET
        && cmd != FUTEX_LOCK_PI
        && cmd != FUTEX_LOCK_PI2
    {
        return Err(FutexError::NotSupported);
    }

    Ok(DecodedLegacyOp {
        cmd,
        private,
        use_realtime_clock,
    })
}

/// Clock domain selected for a futex timeout deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FutexClock {
    /// Wall-clock `CLOCK_REALTIME`.
    Realtime,
    /// Monotonic `CLOCK_MONOTONIC`.
    Monotonic,
}

/// Validates a futex2 `clockid`.
pub const fn validate_futex2_clockid(clockid: u32) -> Result<FutexClock, FutexError> {
    match clockid {
        CLOCK_REALTIME => Ok(FutexClock::Realtime),
        CLOCK_MONOTONIC => Ok(FutexClock::Monotonic),
        _ => Err(FutexError::InvalidValue),
    }
}

/// Validates a futex2 flags word, returning `true` when `FUTEX2_PRIVATE` is set.
pub const fn check_futex2_flags(flags: u32) -> Result<bool, FutexError> {
    if (flags & !FUTEX2_VALID_MASK) != 0 {
        return Err(FutexError::InvalidValue);
    }
    if (flags & FUTEX2_SIZE_MASK) != FUTEX2_SIZE_U32 {
        return Err(FutexError::InvalidValue);
    }
    Ok((flags & FUTEX2_PRIVATE) != 0)
}

/// Checks natural 4-byte alignment for legacy `FutexKey` construction.
pub const fn check_key_alignment(addr: usize) -> Result<(), FutexError> {
    if !addr.is_multiple_of(core::mem::size_of::<u32>()) {
        return Err(FutexError::InvalidValue);
    }
    Ok(())
}

/// Validates a futex2 user address: rejects null with [`FutexError::Fault`]
/// and misaligned addresses with [`FutexError::InvalidValue`].
pub const fn validate_futex2_uaddr(uaddr: u64) -> Result<(), FutexError> {
    if uaddr == 0 {
        return Err(FutexError::Fault);
    }
    if !uaddr.is_multiple_of(core::mem::size_of::<u32>() as u64) {
        return Err(FutexError::InvalidValue);
    }
    Ok(())
}

/// Validates `futex_wait` scalar arguments and returns `private`.
pub const fn validate_futex2_wait(val: u64, mask: u64, flags: u32) -> Result<bool, FutexError> {
    let private = match check_futex2_flags(flags) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if val > u32::MAX as u64 || mask > u32::MAX as u64 || mask == 0 {
        return Err(FutexError::InvalidValue);
    }
    Ok(private)
}

/// Validates `futex_wake` scalar arguments and returns `private`.
pub const fn validate_futex2_wake(mask: u64, flags: u32) -> Result<bool, FutexError> {
    let private = match check_futex2_flags(flags) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if mask > u32::MAX as u64 || mask == 0 {
        return Err(FutexError::InvalidValue);
    }
    Ok(private)
}

/// Validates top-level `futex_waitv` arguments.
pub const fn validate_futex2_waitv_header(nr_futexes: u32, flags: u32) -> Result<(), FutexError> {
    if flags != 0 {
        return Err(FutexError::InvalidValue);
    }
    if nr_futexes == 0 || (nr_futexes as usize) > FUTEX_WAITV_MAX {
        return Err(FutexError::InvalidValue);
    }
    Ok(())
}

/// Validates a single decoded `struct futex_waitv` entry and returns `private`.
pub const fn validate_futex2_waitv_entry(
    val: u64,
    uaddr: u64,
    flags: u32,
    reserved: u32,
) -> Result<bool, FutexError> {
    if reserved != 0 || val > u32::MAX as u64 {
        return Err(FutexError::InvalidValue);
    }
    let private = match check_futex2_flags(flags) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if let Err(e) = validate_futex2_uaddr(uaddr) {
        return Err(e);
    }
    Ok(private)
}

/// Validates top-level `futex_requeue` arguments.
///
/// A null waiter array returns [`FutexError::InvalidValue`] (`EINVAL`), matching Linux.
pub const fn validate_futex2_requeue_header(
    waiters_is_null: bool,
    flags: u32,
    nr_wake: i32,
    nr_requeue: i32,
) -> Result<(), FutexError> {
    if flags != 0 || waiters_is_null || nr_wake < 0 || nr_requeue < 0 {
        return Err(FutexError::InvalidValue);
    }
    Ok(())
}

/// Validates a pair of `struct futex_waitv` entries for `futex_requeue`.
/// Returns `(private, expected_val)`.
pub const fn validate_futex2_requeue_pair(
    flags0: u32,
    reserved0: u32,
    uaddr0: u64,
    val0: u64,
    flags1: u32,
    reserved1: u32,
    uaddr1: u64,
) -> Result<(bool, u32), FutexError> {
    if flags0 != flags1 || reserved0 != 0 || reserved1 != 0 {
        return Err(FutexError::InvalidValue);
    }
    let private = match check_futex2_flags(flags0) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if let Err(e) = validate_futex2_uaddr(uaddr0) {
        return Err(e);
    }
    if let Err(e) = validate_futex2_uaddr(uaddr1) {
        return Err(e);
    }
    if val0 > u32::MAX as u64 {
        return Err(FutexError::InvalidValue);
    }
    Ok((private, val0 as u32))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_op_decoding_and_realtime_gate() {
        let op = decode_legacy_op(FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME)
            .unwrap();
        assert_eq!(op.cmd, FUTEX_WAIT_BITSET);
        assert!(op.private);
        assert!(op.use_realtime_clock);

        assert_eq!(
            decode_legacy_op(FUTEX_WAIT | FUTEX_CLOCK_REALTIME),
            Err(FutexError::NotSupported)
        );
        assert_eq!(
            decode_legacy_op(FUTEX_WAKE | FUTEX_CLOCK_REALTIME),
            Err(FutexError::NotSupported)
        );
        assert!(decode_legacy_op(FUTEX_LOCK_PI | FUTEX_CLOCK_REALTIME).is_ok());
        assert!(decode_legacy_op(FUTEX_LOCK_PI2 | FUTEX_CLOCK_REALTIME).is_ok());
    }

    #[test]
    fn futex2_flags_and_clockid_validation() {
        assert_eq!(check_futex2_flags(FUTEX2_SIZE_U32), Ok(false));
        assert_eq!(
            check_futex2_flags(FUTEX2_SIZE_U32 | FUTEX2_PRIVATE),
            Ok(true)
        );
        assert_eq!(check_futex2_flags(0), Err(FutexError::InvalidValue));
        assert_eq!(check_futex2_flags(0x01), Err(FutexError::InvalidValue));
        assert_eq!(
            check_futex2_flags(FUTEX2_SIZE_U32 | 0x40),
            Err(FutexError::InvalidValue)
        );

        assert_eq!(
            validate_futex2_clockid(CLOCK_REALTIME),
            Ok(FutexClock::Realtime)
        );
        assert_eq!(
            validate_futex2_clockid(CLOCK_MONOTONIC),
            Ok(FutexClock::Monotonic)
        );
        assert_eq!(validate_futex2_clockid(2), Err(FutexError::InvalidValue));
    }

    #[test]
    fn address_and_arg_validation() {
        assert_eq!(validate_futex2_uaddr(0), Err(FutexError::Fault));
        assert_eq!(validate_futex2_uaddr(2), Err(FutexError::InvalidValue));
        assert_eq!(validate_futex2_uaddr(0x1004), Ok(()));
        assert_eq!(check_key_alignment(3), Err(FutexError::InvalidValue));
        assert_eq!(check_key_alignment(8), Ok(()));

        assert_eq!(
            validate_futex2_wait(u32::MAX as u64 + 1, 1, FUTEX2_SIZE_U32),
            Err(FutexError::InvalidValue)
        );
        assert_eq!(
            validate_futex2_wait(0, 0, FUTEX2_SIZE_U32),
            Err(FutexError::InvalidValue)
        );
        assert_eq!(
            validate_futex2_wake(1, FUTEX2_SIZE_U32 | FUTEX2_PRIVATE),
            Ok(true)
        );
        assert_eq!(
            validate_futex2_waitv_header(0, 0),
            Err(FutexError::InvalidValue)
        );
        assert_eq!(
            validate_futex2_waitv_header(FUTEX_WAITV_MAX as u32 + 1, 0),
            Err(FutexError::InvalidValue)
        );
        assert_eq!(validate_futex2_waitv_header(1, 0), Ok(()));
    }

    #[test]
    fn requeue_and_waitv_entry_validation() {
        assert_eq!(
            validate_futex2_requeue_header(true, 0, 1, 1),
            Err(FutexError::InvalidValue)
        );
        assert_eq!(
            validate_futex2_requeue_header(false, 1, 1, 1),
            Err(FutexError::InvalidValue)
        );
        assert_eq!(
            validate_futex2_requeue_header(false, 0, -1, 0),
            Err(FutexError::InvalidValue)
        );
        assert_eq!(validate_futex2_requeue_header(false, 0, 1, 2), Ok(()));

        assert_eq!(
            validate_futex2_requeue_pair(
                FUTEX2_SIZE_U32,
                0,
                0x1000,
                7,
                FUTEX2_SIZE_U32 | FUTEX2_PRIVATE,
                0,
                0x2000
            ),
            Err(FutexError::InvalidValue)
        );
        assert_eq!(
            validate_futex2_requeue_pair(
                FUTEX2_SIZE_U32 | FUTEX2_PRIVATE,
                0,
                0x1000,
                7,
                FUTEX2_SIZE_U32 | FUTEX2_PRIVATE,
                0,
                0x2000
            ),
            Ok((true, 7))
        );
        assert_eq!(
            validate_futex2_waitv_entry(0, 0x1000, FUTEX2_SIZE_U32, 1),
            Err(FutexError::InvalidValue)
        );
    }
}
