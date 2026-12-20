//! Pure-safe POSIX interval timer (`getitimer` / `setitimer` / `alarm`)
//! types, `timeval` conversion/validation, and expiration arithmetic.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use core::time::Duration;

/// Microseconds per second.
pub const USECS_PER_SEC: i64 = 1_000_000;

/// Error returned by interval timer validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ITimerError {
    /// Invalid timer type or out-of-range `timeval` fields (`EINVAL`).
    InvalidValue,
}

/// POSIX interval timer domain.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ITimerType {
    /// `ITIMER_REAL`: decrements in wall/monotonic real time and raises `SIGALRM`.
    Real = 0,
    /// `ITIMER_VIRTUAL`: decrements only while executing in userspace.
    Virtual = 1,
    /// `ITIMER_PROF`: decrements while executing in user or kernel mode.
    Prof = 2,
}

impl TryFrom<i32> for ITimerType {
    type Error = ITimerError;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Real),
            1 => Ok(Self::Virtual),
            2 => Ok(Self::Prof),
            _ => Err(ITimerError::InvalidValue),
        }
    }
}

/// Converts a POSIX `(tv_sec, tv_usec)` pair into a [`Duration`].
pub const fn timeval_to_duration(tv_sec: i64, tv_usec: i64) -> Result<Duration, ITimerError> {
    if tv_sec < 0 || tv_usec < 0 || tv_usec >= USECS_PER_SEC {
        return Err(ITimerError::InvalidValue);
    }
    Ok(Duration::new(tv_sec as u64, (tv_usec as u32) * 1000))
}

/// Converts a [`Duration`] into a POSIX `(tv_sec, tv_usec)` pair.
#[must_use]
pub const fn duration_to_timeval(d: Duration) -> (i64, i64) {
    (d.as_secs() as i64, d.subsec_micros() as i64)
}

/// Returns `true` when an `it_value` pair disables the timer.
#[must_use]
pub const fn is_disabled(tv_sec: i64, tv_usec: i64) -> bool {
    tv_sec == 0 && tv_usec == 0
}

/// Returns `true` when an `it_interval` pair represents a one-shot timer.
#[must_use]
pub const fn is_oneshot(tv_sec: i64, tv_usec: i64) -> bool {
    tv_sec == 0 && tv_usec == 0
}

/// Computes the seconds value returned by `alarm(2)` for a remaining duration.
///
/// Sub-second remaining times less than one full second round up to `1`,
/// matching POSIX `alarm(2)` so callers know an alarm is still armed.
#[must_use]
pub const fn alarm_remaining_secs(remaining: Duration) -> u64 {
    let secs = remaining.as_secs();
    if remaining.subsec_nanos() > 0 && secs == 0 {
        1
    } else {
        secs
    }
}

/// Advances a periodic timer's deadline relative to `now_nanos`.
///
/// If the scheduled deadline `prev_next_nanos + interval_nanos` is already in
/// the past (`<= now_nanos`), rebases to `now_nanos + interval_nanos`.
#[must_use]
pub const fn next_periodic_nanos(prev_next_nanos: u64, now_nanos: u64, interval_nanos: u64) -> u64 {
    let candidate = prev_next_nanos.saturating_add(interval_nanos);
    if candidate <= now_nanos {
        now_nanos.saturating_add(interval_nanos)
    } else {
        candidate
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn itimer_type_decode() {
        assert_eq!(ITimerType::try_from(0), Ok(ITimerType::Real));
        assert_eq!(ITimerType::try_from(1), Ok(ITimerType::Virtual));
        assert_eq!(ITimerType::try_from(2), Ok(ITimerType::Prof));
        assert_eq!(ITimerType::try_from(-1), Err(ITimerError::InvalidValue));
        assert_eq!(ITimerType::try_from(3), Err(ITimerError::InvalidValue));
    }

    #[test]
    fn timeval_round_trip_and_bounds() {
        assert_eq!(timeval_to_duration(-1, 0), Err(ITimerError::InvalidValue));
        assert_eq!(timeval_to_duration(0, -1), Err(ITimerError::InvalidValue));
        assert_eq!(
            timeval_to_duration(0, USECS_PER_SEC),
            Err(ITimerError::InvalidValue)
        );
        let d = timeval_to_duration(5, 123_456).unwrap();
        assert_eq!(d, Duration::new(5, 123_456_000));
        assert_eq!(duration_to_timeval(d), (5, 123_456));
        assert!(is_disabled(0, 0));
        assert!(!is_disabled(0, 1));
        assert!(is_oneshot(0, 0));
        assert!(!is_oneshot(1, 0));
    }

    #[test]
    fn alarm_rounding_and_periodic_catchup() {
        assert_eq!(alarm_remaining_secs(Duration::ZERO), 0);
        assert_eq!(alarm_remaining_secs(Duration::from_millis(1)), 1);
        assert_eq!(alarm_remaining_secs(Duration::from_millis(1999)), 1);
        assert_eq!(alarm_remaining_secs(Duration::from_secs(3)), 3);

        assert_eq!(next_periodic_nanos(100, 120, 50), 150);
        assert_eq!(next_periodic_nanos(100, 200, 50), 250);
        assert_eq!(next_periodic_nanos(u64::MAX - 5, 10, 20), u64::MAX);
        assert_eq!(next_periodic_nanos(10, u64::MAX - 5, 20), u64::MAX);
    }
}
