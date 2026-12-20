//! Pure-safe Linux `timerfd` deadline, interval overrun, and cancel-on-set
//! state machine.
//!
//! No scheduler, clock hardware, or `uaccess` dependencies live here; the
//! kernel facade supplies current timestamps, clock-set generation numbers,
//! sleep futures, and `WakerSet` notifications.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use core::time::Duration;

/// Close-on-exec flag for `timerfd_create`.
pub const TFD_CLOEXEC: i32 = 0o200_0000;
/// Non-blocking flag for `timerfd_create`.
pub const TFD_NONBLOCK: i32 = 0o4000;
/// Interpret `new_value.it_value` as an absolute timestamp.
pub const TFD_TIMER_ABSTIME: i32 = 1 << 0;
/// Report `ECANCELED` when the realtime clock jumps while armed.
pub const TFD_TIMER_CANCEL_ON_SET: i32 = 1 << 1;

/// Clock domain used by a timerfd instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerClock {
    /// Wall-clock realtime (`CLOCK_REALTIME` / `CLOCK_REALTIME_ALARM`).
    Realtime,
    /// Monotonic / boottime (`CLOCK_MONOTONIC` / `CLOCK_BOOTTIME` / `CLOCK_BOOTTIME_ALARM`).
    Monotonic,
}

/// Errors produced by pure-safe timerfd state transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerFdError {
    /// Invalid flags or arguments.
    InvalidValue,
    /// Armed realtime timer with `TFD_TIMER_CANCEL_ON_SET` observed a clock jump.
    Cancelled,
}

/// Validates `timerfd_create` flags.
#[must_use]
pub const fn validate_create_flags(flags: i32) -> bool {
    flags & !(TFD_CLOEXEC | TFD_NONBLOCK) == 0
}

/// Validates `timerfd_settime` flags.
#[must_use]
pub const fn validate_settime_flags(flags: i32) -> bool {
    flags & !(TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET) == 0
}

/// Snapshot of a timer's interval and remaining duration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimerSpec {
    /// Periodic interval (`Duration::ZERO` for one-shot).
    pub interval: Duration,
    /// Remaining duration until next expiration (`Duration::ZERO` when disarmed).
    pub value: Duration,
}

/// Pure-safe `timerfd` arming, overrun, and cancel-on-set state machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimerFdCore {
    clock: TimerClock,
    expiration: Option<Duration>,
    interval: Duration,
    cancel_on_set: bool,
    clock_gen: u64,
    canceled: bool,
    config_gen: u64,
}

impl TimerFdCore {
    /// Creates a disarmed timerfd core bound to `clock`.
    #[must_use]
    pub const fn new(clock: TimerClock, initial_clock_gen: u64) -> Self {
        Self {
            clock,
            expiration: None,
            interval: Duration::ZERO,
            cancel_on_set: false,
            clock_gen: initial_clock_gen,
            canceled: false,
            config_gen: 0,
        }
    }

    /// Returns the clock domain of this timer.
    #[must_use]
    pub const fn clock(&self) -> TimerClock {
        self.clock
    }

    /// Returns the armed absolute expiration timestamp, if any.
    #[must_use]
    pub const fn expiration(&self) -> Option<Duration> {
        self.expiration
    }

    /// Returns the monotonic configuration generation counter.
    #[must_use]
    pub const fn config_gen(&self) -> u64 {
        self.config_gen
    }

    /// Returns the clock generation to watch for cancel-on-set, if active.
    #[must_use]
    pub const fn cancel_watch_gen(&self) -> Option<u64> {
        if self.cancel_on_set && matches!(self.clock, TimerClock::Realtime) {
            Some(self.clock_gen)
        } else {
            None
        }
    }

    /// Updates cancel-on-set status from the current realtime clock generation.
    pub fn check_clock_cancel(&mut self, cur_clock_gen: u64) -> bool {
        if self.cancel_on_set
            && matches!(self.clock, TimerClock::Realtime)
            && cur_clock_gen != self.clock_gen
        {
            self.clock_gen = cur_clock_gen;
            self.canceled = true;
        }
        self.canceled
    }

    /// Returns whether a read or poll should return immediately.
    #[must_use]
    pub fn is_ready(&mut self, now: Duration, cur_clock_gen: u64) -> bool {
        if self.check_clock_cancel(cur_clock_gen) {
            return true;
        }
        let Some(exp) = self.expiration else {
            return false;
        };
        now >= exp
    }

    /// Consumes pending expirations or reports `TimerFdError::Cancelled`.
    pub fn take_expirations(
        &mut self,
        now: Duration,
        cur_clock_gen: u64,
    ) -> Result<u64, TimerFdError> {
        if self.check_clock_cancel(cur_clock_gen) {
            self.canceled = false;
            return Err(TimerFdError::Cancelled);
        }

        let Some(exp) = self.expiration else {
            return Ok(0);
        };
        if now < exp {
            return Ok(0);
        }
        if self.interval.is_zero() {
            self.expiration = None;
            return Ok(1);
        }

        let elapsed_ns = (now - exp).as_nanos();
        let interval_ns = self.interval.as_nanos().max(1);
        let periods = (elapsed_ns / interval_ns) + 1;
        let count = u64::try_from(periods).unwrap_or(u64::MAX);

        let advance_ns = periods.saturating_mul(interval_ns);
        let secs = u64::try_from(advance_ns / 1_000_000_000).unwrap_or(u64::MAX);
        let nanos = (advance_ns % 1_000_000_000) as u32;
        self.expiration = exp.checked_add(Duration::new(secs, nanos));

        Ok(count)
    }

    /// Returns the current interval and remaining time relative to `now`.
    #[must_use]
    pub fn current_spec(&self, now: Duration) -> TimerSpec {
        let value = match self.expiration {
            Some(exp) => exp.saturating_sub(now),
            None => Duration::ZERO,
        };
        TimerSpec {
            interval: self.interval,
            value,
        }
    }

    /// Re-arms or disarms the timer and returns the previous [`TimerSpec`].
    pub fn settime(
        &mut self,
        flags: i32,
        new_spec: TimerSpec,
        now: Duration,
        cur_clock_gen: u64,
    ) -> Result<TimerSpec, TimerFdError> {
        if !validate_settime_flags(flags) {
            return Err(TimerFdError::InvalidValue);
        }

        let is_abstime = (flags & TFD_TIMER_ABSTIME) != 0;
        let cancel_on_set = (flags & TFD_TIMER_CANCEL_ON_SET) != 0 && is_abstime;
        let old = self.current_spec(now);

        self.interval = new_spec.interval;
        self.cancel_on_set = cancel_on_set && matches!(self.clock, TimerClock::Realtime);
        self.clock_gen = cur_clock_gen;
        self.canceled = false;

        if new_spec.value.is_zero() {
            self.expiration = None;
        } else if is_abstime {
            self.expiration = Some(new_spec.value);
        } else {
            self.expiration = Some(now.saturating_add(new_spec.value));
        }

        self.config_gen = self.config_gen.wrapping_add(1);
        Ok(old)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oneshot_relative_arm_read_and_disarm() {
        let mut t = TimerFdCore::new(TimerClock::Monotonic, 0);
        let old = t
            .settime(
                0,
                TimerSpec {
                    interval: Duration::ZERO,
                    value: Duration::from_secs(5),
                },
                Duration::from_secs(10),
                0,
            )
            .unwrap();
        assert_eq!(old, TimerSpec::default());
        assert_eq!(t.expiration(), Some(Duration::from_secs(15)));
        assert_eq!(t.config_gen(), 1);
        assert!(!t.is_ready(Duration::from_secs(14), 0));
        assert_eq!(t.take_expirations(Duration::from_secs(14), 0), Ok(0));
        assert_eq!(t.take_expirations(Duration::from_secs(16), 0), Ok(1));
        assert_eq!(t.expiration(), None);
        assert_eq!(t.take_expirations(Duration::from_secs(20), 0), Ok(0));
    }

    #[test]
    fn periodic_overrun_advances_expiration_and_counts_missed_ticks() {
        let mut t = TimerFdCore::new(TimerClock::Monotonic, 0);
        t.settime(
            TFD_TIMER_ABSTIME,
            TimerSpec {
                interval: Duration::from_millis(100),
                value: Duration::from_millis(500),
            },
            Duration::from_millis(100),
            0,
        )
        .unwrap();
        assert_eq!(t.take_expirations(Duration::from_millis(850), 0), Ok(4));
        assert_eq!(t.expiration(), Some(Duration::from_millis(900)));
        assert_eq!(
            t.current_spec(Duration::from_millis(850)).value,
            Duration::from_millis(50)
        );
    }

    #[test]
    fn cancel_on_set_only_triggers_for_abstime_realtime_clock_jump() {
        let mut rt = TimerFdCore::new(TimerClock::Realtime, 3);
        rt.settime(
            TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET,
            TimerSpec {
                interval: Duration::ZERO,
                value: Duration::from_secs(100),
            },
            Duration::from_secs(10),
            3,
        )
        .unwrap();
        assert_eq!(rt.cancel_watch_gen(), Some(3));
        assert!(rt.is_ready(Duration::from_secs(11), 4));
        assert_eq!(
            rt.take_expirations(Duration::from_secs(11), 4),
            Err(TimerFdError::Cancelled)
        );
        assert_eq!(rt.take_expirations(Duration::from_secs(11), 4), Ok(0));

        // Relative realtime ignores TFD_TIMER_CANCEL_ON_SET.
        rt.settime(
            TFD_TIMER_CANCEL_ON_SET,
            TimerSpec {
                interval: Duration::ZERO,
                value: Duration::from_secs(5),
            },
            Duration::from_secs(10),
            4,
        )
        .unwrap();
        assert_eq!(rt.cancel_watch_gen(), None);
        assert_eq!(rt.take_expirations(Duration::from_secs(11), 5), Ok(0));
    }

    #[test]
    fn flag_validation_and_monotonic_saturation() {
        assert!(validate_create_flags(TFD_CLOEXEC | TFD_NONBLOCK));
        assert!(!validate_create_flags(1));
        assert!(!validate_settime_flags(1 << 8));
        let mut t = TimerFdCore::new(TimerClock::Monotonic, 0);
        assert_eq!(
            t.settime(1 << 8, TimerSpec::default(), Duration::ZERO, 0),
            Err(TimerFdError::InvalidValue)
        );
        t.settime(
            0,
            TimerSpec {
                interval: Duration::ZERO,
                value: Duration::MAX,
            },
            Duration::from_secs(1),
            0,
        )
        .unwrap();
        assert_eq!(t.expiration(), Some(Duration::MAX));
    }
}
