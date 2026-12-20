//! RFC 6479 sliding anti-replay window (64-bit bitmap) for WireGuard
//! transport packet counters.
//!
//! Callers must invoke [`ReplayWindow::check`] (non-mutating) before AEAD
//! decryption and [`ReplayWindow::accept_after_auth`] (or
//! [`ReplayWindow::check_and_accept`]) only after authentication succeeds so
//! forged packets with large counters cannot shift the window.

/// Number of packet counters tracked behind the high-water mark.
pub const REPLAY_WINDOW_BITS: u64 = 64;

/// WireGuard `REJECT-AFTER-MESSAGES` (`2^64 - 2^13 - 1`).
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);

/// Rejection reason returned by [`ReplayWindow`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayError {
    /// Counter reached or exceeded [`REJECT_AFTER_MESSAGES`].
    CounterExhausted,
    /// Counter is older than the sliding window (`last - counter >= 64`).
    TooOld,
    /// Counter was already accepted inside the current window.
    Duplicate,
}

/// 64-bit sliding anti-replay window following RFC 6479.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReplayWindow {
    /// Whether at least one counter has been accepted (`counter == 0` is valid).
    initialized: bool,
    /// Highest accepted counter (monotonically non-decreasing).
    last: u64,
    /// Bit `k` is set iff `last - k` has been accepted.
    bitmap: u64,
}

impl ReplayWindow {
    /// Creates an empty anti-replay window.
    pub const fn new() -> Self {
        Self {
            initialized: false,
            last: 0,
            bitmap: 0,
        }
    }

    /// Resets the window to empty (used on session rekey).
    pub fn reset(&mut self) {
        self.initialized = false;
        self.last = 0;
        self.bitmap = 0;
    }

    /// Returns `true` if at least one counter has been accepted.
    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Returns the highest accepted counter, or `None` if empty.
    pub const fn highest(&self) -> Option<u64> {
        if self.initialized {
            Some(self.last)
        } else {
            None
        }
    }

    /// Returns the raw 64-bit seen bitmap anchored at [`Self::highest`].
    pub const fn bitmap(&self) -> u64 {
        self.bitmap
    }

    /// Non-mutating check indicating whether `counter` would be accepted right now.
    pub const fn check(&self, counter: u64) -> Result<(), ReplayError> {
        if counter >= REJECT_AFTER_MESSAGES {
            return Err(ReplayError::CounterExhausted);
        }
        if !self.initialized || counter > self.last {
            return Ok(());
        }
        let diff = self.last - counter;
        if diff >= REPLAY_WINDOW_BITS {
            return Err(ReplayError::TooOld);
        }
        if (self.bitmap & (1u64 << diff)) != 0 {
            return Err(ReplayError::Duplicate);
        }
        Ok(())
    }

    /// Checks and records `counter` atomically.
    ///
    /// On error, the window state is left strictly unchanged.
    pub fn check_and_accept(&mut self, counter: u64) -> Result<(), ReplayError> {
        self.check(counter)?;
        if !self.initialized {
            self.initialized = true;
            self.last = counter;
            self.bitmap = 1;
            return Ok(());
        }
        if counter > self.last {
            let diff = counter - self.last;
            self.bitmap = if diff >= REPLAY_WINDOW_BITS {
                1
            } else {
                (self.bitmap << diff) | 1
            };
            self.last = counter;
        } else {
            let diff = self.last - counter;
            self.bitmap |= 1u64 << diff;
        }
        Ok(())
    }

    /// Alias for [`Self::check_and_accept`], emphasizing post-authentication use.
    pub fn accept_after_auth(&mut self, counter: u64) -> Result<(), ReplayError> {
        self.check_and_accept(counter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_counter_zero_and_rejects_duplicate() {
        let mut w = ReplayWindow::new();
        assert_eq!(w.highest(), None);
        assert_eq!(w.check_and_accept(0), Ok(()));
        assert_eq!(w.highest(), Some(0));
        assert_eq!(w.check_and_accept(0), Err(ReplayError::Duplicate));
    }

    #[test]
    fn out_of_order_and_window_boundary() {
        let mut w = ReplayWindow::new();
        assert_eq!(w.check_and_accept(100), Ok(()));
        // Oldest valid counter in a 64-bit window anchored at 100 is 37.
        assert_eq!(w.check_and_accept(37), Ok(()));
        assert_eq!(w.check_and_accept(37), Err(ReplayError::Duplicate));
        // 36 is diff == 64 -> too old.
        assert_eq!(w.check_and_accept(36), Err(ReplayError::TooOld));
        assert_eq!(w.highest(), Some(100));

        // Large jump shifts out the entire previous bitmap.
        assert_eq!(w.check_and_accept(200), Ok(()));
        assert_eq!(w.highest(), Some(200));
        assert_eq!(w.bitmap(), 1);
        assert_eq!(w.check_and_accept(136), Err(ReplayError::TooOld));
        assert_eq!(w.check_and_accept(137), Ok(()));
    }

    #[test]
    fn rejects_exhausted_counters_without_mutation() {
        let mut w = ReplayWindow::new();
        assert_eq!(w.check_and_accept(5), Ok(()));
        let before = w;
        assert_eq!(
            w.check_and_accept(REJECT_AFTER_MESSAGES),
            Err(ReplayError::CounterExhausted)
        );
        assert_eq!(
            w.check_and_accept(u64::MAX),
            Err(ReplayError::CounterExhausted)
        );
        assert_eq!(w, before);
    }
}
