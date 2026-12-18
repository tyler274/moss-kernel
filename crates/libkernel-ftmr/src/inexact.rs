//! Inexact voters for continuous control values (fixed-point `i64`).
//!
//! [`MidValueSelectVoter`] outputs the median of three channels, which always lies
//! between the two values of any pair, so one faulty channel cannot drag the output
//! outside the envelope of the two healthy ones. A channel outside the sliding
//! tolerance window is isolated only after `persistence` consecutive frames, so a
//! single-frame sensor transient does not cost redundancy.
//!
//! Disagreements that cannot be attributed to one channel (a `2oo2` pair, or a
//! `2oo3` round with a missing sample) hold the last selected value for at most
//! `persistence - 1` frames, then latch `FailSafe`.
//!
//! [`ComMonComparator`] checks a command channel against a dissimilar monitor.

use crate::FtmrError;
use crate::channel::{ChannelId, ChannelSet, TMR_CHANNELS};
use crate::quorum::{QuorumMode, QuorumState};

/// Denominator of [`Tolerance::relative_ppm`].
pub const PPM_SCALE: u128 = 1_000_000;

/// Sliding tolerance window: `absolute + relative_ppm * |reference| / 1e6`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tolerance {
    /// Fixed part of the window, in the value's fixed-point units.
    pub absolute: u64,
    /// Part of the window proportional to the reference magnitude, in parts per million.
    pub relative_ppm: u32,
}

impl Tolerance {
    /// Returns `true` if `value` is within the window around `reference`.
    pub fn accepts(self, value: i64, reference: i64) -> bool {
        let diff = (i128::from(value) - i128::from(reference)).unsigned_abs();
        let slide =
            u128::from(reference.unsigned_abs()) * u128::from(self.relative_ppm) / PPM_SCALE;
        diff <= u128::from(self.absolute) + slide
    }
}

/// Configuration shared by [`MidValueSelectVoter`] and [`ComMonComparator`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InexactConfig {
    /// Acceptance window around the reference value.
    pub tolerance: Tolerance,
    /// Consecutive out-of-tolerance frames before isolation or `FailSafe` (`>= 1`).
    pub persistence: u32,
}

impl InexactConfig {
    /// Validates the configuration (`persistence >= 1`).
    pub const fn validate(self) -> Result<Self, FtmrError> {
        if self.persistence == 0 {
            Err(FtmrError::InvalidConfig)
        } else {
            Ok(self)
        }
    }
}

/// Result of one inexact voting round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InexactVote {
    /// A value was selected from healthy channels this frame.
    Selected {
        /// Value to pass to the actuator.
        value: i64,
        /// Channels whose persistence counter expired and were isolated this frame.
        isolated: ChannelSet,
    },
    /// An unattributed disagreement is persisting; the last selected value is held.
    Held {
        /// Previously selected value.
        value: i64,
        /// Consecutive unattributed disagreements so far (`< persistence`).
        consecutive: u32,
    },
    /// No safe value exists; the quorum is latched in `FailSafe`.
    FailSafe,
}

/// Median of three values.
#[inline]
pub fn median3(a: i64, b: i64, c: i64) -> i64 {
    a.min(b).max(a.max(b).min(c))
}

/// Midpoint of two values, rounded toward negative infinity, without overflow.
#[inline]
pub fn midpoint(a: i64, b: i64) -> i64 {
    // The floor of the mean of two i64 values always fits in i64.
    ((i128::from(a) + i128::from(b)) >> 1) as i64
}

/// Mid-Value Select voter with per-channel persistence counters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MidValueSelectVoter {
    config: InexactConfig,
    miscompares: [u32; TMR_CHANNELS],
    unresolved: u32,
    last: Option<i64>,
}

impl MidValueSelectVoter {
    /// Creates a voter with zeroed persistence counters.
    pub const fn new(config: InexactConfig) -> Result<Self, FtmrError> {
        match config.validate() {
            Ok(config) => Ok(Self {
                config,
                miscompares: [0; TMR_CHANNELS],
                unresolved: 0,
                last: None,
            }),
            Err(e) => Err(e),
        }
    }

    /// Consecutive out-of-tolerance frames recorded for `ch`.
    #[inline]
    pub const fn miscompares(&self, ch: ChannelId) -> u32 {
        self.miscompares[ch.index()]
    }

    /// Votes one frame of `samples` (indexed by [`ChannelId::index`]).
    pub fn select(
        &mut self,
        quorum: &mut QuorumState,
        samples: [Option<i64>; TMR_CHANNELS],
    ) -> InexactVote {
        let healthy = quorum.healthy();
        match quorum.mode() {
            QuorumMode::FailSafe => InexactVote::FailSafe,
            QuorumMode::OneOutOfOne => self.simplex(quorum, samples, ChannelSet::EMPTY),
            QuorumMode::TwoOutOfThree => {
                if let [Some(a), Some(b), Some(c)] = samples {
                    let mid = median3(a, b, c);
                    let mut isolated = ChannelSet::EMPTY;
                    for (ch, v) in ChannelId::TMR.into_iter().zip([a, b, c]) {
                        if self.record(ch, self.config.tolerance.accepts(v, mid)) {
                            isolated = isolated.with(ch);
                        }
                    }
                    self.isolate_all(quorum, isolated);
                    // The median channel always accepts, so `mid` is a healthy channel's
                    // value; it is unsafe only if the isolations left no permitted mode.
                    return match quorum.mode() {
                        QuorumMode::FailSafe => self.fail_safe(quorum),
                        _ => self.selected(mid, isolated),
                    };
                }
                // A silent channel is the attributed fault; the reporting pair is compared.
                let mut isolated = ChannelSet::EMPTY;
                let mut reporting = ChannelSet::EMPTY;
                for ch in ChannelId::TMR {
                    if samples[ch.index()].is_some() {
                        reporting = reporting.with(ch);
                    } else if self.record(ch, false) {
                        isolated = isolated.with(ch);
                    }
                }
                self.isolate_all(quorum, isolated);
                match quorum.mode() {
                    QuorumMode::FailSafe => self.fail_safe(quorum),
                    QuorumMode::OneOutOfOne => self.simplex(quorum, samples, isolated),
                    _ => self.pair_round(quorum, samples, reporting, isolated),
                }
            }
            QuorumMode::TwoOutOfTwo => self.pair_round(quorum, samples, healthy, ChannelSet::EMPTY),
        }
    }

    /// Returns `true` if `ch`'s persistence counter expired this frame.
    fn record(&mut self, ch: ChannelId, ok: bool) -> bool {
        let n = &mut self.miscompares[ch.index()];
        if ok {
            *n = 0;
            false
        } else {
            *n = n.saturating_add(1);
            *n >= self.config.persistence
        }
    }

    fn simplex(
        &mut self,
        quorum: &mut QuorumState,
        samples: [Option<i64>; TMR_CHANNELS],
        isolated: ChannelSet,
    ) -> InexactVote {
        let healthy = quorum.healthy();
        match ChannelId::TMR
            .into_iter()
            .find(|ch| healthy.contains(*ch))
            .and_then(|ch| samples[ch.index()])
        {
            Some(value) => self.selected(value, isolated),
            None => self.fail_safe(quorum),
        }
    }

    fn isolate_all(&mut self, quorum: &mut QuorumState, isolated: ChannelSet) {
        for ch in ChannelId::TMR {
            if isolated.contains(ch) {
                self.miscompares[ch.index()] = 0;
                quorum.isolate(ch);
            }
        }
    }

    /// Selects the midpoint if exactly the two channels of `pair` reported values
    /// within tolerance; otherwise holds the last value or fails safe.
    fn pair_round(
        &mut self,
        quorum: &mut QuorumState,
        samples: [Option<i64>; TMR_CHANNELS],
        pair: ChannelSet,
        isolated: ChannelSet,
    ) -> InexactVote {
        let mut values = [0i64; 2];
        let mut n = 0usize;
        let mut complete = pair.len() == 2;
        for ch in ChannelId::TMR {
            if !pair.contains(ch) {
                continue;
            }
            match samples[ch.index()] {
                Some(v) if n < 2 => {
                    values[n] = v;
                    n += 1;
                }
                _ => complete = false,
            }
        }
        if complete && n == 2 {
            let [a, b] = values;
            let mid = midpoint(a, b);
            if self.config.tolerance.accepts(a, mid) && self.config.tolerance.accepts(b, mid) {
                for ch in ChannelId::TMR {
                    if pair.contains(ch) {
                        self.miscompares[ch.index()] = 0;
                    }
                }
                return self.selected(mid, isolated);
            }
        }
        self.unresolved = self.unresolved.saturating_add(1);
        match self.last {
            Some(value) if self.unresolved < self.config.persistence => InexactVote::Held {
                value,
                consecutive: self.unresolved,
            },
            _ => self.fail_safe(quorum),
        }
    }

    fn selected(&mut self, value: i64, isolated: ChannelSet) -> InexactVote {
        self.unresolved = 0;
        self.last = Some(value);
        InexactVote::Selected { value, isolated }
    }

    fn fail_safe(&mut self, quorum: &mut QuorumState) -> InexactVote {
        quorum.trip_fail_safe();
        self.last = None;
        InexactVote::FailSafe
    }
}

/// Verdict of one `COM/MON` comparison.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComMonVerdict {
    /// The monitor confirms the command; `value` is the `COM` output.
    Pass {
        /// Command value to pass to the actuator.
        value: i64,
    },
    /// The monitor disagrees; `consecutive < persistence`, so the caller holds its last safe output.
    Suspect {
        /// Consecutive disagreeing frames so far.
        consecutive: u32,
    },
    /// Persistent disagreement or a missing channel; latched until restart.
    FailSafe,
}

/// Command/Monitor (`2oo2`) comparator: `COM` drives the actuator, `MON` only checks it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComMonComparator {
    config: InexactConfig,
    consecutive: u32,
    latched: bool,
}

impl ComMonComparator {
    /// Creates an unlatched comparator.
    pub const fn new(config: InexactConfig) -> Result<Self, FtmrError> {
        match config.validate() {
            Ok(config) => Ok(Self {
                config,
                consecutive: 0,
                latched: false,
            }),
            Err(e) => Err(e),
        }
    }

    /// Returns `true` once `FailSafe` has been latched.
    #[inline]
    pub const fn is_latched(&self) -> bool {
        self.latched
    }

    /// Compares one frame. A missing `COM` or `MON` output latches `FailSafe` at once.
    pub fn compare(&mut self, com: Option<i64>, mon: Option<i64>) -> ComMonVerdict {
        if self.latched {
            return ComMonVerdict::FailSafe;
        }
        let (Some(com), Some(mon)) = (com, mon) else {
            self.latched = true;
            return ComMonVerdict::FailSafe;
        };
        if self.config.tolerance.accepts(com, mon) {
            self.consecutive = 0;
            return ComMonVerdict::Pass { value: com };
        }
        self.consecutive = self.consecutive.saturating_add(1);
        if self.consecutive >= self.config.persistence {
            self.latched = true;
            ComMonVerdict::FailSafe
        } else {
            ComMonVerdict::Suspect {
                consecutive: self.consecutive,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quorum::DegradationPolicy;

    const CFG: InexactConfig = InexactConfig {
        tolerance: Tolerance {
            absolute: 10,
            relative_ppm: 0,
        },
        persistence: 3,
    };

    fn tmr() -> QuorumState {
        QuorumState::new(DegradationPolicy::STRICT).unwrap()
    }

    #[test]
    fn median_of_three() {
        assert_eq!(median3(1, 2, 3), 2);
        assert_eq!(median3(3, 1, 2), 2);
        assert_eq!(median3(2, 3, 1), 2);
        assert_eq!(median3(i64::MIN, i64::MAX, 0), 0);
        assert_eq!(midpoint(i64::MAX, i64::MAX), i64::MAX);
        assert_eq!(midpoint(i64::MIN, i64::MIN), i64::MIN);
        assert_eq!(midpoint(-3, 0), -2);
    }

    #[test]
    fn sliding_tolerance_scales_with_reference() {
        let t = Tolerance {
            absolute: 1,
            relative_ppm: 10_000,
        };
        assert!(t.accepts(1_011, 1_000));
        assert!(!t.accepts(1_012, 1_000));
        assert!(t.accepts(-1_011, -1_000));
        assert!(t.accepts(i64::MIN, i64::MIN));
        assert!(!t.accepts(i64::MIN, i64::MAX));
    }

    #[test]
    fn transient_is_ridden_out_and_persistent_drift_isolated() {
        let mut q = tmr();
        let mut v = MidValueSelectVoter::new(CFG).unwrap();
        assert_eq!(
            v.select(&mut q, [Some(100), Some(500), Some(102)]),
            InexactVote::Selected {
                value: 102,
                isolated: ChannelSet::EMPTY,
            }
        );
        assert_eq!(v.miscompares(ChannelId::B), 1);
        let _ = v.select(&mut q, [Some(100), Some(101), Some(102)]);
        assert_eq!(v.miscompares(ChannelId::B), 0);
        for _ in 0..2 {
            let _ = v.select(&mut q, [Some(100), Some(900), Some(102)]);
            assert_eq!(q.mode(), QuorumMode::TwoOutOfThree);
        }
        assert_eq!(
            v.select(&mut q, [Some(100), Some(900), Some(102)]),
            InexactVote::Selected {
                value: 102,
                isolated: ChannelSet::EMPTY.with(ChannelId::B),
            }
        );
        assert_eq!(q.mode(), QuorumMode::TwoOutOfTwo);
        assert_eq!(
            v.select(&mut q, [Some(100), Some(-7), Some(104)]),
            InexactVote::Selected {
                value: 102,
                isolated: ChannelSet::EMPTY,
            }
        );
    }

    #[test]
    fn pair_disagreement_holds_then_fails_safe() {
        let mut q = QuorumState::com_mon(DegradationPolicy::STRICT).unwrap();
        let mut v = MidValueSelectVoter::new(CFG).unwrap();
        assert!(matches!(
            v.select(&mut q, [Some(50), Some(52), None]),
            InexactVote::Selected { value: 51, .. }
        ));
        assert_eq!(
            v.select(&mut q, [Some(50), Some(90), None]),
            InexactVote::Held {
                value: 51,
                consecutive: 1,
            }
        );
        assert_eq!(
            v.select(&mut q, [Some(50), None, None]),
            InexactVote::Held {
                value: 51,
                consecutive: 2,
            }
        );
        assert_eq!(
            v.select(&mut q, [Some(50), Some(90), None]),
            InexactVote::FailSafe
        );
        assert_eq!(q.mode(), QuorumMode::FailSafe);
    }

    #[test]
    fn first_frame_disagreement_fails_safe() {
        let mut q = QuorumState::com_mon(DegradationPolicy::STRICT).unwrap();
        let mut v = MidValueSelectVoter::new(CFG).unwrap();
        assert_eq!(
            v.select(&mut q, [Some(0), Some(100), None]),
            InexactVote::FailSafe
        );
    }

    #[test]
    fn silent_channel_isolated_after_persistence() {
        let mut q = tmr();
        let mut v = MidValueSelectVoter::new(CFG).unwrap();
        for _ in 0..2 {
            assert!(matches!(
                v.select(&mut q, [Some(10), None, Some(12)]),
                InexactVote::Selected { value: 11, .. }
            ));
        }
        assert_eq!(
            v.select(&mut q, [Some(10), None, Some(12)]),
            InexactVote::Selected {
                value: 11,
                isolated: ChannelSet::EMPTY.with(ChannelId::B),
            }
        );
        assert_eq!(q.mode(), QuorumMode::TwoOutOfTwo);
    }

    #[test]
    fn com_mon_comparator_latches() {
        let mut c = ComMonComparator::new(CFG).unwrap();
        assert_eq!(
            c.compare(Some(5), Some(7)),
            ComMonVerdict::Pass { value: 5 }
        );
        assert_eq!(
            c.compare(Some(5), Some(70)),
            ComMonVerdict::Suspect { consecutive: 1 }
        );
        assert_eq!(
            c.compare(Some(5), Some(6)),
            ComMonVerdict::Pass { value: 5 }
        );
        assert_eq!(c.compare(Some(5), None), ComMonVerdict::FailSafe);
        assert!(c.is_latched());
        assert_eq!(c.compare(Some(5), Some(5)), ComMonVerdict::FailSafe);
    }

    #[test]
    fn zero_persistence_rejected() {
        let cfg = InexactConfig {
            persistence: 0,
            ..CFG
        };
        assert_eq!(MidValueSelectVoter::new(cfg), Err(FtmrError::InvalidConfig));
        assert_eq!(ComMonComparator::new(cfg), Err(FtmrError::InvalidConfig));
    }
}
