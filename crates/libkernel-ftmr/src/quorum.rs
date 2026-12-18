//! Monotone quorum degradation: `2oo3 -> 2oo2 -> 1oo1 (if permitted) -> FailSafe`.
//!
//! Without an explicit [`QuorumState::reintegrate`] call carrying enough clean-round
//! evidence, the healthy set only shrinks and [`QuorumMode::rank`] never increases.
//! `FailSafe` is absorbing: leaving it requires constructing a new state, which
//! models a full system restart behind the hardware interlock.

#[cfg(loom)]
use loom::sync::atomic::{AtomicU8, Ordering};

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU8, Ordering};

use crate::FtmrError;
use crate::channel::{ChannelId, ChannelSet};

/// Operating mode of a redundant voting group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QuorumMode {
    /// Three healthy channels; a single faulty channel is outvoted and isolated.
    TwoOutOfThree,
    /// Two healthy channels compared as a fail-safe pair; any mismatch trips `FailSafe`.
    TwoOutOfTwo,
    /// One healthy channel with no cross-check, entered only if policy permits.
    OneOutOfOne,
    /// Actuator enable is withdrawn; absorbing until restart.
    FailSafe,
}

impl QuorumMode {
    /// Totally ordered redundancy level: `3`, `2`, `1` or `0` for `FailSafe`.
    #[inline]
    pub const fn rank(self) -> u8 {
        match self {
            Self::TwoOutOfThree => 3,
            Self::TwoOutOfTwo => 2,
            Self::OneOutOfOne => 1,
            Self::FailSafe => 0,
        }
    }

    /// Mode implied by `healthy` channels under `policy`.
    #[inline]
    pub const fn for_healthy(healthy: ChannelSet, policy: DegradationPolicy) -> Self {
        match healthy.len() {
            3 => Self::TwoOutOfThree,
            2 => Self::TwoOutOfTwo,
            1 if policy.allow_simplex => Self::OneOutOfOne,
            _ => Self::FailSafe,
        }
    }
}

/// System policy for degradation and reintegration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DegradationPolicy {
    /// Whether a single surviving channel may keep driving outputs (`1oo1`).
    pub allow_simplex: bool,
    /// Consecutive clean voting rounds a scrubbed channel must show before reintegration.
    pub reintegration_rounds: u32,
}

impl DegradationPolicy {
    /// Fail-safe default: no simplex operation, three clean rounds for reintegration.
    pub const STRICT: Self = Self {
        allow_simplex: false,
        reintegration_rounds: 3,
    };

    /// Validates the policy (`reintegration_rounds >= 1`).
    pub const fn validate(self) -> Result<Self, FtmrError> {
        if self.reintegration_rounds == 0 {
            Err(FtmrError::InvalidConfig)
        } else {
            Ok(self)
        }
    }
}

/// Evidence that a scrubbed channel matched the quorum output for a number of rounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReintegrationEvidence {
    /// Channel requesting reintegration.
    pub channel: ChannelId,
    /// Consecutive rounds in which the channel's shadow output matched the quorum.
    pub clean_rounds: u32,
}

/// Healthy-channel set and mode of a redundant voting group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuorumState {
    healthy: ChannelSet,
    mode: QuorumMode,
    policy: DegradationPolicy,
}

impl QuorumState {
    /// Creates a fully healthy `2oo3` group.
    pub const fn new(policy: DegradationPolicy) -> Result<Self, FtmrError> {
        match policy.validate() {
            Ok(policy) => Ok(Self {
                healthy: ChannelSet::ALL,
                mode: QuorumMode::TwoOutOfThree,
                policy,
            }),
            Err(e) => Err(e),
        }
    }

    /// Creates a `2oo2` `COM/MON` pair from channels `A` (`COM`) and `B` (`MON`).
    pub const fn com_mon(policy: DegradationPolicy) -> Result<Self, FtmrError> {
        match policy.validate() {
            Ok(policy) => {
                let healthy = ChannelSet::EMPTY.with(ChannelId::A).with(ChannelId::B);
                Ok(Self {
                    healthy,
                    mode: QuorumMode::TwoOutOfTwo,
                    policy,
                })
            }
            Err(e) => Err(e),
        }
    }

    /// Current mode.
    #[inline]
    pub const fn mode(&self) -> QuorumMode {
        self.mode
    }

    /// Channels currently trusted to vote. Empty once `FailSafe` is latched.
    #[inline]
    pub const fn healthy(&self) -> ChannelSet {
        self.healthy
    }

    /// Policy this group was created with.
    #[inline]
    pub const fn policy(&self) -> DegradationPolicy {
        self.policy
    }

    /// Removes `ch` from the healthy set and degrades the mode accordingly.
    pub fn isolate(&mut self, ch: ChannelId) {
        if self.mode == QuorumMode::FailSafe {
            return;
        }
        self.healthy = self.healthy.without(ch);
        self.mode = QuorumMode::for_healthy(self.healthy, self.policy);
        if self.mode == QuorumMode::FailSafe {
            self.healthy = ChannelSet::EMPTY;
        }
    }

    /// Latches `FailSafe`, for example after a `2oo2` mismatch or `2oo3` tie.
    pub fn trip_fail_safe(&mut self) {
        self.mode = QuorumMode::FailSafe;
        self.healthy = ChannelSet::EMPTY;
    }

    /// Re-admits a scrubbed channel that showed enough clean rounds.
    ///
    /// This is the only transition that raises [`QuorumMode::rank`].
    pub fn reintegrate(
        &mut self,
        evidence: ReintegrationEvidence,
    ) -> Result<QuorumMode, FtmrError> {
        if self.mode == QuorumMode::FailSafe {
            return Err(FtmrError::FailSafeLatched);
        }
        if self.healthy.contains(evidence.channel) {
            return Err(FtmrError::AlreadyHealthy);
        }
        if evidence.clean_rounds < self.policy.reintegration_rounds {
            return Err(FtmrError::InsufficientEvidence);
        }
        self.healthy = self.healthy.with(evidence.channel);
        self.mode = QuorumMode::for_healthy(self.healthy, self.policy);
        Ok(self.mode)
    }
}

const FAIL_SAFE_BIT: u8 = 1 << 7;
const MASK_BITS: u8 = ChannelSet::ALL.bits();

/// Lock-free shared healthy mask and `FailSafe` latch for voters running on several cores.
///
/// Supports only degrading transitions, so concurrent isolations commute and the
/// latch is never cleared. Reintegration goes through an exclusively owned [`QuorumState`].
pub struct AtomicQuorum {
    packed: AtomicU8,
    allow_simplex: bool,
}

impl AtomicQuorum {
    /// Creates a shared view of `state`.
    pub fn new(state: &QuorumState) -> Self {
        Self {
            packed: AtomicU8::new(Self::pack(state.healthy, state.mode)),
            allow_simplex: state.policy.allow_simplex,
        }
    }

    const fn pack(healthy: ChannelSet, mode: QuorumMode) -> u8 {
        match mode {
            QuorumMode::FailSafe => FAIL_SAFE_BIT,
            _ => healthy.bits(),
        }
    }

    fn mode_of(&self, packed: u8) -> QuorumMode {
        if packed & FAIL_SAFE_BIT != 0 {
            return QuorumMode::FailSafe;
        }
        let policy = DegradationPolicy {
            allow_simplex: self.allow_simplex,
            reintegration_rounds: 1,
        };
        QuorumMode::for_healthy(Self::healthy_of(packed), policy)
    }

    fn healthy_of(packed: u8) -> ChannelSet {
        let mut set = ChannelSet::EMPTY;
        for ch in ChannelId::TMR {
            if packed & MASK_BITS & (1 << ch.index()) != 0 {
                set = set.with(ch);
            }
        }
        set
    }

    /// Atomically isolates `ch`, returning the resulting mode.
    pub fn isolate(&self, ch: ChannelId) -> QuorumMode {
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            if cur & FAIL_SAFE_BIT != 0 {
                return QuorumMode::FailSafe;
            }
            let healthy = Self::healthy_of(cur).without(ch);
            let mut next = healthy.bits();
            if self.mode_of(next) == QuorumMode::FailSafe {
                next = FAIL_SAFE_BIT;
            }
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return self.mode_of(next),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Atomically latches `FailSafe`.
    pub fn trip_fail_safe(&self) {
        self.packed.swap(FAIL_SAFE_BIT, Ordering::AcqRel);
    }

    /// Returns the current healthy set and mode.
    pub fn snapshot(&self) -> (ChannelSet, QuorumMode) {
        let cur = self.packed.load(Ordering::Acquire);
        let mode = self.mode_of(cur);
        if mode == QuorumMode::FailSafe {
            (ChannelSet::EMPTY, mode)
        } else {
            (Self::healthy_of(cur), mode)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_policy_degrades_tmr_to_pair_to_fail_safe() {
        let mut q = QuorumState::new(DegradationPolicy::STRICT).unwrap();
        assert_eq!(q.mode(), QuorumMode::TwoOutOfThree);
        q.isolate(ChannelId::C);
        assert_eq!(q.mode(), QuorumMode::TwoOutOfTwo);
        q.isolate(ChannelId::C);
        assert_eq!(q.mode(), QuorumMode::TwoOutOfTwo);
        q.isolate(ChannelId::A);
        assert_eq!(q.mode(), QuorumMode::FailSafe);
        assert!(q.healthy().is_empty());
        assert_eq!(
            q.reintegrate(ReintegrationEvidence {
                channel: ChannelId::A,
                clean_rounds: u32::MAX,
            }),
            Err(FtmrError::FailSafeLatched)
        );
    }

    #[test]
    fn simplex_only_when_permitted() {
        let policy = DegradationPolicy {
            allow_simplex: true,
            reintegration_rounds: 2,
        };
        let mut q = QuorumState::new(policy).unwrap();
        q.isolate(ChannelId::A);
        q.isolate(ChannelId::B);
        assert_eq!(q.mode(), QuorumMode::OneOutOfOne);
        q.isolate(ChannelId::C);
        assert_eq!(q.mode(), QuorumMode::FailSafe);
    }

    #[test]
    fn reintegration_requires_evidence() {
        let mut q = QuorumState::new(DegradationPolicy::STRICT).unwrap();
        q.isolate(ChannelId::B);
        let short = ReintegrationEvidence {
            channel: ChannelId::B,
            clean_rounds: 2,
        };
        assert_eq!(q.reintegrate(short), Err(FtmrError::InsufficientEvidence));
        assert_eq!(q.mode(), QuorumMode::TwoOutOfTwo);
        let healthy = ReintegrationEvidence {
            channel: ChannelId::A,
            clean_rounds: 9,
        };
        assert_eq!(q.reintegrate(healthy), Err(FtmrError::AlreadyHealthy));
        let ok = ReintegrationEvidence {
            channel: ChannelId::B,
            clean_rounds: 3,
        };
        assert_eq!(q.reintegrate(ok), Ok(QuorumMode::TwoOutOfThree));
    }

    #[test]
    fn invalid_policy_rejected() {
        let policy = DegradationPolicy {
            allow_simplex: false,
            reintegration_rounds: 0,
        };
        assert_eq!(QuorumState::new(policy), Err(FtmrError::InvalidConfig));
    }

    #[test]
    fn atomic_quorum_mirrors_exclusive_state() {
        let q = QuorumState::new(DegradationPolicy::STRICT).unwrap();
        let shared = AtomicQuorum::new(&q);
        assert_eq!(shared.isolate(ChannelId::B), QuorumMode::TwoOutOfTwo);
        assert_eq!(shared.isolate(ChannelId::C), QuorumMode::FailSafe);
        assert_eq!(shared.isolate(ChannelId::A), QuorumMode::FailSafe);
        assert_eq!(shared.snapshot(), (ChannelSet::EMPTY, QuorumMode::FailSafe));
    }
}
