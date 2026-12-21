//! Wait-free `#![forbid(unsafe_code)]` typed replica rings for redundant
//! channels (`COM/MON`, `2oo3` TMR, and `OM(1)` Byzantine groups).
//!
//! Each ring holds `CAP` power-of-two slots backed by `AtomicU64` (zero `unsafe`,
//! compatible with `loom` DPOR, `miri` strict-provenance, and `no_std`).
//! Callers exchange typed values implementing [`ReplicaWord`] alongside exact
//! voting helpers bridging [`crate::exact`], [`crate::inexact`], and
//! [`crate::consensus`].

#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use core::marker::PhantomData;

use crate::channel::{ChannelId, ChannelSet, TMR_CHANNELS};
use crate::consensus::{OM1_NODES, om1_decide};
use crate::exact::{ExactVote, majority, vote};
use crate::inexact::{ComMonComparator, ComMonVerdict};
use crate::quorum::{QuorumMode, QuorumState};

/// Types that serialize losslessly into a single atomic 64-bit replica word.
pub trait ReplicaWord: Copy + PartialEq {
    /// Encodes `self` into a 64-bit wire word.
    fn to_word(self) -> u64;
    /// Decodes a 64-bit wire word produced by [`Self::to_word`].
    fn from_word(word: u64) -> Self;
}

impl ReplicaWord for u64 {
    #[inline]
    fn to_word(self) -> u64 {
        self
    }

    #[inline]
    fn from_word(word: u64) -> Self {
        word
    }
}

impl ReplicaWord for i64 {
    #[inline]
    fn to_word(self) -> u64 {
        self.cast_unsigned()
    }

    #[inline]
    fn from_word(word: u64) -> Self {
        word.cast_signed()
    }
}

impl ReplicaWord for u32 {
    #[inline]
    fn to_word(self) -> u64 {
        u64::from(self)
    }

    #[inline]
    fn from_word(word: u64) -> Self {
        word as u32
    }
}

impl ReplicaWord for i32 {
    #[inline]
    fn to_word(self) -> u64 {
        u64::from(self.cast_unsigned())
    }

    #[inline]
    fn from_word(word: u64) -> Self {
        (word as u32).cast_signed()
    }
}

impl ReplicaWord for u16 {
    #[inline]
    fn to_word(self) -> u64 {
        u64::from(self)
    }

    #[inline]
    fn from_word(word: u64) -> Self {
        word as u16
    }
}

impl ReplicaWord for u8 {
    #[inline]
    fn to_word(self) -> u64 {
        u64::from(self)
    }

    #[inline]
    fn from_word(word: u64) -> Self {
        word as u8
    }
}

impl ReplicaWord for bool {
    #[inline]
    fn to_word(self) -> u64 {
        u64::from(self)
    }

    #[inline]
    fn from_word(word: u64) -> Self {
        word != 0
    }
}

/// Errors returned by [`ChannelReplicaRing`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplicaRingError {
    /// Ring capacity is full (producer must drop, backpressure, or trip guardian).
    Full,
    /// `CAP` is zero or not a power of two.
    InvalidCapacity,
}

/// Bounded wait-free SPSC ring carrying typed [`ReplicaWord`] samples for one channel.
pub struct ChannelReplicaRing<T: ReplicaWord, const CAP: usize> {
    slots: [AtomicU64; CAP],
    head: AtomicUsize,
    tail: AtomicUsize,
    _marker: PhantomData<T>,
}

impl<T: ReplicaWord, const CAP: usize> ChannelReplicaRing<T, CAP> {
    /// Creates an empty ring if `CAP` is a non-zero power of two.
    pub fn new() -> Result<Self, ReplicaRingError> {
        if CAP == 0 || !CAP.is_power_of_two() {
            return Err(ReplicaRingError::InvalidCapacity);
        }
        Ok(Self {
            slots: core::array::from_fn(|_| AtomicU64::new(0)),
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            _marker: PhantomData,
        })
    }

    /// Number of items currently queued (best-effort atomic snapshot).
    #[inline]
    pub fn len(&self) -> usize {
        let head = self.head.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire);
        tail.wrapping_sub(head)
    }

    /// Returns `true` when the ring currently contains no samples.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the fixed ring capacity.
    #[inline]
    pub const fn capacity(&self) -> usize {
        CAP
    }

    /// Pushes `value` from the single producer, returning `Full` without overwriting.
    pub fn push(&self, value: T) -> Result<(), ReplicaRingError> {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        if tail.wrapping_sub(head) >= CAP {
            return Err(ReplicaRingError::Full);
        }
        let idx = tail & (CAP - 1);
        self.slots[idx].store(value.to_word(), Ordering::Relaxed);
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    /// Pops the oldest sample from the single consumer, or `None` if empty.
    pub fn pop(&self) -> Option<T> {
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        let idx = head & (CAP - 1);
        let word = self.slots[idx].load(Ordering::Relaxed);
        self.head.store(head.wrapping_add(1), Ordering::Release);
        Some(T::from_word(word))
    }
}

/// Triple-redundant (`2oo3`) typed replica ring group for channels `A`, `B`, and `C`.
pub struct TmrReplicaGroup<T: ReplicaWord, const CAP: usize> {
    rings: [ChannelReplicaRing<T, CAP>; TMR_CHANNELS],
}

impl<T: ReplicaWord, const CAP: usize> TmrReplicaGroup<T, CAP> {
    /// Creates three empty SPSC channel rings.
    pub fn new() -> Result<Self, ReplicaRingError> {
        Ok(Self {
            rings: [
                ChannelReplicaRing::new()?,
                ChannelReplicaRing::new()?,
                ChannelReplicaRing::new()?,
            ],
        })
    }

    /// Enqueues one sample produced by `channel`.
    pub fn push(&self, channel: ChannelId, value: T) -> Result<(), ReplicaRingError> {
        self.rings[channel.index()].push(value)
    }

    /// Returns the ring backing `channel`.
    #[inline]
    pub fn ring(&self, channel: ChannelId) -> &ChannelReplicaRing<T, CAP> {
        &self.rings[channel.index()]
    }

    /// Pops one sample from each channel and returns the `2oo3` majority value, if any.
    pub fn majority_next(&self, healthy: ChannelSet) -> Option<T> {
        let samples = [
            healthy
                .contains(ChannelId::A)
                .then(|| self.rings[0].pop())
                .flatten(),
            healthy
                .contains(ChannelId::B)
                .then(|| self.rings[1].pop())
                .flatten(),
            healthy
                .contains(ChannelId::C)
                .then(|| self.rings[2].pop())
                .flatten(),
        ];
        majority(healthy, &samples)
    }

    /// Pops one sample from each healthy channel and runs [`vote`] against `quorum`,
    /// isolating any dissenter or latching `FailSafe` when no safe value exists.
    pub fn vote_and_update_quorum(
        &self,
        quorum: &mut QuorumState,
    ) -> Option<(ExactVote<T>, QuorumMode)> {
        let healthy = quorum.healthy();
        let samples = [
            healthy
                .contains(ChannelId::A)
                .then(|| self.rings[0].pop())
                .flatten(),
            healthy
                .contains(ChannelId::B)
                .then(|| self.rings[1].pop())
                .flatten(),
            healthy
                .contains(ChannelId::C)
                .then(|| self.rings[2].pop())
                .flatten(),
        ];
        if samples.iter().all(Option::is_none) {
            return None;
        }
        let result = vote(quorum, samples);
        Some((result, quorum.mode()))
    }
}

/// Dual-channel `COM/MON` typed replica pair using [`ComMonComparator`].
pub struct ComMonReplicaPair<const CAP: usize> {
    com: ChannelReplicaRing<i64, CAP>,
    mon: ChannelReplicaRing<i64, CAP>,
}

impl<const CAP: usize> ComMonReplicaPair<CAP> {
    /// Creates an empty `COM/MON` replica ring pair.
    pub fn new() -> Result<Self, ReplicaRingError> {
        Ok(Self {
            com: ChannelReplicaRing::new()?,
            mon: ChannelReplicaRing::new()?,
        })
    }

    /// Pushes a command-channel (`COM`) sample.
    pub fn push_com(&self, value: i64) -> Result<(), ReplicaRingError> {
        self.com.push(value)
    }

    /// Pushes a monitor-channel (`MON`) sample.
    pub fn push_mon(&self, value: i64) -> Result<(), ReplicaRingError> {
        self.mon.push(value)
    }

    /// Pops one sample from each side and runs `comparator.compare`.
    pub fn compare_next(&self, comparator: &mut ComMonComparator) -> Option<ComMonVerdict> {
        let com = self.com.pop();
        let mon = self.mon.pop();
        if com.is_none() && mon.is_none() {
            return None;
        }
        Some(comparator.compare(com, mon))
    }
}

/// Four-node `OM(1)` Byzantine typed replica ring group (`N = 3f + 1`, `f = 1`).
pub struct Om1ReplicaGroup<T: ReplicaWord, const CAP: usize> {
    direct: [ChannelReplicaRing<T, CAP>; OM1_NODES],
}

impl<T: ReplicaWord, const CAP: usize> Om1ReplicaGroup<T, CAP> {
    /// Creates four empty SPSC replica rings (`node 0..4`).
    pub fn new() -> Result<Self, ReplicaRingError> {
        Ok(Self {
            direct: [
                ChannelReplicaRing::new()?,
                ChannelReplicaRing::new()?,
                ChannelReplicaRing::new()?,
                ChannelReplicaRing::new()?,
            ],
        })
    }

    /// Pushes a sample received from `source` (`0..OM1_NODES`), returning `None` if out of range.
    pub fn push_from(&self, source: usize, value: T) -> Option<Result<(), ReplicaRingError>> {
        self.direct.get(source).map(|r| r.push(value))
    }

    /// Pops one direct sample from `source` and two relayed samples from the other
    /// two lieutenants, then decides with [`om1_decide`].
    pub fn decide_source(&self, me: usize, source: usize, default: T) -> Option<T> {
        if me >= OM1_NODES || source >= OM1_NODES || me == source {
            return None;
        }
        let direct = self.direct[source].pop();
        let mut relays = [None; 2];
        let mut n = 0;
        for (j, ring) in self.direct.iter().enumerate() {
            if j != me && j != source && n < 2 {
                relays[n] = ring.pop();
                n += 1;
            }
        }
        Some(om1_decide(direct, relays, default))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inexact::{ComMonComparator, InexactConfig, Tolerance};
    use crate::quorum::{DegradationPolicy, QuorumMode, QuorumState};

    #[test]
    fn ring_push_pop_wraparound_and_backpressure() {
        let ring: ChannelReplicaRing<u32, 4> = ChannelReplicaRing::new().unwrap();
        assert!(ring.is_empty());
        assert_eq!(ring.capacity(), 4);
        assert_eq!(ring.pop(), None);

        for v in 10..14 {
            ring.push(v).unwrap();
        }
        assert_eq!(ring.len(), 4);
        assert_eq!(ring.push(99), Err(ReplicaRingError::Full));
        assert_eq!(ring.pop(), Some(10));
        assert_eq!(ring.pop(), Some(11));
        ring.push(14).unwrap();
        ring.push(15).unwrap();
        assert_eq!(
            [ring.pop(), ring.pop(), ring.pop(), ring.pop()],
            [Some(12), Some(13), Some(14), Some(15)]
        );
        assert!(ring.is_empty());
    }

    #[test]
    fn invalid_ring_capacity_rejected() {
        assert_eq!(
            ChannelReplicaRing::<u64, 0>::new().err(),
            Some(ReplicaRingError::InvalidCapacity)
        );
        assert_eq!(
            ChannelReplicaRing::<u64, 3>::new().err(),
            Some(ReplicaRingError::InvalidCapacity)
        );
    }

    #[test]
    fn tmr_replica_group_votes_and_degrades_monotonically() {
        let group: TmrReplicaGroup<u64, 4> = TmrReplicaGroup::new().unwrap();
        let mut quorum = QuorumState::new(DegradationPolicy::STRICT).unwrap();

        // Unanimous 2oo3 round.
        group.push(ChannelId::A, 42).unwrap();
        group.push(ChannelId::B, 42).unwrap();
        group.push(ChannelId::C, 42).unwrap();
        let (vote, mode) = group.vote_and_update_quorum(&mut quorum).unwrap();
        assert_eq!(
            vote,
            ExactVote::Agreed {
                value: 42,
                isolated: ChannelSet::EMPTY,
            }
        );
        assert_eq!(mode, QuorumMode::TwoOutOfThree);

        // Channel C dissents -> isolated, quorum degrades to 2oo2.
        group.push(ChannelId::A, 77).unwrap();
        group.push(ChannelId::B, 77).unwrap();
        group.push(ChannelId::C, 99).unwrap();
        let (vote2, mode2) = group.vote_and_update_quorum(&mut quorum).unwrap();
        assert_eq!(
            vote2,
            ExactVote::Agreed {
                value: 77,
                isolated: ChannelSet::EMPTY.with(ChannelId::C),
            }
        );
        assert_eq!(mode2, QuorumMode::TwoOutOfTwo);
        assert!(!quorum.healthy().contains(ChannelId::C));

        // Disagreement on remaining pair trips FailSafe.
        group.push(ChannelId::A, 1).unwrap();
        group.push(ChannelId::B, 2).unwrap();
        let (vote3, mode3) = group.vote_and_update_quorum(&mut quorum).unwrap();
        assert_eq!(vote3, ExactVote::FailSafe);
        assert_eq!(mode3, QuorumMode::FailSafe);
    }

    #[test]
    fn com_mon_replica_pair_compares_samples() {
        let pair: ComMonReplicaPair<4> = ComMonReplicaPair::new().unwrap();
        let mut cmp = ComMonComparator::new(InexactConfig {
            tolerance: Tolerance {
                absolute: 2,
                relative_ppm: 0,
            },
            persistence: 1,
        })
        .unwrap();
        assert_eq!(pair.compare_next(&mut cmp), None);
        pair.push_com(100).unwrap();
        pair.push_mon(101).unwrap();
        assert_eq!(
            pair.compare_next(&mut cmp),
            Some(ComMonVerdict::Pass { value: 100 })
        );
    }

    #[test]
    fn om1_replica_group_masks_single_lying_relay() {
        let grp: Om1ReplicaGroup<u8, 4> = Om1ReplicaGroup::new().unwrap();
        assert!(grp.push_from(4, 1).is_none());
        // node me = 0 deciding on source = 1; relays are 2 (loyal) and 3 (faulty).
        grp.push_from(1, 0x5A).unwrap().unwrap();
        grp.push_from(2, 0x5A).unwrap().unwrap();
        grp.push_from(3, 0xEE).unwrap().unwrap();
        assert_eq!(grp.decide_source(0, 1, 0xFF), Some(0x5A));
        assert_eq!(grp.decide_source(0, 0, 0xFF), None);
    }
}
