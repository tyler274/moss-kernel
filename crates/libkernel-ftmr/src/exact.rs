//! Exact `2oo3` (TMR) and `2oo2` voters for discrete and vital state.
//!
//! Channels that miss a round (`None`, fail-silent) count as dissenting. In
//! `2oo3`, a single dissenter is outvoted and isolated; a tie latches `FailSafe`.
//! In `2oo2`, any mismatch or missing output latches `FailSafe`.

use crate::channel::{ChannelId, ChannelSet, TMR_CHANNELS};
use crate::quorum::{QuorumMode, QuorumState};

/// Result of one exact voting round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExactVote<T> {
    /// The healthy channels agreed on `value`; `isolated` lists channels removed this round.
    Agreed {
        /// Value to pass to the actuator.
        value: T,
        /// Channels that dissented and were isolated this round.
        isolated: ChannelSet,
    },
    /// No safe value exists; the quorum is latched in `FailSafe`.
    FailSafe,
}

/// Votes `outputs` (indexed by [`ChannelId::index`]) according to `quorum`'s mode,
/// isolating dissenters and latching `FailSafe` when no safe value exists.
pub fn vote<T: Copy + PartialEq>(
    quorum: &mut QuorumState,
    outputs: [Option<T>; TMR_CHANNELS],
) -> ExactVote<T> {
    let healthy = quorum.healthy();
    match quorum.mode() {
        QuorumMode::FailSafe => ExactVote::FailSafe,
        QuorumMode::TwoOutOfThree => match majority(healthy, &outputs) {
            Some(value) => {
                let mut isolated = ChannelSet::EMPTY;
                for ch in ChannelId::TMR {
                    if healthy.contains(ch) && outputs[ch.index()] != Some(value) {
                        isolated = isolated.with(ch);
                        quorum.isolate(ch);
                    }
                }
                ExactVote::Agreed { value, isolated }
            }
            None => {
                quorum.trip_fail_safe();
                ExactVote::FailSafe
            }
        },
        QuorumMode::TwoOutOfTwo => match pair_agreement(healthy, &outputs) {
            Some(value) => ExactVote::Agreed {
                value,
                isolated: ChannelSet::EMPTY,
            },
            None => {
                quorum.trip_fail_safe();
                ExactVote::FailSafe
            }
        },
        QuorumMode::OneOutOfOne => {
            match ChannelId::TMR
                .into_iter()
                .find(|ch| healthy.contains(*ch))
                .and_then(|ch| outputs[ch.index()])
            {
                Some(value) => ExactVote::Agreed {
                    value,
                    isolated: ChannelSet::EMPTY,
                },
                None => {
                    quorum.trip_fail_safe();
                    ExactVote::FailSafe
                }
            }
        }
    }
}

/// Returns a value reported by at least two channels of `healthy`, if any.
///
/// With three channels at most one value can have two votes, so the result is unique.
pub fn majority<T: Copy + PartialEq>(
    healthy: ChannelSet,
    outputs: &[Option<T>; TMR_CHANNELS],
) -> Option<T> {
    for i in 0..TMR_CHANNELS {
        for j in (i + 1)..TMR_CHANNELS {
            let (a, b) = (ChannelId::TMR[i], ChannelId::TMR[j]);
            if healthy.contains(a)
                && healthy.contains(b)
                && let (Some(x), Some(y)) = (outputs[i], outputs[j])
                && x == y
            {
                return Some(x);
            }
        }
    }
    None
}

/// Returns the common value if every channel of `healthy` (exactly two) reported it.
fn pair_agreement<T: Copy + PartialEq>(
    healthy: ChannelSet,
    outputs: &[Option<T>; TMR_CHANNELS],
) -> Option<T> {
    if healthy.len() != 2 {
        return None;
    }
    let mut agreed: Option<T> = None;
    for ch in ChannelId::TMR {
        if !healthy.contains(ch) {
            continue;
        }
        let v = outputs[ch.index()]?;
        match agreed {
            None => agreed = Some(v),
            Some(prev) if prev == v => {}
            Some(_) => return None,
        }
    }
    agreed
}

/// BLAKE3 digest of a channel's serialized output, for voting on large state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    /// Hashes `bytes` with BLAKE3.
    pub fn of(bytes: &[u8]) -> Self {
        Self(*blake3::hash(bytes).as_bytes())
    }
}

/// Exact vote over BLAKE3 digests of each channel's serialized output.
///
/// The agreed value is the digest; callers commit the output of any channel
/// whose digest equals it.
pub fn vote_digest(
    quorum: &mut QuorumState,
    outputs: [Option<&[u8]>; TMR_CHANNELS],
) -> ExactVote<Digest> {
    vote(quorum, outputs.map(|o| o.map(Digest::of)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quorum::DegradationPolicy;

    fn tmr() -> QuorumState {
        QuorumState::new(DegradationPolicy::STRICT).unwrap()
    }

    #[test]
    fn unanimous_vote_isolates_nobody() {
        let mut q = tmr();
        assert_eq!(
            vote(&mut q, [Some(7u32), Some(7), Some(7)]),
            ExactVote::Agreed {
                value: 7,
                isolated: ChannelSet::EMPTY,
            }
        );
        assert_eq!(q.mode(), QuorumMode::TwoOutOfThree);
    }

    #[test]
    fn single_wrong_value_is_masked_and_isolated() {
        let mut q = tmr();
        assert_eq!(
            vote(&mut q, [Some(7u32), Some(9), Some(7)]),
            ExactVote::Agreed {
                value: 7,
                isolated: ChannelSet::EMPTY.with(ChannelId::B),
            }
        );
        assert_eq!(q.mode(), QuorumMode::TwoOutOfTwo);
        assert!(!q.healthy().contains(ChannelId::B));
    }

    #[test]
    fn silent_channel_is_masked_and_isolated() {
        let mut q = tmr();
        assert!(matches!(
            vote(&mut q, [None, Some(1u8), Some(1)]),
            ExactVote::Agreed { value: 1, .. }
        ));
        assert_eq!(q.mode(), QuorumMode::TwoOutOfTwo);
    }

    #[test]
    fn three_way_disagreement_fails_safe() {
        let mut q = tmr();
        assert_eq!(
            vote(&mut q, [Some(1u8), Some(2), Some(3)]),
            ExactVote::FailSafe
        );
        assert_eq!(q.mode(), QuorumMode::FailSafe);
        assert_eq!(
            vote(&mut q, [Some(1u8), Some(1), Some(1)]),
            ExactVote::FailSafe
        );
    }

    #[test]
    fn pair_mismatch_fails_safe_and_isolated_channel_is_ignored() {
        let mut q = tmr();
        let _ = vote(&mut q, [Some(1u8), Some(1), Some(5)]);
        assert_eq!(q.mode(), QuorumMode::TwoOutOfTwo);
        assert!(matches!(
            vote(&mut q, [Some(2u8), Some(2), Some(9)]),
            ExactVote::Agreed { value: 2, .. }
        ));
        assert_eq!(
            vote(&mut q, [Some(2u8), Some(3), Some(3)]),
            ExactVote::FailSafe
        );
    }

    #[test]
    fn com_mon_missing_monitor_fails_safe() {
        let mut q = QuorumState::com_mon(DegradationPolicy::STRICT).unwrap();
        assert_eq!(
            vote(&mut q, [Some(4u8), None, Some(4)]),
            ExactVote::FailSafe
        );
    }

    #[test]
    fn digest_vote_masks_single_corrupted_buffer() {
        let mut q = tmr();
        let good = b"signal 12 aspect=proceed";
        let bad = b"signal 12 aspect=procees";
        let out = vote_digest(&mut q, [Some(good), Some(bad), Some(good)]);
        assert_eq!(
            out,
            ExactVote::Agreed {
                value: Digest::of(good),
                isolated: ChannelSet::EMPTY.with(ChannelId::B),
            }
        );
    }

    #[test]
    fn blake3_known_answer() {
        // BLAKE3 test vector for the empty input.
        let d = Digest::of(b"");
        assert_eq!(d.0[..8], [0xaf, 0x13, 0x49, 0xb9, 0xf5, 0xf9, 0xa1, 0xa6]);
    }
}
