//! Ingress Bus Guardian policing (`RT-M8.3`, TTEthernet / 802.1Qbv style).
//!
//! Each channel owns a static arrival window inside a fixed-length cycle and a
//! byte budget per cycle. [`BusGuardian::admit`] drops frames that arrive
//! outside the sender's window or exceed its budget, and records a fault the
//! voter can read. Windows may not overlap and every piece of per-channel
//! state is touched only by that channel's frames, so a babbling-idiot channel
//! can exhaust its own window and budget but never another channel's.

use crate::FtmrError;
use crate::channel::{ChannelId, ChannelSet};

/// Largest number of channels a [`BusGuardian`] polices.
pub const MAX_GUARDED_CHANNELS: usize = 16;

/// Arrival window and byte budget of one channel, relative to the cycle start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelSlot {
    /// First admissible offset in the cycle (inclusive).
    pub start: u64,
    /// End of the window (exclusive).
    pub end: u64,
    /// Bytes the channel may deliver per cycle.
    pub budget: u32,
}

/// Static schedule shared by every replica of the guardian.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardianSchedule<const N: usize> {
    cycle_len: u64,
    slots: [ChannelSlot; N],
}

impl<const N: usize> GuardianSchedule<N> {
    /// Validates a schedule: `0 < N <= MAX_GUARDED_CHANNELS`, every window
    /// non-empty and inside `0..cycle_len`, and no two windows overlapping.
    pub fn new(cycle_len: u64, slots: [ChannelSlot; N]) -> Result<Self, FtmrError> {
        if N == 0 || N > MAX_GUARDED_CHANNELS {
            return Err(FtmrError::InvalidConfig);
        }
        for (i, a) in slots.iter().enumerate() {
            if a.start >= a.end || a.end > cycle_len {
                return Err(FtmrError::InvalidConfig);
            }
            for b in &slots[i + 1..] {
                if a.start < b.end && b.start < a.end {
                    return Err(FtmrError::InvalidConfig);
                }
            }
        }
        Ok(Self { cycle_len, slots })
    }

    /// Cycle length in ticks.
    #[inline]
    pub const fn cycle_len(&self) -> u64 {
        self.cycle_len
    }

    /// Slot of `channel`, or `None` when out of range.
    #[inline]
    pub fn slot(&self, channel: usize) -> Option<ChannelSlot> {
        self.slots.get(channel).copied()
    }
}

/// Why the guardian dropped a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardianFault {
    /// The frame arrived outside the sender's window, or in a cycle older than
    /// one the channel already used.
    OutOfSlot,
    /// The frame would exceed the sender's byte budget for this cycle.
    OverBudget,
}

/// Outcome of [`BusGuardian::admit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// The frame is forwarded.
    Admitted,
    /// The frame is dropped and the fault recorded against its channel.
    Dropped(GuardianFault),
}

/// Fault counters for one channel. Counters saturate rather than wrap.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChannelFaults {
    /// Frames dropped for arriving outside the window.
    pub out_of_slot: u32,
    /// Frames dropped for exceeding the byte budget.
    pub over_budget: u32,
}

/// Per-channel policing state. Only frames from the owning channel change it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChannelState {
    cycle: u64,
    used: u32,
    faults: ChannelFaults,
    latched: bool,
}

#[cfg(kani)]
impl kani::Arbitrary for ChannelState {
    fn any() -> Self {
        Self {
            cycle: kani::any(),
            used: kani::any(),
            faults: ChannelFaults {
                out_of_slot: kani::any(),
                over_budget: kani::any(),
            },
            latched: kani::any(),
        }
    }
}

#[cfg(kani)]
impl<const N: usize> BusGuardian<N> {
    /// Guardian for `schedule` in an arbitrary reachable state: every channel
    /// has used at most its budget.
    pub(crate) fn any_reachable(schedule: GuardianSchedule<N>) -> Self {
        let state: [ChannelState; N] = core::array::from_fn(|i| {
            let st: ChannelState = kani::any();
            kani::assume(st.used <= schedule.slots[i].budget);
            st
        });
        Self { schedule, state }
    }
}

impl ChannelState {
    /// Bytes admitted in the channel's current cycle.
    #[inline]
    pub const fn used(&self) -> u32 {
        self.used
    }

    /// Cycle number of the channel's last admitted frame.
    #[inline]
    pub const fn cycle(&self) -> u64 {
        self.cycle
    }

    /// Fault counters since construction.
    #[inline]
    pub const fn faults(&self) -> ChannelFaults {
        self.faults
    }

    /// `true` once a fault was recorded and not yet acknowledged.
    #[inline]
    pub const fn is_faulted(&self) -> bool {
        self.latched
    }
}

/// Ingress policer for `N` channels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BusGuardian<const N: usize> {
    schedule: GuardianSchedule<N>,
    state: [ChannelState; N],
}

impl<const N: usize> BusGuardian<N> {
    /// Creates a guardian with no traffic and no faults.
    pub fn new(schedule: GuardianSchedule<N>) -> Self {
        Self {
            schedule,
            state: [ChannelState::default(); N],
        }
    }

    /// The schedule being enforced.
    #[inline]
    pub const fn schedule(&self) -> &GuardianSchedule<N> {
        &self.schedule
    }

    /// Policing state of `channel`, or `None` when out of range.
    #[inline]
    pub fn channel(&self, channel: usize) -> Option<&ChannelState> {
        self.state.get(channel)
    }

    /// Polices one frame of `len` bytes from `channel` arriving at absolute
    /// time `now`. Returns [`FtmrError::InvalidConfig`] for an unknown channel.
    pub fn admit(&mut self, channel: usize, now: u64, len: u32) -> Result<Admission, FtmrError> {
        let cycle_len = self.schedule.cycle_len;
        self.admit_at(channel, now / cycle_len, now % cycle_len, len)
    }

    /// Polices one frame of `len` bytes from `channel` arriving `offset` ticks
    /// into cycle number `cycle`. An offset at or past the cycle length lies
    /// outside every window. Returns [`FtmrError::InvalidConfig`] for an
    /// unknown channel.
    pub fn admit_at(
        &mut self,
        channel: usize,
        cycle: u64,
        offset: u64,
        len: u32,
    ) -> Result<Admission, FtmrError> {
        let slot = self
            .schedule
            .slot(channel)
            .ok_or(FtmrError::InvalidConfig)?;
        let st = &mut self.state[channel];
        let fault = if offset < slot.start || offset >= slot.end || cycle < st.cycle {
            Some(GuardianFault::OutOfSlot)
        } else {
            let used = if cycle > st.cycle { 0 } else { st.used };
            match used.checked_add(len) {
                Some(total) if total <= slot.budget => {
                    st.cycle = cycle;
                    st.used = total;
                    None
                }
                _ => Some(GuardianFault::OverBudget),
            }
        };
        Ok(match fault {
            None => Admission::Admitted,
            Some(kind) => {
                match kind {
                    GuardianFault::OutOfSlot => {
                        st.faults.out_of_slot = st.faults.out_of_slot.saturating_add(1);
                    }
                    GuardianFault::OverBudget => {
                        st.faults.over_budget = st.faults.over_budget.saturating_add(1);
                    }
                }
                st.latched = true;
                Admission::Dropped(kind)
            }
        })
    }

    /// Bit `i` is set when channel `i` has an unacknowledged fault.
    pub fn fault_mask(&self) -> u16 {
        let mut mask = 0u16;
        for (i, st) in self.state.iter().enumerate() {
            if st.latched {
                mask |= 1 << i;
            }
        }
        mask
    }

    /// Faulted channels among the first three (`A`, `B`, `C`), for the `2oo3` voter
    /// and [`crate::quorum::QuorumState::isolate`].
    pub fn faulted_tmr(&self) -> ChannelSet {
        let mut set = ChannelSet::EMPTY;
        for ch in ChannelId::TMR {
            if self.state.get(ch.index()).is_some_and(|st| st.latched) {
                set = set.with(ch);
            }
        }
        set
    }

    /// Clears the fault latch of `channel` once the voter has consumed it.
    /// Counters are kept. Returns [`FtmrError::InvalidConfig`] for an unknown
    /// channel.
    pub fn acknowledge(&mut self, channel: usize) -> Result<(), FtmrError> {
        let st = self
            .state
            .get_mut(channel)
            .ok_or(FtmrError::InvalidConfig)?;
        st.latched = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmr() -> BusGuardian<3> {
        let s = |start, end| ChannelSlot {
            start,
            end,
            budget: 100,
        };
        BusGuardian::new(GuardianSchedule::new(30, [s(0, 10), s(10, 20), s(20, 30)]).unwrap())
    }

    #[test]
    fn rejects_overlapping_or_empty_windows() {
        let s = |start, end| ChannelSlot {
            start,
            end,
            budget: 1,
        };
        assert!(GuardianSchedule::new(30, [s(0, 10), s(9, 20)]).is_err());
        assert!(GuardianSchedule::new(30, [s(5, 5)]).is_err());
        assert!(GuardianSchedule::new(30, [s(20, 31)]).is_err());
        assert!(GuardianSchedule::<0>::new(30, []).is_err());
        assert!(GuardianSchedule::new(30, [s(10, 20), s(0, 10)]).is_ok());
    }

    #[test]
    fn polices_window_and_budget() {
        let mut g = tmr();
        assert_eq!(g.admit(0, 0, 60), Ok(Admission::Admitted));
        assert_eq!(g.admit(0, 9, 40), Ok(Admission::Admitted));
        assert_eq!(
            g.admit(0, 9, 1),
            Ok(Admission::Dropped(GuardianFault::OverBudget))
        );
        assert_eq!(
            g.admit(0, 10, 1),
            Ok(Admission::Dropped(GuardianFault::OutOfSlot))
        );
        assert_eq!(g.faulted_tmr(), ChannelSet::EMPTY.with(ChannelId::A));
        assert_eq!(g.fault_mask(), 0b001);
        // New cycle refills the budget; the old cycle is closed.
        assert_eq!(g.admit(0, 30, 100), Ok(Admission::Admitted));
        assert_eq!(
            g.admit(0, 5, 1),
            Ok(Admission::Dropped(GuardianFault::OutOfSlot))
        );
        let faults = g.channel(0).unwrap().faults();
        assert_eq!((faults.out_of_slot, faults.over_budget), (2, 1));
        g.acknowledge(0).unwrap();
        assert_eq!(g.fault_mask(), 0);
        // Channel B is untouched by A's babbling.
        assert_eq!(g.admit(1, 15, 100), Ok(Admission::Admitted));
        assert_eq!(g.admit(3, 0, 1), Err(FtmrError::InvalidConfig));
        assert_eq!(g.acknowledge(3), Err(FtmrError::InvalidConfig));
    }

    #[test]
    fn oversized_frame_never_wraps_budget() {
        let mut g = tmr();
        assert_eq!(g.admit(1, 10, 50), Ok(Admission::Admitted));
        assert_eq!(
            g.admit(1, 11, u32::MAX),
            Ok(Admission::Dropped(GuardianFault::OverBudget))
        );
        assert_eq!(g.channel(1).unwrap().used(), 50);
    }
}
