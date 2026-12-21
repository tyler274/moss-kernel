//! Multi-core time partitioning (`RT-M8.1`): AMP / BMP / SMP core bindings on a
//! major frame (MAF) split into minor frames (MIF), with every core released at
//! the same MIF boundary.
//!
//! [`MultiCoreSchedule`] validates a static per-core window table:
//! - every window lies inside a single MIF, so MIF boundaries are global
//!   synchronization points where no window is in flight on any core;
//! - windows that share a core never overlap in time;
//! - an AMP partition owns exactly one core for the whole MAF;
//! - a BMP partition always runs on the same core set;
//! - an SMP partition may use a different core set in each window.
//!
//! [`MifBarrier`] is the lock-free arrival barrier that cores pass at each MIF
//! boundary. Timer programming and IPIs are left to the kernel.

#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering};

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, Ordering};

use crate::RtError;
use crate::partition::PartitionId;

/// Maximum number of cores described by a [`CoreMask`].
pub const MAX_CORES: usize = 32;

/// Maximum number of minor frames per major frame.
pub const MAX_MINOR_FRAMES: usize = 16;

/// Maximum number of per-core windows in a [`MultiCoreSchedule`].
pub const MAX_CORE_WINDOWS: usize = 64;

/// Set of cores, bit `i` = core `i`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CoreMask(pub u32);

impl CoreMask {
    /// Mask with only `core` set, or `None` if `core >= MAX_CORES`.
    #[inline]
    pub const fn single(core: usize) -> Option<Self> {
        if core < MAX_CORES {
            Some(Self(1u32 << core))
        } else {
            None
        }
    }

    /// Returns `true` if `core` is a member.
    #[inline]
    pub const fn contains(self, core: usize) -> bool {
        core < MAX_CORES && self.0 & (1u32 << core) != 0
    }

    /// Returns `true` if the masks share a core.
    #[inline]
    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// Number of cores in the mask.
    #[inline]
    pub const fn len(self) -> u32 {
        self.0.count_ones()
    }

    /// Returns `true` if no core is set.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Mask of cores `0..num_cores`.
    #[inline]
    pub const fn first(num_cores: usize) -> Self {
        if num_cores >= MAX_CORES {
            Self(u32::MAX)
        } else {
            Self((1u32 << num_cores) - 1)
        }
    }
}

/// How a partition's threads are placed on the cores of its windows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CoreBinding {
    /// Asymmetric: the partition owns one core for the whole major frame.
    Amp,
    /// Bound multi-processing: threads are pinned to a fixed core set.
    Bmp,
    /// Symmetric: threads migrate freely within each window's core set.
    Smp,
}

/// A gang window `[start_ns, end_ns)` in which `partition` runs on all `cores` at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoreWindow {
    /// Partition owning the window.
    pub partition: PartitionId,
    /// Core placement policy of the partition.
    pub binding: CoreBinding,
    /// Cores the window occupies.
    pub cores: CoreMask,
    /// Inclusive start offset from the major-frame start.
    pub start_ns: u64,
    /// Exclusive end offset from the major-frame start.
    pub end_ns: u64,
}

const EMPTY_WINDOW: CoreWindow = CoreWindow {
    partition: PartitionId(0),
    binding: CoreBinding::Smp,
    cores: CoreMask(0),
    start_ns: 0,
    end_ns: 0,
};

/// Validated multi-core MAF/MIF schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiCoreSchedule {
    major_frame_ns: u64,
    num_cores: usize,
    minor_starts: [u64; MAX_MINOR_FRAMES],
    minor_count: usize,
    windows: [CoreWindow; MAX_CORE_WINDOWS],
    count: usize,
}

impl MultiCoreSchedule {
    /// Validates a schedule for `num_cores` cores.
    ///
    /// `minor_starts` are MIF start offsets: strictly increasing, starting at `0`
    /// and below `major_frame_ns`.
    pub fn new(
        major_frame_ns: u64,
        num_cores: usize,
        minor_starts: &[u64],
        input: &[CoreWindow],
    ) -> Result<Self, RtError> {
        if major_frame_ns == 0 || num_cores == 0 || minor_starts.is_empty() {
            return Err(RtError::InvalidSchedule);
        }
        if num_cores > MAX_CORES
            || minor_starts.len() > MAX_MINOR_FRAMES
            || input.len() > MAX_CORE_WINDOWS
        {
            return Err(RtError::CapacityExceeded);
        }
        if minor_starts[0] != 0 {
            return Err(RtError::InvalidSchedule);
        }
        let mut k = 1;
        while k < minor_starts.len() {
            if minor_starts[k] <= minor_starts[k - 1] || minor_starts[k] >= major_frame_ns {
                return Err(RtError::InvalidSchedule);
            }
            k += 1;
        }

        let mut minor = [0u64; MAX_MINOR_FRAMES];
        minor[..minor_starts.len()].copy_from_slice(minor_starts);
        let mut sched = Self {
            major_frame_ns,
            num_cores,
            minor_starts: minor,
            minor_count: minor_starts.len(),
            windows: [EMPTY_WINDOW; MAX_CORE_WINDOWS],
            count: 0,
        };

        let all = CoreMask::first(num_cores);
        for (idx, w) in input.iter().enumerate() {
            if w.start_ns >= w.end_ns {
                return Err(RtError::ZeroDurationWindow);
            }
            if w.end_ns > major_frame_ns {
                return Err(RtError::WindowExceedsMajorFrame);
            }
            if w.cores.is_empty() || w.cores.0 & !all.0 != 0 {
                return Err(RtError::InvalidCoreBinding);
            }
            if w.binding == CoreBinding::Amp && w.cores.len() != 1 {
                return Err(RtError::InvalidCoreBinding);
            }
            let mif = sched.minor_frame_at(w.start_ns);
            if w.end_ns > sched.minor_end(mif) {
                return Err(RtError::WindowCrossesMinorFrame);
            }
            for prev in &input[..idx] {
                if prev.cores.intersects(w.cores)
                    && prev.start_ns < w.end_ns
                    && w.start_ns < prev.end_ns
                {
                    return Err(RtError::OverlappingWindow);
                }
                if prev.partition == w.partition {
                    if prev.binding != w.binding {
                        return Err(RtError::InvalidCoreBinding);
                    }
                    if w.binding != CoreBinding::Smp && prev.cores != w.cores {
                        return Err(RtError::InvalidCoreBinding);
                    }
                } else if (prev.binding == CoreBinding::Amp || w.binding == CoreBinding::Amp)
                    && prev.cores.intersects(w.cores)
                {
                    return Err(RtError::InvalidCoreBinding);
                }
            }
            sched.windows[idx] = *w;
        }
        sched.count = input.len();
        Ok(sched)
    }

    /// Major-frame period in nanoseconds.
    #[inline]
    pub const fn major_frame_ns(&self) -> u64 {
        self.major_frame_ns
    }

    /// Number of cores the schedule covers.
    #[inline]
    pub const fn num_cores(&self) -> usize {
        self.num_cores
    }

    /// Validated MIF start offsets.
    #[inline]
    pub fn minor_starts(&self) -> &[u64] {
        &self.minor_starts[..self.minor_count]
    }

    /// Validated windows.
    #[inline]
    pub fn windows(&self) -> &[CoreWindow] {
        &self.windows[..self.count]
    }

    /// Index of the MIF containing `offset_ns` (clamped to the last MIF).
    pub fn minor_frame_at(&self, offset_ns: u64) -> usize {
        let mut k = self.minor_count - 1;
        while k > 0 && self.minor_starts[k] > offset_ns {
            k -= 1;
        }
        k
    }

    /// Exclusive end offset of MIF `k` (the next MIF start or the MAF end).
    pub fn minor_end(&self, k: usize) -> u64 {
        if k + 1 < self.minor_count {
            self.minor_starts[k + 1]
        } else {
            self.major_frame_ns
        }
    }

    /// Next MIF boundary strictly after `offset_ns`, or the MAF end.
    pub fn next_barrier_ns(&self, offset_ns: u64) -> u64 {
        if offset_ns >= self.major_frame_ns {
            return self.major_frame_ns;
        }
        self.minor_end(self.minor_frame_at(offset_ns))
    }

    /// Partition running on `core` at `offset_ns`, if any.
    pub fn active_on(&self, core: usize, offset_ns: u64) -> Option<PartitionId> {
        if core >= self.num_cores || offset_ns >= self.major_frame_ns {
            return None;
        }
        self.windows()
            .iter()
            .find(|w| w.cores.contains(core) && w.start_ns <= offset_ns && offset_ns < w.end_ns)
            .map(|w| w.partition)
    }

    /// Absolute release time of MIF `mif` in major frame `frame`, from a common `epoch_ns`.
    ///
    /// All cores compute the same value, so every core is released at the same instant.
    pub fn release_ns(&self, epoch_ns: u64, frame: u64, mif: usize) -> Option<u64> {
        if mif >= self.minor_count {
            return None;
        }
        frame
            .checked_mul(self.major_frame_ns)?
            .checked_add(self.minor_starts[mif])?
            .checked_add(epoch_ns)
    }
}

/// Outcome of [`MifBarrier::arrive`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BarrierArrival {
    /// The core is recorded; others are still missing.
    Waiting,
    /// This arrival completed the barrier and opened the next generation.
    Released,
    /// The caller's generation already completed (late arrival or retry).
    Stale,
    /// The core is not a participant.
    NotParticipant,
}

const GEN_SHIFT: u32 = 32;
const ARRIVED_MASK: u64 = u32::MAX as u64;

/// Lock-free MIF arrival barrier: generation in the upper 32 bits, arrival mask in the lower.
pub struct MifBarrier {
    packed: AtomicU64,
    participants: CoreMask,
}

impl MifBarrier {
    /// Creates a barrier for `participants` at generation `0`.
    pub fn new(participants: CoreMask) -> Result<Self, RtError> {
        if participants.is_empty() {
            return Err(RtError::InvalidCoreBinding);
        }
        Ok(Self {
            packed: AtomicU64::new(0),
            participants,
        })
    }

    /// Current generation; waiting cores spin until it changes.
    pub fn generation(&self) -> u32 {
        (self.packed.load(Ordering::Acquire) >> GEN_SHIFT) as u32
    }

    /// Records `core`'s arrival at `generation`. Repeated arrivals are idempotent.
    pub fn arrive(&self, core: usize, generation: u32) -> BarrierArrival {
        if !self.participants.contains(core) {
            return BarrierArrival::NotParticipant;
        }
        let bit = 1u64 << core;
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            if (cur >> GEN_SHIFT) as u32 != generation {
                return BarrierArrival::Stale;
            }
            let arrived = (cur & ARRIVED_MASK) | bit;
            let (next, result) = if arrived == u64::from(self.participants.0) {
                (
                    u64::from(generation.wrapping_add(1)) << GEN_SHIFT,
                    BarrierArrival::Released,
                )
            } else {
                ((cur & !ARRIVED_MASK) | arrived, BarrierArrival::Waiting)
            };
            if next == cur {
                return result;
            }
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return result,
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Dispatch decision computed for a single core at a given monotonic timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MifDispatchSlot {
    /// Major-frame index since `epoch_ns`.
    pub frame: u64,
    /// Minor-frame index inside `frame`.
    pub mif: usize,
    /// Offset in nanoseconds within the current major frame.
    pub offset_ns: u64,
    /// Active partition assigned to this core at `offset_ns`, if any.
    pub partition: Option<PartitionId>,
    /// Absolute timestamp of the next MIF synchronization barrier.
    pub next_barrier_ns: u64,
    /// Current barrier generation expected when entering that boundary.
    pub barrier_generation: u32,
}

/// Live MAF/MIF schedule dispatcher coupling [`MultiCoreSchedule`] with [`MifBarrier`].
pub struct MifDispatcher {
    schedule: MultiCoreSchedule,
    barrier: MifBarrier,
    epoch_ns: u64,
    overruns: AtomicU64,
}

impl MifDispatcher {
    /// Creates a dispatcher anchored at `epoch_ns` across all cores in `schedule`.
    pub fn new(schedule: MultiCoreSchedule, epoch_ns: u64) -> Result<Self, RtError> {
        let participants = CoreMask::first(schedule.num_cores());
        let barrier = MifBarrier::new(participants)?;
        Ok(Self {
            schedule,
            barrier,
            epoch_ns,
            overruns: AtomicU64::new(0),
        })
    }

    /// Reference to the validated underlying schedule.
    #[inline]
    pub const fn schedule(&self) -> &MultiCoreSchedule {
        &self.schedule
    }

    /// Common major-frame epoch timestamp in nanoseconds.
    #[inline]
    pub const fn epoch_ns(&self) -> u64 {
        self.epoch_ns
    }

    /// Current global [`MifBarrier`] generation.
    #[inline]
    pub fn barrier_generation(&self) -> u32 {
        self.barrier.generation()
    }

    /// Total number of recorded MIF deadline overruns.
    #[inline]
    pub fn overrun_count(&self) -> u64 {
        self.overruns.load(Ordering::Acquire)
    }

    /// Computes the active dispatch slot for `core` at monotonic timestamp `now_ns`.
    ///
    /// Returns `None` if `core >= num_cores` or `now_ns < epoch_ns`.
    pub fn dispatch_at(&self, core: usize, now_ns: u64) -> Option<MifDispatchSlot> {
        if core >= self.schedule.num_cores() {
            return None;
        }
        let elapsed = now_ns.checked_sub(self.epoch_ns)?;
        let maf = self.schedule.major_frame_ns();
        let frame = elapsed / maf;
        let offset_ns = elapsed % maf;
        let mif = self.schedule.minor_frame_at(offset_ns);
        let partition = self.schedule.active_on(core, offset_ns);
        let next_barrier_ns = frame
            .checked_mul(maf)?
            .checked_add(self.schedule.minor_end(mif))?
            .checked_add(self.epoch_ns)?;
        Some(MifDispatchSlot {
            frame,
            mif,
            offset_ns,
            partition,
            next_barrier_ns,
            barrier_generation: self.barrier.generation(),
        })
    }

    /// Records `core`'s arrival at MIF barrier `generation`, counting an overrun
    /// if `now_ns` exceeded `deadline_ns`.
    pub fn enter_barrier(
        &self,
        core: usize,
        generation: u32,
        now_ns: u64,
        deadline_ns: u64,
    ) -> BarrierArrival {
        if now_ns > deadline_ns {
            self.overruns.fetch_add(1, Ordering::Relaxed);
        }
        self.barrier.arrive(core, generation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(p: u16, binding: CoreBinding, cores: u32, start_ns: u64, end_ns: u64) -> CoreWindow {
        CoreWindow {
            partition: PartitionId(p),
            binding,
            cores: CoreMask(cores),
            start_ns,
            end_ns,
        }
    }

    #[test]
    fn amp_bmp_smp_schedule_validates_and_resolves() {
        let overlapping = [
            w(2, CoreBinding::Bmp, 0b0110, 0, 400),
            w(3, CoreBinding::Smp, 0b1100, 300, 450),
        ];
        assert_eq!(
            MultiCoreSchedule::new(1000, 4, &[0], &overlapping),
            Err(RtError::OverlappingWindow)
        );

        let windows = [
            w(1, CoreBinding::Amp, 0b0001, 0, 500),
            w(1, CoreBinding::Amp, 0b0001, 500, 1000),
            w(2, CoreBinding::Bmp, 0b0110, 0, 400),
            w(3, CoreBinding::Smp, 0b1110, 500, 900),
            w(3, CoreBinding::Smp, 0b1000, 0, 450),
        ];
        let s = MultiCoreSchedule::new(1000, 4, &[0, 500], &windows).unwrap();
        assert_eq!(s.active_on(0, 999), Some(PartitionId(1)));
        assert_eq!(s.active_on(1, 100), Some(PartitionId(2)));
        assert_eq!(s.active_on(1, 450), None);
        assert_eq!(s.active_on(2, 600), Some(PartitionId(3)));
        assert_eq!(s.active_on(3, 100), Some(PartitionId(3)));
        assert_eq!(s.active_on(4, 0), None);
        assert_eq!(s.next_barrier_ns(0), 500);
        assert_eq!(s.next_barrier_ns(500), 1000);
        assert_eq!(s.release_ns(7, 2, 1), Some(2507));
        assert_eq!(s.release_ns(0, u64::MAX, 1), None);
        assert_eq!(s.release_ns(0, 0, 2), None);
    }

    #[test]
    fn window_must_stay_inside_one_minor_frame() {
        let windows = [w(1, CoreBinding::Smp, 0b11, 400, 600)];
        assert_eq!(
            MultiCoreSchedule::new(1000, 2, &[0, 500], &windows),
            Err(RtError::WindowCrossesMinorFrame)
        );
    }

    #[test]
    fn binding_rules_are_enforced() {
        let amp_two_cores = [w(1, CoreBinding::Amp, 0b11, 0, 10)];
        assert_eq!(
            MultiCoreSchedule::new(100, 2, &[0], &amp_two_cores),
            Err(RtError::InvalidCoreBinding)
        );
        let amp_core_shared = [
            w(1, CoreBinding::Amp, 0b01, 0, 10),
            w(2, CoreBinding::Smp, 0b11, 20, 30),
        ];
        assert_eq!(
            MultiCoreSchedule::new(100, 2, &[0], &amp_core_shared),
            Err(RtError::InvalidCoreBinding)
        );
        let bmp_moves = [
            w(1, CoreBinding::Bmp, 0b01, 0, 10),
            w(1, CoreBinding::Bmp, 0b10, 20, 30),
        ];
        assert_eq!(
            MultiCoreSchedule::new(100, 2, &[0], &bmp_moves),
            Err(RtError::InvalidCoreBinding)
        );
        let mixed = [
            w(1, CoreBinding::Bmp, 0b01, 0, 10),
            w(1, CoreBinding::Smp, 0b01, 20, 30),
        ];
        assert_eq!(
            MultiCoreSchedule::new(100, 2, &[0], &mixed),
            Err(RtError::InvalidCoreBinding)
        );
        let off_cpu = [w(1, CoreBinding::Smp, 0b100, 0, 10)];
        assert_eq!(
            MultiCoreSchedule::new(100, 2, &[0], &off_cpu),
            Err(RtError::InvalidCoreBinding)
        );
        let smp_moves = [
            w(1, CoreBinding::Smp, 0b01, 0, 10),
            w(1, CoreBinding::Smp, 0b11, 20, 30),
        ];
        assert!(MultiCoreSchedule::new(100, 2, &[0], &smp_moves).is_ok());
    }

    #[test]
    fn minor_frames_must_be_increasing_from_zero() {
        let windows = [w(1, CoreBinding::Smp, 0b1, 0, 10)];
        for minors in [&[][..], &[5], &[0, 0], &[0, 100], &[0, 60, 50]] {
            assert!(MultiCoreSchedule::new(100, 1, minors, &windows).is_err());
        }
    }

    #[test]
    fn barrier_releases_once_per_generation() {
        let b = MifBarrier::new(CoreMask(0b111)).unwrap();
        assert_eq!(b.arrive(3, 0), BarrierArrival::NotParticipant);
        assert_eq!(b.arrive(0, 0), BarrierArrival::Waiting);
        assert_eq!(b.arrive(0, 0), BarrierArrival::Waiting);
        assert_eq!(b.arrive(2, 0), BarrierArrival::Waiting);
        assert_eq!(b.arrive(1, 0), BarrierArrival::Released);
        assert_eq!(b.generation(), 1);
        assert_eq!(b.arrive(1, 0), BarrierArrival::Stale);
        assert_eq!(b.arrive(1, 1), BarrierArrival::Waiting);
        assert!(MifBarrier::new(CoreMask(0)).is_err());
    }

    #[test]
    fn dispatcher_computes_slots_and_counts_overruns() {
        let windows = [
            w(1, CoreBinding::Amp, 0b01, 0, 400),
            w(2, CoreBinding::Amp, 0b10, 500, 900),
        ];
        let sched = MultiCoreSchedule::new(1000, 2, &[0, 500], &windows).unwrap();
        let disp = MifDispatcher::new(sched, 100).unwrap();

        assert!(disp.dispatch_at(0, 99).is_none());
        assert!(disp.dispatch_at(2, 200).is_none());

        let s0 = disp.dispatch_at(0, 250).unwrap();
        assert_eq!(s0.frame, 0);
        assert_eq!(s0.mif, 0);
        assert_eq!(s0.offset_ns, 150);
        assert_eq!(s0.partition, Some(PartitionId(1)));
        assert_eq!(s0.next_barrier_ns, 600);
        assert_eq!(s0.barrier_generation, 0);

        let s1 = disp.dispatch_at(1, 1650).unwrap();
        assert_eq!(s1.frame, 1);
        assert_eq!(s1.mif, 1);
        assert_eq!(s1.offset_ns, 550);
        assert_eq!(s1.partition, Some(PartitionId(2)));
        assert_eq!(s1.next_barrier_ns, 2100);

        assert_eq!(disp.enter_barrier(0, 0, 610, 600), BarrierArrival::Waiting);
        assert_eq!(disp.enter_barrier(1, 0, 595, 600), BarrierArrival::Released);
        assert_eq!(disp.barrier_generation(), 1);
        assert_eq!(disp.overrun_count(), 1);
    }
}
