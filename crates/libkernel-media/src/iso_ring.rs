//! Pure-safe, lock-free single-producer single-consumer (SPSC) isochronous
//! PCM ring buffer and matching index state machine.
//!
//! Uses only `core::sync::atomic` with `Acquire`/`Release` ordering so the
//! entire crate stays `#![forbid(unsafe_code)]`.

use core::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// USB Start-of-Frame (SOF) modulus (11-bit frame counter `0..2048`).
pub const USB_SOF_MODULUS: u16 = 2048;

/// Error returned by [`IsoRingIndex`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsoRingError {
    /// Ring capacity must be at least 2 frames.
    InvalidCapacity,
    /// Producer attempted to write more frames than currently free.
    Overrun,
    /// Consumer attempted to read more frames than currently filled.
    Underrun,
}

/// Snapshot of isochronous ring counters and continuity telemetry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IsoRingStats {
    /// Total frames committed by the producer.
    pub written_frames: u64,
    /// Total frames consumed by the consumer.
    pub read_frames: u64,
    /// Frames dropped due to producer overrun (ring full).
    pub overrun_drops: u64,
    /// Number of consumer underrun events.
    pub underrun_events: u64,
    /// Total silence/missing frames synthesized on underrun.
    pub underrun_frames: u64,
    /// Frames reclaimed on stream stop/reset.
    pub reclaimed_frames: u64,
    /// Number of producer index wraparounds.
    pub wrap_count: u64,
    /// Last observed USB SOF frame number.
    pub last_sof: u16,
    /// Number of SOF continuity gaps observed (`delta != 1` mod 2048).
    pub sof_discontinuities: u64,
}

/// Pure arithmetic index & conservation state machine for an isochronous PCM
/// ring buffer.
///
/// Mirrors the unbounded Verus proof model in
/// `formal/verus/media_iso_ring_invariants.rs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IsoRingIndex {
    capacity: usize,
    producer: usize,
    consumer: usize,
    fill: usize,
    written_frames: u64,
    read_frames: u64,
    overrun_drops: u64,
    underrun_events: u64,
    underrun_frames: u64,
    reclaimed_frames: u64,
    wrap_count: u64,
    last_sof: u16,
    sof_initialized: bool,
    sof_discontinuities: u64,
}

impl IsoRingIndex {
    /// Constructs a new empty ring index with `capacity >= 2`.
    #[inline]
    pub const fn new(capacity: usize) -> Option<Self> {
        if capacity < 2 {
            return None;
        }
        Some(Self {
            capacity,
            producer: 0,
            consumer: 0,
            fill: 0,
            written_frames: 0,
            read_frames: 0,
            overrun_drops: 0,
            underrun_events: 0,
            underrun_frames: 0,
            reclaimed_frames: 0,
            wrap_count: 0,
            last_sof: 0,
            sof_initialized: false,
            sof_discontinuities: 0,
        })
    }

    /// Ring capacity in frames.
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Producer write cursor (`0..capacity`).
    #[inline]
    pub const fn producer(&self) -> usize {
        self.producer
    }

    /// Consumer read cursor (`0..capacity`).
    #[inline]
    pub const fn consumer(&self) -> usize {
        self.consumer
    }

    /// Frames currently buffered (`0..=capacity`).
    #[inline]
    pub const fn fill(&self) -> usize {
        self.fill
    }

    /// Free frame slots available for the producer.
    #[inline]
    pub const fn available_write(&self) -> usize {
        self.capacity - self.fill
    }

    /// Checks SOF continuity modulo [`USB_SOF_MODULUS`] (`2048`).
    #[inline]
    pub fn record_sof(&mut self, sof: u16) -> bool {
        let masked = sof & (USB_SOF_MODULUS - 1);
        let continuous = if self.sof_initialized {
            let expected = (self.last_sof + 1) & (USB_SOF_MODULUS - 1);
            if masked != expected {
                self.sof_discontinuities = self.sof_discontinuities.saturating_add(1);
                false
            } else {
                true
            }
        } else {
            self.sof_initialized = true;
            true
        };
        self.last_sof = masked;
        continuous
    }

    /// Writes `count` frames, dropping any excess on overrun.
    ///
    /// Returns `(accepted_frames, dropped_frames)`.
    #[inline]
    pub fn write(&mut self, count: usize, sof: u16) -> (usize, usize) {
        self.record_sof(sof);
        let free = self.available_write();
        let accepted = if count <= free { count } else { free };
        let dropped = count - accepted;
        if accepted > 0 {
            let sum = self.producer + accepted;
            if sum >= self.capacity {
                self.producer = sum - self.capacity;
                self.wrap_count = self.wrap_count.saturating_add(1);
            } else {
                self.producer = sum;
            }
            self.fill += accepted;
            self.written_frames = self.written_frames.saturating_add(accepted as u64);
        }
        if dropped > 0 {
            self.overrun_drops = self.overrun_drops.saturating_add(dropped as u64);
        }
        (accepted, dropped)
    }

    /// Reads up to `count` frames, recording an underrun when `count > fill`.
    ///
    /// Returns `(read_frames, missing_frames)`.
    #[inline]
    pub fn read(&mut self, count: usize) -> (usize, usize) {
        let taken = if count <= self.fill { count } else { self.fill };
        let missing = count - taken;
        if taken > 0 {
            let sum = self.consumer + taken;
            if sum >= self.capacity {
                self.consumer = sum - self.capacity;
            } else {
                self.consumer = sum;
            }
            self.fill -= taken;
            self.read_frames = self.read_frames.saturating_add(taken as u64);
        }
        if missing > 0 {
            self.underrun_events = self.underrun_events.saturating_add(1);
            self.underrun_frames = self.underrun_frames.saturating_add(missing as u64);
        }
        (taken, missing)
    }

    /// Reclaims all buffered frames and resets cursors to 0.
    ///
    /// Returns the number of reclaimed frames.
    #[inline]
    pub fn reset(&mut self) -> usize {
        let reclaimed = self.fill;
        self.producer = 0;
        self.consumer = 0;
        self.fill = 0;
        self.sof_initialized = false;
        self.reclaimed_frames = self.reclaimed_frames.saturating_add(reclaimed as u64);
        reclaimed
    }

    /// Returns a snapshot of ring statistics.
    #[inline]
    pub const fn stats(&self) -> IsoRingStats {
        IsoRingStats {
            written_frames: self.written_frames,
            read_frames: self.read_frames,
            overrun_drops: self.overrun_drops,
            underrun_events: self.underrun_events,
            underrun_frames: self.underrun_frames,
            reclaimed_frames: self.reclaimed_frames,
            wrap_count: self.wrap_count,
            last_sof: self.last_sof,
            sof_discontinuities: self.sof_discontinuities,
        }
    }
}

/// Lock-free SPSC isochronous PCM ring buffer storing `u32` frames (e.g.,
/// packed `S32_LE` mono sample, 24-in-32 sample, or stereo `S16_LE` pair).
///
/// `FRAMES` must be a power of two `>= 2` (checked at compile time).
pub struct IsoPcmRing<const FRAMES: usize> {
    slots: [AtomicU32; FRAMES],
    head: AtomicUsize,
    tail: AtomicUsize,
    written_frames: AtomicU64,
    read_frames: AtomicU64,
    overrun_drops: AtomicU64,
    underrun_events: AtomicU64,
    underrun_frames: AtomicU64,
    reclaimed_frames: AtomicU64,
    wrap_count: AtomicU64,
    last_sof: AtomicU16,
    sof_discontinuities: AtomicU64,
}

impl<const FRAMES: usize> IsoPcmRing<FRAMES> {
    /// Creates an empty lock-free isochronous PCM ring buffer.
    pub const fn new() -> Self {
        const {
            assert!(
                FRAMES >= 2 && FRAMES.is_power_of_two(),
                "IsoPcmRing FRAMES must be a power of two >= 2"
            );
        }
        Self {
            slots: [const { AtomicU32::new(0) }; FRAMES],
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            written_frames: AtomicU64::new(0),
            read_frames: AtomicU64::new(0),
            overrun_drops: AtomicU64::new(0),
            underrun_events: AtomicU64::new(0),
            underrun_frames: AtomicU64::new(0),
            reclaimed_frames: AtomicU64::new(0),
            wrap_count: AtomicU64::new(0),
            last_sof: AtomicU16::new(u16::MAX),
            sof_discontinuities: AtomicU64::new(0),
        }
    }

    /// Ring capacity in frames.
    #[inline]
    pub const fn capacity(&self) -> usize {
        FRAMES
    }

    /// Approximate fill level (`0..=FRAMES`).
    #[inline]
    pub fn len(&self) -> usize {
        let head = self.head.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire);
        head.wrapping_sub(tail).min(FRAMES)
    }

    /// Returns `true` when no frames are currently queued.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Producer side: writes as many frames from `src` as fit without blocking.
    ///
    /// Excess frames are counted in `overrun_drops`. Returns `(accepted, dropped)`.
    pub fn write_frames(&self, src: &[u32], sof: u16) -> (usize, usize) {
        let masked_sof = sof & (USB_SOF_MODULUS - 1);
        let prev_sof = self.last_sof.swap(masked_sof, Ordering::Relaxed);
        if prev_sof != u16::MAX {
            let expected = (prev_sof + 1) & (USB_SOF_MODULUS - 1);
            if masked_sof != expected {
                self.sof_discontinuities.fetch_add(1, Ordering::Relaxed);
            }
        }

        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        let used = head.wrapping_sub(tail).min(FRAMES);
        let free = FRAMES - used;
        let accepted = src.len().min(free);
        let dropped = src.len() - accepted;

        let mask = FRAMES - 1;
        let mut i = 0;
        while i < accepted {
            let idx = head.wrapping_add(i) & mask;
            self.slots[idx].store(src[i], Ordering::Relaxed);
            i += 1;
        }

        if accepted > 0 {
            let old_idx = head & mask;
            let new_head = head.wrapping_add(accepted);
            if old_idx + accepted >= FRAMES {
                self.wrap_count.fetch_add(1, Ordering::Relaxed);
            }
            self.head.store(new_head, Ordering::Release);
            self.written_frames
                .fetch_add(accepted as u64, Ordering::Relaxed);
        }
        if dropped > 0 {
            self.overrun_drops
                .fetch_add(dropped as u64, Ordering::Relaxed);
        }

        (accepted, dropped)
    }

    /// Consumer side: reads up to `dst.len()` frames, zero-filling the tail on
    /// underrun.
    ///
    /// Returns `(read_frames, silence_frames)`.
    pub fn read_frames(&self, dst: &mut [u32]) -> (usize, usize) {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        let avail = head.wrapping_sub(tail).min(FRAMES);
        let taken = dst.len().min(avail);
        let missing = dst.len() - taken;

        let mask = FRAMES - 1;
        let mut i = 0;
        while i < taken {
            let idx = tail.wrapping_add(i) & mask;
            dst[i] = self.slots[idx].load(Ordering::Relaxed);
            i += 1;
        }
        let mut j = taken;
        while j < dst.len() {
            dst[j] = 0;
            j += 1;
        }

        if taken > 0 {
            let new_tail = tail.wrapping_add(taken);
            self.tail.store(new_tail, Ordering::Release);
            self.read_frames.fetch_add(taken as u64, Ordering::Relaxed);
        }
        if missing > 0 {
            self.underrun_events.fetch_add(1, Ordering::Relaxed);
            self.underrun_frames
                .fetch_add(missing as u64, Ordering::Relaxed);
        }

        (taken, missing)
    }

    /// Quiesced stream-stop reset: reclaims all queued frames and resets cursors.
    ///
    /// Caller must ensure neither producer nor consumer is executing concurrently
    /// with `reset` (enforced by `&mut self`).
    pub fn reset(&mut self) -> usize {
        let head = self.head.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire);
        let reclaimed = head.wrapping_sub(tail).min(FRAMES);
        self.head.store(0, Ordering::Release);
        self.tail.store(0, Ordering::Release);
        self.last_sof.store(u16::MAX, Ordering::Relaxed);
        self.reclaimed_frames
            .fetch_add(reclaimed as u64, Ordering::Relaxed);
        reclaimed
    }

    /// Returns a relaxed snapshot of telemetry counters.
    pub fn stats(&self) -> IsoRingStats {
        let raw_sof = self.last_sof.load(Ordering::Relaxed);
        IsoRingStats {
            written_frames: self.written_frames.load(Ordering::Relaxed),
            read_frames: self.read_frames.load(Ordering::Relaxed),
            overrun_drops: self.overrun_drops.load(Ordering::Relaxed),
            underrun_events: self.underrun_events.load(Ordering::Relaxed),
            underrun_frames: self.underrun_frames.load(Ordering::Relaxed),
            reclaimed_frames: self.reclaimed_frames.load(Ordering::Relaxed),
            wrap_count: self.wrap_count.load(Ordering::Relaxed),
            last_sof: if raw_sof == u16::MAX { 0 } else { raw_sof },
            sof_discontinuities: self.sof_discontinuities.load(Ordering::Relaxed),
        }
    }
}

impl<const FRAMES: usize> Default for IsoPcmRing<FRAMES> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_ring_index_wrap_overrun_underrun_and_reset() {
        assert!(IsoRingIndex::new(0).is_none());
        assert!(IsoRingIndex::new(1).is_none());
        let mut idx = IsoRingIndex::new(8).unwrap();

        assert_eq!(idx.write(6, 2047), (6, 0));
        assert_eq!(idx.fill(), 6);
        assert_eq!(idx.write(4, 0), (2, 2)); // SOF wraps 2047 -> 0 continuously
        assert_eq!(idx.fill(), 8);
        assert_eq!(idx.stats().sof_discontinuities, 0);
        assert_eq!(idx.stats().overrun_drops, 2);
        assert_eq!(idx.stats().wrap_count, 1);

        assert_eq!(idx.read(5), (5, 0));
        assert_eq!(idx.write(4, 5), (4, 0)); // SOF jump 0 -> 5
        assert_eq!(idx.stats().sof_discontinuities, 1);
        assert_eq!(idx.read(10), (7, 3));
        assert_eq!(idx.stats().underrun_events, 1);
        assert_eq!(idx.stats().underrun_frames, 3);

        assert_eq!(idx.write(3, 6), (3, 0));
        let reclaimed = idx.reset();
        assert_eq!(reclaimed, 3);
        assert_eq!(idx.fill(), 0);
        assert_eq!(idx.producer(), 0);
        assert_eq!(idx.consumer(), 0);
        let st = idx.stats();
        assert_eq!(st.written_frames, st.read_frames + st.reclaimed_frames);
    }

    #[test]
    fn iso_pcm_ring_round_trips_and_zero_fills_underrun() {
        let mut ring: IsoPcmRing<8> = IsoPcmRing::new();
        assert!(ring.is_empty());

        let input = [11, 22, 33, 44, 55, 66];
        assert_eq!(ring.write_frames(&input, 100), (6, 0));
        assert_eq!(ring.len(), 6);

        let mut out = [99u32; 4];
        assert_eq!(ring.read_frames(&mut out), (4, 0));
        assert_eq!(out, [11, 22, 33, 44]);

        // Wrap around the 8-slot boundary.
        let input2 = [77, 88, 99, 111, 222, 333, 444];
        assert_eq!(ring.write_frames(&input2, 101), (6, 1));
        assert_eq!(ring.len(), 8);

        let mut out2 = [1u32; 10];
        assert_eq!(ring.read_frames(&mut out2), (8, 2));
        assert_eq!(out2, [55, 66, 77, 88, 99, 111, 222, 333, 0, 0]);

        assert_eq!(ring.write_frames(&[7, 8], 105), (2, 0));
        assert_eq!(ring.reset(), 2);
        let st = ring.stats();
        assert_eq!(st.written_frames, st.read_frames + st.reclaimed_frames);
        assert_eq!(st.overrun_drops, 1);
        assert_eq!(st.underrun_events, 1);
        assert_eq!(st.underrun_frames, 2);
        assert_eq!(st.sof_discontinuities, 1);
    }
}
