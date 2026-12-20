//! Pure-safe virtual `v4l2loopback` frame-queue ring model.
//!
//! Tracks explicit slot ownership across:
//! `Free -> ProducerOwned -> Ready -> ConsumerOwned -> Free`,
//! guaranteeing strict slot conservation and zero-leak reclamation on
//! `stream_off` / reset.

/// Pixel formats supported by the virtual `v4l2loopback` queue model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V4l2PixelFormat {
    /// Packed YUV 4:2:2 (`YUYV`, 16 bpp).
    Yuyv,
    /// Semi-planar YUV 4:2:0 (`NV12`, 12 bpp).
    Nv12,
    /// Compressed Motion-JPEG (`MJPG`).
    Mjpeg,
    /// Packed 24-bit RGB (`RGB3`, 24 bpp).
    Rgb24,
    /// Packed 32-bit RGBA (`AB24`, 32 bpp).
    Rgba32,
}

impl V4l2PixelFormat {
    /// FourCC tag matching Linux `videodev2.h`.
    #[inline]
    pub const fn fourcc(self) -> [u8; 4] {
        match self {
            Self::Yuyv => *b"YUYV",
            Self::Nv12 => *b"NV12",
            Self::Mjpeg => *b"MJPG",
            Self::Rgb24 => *b"RGB3",
            Self::Rgba32 => *b"AB24",
        }
    }

    /// Computes `(bytesperline, sizeimage)` for `width x height` with checked arithmetic.
    pub const fn compute_frame_layout(self, width: u32, height: u32) -> Option<(u32, u32)> {
        if width == 0 || height == 0 {
            return None;
        }
        match self {
            Self::Yuyv => {
                if !width.is_multiple_of(2) {
                    return None;
                }
                let Some(bpl) = width.checked_mul(2) else {
                    return None;
                };
                let Some(size) = bpl.checked_mul(height) else {
                    return None;
                };
                Some((bpl, size))
            }
            Self::Nv12 => {
                if !width.is_multiple_of(2) || !height.is_multiple_of(2) {
                    return None;
                }
                let Some(y) = width.checked_mul(height) else {
                    return None;
                };
                let Some(t) = y.checked_mul(3) else {
                    return None;
                };
                Some((width, t / 2))
            }
            Self::Rgb24 => {
                let Some(bpl) = width.checked_mul(3) else {
                    return None;
                };
                let Some(size) = bpl.checked_mul(height) else {
                    return None;
                };
                Some((bpl, size))
            }
            Self::Rgba32 => {
                let Some(bpl) = width.checked_mul(4) else {
                    return None;
                };
                let Some(size) = bpl.checked_mul(height) else {
                    return None;
                };
                Some((bpl, size))
            }
            Self::Mjpeg => {
                // Worst-case compressed frame budget: 2 bytes/pixel upper bound.
                let Some(px) = width.checked_mul(height) else {
                    return None;
                };
                let Some(size) = px.checked_mul(2) else {
                    return None;
                };
                Some((0, size))
            }
        }
    }
}

/// Configured stream geometry for a `v4l2loopback` queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V4l2FormatConfig {
    /// Pixel format.
    pub pixel_format: V4l2PixelFormat,
    /// Frame width in pixels.
    pub width: u32,
    /// Frame height in pixels.
    pub height: u32,
    /// Bytes per scanline (0 for compressed formats like MJPEG).
    pub bytes_per_line: u32,
    /// Maximum buffer size in bytes.
    pub size_image: u32,
}

impl V4l2FormatConfig {
    /// Creates a validated format config using the pixel format's layout rules.
    pub const fn new(pixel_format: V4l2PixelFormat, width: u32, height: u32) -> Option<Self> {
        let Some((bytes_per_line, size_image)) = pixel_format.compute_frame_layout(width, height)
        else {
            return None;
        };
        Some(Self {
            pixel_format,
            width,
            height,
            bytes_per_line,
            size_image,
        })
    }
}

/// Per-slot ownership state in the `v4l2loopback` ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotState {
    /// Available for producer acquisition.
    Free,
    /// Checked out by producer (`VIDIOC_DQBUF` on output side).
    ProducerOwned,
    /// Filled and queued waiting for consumer.
    Ready,
    /// Checked out by consumer (`VIDIOC_DQBUF` on capture side).
    ConsumerOwned,
}

/// Queue overflow policy when no `Free` slot exists for a new producer frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverflowPolicy {
    /// Return [`LoopbackError::QueueFull`] without disturbing queued frames.
    RejectNew,
    /// Recycle the oldest `Ready` frame slot for the producer.
    DropOldest,
}

/// Error returned by [`V4l2LoopbackQueue`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoopbackError {
    /// Invalid or overflowing frame format.
    InvalidFormat,
    /// Payload exceeds configured `size_image`.
    FrameTooLarge,
    /// No free (or droppable ready) slot available.
    QueueFull,
    /// No ready frame available for consumer dequeue.
    QueueEmpty,
    /// Slot index out of range or in the wrong ownership state.
    InvalidSlotState,
}

/// Frame metadata attached to each queued `v4l2loopback` slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V4l2FrameMeta {
    /// Monotonic sequence number assigned when committed by producer.
    pub sequence: u64,
    /// Capture timestamp in nanoseconds.
    pub timestamp_ns: u64,
    /// Actual valid bytes in the buffer (`<= size_image`).
    pub bytes_used: u32,
    /// Keyframe / sync frame indicator.
    pub keyframe: bool,
}

impl V4l2FrameMeta {
    const EMPTY: Self = Self {
        sequence: 0,
        timestamp_ns: 0,
        bytes_used: 0,
        keyframe: false,
    };
}

/// Telemetry counters for a `v4l2loopback` queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoopbackStats {
    /// Slots currently free.
    pub free_count: usize,
    /// Slots checked out by producer.
    pub producer_count: usize,
    /// Slots queued and ready for consumer.
    pub ready_count: usize,
    /// Slots checked out by consumer.
    pub consumer_count: usize,
    /// Frames successfully committed by producer.
    pub frames_produced: u64,
    /// Frames successfully dequeued by consumer.
    pub frames_consumed: u64,
    /// Ready frames dropped by `DropOldest` policy.
    pub frames_dropped: u64,
    /// Slots reclaimed during `stream_off` / reset.
    pub reclaimed_slots: u64,
}

/// Fixed-capacity virtual `v4l2loopback` frame-queue ring model.
#[derive(Clone, Debug)]
pub struct V4l2LoopbackQueue<const SLOTS: usize> {
    format: V4l2FormatConfig,
    policy: OverflowPolicy,
    states: [SlotState; SLOTS],
    meta: [V4l2FrameMeta; SLOTS],
    ready_fifo: [usize; SLOTS],
    fifo_head: usize,
    fifo_tail: usize,
    ready_count: usize,
    next_sequence: u64,
    frames_produced: u64,
    frames_consumed: u64,
    frames_dropped: u64,
    reclaimed_slots: u64,
}

impl<const SLOTS: usize> V4l2LoopbackQueue<SLOTS> {
    /// Creates a new `v4l2loopback` queue with `SLOTS >= 2` buffers.
    pub const fn new(format: V4l2FormatConfig, policy: OverflowPolicy) -> Self {
        const {
            assert!(SLOTS >= 2, "V4l2LoopbackQueue requires at least 2 slots");
        }
        Self {
            format,
            policy,
            states: [SlotState::Free; SLOTS],
            meta: [V4l2FrameMeta::EMPTY; SLOTS],
            ready_fifo: [0; SLOTS],
            fifo_head: 0,
            fifo_tail: 0,
            ready_count: 0,
            next_sequence: 0,
            frames_produced: 0,
            frames_consumed: 0,
            frames_dropped: 0,
            reclaimed_slots: 0,
        }
    }

    /// Configured format metadata.
    #[inline]
    pub const fn format(&self) -> V4l2FormatConfig {
        self.format
    }

    /// Acquires a slot for producer writing.
    ///
    /// With [`OverflowPolicy::DropOldest`], pops and recycles the oldest `Ready`
    /// slot if no `Free` slot exists.
    pub fn acquire_producer_slot(&mut self) -> Result<usize, LoopbackError> {
        let mut i = 0;
        while i < SLOTS {
            if self.states[i] == SlotState::Free {
                self.states[i] = SlotState::ProducerOwned;
                return Ok(i);
            }
            i += 1;
        }
        if self.policy == OverflowPolicy::DropOldest && self.ready_count > 0 {
            let slot = self.pop_ready_slot()?;
            self.frames_dropped = self.frames_dropped.saturating_add(1);
            self.states[slot] = SlotState::ProducerOwned;
            return Ok(slot);
        }
        Err(LoopbackError::QueueFull)
    }

    /// Commits a producer-owned slot into the `Ready` FIFO.
    pub fn commit_producer_slot(
        &mut self,
        slot: usize,
        bytes_used: u32,
        timestamp_ns: u64,
        keyframe: bool,
    ) -> Result<u64, LoopbackError> {
        if slot >= SLOTS || self.states[slot] != SlotState::ProducerOwned {
            return Err(LoopbackError::InvalidSlotState);
        }
        if bytes_used > self.format.size_image {
            return Err(LoopbackError::FrameTooLarge);
        }
        let seq = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        self.meta[slot] = V4l2FrameMeta {
            sequence: seq,
            timestamp_ns,
            bytes_used,
            keyframe,
        };
        self.states[slot] = SlotState::Ready;
        self.ready_fifo[self.fifo_head] = slot;
        self.fifo_head = (self.fifo_head + 1) % SLOTS;
        self.ready_count += 1;
        self.frames_produced = self.frames_produced.saturating_add(1);
        Ok(seq)
    }

    fn pop_ready_slot(&mut self) -> Result<usize, LoopbackError> {
        if self.ready_count == 0 {
            return Err(LoopbackError::QueueEmpty);
        }
        let slot = self.ready_fifo[self.fifo_tail];
        self.fifo_tail = (self.fifo_tail + 1) % SLOTS;
        self.ready_count -= 1;
        Ok(slot)
    }

    /// Dequeues the oldest `Ready` frame for consumer reading.
    pub fn dequeue_consumer_slot(&mut self) -> Result<(usize, V4l2FrameMeta), LoopbackError> {
        let slot = self.pop_ready_slot()?;
        self.states[slot] = SlotState::ConsumerOwned;
        self.frames_consumed = self.frames_consumed.saturating_add(1);
        Ok((slot, self.meta[slot]))
    }

    /// Releases a consumer-owned slot back to `Free`.
    pub fn release_consumer_slot(&mut self, slot: usize) -> Result<(), LoopbackError> {
        if slot >= SLOTS || self.states[slot] != SlotState::ConsumerOwned {
            return Err(LoopbackError::InvalidSlotState);
        }
        self.states[slot] = SlotState::Free;
        Ok(())
    }

    /// Reclaims every non-free slot back to `Free` (`VIDIOC_STREAMOFF`).
    ///
    /// Returns the count of reclaimed slots.
    pub fn stream_off(&mut self) -> usize {
        let mut reclaimed = 0usize;
        let mut i = 0;
        while i < SLOTS {
            if self.states[i] != SlotState::Free {
                reclaimed += 1;
                self.states[i] = SlotState::Free;
            }
            self.meta[i] = V4l2FrameMeta::EMPTY;
            i += 1;
        }
        self.fifo_head = 0;
        self.fifo_tail = 0;
        self.ready_count = 0;
        self.reclaimed_slots = self.reclaimed_slots.saturating_add(reclaimed as u64);
        reclaimed
    }

    /// Returns a snapshot of slot ownership counts and counters.
    pub fn stats(&self) -> LoopbackStats {
        let mut free_count = 0;
        let mut producer_count = 0;
        let mut ready_count = 0;
        let mut consumer_count = 0;
        let mut i = 0;
        while i < SLOTS {
            match self.states[i] {
                SlotState::Free => free_count += 1,
                SlotState::ProducerOwned => producer_count += 1,
                SlotState::Ready => ready_count += 1,
                SlotState::ConsumerOwned => consumer_count += 1,
            }
            i += 1;
        }
        LoopbackStats {
            free_count,
            producer_count,
            ready_count,
            consumer_count,
            frames_produced: self.frames_produced,
            frames_consumed: self.frames_consumed,
            frames_dropped: self.frames_dropped,
            reclaimed_slots: self.reclaimed_slots,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pixel_format_layouts_checked() {
        let nv12 = V4l2FormatConfig::new(V4l2PixelFormat::Nv12, 1920, 1080).unwrap();
        assert_eq!(nv12.bytes_per_line, 1920);
        assert_eq!(nv12.size_image, 1920 * 1080 * 3 / 2);
        assert!(V4l2FormatConfig::new(V4l2PixelFormat::Nv12, 1921, 1080).is_none());
        assert!(V4l2FormatConfig::new(V4l2PixelFormat::Yuyv, u32::MAX, 2).is_none());
        assert_eq!(V4l2PixelFormat::Yuyv.fourcc(), *b"YUYV");
        assert_eq!(V4l2PixelFormat::Nv12.fourcc(), *b"NV12");
        assert_eq!(V4l2PixelFormat::Mjpeg.fourcc(), *b"MJPG");
        assert_eq!(V4l2PixelFormat::Rgb24.fourcc(), *b"RGB3");
        assert_eq!(V4l2PixelFormat::Rgba32.fourcc(), *b"AB24");
    }

    #[test]
    fn loopback_lifecycle_drop_oldest_and_stream_off() {
        let fmt = V4l2FormatConfig::new(V4l2PixelFormat::Yuyv, 640, 480).unwrap();
        let mut q: V4l2LoopbackQueue<3> = V4l2LoopbackQueue::new(fmt, OverflowPolicy::DropOldest);

        for i in 0..3u64 {
            let s = q.acquire_producer_slot().unwrap();
            assert_eq!(q.commit_producer_slot(s, 1024, i * 33, true), Ok(i));
        }
        // Fourth acquire drops oldest Ready frame (seq 0).
        let s = q.acquire_producer_slot().unwrap();
        assert_eq!(q.commit_producer_slot(s, 2048, 99, false), Ok(3));

        let (cs, meta) = q.dequeue_consumer_slot().unwrap();
        assert_eq!(meta.sequence, 1);
        assert_eq!(meta.bytes_used, 1024);

        let st = q.stats();
        assert_eq!(
            st.free_count + st.producer_count + st.ready_count + st.consumer_count,
            3
        );
        assert_eq!(st.ready_count, 2);
        assert_eq!(st.consumer_count, 1);
        assert_eq!(st.frames_dropped, 1);

        // Oversized payload is rejected.
        let p = q.release_consumer_slot(cs);
        assert_eq!(p, Ok(()));
        let ps = q.acquire_producer_slot().unwrap();
        assert_eq!(
            q.commit_producer_slot(ps, fmt.size_image + 1, 120, false),
            Err(LoopbackError::FrameTooLarge)
        );

        let reclaimed = q.stream_off();
        assert_eq!(reclaimed, 3); // 2 Ready + 1 ProducerOwned
        assert_eq!(q.stats().free_count, 3);
    }

    #[test]
    fn reject_new_policy_preserves_ready_frames() {
        let fmt = V4l2FormatConfig::new(V4l2PixelFormat::Rgb24, 320, 240).unwrap();
        let mut q: V4l2LoopbackQueue<2> = V4l2LoopbackQueue::new(fmt, OverflowPolicy::RejectNew);
        let s0 = q.acquire_producer_slot().unwrap();
        let s1 = q.acquire_producer_slot().unwrap();
        q.commit_producer_slot(s0, 100, 1, true).unwrap();
        q.commit_producer_slot(s1, 100, 2, true).unwrap();
        assert_eq!(q.acquire_producer_slot(), Err(LoopbackError::QueueFull));
        let (_, m) = q.dequeue_consumer_slot().unwrap();
        assert_eq!(m.sequence, 0);
    }
}
