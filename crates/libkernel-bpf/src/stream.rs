//! `bpf_stream` (`BPF_STREAM_STDOUT`, `BPF_STREAM_STDERR`, `bpf_prog_stream_read`) with
//! strict ring capacity caps, safe partial-read and zero-length-write handling, dropped-byte
//! accounting, and a `.mosstrace`-compatible 40-byte record emission hook
//! (`#![no_std]`, `#![forbid(unsafe_code)]`).

use alloc::boxed::Box;
use alloc::vec::Vec;

#[cfg(loom)]
use loom::sync::atomic::{AtomicU8, AtomicU64, Ordering};

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use crate::uapi::BpfError;

/// Default ring capacity for each `bpf_stream` channel (64 KiB).
pub const BPF_STREAM_DEFAULT_CAP: usize = 65_536;
/// Hard maximum ring capacity for a single `bpf_stream` channel (4 MiB).
pub const BPF_STREAM_MAX_CAP: usize = 4 * 1024 * 1024;
/// Fixed serialized byte length matching `.mosstrace` `TraceRecord` (`libkernel-ttd`).
pub const MOSSTRACE_RECORD_LEN: usize = 40;
/// `.mosstrace` event discriminant reserved for BPF stream events.
pub const MOSSTRACE_KIND_BPF_STREAM: u8 = 8;

/// Standard BPF stream identifiers matching Linux `enum bpf_stream_id`.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BpfStreamId {
    /// `BPF_STREAM_STDOUT` (1).
    Stdout = 1,
    /// `BPF_STREAM_STDERR` (2).
    Stderr = 2,
}

impl BpfStreamId {
    /// Decode a raw stream ID integer.
    #[inline]
    pub const fn from_raw(raw: u32) -> Result<Self, BpfError> {
        match raw {
            1 => Ok(Self::Stdout),
            2 => Ok(Self::Stderr),
            _ => Err(BpfError::InvalidArg),
        }
    }
}

/// `.mosstrace`-compatible 40-byte event record emitted by `bpf_stream` hooks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamTraceRecord {
    /// Monotonic global or per-stream sequence number.
    pub seq: u64,
    /// Monotonic timestamp in nanoseconds.
    pub timestamp_ns: u64,
    /// Logical CPU ID emitting the record.
    pub cpu: u16,
    /// Event discriminant (`MOSSTRACE_KIND_BPF_STREAM`).
    pub kind: u8,
    /// Stream flags (low byte holds [`BpfStreamId`] discriminant).
    pub flags: u8,
    /// Process / program identifier.
    pub pid: u32,
    /// First payload word (bytes written in this event).
    pub arg0: u64,
    /// Second payload word (bytes dropped in this event).
    pub arg1: u64,
}

impl StreamTraceRecord {
    /// Encodes this record in the exact 40-byte little-endian `.mosstrace` layout.
    pub fn encode_mosstrace_le(&self, dst: &mut [u8; MOSSTRACE_RECORD_LEN]) {
        dst[0..8].copy_from_slice(&self.seq.to_le_bytes());
        dst[8..16].copy_from_slice(&self.timestamp_ns.to_le_bytes());
        dst[16..18].copy_from_slice(&self.cpu.to_le_bytes());
        dst[18] = self.kind;
        dst[19] = self.flags;
        dst[20..24].copy_from_slice(&self.pid.to_le_bytes());
        dst[24..32].copy_from_slice(&self.arg0.to_le_bytes());
        dst[32..40].copy_from_slice(&self.arg1.to_le_bytes());
    }
}

/// Hook receiving `.mosstrace`-compatible records when `bpf_stream` emits bytes or drops them.
pub trait StreamTraceSink {
    /// Called after a non-zero write or drop event is recorded.
    fn on_record(&self, record: StreamTraceRecord);
}

/// Outcome returned by [`BpfStream::read`] / [`BpfStreamSet::prog_stream_read`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamReadResult {
    /// Number of bytes copied into the caller buffer.
    pub bytes_read: usize,
    /// Cumulative number of dropped bytes observed on this stream.
    pub dropped_bytes: u64,
}

/// Pure-safe bounded SPSC byte ring buffer for `BPF_STREAM_STDOUT` / `BPF_STREAM_STDERR`.
///
/// Uses per-byte `AtomicU8` storage with `Acquire`/`Release` cursor publication so
/// `#![forbid(unsafe_code)]` holds and Loom DPOR can verify zero torn reads and zero
/// overwrites of unread data.
pub struct BpfStream {
    id: BpfStreamId,
    buf: Box<[AtomicU8]>,
    capacity: usize,
    mask: usize,
    head: AtomicU64,
    tail: AtomicU64,
    dropped_bytes: AtomicU64,
    trace_seq: AtomicU64,
}

impl BpfStream {
    /// Creates a new stream ring buffer with `capacity` bytes (power of two, `>= 2` and `<= BPF_STREAM_MAX_CAP`).
    pub fn with_capacity(id: BpfStreamId, capacity: usize) -> Result<Self, BpfError> {
        if !(2..=BPF_STREAM_MAX_CAP).contains(&capacity) || !capacity.is_power_of_two() {
            return Err(BpfError::InvalidArg);
        }
        let mut storage = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            storage.push(AtomicU8::new(0));
        }
        Ok(Self {
            id,
            buf: storage.into_boxed_slice(),
            capacity,
            mask: capacity - 1,
            head: AtomicU64::new(0),
            tail: AtomicU64::new(0),
            dropped_bytes: AtomicU64::new(0),
            trace_seq: AtomicU64::new(1),
        })
    }

    /// Stream discriminant (`Stdout` or `Stderr`).
    #[inline]
    pub const fn id(&self) -> BpfStreamId {
        self.id
    }

    /// Strict ring byte capacity cap.
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Approximate unread byte count currently buffered.
    #[inline]
    pub fn len(&self) -> usize {
        let head = self.head.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire);
        (head.wrapping_sub(tail) as usize).min(self.capacity)
    }

    /// True when no unread bytes are currently buffered.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Cumulative bytes dropped due to ring saturation.
    #[inline]
    pub fn dropped_bytes(&self) -> u64 {
        self.dropped_bytes.load(Ordering::Acquire)
    }

    /// Writes as many bytes from `src` as fit in the ring; any excess bytes are counted
    /// in [`Self::dropped_bytes`].
    ///
    /// Zero-length writes return `Ok(0)` immediately without advancing cursors or emitting
    /// trace records.
    pub fn write(&self, src: &[u8]) -> Result<usize, BpfError> {
        self.write_with_trace(src, 0, 0, 0, None)
    }

    /// Same as [`Self::write`], additionally invoking `sink` with a `.mosstrace`-compatible
    /// record whenever `src` is non-empty.
    pub fn write_with_trace(
        &self,
        src: &[u8],
        timestamp_ns: u64,
        cpu: u16,
        pid: u32,
        sink: Option<&dyn StreamTraceSink>,
    ) -> Result<usize, BpfError> {
        if src.is_empty() {
            return Ok(0);
        }

        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        let used = (head.wrapping_sub(tail) as usize).min(self.capacity);
        let free = self.capacity.saturating_sub(used);
        let to_write = src.len().min(free);
        let to_drop = (src.len() - to_write) as u64;

        for (i, &byte) in src[..to_write].iter().enumerate() {
            let idx = (head.wrapping_add(i as u64) as usize) & self.mask;
            self.buf[idx].store(byte, Ordering::Relaxed);
        }
        if to_write > 0 {
            self.head
                .store(head.wrapping_add(to_write as u64), Ordering::Release);
        }
        if to_drop > 0 {
            self.saturating_add_dropped(to_drop);
        }

        if let Some(hook) = sink {
            let seq = self.trace_seq.fetch_add(1, Ordering::Relaxed);
            hook.on_record(StreamTraceRecord {
                seq,
                timestamp_ns,
                cpu,
                kind: MOSSTRACE_KIND_BPF_STREAM,
                flags: self.id as u8,
                pid,
                arg0: to_write as u64,
                arg1: to_drop,
            });
        }
        Ok(to_write)
    }

    #[inline]
    fn saturating_add_dropped(&self, delta: u64) {
        let mut cur = self.dropped_bytes.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_add(delta);
            match self.dropped_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(observed) => cur = observed,
            }
        }
    }

    /// Reads up to `dst.len()` available bytes without blocking.
    ///
    /// Safe for empty rings and zero-length destination slices (both return `bytes_read = 0`).
    pub fn read(&self, dst: &mut [u8]) -> Result<StreamReadResult, BpfError> {
        if dst.is_empty() {
            return Ok(StreamReadResult {
                bytes_read: 0,
                dropped_bytes: self.dropped_bytes(),
            });
        }

        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        let avail = (head.wrapping_sub(tail) as usize).min(self.capacity);
        let to_read = dst.len().min(avail);

        for (i, slot) in dst[..to_read].iter_mut().enumerate() {
            let idx = (tail.wrapping_add(i as u64) as usize) & self.mask;
            *slot = self.buf[idx].load(Ordering::Relaxed);
        }
        if to_read > 0 {
            self.tail
                .store(tail.wrapping_add(to_read as u64), Ordering::Release);
        }
        Ok(StreamReadResult {
            bytes_read: to_read,
            dropped_bytes: self.dropped_bytes(),
        })
    }
}

/// Pair of `stdout` / `stderr` `bpf_stream` buffers attached to a loaded BPF program.
pub struct BpfStreamSet {
    stdout: BpfStream,
    stderr: BpfStream,
}

impl BpfStreamSet {
    /// Creates a new stream pair with default capacity ([`BPF_STREAM_DEFAULT_CAP`]).
    pub fn new_default() -> Result<Self, BpfError> {
        Self::with_capacity(BPF_STREAM_DEFAULT_CAP)
    }

    /// Creates a new stream pair where each channel is capped at `capacity` bytes.
    pub fn with_capacity(capacity: usize) -> Result<Self, BpfError> {
        Ok(Self {
            stdout: BpfStream::with_capacity(BpfStreamId::Stdout, capacity)?,
            stderr: BpfStream::with_capacity(BpfStreamId::Stderr, capacity)?,
        })
    }

    /// Access a stream channel by [`BpfStreamId`].
    #[inline]
    pub fn stream(&self, id: BpfStreamId) -> &BpfStream {
        match id {
            BpfStreamId::Stdout => &self.stdout,
            BpfStreamId::Stderr => &self.stderr,
        }
    }

    /// Implements `bpf_prog_stream_read(stream_id, dst, flags)`.
    ///
    /// `flags` must be `0` in v1; non-zero flags are rejected with [`BpfError::InvalidArg`].
    pub fn prog_stream_read(
        &self,
        stream_id: u32,
        dst: &mut [u8],
        flags: u32,
    ) -> Result<StreamReadResult, BpfError> {
        if flags != 0 {
            return Err(BpfError::InvalidArg);
        }
        let id = BpfStreamId::from_raw(stream_id)?;
        self.stream(id).read(dst)
    }
}
