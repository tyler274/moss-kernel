//! Lock-free Loom-verified SPSC sample ring buffer and zero-allocation folded-stack /
//! Perfetto trace JSON encoders.

use crate::PerfError;
use crate::abi::PerfEventHeader;
use core::fmt::{self, Write};

#[cfg(loom)]
use loom::sync::atomic::{AtomicU8, AtomicU64, Ordering};

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

/// Pure-safe lock-free single-producer single-consumer (SPSC) sample ring buffer.
///
/// `N` must be a non-zero power of two (`>= 16` recommended to hold at least an 8-byte
/// `PerfEventHeader` plus payload). Uses per-byte `AtomicU8` storage with `Acquire`/`Release`
/// publication on `head` and `tail` so `#![forbid(unsafe_code)]` holds and Loom DPOR
/// exhaustively verifies zero unread overwrites and zero torn reads.
pub struct PerfRingBuf<const N: usize> {
    buf: [AtomicU8; N],
    head: AtomicU64,
    tail: AtomicU64,
    dropped: AtomicU64,
}

impl<const N: usize> Default for PerfRingBuf<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> PerfRingBuf<N> {
    /// Creates an empty SPSC ring buffer.
    ///
    /// # Panics
    ///
    /// Panics if `N` is zero or not a power of two.
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        assert!(
            N > 0 && N.is_power_of_two(),
            "PerfRingBuf capacity must be a non-zero power of two"
        );
        Self {
            buf: [const { AtomicU8::new(0) }; N],
            head: AtomicU64::new(0),
            tail: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
        }
    }

    /// Creates an empty SPSC ring buffer.
    ///
    /// # Panics
    ///
    /// Panics if `N` is zero or not a power of two.
    #[cfg(loom)]
    pub fn new() -> Self {
        assert!(
            N > 0 && N.is_power_of_two(),
            "PerfRingBuf capacity must be a non-zero power of two"
        );
        Self {
            buf: core::array::from_fn(|_| AtomicU8::new(0)),
            head: AtomicU64::new(0),
            tail: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
        }
    }

    /// Ring capacity in bytes (`N`).
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Approximate occupied byte count (`head - tail`).
    pub fn len(&self) -> usize {
        let head = self.head.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire);
        (head.wrapping_sub(tail) as usize).min(N)
    }

    /// Returns `true` when the ring currently contains no unread bytes.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Number of records dropped due to `PerfError::RingFull`.
    pub fn dropped_records(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Monotonic producer byte cursor.
    pub fn head(&self) -> u64 {
        self.head.load(Ordering::Acquire)
    }

    /// Monotonic consumer byte cursor.
    pub fn tail(&self) -> u64 {
        self.tail.load(Ordering::Acquire)
    }

    /// Producer API: pushes a framed `(PerfEventHeader, payload)` record into the ring.
    ///
    /// Fails closed with `PerfError::RingFull` (incrementing `dropped_records`) without
    /// modifying `head` or overwriting unread bytes when insufficient space remains.
    pub fn try_push_record(&self, kind: u32, misc: u16, payload: &[u8]) -> Result<(), PerfError> {
        let Some(total) = 8usize.checked_add(payload.len()) else {
            return Err(PerfError::InvalidValue);
        };
        if total > N || total > u16::MAX as usize {
            return Err(PerfError::InvalidValue);
        }

        // Producer exclusively owns `head`; `Acquire` on `tail` observes consumer frees.
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        let used = head.wrapping_sub(tail);
        if used > N as u64 {
            return Err(PerfError::CorruptRecord);
        }
        let avail = (N as u64) - used;
        if (total as u64) > avail {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return Err(PerfError::RingFull);
        }

        let hdr = PerfEventHeader {
            kind,
            misc,
            size: total as u16,
        }
        .to_le_bytes();

        let mask = N - 1;
        let mut cursor = (head as usize) & mask;
        for &b in &hdr {
            self.buf[cursor].store(b, Ordering::Relaxed);
            cursor = (cursor + 1) & mask;
        }
        for &b in payload {
            self.buf[cursor].store(b, Ordering::Relaxed);
            cursor = (cursor + 1) & mask;
        }

        self.head
            .store(head.wrapping_add(total as u64), Ordering::Release);
        Ok(())
    }

    /// Consumer API: pops the next framed record, copying its payload into `out` and returning
    /// `Ok(Some((header, payload_len)))` or `Ok(None)` when empty.
    ///
    /// If `out` is smaller than the record payload, returns `Err(PerfError::BufferTooSmall)`
    /// without advancing `tail` so the caller may retry with a larger buffer.
    pub fn try_pop_record(
        &self,
        out: &mut [u8],
    ) -> Result<Option<(PerfEventHeader, usize)>, PerfError> {
        // Consumer exclusively owns `tail`; `Acquire` on `head` observes producer writes.
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        let avail = head.wrapping_sub(tail);
        if avail == 0 {
            return Ok(None);
        }
        if avail > N as u64 || avail < 8 {
            return Err(PerfError::CorruptRecord);
        }

        let mask = N - 1;
        let mut cursor = (tail as usize) & mask;
        let mut hdr_bytes = [0u8; 8];
        for slot in &mut hdr_bytes {
            *slot = self.buf[cursor].load(Ordering::Relaxed);
            cursor = (cursor + 1) & mask;
        }
        let hdr = PerfEventHeader::from_le_bytes(hdr_bytes);
        if hdr.size < 8 || u64::from(hdr.size) > avail {
            return Err(PerfError::CorruptRecord);
        }

        let payload_len = usize::from(hdr.size) - 8;
        if out.len() < payload_len {
            return Err(PerfError::BufferTooSmall);
        }

        for dst in &mut out[..payload_len] {
            *dst = self.buf[cursor].load(Ordering::Relaxed);
            cursor = (cursor + 1) & mask;
        }

        self.tail
            .store(tail.wrapping_add(u64::from(hdr.size)), Ordering::Release);
        Ok(Some((hdr, payload_len)))
    }
}

/// Zero-allocation `core::fmt::Write` sink backed by a caller-supplied `&mut [u8]`.
pub struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> SliceWriter<'a> {
    /// Creates a new `SliceWriter` over `buf`.
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Number of valid UTF-8 bytes written so far.
    pub const fn written(&self) -> usize {
        self.pos
    }

    /// Returns the written slice as `&[u8]`.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.pos]
    }
}

impl fmt::Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let Some(end) = self.pos.checked_add(bytes.len()) else {
            return Err(fmt::Error);
        };
        if end > self.buf.len() {
            return Err(fmt::Error);
        }
        self.buf[self.pos..end].copy_from_slice(bytes);
        self.pos = end;
        Ok(())
    }
}

/// Writes one folded-stack line (`"f0;f1;f2 <count>\n"`) without heap allocation.
///
/// Rejects empty `frames`, empty frame names, or frame names containing `;`, `\n`, `\r`, or `' '`
/// so folded-stack output cannot be structurally corrupted.
pub fn encode_folded_stack(
    frames: &[&str],
    count: u64,
    out: &mut dyn Write,
) -> Result<(), PerfError> {
    if frames.is_empty() {
        return Err(PerfError::InvalidValue);
    }
    for (idx, frame) in frames.iter().enumerate() {
        if frame.is_empty()
            || frame
                .bytes()
                .any(|b| b == b';' || b == b'\n' || b == b'\r' || b == b' ')
        {
            return Err(PerfError::InvalidValue);
        }
        if idx > 0 {
            out.write_char(';').map_err(|_| PerfError::BufferTooSmall)?;
        }
        out.write_str(frame)
            .map_err(|_| PerfError::BufferTooSmall)?;
    }
    writeln!(out, " {count}").map_err(|_| PerfError::BufferTooSmall)?;
    Ok(())
}

/// Perfetto / Chrome Trace Event phase tag (`ph`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PerfettoPhase {
    /// Complete duration event (`"X"`).
    Complete,
    /// Instant marker (`"i"`).
    Instant,
    /// Counter sample (`"C"`).
    Counter,
    /// Duration begin (`"B"`).
    Begin,
    /// Duration end (`"E"`).
    End,
}

impl PerfettoPhase {
    const fn as_char(self) -> char {
        match self {
            Self::Complete => 'X',
            Self::Instant => 'i',
            Self::Counter => 'C',
            Self::Begin => 'B',
            Self::End => 'E',
        }
    }
}

/// Zero-allocation Perfetto / Chrome Trace JSON event descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PerfettoTraceEvent<'a> {
    /// Event display name (`"name"`).
    pub name: &'a str,
    /// Category string (`"cat"`).
    pub category: &'a str,
    /// Trace phase (`"ph"`).
    pub phase: PerfettoPhase,
    /// Timestamp in microseconds (`"ts"`).
    pub ts_us: u64,
    /// Optional duration in microseconds (`"dur"`, emitted when `Some`).
    pub dur_us: Option<u64>,
    /// Process ID (`"pid"`).
    pub pid: u32,
    /// Thread ID (`"tid"`).
    pub tid: u32,
}

fn write_json_escaped(s: &str, out: &mut dyn Write) -> Result<(), PerfError> {
    out.write_char('"').map_err(|_| PerfError::BufferTooSmall)?;
    for ch in s.chars() {
        match ch {
            '"' => out.write_str("\\\""),
            '\\' => out.write_str("\\\\"),
            '\n' => out.write_str("\\n"),
            '\r' => out.write_str("\\r"),
            '\t' => out.write_str("\\t"),
            c if (c as u32) < 0x20 => write!(out, "\\u{:04x}", c as u32),
            c => out.write_char(c),
        }
        .map_err(|_| PerfError::BufferTooSmall)?;
    }
    out.write_char('"').map_err(|_| PerfError::BufferTooSmall)?;
    Ok(())
}

/// Writes a single valid Perfetto / Chrome Trace Event JSON object without heap allocation.
pub fn encode_perfetto_event(
    event: &PerfettoTraceEvent<'_>,
    out: &mut dyn Write,
) -> Result<(), PerfError> {
    if event.name.is_empty() {
        return Err(PerfError::InvalidValue);
    }
    out.write_str("{\"name\":")
        .map_err(|_| PerfError::BufferTooSmall)?;
    write_json_escaped(event.name, out)?;
    out.write_str(",\"cat\":")
        .map_err(|_| PerfError::BufferTooSmall)?;
    write_json_escaped(event.category, out)?;
    write!(
        out,
        ",\"ph\":\"{}\",\"ts\":{}",
        event.phase.as_char(),
        event.ts_us
    )
    .map_err(|_| PerfError::BufferTooSmall)?;
    if let Some(dur) = event.dur_us {
        write!(out, ",\"dur\":{dur}").map_err(|_| PerfError::BufferTooSmall)?;
    }
    write!(out, ",\"pid\":{},\"tid\":{}}}", event.pid, event.tid)
        .map_err(|_| PerfError::BufferTooSmall)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::{PerfRecordType, PerfSampleRecord};

    #[test]
    fn ring_wraparound_full_drop_and_buffer_too_small_preserve_state() {
        let ring: PerfRingBuf<128> = PerfRingBuf::new();
        let sample = PerfSampleRecord {
            ip: 0xDEAD_BEEF,
            pid: 7,
            tid: 8,
            time_ns: 1234,
            cpu: 1,
            weight: 99,
            period: 500,
            addr: 0x10,
            phys_addr: 0x20,
        };
        let payload = sample.to_le_bytes(); // 56 bytes + 8 hdr = 64 bytes
        assert_eq!(
            ring.try_push_record(PerfRecordType::Sample as u32, 1, &payload),
            Ok(())
        );
        assert_eq!(
            ring.try_push_record(PerfRecordType::Sample as u32, 2, &payload),
            Ok(())
        );
        assert_eq!(
            ring.try_push_record(PerfRecordType::Sample as u32, 3, &payload),
            Err(PerfError::RingFull)
        );
        assert_eq!(ring.dropped_records(), 1);

        let mut small = [0u8; 4];
        assert_eq!(
            ring.try_pop_record(&mut small),
            Err(PerfError::BufferTooSmall)
        );

        let mut out = [0u8; 64];
        let (hdr1, len1) = ring.try_pop_record(&mut out).unwrap().unwrap();
        assert_eq!(hdr1.misc, 1);
        assert_eq!(len1, PerfSampleRecord::ENCODED_LEN);
        assert_eq!(PerfSampleRecord::from_le_bytes(&out[..len1]), Ok(sample));

        // Wrap-around push & pop.
        assert_eq!(
            ring.try_push_record(PerfRecordType::Sample as u32, 4, &payload),
            Ok(())
        );
        let (hdr2, len2) = ring.try_pop_record(&mut out).unwrap().unwrap();
        assert_eq!(hdr2.misc, 2);
        assert_eq!(PerfSampleRecord::from_le_bytes(&out[..len2]), Ok(sample));

        let (hdr4, len4) = ring.try_pop_record(&mut out).unwrap().unwrap();
        assert_eq!(hdr4.misc, 4);
        assert_eq!(PerfSampleRecord::from_le_bytes(&out[..len4]), Ok(sample));
        assert_eq!(ring.try_pop_record(&mut out), Ok(None));
    }

    #[test]
    fn zero_alloc_folded_stack_and_perfetto_json_encoders() {
        let mut buf = [0u8; 256];
        let mut w = SliceWriter::new(&mut buf);
        encode_folded_stack(&["entry", "syscall_dispatch", "vfs_read"], 17, &mut w).unwrap();
        assert_eq!(
            core::str::from_utf8(w.as_bytes()).unwrap(),
            "entry;syscall_dispatch;vfs_read 17\n"
        );

        let mut bad_buf = [0u8; 64];
        let mut bad_w = SliceWriter::new(&mut bad_buf);
        assert_eq!(
            encode_folded_stack(&["bad;frame"], 1, &mut bad_w),
            Err(PerfError::InvalidValue)
        );

        let mut json_buf = [0u8; 256];
        let mut jw = SliceWriter::new(&mut json_buf);
        encode_perfetto_event(
            &PerfettoTraceEvent {
                name: "irq\"handler",
                category: "moss,irq",
                phase: PerfettoPhase::Complete,
                ts_us: 1000,
                dur_us: Some(25),
                pid: 0,
                tid: 2,
            },
            &mut jw,
        )
        .unwrap();
        assert_eq!(
            core::str::from_utf8(jw.as_bytes()).unwrap(),
            r#"{"name":"irq\"handler","cat":"moss,irq","ph":"X","ts":1000,"dur":25,"pid":0,"tid":2}"#
        );
    }
}
