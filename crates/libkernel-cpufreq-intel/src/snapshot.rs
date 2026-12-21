//! Wait-free, pure-safe double-buffered HFI snapshot table.
//!
//! Uses a sound two-slot seqlock protocol built exclusively from safe atomic
//! integers and fences (`core::sync::atomic` in production, `loom::sync::atomic`
//! under `--cfg loom`). Readers never block writers and never observe a torn
//! `(timestamp, perf_cap, ee_cap)` tuple.

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU16, AtomicU64, AtomicUsize, Ordering, fence};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU16, AtomicU64, AtomicUsize, Ordering, fence};

use crate::hfi::HfiCpuData;

/// Maximum bounded retries for a lock-free snapshot read before reporting contention.
pub const MAX_READ_RETRIES: usize = 16;

/// Errors returned when reading or publishing an [`HfiDoubleBuffer`] snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotError {
    /// No snapshot has been published yet.
    Empty,
    /// Requested CPU index exceeds `MAX_CPUS`.
    CpuOutOfBounds,
    /// Concurrent writes overlapped all bounded read attempts.
    Contended,
}

/// Consistent point-in-time HFI reading for a single logical CPU.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HfiSnapshotEntry {
    /// HFI table timestamp at the moment this entry was published.
    pub timestamp: u64,
    /// Performance and energy-efficiency capabilities from the same generation.
    pub data: HfiCpuData,
}

/// Packs `(perf_cap, ee_cap)` into a single atomic `u16` (`perf` in low byte).
#[inline]
const fn pack_cap(data: HfiCpuData) -> u16 {
    (data.perf_cap as u16) | ((data.ee_cap as u16) << 8)
}

/// Unpacks a packed `u16` back into `HfiCpuData`.
#[inline]
const fn unpack_cap(raw: u16) -> HfiCpuData {
    HfiCpuData {
        perf_cap: (raw & 0xFF) as u8,
        ee_cap: (raw >> 8) as u8,
    }
}

struct HfiSlot<const MAX_CPUS: usize> {
    seq: AtomicU64,
    timestamp: AtomicU64,
    caps: [AtomicU16; MAX_CPUS],
}

impl<const MAX_CPUS: usize> HfiSlot<MAX_CPUS> {
    #[cfg(not(loom))]
    const fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            timestamp: AtomicU64::new(0),
            caps: [const { AtomicU16::new(0) }; MAX_CPUS],
        }
    }

    #[cfg(loom)]
    fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            timestamp: AtomicU64::new(0),
            caps: core::array::from_fn(|_| AtomicU16::new(0)),
        }
    }
}

/// Pure-safe double-buffered HFI snapshot table supporting one serialized writer
/// and arbitrary lock-free concurrent readers.
pub struct HfiDoubleBuffer<const MAX_CPUS: usize> {
    active: AtomicUsize,
    slots: [HfiSlot<MAX_CPUS>; 2],
}

impl<const MAX_CPUS: usize> Default for HfiDoubleBuffer<MAX_CPUS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_CPUS: usize> HfiDoubleBuffer<MAX_CPUS> {
    /// Creates an empty double-buffered HFI snapshot table (production `const fn`).
    #[cfg(not(loom))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active: AtomicUsize::new(0),
            slots: [HfiSlot::new(), HfiSlot::new()],
        }
    }

    /// Creates an empty double-buffered HFI snapshot table (Loom runtime constructor).
    #[cfg(loom)]
    #[must_use]
    pub fn new() -> Self {
        Self {
            active: AtomicUsize::new(0),
            slots: [HfiSlot::new(), HfiSlot::new()],
        }
    }

    /// Publishes a new HFI snapshot into the inactive buffer and atomically flips `active`.
    ///
    /// Callers must serialize concurrent writers (e.g., via the package HFI event lock).
    pub fn publish(&self, timestamp: u64, entries: &[HfiCpuData]) {
        let next = (self.active.load(Ordering::Relaxed) & 1) ^ 1;
        self.write_slot(next, timestamp, entries);
        self.active.store(next, Ordering::Release);
    }

    pub(crate) fn write_slot(&self, slot_idx: usize, timestamp: u64, entries: &[HfiCpuData]) {
        let slot = &self.slots[slot_idx & 1];

        // Begin write generation (odd sequence number).
        let seq = slot.seq.load(Ordering::Relaxed);
        slot.seq.store(seq.wrapping_add(1), Ordering::Relaxed);
        // Pairs with reader's Acquire fence: any reader observing a payload store
        // below is guaranteed to observe the odd sequence number (or later) when
        // re-checking `seq` after its Acquire fence.
        fence(Ordering::Release);

        slot.timestamp.store(timestamp, Ordering::Relaxed);
        let n = entries.len().min(MAX_CPUS);
        let mut i = 0;
        while i < n {
            slot.caps[i].store(pack_cap(entries[i]), Ordering::Relaxed);
            i += 1;
        }
        while i < MAX_CPUS {
            slot.caps[i].store(0, Ordering::Relaxed);
            i += 1;
        }

        // Complete write generation (even sequence number) before exposing slot.
        slot.seq.store(seq.wrapping_add(2), Ordering::Release);
    }

    /// Attempts a single non-blocking seqlock read from `slot_idx`.
    pub(crate) fn try_read_slot(
        &self,
        slot_idx: usize,
        cpu: usize,
    ) -> Result<Option<HfiSnapshotEntry>, SnapshotError> {
        let slot = &self.slots[slot_idx & 1];
        let s1 = slot.seq.load(Ordering::Acquire);
        if (s1 & 1) != 0 {
            return Ok(None);
        }

        let timestamp = slot.timestamp.load(Ordering::Relaxed);
        let packed = slot.caps[cpu].load(Ordering::Relaxed);

        // Pairs with writer's Release fence before payload writes.
        fence(Ordering::Acquire);
        let s2 = slot.seq.load(Ordering::Relaxed);

        if s1 == s2 {
            if s1 == 0 {
                return Err(SnapshotError::Empty);
            }
            return Ok(Some(HfiSnapshotEntry {
                timestamp,
                data: unpack_cap(packed),
            }));
        }
        Ok(None)
    }

    /// Reads a consistent `(timestamp, HfiCpuData)` snapshot for `cpu` without locking.
    pub fn read_cpu(&self, cpu: usize) -> Result<HfiSnapshotEntry, SnapshotError> {
        if cpu >= MAX_CPUS {
            return Err(SnapshotError::CpuOutOfBounds);
        }

        let mut attempt = 0;
        while attempt < MAX_READ_RETRIES {
            let idx = self.active.load(Ordering::Acquire) & 1;
            if let Some(entry) = self.try_read_slot(idx, cpu)? {
                return Ok(entry);
            }
            attempt += 1;
            core::hint::spin_loop();
        }

        Err(SnapshotError::Contended)
    }

    /// Returns the currently active slot index (`0` or `1`).
    #[must_use]
    pub fn active_slot(&self) -> usize {
        self.active.load(Ordering::Acquire) & 1
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn double_buffer_publish_flip_and_bounds() {
        let buf = HfiDoubleBuffer::<4>::new();
        assert_eq!(buf.read_cpu(0), Err(SnapshotError::Empty));
        assert_eq!(buf.read_cpu(4), Err(SnapshotError::CpuOutOfBounds));

        let g1 = [
            HfiCpuData {
                perf_cap: 200,
                ee_cap: 55,
            },
            HfiCpuData {
                perf_cap: 120,
                ee_cap: 135,
            },
        ];
        buf.publish(100, &g1);
        assert_eq!(buf.active_slot(), 1);
        let e0 = buf.read_cpu(0).unwrap();
        assert_eq!(e0.timestamp, 100);
        assert_eq!(e0.data, g1[0]);
        assert_eq!(buf.read_cpu(3).unwrap().data, HfiCpuData::default());

        let g2 = [HfiCpuData {
            perf_cap: 240,
            ee_cap: 15,
        }];
        buf.publish(200, &g2);
        assert_eq!(buf.active_slot(), 0);
        let e0_next = buf.read_cpu(0).unwrap();
        assert_eq!(e0_next.timestamp, 200);
        assert_eq!(e0_next.data, g2[0]);
    }
}
