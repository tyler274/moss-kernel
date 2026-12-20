//! Pure-safe fixed-capacity ring buffer and Linux `hidraw` UAPI helpers (`M6.8c`).
//!
//! Provides allocation-free report buffering and `HIDIOCGRAWINFO` wire encoding
//! shared by the live `/dev/hidraw0` character device driver and host/Miri/Kani tests.

/// Linux `ioctl` request code for `HIDIOCGRAWINFO` (`_IOR('H', 0x03, struct hidraw_devinfo)`).
pub const HIDRAW_IOC_GRAWINFO: usize = 0x8008_4803;

/// Linux `BUS_USB` bustype value stored in `hidraw_devinfo.bustype`.
pub const HIDRAW_BUS_USB: u32 = 0x0003;

/// Encode a Linux `struct hidraw_devinfo` (`{ u32 bustype; i16 vendor; i16 product; }`)
/// in little-endian wire order (8 bytes).
pub const fn encode_hidraw_devinfo(bustype: u32, vendor: u16, product: u16) -> [u8; 8] {
    let bt = bustype.to_le_bytes();
    let v = vendor.to_le_bytes();
    let p = product.to_le_bytes();
    [bt[0], bt[1], bt[2], bt[3], v[0], v[1], p[0], p[1]]
}

/// Fixed-capacity FIFO slot storing one raw HID report.
#[derive(Clone, Copy, Debug)]
struct RawReportSlot<const MAX_REPORT: usize> {
    data: [u8; MAX_REPORT],
    len: usize,
}

impl<const MAX_REPORT: usize> RawReportSlot<MAX_REPORT> {
    const EMPTY: Self = Self {
        data: [0; MAX_REPORT],
        len: 0,
    };
}

/// Allocation-free bounded FIFO ring buffer for raw HID reports.
///
/// Drops the oldest report when full so producers never block or allocate.
#[derive(Clone, Copy, Debug)]
pub struct HidrawRing<const CAP: usize, const MAX_REPORT: usize> {
    slots: [RawReportSlot<MAX_REPORT>; CAP],
    head: usize,
    tail: usize,
    count: usize,
    dropped: u64,
}

impl<const CAP: usize, const MAX_REPORT: usize> Default for HidrawRing<CAP, MAX_REPORT> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize, const MAX_REPORT: usize> HidrawRing<CAP, MAX_REPORT> {
    /// Construct an empty [`HidrawRing`].
    pub const fn new() -> Self {
        const {
            assert!(CAP > 0, "HidrawRing capacity must be non-zero");
            assert!(MAX_REPORT > 0, "HidrawRing MAX_REPORT must be non-zero");
        }
        Self {
            slots: [RawReportSlot::EMPTY; CAP],
            head: 0,
            tail: 0,
            count: 0,
            dropped: 0,
        }
    }

    /// Number of queued reports currently buffered (`<= CAP`).
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` when no reports are buffered.
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Total number of oldest reports evicted due to ring overflow.
    pub const fn dropped_count(&self) -> u64 {
        self.dropped
    }

    /// Push one raw report (truncated to `MAX_REPORT` bytes if longer).
    ///
    /// Returns `true` if an oldest report was evicted to make room, `false` otherwise.
    /// Empty reports are ignored and return `false`.
    pub fn push(&mut self, report: &[u8]) -> bool {
        if report.is_empty() {
            return false;
        }
        let mut evicted = false;
        if self.count == CAP {
            self.head = (self.head + 1) % CAP;
            self.count -= 1;
            self.dropped = self.dropped.saturating_add(1);
            evicted = true;
        }
        let copy_len = report.len().min(MAX_REPORT);
        let slot = &mut self.slots[self.tail];
        slot.data = [0; MAX_REPORT];
        slot.data[..copy_len].copy_from_slice(&report[..copy_len]);
        slot.len = copy_len;
        self.tail = (self.tail + 1) % CAP;
        self.count += 1;
        evicted
    }

    /// Pop the oldest queued report into `out`, returning the number of bytes copied.
    pub fn pop(&mut self, out: &mut [u8]) -> Option<usize> {
        if self.count == 0 {
            return None;
        }
        let slot = self.slots[self.head];
        self.head = (self.head + 1) % CAP;
        self.count -= 1;
        let n = slot.len.min(out.len());
        out[..n].copy_from_slice(&slot.data[..n]);
        Some(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidraw_ring_fifo_overflow_and_truncation() {
        let mut ring = HidrawRing::<2, 4>::new();
        assert!(ring.is_empty());
        assert!(!ring.push(&[]));
        assert!(ring.is_empty());

        assert!(!ring.push(&[1, 2]));
        assert!(!ring.push(&[3, 4, 5, 6, 7, 8])); // truncated to 4 bytes
        assert_eq!(ring.len(), 2);

        // Overflow drops [1, 2].
        assert!(ring.push(&[9]));
        assert_eq!(ring.len(), 2);
        assert_eq!(ring.dropped_count(), 1);

        let mut buf = [0u8; 8];
        assert_eq!(ring.pop(&mut buf), Some(4));
        assert_eq!(&buf[..4], &[3, 4, 5, 6]);
        assert_eq!(ring.pop(&mut buf[..1]), Some(1));
        assert_eq!(buf[0], 9);
        assert_eq!(ring.pop(&mut buf), None);
    }

    #[test]
    fn hidraw_devinfo_encoding() {
        let raw = encode_hidraw_devinfo(HIDRAW_BUS_USB, 0x3434, 0x0b60);
        assert_eq!(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]), 3);
        assert_eq!(u16::from_le_bytes([raw[4], raw[5]]), 0x3434);
        assert_eq!(u16::from_le_bytes([raw[6], raw[7]]), 0x0b60);
    }
}
