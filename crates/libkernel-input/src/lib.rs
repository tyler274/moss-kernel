//! Pure-safe Linux `evdev` and `uinput` ioctl decoding, capability bitset
//! helpers, C-name parsing, and bounded drop-oldest event queuing.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

/// `UI_DEV_CREATE` ioctl command.
pub const UI_DEV_CREATE: usize = 0x5501;
/// `UI_DEV_DESTROY` ioctl command.
pub const UI_DEV_DESTROY: usize = 0x5502;
/// `UI_DEV_SETUP` ioctl command.
pub const UI_DEV_SETUP: usize = 0x405C_5503;
/// `UI_SET_EVBIT` ioctl command.
pub const UI_SET_EVBIT: usize = 0x4004_5564;
/// `UI_SET_KEYBIT` ioctl command.
pub const UI_SET_KEYBIT: usize = 0x4004_5565;
/// `UI_SET_RELBIT` ioctl command.
pub const UI_SET_RELBIT: usize = 0x4004_5566;
/// `UI_SET_ABSBIT` ioctl command.
pub const UI_SET_ABSBIT: usize = 0x4004_5567;

/// `EVIOCGVERSION` ioctl command.
pub const EVIOCGVERSION: usize = 0x8004_4501;
/// `EVIOCGID` ioctl command.
pub const EVIOCGID: usize = 0x8008_4502;
/// Size field bitmask inside Linux `_IOC` commands.
pub const IOC_SIZE_MASK: usize = 0x3FFF << 16;
/// Base opcode for `EVIOCGNAME(len)`.
pub const EVIOCGNAME_BASE: usize = 0x8000_4506;
/// Base opcode for `EVIOCGBIT(ev, len)`.
pub const EVIOCGBIT_BASE: usize = 0x8000_4520;

/// Evdev protocol version reported by `EVIOCGVERSION`.
pub const EVDEV_VERSION: i32 = 0x0001_0001;
/// Maximum simultaneously registered input/uinput devices.
pub const MAX_UINPUT_DEVS: usize = 64;
/// Maximum queued `input_event` entries per device before oldest are dropped.
pub const MAX_QUEUED_EVENTS: usize = 1024;
/// Maximum device name length in `uinput_setup` / `uinput_user_dev`.
pub const UINPUT_MAX_NAME_SIZE: usize = 80;
/// Number of `u64` words in the `EV_KEY` capability bitmap (768 keys).
pub const KEY_BITS_WORDS: usize = 12;
/// First minor number reserved for `/dev/input/event<N>`.
pub const EVENT_MINOR_BASE: u64 = 64;

/// USB bus identifier (`BUS_USB`).
pub const BUS_USB: u16 = 0x0003;
/// Synchronization event type (`EV_SYN`).
pub const EV_SYN: u16 = 0x00;
/// Key/button event type (`EV_KEY`).
pub const EV_KEY: u16 = 0x01;
/// Frame synchronization event code (`SYN_REPORT`).
pub const SYN_REPORT: u16 = 0x00;

/// Default device name used when a uinput name buffer is empty or non-UTF8.
pub const DEFAULT_DEVICE_NAME: &str = "moss-uinput";

/// Error returned by input helper validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputError {
    /// Bit index out of range (`EINVAL`).
    InvalidValue,
}

/// Parses a NUL-terminated UTF-8 device name from a fixed byte buffer, falling
/// back to [`DEFAULT_DEVICE_NAME`] if empty or invalid UTF-8.
#[must_use]
pub fn parse_c_name(raw: &[u8]) -> String {
    let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let s = core::str::from_utf8(&raw[..nul]).unwrap_or(DEFAULT_DEVICE_NAME);
    if s.is_empty() {
        String::from(DEFAULT_DEVICE_NAME)
    } else {
        String::from(s)
    }
}

/// Builds the default `EV_KEY` bitmap advertising standard keyboard keycodes `1..=255`.
#[must_use]
pub fn usb_keyboard_key_bits() -> Vec<u64> {
    let mut key_bits = vec![0u64; KEY_BITS_WORDS];
    for word in key_bits.iter_mut().take(4) {
        *word = u64::MAX;
    }
    key_bits[0] &= !1u64; // KEY_RESERVED (0) is not set.
    key_bits
}

/// Sets an event-type bit (`0..=31`) in `ev_bits`.
pub fn set_ev_bit(ev_bits: &mut u32, bit: usize) -> Result<(), InputError> {
    if bit > 31 {
        return Err(InputError::InvalidValue);
    }
    *ev_bits |= 1u32 << bit;
    Ok(())
}

/// Sets a key capability bit in `key_bits`.
pub fn set_key_bit(key_bits: &mut [u64], bit: usize) -> Result<(), InputError> {
    if bit >= key_bits.len() * 64 {
        return Err(InputError::InvalidValue);
    }
    key_bits[bit / 64] |= 1u64 << (bit % 64);
    Ok(())
}

/// Decoded `evdev` variable-size ioctl request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvdevIoctl {
    /// `EVIOCGVERSION`.
    Version,
    /// `EVIOCGID`.
    Id,
    /// `EVIOCGNAME(len)`.
    Name {
        /// Maximum number of bytes requested by userspace.
        len: usize,
    },
    /// `EVIOCGBIT(ev_kind, len)`.
    Bits {
        /// Event type index (`0` = `EV_SYN`, `1` = `EV_KEY`, ...).
        ev_kind: usize,
        /// Maximum number of bytes requested by userspace.
        len: usize,
    },
    /// Unrecognized ioctl (`ENOTTY`).
    Unknown,
}

/// Decodes a Linux `evdev` ioctl request number.
#[must_use]
pub const fn decode_evdev_ioctl(request: usize) -> EvdevIoctl {
    if request == EVIOCGVERSION {
        return EvdevIoctl::Version;
    }
    if request == EVIOCGID {
        return EvdevIoctl::Id;
    }
    let base = request & !IOC_SIZE_MASK;
    let len = (request & IOC_SIZE_MASK) >> 16;
    if base == EVIOCGNAME_BASE {
        return EvdevIoctl::Name { len };
    }
    if base >= EVIOCGBIT_BASE && base <= EVIOCGBIT_BASE + 0x1F {
        return EvdevIoctl::Bits {
            ev_kind: base - EVIOCGBIT_BASE,
            len,
        };
    }
    EvdevIoctl::Unknown
}

/// Serializes the response byte slice for an `EVIOCGBIT(ev_kind, len)` query.
#[must_use]
pub fn encode_evbit_response(
    ev_bits: u32,
    key_bits: &[u64],
    ev_kind: usize,
    len: usize,
) -> Vec<u8> {
    if len == 0 {
        return Vec::new();
    }
    let src: Vec<u8> = match ev_kind {
        0 => ev_bits.to_le_bytes().to_vec(),
        1 => key_bits.iter().flat_map(|w| w.to_le_bytes()).collect(),
        _ => vec![0u8; len.min(8)],
    };
    let to_copy = len.min(src.len());
    src[..to_copy].to_vec()
}

/// Bounded drop-oldest ring queue for generic input events.
#[derive(Clone, Debug)]
pub struct BoundedEventQueue<T> {
    events: VecDeque<T>,
    capacity: usize,
    destroyed: bool,
}

impl<T> BoundedEventQueue<T> {
    /// Creates a new empty queue capped at `capacity` events.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            events: VecDeque::new(),
            capacity,
            destroyed: false,
        }
    }

    /// Returns `true` if no events are queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Returns `true` if the backing input device has been destroyed.
    #[must_use]
    pub const fn is_destroyed(&self) -> bool {
        self.destroyed
    }

    /// Marks the queue as destroyed so readers observe EOF once drained.
    pub fn destroy(&mut self) {
        self.destroyed = true;
    }

    /// Pushes events into the queue, dropping the oldest entries when full.
    /// Returns `false` if the device was already destroyed.
    pub fn push_batch(&mut self, incoming: &[T]) -> bool
    where
        T: Copy,
    {
        if self.destroyed {
            return false;
        }
        for &ev in incoming {
            if self.capacity > 0 && self.events.len() >= self.capacity {
                self.events.pop_front();
            }
            if self.capacity > 0 {
                self.events.push_back(ev);
            }
        }
        true
    }

    /// Drains up to `max_events` entries from the front of the queue.
    pub fn drain_up_to(&mut self, max_events: usize) -> Vec<T> {
        let take = max_events.min(self.events.len());
        self.events.drain(..take).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_c_name_handles_nul_empty_and_utf8_fallback() {
        assert_eq!(parse_c_name(b"kbd0\0garbage"), "kbd0");
        assert_eq!(parse_c_name(b"\0abc"), DEFAULT_DEVICE_NAME);
        assert_eq!(parse_c_name(&[0xff, 0xfe, 0]), DEFAULT_DEVICE_NAME);
        assert_eq!(parse_c_name(b"no-nul"), "no-nul");
    }

    #[test]
    fn ioctl_decoding_and_capability_bits() {
        assert_eq!(decode_evdev_ioctl(EVIOCGVERSION), EvdevIoctl::Version);
        assert_eq!(decode_evdev_ioctl(EVIOCGID), EvdevIoctl::Id);
        assert_eq!(
            decode_evdev_ioctl(EVIOCGNAME_BASE | (32 << 16)),
            EvdevIoctl::Name { len: 32 }
        );
        assert_eq!(
            decode_evdev_ioctl((EVIOCGBIT_BASE + 1) | (16 << 16)),
            EvdevIoctl::Bits {
                ev_kind: 1,
                len: 16
            }
        );
        assert_eq!(decode_evdev_ioctl(0x1234), EvdevIoctl::Unknown);

        let mut ev = 0u32;
        assert_eq!(set_ev_bit(&mut ev, 32), Err(InputError::InvalidValue));
        set_ev_bit(&mut ev, EV_KEY as usize).unwrap();
        assert_eq!(ev, 1 << EV_KEY);

        let mut keys = usb_keyboard_key_bits();
        assert_eq!(keys[0] & 1, 0);
        assert_eq!(keys[0] & 2, 2);
        assert_eq!(
            set_key_bit(&mut keys, KEY_BITS_WORDS * 64),
            Err(InputError::InvalidValue)
        );
        let resp = encode_evbit_response(ev, &keys, 0, 4);
        assert_eq!(resp, ev.to_le_bytes());
        assert!(encode_evbit_response(ev, &keys, 1, 0).is_empty());
        assert_eq!(encode_evbit_response(ev, &keys, 2, 16).len(), 8);
    }

    #[test]
    fn bounded_queue_drops_oldest_and_respects_destroy() {
        let mut q = BoundedEventQueue::new(3);
        assert!(q.push_batch(&[1, 2, 3, 4]));
        assert_eq!(q.drain_up_to(2), vec![2, 3]);
        q.destroy();
        assert!(q.is_destroyed());
        assert!(!q.push_batch(&[5]));
        assert_eq!(q.drain_up_to(10), vec![4]);
        assert!(q.is_empty());
    }
}
