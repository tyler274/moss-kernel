//! Pure-safe Linux `userfaultfd(2)` ABI constants, range validation, range
//! splitting/unregistration, and fault-message queue state.
//!
//! No `ProcVM`, page allocator, `CondVar`, or `uaccess` dependencies live here;
//! the kernel facade binds these helpers to `ClaimedPage` mapping and async
//! wakeups.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::{collections::BTreeMap, collections::VecDeque, vec::Vec};

/// Raw `O_NONBLOCK` flag accepted by `userfaultfd(2)`.
pub const O_NONBLOCK_RAW: u32 = 0o4000;
/// Raw `O_CLOEXEC` flag accepted by `userfaultfd(2)`.
pub const O_CLOEXEC_RAW: u32 = 0o2000000;
/// Restrict handled page faults to user-mode accesses.
pub const UFFD_USER_MODE_ONLY: u32 = 1;

/// Supported `userfaultfd` API version (`0xAA`).
pub const UFFD_API: u64 = 0xAA;
/// Register missing-page fault notifications.
pub const UFFDIO_REGISTER_MODE_MISSING: u64 = 1 << 0;
/// Event code for a missing-page fault notification.
pub const UFFD_EVENT_PAGEFAULT: u8 = 0x12;
/// Fault flag indicating a write access.
pub const UFFD_PAGEFAULT_FLAG_WRITE: u64 = 1 << 0;
/// Do not wake fault waiters after `UFFDIO_COPY`.
pub const UFFDIO_COPY_MODE_DONTWAKE: u64 = 1 << 0;
/// Do not wake fault waiters after `UFFDIO_ZEROPAGE`.
pub const UFFDIO_ZEROPAGE_MODE_DONTWAKE: u64 = 1 << 0;

/// Bitmask of API-level ioctls reported by `UFFDIO_API`.
pub const UFFD_API_IOCTLS: u64 = (1u64 << 0) | (1u64 << 1) | (1u64 << 63);
/// Bitmask of range-level ioctls reported by `UFFDIO_REGISTER`.
pub const UFFD_API_RANGE_IOCTLS: u64 = (1u64 << 2) | (1u64 << 3) | (1u64 << 4);

/// `ioctl` request: register a virtual address range.
pub const UFFDIO_REGISTER: usize = 0xC020_AA00;
/// `ioctl` request: unregister a virtual address range.
pub const UFFDIO_UNREGISTER: usize = 0x8010_AA01;
/// `ioctl` request: wake threads waiting on a range.
pub const UFFDIO_WAKE: usize = 0x8010_AA02;
/// `ioctl` request: atomically copy pages into a range.
pub const UFFDIO_COPY: usize = 0xC028_AA03;
/// `ioctl` request: map zero-filled pages into a range.
pub const UFFDIO_ZEROPAGE: usize = 0xC020_AA04;
/// `ioctl` request: negotiate API version and features.
pub const UFFDIO_API: usize = 0xC018_AA3F;

/// Errors returned by pure-safe `userfaultfd` validation helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UffdError {
    /// Invalid flags, API version, alignment, overflow, or mode.
    InvalidValue,
}

/// Validates flags passed to `userfaultfd(2)`.
#[must_use]
pub const fn validate_create_flags(flags: u32) -> bool {
    flags & !(O_CLOEXEC_RAW | O_NONBLOCK_RAW | UFFD_USER_MODE_ONLY) == 0
}

/// Validates `UFFDIO_API` handshake fields.
#[must_use]
pub const fn validate_api_handshake(api: u64, features: u64) -> bool {
    api == UFFD_API && features == 0
}

/// Validates that `[start, start + len)` is non-empty, `page_size`-aligned,
/// fits in `usize`, and does not overflow.
pub fn validate_page_range(
    start: u64,
    len: u64,
    page_size: usize,
) -> Result<(usize, usize), UffdError> {
    let start = usize::try_from(start).map_err(|_| UffdError::InvalidValue)?;
    let len = usize::try_from(len).map_err(|_| UffdError::InvalidValue)?;
    if page_size == 0
        || len == 0
        || !start.is_multiple_of(page_size)
        || !len.is_multiple_of(page_size)
    {
        return Err(UffdError::InvalidValue);
    }
    let end = start.checked_add(len).ok_or(UffdError::InvalidValue)?;
    Ok((start, end))
}

/// Half-open registered virtual address range `[start, end)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegisteredRange {
    /// Inclusive start address (page-aligned).
    pub start: usize,
    /// Exclusive end address (page-aligned).
    pub end: usize,
}

impl RegisteredRange {
    /// Returns whether `addr` falls within `[start, end)`.
    #[must_use]
    pub const fn contains(self, addr: usize) -> bool {
        addr >= self.start && addr < self.end
    }
}

/// Tracks the set of virtual address ranges registered on one `userfaultfd`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegisteredRangeSet {
    ranges: Vec<RegisteredRange>,
}

impl RegisteredRangeSet {
    /// Creates an empty range set.
    #[must_use]
    pub const fn new() -> Self {
        Self { ranges: Vec::new() }
    }

    /// Returns whether any registered range covers `page_addr`.
    #[must_use]
    pub fn covers(&self, page_addr: usize) -> bool {
        self.ranges.iter().any(|r| r.contains(page_addr))
    }

    /// Adds `[start, end)` to the registered range set.
    pub fn push(&mut self, start: usize, end: usize) {
        self.ranges.push(RegisteredRange { start, end });
    }

    /// Clears all registered ranges.
    pub fn clear(&mut self) {
        self.ranges.clear();
    }

    /// Removes `[start, end)`, splitting any partially overlapping range.
    /// Returns `true` if at least one range was modified or removed.
    pub fn unregister_range(&mut self, start: usize, end: usize) -> bool {
        let mut changed = false;
        let mut next = Vec::with_capacity(self.ranges.len());
        for r in self.ranges.iter().copied() {
            if r.end <= start || r.start >= end {
                next.push(r);
                continue;
            }
            changed = true;
            if r.start < start {
                next.push(RegisteredRange {
                    start: r.start,
                    end: start,
                });
            }
            if r.end > end {
                next.push(RegisteredRange {
                    start: end,
                    end: r.end,
                });
            }
        }
        self.ranges = next;
        changed
    }

    /// Returns the number of stored range segments.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    /// Returns whether no ranges are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }
}

/// Fault message payload stored in [`UffdReadQueue`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PagefaultEvent {
    /// Fault flags (`UFFD_PAGEFAULT_FLAG_WRITE` for writes, else `0`).
    pub flags: u64,
    /// Faulting page-aligned virtual address.
    pub address: u64,
}

impl PagefaultEvent {
    /// Builds a pagefault event for `page_addr`.
    #[must_use]
    pub const fn new(page_addr: u64, is_write: bool) -> Self {
        Self {
            flags: if is_write {
                UFFD_PAGEFAULT_FLAG_WRITE
            } else {
                0
            },
            address: page_addr,
        }
    }

    /// Encodes as Linux `struct uffd_msg` (32 bytes, little-endian).
    #[must_use]
    pub const fn to_msg_bytes(self) -> [u8; 32] {
        let flags = self.flags.to_le_bytes();
        let addr = self.address.to_le_bytes();
        [
            UFFD_EVENT_PAGEFAULT,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            flags[0],
            flags[1],
            flags[2],
            flags[3],
            flags[4],
            flags[5],
            flags[6],
            flags[7],
            addr[0],
            addr[1],
            addr[2],
            addr[3],
            addr[4],
            addr[5],
            addr[6],
            addr[7],
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ]
    }
}

/// FIFO queue of pending `userfaultfd` events with closed tracking.
#[derive(Debug, Default)]
pub struct UffdReadQueue<T> {
    events: VecDeque<T>,
    closed: bool,
}

impl<T> UffdReadQueue<T> {
    /// Creates an open empty queue.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            events: VecDeque::new(),
            closed: false,
        }
    }

    /// Enqueues an event at the tail.
    pub fn push(&mut self, msg: T) {
        self.events.push_back(msg);
    }

    /// Dequeues the oldest event, if any.
    pub fn pop(&mut self) -> Option<T> {
        self.events.pop_front()
    }

    /// Marks the queue closed.
    pub fn close(&mut self) {
        self.closed = true;
    }

    /// Returns whether the queue has been closed.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    /// Returns whether the queue has no pending events.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
}

/// Per-`mm` registry of weak `userfaultfd` handles.
pub struct UffdRegistry<T> {
    by_vm: BTreeMap<usize, Vec<T>>,
}

impl<T> Default for UffdRegistry<T> {
    fn default() -> Self {
        Self {
            by_vm: BTreeMap::new(),
        }
    }
}

impl<T> UffdRegistry<T> {
    /// Creates an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `handle` under `vm_key`, pruning dead entries first.
    pub fn insert(&mut self, vm_key: usize, handle: T, mut is_alive: impl FnMut(&T) -> bool) {
        let list = self.by_vm.entry(vm_key).or_default();
        list.retain(|entry| is_alive(entry));
        list.push(handle);
    }

    /// Removes entries matching `remove_pred` (or dead entries) for `vm_key`.
    pub fn prune(&mut self, vm_key: usize, mut keep: impl FnMut(&T) -> bool) {
        if let Some(list) = self.by_vm.get_mut(&vm_key) {
            list.retain(|entry| keep(entry));
            if list.is_empty() {
                self.by_vm.remove(&vm_key);
            }
        }
    }

    /// Returns all live upgraded entries for `vm_key`, pruning dead entries.
    pub fn collect_live<U>(
        &mut self,
        vm_key: usize,
        mut upgrade: impl FnMut(&T) -> Option<U>,
    ) -> Vec<U> {
        let Some(list) = self.by_vm.get_mut(&vm_key) else {
            return Vec::new();
        };
        let mut live = Vec::new();
        list.retain(|entry| {
            if let Some(val) = upgrade(entry) {
                live.push(val);
                true
            } else {
                false
            }
        });
        if list.is_empty() {
            self.by_vm.remove(&vm_key);
        }
        live
    }

    /// Number of distinct address spaces currently tracked.
    #[must_use]
    pub fn vm_count(&self) -> usize {
        self.by_vm.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_api_and_page_range_validation() {
        assert!(validate_create_flags(
            O_CLOEXEC_RAW | O_NONBLOCK_RAW | UFFD_USER_MODE_ONLY
        ));
        assert!(!validate_create_flags(1 << 4));
        assert!(validate_api_handshake(UFFD_API, 0));
        assert!(!validate_api_handshake(UFFD_API + 1, 0));
        assert!(!validate_api_handshake(UFFD_API, 1));

        assert_eq!(
            validate_page_range(0x1000, 0x2000, 4096),
            Ok((0x1000, 0x3000))
        );
        assert_eq!(
            validate_page_range(0x1000, 0, 4096),
            Err(UffdError::InvalidValue)
        );
        assert_eq!(
            validate_page_range(0x1001, 0x1000, 4096),
            Err(UffdError::InvalidValue)
        );
        assert_eq!(
            validate_page_range(0x1000, 0x1001, 4096),
            Err(UffdError::InvalidValue)
        );
        assert_eq!(
            validate_page_range(u64::MAX - 0xFFF, 0x2000, 4096),
            Err(UffdError::InvalidValue)
        );
    }

    #[test]
    fn unregister_splits_and_removes_overlapping_ranges() {
        let mut set = RegisteredRangeSet::new();
        set.push(0x1000, 0x5000);
        assert!(set.covers(0x3000));
        assert!(!set.unregister_range(0x6000, 0x7000));
        assert!(set.unregister_range(0x2000, 0x4000));
        assert_eq!(set.len(), 2);
        assert!(set.covers(0x1000));
        assert!(!set.covers(0x2000));
        assert!(!set.covers(0x3000));
        assert!(set.covers(0x4000));
        assert!(set.unregister_range(0x1000, 0x5000));
        assert!(set.is_empty());
    }

    #[test]
    fn pagefault_event_wire_encoding_and_queue_lifecycle() {
        let ev = PagefaultEvent::new(0xDEAD_0000, true);
        let bytes = ev.to_msg_bytes();
        assert_eq!(bytes[0], UFFD_EVENT_PAGEFAULT);
        assert_eq!(
            u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            UFFD_PAGEFAULT_FLAG_WRITE
        );
        assert_eq!(
            u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            0xDEAD_0000
        );

        let mut q = UffdReadQueue::new();
        q.push(ev);
        assert!(!q.is_empty());
        assert_eq!(q.pop(), Some(ev));
        assert!(q.is_empty());
        q.close();
        assert!(q.is_closed());
    }

    #[test]
    fn registry_prunes_dead_entries_and_empty_buckets() {
        let mut reg: UffdRegistry<Option<u32>> = UffdRegistry::new();
        reg.insert(10, Some(1), Option::is_some);
        reg.insert(10, None, Option::is_some);
        assert_eq!(reg.vm_count(), 1);
        assert_eq!(reg.collect_live(10, |x| *x), alloc::vec![1]);
        reg.prune(10, |x| x.is_none());
        assert_eq!(reg.vm_count(), 0);
    }
}
