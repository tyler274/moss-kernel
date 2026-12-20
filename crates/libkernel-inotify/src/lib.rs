//! Pure-safe Linux `inotify` event framing, watch-descriptor state, and
//! per-inode watcher registry.
//!
//! No VFS, scheduler, or user-memory access lives here; the kernel facade
//! wraps [`InotifyState`] and [`InotifyRegistry`] in its async mutex and
//! handles path resolution and `copy_to_user`.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::{
    collections::{BTreeMap, VecDeque},
    vec,
    vec::Vec,
};

/// File was accessed (read).
pub const IN_ACCESS: u32 = 0x0000_0001;
/// File was modified (write).
pub const IN_MODIFY: u32 = 0x0000_0002;
/// Metadata changed.
pub const IN_ATTRIB: u32 = 0x0000_0004;
/// Writable file was closed.
pub const IN_CLOSE_WRITE: u32 = 0x0000_0008;
/// Unwritable file was closed.
pub const IN_CLOSE_NOWRITE: u32 = 0x0000_0010;
/// File was opened.
pub const IN_OPEN: u32 = 0x0000_0020;
/// File moved out of watched directory.
pub const IN_MOVED_FROM: u32 = 0x0000_0040;
/// File moved into watched directory.
pub const IN_MOVED_TO: u32 = 0x0000_0080;
/// File/directory created in watched directory.
pub const IN_CREATE: u32 = 0x0000_0100;
/// File/directory deleted from watched directory.
pub const IN_DELETE: u32 = 0x0000_0200;
/// Watched file/directory was itself deleted.
pub const IN_DELETE_SELF: u32 = 0x0000_0400;
/// Watched file/directory was itself moved.
pub const IN_MOVE_SELF: u32 = 0x0000_0800;
/// Backing filesystem was unmounted.
pub const IN_UNMOUNT: u32 = 0x0000_2000;
/// Event queue overflowed.
pub const IN_Q_OVERFLOW: u32 = 0x0000_4000;
/// Watch was removed explicitly or automatically.
pub const IN_IGNORED: u32 = 0x0000_8000;
/// Bitmask of all subscribable filesystem event flags.
pub const IN_ALL_EVENTS: u32 = 0x0000_0fff;

/// Only watch the pathname if it is a directory.
pub const IN_ONLYDIR: u32 = 0x0100_0000;
/// Do not dereference pathname if it is a symbolic link.
pub const IN_DONT_FOLLOW: u32 = 0x0200_0000;
/// Do not generate events for unlinked children.
pub const IN_EXCL_UNLINK: u32 = 0x0400_0000;
/// Only create watch if pathname is not already watched.
pub const IN_MASK_CREATE: u32 = 0x1000_0000;
/// Add (OR) events to existing watch mask.
pub const IN_MASK_ADD: u32 = 0x2000_0000;
/// Subject of this event is a directory.
pub const IN_ISDIR: u32 = 0x4000_0000;
/// Monitor pathname for one event, then remove watch.
pub const IN_ONESHOT: u32 = 0x8000_0000;

/// Bits accepted by `inotify_add_watch`.
pub const INOTIFY_ALLOWED_MASK: u32 = IN_ALL_EVENTS
    | IN_ONLYDIR
    | IN_DONT_FOLLOW
    | IN_EXCL_UNLINK
    | IN_MASK_CREATE
    | IN_MASK_ADD
    | IN_ONESHOT;

/// Bits persisted on an active watch entry.
pub const INOTIFY_STORED_MASK: u32 = IN_ALL_EVENTS | IN_EXCL_UNLINK | IN_ONESHOT;

/// Events delivered unconditionally regardless of the watch's subscribed mask.
pub const INOTIFY_ALWAYS_EVENTS: u32 = IN_IGNORED | IN_Q_OVERFLOW | IN_UNMOUNT;

/// Size in bytes of the fixed `struct inotify_event` header.
pub const INOTIFY_EVENT_HEADER_SIZE: usize = 16;

/// Errors returned by pure-safe inotify state operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InotifyError {
    /// Invalid mask, unknown watch descriptor, or buffer too small.
    InvalidValue,
    /// `IN_MASK_CREATE` requested for an inode that is already watched.
    AlreadyExists,
}

/// Validates a raw `inotify_add_watch` mask.
#[must_use]
pub const fn validate_watch_mask(mask: u32) -> bool {
    mask & !INOTIFY_ALLOWED_MASK == 0
        && mask & IN_ALL_EVENTS != 0
        && !(mask & IN_MASK_ADD != 0 && mask & IN_MASK_CREATE != 0)
}

/// Returns whether `event_mask` passes the filter for a watch with `watch_mask`.
#[must_use]
pub const fn event_matches_mask(watch_mask: u32, event_mask: u32) -> bool {
    if event_mask & INOTIFY_ALWAYS_EVENTS != 0 {
        true
    } else {
        (watch_mask & IN_ALL_EVENTS) & (event_mask & IN_ALL_EVENTS) != 0
    }
}

/// Fixed 16-byte Linux `struct inotify_event` header.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InotifyEventHeader {
    /// Watch descriptor.
    pub wd: i32,
    /// Event bitmask.
    pub mask: u32,
    /// Unique cookie associating related rename events.
    pub cookie: u32,
    /// Length in bytes of the optional NUL-padded filename payload.
    pub len: u32,
}

impl InotifyEventHeader {
    /// Encodes the header in little-endian wire order (16 bytes).
    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; INOTIFY_EVENT_HEADER_SIZE] {
        let wd = self.wd.to_le_bytes();
        let mask = self.mask.to_le_bytes();
        let cookie = self.cookie.to_le_bytes();
        let len = self.len.to_le_bytes();
        [
            wd[0], wd[1], wd[2], wd[3], mask[0], mask[1], mask[2], mask[3], cookie[0], cookie[1],
            cookie[2], cookie[3], len[0], len[1], len[2], len[3],
        ]
    }
}

/// Encodes a filename into a NUL-terminated, 4-byte-aligned byte buffer.
#[must_use]
pub fn encode_name(name: &str) -> Vec<u8> {
    let base_len = name.len().saturating_add(1);
    let padded_len = (base_len.saturating_add(3)) & !3;
    let mut buf = vec![0u8; padded_len];
    buf[..name.len()].copy_from_slice(name.as_bytes());
    buf
}

/// One queued inotify event with its encoded NUL-padded filename payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedEvent {
    /// Fixed event header.
    pub header: InotifyEventHeader,
    /// Optional 4-byte-aligned NUL-padded filename bytes.
    pub name: Vec<u8>,
}

impl QueuedEvent {
    /// Builds a queued event, padding `name` when present.
    #[must_use]
    pub fn new(wd: i32, mask: u32, cookie: u32, name: Option<&str>) -> Self {
        let name = name.map(encode_name).unwrap_or_default();
        let len = u32::try_from(name.len()).unwrap_or(u32::MAX);
        Self {
            header: InotifyEventHeader {
                wd,
                mask,
                cookie,
                len,
            },
            name,
        }
    }

    /// Total serialized length (header + padded name).
    #[must_use]
    pub fn total_len(&self) -> usize {
        INOTIFY_EVENT_HEADER_SIZE + self.name.len()
    }

    /// Serializes this event (header + name) into a contiguous byte vector.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.total_len());
        out.extend_from_slice(&self.header.to_le_bytes());
        out.extend_from_slice(&self.name);
        out
    }
}

/// Outcome of attempting to dequeue the next event for a user read buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PopEventOutcome {
    /// Next event fits and was dequeued.
    Event(QueuedEvent),
    /// Next event does not fit into remaining buffer space.
    TooSmall,
    /// Queue is currently empty.
    Empty,
}

/// Active watch entry stored inside an [`InotifyState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Watch {
    /// Watch descriptor assigned to this watch.
    pub wd: i32,
    /// Opaque `(mount_id, inode_num)` or packed inode key.
    pub inode_key: u128,
    /// Persisted watch event mask (`INOTIFY_STORED_MASK`).
    pub mask: u32,
}

/// Result of registering or updating a watch in [`InotifyState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddWatchOutcome {
    /// Assigned or existing watch descriptor.
    pub wd: i32,
    /// `true` if a new watch was inserted and must be registered globally.
    pub newly_added: bool,
}

/// Pure-safe per-instance inotify state machine.
#[derive(Default)]
pub struct InotifyState {
    next_wd: i32,
    watches_by_wd: BTreeMap<i32, Watch>,
    wd_by_inode: BTreeMap<u128, i32>,
    queue: VecDeque<QueuedEvent>,
}

impl InotifyState {
    /// Creates an empty inotify instance state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns whether there are no queued events.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Returns the number of queued events.
    #[must_use]
    pub fn queue_len(&self) -> usize {
        self.queue.len()
    }

    /// Returns the number of active watches.
    #[must_use]
    pub fn watch_count(&self) -> usize {
        self.watches_by_wd.len()
    }

    fn alloc_wd(&mut self) -> i32 {
        let wd = self.next_wd.max(1);
        self.next_wd = wd.saturating_add(1);
        wd
    }

    /// Adds a new watch or updates an existing watch for `inode_key`.
    pub fn add_or_update_watch(
        &mut self,
        inode_key: u128,
        mask: u32,
    ) -> Result<AddWatchOutcome, InotifyError> {
        let requested = mask & INOTIFY_STORED_MASK;
        let mask_add = mask & IN_MASK_ADD != 0;
        let mask_create = mask & IN_MASK_CREATE != 0;

        if let Some(&wd) = self.wd_by_inode.get(&inode_key) {
            let watch = self
                .watches_by_wd
                .get_mut(&wd)
                .ok_or(InotifyError::InvalidValue)?;
            if mask_create {
                return Err(InotifyError::AlreadyExists);
            }
            watch.mask = if mask_add {
                watch.mask | requested
            } else {
                requested
            };
            return Ok(AddWatchOutcome {
                wd,
                newly_added: false,
            });
        }

        let wd = self.alloc_wd();
        self.wd_by_inode.insert(inode_key, wd);
        self.watches_by_wd.insert(
            wd,
            Watch {
                wd,
                inode_key,
                mask: requested,
            },
        );
        Ok(AddWatchOutcome {
            wd,
            newly_added: true,
        })
    }

    /// Removes watch `wd` and returns its `inode_key` (does not enqueue `IN_IGNORED`).
    pub fn remove_watch(&mut self, wd: i32) -> Result<u128, InotifyError> {
        let watch = self
            .watches_by_wd
            .remove(&wd)
            .ok_or(InotifyError::InvalidValue)?;
        self.wd_by_inode.remove(&watch.inode_key);
        Ok(watch.inode_key)
    }

    /// Clears all watches and queued events, returning `(inode_key, wd)` pairs
    /// that must be deregistered from the global registry.
    pub fn release_all(&mut self) -> Vec<(u128, i32)> {
        let removed = self
            .watches_by_wd
            .values()
            .map(|w| (w.inode_key, w.wd))
            .collect();
        self.watches_by_wd.clear();
        self.wd_by_inode.clear();
        self.queue.clear();
        removed
    }

    /// Enqueues an event if watch `wd` exists and its mask matches `mask`.
    /// Returns `true` if the event was enqueued.
    pub fn enqueue_filtered(
        &mut self,
        wd: i32,
        mask: u32,
        cookie: u32,
        name: Option<&str>,
    ) -> bool {
        let Some(watch) = self.watches_by_wd.get(&wd) else {
            return false;
        };
        if !event_matches_mask(watch.mask, mask) {
            return false;
        }
        self.enqueue_unconditional(wd, mask, cookie, name);
        true
    }

    /// Enqueues an event unconditionally without consulting watch masks.
    pub fn enqueue_unconditional(&mut self, wd: i32, mask: u32, cookie: u32, name: Option<&str>) {
        self.queue
            .push_back(QueuedEvent::new(wd, mask, cookie, name));
    }

    /// Pops the front event if its serialized size fits within `remaining`.
    pub fn pop_fitting(&mut self, remaining: usize) -> PopEventOutcome {
        match self.queue.front().map(QueuedEvent::total_len) {
            Some(len) if len <= remaining => match self.queue.pop_front() {
                Some(ev) => PopEventOutcome::Event(ev),
                None => PopEventOutcome::Empty,
            },
            Some(_) => PopEventOutcome::TooSmall,
            None => PopEventOutcome::Empty,
        }
    }
}

/// One registered watcher entry stored inside [`InotifyRegistry`].
#[derive(Clone)]
pub struct RegistryEntry<T> {
    /// Owning inotify instance id.
    pub instance_id: usize,
    /// Watch descriptor within the owning instance.
    pub wd: i32,
    /// Weak handle to the owning instance.
    pub handle: T,
}

/// Global per-inode watch registry parameterized over a weak instance handle.
pub struct InotifyRegistry<T> {
    by_inode: BTreeMap<u128, Vec<RegistryEntry<T>>>,
}

impl<T> Default for InotifyRegistry<T> {
    fn default() -> Self {
        Self {
            by_inode: BTreeMap::new(),
        }
    }
}

impl<T> InotifyRegistry<T> {
    /// Creates an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a watcher entry unless `(inode_key, instance_id, wd)` already exists.
    pub fn add_watch(&mut self, inode_key: u128, instance_id: usize, wd: i32, handle: T) {
        let entries = self.by_inode.entry(inode_key).or_default();
        if entries
            .iter()
            .any(|e| e.instance_id == instance_id && e.wd == wd)
        {
            return;
        }
        entries.push(RegistryEntry {
            instance_id,
            wd,
            handle,
        });
    }

    /// Removes `(instance_id, wd)` from `inode_key`, pruning empty buckets.
    pub fn remove_watch(&mut self, inode_key: u128, instance_id: usize, wd: i32) {
        let should_remove = if let Some(entries) = self.by_inode.get_mut(&inode_key) {
            entries.retain(|e| !(e.instance_id == instance_id && e.wd == wd));
            entries.is_empty()
        } else {
            false
        };
        if should_remove {
            self.by_inode.remove(&inode_key);
        }
    }

    /// Collects live targets for `inode_key`, pruning dead entries and empty buckets.
    pub fn collect_live<U>(
        &mut self,
        inode_key: u128,
        mut upgrade: impl FnMut(&T) -> Option<U>,
    ) -> Vec<(i32, U)> {
        let mut deliveries = Vec::new();
        let should_remove = if let Some(entries) = self.by_inode.get_mut(&inode_key) {
            entries.retain(|entry| {
                if let Some(target) = upgrade(&entry.handle) {
                    deliveries.push((entry.wd, target));
                    true
                } else {
                    false
                }
            });
            entries.is_empty()
        } else {
            false
        };
        if should_remove {
            self.by_inode.remove(&inode_key);
        }
        deliveries
    }

    /// Number of distinct inodes currently indexed.
    #[must_use]
    pub fn inode_count(&self) -> usize {
        self.by_inode.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_validation_rejects_invalid_and_conflicting_flags() {
        assert!(validate_watch_mask(IN_CREATE | IN_DELETE | IN_ONLYDIR));
        assert!(!validate_watch_mask(0));
        assert!(!validate_watch_mask(IN_ONLYDIR));
        assert!(!validate_watch_mask(
            IN_CREATE | IN_MASK_ADD | IN_MASK_CREATE
        ));
        assert!(!validate_watch_mask(IN_CREATE | IN_ISDIR));
    }

    #[test]
    fn event_name_encoding_is_nul_terminated_and_aligned() {
        let a = encode_name("a");
        assert_eq!(a, b"a\0\0\0");
        let abcd = encode_name("abcd");
        assert_eq!(abcd, b"abcd\0\0\0\0");
        let ev = QueuedEvent::new(3, IN_CREATE, 9, Some("hi"));
        assert_eq!(ev.total_len(), INOTIFY_EVENT_HEADER_SIZE + 4);
        let wire = ev.encode();
        assert_eq!(wire.len(), 20);
        assert_eq!(i32::from_le_bytes(wire[0..4].try_into().unwrap()), 3);
        assert_eq!(
            u32::from_le_bytes(wire[4..8].try_into().unwrap()),
            IN_CREATE
        );
        assert_eq!(u32::from_le_bytes(wire[8..12].try_into().unwrap()), 9);
        assert_eq!(u32::from_le_bytes(wire[12..16].try_into().unwrap()), 4);
        assert_eq!(&wire[16..20], b"hi\0\0");
    }

    #[test]
    fn watch_lifecycle_add_update_mask_create_and_remove() {
        let mut st = InotifyState::new();
        let o1 = st.add_or_update_watch(42, IN_CREATE).unwrap();
        assert_eq!(
            o1,
            AddWatchOutcome {
                wd: 1,
                newly_added: true
            }
        );
        assert_eq!(
            st.add_or_update_watch(42, IN_DELETE | IN_MASK_CREATE),
            Err(InotifyError::AlreadyExists)
        );
        let o2 = st.add_or_update_watch(42, IN_DELETE | IN_MASK_ADD).unwrap();
        assert_eq!(
            o2,
            AddWatchOutcome {
                wd: 1,
                newly_added: false
            }
        );
        assert!(st.enqueue_filtered(1, IN_CREATE, 0, Some("f")));
        assert!(st.enqueue_filtered(1, IN_DELETE, 0, Some("f")));
        assert!(!st.enqueue_filtered(1, IN_MODIFY, 0, None));
        assert!(st.enqueue_filtered(1, IN_UNMOUNT, 0, None));
        assert_eq!(st.queue_len(), 3);
        assert_eq!(st.pop_fitting(16), PopEventOutcome::TooSmall);
        assert!(matches!(st.pop_fitting(32), PopEventOutcome::Event(_)));
        assert_eq!(st.remove_watch(1).unwrap(), 42);
        assert_eq!(st.remove_watch(1), Err(InotifyError::InvalidValue));
        assert_eq!(st.watch_count(), 0);
    }

    #[test]
    fn registry_deduplicates_prunes_dead_and_removes_empty_buckets() {
        let mut reg: InotifyRegistry<Option<u32>> = InotifyRegistry::new();
        reg.add_watch(7, 1, 1, Some(10));
        reg.add_watch(7, 1, 1, Some(99)); // duplicate ignored
        reg.add_watch(7, 2, 3, None); // dead entry
        assert_eq!(reg.inode_count(), 1);
        let live = reg.collect_live(7, |h| *h);
        assert_eq!(live, vec![(1, 10)]);
        reg.remove_watch(7, 1, 1);
        assert_eq!(reg.inode_count(), 0);
    }
}
