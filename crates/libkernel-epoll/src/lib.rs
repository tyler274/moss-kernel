//! Pure-safe Linux `epoll` interest-table semantics and wire-layout helpers.
//!
//! No VFS, `OpenFile`, or async polling runtime lives here; the kernel facade
//! pairs [`EpollTable`] with its `OpenFile` handles and polls readiness futures.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::collections::BTreeMap;

/// Register a target file descriptor on the epoll instance.
pub const EPOLL_CTL_ADD: i32 = 1;
/// Remove a target file descriptor from the epoll instance.
pub const EPOLL_CTL_DEL: i32 = 2;
/// Modify the event mask for a registered file descriptor.
pub const EPOLL_CTL_MOD: i32 = 3;
/// Close-on-exec flag for `epoll_create1`.
pub const EPOLL_CLOEXEC: u32 = 0x80000;

/// Errors returned by pure-safe `epoll` control operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpollError {
    /// Invalid `op`, `flags`, or `maxevents <= 0`.
    InvalidValue,
    /// `EPOLL_CTL_ADD` for an already-registered descriptor.
    AlreadyExists,
    /// `EPOLL_CTL_MOD`/`EPOLL_CTL_DEL` for an unregistered descriptor.
    NotFound,
}

/// Validates `epoll_create1` flags.
#[must_use]
pub const fn validate_create_flags(flags: u32) -> bool {
    flags & !EPOLL_CLOEXEC == 0
}

/// Validates `epoll_pwait` / `epoll_pwait2` `maxevents`.
#[must_use]
pub const fn validate_maxevents(maxevents: i32) -> Option<usize> {
    if maxevents > 0 {
        Some(maxevents as usize)
    } else {
        None
    }
}

/// Architecture-independent representation of a registered epoll event.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EpollEventDesc {
    /// Epoll event bitmask.
    pub events: u32,
    /// Opaque user data word returned unchanged on readiness.
    pub data: u64,
}

impl EpollEventDesc {
    /// Encodes as Linux x86_64 packed `struct epoll_event` (12 bytes).
    #[must_use]
    pub const fn to_x86_64_bytes(self) -> [u8; 12] {
        let e = self.events.to_le_bytes();
        let d = self.data.to_le_bytes();
        [
            e[0], e[1], e[2], e[3], d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7],
        ]
    }

    /// Encodes as Linux aarch64 aligned `struct epoll_event` (16 bytes).
    #[must_use]
    pub const fn to_aarch64_bytes(self) -> [u8; 16] {
        let e = self.events.to_le_bytes();
        let d = self.data.to_le_bytes();
        [
            e[0], e[1], e[2], e[3], 0, 0, 0, 0, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7],
        ]
    }
}

/// Pure-safe interest table mapping raw file descriptors to `(event, handle)`.
pub struct EpollTable<T> {
    watches: BTreeMap<i32, (EpollEventDesc, T)>,
}

impl<T> Default for EpollTable<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> EpollTable<T> {
    /// Creates an empty epoll interest table.
    #[must_use]
    pub fn new() -> Self {
        Self {
            watches: BTreeMap::new(),
        }
    }

    /// Returns the number of registered file descriptors.
    #[must_use]
    pub fn len(&self) -> usize {
        self.watches.len()
    }

    /// Returns whether no file descriptors are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.watches.is_empty()
    }

    /// Returns whether `fd` is currently registered.
    #[must_use]
    pub fn contains(&self, fd: i32) -> bool {
        self.watches.contains_key(&fd)
    }

    /// Registers a new watch for `fd`.
    pub fn add(&mut self, fd: i32, event: EpollEventDesc, handle: T) -> Result<(), EpollError> {
        if self.watches.contains_key(&fd) {
            return Err(EpollError::AlreadyExists);
        }
        self.watches.insert(fd, (event, handle));
        Ok(())
    }

    /// Replaces the watch event and handle for an existing `fd`.
    pub fn modify(&mut self, fd: i32, event: EpollEventDesc, handle: T) -> Result<(), EpollError> {
        if !self.watches.contains_key(&fd) {
            return Err(EpollError::NotFound);
        }
        self.watches.insert(fd, (event, handle));
        Ok(())
    }

    /// Removes `fd` from the interest table.
    pub fn remove(&mut self, fd: i32) -> Result<(EpollEventDesc, T), EpollError> {
        self.watches.remove(&fd).ok_or(EpollError::NotFound)
    }

    /// Applies an `EPOLL_CTL_{ADD,MOD,DEL}` operation, lazily invoking
    /// `get_event` only for `ADD`/`MOD` after precondition checks pass.
    pub fn ctl(
        &mut self,
        op: i32,
        fd: i32,
        make_entry: impl FnOnce() -> Result<(EpollEventDesc, T), EpollError>,
    ) -> Result<(), EpollError> {
        match op {
            EPOLL_CTL_ADD => {
                if self.watches.contains_key(&fd) {
                    return Err(EpollError::AlreadyExists);
                }
                let (ev, handle) = make_entry()?;
                self.watches.insert(fd, (ev, handle));
                Ok(())
            }
            EPOLL_CTL_MOD => {
                if !self.watches.contains_key(&fd) {
                    return Err(EpollError::NotFound);
                }
                let (ev, handle) = make_entry()?;
                self.watches.insert(fd, (ev, handle));
                Ok(())
            }
            EPOLL_CTL_DEL => {
                self.remove(fd)?;
                Ok(())
            }
            _ => Err(EpollError::InvalidValue),
        }
    }

    /// Iterates over all registered `(fd, event, handle)` triples.
    pub fn iter(&self) -> impl Iterator<Item = (i32, EpollEventDesc, &T)> {
        self.watches.iter().map(|(&fd, (ev, h))| (fd, *ev, h))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctl_add_mod_del_and_error_cases() {
        let mut table = EpollTable::new();
        assert!(validate_create_flags(EPOLL_CLOEXEC));
        assert!(!validate_create_flags(1));
        assert_eq!(validate_maxevents(0), None);
        assert_eq!(validate_maxevents(-1), None);
        assert_eq!(validate_maxevents(8), Some(8));

        let ev = EpollEventDesc {
            events: 0x1,
            data: 0xDEAD_BEEF_CAFE_BABE,
        };
        table.add(3, ev, 100u32).unwrap();
        assert_eq!(table.add(3, ev, 101), Err(EpollError::AlreadyExists));
        let ev2 = EpollEventDesc {
            events: 0x5,
            data: 42,
        };
        table.modify(3, ev2, 200).unwrap();
        assert_eq!(table.modify(9, ev2, 200), Err(EpollError::NotFound));
        assert_eq!(table.remove(3).unwrap(), (ev2, 200));
        assert_eq!(table.remove(3), Err(EpollError::NotFound));
        assert!(table.is_empty());
        assert_eq!(
            table.ctl(99, 3, || Ok((ev, 1))),
            Err(EpollError::InvalidValue)
        );
    }

    #[test]
    fn wire_encodings_match_linux_abi_sizes() {
        let ev = EpollEventDesc {
            events: 0x0011,
            data: 0x0102_0304_0506_0708,
        };
        let x = ev.to_x86_64_bytes();
        assert_eq!(x.len(), 12);
        assert_eq!(u32::from_le_bytes(x[0..4].try_into().unwrap()), 0x0011);
        assert_eq!(
            u64::from_le_bytes(x[4..12].try_into().unwrap()),
            0x0102_0304_0506_0708
        );
        let a = ev.to_aarch64_bytes();
        assert_eq!(a.len(), 16);
        assert_eq!(&a[4..8], &[0, 0, 0, 0]);
        assert_eq!(
            u64::from_le_bytes(a[8..16].try_into().unwrap()),
            0x0102_0304_0506_0708
        );
    }
}
