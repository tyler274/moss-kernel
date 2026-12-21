//! Pure-safe POSIX file descriptor table core and generation-tagged
//! descriptor reservations.
//!
//! No `OpenFile`, `SpinLock`, or `Pod` dependencies live here; the kernel
//! facade instantiates [`FdTable`] with `Arc<OpenFile>` and adds `Pod`
//! user-copy glue for `Fd`.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod reservation;

use alloc::vec::Vec;
use libkernel_security::capsicum::{CapError, FdRights, Rights};

pub use reservation::{ReservationStore, ReservationToken, Reservations, ReservedGuard};

/// Default per-process `RLIMIT_NOFILE` descriptor limit.
pub const DEFAULT_NOFILE_LIMIT: usize = 1024;
/// Hard ceiling on file descriptors per table.
pub const MAX_FDS: usize = 65536;
/// Standard sentinel meaning "current working directory" in `*at` syscalls.
pub const AT_FDCWD: i32 = -100;

bitflags::bitflags! {
    /// Per-descriptor flags (not shared across `dup`ed file descriptions).
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct FdFlags: u32 {
        /// Close-on-exec flag (`FD_CLOEXEC`).
        const CLOEXEC = 1;
    }
}

/// Errors produced by pure-safe [`FdTable`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FdTableError {
    /// Invalid or closed file descriptor number (`EBADF`).
    BadFd,
    /// Slot is currently reserved by an in-flight operation (`EBUSY`).
    InUse,
    /// Descriptor limit reached (`EMFILE`).
    TooManyFiles,
    /// Invalid argument (`EINVAL`).
    InvalidValue,
    /// Capsicum capability check failed.
    Capability(CapError),
}

/// One installed slot inside an [`FdTable`].
#[derive(Clone, Debug)]
pub struct FdSlot<F> {
    /// Underlying open file handle.
    pub file: F,
    /// Descriptor flags (`FD_CLOEXEC`).
    pub flags: FdFlags,
    /// Capsicum rights attached to this descriptor.
    pub rights: FdRights,
}

/// Generic POSIX file-descriptor table with `RLIMIT_NOFILE` enforcement and
/// generation-tagged reservations.
pub struct FdTable<F> {
    entries: Vec<Option<FdSlot<F>>>,
    reservations: Reservations,
    next_fd_hint: usize,
    nofile_limit: usize,
}

impl<F: Clone> Clone for FdTable<F> {
    /// Copies installed descriptors into a fresh table generation without
    /// inheriting in-flight reservations.
    fn clone(&self) -> Self {
        Self {
            entries: self.entries.clone(),
            next_fd_hint: self
                .reservations
                .min_index()
                .map_or(self.next_fd_hint, |idx| self.next_fd_hint.min(idx)),
            reservations: Reservations::new(),
            nofile_limit: self.nofile_limit,
        }
    }
}

impl<F> Default for FdTable<F> {
    fn default() -> Self {
        Self::new()
    }
}

impl<F> FdTable<F> {
    /// Creates an empty descriptor table with [`DEFAULT_NOFILE_LIMIT`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            reservations: Reservations::new(),
            next_fd_hint: 0,
            nofile_limit: DEFAULT_NOFILE_LIMIT,
        }
    }

    #[inline]
    fn effective_limit(&self) -> usize {
        self.nofile_limit.min(MAX_FDS)
    }

    /// Updates `RLIMIT_NOFILE`, clamped to [`MAX_FDS`].
    pub fn set_nofile_limit(&mut self, limit: u64) {
        self.nofile_limit = usize::try_from(limit).unwrap_or(MAX_FDS).min(MAX_FDS);
    }

    /// Returns a shared reference to the installed slot for `fd`.
    #[must_use]
    pub fn slot(&self, fd: i32) -> Option<&FdSlot<F>> {
        let idx = usize::try_from(fd).ok()?;
        self.entries.get(idx).and_then(Option::as_ref)
    }

    /// Returns a mutable reference to the installed slot for `fd`.
    pub fn slot_mut(&mut self, fd: i32) -> Option<&mut FdSlot<F>> {
        let idx = usize::try_from(fd).ok()?;
        self.entries.get_mut(idx).and_then(Option::as_mut)
    }

    /// Returns a cloned file handle if `fd` is installed.
    #[must_use]
    pub fn get(&self, fd: i32) -> Option<F>
    where
        F: Clone,
    {
        self.slot(fd).map(|s| s.file.clone())
    }

    /// Returns a cloned file handle after checking Capsicum `needed` rights.
    pub fn get_checked(&self, fd: i32, needed: Rights) -> Result<F, FdTableError>
    where
        F: Clone,
    {
        let entry = self.slot(fd).ok_or(FdTableError::BadFd)?;
        entry
            .rights
            .check(needed)
            .map_err(FdTableError::Capability)?;
        Ok(entry.file.clone())
    }

    /// Returns the Capsicum rights of `fd`.
    pub fn rights(&self, fd: i32) -> Result<FdRights, FdTableError> {
        Ok(self.slot(fd).ok_or(FdTableError::BadFd)?.rights)
    }

    /// Returns mutable access to the Capsicum rights of `fd`.
    pub fn rights_mut(&mut self, fd: i32) -> Result<&mut FdRights, FdTableError> {
        Ok(&mut self.slot_mut(fd).ok_or(FdTableError::BadFd)?.rights)
    }

    /// Returns whether `idx` is neither installed nor reserved.
    #[must_use]
    pub fn is_free(&self, idx: usize) -> bool {
        self.entries[idx].is_none() && !self.reservations.contains(idx)
    }

    /// Finds the lowest free descriptor number within `RLIMIT_NOFILE`.
    pub fn find_free_fd(&mut self) -> Result<i32, FdTableError> {
        let limit = self.effective_limit();
        let scan_end = self.entries.len().min(limit);
        for i in self.next_fd_hint..scan_end {
            if self.is_free(i) {
                self.next_fd_hint = i + 1;
                return Ok(i as i32);
            }
        }
        let next = self.entries.len();
        if next >= limit {
            Err(FdTableError::TooManyFiles)
        } else {
            self.next_fd_hint = next + 1;
            Ok(next as i32)
        }
    }

    /// Inserts `slot` at an exact descriptor number `fd`.
    pub fn try_insert_at(
        &mut self,
        fd: i32,
        slot: FdSlot<F>,
    ) -> Result<Option<FdSlot<F>>, FdTableError> {
        let idx = usize::try_from(fd).map_err(|_| FdTableError::BadFd)?;
        if idx >= self.effective_limit() {
            return Err(FdTableError::BadFd);
        }
        if self.reservations.contains(idx) {
            return Err(FdTableError::InUse);
        }
        if idx >= self.entries.len() {
            self.entries.resize_with(idx + 1, || None);
        }
        Ok(self.entries[idx].replace(slot))
    }

    /// Inserts a file at the lowest free slot with explicit flags and rights.
    pub fn insert_with_flags_and_rights(
        &mut self,
        file: F,
        flags: FdFlags,
        rights: FdRights,
    ) -> Result<i32, FdTableError> {
        let fd = self.find_free_fd()?;
        let _ = self.try_insert_at(
            fd,
            FdSlot {
                file,
                flags,
                rights,
            },
        )?;
        Ok(fd)
    }

    /// Inserts `file` at the lowest free slot `>= min_fd` with `rights`.
    pub fn insert_above(
        &mut self,
        min_fd: i32,
        file: F,
        rights: FdRights,
    ) -> Result<i32, FdTableError> {
        let start_idx = usize::try_from(min_fd).map_err(|_| FdTableError::InvalidValue)?;
        let limit = self.effective_limit();
        if start_idx >= limit {
            return Err(FdTableError::InvalidValue);
        }
        let slot = FdSlot {
            file,
            flags: FdFlags::default(),
            rights,
        };
        let scan_end = self.entries.len().min(limit);
        for i in start_idx..scan_end {
            if self.is_free(i) {
                let fd = i as i32;
                let _ = self.try_insert_at(fd, slot)?;
                return Ok(fd);
            }
        }
        let next = self.entries.len().max(start_idx);
        if next >= limit {
            return Err(FdTableError::TooManyFiles);
        }
        let fd = next as i32;
        let _ = self.try_insert_at(fd, slot)?;
        Ok(fd)
    }

    /// Inserts `flags` on `fd`.
    pub fn add_flags(&mut self, fd: i32, flags: FdFlags) -> Result<(), FdTableError> {
        self.slot_mut(fd)
            .ok_or(FdTableError::BadFd)?
            .flags
            .insert(flags);
        Ok(())
    }

    /// Removes `flags` from `fd`.
    pub fn remove_flags(&mut self, fd: i32, flags: FdFlags) -> Result<(), FdTableError> {
        self.slot_mut(fd)
            .ok_or(FdTableError::BadFd)?
            .flags
            .remove(flags);
        Ok(())
    }

    /// Marks every currently open descriptor in `[first, last]` as `CLOEXEC`.
    pub fn set_cloexec_range(&mut self, first: u32, last: u32) {
        self.set_cloexec_range_filtered(first, last, false);
    }

    /// Marks every currently open descriptor inside `[first, last]` (or outside
    /// `[first, last]` when `except` is `true`, matching Linux v7.4
    /// `CLOSE_RANGE_EXCEPT`) as `CLOEXEC`.
    pub fn set_cloexec_range_filtered(&mut self, first: u32, last: u32, except: bool) {
        for (idx, entry) in self.entries.iter_mut().enumerate() {
            let Some(e) = entry.as_mut() else {
                continue;
            };
            let fd = match u32::try_from(idx) {
                Ok(v) => v,
                Err(_) => break,
            };
            let in_range = fd >= first && fd <= last;
            if in_range != except {
                e.flags.insert(FdFlags::CLOEXEC);
            }
        }
    }

    /// Removes and returns all installed files in `[first, last]`.
    pub fn remove_range(&mut self, first: u32, last: u32) -> Vec<F> {
        self.remove_range_filtered(first, last, false, false)
    }

    /// Removes and returns installed files selected by `[first, last]`,
    /// `except` (Linux v7.4 `CLOSE_RANGE_EXCEPT`), and `cloexec_only` (Linux
    /// v7.4 `CLOSE_RANGE_CLOEXEC_ONLY`), in highest-fd-first order matching
    /// Linux `fs/file.c:__range_close`.
    pub fn remove_range_filtered(
        &mut self,
        first: u32,
        last: u32,
        except: bool,
        cloexec_only: bool,
    ) -> Vec<F> {
        let table_len = self.entries.len();
        if table_len == 0 {
            return Vec::new();
        }
        let max_idx = if except {
            table_len - 1
        } else {
            let start = first as usize;
            if start >= table_len {
                return Vec::new();
            }
            (last as usize).min(table_len - 1)
        };
        let min_idx = if except { 0 } else { first as usize };
        let mut files = Vec::new();
        for idx in (min_idx..=max_idx).rev() {
            let fd = idx as u32;
            let in_range = fd >= first && fd <= last;
            if in_range == except {
                continue;
            }
            if cloexec_only {
                let is_cloexec = self.entries[idx]
                    .as_ref()
                    .is_some_and(|s| s.flags.contains(FdFlags::CLOEXEC));
                if !is_cloexec {
                    continue;
                }
            }
            if let Some(file) = self.remove(idx as i32) {
                files.push(file);
            }
        }
        files
    }

    /// Removes and returns the installed file at `fd`.
    pub fn remove(&mut self, fd: i32) -> Option<F> {
        let idx = usize::try_from(fd).ok()?;
        if let Some(slot) = self.entries.get_mut(idx)
            && let Some(old) = slot.take()
        {
            self.next_fd_hint = self.next_fd_hint.min(idx);
            return Some(old.file);
        }
        None
    }

    /// Collects and removes all installed descriptors marked `CLOEXEC`.
    pub fn take_cloexec_entries(&mut self) -> Vec<F> {
        let fds: Vec<i32> = self
            .entries
            .iter()
            .enumerate()
            .filter_map(|(i, s)| {
                s.as_ref()
                    .filter(|e| e.flags.contains(FdFlags::CLOEXEC))
                    .map(|_| i as i32)
            })
            .collect();
        fds.into_iter().filter_map(|fd| self.remove(fd)).collect()
    }

    /// Reserves the lowest free descriptor number under this table's generation.
    pub fn reserve(&mut self) -> Result<ReservationToken, FdTableError> {
        let fd = self.find_free_fd()?;
        let idx = fd as usize;
        if idx >= self.entries.len() {
            self.entries.resize_with(idx + 1, || None);
        }
        Ok(self.reservations.insert(idx))
    }

    /// Installs `file` at `token` if the table generation still matches.
    pub fn install_reserved(
        &mut self,
        token: ReservationToken,
        file: F,
        flags: FdFlags,
    ) -> Result<(), F> {
        let Some(idx) = self.reservations.take(token) else {
            return Err(file);
        };
        self.entries[idx] = Some(FdSlot {
            file,
            flags,
            rights: FdRights::UNLIMITED,
        });
        Ok(())
    }

    /// Releases `token` without installing a file if the generation still matches.
    pub fn unreserve(&mut self, token: ReservationToken) {
        if let Some(idx) = self.reservations.take(token) {
            self.next_fd_hint = self.next_fd_hint.min(idx);
        }
    }

    /// Returns the number of currently installed descriptors.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.iter().filter(|e| e.is_some()).count()
    }

    /// Returns whether no descriptors are installed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocate_close_reuse_and_nofile_limit() {
        let mut t = FdTable::new();
        t.set_nofile_limit(3);
        assert_eq!(
            t.insert_with_flags_and_rights(10u32, FdFlags::empty(), FdRights::UNLIMITED),
            Ok(0)
        );
        assert_eq!(
            t.insert_with_flags_and_rights(20, FdFlags::CLOEXEC, FdRights::UNLIMITED),
            Ok(1)
        );
        assert_eq!(
            t.insert_with_flags_and_rights(30, FdFlags::empty(), FdRights::UNLIMITED),
            Ok(2)
        );
        assert_eq!(
            t.insert_with_flags_and_rights(40, FdFlags::empty(), FdRights::UNLIMITED),
            Err(FdTableError::TooManyFiles)
        );
        assert_eq!(t.remove(1), Some(20));
        assert_eq!(
            t.insert_with_flags_and_rights(25, FdFlags::empty(), FdRights::UNLIMITED),
            Ok(1)
        );
        assert_eq!(t.len(), 3);
    }

    #[test]
    fn reserve_clone_generation_isolation_and_cloexec_range() {
        let mut t = FdTable::new();
        let tok = t.reserve().unwrap();
        assert_eq!(tok.idx(), 0);
        // dup2-style insert refuses reserved slot
        let err = t.try_insert_at(
            0,
            FdSlot {
                file: 99u32,
                flags: FdFlags::empty(),
                rights: FdRights::UNLIMITED,
            },
        );
        assert!(matches!(err, Err(FdTableError::InUse)));

        // Clone gets a fresh generation and sees slot 0 as free.
        let mut forked = t.clone();
        assert_eq!(forked.install_reserved(tok, 1, FdFlags::empty()), Err(1));
        assert_eq!(
            forked.insert_with_flags_and_rights(2, FdFlags::empty(), FdRights::UNLIMITED),
            Ok(0)
        );

        t.install_reserved(tok, 1, FdFlags::empty()).unwrap();
        t.insert_with_flags_and_rights(3, FdFlags::empty(), FdRights::UNLIMITED)
            .unwrap();
        t.set_cloexec_range(0, 1);
        assert_eq!(t.take_cloexec_entries(), alloc::vec![1, 3]);
        assert!(t.is_empty());
    }

    #[test]
    fn close_range_v74_except_and_cloexec_only() {
        let mut t = FdTable::new();
        for fd in 0..=5 {
            let flags = if fd == 1 || fd == 4 {
                FdFlags::CLOEXEC
            } else {
                FdFlags::empty()
            };
            t.try_insert_at(
                fd,
                FdSlot {
                    file: fd as u32,
                    flags,
                    rights: FdRights::UNLIMITED,
                },
            )
            .unwrap();
        }

        // CLOSE_RANGE_CLOEXEC_ONLY inside [0, 3]: removes only fd 1.
        assert_eq!(t.remove_range_filtered(0, 3, false, true), alloc::vec![1]);
        assert!(t.slot(0).is_some() && t.slot(1).is_none() && t.slot(4).is_some());

        // CLOSE_RANGE_EXCEPT | CLOSE_RANGE_CLOEXEC_ONLY keeping [0, 2]: removes fd 4.
        assert_eq!(t.remove_range_filtered(0, 2, true, true), alloc::vec![4]);
        assert!(t.slot(4).is_none() && t.slot(5).is_some());

        // CLOSE_RANGE_EXCEPT | CLOSE_RANGE_CLOEXEC keeping [2, 3]: marks 0, 5.
        t.set_cloexec_range_filtered(2, 3, true);
        assert!(t.slot(0).unwrap().flags.contains(FdFlags::CLOEXEC));
        assert!(!t.slot(2).unwrap().flags.contains(FdFlags::CLOEXEC));
        assert!(!t.slot(3).unwrap().flags.contains(FdFlags::CLOEXEC));
        assert!(t.slot(5).unwrap().flags.contains(FdFlags::CLOEXEC));

        // CLOSE_RANGE_EXCEPT keeping [2, 2]: removes 5, 3, 0 in descending order.
        assert_eq!(
            t.remove_range_filtered(2, 2, true, false),
            alloc::vec![5, 3, 0]
        );
        assert_eq!(t.len(), 1);
        assert!(t.slot(2).is_some());

        // u32::MAX range sentinel (keep none when combined with EXCEPT).
        assert_eq!(
            t.remove_range_filtered(u32::MAX, u32::MAX, true, false),
            alloc::vec![2]
        );
        assert!(t.is_empty());
    }
}
