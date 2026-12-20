use crate::{fs::open_file::OpenFile, sync::SpinLock};
use alloc::{sync::Arc, vec::Vec};
use libkernel::{
    error::{FsError, KernelError, Result},
    pod::Pod,
};
use libkernel_security::capsicum::{FdRights, Rights};

pub mod dup;
pub mod fcntl;
mod reservation;
pub mod select;

use reservation::{ReservationStore, ReservationToken, Reservations, ReservedGuard};

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Pod)]
#[pod(crate = libkernel)]
pub struct Fd(pub i32);

crate::impl_user_copyable_pod!(Fd);

pub const AT_FDCWD: i32 = -100; // Standard value for "current working directory"

impl Fd {
    pub fn as_raw(self) -> i32 {
        self.0
    }

    pub fn is_atcwd(self) -> bool {
        self.0 == AT_FDCWD
    }
}

impl From<u64> for Fd {
    // Convenience implementation for syscalls.
    fn from(value: u64) -> Self {
        Self(value.cast_signed() as _)
    }
}

bitflags::bitflags! {
    #[derive(Clone, Copy, Default)]
    pub struct FdFlags: u32 {
        /// The close-on-exec flag.
        const CLOEXEC = 1;
    }
}

/// A descriptor in flight over `SCM_RIGHTS`. The receiver gets the sender's
/// rights, so passing a descriptor never widens them.
#[derive(Clone)]
pub struct PassedFd {
    file: Arc<OpenFile>,
    rights: FdRights,
}

#[derive(Clone)]
pub struct FileDescriptorEntry {
    file: Arc<OpenFile>,
    flags: FdFlags,
    /// Capsicum rights. Copied by `dup` and `fork`, kept across `exec`.
    rights: FdRights,
}

pub struct FileDescriptorTable {
    entries: Vec<Option<FileDescriptorEntry>>,
    /// Numbers taken by [`Self::reserve`] whose file is not installed yet, as
    /// Linux `get_unused_fd_flags` before `fd_install`. Tagged with a unique
    /// generation so stale reservations cannot cross an `execve` table swap.
    reservations: Reservations,
    next_fd_hint: usize,
    nofile_limit: usize,
}

/// A descriptor number reserved in a specific [`FileDescriptorTable`] generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FdReservation(ReservationToken);

impl FdReservation {
    /// The reserved descriptor number.
    #[inline]
    pub const fn fd(self) -> Fd {
        Fd(self.0.idx() as i32)
    }

    /// The table generation that issued this reservation.
    #[inline]
    pub const fn generation(self) -> u64 {
        self.0.generation()
    }
}

struct FdTableRef(Arc<SpinLock<FileDescriptorTable>>);

impl ReservationStore for FdTableRef {
    fn release_reservation(&self, token: ReservationToken) {
        self.0.lock_save_irq().unreserve(FdReservation(token));
    }
}

/// RAII guard for a descriptor number reserved in a [`FileDescriptorTable`].
///
/// Until [`Self::install`] consumes the guard, no lookup, `close`, or `dup2`
/// sees the number. Dropping an uninstalled guard releases the reservation if
/// the table still carries the same generation.
pub struct ReservedFd(ReservedGuard<FdTableRef>);

impl ReservedFd {
    /// Reserves the lowest free descriptor number in `table`.
    pub fn reserve(table: Arc<SpinLock<FileDescriptorTable>>) -> Result<Self> {
        let reservation = table.lock_save_irq().reserve()?;
        Ok(Self(ReservedGuard::new(FdTableRef(table), reservation.0)))
    }

    /// The reserved descriptor number.
    #[inline]
    pub const fn fd(&self) -> Fd {
        Fd(self.0.token().idx() as i32)
    }

    /// Consumes the guard and installs `file` at the reserved number if the
    /// table still matches the reservation's generation.
    pub fn install(
        self,
        file: Arc<OpenFile>,
        flags: FdFlags,
    ) -> core::result::Result<(), Arc<OpenFile>> {
        let Some((table, token)) = self.0.disarm() else {
            return Err(file);
        };
        table
            .0
            .lock_save_irq()
            .install_reserved(FdReservation(token), file, flags)
    }
}

const DEFAULT_NOFILE_LIMIT: usize = 1024;
const MAX_FDS: usize = 65536;

impl Clone for FileDescriptorTable {
    /// A copy gets a fresh generation and does not inherit reservations: the
    /// thread holding one installs into the table generation it reserved from,
    /// so the copy's numbers are free, as in Linux `dup_fd`.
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

impl Default for FileDescriptorTable {
    fn default() -> Self {
        Self::new()
    }
}

impl FileDescriptorTable {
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

    pub fn set_nofile_limit(&mut self, limit: u64) {
        self.nofile_limit = usize::try_from(limit).unwrap_or(MAX_FDS).min(MAX_FDS);
    }

    /// Gets the file object associated with a given file descriptor.
    pub fn get(&self, fd: Fd) -> Option<Arc<OpenFile>> {
        let fd_idx = usize::try_from(fd.0).ok()?;
        self.entries
            .get(fd_idx)
            .and_then(|entry| entry.as_ref())
            .map(|entry| entry.file.clone())
    }

    /// Gets the file behind `fd` if the descriptor holds every right in
    /// `needed`.
    pub fn get_checked(&self, fd: Fd, needed: Rights) -> Result<Arc<OpenFile>> {
        let entry = self.entry(fd).ok_or(KernelError::BadFd)?;
        entry
            .rights
            .check(needed)
            .map_err(crate::process::capsicum::errno)?;
        Ok(entry.file.clone())
    }

    /// The Capsicum rights of `fd`.
    pub fn rights(&self, fd: Fd) -> Result<FdRights> {
        Ok(self.entry(fd).ok_or(KernelError::BadFd)?.rights)
    }

    /// Mutable access to the Capsicum rights of `fd`.
    pub fn rights_mut(&mut self, fd: Fd) -> Result<&mut FdRights> {
        let fd_idx = usize::try_from(fd.0).map_err(|_| KernelError::BadFd)?;
        self.entries
            .get_mut(fd_idx)
            .and_then(|entry| entry.as_mut())
            .map(|entry| &mut entry.rights)
            .ok_or(KernelError::BadFd)
    }

    /// Takes `fd` for passing over `SCM_RIGHTS`, keeping its rights.
    pub fn get_passed(&self, fd: Fd) -> Result<PassedFd> {
        let entry = self.entry(fd).ok_or(KernelError::BadFd)?;
        Ok(PassedFd {
            file: entry.file.clone(),
            rights: entry.rights,
        })
    }

    /// Installs a descriptor received over `SCM_RIGHTS` with the rights it
    /// was sent with.
    pub fn insert_passed(&mut self, passed: PassedFd, flags: FdFlags) -> Result<Fd> {
        let fd = self.find_free_fd()?;
        let entry = FileDescriptorEntry {
            file: passed.file,
            flags,
            rights: passed.rights,
        };
        let _ = self.try_insert_at(fd, entry)?;
        Ok(fd)
    }

    fn entry(&self, fd: Fd) -> Option<&FileDescriptorEntry> {
        let fd_idx = usize::try_from(fd.0).ok()?;
        self.entries.get(fd_idx).and_then(|entry| entry.as_ref())
    }

    /// Inserts a new file into the table, returning the new file descriptor.
    pub fn insert(&mut self, file: Arc<OpenFile>) -> Result<Fd> {
        self.insert_with_flags(file, FdFlags::default())
    }

    /// Inserts a new file into the table with descriptor flags.
    pub fn insert_with_flags(&mut self, file: Arc<OpenFile>, flags: FdFlags) -> Result<Fd> {
        let fd = self.find_free_fd()?;

        let entry = FileDescriptorEntry {
            file,
            flags,
            rights: FdRights::UNLIMITED,
        };

        let _ = self.try_insert_at(fd, entry)?;

        Ok(fd)
    }

    /// Insert the given entry at the specified index, enforcing `RLIMIT_NOFILE`
    /// and the hard `MAX_FDS` cap without allocating past the allowed range.
    pub(super) fn try_insert_at(
        &mut self,
        fd: Fd,
        entry: FileDescriptorEntry,
    ) -> Result<Option<FileDescriptorEntry>> {
        let fd_idx = usize::try_from(fd.0).map_err(|_| KernelError::BadFd)?;
        if fd_idx >= self.effective_limit() {
            return Err(KernelError::BadFd);
        }
        // Linux `do_dup2` refuses a number taken but not yet installed.
        if self.reservations.contains(fd_idx) {
            return Err(KernelError::InUse);
        }

        if fd_idx >= self.entries.len() {
            // We need to resize the vector to accommodate the new FD.
            self.entries.resize_with(fd_idx + 1, || None);
        }

        Ok(self.entries[fd_idx].replace(entry))
    }

    /// Insert the given entry at or above the specified index, returning the
    /// file descriptor used.
    fn insert_above(&mut self, min_fd: Fd, file: Arc<OpenFile>, rights: FdRights) -> Result<Fd> {
        let start_idx = usize::try_from(min_fd.0).map_err(|_| KernelError::InvalidValue)?;
        let limit = self.effective_limit();
        if start_idx >= limit {
            return Err(KernelError::InvalidValue);
        }

        let entry = FileDescriptorEntry {
            file,
            flags: FdFlags::default(),
            rights,
        };

        let scan_end = self.entries.len().min(limit);
        for i in start_idx..scan_end {
            if self.is_free(i) {
                let fd = Fd(i as i32);
                let _ = self.try_insert_at(fd, entry)?;
                return Ok(fd);
            }
        }

        let next = self.entries.len().max(start_idx);
        if next >= limit {
            return Err(FsError::TooManyFiles.into());
        }
        let fd = Fd(next as i32);
        let _ = self.try_insert_at(fd, entry)?;
        Ok(fd)
    }

    pub fn add_flags(&mut self, fd: Fd, flags: FdFlags) -> Result<()> {
        let fd_idx = usize::try_from(fd.0).map_err(|_| KernelError::BadFd)?;
        let entry = self
            .entries
            .get_mut(fd_idx)
            .and_then(|entry| entry.as_mut())
            .ok_or(KernelError::BadFd)?;
        entry.flags.insert(flags);
        Ok(())
    }

    pub fn remove_flags(&mut self, fd: Fd, flags: FdFlags) -> Result<()> {
        let fd_idx = usize::try_from(fd.0).map_err(|_| KernelError::BadFd)?;
        let entry = self
            .entries
            .get_mut(fd_idx)
            .and_then(|entry| entry.as_mut())
            .ok_or(KernelError::BadFd)?;
        entry.flags.remove(flags);
        Ok(())
    }

    /// Marks every currently open descriptor in `[first, last]` as `CLOEXEC`.
    pub fn set_cloexec_range(&mut self, first: u32, last: u32) {
        let table_len = self.entries.len();
        let start = first as usize;
        if start >= table_len {
            return;
        }
        let end = (last as usize).min(table_len - 1);
        for entry in &mut self.entries[start..=end] {
            if let Some(e) = entry.as_mut() {
                e.flags.insert(FdFlags::CLOEXEC);
            }
        }
    }

    /// Removes and returns all open files in `[first, last]`, silently skipping
    /// unused slots (Linux `close_range(2)` semantics).
    pub fn remove_range(&mut self, first: u32, last: u32) -> Vec<Arc<OpenFile>> {
        let table_len = self.entries.len();
        let start = first as usize;
        if start >= table_len {
            return Vec::new();
        }
        let end = (last as usize).min(table_len - 1);
        let mut files = Vec::new();
        for idx in start..=end {
            if let Some(file) = self.remove(Fd(idx as i32)) {
                files.push(file);
            }
        }
        files
    }

    /// Removes a file descriptor from the table, returning the file if it
    /// existed.
    pub fn remove(&mut self, fd: Fd) -> Option<Arc<OpenFile>> {
        let fd_idx = usize::try_from(fd.0).ok()?;

        if let Some(entry) = self.entries.get_mut(fd_idx)
            && let Some(old_entry) = entry.take()
        {
            // Update the hint to speed up the next search.
            self.next_fd_hint = self.next_fd_hint.min(fd_idx);
            return Some(old_entry.file);
        }

        None
    }

    /// Called during an `execve`; closes all FDs marked with `CLOEXEC` flag.
    pub async fn close_cloexec_entries(&mut self) {
        let fds_to_close = self
            .entries
            .iter()
            .enumerate()
            .filter_map(|(i, fd)| {
                if let Some(fd) = fd
                    && fd.flags.contains(FdFlags::CLOEXEC)
                {
                    Some(i)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();

        for fd in fds_to_close {
            if let Some(fd) = self.remove(Fd(fd as _))
                && let Some(file) = Arc::into_inner(fd)
            {
                let (ops, ctx) = &mut *file.lock().await;
                let _ = ops.release(ctx).await;
            }
        }
    }

    fn is_free(&self, idx: usize) -> bool {
        self.entries[idx].is_none() && !self.reservations.contains(idx)
    }

    /// Takes the lowest free descriptor number without installing a file, as
    /// Linux `get_unused_fd_flags`. No lookup, `close` or `dup2` sees the
    /// number until [`Self::install_reserved`]; [`Self::unreserve`] gives it
    /// back. Prefer [`ReservedFd::reserve`] for async callers.
    pub fn reserve(&mut self) -> Result<FdReservation> {
        let fd = self.find_free_fd()?;
        let idx = fd.0 as usize;
        if idx >= self.entries.len() {
            self.entries.resize_with(idx + 1, || None);
        }
        Ok(FdReservation(self.reservations.insert(idx)))
    }

    /// Installs `file` at a number from [`Self::reserve`], as Linux
    /// `fd_install`. Returns the file back if the table generation no longer
    /// matches or `reservation` is not active here.
    pub fn install_reserved(
        &mut self,
        reservation: FdReservation,
        file: Arc<OpenFile>,
        flags: FdFlags,
    ) -> core::result::Result<(), Arc<OpenFile>> {
        let Some(idx) = self.reservations.take(reservation.0) else {
            return Err(file);
        };
        self.entries[idx] = Some(FileDescriptorEntry {
            file,
            flags,
            rights: FdRights::UNLIMITED,
        });
        Ok(())
    }

    /// Releases a number from [`Self::reserve`] without installing anything,
    /// as Linux `put_unused_fd`. Does nothing if the table generation changed.
    pub fn unreserve(&mut self, reservation: FdReservation) {
        if let Some(idx) = self.reservations.take(reservation.0) {
            self.next_fd_hint = self.next_fd_hint.min(idx);
        }
    }

    /// Finds the lowest-numbered available file descriptor within `RLIMIT_NOFILE`.
    fn find_free_fd(&mut self) -> Result<Fd> {
        let limit = self.effective_limit();
        let scan_end = self.entries.len().min(limit);
        // Start searching from our hint.
        for i in self.next_fd_hint..scan_end {
            if self.is_free(i) {
                self.next_fd_hint = i + 1;
                return Ok(Fd(i as i32));
            }
        }

        // We didn't find a free slot in the existing capacity within `limit`.
        let next = self.entries.len();

        if next >= limit {
            Err(FsError::TooManyFiles.into())
        } else {
            self.next_fd_hint = next + 1;
            Ok(Fd(next as i32))
        }
    }

    /// Number of file descriptors in use.
    pub fn len(&self) -> usize {
        self.entries.iter().filter(|e| e.is_some()).count()
    }
}
