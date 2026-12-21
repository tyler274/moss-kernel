//! POSIX file descriptor table kernel facade backed by the pure-safe
//! `#![forbid(unsafe_code)]` crate [`libkernel_fd_table`].

use crate::{fs::open_file::OpenFile, sync::SpinLock};
use alloc::{sync::Arc, vec::Vec};
use libkernel::{
    error::{FsError, KernelError, Result},
    pod::Pod,
};
pub use libkernel_fd_table::{AT_FDCWD, FdFlags};
use libkernel_fd_table::{
    FdTable, FdTableError, ReservationStore, ReservationToken, ReservedGuard,
};
use libkernel_security::capsicum::{FdRights, Rights};

pub mod dup;
pub mod fcntl;
pub mod select;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Pod)]
#[pod(crate = libkernel)]
pub struct Fd(pub i32);

crate::impl_user_copyable_pod!(Fd);

impl Fd {
    pub fn as_raw(self) -> i32 {
        self.0
    }

    pub fn is_atcwd(self) -> bool {
        self.0 == AT_FDCWD
    }
}

impl From<u64> for Fd {
    fn from(value: u64) -> Self {
        Self(value.cast_signed() as _)
    }
}

fn map_err(err: FdTableError) -> KernelError {
    match err {
        FdTableError::BadFd => KernelError::BadFd,
        FdTableError::InUse => KernelError::InUse,
        FdTableError::TooManyFiles => FsError::TooManyFiles.into(),
        FdTableError::InvalidValue => KernelError::InvalidValue,
        FdTableError::Capability(e) => crate::process::capsicum::errno(e),
    }
}

/// A descriptor in flight over `SCM_RIGHTS`.
#[derive(Clone)]
pub struct PassedFd {
    file: Arc<OpenFile>,
    rights: FdRights,
}

/// Installed slot inside [`FileDescriptorTable`].
pub type FileDescriptorEntry = libkernel_fd_table::FdSlot<Arc<OpenFile>>;

/// Descriptor number reserved in a specific [`FileDescriptorTable`] generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FdReservation(ReservationToken);

impl FdReservation {
    #[inline]
    pub const fn fd(self) -> Fd {
        Fd(self.0.idx() as i32)
    }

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
pub struct ReservedFd(ReservedGuard<FdTableRef>);

impl ReservedFd {
    pub fn reserve(table: Arc<SpinLock<FileDescriptorTable>>) -> Result<Self> {
        let reservation = table.lock_save_irq().reserve()?;
        Ok(Self(ReservedGuard::new(FdTableRef(table), reservation.0)))
    }

    #[inline]
    pub const fn fd(&self) -> Fd {
        Fd(self.0.token().idx() as i32)
    }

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

/// Kernel file descriptor table wrapping [`FdTable<Arc<OpenFile>>`].
#[derive(Clone, Default)]
pub struct FileDescriptorTable {
    inner: FdTable<Arc<OpenFile>>,
}

impl FileDescriptorTable {
    pub fn new() -> Self {
        Self {
            inner: FdTable::new(),
        }
    }

    pub fn set_nofile_limit(&mut self, limit: u64) {
        self.inner.set_nofile_limit(limit);
    }

    pub fn get(&self, fd: Fd) -> Option<Arc<OpenFile>> {
        self.inner.get(fd.0)
    }

    pub(super) fn slot(&self, fd: Fd) -> Option<&FileDescriptorEntry> {
        self.inner.slot(fd.0)
    }

    pub(super) fn slot_mut(&mut self, fd: Fd) -> Option<&mut FileDescriptorEntry> {
        self.inner.slot_mut(fd.0)
    }

    pub fn get_checked(&self, fd: Fd, needed: Rights) -> Result<Arc<OpenFile>> {
        self.inner.get_checked(fd.0, needed).map_err(map_err)
    }

    pub fn rights(&self, fd: Fd) -> Result<FdRights> {
        self.inner.rights(fd.0).map_err(map_err)
    }

    pub fn rights_mut(&mut self, fd: Fd) -> Result<&mut FdRights> {
        self.inner.rights_mut(fd.0).map_err(map_err)
    }

    pub fn get_passed(&self, fd: Fd) -> Result<PassedFd> {
        let slot = self.inner.slot(fd.0).ok_or(KernelError::BadFd)?;
        Ok(PassedFd {
            file: slot.file.clone(),
            rights: slot.rights,
        })
    }

    pub fn insert_passed(&mut self, passed: PassedFd, flags: FdFlags) -> Result<Fd> {
        self.inner
            .insert_with_flags_and_rights(passed.file, flags, passed.rights)
            .map(Fd)
            .map_err(map_err)
    }

    pub fn insert(&mut self, file: Arc<OpenFile>) -> Result<Fd> {
        self.insert_with_flags(file, FdFlags::default())
    }

    pub fn insert_with_flags(&mut self, file: Arc<OpenFile>, flags: FdFlags) -> Result<Fd> {
        self.inner
            .insert_with_flags_and_rights(file, flags, FdRights::UNLIMITED)
            .map(Fd)
            .map_err(map_err)
    }

    pub(super) fn try_insert_at(
        &mut self,
        fd: Fd,
        entry: FileDescriptorEntry,
    ) -> Result<Option<FileDescriptorEntry>> {
        self.inner.try_insert_at(fd.0, entry).map_err(map_err)
    }

    fn insert_above(&mut self, min_fd: Fd, file: Arc<OpenFile>, rights: FdRights) -> Result<Fd> {
        self.inner
            .insert_above(min_fd.0, file, rights)
            .map(Fd)
            .map_err(map_err)
    }

    pub fn add_flags(&mut self, fd: Fd, flags: FdFlags) -> Result<()> {
        self.inner.add_flags(fd.0, flags).map_err(map_err)
    }

    pub fn remove_flags(&mut self, fd: Fd, flags: FdFlags) -> Result<()> {
        self.inner.remove_flags(fd.0, flags).map_err(map_err)
    }

    pub fn set_cloexec_range(&mut self, first: u32, last: u32) {
        self.inner.set_cloexec_range(first, last);
    }

    pub fn set_cloexec_range_filtered(&mut self, first: u32, last: u32, except: bool) {
        self.inner.set_cloexec_range_filtered(first, last, except);
    }

    pub fn is_cloexec(&self, fd: Fd) -> bool {
        self.inner
            .slot(fd.0)
            .is_some_and(|s| s.flags.contains(FdFlags::CLOEXEC))
    }

    pub fn remove_range(&mut self, first: u32, last: u32) -> Vec<Arc<OpenFile>> {
        self.inner.remove_range(first, last)
    }

    pub fn remove_range_filtered(
        &mut self,
        first: u32,
        last: u32,
        except: bool,
        cloexec_only: bool,
    ) -> Vec<Arc<OpenFile>> {
        self.inner
            .remove_range_filtered(first, last, except, cloexec_only)
    }

    pub fn remove(&mut self, fd: Fd) -> Option<Arc<OpenFile>> {
        self.inner.remove(fd.0)
    }

    pub async fn close_cloexec_entries(&mut self) {
        for fd in self.inner.take_cloexec_entries() {
            if let Some(file) = Arc::into_inner(fd) {
                let (ops, ctx) = &mut *file.lock().await;
                let _ = ops.release(ctx).await;
            }
        }
    }

    pub fn reserve(&mut self) -> Result<FdReservation> {
        self.inner.reserve().map(FdReservation).map_err(map_err)
    }

    pub fn install_reserved(
        &mut self,
        reservation: FdReservation,
        file: Arc<OpenFile>,
        flags: FdFlags,
    ) -> core::result::Result<(), Arc<OpenFile>> {
        self.inner.install_reserved(reservation.0, file, flags)
    }

    pub fn unreserve(&mut self, reservation: FdReservation) {
        self.inner.unreserve(reservation.0);
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }
}
