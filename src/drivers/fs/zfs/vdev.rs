//! Shared leaf or multi-disk vdev for the VFS and `/dev/zfs`.
//!
//! A RAIDZ vdev is shared by the read path and the TXG writer, so it sits
//! behind a mutex. The kernel uses its IRQ-safe spinlock. Host tests compile
//! this file on its own (`cfg(moss_zfs_host)`) and use `std::sync::Mutex`.

extern crate alloc;

use alloc::{sync::Arc, vec::Vec};
use moss_zfs::{BlockDevice, BlockDeviceMut, Dva, MirrorVdev, RaidzVdev, ZfsError, ZfsPool};

/// Leaf disks are shared through `Arc`, so writes go through interior mutability
/// rather than `BlockDeviceMut` on the arc itself.
pub(super) trait ZfsBlockDeviceMut: BlockDevice {
    fn write_at_inner(&self, offset: u64, data: &[u8]) -> Result<(), ZfsError>;
    fn flush_inner(&self) -> Result<(), ZfsError>;
    fn write_uberblock_inner(&self, slot_off: u64, data: &[u8]) -> Result<(), ZfsError> {
        self.write_at_inner(slot_off, data)
    }
}
use moss_zfs_ioctl::{ReplyStatus, ScanMode};

#[cfg(moss_zfs_host)]
type RaidzLock<D> = std::sync::Mutex<RaidzVdev<D>>;
#[cfg(not(moss_zfs_host))]
type RaidzLock<D> = crate::sync::SpinLock<RaidzVdev<D>>;

#[cfg(moss_zfs_host)]
type MirrorLock<D> = std::sync::Mutex<MirrorVdev<D>>;
#[cfg(not(moss_zfs_host))]
type MirrorLock<D> = crate::sync::SpinLock<MirrorVdev<D>>;

type ScanReply = (ReplyStatus, u64, u64, u64);

pub(super) enum SharedDev<D: BlockDevice> {
    Leaf(Arc<D>),
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    Raidz(Arc<RaidzLock<D>>),
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    Mirror(Arc<MirrorLock<D>>),
}

impl<D: BlockDevice> Clone for SharedDev<D> {
    fn clone(&self) -> Self {
        match self {
            Self::Leaf(d) => Self::Leaf(d.clone()),
            Self::Raidz(d) => Self::Raidz(d.clone()),
            Self::Mirror(d) => Self::Mirror(d.clone()),
        }
    }
}

impl<D: BlockDevice> SharedDev<D> {
    /// `raidz:vdb:/dev/vdc:missing`. Never infer a missing leaf from a failed lookup.
    #[cfg(any(target_arch = "x86_64", test))]
    pub(super) fn open_raidz(
        source: &str,
        mut resolve: impl FnMut(&str) -> Option<D>,
    ) -> Result<Self, ZfsError> {
        let names = source
            .strip_prefix("raidz:")
            .ok_or(ZfsError::InvalidRaidz("expected raidz: source"))?;
        if !(2..=32).contains(&names.split(':').count()) {
            return Err(ZfsError::InvalidRaidz("invalid RAIDZ width"));
        }
        let mut disks = Vec::new();
        for name in names.split(':') {
            disks.push(match name {
                "missing" => None,
                "" => return Err(ZfsError::InvalidRaidz("empty RAIDZ member")),
                _ => Some(resolve(name).ok_or(ZfsError::InvalidRaidz("unknown RAIDZ member"))?),
            });
        }
        RaidzVdev::open(disks).map(|v| Self::Raidz(Arc::new(RaidzLock::new(v))))
    }

    /// Construct a shared mirror vdev from discovered leaf member devices
    /// (supports both full multi-disk mirrors and degraded single-disk boot).
    #[cfg(any(target_arch = "x86_64", test))]
    pub(super) fn open_mirror_discovered(disks: Vec<D>) -> Result<Self, ZfsError> {
        MirrorVdev::open_discovered(disks).map(|v| Self::Mirror(Arc::new(MirrorLock::new(v))))
    }

    /// Scans are synchronous. Neither backend has a live scan to cancel or pause.
    ///
    /// The caller holds the mount's TXG writer lock for the whole call and
    /// passes `can_repair` when the mount has a writer. RAIDZ repair then takes
    /// the vdev lock, the same order as a TXG commit: writer, then RAIDZ.
    pub(super) fn scan(
        &self,
        mode: ScanMode,
        can_repair: bool,
        scrub_leaf: impl FnOnce(bool) -> ScanReply,
    ) -> ScanReply
    where
        D: BlockDeviceMut,
    {
        match (self, mode) {
            (_, ScanMode::None | ScanMode::ScrubPause) => (ReplyStatus::InvalidArg, 0, 0, 0),
            (Self::Leaf(_), ScanMode::ScrubVerify) => scrub_leaf(false),
            (Self::Leaf(_), ScanMode::ScrubRepair) => scrub_leaf(true),
            (Self::Raidz(v), ScanMode::ScrubRepair) => {
                // Refuse before the writable vdev lock. A read-only mount must
                // not touch a leaf, and the TXG writer takes `rw` before RAIDZ.
                let txg = lock_raidz(v).leaf_probe().active_uberblock.uberblock.txg;
                if !can_repair {
                    return (ReplyStatus::ReadOnly, txg, 0, 0);
                }
                let mut v = lock_raidz_mut(v);
                match moss_zfs::scrub_raidz_pool(&mut v, true, &[]) {
                    Ok(rep) => {
                        let errors = rep.checksum_errors.saturating_add(rep.io_errors);
                        let status = if rep.is_clean() {
                            ReplyStatus::Ok
                        } else {
                            ReplyStatus::IoChecksum
                        };
                        (status, txg, errors, rep.bytes_examined)
                    }
                    Err(_) => (ReplyStatus::IoChecksum, txg, 1, 0),
                }
            }
            (Self::Raidz(v), ScanMode::ScrubVerify) => {
                let v = lock_raidz(v);
                let txg = v.leaf_probe().active_uberblock.uberblock.txg;
                match v.verify_all_leaves_parity() {
                    Ok(rep) => {
                        let errors = rep.checksum_errors.saturating_add(rep.parity_mismatches);
                        let status = if rep.is_clean() {
                            ReplyStatus::Ok
                        } else {
                            ReplyStatus::IoChecksum
                        };
                        (status, txg, errors, 0)
                    }
                    Err(_) => (ReplyStatus::IoChecksum, txg, 1, 0),
                }
            }
            (Self::Mirror(_), ScanMode::ScrubVerify) => scrub_leaf(false),
            (Self::Mirror(_), ScanMode::ScrubRepair) => scrub_leaf(true),
        }
    }

    pub(super) fn open_pool(&self) -> Result<ZfsPool<Self>, ZfsError> {
        match self {
            Self::Leaf(_) => ZfsPool::open(self.clone()),
            Self::Raidz(v) => {
                // Release the guard before the pool reads back through `self`.
                let probe = lock_raidz(v).leaf_probe().clone();
                ZfsPool::open_with_probe(self.clone(), probe)
            }
            Self::Mirror(v) => {
                // Release the guard before the pool reads back through `self`.
                let probe = lock_mirror(v).leaf_probe().clone();
                ZfsPool::open_with_probe(self.clone(), probe)
            }
        }
    }
}

impl<D: BlockDevice> BlockDevice for SharedDev<D> {
    fn size(&self) -> u64 {
        match self {
            Self::Leaf(d) => d.size(),
            Self::Raidz(v) => lock_raidz(v).size(),
            Self::Mirror(v) => lock_mirror(v).size(),
        }
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<(), ZfsError> {
        match self {
            Self::Leaf(d) => d.read_at(offset, out),
            Self::Raidz(v) => lock_raidz(v).read_at(offset, out),
            Self::Mirror(v) => lock_mirror(v).read_at(offset, out),
        }
    }

    fn read_dva_validated(
        &self,
        dva: &Dva,
        psize: usize,
        verify: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Option<Result<Vec<u8>, ZfsError>> {
        match self {
            Self::Leaf(d) => d.read_dva_validated(dva, psize, verify),
            Self::Raidz(v) => lock_raidz(v).read_dva_validated(dva, psize, verify),
            Self::Mirror(v) => lock_mirror(v).read_dva_validated(dva, psize, verify),
        }
    }
}

impl<D: ZfsBlockDeviceMut + BlockDeviceMut> BlockDeviceMut for SharedDev<D> {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), ZfsError> {
        match self {
            Self::Leaf(d) => d.write_at_inner(offset, data),
            Self::Raidz(v) => lock_raidz_mut(v).write_at(offset, data),
            Self::Mirror(v) => lock_mirror_mut(v).write_at(offset, data),
        }
    }

    fn flush(&mut self) -> Result<(), ZfsError> {
        match self {
            Self::Leaf(d) => d.flush_inner(),
            Self::Raidz(v) => lock_raidz_mut(v).flush(),
            Self::Mirror(v) => lock_mirror_mut(v).flush(),
        }
    }

    fn is_raidz(&self) -> bool {
        matches!(self, Self::Raidz(_))
    }

    fn write_uberblock(&mut self, slot_off: u64, data: &[u8]) -> Result<(), ZfsError> {
        match self {
            Self::Leaf(d) => d.write_uberblock_inner(slot_off, data),
            Self::Raidz(v) => lock_raidz_mut(v).write_uberblock(slot_off, data),
            Self::Mirror(v) => lock_mirror_mut(v).write_uberblock(slot_off, data),
        }
    }

    fn scrub_dva_bytes(
        &mut self,
        dva: &Dva,
        psize: usize,
        repair: bool,
        verify: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Option<Result<moss_zfs::DvaScrubOutcome, ZfsError>> {
        match self {
            Self::Leaf(_) => None,
            Self::Raidz(v) => lock_raidz_mut(v).scrub_dva_bytes(dva, psize, repair, verify),
            Self::Mirror(v) => lock_mirror_mut(v).scrub_dva_bytes(dva, psize, repair, verify),
        }
    }
}

#[cfg(moss_zfs_host)]
fn lock_raidz<D: BlockDevice>(
    v: &std::sync::Mutex<RaidzVdev<D>>,
) -> std::sync::MutexGuard<'_, RaidzVdev<D>> {
    v.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(moss_zfs_host)]
fn lock_raidz_mut<D: BlockDeviceMut>(
    v: &std::sync::Mutex<RaidzVdev<D>>,
) -> std::sync::MutexGuard<'_, RaidzVdev<D>> {
    v.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(not(moss_zfs_host))]
fn lock_raidz<D: BlockDevice>(
    v: &crate::sync::SpinLock<RaidzVdev<D>>,
) -> libkernel::sync::spinlock::SpinLockIrqGuard<'_, RaidzVdev<D>, crate::arch::ArchImpl> {
    v.lock_save_irq()
}

#[cfg(not(moss_zfs_host))]
fn lock_raidz_mut<D: BlockDeviceMut>(
    v: &crate::sync::SpinLock<RaidzVdev<D>>,
) -> libkernel::sync::spinlock::SpinLockIrqGuard<'_, RaidzVdev<D>, crate::arch::ArchImpl> {
    v.lock_save_irq()
}

#[cfg(moss_zfs_host)]
fn lock_mirror<D: BlockDevice>(
    v: &std::sync::Mutex<MirrorVdev<D>>,
) -> std::sync::MutexGuard<'_, MirrorVdev<D>> {
    v.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(moss_zfs_host)]
fn lock_mirror_mut<D: BlockDeviceMut>(
    v: &std::sync::Mutex<MirrorVdev<D>>,
) -> std::sync::MutexGuard<'_, MirrorVdev<D>> {
    v.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(not(moss_zfs_host))]
fn lock_mirror<D: BlockDevice>(
    v: &crate::sync::SpinLock<MirrorVdev<D>>,
) -> libkernel::sync::spinlock::SpinLockIrqGuard<'_, MirrorVdev<D>, crate::arch::ArchImpl> {
    v.lock_save_irq()
}

#[cfg(not(moss_zfs_host))]
fn lock_mirror_mut<D: BlockDeviceMut>(
    v: &crate::sync::SpinLock<MirrorVdev<D>>,
) -> libkernel::sync::spinlock::SpinLockIrqGuard<'_, MirrorVdev<D>, crate::arch::ArchImpl> {
    v.lock_save_irq()
}
