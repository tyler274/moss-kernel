//! Shared leaf or read-only multi-disk vdev for the VFS and `/dev/zfs`.

extern crate alloc;

use alloc::{sync::Arc, vec::Vec};
use moss_zfs::{BlockDevice, Dva, RaidzVdev, ZfsError, ZfsPool};
use moss_zfs_ioctl::{ReplyStatus, ScanMode};

type ScanReply = (ReplyStatus, u64, u64, u64);

pub(super) enum SharedDev<D: BlockDevice> {
    Leaf(Arc<D>),
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    Raidz(Arc<RaidzVdev<D>>),
}

impl<D: BlockDevice> Clone for SharedDev<D> {
    fn clone(&self) -> Self {
        match self {
            Self::Leaf(d) => Self::Leaf(d.clone()),
            Self::Raidz(d) => Self::Raidz(d.clone()),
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
        RaidzVdev::open(disks).map(|v| Self::Raidz(Arc::new(v)))
    }

    /// Scans are synchronous. Neither backend has a live scan to cancel or pause.
    pub(super) fn scan(
        &self,
        mode: ScanMode,
        scrub_leaf: impl FnOnce(bool) -> ScanReply,
    ) -> ScanReply {
        match (self, mode) {
            (_, ScanMode::None | ScanMode::ScrubPause) => (ReplyStatus::InvalidArg, 0, 0, 0),
            (Self::Leaf(_), ScanMode::ScrubVerify) => scrub_leaf(false),
            (Self::Leaf(_), ScanMode::ScrubRepair) => scrub_leaf(true),
            (Self::Raidz(v), ScanMode::ScrubRepair) => (
                ReplyStatus::ReadOnly,
                v.leaf_probe().active_uberblock.uberblock.txg,
                0,
                0,
            ),
            (Self::Raidz(v), ScanMode::ScrubVerify) => {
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
        }
    }

    pub(super) fn open_pool(&self) -> Result<ZfsPool<Self>, ZfsError> {
        match self {
            Self::Leaf(_) => ZfsPool::open(self.clone()),
            Self::Raidz(v) => ZfsPool::open_with_probe(self.clone(), v.leaf_probe().clone()),
        }
    }
}

impl<D: BlockDevice> BlockDevice for SharedDev<D> {
    fn size(&self) -> u64 {
        match self {
            Self::Leaf(d) => d.size(),
            Self::Raidz(v) => v.size(),
        }
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<(), ZfsError> {
        match self {
            Self::Leaf(d) => d.read_at(offset, out),
            Self::Raidz(v) => v.read_at(offset, out),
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
            Self::Raidz(v) => v.read_dva_validated(dva, psize, verify),
        }
    }
}
