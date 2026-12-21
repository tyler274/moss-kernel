//! Live `/dev/zvol` character/block facade backed by the pure-safe
//! `#![forbid(unsafe_code)]` [`moss_zfs::zvol`] state machine.
//!
//! Tracks canonical OpenZFS paths (`/dev/zvol/<pool>/<vol>` and read-only
//! `/dev/zvol/<pool>/<vol>@<snap>`) inside a bounded minor registry (`0..256`),
//! creating collision-free `/dev/zvol/zvol<minor>` nodes under current
//! single-level `devfs().mknod_in_dir` semantics until multi-level devfs
//! directories/symlinks are wired by Track 18M.
//!
//! Supported Linux 64-bit block ioctls:
//! - `BLKGETSIZE64` (`0x8008_1272`) — returns `volsize` in bytes (`u64`)
//! - `BLKSSZGET` (`0x0000_1268`) — returns logical sector size (`512`, `u32`)
//! - `BLKBSZGET` (`0x8008_1270`) — returns `volblocksize` in bytes (`u64`)
//! - `BLKROGET` (`0x0000_125E`) — returns read-only flag (`0` or `1`, `u32`)
//! - `BLKROSET` (`0x0000_125D`) — toggles read-only (`CAP_SYS_ADMIN` / root;
//!   refuses snapshot minors with `-EROFS`)
//! - `BLKDISCARD` (`0x0000_1277`) — `[offset: u64, len: u64]` TRIM/discard
//!   (`CAP_SYS_ADMIN` / root; refuses read-only / snapshot minors with `-EROFS`)
//! - `BLKFLSBUF` (`0x0000_1261`) — flush/sync barrier (`Ok(0)`)
//!
//! All temporary staging buffers are scrubbed on drop. This module contains
//! zero `unsafe` blocks.
//!
//! Wiring note: Track 18M adds `pub mod zvol;` to `crates/moss-zfs/src/lib.rs`
//! and `src/drivers/chrdev/mod.rs`.

#![allow(dead_code)] // Removed once Track 18M wires /dev/zfs callers.

use alloc::{boxed::Box, collections::BTreeMap, format, string::String, sync::Arc, vec, vec::Vec};
use async_trait::async_trait;
use core::sync::atomic::{AtomicU64, Ordering, compiler_fence};
use libkernel::{
    driver::CharDevDescriptor,
    error::{FsError, KernelError, Result},
    fs::{OpenFlags, attr::FilePermissions},
    memory::address::UA,
    proc::caps::CapabilitiesFlags,
};
use log::info;
use moss_zfs::zvol::{
    SECTOR_SIZE, ZvolCreateSpec, ZvolDevice, ZvolError, ZvolMode, ZvolSnapshotView, ZvolStats,
};

use crate::{
    drivers::{CharDriver, DriverManager, OpenableDevice, fs::dev::devfs, init::PlatformBus},
    fs::{
        fops::FileOps,
        open_file::{FileCtx, OpenFile},
    },
    kernel_driver,
    memory::uaccess::{copy_from_user_slice, copy_to_user_slice, validate_user_buf},
    sched::current_work,
    sync::SpinLock,
};

/// Upper bound on a single `read`/`write` transfer (1 MiB).
const MAX_IO_BYTES: usize = 1024 * 1024;
/// Maximum number of concurrently registered ZVOL/snapshot minors.
const MAX_ZVOL_MINORS: usize = 256;
/// `devfs` subdirectory hosting collision-free `zvol<minor>` nodes.
const ZVOL_DEVFS_DIR: &str = "zvol";

/// Linux `BLKROSET = _IO(0x12, 93)`.
pub const BLKROSET: usize = 0x0000_125D;
/// Linux `BLKROGET = _IO(0x12, 94)`.
pub const BLKROGET: usize = 0x0000_125E;
/// Linux `BLKFLSBUF = _IO(0x12, 97)`.
pub const BLKFLSBUF: usize = 0x0000_1261;
/// Linux `BLKSSZGET = _IO(0x12, 104)`.
pub const BLKSSZGET: usize = 0x0000_1268;
/// Linux `BLKBSZGET = _IOR(0x12, 112, size_t)`.
pub const BLKBSZGET: usize = 0x8008_1270;
/// Linux `BLKGETSIZE64 = _IOR(0x12, 114, size_t)`.
pub const BLKGETSIZE64: usize = 0x8008_1272;
/// Linux `BLKDISCARD = _IO(0x12, 119)`.
pub const BLKDISCARD: usize = 0x0000_1277;

struct ZeroizeVec(Vec<u8>);

impl Drop for ZeroizeVec {
    fn drop(&mut self) {
        self.0.fill(0);
        core::hint::black_box(self.0.as_slice());
        compiler_fence(Ordering::SeqCst);
    }
}

fn zvol_err(err: ZvolError) -> KernelError {
    match err {
        ZvolError::ReadOnly => KernelError::Fs(FsError::ReadOnlyFilesystem),
        ZvolError::NoSpace { .. } => KernelError::NoSpace,
        ZvolError::SnapshotNotFound => KernelError::Fs(FsError::NotFound),
        ZvolError::SnapshotExists => KernelError::Fs(FsError::AlreadyExists),
        ZvolError::Busy => KernelError::InUse,
        ZvolError::ZeroVolsize
        | ZvolError::UnalignedVolsize { .. }
        | ZvolError::InvalidVolblocksize(_)
        | ZvolError::VolblocksizeTooLarge { .. }
        | ZvolError::InvalidName(_)
        | ZvolError::InvalidRange
        | ZvolError::OutOfBounds { .. }
        | ZvolError::InvalidCreateSpec(_)
        | ZvolError::InvalidMetadata(_) => KernelError::InvalidValue,
        ZvolError::LargeBlocksDisabled(_) => KernelError::OpNotSupported,
    }
}

const fn is_read_only_ioctl(request: usize) -> bool {
    matches!(
        request,
        BLKGETSIZE64 | BLKSSZGET | BLKBSZGET | BLKROGET | BLKFLSBUF
    )
}

fn check_zvol_privilege(request: usize) -> Result<()> {
    if is_read_only_ioctl(request) {
        return Ok(());
    }
    let caller = current_work();
    let creds = caller.creds.lock_save_irq();
    let euid: u32 = creds.euid().into();
    if euid == 0 || creds.caps().is_capable(CapabilitiesFlags::CAP_SYS_ADMIN) {
        Ok(())
    } else {
        Err(KernelError::NotPermitted)
    }
}

enum ZvolBacking {
    Live(SpinLock<ZvolDevice>),
    Snapshot(SpinLock<ZvolSnapshotView>),
}

impl ZvolBacking {
    fn volsize(&self) -> u64 {
        match self {
            Self::Live(dev) => dev.lock_save_irq().volsize(),
            Self::Snapshot(view) => view.lock_save_irq().volsize(),
        }
    }

    fn volblocksize(&self) -> u64 {
        match self {
            Self::Live(dev) => dev.lock_save_irq().volblocksize(),
            Self::Snapshot(view) => view.lock_save_irq().volblocksize(),
        }
    }

    fn is_readonly(&self) -> bool {
        match self {
            Self::Live(dev) => dev.lock_save_irq().is_readonly(),
            Self::Snapshot(_) => true,
        }
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<usize> {
        match self {
            Self::Live(dev) => dev.lock_save_irq().read_at(offset, out).map_err(zvol_err),
            Self::Snapshot(view) => view.lock_save_irq().read_at(offset, out).map_err(zvol_err),
        }
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize> {
        match self {
            Self::Live(dev) => dev.lock_save_irq().write_at(offset, data).map_err(zvol_err),
            Self::Snapshot(_) => Err(KernelError::Fs(FsError::ReadOnlyFilesystem)),
        }
    }

    fn trim_discard(&self, offset: u64, len: u64) -> Result<u64> {
        match self {
            Self::Live(dev) => dev
                .lock_save_irq()
                .trim_discard(offset, len)
                .map_err(zvol_err),
            Self::Snapshot(_) => Err(KernelError::Fs(FsError::ReadOnlyFilesystem)),
        }
    }

    fn set_readonly(&self, ro: bool) -> Result<()> {
        match self {
            Self::Live(dev) => {
                dev.lock_save_irq().set_readonly(ro);
                Ok(())
            }
            Self::Snapshot(_) => Err(KernelError::Fs(FsError::ReadOnlyFilesystem)),
        }
    }

    fn canonical_path(&self) -> String {
        match self {
            Self::Live(dev) => String::from(dev.lock_save_irq().dev_path()),
            Self::Snapshot(view) => String::from(view.lock_save_irq().dev_path()),
        }
    }

    fn dev_node_exposed(&self) -> bool {
        match self {
            Self::Live(dev) => dev.lock_save_irq().volmode().exposes_dev_node(),
            Self::Snapshot(_) => true,
        }
    }
}

struct ZvolEntry {
    dev_node_name: Option<String>,
    backing: Arc<ZvolBacking>,
}

struct ZvolRegistry {
    by_minor: BTreeMap<u64, ZvolEntry>,
    by_path: BTreeMap<String, u64>,
}

impl ZvolRegistry {
    const fn new() -> Self {
        Self {
            by_minor: BTreeMap::new(),
            by_path: BTreeMap::new(),
        }
    }
}

static ZVOL_MAJOR: AtomicU64 = AtomicU64::new(0);
static NEXT_ZVOL_MINOR: AtomicU64 = AtomicU64::new(1);
static ZVOL_REGISTRY: SpinLock<ZvolRegistry> = SpinLock::new(ZvolRegistry::new());

struct ZvolFileOps {
    backing: Arc<ZvolBacking>,
}

#[async_trait]
impl FileOps for ZvolFileOps {
    async fn readat(&mut self, buf: UA, count: usize, offset: u64) -> Result<usize> {
        if count == 0 {
            return Ok(0);
        }
        if !offset.is_multiple_of(SECTOR_SIZE) {
            return Err(KernelError::InvalidValue);
        }
        let volsize = self.backing.volsize();
        if offset >= volsize {
            return Ok(0);
        }
        let remaining = volsize - offset;
        let max_len = (remaining.min(MAX_IO_BYTES as u64) as usize).min(count);
        let read_len = max_len - (max_len % (SECTOR_SIZE as usize));
        if read_len == 0 {
            return Err(KernelError::InvalidValue);
        }
        validate_user_buf(buf, read_len)?;
        let mut staging = ZeroizeVec(vec![0u8; read_len]);
        let n = self.backing.read_at(offset, &mut staging.0)?;
        copy_to_user_slice(&staging.0[..n], buf).await?;
        Ok(n)
    }

    async fn writeat(&mut self, buf: UA, count: usize, offset: u64) -> Result<usize> {
        if count == 0 {
            return Ok(0);
        }
        if self.backing.is_readonly() {
            return Err(KernelError::Fs(FsError::ReadOnlyFilesystem));
        }
        if count > MAX_IO_BYTES
            || !offset.is_multiple_of(SECTOR_SIZE)
            || !count.is_multiple_of(SECTOR_SIZE as usize)
        {
            return Err(KernelError::InvalidValue);
        }
        validate_user_buf(buf, count)?;
        let mut staging = ZeroizeVec(vec![0u8; count]);
        copy_from_user_slice(buf, &mut staging.0).await?;
        self.backing.write_at(offset, &staging.0)
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        check_zvol_privilege(request)?;
        match request {
            BLKGETSIZE64 => {
                let bytes = self.backing.volsize().to_le_bytes();
                let ptr = UA::from_value(argp);
                validate_user_buf(ptr, bytes.len())?;
                copy_to_user_slice(&bytes, ptr).await?;
                Ok(0)
            }
            BLKBSZGET => {
                let bytes = self.backing.volblocksize().to_le_bytes();
                let ptr = UA::from_value(argp);
                validate_user_buf(ptr, bytes.len())?;
                copy_to_user_slice(&bytes, ptr).await?;
                Ok(0)
            }
            BLKSSZGET => {
                let bytes = (SECTOR_SIZE as u32).to_le_bytes();
                let ptr = UA::from_value(argp);
                validate_user_buf(ptr, bytes.len())?;
                copy_to_user_slice(&bytes, ptr).await?;
                Ok(0)
            }
            BLKROGET => {
                let ro = u32::from(self.backing.is_readonly()).to_le_bytes();
                let ptr = UA::from_value(argp);
                validate_user_buf(ptr, ro.len())?;
                copy_to_user_slice(&ro, ptr).await?;
                Ok(0)
            }
            BLKROSET => {
                let ptr = UA::from_value(argp);
                validate_user_buf(ptr, 4)?;
                let mut raw = [0u8; 4];
                copy_from_user_slice(ptr, &mut raw).await?;
                let ro = u32::from_le_bytes(raw) != 0;
                self.backing.set_readonly(ro)?;
                Ok(0)
            }
            BLKDISCARD => {
                let ptr = UA::from_value(argp);
                validate_user_buf(ptr, 16)?;
                let mut raw = [0u8; 16];
                copy_from_user_slice(ptr, &mut raw).await?;
                let offset = u64::from_le_bytes(raw[0..8].try_into().expect("8 bytes"));
                let len = u64::from_le_bytes(raw[8..16].try_into().expect("8 bytes"));
                if !offset.is_multiple_of(SECTOR_SIZE) || !len.is_multiple_of(SECTOR_SIZE) {
                    return Err(KernelError::InvalidValue);
                }
                self.backing.trim_discard(offset, len)?;
                Ok(0)
            }
            BLKFLSBUF => Ok(0),
            _ => Err(KernelError::NotATty),
        }
    }
}

struct ZvolOpenable {
    backing: Arc<ZvolBacking>,
}

impl OpenableDevice for ZvolOpenable {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        if self.backing.is_readonly()
            && (flags.contains(OpenFlags::O_WRONLY) || flags.contains(OpenFlags::O_RDWR))
        {
            return Err(KernelError::Fs(FsError::ReadOnlyFilesystem));
        }
        Ok(Arc::new(OpenFile::new(
            Box::new(ZvolFileOps {
                backing: Arc::clone(&self.backing),
            }),
            flags,
        )))
    }
}

struct ZvolCharDriver;

impl CharDriver for ZvolCharDriver {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        let backing = ZVOL_REGISTRY
            .lock_save_irq()
            .by_minor
            .get(&minor)
            .map(|entry| Arc::clone(&entry.backing))?;
        Some(Arc::new(ZvolOpenable { backing }))
    }
}

fn insert_backing(backing: Arc<ZvolBacking>) -> Result<u64> {
    let major = ZVOL_MAJOR.load(Ordering::Acquire);
    if major == 0 {
        return Err(KernelError::Fs(FsError::NoDevice));
    }
    let path = backing.canonical_path();
    let expose = backing.dev_node_exposed();
    let minor = {
        let mut reg = ZVOL_REGISTRY.lock_save_irq();
        if reg.by_minor.len() >= MAX_ZVOL_MINORS {
            return Err(KernelError::NoSpace);
        }
        if reg.by_path.contains_key(&path) {
            return Err(KernelError::Fs(FsError::AlreadyExists));
        }
        let minor = NEXT_ZVOL_MINOR.fetch_add(1, Ordering::Relaxed);
        let node_name = expose.then(|| format!("zvol{minor}"));
        reg.by_path.insert(path.clone(), minor);
        reg.by_minor.insert(
            minor,
            ZvolEntry {
                dev_node_name: node_name,
                backing,
            },
        );
        minor
    };
    if expose {
        let node_name = format!("zvol{minor}");
        if let Err(err) = devfs().mknod_in_dir(
            ZVOL_DEVFS_DIR,
            &node_name,
            CharDevDescriptor { major, minor },
            FilePermissions::from_bits_retain(0o660),
        ) {
            let mut reg = ZVOL_REGISTRY.lock_save_irq();
            reg.by_minor.remove(&minor);
            reg.by_path.remove(&path);
            return Err(err);
        }
    }
    Ok(minor)
}

/// Registers a new live ZVOL volume in `/dev/zvol` and returns its allocated minor number.
pub fn register_zvol(
    spec: ZvolCreateSpec,
    pool_free_bytes: u64,
    large_blocks_enabled: bool,
) -> Result<u64> {
    let dev = ZvolDevice::new(spec, pool_free_bytes, large_blocks_enabled).map_err(zvol_err)?;
    insert_backing(Arc::new(ZvolBacking::Live(SpinLock::new(dev))))
}

/// Creates a snapshot on parent volume `parent_minor` and registers its read-only minor.
pub fn register_zvol_snapshot(parent_minor: u64, snap_name: &str) -> Result<u64> {
    let (parent_backing, view) = {
        let reg = ZVOL_REGISTRY.lock_save_irq();
        let entry = reg
            .by_minor
            .get(&parent_minor)
            .ok_or(KernelError::Fs(FsError::NotFound))?;
        let parent_backing = Arc::clone(&entry.backing);
        let ZvolBacking::Live(ref dev_lock) = *entry.backing else {
            return Err(KernelError::InvalidValue);
        };
        let mut dev = dev_lock.lock_save_irq();
        dev.create_snapshot(snap_name).map_err(zvol_err)?;
        let view = match dev.open_snapshot_view(snap_name) {
            Ok(v) => v,
            Err(err) => {
                let _ = dev.destroy_snapshot(snap_name);
                return Err(zvol_err(err));
            }
        };
        (parent_backing, view)
    };
    match insert_backing(Arc::new(ZvolBacking::Snapshot(SpinLock::new(view)))) {
        Ok(minor) => Ok(minor),
        Err(err) => {
            if let ZvolBacking::Live(ref dev_lock) = *parent_backing {
                let _ = dev_lock.lock_save_irq().destroy_snapshot(snap_name);
            }
            Err(err)
        }
    }
}

/// Looks up the allocated minor number for a canonical `/dev/zvol/<pool>/<vol>[@<snap>]` path.
pub fn lookup_zvol_minor(path: &str) -> Option<u64> {
    ZVOL_REGISTRY.lock_save_irq().by_path.get(path).copied()
}

/// Returns runtime statistics for a live ZVOL minor.
pub fn query_zvol_stats(minor: u64) -> Result<ZvolStats> {
    let backing = ZVOL_REGISTRY
        .lock_save_irq()
        .by_minor
        .get(&minor)
        .map(|entry| Arc::clone(&entry.backing))
        .ok_or(KernelError::Fs(FsError::NotFound))?;
    match &*backing {
        ZvolBacking::Live(dev) => Ok(dev.lock_save_irq().stats()),
        ZvolBacking::Snapshot(_) => Err(KernelError::InvalidValue),
    }
}

/// Updates `volmode` on a live ZVOL minor (`ZvolMode::None` suppresses new dev nodes).
pub fn set_zvol_mode(minor: u64, mode: ZvolMode) -> Result<()> {
    let backing = ZVOL_REGISTRY
        .lock_save_irq()
        .by_minor
        .get(&minor)
        .map(|entry| Arc::clone(&entry.backing))
        .ok_or(KernelError::Fs(FsError::NotFound))?;
    match &*backing {
        ZvolBacking::Live(dev) => {
            dev.lock_save_irq().set_volmode(mode);
            Ok(())
        }
        ZvolBacking::Snapshot(_) => Err(KernelError::Fs(FsError::ReadOnlyFilesystem)),
    }
}

/// Unregisters a ZVOL or snapshot minor from the registry.
pub fn unregister_zvol(minor: u64) -> Result<()> {
    let removed = {
        let mut reg = ZVOL_REGISTRY.lock_save_irq();
        let entry = reg
            .by_minor
            .remove(&minor)
            .ok_or(KernelError::Fs(FsError::NotFound))?;
        let path = entry.backing.canonical_path();
        reg.by_path.remove(&path);
        entry.dev_node_name
    };
    if let Some(node_name) = removed {
        let _ = devfs().unlink_in_dir(ZVOL_DEVFS_DIR, &node_name);
    }
    Ok(())
}

/// Initializes the dynamic `/dev/zvol` character-driver major.
pub fn zvol_chardev_init(_bus: &mut PlatformBus, dm: &mut DriverManager) -> Result<()> {
    let major = dm._allocate_major();
    dm.register_char_driver(major, Arc::new(ZvolCharDriver))?;
    ZVOL_MAJOR.store(major, Ordering::Release);
    info!("zvol: /dev/zvol facade initialized (major={major})");
    Ok(())
}

kernel_driver!(zvol_chardev_init);

#[cfg(test)]
mod tests {
    use super::{
        BLKBSZGET, BLKDISCARD, BLKFLSBUF, BLKGETSIZE64, BLKROGET, BLKROSET, BLKSSZGET,
        is_read_only_ioctl, zvol_err,
    };
    use libkernel::error::{
        FsError, KernelError,
        syscall_error::{
            EBUSY, EEXIST, EINVAL, ENOENT, ENOSPC, EOPNOTSUPP, EROFS, kern_err_to_syscall,
        },
    };
    use moss_macros::ktest;
    use moss_zfs::zvol::ZvolError;

    #[ktest]
    fn zvol_error_maps_to_expected_errnos() {
        let cases = [
            (
                ZvolError::ReadOnly,
                KernelError::Fs(FsError::ReadOnlyFilesystem),
                EROFS,
            ),
            (
                ZvolError::NoSpace {
                    required: 1,
                    available: 0,
                },
                KernelError::NoSpace,
                ENOSPC,
            ),
            (
                ZvolError::SnapshotNotFound,
                KernelError::Fs(FsError::NotFound),
                ENOENT,
            ),
            (
                ZvolError::SnapshotExists,
                KernelError::Fs(FsError::AlreadyExists),
                EEXIST,
            ),
            (ZvolError::Busy, KernelError::InUse, EBUSY),
            (ZvolError::ZeroVolsize, KernelError::InvalidValue, EINVAL),
            (
                ZvolError::LargeBlocksDisabled(262_144),
                KernelError::OpNotSupported,
                EOPNOTSUPP,
            ),
        ];
        for (err, kerr, errno) in cases {
            let actual = zvol_err(err);
            assert_eq!(actual, kerr);
            assert_eq!(kern_err_to_syscall(actual), errno);
        }
    }

    #[ktest]
    fn zvol_ioctl_privilege_classification() {
        for ro in [BLKGETSIZE64, BLKSSZGET, BLKBSZGET, BLKROGET, BLKFLSBUF] {
            assert!(is_read_only_ioctl(ro));
        }
        for rw in [BLKROSET, BLKDISCARD] {
            assert!(!is_read_only_ioctl(rw));
        }
    }
}
