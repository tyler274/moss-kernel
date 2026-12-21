//! OpenZFS (`Moss-ZFS`) VFS filesystem driver (`ZFS-M3b` / `ZFS-M3c`).
//!
//! Bridges `moss-zfs`'s `#![no_std]` + `#![forbid(unsafe_code)]` pool/DMU/ZPL
//! stack to Moss's `libkernel::fs::{Filesystem, Inode, BlockDevice}` VFS
//! traits, enabling live read-write kernel mounting of OpenZFS pools
//! (`--rootfs=zfs`, `mount -t zfs`, `--automount=/zfs,zfs`, and secondary ZFS
//! disk auto-mount) with Copy-on-Write TXG commits.

mod vdev;

use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    string::String,
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use async_trait::async_trait;
use core::{
    any::Any,
    future::Future,
    sync::atomic::{AtomicU64, Ordering},
    task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
    time::Duration,
};
use libkernel::{
    driver::CharDevDescriptor,
    error::{FsError, KernelError, Result},
    fs::{
        BlockDevice as VfsBlockDevice, DirStream, Dirent, FileType, Filesystem, Inode, InodeId,
        SimpleDirStream,
        attr::{FileAttr, FilePermissions},
        blk::buffer::BlockBuffer,
        pathbuf::PathBuf,
        stats::FilesystemStats,
    },
    proc::ids::{Gid, Uid},
};
use log::{info, warn};
use moss_zfs::{
    BlockDevice as ZfsBlockDevice, BlockDeviceMut as ZfsBlockDeviceMut, DatasetKey, OpenedDataset,
    ScalarAccel, ZfsDatasetWriter, ZfsError, ZplFilesystem, ZplNodeType, ZplStat,
};

use crate::{drivers::Driver, fs::FilesystemDriver, sync::SpinLock};

/// Linux `ZFS_SUPER_MAGIC` (`statfs(2)`).
pub const ZFS_SUPER_MAGIC: u64 = 0x2FC1_2FC1;

const CACHE_BLOCK_SIZE: usize = 4096;
const CACHE_MAX_BLOCKS: usize = 256;
const TRUNCATE_ZERO_CHUNK: usize = 64 * 1024;
/// Maximum file bytes preserved on a shrinking `truncate`, bounded by `ZfsDatasetWriter::create_file`.
const MAX_ZFS_TRUNCATE_KEEP_BYTES: usize = 384 * 1024;

static MOUNTED_ZFS: SpinLock<Vec<Weak<ZfsMountState>>> = SpinLock::new(Vec::new());

/// Wrapping-key material delivered through `ZFS_IOC_LOAD_KEY`, keyed by encryption root.
static LOADED_KEYS: SpinLock<BTreeMap<String, LoadedKey>> = SpinLock::new(BTreeMap::new());

/// User key material for one encryption root. Zeroized on drop.
#[derive(Clone)]
struct LoadedKey {
    format: moss_zfs_ioctl::KeyFormat,
    bytes: Vec<u8>,
    /// The key has unwrapped the on-disk DSL crypto key at least once, so a
    /// later MAC failure points at the data rather than the key.
    authenticated: bool,
}

impl LoadedKey {
    fn dataset_key(&self) -> DatasetKey<'_> {
        match self.format {
            moss_zfs_ioctl::KeyFormat::Raw32 => DatasetKey::Raw(&self.bytes),
            moss_zfs_ioctl::KeyFormat::Passphrase => DatasetKey::Passphrase(&self.bytes),
        }
    }

    /// Constant-time check that `other` holds the same key, so a key reloaded
    /// while a mount ran is not marked authenticated by the old key's result.
    fn same_material(&self, other: &Self) -> bool {
        self.format == other.format
            && self.bytes.len() == other.bytes.len()
            && self
                .bytes
                .iter()
                .zip(&other.bytes)
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0
    }
}

impl Drop for LoadedKey {
    fn drop(&mut self) {
        self.bytes.fill(0);
        core::hint::black_box(self.bytes.as_slice());
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

/// Returns the key root and a copy of the key loaded for `dataset` or its nearest
/// loaded ancestor. The copy is taken so PBKDF2 and unwrapping never run under the spinlock.
fn loaded_key_for(dataset: &str) -> Option<(&str, LoadedKey)> {
    let keys = LOADED_KEYS.lock_save_irq();
    let mut name = dataset;
    loop {
        if let Some(key) = keys.get(name) {
            return Some((name, key.clone()));
        }
        name = &name[..name.rfind('/')?];
    }
}

/// Records that `tried` unwrapped the DSL crypto key of encryption root `root`,
/// unless the key was reloaded in the meantime.
fn mark_key_authenticated(root: &str, tried: &LoadedKey) {
    if let Some(stored) = LOADED_KEYS.lock_save_irq().get_mut(root)
        && stored.same_material(tried)
    {
        stored.authenticated = true;
    }
}

/// Drops the never-authenticated key `tried` for `root`, leaving a key reloaded meanwhile.
fn evict_unauthenticated_key(root: &str, tried: &LoadedKey) {
    let mut keys = LOADED_KEYS.lock_save_irq();
    if keys
        .get(root)
        .is_some_and(|stored| !stored.authenticated && stored.same_material(tried))
    {
        keys.remove(root);
    }
}

/// `dataset` is `pool` or a descendant filesystem of it, never a snapshot.
fn is_filesystem_in_pool(dataset: &str, pool: &str) -> bool {
    let mut components = dataset.split('/');
    components.next() == Some(pool) && !components.any(str::is_empty) && !dataset.contains('@')
}

fn handle_load_key(
    mounts: &[Arc<ZfsMountState>],
    req: &moss_zfs_ioctl::KeyLoadReq,
) -> moss_zfs_ioctl::ReplyStatus {
    use moss_zfs_ioctl::ReplyStatus;

    let mut key = LoadedKey {
        format: req.format,
        bytes: req.key_bytes().to_vec(),
        authenticated: false,
    };
    let name = req.dataset_name.as_str();
    if LOADED_KEYS.lock_save_irq().contains_key(name) {
        return ReplyStatus::InvalidArg;
    }
    // Authenticate against the pool when it is already imported: the key must
    // unwrap the on-disk DSL crypto key (AES-GCM MAC). Otherwise the mount that
    // first uses the key authenticates it and fails closed.
    if let Some(m) = find_mount_for_name(mounts, name) {
        let pool = match m.dev.open_pool() {
            Ok(pool) => pool,
            Err(_) => return ReplyStatus::IoChecksum,
        };
        if !is_filesystem_in_pool(name, pool.name()) {
            return ReplyStatus::NotFound;
        }
        // First check the key alone against the DSL crypto key, so a MAC failure
        // here means a wrong key rather than a corrupt object set.
        let wkey = match pool.wrapping_key_for(name, key.dataset_key()) {
            Ok(Some(wkey)) => wkey,
            // The dataset has no DSL crypto key: not an encryption target.
            Ok(None) => return ReplyStatus::InvalidArg,
            Err(ZfsError::DatasetNotFound) => return ReplyStatus::NotFound,
            Err(ZfsError::MacVerificationFailed) => return ReplyStatus::InvalidArg,
            Err(_) => return ReplyStatus::IoChecksum,
        };
        // The key unwrapped, so any failure here is the object set or other metadata.
        match pool.open_encrypted_head(name, DatasetKey::Wrapping(&wkey)) {
            Ok(_) => key.authenticated = true,
            Err(_) => return ReplyStatus::IoChecksum,
        }
    }
    let mut keys = LOADED_KEYS.lock_save_irq();
    if keys.contains_key(name) {
        return ReplyStatus::InvalidArg;
    }
    keys.insert(String::from(name), key);
    ReplyStatus::Ok
}

fn handle_unload_key(mounts: &[Arc<ZfsMountState>], name: &str) -> moss_zfs_ioctl::ReplyStatus {
    use moss_zfs_ioctl::ReplyStatus;

    // Like OpenZFS `EBUSY`: a mounted dataset under this root still uses the key.
    let busy = mounts.iter().any(|m| {
        let rw = m.rw.lock_save_irq();
        rw.dataset.crypt_key.is_some()
            && (rw.dataset.name == name
                || rw
                    .dataset
                    .name
                    .strip_prefix(name)
                    .is_some_and(|rest| rest.starts_with('/')))
    });
    if busy {
        return ReplyStatus::Busy;
    }
    match LOADED_KEYS.lock_save_irq().remove(name) {
        Some(_) => ReplyStatus::Ok,
        None => ReplyStatus::NotFound,
    }
}

/// Flushes any dirty Copy-on-Write TXGs across all live mounted ZFS instances.
///
/// Called on clean init exit and poweroff/restart paths so staged file/directory
/// mutations hit disk atomically even if userspace omits `umount`/`sync`.
pub fn sync_all_mounted_zfs() {
    let states: Vec<Arc<ZfsMountState>> = {
        let mut mounts = MOUNTED_ZFS.lock_save_irq();
        mounts.retain(|w| w.strong_count() > 0);
        mounts.iter().filter_map(Weak::upgrade).collect()
    };
    for state in states {
        if let Err(err) = state.flush_if_dirty() {
            warn!("zfs: failed to flush dirty TXG on shutdown: {err}");
        }
    }
}

fn active_zfs_mounts() -> Vec<Arc<ZfsMountState>> {
    let mut mounts = MOUNTED_ZFS.lock_save_irq();
    mounts.retain(|w| w.strong_count() > 0);
    mounts.iter().filter_map(Weak::upgrade).collect()
}

fn exact_pool_name_matches(mount_pool: &str, pool_name: &str) -> bool {
    !pool_name.is_empty() && !pool_name.contains(['/', '@']) && mount_pool == pool_name
}

fn find_mount_for_pool<'a>(
    mounts: &'a [Arc<ZfsMountState>],
    pool_name: &str,
) -> Option<&'a Arc<ZfsMountState>> {
    mounts
        .iter()
        .find(|m| exact_pool_name_matches(&m.pool_name, pool_name))
}

fn find_mount_for_name<'a>(
    mounts: &'a [Arc<ZfsMountState>],
    target: &str,
) -> Option<&'a Arc<ZfsMountState>> {
    let pool_prefix = target.split(['/', '@']).next().unwrap_or(target);
    mounts.iter().find(|m| m.pool_name == pool_prefix)
}

fn resolve_pool_get_prop(
    prop_name: &str,
    pool: &moss_zfs::ZfsPool<SharedZfsDev>,
    dev_size: u64,
    is_read_only: bool,
) -> (moss_zfs_ioctl::ReplyStatus, u64, u64, u64) {
    use moss_zfs_ioctl::ReplyStatus;
    let txg = pool.txg();
    match prop_name {
        "" | "all" | "size" => (ReplyStatus::Ok, txg, 0, dev_size),
        "guid" => (ReplyStatus::Ok, txg, 0, pool.pool_guid()),
        "txg" => (ReplyStatus::Ok, txg, 0, txg),
        "version" => (
            ReplyStatus::Ok,
            txg,
            0,
            pool.probe().best_label().config.version,
        ),
        "ashift" => (ReplyStatus::Ok, txg, 0, pool.ashift()),
        "bootfs" => (
            ReplyStatus::Ok,
            txg,
            0,
            u64::from(pool.bootfs().ok().flatten().is_some()),
        ),
        "readonly" => (ReplyStatus::Ok, txg, 0, u64::from(is_read_only)),
        "autoreplace" | "autoexpand" | "listsnapshots" | "autotrim" => {
            let v = match pool
                .pool_props()
                .ok()
                .and_then(|m| m.get(prop_name).cloned())
                .as_deref()
            {
                Some("on") => 1,
                _ => 0,
            };
            (ReplyStatus::Ok, txg, 0, v)
        }
        "failmode" => {
            let v = match pool
                .pool_props()
                .ok()
                .and_then(|m| m.get("failmode").cloned())
                .as_deref()
            {
                Some("continue") => 1,
                Some("panic") => 2,
                _ => 0,
            };
            (ReplyStatus::Ok, txg, 0, v)
        }
        "comment" => {
            let len = pool
                .pool_props()
                .ok()
                .and_then(|m| m.get("comment").map(|s| s.len() as u64))
                .unwrap_or(0);
            (ReplyStatus::Ok, txg, 0, len)
        }
        p if moss_zfs::is_supported_pool_prop(p) => {
            let len = pool
                .pool_props()
                .ok()
                .and_then(|m| m.get(p).map(|s| s.len() as u64))
                .unwrap_or(0);
            (ReplyStatus::Ok, txg, 0, len)
        }
        _ => (ReplyStatus::NotSupported, txg, 0, 0),
    }
}

const fn classify_pool_destroy_status(
    is_read_only_mount: bool,
    force: bool,
) -> moss_zfs_ioctl::ReplyStatus {
    use moss_zfs_ioctl::ReplyStatus;
    if is_read_only_mount {
        ReplyStatus::ReadOnly
    } else if !force {
        ReplyStatus::Busy
    } else {
        ReplyStatus::NotSupported
    }
}

enum DatasetPropMutation<'a> {
    Set(&'a str),
    Inherit { received: bool },
}

fn handle_dataset_prop_mutation(
    mounts: &[Arc<ZfsMountState>],
    dataset_name: &str,
    prop_name: &str,
    mutation: DatasetPropMutation<'_>,
) -> (moss_zfs_ioctl::ReplyStatus, u64, u64, u64) {
    use moss_zfs_ioctl::ReplyStatus;
    let Some(m) = find_mount_for_name(mounts, dataset_name) else {
        return (ReplyStatus::NotFound, 0, 0, 0);
    };
    let mut rw = m.rw.lock_save_irq();
    let is_ro = rw.writer.is_none();
    if is_ro {
        return (ReplyStatus::ReadOnly, 0, 0, 0);
    }
    if moss_zfs_ioctl::is_readonly_dataset_prop(prop_name) {
        return (ReplyStatus::InvalidArg, 0, 0, 0);
    }
    if !moss_zfs::is_supported_dataset_prop(prop_name) {
        return (ReplyStatus::NotSupported, 0, 0, 0);
    }
    if let DatasetPropMutation::Set(val) = mutation
        && moss_zfs::encode_dataset_prop(prop_name, val).is_err()
    {
        return (ReplyStatus::InvalidArg, 0, 0, 0);
    }
    if m.flush_locked(&mut rw).is_err() {
        return (ReplyStatus::IoChecksum, 0, 1, 0);
    }
    let pool = match m.dev.open_pool() {
        Ok(p) => p,
        Err(_) => return (ReplyStatus::IoChecksum, 0, 1, 0),
    };
    let ds_exists = match pool.list_datasets() {
        Ok(ds_list) => ds_list.iter().any(|d| d.name == dataset_name),
        Err(_) => return (ReplyStatus::IoChecksum, 0, 1, 0),
    };
    if !ds_exists {
        return (ReplyStatus::NotFound, 0, 0, 0);
    }
    let pool_txg = pool.txg();
    let is_mounted_ds = rw
        .writer
        .as_ref()
        .is_some_and(|w| w.dataset_name() == dataset_name);
    let result = if is_mounted_ds {
        let Some(writer) = rw.writer.as_mut() else {
            return (ReplyStatus::ReadOnly, 0, 0, 0);
        };
        match mutation {
            DatasetPropMutation::Set(val) => writer.set_property(prop_name, val).map(Some),
            DatasetPropMutation::Inherit { received } => {
                writer.inherit_property(prop_name, received)
            }
        }
    } else {
        let loaded = loaded_key_for(dataset_name).map(|(_, k)| k);
        let key = loaded
            .as_ref()
            .map_or(DatasetKey::None, LoadedKey::dataset_key);
        let mut tmp_writer = match ZfsDatasetWriter::open_with_key(m.dev.clone(), dataset_name, key)
        {
            Ok(w) => w,
            Err(ZfsError::MissingEncryptionKey | ZfsError::MacVerificationFailed) => {
                return (ReplyStatus::InvalidArg, 0, 0, 0);
            }
            Err(_) => return (ReplyStatus::IoChecksum, 0, 1, 0),
        };
        let res = match mutation {
            DatasetPropMutation::Set(val) => tmp_writer.set_property(prop_name, val).map(Some),
            DatasetPropMutation::Inherit { received } => {
                tmp_writer.inherit_property(prop_name, received)
            }
        };
        // Re-open the mounted dataset's writer so its cached `next_txg` stays fresh.
        if let Some(old) = rw.writer.take() {
            let mounted_name = String::from(old.dataset_name());
            drop(old);
            let m_loaded = loaded_key_for(&mounted_name).map(|(_, k)| k);
            let m_key = m_loaded
                .as_ref()
                .map_or(DatasetKey::None, LoadedKey::dataset_key);
            rw.writer = ZfsDatasetWriter::open_with_key(m.dev.clone(), &mounted_name, m_key).ok();
        }
        res
    };
    match result {
        Ok(Some(summary)) => (ReplyStatus::Ok, summary.committed_txg, 0, 0),
        Ok(None) => (ReplyStatus::Ok, pool_txg, 0, 0),
        Err(ZfsError::ReadOnlyDataset) => (ReplyStatus::ReadOnly, 0, 0, 0),
        Err(ZfsError::DatasetNotFound) => (ReplyStatus::NotFound, 0, 0, 0),
        Err(ZfsError::InvalidDmuObject(_)) => (ReplyStatus::InvalidArg, 0, 0, 0),
        Err(_) => (ReplyStatus::IoChecksum, 0, 1, 0),
    }
}

fn handle_dataset_create(
    mounts: &[Arc<ZfsMountState>],
    dataset_name: &str,
    encrypted: bool,
) -> (moss_zfs_ioctl::ReplyStatus, u64, u64, u64) {
    use moss_zfs_ioctl::ReplyStatus;
    if encrypted {
        return (ReplyStatus::NotSupported, 0, 0, 0);
    }
    if dataset_name.contains('@') {
        return (ReplyStatus::InvalidArg, 0, 0, 0);
    }
    let Some((parent, child)) = dataset_name.rsplit_once('/') else {
        return (ReplyStatus::InvalidArg, 0, 0, 0);
    };
    let Some(m) = find_mount_for_name(mounts, parent) else {
        return (ReplyStatus::NotFound, 0, 0, 0);
    };
    let mut rw = m.rw.lock_save_irq();
    if rw.writer.is_none() {
        return (ReplyStatus::ReadOnly, 0, 0, 0);
    }
    if m.flush_locked(&mut rw).is_err() {
        return (ReplyStatus::IoChecksum, 0, 1, 0);
    }
    let is_mounted_parent = rw
        .writer
        .as_ref()
        .is_some_and(|w| w.dataset_name() == parent);
    let result = if is_mounted_parent {
        let Some(writer) = rw.writer.as_mut() else {
            return (ReplyStatus::ReadOnly, 0, 0, 0);
        };
        writer.create_dataset(child)
    } else {
        let loaded = loaded_key_for(parent).map(|(_, k)| k);
        let key = loaded
            .as_ref()
            .map_or(DatasetKey::None, LoadedKey::dataset_key);
        let mut tmp_writer = match ZfsDatasetWriter::open_with_key(m.dev.clone(), parent, key) {
            Ok(w) => w,
            Err(ZfsError::DatasetNotFound) => return (ReplyStatus::NotFound, 0, 0, 0),
            Err(ZfsError::MissingEncryptionKey | ZfsError::MacVerificationFailed) => {
                return (ReplyStatus::InvalidArg, 0, 0, 0);
            }
            Err(_) => return (ReplyStatus::IoChecksum, 0, 1, 0),
        };
        let res = tmp_writer.create_dataset(child);
        if let Some(old) = rw.writer.take() {
            let mounted_name = String::from(old.dataset_name());
            drop(old);
            let m_loaded = loaded_key_for(&mounted_name).map(|(_, k)| k);
            let m_key = m_loaded
                .as_ref()
                .map_or(DatasetKey::None, LoadedKey::dataset_key);
            rw.writer = ZfsDatasetWriter::open_with_key(m.dev.clone(), &mounted_name, m_key).ok();
        }
        res
    };
    match result {
        Ok(summary) => (
            ReplyStatus::Ok,
            summary.txg_summary.committed_txg,
            0,
            summary.child_dir_obj,
        ),
        Err(ZfsError::ReadOnlyDataset) => (ReplyStatus::ReadOnly, 0, 0, 0),
        Err(ZfsError::DatasetNotFound) => (ReplyStatus::NotFound, 0, 0, 0),
        Err(ZfsError::AlreadyExists | ZfsError::InvalidDmuObject(_)) => {
            (ReplyStatus::InvalidArg, 0, 0, 0)
        }
        Err(_) => (ReplyStatus::IoChecksum, 0, 1, 0),
    }
}

fn handle_dataset_snapshot(
    mounts: &[Arc<ZfsMountState>],
    dataset_name: &str,
    snap_name: &str,
    recursive: bool,
) -> (moss_zfs_ioctl::ReplyStatus, u64, u64, u64) {
    use moss_zfs_ioctl::ReplyStatus;
    if recursive {
        return (ReplyStatus::NotSupported, 0, 0, 0);
    }
    let Some(m) = find_mount_for_name(mounts, dataset_name) else {
        return (ReplyStatus::NotFound, 0, 0, 0);
    };
    let mut rw = m.rw.lock_save_irq();
    if rw.writer.is_none() {
        return (ReplyStatus::ReadOnly, 0, 0, 0);
    }
    if m.flush_locked(&mut rw).is_err() {
        return (ReplyStatus::IoChecksum, 0, 1, 0);
    }
    let is_mounted_target = rw
        .writer
        .as_ref()
        .is_some_and(|w| w.dataset_name() == dataset_name);
    let result = if is_mounted_target {
        let Some(writer) = rw.writer.as_mut() else {
            return (ReplyStatus::ReadOnly, 0, 0, 0);
        };
        writer.create_snapshot(snap_name)
    } else {
        let loaded = loaded_key_for(dataset_name).map(|(_, k)| k);
        let key = loaded
            .as_ref()
            .map_or(DatasetKey::None, LoadedKey::dataset_key);
        let mut tmp_writer = match ZfsDatasetWriter::open_with_key(m.dev.clone(), dataset_name, key)
        {
            Ok(w) => w,
            Err(ZfsError::DatasetNotFound) => return (ReplyStatus::NotFound, 0, 0, 0),
            Err(ZfsError::MissingEncryptionKey | ZfsError::MacVerificationFailed) => {
                return (ReplyStatus::InvalidArg, 0, 0, 0);
            }
            Err(_) => return (ReplyStatus::IoChecksum, 0, 1, 0),
        };
        let res = tmp_writer.create_snapshot(snap_name);
        if let Some(old) = rw.writer.take() {
            let mounted_name = String::from(old.dataset_name());
            drop(old);
            let m_loaded = loaded_key_for(&mounted_name).map(|(_, k)| k);
            let m_key = m_loaded
                .as_ref()
                .map_or(DatasetKey::None, LoadedKey::dataset_key);
            rw.writer = ZfsDatasetWriter::open_with_key(m.dev.clone(), &mounted_name, m_key).ok();
        }
        res
    };
    match result {
        Ok(summary) => (
            ReplyStatus::Ok,
            summary.txg_summary.committed_txg,
            0,
            summary.snap_obj,
        ),
        Err(ZfsError::ReadOnlyDataset) => (ReplyStatus::ReadOnly, 0, 0, 0),
        Err(ZfsError::DatasetNotFound) => (ReplyStatus::NotFound, 0, 0, 0),
        Err(ZfsError::AlreadyExists | ZfsError::InvalidDmuObject(_)) => {
            (ReplyStatus::InvalidArg, 0, 0, 0)
        }
        Err(_) => (ReplyStatus::IoChecksum, 0, 1, 0),
    }
}

fn handle_dataset_clone(
    mounts: &[Arc<ZfsMountState>],
    origin_snap: &str,
    clone_name: &str,
) -> (moss_zfs_ioctl::ReplyStatus, u64, u64, u64) {
    use moss_zfs_ioctl::ReplyStatus;
    let Some((origin_ds, snap_name)) = origin_snap.split_once('@') else {
        return (ReplyStatus::InvalidArg, 0, 0, 0);
    };
    if clone_name.contains('@') {
        return (ReplyStatus::InvalidArg, 0, 0, 0);
    }
    let clone_leaf = if let Some((parent, leaf)) = clone_name.rsplit_once('/') {
        if parent != origin_ds {
            return (ReplyStatus::InvalidArg, 0, 0, 0);
        }
        leaf
    } else {
        clone_name
    };
    let Some(m) = find_mount_for_name(mounts, origin_ds) else {
        return (ReplyStatus::NotFound, 0, 0, 0);
    };
    let mut rw = m.rw.lock_save_irq();
    if rw.writer.is_none() {
        return (ReplyStatus::ReadOnly, 0, 0, 0);
    }
    if m.flush_locked(&mut rw).is_err() {
        return (ReplyStatus::IoChecksum, 0, 1, 0);
    }
    let is_mounted_origin = rw
        .writer
        .as_ref()
        .is_some_and(|w| w.dataset_name() == origin_ds);
    let result = if is_mounted_origin {
        let Some(writer) = rw.writer.as_mut() else {
            return (ReplyStatus::ReadOnly, 0, 0, 0);
        };
        writer.create_clone(snap_name, clone_leaf)
    } else {
        let loaded = loaded_key_for(origin_ds).map(|(_, k)| k);
        let key = loaded
            .as_ref()
            .map_or(DatasetKey::None, LoadedKey::dataset_key);
        let mut tmp_writer = match ZfsDatasetWriter::open_with_key(m.dev.clone(), origin_ds, key) {
            Ok(w) => w,
            Err(ZfsError::DatasetNotFound) => return (ReplyStatus::NotFound, 0, 0, 0),
            Err(ZfsError::MissingEncryptionKey | ZfsError::MacVerificationFailed) => {
                return (ReplyStatus::InvalidArg, 0, 0, 0);
            }
            Err(_) => return (ReplyStatus::IoChecksum, 0, 1, 0),
        };
        let res = tmp_writer.create_clone(snap_name, clone_leaf);
        if let Some(old) = rw.writer.take() {
            let mounted_name = String::from(old.dataset_name());
            drop(old);
            let m_loaded = loaded_key_for(&mounted_name).map(|(_, k)| k);
            let m_key = m_loaded
                .as_ref()
                .map_or(DatasetKey::None, LoadedKey::dataset_key);
            rw.writer = ZfsDatasetWriter::open_with_key(m.dev.clone(), &mounted_name, m_key).ok();
        }
        res
    };
    match result {
        Ok(summary) => (
            ReplyStatus::Ok,
            summary.txg_summary.committed_txg,
            0,
            summary.clone_dir_obj,
        ),
        Err(ZfsError::ReadOnlyDataset) => (ReplyStatus::ReadOnly, 0, 0, 0),
        Err(ZfsError::DatasetNotFound | ZfsError::SnapshotNotFound) => {
            (ReplyStatus::NotFound, 0, 0, 0)
        }
        Err(ZfsError::AlreadyExists | ZfsError::InvalidDmuObject(_)) => {
            (ReplyStatus::InvalidArg, 0, 0, 0)
        }
        Err(_) => (ReplyStatus::IoChecksum, 0, 1, 0),
    }
}

fn handle_dataset_promote(
    mounts: &[Arc<ZfsMountState>],
    clone_name: &str,
) -> (moss_zfs_ioctl::ReplyStatus, u64, u64, u64) {
    use moss_zfs_ioctl::ReplyStatus;
    if clone_name.contains('@') || !clone_name.contains('/') {
        return (ReplyStatus::InvalidArg, 0, 0, 0);
    }
    let Some(m) = find_mount_for_name(mounts, clone_name) else {
        return (ReplyStatus::NotFound, 0, 0, 0);
    };
    let mut rw = m.rw.lock_save_irq();
    if rw.writer.is_none() {
        return (ReplyStatus::ReadOnly, 0, 0, 0);
    }
    if m.flush_locked(&mut rw).is_err() {
        return (ReplyStatus::IoChecksum, 0, 1, 0);
    }
    let is_mounted_clone = rw
        .writer
        .as_ref()
        .is_some_and(|w| w.dataset_name() == clone_name);
    let result = if is_mounted_clone {
        let Some(writer) = rw.writer.as_mut() else {
            return (ReplyStatus::ReadOnly, 0, 0, 0);
        };
        writer.promote_clone()
    } else {
        let loaded = loaded_key_for(clone_name).map(|(_, k)| k);
        let key = loaded
            .as_ref()
            .map_or(DatasetKey::None, LoadedKey::dataset_key);
        let mut tmp_writer = match ZfsDatasetWriter::open_with_key(m.dev.clone(), clone_name, key) {
            Ok(w) => w,
            Err(ZfsError::DatasetNotFound) => return (ReplyStatus::NotFound, 0, 0, 0),
            Err(ZfsError::MissingEncryptionKey | ZfsError::MacVerificationFailed) => {
                return (ReplyStatus::InvalidArg, 0, 0, 0);
            }
            Err(_) => return (ReplyStatus::IoChecksum, 0, 1, 0),
        };
        let res = tmp_writer.promote_clone();
        if let Some(old) = rw.writer.take() {
            let mounted_name = String::from(old.dataset_name());
            drop(old);
            let m_loaded = loaded_key_for(&mounted_name).map(|(_, k)| k);
            let m_key = m_loaded
                .as_ref()
                .map_or(DatasetKey::None, LoadedKey::dataset_key);
            rw.writer = ZfsDatasetWriter::open_with_key(m.dev.clone(), &mounted_name, m_key).ok();
        }
        res
    };
    match result {
        Ok(summary) => (
            ReplyStatus::Ok,
            summary.txg_summary.committed_txg,
            0,
            summary.origin_snap_obj,
        ),
        Err(ZfsError::ReadOnlyDataset) => (ReplyStatus::ReadOnly, 0, 0, 0),
        Err(ZfsError::DatasetNotFound | ZfsError::SnapshotNotFound) => {
            (ReplyStatus::NotFound, 0, 0, 0)
        }
        Err(ZfsError::AlreadyExists | ZfsError::InvalidDmuObject(_)) => {
            (ReplyStatus::InvalidArg, 0, 0, 0)
        }
        Err(_) => (ReplyStatus::IoChecksum, 0, 1, 0),
    }
}

fn handle_dataset_hold_op(
    mounts: &[Arc<ZfsMountState>],
    snap_spec: &str,
    tag: &str,
    is_hold: bool,
) -> (moss_zfs_ioctl::ReplyStatus, u64, u64, u64) {
    use moss_zfs_ioctl::ReplyStatus;
    let Some((ds_name, snap_name)) = snap_spec.split_once('@') else {
        return (ReplyStatus::InvalidArg, 0, 0, 0);
    };
    let Some(m) = find_mount_for_name(mounts, ds_name) else {
        return (ReplyStatus::NotFound, 0, 0, 0);
    };
    let mut rw = m.rw.lock_save_irq();
    if rw.writer.is_none() {
        return (ReplyStatus::ReadOnly, 0, 0, 0);
    }
    if m.flush_locked(&mut rw).is_err() {
        return (ReplyStatus::IoChecksum, 0, 1, 0);
    }
    let is_mounted_ds = rw
        .writer
        .as_ref()
        .is_some_and(|w| w.dataset_name() == ds_name);
    let result = if is_mounted_ds {
        let Some(writer) = rw.writer.as_mut() else {
            return (ReplyStatus::ReadOnly, 0, 0, 0);
        };
        if is_hold {
            writer.hold_snapshot(snap_name, tag)
        } else {
            writer.release_snapshot(snap_name, tag)
        }
    } else {
        let loaded = loaded_key_for(ds_name).map(|(_, k)| k);
        let key = loaded
            .as_ref()
            .map_or(DatasetKey::None, LoadedKey::dataset_key);
        let mut tmp_writer = match ZfsDatasetWriter::open_with_key(m.dev.clone(), ds_name, key) {
            Ok(w) => w,
            Err(ZfsError::DatasetNotFound) => return (ReplyStatus::NotFound, 0, 0, 0),
            Err(ZfsError::MissingEncryptionKey | ZfsError::MacVerificationFailed) => {
                return (ReplyStatus::InvalidArg, 0, 0, 0);
            }
            Err(_) => return (ReplyStatus::IoChecksum, 0, 1, 0),
        };
        let res = if is_hold {
            tmp_writer.hold_snapshot(snap_name, tag)
        } else {
            tmp_writer.release_snapshot(snap_name, tag)
        };
        if let Some(old) = rw.writer.take() {
            let mounted_name = String::from(old.dataset_name());
            drop(old);
            let m_loaded = loaded_key_for(&mounted_name).map(|(_, k)| k);
            let m_key = m_loaded
                .as_ref()
                .map_or(DatasetKey::None, LoadedKey::dataset_key);
            rw.writer = ZfsDatasetWriter::open_with_key(m.dev.clone(), &mounted_name, m_key).ok();
        }
        res
    };
    match result {
        Ok(summary) => (
            ReplyStatus::Ok,
            summary.txg_summary.committed_txg,
            0,
            summary.hold_count as u64,
        ),
        Err(ZfsError::ReadOnlyDataset) => (ReplyStatus::ReadOnly, 0, 0, 0),
        Err(ZfsError::DatasetNotFound | ZfsError::SnapshotNotFound) => {
            (ReplyStatus::NotFound, 0, 0, 0)
        }
        Err(ZfsError::AlreadyExists | ZfsError::InvalidDmuObject(_)) => {
            (ReplyStatus::InvalidArg, 0, 0, 0)
        }
        Err(_) => (ReplyStatus::IoChecksum, 0, 1, 0),
    }
}

fn handle_dataset_get_holds(
    mounts: &[Arc<ZfsMountState>],
    snap_spec: &str,
) -> (moss_zfs_ioctl::ReplyStatus, u64, u64, u64) {
    use moss_zfs_ioctl::ReplyStatus;
    let Some((ds_name, snap_name)) = snap_spec.split_once('@') else {
        return (ReplyStatus::InvalidArg, 0, 0, 0);
    };
    let Some(m) = find_mount_for_name(mounts, ds_name) else {
        return (ReplyStatus::NotFound, 0, 0, 0);
    };
    if m.flush_if_dirty().is_err() {
        return (ReplyStatus::IoChecksum, 0, 1, 0);
    }
    match m.dev.open_pool() {
        Ok(pool) => match pool.list_holds(ds_name, snap_name) {
            Ok(holds) => (ReplyStatus::Ok, 0, 0, holds.len() as u64),
            Err(ZfsError::DatasetNotFound | ZfsError::SnapshotNotFound) => {
                (ReplyStatus::NotFound, 0, 0, 0)
            }
            Err(_) => (ReplyStatus::IoChecksum, 0, 1, 0),
        },
        Err(_) => (ReplyStatus::IoChecksum, 0, 1, 0),
    }
}

fn handle_dataset_destroy(
    mounts: &[Arc<ZfsMountState>],
    target: &str,
) -> (moss_zfs_ioctl::ReplyStatus, u64, u64, u64) {
    use moss_zfs_ioctl::ReplyStatus;
    let (owner_ds, is_snapshot, leaf) = if let Some((ds, snap)) = target.split_once('@') {
        (ds, true, snap)
    } else if let Some((parent, child)) = target.rsplit_once('/') {
        (parent, false, child)
    } else {
        // Refusing to destroy a mounted root pool dataset via ZFS_IOC_DESTROY.
        return if find_mount_for_pool(mounts, target).is_some() {
            (ReplyStatus::Busy, 0, 0, 0)
        } else {
            (ReplyStatus::NotFound, 0, 0, 0)
        };
    };
    let Some(m) = find_mount_for_name(mounts, owner_ds) else {
        return (ReplyStatus::NotFound, 0, 0, 0);
    };
    let mut rw = m.rw.lock_save_irq();
    if rw.writer.is_none() {
        return (ReplyStatus::ReadOnly, 0, 0, 0);
    }
    // Reject destroying a currently mounted child dataset directly.
    if !is_snapshot
        && rw
            .writer
            .as_ref()
            .is_some_and(|w| w.dataset_name() == target)
    {
        return (ReplyStatus::Busy, 0, 0, 0);
    }
    if m.flush_locked(&mut rw).is_err() {
        return (ReplyStatus::IoChecksum, 0, 1, 0);
    }
    let is_mounted_owner = rw
        .writer
        .as_ref()
        .is_some_and(|w| w.dataset_name() == owner_ds);
    let result = if is_mounted_owner {
        let Some(writer) = rw.writer.as_mut() else {
            return (ReplyStatus::ReadOnly, 0, 0, 0);
        };
        if is_snapshot {
            writer.destroy_snapshot(leaf)
        } else {
            writer.destroy_dataset(leaf)
        }
    } else {
        let loaded = loaded_key_for(owner_ds).map(|(_, k)| k);
        let key = loaded
            .as_ref()
            .map_or(DatasetKey::None, LoadedKey::dataset_key);
        let mut tmp_writer = match ZfsDatasetWriter::open_with_key(m.dev.clone(), owner_ds, key) {
            Ok(w) => w,
            Err(ZfsError::DatasetNotFound) => return (ReplyStatus::NotFound, 0, 0, 0),
            Err(ZfsError::MissingEncryptionKey | ZfsError::MacVerificationFailed) => {
                return (ReplyStatus::InvalidArg, 0, 0, 0);
            }
            Err(_) => return (ReplyStatus::IoChecksum, 0, 1, 0),
        };
        let res = if is_snapshot {
            tmp_writer.destroy_snapshot(leaf)
        } else {
            tmp_writer.destroy_dataset(leaf)
        };
        if let Some(old) = rw.writer.take() {
            let mounted_name = String::from(old.dataset_name());
            drop(old);
            let m_loaded = loaded_key_for(&mounted_name).map(|(_, k)| k);
            let m_key = m_loaded
                .as_ref()
                .map_or(DatasetKey::None, LoadedKey::dataset_key);
            rw.writer = ZfsDatasetWriter::open_with_key(m.dev.clone(), &mounted_name, m_key).ok();
        }
        res
    };
    match result {
        Ok(summary) => (
            ReplyStatus::Ok,
            summary.txg_summary.committed_txg,
            0,
            summary.freed_blocks as u64,
        ),
        Err(ZfsError::ReadOnlyDataset) => (ReplyStatus::ReadOnly, 0, 0, 0),
        Err(ZfsError::DatasetNotFound | ZfsError::SnapshotNotFound) => {
            (ReplyStatus::NotFound, 0, 0, 0)
        }
        Err(ZfsError::InvalidDmuObject(_)) => (ReplyStatus::Busy, 0, 0, 0),
        Err(_) => (ReplyStatus::IoChecksum, 0, 1, 0),
    }
}

fn handle_dataset_rename(
    mounts: &[Arc<ZfsMountState>],
    src: &str,
    dst: &str,
    recursive: bool,
) -> (moss_zfs_ioctl::ReplyStatus, u64, u64, u64) {
    use moss_zfs_ioctl::ReplyStatus;
    if recursive {
        return (ReplyStatus::NotSupported, 0, 0, 0);
    }
    if src == dst {
        return (ReplyStatus::InvalidArg, 0, 0, 0);
    }
    let (owner_ds, is_snapshot, old_leaf, new_leaf) =
        match (src.split_once('@'), dst.split_once('@')) {
            (Some((src_ds, old_s)), Some((dst_ds, new_s))) => {
                if src_ds != dst_ds {
                    return (ReplyStatus::InvalidArg, 0, 0, 0);
                }
                (src_ds, true, old_s, new_s)
            }
            (Some(_), None) | (None, Some(_)) => return (ReplyStatus::InvalidArg, 0, 0, 0),
            (None, None) => match (src.rsplit_once('/'), dst.rsplit_once('/')) {
                (Some((src_p, old_c)), Some((dst_p, new_c))) => {
                    if src_p != dst_p {
                        return (ReplyStatus::InvalidArg, 0, 0, 0);
                    }
                    (src_p, false, old_c, new_c)
                }
                (None, _) => {
                    return if find_mount_for_pool(mounts, src).is_some() {
                        (ReplyStatus::Busy, 0, 0, 0)
                    } else {
                        (ReplyStatus::InvalidArg, 0, 0, 0)
                    };
                }
                (_, None) => return (ReplyStatus::InvalidArg, 0, 0, 0),
            },
        };
    let Some(m) = find_mount_for_name(mounts, owner_ds) else {
        return (ReplyStatus::NotFound, 0, 0, 0);
    };
    let mut rw = m.rw.lock_save_irq();
    if rw.writer.is_none() {
        return (ReplyStatus::ReadOnly, 0, 0, 0);
    }
    // Reject renaming a currently mounted dataset or any ancestor of it (which would orphan `rw.writer`).
    if !is_snapshot
        && rw.writer.as_ref().is_some_and(|w| {
            let cur = w.dataset_name();
            cur == src
                || cur
                    .strip_prefix(src)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    {
        return (ReplyStatus::Busy, 0, 0, 0);
    }
    if m.flush_locked(&mut rw).is_err() {
        return (ReplyStatus::IoChecksum, 0, 1, 0);
    }
    let is_mounted_owner = rw
        .writer
        .as_ref()
        .is_some_and(|w| w.dataset_name() == owner_ds);
    let result = if is_mounted_owner {
        let Some(writer) = rw.writer.as_mut() else {
            return (ReplyStatus::ReadOnly, 0, 0, 0);
        };
        if is_snapshot {
            writer.rename_snapshot(old_leaf, new_leaf)
        } else {
            writer.rename_dataset(old_leaf, new_leaf)
        }
    } else {
        let loaded = loaded_key_for(owner_ds).map(|(_, k)| k);
        let key = loaded
            .as_ref()
            .map_or(DatasetKey::None, LoadedKey::dataset_key);
        let mut tmp_writer = match ZfsDatasetWriter::open_with_key(m.dev.clone(), owner_ds, key) {
            Ok(w) => w,
            Err(ZfsError::DatasetNotFound) => return (ReplyStatus::NotFound, 0, 0, 0),
            Err(ZfsError::MissingEncryptionKey | ZfsError::MacVerificationFailed) => {
                return (ReplyStatus::InvalidArg, 0, 0, 0);
            }
            Err(_) => return (ReplyStatus::IoChecksum, 0, 1, 0),
        };
        let res = if is_snapshot {
            tmp_writer.rename_snapshot(old_leaf, new_leaf)
        } else {
            tmp_writer.rename_dataset(old_leaf, new_leaf)
        };
        if let Some(old) = rw.writer.take() {
            let mounted_name = String::from(old.dataset_name());
            drop(old);
            let m_loaded = loaded_key_for(&mounted_name).map(|(_, k)| k);
            let m_key = m_loaded
                .as_ref()
                .map_or(DatasetKey::None, LoadedKey::dataset_key);
            rw.writer = ZfsDatasetWriter::open_with_key(m.dev.clone(), &mounted_name, m_key).ok();
        }
        res
    };
    match result {
        Ok(summary) => (
            ReplyStatus::Ok,
            summary.txg_summary.committed_txg,
            0,
            summary.obj,
        ),
        Err(ZfsError::ReadOnlyDataset) => (ReplyStatus::ReadOnly, 0, 0, 0),
        Err(ZfsError::DatasetNotFound | ZfsError::SnapshotNotFound) => {
            (ReplyStatus::NotFound, 0, 0, 0)
        }
        Err(ZfsError::AlreadyExists | ZfsError::InvalidDmuObject(_)) => {
            (ReplyStatus::InvalidArg, 0, 0, 0)
        }
        Err(_) => (ReplyStatus::IoChecksum, 0, 1, 0),
    }
}

fn pool_vdev_status(
    mounts: &[Arc<ZfsMountState>],
    pool_name: &str,
) -> (moss_zfs_ioctl::ReplyStatus, u64, u64, u64) {
    use moss_zfs_ioctl::ReplyStatus;
    let Some(m) = find_mount_for_pool(mounts, pool_name) else {
        return (ReplyStatus::NotFound, 0, 0, 0);
    };
    if m.rw.lock_save_irq().writer.is_none() {
        return (ReplyStatus::ReadOnly, 0, 0, 0);
    }
    (ReplyStatus::NotSupported, 0, 0, 0)
}

/// Dispatches one packed `/dev/zfs` `DevZfsTransportCodec` frame against live
/// mounted `Moss-ZFS` instances and returns `(encoded_reply, reply)`.
pub fn handle_zfs_ioctl_envelope(raw: &[u8]) -> Result<(Vec<u8>, moss_zfs_ioctl::ZfsIoctlReply)> {
    use moss_zfs_ioctl::{DevZfsTransportCodec, ReplyStatus, ZfsIoctlReply, ZfsIoctlRequest};

    let (hdr, req) =
        DevZfsTransportCodec::decode_request(raw).map_err(|_| KernelError::InvalidValue)?;
    let mounts = active_zfs_mounts();

    let (status, txg, checksum_errors, bytes) = match &req {
        ZfsIoctlRequest::PoolConfigs(_) => {
            let max_txg = mounts
                .iter()
                .map(|m| m.rw.lock_save_irq().dataset.dsl_dataset.creation_txg)
                .max()
                .unwrap_or(0);
            (ReplyStatus::Ok, max_txg, 0, mounts.len() as u64)
        }
        ZfsIoctlRequest::PoolTryImport(r) => {
            if r.pool_name.is_empty() {
                if mounts.is_empty() {
                    (ReplyStatus::NotFound, 0, 0, 0)
                } else {
                    let max_txg = mounts
                        .iter()
                        .map(|m| m.rw.lock_save_irq().dataset.dsl_dataset.creation_txg)
                        .max()
                        .unwrap_or(0);
                    (ReplyStatus::Ok, max_txg, 0, mounts.len() as u64)
                }
            } else if let Some(m) = find_mount_for_pool(&mounts, &r.pool_name) {
                match m.dev.open_pool() {
                    Ok(pool) => {
                        if r.pool_guid != 0 && pool.pool_guid() != r.pool_guid {
                            (ReplyStatus::NotFound, 0, 0, 0)
                        } else {
                            (ReplyStatus::Ok, pool.txg(), 0, m.dev.size())
                        }
                    }
                    Err(_) => (ReplyStatus::IoChecksum, 0, 1, 0),
                }
            } else {
                (ReplyStatus::NotFound, 0, 0, 0)
            }
        }
        ZfsIoctlRequest::PoolGetProps(r) => {
            if let Some(m) = find_mount_for_pool(&mounts, &r.pool_name) {
                m.flush_if_dirty()?;
                let is_ro = m.rw.lock_save_irq().writer.is_none();
                match m.dev.open_pool() {
                    Ok(pool) => resolve_pool_get_prop(&r.prop_name, &pool, m.dev.size(), is_ro),
                    Err(_) => (ReplyStatus::IoChecksum, 0, 1, 0),
                }
            } else {
                (ReplyStatus::NotFound, 0, 0, 0)
            }
        }
        ZfsIoctlRequest::PoolSetProps(r) => {
            if let Some(m) = find_mount_for_pool(&mounts, &r.pool_name) {
                let mut rw = m.rw.lock_save_irq();
                if rw.writer.is_none() {
                    (ReplyStatus::ReadOnly, 0, 0, 0)
                } else if moss_zfs_ioctl::is_readonly_pool_prop(&r.prop_name) {
                    (ReplyStatus::InvalidArg, 0, 0, 0)
                } else if !moss_zfs::is_supported_pool_prop(&r.prop_name) {
                    (ReplyStatus::NotSupported, 0, 0, 0)
                } else if moss_zfs::encode_pool_prop(&r.prop_name, &r.prop_value).is_err() {
                    (ReplyStatus::InvalidArg, 0, 0, 0)
                } else if m.flush_locked(&mut rw).is_err() {
                    (ReplyStatus::IoChecksum, 0, 1, 0)
                } else if let Some(writer) = rw.writer.as_mut() {
                    match writer.set_pool_property(&r.prop_name, &r.prop_value) {
                        Ok(summary) => (ReplyStatus::Ok, summary.committed_txg, 0, 0),
                        Err(ZfsError::ReadOnlyDataset) => (ReplyStatus::ReadOnly, 0, 0, 0),
                        Err(ZfsError::InvalidDmuObject(_)) => (ReplyStatus::InvalidArg, 0, 0, 0),
                        Err(_) => (ReplyStatus::IoChecksum, 0, 1, 0),
                    }
                } else {
                    (ReplyStatus::ReadOnly, 0, 0, 0)
                }
            } else {
                (ReplyStatus::NotFound, 0, 0, 0)
            }
        }
        ZfsIoctlRequest::SetProp(r) => handle_dataset_prop_mutation(
            &mounts,
            &r.dataset_name,
            &r.prop_name,
            DatasetPropMutation::Set(&r.prop_value),
        ),
        ZfsIoctlRequest::InheritProp(r) => handle_dataset_prop_mutation(
            &mounts,
            &r.dataset_name,
            &r.prop_name,
            DatasetPropMutation::Inherit {
                received: r.received,
            },
        ),
        ZfsIoctlRequest::PoolDestroy(r) => {
            if let Some(m) = find_mount_for_pool(&mounts, &r.pool_name) {
                let is_ro = m.rw.lock_save_irq().writer.is_none();
                (classify_pool_destroy_status(is_ro, r.force), 0, 0, 0)
            } else {
                (ReplyStatus::NotFound, 0, 0, 0)
            }
        }
        ZfsIoctlRequest::PoolStats(r) => {
            if let Some(m) = find_mount_for_name(&mounts, &r.pool_name) {
                m.flush_if_dirty()?;
                let rw = m.rw.lock_save_irq();
                let guid_or_txg = rw.dataset.dsl_dataset.creation_txg;
                (ReplyStatus::Ok, guid_or_txg, 0, m.dev.size())
            } else {
                (ReplyStatus::NotFound, 0, 0, 0)
            }
        }
        ZfsIoctlRequest::ObjsetStats(ds)
        | ZfsIoctlRequest::DatasetListNext(ds)
        | ZfsIoctlRequest::SnapshotListNext(ds) => {
            if let Some(m) = find_mount_for_name(&mounts, ds) {
                m.flush_if_dirty()?;
                match m.dev.open_pool() {
                    Ok(pool) => match pool.open_dataset(ds, DatasetKey::None) {
                        Ok(opened) => (
                            ReplyStatus::Ok,
                            opened.dsl_dataset.creation_txg,
                            0,
                            opened.dsl_dataset.referenced_bytes,
                        ),
                        Err(_) => (ReplyStatus::NotFound, 0, 0, 0),
                    },
                    Err(_) => (ReplyStatus::IoChecksum, 0, 1, 0),
                }
            } else {
                (ReplyStatus::NotFound, 0, 0, 0)
            }
        }
        ZfsIoctlRequest::PoolScan(r) | ZfsIoctlRequest::PoolScrub(r) => {
            if let Some(m) = find_mount_for_name(&mounts, &r.pool_name) {
                // Hold `rw` for the whole scan, as a TXG commit does, so a
                // repair never interleaves with a commit. The RAIDZ lock is
                // taken inside, giving the commit's order: `rw`, then RAIDZ.
                let mut rw = m.rw.lock_save_irq();
                m.flush_locked(&mut rw)?;
                let can_repair = rw.writer.is_some();
                let creation_txg = rw.dataset.dsl_dataset.creation_txg;
                m.dev.scan(r.mode, can_repair, |repair| {
                    if repair && !can_repair {
                        return (ReplyStatus::ReadOnly, 0, 0, 0);
                    }
                    match moss_zfs::scrub_pool(&mut m.dev.clone(), repair) {
                        Ok(rep) => {
                            let st = if rep.checksum_errors > 0 {
                                ReplyStatus::IoChecksum
                            } else {
                                ReplyStatus::Ok
                            };
                            (st, creation_txg, rep.checksum_errors, rep.bytes_examined)
                        }
                        Err(_) => (ReplyStatus::IoChecksum, 0, 1, 0),
                    }
                })
            } else {
                (ReplyStatus::NotFound, 0, 0, 0)
            }
        }
        ZfsIoctlRequest::PoolImport(r) => {
            if let Some(m) = find_mount_for_name(&mounts, &r.pool_name) {
                (ReplyStatus::Ok, 1, 0, m.dev.size())
            } else {
                (ReplyStatus::NotFound, 0, 0, 0)
            }
        }
        ZfsIoctlRequest::PoolExport(r) => {
            if let Some(m) = find_mount_for_name(&mounts, &r.pool_name) {
                m.flush_if_dirty()?;
                (ReplyStatus::Ok, 1, 0, m.dev.size())
            } else {
                (ReplyStatus::NotFound, 0, 0, 0)
            }
        }
        ZfsIoctlRequest::LoadKey(r) => (handle_load_key(&mounts, r), 0, 0, 0),
        ZfsIoctlRequest::UnloadKey(ds) => (handle_unload_key(&mounts, ds), 0, 0, 0),
        ZfsIoctlRequest::Create(r) => handle_dataset_create(&mounts, &r.dataset_name, r.encrypted),
        ZfsIoctlRequest::Destroy(target) => handle_dataset_destroy(&mounts, target),
        ZfsIoctlRequest::Snapshot(r) => {
            handle_dataset_snapshot(&mounts, &r.dataset_name, &r.snap_name, r.recursive)
        }
        ZfsIoctlRequest::Clone(r) => handle_dataset_clone(&mounts, &r.origin_snap, &r.clone_name),
        ZfsIoctlRequest::Promote(r) => handle_dataset_promote(&mounts, &r.clone_name),
        ZfsIoctlRequest::Hold(r) => handle_dataset_hold_op(&mounts, &r.snap_name, &r.tag, true),
        ZfsIoctlRequest::Release(r) => handle_dataset_hold_op(&mounts, &r.snap_name, &r.tag, false),
        ZfsIoctlRequest::GetHolds(snap) => handle_dataset_get_holds(&mounts, snap),
        ZfsIoctlRequest::Rename(r) => {
            handle_dataset_rename(&mounts, &r.src_name, &r.dst_name, r.recursive)
        }
        ZfsIoctlRequest::Send(_) => (ReplyStatus::Ok, 0, 0, 0),
        ZfsIoctlRequest::VdevAdd(r) => pool_vdev_status(&mounts, &r.pool_name),
        ZfsIoctlRequest::VdevRemove(r) => pool_vdev_status(&mounts, &r.pool_name),
        ZfsIoctlRequest::VdevSetState(r) => pool_vdev_status(&mounts, &r.pool_name),
        ZfsIoctlRequest::VdevAttach(r) => pool_vdev_status(&mounts, &r.pool_name),
        ZfsIoctlRequest::VdevDetach(r) => pool_vdev_status(&mounts, &r.pool_name),
        ZfsIoctlRequest::PoolClear(r) => pool_vdev_status(&mounts, &r.pool_name),
        ZfsIoctlRequest::VdevSplit(r) => pool_vdev_status(&mounts, &r.pool_name),
        ZfsIoctlRequest::PoolReguid(r) => pool_vdev_status(&mounts, &r.pool_name),
        ZfsIoctlRequest::PoolCheckpoint(r) => pool_vdev_status(&mounts, &r.pool_name),
        ZfsIoctlRequest::PoolDiscardCheckpoint(r) => pool_vdev_status(&mounts, &r.pool_name),
        _ => (ReplyStatus::ReadOnly, 0, 0, 0),
    };

    let reply = ZfsIoctlReply {
        cmd: hdr.cmd,
        seq: hdr.seq,
        status,
        txg,
        checksum_errors,
        bytes,
    };
    let encoded = DevZfsTransportCodec::encode_response(&reply);
    Ok((encoded, reply))
}

fn poll_sync_block<F: Future<Output = Result<()>>>(fut: F) -> Result<()> {
    fn raw_clone(ptr: *const ()) -> RawWaker {
        RawWaker::new(ptr, &VTABLE)
    }
    fn raw_noop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(raw_clone, raw_noop, raw_noop, raw_noop);

    // SAFETY: The vtable methods never dereference the null data pointer.
    let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&waker);
    let mut fut = core::pin::pin!(fut);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(res) => res,
        Poll::Pending => Err(KernelError::TryAgain),
    }
}

fn zfs_err_to_kernel(err: ZfsError) -> KernelError {
    // Only return `KernelError` variants explicitly mapped in `kern_err_to_syscall`
    // so syscall exits never hit the fallback `todo!`.
    match err {
        ZfsError::PathNotFound | ZfsError::DatasetNotFound | ZfsError::SnapshotNotFound => {
            FsError::NotFound.into()
        }
        ZfsError::NotADirectory => FsError::NotADirectory.into(),
        ZfsError::NotARegularFile => FsError::IsADirectory.into(),
        ZfsError::NotASymlink => KernelError::InvalidValue,
        ZfsError::SymlinkLoop => FsError::Loop.into(),
        ZfsError::AlreadyExists => FsError::AlreadyExists.into(),
        ZfsError::DirectoryNotEmpty => FsError::DirectoryNotEmpty.into(),
        ZfsError::OutOfBounds { .. } => FsError::InvalidInput.into(),
        ZfsError::NoSpace => KernelError::NoMemory,
        ZfsError::ReadOnlyDataset => FsError::ReadOnlyFilesystem.into(),
        ZfsError::IoError(_)
        | ZfsError::ChecksumMismatch { .. }
        | ZfsError::BadEckMagic(_)
        | ZfsError::AllDvasFailed
        | ZfsError::NoValidLabel
        | ZfsError::NoValidUberblock
        | ZfsError::RaidzReconstructionFailed => FsError::Io.into(),
        ZfsError::MissingEncryptionKey | ZfsError::MacVerificationFailed => {
            FsError::PermissionDenied.into()
        }
        _ => FsError::InvalidInput.into(),
    }
}

struct BlockCache {
    entries: BTreeMap<u64, [u8; CACHE_BLOCK_SIZE]>,
    order: VecDeque<u64>,
}

impl BlockCache {
    fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&self, block_idx: u64) -> Option<&[u8; CACHE_BLOCK_SIZE]> {
        self.entries.get(&block_idx)
    }

    fn insert(&mut self, block_idx: u64, data: [u8; CACHE_BLOCK_SIZE]) {
        if self.entries.contains_key(&block_idx) {
            return;
        }
        if self.entries.len() >= CACHE_MAX_BLOCKS
            && let Some(oldest) = self.order.pop_front()
        {
            self.entries.remove(&oldest);
        }
        self.entries.insert(block_idx, data);
        self.order.push_back(block_idx);
    }

    fn invalidate_range(&mut self, offset: u64, len: usize) {
        if len == 0 {
            return;
        }
        let start_blk = offset / CACHE_BLOCK_SIZE as u64;
        let end_blk = (offset + len as u64 - 1) / CACHE_BLOCK_SIZE as u64;
        for blk in start_blk..=end_blk {
            self.entries.remove(&blk);
        }
        self.order.retain(|b| !(*b >= start_blk && *b <= end_blk));
    }
}

struct MossZfsBlockAdapter {
    buf: BlockBuffer,
    size_bytes: u64,
    cache: SpinLock<BlockCache>,
}

impl MossZfsBlockAdapter {
    fn new(dev: Box<dyn VfsBlockDevice>) -> Result<Self> {
        let size_bytes = dev.size_bytes().ok_or(KernelError::NotSupported)?;
        Ok(Self {
            buf: BlockBuffer::new(dev),
            size_bytes,
            cache: SpinLock::new(BlockCache::new()),
        })
    }

    fn read_at_inner(&self, offset: u64, out: &mut [u8]) -> core::result::Result<(), ZfsError> {
        let end = offset
            .checked_add(out.len() as u64)
            .ok_or(ZfsError::OutOfBounds {
                offset,
                len: out.len(),
                device_size: self.size_bytes,
            })?;
        if end > self.size_bytes {
            return Err(ZfsError::OutOfBounds {
                offset,
                len: out.len(),
                device_size: self.size_bytes,
            });
        }
        if out.is_empty() {
            return Ok(());
        }

        // Fast cached path for reads inside the aligned 4 KiB window when
        // reading metadata or moderate chunks; larger contiguous reads go
        // straight through `BlockBuffer::read_at`.
        if out.len() <= CACHE_BLOCK_SIZE {
            let mut pos = 0usize;
            let mut cur = offset;
            while pos < out.len() {
                let blk_idx = cur / CACHE_BLOCK_SIZE as u64;
                let in_blk = (cur % CACHE_BLOCK_SIZE as u64) as usize;
                let take = (out.len() - pos).min(CACHE_BLOCK_SIZE - in_blk);
                let blk_off = blk_idx * CACHE_BLOCK_SIZE as u64;
                let blk_avail = (self.size_bytes - blk_off).min(CACHE_BLOCK_SIZE as u64) as usize;

                if let Some(cached) = self.cache.lock_save_irq().get(blk_idx) {
                    out[pos..pos + take].copy_from_slice(&cached[in_blk..in_blk + take]);
                } else {
                    let mut page = [0u8; CACHE_BLOCK_SIZE];
                    poll_sync_block(self.buf.read_at(blk_off, &mut page[..blk_avail]))
                        .map_err(|_| ZfsError::IoError(-5))?;
                    out[pos..pos + take].copy_from_slice(&page[in_blk..in_blk + take]);
                    if blk_avail == CACHE_BLOCK_SIZE {
                        self.cache.lock_save_irq().insert(blk_idx, page);
                    }
                }
                pos += take;
                cur += take as u64;
            }
            return Ok(());
        }

        poll_sync_block(self.buf.read_at(offset, out)).map_err(|_| ZfsError::IoError(-5))
    }
}

type SharedZfsDev = vdev::SharedDev<MossZfsBlockAdapter>;

impl ZfsBlockDevice for MossZfsBlockAdapter {
    fn size(&self) -> u64 {
        self.size_bytes
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> core::result::Result<(), ZfsError> {
        self.read_at_inner(offset, out)
    }
}

impl ZfsBlockDeviceMut for MossZfsBlockAdapter {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> core::result::Result<(), ZfsError> {
        vdev::ZfsBlockDeviceMut::write_at_inner(self, offset, data)
    }

    fn flush(&mut self) -> core::result::Result<(), ZfsError> {
        vdev::ZfsBlockDeviceMut::flush_inner(self)
    }
}

impl vdev::ZfsBlockDeviceMut for MossZfsBlockAdapter {
    fn write_at_inner(&self, offset: u64, data: &[u8]) -> core::result::Result<(), ZfsError> {
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(ZfsError::OutOfBounds {
                offset,
                len: data.len(),
                device_size: self.size_bytes,
            })?;
        if end > self.size_bytes {
            return Err(ZfsError::OutOfBounds {
                offset,
                len: data.len(),
                device_size: self.size_bytes,
            });
        }
        if data.is_empty() {
            return Ok(());
        }

        self.cache
            .lock_save_irq()
            .invalidate_range(offset, data.len());
        poll_sync_block(self.buf.write_at(offset, data)).map_err(|_| ZfsError::IoError(-5))
    }

    fn flush_inner(&self) -> core::result::Result<(), ZfsError> {
        poll_sync_block(self.buf.sync()).map_err(|_| ZfsError::IoError(-5))
    }
}

struct ZfsRwState {
    dataset: OpenedDataset,
    writer: Option<ZfsDatasetWriter<SharedZfsDev, ScalarAccel>>,
    dirty: bool,
}

struct ZfsMountState {
    fs_id: u64,
    pool_name: String,
    dev: SharedZfsDev,
    rw: SpinLock<ZfsRwState>,
}

impl ZfsMountState {
    /// Commits any pending TXG mutations and refreshes the committed `OpenedDataset`
    /// snapshot so subsequent ZPL reads see the newly committed uberblock and blocks.
    fn flush_locked(&self, rw: &mut ZfsRwState) -> Result<()> {
        if !rw.dirty {
            return Ok(());
        }
        // Dirty without a writer means publication failed. Keep sync/read errors
        // sticky until remount: the last barrier may have failed after label I/O.
        let writer = rw.writer.as_mut().ok_or(FsError::InvalidInput)?;
        match writer.commit_and_reopen() {
            Ok(dataset) => rw.dataset = dataset,
            Err(err) => {
                rw.writer = None;
                return Err(zfs_err_to_kernel(err));
            }
        }
        rw.dirty = false;
        Ok(())
    }

    fn flush_if_dirty(&self) -> Result<()> {
        let mut rw = self.rw.lock_save_irq();
        self.flush_locked(&mut rw)
    }

    fn with_zpl<R>(
        &self,
        f: impl FnOnce(&ZplFilesystem<'_, SharedZfsDev>) -> Result<R>,
    ) -> Result<R> {
        let mut rw = self.rw.lock_save_irq();
        self.flush_locked(&mut rw)?;
        let zpl = ZplFilesystem::open(&self.dev, &rw.dataset).map_err(zfs_err_to_kernel)?;
        f(&zpl)
    }

    fn with_writer<R>(
        &self,
        f: impl FnOnce(&mut ZfsDatasetWriter<SharedZfsDev, ScalarAccel>) -> Result<R>,
    ) -> Result<R> {
        let mut rw = self.rw.lock_save_irq();
        let writer = rw
            .writer
            .as_mut()
            .ok_or(KernelError::Fs(FsError::ReadOnlyFilesystem))?;
        let out = f(writer)?;
        rw.dirty = true;
        Ok(out)
    }
}

/// Live mounted OpenZFS filesystem (`ZFS-M3b` / `ZFS-M3c`).
pub struct MossZfsFilesystem {
    state: Arc<ZfsMountState>,
    root_ino: u64,
}

impl MossZfsFilesystem {
    /// Mount an explicitly selected encrypted root dataset read-write using a
    /// TPM2-unsealed [`moss_zfs::SealedRootKey`].
    ///
    /// Fails closed if the dataset is unencrypted, absent, fails key/HMAC
    /// verification, or cannot be opened read-write.
    #[cfg(target_arch = "x86_64")]
    pub fn mount_encrypted_root(
        dev: Box<dyn VfsBlockDevice>,
        fs_id: u64,
        sealed_key: &moss_zfs::SealedRootKey,
    ) -> Result<Arc<Self>> {
        let adapter = SharedZfsDev::Leaf(Arc::new(MossZfsBlockAdapter::new(dev)?));
        Self::mount_encrypted_root_vdev(adapter, fs_id, sealed_key)
    }

    /// Discover and mount an encrypted root dataset from attached NVMe GPT
    /// partitions (then whole namespaces). Mirror members sharing a `pool_guid`
    /// are grouped into a single [`moss_zfs::MirrorVdev`] (supporting both full
    /// multi-disk mirrors and degraded single-disk survival) and never fall back
    /// to an unmirrored single-leaf mount.
    #[cfg(target_arch = "x86_64")]
    pub fn mount_encrypted_root_from_nvme(
        fs_id: u64,
        sealed_key: &moss_zfs::SealedRootKey,
    ) -> Result<(Arc<Self>, Vec<String>)> {
        let dataset_name = sealed_key.dataset();
        let mut mirror_groups: BTreeMap<u64, Vec<(String, MossZfsBlockAdapter)>> = BTreeMap::new();
        let mut single_candidates: Vec<(String, MossZfsBlockAdapter)> = Vec::new();

        for nvme_name in crate::drivers::nvme::nvme_partition_names()
            .into_iter()
            .chain(crate::drivers::nvme::nvme_device_names())
        {
            let Some(blk_dev) = crate::drivers::nvme::nvme_block_device_by_name(&nvme_name) else {
                continue;
            };
            let Ok(adapter) = MossZfsBlockAdapter::new(blk_dev) else {
                continue;
            };
            let Ok(probe) = moss_zfs::probe_vdev(&adapter) else {
                continue;
            };
            let cfg = &probe.best_label().config;
            if !is_filesystem_in_pool(dataset_name, &cfg.name) {
                continue;
            }
            if moss_zfs::is_mirror_label(cfg) {
                mirror_groups
                    .entry(cfg.pool_guid)
                    .or_default()
                    .push((nvme_name, adapter));
            } else {
                single_candidates.push((nvme_name, adapter));
            }
        }

        let mut last_err = None;
        for (pool_guid, members) in mirror_groups {
            let mut names = Vec::with_capacity(members.len());
            let mut devs = Vec::with_capacity(members.len());
            for (name, dev) in members {
                names.push(name);
                devs.push(dev);
            }
            let joined = names.join(",");
            info!("zfs: discovered mirror pool_guid={pool_guid:#018x} members=[{joined}]");
            match SharedZfsDev::open_mirror_discovered(devs)
                .map_err(zfs_err_to_kernel)
                .and_then(|adapter| Self::mount_encrypted_root_vdev(adapter, fs_id, sealed_key))
            {
                Ok(fs) => return Ok((fs, names)),
                Err(e) => last_err = Some(e),
            }
        }

        for (name, dev) in single_candidates {
            let adapter = SharedZfsDev::Leaf(Arc::new(dev));
            match Self::mount_encrypted_root_vdev(adapter, fs_id, sealed_key) {
                Ok(fs) => return Ok((fs, alloc::vec![name])),
                Err(e) => last_err = Some(e),
            }
        }

        Err(last_err.unwrap_or_else(|| FsError::NotFound.into()))
    }

    #[cfg(target_arch = "x86_64")]
    fn mount_encrypted_root_vdev(
        adapter: SharedZfsDev,
        fs_id: u64,
        sealed_key: &moss_zfs::SealedRootKey,
    ) -> Result<Arc<Self>> {
        let dataset_name = sealed_key.dataset();
        let pool = adapter.open_pool().map_err(zfs_err_to_kernel)?;
        let pool_name = String::from(pool.name());
        let txg = pool.txg();
        if !is_filesystem_in_pool(dataset_name, &pool_name) {
            return Err(FsError::NotFound.into());
        }
        let wrapping_key = moss_zfs::verify_encrypted_root_key(&pool, dataset_name, sealed_key)
            .map_err(zfs_err_to_kernel)?;
        let key = DatasetKey::Wrapping(&wrapping_key);
        let dataset = pool
            .open_encrypted_head(dataset_name, key)
            .map_err(zfs_err_to_kernel)?;
        let root_ino = {
            let zpl = ZplFilesystem::open(&adapter, &dataset).map_err(zfs_err_to_kernel)?;
            zpl.root_ino()
        };
        let writer = ZfsDatasetWriter::open_with_key(adapter.clone(), dataset_name, key)
            .map_err(zfs_err_to_kernel)?;
        drop(wrapping_key);

        let mut keys = LOADED_KEYS.lock_save_irq();
        if keys.contains_key(dataset_name) {
            return Err(FsError::AlreadyExists.into());
        }
        keys.insert(
            String::from(dataset_name),
            LoadedKey {
                format: moss_zfs_ioctl::KeyFormat::Raw32,
                bytes: sealed_key.raw_bytes().to_vec(),
                authenticated: true,
            },
        );
        drop(keys);

        if let SharedZfsDev::Mirror(v) = &adapter {
            let v = v.lock_save_irq();
            info!(
                "zfs: mirror children={} healthy={} degraded_mask={:#x}",
                v.child_count(),
                v.healthy_count(),
                v.degraded_mask()
            );
        }
        info!(
            "zfs: mounted encrypted root dataset \"{dataset_name}\" (txg={txg}, root_ino={root_ino}, mode=rw, encryption=aes-gcm)"
        );
        let state = Arc::new(ZfsMountState {
            fs_id,
            pool_name,
            dev: adapter,
            rw: SpinLock::new(ZfsRwState {
                dataset,
                writer: Some(writer),
                dirty: false,
            }),
        });
        MOUNTED_ZFS.lock_save_irq().push(Arc::downgrade(&state));
        Ok(Arc::new(Self { state, root_ino }))
    }

    /// Mount the pool root, or the filesystem `dataset` within the pool.
    ///
    /// An encrypted dataset needs a key loaded with `ZFS_IOC_LOAD_KEY` for it or
    /// its encryption root, and mounts read-write when the pool is writable.
    pub fn mount(
        dev: Box<dyn VfsBlockDevice>,
        fs_id: u64,
        dataset: Option<&str>,
    ) -> Result<Arc<Self>> {
        let adapter = SharedZfsDev::Leaf(Arc::new(MossZfsBlockAdapter::new(dev)?));
        Self::mount_vdev(adapter, fs_id, dataset, false)
    }

    /// With `read_only`, no writer is opened, so nothing writes to the pool.
    fn mount_vdev(
        adapter: SharedZfsDev,
        fs_id: u64,
        dataset: Option<&str>,
        read_only: bool,
    ) -> Result<Arc<Self>> {
        let pool = adapter.open_pool().map_err(zfs_err_to_kernel)?;
        let pool_name = String::from(pool.name());
        let txg = pool.txg();
        let dataset_name = String::from(dataset.unwrap_or(&pool_name));
        if !is_filesystem_in_pool(&dataset_name, &pool_name) {
            return Err(FsError::NotFound.into());
        }
        let loaded_key = loaded_key_for(&dataset_name);
        // Derive the wrapping key once (PBKDF2 for passphrases) and reuse it for
        // both the read-side open and the writer.
        let wrapping_key = match &loaded_key {
            Some((root, k)) => match pool.wrapping_key_for(&dataset_name, k.dataset_key()) {
                Ok(wkey) => {
                    // Only an unwrap of the key root's own DSL crypto key authenticates
                    // it; a descendant may be a separate encryption root.
                    if wkey.is_some() && !k.authenticated && *root == dataset_name {
                        mark_key_authenticated(root, k);
                    }
                    wkey
                }
                Err(err) => {
                    // A key that fails to unwrap the DSL crypto key of the dataset it was
                    // loaded for is wrong for this pool: drop it, as `zfs load-key` would
                    // have refused it. A key loaded for an ancestor may belong to a
                    // different encryption root, so it is kept. Other errors, such as
                    // `InvalidKeyLength` from on-disk crypto metadata (the ioctl already
                    // rejects raw keys that are not 32 bytes), and object-set MAC failures
                    // below point at the data and keep the key too.
                    if matches!(err, ZfsError::MacVerificationFailed)
                        && *root == dataset_name
                        && !k.authenticated
                    {
                        evict_unauthenticated_key(root, k);
                    }
                    return Err(zfs_err_to_kernel(err));
                }
            },
            None => None,
        };
        let key = wrapping_key
            .as_ref()
            .map_or(DatasetKey::None, DatasetKey::Wrapping);
        let dataset = pool
            .open_dataset(&dataset_name, key)
            .map_err(zfs_err_to_kernel)?;
        let root_ino = {
            let zpl = ZplFilesystem::open(&adapter, &dataset).map_err(zfs_err_to_kernel)?;
            zpl.root_ino()
        };
        if let SharedZfsDev::Raidz(v) = &adapter {
            let v = v.lock_save_irq();
            info!(
                "zfs: {:?} width={} degraded_mask={:#x}",
                v.parity(),
                v.dcols(),
                v.degraded_mask()
            );
        }
        if let SharedZfsDev::Mirror(v) = &adapter {
            let v = v.lock_save_irq();
            info!(
                "zfs: mirror children={} healthy={} degraded_mask={:#x}",
                v.child_count(),
                v.healthy_count(),
                v.degraded_mask()
            );
        }
        // Leaf and RAIDZ share the writer. A failed open stays read-only; a
        // later failed publication retires the writer until remount.
        let writer = if read_only {
            None
        } else {
            match ZfsDatasetWriter::open_with_key(adapter.clone(), &dataset_name, key) {
                Ok(w) => Some(w),
                Err(err) => {
                    info!("zfs: dataset \"{dataset_name}\" mounted read-only ({err})");
                    None
                }
            }
        };
        drop(wrapping_key);
        drop(loaded_key);
        let rw_mode = if writer.is_some() { "rw" } else { "ro" };
        let crypt = if dataset.crypt_key.is_some() {
            "aes-gcm"
        } else {
            "off"
        };
        info!(
            "zfs: mounted dataset \"{dataset_name}\" (txg={txg}, root_ino={root_ino}, mode={rw_mode}, encryption={crypt})"
        );

        let state = Arc::new(ZfsMountState {
            fs_id,
            pool_name,
            dev: adapter,
            rw: SpinLock::new(ZfsRwState {
                dataset,
                writer,
                dirty: false,
            }),
        });
        MOUNTED_ZFS.lock_save_irq().push(Arc::downgrade(&state));

        Ok(Arc::new(Self { state, root_ino }))
    }
}

impl Drop for MossZfsFilesystem {
    fn drop(&mut self) {
        if let Err(err) = self.state.flush_if_dirty() {
            warn!("zfs: failed to flush dirty TXG on drop: {err}");
        }
    }
}

#[async_trait]
impl Filesystem for MossZfsFilesystem {
    async fn root_inode(&self) -> Result<Arc<dyn Inode>> {
        Ok(Arc::new(MossZfsInode::new(
            Arc::clone(&self.state),
            self.root_ino,
            None,
        )))
    }

    fn id(&self) -> u64 {
        self.state.fs_id
    }

    fn magic(&self) -> u64 {
        ZFS_SUPER_MAGIC
    }

    async fn statfs(&self) -> Result<FilesystemStats> {
        let total_blocks = self.state.dev.size() / CACHE_BLOCK_SIZE as u64;
        let free_blocks = self
            .state
            .rw
            .lock_save_irq()
            .writer
            .as_ref()
            .map(|w| w.allocator().total_free_bytes() / CACHE_BLOCK_SIZE as u64);
        let read_only = free_blocks.is_none();
        let free_blocks = free_blocks.unwrap_or(0);
        Ok(FilesystemStats {
            magic: ZFS_SUPER_MAGIC,
            id: self.state.fs_id,
            block_size: CACHE_BLOCK_SIZE as u64,
            blocks: total_blocks,
            blocks_free: free_blocks,
            blocks_available: free_blocks,
            files: 0,
            files_free: 0,
            name_length: 255,
            fragment_size: CACHE_BLOCK_SIZE as u64,
            flags: u64::from(read_only), // ST_RDONLY
        })
    }

    async fn sync(&self) -> Result<()> {
        self.state.flush_if_dirty()
    }
}

fn zpl_type_to_vfs(st: &ZplStat) -> FileType {
    match st.node_type {
        ZplNodeType::Directory => FileType::Directory,
        ZplNodeType::Symlink => FileType::Symlink,
        ZplNodeType::Fifo => FileType::Fifo,
        ZplNodeType::Socket => FileType::Socket,
        ZplNodeType::CharDevice => FileType::CharDevice(CharDevDescriptor {
            major: (st.rdev >> 8) & 0xfff,
            minor: st.rdev & 0xff,
        }),
        ZplNodeType::BlockDevice => FileType::BlockDevice(CharDevDescriptor {
            major: (st.rdev >> 8) & 0xfff,
            minor: st.rdev & 0xff,
        }),
        _ => FileType::File,
    }
}

fn zpl_dtype_to_vfs(d_type: u8) -> FileType {
    match d_type {
        moss_zfs::DT_DIR => FileType::Directory,
        moss_zfs::DT_LNK => FileType::Symlink,
        moss_zfs::DT_FIFO => FileType::Fifo,
        moss_zfs::DT_SOCK => FileType::Socket,
        moss_zfs::DT_CHR => FileType::CharDevice(CharDevDescriptor { major: 0, minor: 0 }),
        moss_zfs::DT_BLK => FileType::BlockDevice(CharDevDescriptor { major: 0, minor: 0 }),
        _ => FileType::File,
    }
}

fn zfs_time(ts: [u64; 2]) -> Duration {
    Duration::new(ts[0], ts[1].min(999_999_999) as u32)
}

/// VFS `Inode` adapter backed by an OpenZFS ZPL object ID.
pub struct MossZfsInode {
    state: Arc<ZfsMountState>,
    ino: AtomicU64,
    parent_and_name: SpinLock<Option<(u64, String)>>,
}

impl MossZfsInode {
    fn new(state: Arc<ZfsMountState>, ino: u64, parent_and_name: Option<(u64, String)>) -> Self {
        Self {
            state,
            ino: AtomicU64::new(ino),
            parent_and_name: SpinLock::new(parent_and_name),
        }
    }

    fn ino(&self) -> u64 {
        self.ino.load(Ordering::Acquire)
    }
}

#[async_trait]
impl Inode for MossZfsInode {
    fn id(&self) -> InodeId {
        InodeId::from_fsid_and_inodeid(self.state.fs_id, self.ino())
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let ino = self.ino();
        self.state
            .with_zpl(|zpl| zpl.read_file(ino, offset, buf).map_err(zfs_err_to_kernel))
    }

    async fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
        let ino = self.ino();
        self.state.with_writer(|writer| {
            writer
                .write_file(ino, offset, buf)
                .map_err(zfs_err_to_kernel)?;
            Ok(buf.len())
        })
    }

    async fn truncate(&self, size: u64) -> Result<()> {
        let ino = self.ino();
        let mut rw = self.state.rw.lock_save_irq();
        // Flush any staged TXGs before inspecting committed size or performing a
        // destructive unlink+recreate shrink so rollback has a clean on-disk anchor.
        self.state.flush_locked(&mut rw)?;

        let st = {
            let zpl =
                ZplFilesystem::open(&self.state.dev, &rw.dataset).map_err(zfs_err_to_kernel)?;
            zpl.stat(ino).map_err(zfs_err_to_kernel)?
        };
        if st.node_type != ZplNodeType::RegularFile {
            return Err(FsError::IsADirectory.into());
        }
        if size == st.size {
            return Ok(());
        }
        if size > st.size {
            let add_bytes = size - st.size;
            let writer = rw
                .writer
                .as_mut()
                .ok_or(KernelError::Fs(FsError::ReadOnlyFilesystem))?;
            if add_bytes > writer.allocator().total_free_bytes() {
                return Err(KernelError::NoMemory);
            }
            let mut pos = st.size;
            let zeros = vec![0u8; TRUNCATE_ZERO_CHUNK];
            while pos < size {
                let take = ((size - pos) as usize).min(TRUNCATE_ZERO_CHUNK);
                writer
                    .write_file(ino, pos, &zeros[..take])
                    .map_err(zfs_err_to_kernel)?;
                pos += take as u64;
            }
            rw.dirty = true;
            return Ok(());
        }

        // `ZfsDatasetWriter` does not shrink dnode size in place; replace the
        // regular file in its parent directory and preserve its leading bytes.
        let parent_name = self.parent_and_name.lock_save_irq().clone();
        let Some((parent_ino, name)) = parent_name else {
            return Err(KernelError::NotSupported);
        };
        let keep_len = usize::try_from(size).map_err(|_| KernelError::InvalidValue)?;
        if keep_len > MAX_ZFS_TRUNCATE_KEEP_BYTES {
            return Err(KernelError::NoMemory);
        }

        let mut kept = vec![0u8; keep_len];
        {
            let zpl =
                ZplFilesystem::open(&self.state.dev, &rw.dataset).map_err(zfs_err_to_kernel)?;
            // Guard against cached `(parent_ino, name)` becoming stale after a
            // rename so `truncate` never unlinks an unrelated replacement entry.
            let current = zpl.lookup(parent_ino, &name).map_err(zfs_err_to_kernel)?;
            if current.ino != ino {
                return Err(FsError::NotFound.into());
            }
            let mut read_off = 0usize;
            while read_off < keep_len {
                let n = zpl
                    .read_file(ino, read_off as u64, &mut kept[read_off..])
                    .map_err(zfs_err_to_kernel)?;
                if n == 0 {
                    break;
                }
                read_off += n;
            }
        }

        let writer = rw
            .writer
            .as_mut()
            .ok_or(KernelError::Fs(FsError::ReadOnlyFilesystem))?;
        writer
            .unlink(parent_ino, &name)
            .map_err(zfs_err_to_kernel)?;
        match writer.create_file(
            parent_ino,
            &name,
            st.mode & 0o7777,
            u64::from(st.uid),
            u64::from(st.gid),
            &kept,
        ) {
            Ok(new_ino) => {
                rw.dirty = true;
                self.ino.store(new_ino, Ordering::Release);
                Ok(())
            }
            Err(err) => {
                // Roll back the staged `unlink` by reloading the writer from the
                // last committed uberblock (`flush_locked` succeeded above).
                rw.writer =
                    ZfsDatasetWriter::open(self.state.dev.clone(), &self.state.pool_name).ok();
                rw.dirty = false;
                Err(zfs_err_to_kernel(err))
            }
        }
    }

    async fn getattr(&self) -> Result<FileAttr> {
        let ino = self.ino();
        let st = self
            .state
            .with_zpl(|zpl| zpl.stat(ino).map_err(zfs_err_to_kernel))?;
        Ok(FileAttr {
            id: self.id(),
            size: st.size,
            block_size: st.block_size.max(512),
            blocks: st.size.div_ceil(512),
            atime: zfs_time(st.atime),
            btime: zfs_time(st.crtime),
            mtime: zfs_time(st.mtime),
            ctime: zfs_time(st.ctime),
            file_type: zpl_type_to_vfs(&st),
            permissions: FilePermissions::from_bits_truncate(st.mode as u16),
            nlinks: st.nlink as u32,
            uid: Uid::new(st.uid),
            gid: Gid::new(st.gid),
        })
    }

    async fn getxattr(&self, name: &str) -> Result<Vec<u8>> {
        let ino = self.ino();
        self.state.with_zpl(
            |zpl| match zpl.get_xattr(ino, name).map_err(zfs_err_to_kernel)? {
                Some(val) => Ok(val),
                None => Err(FsError::NotFound.into()),
            },
        )
    }

    async fn listxattr(&self) -> Result<Vec<String>> {
        let ino = self.ino();
        self.state
            .with_zpl(|zpl| zpl.list_xattrs(ino).map_err(zfs_err_to_kernel))
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        let parent_ino = self.ino();
        let child_ino = self.state.with_zpl(|zpl| {
            let entry = zpl.lookup(parent_ino, name).map_err(zfs_err_to_kernel)?;
            Ok(entry.ino)
        })?;
        Ok(Arc::new(MossZfsInode::new(
            Arc::clone(&self.state),
            child_ino,
            Some((parent_ino, String::from(name))),
        )))
    }

    async fn create(
        &self,
        name: &str,
        file_type: FileType,
        permissions: FilePermissions,
        _time: Option<Duration>,
    ) -> Result<Arc<dyn Inode>> {
        let parent_ino = self.ino();
        let mode_perms = u32::from(permissions.bits() & 0o7777);
        let child_ino = self.state.with_writer(|writer| match file_type {
            FileType::File => writer
                .create_file(parent_ino, name, mode_perms, 0, 0, &[])
                .map_err(zfs_err_to_kernel),
            FileType::Directory => writer
                .create_dir(parent_ino, name, mode_perms, 0, 0)
                .map_err(zfs_err_to_kernel),
            _ => Err(KernelError::NotSupported),
        })?;
        Ok(Arc::new(MossZfsInode::new(
            Arc::clone(&self.state),
            child_ino,
            Some((parent_ino, String::from(name))),
        )))
    }

    async fn unlink(&self, name: &str) -> Result<()> {
        let parent_ino = self.ino();
        self.state.with_writer(|writer| {
            writer.unlink(parent_ino, name).map_err(zfs_err_to_kernel)?;
            Ok(())
        })
    }

    async fn rename_from(
        &self,
        old_parent: Arc<dyn Inode>,
        old_name: &str,
        new_name: &str,
        no_replace: bool,
    ) -> Result<()> {
        let old_zfs = old_parent
            .as_any()
            .downcast_ref::<MossZfsInode>()
            .ok_or(KernelError::Fs(FsError::InvalidInput))?;
        if self.state.fs_id != old_zfs.state.fs_id {
            return Err(FsError::InvalidInput.into());
        }
        let old_parent_ino = old_zfs.ino();
        let new_parent_ino = self.ino();
        let mut rw = self.state.rw.lock_save_irq();
        self.state.flush_locked(&mut rw)?;
        if no_replace {
            let zpl =
                ZplFilesystem::open(&self.state.dev, &rw.dataset).map_err(zfs_err_to_kernel)?;
            if zpl.lookup(new_parent_ino, new_name).is_ok() {
                return Err(FsError::AlreadyExists.into());
            }
        }
        let writer = rw
            .writer
            .as_mut()
            .ok_or(KernelError::Fs(FsError::ReadOnlyFilesystem))?;
        writer
            .rename(old_parent_ino, old_name, new_parent_ino, new_name)
            .map_err(zfs_err_to_kernel)?;
        rw.dirty = true;
        Ok(())
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let ino = self.ino();
        let all = self.state.with_zpl(|zpl| {
            let st = zpl.stat(ino).map_err(zfs_err_to_kernel)?;
            if st.node_type != ZplNodeType::Directory {
                return Err(FsError::NotADirectory.into());
            }
            let parent_ino = if st.parent == 0 {
                zpl.root_ino()
            } else {
                st.parent
            };

            let entries_raw = zpl.readdir(ino).map_err(zfs_err_to_kernel)?;
            let mut all = Vec::with_capacity(entries_raw.len() + 2);
            all.push(Dirent::new(
                String::from("."),
                InodeId::from_fsid_and_inodeid(self.state.fs_id, ino),
                FileType::Directory,
                1,
            ));
            all.push(Dirent::new(
                String::from(".."),
                InodeId::from_fsid_and_inodeid(self.state.fs_id, parent_ino),
                FileType::Directory,
                2,
            ));
            for (idx, entry) in entries_raw.into_iter().enumerate() {
                all.push(Dirent::new(
                    entry.name,
                    InodeId::from_fsid_and_inodeid(self.state.fs_id, entry.ino),
                    zpl_dtype_to_vfs(entry.d_type),
                    (idx + 3) as u64,
                ));
            }
            Ok(all)
        })?;
        Ok(Box::new(SimpleDirStream::new(all, start_offset)))
    }

    async fn readlink(&self) -> Result<PathBuf> {
        let ino = self.ino();
        let target = self
            .state
            .with_zpl(|zpl| zpl.readlink(ino).map_err(zfs_err_to_kernel))?;
        Ok(PathBuf::from(target))
    }

    async fn datasync(&self) -> Result<()> {
        self.state.flush_if_dirty()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Filesystem driver registration for `"zfs"`.
pub struct ZfsDriver;

impl ZfsDriver {
    pub fn new() -> Self {
        Self
    }
}

impl Driver for ZfsDriver {
    fn name(&self) -> &'static str {
        "zfs"
    }

    fn as_filesystem_driver(self: Arc<Self>) -> Option<Arc<dyn FilesystemDriver>> {
        Some(self)
    }
}

#[async_trait]
impl FilesystemDriver for ZfsDriver {
    /// `options` is a comma-separated list accepting an optional `raidz:` source,
    /// an optional `ro` flag (in either order with `raidz:`), and an optional
    /// `dataset=<pool/fs>`. Duplicate, empty, and unknown options are rejected
    /// rather than ignored.
    async fn construct_with_options(
        &self,
        fs_id: u64,
        device: Option<Box<dyn VfsBlockDevice>>,
        options: Option<&str>,
    ) -> Result<Arc<dyn Filesystem>> {
        let opts = parse_zfs_mount_options(options.unwrap_or(""))?;
        let Some(source) = opts.source else {
            let dev = device.ok_or(KernelError::InvalidValue)?;
            let adapter = SharedZfsDev::Leaf(Arc::new(MossZfsBlockAdapter::new(dev)?));
            return Ok(MossZfsFilesystem::mount_vdev(
                adapter,
                fs_id,
                opts.dataset,
                opts.read_only,
            )?);
        };
        Self::construct_raidz(fs_id, source, opts.dataset, opts.read_only)
    }

    async fn construct(
        &self,
        fs_id: u64,
        device: Option<Box<dyn VfsBlockDevice>>,
    ) -> Result<Arc<dyn Filesystem>> {
        match device {
            Some(dev) => Ok(MossZfsFilesystem::mount(dev, fs_id, None)?),
            None => {
                warn!("Could not mount zfs with no block device");
                Err(KernelError::InvalidValue)
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ZfsMountOptions<'a> {
    source: Option<&'a str>,
    dataset: Option<&'a str>,
    read_only: bool,
}

/// Parses comma-separated ZFS mount options.
///
/// Accepts at most one `raidz:...` source, at most one `ro` flag (in either
/// order, e.g. `raidz:...,ro,...` or `ro,raidz:...,...`), and at most one
/// non-empty `dataset=<pool/fs>`. Duplicate, empty, or unknown options are
/// rejected with `KernelError::OpNotSupported`.
fn parse_zfs_mount_options(options: &str) -> Result<ZfsMountOptions<'_>> {
    let mut opts = ZfsMountOptions {
        source: None,
        dataset: None,
        read_only: false,
    };
    if options.is_empty() {
        return Ok(opts);
    }
    for opt in options.split(',') {
        if opt.starts_with("raidz:") && opts.source.is_none() {
            opts.source = Some(opt);
        } else if opt == "ro" && !opts.read_only {
            opts.read_only = true;
        } else if let Some(name) = opt.strip_prefix("dataset=")
            && opts.dataset.is_none()
            && !name.is_empty()
        {
            opts.dataset = Some(name);
        } else {
            return Err(KernelError::OpNotSupported);
        }
    }
    Ok(opts)
}

impl ZfsDriver {
    #[cfg(target_arch = "x86_64")]
    fn construct_raidz(
        fs_id: u64,
        source: &str,
        dataset: Option<&str>,
        read_only: bool,
    ) -> Result<Arc<dyn Filesystem>> {
        let adapter = SharedZfsDev::open_raidz(source, |name| {
            let dev = match name.strip_prefix("/dev/").unwrap_or(name) {
                "nvme0n1" => crate::drivers::nvme::primary_nvme_block_device(),
                _ => crate::drivers::virtio::block_device_by_name(name),
            }?;
            MossZfsBlockAdapter::new(dev).ok()
        })
        .map_err(zfs_err_to_kernel)?;
        Ok(MossZfsFilesystem::mount_vdev(
            adapter, fs_id, dataset, read_only,
        )?)
    }

    /// RAIDZ sources name block devices that only the x86_64 build can look up,
    /// so on other architectures the source never resolves to a device.
    #[cfg(not(target_arch = "x86_64"))]
    fn construct_raidz(
        _fs_id: u64,
        _source: &str,
        _dataset: Option<&str>,
        _read_only: bool,
    ) -> Result<Arc<dyn Filesystem>> {
        Err(KernelError::InvalidValue)
    }
}

#[cfg(test)]
mod tests {
    use super::{ZfsMountOptions, parse_zfs_mount_options, zfs_err_to_kernel};
    use libkernel::error::{
        FsError, KernelError,
        syscall_error::{
            EACCES, EEXIST, EINVAL, EIO, EISDIR, ELOOP, ENOENT, ENOMEM, ENOTDIR, ENOTEMPTY, EROFS,
            kern_err_to_syscall,
        },
    };
    use moss_macros::ktest;
    use moss_zfs::ZfsError;

    #[ktest]
    fn parse_zfs_mount_options_accepts_raidz_ro_and_dataset() {
        assert_eq!(
            parse_zfs_mount_options(""),
            Ok(ZfsMountOptions {
                source: None,
                dataset: None,
                read_only: false,
            })
        );
        assert_eq!(
            parse_zfs_mount_options("ro"),
            Ok(ZfsMountOptions {
                source: None,
                dataset: None,
                read_only: true,
            })
        );
        assert_eq!(
            parse_zfs_mount_options("raidz:vdb:vdc:vdd"),
            Ok(ZfsMountOptions {
                source: Some("raidz:vdb:vdc:vdd"),
                dataset: None,
                read_only: false,
            })
        );
        assert_eq!(
            parse_zfs_mount_options("raidz:vdb:vdc:vdd,ro"),
            Ok(ZfsMountOptions {
                source: Some("raidz:vdb:vdc:vdd"),
                dataset: None,
                read_only: true,
            })
        );
        assert_eq!(
            parse_zfs_mount_options("ro,raidz:vdb:vdc:vdd"),
            Ok(ZfsMountOptions {
                source: Some("raidz:vdb:vdc:vdd"),
                dataset: None,
                read_only: true,
            })
        );
        for opts in [
            "raidz:vdb:vdc:vdd,ro,dataset=pool/fs",
            "ro,raidz:vdb:vdc:vdd,dataset=pool/fs",
            "raidz:vdb:vdc:vdd,dataset=pool/fs,ro",
            "ro,dataset=pool/fs,raidz:vdb:vdc:vdd",
        ] {
            assert_eq!(
                parse_zfs_mount_options(opts),
                Ok(ZfsMountOptions {
                    source: Some("raidz:vdb:vdc:vdd"),
                    dataset: Some("pool/fs"),
                    read_only: true,
                })
            );
        }
    }

    #[ktest]
    fn parse_zfs_mount_options_rejects_duplicates_and_invalid() {
        for opts in [
            "ro,ro",
            "raidz:vdb:vdc,ro,ro",
            "raidz:vdb:vdc,raidz:vdd:vde",
            "ro,raidz:vdb:vdc,raidz:vdd:vde",
            "dataset=pool/a,dataset=pool/b",
            "dataset=",
            "raidz:vdb:vdc,ro,dataset=",
            "raidz:vdb:vdc,ro,",
            ",raidz:vdb:vdc",
            "rw",
            "raidz:vdb:vdc,rw",
            "raidz:vdb:vdc,ro,unknown=1",
        ] {
            assert_eq!(
                parse_zfs_mount_options(opts),
                Err(KernelError::OpNotSupported)
            );
        }
    }

    #[ktest]
    fn zfs_err_to_kernel_maps_io_and_checksum_errors_to_eio() {
        let io_cases = [
            ZfsError::IoError(-5),
            ZfsError::ChecksumMismatch {
                expected: [1, 2, 3, 4],
                actual: [5, 6, 7, 8],
            },
            ZfsError::BadEckMagic(0),
            ZfsError::AllDvasFailed,
            ZfsError::NoValidLabel,
            ZfsError::NoValidUberblock,
            ZfsError::RaidzReconstructionFailed,
        ];
        for err in io_cases {
            let mapped = zfs_err_to_kernel(err);
            assert_eq!(mapped, KernelError::Fs(FsError::Io));
            assert_eq!(kern_err_to_syscall(mapped), EIO);
        }

        let unchanged_cases = [
            (ZfsError::PathNotFound, ENOENT),
            (ZfsError::DatasetNotFound, ENOENT),
            (ZfsError::SnapshotNotFound, ENOENT),
            (ZfsError::NotADirectory, ENOTDIR),
            (ZfsError::NotARegularFile, EISDIR),
            (ZfsError::NotASymlink, EINVAL),
            (ZfsError::SymlinkLoop, ELOOP),
            (ZfsError::AlreadyExists, EEXIST),
            (ZfsError::DirectoryNotEmpty, ENOTEMPTY),
            (
                ZfsError::OutOfBounds {
                    offset: 0,
                    len: 1,
                    device_size: 0,
                },
                EINVAL,
            ),
            (ZfsError::NoSpace, ENOMEM),
            (ZfsError::ReadOnlyDataset, EROFS),
            (ZfsError::MissingEncryptionKey, EACCES),
            (ZfsError::MacVerificationFailed, EACCES),
            (ZfsError::InvalidAshift(3), EINVAL),
        ];
        for (err, expected_errno) in unchanged_cases {
            assert_eq!(kern_err_to_syscall(zfs_err_to_kernel(err)), expected_errno);
        }
    }

    #[ktest]
    fn p0_mutating_ioctl_status_rules_enforce_ro_and_busy() {
        use super::classify_pool_destroy_status;
        use moss_zfs_ioctl::ReplyStatus;

        assert_eq!(
            classify_pool_destroy_status(true, false),
            ReplyStatus::ReadOnly
        );
        assert_eq!(
            classify_pool_destroy_status(true, true),
            ReplyStatus::ReadOnly
        );
        assert_eq!(
            classify_pool_destroy_status(false, false),
            ReplyStatus::Busy
        );
        assert_eq!(
            classify_pool_destroy_status(false, true),
            ReplyStatus::NotSupported
        );
        assert!(super::exact_pool_name_matches("tank", "tank"));
        assert!(!super::exact_pool_name_matches("tank", ""));
        assert!(!super::exact_pool_name_matches("tank", "tank/foo"));
        assert!(!super::exact_pool_name_matches("tank", "tank@snap"));
        assert!(!super::exact_pool_name_matches("tank", "tank2"));
    }
}
