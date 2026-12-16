//! OpenZFS (`Moss-ZFS`) VFS filesystem driver (`ZFS-M3b`).
//!
//! Bridges `moss-zfs`'s `#![no_std]` + `#![forbid(unsafe_code)]` pool/DMU/ZPL
//! stack to Moss's `libkernel::fs::{Filesystem, Inode, BlockDevice}` VFS
//! traits, enabling live kernel mounting of OpenZFS pools (`--rootfs=zfs`,
//! `mount -t zfs`, `--automount=/zfs,zfs`, and secondary ZFS disk auto-mount).

use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    string::String,
    sync::Arc,
    vec::Vec,
};
use async_trait::async_trait;
use core::{
    any::Any,
    future::Future,
    task::{Context, Poll, RawWaker, RawWakerVTable, Waker},
    time::Duration,
};
use libkernel::{
    driver::CharDevDescriptor,
    error::{FsError, IoError, KernelError, Result},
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
    BlockDevice as ZfsBlockDevice, DatasetKey, OpenedDataset, ZfsError, ZfsPool, ZplFilesystem,
    ZplNodeType, ZplStat,
};

use crate::{drivers::Driver, fs::FilesystemDriver, sync::SpinLock};

/// Linux `ZFS_SUPER_MAGIC` (`statfs(2)`).
pub const ZFS_SUPER_MAGIC: u64 = 0x2FC1_2FC1;

const CACHE_BLOCK_SIZE: usize = 4096;
const CACHE_MAX_BLOCKS: usize = 256;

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
        ZfsError::OutOfBounds { .. } => IoError::OutOfBounds.into(),
        ZfsError::NoSpace => KernelError::NoMemory,
        ZfsError::ReadOnlyDataset => FsError::PermissionDenied.into(),
        ZfsError::MissingEncryptionKey | ZfsError::MacVerificationFailed => {
            FsError::PermissionDenied.into()
        }
        _ => FsError::InvalidFs.into(),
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
}

impl ZfsBlockDevice for MossZfsBlockAdapter {
    fn size(&self) -> u64 {
        self.size_bytes
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> core::result::Result<(), ZfsError> {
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

struct ZfsMountState {
    fs_id: u64,
    pool: ZfsPool<MossZfsBlockAdapter>,
    dataset: OpenedDataset,
}

impl ZfsMountState {
    fn zpl(&self) -> Result<ZplFilesystem<'_, MossZfsBlockAdapter>> {
        ZplFilesystem::open(self.pool.device(), &self.dataset).map_err(zfs_err_to_kernel)
    }
}

/// Live mounted OpenZFS filesystem (`ZFS-M3b`).
pub struct MossZfsFilesystem {
    state: Arc<ZfsMountState>,
    root_ino: u64,
}

impl MossZfsFilesystem {
    /// Opens an OpenZFS pool on `dev` and mounts its root dataset via ZPL.
    pub fn mount(dev: Box<dyn VfsBlockDevice>, fs_id: u64) -> Result<Arc<Self>> {
        let adapter = MossZfsBlockAdapter::new(dev)?;
        let pool = ZfsPool::open(adapter).map_err(zfs_err_to_kernel)?;
        let pool_name = String::from(pool.name());
        let txg = pool.txg();
        let dataset = pool
            .open_dataset(&pool_name, DatasetKey::None)
            .map_err(zfs_err_to_kernel)?;
        let root_ino = {
            let zpl = ZplFilesystem::open(pool.device(), &dataset).map_err(zfs_err_to_kernel)?;
            zpl.root_ino()
        };
        info!("zfs: mounted pool \"{pool_name}\" (txg={txg}, root_ino={root_ino})");
        Ok(Arc::new(Self {
            state: Arc::new(ZfsMountState {
                fs_id,
                pool,
                dataset,
            }),
            root_ino,
        }))
    }
}

#[async_trait]
impl Filesystem for MossZfsFilesystem {
    async fn root_inode(&self) -> Result<Arc<dyn Inode>> {
        Ok(Arc::new(MossZfsInode {
            state: Arc::clone(&self.state),
            ino: self.root_ino,
        }))
    }

    fn id(&self) -> u64 {
        self.state.fs_id
    }

    fn magic(&self) -> u64 {
        ZFS_SUPER_MAGIC
    }

    async fn statfs(&self) -> Result<FilesystemStats> {
        let total_blocks = self.state.pool.device().size() / CACHE_BLOCK_SIZE as u64;
        Ok(FilesystemStats {
            magic: ZFS_SUPER_MAGIC,
            id: self.state.fs_id,
            block_size: CACHE_BLOCK_SIZE as u64,
            blocks: total_blocks,
            blocks_free: 0,
            blocks_available: 0,
            files: 0,
            files_free: 0,
            name_length: 255,
            fragment_size: CACHE_BLOCK_SIZE as u64,
            flags: 0,
        })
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
    ino: u64,
}

#[async_trait]
impl Inode for MossZfsInode {
    fn id(&self) -> InodeId {
        InodeId::from_fsid_and_inodeid(self.state.fs_id, self.ino)
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let zpl = self.state.zpl()?;
        zpl.read_file(self.ino, offset, buf)
            .map_err(zfs_err_to_kernel)
    }

    async fn getattr(&self) -> Result<FileAttr> {
        let zpl = self.state.zpl()?;
        let st = zpl.stat(self.ino).map_err(zfs_err_to_kernel)?;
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
        let zpl = self.state.zpl()?;
        match zpl.get_xattr(self.ino, name).map_err(zfs_err_to_kernel)? {
            Some(val) => Ok(val),
            None => Err(FsError::NotFound.into()),
        }
    }

    async fn listxattr(&self) -> Result<Vec<String>> {
        let zpl = self.state.zpl()?;
        zpl.list_xattrs(self.ino).map_err(zfs_err_to_kernel)
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        let zpl = self.state.zpl()?;
        let entry = zpl.lookup(self.ino, name).map_err(zfs_err_to_kernel)?;
        Ok(Arc::new(MossZfsInode {
            state: Arc::clone(&self.state),
            ino: entry.ino,
        }))
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let zpl = self.state.zpl()?;
        let st = zpl.stat(self.ino).map_err(zfs_err_to_kernel)?;
        if st.node_type != ZplNodeType::Directory {
            return Err(FsError::NotADirectory.into());
        }
        let parent_ino = if st.parent == 0 {
            zpl.root_ino()
        } else {
            st.parent
        };

        let entries_raw = zpl.readdir(self.ino).map_err(zfs_err_to_kernel)?;
        let mut all = Vec::with_capacity(entries_raw.len() + 2);
        all.push(Dirent::new(
            String::from("."),
            InodeId::from_fsid_and_inodeid(self.state.fs_id, self.ino),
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
        Ok(Box::new(SimpleDirStream::new(all, start_offset)))
    }

    async fn readlink(&self) -> Result<PathBuf> {
        let zpl = self.state.zpl()?;
        let target = zpl.readlink(self.ino).map_err(zfs_err_to_kernel)?;
        Ok(PathBuf::from(target))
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
    async fn construct(
        &self,
        fs_id: u64,
        device: Option<Box<dyn VfsBlockDevice>>,
    ) -> Result<Arc<dyn Filesystem>> {
        match device {
            Some(dev) => Ok(MossZfsFilesystem::mount(dev, fs_id)?),
            None => {
                warn!("Could not mount zfs with no block device");
                Err(KernelError::InvalidValue)
            }
        }
    }
}
