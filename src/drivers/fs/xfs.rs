//! Pure-safe read-only XFS VFS driver backed by [`libkernel_dm_crypt::xfs`].
//!
//! Validates the XFS v4/v5 superblock (`XFSB`), loads inodes (`di_crc`,
//! `di_ino`, `di_uuid` on v3), resolves data-fork extents (zero-filling
//! unwritten preallocated extents and sparse holes), iterates shortform
//! directories, and reads inline symlinks. All mutating operations fail closed
//! with [`KernelError::ReadOnlyFilesystem`].

#![forbid(unsafe_code)]

use alloc::{boxed::Box, string::String, sync::Arc, vec, vec::Vec};
use async_trait::async_trait;
use core::{any::Any, time::Duration};
use libkernel::{
    error::{FsError, KernelError, Result},
    fs::{
        BlockDevice, DirStream, Dirent, FileType, Filesystem, Inode, InodeId,
        attr::{FileAttr, FilePermissions},
        pathbuf::PathBuf,
        stats::FilesystemStats,
    },
    proc::ids::{Gid, Uid},
};
use libkernel_dm_crypt::{
    BlockDirIter, SfDirIter, XFS_BTREE_MAXLEVELS, XFS_SB_FEAT_INCOMPAT_FTYPE, XFS_SB_MAGIC,
    XfsBmbtBlock, XfsBmdrRoot, XfsError, XfsInoFormat, XfsInode, XfsSuperblock,
    fsblock_to_byte_offset, inode_to_byte_offset, lookup_extent_in_fork,
};
use log::warn;

use crate::{drivers::Driver, fs::FilesystemDriver};

/// Maps [`XfsError`] into [`KernelError`].
fn map_xfs_err(err: XfsError) -> KernelError {
    match err {
        XfsError::BufferTooShort
        | XfsError::InvalidMagic
        | XfsError::UnsupportedVersion
        | XfsError::InvalidSectorSize
        | XfsError::InvalidBlockSize
        | XfsError::InvalidGeometry
        | XfsError::InvalidAgGeometry
        | XfsError::InvalidCounters
        | XfsError::InvalidBtree
        | XfsError::InvalidAgfl
        | XfsError::ChecksumMismatch
        | XfsError::UuidMismatch
        | XfsError::BoundsOverflow => KernelError::InvalidValue,
    }
}

/// Filesystem driver registering `"xfs"` with the kernel driver manager.
pub struct XfsFsDriver;

impl XfsFsDriver {
    /// Creates a new read-only XFS filesystem driver.
    pub fn new() -> Self {
        Self
    }
}

impl Default for XfsFsDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl Driver for XfsFsDriver {
    fn name(&self) -> &'static str {
        "xfs"
    }

    fn as_filesystem_driver(self: Arc<Self>) -> Option<Arc<dyn FilesystemDriver>> {
        Some(self)
    }
}

#[async_trait]
impl FilesystemDriver for XfsFsDriver {
    async fn construct(
        &self,
        fs_id: u64,
        device: Option<Box<dyn BlockDevice>>,
    ) -> Result<Arc<dyn Filesystem>> {
        let Some(dev) = device else {
            warn!("Could not mount xfs with no block device");
            return Err(KernelError::InvalidValue);
        };
        let fs = XfsFilesystem::mount(dev, fs_id).await?;
        Ok(Arc::new(fs))
    }
}

/// Mounted read-only XFS filesystem instance.
pub struct XfsFilesystem {
    dev: Arc<dyn BlockDevice>,
    sb: XfsSuperblock,
    fs_id: u64,
}

impl XfsFilesystem {
    /// Reads and validates the XFS superblock at byte offset `0`.
    pub async fn mount(dev: Box<dyn BlockDevice>, fs_id: u64) -> Result<Self> {
        let dev: Arc<dyn BlockDevice> = Arc::from(dev);
        let blk_sz = dev.block_size();
        if blk_sz == 0 {
            return Err(KernelError::InvalidValue);
        }
        let read_len = core::cmp::max(blk_sz, 512).next_multiple_of(blk_sz);
        let mut buf = vec![0u8; read_len];
        dev.read(0, &mut buf).await?;
        let sb = XfsSuperblock::parse_and_verify(&buf).map_err(map_xfs_err)?;
        Ok(Self { dev, sb, fs_id })
    }

    /// Reads raw bytes spanning `[byte_off, byte_off + out.len())` from the
    /// underlying block device using aligned block reads.
    async fn read_bytes(&self, byte_off: u64, out: &mut [u8]) -> Result<()> {
        if out.is_empty() {
            return Ok(());
        }
        let blk_sz = self.dev.block_size() as u64;
        let first_blk = byte_off / blk_sz;
        let end_byte = byte_off
            .checked_add(out.len() as u64)
            .ok_or(KernelError::InvalidValue)?;
        let last_blk = end_byte.div_ceil(blk_sz);
        let num_blks = last_blk.saturating_sub(first_blk);
        let aligned_len = usize::try_from(
            num_blks
                .checked_mul(blk_sz)
                .ok_or(KernelError::InvalidValue)?,
        )
        .map_err(|_| KernelError::InvalidValue)?;

        let mut tmp = vec![0u8; aligned_len];
        self.dev.read(first_blk, &mut tmp).await?;
        let rel_start = usize::try_from(byte_off - first_blk * blk_sz)
            .map_err(|_| KernelError::InvalidValue)?;
        out.copy_from_slice(&tmp[rel_start..rel_start + out.len()]);
        Ok(())
    }

    /// Reads and validates an XFS inode along with its raw sector buffer.
    async fn load_inode(&self, ino: u64) -> Result<(XfsInode, Vec<u8>)> {
        let byte_off = inode_to_byte_offset(&self.sb, ino).ok_or(KernelError::InvalidValue)?;
        let mut raw = vec![0u8; usize::from(self.sb.inode_size)];
        self.read_bytes(byte_off, &mut raw).await?;
        let parsed = XfsInode::parse_and_verify(&raw, &self.sb, ino).map_err(map_xfs_err)?;
        Ok((parsed, raw))
    }

    /// Wraps a loaded inode into a [`XfsVfsInode`] handle.
    fn make_inode_arc(self: &Arc<Self>, inode: XfsInode, raw: Vec<u8>) -> Arc<dyn Inode> {
        Arc::new(XfsVfsInode {
            fs: self.clone(),
            inode,
            raw,
        })
    }

    /// Returns `true` if `XFS_SB_FEAT_INCOMPAT_FTYPE` is active on this volume.
    fn has_ftype(&self) -> bool {
        self.sb.is_v5() && (self.sb.features_incompat & XFS_SB_FEAT_INCOMPAT_FTYPE) != 0
    }
}

#[async_trait]
impl Filesystem for XfsFilesystem {
    async fn root_inode(&self) -> Result<Arc<dyn Inode>> {
        let (inode, raw) = self.load_inode(self.sb.root_ino).await?;
        Ok(Arc::new(XfsVfsInode {
            fs: Arc::new(Self {
                dev: self.dev.clone(),
                sb: self.sb.clone(),
                fs_id: self.fs_id,
            }),
            inode,
            raw,
        }))
    }

    fn id(&self) -> u64 {
        self.fs_id
    }

    fn magic(&self) -> u64 {
        u64::from(XFS_SB_MAGIC)
    }

    async fn statfs(&self) -> Result<FilesystemStats> {
        Ok(FilesystemStats {
            magic: u64::from(XFS_SB_MAGIC),
            block_size: u64::from(self.sb.block_size),
            blocks: self.sb.dblocks,
            blocks_free: self.sb.fdblocks,
            blocks_available: self.sb.fdblocks,
            files: self.sb.icount,
            files_free: self.sb.ifree,
            id: self.fs_id,
            name_length: 255,
            fragment_size: u64::from(self.sb.block_size),
            flags: 0,
        })
    }
}

/// Read-only VFS inode wrapper for an XFS v2/v3 inode.
pub struct XfsVfsInode {
    fs: Arc<XfsFilesystem>,
    inode: XfsInode,
    raw: Vec<u8>,
}

struct XfsDirStream {
    entries: Vec<Dirent>,
    idx: usize,
}

#[async_trait]
impl DirStream for XfsDirStream {
    async fn next_entry(&mut self) -> Result<Option<Dirent>> {
        if let Some(entry) = self.entries.get(self.idx) {
            self.idx += 1;
            Ok(Some(entry.clone()))
        } else {
            Ok(None)
        }
    }
}

fn xfs_ftype_to_vfs(ftype: u8) -> FileType {
    match ftype {
        1 => FileType::File,
        2 => FileType::Directory,
        7 => FileType::Symlink,
        _ => FileType::File,
    }
}

impl XfsVfsInode {
    fn file_type(&self) -> FileType {
        if self.inode.is_dir() {
            FileType::Directory
        } else if self.inode.is_symlink() {
            FileType::Symlink
        } else {
            FileType::File
        }
    }

    async fn lookup_data_extent(&self, logical_blk: u64) -> Result<Option<(u64, bool)>> {
        let fork = self
            .inode
            .data_fork_slice(&self.raw)
            .ok_or(KernelError::InvalidValue)?;
        match self.inode.format {
            XfsInoFormat::Extents => {
                lookup_extent_in_fork(fork, self.inode.nextents, self.fs.sb.dblocks, logical_blk)
                    .map_err(map_xfs_err)
            }
            XfsInoFormat::Btree => {
                let root = XfsBmdrRoot::parse_and_verify(fork).map_err(map_xfs_err)?;
                let Some(mut cur_fsbno) = root
                    .select_child(fork, logical_blk, self.fs.sb.dblocks)
                    .map_err(map_xfs_err)?
                else {
                    return Ok(None);
                };
                let blk_len = usize::try_from(self.fs.sb.block_size)
                    .map_err(|_| KernelError::InvalidValue)?;
                let mut cur_level = root.level - 1;
                let mut depth = 0u32;
                let mut blk_buf = vec![0u8; blk_len];
                loop {
                    if depth >= XFS_BTREE_MAXLEVELS {
                        return Err(KernelError::InvalidValue);
                    }
                    let phys_byte = fsblock_to_byte_offset(&self.fs.sb, cur_fsbno)
                        .ok_or(KernelError::InvalidValue)?;
                    self.fs.read_bytes(phys_byte, &mut blk_buf).await?;
                    let node = XfsBmbtBlock::parse_and_verify(
                        &blk_buf,
                        &self.fs.sb,
                        cur_fsbno,
                        self.inode.ino,
                        cur_level,
                    )
                    .map_err(map_xfs_err)?;
                    if cur_level == 0 {
                        return node
                            .lookup_extent(&blk_buf, self.fs.sb.dblocks, logical_blk)
                            .map_err(map_xfs_err);
                    }
                    let Some(next_fsbno) = node
                        .select_child(&blk_buf, logical_blk, self.fs.sb.dblocks)
                        .map_err(map_xfs_err)?
                    else {
                        return Ok(None);
                    };
                    cur_fsbno = next_fsbno;
                    cur_level -= 1;
                    depth += 1;
                }
            }
            XfsInoFormat::Local => Err(KernelError::NotSupported),
        }
    }

    async fn collect_dir_entries(&self) -> Result<Vec<Dirent>> {
        if !self.inode.is_dir() {
            return Err(FsError::NotADirectory.into());
        }
        match self.inode.format {
            XfsInoFormat::Local => self.collect_sf_entries(),
            XfsInoFormat::Extents | XfsInoFormat::Btree => {
                let blk_sz = u64::from(self.fs.sb.block_size);
                if self.inode.size != blk_sz {
                    return Err(KernelError::NotSupported);
                }
                let Some((fsbno, false)) = self.lookup_data_extent(0).await? else {
                    return Err(KernelError::InvalidValue);
                };
                let phys_byte =
                    fsblock_to_byte_offset(&self.fs.sb, fsbno).ok_or(KernelError::InvalidValue)?;
                let mut blk_buf = vec![0u8; blk_sz as usize];
                self.fs.read_bytes(phys_byte, &mut blk_buf).await?;
                let iter = BlockDirIter::new(
                    &blk_buf,
                    &self.fs.sb,
                    fsbno,
                    self.inode.ino,
                    self.fs.has_ftype(),
                )
                .map_err(map_xfs_err)?;
                let mut out = Vec::new();
                for (offset, entry_res) in (0u64..).zip(iter) {
                    let entry = entry_res.map_err(map_xfs_err)?;
                    let name =
                        core::str::from_utf8(entry.name).map_err(|_| KernelError::InvalidValue)?;
                    out.push(Dirent::new(
                        String::from(name),
                        InodeId::from_fsid_and_inodeid(self.fs.fs_id, entry.ino),
                        xfs_ftype_to_vfs(entry.ftype),
                        offset,
                    ));
                }
                Ok(out)
            }
        }
    }

    fn collect_sf_entries(&self) -> Result<Vec<Dirent>> {
        if !self.inode.is_dir() {
            return Err(FsError::NotADirectory.into());
        }
        if self.inode.format != XfsInoFormat::Local {
            return Err(KernelError::NotSupported);
        }
        let fork = self
            .inode
            .data_fork_slice(&self.raw)
            .ok_or(KernelError::InvalidValue)?;
        let iter = SfDirIter::new(fork, self.fs.has_ftype()).map_err(map_xfs_err)?;
        let mut out = Vec::new();
        out.push(Dirent::new(
            String::from("."),
            InodeId::from_fsid_and_inodeid(self.fs.fs_id, self.inode.ino),
            FileType::Directory,
            0,
        ));
        out.push(Dirent::new(
            String::from(".."),
            InodeId::from_fsid_and_inodeid(self.fs.fs_id, iter.parent_ino()),
            FileType::Directory,
            1,
        ));
        for (offset, entry_res) in (2u64..).zip(iter) {
            let entry = entry_res.map_err(map_xfs_err)?;
            let name = core::str::from_utf8(entry.name).map_err(|_| KernelError::InvalidValue)?;
            out.push(Dirent::new(
                String::from(name),
                InodeId::from_fsid_and_inodeid(self.fs.fs_id, entry.ino),
                xfs_ftype_to_vfs(entry.ftype),
                offset,
            ));
        }
        Ok(out)
    }
}

#[async_trait]
impl Inode for XfsVfsInode {
    fn id(&self) -> InodeId {
        InodeId::from_fsid_and_inodeid(self.fs.fs_id, self.inode.ino)
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if !self.inode.is_file() {
            return Err(KernelError::InvalidValue);
        }
        if offset >= self.inode.size || buf.is_empty() {
            return Ok(0);
        }
        let avail = self.inode.size - offset;
        let to_read = usize::try_from(core::cmp::min(avail, buf.len() as u64))
            .map_err(|_| KernelError::InvalidValue)?;
        let blk_sz = u64::from(self.fs.sb.block_size);
        let mut done = 0usize;
        while done < to_read {
            let cur_off = offset + done as u64;
            let logical_blk = cur_off / blk_sz;
            let blk_inner = (cur_off % blk_sz) as usize;
            let chunk = core::cmp::min(to_read - done, (blk_sz as usize) - blk_inner);
            match self.lookup_data_extent(logical_blk).await? {
                None | Some((_, true)) => {
                    // Sparse hole or unwritten preallocated extent reads as zeros.
                    buf[done..done + chunk].fill(0);
                }
                Some((fsbno, false)) => {
                    let phys_byte = fsblock_to_byte_offset(&self.fs.sb, fsbno)
                        .ok_or(KernelError::InvalidValue)?;
                    let read_off = phys_byte
                        .checked_add(blk_inner as u64)
                        .ok_or(KernelError::InvalidValue)?;
                    self.fs
                        .read_bytes(read_off, &mut buf[done..done + chunk])
                        .await?;
                }
            }
            done += chunk;
        }
        Ok(to_read)
    }

    async fn write_at(&self, _offset: u64, _buf: &[u8]) -> Result<usize> {
        Err(FsError::ReadOnlyFilesystem.into())
    }

    async fn truncate(&self, _size: u64) -> Result<()> {
        Err(FsError::ReadOnlyFilesystem.into())
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(FileAttr {
            id: self.id(),
            size: self.inode.size,
            blocks: self.inode.nblocks,
            block_size: self.fs.sb.block_size,
            permissions: FilePermissions::from_bits_retain(self.inode.mode & 0o7777),
            file_type: self.file_type(),
            nlinks: self.inode.nlink,
            uid: Uid::new(self.inode.uid),
            gid: Gid::new(self.inode.gid),
            atime: Duration::from_secs(u64::try_from(self.inode.atime_sec).unwrap_or(0)),
            mtime: Duration::from_secs(u64::try_from(self.inode.mtime_sec).unwrap_or(0)),
            ctime: Duration::from_secs(u64::try_from(self.inode.ctime_sec).unwrap_or(0)),
            ..Default::default()
        })
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        let entries = self.collect_dir_entries().await?;
        let found = entries
            .into_iter()
            .find(|e| e.name == name)
            .ok_or(FsError::NotFound)?;
        let (inode, raw) = self.fs.load_inode(found.id.inode_id()).await?;
        Ok(self.fs.make_inode_arc(inode, raw))
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let entries = self.collect_dir_entries().await?;
        let start = usize::try_from(start_offset).unwrap_or(entries.len());
        let slice = if start < entries.len() {
            entries[start..].to_vec()
        } else {
            Vec::new()
        };
        Ok(Box::new(XfsDirStream {
            entries: slice,
            idx: 0,
        }))
    }

    async fn readlink(&self) -> Result<PathBuf> {
        let bytes = self
            .inode
            .read_inline_symlink(&self.raw)
            .map_err(map_xfs_err)?;
        let s = core::str::from_utf8(bytes).map_err(|_| KernelError::InvalidValue)?;
        Ok(PathBuf::from(s))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}
