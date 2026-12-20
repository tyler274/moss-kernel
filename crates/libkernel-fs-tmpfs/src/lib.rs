//! In-memory temporary filesystem (tmpfs).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::{
    borrow::ToOwned,
    boxed::Box,
    string::{String, ToString},
    sync::{Arc, Weak},
    vec::Vec,
};
use async_trait::async_trait;
use core::any::Any;
use core::time::Duration;
use core::{
    cmp::min,
    marker::PhantomData,
    mem::size_of,
    sync::atomic::{AtomicU64, Ordering},
};
use libkernel_core::{
    CpuOps,
    error::{FsError, KernelError, Result},
};
use libkernel_memory::{
    PAGE_SIZE, address::AddressTranslator, allocators::phys::PageAllocGetter,
    claimed_page::ClaimedPage,
};
use libkernel_sync::spinlock::SpinLockIrq;
use libkernel_vfs::{
    DirStream, Dirent, FileType, Filesystem, Inode, InodeId,
    attr::{FileAttr, FilePermissions},
    casefold::{CaseSensitivity, CasefoldLookupResult, lookup_entry_casefold},
    path::Path,
    pathbuf::PathBuf,
};

const BLOCK_SZ: usize = PAGE_SIZE;

// Calculate max size to match a single page's worth of block pointers.
const MAX_BLOCKS: usize = PAGE_SIZE / size_of::<usize>();
const MAX_SZ: usize = BLOCK_SZ * MAX_BLOCKS;

struct TmpFsRegInner<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    blocks: Vec<ClaimedPage<C, G, T>>,
    size: usize,
}

impl<C, G, T> TmpFsRegInner<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    fn ensure_block(&mut self, block_idx: usize) -> Result<&mut ClaimedPage<C, G, T>> {
        if block_idx >= MAX_BLOCKS {
            return Err(FsError::OutOfBounds.into());
        }
        // Ensure no discontinuity. If we write to block 5, blocks 0-4 must exist.
        // We allocate and push up to and including the target block_idx.
        while self.blocks.len() <= block_idx {
            let new_page = ClaimedPage::<C, G, T>::alloc_zeroed()?;
            self.blocks.push(new_page);
        }

        Ok(&mut self.blocks[block_idx])
    }
}

struct TmpFsReg<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    id: InodeId,
    attr: SpinLockIrq<FileAttr, C>,
    inner: SpinLockIrq<TmpFsRegInner<C, G, T>, C>,
}

impl<C, G, T> TmpFsReg<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    fn new(id: InodeId, permissions: FilePermissions) -> Result<Self> {
        Ok(Self {
            id,
            attr: SpinLockIrq::new(FileAttr {
                file_type: FileType::File,
                size: 0,
                nlinks: 1,
                permissions,
                ..Default::default()
            }),
            inner: SpinLockIrq::new(TmpFsRegInner {
                blocks: Vec::new(),
                size: 0,
            }),
        })
    }

    fn offset_to_block_locus(offset: usize) -> (usize, usize) {
        (offset / BLOCK_SZ, offset % BLOCK_SZ)
    }
}

#[async_trait]
impl<C, G, T> Inode for TmpFsReg<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    fn id(&self) -> InodeId {
        self.id
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let Ok(mut cur_offset) = usize::try_from(offset) else {
            return Ok(0);
        };
        let inner = self.inner.lock_save_irq();

        if cur_offset >= inner.size {
            return Ok(0);
        }

        let mut bytes_to_read = min(inner.size - cur_offset, buf.len());
        let mut total_read = 0;

        while bytes_to_read > 0 {
            let (blk_idx, blk_offset) = Self::offset_to_block_locus(cur_offset);

            // Check if this block is actually allocated (sparse file protection).
            let Some(block) = inner.blocks.get(blk_idx) else {
                break;
            };

            let bytes_in_block = BLOCK_SZ - blk_offset;
            let chunk_len = min(bytes_to_read, bytes_in_block);

            buf[total_read..total_read + chunk_len]
                .copy_from_slice(&block.as_slice()[blk_offset..blk_offset + chunk_len]);

            cur_offset += chunk_len;
            total_read += chunk_len;
            bytes_to_read -= chunk_len;
        }

        Ok(total_read)
    }

    async fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
        let Ok(mut cur_offset) = usize::try_from(offset) else {
            return Err(FsError::OutOfBounds.into());
        };
        if cur_offset >= MAX_SZ {
            return Err(FsError::OutOfBounds.into());
        }

        let mut inner = self.inner.lock_save_irq();

        // Calculate how much we can write without exceeding MAX_SZ
        let available_space = MAX_SZ.saturating_sub(cur_offset);
        let mut bytes_to_write = min(buf.len(), available_space);

        if bytes_to_write == 0 {
            return Ok(0);
        }

        let mut total_written = 0;

        while bytes_to_write > 0 {
            let (blk_idx, blk_offset) = Self::offset_to_block_locus(cur_offset);

            // Ensure the block exists
            let block = inner.ensure_block(blk_idx)?;

            let bytes_in_block = BLOCK_SZ - blk_offset;
            let chunk_len = min(bytes_to_write, bytes_in_block);

            block.as_slice_mut()[blk_offset..blk_offset + chunk_len]
                .copy_from_slice(&buf[total_written..total_written + chunk_len]);

            cur_offset += chunk_len;
            total_written += chunk_len;
            bytes_to_write -= chunk_len;
        }

        // Update file size if we extended it
        if cur_offset > inner.size {
            inner.size = cur_offset;
        }
        self.attr.lock_save_irq().size = inner.size as _;

        Ok(total_written)
    }

    async fn truncate(&self, size: u64) -> Result<()> {
        let mut inner = self.inner.lock_save_irq();
        let new_size = usize::try_from(size).map_err(|_| FsError::OutOfBounds)?;

        if new_size > MAX_SZ {
            return Err(FsError::OutOfBounds.into());
        }

        // Handle Expansion
        if new_size > inner.size {
            // We just update the size. The holes are implicitly zeroed by
            // read_at logic, and write_at will fill them with zeroed pages when
            // touched.
            inner.size = new_size;
            self.attr.lock_save_irq().size = size;
            return Ok(());
        }

        // 2. Handle Shrinking
        if new_size < inner.size {
            // Calculate number of blocks required for the new size.
            let new_blk_count = new_size.div_ceil(BLOCK_SZ);

            // Drop excess ClaimedPage entries to return frames to the allocator.
            inner.blocks.truncate(new_blk_count);

            // Zero out trailing data in the last retained page. This is POSIX
            // behavior: bytes past the new EOF must appear as zero if we extend
            // the file later.
            if new_blk_count > 0 && inner.blocks.len() == new_blk_count {
                let offset_in_block = new_size % BLOCK_SZ;
                if offset_in_block > 0 {
                    inner.blocks[new_blk_count - 1].as_slice_mut()[offset_in_block..].fill(0);
                }
            }

            inner.size = new_size;
        }
        self.attr.lock_save_irq().size = inner.size as _;

        Ok(())
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(self.attr.lock_save_irq().clone())
    }

    async fn setattr(&self, attr: FileAttr) -> Result<()> {
        self.inner.lock_save_irq().size = attr.size as _;
        *self.attr.lock_save_irq() = attr;
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct TmpFsDirEnt {
    name: String,
    id: InodeId,
    kind: FileType,
    inode: Arc<dyn Inode>,
}

fn find_dir_entry_idx(
    mode: CaseSensitivity,
    entries: &[TmpFsDirEnt],
    name: &str,
) -> Result<Option<usize>> {
    if mode == CaseSensitivity::Sensitive {
        return Ok(entries.iter().position(|e| e.name == name));
    }
    let names: Vec<&[u8]> = entries.iter().map(|e| e.name.as_bytes()).collect();
    match lookup_entry_casefold(mode, name.as_bytes(), &names) {
        CasefoldLookupResult::Exact(idx) | CasefoldLookupResult::FoldedMatch(idx) => Ok(Some(idx)),
        CasefoldLookupResult::NotFound => Ok(None),
        CasefoldLookupResult::AmbiguousCollision => Err(FsError::AlreadyExists.into()),
    }
}

struct TmpFsDirInode<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    entries: SpinLockIrq<Vec<TmpFsDirEnt>, C>,
    attrs: SpinLockIrq<FileAttr, C>,
    case_sensitivity: SpinLockIrq<CaseSensitivity, C>,
    id: u64,
    fs: Weak<TmpFs<C, G, T>>,
    this: Weak<Self>,
}

struct TmpFsDirReader<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    inode: Arc<TmpFsDirInode<C, G, T>>,
    offset: usize,
}

#[async_trait]
impl<C, G, T> DirStream for TmpFsDirReader<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    async fn next_entry(&mut self) -> Result<Option<Dirent>> {
        let guard = self.inode.entries.lock_save_irq();
        if let Some(entry) = guard.get(self.offset) {
            self.offset += 1;

            let dent = Some(Dirent {
                id: entry.id,
                name: entry.name.clone(),
                file_type: entry.kind,
                offset: self.offset as _,
            });

            Ok(dent)
        } else {
            Ok(None)
        }
    }
}

#[async_trait]
impl<C, G, T> Inode for TmpFsDirInode<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    fn id(&self) -> libkernel_vfs::InodeId {
        InodeId::from_fsid_and_inodeid(self.fs.upgrade().unwrap().id(), self.id)
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        let mode = *self.case_sensitivity.lock_save_irq();
        let entries = self.entries.lock_save_irq();
        match find_dir_entry_idx(mode, &entries, name)? {
            Some(idx) => Ok(entries[idx].inode.clone()),
            None => Err(FsError::NotFound.into()),
        }
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(self.attrs.lock_save_irq().clone())
    }

    async fn setattr(&self, attr: FileAttr) -> Result<()> {
        *self.attrs.lock_save_irq() = attr;
        Ok(())
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        Ok(Box::new(TmpFsDirReader {
            inode: self.this.upgrade().unwrap(),
            offset: start_offset as _,
        }))
    }

    async fn create(
        &self,
        name: &str,
        file_type: FileType,
        mode: FilePermissions,
        _time: Option<Duration>,
    ) -> Result<Arc<dyn Inode>> {
        let case_mode = *self.case_sensitivity.lock_save_irq();
        let mut entries = self.entries.lock_save_irq();

        if find_dir_entry_idx(case_mode, &entries, name)?.is_some() {
            return Err(FsError::AlreadyExists.into());
        }

        let fs = self.fs.upgrade().ok_or(FsError::InvalidFs)?;
        let new_id = fs.alloc_inode_id();
        let inode_id = InodeId::from_fsid_and_inodeid(fs.id(), new_id);

        let inode: Arc<dyn Inode> = match file_type {
            FileType::File => Arc::new(TmpFsReg::<C, G, T>::new(inode_id, mode)?),
            FileType::Directory => {
                let dir = TmpFsDirInode::<C, G, T>::new(new_id, self.fs.clone(), mode);
                *dir.case_sensitivity.lock_save_irq() = case_mode;
                dir
            }
            _ => return Err(KernelError::NotSupported),
        };

        entries.push(TmpFsDirEnt {
            name: name.to_string(),
            id: inode_id,
            kind: file_type,
            inode: inode.clone(),
        });

        Ok(inode)
    }

    async fn unlink(&self, name: &str) -> Result<()> {
        let case_mode = *self.case_sensitivity.lock_save_irq();
        let removed_inode = {
            let mut entries = self.entries.lock_save_irq();
            let index = find_dir_entry_idx(case_mode, &entries, name)?;

            if let Some(idx) = index {
                entries.remove(idx).inode
            } else {
                return Err(FsError::NotFound.into());
            }
        };

        if let Ok(mut attr) = removed_inode.getattr().await {
            attr.nlinks = attr.nlinks.saturating_sub(1);
            let _ = removed_inode.setattr(attr).await;
        }
        Ok(())
    }

    async fn link(&self, name: &str, inode: Arc<dyn Inode>) -> Result<()> {
        let mut attr = inode.getattr().await?;
        let kind = attr.file_type;
        attr.nlinks += 1;
        inode.setattr(attr).await?;

        let case_mode = *self.case_sensitivity.lock_save_irq();
        let mut entries = self.entries.lock_save_irq();

        if find_dir_entry_idx(case_mode, &entries, name)?.is_some() {
            return Err(FsError::AlreadyExists.into());
        }

        entries.push(TmpFsDirEnt {
            name: name.to_string(),
            id: inode.id(),
            kind,
            inode,
        });

        Ok(())
    }

    async fn symlink(&self, name: &str, target: &Path) -> Result<()> {
        let case_mode = *self.case_sensitivity.lock_save_irq();
        let mut entries = self.entries.lock_save_irq();

        if find_dir_entry_idx(case_mode, &entries, name)?.is_some() {
            return Err(FsError::AlreadyExists.into());
        }

        let fs = self.fs.upgrade().ok_or(FsError::InvalidFs)?;
        let new_id = fs.alloc_inode_id();
        let inode_id = InodeId::from_fsid_and_inodeid(fs.id(), new_id);

        let inode = Arc::new(TmpFsSymlinkInode::<C>::new(inode_id, target.to_owned())?);

        entries.push(TmpFsDirEnt {
            name: name.to_string(),
            id: inode.id(),
            kind: FileType::Symlink,
            inode,
        });

        Ok(())
    }

    async fn rename_from(
        &self,
        old_parent: Arc<dyn Inode>,
        old_name: &str,
        new_name: &str,
        no_replace: bool,
    ) -> Result<()> {
        if old_name == new_name && old_parent.id().inode_id() == self.id().inode_id() {
            return Ok(());
        }

        let old_parent = Arc::downcast::<TmpFsDirInode<C, G, T>>(old_parent)
            .map_err(|_| FsError::CrossDevice)?;

        let new_name = new_name.to_owned();
        if old_parent.id().inode_id() == self.id().inode_id() {
            let case_mode = *self.case_sensitivity.lock_save_irq();
            let mut entries = self.entries.lock_save_irq();
            let target_idx = find_dir_entry_idx(case_mode, &entries, &new_name)?;
            if no_replace && target_idx.is_some() {
                return Err(FsError::AlreadyExists.into());
            }

            let source_idx =
                find_dir_entry_idx(case_mode, &entries, old_name)?.ok_or(FsError::NotFound)?;

            if let Some(target_idx) = target_idx
                && target_idx != source_idx
            {
                validate_rename_replace(entries[source_idx].kind, &entries[target_idx])?;
                entries[source_idx].name = new_name;
                entries.remove(target_idx);
            } else {
                entries[source_idx].name = new_name;
            }

            return Ok(());
        }

        // prevent deadlocks
        let (mut lock1, mut lock2) = if old_parent.id().inode_id() > self.id().inode_id() {
            (
                old_parent.entries.lock_save_irq(),
                self.entries.lock_save_irq(),
            )
        } else {
            (
                self.entries.lock_save_irq(),
                old_parent.entries.lock_save_irq(),
            )
        };

        let (old_parent, new_parent) = if old_parent.id().inode_id() > self.id().inode_id() {
            (&mut lock1, &mut lock2)
        } else {
            (&mut lock2, &mut lock1)
        };

        if no_replace && new_parent.iter().any(|e| e.name == new_name) {
            return Err(FsError::AlreadyExists.into());
        } else if let Some(target_idx) = new_parent.iter().position(|e| e.name == new_name)
            && let Some(source_idx) = old_parent.iter().position(|e| e.name == old_name)
        {
            validate_rename_replace(old_parent[source_idx].kind, &new_parent[target_idx])?;
            new_parent.remove(target_idx);
        }

        let idx = old_parent
            .iter()
            .position(|e| e.name == old_name)
            .ok_or(FsError::NotFound)?;
        let mut entry = old_parent.remove(idx);
        entry.name = new_name;
        new_parent.push(entry);

        Ok(())
    }

    async fn exchange(
        &self,
        first_name: &str,
        second_parent: Arc<dyn Inode>,
        second_name: &str,
    ) -> Result<()> {
        if first_name == second_name && self.id().inode_id() == second_parent.id().inode_id() {
            return Ok(());
        }

        let second_parent = Arc::downcast::<TmpFsDirInode<C, G, T>>(second_parent)
            .map_err(|_| FsError::CrossDevice)?;

        if self.id().inode_id() == second_parent.id().inode_id() {
            let mut entries = self.entries.lock_save_irq();
            let first = entries.iter().position(|e| e.name == first_name);
            let second = entries.iter().position(|e| e.name == second_name);
            if let Some(first) = first
                && let Some(second) = second
            {
                entries[first].name = second_name.to_owned();
                entries[second].name = first_name.to_owned();
                return Ok(());
            } else {
                return Err(FsError::NotFound.into());
            }
        }

        // prevent deadlocks
        let (mut lock1, mut lock2) = if self.id().inode_id() > second_parent.id().inode_id() {
            (
                self.entries.lock_save_irq(),
                second_parent.entries.lock_save_irq(),
            )
        } else {
            (
                second_parent.entries.lock_save_irq(),
                self.entries.lock_save_irq(),
            )
        };

        let (first_parent, second_parent) = if self.id().inode_id() > second_parent.id().inode_id()
        {
            (&mut lock1, &mut lock2)
        } else {
            (&mut lock2, &mut lock1)
        };

        if let Some(first) = first_parent.iter().position(|e| e.name == first_name)
            && let Some(second) = second_parent.iter().position(|e| e.name == second_name)
        {
            let first = first_parent.remove(first);
            let second = second_parent.remove(second);
            first_parent.push(second);
            second_parent.push(first);
            Ok(())
        } else {
            Err(FsError::NotFound.into())
        }
    }

    fn case_sensitivity(&self) -> CaseSensitivity {
        *self.case_sensitivity.lock_save_irq()
    }

    fn set_case_sensitivity(&self, mode: CaseSensitivity) -> Result<()> {
        let mut case_mode = self.case_sensitivity.lock_save_irq();
        if *case_mode == mode {
            return Ok(());
        }
        // Match Linux ext4/f2fs: toggling casefold requires an empty directory.
        if !self.entries.lock_save_irq().is_empty() {
            return Err(FsError::DirectoryNotEmpty.into());
        }
        *case_mode = mode;
        Ok(())
    }

    fn dir_is_empty(&self) -> Result<bool> {
        Ok(self.entries.lock_save_irq().is_empty())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl<C, G, T> TmpFsDirInode<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    pub fn new(id: u64, fs: Weak<TmpFs<C, G, T>>, permissions: FilePermissions) -> Arc<Self> {
        Arc::new_cyclic(|weak_this| Self {
            entries: SpinLockIrq::new(Vec::new()),
            attrs: SpinLockIrq::new(FileAttr {
                size: 0,
                file_type: FileType::Directory,
                block_size: BLOCK_SZ as _,
                permissions,
                ..Default::default()
            }),
            case_sensitivity: SpinLockIrq::new(CaseSensitivity::Sensitive),
            id,
            fs,
            this: weak_this.clone(),
        })
    }
}

struct TmpFsSymlinkInode<C: CpuOps> {
    id: InodeId,
    target: PathBuf,
    attr: SpinLockIrq<FileAttr, C>,
    xattr: SpinLockIrq<Vec<(String, Vec<u8>)>, C>,
}

#[async_trait]
impl<C: CpuOps> Inode for TmpFsSymlinkInode<C> {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(self.attr.lock_save_irq().clone())
    }

    async fn setattr(&self, attr: FileAttr) -> Result<()> {
        *self.attr.lock_save_irq() = attr;
        Ok(())
    }

    async fn readlink(&self) -> Result<PathBuf> {
        Ok(self.target.clone())
    }

    async fn getxattr(&self, name: &str) -> Result<Vec<u8>> {
        let guard = self.xattr.lock_save_irq();
        if let Some((_, value)) = guard.iter().find(|(key, _)| key == name) {
            Ok(value.clone())
        } else {
            Err(FsError::NotFound.into())
        }
    }

    async fn removexattr(&self, _name: &str) -> Result<()> {
        let mut guard = self.xattr.lock_save_irq();
        if let Some(pos) = guard.iter().position(|(key, _)| key == _name) {
            guard.remove(pos);
            Ok(())
        } else {
            Err(FsError::NotFound.into())
        }
    }

    async fn listxattr(&self) -> Result<Vec<String>> {
        let guard = self.xattr.lock_save_irq();
        Ok(guard.iter().map(|(key, _)| key.clone()).collect())
    }

    async fn setxattr(&self, name: &str, buf: &[u8], create: bool, replace: bool) -> Result<()> {
        let mut guard = self.xattr.lock_save_irq();

        if let Some((_, value)) = guard.iter_mut().find(|(key, _)| key == name) {
            if create {
                return Err(FsError::AlreadyExists.into());
            }
            *value = buf.to_vec();
            Ok(())
        } else {
            if replace {
                return Err(FsError::NotFound.into());
            }
            guard.push((name.to_owned(), buf.to_vec()));
            Ok(())
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl<C: CpuOps> TmpFsSymlinkInode<C> {
    fn new(id: InodeId, target: PathBuf) -> Result<Self> {
        Ok(Self {
            id,
            target,
            attr: SpinLockIrq::new(FileAttr {
                file_type: FileType::Symlink,
                size: 0,
                nlinks: 1,
                ..Default::default()
            }),
            xattr: SpinLockIrq::new(Vec::new()),
        })
    }
}

/// An in-memory temporary filesystem backed by page allocations.
pub struct TmpFs<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    id: u64,
    next_inode_id: AtomicU64,
    root: Arc<TmpFsDirInode<C, G, T>>,
    pg_allocator: PhantomData<G>,
    _phantom: PhantomData<T>,
}

impl<C, G, T> TmpFs<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    /// Creates a new tmpfs instance with the given filesystem ID.
    pub fn new(fs_id: u64) -> Arc<Self> {
        Arc::new_cyclic(|weak_fs| {
            let root =
                TmpFsDirInode::new(1, weak_fs.clone(), FilePermissions::from_bits_retain(0o766));

            Self {
                id: fs_id,
                next_inode_id: AtomicU64::new(2),
                root,
                pg_allocator: PhantomData,
                _phantom: PhantomData,
            }
        })
    }

    /// Allocates the next unique inode ID for this filesystem.
    pub fn alloc_inode_id(&self) -> u64 {
        self.next_inode_id.fetch_add(1, Ordering::Relaxed)
    }
}

#[async_trait]
impl<C, G, T> Filesystem for TmpFs<C, G, T>
where
    C: CpuOps,
    G: PageAllocGetter<C>,
    T: AddressTranslator<()>,
{
    async fn root_inode(&self) -> Result<Arc<dyn Inode>> {
        Ok(self.root.clone())
    }

    fn id(&self) -> u64 {
        self.id
    }

    fn magic(&self) -> u64 {
        0x01021994 // Tmpfs magic number
    }
}

fn validate_rename_replace(source_kind: FileType, target: &TmpFsDirEnt) -> Result<()> {
    if target.kind == FileType::Directory {
        if !target.inode.dir_is_empty()? {
            return Err(FsError::DirectoryNotEmpty.into());
        }
        if source_kind != FileType::Directory {
            return Err(FsError::IsADirectory.into());
        }
    } else if source_kind == FileType::Directory {
        return Err(FsError::NotADirectory.into());
    }
    Ok(())
}

#[cfg(any(test, kani))]
mod vfs_policy;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use libkernel_core::test::MockCpuOps;
    use libkernel_memory::allocators::phys::FrameAllocator;
    use libkernel_memory::allocators::phys::tests::TestFixture;
    use libkernel_memory::{PAGE_SIZE, address::IdentityTranslator};
    use libkernel_sync::once_lock::OnceLock;
    use libkernel_vfs::{FileType, InodeId, attr::FilePermissions};
    use std::sync::Arc;

    static PG_ALLOC: OnceLock<FrameAllocator<MockCpuOps>, MockCpuOps> = OnceLock::new();

    struct TmpFsPgAllocGetter {}

    impl PageAllocGetter<MockCpuOps> for TmpFsPgAllocGetter {
        fn global_page_alloc() -> &'static FrameAllocator<MockCpuOps> {
            PG_ALLOC.get().expect("Test not initalised")
        }
    }

    /// The `TmpFs` instantiation used throughout these tests.
    type TestTmpFs = TmpFs<MockCpuOps, TmpFsPgAllocGetter, IdentityTranslator>;

    /// The regular-file inode type matching [`TestTmpFs`].
    type TestTmpFsReg = TmpFsReg<MockCpuOps, TmpFsPgAllocGetter, IdentityTranslator>;

    /// Initializes the global allocator for the test suite.
    fn init_allocator() {
        PG_ALLOC.get_or_init(|| {
            // Allocate 32MB for the test heap to ensure we don't run out during large file tests
            TestFixture::new(&[(0, 32 * 1024 * 1024)], &[]).leak_allocator()
        });
    }

    /// Creates a fresh Filesystem and a detached regular file for isolated file testing.
    fn setup_env() -> (Arc<TestTmpFs>, TestTmpFsReg) {
        init_allocator();
        let fs = TmpFs::new(0);
        let reg = TmpFsReg::new(
            InodeId::from_fsid_and_inodeid(0, 1024),
            FilePermissions::all(),
        )
        .unwrap();
        (fs, reg)
    }

    /// Creates just the Filesystem to test directory hierarchies.
    fn setup_fs() -> Arc<TestTmpFs> {
        init_allocator();
        TmpFs::new(1)
    }

    #[tokio::test]
    async fn vfs_symlink_budget_on_tmpfs() {
        use libkernel_core::error::syscall_error::{ELOOP, kern_err_to_syscall};

        // A single directory keeps the walk independent of kernel mount state.
        async fn walk(root: &dyn Inode, first: &str) -> Result<InodeId> {
            let mut node = root.lookup(first).await?;
            let mut used = 0;
            while node.getattr().await?.file_type == FileType::Symlink {
                used = vfs_policy::charge_link(used, true, true).ok_or(FsError::Loop)?;
                node = root.lookup(node.readlink().await?.as_str()).await?;
            }
            Ok(node.id())
        }

        let fs = TestTmpFs::new(1);
        let root = fs.root_inode().await.unwrap();
        let end = root
            .create("0", FileType::Directory, FilePermissions::empty(), None)
            .await
            .unwrap();
        for i in 1..=41 {
            root.symlink(&i.to_string(), Path::new(&(i - 1).to_string()))
                .await
                .unwrap();
        }
        root.symlink("loop", Path::new("loop")).await.unwrap();
        assert_eq!(walk(&*root, "40").await.unwrap(), end.id());
        for first in ["41", "loop"] {
            let err = walk(&*root, first).await.unwrap_err();
            assert_eq!(kern_err_to_syscall(err), ELOOP);
        }
    }

    #[tokio::test]
    async fn vfs_should_remove_suid_on_tmpfs() {
        let (_, reg) = setup_env();
        for (mode, cap, expected) in [
            (0o6757, false, 0o0757),
            (0o6747, false, 0o2747),
            (0o6757, true, 0o6757),
        ] {
            let mut attr = reg.getattr().await.unwrap();
            attr.permissions = FilePermissions::from_bits_retain(mode);
            reg.setattr(attr).await.unwrap();
            assert_eq!(reg.write_at(0, b"x").await.unwrap(), 1);
            let mut attr = reg.getattr().await.unwrap();
            // The syscall, not tmpfs, supplies CAP_FSETID and updates permissions.
            let out = vfs_policy::after_write(
                attr.permissions.bits(),
                attr.file_type == FileType::File,
                cap,
            );
            attr.permissions = FilePermissions::from_bits_retain(out);
            reg.setattr(attr).await.unwrap();
            assert_eq!(reg.getattr().await.unwrap().permissions.bits(), expected);
        }
    }

    #[tokio::test]
    async fn test_simple_read_write() {
        let (_, reg) = setup_env();
        let data = b"Hello, Kernel!";
        let mut buf = vec![0u8; 100];

        let written = reg.write_at(0, data).await.expect("Write failed");
        assert_eq!(written, data.len());

        let read = reg.read_at(0, &mut buf).await.expect("Read failed");
        assert_eq!(read, data.len());
        assert_eq!(&buf[..read], data);

        let attr = reg.getattr().await.expect("Getattr failed");
        assert_eq!(attr.size, data.len() as u64);
    }

    #[tokio::test]
    async fn test_write_across_page_boundary() {
        let (_, reg) = setup_env();

        let data_len = 5000;
        let data: Vec<u8> = (0..data_len).map(|i| (i % 255) as u8).collect();

        let written = reg.write_at(0, &data).await.expect("Write failed");
        assert_eq!(written, data_len);

        let mut buf = vec![0u8; data_len];
        let read = reg.read_at(0, &mut buf).await.expect("Read failed");
        assert_eq!(read, data_len);
        assert_eq!(buf, data);
    }

    #[tokio::test]
    async fn test_sparse_write_and_read() {
        let (_, reg) = setup_env();

        // Write at offset 5000 (Allocates Block 1, leaves Block 0 unallocated/sparse)
        let data = b"Sparse";
        reg.write_at(5000, data).await.expect("Write failed");

        let mut buf = vec![0u8; 10];
        let read = reg.read_at(0, &mut buf).await.expect("Read hole failed");
        assert_eq!(read, 10);
        assert_eq!(buf, vec![0u8; 10], "Sparse region should be zeroed");

        let read = reg.read_at(5000, &mut buf).await.expect("Read data failed");
        assert_eq!(read, data.len());
        assert_eq!(&buf[..read], data);

        let attr = reg.getattr().await.unwrap();
        assert_eq!(attr.size, 5000 + data.len() as u64);
    }

    #[tokio::test]
    async fn test_write_append() {
        let (_, reg) = setup_env();

        reg.write_at(0, b"Hello").await.unwrap();
        reg.write_at(5, b" World").await.unwrap();

        let mut buf = vec![0u8; 20];
        let read = reg.read_at(0, &mut buf).await.unwrap();
        assert_eq!(&buf[..read], b"Hello World");
    }

    #[tokio::test]
    async fn test_write_out_of_bounds() {
        let (_, reg) = setup_env();

        let max_sz = (PAGE_SIZE * (PAGE_SIZE / 8)) as u64;

        let res = reg.write_at(max_sz, b"X").await;

        assert!(res.is_err(), "Should fail to write beyond MAX_SZ");
    }

    #[tokio::test]
    async fn test_truncate() {
        let (_, reg) = setup_env();

        reg.write_at(0, b"1234567890").await.unwrap();

        reg.truncate(5).await.expect("Truncate down failed");
        let attr = reg.getattr().await.unwrap();
        assert_eq!(attr.size, 5);

        reg.truncate(10).await.expect("Truncate up failed");
        let attr = reg.getattr().await.unwrap();
        assert_eq!(attr.size, 10);

        let mut buf = vec![0u8; 10];
        let read = reg.read_at(0, &mut buf).await.unwrap();
        assert_eq!(read, 10);
        // "12345" + 5 zeros
        assert_eq!(&buf[..5], b"12345");
        assert_eq!(&buf[5..], &[0, 0, 0, 0, 0]);
    }

    #[tokio::test]
    async fn test_dir_create_and_lookup() {
        let fs = setup_fs();
        let root = fs.root_inode().await.unwrap();

        // Create a file
        let file_inode = root
            .create(
                "test_file.txt",
                FileType::File,
                FilePermissions::from_bits_retain(0),
                None,
            )
            .await
            .expect("Create failed");

        // Lookup
        let found = root.lookup("test_file.txt").await.expect("Lookup failed");
        assert_eq!(found.id(), file_inode.id());

        // Lookup non-existent
        let err = root.lookup("ghost.txt").await;
        assert!(err.is_err()); // Should be NotFound
    }

    #[tokio::test]
    async fn test_dir_create_duplicate() {
        let fs = setup_fs();
        let root = fs.root_inode().await.unwrap();

        root.create(
            "dup",
            FileType::File,
            FilePermissions::from_bits_retain(0),
            None,
        )
        .await
        .unwrap();

        let res = root
            .create("dup", FileType::File, FilePermissions::empty(), None)
            .await;
        assert!(res.is_err(), "Should not allow duplicate file creation");
    }

    #[tokio::test]
    async fn test_dir_subdirectories() {
        let fs = setup_fs();
        let root = fs.root_inode().await.unwrap();

        // Create /subdir
        let subdir = root
            .create(
                "subdir",
                FileType::Directory,
                FilePermissions::empty(),
                None,
            )
            .await
            .unwrap();

        // Create /subdir/inner
        let inner = subdir
            .create("inner", FileType::File, FilePermissions::empty(), None)
            .await
            .unwrap();

        // Verify hierarchy
        let found_subdir = root.lookup("subdir").await.unwrap();
        let found_inner = found_subdir.lookup("inner").await.unwrap();
        assert_eq!(found_inner.id(), inner.id());
    }

    #[tokio::test]
    async fn test_readdir() {
        let fs = setup_fs();
        let root = fs.root_inode().await.unwrap();

        // Create files in "random" order
        root.create("c.txt", FileType::File, FilePermissions::empty(), None)
            .await
            .unwrap();
        root.create("a.txt", FileType::File, FilePermissions::empty(), None)
            .await
            .unwrap();
        root.create("b.dir", FileType::Directory, FilePermissions::empty(), None)
            .await
            .unwrap();

        let mut dir_stream = root.readdir(0).await.expect("Readdir failed");

        let mut names = Vec::new();
        while let Some(dent) = dir_stream.next_entry().await.unwrap() {
            names.push(dent.name);
        }

        names.sort_unstable();
        assert_eq!(names, ["a.txt", "b.dir", "c.txt"]);
    }

    #[tokio::test]
    async fn test_inode_id_uniqueness() {
        let fs = setup_fs();
        let root = fs.root_inode().await.unwrap();

        let f1 = root
            .create("f1", FileType::File, FilePermissions::empty(), None)
            .await
            .unwrap();
        let f2 = root
            .create("f2", FileType::File, FilePermissions::empty(), None)
            .await
            .unwrap();

        assert_ne!(f1.id(), f2.id());
        assert_ne!(f1.id(), root.id());
    }

    #[tokio::test]
    async fn test_rename_cross_dir_overwrite_and_nonempty_dir() {
        let fs = setup_fs();
        let root = fs.root_inode().await.unwrap();

        let d1 = root
            .create("d1", FileType::Directory, FilePermissions::empty(), None)
            .await
            .unwrap();
        let d2 = root
            .create("d2", FileType::Directory, FilePermissions::empty(), None)
            .await
            .unwrap();
        let ned = root
            .create("ned", FileType::Directory, FilePermissions::empty(), None)
            .await
            .unwrap();

        let src = d1
            .create("src", FileType::File, FilePermissions::empty(), None)
            .await
            .unwrap();
        src.write_at(0, b"NEW").await.unwrap();

        let dst = d2
            .create("dst", FileType::File, FilePermissions::empty(), None)
            .await
            .unwrap();
        dst.write_at(0, b"OLD").await.unwrap();

        ned.create("child", FileType::File, FilePermissions::empty(), None)
            .await
            .unwrap();

        // Cross-dir overwrite of a regular file over a regular file must succeed.
        d2.rename_from(d1.clone(), "src", "dst", false)
            .await
            .unwrap();
        let renamed = d2.lookup("dst").await.unwrap();
        let mut buf = [0u8; 3];
        assert_eq!(renamed.read_at(0, &mut buf).await.unwrap(), 3);
        assert_eq!(&buf, b"NEW");

        // Overwriting a non-empty directory must fail with DirectoryNotEmpty.
        let err = root
            .rename_from(root.clone(), "d2", "ned", false)
            .await
            .unwrap_err();
        assert!(matches!(err, KernelError::Fs(FsError::DirectoryNotEmpty)));
    }

    #[tokio::test]
    async fn test_truncate_multiblock_and_sparse_shrink() {
        let (_, reg) = setup_env();

        // Allocate 3 blocks and write across all of them.
        let data = vec![0x5Au8; BLOCK_SZ * 2 + 128];
        assert_eq!(reg.write_at(0, &data).await.unwrap(), data.len());
        assert_eq!(reg.inner.lock_save_irq().blocks.len(), 3);

        // Shrink into the middle of block 1; block 2 is dropped and tail of block 1 is zeroed.
        reg.truncate((BLOCK_SZ + 64) as u64).await.unwrap();
        assert_eq!(reg.inner.lock_save_irq().blocks.len(), 2);
        reg.truncate((BLOCK_SZ * 2) as u64).await.unwrap();
        let mut tail = [0xFFu8; 64];
        assert_eq!(
            reg.read_at((BLOCK_SZ + 64) as u64, &mut tail)
                .await
                .unwrap(),
            64
        );
        assert!(tail.iter().all(|&b| b == 0));

        // Sparse expand beyond allocated blocks, then shrink back while still sparse.
        reg.truncate((BLOCK_SZ * 5) as u64).await.unwrap();
        assert_eq!(reg.inner.lock_save_irq().blocks.len(), 2);
        reg.truncate((BLOCK_SZ * 4 + 10) as u64).await.unwrap();
        assert_eq!(reg.inner.lock_save_irq().blocks.len(), 2);
        assert_eq!(
            reg.getattr().await.unwrap().size,
            (BLOCK_SZ * 4 + 10) as u64
        );

        // Truncate to zero releases every block cleanly.
        reg.truncate(0).await.unwrap();
        assert!(reg.inner.lock_save_irq().blocks.is_empty());
        assert_eq!(reg.read_at(0, &mut tail).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn test_casefold_directory_ops_and_guards() {
        let fs = setup_fs();
        let root = fs.root_inode().await.unwrap();
        assert_eq!(root.case_sensitivity(), CaseSensitivity::Sensitive);

        let dir = root
            .create(
                "WinePrefix",
                FileType::Directory,
                FilePermissions::empty(),
                None,
            )
            .await
            .unwrap();
        dir.set_case_sensitivity(CaseSensitivity::Mixed).unwrap();
        assert_eq!(dir.case_sensitivity(), CaseSensitivity::Mixed);

        // Child directory inherits parent casefold mode.
        let sub = dir
            .create(
                "Drive_C",
                FileType::Directory,
                FilePermissions::empty(),
                None,
            )
            .await
            .unwrap();
        assert_eq!(sub.case_sensitivity(), CaseSensitivity::Mixed);
        assert!(dir.lookup("drive_c").await.is_ok());

        // Case-preserving create + case-insensitive lookup + collision rejection.
        let f = sub
            .create(
                "Kernel32.DLL",
                FileType::File,
                FilePermissions::empty(),
                None,
            )
            .await
            .unwrap();
        f.write_at(0, b"PE").await.unwrap();
        let found = sub.lookup("kernel32.dll").await.unwrap();
        let mut buf = [0u8; 2];
        assert_eq!(found.read_at(0, &mut buf).await.unwrap(), 2);
        assert_eq!(&buf, b"PE");

        let dup = sub
            .create(
                "KERNEL32.dll",
                FileType::File,
                FilePermissions::empty(),
                None,
            )
            .await
            .err()
            .unwrap();
        assert!(matches!(dup, KernelError::Fs(FsError::AlreadyExists)));

        // Non-empty directory cannot disable casefold.
        let err = sub
            .set_case_sensitivity(CaseSensitivity::Sensitive)
            .unwrap_err();
        assert!(matches!(err, KernelError::Fs(FsError::DirectoryNotEmpty)));

        // Case-insensitive unlink empties directory and allows toggling back.
        sub.unlink("kernel32.DLL").await.unwrap();
        sub.set_case_sensitivity(CaseSensitivity::Sensitive)
            .unwrap();
        assert_eq!(sub.case_sensitivity(), CaseSensitivity::Sensitive);
    }
}
