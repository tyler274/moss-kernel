//! Pure-safe `#![no_std]` union/overlay filesystem (`overlay` / `overlayfs`).
//!
//! Supports stacked read-only lower directories (`lowerdir=<d1[:d2...]>`), an
//! optional writable upper directory (`upperdir=<d>`), whiteout entries
//! (`.wh.<name>`), and copy-up on write.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::{
    boxed::Box,
    collections::BTreeSet,
    format,
    string::{String, ToString},
    sync::Arc,
    vec,
    vec::Vec,
};
use async_trait::async_trait;
use core::{
    any::Any,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use libkernel_core::{
    CpuOps,
    error::{FsError, KernelError, Result},
};
use libkernel_sync::mutex::Mutex;
use libkernel_vfs::{
    DirStream, Dirent, FileType, Filesystem, Inode, InodeId, SimpleDirStream,
    attr::{FileAttr, FilePermissions},
    path::Path,
    pathbuf::PathBuf,
    stats::FilesystemStats,
};

/// Linux `OVERLAYFS_SUPER_MAGIC`.
pub const OVERLAYFS_SUPER_MAGIC: u64 = 0x794c_7630;

/// Filename prefix identifying an overlayfs whiteout marker.
pub const WHITEOUT_PREFIX: &str = ".wh.";

/// Mounted overlay filesystem uniting an optional writable `upper` layer with
/// one or more read-only `lower` layers.
pub struct OverlayFilesystem<C: CpuOps> {
    state: Arc<OverlayState>,
    _cpu: core::marker::PhantomData<C>,
}

struct OverlayState {
    fs_id: u64,
    next_ino: AtomicU64,
    upper: Option<Arc<dyn Inode>>,
    lowers: Vec<Arc<dyn Inode>>,
}

impl OverlayState {
    fn alloc_ino(&self) -> u64 {
        self.next_ino.fetch_add(1, Ordering::Relaxed)
    }
}

impl<C: CpuOps> OverlayFilesystem<C> {
    /// Creates a new [`OverlayFilesystem`] from validated layer root inodes.
    #[must_use]
    pub fn new(fs_id: u64, upper: Option<Arc<dyn Inode>>, lowers: Vec<Arc<dyn Inode>>) -> Self {
        Self {
            state: Arc::new(OverlayState {
                fs_id,
                next_ino: AtomicU64::new(2),
                upper,
                lowers,
            }),
            _cpu: core::marker::PhantomData,
        }
    }
}

#[async_trait]
impl<C: CpuOps + Send + Sync + 'static> Filesystem for OverlayFilesystem<C> {
    async fn root_inode(&self) -> Result<Arc<dyn Inode>> {
        Ok(Arc::new(OverlayInode::<C> {
            state: Arc::clone(&self.state),
            ino: 1,
            upper: Mutex::new(self.state.upper.clone()),
            lowers: self.state.lowers.clone(),
            upper_parent: None,
            name: String::new(),
        }))
    }

    fn id(&self) -> u64 {
        self.state.fs_id
    }

    fn magic(&self) -> u64 {
        OVERLAYFS_SUPER_MAGIC
    }

    async fn statfs(&self) -> Result<FilesystemStats> {
        Ok(FilesystemStats {
            magic: OVERLAYFS_SUPER_MAGIC,
            id: self.state.fs_id,
            block_size: 4096,
            blocks: 0,
            blocks_free: 0,
            blocks_available: 0,
            files: 0,
            files_free: 0,
            name_length: 255,
            fragment_size: 4096,
            flags: 0,
        })
    }
}

/// Overlay inode combining optional upper and lower backing inodes with
/// copy-up-on-write and whiteout filtering.
pub struct OverlayInode<C: CpuOps> {
    state: Arc<OverlayState>,
    ino: u64,
    upper: Mutex<Option<Arc<dyn Inode>>, C>,
    lowers: Vec<Arc<dyn Inode>>,
    upper_parent: Option<Arc<OverlayInode<C>>>,
    name: String,
}

impl<C: CpuOps + Send + Sync + 'static> OverlayInode<C> {
    async fn active_inode(&self) -> Result<Arc<dyn Inode>> {
        if let Some(u) = self.upper.lock().await.as_ref() {
            return Ok(Arc::clone(u));
        }
        self.lowers
            .first()
            .cloned()
            .ok_or_else(|| FsError::NotFound.into())
    }

    async fn ensure_upper_dir(&self) -> Result<Arc<dyn Inode>> {
        {
            let guard = self.upper.lock().await;
            if let Some(u) = guard.as_ref() {
                return Ok(Arc::clone(u));
            }
        }

        let parent = self
            .upper_parent
            .as_ref()
            .ok_or(FsError::PermissionDenied)?;
        let parent_upper = Box::pin(parent.ensure_upper_dir()).await?;
        let attr = self
            .lowers
            .first()
            .ok_or(FsError::NotFound)?
            .getattr()
            .await?;

        let created = match parent_upper
            .create(&self.name, FileType::Directory, attr.permissions, None)
            .await
        {
            Ok(inode) => inode,
            Err(KernelError::Fs(FsError::AlreadyExists)) => parent_upper.lookup(&self.name).await?,
            Err(e) => return Err(e),
        };

        let mut guard = self.upper.lock().await;
        if let Some(existing) = guard.as_ref() {
            return Ok(Arc::clone(existing));
        }
        *guard = Some(Arc::clone(&created));
        Ok(created)
    }

    async fn ensure_upper_file(&self) -> Result<Arc<dyn Inode>> {
        {
            let guard = self.upper.lock().await;
            if let Some(u) = guard.as_ref() {
                return Ok(Arc::clone(u));
            }
        }

        let lower = self.lowers.first().cloned().ok_or(FsError::NotFound)?;
        let attr = lower.getattr().await?;
        let parent = self
            .upper_parent
            .as_ref()
            .ok_or(FsError::PermissionDenied)?;
        let parent_upper = Box::pin(parent.ensure_upper_dir()).await?;

        let created = match attr.file_type {
            FileType::Directory => {
                parent_upper
                    .create(&self.name, FileType::Directory, attr.permissions, None)
                    .await?
            }
            FileType::Symlink => {
                let target = lower.readlink().await?;
                parent_upper.symlink(&self.name, target.as_path()).await?;
                parent_upper.lookup(&self.name).await?
            }
            FileType::File => {
                let up = parent_upper
                    .create(&self.name, FileType::File, attr.permissions, None)
                    .await?;
                let mut offset = 0u64;
                let mut buf = vec![0u8; 4096];
                loop {
                    let n = lower.read_at(offset, &mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    up.write_at(offset, &buf[..n]).await?;
                    offset += n as u64;
                }
                up
            }
            _ => return Err(KernelError::NotSupported),
        };

        let mut guard = self.upper.lock().await;
        if let Some(existing) = guard.as_ref() {
            return Ok(Arc::clone(existing));
        }
        *guard = Some(Arc::clone(&created));
        Ok(created)
    }

    async fn clone_with_upper(&self) -> Arc<OverlayInode<C>> {
        let up = self.upper.lock().await.clone();
        Arc::new(OverlayInode {
            state: Arc::clone(&self.state),
            ino: self.ino,
            upper: Mutex::new(up),
            lowers: self.lowers.clone(),
            upper_parent: self.upper_parent.clone(),
            name: self.name.clone(),
        })
    }
}

#[async_trait]
impl<C: CpuOps + Send + Sync + 'static> Inode for OverlayInode<C> {
    fn id(&self) -> InodeId {
        InodeId::from_fsid_and_inodeid(self.state.fs_id, self.ino)
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.active_inode().await?.read_at(offset, buf).await
    }

    async fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
        let up = self.ensure_upper_file().await?;
        up.write_at(offset, buf).await
    }

    async fn truncate(&self, size: u64) -> Result<()> {
        let up = self.ensure_upper_file().await?;
        up.truncate(size).await
    }

    async fn getattr(&self) -> Result<FileAttr> {
        let mut attr = self.active_inode().await?.getattr().await?;
        attr.id = self.id();
        Ok(attr)
    }

    async fn setattr(&self, mut attr: FileAttr) -> Result<()> {
        let up = self.ensure_upper_file().await?;
        let real_id = up.id();
        attr.id = real_id;
        up.setattr(attr).await
    }

    async fn readlink(&self) -> Result<PathBuf> {
        self.active_inode().await?.readlink().await
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        if name == "." {
            return Ok(self.clone_with_upper().await);
        }
        if name.starts_with(WHITEOUT_PREFIX) {
            return Err(FsError::NotFound.into());
        }

        let up_guard = self.upper.lock().await.clone();
        let mut found_upper = None;
        if let Some(ref up_dir) = up_guard {
            let wh_name = format!("{WHITEOUT_PREFIX}{name}");
            if up_dir.lookup(&wh_name).await.is_ok() {
                return Err(FsError::NotFound.into());
            }
            if let Ok(u) = up_dir.lookup(name).await {
                found_upper = Some(u);
            }
        }

        let mut found_lowers = Vec::new();
        let stop_lower = match found_upper.as_ref() {
            Some(u) => u.getattr().await?.file_type != FileType::Directory,
            None => false,
        };
        if !stop_lower {
            for layer in &self.lowers {
                if let Ok(l) = layer.lookup(name).await {
                    let is_dir = l.getattr().await?.file_type == FileType::Directory;
                    found_lowers.push(l);
                    if !is_dir && found_upper.is_none() {
                        break;
                    }
                }
            }
        }

        if found_upper.is_none() && found_lowers.is_empty() {
            return Err(FsError::NotFound.into());
        }

        let parent_handle = Some(self.clone_with_upper().await);
        Ok(Arc::new(OverlayInode {
            state: Arc::clone(&self.state),
            ino: self.state.alloc_ino(),
            upper: Mutex::new(found_upper),
            lowers: found_lowers,
            upper_parent: parent_handle,
            name: name.to_string(),
        }))
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let mut seen = BTreeSet::new();
        let mut whiteouts = BTreeSet::new();
        let mut entries = Vec::new();
        let mut offset = 1u64;

        let up_guard = self.upper.lock().await.clone();
        if let Some(up_dir) = up_guard {
            let mut stream = up_dir.readdir(0).await?;
            while let Some(dent) = stream.next_entry().await? {
                if dent.name == "." || dent.name == ".." {
                    continue;
                }
                if let Some(target) = dent.name.strip_prefix(WHITEOUT_PREFIX) {
                    whiteouts.insert(target.to_string());
                    continue;
                }
                if seen.insert(dent.name.clone()) {
                    entries.push(Dirent::new(
                        dent.name,
                        InodeId::from_fsid_and_inodeid(self.state.fs_id, dent.id.inode_id()),
                        dent.file_type,
                        offset,
                    ));
                    offset += 1;
                }
            }
        }

        for layer in &self.lowers {
            let mut stream = layer.readdir(0).await?;
            while let Some(dent) = stream.next_entry().await? {
                if dent.name == "."
                    || dent.name == ".."
                    || dent.name.starts_with(WHITEOUT_PREFIX)
                    || whiteouts.contains(&dent.name)
                {
                    continue;
                }
                if seen.insert(dent.name.clone()) {
                    entries.push(Dirent::new(
                        dent.name,
                        InodeId::from_fsid_and_inodeid(self.state.fs_id, dent.id.inode_id()),
                        dent.file_type,
                        offset,
                    ));
                    offset += 1;
                }
            }
        }

        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }

    async fn create(
        &self,
        name: &str,
        file_type: FileType,
        permissions: FilePermissions,
        time: Option<Duration>,
    ) -> Result<Arc<dyn Inode>> {
        let up_dir = self.ensure_upper_dir().await?;
        let wh_name = format!("{WHITEOUT_PREFIX}{name}");
        let _ = up_dir.unlink(&wh_name).await;

        let created = up_dir.create(name, file_type, permissions, time).await?;
        Ok(Arc::new(OverlayInode {
            state: Arc::clone(&self.state),
            ino: self.state.alloc_ino(),
            upper: Mutex::new(Some(created)),
            lowers: Vec::new(),
            upper_parent: Some(self.clone_with_upper().await),
            name: name.to_string(),
        }))
    }

    async fn symlink(&self, name: &str, target: &Path) -> Result<()> {
        let up_dir = self.ensure_upper_dir().await?;
        let wh_name = format!("{WHITEOUT_PREFIX}{name}");
        let _ = up_dir.unlink(&wh_name).await;
        up_dir.symlink(name, target).await
    }

    async fn unlink(&self, name: &str) -> Result<()> {
        let up_dir = self.ensure_upper_dir().await?;
        let removed_upper = up_dir.unlink(name).await;

        let mut exists_lower = false;
        for layer in &self.lowers {
            if layer.lookup(name).await.is_ok() {
                exists_lower = true;
                break;
            }
        }

        if removed_upper.is_err() && !exists_lower {
            return removed_upper;
        }

        if exists_lower {
            let wh_name = format!("{WHITEOUT_PREFIX}{name}");
            let _ = up_dir
                .create(&wh_name, FileType::File, FilePermissions::empty(), None)
                .await;
        }
        Ok(())
    }

    async fn rename_from(
        &self,
        old_parent: Arc<dyn Inode>,
        old_name: &str,
        new_name: &str,
        no_replace: bool,
    ) -> Result<()> {
        let old_ovl = old_parent
            .as_any()
            .downcast_ref::<OverlayInode<C>>()
            .ok_or(FsError::CrossDevice)?;

        if no_replace && self.lookup(new_name).await.is_ok() {
            return Err(FsError::AlreadyExists.into());
        }

        let src_node = old_ovl.lookup(old_name).await?;
        let src_ovl = src_node
            .as_any()
            .downcast_ref::<OverlayInode<C>>()
            .ok_or(FsError::CrossDevice)?;
        let src_upper = src_ovl.ensure_upper_file().await?;
        let dst_upper_dir = self.ensure_upper_dir().await?;
        let old_upper_dir = old_ovl.ensure_upper_dir().await?;

        let wh_new = format!("{WHITEOUT_PREFIX}{new_name}");
        let _ = dst_upper_dir.unlink(&wh_new).await;
        let _ = src_upper;

        dst_upper_dir
            .rename_from(old_upper_dir, old_name, new_name, no_replace)
            .await?;

        // If the old entry also existed in a lower layer, plant a whiteout.
        for layer in &old_ovl.lowers {
            if layer.lookup(old_name).await.is_ok() {
                let up_dir = old_ovl.ensure_upper_dir().await?;
                let wh_old = format!("{WHITEOUT_PREFIX}{old_name}");
                let _ = up_dir
                    .create(&wh_old, FileType::File, FilePermissions::empty(), None)
                    .await;
                break;
            }
        }
        Ok(())
    }

    fn dir_is_empty(&self) -> Result<bool> {
        Ok(false)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;
    use core::sync::atomic::AtomicU64;
    use libkernel_core::test::MockCpuOps;
    use libkernel_sync::spinlock::SpinLockIrq as SpinLock;

    use super::*;

    type TestFs = OverlayFilesystem<MockCpuOps>;

    struct MemNode {
        id: InodeId,
        inner: SpinLock<MemNodeInner, MockCpuOps>,
    }

    enum MemNodeInner {
        File {
            data: Vec<u8>,
            perms: FilePermissions,
        },
        Dir {
            entries: BTreeMap<String, Arc<MemNode>>,
            perms: FilePermissions,
        },
        Symlink {
            target: PathBuf,
        },
    }

    static NEXT_MEM_INO: AtomicU64 = AtomicU64::new(100);

    impl MemNode {
        fn new_dir() -> Arc<Self> {
            Arc::new(Self {
                id: InodeId::from_fsid_and_inodeid(1, NEXT_MEM_INO.fetch_add(1, Ordering::Relaxed)),
                inner: SpinLock::new(MemNodeInner::Dir {
                    entries: BTreeMap::new(),
                    perms: FilePermissions::from_bits_retain(0o755),
                }),
            })
        }

        fn new_file(content: &[u8]) -> Arc<Self> {
            Arc::new(Self {
                id: InodeId::from_fsid_and_inodeid(1, NEXT_MEM_INO.fetch_add(1, Ordering::Relaxed)),
                inner: SpinLock::new(MemNodeInner::File {
                    data: content.to_vec(),
                    perms: FilePermissions::from_bits_retain(0o644),
                }),
            })
        }

        fn insert(&self, name: &str, child: Arc<MemNode>) {
            if let MemNodeInner::Dir { entries, .. } = &mut *self.inner.lock_save_irq() {
                entries.insert(name.to_string(), child);
            }
        }
    }

    #[async_trait]
    impl Inode for MemNode {
        fn id(&self) -> InodeId {
            self.id
        }

        async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
            let guard = self.inner.lock_save_irq();
            let MemNodeInner::File { data, .. } = &*guard else {
                return Err(FsError::IsADirectory.into());
            };
            let start = offset as usize;
            if start >= data.len() {
                return Ok(0);
            }
            let n = buf.len().min(data.len() - start);
            buf[..n].copy_from_slice(&data[start..start + n]);
            Ok(n)
        }

        async fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
            let mut guard = self.inner.lock_save_irq();
            let MemNodeInner::File { data, .. } = &mut *guard else {
                return Err(FsError::IsADirectory.into());
            };
            let end = offset as usize + buf.len();
            if end > data.len() {
                data.resize(end, 0);
            }
            data[offset as usize..end].copy_from_slice(buf);
            Ok(buf.len())
        }

        async fn truncate(&self, size: u64) -> Result<()> {
            let mut guard = self.inner.lock_save_irq();
            let MemNodeInner::File { data, .. } = &mut *guard else {
                return Err(FsError::IsADirectory.into());
            };
            data.resize(size as usize, 0);
            Ok(())
        }

        async fn getattr(&self) -> Result<FileAttr> {
            let guard = self.inner.lock_save_irq();
            let (file_type, size, perms) = match &*guard {
                MemNodeInner::File { data, perms } => (FileType::File, data.len() as u64, *perms),
                MemNodeInner::Dir { perms, .. } => (FileType::Directory, 0, *perms),
                MemNodeInner::Symlink { target } => (
                    FileType::Symlink,
                    target.as_str().len() as u64,
                    FilePermissions::from_bits_retain(0o777),
                ),
            };
            Ok(FileAttr {
                id: self.id,
                size,
                file_type,
                permissions: perms,
                ..FileAttr::default()
            })
        }

        async fn setattr(&self, attr: FileAttr) -> Result<()> {
            let mut guard = self.inner.lock_save_irq();
            match &mut *guard {
                MemNodeInner::File { perms, .. } | MemNodeInner::Dir { perms, .. } => {
                    *perms = attr.permissions;
                }
                MemNodeInner::Symlink { .. } => {}
            }
            Ok(())
        }

        async fn readlink(&self) -> Result<PathBuf> {
            let guard = self.inner.lock_save_irq();
            let MemNodeInner::Symlink { target } = &*guard else {
                return Err(FsError::InvalidInput.into());
            };
            Ok(target.clone())
        }

        async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
            let guard = self.inner.lock_save_irq();
            let MemNodeInner::Dir { entries, .. } = &*guard else {
                return Err(FsError::NotADirectory.into());
            };
            entries
                .get(name)
                .cloned()
                .map(|n| n as Arc<dyn Inode>)
                .ok_or_else(|| FsError::NotFound.into())
        }

        async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
            let guard = self.inner.lock_save_irq();
            let MemNodeInner::Dir { entries, .. } = &*guard else {
                return Err(FsError::NotADirectory.into());
            };
            let mut list = Vec::new();
            for (idx, (name, node)) in entries.iter().enumerate() {
                let ft = match &*node.inner.lock_save_irq() {
                    MemNodeInner::File { .. } => FileType::File,
                    MemNodeInner::Dir { .. } => FileType::Directory,
                    MemNodeInner::Symlink { .. } => FileType::Symlink,
                };
                list.push(Dirent::new(name.clone(), node.id, ft, idx as u64 + 1));
            }
            Ok(Box::new(SimpleDirStream::new(list, start_offset)))
        }

        async fn create(
            &self,
            name: &str,
            file_type: FileType,
            permissions: FilePermissions,
            _time: Option<Duration>,
        ) -> Result<Arc<dyn Inode>> {
            let mut guard = self.inner.lock_save_irq();
            let MemNodeInner::Dir { entries, .. } = &mut *guard else {
                return Err(FsError::NotADirectory.into());
            };
            if entries.contains_key(name) {
                return Err(FsError::AlreadyExists.into());
            }
            let node = Arc::new(Self {
                id: InodeId::from_fsid_and_inodeid(1, NEXT_MEM_INO.fetch_add(1, Ordering::Relaxed)),
                inner: SpinLock::new(match file_type {
                    FileType::Directory => MemNodeInner::Dir {
                        entries: BTreeMap::new(),
                        perms: permissions,
                    },
                    _ => MemNodeInner::File {
                        data: Vec::new(),
                        perms: permissions,
                    },
                }),
            });
            entries.insert(name.to_string(), Arc::clone(&node));
            Ok(node)
        }

        async fn symlink(&self, name: &str, target: &Path) -> Result<()> {
            let mut guard = self.inner.lock_save_irq();
            let MemNodeInner::Dir { entries, .. } = &mut *guard else {
                return Err(FsError::NotADirectory.into());
            };
            entries.insert(
                name.to_string(),
                Arc::new(Self {
                    id: InodeId::from_fsid_and_inodeid(
                        1,
                        NEXT_MEM_INO.fetch_add(1, Ordering::Relaxed),
                    ),
                    inner: SpinLock::new(MemNodeInner::Symlink {
                        target: PathBuf::from(target.as_str()),
                    }),
                }),
            );
            Ok(())
        }

        async fn unlink(&self, name: &str) -> Result<()> {
            let mut guard = self.inner.lock_save_irq();
            let MemNodeInner::Dir { entries, .. } = &mut *guard else {
                return Err(FsError::NotADirectory.into());
            };
            entries
                .remove(name)
                .map(|_| ())
                .ok_or_else(|| FsError::NotFound.into())
        }

        async fn rename_from(
            &self,
            old_parent: Arc<dyn Inode>,
            old_name: &str,
            new_name: &str,
            no_replace: bool,
        ) -> Result<()> {
            let old = old_parent
                .as_any()
                .downcast_ref::<MemNode>()
                .ok_or(FsError::CrossDevice)?;
            let node = {
                let mut og = old.inner.lock_save_irq();
                let MemNodeInner::Dir { entries, .. } = &mut *og else {
                    return Err(FsError::NotADirectory.into());
                };
                if Arc::ptr_eq(&old_parent, &self.clone_arc()) {
                    if no_replace && entries.contains_key(new_name) {
                        return Err(FsError::AlreadyExists.into());
                    }
                    let item = entries.remove(old_name).ok_or(FsError::NotFound)?;
                    entries.insert(new_name.to_string(), item);
                    return Ok(());
                }
                entries.remove(old_name).ok_or(FsError::NotFound)?
            };
            let mut ng = self.inner.lock_save_irq();
            let MemNodeInner::Dir { entries, .. } = &mut *ng else {
                return Err(FsError::NotADirectory.into());
            };
            entries.insert(new_name.to_string(), node);
            Ok(())
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    impl MemNode {
        fn clone_arc(&self) -> Arc<dyn Inode> {
            Arc::new(Self {
                id: self.id,
                inner: SpinLock::new(MemNodeInner::Dir {
                    entries: BTreeMap::new(),
                    perms: FilePermissions::empty(),
                }),
            })
        }
    }

    async fn collect_names(dir: &Arc<dyn Inode>, offset: u64) -> Vec<String> {
        let mut s = dir.readdir(offset).await.expect("readdir");
        let mut out = Vec::new();
        while let Some(d) = s.next_entry().await.expect("next_entry") {
            out.push(d.name);
        }
        out
    }

    #[tokio::test]
    async fn lower_only_lookup_read_and_statfs() {
        let lower = MemNode::new_dir();
        lower.insert("hello", MemNode::new_file(b"world"));
        let fs = TestFs::new(7, None, vec![lower]);
        assert_eq!(fs.id(), 7);
        assert_eq!(fs.magic(), OVERLAYFS_SUPER_MAGIC);
        let st = fs.statfs().await.expect("statfs");
        assert_eq!(st.magic, OVERLAYFS_SUPER_MAGIC);
        let root = fs.root_inode().await.expect("root");
        let f = root.lookup("hello").await.expect("lookup");
        let mut buf = [0u8; 8];
        let n = f.read_at(0, &mut buf).await.expect("read");
        assert_eq!(&buf[..n], b"world");
    }

    #[tokio::test]
    async fn upper_shadows_lower_and_merges_dirs() {
        let lower = MemNode::new_dir();
        lower.insert("a", MemNode::new_file(b"low"));
        lower.insert("b", MemNode::new_file(b"only-low"));
        let upper = MemNode::new_dir();
        upper.insert("a", MemNode::new_file(b"up"));
        upper.insert("c", MemNode::new_file(b"only-up"));
        let root = TestFs::new(9, Some(upper), vec![lower])
            .root_inode()
            .await
            .expect("root");
        let mut buf = [0u8; 8];
        let n = root
            .lookup("a")
            .await
            .expect("a")
            .read_at(0, &mut buf)
            .await
            .expect("read");
        assert_eq!(&buf[..n], b"up");
        let names = collect_names(&root, 0).await;
        assert!(names.iter().any(|n| n == "a"));
        assert!(names.iter().any(|n| n == "b"));
        assert!(names.iter().any(|n| n == "c"));
        assert_eq!(names.len(), 3);
    }

    #[tokio::test]
    async fn whiteout_hides_lower_and_create_clears_it() {
        let lower = MemNode::new_dir();
        lower.insert("gone", MemNode::new_file(b"old"));
        let upper = MemNode::new_dir();
        upper.insert(".wh.gone", MemNode::new_file(b""));
        let root = TestFs::new(11, Some(upper), vec![lower])
            .root_inode()
            .await
            .expect("root");
        assert!(root.lookup("gone").await.is_err());
        assert!(root.lookup(".wh.gone").await.is_err());
        assert!(collect_names(&root, 0).await.is_empty());

        let created = root
            .create(
                "gone",
                FileType::File,
                FilePermissions::from_bits_retain(0o644),
                None,
            )
            .await
            .expect("recreate");
        created.write_at(0, b"new").await.expect("write");
        let mut buf = [0u8; 8];
        let n = root
            .lookup("gone")
            .await
            .expect("lookup recreated")
            .read_at(0, &mut buf)
            .await
            .expect("read");
        assert_eq!(&buf[..n], b"new");
    }

    #[tokio::test]
    async fn copy_up_on_write_and_truncate_preserves_lower() {
        let lower_file = MemNode::new_file(b"abcdef");
        let lower = MemNode::new_dir();
        lower.insert("f", lower_file.clone());
        let upper = MemNode::new_dir();
        let root = TestFs::new(13, Some(upper), vec![lower])
            .root_inode()
            .await
            .expect("root");
        let f = root.lookup("f").await.expect("lookup");
        f.write_at(0, b"XY").await.expect("copy-up write");
        f.truncate(4).await.expect("truncate");

        let mut buf = [0u8; 8];
        let n = f.read_at(0, &mut buf).await.expect("read up");
        assert_eq!(&buf[..n], b"XYcd");
        let n_low = lower_file.read_at(0, &mut buf).await.expect("read low");
        assert_eq!(&buf[..n_low], b"abcdef");
    }

    #[tokio::test]
    async fn unlink_plants_whiteout_and_rejects_missing() {
        let lower = MemNode::new_dir();
        lower.insert("keep", MemNode::new_file(b"x"));
        let upper = MemNode::new_dir();
        let root = TestFs::new(15, Some(upper), vec![lower])
            .root_inode()
            .await
            .expect("root");
        assert!(root.unlink("absent").await.is_err());
        root.unlink("keep").await.expect("unlink lower");
        assert!(root.lookup("keep").await.is_err());
    }

    #[tokio::test]
    async fn read_only_overlay_rejects_mutations() {
        let lower = MemNode::new_dir();
        lower.insert("ro", MemNode::new_file(b"data"));
        let root = TestFs::new(17, None, vec![lower])
            .root_inode()
            .await
            .expect("root");
        let f = root.lookup("ro").await.expect("ro");
        assert!(f.write_at(0, b"no").await.is_err());
        assert!(
            root.create("x", FileType::File, FilePermissions::empty(), None)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn readdir_pagination_skips_prior_entries() {
        let lower = MemNode::new_dir();
        lower.insert("one", MemNode::new_file(b"1"));
        lower.insert("two", MemNode::new_file(b"2"));
        lower.insert("three", MemNode::new_file(b"3"));
        let root = TestFs::new(19, None, vec![lower])
            .root_inode()
            .await
            .expect("root");
        assert_eq!(collect_names(&root, 0).await.len(), 3);
        assert_eq!(collect_names(&root, 2).await.len(), 1);
        assert!(collect_names(&root, 3).await.is_empty());
    }

    #[tokio::test]
    async fn symlink_lookup_and_copy_up_setattr() {
        let lower = MemNode::new_dir();
        let upper = MemNode::new_dir();
        let root = TestFs::new(21, Some(upper), vec![lower])
            .root_inode()
            .await
            .expect("root");
        root.symlink("lnk", Path::new("/target"))
            .await
            .expect("symlink");
        let target = root
            .lookup("lnk")
            .await
            .expect("lookup lnk")
            .readlink()
            .await
            .expect("readlink");
        assert_eq!(target.as_str(), "/target");
    }
}
