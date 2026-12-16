//! Union/overlay filesystem driver (`overlay` / `overlayfs`).
//!
//! Supports `lowerdir=<dir1[:dir2...]>`, optional `upperdir=<dir>`, and optional
//! `workdir=<dir>` mount options with whiteout (`.wh.<name>`) and copy-up on write.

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
use libkernel::{
    error::{FsError, KernelError, Result},
    fs::{
        BlockDevice, DirStream, Dirent, FileType, Filesystem, Inode, InodeId, SimpleDirStream,
        attr::{FileAttr, FilePermissions},
        path::Path,
        pathbuf::PathBuf,
        stats::FilesystemStats,
    },
};

use crate::{
    drivers::Driver,
    fs::{FilesystemDriver, VFS},
    sync::Mutex,
};

/// Linux `OVERLAYFS_SUPER_MAGIC`.
const OVERLAYFS_SUPER_MAGIC: u64 = 0x794c_7630;
const WHITEOUT_PREFIX: &str = ".wh.";

pub struct OverlayFsDriver;

impl OverlayFsDriver {
    pub fn new() -> Self {
        Self
    }
}

impl Default for OverlayFsDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl Driver for OverlayFsDriver {
    fn name(&self) -> &'static str {
        "overlay"
    }

    fn as_filesystem_driver(self: Arc<Self>) -> Option<Arc<dyn FilesystemDriver>> {
        Some(self)
    }
}

#[async_trait]
impl FilesystemDriver for OverlayFsDriver {
    async fn construct(
        &self,
        _fs_id: u64,
        _blk_dev: Option<Box<dyn BlockDevice>>,
    ) -> Result<Arc<dyn Filesystem>> {
        Err(KernelError::InvalidValue)
    }

    async fn construct_with_options(
        &self,
        fs_id: u64,
        _blk_dev: Option<Box<dyn BlockDevice>>,
        options: Option<&str>,
    ) -> Result<Arc<dyn Filesystem>> {
        let opts = options.ok_or(KernelError::InvalidValue)?;
        let mut lower_spec: Option<&str> = None;
        let mut upper_spec: Option<&str> = None;

        for part in opts.split(',') {
            if let Some(val) = part.strip_prefix("lowerdir=") {
                lower_spec = Some(val);
            } else if let Some(val) = part.strip_prefix("upperdir=") {
                upper_spec = Some(val);
            }
        }

        let lower_spec = lower_spec.ok_or(KernelError::InvalidValue)?;
        let root_base = VFS.root_inode();
        let mut lowers = Vec::new();
        for dir in lower_spec.split(':') {
            if dir.is_empty() {
                continue;
            }
            let inode = VFS
                .resolve_path_absolute(Path::new(dir), root_base.clone())
                .await?;
            if inode.getattr().await?.file_type != FileType::Directory {
                return Err(FsError::NotADirectory.into());
            }
            lowers.push(inode);
        }
        if lowers.is_empty() {
            return Err(KernelError::InvalidValue);
        }

        let upper = match upper_spec {
            Some(dir) if !dir.is_empty() => {
                let inode = VFS.resolve_path_absolute(Path::new(dir), root_base).await?;
                if inode.getattr().await?.file_type != FileType::Directory {
                    return Err(FsError::NotADirectory.into());
                }
                Some(inode)
            }
            _ => None,
        };

        let fs = Arc::new(OverlayFilesystem {
            state: Arc::new(OverlayState {
                fs_id,
                next_ino: AtomicU64::new(2),
                upper,
                lowers,
            }),
        });
        Ok(fs)
    }
}

pub struct OverlayFilesystem {
    state: Arc<OverlayState>,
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

#[async_trait]
impl Filesystem for OverlayFilesystem {
    async fn root_inode(&self) -> Result<Arc<dyn Inode>> {
        Ok(Arc::new(OverlayInode {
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

pub struct OverlayInode {
    state: Arc<OverlayState>,
    ino: u64,
    upper: Mutex<Option<Arc<dyn Inode>>>,
    lowers: Vec<Arc<dyn Inode>>,
    upper_parent: Option<Arc<OverlayInode>>,
    name: String,
}

impl OverlayInode {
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

    async fn clone_with_upper(&self) -> Arc<OverlayInode> {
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
impl Inode for OverlayInode {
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
            .downcast_ref::<OverlayInode>()
            .ok_or(FsError::CrossDevice)?;

        if no_replace && self.lookup(new_name).await.is_ok() {
            return Err(FsError::AlreadyExists.into());
        }

        let src_node = old_ovl.lookup(old_name).await?;
        let src_ovl = src_node
            .as_any()
            .downcast_ref::<OverlayInode>()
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
