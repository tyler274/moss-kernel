//! Union/overlay filesystem driver (`overlay` / `overlayfs`).
//!
//! All layer resolution, whiteout filtering, and copy-up-on-write logic lives
//! in the pure-safe `#![forbid(unsafe_code)]` crate `libkernel_fs_overlay`.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use async_trait::async_trait;
use libkernel::{
    error::{FsError, KernelError, Result},
    fs::{BlockDevice, FileType, Filesystem, path::Path},
};

use crate::{
    arch::ArchImpl,
    drivers::Driver,
    fs::{FilesystemDriver, VFS},
};

/// Mounted overlay filesystem bound to the kernel's CPU interrupt-save ops.
pub type OverlayFilesystem = libkernel_fs_overlay::OverlayFilesystem<ArchImpl>;

pub struct OverlayFsDriver;

impl OverlayFsDriver {
    #[must_use]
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

        let Some(lower_spec) = lower_spec else {
            return Err(KernelError::InvalidValue);
        };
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

        Ok(Arc::new(OverlayFilesystem::new(fs_id, upper, lowers)))
    }
}
