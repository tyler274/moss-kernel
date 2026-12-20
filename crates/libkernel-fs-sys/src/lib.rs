//! Pure-safe `#![no_std]` static `sysfs` virtual filesystem.
//!
//! Exposes `/sys/{dev/{block,char},devices,firmware,fs/cgroup,kernel}` with
//! deterministic non-zero inode IDs derived via `FxHasher`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::{boxed::Box, string::ToString, sync::Arc, vec::Vec};
use async_trait::async_trait;
use core::hash::Hasher;
use libkernel_core::error::{FsError, KernelError, Result};
use libkernel_vfs::{
    DirStream, Dirent, FileType, Filesystem, Inode, InodeId, SYSFS_ID, SimpleDirStream,
    attr::FileAttr,
};

/// Linux `SYSFS_MAGIC`.
pub const SYSFS_MAGIC: u64 = 0x6265_6572;

/// Deterministically generates a non-zero inode ID for `path_segments`.
#[must_use]
pub fn get_inode_id(path_segments: &[&str]) -> u64 {
    let mut hasher = rustc_hash::FxHasher::default();
    hasher.write(b"sysfs");
    for segment in path_segments {
        hasher.write(segment.as_bytes());
    }
    let hash = hasher.finish();
    assert_ne!(hash, 0, "Generated inode ID cannot be zero");
    hash
}

macro_rules! static_dir {
    ($name:ident, $path:expr, $( $entry_name:expr => $entry_type:expr, $entry_ident:ident ),* $(,)? ) => {
        struct $name {
            id: InodeId,
            attr: FileAttr,
        }

        impl $name {
            fn new(id: InodeId) -> Self {
                Self {
                    id,
                    attr: FileAttr {
                        file_type: FileType::Directory,
                        ..FileAttr::default()
                    },
                }
            }

            const fn num_entries() -> usize {
                0 $(+ { let _ = $entry_name; 1 })*
            }
        }

        #[async_trait]
        impl Inode for $name {
            fn id(&self) -> InodeId {
                self.id
            }

            async fn getattr(&self) -> Result<FileAttr> {
                Ok(self.attr.clone())
            }

            async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
                match name {
                    $(
                        $entry_name => {
                            let inode_id = InodeId::from_fsid_and_inodeid(
                                SYSFS_ID,
                                get_inode_id(&[$path, $entry_name]),
                            );
                            Ok(Arc::new($entry_ident::new(inode_id)))
                        },
                    )*
                    _ => Err(KernelError::Fs(FsError::NotFound)),
                }
            }

            async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
                #[allow(unused_mut)]
                let mut entries: Vec<Dirent> = Vec::with_capacity(Self::num_entries());
                $(
                    entries.push(Dirent {
                        id: InodeId::from_fsid_and_inodeid(
                            SYSFS_ID,
                            get_inode_id(&[$path, $entry_name]),
                        ),
                        name: $entry_name.to_string(),
                        offset: (entries.len() + 1) as u64,
                        file_type: $entry_type,
                    });
                )*
                Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
            }

            fn as_any(&self) -> &dyn core::any::Any {
                self
            }
        }
    };
}

static_dir! {
    DevBlockInode,
    "dev/block",
}

static_dir! {
    DevCharInode,
    "dev/char",
}

static_dir! {
    DevInode,
    "dev",
    "block" => FileType::Directory, DevBlockInode,
    "char" => FileType::Directory, DevCharInode,
}

static_dir! {
    DevicesInode,
    "devices",
}

static_dir! {
    FirmwareInode,
    "firmware",
}

static_dir! {
    CgroupInode,
    "fs/cgroup",
}

static_dir! {
    FsInode,
    "fs",
    "cgroup" => FileType::Directory, CgroupInode,
}

static_dir! {
    KernelInode,
    "kernel",
}

static_dir! {
    RootInode,
    "",
    "dev" => FileType::Directory, DevInode,
    "devices" => FileType::Directory, DevicesInode,
    "firmware" => FileType::Directory, FirmwareInode,
    "fs" => FileType::Directory, FsInode,
    "kernel" => FileType::Directory, KernelInode,
}

/// Static virtual `sysfs` filesystem instance.
pub struct SysFs {
    root: Arc<RootInode>,
}

impl SysFs {
    /// Creates a new [`SysFs`] rooted at the static directory hierarchy.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            root: Arc::new(RootInode::new(InodeId::from_fsid_and_inodeid(
                SYSFS_ID,
                get_inode_id(&[]),
            ))),
        })
    }
}

#[async_trait]
impl Filesystem for SysFs {
    async fn root_inode(&self) -> Result<Arc<dyn Inode>> {
        Ok(self.root.clone())
    }

    fn id(&self) -> u64 {
        SYSFS_ID
    }

    fn magic(&self) -> u64 {
        SYSFS_MAGIC
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sysfs_root_and_nested_lookups() {
        let fs = SysFs::new();
        assert_eq!(fs.id(), SYSFS_ID);
        assert_eq!(fs.magic(), SYSFS_MAGIC);
        let root = fs.root_inode().await.expect("root");
        let dev = root.lookup("dev").await.expect("dev");
        assert!(dev.lookup("block").await.is_ok());
        assert!(dev.lookup("char").await.is_ok());
        assert!(dev.lookup("missing").await.is_err());

        let fs_dir = root.lookup("fs").await.expect("fs");
        assert!(fs_dir.lookup("cgroup").await.is_ok());
        assert!(root.lookup("devices").await.is_ok());
        assert!(root.lookup("firmware").await.is_ok());
        assert!(root.lookup("kernel").await.is_ok());
    }

    #[tokio::test]
    async fn sysfs_readdir_and_deterministic_ids() {
        let fs = SysFs::new();
        let root = fs.root_inode().await.expect("root");
        let mut s = root.readdir(0).await.expect("readdir");
        let mut names = Vec::new();
        while let Some(d) = s.next_entry().await.expect("entry") {
            names.push(d.name);
        }
        assert_eq!(
            names,
            alloc::vec!["dev", "devices", "firmware", "fs", "kernel"]
        );
        assert_eq!(
            get_inode_id(&["dev", "char"]),
            get_inode_id(&["dev", "char"])
        );
        assert_ne!(
            get_inode_id(&["dev", "char"]),
            get_inode_id(&["dev", "block"])
        );
    }
}
