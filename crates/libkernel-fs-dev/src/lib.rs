//! Pure-safe `#![no_std]` device virtual filesystem (`devfs`).
//!
//! Stores character-device nodes (`dev_t` major/minor descriptors) at `/dev/<name>`
//! and on-demand subdirectories `/dev/<dir>/<name>` with an initial `/dev/shm`
//! directory.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::{
    boxed::Box,
    collections::BTreeMap,
    string::{String, ToString},
    sync::Arc,
};
use async_trait::async_trait;
use core::any::Any;
use core::sync::atomic::{AtomicU64, Ordering};
use libkernel_core::{
    CpuOps,
    driver::CharDevDescriptor,
    error::{FsError, KernelError, Result},
};
use libkernel_sync::spinlock::SpinLockIrq as SpinLock;
use libkernel_vfs::{
    DEVFS_ID, DirStream, Dirent, FileType, Filesystem, Inode, InodeId,
    attr::{FileAttr, FilePermissions},
};

/// In-memory device virtual filesystem parameterized over CPU interrupt-save ops.
pub struct DevFs<C: CpuOps> {
    root: Arc<DevFsINode<C>>,
    next_inode_id: AtomicU64,
}

impl<C: CpuOps + Send + Sync + 'static> DevFs<C> {
    /// Creates a new [`DevFs`] populated with an empty `/shm` directory.
    #[must_use]
    pub fn new() -> Arc<Self> {
        let shm = DevFsINode {
            id: InodeId::from_fsid_and_inodeid(DEVFS_ID, 1),
            attr: SpinLock::new(FileAttr {
                file_type: FileType::Directory,
                permissions: FilePermissions::from_bits_retain(0o755),
                ..FileAttr::default()
            }),
            kind: InodeKind::Directory(SpinLock::new(BTreeMap::new())),
        };
        let mut root_children = BTreeMap::new();
        root_children.insert("shm".to_string(), Arc::new(shm));
        let root_inode = Arc::new(DevFsINode {
            id: InodeId::from_fsid_and_inodeid(DEVFS_ID, 0),
            attr: SpinLock::new(FileAttr {
                file_type: FileType::Directory,
                permissions: FilePermissions::from_bits_retain(0o755),
                ..FileAttr::default()
            }),
            kind: InodeKind::Directory(SpinLock::new(root_children)),
        });

        Arc::new(Self {
            root: root_inode,
            next_inode_id: AtomicU64::new(2),
        })
    }

    /// Creates a character device node at `/dev/<name>`.
    pub fn mknod(
        &self,
        name: String,
        device_id: CharDevDescriptor,
        permissions: FilePermissions,
    ) -> Result<()> {
        let InodeKind::Directory(ref children) = self.root.kind else {
            return Err(FsError::InvalidFs.into());
        };

        let mut children = children.lock_save_irq();
        if children.contains_key(&name) {
            return Err(KernelError::InUse);
        }

        let id = InodeId::from_fsid_and_inodeid(
            DEVFS_ID,
            self.next_inode_id.fetch_add(1, Ordering::SeqCst),
        );

        let new_inode = Arc::new(DevFsINode {
            id,
            attr: SpinLock::new(FileAttr {
                id,
                file_type: FileType::CharDevice(device_id),
                permissions,
                ..FileAttr::default()
            }),
            kind: InodeKind::CharDevice { device_id },
        });

        children.insert(name, new_inode);
        Ok(())
    }

    /// Creates a character device node at `/dev/<dir_name>/<name>`, creating
    /// `/dev/<dir_name>` on demand if missing.
    pub fn mknod_in_dir(
        &self,
        dir_name: &str,
        name: &str,
        device_id: CharDevDescriptor,
        permissions: FilePermissions,
    ) -> Result<()> {
        let InodeKind::Directory(ref root_children) = self.root.kind else {
            return Err(FsError::InvalidFs.into());
        };

        let subdir = {
            let mut root_map = root_children.lock_save_irq();
            if let Some(existing) = root_map.get(dir_name) {
                existing.clone()
            } else {
                let dir_id = InodeId::from_fsid_and_inodeid(
                    DEVFS_ID,
                    self.next_inode_id.fetch_add(1, Ordering::SeqCst),
                );
                let created = Arc::new(DevFsINode {
                    id: dir_id,
                    attr: SpinLock::new(FileAttr {
                        id: dir_id,
                        file_type: FileType::Directory,
                        permissions: FilePermissions::from_bits_retain(0o755),
                        ..FileAttr::default()
                    }),
                    kind: InodeKind::Directory(SpinLock::new(BTreeMap::new())),
                });
                root_map.insert(dir_name.to_string(), created.clone());
                created
            }
        };

        let InodeKind::Directory(ref dir_children) = subdir.kind else {
            return Err(FsError::NotADirectory.into());
        };

        let mut children = dir_children.lock_save_irq();
        if children.contains_key(name) {
            return Err(KernelError::InUse);
        }

        let id = InodeId::from_fsid_and_inodeid(
            DEVFS_ID,
            self.next_inode_id.fetch_add(1, Ordering::SeqCst),
        );
        let new_inode = Arc::new(DevFsINode {
            id,
            attr: SpinLock::new(FileAttr {
                id,
                file_type: FileType::CharDevice(device_id),
                permissions,
                ..FileAttr::default()
            }),
            kind: InodeKind::CharDevice { device_id },
        });
        children.insert(name.to_string(), new_inode);
        Ok(())
    }

    /// Removes a device node under `/dev/<dir_name>/<name>`, returning `true` if present.
    pub fn unlink_in_dir(&self, dir_name: &str, name: &str) -> bool {
        let InodeKind::Directory(ref root_children) = self.root.kind else {
            return false;
        };
        let subdir = {
            let root_map = root_children.lock_save_irq();
            root_map.get(dir_name).cloned()
        };
        let Some(subdir) = subdir else {
            return false;
        };
        let InodeKind::Directory(ref dir_children) = subdir.kind else {
            return false;
        };
        dir_children.lock_save_irq().remove(name).is_some()
    }
}

#[async_trait]
impl<C: CpuOps + Send + Sync + 'static> Filesystem for DevFs<C> {
    async fn root_inode(&self) -> Result<Arc<dyn Inode>> {
        Ok(self.root.clone())
    }

    fn id(&self) -> u64 {
        DEVFS_ID
    }

    fn magic(&self) -> u64 {
        0x0102_1994
    }
}

enum InodeKind<C: CpuOps> {
    Directory(SpinLock<BTreeMap<String, Arc<DevFsINode<C>>>, C>),
    CharDevice { device_id: CharDevDescriptor },
}

struct DevDirStreamer<C: CpuOps> {
    children: BTreeMap<String, Arc<DevFsINode<C>>>,
    idx: usize,
}

#[async_trait]
impl<C: CpuOps + Send + Sync + 'static> DirStream for DevDirStreamer<C> {
    async fn next_entry(&mut self) -> Result<Option<Dirent>> {
        if let Some((name, inode)) = self.children.iter().nth(self.idx) {
            self.idx += 1;

            Ok(Some(Dirent {
                id: inode.id,
                name: name.clone(),
                file_type: inode.attr.lock_save_irq().file_type,
                offset: self.idx as u64,
            }))
        } else {
            Ok(None)
        }
    }
}

struct DevFsINode<C: CpuOps> {
    id: InodeId,
    attr: SpinLock<FileAttr, C>,
    kind: InodeKind<C>,
}

#[async_trait]
impl<C: CpuOps + Send + Sync + 'static> Inode for DevFsINode<C> {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        match &self.kind {
            InodeKind::Directory(children) => {
                let children = children.lock_save_irq();
                children
                    .get(name)
                    .map(|inode| inode.clone() as Arc<dyn Inode>)
                    .ok_or_else(|| FsError::NotFound.into())
            }
            InodeKind::CharDevice { .. } => Err(FsError::NotADirectory.into()),
        }
    }

    async fn getattr(&self) -> Result<FileAttr> {
        let mut attr = self.attr.lock_save_irq().clone();
        if let InodeKind::CharDevice { device_id } = self.kind {
            attr.file_type = FileType::CharDevice(device_id);
        }
        Ok(attr)
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        match &self.kind {
            InodeKind::Directory(children) => {
                let children = children.lock_save_irq().clone();
                Ok(Box::new(DevDirStreamer {
                    children,
                    idx: start_offset as usize,
                }))
            }
            InodeKind::CharDevice { .. } => Err(FsError::NotADirectory.into()),
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[cfg(test)]
mod tests {
    use libkernel_core::test::MockCpuOps;

    use super::*;

    type TestDevFs = DevFs<MockCpuOps>;

    #[tokio::test]
    async fn root_contains_shm_directory_and_id() {
        let fs = TestDevFs::new();
        assert_eq!(fs.id(), DEVFS_ID);
        assert_eq!(fs.magic(), 0x0102_1994);
        let root = fs.root_inode().await.expect("root");
        let shm = root.lookup("shm").await.expect("shm");
        assert_eq!(
            shm.getattr().await.expect("attr").file_type,
            FileType::Directory
        );
    }

    #[tokio::test]
    async fn mknod_creates_char_device_and_rejects_duplicates() {
        let fs = TestDevFs::new();
        let desc = CharDevDescriptor { major: 1, minor: 3 };
        let perms = FilePermissions::from_bits_retain(0o666);
        fs.mknod("null".to_string(), desc, perms)
            .expect("mknod null");
        assert_eq!(
            fs.mknod("null".to_string(), desc, perms),
            Err(KernelError::InUse)
        );
        let node = fs
            .root_inode()
            .await
            .expect("root")
            .lookup("null")
            .await
            .expect("lookup null");
        let attr = node.getattr().await.expect("getattr");
        assert_eq!(attr.file_type, FileType::CharDevice(desc));
        assert_eq!(attr.permissions.bits(), perms.bits());
        assert!(node.lookup("child").await.is_err());
    }

    #[tokio::test]
    async fn mknod_in_dir_and_unlink_in_dir() {
        let fs = TestDevFs::new();
        let desc = CharDevDescriptor {
            major: 13,
            minor: 64,
        };
        let perms = FilePermissions::from_bits_retain(0o600);
        fs.mknod_in_dir("input", "event0", desc, perms)
            .expect("mknod input/event0");
        assert_eq!(
            fs.mknod_in_dir("input", "event0", desc, perms),
            Err(KernelError::InUse)
        );
        let dir = fs
            .root_inode()
            .await
            .expect("root")
            .lookup("input")
            .await
            .expect("input dir");
        assert_eq!(
            dir.lookup("event0")
                .await
                .expect("event0")
                .getattr()
                .await
                .expect("attr")
                .file_type,
            FileType::CharDevice(desc)
        );
        assert!(fs.unlink_in_dir("input", "event0"));
        assert!(!fs.unlink_in_dir("input", "event0"));
        assert!(!fs.unlink_in_dir("missing", "event0"));
    }

    #[tokio::test]
    async fn mknod_in_dir_rejects_existing_char_device_parent() {
        let fs = TestDevFs::new();
        let desc = CharDevDescriptor { major: 1, minor: 5 };
        fs.mknod("zero".to_string(), desc, FilePermissions::empty())
            .expect("mknod zero");
        assert!(
            fs.mknod_in_dir("zero", "sub", desc, FilePermissions::empty())
                .is_err()
        );
    }

    #[tokio::test]
    async fn readdir_lists_and_paginates_entries() {
        let fs = TestDevFs::new();
        let desc = CharDevDescriptor { major: 1, minor: 3 };
        fs.mknod("alpha".to_string(), desc, FilePermissions::empty())
            .expect("alpha");
        let root = fs.root_inode().await.expect("root");
        let mut s = root.readdir(0).await.expect("readdir");
        let mut names = alloc::vec::Vec::new();
        while let Some(d) = s.next_entry().await.expect("next") {
            names.push(d.name);
        }
        assert_eq!(names, alloc::vec!["alpha", "shm"]);
        let mut s2 = root.readdir(1).await.expect("readdir offset 1");
        assert_eq!(
            s2.next_entry().await.expect("next").map(|d| d.name),
            Some("shm".to_string())
        );
        assert!(s2.next_entry().await.expect("end").is_none());
    }
}
