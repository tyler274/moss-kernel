//! Pure-safe `#![no_std]` static `sysfs` virtual filesystem.
//!
//! Exposes `/sys/{block,dev/{block,char},devices,firmware,fs/cgroup,kernel}`
//! with deterministic non-zero inode IDs derived via `FxHasher` and dynamic
//! `/sys/block/<dev>/<attr>` entries supplied through [`SysfsBlockProvider`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::{
    boxed::Box,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use async_trait::async_trait;
use core::hash::Hasher;
use libkernel_core::error::{FsError, KernelError, Result};
use libkernel_vfs::{
    DirStream, Dirent, FileType, Filesystem, Inode, InodeId, SYSFS_ID, SimpleDirStream,
    attr::{FileAttr, FilePermissions},
};

/// Linux `SYSFS_MAGIC`.
pub const SYSFS_MAGIC: u64 = 0x6265_6572;

/// Virtual page size reported for sysfs attribute files (matching Linux).
const SYSFS_ATTR_SIZE: u64 = 4096;

/// Callbacks implementing a single `/sys/block/<dev>/<attr>` attribute file.
pub trait SysfsAttrOps: Send + Sync {
    /// POSIX permission bits (e.g. `0o444`, `0o644`, `0o200`).
    fn mode(&self) -> u16;

    /// Renders the attribute's current text contents.
    fn read(&self) -> Result<String> {
        Err(KernelError::Fs(FsError::PermissionDenied))
    }

    /// Parses and applies a text write at offset `0`.
    fn write(&self, _raw: &str) -> Result<()> {
        Err(KernelError::Fs(FsError::ReadOnlyFilesystem))
    }
}

/// Dynamic registry backing `/sys/block/<dev>/<attr>` nodes.
pub trait SysfsBlockProvider: Send + Sync {
    /// Sorted names of registered block devices under `/sys/block/`.
    fn devices(&self) -> Vec<String>;

    /// Sorted attribute names under `/sys/block/<dev>/`, or `None` if unknown.
    fn attrs(&self, dev: &str) -> Option<Vec<String>>;

    /// Looks up the attribute handler for `/sys/block/<dev>/<attr>`.
    fn lookup_attr(&self, dev: &str, attr: &str) -> Option<Arc<dyn SysfsAttrOps>>;
}

/// One entry returned by [`SysfsClassProvider`] under `/sys/class/...`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SysfsClassEntryKind {
    /// Virtual subdirectory.
    Dir,
    /// Virtual attribute file.
    Attr,
}

/// Dynamic tree registry backing `/sys/class/<class>/...` hierarchies
/// (e.g. `/sys/class/infiniband/moss0/ports/1/state`).
pub trait SysfsClassProvider: Send + Sync {
    /// Sorted immediate children `(name, kind)` under `path` (`&[]` is `/sys/class`).
    fn children(&self, path: &[String]) -> Option<Vec<(String, SysfsClassEntryKind)>>;

    /// Returns the attribute handler if `path` names a registered attribute file.
    fn lookup_attr(&self, path: &[String]) -> Option<Arc<dyn SysfsAttrOps>>;
}

struct EmptyClassProvider;

impl SysfsClassProvider for EmptyClassProvider {
    fn children(&self, path: &[String]) -> Option<Vec<(String, SysfsClassEntryKind)>> {
        path.is_empty().then(Vec::new)
    }

    fn lookup_attr(&self, _path: &[String]) -> Option<Arc<dyn SysfsAttrOps>> {
        None
    }
}

struct ClassDirInode {
    id: InodeId,
    root_name: &'static str,
    path: Vec<String>,
    provider: Arc<dyn SysfsClassProvider>,
}

#[async_trait]
impl Inode for ClassDirInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(FileAttr {
            id: self.id,
            file_type: FileType::Directory,
            permissions: FilePermissions::from_bits_retain(0o555),
            ..FileAttr::default()
        })
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        let mut child_path = self.path.clone();
        child_path.push(name.to_string());
        let mut segs = Vec::with_capacity(child_path.len() + 1);
        segs.push(self.root_name);
        for p in &child_path {
            segs.push(p.as_str());
        }
        let inode_id = InodeId::from_fsid_and_inodeid(SYSFS_ID, get_inode_id(&segs));
        if let Some(ops) = self.provider.lookup_attr(&child_path) {
            return Ok(Arc::new(SysfsAttrInode::new(inode_id, ops)));
        }
        if self.provider.children(&child_path).is_some() {
            return Ok(Arc::new(ClassDirInode {
                id: inode_id,
                root_name: self.root_name,
                path: child_path,
                provider: Arc::clone(&self.provider),
            }));
        }
        Err(KernelError::Fs(FsError::NotFound))
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let children = self
            .provider
            .children(&self.path)
            .ok_or(KernelError::Fs(FsError::NotFound))?;
        let mut entries = Vec::with_capacity(children.len());
        for (name, kind) in children {
            let mut segs = Vec::with_capacity(self.path.len() + 2);
            segs.push(self.root_name);
            for p in &self.path {
                segs.push(p.as_str());
            }
            segs.push(name.as_str());
            let file_type = match kind {
                SysfsClassEntryKind::Dir => FileType::Directory,
                SysfsClassEntryKind::Attr => FileType::File,
            };
            entries.push(Dirent {
                id: InodeId::from_fsid_and_inodeid(SYSFS_ID, get_inode_id(&segs)),
                name,
                offset: (entries.len() + 1) as u64,
                file_type,
            });
        }
        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

struct EmptyBlockProvider;

impl SysfsBlockProvider for EmptyBlockProvider {
    fn devices(&self) -> Vec<String> {
        Vec::new()
    }

    fn attrs(&self, _dev: &str) -> Option<Vec<String>> {
        None
    }

    fn lookup_attr(&self, _dev: &str, _attr: &str) -> Option<Arc<dyn SysfsAttrOps>> {
        None
    }
}

struct SysfsAttrInode {
    id: InodeId,
    ops: Arc<dyn SysfsAttrOps>,
}

impl SysfsAttrInode {
    fn new(id: InodeId, ops: Arc<dyn SysfsAttrOps>) -> Self {
        Self { id, ops }
    }
}

#[async_trait]
impl Inode for SysfsAttrInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(FileAttr {
            id: self.id,
            size: SYSFS_ATTR_SIZE,
            file_type: FileType::File,
            permissions: FilePermissions::from_bits_retain(self.ops.mode()),
            ..FileAttr::default()
        })
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if (self.ops.mode() & 0o444) == 0 {
            return Err(KernelError::Fs(FsError::PermissionDenied));
        }
        let data = self.ops.read()?;
        let bytes = data.as_bytes();
        let Ok(start) = usize::try_from(offset) else {
            return Ok(0);
        };
        if start >= bytes.len() {
            return Ok(0);
        }
        let n = (bytes.len() - start).min(buf.len());
        buf[..n].copy_from_slice(&bytes[start..start + n]);
        Ok(n)
    }

    async fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
        if offset != 0 {
            return Err(KernelError::InvalidValue);
        }
        if (self.ops.mode() & 0o222) == 0 {
            return Err(KernelError::Fs(FsError::ReadOnlyFilesystem));
        }
        let raw = core::str::from_utf8(buf).map_err(|_| KernelError::InvalidValue)?;
        self.ops.write(raw)?;
        Ok(buf.len())
    }

    async fn truncate(&self, _size: u64) -> Result<()> {
        if (self.ops.mode() & 0o222) == 0 {
            return Err(KernelError::Fs(FsError::ReadOnlyFilesystem));
        }
        // In Linux, kernfs/sysfs attributes ignore O_TRUNC/truncate so callers
        // such as `std::fs::write` and shell `>` redirection can write values.
        Ok(())
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

struct BlockDeviceInode {
    id: InodeId,
    dev: String,
    provider: Arc<dyn SysfsBlockProvider>,
}

impl BlockDeviceInode {
    fn new(id: InodeId, dev: String, provider: Arc<dyn SysfsBlockProvider>) -> Self {
        Self { id, dev, provider }
    }
}

#[async_trait]
impl Inode for BlockDeviceInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(FileAttr {
            id: self.id,
            file_type: FileType::Directory,
            permissions: FilePermissions::from_bits_retain(0o555),
            ..FileAttr::default()
        })
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        let ops = self
            .provider
            .lookup_attr(&self.dev, name)
            .ok_or(KernelError::Fs(FsError::NotFound))?;
        let inode_id =
            InodeId::from_fsid_and_inodeid(SYSFS_ID, get_inode_id(&["block", &self.dev, name]));
        Ok(Arc::new(SysfsAttrInode::new(inode_id, ops)))
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let attrs = self.provider.attrs(&self.dev).unwrap_or_default();
        let mut entries = Vec::with_capacity(attrs.len());
        for name in attrs {
            entries.push(Dirent {
                id: InodeId::from_fsid_and_inodeid(
                    SYSFS_ID,
                    get_inode_id(&["block", &self.dev, &name]),
                ),
                name,
                offset: (entries.len() + 1) as u64,
                file_type: FileType::File,
            });
        }
        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

struct BlockInode {
    id: InodeId,
    provider: Arc<dyn SysfsBlockProvider>,
}

impl BlockInode {
    fn new(id: InodeId, provider: Arc<dyn SysfsBlockProvider>) -> Self {
        Self { id, provider }
    }
}

#[async_trait]
impl Inode for BlockInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(FileAttr {
            id: self.id,
            file_type: FileType::Directory,
            permissions: FilePermissions::from_bits_retain(0o555),
            ..FileAttr::default()
        })
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        if self.provider.attrs(name).is_none() {
            return Err(KernelError::Fs(FsError::NotFound));
        }
        let inode_id = InodeId::from_fsid_and_inodeid(SYSFS_ID, get_inode_id(&["block", name]));
        Ok(Arc::new(BlockDeviceInode::new(
            inode_id,
            name.to_string(),
            Arc::clone(&self.provider),
        )))
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let devices = self.provider.devices();
        let mut entries = Vec::with_capacity(devices.len());
        for name in devices {
            entries.push(Dirent {
                id: InodeId::from_fsid_and_inodeid(SYSFS_ID, get_inode_id(&["block", &name])),
                name,
                offset: (entries.len() + 1) as u64,
                file_type: FileType::Directory,
            });
        }
        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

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

struct RootInode {
    id: InodeId,
    attr: FileAttr,
    block_provider: Arc<dyn SysfsBlockProvider>,
    class_provider: Arc<dyn SysfsClassProvider>,
    devices_provider: Arc<dyn SysfsClassProvider>,
    bus_provider: Arc<dyn SysfsClassProvider>,
}

impl RootInode {
    fn new(
        id: InodeId,
        block_provider: Arc<dyn SysfsBlockProvider>,
        class_provider: Arc<dyn SysfsClassProvider>,
        devices_provider: Arc<dyn SysfsClassProvider>,
        bus_provider: Arc<dyn SysfsClassProvider>,
    ) -> Self {
        Self {
            id,
            attr: FileAttr {
                id,
                file_type: FileType::Directory,
                permissions: FilePermissions::from_bits_retain(0o555),
                ..FileAttr::default()
            },
            block_provider,
            class_provider,
            devices_provider,
            bus_provider,
        }
    }
}

#[async_trait]
impl Inode for RootInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(self.attr.clone())
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        let inode_id = InodeId::from_fsid_and_inodeid(SYSFS_ID, get_inode_id(&["", name]));
        match name {
            "block" => Ok(Arc::new(BlockInode::new(
                inode_id,
                Arc::clone(&self.block_provider),
            ))),
            "bus" => Ok(Arc::new(ClassDirInode {
                id: inode_id,
                root_name: "bus",
                path: Vec::new(),
                provider: Arc::clone(&self.bus_provider),
            })),
            "class" => Ok(Arc::new(ClassDirInode {
                id: inode_id,
                root_name: "class",
                path: Vec::new(),
                provider: Arc::clone(&self.class_provider),
            })),
            "dev" => Ok(Arc::new(DevInode::new(inode_id))),
            "devices" => Ok(Arc::new(ClassDirInode {
                id: inode_id,
                root_name: "devices",
                path: Vec::new(),
                provider: Arc::clone(&self.devices_provider),
            })),
            "firmware" => Ok(Arc::new(FirmwareInode::new(inode_id))),
            "fs" => Ok(Arc::new(FsInode::new(inode_id))),
            "kernel" => Ok(Arc::new(KernelInode::new(inode_id))),
            _ => Err(KernelError::Fs(FsError::NotFound)),
        }
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let mut entries = Vec::with_capacity(8);
        for name in [
            "block", "bus", "class", "dev", "devices", "firmware", "fs", "kernel",
        ] {
            entries.push(Dirent {
                id: InodeId::from_fsid_and_inodeid(SYSFS_ID, get_inode_id(&["", name])),
                name: name.to_string(),
                offset: (entries.len() + 1) as u64,
                file_type: FileType::Directory,
            });
        }
        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// Static virtual `sysfs` filesystem instance.
pub struct SysFs {
    root: Arc<RootInode>,
}

impl SysFs {
    /// Creates a new [`SysFs`] with empty dynamic subtrees.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Self::with_providers(Arc::new(EmptyBlockProvider), Arc::new(EmptyClassProvider))
    }

    /// Creates a new [`SysFs`] whose `/sys/block/` subtree is backed by `provider`.
    #[must_use]
    pub fn with_block_provider(provider: Arc<dyn SysfsBlockProvider>) -> Arc<Self> {
        Self::with_providers(provider, Arc::new(EmptyClassProvider))
    }

    /// Creates a new [`SysFs`] backed by block and class providers.
    #[must_use]
    pub fn with_providers(
        block_provider: Arc<dyn SysfsBlockProvider>,
        class_provider: Arc<dyn SysfsClassProvider>,
    ) -> Arc<Self> {
        Self::with_all_providers(
            block_provider,
            class_provider,
            Arc::new(EmptyClassProvider),
            Arc::new(EmptyClassProvider),
        )
    }

    /// Creates a new [`SysFs`] backed by block, class, devices, and bus providers.
    #[must_use]
    pub fn with_all_providers(
        block_provider: Arc<dyn SysfsBlockProvider>,
        class_provider: Arc<dyn SysfsClassProvider>,
        devices_provider: Arc<dyn SysfsClassProvider>,
        bus_provider: Arc<dyn SysfsClassProvider>,
    ) -> Arc<Self> {
        Arc::new(Self {
            root: Arc::new(RootInode::new(
                InodeId::from_fsid_and_inodeid(SYSFS_ID, get_inode_id(&[])),
                block_provider,
                class_provider,
                devices_provider,
                bus_provider,
            )),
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
            alloc::vec![
                "block", "bus", "class", "dev", "devices", "firmware", "fs", "kernel"
            ]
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

    struct MockAttr {
        mode: u16,
        value: alloc::sync::Arc<std::sync::Mutex<String>>,
    }

    impl SysfsAttrOps for MockAttr {
        fn mode(&self) -> u16 {
            self.mode
        }

        fn read(&self) -> Result<String> {
            Ok(self.value.lock().expect("lock").clone())
        }

        fn write(&self, raw: &str) -> Result<()> {
            if raw.trim() == "bad" {
                return Err(KernelError::InvalidValue);
            }
            *self.value.lock().expect("lock") = raw.to_string();
            Ok(())
        }
    }

    struct MockBlockProvider {
        disksize: Arc<MockAttr>,
        mm_stat: Arc<MockAttr>,
        reset: Arc<MockAttr>,
    }

    impl SysfsBlockProvider for MockBlockProvider {
        fn devices(&self) -> Vec<String> {
            alloc::vec!["zram0".to_string()]
        }

        fn attrs(&self, dev: &str) -> Option<Vec<String>> {
            (dev == "zram0").then(|| {
                alloc::vec![
                    "disksize".to_string(),
                    "mm_stat".to_string(),
                    "reset".to_string(),
                ]
            })
        }

        fn lookup_attr(&self, dev: &str, attr: &str) -> Option<Arc<dyn SysfsAttrOps>> {
            if dev != "zram0" {
                return None;
            }
            match attr {
                "disksize" => Some(self.disksize.clone()),
                "mm_stat" => Some(self.mm_stat.clone()),
                "reset" => Some(self.reset.clone()),
                _ => None,
            }
        }
    }

    #[tokio::test]
    async fn sysfs_block_zram0_lookup_read_write_and_mode_enforcement() {
        let provider = Arc::new(MockBlockProvider {
            disksize: Arc::new(MockAttr {
                mode: 0o644,
                value: Arc::new(std::sync::Mutex::new("16777216\n".to_string())),
            }),
            mm_stat: Arc::new(MockAttr {
                mode: 0o444,
                value: Arc::new(std::sync::Mutex::new(
                    "0 0 0 4194304 0 0 0 0 0\n".to_string(),
                )),
            }),
            reset: Arc::new(MockAttr {
                mode: 0o200,
                value: Arc::new(std::sync::Mutex::new(String::new())),
            }),
        });
        let fs = SysFs::with_block_provider(provider);
        let root = fs.root_inode().await.expect("root");
        let block = root.lookup("block").await.expect("block");
        let zram0 = block.lookup("zram0").await.expect("zram0");
        assert!(block.lookup("missing").await.is_err());

        let mut dir_names = Vec::new();
        let mut ds = zram0.readdir(0).await.expect("readdir zram0");
        while let Some(d) = ds.next_entry().await.expect("entry") {
            dir_names.push(d.name);
        }
        assert_eq!(dir_names, alloc::vec!["disksize", "mm_stat", "reset"]);

        // Read/write attribute round-trip, offset slice, EOF, invalid UTF-8, and error propagation.
        let disksize = zram0.lookup("disksize").await.expect("disksize");
        assert_eq!(
            disksize.getattr().await.expect("attr").permissions.bits(),
            0o644
        );
        let mut buf = [0u8; 64];
        let n = disksize.read_at(0, &mut buf).await.expect("read");
        assert_eq!(&buf[..n], b"16777216\n");
        assert_eq!(disksize.read_at(n as u64, &mut buf).await, Ok(0));
        assert_eq!(
            disksize.write_at(1, b"4096").await,
            Err(KernelError::InvalidValue)
        );
        assert_eq!(
            disksize.write_at(0, &[0xFF]).await,
            Err(KernelError::InvalidValue)
        );
        assert_eq!(
            disksize.write_at(0, b"bad").await,
            Err(KernelError::InvalidValue)
        );
        assert_eq!(disksize.truncate(0).await, Ok(()));
        assert_eq!(disksize.write_at(0, b"65536\n").await, Ok(6));
        let n2 = disksize.read_at(0, &mut buf).await.expect("read updated");
        assert_eq!(&buf[..n2], b"65536\n");

        // Read-only attribute refuses writes and truncate.
        let mm_stat = zram0.lookup("mm_stat").await.expect("mm_stat");
        assert_eq!(
            mm_stat.getattr().await.expect("attr").permissions.bits(),
            0o444
        );
        assert_eq!(
            mm_stat.truncate(0).await,
            Err(KernelError::Fs(FsError::ReadOnlyFilesystem))
        );
        assert_eq!(
            mm_stat.write_at(0, b"0").await,
            Err(KernelError::Fs(FsError::ReadOnlyFilesystem))
        );

        // Write-only attribute refuses reads but ignores truncate (O_TRUNC).
        let reset = zram0.lookup("reset").await.expect("reset");
        assert_eq!(
            reset.getattr().await.expect("attr").permissions.bits(),
            0o200
        );
        assert_eq!(
            reset.read_at(0, &mut buf).await,
            Err(KernelError::Fs(FsError::PermissionDenied))
        );
        assert_eq!(reset.truncate(0).await, Ok(()));
        assert_eq!(reset.write_at(0, b"1\n").await, Ok(2));
    }

    struct MockTreeProvider {
        prefix: &'static [&'static str],
        attr_name: &'static str,
        attr: Arc<MockAttr>,
    }

    impl SysfsClassProvider for MockTreeProvider {
        fn children(&self, path: &[String]) -> Option<Vec<(String, SysfsClassEntryKind)>> {
            if path.len() < self.prefix.len() {
                if path
                    .iter()
                    .map(String::as_str)
                    .eq(self.prefix[..path.len()].iter().copied())
                {
                    return Some(alloc::vec![(
                        self.prefix[path.len()].to_string(),
                        SysfsClassEntryKind::Dir,
                    )]);
                }
                return None;
            }
            if path
                .iter()
                .map(String::as_str)
                .eq(self.prefix.iter().copied())
            {
                return Some(alloc::vec![(
                    self.attr_name.to_string(),
                    SysfsClassEntryKind::Attr,
                )]);
            }
            None
        }

        fn lookup_attr(&self, path: &[String]) -> Option<Arc<dyn SysfsAttrOps>> {
            if path.len() == self.prefix.len() + 1
                && path[..self.prefix.len()]
                    .iter()
                    .map(String::as_str)
                    .eq(self.prefix.iter().copied())
                && path[self.prefix.len()] == self.attr_name
            {
                let attr: Arc<dyn SysfsAttrOps> = self.attr.clone();
                Some(attr)
            } else {
                None
            }
        }
    }

    #[tokio::test]
    async fn sysfs_devices_and_bus_providers_lookup_read_write() {
        let devices = Arc::new(MockTreeProvider {
            prefix: &["system", "cpu", "cpu0", "cpufreq"],
            attr_name: "scaling_governor",
            attr: Arc::new(MockAttr {
                mode: 0o644,
                value: Arc::new(std::sync::Mutex::new("schedutil\n".to_string())),
            }),
        });
        let bus = Arc::new(MockTreeProvider {
            prefix: &["platform", "drivers", "amd_x3d_vcache", "AMDI0101:00"],
            attr_name: "amd_x3d_mode",
            attr: Arc::new(MockAttr {
                mode: 0o644,
                value: Arc::new(std::sync::Mutex::new("frequency\n".to_string())),
            }),
        });
        let fs = SysFs::with_all_providers(
            Arc::new(EmptyBlockProvider),
            Arc::new(EmptyClassProvider),
            devices,
            bus,
        );
        let root = fs.root_inode().await.expect("root");

        let gov = root
            .lookup("devices")
            .await
            .expect("devices")
            .lookup("system")
            .await
            .expect("system")
            .lookup("cpu")
            .await
            .expect("cpu")
            .lookup("cpu0")
            .await
            .expect("cpu0")
            .lookup("cpufreq")
            .await
            .expect("cpufreq")
            .lookup("scaling_governor")
            .await
            .expect("scaling_governor");
        let mut buf = [0u8; 64];
        let n = gov.read_at(0, &mut buf).await.expect("read gov");
        assert_eq!(&buf[..n], b"schedutil\n");
        gov.write_at(0, b"performance\n").await.expect("write gov");
        let n2 = gov.read_at(0, &mut buf).await.expect("read gov 2");
        assert_eq!(&buf[..n2], b"performance\n");

        let x3d = root
            .lookup("bus")
            .await
            .expect("bus")
            .lookup("platform")
            .await
            .expect("platform")
            .lookup("drivers")
            .await
            .expect("drivers")
            .lookup("amd_x3d_vcache")
            .await
            .expect("amd_x3d_vcache")
            .lookup("AMDI0101:00")
            .await
            .expect("AMDI0101:00")
            .lookup("amd_x3d_mode")
            .await
            .expect("amd_x3d_mode");
        let n3 = x3d.read_at(0, &mut buf).await.expect("read x3d");
        assert_eq!(&buf[..n3], b"frequency\n");
        x3d.write_at(0, b"cache\n").await.expect("write x3d");
        let n4 = x3d.read_at(0, &mut buf).await.expect("read x3d 2");
        assert_eq!(&buf[..n4], b"cache\n");
    }
}
