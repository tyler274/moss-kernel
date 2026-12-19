use crate::clock::realtime::date;
use crate::{
    drivers::{DM, Driver},
    process::{
        Task,
        inotify::{notify_create, notify_delete, notify_delete_self, notify_modify, notify_move},
        landlock,
    },
    sync::{AsyncMutexGuard, Mutex, SpinLock},
};
use alloc::{
    borrow::ToOwned,
    boxed::Box,
    collections::{btree_map::BTreeMap, btree_set::BTreeSet},
    sync::Arc,
    vec::Vec,
};
use async_trait::async_trait;
use core::any::Any;
use core::sync::atomic::{AtomicU64, Ordering};
use dir::DirFile;
use libkernel::{
    error::{FsError, KernelError, Result},
    fs::{
        BlockDevice, FS_ID_START, FileType, Filesystem, Inode, InodeId, OpenFlags,
        attr::FilePermissions, path::Path,
    },
    proc::caps::CapabilitiesFlags,
};
use libkernel_security::landlock::{
    EXECUTE, MAKE_DIR, MAKE_REG, MAKE_SYM, READ_FILE, REMOVE_DIR, REMOVE_FILE, open_access,
};
use open_file::OpenFile;
use reg::RegFile;

pub mod dir;
pub mod eventfd;
pub mod fops;
pub mod memfd;
pub mod open_file;
pub mod pipe;
pub mod reg;
pub mod syscalls;
pub mod xattr_fallback;

const MAX_SYMLINK: u32 = 40;

/// A dummy inode used as a placeholder before the root filesystem is mounted.
pub struct DummyInode {}

impl Inode for DummyInode {
    fn id(&self) -> InodeId {
        InodeId::dummy()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Per-task private mount namespace (`mount_point InodeId -> target root Inode`).
pub type MountNamespace = BTreeMap<InodeId, Arc<dyn Inode>>;

/// Represents a mounted filesystem.
struct Mount {
    fs: Arc<dyn Filesystem>,
    root_inode: Arc<dyn Inode>,
    is_bind: bool,
}

/// This trait represents a type of filesystem, like "ext4" or "tmpfs". It acts
/// as a factory for creating mounted instances.
#[async_trait]
pub trait FilesystemDriver: Driver + Send + Sync {
    async fn construct(
        &self,
        fs_id: u64,
        blk_dev: Option<Box<dyn BlockDevice>>,
    ) -> Result<Arc<dyn Filesystem>>;

    async fn construct_with_options(
        &self,
        fs_id: u64,
        blk_dev: Option<Box<dyn BlockDevice>>,
        _options: Option<&str>,
    ) -> Result<Arc<dyn Filesystem>> {
        self.construct(fs_id, blk_dev).await
    }
}

/// The internal state of the VFS.
///
/// This struct consolidates the filesystem-wide collections (the list of all
/// registered filesystem instances and the mapping of mount points).
struct VfsState {
    /// A map from an InodeId of a directory to the Mount that is mounted there.
    mounts: BTreeMap<InodeId, Mount>,
    /// A map from a filesystem ID to the corresponding filesystem instance.
    filesystems: BTreeMap<u64, Arc<dyn Filesystem>>,
    /// Filesystem IDs mounted with `MS_NOEXEC`.
    noexec_fs_ids: BTreeSet<u64>,
}

impl VfsState {
    /// Creates a new, empty VfsState.
    const fn new() -> Self {
        Self {
            mounts: BTreeMap::new(),
            filesystems: BTreeMap::new(),
            noexec_fs_ids: BTreeSet::new(),
        }
    }

    /// Registers a new filesystem and its mount point.
    fn add_mount(&mut self, mount_point_id: InodeId, mount: Mount) {
        self.filesystems.insert(mount.fs.id(), mount.fs.clone());
        self.mounts.insert(mount_point_id, mount);
    }

    /// Removes a mount by mount-point `InodeId` or mounted `root_inode` `InodeId`.
    fn remove_mount_by_target(&mut self, target_id: InodeId) -> Option<()> {
        let key = if self.mounts.contains_key(&target_id) {
            target_id
        } else {
            *self
                .mounts
                .iter()
                .find(|(_, m)| m.root_inode.id() == target_id)
                .map(|(k, _)| k)?
        };
        let mount = self.mounts.remove(&key)?;
        if !mount.is_bind {
            let fs_id = mount.fs.id();
            let still_used = self.mounts.values().any(|m| m.fs.id() == fs_id);
            if !still_used {
                self.filesystems.remove(&fs_id);
            }
        }
        Some(())
    }

    /// Checks if an inode is a mount point and returns the root inode of the
    /// mounted filesystem if it is.
    fn get_mount_root(&self, inode_id: &InodeId) -> Option<Arc<dyn Inode>> {
        self.mounts
            .get(inode_id)
            .map(|mount| mount.root_inode.clone())
    }

    fn get_fs(&self, inode_id: InodeId) -> Option<Arc<dyn Filesystem>> {
        self.filesystems.get(&inode_id.fs_id()).cloned()
    }
}

#[allow(clippy::upper_case_acronyms)]
pub struct VFS {
    next_fs_id: AtomicU64,
    state: SpinLock<VfsState>,
    root_inode: SpinLock<Option<Arc<dyn Inode>>>,
    /// Held across each rename or exchange.
    moves: Mutex<()>,
    /// Odd while a move is in progress; bumped twice per move.
    move_seq: AtomicU64,
}

/// Ends a move begun by [`VFS::begin_move`], including on error.
struct MoveGuard<'a> {
    vfs: &'a VFS,
    _lock: AsyncMutexGuard<'a, ()>,
}

impl Drop for MoveGuard<'_> {
    fn drop(&mut self) {
        self.vfs.move_seq.fetch_add(1, Ordering::SeqCst);
    }
}

impl VFS {
    const fn new() -> Self {
        Self {
            next_fs_id: AtomicU64::new(FS_ID_START),
            state: SpinLock::new(VfsState::new()),
            root_inode: SpinLock::new(None),
            moves: Mutex::new(()),
            move_seq: AtomicU64::new(0),
        }
    }

    /// Registers a kernel-only filesystem without exposing a userspace mount.
    pub(crate) fn register_internal_fs(&self, fs: Arc<dyn Filesystem>) {
        assert!(fs.id() < FS_ID_START);
        self.state.lock_save_irq().filesystems.insert(fs.id(), fs);
    }

    /// Creates an instance of a filesystem from a registered driver.
    ///
    /// This does not mount the filesystem, but prepares an instance that can
    /// then be attached to a mount point.
    async fn create_fs_instance_with_options(
        &self,
        driver_name: &str,
        blkdev: Option<Box<dyn BlockDevice>>,
        options: Option<&str>,
    ) -> Result<Arc<dyn Filesystem>> {
        let driver = DM
            .lock_save_irq()
            .find_by_name(driver_name)
            .ok_or(FsError::DriverNotFound)?
            .as_filesystem_driver()
            .ok_or(FsError::DriverNotFound)?;

        let id = self.next_fs_id.fetch_add(1, Ordering::SeqCst);

        driver.construct_with_options(id, blkdev, options).await
    }

    async fn create_fs_instance(
        &self,
        driver_name: &str,
        blkdev: Option<Box<dyn BlockDevice>>,
    ) -> Result<Arc<dyn Filesystem>> {
        self.create_fs_instance_with_options(driver_name, blkdev, None)
            .await
    }

    /// Mounts the root filesystem.
    pub async fn mount_root(
        &self,
        driver_name: &str,
        blkdev: Option<Box<dyn BlockDevice>>,
    ) -> Result<()> {
        let fs = self.create_fs_instance(driver_name, blkdev).await?;
        self.mount_root_fs(fs).await
    }

    /// Mounts a root filesystem with optional driver mount options.
    #[cfg(target_arch = "x86_64")]
    pub async fn mount_root_with_options(
        &self,
        driver_name: &str,
        blkdev: Option<Box<dyn BlockDevice>>,
        options: Option<&str>,
    ) -> Result<()> {
        let fs = self
            .create_fs_instance_with_options(driver_name, blkdev, options)
            .await?;
        self.mount_root_fs(fs).await
    }

    /// Installs an already-constructed filesystem instance as `/`.
    pub async fn mount_root_fs(&self, fs: Arc<dyn Filesystem>) -> Result<()> {
        let root_inode = fs.root_inode().await?;

        let mount = Mount {
            fs,
            root_inode: root_inode.clone(),
            is_bind: false,
        };

        // Lock the state to add the new mount and filesystem.
        self.state.lock_save_irq().add_mount(root_inode.id(), mount);

        // Set the global root inode.
        *self.root_inode.lock_save_irq() = Some(root_inode);

        Ok(())
    }

    /// Allocates a unique filesystem identifier for direct driver mounts.
    #[cfg(target_arch = "x86_64")]
    pub fn alloc_fs_id(&self) -> u64 {
        self.next_fs_id.fetch_add(1, Ordering::SeqCst)
    }

    /// Snapshots all currently active global mounts into a `MountNamespace`.
    pub fn snapshot_mounts(&self) -> MountNamespace {
        self.state
            .lock_save_irq()
            .mounts
            .iter()
            .map(|(&k, m)| (k, m.root_inode.clone()))
            .collect()
    }

    fn lookup_mount_root(
        &self,
        inode_id: &InodeId,
        task: Option<&Arc<Task>>,
    ) -> Option<Arc<dyn Inode>> {
        if let Some(task) = task
            && let Some(ns) = task.mount_ns.lock_save_irq().as_ref().cloned()
        {
            return ns.lock_save_irq().get(inode_id).cloned();
        }
        self.state.lock_save_irq().get_mount_root(inode_id)
    }

    /// Mounts a filesystem at a given directory (mount point).
    pub async fn mount(
        &self,
        mount_point: Arc<dyn Inode>,
        driver_name: &str,
        blkdev: Option<Box<dyn BlockDevice>>,
    ) -> Result<()> {
        if mount_point.getattr().await?.file_type != FileType::Directory {
            return Err(FsError::NotADirectory.into());
        }

        let fs = self.create_fs_instance(driver_name, blkdev).await?;
        let mount_point_id = mount_point.id();
        let root_inode = fs.root_inode().await?;

        let new_mount = Mount {
            fs,
            root_inode,
            is_bind: false,
        };

        // Lock the state and insert the new mount.
        self.state
            .lock_save_irq()
            .add_mount(mount_point_id, new_mount);

        Ok(())
    }

    /// Mounts a filesystem with optional mount options and `MS_NOEXEC` enforcement
    /// inside `task`'s active mount namespace (or the global mount table if
    /// `task` has not unshared `CLONE_NEWNS`).
    pub async fn mount_with_options_and_flags(
        &self,
        mount_point: Arc<dyn Inode>,
        driver_name: &str,
        blkdev: Option<Box<dyn BlockDevice>>,
        options: Option<&str>,
        noexec: bool,
        task: &Arc<Task>,
    ) -> Result<()> {
        if mount_point.getattr().await?.file_type != FileType::Directory {
            return Err(FsError::NotADirectory.into());
        }

        let fs = self
            .create_fs_instance_with_options(driver_name, blkdev, options)
            .await?;
        let fs_id = fs.id();
        let mount_point_id = mount_point.id();
        let root_inode = fs.root_inode().await?;

        if noexec {
            self.state.lock_save_irq().noexec_fs_ids.insert(fs_id);
        }

        let ns_opt = task.mount_ns.lock_save_irq().as_ref().cloned();
        if let Some(ns) = ns_opt {
            self.state.lock_save_irq().filesystems.insert(fs_id, fs);
            ns.lock_save_irq().insert(mount_point_id, root_inode);
        } else {
            let new_mount = Mount {
                fs,
                root_inode,
                is_bind: false,
            };
            self.state
                .lock_save_irq()
                .add_mount(mount_point_id, new_mount);
        }

        Ok(())
    }

    /// Returns `true` if `fs_id` was mounted with `MS_NOEXEC`.
    #[inline]
    pub fn is_noexec_fs(&self, fs_id: u64) -> bool {
        self.state.lock_save_irq().noexec_fs_ids.contains(&fs_id)
    }

    /// Creates a bind mount (`MS_BIND`) from `target_inode` onto `mount_point`.
    pub async fn bind_mount(
        &self,
        mount_point: Arc<dyn Inode>,
        target_inode: Arc<dyn Inode>,
        task: &Arc<Task>,
    ) -> Result<()> {
        let mount_point_id = mount_point.id();
        let ns_opt = task.mount_ns.lock_save_irq().as_ref().cloned();
        if let Some(ns) = ns_opt {
            ns.lock_save_irq().insert(mount_point_id, target_inode);
            return Ok(());
        }
        let fs = self.get_fs(target_inode.clone()).await?;
        let mount = Mount {
            fs,
            root_inode: target_inode,
            is_bind: true,
        };
        self.state
            .lock_save_irq()
            .mounts
            .insert(mount_point_id, mount);
        Ok(())
    }

    /// Unmounts a filesystem or bind mount matching `target_inode`.
    pub async fn unmount(&self, target_inode: Arc<dyn Inode>, task: &Arc<Task>) -> Result<()> {
        let _ = self.sync(target_inode.clone()).await;
        let target_id = target_inode.id();
        let ns_opt = task.mount_ns.lock_save_irq().as_ref().cloned();
        if let Some(ns) = ns_opt {
            let mut ns_guard = ns.lock_save_irq();
            if ns_guard.remove(&target_id).is_some() {
                return Ok(());
            }
            if let Some(key) = ns_guard
                .iter()
                .find(|(_, root)| root.id() == target_id)
                .map(|(k, _)| *k)
            {
                ns_guard.remove(&key);
                return Ok(());
            }
            return Err(FsError::NotFound.into());
        }

        self.state
            .lock_save_irq()
            .remove_mount_by_target(target_id)
            .ok_or(FsError::NotFound)?;

        Ok(())
    }

    pub async fn get_fs(&self, inode: Arc<dyn Inode>) -> Result<Arc<dyn Filesystem>> {
        self.state
            .lock_save_irq()
            .get_fs(inode.id())
            .ok_or(KernelError::from(FsError::NoDevice))
    }

    /// Resolves a path string to an Inode, starting from a given root for
    /// relative paths.
    pub async fn resolve_path(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        task: &Arc<Task>,
    ) -> Result<Arc<dyn Inode>> {
        let root = if path.is_absolute() {
            task.root.lock_save_irq().0.clone() // use the task's root inode, in case a custom chroot was set
        } else {
            root
        };

        self.resolve_path_internal(path, root, true, Some(task))
            .await
    }

    /// Resolves a path string to an Inode, starting from a given root for
    /// relative paths, without following the final symbolic link.
    pub async fn resolve_path_nofollow(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        task: &Arc<Task>,
    ) -> Result<Arc<dyn Inode>> {
        let root = if path.is_absolute() {
            task.root.lock_save_irq().0.clone()
        } else {
            root
        };

        self.resolve_path_internal(path, root, false, Some(task))
            .await
    }

    /// Resolves a path string to an Inode, starting from a given root for
    /// relative paths, and using the filesystem root inode for absolute paths.
    pub async fn resolve_path_absolute(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
    ) -> Result<Arc<dyn Inode>> {
        let root = if path.is_absolute() {
            self.root_inode
                .lock_save_irq()
                .as_ref()
                .cloned()
                .ok_or(FsError::NotFound)?
        } else {
            root
        };

        self.resolve_path_internal(path, root, true, None).await
    }

    async fn resolve_path_internal(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        follow_last_sym: bool,
        task: Option<&Arc<Task>>,
    ) -> Result<Arc<dyn Inode>> {
        let mut chain = self.walk(path, root, follow_last_sym, task).await?;
        Ok(chain.pop().unwrap())
    }

    /// Resolve `path` from `root`, returning the directories entered, ending
    /// with the target. Each entry contained its successor when looked up;
    /// a walk that cannot vouch for an earlier entry restarts the chain.
    async fn walk(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        follow_last_sym: bool,
        task: Option<&Arc<Task>>,
    ) -> Result<Vec<Arc<dyn Inode>>> {
        let mut chain = Vec::new();
        let mut current_inode = root;
        let mut symlink_count = 0;

        // Preserve `.` so a non-directory followed by `/.` fails with ENOTDIR.
        let mut components: Vec<_> = path
            .as_str()
            .split('/')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_owned())
            .collect();
        components.reverse();

        while let Some(component) = components.pop() {
            // Before looking up the component, check if the current inode is a
            // mount point. If so, traverse into the mounted filesystem's root.
            if let Some(mount_root) = self.lookup_mount_root(&current_inode.id(), task) {
                if !Arc::ptr_eq(&mount_root, &current_inode) {
                    chain.push(current_inode);
                }
                current_inode = mount_root;
            }

            if current_inode.getattr().await?.file_type != FileType::Directory {
                return Err(FsError::NotADirectory.into());
            }
            if component == "." {
                continue;
            }
            let next_inode = current_inode.lookup(&component).await?;

            let attr = next_inode.getattr().await?;

            if attr.file_type == FileType::Symlink && (follow_last_sym || !components.is_empty()) {
                // A symlink could lead out of the directory a capability-mode
                // lookup is confined to, so it is never followed there.
                if task.is_some_and(|t| crate::process::capsicum::mode(&t.process).is_on()) {
                    return Err(KernelError::NotCapable);
                }
                symlink_count += 1;
                if symlink_count > MAX_SYMLINK {
                    return Err(FsError::Loop.into()); // prevent infinite looping
                }

                if let Some(target) = next_inode.follow_link().await? {
                    // A magic link names an object, not a place beneath us.
                    chain.clear();
                    current_inode = target;
                    continue;
                }

                let target = next_inode.readlink().await?;
                let mut new_components: Vec<_> = target
                    .as_str()
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_owned())
                    .collect();
                if target.as_str().ends_with('/') {
                    new_components.push(".".to_owned());
                }
                new_components.reverse();
                for comp in new_components {
                    components.push(comp);
                }

                if target.is_absolute() {
                    // if absolute, restart from root
                    chain.clear();
                    current_inode = self.root_inode.lock_save_irq().as_ref().unwrap().clone();
                }

                continue;
            }

            // `..` leads to an object this walk has not shown to contain it.
            if component == ".." {
                chain.clear();
            } else {
                chain.push(current_inode);
            }
            // Delegate the lookup to the underlying filesystem.
            current_inode = next_inode;
        }

        // After the final lookup, check if the destination is itself a mount point.
        if let Some(mount_root) = self.lookup_mount_root(&current_inode.id(), task) {
            if !Arc::ptr_eq(&mount_root, &current_inode) {
                chain.push(current_inode);
            }
            current_inode = mount_root;
        }

        if path.as_str().ends_with('/')
            && current_inode.getattr().await?.file_type != FileType::Directory
        {
            return Err(FsError::NotADirectory.into());
        }

        chain.push(current_inode);
        Ok(chain)
    }

    /// Like [`Self::walk`], but the chain held at a single instant: no
    /// directory moved while it was built. Only Landlock checks need this.
    pub(crate) async fn walk_stable(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        follow_last_sym: bool,
        task: &Arc<Task>,
    ) -> Result<Vec<Arc<dyn Inode>>> {
        let task_root = task.root.lock_save_irq().0.clone();
        let (root, cwd) = if path.is_absolute() {
            (task_root.clone(), None)
        } else {
            let (inode, at) = task.cwd.lock_save_irq().clone();
            let cwd = Arc::ptr_eq(&inode, &root).then_some(at);
            (root, cwd)
        };
        let cwd = cwd.as_deref();
        for _ in 0..4 {
            let seq = self.move_seq.load(Ordering::SeqCst);
            if seq % 2 == 0 {
                let chain = self
                    .walk_from(path, &root, cwd, &task_root, follow_last_sym, task)
                    .await;
                if self.move_seq.load(Ordering::SeqCst) == seq {
                    return chain;
                }
            }
        }
        // Moves keep racing this walk; exclude them so it completes.
        let _moves = self.moves.lock().await;
        self.walk_from(path, &root, cwd, &task_root, follow_last_sym, task)
            .await
    }

    /// Walk `path` from `root`. If `root` is the cwd, prefix the ancestry
    /// found by rewalking its recorded path, provided that still reaches it.
    async fn walk_from(
        &self,
        path: &Path,
        root: &Arc<dyn Inode>,
        cwd: Option<&Path>,
        task_root: &Arc<dyn Inode>,
        follow_last_sym: bool,
        task: &Arc<Task>,
    ) -> Result<Vec<Arc<dyn Inode>>> {
        let mut chain = self
            .walk(path, root.clone(), follow_last_sym, Some(task))
            .await?;
        let start = chain[0].clone();
        if let Some(at) = cwd
            && let Ok(mut prefix) = self.walk(at, task_root.clone(), true, Some(task)).await
            && prefix.last().is_some_and(|dir| Arc::ptr_eq(dir, &start))
        {
            prefix.pop();
            prefix.append(&mut chain);
            chain = prefix;
        }
        Ok(chain)
    }

    /// Resolve an executable or interpreter. Under Landlock, executing needs
    /// EXECUTE and, as on Linux, READ_FILE for the open that maps it.
    pub async fn resolve_exec(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        task: &Arc<Task>,
    ) -> Result<Arc<dyn Inode>> {
        let Some(domain) = landlock::active(task) else {
            return self.resolve_path(path, root, task).await;
        };
        let chain = self.walk_stable(path, root, true, task).await?;
        landlock::check(&domain, &chain, EXECUTE | READ_FILE).await?;
        Ok(chain.last().unwrap().clone())
    }

    /// Stable chain to the directory that will hold `path`'s final component.
    /// A chain ending anywhere but `parent` (it moved since it was resolved)
    /// is denied rather than checked against the wrong place.
    async fn parent_chain(
        &self,
        path: &Path,
        parent: &Arc<dyn Inode>,
        root: Arc<dyn Inode>,
        task: &Arc<Task>,
    ) -> Result<Vec<Arc<dyn Inode>>> {
        let dir = path.parent().unwrap_or(Path::new("."));
        let chain = self.walk_stable(dir, root, true, task).await?;
        if !Arc::ptr_eq(chain.last().unwrap(), parent) {
            return Err(FsError::PermissionDenied.into());
        }
        Ok(chain)
    }

    /// Serialize a directory move and make it visible to [`Self::walk_stable`].
    async fn begin_move(&self) -> MoveGuard<'_> {
        let lock = self.moves.lock().await;
        self.move_seq.fetch_add(1, Ordering::SeqCst);
        MoveGuard {
            vfs: self,
            _lock: lock,
        }
    }

    /// Returns a clone of the root inode.
    pub fn root_inode(&self) -> Arc<dyn Inode> {
        self.root_inode.lock_save_irq().as_ref().unwrap().clone()
    }

    pub async fn open(
        &self,
        path: &Path,
        flags: OpenFlags,
        root: Arc<dyn Inode>,
        mode: FilePermissions,
        task: &Arc<Task>,
    ) -> Result<Arc<OpenFile>> {
        let landlock = landlock::active(task);
        // Attempt to resolve the full path first.
        let resolve_result = match &landlock {
            Some(_) => self.walk_stable(path, root.clone(), true, task).await,
            None => self
                .resolve_path(path, root.clone(), task)
                .await
                .map(|i| alloc::vec![i]),
        };

        let target_inode = match resolve_result {
            // The file/directory exists.
            Ok(chain) => {
                if flags.contains(OpenFlags::O_CREAT | OpenFlags::O_EXCL) {
                    // O_CREAT and O_EXCL were passed and the file exists. This is
                    // an error.
                    return Err(FsError::AlreadyExists.into());
                }
                if let Some(domain) = &landlock {
                    let directory =
                        chain.last().unwrap().getattr().await?.file_type == FileType::Directory;
                    // Linux reports EISDIR before consulting Landlock.
                    if directory && flags.bits() & 3 != 0 {
                        return Err(FsError::IsADirectory.into());
                    }
                    let request = open_access(flags.bits(), directory);
                    landlock::check(domain, &chain, request).await?;
                }
                // The file exists, and we're not exclusively creating. Proceed.
                chain.last().unwrap().clone()
            }

            // The path was not found.
            Err(KernelError::Fs(FsError::NotFound)) => {
                // If O_CREAT is specified, we should create it.
                if flags.contains(OpenFlags::O_CREAT) {
                    // Determine the target name and parent directory. If the path has no
                    // explicit parent component (e.g., "foo"), use the provided `root`
                    // (cwd or dirfd) as the parent directory.
                    let file_name = path.file_name().ok_or(FsError::InvalidInput)?;
                    let parent_inode = if let Some(parent_path) = path.parent() {
                        self.resolve_path(parent_path, root.clone(), task).await?
                    } else {
                        root.clone()
                    };

                    // Ensure the parent is actually a directory before creating a
                    // file in it.
                    if parent_inode.getattr().await?.file_type != FileType::Directory {
                        return Err(FsError::NotADirectory.into());
                    }

                    if let Some(domain) = &landlock {
                        // A new file has no rules of its own, so its open rights are
                        // its parent's. Checking them here denies before creating.
                        let chain = self
                            .parent_chain(path, &parent_inode, root.clone(), task)
                            .await?;
                        let request = MAKE_REG | open_access(flags.bits(), false);
                        landlock::check(domain, &chain, request).await?;
                    }
                    let target_inode = parent_inode
                        .create(file_name, FileType::File, mode, Some(date()))
                        .await?;
                    notify_create(parent_inode.id(), file_name, false).await;
                    target_inode
                } else {
                    // O_CREAT was not specified, so NotFound is the correct error.
                    return Err(FsError::NotFound.into());
                }
            }

            // Some other error occurred during resolution (e.g., NotADirectory
            // mid-path).
            Err(e) => return Err(e),
        };

        let attr = target_inode.getattr().await?;

        if flags.contains(OpenFlags::O_DIRECTORY) && attr.file_type != FileType::Directory {
            return Err(FsError::NotADirectory.into());
        }

        if attr.file_type == FileType::Directory
            && (flags.contains(OpenFlags::O_WRONLY) || flags.contains(OpenFlags::O_RDWR))
        {
            return Err(FsError::IsADirectory.into());
        }

        if flags.contains(OpenFlags::O_TRUNC)
            && attr.file_type == FileType::File
            && (flags.contains(OpenFlags::O_WRONLY) || flags.contains(OpenFlags::O_RDWR))
        {
            // TODO: Check for write permissions on the inode itself.
            target_inode.truncate(0).await?;
            notify_modify(target_inode.id()).await;
        }

        match attr.file_type {
            FileType::File => {
                let mut open_file =
                    OpenFile::new(Box::new(RegFile::new(target_inode.clone())), flags);
                open_file.update(target_inode, path.to_owned());

                Ok(Arc::new(open_file))
            }
            FileType::Directory => {
                let mut open_file =
                    OpenFile::new(Box::new(DirFile::new(target_inode.clone())), flags);
                open_file.update(target_inode, path.to_owned());

                Ok(Arc::new(open_file))
            }
            FileType::Symlink => unimplemented!(), // this is implemented at resolve_path_internal
            FileType::BlockDevice(_) => todo!(),
            FileType::CharDevice(char_dev_descriptor) => {
                let char_driver = DM
                    .lock_save_irq()
                    .find_char_driver(char_dev_descriptor.major)
                    .ok_or(FsError::NoDevice)?;

                let mut open_file = char_driver
                    .get_device(char_dev_descriptor.minor)
                    .ok_or(FsError::NoDevice)?
                    .open(flags)?;

                if let Some(of) = Arc::get_mut(&mut open_file) {
                    of.update(target_inode, path.to_owned());
                }

                Ok(open_file)
            }
            FileType::Fifo => todo!(),
            FileType::Socket => todo!(),
        }
    }

    pub async fn mkdir(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        mode: FilePermissions,
        task: &Arc<Task>,
    ) -> Result<()> {
        // Try to resolve the target directory first.
        match self.resolve_path(path, root.clone(), task).await {
            // The path already exists, this is an error.
            Ok(_) => Err(FsError::AlreadyExists.into()),

            // The path does not exist, we need to create it.
            Err(KernelError::Fs(FsError::NotFound)) => {
                // Determine the new directory name.
                let dir_name = path.file_name().ok_or(FsError::InvalidInput)?;

                // Resolve the parent directory.  If the path has no parent
                // component (e.g., \"foo\"), treat the provided `root`
                // directory (AT_FDCWD / cwd / dirfd) as the parent.
                let parent_inode = if let Some(parent_path) = path.parent() {
                    self.resolve_path(parent_path, root.clone(), task).await?
                } else {
                    root.clone()
                };

                // Verify that the parent is actually a directory.
                if parent_inode.getattr().await?.file_type != FileType::Directory {
                    return Err(FsError::NotADirectory.into());
                }

                if landlock::active(task).is_some() {
                    let chain = self.parent_chain(path, &parent_inode, root, task).await?;
                    landlock::check_in(task, &chain, MAKE_DIR).await?;
                }
                // Delegate the creation to the filesystem-specific inode.
                parent_inode
                    .create(dir_name, FileType::Directory, mode, Some(date()))
                    .await?;
                notify_create(parent_inode.id(), dir_name, true).await;

                Ok(())
            }

            // Propagate any other errors up the stack.
            Err(e) => Err(e),
        }
    }

    pub async fn unlink(
        &self,
        path: &Path,
        root: Arc<dyn Inode>,
        remove_dir: bool,
        task: &Arc<Task>,
    ) -> Result<()> {
        // First, resolve the target inode so we can inspect its type.
        let target_inode = self.resolve_path_nofollow(path, root.clone(), task).await?;

        let attr = target_inode.getattr().await?;

        // Validate flag and file-type combinations.
        match attr.file_type {
            FileType::Directory if !remove_dir => {
                return Err(FsError::IsADirectory.into());
            }
            FileType::Directory => { /* OK: rmdir semantics */ }
            _ if remove_dir => {
                return Err(FsError::NotADirectory.into());
            }
            _ => { /* Regular unlink */ }
        }

        // Determine the parent directory inode in which to perform the unlink.
        let parent_inode = if let Some(parent_path) = path.parent() {
            self.resolve_path(parent_path, root.clone(), task).await?
        } else {
            root.clone()
        };

        let parent_attr = parent_inode.getattr().await?;

        // Ensure the parent really is a directory.
        if parent_attr.file_type != FileType::Directory {
            return Err(FsError::NotADirectory.into());
        }

        {
            let creds = task.creds.lock_save_irq();

            if attr.permissions.contains(FilePermissions::S_ISVTX)
                && attr.uid != creds.euid()
                && parent_attr.uid != creds.euid()
            {
                creds.caps().check_capable(CapabilitiesFlags::CAP_FOWNER)?;
            }
        }

        // Extract the final component (name) and perform the unlink on the parent.
        let name = path.file_name().ok_or(FsError::InvalidInput)?;

        if landlock::active(task).is_some() {
            let chain = self.parent_chain(path, &parent_inode, root, task).await?;
            let request = if remove_dir { REMOVE_DIR } else { REMOVE_FILE };
            landlock::check_in(task, &chain, request).await?;
        }
        parent_inode.unlink(name).await?;
        let is_dir = attr.file_type == FileType::Directory;
        if attr.nlinks <= 1 {
            xattr_fallback::clear_inode(target_inode.id());
        }
        notify_delete(parent_inode.id(), name, is_dir).await;
        notify_delete_self(target_inode.id(), is_dir).await;

        Ok(())
    }

    pub async fn link(
        &self,
        target: Arc<dyn Inode>,
        new_parent: Arc<dyn Inode>,
        name: &str,
    ) -> Result<()> {
        // just delegate to inode only, all handling is done at the syscall level
        new_parent.link(name, target).await?;
        notify_create(new_parent.id(), name, false).await;
        Ok(())
    }

    pub async fn symlink(
        &self,
        target: &Path,
        link: &Path,
        root: Arc<dyn Inode>,
        task: &Arc<Task>,
    ) -> Result<()> {
        match self.resolve_path(link, root.clone(), task).await {
            Ok(_) => Err(FsError::AlreadyExists.into()),
            Err(KernelError::Fs(FsError::NotFound)) => {
                let name = link.file_name().ok_or(FsError::InvalidInput)?;

                let parent_inode = if let Some(parent_path) = link.parent() {
                    self.resolve_path(parent_path, root.clone(), task).await?
                } else {
                    root.clone()
                };

                // verify that the parent inode is a directory
                if parent_inode.getattr().await?.file_type != FileType::Directory {
                    return Err(FsError::NotADirectory.into());
                }

                if landlock::active(task).is_some() {
                    let chain = self.parent_chain(link, &parent_inode, root, task).await?;
                    landlock::check_in(task, &chain, MAKE_SYM).await?;
                }
                parent_inode.symlink(name, target).await?;
                notify_create(parent_inode.id(), name, false).await;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    pub async fn rename(
        &self,
        old_parent_inode: Arc<dyn Inode>,
        old_name: &str,
        new_parent_inode: Arc<dyn Inode>,
        new_name: &str,
        no_replace: bool,
    ) -> Result<()> {
        let target_inode = old_parent_inode.lookup(old_name).await?;
        let target_attr = target_inode.getattr().await?;

        {
            let _move = self.begin_move().await;
            new_parent_inode
                .rename_from(old_parent_inode.clone(), old_name, new_name, no_replace)
                .await?;
        }

        notify_move(
            old_parent_inode.id(),
            old_name,
            new_parent_inode.id(),
            new_name,
            target_inode.id(),
            target_attr.file_type == FileType::Directory,
        )
        .await;

        Ok(())
    }

    pub async fn exchange(
        &self,
        old_parent_inode: Arc<dyn Inode>,
        old_name: &str,
        new_parent_inode: Arc<dyn Inode>,
        new_name: &str,
    ) -> Result<()> {
        let _move = self.begin_move().await;
        old_parent_inode
            .exchange(old_name, new_parent_inode, new_name)
            .await
    }

    pub fn is_mount_root(&self, id: InodeId) -> bool {
        self.state
            .lock_save_irq()
            .mounts
            .values()
            .any(|mount| mount.root_inode.id() == id)
    }
}

pub static VFS: VFS = VFS::new();

impl VFS {
    /// Flushes all mounted filesystems and their underlying block devices.
    /// Any individual error is logged and ignored so that a single faulty
    /// filesystem does not block the shutdown sequence.
    pub async fn sync_all(&self) -> Result<()> {
        let filesystems: Vec<_> = {
            let state = self.state.lock_save_irq();
            state.filesystems.values().cloned().collect()
        };

        for fs in filesystems {
            // Ignore per-filesystem errors; best-effort
            let _ = fs.sync().await;
        }

        Ok(())
    }

    /// Syncs the filesystem that contains the given inode.
    pub async fn sync(&self, inode: Arc<dyn Inode>) -> Result<()> {
        let fs = self
            .state
            .lock_save_irq()
            .get_fs(inode.id())
            .ok_or(FsError::NoDevice)?;
        fs.sync().await
    }
}

#[cfg(test)]
mod tests {
    use crate::fs::VFS;
    use moss_macros::ktest;

    #[ktest]
    async fn test_sync_all() {
        VFS.sync_all().await.unwrap();
    }
}
