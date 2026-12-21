//! Pure-safe `#![no_std]` cgroup v2 virtual filesystem (`cgroupfs`).
//!
//! Process membership queries, caller identity, and `SIGKILL` delivery are
//! injected via [`CgroupHost`] so the entire hierarchy, limit enforcement,
//! freeze propagation, and control-file surface run under host unit tests and
//! Miri Tree Borrows with zero global state.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    sync::{Arc, Weak},
    vec::Vec,
};
use async_trait::async_trait;
use core::any::Any;
use core::str;
use core::sync::atomic::{AtomicU64, Ordering};
use libkernel_core::{
    CpuOps,
    error::{FsError, KernelError, Result},
};
use libkernel_sync::spinlock::SpinLockIrq as SpinLock;
use libkernel_vfs::{
    CGROUPFS_ID, DirStream, Dirent, FileType, Filesystem, Inode, InodeId, SimpleDirStream,
    attr::{FileAttr, FilePermissions},
};

/// Linux `CGROUP2_SUPER_MAGIC`.
pub const CGROUP2_MAGIC: u64 = 0x6367_7270;

const AVAILABLE_CONTROLLERS: &[&str] = &[];

/// Host process-table operations consumed by [`CgroupFs`].
pub trait CgroupHost: Send + Sync + 'static {
    /// Returns the calling thread group ID (for writing `"0"` to `cgroup.procs`).
    fn current_tgid(&self) -> u32;
    /// Returns the calling thread ID (for writing `"0"` to `cgroup.threads`).
    fn current_tid(&self) -> u32;
    /// Returns `true` when thread group `tgid` currently exists.
    fn tgid_exists(&self, tgid: u32) -> bool;
    /// Returns the owning thread group ID for thread `tid`, if alive.
    fn task_tgid(&self, tid: u32) -> Option<u32>;
    /// Returns all live thread IDs belonging to thread group `tgid`.
    fn tids_for_tgid(&self, tgid: u32) -> Vec<u32>;
    /// Delivers `SIGKILL` to thread group `tgid`, if still alive.
    fn kill_tgid(&self, tgid: u32);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CgroupFileKind {
    Type,
    Procs,
    Threads,
    Controllers,
    SubtreeControl,
    Events,
    MaxDescendants,
    MaxDepth,
    Stat,
    Freeze,
    Kill,
    CpuUclampMin,
    CpuUclampMax,
}

impl CgroupFileKind {
    const fn name(self) -> &'static str {
        match self {
            Self::Type => "cgroup.type",
            Self::Procs => "cgroup.procs",
            Self::Threads => "cgroup.threads",
            Self::Controllers => "cgroup.controllers",
            Self::SubtreeControl => "cgroup.subtree_control",
            Self::Events => "cgroup.events",
            Self::MaxDescendants => "cgroup.max.descendants",
            Self::MaxDepth => "cgroup.max.depth",
            Self::Stat => "cgroup.stat",
            Self::Freeze => "cgroup.freeze",
            Self::Kill => "cgroup.kill",
            Self::CpuUclampMin => "cpu.uclamp.min",
            Self::CpuUclampMax => "cpu.uclamp.max",
        }
    }

    const fn all_for_root() -> &'static [Self] {
        &[
            Self::Controllers,
            Self::CpuUclampMax,
            Self::CpuUclampMin,
            Self::MaxDepth,
            Self::MaxDescendants,
            Self::Procs,
            Self::Stat,
            Self::SubtreeControl,
            Self::Threads,
        ]
    }

    const fn all_for_non_root() -> &'static [Self] {
        &[
            Self::Controllers,
            Self::CpuUclampMax,
            Self::CpuUclampMin,
            Self::Events,
            Self::Freeze,
            Self::Kill,
            Self::MaxDepth,
            Self::MaxDescendants,
            Self::Procs,
            Self::Stat,
            Self::SubtreeControl,
            Self::Threads,
            Self::Type,
        ]
    }

    const fn permissions(self) -> FilePermissions {
        match self {
            Self::Kill => FilePermissions::from_bits_retain(0o200),
            Self::Controllers | Self::Events | Self::Stat => {
                FilePermissions::from_bits_retain(0o444)
            }
            Self::Type
            | Self::Procs
            | Self::Threads
            | Self::SubtreeControl
            | Self::MaxDescendants
            | Self::MaxDepth
            | Self::Freeze
            | Self::CpuUclampMin
            | Self::CpuUclampMax => FilePermissions::from_bits_retain(0o644),
        }
    }
}

/// Optional numeric ceiling parsed from `cgroup.max.{depth,descendants}`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum CgroupLimit {
    /// No limit (`"max"`).
    #[default]
    Max,
    /// Inclusive upper bound.
    Value(u64),
}

impl CgroupLimit {
    /// Parses `"max"` or an unsigned 64-bit decimal integer.
    pub fn parse(value: &str) -> Result<Self> {
        if value == "max" {
            return Ok(Self::Max);
        }

        Ok(Self::Value(
            value
                .parse::<u64>()
                .map_err(|_| KernelError::InvalidValue)?,
        ))
    }

    /// Returns `true` when `value` satisfies this limit.
    #[must_use]
    pub const fn allows(self, value: u64) -> bool {
        match self {
            Self::Max => true,
            Self::Value(limit) => value <= limit,
        }
    }

    /// Formats this limit as `"max"` or its decimal value.
    #[must_use]
    pub fn as_string(self) -> String {
        match self {
            Self::Max => "max".to_string(),
            Self::Value(value) => value.to_string(),
        }
    }
}

struct CgroupNodeState {
    frozen: bool,
    max_descendants: CgroupLimit,
    max_depth: CgroupLimit,
    subtree_control: BTreeSet<&'static str>,
    uclamp_min_scale: u32,
    uclamp_min_bps: u32,
    uclamp_max_scale: u32,
    uclamp_max_bps: u32,
}

impl Default for CgroupNodeState {
    fn default() -> Self {
        Self {
            frozen: false,
            max_descendants: CgroupLimit::default(),
            max_depth: CgroupLimit::default(),
            subtree_control: BTreeSet::new(),
            uclamp_min_scale: 0,
            uclamp_min_bps: 0,
            uclamp_max_scale: libkernel_sched_policy::uclamp::SCHED_CAPACITY_SCALE,
            uclamp_max_bps: libkernel_sched_policy::uclamp::UCLAMP_PERCENT_SCALE,
        }
    }
}

struct CgroupDirInode<C: CpuOps, H: CgroupHost> {
    fs: Weak<CgroupFs<C, H>>,
    id: InodeId,
    name: String,
    self_ref: Weak<CgroupDirInode<C, H>>,
    parent: SpinLock<Option<Weak<CgroupDirInode<C, H>>>, C>,
    children: SpinLock<BTreeMap<String, Arc<CgroupDirInode<C, H>>>, C>,
    state: SpinLock<CgroupNodeState, C>,
}

impl<C: CpuOps + Send + Sync + 'static, H: CgroupHost> CgroupDirInode<C, H> {
    fn new_root(fs: Weak<CgroupFs<C, H>>) -> Arc<Self> {
        Arc::new_cyclic(|weak_self| Self {
            fs,
            id: InodeId::from_fsid_and_inodeid(CGROUPFS_ID, 1),
            name: String::new(),
            self_ref: weak_self.clone(),
            parent: SpinLock::new(None),
            children: SpinLock::new(BTreeMap::new()),
            state: SpinLock::new(CgroupNodeState::default()),
        })
    }

    fn new_child(
        fs: Weak<CgroupFs<C, H>>,
        id: InodeId,
        name: String,
        parent: &Arc<CgroupDirInode<C, H>>,
    ) -> Arc<Self> {
        Arc::new_cyclic(|weak_self| Self {
            fs,
            id,
            name,
            self_ref: weak_self.clone(),
            parent: SpinLock::new(Some(Arc::downgrade(parent))),
            children: SpinLock::new(BTreeMap::new()),
            state: SpinLock::new(CgroupNodeState::default()),
        })
    }

    fn fs_arc(&self) -> Result<Arc<CgroupFs<C, H>>> {
        self.fs.upgrade().ok_or(KernelError::Fault)
    }

    fn is_root(&self) -> bool {
        self.parent.lock_save_irq().is_none()
    }

    fn arc(&self) -> Arc<Self> {
        self.self_ref
            .upgrade()
            .expect("cgroup directory inode lost self reference")
    }

    fn path(&self) -> String {
        if self.is_root() {
            return "/".to_string();
        }

        let mut components = Vec::new();
        let mut current = Some(self.arc());
        while let Some(node) = current {
            if !node.name.is_empty() {
                components.push(node.name.clone());
            }
            current = node.parent.lock_save_irq().as_ref().and_then(Weak::upgrade);
        }
        components.reverse();

        let mut path = String::from("/");
        path.push_str(&components.join("/"));
        path
    }

    fn is_same_or_descendant_of(&self, ancestor: &Arc<CgroupDirInode<C, H>>) -> bool {
        let mut current = Some(self.arc());
        while let Some(node) = current {
            if node.id == ancestor.id {
                return true;
            }
            current = node.parent.lock_save_irq().as_ref().and_then(Weak::upgrade);
        }
        false
    }

    fn control_file_kinds(&self) -> &'static [CgroupFileKind] {
        if self.is_root() {
            CgroupFileKind::all_for_root()
        } else {
            CgroupFileKind::all_for_non_root()
        }
    }

    fn has_control_file(&self, name: &str) -> Option<CgroupFileKind> {
        self.control_file_kinds()
            .iter()
            .copied()
            .find(|kind| kind.name() == name)
    }

    fn file_inode_id(&self, kind: CgroupFileKind) -> InodeId {
        InodeId::from_fsid_and_inodeid(CGROUPFS_ID, (self.id.inode_id() << 8) | (kind as u64 + 1))
    }

    fn dir_attr(&self) -> FileAttr {
        FileAttr {
            id: self.id,
            file_type: FileType::Directory,
            permissions: FilePermissions::from_bits_retain(0o755),
            ..FileAttr::default()
        }
    }
}

#[async_trait]
impl<C: CpuOps + Send + Sync + 'static, H: CgroupHost> Inode for CgroupDirInode<C, H> {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(self.dir_attr())
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        if let Some(child) = self.children.lock_save_irq().get(name).cloned() {
            return Ok(child);
        }

        if let Some(kind) = self.has_control_file(name) {
            return Ok(Arc::new(CgroupControlInode::new(self.arc(), kind)));
        }

        Err(FsError::NotFound.into())
    }

    async fn create(
        &self,
        name: &str,
        file_type: FileType,
        _permissions: FilePermissions,
        _time: Option<core::time::Duration>,
    ) -> Result<Arc<dyn Inode>> {
        if file_type != FileType::Directory {
            return Err(KernelError::NotSupported);
        }

        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(FsError::InvalidInput.into());
        }

        if self.has_control_file(name).is_some() {
            return Err(FsError::AlreadyExists.into());
        }

        let this = self.arc();
        let fs = self.fs_arc()?;
        fs.check_create_constraints(&this)?;

        let mut children = self.children.lock_save_irq();
        if children.contains_key(name) {
            return Err(FsError::AlreadyExists.into());
        }

        let id = fs.alloc_inode_id();
        let child = CgroupDirInode::new_child(Arc::downgrade(&fs), id, name.to_string(), &this);
        children.insert(name.to_string(), child.clone());

        Ok(child)
    }

    async fn unlink(&self, name: &str) -> Result<()> {
        let fs = self.fs_arc()?;
        let mut children = self.children.lock_save_irq();
        let child = children.get(name).cloned().ok_or(FsError::NotFound)?;

        if !child.children.lock_save_irq().is_empty() {
            return Err(FsError::Busy.into());
        }

        if fs.has_live_processes_direct(&child) {
            return Err(FsError::Busy.into());
        }

        children.remove(name);
        Ok(())
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let mut entries = Vec::new();

        for kind in self.control_file_kinds() {
            entries.push(Dirent::new(
                kind.name().to_string(),
                self.file_inode_id(*kind),
                FileType::File,
                0,
            ));
        }

        for (name, child) in self.children.lock_save_irq().iter() {
            entries.push(Dirent::new(
                name.clone(),
                child.id(),
                FileType::Directory,
                0,
            ));
        }

        entries.sort_by(|left, right| left.name.cmp(&right.name));
        for (idx, entry) in entries.iter_mut().enumerate() {
            entry.offset = (idx + 1) as u64;
        }

        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct CgroupControlInode<C: CpuOps, H: CgroupHost> {
    id: InodeId,
    node: Arc<CgroupDirInode<C, H>>,
    kind: CgroupFileKind,
}

impl<C: CpuOps + Send + Sync + 'static, H: CgroupHost> CgroupControlInode<C, H> {
    fn new(node: Arc<CgroupDirInode<C, H>>, kind: CgroupFileKind) -> Self {
        Self {
            id: node.file_inode_id(kind),
            node,
            kind,
        }
    }

    fn attr(&self) -> FileAttr {
        FileAttr {
            id: self.id,
            file_type: FileType::File,
            permissions: self.kind.permissions(),
            ..FileAttr::default()
        }
    }

    fn read_all(&self) -> Result<Vec<u8>> {
        let fs = self.node.fs_arc()?;
        let data = match self.kind {
            CgroupFileKind::Type => {
                if self.node.is_root() {
                    return Err(FsError::NotFound.into());
                }
                b"domain\n".to_vec()
            }
            CgroupFileKind::Procs => {
                let mut out = String::new();
                for tgid in fs.direct_tgids(&self.node) {
                    out.push_str(&format!("{tgid}\n"));
                }
                out.into_bytes()
            }
            CgroupFileKind::Threads => {
                let mut out = String::new();
                for tid in fs.direct_tids(&self.node) {
                    out.push_str(&format!("{tid}\n"));
                }
                out.into_bytes()
            }
            CgroupFileKind::Controllers => {
                let mut out = AVAILABLE_CONTROLLERS.join(" ");
                out.push('\n');
                out.into_bytes()
            }
            CgroupFileKind::SubtreeControl => {
                let state = self.node.state.lock_save_irq();
                let mut out = state
                    .subtree_control
                    .iter()
                    .copied()
                    .collect::<Vec<_>>()
                    .join(" ");
                out.push('\n');
                out.into_bytes()
            }
            CgroupFileKind::Events => {
                if self.node.is_root() {
                    return Err(FsError::NotFound.into());
                }
                format!(
                    "populated {}\nfrozen {}\n",
                    u8::from(fs.has_live_processes_recursive(&self.node)),
                    u8::from(fs.is_effectively_frozen(&self.node)),
                )
                .into_bytes()
            }
            CgroupFileKind::MaxDescendants => {
                let state = self.node.state.lock_save_irq();
                format!("{}\n", state.max_descendants.as_string()).into_bytes()
            }
            CgroupFileKind::MaxDepth => {
                let state = self.node.state.lock_save_irq();
                format!("{}\n", state.max_depth.as_string()).into_bytes()
            }
            CgroupFileKind::Stat => format!(
                "nr_descendants {}\nnr_dying_descendants 0\n",
                fs.num_descendants(&self.node),
            )
            .into_bytes(),
            CgroupFileKind::Freeze => {
                if self.node.is_root() {
                    return Err(FsError::NotFound.into());
                }
                format!("{}\n", u8::from(fs.is_effectively_frozen(&self.node))).into_bytes()
            }
            CgroupFileKind::Kill => return Err(KernelError::NotSupported),
            CgroupFileKind::CpuUclampMin => {
                let state = self.node.state.lock_save_irq();
                let mut buf = [0u8; 8];
                let n = libkernel_sched_policy::uclamp::format_uclamp_percent_into(
                    state.uclamp_min_scale,
                    state.uclamp_min_bps,
                    &mut buf,
                );
                buf[..n].to_vec()
            }
            CgroupFileKind::CpuUclampMax => {
                let state = self.node.state.lock_save_irq();
                let mut buf = [0u8; 8];
                let n = libkernel_sched_policy::uclamp::format_uclamp_percent_into(
                    state.uclamp_max_scale,
                    state.uclamp_max_bps,
                    &mut buf,
                );
                buf[..n].to_vec()
            }
        };

        Ok(data)
    }

    fn parse_single_value<'a>(&self, buf: &'a [u8]) -> Result<&'a str> {
        if buf.len() > 4096 {
            return Err(KernelError::TooLarge);
        }

        str::from_utf8(buf)
            .map(str::trim)
            .map_err(|_| KernelError::InvalidValue)
    }
}

#[async_trait]
impl<C: CpuOps + Send + Sync + 'static, H: CgroupHost> Inode for CgroupControlInode<C, H> {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let data = self.read_all()?;
        let start = offset as usize;
        if start >= data.len() {
            return Ok(0);
        }

        let end = usize::min(start + buf.len(), data.len());
        let slice = &data[start..end];
        buf[..slice.len()].copy_from_slice(slice);
        Ok(slice.len())
    }

    async fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
        if offset != 0 {
            return Err(KernelError::InvalidValue);
        }

        let value = self.parse_single_value(buf)?;
        let fs = self.node.fs_arc()?;

        match self.kind {
            CgroupFileKind::Type => {
                if self.node.is_root() {
                    return Err(FsError::NotFound.into());
                }
                match value {
                    "" | "domain" => {}
                    "threaded" => return Err(KernelError::NotSupported),
                    _ => return Err(KernelError::InvalidValue),
                }
            }
            CgroupFileKind::Procs => {
                let tgid = if value == "0" {
                    fs.host.current_tgid()
                } else {
                    value
                        .parse::<u32>()
                        .map_err(|_| KernelError::InvalidValue)?
                };
                if !fs.host.tgid_exists(tgid) {
                    return Err(FsError::NotFound.into());
                }
                fs.move_thread_group(tgid, self.node.clone())?;
            }
            CgroupFileKind::Threads => {
                let tid = if value == "0" {
                    fs.host.current_tid()
                } else {
                    value
                        .parse::<u32>()
                        .map_err(|_| KernelError::InvalidValue)?
                };
                let tgid = fs.host.task_tgid(tid).ok_or(FsError::NotFound)?;
                fs.move_thread_group(tgid, self.node.clone())?;
            }
            CgroupFileKind::SubtreeControl => {
                let mut requested = self.node.state.lock_save_irq().subtree_control.clone();
                if !value.is_empty() {
                    for token in value.split_ascii_whitespace() {
                        if token.len() < 2 {
                            return Err(KernelError::InvalidValue);
                        }
                        let (op, controller_name) = token.split_at(1);
                        let controller = AVAILABLE_CONTROLLERS
                            .iter()
                            .copied()
                            .find(|controller| *controller == controller_name)
                            .ok_or(KernelError::InvalidValue)?;
                        match op {
                            "+" => {
                                requested.insert(controller);
                            }
                            "-" => {
                                requested.remove(controller);
                            }
                            _ => return Err(KernelError::InvalidValue),
                        }
                    }
                }

                self.node.state.lock_save_irq().subtree_control = requested;
            }
            CgroupFileKind::MaxDescendants => {
                self.node.state.lock_save_irq().max_descendants = CgroupLimit::parse(value)?;
            }
            CgroupFileKind::MaxDepth => {
                self.node.state.lock_save_irq().max_depth = CgroupLimit::parse(value)?;
            }
            CgroupFileKind::Freeze => {
                if self.node.is_root() {
                    return Err(FsError::NotFound.into());
                }
                self.node.state.lock_save_irq().frozen = match value {
                    "0" => false,
                    "1" => true,
                    _ => return Err(KernelError::InvalidValue),
                };
            }
            CgroupFileKind::Kill => {
                if self.node.is_root() || value != "1" {
                    return Err(KernelError::InvalidValue);
                }
                let victims = fs.subtree_tgids(&self.node);
                for tgid in victims {
                    fs.host.kill_tgid(tgid);
                }
            }
            CgroupFileKind::CpuUclampMin => {
                let (scale, bps) = libkernel_sched_policy::uclamp::parse_uclamp_percent(value)
                    .map_err(|_| KernelError::InvalidValue)?;
                let mut state = self.node.state.lock_save_irq();
                if scale > state.uclamp_max_scale {
                    return Err(KernelError::InvalidValue);
                }
                state.uclamp_min_scale = scale;
                state.uclamp_min_bps = bps;
            }
            CgroupFileKind::CpuUclampMax => {
                let (scale, bps) = libkernel_sched_policy::uclamp::parse_uclamp_percent(value)
                    .map_err(|_| KernelError::InvalidValue)?;
                let mut state = self.node.state.lock_save_irq();
                if scale < state.uclamp_min_scale {
                    return Err(KernelError::InvalidValue);
                }
                state.uclamp_max_scale = scale;
                state.uclamp_max_bps = bps;
            }
            CgroupFileKind::Controllers | CgroupFileKind::Events | CgroupFileKind::Stat => {
                return Err(KernelError::NotSupported);
            }
        }

        Ok(buf.len())
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(self.attr())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// cgroup v2 hierarchy filesystem parameterized over CPU locking and host process callbacks.
pub struct CgroupFs<C: CpuOps, H: CgroupHost> {
    host: H,
    root: Arc<CgroupDirInode<C, H>>,
    next_inode_id: AtomicU64,
    memberships: SpinLock<BTreeMap<u32, Weak<CgroupDirInode<C, H>>>, C>,
}

impl<C: CpuOps + Send + Sync + 'static, H: CgroupHost> CgroupFs<C, H> {
    /// Constructs a new empty cgroup v2 hierarchy backed by `host`.
    #[must_use]
    pub fn new(host: H) -> Arc<Self> {
        let mut root_slot = None;
        let fs = Arc::new_cyclic(|weak_fs| {
            let root = CgroupDirInode::new_root(weak_fs.clone());
            root_slot = Some(root.clone());
            Self {
                host,
                root,
                next_inode_id: AtomicU64::new(2),
                memberships: SpinLock::new(BTreeMap::new()),
            }
        });
        let _ = root_slot;
        fs
    }

    fn alloc_inode_id(&self) -> InodeId {
        let raw = self.next_inode_id.fetch_add(1, Ordering::Relaxed);
        InodeId::from_fsid_and_inodeid(CGROUPFS_ID, raw)
    }

    fn inherited_node(&self, parent_tgid: Option<u32>) -> Arc<CgroupDirInode<C, H>> {
        let Some(parent_id) = parent_tgid else {
            return self.root.clone();
        };

        self.memberships
            .lock_save_irq()
            .get(&parent_id)
            .and_then(Weak::upgrade)
            .unwrap_or_else(|| self.root.clone())
    }

    /// Registers thread group `tgid`, inheriting its parent's cgroup (or root).
    pub fn register_tgid(&self, tgid: u32, parent_tgid: Option<u32>) {
        let node = self.inherited_node(parent_tgid);
        self.memberships
            .lock_save_irq()
            .insert(tgid, Arc::downgrade(&node));
    }

    /// Removes thread group `tgid` from membership tracking.
    pub fn unregister_tgid(&self, tgid: u32) {
        self.memberships.lock_save_irq().remove(&tgid);
    }

    fn move_thread_group(&self, tgid: u32, destination: Arc<CgroupDirInode<C, H>>) -> Result<()> {
        if !self.host.tgid_exists(tgid) {
            return Err(FsError::NotFound.into());
        }

        self.memberships
            .lock_save_irq()
            .insert(tgid, Arc::downgrade(&destination));
        Ok(())
    }

    fn direct_tgids(&self, node: &Arc<CgroupDirInode<C, H>>) -> Vec<u32> {
        self.memberships
            .lock_save_irq()
            .iter()
            .filter_map(|(tgid, membership)| {
                let member = membership.upgrade()?;
                if member.id == node.id && self.host.tgid_exists(*tgid) {
                    Some(*tgid)
                } else {
                    None
                }
            })
            .collect()
    }

    fn direct_tids(&self, node: &Arc<CgroupDirInode<C, H>>) -> Vec<u32> {
        let mut tids = Vec::new();
        for tgid in self.direct_tgids(node) {
            tids.extend(self.host.tids_for_tgid(tgid));
        }
        tids
    }

    fn subtree_tgids(&self, node: &Arc<CgroupDirInode<C, H>>) -> Vec<u32> {
        self.memberships
            .lock_save_irq()
            .iter()
            .filter_map(|(tgid, membership)| {
                let member = membership.upgrade()?;
                if member.is_same_or_descendant_of(node) && self.host.tgid_exists(*tgid) {
                    Some(*tgid)
                } else {
                    None
                }
            })
            .collect()
    }

    fn has_live_processes_direct(&self, node: &Arc<CgroupDirInode<C, H>>) -> bool {
        !self.direct_tgids(node).is_empty()
    }

    fn has_live_processes_recursive(&self, node: &Arc<CgroupDirInode<C, H>>) -> bool {
        !self.subtree_tgids(node).is_empty()
    }

    fn is_effectively_frozen(&self, node: &Arc<CgroupDirInode<C, H>>) -> bool {
        let mut current = Some(node.clone());
        while let Some(group) = current {
            if group.state.lock_save_irq().frozen {
                return true;
            }
            current = group
                .parent
                .lock_save_irq()
                .as_ref()
                .and_then(Weak::upgrade);
        }
        false
    }

    fn num_descendants(&self, node: &Arc<CgroupDirInode<C, H>>) -> u64 {
        fn count<C: CpuOps + Send + Sync + 'static, H: CgroupHost>(
            node: &Arc<CgroupDirInode<C, H>>,
        ) -> u64 {
            let children = node.children.lock_save_irq();
            children.values().map(|child| 1 + count(child)).sum()
        }

        count::<C, H>(node)
    }

    fn check_create_constraints(&self, parent: &Arc<CgroupDirInode<C, H>>) -> Result<()> {
        let mut distance = 1;
        let mut current = Some(parent.clone());

        while let Some(node) = current {
            let state = node.state.lock_save_irq();
            if !state.max_depth.allows(distance) {
                return Err(KernelError::InvalidValue);
            }
            if !state
                .max_descendants
                .allows(self.num_descendants(&node) + 1)
            {
                return Err(KernelError::InvalidValue);
            }
            drop(state);

            distance += 1;
            current = node.parent.lock_save_irq().as_ref().and_then(Weak::upgrade);
        }

        Ok(())
    }

    /// Returns the cgroup path for `tgid` (defaulting to `"/"`).
    #[must_use]
    pub fn path_for_tgid(&self, tgid: u32) -> String {
        self.memberships
            .lock_save_irq()
            .get(&tgid)
            .and_then(Weak::upgrade)
            .unwrap_or_else(|| self.root.clone())
            .path()
    }
}

#[async_trait]
impl<C: CpuOps + Send + Sync + 'static, H: CgroupHost> Filesystem for CgroupFs<C, H> {
    async fn root_inode(&self) -> Result<Arc<dyn Inode>> {
        Ok(self.root.clone())
    }

    fn id(&self) -> u64 {
        CGROUPFS_ID
    }

    fn magic(&self) -> u64 {
        CGROUP2_MAGIC
    }
}

#[cfg(test)]
mod tests {
    use libkernel_core::test::MockCpuOps;

    use super::*;

    struct MockHost {
        state: SpinLock<MockHostState, MockCpuOps>,
    }

    struct MockHostState {
        cur_tgid: u32,
        cur_tid: u32,
        procs: BTreeMap<u32, Vec<u32>>,
        killed: Vec<u32>,
    }

    impl MockHost {
        fn new() -> Self {
            let mut procs = BTreeMap::new();
            procs.insert(10, alloc::vec![10, 11]);
            procs.insert(20, alloc::vec![20]);
            Self {
                state: SpinLock::new(MockHostState {
                    cur_tgid: 10,
                    cur_tid: 11,
                    procs,
                    killed: Vec::new(),
                }),
            }
        }
    }

    impl CgroupHost for Arc<MockHost> {
        fn current_tgid(&self) -> u32 {
            self.state.lock_save_irq().cur_tgid
        }

        fn current_tid(&self) -> u32 {
            self.state.lock_save_irq().cur_tid
        }

        fn tgid_exists(&self, tgid: u32) -> bool {
            self.state.lock_save_irq().procs.contains_key(&tgid)
        }

        fn task_tgid(&self, tid: u32) -> Option<u32> {
            self.state
                .lock_save_irq()
                .procs
                .iter()
                .find_map(|(tgid, tids)| tids.contains(&tid).then_some(*tgid))
        }

        fn tids_for_tgid(&self, tgid: u32) -> Vec<u32> {
            self.state
                .lock_save_irq()
                .procs
                .get(&tgid)
                .cloned()
                .unwrap_or_default()
        }

        fn kill_tgid(&self, tgid: u32) {
            self.state.lock_save_irq().killed.push(tgid);
        }
    }

    async fn read_string(inode: &Arc<dyn Inode>) -> String {
        let mut buf = [0u8; 256];
        let n = inode.read_at(0, &mut buf).await.expect("read_at");
        core::str::from_utf8(&buf[..n]).expect("utf8").to_string()
    }

    #[test]
    fn limit_parsing_and_comparison() {
        assert_eq!(CgroupLimit::parse("max"), Ok(CgroupLimit::Max));
        assert!(CgroupLimit::Max.allows(u64::MAX));
        assert_eq!(CgroupLimit::Max.as_string(), "max");

        let lim = CgroupLimit::parse("3").expect("parse 3");
        assert!(lim.allows(3));
        assert!(!lim.allows(4));
        assert_eq!(lim.as_string(), "3");
        assert!(CgroupLimit::parse("-1").is_err());
        assert!(CgroupLimit::parse("nope").is_err());
    }

    #[tokio::test]
    async fn root_and_child_control_files_and_hierarchy() {
        let host = Arc::new(MockHost::new());
        let fs = CgroupFs::<MockCpuOps, _>::new(host);
        assert_eq!(fs.id(), CGROUPFS_ID);
        assert_eq!(fs.magic(), CGROUP2_MAGIC);
        let root = fs.root_inode().await.expect("root");

        // Root does not expose cgroup.freeze or cgroup.kill.
        assert!(root.lookup("cgroup.freeze").await.is_err());
        assert!(root.lookup("cgroup.kill").await.is_err());

        let child = root
            .create(
                "app",
                FileType::Directory,
                FilePermissions::from_bits_retain(0o755),
                None,
            )
            .await
            .expect("create app");
        assert!(child.lookup("cgroup.freeze").await.is_ok());
        assert!(child.lookup("cgroup.kill").await.is_ok());
        assert_eq!(
            read_string(&child.lookup("cgroup.type").await.expect("type")).await,
            "domain\n"
        );
        assert_eq!(
            read_string(&root.lookup("cgroup.stat").await.expect("stat")).await,
            "nr_descendants 1\nnr_dying_descendants 0\n"
        );
    }

    #[tokio::test]
    async fn max_depth_and_max_descendants_enforced() {
        let host = Arc::new(MockHost::new());
        let fs = CgroupFs::<MockCpuOps, _>::new(host);
        let root = fs.root_inode().await.expect("root");

        let max_depth = root.lookup("cgroup.max.depth").await.expect("max.depth");
        max_depth.write_at(0, b"1\n").await.expect("set depth 1");
        let app = root
            .create("app", FileType::Directory, FilePermissions::empty(), None)
            .await
            .expect("depth 1 ok");
        assert!(
            app.create("sub", FileType::Directory, FilePermissions::empty(), None)
                .await
                .is_err()
        );

        let max_desc = root
            .lookup("cgroup.max.descendants")
            .await
            .expect("max.descendants");
        max_desc.write_at(0, b"1\n").await.expect("set desc 1");
        assert!(
            root.create("other", FileType::Directory, FilePermissions::empty(), None)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn membership_inheritance_move_and_busy_unlink() {
        let host = Arc::new(MockHost::new());
        let fs = CgroupFs::<MockCpuOps, _>::new(host);
        let root = fs.root_inode().await.expect("root");
        let grp = root
            .create("work", FileType::Directory, FilePermissions::empty(), None)
            .await
            .expect("create work");

        fs.register_tgid(10, None);
        assert_eq!(fs.path_for_tgid(10), "/");
        grp.lookup("cgroup.procs")
            .await
            .expect("procs")
            .write_at(0, b"0\n")
            .await
            .expect("move self");
        assert_eq!(fs.path_for_tgid(10), "/work");
        assert_eq!(
            read_string(&grp.lookup("cgroup.procs").await.expect("procs")).await,
            "10\n"
        );
        assert_eq!(
            read_string(&grp.lookup("cgroup.threads").await.expect("threads")).await,
            "10\n11\n"
        );

        fs.register_tgid(20, Some(10));
        assert_eq!(fs.path_for_tgid(20), "/work");
        assert!(root.unlink("work").await.is_err());

        fs.unregister_tgid(10);
        fs.unregister_tgid(20);
        root.unlink("work").await.expect("unlink empty");
    }

    #[tokio::test]
    async fn freeze_propagates_and_kill_targets_subtree() {
        let host = Arc::new(MockHost::new());
        let fs = CgroupFs::<MockCpuOps, _>::new(host.clone());
        let root = fs.root_inode().await.expect("root");
        let parent = root
            .create(
                "parent",
                FileType::Directory,
                FilePermissions::empty(),
                None,
            )
            .await
            .expect("parent");
        let child = parent
            .create("child", FileType::Directory, FilePermissions::empty(), None)
            .await
            .expect("child");

        fs.register_tgid(10, None);
        fs.register_tgid(20, None);
        child
            .lookup("cgroup.procs")
            .await
            .expect("procs")
            .write_at(0, b"20")
            .await
            .expect("move 20");
        parent
            .lookup("cgroup.freeze")
            .await
            .expect("freeze")
            .write_at(0, b"1")
            .await
            .expect("freeze parent");

        assert_eq!(
            read_string(&child.lookup("cgroup.events").await.expect("events")).await,
            "populated 1\nfrozen 1\n"
        );
        parent
            .lookup("cgroup.kill")
            .await
            .expect("kill")
            .write_at(0, b"1")
            .await
            .expect("kill subtree");
        assert_eq!(host.state.lock_save_irq().killed, alloc::vec![20]);
    }

    #[tokio::test]
    async fn invalid_creates_and_writes_fail_closed() {
        let host = Arc::new(MockHost::new());
        let fs = CgroupFs::<MockCpuOps, _>::new(host);
        let root = fs.root_inode().await.expect("root");

        assert!(
            root.create("f", FileType::File, FilePermissions::empty(), None)
                .await
                .is_err()
        );
        assert!(
            root.create("a/b", FileType::Directory, FilePermissions::empty(), None)
                .await
                .is_err()
        );
        assert!(
            root.create(
                "cgroup.stat",
                FileType::Directory,
                FilePermissions::empty(),
                None
            )
            .await
            .is_err()
        );
        assert!(
            root.lookup("cgroup.stat")
                .await
                .expect("stat")
                .write_at(0, b"x")
                .await
                .is_err()
        );
        assert!(
            root.lookup("cgroup.subtree_control")
                .await
                .expect("sc")
                .write_at(0, b"+unknown")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn readdir_sorts_entries_and_paginates() {
        let host = Arc::new(MockHost::new());
        let fs = CgroupFs::<MockCpuOps, _>::new(host);
        let root = fs.root_inode().await.expect("root");
        root.create("zeta", FileType::Directory, FilePermissions::empty(), None)
            .await
            .expect("zeta");
        let mut s = root.readdir(0).await.expect("readdir");
        let mut names = Vec::new();
        while let Some(d) = s.next_entry().await.expect("next") {
            names.push(d.name);
        }
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
        assert_eq!(names.last().map(String::as_str), Some("zeta"));
    }

    #[tokio::test]
    async fn thread_move_and_type_validation() {
        let host = Arc::new(MockHost::new());
        let fs = CgroupFs::<MockCpuOps, _>::new(host);
        let root = fs.root_inode().await.expect("root");
        let grp = root
            .create("svc", FileType::Directory, FilePermissions::empty(), None)
            .await
            .expect("svc");
        grp.lookup("cgroup.threads")
            .await
            .expect("threads")
            .write_at(0, b"11")
            .await
            .expect("move tid 11");
        assert_eq!(fs.path_for_tgid(10), "/svc");
        assert!(
            grp.lookup("cgroup.type")
                .await
                .expect("type")
                .write_at(0, b"threaded")
                .await
                .is_err()
        );
        grp.lookup("cgroup.type")
            .await
            .expect("type")
            .write_at(0, b"domain")
            .await
            .expect("domain ok");
    }

    #[tokio::test]
    async fn cpu_uclamp_min_max_read_write_and_bounds() {
        let host = Arc::new(MockHost::new());
        let fs = CgroupFs::<MockCpuOps, _>::new(host);
        let root = fs.root_inode().await.expect("root");
        let grp = root
            .create("rt", FileType::Directory, FilePermissions::empty(), None)
            .await
            .expect("rt");

        let min_f = grp.lookup("cpu.uclamp.min").await.expect("uclamp.min");
        let max_f = grp.lookup("cpu.uclamp.max").await.expect("uclamp.max");

        assert_eq!(read_string(&min_f).await, "0.00\n");
        assert_eq!(read_string(&max_f).await, "max\n");

        max_f.write_at(0, b"75.00\n").await.expect("set max 75.00");
        assert_eq!(read_string(&max_f).await, "75.00\n");

        min_f.write_at(0, b"25.5\n").await.expect("set min 25.5");
        assert_eq!(read_string(&min_f).await, "25.50\n");

        // Reject min > max, max < min, out-of-range, and malformed strings.
        assert!(min_f.write_at(0, b"80").await.is_err());
        assert!(max_f.write_at(0, b"10").await.is_err());
        assert!(max_f.write_at(0, b"100.01").await.is_err());
        assert!(min_f.write_at(0, b"bad").await.is_err());

        // Resetting max back to "max" works and preserves min.
        max_f.write_at(0, b"max\n").await.expect("reset max");
        assert_eq!(read_string(&max_f).await, "max\n");
        assert_eq!(read_string(&min_f).await, "25.50\n");
    }
}
