//! Landlock v1/v2 (`REFER`) filesystem rights and Linux `v7.4` (ABI v12)
//! namespace/capability permission rules over stable VFS walks.
//!
//! Grants follow pinned inode objects. A relative walk vouches only for its
//! start directory and what lies below it, so grants on ancestors of a dirfd
//! fail closed; the cwd is revalidated from its recorded path. Filesystems that
//! materialize a fresh wrapper per lookup never match a rule, also failing
//! closed.
use super::{
    Task,
    fd_table::{Fd, FdFlags},
};
use crate::{
    fs::{fops::FileOps, open_file::OpenFile},
    memory::uaccess::copy_from_user_slice,
    sched::syscall_ctx::ProcessCtx,
};
use alloc::{boxed::Box, sync::Arc, vec::Vec};
use async_trait::async_trait;
use core::sync::atomic::Ordering;
use libkernel::{
    error::{FsError, KernelError, Result},
    fs::{FileType, Inode, OpenFlags},
    memory::address::UA,
};
use libkernel_security::landlock::{
    CREATE_RULESET_VERSION, Domain, Error, Object, RULE_CAPABILITY, RULE_NAMESPACE,
    RULE_PATH_BENEATH, ReferError, ReferKind, Ruleset, SUPPORTED_ABI_VERSION, capability_attr,
    namespace_attr, path_beneath_v2,
};
const RULES: usize = 4;

#[derive(Clone)]
pub(crate) struct Pinned(Arc<dyn Inode>);
impl PartialEq for Pinned {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for Pinned {}

pub(crate) type Sandbox = Domain<Pinned, RULES>;
pub struct RulesFile(Ruleset<Pinned, RULES>);

#[async_trait]
impl FileOps for RulesFile {
    fn anonymous_name(&self) -> Option<&'static str> {
        Some("[landlock-ruleset]")
    }
    fn as_landlock(&mut self) -> Option<&mut Self> {
        Some(self)
    }
    async fn readat(&mut self, _: UA, _: usize, _: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }
    async fn writeat(&mut self, _: UA, _: usize, _: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }
}

fn errno(err: Error) -> KernelError {
    match err {
        Error::Permission => KernelError::NotPermitted,
        Error::TooDeep | Error::Full => KernelError::TooLarge,
        Error::Empty | Error::Invalid => KernelError::InvalidValue,
    }
}

fn file(task: &Task, fd: Fd) -> Result<Arc<OpenFile>> {
    task.fd_table
        .lock_save_irq()
        .get(fd)
        .ok_or(KernelError::BadFd)
}

pub async fn create(ctx: &ProcessCtx, attr: UA, size: usize, flags: u32) -> Result<usize> {
    if flags == CREATE_RULESET_VERSION {
        if !attr.is_null() || size != 0 {
            return Err(KernelError::InvalidValue);
        }
        return Ok(SUPPORTED_ABI_VERSION as usize);
    }
    if flags != 0 || !(8..=56).contains(&size) {
        return Err(KernelError::InvalidValue);
    }
    let mut raw = [0u8; 56];
    copy_from_user_slice(attr, &mut raw[..size]).await?;
    let handled_fs = u64::from_ne_bytes(raw[0..8].try_into().unwrap());
    // Linux v7.4 `struct landlock_ruleset_attr` carries `handled_permissions` at bytes 48..56.
    let handled_permissions = if size >= 56 {
        u64::from_ne_bytes(raw[48..56].try_into().unwrap())
    } else {
        0
    };
    let rules = Ruleset::create_v74(handled_fs, handled_permissions, flags).map_err(errno)?;
    let file = Arc::new(OpenFile::new(Box::new(RulesFile(rules)), OpenFlags::O_RDWR));
    let fd = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .insert_with_flags(file, FdFlags::CLOEXEC)?;
    Ok(fd.as_raw() as usize)
}

pub async fn add(ctx: &ProcessCtx, fd: Fd, kind: u32, attr: UA, flags: u32) -> Result<usize> {
    let task = ctx.shared();
    let rules = file(task, fd)?;
    match kind {
        RULE_PATH_BENEATH => {
            let mut bytes = [0; 12];
            copy_from_user_slice(attr, &mut bytes).await?;
            let (allowed, parent) = path_beneath_v2(kind, flags, bytes).map_err(errno)?;
            let inode = file(task, Fd(parent))?.inode().ok_or(KernelError::BadFd)?;
            if inode.getattr().await?.file_type != FileType::Directory {
                return Err(KernelError::InvalidValue);
            }
            let mut guard = rules.lock().await;
            guard
                .0
                .as_landlock()
                .ok_or(KernelError::BadFd)?
                .0
                .add(Object::Directory(Pinned(inode)), allowed)
                .map_err(errno)?;
            Ok(0)
        }
        RULE_NAMESPACE => {
            let mut bytes = [0; 24];
            copy_from_user_slice(attr, &mut bytes).await?;
            let ns = namespace_attr(kind, flags, bytes).map_err(errno)?;
            let mut guard = rules.lock().await;
            guard
                .0
                .as_landlock()
                .ok_or(KernelError::BadFd)?
                .0
                .add_namespace_rule(ns)
                .map_err(errno)?;
            Ok(0)
        }
        RULE_CAPABILITY => {
            let mut bytes = [0; 24];
            copy_from_user_slice(attr, &mut bytes).await?;
            let cap = capability_attr(kind, flags, bytes).map_err(errno)?;
            let mut guard = rules.lock().await;
            guard
                .0
                .as_landlock()
                .ok_or(KernelError::BadFd)?
                .0
                .add_capability_rule(cap)
                .map_err(errno)?;
            Ok(0)
        }
        _ => Err(KernelError::InvalidValue),
    }
}

pub async fn restrict(ctx: &ProcessCtx, fd: Fd, flags: u32) -> Result<usize> {
    let task = ctx.shared();
    if flags != 0 {
        return Err(KernelError::InvalidValue);
    }
    let nnp = task.no_new_privs.load(Ordering::Acquire);
    if !nnp {
        return Err(KernelError::NotPermitted);
    }
    let rules = file(task, fd)?;
    let snapshot = rules
        .lock()
        .await
        .0
        .as_landlock()
        .ok_or(KernelError::BadFd)?
        .0
        .clone();
    // Only this task can restrict itself. Clone outside the IRQ lock so that
    // allocation and inode release never run in the critical section.
    let inherited = task.landlock.lock_save_irq().clone();
    let mut next = inherited.unwrap_or_else(|| Arc::new(Sandbox::UNRESTRICTED));
    Arc::make_mut(&mut next)
        .restrict_self(snapshot, nnp, flags)
        .map_err(errno)?;
    let old = task.landlock.lock_save_irq().replace(next);
    drop(old);
    Ok(0)
}

pub(crate) fn active(task: &Task) -> Option<Arc<Sandbox>> {
    task.landlock.lock_save_irq().clone()
}

/// Check `request` on the last entry of `chain`, a stable walk ending in the
/// target. Earlier entries are its ancestors, nearest last.
pub(crate) async fn check(domain: &Sandbox, chain: &[Arc<dyn Inode>], request: u64) -> Result<()> {
    let (target, ancestors) = chain.split_last().ok_or(FsError::PermissionDenied)?;
    let target = if target.getattr().await?.file_type == FileType::Directory {
        Object::Directory(Pinned(target.clone()))
    } else {
        Object::File(Pinned(target.clone()))
    };
    let ancestors: Vec<_> = ancestors.iter().cloned().map(Pinned).collect();
    // An empty request is a caller bug; `allows` denies it.
    if !domain.allows(&target, &ancestors, request) {
        return Err(FsError::PermissionDenied.into());
    }
    Ok(())
}

/// Check a directory-entry change inside the directory ending `parent`.
pub(crate) async fn check_in(task: &Task, parent: &[Arc<dyn Inode>], request: u64) -> Result<()> {
    match active(task) {
        Some(domain) => check(&domain, parent, request).await,
        None => Ok(()),
    }
}

/// Mediates `link`/`rename` using Linux `v7.4` `LANDLOCK_ACCESS_FS_REFER` rules.
///
/// Supplying only direct parent inodes fails closed (never grants more than the
/// full ancestor chain). `EACCES` takes precedence over `EXDEV`.
pub(crate) fn check_refer(
    task: &Task,
    kind: ReferKind,
    file_is_dir: bool,
    src_ancestors: &[Arc<dyn Inode>],
    dst_ancestors: &[Arc<dyn Inode>],
    same_parent: bool,
) -> Result<()> {
    let Some(domain) = active(task) else {
        return Ok(());
    };
    let src: Vec<_> = src_ancestors.iter().cloned().map(Pinned).collect();
    let dst: Vec<_> = dst_ancestors.iter().cloned().map(Pinned).collect();
    match domain.allows_refer(kind, file_is_dir, &src, &dst, same_parent) {
        Ok(()) => Ok(()),
        Err(ReferError::PermissionDenied) => Err(FsError::PermissionDenied.into()),
        Err(ReferError::CrossDevice) => Err(FsError::CrossDevice.into()),
    }
}

/// Mediates `LANDLOCK_PERMISSION_NAMESPACE_USE` (Linux `v7.4`, ABI v12).
#[allow(dead_code)]
pub(crate) fn check_namespace(task: &Task, ns_types: u64) -> Result<()> {
    match active(task) {
        Some(domain) if !domain.allows_namespace(ns_types) => Err(KernelError::NotPermitted),
        _ => Ok(()),
    }
}

/// Mediates `LANDLOCK_PERMISSION_CAPABILITY_USE` (Linux `v7.4`, ABI v12).
#[allow(dead_code)]
pub(crate) fn check_capability(task: &Task, cap: u32) -> Result<()> {
    match active(task) {
        Some(domain) if !domain.allows_capability(cap) => Err(KernelError::NotPermitted),
        _ => Ok(()),
    }
}

/// Without full mount-namespace revalidation, deny mount topology changes.
pub(crate) fn deny_topology_change(task: &Task) -> Result<()> {
    if task.landlock.lock_save_irq().is_some() {
        return Err(KernelError::NotPermitted);
    }
    Ok(())
}
