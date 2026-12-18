//! Landlock v1 filesystem rights over stable VFS walks. No version query until
//! every v1 hook exists: MAKE_CHAR, MAKE_SOCK, MAKE_FIFO and MAKE_BLOCK have no
//! creating syscall yet, and REFER-free reparenting stays denied.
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
use libkernel_security::landlock::{Domain, Error, Object, Ruleset, path_beneath};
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
    if flags == 1 {
        return Err(KernelError::NotSupported);
    }
    if size != 8 || flags != 0 {
        return Err(KernelError::InvalidValue);
    }
    let mut bytes = [0; 8];
    copy_from_user_slice(attr, &mut bytes).await?;
    let rules = Ruleset::create(bytes, flags).map_err(errno)?;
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
    let mut bytes = [0; 12];
    copy_from_user_slice(attr, &mut bytes).await?;
    let (allowed, parent) = path_beneath(kind, flags, bytes).map_err(errno)?;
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

/// Without REFER and race-free reparent checks, deny even same-parent moves.
pub(crate) fn deny_topology_change(task: &Task) -> Result<()> {
    if task.landlock.lock_save_irq().is_some() {
        return Err(KernelError::NotPermitted);
    }
    Ok(())
}
