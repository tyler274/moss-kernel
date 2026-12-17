//! Conservative MAKE_DIR subset. No version query until all v1 hooks exist.
//! Only a pinned directory itself can grant creation; without a stable ancestry
//! snapshot, descendants and separately materialized inode wrappers fail closed.
use super::{
    Task,
    fd_table::{Fd, FdFlags},
};
use crate::{
    fs::{fops::FileOps, open_file::OpenFile},
    memory::uaccess::copy_from_user_slice,
    sched::syscall_ctx::ProcessCtx,
};
use alloc::{boxed::Box, sync::Arc};
use async_trait::async_trait;
use core::sync::atomic::Ordering;
use libkernel::{
    error::{FsError, KernelError, Result},
    fs::{FileType, Inode, OpenFlags},
    memory::address::UA,
};
use libkernel_security::landlock::{Domain, Error, Object, Ruleset, path_beneath};

const MAKE_DIR: u64 = 1 << 7;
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
    if u64::from_ne_bytes(bytes) != MAKE_DIR {
        return Err(KernelError::InvalidValue);
    }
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

pub(crate) fn mkdir(task: &Task, parent: &Arc<dyn Inode>) -> Result<()> {
    let domain = task.landlock.lock_save_irq().clone();
    if let Some(domain) = domain
        && !domain.allows(&Object::Directory(Pinned(parent.clone())), &[], MAKE_DIR)
    {
        return Err(FsError::PermissionDenied.into());
    }
    Ok(())
}

/// Without REFER and race-free reparent checks, deny even same-parent moves.
pub(crate) fn deny_topology_change(task: &Task) -> Result<()> {
    if task.landlock.lock_save_irq().is_some() {
        return Err(KernelError::NotPermitted);
    }
    Ok(())
}
