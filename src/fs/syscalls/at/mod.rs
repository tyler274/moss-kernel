use crate::{
    fs::{DummyInode, VFS},
    process::{Task, fd_table::Fd},
    sched::syscall_ctx::ProcessCtx,
};
use alloc::sync::Arc;
use libkernel::{
    error::{FsError, KernelError, Result},
    fs::{FileType, Inode, path::Path},
};
use libkernel_security::capsicum::{Rights, check_beneath};

pub mod access;
pub mod chmod;
pub mod chown;
pub mod handle;
pub mod link;
pub mod mkdir;
pub mod open;
pub mod readlink;
pub mod rename;
pub mod stat;
pub mod statx;
pub mod symlink;
pub mod unlink;
pub mod utime;

bitflags::bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct AtFlags: i32 {
        const AT_SYMLINK_NOFOLLOW = 0x100; // Do not follow symbolic links.
        const AT_EACCESS = 0x200;          // Check effective IDs in faccessat*.
        const AT_SYMLINK_FOLLOW = 0x400;   // Follow symbolic links.
        const AT_NO_AUTOMOUNT = 0x800;     // Suppress terminal automount traversal.
        const AT_EMPTY_PATH = 0x1000;      // Allow empty relative pathname.
    }
}

/// Given the paraters to one of the sys_{action}at syscalls, resolve the
/// arguments to a start node to which path should be applied.
async fn resolve_at_start_node(
    ctx: &ProcessCtx,
    dirfd: Fd,
    path: &Path,
    flags: AtFlags,
) -> Result<Arc<dyn Inode>> {
    let task = ctx.shared().clone();
    let cap_mode = crate::process::capsicum::mode(&task.process).is_on();
    if cap_mode && (path.is_absolute() || dirfd.is_atcwd()) {
        return Err(KernelError::CapMode);
    }
    if flags.contains(AtFlags::AT_EMPTY_PATH) && path.as_str().is_empty() {
        // just return a dummy, since it'll operate on dirfd anyways
        return Ok(Arc::new(DummyInode {}));
    }

    let start_node: Arc<dyn Inode> = if cap_mode {
        // Capability mode: only lookups beneath a held directory with
        // `LOOKUP`, and never through `..`.
        check_beneath(path.as_str().as_bytes()).map_err(crate::process::capsicum::errno)?;
        let file = task
            .fd_table
            .lock_save_irq()
            .get_checked(dirfd, Rights::LOOKUP)?;
        let inode = file.inode().ok_or(KernelError::NotSupported)?;
        if inode.getattr().await?.file_type != FileType::Directory {
            return Err(FsError::NotADirectory.into());
        }
        inode
    } else if path.is_absolute() {
        // Absolute path ignores dirfd.
        task.root.lock_save_irq().0.clone()
    } else if dirfd.is_atcwd() {
        // Path is relative to the current working directory.
        task.cwd.lock_save_irq().0.clone()
    } else {
        // Path is relative to the directory specified by dirfd.
        let file = task
            .fd_table
            .lock_save_irq()
            .get(dirfd)
            .ok_or(KernelError::BadFd)?;

        let inode = file.inode().ok_or(KernelError::NotSupported)?;

        if inode.getattr().await?.file_type != FileType::Directory {
            return Err(FsError::NotADirectory.into());
        }

        inode
    };

    Ok(start_node)
}

async fn resolve_path_flags(
    dirfd: Fd,
    path: &Path,
    root: Arc<dyn Inode>,
    task: &Arc<Task>,
    flags: AtFlags,
) -> Result<Arc<dyn Inode>> {
    // simply return the inode that dirfd refers to
    if flags.contains(AtFlags::AT_EMPTY_PATH) && path.as_str().is_empty() {
        return Ok(if dirfd.is_atcwd() {
            task.cwd.lock_save_irq().0.clone()
        } else {
            let file = task
                .fd_table
                .lock_save_irq()
                .get(dirfd)
                .ok_or(KernelError::BadFd)?;

            file.inode().ok_or(KernelError::NotSupported)?
        });
    };

    if flags.contains(AtFlags::AT_SYMLINK_NOFOLLOW) {
        return VFS.resolve_path_nofollow(path, root, task).await;
    }

    VFS.resolve_path(path, root, task).await
}
