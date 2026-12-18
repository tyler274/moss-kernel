use crate::fs::{VFS, xattr_fallback};
use crate::memory::uaccess::cstr::UserCStr;
use crate::process::{fd_table::Fd, inotify::notify_attrib};
use crate::sched::syscall_ctx::ProcessCtx;
use alloc::sync::Arc;
use core::ffi::c_char;
use libkernel::error::{FsError, KernelError, Result};
use libkernel::fs::Inode;
use libkernel::fs::path::Path;
use libkernel::memory::address::TUA;

async fn removexattr(node: Arc<dyn Inode>, name: &str) -> Result<usize> {
    match node.removexattr(name).await {
        Ok(()) => {}
        Err(KernelError::NotSupported) => match xattr_fallback::removexattr(node.id(), name) {
            Ok(()) => {}
            Err(KernelError::Fs(FsError::NotFound)) => return Ok(xattr_fallback::ENODATA_RET),
            Err(e) => return Err(e),
        },
        Err(KernelError::Fs(FsError::NotFound)) => return Ok(xattr_fallback::ENODATA_RET),
        Err(e) => return Err(e),
    }
    notify_attrib(node.id()).await;
    Ok(0)
}

pub async fn sys_removexattr(
    ctx: &ProcessCtx,
    path: TUA<c_char>,
    name: TUA<c_char>,
) -> Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    let mut buf = [0; 1024];

    let path = Path::new(UserCStr::from_ptr(path).copy_from_user(&mut buf).await?);
    let task = ctx.shared().clone();

    let node = VFS.resolve_path(path, VFS.root_inode(), &task).await?;
    let mut buf = [0; 1024];
    removexattr(
        node,
        UserCStr::from_ptr(name).copy_from_user(&mut buf).await?,
    )
    .await
}

pub async fn sys_lremovexattr(
    ctx: &ProcessCtx,
    path: TUA<c_char>,
    name: TUA<c_char>,
) -> Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    let mut buf = [0; 1024];

    let path = Path::new(UserCStr::from_ptr(path).copy_from_user(&mut buf).await?);
    let task = ctx.shared().clone();

    let node = VFS
        .resolve_path_nofollow(path, VFS.root_inode(), &task)
        .await?;
    let mut buf = [0; 1024];
    removexattr(
        node,
        UserCStr::from_ptr(name).copy_from_user(&mut buf).await?,
    )
    .await
}

pub async fn sys_fremovexattr(ctx: &ProcessCtx, fd: Fd, name: TUA<c_char>) -> Result<usize> {
    let node = {
        let task = ctx.shared().clone();
        let file = task
            .fd_table
            .lock_save_irq()
            .get(fd)
            .ok_or(KernelError::BadFd)?;

        file.inode().ok_or(KernelError::BadFd)?
    };
    let mut buf = [0; 1024];
    removexattr(
        node,
        UserCStr::from_ptr(name).copy_from_user(&mut buf).await?,
    )
    .await
}
