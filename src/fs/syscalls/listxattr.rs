use crate::fs::{VFS, xattr_fallback};
use crate::memory::uaccess::copy_to_user_slice;
use crate::memory::uaccess::cstr::UserCStr;
use crate::process::fd_table::Fd;
use crate::sched::syscall_ctx::ProcessCtx;
use alloc::{sync::Arc, vec::Vec};
use libkernel::error::{KernelError, Result};
use libkernel::fs::Inode;
use libkernel::fs::path::Path;
use libkernel::memory::address::{TUA, UA};

async fn listxattr(node: Arc<dyn Inode>, ua: UA, size: usize) -> Result<usize> {
    let mut keys = match node.listxattr().await {
        Ok(list) => list,
        Err(KernelError::NotSupported) => Vec::new(),
        Err(e) => return Err(e),
    };
    for extra in xattr_fallback::listxattr(node.id()) {
        if !keys.contains(&extra) {
            keys.push(extra);
        }
    }
    let mut raw = Vec::new();
    for k in keys {
        raw.extend_from_slice(k.as_bytes());
        raw.push(0);
    }
    if size == 0 {
        return Ok(raw.len());
    }
    if size < raw.len() {
        Err(KernelError::RangeError)
    } else {
        if !raw.is_empty() {
            copy_to_user_slice(&raw, ua).await?;
        }
        Ok(raw.len())
    }
}

pub async fn sys_listxattr(
    ctx: &ProcessCtx,
    path: TUA<core::ffi::c_char>,
    list: UA,
    size: usize,
) -> Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    let mut buf = [0; 1024];

    let path = Path::new(UserCStr::from_ptr(path).copy_from_user(&mut buf).await?);
    let task = ctx.shared().clone();

    let node = VFS.resolve_path(path, VFS.root_inode(), &task).await?;
    listxattr(node, list, size).await
}

pub async fn sys_llistxattr(
    ctx: &ProcessCtx,
    path: TUA<core::ffi::c_char>,
    list: UA,
    size: usize,
) -> Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    let mut buf = [0; 1024];

    let path = Path::new(UserCStr::from_ptr(path).copy_from_user(&mut buf).await?);
    let task = ctx.shared().clone();

    let node = VFS
        .resolve_path_nofollow(path, VFS.root_inode(), &task)
        .await?;
    listxattr(node, list, size).await
}

pub async fn sys_flistxattr(ctx: &ProcessCtx, fd: Fd, list: UA, size: usize) -> Result<usize> {
    let node = {
        let task = ctx.shared().clone();
        let file = task
            .fd_table
            .lock_save_irq()
            .get(fd)
            .ok_or(KernelError::BadFd)?;

        file.inode().ok_or(KernelError::BadFd)?
    };
    listxattr(node, list, size).await
}
