use crate::fs::{VFS, xattr_fallback};
use crate::memory::uaccess::copy_from_user_slice;
use crate::memory::uaccess::cstr::UserCStr;
use crate::process::{fd_table::Fd, inotify::notify_attrib};
use crate::sched::syscall_ctx::ProcessCtx;
use alloc::sync::Arc;
use alloc::vec;
use bitflags::bitflags;
use core::ffi::c_char;
use libkernel::error::{FsError, KernelError, Result};
use libkernel::fs::Inode;
use libkernel::fs::path::Path;
use libkernel::memory::address::{TUA, UA};

bitflags! {
    pub struct SetXattrFlags: i32 {
        const CREATE = 0x1;
        const REPLACE = 0x2;
    }
}

async fn setxattr(
    node: Arc<dyn Inode>,
    name: &str,
    value: UA,
    size: usize,
    flags: i32,
) -> Result<usize> {
    let flags = match flags {
        0 => SetXattrFlags::empty(),
        1 => SetXattrFlags::CREATE,
        2 => SetXattrFlags::REPLACE,
        _ => return Err(KernelError::InvalidValue),
    };
    if name.is_empty() || name.len() > 255 {
        return Err(KernelError::RangeError);
    }
    if size > 2 * 1024 * 1024 {
        return Err(KernelError::RangeError);
    }
    let mut value_vec = vec![0u8; size];
    if size > 0 {
        copy_from_user_slice(value, &mut value_vec[..]).await?;
    }
    let create = flags.contains(SetXattrFlags::CREATE);
    let replace = flags.contains(SetXattrFlags::REPLACE);
    match node.setxattr(name, &value_vec, create, replace).await {
        Ok(()) => {}
        Err(KernelError::NotSupported) => {
            match xattr_fallback::setxattr(node.id(), name, &value_vec, create, replace) {
                Ok(()) => {}
                Err(KernelError::Fs(FsError::NotFound)) => return Ok(xattr_fallback::ENODATA_RET),
                Err(e) => return Err(e),
            }
        }
        Err(KernelError::Fs(FsError::NotFound)) => return Ok(xattr_fallback::ENODATA_RET),
        Err(e) => return Err(e),
    }
    notify_attrib(node.id()).await;
    Ok(0)
}

pub async fn sys_setxattr(
    ctx: &ProcessCtx,
    path: TUA<c_char>,
    name: TUA<c_char>,
    value: UA,
    size: usize,
    flags: i32,
) -> Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    let mut buf = [0; 1024];

    let path = Path::new(UserCStr::from_ptr(path).copy_from_user(&mut buf).await?);
    let task = ctx.shared().clone();

    let node = VFS.resolve_path(path, VFS.root_inode(), &task).await?;
    let mut buf = [0; 1024];
    setxattr(
        node,
        UserCStr::from_ptr(name).copy_from_user(&mut buf).await?,
        value,
        size,
        flags,
    )
    .await
}

pub async fn sys_lsetxattr(
    ctx: &ProcessCtx,
    path: TUA<c_char>,
    name: TUA<c_char>,
    value: UA,
    size: usize,
    flags: i32,
) -> Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    let mut buf = [0; 1024];

    let path = Path::new(UserCStr::from_ptr(path).copy_from_user(&mut buf).await?);
    let task = ctx.shared().clone();

    let node = VFS
        .resolve_path_nofollow(path, VFS.root_inode(), &task)
        .await?;
    let mut buf = [0; 1024];
    setxattr(
        node,
        UserCStr::from_ptr(name).copy_from_user(&mut buf).await?,
        value,
        size,
        flags,
    )
    .await
}

pub async fn sys_fsetxattr(
    ctx: &ProcessCtx,
    fd: Fd,
    name: TUA<c_char>,
    value: UA,
    size: usize,
    flags: i32,
) -> Result<usize> {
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
    setxattr(
        node,
        UserCStr::from_ptr(name).copy_from_user(&mut buf).await?,
        value,
        size,
        flags,
    )
    .await
}
