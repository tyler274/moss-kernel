use core::ffi::c_char;

use crate::{
    fs::{VFS, syscalls::chmod::clear_suid_sgid_if_needed},
    memory::uaccess::cstr::UserCStr,
    process::fd_table::Fd,
    sched::syscall_ctx::ProcessCtx,
};
use libkernel::{
    error::{KernelError, Result},
    fs::{OpenFlags, attr::FilePermissions, path::Path},
    memory::address::TUA,
};

pub async fn sys_truncate(ctx: &ProcessCtx, path: TUA<c_char>, new_size: usize) -> Result<usize> {
    let mut buf = [0; 1024];

    let task = ctx.shared().clone();
    let path = Path::new(UserCStr::from_ptr(path).copy_from_user(&mut buf).await?);

    let root = task.root.lock_save_irq().0.clone();
    let file = VFS
        .open(
            path,
            OpenFlags::O_WRONLY,
            root,
            FilePermissions::empty(),
            &task,
        )
        .await?;

    {
        let (ops, fctx) = &mut *file.lock().await;
        ops.truncate(fctx, new_size).await?;
    }
    if let Some(inode) = file.inode() {
        clear_suid_sgid_if_needed(&task, &inode).await;
    }
    Ok(0)
}

pub async fn sys_ftruncate(ctx: &ProcessCtx, fd: Fd, new_size: usize) -> Result<usize> {
    let task = ctx.shared().clone();
    let fd = task
        .fd_table
        .lock_save_irq()
        .get(fd)
        .ok_or(KernelError::BadFd)?;

    {
        let (ops, fctx) = &mut *fd.lock().await;
        ops.truncate(fctx, new_size).await?;
    }
    if let Some(inode) = fd.inode() {
        clear_suid_sgid_if_needed(&task, &inode).await;
    }
    Ok(0)
}
