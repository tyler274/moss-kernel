use super::at::chmod::can_chmod;
use alloc::sync::Arc;
use libkernel::{
    error::{KernelError, Result},
    fs::{
        FileType, Inode,
        attr::{FileAttr, FilePermissions},
    },
    proc::caps::CapabilitiesFlags,
};

use crate::{
    process::{Task, fd_table::Fd, inotify::notify_attrib},
    sched::syscall_ctx::ProcessCtx,
};

/// Clears `S_ISUID` and (when `S_IXGRP` is set) `S_ISGID` on a regular file's
/// attributes, returning `true` if `attr.permissions` changed.
pub fn strip_suid_sgid_bits(attr: &mut FileAttr) -> bool {
    if attr.file_type != FileType::File {
        return false;
    }
    let mut changed = false;
    if attr.permissions.contains(FilePermissions::S_ISUID) {
        attr.permissions.remove(FilePermissions::S_ISUID);
        changed = true;
    }
    if attr
        .permissions
        .contains(FilePermissions::S_ISGID | FilePermissions::S_IXGRP)
    {
        attr.permissions.remove(FilePermissions::S_ISGID);
        changed = true;
    }
    changed
}

/// POSIX `should_remove_suid`: removes set-user-ID and set-group-ID bits when a
/// task lacking `CAP_FSETID` modifies a regular file via write or truncate.
pub async fn clear_suid_sgid_if_needed(task: &Arc<Task>, inode: &Arc<dyn Inode>) {
    if task
        .creds
        .lock_save_irq()
        .caps()
        .is_capable(CapabilitiesFlags::CAP_FSETID)
    {
        return;
    }
    let Ok(mut attr) = inode.getattr().await else {
        return;
    };
    if strip_suid_sgid_bits(&mut attr) {
        let _ = inode.setattr(attr).await;
        notify_attrib(inode.id()).await;
    }
}

pub async fn sys_fchmod(ctx: &ProcessCtx, fd: Fd, mode: u16) -> Result<usize> {
    let task = ctx.shared().clone();
    let file = task
        .fd_table
        .lock_save_irq()
        .get(fd)
        .ok_or(KernelError::BadFd)?;
    let mut permissions = FilePermissions::from_bits_truncate(mode);

    let inode = file.inode().ok_or(KernelError::BadFd)?;
    let mut attr = inode.getattr().await?;

    if !can_chmod(task.clone(), attr.uid) {
        return Err(KernelError::NotPermitted);
    }
    {
        let creds = task.creds.lock_save_irq();
        if !creds.caps().is_capable(CapabilitiesFlags::CAP_FSETID) && creds.egid() != attr.gid {
            permissions.remove(FilePermissions::S_ISGID);
        }
    }

    attr.permissions = permissions;
    inode.setattr(attr).await?;
    notify_attrib(inode.id()).await;

    Ok(0)
}
