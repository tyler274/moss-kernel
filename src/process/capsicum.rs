//! Capsicum capability mode and per-descriptor rights.
//!
//! The policy lives in [`libkernel_security::capsicum`]; this module maps it
//! onto processes and descriptors and exposes it through `prctl`:
//!
//! - `PR_MOSS_CAP_ENTER`: enter capability mode. One-way, inherited by
//!   children.
//! - `PR_MOSS_CAP_GETMODE`: 1 if the caller is in capability mode, else 0.
//! - `PR_MOSS_CAP_RIGHTS_LIMIT(fd, rights)`: narrow the rights of `fd`.
//! - `PR_MOSS_CAP_IOCTLS_LIMIT(fd, cmds, ncmds)`: narrow the `ioctl`
//!   allow-list of `fd`.
//! - `PR_MOSS_CAP_RIGHTS_GET(fd)`: the rights of `fd` as a bitmask.

use core::sync::atomic::Ordering;

use crate::{
    memory::uaccess::copy_from_user_slice, process::fd_table::Fd,
    process::thread_group::ThreadGroup, sched::syscall_ctx::ProcessCtx,
};
use libkernel::{
    error::{KernelError, Result},
    memory::address::UA,
};
use libkernel_security::capsicum::{CapError, CapMode, IoctlList, MAX_IOCTLS, Rights};

/// Maps a model error to the kernel error the syscall returns.
pub fn errno(err: CapError) -> KernelError {
    match err {
        CapError::NotCapable => KernelError::NotCapable,
        CapError::CapMode => KernelError::CapMode,
        CapError::TooMany => KernelError::InvalidValue,
    }
}

/// The capability mode of `process`.
pub fn mode(process: &ThreadGroup) -> CapMode {
    if process.cap_mode.load(Ordering::Acquire) {
        CapMode::On
    } else {
        CapMode::Off
    }
}

/// Fails with `ECAPMODE` if `process` is in capability mode. Used by
/// operations that name objects globally.
pub fn check_global(process: &ThreadGroup) -> Result<()> {
    mode(process).check_global().map_err(errno)
}

pub fn cap_enter(ctx: &ProcessCtx) -> Result<usize> {
    ctx.shared().process.cap_mode.store(true, Ordering::Release);
    Ok(0)
}

pub fn cap_getmode(ctx: &ProcessCtx) -> Result<usize> {
    Ok(mode(&ctx.shared().process).is_on() as usize)
}

pub fn cap_rights_limit(ctx: &ProcessCtx, fd: u64, rights: u64) -> Result<usize> {
    let fd = Fd(i32::try_from(fd).map_err(|_| KernelError::BadFd)?);
    let rights = Rights::from_bits(rights).ok_or(KernelError::InvalidValue)?;
    ctx.shared()
        .fd_table
        .lock_save_irq()
        .rights_mut(fd)?
        .limit(rights)
        .map_err(errno)?;
    Ok(0)
}

pub async fn cap_ioctls_limit(ctx: &ProcessCtx, fd: u64, cmds: u64, ncmds: u64) -> Result<usize> {
    let fd = Fd(i32::try_from(fd).map_err(|_| KernelError::BadFd)?);
    let n = usize::try_from(ncmds).map_err(|_| KernelError::InvalidValue)?;
    if n > MAX_IOCTLS {
        return Err(KernelError::InvalidValue);
    }
    let mut bytes = [0u8; MAX_IOCTLS * 4];
    if n > 0 {
        copy_from_user_slice(UA::from_value(cmds as usize), &mut bytes[..n * 4]).await?;
    }
    let mut buf = [0u32; MAX_IOCTLS];
    for (cmd, chunk) in buf.iter_mut().zip(bytes[..n * 4].as_chunks::<4>().0) {
        *cmd = u32::from_ne_bytes(*chunk);
    }
    let list = IoctlList::new(&buf[..n]).map_err(errno)?;
    ctx.shared()
        .fd_table
        .lock_save_irq()
        .rights_mut(fd)?
        .limit_ioctls(list)
        .map_err(errno)?;
    Ok(0)
}

pub fn cap_rights_get(ctx: &ProcessCtx, fd: u64) -> Result<usize> {
    let fd = Fd(i32::try_from(fd).map_err(|_| KernelError::BadFd)?);
    let rights = ctx.shared().fd_table.lock_save_irq().rights(fd)?;
    Ok(rights.rights().bits() as usize)
}
