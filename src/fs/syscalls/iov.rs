use crate::{
    fs::syscalls::chmod::clear_suid_sgid_if_needed,
    memory::uaccess::{
        UserCopyable, copy_obj_array_from_user, validate_user_buf, validate_user_iovs,
    },
    process::fd_table::Fd,
    sched::syscall_ctx::ProcessCtx,
};
use libkernel::{
    error::{KernelError, Result},
    memory::address::{TUA, UA},
};

#[derive(Clone, Copy)]
#[repr(C)]
pub struct IoVec {
    pub iov_base: UA,
    pub iov_len: usize,
}

// SAFETY: An IoVec is safe to copy to-and-from userspace.
unsafe impl UserCopyable for IoVec {}

pub async fn sys_writev(
    ctx: &ProcessCtx,
    fd: Fd,
    iov_ptr: TUA<IoVec>,
    no_iov: usize,
) -> Result<usize> {
    let task = ctx.shared().clone();
    let file = task
        .fd_table
        .lock_save_irq()
        .get_checked(fd, libkernel_security::capsicum::Rights::WRITE)?;

    if no_iov > libkernel_security::uaccess::MAX_IOV_COUNT {
        return Err(KernelError::InvalidValue);
    }
    validate_user_buf(
        iov_ptr.to_untyped(),
        no_iov.saturating_mul(core::mem::size_of::<IoVec>()),
    )?;
    let iovs = copy_obj_array_from_user(iov_ptr, no_iov).await?;
    validate_user_iovs(&iovs)?;

    let written = {
        let (ops, state) = &mut *file.lock().await;
        ops.writev(state, &iovs).await?
    };
    if written > 0
        && let Some(inode) = file.inode()
    {
        clear_suid_sgid_if_needed(&task, &inode).await;
    }
    Ok(written)
}

pub async fn sys_readv(
    ctx: &ProcessCtx,
    fd: Fd,
    iov_ptr: TUA<IoVec>,
    no_iov: usize,
) -> Result<usize> {
    let file = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .get_checked(fd, libkernel_security::capsicum::Rights::READ)?;

    if no_iov > libkernel_security::uaccess::MAX_IOV_COUNT {
        return Err(KernelError::InvalidValue);
    }
    validate_user_buf(
        iov_ptr.to_untyped(),
        no_iov.saturating_mul(core::mem::size_of::<IoVec>()),
    )?;
    let iovs = copy_obj_array_from_user(iov_ptr, no_iov).await?;
    validate_user_iovs(&iovs)?;

    let (ops, state) = &mut *file.lock().await;

    ops.readv(state, &iovs).await
}

pub async fn sys_pwritev(
    ctx: &ProcessCtx,
    fd: Fd,
    iov_ptr: TUA<IoVec>,
    no_iov: usize,
    offset: u64,
) -> Result<usize> {
    sys_pwritev2(ctx, fd, iov_ptr, no_iov, offset, 0).await
}

pub async fn sys_preadv(
    ctx: &ProcessCtx,
    fd: Fd,
    iov_ptr: TUA<IoVec>,
    no_iov: usize,
    offset: u64,
) -> Result<usize> {
    sys_preadv2(ctx, fd, iov_ptr, no_iov, offset, 0).await
}

pub async fn sys_pwritev2(
    ctx: &ProcessCtx,
    fd: Fd,
    iov_ptr: TUA<IoVec>,
    no_iov: usize,
    offset: u64,
    _flags: u32, // TODO: implement these flags
) -> Result<usize> {
    let task = ctx.shared().clone();
    let file = task.fd_table.lock_save_irq().get_checked(
        fd,
        libkernel_security::capsicum::Rights::WRITE
            .union(libkernel_security::capsicum::Rights::SEEK),
    )?;

    if no_iov > libkernel_security::uaccess::MAX_IOV_COUNT {
        return Err(KernelError::InvalidValue);
    }
    validate_user_buf(
        iov_ptr.to_untyped(),
        no_iov.saturating_mul(core::mem::size_of::<IoVec>()),
    )?;
    let iovs = copy_obj_array_from_user(iov_ptr, no_iov).await?;
    validate_user_iovs(&iovs)?;

    let written = {
        let (ops, _state) = &mut *file.lock().await;
        ops.writevat(&iovs, offset).await?
    };
    if written > 0
        && let Some(inode) = file.inode()
    {
        clear_suid_sgid_if_needed(&task, &inode).await;
    }
    Ok(written)
}

pub async fn sys_preadv2(
    ctx: &ProcessCtx,
    fd: Fd,
    iov_ptr: TUA<IoVec>,
    no_iov: usize,
    offset: u64,
    _flags: u32,
) -> Result<usize> {
    let file = ctx.shared().fd_table.lock_save_irq().get_checked(
        fd,
        libkernel_security::capsicum::Rights::READ
            .union(libkernel_security::capsicum::Rights::SEEK),
    )?;

    if no_iov > libkernel_security::uaccess::MAX_IOV_COUNT {
        return Err(KernelError::InvalidValue);
    }
    validate_user_buf(
        iov_ptr.to_untyped(),
        no_iov.saturating_mul(core::mem::size_of::<IoVec>()),
    )?;
    let iovs = copy_obj_array_from_user(iov_ptr, no_iov).await?;
    validate_user_iovs(&iovs)?;

    let (ops, _state) = &mut *file.lock().await;

    ops.readvat(&iovs, offset).await
}
