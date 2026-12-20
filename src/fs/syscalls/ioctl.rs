use crate::{
    memory::uaccess::{copy_from_user, copy_to_user},
    process::fd_table::{Fd, FdFlags},
    sched::syscall_ctx::ProcessCtx,
};
use libkernel::{
    error::{KernelError, Result},
    fs::{OpenFlags, casefold::CaseSensitivity},
    memory::address::TUA,
};

const FIONBIO: usize = 0x5421;
const FIONCLEX: usize = 0x5450;
const FIOCLEX: usize = 0x5451;
/// Linux `FS_IOC_GETFLAGS` (`_IOR('f', 1, long)` on 64-bit arches).
const FS_IOC_GETFLAGS: usize = 0x8008_6601;
/// Linux `FS_IOC_SETFLAGS` (`_IOW('f', 2, long)` on 64-bit arches).
const FS_IOC_SETFLAGS: usize = 0x4008_6602;
/// Linux `FS_CASEFOLD_FL` directory inode flag.
const FS_CASEFOLD_FL: u64 = 0x4000_0000;

pub async fn sys_ioctl(ctx: &ProcessCtx, fd: Fd, request: usize, arg: usize) -> Result<usize> {
    // Linux `ioctl(2)` takes `unsigned int cmd` (`u32`), masking any musl/C
    // `int` sign-extension on bit-31 `_IOR`/`_IOWR` commands.
    let request = request as u32 as usize;
    match request {
        FIOCLEX => {
            ctx.shared()
                .fd_table
                .lock_save_irq()
                .add_flags(fd, FdFlags::CLOEXEC)?;
            return Ok(0);
        }
        FIONCLEX => {
            ctx.shared()
                .fd_table
                .lock_save_irq()
                .remove_flags(fd, FdFlags::CLOEXEC)?;
            return Ok(0);
        }
        FIONBIO => {
            let val = copy_from_user(TUA::<i32>::from_value(arg)).await?;
            let file = ctx
                .shared()
                .fd_table
                .lock_save_irq()
                .get(fd)
                .ok_or(KernelError::BadFd)?;
            let mut flags = file.flags().await;
            if val != 0 {
                flags.insert(OpenFlags::O_NONBLOCK);
            } else {
                flags.remove(OpenFlags::O_NONBLOCK);
            }
            file.set_status_flags(flags).await;
            return Ok(0);
        }
        FS_IOC_GETFLAGS => {
            let file = ctx
                .shared()
                .fd_table
                .lock_save_irq()
                .get(fd)
                .ok_or(KernelError::BadFd)?;
            let inode = file.inode().ok_or(KernelError::NotSupported)?;
            let flags = match inode.case_sensitivity() {
                CaseSensitivity::Sensitive => 0u64,
                CaseSensitivity::Insensitive | CaseSensitivity::Mixed => FS_CASEFOLD_FL,
            };
            copy_to_user(TUA::<u64>::from_value(arg), flags).await?;
            return Ok(0);
        }
        FS_IOC_SETFLAGS => {
            let flags = copy_from_user(TUA::<u64>::from_value(arg)).await?;
            if (flags & !FS_CASEFOLD_FL) != 0 {
                return Err(KernelError::NotSupported);
            }
            let file = ctx
                .shared()
                .fd_table
                .lock_save_irq()
                .get(fd)
                .ok_or(KernelError::BadFd)?;
            let inode = file.inode().ok_or(KernelError::NotSupported)?;
            let mode = if (flags & FS_CASEFOLD_FL) != 0 {
                CaseSensitivity::Mixed
            } else {
                CaseSensitivity::Sensitive
            };
            inode.set_case_sensitivity(mode)?;
            return Ok(0);
        }
        _ => {}
    }

    let file = {
        let fds = ctx.shared().fd_table.lock_save_irq();
        fds.rights(fd)?
            .check_ioctl(request)
            .map_err(crate::process::capsicum::errno)?;
        fds.get(fd).ok_or(KernelError::BadFd)?
    };

    let (ops, file_ctx) = &mut *file.lock().await;
    ops.ioctl(file_ctx, request, arg).await
}
