use crate::{
    memory::uaccess::copy_from_user,
    process::fd_table::{Fd, FdFlags},
    sched::syscall_ctx::ProcessCtx,
};
use libkernel::{
    error::{KernelError, Result},
    fs::OpenFlags,
    memory::address::TUA,
};

const FIONBIO: usize = 0x5421;
const FIONCLEX: usize = 0x5450;
const FIOCLEX: usize = 0x5451;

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
