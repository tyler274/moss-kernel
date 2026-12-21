use crate::{process::fd_table::Fd, sched::syscall_ctx::ProcessCtx};
use alloc::sync::Arc;
use bitflags::bitflags;
use libkernel::error::{KernelError, Result};

async fn close(ctx: &ProcessCtx, fd: Fd) -> Result<()> {
    let file = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .remove(fd)
        .ok_or(KernelError::BadFd)?;

    if let Some(file) = Arc::into_inner(file) {
        let (ops, ctx) = &mut *file.lock().await;
        ops.release(ctx).await?;
    }
    Ok(())
}

pub async fn sys_close(ctx: &ProcessCtx, fd: Fd) -> Result<usize> {
    close(ctx, fd).await?;
    Ok(0)
}

bitflags! {
    pub struct CloseRangeFlags: u32 {
        const CLOSE_RANGE_UNSHARE = 1 << 1;
        const CLOSE_RANGE_CLOEXEC = 1 << 2;
        /// Linux v7.4: invert `[first, last]` so descriptors outside the range are targeted.
        const CLOSE_RANGE_EXCEPT = 1 << 3;
        /// Linux v7.4: close only descriptors carrying `FD_CLOEXEC`.
        const CLOSE_RANGE_CLOEXEC_ONLY = 1 << 4;
    }
}

pub async fn sys_close_range(ctx: &ProcessCtx, first: Fd, last: Fd, flags: i32) -> Result<usize> {
    let flags = CloseRangeFlags::from_bits(flags as u32).ok_or(KernelError::InvalidValue)?;
    // Linux v7.4 `fs/file.c`: `CLOSE_RANGE_CLOEXEC` and `CLOSE_RANGE_CLOEXEC_ONLY`
    // are mutually exclusive.
    if flags
        .contains(CloseRangeFlags::CLOSE_RANGE_CLOEXEC | CloseRangeFlags::CLOSE_RANGE_CLOEXEC_ONLY)
    {
        return Err(KernelError::InvalidValue);
    }

    let first = first.as_raw() as u32;
    let last = last.as_raw() as u32;
    if first > last {
        return Err(KernelError::InvalidValue);
    }

    let except = flags.contains(CloseRangeFlags::CLOSE_RANGE_EXCEPT);
    let cloexec_only = flags.contains(CloseRangeFlags::CLOSE_RANGE_CLOEXEC_ONLY);

    if flags.contains(CloseRangeFlags::CLOSE_RANGE_CLOEXEC) {
        ctx.shared()
            .fd_table
            .lock_save_irq()
            .set_cloexec_range_filtered(first, last, except);
        return Ok(0);
    }

    // Synchronous close fast path when targeting a single descriptor without `EXCEPT`.
    if !except && first == last {
        let fd = Fd::from(first as u64);
        let maybe_file = {
            let mut tbl = ctx.shared().fd_table.lock_save_irq();
            if cloexec_only && !tbl.is_cloexec(fd) {
                return Ok(0);
            }
            tbl.remove(fd)
        };
        if let Some(file) = maybe_file
            && let Some(file) = Arc::into_inner(file)
        {
            let (ops, file_ctx) = &mut *file.lock().await;
            let _ = ops.release(file_ctx).await;
        }
        return Ok(0);
    }

    let removed = ctx.shared().fd_table.lock_save_irq().remove_range_filtered(
        first,
        last,
        except,
        cloexec_only,
    );

    if removed.is_empty() {
        return Ok(0);
    }

    for file in removed {
        if let Some(file) = Arc::into_inner(file) {
            let (ops, file_ctx) = &mut *file.lock().await;
            let _ = ops.release(file_ctx).await;
        }
    }

    Ok(0)
}
