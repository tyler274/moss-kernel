use super::Fd;
use crate::process::fd_table::dup::dup_fd;
use crate::{process::fd_table::FdFlags, sched::syscall_ctx::ProcessCtx};
use bitflags::Flags;
use libkernel::error::{KernelError, Result};
use libkernel::fs::OpenFlags;

const F_DUPFD: u32 = 0; // Duplicate file descriptor.
const F_GETFD: u32 = 1; // Get file descriptor flags.
const F_SETFD: u32 = 2; // Set file descriptor flags.
const F_GETFL: u32 = 3; // Get file status flags.
const F_SETFL: u32 = 4; // Set file status flags.
const F_LINUX_SPECIFIC_BASE: u32 = 1024;
const F_DUPFD_CLOEXEC: u32 = F_LINUX_SPECIFIC_BASE + 6; // Duplicate file descriptor with FD_CLOEXEC.
const F_ADD_SEALS: u32 = F_LINUX_SPECIFIC_BASE + 9; // Add seals to memfd inode.
const F_GET_SEALS: u32 = F_LINUX_SPECIFIC_BASE + 10; // Get seals of memfd inode.

pub async fn sys_fcntl(ctx: &ProcessCtx, fd: Fd, op: u32, arg: usize) -> Result<usize> {
    let task = ctx.shared();

    match op {
        F_DUPFD => {
            let min_fd = i32::try_from(arg)
                .map(Fd)
                .map_err(|_| KernelError::InvalidValue)?;
            dup_fd(ctx, fd, Some(min_fd)).map(|new_fd| new_fd.as_raw() as _)
        }
        F_DUPFD_CLOEXEC => {
            let min_fd = i32::try_from(arg)
                .map(Fd)
                .map_err(|_| KernelError::InvalidValue)?;
            let new_fd = dup_fd(ctx, fd, Some(min_fd))?;
            task.fd_table
                .lock_save_irq()
                .add_flags(new_fd, FdFlags::CLOEXEC)?;
            Ok(new_fd.as_raw() as _)
        }
        F_GETFD => {
            let fds = task.fd_table.lock_save_irq();
            let fd = fds
                .entries
                .get(fd.as_raw() as usize)
                .and_then(|entry| entry.as_ref())
                .ok_or(KernelError::BadFd)?;
            Ok(fd.flags.bits() as _)
        }
        F_SETFD => {
            let mut fds = task.fd_table.lock_save_irq();
            let fd = fds
                .entries
                .get_mut(fd.as_raw() as usize)
                .and_then(|entry| entry.as_mut())
                .ok_or(KernelError::BadFd)?;

            let new_flags = FdFlags::from_bits_retain(arg as _);
            if new_flags.contains_unknown_bits() {
                return Err(KernelError::InvalidValue);
            }
            fd.flags = new_flags;
            Ok(0)
        }
        F_GETFL => {
            let open_fd = {
                let mut fds = task.fd_table.lock_save_irq();
                let fd = fds
                    .entries
                    .get_mut(fd.as_raw() as usize)
                    .and_then(|entry| entry.as_mut())
                    .ok_or(KernelError::BadFd)?;

                fd.file.clone()
            };

            Ok(open_fd.flags().await.bits() as _)
        }
        F_SETFL => {
            let fl = OpenFlags::from_bits_retain(arg as _);
            if fl.contains_unknown_bits() {
                return Err(KernelError::InvalidValue);
            }
            let open_fd = {
                let mut fds = task.fd_table.lock_save_irq();
                let fd = fds
                    .entries
                    .get_mut(fd.as_raw() as usize)
                    .and_then(|entry| entry.as_mut())
                    .ok_or(KernelError::BadFd)?;

                fd.file.clone()
            };
            // TODO: Ignore sync/dsync when implemented
            open_fd.set_status_flags(fl).await;
            Ok(0)
        }
        F_ADD_SEALS => {
            let open_fd = task
                .fd_table
                .lock_save_irq()
                .get(fd)
                .ok_or(KernelError::BadFd)?;
            let mut guard = open_fd.lock().await;
            let memfd = guard.0.as_memfd().ok_or(KernelError::InvalidValue)?;
            memfd.add_seals(arg as u32)?;
            Ok(0)
        }
        F_GET_SEALS => {
            let open_fd = task
                .fd_table
                .lock_save_irq()
                .get(fd)
                .ok_or(KernelError::BadFd)?;
            let mut guard = open_fd.lock().await;
            let memfd = guard.0.as_memfd().ok_or(KernelError::InvalidValue)?;
            Ok(memfd.get_seals() as usize)
        }
        _ => Err(KernelError::InvalidValue),
    }
}
