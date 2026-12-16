use alloc::vec;
use core::{cmp::min, slice};

use super::{
    PageOffsetTranslator,
    uaccess::{copy_from_user_slice, copy_obj_array_from_user, copy_to_user_slice},
};
use crate::process::{Tid, find_task_by_tid, thread_group::pid::PidT};
use crate::sched::current_work;
use crate::{fs::syscalls::iov::IoVec, process::Task};
use libkernel::{
    error::{KernelError, Result},
    memory::{PAGE_SIZE, address::TUA, address_space::AccessKind},
    proc::caps::CapabilitiesFlags,
};

const UIO_MAXIOV: usize = 1024;

fn check_ptrace_access(remote_proc: &Task) -> Result<()> {
    let caller = current_work();
    if caller.process.tgid == remote_proc.process.tgid {
        return Ok(());
    }

    // Clone credentials sequentially so neither process lock is nested under the other.
    let caller_creds = caller.creds.lock_save_irq().clone();
    let target_creds = remote_proc.creds.lock_save_irq().clone();

    if caller_creds
        .caps()
        .is_capable(CapabilitiesFlags::CAP_SYS_PTRACE)
        || caller_creds.euid().is_root()
    {
        return Ok(());
    }

    let uid_match = (caller_creds.uid() == target_creds.uid()
        || caller_creds.euid() == target_creds.uid())
        && caller_creds.uid() == target_creds.euid()
        && caller_creds.uid() == target_creds.suid();
    let gid_match = (caller_creds.gid() == target_creds.gid()
        || caller_creds.egid() == target_creds.gid())
        && caller_creds.gid() == target_creds.egid()
        && caller_creds.gid() == target_creds.sgid();

    if uid_match && gid_match {
        Ok(())
    } else {
        Err(KernelError::NotPermitted)
    }
}

async fn process_vm_rw(
    pid: PidT,
    local_iov: TUA<IoVec>,
    liov_count: usize,
    remote_iov: TUA<IoVec>,
    riov_count: usize,
    flags: usize,
    write: bool,
) -> Result<usize> {
    if flags != 0 || liov_count > UIO_MAXIOV || riov_count > UIO_MAXIOV {
        return Err(KernelError::InvalidValue);
    }

    let tgid = Tid::from_pid_t(pid);
    let remote_proc = find_task_by_tid(tgid).ok_or(KernelError::NoProcess)?;
    check_ptrace_access(&remote_proc)?;

    let local_iovs = copy_obj_array_from_user(local_iov, liov_count).await?;
    let remote_iovs = copy_obj_array_from_user(remote_iov, riov_count).await?;

    let mut total_bytes_copied = 0usize;

    let mut local_iov_idx = 0usize;
    let mut local_iov_curr_offset = 0usize;

    let mut remote_iov_idx = 0usize;
    let mut remote_iov_curr_offset = 0usize;

    // Heap-allocate the bounce page only for writes so it doesn't bloat the async state machine.
    let mut kbuf = if write {
        Some(vec![0u8; PAGE_SIZE])
    } else {
        None
    };

    while let Some(remote_iov) = remote_iovs.get(remote_iov_idx)
        && let Some(local_iov) = local_iovs.get(local_iov_idx)
    {
        let remote_remaining = remote_iov
            .iov_len
            .checked_sub(remote_iov_curr_offset)
            .ok_or(KernelError::InvalidValue)?;
        let local_remaining = local_iov
            .iov_len
            .checked_sub(local_iov_curr_offset)
            .ok_or(KernelError::InvalidValue)?;

        let remote_va = remote_iov
            .iov_base
            .value()
            .checked_add(remote_iov_curr_offset)
            .map(libkernel::memory::address::UA::from_value)
            .ok_or(KernelError::Fault)?;

        let chunk_sz = min(
            PAGE_SIZE - remote_va.page_offset(),
            min(remote_remaining, local_remaining),
        );

        // If we have nothing left to copy in current vectors, advance them.
        if chunk_sz == 0 {
            if remote_remaining == 0 {
                remote_iov_idx += 1;
                remote_iov_curr_offset = 0;
            }

            if local_remaining == 0 {
                local_iov_idx += 1;
                local_iov_curr_offset = 0;
            }

            continue;
        }

        let local_va = local_iov
            .iov_base
            .value()
            .checked_add(local_iov_curr_offset)
            .map(libkernel::memory::address::UA::from_value)
            .ok_or(KernelError::Fault)?;

        let copy_result = if let Some(buf) = kbuf.as_mut() {
            async {
                copy_from_user_slice(local_va, &mut buf[..chunk_sz]).await?;

                // Pin the remote page for write (resolving CoW if shared).
                // SAFETY: We exclusively copy `chunk_sz` bytes within one page frame.
                let remote_page =
                    unsafe { remote_proc.get_page(remote_va, AccessKind::Write).await? };

                let remote_pg_slice = unsafe {
                    slice::from_raw_parts_mut(
                        remote_page
                            .region()
                            .start_address()
                            .to_va::<PageOffsetTranslator>()
                            .cast::<u8>()
                            .add_bytes(remote_va.page_offset())
                            .as_ptr()
                            .cast_mut(),
                        chunk_sz,
                    )
                };
                remote_pg_slice.copy_from_slice(&buf[..chunk_sz]);
                Ok(())
            }
            .await
        } else {
            async {
                // SAFETY: We only read within the pinned remote page bounds.
                let remote_page =
                    unsafe { remote_proc.get_page(remote_va, AccessKind::Read).await? };

                let remote_pg_slice = unsafe {
                    slice::from_raw_parts(
                        remote_page
                            .region()
                            .start_address()
                            .to_va::<PageOffsetTranslator>()
                            .cast::<u8>()
                            .add_bytes(remote_va.page_offset())
                            .as_ptr(),
                        chunk_sz,
                    )
                };

                copy_to_user_slice(remote_pg_slice, local_va).await
            }
            .await
        };

        match copy_result {
            Ok(_) => {
                total_bytes_copied = total_bytes_copied
                    .checked_add(chunk_sz)
                    .ok_or(KernelError::InvalidValue)?;
                remote_iov_curr_offset = remote_iov_curr_offset
                    .checked_add(chunk_sz)
                    .ok_or(KernelError::InvalidValue)?;
                local_iov_curr_offset = local_iov_curr_offset
                    .checked_add(chunk_sz)
                    .ok_or(KernelError::InvalidValue)?;
            }
            Err(e) => {
                if total_bytes_copied > 0 {
                    // Partial success: return what we transferred so far.
                    return Ok(total_bytes_copied);
                } else {
                    return Err(e);
                }
            }
        }
    }

    Ok(total_bytes_copied)
}

pub async fn sys_process_vm_readv(
    pid: PidT,
    local_iov: TUA<IoVec>,
    liov_count: usize,
    remote_iov: TUA<IoVec>,
    riov_count: usize,
    flags: usize,
) -> Result<usize> {
    process_vm_rw(
        pid, local_iov, liov_count, remote_iov, riov_count, flags, false,
    )
    .await
}

pub async fn sys_process_vm_writev(
    pid: PidT,
    local_iov: TUA<IoVec>,
    liov_count: usize,
    remote_iov: TUA<IoVec>,
    riov_count: usize,
    flags: usize,
) -> Result<usize> {
    process_vm_rw(
        pid, local_iov, liov_count, remote_iov, riov_count, flags, true,
    )
    .await
}
