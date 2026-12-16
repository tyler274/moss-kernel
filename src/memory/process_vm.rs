use core::{cmp::min, slice};

use super::{
    PageOffsetTranslator,
    uaccess::{copy_from_user_slice, copy_obj_array_from_user, copy_to_user_slice},
};
use crate::process::{Tid, find_task_by_tid};
use crate::{fs::syscalls::iov::IoVec, process::thread_group::pid::PidT};
use libkernel::{
    error::{KernelError, Result},
    memory::{PAGE_SIZE, address::TUA, address_space::AccessKind},
};

async fn process_vm_rw(
    pid: PidT,
    local_iov: TUA<IoVec>,
    liov_count: usize,
    remote_iov: TUA<IoVec>,
    riov_count: usize,
    write: bool,
) -> Result<usize> {
    let tgid = Tid::from_pid_t(pid);
    let remote_proc = find_task_by_tid(tgid).ok_or(KernelError::NoProcess)?;
    let local_iovs = copy_obj_array_from_user(local_iov, liov_count).await?;
    let remote_iovs = copy_obj_array_from_user(remote_iov, riov_count).await?;

    let mut total_bytes_copied = 0;

    let mut local_iov_idx = 0;
    let mut local_iov_curr_offset = 0;

    let mut remote_iov_idx = 0;
    let mut remote_iov_curr_offset = 0;

    let mut kbuf = [0u8; PAGE_SIZE];

    while let Some(remote_iov) = remote_iovs.get(remote_iov_idx)
        && let Some(local_iov) = local_iovs.get(local_iov_idx)
    {
        let remote_remaining = remote_iov.iov_len - remote_iov_curr_offset;
        let local_remaining = local_iov.iov_len - local_iov_curr_offset;

        let remote_va = remote_iov.iov_base.add_bytes(remote_iov_curr_offset);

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

        let local_va = local_iov.iov_base.add_bytes(local_iov_curr_offset);

        let copy_result = if write {
            async {
                copy_from_user_slice(local_va, &mut kbuf[..chunk_sz]).await?;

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
                remote_pg_slice.copy_from_slice(&kbuf[..chunk_sz]);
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
                total_bytes_copied += chunk_sz;
                remote_iov_curr_offset += chunk_sz;
                local_iov_curr_offset += chunk_sz;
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
    _flags: usize,
) -> Result<usize> {
    process_vm_rw(pid, local_iov, liov_count, remote_iov, riov_count, false).await
}

pub async fn sys_process_vm_writev(
    pid: PidT,
    local_iov: TUA<IoVec>,
    liov_count: usize,
    remote_iov: TUA<IoVec>,
    riov_count: usize,
    _flags: usize,
) -> Result<usize> {
    process_vm_rw(pid, local_iov, liov_count, remote_iov, riov_count, true).await
}
