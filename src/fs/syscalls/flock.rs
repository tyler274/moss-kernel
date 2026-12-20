//! Advisory BSD-style file locking (`flock(2)`).

use libkernel::{
    error::{KernelError, Result},
    fs::InodeId,
    sync::condvar::{CondVar, WakeupType},
    sync::once_lock::OnceLock,
};
use libkernel_flock::{FlockAction, FlockTable, decode_flock_op};

use crate::{arch::ArchImpl, process::fd_table::Fd, sched::syscall_ctx::ProcessCtx};

static FLOCK_CV: OnceLock<CondVar<FlockTable<InodeId>, ArchImpl>, ArchImpl> = OnceLock::new();

fn flock_cv() -> &'static CondVar<FlockTable<InodeId>, ArchImpl> {
    FLOCK_CV.get_or_init(|| CondVar::new(FlockTable::new()))
}

/// Releases any `flock` lock held by `open_file_id` when the last reference to
/// that open file description is dropped.
pub fn release_open_file(open_file_id: u64) {
    let Some(cv) = FLOCK_CV.get() else {
        return;
    };
    cv.update(|tbl| {
        if tbl.release_open_file(open_file_id) {
            WakeupType::All
        } else {
            WakeupType::None
        }
    });
}

pub async fn sys_flock(ctx: &ProcessCtx, fd: Fd, operation: i32) -> Result<usize> {
    let decoded = decode_flock_op(operation).map_err(|_| KernelError::InvalidValue)?;

    let file = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .get(fd)
        .ok_or(KernelError::BadFd)?;

    let file_id = file.id();
    let inode_id = file
        .inode()
        .map(|inode| inode.id())
        .unwrap_or_else(|| InodeId::from_fsid_and_inodeid(u64::MAX - 1, file_id));

    let cv = flock_cv();

    if decoded.action == FlockAction::Unlock {
        file.clear_flock_held();
        cv.update(|tbl| {
            if tbl.unlock(inode_id, file_id) {
                WakeupType::All
            } else {
                WakeupType::None
            }
        });
        return Ok(0);
    }

    let want_exclusive = decoded.action == FlockAction::Exclusive;
    let mut acquired_sync = false;

    cv.update(|tbl| {
        let outcome = tbl.try_acquire(inode_id, file_id, want_exclusive);
        acquired_sync = outcome.acquired;
        if outcome.wake_waiters {
            WakeupType::All
        } else {
            WakeupType::None
        }
    });

    if acquired_sync {
        file.mark_flock_held();
        return Ok(0);
    }

    if decoded.nonblock {
        return Err(KernelError::TryAgain);
    }

    cv.wait_until(|tbl| {
        tbl.try_acquire(inode_id, file_id, want_exclusive)
            .acquired
            .then_some(())
    })
    .await;

    file.mark_flock_held();
    Ok(0)
}
