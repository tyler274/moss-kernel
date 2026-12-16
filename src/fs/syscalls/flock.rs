//! Advisory BSD-style file locking (`flock(2)`).

use alloc::collections::{BTreeMap, BTreeSet};
use libkernel::{
    error::{KernelError, Result},
    fs::InodeId,
    sync::condvar::{CondVar, WakeupType},
    sync::once_lock::OnceLock,
};

use crate::{arch::ArchImpl, process::fd_table::Fd, sched::syscall_ctx::ProcessCtx};

const LOCK_SH: i32 = 1;
const LOCK_EX: i32 = 2;
const LOCK_NB: i32 = 4;
const LOCK_UN: i32 = 8;

#[derive(Default)]
struct InodeFlock {
    shared: BTreeSet<u64>,
    exclusive: Option<u64>,
}

impl InodeFlock {
    fn is_empty(&self) -> bool {
        self.shared.is_empty() && self.exclusive.is_none()
    }

    fn try_acquire(&mut self, open_file_id: u64, exclusive: bool) -> bool {
        if exclusive {
            let blocked = self.exclusive.is_some_and(|owner| owner != open_file_id)
                || self.shared.iter().any(|&owner| owner != open_file_id);
            if blocked {
                return false;
            }
            self.shared.remove(&open_file_id);
            self.exclusive = Some(open_file_id);
            true
        } else {
            let blocked = self.exclusive.is_some_and(|owner| owner != open_file_id);
            if blocked {
                return false;
            }
            if self.exclusive == Some(open_file_id) {
                self.exclusive = None;
            }
            self.shared.insert(open_file_id);
            true
        }
    }

    fn release(&mut self, open_file_id: u64) -> bool {
        let mut changed = self.shared.remove(&open_file_id);
        if self.exclusive == Some(open_file_id) {
            self.exclusive = None;
            changed = true;
        }
        changed
    }
}

#[derive(Default)]
struct FlockTable {
    by_inode: BTreeMap<InodeId, InodeFlock>,
    by_file: BTreeMap<u64, InodeId>,
}

static FLOCK_CV: OnceLock<CondVar<FlockTable, ArchImpl>, ArchImpl> = OnceLock::new();

fn flock_cv() -> &'static CondVar<FlockTable, ArchImpl> {
    FLOCK_CV.get_or_init(|| CondVar::new(FlockTable::default()))
}

/// Releases any `flock` lock held by `open_file_id` when the last reference to
/// that open file description is dropped.
pub fn release_open_file(open_file_id: u64) {
    let Some(cv) = FLOCK_CV.get() else {
        return;
    };
    cv.update(|tbl| {
        let Some(inode_id) = tbl.by_file.remove(&open_file_id) else {
            return WakeupType::None;
        };
        let mut woke = false;
        if let Some(entry) = tbl.by_inode.get_mut(&inode_id) {
            woke = entry.release(open_file_id);
            if entry.is_empty() {
                tbl.by_inode.remove(&inode_id);
            }
        }
        if woke {
            WakeupType::All
        } else {
            WakeupType::None
        }
    });
}

pub async fn sys_flock(ctx: &ProcessCtx, fd: Fd, operation: i32) -> Result<usize> {
    let nonblock = (operation & LOCK_NB) != 0;
    let op = operation & !LOCK_NB;
    if !matches!(op, LOCK_SH | LOCK_EX | LOCK_UN) {
        return Err(KernelError::InvalidValue);
    }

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

    if op == LOCK_UN {
        file.clear_flock_held();
        cv.update(|tbl| {
            tbl.by_file.remove(&file_id);
            let mut woke = false;
            if let Some(entry) = tbl.by_inode.get_mut(&inode_id) {
                woke = entry.release(file_id);
                if entry.is_empty() {
                    tbl.by_inode.remove(&inode_id);
                }
            }
            if woke {
                WakeupType::All
            } else {
                WakeupType::None
            }
        });
        return Ok(0);
    }

    let want_exclusive = op == LOCK_EX;
    let mut acquired_sync = false;

    cv.update(|tbl| {
        let prev_exclusive = tbl
            .by_inode
            .get(&inode_id)
            .and_then(|e| e.exclusive)
            .is_some();
        let entry = tbl.by_inode.entry(inode_id).or_default();
        if entry.try_acquire(file_id, want_exclusive) {
            tbl.by_file.insert(file_id, inode_id);
            acquired_sync = true;
            // Downgrading EX -> SH can unblock waiting LOCK_SH callers.
            if prev_exclusive && !want_exclusive {
                return WakeupType::All;
            }
        } else if entry.is_empty() {
            tbl.by_inode.remove(&inode_id);
        }
        WakeupType::None
    });

    if acquired_sync {
        file.mark_flock_held();
        return Ok(0);
    }

    if nonblock {
        return Err(KernelError::TryAgain);
    }

    cv.wait_until(|tbl| {
        let entry = tbl.by_inode.entry(inode_id).or_default();
        if entry.try_acquire(file_id, want_exclusive) {
            tbl.by_file.insert(file_id, inode_id);
            Some(())
        } else {
            None
        }
    })
    .await;

    file.mark_flock_held();
    Ok(0)
}
