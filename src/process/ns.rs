//! Linux `unshare(2)` namespace isolation (`CLONE_NEWUSER`, `CLONE_NEWUTS`,
//! `CLONE_NEWNS`, and sibling namespace flags).

use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use libkernel::error::{KernelError, Result};

use crate::{process::clone::CloneFlags, sched::syscall_ctx::ProcessCtx, sync::SpinLock};

const SUPPORTED_UNSHARE_FLAGS: u32 = CloneFlags::CLONE_FILES.bits()
    | CloneFlags::CLONE_FS.bits()
    | CloneFlags::CLONE_SYSVSEM.bits()
    | CloneFlags::CLONE_NEWNS.bits()
    | CloneFlags::CLONE_NEWCGROUP.bits()
    | CloneFlags::CLONE_NEWUTS.bits()
    | CloneFlags::CLONE_NEWIPC.bits()
    | CloneFlags::CLONE_NEWUSER.bits()
    | CloneFlags::CLONE_NEWPID.bits()
    | CloneFlags::CLONE_NEWNET.bits();

pub async fn sys_unshare(ctx: &ProcessCtx, unshare_flags: u32) -> Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    if (unshare_flags & !SUPPORTED_UNSHARE_FLAGS) != 0 {
        return Err(KernelError::InvalidValue);
    }

    let flags = CloneFlags::from_bits_truncate(unshare_flags);
    let task = ctx.shared();

    if flags.contains(CloneFlags::CLONE_NEWUSER) {
        // Allocate a fresh user namespace mapping table without elevating global root caps.
        task.in_user_ns.store(true, Ordering::Release);
        *task.user_ns.lock_save_irq() =
            Arc::new(SpinLock::new(crate::process::UserNsState::default()));
    }

    if flags.contains(CloneFlags::CLONE_NEWUTS) {
        let mut uts = task.uts_hostname.lock_save_irq();
        let current_name = uts.lock_save_irq().clone();
        *uts = Arc::new(SpinLock::new(current_name));
        task.uts_is_private.store(true, Ordering::Release);
    }

    if flags.contains(CloneFlags::CLONE_NEWNS) {
        let mut mnt_ns = task.mount_ns.lock_save_irq();
        let forked = match mnt_ns.as_ref() {
            Some(existing) => existing.lock_save_irq().clone(),
            None => crate::fs::VFS.snapshot_mounts(),
        };
        *mnt_ns = Some(Arc::new(SpinLock::new(forked)));
    }

    Ok(0)
}
