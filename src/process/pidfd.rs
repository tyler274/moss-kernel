use crate::drivers::fs::pidfs;
use crate::fs::fops::FileOps;
use crate::fs::open_file::{FileCtx, OpenFile};
use crate::memory::uaccess::{copy_from_user_slice, copy_to_user_slice};
use crate::process::fd_table::FdFlags;
use crate::process::thread_group::{Tgid, ThreadGroup, pid::PidT};
use crate::process::{Tid, find_task_by_tid};
use crate::sched::syscall_ctx::ProcessCtx;
use alloc::boxed::Box;
use alloc::sync::Arc;
use async_trait::async_trait;
use bitflags::bitflags;
use core::mem::size_of;
use core::pin::Pin;
use libkernel::error::{KernelError, Result};
use libkernel::fs::OpenFlags;
use libkernel::memory::address::UA;

const PIDFD_IOCTL_MAGIC: usize = 0xff;
const PIDFD_IOCTL_NR_GET_INFO: usize = 11;
const PIDFD_INFO_PID: u64 = 1 << 0;
const PIDFD_INFO_CREDS: u64 = 1 << 1;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct PidfdInfo {
    mask: u64,
    cgroupid: u64,
    pid: u32,
    tgid: u32,
    ppid: u32,
    ruid: u32,
    rgid: u32,
    euid: u32,
    egid: u32,
    suid: u32,
    sgid: u32,
    fsuid: u32,
    fsgid: u32,
    exit_code: i32,
    coredump_mask: u32,
    _reserved: [u32; 5],
}

const _: () = {
    assert!(size_of::<PidfdInfo>() == 88);
};

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct PidfdFlags: u32 {
        const PIDFD_NONBLOCK = OpenFlags::O_NONBLOCK.bits();
        const PIDFD_THREAD = OpenFlags::O_EXCL.bits();
    }
}

pub struct PidFile {
    _pid: Tid,
    _flags: PidfdFlags,
}

impl PidFile {
    pub fn new(pid: Tid, flags: PidfdFlags) -> Self {
        Self {
            _pid: pid,
            _flags: flags,
        }
    }

    pub fn pid(&self) -> Tid {
        self._pid
    }

    pub fn new_open_file(pid: Tid, flags: PidfdFlags) -> Arc<OpenFile> {
        let file = PidFile::new(pid, flags);
        let mut open_file =
            OpenFile::new(Box::new(file), OpenFlags::from_bits(flags.bits()).unwrap());
        open_file.set_inode(pidfs::new_inode(pid));
        Arc::new(open_file)
    }
}

#[async_trait]
impl FileOps for PidFile {
    fn anonymous_name(&self) -> Option<&'static str> {
        Some("anon_inode:[pidfd]")
    }

    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        let ioc_type = (request >> 8) & 0xff;
        let ioc_nr = request & 0xff;
        let ioc_size = (request >> 16) & 0x3fff;

        if ioc_type == PIDFD_IOCTL_MAGIC && ioc_nr == PIDFD_IOCTL_NR_GET_INFO {
            if ioc_size < 64 || argp == 0 {
                return Err(KernelError::InvalidValue);
            }
            let copy_len = ioc_size.min(size_of::<PidfdInfo>());
            let mut raw = [0u8; size_of::<PidfdInfo>()];
            copy_from_user_slice(UA::from_value(argp), &mut raw[..copy_len]).await?;

            let mut info = PidfdInfo {
                mask: PIDFD_INFO_PID | PIDFD_INFO_CREDS,
                pid: self._pid.value(),
                tgid: self._pid.value(),
                ..Default::default()
            };

            if let Some(tg) = ThreadGroup::get(Tgid(self._pid.value())) {
                info.tgid = tg.tgid.value();
                if let Some(parent) = tg.parent.lock_save_irq().as_ref().and_then(|w| w.upgrade()) {
                    info.ppid = parent.tgid.value();
                }
            }

            if let Some(task) = find_task_by_tid(self._pid) {
                let creds = task.creds.lock_save_irq();
                info.ruid = creds.uid().into();
                info.euid = creds.euid().into();
                info.suid = creds.suid().into();
                info.fsuid = creds.euid().into();
                info.rgid = creds.gid().into();
                info.egid = creds.egid().into();
                info.sgid = creds.sgid().into();
                info.fsgid = creds.egid().into();
            }

            // SAFETY: `PidfdInfo` is `#[repr(C)]` POD with no uninitialized padding.
            let bytes = unsafe {
                core::slice::from_raw_parts((&raw const info).cast::<u8>(), size_of::<PidfdInfo>())
            };
            copy_to_user_slice(&bytes[..copy_len], UA::from_value(argp)).await?;
            return Ok(0);
        }

        Err(KernelError::NotATty)
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        let tgid = Tgid(self._pid.value());
        Box::pin(async move {
            if let Some(tg) = ThreadGroup::get(tgid) {
                tg.exited.wait_until(|exited| (*exited).then_some(())).await;
            }
            Ok(())
        })
    }

    fn as_pidfd(&mut self) -> Option<&mut PidFile> {
        Some(self)
    }
}

pub async fn sys_pidfd_open(ctx: &ProcessCtx, pid: PidT, flags: u32) -> Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    if pid <= 0 {
        return Err(KernelError::InvalidValue);
    }
    let pid = Tid::from_pid_t(pid);
    let flags = PidfdFlags::from_bits(flags).ok_or(KernelError::InvalidValue)?;
    let task = find_task_by_tid(pid).ok_or(KernelError::NoProcess)?;
    if !flags.contains(PidfdFlags::PIDFD_THREAD) && task.process.tgid.value() != pid.value() {
        return Err(KernelError::NoProcess);
    }

    let file = PidFile::new_open_file(pid, flags);

    let fd = ctx
        .task()
        .fd_table
        .lock_save_irq()
        .insert_with_flags(file, FdFlags::CLOEXEC)?;

    Ok(fd.as_raw() as _)
}

/// Linux `pidfd_send_signal(2)` (x86_64/arm64 nr 424).
pub async fn sys_pidfd_send_signal(
    ctx: &ProcessCtx,
    pidfd: crate::process::fd_table::Fd,
    sig: crate::process::thread_group::signal::UserSigId,
    _info: UA,
    flags: u32,
) -> Result<usize> {
    if flags != 0 {
        return Err(KernelError::InvalidValue);
    }

    let open_file = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .get(pidfd)
        .ok_or(KernelError::BadFd)?;

    let target_pid = {
        let mut guard = open_file.lock().await;
        guard.0.as_pidfd().ok_or(KernelError::BadFd)?.pid()
    };

    let target_tg = ThreadGroup::get(Tgid(target_pid.value())).ok_or(KernelError::NoProcess)?;
    if *target_tg.state.lock_save_irq() != crate::process::thread_group::ProcessState::Running {
        return Err(KernelError::NoProcess);
    }

    if sig.raw() == 0 {
        return Ok(0);
    }

    let sig_id: crate::process::thread_group::signal::SigId = sig.try_into()?;
    target_tg.deliver_signal(sig_id);
    Ok(0)
}
