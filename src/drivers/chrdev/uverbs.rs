//! `/dev/infiniband/uverbs0`: the Linux uverbs legacy `write(2)` ABI over a software RDMA
//! device with no data path (`M6.6b.2`).
//!
//! Each open owns a [`UverbsFile`] from `libkernel-rdma`, whose resource DAG holds the
//! file's context and protection domains. `write(2)` copies the command once into a
//! kernel buffer, decodes it with [`decode_write`], executes it, and copies the response
//! out. `ioctl(2)` is `ENOTTY`, which tells `libibverbs` to use the write ABI. Closing the
//! file destroys every PD and the context.
//!
//! The node is mode 0666. PDs are limited per real uid to [`USER_MAX_PD`] (`EAGAIN` when
//! spent) on top of the device-wide [`DEVICE_MAX_PD`] (`ENOMEM`), so one unprivileged user
//! cannot exhaust `max_pd` for everyone else.

use alloc::{boxed::Box, sync::Arc, vec};
use async_trait::async_trait;
use core::{future::Future, pin::Pin};
use libkernel::{
    driver::CharDevDescriptor,
    error::{FsError, KernelError, Result},
    fs::{OpenFlags, attr::FilePermissions},
    memory::address::UA,
};
use libkernel_rdma::{
    uapi::{CMD_HDR_SIZE, UverbsError, decode_write},
    uverbs::{
        AsyncFdSlot, Outcome, PdBudget, Reply, SoftDevice, USER_MAX_PD, UserPdQuotas, UverbsFile,
    },
};

use crate::{
    drivers::{CharDriver, DriverManager, OpenableDevice, fs::dev::devfs, init::PlatformBus},
    fs::{
        fops::FileOps,
        open_file::{FileCtx, OpenFile},
    },
    kernel_driver,
    memory::uaccess::{copy_from_user_slice, copy_to_user_slice, validate_user_buf},
    process::{
        fd_table::{Fd, FdFlags, FileDescriptorTable},
        thread_group::signal::{InterruptResult, Interruptable},
    },
    sched::current_work,
    sync::SpinLock,
};

/// Linux `IB_UVERBS_BASE_MINOR`.
const UVERBS_MINOR: u64 = 192;
/// Protection domains the software device allows across every open file.
const DEVICE_MAX_PD: u32 = 1024;
/// Largest legacy write: a header with the maximum `in_words`.
const MAX_WRITE: usize = u16::MAX as usize * 4;

fn errno(err: UverbsError) -> KernelError {
    match err {
        UverbsError::Inval => KernelError::InvalidValue,
        UverbsError::NoSpc => KernelError::NoSpace,
        UverbsError::OpNotSupp => KernelError::OpNotSupported,
        UverbsError::Fault => KernelError::Fault,
        UverbsError::NoEnt => KernelError::Fs(FsError::NotFound),
        UverbsError::NoMem => KernelError::NoMemory,
        UverbsError::Busy => KernelError::InUse,
        UverbsError::Again => KernelError::TryAgain,
    }
}

async fn copy_reply(reply: &Reply) -> Result<()> {
    let len = reply.bytes.len() + reply.zero;
    let dst = UA::from_value(usize::try_from(reply.response).map_err(|_| KernelError::Fault)?);
    validate_user_buf(dst, len).map_err(|_| KernelError::Fault)?;
    copy_to_user_slice(&reply.bytes, dst).await?;
    if reply.zero != 0 {
        copy_to_user_slice(&vec![0u8; reply.zero], dst.add_bytes(reply.bytes.len())).await?;
    }
    Ok(())
}

/// The async event file returned by `GET_CONTEXT`. The software device raises no events.
struct AsyncEventFile;

#[async_trait]
impl FileOps for AsyncEventFile {
    fn anonymous_name(&self) -> Option<&'static str> {
        Some("anon_inode:[infinibandevent]")
    }

    async fn read(&mut self, ctx: &mut FileCtx, _buf: UA, _count: usize) -> Result<usize> {
        if ctx.flags.contains(OpenFlags::O_NONBLOCK) {
            return Err(KernelError::TryAgain);
        }
        match core::future::pending::<()>().interruptable().await {
            InterruptResult::Interrupted => Err(KernelError::Interrupted),
            InterruptResult::Uninterrupted(()) => unreachable!("no async events are raised"),
        }
    }

    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::SeekPipe)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        Box::pin(core::future::pending())
    }
}

struct UverbsFileOps {
    dev: Arc<UverbsDevice>,
    file: UverbsFile,
}

/// The async event fd of one `GET_CONTEXT`, reserved in the caller's fd table and installed
/// only after the response reached userspace. Until then no other thread can see, close or
/// reuse the number; dropping an unpublished slot gives the number back.
struct EventFdSlot {
    table: Arc<SpinLock<FileDescriptorTable>>,
    fd: Option<Fd>,
}

impl AsyncFdSlot for EventFdSlot {
    type Error = KernelError;

    fn reserve(&mut self) -> Result<u32> {
        let fd = self.table.lock_save_irq().reserve()?;
        self.fd = Some(fd);
        Ok(fd.as_raw() as u32)
    }

    fn publish(mut self) {
        let Some(fd) = self.fd.take() else {
            return;
        };
        let event = Arc::new(OpenFile::new(
            Box::new(AsyncEventFile),
            OpenFlags::O_RDONLY | OpenFlags::O_CLOEXEC,
        ));
        // Fails only if an exec replaced the table since `reserve`; the event file is then
        // dropped, as Linux drops it when the reserving table is gone.
        let _ = self
            .table
            .lock_save_irq()
            .install_reserved(fd, event, FdFlags::CLOEXEC);
    }
}

impl Drop for EventFdSlot {
    fn drop(&mut self) {
        if let Some(fd) = self.fd.take() {
            self.table.lock_save_irq().unreserve(fd);
        }
    }
}

impl UverbsFileOps {
    async fn get_context(&mut self, response: u64, core_out: usize) -> Result<()> {
        let slot = EventFdSlot {
            table: Arc::clone(&current_work().fd_table),
            fd: None,
        };
        self.file
            .finish_context(
                &self.dev.soft,
                response,
                core_out,
                slot,
                |reply| async move { copy_reply(&reply).await },
            )
            .await
    }
}

#[async_trait]
impl FileOps for UverbsFileOps {
    async fn read(&mut self, _ctx: &mut FileCtx, _buf: UA, _count: usize) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn write(&mut self, _ctx: &mut FileCtx, buf: UA, count: usize) -> Result<usize> {
        if !(CMD_HDR_SIZE..=MAX_WRITE).contains(&count) {
            return Err(KernelError::InvalidValue);
        }
        let mut snapshot = vec![0u8; count];
        copy_from_user_slice(buf, &mut snapshot).await?;
        let cmd = decode_write(&snapshot).map_err(errno)?;
        match self.file.execute(&self.dev.soft, cmd).map_err(errno)? {
            Outcome::Context { response, core_out } => self.get_context(response, core_out).await?,
            Outcome::Reply { reply, undo_pd } => {
                if let Err(err) = copy_reply(&reply).await {
                    if let Some(pd) = undo_pd {
                        let _ = self.file.dealloc_pd(pd);
                    }
                    return Err(err);
                }
            }
            Outcome::Done => {}
        }
        Ok(count)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::SeekPipe)
    }

    async fn release(&mut self, _ctx: &FileCtx) -> Result<()> {
        self.file.teardown();
        Ok(())
    }
}

struct UverbsDevice {
    soft: SoftDevice,
    budget: Arc<PdBudget>,
    users: SpinLock<UserPdQuotas>,
}

struct UverbsOpenable(Arc<UverbsDevice>);

impl OpenableDevice for UverbsOpenable {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        // PDs are charged to the opener's real uid for the life of the file, as Linux charges
        // rdma cgroup resources to the opener.
        let uid: u32 = current_work().creds.lock_save_irq().uid().into();
        let user = self.0.users.lock_save_irq().quota_for(uid);
        let file =
            UverbsFile::new(Arc::clone(&self.0.budget), user).map_err(|_| KernelError::NoMemory)?;
        Ok(Arc::new(OpenFile::new(
            Box::new(UverbsFileOps {
                dev: Arc::clone(&self.0),
                file,
            }),
            flags,
        )))
    }
}

struct UverbsCharDev {
    dev: Arc<dyn OpenableDevice>,
}

impl CharDriver for UverbsCharDev {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        (minor == UVERBS_MINOR).then(|| self.dev.clone())
    }
}

pub fn uverbs_chardev_init(_bus: &mut PlatformBus, dm: &mut DriverManager) -> Result<()> {
    let major = dm._allocate_major();
    devfs().mknod_in_dir(
        "infiniband",
        "uverbs0",
        CharDevDescriptor {
            major,
            minor: UVERBS_MINOR,
        },
        FilePermissions::from_bits_retain(0o666),
    )?;
    let dev = Arc::new(UverbsDevice {
        soft: SoftDevice::moss(DEVICE_MAX_PD),
        budget: Arc::new(PdBudget::new(DEVICE_MAX_PD)),
        users: SpinLock::new(UserPdQuotas::new(USER_MAX_PD)),
    });
    dm.register_char_driver(
        major,
        Arc::new(UverbsCharDev {
            dev: Arc::new(UverbsOpenable(dev)),
        }),
    )
}

kernel_driver!(uverbs_chardev_init);
