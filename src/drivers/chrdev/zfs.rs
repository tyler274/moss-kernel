//! `/dev/zfs` kernel character device bridging `moss-zfs-ioctl`
//! (`DevZfsTransportCodec` / OpenZFS `ZFS_IOC_*`) envelopes to active `Moss-ZFS` mounts.

use alloc::{boxed::Box, string::String, sync::Arc, vec, vec::Vec};
use async_trait::async_trait;
use core::{future::Future, pin::Pin};
use libkernel::{
    driver::CharDevDescriptor,
    error::{FsError, KernelError, Result},
    fs::{OpenFlags, attr::FilePermissions},
    memory::address::UA,
};
use log::info;
use moss_zfs_ioctl::{
    ReplyStatus, ZFS_IOCTL_HEADER_SIZE, ZFS_IOCTL_MAX_PAYLOAD, ZfsIoctlCmd, ZfsIoctlHeader,
};

use crate::{
    drivers::{CharDriver, DriverManager, OpenableDevice, ReservedMajors, fs::dev::devfs},
    fs::{
        fops::FileOps,
        open_file::{FileCtx, OpenFile},
    },
    kernel_driver,
    memory::uaccess::{copy_from_user_slice, copy_to_user_slice, validate_user_buf},
    sync::SpinLock,
};

struct ZfsCharFileOps {
    pending_reply: SpinLock<Vec<u8>>,
}

impl ZfsCharFileOps {
    fn new() -> Self {
        Self {
            pending_reply: SpinLock::new(Vec::new()),
        }
    }
}

#[async_trait]
impl FileOps for ZfsCharFileOps {
    async fn readat(&mut self, buf: UA, count: usize, _offset: u64) -> Result<usize> {
        validate_user_buf(buf, count)?;
        let reply = self.pending_reply.lock_save_irq().clone();
        if reply.is_empty() {
            return Ok(0);
        }
        let n = reply.len().min(count);
        copy_to_user_slice(&reply[..n], buf).await?;
        let mut pending = self.pending_reply.lock_save_irq();
        if n >= pending.len() {
            pending.clear();
        } else {
            pending.drain(..n);
        }
        Ok(n)
    }

    async fn writeat(&mut self, buf: UA, count: usize, _offset: u64) -> Result<usize> {
        if !(ZFS_IOCTL_HEADER_SIZE..=ZFS_IOCTL_HEADER_SIZE + ZFS_IOCTL_MAX_PAYLOAD).contains(&count)
        {
            return Err(KernelError::InvalidValue);
        }
        validate_user_buf(buf, count)?;
        let mut raw = vec![0u8; count];
        copy_from_user_slice(buf, &mut raw).await?;
        let (encoded, _reply) = crate::drivers::fs::zfs::handle_zfs_ioctl_envelope(&raw)?;
        *self.pending_reply.lock_save_irq() = encoded;
        Ok(count)
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        let ready = !self.pending_reply.lock_save_irq().is_empty();
        Box::pin(async move {
            if ready {
                Ok(())
            } else {
                Err(KernelError::TryAgain)
            }
        })
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        let cmd = ZfsIoctlCmd::from_raw(request as u32).map_err(|_| KernelError::NotATty)?;
        let user_ptr = UA::from_value(argp);
        validate_user_buf(user_ptr, ZFS_IOCTL_HEADER_SIZE)?;

        let mut hdr_bytes = [0u8; ZFS_IOCTL_HEADER_SIZE];
        copy_from_user_slice(user_ptr, &mut hdr_bytes).await?;
        let hdr = ZfsIoctlHeader::decode(&hdr_bytes).map_err(|_| KernelError::InvalidValue)?;
        if hdr.cmd != cmd {
            return Err(KernelError::InvalidValue);
        }

        let total_len = ZFS_IOCTL_HEADER_SIZE + (hdr.payload_len as usize);
        validate_user_buf(user_ptr, total_len.max(52))?;
        let mut raw = vec![0u8; total_len];
        copy_from_user_slice(user_ptr, &mut raw).await?;
        let (encoded, reply) = crate::drivers::fs::zfs::handle_zfs_ioctl_envelope(&raw)?;
        copy_to_user_slice(&encoded, user_ptr).await?;

        match reply.status {
            ReplyStatus::Ok => Ok(0),
            ReplyStatus::NotFound => Err(FsError::NotFound.into()),
            ReplyStatus::InvalidArg => Err(KernelError::InvalidValue),
            ReplyStatus::ReadOnly => Err(FsError::PermissionDenied.into()),
            ReplyStatus::IoChecksum => Err(FsError::InvalidInput.into()),
        }
    }
}

struct ZfsCharDevice;

impl OpenableDevice for ZfsCharDevice {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        Ok(Arc::new(OpenFile::new(
            Box::new(ZfsCharFileOps::new()),
            flags,
        )))
    }
}

struct ZfsCharDriver {
    dev: Arc<dyn OpenableDevice>,
}

impl CharDriver for ZfsCharDriver {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        (minor == 0).then(|| self.dev.clone())
    }
}

pub fn zfs_chardev_init(
    _bus: &mut crate::drivers::init::PlatformBus,
    dm: &mut DriverManager,
) -> Result<()> {
    let drv = Arc::new(ZfsCharDriver {
        dev: Arc::new(ZfsCharDevice),
    });
    dm.register_char_driver(ReservedMajors::Zfs as _, drv)?;
    let _ = devfs().mknod(
        String::from("zfs"),
        CharDevDescriptor {
            major: ReservedMajors::Zfs as _,
            minor: 0,
        },
        FilePermissions::from_bits_retain(0o660),
    );
    info!("zfs: /dev/zfs OpenZFS ioctl/transport chardev online");
    Ok(())
}

kernel_driver!(zfs_chardev_init);
