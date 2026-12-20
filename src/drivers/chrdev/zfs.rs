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
    proc::caps::CapabilitiesFlags,
};
use libkernel_security::{
    SecurityError,
    toctou::{CopyOnceSlice, SingleFetchGuard},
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
    sched::current_work,
    sync::SpinLock,
};

struct ZeroizeVec(Vec<u8>);

impl Drop for ZeroizeVec {
    fn drop(&mut self) {
        self.0.fill(0);
        core::hint::black_box(self.0.as_slice());
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

const fn is_read_only_zfs_cmd(cmd: ZfsIoctlCmd) -> bool {
    matches!(
        cmd,
        ZfsIoctlCmd::PoolConfigs
            | ZfsIoctlCmd::PoolStats
            | ZfsIoctlCmd::PoolTryImport
            | ZfsIoctlCmd::PoolGetProps
            | ZfsIoctlCmd::ObjsetStats
            | ZfsIoctlCmd::DatasetListNext
            | ZfsIoctlCmd::SnapshotListNext
            | ZfsIoctlCmd::GetHolds
    )
}

fn check_zfs_cmd_privilege(cmd: ZfsIoctlCmd) -> Result<()> {
    if is_read_only_zfs_cmd(cmd) {
        return Ok(());
    }
    let caller = current_work();
    // Key material may only be handed over from the initial user namespace.
    if matches!(cmd, ZfsIoctlCmd::LoadKey | ZfsIoctlCmd::UnloadKey)
        && caller
            .in_user_ns
            .load(core::sync::atomic::Ordering::Acquire)
    {
        return Err(KernelError::NotPermitted);
    }
    let creds = caller.creds.lock_save_irq();
    let euid: u32 = creds.euid().into();
    if euid == 0 || creds.caps().is_capable(CapabilitiesFlags::CAP_SYS_ADMIN) {
        Ok(())
    } else {
        Err(KernelError::NotPermitted)
    }
}

fn reply_status_to_result(status: ReplyStatus) -> Result<usize> {
    match status {
        ReplyStatus::Ok => Ok(0),
        ReplyStatus::NotFound => Err(FsError::NotFound.into()),
        ReplyStatus::InvalidArg => Err(KernelError::InvalidValue),
        ReplyStatus::ReadOnly => Err(FsError::ReadOnlyFilesystem.into()),
        ReplyStatus::IoChecksum => Err(FsError::Io.into()),
        ReplyStatus::Busy => Err(FsError::Busy.into()),
        ReplyStatus::NotSupported => Err(KernelError::OpNotSupported),
    }
}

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
        let mut raw = ZeroizeVec(vec![0u8; count]);
        copy_from_user_slice(buf, &mut raw.0).await?;
        let mut snap = CopyOnceSlice::from_kernel_snapshot(&raw.0);
        let hdr_bytes = snap
            .take_bytes(ZFS_IOCTL_HEADER_SIZE)
            .map_err(|_| KernelError::InvalidValue)?;
        let hdr = ZfsIoctlHeader::decode(hdr_bytes).map_err(|_| KernelError::InvalidValue)?;
        if snap.remaining() != hdr.payload_len as usize {
            return Err(KernelError::InvalidValue);
        }
        check_zfs_cmd_privilege(hdr.cmd)?;
        let (encoded, _reply) = crate::drivers::fs::zfs::handle_zfs_ioctl_envelope(&raw.0)?;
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
        check_zfs_cmd_privilege(cmd)?;
        let user_ptr = UA::from_value(argp);
        validate_user_buf(user_ptr, ZFS_IOCTL_HEADER_SIZE)?;

        let mut hdr_bytes = [0u8; ZFS_IOCTL_HEADER_SIZE];
        copy_from_user_slice(user_ptr, &mut hdr_bytes).await?;
        let hdr = SingleFetchGuard::from_single_copy(hdr_bytes)
            .validate(|b| {
                let decoded = ZfsIoctlHeader::decode(b).map_err(|_| SecurityError::Einval)?;
                if decoded.cmd != cmd || (decoded.payload_len as usize) > ZFS_IOCTL_MAX_PAYLOAD {
                    Err(SecurityError::Einval)
                } else {
                    Ok(())
                }
            })
            .map_err(|_| KernelError::InvalidValue)?;
        let validated_hdr_bytes = hdr.consume();
        let decoded_hdr =
            ZfsIoctlHeader::decode(&validated_hdr_bytes).map_err(|_| KernelError::InvalidValue)?;
        let payload_len = decoded_hdr.payload_len as usize;

        let total_len = ZFS_IOCTL_HEADER_SIZE
            .checked_add(payload_len)
            .ok_or(KernelError::InvalidValue)?;
        let mut raw = ZeroizeVec(vec![0u8; total_len]);
        // Keep the already-validated header bytes instead of re-fetching them from user memory (no double-fetch TOCTOU).
        raw.0[..ZFS_IOCTL_HEADER_SIZE].copy_from_slice(&validated_hdr_bytes);
        if payload_len > 0 {
            let payload_ptr = UA::from_value(
                argp.checked_add(ZFS_IOCTL_HEADER_SIZE)
                    .ok_or(KernelError::Fault)?,
            );
            validate_user_buf(payload_ptr, payload_len)?;
            copy_from_user_slice(payload_ptr, &mut raw.0[ZFS_IOCTL_HEADER_SIZE..]).await?;
        }
        let mut snap = CopyOnceSlice::from_kernel_snapshot(&raw.0);
        let _ = snap
            .take_bytes(ZFS_IOCTL_HEADER_SIZE)
            .map_err(|_| KernelError::InvalidValue)?;
        if snap.remaining() != payload_len {
            return Err(KernelError::InvalidValue);
        }
        let (encoded, reply) = crate::drivers::fs::zfs::handle_zfs_ioctl_envelope(&raw.0)?;
        validate_user_buf(user_ptr, encoded.len())?;
        copy_to_user_slice(&encoded, user_ptr).await?;

        reply_status_to_result(reply.status)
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

#[cfg(test)]
mod tests {
    use super::{is_read_only_zfs_cmd, reply_status_to_result};
    use libkernel::error::{
        FsError, KernelError,
        syscall_error::{EBUSY, EINVAL, EIO, ENOENT, EOPNOTSUPP, EROFS, kern_err_to_syscall},
    };
    use moss_macros::ktest;
    use moss_zfs_ioctl::{ReplyStatus, ZfsIoctlCmd};

    #[ktest]
    fn zfs_p0_cmd_privilege_classification() {
        for ro in [
            ZfsIoctlCmd::PoolConfigs,
            ZfsIoctlCmd::PoolStats,
            ZfsIoctlCmd::PoolTryImport,
            ZfsIoctlCmd::PoolGetProps,
            ZfsIoctlCmd::ObjsetStats,
            ZfsIoctlCmd::DatasetListNext,
            ZfsIoctlCmd::SnapshotListNext,
            ZfsIoctlCmd::GetHolds,
        ] {
            assert!(is_read_only_zfs_cmd(ro));
        }
        for rw in [
            ZfsIoctlCmd::PoolDestroy,
            ZfsIoctlCmd::SetProp,
            ZfsIoctlCmd::PoolSetProps,
            ZfsIoctlCmd::InheritProp,
            ZfsIoctlCmd::LoadKey,
            ZfsIoctlCmd::UnloadKey,
        ] {
            assert!(!is_read_only_zfs_cmd(rw));
        }
    }

    #[ktest]
    fn zfs_reply_status_maps_io_checksum_to_eio_and_invalid_arg_to_einval() {
        assert_eq!(reply_status_to_result(ReplyStatus::Ok), Ok(0));

        let cases = [
            (ReplyStatus::IoChecksum, KernelError::Fs(FsError::Io), EIO),
            // Wrong-key ZFS_IOC_LOAD_KEY returns ReplyStatus::InvalidArg on MAC failure.
            (ReplyStatus::InvalidArg, KernelError::InvalidValue, EINVAL),
            (
                ReplyStatus::NotFound,
                KernelError::Fs(FsError::NotFound),
                ENOENT,
            ),
            (
                ReplyStatus::ReadOnly,
                KernelError::Fs(FsError::ReadOnlyFilesystem),
                EROFS,
            ),
            (ReplyStatus::Busy, KernelError::Fs(FsError::Busy), EBUSY),
            (
                ReplyStatus::NotSupported,
                KernelError::OpNotSupported,
                EOPNOTSUPP,
            ),
        ];

        for (status, expected_err, expected_errno) in cases {
            let err = reply_status_to_result(status).unwrap_err();
            assert_eq!(err, expected_err);
            assert_eq!(kern_err_to_syscall(err), expected_errno);
        }
    }
}
