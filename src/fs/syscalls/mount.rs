use crate::fs::VFS;
use crate::memory::uaccess::cstr::UserCStr;
use crate::sched::syscall_ctx::ProcessCtx;
use core::ffi::c_char;
use libkernel::error::{KernelError, Result};
use libkernel::fs::path::Path;
use libkernel::memory::address::{TUA, UA};
use libkernel::proc::caps::CapabilitiesFlags;
use libkernel_mount::{
    MountAction, MountError, MountFlags, classify_mount_flags, format_zfs_mount_options,
    normalize_fs_name,
};

fn check_mount_capable(task: &crate::process::Task) -> Result<()> {
    crate::process::landlock::deny_topology_change(task)?;
    let ns_allowed = task.in_user_ns.load(core::sync::atomic::Ordering::Acquire)
        && task.mount_ns.lock_save_irq().is_some();
    if ns_allowed {
        return Ok(());
    }
    task.creds
        .lock_save_irq()
        .caps()
        .check_capable(CapabilitiesFlags::CAP_SYS_ADMIN)
}

pub async fn sys_mount(
    ctx: &ProcessCtx,
    dev_name: TUA<c_char>,
    dir_name: TUA<c_char>,
    type_: TUA<c_char>,
    flags: i64,
    data: UA,
) -> Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    check_mount_capable(ctx.shared())?;
    let flags = MountFlags::from_bits_truncate(flags as u64);
    if classify_mount_flags(flags) == MountAction::NoopPropagation {
        return Ok(0);
    }
    let mut dev_buf = [0u8; 1024];
    let dev_name = if dev_name.is_null() {
        None
    } else {
        Some(
            UserCStr::from_ptr(dev_name)
                .copy_from_user(&mut dev_buf)
                .await?,
        )
    };
    let mut dir_buf = [0u8; 1024];
    let dir_name = UserCStr::from_ptr(dir_name)
        .copy_from_user(&mut dir_buf)
        .await?;
    let mount_point = VFS
        .resolve_path(Path::new(dir_name), VFS.root_inode(), ctx.shared())
        .await?;

    if flags.contains(MountFlags::MS_BIND) {
        let src_path = dev_name.ok_or(KernelError::InvalidValue)?;
        let src_inode = VFS
            .resolve_path(Path::new(src_path), VFS.root_inode(), ctx.shared())
            .await?;
        VFS.bind_mount(mount_point, src_inode, ctx.shared()).await?;
        return Ok(0);
    }

    let mut type_buf = [0u8; 1024];
    let fs_type = if type_.is_null() {
        None
    } else {
        Some(
            UserCStr::from_ptr(type_)
                .copy_from_user(&mut type_buf)
                .await?,
        )
    };

    let fs_name = normalize_fs_name(fs_type.or(dev_name).ok_or(KernelError::NotSupported)?);

    let mut data_buf = [0u8; 2048];
    let zfs_options;
    let mount_options = if fs_name == "zfs" {
        let data = if data.is_null() {
            ""
        } else {
            let raw = UserCStr::from_ptr(TUA::<c_char>::from_value(data.value()))
                .copy_raw_from_user(&mut data_buf)
                .await?;
            core::str::from_utf8(raw).map_err(|_| KernelError::OpNotSupported)?
        };
        let in_user_ns = ctx
            .shared()
            .in_user_ns
            .load(core::sync::atomic::Ordering::Acquire);
        zfs_options = format_zfs_mount_options(
            dev_name,
            data,
            flags.contains(MountFlags::MS_RDONLY),
            in_user_ns,
        )
        .map_err(|err| match err {
            MountError::PermissionDenied => libkernel::error::FsError::PermissionDenied.into(),
            MountError::InvalidValue => KernelError::InvalidValue,
            MountError::OpNotSupported => KernelError::OpNotSupported,
        })?;
        zfs_options.as_deref()
    } else if data.is_null() {
        None
    } else {
        Some(
            UserCStr::from_ptr(TUA::<c_char>::from_value(data.value()))
                .copy_from_user(&mut data_buf)
                .await?,
        )
    };

    #[cfg(target_arch = "x86_64")]
    let blkdev = dev_name.and_then(|name| {
        crate::drivers::virtio::block_device_by_name(name).or_else(|| {
            let short = name.strip_prefix("/dev/").unwrap_or(name);
            if short == "nvme0n1" {
                crate::drivers::nvme::primary_nvme_block_device()
            } else {
                None
            }
        })
    });
    #[cfg(not(target_arch = "x86_64"))]
    let blkdev = None;
    VFS.mount_with_options_and_flags(
        mount_point,
        fs_name,
        blkdev,
        mount_options,
        flags.contains(MountFlags::MS_NOEXEC),
        ctx.shared(),
    )
    .await?;
    Ok(0)
}

pub async fn sys_umount2(ctx: &ProcessCtx, target: TUA<c_char>, _flags: i32) -> Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    check_mount_capable(ctx.shared())?;
    let mut buf = [0u8; 1024];
    let target_path = UserCStr::from_ptr(target).copy_from_user(&mut buf).await?;
    let target_inode = VFS
        .resolve_path(Path::new(target_path), VFS.root_inode(), ctx.shared())
        .await?;
    VFS.unmount(target_inode, ctx.shared()).await?;
    Ok(0)
}
