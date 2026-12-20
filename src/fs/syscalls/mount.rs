use crate::fs::VFS;
use crate::memory::uaccess::cstr::UserCStr;
use crate::sched::syscall_ctx::ProcessCtx;
use bitflags::bitflags;
use core::ffi::c_char;
use libkernel::error::{KernelError, Result};
use libkernel::fs::path::Path;
use libkernel::memory::address::{TUA, UA};
use libkernel::proc::caps::CapabilitiesFlags;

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

bitflags! {
    #[derive(Debug)]
    pub struct MountFlags: u64 {
        const MS_RDONLY = 1;
        const MS_NOSUID = 2;
        const MS_NODEV = 4;
        const MS_NOEXEC = 8;
        const MS_SYNCHRONOUS = 16;
        const MS_REMOUNT = 32;
        const MS_MANDLOCK = 64;
        const MS_DIRSYNC = 128;
        const NOSYMFOLLOW = 256;
        const MS_NOATIME = 1024;
        const MS_NODIRATIME = 2048;
        const MS_BIND = 4096;
        const MS_MOVE = 8192;
        const MS_REC = 16384;
        const MS_VERBOSE = 32768;
        const MS_SILENT = 65536;
        const MS_POSIXACL = 1 << 16;
        const MS_UNBINDABLE	= 1 << 17;
        const MS_PRIVATE = 1 << 18;
        const MS_SLAVE = 1 << 19;
        const MS_SHARED	= 1 << 20;
        const MS_RELATIME = 1 << 21;
        const MS_KERNMOUNT = 1 << 22;
        const MS_I_VERSION = 1 << 23;
        const MS_STRICTATIME = 1 << 24;
        const MS_LAZYTIME = 1 << 25;
        const MS_SUBMOUNT = 1 << 26;
        const MS_NOREMOTELOCK = 1 << 27;
        const MS_NOSEC = 1 << 28;
        const MS_BORN = 1 << 29;
        const MS_ACTIVE	= 1 << 30;
        const MS_NOUSER	= 1 << 31;
    }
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
    if !flags.contains(MountFlags::MS_BIND)
        && flags.intersects(
            MountFlags::MS_REC
                | MountFlags::MS_PRIVATE
                | MountFlags::MS_SLAVE
                | MountFlags::MS_SHARED,
        )
    {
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

    let fs_name = fs_type.or(dev_name).ok_or(KernelError::NotSupported)?;
    let fs_name = match fs_name {
        "proc" => "procfs",
        "devtmpfs" => "devfs",
        "sysfs" => "sysfs",
        "cgroup2" => "cgroupfs",
        "ext4" => "ext4fs",
        "squashfs" => "squashfs",
        "overlayfs" => "overlay",
        s => s,
    };

    let mut data_buf = [0u8; 2048];
    let zfs_options;
    let mount_options = if fs_name == "zfs" {
        // ZFS mount data selects a dataset (`dataset=pool/fs`). The driver
        // rejects unknown options so a selection is never silently dropped.
        let data = if data.is_null() {
            ""
        } else {
            let raw = UserCStr::from_ptr(TUA::<c_char>::from_value(data.value()))
                .copy_raw_from_user(&mut data_buf)
                .await?;
            core::str::from_utf8(raw).map_err(|_| KernelError::OpNotSupported)?
        };

        // Only an explicit, privileged read-only source may name multiple raw devices.
        let source = dev_name.filter(|s| s.starts_with("raidz:"));
        if source.is_some() {
            if ctx
                .shared()
                .in_user_ns
                .load(core::sync::atomic::Ordering::Acquire)
            {
                return Err(libkernel::error::FsError::PermissionDenied.into());
            }
            if !flags.contains(MountFlags::MS_RDONLY) {
                return Err(KernelError::InvalidValue);
            }
        }
        // Sources and `ro` are set from the arguments and flags, never from data.
        if data
            .split(',')
            .any(|opt| opt.starts_with("raidz:") || opt == "ro")
        {
            return Err(KernelError::OpNotSupported);
        }
        // Forward `MS_RDONLY` as `ro` for both leaf and RAIDZ mounts.
        let read_only = flags.contains(MountFlags::MS_RDONLY);
        zfs_options = match (source, read_only, data.is_empty()) {
            (Some(source), true, true) => alloc::format!("{source},ro"),
            (Some(source), true, false) => alloc::format!("{source},ro,{data}"),
            (Some(source), false, true) => alloc::string::String::from(source),
            (Some(source), false, false) => alloc::format!("{source},{data}"),
            (None, true, true) => "ro".into(),
            (None, true, false) => alloc::format!("ro,{data}"),
            (None, false, _) => alloc::string::String::from(data),
        };
        (!zfs_options.is_empty()).then_some(zfs_options.as_str())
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
