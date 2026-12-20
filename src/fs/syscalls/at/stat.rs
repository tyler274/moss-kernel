use crate::{
    fs::syscalls::at::{resolve_at_start_node, resolve_path_flags},
    memory::uaccess::{copy_to_user, cstr::UserCStr},
    process::fd_table::Fd,
    sched::syscall_ctx::ProcessCtx,
};
use core::ffi::c_char;
use libkernel::{
    error::Result,
    fs::{attr::FileAttr, path::Path},
    memory::address::TUA,
    pod::Pod,
};
use libkernel_stat_abi::{combine_stat_mode, duration_to_stat_ts};

use super::AtFlags;

#[cfg(not(target_arch = "x86_64"))]
#[repr(C)]
#[derive(Debug, Clone, Copy, Pod)]
#[pod(crate = libkernel)]
pub struct Stat {
    pub st_dev: u64,        // Device
    pub st_ino: u64,        // File serial number
    pub st_mode: u32,       // File mode
    pub st_nlink: u32,      // Link count
    pub st_uid: u32,        // User ID of owner
    pub st_gid: u32,        // Group ID of group
    pub st_rdev: u64,       // Device number (if special file)
    pub __pad1: u64,        // Padding
    pub st_size: i64,       // Size of file, in bytes
    pub st_blksize: i32,    // Optimal block size for I/O
    pub __pad2: i32,        // Padding
    pub st_blocks: i64,     // Number of 512B blocks allocated
    pub st_atime: i64,      // Time of last access
    pub st_atime_nsec: u64, // Nanoseconds of last access
    pub st_mtime: i64,      // Time of last modification
    pub st_mtime_nsec: u64, // Nanoseconds of last modification
    pub st_ctime: i64,      // Time of last status change
    pub st_ctime_nsec: u64, // Nanoseconds of last status change
    pub __unused4: u32,     // Unused
    pub __unused5: u32,     // Unused
}

#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Debug, Clone, Copy, Pod)]
#[pod(crate = libkernel)]
pub struct Stat {
    pub st_dev: u64,        // Device
    pub st_ino: u64,        // File serial number
    pub st_nlink: u64,      // Link count
    pub st_mode: u32,       // File mode
    pub st_uid: u32,        // User ID of owner
    pub st_gid: u32,        // Group ID of group
    pub __pad0: u32,        // Padding
    pub st_rdev: u64,       // Device number (if special file)
    pub st_size: i64,       // Size of file, in bytes
    pub st_blksize: i64,    // Optimal block size for I/O
    pub st_blocks: i64,     // Number of 512B blocks allocated
    pub st_atime: i64,      // Time of last access
    pub st_atime_nsec: u64, // Nanoseconds of last access
    pub st_mtime: i64,      // Time of last modification
    pub st_mtime_nsec: u64, // Nanoseconds of last modification
    pub st_ctime: i64,      // Time of last status change
    pub st_ctime_nsec: u64, // Nanoseconds of last status change
    pub __unused: [i64; 3], // Reserved
}

#[cfg(target_arch = "x86_64")]
const _: () = {
    assert!(core::mem::size_of::<Stat>() == libkernel_stat_abi::STAT_SIZE_X86_64);
    assert!(core::mem::offset_of!(Stat, st_nlink) == libkernel_stat_abi::STAT_OFF_NLINK_X86_64);
    assert!(core::mem::offset_of!(Stat, st_mode) == libkernel_stat_abi::STAT_OFF_MODE_X86_64);
    assert!(core::mem::offset_of!(Stat, st_size) == libkernel_stat_abi::STAT_OFF_SIZE_X86_64);
    assert!(core::mem::offset_of!(Stat, st_atime) == libkernel_stat_abi::STAT_OFF_ATIME_X86_64);
};

crate::impl_user_copyable_pod!(Stat);

#[cfg(not(target_arch = "x86_64"))]
impl From<FileAttr> for Stat {
    fn from(value: FileAttr) -> Self {
        Self {
            st_dev: value.id.fs_id(),
            st_ino: value.id.inode_id(),
            st_mode: combine_stat_mode(value.mode().bits(), u32::from(value.file_type)),
            st_nlink: value.nlinks,
            st_uid: value.uid.into(),
            st_gid: value.gid.into(),
            st_rdev: 0,
            __pad1: 0,
            st_size: value.size as _,
            st_blksize: value.block_size as _,
            __pad2: 0,
            st_blocks: 0,
            st_atime: duration_to_stat_ts(value.atime).0,
            st_atime_nsec: duration_to_stat_ts(value.atime).1,
            st_mtime: duration_to_stat_ts(value.mtime).0,
            st_mtime_nsec: duration_to_stat_ts(value.mtime).1,
            st_ctime: duration_to_stat_ts(value.ctime).0,
            st_ctime_nsec: duration_to_stat_ts(value.ctime).1,
            __unused4: 0,
            __unused5: 0,
        }
    }
}

#[cfg(target_arch = "x86_64")]
impl From<FileAttr> for Stat {
    fn from(value: FileAttr) -> Self {
        Self {
            st_dev: value.id.fs_id(),
            st_ino: value.id.inode_id(),
            st_nlink: value.nlinks as u64,
            st_mode: combine_stat_mode(value.mode().bits(), u32::from(value.file_type)),
            st_uid: value.uid.into(),
            st_gid: value.gid.into(),
            __pad0: 0,
            st_rdev: 0,
            st_size: value.size as _,
            st_blksize: value.block_size as _,
            st_blocks: 0,
            st_atime: duration_to_stat_ts(value.atime).0,
            st_atime_nsec: duration_to_stat_ts(value.atime).1,
            st_mtime: duration_to_stat_ts(value.mtime).0,
            st_mtime_nsec: duration_to_stat_ts(value.mtime).1,
            st_ctime: duration_to_stat_ts(value.ctime).0,
            st_ctime_nsec: duration_to_stat_ts(value.ctime).1,
            __unused: [0; 3],
        }
    }
}

pub async fn sys_newfstatat(
    ctx: &ProcessCtx,
    dirfd: Fd,
    path: TUA<c_char>,
    statbuf: TUA<Stat>,
    flags: i32,
) -> Result<usize> {
    let mut buf = [0; 1024];

    let task = ctx.shared().clone();
    let flags = AtFlags::from_bits_truncate(flags);
    let path = Path::new(UserCStr::from_ptr(path).copy_from_user(&mut buf).await?);

    let start_node = resolve_at_start_node(ctx, dirfd, path, flags).await?;
    let node = resolve_path_flags(dirfd, path, start_node, &task, flags).await?;

    let attr = node.getattr().await?;

    copy_to_user(statbuf, attr.into()).await?;

    Ok(0)
}
