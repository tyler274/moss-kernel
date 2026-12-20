//! Linux `sendmsg(2)` / `recvmsg(2)` with `AF_UNIX` `SCM_RIGHTS` FD passing.

use alloc::vec;
use alloc::vec::Vec;
use core::mem::{offset_of, size_of};
use libkernel::{
    error::{KernelError, Result},
    memory::address::{TUA, UA},
    pod::Pod,
};

use crate::{
    fs::syscalls::iov::IoVec,
    memory::uaccess::{
        copy_from_user, copy_from_user_slice, copy_obj_array_from_user, copy_to_user,
        copy_to_user_slice,
    },
    net::sops::{RecvFlags, SendFlags},
    process::fd_table::{Fd, FdFlags, PassedFd},
    sched::syscall_ctx::ProcessCtx,
};

const SOL_SOCKET: i32 = 1;
const SCM_RIGHTS: i32 = 1;
const MSG_CTRUNC: i32 = 0x08;
const MSG_CMSG_CLOEXEC: u32 = 0x4000_0000;
const MAX_SCM_RIGHTS: usize = 253;
const MAX_IOV: usize = 1024;
const MAX_CONTROL_LEN: usize = 4096;

#[repr(C)]
#[derive(Clone, Copy, Pod)]
#[pod(crate = libkernel)]
pub struct RawUserMsgHdr {
    pub msg_name: usize,
    pub msg_namelen: u32,
    pub _pad0: u32,
    pub msg_iov: usize,
    pub msg_iovlen: usize,
    pub msg_control: usize,
    pub msg_controllen: usize,
    pub msg_flags: i32,
    pub _pad1: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Pod)]
#[pod(crate = libkernel)]
struct UserCMsgHdr {
    cmsg_len: usize,
    cmsg_level: i32,
    cmsg_type: i32,
}

const _: () = {
    assert!(size_of::<RawUserMsgHdr>() == 56);
    assert!(offset_of!(RawUserMsgHdr, msg_name) == 0);
    assert!(offset_of!(RawUserMsgHdr, msg_namelen) == 8);
    assert!(offset_of!(RawUserMsgHdr, msg_iov) == 16);
    assert!(offset_of!(RawUserMsgHdr, msg_iovlen) == 24);
    assert!(offset_of!(RawUserMsgHdr, msg_control) == 32);
    assert!(offset_of!(RawUserMsgHdr, msg_controllen) == 40);
    assert!(offset_of!(RawUserMsgHdr, msg_flags) == 48);

    assert!(size_of::<UserCMsgHdr>() == 16);
    assert!(offset_of!(UserCMsgHdr, cmsg_len) == 0);
    assert!(offset_of!(UserCMsgHdr, cmsg_level) == 8);
    assert!(offset_of!(UserCMsgHdr, cmsg_type) == 12);
};

crate::impl_user_copyable_pod!(RawUserMsgHdr, UserCMsgHdr);

/// Typed kernel view of Linux 64-bit `struct msghdr`.
pub type UserMsgHdr = RawUserMsgHdr;

#[inline]
const fn cmsg_align(len: usize) -> usize {
    (len + size_of::<usize>() - 1) & !(size_of::<usize>() - 1)
}

fn parse_scm_rights(ctx: &ProcessCtx, control: &[u8]) -> Result<Vec<PassedFd>> {
    let mut rights = Vec::new();
    let mut offset = 0usize;
    let hdr_len = cmsg_align(size_of::<UserCMsgHdr>());

    while offset + size_of::<UserCMsgHdr>() <= control.len() {
        let cmsg_len = usize::from_ne_bytes(control[offset..offset + 8].try_into().unwrap());
        let cmsg_level = i32::from_ne_bytes(control[offset + 8..offset + 12].try_into().unwrap());
        let cmsg_type = i32::from_ne_bytes(control[offset + 12..offset + 16].try_into().unwrap());

        if cmsg_len < size_of::<UserCMsgHdr>() || offset.saturating_add(cmsg_len) > control.len() {
            return Err(KernelError::InvalidValue);
        }

        if cmsg_level == SOL_SOCKET && cmsg_type == SCM_RIGHTS {
            let data_start = offset + hdr_len;
            if data_start > offset + cmsg_len {
                return Err(KernelError::InvalidValue);
            }
            let data = &control[data_start..offset + cmsg_len];
            let fd_count = data.len() / size_of::<i32>();
            if rights.len().saturating_add(fd_count) > MAX_SCM_RIGHTS {
                return Err(KernelError::InvalidValue);
            }
            let fd_table = ctx.shared().fd_table.lock_save_irq();
            for &chunk in data.as_chunks::<{ size_of::<i32>() }>().0 {
                let raw_fd = i32::from_ne_bytes(chunk);
                rights.push(fd_table.get_passed(Fd(raw_fd))?);
            }
        }

        let step = cmsg_align(cmsg_len);
        if step == 0 {
            break;
        }
        offset = offset.saturating_add(step);
    }

    Ok(rights)
}

pub async fn sys_sendmsg(
    ctx: &ProcessCtx,
    sockfd: Fd,
    msg_ptr: TUA<UserMsgHdr>,
    flags: u32,
) -> Result<usize> {
    let msg = copy_from_user(msg_ptr).await?;
    if msg.msg_iovlen > MAX_IOV || msg.msg_controllen > MAX_CONTROL_LEN {
        return Err(KernelError::InvalidValue);
    }

    let iovs = if msg.msg_iovlen > 0 {
        let msg_iov = TUA::<IoVec>::from_value(msg.msg_iov);
        if msg_iov.is_null() {
            return Err(KernelError::Fault);
        }
        copy_obj_array_from_user(msg_iov, msg.msg_iovlen).await?
    } else {
        Vec::new()
    };

    let rights = if msg.msg_controllen > 0 {
        let msg_control = UA::from_value(msg.msg_control);
        if msg_control.is_null() {
            return Err(KernelError::Fault);
        }
        let mut ctrl = vec![0u8; msg.msg_controllen];
        copy_from_user_slice(msg_control, &mut ctrl).await?;
        parse_scm_rights(ctx, &ctrl)?
    } else {
        Vec::new()
    };

    let file = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .get(sockfd)
        .ok_or(KernelError::BadFd)?;

    let (ops, file_ctx) = &mut *file.lock().await;
    let sock = ops.as_socket().ok_or(KernelError::NotASocket)?;
    let send_flags = SendFlags::from_bits_truncate(flags);

    if !rights.is_empty() {
        sock.send_rights(rights)?;
    }

    let mut total = 0usize;
    for iov in &iovs {
        if iov.iov_len == 0 {
            continue;
        }
        let n = sock
            .send(file_ctx, iov.iov_base, iov.iov_len, send_flags)
            .await?;
        total += n;
        if n < iov.iov_len {
            break;
        }
    }

    Ok(total)
}

pub async fn sys_recvmsg(
    ctx: &ProcessCtx,
    sockfd: Fd,
    msg_ptr: TUA<UserMsgHdr>,
    flags: u32,
) -> Result<usize> {
    let mut msg = copy_from_user(msg_ptr).await?;
    if msg.msg_iovlen > MAX_IOV {
        return Err(KernelError::InvalidValue);
    }

    let iovs = if msg.msg_iovlen > 0 {
        let msg_iov = TUA::<IoVec>::from_value(msg.msg_iov);
        if msg_iov.is_null() {
            return Err(KernelError::Fault);
        }
        copy_obj_array_from_user(msg_iov, msg.msg_iovlen).await?
    } else {
        Vec::new()
    };

    let file = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .get(sockfd)
        .ok_or(KernelError::BadFd)?;

    let recv_flags = RecvFlags::from_bits_truncate(flags);
    let (total, rights) = {
        let (ops, file_ctx) = &mut *file.lock().await;
        let sock = ops.as_socket().ok_or(KernelError::NotASocket)?;

        let mut total = 0usize;
        for iov in &iovs {
            if iov.iov_len == 0 {
                continue;
            }
            let (n, _) = sock
                .recv(file_ctx, iov.iov_base, iov.iov_len, recv_flags)
                .await?;
            total += n;
            // On stream/dgram recvmsg, return once the first available payload
            // chunk has been read rather than blocking for subsequent iovs.
            break;
        }

        let rights = if total > 0 || iovs.is_empty() {
            sock.recv_rights()
        } else {
            Vec::new()
        };

        (total, rights)
    };

    let mut out_flags = 0i32;
    let mut out_controllen = 0usize;

    if !rights.is_empty() {
        let msg_control = UA::from_value(msg.msg_control);
        let hdr_len = cmsg_align(size_of::<UserCMsgHdr>());
        if msg_control.is_null() || msg.msg_controllen < hdr_len + size_of::<i32>() {
            out_flags |= MSG_CTRUNC;
        } else {
            let max_fds = (msg.msg_controllen - hdr_len) / size_of::<i32>();
            let fit_count = rights.len().min(max_fds);
            if fit_count < rights.len() {
                out_flags |= MSG_CTRUNC;
            }

            let fd_flags = if (flags & MSG_CMSG_CLOEXEC) != 0 {
                FdFlags::CLOEXEC
            } else {
                FdFlags::empty()
            };

            let mut installed_fds = Vec::with_capacity(fit_count);
            {
                let mut fd_table = ctx.shared().fd_table.lock_save_irq();
                for f in rights.into_iter().take(fit_count) {
                    match fd_table.insert_passed(f, fd_flags) {
                        Ok(new_fd) => installed_fds.push(new_fd.as_raw()),
                        Err(_) => {
                            out_flags |= MSG_CTRUNC;
                            break;
                        }
                    }
                }
            }

            if !installed_fds.is_empty() {
                let data_bytes = installed_fds.len() * size_of::<i32>();
                let cmsg_len = hdr_len + data_bytes;
                let total_len = cmsg_align(cmsg_len).min(msg.msg_controllen);
                let mut out_ctrl = vec![0u8; total_len];
                out_ctrl[0..8].copy_from_slice(&cmsg_len.to_ne_bytes());
                out_ctrl[8..12].copy_from_slice(&SOL_SOCKET.to_ne_bytes());
                out_ctrl[12..16].copy_from_slice(&SCM_RIGHTS.to_ne_bytes());
                for (i, raw_fd) in installed_fds.iter().enumerate() {
                    let pos = hdr_len + i * size_of::<i32>();
                    out_ctrl[pos..pos + 4].copy_from_slice(&raw_fd.to_ne_bytes());
                }
                copy_to_user_slice(&out_ctrl, msg_control).await?;
                out_controllen = total_len;
            }
        }
    }

    msg.msg_controllen = out_controllen;
    msg.msg_flags = out_flags;
    copy_to_user(msg_ptr, msg).await?;

    Ok(total)
}
