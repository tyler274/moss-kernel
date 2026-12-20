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

use libkernel_net_msg::{
    CMSGHDR_SIZE, MSG_CMSG_CLOEXEC, MSG_CTRUNC, encode_scm_rights_cmsg, parse_scm_rights_fds,
    scm_rights_fd_capacity, validate_recvmsg_iovlen, validate_sendmsg_lens,
};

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

    assert!(size_of::<UserCMsgHdr>() == CMSGHDR_SIZE);
    assert!(offset_of!(UserCMsgHdr, cmsg_len) == 0);
    assert!(offset_of!(UserCMsgHdr, cmsg_level) == 8);
    assert!(offset_of!(UserCMsgHdr, cmsg_type) == 12);
};

crate::impl_user_copyable_pod!(RawUserMsgHdr, UserCMsgHdr);

/// Typed kernel view of Linux 64-bit `struct msghdr`.
pub type UserMsgHdr = RawUserMsgHdr;

fn parse_scm_rights(ctx: &ProcessCtx, control: &[u8]) -> Result<Vec<PassedFd>> {
    let raw_fds = parse_scm_rights_fds(control).map_err(|_| KernelError::InvalidValue)?;
    if raw_fds.is_empty() {
        return Ok(Vec::new());
    }
    let fd_table = ctx.shared().fd_table.lock_save_irq();
    let mut rights = Vec::with_capacity(raw_fds.len());
    for raw_fd in raw_fds {
        rights.push(fd_table.get_passed(Fd(raw_fd))?);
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
    validate_sendmsg_lens(msg.msg_iovlen, msg.msg_controllen)
        .map_err(|_| KernelError::InvalidValue)?;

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
    validate_recvmsg_iovlen(msg.msg_iovlen).map_err(|_| KernelError::InvalidValue)?;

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
        let Some(max_fds) = scm_rights_fd_capacity(msg.msg_controllen) else {
            out_flags |= MSG_CTRUNC;
            msg.msg_controllen = out_controllen;
            msg.msg_flags = out_flags;
            copy_to_user(msg_ptr, msg).await?;
            return Ok(total);
        };
        if msg_control.is_null() {
            out_flags |= MSG_CTRUNC;
        } else {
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
                let out_ctrl = encode_scm_rights_cmsg(&installed_fds, msg.msg_controllen);
                copy_to_user_slice(&out_ctrl, msg_control).await?;
                out_controllen = out_ctrl.len();
            }
        }
    }

    msg.msg_controllen = out_controllen;
    msg.msg_flags = out_flags;
    copy_to_user(msg_ptr, msg).await?;

    Ok(total)
}
