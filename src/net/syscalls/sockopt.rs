//! Linux `setsockopt(2)` and `getsockopt(2)` syscall implementations.

use core::mem::size_of;

use libkernel::error::{KernelError, Result};
use libkernel::memory::address::{TUA, UA};

use crate::memory::uaccess::{copy_from_user, copy_to_user, copy_to_user_slice};
use crate::net::SocketLen;
use crate::process::fd_table::Fd;
use crate::sched::syscall_ctx::ProcessCtx;

use libkernel_net_sockopt::{
    SO_ACCEPTCONN, SO_DOMAIN, SO_ERROR, SO_PASSCRED, SO_PASSRIGHTS, SO_PASSSEC, SO_PEERCRED,
    SO_PROTOCOL, SO_RCVBUF, SO_RCVBUFFORCE, SO_REUSEADDR, SO_SNDBUF, SO_SNDBUFFORCE, SO_TIMESTAMP,
    SO_TIMESTAMPNS, SO_TYPE, SOL_SOCKET, clamp_sockbuf, encode_ucred_bytes, opt_copy_len,
    validate_i32_opt,
};

pub async fn sys_setsockopt(
    ctx: &ProcessCtx,
    fd: Fd,
    level: i32,
    optname: i32,
    optval: UA,
    optlen: SocketLen,
) -> Result<usize> {
    let file = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .get(fd)
        .ok_or(KernelError::BadFd)?;

    let (ops, _ctx) = &mut *file.lock().await;
    let sock = ops.as_socket().ok_or(KernelError::NotASocket)?;

    if level != SOL_SOCKET {
        return Ok(0);
    }

    match optname {
        SO_PASSCRED => {
            validate_i32_opt(optlen, optval.is_null()).map_err(|_| KernelError::InvalidValue)?;
            let val: i32 = copy_from_user(TUA::from_value(optval.value())).await?;
            sock.set_passcred(val != 0);
            Ok(0)
        }
        SO_SNDBUF | SO_SNDBUFFORCE => {
            validate_i32_opt(optlen, optval.is_null()).map_err(|_| KernelError::InvalidValue)?;
            let val: i32 = copy_from_user(TUA::from_value(optval.value())).await?;
            if let Some(clamped) = clamp_sockbuf(val) {
                sock.set_sndbuf(clamped);
            }
            Ok(0)
        }
        SO_RCVBUF | SO_RCVBUFFORCE => {
            validate_i32_opt(optlen, optval.is_null()).map_err(|_| KernelError::InvalidValue)?;
            let val: i32 = copy_from_user(TUA::from_value(optval.value())).await?;
            if let Some(clamped) = clamp_sockbuf(val) {
                sock.set_rcvbuf(clamped);
            }
            Ok(0)
        }
        SO_REUSEADDR | SO_PASSSEC | SO_TIMESTAMP | SO_TIMESTAMPNS | SO_PASSRIGHTS | 76 => Ok(0),
        _ => {
            log::debug!("Ignoring unsupported setsockopt(SOL_SOCKET, {optname})");
            Ok(0)
        }
    }
}

pub async fn sys_getsockopt(
    ctx: &ProcessCtx,
    fd: Fd,
    level: i32,
    optname: i32,
    optval: UA,
    optlen_ptr: TUA<SocketLen>,
) -> Result<usize> {
    if optval.is_null() || optlen_ptr.is_null() {
        return Err(KernelError::Fault);
    }

    let file = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .get(fd)
        .ok_or(KernelError::BadFd)?;

    let req_len = copy_from_user(optlen_ptr).await? as usize;

    let (ops, _ctx) = &mut *file.lock().await;
    let sock = ops.as_socket().ok_or(KernelError::NotASocket)?;

    if level != SOL_SOCKET {
        return Err(KernelError::OpNotSupported);
    }

    match optname {
        SO_PEERCRED => {
            let task = ctx.shared();
            let raw = {
                let creds = task.creds.lock_save_irq();
                encode_ucred_bytes(
                    task.process.tgid.value() as i32,
                    creds.euid().into(),
                    creds.egid().into(),
                )
            };
            let copy_len = opt_copy_len(req_len, raw.len());
            copy_to_user_slice(&raw[..copy_len], optval).await?;
            copy_to_user(optlen_ptr, copy_len as SocketLen).await?;
            Ok(0)
        }
        _ => {
            let val: i32 = match optname {
                SO_TYPE => sock.socket_type(),
                SO_ERROR => 0,
                SO_SNDBUF => sock.sndbuf() as i32,
                SO_RCVBUF => sock.rcvbuf() as i32,
                SO_PASSCRED => i32::from(sock.passcred()),
                SO_ACCEPTCONN => i32::from(sock.is_listening()),
                SO_PROTOCOL => 0,
                SO_DOMAIN => sock.socket_domain(),
                _ => return Err(KernelError::OpNotSupported),
            };
            let copy_len = opt_copy_len(req_len, size_of::<i32>());
            let bytes = val.to_ne_bytes();
            copy_to_user_slice(&bytes[..copy_len], optval).await?;
            copy_to_user(optlen_ptr, copy_len as SocketLen).await?;
            Ok(0)
        }
    }
}
