//! Linux `setsockopt(2)` and `getsockopt(2)` syscall implementations.

use core::mem::size_of;

use libkernel::error::{KernelError, Result};
use libkernel::memory::address::{TUA, UA};
use libkernel::pod::{Pod, as_bytes};

use crate::memory::uaccess::{copy_from_user, copy_to_user, copy_to_user_slice};
use crate::net::SocketLen;
use crate::process::fd_table::Fd;
use crate::sched::syscall_ctx::ProcessCtx;

const SOL_SOCKET: i32 = 1;

const SO_REUSEADDR: i32 = 2;
const SO_TYPE: i32 = 3;
const SO_ERROR: i32 = 4;
const SO_SNDBUF: i32 = 7;
const SO_RCVBUF: i32 = 8;
const SO_PASSCRED: i32 = 16;
const SO_PEERCRED: i32 = 17;
const SO_TIMESTAMP: i32 = 29;
const SO_ACCEPTCONN: i32 = 30;
const SO_SNDBUFFORCE: i32 = 32;
const SO_RCVBUFFORCE: i32 = 33;
const SO_PASSSEC: i32 = 34;
const SO_TIMESTAMPNS: i32 = 35;
const SO_PROTOCOL: i32 = 38;
const SO_DOMAIN: i32 = 39;
const SO_PASSRIGHTS: i32 = 83;

#[repr(C)]
#[derive(Clone, Copy, Pod)]
#[pod(crate = libkernel)]
struct UCred {
    pid: i32,
    uid: u32,
    gid: u32,
}

const _: () = {
    assert!(size_of::<UCred>() == 12);
};

crate::impl_user_copyable_pod!(UCred);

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
            if optlen < size_of::<i32>() || optval.is_null() {
                return Err(KernelError::InvalidValue);
            }
            let val: i32 = copy_from_user(TUA::from_value(optval.value())).await?;
            sock.set_passcred(val != 0);
            Ok(0)
        }
        SO_SNDBUF | SO_SNDBUFFORCE => {
            if optlen < size_of::<i32>() || optval.is_null() {
                return Err(KernelError::InvalidValue);
            }
            let val: i32 = copy_from_user(TUA::from_value(optval.value())).await?;
            if val > 0 {
                sock.set_sndbuf((val as usize).clamp(4096, 8 * 1024 * 1024));
            }
            Ok(0)
        }
        SO_RCVBUF | SO_RCVBUFFORCE => {
            if optlen < size_of::<i32>() || optval.is_null() {
                return Err(KernelError::InvalidValue);
            }
            let val: i32 = copy_from_user(TUA::from_value(optval.value())).await?;
            if val > 0 {
                sock.set_rcvbuf((val as usize).clamp(4096, 8 * 1024 * 1024));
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
            let ucred = {
                let creds = task.creds.lock_save_irq();
                UCred {
                    pid: task.process.tgid.value() as i32,
                    uid: creds.euid().into(),
                    gid: creds.egid().into(),
                }
            };
            let copy_len = req_len.min(size_of::<UCred>());
            let raw = &as_bytes(&ucred)[..copy_len];
            copy_to_user_slice(raw, optval).await?;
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
            let copy_len = req_len.min(size_of::<i32>());
            let bytes = val.to_ne_bytes();
            copy_to_user_slice(&bytes[..copy_len], optval).await?;
            copy_to_user(optlen_ptr, copy_len as SocketLen).await?;
            Ok(0)
        }
    }
}
