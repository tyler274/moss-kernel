use crate::fs::fops::FileOps;
use crate::fs::open_file::OpenFile;
use crate::memory::uaccess::copy_to_user_slice;
use crate::net::tcp::TcpSocket;
use crate::net::unix::UnixSocket;
use crate::net::{
    AF_INET, AF_NETLINK, AF_UNIX, IPPROTO_TCP, NETLINK_NETFILTER, SOCK_DGRAM, SOCK_RAW,
    SOCK_SEQPACKET, SOCK_STREAM,
};
use crate::process::fd_table::FdFlags;
use crate::sched::syscall_ctx::ProcessCtx;
use alloc::boxed::Box;
use alloc::sync::Arc;
use libkernel::error::KernelError;
use libkernel::fs::OpenFlags;
use libkernel::memory::address::UA;

pub const CLOSE_ON_EXEC: i32 = 0x80000;
pub const NONBLOCK: i32 = 0x800;

pub async fn sys_socket(
    ctx: &ProcessCtx,
    domain: i32,
    type_: i32,
    protocol: i32,
) -> libkernel::error::Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    let close_on_exec = (type_ & CLOSE_ON_EXEC) != 0;
    let nonblock = (type_ & NONBLOCK) != 0;
    // Mask out flags
    let type_ = type_ & !(CLOSE_ON_EXEC | NONBLOCK);
    let new_socket: Box<dyn FileOps> = match (domain, type_, protocol) {
        (AF_INET, SOCK_STREAM, 0) | (AF_INET, SOCK_STREAM, IPPROTO_TCP) => {
            Box::new(TcpSocket::new())
        }
        (AF_UNIX, SOCK_STREAM, _) => Box::new(UnixSocket::new_stream()),
        (AF_UNIX, SOCK_DGRAM, _) => Box::new(UnixSocket::new_datagram()),
        (AF_UNIX, SOCK_SEQPACKET, _) => Box::new(UnixSocket::new_seqpacket()),
        (
            crate::net::wireguard::AF_NETLINK,
            crate::net::wireguard::SOCK_RAW | SOCK_DGRAM,
            crate::net::wireguard::NETLINK_GENERIC,
        ) => Box::new(crate::net::wireguard::GenlWgSocket::new()),
        (AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER) | (AF_NETLINK, SOCK_DGRAM, NETLINK_NETFILTER) => {
            Box::new(crate::net::firewall::NetfilterNetlinkSocket::new())
        }
        _ => return Err(KernelError::AddressFamilyNotSupported),
    };
    let open_flags = if nonblock {
        OpenFlags::O_NONBLOCK
    } else {
        OpenFlags::empty()
    };
    let fd_flags = if close_on_exec {
        FdFlags::CLOEXEC
    } else {
        FdFlags::empty()
    };
    let open_file = OpenFile::new(new_socket, open_flags);
    let fd = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .insert_with_flags(Arc::new(open_file), fd_flags)?;
    Ok(fd.as_raw() as usize)
}

pub async fn sys_socketpair(
    ctx: &ProcessCtx,
    domain: i32,
    type_: i32,
    protocol: i32,
    sv: UA,
) -> libkernel::error::Result<usize> {
    if sv.is_null() {
        return Err(KernelError::Fault);
    }
    let close_on_exec = (type_ & CLOSE_ON_EXEC) != 0;
    let nonblock = (type_ & NONBLOCK) != 0;
    let sock_type = type_ & !(CLOSE_ON_EXEC | NONBLOCK);

    if domain != AF_UNIX || protocol != 0 {
        return Err(KernelError::AddressFamilyNotSupported);
    }

    let (sock_a, sock_b): (Box<dyn FileOps>, Box<dyn FileOps>) = match sock_type {
        SOCK_STREAM => {
            let (a, b) = UnixSocket::new_stream_pair();
            (Box::new(a), Box::new(b))
        }
        SOCK_DGRAM => {
            let (a, b) = UnixSocket::new_datagram_pair();
            (Box::new(a), Box::new(b))
        }
        SOCK_SEQPACKET => {
            let (a, b) = UnixSocket::new_seqpacket_pair();
            (Box::new(a), Box::new(b))
        }
        _ => return Err(KernelError::InvalidValue),
    };

    let open_flags = if nonblock {
        OpenFlags::O_NONBLOCK
    } else {
        OpenFlags::empty()
    };
    let fd_flags = if close_on_exec {
        FdFlags::CLOEXEC
    } else {
        FdFlags::empty()
    };

    let (fd0, fd1) = {
        let mut table = ctx.shared().fd_table.lock_save_irq();
        let fd0 = table.insert_with_flags(Arc::new(OpenFile::new(sock_a, open_flags)), fd_flags)?;
        match table.insert_with_flags(Arc::new(OpenFile::new(sock_b, open_flags)), fd_flags) {
            Ok(fd1) => (fd0, fd1),
            Err(e) => {
                let _ = table.remove(fd0);
                return Err(e);
            }
        }
    };

    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&fd0.as_raw().to_ne_bytes());
    out[4..8].copy_from_slice(&fd1.as_raw().to_ne_bytes());
    if let Err(e) = copy_to_user_slice(&out, sv).await {
        let mut table = ctx.shared().fd_table.lock_save_irq();
        let _ = table.remove(fd0);
        let _ = table.remove(fd1);
        return Err(e);
    }

    Ok(0)
}
