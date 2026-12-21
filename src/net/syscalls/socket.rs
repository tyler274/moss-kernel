use crate::fs::fops::FileOps;
use crate::fs::open_file::OpenFile;
use crate::memory::uaccess::copy_to_user_slice;
use crate::net::tcp::TcpSocket;
use crate::net::unix::UnixSocket;
use crate::net::{AF_NETLINK, NETLINK_NETFILTER, SOCK_DGRAM, SOCK_RAW};
use crate::process::fd_table::FdFlags;
use crate::sched::syscall_ctx::ProcessCtx;
use alloc::boxed::Box;
use alloc::sync::Arc;
use libkernel::error::KernelError;
use libkernel::fs::OpenFlags;
use libkernel::memory::address::UA;
use libkernel_socket_desc::{
    SocketKind, SocketPlanError, UnixPairKind, decode_socket_request, decode_socketpair_request,
    encode_socketpair_fds,
};

fn map_sock_err(err: SocketPlanError) -> KernelError {
    match err {
        SocketPlanError::AddressFamilyNotSupported => KernelError::AddressFamilyNotSupported,
        SocketPlanError::InvalidValue => KernelError::InvalidValue,
        SocketPlanError::Fault => KernelError::Fault,
    }
}

pub async fn sys_socket(
    ctx: &ProcessCtx,
    domain: i32,
    type_: i32,
    protocol: i32,
) -> libkernel::error::Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    let (new_socket, cloexec, nonblock): (Box<dyn FileOps>, bool, bool) =
        match decode_socket_request(domain, type_, protocol) {
            Ok(plan) => {
                let sock: Box<dyn FileOps> = match plan.kind {
                    SocketKind::InetStream => Box::new(TcpSocket::new()),
                    SocketKind::UnixStream => Box::new(UnixSocket::new_stream()),
                    SocketKind::UnixDgram => Box::new(UnixSocket::new_datagram()),
                    SocketKind::UnixSeqpacket => Box::new(UnixSocket::new_seqpacket()),
                };
                (sock, plan.cloexec, plan.nonblock)
            }
            Err(SocketPlanError::AddressFamilyNotSupported) => {
                let cloexec = (type_ & libkernel_socket_desc::CLOSE_ON_EXEC) != 0;
                let nonblock = (type_ & libkernel_socket_desc::NONBLOCK) != 0;
                let sock_type = type_
                    & !(libkernel_socket_desc::CLOSE_ON_EXEC | libkernel_socket_desc::NONBLOCK);
                let sock: Box<dyn FileOps> = match (domain, sock_type, protocol) {
                    (
                        crate::net::wireguard::AF_NETLINK,
                        crate::net::wireguard::SOCK_RAW | SOCK_DGRAM,
                        crate::net::wireguard::NETLINK_GENERIC,
                    ) => Box::new(crate::net::wireguard::GenlWgSocket::new()),
                    (
                        AF_NETLINK,
                        SOCK_RAW | SOCK_DGRAM,
                        libkernel_rdma::rdma_core::NETLINK_RDMA,
                    ) => Box::new(crate::drivers::chrdev::uverbs::RdmaNetlinkSocket::new()),
                    (AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER)
                    | (AF_NETLINK, SOCK_DGRAM, NETLINK_NETFILTER) => {
                        Box::new(crate::net::firewall::NetfilterNetlinkSocket::new())
                    }
                    _ => return Err(KernelError::AddressFamilyNotSupported),
                };
                (sock, cloexec, nonblock)
            }
            Err(err) => return Err(map_sock_err(err)),
        };
    let open_flags = if nonblock {
        OpenFlags::O_NONBLOCK
    } else {
        OpenFlags::empty()
    };
    let fd_flags = if cloexec {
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
    let plan =
        decode_socketpair_request(sv.is_null(), domain, type_, protocol).map_err(map_sock_err)?;

    let (sock_a, sock_b): (Box<dyn FileOps>, Box<dyn FileOps>) = match plan.kind {
        UnixPairKind::Stream => {
            let (a, b) = UnixSocket::new_stream_pair();
            (Box::new(a), Box::new(b))
        }
        UnixPairKind::Dgram => {
            let (a, b) = UnixSocket::new_datagram_pair();
            (Box::new(a), Box::new(b))
        }
        UnixPairKind::Seqpacket => {
            let (a, b) = UnixSocket::new_seqpacket_pair();
            (Box::new(a), Box::new(b))
        }
    };

    let open_flags = if plan.nonblock {
        OpenFlags::O_NONBLOCK
    } else {
        OpenFlags::empty()
    };
    let fd_flags = if plan.cloexec {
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

    let out = encode_socketpair_fds(fd0.as_raw(), fd1.as_raw());
    if let Err(e) = copy_to_user_slice(&out, sv).await {
        let mut table = ctx.shared().fd_table.lock_save_irq();
        let _ = table.remove(fd0);
        let _ = table.remove(fd1);
        return Err(e);
    }

    Ok(0)
}
