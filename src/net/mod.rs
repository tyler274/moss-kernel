pub mod firewall;
pub mod rtl8126;
mod sops;
pub mod syscalls;
mod tcp;
mod unix;
pub mod wireguard;

use crate::drivers::timer::now;
use crate::memory::uaccess::{copy_from_user, copy_from_user_slice};
use crate::sync::OnceLock;
use crate::sync::SpinLock;
use alloc::vec;
use alloc::vec::Vec;
use core::net::Ipv4Addr;
use libkernel::error::KernelError;
use libkernel::memory::address::UA;
use libkernel::pod::{Pod, as_bytes};
use libkernel::sync::waker_set::WakerSet;
use smoltcp::iface::SocketSet;
use smoltcp::wire::{IpAddress, IpEndpoint};
pub use sops::SocketOps;

static SOCKETS: OnceLock<SpinLock<SocketSet>> = OnceLock::new();

fn sockets() -> &'static SpinLock<SocketSet<'static>> {
    SOCKETS.get_or_init(|| SpinLock::new(SocketSet::new(vec![])))
}

// static INTERFACE: OnceLock<SpinLock<EthernetInterface<OurDevice>>> = OnceLock::new();

static SOCKET_WAIT_QUEUE: OnceLock<SpinLock<WakerSet>> = OnceLock::new();

fn socket_wait_queue() -> &'static SpinLock<WakerSet> {
    SOCKET_WAIT_QUEUE.get_or_init(|| SpinLock::new(WakerSet::new()))
}

pub const AF_UNIX: i32 = 1;
pub const AF_INET: i32 = 2;
pub const AF_NETLINK: i32 = 16;
pub const SOCK_STREAM: i32 = 1;
pub const SOCK_DGRAM: i32 = 2;
pub const SOCK_RAW: i32 = 3;
pub const SOCK_SEQPACKET: i32 = 5;
pub const IPPROTO_TCP: i32 = 6;
#[expect(dead_code)]
pub const IPPROTO_UDP: i32 = 17;
pub const NETLINK_NETFILTER: i32 = 12;

// TODO: Needs to be u32
pub type SocketLen = usize;

#[repr(i32)]
pub enum ShutdownHow {
    Read = 0,
    Write = 1,
    ReadWrite = 2,
}

impl TryFrom<i32> for ShutdownHow {
    type Error = KernelError;
    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(ShutdownHow::Read),
            1 => Ok(ShutdownHow::Write),
            2 => Ok(ShutdownHow::ReadWrite),
            _ => Err(KernelError::InvalidValue),
        }
    }
}

#[non_exhaustive]
#[derive(Debug, Clone)]
pub enum SockAddr {
    In(SockAddrIn),
    Un(SockAddrUn),
    Nl(SockAddrNl),
}

impl SockAddr {
    pub fn len(&self) -> SocketLen {
        match self {
            SockAddr::In(_) => size_of::<SockAddrIn>(),
            SockAddr::Un(_) => size_of::<SockAddrUn>(),
            SockAddr::Nl(_) => size_of::<SockAddrNl>(),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            SockAddr::In(sain) => as_bytes(sain).to_vec(),
            SockAddr::Un(saun) => as_bytes(saun).to_vec(),
            SockAddr::Nl(sanl) => as_bytes(sanl).to_vec(),
        }
    }
}

#[derive(Copy, Clone, Debug, Pod)]
#[pod(crate = libkernel)]
#[repr(C)]
pub struct SockAddrNl {
    pub family: u16,
    pub pad: u16,
    pub pid: u32,
    pub groups: u32,
}

#[derive(Copy, Clone, Debug, Pod)]
#[pod(crate = libkernel)]
#[repr(C, packed)]
pub struct SockAddrIn {
    family: u16,
    port: [u8; 2],
    addr: [u8; 4],
    zero: [u8; 8],
}

#[derive(Copy, Clone, Debug, Pod)]
#[pod(crate = libkernel)]
#[repr(C, packed)]
pub struct SockAddrUn {
    family: u16,
    path: [u8; 108],
}

crate::impl_user_copyable_pod!(SockAddrIn, SockAddrUn, SockAddrNl);

impl TryFrom<SockAddr> for IpEndpoint {
    type Error = KernelError;
    fn try_from(sockaddr: SockAddr) -> Result<IpEndpoint, KernelError> {
        match sockaddr {
            SockAddr::In(SockAddrIn { port, addr, .. }) => Ok(IpEndpoint {
                port: u16::from_be_bytes(port),
                addr: IpAddress::Ipv4(Ipv4Addr::from(addr)),
            }),
            _ => Err(KernelError::InvalidValue),
        }
    }
}

impl From<IpEndpoint> for SockAddr {
    fn from(endpoint: IpEndpoint) -> SockAddr {
        SockAddr::In(SockAddrIn {
            family: AF_INET as u16,
            port: endpoint.port.to_be_bytes(),
            addr: match endpoint.addr {
                IpAddress::Ipv4(addr) => addr.octets(),
                _ => unimplemented!(),
            },
            zero: [0; 8],
        })
    }
}

pub fn process_packets() {
    let _ = sockets().lock_save_irq();
    let _ = now();
    let uptime_ms = crate::drivers::timer::uptime().as_millis() as u64;
    let _ = firewall::gc_conntrack(uptime_ms);
    socket_wait_queue().lock_save_irq().wake_all();
}

/// Filters an inbound IP packet through the live firewall before handing it to `smoltcp`.
#[allow(dead_code)]
pub fn filter_rx_packet<'a>(in_if: &str, pkt: &'a [u8]) -> Option<&'a [u8]> {
    let uptime_ms = crate::drivers::timer::uptime().as_millis() as u64;
    firewall::smoltcp_rx_hook(in_if, pkt, uptime_ms)
}

/// Filters an outbound IP packet through the live firewall before transmitting from `smoltcp`.
#[allow(dead_code)]
pub fn filter_tx_packet<'a>(out_if: &str, pkt: &'a [u8]) -> Option<&'a [u8]> {
    let uptime_ms = crate::drivers::timer::uptime().as_millis() as u64;
    firewall::smoltcp_tx_hook(out_if, pkt, uptime_ms)
}

pub async fn parse_sockaddr(uaddr: UA, len: SocketLen) -> Result<SockAddr, KernelError> {
    use crate::memory::uaccess::try_copy_from_user;
    use libkernel::memory::address::TUA;

    // Need at least a family field
    if len < size_of::<u16>() {
        return Err(KernelError::InvalidValue);
    }

    let family: u16 = copy_from_user(TUA::from_value(uaddr.value())).await?;

    match family as i32 {
        AF_INET => {
            if len < size_of::<SockAddrIn>() {
                return Err(KernelError::InvalidValue);
            }
            let sain: SockAddrIn = try_copy_from_user(uaddr.cast())?;
            Ok(SockAddr::In(sain))
        }
        AF_UNIX => {
            let path_len = len - size_of::<u16>() * 2;
            if path_len > 108 {
                return Err(KernelError::InvalidValue);
            }
            let mut path = [0u8; 108];
            copy_from_user_slice(uaddr.add_bytes(size_of::<u16>()), &mut path[..path_len]).await?;
            // print str of path
            let saun: SockAddrUn = SockAddrUn { family, path };
            Ok(SockAddr::Un(saun))
        }
        AF_NETLINK => {
            if len < size_of::<SockAddrNl>() {
                return Err(KernelError::InvalidValue);
            }
            let sanl: SockAddrNl = try_copy_from_user(uaddr.cast())?;
            Ok(SockAddr::Nl(sanl))
        }
        _ => Err(KernelError::AddressFamilyNotSupported),
    }
}
