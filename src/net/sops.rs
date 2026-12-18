use crate::fs::fops::FileOps;
use crate::fs::open_file::FileCtx;
use crate::net::{ShutdownHow, SockAddr};
use crate::process::fd_table::PassedFd;
use alloc::{boxed::Box, vec::Vec};
use async_trait::async_trait;
use bitflags::bitflags;
use core::pin::Pin;
use libkernel::error::KernelError;
use libkernel::memory::address::UA;

bitflags! {
    #[derive(Copy, Clone)]
    pub struct SendFlags: u32 {
        const MSG_CONFIRM = 0x800;
        const MSG_DONT_ROUTE = 0x4;
        const MSG_DONT_WAIT = 0x40;
        const MSG_EOR = 0x80;
        const MSG_MORE = 0x8000;
        const MSG_NO_SIGNAL = 0x4000;
        const MSG_OOB = 0x1;
    }
}

bitflags! {
    #[derive(Copy, Clone)]
    pub struct RecvFlags: u32 {
        // TODO: rest of flags
        const MSG_DONTWAIT = 0x40;
    }
}

#[async_trait]
pub trait SocketOps: Send + Sync {
    async fn bind(&self, _addr: SockAddr) -> libkernel::error::Result<()> {
        Err(KernelError::NotSupported)
    }

    async fn connect(&self, _addr: SockAddr) -> libkernel::error::Result<()> {
        Err(KernelError::NotSupported)
    }

    async fn listen(&self, _backlog: i32) -> libkernel::error::Result<()> {
        Err(KernelError::NotSupported)
    }

    async fn accept(&self) -> libkernel::error::Result<(Box<dyn SocketOps>, SockAddr)> {
        Err(KernelError::NotSupported)
    }

    async fn recv(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        flags: RecvFlags,
    ) -> libkernel::error::Result<(usize, Option<SockAddr>)>;
    async fn recvfrom(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        flags: RecvFlags,
        addr: Option<SockAddr>,
    ) -> libkernel::error::Result<(usize, Option<SockAddr>)>;
    async fn send(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        flags: SendFlags,
    ) -> libkernel::error::Result<usize>;
    async fn sendto(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        flags: SendFlags,
        addr: SockAddr,
    ) -> libkernel::error::Result<usize>;

    async fn shutdown(&self, _how: ShutdownHow) -> libkernel::error::Result<()> {
        Err(KernelError::NotSupported)
    }

    fn socket_domain(&self) -> i32 {
        crate::net::AF_INET
    }

    fn socket_type(&self) -> i32 {
        crate::net::SOCK_STREAM
    }

    fn is_listening(&self) -> bool {
        false
    }

    fn passcred(&self) -> bool {
        false
    }

    fn set_passcred(&mut self, _enabled: bool) {}

    fn sndbuf(&self) -> usize {
        212_992
    }

    fn set_sndbuf(&mut self, _size: usize) {}

    fn rcvbuf(&self) -> usize {
        212_992
    }

    fn set_rcvbuf(&mut self, _size: usize) {}

    fn poll_read_ready(
        &self,
    ) -> Pin<Box<dyn Future<Output = libkernel::error::Result<()>> + 'static + Send>> {
        Box::pin(async { Err(KernelError::NotSupported) })
    }

    fn poll_write_ready(
        &self,
    ) -> Pin<Box<dyn Future<Output = libkernel::error::Result<()>> + 'static + Send>> {
        Box::pin(async { Ok(()) })
    }

    fn send_rights(&mut self, _rights: Vec<PassedFd>) -> libkernel::error::Result<()> {
        Err(KernelError::NotSupported)
    }

    fn recv_rights(&mut self) -> Vec<PassedFd> {
        Vec::new()
    }

    fn as_file(self: Box<Self>) -> Box<dyn FileOps>;
}

#[async_trait]
impl<T> FileOps for T
where
    T: SocketOps,
{
    fn poll_read_ready(
        &self,
    ) -> Pin<Box<dyn Future<Output = libkernel::error::Result<()>> + 'static + Send>> {
        SocketOps::poll_read_ready(self)
    }

    fn poll_write_ready(
        &self,
    ) -> Pin<Box<dyn Future<Output = libkernel::error::Result<()>> + 'static + Send>> {
        SocketOps::poll_write_ready(self)
    }
    async fn read(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
    ) -> libkernel::error::Result<usize> {
        self.recv(ctx, buf, count, RecvFlags::empty())
            .await
            .map(|(len, _)| len)
    }

    async fn readat(
        &mut self,
        _buf: UA,
        _count: usize,
        _offset: u64,
    ) -> libkernel::error::Result<usize> {
        Err(KernelError::NotSupported)
    }

    async fn write(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
    ) -> libkernel::error::Result<usize> {
        self.send(ctx, buf, count, SendFlags::empty()).await
    }

    async fn writeat(
        &mut self,
        _buf: UA,
        _count: usize,
        _offset: u64,
    ) -> libkernel::error::Result<usize> {
        Err(KernelError::NotSupported)
    }

    fn as_socket(&mut self) -> Option<&mut dyn SocketOps> {
        Some(self)
    }
}
