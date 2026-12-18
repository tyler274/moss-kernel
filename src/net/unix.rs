use crate::fs::open_file::FileCtx;
use crate::kernel::kpipe::KPipe;
use crate::memory::uaccess::{copy_from_user_slice, copy_to_user_slice};
use crate::net::sops::{RecvFlags, SendFlags};
use crate::net::{SockAddr, SockAddrUn, SocketOps};
use crate::process::fd_table::PassedFd;
use crate::process::thread_group::signal::{InterruptResult, Interruptable};
use crate::sync::{CondVar, OnceLock, SpinLock};
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use async_trait::async_trait;
use core::future::poll_fn;
use core::pin::{Pin, pin};
use core::task::{Poll, Waker};
use futures::FutureExt;
use libkernel::error::{FsError, KernelError, Result};
use libkernel::fs::OpenFlags;
use libkernel::memory::address::UA;
use libkernel::sync::condvar::WakeupType;
use libkernel::sync::waker_set::WakerSet;

struct Message {
    sender: SockAddrUn,
    data: Vec<u8>,
}

struct UnixPipeChannel {
    pipe: KPipe,
    peer_closed: CondVar<bool>,
    rights: SpinLock<VecDeque<Vec<PassedFd>>>,
}

impl UnixPipeChannel {
    fn new() -> Self {
        Self {
            pipe: KPipe::new().expect("KPipe creation failed"),
            peer_closed: CondVar::new(false),
            rights: SpinLock::new(VecDeque::new()),
        }
    }

    fn is_peer_closed(&self) -> bool {
        let mut closed = false;
        self.peer_closed.update(|c| {
            closed = *c;
            WakeupType::None
        });
        closed
    }

    fn mark_peer_closed(&self) {
        self.peer_closed.update(|c| {
            *c = true;
            WakeupType::All
        });
    }
}

struct UnixDgramChannel {
    queue: SpinLock<VecDeque<Message>>,
    wakers: SpinLock<WakerSet>,
    peer_closed: CondVar<bool>,
    rights: SpinLock<VecDeque<Vec<PassedFd>>>,
}

impl UnixDgramChannel {
    fn new() -> Self {
        Self {
            queue: SpinLock::new(VecDeque::new()),
            wakers: SpinLock::new(WakerSet::new()),
            peer_closed: CondVar::new(false),
            rights: SpinLock::new(VecDeque::new()),
        }
    }

    fn mark_peer_closed(&self) {
        self.peer_closed.update(|c| {
            *c = true;
            WakeupType::All
        });
        self.wakers.lock_save_irq().wake_all();
    }
}

#[derive(Clone)]
enum Inbox {
    Pipe(Arc<UnixPipeChannel>),
    Datagram(Arc<UnixDgramChannel>),
}

impl Inbox {
    fn new(socket_type: SocketType) -> Self {
        match socket_type {
            SocketType::Stream | SocketType::SeqPacket => {
                Inbox::Pipe(Arc::new(UnixPipeChannel::new()))
            }
            SocketType::Datagram => Inbox::Datagram(Arc::new(UnixDgramChannel::new())),
        }
    }

    fn mark_peer_closed(&self) {
        match self {
            Inbox::Pipe(ch) => ch.mark_peer_closed(),
            Inbox::Datagram(ch) => ch.mark_peer_closed(),
        }
    }

    fn push_rights(&self, fds: Vec<PassedFd>) {
        if fds.is_empty() {
            return;
        }
        match self {
            Inbox::Pipe(ch) => ch.rights.lock_save_irq().push_back(fds),
            Inbox::Datagram(ch) => ch.rights.lock_save_irq().push_back(fds),
        }
    }

    fn pop_rights(&self) -> Vec<PassedFd> {
        match self {
            Inbox::Pipe(ch) => ch.rights.lock_save_irq().pop_front().unwrap_or_default(),
            Inbox::Datagram(ch) => ch.rights.lock_save_irq().pop_front().unwrap_or_default(),
        }
    }

    async fn send(&self, origin: SockAddrUn, buf: UA, count: usize) -> Result<usize> {
        match self {
            Inbox::Pipe(ch) => ch.pipe.copy_from_user(buf, count).await,
            Inbox::Datagram(ch) => {
                let mut data = vec![0u8; count];
                copy_from_user_slice(buf, &mut data).await?;
                let msg = Message {
                    sender: origin,
                    data,
                };
                ch.queue.lock_save_irq().push_back(msg);
                ch.wakers.lock_save_irq().wake_all();
                Ok(count)
            }
        }
    }

    async fn recv(
        &self,
        buf: UA,
        count: usize,
        nonblock: bool,
    ) -> Result<(usize, Option<SockAddrUn>)> {
        match self {
            Inbox::Pipe(ch) => {
                if nonblock {
                    let n = ch.pipe.try_copy_to_user(buf, count).await?;
                    if n > 0 {
                        return Ok((n, None));
                    }
                    return if ch.is_peer_closed() {
                        Ok((0, None))
                    } else {
                        Err(KernelError::TryAgain)
                    };
                }

                let mut read_fut = pin!(ch.pipe.copy_to_user(buf, count));
                let mut closed_fut = pin!(ch.peer_closed.wait_until(|c| (*c).then_some(())));
                match poll_fn(|cx| {
                    if let Poll::Ready(r) = read_fut.as_mut().poll(cx) {
                        Poll::Ready(r)
                    } else if closed_fut.as_mut().poll(cx).is_ready() {
                        Poll::Ready(Ok(0))
                    } else {
                        Poll::Pending
                    }
                })
                .interruptable()
                .await
                {
                    InterruptResult::Interrupted => Err(KernelError::Interrupted),
                    InterruptResult::Uninterrupted(r) => Ok((r?, None)),
                }
            }
            Inbox::Datagram(ch) => {
                let msg = ch.queue.lock_save_irq().pop_front();
                if let Some(msg) = msg {
                    let n = msg.data.len().min(count);
                    copy_to_user_slice(&msg.data[..n], buf).await?;
                    Ok((n, Some(msg.sender)))
                } else if nonblock {
                    Err(KernelError::TryAgain)
                } else {
                    Ok((0, None))
                }
            }
        }
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        match self {
            Inbox::Pipe(ch) => {
                let ch = ch.clone();
                Box::pin(async move {
                    let mut read_fut = Box::pin(ch.pipe.read_ready().fuse());
                    let mut closed_fut =
                        Box::pin(ch.peer_closed.wait_until(|c| (*c).then_some(())).fuse());
                    futures::select_biased! {
                        _ = read_fut => Ok(()),
                        _ = closed_fut => Ok(()),
                    }
                })
            }
            Inbox::Datagram(ch) => {
                let ch = ch.clone();
                Box::pin(async move {
                    poll_fn(|cx| {
                        let has_msg = !ch.queue.lock_save_irq().is_empty();
                        if has_msg {
                            return Poll::Ready(Ok(()));
                        }
                        let mut closed = false;
                        ch.peer_closed.update(|c| {
                            closed = *c;
                            WakeupType::None
                        });
                        if closed {
                            return Poll::Ready(Ok(()));
                        }
                        ch.wakers.lock_save_irq().register(cx.waker());
                        Poll::Pending
                    })
                    .await
                })
            }
        }
    }
}

/// Registry mapping Unix socket path bytes to endpoint inbox and listening state
struct Endpoint {
    inbox: Inbox,
    listening: bool,
    backlog_max: usize,
    pending: Vec<UnixSocket>,
    /// Wakers for tasks waiting in accept
    waiters: Vec<Waker>,
}

/// Registry mapping Unix socket path bytes to endpoint inbox
static UNIX_ENDPOINTS: OnceLock<SpinLock<BTreeMap<Vec<u8>, Endpoint>>> = OnceLock::new();

fn endpoints() -> &'static SpinLock<BTreeMap<Vec<u8>, Endpoint>> {
    UNIX_ENDPOINTS.get_or_init(|| SpinLock::new(BTreeMap::new()))
}

#[derive(Copy, Clone)]
enum SocketType {
    Stream,
    Datagram,
    SeqPacket,
}

pub struct UnixSocket {
    socket_type: SocketType,
    /// Recv inbox
    inbox: Inbox,
    /// The peer endpoint's inbox
    peer_inbox: SpinLock<Option<Inbox>>,
    local_addr: SpinLock<Option<SockAddrUn>>,
    connected: SpinLock<bool>,
    listening: SpinLock<bool>,
    backlog: SpinLock<usize>,
    // Shutdown state
    rd_shutdown: SpinLock<bool>,
    wr_shutdown: SpinLock<bool>,
    // Socket options
    passcred: bool,
    sndbuf: usize,
    rcvbuf: usize,
}

impl Drop for UnixSocket {
    fn drop(&mut self) {
        if let Some(peer) = self.peer_inbox.lock_save_irq().as_ref() {
            peer.mark_peer_closed();
        }
    }
}

impl UnixSocket {
    fn new(socket_type: SocketType) -> Self {
        UnixSocket {
            socket_type,
            inbox: Inbox::new(socket_type),
            peer_inbox: SpinLock::new(None),
            local_addr: SpinLock::new(None),
            connected: SpinLock::new(false),
            listening: SpinLock::new(false),
            backlog: SpinLock::new(0),
            rd_shutdown: SpinLock::new(false),
            wr_shutdown: SpinLock::new(false),
            passcred: false,
            sndbuf: 212_992,
            rcvbuf: 212_992,
        }
    }

    pub fn new_stream() -> Self {
        Self::new(SocketType::Stream)
    }
    pub fn new_datagram() -> Self {
        Self::new(SocketType::Datagram)
    }
    pub fn new_seqpacket() -> Self {
        Self::new(SocketType::SeqPacket)
    }

    fn new_pair_with_type(socket_type: SocketType) -> (Self, Self) {
        let a = Self::new(socket_type);
        let b = Self::new(socket_type);
        *a.peer_inbox.lock_save_irq() = Some(b.inbox.clone());
        *b.peer_inbox.lock_save_irq() = Some(a.inbox.clone());
        *a.connected.lock_save_irq() = true;
        *b.connected.lock_save_irq() = true;
        (a, b)
    }

    pub fn new_stream_pair() -> (Self, Self) {
        Self::new_pair_with_type(SocketType::Stream)
    }

    pub fn new_datagram_pair() -> (Self, Self) {
        Self::new_pair_with_type(SocketType::Datagram)
    }

    pub fn new_seqpacket_pair() -> (Self, Self) {
        Self::new_pair_with_type(SocketType::SeqPacket)
    }

    fn path_bytes(saun: &crate::net::SockAddrUn) -> Option<Vec<u8>> {
        // Unix path is a sun_path-like fixed-size buffer which may be null-terminated
        let mut end = saun.path.len();
        for (i, b) in saun.path.iter().enumerate() {
            if *b == 0 {
                end = i;
                break;
            }
        }
        if end == 0 {
            None
        } else {
            Some(saun.path[..end].to_vec())
        }
    }
}

#[async_trait]
impl SocketOps for UnixSocket {
    async fn bind(&self, addr: SockAddr) -> Result<()> {
        match addr {
            SockAddr::Un(saun) => {
                let Some(path) = UnixSocket::path_bytes(&saun) else {
                    return Err(KernelError::InvalidValue);
                };
                // Register endpoint; if already exists, return error
                let mut reg = endpoints().lock_save_irq();
                if reg.contains_key(&path) {
                    return Err(KernelError::InvalidValue);
                }
                reg.insert(
                    path,
                    Endpoint {
                        inbox: self.inbox.clone(),
                        listening: false,
                        backlog_max: 4096,
                        pending: Vec::new(),
                        waiters: Vec::new(),
                    },
                );
                *self.local_addr.lock_save_irq() = Some(saun);
                Ok(())
            }
            _ => Err(KernelError::InvalidValue),
        }
    }

    async fn connect(&self, addr: SockAddr) -> Result<()> {
        match addr {
            SockAddr::Un(saun) => {
                let Some(path) = UnixSocket::path_bytes(&saun) else {
                    return Err(KernelError::InvalidValue);
                };
                let mut reg = endpoints().lock_save_irq();
                let Some(ep) = reg.get_mut(&path) else {
                    return Err(KernelError::Fs(FsError::NotFound));
                };
                if ep.listening {
                    if ep.pending.len() >= ep.backlog_max {
                        return Err(KernelError::TryAgain);
                    }
                    let server_sock = UnixSocket::new(SocketType::Stream);
                    // For accepted sockets, local address matches the listening path (Linux getsockname).
                    *server_sock.local_addr.lock_save_irq() = Some(saun);
                    *server_sock.peer_inbox.lock_save_irq() = Some(self.inbox.clone());
                    *server_sock.connected.lock_save_irq() = true;

                    // Client links to accepted socket inbox.
                    *self.peer_inbox.lock_save_irq() = Some(server_sock.inbox.clone());
                    *self.connected.lock_save_irq() = true;

                    ep.pending.push(server_sock);
                    // Wake all waiters (accept + epoll)
                    for w in ep.waiters.drain(..) {
                        w.wake();
                    }
                    Ok(())
                } else {
                    // Non-listening endpoint: treat as datagram or pre-bound stream endpoint
                    *self.peer_inbox.lock_save_irq() = Some(ep.inbox.clone());
                    *self.connected.lock_save_irq() = true;
                    Ok(())
                }
            }
            _ => Err(KernelError::InvalidValue),
        }
    }

    async fn listen(&self, mut backlog: i32) -> Result<()> {
        match self.socket_type {
            SocketType::Stream | SocketType::SeqPacket => {}
            SocketType::Datagram => return Err(KernelError::NotSupported),
        }
        if backlog <= 0 {
            backlog = 4096;
        }
        let Some(saun) = &*self.local_addr.lock_save_irq() else {
            return Err(KernelError::InvalidValue);
        };
        let Some(path) = UnixSocket::path_bytes(saun) else {
            return Err(KernelError::InvalidValue);
        };
        let mut reg = endpoints().lock_save_irq();
        let Some(ep) = reg.get_mut(&path) else {
            return Err(KernelError::InvalidValue);
        };
        ep.listening = true;
        ep.backlog_max = backlog as usize;
        *self.listening.lock_save_irq() = true;
        *self.backlog.lock_save_irq() = backlog as usize;
        Ok(())
    }

    async fn accept(&self) -> Result<(Box<dyn SocketOps>, SockAddr)> {
        {
            if !*self.listening.lock_save_irq() {
                return Err(KernelError::InvalidValue);
            }
        }
        let path_vec: Vec<u8> = {
            let guard = self.local_addr.lock_save_irq();
            let Some(saun) = &*guard else {
                return Err(KernelError::InvalidValue);
            };
            let Some(pv) = UnixSocket::path_bytes(saun) else {
                return Err(KernelError::InvalidValue);
            };
            pv
        };

        let sock = poll_fn(|cx| {
            let mut reg = endpoints().lock_save_irq();
            let Some(ep) = reg.get_mut(&path_vec) else {
                return Poll::Ready(Err(KernelError::InvalidValue));
            };
            // Linux accept dequeues in FIFO order.
            if !ep.pending.is_empty() {
                let sock = ep.pending.remove(0);
                Poll::Ready(Ok(sock))
            } else {
                ep.waiters.push(cx.waker().clone());
                Poll::Pending
            }
        })
        .await?;

        let peer_addr = {
            let guard = sock.local_addr.lock_save_irq();
            let Some(saun) = &*guard else {
                return Err(KernelError::InvalidValue);
            };
            SockAddr::Un(*saun)
        };

        Ok((Box::new(sock), peer_addr))
    }

    async fn recv(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        flags: RecvFlags,
    ) -> Result<(usize, Option<SockAddr>)> {
        if count == 0 {
            return Ok((0, None));
        }
        if *self.rd_shutdown.lock_save_irq() {
            return Ok((0, None));
        }
        let nonblock =
            ctx.flags.contains(OpenFlags::O_NONBLOCK) || flags.contains(RecvFlags::MSG_DONTWAIT);
        self.inbox
            .recv(buf, count, nonblock)
            .await
            .map(|(n, peer)| {
                let peer_addr = peer.map(SockAddr::Un);
                (n, peer_addr)
            })
    }

    async fn recvfrom(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        flags: RecvFlags,
        _addr: Option<SockAddr>,
    ) -> Result<(usize, Option<SockAddr>)> {
        let n = self.recv(ctx, buf, count, flags).await?;
        Ok(n)
    }

    async fn send(
        &mut self,
        _ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        _flags: SendFlags,
    ) -> Result<usize> {
        if count == 0 {
            return Ok(0);
        }
        if *self.wr_shutdown.lock_save_irq() {
            return Err(KernelError::BrokenPipe);
        }
        match self.socket_type {
            SocketType::Stream | SocketType::SeqPacket => {
                if !*self.connected.lock_save_irq() {
                    return Err(KernelError::InvalidValue);
                }
            }
            SocketType::Datagram => {}
        }
        let Some(peer) = self.peer_inbox.lock_save_irq().clone() else {
            return Err(KernelError::InvalidValue);
        };
        let local_addr = {
            self.local_addr.lock_save_irq().unwrap_or(SockAddrUn {
                family: crate::net::AF_UNIX as u16,
                path: [0; 108],
            })
        };
        peer.send(local_addr, buf, count).await
    }

    async fn sendto(
        &mut self,
        _ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        _flags: SendFlags,
        addr: SockAddr,
    ) -> Result<usize> {
        let peer_inbox = match addr {
            SockAddr::Un(saun) => {
                let Some(path) = UnixSocket::path_bytes(&saun) else {
                    return Err(KernelError::InvalidValue);
                };
                let reg = endpoints().lock_save_irq();
                let Some(ep) = reg.get(&path) else {
                    return Err(KernelError::Fs(FsError::NotFound));
                };
                ep.inbox.clone()
            }
            _ => return Err(KernelError::InvalidValue),
        };
        let local_addr = {
            self.local_addr.lock_save_irq().unwrap_or(SockAddrUn {
                family: crate::net::AF_UNIX as u16,
                path: [0; 108],
            })
        };
        peer_inbox.send(local_addr, buf, count).await
    }

    async fn shutdown(&self, how: crate::net::ShutdownHow) -> Result<()> {
        match how {
            crate::net::ShutdownHow::Read => {
                *self.rd_shutdown.lock_save_irq() = true;
            }
            crate::net::ShutdownHow::Write => {
                *self.wr_shutdown.lock_save_irq() = true;
                if let Some(peer) = self.peer_inbox.lock_save_irq().as_ref() {
                    peer.mark_peer_closed();
                }
            }
            crate::net::ShutdownHow::ReadWrite => {
                *self.rd_shutdown.lock_save_irq() = true;
                *self.wr_shutdown.lock_save_irq() = true;
                if let Some(peer) = self.peer_inbox.lock_save_irq().as_ref() {
                    peer.mark_peer_closed();
                }
            }
        }
        Ok(())
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        if *self.listening.lock_save_irq() {
            let path_vec = self
                .local_addr
                .lock_save_irq()
                .as_ref()
                .and_then(UnixSocket::path_bytes);
            if let Some(path_vec) = path_vec {
                return Box::pin(async move {
                    poll_fn(|cx| {
                        let mut reg = endpoints().lock_save_irq();
                        let Some(ep) = reg.get_mut(&path_vec) else {
                            return Poll::Ready(Ok(()));
                        };
                        if !ep.pending.is_empty() {
                            Poll::Ready(Ok(()))
                        } else {
                            ep.waiters.push(cx.waker().clone());
                            Poll::Pending
                        }
                    })
                    .await
                });
            }
        }
        self.inbox.poll_read_ready()
    }

    fn send_rights(&mut self, rights: Vec<PassedFd>) -> Result<()> {
        if *self.wr_shutdown.lock_save_irq() {
            return Err(KernelError::BrokenPipe);
        }
        let Some(peer) = self.peer_inbox.lock_save_irq().clone() else {
            return Err(KernelError::InvalidValue);
        };
        peer.push_rights(rights);
        Ok(())
    }

    fn recv_rights(&mut self) -> Vec<PassedFd> {
        self.inbox.pop_rights()
    }

    fn socket_domain(&self) -> i32 {
        crate::net::AF_UNIX
    }

    fn socket_type(&self) -> i32 {
        match self.socket_type {
            SocketType::Stream => crate::net::SOCK_STREAM,
            SocketType::Datagram => crate::net::SOCK_DGRAM,
            SocketType::SeqPacket => crate::net::SOCK_SEQPACKET,
        }
    }

    fn is_listening(&self) -> bool {
        *self.listening.lock_save_irq()
    }

    fn passcred(&self) -> bool {
        self.passcred
    }

    fn set_passcred(&mut self, enabled: bool) {
        self.passcred = enabled;
    }

    fn sndbuf(&self) -> usize {
        self.sndbuf
    }

    fn set_sndbuf(&mut self, size: usize) {
        self.sndbuf = size;
    }

    fn rcvbuf(&self) -> usize {
        self.rcvbuf
    }

    fn set_rcvbuf(&mut self, size: usize) {
        self.rcvbuf = size;
    }

    fn as_file(self: Box<Self>) -> Box<dyn crate::fs::fops::FileOps> {
        self
    }
}
