//! Pure-safe `AF_UNIX` path parsing, datagram queueing, endpoint registry,
//! backlog accounting, and shutdown state machine.
//!
//! No `KPipe`, `uaccess`, or async executor dependencies live here; the kernel
//! facade layers those primitives onto [`UnixEndpointTable`] and
//! [`UnixDgramQueue`].

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};

/// Default listen backlog when callers pass `backlog <= 0`.
pub const DEFAULT_UNIX_BACKLOG: usize = 4096;
/// Default `SO_SNDBUF` / `SO_RCVBUF` size for Unix sockets.
pub const DEFAULT_UNIX_BUF_SIZE: usize = 212_992;

/// Unix domain socket flavor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnixSocketType {
    /// Byte-stream socket (`SOCK_STREAM`).
    Stream,
    /// Unreliable message-boundary socket (`SOCK_DGRAM`).
    Datagram,
    /// Reliable sequenced message socket (`SOCK_SEQPACKET`).
    SeqPacket,
}

impl UnixSocketType {
    /// Returns whether this socket type supports `listen(2)` / `accept(2)`.
    #[must_use]
    pub const fn supports_listen(self) -> bool {
        matches!(self, Self::Stream | Self::SeqPacket)
    }

    /// Returns whether `send(2)` requires a connected state.
    #[must_use]
    pub const fn requires_connect_on_send(self) -> bool {
        matches!(self, Self::Stream | Self::SeqPacket)
    }
}

/// Pure-safe errors returned by `AF_UNIX` registry and state operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnixError {
    /// Empty path, already-bound path, or invalid socket state.
    InvalidValue,
    /// Target endpoint was not found.
    NotFound,
    /// Listening backlog is full.
    TryAgain,
    /// Operation not supported for this socket type.
    NotSupported,
}

/// Extracts the NUL-terminated path slice from a `sun_path` byte array.
/// Returns `None` if the path starts with NUL (empty).
#[must_use]
pub fn extract_unix_path(sun_path: &[u8]) -> Option<Vec<u8>> {
    let mut end = sun_path.len();
    for (i, b) in sun_path.iter().enumerate() {
        if *b == 0 {
            end = i;
            break;
        }
    }
    if end == 0 {
        None
    } else {
        Some(sun_path[..end].to_vec())
    }
}

/// Normalizes a `listen(2)` backlog parameter.
#[must_use]
pub const fn normalize_backlog(backlog: i32) -> usize {
    if backlog <= 0 {
        DEFAULT_UNIX_BACKLOG
    } else {
        backlog as usize
    }
}

/// One queued `AF_UNIX` datagram with sender address bytes and payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnixDatagram<A> {
    /// Sender socket address.
    pub sender: A,
    /// Raw datagram payload bytes.
    pub data: Vec<u8>,
}

/// FIFO datagram queue with peer-closed flag.
pub struct UnixDgramQueue<A> {
    queue: VecDeque<UnixDatagram<A>>,
    peer_closed: bool,
}

impl<A> Default for UnixDgramQueue<A> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A> UnixDgramQueue<A> {
    /// Creates an empty open datagram queue.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            peer_closed: false,
        }
    }

    /// Enqueues a datagram.
    pub fn push(&mut self, sender: A, data: Vec<u8>) {
        self.queue.push_back(UnixDatagram { sender, data });
    }

    /// Dequeues the oldest datagram.
    pub fn pop(&mut self) -> Option<UnixDatagram<A>> {
        self.queue.pop_front()
    }

    /// Returns whether no datagrams are queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Marks the peer closed.
    pub fn mark_peer_closed(&mut self) {
        self.peer_closed = true;
    }

    /// Returns whether the peer has closed.
    #[must_use]
    pub const fn is_peer_closed(&self) -> bool {
        self.peer_closed
    }
}

/// Shutdown bit-state for a Unix socket endpoint.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnixShutdownState {
    /// Read half shut down (`SHUT_RD` / `SHUT_RDWR`).
    pub read: bool,
    /// Write half shut down (`SHUT_WR` / `SHUT_RDWR`).
    pub write: bool,
}

impl UnixShutdownState {
    /// Marks read side shut down.
    pub fn shutdown_read(&mut self) {
        self.read = true;
    }

    /// Marks write side shut down.
    pub fn shutdown_write(&mut self) {
        self.write = true;
    }

    /// Marks both sides shut down.
    pub fn shutdown_both(&mut self) {
        self.read = true;
        self.write = true;
    }
}

/// Bound `AF_UNIX` endpoint entry storing its inbox handle, backlog, and accept queue.
pub struct UnixEndpoint<I, S, W> {
    /// Inbox handle of the bound socket.
    pub inbox: I,
    /// Whether `listen(2)` has been called on this endpoint.
    pub listening: bool,
    /// Maximum queued pending connections.
    pub backlog_max: usize,
    /// Pending server-side sockets waiting for `accept(2)`.
    pub pending: VecDeque<S>,
    /// Wakers awaiting incoming connections.
    pub waiters: Vec<W>,
}

/// Pure-safe registry mapping Unix socket path bytes to [`UnixEndpoint`] records.
pub struct UnixEndpointTable<I, S, W> {
    endpoints: BTreeMap<Vec<u8>, UnixEndpoint<I, S, W>>,
}

impl<I, S, W> Default for UnixEndpointTable<I, S, W> {
    fn default() -> Self {
        Self::new()
    }
}

impl<I, S, W> UnixEndpointTable<I, S, W> {
    /// Creates an empty endpoint table.
    #[must_use]
    pub fn new() -> Self {
        Self {
            endpoints: BTreeMap::new(),
        }
    }

    /// Binds `path` to `inbox`; rejects duplicate bindings.
    pub fn bind(&mut self, path: Vec<u8>, inbox: I) -> Result<(), UnixError> {
        if path.is_empty() || self.endpoints.contains_key(&path) {
            return Err(UnixError::InvalidValue);
        }
        self.endpoints.insert(
            path,
            UnixEndpoint {
                inbox,
                listening: false,
                backlog_max: DEFAULT_UNIX_BACKLOG,
                pending: VecDeque::new(),
                waiters: Vec::new(),
            },
        );
        Ok(())
    }

    /// Transitions a bound endpoint into listening mode with normalized backlog.
    pub fn listen(&mut self, path: &[u8], backlog: i32) -> Result<usize, UnixError> {
        let ep = self
            .endpoints
            .get_mut(path)
            .ok_or(UnixError::InvalidValue)?;
        let cap = normalize_backlog(backlog);
        ep.listening = true;
        ep.backlog_max = cap;
        Ok(cap)
    }

    /// Returns a shared reference to a bound endpoint.
    #[must_use]
    pub fn get(&self, path: &[u8]) -> Option<&UnixEndpoint<I, S, W>> {
        self.endpoints.get(path)
    }

    /// Returns a mutable reference to a bound endpoint.
    pub fn get_mut(&mut self, path: &[u8]) -> Option<&mut UnixEndpoint<I, S, W>> {
        self.endpoints.get_mut(path)
    }

    /// Queues an accepted server-side socket if under backlog, returning waiters to wake.
    pub fn enqueue_pending(&mut self, path: &[u8], sock: S) -> Result<Vec<W>, UnixError> {
        let ep = self.endpoints.get_mut(path).ok_or(UnixError::NotFound)?;
        if !ep.listening {
            return Err(UnixError::InvalidValue);
        }
        if ep.pending.len() >= ep.backlog_max {
            return Err(UnixError::TryAgain);
        }
        ep.pending.push_back(sock);
        Ok(core::mem::take(&mut ep.waiters))
    }

    /// Dequeues the oldest pending connection in FIFO order.
    pub fn dequeue_pending(&mut self, path: &[u8]) -> Result<Option<S>, UnixError> {
        let ep = self
            .endpoints
            .get_mut(path)
            .ok_or(UnixError::InvalidValue)?;
        Ok(ep.pending.pop_front())
    }

    /// Registers a waiter on a bound endpoint.
    pub fn push_waiter(&mut self, path: &[u8], waker: W) -> Result<(), UnixError> {
        let ep = self
            .endpoints
            .get_mut(path)
            .ok_or(UnixError::InvalidValue)?;
        ep.waiters.push(waker);
        Ok(())
    }

    /// Number of currently bound endpoints.
    #[must_use]
    pub fn len(&self) -> usize {
        self.endpoints.len()
    }

    /// Returns whether no endpoints are bound.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_extraction_and_socket_type_rules() {
        assert_eq!(
            extract_unix_path(b"/tmp/s\0garbage"),
            Some(b"/tmp/s".to_vec())
        );
        assert_eq!(extract_unix_path(b"\0ignored"), None);
        assert_eq!(extract_unix_path(b"no-nul"), Some(b"no-nul".to_vec()));
        assert!(UnixSocketType::Stream.supports_listen());
        assert!(UnixSocketType::SeqPacket.supports_listen());
        assert!(!UnixSocketType::Datagram.supports_listen());
        assert!(!UnixSocketType::Datagram.requires_connect_on_send());
        assert_eq!(normalize_backlog(0), DEFAULT_UNIX_BACKLOG);
        assert_eq!(normalize_backlog(-5), DEFAULT_UNIX_BACKLOG);
        assert_eq!(normalize_backlog(16), 16);
    }

    #[test]
    fn endpoint_table_bind_listen_backlog_and_fifo_accept() {
        let mut table: UnixEndpointTable<u32, u32, u32> = UnixEndpointTable::new();
        table.bind(b"/run/a".to_vec(), 1).unwrap();
        assert_eq!(
            table.bind(b"/run/a".to_vec(), 2),
            Err(UnixError::InvalidValue)
        );
        assert_eq!(table.bind(Vec::new(), 3), Err(UnixError::InvalidValue));
        assert_eq!(table.listen(b"/run/a", 2), Ok(2));

        table.push_waiter(b"/run/a", 99).unwrap();
        let w = table.enqueue_pending(b"/run/a", 10).unwrap();
        assert_eq!(w, alloc::vec![99]);
        table.enqueue_pending(b"/run/a", 20).unwrap();
        assert_eq!(
            table.enqueue_pending(b"/run/a", 30),
            Err(UnixError::TryAgain)
        );
        assert_eq!(table.dequeue_pending(b"/run/a"), Ok(Some(10)));
        assert_eq!(table.dequeue_pending(b"/run/a"), Ok(Some(20)));
        assert_eq!(table.dequeue_pending(b"/run/a"), Ok(None));
    }

    #[test]
    fn dgram_queue_and_shutdown_state() {
        let mut q = UnixDgramQueue::new();
        q.push(1u32, b"hello".to_vec());
        q.push(2u32, b"world".to_vec());
        assert_eq!(
            q.pop(),
            Some(UnixDatagram {
                sender: 1,
                data: b"hello".to_vec()
            })
        );
        q.mark_peer_closed();
        assert!(q.is_peer_closed());
        let mut sd = UnixShutdownState::default();
        sd.shutdown_read();
        assert!(sd.read && !sd.write);
        sd.shutdown_write();
        assert!(sd.read && sd.write);
    }
}
