#![forbid(unsafe_code)]
// Netlink socket and smoltcp hook call sites wire in as AF_NETLINK lands.
#![allow(dead_code)]

//! Live stateful firewall adapter wiring [`libkernel_net_fw`] into Moss.
//!
//! Exposes `NETLINK_NETFILTER` (`NFNL_SUBSYS_NFTABLES`) atomic batch control
//! (`NFNL_MSG_BATCH_BEGIN` / `NFNL_MSG_BATCH_END`, `table`/`chain`/`rule`/`set`
//! management) and stateful `rpfilter` + conntrack + Cyrene per-interface
//! packet-filtering hooks (`tailscale0` TCP `6768`, sandbox `veth*` isolation,
//! egress masquerade excluding `tailscale0`).

pub use libkernel_net_fw::*;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;
use async_trait::async_trait;
use core::pin::Pin;
use libkernel::error::{FsError, KernelError, Result};
use libkernel::fs::OpenFlags;
use libkernel::memory::address::UA;
use log::info;

use crate::fs::fops::FileOps;
use crate::fs::open_file::FileCtx;
use crate::memory::uaccess::{copy_from_user_slice, copy_to_user_slice};
use crate::net::sops::{RecvFlags, SendFlags, SocketOps};
use crate::net::{SockAddr, SockAddrNl};
use crate::sync::SpinLock;

/// Address family for netlink sockets (`AF_NETLINK = 16`).
pub const AF_NETLINK: i32 = 16;
/// Netfilter netlink protocol (`NETLINK_NETFILTER = 12`).
pub const NETLINK_NETFILTER: i32 = 12;

/// Live packet-filtering counters accumulated by the kernel firewall hooks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FirewallStats {
    /// Accepted ingress packets.
    pub rx_accepted: u64,
    /// Dropped ingress packets (policy, `rpfilter`, conntrack quota, or malformed).
    pub rx_dropped: u64,
    /// Ingress packets dropped because header parsing failed.
    pub rx_malformed: u64,
    /// Accepted forwarded packets.
    pub fwd_accepted: u64,
    /// Dropped forwarded packets.
    pub fwd_dropped: u64,
    /// Accepted egress/postrouting packets.
    pub tx_accepted: u64,
    /// Dropped egress/postrouting packets.
    pub tx_dropped: u64,
    /// Control-plane `NETLINK_NETFILTER` statistics.
    pub control: ControlStats,
    /// Connection tracking statistics.
    pub conntrack: CtStats,
}

struct LiveFirewall {
    ctrl: NftControlPlane,
    initialized: bool,
    rx_accepted: u64,
    rx_dropped: u64,
    rx_malformed: u64,
    fwd_accepted: u64,
    fwd_dropped: u64,
    tx_accepted: u64,
    tx_dropped: u64,
}

impl LiveFirewall {
    const fn new_const() -> Self {
        Self {
            ctrl: NftControlPlane::new_empty(),
            initialized: false,
            rx_accepted: 0,
            rx_dropped: 0,
            rx_malformed: 0,
            fwd_accepted: 0,
            fwd_dropped: 0,
            tx_accepted: 0,
            tx_dropped: 0,
        }
    }

    fn ensure_init(&mut self) {
        if !self.initialized {
            self.ctrl.init_cyrene_in_place();
            self.initialized = true;
        }
    }
}

// Stored directly in `.bss` so initializing the firewall never stages tens of KiB
// on constrained kernel task stacks (e.g. `arm64`'s 32 KiB stack).
static FIREWALL: SpinLock<LiveFirewall> = SpinLock::new(LiveFirewall::new_const());

fn lock_firewall()
-> libkernel::sync::spinlock::SpinLockIrqGuard<'static, LiveFirewall, crate::arch::ArchImpl> {
    let mut guard = FIREWALL.lock_save_irq();
    guard.ensure_init();
    guard
}

const fn map_control_err(err: ControlError) -> KernelError {
    match err {
        ControlError::Netlink(_) | ControlError::InvalidArg => KernelError::InvalidValue,
        ControlError::NotFound => KernelError::Fs(FsError::NotFound),
        ControlError::AlreadyExists => KernelError::Fs(FsError::AlreadyExists),
        ControlError::Busy => KernelError::InUse,
        ControlError::NoSpace => KernelError::NoSpace,
        ControlError::UnsupportedExpression => KernelError::OpNotSupported,
    }
}

const fn fail_closed_drop(parse_error: Option<PacketError>) -> FirewallDecision {
    FirewallDecision {
        verdict: EvalVerdict::Drop,
        ct_state: CtState::Invalid,
        nat: None,
        dir: CtDir::Original,
        malformed: parse_error.is_some(),
        parse_error,
        rpfilter: RpFilterResult::Pass,
        ct_error: None,
        nat_error: None,
        loop_or_depth_exceeded: false,
    }
}

/// Initializes the global stateful firewall with the default Cyrene policy.
pub fn init_firewall() {
    let fw = lock_firewall();
    let active_tables = fw.ctrl.table_count();
    drop(fw);
    info!(
        "net-fw: stateful nftables firewall ready (tables={active_tables}, tailscale0_tcp={CYRENE_TAILSCALE_TCP_PORT}, rpfilter=strict)"
    );
}

/// Processes a single `NETLINK_NETFILTER` (`NFNL_SUBSYS_NFTABLES` or batch framing)
/// message and returns the encoded `NLMSG_ERROR` reply bytes.
pub fn handle_netlink_msg(msg: &[u8]) -> Result<Vec<u8>> {
    let mut reply = [0u8; NLMSG_ERROR_LEN];
    let res = lock_firewall().ctrl.handle_netlink_msg(msg, &mut reply);
    match res {
        Ok(n) => Ok(reply[..n].to_vec()),
        Err(err) => Err(map_control_err(err)),
    }
}

/// Processes a `NETLINK_NETFILTER` message and always returns the `NLMSG_ERROR`
/// wire frame (errno `0` on success, negative POSIX errno on failure) for socket replies.
pub fn handle_netlink_msg_with_reply(msg: &[u8]) -> Vec<u8> {
    let mut reply = [0u8; NLMSG_ERROR_LEN];
    let _ = lock_firewall().ctrl.handle_netlink_msg(msg, &mut reply);
    reply.to_vec()
}

/// Rolls back any uncommitted `NFNL_MSG_BATCH_BEGIN` transaction (e.g. on socket close).
pub fn abort_netlink_batch() {
    lock_firewall().ctrl.abort_batch();
}

/// Evaluates an ingress IP packet on `in_if` against `Hook::Input` (`rpfilter`,
/// conntrack, and active `nftables` chains). Fails closed to `Drop`.
pub fn filter_ingress(in_if: &str, pkt: &[u8], now_ms: u64) -> FirewallDecision {
    let Some(if_name) = IfName::from_name(in_if) else {
        let mut fw = lock_firewall();
        fw.rx_dropped = fw.rx_dropped.saturating_add(1);
        fw.rx_malformed = fw.rx_malformed.saturating_add(1);
        return fail_closed_drop(Some(PacketError::Truncated));
    };
    let mut fw = lock_firewall();
    let decision =
        fw.ctrl
            .engine
            .process_packet_bytes(Hook::Input, if_name, IfName::EMPTY, pkt, now_ms);
    if decision.malformed {
        fw.rx_malformed = fw.rx_malformed.saturating_add(1);
    }
    if decision.verdict == EvalVerdict::Accept {
        fw.rx_accepted = fw.rx_accepted.saturating_add(1);
    } else {
        fw.rx_dropped = fw.rx_dropped.saturating_add(1);
    }
    decision
}

/// Evaluates a forwarded IP packet from `in_if` to `out_if` against `Hook::Forward`.
pub fn filter_forward(in_if: &str, out_if: &str, pkt: &[u8], now_ms: u64) -> FirewallDecision {
    let (Some(in_name), Some(out_name)) = (IfName::from_name(in_if), IfName::from_name(out_if))
    else {
        let mut fw = lock_firewall();
        fw.fwd_dropped = fw.fwd_dropped.saturating_add(1);
        return fail_closed_drop(Some(PacketError::Truncated));
    };
    let mut fw = lock_firewall();
    let decision =
        fw.ctrl
            .engine
            .process_packet_bytes(Hook::Forward, in_name, out_name, pkt, now_ms);
    if decision.verdict == EvalVerdict::Accept {
        fw.fwd_accepted = fw.fwd_accepted.saturating_add(1);
    } else {
        fw.fwd_dropped = fw.fwd_dropped.saturating_add(1);
    }
    decision
}

/// Evaluates an outbound IP packet on `out_if` against `Hook::Output`.
pub fn filter_egress(out_if: &str, pkt: &[u8], now_ms: u64) -> FirewallDecision {
    let Some(out_name) = IfName::from_name(out_if) else {
        let mut fw = lock_firewall();
        fw.tx_dropped = fw.tx_dropped.saturating_add(1);
        return fail_closed_drop(Some(PacketError::Truncated));
    };
    let mut fw = lock_firewall();
    let decision =
        fw.ctrl
            .engine
            .process_packet_bytes(Hook::Output, IfName::EMPTY, out_name, pkt, now_ms);
    if decision.verdict == EvalVerdict::Accept {
        fw.tx_accepted = fw.tx_accepted.saturating_add(1);
    } else {
        fw.tx_dropped = fw.tx_dropped.saturating_add(1);
    }
    decision
}

/// Evaluates a packet at `Hook::Postrouting` and applies SNAT/masquerade rewriting in place.
pub fn filter_and_rewrite_postrouting(
    in_if: &str,
    out_if: &str,
    pkt: &mut [u8],
    now_ms: u64,
) -> FirewallDecision {
    let (Some(in_name), Some(out_name)) = (IfName::from_name(in_if), IfName::from_name(out_if))
    else {
        let mut fw = lock_firewall();
        fw.tx_dropped = fw.tx_dropped.saturating_add(1);
        return fail_closed_drop(Some(PacketError::Truncated));
    };
    let mut fw = lock_firewall();
    let decision =
        fw.ctrl
            .engine
            .process_and_rewrite(Hook::Postrouting, in_name, out_name, pkt, now_ms);
    if decision.verdict == EvalVerdict::Accept {
        fw.tx_accepted = fw.tx_accepted.saturating_add(1);
    } else {
        fw.tx_dropped = fw.tx_dropped.saturating_add(1);
    }
    decision
}

/// Installs a route entry into the firewall reverse-path filter table.
pub fn configure_route(prefix: IpPrefix, out_if: &str, metric: u32) -> bool {
    let Some(if_name) = IfName::from_name(out_if) else {
        return false;
    };
    lock_firewall().ctrl.engine.routes.add_route(RouteEntry {
        prefix,
        out_if: if_name,
        metric,
    })
}

/// Configures the egress masquerade IP address for `out_if`.
pub fn configure_masquerade(out_if: &str, ip: IpAddr) -> bool {
    let Some(if_name) = IfName::from_name(out_if) else {
        return false;
    };
    lock_firewall().ctrl.engine.masq.set(if_name, ip)
}

/// Updates the active reverse-path filter mode (`Strict`, `Loose`, or `Disabled`).
pub fn set_rpfilter_mode(mode: RpFilterMode) {
    lock_firewall().ctrl.engine.rpfilter_mode = mode;
}

/// Reclaims expired connection tracking entries as of `now_ms`.
pub fn gc_conntrack(now_ms: u64) -> usize {
    lock_firewall().ctrl.engine.conntrack.gc(now_ms)
}

/// Clears all entries from the connection tracking table.
pub fn flush_conntrack() {
    lock_firewall().ctrl.engine.conntrack.flush();
}

/// Returns a consistent snapshot of firewall packet, control-plane, and conntrack statistics.
pub fn stats() -> FirewallStats {
    let fw = lock_firewall();
    FirewallStats {
        rx_accepted: fw.rx_accepted,
        rx_dropped: fw.rx_dropped,
        rx_malformed: fw.rx_malformed,
        fwd_accepted: fw.fwd_accepted,
        fwd_dropped: fw.fwd_dropped,
        tx_accepted: fw.tx_accepted,
        tx_dropped: fw.tx_dropped,
        control: fw.ctrl.stats(),
        conntrack: fw.ctrl.engine.conntrack.stats(),
    }
}

/// `smoltcp` ingress hook: returns `Some(pkt)` only when accepted by `Hook::Input`.
pub fn smoltcp_rx_hook<'a>(in_if: &str, pkt: &'a [u8], now_ms: u64) -> Option<&'a [u8]> {
    (filter_ingress(in_if, pkt, now_ms).verdict == EvalVerdict::Accept).then_some(pkt)
}

/// `smoltcp` egress hook: returns `Some(pkt)` only when accepted by `Hook::Output`.
pub fn smoltcp_tx_hook<'a>(out_if: &str, pkt: &'a [u8], now_ms: u64) -> Option<&'a [u8]> {
    (filter_egress(out_if, pkt, now_ms).verdict == EvalVerdict::Accept).then_some(pkt)
}

/// `smoltcp` postrouting hook: applies SNAT/masquerade rewrite in place and returns
/// `true` iff accepted.
pub fn smoltcp_postrouting_hook(in_if: &str, out_if: &str, pkt: &mut [u8], now_ms: u64) -> bool {
    filter_and_rewrite_postrouting(in_if, out_if, pkt, now_ms).verdict == EvalVerdict::Accept
}

/// Live `AF_NETLINK` (`NETLINK_NETFILTER`) socket wired to [`NftControlPlane`].
///
/// Tracks batch ownership per socket so closing a socket with an uncommitted
/// `NFNL_MSG_BATCH_BEGIN` transaction automatically rolls back staged changes
/// without affecting any other socket's transaction or live conntrack state.
pub struct NetfilterNetlinkSocket {
    bound_pid: SpinLock<u32>,
    bound_groups: SpinLock<u32>,
    batch_owner: bool,
    replies: VecDeque<Vec<u8>>,
}

impl NetfilterNetlinkSocket {
    /// Creates a new unbound `NETLINK_NETFILTER` socket.
    pub fn new() -> Self {
        Self {
            bound_pid: SpinLock::new(0),
            bound_groups: SpinLock::new(0),
            batch_owner: false,
            replies: VecDeque::new(),
        }
    }

    async fn process_send(&mut self, buf: UA, count: usize) -> Result<usize> {
        if !validate_nlmsg_len(count) {
            return Err(KernelError::TooLarge);
        }
        if self.replies.len() >= MAX_PENDING_REPLIES {
            return Err(KernelError::TryAgain);
        }

        let mut msg = vec![0u8; count];
        if count > 0 {
            copy_from_user_slice(buf, &mut msg).await?;
        }

        let mut reply = [0u8; NLMSG_ERROR_LEN];
        let res = lock_firewall().ctrl.handle_netlink_msg(&msg, &mut reply);

        if let Ok(hdr) = NlMsgHdr::parse(&msg) {
            if is_batch_begin(hdr) && res.is_ok() {
                self.batch_owner = true;
            } else if is_batch_end(hdr) && res.is_ok() {
                self.batch_owner = false;
            }
        }

        self.replies.push_back(reply.to_vec());
        Ok(count)
    }

    async fn process_recv(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
    ) -> Result<(usize, Option<SockAddr>)> {
        let Some(reply) = self.replies.pop_front() else {
            let _ = ctx.flags.contains(OpenFlags::O_NONBLOCK);
            return Err(KernelError::TryAgain);
        };
        let to_copy = reply.len().min(count);
        if to_copy > 0 {
            copy_to_user_slice(&reply[..to_copy], buf).await?;
        }
        let kernel_addr = SockAddr::Nl(SockAddrNl {
            family: AF_NETLINK as u16,
            pad: 0,
            pid: 0,
            groups: 0,
        });
        Ok((to_copy, Some(kernel_addr)))
    }
}

impl Default for NetfilterNetlinkSocket {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for NetfilterNetlinkSocket {
    fn drop(&mut self) {
        if self.batch_owner {
            abort_netlink_batch();
            self.batch_owner = false;
        }
    }
}

#[async_trait]
impl SocketOps for NetfilterNetlinkSocket {
    async fn bind(&self, addr: SockAddr) -> Result<()> {
        match addr {
            SockAddr::Nl(nl) => {
                *self.bound_pid.lock_save_irq() = nl.pid;
                *self.bound_groups.lock_save_irq() = nl.groups;
                Ok(())
            }
            _ => Err(KernelError::InvalidValue),
        }
    }

    async fn recv(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        _flags: RecvFlags,
    ) -> Result<(usize, Option<SockAddr>)> {
        self.process_recv(ctx, buf, count).await
    }

    async fn recvfrom(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        _flags: RecvFlags,
        _addr: Option<SockAddr>,
    ) -> Result<(usize, Option<SockAddr>)> {
        self.process_recv(ctx, buf, count).await
    }

    async fn send(
        &mut self,
        _ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        _flags: SendFlags,
    ) -> Result<usize> {
        self.process_send(buf, count).await
    }

    async fn sendto(
        &mut self,
        _ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        _flags: SendFlags,
        addr: SockAddr,
    ) -> Result<usize> {
        if !matches!(addr, SockAddr::Nl(_)) {
            return Err(KernelError::InvalidValue);
        }
        self.process_send(buf, count).await
    }

    fn socket_domain(&self) -> i32 {
        AF_NETLINK
    }

    fn socket_type(&self) -> i32 {
        crate::net::SOCK_RAW
    }

    fn poll_read_ready(
        &self,
    ) -> Pin<Box<dyn core::future::Future<Output = Result<()>> + 'static + Send>> {
        let ready = !self.replies.is_empty();
        Box::pin(async move {
            if ready {
                Ok(())
            } else {
                Err(KernelError::TryAgain)
            }
        })
    }

    fn as_file(self: Box<Self>) -> Box<dyn FileOps> {
        self
    }
}
