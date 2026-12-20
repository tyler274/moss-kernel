//! `RT-M3` quota-bounded 5-tuple connection tracking state machine.

use crate::nat::{CtDir, NatBinding};
use crate::packet::{FiveTuple, IpAddr, L4Proto, ParsedPacket, TcpFlags};

/// High-level connection tracking state matched by firewall rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtState {
    /// First packet of a new flow.
    New,
    /// Packet belongs to a flow that has seen traffic in both directions.
    Established,
    /// Packet is related to an existing flow (e.g., ICMP error for a tracked flow).
    Related,
    /// Malformed, illegal flag combination, or out-of-window state.
    Invalid,
    /// Connection tracking bypassed or disabled for this packet.
    Untracked,
}

impl CtState {
    /// Returns the bitmask representing this state (`1 << variant`).
    #[inline]
    pub const fn bit(self) -> u8 {
        match self {
            Self::New => 1 << 0,
            Self::Established => 1 << 1,
            Self::Related => 1 << 2,
            Self::Invalid => 1 << 3,
            Self::Untracked => 1 << 4,
        }
    }
}

/// Bitmask of [`CtState`] values for rule matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CtStateMask(pub u8);

impl CtStateMask {
    /// Matches `New`.
    pub const NEW: Self = Self(CtState::New.bit());
    /// Matches `Established`.
    pub const ESTABLISHED: Self = Self(CtState::Established.bit());
    /// Matches `Related`.
    pub const RELATED: Self = Self(CtState::Related.bit());
    /// Matches `Invalid`.
    pub const INVALID: Self = Self(CtState::Invalid.bit());
    /// Matches `Established | Related`.
    pub const ESTABLISHED_RELATED: Self = Self(CtState::Established.bit() | CtState::Related.bit());

    /// Combines two masks via bitwise OR.
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` if `state` is matched by this mask.
    #[inline]
    pub const fn matches(self, state: CtState) -> bool {
        (self.0 & state.bit()) != 0
    }
}

/// TCP connection tracking protocol state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    /// Initial empty state.
    None,
    /// Initiator sent `SYN`.
    SynSent,
    /// Responder replied with `SYN|ACK`.
    SynRecv,
    /// Three-way handshake completed.
    Established,
    /// Active close initiated (`FIN` seen).
    FinWait,
    /// Peer acknowledged `FIN`.
    CloseWait,
    /// Waiting for final `ACK` of peer `FIN`.
    LastAck,
    /// Closing grace period.
    TimeWait,
    /// Connection reset or closed.
    Close,
}

/// UDP connection tracking protocol state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpState {
    /// Only original direction observed.
    New,
    /// Reply observed in reverse direction.
    SeenReply,
    /// Bidirectional flow assured.
    Assured,
}

/// ICMP/ICMPv6 connection tracking protocol state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcmpState {
    /// Echo request or initial message observed.
    New,
    /// Echo reply observed.
    Replied,
    /// Expired/closed.
    Closed,
}

/// Per-protocol conntrack state union.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtoState {
    /// TCP state.
    Tcp(TcpState),
    /// UDP state.
    Udp(UdpState),
    /// ICMP/ICMPv6 state.
    Icmp(IcmpState),
    /// Generic IP protocol state (`bool` = reply seen).
    Other {
        /// True once a reply packet has been observed.
        seen_reply: bool,
    },
}

impl ProtoState {
    /// Returns `true` if this entry represents a half-open TCP SYN flow.
    #[inline]
    pub const fn is_half_open_syn(self) -> bool {
        matches!(self, Self::Tcp(TcpState::SynSent | TcpState::SynRecv))
    }

    /// Returns `true` if this entry is closed/reset and safe to reclaim immediately.
    #[inline]
    pub const fn is_closed(self) -> bool {
        matches!(
            self,
            Self::Tcp(TcpState::Close) | Self::Icmp(IcmpState::Closed)
        )
    }
}

/// Errors returned by conntrack insertion/update operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtError {
    /// Global `max_entries` or table capacity reached with no evictable entries.
    TableFull,
    /// Per-source-IP quota (`max_per_src_ip`) exceeded.
    SrcQuotaExceeded,
    /// Half-open TCP SYN flood quota (`max_tcp_syn`) exceeded.
    SynQuotaExceeded,
    /// Packet is malformed or carries illegal protocol flags.
    InvalidPacket,
}

/// Resource and timeout quotas enforcing `RT-M3` bounded memory and DoS resilience.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtQuota {
    /// Hard cap on total concurrent entries (clamped to table const capacity `CAP`).
    pub max_entries: usize,
    /// Maximum concurrent entries sharing the same original source IP.
    pub max_per_src_ip: usize,
    /// Maximum concurrent half-open TCP `SYN_SENT`/`SYN_RECV` entries.
    pub max_tcp_syn: usize,
    /// If `true`, oldest unassured entries may be evicted when full to admit new flows.
    pub evict_unassured_first: bool,
    /// Timeout for half-open TCP connections (ms).
    pub tcp_syn_timeout_ms: u64,
    /// Timeout for established TCP connections (ms).
    pub tcp_established_timeout_ms: u64,
    /// Timeout for `FIN_WAIT`/`CLOSE_WAIT`/`LAST_ACK`/`TIME_WAIT` (ms).
    pub tcp_closing_timeout_ms: u64,
    /// Timeout for unreplied UDP flows (ms).
    pub udp_new_timeout_ms: u64,
    /// Timeout for assured UDP flows (ms).
    pub udp_assured_timeout_ms: u64,
    /// Timeout for ICMP/ICMPv6 flows (ms).
    pub icmp_timeout_ms: u64,
}

impl Default for CtQuota {
    fn default() -> Self {
        Self {
            max_entries: 1024,
            max_per_src_ip: 64,
            max_tcp_syn: 128,
            evict_unassured_first: true,
            tcp_syn_timeout_ms: 30_000,
            tcp_established_timeout_ms: 300_000,
            tcp_closing_timeout_ms: 60_000,
            udp_new_timeout_ms: 30_000,
            udp_assured_timeout_ms: 120_000,
            icmp_timeout_ms: 30_000,
        }
    }
}

/// Active connection tracking table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtEntry {
    /// Original (initiator -> responder) 5-tuple.
    pub orig_tuple: FiveTuple,
    /// Expected reply (responder -> initiator) 5-tuple (accounts for NAT).
    pub reply_tuple: FiveTuple,
    /// Per-protocol state machine value.
    pub proto_state: ProtoState,
    /// Current high-level conntrack classification.
    pub ct_state: CtState,
    /// Optional NAT translation binding attached to this flow.
    pub nat: Option<NatBinding>,
    /// Timestamp when entry was created (ms).
    pub created_ms: u64,
    /// Timestamp of most recent matched packet (ms).
    pub last_seen_ms: u64,
    /// Active inactivity timeout from `last_seen_ms` (ms).
    pub timeout_ms: u64,
    /// Packet counter in original direction.
    pub packets_orig: u64,
    /// Packet counter in reply direction.
    pub packets_reply: u64,
    /// Byte counter in original direction.
    pub bytes_orig: u64,
    /// Byte counter in reply direction.
    pub bytes_reply: u64,
    /// True once bidirectional traffic is confirmed.
    pub assured: bool,
}

impl CtEntry {
    /// Returns `true` if the entry has expired at `now_ms`.
    #[inline]
    pub const fn is_expired(&self, now_ms: u64) -> bool {
        self.proto_state.is_closed() || now_ms >= self.last_seen_ms.saturating_add(self.timeout_ms)
    }
}

/// Operational counters for conntrack observability and quota auditing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CtStats {
    /// Total lookup calls.
    pub lookups: u64,
    /// Total lookup hits.
    pub hits: u64,
    /// Total new entries inserted.
    pub inserts: u64,
    /// Entries reclaimed due to timeout or close.
    pub evictions_expired: u64,
    /// Unassured entries evicted under table pressure.
    pub evictions_unassured: u64,
    /// Packets dropped due to global table saturation.
    pub drops_table_full: u64,
    /// Packets dropped due to per-source-IP quota.
    pub drops_src_quota: u64,
    /// Packets dropped due to half-open TCP SYN quota.
    pub drops_syn_quota: u64,
    /// Packets classified as `CtState::Invalid`.
    pub invalid_packets: u64,
}

/// Result of inspecting a packet against [`ConntrackTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtLookup {
    /// Slot index within the conntrack table (if tracked).
    pub index: Option<usize>,
    /// Classified conntrack state.
    pub state: CtState,
    /// Flow direction relative to the creating packet.
    pub dir: CtDir,
    /// Associated NAT binding, if present.
    pub nat: Option<NatBinding>,
}

/// Fixed-capacity `RT-M3` quota-bounded 5-tuple connection tracking table.
#[derive(Debug, Clone)]
pub struct ConntrackTable<const CAP: usize> {
    slots: [Option<CtEntry>; CAP],
    len: usize,
    quota: CtQuota,
    stats: CtStats,
}

impl<const CAP: usize> ConntrackTable<CAP> {
    /// Creates an empty conntrack table enforcing `quota`.
    pub const fn new(quota: CtQuota) -> Self {
        Self {
            slots: [None; CAP],
            len: 0,
            quota,
            stats: CtStats {
                lookups: 0,
                hits: 0,
                inserts: 0,
                evictions_expired: 0,
                evictions_unassured: 0,
                drops_table_full: 0,
                drops_src_quota: 0,
                drops_syn_quota: 0,
                invalid_packets: 0,
            },
        }
    }

    /// Returns the effective maximum number of active entries (`min(CAP, quota.max_entries)`).
    #[inline]
    pub const fn effective_max(&self) -> usize {
        if self.quota.max_entries < CAP {
            self.quota.max_entries
        } else {
            CAP
        }
    }

    /// Returns the current number of active entries.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no active entries are present.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the configured quota.
    #[inline]
    pub const fn quota(&self) -> CtQuota {
        self.quota
    }

    /// Returns current operational statistics.
    #[inline]
    pub const fn stats(&self) -> CtStats {
        self.stats
    }

    /// Returns a reference to the entry at `index`, if occupied.
    #[inline]
    pub fn get(&self, index: usize) -> Option<&CtEntry> {
        self.slots.get(index).and_then(|s| s.as_ref())
    }

    /// Removes all entries from the table.
    pub fn flush(&mut self) {
        let mut i = 0;
        while i < CAP {
            self.slots[i] = None;
            i += 1;
        }
        self.len = 0;
    }

    /// Attaches a NAT binding and updated reply tuple to an existing tracked entry.
    pub fn attach_nat(
        &mut self,
        index: usize,
        binding: NatBinding,
        reply_tuple: FiveTuple,
    ) -> bool {
        if let Some(Some(entry)) = self.slots.get_mut(index) {
            entry.nat = Some(binding);
            entry.reply_tuple = reply_tuple;
            true
        } else {
            false
        }
    }

    /// Reclaims all entries expired at `now_ms`. Returns the number evicted.
    pub fn gc(&mut self, now_ms: u64) -> usize {
        let mut reclaimed = 0usize;
        let mut i = 0;
        while i < CAP {
            if let Some(entry) = self.slots[i]
                && entry.is_expired(now_ms)
            {
                self.slots[i] = None;
                self.len = self.len.saturating_sub(1);
                self.stats.evictions_expired += 1;
                reclaimed += 1;
            }
            i += 1;
        }
        reclaimed
    }

    /// Counts active entries matching `src_ip` as their original source address.
    pub fn count_by_src(&self, src_ip: IpAddr) -> usize {
        let mut count = 0usize;
        let mut i = 0;
        while i < CAP {
            if let Some(entry) = self.slots[i]
                && entry.orig_tuple.src_ip == src_ip
            {
                count += 1;
            }
            i += 1;
        }
        count
    }

    /// Counts active half-open TCP SYN entries.
    pub fn count_half_open_syn(&self) -> usize {
        let mut count = 0usize;
        let mut i = 0;
        while i < CAP {
            if let Some(entry) = self.slots[i]
                && entry.proto_state.is_half_open_syn()
            {
                count += 1;
            }
            i += 1;
        }
        count
    }

    /// Performs a read-only lookup for `tuple`, ignoring expired entries.
    pub fn lookup(&mut self, tuple: FiveTuple, now_ms: u64) -> Option<(usize, CtDir, CtState)> {
        self.stats.lookups += 1;
        let mut i = 0;
        while i < CAP {
            if let Some(entry) = self.slots[i] {
                if entry.is_expired(now_ms) {
                    i += 1;
                    continue;
                }
                if entry.orig_tuple == tuple {
                    self.stats.hits += 1;
                    return Some((i, CtDir::Original, entry.ct_state));
                }
                if entry.reply_tuple == tuple {
                    self.stats.hits += 1;
                    return Some((i, CtDir::Reply, entry.ct_state));
                }
            }
            i += 1;
        }
        None
    }

    /// Classifies `pkt` against existing entries without inserting a new entry.
    pub fn classify(&mut self, pkt: &ParsedPacket, now_ms: u64) -> CtLookup {
        if pkt.proto == L4Proto::Tcp && pkt.tcp_flags.is_invalid_combo() {
            self.stats.invalid_packets += 1;
            return CtLookup {
                index: None,
                state: CtState::Invalid,
                dir: CtDir::Original,
                nat: None,
            };
        }
        let tuple = pkt.tuple();
        if let Some((idx, dir, _state)) = self.lookup(tuple, now_ms)
            && let Some(entry) = self.slots[idx]
        {
            let next_state = match (entry.proto_state, dir) {
                (ProtoState::Tcp(ts), _) => {
                    let next_ts = transition_tcp(ts, pkt.tcp_flags, dir);
                    match next_ts {
                        None => CtState::Invalid,
                        Some(TcpState::SynSent) => CtState::New,
                        Some(TcpState::SynRecv) => CtState::Established,
                        Some(TcpState::Established)
                        | Some(TcpState::FinWait)
                        | Some(TcpState::CloseWait)
                        | Some(TcpState::LastAck)
                        | Some(TcpState::TimeWait) => CtState::Established,
                        Some(TcpState::Close) => CtState::Established,
                        Some(TcpState::None) => CtState::New,
                    }
                }
                (ProtoState::Udp(_), CtDir::Reply) => CtState::Established,
                (ProtoState::Udp(UdpState::New), CtDir::Original) => CtState::New,
                (ProtoState::Udp(_), CtDir::Original) => CtState::Established,
                (ProtoState::Icmp(_), CtDir::Reply) => CtState::Established,
                (ProtoState::Icmp(IcmpState::New), CtDir::Original) => CtState::New,
                (ProtoState::Icmp(_), CtDir::Original) => CtState::Established,
                (ProtoState::Other { .. }, CtDir::Reply) => CtState::Established,
                (ProtoState::Other { seen_reply }, CtDir::Original) => {
                    if seen_reply {
                        CtState::Established
                    } else {
                        CtState::New
                    }
                }
            };
            return CtLookup {
                index: Some(idx),
                state: next_state,
                dir,
                nat: entry.nat,
            };
        }

        // TCP non-SYN packet with no existing conntrack entry is invalid.
        if pkt.proto == L4Proto::Tcp
            && (!pkt.tcp_flags.contains(TcpFlags::SYN) || pkt.tcp_flags.contains(TcpFlags::ACK))
        {
            self.stats.invalid_packets += 1;
            return CtLookup {
                index: None,
                state: CtState::Invalid,
                dir: CtDir::Original,
                nat: None,
            };
        }

        CtLookup {
            index: None,
            state: CtState::New,
            dir: CtDir::Original,
            nat: None,
        }
    }

    /// Commits a packet observation after the firewall has accepted it: either updates
    /// the matched entry or inserts a new quota-checked entry.
    pub fn track_accepted(
        &mut self,
        pkt: &ParsedPacket,
        now_ms: u64,
        nat: Option<NatBinding>,
        custom_reply_tuple: Option<FiveTuple>,
    ) -> Result<CtLookup, CtError> {
        if pkt.proto == L4Proto::Tcp && pkt.tcp_flags.is_invalid_combo() {
            self.stats.invalid_packets += 1;
            return Err(CtError::InvalidPacket);
        }

        let tuple = pkt.tuple();
        if let Some((idx, dir, _)) = self.lookup(tuple, now_ms) {
            return self.update_entry(idx, pkt, dir, now_ms);
        }

        // Reject orphan non-SYN TCP packets.
        if pkt.proto == L4Proto::Tcp
            && (!pkt.tcp_flags.contains(TcpFlags::SYN) || pkt.tcp_flags.contains(TcpFlags::ACK))
        {
            self.stats.invalid_packets += 1;
            return Err(CtError::InvalidPacket);
        }

        self.insert_new(pkt, now_ms, nat, custom_reply_tuple)
    }

    fn update_entry(
        &mut self,
        idx: usize,
        pkt: &ParsedPacket,
        dir: CtDir,
        now_ms: u64,
    ) -> Result<CtLookup, CtError> {
        let quota = self.quota;
        let entry = match self.slots[idx].as_mut() {
            Some(e) => e,
            None => return Err(CtError::InvalidPacket),
        };

        let (next_proto, next_ct, next_timeout, now_assured) = match entry.proto_state {
            ProtoState::Tcp(ts) => {
                let next_ts = transition_tcp(ts, pkt.tcp_flags, dir).ok_or_else(|| {
                    self.stats.invalid_packets += 1;
                    CtError::InvalidPacket
                })?;
                let (ct, timeout, assured) = match next_ts {
                    TcpState::None | TcpState::SynSent => {
                        (CtState::New, quota.tcp_syn_timeout_ms, false)
                    }
                    TcpState::SynRecv => (CtState::Established, quota.tcp_syn_timeout_ms, false),
                    TcpState::Established => {
                        (CtState::Established, quota.tcp_established_timeout_ms, true)
                    }
                    TcpState::FinWait
                    | TcpState::CloseWait
                    | TcpState::LastAck
                    | TcpState::TimeWait => {
                        (CtState::Established, quota.tcp_closing_timeout_ms, true)
                    }
                    TcpState::Close => (CtState::Established, 0, entry.assured),
                };
                (ProtoState::Tcp(next_ts), ct, timeout, assured)
            }
            ProtoState::Udp(us) => {
                let next_us = match (us, dir) {
                    (UdpState::New, CtDir::Reply) => UdpState::SeenReply,
                    (UdpState::SeenReply, _) => UdpState::Assured,
                    (UdpState::Assured, _) => UdpState::Assured,
                    (UdpState::New, CtDir::Original) => UdpState::New,
                };
                let (ct, timeout, assured) = match next_us {
                    UdpState::New => (CtState::New, quota.udp_new_timeout_ms, false),
                    UdpState::SeenReply => (CtState::Established, quota.udp_new_timeout_ms, false),
                    UdpState::Assured => (CtState::Established, quota.udp_assured_timeout_ms, true),
                };
                (ProtoState::Udp(next_us), ct, timeout, assured)
            }
            ProtoState::Icmp(is) => {
                let next_is = match (is, dir) {
                    (IcmpState::New, CtDir::Reply) => IcmpState::Replied,
                    (other, _) => other,
                };
                let assured = next_is == IcmpState::Replied;
                let ct = if assured {
                    CtState::Established
                } else {
                    CtState::New
                };
                (
                    ProtoState::Icmp(next_is),
                    ct,
                    quota.icmp_timeout_ms,
                    assured,
                )
            }
            ProtoState::Other { seen_reply } => {
                let sr = seen_reply || dir == CtDir::Reply;
                let ct = if sr {
                    CtState::Established
                } else {
                    CtState::New
                };
                (
                    ProtoState::Other { seen_reply: sr },
                    ct,
                    quota.udp_new_timeout_ms,
                    sr,
                )
            }
        };

        entry.proto_state = next_proto;
        entry.ct_state = next_ct;
        entry.last_seen_ms = now_ms;
        entry.timeout_ms = next_timeout;
        entry.assured = entry.assured || now_assured;
        match dir {
            CtDir::Original => {
                entry.packets_orig = entry.packets_orig.saturating_add(1);
                entry.bytes_orig = entry.bytes_orig.saturating_add(pkt.total_len as u64);
            }
            CtDir::Reply => {
                entry.packets_reply = entry.packets_reply.saturating_add(1);
                entry.bytes_reply = entry.bytes_reply.saturating_add(pkt.total_len as u64);
            }
        }
        let nat = entry.nat;

        if next_proto.is_closed() {
            self.slots[idx] = None;
            self.len = self.len.saturating_sub(1);
            self.stats.evictions_expired += 1;
            return Ok(CtLookup {
                index: None,
                state: next_ct,
                dir,
                nat,
            });
        }

        Ok(CtLookup {
            index: Some(idx),
            state: next_ct,
            dir,
            nat,
        })
    }

    fn insert_new(
        &mut self,
        pkt: &ParsedPacket,
        now_ms: u64,
        nat: Option<NatBinding>,
        custom_reply_tuple: Option<FiveTuple>,
    ) -> Result<CtLookup, CtError> {
        let max_entries = self.effective_max();
        if max_entries == 0 {
            self.stats.drops_table_full += 1;
            return Err(CtError::TableFull);
        }

        // First reclaim expired entries if at capacity.
        if self.len >= max_entries {
            self.gc(now_ms);
        }

        // Per-source-IP quota check.
        if self.count_by_src(pkt.src_ip) >= self.quota.max_per_src_ip {
            self.stats.drops_src_quota += 1;
            return Err(CtError::SrcQuotaExceeded);
        }

        // Half-open TCP SYN quota check.
        let is_tcp_syn = pkt.proto == L4Proto::Tcp && pkt.tcp_flags.contains(TcpFlags::SYN);
        if is_tcp_syn && self.count_half_open_syn() >= self.quota.max_tcp_syn {
            self.stats.drops_syn_quota += 1;
            return Err(CtError::SynQuotaExceeded);
        }

        // If still full, optionally evict oldest unassured entry.
        if self.len >= max_entries
            && (!self.quota.evict_unassured_first || !self.evict_oldest_unassured())
        {
            self.stats.drops_table_full += 1;
            return Err(CtError::TableFull);
        }

        let free_idx = match self.find_free_slot() {
            Some(i) => i,
            None => {
                self.stats.drops_table_full += 1;
                return Err(CtError::TableFull);
            }
        };

        let (proto_state, timeout_ms) = match pkt.proto {
            L4Proto::Tcp => (
                ProtoState::Tcp(TcpState::SynSent),
                self.quota.tcp_syn_timeout_ms,
            ),
            L4Proto::Udp => (
                ProtoState::Udp(UdpState::New),
                self.quota.udp_new_timeout_ms,
            ),
            L4Proto::Icmp | L4Proto::Icmpv6 => {
                (ProtoState::Icmp(IcmpState::New), self.quota.icmp_timeout_ms)
            }
            L4Proto::Other(_) => (
                ProtoState::Other { seen_reply: false },
                self.quota.udp_new_timeout_ms,
            ),
        };

        let orig_tuple = pkt.tuple();
        let reply_tuple = custom_reply_tuple.unwrap_or_else(|| orig_tuple.reversed());

        self.slots[free_idx] = Some(CtEntry {
            orig_tuple,
            reply_tuple,
            proto_state,
            ct_state: CtState::New,
            nat,
            created_ms: now_ms,
            last_seen_ms: now_ms,
            timeout_ms,
            packets_orig: 1,
            packets_reply: 0,
            bytes_orig: pkt.total_len as u64,
            bytes_reply: 0,
            assured: false,
        });
        self.len += 1;
        self.stats.inserts += 1;

        Ok(CtLookup {
            index: Some(free_idx),
            state: CtState::New,
            dir: CtDir::Original,
            nat,
        })
    }

    fn evict_oldest_unassured(&mut self) -> bool {
        let mut best_idx: Option<usize> = None;
        let mut best_ts = u64::MAX;
        let mut i = 0;
        while i < CAP {
            if let Some(entry) = self.slots[i]
                && !entry.assured
                && entry.last_seen_ms < best_ts
            {
                best_ts = entry.last_seen_ms;
                best_idx = Some(i);
            }
            i += 1;
        }
        if let Some(idx) = best_idx {
            self.slots[idx] = None;
            self.len = self.len.saturating_sub(1);
            self.stats.evictions_unassured += 1;
            true
        } else {
            false
        }
    }

    fn find_free_slot(&self) -> Option<usize> {
        let mut i = 0;
        while i < CAP {
            if self.slots[i].is_none() {
                return Some(i);
            }
            i += 1;
        }
        None
    }
}

/// Pure TCP conntrack state transition function.
///
/// Returns `None` on invalid flag transitions (fail closed to `CtState::Invalid`).
pub const fn transition_tcp(state: TcpState, flags: TcpFlags, dir: CtDir) -> Option<TcpState> {
    if flags.is_invalid_combo() {
        return None;
    }
    if flags.contains(TcpFlags::RST) {
        return Some(TcpState::Close);
    }
    let syn = flags.contains(TcpFlags::SYN);
    let ack = flags.contains(TcpFlags::ACK);
    let fin = flags.contains(TcpFlags::FIN);

    match (state, dir) {
        (TcpState::None, CtDir::Original) => {
            if syn && !ack {
                Some(TcpState::SynSent)
            } else {
                None
            }
        }
        (TcpState::SynSent, CtDir::Original) => {
            if syn && !ack {
                Some(TcpState::SynSent)
            } else {
                None
            }
        }
        (TcpState::SynSent, CtDir::Reply) => {
            if syn && ack {
                Some(TcpState::SynRecv)
            } else {
                None
            }
        }
        (TcpState::SynRecv, CtDir::Original) => {
            if ack && !syn {
                if fin {
                    Some(TcpState::FinWait)
                } else {
                    Some(TcpState::Established)
                }
            } else {
                None
            }
        }
        (TcpState::SynRecv, CtDir::Reply) => {
            if syn && ack {
                Some(TcpState::SynRecv)
            } else {
                None
            }
        }
        (TcpState::Established, _) => {
            if fin {
                Some(TcpState::FinWait)
            } else if syn && !ack {
                None
            } else {
                Some(TcpState::Established)
            }
        }
        (TcpState::FinWait, _) => {
            if fin {
                Some(TcpState::CloseWait)
            } else if ack {
                Some(TcpState::FinWait)
            } else {
                None
            }
        }
        (TcpState::CloseWait, _) => {
            if fin {
                Some(TcpState::LastAck)
            } else if ack {
                Some(TcpState::TimeWait)
            } else {
                None
            }
        }
        (TcpState::LastAck, _) => {
            if ack {
                Some(TcpState::TimeWait)
            } else {
                None
            }
        }
        (TcpState::TimeWait, _) => Some(TcpState::TimeWait),
        (TcpState::Close, _) => Some(TcpState::Close),
        (TcpState::None, CtDir::Reply) => None,
    }
}
