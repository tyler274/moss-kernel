//! Malformed-safe Layer 3 / Layer 4 packet parsing and address primitives.

/// Maximum interface name length matching Linux `IFNAMSIZ`.
pub const IFNAMSIZ: usize = 16;

/// Maximum IPv6 extension headers skipped before failing closed.
pub const MAX_IPV6_EXT_HDRS: usize = 8;

/// Errors returned when parsing an untrusted IP packet buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketError {
    /// Buffer is shorter than required for the header or declared length.
    Truncated,
    /// IP version nibble is neither `4` nor `6`.
    InvalidVersion,
    /// IPv4 Internet Header Length is less than 5 (20 bytes) or exceeds buffer.
    InvalidIhl,
    /// Declared total/payload length is inconsistent with headers or buffer.
    LengthMismatch,
    /// TCP data offset is less than 5 (20 bytes) or exceeds packet bounds.
    InvalidTcpDataOffset,
    /// UDP length is less than 8 bytes or exceeds packet bounds.
    InvalidUdpLength,
    /// Too many IPv6 extension headers were encountered.
    TooManyExtHeaders,
    /// Unrecognized or unsupported network state during parsing.
    UnsupportedProtocol,
}

/// IPv4 or IPv6 address.
#[derive(Debug, Clone, Copy, Eq)]
pub enum IpAddr {
    /// IPv4 address in network byte order.
    V4([u8; 4]),
    /// IPv6 address in network byte order.
    V6([u8; 16]),
}

impl PartialEq for IpAddr {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        match (*self, *other) {
            (Self::V4(a), Self::V4(b)) => u32::from_ne_bytes(a) == u32::from_ne_bytes(b),
            (Self::V6(a), Self::V6(b)) => u128::from_ne_bytes(a) == u128::from_ne_bytes(b),
            _ => false,
        }
    }
}

impl core::hash::Hash for IpAddr {
    #[inline]
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        match *self {
            Self::V4(a) => {
                4u8.hash(state);
                u32::from_ne_bytes(a).hash(state);
            }
            Self::V6(a) => {
                6u8.hash(state);
                u128::from_ne_bytes(a).hash(state);
            }
        }
    }
}

impl IpAddr {
    /// Unspecified IPv4 address (`0.0.0.0`).
    pub const UNSPEC_V4: Self = Self::V4([0; 4]);
    /// Unspecified IPv6 address (`::`).
    pub const UNSPEC_V6: Self = Self::V6([0; 16]);
    /// IPv4 loopback address (`127.0.0.1`).
    pub const LOOPBACK_V4: Self = Self::V4([127, 0, 0, 1]);

    /// Constructs an IPv4 address from four octets.
    #[inline]
    pub const fn v4(a: u8, b: u8, c: u8, d: u8) -> Self {
        Self::V4([a, b, c, d])
    }

    /// Constructs an IPv6 address from sixteen octets.
    #[inline]
    pub const fn v6(bytes: [u8; 16]) -> Self {
        Self::V6(bytes)
    }

    /// Returns `true` if this address is IPv4.
    #[inline]
    pub const fn is_v4(self) -> bool {
        matches!(self, Self::V4(_))
    }

    /// Returns `true` if this address is IPv6.
    #[inline]
    pub const fn is_v6(self) -> bool {
        matches!(self, Self::V6(_))
    }

    /// Returns `true` if the address is all zeros.
    #[inline]
    pub const fn is_unspecified(self) -> bool {
        match self {
            Self::V4(b) => b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0,
            Self::V6(b) => {
                let mut i = 0;
                while i < 16 {
                    if b[i] != 0 {
                        return false;
                    }
                    i += 1;
                }
                true
            }
        }
    }

    /// Returns the bit width (`32` for IPv4, `128` for IPv6).
    #[inline]
    pub const fn bit_len(self) -> u8 {
        match self {
            Self::V4(_) => 32,
            Self::V6(_) => 128,
        }
    }

    /// Returns the address family matching Linux `NFPROTO_*` / `AF_*`.
    #[inline]
    pub const fn is_same_family(self, other: Self) -> bool {
        matches!(
            (self, other),
            (Self::V4(_), Self::V4(_)) | (Self::V6(_), Self::V6(_))
        )
    }
}

/// IP address prefix (CIDR block).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpPrefix {
    /// Network address (host bits are masked off during matching).
    pub addr: IpAddr,
    /// Prefix length in bits (`0..=32` for IPv4, `0..=128` for IPv6).
    pub prefix_len: u8,
}

impl IpPrefix {
    /// Creates a validated IP prefix, returning `None` if `prefix_len` exceeds family width.
    #[inline]
    pub const fn new(addr: IpAddr, prefix_len: u8) -> Option<Self> {
        if prefix_len > addr.bit_len() {
            return None;
        }
        Some(Self { addr, prefix_len })
    }

    /// Creates an IPv4 CIDR prefix.
    #[inline]
    pub const fn v4(a: u8, b: u8, c: u8, d: u8, prefix_len: u8) -> Option<Self> {
        Self::new(IpAddr::v4(a, b, c, d), prefix_len)
    }

    /// Creates an IPv6 CIDR prefix.
    #[inline]
    pub const fn v6(bytes: [u8; 16], prefix_len: u8) -> Option<Self> {
        Self::new(IpAddr::v6(bytes), prefix_len)
    }

    /// Returns `true` if `ip` belongs to this prefix.
    ///
    /// Returns `false` if address families differ or if `prefix_len` exceeds the
    /// address width. Never shifts by bit width or overflows.
    #[inline]
    pub const fn contains(self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(cand)) => {
                if self.prefix_len > 32 {
                    return false;
                }
                if self.prefix_len == 0 {
                    return true;
                }
                let net_u32 = u32::from_be_bytes(net);
                let cand_u32 = u32::from_be_bytes(cand);
                let shift = 32 - self.prefix_len;
                let mask = u32::MAX << shift;
                (net_u32 & mask) == (cand_u32 & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(cand)) => {
                if self.prefix_len > 128 {
                    return false;
                }
                if self.prefix_len == 0 {
                    return true;
                }
                let full_bytes = (self.prefix_len / 8) as usize;
                let rem_bits = self.prefix_len % 8;
                let mut i = 0;
                while i < full_bytes {
                    if net[i] != cand[i] {
                        return false;
                    }
                    i += 1;
                }
                if rem_bits > 0 {
                    let mask = 0xFFu8 << (8 - rem_bits);
                    if (net[full_bytes] & mask) != (cand[full_bytes] & mask) {
                        return false;
                    }
                }
                true
            }
            _ => false,
        }
    }
}

/// Fixed-size interface name (up to [`IFNAMSIZ`] bytes, no heap allocation).
#[derive(Debug, Clone, Copy, Eq)]
pub struct IfName {
    buf: [u8; IFNAMSIZ],
    len: usize,
}

impl PartialEq for IfName {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len && u128::from_ne_bytes(self.buf) == u128::from_ne_bytes(other.buf)
    }
}

impl core::hash::Hash for IfName {
    #[inline]
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.len.hash(state);
        u128::from_ne_bytes(self.buf).hash(state);
    }
}

impl IfName {
    /// Empty unnamed interface sentinel.
    pub const EMPTY: Self = Self {
        buf: [0; IFNAMSIZ],
        len: 0,
    };

    /// Constructs an [`IfName`] from a byte slice, rejecting names longer than [`IFNAMSIZ`].
    pub const fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > IFNAMSIZ {
            return None;
        }
        let mut buf = [0u8; IFNAMSIZ];
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == 0 {
                return Some(Self { buf, len: i });
            }
            buf[i] = bytes[i];
            i += 1;
        }
        Some(Self {
            buf,
            len: bytes.len(),
        })
    }

    /// Constructs an [`IfName`] from a string slice, rejecting names longer than [`IFNAMSIZ`].
    pub const fn from_name(name: &str) -> Option<Self> {
        Self::from_bytes(name.as_bytes())
    }

    /// Returns the raw name bytes without trailing NUL padding.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// Returns `true` if `self` matches the exact name `other`.
    #[inline]
    pub fn matches_exact(&self, other: &str) -> bool {
        self.as_bytes() == other.as_bytes()
    }

    /// Returns `true` if `self` matches a pattern supporting a trailing `*` wildcard
    /// (e.g., `"veth*"` matches `"veth0"`, `"veth-sb1"`).
    #[inline]
    pub fn matches_pattern(&self, pattern: &[u8]) -> bool {
        if let Some(prefix) = pattern.strip_suffix(b"*") {
            let name = self.as_bytes();
            name.len() >= prefix.len() && &name[..prefix.len()] == prefix
        } else {
            self.as_bytes() == pattern
        }
    }

    /// Returns `true` if the interface name is empty.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Layer 4 IP protocol number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum L4Proto {
    /// ICMP (`1`).
    Icmp,
    /// TCP (`6`).
    Tcp,
    /// UDP (`17`).
    Udp,
    /// ICMPv6 (`58`).
    Icmpv6,
    /// Any other IP protocol number.
    Other(u8),
}

impl L4Proto {
    /// Converts a wire IP protocol number into [`L4Proto`].
    #[inline]
    pub const fn from_u8(val: u8) -> Self {
        match val {
            1 => Self::Icmp,
            6 => Self::Tcp,
            17 => Self::Udp,
            58 => Self::Icmpv6,
            other => Self::Other(other),
        }
    }

    /// Converts [`L4Proto`] back to its wire IP protocol number.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Icmp => 1,
            Self::Tcp => 6,
            Self::Udp => 17,
            Self::Icmpv6 => 58,
            Self::Other(n) => n,
        }
    }
}

/// TCP control flags packed into a single byte (`FIN..=URG`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpFlags(pub u8);

impl TcpFlags {
    /// No flags set.
    pub const NONE: Self = Self(0);
    /// `FIN` (`0x01`).
    pub const FIN: Self = Self(0x01);
    /// `SYN` (`0x02`).
    pub const SYN: Self = Self(0x02);
    /// `RST` (`0x04`).
    pub const RST: Self = Self(0x04);
    /// `PSH` (`0x08`).
    pub const PSH: Self = Self(0x08);
    /// `ACK` (`0x10`).
    pub const ACK: Self = Self(0x10);
    /// `URG` (`0x20`).
    pub const URG: Self = Self(0x20);
    /// Mask covering the 6 classic TCP control flags.
    pub const CTRL_MASK: u8 = 0x3F;

    /// Returns `true` if `flag` is set.
    #[inline]
    pub const fn contains(self, flag: Self) -> bool {
        (self.0 & flag.0) == flag.0
    }

    /// Returns `true` if the flag combination is malformed/invalid for connection tracking
    /// (e.g. NULL scan, `SYN|FIN`, `SYN|RST`, `FIN|RST`, `FIN` without `ACK`, XMAS).
    #[inline]
    pub const fn is_invalid_combo(self) -> bool {
        let f = self.0 & Self::CTRL_MASK;
        if f == 0 {
            // NULL scan
            return true;
        }
        let syn = (f & Self::SYN.0) != 0;
        let fin = (f & Self::FIN.0) != 0;
        let rst = (f & Self::RST.0) != 0;
        let ack = (f & Self::ACK.0) != 0;
        let psh = (f & Self::PSH.0) != 0;
        let urg = (f & Self::URG.0) != 0;
        if (syn && fin) || (syn && rst) || (fin && rst) {
            return true;
        }
        if fin && !ack {
            return true;
        }
        if psh && urg && fin && !ack {
            return true;
        }
        false
    }
}

/// Canonical 5-tuple identifying a Layer 4 flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FiveTuple {
    /// Source IP address.
    pub src_ip: IpAddr,
    /// Destination IP address.
    pub dst_ip: IpAddr,
    /// Source port (or ICMP echo identifier).
    pub src_port: u16,
    /// Destination port (or `0` for ICMP echo pairs).
    pub dst_port: u16,
    /// Transport protocol.
    pub proto: L4Proto,
}

impl FiveTuple {
    /// Returns the reversed flow tuple used to match reply packets.
    #[inline]
    pub const fn reversed(self) -> Self {
        match self.proto {
            L4Proto::Icmp | L4Proto::Icmpv6 => Self {
                src_ip: self.dst_ip,
                dst_ip: self.src_ip,
                src_port: self.src_port,
                dst_port: self.dst_port,
                proto: self.proto,
            },
            _ => Self {
                src_ip: self.dst_ip,
                dst_ip: self.src_ip,
                src_port: self.dst_port,
                dst_port: self.src_port,
                proto: self.proto,
            },
        }
    }
}

/// Parsed view of a validated IPv4 or IPv6 packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedPacket {
    /// Source IP address.
    pub src_ip: IpAddr,
    /// Destination IP address.
    pub dst_ip: IpAddr,
    /// Transport protocol.
    pub proto: L4Proto,
    /// Source port (or ICMP echo identifier; `0` if unavailable).
    pub src_port: u16,
    /// Destination port (or `0` for non-port protocols).
    pub dst_port: u16,
    /// ICMP/ICMPv6 type (`0` for non-ICMP protocols).
    pub icmp_type: u8,
    /// ICMP/ICMPv6 code (`0` for non-ICMP protocols).
    pub icmp_code: u8,
    /// TCP flags (`TcpFlags::NONE` for non-TCP protocols).
    pub tcp_flags: TcpFlags,
    /// IPv4 TTL or IPv6 Hop Limit.
    pub ttl_or_hlim: u8,
    /// Byte offset of the Layer 4 header within the packet buffer.
    pub l4_offset: usize,
    /// Validated total packet length in bytes.
    pub total_len: usize,
    /// True if this packet is a non-initial or fragmented datagram.
    pub is_fragment: bool,
}

impl ParsedPacket {
    /// Extracts the [`FiveTuple`] for conntrack lookup.
    #[inline]
    pub const fn tuple(&self) -> FiveTuple {
        FiveTuple {
            src_ip: self.src_ip,
            dst_ip: self.dst_ip,
            src_port: self.src_port,
            dst_port: self.dst_port,
            proto: self.proto,
        }
    }
}

/// Parses and validates an untrusted IPv4 or IPv6 packet byte slice.
///
/// Fails closed with [`PacketError`] on any truncation, invalid header length,
/// version mismatch, length inconsistency, or excessive IPv6 extension headers.
pub fn parse_ip_packet(buf: &[u8]) -> Result<ParsedPacket, PacketError> {
    if buf.is_empty() {
        return Err(PacketError::Truncated);
    }
    match buf[0] >> 4 {
        4 => parse_ipv4(buf),
        6 => parse_ipv6(buf),
        _ => Err(PacketError::InvalidVersion),
    }
}

fn parse_ipv4(buf: &[u8]) -> Result<ParsedPacket, PacketError> {
    if buf.len() < 20 {
        return Err(PacketError::Truncated);
    }
    let ihl = (buf[0] & 0x0F) as usize;
    if ihl < 5 {
        return Err(PacketError::InvalidIhl);
    }
    let ihl_bytes = ihl * 4;
    if buf.len() < ihl_bytes {
        return Err(PacketError::Truncated);
    }
    let total_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if total_len < ihl_bytes || total_len > buf.len() {
        return Err(PacketError::LengthMismatch);
    }
    let frag_field = u16::from_be_bytes([buf[6], buf[7]]);
    let frag_offset = frag_field & 0x1FFF;
    let more_frags = (frag_field & 0x2000) != 0;
    let is_fragment = frag_offset != 0 || more_frags;
    let ttl = buf[8];
    let proto = L4Proto::from_u8(buf[9]);
    let src_ip = IpAddr::V4([buf[12], buf[13], buf[14], buf[15]]);
    let dst_ip = IpAddr::V4([buf[16], buf[17], buf[18], buf[19]]);

    if frag_offset != 0 {
        // Non-initial fragments do not carry an L4 header.
        return Ok(ParsedPacket {
            src_ip,
            dst_ip,
            proto,
            src_port: 0,
            dst_port: 0,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::NONE,
            ttl_or_hlim: ttl,
            l4_offset: ihl_bytes,
            total_len,
            is_fragment: true,
        });
    }

    parse_l4(
        &buf[..total_len],
        ihl_bytes,
        total_len,
        src_ip,
        dst_ip,
        proto,
        ttl,
        is_fragment,
    )
}

fn parse_ipv6(buf: &[u8]) -> Result<ParsedPacket, PacketError> {
    if buf.len() < 40 {
        return Err(PacketError::Truncated);
    }
    let payload_len = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let total_len = 40usize
        .checked_add(payload_len)
        .ok_or(PacketError::LengthMismatch)?;
    if total_len > buf.len() {
        return Err(PacketError::LengthMismatch);
    }
    let mut next_hdr = buf[6];
    let hlim = buf[7];
    let mut src_bytes = [0u8; 16];
    let mut dst_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&buf[8..24]);
    dst_bytes.copy_from_slice(&buf[24..40]);
    let src_ip = IpAddr::V6(src_bytes);
    let dst_ip = IpAddr::V6(dst_bytes);

    let mut offset = 40usize;
    let mut is_fragment = false;
    let mut ext_count = 0usize;

    loop {
        match next_hdr {
            // Hop-by-Hop (0), Routing (43), Destination Options (60)
            0 | 43 | 60 => {
                if ext_count >= MAX_IPV6_EXT_HDRS {
                    return Err(PacketError::TooManyExtHeaders);
                }
                ext_count += 1;
                if offset + 2 > total_len {
                    return Err(PacketError::Truncated);
                }
                let ext_next = buf[offset];
                let hdr_ext_len = (buf[offset + 1] as usize)
                    .checked_add(1)
                    .and_then(|v| v.checked_mul(8))
                    .ok_or(PacketError::LengthMismatch)?;
                offset = offset
                    .checked_add(hdr_ext_len)
                    .ok_or(PacketError::LengthMismatch)?;
                if offset > total_len {
                    return Err(PacketError::Truncated);
                }
                next_hdr = ext_next;
            }
            // Fragment header (44)
            44 => {
                if ext_count >= MAX_IPV6_EXT_HDRS {
                    return Err(PacketError::TooManyExtHeaders);
                }
                ext_count += 1;
                if offset + 8 > total_len {
                    return Err(PacketError::Truncated);
                }
                let ext_next = buf[offset];
                let frag_off_flags = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]);
                let frag_offset = frag_off_flags >> 3;
                let more_frags = (frag_off_flags & 0x0001) != 0;
                is_fragment = frag_offset != 0 || more_frags;
                offset += 8;
                next_hdr = ext_next;
                if frag_offset != 0 {
                    return Ok(ParsedPacket {
                        src_ip,
                        dst_ip,
                        proto: L4Proto::from_u8(next_hdr),
                        src_port: 0,
                        dst_port: 0,
                        icmp_type: 0,
                        icmp_code: 0,
                        tcp_flags: TcpFlags::NONE,
                        ttl_or_hlim: hlim,
                        l4_offset: offset,
                        total_len,
                        is_fragment: true,
                    });
                }
            }
            _ => break,
        }
    }

    let proto = L4Proto::from_u8(next_hdr);
    parse_l4(
        &buf[..total_len],
        offset,
        total_len,
        src_ip,
        dst_ip,
        proto,
        hlim,
        is_fragment,
    )
}

#[allow(clippy::too_many_arguments)]
fn parse_l4(
    pkt: &[u8],
    l4_offset: usize,
    total_len: usize,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    proto: L4Proto,
    ttl_or_hlim: u8,
    is_fragment: bool,
) -> Result<ParsedPacket, PacketError> {
    let l4 = &pkt[l4_offset..];
    match proto {
        L4Proto::Tcp => {
            if l4.len() < 20 {
                return Err(PacketError::Truncated);
            }
            let data_off = ((l4[12] >> 4) as usize) * 4;
            if data_off < 20 || data_off > l4.len() {
                return Err(PacketError::InvalidTcpDataOffset);
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let tcp_flags = TcpFlags(l4[13]);
            Ok(ParsedPacket {
                src_ip,
                dst_ip,
                proto,
                src_port,
                dst_port,
                icmp_type: 0,
                icmp_code: 0,
                tcp_flags,
                ttl_or_hlim,
                l4_offset,
                total_len,
                is_fragment,
            })
        }
        L4Proto::Udp => {
            if l4.len() < 8 {
                return Err(PacketError::Truncated);
            }
            let udp_len = u16::from_be_bytes([l4[4], l4[5]]) as usize;
            if udp_len < 8 || udp_len > l4.len() {
                return Err(PacketError::InvalidUdpLength);
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            Ok(ParsedPacket {
                src_ip,
                dst_ip,
                proto,
                src_port,
                dst_port,
                icmp_type: 0,
                icmp_code: 0,
                tcp_flags: TcpFlags::NONE,
                ttl_or_hlim,
                l4_offset,
                total_len,
                is_fragment,
            })
        }
        L4Proto::Icmp | L4Proto::Icmpv6 => {
            if l4.len() < 4 {
                return Err(PacketError::Truncated);
            }
            let icmp_type = l4[0];
            let icmp_code = l4[1];
            let is_echo = match proto {
                L4Proto::Icmp => icmp_type == 8 || icmp_type == 0,
                L4Proto::Icmpv6 => icmp_type == 128 || icmp_type == 129,
                _ => false,
            };
            let echo_id = if is_echo && l4.len() >= 8 {
                u16::from_be_bytes([l4[4], l4[5]])
            } else {
                0
            };
            Ok(ParsedPacket {
                src_ip,
                dst_ip,
                proto,
                src_port: echo_id,
                dst_port: 0,
                icmp_type,
                icmp_code,
                tcp_flags: TcpFlags::NONE,
                ttl_or_hlim,
                l4_offset,
                total_len,
                is_fragment,
            })
        }
        L4Proto::Other(_) => Ok(ParsedPacket {
            src_ip,
            dst_ip,
            proto,
            src_port: 0,
            dst_port: 0,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::NONE,
            ttl_or_hlim,
            l4_offset,
            total_len,
            is_fragment,
        }),
    }
}

/// Computes the ones'-complement Internet checksum (RFC 1071) over `bytes`.
pub fn internet_checksum(bytes: &[u8]) -> u16 {
    let sum = sum_ones_complement(0, bytes);
    fold_checksum(sum)
}

/// Accumulates big-endian 16-bit words into a running 32-bit checksum sum.
#[inline]
pub fn sum_ones_complement(mut sum: u32, bytes: &[u8]) -> u32 {
    let mut i = 0;
    while i + 1 < bytes.len() {
        sum += u32::from(u16::from_be_bytes([bytes[i], bytes[i + 1]]));
        i += 2;
    }
    if i < bytes.len() {
        sum += u32::from(u16::from_be_bytes([bytes[i], 0]));
    }
    sum
}

/// Folds carries of a 32-bit ones'-complement accumulator and inverts the result.
#[inline]
pub fn fold_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Recomputes and writes the IPv4 header checksum in place.
pub fn update_ipv4_header_checksum(hdr: &mut [u8]) -> Result<(), PacketError> {
    if hdr.len() < 20 {
        return Err(PacketError::Truncated);
    }
    let ihl_bytes = ((hdr[0] & 0x0F) as usize) * 4;
    if ihl_bytes < 20 || hdr.len() < ihl_bytes {
        return Err(PacketError::InvalidIhl);
    }
    hdr[10] = 0;
    hdr[11] = 0;
    let csum = internet_checksum(&hdr[..ihl_bytes]);
    let b = csum.to_be_bytes();
    hdr[10] = b[0];
    hdr[11] = b[1];
    Ok(())
}

/// Recomputes and writes the TCP or UDP checksum (including IPv4/IPv6 pseudo-header).
pub fn update_l4_checksum(pkt: &mut [u8], parsed: &ParsedPacket) -> Result<(), PacketError> {
    if parsed.total_len > pkt.len() || parsed.l4_offset > parsed.total_len {
        return Err(PacketError::Truncated);
    }
    let l4_len = parsed.total_len - parsed.l4_offset;
    let csum_off = match parsed.proto {
        L4Proto::Tcp => {
            if l4_len < 20 {
                return Err(PacketError::Truncated);
            }
            16
        }
        L4Proto::Udp => {
            if l4_len < 8 {
                return Err(PacketError::Truncated);
            }
            6
        }
        L4Proto::Icmpv6 => {
            if l4_len < 4 {
                return Err(PacketError::Truncated);
            }
            2
        }
        _ => return Ok(()),
    };

    pkt[parsed.l4_offset + csum_off] = 0;
    pkt[parsed.l4_offset + csum_off + 1] = 0;

    let mut sum = 0u32;
    match (parsed.src_ip, parsed.dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            sum = sum_ones_complement(sum, &s);
            sum = sum_ones_complement(sum, &d);
            sum += u32::from(parsed.proto.as_u8());
            sum += l4_len as u32;
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            sum = sum_ones_complement(sum, &s);
            sum = sum_ones_complement(sum, &d);
            sum += l4_len as u32;
            sum += u32::from(parsed.proto.as_u8());
        }
        _ => return Err(PacketError::InvalidVersion),
    }
    sum = sum_ones_complement(sum, &pkt[parsed.l4_offset..parsed.total_len]);
    let mut csum = fold_checksum(sum);
    if parsed.proto == L4Proto::Udp && csum == 0 {
        csum = 0xFFFF;
    }
    let b = csum.to_be_bytes();
    pkt[parsed.l4_offset + csum_off] = b[0];
    pkt[parsed.l4_offset + csum_off + 1] = b[1];
    Ok(())
}
