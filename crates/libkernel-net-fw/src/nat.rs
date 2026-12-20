//! SNAT, DNAT, and masquerade bindings and packet header rewrite helpers.

use crate::packet::{
    FiveTuple, IfName, IpAddr, L4Proto, PacketError, ParsedPacket, update_ipv4_header_checksum,
    update_l4_checksum,
};

/// NAT action attached to a firewall rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatAction {
    /// Rewrite packet source IP (and optionally source port).
    Snat {
        /// New source IP address.
        ip: IpAddr,
        /// Optional new source port (TCP/UDP only).
        port: Option<u16>,
    },
    /// Rewrite packet destination IP (and optionally destination port).
    Dnat {
        /// New destination IP address.
        ip: IpAddr,
        /// Optional new destination port (TCP/UDP only).
        port: Option<u16>,
    },
    /// Rewrite source IP to the resolved egress interface address.
    Masquerade,
}

/// Kind of active NAT translation stored in a conntrack entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatKind {
    /// Source NAT.
    Snat,
    /// Destination NAT.
    Dnat,
    /// Dynamic egress-interface masquerade (source NAT).
    Masquerade,
}

/// Flow direction relative to the packet that created the conntrack entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtDir {
    /// Original (initiator -> responder) direction.
    Original,
    /// Reply (responder -> initiator) direction.
    Reply,
}

/// Active NAT translation state persisted per conntrack entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NatBinding {
    /// Translation kind.
    pub kind: NatKind,
    /// Original pre-NAT address (source for SNAT/masq, destination for DNAT).
    pub orig_ip: IpAddr,
    /// Original pre-NAT port.
    pub orig_port: u16,
    /// Translated post-NAT address.
    pub trans_ip: IpAddr,
    /// Translated post-NAT port.
    pub trans_port: u16,
}

/// Errors produced when computing or applying NAT translations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatError {
    /// Address family of packet and NAT target do not match.
    FamilyMismatch,
    /// No interface address configured for masquerade.
    NoMasqueradeAddress,
    /// Packet buffer is too short or malformed for rewrite.
    Packet(PacketError),
}

impl From<PacketError> for NatError {
    fn from(err: PacketError) -> Self {
        Self::Packet(err)
    }
}

/// Fixed-capacity mapping from egress interface names to masquerade IP addresses.
#[derive(Debug, Clone)]
pub struct MasqueradeTable<const CAP: usize> {
    entries: [Option<(IfName, IpAddr)>; CAP],
    count: usize,
}

impl<const CAP: usize> Default for MasqueradeTable<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> MasqueradeTable<CAP> {
    /// Creates an empty masquerade address table.
    pub const fn new() -> Self {
        Self {
            entries: [None; CAP],
            count: 0,
        }
    }

    /// Binds an egress interface name to a masquerade IP address (overwriting any
    /// existing entry for the same interface and IP family).
    pub fn set(&mut self, iface: IfName, ip: IpAddr) -> bool {
        let mut i = 0;
        while i < self.count {
            if let Some((existing_if, existing_ip)) = self.entries[i]
                && existing_if == iface
                && existing_ip.is_same_family(ip)
            {
                self.entries[i] = Some((iface, ip));
                return true;
            }
            i += 1;
        }
        if self.count >= CAP {
            return false;
        }
        self.entries[self.count] = Some((iface, ip));
        self.count += 1;
        true
    }

    /// Looks up the masquerade IP for `iface` matching `family_ip`'s address family.
    pub fn lookup(&self, iface: IfName, family_ip: IpAddr) -> Option<IpAddr> {
        let mut i = 0;
        while i < self.count {
            if let Some((existing_if, existing_ip)) = self.entries[i]
                && existing_if == iface
                && existing_ip.is_same_family(family_ip)
            {
                return Some(existing_ip);
            }
            i += 1;
        }
        None
    }
}

/// Computes the [`NatBinding`] and expected reply [`FiveTuple`] for an original packet tuple.
pub fn create_nat_binding(
    orig_tuple: FiveTuple,
    action: NatAction,
    masq_ip: Option<IpAddr>,
) -> Result<(NatBinding, FiveTuple), NatError> {
    match action {
        NatAction::Snat { ip, port } => {
            if !orig_tuple.src_ip.is_same_family(ip) {
                return Err(NatError::FamilyMismatch);
            }
            let trans_port = port.unwrap_or(orig_tuple.src_port);
            let binding = NatBinding {
                kind: NatKind::Snat,
                orig_ip: orig_tuple.src_ip,
                orig_port: orig_tuple.src_port,
                trans_ip: ip,
                trans_port,
            };
            let reply_tuple = FiveTuple {
                src_ip: orig_tuple.dst_ip,
                dst_ip: ip,
                src_port: orig_tuple.dst_port,
                dst_port: trans_port,
                proto: orig_tuple.proto,
            };
            Ok((binding, reply_tuple))
        }
        NatAction::Masquerade => {
            let ip = masq_ip.ok_or(NatError::NoMasqueradeAddress)?;
            if !orig_tuple.src_ip.is_same_family(ip) {
                return Err(NatError::FamilyMismatch);
            }
            let binding = NatBinding {
                kind: NatKind::Masquerade,
                orig_ip: orig_tuple.src_ip,
                orig_port: orig_tuple.src_port,
                trans_ip: ip,
                trans_port: orig_tuple.src_port,
            };
            let reply_tuple = FiveTuple {
                src_ip: orig_tuple.dst_ip,
                dst_ip: ip,
                src_port: orig_tuple.dst_port,
                dst_port: orig_tuple.src_port,
                proto: orig_tuple.proto,
            };
            Ok((binding, reply_tuple))
        }
        NatAction::Dnat { ip, port } => {
            if !orig_tuple.dst_ip.is_same_family(ip) {
                return Err(NatError::FamilyMismatch);
            }
            let trans_port = port.unwrap_or(orig_tuple.dst_port);
            let binding = NatBinding {
                kind: NatKind::Dnat,
                orig_ip: orig_tuple.dst_ip,
                orig_port: orig_tuple.dst_port,
                trans_ip: ip,
                trans_port,
            };
            let reply_tuple = FiveTuple {
                src_ip: ip,
                dst_ip: orig_tuple.src_ip,
                src_port: trans_port,
                dst_port: orig_tuple.src_port,
                proto: orig_tuple.proto,
            };
            Ok((binding, reply_tuple))
        }
    }
}

/// Applies `binding` to a mutable packet buffer in the given direction and updates checksums.
pub fn apply_nat_to_packet(
    pkt: &mut [u8],
    parsed: &ParsedPacket,
    binding: &NatBinding,
    dir: CtDir,
) -> Result<(), NatError> {
    if parsed.total_len > pkt.len() || parsed.l4_offset > parsed.total_len {
        return Err(NatError::Packet(PacketError::Truncated));
    }

    let (rewrite_src, new_ip, new_port) = match (binding.kind, dir) {
        (NatKind::Snat | NatKind::Masquerade, CtDir::Original) => {
            (true, binding.trans_ip, binding.trans_port)
        }
        (NatKind::Snat | NatKind::Masquerade, CtDir::Reply) => {
            (false, binding.orig_ip, binding.orig_port)
        }
        (NatKind::Dnat, CtDir::Original) => (false, binding.trans_ip, binding.trans_port),
        (NatKind::Dnat, CtDir::Reply) => (true, binding.orig_ip, binding.orig_port),
    };

    if !parsed.src_ip.is_same_family(new_ip) {
        return Err(NatError::FamilyMismatch);
    }

    match new_ip {
        IpAddr::V4(bytes) => {
            if pkt.len() < 20 {
                return Err(NatError::Packet(PacketError::Truncated));
            }
            if rewrite_src {
                pkt[12..16].copy_from_slice(&bytes);
            } else {
                pkt[16..20].copy_from_slice(&bytes);
            }
            update_ipv4_header_checksum(pkt)?;
        }
        IpAddr::V6(bytes) => {
            if pkt.len() < 40 {
                return Err(NatError::Packet(PacketError::Truncated));
            }
            if rewrite_src {
                pkt[8..24].copy_from_slice(&bytes);
            } else {
                pkt[24..40].copy_from_slice(&bytes);
            }
        }
    }

    let mut updated = *parsed;
    if rewrite_src {
        updated.src_ip = new_ip;
    } else {
        updated.dst_ip = new_ip;
    }

    match parsed.proto {
        L4Proto::Tcp | L4Proto::Udp => {
            let min_l4 = if parsed.proto == L4Proto::Tcp { 20 } else { 8 };
            if parsed.total_len - parsed.l4_offset < min_l4 {
                return Err(NatError::Packet(PacketError::Truncated));
            }
            let pbytes = new_port.to_be_bytes();
            if rewrite_src {
                pkt[parsed.l4_offset..parsed.l4_offset + 2].copy_from_slice(&pbytes);
                updated.src_port = new_port;
            } else {
                pkt[parsed.l4_offset + 2..parsed.l4_offset + 4].copy_from_slice(&pbytes);
                updated.dst_port = new_port;
            }
            update_l4_checksum(pkt, &updated)?;
        }
        L4Proto::Icmpv6 => {
            update_l4_checksum(pkt, &updated)?;
        }
        _ => {}
    }

    Ok(())
}
