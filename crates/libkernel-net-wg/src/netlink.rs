//! Pure-safe Generic Netlink (`genetlink`) WireGuard family codecs, `RTNETLINK`
//! `wg*` link-attribute codecs, and `tailscale0` coexistence metadata.
//!
//! Attribute identifiers follow Linux `uapi/linux/wireguard.h` and
//! `uapi/linux/if_link.h`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::WgError;
use crate::allowed_ips::{IpAddr, IpPrefix};
use crate::crypto::{KEY_LEN, PresharedKey, PrivateKey, PublicKey};

/// Length of a netlink attribute header (`nla_len: u16`, `nla_type: u16`).
pub const NLA_HDR_LEN: usize = 4;
/// Flag indicating a nested attribute container.
pub const NLA_F_NESTED: u16 = 0x8000;
/// Flag indicating network byte order payload.
pub const NLA_F_NET_BYTEORDER: u16 = 0x4000;
/// Mask extracting the raw attribute type ID.
pub const NLA_TYPE_MASK: u16 = 0x3fff;

/// Linux `AF_INET` address family value.
pub const AF_INET: u16 = 2;
/// Linux `AF_INET6` address family value.
pub const AF_INET6: u16 = 10;

/// Generic Netlink family name registered for WireGuard.
pub const WG_GENL_NAME: &str = "wireguard";
/// Generic Netlink WireGuard family version.
pub const WG_GENL_VERSION: u8 = 1;
/// Command: query WireGuard device state.
pub const WG_CMD_GET_DEVICE: u8 = 0;
/// Command: configure WireGuard device and peers.
pub const WG_CMD_SET_DEVICE: u8 = 1;

/// Device flag: replace all existing peers atomically.
pub const WGDEVICE_F_REPLACE_PEERS: u32 = 1 << 0;
/// Peer flag: remove peer from device.
pub const WGPEER_F_REMOVE_ME: u32 = 1 << 0;
/// Peer flag: replace peer's `AllowedIPs` list atomically.
pub const WGPEER_F_REPLACE_ALLOWEDIPS: u32 = 1 << 1;
/// Peer flag: ignore if peer does not already exist.
pub const WGPEER_F_UPDATE_ONLY: u32 = 1 << 2;

/// `WGDEVICE_A_*` attribute IDs.
pub const WGDEVICE_A_IFINDEX: u16 = 1;
/// Interface name attribute (`NUL`-terminated ASCII, max 16 bytes).
pub const WGDEVICE_A_IFNAME: u16 = 2;
/// Device private key attribute (32 bytes).
pub const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
/// Device public key attribute (32 bytes).
pub const WGDEVICE_A_PUBLIC_KEY: u16 = 4;
/// UDP listen port attribute (`u16`).
pub const WGDEVICE_A_LISTEN_PORT: u16 = 5;
/// Routing firewall mark attribute (`u32`).
pub const WGDEVICE_A_FWMARK: u16 = 6;
/// Nested peer array attribute.
pub const WGDEVICE_A_PEERS: u16 = 7;
/// Device flags attribute (`u32`, e.g. [`WGDEVICE_F_REPLACE_PEERS`]).
///
/// Additive slot preserving this crate's existing `WGDEVICE_A_LISTEN_PORT` (5),
/// `WGDEVICE_A_FWMARK` (6), and `WGDEVICE_A_PEERS` (7) IDs.
pub const WGDEVICE_A_FLAGS: u16 = 8;

/// Linux `AF_NETLINK` address family.
pub const AF_NETLINK: i32 = 16;
/// Linux `NETLINK_GENERIC` protocol number.
pub const NETLINK_GENERIC: i32 = 16;
/// Size of a netlink message header (`struct nlmsghdr`) in bytes.
pub const NLMSG_HDR_LEN: usize = 16;
/// Netlink error / ACK message type (`NLMSG_ERROR`).
pub const NLMSG_ERROR: u16 = 2;
/// Netlink multipart-end message type (`NLMSG_DONE`).
pub const NLMSG_DONE: u16 = 3;
/// Netlink flag marking a userspace request (`NLM_F_REQUEST`).
pub const NLM_F_REQUEST: u16 = 1;
/// Netlink flag requesting an explicit ACK (`NLM_F_ACK`).
pub const NLM_F_ACK: u16 = 4;
/// Generic Netlink controller family ID (`GENL_ID_CTRL`).
pub const GENL_ID_CTRL: u16 = 0x10;
/// Generic Netlink controller command: resolve family metadata by name.
pub const CTRL_CMD_GETFAMILY: u8 = 3;
/// Controller attribute: resolved numeric family ID (`u16`).
pub const CTRL_ATTR_FAMILY_ID: u16 = 1;
/// Controller attribute: NUL-terminated family name string.
pub const CTRL_ATTR_FAMILY_NAME: u16 = 2;
/// Controller attribute: family version (`u32`).
pub const CTRL_ATTR_VERSION: u16 = 3;
/// Assigned Generic Netlink family ID advertised for `"wireguard"`.
pub const WG_GENL_FAMILY_ID: u16 = 0x11;

/// `WGPEER_A_*` attribute IDs.
pub const WGPEER_A_PUBLIC_KEY: u16 = 1;
/// Optional pre-shared key attribute (32 bytes).
pub const WGPEER_A_PRESHARED_KEY: u16 = 2;
/// Peer flags attribute (`u32`).
pub const WGPEER_A_FLAGS: u16 = 3;
/// Peer UDP endpoint (`sockaddr_in` / `sockaddr_in6`).
pub const WGPEER_A_ENDPOINT: u16 = 4;
/// Persistent keepalive interval in seconds (`u16`).
pub const WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL: u16 = 5;
/// Last handshake UNIX timestamp (`timespec64`: 16 bytes).
pub const WGPEER_A_LAST_HANDSHAKE_TIME: u16 = 6;
/// Total received bytes (`u64`).
pub const WGPEER_A_RX_BYTES: u16 = 7;
/// Total transmitted bytes (`u64`).
pub const WGPEER_A_TX_BYTES: u16 = 8;
/// Nested `AllowedIPs` array attribute.
pub const WGPEER_A_ALLOWEDIPS: u16 = 9;
/// Protocol version attribute (`u32`, `1`).
pub const WGPEER_A_PROTOCOL_VERSION: u16 = 10;

/// `WGALLOWEDIP_A_*` attribute IDs.
pub const WGALLOWEDIP_A_FAMILY: u16 = 1;
/// Raw IPv4 (4B) or IPv6 (16B) address bytes.
pub const WGALLOWEDIP_A_IPADDR: u16 = 2;
/// CIDR mask length (`u8`).
pub const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;

/// `RTNETLINK` link-info attribute IDs.
pub const IFLA_IFNAME: u16 = 3;
/// Interface MTU attribute (`u32`).
pub const IFLA_MTU: u16 = 4;
/// Nested link-info container attribute.
pub const IFLA_LINKINFO: u16 = 18;
/// Link kind string (`"wireguard"`).
pub const IFLA_INFO_KIND: u16 = 1;
/// Optional driver-specific link data container.
pub const IFLA_INFO_DATA: u16 = 2;

/// `RTNETLINK` link kind string for WireGuard interfaces.
pub const WG_LINK_KIND: &str = "wireguard";
/// Standard default MTU for WireGuard tunnels (IPv6-safe on 1500B links).
pub const DEFAULT_WG_MTU: u32 = 1420;
/// Maximum Linux interface name length excluding trailing NUL (`IFNAMSIZ - 1`).
pub const MAX_IFNAME_LEN: usize = 15;

/// Default Tailscale tunnel interface name on Linux / Cyrene.
pub const TAILSCALE_IFNAME: &str = "tailscale0";
/// Default Tailscale WireGuard UDP port.
pub const TAILSCALE_DEFAULT_PORT: u16 = 41641;
/// Default Tailscale tunnel MTU.
pub const TAILSCALE_DEFAULT_MTU: u32 = 1280;
/// Default Tailscale routing bypass firewall mark (`0x80000`).
pub const TAILSCALE_DEFAULT_FWMARK: u32 = 0x0008_0000;
/// Default Tailscale policy-routing table ID (`52`).
pub const TAILSCALE_DEFAULT_ROUTE_TABLE: u32 = 52;
/// Cyrene control TCP port expected on `tailscale0`.
pub const CYRENE_CONTROL_TCP_PORT: u16 = 6768;

/// Rounds `len` up to the 4-byte netlink attribute alignment boundary.
pub const fn nla_align(len: usize) -> Option<usize> {
    match len.checked_add(3) {
        Some(v) => Some(v & !3),
        None => None,
    }
}

/// Borrowed view of a parsed netlink TLV attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NlAttr<'a> {
    /// Raw attribute type with flag bits masked out.
    pub attr_type: u16,
    /// Raw `nla_type` including `NLA_F_*` flags.
    pub raw_type: u16,
    /// Unpadded payload bytes (length equals `nla_len - 4`).
    pub payload: &'a [u8],
}

impl<'a> NlAttr<'a> {
    /// Returns `true` if `NLA_F_NESTED` is set.
    pub const fn is_nested(&self) -> bool {
        (self.raw_type & NLA_F_NESTED) != 0
    }
}

/// Zero-copy bounds-checked iterator over packed netlink TLV attributes.
pub struct NlAttrIter<'a> {
    buf: &'a [u8],
    offset: usize,
}

impl<'a> NlAttrIter<'a> {
    /// Creates an attribute iterator over `buf`.
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, offset: 0 }
    }
}

impl<'a> Iterator for NlAttrIter<'a> {
    type Item = Result<NlAttr<'a>, WgError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.offset >= self.buf.len() {
            return None;
        }
        let rem = &self.buf[self.offset..];
        if rem.len() < NLA_HDR_LEN {
            self.offset = self.buf.len();
            return Some(Err(WgError::InvalidNetlink));
        }
        let nla_len = u16::from_le_bytes([rem[0], rem[1]]) as usize;
        let raw_type = u16::from_le_bytes([rem[2], rem[3]]);
        if nla_len < NLA_HDR_LEN || nla_len > rem.len() {
            self.offset = self.buf.len();
            return Some(Err(WgError::InvalidNetlink));
        }
        let payload = &rem[NLA_HDR_LEN..nla_len];
        let Some(aligned) = nla_align(nla_len) else {
            self.offset = self.buf.len();
            return Some(Err(WgError::InvalidNetlink));
        };
        let step = aligned.min(rem.len());
        self.offset = self.offset.saturating_add(step);
        Some(Ok(NlAttr {
            attr_type: raw_type & NLA_TYPE_MASK,
            raw_type,
            payload,
        }))
    }
}

/// Append-only writer for aligned netlink TLV attributes.
#[derive(Debug, Default)]
pub struct NlAttrWriter {
    buf: Vec<u8>,
}

impl NlAttrWriter {
    /// Creates an empty writer.
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Consumes the writer and returns the encoded byte buffer.
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    /// Appends a raw TLV attribute and trailing 4-byte alignment padding.
    pub fn put_raw(&mut self, attr_type: u16, payload: &[u8]) -> Result<(), WgError> {
        let total = NLA_HDR_LEN
            .checked_add(payload.len())
            .ok_or(WgError::InvalidLength)?;
        if total > u16::MAX as usize {
            return Err(WgError::InvalidLength);
        }
        let aligned = nla_align(total).ok_or(WgError::InvalidLength)?;
        self.buf.extend_from_slice(&(total as u16).to_le_bytes());
        self.buf.extend_from_slice(&attr_type.to_le_bytes());
        self.buf.extend_from_slice(payload);
        self.buf.resize(self.buf.len() + (aligned - total), 0);
        Ok(())
    }

    /// Appends a `u8` attribute.
    pub fn put_u8(&mut self, attr_type: u16, v: u8) -> Result<(), WgError> {
        self.put_raw(attr_type, &[v])
    }

    /// Appends a `u16` attribute (little-endian host byte order).
    pub fn put_u16(&mut self, attr_type: u16, v: u16) -> Result<(), WgError> {
        self.put_raw(attr_type, &v.to_le_bytes())
    }

    /// Appends a `u32` attribute (little-endian host byte order).
    pub fn put_u32(&mut self, attr_type: u16, v: u32) -> Result<(), WgError> {
        self.put_raw(attr_type, &v.to_le_bytes())
    }

    /// Appends a `u64` attribute (little-endian host byte order).
    pub fn put_u64(&mut self, attr_type: u16, v: u64) -> Result<(), WgError> {
        self.put_raw(attr_type, &v.to_le_bytes())
    }

    /// Appends a NUL-terminated ASCII string attribute.
    pub fn put_strz(&mut self, attr_type: u16, s: &str) -> Result<(), WgError> {
        let mut bytes = Vec::with_capacity(s.len() + 1);
        bytes.extend_from_slice(s.as_bytes());
        bytes.push(0);
        self.put_raw(attr_type, &bytes)
    }

    /// Begins a nested attribute container, returning its header offset for
    /// [`Self::end_nested`].
    pub fn begin_nested(&mut self, attr_type: u16) -> usize {
        let start = self.buf.len();
        self.buf.extend_from_slice(&0u16.to_le_bytes());
        self.buf
            .extend_from_slice(&(attr_type | NLA_F_NESTED).to_le_bytes());
        start
    }

    /// Finalizes a nested container started by [`Self::begin_nested`].
    pub fn end_nested(&mut self, start: usize) -> Result<(), WgError> {
        let len = self
            .buf
            .len()
            .checked_sub(start)
            .ok_or(WgError::InvalidNetlink)?;
        if len < NLA_HDR_LEN || len > u16::MAX as usize {
            return Err(WgError::InvalidLength);
        }
        let len_bytes = (len as u16).to_le_bytes();
        self.buf[start] = len_bytes[0];
        self.buf[start + 1] = len_bytes[1];
        Ok(())
    }
}

/// Decodes a NUL-terminated UTF-8 string attribute payload.
fn decode_strz(payload: &[u8]) -> Result<String, WgError> {
    let end = payload
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(payload.len());
    let s = core::str::from_utf8(&payload[..end]).map_err(|_| WgError::InvalidNetlink)?;
    Ok(String::from(s))
}

/// Peer UDP endpoint in WireGuard netlink configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WgEndpoint {
    /// IPv4 address + UDP port.
    V4([u8; 4], u16),
    /// IPv6 address + UDP port.
    V6([u8; 16], u16),
}

impl WgEndpoint {
    fn encode_sockaddr(&self) -> Vec<u8> {
        match *self {
            Self::V4(ip, port) => {
                let mut b = alloc::vec![0u8; 16];
                b[0..2].copy_from_slice(&AF_INET.to_le_bytes());
                b[2..4].copy_from_slice(&port.to_be_bytes());
                b[4..8].copy_from_slice(&ip);
                b
            }
            Self::V6(ip, port) => {
                let mut b = alloc::vec![0u8; 28];
                b[0..2].copy_from_slice(&AF_INET6.to_le_bytes());
                b[2..4].copy_from_slice(&port.to_be_bytes());
                b[8..24].copy_from_slice(&ip);
                b
            }
        }
    }

    fn decode_sockaddr(payload: &[u8]) -> Result<Self, WgError> {
        if payload.len() < 4 {
            return Err(WgError::InvalidNetlink);
        }
        let family = u16::from_le_bytes([payload[0], payload[1]]);
        let port = u16::from_be_bytes([payload[2], payload[3]]);
        match family {
            AF_INET if payload.len() >= 16 => {
                let mut ip = [0u8; 4];
                ip.copy_from_slice(&payload[4..8]);
                Ok(Self::V4(ip, port))
            }
            AF_INET6 if payload.len() >= 28 => {
                let mut ip = [0u8; 16];
                ip.copy_from_slice(&payload[8..24]);
                Ok(Self::V6(ip, port))
            }
            _ => Err(WgError::InvalidNetlink),
        }
    }
}

/// Decoded WireGuard peer record from `genetlink`.
pub struct WgPeerConfig {
    /// Peer's static public key.
    pub public_key: PublicKey,
    /// Optional pre-shared key (zeroized on drop).
    pub preshared_key: Option<PresharedKey>,
    /// Peer flags (`WGPEER_F_*`).
    pub flags: u32,
    /// Optional UDP endpoint.
    pub endpoint: Option<WgEndpoint>,
    /// Persistent keepalive interval (seconds, `0` = off).
    pub persistent_keepalive_interval: u16,
    /// Peer `AllowedIPs` list.
    pub allowed_ips: Vec<IpPrefix>,
}

/// Decoded WireGuard device command from `genetlink` (`WG_CMD_*`).
pub struct WgDeviceConfig {
    /// Interface index (`ifindex`).
    pub ifindex: Option<u32>,
    /// Interface name (`wg*` or `tailscale0`).
    pub ifname: Option<String>,
    /// Device private key (zeroized on drop).
    pub private_key: Option<PrivateKey>,
    /// Device public key.
    pub public_key: Option<PublicKey>,
    /// Device flags (`WGDEVICE_F_*`).
    pub flags: u32,
    /// UDP listen port.
    pub listen_port: Option<u16>,
    /// Routing firewall mark (`fwmark`).
    pub fwmark: Option<u32>,
    /// Configured peers.
    pub peers: Vec<WgPeerConfig>,
}

/// 16-byte Linux `struct nlmsghdr` netlink message framing header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NlMsgHeader {
    /// Total message length in bytes, including this 16-byte header.
    pub len: u32,
    /// Message type (`GENL_ID_CTRL`, `WG_GENL_FAMILY_ID`, `NLMSG_ERROR`, ...).
    pub msg_type: u16,
    /// Message flags (`NLM_F_*`).
    pub flags: u16,
    /// Caller sequence number echoed in replies.
    pub seq: u32,
    /// Port ID echoed in replies.
    pub pid: u32,
}

impl NlMsgHeader {
    /// Encodes the 16-byte `nlmsghdr` in native (little-endian) byte order.
    pub fn encode(&self) -> [u8; NLMSG_HDR_LEN] {
        let mut out = [0u8; NLMSG_HDR_LEN];
        out[0..4].copy_from_slice(&self.len.to_le_bytes());
        out[4..6].copy_from_slice(&self.msg_type.to_le_bytes());
        out[6..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..12].copy_from_slice(&self.seq.to_le_bytes());
        out[12..16].copy_from_slice(&self.pid.to_le_bytes());
        out
    }

    /// Decodes a `nlmsghdr` and returns `(header, payload_slice)` with full
    /// bounds checking (`len >= 16 && len <= buf.len()`).
    pub fn decode(buf: &[u8]) -> Result<(Self, &[u8]), WgError> {
        if buf.len() < NLMSG_HDR_LEN {
            return Err(WgError::InvalidNetlink);
        }
        let len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let len_usize = len as usize;
        if len_usize < NLMSG_HDR_LEN || len_usize > buf.len() {
            return Err(WgError::InvalidNetlink);
        }
        let hdr = Self {
            len,
            msg_type: u16::from_le_bytes([buf[4], buf[5]]),
            flags: u16::from_le_bytes([buf[6], buf[7]]),
            seq: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            pid: u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
        };
        Ok((hdr, &buf[NLMSG_HDR_LEN..len_usize]))
    }
}

/// Wraps a `genetlink` payload in a 16-byte `nlmsghdr`.
pub fn encode_genl_nlmsg(
    msg_type: u16,
    flags: u16,
    seq: u32,
    pid: u32,
    payload: &[u8],
) -> Result<Vec<u8>, WgError> {
    let total = NLMSG_HDR_LEN
        .checked_add(payload.len())
        .ok_or(WgError::InvalidLength)?;
    if total > u32::MAX as usize {
        return Err(WgError::InvalidLength);
    }
    let hdr = NlMsgHeader {
        len: total as u32,
        msg_type,
        flags,
        seq,
        pid,
    };
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&hdr.encode());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Encodes a standard `NLMSG_ERROR` ACK (`error == 0`) or negative errno reply.
pub fn encode_nlmsg_error(error: i32, req_hdr: &NlMsgHeader) -> Vec<u8> {
    let total = NLMSG_HDR_LEN + 4 + NLMSG_HDR_LEN;
    let hdr = NlMsgHeader {
        len: total as u32,
        msg_type: NLMSG_ERROR,
        flags: 0,
        seq: req_hdr.seq,
        pid: req_hdr.pid,
    };
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&hdr.encode());
    out.extend_from_slice(&error.to_le_bytes());
    out.extend_from_slice(&req_hdr.encode());
    out
}

/// Encodes a `GENL_ID_CTRL` `CTRL_CMD_GETFAMILY` reply advertising `name`,
/// `family_id`, and `version`.
pub fn encode_ctrl_family_reply(
    seq: u32,
    pid: u32,
    name: &str,
    family_id: u16,
    version: u8,
) -> Result<Vec<u8>, WgError> {
    let mut w = NlAttrWriter::new();
    w.buf.extend_from_slice(
        &GenlHeader {
            cmd: CTRL_CMD_GETFAMILY,
            version: 1,
        }
        .encode(),
    );
    w.put_u16(CTRL_ATTR_FAMILY_ID, family_id)?;
    w.put_strz(CTRL_ATTR_FAMILY_NAME, name)?;
    w.put_u32(CTRL_ATTR_VERSION, u32::from(version))?;
    encode_genl_nlmsg(GENL_ID_CTRL, 0, seq, pid, &w.into_bytes())
}

/// Extracts `CTRL_ATTR_FAMILY_NAME` from a `CTRL_CMD_GETFAMILY` attribute payload.
pub fn decode_ctrl_getfamily_name(attrs: &[u8]) -> Result<Option<String>, WgError> {
    for attr in NlAttrIter::new(attrs) {
        let attr = attr?;
        if attr.attr_type == CTRL_ATTR_FAMILY_NAME {
            return Ok(Some(decode_strz(attr.payload)?));
        }
    }
    Ok(None)
}

/// Generic Netlink 4-byte command header (`genlmsghdr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GenlHeader {
    /// Command ID (`WG_CMD_GET_DEVICE` / `WG_CMD_SET_DEVICE`).
    pub cmd: u8,
    /// Family version (`WG_GENL_VERSION`).
    pub version: u8,
}

impl GenlHeader {
    /// Encodes the 4-byte `genlmsghdr`.
    pub const fn encode(&self) -> [u8; 4] {
        [self.cmd, self.version, 0, 0]
    }

    /// Decodes a 4-byte `genlmsghdr`, verifying version compatibility.
    pub fn decode(buf: &[u8]) -> Result<(Self, &[u8]), WgError> {
        if buf.len() < 4 {
            return Err(WgError::InvalidNetlink);
        }
        let hdr = Self {
            cmd: buf[0],
            version: buf[1],
        };
        if hdr.version != WG_GENL_VERSION {
            return Err(WgError::InvalidNetlink);
        }
        Ok((hdr, &buf[4..]))
    }
}

/// Encodes a WireGuard `genetlink` command (`genlmsghdr` + `WGDEVICE_A_*` TLVs).
pub fn encode_genl_device_cmd(cmd: u8, cfg: &WgDeviceConfig) -> Result<Vec<u8>, WgError> {
    let mut w = NlAttrWriter::new();
    w.buf.extend_from_slice(
        &GenlHeader {
            cmd,
            version: WG_GENL_VERSION,
        }
        .encode(),
    );
    if let Some(idx) = cfg.ifindex {
        w.put_u32(WGDEVICE_A_IFINDEX, idx)?;
    }
    if let Some(ref name) = cfg.ifname {
        if name.is_empty() || name.len() > MAX_IFNAME_LEN {
            return Err(WgError::InvalidIfname);
        }
        w.put_strz(WGDEVICE_A_IFNAME, name)?;
    }
    if let Some(ref sk) = cfg.private_key {
        w.put_raw(WGDEVICE_A_PRIVATE_KEY, sk.as_bytes())?;
    }
    if let Some(pk) = cfg.public_key {
        w.put_raw(WGDEVICE_A_PUBLIC_KEY, pk.as_bytes())?;
    }
    if let Some(port) = cfg.listen_port {
        w.put_u16(WGDEVICE_A_LISTEN_PORT, port)?;
    }
    if let Some(mark) = cfg.fwmark {
        w.put_u32(WGDEVICE_A_FWMARK, mark)?;
    }
    if cfg.flags != 0 {
        w.put_u32(WGDEVICE_A_FLAGS, cfg.flags)?;
    }
    if !cfg.peers.is_empty() {
        let peers_start = w.begin_nested(WGDEVICE_A_PEERS);
        for (i, peer) in cfg.peers.iter().enumerate() {
            let entry_start = w.begin_nested((i as u16).saturating_add(1));
            w.put_raw(WGPEER_A_PUBLIC_KEY, peer.public_key.as_bytes())?;
            if let Some(ref psk) = peer.preshared_key {
                w.put_raw(WGPEER_A_PRESHARED_KEY, psk.as_bytes())?;
            }
            w.put_u32(WGPEER_A_FLAGS, peer.flags)?;
            if let Some(ep) = peer.endpoint {
                w.put_raw(WGPEER_A_ENDPOINT, &ep.encode_sockaddr())?;
            }
            w.put_u16(
                WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL,
                peer.persistent_keepalive_interval,
            )?;
            if !peer.allowed_ips.is_empty() {
                let aip_start = w.begin_nested(WGPEER_A_ALLOWEDIPS);
                for (j, prefix) in peer.allowed_ips.iter().enumerate() {
                    let ip_entry = w.begin_nested((j as u16).saturating_add(1));
                    match prefix.addr() {
                        IpAddr::V4(bytes) => {
                            w.put_u16(WGALLOWEDIP_A_FAMILY, AF_INET)?;
                            w.put_raw(WGALLOWEDIP_A_IPADDR, &bytes)?;
                        }
                        IpAddr::V6(bytes) => {
                            w.put_u16(WGALLOWEDIP_A_FAMILY, AF_INET6)?;
                            w.put_raw(WGALLOWEDIP_A_IPADDR, &bytes)?;
                        }
                    }
                    w.put_u8(WGALLOWEDIP_A_CIDR_MASK, prefix.cidr())?;
                    w.end_nested(ip_entry)?;
                }
                w.end_nested(aip_start)?;
            }
            w.end_nested(entry_start)?;
        }
        w.end_nested(peers_start)?;
    }
    Ok(w.into_bytes())
}

/// Decodes a WireGuard `genetlink` command (`genlmsghdr` + `WGDEVICE_A_*` TLVs).
pub fn decode_genl_device_cmd(buf: &[u8]) -> Result<(GenlHeader, WgDeviceConfig), WgError> {
    let (hdr, attrs) = GenlHeader::decode(buf)?;
    let mut cfg = WgDeviceConfig {
        ifindex: None,
        ifname: None,
        private_key: None,
        public_key: None,
        flags: 0,
        listen_port: None,
        fwmark: None,
        peers: Vec::new(),
    };
    for attr in NlAttrIter::new(attrs) {
        let attr = attr?;
        match attr.attr_type {
            WGDEVICE_A_IFINDEX if attr.payload.len() == 4 => {
                cfg.ifindex = Some(u32::from_le_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]));
            }
            WGDEVICE_A_IFNAME => {
                let s = decode_strz(attr.payload)?;
                if s.is_empty() || s.len() > MAX_IFNAME_LEN {
                    return Err(WgError::InvalidIfname);
                }
                cfg.ifname = Some(s);
            }
            WGDEVICE_A_PRIVATE_KEY if attr.payload.len() == KEY_LEN => {
                let mut k = [0u8; KEY_LEN];
                k.copy_from_slice(attr.payload);
                cfg.private_key = Some(PrivateKey::new(k));
            }
            WGDEVICE_A_PUBLIC_KEY if attr.payload.len() == KEY_LEN => {
                let mut k = [0u8; KEY_LEN];
                k.copy_from_slice(attr.payload);
                cfg.public_key = Some(PublicKey::new(k));
            }
            WGDEVICE_A_LISTEN_PORT if attr.payload.len() == 2 => {
                cfg.listen_port = Some(u16::from_le_bytes([attr.payload[0], attr.payload[1]]));
            }
            WGDEVICE_A_FWMARK if attr.payload.len() == 4 => {
                cfg.fwmark = Some(u32::from_le_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]));
            }
            WGDEVICE_A_FLAGS if attr.payload.len() == 4 => {
                cfg.flags = u32::from_le_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]);
            }
            WGDEVICE_A_PEERS => {
                for peer_attr in NlAttrIter::new(attr.payload) {
                    let peer_attr = peer_attr?;
                    cfg.peers.push(decode_peer(peer_attr.payload)?);
                }
            }
            WGDEVICE_A_IFINDEX
            | WGDEVICE_A_PRIVATE_KEY
            | WGDEVICE_A_PUBLIC_KEY
            | WGDEVICE_A_LISTEN_PORT
            | WGDEVICE_A_FWMARK
            | WGDEVICE_A_FLAGS => return Err(WgError::InvalidNetlink),
            _ => {}
        }
    }
    Ok((hdr, cfg))
}

fn decode_peer(payload: &[u8]) -> Result<WgPeerConfig, WgError> {
    let mut public_key: Option<PublicKey> = None;
    let mut preshared_key: Option<PresharedKey> = None;
    let mut flags = 0u32;
    let mut endpoint = None;
    let mut persistent_keepalive_interval = 0u16;
    let mut allowed_ips = Vec::new();

    for attr in NlAttrIter::new(payload) {
        let attr = attr?;
        match attr.attr_type {
            WGPEER_A_PUBLIC_KEY if attr.payload.len() == KEY_LEN => {
                let mut k = [0u8; KEY_LEN];
                k.copy_from_slice(attr.payload);
                public_key = Some(PublicKey::new(k));
            }
            WGPEER_A_PRESHARED_KEY if attr.payload.len() == KEY_LEN => {
                let mut k = [0u8; KEY_LEN];
                k.copy_from_slice(attr.payload);
                preshared_key = Some(PresharedKey::new(k));
            }
            WGPEER_A_FLAGS if attr.payload.len() == 4 => {
                flags = u32::from_le_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]);
            }
            WGPEER_A_ENDPOINT => {
                endpoint = Some(WgEndpoint::decode_sockaddr(attr.payload)?);
            }
            WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL if attr.payload.len() == 2 => {
                persistent_keepalive_interval =
                    u16::from_le_bytes([attr.payload[0], attr.payload[1]]);
            }
            WGPEER_A_ALLOWEDIPS => {
                for aip_attr in NlAttrIter::new(attr.payload) {
                    let aip_attr = aip_attr?;
                    allowed_ips.push(decode_allowed_ip(aip_attr.payload)?);
                }
            }
            WGPEER_A_PUBLIC_KEY
            | WGPEER_A_PRESHARED_KEY
            | WGPEER_A_FLAGS
            | WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL => return Err(WgError::InvalidNetlink),
            _ => {}
        }
    }

    Ok(WgPeerConfig {
        public_key: public_key.ok_or(WgError::InvalidNetlink)?,
        preshared_key,
        flags,
        endpoint,
        persistent_keepalive_interval,
        allowed_ips,
    })
}

fn decode_allowed_ip(payload: &[u8]) -> Result<IpPrefix, WgError> {
    let mut family: Option<u16> = None;
    let mut ip_bytes: Option<&[u8]> = None;
    let mut cidr: Option<u8> = None;
    for attr in NlAttrIter::new(payload) {
        let attr = attr?;
        match attr.attr_type {
            WGALLOWEDIP_A_FAMILY if attr.payload.len() == 2 => {
                family = Some(u16::from_le_bytes([attr.payload[0], attr.payload[1]]));
            }
            WGALLOWEDIP_A_IPADDR => {
                ip_bytes = Some(attr.payload);
            }
            WGALLOWEDIP_A_CIDR_MASK if attr.payload.len() == 1 => {
                cidr = Some(attr.payload[0]);
            }
            WGALLOWEDIP_A_FAMILY | WGALLOWEDIP_A_CIDR_MASK => {
                return Err(WgError::InvalidNetlink);
            }
            _ => {}
        }
    }
    let cidr = cidr.ok_or(WgError::InvalidNetlink)?;
    let raw = ip_bytes.ok_or(WgError::InvalidNetlink)?;
    match (family, raw.len()) {
        (Some(AF_INET), 4) => {
            let mut b = [0u8; 4];
            b.copy_from_slice(raw);
            IpPrefix::new(IpAddr::V4(b), cidr)
        }
        (Some(AF_INET6), 16) => {
            let mut b = [0u8; 16];
            b.copy_from_slice(raw);
            IpPrefix::new(IpAddr::V6(b), cidr)
        }
        _ => Err(WgError::InvalidNetlink),
    }
}

/// Validates whether `name` is a legal Linux `wg*` interface name (`wg` prefix,
/// 1..=15 ASCII alphanumeric/hyphen/underscore bytes).
pub fn is_wg_ifname(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() >= 3
        && bytes.len() <= MAX_IFNAME_LEN
        && bytes.starts_with(b"wg")
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// `RTNETLINK` link-creation / dump metadata for a `wireguard` interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgLinkInfo {
    /// Interface name (e.g. `wg0`).
    pub ifname: String,
    /// Link MTU (default [`DEFAULT_WG_MTU`]).
    pub mtu: u32,
    /// Link kind string (must equal [`WG_LINK_KIND`]).
    pub kind: String,
}

/// Encodes `RTNETLINK` `IFLA_IFNAME`, `IFLA_MTU`, and `IFLA_LINKINFO` (`wireguard`).
pub fn encode_rtnetlink_linkinfo(info: &WgLinkInfo) -> Result<Vec<u8>, WgError> {
    if info.ifname.is_empty() || info.ifname.len() > MAX_IFNAME_LEN {
        return Err(WgError::InvalidIfname);
    }
    if info.kind != WG_LINK_KIND {
        return Err(WgError::InvalidNetlink);
    }
    let mut w = NlAttrWriter::new();
    w.put_strz(IFLA_IFNAME, &info.ifname)?;
    w.put_u32(IFLA_MTU, info.mtu)?;
    let li = w.begin_nested(IFLA_LINKINFO);
    w.put_strz(IFLA_INFO_KIND, &info.kind)?;
    w.end_nested(li)?;
    Ok(w.into_bytes())
}

/// Decodes `RTNETLINK` attributes for a `wireguard` link.
pub fn decode_rtnetlink_linkinfo(buf: &[u8]) -> Result<WgLinkInfo, WgError> {
    let mut ifname = None;
    let mut mtu = DEFAULT_WG_MTU;
    let mut kind = None;
    for attr in NlAttrIter::new(buf) {
        let attr = attr?;
        match attr.attr_type {
            IFLA_IFNAME => {
                let s = decode_strz(attr.payload)?;
                if s.is_empty() || s.len() > MAX_IFNAME_LEN {
                    return Err(WgError::InvalidIfname);
                }
                ifname = Some(s);
            }
            IFLA_MTU if attr.payload.len() == 4 => {
                mtu = u32::from_le_bytes([
                    attr.payload[0],
                    attr.payload[1],
                    attr.payload[2],
                    attr.payload[3],
                ]);
            }
            IFLA_MTU => return Err(WgError::InvalidNetlink),
            IFLA_LINKINFO => {
                for sub in NlAttrIter::new(attr.payload) {
                    let sub = sub?;
                    if sub.attr_type == IFLA_INFO_KIND {
                        kind = Some(decode_strz(sub.payload)?);
                    }
                }
            }
            _ => {}
        }
    }
    let kind = kind.ok_or(WgError::InvalidNetlink)?;
    if kind != WG_LINK_KIND {
        return Err(WgError::InvalidNetlink);
    }
    Ok(WgLinkInfo {
        ifname: ifname.ok_or(WgError::InvalidNetlink)?,
        mtu,
        kind,
    })
}

/// Metadata describing `tailscale0` so kernel `wg*` interfaces can coexist
/// without port, firewall-mark, routing-table, or name collisions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailscaleCoexistence {
    /// Tailscale interface name (`tailscale0` by default).
    pub ifname: String,
    /// UDP port reserved by Tailscale (`41641` by default).
    pub listen_port: u16,
    /// Firewall mark reserved by Tailscale (`0x80000` by default).
    pub fwmark: u32,
    /// Policy-routing table ID reserved by Tailscale (`52` by default).
    pub route_table: u32,
    /// Tailscale tunnel MTU (`1280` by default).
    pub mtu: u32,
    /// Cyrene control TCP port expected over `tailscale0` (`6768`).
    pub control_tcp_port: u16,
}

impl Default for TailscaleCoexistence {
    fn default() -> Self {
        Self::cyrene_defaults()
    }
}

impl TailscaleCoexistence {
    /// Standard `tailscale0` coexistence reservations for Cyrene.
    pub fn cyrene_defaults() -> Self {
        Self {
            ifname: String::from(TAILSCALE_IFNAME),
            listen_port: TAILSCALE_DEFAULT_PORT,
            fwmark: TAILSCALE_DEFAULT_FWMARK,
            route_table: TAILSCALE_DEFAULT_ROUTE_TABLE,
            mtu: TAILSCALE_DEFAULT_MTU,
            control_tcp_port: CYRENE_CONTROL_TCP_PORT,
        }
    }

    /// Checks a candidate kernel `wg*` interface configuration against
    /// `tailscale0` reservations.
    pub fn check_wg_device(
        &self,
        ifname: &str,
        listen_port: u16,
        fwmark: u32,
        route_table: u32,
    ) -> CoexistenceStatus {
        if ifname == self.ifname {
            return CoexistenceStatus::InterfaceNameConflict;
        }
        if listen_port != 0 && listen_port == self.listen_port {
            return CoexistenceStatus::ListenPortConflict;
        }
        if fwmark != 0 && fwmark == self.fwmark {
            return CoexistenceStatus::FwmarkConflict;
        }
        if route_table != 0 && route_table == self.route_table {
            return CoexistenceStatus::RouteTableConflict;
        }
        CoexistenceStatus::Compatible
    }
}

/// Result of checking a `wg*` interface against `tailscale0` coexistence rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoexistenceStatus {
    /// No resource conflict detected.
    Compatible,
    /// Candidate reuses `tailscale0`'s interface name.
    InterfaceNameConflict,
    /// Candidate collides with `tailscale0`'s UDP listen port.
    ListenPortConflict,
    /// Candidate collides with `tailscale0`'s routing bypass fwmark.
    FwmarkConflict,
    /// Candidate collides with `tailscale0`'s policy-routing table ID.
    RouteTableConflict,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genetlink_device_roundtrip() {
        let cfg = WgDeviceConfig {
            ifindex: Some(7),
            ifname: Some(String::from("wg0")),
            private_key: Some(PrivateKey::new([0x11; KEY_LEN])),
            public_key: Some(PublicKey::new([0x22; KEY_LEN])),
            flags: WGDEVICE_F_REPLACE_PEERS,
            listen_port: Some(51820),
            fwmark: Some(0x1234),
            peers: alloc::vec![WgPeerConfig {
                public_key: PublicKey::new([0x33; KEY_LEN]),
                preshared_key: Some(PresharedKey::new([0x44; KEY_LEN])),
                flags: WGPEER_F_REPLACE_ALLOWEDIPS,
                endpoint: Some(WgEndpoint::V4([198, 51, 100, 10], 51820)),
                persistent_keepalive_interval: 25,
                allowed_ips: alloc::vec![
                    IpPrefix::new(IpAddr::v4(10, 10, 0, 0), 16).unwrap(),
                    IpPrefix::new(
                        IpAddr::v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                        128
                    )
                    .unwrap(),
                ],
            }],
        };

        let wire = encode_genl_device_cmd(WG_CMD_SET_DEVICE, &cfg).unwrap();
        let (hdr, dec) = decode_genl_device_cmd(&wire).unwrap();
        assert_eq!(hdr.cmd, WG_CMD_SET_DEVICE);
        assert_eq!(hdr.version, WG_GENL_VERSION);
        assert_eq!(dec.ifindex, Some(7));
        assert_eq!(dec.ifname.as_deref(), Some("wg0"));
        assert_eq!(dec.flags, WGDEVICE_F_REPLACE_PEERS);
        assert_eq!(dec.listen_port, Some(51820));
        assert_eq!(dec.fwmark, Some(0x1234));
        assert_eq!(dec.peers.len(), 1);
        assert_eq!(
            dec.peers[0].endpoint,
            Some(WgEndpoint::V4([198, 51, 100, 10], 51820))
        );
        assert_eq!(dec.peers[0].persistent_keepalive_interval, 25);
        assert_eq!(dec.peers[0].allowed_ips.len(), 2);
    }

    #[test]
    fn rtnetlink_linkinfo_and_tailscale_coexistence() {
        assert!(is_wg_ifname("wg0"));
        assert!(is_wg_ifname("wg-cyrene1"));
        assert!(!is_wg_ifname("wg"));
        assert!(!is_wg_ifname("tailscale0"));

        let info = WgLinkInfo {
            ifname: String::from("wg0"),
            mtu: DEFAULT_WG_MTU,
            kind: String::from(WG_LINK_KIND),
        };
        let encoded = encode_rtnetlink_linkinfo(&info).unwrap();
        assert_eq!(decode_rtnetlink_linkinfo(&encoded), Ok(info));

        let ts = TailscaleCoexistence::cyrene_defaults();
        assert_eq!(
            ts.check_wg_device("wg0", 51820, 0x100, 100),
            CoexistenceStatus::Compatible
        );
        assert_eq!(
            ts.check_wg_device("tailscale0", 51820, 0x100, 100),
            CoexistenceStatus::InterfaceNameConflict
        );
        assert_eq!(
            ts.check_wg_device("wg0", TAILSCALE_DEFAULT_PORT, 0x100, 100),
            CoexistenceStatus::ListenPortConflict
        );
        assert_eq!(
            ts.check_wg_device("wg0", 51820, TAILSCALE_DEFAULT_FWMARK, 100),
            CoexistenceStatus::FwmarkConflict
        );
        assert_eq!(
            ts.check_wg_device("wg0", 51820, 0x100, TAILSCALE_DEFAULT_ROUTE_TABLE),
            CoexistenceStatus::RouteTableConflict
        );
    }

    #[test]
    fn rejects_malformed_netlink_lengths() {
        // nla_len smaller than header (2 < 4).
        let bad = [2u8, 0, 1, 0];
        let mut iter = NlAttrIter::new(&bad);
        assert_eq!(iter.next(), Some(Err(WgError::InvalidNetlink)));
        assert_eq!(iter.next(), None);

        // nla_len exceeding buffer.
        let truncated = [20u8, 0, 1, 0, 0xaa, 0xbb];
        let mut iter = NlAttrIter::new(&truncated);
        assert_eq!(iter.next(), Some(Err(WgError::InvalidNetlink)));
    }

    #[test]
    fn nlmsg_header_and_ctrl_getfamily_roundtrip() {
        let reply =
            encode_ctrl_family_reply(42, 7, WG_GENL_NAME, WG_GENL_FAMILY_ID, WG_GENL_VERSION)
                .unwrap();
        let (hdr, body) = NlMsgHeader::decode(&reply).unwrap();
        assert_eq!(hdr.msg_type, GENL_ID_CTRL);
        assert_eq!(hdr.seq, 42);
        assert_eq!(hdr.pid, 7);
        let (ghdr, attrs) = GenlHeader::decode(body).unwrap();
        assert_eq!(ghdr.cmd, CTRL_CMD_GETFAMILY);
        assert_eq!(
            decode_ctrl_getfamily_name(attrs).unwrap().as_deref(),
            Some(WG_GENL_NAME)
        );
        let ack = encode_nlmsg_error(0, &hdr);
        let (ahdr, abody) = NlMsgHeader::decode(&ack).unwrap();
        assert_eq!(ahdr.msg_type, NLMSG_ERROR);
        assert_eq!(&abody[..4], &0i32.to_le_bytes());
        assert_eq!(NlMsgHeader::decode(&[0u8; 8]), Err(WgError::InvalidNetlink));
    }
}
