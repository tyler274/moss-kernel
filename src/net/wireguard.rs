#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Kernel WireGuard (`wg*`), Generic Netlink (`NETLINK_GENERIC`), and UDP
//! transport adapter.
//!
//! Wraps the pure-safe [`libkernel_net_wg`] state machines together with the
//! production [`RealWireGuardCrypto`] backend (RFC 7748 X25519, RFC 7693
//! BLAKE2s, RFC 8439 ChaCha20-Poly1305, XChaCha20-Poly1305, and monotonic
//! TAI64N timestamps).
//!
//! This module contains zero `unsafe` code and remains dormant until userspace
//! configures a `wg*` interface through `RTNETLINK` or `NETLINK_GENERIC`.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::pin::Pin;

use async_trait::async_trait;
use libkernel::error::syscall_error::{EINVAL, ENOENT, kern_err_to_syscall};
use libkernel::error::{FsError, KernelError, Result};
use libkernel::memory::address::UA;
use libkernel::proc::caps::CapabilitiesFlags;
pub use libkernel_net_wg::*;

use crate::fs::fops::FileOps;
use crate::fs::open_file::FileCtx;
use crate::memory::uaccess::{copy_from_user_slice, copy_to_user_slice};
use crate::net::SockAddr;
use crate::net::sops::{RecvFlags, SendFlags, SocketOps};
use crate::sched::current_work;
use crate::sync::SpinLock;

/// Maximum accepted `NETLINK_GENERIC` request length (bytes).
const MAX_GENL_MSG_LEN: usize = 65_536;
/// Maximum queued replies per `GenlWgSocket`.
const MAX_GENL_REPLY_QUEUE: usize = 64;
/// Linux `SOCK_RAW` socket type value.
pub const SOCK_RAW: i32 = 3;
/// Default dormant WireGuard interface name created on first netlink access.
pub const DEFAULT_WG_IFNAME: &str = "wg0";

/// Global registry of kernel-managed `wg*` WireGuard interfaces.
static WG_REGISTRY: SpinLock<Option<WgRegistry>> = SpinLock::new(None);

/// Maps a [`WgError`] into the closest [`KernelError`].
pub const fn map_wg_error(err: WgError) -> KernelError {
    match err {
        WgError::InvalidLength
        | WgError::BufferTooSmall
        | WgError::InvalidMessageType
        | WgError::InvalidKey
        | WgError::InvalidPrefix
        | WgError::InvalidNetlink
        | WgError::InvalidIfname => KernelError::InvalidValue,
        WgError::AuthFailed | WgError::ReplayRejected | WgError::KeyExpired => {
            KernelError::NotPermitted
        }
        WgError::UnknownIndex => KernelError::Fs(FsError::NotFound),
        WgError::InvalidState => KernelError::InUse,
        WgError::RetryExhausted | WgError::QuotaExceeded => KernelError::TryAgain,
    }
}

fn require_net_admin() -> Result<()> {
    let caller = current_work();
    let creds = caller.creds.lock_save_irq();
    let euid: u32 = creds.euid().into();
    if euid == 0 || creds.caps().is_capable(CapabilitiesFlags::CAP_NET_ADMIN) {
        Ok(())
    } else {
        Err(KernelError::NotPermitted)
    }
}

/// Action emitted by [`WgDevice::handle_udp_ingress`].
pub enum WgIngressOutcome {
    /// Respond to the sender with a `HandshakeResponse` (`type = 2`).
    HandshakeResponse(HandshakeResponse),
    /// Respond to the sender with a stateless `CookieReply` (`type = 3`).
    CookieReply(CookieReply),
    /// Authenticated, decrypted plaintext routed from `peer`.
    TransportPlaintext(PublicKey, Vec<u8>),
    /// Packet processed with no outbound response required.
    Accepted,
}

/// Per-peer runtime state inside a kernel [`WgDevice`].
pub struct WgPeerState {
    /// Static peer identity public key.
    pub public_key: PublicKey,
    /// Optional pre-shared key (`Noise_IKpsk2`, zeroized on drop).
    pub preshared_key: Option<PresharedKey>,
    /// Peer UDP endpoint.
    pub endpoint: Option<WgEndpoint>,
    /// Persistent keepalive interval in seconds (`0` disables).
    pub persistent_keepalive_interval: u16,
    /// Peer `AllowedIPs` list mirrored into the device's radix trie.
    pub allowed_ips: Vec<IpPrefix>,
    /// Per-peer `Noise_IKpsk2` handshake state machine.
    pub handshake: HandshakeState,
    /// Per-peer 3-slot session keypair manager.
    pub key_slots: KeySlotManager,
    /// Per-peer rekey / keepalive timer tracker.
    pub timers: HandshakeTimers,
    /// Last monotonic TAI64N timestamp sent to this peer.
    pub last_tai64n: Option<Tai64n>,
    /// Cumulative authenticated RX bytes.
    pub rx_bytes: u64,
    /// Cumulative encrypted TX bytes.
    pub tx_bytes: u64,
}

impl WgPeerState {
    fn new(cfg: WgPeerConfig) -> Self {
        Self {
            public_key: cfg.public_key,
            preshared_key: cfg.preshared_key,
            endpoint: cfg.endpoint,
            persistent_keepalive_interval: cfg.persistent_keepalive_interval,
            allowed_ips: cfg.allowed_ips,
            handshake: HandshakeState::new(),
            key_slots: KeySlotManager::new(),
            timers: HandshakeTimers {
                persistent_keepalive_secs: cfg.persistent_keepalive_interval,
                ..HandshakeTimers::default()
            },
            last_tai64n: None,
            rx_bytes: 0,
            tx_bytes: 0,
        }
    }

    /// Generates a strictly monotonic TAI64N timestamp for the next initiation.
    pub fn next_timestamp(&mut self, unix_secs: u64, nanos: u32) -> Tai64n {
        let ts = Tai64n::from_unix_monotonic(unix_secs, nanos, self.last_tai64n.as_ref());
        self.last_tai64n = Some(ts);
        ts
    }
}

/// Kernel WireGuard device backed by [`RealWireGuardCrypto`].
pub struct WgDevice {
    /// Interface index (`ifindex`).
    pub ifindex: u32,
    /// Interface name (`wg*`).
    pub ifname: String,
    /// Link MTU (default [`DEFAULT_WG_MTU`]).
    pub mtu: u32,
    /// Optional static keypair (private key zeroized on drop).
    pub keypair: Option<Keypair>,
    /// UDP listen port.
    pub listen_port: u16,
    /// Routing firewall mark (`fwmark`).
    pub fwmark: u32,
    /// Policy-routing table ID (checked against `tailscale0`).
    pub route_table: u32,
    /// Peer lookup map keyed by static public key.
    pub peers: BTreeMap<PublicKey, WgPeerState>,
    /// Cryptokey-routing dual-stack radix trie mapping `AllowedIPs` -> `PeerId`.
    pub allowed_ips: AllowedIps,
    /// Peer index map backing `AllowedIps` lookups.
    pub peer_index: BTreeMap<PeerId, PublicKey>,
    /// Responder cookie checker rotated when a static keypair is installed.
    cookie_checker: Option<CookieChecker>,
    /// Monotonic peer ID counter.
    next_peer_id: u32,
    /// Monotonic session index counter.
    next_session_index: u32,
}

impl WgDevice {
    /// Creates a new dormant `wg*` device after validating `ifname` and
    /// `tailscale0` coexistence constraints.
    pub fn new(
        ifindex: u32,
        ifname: String,
        mtu: u32,
        listen_port: u16,
        fwmark: u32,
        route_table: u32,
        tailscale: &TailscaleCoexistence,
    ) -> Result<Self> {
        if !is_wg_ifname(&ifname) {
            return Err(KernelError::InvalidValue);
        }
        if tailscale.check_wg_device(&ifname, listen_port, fwmark, route_table)
            != CoexistenceStatus::Compatible
        {
            return Err(KernelError::InUse);
        }
        Ok(Self {
            ifindex,
            ifname,
            mtu: if mtu == 0 { DEFAULT_WG_MTU } else { mtu },
            keypair: None,
            listen_port,
            fwmark,
            route_table,
            peers: BTreeMap::new(),
            allowed_ips: AllowedIps::new(),
            peer_index: BTreeMap::new(),
            cookie_checker: None,
            next_peer_id: 1,
            next_session_index: 1,
        })
    }

    /// Allocates a non-zero local WireGuard session index.
    pub fn alloc_session_index(&mut self) -> u32 {
        let idx = self.next_session_index;
        self.next_session_index = self.next_session_index.wrapping_add(1).max(1);
        idx
    }

    /// Atomically applies a decoded `WG_CMD_SET_DEVICE` configuration using
    /// [`RealWireGuardCrypto`] for public-key derivation.
    ///
    /// All coexistence checks, `WGDEVICE_F_REPLACE_PEERS` resets, peer updates,
    /// and `AllowedIps` trie insertions are validated and staged before any
    /// field of `self` is mutated, ensuring zero partial state on error (for
    /// example mid-batch `QuotaExceeded`).
    pub fn apply_config(
        &mut self,
        cfg: WgDeviceConfig,
        tailscale: &TailscaleCoexistence,
    ) -> Result<()> {
        let crypto = RealWireGuardCrypto::new();
        let next_port = cfg.listen_port.unwrap_or(self.listen_port);
        let next_mark = cfg.fwmark.unwrap_or(self.fwmark);
        if tailscale.check_wg_device(&self.ifname, next_port, next_mark, self.route_table)
            != CoexistenceStatus::Compatible
        {
            return Err(KernelError::InUse);
        }

        let replace_peers = (cfg.flags & WGDEVICE_F_REPLACE_PEERS) != 0;
        let mut staged_allowed_ips = if replace_peers {
            AllowedIps::new()
        } else {
            self.allowed_ips.clone()
        };
        let mut staged_peer_index = if replace_peers {
            BTreeMap::new()
        } else {
            self.peer_index.clone()
        };
        let mut staged_next_peer_id = if replace_peers { 1 } else { self.next_peer_id };
        let mut staged_present: BTreeMap<PublicKey, bool> = if replace_peers {
            BTreeMap::new()
        } else {
            self.peers.keys().map(|&k| (k, true)).collect()
        };

        // Stage and validate every AllowedIPs and peer-index transition before
        // touching `self` (no cloning of private keys or PSKs).
        for peer_cfg in &cfg.peers {
            let pk = peer_cfg.public_key;
            if pk.is_zero() {
                return Err(KernelError::InvalidValue);
            }
            if (peer_cfg.flags & WGPEER_F_REMOVE_ME) != 0 {
                if let Some(id) = staged_peer_index
                    .iter()
                    .find_map(|(&id, &k)| (k == pk).then_some(id))
                {
                    staged_allowed_ips.remove_peer(id);
                    staged_peer_index.remove(&id);
                }
                staged_present.remove(&pk);
                continue;
            }
            if (peer_cfg.flags & WGPEER_F_UPDATE_ONLY) != 0 && !staged_present.contains_key(&pk) {
                continue;
            }
            let replace_ips = (peer_cfg.flags & WGPEER_F_REPLACE_ALLOWEDIPS) != 0;
            let peer_id = if let Some(id) = staged_peer_index
                .iter()
                .find_map(|(&id, &k)| (k == pk).then_some(id))
            {
                id
            } else {
                let id = PeerId(staged_next_peer_id);
                staged_next_peer_id = staged_next_peer_id.wrapping_add(1).max(1);
                staged_peer_index.insert(id, pk);
                id
            };
            if replace_ips {
                staged_allowed_ips.remove_peer(peer_id);
            }
            for prefix in &peer_cfg.allowed_ips {
                staged_allowed_ips
                    .insert(*prefix, peer_id)
                    .map_err(map_wg_error)?;
            }
            staged_present.insert(pk, true);
        }

        // Derive the new keypair before the infallible commit step.
        let next_keypair = match cfg.private_key {
            Some(priv_key) if priv_key.is_all_zero() => Some(None),
            Some(priv_key) => Some(Some(Keypair::from_private(&crypto, priv_key))),
            None => None,
        };

        // Infallible commit: no `?` or fallible calls below this point.
        self.listen_port = next_port;
        self.fwmark = next_mark;
        if let Some(kp_opt) = next_keypair {
            if let Some(ref kp) = kp_opt {
                let secret_seed = SymmetricKey::new(blake2s_256(kp.public.as_bytes()));
                self.cookie_checker = Some(CookieChecker::new(&crypto, &kp.public, secret_seed, 0));
            } else {
                self.cookie_checker = None;
            }
            self.keypair = kp_opt;
        }

        self.allowed_ips = staged_allowed_ips;
        self.peer_index = staged_peer_index;
        self.next_peer_id = staged_next_peer_id;
        if replace_peers {
            self.peers.clear();
        }

        for peer_cfg in cfg.peers {
            let pk = peer_cfg.public_key;
            if (peer_cfg.flags & WGPEER_F_REMOVE_ME) != 0 {
                self.peers.remove(&pk);
                continue;
            }
            if (peer_cfg.flags & WGPEER_F_UPDATE_ONLY) != 0 && !self.peers.contains_key(&pk) {
                continue;
            }
            let replace_ips = (peer_cfg.flags & WGPEER_F_REPLACE_ALLOWEDIPS) != 0;
            if let Some(existing) = self.peers.get_mut(&pk) {
                if peer_cfg.preshared_key.is_some() {
                    existing.preshared_key = peer_cfg.preshared_key;
                }
                if peer_cfg.endpoint.is_some() {
                    existing.endpoint = peer_cfg.endpoint;
                }
                existing.persistent_keepalive_interval = peer_cfg.persistent_keepalive_interval;
                existing.timers.persistent_keepalive_secs = peer_cfg.persistent_keepalive_interval;
                if replace_ips {
                    existing.allowed_ips = peer_cfg.allowed_ips;
                } else {
                    existing.allowed_ips.extend(peer_cfg.allowed_ips);
                }
            } else {
                self.peers.insert(pk, WgPeerState::new(peer_cfg));
            }
        }
        Ok(())
    }

    /// Exports current device state as a `WgDeviceConfig` (redacting private
    /// keys and PSKs from `GET_DEVICE` dumps).
    pub fn snapshot_config(&self) -> WgDeviceConfig {
        let peers = self
            .peers
            .values()
            .map(|p| WgPeerConfig {
                public_key: p.public_key,
                preshared_key: None,
                flags: 0,
                endpoint: p.endpoint,
                persistent_keepalive_interval: p.persistent_keepalive_interval,
                allowed_ips: p.allowed_ips.clone(),
            })
            .collect();
        WgDeviceConfig {
            ifindex: Some(self.ifindex),
            ifname: Some(self.ifname.clone()),
            private_key: None,
            public_key: self.keypair.as_ref().map(|kp| kp.public),
            flags: 0,
            listen_port: Some(self.listen_port),
            fwmark: Some(self.fwmark),
            peers,
        }
    }

    /// Routes a plaintext destination IP address via `AllowedIPs` cryptokey
    /// routing, returning the owning peer's static public key if matched.
    pub fn route_peer_for_dst(&self, dst: IpAddr) -> Option<PublicKey> {
        let peer_id = self.allowed_ips.lookup(dst)?;
        self.peer_index.get(&peer_id).copied()
    }

    /// Processes an incoming UDP WireGuard datagram using
    /// [`RealWireGuardCrypto`] and the device's `AllowedIps`/key-slot state.
    pub fn handle_udp_ingress(
        &mut self,
        src_addr: &[u8],
        packet: &[u8],
        now_secs: u64,
        local_ephemeral: Option<Keypair>,
        cookie_nonce: Option<[u8; XNONCE_LEN]>,
        under_load: bool,
    ) -> Result<WgIngressOutcome> {
        let crypto = RealWireGuardCrypto::new();
        let msg_type = peek_message_type(packet).map_err(map_wg_error)?;

        match msg_type {
            MSG_TYPE_HANDSHAKE_INIT => {
                let init = HandshakeInitiation::decode(packet).map_err(map_wg_error)?;
                let checker = self.cookie_checker.as_ref().ok_or(KernelError::InUse)?;
                match checker.verify_macs(
                    &crypto,
                    &packet[..HANDSHAKE_INIT_MAC1_OFFSET],
                    &init.mac1,
                    &init.mac2,
                    src_addr,
                    under_load,
                ) {
                    CookieCheckResult::InvalidMac1 => return Err(KernelError::NotPermitted),
                    CookieCheckResult::NeedCookie => {
                        let nonce = cookie_nonce.ok_or(KernelError::TryAgain)?;
                        let reply = checker
                            .create_cookie_reply(
                                &crypto,
                                init.sender_index,
                                nonce,
                                &init.mac1,
                                src_addr,
                            )
                            .map_err(map_wg_error)?;
                        return Ok(WgIngressOutcome::CookieReply(reply));
                    }
                    CookieCheckResult::Valid => {}
                }
                let local_static = self.keypair.as_ref().ok_or(KernelError::InUse)?;
                let local_eph = local_ephemeral.ok_or(KernelError::InvalidValue)?;
                let local_idx = self.next_session_index;
                self.next_session_index = self.next_session_index.wrapping_add(1).max(1);

                // Match the peer whose static identity decrypts and authenticates `init`.
                let peer_keys: Vec<PublicKey> = self.peers.keys().copied().collect();
                for pk in peer_keys {
                    let peer = self.peers.get_mut(&pk).expect("peer present");
                    let psk = peer
                        .preshared_key
                        .as_ref()
                        .map_or_else(PresharedKey::zeroed, PresharedKey::clone_secret);
                    let eph_pair = Keypair::from_private(&crypto, local_eph.private.clone_secret());
                    if let Ok((resp, kp)) = peer.handshake.respond(
                        &crypto,
                        local_static,
                        &pk,
                        eph_pair,
                        &psk,
                        local_idx,
                        &init,
                        now_secs,
                    ) {
                        peer.key_slots.install_responder(kp);
                        return Ok(WgIngressOutcome::HandshakeResponse(resp));
                    }
                }
                Err(KernelError::NotPermitted)
            }
            MSG_TYPE_HANDSHAKE_RESP => {
                let resp = HandshakeResponse::decode(packet).map_err(map_wg_error)?;
                let local_static = self.keypair.as_ref().ok_or(KernelError::InUse)?;
                for peer in self.peers.values_mut() {
                    if peer.handshake.phase() != HandshakePhase::InitiatorSent {
                        continue;
                    }
                    let psk = peer
                        .preshared_key
                        .as_ref()
                        .map_or_else(PresharedKey::zeroed, PresharedKey::clone_secret);
                    if let Ok(kp) = peer.handshake.finalize_initiator(
                        &crypto,
                        local_static,
                        &psk,
                        &resp,
                        now_secs,
                    ) {
                        peer.key_slots.install_initiator(kp);
                        peer.timers.last_handshake_secs = now_secs;
                        return Ok(WgIngressOutcome::Accepted);
                    }
                }
                Err(KernelError::Fs(FsError::NotFound))
            }
            MSG_TYPE_TRANSPORT_DATA => {
                let (hdr, ct) = TransportHeader::decode(packet).map_err(map_wg_error)?;
                let pt_len = ct
                    .len()
                    .checked_sub(TAG_LEN)
                    .ok_or(KernelError::InvalidValue)?;
                let mut out = vec![0u8; pt_len];
                for (&pk, peer) in &mut self.peers {
                    let is_next = peer
                        .key_slots
                        .next
                        .as_ref()
                        .is_some_and(|k| k.local_index == hdr.receiver_index);
                    if let Some(kp) = peer.key_slots.find_by_index_mut(hdr.receiver_index) {
                        let dec = kp
                            .decrypt_transport(&crypto, &hdr, ct, now_secs, &mut out)
                            .map_err(map_wg_error)?;
                        if is_next {
                            peer.key_slots.promote_next();
                        }
                        out.truncate(dec);
                        peer.rx_bytes = peer.rx_bytes.saturating_add(dec as u64);
                        peer.timers.last_data_recv_secs = now_secs;
                        return Ok(WgIngressOutcome::TransportPlaintext(pk, out));
                    }
                }
                zeroize_bytes(&mut out);
                Err(KernelError::Fs(FsError::NotFound))
            }
            _ => Err(KernelError::InvalidValue),
        }
    }

    /// Encrypts an outbound plaintext packet for the peer matched by `dst`
    /// via `AllowedIps`, returning `(peer_endpoint, wire_packet)`.
    pub fn handle_udp_egress(
        &mut self,
        dst: IpAddr,
        plaintext: &[u8],
        now_secs: u64,
    ) -> Result<(Option<WgEndpoint>, Vec<u8>)> {
        let crypto = RealWireGuardCrypto::new();
        let peer_pk = self
            .route_peer_for_dst(dst)
            .ok_or(KernelError::Fs(FsError::NotFound))?;
        let peer = self
            .peers
            .get_mut(&peer_pk)
            .ok_or(KernelError::Fs(FsError::NotFound))?;
        let kp = peer.key_slots.current.as_mut().ok_or(KernelError::InUse)?;
        let ct_cap = plaintext
            .len()
            .checked_add(TAG_LEN)
            .ok_or(KernelError::TooLarge)?;
        let mut wire = vec![0u8; TRANSPORT_HEADER_LEN + ct_cap];
        let (hdr, ct_len) = kp
            .encrypt_transport(
                &crypto,
                plaintext,
                now_secs,
                &mut wire[TRANSPORT_HEADER_LEN..],
            )
            .map_err(map_wg_error)?;
        wire[..TRANSPORT_HEADER_LEN].copy_from_slice(&hdr.encode());
        wire.truncate(TRANSPORT_HEADER_LEN + ct_len);
        peer.tx_bytes = peer.tx_bytes.saturating_add(plaintext.len() as u64);
        peer.timers.last_data_sent_secs = now_secs;
        Ok((peer.endpoint, wire))
    }
}

/// Multi-interface registry enforcing `tailscale0` coexistence checks.
pub struct WgRegistry {
    devices: BTreeMap<String, WgDevice>,
    next_ifindex: u32,
    tailscale: TailscaleCoexistence,
}

impl Default for WgRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl WgRegistry {
    /// Creates an empty registry using Cyrene `tailscale0` defaults.
    pub fn new() -> Self {
        Self {
            devices: BTreeMap::new(),
            next_ifindex: 100,
            tailscale: TailscaleCoexistence::cyrene_defaults(),
        }
    }

    /// Ensures the default dormant `wg0` device exists for `genetlink` control.
    pub fn ensure_default_device(&mut self) -> Result<u32> {
        if let Some(dev) = self.devices.get(DEFAULT_WG_IFNAME) {
            return Ok(dev.ifindex);
        }
        let ifindex = self.next_ifindex;
        self.next_ifindex = self.next_ifindex.wrapping_add(1).max(100);
        let dev = WgDevice::new(
            ifindex,
            String::from(DEFAULT_WG_IFNAME),
            DEFAULT_WG_MTU,
            0,
            0,
            0,
            &self.tailscale,
        )?;
        self.devices.insert(String::from(DEFAULT_WG_IFNAME), dev);
        Ok(ifindex)
    }

    /// Registers a `wg*` link from encoded `RTNETLINK` `IFLA_*` attributes.
    pub fn register_link(&mut self, rtnetlink_buf: &[u8]) -> Result<u32> {
        let info = decode_rtnetlink_linkinfo(rtnetlink_buf).map_err(map_wg_error)?;
        if self.devices.contains_key(&info.ifname) {
            return Err(KernelError::Fs(FsError::AlreadyExists));
        }
        let ifindex = self.next_ifindex;
        self.next_ifindex = self.next_ifindex.wrapping_add(1).max(100);
        let dev = WgDevice::new(
            ifindex,
            info.ifname.clone(),
            info.mtu,
            0,
            0,
            0,
            &self.tailscale,
        )?;
        self.devices.insert(info.ifname, dev);
        Ok(ifindex)
    }

    /// Encodes `RTNETLINK` link info for an existing `wg*` device.
    pub fn dump_link(&self, ifname: &str) -> Result<Vec<u8>> {
        let dev = self
            .devices
            .get(ifname)
            .ok_or(KernelError::Fs(FsError::NotFound))?;
        let info = WgLinkInfo {
            ifname: dev.ifname.clone(),
            mtu: dev.mtu,
            kind: String::from(WG_LINK_KIND),
        };
        encode_rtnetlink_linkinfo(&info).map_err(map_wg_error)
    }

    /// Dispatches a `genetlink` WireGuard command (`WG_CMD_GET_DEVICE` or
    /// `WG_CMD_SET_DEVICE`). Returns the encoded reply for `GET_DEVICE`.
    pub fn handle_genl_cmd(&mut self, buf: &[u8]) -> Result<Option<Vec<u8>>> {
        let (hdr, cfg) = decode_genl_device_cmd(buf).map_err(map_wg_error)?;
        let ifname = if let Some(ref name) = cfg.ifname {
            name.clone()
        } else if let Some(idx) = cfg.ifindex {
            self.devices
                .values()
                .find(|d| d.ifindex == idx)
                .map(|d| d.ifname.clone())
                .ok_or(KernelError::Fs(FsError::NotFound))?
        } else {
            return Err(KernelError::InvalidValue);
        };

        match hdr.cmd {
            WG_CMD_SET_DEVICE => {
                let dev = self
                    .devices
                    .get_mut(&ifname)
                    .ok_or(KernelError::Fs(FsError::NotFound))?;
                dev.apply_config(cfg, &self.tailscale)?;
                Ok(None)
            }
            WG_CMD_GET_DEVICE => {
                let dev = self
                    .devices
                    .get(&ifname)
                    .ok_or(KernelError::Fs(FsError::NotFound))?;
                let snap = dev.snapshot_config();
                let reply =
                    encode_genl_device_cmd(WG_CMD_GET_DEVICE, &snap).map_err(map_wg_error)?;
                Ok(Some(reply))
            }
            _ => Err(KernelError::InvalidValue),
        }
    }

    /// Returns the number of registered `wg*` interfaces.
    pub fn len(&self) -> usize {
        self.devices.len()
    }

    /// Returns `true` when no `wg*` interfaces are registered.
    pub fn is_empty(&self) -> bool {
        self.devices.is_empty()
    }
}

/// Registers a `wg*` interface in the global kernel registry from `RTNETLINK`
/// attributes.
pub fn register_link(rtnetlink_buf: &[u8]) -> Result<u32> {
    let mut guard = WG_REGISTRY.lock_save_irq();
    let reg = guard.get_or_insert_with(WgRegistry::new);
    reg.register_link(rtnetlink_buf)
}

/// Encodes `RTNETLINK` attributes for a registered `wg*` interface.
pub fn dump_link(ifname: &str) -> Result<Vec<u8>> {
    let mut guard = WG_REGISTRY.lock_save_irq();
    let reg = guard.get_or_insert_with(WgRegistry::new);
    reg.dump_link(ifname)
}

/// Dispatches a `genetlink` WireGuard command against the global kernel
/// registry.
pub fn handle_genl_cmd(buf: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut guard = WG_REGISTRY.lock_save_irq();
    let reg = guard.get_or_insert_with(WgRegistry::new);
    let _ = reg.ensure_default_device();
    reg.handle_genl_cmd(buf)
}

/// Returns the count of currently registered `wg*` interfaces.
pub fn device_count() -> usize {
    let guard = WG_REGISTRY.lock_save_irq();
    guard.as_ref().map_or(0, WgRegistry::len)
}

/// Live `AF_NETLINK` / `NETLINK_GENERIC` socket servicing `GENL_ID_CTRL`
/// (`CTRL_CMD_GETFAMILY` for `"wireguard"`) and `WG_GENL_FAMILY_ID`
/// (`WG_CMD_GET_DEVICE` / `WG_CMD_SET_DEVICE`).
pub struct GenlWgSocket {
    replies: SpinLock<VecDeque<Vec<u8>>>,
}

impl Default for GenlWgSocket {
    fn default() -> Self {
        Self::new()
    }
}

impl GenlWgSocket {
    /// Creates a new `NETLINK_GENERIC` WireGuard control socket.
    pub const fn new() -> Self {
        Self {
            replies: SpinLock::new(VecDeque::new()),
        }
    }

    fn enqueue_reply(&self, msg: Vec<u8>) -> Result<()> {
        let mut q = self.replies.lock_save_irq();
        if q.len() >= MAX_GENL_REPLY_QUEUE {
            return Err(KernelError::BufferFull);
        }
        q.push_back(msg);
        Ok(())
    }

    fn process_request(&self, req: &[u8]) -> Result<()> {
        let Ok((nlhdr, payload)) = NlMsgHeader::decode(req) else {
            let synthetic = NlMsgHeader {
                len: req.len().min(u32::MAX as usize) as u32,
                msg_type: 0,
                flags: 0,
                seq: 0,
                pid: 0,
            };
            return self.enqueue_reply(encode_nlmsg_error(EINVAL as i32, &synthetic));
        };

        let reply = match nlhdr.msg_type {
            GENL_ID_CTRL => {
                let Ok((ghdr, attrs)) = GenlHeader::decode(payload) else {
                    return self.enqueue_reply(encode_nlmsg_error(EINVAL as i32, &nlhdr));
                };
                if ghdr.cmd != CTRL_CMD_GETFAMILY {
                    return self.enqueue_reply(encode_nlmsg_error(EINVAL as i32, &nlhdr));
                }
                match decode_ctrl_getfamily_name(attrs) {
                    Ok(Some(name)) if name == WG_GENL_NAME => encode_ctrl_family_reply(
                        nlhdr.seq,
                        nlhdr.pid,
                        WG_GENL_NAME,
                        WG_GENL_FAMILY_ID,
                        WG_GENL_VERSION,
                    )
                    .map_err(map_wg_error)?,
                    Ok(_) => encode_nlmsg_error(ENOENT as i32, &nlhdr),
                    Err(_) => encode_nlmsg_error(EINVAL as i32, &nlhdr),
                }
            }
            WG_GENL_FAMILY_ID => {
                let Ok((ghdr, _)) = GenlHeader::decode(payload) else {
                    return self.enqueue_reply(encode_nlmsg_error(EINVAL as i32, &nlhdr));
                };
                if ghdr.cmd == WG_CMD_SET_DEVICE
                    && let Err(e) = require_net_admin()
                {
                    let errno = kern_err_to_syscall(e) as i32;
                    return self.enqueue_reply(encode_nlmsg_error(errno, &nlhdr));
                }
                match handle_genl_cmd(payload) {
                    Ok(Some(body)) => {
                        encode_genl_nlmsg(WG_GENL_FAMILY_ID, 0, nlhdr.seq, nlhdr.pid, &body)
                            .map_err(map_wg_error)?
                    }
                    Ok(None) => encode_nlmsg_error(0, &nlhdr),
                    Err(e) => {
                        let errno = kern_err_to_syscall(e) as i32;
                        encode_nlmsg_error(errno, &nlhdr)
                    }
                }
            }
            _ => encode_nlmsg_error(ENOENT as i32, &nlhdr),
        };
        self.enqueue_reply(reply)
    }
}

#[async_trait]
impl SocketOps for GenlWgSocket {
    async fn recv(
        &mut self,
        _ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        _flags: RecvFlags,
    ) -> Result<(usize, Option<SockAddr>)> {
        let msg = self
            .replies
            .lock_save_irq()
            .pop_front()
            .ok_or(KernelError::TryAgain)?;
        let to_copy = msg.len().min(count);
        copy_to_user_slice(&msg[..to_copy], buf).await?;
        Ok((to_copy, None))
    }

    async fn recvfrom(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        flags: RecvFlags,
        _addr: Option<SockAddr>,
    ) -> Result<(usize, Option<SockAddr>)> {
        self.recv(ctx, buf, count, flags).await
    }

    async fn send(
        &mut self,
        _ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        _flags: SendFlags,
    ) -> Result<usize> {
        if count == 0 || count > MAX_GENL_MSG_LEN {
            return Err(KernelError::InvalidValue);
        }
        let mut req = vec![0u8; count];
        copy_from_user_slice(buf, &mut req).await?;
        self.process_request(&req)?;
        Ok(count)
    }

    async fn sendto(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        flags: SendFlags,
        _addr: SockAddr,
    ) -> Result<usize> {
        self.send(ctx, buf, count, flags).await
    }

    fn socket_domain(&self) -> i32 {
        AF_NETLINK
    }

    fn socket_type(&self) -> i32 {
        SOCK_RAW
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        let ready = !self.replies.lock_save_irq().is_empty();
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
