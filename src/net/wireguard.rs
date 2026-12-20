#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Kernel WireGuard (`wg*`) and Generic Netlink (`wireguard` family) adapter.
//!
//! Wraps the pure-safe [`libkernel_net_wg`] state machines together with the
//! production [`RealWireGuardCrypto`] backend (RFC 7748 X25519, RFC 7693
//! BLAKE2s, RFC 8439 ChaCha20-Poly1305, XChaCha20-Poly1305, and monotonic
//! TAI64N timestamps).
//!
//! This module contains zero `unsafe` code and remains dormant until userspace
//! configures a `wg*` interface through `RTNETLINK` / `genetlink`.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use libkernel::error::{FsError, KernelError, Result};
pub use libkernel_net_wg::*;

use crate::sync::SpinLock;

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

    /// Applies a decoded `WG_CMD_SET_DEVICE` configuration using
    /// [`RealWireGuardCrypto`] for public-key derivation.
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
        self.listen_port = next_port;
        self.fwmark = next_mark;

        if let Some(priv_key) = cfg.private_key {
            if priv_key.is_all_zero() {
                self.keypair = None;
            } else {
                self.keypair = Some(Keypair::from_private(&crypto, priv_key));
            }
        }

        for peer_cfg in cfg.peers {
            let pk = peer_cfg.public_key;
            if (peer_cfg.flags & WGPEER_F_REMOVE_ME) != 0 {
                if let Some(id) = self
                    .peer_index
                    .iter()
                    .find_map(|(&id, &k)| (k == pk).then_some(id))
                {
                    self.allowed_ips.remove_peer(id);
                    self.peer_index.remove(&id);
                }
                self.peers.remove(&pk);
                continue;
            }
            if (peer_cfg.flags & WGPEER_F_UPDATE_ONLY) != 0 && !self.peers.contains_key(&pk) {
                continue;
            }

            let replace_ips = (peer_cfg.flags & WGPEER_F_REPLACE_ALLOWEDIPS) != 0;
            let peer_id = if let Some(id) = self
                .peer_index
                .iter()
                .find_map(|(&id, &k)| (k == pk).then_some(id))
            {
                id
            } else {
                let id = PeerId(self.next_peer_id);
                self.next_peer_id = self.next_peer_id.wrapping_add(1).max(1);
                self.peer_index.insert(id, pk);
                id
            };

            if replace_ips {
                self.allowed_ips.remove_peer(peer_id);
            }
            for prefix in &peer_cfg.allowed_ips {
                self.allowed_ips
                    .insert(*prefix, peer_id)
                    .map_err(map_wg_error)?;
            }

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

    /// Exports current device state as a `WgDeviceConfig` (redacting the
    /// private key from normal `GET_DEVICE` dumps unless explicitly copied).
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
    reg.handle_genl_cmd(buf)
}

/// Returns the count of currently registered `wg*` interfaces.
pub fn device_count() -> usize {
    let guard = WG_REGISTRY.lock_save_irq();
    guard.as_ref().map_or(0, WgRegistry::len)
}
