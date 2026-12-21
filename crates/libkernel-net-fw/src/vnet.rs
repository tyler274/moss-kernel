//! Pure-safe `#![no_std]` virtual network device (`tun`/`tap`/`veth`/`bridge`)
//! state machine and Linux `v7.4` `if_tun.h` ABI validation (`DAB-245`).

use crate::packet::{IFNAMSIZ, IfName};

/// Linux `v7.4` `include/uapi/linux/if_tun.h` `IFF_*` mode/feature flags.
pub const IFF_TUN: u16 = 0x0001;
/// TAP (Layer 2 Ethernet frame) device mode.
pub const IFF_TAP: u16 = 0x0002;
/// Do not provide 4-byte `tun_pi` packet info header.
pub const IFF_NO_PI: u16 = 0x1000;
/// Multi-queue TUN/TAP attachment support.
pub const IFF_MULTI_QUEUE: u16 = 0x0100;
/// Prepend `virtio_net_hdr` to frames.
pub const IFF_VNET_HDR: u16 = 0x4000;
/// Fail with `EBUSY` if the requested interface already exists.
pub const IFF_TUN_EXCL: u16 = 0x8000;

/// Supported `TUNGETFEATURES` bitmask.
pub const TUN_FEATURES_SUPPORTED: u32 =
    (IFF_TUN | IFF_TAP | IFF_NO_PI | IFF_MULTI_QUEUE | IFF_VNET_HDR) as u32;

/// Linux `include/uapi/linux/if_tun.h` ioctl command codes (x86_64/arm64 `_IO*('T', ...)`).
pub const TUNSETIFF: u32 = 0x4004_54ca;
/// Persist or unpersist a TUN/TAP interface across fd close.
pub const TUNSETPERSIST: u32 = 0x4004_54cb;
/// Set TUN/TAP owner UID.
pub const TUNSETOWNER: u32 = 0x4004_54cc;
/// Set TUN/TAP owner GID.
pub const TUNSETGROUP: u32 = 0x4004_54ce;
/// Query supported TUN/TAP feature flags.
pub const TUNGETFEATURES: u32 = 0x8004_54cf;
/// Query current `ifreq` flags for an attached TUN/TAP fd.
pub const TUNGETIFF: u32 = 0x8004_54d2;

/// Linux `net_device` interface flags (`IFF_*` from `if.h`).
pub const IF_FLAG_UP: u32 = 1 << 0;
/// Interface does not support ARP.
pub const IF_FLAG_NOARP: u32 = 1 << 7;
/// Interface is in promiscuous mode.
pub const IF_FLAG_PROMISC: u32 = 1 << 8;
/// Interface supports multicast.
pub const IF_FLAG_MULTICAST: u32 = 1 << 12;
/// Interface carrier is active (`IFF_RUNNING`).
pub const IF_FLAG_RUNNING: u32 = 1 << 6;
/// Underlying link / peer is up (`IFF_LOWER_UP`).
pub const IF_FLAG_LOWER_UP: u32 = 1 << 16;

/// Minimum IPv4 MTU required by RFC 791.
pub const MIN_MTU: u32 = 68;
/// Default Ethernet/virtual netdev MTU.
pub const DEFAULT_MTU: u32 = 1500;
/// Maximum standard 16-bit IP MTU.
pub const MAX_MTU: u32 = 65_535;

/// Validated TUN/TAP mode and option bitmask (`IFF_TUN | IFF_TAP | ...`).
const TUN_ALLOWED_FLAGS: u16 =
    IFF_TUN | IFF_TAP | IFF_NO_PI | IFF_MULTI_QUEUE | IFF_VNET_HDR | IFF_TUN_EXCL;

/// Errors returned by virtual network device state transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VnetError {
    /// Invalid interface name, flags, MTU, or operation for device kind (`EINVAL`).
    InvalidArg,
    /// Caller lacks `CAP_NET_ADMIN` or ownership (`EPERM`).
    PermissionDenied,
    /// Referenced interface or bridge port was not found (`ENOENT`).
    NotFound,
    /// Interface name already exists (`EEXIST`).
    AlreadyExists,
    /// Interface exists and `IFF_TUN_EXCL` was requested or device is busy (`EBUSY`).
    Busy,
    /// Fixed table, bridge port, or FDB capacity exhausted (`ENOSPC`).
    NoSpace,
}

impl VnetError {
    /// Maps this error to a positive POSIX errno value.
    #[inline]
    pub const fn to_errno(self) -> i32 {
        match self {
            Self::InvalidArg => 22,      // EINVAL
            Self::PermissionDenied => 1, // EPERM
            Self::NotFound => 2,         // ENOENT
            Self::AlreadyExists => 17,   // EEXIST
            Self::Busy => 16,            // EBUSY
            Self::NoSpace => 28,         // ENOSPC
        }
    }
}

/// Kind of virtual network interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VnetKind {
    /// Layer-3 point-to-point TUN device (e.g. `tailscale0`).
    Tun,
    /// Layer-2 Ethernet TAP device (e.g. Firecracker `tap0`).
    Tap,
    /// Paired virtual Ethernet endpoint (e.g. sandbox `veth0`).
    Veth,
    /// Layer-2 software bridge (e.g. `br0`).
    Bridge,
}

/// Carrier / link state of a virtual network interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarrierState {
    /// Administratively down (`!IFF_UP`).
    AdminDown,
    /// Administratively up, but peer/lower link is down (`IFF_UP && !IFF_LOWER_UP`).
    LowerLayerDown,
    /// Administratively up with active carrier (`IFF_UP | IFF_LOWER_UP | IFF_RUNNING`).
    Up,
}

/// Validated `TUNSETIFF` configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunConfig {
    /// Interface name (e.g. `"tailscale0"`, `"tap0"`).
    pub name: IfName,
    /// Exactly one of `IFF_TUN` or `IFF_TAP`, plus optional `IFF_NO_PI`/`IFF_VNET_HDR`/`IFF_MULTI_QUEUE`/`IFF_TUN_EXCL`.
    pub flags: u16,
    /// Derived device kind (`Tun` or `Tap`).
    pub kind: VnetKind,
}

/// Validates a `TUNSETIFF` request's `(name_bytes, flags)` pair.
pub fn validate_tunsetiff(name_bytes: &[u8], flags: u16) -> Result<TunConfig, VnetError> {
    if flags & !TUN_ALLOWED_FLAGS != 0 {
        return Err(VnetError::InvalidArg);
    }
    let is_tun = (flags & IFF_TUN) != 0;
    let is_tap = (flags & IFF_TAP) != 0;
    if is_tun == is_tap {
        // Must set exactly one of IFF_TUN or IFF_TAP.
        return Err(VnetError::InvalidArg);
    }
    let name = IfName::from_bytes(name_bytes).ok_or(VnetError::InvalidArg)?;
    if name.as_bytes().is_empty() || name_bytes.len() >= IFNAMSIZ {
        return Err(VnetError::InvalidArg);
    }
    let kind = if is_tun { VnetKind::Tun } else { VnetKind::Tap };
    Ok(TunConfig { name, flags, kind })
}

/// Validates an MTU update (`68..=65535`).
#[inline]
pub const fn validate_mtu(mtu: u32) -> Result<u32, VnetError> {
    if mtu < MIN_MTU || mtu > MAX_MTU {
        Err(VnetError::InvalidArg)
    } else {
        Ok(mtu)
    }
}

/// State record for a single virtual network interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VnetIf {
    /// Unique non-zero interface index (`ifindex`).
    pub ifindex: u32,
    /// Interface name.
    pub name: IfName,
    /// Device kind (`Tun`, `Tap`, `Veth`, or `Bridge`).
    pub kind: VnetKind,
    /// Active `IF_FLAG_*` flags.
    pub flags: u32,
    /// Interface MTU (`68..=65535`).
    pub mtu: u32,
    /// TUN/TAP `IFF_*` mode flags (0 for `Veth`/`Bridge`).
    pub tun_flags: u16,
    /// Persistent across fd close (`TUNSETPERSIST`).
    pub persist: bool,
    /// Optional owner UID (`TUNSETOWNER`).
    pub owner_uid: Option<u32>,
    /// Optional owner GID (`TUNSETGROUP`).
    pub owner_gid: Option<u32>,
    /// Paired `ifindex` for `Veth` endpoints.
    pub peer_ifindex: Option<u32>,
    /// Master bridge `ifindex` if attached to a `Bridge`.
    pub master_bridge: Option<u32>,
    /// Carrier state derived from admin state and peer state.
    pub carrier: CarrierState,
}

/// Layer-2 forwarding database entry on a software bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeFdbEntry {
    /// Bridge interface index owning this entry.
    pub bridge_ifindex: u32,
    /// Learned 6-byte Ethernet MAC address.
    pub mac: [u8; 6],
    /// Attached port interface index.
    pub port_ifindex: u32,
}

/// Fixed-capacity, allocation-free registry of virtual network interfaces,
/// bridge ports, and L2 FDB entries.
#[derive(Debug, Clone)]
pub struct VnetTable<const MAX_IFS: usize, const MAX_PORTS: usize, const MAX_FDB: usize> {
    ifs: [Option<VnetIf>; MAX_IFS],
    ports: [Option<(u32, u32)>; MAX_PORTS], // (bridge_ifindex, port_ifindex)
    fdb: [Option<BridgeFdbEntry>; MAX_FDB],
    next_ifindex: u32,
}

impl<const MAX_IFS: usize, const MAX_PORTS: usize, const MAX_FDB: usize> Default
    for VnetTable<MAX_IFS, MAX_PORTS, MAX_FDB>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_IFS: usize, const MAX_PORTS: usize, const MAX_FDB: usize>
    VnetTable<MAX_IFS, MAX_PORTS, MAX_FDB>
{
    /// Creates an empty virtual netdev registry (`ifindex` starts at `1`).
    pub const fn new() -> Self {
        Self {
            ifs: [None; MAX_IFS],
            ports: [None; MAX_PORTS],
            fdb: [None; MAX_FDB],
            next_ifindex: 1,
        }
    }

    fn alloc_ifindex(&mut self) -> Result<u32, VnetError> {
        let idx = self.next_ifindex;
        self.next_ifindex = idx.checked_add(1).ok_or(VnetError::NoSpace)?;
        Ok(idx)
    }

    fn find_slot_by_name(&self, name: IfName) -> Option<usize> {
        self.ifs
            .iter()
            .position(|s| s.is_some_and(|iface| iface.name == name))
    }

    fn find_slot_by_index(&self, ifindex: u32) -> Option<usize> {
        self.ifs
            .iter()
            .position(|s| s.is_some_and(|iface| iface.ifindex == ifindex))
    }

    fn free_if_slot(&self) -> Option<usize> {
        self.ifs.iter().position(|s| s.is_none())
    }

    /// Returns a snapshot of interface `ifindex`, if present.
    pub fn get(&self, ifindex: u32) -> Option<VnetIf> {
        let slot = self.find_slot_by_index(ifindex)?;
        self.ifs[slot]
    }

    /// Finds an interface snapshot by name.
    pub fn get_by_name(&self, name: IfName) -> Option<VnetIf> {
        let slot = self.find_slot_by_name(name)?;
        self.ifs[slot]
    }

    /// Counts active virtual interfaces.
    pub fn len(&self) -> usize {
        self.ifs.iter().filter(|s| s.is_some()).count()
    }

    /// Returns `true` if no virtual interfaces exist.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Opens or creates a `TUN`/`TAP` device (`TUNSETIFF`), enforcing `CAP_NET_ADMIN`
    /// (or matching owner UID/GID for attaching to an existing persistent device).
    pub fn open_tun_tap(
        &mut self,
        name_bytes: &[u8],
        flags: u16,
        caller_uid: u32,
        caller_gid: u32,
        has_cap_net_admin: bool,
    ) -> Result<u32, VnetError> {
        let cfg = validate_tunsetiff(name_bytes, flags)?;
        if let Some(slot) = self.find_slot_by_name(cfg.name) {
            let existing = self.ifs[slot].ok_or(VnetError::NotFound)?;
            if existing.kind != cfg.kind {
                return Err(VnetError::InvalidArg);
            }
            if (cfg.flags & IFF_TUN_EXCL) != 0 {
                return Err(VnetError::Busy);
            }
            let allowed = has_cap_net_admin
                || existing.owner_uid == Some(caller_uid)
                || existing.owner_gid == Some(caller_gid);
            if !allowed {
                return Err(VnetError::PermissionDenied);
            }
            return Ok(existing.ifindex);
        }

        if !has_cap_net_admin {
            return Err(VnetError::PermissionDenied);
        }
        let slot = self.free_if_slot().ok_or(VnetError::NoSpace)?;
        let ifindex = self.alloc_ifindex()?;
        let base_flags = if cfg.kind == VnetKind::Tun {
            IF_FLAG_NOARP | IF_FLAG_MULTICAST
        } else {
            IF_FLAG_MULTICAST
        };
        self.ifs[slot] = Some(VnetIf {
            ifindex,
            name: cfg.name,
            kind: cfg.kind,
            flags: base_flags,
            mtu: DEFAULT_MTU,
            tun_flags: cfg.flags & !IFF_TUN_EXCL,
            persist: false,
            owner_uid: None,
            owner_gid: None,
            peer_ifindex: None,
            master_bridge: None,
            carrier: CarrierState::AdminDown,
        });
        Ok(ifindex)
    }

    /// Sets `TUNSETPERSIST` on a `TUN`/`TAP` interface (requires `CAP_NET_ADMIN`).
    pub fn set_tun_persist(
        &mut self,
        ifindex: u32,
        persist: bool,
        has_cap_net_admin: bool,
    ) -> Result<(), VnetError> {
        if !has_cap_net_admin {
            return Err(VnetError::PermissionDenied);
        }
        let slot = self
            .find_slot_by_index(ifindex)
            .ok_or(VnetError::NotFound)?;
        let iface = self.ifs[slot].as_mut().ok_or(VnetError::NotFound)?;
        if !matches!(iface.kind, VnetKind::Tun | VnetKind::Tap) {
            return Err(VnetError::InvalidArg);
        }
        iface.persist = persist;
        Ok(())
    }

    /// Sets `TUNSETOWNER` / `TUNSETGROUP` on a `TUN`/`TAP` interface (requires `CAP_NET_ADMIN`).
    pub fn set_tun_owner(
        &mut self,
        ifindex: u32,
        owner_uid: Option<u32>,
        owner_gid: Option<u32>,
        has_cap_net_admin: bool,
    ) -> Result<(), VnetError> {
        if !has_cap_net_admin {
            return Err(VnetError::PermissionDenied);
        }
        let slot = self
            .find_slot_by_index(ifindex)
            .ok_or(VnetError::NotFound)?;
        let iface = self.ifs[slot].as_mut().ok_or(VnetError::NotFound)?;
        if !matches!(iface.kind, VnetKind::Tun | VnetKind::Tap) {
            return Err(VnetError::InvalidArg);
        }
        if owner_uid.is_some() {
            iface.owner_uid = owner_uid;
        }
        if owner_gid.is_some() {
            iface.owner_gid = owner_gid;
        }
        Ok(())
    }

    /// Atomically creates a linked `veth` pair `(a_ifindex, b_ifindex)`.
    pub fn create_veth_pair(
        &mut self,
        name_a: &[u8],
        name_b: &[u8],
        has_cap_net_admin: bool,
    ) -> Result<(u32, u32), VnetError> {
        if !has_cap_net_admin {
            return Err(VnetError::PermissionDenied);
        }
        let if_a = IfName::from_bytes(name_a).ok_or(VnetError::InvalidArg)?;
        let if_b = IfName::from_bytes(name_b).ok_or(VnetError::InvalidArg)?;
        if if_a == if_b || if_a.as_bytes().is_empty() || if_b.as_bytes().is_empty() {
            return Err(VnetError::InvalidArg);
        }
        if self.find_slot_by_name(if_a).is_some() || self.find_slot_by_name(if_b).is_some() {
            return Err(VnetError::AlreadyExists);
        }
        let mut free_iter = self
            .ifs
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.is_none().then_some(i));
        let slot_a = free_iter.next().ok_or(VnetError::NoSpace)?;
        let slot_b = free_iter.next().ok_or(VnetError::NoSpace)?;

        let idx_a = self.alloc_ifindex()?;
        let idx_b = match self.alloc_ifindex() {
            Ok(b) => b,
            Err(e) => {
                // Restore counter so failed allocation leaves state unchanged.
                self.next_ifindex = idx_a;
                return Err(e);
            }
        };

        self.ifs[slot_a] = Some(VnetIf {
            ifindex: idx_a,
            name: if_a,
            kind: VnetKind::Veth,
            flags: IF_FLAG_MULTICAST,
            mtu: DEFAULT_MTU,
            tun_flags: 0,
            persist: true,
            owner_uid: None,
            owner_gid: None,
            peer_ifindex: Some(idx_b),
            master_bridge: None,
            carrier: CarrierState::AdminDown,
        });
        self.ifs[slot_b] = Some(VnetIf {
            ifindex: idx_b,
            name: if_b,
            kind: VnetKind::Veth,
            flags: IF_FLAG_MULTICAST,
            mtu: DEFAULT_MTU,
            tun_flags: 0,
            persist: true,
            owner_uid: None,
            owner_gid: None,
            peer_ifindex: Some(idx_a),
            master_bridge: None,
            carrier: CarrierState::AdminDown,
        });
        Ok((idx_a, idx_b))
    }

    /// Creates a software Layer-2 bridge interface.
    pub fn create_bridge(
        &mut self,
        name_bytes: &[u8],
        has_cap_net_admin: bool,
    ) -> Result<u32, VnetError> {
        if !has_cap_net_admin {
            return Err(VnetError::PermissionDenied);
        }
        let name = IfName::from_bytes(name_bytes).ok_or(VnetError::InvalidArg)?;
        if name.as_bytes().is_empty() {
            return Err(VnetError::InvalidArg);
        }
        if self.find_slot_by_name(name).is_some() {
            return Err(VnetError::AlreadyExists);
        }
        let slot = self.free_if_slot().ok_or(VnetError::NoSpace)?;
        let ifindex = self.alloc_ifindex()?;
        self.ifs[slot] = Some(VnetIf {
            ifindex,
            name,
            kind: VnetKind::Bridge,
            flags: IF_FLAG_MULTICAST,
            mtu: DEFAULT_MTU,
            tun_flags: 0,
            persist: true,
            owner_uid: None,
            owner_gid: None,
            peer_ifindex: None,
            master_bridge: None,
            carrier: CarrierState::AdminDown,
        });
        Ok(ifindex)
    }

    /// Attaches an interface (`Tap` or `Veth`) as a port of `bridge_ifindex`.
    pub fn bridge_add_port(
        &mut self,
        bridge_ifindex: u32,
        port_ifindex: u32,
        has_cap_net_admin: bool,
    ) -> Result<(), VnetError> {
        if !has_cap_net_admin {
            return Err(VnetError::PermissionDenied);
        }
        if bridge_ifindex == port_ifindex {
            return Err(VnetError::InvalidArg);
        }
        let b_slot = self
            .find_slot_by_index(bridge_ifindex)
            .ok_or(VnetError::NotFound)?;
        let p_slot = self
            .find_slot_by_index(port_ifindex)
            .ok_or(VnetError::NotFound)?;
        if self.ifs[b_slot].is_none_or(|b| b.kind != VnetKind::Bridge) {
            return Err(VnetError::InvalidArg);
        }
        let port = self.ifs[p_slot].ok_or(VnetError::NotFound)?;
        if !matches!(port.kind, VnetKind::Tap | VnetKind::Veth) {
            // L3 TUN devices and nested bridges cannot join an L2 bridge port.
            return Err(VnetError::InvalidArg);
        }
        if port.master_bridge.is_some() {
            return Err(VnetError::Busy);
        }
        let free = self
            .ports
            .iter()
            .position(|s| s.is_none())
            .ok_or(VnetError::NoSpace)?;
        self.ports[free] = Some((bridge_ifindex, port_ifindex));
        if let Some(p) = self.ifs[p_slot].as_mut() {
            p.master_bridge = Some(bridge_ifindex);
        }
        Ok(())
    }

    /// Detaches a port from `bridge_ifindex` and flushes its learned FDB entries.
    pub fn bridge_remove_port(
        &mut self,
        bridge_ifindex: u32,
        port_ifindex: u32,
        has_cap_net_admin: bool,
    ) -> Result<(), VnetError> {
        if !has_cap_net_admin {
            return Err(VnetError::PermissionDenied);
        }
        let pos = self
            .ports
            .iter()
            .position(|s| *s == Some((bridge_ifindex, port_ifindex)))
            .ok_or(VnetError::NotFound)?;
        self.ports[pos] = None;
        if let Some(p_slot) = self.find_slot_by_index(port_ifindex)
            && let Some(p) = self.ifs[p_slot].as_mut()
        {
            p.master_bridge = None;
        }
        self.flush_fdb_for_port(bridge_ifindex, port_ifindex);
        Ok(())
    }

    fn flush_fdb_for_port(&mut self, bridge_ifindex: u32, port_ifindex: u32) {
        for slot in &mut self.fdb {
            if let Some(entry) = slot
                && entry.bridge_ifindex == bridge_ifindex
                && entry.port_ifindex == port_ifindex
            {
                *slot = None;
            }
        }
    }

    /// Learns or refreshes a `(bridge, mac) -> port` FDB entry.
    pub fn bridge_learn_mac(
        &mut self,
        bridge_ifindex: u32,
        mac: [u8; 6],
        port_ifindex: u32,
    ) -> Result<(), VnetError> {
        // Reject multicast/broadcast source MACs (RFC / IEEE 802.1D).
        if (mac[0] & 0x01) != 0 {
            return Err(VnetError::InvalidArg);
        }
        if !self.ports.contains(&Some((bridge_ifindex, port_ifindex))) {
            return Err(VnetError::NotFound);
        }
        for slot in &mut self.fdb {
            if let Some(entry) = slot
                && entry.bridge_ifindex == bridge_ifindex
                && entry.mac == mac
            {
                entry.port_ifindex = port_ifindex;
                return Ok(());
            }
        }
        let free = self
            .fdb
            .iter()
            .position(|s| s.is_none())
            .ok_or(VnetError::NoSpace)?;
        self.fdb[free] = Some(BridgeFdbEntry {
            bridge_ifindex,
            mac,
            port_ifindex,
        });
        Ok(())
    }

    /// Looks up the egress port interface index for `(bridge_ifindex, dst_mac)`.
    pub fn bridge_lookup_mac(&self, bridge_ifindex: u32, dst_mac: [u8; 6]) -> Option<u32> {
        self.fdb.iter().flatten().find_map(|entry| {
            (entry.bridge_ifindex == bridge_ifindex && entry.mac == dst_mac)
                .then_some(entry.port_ifindex)
        })
    }

    /// Updates an interface's MTU (`68..=65535`).
    pub fn set_mtu(
        &mut self,
        ifindex: u32,
        mtu: u32,
        has_cap_net_admin: bool,
    ) -> Result<(), VnetError> {
        if !has_cap_net_admin {
            return Err(VnetError::PermissionDenied);
        }
        let mtu = validate_mtu(mtu)?;
        let slot = self
            .find_slot_by_index(ifindex)
            .ok_or(VnetError::NotFound)?;
        if let Some(iface) = self.ifs[slot].as_mut() {
            iface.mtu = mtu;
        }
        Ok(())
    }

    /// Sets administrative `IFF_UP` state and updates linked `Veth` peer carrier states.
    pub fn set_admin_up(
        &mut self,
        ifindex: u32,
        up: bool,
        has_cap_net_admin: bool,
    ) -> Result<(), VnetError> {
        if !has_cap_net_admin {
            return Err(VnetError::PermissionDenied);
        }
        let slot = self
            .find_slot_by_index(ifindex)
            .ok_or(VnetError::NotFound)?;
        let peer = {
            let iface = self.ifs[slot].as_mut().ok_or(VnetError::NotFound)?;
            if up {
                iface.flags |= IF_FLAG_UP;
            } else {
                iface.flags &= !(IF_FLAG_UP | IF_FLAG_LOWER_UP | IF_FLAG_RUNNING);
            }
            iface.peer_ifindex
        };

        if let Some(peer_idx) = peer {
            let peer_slot = self.find_slot_by_index(peer_idx);
            let peer_up = peer_slot
                .and_then(|ps| self.ifs[ps])
                .is_some_and(|p| (p.flags & IF_FLAG_UP) != 0);
            Self::apply_carrier(self.ifs[slot].as_mut(), up, peer_up);
            if let Some(ps) = peer_slot {
                Self::apply_carrier(self.ifs[ps].as_mut(), peer_up, up);
            }
        } else {
            Self::apply_carrier(self.ifs[slot].as_mut(), up, true);
        }
        Ok(())
    }

    fn apply_carrier(iface: Option<&mut VnetIf>, admin_up: bool, lower_up: bool) {
        let Some(iface) = iface else { return };
        if !admin_up {
            iface.carrier = CarrierState::AdminDown;
            iface.flags &= !(IF_FLAG_LOWER_UP | IF_FLAG_RUNNING);
        } else if lower_up {
            iface.carrier = CarrierState::Up;
            iface.flags |= IF_FLAG_LOWER_UP | IF_FLAG_RUNNING;
        } else {
            iface.carrier = CarrierState::LowerLayerDown;
            iface.flags &= !(IF_FLAG_LOWER_UP | IF_FLAG_RUNNING);
        }
    }

    /// Deletes a virtual interface, detaching bridge ports/FDB entries and removing
    /// any paired `Veth` peer atomically.
    pub fn delete_if(&mut self, ifindex: u32, has_cap_net_admin: bool) -> Result<(), VnetError> {
        if !has_cap_net_admin {
            return Err(VnetError::PermissionDenied);
        }
        let slot = self
            .find_slot_by_index(ifindex)
            .ok_or(VnetError::NotFound)?;
        let iface = self.ifs[slot].ok_or(VnetError::NotFound)?;
        self.remove_single_if(slot, iface);
        if let Some(peer_idx) = iface.peer_ifindex
            && let Some(peer_slot) = self.find_slot_by_index(peer_idx)
            && let Some(peer) = self.ifs[peer_slot]
        {
            self.remove_single_if(peer_slot, peer);
        }
        Ok(())
    }

    fn remove_single_if(&mut self, slot: usize, iface: VnetIf) {
        self.ifs[slot] = None;
        if let Some(bridge) = iface.master_bridge {
            for pslot in &mut self.ports {
                if *pslot == Some((bridge, iface.ifindex)) {
                    *pslot = None;
                }
            }
            self.flush_fdb_for_port(bridge, iface.ifindex);
        }
        if iface.kind == VnetKind::Bridge {
            let mut pi = 0usize;
            while pi < MAX_PORTS {
                if let Some((b, port_idx)) = self.ports[pi]
                    && b == iface.ifindex
                {
                    self.ports[pi] = None;
                    if let Some(ps) = self.find_slot_by_index(port_idx)
                        && let Some(p) = self.ifs[ps].as_mut()
                    {
                        p.master_bridge = None;
                    }
                }
                pi += 1;
            }
            for fslot in &mut self.fdb {
                if fslot.is_some_and(|e| e.bridge_ifindex == iface.ifindex) {
                    *fslot = None;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tun_tap_validation_and_persistence() {
        let mut tbl: VnetTable<8, 8, 16> = VnetTable::new();
        assert_eq!(
            tbl.open_tun_tap(b"tailscale0", IFF_TUN | IFF_TAP, 0, 0, true),
            Err(VnetError::InvalidArg)
        );
        assert_eq!(
            tbl.open_tun_tap(b"tailscale0", IFF_NO_PI, 0, 0, true),
            Err(VnetError::InvalidArg)
        );
        assert_eq!(
            tbl.open_tun_tap(b"tailscale0", IFF_TUN, 1000, 1000, false),
            Err(VnetError::PermissionDenied)
        );

        let ts0 = tbl
            .open_tun_tap(b"tailscale0", IFF_TUN | IFF_NO_PI, 0, 0, true)
            .unwrap();
        assert_eq!(
            tbl.open_tun_tap(b"tailscale0", IFF_TUN | IFF_TUN_EXCL, 0, 0, true),
            Err(VnetError::Busy)
        );
        assert_eq!(
            tbl.open_tun_tap(b"tailscale0", IFF_TAP, 0, 0, true),
            Err(VnetError::InvalidArg)
        );
        // Non-owner cannot attach until owner UID/GID is set.
        assert_eq!(
            tbl.open_tun_tap(b"tailscale0", IFF_TUN | IFF_NO_PI, 1000, 1000, false),
            Err(VnetError::PermissionDenied)
        );
        tbl.set_tun_persist(ts0, true, true).unwrap();
        tbl.set_tun_owner(ts0, Some(1000), None, true).unwrap();
        assert_eq!(
            tbl.open_tun_tap(b"tailscale0", IFF_TUN | IFF_NO_PI, 1000, 1000, false),
            Ok(ts0)
        );
        assert_eq!(tbl.set_mtu(ts0, 67, true), Err(VnetError::InvalidArg));
        tbl.set_mtu(ts0, 1280, true).unwrap();
        assert_eq!(tbl.get(ts0).unwrap().mtu, 1280);
    }

    #[test]
    fn veth_carrier_linkage_and_atomic_delete() {
        let mut tbl: VnetTable<8, 8, 16> = VnetTable::new();
        assert_eq!(
            tbl.create_veth_pair(b"veth0", b"veth0", true),
            Err(VnetError::InvalidArg)
        );
        let (a, b) = tbl.create_veth_pair(b"veth0", b"veth1", true).unwrap();
        assert_eq!(tbl.get(a).unwrap().carrier, CarrierState::AdminDown);
        assert_eq!(tbl.get(b).unwrap().carrier, CarrierState::AdminDown);

        tbl.set_admin_up(a, true, true).unwrap();
        assert_eq!(tbl.get(a).unwrap().carrier, CarrierState::LowerLayerDown);
        assert_eq!(tbl.get(b).unwrap().carrier, CarrierState::AdminDown);

        tbl.set_admin_up(b, true, true).unwrap();
        assert_eq!(tbl.get(a).unwrap().carrier, CarrierState::Up);
        assert_eq!(tbl.get(b).unwrap().carrier, CarrierState::Up);

        tbl.set_admin_up(b, false, true).unwrap();
        assert_eq!(tbl.get(a).unwrap().carrier, CarrierState::LowerLayerDown);
        assert_eq!(tbl.get(b).unwrap().carrier, CarrierState::AdminDown);

        tbl.delete_if(a, true).unwrap();
        assert!(tbl.is_empty());
    }

    #[test]
    fn bridge_ports_fdb_learning_and_l3_rejection() {
        let mut tbl: VnetTable<8, 8, 16> = VnetTable::new();
        let br0 = tbl.create_bridge(b"br0", true).unwrap();
        let tap0 = tbl
            .open_tun_tap(b"tap0", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR, 0, 0, true)
            .unwrap();
        let tun0 = tbl
            .open_tun_tap(b"tun0", IFF_TUN | IFF_NO_PI, 0, 0, true)
            .unwrap();
        let (v0, _v1) = tbl.create_veth_pair(b"veth0", b"veth1", true).unwrap();

        assert_eq!(
            tbl.bridge_add_port(br0, tun0, true),
            Err(VnetError::InvalidArg)
        );
        assert_eq!(
            tbl.bridge_add_port(br0, br0, true),
            Err(VnetError::InvalidArg)
        );
        tbl.bridge_add_port(br0, tap0, true).unwrap();
        tbl.bridge_add_port(br0, v0, true).unwrap();
        assert_eq!(tbl.bridge_add_port(br0, tap0, true), Err(VnetError::Busy));

        // Multicast source MAC rejected.
        assert_eq!(
            tbl.bridge_learn_mac(br0, [0x01, 0, 0, 0, 0, 1], tap0),
            Err(VnetError::InvalidArg)
        );
        let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
        tbl.bridge_learn_mac(br0, mac, tap0).unwrap();
        assert_eq!(tbl.bridge_lookup_mac(br0, mac), Some(tap0));

        // Removing port flushes FDB entries.
        tbl.bridge_remove_port(br0, tap0, true).unwrap();
        assert_eq!(tbl.bridge_lookup_mac(br0, mac), None);
        assert_eq!(tbl.get(tap0).unwrap().master_bridge, None);

        // Deleting bridge detaches remaining ports cleanly.
        tbl.delete_if(br0, true).unwrap();
        assert_eq!(tbl.get(v0).unwrap().master_bridge, None);
    }
}
