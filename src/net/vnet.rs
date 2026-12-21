//! Thin kernel wrapper around [`libkernel_net_fw::vnet::VnetTable`] providing
//! virtual network device (`tun`/`tap`/`veth`/`bridge`) state and ABI hooks for
//! Tailscale, Firecracker, and container sandboxes (`DAB-245`).

#![forbid(unsafe_code)]
#![allow(dead_code)]

use crate::sync::SpinLock;
use libkernel::error::{FsError, KernelError, Result};
use libkernel_net_fw::packet::IfName;
use libkernel_net_fw::vnet::{VnetError, VnetIf, VnetTable};

/// Maximum virtual interfaces tracked in the kernel registry.
pub const MAX_VNET_IFS: usize = 16;
/// Maximum bridge port attachments tracked in the kernel registry.
pub const MAX_BRIDGE_PORTS: usize = 8;
/// Maximum Layer-2 bridge FDB entries tracked in the kernel registry.
pub const MAX_BRIDGE_FDB: usize = 32;

// Stored directly in `.bss` to avoid staging large structs on constrained kernel stacks.
static VNET_TABLE: SpinLock<VnetTable<MAX_VNET_IFS, MAX_BRIDGE_PORTS, MAX_BRIDGE_FDB>> =
    SpinLock::new(VnetTable::new());

const fn map_vnet_err(err: VnetError) -> KernelError {
    match err {
        VnetError::InvalidArg => KernelError::InvalidValue,
        VnetError::PermissionDenied => KernelError::NotPermitted,
        VnetError::NotFound => KernelError::Fs(FsError::NotFound),
        VnetError::AlreadyExists => KernelError::Fs(FsError::AlreadyExists),
        VnetError::Busy => KernelError::Fs(FsError::Busy),
        VnetError::NoSpace => KernelError::NoSpace,
    }
}

/// Opens or creates a `TUN`/`TAP` virtual interface (`TUNSETIFF`).
pub fn open_tun_tap(
    name: &[u8],
    flags: u16,
    caller_uid: u32,
    caller_gid: u32,
    has_cap_net_admin: bool,
) -> Result<u32> {
    VNET_TABLE
        .lock_save_irq()
        .open_tun_tap(name, flags, caller_uid, caller_gid, has_cap_net_admin)
        .map_err(map_vnet_err)
}

/// Creates a paired `veth` interface tuple `(a_ifindex, b_ifindex)`.
pub fn create_veth_pair(
    name_a: &[u8],
    name_b: &[u8],
    has_cap_net_admin: bool,
) -> Result<(u32, u32)> {
    VNET_TABLE
        .lock_save_irq()
        .create_veth_pair(name_a, name_b, has_cap_net_admin)
        .map_err(map_vnet_err)
}

/// Creates a software Layer-2 bridge interface.
pub fn create_bridge(name: &[u8], has_cap_net_admin: bool) -> Result<u32> {
    VNET_TABLE
        .lock_save_irq()
        .create_bridge(name, has_cap_net_admin)
        .map_err(map_vnet_err)
}

/// Attaches a `Tap` or `Veth` interface as a port on a bridge.
pub fn bridge_add_port(
    bridge_ifindex: u32,
    port_ifindex: u32,
    has_cap_net_admin: bool,
) -> Result<()> {
    VNET_TABLE
        .lock_save_irq()
        .bridge_add_port(bridge_ifindex, port_ifindex, has_cap_net_admin)
        .map_err(map_vnet_err)
}

/// Updates an interface's administrative `IFF_UP` state (updating `veth` peer carrier).
pub fn set_admin_up(ifindex: u32, up: bool, has_cap_net_admin: bool) -> Result<()> {
    VNET_TABLE
        .lock_save_irq()
        .set_admin_up(ifindex, up, has_cap_net_admin)
        .map_err(map_vnet_err)
}

/// Looks up a virtual interface by name.
pub fn get_by_name(name: &str) -> Option<VnetIf> {
    let if_name = IfName::from_name(name)?;
    VNET_TABLE.lock_save_irq().get_by_name(if_name)
}

/// Deletes a virtual interface (and any paired `veth` peer / bridge attachments).
pub fn delete_if(ifindex: u32, has_cap_net_admin: bool) -> Result<()> {
    VNET_TABLE
        .lock_save_irq()
        .delete_if(ifindex, has_cap_net_admin)
        .map_err(map_vnet_err)
}
