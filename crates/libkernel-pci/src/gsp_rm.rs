//! Typed GSP-RM commands around `GSP_INIT_DONE`, and the transport that
//! carries them over the [`gsp_msgq`](crate::gsp_msgq) rings.
//!
//! Follows the order Nouveau's r535 path (`nvkm/subdev/gsp/r535.c`) uses:
//!
//! 1. Before the booter starts, `GSP_SET_SYSTEM_INFO` and `SET_REGISTRY` are
//!    posted without waiting ([`queue_pre_boot_rpcs`]).
//! 2. The status queue is drained until `GSP_INIT_DONE`
//!    ([`MsgqTransport::wait_init_done`]).
//! 3. `GET_GSP_STATIC_INFO`, then `GSP_RM_ALLOC` of the root client
//!    (`NV01_ROOT`), device (`NV01_DEVICE_0`) and subdevice
//!    (`NV20_SUBDEVICE_0`), each awaiting its reply ([`post_init`]).
//!
//! Wire layouts mirror the MIT-licensed `open-gpu-kernel-modules` 535.113.01
//! headers (`gsp_static_config.h`, `g_os_nvoc.h`, `g_rpc-structures.h`,
//! `cl0000.h`, `cl0080.h`, `cl2080.h`). Every size and offset the encoders
//! and parsers use is taken from a `#[repr(C)]` mirror whose layout is
//! checked against the C compiler's output at build time. Nothing here
//! touches hardware or carries firmware.

use core::mem::{offset_of, size_of};

use crate::gsp_msgq::{
    self, BootHandshake, BootPhase, GSP_MSG_ELEMENT_HDR_SIZE, HandshakeAction, HandshakeFailure,
    InboundRpc, MsgqCursor, MsgqError, MsgqPair, NV_VGPU_MSG_FUNCTION_GSP_SET_SYSTEM_INFO,
    NV_VGPU_MSG_FUNCTION_SET_REGISTRY, QueueView, RPC_HEADER_SIZE, RpcError, RpcExpect,
    SEQ_SAVE_SLOTS, SeqOp, Sequencer,
};

/// `NV_VGPU_MSG_FUNCTION_FREE`.
pub const NV_VGPU_MSG_FUNCTION_FREE: u32 = 10;
/// `NV_VGPU_MSG_FUNCTION_GET_GSP_STATIC_INFO`.
pub const NV_VGPU_MSG_FUNCTION_GET_GSP_STATIC_INFO: u32 = 65;
/// `NV_VGPU_MSG_FUNCTION_GSP_RM_ALLOC`.
pub const NV_VGPU_MSG_FUNCTION_GSP_RM_ALLOC: u32 = 103;

/// `NV01_ROOT` (root client class).
pub const NV01_ROOT: u32 = 0x0000;
/// `NV01_DEVICE_0`.
pub const NV01_DEVICE_0: u32 = 0x0080;
/// `NV20_SUBDEVICE_0`.
pub const NV20_SUBDEVICE_0: u32 = 0x2080;

/// Root client handle for client id 0 (`0xc1d00000 | id` in Nouveau).
pub const ROOT_CLIENT_HANDLE: u32 = 0xc1d0_0000;
/// Device handle Nouveau allocates under each client.
pub const DEVICE_HANDLE: u32 = 0xde1d_0000;
/// Subdevice handle Nouveau allocates under each device.
pub const SUBDEVICE_HANDLE: u32 = 0x5d1d_0000;

/// `GspSystemInfo::pciConfigMirrorBase` used by r535.
pub const PCI_CONFIG_MIRROR_BASE: u32 = 0x08_8000;
/// `GspSystemInfo::pciConfigMirrorSize` used by r535.
pub const PCI_CONFIG_MIRROR_SIZE: u32 = 0x00_1000;

/// `PACKED_REGISTRY_ENTRY::type` for a `DWORD` value.
pub const REGISTRY_TYPE_DWORD: u8 = 1;
/// Largest encoded `SET_REGISTRY` table accepted.
pub const REGISTRY_MAX: usize = 512;

/// Where an inbound payload starts in a reply buffer filled by
/// [`gsp_msgq::recv_rpc`]: after the element header and the RPC header.
const REPLY_PAYLOAD_OFF: usize = GSP_MSG_ELEMENT_HDR_SIZE + RPC_HEADER_SIZE;

/// `#[repr(C)]` mirrors of the r535 headers. They are never constructed;
/// they only give the encoders checked offsets.
#[allow(dead_code)]
mod layout {
    #[repr(C)]
    pub struct BusInfo {
        pub device_id: u16,
        pub vendor_id: u16,
        pub subdevice_id: u16,
        pub subvendor_id: u16,
        pub revision_id: u8,
    }

    #[repr(C)]
    pub struct DodMethodData {
        pub status: u32,
        pub acpi_id_list_len: u32,
        pub acpi_id_list: [u32; 16],
    }

    #[repr(C)]
    pub struct JtMethodData {
        pub status: u32,
        pub jt_caps: u32,
        pub jt_rev_id: u16,
        pub b_sbios_caps: u8,
    }

    #[repr(C)]
    pub struct MuxMethodDataElement {
        pub acpi_id: u32,
        pub mode: u32,
        pub status: u32,
    }

    #[repr(C)]
    pub struct MuxMethodData {
        pub table_len: u32,
        pub acpi_id_mux_mode_table: [MuxMethodDataElement; 16],
        pub acpi_id_mux_part_table: [MuxMethodDataElement; 16],
    }

    #[repr(C)]
    pub struct CapsMethodData {
        pub status: u32,
        pub optimus_caps: u32,
    }

    #[repr(C)]
    pub struct AcpiMethodData {
        pub b_valid: u8,
        pub dod_method_data: DodMethodData,
        pub jt_method_data: JtMethodData,
        pub mux_method_data: MuxMethodData,
        pub caps_method_data: CapsMethodData,
    }

    #[repr(C)]
    pub struct GspVfInfo {
        pub total_vfs: u32,
        pub first_vf_offset: u32,
        pub first_vf_bar0_address: u64,
        pub first_vf_bar1_address: u64,
        pub first_vf_bar2_address: u64,
        pub b_64bit_bar0: u8,
        pub b_64bit_bar1: u8,
        pub b_64bit_bar2: u8,
    }

    /// `GspSystemInfo`.
    #[repr(C)]
    pub struct GspSystemInfo {
        pub gpu_phys_addr: u64,
        pub gpu_phys_fb_addr: u64,
        pub gpu_phys_inst_addr: u64,
        pub nv_domain_bus_device_func: u64,
        pub sim_access_buf_phys_addr: u64,
        pub pcie_atomics_op_mask: u64,
        pub console_mem_size: u64,
        pub max_user_va: u64,
        pub pci_config_mirror_base: u32,
        pub pci_config_mirror_size: u32,
        pub oor_arch: u8,
        pub cl_pdb_properties: u64,
        pub chipset: u32,
        pub b_gpu_behind_bridge: u8,
        pub b_mnoc_available: u8,
        pub b_upstream_l0s_unsupported: u8,
        pub b_upstream_l1_unsupported: u8,
        pub b_upstream_l1_por_supported: u8,
        pub b_upstream_l1_por_mobile_only: u8,
        pub upstream_address_valid: u8,
        pub fhb_bus_info: BusInfo,
        pub chipset_id_info: BusInfo,
        pub acpi_method_data: AcpiMethodData,
        pub hypervisor_type: u32,
        pub b_is_passthru: u8,
        pub sys_timer_offset_ns: u64,
        pub gsp_vf_info: GspVfInfo,
    }

    /// `PACKED_REGISTRY_ENTRY`.
    #[repr(C)]
    pub struct PackedRegistryEntry {
        pub name_offset: u32,
        pub kind: u8,
        pub data: u32,
        pub length: u32,
    }

    /// `PACKED_REGISTRY_TABLE` without its flexible `entries[]`.
    #[repr(C)]
    pub struct PackedRegistryTable {
        pub size: u32,
        pub num_entries: u32,
    }

    /// `rpc_gsp_rm_alloc_v03_00` without its flexible `params[]`.
    #[repr(C)]
    pub struct RpcGspRmAlloc {
        pub h_client: u32,
        pub h_parent: u32,
        pub h_object: u32,
        pub h_class: u32,
        pub status: u32,
        pub params_size: u32,
        pub flags: u32,
        pub reserved: [u8; 4],
    }

    /// `rpc_free_v03_00` (`NVOS00_PARAMETERS_v03_00`).
    #[repr(C)]
    pub struct RpcFree {
        pub h_root: u32,
        pub h_object_parent: u32,
        pub h_object_old: u32,
        pub status: u32,
    }

    /// `NV0000_ALLOC_PARAMETERS`.
    #[repr(C)]
    pub struct Nv0000AllocParameters {
        pub h_client: u32,
        pub process_id: u32,
        pub process_name: [u8; 100],
    }

    /// `NV0080_ALLOC_PARAMETERS`.
    #[repr(C)]
    pub struct Nv0080AllocParameters {
        pub device_id: u32,
        pub h_client_share: u32,
        pub h_target_client: u32,
        pub h_target_device: u32,
        pub flags: u32,
        pub va_space_size: u64,
        pub va_start_internal: u64,
        pub va_limit_internal: u64,
        pub va_mode: u32,
    }

    /// `NV2080_ALLOC_PARAMETERS`.
    #[repr(C)]
    pub struct Nv2080AllocParameters {
        pub sub_device_id: u32,
    }

    #[repr(C)]
    pub struct TpcInfo {
        pub gpc_id: u32,
        pub tpc_mask: u32,
    }

    /// `NV2080_CTRL_CMD_FB_GET_FB_REGION_FB_REGION_INFO`.
    #[repr(C)]
    pub struct FbRegionInfo {
        pub base: u64,
        pub limit: u64,
        pub reserved: u64,
        pub performance: u32,
        pub support_compressed: u8,
        pub support_iso: u8,
        pub b_protected: u8,
        pub black_list: [u8; 17],
    }

    /// `NV2080_CTRL_CMD_FB_GET_FB_REGION_INFO_PARAMS`.
    #[repr(C)]
    pub struct FbRegionInfoParams {
        pub num_fb_regions: u32,
        pub fb_region: [FbRegionInfo; 16],
    }

    /// `GspStaticConfigInfo`. Sub-structures the driver does not read are
    /// opaque arrays of the C member's size and alignment.
    #[repr(C)]
    pub struct GspStaticConfigInfo {
        pub gr_caps_bits: [u8; 23],
        pub gid_info: [u32; 67],
        pub gpc_mask: u32,
        pub tpc_info: [TpcInfo; 32],
        pub zcull_info: [u32; 64],
        pub sku_info: [u32; 8],
        pub fb_region_info_params: FbRegionInfoParams,
        pub compute_branding: u32,
        pub sriov_caps: [u64; 9],
        pub sriov_max_gfid: u32,
        pub engine_caps: [u32; 2],
        pub sm_info: [u32; 9],
        pub poison_fuse_enabled: u8,
        pub fb_length: u64,
        pub fbio_mask: u32,
        pub fb_bus_width: u32,
        pub fb_ram_type: u32,
        pub fbp_mask: u32,
        pub l2_cache_size: u32,
        pub gfxp_buffer_size: [u32; 5],
        pub gfxp_buffer_alignment: [u32; 5],
        pub gpu_name_string: [u8; 64],
        pub gpu_short_name_string: [u8; 64],
        pub gpu_name_string_unicode: [u16; 64],
        pub sku_flags: [u8; 12],
        pub bar1_pde_base: u64,
        pub bar2_pde_base: u64,
        pub b_vbios_valid: u8,
        pub vbios_sub_vendor: u32,
        pub vbios_sub_device: u32,
        pub b_page_retirement_supported: u8,
        pub b_split_vas_between_server_client_rm: u8,
        pub b_cl_rootport_needs_nosnoop_war: u8,
        pub displayless_max_heads: [u32; 2],
        pub displayless_max_resolution: [u32; 3],
        pub displayless_max_pixels: u64,
        pub h_internal_client: u32,
        pub h_internal_device: u32,
        pub h_internal_subdevice: u32,
        pub b_self_hosted_mode: u8,
        pub b_ats_supported: u8,
        pub b_is_gpu_uefi: u8,
    }
}

use layout::{
    FbRegionInfo, FbRegionInfoParams, GspStaticConfigInfo, GspSystemInfo, Nv0000AllocParameters,
    Nv0080AllocParameters, Nv2080AllocParameters, PackedRegistryEntry, PackedRegistryTable,
    RpcFree, RpcGspRmAlloc,
};

// Sizes and offsets reported by gcc for the 535.113.01 headers.
const _: () = {
    assert!(size_of::<layout::BusInfo>() == 10);
    assert!(size_of::<layout::AcpiMethodData>() == 484);
    assert!(offset_of!(layout::AcpiMethodData, dod_method_data) == 4);
    assert!(offset_of!(layout::AcpiMethodData, jt_method_data) == 76);
    assert!(offset_of!(layout::AcpiMethodData, mux_method_data) == 88);
    assert!(offset_of!(layout::AcpiMethodData, caps_method_data) == 476);
    assert!(size_of::<layout::GspVfInfo>() == 40);

    assert!(size_of::<GspSystemInfo>() == 664);
    assert!(align_of::<GspSystemInfo>() == 8);
    assert!(offset_of!(GspSystemInfo, gpu_phys_fb_addr) == 8);
    assert!(offset_of!(GspSystemInfo, gpu_phys_inst_addr) == 16);
    assert!(offset_of!(GspSystemInfo, nv_domain_bus_device_func) == 24);
    assert!(offset_of!(GspSystemInfo, sim_access_buf_phys_addr) == 32);
    assert!(offset_of!(GspSystemInfo, pcie_atomics_op_mask) == 40);
    assert!(offset_of!(GspSystemInfo, console_mem_size) == 48);
    assert!(offset_of!(GspSystemInfo, max_user_va) == 56);
    assert!(offset_of!(GspSystemInfo, pci_config_mirror_base) == 64);
    assert!(offset_of!(GspSystemInfo, pci_config_mirror_size) == 68);
    assert!(offset_of!(GspSystemInfo, oor_arch) == 72);
    assert!(offset_of!(GspSystemInfo, cl_pdb_properties) == 80);
    assert!(offset_of!(GspSystemInfo, chipset) == 88);
    assert!(offset_of!(GspSystemInfo, b_gpu_behind_bridge) == 92);
    assert!(offset_of!(GspSystemInfo, upstream_address_valid) == 98);
    assert!(offset_of!(GspSystemInfo, fhb_bus_info) == 100);
    assert!(offset_of!(GspSystemInfo, chipset_id_info) == 110);
    assert!(offset_of!(GspSystemInfo, acpi_method_data) == 120);
    assert!(offset_of!(GspSystemInfo, hypervisor_type) == 604);
    assert!(offset_of!(GspSystemInfo, b_is_passthru) == 608);
    assert!(offset_of!(GspSystemInfo, sys_timer_offset_ns) == 616);
    assert!(offset_of!(GspSystemInfo, gsp_vf_info) == 624);

    assert!(size_of::<PackedRegistryEntry>() == 16);
    assert!(offset_of!(PackedRegistryEntry, kind) == 4);
    assert!(offset_of!(PackedRegistryEntry, data) == 8);
    assert!(offset_of!(PackedRegistryEntry, length) == 12);
    assert!(size_of::<PackedRegistryTable>() == 8);

    assert!(size_of::<RpcGspRmAlloc>() == 32);
    assert!(offset_of!(RpcGspRmAlloc, h_parent) == 4);
    assert!(offset_of!(RpcGspRmAlloc, h_object) == 8);
    assert!(offset_of!(RpcGspRmAlloc, h_class) == 12);
    assert!(offset_of!(RpcGspRmAlloc, status) == 16);
    assert!(offset_of!(RpcGspRmAlloc, params_size) == 20);
    assert!(offset_of!(RpcGspRmAlloc, flags) == 24);
    assert!(size_of::<RpcFree>() == 16);
    assert!(offset_of!(RpcFree, h_object_parent) == 4);
    assert!(offset_of!(RpcFree, h_object_old) == 8);

    assert!(size_of::<Nv0000AllocParameters>() == 108);
    assert!(offset_of!(Nv0000AllocParameters, process_id) == 4);
    assert!(offset_of!(Nv0000AllocParameters, process_name) == 8);
    assert!(size_of::<Nv0080AllocParameters>() == 56);
    assert!(align_of::<Nv0080AllocParameters>() == 8);
    assert!(offset_of!(Nv0080AllocParameters, h_client_share) == 4);
    assert!(offset_of!(Nv0080AllocParameters, h_target_client) == 8);
    assert!(offset_of!(Nv0080AllocParameters, h_target_device) == 12);
    assert!(offset_of!(Nv0080AllocParameters, flags) == 16);
    assert!(offset_of!(Nv0080AllocParameters, va_space_size) == 24);
    assert!(offset_of!(Nv0080AllocParameters, va_start_internal) == 32);
    assert!(offset_of!(Nv0080AllocParameters, va_limit_internal) == 40);
    assert!(offset_of!(Nv0080AllocParameters, va_mode) == 48);
    assert!(size_of::<Nv2080AllocParameters>() == 4);

    assert!(size_of::<FbRegionInfo>() == 48);
    assert!(offset_of!(FbRegionInfo, performance) == 24);
    assert!(offset_of!(FbRegionInfo, b_protected) == 30);
    assert!(offset_of!(FbRegionInfo, black_list) == 31);
    assert!(size_of::<FbRegionInfoParams>() == 776);
    assert!(offset_of!(FbRegionInfoParams, fb_region) == 8);

    assert!(size_of::<GspStaticConfigInfo>() == 2168);
    assert!(align_of::<GspStaticConfigInfo>() == 8);
    assert!(offset_of!(GspStaticConfigInfo, gid_info) == 24);
    assert!(offset_of!(GspStaticConfigInfo, gpc_mask) == 292);
    assert!(offset_of!(GspStaticConfigInfo, tpc_info) == 296);
    assert!(offset_of!(GspStaticConfigInfo, zcull_info) == 552);
    assert!(offset_of!(GspStaticConfigInfo, sku_info) == 808);
    assert!(offset_of!(GspStaticConfigInfo, fb_region_info_params) == 840);
    assert!(offset_of!(GspStaticConfigInfo, compute_branding) == 1616);
    assert!(offset_of!(GspStaticConfigInfo, sriov_caps) == 1624);
    assert!(offset_of!(GspStaticConfigInfo, sriov_max_gfid) == 1696);
    assert!(offset_of!(GspStaticConfigInfo, engine_caps) == 1700);
    assert!(offset_of!(GspStaticConfigInfo, sm_info) == 1708);
    assert!(offset_of!(GspStaticConfigInfo, poison_fuse_enabled) == 1744);
    assert!(offset_of!(GspStaticConfigInfo, fb_length) == 1752);
    assert!(offset_of!(GspStaticConfigInfo, l2_cache_size) == 1776);
    assert!(offset_of!(GspStaticConfigInfo, gfxp_buffer_size) == 1780);
    assert!(offset_of!(GspStaticConfigInfo, gfxp_buffer_alignment) == 1800);
    assert!(offset_of!(GspStaticConfigInfo, gpu_name_string) == 1820);
    assert!(offset_of!(GspStaticConfigInfo, gpu_short_name_string) == 1884);
    assert!(offset_of!(GspStaticConfigInfo, gpu_name_string_unicode) == 1948);
    assert!(offset_of!(GspStaticConfigInfo, sku_flags) == 2076);
    assert!(offset_of!(GspStaticConfigInfo, bar1_pde_base) == 2088);
    assert!(offset_of!(GspStaticConfigInfo, bar2_pde_base) == 2096);
    assert!(offset_of!(GspStaticConfigInfo, b_vbios_valid) == 2104);
    assert!(offset_of!(GspStaticConfigInfo, vbios_sub_vendor) == 2108);
    assert!(offset_of!(GspStaticConfigInfo, vbios_sub_device) == 2112);
    assert!(offset_of!(GspStaticConfigInfo, b_page_retirement_supported) == 2116);
    assert!(offset_of!(GspStaticConfigInfo, displayless_max_heads) == 2120);
    assert!(offset_of!(GspStaticConfigInfo, displayless_max_resolution) == 2128);
    assert!(offset_of!(GspStaticConfigInfo, displayless_max_pixels) == 2144);
    assert!(offset_of!(GspStaticConfigInfo, h_internal_client) == 2152);
    assert!(offset_of!(GspStaticConfigInfo, h_internal_device) == 2156);
    assert!(offset_of!(GspStaticConfigInfo, h_internal_subdevice) == 2160);
    assert!(offset_of!(GspStaticConfigInfo, b_self_hosted_mode) == 2164);
    assert!(offset_of!(GspStaticConfigInfo, b_is_gpu_uefi) == 2166);
};

/// Size of an encoded `GspSystemInfo`.
pub const SYSTEM_INFO_SIZE: usize = size_of::<GspSystemInfo>();
/// Size of a `GspStaticConfigInfo` reply.
pub const STATIC_INFO_SIZE: usize = size_of::<GspStaticConfigInfo>();
/// Size of the `rpc_gsp_rm_alloc_v03_00` header before `params[]`.
pub const RM_ALLOC_HDR_SIZE: usize = size_of::<RpcGspRmAlloc>();
/// Size of `rpc_free_v03_00`.
pub const RM_FREE_SIZE: usize = size_of::<RpcFree>();

fn put<const N: usize>(out: &mut [u8], off: usize, bytes: [u8; N]) {
    out[off..off + N].copy_from_slice(&bytes);
}

fn get32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(*buf[off..].first_chunk().expect("offset checked by caller"))
}

fn get64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(*buf[off..].first_chunk().expect("offset checked by caller"))
}

/// Host facts `GSP_SET_SYSTEM_INFO` reports, as Nouveau fills them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemInfo {
    /// Physical base of `BAR0` (`gpuPhysAddr`).
    pub bar0_phys: u64,
    /// Physical base of `BAR1` (`gpuPhysFbAddr`).
    pub fb_phys: u64,
    /// Physical base of `BAR3` (`gpuPhysInstAddr`), `0` when absent.
    pub inst_phys: u64,
    /// `bus << 8 | device << 3 | function` (`pci_dev_id`).
    pub pci_dev_id: u16,
    /// Highest user virtual address (`TASK_SIZE`).
    pub max_user_va: u64,
}

impl SystemInfo {
    /// Encodes `GspSystemInfo`. ACPI method data stays zero (`bValid = 0`),
    /// which is what Nouveau sends when the GPU has no ACPI handle.
    pub fn encode(&self) -> [u8; SYSTEM_INFO_SIZE] {
        let mut out = [0u8; SYSTEM_INFO_SIZE];
        put(
            &mut out,
            offset_of!(GspSystemInfo, gpu_phys_addr),
            self.bar0_phys.to_le_bytes(),
        );
        put(
            &mut out,
            offset_of!(GspSystemInfo, gpu_phys_fb_addr),
            self.fb_phys.to_le_bytes(),
        );
        put(
            &mut out,
            offset_of!(GspSystemInfo, gpu_phys_inst_addr),
            self.inst_phys.to_le_bytes(),
        );
        put(
            &mut out,
            offset_of!(GspSystemInfo, nv_domain_bus_device_func),
            u64::from(self.pci_dev_id).to_le_bytes(),
        );
        put(
            &mut out,
            offset_of!(GspSystemInfo, max_user_va),
            self.max_user_va.to_le_bytes(),
        );
        put(
            &mut out,
            offset_of!(GspSystemInfo, pci_config_mirror_base),
            PCI_CONFIG_MIRROR_BASE.to_le_bytes(),
        );
        put(
            &mut out,
            offset_of!(GspSystemInfo, pci_config_mirror_size),
            PCI_CONFIG_MIRROR_SIZE.to_le_bytes(),
        );
        out
    }
}

/// One `DWORD` registry key for `SET_REGISTRY`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistryDword {
    /// Key name, without a NUL.
    pub name: &'static str,
    /// Value.
    pub value: u32,
}

/// The keys Nouveau's r535 path sets.
pub const R535_REGISTRY: [RegistryDword; 2] = [
    RegistryDword {
        name: "RMSecBusResetEnable",
        value: 1,
    },
    RegistryDword {
        name: "RMForcePcieConfigSave",
        value: 1,
    },
];

/// Encodes a `PACKED_REGISTRY_TABLE` into `out` and returns its length:
/// the header, `entries[]`, then the NUL-terminated names. `size` is the
/// offset just past the last name, as in Nouveau.
pub fn encode_registry(entries: &[RegistryDword], out: &mut [u8]) -> Result<usize, LifecycleError> {
    let entry_size = size_of::<PackedRegistryEntry>();
    let mut str_off = entries
        .len()
        .checked_mul(entry_size)
        .and_then(|n| n.checked_add(size_of::<PackedRegistryTable>()))
        .ok_or(LifecycleError::Registry)?;
    let total = entries
        .iter()
        .try_fold(str_off, |acc, e| acc.checked_add(e.name.len() + 1))
        .ok_or(LifecycleError::Registry)?;
    if total > out.len() || u32::try_from(total).is_err() {
        return Err(LifecycleError::Registry);
    }
    let out = &mut out[..total];
    out.fill(0);
    for (i, e) in entries.iter().enumerate() {
        if e.name.is_empty() || e.name.as_bytes().contains(&0) {
            return Err(LifecycleError::Registry);
        }
        let base = size_of::<PackedRegistryTable>() + i * entry_size;
        put(
            out,
            base + offset_of!(PackedRegistryEntry, name_offset),
            (str_off as u32).to_le_bytes(),
        );
        out[base + offset_of!(PackedRegistryEntry, kind)] = REGISTRY_TYPE_DWORD;
        put(
            out,
            base + offset_of!(PackedRegistryEntry, data),
            e.value.to_le_bytes(),
        );
        put(
            out,
            base + offset_of!(PackedRegistryEntry, length),
            4u32.to_le_bytes(),
        );
        out[str_off..str_off + e.name.len()].copy_from_slice(e.name.as_bytes());
        str_off += e.name.len() + 1;
    }
    put(
        out,
        offset_of!(PackedRegistryTable, size),
        (total as u32).to_le_bytes(),
    );
    put(
        out,
        offset_of!(PackedRegistryTable, num_entries),
        (entries.len() as u32).to_le_bytes(),
    );
    Ok(total)
}

/// Class-specific `GSP_RM_ALLOC` parameters for the three objects created
/// right after `GSP_INIT_DONE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllocParams {
    /// `NV0000_ALLOC_PARAMETERS`: the client names itself, with no process.
    Root {
        /// Handle of the client being created.
        h_client: u32,
    },
    /// `NV0080_ALLOC_PARAMETERS`, device 0.
    Device {
        /// Client the device's handles are shared with.
        h_client_share: u32,
    },
    /// `NV2080_ALLOC_PARAMETERS`, subdevice 0.
    Subdevice,
}

impl AllocParams {
    /// RM class this parameter block belongs to.
    pub const fn class(&self) -> u32 {
        match self {
            Self::Root { .. } => NV01_ROOT,
            Self::Device { .. } => NV01_DEVICE_0,
            Self::Subdevice => NV20_SUBDEVICE_0,
        }
    }

    const fn size(&self) -> usize {
        match self {
            Self::Root { .. } => size_of::<Nv0000AllocParameters>(),
            Self::Device { .. } => size_of::<Nv0080AllocParameters>(),
            Self::Subdevice => size_of::<Nv2080AllocParameters>(),
        }
    }

    fn encode(&self, out: &mut [u8]) {
        match *self {
            Self::Root { h_client } => {
                put(
                    out,
                    offset_of!(Nv0000AllocParameters, h_client),
                    h_client.to_le_bytes(),
                );
                put(
                    out,
                    offset_of!(Nv0000AllocParameters, process_id),
                    u32::MAX.to_le_bytes(),
                );
            }
            Self::Device { h_client_share } => put(
                out,
                offset_of!(Nv0080AllocParameters, h_client_share),
                h_client_share.to_le_bytes(),
            ),
            Self::Subdevice => {}
        }
    }
}

/// Largest encoded `GSP_RM_ALLOC` payload built here.
pub const RM_ALLOC_MAX: usize = RM_ALLOC_HDR_SIZE + size_of::<Nv0000AllocParameters>();

/// One `GSP_RM_ALLOC` command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RmAlloc {
    /// Owning client.
    pub h_client: u32,
    /// Parent object.
    pub h_parent: u32,
    /// Handle of the new object.
    pub h_object: u32,
    /// Class-specific parameters (and the class).
    pub params: AllocParams,
}

impl RmAlloc {
    /// Encodes `rpc_gsp_rm_alloc_v03_00` plus parameters into `out` and
    /// returns the payload length.
    pub fn encode(&self, out: &mut [u8; RM_ALLOC_MAX]) -> usize {
        let len = RM_ALLOC_HDR_SIZE + self.params.size();
        out.fill(0);
        put(
            out,
            offset_of!(RpcGspRmAlloc, h_client),
            self.h_client.to_le_bytes(),
        );
        put(
            out,
            offset_of!(RpcGspRmAlloc, h_parent),
            self.h_parent.to_le_bytes(),
        );
        put(
            out,
            offset_of!(RpcGspRmAlloc, h_object),
            self.h_object.to_le_bytes(),
        );
        put(
            out,
            offset_of!(RpcGspRmAlloc, h_class),
            self.params.class().to_le_bytes(),
        );
        put(
            out,
            offset_of!(RpcGspRmAlloc, params_size),
            (self.params.size() as u32).to_le_bytes(),
        );
        self.params.encode(&mut out[RM_ALLOC_HDR_SIZE..len]);
        len
    }

    /// Checks the echoed `rpc_gsp_rm_alloc_v03_00` reply: it must name the
    /// same object and class and carry `status == NV_OK`.
    pub fn check_reply(&self, reply: &[u8]) -> Result<(), LifecycleError> {
        if reply.len() < RM_ALLOC_HDR_SIZE {
            return Err(LifecycleError::ShortReply {
                function: NV_VGPU_MSG_FUNCTION_GSP_RM_ALLOC,
                len: reply.len(),
            });
        }
        let class = self.params.class();
        if get32(reply, offset_of!(RpcGspRmAlloc, h_object)) != self.h_object
            || get32(reply, offset_of!(RpcGspRmAlloc, h_class)) != class
        {
            return Err(LifecycleError::ReplyMismatch {
                function: NV_VGPU_MSG_FUNCTION_GSP_RM_ALLOC,
            });
        }
        match get32(reply, offset_of!(RpcGspRmAlloc, status)) {
            gsp_msgq::NV_STATUS_OK => Ok(()),
            status => Err(LifecycleError::AllocStatus { class, status }),
        }
    }
}

/// Encodes `rpc_free_v03_00` for `object` owned by `h_client`.
pub fn encode_free(h_client: u32, object: u32) -> [u8; RM_FREE_SIZE] {
    let mut out = [0u8; RM_FREE_SIZE];
    put(
        &mut out,
        offset_of!(RpcFree, h_root),
        h_client.to_le_bytes(),
    );
    put(
        &mut out,
        offset_of!(RpcFree, h_object_old),
        object.to_le_bytes(),
    );
    out
}

/// The parts of `GspStaticConfigInfo` the driver keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GspStaticInfo {
    /// `hInternalClient`, GSP-RM's own client for internal controls.
    pub internal_client: u32,
    /// `hInternalDevice`.
    pub internal_device: u32,
    /// `hInternalSubdevice`.
    pub internal_subdevice: u32,
    /// `bar1PdeBase`.
    pub bar1_pde_base: u64,
    /// `bar2PdeBase`.
    pub bar2_pde_base: u64,
    /// `fb_length` in bytes.
    pub fb_length: u64,
    /// `fbRegionInfoParams.numFBRegions` (at most 16).
    pub fb_regions: u32,
    /// GPCs present in `gpcInfo.gpcMask`.
    pub gpcs: u32,
    /// TPCs summed over the present GPCs.
    pub tpcs: u32,
}

impl GspStaticInfo {
    /// Parses a `GET_GSP_STATIC_INFO` reply payload.
    pub fn parse(reply: &[u8]) -> Result<Self, LifecycleError> {
        if reply.len() < STATIC_INFO_SIZE {
            return Err(LifecycleError::ShortReply {
                function: NV_VGPU_MSG_FUNCTION_GET_GSP_STATIC_INFO,
                len: reply.len(),
            });
        }
        let fb = offset_of!(GspStaticConfigInfo, fb_region_info_params);
        let fb_regions = get32(reply, fb + offset_of!(FbRegionInfoParams, num_fb_regions));
        if fb_regions > 16 {
            return Err(LifecycleError::ReplyMismatch {
                function: NV_VGPU_MSG_FUNCTION_GET_GSP_STATIC_INFO,
            });
        }
        let gpc_mask = get32(reply, offset_of!(GspStaticConfigInfo, gpc_mask));
        let tpc_base = offset_of!(GspStaticConfigInfo, tpc_info);
        let tpcs = (0..32)
            .filter(|gpc| gpc_mask & (1 << gpc) != 0)
            .map(|gpc| get32(reply, tpc_base + gpc * size_of::<layout::TpcInfo>() + 4).count_ones())
            .sum();
        Ok(Self {
            internal_client: get32(reply, offset_of!(GspStaticConfigInfo, h_internal_client)),
            internal_device: get32(reply, offset_of!(GspStaticConfigInfo, h_internal_device)),
            internal_subdevice: get32(reply, offset_of!(GspStaticConfigInfo, h_internal_subdevice)),
            bar1_pde_base: get64(reply, offset_of!(GspStaticConfigInfo, bar1_pde_base)),
            bar2_pde_base: get64(reply, offset_of!(GspStaticConfigInfo, bar2_pde_base)),
            fb_length: get64(reply, offset_of!(GspStaticConfigInfo, fb_length)),
            fb_regions,
            gpcs: gpc_mask.count_ones(),
            tpcs,
        })
    }
}

/// Why the GSP-RM command lifecycle stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleError {
    /// The boot handshake is not in a phase that allows this step.
    Phase(BootPhase),
    /// The transport, a status code, or a timeout failed the exchange.
    Rpc(RpcError),
    /// `GSP_RM_ALLOC` completed with a non-zero RM `status`.
    AllocStatus {
        /// Class being allocated.
        class: u32,
        /// RM status in the echoed command.
        status: u32,
    },
    /// A reply payload was shorter than the structure it carries.
    ShortReply {
        /// Function of the reply.
        function: u32,
        /// Bytes received.
        len: usize,
    },
    /// A reply named a different object or carried impossible values.
    ReplyMismatch {
        /// Function of the reply.
        function: u32,
    },
    /// The registry table is empty-named, has a NUL, or is too large.
    Registry,
    /// `GSP_INIT_DONE` was not reached.
    Handshake(HandshakeFailure),
}

impl From<RpcError> for LifecycleError {
    fn from(e: RpcError) -> Self {
        Self::Rpc(e)
    }
}

/// Moves one command to GSP-RM and, when asked, back its reply payload.
pub trait RmTransport {
    /// Queues `function` with `payload`. With `wait_reply`, drains the
    /// status queue until the reply arrives and returns its payload;
    /// otherwise returns an empty slice right after queueing.
    fn call(&mut self, function: u32, payload: &[u8], wait_reply: bool) -> Result<&[u8], RpcError>;
}

/// Hardware (or fake-MMIO) backend for [`execute_sequencer`].
pub trait SeqBackend {
    /// Writes `val` to register offset `addr`.
    fn reg_write(&mut self, addr: u32, val: u32) -> Result<(), RpcError>;
    /// Reads register offset `addr`.
    fn reg_read(&mut self, addr: u32) -> Result<u32, RpcError>;
    /// Delays for `us` microseconds (caller bounds extreme durations).
    fn delay_us(&mut self, us: u32) -> Result<(), RpcError>;
    /// Polls register `addr` until `(reg & mask) == (val & mask)` or
    /// `timeout_us` expires (`0` selects the backend default timeout).
    fn reg_poll(&mut self, addr: u32, mask: u32, val: u32, timeout_us: u32)
    -> Result<(), RpcError>;
    /// Executes `CORE_RESET`.
    fn core_reset(&mut self) -> Result<(), RpcError>;
    /// Executes `CORE_START`.
    fn core_start(&mut self) -> Result<(), RpcError>;
    /// Executes `CORE_WAIT_FOR_HALT`.
    fn core_wait_for_halt(&mut self) -> Result<(), RpcError>;
    /// Executes `CORE_RESUME`.
    fn core_resume(&mut self) -> Result<(), RpcError>;
}

/// Validates and executes a `GSP_RUN_CPU_SEQUENCER` payload through `backend`.
///
/// The save area is seeded from the 8 `regSaveArea` words in the payload prefix
/// and updated by `REG_STORE`. Returns the number of opcodes executed.
pub fn execute_sequencer<B: SeqBackend>(
    payload: &[u8],
    backend: &mut B,
) -> Result<usize, RpcError> {
    let seq = Sequencer::parse(payload).map_err(RpcError::Queue)?;
    let mut save_area = [0u32; SEQ_SAVE_SLOTS as usize];
    for (i, slot) in save_area.iter_mut().enumerate() {
        *slot = get32(payload, 8 + i * 4);
    }
    let mut executed = 0usize;
    for item in seq.ops() {
        let op = item.map_err(RpcError::Queue)?;
        match op {
            SeqOp::RegWrite { addr, val } => backend.reg_write(addr, val)?,
            SeqOp::RegModify { addr, mask, val } => {
                let old = backend.reg_read(addr)?;
                backend.reg_write(addr, (old & !mask) | (val & mask))?;
            }
            SeqOp::RegPoll {
                addr,
                mask,
                val,
                timeout_us,
            } => backend.reg_poll(addr, mask, val, timeout_us)?,
            SeqOp::DelayUs(us) => backend.delay_us(us)?,
            SeqOp::RegStore { addr, index } => {
                let slot = save_area
                    .get_mut(index as usize)
                    .ok_or(RpcError::Queue(MsgqError::SeqSaveSlot(index)))?;
                *slot = backend.reg_read(addr)?;
            }
            SeqOp::CoreReset => backend.core_reset()?,
            SeqOp::CoreStart => backend.core_start()?,
            SeqOp::CoreWaitForHalt => backend.core_wait_for_halt()?,
            SeqOp::CoreResume => backend.core_resume()?,
        }
        executed += 1;
    }
    Ok(executed)
}

/// [`RmTransport`] over the two shared `msgq` backing stores.
///
/// `wait` runs whenever the status queue is empty before a reply arrived;
/// it gets both stores (a host fake GSP answers from there) and returns
/// `false` once the caller's deadline has passed. `on_event` sees every
/// event drained while waiting, in queue order.
pub struct MsgqTransport<'b, W, E> {
    /// Command queue backing store (CPU-produced).
    pub cmd: &'b mut [u8],
    /// Status queue backing store (GSP-produced).
    pub stat: &'b mut [u8],
    /// CPU producer cursor on the command queue.
    pub tx: MsgqCursor,
    /// CPU consumer cursor on the status queue.
    pub rx: MsgqCursor,
    /// Element encoding scratch, at least `GSP_MSG_ELEMENT_MAX` bytes.
    pub scratch: &'b mut [u8],
    /// Reply copy buffer, at least `GSP_MSG_ELEMENT_MAX` bytes.
    pub reply: &'b mut [u8],
    /// Elements one call may drain before it gives up.
    pub max_messages: u32,
    /// Waits for GSP to produce more; `false` ends the wait.
    pub wait: W,
    /// Receives events that arrive while a reply is awaited.
    pub on_event: E,
}

impl<W, E> MsgqTransport<'_, W, E>
where
    W: FnMut(&mut [u8], &mut [u8]) -> bool,
    E: FnMut(InboundRpc<'_>) -> Result<(), RpcError>,
{
    /// Drains the status queue through `hs` until `GSP_INIT_DONE`.
    /// Sequencer requests and log records go to `on_event`.
    pub fn wait_init_done(&mut self, hs: &mut BootHandshake) -> Result<(), HandshakeFailure> {
        let mut budget = self.max_messages;
        loop {
            if budget == 0 {
                return Err(hs.timed_out());
            }
            // Until GSP lays out the status queue its header does not parse;
            // that is the same as an empty queue. Once it parses, it must
            // advertise `MSGQ_FLAGS_SWAP_RX`.
            let ready = match QueueView::attach(&mut *self.stat) {
                Ok(statq) => {
                    if !statq.hdr().has_swap_rx() {
                        return Err(
                            hs.fail_with(HandshakeFailure::Malformed(MsgqError::BadQueueHeader))
                        );
                    }
                    statq.write_ptr().ok().map(|wp| (statq, wp))
                }
                Err(_) => None,
            };
            let Some((statq, wp)) = ready else {
                if !(self.wait)(self.cmd, self.stat) {
                    return Err(hs.timed_out());
                }
                continue;
            };
            let msg = match gsp_msgq::recv_rpc(&statq, &mut self.rx, wp, &mut *self.reply) {
                Ok(None) => {
                    if !(self.wait)(self.cmd, self.stat) {
                        return Err(hs.timed_out());
                    }
                    continue;
                }
                Ok(Some(m)) => Ok(m),
                Err(e) => Err(e),
            };
            budget -= 1;
            let action = hs.on_message(msg)?;
            if let Ok(m) = msg
                && matches!(action, HandshakeAction::RunSequencer | HandshakeAction::Log)
                && let Err(err) = (self.on_event)(m)
            {
                let failure = match err {
                    RpcError::Queue(e) => HandshakeFailure::Malformed(e),
                    RpcError::Status { function, status } => {
                        HandshakeFailure::RpcStatus { function, status }
                    }
                    RpcError::Timeout { .. } => HandshakeFailure::Timeout,
                    RpcError::Phase(_) => HandshakeFailure::UnexpectedEvent(m.function),
                };
                return Err(hs.fail_with(failure));
            }
            let acked = MsgqPair::attach(&mut *self.cmd, &mut *self.stat)
                .and_then(|mut pair| pair.ack_stat(&self.rx));
            if let Err(e) = acked {
                return Err(hs.fail_with(HandshakeFailure::Malformed(e)));
            }
            if action == HandshakeAction::Done {
                return Ok(());
            }
        }
    }
}

impl<W, E> RmTransport for MsgqTransport<'_, W, E>
where
    W: FnMut(&mut [u8], &mut [u8]) -> bool,
    E: FnMut(InboundRpc<'_>) -> Result<(), RpcError>,
{
    fn call(&mut self, function: u32, payload: &[u8], wait_reply: bool) -> Result<&[u8], RpcError> {
        let seq = {
            let mut cmdq = QueueView::attach(&mut *self.cmd).map_err(RpcError::Queue)?;
            if !cmdq.hdr().has_swap_rx() {
                return Err(RpcError::Queue(MsgqError::BadQueueHeader));
            }
            // Before boot GSP has not laid out the status queue, so there is
            // no consumer pointer to observe yet.
            let statq = match QueueView::attach(&mut *self.stat) {
                Ok(q) => {
                    if !q.hdr().has_swap_rx() {
                        return Err(RpcError::Queue(MsgqError::BadQueueHeader));
                    }
                    Some(q)
                }
                Err(_) if !wait_reply => None,
                Err(e) => return Err(RpcError::Queue(e)),
            };
            gsp_msgq::send_rpc(
                &mut cmdq,
                &mut self.tx,
                statq.as_ref(),
                &mut *self.scratch,
                function,
                payload,
            )
            .map_err(RpcError::Queue)?
        };
        if !wait_reply {
            return Ok(&[]);
        }
        let mut budget = self.max_messages;
        loop {
            let outcome = {
                let statq = QueueView::attach(&mut *self.stat).map_err(RpcError::Queue)?;
                let mut cmdq = QueueView::attach(&mut *self.cmd).map_err(RpcError::Queue)?;
                if !cmdq.hdr().has_swap_rx() || !statq.hdr().has_swap_rx() {
                    return Err(RpcError::Queue(MsgqError::BadQueueHeader));
                }
                let stat_count = statq.hdr().msg_count;
                gsp_msgq::await_reply(
                    &statq,
                    &mut self.rx,
                    &mut *self.reply,
                    RpcExpect {
                        seq,
                        function,
                        max_messages: budget,
                    },
                    |read_ptr| {
                        if read_ptr >= stat_count {
                            return Err(MsgqError::PointerOutOfRange);
                        }
                        cmdq.set_rx_read_ptr(read_ptr)
                    },
                    &mut self.on_event,
                )
                .map(|r| r.payload.len())
            };
            match outcome {
                Ok(len) => return Ok(&self.reply[REPLY_PAYLOAD_OFF..REPLY_PAYLOAD_OFF + len]),
                Err(RpcError::Timeout { polled, .. })
                    if polled < budget && (self.wait)(self.cmd, self.stat) =>
                {
                    budget -= polled;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// Posts `GSP_SET_SYSTEM_INFO` and `SET_REGISTRY` before the booter starts,
/// without waiting (GSP reads them once it runs), and advances `hs` to
/// [`BootPhase::PreBootRpcsQueued`].
pub fn queue_pre_boot_rpcs<T: RmTransport>(
    t: &mut T,
    hs: &mut BootHandshake,
    sys: &SystemInfo,
    registry: &[RegistryDword],
) -> Result<(), LifecycleError> {
    if hs.phase() != BootPhase::QueuesReady {
        return Err(LifecycleError::Phase(hs.phase()));
    }
    let mut table = [0u8; REGISTRY_MAX];
    let table_len = encode_registry(registry, &mut table)?;
    t.call(
        NV_VGPU_MSG_FUNCTION_GSP_SET_SYSTEM_INFO,
        &sys.encode(),
        false,
    )?;
    t.call(
        NV_VGPU_MSG_FUNCTION_SET_REGISTRY,
        &table[..table_len],
        false,
    )?;
    hs.pre_boot_rpcs_queued().map_err(LifecycleError::Phase)
}

/// Objects GSP-RM holds for this driver once [`post_init`] succeeds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GspRmObjects {
    /// Static configuration reported by GSP-RM.
    pub static_info: GspStaticInfo,
    /// Root client (`NV01_ROOT`).
    pub client: u32,
    /// Device 0 under `client` (`NV01_DEVICE_0`).
    pub device: u32,
    /// Subdevice 0 under `device` (`NV20_SUBDEVICE_0`).
    pub subdevice: u32,
}

fn alloc<T: RmTransport>(t: &mut T, cmd: RmAlloc) -> Result<(), LifecycleError> {
    let mut buf = [0u8; RM_ALLOC_MAX];
    let len = cmd.encode(&mut buf);
    let reply = t.call(NV_VGPU_MSG_FUNCTION_GSP_RM_ALLOC, &buf[..len], true)?;
    cmd.check_reply(reply)
}

fn free<T: RmTransport>(t: &mut T, h_client: u32, object: u32) {
    // Best effort while unwinding: the allocation error is what the caller
    // needs, and a failed free leaves nothing more to undo here.
    let _ = t.call(
        NV_VGPU_MSG_FUNCTION_FREE,
        &encode_free(h_client, object),
        true,
    );
}

/// Runs the first commands after `GSP_INIT_DONE`: `GET_GSP_STATIC_INFO`,
/// then the root client, device and subdevice allocations. On a failed
/// allocation the objects already created are freed, newest first.
pub fn post_init<T: RmTransport>(
    t: &mut T,
    hs: &BootHandshake,
) -> Result<GspRmObjects, LifecycleError> {
    if hs.phase() != BootPhase::Running {
        return Err(LifecycleError::Phase(hs.phase()));
    }
    let reply = t.call(NV_VGPU_MSG_FUNCTION_GET_GSP_STATIC_INFO, &[], true)?;
    let static_info = GspStaticInfo::parse(reply)?;

    let client = ROOT_CLIENT_HANDLE;
    alloc(
        t,
        RmAlloc {
            h_client: client,
            h_parent: 0,
            h_object: client,
            params: AllocParams::Root { h_client: client },
        },
    )?;
    if let Err(e) = alloc(
        t,
        RmAlloc {
            h_client: client,
            h_parent: client,
            h_object: DEVICE_HANDLE,
            params: AllocParams::Device {
                h_client_share: client,
            },
        },
    ) {
        free(t, client, client);
        return Err(e);
    }
    if let Err(e) = alloc(
        t,
        RmAlloc {
            h_client: client,
            h_parent: DEVICE_HANDLE,
            h_object: SUBDEVICE_HANDLE,
            params: AllocParams::Subdevice,
        },
    ) {
        free(t, client, DEVICE_HANDLE);
        free(t, client, client);
        return Err(e);
    }
    Ok(GspRmObjects {
        static_info,
        client,
        device: DEVICE_HANDLE,
        subdevice: SUBDEVICE_HANDLE,
    })
}

#[cfg(test)]
mod tests;
