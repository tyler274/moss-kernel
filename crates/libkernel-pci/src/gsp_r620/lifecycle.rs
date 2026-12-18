//! The first GSP-RM exchanges of the 6xx driver once GSP-RM runs.
//!
//! `kgspSendInitRpcs` in 620.85.02 sends one GMCAPI `GSP_INIT` command
//! whose request is the system information as an NVKV stream
//! (`_kgspEncodeSystemInfo`, registry keys included) and whose response is
//! the static configuration, also NVKV (`_kgspStaticInfoKeyHandler`). There
//! is no `GSP_INIT_DONE` event: the `GSP_INIT` response marks GSP-RM ready.
//! Then the root client, device and subdevice are allocated with
//! `GSP_RM_ALLOC` vGPU RPCs ([`post_init`]).

use core::mem::{offset_of, size_of};

use super::{
    CallError, Channel, GMCAPI_CMD_GSP_INIT, Host, QueueRegs,
    nvkv::{NvkvReader, NvkvValue, NvkvWriter},
};

/// `NV_VGPU_MSG_FUNCTION_FREE`.
pub const NV_VGPU_MSG_FUNCTION_FREE: u32 = 10;
/// `NV_VGPU_MSG_FUNCTION_GSP_RM_ALLOC`.
pub const NV_VGPU_MSG_FUNCTION_GSP_RM_ALLOC: u32 = 103;
/// `NV01_ROOT`.
pub const NV01_ROOT: u32 = 0x0000;
/// `NV01_DEVICE_0`.
pub const NV01_DEVICE_0: u32 = 0x0080;
/// `NV20_SUBDEVICE_0`.
pub const NV20_SUBDEVICE_0: u32 = 0x2080;
/// Handle of the root client this driver creates.
pub const ROOT_CLIENT_HANDLE: u32 = 0xc1d0_0000;
/// Handle of device 0 under the root client.
pub const DEVICE_HANDLE: u32 = 0xde1d_0000;
/// Handle of subdevice 0 under the device.
pub const SUBDEVICE_HANDLE: u32 = 0x5d1d_0000;

/// Largest `GSP_INIT` response accepted (`maxStaticInfoDataSize`).
pub const STATIC_INFO_MAX: u32 = 48 * 1024;
/// `NV_VERSION_STRING` of the targeted driver.
pub const DRIVER_VERSION: &str = "620.85.02";
/// Host page size reported to GSP-RM.
pub const HOST_PAGE_SIZE: u32 = 4096;
/// `NV_BUILD_CHANGELIST_NUM` of the targeted driver.
pub const DRIVER_CHANGELIST: u32 = 39_540_525;

/// `NVGMC_SI_*` system information keys.
pub mod si {
    /// `NVGMC_SI_PCI_DEVICE_ID`.
    pub const PCI_DEVICE_ID: u16 = 0x0001;
    /// `NVGMC_SI_PCI_SUB_DEVICE_ID`.
    pub const PCI_SUB_DEVICE_ID: u16 = 0x0002;
    /// `NVGMC_SI_PCI_REVISION_ID`.
    pub const PCI_REVISION_ID: u16 = 0x0003;
    /// `NVGMC_SI_PCI_CONFIG_MIRROR_BASE`.
    pub const PCI_CONFIG_MIRROR_BASE: u16 = 0x0010;
    /// `NVGMC_SI_PCI_CONFIG_MIRROR_SIZE`.
    pub const PCI_CONFIG_MIRROR_SIZE: u16 = 0x0011;
    /// `NVGMC_SI_HOST_ARCH`.
    pub const HOST_ARCH: u16 = 0x0070;
    /// `NVGMC_SI_HOST_OS_TYPE`.
    pub const HOST_OS_TYPE: u16 = 0x0071;
    /// `NVGMC_SI_HOST_PAGE_SIZE`.
    pub const HOST_PAGE_SIZE: u16 = 0x0078;
    /// `NVGMC_SI_GPU_PHYS_ADDR`; `_FB_`, `_INST_` and `_IO_ADDR` follow.
    pub const GPU_PHYS_ADDR: u16 = 0x1010;
    /// `NVGMC_SI_NV_DOMAIN_BUS_DEVICE_FUNC`.
    pub const NV_DOMAIN_BUS_DEVICE_FUNC: u16 = 0x1020;
    /// `NVGMC_SI_CONSOLE_MEM_SIZE`; `MAX_USER_VA` follows.
    pub const CONSOLE_MEM_SIZE: u16 = 0x1031;
    /// `NVGMC_SI_MAX_USER_VA`.
    pub const MAX_USER_VA: u16 = 0x1032;
    /// `NVGMC_SI_KERNEL_DRIVER_NAME`.
    pub const KERNEL_DRIVER_NAME: u16 = 0x1100;
    /// `NVGMC_SI_KERNEL_DRIVER_VERSION_STRING`.
    pub const KERNEL_DRIVER_VERSION_STRING: u16 = 0x1101;
    /// `NVGMC_SI_KERNEL_DRIVER_CHANGELIST`.
    pub const KERNEL_DRIVER_CHANGELIST: u16 = 0x1102;
    /// `NVGMC_SI_UNSTABLE_INTERFACE_SUPPORT`.
    pub const UNSTABLE_INTERFACE_SUPPORT: u16 = 0x1110;
    /// `NVGMC_SI_REGKEY_NAME`.
    pub const REGKEY_NAME: u16 = 0x3070;
    /// `NVGMC_SI_REGKEY_VALUE_U32`.
    pub const REGKEY_VALUE_U32: u16 = 0x3071;
    /// `NVGMC_SI_REGKEY_NAME_MAX_LEN`.
    pub const REGKEY_NAME_MAX_LEN: usize = 256;
    /// `NVGMC_SI_HOST_ARCH_X86_64`.
    pub const HOST_ARCH_X86_64: u32 = 1;
    /// `NVGMC_SI_HOST_ARCH_AARCH64`.
    pub const HOST_ARCH_AARCH64: u32 = 4;
    /// `NVGMC_SI_HOST_OS_TYPE_UNIX`.
    pub const HOST_OS_TYPE_UNIX: u32 = 1;
}

/// `NVGMC_SC_*` static configuration keys.
pub mod sc {
    /// `NVGMC_SC_FB_REGION_COUNT`.
    pub const FB_REGION_COUNT: u16 = 0x0010;
    /// `NVGMC_SC_INTERNAL_CLIENT_HANDLE`.
    pub const INTERNAL_CLIENT_HANDLE: u16 = 0x0FF0;
    /// `NVGMC_SC_INTERNAL_DEVICE_HANDLE`.
    pub const INTERNAL_DEVICE_HANDLE: u16 = 0x0FF1;
    /// `NVGMC_SC_INTERNAL_SUBDEVICE_HANDLE`.
    pub const INTERNAL_SUBDEVICE_HANDLE: u16 = 0x0FF2;
    /// `NVGMC_SC_FB_LENGTH`.
    pub const FB_LENGTH: u16 = 0x1010;
    /// `NVGMC_SC_FB_REGION_BASE`, indexed by region.
    pub const FB_REGION_BASE: u16 = 0x1011;
    /// `NVGMC_SC_FB_REGION_LIMIT`, indexed by region.
    pub const FB_REGION_LIMIT: u16 = 0x1012;
    /// `NVGMC_SC_BAR1_PDE_BASE`.
    pub const BAR1_PDE_BASE: u16 = 0x1020;
    /// `NVGMC_SC_BAR2_PDE_BASE`.
    pub const BAR2_PDE_BASE: u16 = 0x1021;
    /// `NVGMC_SC_GPU_NAME_STRING`.
    pub const GPU_NAME_STRING: u16 = 0x2000;
    /// `NV2080_CTRL_CMD_FB_GET_FB_REGION_INFO_MAX_ENTRIES`.
    pub const FB_REGION_MAX: usize = 16;
}

/// One `DWORD` registry key sent with `GSP_INIT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistryDword {
    /// Key name, without a NUL.
    pub name: &'static str,
    /// Value.
    pub value: u32,
}

/// The keys the r535 path sets; 6xx carries them as `REGKEY_*` pairs.
pub const REGISTRY: [RegistryDword; 2] = [
    RegistryDword {
        name: "RMSecBusResetEnable",
        value: 1,
    },
    RegistryDword {
        name: "RMForcePcieConfigSave",
        value: 1,
    },
];

/// What the CPU tells GSP-RM about the host and the GPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemInfo {
    /// PCI vendor ID.
    pub vendor_id: u16,
    /// PCI device ID.
    pub device_id: u16,
    /// PCI subsystem vendor ID.
    pub subsystem_vendor_id: u16,
    /// PCI subsystem ID.
    pub subsystem_id: u16,
    /// PCI revision ID.
    pub revision_id: u8,
    /// PCI segment.
    pub domain: u16,
    /// PCI bus.
    pub bus: u8,
    /// PCI device (slot).
    pub device: u8,
    /// `BAR0` physical address.
    pub bar0_phys: u64,
    /// `BAR1` (framebuffer aperture) physical address.
    pub fb_phys: u64,
    /// `BAR3` (instance memory) physical address, or 0.
    pub inst_phys: u64,
    /// Highest user virtual address.
    pub max_user_va: u64,
    /// `NVGMC_SI_HOST_ARCH_*`.
    pub host_arch: u32,
    /// `NV_PCFG` mirror in `BAR0` (0 on chips without one).
    pub pci_config_mirror_base: u32,
    /// Size of that mirror.
    pub pci_config_mirror_size: u32,
}

impl SystemInfo {
    /// `pGpu->idInfo.PCIDeviceID`: device in 31:16, vendor in 15:0.
    pub const fn pci_device_id(&self) -> u32 {
        (self.device_id as u32) << 16 | self.vendor_id as u32
    }

    /// `pGpu->idInfo.PCISubDeviceID`: subsystem in 31:16, vendor in 15:0.
    pub const fn pci_sub_device_id(&self) -> u32 {
        (self.subsystem_id as u32) << 16 | self.subsystem_vendor_id as u32
    }

    /// `gpuEncodeDomainBusDevice`: domain in 63:32, bus 15:8, device 7:0.
    pub const fn domain_bus_device(&self) -> u64 {
        (self.domain as u64) << 32 | (self.bus as u64) << 8 | self.device as u64
    }

    /// Encodes the `GSP_INIT` request into `out` in the order
    /// `_kgspEncodeSystemInfo` uses, then `registry`, and returns its length.
    pub fn encode(&self, registry: &[RegistryDword], out: &mut [u8]) -> Result<usize, CallError> {
        let mut w = NvkvWriter::new(out);
        w.seq32(
            0,
            si::PCI_DEVICE_ID,
            &[
                self.pci_device_id(),
                self.pci_sub_device_id(),
                u32::from(self.revision_id),
            ],
        )?;
        w.seq64(
            0,
            si::GPU_PHYS_ADDR,
            &[self.bar0_phys, self.fb_phys, self.inst_phys, 0],
        )?;
        w.seq64(
            0,
            si::NV_DOMAIN_BUS_DEVICE_FUNC,
            &[self.domain_bus_device()],
        )?;
        w.imm32(0, si::HOST_ARCH, self.host_arch)?;
        w.imm32(0, si::HOST_OS_TYPE, si::HOST_OS_TYPE_UNIX)?;
        w.seq32(
            0,
            si::PCI_CONFIG_MIRROR_BASE,
            &[self.pci_config_mirror_base, self.pci_config_mirror_size],
        )?;
        w.seq64(0, si::CONSOLE_MEM_SIZE, &[0, self.max_user_va])?;
        w.imm32(0, si::HOST_PAGE_SIZE, HOST_PAGE_SIZE)?;
        w.string8(0, si::KERNEL_DRIVER_NAME, "NVRM")?;
        w.string8(0, si::KERNEL_DRIVER_VERSION_STRING, DRIVER_VERSION)?;
        w.imm32(0, si::KERNEL_DRIVER_CHANGELIST, DRIVER_CHANGELIST)?;
        // RPC and EVENTS bits.
        w.imm32(0, si::UNSTABLE_INTERFACE_SUPPORT, 0b11)?;
        for key in registry {
            if key.name.is_empty() || key.name.len() + 1 > si::REGKEY_NAME_MAX_LEN {
                return Err(CallError::Nvkv(super::nvkv::NvkvError::BadRecord));
            }
            w.string8(0, si::REGKEY_NAME, key.name)?;
            w.imm32(0, si::REGKEY_VALUE_U32, key.value)?;
        }
        Ok(w.len_bytes())
    }
}

/// The parts of the static configuration the driver keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StaticInfo {
    /// `hInternalClient`.
    pub internal_client: u32,
    /// `hInternalDevice`.
    pub internal_device: u32,
    /// `hInternalSubdevice`.
    pub internal_subdevice: u32,
    /// `fb_length` in bytes.
    pub fb_length: u64,
    /// `bar1PdeBase`.
    pub bar1_pde_base: u64,
    /// `bar2PdeBase`.
    pub bar2_pde_base: u64,
    /// `numFBRegions`.
    pub fb_regions: u32,
    /// `fbRegion[i].base`.
    pub fb_region_base: [u64; sc::FB_REGION_MAX],
    /// `fbRegion[i].limit`.
    pub fb_region_limit: [u64; sc::FB_REGION_MAX],
    /// `gpuNameString`, NUL-padded.
    pub gpu_name: [u8; 64],
}

impl StaticInfo {
    /// Decodes a `GSP_INIT` response as `_kgspStaticInfoKeyHandler` does:
    /// unknown keys are skipped, but a known key with the wrong type, count
    /// or index fails the decode. The three internal handles are required.
    pub fn decode(kv: &[u8]) -> Result<Self, CallError> {
        let mut s = Self {
            internal_client: 0,
            internal_device: 0,
            internal_subdevice: 0,
            fb_length: 0,
            bar1_pde_base: 0,
            bar2_pde_base: 0,
            fb_regions: 0,
            fb_region_base: [0; sc::FB_REGION_MAX],
            fb_region_limit: [0; sc::FB_REGION_MAX],
            gpu_name: [0; 64],
        };
        let mut handles = 0u8;
        for e in NvkvReader::new(kv) {
            let e = e?;
            let Ok(key) = u16::try_from(e.key) else {
                continue;
            };
            let idx = usize::from(e.idx);
            let bad = CallError::BadKey(key);
            // _NVKV_VALIDATE_SINGLE_VALUE / _NVKV_VALIDATE_INDEXED_VALUE.
            let u32_at = |limit: usize| match e.value {
                NvkvValue::U32(v) if idx < limit => Ok(v),
                _ => Err(bad),
            };
            let u64_at = |limit: usize| match e.value {
                NvkvValue::U64(v) if idx < limit => Ok(v),
                _ => Err(bad),
            };
            match key {
                sc::GPU_NAME_STRING => match e.value {
                    NvkvValue::Bytes(b) if idx == 0 && !b.is_empty() => {
                        // portStringCopy: stop at a NUL, truncate, terminate.
                        let n = b
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(b.len())
                            .min(s.gpu_name.len() - 1);
                        s.gpu_name = [0; 64];
                        s.gpu_name[..n].copy_from_slice(&b[..n]);
                    }
                    _ => return Err(bad),
                },
                sc::INTERNAL_CLIENT_HANDLE => {
                    s.internal_client = u32_at(1)?;
                    handles |= 1;
                }
                sc::INTERNAL_DEVICE_HANDLE => {
                    s.internal_device = u32_at(1)?;
                    handles |= 2;
                }
                sc::INTERNAL_SUBDEVICE_HANDLE => {
                    s.internal_subdevice = u32_at(1)?;
                    handles |= 4;
                }
                sc::FB_REGION_COUNT => {
                    let n = u32_at(1)?;
                    if n as usize > sc::FB_REGION_MAX {
                        return Err(bad);
                    }
                    s.fb_regions = n;
                }
                sc::FB_REGION_BASE => s.fb_region_base[idx] = u64_at(s.fb_regions as usize)?,
                sc::FB_REGION_LIMIT => s.fb_region_limit[idx] = u64_at(s.fb_regions as usize)?,
                sc::FB_LENGTH => s.fb_length = u64_at(1)?,
                sc::BAR1_PDE_BASE => s.bar1_pde_base = u64_at(1)?,
                sc::BAR2_PDE_BASE => s.bar2_pde_base = u64_at(1)?,
                _ => {}
            }
        }
        for (bit, key) in [
            (1, sc::INTERNAL_CLIENT_HANDLE),
            (2, sc::INTERNAL_DEVICE_HANDLE),
            (4, sc::INTERNAL_SUBDEVICE_HANDLE),
        ] {
            if handles & bit == 0 {
                return Err(CallError::MissingKey(key));
            }
        }
        Ok(s)
    }

    /// The GPU name up to its NUL, if it is UTF-8.
    pub fn gpu_name(&self) -> Option<&str> {
        let n = self.gpu_name.iter().position(|&c| c == 0).unwrap_or(64);
        core::str::from_utf8(&self.gpu_name[..n]).ok()
    }
}

/// `#[repr(C)]` mirrors of the 620.85.02 allocation structures. They are
/// never constructed; they only give the encoders checked offsets.
#[allow(dead_code)]
mod layout {
    /// `rpc_gsp_rm_alloc_v03_00` without `params[]`.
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

    /// `NV0000_ALLOC_PARAMETERS`; 6xx appends `pOsPidInfo`.
    #[repr(C)]
    pub struct Nv0000AllocParameters {
        pub h_client: u32,
        pub process_id: u32,
        pub process_name: [u8; 100],
        pub p_os_pid_info: u64,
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
}

use layout::{
    Nv0000AllocParameters, Nv0080AllocParameters, Nv2080AllocParameters, RpcFree, RpcGspRmAlloc,
};

// Sizes and offsets reported by gcc for the 620.85.02 headers.
const _: () = {
    assert!(size_of::<RpcGspRmAlloc>() == 32);
    assert!(offset_of!(RpcGspRmAlloc, h_class) == 12);
    assert!(offset_of!(RpcGspRmAlloc, status) == 16);
    assert!(offset_of!(RpcGspRmAlloc, params_size) == 20);
    assert!(size_of::<RpcFree>() == 16);
    assert!(offset_of!(RpcFree, h_object_old) == 8);
    assert!(size_of::<Nv0000AllocParameters>() == 120);
    assert!(offset_of!(Nv0000AllocParameters, process_name) == 8);
    assert!(offset_of!(Nv0000AllocParameters, p_os_pid_info) == 112);
    assert!(size_of::<Nv0080AllocParameters>() == 56);
    assert!(offset_of!(Nv0080AllocParameters, va_space_size) == 24);
    assert!(offset_of!(Nv0080AllocParameters, va_mode) == 48);
    assert!(size_of::<Nv2080AllocParameters>() == 4);
};

/// Size of the `rpc_gsp_rm_alloc_v03_00` header before `params[]`.
pub const RM_ALLOC_HDR_SIZE: usize = size_of::<RpcGspRmAlloc>();
/// Largest encoded `GSP_RM_ALLOC` payload built here.
pub const RM_ALLOC_MAX: usize = RM_ALLOC_HDR_SIZE + size_of::<Nv0000AllocParameters>();
/// Size of `rpc_free_v03_00`.
pub const RM_FREE_SIZE: usize = size_of::<RpcFree>();

fn put32(out: &mut [u8], off: usize, v: u32) {
    out[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn get32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(*buf[off..].first_chunk().expect("offset checked by caller"))
}

/// Class-specific `GSP_RM_ALLOC` parameters.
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
    /// RM class of the parameters.
    pub const fn class(&self) -> u32 {
        match self {
            Self::Root { .. } => NV01_ROOT,
            Self::Device { .. } => NV01_DEVICE_0,
            Self::Subdevice => NV20_SUBDEVICE_0,
        }
    }

    /// Encoded size.
    pub const fn size(&self) -> usize {
        match self {
            Self::Root { .. } => size_of::<Nv0000AllocParameters>(),
            Self::Device { .. } => size_of::<Nv0080AllocParameters>(),
            Self::Subdevice => size_of::<Nv2080AllocParameters>(),
        }
    }

    fn encode(&self, out: &mut [u8]) {
        match *self {
            Self::Root { h_client } => {
                put32(out, offset_of!(Nv0000AllocParameters, h_client), h_client);
                put32(out, offset_of!(Nv0000AllocParameters, process_id), u32::MAX);
            }
            Self::Device { h_client_share } => put32(
                out,
                offset_of!(Nv0080AllocParameters, h_client_share),
                h_client_share,
            ),
            Self::Subdevice => {}
        }
    }
}

/// One `GSP_RM_ALLOC` command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RmAlloc {
    /// Owning client.
    pub h_client: u32,
    /// Parent object.
    pub h_parent: u32,
    /// Handle of the new object.
    pub h_object: u32,
    /// Parameters, which also give the class.
    pub params: AllocParams,
}

impl RmAlloc {
    /// Encodes `rpc_gsp_rm_alloc_v03_00` and its parameters into `out` and
    /// returns the length.
    pub fn encode(&self, out: &mut [u8; RM_ALLOC_MAX]) -> usize {
        let len = RM_ALLOC_HDR_SIZE + self.params.size();
        out.fill(0);
        put32(out, offset_of!(RpcGspRmAlloc, h_client), self.h_client);
        put32(out, offset_of!(RpcGspRmAlloc, h_parent), self.h_parent);
        put32(out, offset_of!(RpcGspRmAlloc, h_object), self.h_object);
        put32(out, offset_of!(RpcGspRmAlloc, h_class), self.params.class());
        put32(
            out,
            offset_of!(RpcGspRmAlloc, params_size),
            self.params.size() as u32,
        );
        self.params.encode(&mut out[RM_ALLOC_HDR_SIZE..len]);
        len
    }

    /// Checks the echoed command: same object and class, `status == NV_OK`.
    pub fn check_reply(&self, reply: &[u8]) -> Result<(), CallError> {
        let function = NV_VGPU_MSG_FUNCTION_GSP_RM_ALLOC;
        if reply.len() < RM_ALLOC_HDR_SIZE
            || get32(reply, offset_of!(RpcGspRmAlloc, h_object)) != self.h_object
            || get32(reply, offset_of!(RpcGspRmAlloc, h_class)) != self.params.class()
        {
            return Err(CallError::BadReply { function });
        }
        match get32(reply, offset_of!(RpcGspRmAlloc, status)) {
            super::NV_OK => Ok(()),
            status => Err(CallError::Status { function, status }),
        }
    }
}

/// Encodes `rpc_free_v03_00` for `object` owned by `h_client`.
pub fn encode_free(h_client: u32, object: u32) -> [u8; RM_FREE_SIZE] {
    let mut out = [0u8; RM_FREE_SIZE];
    put32(&mut out, offset_of!(RpcFree, h_root), h_client);
    put32(&mut out, offset_of!(RpcFree, h_object_old), object);
    out
}

/// Runs `GSP_INIT` and decodes the static configuration. `scratch` holds
/// the encoded request.
pub fn gsp_init<R: QueueRegs, H: Host<R>>(
    ch: &mut Channel<'_, R>,
    host: &mut H,
    sys: &SystemInfo,
    registry: &[RegistryDword],
    scratch: &mut [u8],
) -> Result<StaticInfo, CallError> {
    let len = sys.encode(registry, scratch)?;
    let reply = ch.gmcapi_call(host, GMCAPI_CMD_GSP_INIT, &scratch[..len], STATIC_INFO_MAX)?;
    StaticInfo::decode(reply)
}

/// Objects GSP-RM holds for this driver after [`post_init`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GspRmObjects {
    /// Static configuration from `GSP_INIT`.
    pub static_info: StaticInfo,
    /// Root client (`NV01_ROOT`).
    pub client: u32,
    /// Device 0 (`NV01_DEVICE_0`).
    pub device: u32,
    /// Subdevice 0 (`NV20_SUBDEVICE_0`).
    pub subdevice: u32,
}

fn alloc<R: QueueRegs, H: Host<R>>(
    ch: &mut Channel<'_, R>,
    host: &mut H,
    cmd: RmAlloc,
) -> Result<(), CallError> {
    let mut buf = [0u8; RM_ALLOC_MAX];
    let len = cmd.encode(&mut buf);
    let reply = ch.rpc_call(host, NV_VGPU_MSG_FUNCTION_GSP_RM_ALLOC, &buf[..len])?;
    cmd.check_reply(reply)
}

fn free<R: QueueRegs, H: Host<R>>(
    ch: &mut Channel<'_, R>,
    host: &mut H,
    h_client: u32,
    object: u32,
) {
    // Best effort while unwinding: the allocation error is what the caller
    // needs, and a failed free leaves nothing more to undo here.
    let _ = ch.rpc_call(
        host,
        NV_VGPU_MSG_FUNCTION_FREE,
        &encode_free(h_client, object),
    );
}

/// Runs `GSP_INIT`, then allocates the root client, device and subdevice.
/// On a failed allocation the objects already created are freed, newest
/// first.
pub fn post_init<R: QueueRegs, H: Host<R>>(
    ch: &mut Channel<'_, R>,
    host: &mut H,
    sys: &SystemInfo,
    scratch: &mut [u8],
) -> Result<GspRmObjects, CallError> {
    let static_info = gsp_init(ch, host, sys, &REGISTRY, scratch)?;
    let client = ROOT_CLIENT_HANDLE;
    alloc(
        ch,
        host,
        RmAlloc {
            h_client: client,
            h_parent: 0,
            h_object: client,
            params: AllocParams::Root { h_client: client },
        },
    )?;
    if let Err(e) = alloc(
        ch,
        host,
        RmAlloc {
            h_client: client,
            h_parent: client,
            h_object: DEVICE_HANDLE,
            params: AllocParams::Device {
                h_client_share: client,
            },
        },
    ) {
        free(ch, host, client, client);
        return Err(e);
    }
    if let Err(e) = alloc(
        ch,
        host,
        RmAlloc {
            h_client: client,
            h_parent: DEVICE_HANDLE,
            h_object: SUBDEVICE_HANDLE,
            params: AllocParams::Subdevice,
        },
    ) {
        free(ch, host, client, DEVICE_HANDLE);
        free(ch, host, client, client);
        return Err(e);
    }
    Ok(GspRmObjects {
        static_info,
        client,
        device: DEVICE_HANDLE,
        subdevice: SUBDEVICE_HANDLE,
    })
}
