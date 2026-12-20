//! Clean-room NVIDIA GPU hardware descriptors, `BAR0`/`BAR1` decoding,
//! `NV_PMC_BOOT_0` / `NV_PMC_BOOT_42` chip identification, and GSP-RM
//! (`WPR2` / `LIBOS` / `GspMsgQueue`) RPC framing.
//!
//! Pure, `no_std`, `#![forbid(unsafe_code)]` definitions following public
//! register layouts and MIT/GPLv2 `open-gpu-kernel-modules` ABI structures,
//! shared by the kernel NVIDIA foundation driver, unit tests, and Kani proofs.

/// NVIDIA PCI vendor ID (`0x10DE`).
pub const NVIDIA_VENDOR_ID: u16 = 0x10DE;
/// PCI class code for Display Controller (`0x03`).
pub const PCI_CLASS_DISPLAY: u8 = 0x03;

/// `NV_PMC_BOOT_0` register offset on `BAR0`.
pub const NV_PMC_BOOT_0: usize = 0x0000_0000;
/// `NV_PMC_INTR_0` register offset on `BAR0`.
pub const NV_PMC_INTR_0: usize = 0x0000_0100;
/// `NV_PMC_INTR_EN_0` register offset on `BAR0`.
pub const NV_PMC_INTR_EN_0: usize = 0x0000_0140;
/// `NV_PMC_ENABLE` register offset on `BAR0`.
pub const NV_PMC_ENABLE: usize = 0x0000_0200;
/// `NV_PMC_BOOT_42` register offset on `BAR0` (architectural ID on modern GPUs).
pub const NV_PMC_BOOT_42: usize = 0x0000_0A00;

/// `NV_PFB_PRI_MMU_LOCAL_MEMORY_RANGE` register offset on `BAR0`.
pub const NV_PFB_PRI_MMU_LOCAL_MEMORY_RANGE: usize = 0x0010_0CE0;
/// `NV_PFB_PRI_MMU_WPR2_ADDR_LO` register offset on `BAR0` (`bits [31:4]` -> PA `[39:12]`).
pub const NV_PFB_PRI_MMU_WPR2_ADDR_LO: usize = 0x001F_A824;
/// `NV_PFB_PRI_MMU_WPR2_ADDR_HI` register offset on `BAR0` (`bits [31:4]` -> PA `[39:12]`).
pub const NV_PFB_PRI_MMU_WPR2_ADDR_HI: usize = 0x001F_A828;

/// `NV_PGSP` Falcon/RISC-V base aperture on `BAR0`.
pub const NV_PGSP_BASE: usize = 0x0011_0000;
/// `NV_PGSP_FALCON_IRQSCLR`.
pub const NV_PGSP_FALCON_IRQSCLR: usize = NV_PGSP_BASE + 0x0004;
/// `NV_PGSP_FALCON_IRQSTAT`.
pub const NV_PGSP_FALCON_IRQSTAT: usize = NV_PGSP_BASE + 0x0008;
/// `NV_PGSP_FALCON_IRQMSET`.
pub const NV_PGSP_FALCON_IRQMSET: usize = NV_PGSP_BASE + 0x0010;
/// `NV_PGSP_FALCON_IRQMCLR`.
pub const NV_PGSP_FALCON_IRQMCLR: usize = NV_PGSP_BASE + 0x0014;
/// `NV_PGSP_FALCON_MAILBOX0`.
pub const NV_PGSP_FALCON_MAILBOX0: usize = NV_PGSP_BASE + 0x0040;
/// `NV_PGSP_FALCON_MAILBOX1`.
pub const NV_PGSP_FALCON_MAILBOX1: usize = NV_PGSP_BASE + 0x0044;
/// `NV_PCFG`: `BAR0` mirror of PCI config space on Turing to Ada
/// (`kbifGetPciConfigSpacePriMirror_GM107`).
pub const NV_PCFG_BASE: u32 = 0x0008_8000;
/// Size of [`NV_PCFG_BASE`].
pub const NV_PCFG_SIZE: u32 = 0x1000;
/// `NV_PGSP_QUEUE_HEAD(0)`: command queue write pointer, written by the CPU.
pub const NV_PGSP_QUEUE_HEAD0: usize = NV_PGSP_BASE + 0x0C00;
/// `NV_PGSP_QUEUE_TAIL(0)`: command queue read pointer, written by GSP.
pub const NV_PGSP_QUEUE_TAIL0: usize = NV_PGSP_BASE + 0x0C04;
/// `NV_PGSP_MSGQ_HEAD(0)`: status queue write pointer, written by GSP.
pub const NV_PGSP_MSGQ_HEAD0: usize = NV_PGSP_BASE + 0x0C80;
/// `NV_PGSP_MSGQ_TAIL(0)`: status queue read pointer, written by the CPU.
pub const NV_PGSP_MSGQ_TAIL0: usize = NV_PGSP_BASE + 0x0C84;
/// `NV_PGSP_RISCV_CPUCTL` (`PFalcon2Base + 0x388`, `NV_PGSP_BASE + 0x1388`).
pub const NV_PGSP_RISCV_CPUCTL: usize = NV_PGSP_BASE + 0x1388;
/// `NV_PGSP_RISCV_BR_RET` (`PFalcon2Base + 0x65C`, `NV_PGSP_BASE + 0x165C`).
pub const NV_PGSP_RISCV_BR_RET: usize = NV_PGSP_BASE + 0x165C;

/// Minimum expected `BAR0` MMIO window size (`16 MiB`).
pub const BAR0_MIN_SIZE: u64 = 16 * 1024 * 1024;

/// Signature stored in GSP RPC headers (`"VRPC"` little-endian).
pub const NV_VGPU_MSG_SIGNATURE_VALID: u32 = 0x4350_5256;
/// Current GSP RPC header ABI version (`major 3, minor 0`).
pub const NV_VGPU_MSG_HEADER_VERSION: u32 = 3 << 24;

/// NVIDIA GPU architecture families supporting open GSP-RM (`TU102+`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvArch {
    /// Turing (`TU102` / `0x16`).
    Turing,
    /// Ampere (`GA100` / `GA102` / `0x17`).
    Ampere,
    /// Hopper (`GH100` / `0x18`).
    Hopper,
    /// Ada Lovelace (`AD102` / `AD103` / `AD104` / `0x19`).
    Ada,
    /// Blackwell (`GB100` / `GB202` / `0x1B`).
    Blackwell,
    /// Unrecognized architecture ID.
    Unknown(u8),
}

impl NvArch {
    /// Decodes the raw 5-bit `NV_PMC_BOOT_42` architecture field.
    #[inline]
    pub const fn from_boot42_arch(arch: u8) -> Self {
        match arch {
            0x16 => Self::Turing,
            0x17 => Self::Ampere,
            0x18 => Self::Hopper,
            0x19 => Self::Ada,
            0x1B => Self::Blackwell,
            other => Self::Unknown(other),
        }
    }

    /// `true` if this architecture ships GSP-RM firmware.
    #[inline]
    pub const fn supports_gsp_rm(self) -> bool {
        matches!(
            self,
            Self::Turing | Self::Ampere | Self::Hopper | Self::Ada | Self::Blackwell
        )
    }

    /// Short human-readable architecture name.
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Turing => "Turing",
            Self::Ampere => "Ampere",
            Self::Hopper => "Hopper",
            Self::Ada => "Ada",
            Self::Blackwell => "Blackwell",
            Self::Unknown(_) => "Unknown",
        }
    }
}

/// Static PCI device match entry for NVIDIA GPUs (`open-gpu-kernel-modules`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvPciDeviceEntry {
    /// PCI device ID (`vendor_id` is always [`NVIDIA_VENDOR_ID`]).
    pub device_id: u16,
    /// Expected GPU architecture.
    pub arch: NvArch,
    /// Chip SKU name (e.g. `"AD102"`).
    pub chip_name: &'static str,
    /// Marketing board/product name.
    pub marketing_name: &'static str,
}

/// Curated PCI device ID table covering Ada (`AD102`..`AD107`), Ampere, and Turing.
pub const NVIDIA_PCI_MATCH_TABLE: &[NvPciDeviceEntry] = &[
    NvPciDeviceEntry {
        device_id: 0x2684,
        arch: NvArch::Ada,
        chip_name: "AD102",
        marketing_name: "GeForce RTX 4090",
    },
    NvPciDeviceEntry {
        device_id: 0x2685,
        arch: NvArch::Ada,
        chip_name: "AD102",
        marketing_name: "GeForce RTX 4090 D",
    },
    NvPciDeviceEntry {
        device_id: 0x26B1,
        arch: NvArch::Ada,
        chip_name: "AD102",
        marketing_name: "RTX 6000 Ada Generation",
    },
    NvPciDeviceEntry {
        device_id: 0x26B5,
        arch: NvArch::Ada,
        chip_name: "AD102",
        marketing_name: "NVIDIA L40",
    },
    NvPciDeviceEntry {
        device_id: 0x26B9,
        arch: NvArch::Ada,
        chip_name: "AD102",
        marketing_name: "NVIDIA L40S",
    },
    NvPciDeviceEntry {
        device_id: 0x2704,
        arch: NvArch::Ada,
        chip_name: "AD103",
        marketing_name: "GeForce RTX 4080",
    },
    NvPciDeviceEntry {
        device_id: 0x2782,
        arch: NvArch::Ada,
        chip_name: "AD104",
        marketing_name: "GeForce RTX 4070 Ti",
    },
    NvPciDeviceEntry {
        device_id: 0x2786,
        arch: NvArch::Ada,
        chip_name: "AD104",
        marketing_name: "GeForce RTX 4070",
    },
    NvPciDeviceEntry {
        device_id: 0x2204,
        arch: NvArch::Ampere,
        chip_name: "GA102",
        marketing_name: "GeForce RTX 3090",
    },
    NvPciDeviceEntry {
        device_id: 0x2206,
        arch: NvArch::Ampere,
        chip_name: "GA102",
        marketing_name: "GeForce RTX 3080",
    },
    NvPciDeviceEntry {
        device_id: 0x20B0,
        arch: NvArch::Ampere,
        chip_name: "GA100",
        marketing_name: "NVIDIA A100-SXM4-40GB",
    },
    NvPciDeviceEntry {
        device_id: 0x1E04,
        arch: NvArch::Turing,
        chip_name: "TU102",
        marketing_name: "GeForce RTX 2080 Ti",
    },
];

/// Looks up `(vendor_id, device_id)` in [`NVIDIA_PCI_MATCH_TABLE`].
#[inline]
pub fn lookup_pci_device(vendor_id: u16, device_id: u16) -> Option<&'static NvPciDeviceEntry> {
    if vendor_id != NVIDIA_VENDOR_ID {
        return None;
    }
    NVIDIA_PCI_MATCH_TABLE
        .iter()
        .find(|entry| entry.device_id == device_id)
}

/// Decoded chip identity from `NV_PMC_BOOT_0` and `NV_PMC_BOOT_42`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvChipInfo {
    /// Decoded GPU architecture.
    pub arch: NvArch,
    /// Architecture ID byte (`bits [28:24]` of `BOOT_42`, or legacy `BOOT_0`).
    pub raw_arch: u8,
    /// Implementation ID within the architecture (`bits [23:20]`).
    pub implementation: u8,
    /// Major silicon revision.
    pub major_rev: u8,
    /// Minor silicon revision.
    pub minor_rev: u8,
}

impl NvChipInfo {
    /// Decodes chip identity using `NV_PMC_BOOT_42` when present (`!= 0`), or
    /// falls back to `NV_PMC_BOOT_0` legacy encoding.
    #[inline]
    pub const fn decode(boot0: u32, boot42: u32) -> Option<Self> {
        if boot0 == 0xFFFF_FFFF && boot42 == 0xFFFF_FFFF {
            return None;
        }
        if boot42 != 0 && boot42 != 0xFFFF_FFFF {
            let raw_arch = ((boot42 >> 24) & 0x1F) as u8;
            let implementation = ((boot42 >> 20) & 0x0F) as u8;
            let major_rev = ((boot42 >> 16) & 0x0F) as u8;
            let minor_rev = ((boot42 >> 12) & 0x0F) as u8;
            if raw_arch == 0 {
                return None;
            }
            return Some(Self {
                arch: NvArch::from_boot42_arch(raw_arch),
                raw_arch,
                implementation,
                major_rev,
                minor_rev,
            });
        }

        if boot0 == 0 || boot0 == 0xFFFF_FFFF {
            return None;
        }
        // Legacy NV_PMC_BOOT_0 layout: [28:24] architecture, [23:20] impl, [7:4] major, [3:0] minor.
        let raw_arch = ((boot0 >> 24) & 0x1F) as u8;
        let implementation = ((boot0 >> 20) & 0x0F) as u8;
        let major_rev = ((boot0 >> 4) & 0x0F) as u8;
        let minor_rev = (boot0 & 0x0F) as u8;
        if raw_arch == 0 {
            return None;
        }
        Some(Self {
            arch: NvArch::from_boot42_arch(raw_arch),
            raw_arch,
            implementation,
            major_rev,
            minor_rev,
        })
    }

    /// Packed `(raw_arch << 4) | implementation` chip identifier (e.g. `0x192` for `AD102`).
    #[inline]
    pub const fn chip_id(&self) -> u16 {
        ((self.raw_arch as u16) << 4) | (self.implementation as u16)
    }
}

/// Validated `BAR0` (MMIO control, UC) and `BAR1` (VRAM aperture, WC) plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvBarLayout {
    /// `BAR0` physical base address.
    pub bar0_phys: u64,
    /// `BAR0` size in bytes (`>= BAR0_MIN_SIZE`).
    pub bar0_size: u64,
    /// `BAR1` physical base address.
    pub bar1_phys: u64,
    /// `BAR1` aperture size in bytes (mapped write-combining).
    pub bar1_size: u64,
    /// Whether `BAR1` is marked prefetchable (WC-eligible).
    pub bar1_prefetchable: bool,
}

impl NvBarLayout {
    /// Validates `BAR0` (`>= 16 MiB` MMIO, page-aligned, non-prefetchable) and
    /// `BAR1` (VRAM aperture, non-zero page-aligned).
    #[inline]
    pub const fn validate(
        bar0_phys: u64,
        bar0_size: u64,
        bar0_prefetchable: bool,
        bar1_phys: u64,
        bar1_size: u64,
        bar1_prefetchable: bool,
    ) -> Option<Self> {
        if bar0_phys == 0
            || bar1_phys == 0
            || (bar0_phys & 0xFFF) != 0
            || (bar1_phys & 0xFFF) != 0
            || bar0_size < BAR0_MIN_SIZE
            || !bar0_size.is_power_of_two()
            || bar1_size < 4096
            || !bar1_size.is_power_of_two()
            || bar0_prefetchable
        {
            return None;
        }
        Some(Self {
            bar0_phys,
            bar0_size,
            bar1_phys,
            bar1_size,
            bar1_prefetchable,
        })
    }
}

/// Decoded `WPR2` (Write-Protected Region 2) bounds protecting GSP-RM firmware in VRAM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wpr2Bounds {
    /// Inclusive lower bound in physical VRAM (bytes, 128 KiB aligned on Ada).
    pub start: u64,
    /// Inclusive upper bound in physical VRAM (bytes).
    pub end: u64,
}

impl Wpr2Bounds {
    /// Decodes `NV_PFB_PRI_MMU_WPR2_ADDR_LO` and `HI` register values: `bits [31:4]`
    /// encode VRAM physical address bits `[39:12]`, while `bits [3:0]` are flags.
    /// Returns `None` if `WPR2` is disabled (`lo_pfn == 0`, including flag-only
    /// values `1..=15`, or `hi_pfn <= lo_pfn`).
    #[inline]
    pub const fn from_regs(lo_reg: u32, hi_reg: u32) -> Option<Self> {
        let lo_pfn = (lo_reg as u64) >> 4;
        let hi_pfn = (hi_reg as u64) >> 4;
        if lo_pfn == 0 || hi_pfn <= lo_pfn {
            return None;
        }
        let start = lo_pfn << 12;
        let end = (hi_pfn << 12) | 0xFFF;
        Some(Self { start, end })
    }

    /// Size of the WPR2 region in bytes (`end - start + 1`).
    #[inline]
    pub const fn size_bytes(&self) -> u64 {
        self.end - self.start + 1
    }
}

/// LIBOS memory region allocation kind passed during GSP-RM bootstrap.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LibosMemRegionKind {
    /// Unassigned slot (`0`).
    None = 0,
    /// Contiguous physical region (`1`).
    Contiguous = 1,
    /// Non-contiguous scatter-gather region (`2`).
    NonContiguous = 2,
}

/// LIBOS memory aperture location.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LibosMemRegionLoc {
    /// System RAM (`SYSMEM`, `0`).
    Sysmem = 0,
    /// Dedicated GPU framebuffer (`FB` / VRAM, `1`).
    Fb = 1,
    /// Coherent PCIe BAR mapping (`2`).
    Coherent = 2,
}

/// Descriptor passed in `LibosMemoryRegionInitArgument` (`32`-byte ABI layout).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LibosMemoryRegion {
    /// 8-byte ASCII/packed tag identifying the region (e.g. `"GSP_MSGQ"`).
    pub id8: u64,
    /// Physical address (SYSMEM PA or FB offset).
    pub pa: u64,
    /// Region length in bytes (page aligned).
    pub size: u64,
    /// Region contiguity kind.
    pub kind: u8,
    /// Memory location.
    pub loc: u8,
    /// Reserved alignment padding.
    pub _pad: [u8; 6],
}

impl LibosMemoryRegion {
    /// Size of the ABI struct in bytes.
    pub const ABI_SIZE: usize = 32;

    /// Constructs a validated page-aligned `SYSMEM` contiguous LIBOS region.
    #[inline]
    pub const fn sysmem_contiguous(id8: u64, pa: u64, size: u64) -> Option<Self> {
        if size == 0 || (pa & 0xFFF) != 0 || (size & 0xFFF) != 0 {
            return None;
        }
        Some(Self {
            id8,
            pa,
            size,
            kind: LibosMemRegionKind::Contiguous as u8,
            loc: LibosMemRegionLoc::Sysmem as u8,
            _pad: [0; 6],
        })
    }
}

/// Well-known `NV_VGPU_MSG_EVENT_*` / GSP RPC function codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GspEventCode {
    /// `NV_VGPU_MSG_FUNCTION_NOP` (`0`).
    Nop,
    /// `NV_VGPU_MSG_FUNCTION_SET_GUEST_SYSTEM_INFO` (`1`).
    SetGuestSystemInfo,
    /// `NV_VGPU_MSG_EVENT_FIRST` (`0x1000`).
    First,
    /// `NV_VGPU_MSG_EVENT_GSP_INIT_DONE` (`0x1001`).
    GspInitDone,
    /// `NV_VGPU_MSG_EVENT_GSP_RUN_CPU_SEQUENCER` (`0x1002`).
    GspRunCpuSequencer,
    /// `NV_VGPU_MSG_EVENT_POST_NOCAT_RECORD` (`0x1003`).
    PostNocatRecord,
    /// `NV_VGPU_MSG_EVENT_GSP_LOCKDOWN_NOTICE` (`0x1004`).
    GspLockdownNotice,
    /// `NV_VGPU_MSG_EVENT_UCODE_LIBOS_PRINT` (`0x1005`).
    UcodeLibosPrint,
    /// Unmapped RPC function / event code.
    Unknown(u32),
}

impl GspEventCode {
    /// Encodes as raw `u32` RPC function/event ID.
    #[inline]
    pub const fn to_raw(self) -> u32 {
        match self {
            Self::Nop => 0,
            Self::SetGuestSystemInfo => 1,
            Self::First => 0x1000,
            Self::GspInitDone => 0x1001,
            Self::GspRunCpuSequencer => 0x1002,
            Self::PostNocatRecord => 0x1003,
            Self::GspLockdownNotice => 0x1004,
            Self::UcodeLibosPrint => 0x1005,
            Self::Unknown(v) => v,
        }
    }

    /// Decodes a raw `u32` RPC function/event ID.
    #[inline]
    pub const fn from_raw(raw: u32) -> Self {
        match raw {
            0 => Self::Nop,
            1 => Self::SetGuestSystemInfo,
            0x1000 => Self::First,
            0x1001 => Self::GspInitDone,
            0x1002 => Self::GspRunCpuSequencer,
            0x1003 => Self::PostNocatRecord,
            0x1004 => Self::GspLockdownNotice,
            0x1005 => Self::UcodeLibosPrint,
            other => Self::Unknown(other),
        }
    }
}

/// Errors encountered parsing or queuing GSP-RM RPC frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GspRpcError {
    /// Input buffer is shorter than the fixed header or declared message length.
    Truncated,
    /// Header signature does not match [`NV_VGPU_MSG_SIGNATURE_VALID`].
    InvalidSignature,
    /// Header ABI version mismatch.
    UnsupportedVersion,
    /// Message `crc32` failed verification.
    ChecksumMismatch,
    /// Ring queue has insufficient free slots for this message.
    RingFull,
    /// Ring queue is currently empty.
    RingEmpty,
    /// Unexpected sequence number.
    SequenceMismatch,
}

/// Fixed 32-byte header of an RPC packet (`rpc_message_header_v` in `GspMsgQueue`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GspRpcHeader {
    /// Offset `0..4`: Must equal [`NV_VGPU_MSG_HEADER_VERSION`].
    pub header_version: u32,
    /// Offset `4..8`: Must equal [`NV_VGPU_MSG_SIGNATURE_VALID`].
    pub signature: u32,
    /// Offset `8..12`: Total RPC length in bytes including this 32-byte header.
    pub length: u32,
    /// Offset `12..16`: Function or `NV_VGPU_MSG_EVENT_*` code.
    pub function: u32,
    /// Offset `16..20`: `NV_STATUS` result returned by GSP-RM (`0` = `NV_OK`).
    pub rpc_result: u32,
    /// Offset `20..24`: Extended/private status code.
    pub rpc_result_private: u32,
    /// Offset `24..28`: Monotonic RPC sequence counter.
    pub sequence: u32,
    /// Offset `28..32`: CRC-32 IEEE checksum over `(header[0..28] + payload)`.
    pub checksum: u32,
}

impl GspRpcHeader {
    /// Serialized header size (`32` bytes).
    pub const WIRE_SIZE: usize = 32;

    /// Builds a valid RPC header for `function`, `sequence`, and `payload` bytes.
    pub fn build(function: GspEventCode, sequence: u32, payload: &[u8]) -> Option<Self> {
        let total_len = Self::WIRE_SIZE.checked_add(payload.len())?;
        let length = u32::try_from(total_len).ok()?;
        let mut hdr = Self {
            header_version: NV_VGPU_MSG_HEADER_VERSION,
            signature: NV_VGPU_MSG_SIGNATURE_VALID,
            length,
            function: function.to_raw(),
            rpc_result: 0,
            rpc_result_private: 0,
            sequence,
            checksum: 0,
        };
        let wire = hdr.to_le_bytes();
        hdr.checksum = crc32_ieee_parts(&wire[..28], payload);
        Some(hdr)
    }

    /// Serializes to 32-byte little-endian `rpc_message_header_v` wire layout.
    pub fn to_le_bytes(&self) -> [u8; Self::WIRE_SIZE] {
        let mut out = [0u8; Self::WIRE_SIZE];
        out[0..4].copy_from_slice(&self.header_version.to_le_bytes());
        out[4..8].copy_from_slice(&self.signature.to_le_bytes());
        out[8..12].copy_from_slice(&self.length.to_le_bytes());
        out[12..16].copy_from_slice(&self.function.to_le_bytes());
        out[16..20].copy_from_slice(&self.rpc_result.to_le_bytes());
        out[20..24].copy_from_slice(&self.rpc_result_private.to_le_bytes());
        out[24..28].copy_from_slice(&self.sequence.to_le_bytes());
        out[28..32].copy_from_slice(&self.checksum.to_le_bytes());
        out
    }

    /// Decodes and validates a GSP RPC frame (`header + payload`), returning the
    /// header and payload slice on success.
    pub fn parse_and_verify(frame: &[u8]) -> Result<(Self, &[u8]), GspRpcError> {
        if frame.len() < Self::WIRE_SIZE {
            return Err(GspRpcError::Truncated);
        }
        let rd = |off: usize| -> u32 {
            u32::from_le_bytes([frame[off], frame[off + 1], frame[off + 2], frame[off + 3]])
        };
        let header_version = rd(0);
        if header_version != NV_VGPU_MSG_HEADER_VERSION {
            return Err(GspRpcError::UnsupportedVersion);
        }
        let signature = rd(4);
        if signature != NV_VGPU_MSG_SIGNATURE_VALID {
            return Err(GspRpcError::InvalidSignature);
        }
        let length = rd(8);
        let len_usize = length as usize;
        if len_usize < Self::WIRE_SIZE || len_usize > frame.len() {
            return Err(GspRpcError::Truncated);
        }
        let checksum = rd(28);
        let payload = &frame[Self::WIRE_SIZE..len_usize];
        let computed = crc32_ieee_parts(&frame[..28], payload);
        if computed != checksum {
            return Err(GspRpcError::ChecksumMismatch);
        }
        Ok((
            Self {
                header_version,
                signature,
                length,
                function: rd(12),
                rpc_result: rd(16),
                rpc_result_private: rd(20),
                sequence: rd(24),
                checksum,
            },
            payload,
        ))
    }

    /// Interprets `self.function` as [`GspEventCode`].
    #[inline]
    pub const fn event_code(&self) -> GspEventCode {
        GspEventCode::from_raw(self.function)
    }
}

/// Computes IEEE 802.3 CRC-32 (`0xEDB8_8320`) across two contiguous byte slices.
pub fn crc32_ieee_parts(head: &[u8], tail: &[u8]) -> u32 {
    #[inline]
    const fn step_byte(mut crc: u32, b: u8) -> u32 {
        crc ^= b as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
            bit += 1;
        }
        crc
    }

    let mut crc = 0xFFFF_FFFFu32;
    let mut i = 0;
    while i < head.len() {
        crc = step_byte(crc, head[i]);
        i += 1;
    }
    let mut j = 0;
    while j < tail.len() {
        crc = step_byte(crc, tail[j]);
        j += 1;
    }
    !crc
}

/// Circular index arithmetic for a shared `GspMsgQueue` (power-of-two `capacity` pages).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GspMsgQueueState {
    /// Total queue slots (entries).
    pub capacity: u32,
    /// Bytes per queue entry (`>= GspRpcHeader::WIRE_SIZE`).
    pub entry_size: u32,
    /// Producer write pointer (`0..capacity`).
    pub write_ptr: u32,
    /// Consumer read pointer (`0..capacity`).
    pub read_ptr: u32,
    /// Next expected sequence number.
    pub next_seq: u32,
}

impl GspMsgQueueState {
    /// Creates a fresh empty ring state (`capacity` must be a power of two `>= 2`).
    #[inline]
    pub const fn new(capacity: u32, entry_size: u32) -> Option<Self> {
        if capacity < 2
            || !capacity.is_power_of_two()
            || entry_size < GspRpcHeader::WIRE_SIZE as u32
        {
            return None;
        }
        Some(Self {
            capacity,
            entry_size,
            write_ptr: 0,
            read_ptr: 0,
            next_seq: 0,
        })
    }

    /// Number of occupied slots currently queued (`0..capacity`).
    #[inline]
    pub const fn used_slots(&self) -> u32 {
        (self.write_ptr.wrapping_sub(self.read_ptr)) & (self.capacity - 1)
    }

    /// Number of free slots remaining before reaching `RingFull` (1 slot reserved).
    #[inline]
    pub const fn free_slots(&self) -> u32 {
        (self.capacity - 1) - self.used_slots()
    }

    /// Reserves one slot for pushing, returning `(slot_index, seq)` and advancing `write_ptr`.
    pub fn try_push(&mut self) -> Result<(u32, u32), GspRpcError> {
        if self.free_slots() == 0 {
            return Err(GspRpcError::RingFull);
        }
        let slot = self.write_ptr;
        let seq = self.next_seq;
        self.write_ptr = (self.write_ptr + 1) & (self.capacity - 1);
        self.next_seq = self.next_seq.wrapping_add(1);
        Ok((slot, seq))
    }

    /// Pops one occupied slot index and advances `read_ptr`.
    pub fn try_pop(&mut self) -> Result<u32, GspRpcError> {
        if self.used_slots() == 0 {
            return Err(GspRpcError::RingEmpty);
        }
        let slot = self.read_ptr;
        self.read_ptr = (self.read_ptr + 1) & (self.capacity - 1);
        Ok(slot)
    }

    /// Byte offset of `slot` within the ring buffer.
    #[inline]
    pub const fn slot_byte_offset(&self, slot: u32) -> usize {
        (slot as usize) * (self.entry_size as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ad102_match_and_boot42_decode() {
        let entry = lookup_pci_device(NVIDIA_VENDOR_ID, 0x2684).expect("AD102 entry");
        assert_eq!(entry.arch, NvArch::Ada);
        assert_eq!(entry.chip_name, "AD102");
        assert!(entry.arch.supports_gsp_rm());
        assert!(lookup_pci_device(0x8086, 0x2684).is_none());

        // AD102 NV_PMC_BOOT_42: arch=0x19 (Ada, [28:24]), impl=0x2 ([23:20]),
        // major=0x1 ([19:16]), minor=0x1 ([15:12]).
        let boot42 = (0x19u32 << 24) | (0x2u32 << 20) | (0x1u32 << 16) | (0x1u32 << 12);
        let chip = NvChipInfo::decode(0, boot42).expect("decode boot42");
        assert_eq!(chip.arch, NvArch::Ada);
        assert_eq!(chip.chip_id(), 0x192);
        assert_eq!((chip.major_rev, chip.minor_rev), (1, 1));

        // Legacy NV_PMC_BOOT_0 fallback: major=[7:4], minor=[3:0].
        let boot0 = (0x16u32 << 24) | (0x4u32 << 20) | 0x23u32;
        let turing = NvChipInfo::decode(boot0, 0).expect("decode boot0");
        assert_eq!(turing.arch, NvArch::Turing);
        assert_eq!(turing.chip_id(), 0x164);
        assert_eq!((turing.major_rev, turing.minor_rev), (2, 3));
    }

    #[test]
    fn bar_and_wpr2_validation() {
        let layout = NvBarLayout::validate(
            0xF600_0000,
            16 << 20,
            false,
            0x10_0000_0000,
            256 << 20,
            true,
        )
        .expect("valid AD102 BAR layout");
        assert_eq!(layout.bar0_size, 16 << 20);
        assert!(layout.bar1_prefetchable);

        // Prefetchable BAR0 must be rejected (requires UC MMIO).
        assert!(
            NvBarLayout::validate(0xF600_0000, 16 << 20, true, 0x10_0000_0000, 256 << 20, true)
                .is_none()
        );
        // Undersized BAR0 rejected.
        assert!(
            NvBarLayout::validate(0xF600_0000, 8 << 20, false, 0x10_0000_0000, 256 << 20, true)
                .is_none()
        );

        // WPR2_ADDR_{LO,HI} store PA[39:12] in register bits [31:4] and flags in [3:0].
        let wpr2 = Wpr2Bounds::from_regs(
            (((0x05F0_0000u64 >> 12) << 4) as u32) | 0x3,
            ((0x05FF_F000u64 >> 12) << 4) as u32,
        )
        .expect("wpr2");
        assert_eq!(wpr2.start, 0x05F0_0000);
        assert_eq!(wpr2.end, 0x05FF_FFFF);
        assert_eq!(wpr2.size_bytes(), 1 << 20);

        // Verify addresses > 4 GiB using bits [31:28] (PA[39:36]) are preserved.
        let hi_vram = Wpr2Bounds::from_regs(
            ((0x5_E000_0000u64 >> 12) << 4) as u32,
            ((0x5_E0FF_F000u64 >> 12) << 4) as u32,
        )
        .expect("wpr2 >4GiB");
        assert_eq!(hi_vram.start, 0x5_E000_0000);
        assert_eq!(hi_vram.end, 0x5_E0FF_FFFF);
        assert!(Wpr2Bounds::from_regs(0x2000_0000, 0x1000_0000).is_none());
        // Flag-only `lo_reg` values (`1..=15`) carry `lo_pfn == 0` and must be rejected.
        for flag_only in 0..=0xFu32 {
            assert!(
                Wpr2Bounds::from_regs(flag_only, 0x1000).is_none(),
                "flag_only={flag_only}"
            );
        }
    }

    #[test]
    fn gsp_rpc_frame_roundtrip_and_corruption() {
        let payload = *b"AD102-GSP-INIT";
        let hdr = GspRpcHeader::build(GspEventCode::GspInitDone, 7, &payload).expect("rpc hdr");
        assert_eq!(hdr.function, 0x1001);
        let wire = hdr.to_le_bytes();
        assert_eq!(&wire[0..4], &NV_VGPU_MSG_HEADER_VERSION.to_le_bytes());
        assert_eq!(&wire[4..8], &NV_VGPU_MSG_SIGNATURE_VALID.to_le_bytes());

        let mut frame = [0u8; GspRpcHeader::WIRE_SIZE + 14];
        frame[..GspRpcHeader::WIRE_SIZE].copy_from_slice(&wire);
        frame[GspRpcHeader::WIRE_SIZE..].copy_from_slice(&payload);

        let (parsed, parsed_payload) =
            GspRpcHeader::parse_and_verify(&frame).expect("valid rpc frame");
        assert_eq!(parsed.event_code(), GspEventCode::GspInitDone);
        assert_eq!(parsed.sequence, 7);
        assert_eq!(parsed_payload, &payload);

        // Flip 1 payload bit -> ChecksumMismatch.
        let mut bad = frame;
        bad[GspRpcHeader::WIRE_SIZE + 3] ^= 0x01;
        assert_eq!(
            GspRpcHeader::parse_and_verify(&bad),
            Err(GspRpcError::ChecksumMismatch)
        );

        // Corrupt header_version (bytes 0..4) -> UnsupportedVersion.
        let mut bad_ver = frame;
        bad_ver[0] ^= 0x01;
        assert_eq!(
            GspRpcHeader::parse_and_verify(&bad_ver),
            Err(GspRpcError::UnsupportedVersion)
        );

        // Corrupt signature (bytes 4..8) -> InvalidSignature.
        let mut bad_sig = frame;
        bad_sig[4] ^= 0xFF;
        assert_eq!(
            GspRpcHeader::parse_and_verify(&bad_sig),
            Err(GspRpcError::InvalidSignature)
        );
    }

    #[test]
    fn gsp_msg_queue_ring_wraparound() {
        let mut q = GspMsgQueueState::new(4, 4096).expect("queue");
        assert_eq!(q.free_slots(), 3);
        assert_eq!(q.used_slots(), 0);
        assert_eq!(q.try_pop(), Err(GspRpcError::RingEmpty));

        assert_eq!(q.try_push(), Ok((0, 0)));
        assert_eq!(q.try_push(), Ok((1, 1)));
        assert_eq!(q.try_push(), Ok((2, 2)));
        assert_eq!(q.try_push(), Err(GspRpcError::RingFull));
        assert_eq!(q.try_pop(), Ok(0));
        assert_eq!(q.try_push(), Ok((3, 3)));
        assert_eq!(q.slot_byte_offset(3), 3 * 4096);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn boot42_decode_never_panics_and_preserves_fields() {
        let boot0: u32 = kani::any();
        let boot42: u32 = kani::any();
        if let Some(info) = NvChipInfo::decode(boot0, boot42) {
            assert!(info.raw_arch != 0);
            assert!(info.raw_arch < 32);
            assert!(info.implementation < 16);
            assert_eq!(
                info.chip_id(),
                ((info.raw_arch as u16) << 4) | (info.implementation as u16)
            );
        }
    }

    #[kani::proof]
    #[kani::unwind(32)]
    fn rpc_header_wire_layout_and_guards() {
        let func: u32 = kani::any();
        let seq: u32 = kani::any();
        let rpc_result: u32 = kani::any();
        let hdr = GspRpcHeader {
            header_version: NV_VGPU_MSG_HEADER_VERSION,
            signature: NV_VGPU_MSG_SIGNATURE_VALID,
            length: GspRpcHeader::WIRE_SIZE as u32,
            function: func,
            rpc_result,
            rpc_result_private: 0,
            sequence: seq,
            checksum: 0xDEAD_BEEF,
        };
        let wire = hdr.to_le_bytes();
        assert_eq!(&wire[0..4], &NV_VGPU_MSG_HEADER_VERSION.to_le_bytes());
        assert_eq!(&wire[4..8], &NV_VGPU_MSG_SIGNATURE_VALID.to_le_bytes());
        assert_eq!(&wire[12..16], &func.to_le_bytes());
        assert_eq!(&wire[16..20], &rpc_result.to_le_bytes());
        assert_eq!(&wire[24..28], &seq.to_le_bytes());
        assert_eq!(&wire[28..32], &0xDEAD_BEEFu32.to_le_bytes());

        // Truncated frames always fail with Truncated.
        let trunc_len: usize = kani::any();
        kani::assume(trunc_len < GspRpcHeader::WIRE_SIZE);
        assert_eq!(
            GspRpcHeader::parse_and_verify(&wire[..trunc_len]),
            Err(GspRpcError::Truncated)
        );

        // Any bad header_version fails before checksum; any bad signature fails cleanly.
        let mut bad_ver = wire;
        let vflip: u8 = kani::any();
        kani::assume(vflip != 0);
        bad_ver[0] ^= vflip;
        assert_eq!(
            GspRpcHeader::parse_and_verify(&bad_ver),
            Err(GspRpcError::UnsupportedVersion)
        );

        let mut bad_sig = wire;
        bad_sig[4] ^= vflip;
        assert_eq!(
            GspRpcHeader::parse_and_verify(&bad_sig),
            Err(GspRpcError::InvalidSignature)
        );
    }

    #[kani::proof]
    #[kani::unwind(32)]
    fn rpc_frame_build_and_parse_roundtrip() {
        // Bounded to a concrete RPC metadata tuple + 4 symbolic payload bytes so CBMC
        // verifies full CRC32 build + parse_and_verify + bit-flip detection in <2s.
        let payload: [u8; 4] = kani::any();
        let hdr = GspRpcHeader::build(GspEventCode::GspInitDone, 7, &payload).unwrap();
        let mut frame = [0u8; GspRpcHeader::WIRE_SIZE + 4];
        frame[..GspRpcHeader::WIRE_SIZE].copy_from_slice(&hdr.to_le_bytes());
        frame[GspRpcHeader::WIRE_SIZE..].copy_from_slice(&payload);

        let (parsed, out_p) = GspRpcHeader::parse_and_verify(&frame).unwrap();
        assert_eq!(parsed.event_code(), GspEventCode::GspInitDone);
        assert_eq!(parsed.sequence, 7);
        assert_eq!(out_p, &payload);

        let flip_idx: usize = kani::any();
        kani::assume(flip_idx < payload.len());
        let mut corrupted = frame;
        corrupted[GspRpcHeader::WIRE_SIZE + flip_idx] ^= 0x01;
        assert_eq!(
            GspRpcHeader::parse_and_verify(&corrupted),
            Err(GspRpcError::ChecksumMismatch)
        );
    }

    #[kani::proof]
    fn wpr2_from_regs_masks_flags_and_orders_bounds() {
        let lo: u32 = kani::any();
        let hi: u32 = kani::any();
        if let Some(wpr2) = Wpr2Bounds::from_regs(lo, hi) {
            assert!(wpr2.start != 0);
            assert_eq!(wpr2.start & 0xFFF, 0);
            assert_eq!(wpr2.end & 0xFFF, 0xFFF);
            assert!(wpr2.end > wpr2.start);
            assert!(wpr2.size_bytes() >= 4096);
        } else if (lo >> 4) == 0 {
            assert!(Wpr2Bounds::from_regs(lo, hi).is_none());
        }
    }

    #[kani::proof]
    fn msg_queue_ring_pointers_stay_in_bounds() {
        let mut q = GspMsgQueueState::new(8, 4096).unwrap();
        for _ in 0..10 {
            if kani::any() {
                if let Ok((slot, _)) = q.try_push() {
                    assert!(slot < q.capacity);
                }
            } else if let Ok(slot) = q.try_pop() {
                assert!(slot < q.capacity);
            }
            assert!(q.write_ptr < q.capacity);
            assert!(q.read_ptr < q.capacity);
            assert!(q.used_slots() + q.free_slots() == q.capacity - 1);
        }
    }
}
