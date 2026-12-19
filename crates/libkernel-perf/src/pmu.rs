//! AMD Zen 5 PMU (`PerfMonV2`/`LBRv2`), Instruction-Based Sampling (`IBS`),
//! Platform QoS Monitoring (`PQM` CMT/MBM), Intel architectural PMU, and
//! ARMv8/v9 PMUv3 pure-safe capability, MSR, and MemGuard event-selection decoders.

use crate::PerfError;

/// Architectural CPUID leaf for Intel architectural performance monitoring.
pub const CPUID_INTEL_ARCH_PMU: u32 = 0x0A;
/// Architectural CPUID leaf for AMD `PerfMonV2` and `LBRv2`.
pub const CPUID_AMD_PERFMON_V2: u32 = 0x8000_0022;
/// Architectural CPUID leaf for AMD `IBS` (Instruction-Based Sampling).
pub const CPUID_AMD_IBS: u32 = 0x8000_001B;

/// Base MSR for Intel architectural `IA32_PERFEVTSELx` (`0x0186 + idx`).
pub const MSR_IA32_PERFEVTSEL_BASE: u32 = 0x0186;
/// Base MSR for Intel architectural `IA32_PMCx` (`0x00C1 + idx`).
pub const MSR_IA32_PMC_BASE: u32 = 0x00C1;
/// Intel architectural `IA32_PERF_GLOBAL_STATUS` MSR.
pub const MSR_IA32_PERF_GLOBAL_STATUS: u32 = 0x038E;
/// Intel architectural `IA32_PERF_GLOBAL_CTRL` MSR.
pub const MSR_IA32_PERF_GLOBAL_CTRL: u32 = 0x038F;
/// Intel architectural `IA32_PERF_GLOBAL_OVF_CTRL` MSR.
pub const MSR_IA32_PERF_GLOBAL_OVF_CTRL: u32 = 0x0390;

/// Base MSR for AMD `PerfMonV2` `PERF_CTL` event selectors (`0xC001_0200 + 2 * idx`).
pub const MSR_AMD_PERFMON_V2_CTL_BASE: u32 = 0xC001_0200;
/// Base MSR for AMD `PerfMonV2` `PERF_CTR` counters (`0xC001_0201 + 2 * idx`).
pub const MSR_AMD_PERFMON_V2_CTR_BASE: u32 = 0xC001_0201;
/// AMD `PerfMonV2` global control MSR (`PerfCntrGlobalCtl`, Linux
/// `MSR_AMD64_PERF_CNTR_GLOBAL_CTL`).
pub const MSR_AMD_PERF_CTL_GLOBAL: u32 = 0xC000_0301;
/// AMD `PerfMonV2` global status MSR (`PerfCntrGlobalStatus`, Linux
/// `MSR_AMD64_PERF_CNTR_GLOBAL_STATUS`).
pub const MSR_AMD_PERF_STATUS_GLOBAL: u32 = 0xC000_0300;
/// AMD `PerfMonV2` global status clear MSR (`PerfCntrGlobalStatusClr`, Linux
/// `MSR_AMD64_PERF_CNTR_GLOBAL_STATUS_CLR`).
pub const MSR_AMD_PERF_STATUS_GLOBAL_CLR: u32 = 0xC000_0302;
/// AMD Platform QoS Monitoring `QM_EVTSEL` MSR.
pub const MSR_IA32_QM_EVTSEL: u32 = 0x0C8D;
/// AMD Platform QoS Monitoring `QM_CTR` MSR.
pub const MSR_IA32_QM_CTR: u32 = 0x0C8E;

/// Intel architectural LLC misses event code (`CPUID.0AH:EBX[4] == 0`).
pub const INTEL_EVT_LLC_MISSES: u16 = 0x02E;
/// Intel architectural LLC misses unit mask (`0x412E`).
pub const INTEL_UMASK_LLC_MISSES: u8 = 0x41;
/// `CPUID.0AH:EBX` bit indicating Intel architectural LLC misses is NOT available.
pub const INTEL_ARCH_EVT_LLC_MISS_BIT: u32 = 4;

/// AMD Zen 4/5 core PMC event: any data cache fills from system (`ls_any_fills_from_sys`).
pub const AMD_EVT_LS_ANY_FILLS_FROM_SYS: u16 = 0x044;
/// AMD `ls_any_fills_from_sys` umask for local DRAM / MMIO fills.
pub const AMD_UMASK_DRAM_IO_NEAR: u8 = 0x08;
/// AMD `ls_any_fills_from_sys` umask for remote DRAM / MMIO fills.
pub const AMD_UMASK_DRAM_IO_FAR: u8 = 0x40;
/// AMD `ls_any_fills_from_sys` umask for all DRAM / MMIO fills (local + remote).
pub const AMD_UMASK_DRAM_IO_ALL: u8 = AMD_UMASK_DRAM_IO_NEAR | AMD_UMASK_DRAM_IO_FAR;

/// Standard architectural core PMC width on AMD Zen families (`PerfMonV2`).
pub const AMD_PERFMON_V2_COUNTER_BITS: u32 = 48;

/// ARMv8/v9 PMUv3 event ID: `L3D_CACHE_REFILL` (Level 3 data/unified cache refill).
pub const ARM_PMU_EVT_L3D_CACHE_REFILL: u16 = 0x002A;
/// ARMv8/v9 PMUv3 event ID: `LL_CACHE_MISS_RD` (Last-level cache read miss).
pub const ARM_PMU_EVT_LL_CACHE_MISS_RD: u16 = 0x0037;

/// Reserved bits in AMD `PERF_CTL` / `PERFEVTSEL` MSRs that must always be zero:
/// bit 21, bits 39:36, and bits 63:42.
pub const PERF_EVT_SEL_RESERVED_MASK: u64 = (1u64 << 21) | (0xFu64 << 36) | (!0u64 << 42);

/// Parsed capabilities from AMD `CPUID.8000_0022H` (`PerfMonV2` + `LBRv2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PerfMonV2Capabilities {
    /// Whether `PerfMonV2` global control/status MSRs are supported (`EAX[0]`).
    pub perfmon_v2: bool,
    /// Whether `LBRv2` stack freeze/capture is supported (`EAX[1]`).
    pub lbr_v2: bool,
    /// Whether `LBR` and `PMC` freeze-on-PMI is supported (`EAX[2]`).
    pub lbr_pmc_freeze: bool,
    /// Number of core performance monitor counters (`EBX[3:0]`).
    pub num_core_pmc: u8,
    /// Depth of the `LBRv2` branch stack (`EBX[9:4]`).
    pub lbr_stack_size: u8,
    /// Number of Data Fabric PMCs (`EBX[15:10]`).
    pub num_df_pmc: u8,
    /// Number of Unified Memory Controller PMCs (`EBX[21:16]`).
    pub num_umc_pmc: u8,
}

impl PerfMonV2Capabilities {
    /// Decodes `CPUID.8000_0022H` output registers `(eax, ebx, _ecx, _edx)`.
    pub const fn from_cpuid(eax: u32, ebx: u32, _ecx: u32, _edx: u32) -> Self {
        let perfmon_v2 = (eax & 1) != 0;
        let lbr_v2 = (eax & (1 << 1)) != 0;
        let lbr_pmc_freeze = (eax & (1 << 2)) != 0;
        let num_core_pmc = (ebx & 0x0F) as u8;
        let lbr_stack_size = ((ebx >> 4) & 0x3F) as u8;
        let num_df_pmc = ((ebx >> 10) & 0x3F) as u8;
        let num_umc_pmc = ((ebx >> 16) & 0x3F) as u8;
        Self {
            perfmon_v2,
            lbr_v2,
            lbr_pmc_freeze,
            num_core_pmc,
            lbr_stack_size,
            num_df_pmc,
            num_umc_pmc,
        }
    }
}

/// Parsed capabilities from AMD `CPUID.8000_001BH` (`IBS_FETCH` / `IBS_OP`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IbsCapabilities {
    /// `IBS` feature flags valid (`EAX[0]`).
    pub feature_flags_valid: bool,
    /// Instruction fetch sampling supported (`EAX[1]`).
    pub fetch_sam: bool,
    /// Instruction op execution sampling supported (`EAX[2]`).
    pub op_sam: bool,
    /// Read/write access to op counter (`EAX[3]`).
    pub rd_wr_op_cnt: bool,
    /// Op counting mode (`EAX[4]`).
    pub op_cnt: bool,
    /// Branch target address reporting (`EAX[5]`).
    pub brn_trgt: bool,
    /// 27-bit extended op counter (`EAX[6]`).
    pub op_cnt_ext: bool,
    /// RIP invalid indication supported (`EAX[7]`).
    pub rip_invalid_chk: bool,
    /// Fused branch micro-op indication (`EAX[8]`).
    pub op_brn_fuse: bool,
    /// Extended `IBS_FETCH_CTL` MSR supported (`EAX[9]`).
    pub fetch_ctl_extd: bool,
    /// `IBS_OP_DATA4` MSR supported (`EAX[10]`).
    pub op_data4: bool,
    /// Zen 4/5 L3 miss-only IBS filtering (`EAX[11]`).
    pub l3_miss_only: bool,
}

impl IbsCapabilities {
    /// Decodes `CPUID.8000_001BH` `EAX`.
    pub const fn from_cpuid_eax(eax: u32) -> Self {
        Self {
            feature_flags_valid: (eax & (1 << 0)) != 0,
            fetch_sam: (eax & (1 << 1)) != 0,
            op_sam: (eax & (1 << 2)) != 0,
            rd_wr_op_cnt: (eax & (1 << 3)) != 0,
            op_cnt: (eax & (1 << 4)) != 0,
            brn_trgt: (eax & (1 << 5)) != 0,
            op_cnt_ext: (eax & (1 << 6)) != 0,
            rip_invalid_chk: (eax & (1 << 7)) != 0,
            op_brn_fuse: (eax & (1 << 8)) != 0,
            fetch_ctl_extd: (eax & (1 << 9)) != 0,
            op_data4: (eax & (1 << 10)) != 0,
            l3_miss_only: (eax & (1 << 11)) != 0,
        }
    }
}

/// Configuration for an AMD `PERF_CTL` / `PERFEVTSEL` core performance counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PerfEvtSel {
    /// 12-bit event selector (`[11:8]` -> MSR `[35:32]`, `[7:0]` -> MSR `[7:0]`).
    pub event_id: u16,
    /// 8-bit event unit mask (`[15:8]`).
    pub unit_mask: u8,
    /// Count events in Ring 3 / user mode (`[16]`).
    pub user: bool,
    /// Count events in Ring 0 / OS mode (`[17]`).
    pub os: bool,
    /// Enable edge detection (`[18]`).
    pub edge: bool,
    /// Pin control (`[19]`).
    pub pin_control: bool,
    /// Enable PMI overflow interrupt (`[20]`).
    pub interrupt: bool,
    /// Enable performance counter (`[22]`).
    pub enable: bool,
    /// Invert counter mask comparison (`[23]`).
    pub invert: bool,
    /// 8-bit counter threshold mask (`[31:24]`).
    pub cmask: u8,
    /// Count only while in host context (`[40]`).
    pub host_only: bool,
    /// Count only while in guest context (`[41]`).
    pub guest_only: bool,
}

impl PerfEvtSel {
    /// Encodes this configuration into a raw 64-bit `PERFEVTSEL` MSR value,
    /// rejecting any `event_id > 0x0FFF` and guaranteeing zero reserved bits.
    pub const fn encode(self) -> Result<u64, PerfError> {
        if self.event_id > 0x0FFF {
            return Err(PerfError::InvalidValue);
        }
        let low = (self.event_id & 0x00FF) as u64;
        let high = ((self.event_id >> 8) & 0x0F) as u64;
        let mut raw = low | ((self.unit_mask as u64) << 8) | ((self.cmask as u64) << 24);
        raw |= high << 32;
        if self.user {
            raw |= 1 << 16;
        }
        if self.os {
            raw |= 1 << 17;
        }
        if self.edge {
            raw |= 1 << 18;
        }
        if self.pin_control {
            raw |= 1 << 19;
        }
        if self.interrupt {
            raw |= 1 << 20;
        }
        if self.enable {
            raw |= 1 << 22;
        }
        if self.invert {
            raw |= 1 << 23;
        }
        if self.host_only {
            raw |= 1 << 40;
        }
        if self.guest_only {
            raw |= 1 << 41;
        }
        Ok(raw)
    }

    /// Validates and decodes a raw `PERFEVTSEL` MSR value, failing closed if any
    /// reserved architectural bit (`PERF_EVT_SEL_RESERVED_MASK`) is set.
    pub const fn decode(raw: u64) -> Result<Self, PerfError> {
        if (raw & PERF_EVT_SEL_RESERVED_MASK) != 0 {
            return Err(PerfError::ReservedBitSet);
        }
        let event_low = (raw & 0xFF) as u16;
        let event_high = ((raw >> 32) & 0x0F) as u16;
        Ok(Self {
            event_id: event_low | (event_high << 8),
            unit_mask: ((raw >> 8) & 0xFF) as u8,
            user: (raw & (1 << 16)) != 0,
            os: (raw & (1 << 17)) != 0,
            edge: (raw & (1 << 18)) != 0,
            pin_control: (raw & (1 << 19)) != 0,
            interrupt: (raw & (1 << 20)) != 0,
            enable: (raw & (1 << 22)) != 0,
            invert: (raw & (1 << 23)) != 0,
            cmask: ((raw >> 24) & 0xFF) as u8,
            host_only: (raw & (1 << 40)) != 0,
            guest_only: (raw & (1 << 41)) != 0,
        })
    }
}

/// Page size decoded from AMD IBS TLB page-size fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IbsPageSize {
    /// 4 KiB page (`0`).
    Size4K,
    /// 2 MiB page (`1`).
    Size2M,
    /// 1 GiB page (`2`).
    Size1G,
    /// Reserved encoding (`3`).
    Reserved,
}

impl IbsPageSize {
    const fn from_bits(bits: u64) -> Self {
        match bits & 0x3 {
            0 => Self::Size4K,
            1 => Self::Size2M,
            2 => Self::Size1G,
            _ => Self::Reserved,
        }
    }
}

/// Decoded AMD `IBS_FETCH` sample from `IBS_FETCH_CTL`, `IBS_FETCH_LINADDR`, and `IBS_FETCH_PHYSADDR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IbsFetchSample {
    /// Linear instruction fetch address (`MSRC001_1031`).
    pub lin_addr: u64,
    /// Physical instruction fetch address (`MSRC001_1032`) if `phys_addr_valid` is set.
    pub phys_addr: Option<u64>,
    /// Fetch latency in core cycles (`IBS_FETCH_CTL[47:32]`).
    pub fetch_latency_cycles: u16,
    /// Fetch sample valid (`IBS_FETCH_CTL[49]`).
    pub valid: bool,
    /// Fetch completed (`IBS_FETCH_CTL[50]`).
    pub completed: bool,
    /// L1 instruction cache miss (`IBS_FETCH_CTL[51]`).
    pub ic_miss: bool,
    /// L1 instruction TLB miss (`IBS_FETCH_CTL[55]`).
    pub l1_tlb_miss: bool,
    /// L2 instruction TLB miss (`IBS_FETCH_CTL[56]`).
    pub l2_tlb_miss: bool,
    /// L2 instruction cache miss (`IBS_FETCH_CTL[58]`).
    pub l2_miss: bool,
    /// L1 TLB page size (`IBS_FETCH_CTL[54:53]`).
    pub l1_tlb_page_size: IbsPageSize,
}

impl IbsFetchSample {
    /// Decodes an IBS fetch sample from its three hardware MSR values.
    pub const fn from_msrs(fetch_ctl: u64, lin_addr: u64, phys_addr: u64) -> Self {
        let phys_valid = (fetch_ctl & (1 << 52)) != 0;
        Self {
            lin_addr,
            phys_addr: if phys_valid { Some(phys_addr) } else { None },
            fetch_latency_cycles: ((fetch_ctl >> 32) & 0xFFFF) as u16,
            valid: (fetch_ctl & (1 << 49)) != 0,
            completed: (fetch_ctl & (1 << 50)) != 0,
            ic_miss: (fetch_ctl & (1 << 51)) != 0,
            l1_tlb_miss: (fetch_ctl & (1 << 55)) != 0,
            l2_tlb_miss: (fetch_ctl & (1 << 56)) != 0,
            l2_miss: (fetch_ctl & (1 << 58)) != 0,
            l1_tlb_page_size: IbsPageSize::from_bits(fetch_ctl >> 53),
        }
    }
}

/// AMD `IBS_OP_DATA2[2:0]` (`DataSrc`) memory/cache hierarchy source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IbsDataSource {
    /// No valid cache/memory source (`0`).
    None,
    /// Local L3 cache or peer cache in local CCX (`1` or `2`).
    LocalCache(u8),
    /// Local DRAM (`3`).
    Dram,
    /// Remote CCX / cross-socket cache or memory (`4`..=`6`).
    Remote(u8),
    /// MMIO / I/O space (`7`).
    Io,
}

impl IbsDataSource {
    /// Decodes the 3-bit `IBS_OP_DATA2[2:0]` field.
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x7 {
            0 => Self::None,
            v @ (1 | 2) => Self::LocalCache(v),
            3 => Self::Dram,
            v @ (4..=6) => Self::Remote(v),
            _ => Self::Io,
        }
    }
}

/// Cache/TLB miss latency attribution derived from an `IbsOpSample`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheMissAttribution {
    /// Decoded memory/cache hierarchy data source.
    pub data_source: IbsDataSource,
    /// Whether the sample experienced an L1 D-cache miss.
    pub l1_dc_miss: bool,
    /// Whether the sample experienced an L1 or L2 D-TLB miss.
    pub dtlb_miss: bool,
    /// Data-cache miss latency in core cycles (`IBS_OP_DATA3[47:32]`).
    pub dc_miss_latency_cycles: u16,
    /// Total tag-to-retire latency in core cycles (`IBS_OP_DATA[31:16]`).
    pub tag_to_retire_cycles: u16,
}

/// Decoded AMD `IBS_OP` execution sample from `IBS_OP_CTL`, `IBS_OP_RIP`, `IBS_OP_DATA[1..3]`,
/// and optional D-cache linear/physical address MSRs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IbsOpSample {
    /// Instruction linear RIP (`MSRC001_1034`) if `rip_invalid` is false.
    pub rip: Option<u64>,
    /// Data cache linear address (`MSRC001_1038`) if `dc_lin_addr_valid` is true.
    pub dc_lin_addr: Option<u64>,
    /// Data cache physical address (`MSRC001_1039`) if `dc_phys_addr_valid` is true.
    pub dc_phys_addr: Option<u64>,
    /// Sample valid (`IBS_OP_CTL[18]`).
    pub valid: bool,
    /// Completion-to-retire cycles (`IBS_OP_DATA[15:0]`).
    pub comp_to_retire_cycles: u16,
    /// Tag-to-retire cycles (`IBS_OP_DATA[31:16]`).
    pub tag_to_retire_cycles: u16,
    /// Branch mispredicted (`IBS_OP_DATA[36]`).
    pub branch_mispredicted: bool,
    /// Branch retired (`IBS_OP_DATA[37]`).
    pub branch_retired: bool,
    /// Load operation (`IBS_OP_DATA3[0]`).
    pub load_op: bool,
    /// Store operation (`IBS_OP_DATA3[1]`).
    pub store_op: bool,
    /// L1 D-TLB miss (`IBS_OP_DATA3[2]`).
    pub dc_l1_tlb_miss: bool,
    /// L2 D-TLB miss (`IBS_OP_DATA3[3]`).
    pub dc_l2_tlb_miss: bool,
    /// L1 D-cache miss (`IBS_OP_DATA3[7]`).
    pub dc_miss: bool,
    /// Data-cache miss latency in core cycles (`IBS_OP_DATA3[47:32]`).
    pub dc_miss_latency_cycles: u16,
    /// Data source decoded from `IBS_OP_DATA2[2:0]`.
    pub data_source: IbsDataSource,
    /// Remote node access flag (`IBS_OP_DATA2[4]`).
    pub remote_node: bool,
    /// Cache hit state (`IBS_OP_DATA2[5]`).
    pub cache_hit_state: bool,
}

impl IbsOpSample {
    /// Decodes an IBS op sample from hardware MSRs.
    pub const fn from_msrs(
        op_ctl: u64,
        op_rip: u64,
        op_data1: u64,
        op_data2: u64,
        op_data3: u64,
        dc_lin_ad: u64,
        dc_phys_ad: u64,
    ) -> Self {
        // `IBS_OP_DATA[38]` = `op_rip_invalid`; `IBS_OP_DATA3[17]` = `dc_lin_addr_valid`;
        // `IBS_OP_DATA3[18]` = `dc_phy_addr_valid` (AMD PPR, Linux `asm/amd/ibs.h`).
        let rip_invalid = (op_data1 & (1 << 38)) != 0;
        let dc_lin_valid = (op_data3 & (1 << 17)) != 0;
        let dc_phys_valid = (op_data3 & (1 << 18)) != 0;

        Self {
            rip: if rip_invalid { None } else { Some(op_rip) },
            dc_lin_addr: if dc_lin_valid { Some(dc_lin_ad) } else { None },
            dc_phys_addr: if dc_phys_valid {
                Some(dc_phys_ad)
            } else {
                None
            },
            valid: (op_ctl & (1 << 18)) != 0,
            comp_to_retire_cycles: (op_data1 & 0xFFFF) as u16,
            tag_to_retire_cycles: ((op_data1 >> 16) & 0xFFFF) as u16,
            branch_mispredicted: (op_data1 & (1 << 36)) != 0,
            branch_retired: (op_data1 & (1 << 37)) != 0,
            load_op: (op_data3 & (1 << 0)) != 0,
            store_op: (op_data3 & (1 << 1)) != 0,
            dc_l1_tlb_miss: (op_data3 & (1 << 2)) != 0,
            dc_l2_tlb_miss: (op_data3 & (1 << 3)) != 0,
            dc_miss: (op_data3 & (1 << 7)) != 0,
            dc_miss_latency_cycles: ((op_data3 >> 32) & 0xFFFF) as u16,
            data_source: IbsDataSource::from_bits((op_data2 & 0x7) as u8),
            remote_node: (op_data2 & (1 << 4)) != 0,
            cache_hit_state: (op_data2 & (1 << 5)) != 0,
        }
    }

    /// Returns memory/cache/TLB latency attribution for this op sample.
    pub const fn cache_miss_attribution(&self) -> CacheMissAttribution {
        CacheMissAttribution {
            data_source: self.data_source,
            l1_dc_miss: self.dc_miss,
            dtlb_miss: self.dc_l1_tlb_miss || self.dc_l2_tlb_miss,
            dc_miss_latency_cycles: self.dc_miss_latency_cycles,
            tag_to_retire_cycles: self.tag_to_retire_cycles,
        }
    }
}

/// Platform QoS Monitoring (`PQM` / CMT / MBM) event identifier written to `IA32_QM_EVTSEL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PqmEventId {
    /// L3 cache occupancy (`CMT`, event `0x01`).
    L3Occupancy = 0x01,
    /// Total external memory bandwidth (`MBM`, event `0x02`).
    TotalMemBandwidth = 0x02,
    /// Local DRAM memory bandwidth (`MBM`, event `0x03`).
    LocalMemBandwidth = 0x03,
}

/// Decoded `IA32_QM_CTR` sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqmQmCtr {
    /// Raw hardware unit count (`bits 61:0`).
    pub raw_units: u64,
    /// Scaled byte count (`raw_units * unit_scale_bytes`).
    pub bytes: u64,
}

impl PqmQmCtr {
    /// Encodes an `IA32_QM_EVTSEL` selector for `(event, rmid)` (validating 10-bit `rmid <= 0x3FF`).
    pub const fn encode_evtsel(event: PqmEventId, rmid: u16) -> Result<u64, PerfError> {
        if rmid > 0x03FF {
            return Err(PerfError::InvalidValue);
        }
        Ok((event as u64) | ((rmid as u64) << 32))
    }

    /// Decodes an `IA32_QM_CTR` (`0xC8E`) reading and multiplies by `unit_scale_bytes`.
    /// Fails closed on hardware `Unavailable` (bit 63), `Error` (bit 62), or overflow.
    pub const fn decode(raw: u64, unit_scale_bytes: u64) -> Result<Self, PerfError> {
        const UNAVAILABLE: u64 = 1u64 << 63;
        const ERROR: u64 = 1u64 << 62;
        if (raw & (UNAVAILABLE | ERROR)) != 0 {
            return Err(PerfError::HardwareUnavailable);
        }
        let raw_units = raw & ((1u64 << 62) - 1);
        let Some(bytes) = raw_units.checked_mul(unit_scale_bytes) else {
            return Err(PerfError::Overflow);
        };
        Ok(Self { raw_units, bytes })
    }
}

/// Parsed capabilities from Intel architectural PMU leaf `CPUID.0AH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IntelArchPmuCapabilities {
    /// Architectural performance monitoring version (`EAX[7:0]`).
    pub version: u8,
    /// Number of general-purpose performance counters per logical CPU (`EAX[15:8]`).
    pub num_gp_counters: u8,
    /// Bit width of each general-purpose performance counter (`EAX[23:16]`).
    pub gp_counter_bits: u8,
    /// Number of architectural event bits reported in `EBX` (`EAX[31:24]`).
    pub ebx_length: u8,
    /// Whether architectural LLC misses (`0x412E`) are reported available (`EBX[4] == 0`).
    pub llc_misses_available: bool,
}

impl IntelArchPmuCapabilities {
    /// Decodes `CPUID.0AH` output registers `(eax, ebx, _ecx, _edx)`.
    pub const fn from_cpuid(eax: u32, ebx: u32, _ecx: u32, _edx: u32) -> Self {
        let version = (eax & 0xFF) as u8;
        let num_gp_counters = ((eax >> 8) & 0xFF) as u8;
        let gp_counter_bits = ((eax >> 16) & 0xFF) as u8;
        let ebx_length = ((eax >> 24) & 0xFF) as u8;
        // Intel SDM Vol. 2A: EBX bit is 1 when the architectural event is NOT available.
        let llc_misses_available = version >= 1
            && ebx_length > (INTEL_ARCH_EVT_LLC_MISS_BIT as u8)
            && (ebx & (1u32 << INTEL_ARCH_EVT_LLC_MISS_BIT)) == 0;
        Self {
            version,
            num_gp_counters,
            gp_counter_bits,
            ebx_length,
            llc_misses_available,
        }
    }
}

/// Parsed capabilities from ARMv8/v9 PMUv3 system registers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ArmPmuV3Capabilities {
    /// Architectural PMU version from `ID_AA64DFR0_EL1.PMUVer` (`[11:8]`).
    pub pmu_ver: u8,
    /// Number of implemented programmable event counters from `PMCR_EL0.N` (`[15:11]`).
    pub num_event_counters: u8,
    /// Event counter width in bits (`64` when `PMCR_EL0.LP` is set, otherwise `32`).
    pub counter_bits: u8,
    /// Whether `LL_CACHE_MISS_RD` (`0x0037`) is advertised in `PMCEID1_EL0`.
    pub ll_cache_miss_rd: bool,
    /// Whether `L3D_CACHE_REFILL` (`0x002A`) is advertised in `PMCEID1_EL0`.
    pub l3d_cache_refill: bool,
}

impl ArmPmuV3Capabilities {
    /// Decodes ARMv8/v9 PMUv3 capabilities from `ID_AA64DFR0_EL1`, `PMCR_EL0`,
    /// `PMCEID0_EL0`, and `PMCEID1_EL0`.
    pub const fn from_sysregs(
        id_aa64dfr0_el1: u64,
        pmcr_el0: u64,
        _pmceid0_el0: u64,
        pmceid1_el0: u64,
    ) -> Self {
        let pmu_ver = ((id_aa64dfr0_el1 >> 8) & 0xF) as u8;
        let num_event_counters = ((pmcr_el0 >> 11) & 0x1F) as u8;
        let counter_bits = if (pmcr_el0 & (1 << 7)) != 0 { 64 } else { 32 };
        let l3d_bit = (ARM_PMU_EVT_L3D_CACHE_REFILL - 0x20) as u32;
        let ll_bit = (ARM_PMU_EVT_LL_CACHE_MISS_RD - 0x20) as u32;
        Self {
            pmu_ver,
            num_event_counters,
            counter_bits,
            ll_cache_miss_rd: (pmceid1_el0 & (1u64 << ll_bit)) != 0,
            l3d_cache_refill: (pmceid1_el0 & (1u64 << l3d_bit)) != 0,
        }
    }

    /// Returns `true` when architectural PMUv3 is implemented (`1..=0xE`).
    #[inline]
    pub const fn is_arch_pmuv3(&self) -> bool {
        self.pmu_ver >= 1 && self.pmu_ver != 0xF
    }
}

/// Encodes an ARMv8/v9 PMUv3 `PMEVTYPER<n>_EL0` register value for `event_id`.
///
/// Places `event_id` in bits `[15:0]`, `exclude_user` (`U`) in bit 30, and
/// `exclude_kernel` (`P`) in bit 31.
pub const fn encode_arm_pmevtyper(event_id: u16, exclude_user: bool, exclude_kernel: bool) -> u64 {
    let mut raw = event_id as u64;
    if exclude_user {
        raw |= 1 << 30;
    }
    if exclude_kernel {
        raw |= 1 << 31;
    }
    raw
}

/// Architectural PMU backend selected for MemGuard bandwidth accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemGuardPmuBackend {
    /// Intel architectural PMU (`CPUID.0AH`, event `0x412E`).
    IntelArchPmu,
    /// AMD Zen `PerfMonV2` (`CPUID.8000_0022H`, `ls_any_fills_from_sys` `0x44`, umask `0x48`).
    AmdPerfMonV2,
    /// ARMv8/v9 PMUv3 (`LL_CACHE_MISS_RD` `0x0037` or `L3D_CACHE_REFILL` `0x002A`).
    ArmPmuV3,
}

impl MemGuardPmuBackend {
    /// Compact static label suitable for `/proc/kdebug`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IntelArchPmu => "intel_arch_pmu",
            Self::AmdPerfMonV2 => "amd_perfmon_v2",
            Self::ArmPmuV3 => "arm_pmuv3",
        }
    }
}

/// Pure-safe counter programming plan for one core's MemGuard LLC-miss monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemGuardCounterPlan {
    /// Selected platform PMU backend.
    pub backend: MemGuardPmuBackend,
    /// Zero-based programmable counter index owned by MemGuard.
    pub counter_index: u8,
    /// Hardware counter width in bits (`1..=64`).
    pub counter_bits: u32,
    /// Hardware event selector ID.
    pub event_id: u16,
    /// Hardware event unit mask (`0` on architectures without a unit mask).
    pub unit_mask: u8,
    /// Human-readable event identifier for telemetry.
    pub event_name: &'static str,
    /// Per-counter event-select MSR (`0` on non-MSR architectures).
    pub ctl_msr: u32,
    /// Per-counter value MSR (`0` on non-MSR architectures).
    pub ctr_msr: u32,
    /// Global overflow status MSR (`0` on non-MSR architectures).
    pub global_status_msr: u32,
    /// Global counter enable MSR (`0` on non-MSR architectures).
    pub global_ctl_msr: u32,
    /// Global overflow status clear MSR (`0` on non-MSR architectures).
    pub global_status_clr_msr: u32,
    /// Whether this counter can deliver an overflow interrupt for throttling.
    pub overflow_irq_supported: bool,
    /// Pre-encoded `PERFEVTSEL` / `PMEVTYPER` control value (with `interrupt` matching
    /// `overflow_irq_supported`).
    pub raw_evtsel: u64,
}

impl MemGuardCounterPlan {
    /// Returns `true` when this counter supports overflow-driven regulation.
    #[inline]
    pub const fn is_regulatable(&self) -> bool {
        self.overflow_irq_supported && self.counter_bits > 0 && self.counter_bits <= 64
    }

    /// Bit mask covering all valid bits of the counter register.
    #[inline]
    pub const fn counter_mask(&self) -> u64 {
        if self.counter_bits == 0 {
            0
        } else if self.counter_bits >= 64 {
            u64::MAX
        } else {
            (1u64 << self.counter_bits) - 1
        }
    }
}

/// Selects a MemGuard LLC-miss counter plan for Intel architectural PMU (`CPUID.0AH`).
///
/// Fails closed with [`PerfError::HardwareUnavailable`] when no counter or
/// architectural LLC-miss event is available. Overflow interrupts require
/// `overflow_irq_available` and PMU version `>= 2` (for global status/control MSRs).
pub fn select_intel_memguard_counter(
    caps: IntelArchPmuCapabilities,
    counter_index: u8,
    overflow_irq_available: bool,
) -> Result<MemGuardCounterPlan, PerfError> {
    if caps.version < 1
        || !caps.llc_misses_available
        || caps.num_gp_counters <= counter_index
        || caps.gp_counter_bits == 0
        || caps.gp_counter_bits > 64
    {
        return Err(PerfError::HardwareUnavailable);
    }
    let overflow_irq_supported = overflow_irq_available && caps.version >= 2;
    let raw_evtsel = PerfEvtSel {
        event_id: INTEL_EVT_LLC_MISSES,
        unit_mask: INTEL_UMASK_LLC_MISSES,
        user: true,
        os: true,
        interrupt: overflow_irq_supported,
        enable: true,
        ..Default::default()
    }
    .encode()?;
    Ok(MemGuardCounterPlan {
        backend: MemGuardPmuBackend::IntelArchPmu,
        counter_index,
        counter_bits: u32::from(caps.gp_counter_bits),
        event_id: INTEL_EVT_LLC_MISSES,
        unit_mask: INTEL_UMASK_LLC_MISSES,
        event_name: "arch_llc_misses",
        ctl_msr: MSR_IA32_PERFEVTSEL_BASE + u32::from(counter_index),
        ctr_msr: MSR_IA32_PMC_BASE + u32::from(counter_index),
        global_status_msr: if caps.version >= 2 {
            MSR_IA32_PERF_GLOBAL_STATUS
        } else {
            0
        },
        global_ctl_msr: if caps.version >= 2 {
            MSR_IA32_PERF_GLOBAL_CTRL
        } else {
            0
        },
        global_status_clr_msr: if caps.version >= 2 {
            MSR_IA32_PERF_GLOBAL_OVF_CTRL
        } else {
            0
        },
        overflow_irq_supported,
        raw_evtsel,
    })
}

/// Selects a MemGuard DRAM-fill counter plan for AMD Zen `PerfMonV2` (`CPUID.8000_0022H`).
///
/// Uses `ls_any_fills_from_sys` (`0x044`, umask `0x48` = local + remote DRAM/MMIO fills)
/// so both demand misses and prefetches count against the core's memory-bandwidth budget.
/// Fails closed with [`PerfError::HardwareUnavailable`] when `PerfMonV2` or the requested
/// core PMC index is absent.
pub fn select_amd_memguard_counter(
    caps: PerfMonV2Capabilities,
    counter_index: u8,
    overflow_irq_available: bool,
) -> Result<MemGuardCounterPlan, PerfError> {
    if !caps.perfmon_v2 || caps.num_core_pmc <= counter_index {
        return Err(PerfError::HardwareUnavailable);
    }
    let raw_evtsel = PerfEvtSel {
        event_id: AMD_EVT_LS_ANY_FILLS_FROM_SYS,
        unit_mask: AMD_UMASK_DRAM_IO_ALL,
        user: true,
        os: true,
        interrupt: overflow_irq_available,
        enable: true,
        ..Default::default()
    }
    .encode()?;
    Ok(MemGuardCounterPlan {
        backend: MemGuardPmuBackend::AmdPerfMonV2,
        counter_index,
        counter_bits: AMD_PERFMON_V2_COUNTER_BITS,
        event_id: AMD_EVT_LS_ANY_FILLS_FROM_SYS,
        unit_mask: AMD_UMASK_DRAM_IO_ALL,
        event_name: "ls_any_fills_from_sys.dram_io_all",
        ctl_msr: MSR_AMD_PERFMON_V2_CTL_BASE + 2 * u32::from(counter_index),
        ctr_msr: MSR_AMD_PERFMON_V2_CTR_BASE + 2 * u32::from(counter_index),
        global_status_msr: MSR_AMD_PERF_STATUS_GLOBAL,
        global_ctl_msr: MSR_AMD_PERF_CTL_GLOBAL,
        global_status_clr_msr: MSR_AMD_PERF_STATUS_GLOBAL_CLR,
        overflow_irq_supported: overflow_irq_available,
        raw_evtsel,
    })
}

/// Selects a MemGuard LLC-miss counter plan for ARMv8/v9 PMUv3.
///
/// Prefers `LL_CACHE_MISS_RD` (`0x0037`) and falls back to `L3D_CACHE_REFILL` (`0x002A`).
/// Fails closed with [`PerfError::HardwareUnavailable`] when architectural PMUv3, the
/// requested counter index, or both cache-miss events are absent.
pub fn select_arm_memguard_counter(
    caps: ArmPmuV3Capabilities,
    counter_index: u8,
    overflow_irq_available: bool,
) -> Result<MemGuardCounterPlan, PerfError> {
    if !caps.is_arch_pmuv3()
        || caps.num_event_counters <= counter_index
        || caps.counter_bits == 0
        || caps.counter_bits > 64
    {
        return Err(PerfError::HardwareUnavailable);
    }
    let (event_id, event_name) = if caps.ll_cache_miss_rd {
        (ARM_PMU_EVT_LL_CACHE_MISS_RD, "ll_cache_miss_rd")
    } else if caps.l3d_cache_refill {
        (ARM_PMU_EVT_L3D_CACHE_REFILL, "l3d_cache_refill")
    } else {
        return Err(PerfError::HardwareUnavailable);
    };
    Ok(MemGuardCounterPlan {
        backend: MemGuardPmuBackend::ArmPmuV3,
        counter_index,
        counter_bits: u32::from(caps.counter_bits),
        event_id,
        unit_mask: 0,
        event_name,
        ctl_msr: 0,
        ctr_msr: 0,
        global_status_msr: 0,
        global_ctl_msr: 0,
        global_status_clr_msr: 0,
        overflow_irq_supported: overflow_irq_available,
        raw_evtsel: encode_arm_pmevtyper(event_id, false, false),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpuid_perfmon_v2_and_ibs_decode() {
        // EBX layout per Linux `union cpuid_0x80000022_ebx`: core[3:0], lbr[9:4], df[15:10],
        // umc[21:16].
        let pm = PerfMonV2Capabilities::from_cpuid(
            0x7,
            (0x3F << 26) | (12 << 16) | (63 << 10) | (16 << 4) | 6,
            0,
            0,
        );
        assert!(pm.perfmon_v2);
        assert!(pm.lbr_v2);
        assert!(pm.lbr_pmc_freeze);
        assert_eq!(pm.num_core_pmc, 6);
        assert_eq!(pm.lbr_stack_size, 16);
        assert_eq!(pm.num_df_pmc, 63);
        assert_eq!(pm.num_umc_pmc, 12);
        assert_eq!(MSR_AMD_PERF_STATUS_GLOBAL, 0xC000_0300);
        assert_eq!(MSR_AMD_PERF_CTL_GLOBAL, 0xC000_0301);

        let ibs = IbsCapabilities::from_cpuid_eax(0x0FFF);
        assert!(ibs.feature_flags_valid);
        assert!(ibs.fetch_sam);
        assert!(ibs.op_sam);
        assert!(ibs.l3_miss_only);
    }

    #[test]
    fn perfevtsel_roundtrip_and_reserved_bit_rejection() {
        let cfg = PerfEvtSel {
            event_id: 0x076,
            unit_mask: 0x00,
            user: true,
            os: true,
            enable: true,
            interrupt: true,
            host_only: true,
            ..Default::default()
        };
        let raw = cfg.encode().unwrap();
        assert_eq!(raw & PERF_EVT_SEL_RESERVED_MASK, 0);
        assert_eq!(PerfEvtSel::decode(raw), Ok(cfg));

        assert_eq!(
            PerfEvtSel::decode(raw | (1u64 << 21)),
            Err(PerfError::ReservedBitSet)
        );
        assert_eq!(
            PerfEvtSel::decode(raw | (1u64 << 37)),
            Err(PerfError::ReservedBitSet)
        );
        assert_eq!(
            PerfEvtSel::decode(raw | (1u64 << 42)),
            Err(PerfError::ReservedBitSet)
        );
        assert_eq!(
            PerfEvtSel {
                event_id: 0x1000,
                ..Default::default()
            }
            .encode(),
            Err(PerfError::InvalidValue)
        );
    }

    #[test]
    fn ibs_op_and_pqm_decoding() {
        let op = IbsOpSample::from_msrs(
            1 << 18,
            0xFFFF_8000_0010_0000,
            // `op_brn_fuse` (bit 39) must not be mistaken for `op_rip_invalid` (bit 38).
            (180u64 << 16) | 12 | (1 << 36) | (1 << 37) | (1 << 39),
            // data_src_lo = 3 (DRAM), rmt_node (bit 4), cache_hit_st (bit 5).
            3 | (1 << 4) | (1 << 5),
            // `l2_miss` (bit 20) and `sw_pf` (bit 21) must not be mistaken for address-valid bits.
            (142u64 << 32) | (1 << 0) | (1 << 2) | (1 << 7) | (1 << 20) | (1 << 21),
            0x0000_7FFF_0000_1234,
            0x0000_0001_0000_1234,
        );
        assert!(op.valid);
        assert_eq!(op.rip, Some(0xFFFF_8000_0010_0000));
        assert!(op.remote_node);
        assert!(op.cache_hit_state);
        assert_eq!(op.dc_lin_addr, None);
        assert_eq!(op.dc_phys_addr, None);
        let attr = op.cache_miss_attribution();
        assert_eq!(attr.data_source, IbsDataSource::Dram);
        assert!(attr.l1_dc_miss);
        assert!(attr.dtlb_miss);
        assert_eq!(attr.dc_miss_latency_cycles, 142);
        assert_eq!(attr.tag_to_retire_cycles, 180);

        let op = IbsOpSample::from_msrs(
            1 << 18,
            0xFFFF_8000_0010_0000,
            1 << 38,
            1 << 3,
            (1 << 17) | (1 << 18),
            0x0000_7FFF_0000_1234,
            0x0000_0001_0000_1234,
        );
        assert_eq!(op.rip, None);
        assert!(!op.remote_node);
        assert!(!op.cache_hit_state);
        assert_eq!(op.dc_lin_addr, Some(0x0000_7FFF_0000_1234));
        assert_eq!(op.dc_phys_addr, Some(0x0000_0001_0000_1234));

        let qm = PqmQmCtr::decode(100, 64).unwrap();
        assert_eq!(qm.bytes, 6400);
        assert_eq!(
            PqmQmCtr::decode(1 << 63, 64),
            Err(PerfError::HardwareUnavailable)
        );
        assert_eq!(
            PqmQmCtr::decode(1 << 62, 64),
            Err(PerfError::HardwareUnavailable)
        );
        assert_eq!(
            PqmQmCtr::decode(u64::MAX >> 2, 16),
            Err(PerfError::Overflow)
        );
    }

    #[test]
    fn intel_memguard_counter_selection_and_fail_closed() {
        // Version 4, 4 GP counters, 48-bit wide, EBX vector length 7, bit 4 clear (LLC miss available).
        let eax = 4u32 | (4 << 8) | (48 << 16) | (7 << 24);
        let caps = IntelArchPmuCapabilities::from_cpuid(eax, 0, 0, 0);
        assert_eq!(caps.version, 4);
        assert_eq!(caps.num_gp_counters, 4);
        assert_eq!(caps.gp_counter_bits, 48);
        assert!(caps.llc_misses_available);

        let plan = select_intel_memguard_counter(caps, 0, true).unwrap();
        assert_eq!(plan.backend, MemGuardPmuBackend::IntelArchPmu);
        assert_eq!(plan.ctl_msr, MSR_IA32_PERFEVTSEL_BASE);
        assert_eq!(plan.ctr_msr, MSR_IA32_PMC_BASE);
        assert_eq!(plan.global_status_msr, MSR_IA32_PERF_GLOBAL_STATUS);
        assert_eq!(plan.global_ctl_msr, MSR_IA32_PERF_GLOBAL_CTRL);
        assert_eq!(plan.global_status_clr_msr, MSR_IA32_PERF_GLOBAL_OVF_CTRL);
        assert!(plan.is_regulatable());
        assert_eq!(plan.counter_mask(), (1u64 << 48) - 1);
        let decoded = PerfEvtSel::decode(plan.raw_evtsel).unwrap();
        assert_eq!(decoded.event_id, INTEL_EVT_LLC_MISSES);
        assert_eq!(decoded.unit_mask, INTEL_UMASK_LLC_MISSES);
        assert!(decoded.interrupt && decoded.enable && decoded.user && decoded.os);

        // PMU v1 downgrades to count-only (no global status/ovf MSRs).
        let v1 =
            IntelArchPmuCapabilities::from_cpuid(1 | (2 << 8) | (40 << 16) | (7 << 24), 0, 0, 0);
        let v1_plan = select_intel_memguard_counter(v1, 0, true).unwrap();
        assert!(!v1_plan.is_regulatable());
        assert_eq!(v1_plan.global_ctl_msr, 0);
        assert!(!PerfEvtSel::decode(v1_plan.raw_evtsel).unwrap().interrupt);

        // EBX[4] == 1 means architectural LLC misses unavailable -> fail closed.
        let no_llc =
            IntelArchPmuCapabilities::from_cpuid(eax, 1 << INTEL_ARCH_EVT_LLC_MISS_BIT, 0, 0);
        assert!(!no_llc.llc_misses_available);
        assert_eq!(
            select_intel_memguard_counter(no_llc, 0, true),
            Err(PerfError::HardwareUnavailable)
        );
        // Short EBX bit vector -> fail closed.
        let short_ebx =
            IntelArchPmuCapabilities::from_cpuid(4 | (4 << 8) | (48 << 16) | (4 << 24), 0, 0, 0);
        assert!(!short_ebx.llc_misses_available);
        // Out-of-range counter index -> fail closed.
        assert_eq!(
            select_intel_memguard_counter(caps, 4, true),
            Err(PerfError::HardwareUnavailable)
        );
        // No overflow IRQ -> count-only plan.
        let no_irq = select_intel_memguard_counter(caps, 0, false).unwrap();
        assert!(!no_irq.is_regulatable());
        assert!(!PerfEvtSel::decode(no_irq.raw_evtsel).unwrap().interrupt);
    }

    #[test]
    fn amd_memguard_counter_selection_and_fail_closed() {
        let pm = PerfMonV2Capabilities::from_cpuid(0x7, 6, 0, 0);
        let plan = select_amd_memguard_counter(pm, 1, true).unwrap();
        assert_eq!(plan.backend, MemGuardPmuBackend::AmdPerfMonV2);
        assert_eq!(plan.counter_bits, AMD_PERFMON_V2_COUNTER_BITS);
        assert_eq!(plan.ctl_msr, MSR_AMD_PERFMON_V2_CTL_BASE + 2);
        assert_eq!(plan.ctr_msr, MSR_AMD_PERFMON_V2_CTR_BASE + 2);
        assert_eq!(plan.global_status_msr, MSR_AMD_PERF_STATUS_GLOBAL);
        assert_eq!(plan.global_ctl_msr, MSR_AMD_PERF_CTL_GLOBAL);
        assert_eq!(plan.global_status_clr_msr, MSR_AMD_PERF_STATUS_GLOBAL_CLR);
        assert!(plan.is_regulatable());
        let decoded = PerfEvtSel::decode(plan.raw_evtsel).unwrap();
        assert_eq!(decoded.event_id, AMD_EVT_LS_ANY_FILLS_FROM_SYS);
        assert_eq!(decoded.unit_mask, AMD_UMASK_DRAM_IO_ALL);
        assert!(decoded.interrupt && decoded.enable && decoded.user && decoded.os);

        // Missing PerfMonV2 or out-of-range counter index -> fail closed.
        assert_eq!(
            select_amd_memguard_counter(PerfMonV2Capabilities::from_cpuid(0, 6, 0, 0), 0, true),
            Err(PerfError::HardwareUnavailable)
        );
        assert_eq!(
            select_amd_memguard_counter(pm, 6, true),
            Err(PerfError::HardwareUnavailable)
        );
    }

    #[test]
    fn arm_memguard_counter_selection_and_fail_closed() {
        let dfr0_v3p5 = 0x6u64 << 8;
        let pmcr = (6u64 << 11) | (1u64 << 7); // 6 counters, 64-bit LP
        let both_events = (1u64 << (ARM_PMU_EVT_LL_CACHE_MISS_RD - 0x20))
            | (1u64 << (ARM_PMU_EVT_L3D_CACHE_REFILL - 0x20));
        let caps = ArmPmuV3Capabilities::from_sysregs(dfr0_v3p5, pmcr, 0, both_events);
        assert!(caps.is_arch_pmuv3());
        assert_eq!(caps.counter_bits, 64);
        assert_eq!(caps.num_event_counters, 6);

        let plan = select_arm_memguard_counter(caps, 0, true).unwrap();
        assert_eq!(plan.backend, MemGuardPmuBackend::ArmPmuV3);
        assert_eq!(plan.event_id, ARM_PMU_EVT_LL_CACHE_MISS_RD);
        assert_eq!(plan.counter_mask(), u64::MAX);
        assert!(plan.is_regulatable());

        // Fallback to L3D_CACHE_REFILL when LL_CACHE_MISS_RD is absent.
        let l3_only = ArmPmuV3Capabilities::from_sysregs(
            0x1u64 << 8,
            4u64 << 11,
            0,
            1u64 << (ARM_PMU_EVT_L3D_CACHE_REFILL - 0x20),
        );
        let fallback = select_arm_memguard_counter(l3_only, 0, false).unwrap();
        assert_eq!(fallback.event_id, ARM_PMU_EVT_L3D_CACHE_REFILL);
        assert_eq!(fallback.counter_bits, 32);
        assert!(!fallback.is_regulatable());

        // Implementation-defined PMUVer (0xF) or missing events -> fail closed.
        let impl_def = ArmPmuV3Capabilities::from_sysregs(0xFu64 << 8, pmcr, 0, both_events);
        assert!(!impl_def.is_arch_pmuv3());
        assert_eq!(
            select_arm_memguard_counter(impl_def, 0, true),
            Err(PerfError::HardwareUnavailable)
        );
        let no_events = ArmPmuV3Capabilities::from_sysregs(dfr0_v3p5, pmcr, 0, 0);
        assert_eq!(
            select_arm_memguard_counter(no_events, 0, true),
            Err(PerfError::HardwareUnavailable)
        );
    }
}
