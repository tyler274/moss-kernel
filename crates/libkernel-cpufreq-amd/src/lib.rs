//! Pure-safe `#![no_std]` AMD `amd-pstate` / CPPC, preferred-core,
//! Collaborative Asymmetric Scheduling (CAS), `AMDI0101` 3D V-Cache,
//! `AMDI0112` PMF, Linux `v7.4` Zen 6 hybrid EPP, and `AMDI0104` HFI cores
//! (`M6.10` / `DAB-529`).
//!
//! Reference: Linux `v7.4` (`arch/x86/include/asm/msr-index.h`,
//! `drivers/cpufreq/amd-pstate.{c,h}`, `drivers/platform/x86/amd/x3d_vcache.c`,
//! `drivers/platform/x86/amd/hfi/hfi.c`, `drivers/platform/x86/amd/pmf/core.c`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cppc;
pub mod epp;
pub mod hfi;
pub mod x3d_cas;

#[cfg(kani)]
mod kani_proofs;

pub use cppc::{
    AMD_CPPC_DES_PERF_MASK, AMD_CPPC_EPP_PERF_MASK, AMD_CPPC_FLOOR_PERF_CNT_MASK,
    AMD_CPPC_FLOOR_PERF_MASK, AMD_CPPC_HIGHEST_PERF_MASK, AMD_CPPC_LOWEST_PERF_MASK,
    AMD_CPPC_LOWNONLIN_PERF_MASK, AMD_CPPC_MAX_PERF_MASK, AMD_CPPC_MIN_PERF_MASK,
    AMD_CPPC_NOMINAL_PERF_MASK, AmdCppcCap1, AmdCppcError, AmdCppcReq, AmdCppcReq2, AmdPstateMode,
    MSR_AMD_CPPC_CAP1, MSR_AMD_CPPC_CAP2, MSR_AMD_CPPC_ENABLE, MSR_AMD_CPPC_REQ, MSR_AMD_CPPC_REQ2,
    MSR_AMD_CPPC_STATUS, freq_to_perf, perf_to_freq,
};
pub use epp::{
    AMD_CPPC_EPP_LEGACY_BALANCE_PERFORMANCE, AMD_CPPC_EPP_LEGACY_BALANCE_POWERSAVE,
    AMD_CPPC_EPP_LEGACY_PERFORMANCE, AMD_CPPC_EPP_LEGACY_POWERSAVE, AmdCpuCoreType, AmdEppIndex,
    AmdEppSoc, AmdEppValues, LEGACY_EPP_VALUES, ZEN6_CLIENT_EPP, epp_values_for_soc,
    is_zen6_client_hybrid,
};
pub use hfi::{
    AMD_HETERO_CPUID_27, AMD_HETERO_RANKING_TABLE_MAX_VER, AMD_HETERO_RANKING_TABLE_MIN_VER,
    AMD_HFI_ACPI_HID, AmdHfiClassCap, AmdHfiError, AmdHfiHeader, PCC_SIGNATURE, hfi_apic_enabled,
    parse_amd_hfi_class_cap, parse_amd_hfi_header,
};
pub use x3d_cas::{
    AMDI0101_ACPI_HID, AMDI0112_ACPI_HID, AmdX3dMode, CasCoreInfo, X3D_DSM_GUID_BYTES,
    X3D_DSM_REVISION_ID, X3D_DSM_SET_MODE, cas_effective_rank, select_preferred_core,
};
