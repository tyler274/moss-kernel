//! Live `x86_64` AMD `amd-pstate` / CPPC, `AMDI0101` 3D V-Cache, `AMDI0112`
//! PMF, Zen 6 hybrid EPP, and `AMDI0104` HFI probe (`M6.10` / `DAB-529`).
//!
//! All register bit layouts, EPP tables, CAS ranking, and PCC HFI table parsing
//! live in the pure-safe `#![no_std]` `#![forbid(unsafe_code)]` crate
//! [`libkernel_cpufreq_amd`]. This module stays gracefully dormant on non-AMD
//! CPUs and virtual CPUs lacking `CPUID 0x8000_0008 EBX[27]` (CPPC).

use alloc::format;
use alloc::string::String;

use libkernel::error::{KernelError, Result};
pub use libkernel_cpufreq_amd::*;
use log::{debug, info};

use crate::arch::x86_64::cpu_ops;
use crate::sync::SpinLock;

/// `CPUID 0x8000_0008 EBX[27]`: AMD CPPC MSRs (`0xC001_02B0..=0xC001_02B5`) present.
const CPUID_8000_0008_EBX_CPPC: u32 = 1 << 27;

/// Snapshot of AMD CPPC / `amd-pstate` discovery on the probing CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdCpufreqSnapshot {
    /// Whether `CPUID 0x0` reported `"AuthenticAMD"`.
    pub is_amd: bool,
    /// Decoded CPU family (with extended family added).
    pub family: u8,
    /// Decoded CPU model (with extended model added).
    pub model: u8,
    /// Whether `CPUID 0x8000_0008 EBX[27]` advertises CPPC MSR support.
    pub cppc_supported: bool,
    /// Whether `CPUID 0x8000_0027` (`AMD_HETERO_CPUID_27`) is present.
    pub hfi_cpuid_present: bool,
    /// Whether `(family, model)` uses Linux `v7.4` Zen 6 client hybrid EPP overrides.
    pub zen6_hybrid_epp: bool,
    /// Decoded `MSR_AMD_CPPC_CAP1` when `cppc_supported` is true.
    pub cap1: Option<AmdCppcCap1>,
    /// Decoded `MSR_AMD_CPPC_REQ` when `cppc_supported` is true.
    pub req: Option<AmdCppcReq>,
    /// Current `MSR_AMD_CPPC_ENABLE` bit 0 state.
    pub enabled: bool,
    /// Active `AMDI0101` 3D V-Cache mode (defaults to `Frequency`).
    pub x3d_mode: AmdX3dMode,
    /// Active `amd-pstate` operating mode.
    pub mode: AmdPstateMode,
}

impl AmdCpufreqSnapshot {
    const fn empty() -> Self {
        Self {
            is_amd: false,
            family: 0,
            model: 0,
            cppc_supported: false,
            hfi_cpuid_present: false,
            zen6_hybrid_epp: false,
            cap1: None,
            req: None,
            enabled: false,
            x3d_mode: AmdX3dMode::Frequency,
            mode: AmdPstateMode::Disable,
        }
    }
}

static AMD_CPUFREQ_STATE: SpinLock<AmdCpufreqSnapshot> = SpinLock::new(AmdCpufreqSnapshot::empty());

/// Returns `true` when `CPUID 0x0` reports vendor string `"AuthenticAMD"`.
fn is_authentic_amd() -> bool {
    let leaf0 = cpu_ops::cpuid(0, 0);
    leaf0.ebx == 0x6874_7541 && leaf0.edx == 0x6974_6E65 && leaf0.ecx == 0x444D_4163
}

/// Decodes `(family, model)` from `CPUID 0x1 EAX`.
fn decode_family_model() -> (u8, u8) {
    let eax = cpu_ops::cpuid(1, 0).eax;
    let base_fam = ((eax >> 8) & 0x0F) as u8;
    let base_mod = ((eax >> 4) & 0x0F) as u8;
    let ext_fam = ((eax >> 20) & 0xFF) as u8;
    let ext_mod = ((eax >> 16) & 0x0F) as u8;
    let family = if base_fam == 0x0F {
        base_fam.saturating_add(ext_fam)
    } else {
        base_fam
    };
    let model = if base_fam == 0x06 || base_fam == 0x0F {
        (ext_mod << 4) | base_mod
    } else {
        base_mod
    };
    (family, model)
}

/// Probes AMD CPPC, Zen 6 EPP selection, and `AMD_HETERO_CPUID_27` on the
/// current CPU without writing any MSRs.
pub fn probe_amd_cpufreq() -> AmdCpufreqSnapshot {
    let mut snap = AmdCpufreqSnapshot::empty();
    if !is_authentic_amd() {
        debug!("cpufreq-amd: non-AMD CPU; probe dormant");
        *AMD_CPUFREQ_STATE.lock_save_irq() = snap;
        return snap;
    }

    let (family, model) = decode_family_model();
    let max_ext = cpu_ops::cpuid(0x8000_0000, 0).eax;
    let cppc_supported = max_ext >= 0x8000_0008
        && (cpu_ops::cpuid(0x8000_0008, 0).ebx & CPUID_8000_0008_EBX_CPPC) != 0;
    let hfi_cpuid_present = max_ext >= AMD_HETERO_CPUID_27;
    let zen6_hybrid_epp = is_zen6_client_hybrid(family, model);

    snap.is_amd = true;
    snap.family = family;
    snap.model = model;
    snap.cppc_supported = cppc_supported;
    snap.hfi_cpuid_present = hfi_cpuid_present;
    snap.zen6_hybrid_epp = zen6_hybrid_epp;

    if cppc_supported {
        // SAFETY: `is_authentic_amd()` and `CPUID 0x8000_0008 EBX[27]` guarantee
        // `MSR_AMD_CPPC_{ENABLE,CAP1,REQ}` are architecturally implemented.
        let (enable_raw, cap1_raw, req_raw) = unsafe {
            (
                cpu_ops::rdmsr(MSR_AMD_CPPC_ENABLE),
                cpu_ops::rdmsr(MSR_AMD_CPPC_CAP1),
                cpu_ops::rdmsr(MSR_AMD_CPPC_REQ),
            )
        };
        let cap1 = AmdCppcCap1::decode(cap1_raw);
        let req = AmdCppcReq::decode(req_raw);
        snap.enabled = (enable_raw & 1) != 0;
        snap.cap1 = Some(cap1);
        snap.req = Some(req);
        snap.mode = if snap.enabled {
            if req.des_perf == 0 {
                AmdPstateMode::Active
            } else {
                AmdPstateMode::Passive
            }
        } else {
            AmdPstateMode::Disable
        };
        info!(
            "cpufreq-amd: fam=0x{family:02x} model=0x{model:02x} cppc=true en={} mode={} hfi_leaf={} zen6_epp={} cap1={:?} req={:?}",
            snap.enabled,
            snap.mode.as_str(),
            hfi_cpuid_present,
            zen6_hybrid_epp,
            cap1,
            req
        );
    } else {
        debug!(
            "cpufreq-amd: AMD fam=0x{family:02x} model=0x{model:02x} lacks CPPC MSR bit; probe dormant"
        );
    }

    *AMD_CPUFREQ_STATE.lock_save_irq() = snap;
    snap
}

/// Applies a validated `AmdCppcReq` to `MSR_AMD_CPPC_REQ` on the current CPU.
///
/// Fails closed with `KernelError::NotSupported` when CPPC MSRs are absent,
/// or `KernelError::InvalidValue` when the request violates `CAP1` bounds.
pub fn apply_cppc_req(req: AmdCppcReq) -> Result<()> {
    let snap = *AMD_CPUFREQ_STATE.lock_save_irq();
    if !snap.cppc_supported {
        return Err(KernelError::NotSupported);
    }
    let cap1 = snap.cap1.ok_or(KernelError::NotSupported)?;
    req.validate_against(cap1)
        .map_err(|_| KernelError::InvalidValue)?;
    // SAFETY: `snap.cppc_supported` was verified via `AuthenticAMD` +
    // `CPUID 0x8000_0008 EBX[27]`, and `req` passed `CAP1` bounds validation.
    unsafe {
        cpu_ops::wrmsr(MSR_AMD_CPPC_REQ, req.encode());
    }
    AMD_CPUFREQ_STATE.lock_save_irq().req = Some(req);
    Ok(())
}

/// Applies a validated `AmdCppcReq2` (`floor_perf`) hint on the current CPU.
///
/// Requires `CAP1.floor_perf_cnt > 0` (Linux `v7.4` `MSR_AMD_CPPC_REQ2`).
pub fn apply_cppc_req2(req2: AmdCppcReq2) -> Result<()> {
    let snap = *AMD_CPUFREQ_STATE.lock_save_irq();
    let cap1 = snap.cap1.ok_or(KernelError::NotSupported)?;
    if !snap.cppc_supported || !cap1.supports_floor_perf() {
        return Err(KernelError::NotSupported);
    }
    req2.validate_against(cap1)
        .map_err(|_| KernelError::InvalidValue)?;
    // SAFETY: `snap.cppc_supported` and `cap1.supports_floor_perf()` confirm
    // `MSR_AMD_CPPC_REQ2` (`0xC001_02B5`) is implemented on this CPU.
    unsafe {
        let prev = cpu_ops::rdmsr(MSR_AMD_CPPC_REQ2);
        cpu_ops::wrmsr(MSR_AMD_CPPC_REQ2, req2.encode_with_prev(prev));
    }
    Ok(())
}

/// Returns the active `AMDI0101` 3D V-Cache scheduling mode.
pub fn x3d_mode() -> AmdX3dMode {
    AMD_CPUFREQ_STATE.lock_save_irq().x3d_mode
}

/// Updates the software-cached `AMDI0101` 3D V-Cache scheduling mode.
///
/// Note: issuing the ACPI `_DSM` (`dff8e55f-bcfd-46fb-ba0a-efd0450f34ee`,
/// rev `0`, func `1`) requires an AML evaluator in kernel mode; this updates
/// the scheduler CAS hint cleanly without forging firmware transitions.
pub fn set_x3d_mode_hint(mode: AmdX3dMode) {
    AMD_CPUFREQ_STATE.lock_save_irq().x3d_mode = mode;
}

/// Returns the latest [`AmdCpufreqSnapshot`].
pub fn snapshot() -> AmdCpufreqSnapshot {
    *AMD_CPUFREQ_STATE.lock_save_irq()
}

/// Formats the latest snapshot as deterministic key=value telemetry.
pub fn format_summary() -> String {
    let s = snapshot();
    format!(
        "amd={} fam=0x{:02x} model=0x{:02x} cppc={} enabled={} mode={} hfi_leaf={} zen6_epp={} x3d_mode={} prefcore_max={}\n",
        s.is_amd,
        s.family,
        s.model,
        s.cppc_supported,
        s.enabled,
        s.mode.as_str(),
        s.hfi_cpuid_present,
        s.zen6_hybrid_epp,
        s.x3d_mode.as_str(),
        s.cap1.map_or(0, |c| c.prefcore_ranking()),
    )
}
