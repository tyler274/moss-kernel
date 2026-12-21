//! Intel HWP, ITMT, Thread Director HFI, and thermal APIC IRQ kernel adapter.
//!
//! All register encoding, validation, bounds checking, and lock-free snapshot
//! logic lives in the pure-safe `#![forbid(unsafe_code)]` crate
//! `libkernel_cpufreq_intel`. This module performs only the minimal ring-0
//! `CPUID` and `rdmsr`/`wrmsr` accesses.

use libkernel_cpufreq_intel::{
    hfi::{
        HW_FEEDBACK_CONFIG_HFI_ENABLE_BIT, HfiFeatures, MSR_IA32_HW_FEEDBACK_CONFIG,
        MSR_IA32_HW_FEEDBACK_PTR, encode_hw_feedback_ptr,
    },
    hwp::{
        CPUID_THERMAL_POWER_LEAF, HwpCapabilities, HwpFeatures, HwpRequest, MSR_HWP_CAPABILITIES,
        MSR_HWP_REQUEST, MSR_PM_ENABLE, PM_ENABLE_HWP,
    },
    snapshot::HfiDoubleBuffer,
    thermal::{
        MSR_IA32_PACKAGE_THERM_INTERRUPT, MSR_IA32_PACKAGE_THERM_STATUS,
        PACKAGE_THERM_INT_HFI_ENABLE, PackageThermInterrupt, PackageThermStatus,
        THERMAL_APIC_VECTOR_DEFAULT, ThermalIrqAction, ThermalLvtEntry, classify_thermal_irq,
        pkg_therm_clear_value, pkg_therm_supported_clear_mask,
    },
};

use crate::arch::x86_64::cpu_ops::{cpuid, rdmsr, wrmsr};

/// Maximum logical CPUs tracked in the global lock-free HFI snapshot buffer.
pub const MAX_HFI_CPUS: usize = 64;

/// Global double-buffered HFI snapshot readable lock-free by the scheduler.
static GLOBAL_HFI_SNAPSHOT: HfiDoubleBuffer<MAX_HFI_CPUS> = HfiDoubleBuffer::new();

/// Returns a reference to the global lock-free HFI snapshot buffer.
#[inline]
pub fn global_hfi_snapshot() -> &'static HfiDoubleBuffer<MAX_HFI_CPUS> {
    &GLOBAL_HFI_SNAPSHOT
}

/// Probes Intel HWP and HFI capabilities from `CPUID.6.EAX`.
#[inline]
pub fn probe_hwp_features() -> HwpFeatures {
    let leaf = cpuid(CPUID_THERMAL_POWER_LEAF, 0);
    HwpFeatures::from_cpuid6_eax(leaf.eax)
}

/// Probes Intel HFI table features from `CPUID.6.EAX`/`EDX`.
///
/// Returns `None` when HFI is absent or lacks mandatory performance reporting.
#[inline]
pub fn probe_hfi_features() -> Option<HfiFeatures> {
    if !probe_hwp_features().hfi {
        return None;
    }
    let leaf = cpuid(CPUID_THERMAL_POWER_LEAF, 0);
    HfiFeatures::from_cpuid6_edx(leaf.edx).ok()
}

/// Reads `IA32_HWP_CAPABILITIES` (`0x771`) if base HWP is supported.
pub fn read_hwp_capabilities() -> Option<HwpCapabilities> {
    if !probe_hwp_features().base {
        return None;
    }
    // SAFETY: `CPUID.6.EAX[7]` confirmed architectural HWP support on this CPU.
    let raw = unsafe { rdmsr(MSR_HWP_CAPABILITIES) };
    Some(HwpCapabilities::from_msr(raw))
}

/// Enables Intel HWP via `IA32_PM_ENABLE` (`0x770`) if supported by `CPUID.6`.
///
/// Returns `true` if HWP is enabled on return.
pub fn enable_hwp() -> bool {
    if !probe_hwp_features().base {
        return false;
    }
    // SAFETY: `CPUID.6.EAX[7]` confirmed `IA32_PM_ENABLE` exists on this CPU.
    let cur = unsafe { rdmsr(MSR_PM_ENABLE) };
    if (cur & PM_ENABLE_HWP) == 0 {
        // SAFETY: Setting bit 0 enables architectural HWP mode in ring 0.
        unsafe { wrmsr(MSR_PM_ENABLE, cur | PM_ENABLE_HWP) };
    }
    true
}

/// Validates and writes `IA32_HWP_REQUEST` (`0x774`) against hardware caps.
///
/// Returns `false` if HWP is unavailable or validation fails (fail-closed).
pub fn write_hwp_request(req: HwpRequest) -> bool {
    let Some(caps) = read_hwp_capabilities() else {
        return false;
    };
    if req.validate_against(caps).is_err() {
        return false;
    }
    let Ok(raw) = req.try_to_msr() else {
        return false;
    };
    // SAFETY: `read_hwp_capabilities()` confirmed HWP support and `req` passed
    // capability-range and activity-window validation.
    unsafe { wrmsr(MSR_HWP_REQUEST, raw) };
    true
}

/// Programs `MSR_IA32_HW_FEEDBACK_PTR` (`0x17D0`) and optionally enables HFI.
///
/// Returns `false` if HFI is unsupported or `table_phys_addr` is invalid/unaligned.
pub fn configure_hfi_table(table_phys_addr: u64, enable: bool) -> bool {
    if probe_hfi_features().is_none() {
        return false;
    }
    let Ok(ptr_val) = encode_hw_feedback_ptr(table_phys_addr, enable) else {
        return false;
    };
    // SAFETY: `probe_hfi_features()` confirmed HFI support and
    // `encode_hw_feedback_ptr()` verified non-zero 4 KiB alignment.
    unsafe {
        wrmsr(MSR_IA32_HW_FEEDBACK_PTR, ptr_val);
        let cfg = rdmsr(MSR_IA32_HW_FEEDBACK_CONFIG);
        let next = if enable {
            cfg | HW_FEEDBACK_CONFIG_HFI_ENABLE_BIT
        } else {
            cfg & !HW_FEEDBACK_CONFIG_HFI_ENABLE_BIT
        };
        wrmsr(MSR_IA32_HW_FEEDBACK_CONFIG, next);
    }
    true
}

/// Reads `MSR_IA32_PACKAGE_THERM_STATUS` (`0x1B1`) when HFI is present.
pub fn read_package_therm_status() -> Option<PackageThermStatus> {
    probe_hfi_features()?;
    // SAFETY: HFI-capable CPUs implement architectural `IA32_PACKAGE_THERM_STATUS`.
    let raw = unsafe { rdmsr(MSR_IA32_PACKAGE_THERM_STATUS) };
    Some(PackageThermStatus::from_msr(raw))
}

/// Enables or disables the package HFI update interrupt (`MSR_IA32_PACKAGE_THERM_INTERRUPT[25]`).
pub fn configure_package_therm_hfi_irq(enable: bool) -> bool {
    if probe_hfi_features().is_none() {
        return false;
    }
    // SAFETY: HFI-capable CPUs implement architectural `IA32_PACKAGE_THERM_INTERRUPT`.
    unsafe {
        let cur = rdmsr(MSR_IA32_PACKAGE_THERM_INTERRUPT);
        let next = if enable {
            cur | PACKAGE_THERM_INT_HFI_ENABLE
        } else {
            cur & !PACKAGE_THERM_INT_HFI_ENABLE
        };
        // Preserve existing thermal enables while toggling only HFI.
        let _decoded = PackageThermInterrupt::from_msr(next);
        wrmsr(MSR_IA32_PACKAGE_THERM_INTERRUPT, next);
    }
    true
}

/// Handles a package thermal APIC interrupt by classifying and acknowledging
/// `PACKAGE_THERM_STATUS_HFI_UPDATED`.
///
/// Callers on `Moss-RT` isolated CPUs must mask the thermal LVT via
/// [`encode_thermal_lvt`] with `is_rt_isolated = true`.
pub fn handle_package_thermal_irq() -> Option<ThermalIrqAction> {
    let leaf = cpuid(CPUID_THERMAL_POWER_LEAF, 0);
    if !HwpFeatures::from_cpuid6_eax(leaf.eax).hfi {
        return None;
    }
    // SAFETY: HFI-capable CPUs implement architectural `IA32_PACKAGE_THERM_STATUS`.
    let status = PackageThermStatus::from_msr(unsafe { rdmsr(MSR_IA32_PACKAGE_THERM_STATUS) });
    let action = classify_thermal_irq(status);
    if action.clear_status_mask != 0 {
        let clear_val = pkg_therm_clear_value(
            pkg_therm_supported_clear_mask(leaf.eax),
            action.clear_status_mask,
        );
        // SAFETY: Writing `1` to unrelated RW/0C log bits and `0` to
        // `action.clear_status_mask` clears only the handled event without an RMW race.
        unsafe {
            wrmsr(MSR_IA32_PACKAGE_THERM_STATUS, clear_val);
        }
    }
    Some(action)
}

/// Encodes a fixed-delivery Local APIC thermal LVT register value, forcibly
/// masking it on hard-RT isolated CPUs.
#[inline]
pub const fn encode_thermal_lvt(vector: u8, masked: bool, is_rt_isolated: bool) -> u32 {
    ThermalLvtEntry::fixed(vector, masked)
        .enforce_rt_isolation(is_rt_isolated)
        .to_raw()
}

/// Returns the default encoded thermal LVT entry using Linux `THERMAL_APIC_VECTOR` (`0xFA`).
#[inline]
pub const fn default_thermal_lvt(is_rt_isolated: bool) -> u32 {
    encode_thermal_lvt(THERMAL_APIC_VECTOR_DEFAULT, false, is_rt_isolated)
}
