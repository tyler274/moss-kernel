//! Intel Hardware P-States (`HWP`) MSR encoders, decoders, and feature parsing.
//!
//! Register addresses and bit layouts match Intel SDM Vol. 3B §15.4 and Linux
//! `v7.4` `arch/x86/include/asm/msr-index.h` and `drivers/cpufreq/intel_pstate.c`.

/// CPUID leaf for Intel thermal and power management features.
pub const CPUID_THERMAL_POWER_LEAF: u32 = 0x06;

/// `MSR_PPERF` — productive performance count.
pub const MSR_PPERF: u32 = 0x0000_064E;
/// `MSR_PERF_LIMIT_REASONS` — performance limit reason status.
pub const MSR_PERF_LIMIT_REASONS: u32 = 0x0000_064F;
/// `MSR_PM_ENABLE` — enables Intel HWP mode (`bit 0`).
pub const MSR_PM_ENABLE: u32 = 0x0000_0770;
/// `MSR_HWP_CAPABILITIES` — hardware performance range capabilities.
pub const MSR_HWP_CAPABILITIES: u32 = 0x0000_0771;
/// `MSR_HWP_REQUEST_PKG` — package-level HWP performance request.
pub const MSR_HWP_REQUEST_PKG: u32 = 0x0000_0772;
/// `MSR_HWP_INTERRUPT` — HWP interrupt enable bits.
pub const MSR_HWP_INTERRUPT: u32 = 0x0000_0773;
/// `MSR_HWP_REQUEST` — logical-processor HWP performance request.
pub const MSR_HWP_REQUEST: u32 = 0x0000_0774;
/// `MSR_HWP_STATUS` — HWP status notification bits.
pub const MSR_HWP_STATUS: u32 = 0x0000_0777;
/// `MSR_IA32_ENERGY_PERF_BIAS` — legacy energy-performance bias hint (`0..=15`).
pub const MSR_IA32_ENERGY_PERF_BIAS: u32 = 0x0000_01B0;

/// `MSR_PM_ENABLE` bit 0: HWP enabled.
pub const PM_ENABLE_HWP: u64 = 1 << 0;

/// `CPUID.6.EAX[7]`: HWP base support.
pub const CPUID6_EAX_HWP: u32 = 1 << 7;
/// `CPUID.6.EAX[8]`: HWP notification interrupt support.
pub const CPUID6_EAX_HWP_NOTIFY: u32 = 1 << 8;
/// `CPUID.6.EAX[9]`: HWP activity window support.
pub const CPUID6_EAX_HWP_ACT_WINDOW: u32 = 1 << 9;
/// `CPUID.6.EAX[10]`: HWP Energy Performance Preference (`EPP`) support.
pub const CPUID6_EAX_HWP_EPP: u32 = 1 << 10;
/// `CPUID.6.EAX[11]`: HWP package-level request support.
pub const CPUID6_EAX_HWP_PKG_REQ: u32 = 1 << 11;
/// `CPUID.6.EAX[15]`: HWP highest-performance change notification support.
pub const CPUID6_EAX_HWP_HIGHEST_PERF_CHANGE: u32 = 1 << 15;
/// `CPUID.6.EAX[19]`: Hardware Feedback Interface (`HFI`) support.
pub const CPUID6_EAX_HFI: u32 = 1 << 19;

/// `IA32_HWP_REQUEST` EPP value: maximum performance (`0x00`).
pub const HWP_EPP_PERFORMANCE: u8 = 0x00;
/// `IA32_HWP_REQUEST` EPP value: balance performance (`0x80`).
pub const HWP_EPP_BALANCE_PERFORMANCE: u8 = 0x80;
/// `IA32_HWP_REQUEST` EPP value: balance power save (`0xC0`).
pub const HWP_EPP_BALANCE_POWERSAVE: u8 = 0xC0;
/// `IA32_HWP_REQUEST` EPP value: maximum power save (`0xFF`).
pub const HWP_EPP_POWERSAVE: u8 = 0xFF;

/// Valid 10-bit mask for `IA32_HWP_REQUEST[41:32]` activity window
/// (`7`-bit mantissa in `[6:0]` plus `3`-bit exponent in `[9:7]`).
pub const HWP_ACTIVITY_WINDOW_MASK: u16 = 0x03FF;

/// Bit 42 of `IA32_HWP_REQUEST`: delegate control to `IA32_HWP_REQUEST_PKG`.
pub const HWP_PACKAGE_CONTROL_BIT: u64 = 1 << 42;

/// `IA32_HWP_STATUS[0]`: guaranteed performance changed.
pub const HWP_STATUS_GUARANTEED_CHANGE: u64 = 1 << 0;
/// `IA32_HWP_STATUS[2]`: excursion to minimum performance occurred.
pub const HWP_STATUS_EXCURSION_TO_MINIMUM: u64 = 1 << 2;

/// `IA32_HWP_INTERRUPT[0]`: enable guaranteed-performance-change IRQ.
pub const HWP_INT_CHANGE_TO_GUARANTEED: u64 = 1 << 0;
/// `IA32_HWP_INTERRUPT[1]`: enable excursion-to-minimum IRQ.
pub const HWP_INT_EXCURSION_TO_MINIMUM: u64 = 1 << 1;

/// Errors returned when validating or encoding HWP parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HwpError {
    /// `min_perf` exceeds `max_perf`.
    MinExceedsMax,
    /// Requested `min_perf` or `max_perf` lies outside `[caps.lowest, caps.highest]`.
    OutOfCapabilityRange,
    /// Non-zero `desired_perf` lies outside `[min_perf, max_perf]`.
    DesiredOutOfBounds,
    /// `activity_window` exceeds the 10-bit architectural field (`0x3FF`).
    InvalidActivityWindow,
    /// Legacy `IA32_ENERGY_PERF_BIAS` value exceeds `15`.
    InvalidEpb,
}

/// Decoded `CPUID.6.EAX` HWP and HFI capability flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HwpFeatures {
    /// Base HWP support (`bit 7`).
    pub base: bool,
    /// HWP notifications (`bit 8`).
    pub notifications: bool,
    /// HWP activity window (`bit 9`).
    pub activity_window: bool,
    /// HWP Energy Performance Preference (`bit 10`).
    pub epp: bool,
    /// HWP package-level request (`bit 11`).
    pub package_req: bool,
    /// HWP highest-performance change notifications (`bit 15`).
    pub highest_perf_change: bool,
    /// Hardware Feedback Interface (`bit 19`).
    pub hfi: bool,
}

impl HwpFeatures {
    /// Decodes HWP/HFI feature bits from `CPUID.6.EAX`.
    #[must_use]
    pub const fn from_cpuid6_eax(eax: u32) -> Self {
        Self {
            base: (eax & CPUID6_EAX_HWP) != 0,
            notifications: (eax & CPUID6_EAX_HWP_NOTIFY) != 0,
            activity_window: (eax & CPUID6_EAX_HWP_ACT_WINDOW) != 0,
            epp: (eax & CPUID6_EAX_HWP_EPP) != 0,
            package_req: (eax & CPUID6_EAX_HWP_PKG_REQ) != 0,
            highest_perf_change: (eax & CPUID6_EAX_HWP_HIGHEST_PERF_CHANGE) != 0,
            hfi: (eax & CPUID6_EAX_HFI) != 0,
        }
    }
}

/// Decoded `IA32_HWP_CAPABILITIES` (`0x771`) register value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HwpCapabilities {
    /// Highest performance level (`bits [7:0]`).
    pub highest: u8,
    /// Guaranteed performance level (`bits [15:8]`).
    pub guaranteed: u8,
    /// Most efficient performance level (`bits [23:16]`).
    pub most_efficient: u8,
    /// Lowest performance level (`bits [31:24]`).
    pub lowest: u8,
}

impl HwpCapabilities {
    /// Decodes an `IA32_HWP_CAPABILITIES` MSR value.
    #[must_use]
    pub const fn from_msr(raw: u64) -> Self {
        Self {
            highest: (raw & 0xFF) as u8,
            guaranteed: ((raw >> 8) & 0xFF) as u8,
            most_efficient: ((raw >> 16) & 0xFF) as u8,
            lowest: ((raw >> 24) & 0xFF) as u8,
        }
    }

    /// Encodes capabilities back into the `IA32_HWP_CAPABILITIES` MSR layout.
    #[must_use]
    pub const fn to_msr(self) -> u64 {
        (self.highest as u64)
            | ((self.guaranteed as u64) << 8)
            | ((self.most_efficient as u64) << 16)
            | ((self.lowest as u64) << 24)
    }
}

/// Decoded/encoded `IA32_HWP_REQUEST` (`0x774`) register value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HwpRequest {
    /// Minimum performance level (`bits [7:0]`).
    pub min_perf: u8,
    /// Maximum performance level (`bits [15:8]`).
    pub max_perf: u8,
    /// Desired performance level (`bits [23:16]`; `0` lets hardware choose).
    pub desired_perf: u8,
    /// Energy Performance Preference (`bits [31:24]`; lower favors performance).
    pub epp: u8,
    /// Activity window (`bits [41:32]`; `0` lets hardware choose).
    pub activity_window: u16,
    /// Package control delegation bit (`bit 42`).
    pub package_control: bool,
}

impl HwpRequest {
    /// Decodes an `IA32_HWP_REQUEST` MSR value.
    #[must_use]
    pub const fn from_msr(raw: u64) -> Self {
        Self {
            min_perf: (raw & 0xFF) as u8,
            max_perf: ((raw >> 8) & 0xFF) as u8,
            desired_perf: ((raw >> 16) & 0xFF) as u8,
            epp: ((raw >> 24) & 0xFF) as u8,
            activity_window: ((raw >> 32) as u16) & HWP_ACTIVITY_WINDOW_MASK,
            package_control: (raw & HWP_PACKAGE_CONTROL_BIT) != 0,
        }
    }

    /// Encodes this request into the `IA32_HWP_REQUEST` MSR layout.
    #[must_use]
    pub const fn to_msr(self) -> u64 {
        let mut raw = (self.min_perf as u64)
            | ((self.max_perf as u64) << 8)
            | ((self.desired_perf as u64) << 16)
            | ((self.epp as u64) << 24)
            | (((self.activity_window & HWP_ACTIVITY_WINDOW_MASK) as u64) << 32);
        if self.package_control {
            raw |= HWP_PACKAGE_CONTROL_BIT;
        }
        raw
    }

    /// Encodes this request after validating `activity_window`.
    pub const fn try_to_msr(self) -> Result<u64, HwpError> {
        if self.activity_window > HWP_ACTIVITY_WINDOW_MASK {
            return Err(HwpError::InvalidActivityWindow);
        }
        Ok(self.to_msr())
    }

    /// Validates this request against hardware `caps` (fail-closed).
    pub const fn validate_against(self, caps: HwpCapabilities) -> Result<(), HwpError> {
        if self.activity_window > HWP_ACTIVITY_WINDOW_MASK {
            return Err(HwpError::InvalidActivityWindow);
        }
        if self.min_perf > self.max_perf {
            return Err(HwpError::MinExceedsMax);
        }
        if self.min_perf < caps.lowest || self.max_perf > caps.highest {
            return Err(HwpError::OutOfCapabilityRange);
        }
        if self.desired_perf != 0
            && (self.desired_perf < self.min_perf || self.desired_perf > self.max_perf)
        {
            return Err(HwpError::DesiredOutOfBounds);
        }
        Ok(())
    }

    /// Builds a fixed-OPP request pinned at `perf` (used for hard-RT isolation).
    #[must_use]
    pub const fn pinned_perf(perf: u8, epp: u8) -> Self {
        Self {
            min_perf: perf,
            max_perf: perf,
            desired_perf: perf,
            epp,
            activity_window: 0,
            package_control: false,
        }
    }
}

/// Decoded `IA32_HWP_STATUS` (`0x777`) register flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HwpStatus {
    /// Guaranteed performance level changed (`bit 0`).
    pub guaranteed_change: bool,
    /// Excursion to minimum performance occurred (`bit 2`).
    pub excursion_to_minimum: bool,
}

impl HwpStatus {
    /// Decodes an `IA32_HWP_STATUS` MSR value.
    #[must_use]
    pub const fn from_msr(raw: u64) -> Self {
        Self {
            guaranteed_change: (raw & HWP_STATUS_GUARANTEED_CHANGE) != 0,
            excursion_to_minimum: (raw & HWP_STATUS_EXCURSION_TO_MINIMUM) != 0,
        }
    }

    /// Encodes clear/status bits into `IA32_HWP_STATUS`.
    #[must_use]
    pub const fn to_msr(self) -> u64 {
        let mut raw = 0_u64;
        if self.guaranteed_change {
            raw |= HWP_STATUS_GUARANTEED_CHANGE;
        }
        if self.excursion_to_minimum {
            raw |= HWP_STATUS_EXCURSION_TO_MINIMUM;
        }
        raw
    }
}

/// Decoded `IA32_HWP_INTERRUPT` (`0x773`) enable bits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HwpInterrupt {
    /// Enable interrupt on guaranteed performance change (`bit 0`).
    pub change_to_guaranteed: bool,
    /// Enable interrupt on excursion to minimum performance (`bit 1`).
    pub excursion_to_minimum: bool,
}

impl HwpInterrupt {
    /// Decodes an `IA32_HWP_INTERRUPT` MSR value.
    #[must_use]
    pub const fn from_msr(raw: u64) -> Self {
        Self {
            change_to_guaranteed: (raw & HWP_INT_CHANGE_TO_GUARANTEED) != 0,
            excursion_to_minimum: (raw & HWP_INT_EXCURSION_TO_MINIMUM) != 0,
        }
    }

    /// Encodes interrupt enable bits into `IA32_HWP_INTERRUPT`.
    #[must_use]
    pub const fn to_msr(self) -> u64 {
        let mut raw = 0_u64;
        if self.change_to_guaranteed {
            raw |= HWP_INT_CHANGE_TO_GUARANTEED;
        }
        if self.excursion_to_minimum {
            raw |= HWP_INT_EXCURSION_TO_MINIMUM;
        }
        raw
    }
}

/// Validates and encodes a legacy `IA32_ENERGY_PERF_BIAS` value (`0..=15`).
pub const fn encode_epb(bias: u8) -> Result<u64, HwpError> {
    if bias > 15 {
        return Err(HwpError::InvalidEpb);
    }
    Ok(bias as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hwp_features_and_msrs_roundtrip() {
        let eax = CPUID6_EAX_HWP | CPUID6_EAX_HWP_EPP | CPUID6_EAX_HWP_PKG_REQ | CPUID6_EAX_HFI;
        let feats = HwpFeatures::from_cpuid6_eax(eax);
        assert!(feats.base);
        assert!(feats.epp);
        assert!(feats.package_req);
        assert!(feats.hfi);
        assert!(!feats.notifications);
        assert!(!feats.activity_window);

        let caps = HwpCapabilities {
            highest: 60,
            guaranteed: 42,
            most_efficient: 18,
            lowest: 8,
        };
        assert_eq!(HwpCapabilities::from_msr(caps.to_msr()), caps);

        let req = HwpRequest {
            min_perf: 12,
            max_perf: 55,
            desired_perf: 40,
            epp: HWP_EPP_BALANCE_PERFORMANCE,
            activity_window: 0x0155,
            package_control: true,
        };
        assert!(req.validate_against(caps).is_ok());
        assert_eq!(HwpRequest::from_msr(req.to_msr()), req);
        assert_eq!(req.try_to_msr(), Ok(req.to_msr()));

        let bad_aw = HwpRequest {
            activity_window: 0x0400,
            ..req
        };
        assert_eq!(bad_aw.try_to_msr(), Err(HwpError::InvalidActivityWindow));
        assert_eq!(
            bad_aw.validate_against(caps),
            Err(HwpError::InvalidActivityWindow)
        );
        assert_eq!(encode_epb(15), Ok(15));
        assert_eq!(encode_epb(16), Err(HwpError::InvalidEpb));
    }

    #[test]
    fn hwp_request_validation_rejects_invalid_ranges() {
        let caps = HwpCapabilities {
            highest: 50,
            guaranteed: 30,
            most_efficient: 15,
            lowest: 10,
        };
        assert_eq!(
            HwpRequest {
                min_perf: 30,
                max_perf: 20,
                ..HwpRequest::default()
            }
            .validate_against(caps),
            Err(HwpError::MinExceedsMax)
        );
        assert_eq!(
            HwpRequest {
                min_perf: 5,
                max_perf: 40,
                ..HwpRequest::default()
            }
            .validate_against(caps),
            Err(HwpError::OutOfCapabilityRange)
        );
        assert_eq!(
            HwpRequest {
                min_perf: 10,
                max_perf: 40,
                desired_perf: 45,
                ..HwpRequest::default()
            }
            .validate_against(caps),
            Err(HwpError::DesiredOutOfBounds)
        );
        let pinned = HwpRequest::pinned_perf(30, HWP_EPP_PERFORMANCE);
        assert!(pinned.validate_against(caps).is_ok());
    }
}
