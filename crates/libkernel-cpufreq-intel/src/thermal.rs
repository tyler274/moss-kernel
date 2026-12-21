//! Intel core/package thermal MSRs and Local APIC thermal LVT helpers.
//!
//! Register addresses and bit masks match Linux `v7.4`
//! `arch/x86/include/asm/msr-index.h`, `arch/x86/include/asm/apicdef.h`, and
//! `arch/x86/include/asm/irq_vectors.h`.

/// `MSR_IA32_THERM_CONTROL` — clock modulation control.
pub const MSR_IA32_THERM_CONTROL: u32 = 0x0000_019A;
/// `MSR_IA32_THERM_INTERRUPT` — per-core thermal interrupt enables.
pub const MSR_IA32_THERM_INTERRUPT: u32 = 0x0000_019B;
/// `MSR_IA32_THERM_STATUS` — per-core thermal status flags.
pub const MSR_IA32_THERM_STATUS: u32 = 0x0000_019C;
/// `MSR_IA32_PACKAGE_THERM_STATUS` — package-level thermal/HFI status flags.
pub const MSR_IA32_PACKAGE_THERM_STATUS: u32 = 0x0000_01B1;
/// `MSR_IA32_PACKAGE_THERM_INTERRUPT` — package-level thermal/HFI interrupt enables.
pub const MSR_IA32_PACKAGE_THERM_INTERRUPT: u32 = 0x0000_01B2;

/// `THERM_STATUS[0]`: PROCHOT / thermal throttle active.
pub const THERM_STATUS_PROCHOT: u64 = 1 << 0;
/// `THERM_STATUS[10]`: power limit notification active.
pub const THERM_STATUS_POWER_LIMIT: u64 = 1 << 10;

/// `PACKAGE_THERM_STATUS[0]`: package PROCHOT active.
pub const PACKAGE_THERM_STATUS_PROCHOT: u64 = 1 << 0;
/// `PACKAGE_THERM_STATUS[10]`: package power limit notification active.
pub const PACKAGE_THERM_STATUS_POWER_LIMIT: u64 = 1 << 10;
/// `PACKAGE_THERM_STATUS[25]`: dynamic power/thermal interface acknowledge.
pub const PACKAGE_THERM_STATUS_DPTI_ACK: u64 = 1 << 25;
/// `PACKAGE_THERM_STATUS[26]`: Hardware Feedback Interface table updated.
pub const PACKAGE_THERM_STATUS_HFI_UPDATED: u64 = 1 << 26;

/// `CPUID.6.EAX[6]`: Package Thermal Management (`PTS`) support.
pub const CPUID6_EAX_PTS: u32 = 1 << 6;
/// `CPUID.6.EAX[24]`: Dynamic Power/Thermal Interface (`DPTI`) support.
pub const CPUID6_EAX_DPTI: u32 = 1 << 24;
/// Write-0-to-clear package thermal status log bits gated by `CPUID.6.EAX[6]`.
pub const PACKAGE_THERM_PTS_CLEAR_MASK: u64 =
    (1 << 1) | (1 << 3) | (1 << 5) | (1 << 7) | (1 << 9) | (1 << 11);

/// Computes the package thermal clear-mask of supported write-0-to-clear log bits
/// from `CPUID.6.EAX` (matching Linux `v7.4` `thermal_intr_init_pkg_clear_mask`).
#[must_use]
pub const fn pkg_therm_supported_clear_mask(cpuid6_eax: u32) -> u64 {
    let mut mask = 0_u64;
    if (cpuid6_eax & CPUID6_EAX_PTS) != 0 {
        mask |= PACKAGE_THERM_PTS_CLEAR_MASK;
    }
    if (cpuid6_eax & (1 << 19)) != 0 {
        mask |= PACKAGE_THERM_STATUS_HFI_UPDATED;
    }
    if (cpuid6_eax & CPUID6_EAX_DPTI) != 0 {
        mask |= PACKAGE_THERM_STATUS_DPTI_ACK;
    }
    mask
}

/// Builds the exact value to write to `MSR_IA32_PACKAGE_THERM_STATUS` to clear
/// `bits_to_clear` without clobbering concurrent write-0-to-clear log bits.
#[must_use]
pub const fn pkg_therm_clear_value(supported_clear_mask: u64, bits_to_clear: u64) -> u64 {
    supported_clear_mask & !bits_to_clear
}

/// `PACKAGE_THERM_INTERRUPT[0]`: enable package high-temperature IRQ.
pub const PACKAGE_THERM_INT_HIGH_ENABLE: u64 = 1 << 0;
/// `PACKAGE_THERM_INTERRUPT[1]`: enable package low-temperature IRQ.
pub const PACKAGE_THERM_INT_LOW_ENABLE: u64 = 1 << 1;
/// `PACKAGE_THERM_INTERRUPT[24]`: enable package power-limit notification IRQ.
pub const PACKAGE_THERM_INT_PLN_ENABLE: u64 = 1 << 24;
/// `PACKAGE_THERM_INTERRUPT[25]`: enable package HFI update IRQ.
pub const PACKAGE_THERM_INT_HFI_ENABLE: u64 = 1 << 25;

/// xAPIC MMIO offset of the Local APIC thermal monitor LVT register (`APIC_LVTTHMR`).
pub const APIC_LVT_THERMAL_OFFSET: u32 = 0x0330;
/// x2APIC MSR address of the Local APIC thermal monitor LVT register.
pub const MSR_X2APIC_LVT_THERMAL: u32 = 0x0833;
/// Default Linux `THERMAL_APIC_VECTOR` (`0xFA`).
pub const THERMAL_APIC_VECTOR_DEFAULT: u8 = 0xFA;

/// LVT mask bit (`bit 16`).
pub const LVT_MASKED: u32 = 1 << 16;
/// LVT delivery-mode mask (`bits [10:8]`).
pub const LVT_DELIVERY_MODE_MASK: u32 = 0b111 << 8;
/// LVT delivery mode: Fixed (`000`).
pub const LVT_DELIVERY_FIXED: u32 = 0b000 << 8;
/// LVT delivery mode: SMI (`010`).
pub const LVT_DELIVERY_SMI: u32 = 0b010 << 8;
/// LVT delivery mode: NMI (`100`).
pub const LVT_DELIVERY_NMI: u32 = 0b100 << 8;

/// Decoded `MSR_IA32_PACKAGE_THERM_STATUS` (`0x1B1`) flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PackageThermStatus {
    /// Package thermal throttle active (`bit 0`).
    pub prochot: bool,
    /// Package power-limit notification active (`bit 10`).
    pub power_limit: bool,
    /// Dynamic platform thermal acknowledge (`bit 25`).
    pub dpti_ack: bool,
    /// Hardware Feedback Interface table updated (`bit 26`).
    pub hfi_updated: bool,
}

impl PackageThermStatus {
    /// Decodes an `MSR_IA32_PACKAGE_THERM_STATUS` MSR value.
    #[must_use]
    pub const fn from_msr(raw: u64) -> Self {
        Self {
            prochot: (raw & PACKAGE_THERM_STATUS_PROCHOT) != 0,
            power_limit: (raw & PACKAGE_THERM_STATUS_POWER_LIMIT) != 0,
            dpti_ack: (raw & PACKAGE_THERM_STATUS_DPTI_ACK) != 0,
            hfi_updated: (raw & PACKAGE_THERM_STATUS_HFI_UPDATED) != 0,
        }
    }

    /// Encodes status/clear flags back into `MSR_IA32_PACKAGE_THERM_STATUS`.
    #[must_use]
    pub const fn to_msr(self) -> u64 {
        let mut raw = 0_u64;
        if self.prochot {
            raw |= PACKAGE_THERM_STATUS_PROCHOT;
        }
        if self.power_limit {
            raw |= PACKAGE_THERM_STATUS_POWER_LIMIT;
        }
        if self.dpti_ack {
            raw |= PACKAGE_THERM_STATUS_DPTI_ACK;
        }
        if self.hfi_updated {
            raw |= PACKAGE_THERM_STATUS_HFI_UPDATED;
        }
        raw
    }
}

/// Decoded `MSR_IA32_PACKAGE_THERM_INTERRUPT` (`0x1B2`) enable flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PackageThermInterrupt {
    /// Enable high-temperature interrupt (`bit 0`).
    pub high_enable: bool,
    /// Enable low-temperature interrupt (`bit 1`).
    pub low_enable: bool,
    /// Enable power-limit notification interrupt (`bit 24`).
    pub pln_enable: bool,
    /// Enable HFI table-update interrupt (`bit 25`).
    pub hfi_enable: bool,
}

impl PackageThermInterrupt {
    /// Decodes an `MSR_IA32_PACKAGE_THERM_INTERRUPT` MSR value.
    #[must_use]
    pub const fn from_msr(raw: u64) -> Self {
        Self {
            high_enable: (raw & PACKAGE_THERM_INT_HIGH_ENABLE) != 0,
            low_enable: (raw & PACKAGE_THERM_INT_LOW_ENABLE) != 0,
            pln_enable: (raw & PACKAGE_THERM_INT_PLN_ENABLE) != 0,
            hfi_enable: (raw & PACKAGE_THERM_INT_HFI_ENABLE) != 0,
        }
    }

    /// Encodes enable flags back into `MSR_IA32_PACKAGE_THERM_INTERRUPT`.
    #[must_use]
    pub const fn to_msr(self) -> u64 {
        let mut raw = 0_u64;
        if self.high_enable {
            raw |= PACKAGE_THERM_INT_HIGH_ENABLE;
        }
        if self.low_enable {
            raw |= PACKAGE_THERM_INT_LOW_ENABLE;
        }
        if self.pln_enable {
            raw |= PACKAGE_THERM_INT_PLN_ENABLE;
        }
        if self.hfi_enable {
            raw |= PACKAGE_THERM_INT_HFI_ENABLE;
        }
        raw
    }
}

/// Decoded Local APIC thermal monitor LVT entry (`0x330` / MSR `0x833`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ThermalLvtEntry {
    /// Interrupt vector (`bits [7:0]`).
    pub vector: u8,
    /// Raw delivery mode bits (`bits [10:8]`).
    pub delivery_mode: u8,
    /// `true` when masked (`bit 16`).
    pub masked: bool,
}

impl ThermalLvtEntry {
    /// Creates a fixed-delivery thermal LVT entry.
    #[must_use]
    pub const fn fixed(vector: u8, masked: bool) -> Self {
        Self {
            vector,
            delivery_mode: 0,
            masked,
        }
    }

    /// Decodes a raw 32-bit thermal LVT register value.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        Self {
            vector: (raw & 0xFF) as u8,
            delivery_mode: ((raw & LVT_DELIVERY_MODE_MASK) >> 8) as u8,
            masked: (raw & LVT_MASKED) != 0,
        }
    }

    /// Encodes this entry into a 32-bit thermal LVT register value.
    #[must_use]
    pub const fn to_raw(self) -> u32 {
        (self.vector as u32)
            | (((self.delivery_mode & 0b111) as u32) << 8)
            | if self.masked { LVT_MASKED } else { 0 }
    }

    /// Returns a copy with `masked` forced to `true` when `is_rt_isolated` is set.
    #[must_use]
    pub const fn enforce_rt_isolation(self, is_rt_isolated: bool) -> Self {
        if is_rt_isolated {
            Self {
                masked: true,
                ..self
            }
        } else {
            self
        }
    }
}

/// Action recommended by [`classify_thermal_irq`] after reading package thermal status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ThermalIrqAction {
    /// `true` if `PACKAGE_THERM_STATUS_HFI_UPDATED` should be acknowledged and parsed.
    pub process_hfi_update: bool,
    /// `true` if thermal throttling or power-limit notification should be recorded.
    pub record_throttle_event: bool,
    /// Bit mask to write back to `MSR_IA32_PACKAGE_THERM_STATUS` to clear handled flags.
    pub clear_status_mask: u64,
}

/// Classifies a package thermal APIC interrupt from `MSR_IA32_PACKAGE_THERM_STATUS`.
#[must_use]
pub const fn classify_thermal_irq(status: PackageThermStatus) -> ThermalIrqAction {
    let clear_status_mask = if status.hfi_updated {
        PACKAGE_THERM_STATUS_HFI_UPDATED
    } else {
        0
    };
    ThermalIrqAction {
        process_hfi_update: status.hfi_updated,
        record_throttle_event: status.prochot || status.power_limit,
        clear_status_mask,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thermal_lvt_and_status_roundtrip() {
        let lvt = ThermalLvtEntry::fixed(THERMAL_APIC_VECTOR_DEFAULT, false);
        assert_eq!(ThermalLvtEntry::from_raw(lvt.to_raw()), lvt);
        let rt_lvt = lvt.enforce_rt_isolation(true);
        assert!(rt_lvt.masked);
        assert_eq!(rt_lvt.vector, THERMAL_APIC_VECTOR_DEFAULT);

        let pkg_int = PackageThermInterrupt {
            high_enable: true,
            low_enable: false,
            pln_enable: true,
            hfi_enable: true,
        };
        assert_eq!(PackageThermInterrupt::from_msr(pkg_int.to_msr()), pkg_int);

        let status = PackageThermStatus::from_msr(
            PACKAGE_THERM_STATUS_HFI_UPDATED | PACKAGE_THERM_STATUS_PROCHOT,
        );
        let action = classify_thermal_irq(status);
        assert!(action.process_hfi_update);
        assert!(action.record_throttle_event);
        assert_eq!(action.clear_status_mask, PACKAGE_THERM_STATUS_HFI_UPDATED);

        let supported =
            pkg_therm_supported_clear_mask(CPUID6_EAX_PTS | (1 << 19) | CPUID6_EAX_DPTI);
        assert_eq!(
            pkg_therm_clear_value(supported, PACKAGE_THERM_STATUS_HFI_UPDATED),
            PACKAGE_THERM_PTS_CLEAR_MASK | PACKAGE_THERM_STATUS_DPTI_ACK
        );
    }
}
