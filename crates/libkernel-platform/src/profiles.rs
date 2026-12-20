//! Cyrene platform device profile table (`MSFT0101` fTPM, AMD PSP/CCP, FCH
//! SMBus, `k10temp`, and `spd5118` DIMM sensors).

use crate::ftpm_crb::FTPM_ACPI_HID;
use crate::hwmon::AMD_K10TEMP_ZEN5_DEVICE_ID;
use crate::psp_ccp::{AMD_PSP_CCP_DEVICE_ID, AMD_VENDOR_ID};
use crate::smbus_tco::AMD_FCH_SMBUS_DEVICE_ID;

/// PCI device role for Cyrene platform hardware.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlatformRole {
    /// AMD PSP/CCP cryptographic & firmware mailbox controller.
    PspCcp,
    /// AMD FCH SMBus controller (`i2c_piix4` / `sp5100_tco`).
    FchSmbus,
    /// AMD Zen 5 NB/DF thermal sensor (`k10temp`).
    K10Temp,
}

/// Known Cyrene platform PCI device entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlatformPciEntry {
    /// PCI vendor ID.
    pub vendor_id: u16,
    /// PCI device ID.
    pub device_id: u16,
    /// Logical platform role.
    pub role: PlatformRole,
    /// Human-readable device name.
    pub name: &'static str,
}

/// Cyrene platform PCI device table.
pub const CYRENE_PLATFORM_PCI_DEVICES: &[PlatformPciEntry] = &[
    PlatformPciEntry {
        vendor_id: AMD_VENDOR_ID,
        device_id: AMD_PSP_CCP_DEVICE_ID,
        role: PlatformRole::PspCcp,
        name: "AMD Zen 5 PSP/CCP",
    },
    PlatformPciEntry {
        vendor_id: AMD_VENDOR_ID,
        device_id: AMD_FCH_SMBUS_DEVICE_ID,
        role: PlatformRole::FchSmbus,
        name: "AMD FCH SMBus (i2c_piix4 / sp5100_tco)",
    },
    PlatformPciEntry {
        vendor_id: AMD_VENDOR_ID,
        device_id: AMD_K10TEMP_ZEN5_DEVICE_ID,
        role: PlatformRole::K10Temp,
        name: "AMD Zen 5 k10temp",
    },
];

/// Default SMBus 7-bit addresses probed for DDR5 `spd5118` DIMM sensors.
pub const CYRENE_SPD5118_ADDRS: &[u8] = &[0x50, 0x51, 0x52, 0x53];

/// Expected ACPI HID for firmware TPM 2.0 CRB.
pub const CYRENE_FTPM_ACPI_HID: &str = FTPM_ACPI_HID;

/// Looks up a Cyrene platform PCI device by `(vendor_id, device_id)`.
#[inline]
pub fn lookup_cyrene_platform_pci(
    vendor_id: u16,
    device_id: u16,
) -> Option<&'static PlatformPciEntry> {
    let mut i = 0;
    while i < CYRENE_PLATFORM_PCI_DEVICES.len() {
        let entry = &CYRENE_PLATFORM_PCI_DEVICES[i];
        if entry.vendor_id == vendor_id && entry.device_id == device_id {
            return Some(entry);
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cyrene_platform_profiles_present() {
        assert_eq!(
            lookup_cyrene_platform_pci(0x1022, 0x1649).unwrap().role,
            PlatformRole::PspCcp
        );
        assert_eq!(
            lookup_cyrene_platform_pci(0x1022, 0x790b).unwrap().role,
            PlatformRole::FchSmbus
        );
        assert_eq!(
            lookup_cyrene_platform_pci(0x1022, 0x14e3).unwrap().role,
            PlatformRole::K10Temp
        );
        assert!(lookup_cyrene_platform_pci(0x1234, 0x5678).is_none());
        assert_eq!(CYRENE_FTPM_ACPI_HID, "MSFT0101");
        assert_eq!(CYRENE_SPD5118_ADDRS, &[0x50, 0x51, 0x52, 0x53]);
    }
}
