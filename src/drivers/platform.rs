#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports)]

//! ACPI fTPM 2.0 (`TPM2` / `MSFT0101` CRB) and AMD FCH SMBus / thermal sensor
//! discovery probes (`M6.8f` / `DAB-221` / `DAB-249`).
//!
//! Built entirely without `unsafe` on top of [`libkernel_platform`] and
//! [`crate::arch::x86_64::acpi::tables`]. Stays gracefully dormant when the
//! host platform exposes no matching ACPI `TPM2` table or AMD FCH SMBus /
//! `k10temp` / `PSP/CCP` PCIe functions.

pub use libkernel_platform::*;

#[cfg(target_arch = "x86_64")]
mod live {
    use alloc::{format, string::String, vec::Vec};

    use libkernel::pci::PciBdf;
    use libkernel_platform::{
        CYRENE_SPD5118_ADDRS, FTPM_ACPI_HID, PlatformRole, lookup_cyrene_platform_pci,
    };
    use log::{debug, info};

    use crate::{arch::x86_64::acpi, drivers::pci, sync::SpinLock};

    /// Discovered ACPI `TPM2` / fTPM 2.0 CRB platform descriptor.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct FtpmDiscovery {
        pub acpi_hid: &'static str,
        pub platform_class: u16,
        pub control_area_addr: u64,
        pub start_method: u32,
        pub is_crb: bool,
        pub log_area_min_length: Option<u32>,
        pub log_area_start_addr: Option<u64>,
    }

    /// Discovered AMD FCH SMBus, `PSP/CCP`, or Zen 5 `k10temp` PCIe sensor device.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct PlatformSensorDevice {
        pub bdf: PciBdf,
        pub vendor_id: u16,
        pub device_id: u16,
        pub role: PlatformRole,
        pub memory_space_enabled: bool,
    }

    /// Complete snapshot returned by [`probe_platform_sensors`].
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PlatformProbeSnapshot {
        pub ftpm: Option<FtpmDiscovery>,
        pub smbus_present: bool,
        pub psp_ccp_present: bool,
        pub k10temp_present: bool,
        pub expected_spd5118_addrs: &'static [u8],
        pub devices: Vec<PlatformSensorDevice>,
    }

    impl PlatformProbeSnapshot {
        const fn empty() -> Self {
            Self {
                ftpm: None,
                smbus_present: false,
                psp_ccp_present: false,
                k10temp_present: false,
                expected_spd5118_addrs: CYRENE_SPD5118_ADDRS,
                devices: Vec::new(),
            }
        }
    }

    static PLATFORM_SNAPSHOT: SpinLock<Option<PlatformProbeSnapshot>> = SpinLock::new(None);

    /// Probes ACPI `TPM2` fTPM 2.0 metadata and Cyrene platform PCIe functions
    /// (AMD FCH SMBus `1022:790b`, PSP/CCP `1022:1649`, Zen 5 `k10temp`
    /// `1022:14e3`).
    ///
    /// Performs read-only discovery only; never writes MMIO or enables DMA.
    pub fn probe_platform_sensors() -> PlatformProbeSnapshot {
        let acpi_tables = acpi::tables();
        let ftpm = if acpi_tables.tpm2.present && acpi_tables.tpm2.control_area_addr != 0 {
            let t = acpi_tables.tpm2;
            let is_crb = matches!(t.start_method, 7 | 8);
            info!(
                "platform: detected ACPI TPM2 ({FTPM_ACPI_HID}) ctrl_area=0x{:x} start_method={} crb={is_crb} log_len={:?}",
                t.control_area_addr, t.start_method, t.log_area_min_length
            );
            Some(FtpmDiscovery {
                acpi_hid: FTPM_ACPI_HID,
                platform_class: t.platform_class,
                control_area_addr: t.control_area_addr,
                start_method: t.start_method,
                is_crb,
                log_area_min_length: t.log_area_min_length,
                log_area_start_addr: t.log_area_start_addr,
            })
        } else {
            debug!("platform: no ACPI TPM2 table present; fTPM probe dormant");
            None
        };

        let mut devices = Vec::new();
        let mut smbus_present = false;
        let mut psp_ccp_present = false;
        let mut k10temp_present = false;

        for dev in pci::devices() {
            if let Some(entry) = lookup_cyrene_platform_pci(dev.vendor_id, dev.device_id) {
                match entry.role {
                    PlatformRole::FchSmbus => smbus_present = true,
                    PlatformRole::PspCcp => psp_ccp_present = true,
                    PlatformRole::K10Temp => k10temp_present = true,
                }
                let memory_space_enabled = pci::memory_space_enabled(dev.bdf);
                info!(
                    "platform: detected {} ({:?}) {:04x}:{:04x} at {:04x}:{:02x}:{:02x}.{} mem_en={memory_space_enabled}",
                    entry.name,
                    entry.role,
                    dev.vendor_id,
                    dev.device_id,
                    dev.bdf.segment,
                    dev.bdf.bus,
                    dev.bdf.device,
                    dev.bdf.function,
                );
                devices.push(PlatformSensorDevice {
                    bdf: dev.bdf,
                    vendor_id: dev.vendor_id,
                    device_id: dev.device_id,
                    role: entry.role,
                    memory_space_enabled,
                });
            }
        }

        if devices.is_empty() {
            debug!(
                "platform: no AMD FCH SMBus/PSP/k10temp PCIe functions present; sensor probe dormant"
            );
        }

        let snap = PlatformProbeSnapshot {
            ftpm,
            smbus_present,
            psp_ccp_present,
            k10temp_present,
            expected_spd5118_addrs: CYRENE_SPD5118_ADDRS,
            devices,
        };
        *PLATFORM_SNAPSHOT.lock_save_irq() = Some(snap.clone());
        snap
    }

    /// Returns the most recent platform discovery snapshot, if probed.
    pub fn snapshot() -> Option<PlatformProbeSnapshot> {
        PLATFORM_SNAPSHOT.lock_save_irq().clone()
    }

    /// Formats the platform probe snapshot as deterministic key=value telemetry.
    pub fn format_summary() -> String {
        match snapshot() {
            Some(s) => format!(
                "ftpm={} smbus={} psp_ccp={} k10temp={} devices={} spd5118_addrs={:?}\n",
                s.ftpm.is_some(),
                s.smbus_present,
                s.psp_ccp_present,
                s.k10temp_present,
                s.devices.len(),
                s.expected_spd5118_addrs,
            ),
            None => String::from("ftpm=false smbus=false psp_ccp=false k10temp=false devices=0\n"),
        }
    }
}

#[cfg(target_arch = "x86_64")]
pub use live::{
    FtpmDiscovery, PlatformProbeSnapshot, PlatformSensorDevice, format_summary,
    probe_platform_sensors, snapshot,
};

#[cfg(not(target_arch = "x86_64"))]
pub fn probe_platform_sensors() -> usize {
    0
}
