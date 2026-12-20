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

    use libkernel::error::{KernelError, Result};
    use libkernel::pci::PciBdf;
    use libkernel_platform::{
        CYRENE_SPD5118_ADDRS, FTPM_ACPI_HID, PHILIA_HANDOFF_GUID_BYTES, ParsedPhiliaHandoff,
        PhiliaHandoffError, PlatformRole, lookup_cyrene_platform_pci, parse_philia_handoff_v1,
    };
    use log::{debug, info, warn};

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

    /// Boot-time telemetry summary combining ACPI `TPM2`, SMBus/`k10temp`, and
    /// validated `philia093` EFI Configuration Table state.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct PlatformTelemetry {
        pub registered: bool,
        pub ftpm_present: bool,
        pub ftpm_crb: bool,
        pub ftpm_ctrl_area: u64,
        pub smbus_present: bool,
        pub psp_ccp_present: bool,
        pub k10temp_present: bool,
        pub sensor_device_count: usize,
        pub philia_handoff_valid: bool,
        pub philia_dma_locked: bool,
        pub philia_drtm_active: bool,
        pub philia_ivrs_present: bool,
        pub philia_dmar_present: bool,
    }

    impl PlatformTelemetry {
        const fn empty() -> Self {
            Self {
                registered: false,
                ftpm_present: false,
                ftpm_crb: false,
                ftpm_ctrl_area: 0,
                smbus_present: false,
                psp_ccp_present: false,
                k10temp_present: false,
                sensor_device_count: 0,
                philia_handoff_valid: false,
                philia_dma_locked: false,
                philia_drtm_active: false,
                philia_ivrs_present: false,
                philia_dmar_present: false,
            }
        }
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
    static PHILIA_HANDOFF: SpinLock<Option<ParsedPhiliaHandoff>> = SpinLock::new(None);
    static PLATFORM_TELEMETRY: SpinLock<PlatformTelemetry> =
        SpinLock::new(PlatformTelemetry::empty());

    fn map_philia_error(err: PhiliaHandoffError) -> KernelError {
        match err {
            PhiliaHandoffError::DmaLockNotSatisfied
            | PhiliaHandoffError::DrtmNotSatisfied
            | PhiliaHandoffError::DriverBlocklistNotLoaded => KernelError::NotPermitted,
            PhiliaHandoffError::BufferTooShort
            | PhiliaHandoffError::InvalidMagic
            | PhiliaHandoffError::UnsupportedSchema(_)
            | PhiliaHandoffError::InvalidTableLength(_)
            | PhiliaHandoffError::CrcMismatch { .. }
            | PhiliaHandoffError::NonZeroReserved
            | PhiliaHandoffError::InvalidField
            | PhiliaHandoffError::IncompleteStage(_)
            | PhiliaHandoffError::InvalidSlbRange => KernelError::InvalidValue,
        }
    }

    /// Parses, CRC-verifies, validates fail-closed policy invariants, and
    /// records a raw 64-byte `philia093` v1 EFI Configuration Table handoff.
    pub fn ingest_philia_handoff(bytes: &[u8]) -> Result<ParsedPhiliaHandoff> {
        let parsed = parse_philia_handoff_v1(bytes).map_err(|e| {
            warn!("platform: rejected invalid philia093 handoff table: {e:?}");
            map_philia_error(e)
        })?;
        parsed.validate().map_err(|e| {
            warn!("platform: philia093 handoff failed policy validation: {e:?}");
            map_philia_error(e)
        })?;
        *PHILIA_HANDOFF.lock_save_irq() = Some(parsed);
        info!(
            "platform: verified philia093 handoff v{}.{}.{} sb={:?} dma_locked={} drtm_active={} vdb_loaded={} (epoch={}) ivrs={} dmar={} pcr_banks=0x{:x}",
            parsed.version_major,
            parsed.version_minor,
            parsed.version_patch,
            parsed.secure_boot,
            parsed.dma_locked,
            parsed.drtm_active,
            parsed.driver_blocklist_loaded,
            parsed.driver_blocklist_epoch,
            parsed.has_ivrs(),
            parsed.has_dmar(),
            parsed.tpm2_pcr_banks,
        );
        update_telemetry_from_state();
        Ok(parsed)
    }

    /// Scans `(guid_bytes_le, payload)` EFI Configuration Table entries for
    /// `PHILIA_HANDOFF_GUID_BYTES` and ingests the first matching record.
    pub fn find_and_ingest_philia_efi_table(
        entries: &[([u8; 16], &[u8])],
    ) -> Option<Result<ParsedPhiliaHandoff>> {
        entries
            .iter()
            .find(|(guid, _)| *guid == PHILIA_HANDOFF_GUID_BYTES)
            .map(|(_, payload)| ingest_philia_handoff(payload))
    }

    /// Returns the validated `philia093` handoff record, if ingested.
    pub fn philia_handoff() -> Option<ParsedPhiliaHandoff> {
        *PHILIA_HANDOFF.lock_save_irq()
    }

    fn update_telemetry_from_state() {
        let snap = PLATFORM_SNAPSHOT.lock_save_irq().clone();
        let handoff = *PHILIA_HANDOFF.lock_save_irq();
        let mut tel = PlatformTelemetry::empty();
        tel.registered = true;
        if let Some(s) = snap {
            tel.ftpm_present = s.ftpm.is_some();
            tel.ftpm_crb = s.ftpm.is_some_and(|f| f.is_crb);
            tel.ftpm_ctrl_area = s.ftpm.map_or(0, |f| f.control_area_addr);
            tel.smbus_present = s.smbus_present;
            tel.psp_ccp_present = s.psp_ccp_present;
            tel.k10temp_present = s.k10temp_present;
            tel.sensor_device_count = s.devices.len();
        }
        if let Some(h) = handoff {
            tel.philia_handoff_valid = true;
            tel.philia_dma_locked = h.dma_locked;
            tel.philia_drtm_active = h.drtm_active;
            tel.philia_ivrs_present = h.has_ivrs();
            tel.philia_dmar_present = h.has_dmar();
        }
        *PLATFORM_TELEMETRY.lock_save_irq() = tel;
    }

    /// Registers boot-time ACPI `TPM2`, SMBus/`k10temp`, and `philia093`
    /// telemetry from the latest discovery snapshots.
    pub fn register_platform_telemetry() -> PlatformTelemetry {
        update_telemetry_from_state();
        let tel = *PLATFORM_TELEMETRY.lock_save_irq();
        info!(
            "platform: telemetry registered ftpm={} (crb={}) smbus={} psp_ccp={} k10temp={} devices={} philia={}",
            tel.ftpm_present,
            tel.ftpm_crb,
            tel.smbus_present,
            tel.psp_ccp_present,
            tel.k10temp_present,
            tel.sensor_device_count,
            tel.philia_handoff_valid,
        );
        tel
    }

    /// Returns the current boot-time platform telemetry snapshot.
    pub fn telemetry() -> PlatformTelemetry {
        *PLATFORM_TELEMETRY.lock_save_irq()
    }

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
        let _ = register_platform_telemetry();
        snap
    }

    /// Returns the most recent platform discovery snapshot, if probed.
    pub fn snapshot() -> Option<PlatformProbeSnapshot> {
        PLATFORM_SNAPSHOT.lock_save_irq().clone()
    }

    /// Formats the platform probe snapshot as deterministic key=value telemetry.
    pub fn format_summary() -> String {
        let t = telemetry();
        format!(
            "registered={} ftpm={} crb={} ctrl_area=0x{:x} smbus={} psp_ccp={} k10temp={} devices={} philia={} dma_locked={} drtm_active={} ivrs={} dmar={}\n",
            t.registered,
            t.ftpm_present,
            t.ftpm_crb,
            t.ftpm_ctrl_area,
            t.smbus_present,
            t.psp_ccp_present,
            t.k10temp_present,
            t.sensor_device_count,
            t.philia_handoff_valid,
            t.philia_dma_locked,
            t.philia_drtm_active,
            t.philia_ivrs_present,
            t.philia_dmar_present,
        )
    }
}

#[cfg(target_arch = "x86_64")]
pub use live::{
    FtpmDiscovery, PlatformProbeSnapshot, PlatformSensorDevice, PlatformTelemetry,
    find_and_ingest_philia_efi_table, format_summary, ingest_philia_handoff, philia_handoff,
    probe_platform_sensors, register_platform_telemetry, snapshot, telemetry,
};

#[cfg(not(target_arch = "x86_64"))]
pub fn probe_platform_sensors() -> usize {
    0
}
