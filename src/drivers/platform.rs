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
    use libkernel::memory::address::PA;
    use libkernel::pci::PciBdf;
    use libkernel_platform::{
        CYRENE_SPD5118_ADDRS, CrbBufferLayout, CrbError, CrbMmio, FTPM_ACPI_HID,
        PHILIA_HANDOFF_GUID_BYTES, ParsedPhiliaHandoff, PhiliaHandoffError, PlatformRole,
        crb_unseal_persistent_handle, lookup_cyrene_platform_pci, parse_philia_handoff_v1,
    };
    use log::{debug, info, warn};

    use crate::{
        arch::x86_64::{acpi, cpu_ops},
        drivers::{
            mmio::{MmioRegion, map_mmio_region},
            pci,
        },
        sync::SpinLock,
    };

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

    /// Default poll budget for `MSFT0101` fTPM 2.0 CRB unseal transactions.
    const FTPM_CRB_POLL_BUDGET: u32 = 200_000;
    /// Minimum CRB control-area register block length starting at `ctrl_area_addr`.
    const CRB_CTRL_AREA_MIN_LEN: usize = 0x80;

    /// Maps an arbitrary physical MMIO slice `(phys, len)` by page-aligning the
    /// underlying window and returning `(region, intra_page_offset)`.
    fn map_unaligned_mmio(phys: u64, len: usize) -> Result<(MmioRegion, usize)> {
        let base_phys = phys & !0xFFF;
        let intra = (phys & 0xFFF) as usize;
        let total = intra
            .checked_add(len)
            .ok_or(KernelError::InvalidValue)?
            .next_multiple_of(4096);
        let region = map_mmio_region(PA::from_value(base_phys as usize), total)?;
        Ok((region, intra))
    }

    struct KernelCrbMmio {
        /// Page-aligned window covering locality 0 (`0xFED4_0000`) through `ctrl_area`.
        ctrl_base_phys: u64,
        ctrl_win: MmioRegion,
        ctrl_off: usize,
        cmd_win: Option<(u64, MmioRegion, usize)>,
        rsp_win: Option<(u64, MmioRegion, usize)>,
    }

    impl KernelCrbMmio {
        fn open(ctrl_area_addr: u64) -> Result<Self> {
            // ACPI TPM2 `control_area_addr` points at `CRB_CTRL_REQ` (+0x40).
            // Locality registers live at `ctrl_area_addr - 0x40`.
            let loc_base = ctrl_area_addr
                .checked_sub(0x40)
                .ok_or(KernelError::InvalidValue)?;
            let (ctrl_win, ctrl_off) = map_unaligned_mmio(loc_base, CRB_CTRL_AREA_MIN_LEN)?;
            Ok(Self {
                ctrl_base_phys: loc_base,
                ctrl_win,
                ctrl_off,
                cmd_win: None,
                rsp_win: None,
            })
        }

        fn ensure_buf_window(
            slot: &mut Option<(u64, MmioRegion, usize)>,
            phys: u64,
            size: u32,
        ) -> core::result::Result<(), CrbError> {
            if let Some((cached, _, _)) = slot
                && *cached == phys
            {
                return Ok(());
            }
            let (win, off) = map_unaligned_mmio(phys, size as usize)
                .map_err(|_| CrbError::InvalidControlArea)?;
            *slot = Some((phys, win, off));
            Ok(())
        }
    }

    impl CrbMmio for KernelCrbMmio {
        fn read_reg32(&self, offset: usize) -> core::result::Result<u32, CrbError> {
            self.ctrl_win
                .read::<u32>(self.ctrl_off + offset)
                .map_err(|_| CrbError::InvalidControlArea)
        }

        fn write_reg32(&mut self, offset: usize, val: u32) -> core::result::Result<(), CrbError> {
            self.ctrl_win
                .write::<u32>(self.ctrl_off + offset, val)
                .map_err(|_| CrbError::InvalidControlArea)
        }

        fn read_reg64(&self, offset: usize) -> core::result::Result<u64, CrbError> {
            let lo = self.read_reg32(offset)? as u64;
            let hi = self.read_reg32(offset + 4)? as u64;
            Ok(lo | (hi << 32))
        }

        fn write_cmd(
            &mut self,
            layout: &CrbBufferLayout,
            bytes: &[u8],
        ) -> core::result::Result<(), CrbError> {
            if bytes.len() > layout.cmd_size as usize {
                return Err(CrbError::InvalidSize);
            }
            if layout.cmd_phys >= self.ctrl_base_phys
                && layout.cmd_phys + bytes.len() as u64
                    <= self.ctrl_base_phys + CRB_CTRL_AREA_MIN_LEN as u64
            {
                let base = self.ctrl_off + (layout.cmd_phys - self.ctrl_base_phys) as usize;
                for (i, &b) in bytes.iter().enumerate() {
                    self.ctrl_win
                        .write::<u8>(base + i, b)
                        .map_err(|_| CrbError::InvalidControlArea)?;
                }
                return Ok(());
            }
            Self::ensure_buf_window(&mut self.cmd_win, layout.cmd_phys, layout.cmd_size)?;
            let (_, win, off) = self.cmd_win.as_ref().ok_or(CrbError::InvalidControlArea)?;
            for (i, &b) in bytes.iter().enumerate() {
                win.write::<u8>(off + i, b)
                    .map_err(|_| CrbError::InvalidControlArea)?;
            }
            Ok(())
        }

        fn read_rsp(
            &mut self,
            layout: &CrbBufferLayout,
            dst: &mut [u8],
        ) -> core::result::Result<(), CrbError> {
            if dst.len() > layout.rsp_size as usize {
                return Err(CrbError::InvalidSize);
            }
            if layout.rsp_phys >= self.ctrl_base_phys
                && layout.rsp_phys + dst.len() as u64
                    <= self.ctrl_base_phys + CRB_CTRL_AREA_MIN_LEN as u64
            {
                let base = self.ctrl_off + (layout.rsp_phys - self.ctrl_base_phys) as usize;
                for (i, slot) in dst.iter_mut().enumerate() {
                    *slot = self
                        .ctrl_win
                        .read::<u8>(base + i)
                        .map_err(|_| CrbError::InvalidControlArea)?;
                }
                return Ok(());
            }
            Self::ensure_buf_window(&mut self.rsp_win, layout.rsp_phys, layout.rsp_size)?;
            let (_, win, off) = self.rsp_win.as_ref().ok_or(CrbError::InvalidControlArea)?;
            for (i, slot) in dst.iter_mut().enumerate() {
                *slot = win
                    .read::<u8>(off + i)
                    .map_err(|_| CrbError::InvalidControlArea)?;
            }
            Ok(())
        }

        fn scrub_buffers(&mut self, layout: &CrbBufferLayout) {
            if let Some((cached, ref win, off)) = self.cmd_win
                && cached == layout.cmd_phys
            {
                for i in 0..(layout.cmd_size as usize).min(256) {
                    let _ = win.write::<u8>(off + i, 0);
                }
            }
            if let Some((cached, ref win, off)) = self.rsp_win
                && cached == layout.rsp_phys
            {
                for i in 0..(layout.rsp_size as usize).min(256) {
                    let _ = win.write::<u8>(off + i, 0);
                }
            }
        }

        fn pause(&mut self) {
            cpu_ops::pause();
        }
    }

    fn map_crb_error(err: CrbError) -> KernelError {
        match err {
            CrbError::LocalityDenied | CrbError::TpmError(_) => KernelError::NotPermitted,
            CrbError::Timeout => KernelError::TryAgain,
            CrbError::HardwareFault => KernelError::InvalidValue,
            CrbError::Truncated
            | CrbError::OutputTooSmall
            | CrbError::InvalidTag
            | CrbError::InvalidSize
            | CrbError::InvalidControlArea
            | CrbError::InvalidState => KernelError::InvalidValue,
        }
    }

    /// Unseals a persistent TPM 2.0 object handle directly through the discovered
    /// ACPI `MSFT0101` fTPM 2.0 CRB control area.
    ///
    /// Never logs or prints secret bytes. Returns `Err(KernelError::NotSupported)`
    /// when no CRB `TPM2` ACPI table has been discovered.
    pub fn ftpm_crb_unseal_handle(handle: u32, out: &mut [u8]) -> Result<usize> {
        let Some(ftpm) = snapshot().and_then(|s| s.ftpm) else {
            return Err(KernelError::NotSupported);
        };
        if !ftpm.is_crb || ftpm.control_area_addr == 0 {
            return Err(KernelError::NotSupported);
        }
        let mut mmio = KernelCrbMmio::open(ftpm.control_area_addr)?;
        let n = crb_unseal_persistent_handle(&mut mmio, 0, handle, FTPM_CRB_POLL_BUDGET, out)
            .map_err(|e| {
                warn!("platform: fTPM2 CRB unseal failed for handle 0x{handle:08x}: {e:?}");
                map_crb_error(e)
            })?;
        info!("platform: fTPM2 CRB unseal OK for handle 0x{handle:08x} ({n} bytes)");
        Ok(n)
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
    find_and_ingest_philia_efi_table, format_summary, ftpm_crb_unseal_handle,
    ingest_philia_handoff, philia_handoff, probe_platform_sensors, register_platform_telemetry,
    snapshot, telemetry,
};

#[cfg(not(target_arch = "x86_64"))]
pub fn probe_platform_sensors() -> usize {
    0
}
