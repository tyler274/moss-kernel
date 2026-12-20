#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports)]

//! MediaTek `MT7925` Wi-Fi 7 (`14c3:0717`) PCIe driver scaffold.
//!
//! Built entirely without `unsafe` on top of [`libkernel_wireless::mt7925`].
//! Discovery maps the controller's MMIO BAR only when firmware already enabled
//! memory decoding, keeps bus mastering disabled and `rfkill` soft-blocked by
//! default, and validates externally supplied firmware headers before any
//! station state transition or WFDMA ring submission. No proprietary firmware
//! blobs are bundled.

#[cfg(target_arch = "x86_64")]
mod live {
    use alloc::{sync::Arc, vec::Vec};

    use libkernel::{
        error::{KernelError, Result},
        pci::{PciBar, PciBdf},
    };
    use libkernel_wireless::{
        Cfg80211Cmd, Cfg80211Event, ConnectRequest, EffectiveRadioState, FirmwareHeader,
        MT7925_PCI_DEVICE, MT7925_PCI_VENDOR, McuHeader, MloConfig, Nl80211Session, RadioKind,
        ScanRequest, ScanResult, Ssid, StationState, WfdmaDesc, WfdmaRing, WirelessError,
    };
    use log::{debug, info, warn};

    use crate::{
        drivers::{
            mmio::MmioRegion,
            pci::{self, PciDevice},
            wireless,
        },
        sync::SpinLock,
    };

    /// Logical depth of the MT7925 WFDMA TX/RX command rings.
    pub const MT7925_RING_LEN: usize = 64;

    static MT7925_DEVICES: SpinLock<Vec<Arc<SpinLock<Mt7925Device>>>> = SpinLock::new(Vec::new());

    /// Read-only snapshot of a discovered MT7925 PCIe Wi-Fi 7 adapter.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Mt7925Info {
        pub bdf: PciBdf,
        pub subsystem_vendor_id: u16,
        pub subsystem_device_id: u16,
        pub bar_base: u64,
        pub bar_size: u64,
        pub station_state: StationState,
        pub rfkill_state: EffectiveRadioState,
        pub tx_pending: usize,
        pub rx_pending: usize,
        pub fw_validated: bool,
        pub scan_result_count: usize,
        pub connected_ssid: Option<Ssid>,
        pub connected_bssid: Option<[u8; 6]>,
    }

    /// Discovered MediaTek MT7925 PCIe Wi-Fi 7 controller.
    pub struct Mt7925Device {
        pub bdf: PciBdf,
        pub subsystem_vendor_id: u16,
        pub subsystem_device_id: u16,
        pub bar_base: u64,
        pub bar_size: u64,
        _regs: Option<MmioRegion>,
        nl80211: Nl80211Session,
        tx_ring: WfdmaRing<MT7925_RING_LEN>,
        rx_ring: WfdmaRing<MT7925_RING_LEN>,
        fw_validated: bool,
    }

    fn map_wireless_error(err: WirelessError) -> KernelError {
        match err {
            WirelessError::RadioBlocked => KernelError::NotPermitted,
            WirelessError::RingFull => KernelError::BufferFull,
            WirelessError::RingEmpty => KernelError::TryAgain,
            WirelessError::BufferTooSmall | WirelessError::PayloadTooLarge => KernelError::NoSpace,
            WirelessError::BufferTooShort
            | WirelessError::InvalidValue
            | WirelessError::LengthMismatch
            | WirelessError::InvalidFirmwareHeader
            | WirelessError::FirmwareBoundsError
            | WirelessError::InvalidStateTransition
            | WirelessError::InvalidMloConfig => KernelError::InvalidValue,
        }
    }

    fn select_mmio_bar(dev: &PciDevice) -> Option<PciBar> {
        // Prefer a non-prefetchable MMIO BAR >= 4 KiB; fall back to any memory BAR.
        dev.bars
            .iter()
            .flatten()
            .copied()
            .find(|b| {
                matches!(
                    b,
                    PciBar::Memory {
                        base,
                        size,
                        prefetchable: false,
                        ..
                    } if *base != 0 && *size >= 0x1000
                )
            })
            .or_else(|| {
                dev.bars.iter().flatten().copied().find(|b| {
                    matches!(
                        b,
                        PciBar::Memory { base, size, .. } if *base != 0 && *size >= 0x1000
                    )
                })
            })
    }

    impl Mt7925Device {
        /// Records a discovered MT7925 PCIe function in fail-closed `Down` state.
        ///
        /// Maps the MMIO BAR only if firmware enabled memory space decoding, and
        /// deliberately leaves bus mastering and interrupts untouched until an
        /// external firmware image is loaded with `rfkill` unblocked.
        pub fn attach_pci(dev: &PciDevice) -> Result<Arc<SpinLock<Self>>> {
            let mmio_bar = select_mmio_bar(dev).ok_or(KernelError::InvalidValue)?;
            let (bar_base, bar_size) = match mmio_bar {
                PciBar::Memory { base, size, .. } => (base, size),
                PciBar::Io { .. } => return Err(KernelError::InvalidValue),
            };

            let regs = if pci::memory_space_enabled(dev.bdf) {
                match pci::map_bar_region(mmio_bar) {
                    Ok(region) => Some(region),
                    Err(e) => {
                        warn!(
                            "mt7925: failed to map BAR for {:04x}:{:02x}:{:02x}.{} (0x{:x}): {e}",
                            dev.bdf.segment,
                            dev.bdf.bus,
                            dev.bdf.device,
                            dev.bdf.function,
                            bar_base
                        );
                        None
                    }
                }
            } else {
                warn!(
                    "mt7925: memory decoding disabled for {:04x}:{:02x}:{:02x}.{}; deferring BAR map",
                    dev.bdf.segment, dev.bdf.bus, dev.bdf.device, dev.bdf.function
                );
                None
            };

            let rfkill_state = wireless::rfkill_effective(RadioKind::Wifi);
            info!(
                "mt7925: discovered {:04x}:{:02x}:{:02x}.{} subsys={:04x}:{:04x} bar=0x{:x}+0x{:x} rfkill={rfkill_state:?} state=Down",
                dev.bdf.segment,
                dev.bdf.bus,
                dev.bdf.device,
                dev.bdf.function,
                dev.subsystem_vendor_id,
                dev.subsystem_device_id,
                bar_base,
                bar_size,
            );

            Ok(Arc::new(SpinLock::new(Self {
                bdf: dev.bdf,
                subsystem_vendor_id: dev.subsystem_vendor_id,
                subsystem_device_id: dev.subsystem_device_id,
                bar_base,
                bar_size,
                _regs: regs,
                nl80211: Nl80211Session::new(),
                tx_ring: WfdmaRing::new(),
                rx_ring: WfdmaRing::new(),
                fw_validated: false,
            })))
        }

        /// Validates an externally supplied MT7925 firmware container header
        /// without modifying station state or starting DMA.
        pub fn validate_firmware(&self, image: &[u8]) -> Result<FirmwareHeader> {
            FirmwareHeader::parse_and_validate(image, image.len()).map_err(map_wireless_error)
        }

        /// Begins firmware loading after checking `rfkill` and validating the
        /// container header bounds.
        pub fn begin_firmware_load(&mut self, image: &[u8]) -> Result<FirmwareHeader> {
            let allowed = wireless::is_tx_allowed(RadioKind::Wifi);
            if !allowed {
                return Err(KernelError::NotPermitted);
            }
            let hdr = self.validate_firmware(image)?;
            self.nl80211
                .start_fw_load(allowed)
                .map_err(map_wireless_error)?;
            self.fw_validated = true;
            Ok(hdr)
        }

        /// Marks firmware ready after MCU boot completes.
        pub fn finish_firmware_load(&mut self) -> Result<()> {
            if !wireless::is_tx_allowed(RadioKind::Wifi) {
                self.enforce_rfkill_block();
                return Err(KernelError::NotPermitted);
            }
            self.nl80211
                .finish_fw_load(true)
                .map_err(map_wireless_error)
        }

        /// Triggers an `nl80211` scan across the requested bands (`rfkill`-gated).
        pub fn trigger_scan(&mut self, req: ScanRequest) -> Result<Cfg80211Event> {
            let allowed = wireless::is_tx_allowed(RadioKind::Wifi);
            let res = self.nl80211.trigger_scan(req, allowed);
            if !allowed {
                self.tx_ring.reset();
                self.rx_ring.reset();
            }
            res.map_err(map_wireless_error)
        }

        /// Records one bounded BSS scan result reported during an active scan.
        pub fn record_scan_result(&mut self, result: ScanResult) -> Result<usize> {
            self.nl80211
                .record_scan_result(result)
                .map_err(map_wireless_error)
        }

        /// Completes an active `nl80211` scan and returns to `Ready`.
        pub fn finish_scan(&mut self) -> Result<Cfg80211Event> {
            self.nl80211.finish_scan().map_err(map_wireless_error)
        }

        /// Aborts an active `nl80211` scan and returns to `Ready`.
        pub fn abort_scan(&mut self) -> Result<Cfg80211Event> {
            self.nl80211.abort_scan().map_err(map_wireless_error)
        }

        /// Runs an `nl80211` connect transition (`auth -> assoc -> 4-way -> connected`).
        pub fn connect(&mut self, req: ConnectRequest) -> Result<Cfg80211Event> {
            let allowed = wireless::is_tx_allowed(RadioKind::Wifi);
            let res = self.nl80211.connect(req, allowed);
            if !allowed {
                self.tx_ring.reset();
                self.rx_ring.reset();
            }
            res.map_err(map_wireless_error)
        }

        /// Disconnects from the active BSS and returns to `Ready`.
        pub fn disconnect(&mut self) -> Result<Cfg80211Event> {
            self.nl80211.disconnect().map_err(map_wireless_error)
        }

        /// Dispatches a high-level `cfg80211` control-plane command (`rfkill`-gated).
        pub fn handle_cfg80211_cmd(&mut self, cmd: Cfg80211Cmd) -> Result<Cfg80211Event> {
            let allowed = wireless::is_tx_allowed(RadioKind::Wifi);
            let res = self.nl80211.handle_cmd(cmd, allowed);
            if !allowed {
                self.tx_ring.reset();
                self.rx_ring.reset();
            }
            res.map_err(map_wireless_error)
        }

        /// Encodes an MCU command frame into `out` and reserves one TX WFDMA
        /// ring descriptor slot, failing closed when `rfkill` blocks Wi-Fi.
        pub fn submit_mcu_cmd(
            &mut self,
            header: &McuHeader,
            payload: &[u8],
            out: &mut [u8],
            dma_addr: u32,
        ) -> Result<(usize, usize)> {
            if !wireless::is_tx_allowed(RadioKind::Wifi) {
                self.enforce_rfkill_block();
                return Err(KernelError::NotPermitted);
            }
            if matches!(
                self.nl80211.station_state(),
                StationState::Down | StationState::Fault
            ) {
                return Err(KernelError::InvalidValue);
            }
            let bytes = header
                .encode_frame(payload, out)
                .map_err(map_wireless_error)?;
            let len_u16 = u16::try_from(bytes).map_err(|_| KernelError::NoSpace)?;
            let desc = WfdmaDesc::new(dma_addr, len_u16, true, u32::from(header.seq));
            let slot = self.tx_ring.enqueue(desc).map_err(map_wireless_error)?;
            Ok((slot, bytes))
        }

        /// Completes the oldest in-flight TX WFDMA descriptor.
        pub fn complete_tx(&mut self) -> Result<WfdmaDesc> {
            self.tx_ring.complete_next().map_err(map_wireless_error)
        }

        /// Enforces an immediate `rfkill` block, forcing station state to `Down`
        /// and resetting both TX and RX WFDMA rings.
        pub fn enforce_rfkill_block(&mut self) {
            let _ = self.nl80211.enforce_rfkill_block();
            self.tx_ring.reset();
            self.rx_ring.reset();
        }

        /// Returns a read-only snapshot of this adapter's state.
        pub fn snapshot(&self) -> Mt7925Info {
            Mt7925Info {
                bdf: self.bdf,
                subsystem_vendor_id: self.subsystem_vendor_id,
                subsystem_device_id: self.subsystem_device_id,
                bar_base: self.bar_base,
                bar_size: self.bar_size,
                station_state: self.nl80211.station_state(),
                rfkill_state: wireless::rfkill_effective(RadioKind::Wifi),
                tx_pending: self.tx_ring.len(),
                rx_pending: self.rx_ring.len(),
                fw_validated: self.fw_validated,
                scan_result_count: self.nl80211.scan_result_count(),
                connected_ssid: self.nl80211.connected_ssid(),
                connected_bssid: self.nl80211.connected_bssid(),
            }
        }
    }

    /// Probes discovered PCIe devices for MediaTek `MT7925` (`14c3:0717`)
    /// Wi-Fi 7 controllers.
    ///
    /// Idempotent across repeated calls; stays gracefully dormant when absent.
    pub fn probe_pci_mt7925() -> usize {
        {
            let existing = MT7925_DEVICES.lock_save_irq();
            if !existing.is_empty() {
                return existing.len();
            }
        }

        let mut attached = Vec::new();
        for dev in pci::devices()
            .into_iter()
            .filter(|d| d.vendor_id == MT7925_PCI_VENDOR && d.device_id == MT7925_PCI_DEVICE)
        {
            match Mt7925Device::attach_pci(&dev) {
                Ok(ctrl) => attached.push(ctrl),
                Err(e) => warn!(
                    "mt7925: failed to attach {:04x}:{:02x}:{:02x}.{}: {e}",
                    dev.bdf.segment, dev.bdf.bus, dev.bdf.device, dev.bdf.function
                ),
            }
        }

        if attached.is_empty() {
            debug!("mt7925: no 14c3:0717 controller present; staying dormant");
            return 0;
        }

        let mut list = MT7925_DEVICES.lock_save_irq();
        if list.is_empty() {
            *list = attached;
        }
        list.len()
    }

    /// Returns snapshots of all discovered MT7925 controllers.
    pub fn devices() -> Vec<Mt7925Info> {
        let ctrls: Vec<_> = MT7925_DEVICES.lock_save_irq().iter().cloned().collect();
        ctrls
            .into_iter()
            .map(|c| c.lock_save_irq().snapshot())
            .collect()
    }

    /// Tears down all attached MT7925 station states when Wi-Fi is `rfkill`-blocked.
    pub fn enforce_wifi_rfkill_block() {
        let ctrls: Vec<_> = MT7925_DEVICES.lock_save_irq().iter().cloned().collect();
        for ctrl in ctrls {
            ctrl.lock_save_irq().enforce_rfkill_block();
        }
    }
}

#[cfg(target_arch = "x86_64")]
pub use live::{
    MT7925_RING_LEN, Mt7925Device, Mt7925Info, devices, enforce_wifi_rfkill_block, probe_pci_mt7925,
};

#[cfg(not(target_arch = "x86_64"))]
pub fn probe_pci_mt7925() -> usize {
    0
}

#[cfg(not(target_arch = "x86_64"))]
pub fn enforce_wifi_rfkill_block() {}
