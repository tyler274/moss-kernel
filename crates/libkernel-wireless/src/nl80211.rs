//! Pure-safe `#![no_std]` `nl80211`/`cfg80211` scan and connect control-plane
//! state machine layered over [`StationStateMachine`] and [`RfkillController`].
//!
//! Enforces strict SSID/BSSID validation, bounded scan result storage, MLO link
//! validation, and fail-closed `rfkill` gating across every scan, auth, assoc,
//! and connect transition.

use crate::mt7925::{MloConfig, StationState, StationStateMachine, WirelessError};

/// Maximum IEEE 802.11 SSID length in bytes.
pub const MAX_SSID_LEN: usize = 32;

/// Maximum number of scan results retained in a bounded [`Nl80211Session`].
pub const MAX_SCAN_RESULTS: usize = 16;

/// Wireless frequency band selector for scan/connect requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WifiBand {
    /// 2.4 GHz ISM band (channels 1..=14).
    Band2Ghz,
    /// 5 GHz UNII band (channels 36..=177).
    Band5Ghz,
    /// 6 GHz IEEE 802.11ax/be band (channels 1..=233).
    Band6Ghz,
}

/// Validated IEEE 802.11 SSID (`0..=32` bytes; `1..=32` required for connect).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ssid {
    bytes: [u8; MAX_SSID_LEN],
    len: u8,
}

impl Ssid {
    /// Creates a validated SSID from `raw`, rejecting lengths above `32` bytes.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, WirelessError> {
        if raw.len() > MAX_SSID_LEN {
            return Err(WirelessError::InvalidValue);
        }
        let mut bytes = [0u8; MAX_SSID_LEN];
        bytes[..raw.len()].copy_from_slice(raw);
        Ok(Self {
            bytes,
            len: raw.len() as u8,
        })
    }

    /// Returns `true` when the SSID is empty (wildcard scan).
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Length of the SSID in bytes.
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns the active SSID byte slice.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

/// Validated `nl80211` scan trigger parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanRequest {
    /// Optional target SSID filter (empty means wildcard scan).
    pub ssid: Ssid,
    /// Bitmask of bands to scan (`bit 0` = 2.4 GHz, `bit 1` = 5 GHz, `bit 2` = 6 GHz).
    pub band_mask: u8,
    /// Passive-only scan (no probe request frames transmitted).
    pub passive: bool,
}

impl ScanRequest {
    /// Validates that `band_mask` is non-empty and within bits `0..=2`.
    pub const fn validate(&self) -> Result<(), WirelessError> {
        if self.band_mask == 0 || (self.band_mask & !0b111) != 0 {
            return Err(WirelessError::InvalidValue);
        }
        Ok(())
    }
}

/// One bounded BSS scan result reported by `MT7925` firmware.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanResult {
    /// Access-point BSSID (unicast MAC address).
    pub bssid: [u8; 6],
    /// Network SSID.
    pub ssid: Ssid,
    /// Operating frequency band.
    pub band: WifiBand,
    /// Operating channel number.
    pub channel: u8,
    /// Signal strength in dBm (e.g. `-55`).
    pub rssi_dbm: i8,
    /// True if the BSS advertises IEEE 802.11be MLO support.
    pub supports_mlo: bool,
}

/// Validated `nl80211` station connect request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectRequest {
    /// Target network SSID (must be non-empty).
    pub ssid: Ssid,
    /// Target AP BSSID (must be non-zero and unicast).
    pub bssid: [u8; 6],
    /// Requested IEEE 802.11be Multi-Link Operation configuration.
    pub mlo: MloConfig,
}

impl ConnectRequest {
    /// Validates non-empty SSID and unicast non-zero BSSID.
    pub const fn validate(&self) -> Result<(), WirelessError> {
        if self.ssid.len == 0 {
            return Err(WirelessError::InvalidValue);
        }
        let all_zero = (self.bssid[0]
            | self.bssid[1]
            | self.bssid[2]
            | self.bssid[3]
            | self.bssid[4]
            | self.bssid[5])
            == 0;
        let is_multicast = (self.bssid[0] & 0x01) != 0;
        if all_zero || is_multicast {
            return Err(WirelessError::InvalidValue);
        }
        Ok(())
    }
}

/// High-level `nl80211`/`cfg80211` command issued by userspace or kernel policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cfg80211Cmd {
    /// Begin scanning across the requested bands.
    TriggerScan(ScanRequest),
    /// Abort an active scan and return to `Ready`.
    AbortScan,
    /// Start authenticating, associating, and connecting to an AP.
    Connect(ConnectRequest),
    /// Disconnect from the active AP or abort an in-progress connection.
    Disconnect,
}

/// High-level `nl80211`/`cfg80211` event emitted after processing a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cfg80211Event {
    /// Scan started.
    ScanStarted,
    /// Scan finished with `result_count` BSS entries recorded.
    ScanFinished {
        /// Number of retained scan results.
        result_count: usize,
    },
    /// Scan aborted by caller.
    ScanAborted,
    /// Station connected to the target BSS.
    Connected {
        /// Connected AP BSSID.
        bssid: [u8; 6],
        /// Active MLO link configuration.
        mlo: MloConfig,
    },
    /// Station disconnected cleanly.
    Disconnected,
    /// Command rejected or session torn down due to `rfkill`.
    BlockedByRfkill,
}

/// Pure-safe `nl80211` control-plane session wrapping [`StationStateMachine`].
#[derive(Clone, Debug)]
pub struct Nl80211Session {
    station: StationStateMachine,
    results: [Option<ScanResult>; MAX_SCAN_RESULTS],
    result_count: usize,
    connected_ssid: Option<Ssid>,
    connected_bssid: Option<[u8; 6]>,
    active_scan: Option<ScanRequest>,
}

impl Default for Nl80211Session {
    fn default() -> Self {
        Self::new()
    }
}

impl Nl80211Session {
    /// Creates a new idle session in [`StationState::Down`].
    pub const fn new() -> Self {
        Self {
            station: StationStateMachine::new(),
            results: [None; MAX_SCAN_RESULTS],
            result_count: 0,
            connected_ssid: None,
            connected_bssid: None,
            active_scan: None,
        }
    }

    /// Returns the underlying station lifecycle state.
    pub const fn station_state(&self) -> StationState {
        self.station.state()
    }

    /// Returns `true` only when fully connected and permitted for data TX.
    pub const fn is_connected(&self) -> bool {
        self.station.is_connected()
    }

    /// Number of BSS scan results retained in the current table.
    pub const fn scan_result_count(&self) -> usize {
        self.result_count
    }

    /// Returns a retained scan result by index.
    pub const fn scan_result(&self, idx: usize) -> Option<ScanResult> {
        if idx >= self.result_count {
            return None;
        }
        self.results[idx]
    }

    /// Returns the currently connected SSID, if any.
    pub const fn connected_ssid(&self) -> Option<Ssid> {
        self.connected_ssid
    }

    /// Returns the currently connected BSSID, if any.
    pub const fn connected_bssid(&self) -> Option<[u8; 6]> {
        self.connected_bssid
    }

    /// Returns the active scan request, if currently scanning.
    pub const fn active_scan(&self) -> Option<ScanRequest> {
        self.active_scan
    }

    /// Advances `Down -> FirmwareLoading` when `rfkill` permits TX.
    pub fn start_fw_load(&mut self, radio_allowed: bool) -> Result<(), WirelessError> {
        self.station.start_fw_load(radio_allowed)
    }

    /// Advances `FirmwareLoading -> Ready` when `rfkill` permits TX.
    pub fn finish_fw_load(&mut self, radio_allowed: bool) -> Result<(), WirelessError> {
        if !radio_allowed {
            self.enforce_rfkill_block();
            return Err(WirelessError::RadioBlocked);
        }
        self.station.finish_fw_load()
    }

    /// Triggers an `nl80211` scan from `Ready` (strictly blocked by `rfkill`).
    pub fn trigger_scan(
        &mut self,
        req: ScanRequest,
        radio_allowed: bool,
    ) -> Result<Cfg80211Event, WirelessError> {
        if !radio_allowed {
            self.enforce_rfkill_block();
            return Err(WirelessError::RadioBlocked);
        }
        req.validate()?;
        self.station.start_scan(true)?;
        self.clear_scan_results();
        self.active_scan = Some(req);
        Ok(Cfg80211Event::ScanStarted)
    }

    /// Records one firmware BSS scan result during an active scan.
    pub fn record_scan_result(&mut self, result: ScanResult) -> Result<usize, WirelessError> {
        if self.station.state() != StationState::Scanning {
            return Err(WirelessError::InvalidStateTransition);
        }
        if self.result_count >= MAX_SCAN_RESULTS {
            return Err(WirelessError::RingFull);
        }
        let idx = self.result_count;
        self.results[idx] = Some(result);
        self.result_count += 1;
        Ok(idx)
    }

    /// Completes an active scan and returns to `Ready`.
    pub fn finish_scan(&mut self) -> Result<Cfg80211Event, WirelessError> {
        self.station.finish_scan()?;
        self.active_scan = None;
        Ok(Cfg80211Event::ScanFinished {
            result_count: self.result_count,
        })
    }

    /// Aborts an active scan and returns to `Ready`.
    pub fn abort_scan(&mut self) -> Result<Cfg80211Event, WirelessError> {
        self.station.finish_scan()?;
        self.active_scan = None;
        Ok(Cfg80211Event::ScanAborted)
    }

    /// Runs the full `cfg80211` connect transition (`auth -> assoc -> 4-way -> connected`).
    pub fn connect(
        &mut self,
        req: ConnectRequest,
        radio_allowed: bool,
    ) -> Result<Cfg80211Event, WirelessError> {
        if !radio_allowed {
            self.enforce_rfkill_block();
            return Err(WirelessError::RadioBlocked);
        }
        req.validate()?;
        self.station.begin_auth(true)?;
        self.active_scan = None;
        self.station.begin_assoc()?;
        self.station.begin_handshake()?;
        self.station.complete_connection(req.mlo, true)?;
        self.connected_ssid = Some(req.ssid);
        self.connected_bssid = Some(req.bssid);
        Ok(Cfg80211Event::Connected {
            bssid: req.bssid,
            mlo: req.mlo,
        })
    }

    /// Disconnects from the active BSS (or cancels an active link setup).
    pub fn disconnect(&mut self) -> Result<Cfg80211Event, WirelessError> {
        self.station.begin_disconnect()?;
        self.station.finish_disconnect()?;
        self.connected_ssid = None;
        self.connected_bssid = None;
        Ok(Cfg80211Event::Disconnected)
    }

    /// Dispatches one high-level [`Cfg80211Cmd`].
    pub fn handle_cmd(
        &mut self,
        cmd: Cfg80211Cmd,
        radio_allowed: bool,
    ) -> Result<Cfg80211Event, WirelessError> {
        match cmd {
            Cfg80211Cmd::TriggerScan(req) => self.trigger_scan(req, radio_allowed),
            Cfg80211Cmd::AbortScan => self.abort_scan(),
            Cfg80211Cmd::Connect(req) => self.connect(req, radio_allowed),
            Cfg80211Cmd::Disconnect => self.disconnect(),
        }
    }

    /// Immediately enforces an `rfkill` block, clearing active scan and link state.
    pub fn enforce_rfkill_block(&mut self) -> Cfg80211Event {
        self.station.enforce_rfkill_block();
        self.active_scan = None;
        self.connected_ssid = None;
        self.connected_bssid = None;
        self.clear_scan_results();
        Cfg80211Event::BlockedByRfkill
    }

    /// Enters `Fault` state and clears transient connection state.
    pub fn enter_fault(&mut self) {
        self.station.enter_fault();
        self.active_scan = None;
        self.connected_ssid = None;
        self.connected_bssid = None;
    }

    /// Resets session back to `Down`.
    pub fn reset(&mut self) {
        self.station.reset();
        self.active_scan = None;
        self.connected_ssid = None;
        self.connected_bssid = None;
        self.clear_scan_results();
    }

    fn clear_scan_results(&mut self) {
        self.results.fill(None);
        self.result_count = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssid_and_request_validation() {
        assert_eq!(
            Ssid::from_bytes(&[b'a'; 33]),
            Err(WirelessError::InvalidValue)
        );
        let empty = Ssid::from_bytes(b"").unwrap();
        assert!(empty.is_empty());
        let name = Ssid::from_bytes(b"cyrene-wifi7").unwrap();
        assert_eq!(name.as_bytes(), b"cyrene-wifi7");

        let mlo = MloConfig::new(0b110, 1).unwrap();
        assert_eq!(
            ConnectRequest {
                ssid: empty,
                bssid: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                mlo,
            }
            .validate(),
            Err(WirelessError::InvalidValue)
        );
        assert_eq!(
            ConnectRequest {
                ssid: name,
                bssid: [0xff; 6],
                mlo,
            }
            .validate(),
            Err(WirelessError::InvalidValue)
        );
        assert_eq!(
            ConnectRequest {
                ssid: name,
                bssid: [0x00; 6],
                mlo,
            }
            .validate(),
            Err(WirelessError::InvalidValue)
        );
        assert_eq!(
            ScanRequest {
                ssid: empty,
                band_mask: 0,
                passive: false,
            }
            .validate(),
            Err(WirelessError::InvalidValue)
        );
        assert_eq!(
            ScanRequest {
                ssid: empty,
                band_mask: 0b1000,
                passive: true,
            }
            .validate(),
            Err(WirelessError::InvalidValue)
        );
    }

    #[test]
    fn scan_connect_disconnect_and_rfkill_teardown() {
        let mut s = Nl80211Session::new();
        assert_eq!(s.start_fw_load(false), Err(WirelessError::RadioBlocked));
        s.start_fw_load(true).unwrap();
        s.finish_fw_load(true).unwrap();

        let scan_req = ScanRequest {
            ssid: Ssid::from_bytes(b"").unwrap(),
            band_mask: 0b111,
            passive: false,
        };
        assert_eq!(
            s.handle_cmd(Cfg80211Cmd::TriggerScan(scan_req), true),
            Ok(Cfg80211Event::ScanStarted)
        );
        let bss = ScanResult {
            bssid: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            ssid: Ssid::from_bytes(b"cyrene-wifi7").unwrap(),
            band: WifiBand::Band6Ghz,
            channel: 37,
            rssi_dbm: -48,
            supports_mlo: true,
        };
        assert_eq!(s.record_scan_result(bss), Ok(0));
        assert_eq!(
            s.finish_scan(),
            Ok(Cfg80211Event::ScanFinished { result_count: 1 })
        );
        assert_eq!(s.scan_result(0), Some(bss));
        assert_eq!(s.scan_result(1), None);

        let mlo = MloConfig::new(0b110, 1).unwrap();
        let conn = ConnectRequest {
            ssid: bss.ssid,
            bssid: bss.bssid,
            mlo,
        };
        assert_eq!(
            s.handle_cmd(Cfg80211Cmd::Connect(conn), true),
            Ok(Cfg80211Event::Connected {
                bssid: bss.bssid,
                mlo,
            })
        );
        assert!(s.is_connected());
        assert_eq!(s.connected_ssid(), Some(bss.ssid));
        assert_eq!(s.connected_bssid(), Some(bss.bssid));

        assert_eq!(
            s.handle_cmd(Cfg80211Cmd::Disconnect, true),
            Ok(Cfg80211Event::Disconnected)
        );
        assert!(!s.is_connected());
        assert_eq!(s.connected_ssid(), None);

        // Reconnect and verify rfkill teardown clears everything.
        s.connect(conn, true).unwrap();
        assert_eq!(s.enforce_rfkill_block(), Cfg80211Event::BlockedByRfkill);
        assert_eq!(s.station_state(), StationState::Down);
        assert_eq!(s.connected_ssid(), None);
        assert_eq!(s.connected_bssid(), None);
        assert_eq!(s.scan_result_count(), 0);
    }

    #[test]
    fn scan_result_table_is_bounded() {
        let mut s = Nl80211Session::new();
        s.start_fw_load(true).unwrap();
        s.finish_fw_load(true).unwrap();
        s.trigger_scan(
            ScanRequest {
                ssid: Ssid::from_bytes(b"").unwrap(),
                band_mask: 0b010,
                passive: true,
            },
            true,
        )
        .unwrap();
        let bss = ScanResult {
            bssid: [0x02, 0, 0, 0, 0, 1],
            ssid: Ssid::from_bytes(b"ap").unwrap(),
            band: WifiBand::Band5Ghz,
            channel: 36,
            rssi_dbm: -60,
            supports_mlo: false,
        };
        for i in 0..MAX_SCAN_RESULTS {
            assert_eq!(s.record_scan_result(bss), Ok(i));
        }
        assert_eq!(s.record_scan_result(bss), Err(WirelessError::RingFull));
        assert_eq!(s.scan_result_count(), MAX_SCAN_RESULTS);
        s.abort_scan().unwrap();
        assert_eq!(s.station_state(), StationState::Ready);
    }
}
