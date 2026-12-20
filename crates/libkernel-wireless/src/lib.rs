//! Pure-safe `#![no_std]` wireless core primitives for Moss (`M6.8f`).
//!
//! Provides hardware-neutral, allocation-free protocol and state-machine
//! building blocks targeting Cyrene's MediaTek MT7925 Wi-Fi 7 / Bluetooth
//! combo adapter (no proprietary firmware blobs are included):
//! - [`mt7925`]: `14c3:0717` MCU command/event framing, WFDMA TX/RX ring
//!   descriptors and bounded rings, firmware-header validator, and IEEE
//!   802.11be station state machine.
//! - [`btmtk`]: `0e8d:0717` HCI command/event framing, WMT-over-HCI vendor
//!   packet helpers, patch-download state machine, and device quirk table.
//! - [`rfkill`]: Unified soft/hard kill-switch lattice matching Cyrene's
//!   blocked-by-default radio posture.
//! - [`nl80211`]: `nl80211`/`cfg80211` scan and connect control-plane state
//!   machine layered over [`StationStateMachine`].

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod btmtk;
pub mod mt7925;
pub mod nl80211;
pub mod rfkill;

#[cfg(kani)]
mod kani_proofs;

pub use btmtk::{
    BTMTK_QUIRKS, BtMtkQuirkEntry, BtMtkQuirks, HciCommand, HciError, HciEvent, HciPacketType,
    MT7925_BT_USB_PRODUCT, MT7925_BT_USB_VENDOR, PatchPhase, PatchStateMachine, WMT_HCI_EVENT_CODE,
    WMT_HCI_OPCODE, WMT_MAX_PATCH_CHUNK, WmtEvent, lookup_btmtk_quirks, pack_opcode, unpack_opcode,
};
pub use mt7925::{
    FirmwareHeader, MCU_HEADER_BYTES, MCU_MAX_PAYLOAD_BYTES, MT7925_PCI_DEVICE, MT7925_PCI_VENDOR,
    McuHeader, McuPacketType, MloConfig, SetQuery, StationState, StationStateMachine,
    WFDMA_DESC_BYTES, WfdmaDesc, WfdmaRing, WirelessError, validate_firmware_region,
};
pub use nl80211::{
    Cfg80211Cmd, Cfg80211Event, ConnectRequest, MAX_SCAN_RESULTS, MAX_SSID_LEN, Nl80211Session,
    ScanRequest, ScanResult, Ssid, WifiBand,
};
pub use rfkill::{
    EffectiveRadioState, KillSwitchState, RFKILL_EVENT_SIZE_V1, RFKILL_IDX_BLUETOOTH,
    RFKILL_IDX_WIFI, RadioKind, RfkillBroadcastRing, RfkillController, RfkillError, RfkillEvent,
    RfkillOp, RfkillType,
};
