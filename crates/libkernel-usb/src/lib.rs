//! Pure-safe `#![no_std]` USB / xHCI core primitives for Moss (`M6.8c`).
//!
//! Provides hardware-neutral, allocation-free building blocks ready for the live
//! PCIe xHCI MMIO driver and `/dev/uinput` / `usbfs` layers:
//! - [`xhci`]: 16-byte TRB encode/decode, [`ProducerRing`], [`EventRing`], and
//!   USB 2.0/3.x/3.2 slot and endpoint context builders.
//! - [`quirks`]: Cyrene xHCI controller quirk table covering all 6 host
//!   controllers plus the companion `ASM4242` USB4 host router marker (`M8.6d`).
//! - [`hid`]: `usbhid` boot-protocol keyboard/mouse report decoders, Cyrene HID
//!   device ID table, rollover error preservation, and hot-plug detach reset.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod hid;
pub mod quirks;
pub mod xhci;

#[cfg(kani)]
mod kani_proofs;

pub use hid::{
    CYRENE_HID_DEVICES, HidDeviceClass, HidDeviceEntry, HidError, KEY_ERR_ROLL_OVER,
    KEY_ERR_UNDEFINED, KEY_POST_FAIL, KeyEvent, KeyEventBatch, KeyboardReport, KeyboardState,
    MAX_KEY_EVENTS, MAX_MOUSE_EVENTS, MouseEvent, MouseEventBatch, MouseReport, MouseState,
    lookup_cyrene_hid,
};
pub use quirks::{
    CYRENE_USB4_HOST_ROUTER_ID, CYRENE_XHCI_CONTROLLER_COUNT, CYRENE_XHCI_QUIRKS, ControllerKind,
    ControllerQuirkEntry, PciId, XhciQuirks, expected_total_xhci_instances, is_usb4_host_router,
    lookup_quirks, requires_iommu_dma_guard,
};
pub use xhci::{
    CompletionCode, ContextSize, EndpointContext, EndpointType, EventRing, InputControlContext,
    ProducerRing, RawTrb, SlotContext, TRB_BYTES, TransferType, Trb, TrbType, UsbSpeed, XhciError,
    endpoint_id,
};
