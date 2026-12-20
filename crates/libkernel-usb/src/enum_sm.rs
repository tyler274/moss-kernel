//! Pure-safe xHCI port reset, device enumeration state machine, Input Context
//! builders, and USB HID boot-protocol keyboard polling helpers (`M6.8c`).
//!
//! Covers:
//! - Safe `PORTSC` read-modify-write helpers that never accidentally clear
//!   RW1C change bits or disable an enabled port (`PED` is RW1C in xHCI §5.4.8).
//! - Bounded [`reset_root_port`] handshake over the mockable [`PortMmio`] trait.
//! - Input Context layout builders for `Address Device` and `Configure Endpoint`
//!   (both 32-byte and 64-byte `HCCPARAMS1.CSZ` formats).
//! - USB HID boot-protocol keyboard control setup TRB builders (`SET_CONFIGURATION`,
//!   `SET_IDLE`, `SET_PROTOCOL(boot=0)`) and 8-byte Interrupt IN `Normal` TRB builder.
//! - Allocation-free [`XhciEnumState`] progression from root-hub port reset through
//!   `Enable Slot`, `Address Device`, `Configure Endpoint`, boot-protocol setup,
//!   and live HID keyboard `TransferEvent` polling with Linux `evdev` output.

use crate::hid::{KeyboardState, MAX_KEY_EVENTS, key_event_to_linux};
use crate::xhci::{
    CompletionCode, ContextSize, EndpointContext, InputControlContext, SlotContext, TransferType,
    Trb, UsbSpeed, XHCI_PORTSC_CCS, XHCI_PORTSC_CSC, XHCI_PORTSC_PEC, XHCI_PORTSC_PED,
    XHCI_PORTSC_PR, XHCI_PORTSC_PRC, XHCI_PORTSC_W1C_MASK, XHCI_PORTSC_WRC, XhciError, endpoint_id,
    parse_portsc_speed,
};

/// Mask of `PORTSC` bits safe to preserve across read-modify-write updates.
///
/// Clears both `XHCI_PORTSC_W1C_MASK` and `XHCI_PORTSC_PED` (which is RW1C in
/// xHCI §5.4.8, so writing `PED=1` back would disable the port!).
pub const XHCI_PORTSC_PRESERVE_MASK: u32 = !(XHCI_PORTSC_PED | XHCI_PORTSC_W1C_MASK);

/// Standard USB `SET_CONFIGURATION` request code (USB 2.0 §9.4.7).
pub const USB_REQ_SET_CONFIGURATION: u8 = 0x09;
/// USB HID class `SET_IDLE` request code (HID 1.11 §7.2.4).
pub const HID_REQ_SET_IDLE: u8 = 0x0A;
/// USB HID class `SET_PROTOCOL` request code (HID 1.11 §7.2.6).
pub const HID_REQ_SET_PROTOCOL: u8 = 0x0B;
/// Boot protocol value for `SET_PROTOCOL` (`wValue = 0`).
pub const HID_PROTOCOL_BOOT: u16 = 0;
/// Length of a USB HID boot-protocol keyboard report in bytes.
pub const HID_BOOT_KBD_REPORT_LEN: u16 = 8;

/// Errors produced by port reset and device enumeration state transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnumError {
    /// Port ID is `0` (xHCI root-hub ports are 1-based).
    InvalidPort,
    /// No device is connected (`PORTSC.CCS == 0`).
    NoDevice,
    /// Port reset did not complete within the poll iteration bound.
    ResetTimeout,
    /// Port did not enter enabled state (`PORTSC.PED == 1`) after reset.
    PortNotEnabled,
    /// Port speed ID could not be decoded from `PORTSC[13:10]`.
    UnknownSpeed(u32),
    /// Event arrived in an incompatible enumeration phase.
    InvalidPhase,
    /// Completion event carried a non-success xHCI completion code.
    CommandFailed(CompletionCode),
    /// `Enable Slot` returned an invalid slot ID (`0`).
    InvalidSlotId,
    /// Completion event targeted a different slot or endpoint than expected.
    UnexpectedTarget,
    /// Underlying TRB or context encoding error.
    Xhci(XhciError),
    /// Incoming HID report was shorter than 8 bytes.
    ShortHidReport,
}

impl From<XhciError> for EnumError {
    fn from(value: XhciError) -> Self {
        Self::Xhci(value)
    }
}

/// Abstract root-hub `PORTSC` register access (live MMIO or mock backend).
pub trait PortMmio {
    /// Read the 32-bit `PORTSC` register for 1-based root-hub `port`.
    fn read_portsc(&mut self, port: u8) -> u32;
    /// Write a 32-bit value to the `PORTSC` register for 1-based root-hub `port`.
    fn write_portsc(&mut self, port: u8, val: u32);
}

/// Compute the `PORTSC` write value that asserts Port Reset (`PR=1`) while
/// preserving non-RW1C control bits (such as `PP`) and never clearing `PED` or
/// unintended RW1C change flags.
pub const fn portsc_begin_reset(portsc: u32) -> u32 {
    (portsc & XHCI_PORTSC_PRESERVE_MASK) | XHCI_PORTSC_PR
}

/// Compute the `PORTSC` write value that clears only the specified RW1C bits
/// (`bits_to_clear & XHCI_PORTSC_W1C_MASK`) while preserving `PP` and leaving
/// `PED` untouched.
pub const fn portsc_clear_change_bits(portsc: u32, bits_to_clear: u32) -> u32 {
    (portsc & XHCI_PORTSC_PRESERVE_MASK) | (bits_to_clear & XHCI_PORTSC_W1C_MASK)
}

/// Returns `true` when `PORTSC` indicates port reset has finished (`PR == 0`
/// and either `PRC == 1` or USB3 warm-reset `WRC == 1`).
pub const fn portsc_reset_done(portsc: u32) -> bool {
    (portsc & XHCI_PORTSC_PR) == 0 && (portsc & (XHCI_PORTSC_PRC | XHCI_PORTSC_WRC)) != 0
}

/// Outcome of a successful [`reset_root_port`] handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortResetResult {
    /// 1-based root-hub port ID.
    pub port_id: u8,
    /// Negotiated USB speed read from `PORTSC[13:10]`.
    pub speed: UsbSpeed,
    /// Final `PORTSC` value observed after clearing reset-change bits.
    pub portsc: u32,
}

/// Reset a connected xHCI root-hub port using a bounded poll loop.
///
/// Follows xHCI §4.3.1: verifies `CCS == 1`, writes `PR = 1` without disturbing
/// `PED` or RW1C status bits, waits for `PR == 0 && (PRC | WRC) != 0`, clears
/// `PRC | WRC | CSC | PEC`, and verifies `CCS == 1 && PED == 1`.
pub fn reset_root_port<M: PortMmio>(
    mmio: &mut M,
    port_id: u8,
    max_iters: u32,
) -> Result<PortResetResult, EnumError> {
    if port_id == 0 {
        return Err(EnumError::InvalidPort);
    }
    let initial = mmio.read_portsc(port_id);
    if (initial & XHCI_PORTSC_CCS) == 0 {
        return Err(EnumError::NoDevice);
    }

    mmio.write_portsc(port_id, portsc_begin_reset(initial));

    let mut settled = None;
    let mut i = 0u32;
    while i < max_iters {
        let cur = mmio.read_portsc(port_id);
        if portsc_reset_done(cur) {
            settled = Some(cur);
            break;
        }
        i += 1;
    }
    let after_reset = settled.ok_or(EnumError::ResetTimeout)?;

    // Clear latched reset/connect/enable change flags without touching PED.
    mmio.write_portsc(
        port_id,
        portsc_clear_change_bits(
            after_reset,
            XHCI_PORTSC_PRC | XHCI_PORTSC_WRC | XHCI_PORTSC_CSC | XHCI_PORTSC_PEC,
        ),
    );

    let final_portsc = mmio.read_portsc(port_id);
    if (final_portsc & XHCI_PORTSC_CCS) == 0 {
        return Err(EnumError::NoDevice);
    }
    if (final_portsc & XHCI_PORTSC_PED) == 0 {
        return Err(EnumError::PortNotEnabled);
    }
    let speed = parse_portsc_speed(final_portsc).ok_or(EnumError::UnknownSpeed(final_portsc))?;

    Ok(PortResetResult {
        port_id,
        speed,
        portsc: final_portsc,
    })
}

/// Byte length of an xHCI Device Context (32 entries of 32 or 64 bytes).
pub const fn device_context_bytes(ctx_size: ContextSize) -> usize {
    32 * (ctx_size as usize)
}

/// Encoded `Address Device` Input Context (`ICC + Slot + EP0`, 96 or 192 bytes).
#[derive(Clone, Copy, Debug)]
pub struct AddressDeviceInputCtx {
    bytes: [u8; 192],
    len: usize,
}

impl AddressDeviceInputCtx {
    /// Active byte slice (`96` for 32-byte contexts, `192` for 64-byte contexts).
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// Build the Input Context for an `Address Device` command (xHCI §6.2.5).
pub fn build_address_device_input_ctx(
    ctx_size: ContextSize,
    speed: UsbSpeed,
    root_hub_port: u8,
    ep0_ring_phys: u64,
    ep0_dcs: bool,
) -> Result<AddressDeviceInputCtx, XhciError> {
    let cs = ctx_size as usize;
    let mut bytes = [0u8; 192];

    let icc = InputControlContext {
        drop_flags: 0,
        // Bit 0 = Slot Context, bit 1 = EP0 (DCI 1).
        add_flags: (1 << 0) | (1 << 1),
        configuration_value: 0,
        interface_number: 0,
        alternate_setting: 0,
    };
    let slot = SlotContext::root_device(speed, root_hub_port, 1)?;
    let ep0 = EndpointContext::control_ep0(speed, ep0_ring_phys, ep0_dcs)?;

    match ctx_size {
        ContextSize::Bytes32 => {
            bytes[0..32].copy_from_slice(&icc.to_bytes32());
            bytes[cs..cs + 32].copy_from_slice(&slot.to_bytes32()?);
            bytes[2 * cs..2 * cs + 32].copy_from_slice(&ep0.to_bytes32()?);
        }
        ContextSize::Bytes64 => {
            bytes[0..64].copy_from_slice(&icc.to_bytes64());
            bytes[cs..cs + 64].copy_from_slice(&slot.to_bytes64()?);
            bytes[2 * cs..2 * cs + 64].copy_from_slice(&ep0.to_bytes64()?);
        }
    }

    Ok(AddressDeviceInputCtx { bytes, len: 3 * cs })
}

/// Encoded components for a `Configure Endpoint` Input Context adding one
/// Interrupt IN endpoint (e.g., a USB HID boot-protocol keyboard).
///
/// Write `icc` at offset `0`, `slot` at `ctx_size`, and `ep` at
/// `(1 + ep_dci) * ctx_size` inside a zeroed Input Context DMA buffer of length
/// `33 * ctx_size`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfigureInterruptInCtx {
    /// Context stride (`32` or `64` bytes).
    pub ctx_size: ContextSize,
    /// Endpoint Device Context Index (`DCI`, odd in `3..=31`).
    pub ep_dci: u8,
    /// Byte offset of the Interrupt IN Endpoint Context within the Input Context.
    pub ep_offset: usize,
    /// Encoded Input Control Context (valid prefix of length `ctx_size`).
    pub icc: [u8; 64],
    /// Encoded Slot Context (valid prefix of length `ctx_size`).
    pub slot: [u8; 64],
    /// Encoded Interrupt IN Endpoint Context (valid prefix of length `ctx_size`).
    pub ep: [u8; 64],
}

/// Build the Input Context pieces needed to configure a HID Interrupt IN endpoint.
#[allow(clippy::too_many_arguments)]
pub fn build_configure_interrupt_in_ctx(
    ctx_size: ContextSize,
    speed: UsbSpeed,
    root_hub_port: u8,
    ep_num: u8,
    max_packet_size: u16,
    interval: u8,
    irq_ring_phys: u64,
    irq_dcs: bool,
    config_value: u8,
    interface_num: u8,
) -> Result<ConfigureInterruptInCtx, XhciError> {
    if ep_num == 0 {
        return Err(XhciError::InvalidEndpointNumber(0));
    }
    let ep_dci = endpoint_id(ep_num, true)?;
    let cs = ctx_size as usize;

    let icc_desc = InputControlContext {
        drop_flags: 0,
        add_flags: (1u32 << 0) | (1u32 << ep_dci),
        configuration_value: config_value,
        interface_number: interface_num,
        alternate_setting: 0,
    };
    let slot_desc = SlotContext::root_device(speed, root_hub_port, ep_dci)?;
    let ep_desc =
        EndpointContext::interrupt(true, max_packet_size, interval, 0, irq_ring_phys, irq_dcs)?;

    let mut icc = [0u8; 64];
    let mut slot = [0u8; 64];
    let mut ep = [0u8; 64];
    match ctx_size {
        ContextSize::Bytes32 => {
            icc[0..32].copy_from_slice(&icc_desc.to_bytes32());
            slot[0..32].copy_from_slice(&slot_desc.to_bytes32()?);
            ep[0..32].copy_from_slice(&ep_desc.to_bytes32()?);
        }
        ContextSize::Bytes64 => {
            icc[0..64].copy_from_slice(&icc_desc.to_bytes64());
            slot[0..64].copy_from_slice(&slot_desc.to_bytes64()?);
            ep[0..64].copy_from_slice(&ep_desc.to_bytes64()?);
        }
    }

    Ok(ConfigureInterruptInCtx {
        ctx_size,
        ep_dci,
        ep_offset: (1 + usize::from(ep_dci)) * cs,
        icc,
        slot,
        ep,
    })
}

/// Build the `[SetupStage, StatusStage]` TRB pair for USB `SET_CONFIGURATION`.
pub const fn hid_set_configuration_trbs(config_value: u8, interrupter: u16) -> [Trb; 2] {
    [
        Trb::SetupStage {
            bm_request_type: 0x00,
            b_request: USB_REQ_SET_CONFIGURATION,
            w_value: config_value as u16,
            w_index: 0,
            w_length: 0,
            trt: TransferType::NoData,
            interrupter,
            ioc: false,
        },
        Trb::StatusStage {
            dir_in: true,
            interrupter,
            ioc: true,
            chain: false,
        },
    ]
}

/// Build the `[SetupStage, StatusStage]` TRB pair for HID `SET_IDLE`.
pub const fn hid_set_idle_trbs(interface_num: u8, duration: u8, interrupter: u16) -> [Trb; 2] {
    [
        Trb::SetupStage {
            bm_request_type: 0x21,
            b_request: HID_REQ_SET_IDLE,
            w_value: (duration as u16) << 8,
            w_index: interface_num as u16,
            w_length: 0,
            trt: TransferType::NoData,
            interrupter,
            ioc: false,
        },
        Trb::StatusStage {
            dir_in: true,
            interrupter,
            ioc: true,
            chain: false,
        },
    ]
}

/// Build the `[SetupStage, StatusStage]` TRB pair for HID `SET_PROTOCOL(boot)`.
pub const fn hid_set_boot_protocol_trbs(interface_num: u8, interrupter: u16) -> [Trb; 2] {
    [
        Trb::SetupStage {
            bm_request_type: 0x21,
            b_request: HID_REQ_SET_PROTOCOL,
            w_value: HID_PROTOCOL_BOOT,
            w_index: interface_num as u16,
            w_length: 0,
            trt: TransferType::NoData,
            interrupter,
            ioc: false,
        },
        Trb::StatusStage {
            dir_in: true,
            interrupter,
            ioc: true,
            chain: false,
        },
    ]
}

/// Build a `Normal` TRB for receiving an 8-byte HID boot-protocol keyboard report.
pub const fn hid_kbd_interrupt_in_trb(report_buf_phys: u64, len: u16, interrupter: u16) -> Trb {
    Trb::Normal {
        data_ptr: report_buf_phys,
        len: len as u32,
        td_size: 0,
        interrupter,
        ioc: true,
        isp: true,
        chain: false,
        idt: false,
    }
}

/// Fixed-capacity batch of translated Linux `evdev` `(code, value)` key events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HidPollOutcome {
    events: [(u16, i32); MAX_KEY_EVENTS],
    len: usize,
    /// `true` when the HID report signaled rollover error (`0x01`/`0x02`/`0x03`).
    pub rollover_ignored: bool,
    /// `true` when the caller should re-arm the next Interrupt IN `Normal` TRB.
    pub rearm_needed: bool,
}

impl HidPollOutcome {
    /// Empty outcome.
    pub const fn empty(rollover_ignored: bool, rearm_needed: bool) -> Self {
        Self {
            events: [(0, 0); MAX_KEY_EVENTS],
            len: 0,
            rollover_ignored,
            rearm_needed,
        }
    }

    /// Number of translated Linux `(code, value)` events.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no key events were emitted.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Slice of translated Linux `(code, value)` events.
    pub fn as_slice(&self) -> &[(u16, i32)] {
        &self.events[..self.len]
    }
}

/// Enumeration lifecycle phase for one root-hub port hosting a boot keyboard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XhciEnumState {
    /// No device attached or not yet started.
    Disconnected,
    /// Port reset succeeded and negotiated `speed`.
    PortEnabled {
        /// Negotiated USB speed.
        speed: UsbSpeed,
    },
    /// `Enable Slot` command is in flight.
    EnablingSlot,
    /// Slot assigned; ready to submit `Address Device`.
    SlotEnabled {
        /// Assigned xHCI Slot ID (`1..=255`).
        slot_id: u8,
    },
    /// `Address Device` command is in flight.
    AddressingDevice {
        /// Target Slot ID.
        slot_id: u8,
    },
    /// Device addressed; ready to submit `Configure Endpoint`.
    Addressed {
        /// Target Slot ID.
        slot_id: u8,
    },
    /// `Configure Endpoint` command is in flight.
    ConfiguringEndpoint {
        /// Target Slot ID.
        slot_id: u8,
        /// Target Interrupt IN DCI.
        ep_dci: u8,
    },
    /// HID `SET_CONFIGURATION` / `SET_IDLE` / `SET_PROTOCOL(boot)` in flight.
    SettingBootProtocol {
        /// Target Slot ID.
        slot_id: u8,
        /// Target Interrupt IN DCI.
        ep_dci: u8,
    },
    /// Boot keyboard is live and polling Interrupt IN reports.
    HidPolling {
        /// Active Slot ID.
        slot_id: u8,
        /// Active Interrupt IN DCI.
        ep_dci: u8,
    },
    /// Enumeration failed closed with `EnumError`.
    Fault(EnumError),
}

impl XhciEnumState {
    /// Record a completed port reset.
    pub fn on_port_reset(&mut self, speed: UsbSpeed) -> Result<(), EnumError> {
        if !matches!(*self, Self::Disconnected) {
            return Err(EnumError::InvalidPhase);
        }
        *self = Self::PortEnabled { speed };
        Ok(())
    }

    /// Transition to `EnablingSlot`.
    pub fn begin_enable_slot(&mut self) -> Result<(), EnumError> {
        if !matches!(*self, Self::PortEnabled { .. }) {
            return Err(EnumError::InvalidPhase);
        }
        *self = Self::EnablingSlot;
        Ok(())
    }

    /// Transition to `AddressingDevice` once `SlotEnabled`.
    pub fn begin_address_device(&mut self) -> Result<u8, EnumError> {
        match *self {
            Self::SlotEnabled { slot_id } => {
                *self = Self::AddressingDevice { slot_id };
                Ok(slot_id)
            }
            _ => Err(EnumError::InvalidPhase),
        }
    }

    /// Transition to `ConfiguringEndpoint` once `Addressed`.
    pub fn begin_configure_endpoint(&mut self, ep_dci: u8) -> Result<u8, EnumError> {
        if !(3..=31).contains(&ep_dci) {
            return Err(EnumError::Xhci(XhciError::InvalidEndpointNumber(ep_dci)));
        }
        match *self {
            Self::Addressed { slot_id } => {
                *self = Self::ConfiguringEndpoint { slot_id, ep_dci };
                Ok(slot_id)
            }
            _ => Err(EnumError::InvalidPhase),
        }
    }

    /// Apply a `CommandCompletionEvent` to advance the enumeration phase.
    pub fn on_command_completion(
        &mut self,
        slot_id: u8,
        cc: CompletionCode,
    ) -> Result<(), EnumError> {
        if !cc.is_ok() {
            let err = EnumError::CommandFailed(cc);
            *self = Self::Fault(err);
            return Err(err);
        }
        match *self {
            Self::EnablingSlot => {
                if slot_id == 0 {
                    let err = EnumError::InvalidSlotId;
                    *self = Self::Fault(err);
                    return Err(err);
                }
                *self = Self::SlotEnabled { slot_id };
                Ok(())
            }
            Self::AddressingDevice { slot_id: expected } => {
                if slot_id != expected {
                    let err = EnumError::UnexpectedTarget;
                    *self = Self::Fault(err);
                    return Err(err);
                }
                *self = Self::Addressed { slot_id };
                Ok(())
            }
            Self::ConfiguringEndpoint {
                slot_id: expected,
                ep_dci,
            } => {
                if slot_id != expected {
                    let err = EnumError::UnexpectedTarget;
                    *self = Self::Fault(err);
                    return Err(err);
                }
                *self = Self::SettingBootProtocol { slot_id, ep_dci };
                Ok(())
            }
            _ => Err(EnumError::InvalidPhase),
        }
    }

    /// Apply a `TransferEvent` for EP0 control setup or HID Interrupt IN polling.
    ///
    /// - In `SettingBootProtocol`, `ep_dci == 1` (`CompletionCode::Success` or
    ///   `ShortPacket`) transitions to `HidPolling`.
    /// - In `HidPolling`, a matching `(slot_id, ep_dci)` decodes `report_bytes`
    ///   through `kbd` and returns translated Linux `(code, value)` events with
    ///   `rearm_needed = true`.
    pub fn on_transfer_event(
        &mut self,
        slot_id: u8,
        ep_dci: u8,
        cc: CompletionCode,
        report_bytes: &[u8],
        kbd: &mut KeyboardState,
    ) -> Result<HidPollOutcome, EnumError> {
        if !matches!(cc, CompletionCode::Success | CompletionCode::ShortPacket) {
            let err = EnumError::CommandFailed(cc);
            *self = Self::Fault(err);
            return Err(err);
        }
        match *self {
            Self::SettingBootProtocol {
                slot_id: expected,
                ep_dci: irq_ep_dci,
            } => {
                if slot_id != expected || ep_dci != 1 {
                    return Err(EnumError::UnexpectedTarget);
                }
                *self = Self::HidPolling {
                    slot_id: expected,
                    ep_dci: irq_ep_dci,
                };
                Ok(HidPollOutcome::empty(false, true))
            }
            Self::HidPolling {
                slot_id: expected_slot,
                ep_dci: expected_ep,
            } => {
                if slot_id != expected_slot || ep_dci != expected_ep {
                    return Err(EnumError::UnexpectedTarget);
                }
                let (batch, rollover_ignored) = kbd
                    .process_report(report_bytes)
                    .map_err(|_| EnumError::ShortHidReport)?;
                if rollover_ignored {
                    return Ok(HidPollOutcome::empty(true, true));
                }
                let mut out = HidPollOutcome::empty(false, true);
                for &ev in batch.as_slice() {
                    if let Some(pair) = key_event_to_linux(ev)
                        && out.len < MAX_KEY_EVENTS
                    {
                        out.events[out.len] = pair;
                        out.len += 1;
                    }
                }
                Ok(out)
            }
            _ => Err(EnumError::InvalidPhase),
        }
    }

    /// Hot-plug detach: resets the phase to `Disconnected` and releases all held keys.
    pub fn detach(&mut self, kbd: &mut KeyboardState) -> HidPollOutcome {
        let batch = kbd.detach();
        let mut out = HidPollOutcome::empty(false, false);
        for &ev in batch.as_slice() {
            if let Some(pair) = key_event_to_linux(ev)
                && out.len < MAX_KEY_EVENTS
            {
                out.events[out.len] = pair;
                out.len += 1;
            }
        }
        *self = Self::Disconnected;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xhci::{EventRing, ProducerRing, TrbType, XHCI_PORTSC_PP, endpoint_id};

    struct MockPortMmio {
        portsc: u32,
        writes: [u32; 8],
        write_count: usize,
        polls_until_done: u32,
        enable_after_reset: bool,
        speed_after_reset: UsbSpeed,
    }

    impl MockPortMmio {
        fn connected_with_pp(speed: UsbSpeed, polls_until_done: u32) -> Self {
            Self {
                portsc: XHCI_PORTSC_CCS | XHCI_PORTSC_PP | XHCI_PORTSC_CSC,
                writes: [0; 8],
                write_count: 0,
                polls_until_done,
                enable_after_reset: true,
                speed_after_reset: speed,
            }
        }
    }

    impl PortMmio for MockPortMmio {
        fn read_portsc(&mut self, _port: u8) -> u32 {
            if (self.portsc & XHCI_PORTSC_PR) != 0 {
                if self.polls_until_done == 0 {
                    self.portsc &= !XHCI_PORTSC_PR;
                    self.portsc |= XHCI_PORTSC_PRC;
                    if self.enable_after_reset {
                        self.portsc |= XHCI_PORTSC_PED;
                    }
                    self.portsc &= !(0x0f << 10);
                    self.portsc |= (self.speed_after_reset as u32) << 10;
                } else {
                    self.polls_until_done -= 1;
                }
            }
            self.portsc
        }

        fn write_portsc(&mut self, _port: u8, val: u32) {
            if self.write_count < self.writes.len() {
                self.writes[self.write_count] = val;
                self.write_count += 1;
            }
            // Real xHCI hardware: PED (bit 1) and W1C bits clear when written as 1!
            let clear_w1c = val & (XHCI_PORTSC_PED | XHCI_PORTSC_W1C_MASK);
            self.portsc &= !clear_w1c;
            if (val & XHCI_PORTSC_PR) != 0 {
                self.portsc |= XHCI_PORTSC_PR;
            }
            if (val & XHCI_PORTSC_PP) != 0 {
                self.portsc |= XHCI_PORTSC_PP;
            } else {
                self.portsc &= !XHCI_PORTSC_PP;
            }
        }
    }

    #[test]
    fn mock_mmio_port_reset_preserves_pp_and_ped() {
        let mut mmio = MockPortMmio::connected_with_pp(UsbSpeed::FullSpeed, 2);
        let res = reset_root_port(&mut mmio, 1, 16).expect("port reset succeeds");
        assert_eq!(res.port_id, 1);
        assert_eq!(res.speed, UsbSpeed::FullSpeed);
        assert_ne!(res.portsc & XHCI_PORTSC_PP, 0);
        assert_ne!(res.portsc & XHCI_PORTSC_PED, 0);
        assert_eq!(res.portsc & (XHCI_PORTSC_PRC | XHCI_PORTSC_CSC), 0);

        // First write asserted PR while keeping CCS+PP and NOT setting PED or CSC.
        assert_eq!(
            mmio.writes[0],
            XHCI_PORTSC_CCS | XHCI_PORTSC_PP | XHCI_PORTSC_PR
        );
        // Second write cleared PRC/WRC/CSC/PEC while NOT setting PED!
        assert_eq!(mmio.writes[1] & XHCI_PORTSC_PED, 0);
        assert_ne!(mmio.writes[1] & XHCI_PORTSC_PP, 0);

        // Disconnected port and port 0 fail cleanly.
        assert_eq!(
            reset_root_port(&mut mmio, 0, 4),
            Err(EnumError::InvalidPort)
        );
        let mut empty = MockPortMmio {
            portsc: XHCI_PORTSC_PP,
            writes: [0; 8],
            write_count: 0,
            polls_until_done: 0,
            enable_after_reset: false,
            speed_after_reset: UsbSpeed::FullSpeed,
        };
        assert_eq!(reset_root_port(&mut empty, 1, 4), Err(EnumError::NoDevice));

        // Reset timeout returns ResetTimeout.
        let mut slow = MockPortMmio::connected_with_pp(UsbSpeed::FullSpeed, 100);
        assert_eq!(
            reset_root_port(&mut slow, 1, 3),
            Err(EnumError::ResetTimeout)
        );
    }

    #[test]
    fn full_mock_enum_and_hid_kbd_poll_flow() {
        // 1. Reset root-hub port 2.
        let mut mmio = MockPortMmio::connected_with_pp(UsbSpeed::FullSpeed, 1);
        let reset = reset_root_port(&mut mmio, 2, 10).unwrap();

        let mut cmd_ring = ProducerRing::<8>::new(0x10_0000).unwrap();
        let mut evt_ring = EventRing::<8>::new(0x20_0000).unwrap();
        let mut ep0_ring = ProducerRing::<8>::new(0x30_0000).unwrap();
        let mut irq_ring = ProducerRing::<8>::new(0x40_0000).unwrap();
        let mut state = XhciEnumState::Disconnected;
        let mut kbd = KeyboardState::new();

        state.on_port_reset(reset.speed).unwrap();
        state.begin_enable_slot().unwrap();

        // 2. EnableSlot -> CommandCompletionEvent(slot_id = 1).
        let es_phys = cmd_ring.enqueue(Trb::EnableSlot { slot_type: 0 }).unwrap();
        let ev1 = Trb::CommandCompletionEvent {
            cmd_trb_ptr: es_phys,
            cmd_param: 0,
            completion_code: CompletionCode::Success,
            vf_id: 0,
            slot_id: 1,
        };
        evt_ring.write_slot(0, ev1.encode(true).unwrap()).unwrap();
        let (trb, _) = evt_ring.poll_decoded().unwrap().unwrap();
        if let Trb::CommandCompletionEvent {
            cmd_trb_ptr,
            slot_id,
            completion_code,
            ..
        } = trb
        {
            cmd_ring.complete_up_to(cmd_trb_ptr).unwrap();
            state
                .on_command_completion(slot_id, completion_code)
                .unwrap();
        } else {
            panic!("expected CommandCompletionEvent");
        }

        // 3. AddressDevice with 32-byte Input Context.
        let slot_id = state.begin_address_device().unwrap();
        let addr_ctx = build_address_device_input_ctx(
            ContextSize::Bytes32,
            reset.speed,
            reset.port_id,
            ep0_ring.base_phys(),
            ep0_ring.pcs(),
        )
        .unwrap();
        assert_eq!(addr_ctx.as_bytes().len(), 96);
        let ad_phys = cmd_ring
            .enqueue(Trb::AddressDevice {
                input_ctx_ptr: 0x50_0000,
                slot_id,
                bsr: false,
            })
            .unwrap();
        cmd_ring.complete_up_to(ad_phys).unwrap();
        state
            .on_command_completion(slot_id, CompletionCode::Success)
            .unwrap();

        // 4. ConfigureEndpoint for Interrupt IN EP1 (DCI 3) with 64-byte contexts.
        let ep_dci = endpoint_id(1, true).unwrap();
        assert_eq!(ep_dci, 3);
        let cfg_ctx = build_configure_interrupt_in_ctx(
            ContextSize::Bytes64,
            reset.speed,
            reset.port_id,
            1,
            8,
            10,
            irq_ring.base_phys(),
            irq_ring.pcs(),
            1,
            0,
        )
        .unwrap();
        assert_eq!(cfg_ctx.ep_offset, 4 * 64);
        assert_eq!(state.begin_configure_endpoint(ep_dci).unwrap(), slot_id);
        let ce_phys = cmd_ring
            .enqueue(Trb::ConfigureEndpoint {
                input_ctx_ptr: 0x60_0000,
                slot_id,
                deconfigure: false,
            })
            .unwrap();
        cmd_ring.complete_up_to(ce_phys).unwrap();
        state
            .on_command_completion(slot_id, CompletionCode::Success)
            .unwrap();

        // 5. Enqueue SET_CONFIGURATION, SET_IDLE, SET_PROTOCOL(boot) on EP0.
        for pair in [
            hid_set_configuration_trbs(1, 0),
            hid_set_idle_trbs(0, 0, 0),
            hid_set_boot_protocol_trbs(0, 0),
        ] {
            for trb in pair {
                ep0_ring.enqueue(trb).unwrap();
            }
        }
        let setup_out = state
            .on_transfer_event(slot_id, 1, CompletionCode::Success, &[], &mut kbd)
            .unwrap();
        assert!(setup_out.is_empty());
        assert!(setup_out.rearm_needed);
        assert_eq!(state, XhciEnumState::HidPolling { slot_id, ep_dci });

        // 6. Prime Interrupt IN Normal TRB and deliver boot keyboard report: LeftShift + 'A'.
        let in_trb = hid_kbd_interrupt_in_trb(0x70_0000, HID_BOOT_KBD_REPORT_LEN, 0);
        assert_eq!(
            in_trb.encode(true).unwrap().trb_type(),
            Some(TrbType::Normal)
        );
        let in_phys = irq_ring.enqueue(in_trb).unwrap();
        irq_ring.complete_up_to(in_phys).unwrap();

        let press = state
            .on_transfer_event(
                slot_id,
                ep_dci,
                CompletionCode::Success,
                &[0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00],
                &mut kbd,
            )
            .unwrap();
        assert!(press.rearm_needed);
        assert!(!press.rollover_ignored);
        assert_eq!(press.as_slice(), &[(42, 1), (30, 1)]);

        // 7. Phantom/rollover error preserves held state and emits no spurious releases.
        let ro = state
            .on_transfer_event(
                slot_id,
                ep_dci,
                CompletionCode::ShortPacket,
                &[0x00, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01],
                &mut kbd,
            )
            .unwrap();
        assert!(ro.rollover_ignored);
        assert!(ro.rearm_needed);
        assert!(ro.is_empty());

        // 8. Release both via hot-plug detach.
        let detached = state.detach(&mut kbd);
        assert_eq!(detached.as_slice(), &[(42, 0), (30, 0)]);
        assert!(!detached.rearm_needed);
        assert_eq!(state, XhciEnumState::Disconnected);
    }

    #[test]
    fn enum_state_fails_closed_on_errors() {
        let mut s = XhciEnumState::Disconnected;
        assert_eq!(s.begin_enable_slot(), Err(EnumError::InvalidPhase));
        s.on_port_reset(UsbSpeed::HighSpeed).unwrap();
        s.begin_enable_slot().unwrap();
        assert_eq!(
            s.on_command_completion(0, CompletionCode::Success),
            Err(EnumError::InvalidSlotId)
        );
        assert_eq!(s, XhciEnumState::Fault(EnumError::InvalidSlotId));

        let mut s2 = XhciEnumState::EnablingSlot;
        assert_eq!(
            s2.on_command_completion(1, CompletionCode::NoSlotsAvailable),
            Err(EnumError::CommandFailed(CompletionCode::NoSlotsAvailable))
        );
        assert_eq!(
            s2,
            XhciEnumState::Fault(EnumError::CommandFailed(CompletionCode::NoSlotsAvailable))
        );
    }
}
