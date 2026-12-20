//! Pure-safe xHCI TRB codecs, ring state machines, and Slot/Endpoint context builders.
//!
//! Covers:
//! - 16-byte [`RawTrb`] and typed [`Trb`] encode/decode for `Normal`, `SetupStage`,
//!   `DataStage`, `StatusStage`, `Link`, `EnableSlot`, `AddressDevice`,
//!   `ConfigureEndpoint`, `TransferEvent`, and `CommandCompletionEvent`.
//! - [`ProducerRing<N>`] with automatic Link TRB wrap at slot `N - 1`, Producer Cycle
//!   State (`PCS`) toggle, strictly bounded `in_flight < N - 1`, active-window
//!   completion validation, and clean reset.
//! - [`EventRing<N>`] with Consumer Cycle State (`CCS`) parity tracking across wraps,
//!   ERDP / EHB helpers, and zero stale-event replay.
//! - [`InputControlContext`], [`SlotContext`], and [`EndpointContext`] builders for
//!   USB 2.0 / 3.x / 3.2 control, bulk, interrupt, and isochronous endpoints.

/// Size in bytes of a single xHCI Transfer Request Block (TRB).
pub const TRB_BYTES: usize = 16;

/// Mask enforcing 16-byte alignment for TRB/context pointers.
const TRB_ALIGN_MASK: u64 = 0x0f;

/// Bit 0 of `control`: Cycle bit (`C`).
const TRB_CYCLE_BIT: u32 = 1 << 0;
/// Bit 1 of Link TRB `control`: Toggle Cycle (`TC`).
const LINK_TOGGLE_CYCLE: u32 = 1 << 1;
/// Bit 2 of Transfer Event `control`: Event Data (`ED`).
const EVENT_DATA_BIT: u32 = 1 << 2;
/// Bit 2 of Normal/DataStage `control`: Interrupt-on-Short Packet (`ISP`).
const TRB_ISP_BIT: u32 = 1 << 2;
/// Bit 4 of `control`: Chain bit (`CH`).
const TRB_CHAIN_BIT: u32 = 1 << 4;
/// Bit 5 of `control`: Interrupt On Completion (`IOC`).
const TRB_IOC_BIT: u32 = 1 << 5;
/// Bit 6 of `control`: Immediate Data (`IDT`).
const TRB_IDT_BIT: u32 = 1 << 6;
/// Bit 9 of AddressDevice / ConfigureEndpoint `control`: `BSR` / `DC`.
const CMD_BSR_OR_DC_BIT: u32 = 1 << 9;
/// Bit 16 of DataStage / StatusStage `control`: Direction IN (`DIR`).
const TRB_DIR_IN_BIT: u32 = 1 << 16;
/// Maximum transfer length representable in a 17-bit Normal/DataStage field.
const MAX_TRANSFER_LEN: u32 = 0x1_ffff;
/// Maximum 5-bit `TD Size` field.
const MAX_TD_SIZE: u8 = 0x1f;
/// Maximum 10-bit `Interrupter Target` field.
const MAX_INTERRUPTER_TARGET: u16 = 0x3ff;
/// Maximum 5-bit slot type / endpoint ID field.
const MAX_5BIT: u8 = 0x1f;
/// Event Ring Dequeue Pointer `Event Handler Busy` bit (xHCI §5.5.2.3.3).
pub const ERDP_EHB_BIT: u64 = 1 << 3;

/// PCI base class code for Serial Bus Controllers (`0x0c`).
pub const XHCI_PCI_CLASS: u8 = 0x0c;
/// PCI subclass code for USB Controllers (`0x03`).
pub const XHCI_PCI_SUBCLASS: u8 = 0x03;
/// PCI programming interface for xHCI (`0x30`, combined class `0x0c0330`).
pub const XHCI_PCI_PROG_IF: u8 = 0x30;

/// Returns `true` when `(class, subclass, prog_if)` matches xHCI (`0x0c0330`).
pub const fn is_xhci_pci_class(class: u8, subclass: u8, prog_if: u8) -> bool {
    class == XHCI_PCI_CLASS && subclass == XHCI_PCI_SUBCLASS && prog_if == XHCI_PCI_PROG_IF
}

/// xHCI `USBCMD` bits (xHCI §5.4.1).
pub const XHCI_USBCMD_RS: u32 = 1 << 0;
/// Host Controller Reset (`HCRST`).
pub const XHCI_USBCMD_HCRST: u32 = 1 << 1;
/// Interrupter Enable (`INTE`).
pub const XHCI_USBCMD_INTE: u32 = 1 << 2;

/// xHCI `USBSTS` bits (xHCI §5.4.2).
pub const XHCI_USBSTS_HCH: u32 = 1 << 0;
/// Host System Error (`HSE`).
pub const XHCI_USBSTS_HSE: u32 = 1 << 2;
/// Event Interrupt (`EINT`, RW1C).
pub const XHCI_USBSTS_EINT: u32 = 1 << 3;
/// Port Change Detect (`PCD`, RW1C).
pub const XHCI_USBSTS_PCD: u32 = 1 << 4;
/// Controller Not Ready (`CNR`).
pub const XHCI_USBSTS_CNR: u32 = 1 << 11;

/// xHCI `PORTSC` bits (xHCI §5.4.8).
pub const XHCI_PORTSC_CCS: u32 = 1 << 0;
/// Port Enabled/Disabled (`PED`, RW1C).
pub const XHCI_PORTSC_PED: u32 = 1 << 1;
/// Port Reset (`PR`, RW1S).
pub const XHCI_PORTSC_PR: u32 = 1 << 4;
/// Port Power (`PP`, RW).
pub const XHCI_PORTSC_PP: u32 = 1 << 9;
/// Connect Status Change (`CSC`, RW1C).
pub const XHCI_PORTSC_CSC: u32 = 1 << 17;
/// Port Enabled/Disabled Change (`PEC`, RW1C).
pub const XHCI_PORTSC_PEC: u32 = 1 << 18;
/// Warm Port Reset Change (`WRC`, RW1C).
pub const XHCI_PORTSC_WRC: u32 = 1 << 19;
/// Over-current Change (`OCC`, RW1C).
pub const XHCI_PORTSC_OCC: u32 = 1 << 20;
/// Port Reset Change (`PRC`, RW1C).
pub const XHCI_PORTSC_PRC: u32 = 1 << 21;
/// Port Link State Change (`PLC`, RW1C).
pub const XHCI_PORTSC_PLC: u32 = 1 << 22;
/// Port Config Error Change (`CEC`, RW1C).
pub const XHCI_PORTSC_CEC: u32 = 1 << 23;
/// Mask of all RW1C change bits in `PORTSC` so RMW writes never clear them accidentally.
pub const XHCI_PORTSC_W1C_MASK: u32 = XHCI_PORTSC_CSC
    | XHCI_PORTSC_PEC
    | XHCI_PORTSC_WRC
    | XHCI_PORTSC_OCC
    | XHCI_PORTSC_PRC
    | XHCI_PORTSC_PLC
    | XHCI_PORTSC_CEC;

/// Extract `MaxSlots` (`HCSPARAMS1[7:0]`).
pub const fn parse_hcsparams1_max_slots(hcsparams1: u32) -> u8 {
    (hcsparams1 & 0xff) as u8
}

/// Extract `MaxIntrs` (`HCSPARAMS1[18:8]`).
pub const fn parse_hcsparams1_max_intrs(hcsparams1: u32) -> u16 {
    ((hcsparams1 >> 8) & 0x7ff) as u16
}

/// Extract `MaxPorts` (`HCSPARAMS1[31:24]`).
pub const fn parse_hcsparams1_max_ports(hcsparams1: u32) -> u8 {
    ((hcsparams1 >> 24) & 0xff) as u8
}

/// Extract [`ContextSize`] from `HCCPARAMS1.CSZ` (bit 2).
pub const fn parse_hccparams1_context_size(hccparams1: u32) -> ContextSize {
    if (hccparams1 & (1 << 2)) != 0 {
        ContextSize::Bytes64
    } else {
        ContextSize::Bytes32
    }
}

/// Extract the protocol speed ID from `PORTSC[13:10]` (xHCI §5.4.8).
pub const fn parse_portsc_speed(portsc: u32) -> Option<UsbSpeed> {
    UsbSpeed::from_u8(((portsc >> 10) & 0x0f) as u8)
}

/// Encode a 16-byte Event Ring Segment Table Entry (xHCI §6.5, Table 6-92).
///
/// Requires `ring_base_phys` to be 16-byte aligned and `ring_size >= 1`.
pub fn encode_erst_entry(ring_base_phys: u64, ring_size: u16) -> Result<[u8; 16], XhciError> {
    if (ring_base_phys & TRB_ALIGN_MASK) != 0 {
        return Err(XhciError::UnalignedPointer);
    }
    if ring_size == 0 {
        return Err(XhciError::InvalidCapacity);
    }
    let mut out = [0u8; 16];
    let base = ring_base_phys.to_le_bytes();
    out[0..8].copy_from_slice(&base);
    let sz = ring_size.to_le_bytes();
    out[8..10].copy_from_slice(&sz);
    Ok(out)
}

/// Errors returned by xHCI TRB, ring, and context operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XhciError {
    /// TRB type code is not recognized by [`Trb::decode`].
    InvalidTrbType(u8),
    /// Setup Stage `TRT` field has the reserved value `1`.
    InvalidTrt(u8),
    /// A TRB field exceeds its xHCI bit-width or violates a specification rule.
    InvalidField(&'static str),
    /// Pointer is not 16-byte aligned (or overflows ring span).
    UnalignedPointer,
    /// Producer ring is at capacity (`in_flight == N - 2 < N - 1`).
    RingFull,
    /// Producer ring has no in-flight TRBs to complete.
    RingEmpty,
    /// Ring capacity is too small (`ProducerRing` requires `N >= 3`; `EventRing` requires `N >= 1`).
    InvalidCapacity,
    /// Context field violates xHCI architectural bounds.
    InvalidContext(&'static str),
    /// USB endpoint number is outside `0..=15`.
    InvalidEndpointNumber(u8),
    /// Slot ID is outside `1..=255`.
    SlotOutOfRange(u8),
    /// Completion pointer does not match any active in-flight TRB.
    StaleEvent,
}

/// xHCI TRB Type codes (xHCI §6.4.6, Table 6-91).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TrbType {
    /// Normal TRB (type 1).
    Normal = 1,
    /// Setup Stage TRB (type 2).
    SetupStage = 2,
    /// Data Stage TRB (type 3).
    DataStage = 3,
    /// Status Stage TRB (type 4).
    StatusStage = 4,
    /// Link TRB (type 6).
    Link = 6,
    /// Enable Slot Command TRB (type 9).
    EnableSlot = 9,
    /// Disable Slot Command TRB (type 10).
    DisableSlot = 10,
    /// Address Device Command TRB (type 11).
    AddressDevice = 11,
    /// Configure Endpoint Command TRB (type 12).
    ConfigureEndpoint = 12,
    /// Transfer Event TRB (type 32).
    TransferEvent = 32,
    /// Command Completion Event TRB (type 33).
    CommandCompletionEvent = 33,
    /// Port Status Change Event TRB (type 34).
    PortStatusChangeEvent = 34,
}

impl TrbType {
    /// Convert a raw 6-bit TRB type field into [`TrbType`].
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Normal),
            2 => Some(Self::SetupStage),
            3 => Some(Self::DataStage),
            4 => Some(Self::StatusStage),
            6 => Some(Self::Link),
            9 => Some(Self::EnableSlot),
            10 => Some(Self::DisableSlot),
            11 => Some(Self::AddressDevice),
            12 => Some(Self::ConfigureEndpoint),
            32 => Some(Self::TransferEvent),
            33 => Some(Self::CommandCompletionEvent),
            34 => Some(Self::PortStatusChangeEvent),
            _ => None,
        }
    }

    /// Return the numeric 6-bit TRB type code.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Setup Stage Transfer Type (`TRT`, xHCI §6.4.1.2.1).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransferType {
    /// No Data Stage (control transfer without data).
    NoData = 0,
    /// OUT Data Stage.
    OutData = 2,
    /// IN Data Stage.
    InData = 3,
}

impl TransferType {
    /// Decode a 2-bit `TRT` field (`1` is reserved).
    pub const fn from_u8(raw: u8) -> Result<Self, XhciError> {
        match raw {
            0 => Ok(Self::NoData),
            2 => Ok(Self::OutData),
            3 => Ok(Self::InData),
            _ => Err(XhciError::InvalidTrt(raw)),
        }
    }
}

/// xHCI TRB Completion Codes (xHCI §6.4.5, Table 6-90).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CompletionCode {
    /// Invalid (0).
    Invalid,
    /// Success (1).
    Success,
    /// Data Buffer Error (2).
    DataBufferError,
    /// Babble Detected Error (3).
    BabbleDetected,
    /// USB Transaction Error (4).
    UsbTransactionError,
    /// TRB Error (5).
    TrbError,
    /// Stall Error (6).
    StallError,
    /// Resource Error (7).
    ResourceError,
    /// Bandwidth Error (8).
    BandwidthError,
    /// No Slots Available Error (9).
    NoSlotsAvailable,
    /// Slot Not Enabled Error (11).
    SlotNotEnabled,
    /// Endpoint Not Enabled Error (12).
    EndpointNotEnabled,
    /// Short Packet (13).
    ShortPacket,
    /// Ring Underrun (14).
    RingUnderrun,
    /// Ring Overrun (15).
    RingOverrun,
    /// Parameter Error (17).
    ParameterError,
    /// Context State Error (19).
    ContextStateError,
    /// Event Ring Full Error (21).
    EventRingFull,
    /// Command Ring Stopped (24).
    CommandRingStopped,
    /// Command Aborted (25).
    CommandAborted,
    /// Stopped (26).
    Stopped,
    /// Stopped - Length Invalid (27).
    StoppedLengthInvalid,
    /// Any other vendor/reserved 8-bit completion code.
    Other(u8),
}

impl CompletionCode {
    /// Decode an 8-bit completion code.
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Invalid,
            1 => Self::Success,
            2 => Self::DataBufferError,
            3 => Self::BabbleDetected,
            4 => Self::UsbTransactionError,
            5 => Self::TrbError,
            6 => Self::StallError,
            7 => Self::ResourceError,
            8 => Self::BandwidthError,
            9 => Self::NoSlotsAvailable,
            11 => Self::SlotNotEnabled,
            12 => Self::EndpointNotEnabled,
            13 => Self::ShortPacket,
            14 => Self::RingUnderrun,
            15 => Self::RingOverrun,
            17 => Self::ParameterError,
            19 => Self::ContextStateError,
            21 => Self::EventRingFull,
            24 => Self::CommandRingStopped,
            25 => Self::CommandAborted,
            26 => Self::Stopped,
            27 => Self::StoppedLengthInvalid,
            other => Self::Other(other),
        }
    }

    /// Encode back to an 8-bit completion code.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Invalid => 0,
            Self::Success => 1,
            Self::DataBufferError => 2,
            Self::BabbleDetected => 3,
            Self::UsbTransactionError => 4,
            Self::TrbError => 5,
            Self::StallError => 6,
            Self::ResourceError => 7,
            Self::BandwidthError => 8,
            Self::NoSlotsAvailable => 9,
            Self::SlotNotEnabled => 11,
            Self::EndpointNotEnabled => 12,
            Self::ShortPacket => 13,
            Self::RingUnderrun => 14,
            Self::RingOverrun => 15,
            Self::ParameterError => 17,
            Self::ContextStateError => 19,
            Self::EventRingFull => 21,
            Self::CommandRingStopped => 24,
            Self::CommandAborted => 25,
            Self::Stopped => 26,
            Self::StoppedLengthInvalid => 27,
            Self::Other(v) => v,
        }
    }

    /// Return `true` for normal success or short-packet completion.
    pub const fn is_ok(self) -> bool {
        matches!(self, Self::Success | Self::ShortPacket)
    }
}

/// Raw 16-byte xHCI Transfer Request Block (`parameter`, `status`, `control`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawTrb {
    /// Bytes 0..8 (little-endian).
    pub parameter: u64,
    /// Bytes 8..12 (little-endian).
    pub status: u32,
    /// Bytes 12..16 (little-endian).
    pub control: u32,
}

impl RawTrb {
    /// All-zero TRB (`cycle = false`, type `0`).
    pub const ZERO: Self = Self {
        parameter: 0,
        status: 0,
        control: 0,
    };

    /// Encode this TRB into 16 little-endian wire bytes.
    pub const fn to_bytes(self) -> [u8; TRB_BYTES] {
        let p = self.parameter.to_le_bytes();
        let s = self.status.to_le_bytes();
        let c = self.control.to_le_bytes();
        [
            p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], s[0], s[1], s[2], s[3], c[0], c[1],
            c[2], c[3],
        ]
    }

    /// Decode a TRB from 16 little-endian wire bytes.
    pub const fn from_bytes(bytes: &[u8; TRB_BYTES]) -> Self {
        let parameter = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let status = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let control = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        Self {
            parameter,
            status,
            control,
        }
    }

    /// Return the cycle bit (`control[0]`).
    pub const fn cycle_bit(&self) -> bool {
        (self.control & TRB_CYCLE_BIT) != 0
    }

    /// Set the cycle bit (`control[0]`).
    pub const fn set_cycle_bit(&mut self, cycle: bool) {
        if cycle {
            self.control |= TRB_CYCLE_BIT;
        } else {
            self.control &= !TRB_CYCLE_BIT;
        }
    }

    /// Return the raw 6-bit TRB type (`control[15:10]`).
    pub const fn trb_type_raw(&self) -> u8 {
        ((self.control >> 10) & 0x3f) as u8
    }

    /// Return the parsed [`TrbType`], if supported.
    pub const fn trb_type(&self) -> Option<TrbType> {
        TrbType::from_u8(self.trb_type_raw())
    }

    /// Return the Toggle Cycle (`TC`) bit for a Link TRB (`control[1]`).
    pub const fn toggle_cycle(&self) -> bool {
        (self.control & LINK_TOGGLE_CYCLE) != 0
    }

    /// Return the Interrupt On Completion (`IOC`) bit (`control[5]`).
    pub const fn ioc(&self) -> bool {
        (self.control & TRB_IOC_BIT) != 0
    }

    /// Return the completion code (`status[31:24]`) for Event TRBs.
    pub const fn completion_code(&self) -> CompletionCode {
        CompletionCode::from_u8((self.status >> 24) as u8)
    }

    /// Return the Slot ID (`control[31:24]`) for Command/Event TRBs.
    pub const fn slot_id(&self) -> u8 {
        (self.control >> 24) as u8
    }

    /// Return the Endpoint ID (`control[20:16]`) for Transfer Event TRBs.
    pub const fn endpoint_id(&self) -> u8 {
        ((self.control >> 16) & 0x1f) as u8
    }
}

/// Typed representation of the 10 core xHCI TRB kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trb {
    /// Normal transfer TRB.
    Normal {
        /// Data buffer physical address (or inline payload when `idt` is true).
        data_ptr: u64,
        /// Transfer length (17 bits, `0..=0x1_FFFF`).
        len: u32,
        /// Remaining packets in TD (5 bits, `0..=31`).
        td_size: u8,
        /// Interrupter target index (10 bits, `0..=1023`).
        interrupter: u16,
        /// Interrupt On Completion.
        ioc: bool,
        /// Interrupt on Short Packet.
        isp: bool,
        /// Chain to next TRB in TD.
        chain: bool,
        /// Immediate Data flag.
        idt: bool,
    },
    /// Control transfer Setup Stage TRB (`IDT=1`, `transfer_len=8`).
    SetupStage {
        /// USB `bmRequestType`.
        bm_request_type: u8,
        /// USB `bRequest`.
        b_request: u8,
        /// USB `wValue`.
        w_value: u16,
        /// USB `wIndex`.
        w_index: u16,
        /// USB `wLength`.
        w_length: u16,
        /// Control Transfer Type (`TRT`).
        trt: TransferType,
        /// Interrupter target index (10 bits).
        interrupter: u16,
        /// Interrupt On Completion.
        ioc: bool,
    },
    /// Control transfer Data Stage TRB.
    DataStage {
        /// Data buffer physical address (or inline payload when `idt` is true).
        data_ptr: u64,
        /// Transfer length (17 bits, `0..=0x1_FFFF`).
        len: u32,
        /// Remaining packets in TD (5 bits).
        td_size: u8,
        /// `true` for IN (device-to-host), `false` for OUT.
        dir_in: bool,
        /// Interrupter target index (10 bits).
        interrupter: u16,
        /// Interrupt On Completion.
        ioc: bool,
        /// Interrupt on Short Packet.
        isp: bool,
        /// Chain bit.
        chain: bool,
        /// Immediate Data flag.
        idt: bool,
    },
    /// Control transfer Status Stage TRB.
    StatusStage {
        /// `true` for IN status stage, `false` for OUT.
        dir_in: bool,
        /// Interrupter target index (10 bits).
        interrupter: u16,
        /// Interrupt On Completion.
        ioc: bool,
        /// Chain bit.
        chain: bool,
    },
    /// Link TRB wrapping a Producer/Command/Transfer ring segment.
    Link {
        /// Next ring segment physical address (16-byte aligned).
        segment_ptr: u64,
        /// Interrupter target index (10 bits).
        interrupter: u16,
        /// Toggle Cycle (`TC`) bit.
        toggle_cycle: bool,
        /// Chain bit.
        chain: bool,
        /// Interrupt On Completion.
        ioc: bool,
    },
    /// Enable Slot Command TRB.
    EnableSlot {
        /// 5-bit slot type (`0..=31`).
        slot_type: u8,
    },
    /// Disable Slot Command TRB (xHCI §6.4.3.3).
    DisableSlot {
        /// Target Slot ID (`1..=255`).
        slot_id: u8,
    },
    /// Address Device Command TRB.
    AddressDevice {
        /// Input Context physical address (16-byte aligned).
        input_ctx_ptr: u64,
        /// Assigned Slot ID (`1..=255`).
        slot_id: u8,
        /// Block Set Address Request (`BSR`).
        bsr: bool,
    },
    /// Configure Endpoint Command TRB.
    ConfigureEndpoint {
        /// Input Context physical address (16-byte aligned).
        input_ctx_ptr: u64,
        /// Target Slot ID (`1..=255`).
        slot_id: u8,
        /// Deconfigure (`DC`).
        deconfigure: bool,
    },
    /// Transfer Event TRB delivered via Event Ring.
    TransferEvent {
        /// Pointer to the completing Transfer TRB (or inline event data when `event_data`).
        trb_ptr: u64,
        /// Residual transfer length (24 bits, `0..=0xFF_FFFF`).
        transfer_len: u32,
        /// Completion code.
        completion_code: CompletionCode,
        /// Event Data (`ED`) bit.
        event_data: bool,
        /// Endpoint ID / DCI (5 bits, `0..=31`).
        endpoint_id: u8,
        /// Slot ID (`0..=255`).
        slot_id: u8,
    },
    /// Command Completion Event TRB delivered via Event Ring.
    CommandCompletionEvent {
        /// Physical address of the completing command TRB (16-byte aligned).
        cmd_trb_ptr: u64,
        /// 24-bit command completion parameter.
        cmd_param: u32,
        /// Completion code.
        completion_code: CompletionCode,
        /// Virtual Function ID (`0..=255`).
        vf_id: u8,
        /// Slot ID (`0..=255`).
        slot_id: u8,
    },
    /// Port Status Change Event TRB delivered via Event Ring (xHCI §6.4.2.3).
    PortStatusChangeEvent {
        /// 1-based root hub port ID (`1..=255`).
        port_id: u8,
        /// Completion code (normally [`CompletionCode::Success`]).
        completion_code: CompletionCode,
    },
}

const fn ctrl_header(trb_type: TrbType, cycle: bool) -> u32 {
    ((trb_type.as_u8() as u32) << 10) | (cycle as u32)
}

impl Trb {
    /// Encode this typed TRB into a [`RawTrb`] with the given `cycle` bit.
    pub fn encode(&self, cycle: bool) -> Result<RawTrb, XhciError> {
        match *self {
            Self::Normal {
                data_ptr,
                len,
                td_size,
                interrupter,
                ioc,
                isp,
                chain,
                idt,
            } => {
                if len > MAX_TRANSFER_LEN {
                    return Err(XhciError::InvalidField("Normal.len > 17 bits"));
                }
                if td_size > MAX_TD_SIZE {
                    return Err(XhciError::InvalidField("Normal.td_size > 5 bits"));
                }
                if interrupter > MAX_INTERRUPTER_TARGET {
                    return Err(XhciError::InvalidField("Normal.interrupter > 10 bits"));
                }
                let status = len | ((td_size as u32) << 17) | ((interrupter as u32) << 22);
                let mut control = ctrl_header(TrbType::Normal, cycle);
                if isp {
                    control |= TRB_ISP_BIT;
                }
                if chain {
                    control |= TRB_CHAIN_BIT;
                }
                if ioc {
                    control |= TRB_IOC_BIT;
                }
                if idt {
                    control |= TRB_IDT_BIT;
                }
                Ok(RawTrb {
                    parameter: data_ptr,
                    status,
                    control,
                })
            }
            Self::SetupStage {
                bm_request_type,
                b_request,
                w_value,
                w_index,
                w_length,
                trt,
                interrupter,
                ioc,
            } => {
                if interrupter > MAX_INTERRUPTER_TARGET {
                    return Err(XhciError::InvalidField("SetupStage.interrupter > 10 bits"));
                }
                let parameter = u64::from_le_bytes([
                    bm_request_type,
                    b_request,
                    (w_value & 0xff) as u8,
                    (w_value >> 8) as u8,
                    (w_index & 0xff) as u8,
                    (w_index >> 8) as u8,
                    (w_length & 0xff) as u8,
                    (w_length >> 8) as u8,
                ]);
                let status = 8u32 | ((interrupter as u32) << 22);
                let mut control =
                    ctrl_header(TrbType::SetupStage, cycle) | TRB_IDT_BIT | ((trt as u32) << 16);
                if ioc {
                    control |= TRB_IOC_BIT;
                }
                Ok(RawTrb {
                    parameter,
                    status,
                    control,
                })
            }
            Self::DataStage {
                data_ptr,
                len,
                td_size,
                dir_in,
                interrupter,
                ioc,
                isp,
                chain,
                idt,
            } => {
                if len > MAX_TRANSFER_LEN {
                    return Err(XhciError::InvalidField("DataStage.len > 17 bits"));
                }
                if td_size > MAX_TD_SIZE {
                    return Err(XhciError::InvalidField("DataStage.td_size > 5 bits"));
                }
                if interrupter > MAX_INTERRUPTER_TARGET {
                    return Err(XhciError::InvalidField("DataStage.interrupter > 10 bits"));
                }
                let status = len | ((td_size as u32) << 17) | ((interrupter as u32) << 22);
                let mut control = ctrl_header(TrbType::DataStage, cycle);
                if isp {
                    control |= TRB_ISP_BIT;
                }
                if chain {
                    control |= TRB_CHAIN_BIT;
                }
                if ioc {
                    control |= TRB_IOC_BIT;
                }
                if idt {
                    control |= TRB_IDT_BIT;
                }
                if dir_in {
                    control |= TRB_DIR_IN_BIT;
                }
                Ok(RawTrb {
                    parameter: data_ptr,
                    status,
                    control,
                })
            }
            Self::StatusStage {
                dir_in,
                interrupter,
                ioc,
                chain,
            } => {
                if interrupter > MAX_INTERRUPTER_TARGET {
                    return Err(XhciError::InvalidField("StatusStage.interrupter > 10 bits"));
                }
                let status = (interrupter as u32) << 22;
                let mut control = ctrl_header(TrbType::StatusStage, cycle);
                if chain {
                    control |= TRB_CHAIN_BIT;
                }
                if ioc {
                    control |= TRB_IOC_BIT;
                }
                if dir_in {
                    control |= TRB_DIR_IN_BIT;
                }
                Ok(RawTrb {
                    parameter: 0,
                    status,
                    control,
                })
            }
            Self::Link {
                segment_ptr,
                interrupter,
                toggle_cycle,
                chain,
                ioc,
            } => {
                if (segment_ptr & TRB_ALIGN_MASK) != 0 {
                    return Err(XhciError::UnalignedPointer);
                }
                if interrupter > MAX_INTERRUPTER_TARGET {
                    return Err(XhciError::InvalidField("Link.interrupter > 10 bits"));
                }
                let status = (interrupter as u32) << 22;
                let mut control = ctrl_header(TrbType::Link, cycle);
                if toggle_cycle {
                    control |= LINK_TOGGLE_CYCLE;
                }
                if chain {
                    control |= TRB_CHAIN_BIT;
                }
                if ioc {
                    control |= TRB_IOC_BIT;
                }
                Ok(RawTrb {
                    parameter: segment_ptr,
                    status,
                    control,
                })
            }
            Self::EnableSlot { slot_type } => {
                if slot_type > MAX_5BIT {
                    return Err(XhciError::InvalidField("EnableSlot.slot_type > 5 bits"));
                }
                let control = ctrl_header(TrbType::EnableSlot, cycle) | ((slot_type as u32) << 16);
                Ok(RawTrb {
                    parameter: 0,
                    status: 0,
                    control,
                })
            }
            Self::DisableSlot { slot_id } => {
                if slot_id == 0 {
                    return Err(XhciError::SlotOutOfRange(slot_id));
                }
                let control = ctrl_header(TrbType::DisableSlot, cycle) | ((slot_id as u32) << 24);
                Ok(RawTrb {
                    parameter: 0,
                    status: 0,
                    control,
                })
            }
            Self::AddressDevice {
                input_ctx_ptr,
                slot_id,
                bsr,
            } => {
                if (input_ctx_ptr & TRB_ALIGN_MASK) != 0 {
                    return Err(XhciError::UnalignedPointer);
                }
                if slot_id == 0 {
                    return Err(XhciError::SlotOutOfRange(slot_id));
                }
                let mut control =
                    ctrl_header(TrbType::AddressDevice, cycle) | ((slot_id as u32) << 24);
                if bsr {
                    control |= CMD_BSR_OR_DC_BIT;
                }
                Ok(RawTrb {
                    parameter: input_ctx_ptr,
                    status: 0,
                    control,
                })
            }
            Self::ConfigureEndpoint {
                input_ctx_ptr,
                slot_id,
                deconfigure,
            } => {
                if (input_ctx_ptr & TRB_ALIGN_MASK) != 0 {
                    return Err(XhciError::UnalignedPointer);
                }
                if slot_id == 0 {
                    return Err(XhciError::SlotOutOfRange(slot_id));
                }
                let mut control =
                    ctrl_header(TrbType::ConfigureEndpoint, cycle) | ((slot_id as u32) << 24);
                if deconfigure {
                    control |= CMD_BSR_OR_DC_BIT;
                }
                Ok(RawTrb {
                    parameter: input_ctx_ptr,
                    status: 0,
                    control,
                })
            }
            Self::TransferEvent {
                trb_ptr,
                transfer_len,
                completion_code,
                event_data,
                endpoint_id,
                slot_id,
            } => {
                if transfer_len > 0x00ff_ffff {
                    return Err(XhciError::InvalidField(
                        "TransferEvent.transfer_len > 24 bits",
                    ));
                }
                if endpoint_id > MAX_5BIT {
                    return Err(XhciError::InvalidField(
                        "TransferEvent.endpoint_id > 5 bits",
                    ));
                }
                let status = transfer_len | ((completion_code.as_u8() as u32) << 24);
                let mut control = ctrl_header(TrbType::TransferEvent, cycle)
                    | ((endpoint_id as u32) << 16)
                    | ((slot_id as u32) << 24);
                if event_data {
                    control |= EVENT_DATA_BIT;
                }
                Ok(RawTrb {
                    parameter: trb_ptr,
                    status,
                    control,
                })
            }
            Self::CommandCompletionEvent {
                cmd_trb_ptr,
                cmd_param,
                completion_code,
                vf_id,
                slot_id,
            } => {
                if (cmd_trb_ptr & TRB_ALIGN_MASK) != 0 {
                    return Err(XhciError::UnalignedPointer);
                }
                if cmd_param > 0x00ff_ffff {
                    return Err(XhciError::InvalidField(
                        "CommandCompletionEvent.cmd_param > 24 bits",
                    ));
                }
                let status = cmd_param | ((completion_code.as_u8() as u32) << 24);
                let control = ctrl_header(TrbType::CommandCompletionEvent, cycle)
                    | ((vf_id as u32) << 16)
                    | ((slot_id as u32) << 24);
                Ok(RawTrb {
                    parameter: cmd_trb_ptr,
                    status,
                    control,
                })
            }
            Self::PortStatusChangeEvent {
                port_id,
                completion_code,
            } => Ok(RawTrb {
                parameter: (port_id as u64) << 24,
                status: (completion_code.as_u8() as u32) << 24,
                control: ctrl_header(TrbType::PortStatusChangeEvent, cycle),
            }),
        }
    }

    /// Decode a [`RawTrb`] into `(Trb, cycle_bit)`.
    pub fn decode(raw: &RawTrb) -> Result<(Self, bool), XhciError> {
        let cycle = raw.cycle_bit();
        let trb_type = raw
            .trb_type()
            .ok_or_else(|| XhciError::InvalidTrbType(raw.trb_type_raw()))?;
        let trb = match trb_type {
            TrbType::Normal => Self::Normal {
                data_ptr: raw.parameter,
                len: raw.status & MAX_TRANSFER_LEN,
                td_size: ((raw.status >> 17) & 0x1f) as u8,
                interrupter: ((raw.status >> 22) & 0x3ff) as u16,
                ioc: (raw.control & TRB_IOC_BIT) != 0,
                isp: (raw.control & TRB_ISP_BIT) != 0,
                chain: (raw.control & TRB_CHAIN_BIT) != 0,
                idt: (raw.control & TRB_IDT_BIT) != 0,
            },
            TrbType::SetupStage => {
                let p = raw.parameter.to_le_bytes();
                let trt = TransferType::from_u8(((raw.control >> 16) & 0x3) as u8)?;
                Self::SetupStage {
                    bm_request_type: p[0],
                    b_request: p[1],
                    w_value: u16::from_le_bytes([p[2], p[3]]),
                    w_index: u16::from_le_bytes([p[4], p[5]]),
                    w_length: u16::from_le_bytes([p[6], p[7]]),
                    trt,
                    interrupter: ((raw.status >> 22) & 0x3ff) as u16,
                    ioc: (raw.control & TRB_IOC_BIT) != 0,
                }
            }
            TrbType::DataStage => Self::DataStage {
                data_ptr: raw.parameter,
                len: raw.status & MAX_TRANSFER_LEN,
                td_size: ((raw.status >> 17) & 0x1f) as u8,
                dir_in: (raw.control & TRB_DIR_IN_BIT) != 0,
                interrupter: ((raw.status >> 22) & 0x3ff) as u16,
                ioc: (raw.control & TRB_IOC_BIT) != 0,
                isp: (raw.control & TRB_ISP_BIT) != 0,
                chain: (raw.control & TRB_CHAIN_BIT) != 0,
                idt: (raw.control & TRB_IDT_BIT) != 0,
            },
            TrbType::StatusStage => Self::StatusStage {
                dir_in: (raw.control & TRB_DIR_IN_BIT) != 0,
                interrupter: ((raw.status >> 22) & 0x3ff) as u16,
                ioc: (raw.control & TRB_IOC_BIT) != 0,
                chain: (raw.control & TRB_CHAIN_BIT) != 0,
            },
            TrbType::Link => Self::Link {
                segment_ptr: raw.parameter & !TRB_ALIGN_MASK,
                interrupter: ((raw.status >> 22) & 0x3ff) as u16,
                toggle_cycle: (raw.control & LINK_TOGGLE_CYCLE) != 0,
                chain: (raw.control & TRB_CHAIN_BIT) != 0,
                ioc: (raw.control & TRB_IOC_BIT) != 0,
            },
            TrbType::EnableSlot => Self::EnableSlot {
                slot_type: ((raw.control >> 16) & 0x1f) as u8,
            },
            TrbType::DisableSlot => Self::DisableSlot {
                slot_id: raw.slot_id(),
            },
            TrbType::AddressDevice => Self::AddressDevice {
                input_ctx_ptr: raw.parameter & !TRB_ALIGN_MASK,
                slot_id: raw.slot_id(),
                bsr: (raw.control & CMD_BSR_OR_DC_BIT) != 0,
            },
            TrbType::ConfigureEndpoint => Self::ConfigureEndpoint {
                input_ctx_ptr: raw.parameter & !TRB_ALIGN_MASK,
                slot_id: raw.slot_id(),
                deconfigure: (raw.control & CMD_BSR_OR_DC_BIT) != 0,
            },
            TrbType::TransferEvent => Self::TransferEvent {
                trb_ptr: raw.parameter,
                transfer_len: raw.status & 0x00ff_ffff,
                completion_code: raw.completion_code(),
                event_data: (raw.control & EVENT_DATA_BIT) != 0,
                endpoint_id: raw.endpoint_id(),
                slot_id: raw.slot_id(),
            },
            TrbType::CommandCompletionEvent => Self::CommandCompletionEvent {
                cmd_trb_ptr: raw.parameter & !TRB_ALIGN_MASK,
                cmd_param: raw.status & 0x00ff_ffff,
                completion_code: raw.completion_code(),
                vf_id: ((raw.control >> 16) & 0xff) as u8,
                slot_id: raw.slot_id(),
            },
            TrbType::PortStatusChangeEvent => Self::PortStatusChangeEvent {
                port_id: ((raw.parameter >> 24) & 0xff) as u8,
                completion_code: raw.completion_code(),
            },
        };
        Ok((trb, cycle))
    }
}

/// Fixed-size xHCI Command / Transfer Producer Ring of `N` TRB slots.
///
/// Slot `N - 1` is permanently reserved for the [`Trb::Link`] TRB pointing back to
/// `base_phys` with `toggle_cycle = true`. To keep `in_flight < N - 1` and prevent
/// enqueue/dequeue aliasing, the maximum number of simultaneous in-flight TRBs is
/// `N - 2` (so `N >= 3` is required).
#[derive(Clone, Copy, Debug)]
pub struct ProducerRing<const N: usize> {
    trbs: [RawTrb; N],
    base_phys: u64,
    enqueue_idx: usize,
    dequeue_idx: usize,
    pcs: bool,
    in_flight: usize,
    wrap_count: u64,
}

impl<const N: usize> ProducerRing<N> {
    /// Construct a new empty [`ProducerRing`] anchored at `base_phys`.
    ///
    /// Requires `N >= 3`, 16-byte alignment on `base_phys`, and non-overflowing ring span.
    pub fn new(base_phys: u64) -> Result<Self, XhciError> {
        if N < 3 {
            return Err(XhciError::InvalidCapacity);
        }
        let span = (N as u64)
            .checked_mul(TRB_BYTES as u64)
            .ok_or(XhciError::InvalidCapacity)?;
        if (base_phys & TRB_ALIGN_MASK) != 0 || base_phys.checked_add(span).is_none() {
            return Err(XhciError::UnalignedPointer);
        }
        let mut ring = Self {
            trbs: [RawTrb::ZERO; N],
            base_phys,
            enqueue_idx: 0,
            dequeue_idx: 0,
            pcs: true,
            in_flight: 0,
            wrap_count: 0,
        };
        ring.write_link_trb(false);
        Ok(ring)
    }

    fn write_link_trb(&mut self, cycle: bool) {
        // N >= 3 is enforced by `new`, so `N - 1` is always in bounds.
        let link = RawTrb {
            parameter: self.base_phys,
            status: 0,
            control: ctrl_header(TrbType::Link, cycle) | LINK_TOGGLE_CYCLE,
        };
        self.trbs[N - 1] = link;
    }

    /// Base physical address of slot `0`.
    pub const fn base_phys(&self) -> u64 {
        self.base_phys
    }

    /// Maximum simultaneous in-flight TRBs (`N - 2`, strictly `< N - 1`).
    pub const fn capacity(&self) -> usize {
        N - 2
    }

    /// Number of usable TRB slots before the Link TRB (`N - 1`).
    pub const fn usable_slots(&self) -> usize {
        N - 1
    }

    /// Current Producer Cycle State (`PCS`).
    pub const fn pcs(&self) -> bool {
        self.pcs
    }

    /// Current enqueue slot index (`0..N-1`).
    pub const fn enqueue_idx(&self) -> usize {
        self.enqueue_idx
    }

    /// Current dequeue slot index (`0..N-1`).
    pub const fn dequeue_idx(&self) -> usize {
        self.dequeue_idx
    }

    /// Current number of uncompleted in-flight TRBs (`0..=N-2`).
    pub const fn in_flight(&self) -> usize {
        self.in_flight
    }

    /// Number of times the enqueue pointer wrapped through the Link TRB.
    pub const fn wrap_count(&self) -> u64 {
        self.wrap_count
    }

    /// Return `true` if no TRBs are currently in flight.
    pub const fn is_empty(&self) -> bool {
        self.in_flight == 0
    }

    /// Return `true` if the ring is full (`in_flight == N - 2`).
    pub const fn is_full(&self) -> bool {
        self.in_flight >= N - 2
    }

    /// Read a raw TRB slot (bounds-checked).
    pub fn slot(&self, idx: usize) -> Option<&RawTrb> {
        self.trbs.get(idx)
    }

    /// Enqueue a typed TRB with the current `PCS` bit.
    ///
    /// Returns the physical address of the written TRB slot (for matching against
    /// future completion events). Automatically emits the Link TRB at slot `N - 1`
    /// with `toggle_cycle = true`, wraps `enqueue_idx` to `0`, and flips `PCS` when
    /// the last usable slot (`N - 2`) is consumed.
    pub fn enqueue(&mut self, trb: Trb) -> Result<u64, XhciError> {
        if self.in_flight >= N - 2 {
            return Err(XhciError::RingFull);
        }
        let raw = trb.encode(self.pcs)?;
        let slot_idx = self.enqueue_idx;
        let phys = self.base_phys + (slot_idx as u64) * (TRB_BYTES as u64);
        self.trbs[slot_idx] = raw;
        self.in_flight += 1;

        if slot_idx + 1 == N - 1 {
            self.write_link_trb(self.pcs);
            self.enqueue_idx = 0;
            self.pcs = !self.pcs;
            self.wrap_count = self.wrap_count.wrapping_add(1);
        } else {
            self.enqueue_idx = slot_idx + 1;
        }
        Ok(phys)
    }

    /// Advance the dequeue pointer by one completed TRB, returning its physical address.
    pub fn complete_one(&mut self) -> Result<u64, XhciError> {
        if self.in_flight == 0 {
            return Err(XhciError::RingEmpty);
        }
        let phys = self.base_phys + (self.dequeue_idx as u64) * (TRB_BYTES as u64);
        self.dequeue_idx = if self.dequeue_idx + 1 == N - 1 {
            0
        } else {
            self.dequeue_idx + 1
        };
        self.in_flight -= 1;
        Ok(phys)
    }

    /// Advance the dequeue pointer through `trb_ptr` (inclusive).
    ///
    /// Fails closed with [`XhciError::StaleEvent`] if `trb_ptr` is not inside the
    /// active in-flight window, leaving ring state unchanged.
    pub fn complete_up_to(&mut self, trb_ptr: u64) -> Result<usize, XhciError> {
        if self.in_flight == 0 {
            return Err(XhciError::StaleEvent);
        }
        if (trb_ptr & TRB_ALIGN_MASK) != 0 || trb_ptr < self.base_phys {
            return Err(XhciError::StaleEvent);
        }
        let offset = (trb_ptr - self.base_phys) / (TRB_BYTES as u64);
        if offset >= (N - 1) as u64 {
            return Err(XhciError::StaleEvent);
        }
        let target_idx = offset as usize;
        let usable = N - 1;
        let dist = if target_idx >= self.dequeue_idx {
            target_idx - self.dequeue_idx
        } else {
            usable - self.dequeue_idx + target_idx
        };
        if dist >= self.in_flight {
            return Err(XhciError::StaleEvent);
        }
        let completed = dist + 1;
        let mut next = target_idx + 1;
        if next == usable {
            next = 0;
        }
        self.dequeue_idx = next;
        self.in_flight -= completed;
        Ok(completed)
    }

    /// Cleanly reset all usable slots, pointers, `in_flight`, and `PCS` back to `true`.
    pub fn reset(&mut self) {
        self.trbs = [RawTrb::ZERO; N];
        self.enqueue_idx = 0;
        self.dequeue_idx = 0;
        self.pcs = true;
        self.in_flight = 0;
        self.wrap_count = 0;
        self.write_link_trb(false);
    }
}

/// Fixed-size xHCI Event Ring of `N` TRB slots.
///
/// Tracks Consumer Cycle State (`CCS`) parity across segment wraps so un-overwritten
/// slots from the previous generation never match `CCS` and cannot be replayed.
#[derive(Clone, Copy, Debug)]
pub struct EventRing<const N: usize> {
    trbs: [RawTrb; N],
    base_phys: u64,
    dequeue_idx: usize,
    ccs: bool,
    wrap_count: u64,
}

impl<const N: usize> EventRing<N> {
    /// Construct a new empty [`EventRing`] anchored at `base_phys`.
    ///
    /// Requires `N >= 1`, 16-byte alignment on `base_phys`, and non-overflowing ring span.
    pub fn new(base_phys: u64) -> Result<Self, XhciError> {
        if N == 0 {
            return Err(XhciError::InvalidCapacity);
        }
        let span = (N as u64)
            .checked_mul(TRB_BYTES as u64)
            .ok_or(XhciError::InvalidCapacity)?;
        if (base_phys & TRB_ALIGN_MASK) != 0 || base_phys.checked_add(span).is_none() {
            return Err(XhciError::UnalignedPointer);
        }
        Ok(Self {
            trbs: [RawTrb::ZERO; N],
            base_phys,
            dequeue_idx: 0,
            ccs: true,
            wrap_count: 0,
        })
    }

    /// Base physical address of slot `0`.
    pub const fn base_phys(&self) -> u64 {
        self.base_phys
    }

    /// Total number of slots in this Event Ring segment.
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Current Consumer Cycle State (`CCS`).
    pub const fn ccs(&self) -> bool {
        self.ccs
    }

    /// Current dequeue slot index (`0..N`).
    pub const fn dequeue_idx(&self) -> usize {
        self.dequeue_idx
    }

    /// Number of times the dequeue pointer wrapped back to slot `0`.
    pub const fn wrap_count(&self) -> u64 {
        self.wrap_count
    }

    /// Current Event Ring Dequeue Pointer (`ERDP`) physical address.
    pub const fn erdp(&self) -> u64 {
        self.base_phys + (self.dequeue_idx as u64) * (TRB_BYTES as u64)
    }

    /// `ERDP` value with the `Event Handler Busy` (`EHB`, bit 3) write-1-to-clear bit set.
    pub const fn erdp_clear_ehb(&self) -> u64 {
        self.erdp() | ERDP_EHB_BIT
    }

    /// Return `true` if the current dequeue slot holds a fresh event matching `CCS`.
    pub const fn has_pending(&self) -> bool {
        self.trbs[self.dequeue_idx].cycle_bit() == self.ccs
    }

    /// Write a raw event TRB into `idx` (bounds-checked; used for shadow/bounce rings and tests).
    pub fn write_slot(&mut self, idx: usize, raw: RawTrb) -> Result<(), XhciError> {
        let slot = self.trbs.get_mut(idx).ok_or(XhciError::InvalidCapacity)?;
        *slot = raw;
        Ok(())
    }

    /// Consume the next event TRB if its cycle bit matches `CCS`.
    ///
    /// Returns `Some((raw, next_erdp))` where `next_erdp` is the updated [`Self::erdp`]
    /// to write to the interrupter register, or `None` if no fresh event is present.
    pub fn poll(&mut self) -> Option<(RawTrb, u64)> {
        let raw = self.trbs[self.dequeue_idx];
        if raw.cycle_bit() != self.ccs {
            return None;
        }
        if self.dequeue_idx + 1 == N {
            self.dequeue_idx = 0;
            self.ccs = !self.ccs;
            self.wrap_count = self.wrap_count.wrapping_add(1);
        } else {
            self.dequeue_idx += 1;
        }
        Some((raw, self.erdp()))
    }

    /// Consume and decode the next pending event TRB if present.
    pub fn poll_decoded(&mut self) -> Result<Option<(Trb, u64)>, XhciError> {
        match self.poll() {
            Some((raw, next_erdp)) => {
                let (trb, _cycle) = Trb::decode(&raw)?;
                Ok(Some((trb, next_erdp)))
            }
            None => Ok(None),
        }
    }

    /// Reset Event Ring memory, dequeue pointer, `CCS`, and wrap counter to initial state.
    pub fn reset(&mut self) {
        self.trbs = [RawTrb::ZERO; N];
        self.dequeue_idx = 0;
        self.ccs = true;
        self.wrap_count = 0;
    }
}

/// xHCI Context Size (`HCCPARAMS1.CSZ`).
#[repr(usize)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContextSize {
    /// 32-byte Slot/Endpoint contexts (`CSZ = 0`).
    Bytes32 = 32,
    /// 64-byte Slot/Endpoint contexts (`CSZ = 1`).
    Bytes64 = 64,
}

/// USB device speed IDs matching xHCI §7.2.2.1.1 default Protocol Speed IDs.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UsbSpeed {
    /// USB 1.x Full-Speed (12 Mbps, PSI = 1).
    FullSpeed = 1,
    /// USB 1.x Low-Speed (1.5 Mbps, PSI = 2).
    LowSpeed = 2,
    /// USB 2.0 High-Speed (480 Mbps, PSI = 3).
    HighSpeed = 3,
    /// USB 3.0 / 3.1 Gen 1 SuperSpeed (5 Gbps, PSI = 4).
    SuperSpeed = 4,
    /// USB 3.1 Gen 2 / 3.2 SuperSpeedPlus (10–20 Gbps, PSI = 5).
    SuperSpeedPlus = 5,
}

impl UsbSpeed {
    /// Decode a 4-bit speed ID into [`UsbSpeed`].
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::FullSpeed),
            2 => Some(Self::LowSpeed),
            3 => Some(Self::HighSpeed),
            4 => Some(Self::SuperSpeed),
            5 => Some(Self::SuperSpeedPlus),
            _ => None,
        }
    }

    /// Default EP0 max packet size for this speed.
    pub const fn default_ep0_mps(self) -> u16 {
        match self {
            Self::LowSpeed => 8,
            Self::FullSpeed | Self::HighSpeed => 64,
            Self::SuperSpeed | Self::SuperSpeedPlus => 512,
        }
    }
}

/// xHCI Endpoint Type (`EP Type`, xHCI §6.2.3, Table 6-9).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EndpointType {
    /// Isochronous OUT (1).
    IsochOut = 1,
    /// Bulk OUT (2).
    BulkOut = 2,
    /// Interrupt OUT (3).
    InterruptOut = 3,
    /// Control Bidirectional (4).
    ControlBidir = 4,
    /// Isochronous IN (5).
    IsochIn = 5,
    /// Bulk IN (6).
    BulkIn = 6,
    /// Interrupt IN (7).
    InterruptIn = 7,
}

impl EndpointType {
    /// Decode a 3-bit `EP Type` value (`0` is invalid).
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::IsochOut),
            2 => Some(Self::BulkOut),
            3 => Some(Self::InterruptOut),
            4 => Some(Self::ControlBidir),
            5 => Some(Self::IsochIn),
            6 => Some(Self::BulkIn),
            7 => Some(Self::InterruptIn),
            _ => None,
        }
    }
}

/// Compute xHCI Device Context Index (`DCI`, `1..=31`) for a USB endpoint number and direction.
pub const fn endpoint_id(ep_num: u8, dir_in: bool) -> Result<u8, XhciError> {
    if ep_num > 15 {
        return Err(XhciError::InvalidEndpointNumber(ep_num));
    }
    if ep_num == 0 {
        Ok(1)
    } else {
        Ok(ep_num * 2 + (dir_in as u8))
    }
}

/// xHCI Input Control Context builder (xHCI §6.2.5.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InputControlContext {
    /// Drop Context Flags (bit `i` drops DCI `i`; bits 0 and 1 are reserved).
    pub drop_flags: u32,
    /// Add Context Flags (bit `0` = Slot Context, bit `i` = DCI `i`).
    pub add_flags: u32,
    /// Configuration Value (`bConfigurationValue`).
    pub configuration_value: u8,
    /// Interface Number (`bInterfaceNumber`).
    pub interface_number: u8,
    /// Alternate Setting (`bAlternateSetting`).
    pub alternate_setting: u8,
}

impl InputControlContext {
    /// Encode into 32 little-endian bytes (`CSZ = 0`).
    pub fn to_bytes32(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..4].copy_from_slice(&(self.drop_flags & !0x03).to_le_bytes());
        out[4..8].copy_from_slice(&self.add_flags.to_le_bytes());
        out[28] = self.configuration_value;
        out[29] = self.interface_number;
        out[30] = self.alternate_setting;
        out
    }

    /// Encode into 64 little-endian bytes (`CSZ = 1`, upper 32 bytes zero).
    pub fn to_bytes64(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[0..32].copy_from_slice(&self.to_bytes32());
        out
    }
}

/// xHCI Slot Context builder (xHCI §6.2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotContext {
    /// 20-bit USB 3.x hub Route String (`0` for root-hub devices).
    pub route_string: u32,
    /// Device speed ID.
    pub speed: UsbSpeed,
    /// Multi-TT hub flag.
    pub mtt: bool,
    /// Device is a USB hub.
    pub hub: bool,
    /// Index of the last valid Endpoint Context (`1..=31`).
    pub context_entries: u8,
    /// Maximum exit latency in microseconds.
    pub max_exit_latency: u16,
    /// 1-based root hub port number (`1..=255`).
    pub root_hub_port_number: u8,
    /// Number of downstream ports (hubs only).
    pub num_ports: u8,
    /// Parent hub Slot ID (for LS/FS devices behind a HS hub).
    pub parent_hub_slot_id: u8,
    /// Parent hub port number.
    pub parent_port_number: u8,
    /// TT Think Time (2 bits).
    pub tt_think_time: u8,
    /// Interrupter target (10 bits).
    pub interrupter_target: u16,
}

impl SlotContext {
    /// Build a validated root-hub [`SlotContext`] for `root_hub_port_number` (`>= 1`).
    pub fn root_device(
        speed: UsbSpeed,
        root_hub_port_number: u8,
        context_entries: u8,
    ) -> Result<Self, XhciError> {
        if root_hub_port_number == 0 {
            return Err(XhciError::InvalidContext(
                "SlotContext.root_hub_port_number must be >= 1",
            ));
        }
        if context_entries == 0 || context_entries > MAX_5BIT {
            return Err(XhciError::InvalidContext(
                "SlotContext.context_entries must be 1..=31",
            ));
        }
        Ok(Self {
            route_string: 0,
            speed,
            mtt: false,
            hub: false,
            context_entries,
            max_exit_latency: 0,
            root_hub_port_number,
            num_ports: 0,
            parent_hub_slot_id: 0,
            parent_port_number: 0,
            tt_think_time: 0,
            interrupter_target: 0,
        })
    }

    /// Encode into 32 little-endian bytes (`CSZ = 0`).
    pub fn to_bytes32(&self) -> Result<[u8; 32], XhciError> {
        if self.route_string > 0x000f_ffff {
            return Err(XhciError::InvalidContext(
                "SlotContext.route_string > 20 bits",
            ));
        }
        if self.root_hub_port_number == 0 {
            return Err(XhciError::InvalidContext(
                "SlotContext.root_hub_port_number must be >= 1",
            ));
        }
        if self.context_entries == 0 || self.context_entries > MAX_5BIT {
            return Err(XhciError::InvalidContext(
                "SlotContext.context_entries must be 1..=31",
            ));
        }
        if self.tt_think_time > 3 {
            return Err(XhciError::InvalidContext(
                "SlotContext.tt_think_time > 2 bits",
            ));
        }
        if self.interrupter_target > MAX_INTERRUPTER_TARGET {
            return Err(XhciError::InvalidContext(
                "SlotContext.interrupter_target > 10 bits",
            ));
        }

        let dw0 = self.route_string
            | ((self.speed as u32) << 20)
            | ((self.mtt as u32) << 25)
            | ((self.hub as u32) << 26)
            | ((self.context_entries as u32) << 27);
        let dw1 = (self.max_exit_latency as u32)
            | ((self.root_hub_port_number as u32) << 16)
            | ((self.num_ports as u32) << 24);
        let dw2 = (self.parent_hub_slot_id as u32)
            | ((self.parent_port_number as u32) << 8)
            | ((self.tt_think_time as u32) << 16)
            | ((self.interrupter_target as u32) << 22);

        let mut out = [0u8; 32];
        out[0..4].copy_from_slice(&dw0.to_le_bytes());
        out[4..8].copy_from_slice(&dw1.to_le_bytes());
        out[8..12].copy_from_slice(&dw2.to_le_bytes());
        Ok(out)
    }

    /// Encode into 64 little-endian bytes (`CSZ = 1`).
    pub fn to_bytes64(&self) -> Result<[u8; 64], XhciError> {
        let mut out = [0u8; 64];
        out[0..32].copy_from_slice(&self.to_bytes32()?);
        Ok(out)
    }
}

/// xHCI Endpoint Context builder (xHCI §6.2.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndpointContext {
    /// Endpoint transfer type.
    pub ep_type: EndpointType,
    /// Polling interval (`0..=255`, encoded per xHCI §6.2.3.6).
    pub interval: u8,
    /// Error count (`CErr`, 2 bits, `0..=3`).
    pub error_count: u8,
    /// Max Packet Size (bytes).
    pub max_packet_size: u16,
    /// Max Burst Size (`0..=15` for USB 3.x/3.2).
    pub max_burst_size: u8,
    /// `Mult` field (`0..=2`, isochronous endpoints only).
    pub mult: u8,
    /// Transfer Ring Dequeue Pointer (16-byte aligned).
    pub tr_dequeue_ptr: u64,
    /// Dequeue Cycle State (`DCS`).
    pub dcs: bool,
    /// Average TRB Length (bytes).
    pub average_trb_length: u16,
    /// Max ESIT Payload (24 bits, periodic endpoints).
    pub max_esit_payload: u32,
}

impl EndpointContext {
    /// Build a default Control Endpoint 0 context.
    pub fn control_ep0(speed: UsbSpeed, tr_dequeue_ptr: u64, dcs: bool) -> Result<Self, XhciError> {
        if (tr_dequeue_ptr & TRB_ALIGN_MASK) != 0 {
            return Err(XhciError::UnalignedPointer);
        }
        Ok(Self {
            ep_type: EndpointType::ControlBidir,
            interval: 0,
            error_count: 3,
            max_packet_size: speed.default_ep0_mps(),
            max_burst_size: 0,
            mult: 0,
            tr_dequeue_ptr,
            dcs,
            average_trb_length: 8,
            max_esit_payload: 0,
        })
    }

    /// Build a Bulk IN or Bulk OUT endpoint context (USB 2.0 / 3.x / 3.2).
    pub fn bulk(
        dir_in: bool,
        max_packet_size: u16,
        max_burst_size: u8,
        tr_dequeue_ptr: u64,
        dcs: bool,
    ) -> Result<Self, XhciError> {
        if max_packet_size == 0 {
            return Err(XhciError::InvalidContext(
                "Bulk.max_packet_size must be > 0",
            ));
        }
        if (tr_dequeue_ptr & TRB_ALIGN_MASK) != 0 {
            return Err(XhciError::UnalignedPointer);
        }
        Ok(Self {
            ep_type: if dir_in {
                EndpointType::BulkIn
            } else {
                EndpointType::BulkOut
            },
            interval: 0,
            error_count: 3,
            max_packet_size,
            max_burst_size,
            mult: 0,
            tr_dequeue_ptr,
            dcs,
            average_trb_length: 3072,
            max_esit_payload: 0,
        })
    }

    /// Build an Interrupt IN or Interrupt OUT endpoint context (e.g., HID keyboard/mouse).
    pub fn interrupt(
        dir_in: bool,
        max_packet_size: u16,
        interval: u8,
        max_burst_size: u8,
        tr_dequeue_ptr: u64,
        dcs: bool,
    ) -> Result<Self, XhciError> {
        if max_packet_size == 0 {
            return Err(XhciError::InvalidContext(
                "Interrupt.max_packet_size must be > 0",
            ));
        }
        if (tr_dequeue_ptr & TRB_ALIGN_MASK) != 0 {
            return Err(XhciError::UnalignedPointer);
        }
        let esit = (max_packet_size as u32) * ((max_burst_size as u32) + 1);
        Ok(Self {
            ep_type: if dir_in {
                EndpointType::InterruptIn
            } else {
                EndpointType::InterruptOut
            },
            interval,
            error_count: 3,
            max_packet_size,
            max_burst_size,
            mult: 0,
            tr_dequeue_ptr,
            dcs,
            average_trb_length: max_packet_size,
            max_esit_payload: esit,
        })
    }

    /// Build an Isochronous IN or Isochronous OUT endpoint context (e.g., USB audio/UVC).
    pub fn isochronous(
        dir_in: bool,
        max_packet_size: u16,
        interval: u8,
        max_burst_size: u8,
        mult: u8,
        tr_dequeue_ptr: u64,
        dcs: bool,
    ) -> Result<Self, XhciError> {
        if max_packet_size == 0 {
            return Err(XhciError::InvalidContext(
                "Isoch.max_packet_size must be > 0",
            ));
        }
        if mult > 2 {
            return Err(XhciError::InvalidContext("Isoch.mult > 2"));
        }
        if (tr_dequeue_ptr & TRB_ALIGN_MASK) != 0 {
            return Err(XhciError::UnalignedPointer);
        }
        let esit = (max_packet_size as u32) * ((max_burst_size as u32) + 1) * ((mult as u32) + 1);
        Ok(Self {
            ep_type: if dir_in {
                EndpointType::IsochIn
            } else {
                EndpointType::IsochOut
            },
            interval,
            error_count: 0,
            max_packet_size,
            max_burst_size,
            mult,
            tr_dequeue_ptr,
            dcs,
            average_trb_length: max_packet_size,
            max_esit_payload: esit,
        })
    }

    /// Encode into 32 little-endian bytes (`CSZ = 0`).
    pub fn to_bytes32(&self) -> Result<[u8; 32], XhciError> {
        if self.error_count > 3 {
            return Err(XhciError::InvalidContext("EndpointContext.error_count > 3"));
        }
        if self.mult > 2 {
            return Err(XhciError::InvalidContext("EndpointContext.mult > 2"));
        }
        if (self.tr_dequeue_ptr & TRB_ALIGN_MASK) != 0 {
            return Err(XhciError::UnalignedPointer);
        }
        if self.max_esit_payload > 0x00ff_ffff {
            return Err(XhciError::InvalidContext(
                "EndpointContext.max_esit_payload > 24 bits",
            ));
        }

        let esit_lo = (self.max_esit_payload & 0xffff) as u16;
        let esit_hi = ((self.max_esit_payload >> 16) & 0xff) as u8;

        let dw0 =
            ((self.mult as u32) << 8) | ((self.interval as u32) << 16) | ((esit_hi as u32) << 24);
        let dw1 = ((self.error_count as u32) << 1)
            | ((self.ep_type as u32) << 3)
            | ((self.max_burst_size as u32) << 8)
            | ((self.max_packet_size as u32) << 16);
        let tr_dp = self.tr_dequeue_ptr | (self.dcs as u64);
        let dw4 = (self.average_trb_length as u32) | ((esit_lo as u32) << 16);

        let mut out = [0u8; 32];
        out[0..4].copy_from_slice(&dw0.to_le_bytes());
        out[4..8].copy_from_slice(&dw1.to_le_bytes());
        out[8..16].copy_from_slice(&tr_dp.to_le_bytes());
        out[16..20].copy_from_slice(&dw4.to_le_bytes());
        Ok(out)
    }

    /// Encode into 64 little-endian bytes (`CSZ = 1`).
    pub fn to_bytes64(&self) -> Result<[u8; 64], XhciError> {
        let mut out = [0u8; 64];
        out[0..32].copy_from_slice(&self.to_bytes32()?);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trb_all_variants_roundtrip() {
        let cases = [
            Trb::Normal {
                data_ptr: 0x0010_2030_4050_6070,
                len: 4096,
                td_size: 3,
                interrupter: 2,
                ioc: true,
                isp: true,
                chain: false,
                idt: false,
            },
            Trb::SetupStage {
                bm_request_type: 0x80,
                b_request: 0x06,
                w_value: 0x0100,
                w_index: 0x0000,
                w_length: 18,
                trt: TransferType::InData,
                interrupter: 0,
                ioc: false,
            },
            Trb::DataStage {
                data_ptr: 0x2000_0000,
                len: 18,
                td_size: 0,
                dir_in: true,
                interrupter: 1,
                ioc: false,
                isp: true,
                chain: true,
                idt: false,
            },
            Trb::StatusStage {
                dir_in: false,
                interrupter: 0,
                ioc: true,
                chain: false,
            },
            Trb::Link {
                segment_ptr: 0x0030_0000,
                interrupter: 0,
                toggle_cycle: true,
                chain: false,
                ioc: false,
            },
            Trb::EnableSlot { slot_type: 0 },
            Trb::AddressDevice {
                input_ctx_ptr: 0x0040_0000,
                slot_id: 7,
                bsr: true,
            },
            Trb::ConfigureEndpoint {
                input_ctx_ptr: 0x0050_0000,
                slot_id: 7,
                deconfigure: false,
            },
            Trb::TransferEvent {
                trb_ptr: 0x0060_0040,
                transfer_len: 12,
                completion_code: CompletionCode::ShortPacket,
                event_data: false,
                endpoint_id: 3,
                slot_id: 7,
            },
            Trb::CommandCompletionEvent {
                cmd_trb_ptr: 0x0070_0020,
                cmd_param: 0x1234,
                completion_code: CompletionCode::Success,
                vf_id: 0,
                slot_id: 7,
            },
        ];

        for cycle in [false, true] {
            for trb in cases {
                let raw = trb.encode(cycle).expect("encode succeeds");
                let bytes = raw.to_bytes();
                let decoded_raw = RawTrb::from_bytes(&bytes);
                let (decoded, decoded_cycle) = Trb::decode(&decoded_raw).expect("decode succeeds");
                assert_eq!(decoded, trb);
                assert_eq!(decoded_cycle, cycle);
            }
        }
    }

    #[test]
    fn trb_rejects_unaligned_and_invalid_fields() {
        assert_eq!(
            Trb::Link {
                segment_ptr: 0x1004,
                interrupter: 0,
                toggle_cycle: true,
                chain: false,
                ioc: false,
            }
            .encode(true),
            Err(XhciError::UnalignedPointer)
        );
        assert_eq!(
            Trb::AddressDevice {
                input_ctx_ptr: 0x1000,
                slot_id: 0,
                bsr: false,
            }
            .encode(true),
            Err(XhciError::SlotOutOfRange(0))
        );
        let bad_trt = RawTrb {
            parameter: 0,
            status: 8,
            control: ctrl_header(TrbType::SetupStage, true) | (1u32 << 16),
        };
        assert_eq!(Trb::decode(&bad_trt), Err(XhciError::InvalidTrt(1)));
        assert_eq!(
            Trb::decode(&RawTrb::ZERO),
            Err(XhciError::InvalidTrbType(0))
        );
    }

    #[test]
    fn producer_ring_wrap_pcs_toggle_and_reset() {
        assert!(ProducerRing::<2>::new(0x1000).is_err());
        assert!(ProducerRing::<4>::new(0x1008).is_err());

        let mut ring = ProducerRing::<4>::new(0x10000).unwrap();
        assert_eq!(ring.capacity(), 2);
        assert_eq!(ring.usable_slots(), 3);
        assert!(ring.pcs());

        let p0 = ring.enqueue(Trb::EnableSlot { slot_type: 0 }).unwrap();
        let p1 = ring.enqueue(Trb::EnableSlot { slot_type: 0 }).unwrap();
        assert_eq!(p0, 0x10000);
        assert_eq!(p1, 0x10010);
        assert_eq!(ring.in_flight(), 2);
        assert!(ring.is_full());
        assert_eq!(
            ring.enqueue(Trb::EnableSlot { slot_type: 0 }),
            Err(XhciError::RingFull)
        );

        // Stale pointer outside active window must be rejected.
        assert_eq!(ring.complete_up_to(0x10020), Err(XhciError::StaleEvent));

        // Complete slot 0, enqueue slot 2 -> triggers Link TRB at slot 3 & toggles PCS to false!
        assert_eq!(ring.complete_one().unwrap(), p0);
        let p2 = ring.enqueue(Trb::EnableSlot { slot_type: 0 }).unwrap();
        assert_eq!(p2, 0x10020);
        assert!(!ring.pcs());
        assert_eq!(ring.enqueue_idx(), 0);
        assert_eq!(ring.wrap_count(), 1);
        let link = ring.slot(3).unwrap();
        assert_eq!(link.trb_type(), Some(TrbType::Link));
        assert!(link.toggle_cycle());
        assert!(link.cycle_bit());
        assert_eq!(link.parameter, 0x10000);

        // Next enqueue writes slot 0 with PCS=false.
        assert_eq!(ring.complete_up_to(p2).unwrap(), 2);
        assert!(ring.is_empty());
        let p3 = ring.enqueue(Trb::EnableSlot { slot_type: 0 }).unwrap();
        assert_eq!(p3, 0x10000);
        assert!(!ring.slot(0).unwrap().cycle_bit());

        ring.reset();
        assert_eq!(ring.in_flight(), 0);
        assert_eq!(ring.enqueue_idx(), 0);
        assert_eq!(ring.dequeue_idx(), 0);
        assert!(ring.pcs());
        assert_eq!(ring.wrap_count(), 0);
    }

    #[test]
    fn event_ring_ccs_parity_prevents_stale_replay() {
        let mut er = EventRing::<3>::new(0x20000).unwrap();
        assert!(er.ccs());
        assert!(!er.has_pending());
        assert_eq!(er.poll(), None);

        // Populate generation 0 (cycle=true) events across all 3 slots.
        for i in 0..3 {
            let ev = Trb::CommandCompletionEvent {
                cmd_trb_ptr: 0x30000 + (i as u64) * 16,
                cmd_param: i as u32,
                completion_code: CompletionCode::Success,
                vf_id: 0,
                slot_id: (i + 1) as u8,
            }
            .encode(true)
            .unwrap();
            er.write_slot(i, ev).unwrap();
        }

        for i in 0..3 {
            let (trb, erdp) = er.poll_decoded().unwrap().expect("event present");
            if let Trb::CommandCompletionEvent { slot_id, .. } = trb {
                assert_eq!(slot_id, (i + 1) as u8);
            } else {
                panic!("unexpected TRB variant");
            }
            let expected_idx = (i + 1) % 3;
            assert_eq!(erdp, 0x20000 + (expected_idx as u64) * 16);
        }

        // After wrap, CCS flipped to false; stale cycle=true slot 0 MUST NOT replay!
        assert!(!er.ccs());
        assert_eq!(er.wrap_count(), 1);
        assert!(!er.has_pending());
        assert_eq!(er.poll(), None);
        assert_eq!(er.erdp_clear_ehb(), 0x20000 | ERDP_EHB_BIT);

        // Fresh generation 1 event (cycle=false) at slot 0 is consumed immediately.
        let ev_next = Trb::TransferEvent {
            trb_ptr: 0x40000,
            transfer_len: 0,
            completion_code: CompletionCode::Success,
            event_data: false,
            endpoint_id: 3,
            slot_id: 2,
        }
        .encode(false)
        .unwrap();
        er.write_slot(0, ev_next).unwrap();
        assert!(er.has_pending());
        let (trb, erdp) = er.poll_decoded().unwrap().unwrap();
        assert_eq!(erdp, 0x20010);
        assert!(matches!(trb, Trb::TransferEvent { slot_id: 2, .. }));
        // Slot 1 still has stale cycle=true -> stops cleanly.
        assert_eq!(er.poll(), None);
    }

    #[test]
    fn slot_and_endpoint_context_builders() {
        assert_eq!(endpoint_id(0, false).unwrap(), 1);
        assert_eq!(endpoint_id(0, true).unwrap(), 1);
        assert_eq!(endpoint_id(1, false).unwrap(), 2);
        assert_eq!(endpoint_id(1, true).unwrap(), 3);
        assert_eq!(endpoint_id(15, true).unwrap(), 31);
        assert!(endpoint_id(16, false).is_err());

        let slot = SlotContext::root_device(UsbSpeed::SuperSpeedPlus, 4, 3).unwrap();
        let slot32 = slot.to_bytes32().unwrap();
        let dw0 = u32::from_le_bytes(slot32[0..4].try_into().unwrap());
        assert_eq!((dw0 >> 20) & 0xf, UsbSpeed::SuperSpeedPlus as u32);
        assert_eq!((dw0 >> 27) & 0x1f, 3);
        let slot64 = slot.to_bytes64().unwrap();
        assert_eq!(&slot64[0..32], &slot32);
        assert_eq!(&slot64[32..64], &[0u8; 32]);

        let ep0 = EndpointContext::control_ep0(UsbSpeed::SuperSpeed, 0x50000, true).unwrap();
        let ep0_bytes = ep0.to_bytes32().unwrap();
        assert_eq!(
            u64::from_le_bytes(ep0_bytes[8..16].try_into().unwrap()),
            0x50001
        );

        let bulk = EndpointContext::bulk(true, 1024, 15, 0x60000, false).unwrap();
        assert_eq!(bulk.ep_type, EndpointType::BulkIn);
        assert!(bulk.to_bytes64().is_ok());

        let irq = EndpointContext::interrupt(true, 8, 10, 0, 0x70000, true).unwrap();
        assert_eq!(irq.ep_type, EndpointType::InterruptIn);
        assert_eq!(irq.max_esit_payload, 8);

        let isoch = EndpointContext::isochronous(false, 1024, 4, 2, 1, 0x80000, true).unwrap();
        assert_eq!(isoch.ep_type, EndpointType::IsochOut);
        assert_eq!(isoch.max_esit_payload, 1024 * 3 * 2);

        let icc = InputControlContext {
            drop_flags: 0x0f,
            add_flags: 0x03,
            configuration_value: 1,
            interface_number: 0,
            alternate_setting: 0,
        };
        let icc32 = icc.to_bytes32();
        assert_eq!(u32::from_le_bytes(icc32[0..4].try_into().unwrap()), 0x0c);
    }

    #[test]
    fn port_status_change_event_roundtrip_and_register_helpers() {
        let psc = Trb::PortStatusChangeEvent {
            port_id: 3,
            completion_code: CompletionCode::Success,
        };
        let raw = psc.encode(true).unwrap();
        assert_eq!(raw.trb_type(), Some(TrbType::PortStatusChangeEvent));
        assert_eq!(Trb::decode(&raw).unwrap(), (psc, true));

        assert!(is_xhci_pci_class(0x0c, 0x03, 0x30));
        assert!(!is_xhci_pci_class(0x0c, 0x03, 0x20)); // EHCI
        assert!(!is_xhci_pci_class(0x01, 0x08, 0x02)); // NVMe

        let hcsparams1 = (64u32) | (8u32 << 24);
        assert_eq!(parse_hcsparams1_max_slots(hcsparams1), 64);
        assert_eq!(parse_hcsparams1_max_ports(hcsparams1), 8);
        assert_eq!(parse_hccparams1_context_size(0), ContextSize::Bytes32);
        assert_eq!(parse_hccparams1_context_size(1 << 2), ContextSize::Bytes64);

        // FullSpeed (PSID=1), CCS=1, PED=1, CSC=1
        let portsc = XHCI_PORTSC_CCS | XHCI_PORTSC_PED | (1u32 << 10) | XHCI_PORTSC_CSC;
        assert_eq!(parse_portsc_speed(portsc), Some(UsbSpeed::FullSpeed));
        assert!((portsc & XHCI_PORTSC_W1C_MASK) == XHCI_PORTSC_CSC);

        let erst = encode_erst_entry(0x20_0000, 64).unwrap();
        assert_eq!(
            u64::from_le_bytes(erst[0..8].try_into().unwrap()),
            0x20_0000
        );
        assert_eq!(u16::from_le_bytes(erst[8..10].try_into().unwrap()), 64);
        assert!(encode_erst_entry(0x20_0008, 64).is_err());
        assert!(encode_erst_entry(0x20_0000, 0).is_err());
    }
}
