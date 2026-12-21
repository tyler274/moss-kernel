//! USB Audio Class 1.0/2.0 (UAC1/UAC2) descriptor parsers, clock/sample-rate
//! and mixer control codecs, isochronous feedback math, and Cyrene USB audio
//! device profiles/quirks.
//!
//! All parsing is zero-allocation and bounds-checked on untrusted byte slices.

/// Standard USB descriptor type: Interface.
pub const USB_DESC_INTERFACE: u8 = 0x04;
/// Standard USB descriptor type: Endpoint.
pub const USB_DESC_ENDPOINT: u8 = 0x05;
/// Standard USB descriptor type: Interface Association Descriptor (IAD).
pub const USB_DESC_INTERFACE_ASSOCIATION: u8 = 0x0B;
/// Class-specific Interface descriptor type (`CS_INTERFACE`).
pub const USB_DESC_CS_INTERFACE: u8 = 0x24;
/// Class-specific Endpoint descriptor type (`CS_ENDPOINT`).
pub const USB_DESC_CS_ENDPOINT: u8 = 0x25;

/// USB Audio class code.
pub const USB_CLASS_AUDIO: u8 = 0x01;
/// USB AudioControl subclass code.
pub const USB_SUBCLASS_AUDIOCONTROL: u8 = 0x01;
/// USB AudioStreaming subclass code.
pub const USB_SUBCLASS_AUDIOSTREAMING: u8 = 0x02;
/// USB MIDIStreaming subclass code.
pub const USB_SUBCLASS_MIDISTREAMING: u8 = 0x03;

/// UAC 1.0 interface protocol code (`IP_VERSION_01_00`).
pub const UAC_PROTOCOL_V1: u8 = 0x00;
/// UAC 2.0 interface protocol code (`IP_VERSION_02_00`).
pub const UAC_PROTOCOL_V2: u8 = 0x20;

/// AudioControl descriptor subtype: Header.
pub const AC_SUBTYPE_HEADER: u8 = 0x01;
/// AudioControl descriptor subtype: Input Terminal.
pub const AC_SUBTYPE_INPUT_TERMINAL: u8 = 0x02;
/// AudioControl descriptor subtype: Output Terminal.
pub const AC_SUBTYPE_OUTPUT_TERMINAL: u8 = 0x03;
/// AudioControl descriptor subtype: Mixer Unit.
pub const AC_SUBTYPE_MIXER_UNIT: u8 = 0x04;
/// AudioControl descriptor subtype: Selector Unit.
pub const AC_SUBTYPE_SELECTOR_UNIT: u8 = 0x05;
/// AudioControl descriptor subtype: Feature Unit.
pub const AC_SUBTYPE_FEATURE_UNIT: u8 = 0x06;
/// AudioControl descriptor subtype: Clock Source (UAC2).
pub const AC_SUBTYPE_CLOCK_SOURCE: u8 = 0x0A;
/// AudioControl descriptor subtype: Clock Selector (UAC2).
pub const AC_SUBTYPE_CLOCK_SELECTOR: u8 = 0x0B;
/// AudioControl descriptor subtype: Clock Multiplier (UAC2).
pub const AC_SUBTYPE_CLOCK_MULTIPLIER: u8 = 0x0C;

/// AudioStreaming descriptor subtype: General.
pub const AS_SUBTYPE_GENERAL: u8 = 0x01;
/// AudioStreaming descriptor subtype: Format Type.
pub const AS_SUBTYPE_FORMAT_TYPE: u8 = 0x02;

/// Class-specific endpoint subtype: General.
pub const EP_SUBTYPE_GENERAL: u8 = 0x01;

/// UAC2 class-specific request: `CUR`.
pub const UAC2_CS_CUR: u8 = 0x01;
/// UAC2 class-specific request: `RANGE`.
pub const UAC2_CS_RANGE: u8 = 0x02;

/// UAC2 Clock Source control selector: Sampling Frequency.
pub const CS_SAM_FREQ_CONTROL: u8 = 0x01;
/// UAC2 Clock Source control selector: Clock Valid.
pub const CS_CLOCK_VALID_CONTROL: u8 = 0x02;
/// UAC2 Clock Selector control selector.
pub const CX_CLOCK_SELECTOR_CONTROL: u8 = 0x01;
/// Feature Unit control selector: Mute.
pub const FU_MUTE_CONTROL: u8 = 0x01;
/// Feature Unit control selector: Volume (Q8.8 dB).
pub const FU_VOLUME_CONTROL: u8 = 0x02;

/// UAC1 request: `SET_CUR`.
pub const UAC1_SET_CUR: u8 = 0x01;
/// UAC1 request: `GET_CUR`.
pub const UAC1_GET_CUR: u8 = 0x81;
/// UAC1 endpoint control selector: Sampling Frequency.
pub const UAC1_EP_CS_SAMPLING_FREQ_CONTROL: u8 = 0x01;

/// USB `bmRequestType` for class-specific interface IN request.
pub const RT_CLASS_IFACE_IN: u8 = 0xA1;
/// USB `bmRequestType` for class-specific interface OUT request.
pub const RT_CLASS_IFACE_OUT: u8 = 0x21;
/// USB `bmRequestType` for class-specific endpoint IN request.
pub const RT_CLASS_EP_IN: u8 = 0xA2;
/// USB `bmRequestType` for class-specific endpoint OUT request.
pub const RT_CLASS_EP_OUT: u8 = 0x22;

/// USB audio parsing or control error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UacError {
    /// Input slice is shorter than required for a descriptor or payload.
    Truncated,
    /// Descriptor `bLength` is less than 2 or exceeds the remaining buffer.
    InvalidDescriptorLength,
    /// `RANGE` triplet count overflows the buffer or exceeds the output slice.
    InvalidRangeCount,
    /// Subrange has `min > max` or invalid resolution step.
    InvalidRangeBounds,
    /// Requested sample rate is zero or not permitted by the clock's ranges.
    UnsupportedSampleRate,
    /// Clock selector pin index is zero or exceeds `num_input_pins`.
    InvalidClockPin,
    /// `SUBRANGE` count exceeds caller output buffer capacity.
    OutputTooSmall,
    /// Sample rate or microframe divisor is zero.
    DivideByZero,
}

/// UAC protocol version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UacVersion {
    /// USB Audio Class 1.0.
    V1,
    /// USB Audio Class 2.0.
    V2,
}

/// PCM sample wire encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PcmSampleFormat {
    /// Signed 16-bit little-endian.
    S16Le,
    /// Signed 24-bit little-endian packed in 3 bytes.
    S24_3Le,
    /// Signed 24-bit little-endian in 32-bit container.
    S24Le,
    /// Signed 32-bit little-endian (including 24-in-32 used by Scarlett Gen 4).
    S32Le,
}

impl PcmSampleFormat {
    /// Container size in bytes per single-channel sample.
    #[inline]
    pub const fn bytes_per_sample(self) -> usize {
        match self {
            Self::S16Le => 2,
            Self::S24_3Le => 3,
            Self::S24Le | Self::S32Le => 4,
        }
    }
}

/// Isochronous synchronization type (USB 2.0 §9.6.6 `bmAttributes[3:2]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsoSyncType {
    /// No synchronization.
    None,
    /// Asynchronous (requires explicit or implicit feedback).
    Async,
    /// Adaptive.
    Adaptive,
    /// Synchronous.
    Sync,
}

impl IsoSyncType {
    /// Decodes synchronization mode from standard endpoint `bmAttributes`.
    #[inline]
    pub const fn from_bm_attributes(bm_attributes: u8) -> Self {
        match (bm_attributes >> 2) & 0x03 {
            1 => Self::Async,
            2 => Self::Adaptive,
            3 => Self::Sync,
            _ => Self::None,
        }
    }
}

/// Clock source type (UAC2 §4.7.2.1 `bmAttributes[1:0]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockSourceKind {
    /// External clock.
    External,
    /// Internal fixed clock.
    InternalFixed,
    /// Internal variable clock.
    InternalVariable,
    /// Internal programmable clock.
    InternalProgrammable,
}

impl ClockSourceKind {
    /// Decodes clock kind from `ClockSource.bmAttributes`.
    #[inline]
    pub const fn from_bm_attributes(bm_attributes: u8) -> Self {
        match bm_attributes & 0x03 {
            1 => Self::InternalFixed,
            2 => Self::InternalVariable,
            3 => Self::InternalProgrammable,
            _ => Self::External,
        }
    }
}

/// Parsed USB Audio descriptor (zero-copy view over configuration bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UacDescriptor<'a> {
    /// Interface Association Descriptor (8 bytes).
    InterfaceAssociation {
        /// First associated interface number.
        first_interface: u8,
        /// Count of contiguous interfaces in the function.
        interface_count: u8,
        /// USB function class.
        function_class: u8,
        /// USB function subclass.
        function_subclass: u8,
        /// USB function protocol (`0x20` for UAC2).
        function_protocol: u8,
    },
    /// Standard Interface descriptor (9 bytes).
    Interface {
        /// Interface number.
        interface_number: u8,
        /// Alternate setting index.
        alternate_setting: u8,
        /// Number of endpoints (excluding EP0).
        num_endpoints: u8,
        /// Interface class.
        interface_class: u8,
        /// Interface subclass.
        interface_subclass: u8,
        /// Interface protocol.
        interface_protocol: u8,
    },
    /// UAC1 AudioControl Header descriptor.
    AcHeaderV1 {
        /// BCD specification version (typically `0x0100`).
        bcd_adc: u16,
        /// Total length of AC class-specific descriptors.
        total_length: u16,
        /// AudioStreaming interface numbers listed in `baInterfaceNr`.
        streaming_interfaces: &'a [u8],
    },
    /// UAC2 AudioControl Header descriptor (9 bytes).
    AcHeaderV2 {
        /// BCD specification version (typically `0x0200`).
        bcd_adc: u16,
        /// Function category (`bCategory`).
        category: u8,
        /// Total length of AC class-specific descriptors.
        total_length: u16,
        /// Controls bitmap (`bmControls`).
        controls: u8,
    },
    /// UAC2 Clock Source descriptor (8 bytes).
    ClockSource {
        /// Clock source entity ID (`bClockID`).
        clock_id: u8,
        /// Clock kind.
        kind: ClockSourceKind,
        /// Synchronized to SOF bit (`bmAttributes[2]`).
        synced_to_sof: bool,
        /// Controls bitmap (`bmControls`).
        controls: u8,
        /// Associated terminal ID (`bAssocTerminal`).
        assoc_terminal: u8,
    },
    /// UAC2 Clock Selector descriptor.
    ClockSelector {
        /// Clock selector entity ID (`bClockID`).
        clock_id: u8,
        /// Input clock pin IDs (`baCSourceID`).
        source_ids: &'a [u8],
        /// Controls bitmap (`bmControls`).
        controls: u8,
    },
    /// UAC2 Clock Multiplier descriptor (7 bytes).
    ClockMultiplier {
        /// Clock multiplier entity ID (`bClockID`).
        clock_id: u8,
        /// Source clock ID (`bCSourceID`).
        source_id: u8,
        /// Controls bitmap (`bmControls`).
        controls: u8,
    },
    /// UAC2 Input Terminal descriptor (17 bytes).
    InputTerminalV2 {
        /// Terminal ID.
        terminal_id: u8,
        /// USB terminal type (`wTerminalType`).
        terminal_type: u16,
        /// Associated output terminal ID.
        assoc_terminal: u8,
        /// Clock source ID (`bCSourceID`).
        clock_source_id: u8,
        /// Number of logical output channels.
        num_channels: u8,
        /// Spatial channel config bitmap.
        channel_config: u32,
        /// Controls bitmap (`bmControls`).
        controls: u16,
    },
    /// UAC2 Output Terminal descriptor (12 bytes).
    OutputTerminalV2 {
        /// Terminal ID.
        terminal_id: u8,
        /// USB terminal type (`wTerminalType`).
        terminal_type: u16,
        /// Associated input terminal ID.
        assoc_terminal: u8,
        /// Connected source entity ID (`bSourceID`).
        source_id: u8,
        /// Clock source ID (`bCSourceID`).
        clock_source_id: u8,
        /// Controls bitmap (`bmControls`).
        controls: u16,
    },
    /// UAC2 Feature Unit descriptor.
    FeatureUnitV2 {
        /// Feature unit ID.
        unit_id: u8,
        /// Connected source entity ID.
        source_id: u8,
        /// Per-channel 32-bit `bmaControls` raw bytes (master + 1..N).
        controls_bytes: &'a [u8],
    },
    /// UAC2 AudioStreaming General descriptor (16 bytes).
    AsGeneralV2 {
        /// Connected terminal ID (`bTerminalLink`).
        terminal_link: u8,
        /// Controls bitmap.
        controls: u8,
        /// Format type (`0x01` = Type I PCM).
        format_type: u8,
        /// Supported formats bitmap (`bmFormats`).
        formats: u32,
        /// Logical channel count.
        num_channels: u8,
        /// Spatial channel config bitmap.
        channel_config: u32,
    },
    /// UAC2 Format Type I descriptor (6 bytes).
    FormatTypeI {
        /// Subslot size in bytes (1, 2, 3, or 4).
        subslot_size: u8,
        /// Significant bit resolution (e.g., 16, 24, 32).
        bit_resolution: u8,
    },
    /// Standard USB endpoint descriptor (7 or 9 bytes).
    StandardEndpoint {
        /// Endpoint address (bit 7 = IN).
        endpoint_address: u8,
        /// Transfer / sync / usage attributes.
        bm_attributes: u8,
        /// Decoded isochronous sync mode.
        sync_type: IsoSyncType,
        /// Raw `wMaxPacketSize`.
        max_packet_size: u16,
        /// Polling interval (`bInterval`).
        interval: u8,
        /// UAC1 refresh rate byte (if 9-byte audio endpoint).
        refresh: u8,
        /// UAC1 explicit feedback sync endpoint address (if 9-byte audio endpoint).
        synch_address: u8,
    },
    /// UAC2 Class-Specific Isochronous Audio Data Endpoint descriptor (8 bytes).
    CsIsoEndpointV2 {
        /// Endpoint attributes (`bmAttributes`).
        bm_attributes: u8,
        /// Endpoint controls (`bmControls`).
        controls: u8,
        /// Delay units (`bLockDelayUnits`).
        lock_delay_units: u8,
        /// Lock delay value (`wLockDelay`).
        lock_delay: u16,
    },
    /// Unrecognized or non-audio descriptor passed through verbatim.
    Other {
        /// Descriptor type byte.
        desc_type: u8,
        /// Full descriptor payload excluding `[bLength, bDescriptorType]`.
        body: &'a [u8],
    },
}

/// Parsing context so `CS_INTERFACE` descriptors are interpreted according to
/// the most recently seen AudioControl/AudioStreaming interface and version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UacParseContext {
    /// Active interface subclass (`0x01` AC, `0x02` AS, or other).
    pub interface_subclass: u8,
    /// Active interface protocol (`0x00` UAC1, `0x20` UAC2).
    pub interface_protocol: u8,
}

impl UacParseContext {
    /// Creates an initial neutral context before any interface descriptor.
    #[inline]
    pub const fn new() -> Self {
        Self {
            interface_subclass: 0,
            interface_protocol: UAC_PROTOCOL_V2,
        }
    }
}

impl Default for UacParseContext {
    fn default() -> Self {
        Self::new()
    }
}

#[inline]
const fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    if off + 2 > buf.len() {
        return None;
    }
    Some(u16::from_le_bytes([buf[off], buf[off + 1]]))
}

#[inline]
const fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    if off + 4 > buf.len() {
        return None;
    }
    Some(u32::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

/// Parses a single USB descriptor from the front of `bytes`, updating `ctx`
/// when an Interface descriptor is encountered.
///
/// Returns `(descriptor, consumed_len)`.
pub fn parse_next_descriptor<'a>(
    bytes: &'a [u8],
    ctx: &mut UacParseContext,
) -> Result<(UacDescriptor<'a>, usize), UacError> {
    if bytes.len() < 2 {
        return Err(UacError::Truncated);
    }
    let len = bytes[0] as usize;
    let desc_type = bytes[1];
    if len < 2 || len > bytes.len() {
        return Err(UacError::InvalidDescriptorLength);
    }
    let d = &bytes[..len];

    let parsed = match desc_type {
        USB_DESC_INTERFACE_ASSOCIATION => {
            if len < 8 {
                return Err(UacError::InvalidDescriptorLength);
            }
            UacDescriptor::InterfaceAssociation {
                first_interface: d[2],
                interface_count: d[3],
                function_class: d[4],
                function_subclass: d[5],
                function_protocol: d[6],
            }
        }
        USB_DESC_INTERFACE => {
            if len < 9 {
                return Err(UacError::InvalidDescriptorLength);
            }
            ctx.interface_subclass = d[6];
            ctx.interface_protocol = d[7];
            UacDescriptor::Interface {
                interface_number: d[2],
                alternate_setting: d[3],
                num_endpoints: d[4],
                interface_class: d[5],
                interface_subclass: d[6],
                interface_protocol: d[7],
            }
        }
        USB_DESC_ENDPOINT => {
            if len < 7 {
                return Err(UacError::InvalidDescriptorLength);
            }
            let max_packet_size = read_u16_le(d, 4).ok_or(UacError::Truncated)?;
            let (refresh, synch_address) = if len >= 9 { (d[7], d[8]) } else { (0, 0) };
            UacDescriptor::StandardEndpoint {
                endpoint_address: d[2],
                bm_attributes: d[3],
                sync_type: IsoSyncType::from_bm_attributes(d[3]),
                max_packet_size,
                interval: d[6],
                refresh,
                synch_address,
            }
        }
        USB_DESC_CS_INTERFACE if ctx.interface_subclass == USB_SUBCLASS_AUDIOCONTROL => {
            if len < 3 {
                return Err(UacError::InvalidDescriptorLength);
            }
            parse_ac_descriptor(d, ctx.interface_protocol)?
        }
        USB_DESC_CS_INTERFACE if ctx.interface_subclass == USB_SUBCLASS_AUDIOSTREAMING => {
            if len < 3 {
                return Err(UacError::InvalidDescriptorLength);
            }
            parse_as_descriptor(d, ctx.interface_protocol)?
        }
        USB_DESC_CS_ENDPOINT
            if ctx.interface_subclass == USB_SUBCLASS_AUDIOSTREAMING
                && ctx.interface_protocol == UAC_PROTOCOL_V2 =>
        {
            if len < 8 || d[2] != EP_SUBTYPE_GENERAL {
                UacDescriptor::Other {
                    desc_type,
                    body: &d[2..],
                }
            } else {
                UacDescriptor::CsIsoEndpointV2 {
                    bm_attributes: d[3],
                    controls: d[4],
                    lock_delay_units: d[5],
                    lock_delay: read_u16_le(d, 6).ok_or(UacError::Truncated)?,
                }
            }
        }
        _ => UacDescriptor::Other {
            desc_type,
            body: &d[2..],
        },
    };

    Ok((parsed, len))
}

fn parse_ac_descriptor<'a>(d: &'a [u8], protocol: u8) -> Result<UacDescriptor<'a>, UacError> {
    let subtype = d[2];
    match subtype {
        AC_SUBTYPE_HEADER if protocol == UAC_PROTOCOL_V2 => {
            if d.len() < 9 {
                return Err(UacError::InvalidDescriptorLength);
            }
            Ok(UacDescriptor::AcHeaderV2 {
                bcd_adc: read_u16_le(d, 3).ok_or(UacError::Truncated)?,
                category: d[5],
                total_length: read_u16_le(d, 6).ok_or(UacError::Truncated)?,
                controls: d[8],
            })
        }
        AC_SUBTYPE_HEADER => {
            if d.len() < 8 {
                return Err(UacError::InvalidDescriptorLength);
            }
            let nr_ifaces = d[7] as usize;
            let end = 8usize
                .checked_add(nr_ifaces)
                .ok_or(UacError::InvalidDescriptorLength)?;
            if end > d.len() {
                return Err(UacError::InvalidDescriptorLength);
            }
            Ok(UacDescriptor::AcHeaderV1 {
                bcd_adc: read_u16_le(d, 3).ok_or(UacError::Truncated)?,
                total_length: read_u16_le(d, 5).ok_or(UacError::Truncated)?,
                streaming_interfaces: &d[8..end],
            })
        }
        AC_SUBTYPE_CLOCK_SOURCE if protocol == UAC_PROTOCOL_V2 => {
            if d.len() < 8 {
                return Err(UacError::InvalidDescriptorLength);
            }
            Ok(UacDescriptor::ClockSource {
                clock_id: d[3],
                kind: ClockSourceKind::from_bm_attributes(d[4]),
                synced_to_sof: (d[4] & 0x04) != 0,
                controls: d[5],
                assoc_terminal: d[6],
            })
        }
        AC_SUBTYPE_CLOCK_SELECTOR if protocol == UAC_PROTOCOL_V2 => {
            if d.len() < 7 {
                return Err(UacError::InvalidDescriptorLength);
            }
            let pins = d[4] as usize;
            let pins_end = 5usize
                .checked_add(pins)
                .ok_or(UacError::InvalidDescriptorLength)?;
            // Must still have bmControls and iClockSelector trailing bytes.
            if pins_end + 2 > d.len() {
                return Err(UacError::InvalidDescriptorLength);
            }
            Ok(UacDescriptor::ClockSelector {
                clock_id: d[3],
                source_ids: &d[5..pins_end],
                controls: d[pins_end],
            })
        }
        AC_SUBTYPE_CLOCK_MULTIPLIER if protocol == UAC_PROTOCOL_V2 => {
            if d.len() < 7 {
                return Err(UacError::InvalidDescriptorLength);
            }
            Ok(UacDescriptor::ClockMultiplier {
                clock_id: d[3],
                source_id: d[4],
                controls: d[5],
            })
        }
        AC_SUBTYPE_INPUT_TERMINAL if protocol == UAC_PROTOCOL_V2 => {
            if d.len() < 17 {
                return Err(UacError::InvalidDescriptorLength);
            }
            Ok(UacDescriptor::InputTerminalV2 {
                terminal_id: d[3],
                terminal_type: read_u16_le(d, 4).ok_or(UacError::Truncated)?,
                assoc_terminal: d[6],
                clock_source_id: d[7],
                num_channels: d[8],
                channel_config: read_u32_le(d, 9).ok_or(UacError::Truncated)?,
                controls: read_u16_le(d, 14).ok_or(UacError::Truncated)?,
            })
        }
        AC_SUBTYPE_OUTPUT_TERMINAL if protocol == UAC_PROTOCOL_V2 => {
            if d.len() < 12 {
                return Err(UacError::InvalidDescriptorLength);
            }
            Ok(UacDescriptor::OutputTerminalV2 {
                terminal_id: d[3],
                terminal_type: read_u16_le(d, 4).ok_or(UacError::Truncated)?,
                assoc_terminal: d[6],
                source_id: d[7],
                clock_source_id: d[8],
                controls: read_u16_le(d, 9).ok_or(UacError::Truncated)?,
            })
        }
        AC_SUBTYPE_FEATURE_UNIT if protocol == UAC_PROTOCOL_V2 => {
            // Minimum: 5 bytes header + 4 bytes master bmaControls(0) + 1 byte iFeature.
            if d.len() < 10 {
                return Err(UacError::InvalidDescriptorLength);
            }
            let controls_len = d.len() - 6;
            if !controls_len.is_multiple_of(4) {
                return Err(UacError::InvalidDescriptorLength);
            }
            Ok(UacDescriptor::FeatureUnitV2 {
                unit_id: d[3],
                source_id: d[4],
                controls_bytes: &d[5..d.len() - 1],
            })
        }
        _ => Ok(UacDescriptor::Other {
            desc_type: USB_DESC_CS_INTERFACE,
            body: &d[2..],
        }),
    }
}

fn parse_as_descriptor<'a>(d: &'a [u8], protocol: u8) -> Result<UacDescriptor<'a>, UacError> {
    let subtype = d[2];
    match subtype {
        AS_SUBTYPE_GENERAL if protocol == UAC_PROTOCOL_V2 => {
            if d.len() < 16 {
                return Err(UacError::InvalidDescriptorLength);
            }
            Ok(UacDescriptor::AsGeneralV2 {
                terminal_link: d[3],
                controls: d[4],
                format_type: d[5],
                formats: read_u32_le(d, 6).ok_or(UacError::Truncated)?,
                num_channels: d[10],
                channel_config: read_u32_le(d, 11).ok_or(UacError::Truncated)?,
            })
        }
        AS_SUBTYPE_FORMAT_TYPE if protocol == UAC_PROTOCOL_V2 && d.len() >= 6 && d[3] == 0x01 => {
            Ok(UacDescriptor::FormatTypeI {
                subslot_size: d[4],
                bit_resolution: d[5],
            })
        }
        _ => Ok(UacDescriptor::Other {
            desc_type: USB_DESC_CS_INTERFACE,
            body: &d[2..],
        }),
    }
}

/// Iterator over USB Audio descriptors in a raw configuration blob.
#[derive(Clone, Debug)]
pub struct UacDescriptorIter<'a> {
    remaining: &'a [u8],
    ctx: UacParseContext,
}

impl<'a> UacDescriptorIter<'a> {
    /// Creates an iterator starting at byte 0 of `config`.
    #[inline]
    pub const fn new(config: &'a [u8]) -> Self {
        Self {
            remaining: config,
            ctx: UacParseContext::new(),
        }
    }
}

impl<'a> Iterator for UacDescriptorIter<'a> {
    type Item = Result<UacDescriptor<'a>, UacError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() {
            return None;
        }
        match parse_next_descriptor(self.remaining, &mut self.ctx) {
            Ok((desc, consumed)) => {
                self.remaining = &self.remaining[consumed..];
                Some(Ok(desc))
            }
            Err(err) => {
                self.remaining = &[];
                Some(Err(err))
            }
        }
    }
}

/// USB Audio class-specific SETUP packet builder (8 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UacControlRequest {
    /// `bmRequestType`.
    pub bm_request_type: u8,
    /// `bRequest`.
    pub b_request: u8,
    /// `wValue` (typically `(control_selector << 8) | channel_number`).
    pub w_value: u16,
    /// `wIndex` (typically `(entity_id << 8) | interface_number`, or endpoint addr).
    pub w_index: u16,
    /// `wLength`.
    pub w_length: u16,
}

impl UacControlRequest {
    /// Serializes the 8-byte little-endian USB control transfer SETUP packet.
    #[inline]
    pub const fn to_setup_packet(self) -> [u8; 8] {
        let v = self.w_value.to_le_bytes();
        let i = self.w_index.to_le_bytes();
        let l = self.w_length.to_le_bytes();
        [
            self.bm_request_type,
            self.b_request,
            v[0],
            v[1],
            i[0],
            i[1],
            l[0],
            l[1],
        ]
    }

    /// UAC2 `RANGE` query for a Clock Source's sampling frequencies.
    #[inline]
    pub const fn uac2_get_sample_rate_range(ac_iface: u8, clock_id: u8, max_bytes: u16) -> Self {
        Self {
            bm_request_type: RT_CLASS_IFACE_IN,
            b_request: UAC2_CS_RANGE,
            w_value: (CS_SAM_FREQ_CONTROL as u16) << 8,
            w_index: ((clock_id as u16) << 8) | (ac_iface as u16),
            w_length: max_bytes,
        }
    }

    /// UAC2 `CUR` read for a Clock Source's active sampling frequency (4 bytes).
    #[inline]
    pub const fn uac2_get_sample_rate(ac_iface: u8, clock_id: u8) -> Self {
        Self {
            bm_request_type: RT_CLASS_IFACE_IN,
            b_request: UAC2_CS_CUR,
            w_value: (CS_SAM_FREQ_CONTROL as u16) << 8,
            w_index: ((clock_id as u16) << 8) | (ac_iface as u16),
            w_length: 4,
        }
    }

    /// UAC2 `CUR` write for a Clock Source's active sampling frequency (4 bytes).
    #[inline]
    pub const fn uac2_set_sample_rate(ac_iface: u8, clock_id: u8) -> Self {
        Self {
            bm_request_type: RT_CLASS_IFACE_OUT,
            b_request: UAC2_CS_CUR,
            w_value: (CS_SAM_FREQ_CONTROL as u16) << 8,
            w_index: ((clock_id as u16) << 8) | (ac_iface as u16),
            w_length: 4,
        }
    }

    /// UAC2 `CUR` read for Clock Valid flag (1 byte).
    #[inline]
    pub const fn uac2_get_clock_valid(ac_iface: u8, clock_id: u8) -> Self {
        Self {
            bm_request_type: RT_CLASS_IFACE_IN,
            b_request: UAC2_CS_CUR,
            w_value: (CS_CLOCK_VALID_CONTROL as u16) << 8,
            w_index: ((clock_id as u16) << 8) | (ac_iface as u16),
            w_length: 1,
        }
    }

    /// UAC2 `CUR` write for a Clock Selector input pin (1 byte, 1-based).
    #[inline]
    pub const fn uac2_set_clock_selector(ac_iface: u8, selector_id: u8) -> Self {
        Self {
            bm_request_type: RT_CLASS_IFACE_OUT,
            b_request: UAC2_CS_CUR,
            w_value: (CX_CLOCK_SELECTOR_CONTROL as u16) << 8,
            w_index: ((selector_id as u16) << 8) | (ac_iface as u16),
            w_length: 1,
        }
    }

    /// UAC2 `CUR` write for a Feature Unit Mute control (1 byte).
    #[inline]
    pub const fn uac2_set_mute(ac_iface: u8, unit_id: u8, channel: u8) -> Self {
        Self {
            bm_request_type: RT_CLASS_IFACE_OUT,
            b_request: UAC2_CS_CUR,
            w_value: ((FU_MUTE_CONTROL as u16) << 8) | (channel as u16),
            w_index: ((unit_id as u16) << 8) | (ac_iface as u16),
            w_length: 1,
        }
    }

    /// UAC2 `CUR` write for a Feature Unit Volume control (2 bytes, Q8.8 dB).
    #[inline]
    pub const fn uac2_set_volume(ac_iface: u8, unit_id: u8, channel: u8) -> Self {
        Self {
            bm_request_type: RT_CLASS_IFACE_OUT,
            b_request: UAC2_CS_CUR,
            w_value: ((FU_VOLUME_CONTROL as u16) << 8) | (channel as u16),
            w_index: ((unit_id as u16) << 8) | (ac_iface as u16),
            w_length: 2,
        }
    }

    /// UAC2 `RANGE` read for a Feature Unit Volume control.
    #[inline]
    pub const fn uac2_get_volume_range(
        ac_iface: u8,
        unit_id: u8,
        channel: u8,
        max_bytes: u16,
    ) -> Self {
        Self {
            bm_request_type: RT_CLASS_IFACE_IN,
            b_request: UAC2_CS_RANGE,
            w_value: ((FU_VOLUME_CONTROL as u16) << 8) | (channel as u16),
            w_index: ((unit_id as u16) << 8) | (ac_iface as u16),
            w_length: max_bytes,
        }
    }

    /// UAC1 `SET_CUR` for endpoint sampling frequency (3-byte 24-bit Hz).
    #[inline]
    pub const fn uac1_set_endpoint_sample_rate(endpoint_addr: u8) -> Self {
        Self {
            bm_request_type: RT_CLASS_EP_OUT,
            b_request: UAC1_SET_CUR,
            w_value: (UAC1_EP_CS_SAMPLING_FREQ_CONTROL as u16) << 8,
            w_index: endpoint_addr as u16,
            w_length: 3,
        }
    }
}

/// UAC2 4-byte sampling frequency subrange triplet (`min`, `max`, `res`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SampleRateRange {
    /// Minimum sampling rate in Hz.
    pub min_hz: u32,
    /// Maximum sampling rate in Hz.
    pub max_hz: u32,
    /// Resolution step in Hz (`0` allowed only when `min_hz == max_hz`).
    pub res_hz: u32,
}

impl SampleRateRange {
    /// Returns `true` if `rate_hz` lies within `[min_hz, max_hz]` and aligns to `res_hz`.
    #[inline]
    pub const fn contains_rate(self, rate_hz: u32) -> bool {
        if rate_hz == 0 || self.min_hz == 0 || self.min_hz > self.max_hz {
            return false;
        }
        if rate_hz < self.min_hz || rate_hz > self.max_hz {
            return false;
        }
        if self.min_hz == self.max_hz {
            return true;
        }
        if self.res_hz == 0 {
            return false;
        }
        (rate_hz - self.min_hz).is_multiple_of(self.res_hz)
    }
}

/// Parses a UAC2 `RANGE` response for a 4-byte sampling frequency control.
///
/// Format: `wNumSubRanges` (u16 LE), followed by `wNumSubRanges` triplets of
/// `(dMIN: u32, dMAX: u32, dRES: u32)`.
pub fn parse_uac2_sample_rate_ranges(
    buf: &[u8],
    out: &mut [SampleRateRange],
) -> Result<usize, UacError> {
    let count = read_u16_le(buf, 0).ok_or(UacError::Truncated)? as usize;
    let needed = count
        .checked_mul(12)
        .and_then(|n| n.checked_add(2))
        .ok_or(UacError::InvalidRangeCount)?;
    if needed > buf.len() {
        return Err(UacError::Truncated);
    }
    if count > out.len() {
        return Err(UacError::OutputTooSmall);
    }
    let mut i = 0;
    while i < count {
        let base = 2 + i * 12;
        let min_hz = read_u32_le(buf, base).ok_or(UacError::Truncated)?;
        let max_hz = read_u32_le(buf, base + 4).ok_or(UacError::Truncated)?;
        let res_hz = read_u32_le(buf, base + 8).ok_or(UacError::Truncated)?;
        if min_hz == 0 || min_hz > max_hz || (min_hz < max_hz && res_hz == 0) {
            return Err(UacError::InvalidRangeBounds);
        }
        out[i] = SampleRateRange {
            min_hz,
            max_hz,
            res_hz,
        };
        i += 1;
    }
    Ok(count)
}

/// Validates that `rate_hz` is allowed by at least one range in `ranges`.
pub fn validate_sample_rate(rate_hz: u32, ranges: &[SampleRateRange]) -> Result<u32, UacError> {
    for r in ranges {
        if r.contains_rate(rate_hz) {
            return Ok(rate_hz);
        }
    }
    Err(UacError::UnsupportedSampleRate)
}

/// Encodes a UAC2 `CUR` sampling frequency payload (4 bytes LE).
#[inline]
pub const fn encode_uac2_cur_rate(rate_hz: u32) -> [u8; 4] {
    rate_hz.to_le_bytes()
}

/// Decodes a UAC2 `CUR` sampling frequency payload (4 bytes LE).
#[inline]
pub fn decode_uac2_cur_rate(buf: &[u8]) -> Result<u32, UacError> {
    read_u32_le(buf, 0).ok_or(UacError::Truncated)
}

/// Encodes a UAC1 endpoint sampling frequency payload (3 bytes 24-bit LE).
#[inline]
pub const fn encode_uac1_cur_rate(rate_hz: u32) -> Option<[u8; 3]> {
    if rate_hz == 0 || rate_hz > 0x00FF_FFFF {
        return None;
    }
    let b = rate_hz.to_le_bytes();
    Some([b[0], b[1], b[2]])
}

/// Decodes a UAC1 endpoint sampling frequency payload (3 bytes 24-bit LE).
#[inline]
pub fn decode_uac1_cur_rate(buf: &[u8]) -> Result<u32, UacError> {
    if buf.len() < 3 {
        return Err(UacError::Truncated);
    }
    Ok((buf[0] as u32) | ((buf[1] as u32) << 8) | ((buf[2] as u32) << 16))
}

/// UAC2 Feature Unit 2-byte volume subrange in Q8.8 signed dB (`1/256 dB`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VolumeRange {
    /// Minimum attenuation/gain in Q8.8 dB.
    pub min_q8_8: i16,
    /// Maximum gain in Q8.8 dB.
    pub max_q8_8: i16,
    /// Step resolution in Q8.8 dB (positive unless `min == max`).
    pub res_q8_8: u16,
}

impl VolumeRange {
    /// Clamps `requested` into `[min_q8_8, max_q8_8]` and snaps down to `res_q8_8`.
    #[inline]
    pub const fn clamp_and_snap(self, requested: i16) -> i16 {
        if requested <= self.min_q8_8 {
            return self.min_q8_8;
        }
        if requested >= self.max_q8_8 {
            return self.max_q8_8;
        }
        if self.res_q8_8 == 0 {
            return requested;
        }
        let delta = (requested as i32) - (self.min_q8_8 as i32);
        let step = self.res_q8_8 as i32;
        let snapped = (delta / step) * step;
        (self.min_q8_8 as i32 + snapped) as i16
    }
}

/// Parses a UAC2 `RANGE` response for a 2-byte Feature Unit volume control.
pub fn parse_uac2_volume_ranges(buf: &[u8], out: &mut [VolumeRange]) -> Result<usize, UacError> {
    let count = read_u16_le(buf, 0).ok_or(UacError::Truncated)? as usize;
    let needed = count
        .checked_mul(6)
        .and_then(|n| n.checked_add(2))
        .ok_or(UacError::InvalidRangeCount)?;
    if needed > buf.len() {
        return Err(UacError::Truncated);
    }
    if count > out.len() {
        return Err(UacError::OutputTooSmall);
    }
    let mut i = 0;
    while i < count {
        let base = 2 + i * 6;
        let min_q8_8 = read_u16_le(buf, base).ok_or(UacError::Truncated)? as i16;
        let max_q8_8 = read_u16_le(buf, base + 2).ok_or(UacError::Truncated)? as i16;
        let res_q8_8 = read_u16_le(buf, base + 4).ok_or(UacError::Truncated)?;
        if min_q8_8 > max_q8_8 || (min_q8_8 < max_q8_8 && res_q8_8 == 0) {
            return Err(UacError::InvalidRangeBounds);
        }
        out[i] = VolumeRange {
            min_q8_8,
            max_q8_8,
            res_q8_8,
        };
        i += 1;
    }
    Ok(count)
}

/// Encodes a 2-byte Q8.8 dB volume value.
#[inline]
pub const fn encode_uac2_volume(db_q8_8: i16) -> [u8; 2] {
    db_q8_8.to_le_bytes()
}

/// Decodes a 2-byte Q8.8 dB volume value.
#[inline]
pub fn decode_uac2_volume(buf: &[u8]) -> Result<i16, UacError> {
    Ok(read_u16_le(buf, 0).ok_or(UacError::Truncated)? as i16)
}

/// Decodes a 1-byte mute flag (`!= 0` is muted).
#[inline]
pub fn decode_uac2_mute(buf: &[u8]) -> Result<bool, UacError> {
    if buf.is_empty() {
        return Err(UacError::Truncated);
    }
    Ok(buf[0] != 0)
}

/// Encodes a UAC1 Full-Speed 10.14 feedback value (3 bytes LE).
#[inline]
pub const fn encode_feedback_10_14(val_q10_14: u32) -> [u8; 3] {
    let b = val_q10_14.to_le_bytes();
    [b[0], b[1], b[2]]
}

/// Decodes a UAC1 Full-Speed 10.14 feedback value (3 bytes LE).
#[inline]
pub fn decode_feedback_10_14(buf: &[u8]) -> Result<u32, UacError> {
    if buf.len() < 3 {
        return Err(UacError::Truncated);
    }
    Ok((buf[0] as u32) | ((buf[1] as u32) << 8) | (((buf[2] & 0x3F) as u32) << 16))
}

/// Encodes a UAC2 High-Speed/SuperSpeed 16.16 feedback value (4 bytes LE).
#[inline]
pub const fn encode_feedback_16_16(val_q16_16: u32) -> [u8; 4] {
    val_q16_16.to_le_bytes()
}

/// Decodes a UAC2 High-Speed/SuperSpeed 16.16 feedback value (4 bytes LE).
#[inline]
pub fn decode_feedback_16_16(buf: &[u8]) -> Result<u32, UacError> {
    read_u32_le(buf, 0).ok_or(UacError::Truncated)
}

/// Computes nominal UAC2 16.16 feedback (`sample_rate_hz / packets_per_sec`).
///
/// For High-Speed 125 us microframes, `packets_per_sec = 8000`.
pub const fn nominal_feedback_q16_16(
    sample_rate_hz: u32,
    packets_per_sec: u32,
) -> Result<u32, UacError> {
    if sample_rate_hz == 0 || packets_per_sec == 0 {
        return Err(UacError::DivideByZero);
    }
    let scaled = (sample_rate_hz as u64) << 16;
    let q = scaled / (packets_per_sec as u64);
    if q > u32::MAX as u64 {
        return Err(UacError::UnsupportedSampleRate);
    }
    Ok(q as u32)
}

/// Steps a fractional packet accumulator using a 16.16 feedback value.
///
/// Returns `(frames_this_packet, updated_frac_remainder)`.
#[inline]
pub const fn step_feedback_frames(feedback_q16_16: u32, frac_accum: u16) -> (u32, u16) {
    let int_part = feedback_q16_16 >> 16;
    let frac_part = feedback_q16_16 & 0xFFFF;
    let sum = (frac_accum as u32) + frac_part;
    let carry = sum >> 16;
    (int_part + carry, (sum & 0xFFFF) as u16)
}

/// Adaptive UAC2 Q16.16 isochronous packet scheduler with drift clamping.
///
/// Bounds incoming endpoint feedback to a symmetric `±max_drift_q16_16`
/// envelope around the nominal rate (e.g. ±5% for USB Audio Class 2.0) so a
/// faulty or noisy feedback endpoint cannot stall or overrun the PCM ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Uac2IsoScheduler {
    nominal_q16_16: u32,
    current_q16_16: u32,
    min_q16_16: u32,
    max_q16_16: u32,
    frac_accum: u16,
    /// Total packets emitted since creation or last reset.
    pub total_packets: u64,
    /// Total frames scheduled across all emitted packets.
    pub total_frames: u64,
    /// Count of feedback updates clamped to the drift envelope.
    pub clamped_feedback_events: u64,
}

impl Uac2IsoScheduler {
    /// Construct a scheduler for `sample_rate_hz` over `packets_per_sec`
    /// (`8000` for High-Speed 125 us microframes) with `±5%` feedback bounds.
    pub const fn new(sample_rate_hz: u32, packets_per_sec: u32) -> Result<Self, UacError> {
        let Ok(nominal) = nominal_feedback_q16_16(sample_rate_hz, packets_per_sec) else {
            return Err(if sample_rate_hz == 0 || packets_per_sec == 0 {
                UacError::DivideByZero
            } else {
                UacError::UnsupportedSampleRate
            });
        };
        let drift = nominal / 20; // ±5% USB audio clock tolerance
        let sub = nominal.saturating_sub(drift);
        let min_q = if sub == 0 { 1 } else { sub };
        let max_q = nominal.saturating_add(drift);
        Ok(Self {
            nominal_q16_16: nominal,
            current_q16_16: nominal,
            min_q16_16: min_q,
            max_q16_16: max_q,
            frac_accum: 0,
            total_packets: 0,
            total_frames: 0,
            clamped_feedback_events: 0,
        })
    }

    /// Construct a scheduler from precomputed Q16.16 nominal and drift values
    /// (constant-time, no division).
    #[must_use]
    pub const fn from_nominal(nominal_q16_16: u32, max_drift_q16_16: u32) -> Self {
        let nominal = if nominal_q16_16 == 0 {
            1
        } else {
            nominal_q16_16
        };
        let sub = nominal.saturating_sub(max_drift_q16_16);
        let min_q = if sub == 0 { 1 } else { sub };
        let max_q = nominal.saturating_add(max_drift_q16_16);
        Self {
            nominal_q16_16: nominal,
            current_q16_16: nominal,
            min_q16_16: min_q,
            max_q16_16: max_q,
            frac_accum: 0,
            total_packets: 0,
            total_frames: 0,
            clamped_feedback_events: 0,
        }
    }

    /// Current active feedback rate (Q16.16).
    #[inline]
    pub const fn current_q16_16(&self) -> u32 {
        self.current_q16_16
    }

    /// Minimum permitted feedback rate (Q16.16).
    #[inline]
    pub const fn min_q16_16(&self) -> u32 {
        self.min_q16_16
    }

    /// Maximum permitted feedback rate (Q16.16).
    #[inline]
    pub const fn max_q16_16(&self) -> u32 {
        self.max_q16_16
    }

    /// Apply a raw Q16.16 feedback sample, clamping out-of-envelope values.
    ///
    /// Returns `true` if the value was within bounds, or `false` if clamped.
    pub fn apply_feedback(&mut self, raw_q16_16: u32) -> bool {
        if raw_q16_16 < self.min_q16_16 {
            self.current_q16_16 = self.min_q16_16;
            self.clamped_feedback_events = self.clamped_feedback_events.saturating_add(1);
            false
        } else if raw_q16_16 > self.max_q16_16 {
            self.current_q16_16 = self.max_q16_16;
            self.clamped_feedback_events = self.clamped_feedback_events.saturating_add(1);
            false
        } else {
            self.current_q16_16 = raw_q16_16;
            true
        }
    }

    /// Advance one microframe and return the number of frames to schedule.
    pub fn next_packet_frames(&mut self) -> u32 {
        let (frames, rem) = step_feedback_frames(self.current_q16_16, self.frac_accum);
        self.frac_accum = rem;
        self.total_packets = self.total_packets.saturating_add(1);
        self.total_frames = self.total_frames.saturating_add(frames as u64);
        frames
    }

    /// Reset accumulator and revert active rate to nominal.
    pub fn reset(&mut self) {
        self.current_q16_16 = self.nominal_q16_16;
        self.frac_accum = 0;
        self.total_packets = 0;
        self.total_frames = 0;
        self.clamped_feedback_events = 0;
    }
}

/// USB `VID:PID` identifier pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsbId {
    /// USB vendor ID.
    pub vendor_id: u16,
    /// USB product ID.
    pub product_id: u16,
}

/// Quirk flags for Cyrene USB audio hardware.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UacQuirks(u32);

impl UacQuirks {
    /// No special quirks.
    pub const NONE: Self = Self(0);
    /// Device uses implicit feedback on the opposite-direction ISO endpoint.
    pub const IMPLICIT_FEEDBACK_SYNC: Self = Self(1 << 0);
    /// Device exposes vendor-specific mixer/routing controls (e.g., Scarlett 4i4).
    pub const VENDOR_MIXER_CONTROL: Self = Self(1 << 1);
    /// Device can boot in mass-storage (MSD) setup mode until switched to audio mode.
    pub const MSD_MODE_SWITCH_CHECK: Self = Self(1 << 2);
    /// Insert short delay between consecutive class-specific control messages.
    pub const CTL_MSG_DELAY: Self = Self(1 << 3);
    /// Device supports Realtek USB jack-sense/connector quirk handling.
    pub const JACK_SENSE_QUIRK: Self = Self(1 << 4);
    /// Ignore non-fatal control transfer errors during stream setup.
    pub const IGNORE_CTL_ERROR: Self = Self(1 << 5);
    /// UAC1 pitch control quirk on webcam capture endpoint.
    pub const PITCH_CTL_QUIRK: Self = Self(1 << 6);
    /// Skip sample-rate `GET_CUR` query on devices that stall it.
    pub const NO_SAMPLE_RATE_QUERY: Self = Self(1 << 7);

    /// Returns the raw bitmask.
    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Combines two quirk bitsets.
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` if all bits in `flag` are set.
    #[inline]
    pub const fn contains(self, flag: Self) -> bool {
        (self.0 & flag.0) == flag.0
    }
}

/// Known Cyrene USB audio device profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsbAudioProfile {
    /// USB vendor/product ID.
    pub id: UsbId,
    /// Human-readable device name.
    pub name: &'static str,
    /// UAC protocol version.
    pub version: UacVersion,
    /// Default sync mode for streaming endpoints.
    pub sync_type: IsoSyncType,
    /// Preferred sample encoding.
    pub sample_format: PcmSampleFormat,
    /// Number of capture (IN) channels.
    pub capture_channels: u8,
    /// Number of playback (OUT) channels.
    pub playback_channels: u8,
    /// Supported sample rates in Hz.
    pub supported_rates: &'static [u32],
    /// Hardware quirks.
    pub quirks: UacQuirks,
}

/// Focusrite Scarlett 4i4 Gen 4 (`1235:821a`).
pub const SCARLETT_4I4_GEN4_ID: UsbId = UsbId {
    vendor_id: 0x1235,
    product_id: 0x821a,
};

/// ASRock / Realtek ALC408x USB Audio (`26ce:0a0b`).
pub const ALC408X_USB_AUDIO_ID: UsbId = UsbId {
    vendor_id: 0x26ce,
    product_id: 0x0a0b,
};

/// EMEET SmartCam C960 webcam microphone (`328f:00e2`).
pub const EMEET_C960_MIC_ID: UsbId = UsbId {
    vendor_id: 0x328f,
    product_id: 0x00e2,
};

const SCARLETT_RATES: &[u32] = &[44_100, 48_000, 88_200, 96_000, 176_400, 192_000];
const ALC408X_RATES: &[u32] = &[44_100, 48_000, 96_000, 192_000];
const EMEET_MIC_RATES: &[u32] = &[16_000, 48_000];

/// Cyrene USB audio hardware profile table.
pub const CYRENE_USB_AUDIO_PROFILES: &[UsbAudioProfile] = &[
    UsbAudioProfile {
        id: SCARLETT_4I4_GEN4_ID,
        name: "Focusrite Scarlett 4i4 Gen 4",
        version: UacVersion::V2,
        sync_type: IsoSyncType::Async,
        sample_format: PcmSampleFormat::S32Le,
        capture_channels: 4,
        playback_channels: 4,
        supported_rates: SCARLETT_RATES,
        quirks: UacQuirks::VENDOR_MIXER_CONTROL.union(UacQuirks::MSD_MODE_SWITCH_CHECK),
    },
    UsbAudioProfile {
        id: ALC408X_USB_AUDIO_ID,
        name: "ASRock/Realtek ALC408x USB Audio",
        version: UacVersion::V2,
        sync_type: IsoSyncType::Async,
        sample_format: PcmSampleFormat::S32Le,
        capture_channels: 2,
        playback_channels: 8,
        supported_rates: ALC408X_RATES,
        quirks: UacQuirks::IMPLICIT_FEEDBACK_SYNC
            .union(UacQuirks::CTL_MSG_DELAY)
            .union(UacQuirks::JACK_SENSE_QUIRK),
    },
    UsbAudioProfile {
        id: EMEET_C960_MIC_ID,
        name: "EMEET SmartCam C960 Mic",
        version: UacVersion::V1,
        sync_type: IsoSyncType::Adaptive,
        sample_format: PcmSampleFormat::S16Le,
        capture_channels: 1,
        playback_channels: 0,
        supported_rates: EMEET_MIC_RATES,
        quirks: UacQuirks::IGNORE_CTL_ERROR
            .union(UacQuirks::PITCH_CTL_QUIRK)
            .union(UacQuirks::NO_SAMPLE_RATE_QUERY),
    },
];

/// Looks up a Cyrene USB audio profile by `(vendor_id, product_id)`.
#[inline]
pub fn lookup_cyrene_usb_audio(
    vendor_id: u16,
    product_id: u16,
) -> Option<&'static UsbAudioProfile> {
    let mut i = 0;
    while i < CYRENE_USB_AUDIO_PROFILES.len() {
        let p = &CYRENE_USB_AUDIO_PROFILES[i];
        if p.id.vendor_id == vendor_id && p.id.product_id == product_id {
            return Some(p);
        }
        i += 1;
    }
    None
}

/// Validates a requested rate against a device profile's supported rate table.
#[inline]
pub fn profile_supports_rate(profile: &UsbAudioProfile, rate_hz: u32) -> bool {
    let mut i = 0;
    while i < profile.supported_rates.len() {
        if profile.supported_rates[i] == rate_hz {
            return true;
        }
        i += 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_synthetic_uac2_descriptor_chain() {
        let blob: &[u8] = &[
            // IAD: 8 bytes
            8,
            USB_DESC_INTERFACE_ASSOCIATION,
            0,
            2,
            USB_CLASS_AUDIO,
            0x00,
            UAC_PROTOCOL_V2,
            0,
            // AC Interface: 9 bytes
            9,
            USB_DESC_INTERFACE,
            0,
            0,
            0,
            USB_CLASS_AUDIO,
            USB_SUBCLASS_AUDIOCONTROL,
            UAC_PROTOCOL_V2,
            0,
            // AC Header v2: 9 bytes
            9,
            USB_DESC_CS_INTERFACE,
            AC_SUBTYPE_HEADER,
            0x00,
            0x02,
            0x01,
            34,
            0,
            0,
            // Clock Source: 8 bytes (ID=41, internal programmable, SOF synced)
            8,
            USB_DESC_CS_INTERFACE,
            AC_SUBTYPE_CLOCK_SOURCE,
            41,
            0x07,
            0x03,
            0,
            0,
            // Feature Unit: 14 bytes (ID=10, src=1, master + 1 ch)
            14,
            USB_DESC_CS_INTERFACE,
            AC_SUBTYPE_FEATURE_UNIT,
            10,
            1,
            0x0F,
            0,
            0,
            0,
            0x03,
            0,
            0,
            0,
            0,
            // AS Interface: 9 bytes
            9,
            USB_DESC_INTERFACE,
            1,
            1,
            2,
            USB_CLASS_AUDIO,
            USB_SUBCLASS_AUDIOSTREAMING,
            UAC_PROTOCOL_V2,
            0,
            // AS General v2: 16 bytes
            16,
            USB_DESC_CS_INTERFACE,
            AS_SUBTYPE_GENERAL,
            2,
            0,
            1,
            1,
            0,
            0,
            0,
            4,
            0x0F,
            0,
            0,
            0,
            0,
            // Format Type I: 6 bytes (subslot=4, bits=24)
            6,
            USB_DESC_CS_INTERFACE,
            AS_SUBTYPE_FORMAT_TYPE,
            1,
            4,
            24,
            // Standard ISO OUT Endpoint: 7 bytes (async)
            7,
            USB_DESC_ENDPOINT,
            0x01,
            0x05,
            0x00,
            0x02,
            1,
            // CS ISO Endpoint v2: 8 bytes
            8,
            USB_DESC_CS_ENDPOINT,
            EP_SUBTYPE_GENERAL,
            0x00,
            0x00,
            0x01,
            0x10,
            0x00,
        ];

        let mut iter = UacDescriptorIter::new(blob);
        assert!(matches!(
            iter.next(),
            Some(Ok(UacDescriptor::InterfaceAssociation {
                first_interface: 0,
                interface_count: 2,
                function_protocol: UAC_PROTOCOL_V2,
                ..
            }))
        ));
        assert!(matches!(
            iter.next(),
            Some(Ok(UacDescriptor::Interface {
                interface_number: 0,
                interface_subclass: USB_SUBCLASS_AUDIOCONTROL,
                ..
            }))
        ));
        assert!(matches!(
            iter.next(),
            Some(Ok(UacDescriptor::AcHeaderV2 {
                bcd_adc: 0x0200,
                ..
            }))
        ));
        assert!(matches!(
            iter.next(),
            Some(Ok(UacDescriptor::ClockSource {
                clock_id: 41,
                kind: ClockSourceKind::InternalProgrammable,
                synced_to_sof: true,
                ..
            }))
        ));
        assert!(matches!(
            iter.next(),
            Some(Ok(UacDescriptor::FeatureUnitV2 {
                unit_id: 10,
                source_id: 1,
                controls_bytes,
            })) if controls_bytes.len() == 8
        ));
        assert!(matches!(
            iter.next(),
            Some(Ok(UacDescriptor::Interface {
                interface_number: 1,
                alternate_setting: 1,
                ..
            }))
        ));
        assert!(matches!(
            iter.next(),
            Some(Ok(UacDescriptor::AsGeneralV2 {
                terminal_link: 2,
                num_channels: 4,
                ..
            }))
        ));
        assert!(matches!(
            iter.next(),
            Some(Ok(UacDescriptor::FormatTypeI {
                subslot_size: 4,
                bit_resolution: 24,
            }))
        ));
        assert!(matches!(
            iter.next(),
            Some(Ok(UacDescriptor::StandardEndpoint {
                endpoint_address: 0x01,
                sync_type: IsoSyncType::Async,
                max_packet_size: 512,
                ..
            }))
        ));
        assert!(matches!(
            iter.next(),
            Some(Ok(UacDescriptor::CsIsoEndpointV2 {
                lock_delay_units: 1,
                lock_delay: 16,
                ..
            }))
        ));
        assert!(iter.next().is_none());
    }

    #[test]
    fn rejects_malformed_and_truncated_descriptors() {
        let mut ctx = UacParseContext::new();
        assert_eq!(
            parse_next_descriptor(&[4], &mut ctx),
            Err(UacError::Truncated)
        );
        assert_eq!(
            parse_next_descriptor(&[1, 0x04], &mut ctx),
            Err(UacError::InvalidDescriptorLength)
        );
        assert_eq!(
            parse_next_descriptor(&[9, USB_DESC_INTERFACE, 0, 0], &mut ctx),
            Err(UacError::InvalidDescriptorLength)
        );
        // Feature unit with non-multiple-of-4 controls bytes
        ctx.interface_subclass = USB_SUBCLASS_AUDIOCONTROL;
        let bad_fu = [
            11,
            USB_DESC_CS_INTERFACE,
            AC_SUBTYPE_FEATURE_UNIT,
            1,
            2,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        assert_eq!(
            parse_next_descriptor(&bad_fu, &mut ctx),
            Err(UacError::InvalidDescriptorLength)
        );
    }

    #[test]
    fn sample_rate_and_volume_ranges_and_controls() {
        // Two subranges: 44100 fixed, 48000..=192000 step 48000
        let mut buf = [0u8; 2 + 24];
        buf[0..2].copy_from_slice(&2u16.to_le_bytes());
        buf[2..6].copy_from_slice(&44_100u32.to_le_bytes());
        buf[6..10].copy_from_slice(&44_100u32.to_le_bytes());
        buf[10..14].copy_from_slice(&0u32.to_le_bytes());
        buf[14..18].copy_from_slice(&48_000u32.to_le_bytes());
        buf[18..22].copy_from_slice(&192_000u32.to_le_bytes());
        buf[22..26].copy_from_slice(&48_000u32.to_le_bytes());

        let mut ranges = [SampleRateRange {
            min_hz: 0,
            max_hz: 0,
            res_hz: 0,
        }; 2];
        let n = parse_uac2_sample_rate_ranges(&buf, &mut ranges).unwrap();
        assert_eq!(n, 2);
        assert_eq!(validate_sample_rate(44_100, &ranges), Ok(44_100));
        assert_eq!(validate_sample_rate(96_000, &ranges), Ok(96_000));
        assert_eq!(
            validate_sample_rate(50_000, &ranges),
            Err(UacError::UnsupportedSampleRate)
        );

        let setup = UacControlRequest::uac2_set_sample_rate(0, 41).to_setup_packet();
        assert_eq!(setup, [0x21, 0x01, 0x00, 0x01, 0x00, 41, 0x04, 0x00]);
        assert_eq!(
            decode_uac2_cur_rate(&encode_uac2_cur_rate(96_000)),
            Ok(96_000)
        );
        let uac1 = encode_uac1_cur_rate(48_000).unwrap();
        assert_eq!(decode_uac1_cur_rate(&uac1), Ok(48_000));
        assert_eq!(encode_uac1_cur_rate(0), None);

        let vol = VolumeRange {
            min_q8_8: -128 * 256,
            max_q8_8: 0,
            res_q8_8: 128, // 0.5 dB step
        };
        assert_eq!(vol.clamp_and_snap(-100), -128);
        assert_eq!(vol.clamp_and_snap(50), 0);
        assert_eq!(vol.clamp_and_snap(i16::MIN), -128 * 256);
    }

    #[test]
    fn feedback_math_and_fractional_accumulator() {
        let fb48 = nominal_feedback_q16_16(48_000, 8_000).unwrap();
        assert_eq!(fb48, 6 << 16);
        assert_eq!(
            decode_feedback_16_16(&encode_feedback_16_16(fb48)),
            Ok(fb48)
        );

        // 44100 Hz @ 8000 uframes/s = 5.5125 frames/uframe
        let fb44 = nominal_feedback_q16_16(44_100, 8_000).unwrap();
        let mut frac = 0u16;
        let mut total = 0u32;
        for _ in 0..8 {
            let (f, next) = step_feedback_frames(fb44, frac);
            frac = next;
            total += f;
        }
        assert!((44..=45).contains(&total));

        let fb10 = (6u32 << 14) | 0x123;
        assert_eq!(
            decode_feedback_10_14(&encode_feedback_10_14(fb10)),
            Ok(fb10)
        );
    }

    #[test]
    fn cyrene_usb_audio_profiles_match_expected_devices() {
        let scarlett = lookup_cyrene_usb_audio(0x1235, 0x821a).unwrap();
        assert_eq!(scarlett.version, UacVersion::V2);
        assert!(scarlett.quirks.contains(UacQuirks::VENDOR_MIXER_CONTROL));
        assert!(scarlett.quirks.contains(UacQuirks::MSD_MODE_SWITCH_CHECK));
        assert!(profile_supports_rate(scarlett, 192_000));
        assert!(!profile_supports_rate(scarlett, 16_000));

        let alc = lookup_cyrene_usb_audio(0x26ce, 0x0a0b).unwrap();
        assert_eq!(alc.version, UacVersion::V2);
        assert!(alc.quirks.contains(UacQuirks::IMPLICIT_FEEDBACK_SYNC));
        assert!(alc.quirks.contains(UacQuirks::JACK_SENSE_QUIRK));

        let mic = lookup_cyrene_usb_audio(0x328f, 0x00e2).unwrap();
        assert_eq!(mic.version, UacVersion::V1);
        assert_eq!(mic.playback_channels, 0);
        assert!(mic.quirks.contains(UacQuirks::IGNORE_CTL_ERROR));
        assert!(profile_supports_rate(mic, 16_000));
        assert!(lookup_cyrene_usb_audio(0xdead, 0xbeef).is_none());
    }

    #[test]
    fn volume_ranges_feedback_and_mute_boundaries() {
        let mut out = [VolumeRange {
            min_q8_8: 0,
            max_q8_8: 0,
            res_q8_8: 0,
        }; 1];
        // Truncated count header.
        assert_eq!(
            parse_uac2_volume_ranges(&[0x01], &mut out),
            Err(UacError::Truncated)
        );
        // Count exceeds buffer length.
        assert_eq!(
            parse_uac2_volume_ranges(&[0xFF, 0xFF, 0, 0, 0, 0, 0, 0], &mut out),
            Err(UacError::Truncated)
        );
        // Output slice too small for 2 valid subranges.
        let mut two = [0u8; 14];
        two[..2].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(
            parse_uac2_volume_ranges(&two, &mut out),
            Err(UacError::OutputTooSmall)
        );
        // Inverted min > max rejected.
        let mut inv = [0u8; 8];
        inv[..2].copy_from_slice(&1u16.to_le_bytes());
        inv[2..4].copy_from_slice(&10i16.to_le_bytes());
        inv[4..6].copy_from_slice(&(-10i16).to_le_bytes());
        inv[6..8].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(
            parse_uac2_volume_ranges(&inv, &mut out),
            Err(UacError::InvalidRangeBounds)
        );
        // Zero resolution with min < max rejected.
        let mut zero_res = [0u8; 8];
        zero_res[..2].copy_from_slice(&1u16.to_le_bytes());
        zero_res[2..4].copy_from_slice(&(-10i16).to_le_bytes());
        zero_res[4..6].copy_from_slice(&10i16.to_le_bytes());
        assert_eq!(
            parse_uac2_volume_ranges(&zero_res, &mut out),
            Err(UacError::InvalidRangeBounds)
        );

        assert_eq!(decode_uac2_mute(&[]), Err(UacError::Truncated));
        assert_eq!(decode_uac2_mute(&[0]), Ok(false));
        assert_eq!(decode_uac2_mute(&[5]), Ok(true));

        assert_eq!(decode_feedback_10_14(&[0xFF, 0xFF, 0xFF]), Ok(0x003F_FFFF));
        assert_eq!(
            nominal_feedback_q16_16(0, 8_000),
            Err(UacError::DivideByZero)
        );
        assert_eq!(
            nominal_feedback_q16_16(48_000, 0),
            Err(UacError::DivideByZero)
        );
        assert_eq!(
            nominal_feedback_q16_16(u32::MAX, 1),
            Err(UacError::UnsupportedSampleRate)
        );
        assert_eq!(encode_uac1_cur_rate(0), None);
        assert_eq!(encode_uac1_cur_rate(0x0100_0000), None);
    }

    #[test]
    fn uac2_iso_scheduler_rate_accuracy_and_clamp() {
        // 44.1 kHz over 8000 HS microframes/s = 5.5125 frames/uframe.
        let mut sched = Uac2IsoScheduler::new(44_100, 8_000).unwrap();
        let mut sum = 0u64;
        for _ in 0..8_000 {
            let n = sched.next_packet_frames();
            assert!(n == 5 || n == 6);
            sum += n as u64;
        }
        // Integer Q16.16 rounding yields within 1 frame over 1 full second.
        assert!((44_099..=44_101).contains(&sum));
        assert_eq!(sched.total_packets, 8_000);
        assert_eq!(sched.total_frames, sum);

        // Out-of-envelope spikes clamp cleanly.
        assert!(!sched.apply_feedback(0));
        assert_eq!(sched.current_q16_16(), sched.min_q16_16());
        assert!(!sched.apply_feedback(u32::MAX));
        assert_eq!(sched.current_q16_16(), sched.max_q16_16());
        assert_eq!(sched.clamped_feedback_events, 2);
        sched.reset();
        assert_eq!(sched.clamped_feedback_events, 0);
        assert_eq!(sched.total_packets, 0);
    }
}
