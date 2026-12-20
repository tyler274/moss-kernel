//! Pure-safe Intel High Definition Audio (`snd_hda_intel`) register constants,
//! verb/response codecs, CORB/RIRB rings, BDL descriptor validation, stream
//! format encoding, widget-graph/pin-default parsing, and Cyrene PCI HDA
//! controller profiles.

/// HDA MMIO register offset: Global Capabilities (`u16`).
pub const HDA_REG_GCAP: usize = 0x00;
/// HDA MMIO register offset: Minor Version (`u8`).
pub const HDA_REG_VMIN: usize = 0x02;
/// HDA MMIO register offset: Major Version (`u8`).
pub const HDA_REG_VMAJ: usize = 0x03;
/// HDA MMIO register offset: Global Control (`u32`).
pub const HDA_REG_GCTL: usize = 0x08;
/// HDA MMIO register offset: State Change Status (`u16`).
pub const HDA_REG_STATESTS: usize = 0x0E;
/// HDA MMIO register offset: Interrupt Control (`u32`).
pub const HDA_REG_INTCTL: usize = 0x20;
/// HDA MMIO register offset: Interrupt Status (`u32`).
pub const HDA_REG_INTSTS: usize = 0x24;
/// HDA MMIO register offset: Wall Clock Counter (`u32`).
pub const HDA_REG_WALLCLK: usize = 0x30;
/// HDA MMIO register offset: Stream Synchronization (`u32`).
pub const HDA_REG_SSYNC: usize = 0x38;

/// CORB Lower Base Address (`u32`).
pub const HDA_REG_CORBLBASE: usize = 0x40;
/// CORB Upper Base Address (`u32`).
pub const HDA_REG_CORBUBASE: usize = 0x44;
/// CORB Write Pointer (`u16`).
pub const HDA_REG_CORBWP: usize = 0x48;
/// CORB Read Pointer (`u16`).
pub const HDA_REG_CORBRP: usize = 0x4A;
/// CORB Control (`u8`).
pub const HDA_REG_CORBCTL: usize = 0x4C;
/// CORB Status (`u8`).
pub const HDA_REG_CORBSTS: usize = 0x4D;
/// CORB Size (`u8`).
pub const HDA_REG_CORBSIZE: usize = 0x4E;

/// RIRB Lower Base Address (`u32`).
pub const HDA_REG_RIRBLBASE: usize = 0x50;
/// RIRB Upper Base Address (`u32`).
pub const HDA_REG_RIRBUBASE: usize = 0x54;
/// RIRB Write Pointer (`u16`).
pub const HDA_REG_RIRBWP: usize = 0x58;
/// Response Interrupt Count (`u16`).
pub const HDA_REG_RINTCNT: usize = 0x5A;
/// RIRB Control (`u8`).
pub const HDA_REG_RIRBCTL: usize = 0x5C;
/// RIRB Status (`u8`).
pub const HDA_REG_RIRBSTS: usize = 0x5D;
/// RIRB Size (`u8`).
pub const HDA_REG_RIRBSIZE: usize = 0x5E;

/// First Stream Descriptor register bank base offset.
pub const HDA_SD_BASE: usize = 0x80;
/// Stride between consecutive Stream Descriptor register banks.
pub const HDA_SD_STRIDE: usize = 0x20;
/// Stream Descriptor Control/Status register offset within bank.
pub const HDA_SD_CTL: usize = 0x00;
/// Stream Descriptor Status register offset within bank.
pub const HDA_SD_STS: usize = 0x03;
/// Stream Descriptor Link Position in Buffer (`u32`).
pub const HDA_SD_LPIB: usize = 0x04;
/// Stream Descriptor Cyclic Buffer Length (`u32`).
pub const HDA_SD_CBL: usize = 0x08;
/// Stream Descriptor Last Valid Index (`u16`).
pub const HDA_SD_LVI: usize = 0x0C;
/// Stream Descriptor Format (`u16`).
pub const HDA_SD_FMT: usize = 0x12;
/// Stream Descriptor BDL Pointer Lower (`u32`).
pub const HDA_SD_BDPL: usize = 0x18;
/// Stream Descriptor BDL Pointer Upper (`u32`).
pub const HDA_SD_BDPU: usize = 0x1C;

/// `GCTL.CRST` controller reset bit.
pub const HDA_GCTL_CRST: u32 = 1 << 0;
/// `CORBCTL.CORBRUN` bit.
pub const HDA_CORBCTL_RUN: u8 = 1 << 1;
/// `RIRBCTL.RIRBDMAEN` bit.
pub const HDA_RIRBCTL_DMA_EN: u8 = 1 << 1;
/// `RIRBCTL.RINTCTL` bit.
pub const HDA_RIRBCTL_INT_CTL: u8 = 1 << 0;

/// HDA parameter ID: Vendor ID.
pub const HDA_PAR_VENDOR_ID: u8 = 0x00;
/// HDA parameter ID: Revision ID.
pub const HDA_PAR_REVISION_ID: u8 = 0x02;
/// HDA parameter ID: Subordinate Node Count.
pub const HDA_PAR_SUBORDINATE_NODE_COUNT: u8 = 0x04;
/// HDA parameter ID: Function Group Type.
pub const HDA_PAR_FUNCTION_TYPE: u8 = 0x05;
/// HDA parameter ID: Audio Widget Capabilities.
pub const HDA_PAR_AUDIO_WIDGET_CAP: u8 = 0x09;
/// HDA parameter ID: Supported PCM Size/Rates.
pub const HDA_PAR_PCM: u8 = 0x0A;
/// HDA parameter ID: Supported Stream Formats.
pub const HDA_PAR_STREAM: u8 = 0x0B;
/// HDA parameter ID: Pin Capabilities.
pub const HDA_PAR_PIN_CAP: u8 = 0x0C;
/// HDA parameter ID: Connection List Length.
pub const HDA_PAR_CONNLIST_LEN: u8 = 0x0E;

/// Common HDA verbs.
pub const HDA_VERB_GET_PARAM: u16 = 0xF00;
/// Get connection select control.
pub const HDA_VERB_GET_CONNECT_SEL: u16 = 0xF01;
/// Get connection list entry.
pub const HDA_VERB_GET_CONNECT_LIST: u16 = 0xF02;
/// Get pin default configuration.
pub const HDA_VERB_GET_CONFIG_DEFAULT: u16 = 0xF1C;
/// Set connection select control.
pub const HDA_VERB_SET_CONNECT_SEL: u16 = 0x701;
/// Set pin widget control.
pub const HDA_VERB_SET_PIN_WIDGET_CONTROL: u16 = 0x707;
/// Set power state.
pub const HDA_VERB_SET_POWER_STATE: u16 = 0x705;
/// Set converter stream/channel (4-bit stream, 4-bit channel).
pub const HDA_VERB_SET_CHANNEL_STREAMID: u16 = 0x706;
/// Set converter format (4-bit verb group `0x2`).
pub const HDA_VERB_SET_STREAM_FORMAT: u8 = 0x2;
/// Get converter format (4-bit verb group `0xA`).
pub const HDA_VERB_GET_STREAM_FORMAT: u8 = 0xA;

/// BDL physical base alignment requirement (128 bytes per HDA §3.3.41).
pub const HDA_BDL_ALIGN: u64 = 128;
/// Encoded wire size of a single BDL entry (16 bytes).
pub const HDA_BDL_ENTRY_BYTES: usize = 16;
/// Maximum number of entries in a BDL (`LVI` is `0..=255`).
pub const HDA_BDL_MAX_ENTRIES: usize = 256;

/// Error returned by Intel HDA codecs, rings, BDL validation, or widget parsing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HdaError {
    /// Codec address exceeds 4 bits (`0..=15`).
    InvalidCodecAddr,
    /// Verb exceeds 12 bits (`0..=0xFFF`) or 4-bit verb group exceeds `0xF`.
    InvalidVerb,
    /// Payload exceeds 8 bits.
    InvalidPayload,
    /// Ring size code is reserved or unsupported.
    InvalidRingSize,
    /// CORB is full (cannot enqueue without overwriting pending verb).
    CorbFull,
    /// RIRB is empty.
    RirbEmpty,
    /// BDL base address is not 128-byte aligned or address+len overflows `u64`.
    InvalidBdlAddress,
    /// BDL entry count is not in `2..=256`.
    InvalidBdlCount,
    /// BDL entry has zero length.
    ZeroBdlLength,
    /// Sum of BDL lengths overflows `u32` or mismatches `CBL`.
    BdlLengthMismatch,
    /// Unsupported PCM sample rate, bit depth, or channel count.
    InvalidStreamFormat,
    /// Truncated byte slice.
    Truncated,
    /// Widget graph is full or node ID was not found.
    WidgetTableFull,
    /// Connection list exceeds node capacity or contains invalid range.
    InvalidConnectionList,
}

/// Computes the MMIO offset for stream descriptor register `reg` on `stream_idx`.
#[inline]
pub const fn stream_reg_offset(stream_idx: u8, reg: usize) -> Option<usize> {
    if stream_idx >= 30 || reg >= HDA_SD_STRIDE {
        return None;
    }
    Some(HDA_SD_BASE + (stream_idx as usize) * HDA_SD_STRIDE + reg)
}

/// Encodes a 32-bit HDA verb using a 12-bit verb ID and 8-bit payload.
#[inline]
pub const fn encode_verb_12(cad: u8, nid: u8, verb: u16, payload: u8) -> Result<u32, HdaError> {
    if cad > 0x0F {
        return Err(HdaError::InvalidCodecAddr);
    }
    if verb > 0x0FFF {
        return Err(HdaError::InvalidVerb);
    }
    Ok(((cad as u32) << 28) | ((nid as u32) << 20) | ((verb as u32) << 8) | (payload as u32))
}

/// Encodes a 32-bit HDA verb using a 4-bit verb group and 16-bit payload
/// (e.g. `SET_STREAM_FORMAT`, `SET_AMP_GAIN_MUTE`).
#[inline]
pub const fn encode_verb_4(cad: u8, nid: u8, verb: u8, payload: u16) -> Result<u32, HdaError> {
    if cad > 0x0F {
        return Err(HdaError::InvalidCodecAddr);
    }
    if verb > 0x0F {
        return Err(HdaError::InvalidVerb);
    }
    Ok(((cad as u32) << 28) | ((nid as u32) << 20) | ((verb as u32) << 16) | (payload as u32))
}

/// Decoded 32-bit HDA verb command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedVerb {
    /// Codec address (`0..=15`).
    pub cad: u8,
    /// Node ID (`0..=255`, bit 7 is indirect indicator in legacy encodings).
    pub nid: u8,
    /// 20-bit verb + payload field.
    pub body: u32,
}

/// Decodes a 32-bit CORB verb entry.
#[inline]
pub const fn decode_verb(raw: u32) -> DecodedVerb {
    DecodedVerb {
        cad: ((raw >> 28) & 0x0F) as u8,
        nid: ((raw >> 20) & 0xFF) as u8,
        body: raw & 0x000F_FFFF,
    }
}

/// Decoded 64-bit RIRB response entry (`resp` + `resp_ex`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RirbResponse {
    /// Codec response payload (`DW0`).
    pub response: u32,
    /// Codec address (`DW1[3:0]`).
    pub cad: u8,
    /// `true` if unsolicited event (`DW1[4]`).
    pub unsolicited: bool,
}

impl RirbResponse {
    /// Decodes an 8-byte little-endian RIRB entry.
    #[inline]
    pub const fn decode_le(bytes: [u8; 8]) -> Self {
        let response = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let ex = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        Self {
            response,
            cad: (ex & 0x0F) as u8,
            unsolicited: (ex & 0x10) != 0,
        }
    }

    /// Encodes a RIRB entry to 8 little-endian bytes.
    #[inline]
    pub const fn encode_le(self) -> [u8; 8] {
        let r = self.response.to_le_bytes();
        let ex = ((self.cad & 0x0F) as u32) | if self.unsolicited { 0x10 } else { 0 };
        let e = ex.to_le_bytes();
        [r[0], r[1], r[2], r[3], e[0], e[1], e[2], e[3]]
    }
}

/// Allowed CORB/RIRB entry counts per HDA §3.3.29 / §3.3.37.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingSizeCode {
    /// 2 entries (`SIZE = 0b00`).
    Entries2,
    /// 16 entries (`SIZE = 0b01`).
    Entries16,
    /// 256 entries (`SIZE = 0b10`).
    Entries256,
}

impl RingSizeCode {
    /// Decodes `CORBSIZE[1:0]` / `RIRBSIZE[1:0]`.
    #[inline]
    pub const fn from_reg(size_reg: u8) -> Result<Self, HdaError> {
        match size_reg & 0x03 {
            0b00 => Ok(Self::Entries2),
            0b01 => Ok(Self::Entries16),
            0b10 => Ok(Self::Entries256),
            _ => Err(HdaError::InvalidRingSize),
        }
    }

    /// Returns the number of ring slots.
    #[inline]
    pub const fn entries(self) -> u16 {
        match self {
            Self::Entries2 => 2,
            Self::Entries16 => 16,
            Self::Entries256 => 256,
        }
    }

    /// Encodes the 2-bit `SIZE` field.
    #[inline]
    pub const fn to_reg(self) -> u8 {
        match self {
            Self::Entries2 => 0b00,
            Self::Entries16 => 0b01,
            Self::Entries256 => 0b10,
        }
    }
}

/// Pure CORB (Command Output Ring Buffer) index state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CorbRing {
    depth: u16,
    wp: u16,
    rp: u16,
    pending: u16,
}

impl CorbRing {
    /// Creates a new CORB ring with valid HDA hardware depth.
    #[inline]
    pub const fn new(size: RingSizeCode) -> Self {
        Self {
            depth: size.entries(),
            wp: 0,
            rp: 0,
            pending: 0,
        }
    }

    /// Ring capacity in entries.
    #[inline]
    pub const fn depth(&self) -> u16 {
        self.depth
    }

    /// Current write pointer (`CORBWP`).
    #[inline]
    pub const fn wp(&self) -> u16 {
        self.wp
    }

    /// Last acknowledged read pointer (`CORBRP`).
    #[inline]
    pub const fn rp(&self) -> u16 {
        self.rp
    }

    /// Number of unconsumed verbs in flight.
    #[inline]
    pub const fn pending(&self) -> u16 {
        self.pending
    }

    /// Enqueues a verb slot and returns the new `CORBWP` (which is the slot index
    /// written per HDA §4.4.1.2: hardware reads `(RP+1)..=WP`).
    #[inline]
    pub fn enqueue(&mut self) -> Result<u16, HdaError> {
        // Reserve one slot so WP == RP unambiguously means empty.
        if self.pending >= self.depth - 1 {
            return Err(HdaError::CorbFull);
        }
        let next_wp = (self.wp + 1) % self.depth;
        self.wp = next_wp;
        self.pending += 1;
        Ok(next_wp)
    }

    /// Updates the ring state from a hardware `CORBRP` snapshot.
    #[inline]
    pub fn ack_rp(&mut self, hw_rp: u16) -> Result<u16, HdaError> {
        if hw_rp >= self.depth {
            return Err(HdaError::InvalidRingSize);
        }
        self.rp = hw_rp;
        self.pending = if self.wp >= self.rp {
            self.wp - self.rp
        } else {
            self.depth - self.rp + self.wp
        };
        Ok(self.pending)
    }

    /// Resets CORB pointers and clears pending count.
    #[inline]
    pub fn reset(&mut self) -> u16 {
        let reclaimed = self.pending;
        self.wp = 0;
        self.rp = 0;
        self.pending = 0;
        reclaimed
    }
}

/// Pure RIRB (Response Input Ring Buffer) index state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RirbRing {
    depth: u16,
    wp: u16,
    rp: u16,
    overruns: u64,
}

impl RirbRing {
    /// Creates a new RIRB ring with valid HDA hardware depth.
    #[inline]
    pub const fn new(size: RingSizeCode) -> Self {
        Self {
            depth: size.entries(),
            wp: 0,
            rp: 0,
            overruns: 0,
        }
    }

    /// Ring capacity in entries.
    #[inline]
    pub const fn depth(&self) -> u16 {
        self.depth
    }

    /// Current software read pointer.
    #[inline]
    pub const fn rp(&self) -> u16 {
        self.rp
    }

    /// Last observed hardware write pointer (`RIRBWP`).
    #[inline]
    pub const fn wp(&self) -> u16 {
        self.wp
    }

    /// Overrun count observed via `RIRBSTS.RIRBOIS`.
    #[inline]
    pub const fn overruns(&self) -> u64 {
        self.overruns
    }

    /// Records a hardware `RIRBWP` update and optional overrun flag.
    #[inline]
    pub fn update_hw_wp(&mut self, hw_wp: u16, overrun: bool) -> Result<u16, HdaError> {
        if hw_wp >= self.depth {
            return Err(HdaError::InvalidRingSize);
        }
        self.wp = hw_wp;
        if overrun {
            self.overruns = self.overruns.saturating_add(1);
        }
        Ok(self.available())
    }

    /// Number of unread response entries currently available.
    #[inline]
    pub const fn available(&self) -> u16 {
        if self.wp >= self.rp {
            self.wp - self.rp
        } else {
            self.depth - self.rp + self.wp
        }
    }

    /// Advances software read pointer by one entry and returns the slot to read.
    #[inline]
    pub fn pop_slot(&mut self) -> Result<u16, HdaError> {
        if self.rp == self.wp {
            return Err(HdaError::RirbEmpty);
        }
        let next_rp = (self.rp + 1) % self.depth;
        self.rp = next_rp;
        Ok(next_rp)
    }

    /// Resets RIRB pointers.
    #[inline]
    pub fn reset(&mut self) {
        self.wp = 0;
        self.rp = 0;
    }
}

/// 16-byte HDA Buffer Descriptor List (BDL) entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BdlEntry {
    /// Physical buffer address (64-bit).
    pub addr: u64,
    /// Buffer length in bytes (must be non-zero).
    pub len: u32,
    /// Interrupt on Completion flag (`IOC`, bit 0 of DW3).
    pub ioc: bool,
}

impl BdlEntry {
    /// Encodes a BDL entry into 16 little-endian bytes.
    #[inline]
    pub const fn encode_le(self) -> [u8; HDA_BDL_ENTRY_BYTES] {
        let a = self.addr.to_le_bytes();
        let l = self.len.to_le_bytes();
        let f = (if self.ioc { 1u32 } else { 0u32 }).to_le_bytes();
        [
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], l[0], l[1], l[2], l[3], f[0], f[1],
            f[2], f[3],
        ]
    }

    /// Decodes a BDL entry from 16 little-endian bytes.
    #[inline]
    pub const fn decode_le(bytes: [u8; HDA_BDL_ENTRY_BYTES]) -> Self {
        let addr = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let flags = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        Self {
            addr,
            len,
            ioc: (flags & 1) != 0,
        }
    }
}

/// Validates a full BDL table against `bdl_base_phys` and `expected_cbl`.
///
/// Returns `(lvi, total_bytes)` on success.
pub fn validate_bdl(
    bdl_base_phys: u64,
    entries: &[BdlEntry],
    expected_cbl: u32,
) -> Result<(u16, u32), HdaError> {
    if (bdl_base_phys & (HDA_BDL_ALIGN - 1)) != 0 {
        return Err(HdaError::InvalidBdlAddress);
    }
    if entries.len() < 2 || entries.len() > HDA_BDL_MAX_ENTRIES {
        return Err(HdaError::InvalidBdlCount);
    }
    let mut total: u32 = 0;
    for e in entries {
        if e.len == 0 {
            return Err(HdaError::ZeroBdlLength);
        }
        if e.addr.checked_add(e.len as u64).is_none() {
            return Err(HdaError::InvalidBdlAddress);
        }
        total = total
            .checked_add(e.len)
            .ok_or(HdaError::BdlLengthMismatch)?;
    }
    if total != expected_cbl {
        return Err(HdaError::BdlLengthMismatch);
    }
    Ok(((entries.len() - 1) as u16, total))
}

/// HDA Stream Format (`SD_FMT` / converter format register) specification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamFormat {
    /// Sample rate in Hz (supports standard 48 kHz and 44.1 kHz family rates).
    pub sample_rate_hz: u32,
    /// Bits per sample (`8`, `16`, `20`, `24`, or `32`).
    pub bits: u8,
    /// Number of channels (`1..=16`).
    pub channels: u8,
}

impl StreamFormat {
    /// Encodes into the 16-bit HDA `SD_FMT` wire representation.
    pub const fn encode(self) -> Result<u16, HdaError> {
        if self.channels == 0 || self.channels > 16 {
            return Err(HdaError::InvalidStreamFormat);
        }
        let bits_code: u16 = match self.bits {
            8 => 0,
            16 => 1,
            20 => 2,
            24 => 3,
            32 => 4,
            _ => return Err(HdaError::InvalidStreamFormat),
        };
        let (base_441, mult, div): (u16, u16, u16) = match self.sample_rate_hz {
            8_000 => (0, 0, 5),
            11_025 => (1, 0, 3),
            16_000 => (0, 0, 2),
            22_050 => (1, 0, 1),
            32_000 => (0, 1, 2),
            44_100 => (1, 0, 0),
            48_000 => (0, 0, 0),
            88_200 => (1, 1, 0),
            96_000 => (0, 1, 0),
            176_400 => (1, 3, 0),
            192_000 => (0, 3, 0),
            _ => return Err(HdaError::InvalidStreamFormat),
        };
        Ok((base_441 << 14)
            | (mult << 11)
            | (div << 8)
            | (bits_code << 4)
            | ((self.channels - 1) as u16))
    }

    /// Decodes a 16-bit HDA `SD_FMT` register value.
    pub const fn decode(raw: u16) -> Result<Self, HdaError> {
        let base = if (raw & (1 << 14)) != 0 {
            44_100u32
        } else {
            48_000u32
        };
        let mult = ((raw >> 11) & 0x07) as u32 + 1;
        let div = ((raw >> 8) & 0x07) as u32 + 1;
        if mult > 4 {
            return Err(HdaError::InvalidStreamFormat);
        }
        let sample_rate_hz = (base * mult) / div;
        let bits = match (raw >> 4) & 0x07 {
            0 => 8,
            1 => 16,
            2 => 20,
            3 => 24,
            4 => 32,
            _ => return Err(HdaError::InvalidStreamFormat),
        };
        let channels = (raw & 0x0F) as u8 + 1;
        Ok(Self {
            sample_rate_hz,
            bits,
            channels,
        })
    }
}

/// Decoded HDA Audio Widget Type (`AWC[23:20]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WidgetType {
    /// Audio Output converter (DAC / HDMI).
    AudioOutput,
    /// Audio Input converter (ADC).
    AudioInput,
    /// Audio Mixer.
    AudioMixer,
    /// Audio Selector.
    AudioSelector,
    /// Pin Complex (jack / HDMI / DP / internal speaker).
    PinComplex,
    /// Power Widget.
    Power,
    /// Volume Knob.
    VolumeKnob,
    /// Beep Generator.
    BeepGen,
    /// Vendor-defined widget (`0xF`).
    VendorDefined,
    /// Reserved widget type.
    Reserved(u8),
}

impl WidgetType {
    /// Decodes widget type from the 32-bit `AUDIO_WIDGET_CAP` parameter.
    #[inline]
    pub const fn from_caps(awc: u32) -> Self {
        match ((awc >> 20) & 0x0F) as u8 {
            0x0 => Self::AudioOutput,
            0x1 => Self::AudioInput,
            0x2 => Self::AudioMixer,
            0x3 => Self::AudioSelector,
            0x4 => Self::PinComplex,
            0x5 => Self::Power,
            0x6 => Self::VolumeKnob,
            0x7 => Self::BeepGen,
            0xF => Self::VendorDefined,
            other => Self::Reserved(other),
        }
    }
}

/// Decoded HDA Pin Complex Default Configuration (`GET_CONFIG_DEFAULT`, 32-bit).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinDefaultConfig {
    /// Port connectivity (`0`=jack, `1`=none, `2`=fixed, `3`=both).
    pub port_connectivity: u8,
    /// Location (`bits 29:24`).
    pub location: u8,
    /// Default device (`bits 23:20`, e.g. `0x4`=SPDIF Out, `0x5`=Digital Other/HDMI).
    pub default_device: u8,
    /// Connection type (`bits 19:16`, e.g. `0x9`=Digital Other/HDMI).
    pub connection_type: u8,
    /// Color (`bits 15:12`).
    pub color: u8,
    /// Miscellaneous flags (`bits 11:8`).
    pub misc: u8,
    /// Default association group (`bits 7:4`).
    pub association: u8,
    /// Sequence within association (`bits 3:0`).
    pub sequence: u8,
}

impl PinDefaultConfig {
    /// Decodes a 32-bit pin configuration default value.
    #[inline]
    pub const fn decode(raw: u32) -> Self {
        Self {
            port_connectivity: ((raw >> 30) & 0x03) as u8,
            location: ((raw >> 24) & 0x3F) as u8,
            default_device: ((raw >> 20) & 0x0F) as u8,
            connection_type: ((raw >> 16) & 0x0F) as u8,
            color: ((raw >> 12) & 0x0F) as u8,
            misc: ((raw >> 8) & 0x0F) as u8,
            association: ((raw >> 4) & 0x0F) as u8,
            sequence: (raw & 0x0F) as u8,
        }
    }

    /// Returns `true` if the pin is physically unconnected (`port_connectivity == 1`).
    #[inline]
    pub const fn is_unconnected(self) -> bool {
        self.port_connectivity == 1
    }

    /// Returns `true` if this pin advertises digital HDMI/DP output.
    #[inline]
    pub const fn is_digital_display_out(self) -> bool {
        !self.is_unconnected() && (self.default_device == 0x05 || self.connection_type == 0x09)
    }
}

/// Decodes a `SUBORDINATE_NODE_COUNT` parameter into `(start_nid, count)`.
#[inline]
pub const fn parse_subordinate_node_count(raw: u32) -> (u8, u8) {
    let start = ((raw >> 16) & 0xFF) as u8;
    let count = (raw & 0xFF) as u8;
    (start, count)
}

/// Decodes an HDA connection list response (short 7-bit or long 15-bit format),
/// expanding range entries into `out` and returning the number of NIDs written.
pub fn parse_conn_list_word(
    raw: u32,
    long_form: bool,
    remaining_entries: usize,
    out: &mut [u8],
) -> Result<usize, HdaError> {
    if long_form {
        let count = remaining_entries.min(2);
        let mut written = 0usize;
        let mut prev: Option<u8> = None;
        let mut i = 0usize;
        while i < count {
            let entry = ((raw >> (i * 16)) & 0xFFFF) as u16;
            let is_range = (entry & 0x8000) != 0;
            let nid = (entry & 0x7FFF) as u8;
            if is_range {
                let start = prev.ok_or(HdaError::InvalidConnectionList)?;
                if nid < start {
                    return Err(HdaError::InvalidConnectionList);
                }
                let mut cur = start.saturating_add(1);
                while cur <= nid {
                    if written >= out.len() {
                        return Err(HdaError::InvalidConnectionList);
                    }
                    out[written] = cur;
                    written += 1;
                    if cur == u8::MAX {
                        break;
                    }
                    cur += 1;
                }
            } else {
                if written >= out.len() {
                    return Err(HdaError::InvalidConnectionList);
                }
                out[written] = nid;
                written += 1;
            }
            prev = Some(nid);
            i += 1;
        }
        Ok(written)
    } else {
        let count = remaining_entries.min(4);
        let mut written = 0usize;
        let mut prev: Option<u8> = None;
        let mut i = 0usize;
        while i < count {
            let entry = ((raw >> (i * 8)) & 0xFF) as u8;
            let is_range = (entry & 0x80) != 0;
            let nid = entry & 0x7F;
            if is_range {
                let start = prev.ok_or(HdaError::InvalidConnectionList)?;
                if nid < start {
                    return Err(HdaError::InvalidConnectionList);
                }
                let mut cur = start + 1;
                while cur <= nid {
                    if written >= out.len() {
                        return Err(HdaError::InvalidConnectionList);
                    }
                    out[written] = cur;
                    written += 1;
                    cur += 1;
                }
            } else {
                if written >= out.len() {
                    return Err(HdaError::InvalidConnectionList);
                }
                out[written] = nid;
                written += 1;
            }
            prev = Some(nid);
            i += 1;
        }
        Ok(written)
    }
}

/// Maximum upstream connections stored per widget in [`HdaWidgetGraph`].
pub const MAX_WIDGET_CONNS: usize = 8;

/// Single node in a bounded HDA widget graph.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HdaWidgetNode {
    /// Node ID.
    pub nid: u8,
    /// Widget type.
    pub widget_type: WidgetType,
    /// Raw `AUDIO_WIDGET_CAP` bits.
    pub caps: u32,
    /// Optional pin default config (for `PinComplex` widgets).
    pub pin_default: Option<PinDefaultConfig>,
    /// Upstream source NIDs.
    pub conns: [u8; MAX_WIDGET_CONNS],
    /// Number of valid entries in `conns`.
    pub conn_count: u8,
}

impl HdaWidgetNode {
    /// Empty unused slot sentinel.
    pub const EMPTY: Self = Self {
        nid: 0,
        widget_type: WidgetType::Reserved(0),
        caps: 0,
        pin_default: None,
        conns: [0; MAX_WIDGET_CONNS],
        conn_count: 0,
    };

    /// Returns `true` if `caps` indicates digital audio capability (`bit 9`).
    #[inline]
    pub const fn is_digital(&self) -> bool {
        (self.caps & (1 << 9)) != 0
    }
}

/// Fixed-capacity, allocation-free HDA widget graph supporting bounded
/// iterative output-path verification (`PinComplex -> ... -> AudioOutput`).
#[derive(Clone, Debug)]
pub struct HdaWidgetGraph<const MAX_NODES: usize> {
    nodes: [HdaWidgetNode; MAX_NODES],
    len: usize,
}

impl<const MAX_NODES: usize> HdaWidgetGraph<MAX_NODES> {
    /// Creates an empty widget graph.
    pub const fn new() -> Self {
        Self {
            nodes: [HdaWidgetNode::EMPTY; MAX_NODES],
            len: 0,
        }
    }

    /// Number of inserted widget nodes.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the graph contains no widgets.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Inserts a widget node, rejecting duplicate NIDs or overflow.
    pub fn insert(&mut self, node: HdaWidgetNode) -> Result<(), HdaError> {
        if self.find_index(node.nid).is_some() {
            return Err(HdaError::WidgetTableFull);
        }
        if self.len >= MAX_NODES {
            return Err(HdaError::WidgetTableFull);
        }
        self.nodes[self.len] = node;
        self.len += 1;
        Ok(())
    }

    fn find_index(&self, nid: u8) -> Option<usize> {
        let mut i = 0;
        while i < self.len {
            if self.nodes[i].nid == nid {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Finds a cycle-safe path (bounded depth 8) from `pin_nid` upstream to any
    /// `AudioOutput` widget, writing the NID sequence into `path_out` (pin first,
    /// DAC last). Returns the path length if found.
    pub fn trace_output_path(&self, pin_nid: u8, path_out: &mut [u8]) -> Option<usize> {
        let mut current = pin_nid;
        let mut depth = 0usize;
        let mut visited = [0u8; MAX_NODES];
        let mut visited_len = 0usize;

        while depth < path_out.len() && depth < MAX_NODES {
            // Cycle detection.
            let mut k = 0;
            while k < visited_len {
                if visited[k] == current {
                    return None;
                }
                k += 1;
            }
            let idx = self.find_index(current)?;
            let node = &self.nodes[idx];
            visited[visited_len] = current;
            visited_len += 1;
            path_out[depth] = current;
            depth += 1;

            if node.widget_type == WidgetType::AudioOutput {
                return Some(depth);
            }
            if node.conn_count == 0 {
                return None;
            }
            // Follow first upstream connection (primary active selector entry).
            current = node.conns[0];
        }
        None
    }
}

impl<const MAX_NODES: usize> Default for HdaWidgetGraph<MAX_NODES> {
    fn default() -> Self {
        Self::new()
    }
}

/// PCI vendor/device ID pair for HDA controllers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HdaPciId {
    /// PCI vendor ID.
    pub vendor_id: u16,
    /// PCI device ID.
    pub device_id: u16,
}

/// HDA controller quirk flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HdaQuirks(u32);

impl HdaQuirks {
    /// No special quirks.
    pub const NONE: Self = Self(0);
    /// Digital HDMI/DP-only controller (no analog codec).
    pub const HDMI_ONLY: Self = Self(1 << 0);
    /// Requires cache-snooping workaround / non-snooped DMA setup.
    pub const NO_SNOOP_FIX: Self = Self(1 << 1);
    /// Use `LPIB` position reporting fixup (`AZX_DCAPS_POSFIX_LPIB`).
    pub const POSFIX_LPIB: Self = Self(1 << 2);
    /// Prefer MSI interrupts over legacy INTx.
    pub const PREFER_MSI: Self = Self(1 << 3);
    /// Safe for runtime D3cold power gating alongside GPU.
    pub const RUNTIME_PM_D3COLD: Self = Self(1 << 4);
    /// Explicit cache-snoop enablement required on AMD FCH/GPU HDA.
    pub const AMD_SNOOP_ENABLE: Self = Self(1 << 5);

    /// Raw bitmask.
    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Combines two quirk bitsets.
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Checks whether all flags in `flag` are set.
    #[inline]
    pub const fn contains(self, flag: Self) -> bool {
        (self.0 & flag.0) == flag.0
    }
}

/// Known Cyrene PCIe Intel HDA controller profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HdaControllerProfile {
    /// PCI vendor/device ID.
    pub id: HdaPciId,
    /// Human-readable controller name.
    pub name: &'static str,
    /// Expected maximum digital/analog stream descriptors.
    pub max_streams: u8,
    /// Whether controller expects ELD/display-codec plumbing.
    pub expects_eld: bool,
    /// Hardware quirks.
    pub quirks: HdaQuirks,
}

/// NVIDIA HDMI/DP HDA (`10de:22ba`).
pub const NVIDIA_HDMI_HDA_ID: HdaPciId = HdaPciId {
    vendor_id: 0x10de,
    device_id: 0x22ba,
};

/// AMD Radeon 610M HDMI/DP HDA (`1002:1640`).
pub const AMD_RADEON_610M_HDA_ID: HdaPciId = HdaPciId {
    vendor_id: 0x1002,
    device_id: 0x1640,
};

/// AMD FCH HD Audio (`1022:15e3`).
pub const AMD_FCH_HDA_ID: HdaPciId = HdaPciId {
    vendor_id: 0x1022,
    device_id: 0x15e3,
};

/// Cyrene PCI HDA controller profiles.
pub const CYRENE_HDA_CONTROLLERS: &[HdaControllerProfile] = &[
    HdaControllerProfile {
        id: NVIDIA_HDMI_HDA_ID,
        name: "NVIDIA HDMI/DP HD Audio",
        max_streams: 4,
        expects_eld: true,
        quirks: HdaQuirks::HDMI_ONLY
            .union(HdaQuirks::PREFER_MSI)
            .union(HdaQuirks::RUNTIME_PM_D3COLD),
    },
    HdaControllerProfile {
        id: AMD_RADEON_610M_HDA_ID,
        name: "AMD Radeon 610M HDMI/DP HD Audio",
        max_streams: 4,
        expects_eld: true,
        quirks: HdaQuirks::HDMI_ONLY
            .union(HdaQuirks::PREFER_MSI)
            .union(HdaQuirks::NO_SNOOP_FIX)
            .union(HdaQuirks::AMD_SNOOP_ENABLE),
    },
    HdaControllerProfile {
        id: AMD_FCH_HDA_ID,
        name: "AMD FCH HD Audio",
        max_streams: 8,
        expects_eld: false,
        quirks: HdaQuirks::PREFER_MSI
            .union(HdaQuirks::POSFIX_LPIB)
            .union(HdaQuirks::AMD_SNOOP_ENABLE),
    },
];

/// Looks up a Cyrene PCI HDA controller profile by `(vendor_id, device_id)`.
#[inline]
pub fn lookup_cyrene_hda(vendor_id: u16, device_id: u16) -> Option<&'static HdaControllerProfile> {
    let mut i = 0;
    while i < CYRENE_HDA_CONTROLLERS.len() {
        let p = &CYRENE_HDA_CONTROLLERS[i];
        if p.id.vendor_id == vendor_id && p.id.device_id == device_id {
            return Some(p);
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verb_and_rirb_codecs_round_trip() {
        let v12 = encode_verb_12(2, 0x05, HDA_VERB_GET_PARAM, HDA_PAR_VENDOR_ID).unwrap();
        let d12 = decode_verb(v12);
        assert_eq!(d12.cad, 2);
        assert_eq!(d12.nid, 0x05);
        assert_eq!(d12.body, 0xF0000);
        assert!(encode_verb_12(16, 0, 0, 0).is_err());

        let v4 = encode_verb_4(1, 0x02, HDA_VERB_SET_STREAM_FORMAT, 0x0011).unwrap();
        let d4 = decode_verb(v4);
        assert_eq!(d4.cad, 1);
        assert_eq!(d4.nid, 0x02);
        assert_eq!(d4.body, 0x20011);

        let resp = RirbResponse {
            response: 0x10DE_00A4,
            cad: 3,
            unsolicited: true,
        };
        assert_eq!(RirbResponse::decode_le(resp.encode_le()), resp);
    }

    #[test]
    fn corb_and_rirb_rings_wrap_and_detect_limits() {
        let mut corb = CorbRing::new(RingSizeCode::Entries16);
        assert_eq!(corb.depth(), 16);
        for expected in 1..=15 {
            assert_eq!(corb.enqueue(), Ok(expected));
        }
        assert_eq!(corb.enqueue(), Err(HdaError::CorbFull));
        assert_eq!(corb.ack_rp(15), Ok(0));
        assert_eq!(corb.enqueue(), Ok(0)); // wraps 15 -> 0
        assert_eq!(corb.pending(), 1);
        assert_eq!(corb.reset(), 1);
        assert_eq!(corb.pending(), 0);

        let mut rirb = RirbRing::new(RingSizeCode::Entries2);
        assert_eq!(rirb.pop_slot(), Err(HdaError::RirbEmpty));
        assert_eq!(rirb.update_hw_wp(1, true), Ok(1));
        assert_eq!(rirb.overruns(), 1);
        assert_eq!(rirb.pop_slot(), Ok(1));
        assert_eq!(rirb.pop_slot(), Err(HdaError::RirbEmpty));
    }

    #[test]
    fn bdl_validation_and_stream_format() {
        let e0 = BdlEntry {
            addr: 0x1000_0000,
            len: 4096,
            ioc: false,
        };
        let e1 = BdlEntry {
            addr: 0x1000_1000,
            len: 4096,
            ioc: true,
        };
        assert_eq!(BdlEntry::decode_le(e1.encode_le()), e1);
        assert_eq!(validate_bdl(0x2000_0000, &[e0, e1], 8192), Ok((1, 8192)));
        assert_eq!(
            validate_bdl(0x2000_0040, &[e0, e1], 8192),
            Err(HdaError::InvalidBdlAddress)
        );
        assert_eq!(
            validate_bdl(0x2000_0000, &[e0], 4096),
            Err(HdaError::InvalidBdlCount)
        );
        assert_eq!(
            validate_bdl(0x2000_0000, &[e0, e1], 4096),
            Err(HdaError::BdlLengthMismatch)
        );

        let fmt = StreamFormat {
            sample_rate_hz: 48_000,
            bits: 24,
            channels: 2,
        };
        let raw = fmt.encode().unwrap();
        assert_eq!(StreamFormat::decode(raw), Ok(fmt));

        let fmt44 = StreamFormat {
            sample_rate_hz: 44_100,
            bits: 16,
            channels: 8,
        };
        assert_eq!(StreamFormat::decode(fmt44.encode().unwrap()), Ok(fmt44));
    }

    #[test]
    fn widget_graph_traces_hdmi_pin_to_output_converter() {
        let mut graph: HdaWidgetGraph<8> = HdaWidgetGraph::new();
        let pin = HdaWidgetNode {
            nid: 0x05,
            widget_type: WidgetType::PinComplex,
            caps: 1 << 9,
            pin_default: Some(PinDefaultConfig::decode(0x1856_0010)),
            conns: [0x04, 0, 0, 0, 0, 0, 0, 0],
            conn_count: 1,
        };
        assert!(pin.is_digital());
        assert!(pin.pin_default.unwrap().is_digital_display_out());

        let dac = HdaWidgetNode {
            nid: 0x04,
            widget_type: WidgetType::AudioOutput,
            caps: 1 << 9,
            pin_default: None,
            conns: [0; MAX_WIDGET_CONNS],
            conn_count: 0,
        };
        graph.insert(pin).unwrap();
        graph.insert(dac).unwrap();

        let mut path = [0u8; 4];
        assert_eq!(graph.trace_output_path(0x05, &mut path), Some(2));
        assert_eq!(&path[..2], &[0x05, 0x04]);

        // Short-form connection list with range entry: 0x02, 0x84 (range 2..=4) => [2, 3, 4]
        let mut out = [0u8; 4];
        let n = parse_conn_list_word(0x0000_8402, false, 2, &mut out).unwrap();
        assert_eq!(&out[..n], &[2, 3, 4]);
    }

    #[test]
    fn cyrene_hda_controllers_present() {
        let nv = lookup_cyrene_hda(0x10de, 0x22ba).unwrap();
        assert!(nv.quirks.contains(HdaQuirks::HDMI_ONLY));
        assert!(nv.expects_eld);

        let amd_gpu = lookup_cyrene_hda(0x1002, 0x1640).unwrap();
        assert!(amd_gpu.quirks.contains(HdaQuirks::HDMI_ONLY));
        assert!(amd_gpu.quirks.contains(HdaQuirks::AMD_SNOOP_ENABLE));

        let fch = lookup_cyrene_hda(0x1022, 0x15e3).unwrap();
        assert!(!fch.expects_eld);
        assert!(fch.quirks.contains(HdaQuirks::POSFIX_LPIB));
        assert!(lookup_cyrene_hda(0x1234, 0x5678).is_none());
    }

    #[test]
    fn bdl_and_stream_format_reject_boundary_violations() {
        let valid = [
            BdlEntry {
                addr: 0x1000,
                len: 2048,
                ioc: false,
            },
            BdlEntry {
                addr: 0x1800,
                len: 2048,
                ioc: true,
            },
        ];
        // Unaligned BDL base.
        assert_eq!(
            validate_bdl(0x1004, &valid, 4096),
            Err(HdaError::InvalidBdlAddress)
        );
        // Single-entry BDL is invalid.
        assert_eq!(
            validate_bdl(0x1000, &valid[..1], 2048),
            Err(HdaError::InvalidBdlCount)
        );
        // Zero-length entry is rejected.
        let zero_len = [
            valid[0],
            BdlEntry {
                addr: 0x1800,
                len: 0,
                ioc: true,
            },
        ];
        assert_eq!(
            validate_bdl(0x1000, &zero_len, 2048),
            Err(HdaError::ZeroBdlLength)
        );
        // Address arithmetic wraparound is rejected.
        let wrap = [
            valid[0],
            BdlEntry {
                addr: u64::MAX - 10,
                len: 64,
                ioc: true,
            },
        ];
        assert_eq!(
            validate_bdl(0x1000, &wrap, 2112),
            Err(HdaError::InvalidBdlAddress)
        );
        // CBL mismatch is rejected.
        assert_eq!(
            validate_bdl(0x1000, &valid, 8192),
            Err(HdaError::BdlLengthMismatch)
        );
        assert_eq!(validate_bdl(0x1000, &valid, 4096), Ok((1, 4096)));

        // Round-trip all supported rates, bit depths, and boundary channel counts.
        let rates = [
            8_000, 11_025, 16_000, 22_050, 32_000, 44_100, 48_000, 88_200, 96_000, 176_400, 192_000,
        ];
        for rate in rates {
            for bits in [8u8, 16, 20, 24, 32] {
                for ch in [1u8, 2, 8, 16] {
                    let fmt = StreamFormat {
                        sample_rate_hz: rate,
                        bits,
                        channels: ch,
                    };
                    let raw = fmt.encode().unwrap();
                    assert_eq!(StreamFormat::decode(raw), Ok(fmt));
                }
            }
        }
        assert_eq!(
            StreamFormat::decode(0x3000),
            Err(HdaError::InvalidStreamFormat)
        ); // mult=7
        assert_eq!(
            StreamFormat::decode(0x0050),
            Err(HdaError::InvalidStreamFormat)
        ); // bits=5
        assert_eq!(
            StreamFormat {
                sample_rate_hz: 48_000,
                bits: 16,
                channels: 0,
            }
            .encode(),
            Err(HdaError::InvalidStreamFormat)
        );
        assert_eq!(
            StreamFormat {
                sample_rate_hz: 48_000,
                bits: 16,
                channels: 17,
            }
            .encode(),
            Err(HdaError::InvalidStreamFormat)
        );
    }
}
