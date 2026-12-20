//! Pure-safe USB Video Class (UVC 1.0/1.1/1.5) descriptor parser,
//! Probe/Commit control codec, payload header parser, frame assembler, and
//! Cyrene webcam profile (`EMEET SmartCam C960`, `328f:00e2`).

use crate::uac::UsbId;

/// USB Video class code.
pub const USB_CLASS_VIDEO: u8 = 0x0E;
/// USB VideoControl subclass code.
pub const USB_SUBCLASS_VIDEOCONTROL: u8 = 0x01;
/// USB VideoStreaming subclass code.
pub const USB_SUBCLASS_VIDEOSTREAMING: u8 = 0x02;

/// Class-specific interface descriptor type.
pub const UVC_DESC_CS_INTERFACE: u8 = 0x24;

/// VS descriptor subtype: Input Header.
pub const UVC_VS_INPUT_HEADER: u8 = 0x01;
/// VS descriptor subtype: Format Uncompressed.
pub const UVC_VS_FORMAT_UNCOMPRESSED: u8 = 0x04;
/// VS descriptor subtype: Frame Uncompressed.
pub const UVC_VS_FRAME_UNCOMPRESSED: u8 = 0x05;
/// VS descriptor subtype: Format MJPEG.
pub const UVC_VS_FORMAT_MJPEG: u8 = 0x06;
/// VS descriptor subtype: Frame MJPEG.
pub const UVC_VS_FRAME_MJPEG: u8 = 0x07;
/// VS descriptor subtype: Color Format.
pub const UVC_VS_COLORFORMAT: u8 = 0x0D;

/// UVC 1.0 Probe/Commit control wire size (bytes).
pub const UVC_PROBE_SIZE_1_0: usize = 26;
/// UVC 1.1 Probe/Commit control wire size (bytes).
pub const UVC_PROBE_SIZE_1_1: usize = 34;
/// UVC 1.5 Probe/Commit control wire size (bytes).
pub const UVC_PROBE_SIZE_1_5: usize = 48;

/// UVC payload header bit: Frame ID toggle (`FID`).
pub const UVC_STREAM_FID: u8 = 1 << 0;
/// UVC payload header bit: End of Frame (`EOF`).
pub const UVC_STREAM_EOF: u8 = 1 << 1;
/// UVC payload header bit: Presentation Time Stamp present (`PTS`).
pub const UVC_STREAM_PTS: u8 = 1 << 2;
/// UVC payload header bit: Source Clock Reference present (`SCR`).
pub const UVC_STREAM_SCR: u8 = 1 << 3;
/// UVC payload header bit: Reserved (`RES`).
pub const UVC_STREAM_RES: u8 = 1 << 4;
/// UVC payload header bit: Still Image (`STI`).
pub const UVC_STREAM_STI: u8 = 1 << 5;
/// UVC payload header bit: Error (`ERR`).
pub const UVC_STREAM_ERR: u8 = 1 << 6;
/// UVC payload header bit: End of Header (`EOH`).
pub const UVC_STREAM_EOH: u8 = 1 << 7;

/// EMEET SmartCam C960 USB ID (`328f:00e2`).
pub const EMEET_C960_VIDEO_ID: UsbId = UsbId {
    vendor_id: 0x328f,
    product_id: 0x00e2,
};

/// UVC parsing or negotiation error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UvcError {
    /// Input slice is shorter than required.
    Truncated,
    /// Descriptor `bLength` is invalid or exceeds input buffer.
    InvalidDescriptorLength,
    /// Probe/Commit control length is not 26, 34, or 48 bytes.
    InvalidProbeSize,
    /// Negotiated Probe/Commit parameters are invalid (e.g., zero frame size).
    InvalidNegotiation,
    /// Payload header length is `< 2`, `> 12`, exceeds packet, or contradicts flags.
    InvalidPayloadHeader,
}

/// UVC wire version for Probe/Commit controls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UvcVersion {
    /// UVC 1.0 (26-byte Probe/Commit).
    V1_0,
    /// UVC 1.1 (34-byte Probe/Commit).
    V1_1,
    /// UVC 1.5 (48-byte Probe/Commit).
    V1_5,
}

/// Decoded UVC VideoStreaming class-specific descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UvcVsDescriptor<'a> {
    /// `VS_INPUT_HEADER`.
    InputHeader {
        /// Number of format descriptors following.
        num_formats: u8,
        /// Total length of VS descriptors.
        total_length: u16,
        /// Streaming endpoint address.
        endpoint_address: u8,
        /// Terminal link ID.
        terminal_link: u8,
    },
    /// `VS_FORMAT_UNCOMPRESSED`.
    FormatUncompressed {
        /// Format index (1-based).
        format_index: u8,
        /// Number of frame descriptors.
        num_frame_descriptors: u8,
        /// 16-byte format GUID.
        guid_format: [u8; 16],
        /// Bits per pixel.
        bits_per_pixel: u8,
        /// Default frame index.
        default_frame_index: u8,
    },
    /// `VS_FORMAT_MJPEG`.
    FormatMjpeg {
        /// Format index (1-based).
        format_index: u8,
        /// Number of frame descriptors.
        num_frame_descriptors: u8,
        /// Format flags.
        flags: u8,
        /// Default frame index.
        default_frame_index: u8,
    },
    /// `VS_FRAME_UNCOMPRESSED` or `VS_FRAME_MJPEG`.
    Frame {
        /// `true` if MJPEG frame descriptor, `false` if uncompressed.
        is_mjpeg: bool,
        /// Frame index (1-based).
        frame_index: u8,
        /// Frame capabilities bitmap.
        capabilities: u8,
        /// Frame width in pixels.
        width: u16,
        /// Frame height in pixels.
        height: u16,
        /// Minimum bitrate (bits/s).
        min_bit_rate: u32,
        /// Maximum bitrate (bits/s).
        max_bit_rate: u32,
        /// Maximum video frame buffer size (bytes).
        max_video_frame_buffer_size: u32,
        /// Default frame interval (100 ns units).
        default_frame_interval: u32,
    },
    /// `VS_COLORFORMAT`.
    ColorFormat {
        /// Color primaries.
        color_primaries: u8,
        /// Transfer characteristics.
        transfer_characteristics: u8,
        /// Matrix coefficients.
        matrix_coefficients: u8,
    },
    /// Unrecognized descriptor passed through verbatim.
    Other {
        /// Descriptor type byte.
        desc_type: u8,
        /// Body slice after `[bLength, bDescriptorType]`.
        body: &'a [u8],
    },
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

/// Parses one UVC VideoStreaming descriptor from the front of `bytes`.
///
/// Returns `(descriptor, consumed_len)`.
pub fn parse_vs_descriptor<'a>(bytes: &'a [u8]) -> Result<(UvcVsDescriptor<'a>, usize), UvcError> {
    if bytes.len() < 2 {
        return Err(UvcError::Truncated);
    }
    let len = bytes[0] as usize;
    let desc_type = bytes[1];
    if len < 2 || len > bytes.len() {
        return Err(UvcError::InvalidDescriptorLength);
    }
    let d = &bytes[..len];
    if desc_type != UVC_DESC_CS_INTERFACE || len < 3 {
        return Ok((
            UvcVsDescriptor::Other {
                desc_type,
                body: &d[2..],
            },
            len,
        ));
    }

    let desc = match d[2] {
        UVC_VS_INPUT_HEADER => {
            if len < 13 {
                return Err(UvcError::InvalidDescriptorLength);
            }
            UvcVsDescriptor::InputHeader {
                num_formats: d[3],
                total_length: read_u16_le(d, 4).ok_or(UvcError::Truncated)?,
                endpoint_address: d[6],
                terminal_link: d[8],
            }
        }
        UVC_VS_FORMAT_UNCOMPRESSED => {
            if len < 27 {
                return Err(UvcError::InvalidDescriptorLength);
            }
            let mut guid_format = [0u8; 16];
            guid_format.copy_from_slice(&d[5..21]);
            UvcVsDescriptor::FormatUncompressed {
                format_index: d[3],
                num_frame_descriptors: d[4],
                guid_format,
                bits_per_pixel: d[21],
                default_frame_index: d[22],
            }
        }
        UVC_VS_FORMAT_MJPEG => {
            if len < 11 {
                return Err(UvcError::InvalidDescriptorLength);
            }
            UvcVsDescriptor::FormatMjpeg {
                format_index: d[3],
                num_frame_descriptors: d[4],
                flags: d[5],
                default_frame_index: d[6],
            }
        }
        UVC_VS_FRAME_UNCOMPRESSED | UVC_VS_FRAME_MJPEG => {
            if len < 26 {
                return Err(UvcError::InvalidDescriptorLength);
            }
            UvcVsDescriptor::Frame {
                is_mjpeg: d[2] == UVC_VS_FRAME_MJPEG,
                frame_index: d[3],
                capabilities: d[4],
                width: read_u16_le(d, 5).ok_or(UvcError::Truncated)?,
                height: read_u16_le(d, 7).ok_or(UvcError::Truncated)?,
                min_bit_rate: read_u32_le(d, 9).ok_or(UvcError::Truncated)?,
                max_bit_rate: read_u32_le(d, 13).ok_or(UvcError::Truncated)?,
                max_video_frame_buffer_size: read_u32_le(d, 17).ok_or(UvcError::Truncated)?,
                default_frame_interval: read_u32_le(d, 21).ok_or(UvcError::Truncated)?,
            }
        }
        UVC_VS_COLORFORMAT => {
            if len < 6 {
                return Err(UvcError::InvalidDescriptorLength);
            }
            UvcVsDescriptor::ColorFormat {
                color_primaries: d[3],
                transfer_characteristics: d[4],
                matrix_coefficients: d[5],
            }
        }
        _ => UvcVsDescriptor::Other {
            desc_type,
            body: &d[2..],
        },
    };
    Ok((desc, len))
}

/// UVC 1.0/1.1/1.5 Video Probe and Commit control block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UvcProbeCommit {
    /// Control format version represented by this block.
    pub version: UvcVersion,
    /// `bmHint`.
    pub hint: u16,
    /// `bFormatIndex` (1-based).
    pub format_index: u8,
    /// `bFrameIndex` (1-based).
    pub frame_index: u8,
    /// `dwFrameInterval` (100 ns units).
    pub frame_interval_100ns: u32,
    /// `wKeyFrameRate`.
    pub key_frame_rate: u16,
    /// `wPFrameRate`.
    pub p_frame_rate: u16,
    /// `wCompQuality`.
    pub comp_quality: u16,
    /// `wCompWindowSize`.
    pub comp_window_size: u16,
    /// `wDelay` (ms).
    pub delay_ms: u16,
    /// `dwMaxVideoFrameSize` (bytes).
    pub max_video_frame_size: u32,
    /// `dwMaxPayloadTransferSize` (bytes).
    pub max_payload_transfer_size: u32,
    /// `dwClockFrequency` (UVC 1.1+).
    pub clock_frequency: u32,
    /// `bmFramingInfo` (UVC 1.1+).
    pub framing_info: u8,
    /// `bPreferedVersion` (UVC 1.1+).
    pub preferred_version: u8,
    /// `bMinVersion` (UVC 1.1+).
    pub min_version: u8,
    /// `bMaxVersion` (UVC 1.1+).
    pub max_version: u8,
    /// `bUsage` (UVC 1.5).
    pub usage: u8,
    /// `bBitDepthLuma` (UVC 1.5).
    pub bit_depth_luma: u8,
    /// `bmSettings` (UVC 1.5).
    pub settings: u8,
    /// `bMaxNumberOfRefFramesPlus1` (UVC 1.5).
    pub max_ref_frames_plus1: u8,
    /// `bmRateControlModes` (UVC 1.5).
    pub rate_control_modes: u16,
    /// `bmLayoutPerStream` (UVC 1.5).
    pub layout_per_stream: u64,
}

impl UvcProbeCommit {
    /// Decodes a 26-, 34-, or 48-byte Probe/Commit control payload.
    pub fn decode(buf: &[u8]) -> Result<Self, UvcError> {
        let version = match buf.len() {
            UVC_PROBE_SIZE_1_0 => UvcVersion::V1_0,
            UVC_PROBE_SIZE_1_1 => UvcVersion::V1_1,
            UVC_PROBE_SIZE_1_5 => UvcVersion::V1_5,
            _ => return Err(UvcError::InvalidProbeSize),
        };
        let mut p = Self {
            version,
            hint: read_u16_le(buf, 0).ok_or(UvcError::Truncated)?,
            format_index: buf[2],
            frame_index: buf[3],
            frame_interval_100ns: read_u32_le(buf, 4).ok_or(UvcError::Truncated)?,
            key_frame_rate: read_u16_le(buf, 8).ok_or(UvcError::Truncated)?,
            p_frame_rate: read_u16_le(buf, 10).ok_or(UvcError::Truncated)?,
            comp_quality: read_u16_le(buf, 12).ok_or(UvcError::Truncated)?,
            comp_window_size: read_u16_le(buf, 14).ok_or(UvcError::Truncated)?,
            delay_ms: read_u16_le(buf, 16).ok_or(UvcError::Truncated)?,
            max_video_frame_size: read_u32_le(buf, 18).ok_or(UvcError::Truncated)?,
            max_payload_transfer_size: read_u32_le(buf, 22).ok_or(UvcError::Truncated)?,
            clock_frequency: 0,
            framing_info: 0,
            preferred_version: 0,
            min_version: 0,
            max_version: 0,
            usage: 0,
            bit_depth_luma: 0,
            settings: 0,
            max_ref_frames_plus1: 0,
            rate_control_modes: 0,
            layout_per_stream: 0,
        };
        if buf.len() >= UVC_PROBE_SIZE_1_1 {
            p.clock_frequency = read_u32_le(buf, 26).ok_or(UvcError::Truncated)?;
            p.framing_info = buf[30];
            p.preferred_version = buf[31];
            p.min_version = buf[32];
            p.max_version = buf[33];
        }
        if buf.len() >= UVC_PROBE_SIZE_1_5 {
            p.usage = buf[34];
            p.bit_depth_luma = buf[35];
            p.settings = buf[36];
            p.max_ref_frames_plus1 = buf[37];
            p.rate_control_modes = read_u16_le(buf, 38).ok_or(UvcError::Truncated)?;
            let mut l = [0u8; 8];
            l.copy_from_slice(&buf[40..48]);
            p.layout_per_stream = u64::from_le_bytes(l);
        }
        Ok(p)
    }

    /// Encodes the Probe/Commit block into `out` (26, 34, or 48 bytes depending
    /// on `self.version`). Returns the byte length written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, UvcError> {
        let target_len = match self.version {
            UvcVersion::V1_0 => UVC_PROBE_SIZE_1_0,
            UvcVersion::V1_1 => UVC_PROBE_SIZE_1_1,
            UvcVersion::V1_5 => UVC_PROBE_SIZE_1_5,
        };
        if out.len() < target_len {
            return Err(UvcError::Truncated);
        }
        out[0..2].copy_from_slice(&self.hint.to_le_bytes());
        out[2] = self.format_index;
        out[3] = self.frame_index;
        out[4..8].copy_from_slice(&self.frame_interval_100ns.to_le_bytes());
        out[8..10].copy_from_slice(&self.key_frame_rate.to_le_bytes());
        out[10..12].copy_from_slice(&self.p_frame_rate.to_le_bytes());
        out[12..14].copy_from_slice(&self.comp_quality.to_le_bytes());
        out[14..16].copy_from_slice(&self.comp_window_size.to_le_bytes());
        out[16..18].copy_from_slice(&self.delay_ms.to_le_bytes());
        out[18..22].copy_from_slice(&self.max_video_frame_size.to_le_bytes());
        out[22..26].copy_from_slice(&self.max_payload_transfer_size.to_le_bytes());
        if target_len >= UVC_PROBE_SIZE_1_1 {
            out[26..30].copy_from_slice(&self.clock_frequency.to_le_bytes());
            out[30] = self.framing_info;
            out[31] = self.preferred_version;
            out[32] = self.min_version;
            out[33] = self.max_version;
        }
        if target_len >= UVC_PROBE_SIZE_1_5 {
            out[34] = self.usage;
            out[35] = self.bit_depth_luma;
            out[36] = self.settings;
            out[37] = self.max_ref_frames_plus1;
            out[38..40].copy_from_slice(&self.rate_control_modes.to_le_bytes());
            out[40..48].copy_from_slice(&self.layout_per_stream.to_le_bytes());
        }
        Ok(target_len)
    }

    /// Validates a negotiated commit block against maximum endpoint payload budget.
    pub const fn validate_commit(&self, max_ep_payload_bytes: u32) -> Result<(), UvcError> {
        if self.format_index == 0 || self.frame_index == 0 {
            return Err(UvcError::InvalidNegotiation);
        }
        if self.frame_interval_100ns == 0 || self.max_video_frame_size == 0 {
            return Err(UvcError::InvalidNegotiation);
        }
        if self.max_payload_transfer_size == 0
            || self.max_payload_transfer_size > max_ep_payload_bytes
        {
            return Err(UvcError::InvalidNegotiation);
        }
        Ok(())
    }
}

/// Parsed UVC streaming payload header (2..=12 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UvcPayloadHeader {
    /// Total header length in bytes (`bHeaderLength`).
    pub header_len: usize,
    /// Raw `bmHeaderInfo` byte.
    pub flags: u8,
    /// Frame ID bit (`FID`).
    pub fid: bool,
    /// End of Frame bit (`EOF`).
    pub eof: bool,
    /// Error bit (`ERR`).
    pub err: bool,
    /// Still Image bit (`STI`).
    pub sti: bool,
    /// Optional 32-bit Presentation Time Stamp (`PTS`).
    pub pts: Option<u32>,
    /// Optional Source Clock Reference `(STC, SOF_token_11bit)`.
    pub scr: Option<(u32, u16)>,
}

/// Parses a UVC payload header and returns `(header, payload_slice)`.
pub fn parse_payload_header(packet: &[u8]) -> Result<(UvcPayloadHeader, &[u8]), UvcError> {
    if packet.len() < 2 {
        return Err(UvcError::Truncated);
    }
    let header_len = packet[0] as usize;
    if !(2..=12).contains(&header_len) || header_len > packet.len() {
        return Err(UvcError::InvalidPayloadHeader);
    }
    let flags = packet[1];
    let has_pts = (flags & UVC_STREAM_PTS) != 0;
    let has_scr = (flags & UVC_STREAM_SCR) != 0;
    let expected_min = 2usize + if has_pts { 4 } else { 0 } + if has_scr { 6 } else { 0 };
    if header_len < expected_min {
        return Err(UvcError::InvalidPayloadHeader);
    }

    let mut off = 2usize;
    let pts = if has_pts {
        let v = read_u32_le(packet, off).ok_or(UvcError::InvalidPayloadHeader)?;
        off += 4;
        Some(v)
    } else {
        None
    };
    let scr = if has_scr {
        let stc = read_u32_le(packet, off).ok_or(UvcError::InvalidPayloadHeader)?;
        let sof_raw = read_u16_le(packet, off + 4).ok_or(UvcError::InvalidPayloadHeader)?;
        Some((stc, sof_raw & 0x07FF))
    } else {
        None
    };

    Ok((
        UvcPayloadHeader {
            header_len,
            flags,
            fid: (flags & UVC_STREAM_FID) != 0,
            eof: (flags & UVC_STREAM_EOF) != 0,
            err: (flags & UVC_STREAM_ERR) != 0,
            sti: (flags & UVC_STREAM_STI) != 0,
            pts,
            scr,
        },
        &packet[header_len..],
    ))
}

/// Outcome of feeding one UVC packet into [`UvcFrameAssembler`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssemblyEvent {
    /// Bytes appended to the current frame.
    InProgress {
        /// Accumulated frame byte length.
        bytes: usize,
    },
    /// Frame completed cleanly (via `EOF` or `FID` toggle).
    FrameComplete {
        /// Monotonic frame sequence number.
        sequence: u64,
        /// Completed frame byte count.
        bytes: usize,
        /// First PTS captured for this frame, if present.
        pts: Option<u32>,
    },
    /// Current frame dropped (due to `ERR`, overflow, or malformed header).
    FrameDropped {
        /// Total dropped frames so far.
        total_drops: u64,
    },
}

/// Pure-safe UVC frame boundary & error state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UvcFrameAssembler {
    max_frame_bytes: usize,
    active: bool,
    cur_fid: bool,
    cur_bytes: usize,
    cur_pts: Option<u32>,
    cur_errored: bool,
    next_sequence: u64,
    completed_frames: u64,
    dropped_frames: u64,
}

impl UvcFrameAssembler {
    /// Creates a new assembler enforcing `max_frame_bytes`.
    #[inline]
    pub const fn new(max_frame_bytes: usize) -> Self {
        Self {
            max_frame_bytes,
            active: false,
            cur_fid: false,
            cur_bytes: 0,
            cur_pts: None,
            cur_errored: false,
            next_sequence: 0,
            completed_frames: 0,
            dropped_frames: 0,
        }
    }

    /// Processes a single UVC payload header and payload byte count.
    pub fn ingest_header(
        &mut self,
        header: &UvcPayloadHeader,
        payload_len: usize,
    ) -> AssemblyEvent {
        if header.err {
            self.cur_errored = true;
            self.active = false;
            self.cur_bytes = 0;
            self.cur_pts = None;
            self.dropped_frames = self.dropped_frames.saturating_add(1);
            return AssemblyEvent::FrameDropped {
                total_drops: self.dropped_frames,
            };
        }

        // If FID toggled while a frame was open without an explicit EOF, finalize
        // the prior frame cleanly if it held bytes and was not errored.
        let mut completed_by_toggle: Option<AssemblyEvent> = None;
        if self.active && header.fid != self.cur_fid {
            if !self.cur_errored && self.cur_bytes > 0 {
                let seq = self.next_sequence;
                self.next_sequence = self.next_sequence.saturating_add(1);
                self.completed_frames = self.completed_frames.saturating_add(1);
                completed_by_toggle = Some(AssemblyEvent::FrameComplete {
                    sequence: seq,
                    bytes: self.cur_bytes,
                    pts: self.cur_pts,
                });
            }
            self.active = false;
            self.cur_bytes = 0;
            self.cur_pts = None;
            self.cur_errored = false;
        }

        if !self.active {
            self.active = true;
            self.cur_fid = header.fid;
            self.cur_bytes = 0;
            self.cur_pts = header.pts;
            self.cur_errored = false;
        } else if self.cur_pts.is_none() {
            self.cur_pts = header.pts;
        }

        match self.cur_bytes.checked_add(payload_len) {
            Some(total) if total <= self.max_frame_bytes => {
                self.cur_bytes = total;
            }
            _ => {
                self.cur_errored = true;
                self.active = false;
                self.cur_bytes = 0;
                self.cur_pts = None;
                self.dropped_frames = self.dropped_frames.saturating_add(1);
                return AssemblyEvent::FrameDropped {
                    total_drops: self.dropped_frames,
                };
            }
        }

        if header.eof {
            if self.cur_bytes == 0 || self.cur_errored {
                self.active = false;
                self.cur_bytes = 0;
                self.cur_pts = None;
                self.cur_errored = false;
                self.dropped_frames = self.dropped_frames.saturating_add(1);
                return AssemblyEvent::FrameDropped {
                    total_drops: self.dropped_frames,
                };
            }
            let seq = self.next_sequence;
            let bytes = self.cur_bytes;
            let pts = self.cur_pts;
            self.next_sequence = self.next_sequence.saturating_add(1);
            self.completed_frames = self.completed_frames.saturating_add(1);
            self.active = false;
            self.cur_bytes = 0;
            self.cur_pts = None;
            return AssemblyEvent::FrameComplete {
                sequence: seq,
                bytes,
                pts,
            };
        }

        if let Some(ev) = completed_by_toggle {
            return ev;
        }

        AssemblyEvent::InProgress {
            bytes: self.cur_bytes,
        }
    }

    /// Total cleanly completed frames.
    #[inline]
    pub const fn completed_frames(&self) -> u64 {
        self.completed_frames
    }

    /// Total dropped frames.
    #[inline]
    pub const fn dropped_frames(&self) -> u64 {
        self.dropped_frames
    }

    /// Resets assembler state on stream stop or device detach.
    #[inline]
    pub fn reset(&mut self) {
        self.active = false;
        self.cur_fid = false;
        self.cur_bytes = 0;
        self.cur_pts = None;
        self.cur_errored = false;
    }
}

/// Quirk flags for Cyrene UVC webcams.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UvcQuirks(u32);

impl UvcQuirks {
    /// No special quirks.
    pub const NONE: Self = Self(0);
    /// Issue `GET_DEF` on probe before `SET_CUR`.
    pub const PROBE_DEF: Self = Self(1 << 0);
    /// Recompute uncompressed payload bandwidth instead of trusting device report.
    pub const FIX_BANDWIDTH: Self = Self(1 << 1);
    /// Restrict frame interval choices to explicitly advertised intervals.
    pub const RESTRICT_FRAME_RATE: Self = Self(1 << 2);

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

/// Known Cyrene UVC webcam profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UvcCameraProfile {
    /// USB vendor/product ID.
    pub id: UsbId,
    /// Human-readable camera name.
    pub name: &'static str,
    /// Supports MJPEG streaming format.
    pub supports_mjpeg: bool,
    /// Supports YUY2 uncompressed streaming format.
    pub supports_yuy2: bool,
    /// Maximum native capture width.
    pub max_width: u16,
    /// Maximum native capture height.
    pub max_height: u16,
    /// Maximum native capture frame rate (fps).
    pub max_fps: u8,
    /// Camera quirks.
    pub quirks: UvcQuirks,
}

/// Cyrene UVC webcam profile table.
pub const CYRENE_UVC_CAMERAS: &[UvcCameraProfile] = &[UvcCameraProfile {
    id: EMEET_C960_VIDEO_ID,
    name: "EMEET SmartCam C960",
    supports_mjpeg: true,
    supports_yuy2: true,
    max_width: 1920,
    max_height: 1080,
    max_fps: 30,
    quirks: UvcQuirks::PROBE_DEF.union(UvcQuirks::FIX_BANDWIDTH),
}];

/// Looks up a Cyrene UVC camera profile by `(vendor_id, product_id)`.
#[inline]
pub fn lookup_cyrene_uvc(vendor_id: u16, product_id: u16) -> Option<&'static UvcCameraProfile> {
    let mut i = 0;
    while i < CYRENE_UVC_CAMERAS.len() {
        let p = &CYRENE_UVC_CAMERAS[i];
        if p.id.vendor_id == vendor_id && p.id.product_id == product_id {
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
    fn parses_mjpeg_vs_descriptors() {
        let frame: [u8; 26] = [
            26,
            UVC_DESC_CS_INTERFACE,
            UVC_VS_FRAME_MJPEG,
            1, // frame index
            0, // caps
            0x80,
            0x07, // 1920
            0x38,
            0x04, // 1080
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0x00,
            0x00,
            0x40,
            0x00, // 4 MiB max frame buffer
            0x15,
            0x16,
            0x05,
            0x00, // 333333 (30 fps)
            0,
        ];
        let (desc, consumed) = parse_vs_descriptor(&frame).unwrap();
        assert_eq!(consumed, 26);
        assert!(matches!(
            desc,
            UvcVsDescriptor::Frame {
                is_mjpeg: true,
                width: 1920,
                height: 1080,
                default_frame_interval: 333_333,
                ..
            }
        ));
    }

    #[test]
    fn probe_commit_round_trips_uvc_1_5() {
        let probe = UvcProbeCommit {
            version: UvcVersion::V1_5,
            hint: 0x0001,
            format_index: 1,
            frame_index: 1,
            frame_interval_100ns: 333_333,
            key_frame_rate: 0,
            p_frame_rate: 0,
            comp_quality: 0,
            comp_window_size: 0,
            delay_ms: 32,
            max_video_frame_size: 1920 * 1080 * 2,
            max_payload_transfer_size: 3072,
            clock_frequency: 48_000_000,
            framing_info: 0x03,
            preferred_version: 0x01,
            min_version: 0x01,
            max_version: 0x01,
            usage: 0x01,
            bit_depth_luma: 8,
            settings: 0,
            max_ref_frames_plus1: 1,
            rate_control_modes: 0x0001,
            layout_per_stream: 0x0102_0304_0506_0708,
        };
        let mut buf = [0u8; 48];
        assert_eq!(probe.encode(&mut buf), Ok(48));
        let decoded = UvcProbeCommit::decode(&buf).unwrap();
        assert_eq!(decoded, probe);
        assert_eq!(decoded.validate_commit(3072), Ok(()));
        assert_eq!(
            decoded.validate_commit(1024),
            Err(UvcError::InvalidNegotiation)
        );
        assert_eq!(
            UvcProbeCommit::decode(&buf[..20]),
            Err(UvcError::InvalidProbeSize)
        );
    }

    #[test]
    fn payload_header_and_frame_assembler() {
        let pkt = [
            12,
            UVC_STREAM_EOH | UVC_STREAM_PTS | UVC_STREAM_SCR | UVC_STREAM_EOF,
            0x78,
            0x56,
            0x34,
            0x12, // PTS
            0x01,
            0x02,
            0x03,
            0x04, // STC
            0xFF,
            0xF7, // SOF 11-bit = 0x7FF
            0xAA,
            0xBB,
        ];
        let (hdr, payload) = parse_payload_header(&pkt).unwrap();
        assert_eq!(hdr.pts, Some(0x1234_5678));
        assert_eq!(hdr.scr, Some((0x0403_0201, 0x7FF)));
        assert!(hdr.eof);
        assert_eq!(payload, &[0xAA, 0xBB]);

        let mut asm = UvcFrameAssembler::new(100);
        let h1 = UvcPayloadHeader {
            header_len: 2,
            flags: UVC_STREAM_EOH,
            fid: false,
            eof: false,
            err: false,
            sti: false,
            pts: Some(10),
            scr: None,
        };
        assert_eq!(
            asm.ingest_header(&h1, 40),
            AssemblyEvent::InProgress { bytes: 40 }
        );
        let mut h2 = h1;
        h2.eof = true;
        assert_eq!(
            asm.ingest_header(&h2, 30),
            AssemblyEvent::FrameComplete {
                sequence: 0,
                bytes: 70,
                pts: Some(10),
            }
        );

        let mut herr = h1;
        herr.err = true;
        assert_eq!(
            asm.ingest_header(&herr, 10),
            AssemblyEvent::FrameDropped { total_drops: 1 }
        );
        assert_eq!(asm.completed_frames(), 1);
        assert_eq!(asm.dropped_frames(), 1);

        let cam = lookup_cyrene_uvc(0x328f, 0x00e2).unwrap();
        assert!(cam.supports_mjpeg);
        assert!(cam.quirks.contains(UvcQuirks::PROBE_DEF));
    }

    #[test]
    fn frame_assembler_handles_overflow_and_fid_toggle_boundaries() {
        let mut asm = UvcFrameAssembler::new(64);
        let base = UvcPayloadHeader {
            header_len: 2,
            flags: UVC_STREAM_EOH,
            fid: false,
            eof: false,
            err: false,
            sti: false,
            pts: Some(100),
            scr: None,
        };
        assert_eq!(
            asm.ingest_header(&base, 32),
            AssemblyEvent::InProgress { bytes: 32 }
        );
        // Overflow on usize::MAX must drop cleanly without panicking.
        assert_eq!(
            asm.ingest_header(&base, usize::MAX),
            AssemblyEvent::FrameDropped { total_drops: 1 }
        );
        // Start a frame then close it via FID toggle without EOF.
        assert_eq!(
            asm.ingest_header(&base, 20),
            AssemblyEvent::InProgress { bytes: 20 }
        );
        let mut toggled = base;
        toggled.fid = true;
        toggled.pts = Some(200);
        assert_eq!(
            asm.ingest_header(&toggled, 10),
            AssemblyEvent::FrameComplete {
                sequence: 0,
                bytes: 20,
                pts: Some(100),
            }
        );
        // Empty EOF frame must be dropped.
        let mut empty_eof = toggled;
        empty_eof.fid = false;
        empty_eof.eof = true;
        assert_eq!(
            asm.ingest_header(&empty_eof, 0),
            AssemblyEvent::FrameDropped { total_drops: 2 }
        );
        assert_eq!(asm.completed_frames(), 2);
        assert_eq!(asm.dropped_frames(), 2);
        asm.reset();
        assert_eq!(
            asm.ingest_header(&base, 64),
            AssemblyEvent::InProgress { bytes: 64 }
        );
    }
}
