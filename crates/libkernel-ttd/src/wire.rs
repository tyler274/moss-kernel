//! `moss-wire` multiplexed serial framing (`COBS` + `CRC32`).
//!
//! Frames carry a 12-byte little-endian header, a payload of up to
//! [`MAX_PAYLOAD_LEN`] bytes, and a trailing 4-byte IEEE `CRC32` trailer,
//! encoded with Consistent Overhead Byte Stuffing (`COBS`) and terminated by
//! a `0x00` delimiter byte.

use alloc::vec::Vec;

/// `moss-wire` frame magic (`"MW"` in little-endian: `0x4D57`).
pub const WIRE_MAGIC: u16 = 0x4D57;
/// Current `moss-wire` protocol version.
pub const WIRE_VERSION: u8 = 1;
/// Size of the fixed raw frame header in bytes.
pub const WIRE_HEADER_LEN: usize = 12;
/// Size of the trailing IEEE CRC32 checksum in bytes.
pub const WIRE_CRC_LEN: usize = 4;
/// Maximum payload bytes per frame.
pub const MAX_PAYLOAD_LEN: usize = 4096;
/// Maximum raw (un-COBS'd) frame size in bytes.
pub const MAX_RAW_FRAME_LEN: usize = WIRE_HEADER_LEN + MAX_PAYLOAD_LEN + WIRE_CRC_LEN;
/// Maximum COBS-encoded frame size (excluding trailing `0x00` delimiter).
pub const MAX_COBS_FRAME_LEN: usize = cobs_max_encoded_len(MAX_RAW_FRAME_LEN);

/// Logical `moss-wire` multiplex channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum WireChannel {
    /// `Ch0`: kernel / early-boot console stream.
    Console = 0,
    /// `Ch1`: live telemetry / `EventAnalyzer` stream.
    Telemetry = 1,
    /// `Ch2`: GDB RSP Reverse / `.mosstrace` channel.
    GdbRsp = 2,
    /// `Ch3`: `moss-dev-mcp` structured RPC channel.
    McpRpc = 3,
}

impl WireChannel {
    /// Decodes a raw channel byte.
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Console),
            1 => Some(Self::Telemetry),
            2 => Some(Self::GdbRsp),
            3 => Some(Self::McpRpc),
            _ => None,
        }
    }
}

/// Errors produced by `COBS` or `moss-wire` frame encoding/decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// Input ended before the expected frame or COBS block completed.
    Truncated,
    /// Frame magic did not match [`WIRE_MAGIC`].
    InvalidMagic,
    /// Frame version did not match [`WIRE_VERSION`].
    UnsupportedVersion,
    /// Channel byte was not a known [`WireChannel`].
    UnknownChannel,
    /// Payload length exceeded [`MAX_PAYLOAD_LEN`] or mismatched decoded bytes.
    InvalidLength,
    /// IEEE CRC32 check failed.
    CrcMismatch,
    /// COBS stream contained an unexpected `0x00` byte.
    CobsInvalidZero,
    /// COBS block length exceeded remaining input.
    CobsUnexpectedEof,
    /// Caller-supplied output or scratch buffer was too small.
    BufferTooSmall,
}

/// Decoded `moss-wire` frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireHeader {
    /// Protocol version (`WIRE_VERSION`).
    pub version: u8,
    /// Multiplexed channel.
    pub channel: WireChannel,
    /// Channel-specific flags.
    pub flags: u8,
    /// Monotonic per-stream sequence number.
    pub seq: u32,
    /// Payload length in bytes.
    pub len: u16,
}

/// Borrowed view of a validated `moss-wire` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireFrame<'a> {
    /// Decoded header fields.
    pub header: WireHeader,
    /// Validated payload slice.
    pub payload: &'a [u8],
}

/// Computes the standard IEEE 802.3 `CRC32` (polynomial `0xEDB8_8320`) over
/// `data`.
#[inline]
pub const fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    let mut i = 0;
    while i < data.len() {
        crc ^= data[i] as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            bit += 1;
        }
        i += 1;
    }
    !crc
}

/// Worst-case `COBS`-encoded byte length (excluding the `0x00` delimiter) for
/// an input of `raw_len` bytes.
#[inline]
pub const fn cobs_max_encoded_len(raw_len: usize) -> usize {
    if raw_len == 0 {
        1
    } else {
        raw_len + raw_len.div_ceil(254)
    }
}

/// Encodes `src` using `COBS` into `dst`, returning the number of bytes written.
///
/// The encoded output never contains `0x00`. Does not append the `0x00` frame
/// delimiter.
pub fn cobs_encode(src: &[u8], dst: &mut [u8]) -> Result<usize, WireError> {
    if dst.is_empty() {
        return Err(WireError::BufferTooSmall);
    }

    let mut read_idx = 0usize;
    let mut write_idx = 1usize;
    let mut code_idx = 0usize;
    let mut code = 1u8;

    while read_idx < src.len() {
        let byte = src[read_idx];
        if byte == 0 {
            dst[code_idx] = code;
            if write_idx >= dst.len() {
                return Err(WireError::BufferTooSmall);
            }
            code_idx = write_idx;
            write_idx += 1;
            code = 1;
        } else {
            if write_idx >= dst.len() {
                return Err(WireError::BufferTooSmall);
            }
            dst[write_idx] = byte;
            write_idx += 1;
            code += 1;
            if code == 0xFF {
                dst[code_idx] = code;
                if read_idx + 1 < src.len() {
                    if write_idx >= dst.len() {
                        return Err(WireError::BufferTooSmall);
                    }
                    code_idx = write_idx;
                    write_idx += 1;
                    code = 1;
                }
            }
        }
        read_idx += 1;
    }

    dst[code_idx] = code;
    Ok(write_idx)
}

/// Decodes a `COBS`-encoded slice `src` (without trailing `0x00` delimiter) into
/// `dst`, returning the number of decoded bytes.
pub fn cobs_decode(src: &[u8], dst: &mut [u8]) -> Result<usize, WireError> {
    if src.is_empty() {
        return Err(WireError::CobsUnexpectedEof);
    }

    let mut read_idx = 0usize;
    let mut write_idx = 0usize;

    while read_idx < src.len() {
        let code = src[read_idx];
        if code == 0 {
            return Err(WireError::CobsInvalidZero);
        }
        read_idx += 1;

        let copy_len = (code as usize) - 1;
        if read_idx + copy_len > src.len() {
            return Err(WireError::CobsUnexpectedEof);
        }
        if write_idx + copy_len > dst.len() {
            return Err(WireError::BufferTooSmall);
        }

        let mut j = 0usize;
        while j < copy_len {
            let b = src[read_idx + j];
            if b == 0 {
                return Err(WireError::CobsInvalidZero);
            }
            dst[write_idx + j] = b;
            j += 1;
        }
        read_idx += copy_len;
        write_idx += copy_len;

        if code < 0xFF && read_idx < src.len() {
            if write_idx >= dst.len() {
                return Err(WireError::BufferTooSmall);
            }
            dst[write_idx] = 0;
            write_idx += 1;
        }
    }

    Ok(write_idx)
}

/// Encodes a `moss-wire` frame (`header + payload + CRC32`) into `raw_dst`
/// without `COBS` framing, returning the raw byte length.
pub fn encode_raw_frame(
    channel: WireChannel,
    flags: u8,
    seq: u32,
    payload: &[u8],
    raw_dst: &mut [u8],
) -> Result<usize, WireError> {
    if payload.len() > MAX_PAYLOAD_LEN {
        return Err(WireError::InvalidLength);
    }
    let total = WIRE_HEADER_LEN + payload.len() + WIRE_CRC_LEN;
    if raw_dst.len() < total {
        return Err(WireError::BufferTooSmall);
    }

    raw_dst[0..2].copy_from_slice(&WIRE_MAGIC.to_le_bytes());
    raw_dst[2] = WIRE_VERSION;
    raw_dst[3] = channel as u8;
    raw_dst[4] = flags;
    raw_dst[5] = 0;
    raw_dst[6..8].copy_from_slice(&(payload.len() as u16).to_le_bytes());
    raw_dst[8..12].copy_from_slice(&seq.to_le_bytes());
    let payload_end = WIRE_HEADER_LEN + payload.len();
    raw_dst[WIRE_HEADER_LEN..payload_end].copy_from_slice(payload);

    let checksum = crc32(&raw_dst[..payload_end]);
    raw_dst[payload_end..total].copy_from_slice(&checksum.to_le_bytes());
    Ok(total)
}

/// Validates and decodes a raw (already un-COBS'd) `moss-wire` frame.
pub fn decode_raw_frame(raw: &[u8]) -> Result<WireFrame<'_>, WireError> {
    if raw.len() < WIRE_HEADER_LEN + WIRE_CRC_LEN {
        return Err(WireError::Truncated);
    }
    let magic = u16::from_le_bytes([raw[0], raw[1]]);
    if magic != WIRE_MAGIC {
        return Err(WireError::InvalidMagic);
    }
    let version = raw[2];
    if version != WIRE_VERSION {
        return Err(WireError::UnsupportedVersion);
    }
    let channel = WireChannel::from_u8(raw[3]).ok_or(WireError::UnknownChannel)?;
    let flags = raw[4];
    let len = u16::from_le_bytes([raw[6], raw[7]]);
    if len as usize > MAX_PAYLOAD_LEN {
        return Err(WireError::InvalidLength);
    }
    let expected_total = WIRE_HEADER_LEN + (len as usize) + WIRE_CRC_LEN;
    if raw.len() != expected_total {
        return Err(WireError::InvalidLength);
    }

    let payload_end = WIRE_HEADER_LEN + (len as usize);
    let expected_crc = crc32(&raw[..payload_end]);
    let actual_crc = u32::from_le_bytes([
        raw[payload_end],
        raw[payload_end + 1],
        raw[payload_end + 2],
        raw[payload_end + 3],
    ]);
    if expected_crc != actual_crc {
        return Err(WireError::CrcMismatch);
    }

    Ok(WireFrame {
        header: WireHeader {
            version,
            channel,
            flags,
            seq: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            len,
        },
        payload: &raw[WIRE_HEADER_LEN..payload_end],
    })
}

/// Zero-alloc `moss-wire` frame encoder (`COBS` + trailing `0x00` delimiter).
///
/// Requires `out.len() >= cobs_max_encoded_len(WIRE_HEADER_LEN + payload.len() + WIRE_CRC_LEN) + 1`.
pub fn encode_frame(
    channel: WireChannel,
    flags: u8,
    seq: u32,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, WireError> {
    let mut raw = [0u8; MAX_RAW_FRAME_LEN];
    let raw_len = encode_raw_frame(channel, flags, seq, payload, &mut raw)?;
    let encoded_len = cobs_encode(&raw[..raw_len], out)?;
    if encoded_len >= out.len() {
        return Err(WireError::BufferTooSmall);
    }
    out[encoded_len] = 0;
    Ok(encoded_len + 1)
}

/// Allocates a `Vec<u8>` containing the `COBS`-encoded + `0x00`-terminated frame.
pub fn encode_frame_alloc(
    channel: WireChannel,
    flags: u8,
    seq: u32,
    payload: &[u8],
) -> Result<Vec<u8>, WireError> {
    if payload.len() > MAX_PAYLOAD_LEN {
        return Err(WireError::InvalidLength);
    }
    let raw_len = WIRE_HEADER_LEN + payload.len() + WIRE_CRC_LEN;
    let mut out = alloc::vec![0u8; cobs_max_encoded_len(raw_len) + 1];
    let n = encode_frame(channel, flags, seq, payload, &mut out)?;
    out.truncate(n);
    Ok(out)
}

/// Decodes a `COBS`-encoded `moss-wire` packet (with or without trailing `0x00`)
/// into `scratch`, returning a [`WireFrame`] borrowing `scratch`.
pub fn decode_frame<'a>(packet: &[u8], scratch: &'a mut [u8]) -> Result<WireFrame<'a>, WireError> {
    let body = packet.strip_suffix(&[0]).unwrap_or(packet);
    let raw_len = cobs_decode(body, scratch)?;
    decode_raw_frame(&scratch[..raw_len])
}

/// Fixed-buffer incremental `moss-wire` serial stream decoder.
pub struct WireStreamDecoder {
    cobs_buf: [u8; MAX_COBS_FRAME_LEN],
    cobs_len: usize,
    overflowed: bool,
}

impl Default for WireStreamDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl WireStreamDecoder {
    /// Creates an empty [`WireStreamDecoder`].
    pub const fn new() -> Self {
        Self {
            cobs_buf: [0u8; MAX_COBS_FRAME_LEN],
            cobs_len: 0,
            overflowed: false,
        }
    }

    /// Resets the internal accumulation state.
    pub fn reset(&mut self) {
        self.cobs_len = 0;
        self.overflowed = false;
    }

    /// Feeds one serial byte; returns `Some(Ok(frame))` or `Some(Err(err))`
    /// when a `0x00` frame delimiter completes a packet.
    pub fn push_byte<'a>(
        &mut self,
        byte: u8,
        scratch: &'a mut [u8],
    ) -> Option<Result<WireFrame<'a>, WireError>> {
        if byte == 0 {
            let overflowed = self.overflowed;
            let len = self.cobs_len;
            self.cobs_len = 0;
            self.overflowed = false;
            if overflowed {
                return Some(Err(WireError::InvalidLength));
            }
            if len == 0 {
                return None;
            }
            return Some(decode_frame(&self.cobs_buf[..len], scratch));
        }

        if self.overflowed {
            return None;
        }
        if self.cobs_len >= MAX_COBS_FRAME_LEN {
            self.overflowed = true;
            return None;
        }
        self.cobs_buf[self.cobs_len] = byte;
        self.cobs_len += 1;
        None
    }
}
