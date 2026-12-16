//! GDB Remote Serial Protocol (RSP) packet parser, checksum codec, and
//! UndoDB/TimeMachine reverse-debugging command support (`bc`, `bs`, `Z2`/`Z3`/`Z4`).

use alloc::vec::Vec;

/// Errors produced when parsing or encoding GDB RSP packets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RspError {
    /// Input ended before a complete `$body#cs` packet was found.
    Incomplete,
    /// Packet framing was malformed (e.g., missing `$` or `#`).
    Malformed,
    /// Hex checksum digits were invalid or did not match the packet body.
    BadChecksum,
    /// Packet payload contained invalid hex or command syntax.
    InvalidPayload,
    /// Caller-supplied output buffer was too small.
    BufferTooSmall,
}

/// Hardware/software breakpoint or watchpoint kind (`Z0`..`Z4` / `z0`..`z4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum WatchKind {
    /// `Z0`: software breakpoint.
    SwBreakpoint = 0,
    /// `Z1`: hardware breakpoint.
    HwBreakpoint = 1,
    /// `Z2`: write watchpoint (reverse-watchpoint stop target).
    WriteWatch = 2,
    /// `Z3`: read watchpoint.
    ReadWatch = 3,
    /// `Z4`: access (read/write) watchpoint.
    AccessWatch = 4,
}

impl WatchKind {
    /// Parses a single ASCII digit `'0'..='4'`.
    #[inline]
    pub const fn from_ascii(b: u8) -> Option<Self> {
        match b {
            b'0' => Some(Self::SwBreakpoint),
            b'1' => Some(Self::HwBreakpoint),
            b'2' => Some(Self::WriteWatch),
            b'3' => Some(Self::ReadWatch),
            b'4' => Some(Self::AccessWatch),
            _ => None,
        }
    }
}

/// Parsed GDB RSP command (including reverse-debugging extensions).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GdbCommand<'a> {
    /// `c` / `c<addr>`: continue forward.
    Continue(Option<u64>),
    /// `s` / `s<addr>`: single-step forward.
    Step(Option<u64>),
    /// `bc`: UndoDB/TimeMachine reverse-continue.
    ReverseContinue,
    /// `bs`: UndoDB/TimeMachine reverse-step.
    ReverseStep,
    /// `g`: read all general registers.
    ReadRegisters,
    /// `G<hex>`: write all general registers.
    WriteRegisters(&'a [u8]),
    /// `m<addr>,<len>`: read memory.
    ReadMemory {
        /// Target address.
        addr: u64,
        /// Byte count.
        len: u32,
    },
    /// `M<addr>,<len>:<hex>`: write memory.
    WriteMemory {
        /// Target address.
        addr: u64,
        /// Declared byte count.
        len: u32,
        /// Hex-encoded payload bytes.
        hex_data: &'a [u8],
    },
    /// `Z<kind>,<addr>,<kind_or_len>`: insert breakpoint/watchpoint.
    InsertWatchpoint {
        /// Breakpoint or watchpoint kind (`0..=4`).
        kind: WatchKind,
        /// Target address.
        addr: u64,
        /// Watchpoint size / breakpoint kind field.
        len: u32,
    },
    /// `z<kind>,<addr>,<kind_or_len>`: remove breakpoint/watchpoint.
    RemoveWatchpoint {
        /// Breakpoint or watchpoint kind (`0..=4`).
        kind: WatchKind,
        /// Target address.
        addr: u64,
        /// Watchpoint size / breakpoint kind field.
        len: u32,
    },
    /// `?`: query halt reason.
    QueryHaltReason,
    /// `qSupported...`: capability negotiation.
    QuerySupported(&'a str),
    /// `vCont...`: extended continue/step.
    VCont(&'a str),
    /// `D`: detach debugger.
    Detach,
    /// `k`: kill target.
    Kill,
    /// Any other valid RSP command body.
    Other(&'a [u8]),
}

/// Validated GDB RSP packet view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GdbPacket<'a> {
    /// Raw packet body between `$` and `#`.
    pub raw_body: &'a [u8],
    /// Decoded command.
    pub command: GdbCommand<'a>,
}

/// Computes the 8-bit GDB RSP checksum (`sum(bytes) mod 256`).
#[inline]
pub const fn rsp_checksum(body: &[u8]) -> u8 {
    let mut sum = 0u8;
    let mut i = 0;
    while i < body.len() {
        sum = sum.wrapping_add(body[i]);
        i += 1;
    }
    sum
}

/// Decodes a single ASCII hex nibble.
#[inline]
pub const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Encodes `src` bytes as lowercase ASCII hex into `dst`, returning the number
/// of ASCII bytes written (`src.len() * 2`).
pub fn encode_hex(src: &[u8], dst: &mut [u8]) -> Result<usize, RspError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let needed = src.len().checked_mul(2).ok_or(RspError::BufferTooSmall)?;
    if dst.len() < needed {
        return Err(RspError::BufferTooSmall);
    }
    for (i, &b) in src.iter().enumerate() {
        dst[i * 2] = HEX[(b >> 4) as usize];
        dst[i * 2 + 1] = HEX[(b & 0xF) as usize];
    }
    Ok(needed)
}

/// Decodes lowercase/uppercase ASCII hex `src` into `dst`, returning the number
/// of decoded bytes (`src.len() / 2`).
pub fn decode_hex(src: &[u8], dst: &mut [u8]) -> Result<usize, RspError> {
    if !src.len().is_multiple_of(2) {
        return Err(RspError::InvalidPayload);
    }
    let out_len = src.len() / 2;
    if dst.len() < out_len {
        return Err(RspError::BufferTooSmall);
    }
    for i in 0..out_len {
        let hi = hex_val(src[i * 2]).ok_or(RspError::InvalidPayload)?;
        let lo = hex_val(src[i * 2 + 1]).ok_or(RspError::InvalidPayload)?;
        dst[i] = (hi << 4) | lo;
    }
    Ok(out_len)
}

/// Parses a non-empty ASCII hex `u64` (1..=16 hex digits).
pub fn parse_hex_u64(src: &[u8]) -> Result<u64, RspError> {
    if src.is_empty() || src.len() > 16 {
        return Err(RspError::InvalidPayload);
    }
    let mut acc = 0u64;
    for &b in src {
        let v = hex_val(b).ok_or(RspError::InvalidPayload)?;
        acc = (acc << 4) | u64::from(v);
    }
    Ok(acc)
}

/// Parses a non-empty ASCII hex `u32` (1..=8 hex digits).
pub fn parse_hex_u32(src: &[u8]) -> Result<u32, RspError> {
    if src.is_empty() || src.len() > 8 {
        return Err(RspError::InvalidPayload);
    }
    let v = parse_hex_u64(src)?;
    u32::try_from(v).map_err(|_| RspError::InvalidPayload)
}

/// Encodes `body` into `$<body>#<2-hex>` inside `out`, returning bytes written.
pub fn encode_packet(body: &[u8], out: &mut [u8]) -> Result<usize, RspError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let total = body.len().checked_add(4).ok_or(RspError::BufferTooSmall)?;
    if out.len() < total {
        return Err(RspError::BufferTooSmall);
    }
    out[0] = b'$';
    out[1..1 + body.len()].copy_from_slice(body);
    out[1 + body.len()] = b'#';
    let cs = rsp_checksum(body);
    out[2 + body.len()] = HEX[(cs >> 4) as usize];
    out[3 + body.len()] = HEX[(cs & 0xF) as usize];
    Ok(total)
}

/// Allocates a `$<body>#<2-hex>` packet.
pub fn encode_packet_alloc(body: &[u8]) -> Vec<u8> {
    let mut out = alloc::vec![0u8; body.len() + 4];
    let n = encode_packet(body, &mut out).expect("sized output buffer");
    out.truncate(n);
    out
}

/// Builds a `qSupported` reply advertising reverse-debugging capabilities.
pub fn reverse_supported_reply(packet_size: usize) -> Vec<u8> {
    let s = alloc::format!(
        "PacketSize={packet_size:x};ReverseContinue+;ReverseStep+;hwbreak+;swbreak+"
    );
    encode_packet_alloc(s.as_bytes())
}

/// Parses a single GDB RSP packet from `raw` (skipping leading `+`/`-` acks),
/// returning `(packet, consumed_bytes)`.
pub fn parse_packet(raw: &[u8]) -> Result<(GdbPacket<'_>, usize), RspError> {
    let mut start = 0usize;
    while start < raw.len() && (raw[start] == b'+' || raw[start] == b'-') {
        start += 1;
    }
    if start >= raw.len() {
        return Err(RspError::Incomplete);
    }
    if raw[start] != b'$' {
        return Err(RspError::Malformed);
    }

    let body_start = start + 1;
    let Some(rel_hash) = raw[body_start..].iter().position(|&b| b == b'#') else {
        return Err(RspError::Incomplete);
    };
    let hash_idx = body_start + rel_hash;
    if hash_idx + 2 >= raw.len() {
        return Err(RspError::Incomplete);
    }

    let body = &raw[body_start..hash_idx];
    let hi = hex_val(raw[hash_idx + 1]).ok_or(RspError::BadChecksum)?;
    let lo = hex_val(raw[hash_idx + 2]).ok_or(RspError::BadChecksum)?;
    let expected = (hi << 4) | lo;
    if rsp_checksum(body) != expected {
        return Err(RspError::BadChecksum);
    }

    let command = parse_command(body)?;
    Ok((
        GdbPacket {
            raw_body: body,
            command,
        },
        hash_idx + 3,
    ))
}

fn split_once_byte(s: &[u8], delim: u8) -> Option<(&[u8], &[u8])> {
    let pos = s.iter().position(|&b| b == delim)?;
    Some((&s[..pos], &s[pos + 1..]))
}

fn parse_command(body: &[u8]) -> Result<GdbCommand<'_>, RspError> {
    if body.is_empty() {
        return Ok(GdbCommand::Other(body));
    }
    if body == b"bc" {
        return Ok(GdbCommand::ReverseContinue);
    }
    if body == b"bs" {
        return Ok(GdbCommand::ReverseStep);
    }
    if body == b"?" {
        return Ok(GdbCommand::QueryHaltReason);
    }
    if body == b"g" {
        return Ok(GdbCommand::ReadRegisters);
    }
    if body == b"D" {
        return Ok(GdbCommand::Detach);
    }
    if body == b"k" {
        return Ok(GdbCommand::Kill);
    }

    match body[0] {
        b'c' => {
            let addr = if body.len() == 1 {
                None
            } else {
                Some(parse_hex_u64(&body[1..])?)
            };
            Ok(GdbCommand::Continue(addr))
        }
        b's' => {
            let addr = if body.len() == 1 {
                None
            } else {
                Some(parse_hex_u64(&body[1..])?)
            };
            Ok(GdbCommand::Step(addr))
        }
        b'G' => Ok(GdbCommand::WriteRegisters(&body[1..])),
        b'm' => {
            let (addr_b, len_b) =
                split_once_byte(&body[1..], b',').ok_or(RspError::InvalidPayload)?;
            Ok(GdbCommand::ReadMemory {
                addr: parse_hex_u64(addr_b)?,
                len: parse_hex_u32(len_b)?,
            })
        }
        b'M' => {
            let (hdr, hex_data) =
                split_once_byte(&body[1..], b':').ok_or(RspError::InvalidPayload)?;
            let (addr_b, len_b) = split_once_byte(hdr, b',').ok_or(RspError::InvalidPayload)?;
            let len = parse_hex_u32(len_b)?;
            if hex_data.len() != (len as usize).saturating_mul(2) {
                return Err(RspError::InvalidPayload);
            }
            Ok(GdbCommand::WriteMemory {
                addr: parse_hex_u64(addr_b)?,
                len,
                hex_data,
            })
        }
        b'Z' | b'z' => {
            if body.len() < 2 {
                return Err(RspError::InvalidPayload);
            }
            let kind = WatchKind::from_ascii(body[1]).ok_or(RspError::InvalidPayload)?;
            let rest = body.get(2..).ok_or(RspError::InvalidPayload)?;
            let rest = rest.strip_prefix(b",").ok_or(RspError::InvalidPayload)?;
            let (addr_b, len_b) = split_once_byte(rest, b',').ok_or(RspError::InvalidPayload)?;
            let addr = parse_hex_u64(addr_b)?;
            let len = parse_hex_u32(len_b)?;
            if body[0] == b'Z' {
                Ok(GdbCommand::InsertWatchpoint { kind, addr, len })
            } else {
                Ok(GdbCommand::RemoveWatchpoint { kind, addr, len })
            }
        }
        b'q' if body.starts_with(b"qSupported") => {
            let s = core::str::from_utf8(body).map_err(|_| RspError::InvalidPayload)?;
            Ok(GdbCommand::QuerySupported(s))
        }
        b'v' if body.starts_with(b"vCont") => {
            let s = core::str::from_utf8(body).map_err(|_| RspError::InvalidPayload)?;
            Ok(GdbCommand::VCont(s))
        }
        _ => Ok(GdbCommand::Other(body)),
    }
}
