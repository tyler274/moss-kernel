//! ARM SCMI v3.x / v4.x Performance Domain Management Protocol (`0x13`).
//!
//! Layout and command constants match Linux `v7.4`
//! `drivers/firmware/arm_scmi/perf.c`, `drivers/firmware/arm_scmi/common.h`,
//! and `include/linux/scmi_protocol.h`.

/// SCMI Performance Domain Management Protocol identifier.
pub const SCMI_PROTOCOL_PERF: u8 = 0x13;
/// SCMI Performance Protocol v3.0 version word.
pub const SCMI_PROTOCOL_VERSION_3_0: u32 = 0x0003_0000;
/// SCMI Performance Protocol v4.0 version word supported by Linux `v7.4`.
pub const SCMI_PROTOCOL_SUPPORTED_VERSION: u32 = 0x0004_0000;

/// Maximum short ASCII name size in `PERF_DOMAIN_ATTRIBUTES`.
pub const SCMI_SHORT_NAME_MAX_SIZE: usize = 16;
/// Wire size of a v3 `PERF_DESCRIBE_LEVELS` OPP entry.
pub const SCMI_OPP_V3_WIRE_SIZE: usize = 12;
/// Wire size of a v4 `PERF_DESCRIBE_LEVELS` OPP entry.
pub const SCMI_OPP_V4_WIRE_SIZE: usize = 20;

/// `PERF_DOMAIN_ATTRIBUTES` command ID.
pub const PERF_DOMAIN_ATTRIBUTES: u8 = 0x3;
/// `PERF_DESCRIBE_LEVELS` command ID.
pub const PERF_DESCRIBE_LEVELS: u8 = 0x4;
/// `PERF_LIMITS_SET` command ID.
pub const PERF_LIMITS_SET: u8 = 0x5;
/// `PERF_LIMITS_GET` command ID.
pub const PERF_LIMITS_GET: u8 = 0x6;
/// `PERF_LEVEL_SET` command ID.
pub const PERF_LEVEL_SET: u8 = 0x7;
/// `PERF_LEVEL_GET` command ID.
pub const PERF_LEVEL_GET: u8 = 0x8;
/// `PERF_NOTIFY_LIMITS` command ID.
pub const PERF_NOTIFY_LIMITS: u8 = 0x9;
/// `PERF_NOTIFY_LEVEL` command ID.
pub const PERF_NOTIFY_LEVEL: u8 = 0xA;
/// `PERF_DESCRIBE_FASTCHANNEL` command ID.
pub const PERF_DESCRIBE_FASTCHANNEL: u8 = 0xB;
/// `PERF_DOMAIN_NAME_GET` command ID.
pub const PERF_DOMAIN_NAME_GET: u8 = 0xC;

/// `POWER_SCALE_IN_MILLIWATT` flag in `PERF_ATTRIBUTES`.
pub const POWER_SCALE_IN_MILLIWATT: u16 = 1 << 0;
/// `POWER_SCALE_IN_MICROWATT` flag in `PERF_ATTRIBUTES`.
pub const POWER_SCALE_IN_MICROWATT: u16 = 1 << 1;

/// `SUPPORTS_SET_LIMITS` domain attribute flag (`BIT(31)`).
pub const SUPPORTS_SET_LIMITS: u32 = 1 << 31;
/// `SUPPORTS_SET_PERF_LVL` domain attribute flag (`BIT(30)`).
pub const SUPPORTS_SET_PERF_LVL: u32 = 1 << 30;
/// `SUPPORTS_PERF_LIMIT_NOTIFY` domain attribute flag (`BIT(29)`).
pub const SUPPORTS_PERF_LIMIT_NOTIFY: u32 = 1 << 29;
/// `SUPPORTS_PERF_LEVEL_NOTIFY` domain attribute flag (`BIT(28)`).
pub const SUPPORTS_PERF_LEVEL_NOTIFY: u32 = 1 << 28;
/// `SUPPORTS_PERF_FASTCHANNELS` domain attribute flag (`BIT(27)`).
pub const SUPPORTS_PERF_FASTCHANNELS: u32 = 1 << 27;
/// `SUPPORTS_EXTENDED_NAMES` domain attribute flag (`BIT(26)`).
pub const SUPPORTS_EXTENDED_NAMES: u32 = 1 << 26;
/// `SUPPORTS_LEVEL_INDEXING` domain attribute flag (`BIT(25)`).
pub const SUPPORTS_LEVEL_INDEXING: u32 = 1 << 25;

/// SCMI status codes matching Linux `enum scmi_std_protocol` / `common.h`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScmiStatus {
    /// `SCMI_SUCCESS` (`0`).
    Success,
    /// `SCMI_ERR_SUPPORT` (`-1`).
    NotSupported,
    /// `SCMI_ERR_PARAMS` (`-2`).
    InvalidParams,
    /// `SCMI_ERR_ACCESS` (`-3`).
    AccessDenied,
    /// `SCMI_ERR_ENTRY` (`-4`).
    NotFound,
    /// `SCMI_ERR_RANGE` (`-5`).
    OutOfRange,
    /// `SCMI_ERR_BUSY` (`-6`).
    Busy,
    /// `SCMI_ERR_COMMS` (`-7`).
    CommsError,
    /// `SCMI_ERR_GENERIC` (`-8`).
    GenericError,
    /// `SCMI_ERR_HARDWARE` (`-9`).
    HardwareError,
    /// `SCMI_ERR_PROTOCOL` (`-10`).
    ProtocolError,
    /// Unrecognized vendor/reserved error code.
    Unknown(i32),
}

impl ScmiStatus {
    /// Decodes a signed 32-bit wire status code.
    #[must_use]
    pub const fn from_raw(code: i32) -> Self {
        match code {
            0 => Self::Success,
            -1 => Self::NotSupported,
            -2 => Self::InvalidParams,
            -3 => Self::AccessDenied,
            -4 => Self::NotFound,
            -5 => Self::OutOfRange,
            -6 => Self::Busy,
            -7 => Self::CommsError,
            -8 => Self::GenericError,
            -9 => Self::HardwareError,
            -10 => Self::ProtocolError,
            other => Self::Unknown(other),
        }
    }

    /// Returns the raw signed 32-bit wire code.
    #[must_use]
    pub const fn to_raw(self) -> i32 {
        match self {
            Self::Success => 0,
            Self::NotSupported => -1,
            Self::InvalidParams => -2,
            Self::AccessDenied => -3,
            Self::NotFound => -4,
            Self::OutOfRange => -5,
            Self::Busy => -6,
            Self::CommsError => -7,
            Self::GenericError => -8,
            Self::HardwareError => -9,
            Self::ProtocolError => -10,
            Self::Unknown(c) => c,
        }
    }
}

/// SCMI message header fields packed into a 32-bit word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScmiMsgHeader {
    /// Command/message ID (`bits 0..=7`).
    pub msg_id: u8,
    /// Message type (`bits 8..=9`; `0` = command, `2` = delayed, `3` = notification).
    pub msg_type: u8,
    /// Protocol ID (`bits 10..=17`).
    pub protocol_id: u8,
    /// Sequence token (`bits 18..=27`, 10-bit).
    pub token: u16,
}

/// Maximum 10-bit sequence token value.
pub const SCMI_TOKEN_MAX: u16 = 0x03FF;
/// Maximum 2-bit message type value.
pub const SCMI_MSG_TYPE_MAX: u8 = 0x3;

impl ScmiMsgHeader {
    /// Packs the header into a 32-bit SCMI message header word.
    #[must_use]
    pub const fn encode(self) -> Option<u32> {
        if self.msg_type > SCMI_MSG_TYPE_MAX || self.token > SCMI_TOKEN_MAX {
            return None;
        }
        Some(
            (self.msg_id as u32)
                | ((self.msg_type as u32) << 8)
                | ((self.protocol_id as u32) << 10)
                | ((self.token as u32) << 18),
        )
    }

    /// Unpacks a 32-bit SCMI message header word.
    #[must_use]
    pub const fn decode(raw: u32) -> Self {
        Self {
            msg_id: (raw & 0xFF) as u8,
            msg_type: ((raw >> 8) & 0x3) as u8,
            protocol_id: ((raw >> 10) & 0xFF) as u8,
            token: ((raw >> 18) & 0x3FF) as u16,
        }
    }
}

/// Decoded `PERF_DOMAIN_ATTRIBUTES` response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScmiDomainAttrs {
    /// Raw capability bitmask (`SUPPORTS_*`).
    pub flags: u32,
    /// Minimum interval between consecutive requests in microseconds.
    pub rate_limit_us: u32,
    /// Sustained operating frequency in kHz.
    pub sustained_freq_khz: u32,
    /// Sustained performance level value.
    pub sustained_perf_level: u32,
    /// Short ASCII name (NUL-padded).
    pub name: [u8; SCMI_SHORT_NAME_MAX_SIZE],
}

impl ScmiDomainAttrs {
    /// Decodes a 32-byte `PERF_DOMAIN_ATTRIBUTES` payload.
    #[must_use]
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < 32 {
            return None;
        }
        let mut name = [0u8; SCMI_SHORT_NAME_MAX_SIZE];
        name.copy_from_slice(&buf[16..32]);
        Some(Self {
            flags: read_le_u32(buf, 0),
            rate_limit_us: read_le_u32(buf, 4),
            sustained_freq_khz: read_le_u32(buf, 8),
            sustained_perf_level: read_le_u32(buf, 12),
            name,
        })
    }

    /// Whether `PERF_LIMITS_SET` is supported.
    #[must_use]
    pub const fn supports_set_limits(&self) -> bool {
        (self.flags & SUPPORTS_SET_LIMITS) != 0
    }

    /// Whether `PERF_LEVEL_SET` is supported.
    #[must_use]
    pub const fn supports_set_perf_level(&self) -> bool {
        (self.flags & SUPPORTS_SET_PERF_LVL) != 0
    }

    /// Whether fastchannels are advertised for this domain.
    #[must_use]
    pub const fn supports_fastchannels(&self) -> bool {
        (self.flags & SUPPORTS_PERF_FASTCHANNELS) != 0
    }

    /// Whether v4 level-indexing mode is enabled.
    #[must_use]
    pub const fn supports_level_indexing(&self) -> bool {
        (self.flags & SUPPORTS_LEVEL_INDEXING) != 0
    }
}

/// Decoded SCMI Operating Performance Point (OPP).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScmiOpp {
    /// Performance value (frequency in kHz or abstract scale).
    pub perf_val: u32,
    /// Power cost in milliwatts or microwatts per `PERF_ATTRIBUTES`.
    pub power: u32,
    /// Worst-case transition latency in microseconds.
    pub trans_latency_us: u16,
    /// v4 indicative frequency in kHz (`0` on v3).
    pub indicative_freq_khz: u32,
    /// v4 level index (`0` on v3).
    pub level_index: u32,
}

/// Header returned by `PERF_DESCRIBE_LEVELS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DescribeLevelsHeader {
    /// Number of OPPs carried in this response.
    pub num_returned: u16,
    /// Number of OPPs still remaining to query.
    pub num_remaining: u16,
}

/// Decodes a `PERF_DESCRIBE_LEVELS` payload (v3 12-byte or v4 20-byte entries)
/// into `out`, returning the header and number of entries written.
pub fn decode_describe_levels(
    buf: &[u8],
    v4_format: bool,
    out: &mut [ScmiOpp],
) -> Result<(DescribeLevelsHeader, usize), ScmiStatus> {
    if buf.len() < 4 {
        return Err(ScmiStatus::ProtocolError);
    }
    let num_returned = read_le_u16(buf, 0);
    let num_remaining = read_le_u16(buf, 2);
    let stride = if v4_format {
        SCMI_OPP_V4_WIRE_SIZE
    } else {
        SCMI_OPP_V3_WIRE_SIZE
    };
    let count = num_returned as usize;
    let payload_bytes = count.checked_mul(stride).ok_or(ScmiStatus::ProtocolError)?;
    let total_bytes = payload_bytes
        .checked_add(4)
        .ok_or(ScmiStatus::ProtocolError)?;
    if buf.len() < total_bytes {
        return Err(ScmiStatus::ProtocolError);
    }
    if out.len() < count {
        return Err(ScmiStatus::OutOfRange);
    }
    let mut i = 0;
    while i < count {
        let base = 4 + i * stride;
        let opp = ScmiOpp {
            perf_val: read_le_u32(buf, base),
            power: read_le_u32(buf, base + 4),
            trans_latency_us: read_le_u16(buf, base + 8),
            indicative_freq_khz: if v4_format {
                read_le_u32(buf, base + 12)
            } else {
                0
            },
            level_index: if v4_format {
                read_le_u32(buf, base + 16)
            } else {
                i as u32
            },
        };
        out[i] = opp;
        i += 1;
    }
    Ok((
        DescribeLevelsHeader {
            num_returned,
            num_remaining,
        },
        count,
    ))
}

/// Encodes a `PERF_LEVEL_SET` request into an 8-byte buffer.
#[must_use]
pub const fn encode_perf_level_set(domain: u32, level: u32) -> [u8; 8] {
    let d = domain.to_le_bytes();
    let l = level.to_le_bytes();
    [d[0], d[1], d[2], d[3], l[0], l[1], l[2], l[3]]
}

/// Encodes a `PERF_LIMITS_SET` request into a 12-byte buffer.
#[must_use]
pub const fn encode_perf_limits_set(domain: u32, max_level: u32, min_level: u32) -> [u8; 12] {
    let d = domain.to_le_bytes();
    let hi = max_level.to_le_bytes();
    let lo = min_level.to_le_bytes();
    [
        d[0], d[1], d[2], d[3], hi[0], hi[1], hi[2], hi[3], lo[0], lo[1], lo[2], lo[3],
    ]
}

/// Fastchannel descriptor slot matching Linux `PERF_FC_{LEVEL,LIMIT}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScmiFastChannelKind {
    /// `PERF_LEVEL_SET` / `PERF_LEVEL_GET` fastchannel.
    Level,
    /// `PERF_LIMITS_SET` / `PERF_LIMITS_GET` fastchannel.
    Limit,
}

/// Bounded SCMI performance domain state enforcing caps and `[min_limit, max_limit]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScmiDomainState<const MAX_OPPS: usize> {
    flags: u32,
    opps: [ScmiOpp; MAX_OPPS],
    opp_count: usize,
    min_limit: u32,
    max_limit: u32,
    current_level: u32,
}

impl<const MAX_OPPS: usize> ScmiDomainState<MAX_OPPS> {
    /// Creates a new domain state from validated capability flags and sorted OPPs.
    pub fn new(flags: u32, opps_slice: &[ScmiOpp]) -> Result<Self, ScmiStatus> {
        if opps_slice.is_empty() || opps_slice.len() > MAX_OPPS {
            return Err(ScmiStatus::InvalidParams);
        }
        let mut opps = [ScmiOpp::default(); MAX_OPPS];
        let mut i = 0;
        while i < opps_slice.len() {
            if i > 0 && opps_slice[i].perf_val <= opps_slice[i - 1].perf_val {
                return Err(ScmiStatus::InvalidParams);
            }
            opps[i] = opps_slice[i];
            i += 1;
        }
        let min_limit = opps[0].perf_val;
        let max_limit = opps[opps_slice.len() - 1].perf_val;
        Ok(Self {
            flags,
            opps,
            opp_count: opps_slice.len(),
            min_limit,
            max_limit,
            current_level: min_limit,
        })
    }

    /// Number of registered OPPs.
    #[must_use]
    pub const fn opp_count(&self) -> usize {
        self.opp_count
    }

    /// Currently active performance level.
    #[must_use]
    pub const fn current_level(&self) -> u32 {
        self.current_level
    }

    /// Currently active `(min_limit, max_limit)` bounds.
    #[must_use]
    pub const fn limits(&self) -> (u32, u32) {
        (self.min_limit, self.max_limit)
    }

    /// Updates `[min_level, max_level]` within the domain's OPP bounds.
    pub fn set_limits(&mut self, min_level: u32, max_level: u32) -> Result<(), ScmiStatus> {
        if (self.flags & SUPPORTS_SET_LIMITS) == 0 {
            return Err(ScmiStatus::NotSupported);
        }
        let floor = self.opps[0].perf_val;
        let ceil = self.opps[self.opp_count - 1].perf_val;
        if min_level > max_level || min_level < floor || max_level > ceil {
            return Err(ScmiStatus::OutOfRange);
        }
        self.min_limit = min_level;
        self.max_limit = max_level;
        if self.current_level < min_level {
            self.current_level = min_level;
        } else if self.current_level > max_level {
            self.current_level = max_level;
        }
        Ok(())
    }

    /// Requests a new performance level, clamping to `[min_limit, max_limit]`.
    pub fn set_level(&mut self, requested: u32) -> Result<u32, ScmiStatus> {
        if (self.flags & SUPPORTS_SET_PERF_LVL) == 0 {
            return Err(ScmiStatus::NotSupported);
        }
        let clamped = if requested < self.min_limit {
            self.min_limit
        } else if requested > self.max_limit {
            self.max_limit
        } else {
            requested
        };
        // Pick the lowest OPP >= clamped (or highest available within max_limit).
        let mut chosen = self.min_limit;
        let mut found = false;
        let mut i = 0;
        while i < self.opp_count {
            let p = self.opps[i].perf_val;
            if p >= clamped && p <= self.max_limit {
                chosen = p;
                found = true;
                break;
            }
            if p <= self.max_limit {
                chosen = p;
            }
            i += 1;
        }
        if !found && chosen < self.min_limit {
            chosen = self.min_limit;
        }
        self.current_level = chosen;
        Ok(chosen)
    }
}

const fn read_le_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

const fn read_le_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_and_describe_levels_codecs() {
        let hdr = ScmiMsgHeader {
            msg_id: PERF_LEVEL_SET,
            msg_type: 0,
            protocol_id: SCMI_PROTOCOL_PERF,
            token: 0x155,
        };
        let raw = hdr.encode().unwrap();
        assert_eq!(ScmiMsgHeader::decode(raw), hdr);
        assert_eq!(
            (ScmiMsgHeader {
                token: SCMI_TOKEN_MAX + 1,
                ..hdr
            })
            .encode(),
            None
        );

        // Build a 1-entry v4 response.
        let mut wire = [0u8; 24];
        wire[0..2].copy_from_slice(&1u16.to_le_bytes());
        wire[2..4].copy_from_slice(&0u16.to_le_bytes());
        wire[4..8].copy_from_slice(&2_000_000u32.to_le_bytes());
        wire[8..12].copy_from_slice(&1500u32.to_le_bytes());
        wire[12..14].copy_from_slice(&100u16.to_le_bytes());
        wire[16..20].copy_from_slice(&2_000_000u32.to_le_bytes());
        wire[20..24].copy_from_slice(&3u32.to_le_bytes());
        let mut opps = [ScmiOpp::default(); 2];
        let (dh, n) = decode_describe_levels(&wire, true, &mut opps).unwrap();
        assert_eq!(dh.num_returned, 1);
        assert_eq!(dh.num_remaining, 0);
        assert_eq!(n, 1);
        assert_eq!(opps[0].perf_val, 2_000_000);
        assert_eq!(opps[0].indicative_freq_khz, 2_000_000);
        assert_eq!(opps[0].level_index, 3);
        assert_eq!(
            decode_describe_levels(&wire[..10], true, &mut opps),
            Err(ScmiStatus::ProtocolError)
        );
    }

    #[test]
    fn domain_state_limits_and_clamping() {
        let opps = [
            ScmiOpp {
                perf_val: 800_000,
                power: 200,
                ..ScmiOpp::default()
            },
            ScmiOpp {
                perf_val: 1_600_000,
                power: 600,
                ..ScmiOpp::default()
            },
            ScmiOpp {
                perf_val: 2_400_000,
                power: 1400,
                ..ScmiOpp::default()
            },
        ];
        let mut dom: ScmiDomainState<4> =
            ScmiDomainState::new(SUPPORTS_SET_LIMITS | SUPPORTS_SET_PERF_LVL, &opps).unwrap();
        assert_eq!(dom.set_level(1_000_000), Ok(1_600_000));
        assert_eq!(dom.set_limits(800_000, 1_600_000), Ok(()));
        assert_eq!(dom.set_level(2_400_000), Ok(1_600_000));
        assert_eq!(
            dom.set_limits(500_000, 1_600_000),
            Err(ScmiStatus::OutOfRange)
        );
        let ro: ScmiDomainState<4> = ScmiDomainState::new(0, &opps).unwrap();
        assert_eq!(ro.opp_count(), 3);
    }
}
