//! Pure-safe `#![no_std]` + `alloc` OpenZFS ZIO fault-injection engine (`zinject` backend).
//!
//! Models OpenZFS `2.4.5` fault-injection records (`data`, `dnode`, `mos`, `bookmark`,
//! `device`, label region `nvlist`/`uber`/`pad1`/`pad2`, artificial latency lanes,
//! device `degrade`/`fault` actions, ready-stage delays, panic triggers, pool
//! `import`/`export` delays, and `ignore writes`).
//!
//! Uses fixed-point parts-per-million (`FREQ_SCALE = 1_000_000`) for frequency matching
//! so the entire engine stays `#![no_std]` and free of floating-point arithmetic.

#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

/// Maximum active fault-injection rules retained simultaneously.
pub const MAX_INJECT_RULES: usize = 1024;
/// Fixed-point denominator for injection frequency: `1_000_000` == `100.0000%`,
/// `1` == `0.0001%`.
pub const FREQ_SCALE: u32 = 1_000_000;
/// Size of one OpenZFS vdev label (`256 KiB`).
pub const VDEV_LABEL_SIZE: u64 = 256 * 1024;
/// Size of blank/pad1 region inside a vdev label (`8 KiB`).
pub const LABEL_PAD_SIZE: u64 = 8 * 1024;
/// Start of the nvlist region inside a vdev label (`16 KiB`).
pub const LABEL_NVLIST_START: u64 = 16 * 1024;
/// Start of the uberblock ring inside a vdev label (`128 KiB`).
pub const LABEL_UBER_START: u64 = 128 * 1024;
/// Valid 3-bit mask for DVA indices `0`, `1`, `2`.
pub const VALID_DVA_MASK: u8 = 0b0000_0111;

/// Errors returned by [`FaultEngine`] and rule parsers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InjectError {
    /// Active rule table reached [`MAX_INJECT_RULES`].
    TableFull,
    /// Rule ID does not match an active handler.
    NotFound(u64),
    /// Frequency is outside `0.0001..=100.0` or malformed.
    InvalidFrequency,
    /// Logical byte/block range is inverted or malformed.
    InvalidRange,
    /// Delay or lane count is zero or malformed.
    InvalidDelay,
    /// DVA selector mask is empty, out of `0..=2`, or malformed.
    InvalidDvaMask,
    /// Bookmark tuple is not valid hexadecimal `objset:object:level:blkid`.
    InvalidBookmark,
    /// Invalid or incompatible injection specification.
    InvalidArgument(&'static str),
}

impl fmt::Display for InjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TableFull => write!(f, "injection rule table full (max {MAX_INJECT_RULES})"),
            Self::NotFound(id) => write!(f, "no such handler {id}"),
            Self::InvalidFrequency => {
                write!(f, "frequency must be between 0.0001 and 100.0")
            }
            Self::InvalidRange => write!(f, "invalid logical range"),
            Self::InvalidDelay => write!(f, "invalid delay or lane specification"),
            Self::InvalidDvaMask => write!(f, "invalid DVA list (expected subset of 0,1,2)"),
            Self::InvalidBookmark => {
                write!(
                    f,
                    "invalid bookmark (expected hex objset:object:level:blkid)"
                )
            }
            Self::InvalidArgument(msg) => write!(f, "{msg}"),
        }
    }
}

/// ZIO pipeline operation mask (`-T`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ZioType {
    /// Read I/O.
    Read,
    /// Write I/O.
    Write,
    /// Free operation.
    Free,
    /// Claim operation.
    Claim,
    /// Flush / cache sync.
    Flush,
    /// Matches every I/O type (default).
    #[default]
    All,
}

impl ZioType {
    /// Parses an OpenZFS `-T` string.
    pub fn parse(s: &str) -> Result<Self, InjectError> {
        match s {
            "read" => Ok(Self::Read),
            "write" => Ok(Self::Write),
            "free" => Ok(Self::Free),
            "claim" => Ok(Self::Claim),
            "flush" => Ok(Self::Flush),
            "all" => Ok(Self::All),
            _ => Err(InjectError::InvalidArgument("invalid I/O type")),
        }
    }

    /// Canonical OpenZFS display name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Free => "free",
            Self::Claim => "claim",
            Self::Flush => "flush",
            Self::All => "all",
        }
    }

    /// Returns true if a rule with `self` matches an operation of kind `op`.
    pub const fn matches(self, op: Self) -> bool {
        matches!((self, op), (Self::All, _) | (_, Self::All)) || (self as u8) == (op as u8)
    }
}

/// Error injected on a matching ZIO (`-e`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FaultErrno {
    /// `ENXIO` (default for device injection).
    #[default]
    Nxio,
    /// `EIO` (default for object/bookmark injection).
    Io,
    /// `DTL` dirty-time-log error.
    Dtl,
    /// Bit-flip data corruption.
    Corrupt,
    /// Unsuccessfully do nothing (`io-prefail`).
    IoPrefail,
    /// Successfully do nothing (`noop`).
    Noop,
    /// Checksum error (`ECKSUM`).
    Checksum,
    /// Decompression error.
    Decompress,
    /// Decryption/MAC error.
    Decrypt,
}

impl FaultErrno {
    /// Parses an OpenZFS device `-e` error name.
    pub fn parse_device(s: &str) -> Result<Self, InjectError> {
        match s {
            "nxio" => Ok(Self::Nxio),
            "io" => Ok(Self::Io),
            "dtl" => Ok(Self::Dtl),
            "corrupt" => Ok(Self::Corrupt),
            "io-prefail" => Ok(Self::IoPrefail),
            "noop" => Ok(Self::Noop),
            _ => Err(InjectError::InvalidArgument("invalid device error name")),
        }
    }

    /// Parses an OpenZFS object/bookmark `-e` error name.
    pub fn parse_object(s: &str) -> Result<Self, InjectError> {
        match s {
            "io" => Ok(Self::Io),
            "checksum" => Ok(Self::Checksum),
            "decompress" => Ok(Self::Decompress),
            "decrypt" => Ok(Self::Decrypt),
            _ => Err(InjectError::InvalidArgument("invalid object error name")),
        }
    }

    /// Canonical OpenZFS display name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nxio => "nxio",
            Self::Io => "io",
            Self::Dtl => "dtl",
            Self::Corrupt => "corrupt",
            Self::IoPrefail => "io-prefail",
            Self::Noop => "noop",
            Self::Checksum => "checksum",
            Self::Decompress => "decompress",
            Self::Decrypt => "decrypt",
        }
    }

    /// POSIX-like errno code corresponding to this injected error (`0` for `Noop`).
    pub const fn errno(self) -> i32 {
        match self {
            Self::Nxio => 6,       // ENXIO
            Self::Io => 5,         // EIO
            Self::Dtl => 5,        // EIO
            Self::Corrupt => 52,   // EBADSLT / synthetic corruption marker
            Self::IoPrefail => 5,  // EIO
            Self::Noop => 0,       // success
            Self::Checksum => 52,  // ECKSUM / synthetic
            Self::Decompress => 5, // EIO
            Self::Decrypt => 74,   // EBADMSG
        }
    }
}

/// Vdev label region selector (`-L`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LabelRegion {
    /// Whole device (no label filter).
    #[default]
    None,
    /// `nvlist` region (`16 KiB .. 128 KiB`).
    Nvlist,
    /// Uberblock ring (`128 KiB .. 256 KiB`).
    Uber,
    /// First padding region (`0 .. 8 KiB`).
    Pad1,
    /// Second padding region (`8 KiB .. 16 KiB`).
    Pad2,
}

impl LabelRegion {
    /// Parses an OpenZFS `-L` string.
    pub fn parse(s: &str) -> Result<Self, InjectError> {
        match s {
            "nvlist" => Ok(Self::Nvlist),
            "uber" => Ok(Self::Uber),
            "pad1" => Ok(Self::Pad1),
            "pad2" => Ok(Self::Pad2),
            _ => Err(InjectError::InvalidArgument("invalid label region")),
        }
    }

    /// Canonical OpenZFS display name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Nvlist => "nvlist",
            Self::Uber => "uber",
            Self::Pad1 => "pad1",
            Self::Pad2 => "pad2",
        }
    }
}

const fn in_label_slot(base: u64, start: u64, end: u64, offset: u64) -> bool {
    let Some(r_start) = base.checked_add(start) else {
        return false;
    };
    let Some(r_end) = base.checked_add(end) else {
        return false;
    };
    offset >= r_start && offset < r_end
}

/// Returns whether byte `offset` on a vdev of `vdev_size` falls inside `region`
/// in any of the four OpenZFS labels (`L0`, `L1` at start; `L2`, `L3` at end).
pub const fn label_offset_in_region(region: LabelRegion, offset: u64, vdev_size: u64) -> bool {
    let (start, end) = match region {
        LabelRegion::None => return true,
        LabelRegion::Pad1 => (0, LABEL_PAD_SIZE),
        LabelRegion::Pad2 => (LABEL_PAD_SIZE, LABEL_NVLIST_START),
        LabelRegion::Nvlist => (LABEL_NVLIST_START, LABEL_UBER_START),
        LabelRegion::Uber => (LABEL_UBER_START, VDEV_LABEL_SIZE),
    };
    // L0 (0) and L1 (256 KiB).
    if in_label_slot(0, start, end, offset) || in_label_slot(VDEV_LABEL_SIZE, start, end, offset) {
        return true;
    }
    // L2 and L3 at the tail of the aligned vdev.
    let aligned_size = (vdev_size / VDEV_LABEL_SIZE) * VDEV_LABEL_SIZE;
    if aligned_size >= 4 * VDEV_LABEL_SIZE {
        let l2 = aligned_size - 2 * VDEV_LABEL_SIZE;
        let l3 = aligned_size - VDEV_LABEL_SIZE;
        if in_label_slot(l2, start, end, offset) || in_label_slot(l3, start, end, offset) {
            return true;
        }
    }
    false
}

/// MOS object category selector (`-t <mos>`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MosType {
    /// Entire MOS.
    Mos,
    /// MOS root directory.
    MosDir,
    /// Pool config object.
    Config,
    /// Block-pointer object list (`bpobj`).
    Bpobj,
    /// Space map object.
    Spacemap,
    /// Metaslab object.
    Metaslab,
    /// Error log object.
    Errlog,
}

impl MosType {
    /// Parses an OpenZFS MOS `-t` name.
    pub fn parse(s: &str) -> Result<Self, InjectError> {
        match s {
            "mos" => Ok(Self::Mos),
            "mosdir" => Ok(Self::MosDir),
            "config" => Ok(Self::Config),
            "bpobj" => Ok(Self::Bpobj),
            "spacemap" => Ok(Self::Spacemap),
            "metaslab" => Ok(Self::Metaslab),
            "errlog" => Ok(Self::Errlog),
            _ => Err(InjectError::InvalidArgument("invalid MOS type")),
        }
    }

    /// Canonical OpenZFS display name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mos => "mos",
            Self::MosDir => "mosdir",
            Self::Config => "config",
            Self::Bpobj => "bpobj",
            Self::Spacemap => "spacemap",
            Self::Metaslab => "metaslab",
            Self::Errlog => "errlog",
        }
    }
}

/// Forced device lifecycle action (`-A`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceActionKind {
    /// Transition vdev to `DEGRADED`.
    Degrade,
    /// Transition vdev to `FAULTED`.
    Fault,
}

impl DeviceActionKind {
    /// Parses `-A <degrade|fault>`.
    pub fn parse(s: &str) -> Result<Self, InjectError> {
        match s {
            "degrade" => Ok(Self::Degrade),
            "fault" => Ok(Self::Fault),
            _ => Err(InjectError::InvalidArgument(
                "invalid device action (expected degrade or fault)",
            )),
        }
    }

    /// Canonical display name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Degrade => "degrade",
            Self::Fault => "fault",
        }
    }
}

/// Pool operation delay target (`-P`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolDelayOp {
    /// Delay `zpool import`.
    Import,
    /// Delay `zpool export`.
    Export,
}

impl PoolDelayOp {
    /// Parses `-P <import|export>`.
    pub fn parse(s: &str) -> Result<Self, InjectError> {
        match s {
            "import" => Ok(Self::Import),
            "export" => Ok(Self::Export),
            _ => Err(InjectError::InvalidArgument(
                "invalid pool delay op (expected import or export)",
            )),
        }
    }

    /// Canonical display name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Import => "import",
            Self::Export => "export",
        }
    }
}

/// Target scope of a fault-injection rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetKind {
    /// Device-wide or label-region fault (`-d device [-L region]`).
    Device {
        /// Pool name.
        pool: String,
        /// Optional vdev GUID (`0` matches by `device_name`).
        vdev_guid: u64,
        /// Device name/path as supplied on the CLI.
        device_name: String,
        /// Label region restriction.
        label: LabelRegion,
        /// Whether `failfast` is enabled (`-F`).
        failfast: bool,
    },
    /// File data block fault (`-t data`).
    Data {
        /// Pool name.
        pool: String,
        /// Target object path (e.g. `/tank/file`).
        object_path: String,
        /// Optional resolved `(objset, object)`.
        objset: u64,
        /// Resolved object ID (`0` matches any object when path matches).
        object: u64,
        /// Block level (`-l`, default `0`).
        level: u8,
        /// Optional inclusive logical range (`-r start,end`).
        range: Option<(u64, u64)>,
        /// Bitmask of targeted DVAs (`0..=2`).
        dva_mask: u8,
    },
    /// File/directory dnode fault (`-t dnode`).
    Dnode {
        /// Pool name.
        pool: String,
        /// Target object path.
        object_path: String,
        /// Resolved objset ID (`0` wildcard).
        objset: u64,
        /// Resolved object ID (`0` wildcard).
        object: u64,
        /// Block level (`-l`, default `0`).
        level: u8,
        /// Bitmask of targeted DVAs (`0..=2`).
        dva_mask: u8,
    },
    /// Numeric bookmark fault (`-b objset:object:level:blkid`).
    Bookmark {
        /// Pool name.
        pool: String,
        /// Object set ID.
        objset: u64,
        /// Object ID.
        object: u64,
        /// Indirection level.
        level: u8,
        /// Block ID.
        blkid: u64,
    },
    /// MOS object fault (`-t <mos>`).
    Mos {
        /// Pool name.
        pool: String,
        /// MOS category.
        mos_type: MosType,
    },
    /// Forced device action (`-d device -A degrade|fault -D secs`).
    DeviceAction {
        /// Pool name.
        pool: String,
        /// Optional vdev GUID.
        vdev_guid: u64,
        /// Device name/path.
        device_name: String,
        /// Action kind.
        action: DeviceActionKind,
        /// Delay before action in seconds.
        delay_secs: u64,
    },
    /// Artificial device latency (`-d device -D latency:lanes`).
    Delay {
        /// Pool name.
        pool: String,
        /// Optional vdev GUID.
        vdev_guid: u64,
        /// Device name/path.
        device_name: String,
        /// Minimum latency in milliseconds.
        latency_ms: u64,
        /// Concurrent lanes (`>= 1`).
        lanes: u32,
    },
    /// Pipeline ready-stage delay (`-E delay`).
    ReadyDelay {
        /// Pool name.
        pool: String,
        /// Object path or bookmark selector description.
        object_path: String,
        /// Optional logical range.
        range: Option<(u64, u64)>,
        /// Block level.
        level: u8,
        /// Delay in milliseconds.
        delay_ms: u64,
    },
    /// Panic injection (`-p function pool`).
    Panic {
        /// Pool name.
        pool: String,
        /// Function name (`spa_vdev_config_exit`, `spa_vdev_exit`, etc.).
        function: String,
    },
    /// Pool import/export delay (`-P import|export -s seconds pool`).
    PoolDelay {
        /// Pool name.
        pool: String,
        /// Operation kind.
        op: PoolDelayOp,
        /// Delay in seconds.
        seconds: u64,
    },
    /// Drop writes silently (`-I [-s seconds | -g txgs] pool`).
    IgnoreWrites {
        /// Pool name.
        pool: String,
        /// Duration in seconds (`0` when bounded by `txgs`).
        duration_secs: u64,
        /// Duration in TXGs (`0` when bounded by `duration_secs`).
        txgs: u64,
    },
}

impl TargetKind {
    /// Returns the pool name this rule applies to.
    pub fn pool(&self) -> &str {
        match self {
            Self::Device { pool, .. }
            | Self::Data { pool, .. }
            | Self::Dnode { pool, .. }
            | Self::Bookmark { pool, .. }
            | Self::Mos { pool, .. }
            | Self::DeviceAction { pool, .. }
            | Self::Delay { pool, .. }
            | Self::ReadyDelay { pool, .. }
            | Self::Panic { pool, .. }
            | Self::PoolDelay { pool, .. }
            | Self::IgnoreWrites { pool, .. } => pool,
        }
    }

    /// Short OpenZFS type label for `zinject` listing.
    pub const fn type_label(&self) -> &'static str {
        match self {
            Self::Device { label, .. } => match label {
                LabelRegion::None => "device",
                LabelRegion::Nvlist => "label-nvlist",
                LabelRegion::Uber => "label-uber",
                LabelRegion::Pad1 => "label-pad1",
                LabelRegion::Pad2 => "label-pad2",
            },
            Self::Data { .. } => "data",
            Self::Dnode { .. } => "dnode",
            Self::Bookmark { .. } => "bookmark",
            Self::Mos { mos_type, .. } => mos_type.as_str(),
            Self::DeviceAction { .. } => "action",
            Self::Delay { .. } => "delay",
            Self::ReadyDelay { .. } => "ready-delay",
            Self::Panic { .. } => "panic",
            Self::PoolDelay { op, .. } => op.as_str(),
            Self::IgnoreWrites { .. } => "ignore-writes",
        }
    }
}

/// One registered fault-injection rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InjectRule {
    /// Unique non-zero rule ID assigned by [`FaultEngine::add_rule`].
    pub id: u64,
    /// Target object/device/pool scope.
    pub target: TargetKind,
    /// I/O type filter (`-T`).
    pub io_type: ZioType,
    /// Injected error kind (`-e`).
    pub error: FaultErrno,
    /// Fixed-point frequency in parts-per-million (`1..=FREQ_SCALE`).
    pub freq_ppm: u32,
    /// Number of times this rule fired.
    pub hits: u64,
    /// Whether this rule is active.
    pub active: bool,
}

/// Metadata describing an in-flight ZIO evaluated against [`FaultEngine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InjectRequest<'a> {
    /// Pool name.
    pub pool: &'a str,
    /// Vdev GUID (`0` if unspecified).
    pub vdev_guid: u64,
    /// Device name/path.
    pub device_name: &'a str,
    /// Vdev size in bytes (used for tail label checks `L2`/`L3`).
    pub vdev_size: u64,
    /// Byte offset on the vdev.
    pub vdev_offset: u64,
    /// Object set ID (`0` if device-only).
    pub objset: u64,
    /// Object ID (`0` if device-only).
    pub object: u64,
    /// Optional object path for `data`/`dnode` rules.
    pub object_path: &'a str,
    /// Block indirection level.
    pub level: u8,
    /// Logical block ID.
    pub blkid: u64,
    /// Optional MOS category if this ZIO accesses MOS metadata.
    pub mos_type: Option<MosType>,
    /// True if this ZIO reads or writes a dnode block.
    pub is_dnode: bool,
    /// ZIO direction/type.
    pub io_type: ZioType,
    /// DVA index (`0..=2`).
    pub dva_index: u8,
    /// Deterministic caller-supplied entropy for frequency sampling.
    pub entropy: u32,
}

impl<'a> InjectRequest<'a> {
    /// Minimal request targeting a device or label offset.
    pub const fn device(
        pool: &'a str,
        device_name: &'a str,
        vdev_guid: u64,
        vdev_size: u64,
        vdev_offset: u64,
        io_type: ZioType,
        entropy: u32,
    ) -> Self {
        Self {
            pool,
            vdev_guid,
            device_name,
            vdev_size,
            vdev_offset,
            objset: 0,
            object: 0,
            object_path: "",
            level: 0,
            blkid: 0,
            mos_type: None,
            is_dnode: false,
            io_type,
            dva_index: 0,
            entropy,
        }
    }
}

/// Decision returned by [`FaultEngine::evaluate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InjectDecision {
    /// No active rule matched.
    None,
    /// Fail the ZIO with `errno`.
    Error {
        /// Matching rule ID.
        rule_id: u64,
        /// Injected error kind.
        errno: FaultErrno,
        /// Whether `failfast` was requested.
        failfast: bool,
    },
    /// Corrupt one bit inside the payload buffer.
    Corrupt {
        /// Matching rule ID.
        rule_id: u64,
        /// Deterministic bit offset derived from `entropy`.
        bit_offset: u32,
    },
    /// Silently report success without performing I/O.
    Noop {
        /// Matching rule ID.
        rule_id: u64,
    },
    /// Delay the ZIO before completion.
    Delay {
        /// Matching rule ID.
        rule_id: u64,
        /// Minimum latency in milliseconds.
        latency_ms: u64,
        /// Number of concurrent delay lanes.
        lanes: u32,
    },
    /// Trigger a simulated panic fault.
    Panic {
        /// Matching rule ID.
        rule_id: u64,
    },
    /// Trigger a device state action (`DEGRADED` / `FAULTED`).
    Action {
        /// Matching rule ID.
        rule_id: u64,
        /// Action kind.
        action: DeviceActionKind,
        /// Delay before transition in seconds.
        delay_secs: u64,
    },
    /// Drop a write silently (simulate lost flush).
    IgnoreWrite {
        /// Matching rule ID.
        rule_id: u64,
    },
}

/// Validates invariant bounds for a fault-injection rule.
pub const fn validate_rule_bounds(
    freq_ppm: u32,
    range: Option<(u64, u64)>,
    dva_mask: u8,
    lanes: Option<u32>,
) -> Result<(), InjectError> {
    if freq_ppm == 0 || freq_ppm > FREQ_SCALE {
        return Err(InjectError::InvalidFrequency);
    }
    if let Some((start, end)) = range
        && start > end
    {
        return Err(InjectError::InvalidRange);
    }
    if dva_mask != 0 && (dva_mask & !VALID_DVA_MASK) != 0 {
        return Err(InjectError::InvalidDvaMask);
    }
    if let Some(l) = lanes
        && l == 0
    {
        return Err(InjectError::InvalidDelay);
    }
    Ok(())
}

/// Fixed-point frequency predicate: `freq_ppm == FREQ_SCALE` always matches;
/// `0` never matches; otherwise matches when `(entropy % FREQ_SCALE) < freq_ppm`.
pub const fn match_freq_ppm(freq_ppm: u32, entropy: u32) -> bool {
    if freq_ppm == 0 {
        return false;
    }
    if freq_ppm >= FREQ_SCALE {
        return true;
    }
    (entropy % FREQ_SCALE) < freq_ppm
}

/// Parses a decimal percentage in `0.0001..=100.0` into fixed-point PPM (`1..=1_000_000`)
/// without floating-point arithmetic.
pub fn parse_freq_ppm(s: &str) -> Result<u32, InjectError> {
    if s.is_empty() {
        return Err(InjectError::InvalidFrequency);
    }
    let (int_str, frac_str) = match s.split_once('.') {
        Some((i, f)) => {
            if f.is_empty() || f.len() > 4 {
                return Err(InjectError::InvalidFrequency);
            }
            (i, f)
        }
        None => (s, ""),
    };
    if int_str.is_empty()
        || !int_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(InjectError::InvalidFrequency);
    }
    let int_part: u32 = int_str.parse().map_err(|_| InjectError::InvalidFrequency)?;
    let mut frac_scaled: u32 = 0;
    let mut scale: u32 = 10_000;
    for b in frac_str.bytes() {
        scale /= 10;
        frac_scaled += u32::from(b - b'0') * scale;
    }
    let ppm = int_part
        .checked_mul(10_000)
        .and_then(|v| v.checked_add(frac_scaled))
        .ok_or(InjectError::InvalidFrequency)?;
    if ppm == 0 || ppm > FREQ_SCALE {
        return Err(InjectError::InvalidFrequency);
    }
    Ok(ppm)
}

/// Parses a comma-separated DVA index list such as `"0,2"` into a 3-bit mask.
pub fn parse_dva_mask(s: &str) -> Result<u8, InjectError> {
    if s.is_empty() {
        return Err(InjectError::InvalidDvaMask);
    }
    let mut mask = 0u8;
    for part in s.split(',') {
        let idx: u8 = match part {
            "0" => 0,
            "1" => 1,
            "2" => 2,
            _ => return Err(InjectError::InvalidDvaMask),
        };
        mask |= 1u8 << idx;
    }
    Ok(mask)
}

/// Parses a hexadecimal bookmark tuple `objset:object:level:blkid`.
pub fn parse_bookmark(s: &str) -> Result<(u64, u64, u8, u64), InjectError> {
    let mut parts = s.split(':');
    let objset = parts
        .next()
        .and_then(|p| u64::from_str_radix(p, 16).ok())
        .ok_or(InjectError::InvalidBookmark)?;
    let object = parts
        .next()
        .and_then(|p| u64::from_str_radix(p, 16).ok())
        .ok_or(InjectError::InvalidBookmark)?;
    let level = parts
        .next()
        .and_then(|p| u8::from_str_radix(p, 16).ok())
        .ok_or(InjectError::InvalidBookmark)?;
    let blkid = parts
        .next()
        .and_then(|p| u64::from_str_radix(p, 16).ok())
        .ok_or(InjectError::InvalidBookmark)?;
    if parts.next().is_some() {
        return Err(InjectError::InvalidBookmark);
    }
    Ok((objset, object, level, blkid))
}

/// Parses a delay specification `latency:lanes` (milliseconds and concurrent lanes `>= 1`).
pub fn parse_delay_spec(s: &str) -> Result<(u64, u32), InjectError> {
    let (lat_s, lanes_s) = s.split_once(':').ok_or(InjectError::InvalidDelay)?;
    let latency_ms: u64 = lat_s.parse().map_err(|_| InjectError::InvalidDelay)?;
    let lanes: u32 = lanes_s.parse().map_err(|_| InjectError::InvalidDelay)?;
    if lanes == 0 {
        return Err(InjectError::InvalidDelay);
    }
    Ok((latency_ms, lanes))
}

/// Parses an inclusive logical range `start,end`.
pub fn parse_range_spec(s: &str) -> Result<(u64, u64), InjectError> {
    let (start_s, end_s) = s.split_once(',').ok_or(InjectError::InvalidRange)?;
    let start: u64 = start_s.parse().map_err(|_| InjectError::InvalidRange)?;
    let end: u64 = end_s.parse().map_err(|_| InjectError::InvalidRange)?;
    if start > end {
        return Err(InjectError::InvalidRange);
    }
    Ok((start, end))
}

/// Formats fixed-point PPM back to an OpenZFS percentage string (e.g. `500_000` -> `"50.0000%"`).
pub fn format_freq_ppm(ppm: u32) -> String {
    let whole = ppm / 10_000;
    let frac = ppm % 10_000;
    let mut out = whole.to_string();
    if frac != 0 {
        out.push('.');
        let d0 = frac / 1000;
        let d1 = (frac / 100) % 10;
        let d2 = (frac / 10) % 10;
        let d3 = frac % 10;
        out.push((b'0' + d0 as u8) as char);
        out.push((b'0' + d1 as u8) as char);
        out.push((b'0' + d2 as u8) as char);
        out.push((b'0' + d3 as u8) as char);
    }
    out.push('%');
    out
}

/// Pure-safe bounded ZIO fault-injection engine.
#[derive(Debug)]
pub struct FaultEngine {
    next_id: u64,
    rules: Vec<InjectRule>,
}

impl Default for FaultEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl FaultEngine {
    /// Creates an empty fault-injection engine.
    pub const fn new() -> Self {
        Self {
            next_id: 1,
            rules: Vec::new(),
        }
    }

    /// Number of active rules.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// True if no rules are registered.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Returns a slice of all active rules in registration order.
    pub fn list(&self) -> &[InjectRule] {
        &self.rules
    }

    /// Looks up a rule by ID.
    pub fn get(&self, id: u64) -> Option<&InjectRule> {
        self.rules.iter().find(|r| r.id == id)
    }

    /// Validates and registers `rule`, assigning a unique non-zero ID.
    pub fn add_rule(&mut self, mut rule: InjectRule) -> Result<u64, InjectError> {
        if self.rules.len() >= MAX_INJECT_RULES {
            return Err(InjectError::TableFull);
        }
        if rule.target.pool().is_empty() {
            return Err(InjectError::InvalidArgument("pool name must not be empty"));
        }
        let (range, dva_mask, lanes) = match &rule.target {
            TargetKind::Data {
                range, dva_mask, ..
            } => (*range, *dva_mask, None),
            TargetKind::Dnode { dva_mask, .. } => (None, *dva_mask, None),
            TargetKind::Delay { lanes, .. } => (None, 0, Some(*lanes)),
            TargetKind::ReadyDelay { range, .. } => (*range, 0, None),
            _ => (None, 0, None),
        };
        validate_rule_bounds(rule.freq_ppm, range, dva_mask, lanes)?;
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or(InjectError::TableFull)?;
        rule.id = id;
        rule.hits = 0;
        rule.active = true;
        self.rules.push(rule);
        Ok(id)
    }

    /// Cancels and removes the active rule with `id`.
    pub fn cancel(&mut self, id: u64) -> Result<InjectRule, InjectError> {
        let Some(pos) = self.rules.iter().position(|r| r.id == id) else {
            return Err(InjectError::NotFound(id));
        };
        Ok(self.rules.remove(pos))
    }

    /// Cancels all active rules, returning how many were removed.
    pub fn cancel_all(&mut self) -> usize {
        let n = self.rules.len();
        self.rules.clear();
        n
    }

    fn rule_matches(rule: &InjectRule, req: &InjectRequest<'_>) -> bool {
        if !rule.active || !rule.io_type.matches(req.io_type) {
            return false;
        }
        if rule.target.pool() != req.pool {
            return false;
        }
        let dev_match = |guid: u64, name: &str| {
            (guid != 0 && guid == req.vdev_guid)
                || (!name.is_empty() && name == req.device_name)
                || (guid == 0 && name.is_empty())
        };
        let dva_match =
            |mask: u8| mask == 0 || (req.dva_index < 3 && (mask & (1u8 << req.dva_index)) != 0);
        let range_match = |range: Option<(u64, u64)>| match range {
            None => true,
            Some((start, end)) => req.blkid >= start && req.blkid <= end,
        };
        match &rule.target {
            TargetKind::Device {
                vdev_guid,
                device_name,
                label,
                ..
            } => {
                dev_match(*vdev_guid, device_name)
                    && label_offset_in_region(*label, req.vdev_offset, req.vdev_size)
            }
            TargetKind::Data {
                object_path,
                objset,
                object,
                level,
                range,
                dva_mask,
                ..
            } => {
                !req.is_dnode
                    && (*level == req.level)
                    && dva_match(*dva_mask)
                    && range_match(*range)
                    && ((*objset == 0 && *object == 0 && object_path == req.object_path)
                        || (*objset == req.objset && *object == req.object))
            }
            TargetKind::Dnode {
                object_path,
                objset,
                object,
                level,
                dva_mask,
                ..
            } => {
                req.is_dnode
                    && (*level == req.level)
                    && dva_match(*dva_mask)
                    && ((*objset == 0 && *object == 0 && object_path == req.object_path)
                        || (*objset == req.objset && *object == req.object))
            }
            TargetKind::Bookmark {
                objset,
                object,
                level,
                blkid,
                ..
            } => {
                req.objset == *objset
                    && req.object == *object
                    && req.level == *level
                    && req.blkid == *blkid
            }
            TargetKind::Mos { mos_type, .. } => req
                .mos_type
                .is_some_and(|m| *mos_type == MosType::Mos || m == *mos_type),
            TargetKind::DeviceAction {
                vdev_guid,
                device_name,
                ..
            }
            | TargetKind::Delay {
                vdev_guid,
                device_name,
                ..
            } => dev_match(*vdev_guid, device_name),
            TargetKind::ReadyDelay {
                object_path,
                range,
                level,
                ..
            } => {
                *level == req.level
                    && range_match(*range)
                    && (object_path.is_empty() || object_path == req.object_path)
            }
            TargetKind::Panic { .. } | TargetKind::PoolDelay { .. } => true,
            TargetKind::IgnoreWrites { .. } => matches!(req.io_type, ZioType::Write),
        }
    }

    /// Evaluates `req` against active rules in registration order.
    pub fn evaluate(&mut self, req: &InjectRequest<'_>) -> InjectDecision {
        for rule in &mut self.rules {
            if !Self::rule_matches(rule, req) {
                continue;
            }
            if !match_freq_ppm(rule.freq_ppm, req.entropy) {
                continue;
            }
            rule.hits = rule.hits.saturating_add(1);
            return match &rule.target {
                TargetKind::Device { failfast, .. } => match rule.error {
                    FaultErrno::Corrupt => InjectDecision::Corrupt {
                        rule_id: rule.id,
                        bit_offset: req.entropy,
                    },
                    FaultErrno::Noop => InjectDecision::Noop { rule_id: rule.id },
                    errno => InjectDecision::Error {
                        rule_id: rule.id,
                        errno,
                        failfast: *failfast,
                    },
                },
                TargetKind::Data { .. }
                | TargetKind::Dnode { .. }
                | TargetKind::Bookmark { .. }
                | TargetKind::Mos { .. } => InjectDecision::Error {
                    rule_id: rule.id,
                    errno: rule.error,
                    failfast: false,
                },
                TargetKind::DeviceAction {
                    action, delay_secs, ..
                } => InjectDecision::Action {
                    rule_id: rule.id,
                    action: *action,
                    delay_secs: *delay_secs,
                },
                TargetKind::Delay {
                    latency_ms, lanes, ..
                } => InjectDecision::Delay {
                    rule_id: rule.id,
                    latency_ms: *latency_ms,
                    lanes: *lanes,
                },
                TargetKind::ReadyDelay { delay_ms, .. } => InjectDecision::Delay {
                    rule_id: rule.id,
                    latency_ms: *delay_ms,
                    lanes: 1,
                },
                TargetKind::Panic { .. } => InjectDecision::Panic { rule_id: rule.id },
                TargetKind::PoolDelay { seconds, .. } => InjectDecision::Delay {
                    rule_id: rule.id,
                    latency_ms: seconds.saturating_mul(1000),
                    lanes: 1,
                },
                TargetKind::IgnoreWrites { .. } => InjectDecision::IgnoreWrite { rule_id: rule.id },
            };
        }
        InjectDecision::None
    }

    /// Evaluates `req` and, if a `Corrupt` decision fires on a non-empty `buf`,
    /// flips one deterministic bit and returns the matching rule ID.
    pub fn apply_corruption(&mut self, req: &InjectRequest<'_>, buf: &mut [u8]) -> Option<u64> {
        if buf.is_empty() {
            return None;
        }
        if let InjectDecision::Corrupt {
            rule_id,
            bit_offset,
        } = self.evaluate(req)
        {
            let byte_idx = (bit_offset as usize / 8) % buf.len();
            let bit = (bit_offset & 7) as u8;
            buf[byte_idx] ^= 1u8 << bit;
            return Some(rule_id);
        }
        None
    }
}
