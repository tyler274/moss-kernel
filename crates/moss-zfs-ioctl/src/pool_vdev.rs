//! OpenZFS `2.4.5` pool and vdev ioctl constants, typed request payloads,
//! and a bounded pure-safe nvlist key-value codec for `/dev/zfs`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::{
    IoctlError, ZFS_IOC_BASE, ZFS_MAX_NAME_LEN, push_str, take_bool, take_str, take_u8, take_u16,
    take_u32, take_u64, validate_zfs_name,
};

/// OpenZFS `ZFS_IOC_VDEV_ADD` (`0x5A0B`).
pub const ZFS_IOC_VDEV_ADD: u32 = ZFS_IOC_BASE + 0x0B;
/// OpenZFS `ZFS_IOC_VDEV_REMOVE` (`0x5A0C`).
pub const ZFS_IOC_VDEV_REMOVE: u32 = ZFS_IOC_BASE + 0x0C;
/// OpenZFS `ZFS_IOC_VDEV_SET_STATE` (`0x5A0D`; online, offline, fault, degrade).
pub const ZFS_IOC_VDEV_SET_STATE: u32 = ZFS_IOC_BASE + 0x0D;
/// OpenZFS `ZFS_IOC_VDEV_ATTACH` (`0x5A0E`; attach or replace when `replacing == true`).
pub const ZFS_IOC_VDEV_ATTACH: u32 = ZFS_IOC_BASE + 0x0E;
/// OpenZFS `ZFS_IOC_VDEV_DETACH` (`0x5A0F`).
pub const ZFS_IOC_VDEV_DETACH: u32 = ZFS_IOC_BASE + 0x0F;
/// OpenZFS `ZFS_IOC_CLEAR` (`0x5A21`; `zpool clear`).
pub const ZFS_IOC_CLEAR: u32 = ZFS_IOC_BASE + 0x21;
/// OpenZFS `ZFS_IOC_VDEV_SPLIT` (`0x5A34`).
pub const ZFS_IOC_VDEV_SPLIT: u32 = ZFS_IOC_BASE + 0x34;
/// OpenZFS `ZFS_IOC_POOL_REGUID` (`0x5A3C`).
pub const ZFS_IOC_POOL_REGUID: u32 = ZFS_IOC_BASE + 0x3C;
/// OpenZFS `ZFS_IOC_POOL_CHECKPOINT` (`0x5A4D`).
pub const ZFS_IOC_POOL_CHECKPOINT: u32 = ZFS_IOC_BASE + 0x4D;
/// OpenZFS `ZFS_IOC_POOL_DISCARD_CHECKPOINT` (`0x5A4E`).
pub const ZFS_IOC_POOL_DISCARD_CHECKPOINT: u32 = ZFS_IOC_BASE + 0x4E;

/// OpenZFS `ZFS_ONLINE_CHECKREMOVE` flag for `ZFS_IOC_VDEV_SET_STATE`.
pub const ZFS_ONLINE_CHECKREMOVE: u64 = 0x1;
/// OpenZFS `ZFS_ONLINE_UNSPARE` flag for `ZFS_IOC_VDEV_SET_STATE`.
pub const ZFS_ONLINE_UNSPARE: u64 = 0x2;
/// OpenZFS `ZFS_ONLINE_FORCEFAULT` flag for `ZFS_IOC_VDEV_SET_STATE`.
pub const ZFS_ONLINE_FORCEFAULT: u64 = 0x4;
/// OpenZFS `ZFS_ONLINE_EXPAND` flag for `ZFS_IOC_VDEV_SET_STATE`.
pub const ZFS_ONLINE_EXPAND: u64 = 0x8;
/// OpenZFS `ZFS_ONLINE_SPARE` flag for `ZFS_IOC_VDEV_SET_STATE`.
pub const ZFS_ONLINE_SPARE: u64 = 0x10;
/// Bitmask of all valid `ZFS_ONLINE_*` flags in OpenZFS `2.4.5`.
pub const ZFS_ONLINE_ALL_MASK: u64 = ZFS_ONLINE_CHECKREMOVE
    | ZFS_ONLINE_UNSPARE
    | ZFS_ONLINE_FORCEFAULT
    | ZFS_ONLINE_EXPAND
    | ZFS_ONLINE_SPARE;

/// OpenZFS `ZFS_OFFLINE_TEMPORARY` flag for `ZFS_IOC_VDEV_SET_STATE`.
pub const ZFS_OFFLINE_TEMPORARY: u64 = 0x1;

/// OpenZFS `ZFS_IMPORT_NORMAL` flag for `ZFS_IOC_POOL_IMPORT`.
pub const ZFS_IMPORT_NORMAL: u64 = 0x0;
/// OpenZFS `ZFS_IMPORT_VERBATIM` flag for `ZFS_IOC_POOL_IMPORT`.
pub const ZFS_IMPORT_VERBATIM: u64 = 0x1;
/// OpenZFS `ZFS_IMPORT_ANY_HOST` flag for `ZFS_IOC_POOL_IMPORT`.
pub const ZFS_IMPORT_ANY_HOST: u64 = 0x2;
/// OpenZFS `ZFS_IMPORT_MISSING_LOG` flag for `ZFS_IOC_POOL_IMPORT`.
pub const ZFS_IMPORT_MISSING_LOG: u64 = 0x4;

/// OpenZFS `ZPOOL_CONFIG_VDEV_TREE` nvlist key.
pub const ZPOOL_CONFIG_VDEV_TREE: &str = "vdev_tree";
/// OpenZFS `ZPOOL_CONFIG_TYPE` nvlist key.
pub const ZPOOL_CONFIG_TYPE: &str = "type";
/// OpenZFS `ZPOOL_CONFIG_CHILDREN` nvlist key.
pub const ZPOOL_CONFIG_CHILDREN: &str = "children";
/// OpenZFS `ZPOOL_CONFIG_GUID` nvlist key.
pub const ZPOOL_CONFIG_GUID: &str = "guid";
/// OpenZFS `ZPOOL_CONFIG_PATH` nvlist key.
pub const ZPOOL_CONFIG_PATH: &str = "path";
/// OpenZFS `ZPOOL_CONFIG_ASHIFT` nvlist key.
pub const ZPOOL_CONFIG_ASHIFT: &str = "ashift";
/// OpenZFS `ZPOOL_CONFIG_ASIZE` nvlist key.
pub const ZPOOL_CONFIG_ASIZE: &str = "asize";

/// Maximum leaf vdevs permitted inside one `VdevSpec` tree.
pub const MAX_VDEV_TREE_LEAVES: usize = 64;
/// Maximum vdevs permitted in a single `VdevAddReq` or `VdevSplitReq`.
pub const MAX_VDEV_BATCH: usize = 64;
/// Maximum entries permitted in one bounded nvlist envelope.
pub const MAX_NVLIST_ENTRIES: usize = 64;
/// Maximum length of a `Uint64Array` nvlist value.
pub const MAX_NVLIST_U64_ARRAY: usize = 64;
/// Wire magic for bounded little-endian nvlist codec (`"NVL1"`).
pub const NVLIST_WIRE_MAGIC: u32 = 0x314C_564E;

/// OpenZFS `2.4.5` `vdev_state_t` (`include/sys/fs/zfs.h`).
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VdevState {
    /// `VDEV_STATE_UNKNOWN` (`0`).
    Unknown = 0,
    /// `VDEV_STATE_CLOSED` (`1`).
    Closed = 1,
    /// `VDEV_STATE_OFFLINE` (`2`).
    Offline = 2,
    /// `VDEV_STATE_REMOVED` (`3`).
    Removed = 3,
    /// `VDEV_STATE_CANT_OPEN` (`4`).
    CantOpen = 4,
    /// `VDEV_STATE_FAULTED` (`5`).
    Faulted = 5,
    /// `VDEV_STATE_DEGRADED` (`6`).
    Degraded = 6,
    /// `VDEV_STATE_HEALTHY` (`7`; alias `VDEV_STATE_ONLINE`).
    Healthy = 7,
}

impl VdevState {
    /// OpenZFS `VDEV_STATE_ONLINE` alias for [`VdevState::Healthy`].
    pub const ONLINE: Self = Self::Healthy;

    /// Decodes a raw `u32` into [`VdevState`], failing closed on unknown values.
    pub const fn from_raw(raw: u32) -> Result<Self, IoctlError> {
        match raw {
            0 => Ok(Self::Unknown),
            1 => Ok(Self::Closed),
            2 => Ok(Self::Offline),
            3 => Ok(Self::Removed),
            4 => Ok(Self::CantOpen),
            5 => Ok(Self::Faulted),
            6 => Ok(Self::Degraded),
            7 => Ok(Self::Healthy),
            _ => Err(IoctlError::InvalidStatus),
        }
    }

    /// Returns the numeric OpenZFS `vdev_state_t` value.
    pub const fn to_raw(self) -> u32 {
        self as u32
    }
}

/// OpenZFS `2.4.5` `vdev_aux_t` (`include/sys/fs/zfs.h`).
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VdevAux {
    /// `VDEV_AUX_NONE` (`0`).
    None = 0,
    /// `VDEV_AUX_OPEN_FAILED` (`1`).
    OpenFailed = 1,
    /// `VDEV_AUX_CORRUPT_DATA` (`2`).
    CorruptData = 2,
    /// `VDEV_AUX_NO_REPLICAS` (`3`).
    NoReplicas = 3,
    /// `VDEV_AUX_BAD_GUID_SUM` (`4`).
    BadGuidSum = 4,
    /// `VDEV_AUX_TOO_SMALL` (`5`).
    TooSmall = 5,
    /// `VDEV_AUX_BAD_LABEL` (`6`).
    BadLabel = 6,
    /// `VDEV_AUX_VERSION_NEWER` (`7`).
    VersionNewer = 7,
    /// `VDEV_AUX_VERSION_OLDER` (`8`).
    VersionOlder = 8,
    /// `VDEV_AUX_UNSUP_FEAT` (`9`).
    UnsupFeat = 9,
    /// `VDEV_AUX_SPARED` (`10`).
    Spared = 10,
    /// `VDEV_AUX_ERR_EXCEEDED` (`11`).
    ErrExceeded = 11,
    /// `VDEV_AUX_IO_FAILURE` (`12`).
    IoFailure = 12,
    /// `VDEV_AUX_BAD_LOG` (`13`).
    BadLog = 13,
    /// `VDEV_AUX_EXTERNAL` (`14`).
    External = 14,
    /// `VDEV_AUX_SPLIT_POOL` (`15`).
    SplitPool = 15,
    /// `VDEV_AUX_BAD_ASHIFT` (`16`).
    BadAshift = 16,
    /// `VDEV_AUX_EXTERNAL_PERSIST` (`17`).
    ExternalPersist = 17,
    /// `VDEV_AUX_ACTIVE` (`18`).
    Active = 18,
    /// `VDEV_AUX_CHILDREN_OFFLINE` (`19`).
    ChildrenOffline = 19,
    /// `VDEV_AUX_ASHIFT_TOO_BIG` (`20`).
    AshiftTooBig = 20,
}

impl VdevAux {
    /// Decodes a raw `u32` into [`VdevAux`], failing closed on unknown values.
    pub const fn from_raw(raw: u32) -> Result<Self, IoctlError> {
        match raw {
            0 => Ok(Self::None),
            1 => Ok(Self::OpenFailed),
            2 => Ok(Self::CorruptData),
            3 => Ok(Self::NoReplicas),
            4 => Ok(Self::BadGuidSum),
            5 => Ok(Self::TooSmall),
            6 => Ok(Self::BadLabel),
            7 => Ok(Self::VersionNewer),
            8 => Ok(Self::VersionOlder),
            9 => Ok(Self::UnsupFeat),
            10 => Ok(Self::Spared),
            11 => Ok(Self::ErrExceeded),
            12 => Ok(Self::IoFailure),
            13 => Ok(Self::BadLog),
            14 => Ok(Self::External),
            15 => Ok(Self::SplitPool),
            16 => Ok(Self::BadAshift),
            17 => Ok(Self::ExternalPersist),
            18 => Ok(Self::Active),
            19 => Ok(Self::ChildrenOffline),
            20 => Ok(Self::AshiftTooBig),
            _ => Err(IoctlError::InvalidStatus),
        }
    }
}

/// Top-level OpenZFS vdev allocation class.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VdevClass {
    /// Normal data vdev.
    Data = 0,
    /// Separate intent log (`log`).
    Log = 1,
    /// L2ARC read cache (`cache`).
    Cache = 2,
    /// Hot spare (`spare`).
    Spare = 3,
    /// Special allocation class (`special`).
    Special = 4,
    /// Deduplication table class (`dedup`).
    Dedup = 5,
}

impl VdevClass {
    /// Decodes a raw `u8` into [`VdevClass`], failing closed on unknown values.
    pub const fn from_raw(raw: u8) -> Result<Self, IoctlError> {
        match raw {
            0 => Ok(Self::Data),
            1 => Ok(Self::Log),
            2 => Ok(Self::Cache),
            3 => Ok(Self::Spare),
            4 => Ok(Self::Special),
            5 => Ok(Self::Dedup),
            _ => Err(IoctlError::InvalidStatus),
        }
    }
}

/// Topology kind of a vdev node.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VdevTopologyKind {
    /// Physical disk leaf (`disk`).
    Disk = 0,
    /// File-backed leaf (`file`).
    File = 1,
    /// Mirror interior vdev (`mirror`).
    Mirror = 2,
    /// RAID-Z interior vdev (`raidz`).
    Raidz = 3,
    /// dRAID interior vdev (`draid`).
    Draid = 4,
}

impl VdevTopologyKind {
    /// Decodes a raw `u8` into [`VdevTopologyKind`], failing closed on unknown values.
    pub const fn from_raw(raw: u8) -> Result<Self, IoctlError> {
        match raw {
            0 => Ok(Self::Disk),
            1 => Ok(Self::File),
            2 => Ok(Self::Mirror),
            3 => Ok(Self::Raidz),
            4 => Ok(Self::Draid),
            _ => Err(IoctlError::InvalidStatus),
        }
    }

    /// Returns the OpenZFS `VDEV_TYPE_*` string for this node kind.
    pub const fn as_openzfs_str(self) -> &'static str {
        match self {
            Self::Disk => "disk",
            Self::File => "file",
            Self::Mirror => "mirror",
            Self::Raidz => "raidz",
            Self::Draid => "draid",
        }
    }

    /// Returns `true` if this node kind represents a leaf device.
    pub const fn is_leaf(self) -> bool {
        matches!(self, Self::Disk | Self::File)
    }
}

/// Validated vdev specification used by `VdevAddReq` and `VdevAttachReq`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VdevSpec {
    /// Node topology kind (`disk`, `file`, `mirror`, `raidz`, `draid`).
    pub kind: VdevTopologyKind,
    /// Allocation class (`data`, `log`, `cache`, `spare`, `special`, `dedup`).
    pub class: VdevClass,
    /// Unique non-zero vdev GUID.
    pub guid: u64,
    /// Sector shift (`9..=16`).
    pub ashift: u8,
    /// Parity count (`0` for disk/file/mirror, `1..=3` for raidz/draid).
    pub nparity: u8,
    /// Device path for leaf vdevs (empty for interior vdevs).
    pub path: String,
    /// Child leaf specs for interior vdevs (empty for leaves).
    pub children: Vec<VdevSpec>,
}

impl VdevSpec {
    /// Validates this vdev tree, failing closed on invalid ashift, parity, paths,
    /// nesting depth (`> 1`), or zero/duplicate GUIDs.
    pub fn validate(&self) -> Result<(), IoctlError> {
        let mut seen = Vec::new();
        self.validate_inner(0, &mut seen)
    }

    fn validate_inner(&self, depth: u8, seen_guids: &mut Vec<u64>) -> Result<(), IoctlError> {
        if self.guid == 0 || seen_guids.contains(&self.guid) {
            return Err(IoctlError::InvalidStatus);
        }
        if seen_guids.len() >= MAX_VDEV_TREE_LEAVES {
            return Err(IoctlError::InvalidStatus);
        }
        seen_guids.push(self.guid);
        if !(9..=16).contains(&self.ashift) {
            return Err(IoctlError::InvalidStatus);
        }
        if self.kind.is_leaf() {
            validate_vdev_path(&self.path)?;
            if self.nparity != 0 || !self.children.is_empty() {
                return Err(IoctlError::InvalidStatus);
            }
            return Ok(());
        }
        // Interior vdev: keep depth strictly bounded (`root -> interior -> leaf`).
        if depth >= 1 || !self.path.is_empty() || self.children.is_empty() {
            return Err(IoctlError::InvalidStatus);
        }
        if self.children.len() > MAX_VDEV_TREE_LEAVES {
            return Err(IoctlError::InvalidStatus);
        }
        match self.kind {
            VdevTopologyKind::Mirror => {
                if self.nparity != 0 || self.children.len() < 2 {
                    return Err(IoctlError::InvalidStatus);
                }
            }
            VdevTopologyKind::Raidz => {
                if !(1..=3).contains(&self.nparity) || self.children.len() <= self.nparity as usize
                {
                    return Err(IoctlError::InvalidStatus);
                }
            }
            VdevTopologyKind::Draid => {
                if !(1..=3).contains(&self.nparity) || self.children.len() < 2 {
                    return Err(IoctlError::InvalidStatus);
                }
            }
            VdevTopologyKind::Disk | VdevTopologyKind::File => unreachable!(),
        }
        for child in &self.children {
            if !child.kind.is_leaf() {
                return Err(IoctlError::InvalidStatus);
            }
            child.validate_inner(depth + 1, seen_guids)?;
        }
        Ok(())
    }

    pub(crate) fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), IoctlError> {
        out.push(self.kind as u8);
        out.push(self.class as u8);
        out.extend_from_slice(&self.guid.to_le_bytes());
        out.push(self.ashift);
        out.push(self.nparity);
        push_str(out, &self.path)?;
        let count = u16::try_from(self.children.len()).map_err(|_| IoctlError::InvalidStatus)?;
        out.extend_from_slice(&count.to_le_bytes());
        for child in &self.children {
            child.encode_into(out)?;
        }
        Ok(())
    }

    pub(crate) fn decode_from(cursor: &mut &[u8], depth: u8) -> Result<Self, IoctlError> {
        if depth > 1 {
            return Err(IoctlError::InvalidStatus);
        }
        let kind = VdevTopologyKind::from_raw(take_u8(cursor)?)?;
        let class = VdevClass::from_raw(take_u8(cursor)?)?;
        let guid = take_u64(cursor)?;
        let ashift = take_u8(cursor)?;
        let nparity = take_u8(cursor)?;
        let path = take_str(cursor)?;
        let count = take_u16(cursor)? as usize;
        if count > MAX_VDEV_TREE_LEAVES {
            return Err(IoctlError::InvalidStatus);
        }
        let mut children = Vec::with_capacity(count);
        for _ in 0..count {
            children.push(Self::decode_from(cursor, depth + 1)?);
        }
        Ok(Self {
            kind,
            class,
            guid,
            ashift,
            nparity,
            path,
            children,
        })
    }
}

/// Validates a non-empty device path without NUL or ASCII control characters.
pub fn validate_vdev_path(path: &str) -> Result<(), IoctlError> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() >= ZFS_MAX_NAME_LEN {
        return Err(IoctlError::InvalidName);
    }
    if bytes.iter().any(|&b| b == 0 || b.is_ascii_control()) {
        return Err(IoctlError::InvalidName);
    }
    Ok(())
}

/// Validates `VdevSetStateReq` state transition and flag bits against OpenZFS `2.4.5`.
pub const fn validate_set_state_flags(
    state: VdevState,
    flags: u64,
    aux: VdevAux,
) -> Result<(), IoctlError> {
    match state {
        VdevState::Healthy => {
            if (flags & !ZFS_ONLINE_ALL_MASK) != 0 {
                return Err(IoctlError::InvalidStatus);
            }
            if !matches!(aux, VdevAux::None) {
                return Err(IoctlError::InvalidStatus);
            }
            Ok(())
        }
        VdevState::Offline => {
            if (flags & !ZFS_OFFLINE_TEMPORARY) != 0 {
                return Err(IoctlError::InvalidStatus);
            }
            if !matches!(aux, VdevAux::None) {
                return Err(IoctlError::InvalidStatus);
            }
            Ok(())
        }
        VdevState::Faulted => {
            if flags != 0 {
                return Err(IoctlError::InvalidStatus);
            }
            if !matches!(
                aux,
                VdevAux::ErrExceeded | VdevAux::External | VdevAux::ExternalPersist
            ) {
                return Err(IoctlError::InvalidStatus);
            }
            Ok(())
        }
        VdevState::Degraded => {
            if flags != 0 || !matches!(aux, VdevAux::ErrExceeded | VdevAux::External) {
                return Err(IoctlError::InvalidStatus);
            }
            Ok(())
        }
        _ => Err(IoctlError::InvalidStatus),
    }
}

/// Request payload for `ZFS_IOC_VDEV_ADD`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VdevAddReq {
    /// Target pool name.
    pub pool_name: String,
    /// Top-level vdevs to add (`1..=64`).
    pub vdevs: Vec<VdevSpec>,
    /// Force addition (`-f`).
    pub force: bool,
}

/// Request payload for `ZFS_IOC_VDEV_REMOVE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VdevRemoveReq {
    /// Target pool name.
    pub pool_name: String,
    /// Target top-level or auxiliary vdev GUID (non-zero).
    pub vdev_guid: u64,
    /// Cancel an active removal (`zpool remove -c`).
    pub cancel: bool,
}

/// Request payload for `ZFS_IOC_VDEV_SET_STATE` (`online`, `offline`, `fault`, `degrade`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VdevSetStateReq {
    /// Target pool name.
    pub pool_name: String,
    /// Target vdev GUID (non-zero).
    pub vdev_guid: u64,
    /// Desired target state (`Healthy`/`ONLINE`, `Offline`, `Faulted`, `Degraded`).
    pub state: VdevState,
    /// OpenZFS `ZFS_ONLINE_*` or `ZFS_OFFLINE_*` bitmask.
    pub flags: u64,
    /// Auxiliary reason (`VdevAux`).
    pub aux: VdevAux,
}

/// Request payload for `ZFS_IOC_VDEV_ATTACH` (and `replace` when `replacing == true`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VdevAttachReq {
    /// Target pool name.
    pub pool_name: String,
    /// Existing vdev GUID to attach to or replace (non-zero).
    pub existing_guid: u64,
    /// New leaf vdev specification.
    pub new_vdev: VdevSpec,
    /// `true` for `zpool replace`, `false` for `zpool attach`.
    pub replacing: bool,
    /// Sequential resilver/rebuild (`zpool attach -s` / `replace -s`).
    pub rebuild: bool,
}

/// Request payload for `ZFS_IOC_VDEV_DETACH`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VdevDetachReq {
    /// Target pool name.
    pub pool_name: String,
    /// Child leaf vdev GUID to detach (non-zero).
    pub vdev_guid: u64,
}

/// Request payload for `ZFS_IOC_CLEAR` (`zpool clear`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolClearReq {
    /// Target pool name.
    pub pool_name: String,
    /// Optional target vdev GUID (`0` clears errors on the whole pool).
    pub vdev_guid: u64,
    /// OpenZFS rewind policy (`0` = default / normal).
    pub rewind_policy: u32,
}

/// Request payload for `ZFS_IOC_VDEV_SPLIT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VdevSplitReq {
    /// Source pool name.
    pub pool_name: String,
    /// Destination split pool name (must differ from `pool_name`).
    pub new_pool_name: String,
    /// Optional explicit GUID for the split pool (`0` = auto).
    pub new_pool_guid: u64,
    /// Leaf mirror member GUIDs to split off (`1..=64`, unique, non-zero).
    pub member_guids: Vec<u64>,
    /// Optional alternate root (`-R altroot`; empty for none).
    pub altroot: String,
    /// Import the newly split pool immediately.
    pub import_new: bool,
    /// Dry-run (`-n`).
    pub dry_run: bool,
}

/// Request payload for `ZFS_IOC_POOL_REGUID`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolReguidReq {
    /// Target pool name.
    pub pool_name: String,
    /// Requested new pool GUID (`0` = generate CSPRNG GUID in kernel).
    pub new_guid: u64,
}

/// Request payload for `ZFS_IOC_POOL_CHECKPOINT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolCheckpointReq {
    /// Target pool name.
    pub pool_name: String,
}

/// Request payload for `ZFS_IOC_POOL_DISCARD_CHECKPOINT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolDiscardCheckpointReq {
    /// Target pool name.
    pub pool_name: String,
}

impl VdevAddReq {
    /// Validates pool name and vdev list (non-empty, `<= 64`, unique GUIDs across the batch).
    pub fn validate(&self) -> Result<(), IoctlError> {
        validate_zfs_name(&self.pool_name)?;
        if self.vdevs.is_empty() || self.vdevs.len() > MAX_VDEV_BATCH {
            return Err(IoctlError::InvalidStatus);
        }
        let mut seen = Vec::new();
        for v in &self.vdevs {
            v.validate_inner(0, &mut seen)?;
        }
        Ok(())
    }

    pub(crate) fn encode_payload(&self, out: &mut Vec<u8>) -> Result<(), IoctlError> {
        self.validate()?;
        push_str(out, &self.pool_name)?;
        out.push(u8::from(self.force));
        out.extend_from_slice(&(self.vdevs.len() as u16).to_le_bytes());
        for v in &self.vdevs {
            v.encode_into(out)?;
        }
        Ok(())
    }

    pub(crate) fn decode_payload(cursor: &mut &[u8]) -> Result<Self, IoctlError> {
        let pool_name = take_str(cursor)?;
        let force = take_bool(cursor)?;
        let count = take_u16(cursor)? as usize;
        if count == 0 || count > MAX_VDEV_BATCH {
            return Err(IoctlError::InvalidStatus);
        }
        let mut vdevs = Vec::with_capacity(count);
        for _ in 0..count {
            vdevs.push(VdevSpec::decode_from(cursor, 0)?);
        }
        let req = Self {
            pool_name,
            vdevs,
            force,
        };
        req.validate()?;
        Ok(req)
    }
}

impl VdevRemoveReq {
    /// Validates `VdevRemoveReq`.
    pub fn validate(&self) -> Result<(), IoctlError> {
        validate_zfs_name(&self.pool_name)?;
        if !self.cancel && self.vdev_guid == 0 {
            return Err(IoctlError::InvalidStatus);
        }
        Ok(())
    }

    pub(crate) fn encode_payload(&self, out: &mut Vec<u8>) -> Result<(), IoctlError> {
        self.validate()?;
        push_str(out, &self.pool_name)?;
        out.extend_from_slice(&self.vdev_guid.to_le_bytes());
        out.push(u8::from(self.cancel));
        Ok(())
    }

    pub(crate) fn decode_payload(cursor: &mut &[u8]) -> Result<Self, IoctlError> {
        let req = Self {
            pool_name: take_str(cursor)?,
            vdev_guid: take_u64(cursor)?,
            cancel: take_bool(cursor)?,
        };
        req.validate()?;
        Ok(req)
    }
}

impl VdevSetStateReq {
    /// Validates `VdevSetStateReq` including state-specific flag bits and `aux`.
    pub fn validate(&self) -> Result<(), IoctlError> {
        validate_zfs_name(&self.pool_name)?;
        if self.vdev_guid == 0 {
            return Err(IoctlError::InvalidStatus);
        }
        validate_set_state_flags(self.state, self.flags, self.aux)
    }

    pub(crate) fn encode_payload(&self, out: &mut Vec<u8>) -> Result<(), IoctlError> {
        self.validate()?;
        push_str(out, &self.pool_name)?;
        out.extend_from_slice(&self.vdev_guid.to_le_bytes());
        out.extend_from_slice(&self.state.to_raw().to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&(self.aux as u32).to_le_bytes());
        Ok(())
    }

    pub(crate) fn decode_payload(cursor: &mut &[u8]) -> Result<Self, IoctlError> {
        let req = Self {
            pool_name: take_str(cursor)?,
            vdev_guid: take_u64(cursor)?,
            state: VdevState::from_raw(take_u32(cursor)?)?,
            flags: take_u64(cursor)?,
            aux: VdevAux::from_raw(take_u32(cursor)?)?,
        };
        req.validate()?;
        Ok(req)
    }
}

impl VdevAttachReq {
    /// Validates `VdevAttachReq` (requires leaf `new_vdev` with GUID distinct from `existing_guid`).
    pub fn validate(&self) -> Result<(), IoctlError> {
        validate_zfs_name(&self.pool_name)?;
        if self.existing_guid == 0 || !self.new_vdev.kind.is_leaf() {
            return Err(IoctlError::InvalidStatus);
        }
        self.new_vdev.validate()?;
        if self.new_vdev.guid == self.existing_guid {
            return Err(IoctlError::InvalidStatus);
        }
        Ok(())
    }

    pub(crate) fn encode_payload(&self, out: &mut Vec<u8>) -> Result<(), IoctlError> {
        self.validate()?;
        push_str(out, &self.pool_name)?;
        out.extend_from_slice(&self.existing_guid.to_le_bytes());
        self.new_vdev.encode_into(out)?;
        out.push(u8::from(self.replacing));
        out.push(u8::from(self.rebuild));
        Ok(())
    }

    pub(crate) fn decode_payload(cursor: &mut &[u8]) -> Result<Self, IoctlError> {
        let req = Self {
            pool_name: take_str(cursor)?,
            existing_guid: take_u64(cursor)?,
            new_vdev: VdevSpec::decode_from(cursor, 0)?,
            replacing: take_bool(cursor)?,
            rebuild: take_bool(cursor)?,
        };
        req.validate()?;
        Ok(req)
    }
}

impl VdevDetachReq {
    /// Validates `VdevDetachReq`.
    pub fn validate(&self) -> Result<(), IoctlError> {
        validate_zfs_name(&self.pool_name)?;
        if self.vdev_guid == 0 {
            return Err(IoctlError::InvalidStatus);
        }
        Ok(())
    }

    pub(crate) fn encode_payload(&self, out: &mut Vec<u8>) -> Result<(), IoctlError> {
        self.validate()?;
        push_str(out, &self.pool_name)?;
        out.extend_from_slice(&self.vdev_guid.to_le_bytes());
        Ok(())
    }

    pub(crate) fn decode_payload(cursor: &mut &[u8]) -> Result<Self, IoctlError> {
        let req = Self {
            pool_name: take_str(cursor)?,
            vdev_guid: take_u64(cursor)?,
        };
        req.validate()?;
        Ok(req)
    }
}

impl PoolClearReq {
    /// Validates `PoolClearReq`.
    pub fn validate(&self) -> Result<(), IoctlError> {
        validate_zfs_name(&self.pool_name)
    }

    pub(crate) fn encode_payload(&self, out: &mut Vec<u8>) -> Result<(), IoctlError> {
        self.validate()?;
        push_str(out, &self.pool_name)?;
        out.extend_from_slice(&self.vdev_guid.to_le_bytes());
        out.extend_from_slice(&self.rewind_policy.to_le_bytes());
        Ok(())
    }

    pub(crate) fn decode_payload(cursor: &mut &[u8]) -> Result<Self, IoctlError> {
        let req = Self {
            pool_name: take_str(cursor)?,
            vdev_guid: take_u64(cursor)?,
            rewind_policy: take_u32(cursor)?,
        };
        req.validate()?;
        Ok(req)
    }
}

impl VdevSplitReq {
    /// Validates `VdevSplitReq`.
    pub fn validate(&self) -> Result<(), IoctlError> {
        validate_zfs_name(&self.pool_name)?;
        validate_zfs_name(&self.new_pool_name)?;
        if self.pool_name == self.new_pool_name {
            return Err(IoctlError::InvalidName);
        }
        if !self.altroot.is_empty() {
            validate_vdev_path(&self.altroot)?;
        }
        if self.member_guids.is_empty() || self.member_guids.len() > MAX_VDEV_BATCH {
            return Err(IoctlError::InvalidStatus);
        }
        for (idx, &g) in self.member_guids.iter().enumerate() {
            if g == 0 || self.member_guids[..idx].contains(&g) {
                return Err(IoctlError::InvalidStatus);
            }
        }
        Ok(())
    }

    pub(crate) fn encode_payload(&self, out: &mut Vec<u8>) -> Result<(), IoctlError> {
        self.validate()?;
        push_str(out, &self.pool_name)?;
        push_str(out, &self.new_pool_name)?;
        out.extend_from_slice(&self.new_pool_guid.to_le_bytes());
        out.extend_from_slice(&(self.member_guids.len() as u16).to_le_bytes());
        for &g in &self.member_guids {
            out.extend_from_slice(&g.to_le_bytes());
        }
        push_str(out, &self.altroot)?;
        out.push(u8::from(self.import_new));
        out.push(u8::from(self.dry_run));
        Ok(())
    }

    pub(crate) fn decode_payload(cursor: &mut &[u8]) -> Result<Self, IoctlError> {
        let pool_name = take_str(cursor)?;
        let new_pool_name = take_str(cursor)?;
        let new_pool_guid = take_u64(cursor)?;
        let count = take_u16(cursor)? as usize;
        if count == 0 || count > MAX_VDEV_BATCH {
            return Err(IoctlError::InvalidStatus);
        }
        let mut member_guids = Vec::with_capacity(count);
        for _ in 0..count {
            member_guids.push(take_u64(cursor)?);
        }
        let altroot = take_str(cursor)?;
        let import_new = take_bool(cursor)?;
        let dry_run = take_bool(cursor)?;
        let req = Self {
            pool_name,
            new_pool_name,
            new_pool_guid,
            member_guids,
            altroot,
            import_new,
            dry_run,
        };
        req.validate()?;
        Ok(req)
    }
}

impl PoolReguidReq {
    /// Validates `PoolReguidReq`.
    pub fn validate(&self) -> Result<(), IoctlError> {
        validate_zfs_name(&self.pool_name)
    }

    pub(crate) fn encode_payload(&self, out: &mut Vec<u8>) -> Result<(), IoctlError> {
        self.validate()?;
        push_str(out, &self.pool_name)?;
        out.extend_from_slice(&self.new_guid.to_le_bytes());
        Ok(())
    }

    pub(crate) fn decode_payload(cursor: &mut &[u8]) -> Result<Self, IoctlError> {
        let req = Self {
            pool_name: take_str(cursor)?,
            new_guid: take_u64(cursor)?,
        };
        req.validate()?;
        Ok(req)
    }
}

impl PoolCheckpointReq {
    /// Validates `PoolCheckpointReq`.
    pub fn validate(&self) -> Result<(), IoctlError> {
        validate_zfs_name(&self.pool_name)
    }
}

impl PoolDiscardCheckpointReq {
    /// Validates `PoolDiscardCheckpointReq`.
    pub fn validate(&self) -> Result<(), IoctlError> {
        validate_zfs_name(&self.pool_name)
    }
}

/// Bounded nvlist value subset for pure-safe `/dev/zfs` config envelopes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NvValue {
    /// Boolean flag (`tag = 1`).
    Boolean(bool),
    /// Unsigned 64-bit integer (`tag = 2`).
    Uint64(u64),
    /// UTF-8 string (`tag = 3`).
    String(String),
    /// Bounded `u64` array (`tag = 4`, `<= MAX_NVLIST_U64_ARRAY`).
    Uint64Array(Vec<u64>),
}

/// Key-value pair in a bounded little-endian nvlist envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NvPair {
    /// Non-empty key name (`< 256` bytes, no NUL/control bytes).
    pub key: String,
    /// Typed value.
    pub value: NvValue,
}

/// Encodes a bounded slice of [`NvPair`] entries with fail-closed framing.
/// Rejects empty/invalid keys, duplicate keys, or oversized lists/arrays.
pub fn encode_nvlist_le(pairs: &[NvPair]) -> Result<Vec<u8>, IoctlError> {
    if pairs.len() > MAX_NVLIST_ENTRIES {
        return Err(IoctlError::InvalidStatus);
    }
    let mut out = Vec::new();
    out.extend_from_slice(&NVLIST_WIRE_MAGIC.to_le_bytes());
    out.extend_from_slice(&(pairs.len() as u16).to_le_bytes());
    for (idx, pair) in pairs.iter().enumerate() {
        validate_vdev_path(&pair.key)?;
        if pairs[..idx].iter().any(|prev| prev.key == pair.key) {
            return Err(IoctlError::InvalidName);
        }
        push_str(&mut out, &pair.key)?;
        match &pair.value {
            NvValue::Boolean(b) => {
                out.push(1);
                out.push(u8::from(*b));
            }
            NvValue::Uint64(v) => {
                out.push(2);
                out.extend_from_slice(&v.to_le_bytes());
            }
            NvValue::String(s) => {
                if s.len() >= ZFS_MAX_NAME_LEN || s.bytes().any(|b| b == 0) {
                    return Err(IoctlError::InvalidName);
                }
                out.push(3);
                push_str(&mut out, s)?;
            }
            NvValue::Uint64Array(arr) => {
                if arr.len() > MAX_NVLIST_U64_ARRAY {
                    return Err(IoctlError::InvalidStatus);
                }
                out.push(4);
                out.extend_from_slice(&(arr.len() as u16).to_le_bytes());
                for &v in arr {
                    out.extend_from_slice(&v.to_le_bytes());
                }
            }
        }
    }
    Ok(out)
}

/// Parses and validates the 6-byte `NVL1` nvlist header (`magic` + entry `count`),
/// returning `(count, remaining_bytes)`.
pub fn decode_nvlist_header(buf: &[u8]) -> Result<(u16, &[u8]), IoctlError> {
    if buf.len() < 6 {
        return Err(IoctlError::Truncated);
    }
    let mut cursor = buf;
    let magic = take_u32(&mut cursor)?;
    if magic != NVLIST_WIRE_MAGIC {
        return Err(IoctlError::BadMagic(magic));
    }
    let count = take_u16(&mut cursor)?;
    if count as usize > MAX_NVLIST_ENTRIES {
        return Err(IoctlError::InvalidStatus);
    }
    Ok((count, cursor))
}

/// Decodes a bounded little-endian nvlist envelope, failing closed on bad magic,
/// truncation, trailing bytes, unknown tags, or duplicate/invalid keys.
pub fn decode_nvlist_le(buf: &[u8]) -> Result<Vec<NvPair>, IoctlError> {
    let (count_u16, mut cursor) = decode_nvlist_header(buf)?;
    let count = count_u16 as usize;
    let mut pairs = Vec::with_capacity(count);
    for _ in 0..count {
        let key = take_str(&mut cursor)?;
        validate_vdev_path(&key)?;
        if pairs.iter().any(|p: &NvPair| p.key == key) {
            return Err(IoctlError::InvalidName);
        }
        let value = match take_u8(&mut cursor)? {
            1 => NvValue::Boolean(take_bool(&mut cursor)?),
            2 => NvValue::Uint64(take_u64(&mut cursor)?),
            3 => {
                let s = take_str(&mut cursor)?;
                if s.len() >= ZFS_MAX_NAME_LEN || s.bytes().any(|b| b == 0) {
                    return Err(IoctlError::InvalidName);
                }
                NvValue::String(s)
            }
            4 => {
                let n = take_u16(&mut cursor)? as usize;
                if n > MAX_NVLIST_U64_ARRAY {
                    return Err(IoctlError::InvalidStatus);
                }
                let mut arr = Vec::with_capacity(n);
                for _ in 0..n {
                    arr.push(take_u64(&mut cursor)?);
                }
                NvValue::Uint64Array(arr)
            }
            _ => return Err(IoctlError::InvalidStatus),
        };
        pairs.push(NvPair { key, value });
    }
    if !cursor.is_empty() {
        return Err(IoctlError::TrailingBytes);
    }
    Ok(pairs)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::{ZfsIoctlCmd, ZfsIoctlRequest};

    fn leaf(guid: u64, path: &str) -> VdevSpec {
        VdevSpec {
            kind: VdevTopologyKind::Disk,
            class: VdevClass::Data,
            guid,
            ashift: 12,
            nparity: 0,
            path: String::from(path),
            children: Vec::new(),
        }
    }

    fn roundtrip(req: ZfsIoctlRequest) {
        let cmd = req.cmd();
        let wire = req.encode(77, 0).expect("encode");
        let (hdr, dec) = ZfsIoctlRequest::decode(&wire).expect("decode");
        assert_eq!(hdr.cmd, cmd);
        assert_eq!(hdr.seq, 77);
        assert_eq!(dec, req);
        assert_eq!(
            ZfsIoctlRequest::decode(&wire[..wire.len() - 1]),
            Err(IoctlError::Truncated)
        );
        let mut trailing = wire.clone();
        trailing.push(0);
        assert_eq!(
            ZfsIoctlRequest::decode(&trailing),
            Err(IoctlError::TrailingBytes)
        );
    }

    #[test]
    fn openzfs_245_ioctl_numbers_match_header() {
        assert_eq!(ZFS_IOC_VDEV_ADD, 0x5A0B);
        assert_eq!(ZFS_IOC_VDEV_REMOVE, 0x5A0C);
        assert_eq!(ZFS_IOC_VDEV_SET_STATE, 0x5A0D);
        assert_eq!(ZFS_IOC_VDEV_ATTACH, 0x5A0E);
        assert_eq!(ZFS_IOC_VDEV_DETACH, 0x5A0F);
        assert_eq!(ZFS_IOC_CLEAR, 0x5A21);
        assert_eq!(ZFS_IOC_VDEV_SPLIT, 0x5A34);
        assert_eq!(ZFS_IOC_POOL_REGUID, 0x5A3C);
        assert_eq!(ZFS_IOC_POOL_CHECKPOINT, 0x5A4D);
        assert_eq!(ZFS_IOC_POOL_DISCARD_CHECKPOINT, 0x5A4E);
        for raw in [
            0x5A0B, 0x5A0C, 0x5A0D, 0x5A0E, 0x5A0F, 0x5A21, 0x5A34, 0x5A3C, 0x5A4D, 0x5A4E,
        ] {
            let cmd = ZfsIoctlCmd::from_raw(raw).expect("known cmd");
            assert_eq!(cmd.to_raw(), raw);
        }
    }

    #[test]
    fn roundtrips_all_ten_new_pool_and_vdev_requests() {
        let mirror = VdevSpec {
            kind: VdevTopologyKind::Mirror,
            class: VdevClass::Data,
            guid: 100,
            ashift: 12,
            nparity: 0,
            path: String::new(),
            children: vec![leaf(101, "/dev/sda"), leaf(102, "/dev/sdb")],
        };
        roundtrip(ZfsIoctlRequest::VdevAdd(VdevAddReq {
            pool_name: String::from("tank"),
            vdevs: vec![mirror],
            force: false,
        }));
        roundtrip(ZfsIoctlRequest::VdevRemove(VdevRemoveReq {
            pool_name: String::from("tank"),
            vdev_guid: 101,
            cancel: false,
        }));
        roundtrip(ZfsIoctlRequest::VdevSetState(VdevSetStateReq {
            pool_name: String::from("tank"),
            vdev_guid: 101,
            state: VdevState::ONLINE,
            flags: ZFS_ONLINE_UNSPARE | ZFS_ONLINE_EXPAND,
            aux: VdevAux::None,
        }));
        roundtrip(ZfsIoctlRequest::VdevSetState(VdevSetStateReq {
            pool_name: String::from("tank"),
            vdev_guid: 102,
            state: VdevState::Offline,
            flags: ZFS_OFFLINE_TEMPORARY,
            aux: VdevAux::None,
        }));
        roundtrip(ZfsIoctlRequest::VdevAttach(VdevAttachReq {
            pool_name: String::from("tank"),
            existing_guid: 101,
            new_vdev: leaf(103, "/dev/sdc"),
            replacing: true,
            rebuild: true,
        }));
        roundtrip(ZfsIoctlRequest::VdevDetach(VdevDetachReq {
            pool_name: String::from("tank"),
            vdev_guid: 102,
        }));
        roundtrip(ZfsIoctlRequest::PoolClear(PoolClearReq {
            pool_name: String::from("tank"),
            vdev_guid: 0,
            rewind_policy: 0,
        }));
        roundtrip(ZfsIoctlRequest::VdevSplit(VdevSplitReq {
            pool_name: String::from("tank"),
            new_pool_name: String::from("tank2"),
            new_pool_guid: 0xDEAD_BEEF_CAFE_0001,
            member_guids: vec![102],
            altroot: String::from("/mnt/split"),
            import_new: true,
            dry_run: false,
        }));
        roundtrip(ZfsIoctlRequest::PoolReguid(PoolReguidReq {
            pool_name: String::from("tank"),
            new_guid: 0,
        }));
        roundtrip(ZfsIoctlRequest::PoolCheckpoint(PoolCheckpointReq {
            pool_name: String::from("tank"),
        }));
        roundtrip(ZfsIoctlRequest::PoolDiscardCheckpoint(
            PoolDiscardCheckpointReq {
                pool_name: String::from("tank"),
            },
        ));
    }

    #[test]
    fn rejects_invalid_vdev_specs_and_flags() {
        let bad_flag = VdevSetStateReq {
            pool_name: String::from("tank"),
            vdev_guid: 1,
            state: VdevState::Offline,
            flags: 0x80,
            aux: VdevAux::None,
        };
        assert_eq!(bad_flag.validate(), Err(IoctlError::InvalidStatus));

        let bad_fault = VdevSetStateReq {
            pool_name: String::from("tank"),
            vdev_guid: 1,
            state: VdevState::Faulted,
            flags: 0,
            aux: VdevAux::None,
        };
        assert_eq!(bad_fault.validate(), Err(IoctlError::InvalidStatus));

        let dup_guid = VdevAddReq {
            pool_name: String::from("tank"),
            vdevs: vec![leaf(7, "/dev/sda"), leaf(7, "/dev/sdb")],
            force: false,
        };
        assert_eq!(dup_guid.validate(), Err(IoctlError::InvalidStatus));

        let same_split = VdevSplitReq {
            pool_name: String::from("tank"),
            new_pool_name: String::from("tank"),
            new_pool_guid: 0,
            member_guids: vec![1],
            altroot: String::new(),
            import_new: false,
            dry_run: true,
        };
        assert_eq!(same_split.validate(), Err(IoctlError::InvalidName));

        let attach_same = VdevAttachReq {
            pool_name: String::from("tank"),
            existing_guid: 5,
            new_vdev: leaf(5, "/dev/sdb"),
            replacing: false,
            rebuild: false,
        };
        assert_eq!(attach_same.validate(), Err(IoctlError::InvalidStatus));
    }

    #[test]
    fn nvlist_codec_roundtrips_and_fails_closed() {
        let pairs = vec![
            NvPair {
                key: String::from(ZPOOL_CONFIG_TYPE),
                value: NvValue::String(String::from("mirror")),
            },
            NvPair {
                key: String::from(ZPOOL_CONFIG_GUID),
                value: NvValue::Uint64(0x1234_5678_9ABC_DEF0),
            },
            NvPair {
                key: String::from("readonly"),
                value: NvValue::Boolean(true),
            },
            NvPair {
                key: String::from(ZPOOL_CONFIG_CHILDREN),
                value: NvValue::Uint64Array(vec![11, 22, 33]),
            },
        ];
        let wire = encode_nvlist_le(&pairs).expect("encode nvlist");
        let dec = decode_nvlist_le(&wire).expect("decode nvlist");
        assert_eq!(dec, pairs);
        assert_eq!(
            decode_nvlist_le(&wire[..wire.len() - 1]),
            Err(IoctlError::Truncated)
        );
        let mut bad_magic = wire.clone();
        bad_magic[0] ^= 0xFF;
        assert!(matches!(
            decode_nvlist_le(&bad_magic),
            Err(IoctlError::BadMagic(_))
        ));
        let dup = vec![
            NvPair {
                key: String::from("guid"),
                value: NvValue::Uint64(1),
            },
            NvPair {
                key: String::from("guid"),
                value: NvValue::Uint64(2),
            },
        ];
        assert_eq!(encode_nvlist_le(&dup), Err(IoctlError::InvalidName));
    }
}
