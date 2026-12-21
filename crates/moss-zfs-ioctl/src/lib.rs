//! Pure-safe `#![no_std]` `/dev/zfs` ioctl and OpenZFS `DRR_*` send-stream ABI.
//!
//! Provides OpenZFS `ZFS_IOC_*` ABI constants, typed request/reply envelopes
//! with fail-closed serialization, zeroized key-load payloads, and `DRR_*`
//! stream validation (`drr`).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod drr;
pub mod pool_vdev;

pub use pool_vdev::{
    MAX_NVLIST_ENTRIES, MAX_NVLIST_U64_ARRAY, MAX_VDEV_BATCH, MAX_VDEV_TREE_LEAVES,
    NVLIST_WIRE_MAGIC, NvPair, NvValue, PoolCheckpointReq, PoolClearReq, PoolDiscardCheckpointReq,
    PoolReguidReq, VdevAddReq, VdevAttachReq, VdevAux, VdevClass, VdevDetachReq, VdevRemoveReq,
    VdevSetStateReq, VdevSpec, VdevSplitReq, VdevState, VdevTopologyKind, ZFS_IMPORT_ANY_HOST,
    ZFS_IMPORT_MISSING_LOG, ZFS_IMPORT_NORMAL, ZFS_IMPORT_VERBATIM, ZFS_IOC_CLEAR,
    ZFS_IOC_POOL_CHECKPOINT, ZFS_IOC_POOL_DISCARD_CHECKPOINT, ZFS_IOC_POOL_REGUID,
    ZFS_IOC_VDEV_ADD, ZFS_IOC_VDEV_ATTACH, ZFS_IOC_VDEV_DETACH, ZFS_IOC_VDEV_REMOVE,
    ZFS_IOC_VDEV_SET_STATE, ZFS_IOC_VDEV_SPLIT, ZFS_OFFLINE_TEMPORARY, ZFS_ONLINE_ALL_MASK,
    ZFS_ONLINE_CHECKREMOVE, ZFS_ONLINE_EXPAND, ZFS_ONLINE_FORCEFAULT, ZFS_ONLINE_SPARE,
    ZFS_ONLINE_UNSPARE, ZPOOL_CONFIG_ASHIFT, ZPOOL_CONFIG_ASIZE, ZPOOL_CONFIG_CHILDREN,
    ZPOOL_CONFIG_GUID, ZPOOL_CONFIG_PATH, ZPOOL_CONFIG_TYPE, ZPOOL_CONFIG_VDEV_TREE,
    decode_nvlist_header, decode_nvlist_le, encode_nvlist_le, validate_set_state_flags,
    validate_vdev_path,
};

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, not(target_os = "none")))]
mod proptest_tests;

use alloc::string::String;
use alloc::vec::Vec;

/// Envelope magic (`"MZFS"`).
pub const ZFS_IOCTL_MAGIC: u32 = 0x4D5A_4653;

/// Current `/dev/zfs` envelope ABI version.
pub const ZFS_IOCTL_ABI_VERSION: u32 = 1;

/// Fixed byte length of a serialized `ZfsIoctlHeader`.
pub const ZFS_IOCTL_HEADER_SIZE: usize = 24;

/// Maximum pool/dataset/snapshot name length (matching `ZFS_MAX_DATASET_NAME_LEN`).
pub const ZFS_MAX_NAME_LEN: usize = 256;

/// Maximum serialized payload size accepted in an ioctl envelope (64 KiB).
pub const ZFS_IOCTL_MAX_PAYLOAD: usize = 64 * 1024;

/// Maximum ZFS property name length (`ZFS_MAX_DATASET_NAME_LEN`).
pub const ZFS_MAX_PROP_NAME_LEN: usize = 256;

/// Maximum ZFS property value length (`ZAP_MAXVALUELEN - 1` for NUL-terminated strings).
pub const ZFS_MAX_PROP_VALUE_LEN: usize = 8191;

/// OpenZFS `ZFS_IOC_FIRST` base (`'Z' << 8`).
pub const ZFS_IOC_BASE: u32 = 0x5A00;
/// OpenZFS `ZFS_IOC_POOL_CREATE`.
pub const ZFS_IOC_POOL_CREATE: u32 = ZFS_IOC_BASE;
/// OpenZFS `ZFS_IOC_POOL_DESTROY`.
pub const ZFS_IOC_POOL_DESTROY: u32 = ZFS_IOC_BASE + 1;
/// OpenZFS `ZFS_IOC_POOL_IMPORT`.
pub const ZFS_IOC_POOL_IMPORT: u32 = ZFS_IOC_BASE + 2;
/// OpenZFS `ZFS_IOC_POOL_EXPORT`.
pub const ZFS_IOC_POOL_EXPORT: u32 = ZFS_IOC_BASE + 3;
/// OpenZFS `ZFS_IOC_POOL_CONFIGS`.
pub const ZFS_IOC_POOL_CONFIGS: u32 = ZFS_IOC_BASE + 4;
/// OpenZFS `ZFS_IOC_POOL_STATS`.
pub const ZFS_IOC_POOL_STATS: u32 = ZFS_IOC_BASE + 5;
/// OpenZFS `ZFS_IOC_POOL_TRYIMPORT`.
pub const ZFS_IOC_POOL_TRYIMPORT: u32 = ZFS_IOC_BASE + 6;
/// OpenZFS `ZFS_IOC_POOL_SCAN` (scrub/resilver).
pub const ZFS_IOC_POOL_SCAN: u32 = ZFS_IOC_BASE + 7;
/// OpenZFS `ZFS_IOC_POOL_SCRUB` (`ZFS_IOC_BASE + 0x57`).
pub const ZFS_IOC_POOL_SCRUB: u32 = ZFS_IOC_BASE + 0x57;
/// OpenZFS `ZFS_IOC_OBJSET_STATS`.
pub const ZFS_IOC_OBJSET_STATS: u32 = ZFS_IOC_BASE + 0x12;
/// OpenZFS `ZFS_IOC_DATASET_LIST_NEXT`.
pub const ZFS_IOC_DATASET_LIST_NEXT: u32 = ZFS_IOC_BASE + 0x14;
/// OpenZFS `ZFS_IOC_SNAPSHOT_LIST_NEXT`.
pub const ZFS_IOC_SNAPSHOT_LIST_NEXT: u32 = ZFS_IOC_BASE + 0x15;
/// OpenZFS `ZFS_IOC_SET_PROP` (`include/sys/fs/zfs.h`, `0x5A16`).
pub const ZFS_IOC_SET_PROP: u32 = ZFS_IOC_BASE + 0x16;
/// OpenZFS `ZFS_IOC_CREATE`.
pub const ZFS_IOC_CREATE: u32 = ZFS_IOC_BASE + 0x17;
/// OpenZFS `ZFS_IOC_DESTROY`.
pub const ZFS_IOC_DESTROY: u32 = ZFS_IOC_BASE + 0x18;
/// OpenZFS `ZFS_IOC_RECV`.
pub const ZFS_IOC_RECV: u32 = ZFS_IOC_BASE + 0x1B;
/// OpenZFS `ZFS_IOC_ROLLBACK`.
pub const ZFS_IOC_ROLLBACK: u32 = ZFS_IOC_BASE + 0x19;
/// OpenZFS `ZFS_IOC_RENAME`.
pub const ZFS_IOC_RENAME: u32 = ZFS_IOC_BASE + 0x1A;
/// OpenZFS `ZFS_IOC_SEND`.
pub const ZFS_IOC_SEND: u32 = ZFS_IOC_BASE + 0x1C;
/// OpenZFS `ZFS_IOC_PROMOTE`.
pub const ZFS_IOC_PROMOTE: u32 = ZFS_IOC_BASE + 0x22;
/// OpenZFS `ZFS_IOC_SNAPSHOT`.
pub const ZFS_IOC_SNAPSHOT: u32 = ZFS_IOC_BASE + 0x23;
/// OpenZFS `ZFS_IOC_POOL_SET_PROPS` (`include/sys/fs/zfs.h`, `0x5A26`).
pub const ZFS_IOC_POOL_SET_PROPS: u32 = ZFS_IOC_BASE + 0x26;
/// OpenZFS `ZFS_IOC_POOL_GET_PROPS` (`include/sys/fs/zfs.h`, `0x5A27`).
pub const ZFS_IOC_POOL_GET_PROPS: u32 = ZFS_IOC_BASE + 0x27;
/// OpenZFS `ZFS_IOC_INHERIT_PROP` (`include/sys/fs/zfs.h`, `0x5A2B`).
pub const ZFS_IOC_INHERIT_PROP: u32 = ZFS_IOC_BASE + 0x2B;
/// OpenZFS `ZFS_IOC_HOLD`.
pub const ZFS_IOC_HOLD: u32 = ZFS_IOC_BASE + 0x30;
/// OpenZFS `ZFS_IOC_RELEASE`.
pub const ZFS_IOC_RELEASE: u32 = ZFS_IOC_BASE + 0x31;
/// OpenZFS `ZFS_IOC_GET_HOLDS`.
pub const ZFS_IOC_GET_HOLDS: u32 = ZFS_IOC_BASE + 0x32;
/// OpenZFS `ZFS_IOC_CLONE`.
pub const ZFS_IOC_CLONE: u32 = ZFS_IOC_BASE + 0x42;
/// OpenZFS `ZFS_IOC_LOAD_KEY`.
pub const ZFS_IOC_LOAD_KEY: u32 = ZFS_IOC_BASE + 0x49;
/// OpenZFS `ZFS_IOC_UNLOAD_KEY`.
pub const ZFS_IOC_UNLOAD_KEY: u32 = ZFS_IOC_BASE + 0x4A;
/// OpenZFS `ZFS_IOC_CHANGE_KEY`.
pub const ZFS_IOC_CHANGE_KEY: u32 = ZFS_IOC_BASE + 0x4B;
/// OpenZFS `ZFS_IOC_POOL_TRIM`.
pub const ZFS_IOC_POOL_TRIM: u32 = ZFS_IOC_BASE + 0x50;
/// Moss `/dev/zfs` dataset mount command (`ZFS_IOC_BASE + 0xFE`).
pub const ZFS_IOC_MOUNT: u32 = ZFS_IOC_BASE + 0xFE;
/// Moss `/dev/zfs` offline vdev labelclear command (`ZFS_IOC_BASE + 0xFF`).
pub const ZFS_IOC_POOL_LABELCLEAR: u32 = ZFS_IOC_BASE + 0xFF;

/// Typed `/dev/zfs` ioctl command discriminant.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZfsIoctlCmd {
    /// `ZFS_IOC_POOL_CREATE`
    PoolCreate = ZFS_IOC_POOL_CREATE,
    /// `ZFS_IOC_POOL_DESTROY`
    PoolDestroy = ZFS_IOC_POOL_DESTROY,
    /// `ZFS_IOC_POOL_IMPORT`
    PoolImport = ZFS_IOC_POOL_IMPORT,
    /// `ZFS_IOC_POOL_EXPORT`
    PoolExport = ZFS_IOC_POOL_EXPORT,
    /// `ZFS_IOC_POOL_CONFIGS`
    PoolConfigs = ZFS_IOC_POOL_CONFIGS,
    /// `ZFS_IOC_POOL_STATS`
    PoolStats = ZFS_IOC_POOL_STATS,
    /// `ZFS_IOC_POOL_TRYIMPORT`
    PoolTryImport = ZFS_IOC_POOL_TRYIMPORT,
    /// `ZFS_IOC_POOL_SCAN`
    PoolScan = ZFS_IOC_POOL_SCAN,
    /// `ZFS_IOC_OBJSET_STATS`
    ObjsetStats = ZFS_IOC_OBJSET_STATS,
    /// `ZFS_IOC_DATASET_LIST_NEXT`
    DatasetListNext = ZFS_IOC_DATASET_LIST_NEXT,
    /// `ZFS_IOC_SNAPSHOT_LIST_NEXT`
    SnapshotListNext = ZFS_IOC_SNAPSHOT_LIST_NEXT,
    /// `ZFS_IOC_SET_PROP`
    SetProp = ZFS_IOC_SET_PROP,
    /// `ZFS_IOC_CREATE`
    Create = ZFS_IOC_CREATE,
    /// `ZFS_IOC_DESTROY`
    Destroy = ZFS_IOC_DESTROY,
    /// `ZFS_IOC_SNAPSHOT`
    Snapshot = ZFS_IOC_SNAPSHOT,
    /// `ZFS_IOC_POOL_SET_PROPS`
    PoolSetProps = ZFS_IOC_POOL_SET_PROPS,
    /// `ZFS_IOC_POOL_GET_PROPS`
    PoolGetProps = ZFS_IOC_POOL_GET_PROPS,
    /// `ZFS_IOC_INHERIT_PROP`
    InheritProp = ZFS_IOC_INHERIT_PROP,
    /// `ZFS_IOC_CLONE`
    Clone = ZFS_IOC_CLONE,
    /// `ZFS_IOC_SEND`
    Send = ZFS_IOC_SEND,
    /// `ZFS_IOC_RECV`
    Recv = ZFS_IOC_RECV,
    /// `ZFS_IOC_LOAD_KEY`
    LoadKey = ZFS_IOC_LOAD_KEY,
    /// `ZFS_IOC_UNLOAD_KEY`
    UnloadKey = ZFS_IOC_UNLOAD_KEY,
    /// `ZFS_IOC_POOL_SCRUB`
    PoolScrub = ZFS_IOC_POOL_SCRUB,
    /// `ZFS_IOC_ROLLBACK`
    Rollback = ZFS_IOC_ROLLBACK,
    /// `ZFS_IOC_RENAME`
    Rename = ZFS_IOC_RENAME,
    /// `ZFS_IOC_HOLD`
    Hold = ZFS_IOC_HOLD,
    /// `ZFS_IOC_RELEASE`
    Release = ZFS_IOC_RELEASE,
    /// `ZFS_IOC_GET_HOLDS`
    GetHolds = ZFS_IOC_GET_HOLDS,
    /// `ZFS_IOC_POOL_LABELCLEAR`
    PoolLabelClear = ZFS_IOC_POOL_LABELCLEAR,
    /// `ZFS_IOC_PROMOTE`
    Promote = ZFS_IOC_PROMOTE,
    /// `ZFS_IOC_POOL_TRIM`
    PoolTrim = ZFS_IOC_POOL_TRIM,
    /// `ZFS_IOC_CHANGE_KEY`
    ChangeKey = ZFS_IOC_CHANGE_KEY,
    /// `ZFS_IOC_MOUNT`
    Mount = ZFS_IOC_MOUNT,
    /// `ZFS_IOC_VDEV_ADD` (`0x5A0B`)
    VdevAdd = ZFS_IOC_VDEV_ADD,
    /// `ZFS_IOC_VDEV_REMOVE` (`0x5A0C`)
    VdevRemove = ZFS_IOC_VDEV_REMOVE,
    /// `ZFS_IOC_VDEV_SET_STATE` (`0x5A0D`)
    VdevSetState = ZFS_IOC_VDEV_SET_STATE,
    /// `ZFS_IOC_VDEV_ATTACH` (`0x5A0E`)
    VdevAttach = ZFS_IOC_VDEV_ATTACH,
    /// `ZFS_IOC_VDEV_DETACH` (`0x5A0F`)
    VdevDetach = ZFS_IOC_VDEV_DETACH,
    /// `ZFS_IOC_CLEAR` (`0x5A21`)
    PoolClear = ZFS_IOC_CLEAR,
    /// `ZFS_IOC_VDEV_SPLIT` (`0x5A34`)
    VdevSplit = ZFS_IOC_VDEV_SPLIT,
    /// `ZFS_IOC_POOL_REGUID` (`0x5A3C`)
    PoolReguid = ZFS_IOC_POOL_REGUID,
    /// `ZFS_IOC_POOL_CHECKPOINT` (`0x5A4D`)
    PoolCheckpoint = ZFS_IOC_POOL_CHECKPOINT,
    /// `ZFS_IOC_POOL_DISCARD_CHECKPOINT` (`0x5A4E`)
    PoolDiscardCheckpoint = ZFS_IOC_POOL_DISCARD_CHECKPOINT,
}

impl ZfsIoctlCmd {
    /// Decodes a raw `u32` ioctl number, failing closed on unknown commands.
    pub const fn from_raw(raw: u32) -> Result<Self, IoctlError> {
        match raw {
            ZFS_IOC_POOL_CREATE => Ok(Self::PoolCreate),
            ZFS_IOC_POOL_DESTROY => Ok(Self::PoolDestroy),
            ZFS_IOC_POOL_IMPORT => Ok(Self::PoolImport),
            ZFS_IOC_POOL_EXPORT => Ok(Self::PoolExport),
            ZFS_IOC_POOL_CONFIGS => Ok(Self::PoolConfigs),
            ZFS_IOC_POOL_STATS => Ok(Self::PoolStats),
            ZFS_IOC_POOL_TRYIMPORT => Ok(Self::PoolTryImport),
            ZFS_IOC_POOL_SCAN => Ok(Self::PoolScan),
            ZFS_IOC_OBJSET_STATS => Ok(Self::ObjsetStats),
            ZFS_IOC_DATASET_LIST_NEXT => Ok(Self::DatasetListNext),
            ZFS_IOC_SNAPSHOT_LIST_NEXT => Ok(Self::SnapshotListNext),
            ZFS_IOC_SET_PROP => Ok(Self::SetProp),
            ZFS_IOC_CREATE => Ok(Self::Create),
            ZFS_IOC_DESTROY => Ok(Self::Destroy),
            ZFS_IOC_SNAPSHOT => Ok(Self::Snapshot),
            ZFS_IOC_POOL_SET_PROPS => Ok(Self::PoolSetProps),
            ZFS_IOC_POOL_GET_PROPS => Ok(Self::PoolGetProps),
            ZFS_IOC_INHERIT_PROP => Ok(Self::InheritProp),
            ZFS_IOC_CLONE => Ok(Self::Clone),
            ZFS_IOC_SEND => Ok(Self::Send),
            ZFS_IOC_RECV => Ok(Self::Recv),
            ZFS_IOC_LOAD_KEY => Ok(Self::LoadKey),
            ZFS_IOC_UNLOAD_KEY => Ok(Self::UnloadKey),
            ZFS_IOC_POOL_SCRUB => Ok(Self::PoolScrub),
            ZFS_IOC_ROLLBACK => Ok(Self::Rollback),
            ZFS_IOC_RENAME => Ok(Self::Rename),
            ZFS_IOC_HOLD => Ok(Self::Hold),
            ZFS_IOC_RELEASE => Ok(Self::Release),
            ZFS_IOC_GET_HOLDS => Ok(Self::GetHolds),
            ZFS_IOC_POOL_LABELCLEAR => Ok(Self::PoolLabelClear),
            ZFS_IOC_PROMOTE => Ok(Self::Promote),
            ZFS_IOC_POOL_TRIM => Ok(Self::PoolTrim),
            ZFS_IOC_CHANGE_KEY => Ok(Self::ChangeKey),
            ZFS_IOC_MOUNT => Ok(Self::Mount),
            ZFS_IOC_VDEV_ADD => Ok(Self::VdevAdd),
            ZFS_IOC_VDEV_REMOVE => Ok(Self::VdevRemove),
            ZFS_IOC_VDEV_SET_STATE => Ok(Self::VdevSetState),
            ZFS_IOC_VDEV_ATTACH => Ok(Self::VdevAttach),
            ZFS_IOC_VDEV_DETACH => Ok(Self::VdevDetach),
            ZFS_IOC_CLEAR => Ok(Self::PoolClear),
            ZFS_IOC_VDEV_SPLIT => Ok(Self::VdevSplit),
            ZFS_IOC_POOL_REGUID => Ok(Self::PoolReguid),
            ZFS_IOC_POOL_CHECKPOINT => Ok(Self::PoolCheckpoint),
            ZFS_IOC_POOL_DISCARD_CHECKPOINT => Ok(Self::PoolDiscardCheckpoint),
            _ => Err(IoctlError::UnknownCommand(raw)),
        }
    }

    /// Returns the OpenZFS `ZFS_IOC_*` numeric constant.
    pub const fn to_raw(self) -> u32 {
        self as u32
    }
}

/// Errors produced by `/dev/zfs` envelope validation and serialization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoctlError {
    /// Buffer is shorter than required header or payload.
    Truncated,
    /// Trailing bytes remained after decoding an envelope.
    TrailingBytes,
    /// Envelope magic did not match `ZFS_IOCTL_MAGIC`.
    BadMagic(u32),
    /// Envelope version did not match `ZFS_IOCTL_ABI_VERSION`.
    UnsupportedVersion(u32),
    /// Command number is not a supported `ZFS_IOC_*` constant.
    UnknownCommand(u32),
    /// Payload length in header disagrees with remaining bytes or exceeds `ZFS_IOCTL_MAX_PAYLOAD`.
    PayloadLengthMismatch,
    /// Pool, dataset, or snapshot name is empty, too long, or contains invalid characters.
    InvalidName,
    /// Key material length or format is invalid.
    InvalidKeyMaterial,
    /// Scan/scrub mode discriminant is invalid.
    InvalidScanMode,
    /// Reply status discriminant is invalid.
    InvalidStatus,
}

/// Fixed 24-byte wire header for `/dev/zfs` ioctl envelopes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZfsIoctlHeader {
    /// Must be `ZFS_IOCTL_MAGIC`.
    pub magic: u32,
    /// Must be `ZFS_IOCTL_ABI_VERSION`.
    pub version: u32,
    /// Command discriminant (`ZfsIoctlCmd`).
    pub cmd: ZfsIoctlCmd,
    /// Command-specific flags (`0` unless specified).
    pub flags: u32,
    /// Byte length of the serialized payload following the header.
    pub payload_len: u32,
    /// Caller sequence number echoed in the reply.
    pub seq: u32,
}

impl ZfsIoctlHeader {
    /// Serializes the 24-byte header in little-endian wire order.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.magic.to_le_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.cmd.to_raw().to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.payload_len.to_le_bytes());
        out.extend_from_slice(&self.seq.to_le_bytes());
    }

    /// Decodes and validates a 24-byte header from `buf`.
    pub fn decode(buf: &[u8]) -> Result<Self, IoctlError> {
        let hdr = buf
            .get(..ZFS_IOCTL_HEADER_SIZE)
            .ok_or(IoctlError::Truncated)?;
        let magic = read_u32(hdr, 0)?;
        if magic != ZFS_IOCTL_MAGIC {
            return Err(IoctlError::BadMagic(magic));
        }
        let version = read_u32(hdr, 4)?;
        if version != ZFS_IOCTL_ABI_VERSION {
            return Err(IoctlError::UnsupportedVersion(version));
        }
        let cmd = ZfsIoctlCmd::from_raw(read_u32(hdr, 8)?)?;
        let flags = read_u32(hdr, 12)?;
        let payload_len = read_u32(hdr, 16)?;
        if payload_len as usize > ZFS_IOCTL_MAX_PAYLOAD {
            return Err(IoctlError::PayloadLengthMismatch);
        }
        let seq = read_u32(hdr, 20)?;
        Ok(Self {
            magic,
            version,
            cmd,
            flags,
            payload_len,
            seq,
        })
    }
}

/// Validates a ZFS pool/dataset/snapshot name (non-empty, `<= 255` bytes, allowed OpenZFS
/// name bytes only, no `.` or `..` components, no control/whitespace, valid `@` snap).
pub fn validate_zfs_name(name: &str) -> Result<(), IoctlError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() >= ZFS_MAX_NAME_LEN {
        return Err(IoctlError::InvalidName);
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/' | b'@'))
    {
        return Err(IoctlError::InvalidName);
    }
    if bytes.starts_with(b"/") || bytes.ends_with(b"/") || bytes.windows(2).any(|w| w == b"//") {
        return Err(IoctlError::InvalidName);
    }
    let ds = if let Some(at) = bytes.iter().position(|&b| b == b'@') {
        let ds = &bytes[..at];
        let snap = &bytes[at + 1..];
        if ds.is_empty()
            || ds.ends_with(b"/")
            || snap.is_empty()
            || snap == b"."
            || snap == b".."
            || snap.iter().any(|&b| b == b'@' || b == b'/')
        {
            return Err(IoctlError::InvalidName);
        }
        ds
    } else {
        bytes
    };
    if ds.split(|&b| b == b'/').any(|c| c == b"." || c == b"..") {
        return Err(IoctlError::InvalidName);
    }
    Ok(())
}

/// Validates a ZFS native, feature (`feature@<name>`), or user property name.
///
/// Requires 1..=255 ASCII bytes consisting of lowercase letters, digits, or
/// `_`, `:`, `.`, `-` (matching OpenZFS property names and rejecting
/// uppercase, whitespace, control bytes, and `=`). `@` is permitted solely as
/// the prefix separator of a `feature@<name>` property.
pub fn validate_prop_name(name: &str) -> Result<(), IoctlError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() >= ZFS_MAX_PROP_NAME_LEN {
        return Err(IoctlError::InvalidName);
    }
    let (check_bytes, allow_colon) = if let Some(rest) = name.strip_prefix("feature@") {
        if rest.is_empty() {
            return Err(IoctlError::InvalidName);
        }
        (rest.as_bytes(), false)
    } else {
        (bytes, true)
    };
    if !check_bytes.iter().all(|&b| {
        b.is_ascii_lowercase()
            || b.is_ascii_digit()
            || matches!(b, b'_' | b'.' | b'-')
            || (allow_colon && b == b':')
    }) {
        return Err(IoctlError::InvalidName);
    }
    Ok(())
}

/// Validates a ZFS property value (`<= 8191` bytes, non-empty, no NUL or ASCII control chars).
pub fn validate_prop_value(value: &str) -> Result<(), IoctlError> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > ZFS_MAX_PROP_VALUE_LEN {
        return Err(IoctlError::InvalidName);
    }
    if bytes.iter().any(|&b| b == 0 || b.is_ascii_control()) {
        return Err(IoctlError::InvalidName);
    }
    Ok(())
}

/// Read-only OpenZFS pool properties rejected by `ZFS_IOC_POOL_SET_PROPS` / `zpool set`.
pub const READONLY_POOL_PROPS: &[&str] = &[
    "allocated",
    "available",
    "capacity",
    "checkpoint",
    "dedupratio",
    "expandsize",
    "fragmentation",
    "free",
    "freeing",
    "guid",
    "health",
    "leaked",
    "load_guid",
    "name",
    "size",
    "used",
];

/// Returns `true` if `name` is a read-only OpenZFS pool property.
pub fn is_readonly_pool_prop(name: &str) -> bool {
    READONLY_POOL_PROPS.contains(&name)
}

/// Read-only OpenZFS dataset properties rejected by `ZFS_IOC_SET_PROP` / `ZFS_IOC_INHERIT_PROP`.
pub const READONLY_DATASET_PROPS: &[&str] = &[
    "available",
    "compressratio",
    "creation",
    "guid",
    "referenced",
    "type",
    "used",
];

/// Returns `true` if `name` is a read-only OpenZFS dataset property.
pub fn is_readonly_dataset_prop(name: &str) -> bool {
    READONLY_DATASET_PROPS.contains(&name)
}

/// Request payload for `ZFS_IOC_POOL_DESTROY`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolDestroyReq {
    /// Pool name to destroy.
    pub pool_name: String,
    /// Force destroy even if busy.
    pub force: bool,
}

/// Request payload for `ZFS_IOC_POOL_CONFIGS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolConfigsReq {
    /// Configuration generation cursor (`0` to fetch latest).
    pub generation: u64,
}

/// Request payload for `ZFS_IOC_POOL_TRYIMPORT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolTryImportReq {
    /// Optional target pool name (empty scans all discoverable pools).
    pub pool_name: String,
    /// Optional expected pool GUID (`0` for any).
    pub pool_guid: u64,
}

/// Request payload for `ZFS_IOC_SET_PROP`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetPropReq {
    /// Target dataset name (`pool` or `pool/child`).
    pub dataset_name: String,
    /// Property name (lowercase OpenZFS property or user property).
    pub prop_name: String,
    /// Property value string.
    pub prop_value: String,
}

/// Request payload for `ZFS_IOC_POOL_SET_PROPS`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolSetPropsReq {
    /// Target pool name.
    pub pool_name: String,
    /// Pool property name.
    pub prop_name: String,
    /// Pool property value string.
    pub prop_value: String,
}

/// Request payload for `ZFS_IOC_POOL_GET_PROPS`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolGetPropsReq {
    /// Target pool name.
    pub pool_name: String,
    /// Optional property name (empty queries all pool properties).
    pub prop_name: String,
}

/// Request payload for `ZFS_IOC_INHERIT_PROP`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InheritPropReq {
    /// Target dataset name.
    pub dataset_name: String,
    /// Property name to reset to inherited value.
    pub prop_name: String,
    /// Revert to received property value (`zfs inherit -S`).
    pub received: bool,
}

/// Scrub / scan mode for `ZFS_IOC_POOL_SCAN`.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanMode {
    /// Cancel any active scan.
    None = 0,
    /// Read-only scrub verification.
    ScrubVerify = 1,
    /// Scrub with label/mirror/RAIDZ repair.
    ScrubRepair = 2,
    /// Pause an active scrub (`zpool scrub -p`).
    ScrubPause = 3,
}

/// Alias matching OpenZFS `pool_scan_func_t` (`Scrub`, `ScrubPause`, `None`).
pub type PoolScanFunc = ScanMode;

impl ScanMode {
    /// OpenZFS `POOL_SCAN_SCRUB` alias for [`ScanMode::ScrubVerify`].
    pub const SCRUB: Self = Self::ScrubVerify;

    /// Parses a raw `u32` scan mode, failing closed on unknown values.
    pub const fn from_raw(raw: u32) -> Result<Self, IoctlError> {
        match raw {
            0 => Ok(Self::None),
            1 => Ok(Self::ScrubVerify),
            2 => Ok(Self::ScrubRepair),
            3 => Ok(Self::ScrubPause),
            _ => Err(IoctlError::InvalidScanMode),
        }
    }
}

/// Request payload for `ZFS_IOC_POOL_IMPORT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolImportReq {
    /// Pool name to import.
    pub pool_name: String,
    /// Optional expected pool GUID (`0` for any).
    pub pool_guid: u64,
    /// Read-only import flag.
    pub readonly: bool,
}

/// Request payload for `ZFS_IOC_POOL_STATS`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolStatsReq {
    /// Pool name to query.
    pub pool_name: String,
}

/// Request payload for `ZFS_IOC_POOL_SCAN`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolScanReq {
    /// Pool name to scrub.
    pub pool_name: String,
    /// Scan mode (`ScrubVerify` or `ScrubRepair`).
    pub mode: ScanMode,
}

/// Request payload for `ZFS_IOC_CREATE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DatasetCreateReq {
    /// Full dataset name (`pool/child`).
    pub dataset_name: String,
    /// Whether the dataset is encrypted (`aes-256-gcm`).
    pub encrypted: bool,
}

/// Request payload for `ZFS_IOC_SNAPSHOT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotReq {
    /// Dataset name (`pool/fs`).
    pub dataset_name: String,
    /// Snapshot name (without `@`).
    pub snap_name: String,
    /// Recursive snapshot flag.
    pub recursive: bool,
}

/// Request payload for `ZFS_IOC_CLONE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloneReq {
    /// Origin snapshot (`pool/fs@snap`).
    pub origin_snap: String,
    /// Target clone dataset (`pool/clone`).
    pub clone_name: String,
}

/// Request payload for `ZFS_IOC_SEND` dry-run / stream request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendDryRunReq {
    /// Snapshot to send (`pool/fs@snap`).
    pub snap_name: String,
    /// Dry-run only (`-n`).
    pub dry_run: bool,
}

/// Request payload for `ZFS_IOC_RECV` dry-run / stream validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecvDryRunReq {
    /// Target dataset name (`pool/fs`).
    pub target_dataset: String,
    /// Dry-run only (`-n`).
    pub dry_run: bool,
}

/// Request payload for `ZFS_IOC_ROLLBACK`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollbackReq {
    /// Target snapshot (`pool/fs@snap`).
    pub snap_name: String,
    /// Destroy newer snapshots (`-r`).
    pub recursive: bool,
}

/// Request payload for `ZFS_IOC_RENAME`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenameReq {
    /// Source dataset or snapshot.
    pub src_name: String,
    /// Destination dataset or snapshot.
    pub dst_name: String,
    /// Recursive rename (`-r`).
    pub recursive: bool,
}

/// Request payload for `ZFS_IOC_HOLD` / `ZFS_IOC_RELEASE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HoldReq {
    /// Target snapshot (`pool/fs@snap`).
    pub snap_name: String,
    /// User hold tag name.
    pub tag: String,
}

/// Request payload for `ZFS_IOC_POOL_LABELCLEAR`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolLabelClearReq {
    /// Target vdev path.
    pub vdev_path: String,
    /// Force clearing active/imported labels (`-f`).
    pub force: bool,
}

/// Request payload for `ZFS_IOC_POOL_EXPORT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolExportReq {
    /// Pool name to export.
    pub pool_name: String,
    /// Force export (`-f`).
    pub force: bool,
}

/// Request payload for `ZFS_IOC_PROMOTE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromoteReq {
    /// Clone dataset name (`pool/clone`) to promote.
    pub clone_name: String,
}

/// Key material kind for `ZFS_IOC_LOAD_KEY`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyFormat {
    /// 32-byte raw AES-256-GCM key.
    Raw32 = 1,
    /// UTF-8 passphrase (`1..=512` bytes).
    Passphrase = 2,
}

/// Request payload for `ZFS_IOC_LOAD_KEY` (zeroizes key bytes on drop and redacts `Debug`).
#[derive(Clone, PartialEq, Eq)]
pub struct KeyLoadReq {
    /// Dataset name whose key is loaded.
    pub dataset_name: String,
    /// Key format (`Raw32` or `Passphrase`).
    pub format: KeyFormat,
    /// Secret key bytes (zeroized on drop).
    key_bytes: Vec<u8>,
}

impl core::fmt::Debug for KeyLoadReq {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeyLoadReq")
            .field("dataset_name", &self.dataset_name)
            .field("format", &self.format)
            .field("key_bytes", &"<redacted>")
            .finish()
    }
}

impl KeyLoadReq {
    /// Constructs a validated `KeyLoadReq`, zeroizing `key_bytes` on any validation error.
    pub fn new(
        dataset_name: String,
        format: KeyFormat,
        mut key_bytes: Vec<u8>,
    ) -> Result<Self, IoctlError> {
        if let Err(e) = validate_zfs_name(&dataset_name) {
            key_bytes.fill(0);
            core::hint::black_box(key_bytes.as_slice());
            return Err(e);
        }
        let valid_len = match format {
            KeyFormat::Raw32 => key_bytes.len() == 32,
            KeyFormat::Passphrase => !key_bytes.is_empty() && key_bytes.len() <= 512,
        };
        if !valid_len {
            key_bytes.fill(0);
            core::hint::black_box(key_bytes.as_slice());
            return Err(IoctlError::InvalidKeyMaterial);
        }
        Ok(Self {
            dataset_name,
            format,
            key_bytes,
        })
    }

    /// Borrows the secret key bytes.
    pub fn key_bytes(&self) -> &[u8] {
        &self.key_bytes
    }
}

impl Drop for KeyLoadReq {
    fn drop(&mut self) {
        self.key_bytes.fill(0);
        core::hint::black_box(self.key_bytes.as_slice());
    }
}

/// Alias for [`KeyLoadReq`] matching OpenZFS `load_key` naming.
pub type LoadKeyReq = KeyLoadReq;

/// Request payload for `ZFS_IOC_POOL_CREATE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolCreateReq {
    /// Pool name.
    pub pool_name: String,
    /// Pool `ashift` (`9..=16`, typically `12`).
    pub ashift: u8,
    /// Parity level (`0` = single/stripe, `1` = raidz1, `2` = raidz2).
    pub nparity: u8,
    /// Per-disk byte size (must be `>= 8 MiB`).
    pub disk_size: u64,
    /// Child vdev GUIDs (non-empty, unique, `> nparity`, `<= 64`).
    pub child_guids: Vec<u64>,
}

impl PoolCreateReq {
    /// Validates pool creation invariants, failing closed on zero-size, oversized,
    /// invalid ashift/parity, or duplicate/zero child GUIDs.
    pub fn validate(&self) -> Result<(), IoctlError> {
        validate_zfs_name(&self.pool_name)?;
        if !(9..=16).contains(&self.ashift) || self.nparity > 2 {
            return Err(IoctlError::InvalidStatus);
        }
        if self.disk_size < 8 * 1024 * 1024 {
            return Err(IoctlError::InvalidStatus);
        }
        if self.child_guids.is_empty()
            || self.child_guids.len() > 64
            || self.child_guids.len() <= self.nparity as usize
        {
            return Err(IoctlError::InvalidStatus);
        }
        for (idx, &g) in self.child_guids.iter().enumerate() {
            if g == 0 || self.child_guids[..idx].contains(&g) {
                return Err(IoctlError::InvalidStatus);
            }
        }
        Ok(())
    }
}

/// Request payload for `ZFS_IOC_MOUNT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountReq {
    /// Dataset name to mount.
    pub dataset_name: String,
    /// Target mountpoint path.
    pub mountpoint: String,
    /// Mount read-only.
    pub readonly: bool,
    /// Dry-run / nomount flag.
    pub nomount: bool,
}

/// Trim action for `ZFS_IOC_POOL_TRIM`.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrimCmd {
    /// Start manual trim (`POOL_TRIM_START`).
    Start = 0,
    /// Cancel/stop trim (`POOL_TRIM_CANCEL`).
    Cancel = 1,
    /// Suspend trim (`POOL_TRIM_SUSPEND`).
    Suspend = 2,
}

impl TrimCmd {
    /// Decodes a raw `u32` into [`TrimCmd`], failing closed on unknown values.
    pub const fn from_raw(raw: u32) -> Result<Self, IoctlError> {
        match raw {
            0 => Ok(Self::Start),
            1 => Ok(Self::Cancel),
            2 => Ok(Self::Suspend),
            _ => Err(IoctlError::InvalidStatus),
        }
    }
}

/// Request payload for `ZFS_IOC_POOL_TRIM`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolTrimReq {
    /// Pool name.
    pub pool_name: String,
    /// Optional vdev path/name (empty means all leaf vdevs).
    pub vdev_name: String,
    /// Trim command (start, cancel, suspend).
    pub cmd: TrimCmd,
    /// Target trim rate in bytes/sec (`0` = unlimited).
    pub rate: u64,
    /// Secure trim flag.
    pub secure: bool,
}

/// Typed `/dev/zfs` ioctl request envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ZfsIoctlRequest {
    /// `ZFS_IOC_POOL_CREATE`
    PoolCreate(PoolCreateReq),
    /// `ZFS_IOC_POOL_DESTROY`
    PoolDestroy(PoolDestroyReq),
    /// `ZFS_IOC_POOL_IMPORT`
    PoolImport(PoolImportReq),
    /// `ZFS_IOC_POOL_CONFIGS`
    PoolConfigs(PoolConfigsReq),
    /// `ZFS_IOC_POOL_STATS`
    PoolStats(PoolStatsReq),
    /// `ZFS_IOC_POOL_TRYIMPORT`
    PoolTryImport(PoolTryImportReq),
    /// `ZFS_IOC_POOL_SCAN`
    PoolScan(PoolScanReq),
    /// `ZFS_IOC_OBJSET_STATS`
    ObjsetStats(String),
    /// `ZFS_IOC_DATASET_LIST_NEXT`
    DatasetListNext(String),
    /// `ZFS_IOC_SNAPSHOT_LIST_NEXT`
    SnapshotListNext(String),
    /// `ZFS_IOC_SET_PROP`
    SetProp(SetPropReq),
    /// `ZFS_IOC_CREATE`
    Create(DatasetCreateReq),
    /// `ZFS_IOC_DESTROY`
    Destroy(String),
    /// `ZFS_IOC_SNAPSHOT`
    Snapshot(SnapshotReq),
    /// `ZFS_IOC_POOL_SET_PROPS`
    PoolSetProps(PoolSetPropsReq),
    /// `ZFS_IOC_POOL_GET_PROPS`
    PoolGetProps(PoolGetPropsReq),
    /// `ZFS_IOC_INHERIT_PROP`
    InheritProp(InheritPropReq),
    /// `ZFS_IOC_CLONE`
    Clone(CloneReq),
    /// `ZFS_IOC_SEND`
    Send(SendDryRunReq),
    /// `ZFS_IOC_RECV`
    Recv(RecvDryRunReq),
    /// `ZFS_IOC_LOAD_KEY`
    LoadKey(KeyLoadReq),
    /// `ZFS_IOC_UNLOAD_KEY`
    UnloadKey(String),
    /// `ZFS_IOC_POOL_SCRUB`
    PoolScrub(PoolScanReq),
    /// `ZFS_IOC_ROLLBACK`
    Rollback(RollbackReq),
    /// `ZFS_IOC_RENAME`
    Rename(RenameReq),
    /// `ZFS_IOC_HOLD`
    Hold(HoldReq),
    /// `ZFS_IOC_RELEASE`
    Release(HoldReq),
    /// `ZFS_IOC_GET_HOLDS`
    GetHolds(String),
    /// `ZFS_IOC_POOL_LABELCLEAR`
    PoolLabelClear(PoolLabelClearReq),
    /// `ZFS_IOC_POOL_EXPORT`
    PoolExport(PoolExportReq),
    /// `ZFS_IOC_PROMOTE`
    Promote(PromoteReq),
    /// `ZFS_IOC_POOL_TRIM`
    PoolTrim(PoolTrimReq),
    /// `ZFS_IOC_CHANGE_KEY`
    ChangeKey(KeyLoadReq),
    /// `ZFS_IOC_MOUNT`
    Mount(MountReq),
    /// `ZFS_IOC_VDEV_ADD`
    VdevAdd(VdevAddReq),
    /// `ZFS_IOC_VDEV_REMOVE`
    VdevRemove(VdevRemoveReq),
    /// `ZFS_IOC_VDEV_SET_STATE`
    VdevSetState(VdevSetStateReq),
    /// `ZFS_IOC_VDEV_ATTACH` (or `replace` when `replacing == true`)
    VdevAttach(VdevAttachReq),
    /// `ZFS_IOC_VDEV_DETACH`
    VdevDetach(VdevDetachReq),
    /// `ZFS_IOC_CLEAR`
    PoolClear(PoolClearReq),
    /// `ZFS_IOC_VDEV_SPLIT`
    VdevSplit(VdevSplitReq),
    /// `ZFS_IOC_POOL_REGUID`
    PoolReguid(PoolReguidReq),
    /// `ZFS_IOC_POOL_CHECKPOINT`
    PoolCheckpoint(PoolCheckpointReq),
    /// `ZFS_IOC_POOL_DISCARD_CHECKPOINT`
    PoolDiscardCheckpoint(PoolDiscardCheckpointReq),
}

impl ZfsIoctlRequest {
    /// Returns the matching `ZfsIoctlCmd`.
    pub const fn cmd(&self) -> ZfsIoctlCmd {
        match self {
            Self::PoolCreate(_) => ZfsIoctlCmd::PoolCreate,
            Self::PoolDestroy(_) => ZfsIoctlCmd::PoolDestroy,
            Self::PoolImport(_) => ZfsIoctlCmd::PoolImport,
            Self::PoolConfigs(_) => ZfsIoctlCmd::PoolConfigs,
            Self::PoolStats(_) => ZfsIoctlCmd::PoolStats,
            Self::PoolTryImport(_) => ZfsIoctlCmd::PoolTryImport,
            Self::PoolScan(_) => ZfsIoctlCmd::PoolScan,
            Self::ObjsetStats(_) => ZfsIoctlCmd::ObjsetStats,
            Self::DatasetListNext(_) => ZfsIoctlCmd::DatasetListNext,
            Self::SnapshotListNext(_) => ZfsIoctlCmd::SnapshotListNext,
            Self::SetProp(_) => ZfsIoctlCmd::SetProp,
            Self::Create(_) => ZfsIoctlCmd::Create,
            Self::Destroy(_) => ZfsIoctlCmd::Destroy,
            Self::Snapshot(_) => ZfsIoctlCmd::Snapshot,
            Self::PoolSetProps(_) => ZfsIoctlCmd::PoolSetProps,
            Self::PoolGetProps(_) => ZfsIoctlCmd::PoolGetProps,
            Self::InheritProp(_) => ZfsIoctlCmd::InheritProp,
            Self::Clone(_) => ZfsIoctlCmd::Clone,
            Self::Send(_) => ZfsIoctlCmd::Send,
            Self::Recv(_) => ZfsIoctlCmd::Recv,
            Self::LoadKey(_) => ZfsIoctlCmd::LoadKey,
            Self::UnloadKey(_) => ZfsIoctlCmd::UnloadKey,
            Self::PoolScrub(_) => ZfsIoctlCmd::PoolScrub,
            Self::Rollback(_) => ZfsIoctlCmd::Rollback,
            Self::Rename(_) => ZfsIoctlCmd::Rename,
            Self::Hold(_) => ZfsIoctlCmd::Hold,
            Self::Release(_) => ZfsIoctlCmd::Release,
            Self::GetHolds(_) => ZfsIoctlCmd::GetHolds,
            Self::PoolLabelClear(_) => ZfsIoctlCmd::PoolLabelClear,
            Self::PoolExport(_) => ZfsIoctlCmd::PoolExport,
            Self::Promote(_) => ZfsIoctlCmd::Promote,
            Self::PoolTrim(_) => ZfsIoctlCmd::PoolTrim,
            Self::ChangeKey(_) => ZfsIoctlCmd::ChangeKey,
            Self::Mount(_) => ZfsIoctlCmd::Mount,
            Self::VdevAdd(_) => ZfsIoctlCmd::VdevAdd,
            Self::VdevRemove(_) => ZfsIoctlCmd::VdevRemove,
            Self::VdevSetState(_) => ZfsIoctlCmd::VdevSetState,
            Self::VdevAttach(_) => ZfsIoctlCmd::VdevAttach,
            Self::VdevDetach(_) => ZfsIoctlCmd::VdevDetach,
            Self::PoolClear(_) => ZfsIoctlCmd::PoolClear,
            Self::VdevSplit(_) => ZfsIoctlCmd::VdevSplit,
            Self::PoolReguid(_) => ZfsIoctlCmd::PoolReguid,
            Self::PoolCheckpoint(_) => ZfsIoctlCmd::PoolCheckpoint,
            Self::PoolDiscardCheckpoint(_) => ZfsIoctlCmd::PoolDiscardCheckpoint,
        }
    }

    /// Serializes the envelope (`ZfsIoctlHeader` + payload) in little-endian wire order.
    pub fn encode(&self, seq: u32, flags: u32) -> Result<Vec<u8>, IoctlError> {
        let mut payload = Vec::new();
        match self {
            Self::PoolCreate(r) => {
                r.validate()?;
                push_str(&mut payload, &r.pool_name)?;
                payload.push(r.ashift);
                payload.push(r.nparity);
                payload.extend_from_slice(&r.disk_size.to_le_bytes());
                payload.extend_from_slice(&(r.child_guids.len() as u16).to_le_bytes());
                for &g in &r.child_guids {
                    payload.extend_from_slice(&g.to_le_bytes());
                }
            }
            Self::PoolDestroy(r) => {
                validate_zfs_name(&r.pool_name)?;
                push_str(&mut payload, &r.pool_name)?;
                payload.push(u8::from(r.force));
            }
            Self::PoolConfigs(r) => {
                payload.extend_from_slice(&r.generation.to_le_bytes());
            }
            Self::PoolTryImport(r) => {
                if !r.pool_name.is_empty() {
                    validate_zfs_name(&r.pool_name)?;
                }
                push_str(&mut payload, &r.pool_name)?;
                payload.extend_from_slice(&r.pool_guid.to_le_bytes());
            }
            Self::SetProp(r) => {
                validate_zfs_name(&r.dataset_name)?;
                validate_prop_name(&r.prop_name)?;
                validate_prop_value(&r.prop_value)?;
                push_str(&mut payload, &r.dataset_name)?;
                push_str(&mut payload, &r.prop_name)?;
                push_str(&mut payload, &r.prop_value)?;
            }
            Self::PoolSetProps(r) => {
                validate_zfs_name(&r.pool_name)?;
                validate_prop_name(&r.prop_name)?;
                validate_prop_value(&r.prop_value)?;
                push_str(&mut payload, &r.pool_name)?;
                push_str(&mut payload, &r.prop_name)?;
                push_str(&mut payload, &r.prop_value)?;
            }
            Self::PoolGetProps(r) => {
                validate_zfs_name(&r.pool_name)?;
                if !r.prop_name.is_empty() {
                    validate_prop_name(&r.prop_name)?;
                }
                push_str(&mut payload, &r.pool_name)?;
                push_str(&mut payload, &r.prop_name)?;
            }
            Self::InheritProp(r) => {
                validate_zfs_name(&r.dataset_name)?;
                validate_prop_name(&r.prop_name)?;
                push_str(&mut payload, &r.dataset_name)?;
                push_str(&mut payload, &r.prop_name)?;
                payload.push(u8::from(r.received));
            }
            Self::PoolImport(r) => {
                validate_zfs_name(&r.pool_name)?;
                push_str(&mut payload, &r.pool_name)?;
                payload.extend_from_slice(&r.pool_guid.to_le_bytes());
                payload.push(u8::from(r.readonly));
            }
            Self::PoolStats(r) => {
                validate_zfs_name(&r.pool_name)?;
                push_str(&mut payload, &r.pool_name)?;
            }
            Self::PoolScan(r) | Self::PoolScrub(r) => {
                validate_zfs_name(&r.pool_name)?;
                push_str(&mut payload, &r.pool_name)?;
                payload.extend_from_slice(&(r.mode as u32).to_le_bytes());
            }
            Self::ObjsetStats(ds) | Self::DatasetListNext(ds) | Self::SnapshotListNext(ds) => {
                validate_zfs_name(ds)?;
                push_str(&mut payload, ds)?;
            }
            Self::Create(r) => {
                validate_zfs_name(&r.dataset_name)?;
                push_str(&mut payload, &r.dataset_name)?;
                payload.push(u8::from(r.encrypted));
            }
            Self::Destroy(ds) => {
                validate_zfs_name(ds)?;
                push_str(&mut payload, ds)?;
            }
            Self::Snapshot(r) => {
                validate_zfs_name(&r.dataset_name)?;
                validate_zfs_name(&r.snap_name)?;
                if r.snap_name.contains('@') || r.snap_name.contains('/') {
                    return Err(IoctlError::InvalidName);
                }
                push_str(&mut payload, &r.dataset_name)?;
                push_str(&mut payload, &r.snap_name)?;
                payload.push(u8::from(r.recursive));
            }
            Self::Clone(r) => {
                validate_zfs_name(&r.origin_snap)?;
                validate_zfs_name(&r.clone_name)?;
                if !r.origin_snap.contains('@') {
                    return Err(IoctlError::InvalidName);
                }
                push_str(&mut payload, &r.origin_snap)?;
                push_str(&mut payload, &r.clone_name)?;
            }
            Self::Send(r) => {
                validate_zfs_name(&r.snap_name)?;
                if !r.snap_name.contains('@') {
                    return Err(IoctlError::InvalidName);
                }
                push_str(&mut payload, &r.snap_name)?;
                payload.push(u8::from(r.dry_run));
            }
            Self::Recv(r) => {
                validate_zfs_name(&r.target_dataset)?;
                push_str(&mut payload, &r.target_dataset)?;
                payload.push(u8::from(r.dry_run));
            }
            Self::LoadKey(r) => {
                validate_zfs_name(&r.dataset_name)?;
                push_str(&mut payload, &r.dataset_name)?;
                payload.push(r.format as u8);
                payload.extend_from_slice(&(r.key_bytes.len() as u16).to_le_bytes());
                payload.extend_from_slice(&r.key_bytes);
            }
            Self::UnloadKey(ds) => {
                validate_zfs_name(ds)?;
                push_str(&mut payload, ds)?;
            }
            Self::Rollback(r) => {
                validate_zfs_name(&r.snap_name)?;
                if !r.snap_name.contains('@') {
                    return Err(IoctlError::InvalidName);
                }
                push_str(&mut payload, &r.snap_name)?;
                payload.push(u8::from(r.recursive));
            }
            Self::Rename(r) => {
                validate_zfs_name(&r.src_name)?;
                validate_zfs_name(&r.dst_name)?;
                push_str(&mut payload, &r.src_name)?;
                push_str(&mut payload, &r.dst_name)?;
                payload.push(u8::from(r.recursive));
            }
            Self::Hold(r) | Self::Release(r) => {
                validate_zfs_name(&r.snap_name)?;
                if !r.snap_name.contains('@') {
                    return Err(IoctlError::InvalidName);
                }
                validate_zfs_name(&r.tag)?;
                if r.tag.contains('@') || r.tag.contains('/') {
                    return Err(IoctlError::InvalidName);
                }
                push_str(&mut payload, &r.snap_name)?;
                push_str(&mut payload, &r.tag)?;
            }
            Self::GetHolds(snap) => {
                validate_zfs_name(snap)?;
                if !snap.contains('@') {
                    return Err(IoctlError::InvalidName);
                }
                push_str(&mut payload, snap)?;
            }
            Self::PoolLabelClear(r) => {
                if r.vdev_path.is_empty()
                    || r.vdev_path.len() >= ZFS_MAX_NAME_LEN
                    || r.vdev_path.bytes().any(|b| b == 0 || b.is_ascii_control())
                {
                    return Err(IoctlError::InvalidName);
                }
                push_str(&mut payload, &r.vdev_path)?;
                payload.push(u8::from(r.force));
            }
            Self::PoolExport(r) => {
                validate_zfs_name(&r.pool_name)?;
                push_str(&mut payload, &r.pool_name)?;
                payload.push(u8::from(r.force));
            }
            Self::Promote(r) => {
                validate_zfs_name(&r.clone_name)?;
                push_str(&mut payload, &r.clone_name)?;
            }
            Self::PoolTrim(r) => {
                validate_zfs_name(&r.pool_name)?;
                if !r.vdev_name.is_empty()
                    && (r.vdev_name.len() >= ZFS_MAX_NAME_LEN
                        || r.vdev_name.bytes().any(|b| b == 0 || b.is_ascii_control()))
                {
                    return Err(IoctlError::InvalidName);
                }
                push_str(&mut payload, &r.pool_name)?;
                push_str(&mut payload, &r.vdev_name)?;
                payload.extend_from_slice(&(r.cmd as u32).to_le_bytes());
                payload.extend_from_slice(&r.rate.to_le_bytes());
                payload.push(u8::from(r.secure));
            }
            Self::ChangeKey(k) => {
                validate_zfs_name(&k.dataset_name)?;
                push_str(&mut payload, &k.dataset_name)?;
                payload.push(k.format as u8);
                if k.key_bytes().len() > u16::MAX as usize {
                    return Err(IoctlError::InvalidKeyMaterial);
                }
                payload.extend_from_slice(&(k.key_bytes().len() as u16).to_le_bytes());
                payload.extend_from_slice(k.key_bytes());
            }
            Self::Mount(m) => {
                validate_zfs_name(&m.dataset_name)?;
                if m.mountpoint.is_empty()
                    || m.mountpoint.len() >= ZFS_MAX_NAME_LEN
                    || m.mountpoint.bytes().any(|b| b == 0 || b.is_ascii_control())
                {
                    return Err(IoctlError::InvalidName);
                }
                push_str(&mut payload, &m.dataset_name)?;
                push_str(&mut payload, &m.mountpoint)?;
                payload.push(u8::from(m.readonly));
                payload.push(u8::from(m.nomount));
            }
            Self::VdevAdd(r) => r.encode_payload(&mut payload)?,
            Self::VdevRemove(r) => r.encode_payload(&mut payload)?,
            Self::VdevSetState(r) => r.encode_payload(&mut payload)?,
            Self::VdevAttach(r) => r.encode_payload(&mut payload)?,
            Self::VdevDetach(r) => r.encode_payload(&mut payload)?,
            Self::PoolClear(r) => r.encode_payload(&mut payload)?,
            Self::VdevSplit(r) => r.encode_payload(&mut payload)?,
            Self::PoolReguid(r) => r.encode_payload(&mut payload)?,
            Self::PoolCheckpoint(r) => {
                r.validate()?;
                push_str(&mut payload, &r.pool_name)?;
            }
            Self::PoolDiscardCheckpoint(r) => {
                r.validate()?;
                push_str(&mut payload, &r.pool_name)?;
            }
        }
        if payload.len() > ZFS_IOCTL_MAX_PAYLOAD {
            return Err(IoctlError::PayloadLengthMismatch);
        }
        let hdr = ZfsIoctlHeader {
            magic: ZFS_IOCTL_MAGIC,
            version: ZFS_IOCTL_ABI_VERSION,
            cmd: self.cmd(),
            flags,
            payload_len: payload.len() as u32,
            seq,
        };
        let mut out = Vec::with_capacity(ZFS_IOCTL_HEADER_SIZE + payload.len());
        hdr.encode_into(&mut out);
        out.extend_from_slice(&payload);
        // Zeroize temporary payload buffer in case it held LoadKey bytes.
        payload.fill(0);
        core::hint::black_box(payload.as_slice());
        Ok(out)
    }

    /// Decodes a wire envelope into `(ZfsIoctlHeader, ZfsIoctlRequest)`, failing closed on any mismatch.
    pub fn decode(buf: &[u8]) -> Result<(ZfsIoctlHeader, Self), IoctlError> {
        if buf.len() > ZFS_IOCTL_HEADER_SIZE + ZFS_IOCTL_MAX_PAYLOAD {
            return Err(IoctlError::PayloadLengthMismatch);
        }
        let hdr = ZfsIoctlHeader::decode(buf)?;
        let expected_len = ZFS_IOCTL_HEADER_SIZE
            .checked_add(hdr.payload_len as usize)
            .ok_or(IoctlError::PayloadLengthMismatch)?;
        if buf.len() < expected_len {
            return Err(IoctlError::Truncated);
        }
        if buf.len() > expected_len {
            return Err(IoctlError::TrailingBytes);
        }
        let mut cursor = &buf[ZFS_IOCTL_HEADER_SIZE..expected_len];
        let req = match hdr.cmd {
            ZfsIoctlCmd::PoolCreate => {
                let pool_name = take_str(&mut cursor)?;
                let ashift = take_u8(&mut cursor)?;
                let nparity = take_u8(&mut cursor)?;
                let disk_size = take_u64(&mut cursor)?;
                let count = take_u16(&mut cursor)? as usize;
                if count == 0 || count > 64 {
                    return Err(IoctlError::InvalidStatus);
                }
                let mut child_guids = Vec::with_capacity(count);
                for _ in 0..count {
                    child_guids.push(take_u64(&mut cursor)?);
                }
                let req = PoolCreateReq {
                    pool_name,
                    ashift,
                    nparity,
                    disk_size,
                    child_guids,
                };
                req.validate()?;
                Self::PoolCreate(req)
            }
            ZfsIoctlCmd::PoolDestroy => {
                let pool_name = take_str(&mut cursor)?;
                validate_zfs_name(&pool_name)?;
                let force = take_bool(&mut cursor)?;
                Self::PoolDestroy(PoolDestroyReq { pool_name, force })
            }
            ZfsIoctlCmd::PoolConfigs => {
                let generation = take_u64(&mut cursor)?;
                Self::PoolConfigs(PoolConfigsReq { generation })
            }
            ZfsIoctlCmd::PoolTryImport => {
                let pool_name = take_str(&mut cursor)?;
                if !pool_name.is_empty() {
                    validate_zfs_name(&pool_name)?;
                }
                let pool_guid = take_u64(&mut cursor)?;
                Self::PoolTryImport(PoolTryImportReq {
                    pool_name,
                    pool_guid,
                })
            }
            ZfsIoctlCmd::SetProp => {
                let dataset_name = take_str(&mut cursor)?;
                validate_zfs_name(&dataset_name)?;
                let prop_name = take_str(&mut cursor)?;
                validate_prop_name(&prop_name)?;
                let prop_value = take_str(&mut cursor)?;
                validate_prop_value(&prop_value)?;
                Self::SetProp(SetPropReq {
                    dataset_name,
                    prop_name,
                    prop_value,
                })
            }
            ZfsIoctlCmd::PoolSetProps => {
                let pool_name = take_str(&mut cursor)?;
                validate_zfs_name(&pool_name)?;
                let prop_name = take_str(&mut cursor)?;
                validate_prop_name(&prop_name)?;
                let prop_value = take_str(&mut cursor)?;
                validate_prop_value(&prop_value)?;
                Self::PoolSetProps(PoolSetPropsReq {
                    pool_name,
                    prop_name,
                    prop_value,
                })
            }
            ZfsIoctlCmd::PoolGetProps => {
                let pool_name = take_str(&mut cursor)?;
                validate_zfs_name(&pool_name)?;
                let prop_name = take_str(&mut cursor)?;
                if !prop_name.is_empty() {
                    validate_prop_name(&prop_name)?;
                }
                Self::PoolGetProps(PoolGetPropsReq {
                    pool_name,
                    prop_name,
                })
            }
            ZfsIoctlCmd::InheritProp => {
                let dataset_name = take_str(&mut cursor)?;
                validate_zfs_name(&dataset_name)?;
                let prop_name = take_str(&mut cursor)?;
                validate_prop_name(&prop_name)?;
                let received = take_bool(&mut cursor)?;
                Self::InheritProp(InheritPropReq {
                    dataset_name,
                    prop_name,
                    received,
                })
            }
            ZfsIoctlCmd::PoolImport => {
                let pool_name = take_str(&mut cursor)?;
                validate_zfs_name(&pool_name)?;
                let pool_guid = take_u64(&mut cursor)?;
                let readonly = take_bool(&mut cursor)?;
                Self::PoolImport(PoolImportReq {
                    pool_name,
                    pool_guid,
                    readonly,
                })
            }
            ZfsIoctlCmd::PoolStats => {
                let pool_name = take_str(&mut cursor)?;
                validate_zfs_name(&pool_name)?;
                Self::PoolStats(PoolStatsReq { pool_name })
            }
            ZfsIoctlCmd::PoolScan => {
                let pool_name = take_str(&mut cursor)?;
                validate_zfs_name(&pool_name)?;
                let mode = ScanMode::from_raw(take_u32(&mut cursor)?)?;
                Self::PoolScan(PoolScanReq { pool_name, mode })
            }
            ZfsIoctlCmd::PoolScrub => {
                let pool_name = take_str(&mut cursor)?;
                validate_zfs_name(&pool_name)?;
                let mode = ScanMode::from_raw(take_u32(&mut cursor)?)?;
                Self::PoolScrub(PoolScanReq { pool_name, mode })
            }
            ZfsIoctlCmd::Create => {
                let dataset_name = take_str(&mut cursor)?;
                validate_zfs_name(&dataset_name)?;
                let encrypted = take_bool(&mut cursor)?;
                Self::Create(DatasetCreateReq {
                    dataset_name,
                    encrypted,
                })
            }
            ZfsIoctlCmd::Destroy => {
                let ds = take_str(&mut cursor)?;
                validate_zfs_name(&ds)?;
                Self::Destroy(ds)
            }
            ZfsIoctlCmd::Snapshot => {
                let dataset_name = take_str(&mut cursor)?;
                validate_zfs_name(&dataset_name)?;
                let snap_name = take_str(&mut cursor)?;
                validate_zfs_name(&snap_name)?;
                if snap_name.contains('@') || snap_name.contains('/') {
                    return Err(IoctlError::InvalidName);
                }
                let recursive = take_bool(&mut cursor)?;
                Self::Snapshot(SnapshotReq {
                    dataset_name,
                    snap_name,
                    recursive,
                })
            }
            ZfsIoctlCmd::Clone => {
                let origin_snap = take_str(&mut cursor)?;
                validate_zfs_name(&origin_snap)?;
                if !origin_snap.contains('@') {
                    return Err(IoctlError::InvalidName);
                }
                let clone_name = take_str(&mut cursor)?;
                validate_zfs_name(&clone_name)?;
                Self::Clone(CloneReq {
                    origin_snap,
                    clone_name,
                })
            }
            ZfsIoctlCmd::Send => {
                let snap_name = take_str(&mut cursor)?;
                validate_zfs_name(&snap_name)?;
                if !snap_name.contains('@') {
                    return Err(IoctlError::InvalidName);
                }
                let dry_run = take_bool(&mut cursor)?;
                Self::Send(SendDryRunReq { snap_name, dry_run })
            }
            ZfsIoctlCmd::Recv => {
                let target_dataset = take_str(&mut cursor)?;
                validate_zfs_name(&target_dataset)?;
                let dry_run = take_bool(&mut cursor)?;
                Self::Recv(RecvDryRunReq {
                    target_dataset,
                    dry_run,
                })
            }
            ZfsIoctlCmd::LoadKey => {
                let dataset_name = take_str(&mut cursor)?;
                let fmt_byte = take_u8(&mut cursor)?;
                let format = match fmt_byte {
                    1 => KeyFormat::Raw32,
                    2 => KeyFormat::Passphrase,
                    _ => return Err(IoctlError::InvalidKeyMaterial),
                };
                let key_len = take_u16(&mut cursor)? as usize;
                let key_slice = cursor.get(..key_len).ok_or(IoctlError::Truncated)?;
                cursor = &cursor[key_len..];
                Self::LoadKey(KeyLoadReq::new(dataset_name, format, key_slice.to_vec())?)
            }
            ZfsIoctlCmd::UnloadKey => {
                let ds = take_str(&mut cursor)?;
                validate_zfs_name(&ds)?;
                Self::UnloadKey(ds)
            }
            ZfsIoctlCmd::ObjsetStats => {
                let ds = take_str(&mut cursor)?;
                validate_zfs_name(&ds)?;
                Self::ObjsetStats(ds)
            }
            ZfsIoctlCmd::DatasetListNext => {
                let ds = take_str(&mut cursor)?;
                validate_zfs_name(&ds)?;
                Self::DatasetListNext(ds)
            }
            ZfsIoctlCmd::SnapshotListNext => {
                let ds = take_str(&mut cursor)?;
                validate_zfs_name(&ds)?;
                Self::SnapshotListNext(ds)
            }
            ZfsIoctlCmd::Rollback => {
                let snap_name = take_str(&mut cursor)?;
                validate_zfs_name(&snap_name)?;
                if !snap_name.contains('@') {
                    return Err(IoctlError::InvalidName);
                }
                let recursive = take_bool(&mut cursor)?;
                Self::Rollback(RollbackReq {
                    snap_name,
                    recursive,
                })
            }
            ZfsIoctlCmd::Rename => {
                let src_name = take_str(&mut cursor)?;
                validate_zfs_name(&src_name)?;
                let dst_name = take_str(&mut cursor)?;
                validate_zfs_name(&dst_name)?;
                let recursive = take_bool(&mut cursor)?;
                Self::Rename(RenameReq {
                    src_name,
                    dst_name,
                    recursive,
                })
            }
            ZfsIoctlCmd::Hold => {
                let snap_name = take_str(&mut cursor)?;
                validate_zfs_name(&snap_name)?;
                if !snap_name.contains('@') {
                    return Err(IoctlError::InvalidName);
                }
                let tag = take_str(&mut cursor)?;
                validate_zfs_name(&tag)?;
                if tag.contains('@') || tag.contains('/') {
                    return Err(IoctlError::InvalidName);
                }
                Self::Hold(HoldReq { snap_name, tag })
            }
            ZfsIoctlCmd::Release => {
                let snap_name = take_str(&mut cursor)?;
                validate_zfs_name(&snap_name)?;
                if !snap_name.contains('@') {
                    return Err(IoctlError::InvalidName);
                }
                let tag = take_str(&mut cursor)?;
                validate_zfs_name(&tag)?;
                if tag.contains('@') || tag.contains('/') {
                    return Err(IoctlError::InvalidName);
                }
                Self::Release(HoldReq { snap_name, tag })
            }
            ZfsIoctlCmd::GetHolds => {
                let snap = take_str(&mut cursor)?;
                validate_zfs_name(&snap)?;
                if !snap.contains('@') {
                    return Err(IoctlError::InvalidName);
                }
                Self::GetHolds(snap)
            }
            ZfsIoctlCmd::PoolLabelClear => {
                let vdev_path = take_str(&mut cursor)?;
                if vdev_path.is_empty()
                    || vdev_path.len() >= ZFS_MAX_NAME_LEN
                    || vdev_path.bytes().any(|b| b == 0 || b.is_ascii_control())
                {
                    return Err(IoctlError::InvalidName);
                }
                let force = take_bool(&mut cursor)?;
                Self::PoolLabelClear(PoolLabelClearReq { vdev_path, force })
            }
            ZfsIoctlCmd::PoolExport => {
                let pool_name = take_str(&mut cursor)?;
                validate_zfs_name(&pool_name)?;
                let force = take_bool(&mut cursor)?;
                Self::PoolExport(PoolExportReq { pool_name, force })
            }
            ZfsIoctlCmd::Promote => {
                let clone_name = take_str(&mut cursor)?;
                validate_zfs_name(&clone_name)?;
                Self::Promote(PromoteReq { clone_name })
            }
            ZfsIoctlCmd::PoolTrim => {
                let pool_name = take_str(&mut cursor)?;
                validate_zfs_name(&pool_name)?;
                let vdev_name = take_str(&mut cursor)?;
                if !vdev_name.is_empty()
                    && (vdev_name.len() >= ZFS_MAX_NAME_LEN
                        || vdev_name.bytes().any(|b| b == 0 || b.is_ascii_control()))
                {
                    return Err(IoctlError::InvalidName);
                }
                let cmd = TrimCmd::from_raw(take_u32(&mut cursor)?)?;
                let rate = take_u64(&mut cursor)?;
                let secure = take_bool(&mut cursor)?;
                Self::PoolTrim(PoolTrimReq {
                    pool_name,
                    vdev_name,
                    cmd,
                    rate,
                    secure,
                })
            }
            ZfsIoctlCmd::ChangeKey => {
                let dataset_name = take_str(&mut cursor)?;
                let fmt_byte = take_u8(&mut cursor)?;
                let format = match fmt_byte {
                    1 => KeyFormat::Raw32,
                    2 => KeyFormat::Passphrase,
                    _ => return Err(IoctlError::InvalidKeyMaterial),
                };
                let key_len = take_u16(&mut cursor)? as usize;
                let key_slice = cursor.get(..key_len).ok_or(IoctlError::Truncated)?;
                cursor = &cursor[key_len..];
                Self::ChangeKey(KeyLoadReq::new(dataset_name, format, key_slice.to_vec())?)
            }
            ZfsIoctlCmd::Mount => {
                let dataset_name = take_str(&mut cursor)?;
                validate_zfs_name(&dataset_name)?;
                let mountpoint = take_str(&mut cursor)?;
                if mountpoint.is_empty()
                    || mountpoint.len() >= ZFS_MAX_NAME_LEN
                    || mountpoint.bytes().any(|b| b == 0 || b.is_ascii_control())
                {
                    return Err(IoctlError::InvalidName);
                }
                let readonly = take_bool(&mut cursor)?;
                let nomount = take_bool(&mut cursor)?;
                Self::Mount(MountReq {
                    dataset_name,
                    mountpoint,
                    readonly,
                    nomount,
                })
            }
            ZfsIoctlCmd::VdevAdd => Self::VdevAdd(VdevAddReq::decode_payload(&mut cursor)?),
            ZfsIoctlCmd::VdevRemove => {
                Self::VdevRemove(VdevRemoveReq::decode_payload(&mut cursor)?)
            }
            ZfsIoctlCmd::VdevSetState => {
                Self::VdevSetState(VdevSetStateReq::decode_payload(&mut cursor)?)
            }
            ZfsIoctlCmd::VdevAttach => {
                Self::VdevAttach(VdevAttachReq::decode_payload(&mut cursor)?)
            }
            ZfsIoctlCmd::VdevDetach => {
                Self::VdevDetach(VdevDetachReq::decode_payload(&mut cursor)?)
            }
            ZfsIoctlCmd::PoolClear => Self::PoolClear(PoolClearReq::decode_payload(&mut cursor)?),
            ZfsIoctlCmd::VdevSplit => Self::VdevSplit(VdevSplitReq::decode_payload(&mut cursor)?),
            ZfsIoctlCmd::PoolReguid => {
                Self::PoolReguid(PoolReguidReq::decode_payload(&mut cursor)?)
            }
            ZfsIoctlCmd::PoolCheckpoint => {
                let pool_name = take_str(&mut cursor)?;
                validate_zfs_name(&pool_name)?;
                Self::PoolCheckpoint(PoolCheckpointReq { pool_name })
            }
            ZfsIoctlCmd::PoolDiscardCheckpoint => {
                let pool_name = take_str(&mut cursor)?;
                validate_zfs_name(&pool_name)?;
                Self::PoolDiscardCheckpoint(PoolDiscardCheckpointReq { pool_name })
            }
        };
        if !cursor.is_empty() {
            return Err(IoctlError::TrailingBytes);
        }
        Ok((hdr, req))
    }
}

/// Reply status code for `/dev/zfs` ioctl responses.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplyStatus {
    /// Operation succeeded (`0`).
    Ok = 0,
    /// Target pool or dataset was not found (`ENOENT`).
    NotFound = 2,
    /// Target is read-only (`EROFS`).
    ReadOnly = 30,
    /// Invalid argument (`EINVAL`).
    InvalidArg = 22,
    /// Checksum or authentication failure (`EIO`).
    IoChecksum = 5,
    /// Target is still in use, e.g. a key with mounted datasets (`EBUSY`).
    Busy = 16,
    /// Operation or property is not yet supported (`EOPNOTSUPP`).
    NotSupported = 95,
}

impl ReplyStatus {
    /// Decodes a raw status code, failing closed on unknown values.
    pub const fn from_raw(raw: u32) -> Result<Self, IoctlError> {
        match raw {
            0 => Ok(Self::Ok),
            2 => Ok(Self::NotFound),
            5 => Ok(Self::IoChecksum),
            16 => Ok(Self::Busy),
            22 => Ok(Self::InvalidArg),
            30 => Ok(Self::ReadOnly),
            95 => Ok(Self::NotSupported),
            _ => Err(IoctlError::InvalidStatus),
        }
    }
}

/// Typed `/dev/zfs` reply envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZfsIoctlReply {
    /// Echoed command discriminant.
    pub cmd: ZfsIoctlCmd,
    /// Echoed sequence number.
    pub seq: u32,
    /// Result status.
    pub status: ReplyStatus,
    /// Committed transaction group (`txg`) if applicable.
    pub txg: u64,
    /// Checksum errors observed if applicable.
    pub checksum_errors: u64,
    /// Bytes examined or estimated stream size.
    pub bytes: u64,
}

impl ZfsIoctlReply {
    /// Fixed frame size for reading one reply from the character device.
    pub const WIRE_SIZE: usize = ZFS_IOCTL_HEADER_SIZE + 28;

    /// Serializes the reply envelope (`24`-byte header + `28`-byte fixed payload = `52` bytes).
    pub fn encode(&self) -> Vec<u8> {
        let hdr = ZfsIoctlHeader {
            magic: ZFS_IOCTL_MAGIC,
            version: ZFS_IOCTL_ABI_VERSION,
            cmd: self.cmd,
            flags: 0,
            payload_len: 28,
            seq: self.seq,
        };
        let mut out = Vec::with_capacity(Self::WIRE_SIZE);
        hdr.encode_into(&mut out);
        out.extend_from_slice(&(self.status as u32).to_le_bytes());
        out.extend_from_slice(&self.txg.to_le_bytes());
        out.extend_from_slice(&self.checksum_errors.to_le_bytes());
        out.extend_from_slice(&self.bytes.to_le_bytes());
        out
    }

    /// Decodes a 52-byte reply envelope, failing closed on truncation, trailing bytes, or bad fields.
    pub fn decode(buf: &[u8]) -> Result<Self, IoctlError> {
        let hdr = ZfsIoctlHeader::decode(buf)?;
        if hdr.payload_len != 28 {
            return Err(IoctlError::PayloadLengthMismatch);
        }
        let expected_len = Self::WIRE_SIZE;
        if buf.len() < expected_len {
            return Err(IoctlError::Truncated);
        }
        if buf.len() > expected_len {
            return Err(IoctlError::TrailingBytes);
        }
        let mut cursor = &buf[ZFS_IOCTL_HEADER_SIZE..expected_len];
        let status = ReplyStatus::from_raw(take_u32(&mut cursor)?)?;
        let txg = take_u64(&mut cursor)?;
        let checksum_errors = take_u64(&mut cursor)?;
        let bytes = take_u64(&mut cursor)?;
        Ok(Self {
            cmd: hdr.cmd,
            seq: hdr.seq,
            status,
            txg,
            checksum_errors,
            bytes,
        })
    }
}

/// Alias for [`ZfsIoctlReply`] used by `/dev/zfs` transport handlers.
pub type ZfsIoctlResponse = ZfsIoctlReply;

/// Packed binary `/dev/zfs` transport frame codec (fail-closed framing).
pub struct DevZfsTransportCodec;

impl DevZfsTransportCodec {
    /// Encodes a [`ZfsIoctlRequest`] into a framed `/dev/zfs` transport buffer.
    pub fn encode_request(
        req: &ZfsIoctlRequest,
        seq: u32,
        flags: u32,
    ) -> Result<Vec<u8>, IoctlError> {
        req.encode(seq, flags)
    }

    /// Decodes a framed `/dev/zfs` request buffer, failing closed on any mismatch.
    pub fn decode_request(buf: &[u8]) -> Result<(ZfsIoctlHeader, ZfsIoctlRequest), IoctlError> {
        ZfsIoctlRequest::decode(buf)
    }

    /// Encodes a [`ZfsIoctlResponse`] into a 52-byte `/dev/zfs` transport buffer.
    pub fn encode_response(resp: &ZfsIoctlResponse) -> Vec<u8> {
        resp.encode()
    }

    /// Decodes a 52-byte `/dev/zfs` response buffer, failing closed on any mismatch.
    pub fn decode_response(buf: &[u8]) -> Result<ZfsIoctlResponse, IoctlError> {
        ZfsIoctlResponse::decode(buf)
    }
}

fn push_str(out: &mut Vec<u8>, s: &str) -> Result<(), IoctlError> {
    let b = s.as_bytes();
    if b.len() > u16::MAX as usize {
        return Err(IoctlError::InvalidName);
    }
    out.extend_from_slice(&(b.len() as u16).to_le_bytes());
    out.extend_from_slice(b);
    Ok(())
}

fn take_u8(cursor: &mut &[u8]) -> Result<u8, IoctlError> {
    let (&b, rest) = cursor.split_first().ok_or(IoctlError::Truncated)?;
    *cursor = rest;
    Ok(b)
}

fn take_bool(cursor: &mut &[u8]) -> Result<bool, IoctlError> {
    match take_u8(cursor)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(IoctlError::InvalidStatus),
    }
}

fn take_u16(cursor: &mut &[u8]) -> Result<u16, IoctlError> {
    let head = cursor.get(..2).ok_or(IoctlError::Truncated)?;
    *cursor = &cursor[2..];
    Ok(u16::from_le_bytes([head[0], head[1]]))
}

fn take_u32(cursor: &mut &[u8]) -> Result<u32, IoctlError> {
    let head = cursor.get(..4).ok_or(IoctlError::Truncated)?;
    *cursor = &cursor[4..];
    Ok(u32::from_le_bytes([head[0], head[1], head[2], head[3]]))
}

fn take_u64(cursor: &mut &[u8]) -> Result<u64, IoctlError> {
    let head = cursor.get(..8).ok_or(IoctlError::Truncated)?;
    *cursor = &cursor[8..];
    Ok(u64::from_le_bytes([
        head[0], head[1], head[2], head[3], head[4], head[5], head[6], head[7],
    ]))
}

fn take_str(cursor: &mut &[u8]) -> Result<String, IoctlError> {
    let len = take_u16(cursor)? as usize;
    let slice = cursor.get(..len).ok_or(IoctlError::Truncated)?;
    *cursor = &cursor[len..];
    let s = core::str::from_utf8(slice).map_err(|_| IoctlError::InvalidName)?;
    Ok(String::from(s))
}

fn read_u32(buf: &[u8], off: usize) -> Result<u32, IoctlError> {
    let slice = buf.get(off..off + 4).ok_or(IoctlError::Truncated)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}
