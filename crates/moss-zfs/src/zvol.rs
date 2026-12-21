//! Pure-safe `#![no_std]` OpenZFS ZVOL block-device layer.
//!
//! Implements the on-disk and runtime semantics for ZFS volumes (`DMU_OT_ZVOL`,
//! `DMU_OT_ZVOL_PROP`, `DMU_OST_ZVOL`) matching OpenZFS `2.4.5`:
//! - Exact constants (`ZVOL_OBJ = 1`, `ZVOL_ZAP_OBJ = 2`, `ZVOL_DEFAULT_BLOCKSIZE = 16 KiB`),
//! - Sparse (thin) and thick `volsize` / `volblocksize` / `refreservation` validation,
//! - Safe `/dev/zvol/<pool>/<vol>` and snapshot path formatting with traversal rejection,
//! - `zfs create [-s] [-b blocksize] [-p] [-o prop=val]... -V <size> <pool>/<vol>` parsing,
//! - Copy-on-write snapshot volumes with read-only views and block-sharing accounting,
//! - `BLKDISCARD`/TRIM hole punching and dynamic `volsize` resize with reservation checks.
//!
//! This module is intentionally self-contained (`core` + `alloc` only) and contains
//! zero `unsafe` code so it can be compiled and verified standalone or re-exported
//! directly as `moss_zfs::zvol`.

#![allow(dead_code)]

use alloc::{
    boxed::Box,
    collections::BTreeMap,
    format,
    string::{String, ToString},
    sync::Arc,
    vec,
    vec::Vec,
};
use core::fmt;

/// OpenZFS `dmu_object_type_t::DMU_OT_ZVOL` (`UINT8`).
pub const DMU_OT_ZVOL: u8 = 23;
/// OpenZFS `dmu_object_type_t::DMU_OT_ZVOL_PROP` (`ZAP`).
pub const DMU_OT_ZVOL_PROP: u8 = 24;
/// OpenZFS `dmu_objset_type_t::DMU_OST_ZVOL`.
pub const DMU_OST_ZVOL: u64 = 3;
/// OpenZFS `ZVOL_OBJ`: data object inside a ZVOL objset.
pub const ZVOL_OBJ: u64 = 1;
/// OpenZFS `ZVOL_ZAP_OBJ`: property ZAP object inside a ZVOL objset.
pub const ZVOL_ZAP_OBJ: u64 = 2;
/// `ZVOL_ZAP_OBJ` key holding the 64-bit volume size in bytes.
pub const ZVOL_ZAP_KEY_SIZE: &str = "size";
/// `ZVOL_ZAP_OBJ` key holding the optional write-cache-enabled flag.
pub const ZVOL_ZAP_KEY_WCE: &str = "wce";
/// Logical block/sector size (`SPA_MINBLOCKSIZE = 512` bytes).
pub const SECTOR_SIZE: u64 = 512;
/// Minimum allowed `volblocksize` (`SPA_MINBLOCKSIZE = 512` bytes).
pub const ZVOL_MIN_BLOCKSIZE: u64 = 512;
/// Default OpenZFS `volblocksize` (`ZVOL_DEFAULT_BLOCKSIZE = 16 KiB`).
pub const ZVOL_DEFAULT_BLOCKSIZE: u64 = 16 * 1024;
/// Legacy maximum `volblocksize` without `large_blocks` (`SPA_OLD_MAXBLOCKSIZE = 128 KiB`).
pub const ZVOL_OLD_MAX_BLOCKSIZE: u64 = 128 * 1024;
/// Default maximum `volblocksize` with `large_blocks` enabled (`1 MiB`).
pub const ZVOL_DEFAULT_MAX_BLOCKSIZE: u64 = 1024 * 1024;
/// Architectural OpenZFS maximum `volblocksize` (`SPA_MAXBLOCKSIZE = 16 MiB`).
pub const ZVOL_SPA_MAX_BLOCKSIZE: u64 = 16 * 1024 * 1024;
/// Device node directory prefix for exported ZVOLs.
pub const ZVOL_DEV_PREFIX: &str = "/dev/zvol/";
/// Assumed indirect block size used for conservative thick `refreservation` overhead.
const ZVOL_INDIRECT_BLOCK_SIZE: u64 = 128 * 1024;
/// Size of one OpenZFS `blkptr_t` in bytes.
const BLKPTR_SIZE: u64 = 128;
/// Fan-out of one 128 KiB indirect block (`1024` block pointers).
const INDIRECT_FANOUT: u64 = ZVOL_INDIRECT_BLOCK_SIZE / BLKPTR_SIZE;

/// OpenZFS `zfs_volmode_t` property values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum ZvolMode {
    /// Inherit/platform default (`ZFS_VOLMODE_DEFAULT = 0`, equivalent to `dev` on Linux).
    #[default]
    Default = 0,
    /// GEOM provider (`ZFS_VOLMODE_GEOM = 1`, FreeBSD).
    Geom = 1,
    /// Raw/block device node (`ZFS_VOLMODE_DEV = 2`).
    Dev = 2,
    /// Do not expose a device node (`ZFS_VOLMODE_NONE = 3`).
    None = 3,
}

impl ZvolMode {
    /// Parses a `volmode` property value (`default`, `full`, `geom`, `dev`, `none`).
    pub fn parse(raw: &str) -> Result<Self, ZvolError> {
        match raw.trim() {
            "default" => Ok(Self::Default),
            "full" | "geom" => Ok(Self::Geom),
            "dev" => Ok(Self::Dev),
            "none" => Ok(Self::None),
            _ => Err(ZvolError::InvalidCreateSpec("invalid volmode value")),
        }
    }

    /// Returns the canonical OpenZFS property name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Geom => "geom",
            Self::Dev => "dev",
            Self::None => "none",
        }
    }

    /// Returns `true` when this mode should expose a `/dev/zvol/...` device node.
    #[must_use]
    pub const fn exposes_dev_node(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Errors produced by ZVOL validation, creation, I/O, snapshots, or metadata encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZvolError {
    /// `volsize` was zero.
    ZeroVolsize,
    /// `volsize` was not an exact multiple of `volblocksize`.
    UnalignedVolsize { volsize: u64, volblocksize: u64 },
    /// `volblocksize` was outside bounds or not a power of two.
    InvalidVolblocksize(u64),
    /// `volblocksize > 128 KiB` requested without `feature@large_blocks`.
    LargeBlocksDisabled(u64),
    /// `volblocksize` exceeded the pool's configured maximum record/block size.
    VolblocksizeTooLarge {
        volblocksize: u64,
        max_recordsize: u64,
    },
    /// Pool, volume, or snapshot name was empty or contained invalid/traversal characters.
    InvalidName(&'static str),
    /// Offset/length arithmetic overflowed or violated alignment rules.
    InvalidRange,
    /// Read, write, or discard extended past `volsize`.
    OutOfBounds { offset: u64, len: u64, volsize: u64 },
    /// Mutation attempted on a read-only volume or snapshot view.
    ReadOnly,
    /// Available pool space was insufficient for the requested `refreservation` or write.
    NoSpace { required: u64, available: u64 },
    /// Named snapshot does not exist on this volume.
    SnapshotNotFound,
    /// Named snapshot already exists on this volume.
    SnapshotExists,
    /// Snapshot or volume is busy (for example, held or actively mounted/pinned).
    Busy,
    /// Invalid or unsupported `zfs create -V` option or size string.
    InvalidCreateSpec(&'static str),
    /// On-disk `ZVOL_ZAP_OBJ` metadata was malformed or incomplete.
    InvalidMetadata(&'static str),
}

impl fmt::Display for ZvolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroVolsize => f.write_str("volsize cannot be zero"),
            Self::UnalignedVolsize {
                volsize,
                volblocksize,
            } => write!(
                f,
                "volsize {volsize} must be a multiple of volblocksize {volblocksize}"
            ),
            Self::InvalidVolblocksize(bs) => write!(f, "invalid volblocksize {bs}"),
            Self::LargeBlocksDisabled(bs) => {
                write!(f, "volblocksize {bs} requires feature@large_blocks")
            }
            Self::VolblocksizeTooLarge {
                volblocksize,
                max_recordsize,
            } => write!(
                f,
                "volblocksize {volblocksize} exceeds max recordsize {max_recordsize}"
            ),
            Self::InvalidName(msg) => write!(f, "invalid zvol name: {msg}"),
            Self::InvalidRange => f.write_str("invalid or overflowing zvol byte range"),
            Self::OutOfBounds {
                offset,
                len,
                volsize,
            } => write!(f, "zvol range [{offset}..+{len}) exceeds volsize {volsize}"),
            Self::ReadOnly => f.write_str("zvol is read-only"),
            Self::NoSpace {
                required,
                available,
            } => write!(
                f,
                "insufficient pool space: need {required} bytes, {available} available"
            ),
            Self::SnapshotNotFound => f.write_str("zvol snapshot not found"),
            Self::SnapshotExists => f.write_str("zvol snapshot already exists"),
            Self::Busy => f.write_str("zvol or snapshot is busy"),
            Self::InvalidCreateSpec(msg) => write!(f, "invalid zfs create -V spec: {msg}"),
            Self::InvalidMetadata(msg) => write!(f, "invalid zvol metadata: {msg}"),
        }
    }
}

/// Validates an OpenZFS `volblocksize` value against alignment, range, and feature rules.
pub const fn validate_volblocksize(
    volblocksize: u64,
    large_blocks_enabled: bool,
    max_recordsize: u64,
) -> Result<(), ZvolError> {
    if volblocksize < ZVOL_MIN_BLOCKSIZE
        || volblocksize > ZVOL_SPA_MAX_BLOCKSIZE
        || !volblocksize.is_power_of_two()
    {
        return Err(ZvolError::InvalidVolblocksize(volblocksize));
    }
    if volblocksize > ZVOL_OLD_MAX_BLOCKSIZE {
        if !large_blocks_enabled {
            return Err(ZvolError::LargeBlocksDisabled(volblocksize));
        }
        if volblocksize > max_recordsize {
            return Err(ZvolError::VolblocksizeTooLarge {
                volblocksize,
                max_recordsize,
            });
        }
    }
    Ok(())
}

/// Validates a `volsize` / `volblocksize` pair matching OpenZFS `zvol_check_volsize`.
pub const fn validate_volsize(volsize: u64, volblocksize: u64) -> Result<(), ZvolError> {
    if volblocksize < ZVOL_MIN_BLOCKSIZE
        || volblocksize > ZVOL_SPA_MAX_BLOCKSIZE
        || !volblocksize.is_power_of_two()
    {
        return Err(ZvolError::InvalidVolblocksize(volblocksize));
    }
    if volsize == 0 {
        return Err(ZvolError::ZeroVolsize);
    }
    if !volsize.is_multiple_of(volblocksize) {
        return Err(ZvolError::UnalignedVolsize {
            volsize,
            volblocksize,
        });
    }
    Ok(())
}

/// Computes the conservative thick `refreservation` for a non-sparse ZVOL,
/// covering `volsize` plus estimated indirect-block metadata bytes.
pub fn compute_thick_refreservation(volsize: u64, volblocksize: u64) -> Result<u64, ZvolError> {
    validate_volsize(volsize, volblocksize)?;
    let mut level_blocks = volsize / volblocksize;
    let mut metadata_blocks = 0u64;
    while level_blocks > 1 {
        let parents = level_blocks.div_ceil(INDIRECT_FANOUT);
        metadata_blocks = metadata_blocks
            .checked_add(parents)
            .ok_or(ZvolError::InvalidRange)?;
        level_blocks = parents;
    }
    let metadata_bytes = metadata_blocks
        .checked_mul(ZVOL_INDIRECT_BLOCK_SIZE)
        .ok_or(ZvolError::InvalidRange)?;
    volsize
        .checked_add(metadata_bytes)
        .ok_or(ZvolError::InvalidRange)
}

/// Validates a single ZFS dataset/pool/snapshot component (no `/`, `\0`, `.`, `..`, `@`, or control chars).
pub fn validate_component(name: &str) -> Result<(), ZvolError> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(ZvolError::InvalidName("empty or dot component"));
    }
    if name.len() > 255 {
        return Err(ZvolError::InvalidName("component exceeds 255 bytes"));
    }
    for b in name.bytes() {
        let ok = b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'.');
        if !ok {
            return Err(ZvolError::InvalidName("disallowed character in component"));
        }
    }
    Ok(())
}

/// Validates a pool name and volume dataset path (which may contain `/` for nested datasets).
pub fn validate_zvol_path(pool: &str, vol: &str) -> Result<(), ZvolError> {
    validate_component(pool)?;
    if vol.is_empty() {
        return Err(ZvolError::InvalidName("empty volume name"));
    }
    for seg in vol.split('/') {
        validate_component(seg)?;
    }
    Ok(())
}

/// Builds the canonical `/dev/zvol/<pool>/<vol>` device node path.
pub fn zvol_dev_path(pool: &str, vol: &str) -> Result<String, ZvolError> {
    validate_zvol_path(pool, vol)?;
    Ok(format!("{ZVOL_DEV_PREFIX}{pool}/{vol}"))
}

/// Builds the canonical `/dev/zvol/<pool>/<vol>@<snap>` snapshot device node path.
pub fn zvol_snap_dev_path(pool: &str, vol: &str, snap: &str) -> Result<String, ZvolError> {
    validate_zvol_path(pool, vol)?;
    validate_component(snap)?;
    Ok(format!("{ZVOL_DEV_PREFIX}{pool}/{vol}@{snap}"))
}

/// Parses a ZFS `<pool>/<vol>[@<snap>]` dataset identifier into `(pool, vol, snap)`.
pub fn split_zvol_dataset(full: &str) -> Result<(&str, &str, Option<&str>), ZvolError> {
    if full.is_empty() {
        return Err(ZvolError::InvalidName("empty dataset path"));
    }
    let (base, snap) = match full.split_once('@') {
        Some((b, s)) => {
            if s.contains('@') {
                return Err(ZvolError::InvalidName("multiple '@' in dataset name"));
            }
            validate_component(s)?;
            (b, Some(s))
        }
        None => (full, None),
    };
    let (pool, vol) = base
        .split_once('/')
        .ok_or(ZvolError::InvalidName("expected <pool>/<vol>"))?;
    validate_zvol_path(pool, vol)?;
    Ok((pool, vol, snap))
}

/// Parses an integer byte size with optional OpenZFS SI/binary suffix (`K`, `M`, `G`, `T`, `P`,
/// `E`, optional `i`, optional `B`, case-insensitive). All arithmetic is checked `u64`.
pub fn parse_size_bytes(raw: &str) -> Result<u64, ZvolError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(ZvolError::InvalidCreateSpec("empty size string"));
    }
    let digit_end = s
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(s.len());
    if digit_end == 0 {
        return Err(ZvolError::InvalidCreateSpec("size must start with digits"));
    }
    let num: u64 = s[..digit_end]
        .parse()
        .map_err(|_| ZvolError::InvalidCreateSpec("size integer overflow"))?;
    let suffix = s[digit_end..].trim().to_ascii_lowercase();
    let mult: u64 = match suffix.as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        "t" | "tb" | "tib" => 1024u64 * 1024 * 1024 * 1024,
        "p" | "pb" | "pib" => 1024u64 * 1024 * 1024 * 1024 * 1024,
        "e" | "eb" | "eib" => 1024u64 * 1024 * 1024 * 1024 * 1024 * 1024,
        _ => return Err(ZvolError::InvalidCreateSpec("unknown size suffix")),
    };
    num.checked_mul(mult)
        .ok_or(ZvolError::InvalidCreateSpec("scaled size overflow"))
}

/// Checked range helper verifying `[offset, offset + len)` lies inside `volsize`.
pub const fn checked_volume_range(offset: u64, len: u64, volsize: u64) -> Result<u64, ZvolError> {
    let Some(end) = offset.checked_add(len) else {
        return Err(ZvolError::InvalidRange);
    };
    if end > volsize {
        return Err(ZvolError::OutOfBounds {
            offset,
            len,
            volsize,
        });
    }
    Ok(end)
}

/// Returns the inclusive `(first_blk, last_blk)` covering non-empty `[offset, offset + len)`.
pub const fn covered_block_span(
    offset: u64,
    len: u64,
    volblocksize: u64,
) -> Result<Option<(u64, u64)>, ZvolError> {
    if volblocksize < ZVOL_MIN_BLOCKSIZE
        || volblocksize > ZVOL_SPA_MAX_BLOCKSIZE
        || !volblocksize.is_power_of_two()
    {
        return Err(ZvolError::InvalidVolblocksize(volblocksize));
    }
    if len == 0 {
        return Ok(None);
    }
    let Some(end) = offset.checked_add(len) else {
        return Err(ZvolError::InvalidRange);
    };
    let first = offset / volblocksize;
    let last = (end - 1) / volblocksize;
    Ok(Some((first, last)))
}

/// On-disk metadata representation of a ZVOL objset (`DMU_OST_ZVOL`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZvolDmuMetadata {
    /// Objset type (`DMU_OST_ZVOL = 3`).
    pub objset_type: u64,
    /// Data object ID (`ZVOL_OBJ = 1`).
    pub data_obj: u64,
    /// Data object type (`DMU_OT_ZVOL = 23`).
    pub data_obj_type: u8,
    /// Property ZAP object ID (`ZVOL_ZAP_OBJ = 2`).
    pub prop_zap_obj: u64,
    /// Property ZAP object type (`DMU_OT_ZVOL_PROP = 24`).
    pub prop_zap_obj_type: u8,
    /// Logical volume capacity in bytes (`ZVOL_ZAP_KEY_SIZE = "size"`).
    pub volsize: u64,
    /// Block size stored in `ZVOL_OBJ`'s `dn_datablkszsec * 512`.
    pub volblocksize: u64,
    /// Optional write-cache-enabled flag (`ZVOL_ZAP_KEY_WCE = "wce"`).
    pub wce: bool,
}

impl ZvolDmuMetadata {
    /// Builds canonical OpenZFS metadata for a ZVOL.
    pub const fn new(volsize: u64, volblocksize: u64, wce: bool) -> Result<Self, ZvolError> {
        match validate_volsize(volsize, volblocksize) {
            Ok(()) => Ok(Self {
                objset_type: DMU_OST_ZVOL,
                data_obj: ZVOL_OBJ,
                data_obj_type: DMU_OT_ZVOL,
                prop_zap_obj: ZVOL_ZAP_OBJ,
                prop_zap_obj_type: DMU_OT_ZVOL_PROP,
                volsize,
                volblocksize,
                wce,
            }),
            Err(e) => Err(e),
        }
    }

    /// Encodes the `ZVOL_ZAP_OBJ` key/value pairs (`"size"`, `"wce"`).
    #[must_use]
    pub fn encode_zap_pairs(&self) -> Vec<(String, u64)> {
        vec![
            (ZVOL_ZAP_KEY_SIZE.to_string(), self.volsize),
            (ZVOL_ZAP_KEY_WCE.to_string(), u64::from(self.wce)),
        ]
    }

    /// Decodes `ZVOL_ZAP_OBJ` key/value pairs and validates against `volblocksize`.
    pub fn decode_zap_pairs(pairs: &[(String, u64)], volblocksize: u64) -> Result<Self, ZvolError> {
        let mut volsize: Option<u64> = None;
        let mut wce = true;
        for (k, v) in pairs {
            match k.as_str() {
                ZVOL_ZAP_KEY_SIZE => volsize = Some(*v),
                ZVOL_ZAP_KEY_WCE => wce = *v != 0,
                _ => {}
            }
        }
        let size = volsize.ok_or(ZvolError::InvalidMetadata("missing ZVOL 'size' ZAP key"))?;
        Self::new(size, volblocksize, wce)
    }

    /// Returns `dn_datablkszsec` (`volblocksize / 512`) for `ZVOL_OBJ`.
    #[must_use]
    pub const fn datablkszsec(&self) -> u16 {
        (self.volblocksize / SECTOR_SIZE) as u16
    }
}

/// Parameters describing a `zfs create -V` volume creation request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZvolCreateSpec {
    /// Pool name component.
    pub pool: String,
    /// Relative volume dataset name (may include `/` for nested datasets).
    pub volume: String,
    /// Logical volume capacity in bytes.
    pub volsize: u64,
    /// Block size in bytes (default [`ZVOL_DEFAULT_BLOCKSIZE`]).
    pub volblocksize: u64,
    /// Sparse (thin-provisioned) flag (`-s`).
    pub sparse: bool,
    /// Create missing parent datasets (`-p`).
    pub create_parents: bool,
    /// Explicit `refreservation` override (if `None`, derived from `sparse`).
    pub explicit_refreservation: Option<u64>,
    /// Initial read-only flag (`-o readonly=on`).
    pub readonly: bool,
    /// Write-cache enabled flag.
    pub wce: bool,
    /// Device exposure mode (`volmode`).
    pub volmode: ZvolMode,
    /// Requested compression property name (informational metadata).
    pub compression: Option<String>,
}

impl ZvolCreateSpec {
    /// Returns the effective `refreservation` in bytes.
    pub fn effective_refreservation(&self) -> Result<u64, ZvolError> {
        if let Some(explicit) = self.explicit_refreservation {
            return Ok(explicit);
        }
        if self.sparse {
            Ok(0)
        } else {
            compute_thick_refreservation(self.volsize, self.volblocksize)
        }
    }
}

fn parse_bool_prop(val: &str) -> Result<bool, ZvolError> {
    match val.trim() {
        "on" | "true" | "1" => Ok(true),
        "off" | "false" | "0" => Ok(false),
        _ => Err(ZvolError::InvalidCreateSpec("expected on/off property")),
    }
}

/// Parses `zfs create` arguments for a volume (`-V <size>`).
///
/// Accepts flags before the dataset name in OpenZFS order:
/// `[-s] [-p] [-b <blocksize>] [-o <prop>=<val>]... -V <size> <pool>/<vol>`.
pub fn parse_create_volume_args(args: &[&str]) -> Result<ZvolCreateSpec, ZvolError> {
    let mut sparse = false;
    let mut create_parents = false;
    let mut volblocksize = ZVOL_DEFAULT_BLOCKSIZE;
    let mut volsize: Option<u64> = None;
    let mut explicit_refreservation: Option<u64> = None;
    let mut readonly = false;
    let mut wce = true;
    let mut volmode = ZvolMode::Default;
    let mut compression: Option<String> = None;
    let mut positional: Option<&str> = None;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i];
        match arg {
            "-s" => sparse = true,
            "-p" => create_parents = true,
            "-b" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or(ZvolError::InvalidCreateSpec("missing -b argument"))?;
                volblocksize = parse_size_bytes(raw)?;
            }
            "-V" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or(ZvolError::InvalidCreateSpec("missing -V argument"))?;
                volsize = Some(parse_size_bytes(raw)?);
            }
            "-o" => {
                i += 1;
                let kv = args
                    .get(i)
                    .ok_or(ZvolError::InvalidCreateSpec("missing -o argument"))?;
                let (k, v) = kv
                    .split_once('=')
                    .ok_or(ZvolError::InvalidCreateSpec("expected -o key=value"))?;
                match k.trim() {
                    "volsize" => volsize = Some(parse_size_bytes(v)?),
                    "volblocksize" => volblocksize = parse_size_bytes(v)?,
                    "refreservation" => {
                        if v.trim() == "none" {
                            explicit_refreservation = Some(0);
                        } else {
                            explicit_refreservation = Some(parse_size_bytes(v)?);
                        }
                    }
                    "readonly" => readonly = parse_bool_prop(v)?,
                    "volmode" => volmode = ZvolMode::parse(v)?,
                    "compression" | "compress" => {
                        compression = Some(v.trim().to_string());
                    }
                    "wce" => wce = parse_bool_prop(v)?,
                    _ => {
                        return Err(ZvolError::InvalidCreateSpec(
                            "unsupported zvol creation property",
                        ));
                    }
                }
            }
            _ if arg.starts_with("-b") && arg.len() > 2 => {
                volblocksize = parse_size_bytes(&arg[2..])?;
            }
            _ if arg.starts_with("-V") && arg.len() > 2 => {
                volsize = Some(parse_size_bytes(&arg[2..])?);
            }
            _ if arg.starts_with('-') => {
                return Err(ZvolError::InvalidCreateSpec("unknown zfs create -V flag"));
            }
            _ => {
                if positional.is_some() {
                    return Err(ZvolError::InvalidCreateSpec(
                        "unexpected extra positional argument",
                    ));
                }
                positional = Some(arg);
            }
        }
        i += 1;
    }

    let size = volsize.ok_or(ZvolError::InvalidCreateSpec("missing -V <volsize>"))?;
    let ds = positional.ok_or(ZvolError::InvalidCreateSpec("missing <pool>/<vol>"))?;
    let (pool, volume, snap) = split_zvol_dataset(ds)?;
    if snap.is_some() {
        return Err(ZvolError::InvalidName(
            "cannot create snapshot with zfs create -V",
        ));
    }
    validate_volsize(size, volblocksize)?;

    Ok(ZvolCreateSpec {
        pool: pool.to_string(),
        volume: volume.to_string(),
        volsize: size,
        volblocksize,
        sparse,
        create_parents,
        explicit_refreservation,
        readonly,
        wce,
        volmode,
        compression,
    })
}

/// Immutable copy-on-write snapshot of a [`ZvolDevice`].
#[derive(Debug, Clone)]
pub struct ZvolSnapshot {
    name: String,
    volsize: u64,
    volblocksize: u64,
    blocks: BTreeMap<u64, Arc<[u8]>>,
    held: bool,
}

impl ZvolSnapshot {
    /// Snapshot name (component after `@`).
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Logical volume capacity at snapshot creation time.
    #[must_use]
    pub const fn volsize(&self) -> u64 {
        self.volsize
    }

    /// Block size at snapshot creation time.
    #[must_use]
    pub const fn volblocksize(&self) -> u64 {
        self.volblocksize
    }

    /// Returns whether this snapshot has an active hold preventing destruction.
    #[must_use]
    pub const fn is_held(&self) -> bool {
        self.held
    }

    /// Number of allocated data blocks referenced by this snapshot.
    #[must_use]
    pub fn allocated_blocks(&self) -> usize {
        self.blocks.len()
    }

    /// Reads bytes from the immutable snapshot volume; holes return zeroes.
    pub fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<usize, ZvolError> {
        let len = out.len() as u64;
        checked_volume_range(offset, len, self.volsize)?;
        read_from_block_map(&self.blocks, self.volblocksize, offset, out);
        Ok(out.len())
    }
}

/// Read-only device view bound to a [`ZvolSnapshot`].
#[derive(Debug, Clone)]
pub struct ZvolSnapshotView {
    dev_path: String,
    snapshot: ZvolSnapshot,
}

impl ZvolSnapshotView {
    /// Canonical `/dev/zvol/<pool>/<vol>@<snap>` path.
    #[must_use]
    pub fn dev_path(&self) -> &str {
        &self.dev_path
    }

    /// Logical volume capacity in bytes.
    #[must_use]
    pub const fn volsize(&self) -> u64 {
        self.snapshot.volsize
    }

    /// Block size in bytes.
    #[must_use]
    pub const fn volblocksize(&self) -> u64 {
        self.snapshot.volblocksize
    }

    /// Reads bytes from the snapshot view.
    pub fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<usize, ZvolError> {
        self.snapshot.read_at(offset, out)
    }

    /// Rejects writes unconditionally because snapshots are immutable.
    pub fn write_at(&mut self, _offset: u64, _data: &[u8]) -> Result<usize, ZvolError> {
        Err(ZvolError::ReadOnly)
    }

    /// Rejects discards unconditionally because snapshots are immutable.
    pub fn trim_discard(&mut self, _offset: u64, _len: u64) -> Result<u64, ZvolError> {
        Err(ZvolError::ReadOnly)
    }
}

/// Runtime accounting and configuration snapshot for a [`ZvolDevice`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZvolStats {
    /// Logical volume capacity in bytes.
    pub volsize: u64,
    /// Block size in bytes.
    pub volblocksize: u64,
    /// Active `refreservation` in bytes.
    pub refreservation: u64,
    /// Bytes allocated exclusively by the live volume head (not shared with snapshots).
    pub unique_head_bytes: u64,
    /// Total bytes referenced by the live volume head.
    pub referenced_bytes: u64,
    /// Total unique data blocks across head and all snapshots.
    pub total_unique_blocks: usize,
    /// Number of allocated head blocks currently shared with at least one snapshot.
    pub shared_head_blocks: usize,
    /// Whether the volume was created sparse (`-s`).
    pub sparse: bool,
    /// Read-only state.
    pub readonly: bool,
    /// Write-cache enabled state.
    pub wce: bool,
    /// Active `volmode`.
    pub volmode: ZvolMode,
    /// Number of snapshots currently attached.
    pub snapshot_count: usize,
    /// Cumulative `read_at` calls.
    pub reads: u64,
    /// Cumulative `write_at` calls.
    pub writes: u64,
    /// Cumulative `trim_discard` calls.
    pub trims: u64,
    /// Cumulative bytes released or zeroed by `trim_discard`.
    pub bytes_trimmed: u64,
}

fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

fn read_from_block_map(
    blocks: &BTreeMap<u64, Arc<[u8]>>,
    volblocksize: u64,
    offset: u64,
    out: &mut [u8],
) {
    let mut done = 0usize;
    let bs = volblocksize as usize;
    while done < out.len() {
        let cur = offset + (done as u64);
        let blk_idx = cur / volblocksize;
        let blk_off = (cur % volblocksize) as usize;
        let chunk = (bs - blk_off).min(out.len() - done);
        match blocks.get(&blk_idx) {
            Some(buf) => out[done..done + chunk].copy_from_slice(&buf[blk_off..blk_off + chunk]),
            None => out[done..done + chunk].fill(0),
        }
        done += chunk;
    }
}

/// Pure-safe in-memory ZVOL block-device state machine supporting sparse/thick
/// reservation accounting, copy-on-write snapshots, trim/discard, and resizing.
#[derive(Debug)]
pub struct ZvolDevice {
    pool: String,
    volume: String,
    dev_path: String,
    volsize: u64,
    volblocksize: u64,
    refreservation: u64,
    sparse: bool,
    readonly: bool,
    wce: bool,
    volmode: ZvolMode,
    large_blocks_enabled: bool,
    max_recordsize: u64,
    blocks: BTreeMap<u64, Arc<[u8]>>,
    snapshots: BTreeMap<String, ZvolSnapshot>,
    reads: u64,
    writes: u64,
    trims: u64,
    bytes_trimmed: u64,
}

impl ZvolDevice {
    /// Creates a new ZVOL validating `volblocksize`, `volsize`, path, and thick reservation
    /// against `pool_free_bytes`.
    pub fn new(
        spec: ZvolCreateSpec,
        pool_free_bytes: u64,
        large_blocks_enabled: bool,
    ) -> Result<Self, ZvolError> {
        let max_recordsize = if large_blocks_enabled {
            ZVOL_DEFAULT_MAX_BLOCKSIZE
        } else {
            ZVOL_OLD_MAX_BLOCKSIZE
        };
        Self::with_max_recordsize(spec, pool_free_bytes, large_blocks_enabled, max_recordsize)
    }

    /// Creates a new ZVOL with an explicit `max_recordsize` limit.
    pub fn with_max_recordsize(
        spec: ZvolCreateSpec,
        pool_free_bytes: u64,
        large_blocks_enabled: bool,
        max_recordsize: u64,
    ) -> Result<Self, ZvolError> {
        let dev_path = zvol_dev_path(&spec.pool, &spec.volume)?;
        validate_volblocksize(spec.volblocksize, large_blocks_enabled, max_recordsize)?;
        validate_volsize(spec.volsize, spec.volblocksize)?;
        let refreservation = spec.effective_refreservation()?;
        if refreservation > pool_free_bytes {
            return Err(ZvolError::NoSpace {
                required: refreservation,
                available: pool_free_bytes,
            });
        }
        Ok(Self {
            pool: spec.pool,
            volume: spec.volume,
            dev_path,
            volsize: spec.volsize,
            volblocksize: spec.volblocksize,
            refreservation,
            sparse: spec.sparse,
            readonly: spec.readonly,
            wce: spec.wce,
            volmode: spec.volmode,
            large_blocks_enabled,
            max_recordsize,
            blocks: BTreeMap::new(),
            snapshots: BTreeMap::new(),
            reads: 0,
            writes: 0,
            trims: 0,
            bytes_trimmed: 0,
        })
    }

    /// Pool name component.
    #[must_use]
    pub fn pool(&self) -> &str {
        &self.pool
    }

    /// Relative volume name.
    #[must_use]
    pub fn volume(&self) -> &str {
        &self.volume
    }

    /// Canonical `/dev/zvol/<pool>/<vol>` path.
    #[must_use]
    pub fn dev_path(&self) -> &str {
        &self.dev_path
    }

    /// Canonical snapshot device path `/dev/zvol/<pool>/<vol>@<snap>`.
    pub fn snapshot_dev_path(&self, snap: &str) -> Result<String, ZvolError> {
        zvol_snap_dev_path(&self.pool, &self.volume, snap)
    }

    /// Current logical volume size in bytes.
    #[must_use]
    pub const fn volsize(&self) -> u64 {
        self.volsize
    }

    /// Immutable volume block size in bytes.
    #[must_use]
    pub const fn volblocksize(&self) -> u64 {
        self.volblocksize
    }

    /// Current `refreservation` in bytes.
    #[must_use]
    pub const fn refreservation(&self) -> u64 {
        self.refreservation
    }

    /// Whether the volume is sparse (thin-provisioned).
    #[must_use]
    pub const fn is_sparse(&self) -> bool {
        self.sparse
    }

    /// Whether writes and trims are currently rejected.
    #[must_use]
    pub const fn is_readonly(&self) -> bool {
        self.readonly
    }

    /// Updates read-only status.
    pub fn set_readonly(&mut self, readonly: bool) {
        self.readonly = readonly;
    }

    /// Returns the active write-cache-enabled flag.
    #[must_use]
    pub const fn wce(&self) -> bool {
        self.wce
    }

    /// Updates the write-cache-enabled flag.
    pub fn set_wce(&mut self, wce: bool) {
        self.wce = wce;
    }

    /// Returns the active `volmode`.
    #[must_use]
    pub const fn volmode(&self) -> ZvolMode {
        self.volmode
    }

    /// Updates `volmode`.
    pub fn set_volmode(&mut self, volmode: ZvolMode) {
        self.volmode = volmode;
    }

    /// Returns canonical on-disk DMU metadata for this ZVOL.
    pub const fn dmu_metadata(&self) -> Result<ZvolDmuMetadata, ZvolError> {
        ZvolDmuMetadata::new(self.volsize, self.volblocksize, self.wce)
    }

    /// Reads bytes from `[offset, offset + out.len())`; unallocated blocks read as zeroes.
    pub fn read_at(&mut self, offset: u64, out: &mut [u8]) -> Result<usize, ZvolError> {
        checked_volume_range(offset, out.len() as u64, self.volsize)?;
        read_from_block_map(&self.blocks, self.volblocksize, offset, out);
        self.reads = self.reads.saturating_add(1);
        Ok(out.len())
    }

    /// Writes bytes to `[offset, offset + data.len())` with copy-on-write snapshot isolation
    /// and automatic hole preservation for all-zero unallocated writes.
    pub fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize, ZvolError> {
        if self.readonly {
            return Err(ZvolError::ReadOnly);
        }
        checked_volume_range(offset, data.len() as u64, self.volsize)?;
        let bs = self.volblocksize as usize;
        let mut done = 0usize;
        while done < data.len() {
            let cur = offset + (done as u64);
            let blk_idx = cur / self.volblocksize;
            let blk_off = (cur % self.volblocksize) as usize;
            let chunk = (bs - blk_off).min(data.len() - done);
            let slice = &data[done..done + chunk];

            if let Some(existing) = self.blocks.get_mut(&blk_idx) {
                if &existing[blk_off..blk_off + chunk] != slice {
                    if Arc::strong_count(existing) == 1 {
                        let buf = Arc::get_mut(existing).expect("unique Arc checked above");
                        buf[blk_off..blk_off + chunk].copy_from_slice(slice);
                    } else {
                        let mut owned: Box<[u8]> = existing.as_ref().into();
                        owned[blk_off..blk_off + chunk].copy_from_slice(slice);
                        *existing = Arc::from(owned);
                    }
                }
            } else if !is_all_zero(slice) {
                let mut owned = vec![0u8; bs].into_boxed_slice();
                owned[blk_off..blk_off + chunk].copy_from_slice(slice);
                self.blocks.insert(blk_idx, Arc::from(owned));
            }
            done += chunk;
        }
        self.writes = self.writes.saturating_add(1);
        Ok(data.len())
    }

    /// Performs TRIM/DISCARD over `[offset, offset + len)`.
    ///
    /// Fully covered blocks are removed from the live head map (leaving any
    /// snapshot references intact). Partially covered allocated blocks have
    /// only the discarded sub-range zeroed via CoW.
    pub fn trim_discard(&mut self, offset: u64, len: u64) -> Result<u64, ZvolError> {
        if self.readonly {
            return Err(ZvolError::ReadOnly);
        }
        checked_volume_range(offset, len, self.volsize)?;
        let Some((first_blk, last_blk)) = covered_block_span(offset, len, self.volblocksize)?
        else {
            return Ok(0);
        };
        let end = offset + len;
        let bs = self.volblocksize as usize;
        let mut reclaimed = 0u64;

        for blk_idx in first_blk..=last_blk {
            let blk_start = blk_idx * self.volblocksize;
            let blk_end = blk_start + self.volblocksize;
            let full_cover = offset <= blk_start && end >= blk_end;
            if full_cover {
                if self.blocks.remove(&blk_idx).is_some() {
                    reclaimed = reclaimed.saturating_add(self.volblocksize);
                }
            } else if let Some(existing) = self.blocks.get_mut(&blk_idx) {
                let z_start = (offset.saturating_sub(blk_start)) as usize;
                let z_end = (end.min(blk_end) - blk_start) as usize;
                if z_end <= bs && !is_all_zero(&existing[z_start..z_end]) {
                    if Arc::strong_count(existing) == 1 {
                        let buf = Arc::get_mut(existing).expect("unique Arc checked above");
                        buf[z_start..z_end].fill(0);
                    } else {
                        let mut owned: Box<[u8]> = existing.as_ref().into();
                        owned[z_start..z_end].fill(0);
                        *existing = Arc::from(owned);
                    }
                    reclaimed = reclaimed.saturating_add((z_end - z_start) as u64);
                }
                if is_all_zero(existing) {
                    self.blocks.remove(&blk_idx);
                }
            }
        }
        self.trims = self.trims.saturating_add(1);
        self.bytes_trimmed = self.bytes_trimmed.saturating_add(reclaimed);
        Ok(reclaimed)
    }

    /// Resizes `volsize`, enforcing alignment, thick reservation delta against
    /// `pool_free_bytes`, and discarding tail blocks beyond `new_volsize` on shrink.
    pub fn resize(&mut self, new_volsize: u64, pool_free_bytes: u64) -> Result<(), ZvolError> {
        if self.readonly {
            return Err(ZvolError::ReadOnly);
        }
        validate_volblocksize(
            self.volblocksize,
            self.large_blocks_enabled,
            self.max_recordsize,
        )?;
        validate_volsize(new_volsize, self.volblocksize)?;
        let new_refres = if self.sparse {
            0
        } else {
            compute_thick_refreservation(new_volsize, self.volblocksize)?
        };
        if new_refres > self.refreservation {
            let delta = new_refres - self.refreservation;
            if delta > pool_free_bytes {
                return Err(ZvolError::NoSpace {
                    required: delta,
                    available: pool_free_bytes,
                });
            }
        }
        if new_volsize < self.volsize {
            let first_drop = new_volsize / self.volblocksize;
            self.blocks.retain(|&idx, _| idx < first_drop);
        }
        self.volsize = new_volsize;
        self.refreservation = new_refres;
        Ok(())
    }

    /// Creates an immutable copy-on-write snapshot sharing current block allocations in O(blocks).
    pub fn create_snapshot(&mut self, name: &str) -> Result<(), ZvolError> {
        validate_component(name)?;
        if self.snapshots.contains_key(name) {
            return Err(ZvolError::SnapshotExists);
        }
        let snap = ZvolSnapshot {
            name: name.to_string(),
            volsize: self.volsize,
            volblocksize: self.volblocksize,
            blocks: self.blocks.clone(),
            held: false,
        };
        self.snapshots.insert(name.to_string(), snap);
        Ok(())
    }

    /// Returns `true` if a snapshot with `name` exists.
    #[must_use]
    pub fn has_snapshot(&self, name: &str) -> bool {
        self.snapshots.contains_key(name)
    }

    /// Lists attached snapshot names in deterministic sorted order.
    #[must_use]
    pub fn snapshot_names(&self) -> Vec<String> {
        self.snapshots.keys().cloned().collect()
    }

    /// Sets or clears the hold state on a named snapshot.
    pub fn set_snapshot_hold(&mut self, name: &str, held: bool) -> Result<(), ZvolError> {
        let snap = self
            .snapshots
            .get_mut(name)
            .ok_or(ZvolError::SnapshotNotFound)?;
        snap.held = held;
        Ok(())
    }

    /// Reads bytes directly from a named snapshot.
    pub fn read_snapshot(
        &self,
        name: &str,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, ZvolError> {
        let snap = self
            .snapshots
            .get(name)
            .ok_or(ZvolError::SnapshotNotFound)?;
        snap.read_at(offset, out)
    }

    /// Opens a standalone read-only [`ZvolSnapshotView`] for a named snapshot.
    pub fn open_snapshot_view(&self, name: &str) -> Result<ZvolSnapshotView, ZvolError> {
        let snap = self
            .snapshots
            .get(name)
            .ok_or(ZvolError::SnapshotNotFound)?;
        let dev_path = self.snapshot_dev_path(name)?;
        Ok(ZvolSnapshotView {
            dev_path,
            snapshot: snap.clone(),
        })
    }

    /// Destroys a snapshot unless it is currently held (`ZvolError::Busy`).
    pub fn destroy_snapshot(&mut self, name: &str) -> Result<(), ZvolError> {
        let snap = self
            .snapshots
            .get(name)
            .ok_or(ZvolError::SnapshotNotFound)?;
        if snap.held {
            return Err(ZvolError::Busy);
        }
        self.snapshots.remove(name);
        Ok(())
    }

    /// Computes live volume accounting and snapshot block-sharing statistics.
    #[must_use]
    pub fn stats(&self) -> ZvolStats {
        let mut unique_ptrs: BTreeMap<usize, ()> = BTreeMap::new();
        for buf in self.blocks.values() {
            unique_ptrs.insert(Arc::as_ptr(buf).cast::<u8>() as usize, ());
        }
        let mut shared_head_blocks = 0usize;
        let mut unique_head_blocks = 0usize;
        for buf in self.blocks.values() {
            if Arc::strong_count(buf) > 1 {
                shared_head_blocks += 1;
            } else {
                unique_head_blocks += 1;
            }
        }
        for snap in self.snapshots.values() {
            for buf in snap.blocks.values() {
                unique_ptrs.insert(Arc::as_ptr(buf).cast::<u8>() as usize, ());
            }
        }
        let referenced_bytes = (self.blocks.len() as u64).saturating_mul(self.volblocksize);
        let unique_head_bytes = (unique_head_blocks as u64).saturating_mul(self.volblocksize);
        debug_assert_eq!(unique_head_blocks + shared_head_blocks, self.blocks.len());
        ZvolStats {
            volsize: self.volsize,
            volblocksize: self.volblocksize,
            refreservation: self.refreservation,
            unique_head_bytes,
            referenced_bytes,
            total_unique_blocks: unique_ptrs.len(),
            shared_head_blocks,
            sparse: self.sparse,
            readonly: self.readonly,
            wce: self.wce,
            volmode: self.volmode,
            snapshot_count: self.snapshots.len(),
            reads: self.reads,
            writes: self.writes,
            trims: self.trims,
            bytes_trimmed: self.bytes_trimmed,
        }
    }

    /// Checks internal structural invariants across head blocks, snapshots, and `volsize`.
    #[must_use]
    pub fn check_invariants(&self) -> bool {
        if validate_volsize(self.volsize, self.volblocksize).is_err() {
            return false;
        }
        let max_blocks = self.volsize / self.volblocksize;
        if self.blocks.keys().any(|&idx| idx >= max_blocks) {
            return false;
        }
        if self
            .blocks
            .values()
            .any(|b| b.len() as u64 != self.volblocksize)
        {
            return false;
        }
        for snap in self.snapshots.values() {
            if validate_volsize(snap.volsize, snap.volblocksize).is_err() {
                return false;
            }
            let snap_max = snap.volsize / snap.volblocksize;
            if snap.blocks.keys().any(|&idx| idx >= snap_max) {
                return false;
            }
        }
        true
    }
}

#[cfg(kani)]
pub mod kani_proofs {
    use super::{
        ZVOL_DEFAULT_MAX_BLOCKSIZE, ZVOL_OLD_MAX_BLOCKSIZE, ZVOL_SPA_MAX_BLOCKSIZE,
        checked_volume_range, compute_thick_refreservation, covered_block_span, validate_component,
        validate_volblocksize, validate_volsize,
    };

    #[kani::proof]
    fn kani_volblocksize_and_volsize_validation_sound() {
        let bs: u64 = kani::any();
        let volsize: u64 = kani::any();
        let large: bool = kani::any();
        let max_rec = if large {
            ZVOL_DEFAULT_MAX_BLOCKSIZE
        } else {
            ZVOL_OLD_MAX_BLOCKSIZE
        };
        if validate_volblocksize(bs, large, max_rec).is_ok() {
            assert!(bs >= 512 && bs <= ZVOL_SPA_MAX_BLOCKSIZE);
            assert!(bs.is_power_of_two());
            if !large {
                assert!(bs <= ZVOL_OLD_MAX_BLOCKSIZE);
            } else {
                assert!(bs <= max_rec);
            }
        }
        if validate_volsize(volsize, bs).is_ok() {
            assert!(volsize > 0);
            assert!(bs.is_power_of_two());
            assert!(volsize % bs == 0);
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_thick_refreservation_monotonic_and_no_overflow() {
        let shift: u32 = kani::any();
        let bounded_shift = 9 + (shift % 12); // 512..=1 MiB
        let bs = 1u64 << bounded_shift;
        let blocks: u64 = kani::any();
        let bounded_blocks = 1 + (blocks % 4096);
        let volsize = bs * bounded_blocks;
        let res = compute_thick_refreservation(volsize, bs).expect("bounded thick reservation");
        assert!(res >= volsize);
        let larger = bs * (bounded_blocks + 1);
        let res2 = compute_thick_refreservation(larger, bs).expect("larger reservation");
        assert!(res2 >= res);
    }

    #[kani::proof]
    fn kani_zvol_range_bounds_and_block_span_no_overflow() {
        let offset: u64 = kani::any();
        let len: u64 = kani::any();
        let volsize: u64 = kani::any();
        let shift: u32 = kani::any();
        let bs = 1u64 << (9 + (shift % 12));
        if let Ok(end) = checked_volume_range(offset, len, volsize) {
            assert!(end >= offset && end >= len && end <= volsize);
            if let Some((first, last)) = covered_block_span(offset, len, bs).expect("valid span") {
                assert!(first <= last);
                assert!(first == offset / bs);
                assert!(last == (end - 1) / bs);
            } else {
                assert!(len == 0);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_zvol_component_validation_rejects_traversal() {
        let raw: [u8; 4] = kani::any();
        if let Ok(s) = core::str::from_utf8(&raw)
            && validate_component(s).is_ok()
        {
            assert!(!s.is_empty());
            assert!(s != "." && s != "..");
            assert!(!s.contains('/') && !s.contains('\0') && !s.contains('@'));
        }
    }
}
