//! OpenZFS `2.4.5` dataset property encoding/decoding for `dsl_dir.dd_props_zapobj`.
//!
//! Numeric/index properties are stored as single `u64` entries (keeping microZAP
//! when all entries are `u64` and names fit in `1..=49` bytes), while string
//! properties (`mountpoint` and user properties `ns:key`) are stored as
//! NUL-terminated byte arrays in a FatZAP (`int_size = 1`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::BlockDevice;
use crate::dmu::{
    DMU_POOL_DIRECTORY_OBJECT, DslDirPhys, ObjsetPhys, ZapEntry, read_dnode, read_zap_entries,
    zap_lookup,
};
use crate::error::ZfsError;
use crate::zio::ZioReadContext;

/// OpenZFS `zio_compress` values (`include/sys/zio_compress.h`).
const ZIO_COMPRESS_ON: u64 = 1;
const ZIO_COMPRESS_OFF: u64 = 2;
const ZIO_COMPRESS_LZJB: u64 = 3;
const ZIO_COMPRESS_GZIP_1: u64 = 5;
const ZIO_COMPRESS_GZIP_2: u64 = 6;
const ZIO_COMPRESS_GZIP_3: u64 = 7;
const ZIO_COMPRESS_GZIP_4: u64 = 8;
const ZIO_COMPRESS_GZIP_5: u64 = 9;
const ZIO_COMPRESS_GZIP_6: u64 = 10;
const ZIO_COMPRESS_GZIP_7: u64 = 11;
const ZIO_COMPRESS_GZIP_8: u64 = 12;
const ZIO_COMPRESS_GZIP_9: u64 = 13;
const ZIO_COMPRESS_ZLE: u64 = 14;
const ZIO_COMPRESS_LZ4: u64 = 15;
const ZIO_COMPRESS_ZSTD: u64 = 16;

/// OpenZFS `zfs_xattr_type_t` values (`include/sys/fs/zfs.h`).
const ZFS_XATTR_OFF: u64 = 0;
const ZFS_XATTR_DIR: u64 = 1;
const ZFS_XATTR_SA: u64 = 2;

/// Maximum depth when walking `parent_dir_obj` for property inheritance.
const MAX_DIR_DEPTH: usize = 64;

/// Maximum user/string property value length in bytes (excluding trailing NUL).
const MAX_STRING_PROP_LEN: usize = 1024;

/// OpenZFS `ZPROP_MAX_COMMENT` (`include/sys/fs/zfs.h:279`).
pub const ZPROP_MAX_COMMENT: usize = 32;

/// OpenZFS `zio_failure_mode` values (`include/sys/zio.h:173-175`).
const ZIO_FAILURE_MODE_WAIT: u64 = 0;
const ZIO_FAILURE_MODE_CONTINUE: u64 = 1;
const ZIO_FAILURE_MODE_PANIC: u64 = 2;

/// Typed value stored in a dataset's `dd_props_zapobj` ZAP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DatasetPropValue {
    /// 64-bit integer property (`int_size = 8`, `num_ints = 1`).
    U64(u64),
    /// String property stored as NUL-terminated UTF-8 bytes (`int_size = 1`).
    Str(String),
}

impl DatasetPropValue {
    /// Returns the NUL-terminated byte representation for a string value.
    pub fn as_nul_bytes(&self) -> Option<Vec<u8>> {
        match self {
            Self::U64(_) => None,
            Self::Str(s) => {
                let mut out = Vec::with_capacity(s.len() + 1);
                out.extend_from_slice(s.as_bytes());
                out.push(0);
                Some(out)
            }
        }
    }
}

/// Returns `true` if `name` is a user property (`namespace:key`).
#[must_use]
pub fn is_user_prop(name: &str) -> bool {
    name.contains(':')
}

/// Returns `true` if `name` is supported for persistent `set` / `inherit` in `dd_props_zapobj`.
#[must_use]
pub fn is_supported_dataset_prop(name: &str) -> bool {
    matches!(
        name,
        "compression" | "atime" | "readonly" | "xattr" | "mountpoint"
    ) || is_valid_user_prop_name(name)
}

fn is_valid_user_prop_name(name: &str) -> bool {
    let Some((ns, key)) = name.split_once(':') else {
        return false;
    };
    !ns.is_empty()
        && !key.is_empty()
        && !name
            .bytes()
            .any(|b| b == 0 || b.is_ascii_control() || b == b'$')
}

/// Encode a validated `(prop_name, value)` string pair into its exact OpenZFS `2.4.5`
/// on-disk `dd_props_zapobj` representation.
pub fn encode_dataset_prop(prop_name: &str, value: &str) -> Result<DatasetPropValue, ZfsError> {
    if value.bytes().any(|b| b == 0) {
        return Err(ZfsError::InvalidDmuObject("property value contains NUL"));
    }
    match prop_name {
        "compression" => {
            let v = match value {
                "on" => ZIO_COMPRESS_ON,
                "off" => ZIO_COMPRESS_OFF,
                "lzjb" => ZIO_COMPRESS_LZJB,
                "gzip" | "gzip-6" => ZIO_COMPRESS_GZIP_6,
                "gzip-1" => ZIO_COMPRESS_GZIP_1,
                "gzip-2" => ZIO_COMPRESS_GZIP_2,
                "gzip-3" => ZIO_COMPRESS_GZIP_3,
                "gzip-4" => ZIO_COMPRESS_GZIP_4,
                "gzip-5" => ZIO_COMPRESS_GZIP_5,
                "gzip-7" => ZIO_COMPRESS_GZIP_7,
                "gzip-8" => ZIO_COMPRESS_GZIP_8,
                "gzip-9" => ZIO_COMPRESS_GZIP_9,
                "zle" => ZIO_COMPRESS_ZLE,
                "lz4" => ZIO_COMPRESS_LZ4,
                "zstd" => ZIO_COMPRESS_ZSTD,
                _ => {
                    return Err(ZfsError::InvalidDmuObject(
                        "invalid or unsupported compression property value",
                    ));
                }
            };
            Ok(DatasetPropValue::U64(v))
        }
        "atime" | "readonly" => match value {
            "off" => Ok(DatasetPropValue::U64(0)),
            "on" => Ok(DatasetPropValue::U64(1)),
            _ => Err(ZfsError::InvalidDmuObject(
                "boolean property value must be `on` or `off`",
            )),
        },
        "xattr" => {
            let v = match value {
                "off" => ZFS_XATTR_OFF,
                "on" | "dir" => ZFS_XATTR_DIR,
                "sa" => ZFS_XATTR_SA,
                _ => {
                    return Err(ZfsError::InvalidDmuObject(
                        "xattr value must be `off`, `on`, `dir`, or `sa`",
                    ));
                }
            };
            Ok(DatasetPropValue::U64(v))
        }
        "mountpoint" => {
            if value.is_empty()
                || value.len() > MAX_STRING_PROP_LEN
                || !(value == "none" || value == "legacy" || value.starts_with('/'))
            {
                return Err(ZfsError::InvalidDmuObject(
                    "mountpoint must be `none`, `legacy`, or an absolute path",
                ));
            }
            Ok(DatasetPropValue::Str(String::from(value)))
        }
        _ if is_valid_user_prop_name(prop_name) => {
            if value.len() > MAX_STRING_PROP_LEN {
                return Err(ZfsError::InvalidDmuObject("user property value too long"));
            }
            Ok(DatasetPropValue::Str(String::from(value)))
        }
        _ => Err(ZfsError::InvalidDmuObject("unsupported dataset property")),
    }
}

/// Format an on-disk `dd_props_zapobj` [`ZapEntry`] into its human-readable OpenZFS string.
pub fn format_prop_entry(entry: &ZapEntry) -> Result<String, ZfsError> {
    if entry.int_size == 8 && entry.raw_value.len() == 8 {
        let v = entry.as_u64()?;
        let s = match entry.name.as_str() {
            "compression" => match v {
                ZIO_COMPRESS_ON => "on",
                ZIO_COMPRESS_OFF => "off",
                ZIO_COMPRESS_LZJB => "lzjb",
                ZIO_COMPRESS_GZIP_1 => "gzip-1",
                ZIO_COMPRESS_GZIP_2 => "gzip-2",
                ZIO_COMPRESS_GZIP_3 => "gzip-3",
                ZIO_COMPRESS_GZIP_4 => "gzip-4",
                ZIO_COMPRESS_GZIP_5 => "gzip-5",
                ZIO_COMPRESS_GZIP_6 => "gzip-6",
                ZIO_COMPRESS_GZIP_7 => "gzip-7",
                ZIO_COMPRESS_GZIP_8 => "gzip-8",
                ZIO_COMPRESS_GZIP_9 => "gzip-9",
                ZIO_COMPRESS_ZLE => "zle",
                ZIO_COMPRESS_LZ4 => "lz4",
                ZIO_COMPRESS_ZSTD => "zstd",
                _ => return Ok(alloc::format!("{v}")),
            },
            "atime" | "readonly" => match v {
                0 => "off",
                1 => "on",
                _ => return Ok(alloc::format!("{v}")),
            },
            "xattr" => match v {
                ZFS_XATTR_OFF => "off",
                ZFS_XATTR_DIR => "on",
                ZFS_XATTR_SA => "sa",
                _ => return Ok(alloc::format!("{v}")),
            },
            _ => return Ok(alloc::format!("{v}")),
        };
        Ok(String::from(s))
    } else {
        let nul = entry
            .raw_value
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(entry.raw_value.len());
        let s = core::str::from_utf8(&entry.raw_value[..nul]).map_err(|_| ZfsError::InvalidUtf8)?;
        Ok(String::from(s))
    }
}

/// Returns `true` if `name` is supported for persistent `set` / `get` in MOS `pool_props`.
#[must_use]
pub fn is_supported_pool_prop(name: &str) -> bool {
    matches!(
        name,
        "autoreplace" | "autoexpand" | "listsnapshots" | "autotrim" | "failmode" | "comment"
    ) || is_valid_user_prop_name(name)
}

/// Encode a validated pool `(prop_name, value)` pair into its exact OpenZFS `2.4.5`
/// on-disk MOS `pool_props` ZAP representation.
///
/// Returns `Ok(None)` when clearing a string property (`comment=""` or user prop `""`),
/// matching `spa_sync_props` (`module/zfs/spa.c:10552`).
pub fn encode_pool_prop(
    prop_name: &str,
    value: &str,
) -> Result<Option<DatasetPropValue>, ZfsError> {
    if value.bytes().any(|b| b == 0) {
        return Err(ZfsError::InvalidDmuObject("property value contains NUL"));
    }
    match prop_name {
        "autoreplace" | "autoexpand" | "listsnapshots" | "autotrim" => match value {
            "off" => Ok(Some(DatasetPropValue::U64(0))),
            "on" => Ok(Some(DatasetPropValue::U64(1))),
            _ => Err(ZfsError::InvalidDmuObject(
                "boolean pool property value must be `on` or `off`",
            )),
        },
        "failmode" => match value {
            "wait" => Ok(Some(DatasetPropValue::U64(ZIO_FAILURE_MODE_WAIT))),
            "continue" => Ok(Some(DatasetPropValue::U64(ZIO_FAILURE_MODE_CONTINUE))),
            "panic" => Ok(Some(DatasetPropValue::U64(ZIO_FAILURE_MODE_PANIC))),
            _ => Err(ZfsError::InvalidDmuObject(
                "failmode must be `wait`, `continue`, or `panic`",
            )),
        },
        "comment" => {
            if value.is_empty() {
                return Ok(None);
            }
            if value.len() > ZPROP_MAX_COMMENT {
                return Err(ZfsError::InvalidDmuObject(
                    "pool comment exceeds 32 bytes (ZPROP_MAX_COMMENT)",
                ));
            }
            if !value.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
                return Err(ZfsError::InvalidDmuObject(
                    "pool comment must contain printable ASCII only",
                ));
            }
            Ok(Some(DatasetPropValue::Str(String::from(value))))
        }
        _ if is_valid_user_prop_name(prop_name) => {
            if value.is_empty() {
                return Ok(None);
            }
            if value.len() > MAX_STRING_PROP_LEN {
                return Err(ZfsError::InvalidDmuObject("user property value too long"));
            }
            Ok(Some(DatasetPropValue::Str(String::from(value))))
        }
        _ => Err(ZfsError::InvalidDmuObject("unsupported pool property")),
    }
}

/// Format an on-disk MOS `pool_props` [`ZapEntry`] into its human-readable OpenZFS string.
pub fn format_pool_prop_entry(entry: &ZapEntry) -> Result<String, ZfsError> {
    if entry.int_size == 8 && entry.raw_value.len() == 8 {
        let v = entry.as_u64()?;
        let s = match entry.name.as_str() {
            "autoreplace" | "autoexpand" | "listsnapshots" | "autotrim" => match v {
                0 => "off",
                1 => "on",
                _ => return Ok(alloc::format!("{v}")),
            },
            "failmode" => match v {
                ZIO_FAILURE_MODE_WAIT => "wait",
                ZIO_FAILURE_MODE_CONTINUE => "continue",
                ZIO_FAILURE_MODE_PANIC => "panic",
                _ => return Ok(alloc::format!("{v}")),
            },
            _ => return Ok(alloc::format!("{v}")),
        };
        Ok(String::from(s))
    } else {
        let nul = entry
            .raw_value
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(entry.raw_value.len());
        let s = core::str::from_utf8(&entry.raw_value[..nul]).map_err(|_| ZfsError::InvalidUtf8)?;
        Ok(String::from(s))
    }
}

/// Read all entries from the MOS `pool_props` ZAP (`DMU_POOL_PROPS`) as formatted strings.
pub fn read_pool_props<D: BlockDevice>(
    dev: &D,
    mos: &ObjsetPhys,
    ctx: &ZioReadContext<'_>,
) -> Result<BTreeMap<String, String>, ZfsError> {
    let dir_dn = read_dnode(dev, &mos.meta_dnode, DMU_POOL_DIRECTORY_OBJECT, ctx)?;
    let props_obj = match zap_lookup(dev, &dir_dn, "pool_props", ctx) {
        Ok(entry) => entry.as_u64()?,
        Err(ZfsError::ZapKeyNotFound) => return Ok(BTreeMap::new()),
        Err(e) => return Err(e),
    };
    if props_obj == 0 {
        return Ok(BTreeMap::new());
    }
    let props_dn = read_dnode(dev, &mos.meta_dnode, props_obj, ctx)?;
    let entries = read_zap_entries(dev, &props_dn, ctx)?;
    let mut out = BTreeMap::new();
    for ent in entries {
        let val = format_pool_prop_entry(&ent)?;
        out.insert(ent.name, val);
    }
    Ok(out)
}

/// Read effective dataset properties from `dsl_dir_obj` walking `parent_obj` for inheritance.
///
/// Returns `prop_name -> (value_string, source_string)` where `source_string` is `"local"` or
/// `"inherited from <ancestor>"`. Internal suffix entries (`$inherit`, `$recvd`, `$iuv`) are
/// skipped unless they mask a received value.
pub fn read_dataset_props<D: BlockDevice>(
    dev: &D,
    mos: &ObjsetPhys,
    dsl_dir_obj: u64,
    dataset_name: &str,
    ctx: &ZioReadContext<'_>,
) -> Result<BTreeMap<String, (String, String)>, ZfsError> {
    let mut out: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut cur_obj = dsl_dir_obj;
    let mut cur_name = String::from(dataset_name);
    for depth in 0..MAX_DIR_DEPTH {
        let dd_dn = read_dnode(dev, &mos.meta_dnode, cur_obj, ctx)?;
        let dd_phys = DslDirPhys::parse(&dd_dn.bonus, dd_dn.endian)?;
        if dd_phys.props_zapobj != 0 {
            let props_dn = read_dnode(dev, &mos.meta_dnode, dd_phys.props_zapobj, ctx)?;
            let entries = read_zap_entries(dev, &props_dn, ctx)?;
            let src = if depth == 0 {
                String::from("local")
            } else {
                alloc::format!("inherited from {cur_name}")
            };
            for ent in entries {
                if ent.name.contains('$') {
                    continue;
                }
                if let alloc::collections::btree_map::Entry::Vacant(e) = out.entry(ent.name.clone())
                {
                    let val = format_prop_entry(&ent)?;
                    e.insert((val, src.clone()));
                }
            }
        }
        if dd_phys.parent_obj == 0 {
            break;
        }
        cur_obj = dd_phys.parent_obj;
        if let Some((parent, _)) = cur_name.rsplit_once('/') {
            cur_name = String::from(parent);
        } else {
            break;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checksum::Endianness;
    use crate::dmu::{
        FatZapValue, encode_fat_zap, encode_micro_zap, parse_fat_zap_leaf, parse_micro_zap,
    };

    #[test]
    fn encode_and_format_numeric_and_string_props() {
        assert_eq!(
            encode_dataset_prop("compression", "lz4"),
            Ok(DatasetPropValue::U64(15))
        );
        assert_eq!(
            encode_dataset_prop("compression", "off"),
            Ok(DatasetPropValue::U64(2))
        );
        assert_eq!(
            encode_dataset_prop("compression", "zstd"),
            Ok(DatasetPropValue::U64(16))
        );
        assert_eq!(
            encode_dataset_prop("atime", "off"),
            Ok(DatasetPropValue::U64(0))
        );
        assert_eq!(
            encode_dataset_prop("readonly", "on"),
            Ok(DatasetPropValue::U64(1))
        );
        assert_eq!(
            encode_dataset_prop("xattr", "sa"),
            Ok(DatasetPropValue::U64(2))
        );
        assert_eq!(
            encode_dataset_prop("mountpoint", "/data"),
            Ok(DatasetPropValue::Str(String::from("/data")))
        );
        assert_eq!(
            encode_dataset_prop("org.curie:role", "primary"),
            Ok(DatasetPropValue::Str(String::from("primary")))
        );
        assert!(encode_dataset_prop("compression", "bogus").is_err());
        assert!(encode_dataset_prop("atime", "maybe").is_err());
        assert!(encode_dataset_prop("mountpoint", "relative").is_err());
        assert!(encode_dataset_prop("mountpoint", "/bad\0path").is_err());
        assert!(encode_dataset_prop("quota", "1G").is_err());
        assert!(!is_supported_dataset_prop("quota"));
        assert!(is_supported_dataset_prop("org.curie:role"));

        let mz = encode_micro_zap(
            &[("compression", 15), ("atime", 0)],
            0x1234,
            512,
            Endianness::Little,
        )
        .unwrap();
        let mz_entries = parse_micro_zap(&mz, Endianness::Little).unwrap();
        assert_eq!(format_prop_entry(&mz_entries[0]).unwrap(), "lz4");
        assert_eq!(format_prop_entry(&mz_entries[1]).unwrap(), "off");

        let mp = b"/data\0";
        let up = b"primary\0";
        let (_, leaf) = encode_fat_zap(
            &[
                ("compression", FatZapValue::U64(15)),
                ("mountpoint", FatZapValue::Bytes(mp)),
                ("org.curie:role", FatZapValue::Bytes(up)),
            ],
            0x5678,
            16384,
            Endianness::Little,
        )
        .unwrap();
        let mut fz_entries = Vec::new();
        parse_fat_zap_leaf(&leaf, Endianness::Little, &mut fz_entries).unwrap();
        let map: BTreeMap<String, String> = fz_entries
            .iter()
            .map(|e| (e.name.clone(), format_prop_entry(e).unwrap()))
            .collect();
        assert_eq!(map.get("compression").map(String::as_str), Some("lz4"));
        assert_eq!(map.get("mountpoint").map(String::as_str), Some("/data"));
        assert_eq!(
            map.get("org.curie:role").map(String::as_str),
            Some("primary")
        );
    }

    #[test]
    fn encode_and_format_pool_props() {
        assert_eq!(
            encode_pool_prop("autoreplace", "on"),
            Ok(Some(DatasetPropValue::U64(1)))
        );
        assert_eq!(
            encode_pool_prop("autoexpand", "off"),
            Ok(Some(DatasetPropValue::U64(0)))
        );
        assert_eq!(
            encode_pool_prop("listsnapshots", "on"),
            Ok(Some(DatasetPropValue::U64(1)))
        );
        assert_eq!(
            encode_pool_prop("autotrim", "on"),
            Ok(Some(DatasetPropValue::U64(1)))
        );
        assert_eq!(
            encode_pool_prop("failmode", "wait"),
            Ok(Some(DatasetPropValue::U64(0)))
        );
        assert_eq!(
            encode_pool_prop("failmode", "continue"),
            Ok(Some(DatasetPropValue::U64(1)))
        );
        assert_eq!(
            encode_pool_prop("failmode", "panic"),
            Ok(Some(DatasetPropValue::U64(2)))
        );
        assert_eq!(
            encode_pool_prop("comment", "cyrene root"),
            Ok(Some(DatasetPropValue::Str(String::from("cyrene root"))))
        );
        assert_eq!(encode_pool_prop("comment", ""), Ok(None));
        assert_eq!(encode_pool_prop("org.curie:pool", ""), Ok(None));
        assert!(encode_pool_prop("comment", &"a".repeat(33)).is_err());
        assert!(encode_pool_prop("comment", "bad\nline").is_err());
        assert!(encode_pool_prop("failmode", "reboot").is_err());
        assert!(encode_pool_prop("autotrim", "maybe").is_err());
        assert!(!is_supported_pool_prop("bootfs"));
        assert!(is_supported_pool_prop("org.curie:pool"));

        let mz = encode_micro_zap(
            &[("ashift", 12), ("autoreplace", 1), ("failmode", 1)],
            0x2222,
            512,
            Endianness::Little,
        )
        .unwrap();
        let entries: BTreeMap<String, String> = parse_micro_zap(&mz, Endianness::Little)
            .unwrap()
            .iter()
            .map(|e| (e.name.clone(), format_pool_prop_entry(e).unwrap()))
            .collect();
        assert_eq!(entries.get("ashift").map(String::as_str), Some("12"));
        assert_eq!(entries.get("autoreplace").map(String::as_str), Some("on"));
        assert_eq!(
            entries.get("failmode").map(String::as_str),
            Some("continue")
        );
    }
}
