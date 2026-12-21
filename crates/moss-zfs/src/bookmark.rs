//! OpenZFS `2.4.5` dataset bookmark (`zfs_bookmark_phys_t`) wire codecs and DMU/DSL plans.
//!
//! Matches `include/sys/dsl_bookmark.h`, `include/sys/dsl_dataset.h`, and
//! `module/zfs/dsl_bookmark.c`:
//! - Dataset zapification promotes `dsl_dataset` `dn_type` from `DMU_OT_DSL_DATASET` (`16`)
//!   to `DMU_OTN_ZAP_METADATA` (`0xC4 = 196`) while preserving `dn_bonustype = 16` and the
//!   320-byte `dsl_dataset_phys_t` bonus.
//! - The zapified dataset holds `"com.delphix:bookmarks"` (`DS_FIELD_BOOKMARK_NAMES`)
//!   pointing to `ds_bookmarks_obj` (a `DMU_OTN_ZAP_METADATA` ZAP mapping bookmark short
//!   names to 24-byte V1 or 96-byte V2 `zfs_bookmark_phys_t` `u64` arrays).

use alloc::string::String;
use alloc::vec::Vec;

use crate::dmu::{DslDatasetPhys, FatZapValue, ZapEntry};
use crate::error::ZfsError;

/// OpenZFS `ZFS_IOC_BOOKMARK` (`0x5A43`).
pub const ZFS_IOC_BOOKMARK: u32 = 0x5A43;
/// OpenZFS `ZFS_IOC_GET_BOOKMARKS` (`0x5A44`).
pub const ZFS_IOC_GET_BOOKMARKS: u32 = 0x5A44;
/// OpenZFS `ZFS_IOC_DESTROY_BOOKMARKS` (`0x5A45`).
pub const ZFS_IOC_DESTROY_BOOKMARKS: u32 = 0x5A45;

/// OpenZFS `DMU_OTN_ZAP_METADATA` (`DMU_OT(DMU_BSWAP_ZAP, B_TRUE, B_FALSE)` = `0xC4`).
pub const DMU_OTN_ZAP_METADATA: u8 = 0xC4;
/// OpenZFS `DS_FIELD_BOOKMARK_NAMES` key inside a zapified head `dsl_dataset`.
pub const DS_FIELD_BOOKMARK_NAMES: &str = "com.delphix:bookmarks";

/// OpenZFS `BOOKMARK_PHYS_SIZE_V1` (`3 * sizeof(uint64_t)` = `24` bytes).
pub const BOOKMARK_PHYS_SIZE_V1: usize = 3 * 8;
/// OpenZFS `BOOKMARK_PHYS_SIZE_V2` (`12 * sizeof(uint64_t)` = `96` bytes).
pub const BOOKMARK_PHYS_SIZE_V2: usize = 12 * 8;

/// `ZBM_FLAG_HAS_FBN` — freed-before-next-snap accounting fields are populated.
pub const ZBM_FLAG_HAS_FBN: u64 = 1 << 0;
/// `ZBM_FLAG_SNAPSHOT_EXISTS` — originating snapshot still exists.
pub const ZBM_FLAG_SNAPSHOT_EXISTS: u64 = 1 << 1;

/// OpenZFS `zfs_bookmark_phys_t` (`include/sys/dsl_bookmark.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ZfsBookmarkPhys {
    pub guid: u64,
    pub creation_txg: u64,
    pub creation_time: u64,
    pub redaction_obj: u64,
    pub flags: u64,
    pub referenced_bytes_refd: u64,
    pub compressed_bytes_refd: u64,
    pub uncompressed_bytes_refd: u64,
    pub referenced_freed_before_next_snap: u64,
    pub compressed_freed_before_next_snap: u64,
    pub uncompressed_freed_before_next_snap: u64,
    pub ivset_guid: u64,
}

impl ZfsBookmarkPhys {
    /// Construct a V1 bookmark record from a source snapshot's `dsl_dataset_phys_t`.
    #[must_use]
    pub const fn from_snapshot_phys(snap: &DslDatasetPhys) -> Self {
        Self {
            guid: snap.guid,
            creation_txg: snap.creation_txg,
            creation_time: snap.creation_time,
            redaction_obj: 0,
            flags: 0,
            referenced_bytes_refd: 0,
            compressed_bytes_refd: 0,
            uncompressed_bytes_refd: 0,
            referenced_freed_before_next_snap: 0,
            compressed_freed_before_next_snap: 0,
            uncompressed_freed_before_next_snap: 0,
            ivset_guid: 0,
        }
    }

    /// Whether any V2-only field requires `BOOKMARK_PHYS_SIZE_V2` (`96` bytes) on disk.
    /// Matches `dsl_bookmark_node_add` in OpenZFS `module/zfs/dsl_bookmark.c:420-425`.
    #[must_use]
    pub const fn requires_v2(&self) -> bool {
        self.ivset_guid != 0 || (self.flags & ZBM_FLAG_HAS_FBN) != 0 || self.redaction_obj != 0
    }

    /// Encode the V1 (`24`-byte, 3 × BE `u64` ZAP integer array) wire form.
    #[must_use]
    pub fn encode_v1_zap_bytes(&self) -> [u8; BOOKMARK_PHYS_SIZE_V1] {
        let mut out = [0u8; BOOKMARK_PHYS_SIZE_V1];
        out[0..8].copy_from_slice(&self.guid.to_be_bytes());
        out[8..16].copy_from_slice(&self.creation_txg.to_be_bytes());
        out[16..24].copy_from_slice(&self.creation_time.to_be_bytes());
        out
    }

    /// Encode the V2 (`96`-byte, 12 × BE `u64` ZAP integer array) wire form.
    #[must_use]
    pub fn encode_v2_zap_bytes(&self) -> [u8; BOOKMARK_PHYS_SIZE_V2] {
        let fields = [
            self.guid,
            self.creation_txg,
            self.creation_time,
            self.redaction_obj,
            self.flags,
            self.referenced_bytes_refd,
            self.compressed_bytes_refd,
            self.uncompressed_bytes_refd,
            self.referenced_freed_before_next_snap,
            self.compressed_freed_before_next_snap,
            self.uncompressed_freed_before_next_snap,
            self.ivset_guid,
        ];
        let mut out = [0u8; BOOKMARK_PHYS_SIZE_V2];
        for (i, v) in fields.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&v.to_be_bytes());
        }
        out
    }

    /// Encode as the minimal compatible ZAP byte vector (`V1` if V2 fields are zero, else `V2`).
    #[must_use]
    pub fn encode_zap_bytes(&self) -> Vec<u8> {
        if self.requires_v2() {
            self.encode_v2_zap_bytes().to_vec()
        } else {
            self.encode_v1_zap_bytes().to_vec()
        }
    }

    /// Decode a `zfs_bookmark_phys_t` from a ZAP `int_size = 8` entry (`3` or `12` `u64`s).
    pub fn decode_from_zap_entry(entry: &ZapEntry) -> Result<Self, ZfsError> {
        let vals = entry.as_u64_vec()?;
        Self::from_u64_slice(&vals)
    }

    /// Decode from a slice of `3` (V1) or `12` (V2) host-order `u64` words.
    pub fn from_u64_slice(vals: &[u64]) -> Result<Self, ZfsError> {
        match vals.len() {
            3 => Ok(Self {
                guid: vals[0],
                creation_txg: vals[1],
                creation_time: vals[2],
                ..Self::default()
            }),
            12 => Ok(Self {
                guid: vals[0],
                creation_txg: vals[1],
                creation_time: vals[2],
                redaction_obj: vals[3],
                flags: vals[4],
                referenced_bytes_refd: vals[5],
                compressed_bytes_refd: vals[6],
                uncompressed_bytes_refd: vals[7],
                referenced_freed_before_next_snap: vals[8],
                compressed_freed_before_next_snap: vals[9],
                uncompressed_freed_before_next_snap: vals[10],
                ivset_guid: vals[11],
            }),
            _ => Err(ZfsError::InvalidDmuObject(
                "bookmark ZAP entry must have 3 (V1) or 12 (V2) u64 words",
            )),
        }
    }

    /// Return the `3` (V1) or `12` (V2) `u64` words for OpenZFS `int_size = 8` ZAP storage.
    #[must_use]
    pub fn to_u64_vec(&self) -> Vec<u64> {
        if self.requires_v2() {
            alloc::vec![
                self.guid,
                self.creation_txg,
                self.creation_time,
                self.redaction_obj,
                self.flags,
                self.referenced_bytes_refd,
                self.compressed_bytes_refd,
                self.uncompressed_bytes_refd,
                self.referenced_freed_before_next_snap,
                self.compressed_freed_before_next_snap,
                self.uncompressed_freed_before_next_snap,
                self.ivset_guid,
            ]
        } else {
            alloc::vec![self.guid, self.creation_txg, self.creation_time]
        }
    }

    /// Convert a slice of `u64` words into a borrowed [`FatZapValue::U64Array`].
    #[must_use]
    pub const fn as_zap_value(words: &[u64]) -> FatZapValue<'_> {
        FatZapValue::U64Array(words)
    }
}

/// Decoded bookmark entry with its short name (without `dataset#` prefix).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BookmarkRecord {
    pub name: String,
    pub phys: ZfsBookmarkPhys,
}

/// Validate a bookmark short name (the component after `#`).
///
/// OpenZFS rules: non-empty, <= 255 bytes, no `/`, `@`, `#`, whitespace, or control chars;
/// only ASCII alphanumerics and `_`, `-`, `:`, `.`.
pub fn validate_bookmark_short_name(name: &str) -> Result<(), ZfsError> {
    if name.is_empty() || name.len() > 255 {
        return Err(ZfsError::InvalidDmuObject("invalid bookmark name"));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'.'))
    {
        return Err(ZfsError::InvalidDmuObject("invalid bookmark name"));
    }
    Ok(())
}

/// Parse a full `dataset#bookmark` specification into `(dataset, bookmark_short_name)`.
pub fn split_bookmark_name(full: &str) -> Result<(&str, &str), ZfsError> {
    let (ds, bm) = full
        .split_once('#')
        .ok_or(ZfsError::InvalidDmuObject("missing '#' in bookmark name"))?;
    if ds.is_empty()
        || ds.contains('@')
        || ds.contains('#')
        || ds.starts_with('/')
        || ds.ends_with('/')
    {
        return Err(ZfsError::InvalidDmuObject("invalid bookmark dataset name"));
    }
    validate_bookmark_short_name(bm)?;
    Ok((ds, bm))
}

/// Summary returned after committing a bookmark creation or destruction TXG.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BookmarkSummary {
    /// MOS object ID of the dataset's `ds_bookmarks_obj` ZAP.
    pub bookmarks_obj: u64,
    /// Bookmark GUID (mirrors the source snapshot's `ds_guid`).
    pub guid: u64,
    /// Source snapshot creation TXG.
    pub creation_txg: u64,
    /// Remaining bookmark count on the head dataset after the commit.
    pub bookmark_count: usize,
    /// Committed TXG number.
    pub txg: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bookmark_v1_and_v2_roundtrip() {
        let v1 = ZfsBookmarkPhys {
            guid: 0x1122_3344_5566_7788,
            creation_txg: 42,
            creation_time: 1_700_000_000,
            ..ZfsBookmarkPhys::default()
        };
        assert!(!v1.requires_v2());
        let raw_v1 = v1.encode_zap_bytes();
        assert_eq!(raw_v1.len(), BOOKMARK_PHYS_SIZE_V1);
        let words_v1: Vec<u64> = raw_v1
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| u64::from_be_bytes(*c))
            .collect();
        assert_eq!(ZfsBookmarkPhys::from_u64_slice(&words_v1).unwrap(), v1);

        let v2 = ZfsBookmarkPhys {
            guid: 0xAABB_CCDD_EEFF_0011,
            creation_txg: 99,
            creation_time: 1_700_001_000,
            flags: ZBM_FLAG_HAS_FBN,
            referenced_bytes_refd: 8192,
            compressed_bytes_refd: 4096,
            uncompressed_bytes_refd: 8192,
            ivset_guid: 0xDEAD_BEEF_CAFE_BABE,
            ..ZfsBookmarkPhys::default()
        };
        assert!(v2.requires_v2());
        let raw_v2 = v2.encode_zap_bytes();
        assert_eq!(raw_v2.len(), BOOKMARK_PHYS_SIZE_V2);
        let words_v2: Vec<u64> = raw_v2
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| u64::from_be_bytes(*c))
            .collect();
        assert_eq!(ZfsBookmarkPhys::from_u64_slice(&words_v2).unwrap(), v2);
        assert!(ZfsBookmarkPhys::from_u64_slice(&[1, 2, 3, 4]).is_err());
    }

    #[test]
    fn bookmark_name_validation_enforces_openzfs_rules() {
        assert_eq!(
            split_bookmark_name("tank/fs#b1").unwrap(),
            ("tank/fs", "b1")
        );
        assert!(split_bookmark_name("tank/fs@snap").is_err());
        assert!(split_bookmark_name("tank/fs#").is_err());
        assert!(split_bookmark_name("#b1").is_err());
        assert!(split_bookmark_name("tank/fs#a/b").is_err());
        assert!(split_bookmark_name("tank/fs#a@b").is_err());
        assert!(split_bookmark_name("tank/fs#a#b").is_err());
        assert!(split_bookmark_name("tank/fs#bad name").is_err());
        assert!(split_bookmark_name("tank/fs@s#b1").is_err());
    }
}
