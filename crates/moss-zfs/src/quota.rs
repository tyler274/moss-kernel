//! Pure-safe `#![no_std]` + `alloc` OpenZFS `2.4.5` quota, reservation,
//! `userquota`/`groupquota`/`projectquota`, `*objquota`, `usedby*` accounting,
//! and `filesystem_limit`/`snapshot_limit` engine.
//!
//! Designed to stay standalone (only `core` and `alloc`) so it compiles both
//! as a submodule of `moss-zfs` and from standalone integration tests without
//! editing `lib.rs`.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Maximum dataset hierarchy depth traversed during quota/limit checks.
/// Fails closed with [`QuotaError::MaxDepthExceeded`] if exceeded.
pub const MAX_DATASET_DEPTH: usize = 64;

/// OpenZFS `2.4.5` `dd_used_breakdown[]` slot indices.
pub const DD_USED_HEAD: usize = 0;
/// OpenZFS `2.4.5` `DD_USED_SNAP`.
pub const DD_USED_SNAP: usize = 1;
/// OpenZFS `2.4.5` `DD_USED_CHILD`.
pub const DD_USED_CHILD: usize = 2;
/// OpenZFS `2.4.5` `DD_USED_CHILD_RSRV`.
pub const DD_USED_CHILD_RSRV: usize = 3;
/// OpenZFS `2.4.5` `DD_USED_REFRSRV`.
pub const DD_USED_REFRSRV: usize = 4;
/// Number of `dd_used_breakdown` slots.
pub const DD_USED_NUM: usize = 5;

/// OpenZFS `2.4.5` DMU object type constants for space-accounting ZAP objects.
pub mod dmu_space_ot {
    /// `DMU_OT_USERGROUP_USED`: per-user/group byte accounting.
    pub const USERGROUP_USED: u8 = 48;
    /// `DMU_OT_USERGROUP_QUOTA`: per-user/group byte quota limits.
    pub const USERGROUP_QUOTA: u8 = 49;
    /// `DMU_OT_USEROBJ_USED`: per-user/group object accounting.
    pub const USEROBJ_USED: u8 = 52;
    /// `DMU_OT_USEROBJ_QUOTA`: per-user/group object quota limits.
    pub const USEROBJ_QUOTA: u8 = 53;
    /// `DMU_OT_PROJECT_USED`: per-project byte accounting.
    pub const PROJECT_USED: u8 = 54;
    /// `DMU_OT_PROJECT_QUOTA`: per-project byte quota limits.
    pub const PROJECT_QUOTA: u8 = 55;
    /// `DMU_OT_PROJECTOBJ_USED`: per-project object accounting.
    pub const PROJECTOBJ_USED: u8 = 56;
    /// `DMU_OT_PROJECTOBJ_QUOTA`: per-project object quota limits.
    pub const PROJECTOBJ_QUOTA: u8 = 57;
}

/// Errors produced by quota validation, parsing, and admission checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaError {
    /// Write or object allocation exceeded a quota, `refquota`, or `*quota@<id>`.
    QuotaExceeded,
    /// Pool space, reservation, `filesystem_limit`, or `snapshot_limit` exhausted.
    NoSpace,
    /// Invalid property name, malformed numeric value, or violated constraint.
    InvalidValue,
    /// Referenced dataset or parent ID was not found.
    NotFound,
    /// Dataset ID already exists in the quota tree.
    AlreadyExists,
    /// Checked arithmetic overflowed `u64`.
    Overflow,
    /// Hierarchy traversal exceeded [`MAX_DATASET_DEPTH`] (cycle protection).
    MaxDepthExceeded,
    /// Operation is not permitted on a snapshot dataset.
    NotSupportedOnSnapshot,
    /// Property is not supported on a ZVOL volume dataset.
    NotSupportedOnVolume,
}

impl QuotaError {
    /// Maps this error to its POSIX errno value.
    #[inline]
    pub const fn to_errno(self) -> i32 {
        match self {
            Self::QuotaExceeded => 122, // EDQUOT
            Self::NoSpace => 28,        // ENOSPC
            Self::InvalidValue | Self::NotSupportedOnSnapshot | Self::NotSupportedOnVolume => 22, // EINVAL
            Self::NotFound => 2,          // ENOENT
            Self::AlreadyExists => 17,    // EEXIST
            Self::Overflow => 75,         // EOVERFLOW
            Self::MaxDepthExceeded => 40, // ELOOP
        }
    }
}

/// Kind of ZFS dataset for quota/reservation applicability rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatasetKind {
    /// Regular ZPL filesystem (`DMU_OST_ZFS`).
    Filesystem,
    /// Block volume / ZVOL (`DMU_OST_ZVOL`).
    Volume,
    /// Read-only snapshot of a filesystem or volume.
    Snapshot,
}

/// Ownership domain for `user*`, `group*`, and `project*` accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdSpace {
    /// POSIX user ID (`uid`).
    User,
    /// POSIX group ID (`gid`).
    Group,
    /// OpenZFS project ID (`projid`).
    Project,
}

/// Resource kind tracked by per-ID and default space quotas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SpaceQuotaKind {
    /// Referenced disk bytes (`*quota@<id>` / `*used@<id>`).
    Bytes,
    /// DMU object count (`*objquota@<id>` / `*objused@<id>`).
    Objects,
}

/// Parsed OpenZFS per-ID property key such as `userquota@1000` or `projectobjused@42`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpacePropKey {
    /// Accounting domain (`User`, `Group`, or `Project`).
    pub space: IdSpace,
    /// Tracked resource (`Bytes` or `Objects`).
    pub kind: SpaceQuotaKind,
    /// `true` for `*quota@<id>`, `false` for `*used@<id>`.
    pub is_quota: bool,
    /// Numeric UID, GID, or project ID.
    pub id: u64,
}

impl SpacePropKey {
    /// Returns the OpenZFS `2.4.5` property prefix (including trailing `'@'`).
    #[inline]
    pub const fn prefix(self) -> &'static str {
        match (self.space, self.kind, self.is_quota) {
            (IdSpace::User, SpaceQuotaKind::Bytes, true) => "userquota@",
            (IdSpace::Group, SpaceQuotaKind::Bytes, true) => "groupquota@",
            (IdSpace::Project, SpaceQuotaKind::Bytes, true) => "projectquota@",
            (IdSpace::User, SpaceQuotaKind::Objects, true) => "userobjquota@",
            (IdSpace::Group, SpaceQuotaKind::Objects, true) => "groupobjquota@",
            (IdSpace::Project, SpaceQuotaKind::Objects, true) => "projectobjquota@",
            (IdSpace::User, SpaceQuotaKind::Bytes, false) => "userused@",
            (IdSpace::Group, SpaceQuotaKind::Bytes, false) => "groupused@",
            (IdSpace::Project, SpaceQuotaKind::Bytes, false) => "projectused@",
            (IdSpace::User, SpaceQuotaKind::Objects, false) => "userobjused@",
            (IdSpace::Group, SpaceQuotaKind::Objects, false) => "groupobjused@",
            (IdSpace::Project, SpaceQuotaKind::Objects, false) => "projectobjused@",
        }
    }

    /// Formats this key back into its canonical OpenZFS property name.
    pub fn format_prop_name(self) -> String {
        format!("{}{}", self.prefix(), self.id)
    }

    /// Formats the numeric ID as the lowercase hexadecimal ZAP entry key used on disk.
    pub fn format_zap_key(self) -> String {
        format_id_zap_key(self.id)
    }

    /// Returns the OpenZFS `2.4.5` `dmu_object_type_t` storing this key's ZAP map.
    #[inline]
    pub const fn zap_object_type(self) -> u8 {
        match (self.space, self.kind, self.is_quota) {
            (IdSpace::User | IdSpace::Group, SpaceQuotaKind::Bytes, false) => {
                dmu_space_ot::USERGROUP_USED
            }
            (IdSpace::User | IdSpace::Group, SpaceQuotaKind::Bytes, true) => {
                dmu_space_ot::USERGROUP_QUOTA
            }
            (IdSpace::User | IdSpace::Group, SpaceQuotaKind::Objects, false) => {
                dmu_space_ot::USEROBJ_USED
            }
            (IdSpace::User | IdSpace::Group, SpaceQuotaKind::Objects, true) => {
                dmu_space_ot::USEROBJ_QUOTA
            }
            (IdSpace::Project, SpaceQuotaKind::Bytes, false) => dmu_space_ot::PROJECT_USED,
            (IdSpace::Project, SpaceQuotaKind::Bytes, true) => dmu_space_ot::PROJECT_QUOTA,
            (IdSpace::Project, SpaceQuotaKind::Objects, false) => dmu_space_ot::PROJECTOBJ_USED,
            (IdSpace::Project, SpaceQuotaKind::Objects, true) => dmu_space_ot::PROJECTOBJ_QUOTA,
        }
    }
}

/// Formats a numeric UID/GID/project ID as an OpenZFS lowercase hex ZAP key.
#[inline]
pub fn format_id_zap_key(id: u64) -> String {
    format!("{id:x}")
}

/// Parses an OpenZFS lowercase/uppercase hex ZAP key back into a numeric ID.
pub fn parse_id_zap_key(key: &str) -> Result<u64, QuotaError> {
    if key.is_empty() || key.len() > 16 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(QuotaError::InvalidValue);
    }
    u64::from_str_radix(key, 16).map_err(|_| QuotaError::Overflow)
}

/// Parses a non-empty ASCII decimal integer into `u64` with checked arithmetic.
#[inline]
fn parse_u64_decimal(bytes: &[u8]) -> Result<u64, QuotaError> {
    if bytes.is_empty() {
        return Err(QuotaError::InvalidValue);
    }
    let mut acc: u64 = 0;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if !b.is_ascii_digit() {
            return Err(QuotaError::InvalidValue);
        }
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(b - b'0')))
            .ok_or(QuotaError::Overflow)?;
        i += 1;
    }
    Ok(acc)
}

/// Parses an OpenZFS per-ID quota or usage property name from raw bytes.
pub fn parse_space_prop_name_bytes(name_bytes: &[u8]) -> Result<SpacePropKey, QuotaError> {
    const TABLE: &[(&[u8], IdSpace, SpaceQuotaKind, bool)] = &[
        (b"userquota@", IdSpace::User, SpaceQuotaKind::Bytes, true),
        (b"groupquota@", IdSpace::Group, SpaceQuotaKind::Bytes, true),
        (
            b"projectquota@",
            IdSpace::Project,
            SpaceQuotaKind::Bytes,
            true,
        ),
        (
            b"userobjquota@",
            IdSpace::User,
            SpaceQuotaKind::Objects,
            true,
        ),
        (
            b"groupobjquota@",
            IdSpace::Group,
            SpaceQuotaKind::Objects,
            true,
        ),
        (
            b"projectobjquota@",
            IdSpace::Project,
            SpaceQuotaKind::Objects,
            true,
        ),
        (b"userused@", IdSpace::User, SpaceQuotaKind::Bytes, false),
        (b"groupused@", IdSpace::Group, SpaceQuotaKind::Bytes, false),
        (
            b"projectused@",
            IdSpace::Project,
            SpaceQuotaKind::Bytes,
            false,
        ),
        (
            b"userobjused@",
            IdSpace::User,
            SpaceQuotaKind::Objects,
            false,
        ),
        (
            b"groupobjused@",
            IdSpace::Group,
            SpaceQuotaKind::Objects,
            false,
        ),
        (
            b"projectobjused@",
            IdSpace::Project,
            SpaceQuotaKind::Objects,
            false,
        ),
    ];

    for &(prefix, space, kind, is_quota) in TABLE {
        if let Some(rest) = name_bytes.strip_prefix(prefix) {
            let id = parse_u64_decimal(rest)?;
            return Ok(SpacePropKey {
                space,
                kind,
                is_quota,
                id,
            });
        }
    }
    Err(QuotaError::InvalidValue)
}

/// Parses an OpenZFS per-ID quota or usage property name (numeric ID suffix).
#[inline]
pub fn parse_space_prop_name(name: &str) -> Result<SpacePropKey, QuotaError> {
    parse_space_prop_name_bytes(name.as_bytes())
}

/// Parses an OpenZFS byte-quota / reservation value from raw bytes.
pub fn parse_quota_value_bytes(input: &[u8]) -> Result<u64, QuotaError> {
    let bytes = input.trim_ascii();
    if bytes.is_empty() {
        return Err(QuotaError::InvalidValue);
    }
    if bytes.eq_ignore_ascii_case(b"none") {
        return Ok(0);
    }

    let mut split = 0usize;
    while split < bytes.len() && bytes[split].is_ascii_digit() {
        split += 1;
    }
    if split == 0 {
        return Err(QuotaError::InvalidValue);
    }

    let num_bytes = &bytes[..split];
    let suffix = bytes[split..].trim_ascii();
    let base = parse_u64_decimal(num_bytes)?;

    let shift = match suffix {
        b"" | b"b" | b"B" => 0u32,
        b"k" | b"K" | b"kb" | b"KB" | b"Kb" | b"kB" | b"kib" | b"KiB" | b"KIB" => 10,
        b"m" | b"M" | b"mb" | b"MB" | b"Mb" | b"mB" | b"mib" | b"MiB" | b"MIB" => 20,
        b"g" | b"G" | b"gb" | b"GB" | b"Gb" | b"gB" | b"gib" | b"GiB" | b"GIB" => 30,
        b"t" | b"T" | b"tb" | b"TB" | b"Tb" | b"tB" | b"tib" | b"TiB" | b"TIB" => 40,
        b"p" | b"P" | b"pb" | b"PB" | b"Pb" | b"pB" | b"pib" | b"PiB" | b"PIB" => 50,
        b"e" | b"E" | b"eb" | b"EB" | b"Eb" | b"eB" | b"eib" | b"EiB" | b"EIB" => 60,
        _ => return Err(QuotaError::InvalidValue),
    };

    if shift == 0 {
        return Ok(base);
    }
    let mult = 1u64 << shift;
    base.checked_mul(mult).ok_or(QuotaError::Overflow)
}

/// Parses an OpenZFS byte-quota / reservation string (`none`, integer, or unit suffix).
///
/// Returns `Ok(0)` for `"none"` or `"0"`, matching OpenZFS on-disk encoding where
/// `0` denotes unlimited. Supports `B`, `K`/`KB`/`KiB`, `M`/`MB`/`MiB`,
/// `G`/`GB`/`GiB`, `T`/`TB`/`TiB`, `P`/`PB`/`PiB`, and `E`/`EB`/`EiB`
/// (OpenZFS treats size suffixes as powers of 1024).
#[inline]
pub fn parse_quota_value(input: &str) -> Result<u64, QuotaError> {
    parse_quota_value_bytes(input.as_bytes())
}

/// Parses an OpenZFS `filesystem_limit` or `snapshot_limit` value.
///
/// Returns `Ok(None)` for `"none"` (unlimited) and `Ok(Some(n))` for a decimal `u64`.
pub fn parse_limit_value(input: &str) -> Result<Option<u64>, QuotaError> {
    let bytes = input.as_bytes().trim_ascii();
    if bytes.is_empty() {
        return Err(QuotaError::InvalidValue);
    }
    if bytes.eq_ignore_ascii_case(b"none") {
        return Ok(None);
    }
    let val = parse_u64_decimal(bytes)?;
    Ok(Some(val))
}

/// Checks whether adding one more object to a dataset at `count` fits under `limit`.
#[inline]
pub const fn check_count_limit(count: u64, limit: Option<u64>) -> bool {
    match limit {
        None => true,
        Some(max) => count < max,
    }
}

/// Default per-ID quotas (`defaultuserquota`, `defaultgroupquota`, `defaultprojectquota`,
/// and their `*objquota` counterparts). Value `0` means unlimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DefaultSpaceQuotas {
    /// `defaultuserquota` (bytes).
    pub user_bytes: u64,
    /// `defaultgroupquota` (bytes).
    pub group_bytes: u64,
    /// `defaultprojectquota` (bytes).
    pub project_bytes: u64,
    /// `defaultuserobjquota` (objects).
    pub user_objects: u64,
    /// `defaultgroupobjquota` (objects).
    pub group_objects: u64,
    /// `defaultprojectobjquota` (objects).
    pub project_objects: u64,
}

impl DefaultSpaceQuotas {
    /// Returns the configured default limit (`0` = unlimited) for `(space, kind)`.
    #[inline]
    pub const fn get(&self, space: IdSpace, kind: SpaceQuotaKind) -> u64 {
        match (space, kind) {
            (IdSpace::User, SpaceQuotaKind::Bytes) => self.user_bytes,
            (IdSpace::Group, SpaceQuotaKind::Bytes) => self.group_bytes,
            (IdSpace::Project, SpaceQuotaKind::Bytes) => self.project_bytes,
            (IdSpace::User, SpaceQuotaKind::Objects) => self.user_objects,
            (IdSpace::Group, SpaceQuotaKind::Objects) => self.group_objects,
            (IdSpace::Project, SpaceQuotaKind::Objects) => self.project_objects,
        }
    }

    /// Updates the default limit (`0` = unlimited) for `(space, kind)`.
    #[inline]
    pub fn set(&mut self, space: IdSpace, kind: SpaceQuotaKind, limit: u64) {
        match (space, kind) {
            (IdSpace::User, SpaceQuotaKind::Bytes) => self.user_bytes = limit,
            (IdSpace::Group, SpaceQuotaKind::Bytes) => self.group_bytes = limit,
            (IdSpace::Project, SpaceQuotaKind::Bytes) => self.project_bytes = limit,
            (IdSpace::User, SpaceQuotaKind::Objects) => self.user_objects = limit,
            (IdSpace::Group, SpaceQuotaKind::Objects) => self.group_objects = limit,
            (IdSpace::Project, SpaceQuotaKind::Objects) => self.project_objects = limit,
        }
    }
}

/// Checks a single `(space, kind, id)` usage delta against an explicit or default limit.
///
/// An effective limit of `0` denotes unlimited (`none`) in OpenZFS.
#[inline]
pub const fn check_id_quota_admission(
    current: u64,
    delta: u64,
    explicit_limit: Option<u64>,
    default_limit: u64,
) -> Result<(), QuotaError> {
    let effective = match explicit_limit {
        Some(lim) => lim,
        None => default_limit,
    };
    if effective == 0 {
        return Ok(());
    }
    match current.checked_add(delta) {
        Some(next) if next <= effective => Ok(()),
        _ => Err(QuotaError::QuotaExceeded),
    }
}

/// OpenZFS `2.4.5` `dd_used_breakdown[5]` accounting buckets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UsedBreakdown {
    /// Space referenced by the head dataset (`usedbydataset`).
    pub head: u64,
    /// Space consumed by snapshots of this dataset (`usedbysnapshots`).
    pub snap: u64,
    /// Space consumed by descendant datasets (excluding unconsumed child reservations).
    pub child: u64,
    /// Unconsumed reservations held by descendant datasets.
    pub child_rsrv: u64,
    /// Unconsumed `refreservation` held by the head dataset (`usedbyrefreservation`).
    pub refrsrv: u64,
}

impl UsedBreakdown {
    /// Computes unconsumed `refreservation` bytes: `max(0, refreservation - head_referenced)`.
    #[inline]
    pub const fn reconcile_refrsrv(refreservation: u64, head_referenced: u64) -> u64 {
        refreservation.saturating_sub(head_referenced)
    }

    /// Computes unconsumed directory `reservation` bytes: `max(0, reservation - used_total)`.
    #[inline]
    pub const fn unconsumed_reservation(reservation: u64, used_total: u64) -> u64 {
        reservation.saturating_sub(used_total)
    }

    /// Returns `usedbychildren` = `child + child_rsrv` (saturating).
    #[inline]
    pub const fn used_by_children(&self) -> u64 {
        self.child.saturating_add(self.child_rsrv)
    }

    /// Returns total `used` bytes across all 5 breakdown slots (saturating).
    #[inline]
    pub const fn total(&self) -> u64 {
        self.head
            .saturating_add(self.snap)
            .saturating_add(self.child)
            .saturating_add(self.child_rsrv)
            .saturating_add(self.refrsrv)
    }

    /// Returns `true` iff `self.total()` equals `used_bytes` without overflow.
    #[inline]
    pub const fn is_balanced(&self, used_bytes: u64) -> bool {
        let Some(s1) = self.head.checked_add(self.snap) else {
            return false;
        };
        let Some(s2) = s1.checked_add(self.child) else {
            return false;
        };
        let Some(s3) = s2.checked_add(self.child_rsrv) else {
            return false;
        };
        let Some(total) = s3.checked_add(self.refrsrv) else {
            return false;
        };
        total == used_bytes
    }

    /// Exports the breakdown in OpenZFS `dd_used_breakdown[DD_USED_NUM]` slot order.
    #[inline]
    pub const fn to_array(self) -> [u64; DD_USED_NUM] {
        [
            self.head,
            self.snap,
            self.child,
            self.child_rsrv,
            self.refrsrv,
        ]
    }
}

/// Quota, reservation, and descendant count-limit properties for a dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DatasetQuotaProps {
    /// Directory quota in bytes (`0` = none).
    pub quota: u64,
    /// Head-dataset reference quota in bytes (`0` = none).
    pub refquota: u64,
    /// Directory reservation in bytes (`0` = none).
    pub reservation: u64,
    /// Head-dataset reference reservation in bytes (`0` = none).
    pub refreservation: u64,
    /// Descendant filesystem/volume limit (`None` = unlimited).
    pub filesystem_limit: Option<u64>,
    /// Descendant snapshot limit (`None` = unlimited).
    pub snapshot_limit: Option<u64>,
    /// Default per-ID byte and object quotas.
    pub defaults: DefaultSpaceQuotas,
}

/// Complete OpenZFS `2.4.5` space-accounting property view for a dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComputedSpace {
    /// `used` property (`head + snap + child + child_rsrv + refrsrv`).
    pub used: u64,
    /// `referenced` property.
    pub referenced: u64,
    /// `available` property (head-dataset headroom including own `refrsrv`, clamped by `refquota`).
    pub available: u64,
    /// Directory-level available space (for creating/growing children; excludes own `refrsrv`).
    pub dir_available: u64,
    /// `usedbydataset` property.
    pub used_by_dataset: u64,
    /// `usedbysnapshots` property.
    pub used_by_snapshots: u64,
    /// `usedbychildren` property (`child + child_rsrv`).
    pub used_by_children: u64,
    /// `usedbyrefreservation` property.
    pub used_by_refreservation: u64,
    /// `logicalused` property.
    pub logical_used: u64,
    /// `logicalreferenced` property.
    pub logical_referenced: u64,
    /// `written` property since previous snapshot.
    pub written: u64,
    /// Configured `quota` (`0` = none).
    pub quota: u64,
    /// Configured `refquota` (`0` = none).
    pub refquota: u64,
    /// Configured `reservation` (`0` = none).
    pub reservation: u64,
    /// Configured `refreservation` (`0` = none).
    pub refreservation: u64,
    /// Current descendant filesystem/volume count (`filesystem_count`).
    pub filesystem_count: u64,
    /// Current descendant snapshot count (`snapshot_count`).
    pub snapshot_count: u64,
    /// Configured `filesystem_limit`.
    pub filesystem_limit: Option<u64>,
    /// Configured `snapshot_limit`.
    pub snapshot_limit: Option<u64>,
}

/// Computes available directory and head-dataset space given parent directory headroom.
///
/// Matches OpenZFS `2.4.5` `dsl_dir_space_available` semantics:
/// - `unconsumed_rsrv` is already accounted for in `parent_dir_available`, so adding it
///   back yields the space reachable by this directory from its ancestors.
/// - `quota` (when non-zero) caps `dir_available` to `quota.saturating_sub(used_total)`.
/// - `head_available` adds back `breakdown.refrsrv` (usable only by the head dataset,
///   never by children) and is clamped by `refquota.saturating_sub(referenced)` when non-zero.
#[inline]
pub const fn compute_node_available(
    parent_dir_available: u64,
    props: &DatasetQuotaProps,
    breakdown: &UsedBreakdown,
    referenced: u64,
) -> (u64, u64) {
    let used_total = breakdown.total();
    let unconsumed_rsrv = UsedBreakdown::unconsumed_reservation(props.reservation, used_total);
    let mut dir_avail = parent_dir_available.saturating_add(unconsumed_rsrv);
    if props.quota > 0 {
        let q_rem = props.quota.saturating_sub(used_total);
        if q_rem < dir_avail {
            dir_avail = q_rem;
        }
    }
    let mut head_avail = dir_avail.saturating_add(breakdown.refrsrv);
    if props.refquota > 0 {
        let rq_rem = props.refquota.saturating_sub(referenced);
        if rq_rem < head_avail {
            head_avail = rq_rem;
        }
    }
    (dir_avail, head_avail)
}

/// Internal per-dataset record stored in [`QuotaTree`].
#[derive(Debug, Clone)]
struct DatasetNode {
    parent: Option<u64>,
    kind: DatasetKind,
    props: DatasetQuotaProps,
    breakdown: UsedBreakdown,
    referenced: u64,
    logical_used: u64,
    logical_referenced: u64,
    written: u64,
    filesystem_count: u64,
    snapshot_count: u64,
    id_bytes: BTreeMap<(IdSpace, u64), u64>,
    id_objects: BTreeMap<(IdSpace, u64), u64>,
    id_quotas: BTreeMap<(IdSpace, SpaceQuotaKind, u64), u64>,
}

impl DatasetNode {
    fn new(parent: Option<u64>, kind: DatasetKind, props: DatasetQuotaProps) -> Self {
        Self {
            parent,
            kind,
            props,
            breakdown: UsedBreakdown::default(),
            referenced: 0,
            logical_used: 0,
            logical_referenced: 0,
            written: 0,
            filesystem_count: 0,
            snapshot_count: 0,
            id_bytes: BTreeMap::new(),
            id_objects: BTreeMap::new(),
            id_quotas: BTreeMap::new(),
        }
    }
}

/// Pure-safe hierarchical ZFS quota, reservation, and `usedby*` accounting engine.
#[derive(Debug, Clone)]
pub struct QuotaTree {
    pool_total_usable: u64,
    root_id: u64,
    nodes: BTreeMap<u64, DatasetNode>,
}

impl QuotaTree {
    /// Creates a new quota tree rooted at `root_id` with total usable pool bytes.
    pub fn new(root_id: u64, pool_total_usable: u64) -> Self {
        let mut nodes = BTreeMap::new();
        nodes.insert(
            root_id,
            DatasetNode::new(None, DatasetKind::Filesystem, DatasetQuotaProps::default()),
        );
        Self {
            pool_total_usable,
            root_id,
            nodes,
        }
    }

    /// Returns the root dataset ID.
    #[inline]
    pub const fn root_id(&self) -> u64 {
        self.root_id
    }

    /// Returns total usable pool bytes configured on this tree.
    #[inline]
    pub const fn pool_total_usable(&self) -> u64 {
        self.pool_total_usable
    }

    /// Collects the ancestor chain from `id` up to the root (inclusive, starting with `id`).
    fn ancestor_chain(&self, id: u64) -> Result<Vec<u64>, QuotaError> {
        let mut chain = Vec::new();
        let mut cur = id;
        for _ in 0..=MAX_DATASET_DEPTH {
            let node = self.nodes.get(&cur).ok_or(QuotaError::NotFound)?;
            chain.push(cur);
            match node.parent {
                Some(p) => cur = p,
                None => return Ok(chain),
            }
        }
        Err(QuotaError::MaxDepthExceeded)
    }

    /// Computes unallocated, unreserved free bytes at the pool root.
    fn pool_unreserved_free(&self) -> Result<u64, QuotaError> {
        let root = self.nodes.get(&self.root_id).ok_or(QuotaError::NotFound)?;
        let root_used = root.breakdown.total();
        let root_unconsumed =
            UsedBreakdown::unconsumed_reservation(root.props.reservation, root_used);
        Ok(self
            .pool_total_usable
            .saturating_sub(root_used)
            .saturating_sub(root_unconsumed))
    }

    /// Recomputes `(dir_available, head_available)` for dataset `id`.
    pub fn available_pair(&self, id: u64) -> Result<(u64, u64), QuotaError> {
        let mut chain = self.ancestor_chain(id)?;
        chain.reverse(); // root -> ... -> id
        let mut parent_avail = self.pool_unreserved_free()?;
        let mut pair = (parent_avail, parent_avail);
        for ds_id in chain {
            let node = self.nodes.get(&ds_id).ok_or(QuotaError::NotFound)?;
            pair =
                compute_node_available(parent_avail, &node.props, &node.breakdown, node.referenced);
            parent_avail = pair.0;
        }
        Ok(pair)
    }

    /// Recomputes `child`, `child_rsrv`, `refrsrv`, `filesystem_count`, and `snapshot_count`
    /// bottom-up across the entire tree.
    pub fn reconcile_all(&mut self) -> Result<(), QuotaError> {
        let ids: Vec<u64> = self.nodes.keys().copied().collect();
        let mut depths: Vec<(usize, u64)> = Vec::with_capacity(ids.len());
        for ds_id in ids {
            let depth = self.ancestor_chain(ds_id)?.len();
            depths.push((depth, ds_id));
        }
        // Deepest children first so every parent sums freshly reconciled children.
        depths.sort_by_key(|a| core::cmp::Reverse(a.0));

        // Reset derived fields before accumulation.
        for node in self.nodes.values_mut() {
            node.breakdown.refrsrv =
                UsedBreakdown::reconcile_refrsrv(node.props.refreservation, node.referenced);
            node.breakdown.child = 0;
            node.breakdown.child_rsrv = 0;
            node.filesystem_count = 0;
            node.snapshot_count = 0;
        }

        for (_, ds_id) in depths {
            let (parent, kind, total, unconsumed_rsrv, fs_count, ss_count) = {
                let node = self.nodes.get(&ds_id).ok_or(QuotaError::NotFound)?;
                let total = node.breakdown.total();
                let unconsumed =
                    UsedBreakdown::unconsumed_reservation(node.props.reservation, total);
                (
                    node.parent,
                    node.kind,
                    total,
                    unconsumed,
                    node.filesystem_count,
                    node.snapshot_count,
                )
            };
            if let Some(pid) = parent
                && let Some(pnode) = self.nodes.get_mut(&pid)
            {
                match kind {
                    DatasetKind::Snapshot => {
                        pnode.breakdown.snap = pnode.breakdown.snap.saturating_add(total);
                        pnode.snapshot_count = pnode.snapshot_count.saturating_add(1);
                    }
                    DatasetKind::Filesystem | DatasetKind::Volume => {
                        pnode.breakdown.child = pnode.breakdown.child.saturating_add(total);
                        pnode.breakdown.child_rsrv =
                            pnode.breakdown.child_rsrv.saturating_add(unconsumed_rsrv);
                        pnode.filesystem_count = pnode
                            .filesystem_count
                            .saturating_add(1)
                            .saturating_add(fs_count);
                        pnode.snapshot_count = pnode.snapshot_count.saturating_add(ss_count);
                    }
                }
            }
        }
        Ok(())
    }

    /// Creates a child filesystem under `parent_id`, enforcing `filesystem_limit`
    /// and reservation constraints atomically.
    pub fn create_filesystem(
        &mut self,
        parent_id: u64,
        id: u64,
        props: DatasetQuotaProps,
    ) -> Result<(), QuotaError> {
        let init_refrsrv = props.refreservation;
        self.create_child_dataset(parent_id, id, DatasetKind::Filesystem, props, init_refrsrv)
    }

    /// Creates a child ZVOL volume under `parent_id` with initial `refreservation`
    /// (use `0` for sparse `-s` volumes, or `volsize` for thick volumes).
    pub fn create_volume(
        &mut self,
        parent_id: u64,
        id: u64,
        volsize_refrsrv: u64,
        mut props: DatasetQuotaProps,
    ) -> Result<(), QuotaError> {
        if props.refquota != 0 || props.filesystem_limit.is_some() || props.snapshot_limit.is_some()
        {
            return Err(QuotaError::NotSupportedOnVolume);
        }
        props.refreservation = volsize_refrsrv;
        self.create_child_dataset(parent_id, id, DatasetKind::Volume, props, volsize_refrsrv)
    }

    /// Creates a snapshot of `parent_id`, enforcing `snapshot_limit` across ancestors.
    pub fn create_snapshot(&mut self, parent_id: u64, id: u64) -> Result<(), QuotaError> {
        if self.nodes.contains_key(&id) {
            return Err(QuotaError::AlreadyExists);
        }
        let chain = self.ancestor_chain(parent_id)?;
        let parent_kind = self.nodes.get(&parent_id).ok_or(QuotaError::NotFound)?.kind;
        if parent_kind == DatasetKind::Snapshot {
            return Err(QuotaError::NotSupportedOnSnapshot);
        }
        // Enforce snapshot_limit across every ancestor including parent_id.
        for anc_id in &chain {
            let anc = self.nodes.get(anc_id).ok_or(QuotaError::NotFound)?;
            if !check_count_limit(anc.snapshot_count, anc.props.snapshot_limit) {
                return Err(QuotaError::NoSpace);
            }
        }
        let mut snap_node = DatasetNode::new(
            Some(parent_id),
            DatasetKind::Snapshot,
            DatasetQuotaProps::default(),
        );
        // Snapshot inherits parent's referenced bytes logically; physical unique starts at 0.
        snap_node.logical_referenced = self
            .nodes
            .get(&parent_id)
            .map_or(0, |n| n.logical_referenced);
        self.nodes.insert(id, snap_node);
        for anc_id in chain {
            if let Some(anc) = self.nodes.get_mut(&anc_id) {
                anc.snapshot_count = anc.snapshot_count.saturating_add(1);
            }
        }
        // Reset parent's `written` since the new snapshot marks a fresh delta baseline.
        if let Some(p) = self.nodes.get_mut(&parent_id) {
            p.written = 0;
        }
        Ok(())
    }

    fn create_child_dataset(
        &mut self,
        parent_id: u64,
        id: u64,
        kind: DatasetKind,
        props: DatasetQuotaProps,
        init_refrsrv: u64,
    ) -> Result<(), QuotaError> {
        if self.nodes.contains_key(&id) {
            return Err(QuotaError::AlreadyExists);
        }
        let chain = self.ancestor_chain(parent_id)?;
        let parent_kind = self.nodes.get(&parent_id).ok_or(QuotaError::NotFound)?.kind;
        if parent_kind != DatasetKind::Filesystem {
            return Err(QuotaError::InvalidValue);
        }
        // Validate local property consistency.
        if props.quota != 0 && props.reservation > props.quota {
            return Err(QuotaError::InvalidValue);
        }
        if props.refquota != 0 && props.refreservation > props.refquota {
            return Err(QuotaError::InvalidValue);
        }
        // Enforce filesystem_limit across all ancestors.
        for anc_id in &chain {
            let anc = self.nodes.get(anc_id).ok_or(QuotaError::NotFound)?;
            if !check_count_limit(anc.filesystem_count, anc.props.filesystem_limit) {
                return Err(QuotaError::NoSpace);
            }
        }
        // Ensure parent has enough dir_available space for max(reservation, refreservation).
        let required_rsrv = props.reservation.max(init_refrsrv);
        if required_rsrv > 0 {
            let (parent_dir_avail, _) = self.available_pair(parent_id)?;
            if required_rsrv > parent_dir_avail {
                return Err(QuotaError::NoSpace);
            }
        }

        let mut node = DatasetNode::new(Some(parent_id), kind, props);
        node.breakdown.refrsrv = init_refrsrv;
        let child_total = node.breakdown.total();
        let child_unconsumed_rsrv =
            UsedBreakdown::unconsumed_reservation(props.reservation, child_total);
        self.nodes.insert(id, node);

        // Propagate filesystem_count and initial reservation up the ancestor chain.
        let mut add_child = init_refrsrv;
        let mut add_rsrv = child_unconsumed_rsrv;
        for anc_id in chain {
            if let Some(anc) = self.nodes.get_mut(&anc_id) {
                anc.filesystem_count = anc.filesystem_count.saturating_add(1);
                let prev_total = anc.breakdown.total();
                let prev_unconsumed =
                    UsedBreakdown::unconsumed_reservation(anc.props.reservation, prev_total);
                anc.breakdown.child = anc.breakdown.child.saturating_add(add_child);
                anc.breakdown.child_rsrv = anc.breakdown.child_rsrv.saturating_add(add_rsrv);
                let new_total = anc.breakdown.total();
                let new_unconsumed =
                    UsedBreakdown::unconsumed_reservation(anc.props.reservation, new_total);
                // Net bytes added to parent's total = delta(child + child_rsrv).
                let delta_total = new_total.saturating_sub(prev_total);
                let delta_unconsumed = new_unconsumed.saturating_sub(prev_unconsumed);
                // Ancestor above sees child's total increase and unconsumed decrease.
                add_child = delta_total;
                add_rsrv = delta_unconsumed;
                let _ = (prev_unconsumed, new_unconsumed);
            }
        }
        Ok(())
    }

    /// Sets `quota` (`0` = none) on `id`, enforcing OpenZFS constraints (`quota >= reservation`,
    /// `quota >= used` when non-zero).
    pub fn set_quota(&mut self, id: u64, quota: u64) -> Result<(), QuotaError> {
        let node = self.nodes.get_mut(&id).ok_or(QuotaError::NotFound)?;
        if node.kind == DatasetKind::Snapshot {
            return Err(QuotaError::NotSupportedOnSnapshot);
        }
        if quota != 0 {
            if quota < node.breakdown.total() {
                return Err(QuotaError::NoSpace);
            }
            if quota < node.props.reservation {
                return Err(QuotaError::InvalidValue);
            }
        }
        node.props.quota = quota;
        Ok(())
    }

    /// Sets `refquota` (`0` = none) on `id`, enforcing OpenZFS constraints
    /// (filesystems only, `refquota >= refreservation`, `refquota >= referenced` when non-zero).
    pub fn set_refquota(&mut self, id: u64, refquota: u64) -> Result<(), QuotaError> {
        let node = self.nodes.get_mut(&id).ok_or(QuotaError::NotFound)?;
        match node.kind {
            DatasetKind::Snapshot => return Err(QuotaError::NotSupportedOnSnapshot),
            DatasetKind::Volume => return Err(QuotaError::NotSupportedOnVolume),
            DatasetKind::Filesystem => {}
        }
        if refquota != 0 {
            if refquota < node.referenced {
                return Err(QuotaError::NoSpace);
            }
            if refquota < node.props.refreservation {
                return Err(QuotaError::InvalidValue);
            }
        }
        node.props.refquota = refquota;
        Ok(())
    }

    /// Sets `reservation` (`0` = none) on `id`, checking `reservation <= quota` and
    /// available space from parent ancestors.
    pub fn set_reservation(&mut self, id: u64, reservation: u64) -> Result<(), QuotaError> {
        let (kind, quota, used_total, old_rsrv, parent) = {
            let node = self.nodes.get(&id).ok_or(QuotaError::NotFound)?;
            (
                node.kind,
                node.props.quota,
                node.breakdown.total(),
                node.props.reservation,
                node.parent,
            )
        };
        if kind == DatasetKind::Snapshot {
            return Err(QuotaError::NotSupportedOnSnapshot);
        }
        if quota != 0 && reservation > quota {
            return Err(QuotaError::InvalidValue);
        }
        let old_unconsumed = UsedBreakdown::unconsumed_reservation(old_rsrv, used_total);
        let new_unconsumed = UsedBreakdown::unconsumed_reservation(reservation, used_total);
        if new_unconsumed > old_unconsumed {
            let need = new_unconsumed - old_unconsumed;
            let avail = match parent {
                Some(pid) => self.available_pair(pid)?.0,
                None => self.pool_unreserved_free()?,
            };
            if need > avail {
                return Err(QuotaError::NoSpace);
            }
        }
        if let Some(node) = self.nodes.get_mut(&id) {
            node.props.reservation = reservation;
        }
        self.propagate_rsrv_delta(id, old_unconsumed, new_unconsumed)?;
        Ok(())
    }

    /// Sets `refreservation` (`0` = none) on `id`, checking `refreservation <= refquota`
    /// and available directory space.
    pub fn set_refreservation(&mut self, id: u64, refreservation: u64) -> Result<(), QuotaError> {
        let (kind, refquota, referenced, old_refrsrv, old_rsrv, used_total) = {
            let node = self.nodes.get(&id).ok_or(QuotaError::NotFound)?;
            (
                node.kind,
                node.props.refquota,
                node.referenced,
                node.breakdown.refrsrv,
                node.props.reservation,
                node.breakdown.total(),
            )
        };
        if kind == DatasetKind::Snapshot {
            return Err(QuotaError::NotSupportedOnSnapshot);
        }
        if refquota != 0 && refreservation > refquota {
            return Err(QuotaError::InvalidValue);
        }
        let new_refrsrv = UsedBreakdown::reconcile_refrsrv(refreservation, referenced);
        if new_refrsrv > old_refrsrv {
            let need = new_refrsrv - old_refrsrv;
            let (dir_avail, _) = self.available_pair(id)?;
            if need > dir_avail {
                return Err(QuotaError::NoSpace);
            }
        }
        let old_unconsumed = UsedBreakdown::unconsumed_reservation(old_rsrv, used_total);
        if let Some(node) = self.nodes.get_mut(&id) {
            node.props.refreservation = refreservation;
            node.breakdown.refrsrv = new_refrsrv;
        }
        let new_total = self
            .nodes
            .get(&id)
            .ok_or(QuotaError::NotFound)?
            .breakdown
            .total();
        let new_unconsumed = UsedBreakdown::unconsumed_reservation(old_rsrv, new_total);
        let chain = self.ancestor_chain(id)?;
        let mut prev_uncons = old_unconsumed;
        let mut cur_uncons = new_unconsumed;
        let mut delta_bytes = new_total as i128 - used_total as i128;
        for anc_id in chain.into_iter().skip(1) {
            let (anc_rsrv, anc_old_total) = {
                let anc = self.nodes.get(&anc_id).ok_or(QuotaError::NotFound)?;
                (anc.props.reservation, anc.breakdown.total())
            };
            let delta_rsrv = cur_uncons as i128 - prev_uncons as i128;
            let anc_old_uncons = UsedBreakdown::unconsumed_reservation(anc_rsrv, anc_old_total);
            if let Some(anc) = self.nodes.get_mut(&anc_id) {
                anc.breakdown.child = apply_signed_delta(anc.breakdown.child, delta_bytes);
                anc.breakdown.child_rsrv = apply_signed_delta(anc.breakdown.child_rsrv, delta_rsrv);
            }
            let anc_new_total = self
                .nodes
                .get(&anc_id)
                .ok_or(QuotaError::NotFound)?
                .breakdown
                .total();
            prev_uncons = anc_old_uncons;
            cur_uncons = UsedBreakdown::unconsumed_reservation(anc_rsrv, anc_new_total);
            delta_bytes = anc_new_total as i128 - anc_old_total as i128;
        }
        Ok(())
    }

    fn propagate_rsrv_delta(
        &mut self,
        id: u64,
        old_unconsumed: u64,
        new_unconsumed: u64,
    ) -> Result<(), QuotaError> {
        let chain = self.ancestor_chain(id)?;
        let mut delta_rsrv = new_unconsumed as i128 - old_unconsumed as i128;
        let mut delta_child: i128 = 0;
        for anc_id in chain.into_iter().skip(1) {
            let (anc_rsrv, anc_old_total) = {
                let anc = self.nodes.get(&anc_id).ok_or(QuotaError::NotFound)?;
                (anc.props.reservation, anc.breakdown.total())
            };
            let anc_old_uncons = UsedBreakdown::unconsumed_reservation(anc_rsrv, anc_old_total);
            if let Some(anc) = self.nodes.get_mut(&anc_id) {
                anc.breakdown.child = apply_signed_delta(anc.breakdown.child, delta_child);
                anc.breakdown.child_rsrv = apply_signed_delta(anc.breakdown.child_rsrv, delta_rsrv);
            }
            let anc_new_total = self
                .nodes
                .get(&anc_id)
                .ok_or(QuotaError::NotFound)?
                .breakdown
                .total();
            let anc_new_uncons = UsedBreakdown::unconsumed_reservation(anc_rsrv, anc_new_total);
            delta_child = anc_new_total as i128 - anc_old_total as i128;
            delta_rsrv = anc_new_uncons as i128 - anc_old_uncons as i128;
        }
        Ok(())
    }

    /// Sets `filesystem_limit` (`None` = unlimited) on a filesystem dataset.
    pub fn set_filesystem_limit(&mut self, id: u64, limit: Option<u64>) -> Result<(), QuotaError> {
        let node = self.nodes.get_mut(&id).ok_or(QuotaError::NotFound)?;
        match node.kind {
            DatasetKind::Snapshot => return Err(QuotaError::NotSupportedOnSnapshot),
            DatasetKind::Volume => return Err(QuotaError::NotSupportedOnVolume),
            DatasetKind::Filesystem => {}
        }
        node.props.filesystem_limit = limit;
        Ok(())
    }

    /// Sets `snapshot_limit` (`None` = unlimited) on a filesystem dataset.
    pub fn set_snapshot_limit(&mut self, id: u64, limit: Option<u64>) -> Result<(), QuotaError> {
        let node = self.nodes.get_mut(&id).ok_or(QuotaError::NotFound)?;
        match node.kind {
            DatasetKind::Snapshot => return Err(QuotaError::NotSupportedOnSnapshot),
            DatasetKind::Volume => return Err(QuotaError::NotSupportedOnVolume),
            DatasetKind::Filesystem => {}
        }
        node.props.snapshot_limit = limit;
        Ok(())
    }

    /// Sets a per-ID quota (`userquota@`, `groupquota@`, `projectquota@`, or `*objquota@`).
    /// Setting `limit = 0` removes the explicit entry so the default applies.
    pub fn set_space_quota(
        &mut self,
        id: u64,
        space: IdSpace,
        kind: SpaceQuotaKind,
        owner_id: u64,
        limit: u64,
    ) -> Result<(), QuotaError> {
        let node = self.nodes.get_mut(&id).ok_or(QuotaError::NotFound)?;
        match node.kind {
            DatasetKind::Snapshot => return Err(QuotaError::NotSupportedOnSnapshot),
            DatasetKind::Volume => return Err(QuotaError::NotSupportedOnVolume),
            DatasetKind::Filesystem => {}
        }
        let key = (space, kind, owner_id);
        if limit == 0 {
            node.id_quotas.remove(&key);
        } else {
            node.id_quotas.insert(key, limit);
        }
        Ok(())
    }

    /// Sets a default per-ID quota (`default*quota` / `default*objquota`).
    pub fn set_default_space_quota(
        &mut self,
        id: u64,
        space: IdSpace,
        kind: SpaceQuotaKind,
        limit: u64,
    ) -> Result<(), QuotaError> {
        let node = self.nodes.get_mut(&id).ok_or(QuotaError::NotFound)?;
        match node.kind {
            DatasetKind::Snapshot => return Err(QuotaError::NotSupportedOnSnapshot),
            DatasetKind::Volume => return Err(QuotaError::NotSupportedOnVolume),
            DatasetKind::Filesystem => {}
        }
        node.props.defaults.set(space, kind, limit);
        Ok(())
    }

    /// Returns per-ID byte and object usage (`userused@`, `groupused@`, `projectused@`, `*objused@`).
    pub fn space_used(
        &self,
        id: u64,
        space: IdSpace,
        kind: SpaceQuotaKind,
        owner_id: u64,
    ) -> Result<u64, QuotaError> {
        let node = self.nodes.get(&id).ok_or(QuotaError::NotFound)?;
        let map = match kind {
            SpaceQuotaKind::Bytes => &node.id_bytes,
            SpaceQuotaKind::Objects => &node.id_objects,
        };
        Ok(map.get(&(space, owner_id)).copied().unwrap_or(0))
    }

    /// Performs a read-only admission check for writing `(add_bytes, add_objects)`
    /// owned by `(uid, gid, project_id)` into dataset `id`.
    ///
    /// Enforces: `refquota`, ancestor `quota`s, pool usable space (honoring reservations
    /// and `refreservation`s), and `user`/`group`/`project` byte & object quotas.
    pub fn check_write(
        &self,
        id: u64,
        uid: u64,
        gid: u64,
        project_id: u64,
        add_bytes: u64,
        add_objects: u64,
    ) -> Result<(), QuotaError> {
        let node = self.nodes.get(&id).ok_or(QuotaError::NotFound)?;
        if node.kind == DatasetKind::Snapshot {
            return Err(QuotaError::NotSupportedOnSnapshot);
        }

        // Check head-dataset headroom (refquota + ancestor quotas + pool free + own refrsrv).
        if add_bytes > 0 {
            let (_, head_avail) = self.available_pair(id)?;
            if add_bytes > head_avail {
                // Distinguish quota/refquota vs physical pool space.
                if node.props.refquota > 0 {
                    let rq_rem = node.props.refquota.saturating_sub(node.referenced);
                    if add_bytes > rq_rem {
                        return Err(QuotaError::QuotaExceeded);
                    }
                }
                let chain = self.ancestor_chain(id)?;
                for anc_id in chain {
                    let anc = self.nodes.get(&anc_id).ok_or(QuotaError::NotFound)?;
                    if anc.props.quota > 0 {
                        let q_rem = anc.props.quota.saturating_sub(anc.breakdown.total());
                        let eff_rem = if anc_id == id {
                            q_rem.saturating_add(anc.breakdown.refrsrv)
                        } else {
                            q_rem
                        };
                        if add_bytes > eff_rem {
                            return Err(QuotaError::QuotaExceeded);
                        }
                    }
                }
                return Err(QuotaError::NoSpace);
            }
        }

        // Check user/group/project byte & object quotas on filesystems.
        if node.kind == DatasetKind::Filesystem {
            let owners = [
                (IdSpace::User, uid),
                (IdSpace::Group, gid),
                (IdSpace::Project, project_id),
            ];
            for (space, owner_id) in owners {
                if add_bytes > 0 {
                    let cur = node.id_bytes.get(&(space, owner_id)).copied().unwrap_or(0);
                    let explicit = node
                        .id_quotas
                        .get(&(space, SpaceQuotaKind::Bytes, owner_id))
                        .copied();
                    let default_lim = node.props.defaults.get(space, SpaceQuotaKind::Bytes);
                    check_id_quota_admission(cur, add_bytes, explicit, default_lim)?;
                }
                if add_objects > 0 {
                    let cur = node
                        .id_objects
                        .get(&(space, owner_id))
                        .copied()
                        .unwrap_or(0);
                    let explicit = node
                        .id_quotas
                        .get(&(space, SpaceQuotaKind::Objects, owner_id))
                        .copied();
                    let default_lim = node.props.defaults.get(space, SpaceQuotaKind::Objects);
                    check_id_quota_admission(cur, add_objects, explicit, default_lim)?;
                }
            }
        }
        Ok(())
    }

    /// Atomically checks and accounts a write of `(add_bytes, add_objects, logical_delta)`
    /// into dataset `id`, propagating `usedby*` deltas up to the pool root.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_write(
        &mut self,
        id: u64,
        uid: u64,
        gid: u64,
        project_id: u64,
        add_bytes: u64,
        add_objects: u64,
        logical_delta: u64,
    ) -> Result<(), QuotaError> {
        self.check_write(id, uid, gid, project_id, add_bytes, add_objects)?;
        let chain = self.ancestor_chain(id)?;

        let (old_total, old_uncons) = {
            let node = self.nodes.get(&id).ok_or(QuotaError::NotFound)?;
            let total = node.breakdown.total();
            let uncons = UsedBreakdown::unconsumed_reservation(node.props.reservation, total);
            (total, uncons)
        };

        let (new_total, new_uncons) = {
            let node = self.nodes.get_mut(&id).ok_or(QuotaError::NotFound)?;
            node.referenced = node.referenced.saturating_add(add_bytes);
            node.breakdown.head = node.breakdown.head.saturating_add(add_bytes);
            node.breakdown.refrsrv =
                UsedBreakdown::reconcile_refrsrv(node.props.refreservation, node.referenced);
            node.logical_used = node.logical_used.saturating_add(logical_delta);
            node.logical_referenced = node.logical_referenced.saturating_add(logical_delta);
            node.written = node.written.saturating_add(add_bytes);
            if node.kind == DatasetKind::Filesystem {
                let owners = [
                    (IdSpace::User, uid),
                    (IdSpace::Group, gid),
                    (IdSpace::Project, project_id),
                ];
                for (space, owner_id) in owners {
                    if add_bytes > 0 {
                        let e = node.id_bytes.entry((space, owner_id)).or_insert(0);
                        *e = e.saturating_add(add_bytes);
                    }
                    if add_objects > 0 {
                        let e = node.id_objects.entry((space, owner_id)).or_insert(0);
                        *e = e.saturating_add(add_objects);
                    }
                }
            }
            let total = node.breakdown.total();
            let uncons = UsedBreakdown::unconsumed_reservation(node.props.reservation, total);
            (total, uncons)
        };

        let mut delta_child = new_total as i128 - old_total as i128;
        let mut delta_rsrv = new_uncons as i128 - old_uncons as i128;
        for anc_id in chain.into_iter().skip(1) {
            let (anc_rsrv, anc_old_total) = {
                let anc = self.nodes.get(&anc_id).ok_or(QuotaError::NotFound)?;
                (anc.props.reservation, anc.breakdown.total())
            };
            let anc_old_uncons = UsedBreakdown::unconsumed_reservation(anc_rsrv, anc_old_total);
            if let Some(anc) = self.nodes.get_mut(&anc_id) {
                anc.breakdown.child = apply_signed_delta(anc.breakdown.child, delta_child);
                anc.breakdown.child_rsrv = apply_signed_delta(anc.breakdown.child_rsrv, delta_rsrv);
                anc.logical_used = anc.logical_used.saturating_add(logical_delta);
            }
            let anc_new_total = self
                .nodes
                .get(&anc_id)
                .ok_or(QuotaError::NotFound)?
                .breakdown
                .total();
            let anc_new_uncons = UsedBreakdown::unconsumed_reservation(anc_rsrv, anc_new_total);
            delta_child = anc_new_total as i128 - anc_old_total as i128;
            delta_rsrv = anc_new_uncons as i128 - anc_old_uncons as i128;
        }
        Ok(())
    }

    /// Releases `(free_bytes, free_objects, logical_delta)` from dataset `id`,
    /// restoring unconsumed `refreservation` / `reservation` buckets cleanly.
    #[allow(clippy::too_many_arguments)]
    pub fn record_free(
        &mut self,
        id: u64,
        uid: u64,
        gid: u64,
        project_id: u64,
        free_bytes: u64,
        free_objects: u64,
        logical_delta: u64,
    ) -> Result<(), QuotaError> {
        let chain = self.ancestor_chain(id)?;
        let (old_total, old_uncons) = {
            let node = self.nodes.get(&id).ok_or(QuotaError::NotFound)?;
            if node.kind == DatasetKind::Snapshot {
                return Err(QuotaError::NotSupportedOnSnapshot);
            }
            let total = node.breakdown.total();
            let uncons = UsedBreakdown::unconsumed_reservation(node.props.reservation, total);
            (total, uncons)
        };

        let (new_total, new_uncons) = {
            let node = self.nodes.get_mut(&id).ok_or(QuotaError::NotFound)?;
            node.referenced = node.referenced.saturating_sub(free_bytes);
            node.breakdown.head = node.breakdown.head.saturating_sub(free_bytes);
            node.breakdown.refrsrv =
                UsedBreakdown::reconcile_refrsrv(node.props.refreservation, node.referenced);
            node.logical_used = node.logical_used.saturating_sub(logical_delta);
            node.logical_referenced = node.logical_referenced.saturating_sub(logical_delta);
            node.written = node.written.saturating_sub(free_bytes);
            if node.kind == DatasetKind::Filesystem {
                let owners = [
                    (IdSpace::User, uid),
                    (IdSpace::Group, gid),
                    (IdSpace::Project, project_id),
                ];
                for (space, owner_id) in owners {
                    if let Some(e) = node.id_bytes.get_mut(&(space, owner_id)) {
                        *e = e.saturating_sub(free_bytes);
                    }
                    if let Some(e) = node.id_objects.get_mut(&(space, owner_id)) {
                        *e = e.saturating_sub(free_objects);
                    }
                }
            }
            let total = node.breakdown.total();
            let uncons = UsedBreakdown::unconsumed_reservation(node.props.reservation, total);
            (total, uncons)
        };

        let mut delta_child = new_total as i128 - old_total as i128;
        let mut delta_rsrv = new_uncons as i128 - old_uncons as i128;
        for anc_id in chain.into_iter().skip(1) {
            let (anc_rsrv, anc_old_total) = {
                let anc = self.nodes.get(&anc_id).ok_or(QuotaError::NotFound)?;
                (anc.props.reservation, anc.breakdown.total())
            };
            let anc_old_uncons = UsedBreakdown::unconsumed_reservation(anc_rsrv, anc_old_total);
            if let Some(anc) = self.nodes.get_mut(&anc_id) {
                anc.breakdown.child = apply_signed_delta(anc.breakdown.child, delta_child);
                anc.breakdown.child_rsrv = apply_signed_delta(anc.breakdown.child_rsrv, delta_rsrv);
                anc.logical_used = anc.logical_used.saturating_sub(logical_delta);
            }
            let anc_new_total = self
                .nodes
                .get(&anc_id)
                .ok_or(QuotaError::NotFound)?
                .breakdown
                .total();
            let anc_new_uncons = UsedBreakdown::unconsumed_reservation(anc_rsrv, anc_new_total);
            delta_child = anc_new_total as i128 - anc_old_total as i128;
            delta_rsrv = anc_new_uncons as i128 - anc_old_uncons as i128;
        }
        Ok(())
    }

    /// Returns the complete OpenZFS `usedby*` and quota property snapshot for dataset `id`.
    pub fn used_by_report(&self, id: u64) -> Result<ComputedSpace, QuotaError> {
        let node = self.nodes.get(&id).ok_or(QuotaError::NotFound)?;
        let (dir_available, available) = self.available_pair(id)?;
        Ok(ComputedSpace {
            used: node.breakdown.total(),
            referenced: node.referenced,
            available,
            dir_available,
            used_by_dataset: node.breakdown.head,
            used_by_snapshots: node.breakdown.snap,
            used_by_children: node.breakdown.used_by_children(),
            used_by_refreservation: node.breakdown.refrsrv,
            logical_used: node.logical_used,
            logical_referenced: node.logical_referenced,
            written: node.written,
            quota: node.props.quota,
            refquota: node.props.refquota,
            reservation: node.props.reservation,
            refreservation: node.props.refreservation,
            filesystem_count: node.filesystem_count,
            snapshot_count: node.snapshot_count,
            filesystem_limit: node.props.filesystem_limit,
            snapshot_limit: node.props.snapshot_limit,
        })
    }
}

#[inline]
fn apply_signed_delta(base: u64, delta: i128) -> u64 {
    if delta >= 0 {
        base.saturating_add(delta as u64)
    } else {
        base.saturating_sub(delta.unsigned_abs() as u64)
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::unwind(8)]
    fn kani_parse_quota_value_no_panic() {
        let bytes: [u8; 6] = kani::any();
        let len: usize = kani::any();
        if len <= bytes.len() {
            let _ = parse_quota_value_bytes(&bytes[..len]);
        }
    }

    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::unwind(22)]
    fn kani_parse_space_prop_name_no_panic() {
        const PREFIXES: [&[u8]; 12] = [
            b"userquota@",
            b"groupquota@",
            b"projectquota@",
            b"userobjquota@",
            b"groupobjquota@",
            b"projectobjquota@",
            b"userused@",
            b"groupused@",
            b"projectused@",
            b"userobjused@",
            b"groupobjused@",
            b"projectobjused@",
        ];
        let idx: u8 = kani::any();
        let suffix: [u8; 4] = kani::any();
        let len: usize = kani::any();
        if (idx as usize) < PREFIXES.len() && len <= suffix.len() {
            let p = PREFIXES[idx as usize];
            let mut buf = [0u8; 20];
            let plen = p.len();
            let mut i = 0usize;
            while i < plen {
                buf[i] = p[i];
                i += 1;
            }
            let mut j = 0usize;
            while j < len {
                buf[plen + j] = suffix[j];
                j += 1;
            }
            let _ = parse_space_prop_name_bytes(&buf[..plen + len]);
        }
    }

    #[kani::proof]
    fn kani_used_breakdown_reconcile_bounded() {
        let refreservation: u64 = kani::any();
        let head: u64 = kani::any();
        let snap: u64 = kani::any();
        let child: u64 = kani::any();
        let child_rsrv: u64 = kani::any();

        let refrsrv = UsedBreakdown::reconcile_refrsrv(refreservation, head);
        assert!(refrsrv <= refreservation);
        if let Some(sum) = head.checked_add(refrsrv) {
            assert!(sum >= refreservation);
        }

        let b = UsedBreakdown {
            head,
            snap,
            child,
            child_rsrv,
            refrsrv,
        };
        assert!(b.used_by_children() <= b.total());
        let arr = b.to_array();
        assert_eq!(arr[DD_USED_HEAD], head);
        assert_eq!(arr[DD_USED_SNAP], snap);
        assert_eq!(arr[DD_USED_CHILD], child);
        assert_eq!(arr[DD_USED_CHILD_RSRV], child_rsrv);
        assert_eq!(arr[DD_USED_REFRSRV], refrsrv);
    }

    #[kani::proof]
    fn kani_quota_available_respects_quota_and_refquota() {
        let parent_avail: u64 = kani::any();
        let quota: u64 = kani::any();
        let refquota: u64 = kani::any();
        let reservation: u64 = kani::any();
        let refreservation: u64 = kani::any();
        let head: u64 = kani::any();
        let snap: u64 = kani::any();
        let child: u64 = kani::any();
        let child_rsrv: u64 = kani::any();

        let refrsrv = UsedBreakdown::reconcile_refrsrv(refreservation, head);
        let breakdown = UsedBreakdown {
            head,
            snap,
            child,
            child_rsrv,
            refrsrv,
        };
        let props = DatasetQuotaProps {
            quota,
            refquota,
            reservation,
            refreservation,
            filesystem_limit: None,
            snapshot_limit: None,
            defaults: DefaultSpaceQuotas::default(),
        };

        let (dir_avail, head_avail) =
            compute_node_available(parent_avail, &props, &breakdown, head);
        let used = breakdown.total();
        if quota > 0 {
            assert!(dir_avail <= quota.saturating_sub(used));
        }
        if refquota > 0 {
            assert!(head_avail <= refquota.saturating_sub(head));
        }
    }

    #[kani::proof]
    fn kani_id_quota_admission_sound() {
        let current: u64 = kani::any();
        let delta: u64 = kani::any();
        let has_explicit: bool = kani::any();
        let explicit_val: u64 = kani::any();
        let default_lim: u64 = kani::any();

        let explicit = if has_explicit {
            Some(explicit_val)
        } else {
            None
        };
        let res = check_id_quota_admission(current, delta, explicit, default_lim);
        let eff = if has_explicit {
            explicit_val
        } else {
            default_lim
        };
        if eff == 0 {
            assert!(res.is_ok());
        } else if let Some(next) = current.checked_add(delta) {
            assert_eq!(res.is_ok(), next <= eff);
        } else {
            assert_eq!(res, Err(QuotaError::QuotaExceeded));
        }
    }

    #[kani::proof]
    fn kani_limit_check_exact() {
        let count: u64 = kani::any();
        let has_limit: bool = kani::any();
        let limit_val: u64 = kani::any();
        let limit = if has_limit { Some(limit_val) } else { None };
        let allowed = check_count_limit(count, limit);
        if has_limit {
            assert_eq!(allowed, count < limit_val);
        } else {
            assert!(allowed);
        }
    }
}
