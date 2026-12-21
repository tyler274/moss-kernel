//! Pure-safe OpenZFS `2.4.5` delegation (`zfs allow` / `zfs unallow` ZAP
//! permissions) and vdev allocation-class (`special`, `log`, `cache`, `spare`,
//! `dedup`) metadata & placement rules (`DAB-489`, Track `18L4`).
//!
//! Designed as a standalone `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`
//! module with zero `crate::` dependencies so it can be exercised directly by
//! `tests/delegation_vdev.rs` and wired into `crates/moss-zfs/src/lib.rs` in
//! Track `18M`.

#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

/// Maximum encoded length of a delegation ZAP key (`<type>$<who>@<scope>`).
pub const MAX_DELEG_KEY_LEN: usize = 256;
/// Maximum byte length of a permission set name (including leading `@`).
pub const MAX_DELEG_NAME_LEN: usize = 64;
/// Maximum number of grant entries tracked in a single [`DelegZapTable`].
pub const MAX_DELEG_GRANTS: usize = 256;
/// Maximum recursion depth while expanding nested `@set` references.
pub const MAX_SET_EXPAND_DEPTH: usize = 8;
/// Maximum `special_small_blocks` threshold allowed by OpenZFS (`128 MiB`).
pub const MAX_SPECIAL_SMALL_BLOCKS: u64 = 128 * 1024 * 1024;
/// Minimum legal vdev `ashift` (512-byte sector).
pub const MIN_VDEV_ASHIFT: u8 = 9;
/// Maximum legal vdev `ashift` (64 KiB sector).
pub const MAX_VDEV_ASHIFT: u8 = 16;

/// Errors returned by delegation ZAP and vdev allocation-class operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DelegVdevError {
    /// Unrecognized ZFS delegation permission name.
    InvalidPermission,
    /// Invalid principal specification (empty, non-numeric UID/GID, bad bytes).
    InvalidPrincipal,
    /// Invalid permission set name (must start with `@` and use safe ASCII).
    InvalidSetName,
    /// Encoded ZAP key exceeds [`MAX_DELEG_KEY_LEN`].
    KeyTooLong,
    /// Malformed ZAP key syntax or unknown scope tag.
    MalformedZapKey,
    /// Empty permission list supplied to `allow`.
    EmptyPermissionList,
    /// Table capacity ([`MAX_DELEG_GRANTS`]) exceeded.
    TooManyEntries,
    /// Duplicate vdev ID or GUID in [`PoolVdevClassTable`].
    DuplicateVdev,
    /// Unknown vdev ID.
    UnknownVdev,
    /// Invalid vdev `ashift` or zero `asize`.
    InvalidVdevGeometry,
    /// Invalid vdev allocation class name.
    InvalidVdevClass,
    /// Removing the requested vdev would violate pool survivability rules.
    RemovalRefused,
    /// Invalid `special_small_blocks` threshold relative to `recordsize`.
    InvalidSmallBlocksThreshold,
}

/// Scope of a delegation entry matching OpenZFS `zfs_deleg.c` tags.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DelegScope {
    /// Applies only to the dataset holding this ZAP (`@l`).
    Local,
    /// Applies only to descendant datasets (`@d`).
    Descendent,
    /// Applied to newly created descendant datasets as a `Local` grant (`@c`).
    Create,
}

impl DelegScope {
    /// Returns the single-byte OpenZFS ZAP tag character.
    #[inline]
    pub const fn tag_char(self) -> char {
        match self {
            Self::Local => 'l',
            Self::Descendent => 'd',
            Self::Create => 'c',
        }
    }

    /// Parses a single-byte OpenZFS ZAP scope tag.
    #[inline]
    pub const fn from_tag_char(ch: char) -> Option<Self> {
        match ch {
            'l' => Some(Self::Local),
            'd' => Some(Self::Descendent),
            'c' => Some(Self::Create),
            _ => None,
        }
    }
}

/// Principal to whom permissions are delegated.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DelegPrincipal {
    /// Numeric POSIX user ID (`u$<uid>`).
    User(u32),
    /// Numeric POSIX group ID (`g$<gid>`).
    Group(u32),
    /// All users (`e$`).
    Everyone,
    /// Automatic grants assigned to dataset creator at `create` time (`c$`).
    Create,
    /// Named permission set (`s$<@name>`).
    Set(String),
}

/// OpenZFS `2.4.5` delegated dataset/ZPL permissions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum DelegPerm {
    Allow,
    Bookmark,
    Clone,
    Create,
    Destroy,
    Diff,
    Hold,
    LoadKey,
    ChangeKey,
    Mount,
    Promote,
    Receive,
    Redact,
    Release,
    Rename,
    Rollback,
    Send,
    Share,
    Snapshot,
    Userprop,
    Userquota,
    Groupquota,
    Projectquota,
    Userused,
    Groupused,
    Projectused,
    Userobjquota,
    Groupobjquota,
    Projectobjquota,
    Quota,
    Refquota,
    Reservation,
    Refreservation,
    Compression,
    Recordsize,
    Volsize,
    Mountpoint,
    Canmount,
    Readonly,
    Atime,
    Xattr,
    Aclinherit,
    Aclmode,
    Acltype,
    Casesensitivity,
    Checksum,
    Copies,
    Dedup,
    Exec,
    Setuid,
    Devices,
    Sync,
    Logbias,
    Primarycache,
    Secondarycache,
    SpecialSmallBlocks,
    Sharenfs,
    Sharesmb,
    Snapdir,
    RedundantMetadata,
}

impl DelegPerm {
    /// All supported delegated permissions in canonical order.
    pub const ALL: &'static [Self] = &[
        Self::Allow,
        Self::Bookmark,
        Self::Clone,
        Self::Create,
        Self::Destroy,
        Self::Diff,
        Self::Hold,
        Self::LoadKey,
        Self::ChangeKey,
        Self::Mount,
        Self::Promote,
        Self::Receive,
        Self::Redact,
        Self::Release,
        Self::Rename,
        Self::Rollback,
        Self::Send,
        Self::Share,
        Self::Snapshot,
        Self::Userprop,
        Self::Userquota,
        Self::Groupquota,
        Self::Projectquota,
        Self::Userused,
        Self::Groupused,
        Self::Projectused,
        Self::Userobjquota,
        Self::Groupobjquota,
        Self::Projectobjquota,
        Self::Quota,
        Self::Refquota,
        Self::Reservation,
        Self::Refreservation,
        Self::Compression,
        Self::Recordsize,
        Self::Volsize,
        Self::Mountpoint,
        Self::Canmount,
        Self::Readonly,
        Self::Atime,
        Self::Xattr,
        Self::Aclinherit,
        Self::Aclmode,
        Self::Acltype,
        Self::Casesensitivity,
        Self::Checksum,
        Self::Copies,
        Self::Dedup,
        Self::Exec,
        Self::Setuid,
        Self::Devices,
        Self::Sync,
        Self::Logbias,
        Self::Primarycache,
        Self::Secondarycache,
        Self::SpecialSmallBlocks,
        Self::Sharenfs,
        Self::Sharesmb,
        Self::Snapdir,
        Self::RedundantMetadata,
    ];

    /// Canonical OpenZFS CLI/ZAP permission name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Bookmark => "bookmark",
            Self::Clone => "clone",
            Self::Create => "create",
            Self::Destroy => "destroy",
            Self::Diff => "diff",
            Self::Hold => "hold",
            Self::LoadKey => "load-key",
            Self::ChangeKey => "change-key",
            Self::Mount => "mount",
            Self::Promote => "promote",
            Self::Receive => "receive",
            Self::Redact => "redact",
            Self::Release => "release",
            Self::Rename => "rename",
            Self::Rollback => "rollback",
            Self::Send => "send",
            Self::Share => "share",
            Self::Snapshot => "snapshot",
            Self::Userprop => "userprop",
            Self::Userquota => "userquota",
            Self::Groupquota => "groupquota",
            Self::Projectquota => "projectquota",
            Self::Userused => "userused",
            Self::Groupused => "groupused",
            Self::Projectused => "projectused",
            Self::Userobjquota => "userobjquota",
            Self::Groupobjquota => "groupobjquota",
            Self::Projectobjquota => "projectobjquota",
            Self::Quota => "quota",
            Self::Refquota => "refquota",
            Self::Reservation => "reservation",
            Self::Refreservation => "refreservation",
            Self::Compression => "compression",
            Self::Recordsize => "recordsize",
            Self::Volsize => "volsize",
            Self::Mountpoint => "mountpoint",
            Self::Canmount => "canmount",
            Self::Readonly => "readonly",
            Self::Atime => "atime",
            Self::Xattr => "xattr",
            Self::Aclinherit => "aclinherit",
            Self::Aclmode => "aclmode",
            Self::Acltype => "acltype",
            Self::Casesensitivity => "casesensitivity",
            Self::Checksum => "checksum",
            Self::Copies => "copies",
            Self::Dedup => "dedup",
            Self::Exec => "exec",
            Self::Setuid => "setuid",
            Self::Devices => "devices",
            Self::Sync => "sync",
            Self::Logbias => "logbias",
            Self::Primarycache => "primarycache",
            Self::Secondarycache => "secondarycache",
            Self::SpecialSmallBlocks => "special_small_blocks",
            Self::Sharenfs => "sharenfs",
            Self::Sharesmb => "sharesmb",
            Self::Snapdir => "snapdir",
            Self::RedundantMetadata => "redundant_metadata",
        }
    }

    /// Parses an OpenZFS delegation permission name (including `recv` alias).
    pub fn parse(name: &str) -> Result<Self, DelegVdevError> {
        if name == "recv" {
            return Ok(Self::Receive);
        }
        Self::ALL
            .iter()
            .copied()
            .find(|p| p.as_str() == name)
            .ok_or(DelegVdevError::InvalidPermission)
    }
}

/// Validates a named permission set identifier (`@name`).
pub fn validate_set_name(name: &str) -> Result<(), DelegVdevError> {
    let bytes = name.as_bytes();
    if bytes.len() < 2 || bytes.len() > MAX_DELEG_NAME_LEN || bytes[0] != b'@' {
        return Err(DelegVdevError::InvalidSetName);
    }
    if bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'.' | b':' | b'-'))
    {
        Ok(())
    } else {
        Err(DelegVdevError::InvalidSetName)
    }
}

/// Entry stored inside a delegation ZAP value list: either a concrete
/// permission or a reference to a named `@set`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DelegEntry {
    /// Concrete delegated permission.
    Perm(DelegPerm),
    /// Reference to a named permission set (`@name`).
    SetRef(String),
}

impl DelegEntry {
    /// Encodes this entry as a ZAP value string.
    pub fn encode(&self) -> String {
        match self {
            Self::Perm(p) => p.as_str().to_string(),
            Self::SetRef(s) => s.clone(),
        }
    }

    /// Parses a ZAP value string into a [`DelegEntry`].
    pub fn parse(raw: &str) -> Result<Self, DelegVdevError> {
        if raw.starts_with('@') {
            validate_set_name(raw)?;
            Ok(Self::SetRef(raw.to_string()))
        } else {
            Ok(Self::Perm(DelegPerm::parse(raw)?))
        }
    }
}

/// Encodes `(principal, scope)` into an OpenZFS `zfs_deleg.c` ZAP key.
///
/// Format: `<u|g|e|c|s>$<who>@<l|d|c>` (sets omit the scope suffix: `s$<@name>`).
pub fn encode_zap_key(
    principal: &DelegPrincipal,
    scope: DelegScope,
) -> Result<String, DelegVdevError> {
    let mut out = String::new();
    match principal {
        DelegPrincipal::User(uid) => {
            let _ = fmt::write(&mut out, format_args!("u${uid}@{}", scope.tag_char()));
        }
        DelegPrincipal::Group(gid) => {
            let _ = fmt::write(&mut out, format_args!("g${gid}@{}", scope.tag_char()));
        }
        DelegPrincipal::Everyone => {
            let _ = fmt::write(&mut out, format_args!("e$@{}", scope.tag_char()));
        }
        DelegPrincipal::Create => {
            let _ = fmt::write(
                &mut out,
                format_args!("c$@{}", DelegScope::Create.tag_char()),
            );
        }
        DelegPrincipal::Set(name) => {
            validate_set_name(name)?;
            let _ = fmt::write(&mut out, format_args!("s${name}"));
        }
    }
    if out.len() > MAX_DELEG_KEY_LEN {
        return Err(DelegVdevError::KeyTooLong);
    }
    Ok(out)
}

/// Decodes an OpenZFS `zfs_deleg.c` ZAP key into `(principal, scope)`.
pub fn decode_zap_key(key: &str) -> Result<(DelegPrincipal, DelegScope), DelegVdevError> {
    if key.is_empty() || key.len() > MAX_DELEG_KEY_LEN || key.as_bytes().contains(&0) {
        return Err(DelegVdevError::MalformedZapKey);
    }
    if let Some(set_name) = key.strip_prefix("s$") {
        validate_set_name(set_name)?;
        return Ok((DelegPrincipal::Set(set_name.to_string()), DelegScope::Local));
    }
    let (head, scope_str) = key
        .rsplit_once('@')
        .ok_or(DelegVdevError::MalformedZapKey)?;
    let mut scope_chars = scope_str.chars();
    let scope_ch = scope_chars.next().ok_or(DelegVdevError::MalformedZapKey)?;
    if scope_chars.next().is_some() {
        return Err(DelegVdevError::MalformedZapKey);
    }
    let scope = DelegScope::from_tag_char(scope_ch).ok_or(DelegVdevError::MalformedZapKey)?;

    if let Some(uid_str) = head.strip_prefix("u$") {
        if uid_str.is_empty() || !uid_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(DelegVdevError::InvalidPrincipal);
        }
        let uid = uid_str
            .parse::<u32>()
            .map_err(|_| DelegVdevError::InvalidPrincipal)?;
        Ok((DelegPrincipal::User(uid), scope))
    } else if let Some(gid_str) = head.strip_prefix("g$") {
        if gid_str.is_empty() || !gid_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(DelegVdevError::InvalidPrincipal);
        }
        let gid = gid_str
            .parse::<u32>()
            .map_err(|_| DelegVdevError::InvalidPrincipal)?;
        Ok((DelegPrincipal::Group(gid), scope))
    } else if head == "e$" {
        Ok((DelegPrincipal::Everyone, scope))
    } else if head == "c$" && scope == DelegScope::Create {
        Ok((DelegPrincipal::Create, DelegScope::Create))
    } else {
        Err(DelegVdevError::MalformedZapKey)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DelegGrant {
    principal: DelegPrincipal,
    scope: DelegScope,
    entries: BTreeSet<DelegEntry>,
}

/// In-memory model of a dataset's `DSL_DIR_PHYS.dd_deleg_zapobj` ZAP table.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DelegZapTable {
    grants: Vec<DelegGrant>,
}

impl DelegZapTable {
    /// Creates an empty delegation ZAP table.
    pub const fn new() -> Self {
        Self { grants: Vec::new() }
    }

    /// Returns the number of `(principal, scope)` grant records.
    pub fn grant_count(&self) -> usize {
        self.grants.len()
    }

    /// Adds `entries` for `(principal, scope)`, validating names and bounds.
    pub fn allow(
        &mut self,
        principal: DelegPrincipal,
        scope: DelegScope,
        entries: &[DelegEntry],
    ) -> Result<(), DelegVdevError> {
        if entries.is_empty() {
            return Err(DelegVdevError::EmptyPermissionList);
        }
        if let DelegPrincipal::Set(ref name) = principal {
            validate_set_name(name)?;
        }
        for e in entries {
            if let DelegEntry::SetRef(name) = e {
                validate_set_name(name)?;
            }
        }
        let eff_scope = match &principal {
            DelegPrincipal::Set(_) => DelegScope::Local,
            DelegPrincipal::Create => DelegScope::Create,
            _ => scope,
        };
        if let Some(existing) = self
            .grants
            .iter_mut()
            .find(|g| g.principal == principal && g.scope == eff_scope)
        {
            for e in entries {
                existing.entries.insert(e.clone());
            }
            return Ok(());
        }
        if self.grants.len() >= MAX_DELEG_GRANTS {
            return Err(DelegVdevError::TooManyEntries);
        }
        let mut set = BTreeSet::new();
        for e in entries {
            set.insert(e.clone());
        }
        self.grants.push(DelegGrant {
            principal,
            scope: eff_scope,
            entries: set,
        });
        Ok(())
    }

    /// Defines or extends a named permission set (`@name`).
    pub fn define_set(&mut self, name: &str, entries: &[DelegEntry]) -> Result<(), DelegVdevError> {
        validate_set_name(name)?;
        self.allow(
            DelegPrincipal::Set(name.to_string()),
            DelegScope::Local,
            entries,
        )
    }

    /// Removes permissions (or whole grant records when `entries` is `None`).
    /// Returns the number of individual entries removed.
    pub fn unallow(
        &mut self,
        principal: &DelegPrincipal,
        scope: Option<DelegScope>,
        entries: Option<&[DelegEntry]>,
    ) -> usize {
        let mut removed = 0usize;
        for grant in &mut self.grants {
            if &grant.principal != principal {
                continue;
            }
            if let Some(req_scope) = scope
                && grant.scope != req_scope
            {
                continue;
            }
            if let Some(targets) = entries {
                for t in targets {
                    if grant.entries.remove(t) {
                        removed += 1;
                    }
                }
            } else {
                removed += grant.entries.len();
                grant.entries.clear();
            }
        }
        self.grants.retain(|g| !g.entries.is_empty());
        removed
    }

    fn entries_contain_perm(
        &self,
        entries: &BTreeSet<DelegEntry>,
        perm: DelegPerm,
        ancestors: &[&DelegZapTable],
        depth: usize,
    ) -> bool {
        if !expand_perm_depth_ok(depth) {
            return false;
        }
        for entry in entries {
            match entry {
                DelegEntry::Perm(p) if *p == perm => return true,
                DelegEntry::Perm(_) => {}
                DelegEntry::SetRef(set_name) => {
                    if let Some(set_entries) = self.find_set(set_name, ancestors)
                        && self.entries_contain_perm(set_entries, perm, ancestors, depth + 1)
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn find_set<'a>(
        &'a self,
        name: &str,
        ancestors: &'a [&'a DelegZapTable],
    ) -> Option<&'a BTreeSet<DelegEntry>> {
        let key = DelegPrincipal::Set(name.to_string());
        if let Some(g) = self.grants.iter().find(|g| g.principal == key) {
            return Some(&g.entries);
        }
        for anc in ancestors {
            if let Some(g) = anc.grants.iter().find(|g| g.principal == key) {
                return Some(&g.entries);
            }
        }
        None
    }

    fn principal_matches(principal: &DelegPrincipal, uid: u32, gids: &[u32]) -> bool {
        match principal {
            DelegPrincipal::User(u) => *u == uid,
            DelegPrincipal::Group(g) => gids.contains(g),
            DelegPrincipal::Everyone => true,
            DelegPrincipal::Create | DelegPrincipal::Set(_) => false,
        }
    }

    /// Evaluates whether `(uid, gids)` holds `perm` on this dataset given
    /// `ancestors`. Only `Local` grants on `self` and `Descendent` grants on
    /// `ancestors` apply; `Local` grants on ancestors NEVER leak to children.
    pub fn check_permission(
        &self,
        uid: u32,
        gids: &[u32],
        perm: DelegPerm,
        ancestors: &[&DelegZapTable],
    ) -> bool {
        for g in &self.grants {
            if grant_scope_applies(true, g.scope)
                && Self::principal_matches(&g.principal, uid, gids)
                && self.entries_contain_perm(&g.entries, perm, ancestors, 0)
            {
                return true;
            }
        }
        for anc in ancestors {
            for g in &anc.grants {
                if grant_scope_applies(false, g.scope)
                    && Self::principal_matches(&g.principal, uid, gids)
                    && anc.entries_contain_perm(&g.entries, perm, ancestors, 0)
                {
                    return true;
                }
            }
        }
        false
    }

    /// Materializes `Create`-scoped grants from `parent_chain` as `Local`
    /// grants for `creator_uid` on a newly created descendant dataset.
    pub fn derive_create_time_grants(parent_chain: &[&DelegZapTable], creator_uid: u32) -> Self {
        let mut child = Self::new();
        let mut collected = Vec::new();
        for parent in parent_chain {
            for g in &parent.grants {
                if g.scope == DelegScope::Create && g.principal == DelegPrincipal::Create {
                    for e in &g.entries {
                        collected.push(e.clone());
                    }
                }
            }
        }
        if !collected.is_empty() {
            let _ = child.allow(
                DelegPrincipal::User(creator_uid),
                DelegScope::Local,
                &collected,
            );
        }
        child
    }

    /// Serializes all grants into `(zap_key, value_list)` pairs.
    pub fn to_zap_entries(&self) -> Result<Vec<(String, Vec<String>)>, DelegVdevError> {
        let mut out = Vec::with_capacity(self.grants.len());
        for g in &self.grants {
            let key = encode_zap_key(&g.principal, g.scope)?;
            let vals = g.entries.iter().map(DelegEntry::encode).collect();
            out.push((key, vals));
        }
        Ok(out)
    }

    /// Reconstructs a [`DelegZapTable`] from decoded ZAP `(key, values)` pairs.
    pub fn from_zap_entries(raw: &[(String, Vec<String>)]) -> Result<Self, DelegVdevError> {
        let mut table = Self::new();
        for (k, vals) in raw {
            let (principal, scope) = decode_zap_key(k)?;
            let mut entries = Vec::with_capacity(vals.len());
            for v in vals {
                entries.push(DelegEntry::parse(v)?);
            }
            table.allow(principal, scope, &entries)?;
        }
        Ok(table)
    }
}

/// OpenZFS vdev allocation class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VdevAllocClass {
    /// Primary pool data vdevs.
    Normal,
    /// Metadata and small-block vdevs (`special`).
    Special,
    /// Separate intent log vdevs (`log` / SLOG).
    Log,
    /// Read cache vdevs (`cache` / L2ARC).
    Cache,
    /// Hot spare vdevs (`spare`).
    Spare,
    /// Dedicated deduplication table vdevs (`dedup`).
    Dedup,
}

impl VdevAllocClass {
    /// Canonical OpenZFS allocation-class name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Special => "special",
            Self::Log => "log",
            Self::Cache => "cache",
            Self::Spare => "spare",
            Self::Dedup => "dedup",
        }
    }

    /// Parses an OpenZFS allocation-class name.
    pub fn parse(raw: &str) -> Result<Self, DelegVdevError> {
        match raw {
            "normal" => Ok(Self::Normal),
            "special" => Ok(Self::Special),
            "log" => Ok(Self::Log),
            "cache" => Ok(Self::Cache),
            "spare" => Ok(Self::Spare),
            "dedup" => Ok(Self::Dedup),
            _ => Err(DelegVdevError::InvalidVdevClass),
        }
    }

    /// Returns `true` iff this class contributes to pool data capacity.
    #[inline]
    pub const fn counts_toward_pool_data_capacity(self) -> bool {
        matches!(self, Self::Normal)
    }

    /// Returns `true` iff losing this vdev class can render the pool unimportable.
    #[inline]
    pub const fn is_pool_critical(self) -> bool {
        matches!(self, Self::Normal | Self::Special | Self::Dedup)
    }

    /// Returns `true` iff this vdev can be detached/removed without block evacuation.
    #[inline]
    pub const fn can_remove_without_evacuation(self) -> bool {
        matches!(self, Self::Log | Self::Cache | Self::Spare)
    }
}

/// Validates `special_small_blocks` against `recordsize` per `zfsprops(7)`.
pub const fn validate_special_small_blocks(
    small_blocks: u64,
    recordsize: u64,
) -> Result<(), DelegVdevError> {
    if small_blocks == 0 {
        return Ok(());
    }
    if small_blocks > MAX_SPECIAL_SMALL_BLOCKS || small_blocks >= recordsize {
        return Err(DelegVdevError::InvalidSmallBlocksThreshold);
    }
    Ok(())
}

/// Selects the target vdev allocation class for a block write.
#[allow(clippy::too_many_arguments)]
pub const fn route_block_to_class(
    block_size: u64,
    small_blocks_threshold: u64,
    is_metadata: bool,
    is_ddt: bool,
    is_sync_intent_log: bool,
    has_special: bool,
    has_dedup: bool,
    has_log: bool,
) -> VdevAllocClass {
    if is_sync_intent_log && has_log {
        return VdevAllocClass::Log;
    }
    if is_ddt {
        if has_dedup {
            return VdevAllocClass::Dedup;
        }
        if has_special {
            return VdevAllocClass::Special;
        }
    }
    if is_metadata && has_special {
        return VdevAllocClass::Special;
    }
    if has_special && small_blocks_threshold > 0 && block_size <= small_blocks_threshold {
        return VdevAllocClass::Special;
    }
    VdevAllocClass::Normal
}

/// Metadata describing one top-level vdev (or auxiliary vdev) in a pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VdevClassSpec {
    pub vdev_id: u64,
    pub guid: u64,
    pub class: VdevAllocClass,
    pub asize: u64,
    pub ashift: u8,
    pub is_mirrored: bool,
    pub faulted: bool,
}

/// Per-class aggregate capacity summary for a pool.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VdevClassSummary {
    pub normal_vdevs: usize,
    pub special_vdevs: usize,
    pub dedup_vdevs: usize,
    pub log_vdevs: usize,
    pub cache_vdevs: usize,
    pub spare_vdevs: usize,
    pub data_capacity_bytes: u64,
    pub special_capacity_bytes: u64,
    pub dedup_capacity_bytes: u64,
    pub log_capacity_bytes: u64,
    pub cache_capacity_bytes: u64,
}

/// Pool vdev class registry enforcing survivability and removal invariants.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PoolVdevClassTable {
    vdevs: Vec<VdevClassSpec>,
}

impl PoolVdevClassTable {
    /// Creates an empty vdev class table.
    pub const fn new() -> Self {
        Self { vdevs: Vec::new() }
    }

    /// Registers a vdev after validating geometry and uniqueness.
    pub fn add_vdev(&mut self, spec: VdevClassSpec) -> Result<(), DelegVdevError> {
        if spec.asize == 0 || spec.ashift < MIN_VDEV_ASHIFT || spec.ashift > MAX_VDEV_ASHIFT {
            return Err(DelegVdevError::InvalidVdevGeometry);
        }
        if self
            .vdevs
            .iter()
            .any(|v| v.vdev_id == spec.vdev_id || v.guid == spec.guid)
        {
            return Err(DelegVdevError::DuplicateVdev);
        }
        self.vdevs.push(spec);
        Ok(())
    }

    /// Computes aggregate vdev counts and capacities by class.
    pub fn summary(&self) -> VdevClassSummary {
        let mut s = VdevClassSummary::default();
        for v in &self.vdevs {
            match v.class {
                VdevAllocClass::Normal => {
                    s.normal_vdevs += 1;
                    s.data_capacity_bytes = s.data_capacity_bytes.saturating_add(v.asize);
                }
                VdevAllocClass::Special => {
                    s.special_vdevs += 1;
                    s.special_capacity_bytes = s.special_capacity_bytes.saturating_add(v.asize);
                }
                VdevAllocClass::Dedup => {
                    s.dedup_vdevs += 1;
                    s.dedup_capacity_bytes = s.dedup_capacity_bytes.saturating_add(v.asize);
                }
                VdevAllocClass::Log => {
                    s.log_vdevs += 1;
                    s.log_capacity_bytes = s.log_capacity_bytes.saturating_add(v.asize);
                }
                VdevAllocClass::Cache => {
                    s.cache_vdevs += 1;
                    s.cache_capacity_bytes = s.cache_capacity_bytes.saturating_add(v.asize);
                }
                VdevAllocClass::Spare => {
                    s.spare_vdevs += 1;
                }
            }
        }
        s
    }

    /// Validates whether `vdev_id` may be safely removed from the pool.
    pub fn validate_remove(&self, vdev_id: u64) -> Result<(), DelegVdevError> {
        validate_remove_in_slice(&self.vdevs, vdev_id)
    }

    /// Finds an available healthy `Spare` with `asize >= faulted.asize` and
    /// `ashift <= faulted.ashift`.
    pub fn select_spare_for_faulted(&self, faulted_vdev_id: u64) -> Option<u64> {
        select_spare_in_slice(&self.vdevs, faulted_vdev_id)
    }

    /// Returns a slice of registered vdev specs.
    pub fn vdevs(&self) -> &[VdevClassSpec] {
        &self.vdevs
    }
}

/// Returns whether a grant of `scope` applies on the target dataset (`is_self`)
/// or when inherited from an ancestor (`!is_self`).
const fn grant_scope_applies(is_self: bool, scope: DelegScope) -> bool {
    matches!(
        (is_self, scope),
        (true, DelegScope::Local) | (false, DelegScope::Descendent)
    )
}

/// Returns whether permission-set expansion depth `depth` stays within the
/// hard cycle-termination bound.
const fn expand_perm_depth_ok(depth: usize) -> bool {
    depth <= MAX_SET_EXPAND_DEPTH
}

fn validate_remove_in_slice(vdevs: &[VdevClassSpec], vdev_id: u64) -> Result<(), DelegVdevError> {
    let target = vdevs
        .iter()
        .find(|v| v.vdev_id == vdev_id)
        .ok_or(DelegVdevError::UnknownVdev)?;
    if target.class.can_remove_without_evacuation() {
        return Ok(());
    }
    let other_healthy_same = vdevs
        .iter()
        .any(|v| v.vdev_id != vdev_id && !v.faulted && v.class == target.class);
    if other_healthy_same {
        return Ok(());
    }
    // Sole `Normal` vdev cannot be removed; sole `Special`/`Dedup` requires
    // a healthy `Normal` vdev to evacuate metadata/DDT blocks into.
    if target.class == VdevAllocClass::Normal {
        return Err(DelegVdevError::RemovalRefused);
    }
    let has_healthy_normal = vdevs
        .iter()
        .any(|v| v.class == VdevAllocClass::Normal && !v.faulted);
    if has_healthy_normal {
        Ok(())
    } else {
        Err(DelegVdevError::RemovalRefused)
    }
}

fn select_spare_in_slice(vdevs: &[VdevClassSpec], faulted_vdev_id: u64) -> Option<u64> {
    let faulted = vdevs.iter().find(|v| v.vdev_id == faulted_vdev_id)?;
    vdevs
        .iter()
        .find(|v| {
            v.class == VdevAllocClass::Spare
                && !v.faulted
                && v.asize >= faulted.asize
                && v.ashift <= faulted.ashift
        })
        .map(|v| v.vdev_id)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_deleg_scope_tag_bijection() {
        let ch: char = kani::any();
        match DelegScope::from_tag_char(ch) {
            Some(scope) => {
                assert_eq!(scope.tag_char(), ch);
            }
            None => {
                assert!(ch != 'l' && ch != 'd' && ch != 'c');
            }
        }
    }

    #[kani::proof]
    fn kani_deleg_local_does_not_leak_and_cycles_terminate() {
        let scope_idx: u8 = kani::any();
        let scope = match scope_idx % 3 {
            0 => DelegScope::Local,
            1 => DelegScope::Descendent,
            _ => DelegScope::Create,
        };
        let is_self: bool = kani::any();
        let applies = grant_scope_applies(is_self, scope);

        // `Local` grants apply only on `self`; `Descendent` only from ancestors;
        // `Create` grants never apply directly during `check_permission`.
        assert_eq!(
            applies,
            (is_self && scope == DelegScope::Local)
                || (!is_self && scope == DelegScope::Descendent)
        );
        assert!(!grant_scope_applies(false, DelegScope::Local));
        assert!(!grant_scope_applies(true, DelegScope::Descendent));
        assert!(!grant_scope_applies(is_self, DelegScope::Create));

        // Set-expansion recursion bound always terminates past MAX_SET_EXPAND_DEPTH.
        let depth: usize = kani::any();
        assert_eq!(expand_perm_depth_ok(depth), depth <= MAX_SET_EXPAND_DEPTH);
        assert!(!expand_perm_depth_ok(MAX_SET_EXPAND_DEPTH + 1));

        // Principal matching never grants permissions to `Create` pseudo-principal.
        let uid: u32 = kani::any();
        let gid: u32 = kani::any();
        assert!(!DelegZapTable::principal_matches(
            &DelegPrincipal::Create,
            uid,
            &[gid]
        ));
        assert!(DelegZapTable::principal_matches(
            &DelegPrincipal::User(uid),
            uid,
            &[]
        ));
        assert!(DelegZapTable::principal_matches(
            &DelegPrincipal::Group(gid),
            uid,
            &[gid]
        ));
        assert!(DelegZapTable::principal_matches(
            &DelegPrincipal::Everyone,
            uid,
            &[]
        ));
    }

    #[kani::proof]
    fn kani_vdev_class_routing_invariants() {
        let block_size: u64 = kani::any();
        let small_blocks: u64 = kani::any();
        let is_metadata: bool = kani::any();
        let is_ddt: bool = kani::any();
        let is_slog: bool = kani::any();
        let has_special: bool = kani::any();
        let has_dedup: bool = kani::any();
        let has_log: bool = kani::any();

        let class = route_block_to_class(
            block_size,
            small_blocks,
            is_metadata,
            is_ddt,
            is_slog,
            has_special,
            has_dedup,
            has_log,
        );
        match class {
            VdevAllocClass::Log => {
                assert!(has_log && is_slog);
            }
            VdevAllocClass::Dedup => {
                assert!(has_dedup && is_ddt);
            }
            VdevAllocClass::Special => {
                assert!(has_special);
            }
            VdevAllocClass::Normal => {
                assert!(!(is_slog && has_log));
                assert!(!(is_metadata && has_special));
            }
            VdevAllocClass::Cache | VdevAllocClass::Spare => unreachable!(),
        }
        assert_eq!(
            class.counts_toward_pool_data_capacity(),
            class == VdevAllocClass::Normal
        );
    }

    #[kani::proof]
    #[kani::unwind(3)]
    fn kani_vdev_removal_and_spare_selection() {
        let spare_size: u64 = kani::any();
        let faulted_size: u64 = kani::any();
        let spare_ashift: u8 = kani::any();
        let faulted_ashift: u8 = kani::any();
        let faulted_normal = faulted_size.max(1);
        let safe_spare = spare_size.max(1);
        let f_ashift = faulted_ashift.clamp(MIN_VDEV_ASHIFT, MAX_VDEV_ASHIFT);
        let s_ashift = spare_ashift.clamp(MIN_VDEV_ASHIFT, MAX_VDEV_ASHIFT);

        let vdevs = [
            VdevClassSpec {
                vdev_id: 1,
                guid: 101,
                class: VdevAllocClass::Normal,
                asize: faulted_normal,
                ashift: f_ashift,
                is_mirrored: false,
                faulted: true,
            },
            VdevClassSpec {
                vdev_id: 2,
                guid: 102,
                class: VdevAllocClass::Spare,
                asize: safe_spare,
                ashift: s_ashift,
                is_mirrored: false,
                faulted: false,
            },
        ];

        // Sole `Normal` vdev cannot be removed; `Spare` always can.
        assert_eq!(
            validate_remove_in_slice(&vdevs, 1),
            Err(DelegVdevError::RemovalRefused)
        );
        assert_eq!(validate_remove_in_slice(&vdevs, 2), Ok(()));

        match select_spare_in_slice(&vdevs, 1) {
            Some(id) => {
                assert_eq!(id, 2);
                assert!(safe_spare >= faulted_normal);
                assert!(s_ashift <= f_ashift);
            }
            None => {
                assert!(safe_spare < faulted_normal || s_ashift > f_ashift);
            }
        }
    }
}
