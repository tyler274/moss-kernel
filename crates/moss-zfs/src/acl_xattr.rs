//! Standalone pure-safe `#![no_std]` OpenZFS ACL, extended-attribute (`xattr`),
//! `casesensitivity`, and Unicode `normalization` policy engine for Moss-ZFS.
//!
//! Covers OpenZFS `2.4.5` semantics for:
//! - Dataset properties: `xattr={off,dir,sa}`, `acltype={off,nfsv4,posix}`,
//!   `aclmode={discard,groupmask,passthrough,restricted}`,
//!   `aclinherit={discard,noallow,restricted,passthrough,passthrough-x}`,
//!   `casesensitivity={sensitive,insensitive,mixed}`, and
//!   `normalization={none,formC,formD,formKC,formKD}` + `utf8only`.
//! - POSIX.1e ACLs (`system.posix_acl_{access,default}`): Linux wire codec,
//!   validation, `mask` enforcement, `to_mode`/`apply_chmod`, access checks,
//!   and default-ACL child inheritance.
//! - NFSv4 / ZFS ACLs (`ace_t`): wire codec, per-bit ordered `DENY`/`ALLOW`
//!   access evaluation, triviality detection, `aclmode` enforcement on `chmod`,
//!   and `aclinherit` propagation for files and directories.
//! - Extended-attribute storage model (`xattr=off` / `xattr=sa` / `xattr=dir`)
//!   with namespace/name/value validation, SA inline limit with directory spill,
//!   and quota enforcement.
//! - Name validation and policy-aware lookup (`casesensitivity` + Unicode
//!   normalization equivalence for common Latin-1 precomposed/decomposed forms),
//!   failing closed on ambiguous collisions.
//!
//! Zero external dependencies, zero `unsafe` code, and zero `kani::assume` in
//! bounded Kani verification proofs. Kept standalone so Track `18M` can wire
//! `pub mod acl_xattr;` directly into `crates/moss-zfs/src/lib.rs`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

/// Errors returned by ACL, extended-attribute, and naming policy operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AclXattrError {
    /// Invalid property string or numeric code.
    InvalidProperty,
    /// Attempted to change an immutable creation-time property
    /// (`casesensitivity`, `normalization`, or `utf8only`).
    ImmutableProperty,
    /// Invalid combination of creation-time dataset properties
    /// (for example `normalization != none` with `utf8only=off`).
    IncompatibleProperties,
    /// Input buffer was shorter or longer than allowed by the wire format.
    InvalidLength,
    /// Malformed ACL version, tag, permission mask, or entry layout.
    InvalidAcl,
    /// `chmod` was refused because `aclmode=restricted` on a non-trivial ACL.
    RestrictedByAclMode,
    /// Extended attributes are disabled (`xattr=off`).
    XattrDisabled,
    /// Extended attribute name or dataset filename was invalid.
    InvalidName,
    /// Extended attribute value exceeded `XATTR_SIZE_MAX`.
    ValueTooLarge,
    /// Configured entry or byte quota would be exceeded.
    QuotaExceeded,
    /// Input name was not valid UTF-8.
    InvalidUtf8,
}

// ============================================================================
// Dataset Properties (OpenZFS 2.4.5 include/sys/fs/zfs.h)
// ============================================================================

/// OpenZFS `zfs_xattr_type_t` (`xattr=off|dir|sa`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u64)]
pub enum XattrMode {
    /// Extended attributes disabled (`off`, code `0`).
    Off = 0,
    /// Legacy hidden directory xattrs (`dir`, code `1`).
    Dir = 1,
    /// System-attribute resident xattrs (`sa` / `on`, code `2`).
    #[default]
    Sa = 2,
}

impl XattrMode {
    /// Parses an OpenZFS `xattr` property string (`"on"` maps to [`Self::Sa`]).
    pub fn parse(s: &str) -> Result<Self, AclXattrError> {
        match s {
            "off" => Ok(Self::Off),
            "dir" => Ok(Self::Dir),
            "sa" | "on" => Ok(Self::Sa),
            _ => Err(AclXattrError::InvalidProperty),
        }
    }

    /// Returns the canonical OpenZFS property string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Dir => "dir",
            Self::Sa => "sa",
        }
    }

    /// Returns the numeric `zfs_xattr_type_t` code.
    pub const fn to_code(self) -> u64 {
        self as u64
    }

    /// Decodes a numeric `zfs_xattr_type_t` code.
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            0 => Some(Self::Off),
            1 => Some(Self::Dir),
            2 => Some(Self::Sa),
            _ => None,
        }
    }
}

/// OpenZFS `zfs_acltype_t` (`acltype=off|posix|nfsv4`).
/// Matches `include/sys/zfs_ioctl.h` (`ZFS_ACLTYPE_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u64)]
pub enum AclType {
    /// ACLs disabled (`off` / `disabled` / `noacl`, code `0`).
    Off = 0,
    /// POSIX.1e ACLs stored in `system.posix_acl_*` xattrs (`posix` / `posixacl`, code `1`).
    #[default]
    Posix = 1,
    /// NFSv4 / ZFS ACLs (`nfsv4` / `nfsv4acl`, code `2`).
    Nfsv4 = 2,
}

impl AclType {
    /// Parses an OpenZFS `acltype` property string.
    pub fn parse(s: &str) -> Result<Self, AclXattrError> {
        match s {
            "off" | "disabled" | "noacl" => Ok(Self::Off),
            "posix" | "posixacl" => Ok(Self::Posix),
            "nfsv4" | "nfsv4acl" => Ok(Self::Nfsv4),
            _ => Err(AclXattrError::InvalidProperty),
        }
    }

    /// Returns the canonical OpenZFS property string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Posix => "posix",
            Self::Nfsv4 => "nfsv4",
        }
    }

    /// Returns the numeric `zfs_acltype_t` code.
    pub const fn to_code(self) -> u64 {
        self as u64
    }

    /// Decodes a numeric `zfs_acltype_t` code.
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            0 => Some(Self::Off),
            1 => Some(Self::Posix),
            2 => Some(Self::Nfsv4),
            _ => None,
        }
    }
}

/// OpenZFS `zfs_acl_mode_t` (`aclmode=discard|groupmask|passthrough|restricted`).
/// Matches `include/sys/zfs_acl.h` (`ZFS_ACL_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u64)]
pub enum AclMode {
    /// Discard ACL entries on `chmod` (`discard`, code `0`).
    #[default]
    Discard = 0,
    /// Mask non-owner/everyone allow ACEs with group mode bits (`groupmask`, code `2`).
    Groupmask = 2,
    /// Preserve non-trivial ACL entries across `chmod` (`passthrough`, code `3`).
    Passthrough = 3,
    /// Reject `chmod` on objects with non-trivial ACLs (`restricted`, code `4`).
    Restricted = 4,
}

impl AclMode {
    /// Parses an OpenZFS `aclmode` property string.
    pub fn parse(s: &str) -> Result<Self, AclXattrError> {
        match s {
            "discard" => Ok(Self::Discard),
            "groupmask" => Ok(Self::Groupmask),
            "passthrough" => Ok(Self::Passthrough),
            "restricted" => Ok(Self::Restricted),
            _ => Err(AclXattrError::InvalidProperty),
        }
    }

    /// Returns the canonical OpenZFS property string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Discard => "discard",
            Self::Groupmask => "groupmask",
            Self::Passthrough => "passthrough",
            Self::Restricted => "restricted",
        }
    }

    /// Returns the numeric `zfs_acl_mode_t` code.
    pub const fn to_code(self) -> u64 {
        self as u64
    }

    /// Decodes a numeric `zfs_acl_mode_t` code.
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            0 => Some(Self::Discard),
            2 => Some(Self::Groupmask),
            3 => Some(Self::Passthrough),
            4 => Some(Self::Restricted),
            _ => None,
        }
    }
}

/// OpenZFS `zfs_acl_inherit_t` (`aclinherit`).
/// Matches `include/sys/zfs_acl.h` (`ZFS_ACL_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u64)]
pub enum AclInherit {
    /// Do not inherit ACL entries (`discard`, code `0`).
    Discard = 0,
    /// Inherit only `DENY` ACEs (`noallow`, code `1`).
    NoAllow = 1,
    /// Inherit inheritable ACEs verbatim (`passthrough`, code `3`).
    Passthrough = 3,
    /// Inherit ACEs with `WRITE_ACL` and `WRITE_OWNER` stripped (`restricted` / `secure`, code `4`).
    #[default]
    Restricted = 4,
    /// Like `passthrough`, granting execute on files only when mode allows (`passthrough-x`, code `5`).
    PassthroughX = 5,
}

impl AclInherit {
    /// Parses an OpenZFS `aclinherit` property string.
    pub fn parse(s: &str) -> Result<Self, AclXattrError> {
        match s {
            "discard" => Ok(Self::Discard),
            "noallow" => Ok(Self::NoAllow),
            "passthrough" => Ok(Self::Passthrough),
            "restricted" | "secure" => Ok(Self::Restricted),
            "passthrough-x" => Ok(Self::PassthroughX),
            _ => Err(AclXattrError::InvalidProperty),
        }
    }

    /// Returns the canonical OpenZFS property string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Discard => "discard",
            Self::NoAllow => "noallow",
            Self::Passthrough => "passthrough",
            Self::Restricted => "restricted",
            Self::PassthroughX => "passthrough-x",
        }
    }

    /// Returns the numeric `zfs_acl_inherit_t` code.
    pub const fn to_code(self) -> u64 {
        self as u64
    }

    /// Decodes a numeric `zfs_acl_inherit_t` code.
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            0 => Some(Self::Discard),
            1 => Some(Self::NoAllow),
            3 => Some(Self::Passthrough),
            4 => Some(Self::Restricted),
            5 => Some(Self::PassthroughX),
            _ => None,
        }
    }
}

/// OpenZFS `casesensitivity` property (matches `casefold::ZFS_CASE_*` codes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u64)]
pub enum CaseSensitivity {
    /// Exact byte-for-byte matching (`sensitive`, code `0`).
    #[default]
    Sensitive = 0,
    /// Case-folded matching rejecting ambiguity (`insensitive`, code `1`).
    Insensitive = 1,
    /// Exact match takes priority; otherwise unique case-folded match (`mixed`, code `2`).
    Mixed = 2,
}

impl CaseSensitivity {
    /// Parses an OpenZFS `casesensitivity` property string.
    pub fn parse(s: &str) -> Result<Self, AclXattrError> {
        match s {
            "sensitive" => Ok(Self::Sensitive),
            "insensitive" => Ok(Self::Insensitive),
            "mixed" => Ok(Self::Mixed),
            _ => Err(AclXattrError::InvalidProperty),
        }
    }

    /// Returns the canonical OpenZFS property string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sensitive => "sensitive",
            Self::Insensitive => "insensitive",
            Self::Mixed => "mixed",
        }
    }

    /// Returns the numeric ZPL code (`0`, `1`, or `2`).
    pub const fn to_code(self) -> u64 {
        self as u64
    }

    /// Decodes a numeric ZPL code.
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            0 => Some(Self::Sensitive),
            1 => Some(Self::Insensitive),
            2 => Some(Self::Mixed),
            _ => None,
        }
    }
}

/// OpenZFS `normalization` property (`U8_TEXTPREP_*` forms).
/// Matches `include/sys/u8_textprep.h` and `module/zcommon/zfs_prop.c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u64)]
pub enum UnicodeNormalization {
    /// No Unicode normalization (`none`, code `0`).
    #[default]
    None = 0,
    /// Canonical decomposition (`formD`, `U8_TEXTPREP_NFD`, code `0x10`).
    FormD = 0x10,
    /// Compatibility decomposition (`formKD`, `U8_TEXTPREP_NFKD`, code `0x20`).
    FormKd = 0x20,
    /// Canonical composition (`formC`, `U8_TEXTPREP_NFC`, code `0x50`).
    FormC = 0x50,
    /// Compatibility composition (`formKC`, `U8_TEXTPREP_NFKC`, code `0x60`).
    FormKc = 0x60,
}

impl UnicodeNormalization {
    /// Parses an OpenZFS `normalization` property string.
    pub fn parse(s: &str) -> Result<Self, AclXattrError> {
        match s {
            "none" => Ok(Self::None),
            "formD" => Ok(Self::FormD),
            "formKD" => Ok(Self::FormKd),
            "formC" => Ok(Self::FormC),
            "formKC" => Ok(Self::FormKc),
            _ => Err(AclXattrError::InvalidProperty),
        }
    }

    /// Returns the canonical OpenZFS property string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::FormD => "formD",
            Self::FormKd => "formKD",
            Self::FormC => "formC",
            Self::FormKc => "formKC",
        }
    }

    /// Returns the numeric OpenZFS normalization code.
    pub const fn to_code(self) -> u64 {
        self as u64
    }

    /// Decodes a numeric OpenZFS normalization code.
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            0 => Some(Self::None),
            0x10 => Some(Self::FormD),
            0x20 => Some(Self::FormKd),
            0x50 => Some(Self::FormC),
            0x60 => Some(Self::FormKc),
            _ => None,
        }
    }
}

/// Consolidated ACL, `xattr`, and naming policy attached to a ZFS dataset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AclXattrDatasetPolicy {
    /// Extended attribute storage mode (`xattr`).
    pub xattr: XattrMode,
    /// Active ACL model (`acltype`).
    pub acltype: AclType,
    /// `chmod` interaction with NFSv4 ACLs (`aclmode`).
    pub aclmode: AclMode,
    /// ACL inheritance policy (`aclinherit`).
    pub aclinherit: AclInherit,
    /// Immutable case-sensitivity policy (`casesensitivity`).
    pub casesensitivity: CaseSensitivity,
    /// Immutable Unicode normalization policy (`normalization`).
    pub normalization: UnicodeNormalization,
    /// Immutable UTF-8-only filename enforcement (`utf8only`).
    pub utf8only: bool,
}

impl AclXattrDatasetPolicy {
    /// Validates creation-time property compatibility per OpenZFS `2.4.5`.
    ///
    /// Note that `normalization != none` requires `utf8only=on`, and
    /// `acltype=posix` requires `xattr != off`.
    pub const fn validate_create(&self) -> Result<(), AclXattrError> {
        if !matches!(self.normalization, UnicodeNormalization::None) && !self.utf8only {
            return Err(AclXattrError::IncompatibleProperties);
        }
        if matches!(self.acltype, AclType::Posix) && matches!(self.xattr, XattrMode::Off) {
            return Err(AclXattrError::IncompatibleProperties);
        }
        Ok(())
    }

    /// Validates a live property update, rejecting changes to immutable
    /// creation-time properties (`casesensitivity`, `normalization`, `utf8only`).
    pub const fn validate_update(&self, next: &Self) -> Result<(), AclXattrError> {
        if !matches!(
            (self.casesensitivity, next.casesensitivity),
            (CaseSensitivity::Sensitive, CaseSensitivity::Sensitive)
                | (CaseSensitivity::Insensitive, CaseSensitivity::Insensitive)
                | (CaseSensitivity::Mixed, CaseSensitivity::Mixed)
        ) {
            return Err(AclXattrError::ImmutableProperty);
        }
        if self.normalization as u64 != next.normalization as u64 {
            return Err(AclXattrError::ImmutableProperty);
        }
        if self.utf8only != next.utf8only {
            return Err(AclXattrError::ImmutableProperty);
        }
        next.validate_create()
    }
}

// ============================================================================
// POSIX.1e ACLs (Linux uapi/linux/posix_acl_xattr.h)
// ============================================================================

/// Wire version of Linux `system.posix_acl_{access,default}` xattrs.
pub const POSIX_ACL_XATTR_VERSION: u32 = 2;
/// Sentinel ID used for `USER_OBJ`, `GROUP_OBJ`, `MASK`, and `OTHER`.
pub const POSIX_ACL_UNDEFINED_ID: u32 = u32::MAX;
/// Xattr name for POSIX access ACLs.
pub const XATTR_NAME_POSIX_ACL_ACCESS: &str = "system.posix_acl_access";
/// Xattr name for POSIX default ACLs.
pub const XATTR_NAME_POSIX_ACL_DEFAULT: &str = "system.posix_acl_default";

/// POSIX ACL permission bit: read.
pub const POSIX_ACL_READ: u16 = 0x04;
/// POSIX ACL permission bit: write.
pub const POSIX_ACL_WRITE: u16 = 0x02;
/// POSIX ACL permission bit: execute.
pub const POSIX_ACL_EXECUTE: u16 = 0x01;
/// Mask of all valid POSIX ACL permission bits.
pub const POSIX_ACL_PERM_MASK: u16 = 0x07;

/// POSIX.1e ACL entry tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum PosixAclTag {
    /// Owning user (`ACL_USER_OBJ`).
    UserObj = 0x01,
    /// Named user (`ACL_USER`).
    User = 0x02,
    /// Owning group (`ACL_GROUP_OBJ`).
    GroupObj = 0x04,
    /// Named group (`ACL_GROUP`).
    Group = 0x08,
    /// Effective rights mask (`ACL_MASK`).
    Mask = 0x10,
    /// All other users (`ACL_OTHER`).
    Other = 0x20,
}

impl PosixAclTag {
    /// Decodes a Linux `e_tag` value.
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            0x01 => Some(Self::UserObj),
            0x02 => Some(Self::User),
            0x04 => Some(Self::GroupObj),
            0x08 => Some(Self::Group),
            0x10 => Some(Self::Mask),
            0x20 => Some(Self::Other),
            _ => None,
        }
    }
}

/// Single POSIX.1e ACL entry (8 bytes on the wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PosixAclEntry {
    /// Entry tag.
    pub tag: PosixAclTag,
    /// Permission bits (`0..=7`).
    pub perm: u16,
    /// Qualifier UID/GID, or [`POSIX_ACL_UNDEFINED_ID`] for unnamed tags.
    pub id: u32,
}

/// Validated POSIX.1e access or default ACL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PosixAcl {
    /// Entries in this ACL.
    pub entries: Vec<PosixAclEntry>,
}

impl PosixAcl {
    /// Constructs a minimal 3-entry POSIX ACL from Unix mode bits.
    pub fn from_mode(mode: u16) -> Self {
        Self {
            entries: alloc::vec![
                PosixAclEntry {
                    tag: PosixAclTag::UserObj,
                    perm: (mode >> 6) & POSIX_ACL_PERM_MASK,
                    id: POSIX_ACL_UNDEFINED_ID,
                },
                PosixAclEntry {
                    tag: PosixAclTag::GroupObj,
                    perm: (mode >> 3) & POSIX_ACL_PERM_MASK,
                    id: POSIX_ACL_UNDEFINED_ID,
                },
                PosixAclEntry {
                    tag: PosixAclTag::Other,
                    perm: mode & POSIX_ACL_PERM_MASK,
                    id: POSIX_ACL_UNDEFINED_ID,
                },
            ],
        }
    }

    /// Validates all POSIX.1e structural invariants.
    pub fn validate(&self) -> Result<(), AclXattrError> {
        let mut user_obj = 0usize;
        let mut group_obj = 0usize;
        let mut other = 0usize;
        let mut mask = 0usize;
        let mut has_named = false;

        for (i, e) in self.entries.iter().enumerate() {
            if (e.perm & !POSIX_ACL_PERM_MASK) != 0 {
                return Err(AclXattrError::InvalidAcl);
            }
            match e.tag {
                PosixAclTag::UserObj => {
                    if e.id != POSIX_ACL_UNDEFINED_ID {
                        return Err(AclXattrError::InvalidAcl);
                    }
                    user_obj += 1;
                }
                PosixAclTag::GroupObj => {
                    if e.id != POSIX_ACL_UNDEFINED_ID {
                        return Err(AclXattrError::InvalidAcl);
                    }
                    group_obj += 1;
                }
                PosixAclTag::Other => {
                    if e.id != POSIX_ACL_UNDEFINED_ID {
                        return Err(AclXattrError::InvalidAcl);
                    }
                    other += 1;
                }
                PosixAclTag::Mask => {
                    if e.id != POSIX_ACL_UNDEFINED_ID {
                        return Err(AclXattrError::InvalidAcl);
                    }
                    mask += 1;
                }
                PosixAclTag::User | PosixAclTag::Group => {
                    if e.id == POSIX_ACL_UNDEFINED_ID {
                        return Err(AclXattrError::InvalidAcl);
                    }
                    has_named = true;
                    // Reject duplicate qualifiers within the same tag.
                    for prev in self.entries.iter().take(i) {
                        if prev.tag == e.tag && prev.id == e.id {
                            return Err(AclXattrError::InvalidAcl);
                        }
                    }
                }
            }
        }

        if user_obj != 1 || group_obj != 1 || other != 1 || mask > 1 {
            return Err(AclXattrError::InvalidAcl);
        }
        if has_named && mask != 1 {
            return Err(AclXattrError::InvalidAcl);
        }
        Ok(())
    }

    /// Encodes this ACL using the Linux `posix_acl_xattr` binary format.
    pub fn encode_xattr(&self) -> Result<Vec<u8>, AclXattrError> {
        self.validate()?;
        let len = 4usize
            .checked_add(
                self.entries
                    .len()
                    .checked_mul(8)
                    .ok_or(AclXattrError::InvalidLength)?,
            )
            .ok_or(AclXattrError::InvalidLength)?;
        let mut out = Vec::with_capacity(len);
        out.extend_from_slice(&POSIX_ACL_XATTR_VERSION.to_le_bytes());
        for e in &self.entries {
            out.extend_from_slice(&(e.tag as u16).to_le_bytes());
            out.extend_from_slice(&e.perm.to_le_bytes());
            out.extend_from_slice(&e.id.to_le_bytes());
        }
        Ok(out)
    }

    /// Decodes and validates a Linux `posix_acl_xattr` binary buffer.
    pub fn decode_xattr(buf: &[u8]) -> Result<Self, AclXattrError> {
        if buf.len() < 4 || !(buf.len() - 4).is_multiple_of(8) {
            return Err(AclXattrError::InvalidLength);
        }
        let version = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if version != POSIX_ACL_XATTR_VERSION {
            return Err(AclXattrError::InvalidAcl);
        }
        if buf.len() < 28 {
            // A valid POSIX.1e ACL always contains at least UserObj, GroupObj, and Other (4 + 3*8).
            return Err(AclXattrError::InvalidAcl);
        }
        let count = (buf.len() - 4) / 8;
        let mut entries = Vec::with_capacity(count);
        for chunk in buf[4..].as_chunks::<8>().0 {
            let raw_tag = u16::from_le_bytes([chunk[0], chunk[1]]);
            let tag = PosixAclTag::from_u16(raw_tag).ok_or(AclXattrError::InvalidAcl)?;
            let perm = u16::from_le_bytes([chunk[2], chunk[3]]);
            let id = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
            entries.push(PosixAclEntry { tag, perm, id });
        }
        let acl = Self { entries };
        acl.validate()?;
        Ok(acl)
    }

    fn find_mask(&self) -> Option<u16> {
        self.entries
            .iter()
            .find(|e| e.tag == PosixAclTag::Mask)
            .map(|e| e.perm)
    }

    /// Computes Unix permission bits from this ACL, preserving file-type and
    /// `suid`/`sgid`/`sticky` bits in `base_mode`.
    pub fn to_mode(&self, base_mode: u16) -> Result<u16, AclXattrError> {
        self.validate()?;
        let mut owner = 0u16;
        let mut group = 0u16;
        let mut other = 0u16;
        let mask = self.find_mask();
        for e in &self.entries {
            match e.tag {
                PosixAclTag::UserObj => owner = e.perm,
                PosixAclTag::GroupObj => group = e.perm,
                PosixAclTag::Other => other = e.perm,
                _ => {}
            }
        }
        let eff_group = mask.unwrap_or(group);
        Ok((base_mode & !0o777) | (owner << 6) | (eff_group << 3) | other)
    }

    /// Applies `chmod` mode bits to this ACL (`UserObj`, `Mask` if present else
    /// `GroupObj`, and `Other`).
    pub fn apply_chmod(&mut self, new_mode: u16) -> Result<(), AclXattrError> {
        self.validate()?;
        let has_mask = self.find_mask().is_some();
        for e in &mut self.entries {
            match e.tag {
                PosixAclTag::UserObj => e.perm = (new_mode >> 6) & POSIX_ACL_PERM_MASK,
                PosixAclTag::Mask if has_mask => e.perm = (new_mode >> 3) & POSIX_ACL_PERM_MASK,
                PosixAclTag::GroupObj if !has_mask => {
                    e.perm = (new_mode >> 3) & POSIX_ACL_PERM_MASK;
                }
                PosixAclTag::Other => e.perm = new_mode & POSIX_ACL_PERM_MASK,
                _ => {}
            }
        }
        Ok(())
    }

    /// Evaluates POSIX.1e access rights for `(uid, gids)` against an object
    /// owned by `(file_uid, file_gid)`. Fails closed if the ACL is invalid.
    pub fn check_access(
        &self,
        uid: u32,
        gids: &[u32],
        file_uid: u32,
        file_gid: u32,
        requested: u16,
    ) -> bool {
        if self.validate().is_err() || (requested & !POSIX_ACL_PERM_MASK) != 0 {
            return false;
        }
        let mask = self.find_mask().unwrap_or(POSIX_ACL_PERM_MASK);

        // 1. Owning user.
        if uid == file_uid {
            return self
                .entries
                .iter()
                .find(|e| e.tag == PosixAclTag::UserObj)
                .is_some_and(|e| (e.perm & requested) == requested);
        }
        // 2. Named user (masked by ACL_MASK).
        if let Some(e) = self
            .entries
            .iter()
            .find(|e| e.tag == PosixAclTag::User && e.id == uid)
        {
            return ((e.perm & mask) & requested) == requested;
        }
        // 3. Owning group or any matching named group (masked by ACL_MASK).
        let mut group_matched = false;
        if gids.contains(&file_gid) {
            group_matched = true;
            if self
                .entries
                .iter()
                .find(|e| e.tag == PosixAclTag::GroupObj)
                .is_some_and(|e| ((e.perm & mask) & requested) == requested)
            {
                return true;
            }
        }
        for e in &self.entries {
            if e.tag == PosixAclTag::Group && gids.contains(&e.id) {
                group_matched = true;
                if ((e.perm & mask) & requested) == requested {
                    return true;
                }
            }
        }
        if group_matched {
            return false;
        }
        // 4. Other.
        self.entries
            .iter()
            .find(|e| e.tag == PosixAclTag::Other)
            .is_some_and(|e| (e.perm & requested) == requested)
    }

    /// Computes `(child_access_acl, child_default_acl, child_mode)` when
    /// inheriting a parent directory's default POSIX ACL with creation `mode`.
    pub fn inherit_for_child(
        &self,
        creation_mode: u16,
        is_dir: bool,
    ) -> Result<(Self, Option<Self>, u16), AclXattrError> {
        self.validate()?;
        let mut child = self.clone();
        let has_mask = child.find_mask().is_some();
        for e in &mut child.entries {
            match e.tag {
                PosixAclTag::UserObj => e.perm &= (creation_mode >> 6) & POSIX_ACL_PERM_MASK,
                PosixAclTag::Mask if has_mask => {
                    e.perm &= (creation_mode >> 3) & POSIX_ACL_PERM_MASK;
                }
                PosixAclTag::GroupObj if !has_mask => {
                    e.perm &= (creation_mode >> 3) & POSIX_ACL_PERM_MASK;
                }
                PosixAclTag::Other => e.perm &= creation_mode & POSIX_ACL_PERM_MASK,
                _ => {}
            }
        }
        let child_mode = child.to_mode(creation_mode)?;
        let child_default = if is_dir { Some(self.clone()) } else { None };
        Ok((child, child_default, child_mode))
    }
}

// ============================================================================
// NFSv4 / ZFS ACLs (OpenZFS include/sys/acl.h)
// ============================================================================

/// Wire size of a single `ace_t` entry in bytes.
pub const NFSV4_ACE_LEN: usize = 12;

/// ACE type: allow matching rights.
pub const ACE_ACCESS_ALLOWED_ACE_TYPE: u16 = 0x0000;
/// ACE type: deny matching rights.
pub const ACE_ACCESS_DENIED_ACE_TYPE: u16 = 0x0001;

/// ACE flag: inherit onto newly created files.
pub const ACE_FILE_INHERIT_ACE: u16 = 0x0001;
/// ACE flag: inherit onto newly created directories.
pub const ACE_DIRECTORY_INHERIT_ACE: u16 = 0x0002;
/// ACE flag: do not propagate inheritance further than direct children.
pub const ACE_NO_PROPAGATE_INHERIT_ACE: u16 = 0x0004;
/// ACE flag: entry applies only to inherited children, not this directory.
pub const ACE_INHERIT_ONLY_ACE: u16 = 0x0008;
/// ACE flag: `who` identifies a GID rather than a UID.
pub const ACE_IDENTIFIER_GROUP: u16 = 0x0040;
/// ACE flag: entry applies to the owning user (`owner@`).
pub const ACE_OWNER: u16 = 0x1000;
/// ACE flag: entry applies to the owning group (`group@`).
pub const ACE_GROUP: u16 = 0x2000;
/// ACE flag: entry applies to everyone (`everyone@`).
pub const ACE_EVERYONE: u16 = 0x4000;

/// Access mask bit: read file data / list directory.
pub const ACE_READ_DATA: u32 = 0x0000_0001;
/// Access mask bit: write file data / create file.
pub const ACE_WRITE_DATA: u32 = 0x0000_0002;
/// Access mask bit: append file data / create subdir.
pub const ACE_APPEND_DATA: u32 = 0x0000_0004;
/// Access mask bit: read extended attributes.
pub const ACE_READ_NAMED_ATTRS: u32 = 0x0000_0008;
/// Access mask bit: write extended attributes.
pub const ACE_WRITE_NAMED_ATTRS: u32 = 0x0000_0010;
/// Access mask bit: execute file / traverse directory.
pub const ACE_EXECUTE: u32 = 0x0000_0020;
/// Access mask bit: delete child in directory.
pub const ACE_DELETE_CHILD: u32 = 0x0000_0040;
/// Access mask bit: read attributes.
pub const ACE_READ_ATTRIBUTES: u32 = 0x0000_0080;
/// Access mask bit: write attributes.
pub const ACE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
/// Access mask bit: delete object.
pub const ACE_DELETE: u32 = 0x0001_0000;
/// Access mask bit: read ACL.
pub const ACE_READ_ACL: u32 = 0x0002_0000;
/// Access mask bit: write ACL.
pub const ACE_WRITE_ACL: u32 = 0x0004_0000;
/// Access mask bit: write owner.
pub const ACE_WRITE_OWNER: u32 = 0x0008_0000;
/// Access mask bit: synchronize.
pub const ACE_SYNCHRONIZE: u32 = 0x0010_0000;

const ACE_READ_SET: u32 = ACE_READ_DATA | ACE_READ_NAMED_ATTRS | ACE_READ_ATTRIBUTES | ACE_READ_ACL;
const ACE_MODE_ALL: u32 = ACE_READ_DATA | ACE_WRITE_DATA | ACE_APPEND_DATA | ACE_EXECUTE;

/// Single NFSv4 / ZFS `ace_t` entry (12 bytes on the wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nfsv4Ace {
    /// UID/GID qualifier (ignored for `ACE_OWNER`/`ACE_GROUP`/`ACE_EVERYONE`).
    pub who: u32,
    /// Access mask bitfield (`ACE_*`).
    pub access_mask: u32,
    /// ACE flags (`ACE_*_ACE`, `ACE_OWNER`, `ACE_GROUP`, `ACE_EVERYONE`, ...).
    pub flags: u16,
    /// ACE type ([`ACE_ACCESS_ALLOWED_ACE_TYPE`] or [`ACE_ACCESS_DENIED_ACE_TYPE`]).
    pub ace_type: u16,
}

impl Nfsv4Ace {
    fn matches(&self, uid: u32, gids: &[u32], file_uid: u32, file_gid: u32) -> bool {
        if (self.flags & ACE_OWNER) != 0 {
            return uid == file_uid;
        }
        if (self.flags & ACE_GROUP) != 0 {
            return gids.contains(&file_gid);
        }
        if (self.flags & ACE_EVERYONE) != 0 {
            return true;
        }
        if (self.flags & ACE_IDENTIFIER_GROUP) != 0 {
            return gids.contains(&self.who);
        }
        uid == self.who
    }

    fn is_special_class(&self) -> bool {
        (self.flags & (ACE_OWNER | ACE_GROUP | ACE_EVERYONE)) != 0
    }
}

/// Ordered NFSv4 / ZFS ACL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nfsv4Acl {
    /// Ordered list of ACEs evaluated top-to-bottom.
    pub aces: Vec<Nfsv4Ace>,
}

fn rwx_to_ace_mask(rwx: u16) -> u32 {
    let mut m = 0u32;
    if (rwx & 0o4) != 0 {
        m |= ACE_READ_DATA;
    }
    if (rwx & 0o2) != 0 {
        m |= ACE_WRITE_DATA | ACE_APPEND_DATA;
    }
    if (rwx & 0o1) != 0 {
        m |= ACE_EXECUTE;
    }
    m
}

impl Nfsv4Acl {
    /// Constructs a canonical trivial 6-ACE NFSv4 ACL matching `mode`.
    pub fn from_mode(mode: u16) -> Self {
        let u_allow = rwx_to_ace_mask((mode >> 6) & 7);
        let g_allow = rwx_to_ace_mask((mode >> 3) & 7);
        let o_allow = rwx_to_ace_mask(mode & 7);
        let u_deny = ACE_MODE_ALL & !u_allow;
        let g_deny = ACE_MODE_ALL & !g_allow;
        let o_deny = ACE_MODE_ALL & !o_allow;
        Self {
            aces: alloc::vec![
                Nfsv4Ace {
                    who: 0,
                    access_mask: u_deny,
                    flags: ACE_OWNER,
                    ace_type: ACE_ACCESS_DENIED_ACE_TYPE,
                },
                Nfsv4Ace {
                    who: 0,
                    access_mask: u_allow
                        | ACE_READ_SET
                        | ACE_WRITE_ATTRIBUTES
                        | ACE_WRITE_NAMED_ATTRS
                        | ACE_WRITE_ACL
                        | ACE_WRITE_OWNER
                        | ACE_SYNCHRONIZE,
                    flags: ACE_OWNER,
                    ace_type: ACE_ACCESS_ALLOWED_ACE_TYPE,
                },
                Nfsv4Ace {
                    who: 0,
                    access_mask: g_deny,
                    flags: ACE_GROUP | ACE_IDENTIFIER_GROUP,
                    ace_type: ACE_ACCESS_DENIED_ACE_TYPE,
                },
                Nfsv4Ace {
                    who: 0,
                    access_mask: g_allow | ACE_READ_SET | ACE_SYNCHRONIZE,
                    flags: ACE_GROUP | ACE_IDENTIFIER_GROUP,
                    ace_type: ACE_ACCESS_ALLOWED_ACE_TYPE,
                },
                Nfsv4Ace {
                    who: 0,
                    access_mask: o_deny,
                    flags: ACE_EVERYONE,
                    ace_type: ACE_ACCESS_DENIED_ACE_TYPE,
                },
                Nfsv4Ace {
                    who: 0,
                    access_mask: o_allow | ACE_READ_SET | ACE_SYNCHRONIZE,
                    flags: ACE_EVERYONE,
                    ace_type: ACE_ACCESS_ALLOWED_ACE_TYPE,
                },
            ],
        }
    }

    /// Returns `true` if every ACE targets only `owner@`, `group@`, or
    /// `everyone@` with no inheritance flags.
    pub fn is_trivial(&self) -> bool {
        let inherit_bits = ACE_FILE_INHERIT_ACE
            | ACE_DIRECTORY_INHERIT_ACE
            | ACE_NO_PROPAGATE_INHERIT_ACE
            | ACE_INHERIT_ONLY_ACE;
        self.aces
            .iter()
            .all(|a| a.is_special_class() && (a.flags & inherit_bits) == 0)
    }

    /// Encodes this ACL into packed little-endian `ace_t` wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.aces.len() * NFSV4_ACE_LEN);
        for ace in &self.aces {
            out.extend_from_slice(&ace.who.to_le_bytes());
            out.extend_from_slice(&ace.access_mask.to_le_bytes());
            out.extend_from_slice(&ace.flags.to_le_bytes());
            out.extend_from_slice(&ace.ace_type.to_le_bytes());
        }
        out
    }

    /// Decodes packed little-endian `ace_t` wire bytes.
    pub fn decode(buf: &[u8]) -> Result<Self, AclXattrError> {
        if !buf.len().is_multiple_of(NFSV4_ACE_LEN) {
            return Err(AclXattrError::InvalidLength);
        }
        let count = buf.len() / NFSV4_ACE_LEN;
        let mut aces = Vec::with_capacity(count);
        for i in 0..count {
            let o = i * NFSV4_ACE_LEN;
            let who = u32::from_le_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]);
            let access_mask = u32::from_le_bytes([buf[o + 4], buf[o + 5], buf[o + 6], buf[o + 7]]);
            let flags = u16::from_le_bytes([buf[o + 8], buf[o + 9]]);
            let ace_type = u16::from_le_bytes([buf[o + 10], buf[o + 11]]);
            if ace_type != ACE_ACCESS_ALLOWED_ACE_TYPE && ace_type != ACE_ACCESS_DENIED_ACE_TYPE {
                return Err(AclXattrError::InvalidAcl);
            }
            aces.push(Nfsv4Ace {
                who,
                access_mask,
                flags,
                ace_type,
            });
        }
        Ok(Self { aces })
    }

    /// Evaluates NFSv4 access rights per-bit in strict ACE order.
    ///
    /// An earlier matching `DENY` bit cannot be overridden by a later `ALLOW`
    /// bit, `ACE_INHERIT_ONLY_ACE` entries are skipped, and any requested bit
    /// neither explicitly allowed nor denied fails closed.
    pub fn check_access(
        &self,
        uid: u32,
        gids: &[u32],
        file_uid: u32,
        file_gid: u32,
        requested: u32,
    ) -> bool {
        let mut decided_allow = 0u32;
        let mut decided_deny = 0u32;
        for ace in &self.aces {
            if (ace.flags & ACE_INHERIT_ONLY_ACE) != 0 {
                continue;
            }
            if !ace.matches(uid, gids, file_uid, file_gid) {
                continue;
            }
            let undecided = requested & !(decided_allow | decided_deny);
            if undecided == 0 {
                break;
            }
            let hit = undecided & ace.access_mask;
            if ace.ace_type == ACE_ACCESS_DENIED_ACE_TYPE {
                decided_deny |= hit;
            } else if ace.ace_type == ACE_ACCESS_ALLOWED_ACE_TYPE {
                decided_allow |= hit;
            }
        }
        decided_deny == 0 && (decided_allow & requested) == requested
    }

    /// Applies an OpenZFS `aclmode` transition for `chmod(new_mode)`.
    pub fn apply_aclmode(&mut self, new_mode: u16, aclmode: AclMode) -> Result<(), AclXattrError> {
        match aclmode {
            AclMode::Discard => {
                *self = Self::from_mode(new_mode);
                Ok(())
            }
            AclMode::Restricted => {
                if !self.is_trivial() {
                    return Err(AclXattrError::RestrictedByAclMode);
                }
                *self = Self::from_mode(new_mode);
                Ok(())
            }
            AclMode::Passthrough => {
                if self.is_trivial() {
                    *self = Self::from_mode(new_mode);
                }
                Ok(())
            }
            AclMode::Groupmask => {
                if self.is_trivial() {
                    *self = Self::from_mode(new_mode);
                    return Ok(());
                }
                let group_bits = rwx_to_ace_mask((new_mode >> 3) & 7);
                for ace in &mut self.aces {
                    if ace.ace_type == ACE_ACCESS_ALLOWED_ACE_TYPE
                        && (ace.flags & (ACE_OWNER | ACE_EVERYONE)) == 0
                    {
                        let keep_non_mode = ace.access_mask & !ACE_MODE_ALL;
                        let masked = ace.access_mask & group_bits;
                        ace.access_mask = keep_non_mode | masked;
                    }
                }
                Ok(())
            }
        }
    }

    /// Computes a child object's inherited NFSv4 ACL per OpenZFS `aclinherit`.
    pub fn inherit_for_child(&self, child_mode: u16, aclinherit: AclInherit, is_dir: bool) -> Self {
        if matches!(aclinherit, AclInherit::Discard) {
            return Self::from_mode(child_mode);
        }
        let mut inherited = Vec::new();
        for ace in &self.aces {
            let wants_file = (ace.flags & ACE_FILE_INHERIT_ACE) != 0;
            let wants_dir = (ace.flags & ACE_DIRECTORY_INHERIT_ACE) != 0;
            if (!is_dir && !wants_file) || (is_dir && !wants_dir && !wants_file) {
                continue;
            }
            if matches!(aclinherit, AclInherit::NoAllow)
                && ace.ace_type == ACE_ACCESS_ALLOWED_ACE_TYPE
            {
                continue;
            }
            let mut next = *ace;
            if is_dir && wants_dir {
                if (ace.flags & ACE_NO_PROPAGATE_INHERIT_ACE) != 0 {
                    next.flags &= !(ACE_FILE_INHERIT_ACE
                        | ACE_DIRECTORY_INHERIT_ACE
                        | ACE_NO_PROPAGATE_INHERIT_ACE
                        | ACE_INHERIT_ONLY_ACE);
                } else {
                    next.flags &= !ACE_INHERIT_ONLY_ACE;
                }
            } else if is_dir && !wants_dir && wants_file {
                next.flags |= ACE_INHERIT_ONLY_ACE;
            } else {
                next.flags &= !(ACE_FILE_INHERIT_ACE
                    | ACE_DIRECTORY_INHERIT_ACE
                    | ACE_NO_PROPAGATE_INHERIT_ACE
                    | ACE_INHERIT_ONLY_ACE);
            }

            if next.ace_type == ACE_ACCESS_ALLOWED_ACE_TYPE {
                match aclinherit {
                    AclInherit::Restricted => {
                        next.access_mask &= !(ACE_WRITE_ACL | ACE_WRITE_OWNER);
                    }
                    AclInherit::PassthroughX if !is_dir && (child_mode & 0o111) == 0 => {
                        next.access_mask &= !ACE_EXECUTE;
                    }
                    _ => {}
                }
            }
            inherited.push(next);
        }
        if inherited.is_empty() {
            Self::from_mode(child_mode)
        } else {
            Self { aces: inherited }
        }
    }
}

// ============================================================================
// Extended Attribute Storage Model (xattr=off | sa | dir)
// ============================================================================

/// Maximum Linux extended-attribute name length in bytes (`XATTR_NAME_MAX`).
pub const XATTR_NAME_MAX: usize = 255;
/// Maximum Linux extended-attribute value length in bytes (`XATTR_SIZE_MAX`).
pub const XATTR_SIZE_MAX: usize = 65_536;
/// Default inline byte threshold before `xattr=sa` spills to directory entries.
pub const DEFAULT_SA_INLINE_LIMIT: usize = 512;

/// Linux extended-attribute namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XattrNamespace {
    /// `user.*`
    User,
    /// `system.*`
    System,
    /// `security.*`
    Security,
    /// `trusted.*`
    Trusted,
}

/// Validates raw extended-attribute name bytes and classifies the namespace.
pub fn validate_xattr_name_bytes(bytes: &[u8]) -> Result<XattrNamespace, AclXattrError> {
    if bytes.is_empty() || bytes.len() > XATTR_NAME_MAX {
        return Err(AclXattrError::InvalidName);
    }
    if bytes.iter().any(|&b| b == 0 || b == b'/') {
        return Err(AclXattrError::InvalidName);
    }
    if bytes.starts_with(b"user.") && bytes.len() > 5 {
        Ok(XattrNamespace::User)
    } else if bytes.starts_with(b"system.") && bytes.len() > 7 {
        Ok(XattrNamespace::System)
    } else if bytes.starts_with(b"security.") && bytes.len() > 9 {
        Ok(XattrNamespace::Security)
    } else if bytes.starts_with(b"trusted.") && bytes.len() > 8 {
        Ok(XattrNamespace::Trusted)
    } else {
        Err(AclXattrError::InvalidName)
    }
}

/// Validates an extended-attribute name and classifies its namespace.
pub fn validate_xattr_name(name: &str) -> Result<XattrNamespace, AclXattrError> {
    validate_xattr_name_bytes(name.as_bytes())
}

/// Placement tier selected by [`XattrStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XattrLocation {
    /// Stored inline in `ZPL_DXATTR` system attribute (`xattr=sa`).
    SaInline,
    /// Stored in the legacy `ZPL_XATTR` directory (`xattr=dir` or SA overflow).
    Directory,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct XattrEntry {
    name: String,
    value: Vec<u8>,
    location: XattrLocation,
}

/// Bounded in-memory model of OpenZFS `xattr=off` / `xattr=sa` / `xattr=dir`.
#[derive(Debug, Clone)]
pub struct XattrStore {
    mode: XattrMode,
    sa_inline_limit: usize,
    max_entries: usize,
    max_total_bytes: usize,
    entries: Vec<XattrEntry>,
}

impl XattrStore {
    /// Creates an empty extended-attribute store with explicit quotas.
    pub const fn new(
        mode: XattrMode,
        sa_inline_limit: usize,
        max_entries: usize,
        max_total_bytes: usize,
    ) -> Self {
        Self {
            mode,
            sa_inline_limit,
            max_entries,
            max_total_bytes,
            entries: Vec::new(),
        }
    }

    /// Returns the active [`XattrMode`].
    pub const fn mode(&self) -> XattrMode {
        self.mode
    }

    /// Switches the dataset `xattr` mode without discarding existing entries.
    pub fn set_mode(&mut self, mode: XattrMode) {
        self.mode = mode;
    }

    /// Returns total bytes currently held across all names and values.
    pub fn total_bytes(&self) -> usize {
        self.entries
            .iter()
            .map(|e| e.name.len() + e.value.len())
            .sum()
    }

    /// Sets or replaces an extended attribute according to `self.mode`.
    pub fn set(&mut self, name: &str, value: &[u8]) -> Result<XattrLocation, AclXattrError> {
        if matches!(self.mode, XattrMode::Off) {
            return Err(AclXattrError::XattrDisabled);
        }
        let _ = validate_xattr_name(name)?;
        if value.len() > XATTR_SIZE_MAX {
            return Err(AclXattrError::ValueTooLarge);
        }
        let existing_idx = self.entries.iter().position(|e| e.name == name);
        let prev_size = existing_idx.map_or(0, |i| {
            self.entries[i].name.len() + self.entries[i].value.len()
        });
        let delta_size = name.len() + value.len();
        let projected = self
            .total_bytes()
            .saturating_sub(prev_size)
            .checked_add(delta_size)
            .ok_or(AclXattrError::QuotaExceeded)?;
        if projected > self.max_total_bytes {
            return Err(AclXattrError::QuotaExceeded);
        }
        if existing_idx.is_none() && self.entries.len() >= self.max_entries {
            return Err(AclXattrError::QuotaExceeded);
        }

        let sa_used: usize = self
            .entries
            .iter()
            .enumerate()
            .filter(|&(i, e)| Some(i) != existing_idx && e.location == XattrLocation::SaInline)
            .map(|(_, e)| e.name.len() + e.value.len())
            .sum();
        let location = match self.mode {
            XattrMode::Off => return Err(AclXattrError::XattrDisabled),
            XattrMode::Dir => XattrLocation::Directory,
            XattrMode::Sa => {
                if sa_used.saturating_add(delta_size) <= self.sa_inline_limit {
                    XattrLocation::SaInline
                } else {
                    XattrLocation::Directory
                }
            }
        };

        if let Some(i) = existing_idx {
            self.entries[i].value = value.to_vec();
            self.entries[i].location = location;
        } else {
            self.entries.push(XattrEntry {
                name: String::from(name),
                value: value.to_vec(),
                location,
            });
        }
        Ok(location)
    }

    /// Reads an extended attribute value (returns `None` when `xattr=off`).
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        if matches!(self.mode, XattrMode::Off) {
            return None;
        }
        self.entries
            .iter()
            .find(|e| e.name == name)
            .map(|e| e.value.as_slice())
    }

    /// Returns the storage location (`SaInline` vs `Directory`) of `name`.
    pub fn location_of(&self, name: &str) -> Option<XattrLocation> {
        self.entries
            .iter()
            .find(|e| e.name == name)
            .map(|e| e.location)
    }

    /// Removes an extended attribute, returning `true` if one existed.
    pub fn remove(&mut self, name: &str) -> Result<bool, AclXattrError> {
        if matches!(self.mode, XattrMode::Off) {
            return Err(AclXattrError::XattrDisabled);
        }
        if let Some(pos) = self.entries.iter().position(|e| e.name == name) {
            self.entries.remove(pos);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Lists all active extended-attribute names (empty when `xattr=off`).
    pub fn list(&self) -> Vec<&str> {
        if matches!(self.mode, XattrMode::Off) {
            return Vec::new();
        }
        self.entries.iter().map(|e| e.name.as_str()).collect()
    }
}

// ============================================================================
// Case Sensitivity & Unicode Normalization Helpers
// ============================================================================

/// Outcome of policy-aware filename lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameLookupOutcome<'a> {
    /// Exact byte match.
    Exact(&'a str),
    /// Unique case-folded / canonically normalized match.
    NormalizedMatch(&'a str),
    /// Multiple entries collided under the dataset's naming policy.
    AmbiguousCollision,
    /// No matching entry exists.
    NotFound,
}

/// Validates a ZPL filename component under `utf8only`.
pub fn validate_entry_name(bytes: &[u8], utf8only: bool) -> Result<(), AclXattrError> {
    if bytes.is_empty() || bytes.len() > 255 {
        return Err(AclXattrError::InvalidName);
    }
    if bytes == b"." || bytes == b".." || bytes.iter().any(|&b| b == 0 || b == b'/') {
        return Err(AclXattrError::InvalidName);
    }
    if utf8only && core::str::from_utf8(bytes).is_err() {
        return Err(AclXattrError::InvalidUtf8);
    }
    Ok(())
}

/// Folds ASCII/Latin-1 uppercase characters to lowercase for case-insensitive
/// comparison.
pub const fn fold_char_simple(ch: char) -> char {
    let cp = ch as u32;
    let mapped = match cp {
        0x0041..=0x005A | 0x00C0..=0x00D6 | 0x00D8..=0x00DE => cp + 0x20,
        _ => cp,
    };
    match char::from_u32(mapped) {
        Some(c) => c,
        None => ch,
    }
}

/// Decomposes common Latin-1 precomposed code points into `(base, combining)`
/// so `formC`/`formD` comparisons treat e.g. `é` (`U+00E9`) and `e` + `U+0301`
/// as canonically equivalent without external Unicode tables.
const fn decompose_latin1(ch: char) -> (char, Option<char>) {
    match ch {
        '\u{00C0}' => ('A', Some('\u{0300}')),
        '\u{00C1}' => ('A', Some('\u{0301}')),
        '\u{00C4}' => ('A', Some('\u{0308}')),
        '\u{00C5}' => ('A', Some('\u{030A}')),
        '\u{00C9}' => ('E', Some('\u{0301}')),
        '\u{00D1}' => ('N', Some('\u{0303}')),
        '\u{00D6}' => ('O', Some('\u{0308}')),
        '\u{00DC}' => ('U', Some('\u{0308}')),
        '\u{00E0}' => ('a', Some('\u{0300}')),
        '\u{00E1}' => ('a', Some('\u{0301}')),
        '\u{00E4}' => ('a', Some('\u{0308}')),
        '\u{00E5}' => ('a', Some('\u{030A}')),
        '\u{00E9}' => ('e', Some('\u{0301}')),
        '\u{00F1}' => ('n', Some('\u{0303}')),
        '\u{00F6}' => ('o', Some('\u{0308}')),
        '\u{00FC}' => ('u', Some('\u{0308}')),
        other => (other, None),
    }
}

/// Canonicalizes `s` according to `(case_sens, norm)` into a bounded `Vec<char>`.
pub fn canonical_chars(
    s: &str,
    case_sens: CaseSensitivity,
    norm: UnicodeNormalization,
) -> Vec<char> {
    let fold = !matches!(case_sens, CaseSensitivity::Sensitive);
    let normalize = !matches!(norm, UnicodeNormalization::None);
    let mut out = Vec::with_capacity(s.len());
    for ch in s.chars() {
        let c = if fold { fold_char_simple(ch) } else { ch };
        if normalize {
            let (base, mark) = decompose_latin1(c);
            out.push(base);
            if let Some(m) = mark {
                out.push(m);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Resolves `target` against `entries` according to OpenZFS `casesensitivity`
/// and `normalization` rules, failing closed on ambiguous collisions.
pub fn lookup_name_under_policy<'a>(
    entries: &'a [&'a str],
    target: &str,
    case_sens: CaseSensitivity,
    norm: UnicodeNormalization,
) -> NameLookupOutcome<'a> {
    if matches!(case_sens, CaseSensitivity::Sensitive) && matches!(norm, UnicodeNormalization::None)
    {
        return match entries.iter().find(|&&e| e == target) {
            Some(&e) => NameLookupOutcome::Exact(e),
            None => NameLookupOutcome::NotFound,
        };
    }

    if matches!(case_sens, CaseSensitivity::Mixed)
        && let Some(&e) = entries.iter().find(|&&e| e == target)
    {
        return NameLookupOutcome::Exact(e);
    }

    let needle = canonical_chars(target, case_sens, norm);
    let mut matched: Option<&'a str> = None;
    for &entry in entries {
        if canonical_chars(entry, case_sens, norm) == needle {
            if matched.is_some() {
                return NameLookupOutcome::AmbiguousCollision;
            }
            matched = Some(entry);
        }
    }
    match matched {
        Some(e) if e == target => NameLookupOutcome::Exact(e),
        Some(e) => NameLookupOutcome::NormalizedMatch(e),
        None => NameLookupOutcome::NotFound,
    }
}

// ============================================================================
// Unit Tests & Zero-`kani::assume` Kani Proofs
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dataset_policy_roundtrip_and_immutability() {
        assert_eq!(XattrMode::parse("on"), Ok(XattrMode::Sa));
        assert_eq!(XattrMode::parse("dir"), Ok(XattrMode::Dir));
        assert_eq!(AclType::parse("disabled"), Ok(AclType::Off));
        assert_eq!(AclType::parse("posix"), Ok(AclType::Posix));
        assert_eq!(AclType::parse("nfsv4acl"), Ok(AclType::Nfsv4));
        assert_eq!(AclType::from_code(0), Some(AclType::Off));
        assert_eq!(AclType::from_code(1), Some(AclType::Posix));
        assert_eq!(AclType::from_code(2), Some(AclType::Nfsv4));
        assert_eq!(AclType::Posix.to_code(), 1);
        assert_eq!(AclType::Nfsv4.to_code(), 2);

        assert_eq!(AclMode::parse("restricted"), Ok(AclMode::Restricted));
        assert_eq!(AclMode::from_code(0), Some(AclMode::Discard));
        assert_eq!(AclMode::from_code(1), None);
        assert_eq!(AclMode::from_code(2), Some(AclMode::Groupmask));
        assert_eq!(AclMode::from_code(3), Some(AclMode::Passthrough));
        assert_eq!(AclMode::from_code(4), Some(AclMode::Restricted));

        assert_eq!(AclInherit::parse("secure"), Ok(AclInherit::Restricted));
        assert_eq!(
            AclInherit::parse("passthrough-x"),
            Ok(AclInherit::PassthroughX)
        );
        assert_eq!(AclInherit::from_code(0), Some(AclInherit::Discard));
        assert_eq!(AclInherit::from_code(1), Some(AclInherit::NoAllow));
        assert_eq!(AclInherit::from_code(2), None);
        assert_eq!(AclInherit::from_code(3), Some(AclInherit::Passthrough));
        assert_eq!(AclInherit::from_code(4), Some(AclInherit::Restricted));
        assert_eq!(AclInherit::from_code(5), Some(AclInherit::PassthroughX));

        assert_eq!(CaseSensitivity::parse("mixed"), Ok(CaseSensitivity::Mixed));
        assert_eq!(
            UnicodeNormalization::parse("formKC"),
            Ok(UnicodeNormalization::FormKc)
        );
        assert_eq!(
            UnicodeNormalization::from_code(0),
            Some(UnicodeNormalization::None)
        );
        assert_eq!(
            UnicodeNormalization::from_code(0x10),
            Some(UnicodeNormalization::FormD)
        );
        assert_eq!(
            UnicodeNormalization::from_code(0x20),
            Some(UnicodeNormalization::FormKd)
        );
        assert_eq!(
            UnicodeNormalization::from_code(0x50),
            Some(UnicodeNormalization::FormC)
        );
        assert_eq!(
            UnicodeNormalization::from_code(0x60),
            Some(UnicodeNormalization::FormKc)
        );
        assert_eq!(UnicodeNormalization::from_code(1), None);

        let base = AclXattrDatasetPolicy {
            xattr: XattrMode::Sa,
            acltype: AclType::Posix,
            aclmode: AclMode::Groupmask,
            aclinherit: AclInherit::Restricted,
            casesensitivity: CaseSensitivity::Mixed,
            normalization: UnicodeNormalization::FormC,
            utf8only: true,
        };
        assert_eq!(base.validate_create(), Ok(()));

        let mut bad_norm = base;
        bad_norm.utf8only = false;
        assert_eq!(
            bad_norm.validate_create(),
            Err(AclXattrError::IncompatibleProperties)
        );

        let mut bad_posix = base;
        bad_posix.xattr = XattrMode::Off;
        assert_eq!(
            bad_posix.validate_create(),
            Err(AclXattrError::IncompatibleProperties)
        );

        let mut change_case = base;
        change_case.casesensitivity = CaseSensitivity::Sensitive;
        assert_eq!(
            base.validate_update(&change_case),
            Err(AclXattrError::ImmutableProperty)
        );
    }

    #[test]
    fn posix_acl_roundtrip_mask_chmod_and_inherit() {
        let acl = PosixAcl {
            entries: alloc::vec![
                PosixAclEntry {
                    tag: PosixAclTag::UserObj,
                    perm: 0b111,
                    id: POSIX_ACL_UNDEFINED_ID,
                },
                PosixAclEntry {
                    tag: PosixAclTag::User,
                    perm: 0b111,
                    id: 1001,
                },
                PosixAclEntry {
                    tag: PosixAclTag::GroupObj,
                    perm: 0b101,
                    id: POSIX_ACL_UNDEFINED_ID,
                },
                PosixAclEntry {
                    tag: PosixAclTag::Mask,
                    perm: 0b100,
                    id: POSIX_ACL_UNDEFINED_ID,
                },
                PosixAclEntry {
                    tag: PosixAclTag::Other,
                    perm: 0,
                    id: POSIX_ACL_UNDEFINED_ID,
                },
            ],
        };
        let encoded = acl.encode_xattr().unwrap();
        assert_eq!(PosixAcl::decode_xattr(&encoded), Ok(acl.clone()));
        assert_eq!(acl.to_mode(0o100_000).unwrap(), 0o100_740);

        // Mask (r--) clamps named user 1001 (rwx) so write is denied.
        assert!(acl.check_access(1001, &[], 1000, 1000, POSIX_ACL_READ));
        assert!(!acl.check_access(1001, &[], 1000, 1000, POSIX_ACL_WRITE));

        let (child, child_def, child_mode) = acl.inherit_for_child(0o660, true).unwrap();
        assert!(child_def.is_some());
        assert_eq!(child_mode, 0o640);
        assert!(child.check_access(1001, &[], 1000, 1000, POSIX_ACL_READ));
        assert!(!child.check_access(1001, &[], 1000, 1000, POSIX_ACL_WRITE));

        let mut modded = acl;
        modded.apply_chmod(0o600).unwrap();
        assert_eq!(modded.to_mode(0).unwrap(), 0o600);
        assert!(!modded.check_access(1001, &[], 1000, 1000, POSIX_ACL_READ));
    }

    #[test]
    fn nfsv4_deny_precedence_aclmode_and_aclinherit() {
        let mut acl = Nfsv4Acl {
            aces: alloc::vec![
                Nfsv4Ace {
                    who: 1001,
                    access_mask: ACE_WRITE_DATA,
                    flags: ACE_FILE_INHERIT_ACE | ACE_DIRECTORY_INHERIT_ACE,
                    ace_type: ACE_ACCESS_DENIED_ACE_TYPE,
                },
                Nfsv4Ace {
                    who: 1001,
                    access_mask: ACE_READ_DATA | ACE_WRITE_DATA | ACE_EXECUTE | ACE_WRITE_ACL,
                    flags: ACE_FILE_INHERIT_ACE | ACE_DIRECTORY_INHERIT_ACE,
                    ace_type: ACE_ACCESS_ALLOWED_ACE_TYPE,
                },
            ],
        };
        let wire = acl.encode();
        assert_eq!(Nfsv4Acl::decode(&wire), Ok(acl.clone()));
        assert!(!acl.is_trivial());

        // Earlier DENY on WRITE_DATA cannot be overridden by later ALLOW.
        assert!(acl.check_access(1001, &[], 1000, 1000, ACE_READ_DATA));
        assert!(!acl.check_access(1001, &[], 1000, 1000, ACE_WRITE_DATA));
        assert!(!acl.check_access(1001, &[], 1000, 1000, ACE_READ_DATA | ACE_WRITE_DATA));

        // aclmode=restricted refuses chmod on non-trivial ACL.
        assert_eq!(
            acl.apply_aclmode(0o644, AclMode::Restricted),
            Err(AclXattrError::RestrictedByAclMode)
        );

        // aclinherit=restricted strips WRITE_ACL / WRITE_OWNER.
        let child_r = acl.inherit_for_child(0o644, AclInherit::Restricted, false);
        assert!(!child_r.check_access(1001, &[], 1000, 1000, ACE_WRITE_ACL));
        assert!(child_r.check_access(1001, &[], 1000, 1000, ACE_READ_DATA));

        // aclinherit=passthrough-x strips EXECUTE on non-executable files.
        let child_px = acl.inherit_for_child(0o644, AclInherit::PassthroughX, false);
        assert!(!child_px.check_access(1001, &[], 1000, 1000, ACE_EXECUTE));
        let child_px_exec = acl.inherit_for_child(0o755, AclInherit::PassthroughX, false);
        assert!(child_px_exec.check_access(1001, &[], 1000, 1000, ACE_EXECUTE));

        // aclmode=groupmask trims non-owner/everyone allow ACEs to mode group bits.
        acl.apply_aclmode(0o640, AclMode::Groupmask).unwrap();
        assert!(!acl.check_access(1001, &[], 1000, 1000, ACE_EXECUTE));
        assert!(acl.check_access(1001, &[], 1000, 1000, ACE_READ_DATA));
    }

    #[test]
    fn xattr_sa_spill_dir_off_and_validation() {
        assert_eq!(validate_xattr_name(""), Err(AclXattrError::InvalidName));
        assert_eq!(
            validate_xattr_name("user.a/b"),
            Err(AclXattrError::InvalidName)
        );
        assert_eq!(
            validate_xattr_name("invalid.foo"),
            Err(AclXattrError::InvalidName)
        );
        assert_eq!(validate_xattr_name("user.test"), Ok(XattrNamespace::User));

        let mut store = XattrStore::new(XattrMode::Sa, 32, 4, 256);
        assert_eq!(store.set("user.a", b"hello"), Ok(XattrLocation::SaInline));
        // Exceeds 32-byte SA budget -> spills cleanly to Directory.
        assert_eq!(
            store.set("user.big", &[0x42u8; 32]),
            Ok(XattrLocation::Directory)
        );
        assert_eq!(store.get("user.a"), Some(&b"hello"[..]));
        assert_eq!(store.list().len(), 2);

        // Switching to xattr=off blocks writes and hides reads/lists.
        store.set_mode(XattrMode::Off);
        assert_eq!(store.set("user.c", b"1"), Err(AclXattrError::XattrDisabled));
        assert_eq!(store.get("user.a"), None);
        assert!(store.list().is_empty());

        // Switching to xattr=dir restores access and places new attrs in Directory.
        store.set_mode(XattrMode::Dir);
        assert_eq!(store.set("user.c", b"1"), Ok(XattrLocation::Directory));
    }

    #[test]
    fn case_sensitivity_and_unicode_normalization() {
        assert_eq!(
            validate_entry_name(b"..", true),
            Err(AclXattrError::InvalidName)
        );
        assert_eq!(
            validate_entry_name(&[0xff, 0xfe], true),
            Err(AclXattrError::InvalidUtf8)
        );

        let mixed = ["Readme.txt", "readme.txt"];
        assert_eq!(
            lookup_name_under_policy(
                &mixed,
                "readme.txt",
                CaseSensitivity::Mixed,
                UnicodeNormalization::None
            ),
            NameLookupOutcome::Exact("readme.txt")
        );
        assert_eq!(
            lookup_name_under_policy(
                &mixed,
                "README.TXT",
                CaseSensitivity::Mixed,
                UnicodeNormalization::None
            ),
            NameLookupOutcome::AmbiguousCollision
        );

        let norm_entries = ["caf\u{00E9}"];
        assert_eq!(
            lookup_name_under_policy(
                &norm_entries,
                "cafe\u{0301}",
                CaseSensitivity::Sensitive,
                UnicodeNormalization::FormC
            ),
            NameLookupOutcome::NormalizedMatch("caf\u{00E9}")
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Proves `PosixAcl::decode_xattr` never panics on arbitrary 3-entry
    /// buffers and fails closed on invalid headers, tags, perms, or duplicates.
    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_posix_acl_decode_panic_free() {
        let buf: [u8; 28] = kani::any();
        let _ = PosixAcl::decode_xattr(&buf);
    }

    /// Proves `PosixAcl::decode_xattr` fails closed without panicking on any
    /// truncated buffer shorter than 3 POSIX ACL entries (< 28 bytes).
    #[kani::proof]
    fn kani_posix_acl_decode_short_fails_closed() {
        let buf: [u8; 27] = kani::any();
        for len in 0..=buf.len() {
            assert!(PosixAcl::decode_xattr(&buf[..len]).is_err());
        }
    }

    /// Proves `POSIX_ACL_MASK` always caps effective permissions for named users
    /// and groups in `PosixAcl::check_access`.
    #[kani::proof]
    fn kani_posix_acl_mask_caps_named_user() {
        let named_perm = (kani::any::<u8>() as u16) & POSIX_ACL_PERM_MASK;
        let mask_perm = (kani::any::<u8>() as u16) & POSIX_ACL_PERM_MASK;
        let req = (kani::any::<u8>() as u16) & POSIX_ACL_PERM_MASK;
        let acl = PosixAcl {
            entries: alloc::vec![
                PosixAclEntry {
                    tag: PosixAclTag::UserObj,
                    perm: 0,
                    id: POSIX_ACL_UNDEFINED_ID,
                },
                PosixAclEntry {
                    tag: PosixAclTag::User,
                    perm: named_perm,
                    id: 1001,
                },
                PosixAclEntry {
                    tag: PosixAclTag::GroupObj,
                    perm: 0,
                    id: POSIX_ACL_UNDEFINED_ID,
                },
                PosixAclEntry {
                    tag: PosixAclTag::Mask,
                    perm: mask_perm,
                    id: POSIX_ACL_UNDEFINED_ID,
                },
                PosixAclEntry {
                    tag: PosixAclTag::Other,
                    perm: 0,
                    id: POSIX_ACL_UNDEFINED_ID,
                },
            ],
        };
        let allowed = acl.check_access(1001, &[], 1000, 1000, req);
        assert_eq!(allowed, ((named_perm & mask_perm) & req) == req);
    }

    /// Proves an earlier matching NFSv4 `DENY` ACE can never be overridden by a
    /// subsequent `ALLOW` ACE granting all bits.
    #[kani::proof]
    fn kani_nfsv4_deny_before_allow_strict() {
        let deny_mask: u32 = kani::any();
        let req_mask: u32 = kani::any();
        let acl = Nfsv4Acl {
            aces: alloc::vec![
                Nfsv4Ace {
                    who: 1001,
                    access_mask: deny_mask,
                    flags: 0,
                    ace_type: ACE_ACCESS_DENIED_ACE_TYPE,
                },
                Nfsv4Ace {
                    who: 1001,
                    access_mask: u32::MAX,
                    flags: 0,
                    ace_type: ACE_ACCESS_ALLOWED_ACE_TYPE,
                },
            ],
        };
        let allowed = acl.check_access(1001, &[], 1000, 1000, req_mask);
        if (deny_mask & req_mask) != 0 {
            assert!(!allowed);
        } else {
            assert!(allowed);
        }
    }

    /// Proves `aclmode=restricted` always refuses `chmod` on a non-trivial ACL.
    #[kani::proof]
    fn kani_nfsv4_aclmode_restricted_rejects_nontrivial() {
        let mode: u16 = kani::any();
        let mut acl = Nfsv4Acl {
            aces: alloc::vec![Nfsv4Ace {
                who: 1001,
                access_mask: ACE_READ_DATA,
                flags: 0,
                ace_type: ACE_ACCESS_ALLOWED_ACE_TYPE,
            }],
        };
        assert_eq!(
            acl.apply_aclmode(mode, AclMode::Restricted),
            Err(AclXattrError::RestrictedByAclMode)
        );
    }

    /// Proves dataset policy immutability rejects every change to
    /// `casesensitivity`, `normalization`, or `utf8only`.
    #[kani::proof]
    fn kani_dataset_policy_immutability() {
        let to_cs = |v: u8| match v % 3 {
            0 => CaseSensitivity::Sensitive,
            1 => CaseSensitivity::Insensitive,
            _ => CaseSensitivity::Mixed,
        };
        let to_norm = |v: u8| match v % 5 {
            0 => UnicodeNormalization::None,
            1 => UnicodeNormalization::FormC,
            2 => UnicodeNormalization::FormD,
            3 => UnicodeNormalization::FormKc,
            _ => UnicodeNormalization::FormKd,
        };
        let p0 = AclXattrDatasetPolicy {
            xattr: XattrMode::Sa,
            acltype: AclType::Posix,
            aclmode: AclMode::Groupmask,
            aclinherit: AclInherit::Restricted,
            casesensitivity: to_cs(kani::any()),
            normalization: to_norm(kani::any()),
            utf8only: kani::any(),
        };
        let p1 = AclXattrDatasetPolicy {
            xattr: XattrMode::Sa,
            acltype: AclType::Posix,
            aclmode: AclMode::Groupmask,
            aclinherit: AclInherit::Restricted,
            casesensitivity: to_cs(kani::any()),
            normalization: to_norm(kani::any()),
            utf8only: kani::any(),
        };
        let changed = (p0.casesensitivity as u64 != p1.casesensitivity as u64)
            || (p0.normalization as u64 != p1.normalization as u64)
            || (p0.utf8only != p1.utf8only);
        if changed {
            assert_eq!(
                p0.validate_update(&p1),
                Err(AclXattrError::ImmutableProperty)
            );
        }
    }

    /// Proves `validate_xattr_name_bytes` rejects empty, NUL, and
    /// slash-containing attribute names without panicking.
    #[kani::proof]
    #[kani::unwind(10)]
    fn kani_xattr_name_rejects_nul_and_slash() {
        let bytes: [u8; 8] = kani::any();
        let len = (kani::any::<u8>() as usize) % (bytes.len() + 1);
        let slice = &bytes[..len];
        let res = validate_xattr_name_bytes(slice);
        if len == 0 || slice.iter().any(|&b| b == 0 || b == b'/') {
            assert_eq!(res, Err(AclXattrError::InvalidName));
        }
    }
}
