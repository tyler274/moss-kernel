//! Landlock v1/v2 (`REFER`) filesystem and Linux `v7.4` (ABI v12) namespace/capability
//! policy model.
//! The caller must pin object identities (never path strings or reusable inode
//! numbers) and supply the resolved target and directory ancestors from the
//! same VFS operation. Cross-directory reparenting requires explicit [`REFER`]
//! and must not escalate access rights.
//!
//! Supplying fewer ancestors than the true chain can only deny more, so a
//! caller that cannot revalidate part of a chain may drop that part.

/// Execute a regular file.
pub const EXECUTE: u64 = 1 << 0;
/// Open a regular file for writing.
pub const WRITE_FILE: u64 = 1 << 1;
/// Open a regular file for reading.
pub const READ_FILE: u64 = 1 << 2;
/// Open a directory or list its contents.
pub const READ_DIR: u64 = 1 << 3;
/// Remove an empty directory.
pub const REMOVE_DIR: u64 = 1 << 4;
/// Unlink a file.
pub const REMOVE_FILE: u64 = 1 << 5;
/// Create a character device.
pub const MAKE_CHAR: u64 = 1 << 6;
/// Create a directory.
pub const MAKE_DIR: u64 = 1 << 7;
/// Create a regular file.
pub const MAKE_REG: u64 = 1 << 8;
/// Create a UNIX domain socket.
pub const MAKE_SOCK: u64 = 1 << 9;
/// Create a named pipe (FIFO).
pub const MAKE_FIFO: u64 = 1 << 10;
/// Create a block device.
pub const MAKE_BLOCK: u64 = 1 << 11;
/// Create a symbolic link.
pub const MAKE_SYM: u64 = 1 << 12;
/// Link or rename a file between different directories (Landlock ABI v2).
pub const REFER: u64 = 1 << 13;
/// Truncate a file (Landlock ABI v3).
pub const TRUNCATE: u64 = 1 << 14;
/// Invoke device `ioctl(2)` commands (Landlock ABI v5).
pub const IOCTL_DEV: u64 = 1 << 15;
/// Look up pathname UNIX domain sockets (Landlock ABI v9).
pub const RESOLVE_UNIX: u64 = 1 << 16;
/// EXECUTE through MAKE_SYM, excluding REFER and subsequent ABI extensions.
pub const FS_V1: u64 = (1 << 13) - 1;
/// Landlock ABI v2 filesystem rights (`FS_V1 | REFER`).
pub const FS_V2: u64 = (1 << 14) - 1;
/// Landlock ABI v3 filesystem rights (`FS_V2 | TRUNCATE`).
pub const FS_V3: u64 = (1 << 15) - 1;
/// Landlock ABI v5 filesystem rights (`FS_V3 | IOCTL_DEV`).
pub const FS_V5: u64 = (1 << 16) - 1;
/// Landlock ABI v9 filesystem rights (`FS_V5 | RESOLVE_UNIX`).
pub const FS_V9: u64 = (1 << 17) - 1;
/// Active Landlock ABI version reported by `LANDLOCK_CREATE_RULESET_VERSION`.
pub const SUPPORTED_ABI_VERSION: u32 = 2;
/// Linux `v7.4` upstream Landlock ABI version (`include/uapi/linux/landlock.h`).
pub const LINUX_74_ABI_VERSION: u32 = 12;

/// `LANDLOCK_CREATE_RULESET_VERSION` flag.
pub const CREATE_RULESET_VERSION: u32 = 1 << 0;
/// `LANDLOCK_CREATE_RULESET_ERRATA` flag.
pub const CREATE_RULESET_ERRATA: u32 = 1 << 1;

/// `LANDLOCK_RULE_PATH_BENEATH` rule type.
pub const RULE_PATH_BENEATH: u32 = 1;
/// `LANDLOCK_RULE_NET_PORT` rule type.
pub const RULE_NET_PORT: u32 = 2;
/// `LANDLOCK_RULE_NAMESPACE` rule type (Linux `v7.4`, ABI v12).
pub const RULE_NAMESPACE: u32 = 3;
/// `LANDLOCK_RULE_CAPABILITY` rule type (Linux `v7.4`, ABI v12).
pub const RULE_CAPABILITY: u32 = 4;

/// `LANDLOCK_PERMISSION_NAMESPACE_USE` (Linux `v7.4`, ABI v12).
pub const PERMISSION_NAMESPACE_USE: u64 = 1 << 0;
/// `LANDLOCK_PERMISSION_CAPABILITY_USE` (Linux `v7.4`, ABI v12).
pub const PERMISSION_CAPABILITY_USE: u64 = 1 << 1;
/// Supported Linux `v7.4` permission selector bitmask.
pub const PERMISSIONS_V74: u64 = PERMISSION_NAMESPACE_USE | PERMISSION_CAPABILITY_USE;

/// Linux `CLONE_NEWTIME` namespace flag.
pub const CLONE_NEWTIME: u64 = 0x0000_0080;
/// Linux `CLONE_NEWNS` mount namespace flag.
pub const CLONE_NEWNS: u64 = 0x0002_0000;
/// Linux `CLONE_NEWCGROUP` cgroup namespace flag.
pub const CLONE_NEWCGROUP: u64 = 0x0200_0000;
/// Linux `CLONE_NEWUTS` UTS namespace flag.
pub const CLONE_NEWUTS: u64 = 0x0400_0000;
/// Linux `CLONE_NEWIPC` IPC namespace flag.
pub const CLONE_NEWIPC: u64 = 0x0800_0000;
/// Linux `CLONE_NEWUSER` user namespace flag.
pub const CLONE_NEWUSER: u64 = 0x1000_0000;
/// Linux `CLONE_NEWPID` PID namespace flag.
pub const CLONE_NEWPID: u64 = 0x2000_0000;
/// Linux `CLONE_NEWNET` network namespace flag.
pub const CLONE_NEWNET: u64 = 0x4000_0000;
/// Bitmask of all Linux `v7.4` namespace flags (`CLONE_NS_ALL`).
pub const CLONE_NS_ALL: u64 = CLONE_NEWTIME
    | CLONE_NEWNS
    | CLONE_NEWCGROUP
    | CLONE_NEWUTS
    | CLONE_NEWIPC
    | CLONE_NEWUSER
    | CLONE_NEWPID
    | CLONE_NEWNET;

/// Linux `v7.4` `CAP_LAST_CAP` (`CAP_CHECKPOINT_RESTORE = 40`).
pub const CAP_LAST_CAP: u32 = 40;
/// Valid Linux `v7.4` capability bitmask (`bits 0..=40`).
pub const CAP_VALID_MASK: u64 = (1u64 << (CAP_LAST_CAP + 1)) - 1;

/// EXECUTE, WRITE_FILE and READ_FILE.
const FILE_RIGHTS: u64 = EXECUTE | WRITE_FILE | READ_FILE;

/// Rights an open(2) access mode needs: `O_RDONLY` 0, `O_WRONLY` 1, `O_RDWR` 2.
/// Access mode 3 needs both file rights. A directory opened for writing needs
/// `WRITE_FILE` as well as `READ_DIR`, so the check never depends on the VFS
/// rejecting it afterwards.
pub fn open_access(access_mode: u32, directory: bool) -> u64 {
    match (access_mode & 3, directory) {
        (0, true) => READ_DIR,
        (_, true) => READ_DIR | WRITE_FILE,
        (0, false) => READ_FILE,
        (1, false) => WRITE_FILE,
        _ => READ_FILE | WRITE_FILE,
    }
}
/// Linux limit on stacked restriction layers.
pub const MAX_LAYERS: usize = 16;

/// Policy errors, independent of syscall user-copy and descriptor errors.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// Unsupported flag, rule type, or access mask.
    Invalid,
    /// No handled or allowed rights (ENOMSG).
    Empty,
    /// Rule storage exhausted.
    Full,
    /// Restriction would exceed the domain depth limit (E2BIG).
    TooDeep,
    /// Unprivileged restriction requires no_new_privs (EPERM).
    Permission,
}

/// Reparenting / cross-directory link operation kind for `LANDLOCK_ACCESS_FS_REFER`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReferKind {
    /// Hard link (`link`/`linkat`).
    Link,
    /// Rename/exchange (`rename`/`renameat`/`renameat2`).
    Rename,
}

/// Result error of a Landlock `REFER` check matching Linux `v7.4` error precedence:
/// `EACCES` (`PermissionDenied`) takes precedence over `EXDEV` (`CrossDevice`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReferError {
    /// Missing `MAKE_*` on destination or `REMOVE_*` on source (`EACCES`).
    PermissionDenied,
    /// Missing `REFER` on source/destination or right escalation across directories (`EXDEV`).
    CrossDevice,
}

/// Decoded `struct landlock_namespace_attr` (Linux `v7.4`, ABI v12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamespaceAttr {
    /// Permission selector (`LANDLOCK_PERMISSION_NAMESPACE_USE`).
    pub permissions: u64,
    /// Masked `CLONE_NEW*` namespace types allowed by this rule.
    pub allowed_namespace_types: u64,
    /// Masked `CLONE_NEW*` namespace types whose denials are quieted.
    pub quiet_namespace_types: u64,
}

/// Decoded `struct landlock_capability_attr` (Linux `v7.4`, ABI v12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityAttr {
    /// Permission selector (`LANDLOCK_PERMISSION_CAPABILITY_USE`).
    pub permissions: u64,
    /// Masked capability bits (`0..=CAP_LAST_CAP`) allowed by this rule.
    pub allowed_capabilities: u64,
    /// Masked capability bits whose denials are quieted.
    pub quiet_capabilities: u64,
}

/// Decode the packed 12-byte PATH_BENEATH attribute from a single copy (ABI v1 rights only).
/// Resolve the returned signed descriptor before inserting the rule.
pub fn path_beneath(kind: u32, flags: u32, attr: [u8; 12]) -> Result<(u64, i32), Error> {
    if kind != RULE_PATH_BENEATH || flags != 0 {
        return Err(Error::Invalid);
    }
    let (rights, fd) = attr.split_at(8);
    let allowed = u64::from_ne_bytes(rights.try_into().unwrap());
    validate(allowed, FS_V1)?;
    Ok((allowed, i32::from_ne_bytes(fd.try_into().unwrap())))
}

/// Decode the packed 12-byte PATH_BENEATH attribute allowing ABI v2 `REFER`.
pub fn path_beneath_v2(kind: u32, flags: u32, attr: [u8; 12]) -> Result<(u64, i32), Error> {
    if kind != RULE_PATH_BENEATH || flags != 0 {
        return Err(Error::Invalid);
    }
    let (rights, fd) = attr.split_at(8);
    let allowed = u64::from_ne_bytes(rights.try_into().unwrap());
    validate(allowed, FS_V2)?;
    Ok((allowed, i32::from_ne_bytes(fd.try_into().unwrap())))
}

/// Decode a 24-byte `struct landlock_namespace_attr` (`security/landlock/syscalls.c`).
///
/// Unknown `CLONE_NEW*` bits are silently masked after the non-zero check for
/// forward compatibility, matching Linux `v7.4`.
pub fn namespace_attr(kind: u32, flags: u32, attr: [u8; 24]) -> Result<NamespaceAttr, Error> {
    if kind != RULE_NAMESPACE || flags != 0 {
        return Err(Error::Invalid);
    }
    let permissions = u64::from_ne_bytes(attr[0..8].try_into().unwrap());
    let raw_allowed = u64::from_ne_bytes(attr[8..16].try_into().unwrap());
    let raw_quiet = u64::from_ne_bytes(attr[16..24].try_into().unwrap());
    if permissions == 0 {
        return Err(Error::Empty);
    }
    if permissions != PERMISSION_NAMESPACE_USE {
        return Err(Error::Invalid);
    }
    if raw_allowed == 0 && raw_quiet == 0 {
        return Err(Error::Empty);
    }
    Ok(NamespaceAttr {
        permissions,
        allowed_namespace_types: raw_allowed & CLONE_NS_ALL,
        quiet_namespace_types: raw_quiet & CLONE_NS_ALL,
    })
}

/// Decode a 24-byte `struct landlock_capability_attr` (`security/landlock/syscalls.c`).
///
/// Bits above `CAP_LAST_CAP` are silently masked after the non-zero check for
/// forward compatibility, matching Linux `v7.4`.
pub fn capability_attr(kind: u32, flags: u32, attr: [u8; 24]) -> Result<CapabilityAttr, Error> {
    if kind != RULE_CAPABILITY || flags != 0 {
        return Err(Error::Invalid);
    }
    let permissions = u64::from_ne_bytes(attr[0..8].try_into().unwrap());
    let raw_allowed = u64::from_ne_bytes(attr[8..16].try_into().unwrap());
    let raw_quiet = u64::from_ne_bytes(attr[16..24].try_into().unwrap());
    if permissions == 0 {
        return Err(Error::Empty);
    }
    if permissions != PERMISSION_CAPABILITY_USE {
        return Err(Error::Invalid);
    }
    if raw_allowed == 0 && raw_quiet == 0 {
        return Err(Error::Empty);
    }
    Ok(CapabilityAttr {
        permissions,
        allowed_capabilities: raw_allowed & CAP_VALID_MASK,
        quiet_capabilities: raw_quiet & CAP_VALID_MASK,
    })
}

fn validate(mask: u64, supported: u64) -> Result<(), Error> {
    if mask == 0 {
        Err(Error::Empty)
    } else if mask & !supported != 0 {
        Err(Error::Invalid)
    } else {
        Ok(())
    }
}

/// A pinned object, classified by the VFS, not the user.
#[derive(Clone, PartialEq, Eq)]
pub enum Object<T> {
    /// Grants apply to this object and its descendants.
    Directory(T),
    /// Grants apply only to this object.
    File(T),
}

/// Mutable ruleset with space for N distinct filesystem objects plus
/// Linux `v7.4` namespace and capability permission rules.
#[derive(Clone)]
pub struct Ruleset<T, const N: usize> {
    handled: u64,
    handled_permissions: u64,
    allowed_ns_types: u64,
    quiet_ns_types: u64,
    allowed_caps: u64,
    quiet_caps: u64,
    rules: [Option<(Object<T>, u64)>; N],
}

impl<T: Eq, const N: usize> Ruleset<T, N> {
    /// Decode the base eight-byte create attribute (ABI v1 FS rights only).
    pub fn create(attr: [u8; 8], flags: u32) -> Result<Self, Error> {
        if flags != 0 {
            return Err(Error::Invalid);
        }
        let handled = u64::from_ne_bytes(attr);
        validate(handled, FS_V1)?;
        Ok(Self {
            handled,
            handled_permissions: 0,
            allowed_ns_types: 0,
            quiet_ns_types: 0,
            allowed_caps: 0,
            quiet_caps: 0,
            rules: [const { None }; N],
        })
    }

    /// Create a ruleset supporting ABI v2 filesystem rights (`REFER`) and
    /// Linux `v7.4` permission categories (`NAMESPACE_USE`, `CAPABILITY_USE`).
    pub fn create_v74(
        handled_fs: u64,
        handled_permissions: u64,
        flags: u32,
    ) -> Result<Self, Error> {
        if flags != 0 {
            return Err(Error::Invalid);
        }
        if handled_fs == 0 && handled_permissions == 0 {
            return Err(Error::Empty);
        }
        if handled_fs & !FS_V2 != 0 || handled_permissions & !PERMISSIONS_V74 != 0 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            handled: handled_fs,
            handled_permissions,
            allowed_ns_types: 0,
            quiet_ns_types: 0,
            allowed_caps: 0,
            quiet_caps: 0,
            rules: [const { None }; N],
        })
    }

    /// Merge duplicate grants even at capacity. Failure leaves the ruleset intact.
    pub fn add(&mut self, object: Object<T>, allowed: u64) -> Result<(), Error> {
        // Per Linux v7.4 landlock.h:25-28, REFER can be granted on any directory rule
        // in a ruleset that handles any filesystem right.
        let allowed_cap = if self.handled != 0 {
            self.handled | REFER
        } else {
            0
        };
        validate(allowed, allowed_cap)?;
        if matches!(object, Object::File(_)) && allowed & !FILE_RIGHTS != 0 {
            return Err(Error::Invalid);
        }
        for slot in &mut self.rules {
            match slot {
                Some((existing, rights)) if *existing == object => {
                    *rights |= allowed;
                    return Ok(());
                }
                None => {
                    *slot = Some((object, allowed));
                    return Ok(());
                }
                _ => (),
            }
        }
        Err(Error::Full)
    }

    /// Adds a validated `LANDLOCK_RULE_NAMESPACE` rule to this ruleset.
    pub fn add_namespace_rule(&mut self, attr: NamespaceAttr) -> Result<(), Error> {
        if attr.permissions != PERMISSION_NAMESPACE_USE {
            return Err(Error::Invalid);
        }
        if self.handled_permissions & PERMISSION_NAMESPACE_USE == 0 {
            return Err(Error::Invalid);
        }
        self.allowed_ns_types |= attr.allowed_namespace_types & CLONE_NS_ALL;
        self.quiet_ns_types |= attr.quiet_namespace_types & CLONE_NS_ALL;
        Ok(())
    }

    /// Adds a validated `LANDLOCK_RULE_CAPABILITY` rule to this ruleset.
    pub fn add_capability_rule(&mut self, attr: CapabilityAttr) -> Result<(), Error> {
        if attr.permissions != PERMISSION_CAPABILITY_USE {
            return Err(Error::Invalid);
        }
        if self.handled_permissions & PERMISSION_CAPABILITY_USE == 0 {
            return Err(Error::Invalid);
        }
        self.allowed_caps |= attr.allowed_capabilities & CAP_VALID_MASK;
        self.quiet_caps |= attr.quiet_capabilities & CAP_VALID_MASK;
        Ok(())
    }

    /// Returns the union of rights granted by this layer for `target` and `ancestors`.
    fn granted_on(&self, target: Option<&Object<T>>, ancestors: &[T]) -> u64 {
        let mut granted = 0u64;
        for (object, rights) in self.rules.iter().flatten() {
            let matches_target = target.is_some_and(|t| object == t);
            let matches_anc = matches!(object, Object::Directory(id) if ancestors.contains(id));
            if matches_target || matches_anc {
                granted |= *rights;
            }
        }
        granted
    }

    fn allows(&self, target: &Object<T>, ancestors: &[T], request: u64) -> bool {
        let needed = request & self.handled;
        let granted = self.granted_on(Some(target), ancestors);
        needed & !granted == 0
    }

    /// Checks a single layer's `LANDLOCK_PERMISSION_NAMESPACE_USE` rule.
    pub fn allows_namespace(&self, ns_types: u64) -> bool {
        if self.handled_permissions & PERMISSION_NAMESPACE_USE == 0 {
            return true;
        }
        let req = ns_types & CLONE_NS_ALL;
        req & !self.allowed_ns_types == 0
    }

    /// Checks a single layer's `LANDLOCK_PERMISSION_CAPABILITY_USE` rule.
    pub fn allows_capability(&self, cap: u32) -> bool {
        if cap > CAP_LAST_CAP {
            return false;
        }
        if self.handled_permissions & PERMISSION_CAPABILITY_USE == 0 {
            return true;
        }
        (self.allowed_caps & (1u64 << cap)) != 0
    }

    /// Returns quieted namespace types configured on this layer.
    pub const fn quiet_namespace_types(&self) -> u64 {
        self.quiet_ns_types
    }

    /// Returns quieted capability bits configured on this layer.
    pub const fn quiet_capabilities(&self) -> u64 {
        self.quiet_caps
    }

    /// Checks a single layer's `REFER` / `MAKE_*` / `REMOVE_*` requirements for
    /// `link` or `rename` (`landlock.h:459-492`).
    fn check_refer_layer(
        &self,
        kind: ReferKind,
        file_is_dir: bool,
        src_ancestors: &[T],
        dst_ancestors: &[T],
        same_parent: bool,
    ) -> Result<(), ReferError> {
        let src_rights = self.granted_on(None, src_ancestors);
        let dst_rights = self.granted_on(None, dst_ancestors);
        check_refer_masks(
            self.handled,
            src_rights,
            dst_rights,
            kind,
            file_is_dir,
            same_parent,
        )
    }
}

/// Evaluates the pure Landlock `REFER` / `MAKE_*` / `REMOVE_*` precedence rules
/// (`EACCES` before `EXDEV`, no right escalation across directories) for a single layer.
pub const fn check_refer_masks(
    handled: u64,
    src_rights: u64,
    dst_rights: u64,
    kind: ReferKind,
    file_is_dir: bool,
    same_parent: bool,
) -> Result<(), ReferError> {
    if handled == 0 {
        return Ok(());
    }
    let make_right = if file_is_dir { MAKE_DIR } else { MAKE_REG };
    let remove_right = if file_is_dir { REMOVE_DIR } else { REMOVE_FILE };

    // EACCES checks take precedence over EXDEV per Linux v7.4 landlock.h:490-491.
    if (make_right & handled) != 0 && (dst_rights & make_right) == 0 {
        return Err(ReferError::PermissionDenied);
    }
    if matches!(kind, ReferKind::Rename)
        && (remove_right & handled) != 0
        && (src_rights & remove_right) == 0
    {
        return Err(ReferError::PermissionDenied);
    }
    if same_parent {
        return Ok(());
    }
    // Cross-directory link/rename: REFER is implicitly denied by any FS-handling
    // layer unless explicitly allowed on BOTH source and destination directories.
    if (src_rights & REFER) == 0 || (dst_rights & REFER) == 0 {
        return Err(ReferError::CrossDevice);
    }
    // Reparented entry must not gain handled FS rights in dst over src.
    let newly_gained = (dst_rights & handled) & !(src_rights & handled);
    if newly_gained != 0 {
        return Err(ReferError::CrossDevice);
    }
    Ok(())
}

/// Immutable snapshots of successive restrictions. Clone for inheritance.
#[derive(Clone)]
pub struct Domain<T, const N: usize> {
    layers: [Option<Ruleset<T, N>>; MAX_LAYERS],
}

impl<T: Eq, const N: usize> Domain<T, N> {
    /// No restrictions installed.
    pub const UNRESTRICTED: Self = Self {
        layers: [const { None }; MAX_LAYERS],
    };

    /// Append an owned snapshot. Only the unprivileged path is modeled.
    pub fn restrict_self(
        &mut self,
        rules: Ruleset<T, N>,
        no_new_privs: bool,
        flags: u32,
    ) -> Result<(), Error> {
        if flags != 0 {
            return Err(Error::Invalid);
        }
        if !no_new_privs {
            return Err(Error::Permission);
        }
        let slot = self
            .layers
            .iter_mut()
            .find(|layer| layer.is_none())
            .ok_or(Error::TooDeep)?;
        *slot = Some(rules);
        Ok(())
    }

    /// Check one nonempty v1/v2 request. Rights may accumulate along a path
    /// within a layer, but each layer must independently grant its handled bits.
    pub fn allows(&self, target: &Object<T>, ancestors: &[T], request: u64) -> bool {
        if validate(request, FS_V2).is_err() {
            return false;
        }
        // restrict_self only appends. No layer can follow the first empty slot.
        for slot in &self.layers {
            let Some(layer) = slot else { break };
            if !layer.allows(target, ancestors, request) {
                return false;
            }
        }
        true
    }

    /// Mediates `link`/`rename` across all stacked layers using Linux `v7.4`
    /// `LANDLOCK_ACCESS_FS_REFER` rules (`EACCES` takes precedence over `EXDEV`).
    pub fn allows_refer(
        &self,
        kind: ReferKind,
        file_is_dir: bool,
        src_ancestors: &[T],
        dst_ancestors: &[T],
        same_parent: bool,
    ) -> Result<(), ReferError> {
        let mut saw_exdev = false;
        for slot in &self.layers {
            let Some(layer) = slot else { break };
            match layer.check_refer_layer(
                kind,
                file_is_dir,
                src_ancestors,
                dst_ancestors,
                same_parent,
            ) {
                Ok(()) => {}
                Err(ReferError::PermissionDenied) => return Err(ReferError::PermissionDenied),
                Err(ReferError::CrossDevice) => saw_exdev = true,
            }
        }
        if saw_exdev {
            Err(ReferError::CrossDevice)
        } else {
            Ok(())
        }
    }

    /// Checks `LANDLOCK_PERMISSION_NAMESPACE_USE` across all stacked layers.
    pub fn allows_namespace(&self, ns_types: u64) -> bool {
        for slot in &self.layers {
            let Some(layer) = slot else { break };
            if !layer.allows_namespace(ns_types) {
                return false;
            }
        }
        true
    }

    /// Checks `LANDLOCK_PERMISSION_CAPABILITY_USE` across all stacked layers.
    pub fn allows_capability(&self, cap: u32) -> bool {
        if cap > CAP_LAST_CAP {
            return false;
        }
        for slot in &self.layers {
            let Some(layer) = slot else { break };
            if !layer.allows_capability(cap) {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Object::{Directory, File};
    type Rules = Ruleset<u8, 2>;

    #[test]
    fn packed_abi_and_masks() {
        let mut bytes = [0; 12];
        bytes[8..].copy_from_slice(&(-1i32).to_ne_bytes());
        assert_eq!(path_beneath(1, 0, bytes), Err(Error::Empty));
        bytes[..8].copy_from_slice(&4u64.to_ne_bytes());
        assert_eq!(path_beneath(1, 0, bytes), Ok((4, -1)));
        assert_eq!(path_beneath(2, 0, bytes), Err(Error::Invalid));
        assert_eq!(path_beneath(1, 1, bytes), Err(Error::Invalid));
        assert_eq!(Rules::create([0; 8], 0).err(), Some(Error::Empty));
        assert_eq!(
            Rules::create((FS_V1 + 1).to_ne_bytes(), 0).err(),
            Some(Error::Invalid)
        );
        assert_eq!(
            Rules::create(FS_V1.to_ne_bytes(), 1).err(),
            Some(Error::Invalid)
        );
    }

    #[test]
    fn grants_union_only_within_a_snapshot() {
        let mut rules = Rules::create(15u64.to_ne_bytes(), 0).unwrap();
        assert_eq!(rules.add(File(2), 8), Err(Error::Invalid));
        assert_eq!(rules.add(Directory(1), 16), Err(Error::Invalid));
        rules.add(Directory(1), 4).unwrap();
        rules.add(File(2), 2).unwrap();
        assert_eq!(rules.add(File(3), 1), Err(Error::Full));
        let mut domain = Domain::UNRESTRICTED;
        domain.restrict_self(rules.clone(), true, 0).unwrap();
        rules.add(File(2), 1).unwrap();
        assert!(!domain.allows(&File(2), &[1], 1));
        assert!(domain.allows(&File(2), &[1], 6));
        assert!(!domain.allows(&File(2), &[3], 6));
        assert!(!domain.allows(&File(3), &[2, 1], 2));
        assert!(domain.allows(&Directory(1), &[], 4));
        let mut child = domain.clone();
        child
            .restrict_self(Rules::create(4u64.to_ne_bytes(), 0).unwrap(), true, 0)
            .unwrap();
        assert!(!child.allows(&File(2), &[1], 6));
        assert!(child.allows(&File(2), &[1], 2));
        assert!(domain.allows(&File(2), &[1], 6));
    }

    #[test]
    fn failed_install_does_not_replace_a_layer() {
        let mut domain = Domain::UNRESTRICTED;
        let rules = Rules::create(4u64.to_ne_bytes(), 0).unwrap();
        assert_eq!(
            domain.restrict_self(rules.clone(), false, 0),
            Err(Error::Permission)
        );
        assert_eq!(
            domain.restrict_self(rules.clone(), true, 1),
            Err(Error::Invalid)
        );
        assert!(domain.allows(&File(1), &[], 4));
        for _ in 0..MAX_LAYERS {
            domain.restrict_self(rules.clone(), true, 0).unwrap();
        }
        assert_eq!(domain.restrict_self(rules, true, 0), Err(Error::TooDeep));
        assert!(!domain.allows(&File(1), &[], 4));
        assert!(!domain.allows(&File(1), &[], FS_V2 + 1));
    }

    #[test]
    fn refer_enforces_cross_dir_eacces_precedence_and_no_escalation() {
        // v1 ruleset implicitly denies cross-dir REFER, allows same-parent rename if REMOVE/MAKE granted.
        let mut v1 = Ruleset::<u8, 4>::create((MAKE_REG | REMOVE_FILE).to_ne_bytes(), 0).unwrap();
        v1.add(Directory(1), MAKE_REG | REMOVE_FILE).unwrap();
        let mut dom_v1 = Domain::UNRESTRICTED;
        dom_v1.restrict_self(v1, true, 0).unwrap();
        assert_eq!(
            dom_v1.allows_refer(ReferKind::Rename, false, &[1], &[1], true),
            Ok(())
        );
        assert_eq!(
            dom_v1.allows_refer(ReferKind::Rename, false, &[1], &[2], false),
            Err(ReferError::PermissionDenied)
        );
        assert_eq!(
            dom_v1.allows_refer(ReferKind::Link, false, &[1], &[1], true),
            Ok(())
        );

        // v2 ruleset with REFER: EACCES for missing MAKE_REG beats EXDEV for missing REFER.
        let mut v2 =
            Ruleset::<u8, 4>::create_v74(MAKE_REG | REMOVE_FILE | READ_FILE | REFER, 0, 0).unwrap();
        v2.add(Directory(1), REMOVE_FILE | READ_FILE | REFER)
            .unwrap();
        v2.add(Directory(2), READ_FILE | REFER).unwrap(); // missing MAKE_REG
        let mut dom_v2 = Domain::UNRESTRICTED;
        dom_v2.restrict_self(v2, true, 0).unwrap();
        assert_eq!(
            dom_v2.allows_refer(ReferKind::Rename, false, &[1], &[2], false),
            Err(ReferError::PermissionDenied)
        );

        // Granting MAKE_REG on dst (3) where READ_FILE is strictly greater than src (4) -> EXDEV.
        let mut v2b =
            Ruleset::<u8, 4>::create_v74(MAKE_REG | REMOVE_FILE | READ_FILE | REFER, 0, 0).unwrap();
        v2b.add(Directory(3), MAKE_REG | READ_FILE | REFER).unwrap();
        v2b.add(Directory(4), REMOVE_FILE | REFER).unwrap();
        let mut dom_v2b = Domain::UNRESTRICTED;
        dom_v2b.restrict_self(v2b, true, 0).unwrap();
        assert_eq!(
            dom_v2b.allows_refer(ReferKind::Rename, false, &[4], &[3], false),
            Err(ReferError::CrossDevice)
        );
        // Same rights on both dirs + REFER -> allowed.
        assert_eq!(
            dom_v2b.allows_refer(ReferKind::Link, false, &[3], &[3], false),
            Ok(())
        );
    }

    #[test]
    fn v74_namespace_and_capability_rules_decode_and_stack() {
        let encode = |p: u64, a: u64, q: u64| {
            let mut b = [0u8; 24];
            b[0..8].copy_from_slice(&p.to_ne_bytes());
            b[8..16].copy_from_slice(&a.to_ne_bytes());
            b[16..24].copy_from_slice(&q.to_ne_bytes());
            b
        };
        assert_eq!(
            namespace_attr(RULE_NAMESPACE, 0, encode(0, CLONE_NEWNET, 0)),
            Err(Error::Empty)
        );
        assert_eq!(
            namespace_attr(RULE_NAMESPACE, 0, encode(PERMISSION_NAMESPACE_USE, 0, 0)),
            Err(Error::Empty)
        );
        assert_eq!(
            namespace_attr(
                RULE_NAMESPACE,
                0,
                encode(PERMISSION_CAPABILITY_USE, CLONE_NEWNET, 0)
            ),
            Err(Error::Invalid)
        );
        // Unknown high bits silently masked per Linux v7.4 forward compatibility.
        let ns_ok = namespace_attr(
            RULE_NAMESPACE,
            0,
            encode(
                PERMISSION_NAMESPACE_USE,
                CLONE_NEWNET | (1u64 << 63),
                1u64 << 62,
            ),
        )
        .unwrap();
        assert_eq!(ns_ok.allowed_namespace_types, CLONE_NEWNET);
        assert_eq!(ns_ok.quiet_namespace_types, 0);

        let cap_ok = capability_attr(
            RULE_CAPABILITY,
            0,
            encode(
                PERMISSION_CAPABILITY_USE,
                (1u64 << 12) | (1u64 << 55),
                1u64 << 21,
            ),
        )
        .unwrap();
        assert_eq!(cap_ok.allowed_capabilities, 1u64 << 12);
        assert_eq!(cap_ok.quiet_capabilities, 1u64 << 21);

        let mut layer1 = Ruleset::<u8, 2>::create_v74(0, PERMISSIONS_V74, 0).unwrap();
        layer1.add_namespace_rule(ns_ok).unwrap();
        layer1.add_capability_rule(cap_ok).unwrap();
        assert_eq!(layer1.quiet_capabilities(), 1u64 << 21);
        assert_eq!(layer1.quiet_namespace_types(), 0);

        let mut dom = Domain::UNRESTRICTED;
        dom.restrict_self(layer1, true, 0).unwrap();
        assert!(dom.allows_namespace(CLONE_NEWNET));
        assert!(!dom.allows_namespace(CLONE_NEWUSER));
        assert!(dom.allows_capability(12));
        assert!(!dom.allows_capability(21));
        assert!(!dom.allows_capability(CAP_LAST_CAP + 1));

        // Second layer can only narrow, never restore CLONE_NEWNET.
        let mut layer2 = Ruleset::<u8, 2>::create_v74(0, PERMISSION_NAMESPACE_USE, 0).unwrap();
        let ns2 = namespace_attr(
            RULE_NAMESPACE,
            0,
            encode(PERMISSION_NAMESPACE_USE, CLONE_NEWUSER, 0),
        )
        .unwrap();
        layer2.add_namespace_rule(ns2).unwrap();
        dom.restrict_self(layer2, true, 0).unwrap();
        assert!(!dom.allows_namespace(CLONE_NEWNET));
        assert!(!dom.allows_namespace(CLONE_NEWUSER));
        // Unhandled capability category in layer2 preserves layer1's CAP 12 grant.
        assert!(dom.allows_capability(12));
    }

    #[test]
    fn open_modes_map_to_v1_rights() {
        assert_eq!(open_access(0, false), READ_FILE);
        assert_eq!(open_access(1, false), WRITE_FILE);
        assert_eq!(open_access(2, false), READ_FILE | WRITE_FILE);
        assert_eq!(open_access(0, true), READ_DIR);
        assert_eq!(open_access(1, true), READ_DIR | WRITE_FILE);
        assert_eq!(open_access(3, false), READ_FILE | WRITE_FILE);
        for mode in 0..8 {
            for directory in [false, true] {
                assert_ne!(open_access(mode, directory), 0);
            }
        }
    }

    #[test]
    fn moved_subtree_loses_the_old_ancestor() {
        let mut rules = Rules::create((READ_FILE | READ_DIR).to_ne_bytes(), 0).unwrap();
        rules.add(Directory(1), READ_FILE).unwrap();
        let mut domain = Domain::UNRESTRICTED;
        domain.restrict_self(rules, true, 0).unwrap();
        // 1 -> 2 -> file 3, then 2 moved away from 1: only [2] survives.
        let chain = [1, 2];
        assert!(domain.allows(&File(3), &chain, READ_FILE));
        assert!(!domain.allows(&File(3), &chain[1..], READ_FILE));
        assert!(!domain.allows(&Directory(2), &chain[..1], READ_DIR));
    }

    #[cfg(not(miri))]
    proptest::proptest! {
        #[test]
        fn dropping_ancestors_never_grants(handled in 1..=FS_V1, grant in 0..=FS_V1, request in 1..=FS_V1, chain in proptest::collection::vec(0u8..4, 0..4), keep in 0usize..4) {
            let mut rules = Ruleset::<u8, 2>::create(handled.to_ne_bytes(), 0).unwrap();
            if grant & handled != 0 {
                rules.add(Directory(1), grant & handled).unwrap();
            }
            let mut domain = Domain::UNRESTRICTED;
            domain.restrict_self(rules, true, 0).unwrap();
            let suffix = &chain[keep.min(chain.len())..];
            proptest::prop_assert!(!domain.allows(&File(9), suffix, request) || domain.allows(&File(9), &chain, request));
        }
    }

    #[cfg(not(miri))]
    proptest::proptest! {
        #[test]
        fn stacking_matches_denied_bit_union(layers in proptest::collection::vec((1..=FS_V1, 0..=FS_V1), 1..=MAX_LAYERS), request in 1..=FS_V1) {
            let mut domain = Domain::<u8, 1>::UNRESTRICTED;
            let mut denied = 0;
            for (handled, grant) in layers {
                let mut rules = Ruleset::create(handled.to_ne_bytes(), 0).unwrap();
                if handled & grant != 0 {
                    rules.add(Directory(1), grant & handled).unwrap();
                }
                domain.restrict_self(rules, true, 0).unwrap();
                denied |= handled & !grant;
                proptest::prop_assert_eq!(domain.allows(&Directory(2), &[1], request), request & denied == 0);
            }
        }
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(18)]
fn landlock_stacking_never_restores_access() {
    let mut domain = Domain::<u8, 1>::UNRESTRICTED;
    let request = kani::any();
    let mut prior = true;
    for _ in 0..2 {
        let handled = kani::any::<u64>() & FS_V1;
        kani::assume(handled != 0);
        let mut rules = Ruleset::create(handled.to_ne_bytes(), 0).unwrap();
        let grant = kani::any::<u64>() & handled;
        if grant != 0 {
            rules.add(Object::Directory(1), grant).unwrap();
        }
        domain.restrict_self(rules, true, 0).unwrap();
        let allowed = domain.allows(&Object::Directory(2), &[1], request);
        assert!(!allowed || prior);
        prior = allowed;
    }
}
