//! Capsicum-style capability model: per-descriptor rights and a one-way
//! capability mode, as used to sandbox a per-VM VMM process.
//!
//! Rights and `ioctl` allow-lists only shrink: every limit operation either
//! narrows them or fails and leaves them unchanged. Once a process enters
//! capability mode it cannot leave, and it may only reach objects through
//! descriptors it already holds.

/// A set of operations permitted on one descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rights(u64);

impl Rights {
    /// `read`, `readv`, `pread` and `recv` style data reads.
    pub const READ: Self = Self(1 << 0);
    /// `write`, `writev`, `pwrite` and `send` style data writes.
    pub const WRITE: Self = Self(1 << 1);
    /// `lseek` and positioned I/O.
    pub const SEEK: Self = Self(1 << 2);
    /// `mmap` with `PROT_READ`.
    pub const MMAP_R: Self = Self(1 << 3);
    /// `mmap` with `PROT_WRITE` on a shared mapping.
    pub const MMAP_W: Self = Self(1 << 4);
    /// `mmap` with `PROT_EXEC`.
    pub const MMAP_X: Self = Self(1 << 5);
    /// `ioctl`, further restricted by the descriptor's allow-list.
    pub const IOCTL: Self = Self(1 << 6);
    /// `poll`, `select` and `epoll` readiness waits.
    pub const EVENT: Self = Self(1 << 7);
    /// `fstat`.
    pub const FSTAT: Self = Self(1 << 8);
    /// `fcntl` status flag changes.
    pub const FCNTL: Self = Self(1 << 9);
    /// `openat` and other `*at` lookups beneath this directory descriptor.
    pub const LOOKUP: Self = Self(1 << 10);
    /// `accept` on a listening socket.
    pub const ACCEPT: Self = Self(1 << 11);

    /// No rights.
    pub const NONE: Self = Self(0);
    /// Every defined right.
    pub const ALL: Self = Self((1 << 12) - 1);

    /// Builds a set from raw bits, rejecting undefined bits.
    pub const fn from_bits(bits: u64) -> Option<Self> {
        if bits & !Self::ALL.0 == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Raw bits of the set.
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Whether every right in `other` is also in `self`.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// The union of both sets.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Capability check failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapError {
    /// The descriptor lacks a required right, or a limit would add rights
    /// (`ENOTCAPABLE`).
    NotCapable,
    /// The operation needs the global namespace, which capability mode
    /// forbids (`ECAPMODE`).
    CapMode,
    /// The allow-list is longer than [`MAX_IOCTLS`].
    TooMany,
}

/// Maximum number of commands in one descriptor's `ioctl` allow-list.
pub const MAX_IOCTLS: usize = 16;

/// The `ioctl` commands a descriptor may issue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoctlList {
    cmds: [u32; MAX_IOCTLS],
    len: usize,
}

impl IoctlList {
    /// Builds an allow-list from `cmds`; duplicates are kept once.
    pub fn new(cmds: &[u32]) -> Result<Self, CapError> {
        let mut list = Self {
            cmds: [0; MAX_IOCTLS],
            len: 0,
        };
        for &cmd in cmds {
            if list.contains(cmd) {
                continue;
            }
            if list.len == MAX_IOCTLS {
                return Err(CapError::TooMany);
            }
            list.cmds[list.len] = cmd;
            list.len += 1;
        }
        Ok(list)
    }

    /// Whether `cmd` is on the list.
    pub fn contains(&self, cmd: u32) -> bool {
        self.cmds[..self.len].contains(&cmd)
    }

    /// The listed commands.
    pub fn as_slice(&self) -> &[u32] {
        &self.cmds[..self.len]
    }

    fn is_subset_of(&self, other: &Self) -> bool {
        self.as_slice().iter().all(|&cmd| other.contains(cmd))
    }
}

/// Rights attached to one descriptor. `dup` and `fork` copy them unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FdRights {
    rights: Rights,
    /// `None` allows every command, as before any `ioctl` limit.
    ioctls: Option<IoctlList>,
}

impl Default for FdRights {
    fn default() -> Self {
        Self::UNLIMITED
    }
}

impl FdRights {
    /// Rights of a descriptor that was never limited.
    pub const UNLIMITED: Self = Self {
        rights: Rights::ALL,
        ioctls: None,
    };

    /// The descriptor's current rights.
    pub const fn rights(&self) -> Rights {
        self.rights
    }

    /// The `ioctl` allow-list, or `None` if every command is allowed.
    pub const fn ioctls(&self) -> Option<&IoctlList> {
        self.ioctls.as_ref()
    }

    /// Narrows the rights to `new`. Fails without change if `new` holds a
    /// right the descriptor lacks.
    pub fn limit(&mut self, new: Rights) -> Result<(), CapError> {
        if !self.rights.contains(new) {
            return Err(CapError::NotCapable);
        }
        self.rights = new;
        Ok(())
    }

    /// Narrows the `ioctl` allow-list to `new`. Fails without change if
    /// `new` lists a command the current list does not allow.
    pub fn limit_ioctls(&mut self, new: IoctlList) -> Result<(), CapError> {
        if let Some(cur) = &self.ioctls
            && !new.is_subset_of(cur)
        {
            return Err(CapError::NotCapable);
        }
        self.ioctls = Some(new);
        Ok(())
    }

    /// Checks that the descriptor holds every right in `needed`.
    pub fn check(&self, needed: Rights) -> Result<(), CapError> {
        if self.rights.contains(needed) {
            Ok(())
        } else {
            Err(CapError::NotCapable)
        }
    }

    /// Checks that the descriptor may issue `ioctl` request `request`.
    pub fn check_ioctl(&self, request: usize) -> Result<(), CapError> {
        self.check(Rights::IOCTL)?;
        let Some(list) = &self.ioctls else {
            return Ok(());
        };
        match u32::try_from(request) {
            Ok(cmd) if list.contains(cmd) => Ok(()),
            _ => Err(CapError::NotCapable),
        }
    }

    /// Checks the rights an `mmap` of this descriptor needs. Private
    /// writable mappings copy pages, so only shared ones need `MMAP_W`.
    pub fn check_mmap(
        &self,
        read: bool,
        write: bool,
        exec: bool,
        shared: bool,
    ) -> Result<(), CapError> {
        let mut needed = Rights::NONE;
        if read || write || exec {
            needed = needed.union(Rights::MMAP_R);
        }
        if write && shared {
            needed = needed.union(Rights::MMAP_W);
        }
        if exec {
            needed = needed.union(Rights::MMAP_X);
        }
        self.check(needed)
    }
}

/// Whether a process may use the global namespace.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CapMode {
    /// Ordinary process.
    #[default]
    Off,
    /// Capability mode: only held descriptors are reachable.
    On,
}

impl CapMode {
    /// Enters capability mode. There is no way back.
    pub fn enter(&mut self) {
        *self = Self::On;
    }

    /// Whether capability mode is on.
    pub const fn is_on(self) -> bool {
        matches!(self, Self::On)
    }

    /// Fails with [`CapError::CapMode`] in capability mode. Callers use it
    /// for operations that name objects globally: absolute or
    /// working-directory paths, new sockets, `connect` and `bind` to an
    /// address, mounts, and process lookups by ID.
    pub fn check_global(self) -> Result<(), CapError> {
        if self.is_on() {
            Err(CapError::CapMode)
        } else {
            Ok(())
        }
    }
}

/// Checks a path for a lookup beneath a directory descriptor in capability
/// mode. The path must be relative and must not contain a `..` component,
/// so it cannot leave the directory. Symlinks are the caller's concern.
pub fn check_beneath(path: &[u8]) -> Result<(), CapError> {
    if path.first() == Some(&b'/') || path.split(|&b| b == b'/').any(|c| c == b"..") {
        return Err(CapError::NotCapable);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limit_only_narrows() {
        let mut fd = FdRights::UNLIMITED;
        fd.limit(Rights::READ.union(Rights::MMAP_R)).unwrap();
        assert_eq!(fd.limit(Rights::WRITE), Err(CapError::NotCapable));
        assert_eq!(fd.rights(), Rights::READ.union(Rights::MMAP_R));
        fd.limit(Rights::READ).unwrap();
        assert_eq!(fd.check(Rights::MMAP_R), Err(CapError::NotCapable));
        assert_eq!(fd.check(Rights::READ), Ok(()));
        assert_eq!(fd.check(Rights::NONE), Ok(()));
    }

    #[test]
    fn ioctl_list_only_narrows() {
        let mut fd = FdRights::UNLIMITED;
        assert_eq!(fd.check_ioctl(0xAE01), Ok(()));
        fd.limit_ioctls(IoctlList::new(&[0xAE01, 0xAE80, 0xAE01]).unwrap())
            .unwrap();
        assert_eq!(fd.ioctls().unwrap().as_slice(), &[0xAE01, 0xAE80]);
        assert_eq!(fd.check_ioctl(0xAE80), Ok(()));
        assert_eq!(fd.check_ioctl(0xAE02), Err(CapError::NotCapable));
        assert_eq!(fd.check_ioctl(1 << 40), Err(CapError::NotCapable));
        assert_eq!(
            fd.limit_ioctls(IoctlList::new(&[0xAE02]).unwrap()),
            Err(CapError::NotCapable)
        );
        fd.limit_ioctls(IoctlList::new(&[0xAE80]).unwrap()).unwrap();
        assert_eq!(fd.check_ioctl(0xAE01), Err(CapError::NotCapable));
        fd.limit_ioctls(IoctlList::new(&[]).unwrap()).unwrap();
        assert_eq!(fd.check_ioctl(0xAE80), Err(CapError::NotCapable));

        let mut no_ioctl = FdRights::UNLIMITED;
        no_ioctl.limit(Rights::READ).unwrap();
        assert_eq!(no_ioctl.check_ioctl(0xAE01), Err(CapError::NotCapable));
    }

    #[test]
    fn ioctl_list_capacity() {
        let cmds: [u32; MAX_IOCTLS + 1] = core::array::from_fn(|i| i as u32);
        assert!(IoctlList::new(&cmds[..MAX_IOCTLS]).is_ok());
        assert_eq!(IoctlList::new(&cmds), Err(CapError::TooMany));
    }

    #[test]
    fn mmap_rights() {
        let mut fd = FdRights::UNLIMITED;
        fd.limit(Rights::MMAP_R).unwrap();
        assert_eq!(fd.check_mmap(true, false, false, true), Ok(()));
        assert_eq!(fd.check_mmap(true, true, false, false), Ok(()));
        assert_eq!(
            fd.check_mmap(true, true, false, true),
            Err(CapError::NotCapable)
        );
        assert_eq!(
            fd.check_mmap(true, false, true, false),
            Err(CapError::NotCapable)
        );
    }

    #[test]
    fn capability_mode_is_one_way() {
        let mut mode = CapMode::default();
        assert_eq!(mode.check_global(), Ok(()));
        mode.enter();
        mode.enter();
        assert_eq!(mode.check_global(), Err(CapError::CapMode));
    }

    #[test]
    fn beneath_paths() {
        assert_eq!(check_beneath(b"guest/disk.img"), Ok(()));
        assert_eq!(check_beneath(b"a/..b/c."), Ok(()));
        assert_eq!(check_beneath(b"/etc/passwd"), Err(CapError::NotCapable));
        assert_eq!(check_beneath(b".."), Err(CapError::NotCapable));
        assert_eq!(check_beneath(b"a/../../b"), Err(CapError::NotCapable));
        assert_eq!(check_beneath(b"a/.."), Err(CapError::NotCapable));
    }

    #[test]
    fn from_bits_rejects_undefined() {
        assert_eq!(Rights::from_bits(Rights::ALL.bits()), Some(Rights::ALL));
        assert_eq!(Rights::from_bits(1 << 12), None);
    }
}
