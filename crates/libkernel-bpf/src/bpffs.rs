//! `/sys/fs/bpf` (`bpffs`) pin table model for programs, maps, links, token mounts,
//! and sized file-backed arenas (`#![no_std]`, `#![forbid(unsafe_code)]`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::uapi::BpfError;

/// Maximum byte length of a relative `bpffs` pin path.
pub const BPFFS_MAX_PATH_LEN: usize = 255;
/// Maximum byte length of any single path component in `bpffs`.
pub const BPFFS_MAX_COMPONENT_LEN: usize = 128;

/// Kernel object pinned inside `/sys/fs/bpf`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BpffsObject {
    /// Pinned BPF program ID.
    Prog(u64),
    /// Pinned BPF map ID.
    Map(u64),
    /// Pinned BPF link ID.
    Link(u64),
    /// Pinned `BPF_TOKEN_CREATE` mount token ID.
    TokenMount(u64),
    /// Sized file-backed `BPF_MAP_TYPE_ARENA` object.
    Arena {
        /// Unique arena map identifier.
        id: u64,
        /// Exposed virtual file size in bytes (up to 4 GiB).
        size: u64,
    },
}

impl BpffsObject {
    /// Logical file size exposed via `stat(2)` on `bpffs` (`0` for non-arena objects).
    #[inline]
    pub const fn file_size(self) -> u64 {
        match self {
            Self::Arena { size, .. } => size,
            _ => 0,
        }
    }
}

/// Validates a relative `bpffs` pin path.
///
/// Rejects empty paths, leading/trailing/duplicate slashes, `.` and `..` traversal
/// components, NUL bytes, backslashes, ASCII control characters, overlong components
/// (`> 128` bytes), and overlong paths (`> 255` bytes).
pub fn validate_pin_path(path: &str) -> Result<(), BpfError> {
    if path.is_empty() {
        return Err(BpfError::InvalidArg);
    }
    if path.len() > BPFFS_MAX_PATH_LEN {
        return Err(BpfError::NameTooLong);
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err(BpfError::InvalidArg);
    }
    if path
        .bytes()
        .any(|b| b == 0 || b == b'\\' || b < 0x20 || b == 0x7f)
    {
        return Err(BpfError::InvalidArg);
    }
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return Err(BpfError::InvalidArg);
        }
        if comp.len() > BPFFS_MAX_COMPONENT_LEN {
            return Err(BpfError::NameTooLong);
        }
    }
    Ok(())
}

/// Entry stored inside [`BpffsTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PinEntry {
    obj: BpffsObject,
    /// Number of active references (starts at `1` for the namespace pin).
    refs: u64,
}

/// Pure-safe `/sys/fs/bpf` namespace and pin reference-count table.
#[derive(Clone, Debug, Default)]
pub struct BpffsTable {
    entries: BTreeMap<String, PinEntry>,
}

impl BpffsTable {
    /// Creates an empty `bpffs` pin table.
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Number of currently pinned entries.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when no objects are pinned.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Pins `obj` at relative path `path` with initial pin refcount `1`.
    pub fn pin(&mut self, path: &str, obj: BpffsObject) -> Result<(), BpfError> {
        validate_pin_path(path)?;
        if self.entries.contains_key(path) {
            return Err(BpfError::Exist);
        }
        self.entries
            .insert(String::from(path), PinEntry { obj, refs: 1 });
        Ok(())
    }

    /// Looks up a pinned object by relative path without modifying its refcount.
    pub fn lookup(&self, path: &str) -> Result<BpffsObject, BpfError> {
        validate_pin_path(path)?;
        self.entries.get(path).map(|e| e.obj).ok_or(BpfError::NoEnt)
    }

    /// Opens a pinned object handle, incrementing its refcount.
    pub fn get(&mut self, path: &str) -> Result<BpffsObject, BpfError> {
        validate_pin_path(path)?;
        let entry = self.entries.get_mut(path).ok_or(BpfError::NoEnt)?;
        entry.refs = entry.refs.checked_add(1).ok_or(BpfError::Overflow)?;
        Ok(entry.obj)
    }

    /// Drops one active reference acquired via [`Self::get`].
    ///
    /// Never drops below the namespace pin count (`1`); call [`Self::unpin`] to remove
    /// the path binding itself.
    pub fn put(&mut self, path: &str) -> Result<u64, BpfError> {
        validate_pin_path(path)?;
        let entry = self.entries.get_mut(path).ok_or(BpfError::NoEnt)?;
        if entry.refs <= 1 {
            return Err(BpfError::InvalidArg);
        }
        entry.refs -= 1;
        Ok(entry.refs)
    }

    /// Returns the current reference count of `path`.
    pub fn refcount(&self, path: &str) -> Result<u64, BpfError> {
        validate_pin_path(path)?;
        self.entries
            .get(path)
            .map(|e| e.refs)
            .ok_or(BpfError::NoEnt)
    }

    /// Returns the exposed virtual file size of `path` (non-zero for sized file-backed arenas).
    pub fn stat_size(&self, path: &str) -> Result<u64, BpfError> {
        Ok(self.lookup(path)?.file_size())
    }

    /// Unpins `path` from the namespace.
    ///
    /// Returns [`BpfError::Busy`] if additional handles acquired via [`Self::get`] are
    /// still open (`refs > 1`). Otherwise removes the entry and returns its [`BpffsObject`].
    pub fn unpin(&mut self, path: &str) -> Result<BpffsObject, BpfError> {
        validate_pin_path(path)?;
        let entry = self.entries.get(path).ok_or(BpfError::NoEnt)?;
        if entry.refs > 1 {
            return Err(BpfError::Busy);
        }
        self.entries
            .remove(path)
            .map(|e| e.obj)
            .ok_or(BpfError::NoEnt)
    }

    /// Returns all currently pinned `(path, object)` pairs in sorted lexicographic order.
    pub fn list(&self) -> Vec<(String, BpffsObject)> {
        self.entries
            .iter()
            .map(|(k, v)| (k.clone(), v.obj))
            .collect()
    }
}
