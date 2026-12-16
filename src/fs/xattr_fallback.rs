//! In-memory fallback extended-attribute (`xattr`) store for filesystems that
//! return [`KernelError::NotSupported`] on native `Inode` xattr operations.

use alloc::{borrow::ToOwned, collections::BTreeMap, string::String, vec::Vec};
use libkernel::{
    error::{FsError, KernelError, Result},
    fs::InodeId,
};

use crate::sync::SpinLock;

/// POSIX `ENODATA` (`No data available`, `-61` on Linux x86_64/arm64).
pub const ENODATA_RET: usize = (-61isize) as usize;

static FALLBACK_XATTRS: SpinLock<BTreeMap<InodeId, BTreeMap<String, Vec<u8>>>> =
    SpinLock::new(BTreeMap::new());

pub fn setxattr(id: InodeId, name: &str, value: &[u8], create: bool, replace: bool) -> Result<()> {
    let mut store = FALLBACK_XATTRS.lock_save_irq();
    let map = store.entry(id).or_default();
    if let Some(slot) = map.get_mut(name) {
        if create {
            return Err(FsError::AlreadyExists.into());
        }
        *slot = value.to_vec();
        Ok(())
    } else {
        if replace {
            return Err(FsError::NotFound.into());
        }
        map.insert(name.to_owned(), value.to_vec());
        Ok(())
    }
}

pub fn getxattr(id: InodeId, name: &str) -> Result<Vec<u8>> {
    let store = FALLBACK_XATTRS.lock_save_irq();
    store
        .get(&id)
        .and_then(|map| map.get(name))
        .cloned()
        .ok_or(KernelError::Fs(FsError::NotFound))
}

pub fn listxattr(id: InodeId) -> Vec<String> {
    let store = FALLBACK_XATTRS.lock_save_irq();
    store
        .get(&id)
        .map(|map| map.keys().cloned().collect())
        .unwrap_or_default()
}

pub fn removexattr(id: InodeId, name: &str) -> Result<()> {
    let mut store = FALLBACK_XATTRS.lock_save_irq();
    let Some(map) = store.get_mut(&id) else {
        return Err(FsError::NotFound.into());
    };
    if map.remove(name).is_none() {
        return Err(FsError::NotFound.into());
    }
    if map.is_empty() {
        store.remove(&id);
    }
    Ok(())
}

pub fn clear_inode(id: InodeId) {
    FALLBACK_XATTRS.lock_save_irq().remove(&id);
}
