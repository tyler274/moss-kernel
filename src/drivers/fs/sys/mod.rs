//! `sysfs` kernel facade delegating the static hierarchy and `/sys/block`
//! attribute dispatch to pure-safe `#![forbid(unsafe_code)]` crate
//! `libkernel_fs_sys`.

pub mod cpufreq;

use alloc::{boxed::Box, collections::BTreeMap, string::String, sync::Arc, vec::Vec};
use async_trait::async_trait;
use libkernel::{
    error::{KernelError, Result},
    fs::{BlockDevice, Filesystem},
};
pub use libkernel_fs_sys::{
    SysFs, SysfsAttrOps, SysfsBlockProvider, SysfsClassEntryKind, SysfsClassProvider,
};
use log::warn;

use crate::{
    drivers::Driver,
    fs::FilesystemDriver,
    sync::{OnceLock, SpinLock},
};

type BlockAttrMap = BTreeMap<String, BTreeMap<String, Arc<dyn SysfsAttrOps>>>;

struct KernelBlockRegistry;

static BLOCK_REGISTRY: SpinLock<BlockAttrMap> = SpinLock::new(BTreeMap::new());

impl SysfsBlockProvider for KernelBlockRegistry {
    fn devices(&self) -> Vec<String> {
        BLOCK_REGISTRY.lock_save_irq().keys().cloned().collect()
    }

    fn attrs(&self, dev: &str) -> Option<Vec<String>> {
        BLOCK_REGISTRY
            .lock_save_irq()
            .get(dev)
            .map(|m| m.keys().cloned().collect())
    }

    fn lookup_attr(&self, dev: &str, attr: &str) -> Option<Arc<dyn SysfsAttrOps>> {
        BLOCK_REGISTRY
            .lock_save_irq()
            .get(dev)
            .and_then(|m| m.get(attr).cloned())
    }
}

static SYSFS_INSTANCE: OnceLock<Arc<SysFs>> = OnceLock::new();

fn is_valid_sysfs_segment(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains('/') && !name.contains('\0')
}

/// Registers a `/sys/block/<dev_name>/<attr_name>` attribute handler.
///
/// Safe to invoke either before or after [`sysfs`] is first initialized.
pub fn register_block_attr(
    dev_name: &str,
    attr_name: &str,
    ops: Arc<dyn SysfsAttrOps>,
) -> Result<()> {
    if !is_valid_sysfs_segment(dev_name) || !is_valid_sysfs_segment(attr_name) {
        return Err(KernelError::InvalidValue);
    }
    let mut reg = BLOCK_REGISTRY.lock_save_irq();
    reg.entry(String::from(dev_name))
        .or_default()
        .insert(String::from(attr_name), ops);
    Ok(())
}

type ClassAttrMap = BTreeMap<Vec<String>, Arc<dyn SysfsAttrOps>>;

struct KernelClassRegistry;

static CLASS_REGISTRY: SpinLock<ClassAttrMap> = SpinLock::new(BTreeMap::new());

fn tree_children(
    reg: &ClassAttrMap,
    path: &[String],
) -> Option<Vec<(String, SysfsClassEntryKind)>> {
    let mut out: BTreeMap<String, SysfsClassEntryKind> = BTreeMap::new();
    for key in reg.keys() {
        if key.len() <= path.len() || key[..path.len()] != *path {
            continue;
        }
        let kind = if key.len() == path.len() + 1 {
            SysfsClassEntryKind::Attr
        } else {
            SysfsClassEntryKind::Dir
        };
        out.entry(key[path.len()].clone()).or_insert(kind);
    }
    if out.is_empty() && !path.is_empty() {
        None
    } else {
        Some(out.into_iter().collect())
    }
}

impl SysfsClassProvider for KernelClassRegistry {
    fn children(&self, path: &[String]) -> Option<Vec<(String, SysfsClassEntryKind)>> {
        tree_children(&CLASS_REGISTRY.lock_save_irq(), path)
    }

    fn lookup_attr(&self, path: &[String]) -> Option<Arc<dyn SysfsAttrOps>> {
        CLASS_REGISTRY.lock_save_irq().get(path).cloned()
    }
}

struct KernelDevicesRegistry;
static DEVICES_REGISTRY: SpinLock<ClassAttrMap> = SpinLock::new(BTreeMap::new());

impl SysfsClassProvider for KernelDevicesRegistry {
    fn children(&self, path: &[String]) -> Option<Vec<(String, SysfsClassEntryKind)>> {
        tree_children(&DEVICES_REGISTRY.lock_save_irq(), path)
    }

    fn lookup_attr(&self, path: &[String]) -> Option<Arc<dyn SysfsAttrOps>> {
        DEVICES_REGISTRY.lock_save_irq().get(path).cloned()
    }
}

struct KernelBusRegistry;
static BUS_REGISTRY: SpinLock<ClassAttrMap> = SpinLock::new(BTreeMap::new());

impl SysfsClassProvider for KernelBusRegistry {
    fn children(&self, path: &[String]) -> Option<Vec<(String, SysfsClassEntryKind)>> {
        tree_children(&BUS_REGISTRY.lock_save_irq(), path)
    }

    fn lookup_attr(&self, path: &[String]) -> Option<Arc<dyn SysfsAttrOps>> {
        BUS_REGISTRY.lock_save_irq().get(path).cloned()
    }
}

/// Registers a `/sys/class/<path...>` attribute handler (e.g.
/// `["infiniband", "moss0", "ports", "1", "state"]`).
///
/// Safe to invoke either before or after [`sysfs`] is first initialized.
pub fn register_class_attr(path: &[&str], ops: Arc<dyn SysfsAttrOps>) -> Result<()> {
    if path.is_empty() || !path.iter().all(|s| is_valid_sysfs_segment(s)) {
        return Err(KernelError::InvalidValue);
    }
    let key: Vec<String> = path.iter().map(|s| String::from(*s)).collect();
    CLASS_REGISTRY.lock_save_irq().insert(key, ops);
    Ok(())
}

/// Registers a `/sys/devices/<path...>` attribute handler (e.g.
/// `["system", "cpu", "cpu0", "cpufreq", "scaling_governor"]`).
pub fn register_device_attr(path: &[&str], ops: Arc<dyn SysfsAttrOps>) -> Result<()> {
    if path.is_empty() || !path.iter().all(|s| is_valid_sysfs_segment(s)) {
        return Err(KernelError::InvalidValue);
    }
    let key: Vec<String> = path.iter().map(|s| String::from(*s)).collect();
    DEVICES_REGISTRY.lock_save_irq().insert(key, ops);
    Ok(())
}

/// Registers a `/sys/bus/<path...>` attribute handler (e.g.
/// `["platform", "drivers", "amd_x3d_vcache", "AMDI0101:00", "amd_x3d_mode"]`).
pub fn register_bus_attr(path: &[&str], ops: Arc<dyn SysfsAttrOps>) -> Result<()> {
    if path.is_empty() || !path.iter().all(|s| is_valid_sysfs_segment(s)) {
        return Err(KernelError::InvalidValue);
    }
    let key: Vec<String> = path.iter().map(|s| String::from(*s)).collect();
    BUS_REGISTRY.lock_save_irq().insert(key, ops);
    Ok(())
}

/// Initializes and/or returns the global singleton [`SysFs`] instance.
pub fn sysfs() -> Arc<SysFs> {
    SYSFS_INSTANCE
        .get_or_init(|| {
            log::info!("sysfs initialized");
            cpufreq::register_default_sysfs();
            SysFs::with_all_providers(
                Arc::new(KernelBlockRegistry),
                Arc::new(KernelClassRegistry),
                Arc::new(KernelDevicesRegistry),
                Arc::new(KernelBusRegistry),
            )
        })
        .clone()
}

pub struct SysFsDriver;

impl SysFsDriver {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Default for SysFsDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl Driver for SysFsDriver {
    fn name(&self) -> &'static str {
        "sysfs"
    }

    fn as_filesystem_driver(self: Arc<Self>) -> Option<Arc<dyn FilesystemDriver>> {
        Some(self)
    }
}

#[async_trait]
impl FilesystemDriver for SysFsDriver {
    async fn construct(
        &self,
        _fs_id: u64,
        device: Option<Box<dyn BlockDevice>>,
    ) -> Result<Arc<dyn Filesystem>> {
        if device.is_some() {
            warn!("sysfs should not be constructed with a block device");
            return Err(KernelError::InvalidValue);
        }
        Ok(sysfs())
    }
}

#[cfg(test)]
mod tests {
    use super::is_valid_sysfs_segment;
    use moss_macros::ktest;

    #[ktest]
    fn sysfs_segment_validation_rejects_traversal_and_empty() {
        assert!(is_valid_sysfs_segment("zram0"));
        assert!(is_valid_sysfs_segment("mm_stat"));
        assert!(is_valid_sysfs_segment(".hidden"));
        for bad in ["", ".", "..", "a/b", "/zram0", "zram0/", "a\0b"] {
            assert!(!is_valid_sysfs_segment(bad), "expected reject for {bad:?}");
        }
    }
}
