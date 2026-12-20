//! `sysfs` kernel facade delegating the static hierarchy to pure-safe
//! `#![forbid(unsafe_code)]` crate `libkernel_fs_sys`.

use alloc::{boxed::Box, sync::Arc};
use async_trait::async_trait;
use libkernel::{
    error::{KernelError, Result},
    fs::{BlockDevice, Filesystem},
};
pub use libkernel_fs_sys::SysFs;
use log::warn;

use crate::{drivers::Driver, fs::FilesystemDriver, sync::OnceLock};

static SYSFS_INSTANCE: OnceLock<Arc<SysFs>> = OnceLock::new();

/// Initializes and/or returns the global singleton [`SysFs`] instance.
pub fn sysfs() -> Arc<SysFs> {
    SYSFS_INSTANCE
        .get_or_init(|| {
            log::info!("sysfs initialized");
            SysFs::new()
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
