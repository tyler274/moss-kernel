//! Device virtual filesystem (`devfs`) kernel facade.
//!
//! All directory, device-node, and stream logic lives in the pure-safe
//! `#![forbid(unsafe_code)]` crate `libkernel_fs_dev`.

use alloc::{boxed::Box, sync::Arc};
use async_trait::async_trait;
use libkernel::{
    error::{KernelError, Result},
    fs::{BlockDevice, Filesystem},
};
use log::warn;

use crate::{
    arch::ArchImpl,
    drivers::{Driver, FilesystemDriver},
    sync::OnceLock,
};

/// In-memory `devfs` bound to the kernel's CPU interrupt-save ops.
pub type DevFs = libkernel_fs_dev::DevFs<ArchImpl>;

/// The driver for the `devfs` filesystem itself.
pub struct DevFsDriver {}

impl DevFsDriver {
    #[must_use]
    pub fn new() -> Self {
        Self {}
    }
}

impl Default for DevFsDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl Driver for DevFsDriver {
    fn name(&self) -> &'static str {
        "devfs"
    }

    fn as_filesystem_driver(self: Arc<Self>) -> Option<Arc<dyn FilesystemDriver>> {
        Some(self)
    }
}

#[async_trait]
impl FilesystemDriver for DevFsDriver {
    async fn construct(
        &self,
        _fs_id: u64,
        device: Option<Box<dyn BlockDevice>>,
    ) -> Result<Arc<dyn Filesystem>> {
        if device.is_some() {
            warn!("devfs should have no backing store");
            return Err(KernelError::InvalidValue);
        }
        Ok(devfs())
    }
}

/// The single, global instance of the device filesystem.
static DEVFS_INSTANCE: OnceLock<Arc<DevFs>> = OnceLock::new();

/// Initializes and/or returns the global singleton `DevFs` instance.
pub fn devfs() -> Arc<DevFs> {
    DEVFS_INSTANCE
        .get_or_init(|| {
            log::info!("devfs initialized");
            DevFs::new()
        })
        .clone()
}
