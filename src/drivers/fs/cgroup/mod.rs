//! cgroup v2 virtual filesystem kernel facade.
//!
//! All hierarchy, limit, freeze, and control-file logic lives in the pure-safe
//! `#![forbid(unsafe_code)]` crate `libkernel_fs_cgroup`. This module wires
//! that state machine to kernel process lookups, signal delivery, and the
//! global mounted singleton.

use alloc::{boxed::Box, string::String, sync::Arc, vec::Vec};
use async_trait::async_trait;
use libkernel::{
    error::{KernelError, Result},
    fs::{BlockDevice, Filesystem},
};
use libkernel_fs_cgroup::CgroupHost;
use log::warn;

use crate::{
    arch::ArchImpl,
    drivers::Driver,
    fs::FilesystemDriver,
    process::{
        Tid, find_task_by_tid,
        thread_group::{Tgid, ThreadGroup, signal::SigId},
    },
    sched::current_work,
    sync::OnceLock,
};

/// Kernel process-table adapter for [`libkernel_fs_cgroup::CgroupFs`].
pub struct KernelCgroupHost;

impl CgroupHost for KernelCgroupHost {
    fn current_tgid(&self) -> u32 {
        current_work().process.tgid.value()
    }

    fn current_tid(&self) -> u32 {
        current_work().tid.value()
    }

    fn tgid_exists(&self, tgid: u32) -> bool {
        ThreadGroup::get(Tgid(tgid)).is_some()
    }

    fn task_tgid(&self, tid: u32) -> Option<u32> {
        find_task_by_tid(Tid(tid)).map(|task| task.process.tgid.value())
    }

    fn tids_for_tgid(&self, tgid: u32) -> Vec<u32> {
        let Some(tg) = ThreadGroup::get(Tgid(tgid)) else {
            return Vec::new();
        };
        tg.tasks
            .lock_save_irq()
            .iter()
            .filter_map(|(tid, task)| task.upgrade().map(|_| tid.value()))
            .collect()
    }

    fn kill_tgid(&self, tgid: u32) {
        if let Some(tg) = ThreadGroup::get(Tgid(tgid)) {
            tg.deliver_signal(SigId::SIGKILL);
        }
    }
}

/// Mounted cgroup v2 filesystem bound to kernel CPU ops and process hooks.
pub type CgroupFs = libkernel_fs_cgroup::CgroupFs<ArchImpl, KernelCgroupHost>;

static CGROUPFS_INSTANCE: OnceLock<Arc<CgroupFs>> = OnceLock::new();

/// Initializes and/or returns the global singleton [`CgroupFs`] instance.
pub fn cgroupfs() -> Arc<CgroupFs> {
    CGROUPFS_INSTANCE
        .get_or_init(|| {
            log::info!("cgroupfs initialized");
            CgroupFs::new(KernelCgroupHost)
        })
        .clone()
}

pub fn register_thread_group(tg: &Arc<ThreadGroup>, parent: Option<&Arc<ThreadGroup>>) {
    cgroupfs().register_tgid(tg.tgid.value(), parent.map(|p| p.tgid.value()));
}

pub fn unregister_thread_group(tgid: Tgid) {
    cgroupfs().unregister_tgid(tgid.value());
}

pub fn cgroup_path_for_thread_group(tgid: Tgid) -> String {
    cgroupfs().path_for_tgid(tgid.value())
}

pub struct CgroupFsDriver;

impl CgroupFsDriver {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Default for CgroupFsDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl Driver for CgroupFsDriver {
    fn name(&self) -> &'static str {
        "cgroupfs"
    }

    fn as_filesystem_driver(self: Arc<Self>) -> Option<Arc<dyn FilesystemDriver>> {
        Some(self)
    }
}

#[async_trait]
impl FilesystemDriver for CgroupFsDriver {
    async fn construct(
        &self,
        _fs_id: u64,
        device: Option<Box<dyn BlockDevice>>,
    ) -> Result<Arc<dyn Filesystem>> {
        if device.is_some() {
            warn!("cgroupfs should not be constructed with a block device");
            return Err(KernelError::InvalidValue);
        }
        Ok(cgroupfs())
    }
}
