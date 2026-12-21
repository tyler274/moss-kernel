//! Read-only `/proc/driver/nvidia/*` procfs directory tree.
//!
//! Formatting and path classification live in the pure-safe `moss-nv-shim` crate.

use alloc::{boxed::Box, format, string::String, string::ToString, sync::Arc, vec::Vec};
use async_trait::async_trait;
use core::any::Any;
use libkernel::{
    error::{FsError, Result},
    fs::{
        DirStream, Dirent, FileType, Inode, InodeId, PROCFS_ID, SimpleDirStream, SimpleFile,
        attr::{FileAttr, FilePermissions},
    },
};
use moss_nv_shim::procfs::{
    NVIDIA_PROC_STATIC_ENTRIES, NvidiaProcEntry, ProcGpuInfo, format_gpu_information,
    format_params, format_registry, format_version, parse_nvidia_proc_entry,
};

use crate::drivers::fs::proc::get_inode_id;
use crate::drivers::gpu::nvidia::chardev::{NvidiaGpuSummary, attached_gpus};

fn dir_attr() -> FileAttr {
    FileAttr {
        file_type: FileType::Directory,
        permissions: FilePermissions::from_bits_retain(0o555),
        ..FileAttr::default()
    }
}

fn file_attr() -> FileAttr {
    FileAttr {
        file_type: FileType::File,
        permissions: FilePermissions::from_bits_retain(0o444),
        ..FileAttr::default()
    }
}

fn bdf_dir_name(g: &NvidiaGpuSummary) -> String {
    format!("0000:{:02x}:{:02x}.{}", g.bus, g.device, g.function)
}

/// `/proc/driver/` directory containing `nvidia/`.
pub struct ProcDriverDirInode {
    id: InodeId,
}

impl ProcDriverDirInode {
    pub fn new(id: InodeId) -> Self {
        Self { id }
    }
}

#[async_trait]
impl Inode for ProcDriverDirInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        if name == "nvidia" {
            return Ok(Arc::new(ProcNvidiaDirInode::new(
                InodeId::from_fsid_and_inodeid(
                    self.id.fs_id(),
                    get_inode_id(&["driver", "nvidia"]),
                ),
            )));
        }
        Err(FsError::NotFound.into())
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(dir_attr())
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let entries = alloc::vec![Dirent::new(
            "nvidia".to_string(),
            InodeId::from_fsid_and_inodeid(PROCFS_ID, get_inode_id(&["driver", "nvidia"])),
            FileType::Directory,
            1,
        )];
        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct ProcNvidiaDirInode {
    id: InodeId,
}

impl ProcNvidiaDirInode {
    fn new(id: InodeId) -> Self {
        Self { id }
    }
}

#[async_trait]
impl Inode for ProcNvidiaDirInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        let entry = parse_nvidia_proc_entry(name).ok_or(FsError::NotFound)?;
        let inode_id = InodeId::from_fsid_and_inodeid(
            self.id.fs_id(),
            get_inode_id(&["driver", "nvidia", name]),
        );
        match entry {
            NvidiaProcEntry::Version => Ok(Arc::new(ProcNvidiaTextInode {
                id: inode_id,
                kind: NvidiaTextKind::Version,
            })),
            NvidiaProcEntry::Params => Ok(Arc::new(ProcNvidiaTextInode {
                id: inode_id,
                kind: NvidiaTextKind::Params,
            })),
            NvidiaProcEntry::Registry => Ok(Arc::new(ProcNvidiaTextInode {
                id: inode_id,
                kind: NvidiaTextKind::Registry,
            })),
            NvidiaProcEntry::GpusDir => Ok(Arc::new(ProcNvidiaGpusDirInode { id: inode_id })),
        }
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(dir_attr())
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let mut entries = Vec::with_capacity(NVIDIA_PROC_STATIC_ENTRIES.len());
        for (idx, &name) in NVIDIA_PROC_STATIC_ENTRIES.iter().enumerate() {
            let ftype = if name == "gpus" {
                FileType::Directory
            } else {
                FileType::File
            };
            entries.push(Dirent::new(
                name.to_string(),
                InodeId::from_fsid_and_inodeid(
                    PROCFS_ID,
                    get_inode_id(&["driver", "nvidia", name]),
                ),
                ftype,
                (idx + 1) as u64,
            ));
        }
        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct ProcNvidiaGpusDirInode {
    id: InodeId,
}

#[async_trait]
impl Inode for ProcNvidiaGpusDirInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        let gpus = attached_gpus();
        let (idx, _) = gpus
            .iter()
            .enumerate()
            .find(|(_, g)| bdf_dir_name(g) == name)
            .ok_or(FsError::NotFound)?;
        Ok(Arc::new(ProcNvidiaGpuEntryDirInode {
            id: InodeId::from_fsid_and_inodeid(
                self.id.fs_id(),
                get_inode_id(&["driver", "nvidia", "gpus", name]),
            ),
            gpu_idx: idx,
            bdf_name: name.to_string(),
        }))
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(dir_attr())
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let gpus = attached_gpus();
        let mut entries = Vec::with_capacity(gpus.len());
        for (idx, g) in gpus.iter().enumerate() {
            let name = bdf_dir_name(g);
            let inode_id = InodeId::from_fsid_and_inodeid(
                PROCFS_ID,
                get_inode_id(&["driver", "nvidia", "gpus", &name]),
            );
            entries.push(Dirent::new(
                name,
                inode_id,
                FileType::Directory,
                (idx + 1) as u64,
            ));
        }
        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct ProcNvidiaGpuEntryDirInode {
    id: InodeId,
    gpu_idx: usize,
    bdf_name: String,
}

#[async_trait]
impl Inode for ProcNvidiaGpuEntryDirInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        if name != "information" {
            return Err(FsError::NotFound.into());
        }
        Ok(Arc::new(ProcNvidiaTextInode {
            id: InodeId::from_fsid_and_inodeid(
                self.id.fs_id(),
                get_inode_id(&["driver", "nvidia", "gpus", &self.bdf_name, "information"]),
            ),
            kind: NvidiaTextKind::GpuInfo(self.gpu_idx),
        }))
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(dir_attr())
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let entries = alloc::vec![Dirent::new(
            "information".to_string(),
            InodeId::from_fsid_and_inodeid(
                PROCFS_ID,
                get_inode_id(&["driver", "nvidia", "gpus", &self.bdf_name, "information"]),
            ),
            FileType::File,
            1,
        )];
        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

enum NvidiaTextKind {
    Version,
    Params,
    Registry,
    GpuInfo(usize),
}

struct ProcNvidiaTextInode {
    id: InodeId,
    kind: NvidiaTextKind,
}

#[async_trait]
impl SimpleFile for ProcNvidiaTextInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(file_attr())
    }

    async fn read(&self) -> Result<Vec<u8>> {
        let mut out = String::new();
        let res = match self.kind {
            NvidiaTextKind::Version => format_version(&mut out),
            NvidiaTextKind::Params => format_params(&mut out, attached_gpus().len()),
            NvidiaTextKind::Registry => format_registry(&mut out, attached_gpus().len()),
            NvidiaTextKind::GpuInfo(idx) => {
                let gpus = attached_gpus();
                let Some(g) = gpus.get(idx) else {
                    return Err(FsError::NotFound.into());
                };
                format_gpu_information(
                    &mut out,
                    &ProcGpuInfo {
                        domain: 0,
                        bus: g.bus,
                        device: g.device,
                        function: g.function,
                        vendor_id: g.vendor_id,
                        device_id: g.device_id,
                        chip_id: g.chip_id,
                        arch_name: g.arch_name,
                        chip_name: g.chip_name,
                        marketing_name: g.marketing_name,
                        bar0_bytes: g.bar0_size,
                        bar1_bytes: g.bar1_size,
                        wpr2_present: g.wpr2_present,
                        gsp_rm_supported: g.gsp_rm_supported,
                        gsp_boot_phase: g.gsp_boot_phase,
                    },
                )
            }
        };
        let _ = res;
        Ok(out.into_bytes())
    }
}
