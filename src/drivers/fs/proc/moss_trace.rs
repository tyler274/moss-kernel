use alloc::{boxed::Box, sync::Arc, vec::Vec};
use async_trait::async_trait;
use core::any::Any;
use libkernel::{
    error::FsError,
    fs::{
        DirStream, FileType, Inode, InodeId, SimpleFile,
        attr::{FileAttr, FilePermissions},
        pathbuf::PathBuf,
    },
};

use crate::{kernel::perf, sync::SpinLock};

pub struct ProcMossTraceInode {
    id: InodeId,
    attr: FileAttr,
}

impl ProcMossTraceInode {
    pub fn new(id: InodeId) -> Self {
        Self {
            id,
            attr: FileAttr {
                file_type: FileType::File,
                permissions: FilePermissions::from_bits_retain(0o444),
                ..FileAttr::default()
            },
        }
    }
}

#[async_trait]
impl SimpleFile for ProcMossTraceInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn getattr(&self) -> libkernel::error::Result<FileAttr> {
        Ok(self.attr.clone())
    }

    async fn read(&self) -> libkernel::error::Result<Vec<u8>> {
        Ok(perf::export_moss_trace_bytes())
    }
}

pub struct ProcMossPerfInode {
    id: InodeId,
    attr: FileAttr,
}

impl ProcMossPerfInode {
    pub fn new(id: InodeId) -> Self {
        Self {
            id,
            attr: FileAttr {
                file_type: FileType::File,
                permissions: FilePermissions::from_bits_retain(0o444),
                ..FileAttr::default()
            },
        }
    }
}

#[async_trait]
impl SimpleFile for ProcMossPerfInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn getattr(&self) -> libkernel::error::Result<FileAttr> {
        Ok(self.attr.clone())
    }

    async fn read(&self) -> libkernel::error::Result<Vec<u8>> {
        Ok(perf::export_moss_perf_text().into_bytes())
    }
}

pub struct ProcMossWireInode {
    id: InodeId,
    attr: FileAttr,
    snapshot: SpinLock<Option<Vec<u8>>>,
}

impl ProcMossWireInode {
    pub fn new(id: InodeId) -> Self {
        Self {
            id,
            attr: FileAttr {
                file_type: FileType::File,
                permissions: FilePermissions::from_bits_retain(0o444),
                ..FileAttr::default()
            },
            snapshot: SpinLock::new(None),
        }
    }
}

#[async_trait]
impl Inode for ProcMossWireInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> libkernel::error::Result<usize> {
        let mut guard = self.snapshot.lock_save_irq();
        if offset == 0 || guard.is_none() {
            *guard = Some(perf::export_moss_wire_bytes());
        }
        let bytes = guard.as_deref().unwrap_or(&[]);
        let off = offset as usize;
        let end = usize::min(bytes.len().saturating_sub(off), buf.len());
        if end == 0 {
            // Keep the cached snapshot intact across EOF so multi-syscall readers
            // (`read_to_end` doing a trailing EOF probe after `RegFile::readat`)
            // never re-snapshot a longer frame stream past `off`.
            return Ok(0);
        }
        buf[..end].copy_from_slice(&bytes[off..off + end]);
        Ok(end)
    }

    async fn getattr(&self) -> libkernel::error::Result<FileAttr> {
        Ok(self.attr.clone())
    }

    async fn lookup(&self, _name: &str) -> libkernel::error::Result<Arc<dyn Inode>> {
        Err(FsError::NotADirectory.into())
    }

    async fn readdir(&self, _start_offset: u64) -> libkernel::error::Result<Box<dyn DirStream>> {
        Err(FsError::NotADirectory.into())
    }

    async fn readlink(&self) -> libkernel::error::Result<PathBuf> {
        Err(FsError::InvalidInput.into())
    }

    async fn follow_link(&self) -> libkernel::error::Result<Option<Arc<dyn Inode>>> {
        Ok(None)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}
