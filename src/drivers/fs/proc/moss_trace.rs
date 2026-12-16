use alloc::{boxed::Box, vec::Vec};
use async_trait::async_trait;
use libkernel::fs::{
    FileType, InodeId, SimpleFile,
    attr::{FileAttr, FilePermissions},
};

use crate::kernel::perf;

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
