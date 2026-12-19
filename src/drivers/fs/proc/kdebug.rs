use alloc::{boxed::Box, string::String, vec::Vec};
use async_trait::async_trait;
use core::fmt::Write;
use libkernel::fs::{
    FileType, InodeId, SimpleFile,
    attr::{FileAttr, FilePermissions},
};

use crate::{kernel::kmsg, memory::heap};

pub struct ProcKdebugInode {
    id: InodeId,
    attr: FileAttr,
}

impl ProcKdebugInode {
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
impl SimpleFile for ProcKdebugInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn getattr(&self) -> libkernel::error::Result<FileAttr> {
        Ok(self.attr.clone())
    }

    async fn read(&self) -> libkernel::error::Result<Vec<u8>> {
        let mut out = String::new();
        let _ = heap::format_health_report(&mut out);

        let (written, buffered, dropped) = kmsg::stats();
        let _ = writeln!(
            out,
            "kmsg: capacity={} written={} buffered={} dropped={}",
            kmsg::KMSG_CAPACITY,
            written,
            buffered,
            dropped
        );

        #[cfg(target_arch = "x86_64")]
        {
            let _ = crate::arch::x86_64::debug::format_debug_status(&mut out);
        }

        let _ = crate::process::partition::format_partition_health_report(&mut out);
        let _ = crate::kernel::memguard::format_status(&mut out);

        Ok(out.into_bytes())
    }
}
