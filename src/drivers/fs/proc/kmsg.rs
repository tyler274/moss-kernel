use crate::{kernel::kmsg, sched::current_work};
use alloc::{boxed::Box, vec::Vec};
use async_trait::async_trait;
use libkernel::{
    fs::{
        FileType, InodeId, SimpleFile,
        attr::{FileAttr, FilePermissions},
    },
    proc::caps::CapabilitiesFlags,
};

pub struct ProcKmsgInode {
    id: InodeId,
    attr: FileAttr,
}

impl ProcKmsgInode {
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
impl SimpleFile for ProcKmsgInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn getattr(&self) -> libkernel::error::Result<FileAttr> {
        Ok(self.attr.clone())
    }

    async fn read(&self) -> libkernel::error::Result<Vec<u8>> {
        let has_cap_syslog = current_work()
            .creds
            .lock_save_irq()
            .caps()
            .is_capable(CapabilitiesFlags::CAP_SYSLOG);
        let raw = kmsg::snapshot();
        Ok(kmsg::scrub_kmsg_bytes(&raw, has_cap_syslog))
    }
}
