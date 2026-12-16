use alloc::{boxed::Box, format, string::String, vec::Vec};
use async_trait::async_trait;
use libkernel::{
    fs::{
        FileType, InodeId, SimpleFile,
        attr::{FileAttr, FilePermissions},
    },
    proc::caps::CapabilitiesFlags,
};
use libkernel_security::mitigations::{KptrRestrict, scrub_kptr};

use crate::sched::current_work;

pub struct ProcKallsymsInode {
    id: InodeId,
    attr: FileAttr,
}

impl ProcKallsymsInode {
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
impl SimpleFile for ProcKallsymsInode {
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
        let symbols: [(&str, char, u64); 3] = [
            ("kmain", 'T', crate::kmain as *const () as usize as u64),
            (
                "sys_prctl",
                'T',
                crate::process::prctl::sys_prctl as *const () as usize as u64,
            ),
            (
                "sys_ptrace",
                'T',
                crate::process::ptrace::sys_ptrace as *const () as usize as u64,
            ),
        ];
        let mut out = String::new();
        for (name, kind, addr) in symbols {
            let masked = scrub_kptr(addr, KptrRestrict::CapSyslogOnly, has_cap_syslog);
            out.push_str(&format!("{masked:016x} {kind} {name}\n"));
        }
        Ok(out.into_bytes())
    }
}
