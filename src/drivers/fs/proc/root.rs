use crate::drivers::fs::proc::cmdline::ProcCmdlineInode;
use crate::drivers::fs::proc::get_inode_id;
use crate::drivers::fs::proc::kallsyms::ProcKallsymsInode;
use crate::drivers::fs::proc::kdebug::ProcKdebugInode;
use crate::drivers::fs::proc::kmsg::ProcKmsgInode;
use crate::drivers::fs::proc::meminfo::ProcMeminfoInode;
use crate::drivers::fs::proc::moss_trace::{
    ProcMossPerfInode, ProcMossTraceInode, ProcMossWireInode,
};
use crate::drivers::fs::proc::nvidia::ProcDriverDirInode;
use crate::drivers::fs::proc::stat::ProcStatInode;
use crate::drivers::fs::proc::task::ProcTaskInode;
use crate::process::thread_group::pid::PidT;
use crate::process::{TASK_LIST, TaskDescriptor, Tid, find_task_by_tid};
use crate::sched::current_work;
use alloc::boxed::Box;
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec::Vec;
use async_trait::async_trait;
use libkernel::error;
use libkernel::error::FsError;
use libkernel::fs::attr::{FileAttr, FilePermissions};
use libkernel::fs::{DirStream, Dirent, FileType, Inode, InodeId, PROCFS_ID, SimpleDirStream};
use libkernel_proc_dir::{PROC_ROOT_MODE, ProcRootEntry, parse_proc_root_entry};

pub struct ProcRootInode {
    id: InodeId,
    attr: FileAttr,
}

impl ProcRootInode {
    pub fn new() -> Self {
        Self {
            id: InodeId::from_fsid_and_inodeid(PROCFS_ID, 0),
            attr: FileAttr {
                file_type: FileType::Directory,
                permissions: FilePermissions::from_bits_retain(PROC_ROOT_MODE),
                ..FileAttr::default()
            },
        }
    }
}

#[async_trait]
impl Inode for ProcRootInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn lookup(&self, name: &str) -> error::Result<Arc<dyn Inode>> {
        let current = current_work();

        let desc = match parse_proc_root_entry(name).ok_or(FsError::NotFound)? {
            ProcRootEntry::Self_ => {
                // FIXME: The group leader may have exited.
                TaskDescriptor::from_tgid_tid(current.pgid(), Tid::from_tgid(current.pgid()))
            }
            ProcRootEntry::ThreadSelf => current.descriptor(),
            ProcRootEntry::Stat => {
                return Ok(Arc::new(ProcStatInode::new(
                    InodeId::from_fsid_and_inodeid(self.id.fs_id(), get_inode_id(&["stat"])),
                )));
            }
            ProcRootEntry::Meminfo => {
                return Ok(Arc::new(ProcMeminfoInode::new(
                    InodeId::from_fsid_and_inodeid(self.id.fs_id(), get_inode_id(&["meminfo"])),
                )));
            }
            ProcRootEntry::Cmdline => {
                return Ok(Arc::new(ProcCmdlineInode::new(
                    InodeId::from_fsid_and_inodeid(self.id.fs_id(), get_inode_id(&["cmdline"])),
                )));
            }
            ProcRootEntry::Kmsg => {
                return Ok(Arc::new(ProcKmsgInode::new(
                    InodeId::from_fsid_and_inodeid(self.id.fs_id(), get_inode_id(&["kmsg"])),
                )));
            }
            ProcRootEntry::Kdebug => {
                return Ok(Arc::new(ProcKdebugInode::new(
                    InodeId::from_fsid_and_inodeid(self.id.fs_id(), get_inode_id(&["kdebug"])),
                )));
            }
            ProcRootEntry::Kallsyms => {
                return Ok(Arc::new(ProcKallsymsInode::new(
                    InodeId::from_fsid_and_inodeid(self.id.fs_id(), get_inode_id(&["kallsyms"])),
                )));
            }
            ProcRootEntry::MossTrace => {
                return Ok(Arc::new(ProcMossTraceInode::new(
                    InodeId::from_fsid_and_inodeid(self.id.fs_id(), get_inode_id(&["moss_trace"])),
                )));
            }
            ProcRootEntry::MossPerf => {
                return Ok(Arc::new(ProcMossPerfInode::new(
                    InodeId::from_fsid_and_inodeid(self.id.fs_id(), get_inode_id(&["moss_perf"])),
                )));
            }
            ProcRootEntry::MossWire => {
                return Ok(Arc::new(ProcMossWireInode::new(
                    InodeId::from_fsid_and_inodeid(self.id.fs_id(), get_inode_id(&["moss_wire"])),
                )));
            }
            ProcRootEntry::Driver => {
                return Ok(Arc::new(ProcDriverDirInode::new(
                    InodeId::from_fsid_and_inodeid(self.id.fs_id(), get_inode_id(&["driver"])),
                )));
            }
            ProcRootEntry::Pid(pid) => find_task_by_tid(Tid::from_pid_t(pid as PidT))
                .ok_or(FsError::NotFound)?
                .descriptor(),
        };

        Ok(Arc::new(ProcTaskInode::new(
            desc.tid(),
            false,
            InodeId::from_fsid_and_inodeid(self.id.fs_id(), get_inode_id(&[name])),
        )))
    }

    async fn getattr(&self) -> error::Result<FileAttr> {
        Ok(self.attr.clone())
    }

    async fn readdir(&self, start_offset: u64) -> error::Result<Box<dyn DirStream>> {
        let mut entries: Vec<Dirent> = Vec::new();
        // Gather task list under interrupt-safe lock.
        let task_list = TASK_LIST.lock_save_irq();
        for (tid, _) in task_list
            .iter()
            .filter(|(_, task)| task.upgrade().is_some())
        {
            let name = tid.value().to_string();
            let inode_id = InodeId::from_fsid_and_inodeid(
                PROCFS_ID,
                get_inode_id(&[&tid.value().to_string()]),
            );
            let next_offset = (entries.len() + 1) as u64;
            entries.push(Dirent::new(
                name,
                inode_id,
                FileType::Directory,
                next_offset,
            ));
        }

        let current = current_work();

        entries.push(Dirent::new(
            "self".to_string(),
            InodeId::from_fsid_and_inodeid(
                PROCFS_ID,
                get_inode_id(&[&current.descriptor().tgid().value().to_string()]),
            ),
            FileType::Directory,
            (entries.len() + 1) as u64,
        ));
        entries.push(Dirent::new(
            "thread-self".to_string(),
            InodeId::from_fsid_and_inodeid(
                PROCFS_ID,
                get_inode_id(&[&current.descriptor().tid().value().to_string()]),
            ),
            FileType::Directory,
            (entries.len() + 1) as u64,
        ));
        entries.push(Dirent::new(
            "stat".to_string(),
            InodeId::from_fsid_and_inodeid(PROCFS_ID, get_inode_id(&["stat"])),
            FileType::File,
            (entries.len() + 1) as u64,
        ));
        entries.push(Dirent::new(
            "meminfo".to_string(),
            InodeId::from_fsid_and_inodeid(PROCFS_ID, get_inode_id(&["meminfo"])),
            FileType::File,
            (entries.len() + 1) as u64,
        ));
        entries.push(Dirent::new(
            "cmdline".to_string(),
            InodeId::from_fsid_and_inodeid(PROCFS_ID, get_inode_id(&["cmdline"])),
            FileType::File,
            (entries.len() + 1) as u64,
        ));
        entries.push(Dirent::new(
            "kmsg".to_string(),
            InodeId::from_fsid_and_inodeid(PROCFS_ID, get_inode_id(&["kmsg"])),
            FileType::File,
            (entries.len() + 1) as u64,
        ));
        entries.push(Dirent::new(
            "kdebug".to_string(),
            InodeId::from_fsid_and_inodeid(PROCFS_ID, get_inode_id(&["kdebug"])),
            FileType::File,
            (entries.len() + 1) as u64,
        ));
        entries.push(Dirent::new(
            "kallsyms".to_string(),
            InodeId::from_fsid_and_inodeid(PROCFS_ID, get_inode_id(&["kallsyms"])),
            FileType::File,
            (entries.len() + 1) as u64,
        ));
        entries.push(Dirent::new(
            "moss_trace".to_string(),
            InodeId::from_fsid_and_inodeid(PROCFS_ID, get_inode_id(&["moss_trace"])),
            FileType::File,
            (entries.len() + 1) as u64,
        ));
        entries.push(Dirent::new(
            "moss_perf".to_string(),
            InodeId::from_fsid_and_inodeid(PROCFS_ID, get_inode_id(&["moss_perf"])),
            FileType::File,
            (entries.len() + 1) as u64,
        ));
        entries.push(Dirent::new(
            "moss_wire".to_string(),
            InodeId::from_fsid_and_inodeid(PROCFS_ID, get_inode_id(&["moss_wire"])),
            FileType::File,
            (entries.len() + 1) as u64,
        ));
        entries.push(Dirent::new(
            "driver".to_string(),
            InodeId::from_fsid_and_inodeid(PROCFS_ID, get_inode_id(&["driver"])),
            FileType::Directory,
            (entries.len() + 1) as u64,
        ));

        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
