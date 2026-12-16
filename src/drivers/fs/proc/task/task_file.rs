use crate::{
    drivers::fs::cgroup::cgroup_path_for_thread_group,
    process::{Tid, find_task_by_tid},
    sched::current_work,
};
use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use async_trait::async_trait;
use core::{any::Any, str::FromStr, sync::atomic::Ordering};
use libkernel::error::{FsError, KernelError};
use libkernel::fs::attr::{FileAttr, FilePermissions};
use libkernel::fs::pathbuf::PathBuf;
use libkernel::fs::{DirStream, FileType, Inode, InodeId};
use libkernel::proc::caps::CapabilitiesFlags;

pub enum TaskFileType {
    Status,
    Comm,
    Cwd,
    Root,
    State,
    Stat,
    Maps,
    Exe,
    Cgroup,
    Setgroups,
    UidMap,
    GidMap,
}

impl FromStr for TaskFileType {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "status" => Ok(TaskFileType::Status),
            "comm" => Ok(TaskFileType::Comm),
            "state" => Ok(TaskFileType::State),
            "stat" => Ok(TaskFileType::Stat),
            "cwd" => Ok(TaskFileType::Cwd),
            "root" => Ok(TaskFileType::Root),
            "maps" => Ok(TaskFileType::Maps),
            "exe" => Ok(TaskFileType::Exe),
            "cgroup" => Ok(TaskFileType::Cgroup),
            "setgroups" => Ok(TaskFileType::Setgroups),
            "uid_map" => Ok(TaskFileType::UidMap),
            "gid_map" => Ok(TaskFileType::GidMap),
            _ => Err(()),
        }
    }
}

pub struct ProcTaskFileInode {
    id: InodeId,
    file_type: TaskFileType,
    attr: FileAttr,
    tid: Tid,
    process_stats: bool,
}

impl ProcTaskFileInode {
    pub fn new(tid: Tid, file_type: TaskFileType, process_stats: bool, inode_id: InodeId) -> Self {
        let mode = match file_type {
            TaskFileType::Setgroups | TaskFileType::UidMap | TaskFileType::GidMap => 0o644,
            _ => 0o444,
        };
        Self {
            id: inode_id,
            attr: FileAttr {
                file_type: match file_type {
                    TaskFileType::Status
                    | TaskFileType::Comm
                    | TaskFileType::State
                    | TaskFileType::Maps
                    | TaskFileType::Stat
                    | TaskFileType::Cgroup
                    | TaskFileType::Setgroups
                    | TaskFileType::UidMap
                    | TaskFileType::GidMap => FileType::File,
                    TaskFileType::Cwd | TaskFileType::Root | TaskFileType::Exe => FileType::Symlink,
                },
                permissions: FilePermissions::from_bits_retain(mode),
                ..FileAttr::default()
            },
            process_stats,
            tid,
            file_type,
        }
    }

    async fn read_contents(&self) -> libkernel::error::Result<Vec<u8>> {
        let task_details = find_task_by_tid(self.tid);

        let status_string = if let Some(task) = task_details {
            let state = task.state.load(core::sync::atomic::Ordering::Relaxed);
            let name = task.comm.lock_save_irq();
            match self.file_type {
                TaskFileType::Status => format!(
                    "Name:\t{name}
State:\t{state}
Tgid:\t{tgid}
FDSize:\t{fd_size}
Pid:\t{pid}
Threads:\t{tasks}\n",
                    name = name.as_str(),
                    tgid = task.process.tgid,
                    fd_size = task.fd_table.lock_save_irq().len(),
                    pid = task.tid.value(),
                    tasks = task.process.tasks.lock_save_irq().len(),
                ),
                TaskFileType::Comm => format!("{name}\n", name = name.as_str()),
                TaskFileType::State => format!("{state}\n"),
                TaskFileType::Stat => {
                    let proc_vm = task.vm.shared_vm();
                    let vm = proc_vm.lock_save_irq();

                    let mut vsize = 0;
                    let mut startcode = 0;
                    let mut endcode = 0;
                    let mut startstack = 0;
                    let mut start_data = 0;
                    let mut end_data = 0;

                    for vma in vm.mm().iter_vmas() {
                        let start = vma.region().start_address().value();
                        let end = vma.region().end_address().value();
                        vsize += vma.region().size();

                        if vma.name() == "[stack]" {
                            startstack = start;
                        } else if vma.permissions().execute {
                            if startcode == 0 || start < startcode {
                                startcode = start;
                            }
                            if end > endcode {
                                endcode = end;
                            }
                        } else if vma.permissions().write && !vma.name().starts_with('[') {
                            if start_data == 0 || start < start_data {
                                start_data = start;
                            }
                            if end > end_data {
                                end_data = end;
                            }
                        }
                    }

                    let start_brk = vm.start_brk().value();

                    let mut output = String::new();
                    output.push_str(&format!("{} ", task.process.tgid.value())); // pid
                    output.push_str(&format!("({}) ", name.as_str())); // comm
                    output.push_str(&format!("{state}")); // state
                    output.push_str(&format!("{} ", 0)); // ppid
                    output.push_str(&format!("{} ", 0)); // pgrp
                    output.push_str(&format!("{} ", task.process.sid.lock_save_irq().value())); // session
                    output.push_str(&format!("{} ", 0)); // tty_nr
                    output.push_str(&format!("{} ", 0)); // tpgid
                    output.push_str(&format!("{} ", 0)); // flags
                    output.push_str(&format!("{} ", 0)); // minflt
                    output.push_str(&format!("{} ", 0)); // cminflt
                    output.push_str(&format!("{} ", 0)); // majflt
                    output.push_str(&format!("{} ", 0)); // cmajflt
                    if self.process_stats {
                        output
                            .push_str(&format!("{} ", task.process.utime.load(Ordering::Relaxed))); // utime
                        output
                            .push_str(&format!("{} ", task.process.stime.load(Ordering::Relaxed))); // stime
                    } else {
                        output.push_str(&format!("{} ", task.utime.load(Ordering::Relaxed))); // utime
                        output.push_str(&format!("{} ", task.stime.load(Ordering::Relaxed))); // stime
                    }
                    output.push_str(&format!("{} ", 0)); // cutime
                    output.push_str(&format!("{} ", 0)); // cstime
                    output.push_str(&format!("{} ", *task.process.priority.lock_save_irq())); // priority
                    output.push_str(&format!("{} ", 0)); // nice
                    output.push_str(&format!("{} ", task.process.tasks.lock_save_irq().len())); // num_threads
                    output.push_str(&format!("{} ", 0)); // itrealvalue
                    output.push_str(&format!("{} ", 0)); // starttime
                    output.push_str(&format!("{vsize} ")); // vsize
                    output.push_str(&format!("{} ", 0)); // rss
                    output.push_str(&format!("{} ", 0)); // rsslim
                    output.push_str(&format!("{startcode} ")); // startcode
                    output.push_str(&format!("{endcode} ")); // endcode
                    output.push_str(&format!("{startstack} ")); // startstack
                    output.push_str(&format!("{} ", 0)); // kstkesp
                    output.push_str(&format!("{} ", 0)); // kstkeip
                    output.push_str(&format!("{} ", 0)); // signal
                    output.push_str(&format!("{} ", 0)); // blocked
                    output.push_str(&format!("{} ", 0)); // sigignore
                    output.push_str(&format!("{} ", 0)); // sigcatch
                    output.push_str(&format!("{} ", 0)); // wchan
                    output.push_str(&format!("{} ", 0)); // nswap
                    output.push_str(&format!("{} ", 0)); // cnswap
                    output.push_str(&format!("{} ", 0)); // exit_signal
                    output.push_str(&format!(
                        "{} ",
                        task.sched_data
                            .lock_save_irq()
                            .as_ref()
                            .map_or(0, |s| s.last_cpu)
                    )); // processor
                    output.push_str(&format!("{} ", 0)); // rt_priority
                    output.push_str(&format!("{} ", 0)); // policy
                    output.push_str(&format!("{} ", 0)); // delayacct_blkio_ticks
                    output.push_str(&format!("{} ", 0)); // guest_time
                    output.push_str(&format!("{} ", 0)); // cguest_time
                    output.push_str(&format!("{start_data} ")); // start_data
                    output.push_str(&format!("{end_data} ")); // end_data
                    output.push_str(&format!("{start_brk} ")); // start_brk
                    output.push_str(&format!("{} ", 0)); // arg_start
                    output.push_str(&format!("{} ", 0)); // arg_end
                    output.push_str(&format!("{} ", 0)); // env_start
                    output.push_str(&format!("{} ", 0)); // env_end
                    output.push_str(&format!("{} ", 0)); // exit_code
                    output.push('\n');
                    output
                }
                TaskFileType::Cwd => task.cwd.lock_save_irq().clone().1.as_str().to_string(),
                TaskFileType::Root => task.root.lock_save_irq().1.as_str().to_string(),
                TaskFileType::Maps => {
                    let mut output = String::new();
                    let proc_vm = task.vm.shared_vm();
                    let mut vm = proc_vm.lock_save_irq();

                    for vma in vm.mm_mut().iter_vmas() {
                        output.push_str(&format!(
                            "{:x}-{:x} {}{}{}{} {:010x}                    {}\n",
                            vma.region().start_address().value(),
                            vma.region().end_address().value(),
                            if vma.permissions().read { "r" } else { "-" },
                            if vma.permissions().write { "w" } else { "-" },
                            if vma.permissions().execute { "x" } else { "-" },
                            if vma.is_shared() { "s" } else { "p" },
                            vma.file_offset().unwrap_or_default(),
                            vma.name()
                        ));
                    }

                    output
                }
                TaskFileType::Exe => {
                    if let Some(exe) = task.process.executable.lock_save_irq().clone() {
                        // TODO: Check if exists
                        exe.as_str().to_string()
                    } else {
                        "(deleted)".to_string()
                    }
                }
                TaskFileType::Cgroup => {
                    format!("0::{}\n", cgroup_path_for_thread_group(task.process.tgid))
                }
                TaskFileType::Setgroups => {
                    let ns = task.user_ns.lock_save_irq().clone();
                    let deny = ns.lock_save_irq().setgroups_deny;
                    if deny {
                        "deny\n".to_string()
                    } else {
                        "allow\n".to_string()
                    }
                }
                TaskFileType::UidMap => {
                    let ns = task.user_ns.lock_save_irq().clone();
                    if let Some((ins, out, cnt)) = ns.lock_save_irq().uid_map {
                        format!("{ins:10} {out:10} {cnt:10}\n")
                    } else {
                        "         0          0 4294967295\n".to_string()
                    }
                }
                TaskFileType::GidMap => {
                    let ns = task.user_ns.lock_save_irq().clone();
                    if let Some((ins, out, cnt)) = ns.lock_save_irq().gid_map {
                        format!("{ins:10} {out:10} {cnt:10}\n")
                    } else {
                        "         0          0 4294967295\n".to_string()
                    }
                }
            }
        } else {
            "State:\tGone\n".to_string()
        };
        Ok(status_string.into_bytes())
    }

    fn write_userns_file(&self, buf: &[u8]) -> libkernel::error::Result<usize> {
        let target = find_task_by_tid(self.tid).ok_or(FsError::NotFound)?;
        let caller = current_work();
        // Require unshared user namespace so root userns state cannot be corrupted.
        if !target.in_user_ns.load(Ordering::Acquire) {
            return Err(KernelError::NotPermitted);
        }
        // Only the target thread group itself, a ptrace-authorized caller, or CAP_SYS_ADMIN may write maps.
        if caller.process.tgid != target.process.tgid {
            let caller_is_admin = caller
                .creds
                .lock_save_irq()
                .caps()
                .is_capable(CapabilitiesFlags::CAP_SYS_ADMIN);
            if !caller_is_admin {
                crate::process::ptrace::check_ptrace_or_vm_access(
                    &caller,
                    &target,
                    libkernel_security::ptrace::PtraceMode::Attach,
                )?;
            }
        }
        let text = core::str::from_utf8(buf).map_err(|_| KernelError::InvalidValue)?;
        let ns = target.user_ns.lock_save_irq().clone();
        let mut st = ns.lock_save_irq();

        match self.file_type {
            TaskFileType::Setgroups => {
                let word = text.trim();
                if word == "deny" {
                    if st.gid_map.is_some() {
                        return Err(KernelError::NotPermitted);
                    }
                    st.setgroups_deny = true;
                    Ok(buf.len())
                } else if word == "allow" {
                    if st.setgroups_deny {
                        return Err(KernelError::NotPermitted);
                    }
                    Ok(buf.len())
                } else {
                    Err(KernelError::InvalidValue)
                }
            }
            TaskFileType::UidMap | TaskFileType::GidMap => {
                let is_uid = matches!(self.file_type, TaskFileType::UidMap);
                let mut parts = text.split_whitespace();
                let inside: u32 = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or(KernelError::InvalidValue)?;
                let outside: u32 = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or(KernelError::InvalidValue)?;
                let count: u32 = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or(KernelError::InvalidValue)?;
                if count == 0
                    || inside == u32::MAX
                    || outside == u32::MAX
                    || inside.checked_add(count).is_none()
                    || outside.checked_add(count).is_none()
                    || parts.next().is_some()
                {
                    return Err(KernelError::InvalidValue);
                }

                let caller_creds = caller.creds.lock_save_irq();
                let caller_euid: u32 = caller_creds.euid().into();
                let caller_egid: u32 = caller_creds.egid().into();
                if is_uid {
                    if st.uid_map.is_some() {
                        return Err(KernelError::NotPermitted);
                    }
                    let cap_ok = caller_creds
                        .caps()
                        .is_capable(CapabilitiesFlags::CAP_SETUID);
                    if !cap_ok && (count != 1 || outside != caller_euid) {
                        return Err(KernelError::NotPermitted);
                    }
                    st.uid_map = Some((inside, outside, count));
                } else {
                    if st.gid_map.is_some() {
                        return Err(KernelError::NotPermitted);
                    }
                    let cap_ok = caller_creds
                        .caps()
                        .is_capable(CapabilitiesFlags::CAP_SETGID);
                    if !cap_ok && (!st.setgroups_deny || count != 1 || outside != caller_egid) {
                        return Err(KernelError::NotPermitted);
                    }
                    st.gid_map = Some((inside, outside, count));
                }
                Ok(buf.len())
            }
            _ => Err(KernelError::NotPermitted),
        }
    }
}

#[async_trait]
impl Inode for ProcTaskFileInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> libkernel::error::Result<usize> {
        let bytes = self.read_contents().await?;
        let end = usize::min(bytes.len().saturating_sub(offset as usize), buf.len());
        if end == 0 {
            return Ok(0);
        }
        let slice = &bytes[offset as usize..offset as usize + end];
        buf[..end].copy_from_slice(slice);
        Ok(end)
    }

    async fn write_at(&self, _offset: u64, buf: &[u8]) -> libkernel::error::Result<usize> {
        self.write_userns_file(buf)
    }

    async fn truncate(&self, _len: u64) -> libkernel::error::Result<()> {
        match self.file_type {
            TaskFileType::Setgroups | TaskFileType::UidMap | TaskFileType::GidMap => Ok(()),
            _ => Err(KernelError::NotPermitted),
        }
    }

    async fn getattr(&self) -> libkernel::error::Result<FileAttr> {
        let mut attr = self.attr.clone();
        if let Some(task) = find_task_by_tid(self.tid) {
            let creds = task.creds.lock_save_irq();
            attr.uid = creds.uid();
            attr.gid = creds.gid();
        }
        Ok(attr)
    }

    async fn lookup(&self, _name: &str) -> libkernel::error::Result<Arc<dyn Inode>> {
        Err(FsError::NotADirectory.into())
    }

    async fn readdir(&self, _start_offset: u64) -> libkernel::error::Result<Box<dyn DirStream>> {
        Err(FsError::NotADirectory.into())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    async fn readlink(&self) -> libkernel::error::Result<PathBuf> {
        if let TaskFileType::Cwd = self.file_type {
            let task = find_task_by_tid(self.tid);
            return if let Some(task) = task {
                let cwd = task.cwd.lock_save_irq();
                Ok(cwd.1.clone())
            } else {
                Err(FsError::NotFound.into())
            };
        } else if let TaskFileType::Root = self.file_type {
            let task = find_task_by_tid(self.tid);
            return if let Some(task) = task {
                let root = task.root.lock_save_irq();
                Ok(root.1.clone())
            } else {
                Err(FsError::NotFound.into())
            };
        } else if let TaskFileType::Exe = self.file_type {
            let task_details = find_task_by_tid(self.tid);

            return if let Some(task) = task_details {
                if let Some(exe) = task.process.executable.lock_save_irq().clone() {
                    Ok(exe.as_str().to_string().into())
                } else {
                    Err(FsError::NotFound.into())
                }
            } else {
                Err(FsError::NotFound.into())
            };
        }
        Err(KernelError::NotSupported)
    }
}
