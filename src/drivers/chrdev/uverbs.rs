//! `/dev/infiniband/uverbs0`: the Linux uverbs legacy `write(2)` ABI over a pure-safe
//! software RoCEv2 loopback RDMA device (`DAB-375` / `M6.6`).
//!
//! Each open owns a [`UverbsFile`] from `libkernel-rdma`, whose resource DAG holds the
//! file's context, protection domains, memory regions, completion queues, and queue pairs.
//! `write(2)` copies the command once into a kernel buffer, decodes it with
//! [`decode_write`], executes it, and copies the response out. `ioctl(2)` is `ENOTTY`,
//! which tells `libibverbs` to use the write ABI. Closing the file tears down QPs, CQs,
//! MRs (revoke -> unmap -> quiesce -> release -> destroy, refunding pin quotas), PDs,
//! and the context in reverse topological order.
//!
//! The node is mode 0666. PDs are limited per real uid to [`USER_MAX_PD`] (`EAGAIN` when
//! spent) on top of the device-wide [`DEVICE_MAX_PD`] (`ENOMEM`). Memory region pins are
//! charged under `RT-M3` to both the caller's per-uid `MemlockAccount` (checked against
//! live `RLIMIT_MEMLOCK`, bypassed by `CAP_IPC_LOCK`) and the caller's per-partition
//! `ArenaQuota` (`DEFAULT_PARTITION_PIN_BYTES`).

use alloc::{boxed::Box, collections::BTreeMap, sync::Arc, vec};
use async_trait::async_trait;
use core::{future::Future, pin::Pin};
use libkernel::{
    driver::CharDevDescriptor,
    error::{FsError, KernelError, Result},
    fs::{OpenFlags, attr::FilePermissions},
    memory::address::UA,
    proc::caps::CapabilitiesFlags,
};
use libkernel_rdma::{
    handle::Key,
    loopback::{LoopbackCopyOp, PreparedSend, compute_icrc},
    quota::PinLimits,
    sge::Sge,
    uapi::{CMD_HDR_SIZE, Command, UverbsError, decode_write, response_copy},
    uverbs::{
        AsyncFdSlot, DEFAULT_PARTITION_PIN_BYTES, Outcome, PdBudget, Reply, SoftDevice,
        USER_MAX_PD, UndoObject, UserPdQuotas, UserPinQuotas, UverbsFile,
    },
};

use crate::{
    drivers::{
        CharDriver, DriverManager, OpenableDevice,
        display::dma_buf::{self, DmaBuf},
        fs::dev::devfs,
        init::PlatformBus,
    },
    fs::{
        fops::FileOps,
        open_file::{FileCtx, OpenFile},
    },
    kernel_driver,
    memory::uaccess::{copy_from_user_slice, copy_to_user_slice, validate_user_buf},
    process::{
        fd_table::{Fd, FdFlags, FileDescriptorTable, ReservedFd},
        partition::partition_for_task,
        thread_group::{
            rsrc_lim::{RLIM_INFINITY, RlimitId},
            signal::{InterruptResult, Interruptable},
        },
    },
    sched::current_work,
    sync::SpinLock,
};

/// Linux `IB_UVERBS_BASE_MINOR`.
const UVERBS_MINOR: u64 = 192;
/// Protection domains the software device allows across every open file.
const DEVICE_MAX_PD: u32 = 1024;
/// Largest legacy write: a header with the maximum `in_words`.
const MAX_WRITE: usize = u16::MAX as usize * 4;
/// Kernel bounce buffer chunk size for software RoCEv2 loopback copies.
const LOOPBACK_CHUNK_SIZE: usize = 4096;

fn errno(err: UverbsError) -> KernelError {
    match err {
        UverbsError::Inval => KernelError::InvalidValue,
        UverbsError::NoSpc => KernelError::NoSpace,
        UverbsError::OpNotSupp => KernelError::OpNotSupported,
        UverbsError::Fault => KernelError::Fault,
        UverbsError::NoEnt => KernelError::Fs(FsError::NotFound),
        UverbsError::NoMem => KernelError::NoMemory,
        UverbsError::Busy => KernelError::InUse,
        UverbsError::Again => KernelError::TryAgain,
        UverbsError::Access => KernelError::Fs(FsError::PermissionDenied),
    }
}

fn current_pin_limits() -> PinLimits {
    let task = current_work();
    let cap_ipc_lock = task
        .creds
        .lock_save_irq()
        .caps()
        .is_capable(CapabilitiesFlags::CAP_IPC_LOCK);
    let rlim = task.process.rsrc_lim.lock_save_irq().get(RlimitId::MEMLOCK);
    let memlock_bytes = (rlim.rlim_cur != RLIM_INFINITY).then_some(rlim.rlim_cur);
    PinLimits {
        memlock_bytes,
        cap_ipc_lock,
    }
}

fn user_addr(raw: u64, len: usize) -> Result<UA> {
    let dst = UA::from_value(usize::try_from(raw).map_err(|_| KernelError::Fault)?);
    validate_user_buf(dst, len).map_err(|_| KernelError::Fault)?;
    Ok(dst)
}

async fn copy_reply(reply: &Reply) -> Result<()> {
    let len = reply
        .bytes
        .len()
        .checked_add(reply.zero)
        .ok_or(KernelError::Fault)?;
    let dst = user_addr(reply.response, len)?;
    copy_to_user_slice(&reply.bytes, dst).await?;
    if reply.zero != 0 {
        copy_to_user_slice(&vec![0u8; reply.zero], dst.add_bytes(reply.bytes.len())).await?;
    }
    Ok(())
}

/// Executes a software RoCEv2 loopback copy for one scatter-gather list into or from a
/// contiguous remote MR address using a bounded kernel bounce buffer.
async fn copy_sges_to_remote(
    file: &UverbsFile,
    local: &[Sge],
    remote_addr: u64,
    remote_rkey: Key,
    bounce: &mut [u8],
) -> Result<()> {
    let mut remote_base = file
        .translate_mr_va(remote_rkey, remote_addr)
        .map_err(errno)?;
    for sge in local {
        let mut src_va = file.translate_mr_va(sge.lkey, sge.addr).map_err(errno)?;
        let mut rem = sge.length as usize;
        while rem > 0 {
            let n = rem.min(bounce.len());
            let src = user_addr(src_va, n)?;
            let dst = user_addr(remote_base, n)?;
            copy_from_user_slice(src, &mut bounce[..n]).await?;
            copy_to_user_slice(&bounce[..n], dst).await?;
            src_va = src_va.checked_add(n as u64).ok_or(KernelError::Fault)?;
            remote_base = remote_base
                .checked_add(n as u64)
                .ok_or(KernelError::Fault)?;
            rem -= n;
        }
    }
    Ok(())
}

async fn copy_remote_to_sges(
    file: &UverbsFile,
    local: &[Sge],
    remote_addr: u64,
    remote_rkey: Key,
    bounce: &mut [u8],
) -> Result<()> {
    let mut remote_base = file
        .translate_mr_va(remote_rkey, remote_addr)
        .map_err(errno)?;
    for sge in local {
        let mut dst_va = file.translate_mr_va(sge.lkey, sge.addr).map_err(errno)?;
        let mut rem = sge.length as usize;
        while rem > 0 {
            let n = rem.min(bounce.len());
            let src = user_addr(remote_base, n)?;
            let dst = user_addr(dst_va, n)?;
            copy_from_user_slice(src, &mut bounce[..n]).await?;
            copy_to_user_slice(&bounce[..n], dst).await?;
            dst_va = dst_va.checked_add(n as u64).ok_or(KernelError::Fault)?;
            remote_base = remote_base
                .checked_add(n as u64)
                .ok_or(KernelError::Fault)?;
            rem -= n;
        }
    }
    Ok(())
}

async fn copy_sges_to_sges(
    file: &UverbsFile,
    local: &[Sge],
    recv: &[Sge],
    bounce: &mut [u8],
) -> Result<()> {
    let mut r_idx = 0usize;
    let mut r_off = 0u64;
    for sge in local {
        let mut src_va = file.translate_mr_va(sge.lkey, sge.addr).map_err(errno)?;
        let mut src_rem = sge.length as usize;
        while src_rem > 0 {
            while r_idx < recv.len() && r_off >= u64::from(recv[r_idx].length) {
                r_idx += 1;
                r_off = 0;
            }
            let r_sge = recv.get(r_idx).ok_or(KernelError::InvalidValue)?;
            let r_avail = (u64::from(r_sge.length) - r_off) as usize;
            let n = src_rem.min(r_avail).min(bounce.len());
            let dst_base = file
                .translate_mr_va(r_sge.lkey, r_sge.addr)
                .map_err(errno)?;
            let dst_va = dst_base.checked_add(r_off).ok_or(KernelError::Fault)?;
            let src = user_addr(src_va, n)?;
            let dst = user_addr(dst_va, n)?;
            copy_from_user_slice(src, &mut bounce[..n]).await?;
            copy_to_user_slice(&bounce[..n], dst).await?;
            src_va = src_va.checked_add(n as u64).ok_or(KernelError::Fault)?;
            src_rem -= n;
            r_off = r_off.checked_add(n as u64).ok_or(KernelError::Fault)?;
        }
    }
    Ok(())
}

async fn verify_send_sges_readable(
    file: &UverbsFile,
    local: &[Sge],
    bounce: &mut [u8],
) -> Result<()> {
    for sge in local {
        let mut src_va = file.translate_mr_va(sge.lkey, sge.addr).map_err(errno)?;
        let mut rem = sge.length as usize;
        while rem > 0 {
            let n = rem.min(bounce.len());
            let src = user_addr(src_va, n)?;
            copy_from_user_slice(src, &mut bounce[..n]).await?;
            src_va = src_va.checked_add(n as u64).ok_or(KernelError::Fault)?;
            rem -= n;
        }
    }
    Ok(())
}

/// The async event file returned by `GET_CONTEXT`. The software device raises no events.
struct AsyncEventFile;

#[async_trait]
impl FileOps for AsyncEventFile {
    fn anonymous_name(&self) -> Option<&'static str> {
        Some("anon_inode:[infinibandevent]")
    }

    async fn read(&mut self, ctx: &mut FileCtx, _buf: UA, _count: usize) -> Result<usize> {
        if ctx.flags.contains(OpenFlags::O_NONBLOCK) {
            return Err(KernelError::TryAgain);
        }
        match core::future::pending::<()>().interruptable().await {
            InterruptResult::Interrupted => Err(KernelError::Interrupted),
            InterruptResult::Uninterrupted(()) => unreachable!("no async events are raised"),
        }
    }

    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::SeekPipe)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        Box::pin(core::future::pending())
    }
}

struct UverbsFileOps {
    dev: Arc<UverbsDevice>,
    file: UverbsFile,
    /// Retains exported `dma-buf` objects and their `move_notify` listener IDs across
    /// user fd closes while their MRs remain live.
    dmabuf_refs: BTreeMap<u32, (Arc<DmaBuf>, u64)>,
}

/// The async event fd of one `GET_CONTEXT`, reserved in the caller's fd table and installed
/// only after the response reached userspace.
struct EventFdSlot {
    table: Arc<SpinLock<FileDescriptorTable>>,
    reserved: Option<ReservedFd>,
}

impl AsyncFdSlot for EventFdSlot {
    type Error = KernelError;

    fn reserve(&mut self) -> Result<u32> {
        let reserved = ReservedFd::reserve(Arc::clone(&self.table))?;
        let fd = reserved.fd().as_raw() as u32;
        self.reserved = Some(reserved);
        Ok(fd)
    }

    fn publish(mut self) {
        let Some(reserved) = self.reserved.take() else {
            return;
        };
        let event = Arc::new(OpenFile::new(
            Box::new(AsyncEventFile),
            OpenFlags::O_RDONLY | OpenFlags::O_CLOEXEC,
        ));
        let _ = reserved.install(event, FdFlags::CLOEXEC);
    }
}

impl UverbsFileOps {
    async fn get_context(&mut self, response: u64, core_out: usize) -> Result<()> {
        let slot = EventFdSlot {
            table: Arc::clone(&current_work().fd_table),
            reserved: None,
        };
        self.file
            .finish_context(
                &self.dev.soft,
                response,
                core_out,
                slot,
                |reply| async move { copy_reply(&reply).await },
            )
            .await
    }

    async fn finish_post_send(&mut self, prepared: PreparedSend) -> Result<()> {
        let mut bounce = vec![0u8; LOOPBACK_CHUNK_SIZE];
        let mut copy_err: Option<KernelError> = None;
        for wr in &prepared.wrs {
            // Re-verify RoCEv2 header invariant CRC before executing the loopback copy.
            if compute_icrc(wr.frame.bth, wr.frame.reth, &[]) != wr.frame.icrc {
                copy_err = Some(KernelError::InvalidValue);
                break;
            }
            let res = match &wr.copy_op {
                LoopbackCopyOp::SendOnly { local } => {
                    verify_send_sges_readable(&self.file, local, &mut bounce).await
                }
                LoopbackCopyOp::SendRecv { local, recv } => {
                    copy_sges_to_sges(&self.file, local, recv, &mut bounce).await
                }
                LoopbackCopyOp::RdmaWrite {
                    local,
                    remote_addr,
                    remote_rkey,
                } => {
                    copy_sges_to_remote(&self.file, local, *remote_addr, *remote_rkey, &mut bounce)
                        .await
                }
                LoopbackCopyOp::RdmaRead {
                    local,
                    remote_addr,
                    remote_rkey,
                } => {
                    copy_remote_to_sges(&self.file, local, *remote_addr, *remote_rkey, &mut bounce)
                        .await
                }
            };
            if let Err(err) = res {
                copy_err = Some(err);
                break;
            }
        }
        if let Some(err) = copy_err {
            self.file.abort_post_send(prepared);
            return Err(err);
        }
        let reply = self.file.complete_post_send(prepared).map_err(errno)?;
        copy_reply(&reply).await
    }
}

#[async_trait]
impl FileOps for UverbsFileOps {
    async fn read(&mut self, _ctx: &mut FileCtx, _buf: UA, _count: usize) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn write(&mut self, _ctx: &mut FileCtx, buf: UA, count: usize) -> Result<usize> {
        if !(CMD_HDR_SIZE..=MAX_WRITE).contains(&count) {
            return Err(KernelError::InvalidValue);
        }
        // Refresh RLIMIT_MEMLOCK and CAP_IPC_LOCK on every write so prlimit64 changes apply.
        self.file.set_pin_limits(current_pin_limits());

        let mut snapshot = vec![0u8; count];
        copy_from_user_slice(buf, &mut snapshot).await?;
        let cmd = decode_write(&snapshot).map_err(errno)?;

        // PollCq pops completions: pre-validate the response buffer and requeue on copy fault.
        if let Command::PollCq {
            response,
            cq_handle,
            ne,
        } = cmd.command
        {
            user_addr(response, cmd.core_out)?;
            let (reply, wcs) = self
                .file
                .poll_cq(cq_handle, ne, response, cmd.core_out)
                .map_err(errno)?;
            if let Err(err) = copy_reply(&reply).await {
                self.file.requeue_cq(cq_handle, &wcs);
                return Err(err);
            }
            return Ok(count);
        }

        // RegDmabufMr binds a real dma-buf fd from the caller's fd table under RT-M3 quotas.
        if let Command::RegDmabufMr { response, req, .. } = cmd.command {
            let (dmabuf_id, dmabuf) = {
                let task = current_work();
                let open = task
                    .fd_table
                    .lock_save_irq()
                    .get(Fd(req.fd))
                    .ok_or(KernelError::BadFd)?;
                let id = open.id();
                let dmabuf = dma_buf::lookup(&open).ok_or(KernelError::InvalidValue)?;
                (id, dmabuf)
            };
            let resp = self
                .file
                .reg_dmabuf_mr(&req, dmabuf_id, dmabuf.size())
                .map_err(errno)?;
            let gate = match self.file.dmabuf_mr_gate(resp.mr_handle) {
                Ok(gate) => gate,
                Err(err) => {
                    self.file.undo(UndoObject::Mr(resp.mr_handle));
                    return Err(errno(err));
                }
            };
            let listener_id = dmabuf.register_move_notify(Arc::new(move || {
                let _ = gate.revoke();
            }));
            let encoded = resp.encode();
            let plan = response_copy(encoded.len(), cmd.core_out);
            let reply = Reply {
                response,
                bytes: encoded[..plan.copy].to_vec(),
                zero: plan.zero,
            };
            if let Err(err) = copy_reply(&reply).await {
                dmabuf.unregister_move_notify(listener_id);
                self.file.undo(UndoObject::Mr(resp.mr_handle));
                return Err(err);
            }
            self.dmabuf_refs
                .insert(resp.mr_handle, (dmabuf, listener_id));
            return Ok(count);
        }

        let dereg_handle = match cmd.command {
            Command::DeregMr { mr_handle } => Some(mr_handle),
            _ => None,
        };

        match self.file.execute(&self.dev.soft, cmd).map_err(errno)? {
            Outcome::Context { response, core_out } => self.get_context(response, core_out).await?,
            Outcome::Reply { reply, undo } => {
                if let Err(err) = copy_reply(&reply).await {
                    if let Some(obj) = undo {
                        self.file.undo(obj);
                    }
                    return Err(err);
                }
            }
            Outcome::PostSend(prepared) => self.finish_post_send(prepared).await?,
            Outcome::Done => {
                if let Some(mr_handle) = dereg_handle
                    && let Some((dmabuf, listener_id)) = self.dmabuf_refs.remove(&mr_handle)
                {
                    dmabuf.unregister_move_notify(listener_id);
                }
            }
        }
        Ok(count)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::SeekPipe)
    }

    async fn release(&mut self, _ctx: &FileCtx) -> Result<()> {
        self.file.teardown();
        for (_mr, (dmabuf, listener_id)) in core::mem::take(&mut self.dmabuf_refs) {
            dmabuf.unregister_move_notify(listener_id);
        }
        Ok(())
    }
}

struct UverbsDevice {
    soft: SoftDevice,
    budget: Arc<PdBudget>,
    users: SpinLock<UserPdQuotas>,
    pin_quotas: SpinLock<UserPinQuotas>,
}

struct UverbsOpenable(Arc<UverbsDevice>);

impl OpenableDevice for UverbsOpenable {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        let task = current_work();
        let uid: u32 = task.creds.lock_save_irq().uid().into();
        let partition_id = partition_for_task(&task).id.raw();
        let user = self.0.users.lock_save_irq().quota_for(uid);
        let (memlock, pin_partition) = self
            .0
            .pin_quotas
            .lock_save_irq()
            .quota_for(partition_id, uid);
        let limits = current_pin_limits();
        let file = UverbsFile::with_pin_quota(
            Arc::clone(&self.0.budget),
            user,
            memlock,
            pin_partition,
            limits,
        )
        .map_err(|_| KernelError::NoMemory)?;
        Ok(Arc::new(OpenFile::new(
            Box::new(UverbsFileOps {
                dev: Arc::clone(&self.0),
                file,
                dmabuf_refs: BTreeMap::new(),
            }),
            flags,
        )))
    }
}

struct UverbsCharDev {
    dev: Arc<dyn OpenableDevice>,
}

impl CharDriver for UverbsCharDev {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        (minor == UVERBS_MINOR).then(|| self.dev.clone())
    }
}

pub fn uverbs_chardev_init(_bus: &mut PlatformBus, dm: &mut DriverManager) -> Result<()> {
    let major = dm._allocate_major();
    devfs().mknod_in_dir(
        "infiniband",
        "uverbs0",
        CharDevDescriptor {
            major,
            minor: UVERBS_MINOR,
        },
        FilePermissions::from_bits_retain(0o666),
    )?;
    let dev = Arc::new(UverbsDevice {
        soft: SoftDevice::moss(DEVICE_MAX_PD),
        budget: Arc::new(PdBudget::new(DEVICE_MAX_PD)),
        users: SpinLock::new(UserPdQuotas::new(USER_MAX_PD)),
        pin_quotas: SpinLock::new(UserPinQuotas::new(DEFAULT_PARTITION_PIN_BYTES)),
    });
    dm.register_char_driver(
        major,
        Arc::new(UverbsCharDev {
            dev: Arc::new(UverbsOpenable(dev)),
        }),
    )
}

kernel_driver!(uverbs_chardev_init);
