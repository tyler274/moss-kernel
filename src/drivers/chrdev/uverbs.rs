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

use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    string::String,
    sync::Arc,
    vec,
    vec::Vec,
};
use async_trait::async_trait;
use core::{future::Future, pin::Pin};
use libkernel::{
    driver::CharDevDescriptor,
    error::{FsError, KernelError, Result},
    fs::{OpenFlags, attr::FilePermissions},
    memory::address::UA,
    proc::caps::CapabilitiesFlags,
};
use libkernel_net_sockopt::{RecvFlags, SendFlags};
use libkernel_rdma::{
    handle::Key,
    loopback::{LoopbackCopyOp, PreparedSend, compute_icrc},
    quota::PinLimits,
    rdma_core::{
        IOCTL_ATTR_SIZE, IOCTL_HDR_SIZE, NldevInfo, RDMA_NL_NLDEV, RDMA_NLDEV_CMD_GET,
        RDMA_NLDEV_CMD_PORT_GET, RDMA_NODE_IB_CA, RDMA_USER_CM_CMD_BIND_IP,
        RDMA_USER_CM_CMD_CONNECT, RDMA_USER_CM_CMD_CREATE_ID, RDMA_USER_CM_CMD_DESTROY_ID,
        RDMA_USER_CM_CMD_DISCONNECT, RDMA_USER_CM_CMD_GET_EVENT, RDMA_USER_CM_CMD_LISTEN,
        RDMA_USER_CM_CMD_RESOLVE_IP, RDMA_USER_CM_CMD_RESOLVE_ROUTE, RDMA_VERBS_IOCTL,
        UVERBS_ATTR_COMP_CNTR_MAX_COUNTERS, UVERBS_ATTR_COMP_CNTR_MAX_VALUE,
        UVERBS_ATTR_COMP_CNTR_QP_ATTACH_OPS, UVERBS_ATTR_CORE_SUPPORT, UVERBS_ATTR_F_VALID_OUTPUT,
        UVERBS_ATTR_NUM_COMP_VECTORS, UVERBS_ATTR_QUERY_PORT_PORT_NUM, UVERBS_ATTR_QUERY_PORT_RESP,
        UVERBS_METHOD_GET_CONTEXT, UVERBS_METHOD_QUERY_COMP_CNTR_CAPS, UVERBS_METHOD_QUERY_CONTEXT,
        UVERBS_METHOD_QUERY_PORT, UVERBS_OBJECT_DEVICE, UcmaFile, decode_ioctl_attrs,
        decode_ioctl_hdr, decode_ucm_create_id, decode_ucm_destroy_id, decode_ucm_hdr,
        encode_nldev_get_reply, encode_nldev_port_get_reply, encode_nlmsg_done, encode_nlmsg_error,
        format_guid_colon, format_link_layer, format_phys_state, format_port_state,
        parse_nlmsg_header, rdma_nl_client, rdma_nl_op,
    },
    sge::Sge,
    uapi::{ABI_VERSION, CMD_HDR_SIZE, Command, UverbsError, decode_write, response_copy},
    uverbs::{
        AsyncFdSlot, DEFAULT_PARTITION_PIN_BYTES, Outcome, PdBudget, Reply, SoftDevice,
        USER_MAX_PD, UndoObject, UserPdQuotas, UserPinQuotas, UverbsFile,
    },
};

use crate::{
    drivers::{
        CharDriver, DriverManager, OpenableDevice,
        display::dma_buf::{self, DmaBuf},
        fs::{
            dev::devfs,
            sys::{self, SysfsAttrOps},
        },
        init::PlatformBus,
    },
    fs::{
        fops::FileOps,
        open_file::{FileCtx, OpenFile},
    },
    kernel_driver,
    memory::uaccess::{copy_from_user_slice, copy_to_user_slice, validate_user_buf},
    net::{AF_NETLINK, SOCK_RAW, SockAddr, SocketOps},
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
/// Linux `RDMA_CM` misc minor (`rdma_ucm`).
const UCMA_MINOR: u64 = 231;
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

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        if request != RDMA_VERBS_IOCTL {
            return Err(KernelError::NotATty);
        }
        let hdr_ua = user_addr(argp as u64, IOCTL_HDR_SIZE)?;
        let mut hdr_buf = [0u8; IOCTL_HDR_SIZE];
        copy_from_user_slice(hdr_ua, &mut hdr_buf).await?;
        let hdr = decode_ioctl_hdr(&hdr_buf).map_err(errno)?;
        let full_len = usize::from(hdr.num_attrs)
            .checked_mul(IOCTL_ATTR_SIZE)
            .and_then(|n| n.checked_add(IOCTL_HDR_SIZE))
            .ok_or(KernelError::InvalidValue)?;
        let full_ua = user_addr(argp as u64, full_len)?;
        let mut full_buf = vec![0u8; full_len];
        copy_from_user_slice(full_ua, &mut full_buf).await?;
        let mut attrs = decode_ioctl_attrs(&full_buf, hdr).map_err(errno)?;

        if hdr.object_id != UVERBS_OBJECT_DEVICE {
            return Err(KernelError::OpNotSupported);
        }
        match hdr.method_id {
            UVERBS_METHOD_QUERY_CONTEXT | UVERBS_METHOD_GET_CONTEXT => {
                for attr in &mut attrs {
                    match attr.attr_id {
                        UVERBS_ATTR_NUM_COMP_VECTORS => {
                            let val = self.dev.soft.num_comp_vectors.to_le_bytes();
                            let dst = user_addr(attr.data, val.len())?;
                            copy_to_user_slice(&val, dst).await?;
                            attr.flags |= UVERBS_ATTR_F_VALID_OUTPUT;
                        }
                        UVERBS_ATTR_CORE_SUPPORT => {
                            let val = 0u64.to_le_bytes();
                            let dst = user_addr(attr.data, val.len())?;
                            copy_to_user_slice(&val, dst).await?;
                            attr.flags |= UVERBS_ATTR_F_VALID_OUTPUT;
                        }
                        _ => {}
                    }
                }
            }
            UVERBS_METHOD_QUERY_PORT => {
                let mut port_num = 1u8;
                for attr in &attrs {
                    if attr.attr_id == UVERBS_ATTR_QUERY_PORT_PORT_NUM {
                        port_num = attr.data as u8;
                    }
                }
                let port = self.dev.soft.query_port(port_num).map_err(errno)?;
                let enc = port.encode();
                for attr in &mut attrs {
                    if attr.attr_id == UVERBS_ATTR_QUERY_PORT_RESP {
                        let out_len = usize::from(attr.len).min(enc.len());
                        let dst = user_addr(attr.data, out_len)?;
                        copy_to_user_slice(&enc[..out_len], dst).await?;
                        attr.flags |= UVERBS_ATTR_F_VALID_OUTPUT;
                    }
                }
            }
            UVERBS_METHOD_QUERY_COMP_CNTR_CAPS => {
                // Linux v7.4 query_comp_cntr_caps: software loopback exposes 0 counters.
                for attr in &mut attrs {
                    match attr.attr_id {
                        UVERBS_ATTR_COMP_CNTR_MAX_COUNTERS => {
                            let val = 0u32.to_le_bytes();
                            let dst = user_addr(attr.data, val.len())?;
                            copy_to_user_slice(&val, dst).await?;
                            attr.flags |= UVERBS_ATTR_F_VALID_OUTPUT;
                        }
                        UVERBS_ATTR_COMP_CNTR_MAX_VALUE | UVERBS_ATTR_COMP_CNTR_QP_ATTACH_OPS => {
                            let val = 0u64.to_le_bytes();
                            let dst = user_addr(attr.data, val.len())?;
                            copy_to_user_slice(&val, dst).await?;
                            attr.flags |= UVERBS_ATTR_F_VALID_OUTPUT;
                        }
                        _ => {}
                    }
                }
            }
            _ => return Err(KernelError::OpNotSupported),
        }

        for (i, attr) in attrs.iter().enumerate() {
            let off = IOCTL_HDR_SIZE + i * IOCTL_ATTR_SIZE;
            full_buf[off..off + IOCTL_ATTR_SIZE].copy_from_slice(&attr.encode());
        }
        copy_to_user_slice(
            &full_buf[IOCTL_HDR_SIZE..],
            full_ua.add_bytes(IOCTL_HDR_SIZE),
        )
        .await?;
        Ok(0)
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

struct StaticSysfsAttr {
    value: String,
}

impl SysfsAttrOps for StaticSysfsAttr {
    fn mode(&self) -> u16 {
        0o444
    }

    fn read(&self) -> Result<String> {
        Ok(self.value.clone())
    }
}

fn register_rdma_sysfs(soft: &SoftDevice, major: u64) {
    let reg = |path: &[&str], value: String| {
        let _ = sys::register_class_attr(path, Arc::new(StaticSysfsAttr { value }));
    };
    let mut abi_str = String::new();
    let _ = core::fmt::Write::write_fmt(&mut abi_str, format_args!("{ABI_VERSION}\n"));
    let mut dev_str = String::new();
    let _ = core::fmt::Write::write_fmt(&mut dev_str, format_args!("{major}:{UVERBS_MINOR}\n"));
    reg(&["infiniband_verbs", "uverbs0", "abi_version"], abi_str);
    reg(
        &["infiniband_verbs", "uverbs0", "ibdev"],
        String::from("moss0\n"),
    );
    reg(&["infiniband_verbs", "uverbs0", "dev"], dev_str);

    reg(&["infiniband", "moss0", "fw_ver"], String::from("0.2.2\n"));
    reg(
        &["infiniband", "moss0", "node_type"],
        String::from("1: CA\n"),
    );
    reg(
        &["infiniband", "moss0", "node_guid"],
        format_guid_colon(soft.device.node_guid),
    );
    reg(
        &["infiniband", "moss0", "sys_image_guid"],
        format_guid_colon(soft.device.sys_image_guid),
    );
    reg(
        &["infiniband", "moss0", "ports", "1", "state"],
        String::from(format_port_state(soft.port.state)),
    );
    reg(
        &["infiniband", "moss0", "ports", "1", "phys_state"],
        String::from(format_phys_state(soft.port.phys_state)),
    );
    reg(
        &["infiniband", "moss0", "ports", "1", "link_layer"],
        String::from(format_link_layer(soft.port.link_layer)),
    );
}

/// Pure-safe `NETLINK_RDMA` (`20`) socket serving `RDMA_NL_NLDEV` device/port dumps.
pub struct RdmaNetlinkSocket {
    bound_pid: SpinLock<u32>,
    replies: VecDeque<Vec<u8>>,
}

impl Default for RdmaNetlinkSocket {
    fn default() -> Self {
        Self::new()
    }
}

impl RdmaNetlinkSocket {
    /// Creates a new `NETLINK_RDMA` socket exposing `moss0`.
    pub const fn new() -> Self {
        Self {
            bound_pid: SpinLock::new(0),
            replies: VecDeque::new(),
        }
    }

    async fn process_send(&mut self, buf: UA, count: usize) -> Result<usize> {
        if !(16..=MAX_WRITE).contains(&count) {
            return Err(KernelError::InvalidValue);
        }
        let mut raw = vec![0u8; count];
        copy_from_user_slice(buf, &mut raw).await?;
        let (_len, msg_type, _flags, seq, pid) = parse_nlmsg_header(&raw).map_err(errno)?;
        let out_pid = if pid != 0 {
            pid
        } else {
            *self.bound_pid.lock_save_irq()
        };
        let soft = SoftDevice::moss(DEVICE_MAX_PD);
        if rdma_nl_client(msg_type) == RDMA_NL_NLDEV {
            match rdma_nl_op(msg_type) {
                RDMA_NLDEV_CMD_GET => {
                    let info = NldevInfo {
                        dev_index: 1,
                        dev_name: "moss0",
                        fw_ver: "0.2.2",
                        port_count: u32::from(soft.device.phys_port_cnt),
                        node_guid: soft.device.node_guid,
                        sys_image_guid: soft.device.sys_image_guid,
                        node_type: RDMA_NODE_IB_CA,
                    };
                    self.replies
                        .push_back(encode_nldev_get_reply(seq, out_pid, info));
                    self.replies.push_back(encode_nlmsg_done(seq, out_pid));
                }
                RDMA_NLDEV_CMD_PORT_GET => {
                    self.replies.push_back(encode_nldev_port_get_reply(
                        seq,
                        out_pid,
                        1,
                        1,
                        soft.port.state,
                        soft.port.phys_state,
                    ));
                    self.replies.push_back(encode_nlmsg_done(seq, out_pid));
                }
                _ => {
                    self.replies
                        .push_back(encode_nlmsg_error(seq, out_pid, -95, &raw));
                }
            }
        } else {
            self.replies
                .push_back(encode_nlmsg_error(seq, out_pid, -95, &raw));
        }
        Ok(count)
    }

    async fn process_recv(&mut self, buf: UA, count: usize) -> Result<(usize, Option<SockAddr>)> {
        let Some(msg) = self.replies.pop_front() else {
            return Err(KernelError::TryAgain);
        };
        let n = msg.len().min(count);
        if n > 0 {
            copy_to_user_slice(&msg[..n], buf).await?;
        }
        // Return `None` for the peer address to match `WireGuard` netlink
        // sockets (`src/net/wireguard.rs:827`) and avoid the inverted
        // `addr.is_null()` check in `src/net/syscalls/recv.rs:38` when callers
        // use `recv(2)` with null `addr`/`addrlen`.
        Ok((n, None))
    }
}

#[async_trait]
impl SocketOps for RdmaNetlinkSocket {
    async fn bind(&self, addr: SockAddr) -> Result<()> {
        match addr {
            SockAddr::Nl(nl) => {
                *self.bound_pid.lock_save_irq() = nl.pid;
                Ok(())
            }
            _ => Err(KernelError::InvalidValue),
        }
    }

    async fn recv(
        &mut self,
        _ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        _flags: RecvFlags,
    ) -> Result<(usize, Option<SockAddr>)> {
        self.process_recv(buf, count).await
    }

    async fn recvfrom(
        &mut self,
        _ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        _flags: RecvFlags,
        _addr: Option<SockAddr>,
    ) -> Result<(usize, Option<SockAddr>)> {
        self.process_recv(buf, count).await
    }

    async fn send(
        &mut self,
        _ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        _flags: SendFlags,
    ) -> Result<usize> {
        self.process_send(buf, count).await
    }

    async fn sendto(
        &mut self,
        _ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        _flags: SendFlags,
        addr: SockAddr,
    ) -> Result<usize> {
        if !matches!(addr, SockAddr::Nl(_)) {
            return Err(KernelError::InvalidValue);
        }
        self.process_send(buf, count).await
    }

    fn socket_domain(&self) -> i32 {
        AF_NETLINK
    }

    fn socket_type(&self) -> i32 {
        SOCK_RAW
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        let ready = !self.replies.is_empty();
        Box::pin(async move {
            if ready {
                Ok(())
            } else {
                Err(KernelError::TryAgain)
            }
        })
    }

    fn as_file(self: Box<Self>) -> Box<dyn FileOps> {
        self
    }
}

/// Pure-safe `/dev/infiniband/rdma_cm` (`ucma`) file handle.
struct UcmaFileOps {
    cm: UcmaFile,
}

#[async_trait]
impl FileOps for UcmaFileOps {
    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::SeekPipe)
    }

    async fn write(&mut self, _ctx: &mut FileCtx, buf: UA, count: usize) -> Result<usize> {
        if !(8..=MAX_WRITE).contains(&count) {
            return Err(KernelError::InvalidValue);
        }
        let mut raw = vec![0u8; count];
        copy_from_user_slice(buf, &mut raw).await?;
        let (hdr, body) = decode_ucm_hdr(&raw).map_err(errno)?;
        match hdr.cmd {
            RDMA_USER_CM_CMD_CREATE_ID => {
                let req = decode_ucm_create_id(body).map_err(errno)?;
                let id = self.cm.create_id(&req).map_err(errno)?;
                let dst = user_addr(req.response, 4)?;
                if let Err(err) = copy_to_user_slice(&id.to_le_bytes(), dst).await {
                    let _ = self.cm.destroy_id(id);
                    return Err(err);
                }
            }
            RDMA_USER_CM_CMD_DESTROY_ID => {
                let req = decode_ucm_destroy_id(body).map_err(errno)?;
                let events = self.cm.destroy_id(req.id).map_err(errno)?;
                if req.response != 0 {
                    let dst = user_addr(req.response, 4)?;
                    copy_to_user_slice(&events.to_le_bytes(), dst).await?;
                }
            }
            RDMA_USER_CM_CMD_BIND_IP
            | RDMA_USER_CM_CMD_RESOLVE_IP
            | RDMA_USER_CM_CMD_RESOLVE_ROUTE
            | RDMA_USER_CM_CMD_CONNECT
            | RDMA_USER_CM_CMD_LISTEN
            | RDMA_USER_CM_CMD_DISCONNECT => {
                if body.len() < 4 {
                    return Err(KernelError::NoSpace);
                }
                let id = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                self.cm.step(id, hdr.cmd).map_err(errno)?;
            }
            RDMA_USER_CM_CMD_GET_EVENT => {
                if body.len() < 8 {
                    return Err(KernelError::NoSpace);
                }
                let resp = u64::from_le_bytes([
                    body[0], body[1], body[2], body[3], body[4], body[5], body[6], body[7],
                ]);
                let Some(ev) = self.cm.pop_event() else {
                    return Err(KernelError::TryAgain);
                };
                let mut enc = [0u8; 24];
                enc[0..8].copy_from_slice(&ev.uid.to_le_bytes());
                enc[8..12].copy_from_slice(&ev.id.to_le_bytes());
                enc[12..16].copy_from_slice(&ev.event.to_le_bytes());
                enc[16..20].copy_from_slice(&ev.status.to_le_bytes());
                let dst = user_addr(resp, enc.len())?;
                copy_to_user_slice(&enc, dst).await?;
            }
            _ => return Err(KernelError::OpNotSupported),
        }
        Ok(count)
    }

    async fn release(&mut self, _ctx: &FileCtx) -> Result<()> {
        self.cm.teardown();
        Ok(())
    }
}

struct UcmaOpenable;

impl OpenableDevice for UcmaOpenable {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        Ok(Arc::new(OpenFile::new(
            Box::new(UcmaFileOps {
                cm: UcmaFile::new(),
            }),
            flags,
        )))
    }
}

struct UverbsCharDev {
    dev: Arc<dyn OpenableDevice>,
    ucma: Arc<dyn OpenableDevice>,
}

impl CharDriver for UverbsCharDev {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        match minor {
            UVERBS_MINOR => Some(self.dev.clone()),
            UCMA_MINOR => Some(self.ucma.clone()),
            _ => None,
        }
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
    devfs().mknod_in_dir(
        "infiniband",
        "rdma_cm",
        CharDevDescriptor {
            major,
            minor: UCMA_MINOR,
        },
        FilePermissions::from_bits_retain(0o666),
    )?;
    let soft = SoftDevice::moss(DEVICE_MAX_PD);
    register_rdma_sysfs(&soft, major);
    let dev = Arc::new(UverbsDevice {
        soft,
        budget: Arc::new(PdBudget::new(DEVICE_MAX_PD)),
        users: SpinLock::new(UserPdQuotas::new(USER_MAX_PD)),
        pin_quotas: SpinLock::new(UserPinQuotas::new(DEFAULT_PARTITION_PIN_BYTES)),
    });
    dm.register_char_driver(
        major,
        Arc::new(UverbsCharDev {
            dev: Arc::new(UverbsOpenable(dev)),
            ucma: Arc::new(UcmaOpenable),
        }),
    )
}

kernel_driver!(uverbs_chardev_init);
