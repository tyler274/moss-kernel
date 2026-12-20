//! Per-file uverbs state and command execution for a software RoCEv2 loopback device.
//!
//! Each open owns a [`UverbsFile`]: a private [`ResourceTable`] holding the device node,
//! at most one context, and the file's protection domains, memory regions, completion
//! queues, and queue pairs. Handles given to userspace are table keys, so a handle from
//! another file or a freed object never names a live object here. [`UverbsFile::teardown`],
//! run on close, destroys QPs, then CQs, then MRs (revoke -> unmap -> quiesce -> release
//! -> destroy, refunding pin quotas), then PDs, then the context, matching the DAG.
//!
//! PDs are charged twice: to the device-wide [`PdBudget`] reported as `max_pd` (`ENOMEM`
//! when spent), and to the opener's per-uid quota from [`UserPdQuotas`] (`EAGAIN`).
//! Memory region pins are charged twice under `RT-M3`: to the caller's per-uid
//! [`MemlockAccount`] checked against `RLIMIT_MEMLOCK` (bypassed by `CAP_IPC_LOCK`) and to
//! the partition [`ArenaQuota`] from [`UserPinQuotas`] (`ENOMEM` when spent).

extern crate alloc;

use crate::RdmaError;
use crate::access::Access;
use crate::handle::{Handle, Key, ObjectKind, kind};
use crate::loopback::{
    CqState, DEVICE_MAX_CQ, DEVICE_MAX_MR, DEVICE_MAX_QP, DEVICE_MAX_SRQ, IB_QP_ACCESS_FLAGS,
    IB_QP_CUR_STATE, IB_QP_DEST_QPN, IB_QP_PORT, IB_QP_QKEY, IB_QP_RQ_PSN, IB_QP_SQ_PSN,
    IB_QP_STATE, IB_QPS_RESET, IB_QPT_RC, IB_QPT_UC, IB_QPT_UD, IB_SEND_SIGNALED,
    IB_SEND_SOLICITED, IB_WC_RDMA_READ, IB_WC_RDMA_WRITE, IB_WC_RECV, IB_WC_RECV_RDMA_WITH_IMM,
    IB_WC_SEND, IB_WC_SUCCESS, IB_WC_WITH_IMM, IB_WR_RDMA_READ, IB_WR_RDMA_WRITE,
    IB_WR_RDMA_WRITE_WITH_IMM, IB_WR_SEND, IB_WR_SEND_WITH_IMM, LoopbackCopyOp, MAX_CQE,
    MAX_INLINE_DATA, MAX_LOOPBACK_MSG_LEN, MAX_QP_WR, MAX_SRQ_WR, POLL_CQ_RESP_HDR_SIZE, PSN_MASK,
    PreparedSend, PreparedWr, QpState, RecvWr, RethHeader, RoceFrame, RoceOpcode, SrqState,
    WC_SIZE, WorkCompletion, decode_recv_wrs, decode_send_wrs, is_valid_qp_transition,
    poll_cq_max_wc, qp_allows_post_recv, qp_allows_post_send, required_remote_access,
    validate_modify_srq,
};
use crate::pin::{DmaGate, PinSource, PinnedRegion};
use crate::quota::{MemlockAccount, PAGE_SIZE, PinCharge, PinLimits};
use crate::sge::{IovaRange, MAX_SGE};
use crate::table::ResourceTable;
use crate::uapi::{
    AllocPdResp, Command, CreateCqReq, CreateCqResp, CreateQpReq, CreateQpResp, CreateSrqReq,
    CreateSrqResp, DestroyCqResp, DestroyQpResp, DestroySrqResp, GetContextResp, ModifyQpReq,
    ModifySrqReq, PollCqRespHdr, PostRecvReq, PostRecvResp, PostSendReq, PostSendResp,
    QueryDeviceResp, QueryPortResp, QueryQpReq, QueryQpResp, QuerySrqResp, RegDmabufMrReq,
    RegDmabufMrResp, RegMrReq, RegMrResp, UverbsError, WriteCmd, response_copy,
    validate_dmabuf_range,
};
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::future::Future;
use core::sync::atomic::{AtomicU32, Ordering};
use elymalloc_core::{ArenaConfig, ArenaQuota};

/// Table slots per file: the device, one context, and [`FILE_MAX_PD`] protection domains.
pub const TABLE_SLOTS: usize = 32;
/// Protection domains one file may hold at once.
pub const FILE_MAX_PD: u32 = TABLE_SLOTS as u32 - 2;

/// Protection domains one uid may hold at once across every file it opened: a quarter of
/// the Moss device's 1024, so one user can never take the whole device-wide `max_pd`.
pub const USER_MAX_PD: u32 = 256;

/// Default per-partition RDMA pin quota (`RT-M3` `ArenaQuota`): 64 MiB.
pub const DEFAULT_PARTITION_PIN_BYTES: usize = 64 * 1024 * 1024;
/// Default per-uid `RLIMIT_MEMLOCK` limit used when constructing a standalone `UverbsFile`:
/// 64 KiB, matching the Linux and Moss default.
pub const DEFAULT_MEMLOCK_BYTES: u64 = 64 * 1024;

/// Per-uid protection domain quotas.
///
/// Each uid gets one [`ArenaQuota`] counting one unit per live PD, capped at the
/// registry's limit. Every file opened by that uid charges the same quota on `ALLOC_PD`,
/// and `DEALLOC_PD` and file teardown refund it. A spent quota is `EAGAIN`, as Linux
/// returns when an rdma cgroup limit is reached; the device-wide [`PdBudget`] still
/// applies on top and is `ENOMEM`. Quotas no open file holds are dropped on the next
/// lookup.
pub struct UserPdQuotas {
    max: u32,
    users: BTreeMap<u32, Arc<ArenaQuota>>,
}

impl fmt::Debug for UserPdQuotas {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserPdQuotas")
            .field("max", &self.max)
            .field("users", &self.users.len())
            .finish()
    }
}

impl UserPdQuotas {
    /// Creates a registry giving every uid `max` live PDs.
    pub const fn new(max: u32) -> Self {
        Self {
            max,
            users: BTreeMap::new(),
        }
    }

    /// The quota shared by every file `uid` opens.
    pub fn quota_for(&mut self, uid: u32) -> Arc<ArenaQuota> {
        self.users.retain(|_, quota| Arc::strong_count(quota) > 1);
        let max = self.max as usize;
        Arc::clone(
            self.users
                .entry(uid)
                .or_insert_with(|| Arc::new(ArenaQuota::new(ArenaConfig::partition(max)))),
        )
    }

    /// Number of uids with a quota held by an open file.
    pub fn users(&self) -> usize {
        self.users
            .values()
            .filter(|quota| Arc::strong_count(quota) > 1)
            .count()
    }
}

/// Device-wide registries of `RT-M3` per-partition pin [`ArenaQuota`]s and per-uid
/// [`MemlockAccount`]s shared across all open uverbs files.
pub struct UserPinQuotas {
    partition_max_bytes: usize,
    partitions: BTreeMap<u32, Arc<ArenaQuota>>,
    memlocks: BTreeMap<u32, Arc<MemlockAccount>>,
}

impl fmt::Debug for UserPinQuotas {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserPinQuotas")
            .field("partition_max_bytes", &self.partition_max_bytes)
            .field("partitions", &self.partitions.len())
            .field("memlocks", &self.memlocks.len())
            .finish()
    }
}

impl UserPinQuotas {
    /// Creates a pin-quota registry capping each partition at `partition_max_bytes`.
    pub const fn new(partition_max_bytes: usize) -> Self {
        Self {
            partition_max_bytes,
            partitions: BTreeMap::new(),
            memlocks: BTreeMap::new(),
        }
    }

    /// Returns the shared `(memlock, partition_quota)` pair for `(partition_id, uid)`.
    /// Unreferenced entries are reclaimed on lookup.
    pub fn quota_for(
        &mut self,
        partition_id: u32,
        uid: u32,
    ) -> (Arc<MemlockAccount>, Arc<ArenaQuota>) {
        self.partitions.retain(|_, q| Arc::strong_count(q) > 1);
        self.memlocks.retain(|_, m| Arc::strong_count(m) > 1);
        let cap = self.partition_max_bytes;
        let partition = Arc::clone(
            self.partitions
                .entry(partition_id)
                .or_insert_with(|| Arc::new(ArenaQuota::new(ArenaConfig::partition(cap)))),
        );
        let memlock = Arc::clone(
            self.memlocks
                .entry(uid)
                .or_insert_with(|| Arc::new(MemlockAccount::new())),
        );
        (memlock, partition)
    }
}

/// One descriptor slot for the `GET_CONTEXT` async event file, following Linux
/// `get_unused_fd_flags` and `fd_install`.
pub trait AsyncFdSlot {
    /// Error returned when no descriptor number is free.
    type Error;

    /// Reserves a descriptor number and returns it.
    fn reserve(&mut self) -> Result<u32, Self::Error>;

    /// Installs the event file at the reserved number.
    fn publish(self);
}

/// Device-wide protection domain budget shared by every open file, reported as
/// `max_pd`. A file that leaked PDs on close would exhaust it.
#[derive(Debug)]
pub struct PdBudget {
    live: AtomicU32,
    max: u32,
}

impl PdBudget {
    /// Creates a budget of `max` live PDs.
    pub const fn new(max: u32) -> Self {
        Self {
            live: AtomicU32::new(0),
            max,
        }
    }

    /// Maximum live PDs.
    pub const fn max(&self) -> u32 {
        self.max
    }

    /// Live PDs across every file.
    pub fn live(&self) -> u32 {
        self.live.load(Ordering::Acquire)
    }

    fn try_charge(&self) -> Result<(), UverbsError> {
        let mut live = self.live.load(Ordering::Acquire);
        loop {
            if live >= self.max {
                return Err(UverbsError::NoMem);
            }
            match self.live.compare_exchange_weak(
                live,
                live + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(seen) => live = seen,
            }
        }
    }

    fn refund(&self) {
        let prev = self.live.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 0, "PdBudget refund underflow");
    }
}

/// `IB_PORT_DOWN`.
pub const PORT_DOWN: u8 = 1;
/// `IB_PORT_ACTIVE`.
pub const PORT_ACTIVE: u8 = 4;
/// `IB_PORT_PHYS_STATE_DISABLED`.
pub const PHYS_STATE_DISABLED: u8 = 3;
/// `IB_PORT_PHYS_STATE_LINK_UP`.
pub const PHYS_STATE_LINK_UP: u8 = 5;
/// `IB_LINK_LAYER_ETHERNET`.
pub const LINK_LAYER_ETHERNET: u8 = 2;
/// `IB_MTU_1024`.
pub const MTU_1024: u8 = 3;

/// Attributes reported by a software device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SoftDevice {
    /// `QUERY_DEVICE` response.
    pub device: QueryDeviceResp,
    /// `QUERY_PORT` response for port 1, its only port.
    pub port: QueryPortResp,
    /// Completion vectors reported by `GET_CONTEXT`.
    pub num_comp_vectors: u32,
}

impl SoftDevice {
    /// The Moss software RoCEv2 loopback device: one active Ethernet port supporting
    /// PDs, MRs, CQs, QPs, `POST_SEND`, and `POLL_CQ`.
    pub fn moss(max_pd: u32) -> Self {
        Self {
            device: QueryDeviceResp {
                node_guid: 0x4d4f_5353_0000_0001,
                sys_image_guid: 0x4d4f_5353_0000_0001,
                max_mr_size: u64::from(MAX_LOOPBACK_MSG_LEN),
                page_size_cap: !(PAGE_SIZE - 1),
                vendor_id: 0x4d_4f53,
                max_qp: DEVICE_MAX_QP,
                max_qp_wr: MAX_QP_WR,
                max_sge: MAX_SGE as u32,
                max_sge_rd: MAX_SGE as u32,
                max_cq: DEVICE_MAX_CQ,
                max_cqe: MAX_CQE,
                max_mr: DEVICE_MAX_MR,
                max_pd,
                max_srq: DEVICE_MAX_SRQ,
                max_srq_wr: MAX_SRQ_WR,
                max_srq_sge: MAX_SGE as u32,
                max_pkeys: 1,
                phys_port_cnt: 1,
                ..QueryDeviceResp::default()
            },
            port: QueryPortResp {
                max_msg_sz: MAX_LOOPBACK_MSG_LEN,
                gid_tbl_len: 1,
                pkey_tbl_len: 1,
                // Keep IB_PORT_DOWN until MODIFY_QP / link activation lands (usertest M6.6b.2).
                state: PORT_DOWN,
                max_mtu: MTU_1024,
                active_mtu: MTU_1024,
                active_width: 1,
                active_speed: 1,
                phys_state: PHYS_STATE_DISABLED,
                link_layer: LINK_LAYER_ETHERNET,
                ..QueryPortResp::default()
            },
            num_comp_vectors: 1,
        }
    }

    /// Attributes of the one-based `port_num`, or `EINVAL` as Linux `ib_query_port`.
    pub fn query_port(&self, port_num: u8) -> Result<QueryPortResp, UverbsError> {
        if port_num == 0 || port_num > self.device.phys_port_cnt {
            return Err(UverbsError::Inval);
        }
        Ok(self.port)
    }
}

/// Core response bytes to copy to `response`, followed by `zero` zero bytes, as Linux
/// `uverbs_response`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    /// User address of the response buffer.
    pub response: u64,
    /// Leading bytes of the response struct that fit the user buffer.
    pub bytes: Vec<u8>,
    /// User bytes past the struct to clear.
    pub zero: usize,
}

impl Reply {
    fn new(response: u64, resp: &[u8], core_out: usize) -> Self {
        let plan = response_copy(resp.len(), core_out);
        Self {
            response,
            bytes: resp[..plan.copy].to_vec(),
            zero: plan.zero,
        }
    }
}

/// Object created by a command that must be destroyed if copying its response faults.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UndoObject {
    /// Protection domain handle from `ALLOC_PD`.
    Pd(u32),
    /// Memory region handle from `REG_MR`.
    Mr(u32),
    /// Completion queue handle from `CREATE_CQ`.
    Cq(u32),
    /// Shared receive queue handle from `CREATE_SRQ`.
    Srq(u32),
    /// Queue pair handle from `CREATE_QP`.
    Qp(u32),
}

/// What the kernel must do to finish a command [`UverbsFile::execute`] accepted.
#[derive(Debug)]
pub enum Outcome {
    /// A context was opened. Finish it with [`UverbsFile::finish_context`].
    Context {
        /// User address of the response buffer.
        response: u64,
        /// Bytes of user response buffer for the core response.
        core_out: usize,
    },
    /// Copy `reply`. If the copy faults and `undo` is set, roll it back with
    /// [`UverbsFile::undo`] so a failed command leaves nothing behind.
    Reply {
        /// Bytes to copy out.
        reply: Reply,
        /// Object created by this command.
        undo: Option<UndoObject>,
    },
    /// A `POST_SEND` batch was validated and admitted against every source and
    /// destination MR's [`DmaGate`](crate::pin::DmaGate). Execute the loopback copy
    /// while holding the tickets inside [`PreparedSend`], then call
    /// [`UverbsFile::complete_post_send`].
    PostSend(PreparedSend),
    /// Nothing to copy out.
    Done,
}

/// Resources of one open uverbs file.
pub struct UverbsFile {
    table: Box<ResourceTable<TABLE_SLOTS>>,
    device: Handle<kind::Device>,
    context: Option<Handle<kind::Context>>,
    pds: Vec<Handle<kind::Pd>>,
    mrs: Vec<Handle<kind::Mr>>,
    mr_user_bases: BTreeMap<u32, (u64, u64)>,
    dmabuf_mr_ids: BTreeMap<u32, u64>,
    cqs: BTreeMap<u32, CqState>,
    srqs: BTreeMap<u32, SrqState>,
    qps: BTreeMap<u32, QpState>,
    next_qpn: u32,
    next_srqn: u32,
    budget: Arc<PdBudget>,
    user: Arc<ArenaQuota>,
    memlock: Arc<MemlockAccount>,
    pin_partition: Arc<ArenaQuota>,
    pin_limits: PinLimits,
}

impl fmt::Debug for UverbsFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UverbsFile")
            .field("context", &self.context)
            .field("pds", &self.pds)
            .field("mrs", &self.mrs)
            .field("cqs", &self.cqs.len())
            .field("srqs", &self.srqs.len())
            .field("qps", &self.qps.len())
            .field("budget", &self.budget)
            .finish_non_exhaustive()
    }
}

impl UverbsFile {
    /// Creates the state for a newly opened file charging PDs to `budget` and `user`,
    /// using standalone default `RT-M3` pin quotas (`DEFAULT_MEMLOCK_BYTES` and
    /// `DEFAULT_PARTITION_PIN_BYTES`).
    pub fn new(budget: Arc<PdBudget>, user: Arc<ArenaQuota>) -> Result<Self, RdmaError> {
        let memlock = Arc::new(MemlockAccount::new());
        let pin_partition = Arc::new(ArenaQuota::new(ArenaConfig::partition(
            DEFAULT_PARTITION_PIN_BYTES,
        )));
        let limits = PinLimits {
            memlock_bytes: Some(DEFAULT_MEMLOCK_BYTES),
            cap_ipc_lock: false,
        };
        Self::with_pin_quota(budget, user, memlock, pin_partition, limits)
    }

    /// Creates the state for a newly opened file with explicit `RT-M3` pin quotas.
    pub fn with_pin_quota(
        budget: Arc<PdBudget>,
        user: Arc<ArenaQuota>,
        memlock: Arc<MemlockAccount>,
        pin_partition: Arc<ArenaQuota>,
        pin_limits: PinLimits,
    ) -> Result<Self, RdmaError> {
        let mut table = Box::new(ResourceTable::new());
        let device = table.create_device()?;
        Ok(Self {
            table,
            device,
            context: None,
            pds: Vec::new(),
            mrs: Vec::new(),
            mr_user_bases: BTreeMap::new(),
            dmabuf_mr_ids: BTreeMap::new(),
            cqs: BTreeMap::new(),
            srqs: BTreeMap::new(),
            qps: BTreeMap::new(),
            next_qpn: 1,
            next_srqn: 1,
            budget,
            user,
            memlock,
            pin_partition,
            pin_limits,
        })
    }

    /// Updates the `RLIMIT_MEMLOCK` and `CAP_IPC_LOCK` limits applied to subsequent
    /// `REG_MR` calls.
    pub fn set_pin_limits(&mut self, limits: PinLimits) {
        self.pin_limits = limits;
    }

    /// Pages currently pinned against this file's [`MemlockAccount`].
    pub fn memlock_pinned_pages(&self) -> u64 {
        self.memlock.pinned_pages()
    }

    /// Bytes currently charged against this file's partition pin [`ArenaQuota`].
    pub fn pin_quota_used_bytes(&self) -> usize {
        self.pin_partition.stats().live_bytes
    }

    /// Whether `GET_CONTEXT` has succeeded on this file.
    pub fn has_context(&self) -> bool {
        self.context.is_some()
    }

    /// Number of live protection domains.
    pub fn pd_count(&self) -> usize {
        self.pds.len()
    }

    /// Number of live memory regions.
    pub fn mr_count(&self) -> usize {
        self.mrs.len()
    }

    /// Number of live completion queues.
    pub fn cq_count(&self) -> usize {
        self.cqs.len()
    }

    /// Number of live shared receive queues.
    pub fn srq_count(&self) -> usize {
        self.srqs.len()
    }

    /// Number of live queue pairs.
    pub fn qp_count(&self) -> usize {
        self.qps.len()
    }

    /// Number of live objects in the file's table, including the device.
    pub fn live_objects(&self) -> usize {
        self.table.live_count()
    }

    /// Checks the table's DAG invariants.
    pub fn check_invariants(&self) -> bool {
        self.table.check_invariants()
    }

    fn context(&self) -> Result<Handle<kind::Context>, UverbsError> {
        self.context.ok_or(UverbsError::Inval)
    }

    fn require_kind(&self, handle: u32, expected: ObjectKind) -> Result<Key, UverbsError> {
        let key = Key(handle);
        match self.table.kind_of(key) {
            Some(kind) if kind == expected => Ok(key),
            Some(_) => Err(UverbsError::Inval),
            None => Err(UverbsError::NoEnt),
        }
    }

    /// Opens the file's context. A second context is `EINVAL`.
    pub fn open_context(&mut self) -> Result<(), UverbsError> {
        if self.context.is_some() {
            return Err(UverbsError::Inval);
        }
        self.context = Some(self.table.create_context(self.device)?);
        Ok(())
    }

    /// Finishes a `GET_CONTEXT` that [`execute`](Self::execute) accepted.
    pub async fn finish_context<S, E, C, F>(
        &mut self,
        dev: &SoftDevice,
        response: u64,
        core_out: usize,
        slot: S,
        copy: C,
    ) -> Result<(), E>
    where
        S: AsyncFdSlot,
        E: From<S::Error>,
        C: FnOnce(Reply) -> F,
        F: Future<Output = Result<(), E>>,
    {
        struct ContextAbortGuard<'a> {
            file: &'a mut UverbsFile,
            armed: bool,
        }

        impl Drop for ContextAbortGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    self.file.abort_context();
                }
            }
        }

        let mut guard = ContextAbortGuard {
            file: self,
            armed: true,
        };
        let mut slot = slot;
        let fd = slot.reserve()?;
        copy(Self::context_reply(dev, fd, response, core_out)).await?;
        slot.publish();
        guard.armed = false;
        Ok(())
    }

    /// Undoes a context opened by this `GET_CONTEXT` whose fd or response failed.
    pub fn abort_context(&mut self) {
        if let Some(context) = self.context
            && self.pds.is_empty()
            && self.cqs.is_empty()
            && self.table.destroy(context).is_ok()
        {
            self.context = None;
        }
    }

    /// Wire response for `GET_CONTEXT` naming the reserved async event fd.
    pub fn context_reply(dev: &SoftDevice, async_fd: u32, response: u64, core_out: usize) -> Reply {
        let resp = GetContextResp {
            async_fd,
            num_comp_vectors: dev.num_comp_vectors,
        };
        Reply::new(response, &resp.encode(), core_out)
    }

    /// Allocates a protection domain and returns its userspace handle.
    pub fn alloc_pd(&mut self) -> Result<u32, UverbsError> {
        let context = self.context()?;
        if !self.user.try_charge(1) {
            return Err(UverbsError::Again);
        }
        if let Err(err) = self.budget.try_charge() {
            self.user.release(1);
            return Err(err);
        }
        match self.table.alloc_pd(context) {
            Ok(pd) => {
                self.pds.push(pd);
                Ok(pd.key().0)
            }
            Err(err) => {
                self.refund_pd();
                Err(err.into())
            }
        }
    }

    fn refund_pd(&self) {
        self.budget.refund();
        self.user.release(1);
    }

    /// Frees the protection domain named by `handle`.
    pub fn dealloc_pd(&mut self, handle: u32) -> Result<(), UverbsError> {
        let key = self.require_kind(handle, ObjectKind::Pd)?;
        let pd = Handle::<kind::Pd>::from_key(key);
        self.table.destroy(pd)?;
        self.pds.retain(|live| *live != pd);
        self.refund_pd();
        Ok(())
    }

    /// Registers a memory region, enforcing `RT-M3` `RLIMIT_MEMLOCK` (unless
    /// `CAP_IPC_LOCK` is held) and the partition [`ArenaQuota`].
    pub fn reg_mr(&mut self, req: &RegMrReq) -> Result<RegMrResp, UverbsError> {
        self.context()?;
        let pd_key = self.require_kind(req.pd_handle, ObjectKind::Pd)?;
        let pd = Handle::<kind::Pd>::from_key(pd_key);
        if req.length == 0 || req.length > u64::from(MAX_LOOPBACK_MSG_LEN) {
            return Err(UverbsError::Inval);
        }
        let user_range = IovaRange::user(req.start, req.length)?;
        let iova = if req.hca_va == 0 || req.hca_va == req.start {
            user_range
        } else {
            IovaRange::new(req.hca_va, req.length)?
        };
        let access = Access::decode(req.access_flags)?;
        let pages = user_range.pages();
        if iova.pages() > pages {
            return Err(UverbsError::Inval);
        }
        let charge =
            PinCharge::try_new(&self.memlock, &self.pin_partition, pages, self.pin_limits)?;
        let source = PinSource::UserPages {
            start: (req.start / PAGE_SIZE) * PAGE_SIZE,
            pages,
            writable: access.needs_writable_pin(),
        };
        let region = PinnedRegion::new(source, charge)?;
        region.gate().complete_map()?;
        let mr = match self.table.reg_mr(pd, region, iova, access) {
            Ok(mr) => mr,
            Err((err, region)) => {
                // Transition the rejected region to Released so its PinCharge refunds cleanly.
                let _ = region.gate().revoke();
                let _ = region.gate().complete_unmap();
                let _ = region.gate().try_quiesce();
                let _ = region.gate().release();
                let _ = region.into_unpin();
                return Err(err.into());
            }
        };
        self.mrs.push(mr);
        let key = mr.key().0;
        self.mr_user_bases.insert(key, (iova.start(), req.start));
        Ok(RegMrResp {
            mr_handle: key,
            lkey: key,
            rkey: key,
        })
    }

    /// Returns whether `handle` names a live `dma-buf`-backed memory region.
    pub fn is_dmabuf_mr(&self, handle: u32) -> bool {
        self.dmabuf_mr_ids.contains_key(&handle)
    }

    /// Returns the cloned [`DmaGate`] for a live `dma-buf`-backed MR so the kernel can
    /// bind a `DmaBuf::move_notify` eviction callback.
    pub fn dmabuf_mr_gate(&self, handle: u32) -> Result<Arc<DmaGate>, UverbsError> {
        if !self.dmabuf_mr_ids.contains_key(&handle) {
            return Err(UverbsError::NoEnt);
        }
        let key = self.require_kind(handle, ObjectKind::Mr)?;
        Ok(self.table.mr_gate(Handle::<kind::Mr>::from_key(key))?)
    }

    /// Registers a `dma-buf`-backed memory region identified by `dmabuf_id` and
    /// `dmabuf_size`, enforcing `RT-M3` `RLIMIT_MEMLOCK` (unless `CAP_IPC_LOCK` is held)
    /// and the partition [`ArenaQuota`].
    pub fn reg_dmabuf_mr(
        &mut self,
        req: &RegDmabufMrReq,
        dmabuf_id: u64,
        dmabuf_size: u64,
    ) -> Result<RegDmabufMrResp, UverbsError> {
        self.context()?;
        let pd_key = self.require_kind(req.pd_handle, ObjectKind::Pd)?;
        let pd = Handle::<kind::Pd>::from_key(pd_key);
        if req.fd < 0 || req.reserved != 0 {
            return Err(UverbsError::Inval);
        }
        validate_dmabuf_range(req.offset, req.length, dmabuf_size)?;
        let backing = IovaRange::new(req.offset, req.length)?;
        let iova = IovaRange::new(req.iova, req.length)?;
        let access = Access::decode(req.access_flags)?;
        let pages = backing.pages().max(iova.pages());
        let charge =
            PinCharge::try_new(&self.memlock, &self.pin_partition, pages, self.pin_limits)?;
        let source = PinSource::DmaBuf {
            id: dmabuf_id,
            pages,
        };
        let region = PinnedRegion::new(source, charge)?;
        region.gate().complete_map()?;
        let mr = match self.table.reg_mr(pd, region, iova, access) {
            Ok(mr) => mr,
            Err((err, region)) => {
                // Transition the rejected region to Released so its PinCharge refunds cleanly.
                let _ = region.gate().revoke();
                let _ = region.gate().complete_unmap();
                let _ = region.gate().try_quiesce();
                let _ = region.gate().release();
                let _ = region.into_unpin();
                return Err(err.into());
            }
        };
        self.mrs.push(mr);
        let key = mr.key().0;
        self.dmabuf_mr_ids.insert(key, dmabuf_id);
        Ok(RegDmabufMrResp {
            mr_handle: key,
            lkey: key,
            rkey: key,
            reserved: 0,
        })
    }

    /// Translates a validated `iova` inside memory region `key` to its registered user
    /// virtual address (supporting custom `hca_va` bases).
    pub fn translate_mr_va(&self, key: Key, iova: u64) -> Result<u64, UverbsError> {
        let &(iova_start, user_start) = self.mr_user_bases.get(&key.0).ok_or(UverbsError::NoEnt)?;
        let offset = iova.checked_sub(iova_start).ok_or(UverbsError::Inval)?;
        user_start.checked_add(offset).ok_or(UverbsError::Fault)
    }

    /// Deregisters a memory region using the full revoke-before-free transition sequence
    /// and refunds its `RT-M3` pin quota.
    pub fn dereg_mr(&mut self, handle: u32) -> Result<(), UverbsError> {
        let key = self.require_kind(handle, ObjectKind::Mr)?;
        let mr = Handle::<kind::Mr>::from_key(key);
        let gate = self.table.revoke_mr(mr)?;
        let _ = gate.complete_unmap();
        gate.try_quiesce()?;
        let _ = gate.release();
        let _source = self.table.destroy_mr(mr)?;
        self.mrs.retain(|live| *live != mr);
        self.mr_user_bases.remove(&handle);
        self.dmabuf_mr_ids.remove(&handle);
        Ok(())
    }

    /// Creates a completion queue scoped to the file's context.
    pub fn create_cq(&mut self, req: &CreateCqReq) -> Result<CreateCqResp, UverbsError> {
        let context = self.context()?;
        if req.comp_channel >= 0 {
            return Err(UverbsError::OpNotSupp);
        }
        let state = CqState::new(req.cqe)?;
        let cq = self.table.create_context_cq(context)?;
        let handle = cq.key().0;
        self.cqs.insert(handle, state);
        Ok(CreateCqResp {
            cq_handle: handle,
            cqe: req.cqe,
        })
    }

    /// Destroys a completion queue with no live QPs referencing it.
    pub fn destroy_cq(&mut self, handle: u32) -> Result<DestroyCqResp, UverbsError> {
        let key = self.require_kind(handle, ObjectKind::Cq)?;
        let cq = Handle::<kind::Cq>::from_key(key);
        self.table.destroy(cq)?;
        let state = self.cqs.remove(&handle).unwrap_or(CqState {
            cqe: 0,
            entries: alloc::collections::VecDeque::new(),
            comp_events_reported: 0,
            async_events_reported: 0,
        });
        Ok(DestroyCqResp {
            comp_events_reported: state.comp_events_reported,
            async_events_reported: state.async_events_reported,
        })
    }

    /// Creates a shared receive queue in `pd_handle`.
    pub fn create_srq(&mut self, req: &CreateSrqReq) -> Result<CreateSrqResp, UverbsError> {
        self.context()?;
        let pd = Handle::<kind::Pd>::from_key(self.require_kind(req.pd_handle, ObjectKind::Pd)?);
        if req.max_wr == 0 || req.max_wr > MAX_SRQ_WR || req.max_sge == 0 {
            return Err(UverbsError::Inval);
        }
        let max_sge = req.max_sge.min(MAX_SGE as u32);
        let srqn = self.next_srqn;
        let state = SrqState::new(srqn, pd, req.max_wr, max_sge, req.srq_limit)?;
        let srq = self.table.create_srq(pd)?;
        let handle = srq.key().0;
        self.next_srqn = self.next_srqn.wrapping_add(1).max(1);
        self.srqs.insert(handle, state);
        Ok(CreateSrqResp {
            srq_handle: handle,
            max_wr: req.max_wr,
            max_sge,
            srqn,
        })
    }

    /// Destroys a shared receive queue with no live QPs attached to it.
    pub fn destroy_srq(&mut self, handle: u32) -> Result<DestroySrqResp, UverbsError> {
        let key = self.require_kind(handle, ObjectKind::Srq)?;
        let srq = Handle::<kind::Srq>::from_key(key);
        self.table.destroy(srq)?;
        let events_reported = self.srqs.remove(&handle).map_or(0, |st| st.events_reported);
        Ok(DestroySrqResp { events_reported })
    }

    /// Modifies attributes (`IB_SRQ_MAX_WR`, `IB_SRQ_LIMIT`) on a live SRQ.
    pub fn modify_srq(&mut self, req: &ModifySrqReq) -> Result<(), UverbsError> {
        self.context()?;
        self.require_kind(req.srq_handle, ObjectKind::Srq)?;
        let srq = self
            .srqs
            .get_mut(&req.srq_handle)
            .ok_or(UverbsError::NoEnt)?;
        let (max_wr, srq_limit) = validate_modify_srq(
            req.attr_mask,
            srq.max_wr,
            srq.srq_limit,
            srq.recv_queue.len(),
            req.max_wr,
            req.srq_limit,
        )?;
        srq.max_wr = max_wr;
        srq.srq_limit = srq_limit;
        Ok(())
    }

    /// Queries the current configuration of a live SRQ.
    pub fn query_srq(&self, srq_handle: u32) -> Result<QuerySrqResp, UverbsError> {
        self.context()?;
        self.require_kind(srq_handle, ObjectKind::Srq)?;
        let srq = self.srqs.get(&srq_handle).ok_or(UverbsError::NoEnt)?;
        Ok(QuerySrqResp {
            max_wr: srq.max_wr,
            max_sge: srq.max_sge,
            srq_limit: srq.srq_limit,
            reserved: 0,
        })
    }

    /// Queries the current state and attributes of a live QP.
    pub fn query_qp(&self, req: &QueryQpReq) -> Result<QueryQpResp, UverbsError> {
        self.context()?;
        self.require_kind(req.qp_handle, ObjectKind::Qp)?;
        let qp = self.qps.get(&req.qp_handle).ok_or(UverbsError::NoEnt)?;
        Ok(QueryQpResp {
            max_send_wr: qp.max_send_wr,
            max_recv_wr: qp.max_recv_wr,
            max_send_sge: qp.max_send_sge,
            max_recv_sge: qp.max_recv_sge,
            max_inline_data: qp.max_inline_data,
            qkey: qp.qkey,
            rq_psn: qp.rq_psn,
            sq_psn: qp.sq_psn,
            dest_qp_num: qp.dest_qpn,
            qp_access_flags: qp.qp_access_flags,
            qp_state: qp.state,
            cur_qp_state: qp.state,
            port_num: qp.port_num,
            sq_sig_all: u8::from(qp.sq_sig_all),
            ..QueryQpResp::default()
        })
    }

    /// Posts receive work requests to a shared receive queue.
    pub fn post_srq_recv(
        &mut self,
        req: &PostRecvReq,
        payload: &[u8],
    ) -> Result<PostRecvResp, UverbsError> {
        self.context()?;
        self.require_kind(req.handle, ObjectKind::Srq)?;
        let decoded = decode_recv_wrs(payload, req.wr_count, req.sge_count, req.wqe_size)?;
        let srq = self.srqs.get_mut(&req.handle).ok_or(UverbsError::NoEnt)?;
        if srq.recv_queue.len() + decoded.len() > srq.max_wr as usize {
            return Err(UverbsError::NoMem);
        }
        for wr in &decoded {
            if wr.sges.len() > srq.max_sge as usize {
                return Err(UverbsError::Inval);
            }
        }
        for wr in decoded {
            srq.push_recv(wr)?;
        }
        Ok(PostRecvResp { bad_wr: 0 })
    }

    /// Creates a queue pair in `pd_handle` bound to `send_cq_handle`, `recv_cq_handle`,
    /// and optionally a shared receive queue when `is_srq != 0`.
    pub fn create_qp(&mut self, req: &CreateQpReq) -> Result<CreateQpResp, UverbsError> {
        self.context()?;
        if !matches!(req.qp_type, IB_QPT_RC | IB_QPT_UC | IB_QPT_UD) {
            return Err(UverbsError::Inval);
        }
        let pd = Handle::<kind::Pd>::from_key(self.require_kind(req.pd_handle, ObjectKind::Pd)?);
        let send_cq =
            Handle::<kind::Cq>::from_key(self.require_kind(req.send_cq_handle, ObjectKind::Cq)?);
        let recv_cq =
            Handle::<kind::Cq>::from_key(self.require_kind(req.recv_cq_handle, ObjectKind::Cq)?);
        let srq = if req.is_srq != 0 {
            Some(Handle::<kind::Srq>::from_key(
                self.require_kind(req.srq_handle, ObjectKind::Srq)?,
            ))
        } else {
            None
        };
        let max_send_wr = req.max_send_wr.clamp(1, MAX_QP_WR);
        let max_recv_wr = req.max_recv_wr.clamp(1, MAX_QP_WR);
        let max_send_sge = req.max_send_sge.clamp(1, MAX_SGE as u32);
        let max_recv_sge = req.max_recv_sge.clamp(1, MAX_SGE as u32);
        let qp = self.table.create_qp(pd, send_cq, recv_cq, srq, None)?;
        let handle = qp.key().0;
        let qpn = self.next_qpn;
        self.next_qpn = self.next_qpn.wrapping_add(1).max(1);
        self.qps.insert(
            handle,
            QpState {
                qpn,
                pd,
                send_cq,
                recv_cq,
                srq,
                qp_type: req.qp_type,
                state: IB_QPS_RESET,
                dest_qpn: 0,
                qkey: 0,
                qp_access_flags: 0,
                port_num: 1,
                max_send_wr,
                max_recv_wr,
                max_send_sge,
                max_recv_sge,
                max_inline_data: MAX_INLINE_DATA,
                sq_sig_all: req.sq_sig_all != 0,
                sq_psn: 0,
                rq_psn: 0,
                recv_queue: VecDeque::new(),
                events_reported: 0,
            },
        );
        Ok(CreateQpResp {
            qp_handle: handle,
            qpn,
            max_send_wr,
            max_recv_wr,
            max_send_sge,
            max_recv_sge,
            max_inline_data: MAX_INLINE_DATA,
            reserved: 0,
        })
    }

    /// Transitions a QP through the InfiniBand state machine and updates attributes
    /// selected by `attr_mask`.
    pub fn modify_qp(&mut self, dev: &SoftDevice, req: &ModifyQpReq) -> Result<(), UverbsError> {
        self.context()?;
        self.require_kind(req.qp_handle, ObjectKind::Qp)?;
        let qp = self.qps.get_mut(&req.qp_handle).ok_or(UverbsError::NoEnt)?;
        if req.attr_mask & IB_QP_CUR_STATE != 0 && req.cur_qp_state != qp.state {
            return Err(UverbsError::Inval);
        }
        if req.attr_mask & IB_QP_PORT != 0
            && (req.port_num == 0 || req.port_num > dev.device.phys_port_cnt)
        {
            return Err(UverbsError::Inval);
        }
        if req.attr_mask & IB_QP_STATE != 0 {
            if !is_valid_qp_transition(qp.state, req.qp_state) {
                return Err(UverbsError::Inval);
            }
            qp.state = req.qp_state;
            if req.qp_state == IB_QPS_RESET {
                qp.recv_queue.clear();
                qp.sq_psn = 0;
                qp.rq_psn = 0;
                qp.dest_qpn = 0;
            }
        }
        if req.attr_mask & IB_QP_PORT != 0 {
            qp.port_num = req.port_num;
        }
        if req.attr_mask & IB_QP_ACCESS_FLAGS != 0 {
            qp.qp_access_flags = req.qp_access_flags;
        }
        if req.attr_mask & IB_QP_QKEY != 0 {
            qp.qkey = req.qkey;
        }
        if req.attr_mask & IB_QP_DEST_QPN != 0 {
            qp.dest_qpn = req.dest_qp_num;
        }
        if req.attr_mask & IB_QP_SQ_PSN != 0 {
            qp.sq_psn = req.sq_psn & PSN_MASK;
        }
        if req.attr_mask & IB_QP_RQ_PSN != 0 {
            qp.rq_psn = req.rq_psn & PSN_MASK;
        }
        Ok(())
    }

    /// Posts receive work requests to a QP's dedicated receive queue. Rejected when
    /// the QP is in `RESET`/`ERR` or attached to an SRQ.
    pub fn post_recv(
        &mut self,
        req: &PostRecvReq,
        payload: &[u8],
    ) -> Result<PostRecvResp, UverbsError> {
        self.context()?;
        self.require_kind(req.handle, ObjectKind::Qp)?;
        let decoded = decode_recv_wrs(payload, req.wr_count, req.sge_count, req.wqe_size)?;
        let qp = self.qps.get_mut(&req.handle).ok_or(UverbsError::NoEnt)?;
        if qp.srq.is_some() || !qp_allows_post_recv(qp.state) {
            return Err(UverbsError::Inval);
        }
        if qp.recv_queue.len() + decoded.len() > qp.max_recv_wr as usize {
            return Err(UverbsError::NoMem);
        }
        for wr in &decoded {
            if wr.sges.len() > qp.max_recv_sge as usize {
                return Err(UverbsError::Inval);
            }
        }
        for wr in decoded {
            qp.recv_queue.push_back(wr);
        }
        Ok(PostRecvResp { bad_wr: 0 })
    }

    /// Destroys a queue pair.
    pub fn destroy_qp(&mut self, handle: u32) -> Result<DestroyQpResp, UverbsError> {
        let key = self.require_kind(handle, ObjectKind::Qp)?;
        let qp = Handle::<kind::Qp>::from_key(key);
        self.table.destroy(qp)?;
        let events_reported = self.qps.remove(&handle).map_or(0, |st| st.events_reported);
        Ok(DestroyQpResp { events_reported })
    }

    fn find_target_qp_key(&self, sender_key: u32, dest_qpn: u32) -> Option<u32> {
        if dest_qpn == 0 {
            return Some(sender_key);
        }
        self.qps
            .iter()
            .find(|(_, qp)| qp.qpn == dest_qpn)
            .map(|(&k, _)| k)
    }

    fn restore_recvs(&mut self, popped: Vec<(u32, Option<u32>, RecvWr)>) {
        for (t_qp_key, srq_key, rwr) in popped.into_iter().rev() {
            if let Some(sk) = srq_key {
                if let Some(srq) = self.srqs.get_mut(&sk) {
                    srq.recv_queue.push_front(rwr);
                }
            } else if let Some(tqp) = self.qps.get_mut(&t_qp_key) {
                tqp.recv_queue.push_front(rwr);
            }
        }
    }

    /// Validates a `POST_SEND` batch (requiring `RTS` state), admits every source and
    /// destination MR's [`DmaGate`](crate::pin::DmaGate), matches `SEND`/`SEND_WITH_IMM`
    /// and `RDMA_WRITE_WITH_IMM` against posted `RecvWr`s on the peer QP or its attached
    /// SRQ, builds RoCEv2 `BTH`/`RETH` loopback frames, and returns a [`PreparedSend`]
    /// holding live `DmaTicket`s until completion.
    pub fn prepare_post_send(
        &mut self,
        req: &PostSendReq,
        payload: &[u8],
        core_out: usize,
    ) -> Result<PreparedSend, UverbsError> {
        self.context()?;
        let qp_key = self.require_kind(req.qp_handle, ObjectKind::Qp)?;
        let qp_handle = Handle::<kind::Qp>::from_key(qp_key);
        let decoded = decode_send_wrs(payload, req.wr_count, req.sge_count, req.wqe_size)?;
        let (qpn, qp_type, qp_state, dest_qpn, sq_sig_all, max_send_sge, send_cq, recv_cq) = {
            let qp = self.qps.get(&req.qp_handle).ok_or(UverbsError::NoEnt)?;
            (
                qp.qpn,
                qp.qp_type,
                qp.state,
                qp.dest_qpn,
                qp.sq_sig_all,
                qp.max_send_sge,
                qp.send_cq,
                qp.recv_cq,
            )
        };
        if !qp_allows_post_send(qp_state) {
            return Err(UverbsError::Inval);
        }

        let target_key = self.find_target_qp_key(req.qp_handle, dest_qpn);
        let mut prepared = Vec::with_capacity(decoded.len());
        let mut popped_recvs: Vec<(u32, Option<u32>, RecvWr)> = Vec::new();

        for wr in decoded {
            let Some(roce_op) = RoceOpcode::for_wr(qp_type, wr.opcode) else {
                self.restore_recvs(popped_recvs);
                return Err(UverbsError::Inval);
            };
            if wr.sges.len() > max_send_sge as usize {
                self.restore_recvs(popped_recvs);
                return Err(UverbsError::Inval);
            }
            let local_write = wr.opcode == IB_WR_RDMA_READ;
            let mut tickets = Vec::with_capacity(wr.sges.len() + 2);
            for &sge in &wr.sges {
                match self.table.admit_local(qp_handle, sge, local_write) {
                    Ok(t) => tickets.push(t),
                    Err(err) => {
                        self.restore_recvs(popped_recvs);
                        return Err(err.into());
                    }
                }
            }
            let (wc_opcode, copy_op, reth, out_recv_cq, recv_wc) = match wr.opcode {
                IB_WR_SEND | IB_WR_SEND_WITH_IMM => {
                    let matched = if let Some(tk) = target_key {
                        let (t_qpn, t_recv_cq, t_srq_key, t_state) = match self.qps.get(&tk) {
                            Some(t) => (t.qpn, t.recv_cq, t.srq.map(|s| s.key().0), t.state),
                            None => {
                                self.restore_recvs(popped_recvs);
                                return Err(UverbsError::NoEnt);
                            }
                        };
                        if !qp_allows_post_recv(t_state) {
                            self.restore_recvs(popped_recvs);
                            return Err(UverbsError::Inval);
                        }
                        let rwr_opt = if let Some(sk) = t_srq_key {
                            self.srqs.get_mut(&sk).and_then(SrqState::pop_recv)
                        } else {
                            self.qps.get_mut(&tk).and_then(|t| t.recv_queue.pop_front())
                        };
                        rwr_opt.map(|rwr| (tk, t_srq_key, t_qpn, t_recv_cq, rwr))
                    } else {
                        None
                    };
                    if let Some((tk, sk, t_qpn, t_recv_cq, rwr)) = matched {
                        if wr.total_len > rwr.total_len {
                            popped_recvs.push((tk, sk, rwr));
                            self.restore_recvs(popped_recvs);
                            return Err(UverbsError::Inval);
                        }
                        let t_qp_handle = Handle::<kind::Qp>::from_key(Key(tk));
                        for &rsge in &rwr.sges {
                            match self.table.admit_local(t_qp_handle, rsge, true) {
                                Ok(t) => tickets.push(t),
                                Err(err) => {
                                    popped_recvs.push((tk, sk, rwr));
                                    self.restore_recvs(popped_recvs);
                                    return Err(err.into());
                                }
                            }
                        }
                        let wc_flags = if wr.opcode == IB_WR_SEND_WITH_IMM {
                            IB_WC_WITH_IMM
                        } else {
                            0
                        };
                        let rwc = WorkCompletion {
                            wr_id: rwr.wr_id,
                            status: IB_WC_SUCCESS,
                            opcode: IB_WC_RECV,
                            byte_len: wr.total_len,
                            ex: wr.ex,
                            qp_num: t_qpn,
                            src_qp: qpn,
                            wc_flags,
                            port_num: 1,
                            ..WorkCompletion::default()
                        };
                        let recv_sges = rwr.sges.clone();
                        popped_recvs.push((tk, sk, rwr));
                        (
                            IB_WC_SEND,
                            LoopbackCopyOp::SendRecv {
                                local: wr.sges,
                                recv: recv_sges,
                            },
                            None,
                            Some(t_recv_cq),
                            Some(rwc),
                        )
                    } else {
                        (
                            IB_WC_SEND,
                            LoopbackCopyOp::SendOnly { local: wr.sges },
                            None,
                            None,
                            None,
                        )
                    }
                }
                IB_WR_RDMA_WRITE | IB_WR_RDMA_WRITE_WITH_IMM => {
                    let needed = required_remote_access(wr.opcode).unwrap_or(Access::REMOTE_WRITE);
                    match self.table.admit_remote(
                        qp_handle,
                        wr.remote_rkey,
                        wr.remote_addr,
                        u64::from(wr.total_len),
                        needed,
                    ) {
                        Ok(t) => tickets.push(t),
                        Err(err) => {
                            self.restore_recvs(popped_recvs);
                            return Err(err.into());
                        }
                    }
                    let reth = RethHeader {
                        vaddr: wr.remote_addr,
                        rkey: wr.remote_rkey.0,
                        dma_len: wr.total_len,
                    };
                    let (out_rcq, recv_wc) = if wr.opcode == IB_WR_RDMA_WRITE_WITH_IMM {
                        let (r_wr_id, r_qpn, r_cq) = if let Some(tk) = target_key {
                            let (t_qpn, t_rcq, t_srq_key) = self
                                .qps
                                .get(&tk)
                                .map(|t| (t.qpn, t.recv_cq, t.srq.map(|s| s.key().0)))
                                .unwrap_or((qpn, recv_cq, None));
                            let rwr_opt = if let Some(sk) = t_srq_key {
                                self.srqs.get_mut(&sk).and_then(SrqState::pop_recv)
                            } else {
                                self.qps.get_mut(&tk).and_then(|t| t.recv_queue.pop_front())
                            };
                            let wid = if let Some(rwr) = rwr_opt {
                                let id = rwr.wr_id;
                                popped_recvs.push((tk, t_srq_key, rwr));
                                id
                            } else {
                                0
                            };
                            (wid, t_qpn, t_rcq)
                        } else {
                            (0, qpn, recv_cq)
                        };
                        (
                            Some(r_cq),
                            Some(WorkCompletion {
                                wr_id: r_wr_id,
                                status: IB_WC_SUCCESS,
                                opcode: IB_WC_RECV_RDMA_WITH_IMM,
                                byte_len: wr.total_len,
                                ex: wr.ex,
                                qp_num: r_qpn,
                                src_qp: qpn,
                                wc_flags: IB_WC_WITH_IMM,
                                port_num: 1,
                                ..WorkCompletion::default()
                            }),
                        )
                    } else {
                        (None, None)
                    };
                    (
                        IB_WC_RDMA_WRITE,
                        LoopbackCopyOp::RdmaWrite {
                            local: wr.sges,
                            remote_addr: wr.remote_addr,
                            remote_rkey: wr.remote_rkey,
                        },
                        Some(reth),
                        out_rcq,
                        recv_wc,
                    )
                }
                IB_WR_RDMA_READ => {
                    let needed = required_remote_access(wr.opcode).unwrap_or(Access::REMOTE_READ);
                    match self.table.admit_remote(
                        qp_handle,
                        wr.remote_rkey,
                        wr.remote_addr,
                        u64::from(wr.total_len),
                        needed,
                    ) {
                        Ok(t) => tickets.push(t),
                        Err(err) => {
                            self.restore_recvs(popped_recvs);
                            return Err(err.into());
                        }
                    }
                    let reth = RethHeader {
                        vaddr: wr.remote_addr,
                        rkey: wr.remote_rkey.0,
                        dma_len: wr.total_len,
                    };
                    (
                        IB_WC_RDMA_READ,
                        LoopbackCopyOp::RdmaRead {
                            local: wr.sges,
                            remote_addr: wr.remote_addr,
                            remote_rkey: wr.remote_rkey,
                        },
                        Some(reth),
                        None,
                        None,
                    )
                }
                _ => {
                    self.restore_recvs(popped_recvs);
                    return Err(UverbsError::Inval);
                }
            };
            let psn = self
                .qps
                .get_mut(&req.qp_handle)
                .ok_or(UverbsError::NoEnt)?
                .take_psn();
            let frame = RoceFrame::build(
                roce_op,
                if dest_qpn != 0 { dest_qpn } else { qpn },
                psn,
                (wr.send_flags & IB_SEND_SOLICITED) != 0,
                reth,
                &[],
            );
            prepared.push(PreparedWr {
                wr_id: wr.wr_id,
                wc_opcode,
                copy_op,
                total_len: wr.total_len,
                signaled: sq_sig_all || (wr.send_flags & IB_SEND_SIGNALED) != 0,
                recv_cq: out_recv_cq,
                recv_wc,
                qpn,
                frame,
                tickets,
            });
        }

        Ok(PreparedSend {
            response: req.response,
            core_out,
            qp_handle,
            send_cq,
            recv_cq,
            wrs: prepared,
            popped_recvs,
        })
    }

    /// Aborts an in-flight [`PreparedSend`] after an async copy or ICRC failure,
    /// dropping all held `DmaTicket`s and re-queueing any popped receive WRs at the
    /// front of their peer QP or SRQ in original FIFO order.
    pub fn abort_post_send(&mut self, prepared: PreparedSend) {
        let PreparedSend {
            wrs, popped_recvs, ..
        } = prepared;
        drop(wrs);
        self.restore_recvs(popped_recvs);
    }

    /// Commits completions for a [`PreparedSend`] after loopback payload copies finish,
    /// releasing all held `DmaTicket`s and returning the `POST_SEND` reply.
    pub fn complete_post_send(&mut self, prepared: PreparedSend) -> Result<Reply, UverbsError> {
        let send_cq_key = prepared.send_cq.key().0;
        let default_recv_cq_key = prepared.recv_cq.key().0;
        let response = prepared.response;
        let core_out = prepared.core_out;
        for wr in prepared.wrs {
            if wr.signaled {
                let cq = self.cqs.get_mut(&send_cq_key).ok_or(UverbsError::NoEnt)?;
                cq.push(WorkCompletion {
                    wr_id: wr.wr_id,
                    status: IB_WC_SUCCESS,
                    opcode: wr.wc_opcode,
                    byte_len: wr.total_len,
                    qp_num: wr.qpn,
                    src_qp: wr.qpn,
                    port_num: 1,
                    ..WorkCompletion::default()
                })?;
            }
            if let Some(recv_wc) = wr.recv_wc {
                let target_cq_key = wr.recv_cq.map_or(default_recv_cq_key, |h| h.key().0);
                let cq = self.cqs.get_mut(&target_cq_key).ok_or(UverbsError::NoEnt)?;
                cq.push(recv_wc)?;
            }
            // Explicitly drop DMA admission tickets as each WR completes.
            drop(wr.tickets);
        }
        Ok(Reply::new(
            response,
            &PostSendResp { bad_wr: 0 }.encode(),
            core_out,
        ))
    }

    /// Convenience helper for pure validation / host loopback: prepares and immediately
    /// completes a `POST_SEND` batch without userspace memory copies.
    pub fn post_send_loopback(
        &mut self,
        req: &PostSendReq,
        payload: &[u8],
        core_out: usize,
    ) -> Result<Reply, UverbsError> {
        let prepared = self.prepare_post_send(req, payload, core_out)?;
        self.complete_post_send(prepared)
    }

    /// Polls up to `ne` completions from `cq_handle` into a `POLL_CQ` wire reply.
    pub fn poll_cq(
        &mut self,
        cq_handle: u32,
        ne: u32,
        response: u64,
        core_out: usize,
    ) -> Result<(Reply, Vec<WorkCompletion>), UverbsError> {
        self.context()?;
        self.require_kind(cq_handle, ObjectKind::Cq)?;
        let max_wc = poll_cq_max_wc(ne, core_out)?;
        let cq = self.cqs.get_mut(&cq_handle).ok_or(UverbsError::NoEnt)?;
        let wcs = cq.poll(max_wc);
        let mut bytes = Vec::with_capacity(POLL_CQ_RESP_HDR_SIZE + wcs.len() * WC_SIZE);
        let hdr = PollCqRespHdr {
            count: wcs.len() as u32,
            reserved: 0,
        };
        bytes.extend_from_slice(&hdr.encode());
        for &wc in &wcs {
            bytes.extend_from_slice(&wc.encode());
        }
        Ok((Reply::new(response, &bytes, core_out), wcs))
    }

    /// Re-inserts polled completions at the front of `cq_handle` after a copy fault.
    pub fn requeue_cq(&mut self, cq_handle: u32, wcs: &[WorkCompletion]) {
        if let Some(cq) = self.cqs.get_mut(&cq_handle) {
            cq.requeue_front(wcs);
        }
    }

    /// Rolls back an object created by a command whose response copy faulted.
    pub fn undo(&mut self, obj: UndoObject) {
        match obj {
            UndoObject::Pd(h) => {
                let _ = self.dealloc_pd(h);
            }
            UndoObject::Mr(h) => {
                let _ = self.dereg_mr(h);
            }
            UndoObject::Cq(h) => {
                let _ = self.destroy_cq(h);
            }
            UndoObject::Srq(h) => {
                let _ = self.destroy_srq(h);
            }
            UndoObject::Qp(h) => {
                let _ = self.destroy_qp(h);
            }
        }
    }

    /// Destroys all objects in reverse topological order: QPs -> SRQs -> CQs -> MRs ->
    /// PDs -> context, leaving only the device. Returns the number of PDs destroyed.
    pub fn teardown(&mut self) -> usize {
        for handle in core::mem::take(&mut self.qps).into_keys() {
            let _ = self
                .table
                .destroy(Handle::<kind::Qp>::from_key(Key(handle)));
        }
        for handle in core::mem::take(&mut self.srqs).into_keys() {
            let _ = self
                .table
                .destroy(Handle::<kind::Srq>::from_key(Key(handle)));
        }
        for handle in core::mem::take(&mut self.cqs).into_keys() {
            let _ = self
                .table
                .destroy(Handle::<kind::Cq>::from_key(Key(handle)));
        }
        for mr in core::mem::take(&mut self.mrs) {
            if let Ok(gate) = self.table.revoke_mr(mr) {
                let _ = gate.complete_unmap();
                let _ = gate.try_quiesce();
                let _ = gate.release();
                let _ = self.table.destroy_mr(mr);
            }
        }
        self.mr_user_bases.clear();
        self.dmabuf_mr_ids.clear();
        let mut freed = 0;
        for pd in core::mem::take(&mut self.pds) {
            if self.table.destroy(pd).is_ok() {
                self.refund_pd();
                freed += 1;
            }
        }
        if let Some(context) = self.context.take() {
            let _ = self.table.destroy(context);
        }
        freed
    }

    /// Applies one decoded command.
    pub fn execute(&mut self, dev: &SoftDevice, cmd: WriteCmd<'_>) -> Result<Outcome, UverbsError> {
        let core_out = cmd.core_out;
        Ok(match cmd.command {
            Command::GetContext { response, .. } => {
                self.open_context()?;
                Outcome::Context { response, core_out }
            }
            Command::QueryDevice { response } => {
                self.context()?;
                Outcome::Reply {
                    reply: Reply::new(response, &dev.device.encode(), core_out),
                    undo: None,
                }
            }
            Command::QueryPort { response, port_num } => {
                self.context()?;
                let port = dev.query_port(port_num)?;
                Outcome::Reply {
                    reply: Reply::new(response, &port.encode(), core_out),
                    undo: None,
                }
            }
            Command::AllocPd { response, .. } => {
                let pd_handle = self.alloc_pd()?;
                Outcome::Reply {
                    reply: Reply::new(response, &AllocPdResp { pd_handle }.encode(), core_out),
                    undo: Some(UndoObject::Pd(pd_handle)),
                }
            }
            Command::DeallocPd { pd_handle } => {
                self.dealloc_pd(pd_handle)?;
                Outcome::Done
            }
            Command::RegMr { req, .. } => {
                let resp = self.reg_mr(&req)?;
                Outcome::Reply {
                    reply: Reply::new(req.response, &resp.encode(), core_out),
                    undo: Some(UndoObject::Mr(resp.mr_handle)),
                }
            }
            Command::DeregMr { mr_handle } => {
                self.dereg_mr(mr_handle)?;
                Outcome::Done
            }
            Command::CreateCq { req, .. } => {
                let resp = self.create_cq(&req)?;
                Outcome::Reply {
                    reply: Reply::new(req.response, &resp.encode(), core_out),
                    undo: Some(UndoObject::Cq(resp.cq_handle)),
                }
            }
            Command::DestroyCq {
                response,
                cq_handle,
            } => {
                let resp = self.destroy_cq(cq_handle)?;
                Outcome::Reply {
                    reply: Reply::new(response, &resp.encode(), core_out),
                    undo: None,
                }
            }
            Command::PollCq {
                response,
                cq_handle,
                ne,
            } => {
                let (reply, _) = self.poll_cq(cq_handle, ne, response, core_out)?;
                Outcome::Reply { reply, undo: None }
            }
            Command::CreateQp { req, .. } => {
                let resp = self.create_qp(&req)?;
                Outcome::Reply {
                    reply: Reply::new(req.response, &resp.encode(), core_out),
                    undo: Some(UndoObject::Qp(resp.qp_handle)),
                }
            }
            Command::ModifyQp { req, .. } => {
                self.modify_qp(dev, &req)?;
                Outcome::Done
            }
            Command::QueryQp { req, .. } => {
                let resp = self.query_qp(&req)?;
                Outcome::Reply {
                    reply: Reply::new(req.response, &resp.encode(), core_out),
                    undo: None,
                }
            }
            Command::ModifySrq { req, .. } => {
                self.modify_srq(&req)?;
                Outcome::Done
            }
            Command::QuerySrq { req, .. } => {
                let resp = self.query_srq(req.srq_handle)?;
                Outcome::Reply {
                    reply: Reply::new(req.response, &resp.encode(), core_out),
                    undo: None,
                }
            }
            Command::DestroyQp {
                response,
                qp_handle,
            } => {
                let resp = self.destroy_qp(qp_handle)?;
                Outcome::Reply {
                    reply: Reply::new(response, &resp.encode(), core_out),
                    undo: None,
                }
            }
            Command::PostSend { req, payload } => {
                let prepared = self.prepare_post_send(&req, payload, core_out)?;
                Outcome::PostSend(prepared)
            }
            Command::PostRecv { req, payload } => {
                let resp = self.post_recv(&req, payload)?;
                Outcome::Reply {
                    reply: Reply::new(req.response, &resp.encode(), core_out),
                    undo: None,
                }
            }
            Command::CreateSrq { req, .. } => {
                let resp = self.create_srq(&req)?;
                Outcome::Reply {
                    reply: Reply::new(req.response, &resp.encode(), core_out),
                    undo: Some(UndoObject::Srq(resp.srq_handle)),
                }
            }
            Command::DestroySrq {
                response,
                srq_handle,
            } => {
                let resp = self.destroy_srq(srq_handle)?;
                Outcome::Reply {
                    reply: Reply::new(response, &resp.encode(), core_out),
                    undo: None,
                }
            }
            Command::PostSrqRecv { req, payload } => {
                let resp = self.post_srq_recv(&req, payload)?;
                Outcome::Reply {
                    reply: Reply::new(req.response, &resp.encode(), core_out),
                    undo: None,
                }
            }
            // Requires kernel fd-table lookup to resolve the dma-buf handle.
            Command::RegDmabufMr { .. } => return Err(UverbsError::OpNotSupp),
        })
    }
}

impl Drop for UverbsFile {
    fn drop(&mut self) {
        self.teardown();
    }
}
