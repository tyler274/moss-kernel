//! Per-file uverbs state and command execution for a software device with no data path.
//!
//! Each open of `/dev/infiniband/uverbsN` owns a [`UverbsFile`]: a private
//! [`ResourceTable`] holding the device node, at most one context, and the file's
//! protection domains. Handles given to userspace are table keys, so a handle from another
//! file or a freed object never names a live object here. [`UverbsFile::teardown`], run on
//! close, destroys every PD before the context, as the DAG requires.
//!
//! [`UverbsFile::execute`] applies a decoded command and returns what the kernel must copy
//! out. The errnos follow Linux `uverbs_cmd.c` and `rdma_core.c`: a command that needs a
//! context before `GET_CONTEXT` is `EINVAL`, a second `GET_CONTEXT` is `EINVAL`, an
//! unknown port is `EINVAL`, a handle naming no live object is `ENOENT`, and a handle
//! naming an object of another type is `EINVAL`.
//!
//! PDs are charged twice: to the device-wide [`PdBudget`] reported as `max_pd` (`ENOMEM`
//! when spent), and to the opener's per-uid quota from [`UserPdQuotas`], [`USER_MAX_PD`]
//! by default (`EAGAIN` when spent). The per-uid quota is what keeps one unprivileged user
//! from exhausting `max_pd` for everyone else.

extern crate alloc;

use crate::RdmaError;
use crate::handle::{Handle, Key, ObjectKind, kind};
use crate::table::ResourceTable;
use crate::uapi::{
    AllocPdResp, Command, GetContextResp, QueryDeviceResp, QueryPortResp, UverbsError, WriteCmd,
    response_copy,
};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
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

/// One descriptor slot for the `GET_CONTEXT` async event file, following Linux
/// `get_unused_fd_flags` and `fd_install`.
///
/// [`reserve`](Self::reserve) takes the lowest free number without making it visible to
/// any other thread. [`publish`](Self::publish) installs the file there. Dropping a slot
/// that was reserved but not published must release the number, which keeps a faulting
/// or cancelled `GET_CONTEXT` from touching any descriptor userspace can see.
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
/// `IB_PORT_PHYS_STATE_DISABLED`.
pub const PHYS_STATE_DISABLED: u8 = 3;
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
    /// The Moss software device: one Ethernet port that is down, PDs only, and `max_pd`
    /// protection domains device-wide.
    pub fn moss(max_pd: u32) -> Self {
        Self {
            device: QueryDeviceResp {
                node_guid: 0x4d4f_5353_0000_0001,
                sys_image_guid: 0x4d4f_5353_0000_0001,
                max_mr_size: u64::MAX,
                page_size_cap: 0xffff_f000,
                vendor_id: 0x4d_4f53,
                max_pd,
                max_pkeys: 1,
                phys_port_cnt: 1,
                ..QueryDeviceResp::default()
            },
            port: QueryPortResp {
                max_msg_sz: 1 << 31,
                gid_tbl_len: 1,
                pkey_tbl_len: 1,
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

/// What the kernel must do to finish a command [`UverbsFile::execute`] accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// A context was opened. Finish it with [`UverbsFile::finish_context`], which reserves
    /// the async event fd, copies the response and only then publishes the fd.
    Context {
        /// User address of the response buffer.
        response: u64,
        /// Bytes of user response buffer for the core response.
        core_out: usize,
    },
    /// Copy `reply`. If the copy faults and `undo_pd` is set, free that PD with
    /// [`UverbsFile::dealloc_pd`] so a failed command leaves nothing behind.
    Reply {
        /// Bytes to copy out.
        reply: Reply,
        /// PD allocated by this command.
        undo_pd: Option<u32>,
    },
    /// Nothing to copy out.
    Done,
}

/// Resources of one open uverbs file.
pub struct UverbsFile {
    table: Box<ResourceTable<TABLE_SLOTS>>,
    device: Handle<kind::Device>,
    context: Option<Handle<kind::Context>>,
    pds: Vec<Handle<kind::Pd>>,
    budget: Arc<PdBudget>,
    user: Arc<ArenaQuota>,
}

impl fmt::Debug for UverbsFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UverbsFile")
            .field("context", &self.context)
            .field("pds", &self.pds)
            .field("budget", &self.budget)
            .finish_non_exhaustive()
    }
}

impl UverbsFile {
    /// Creates the state for a newly opened file charging PDs to the device-wide `budget`
    /// and to `user`, the opener's quota from [`UserPdQuotas::quota_for`].
    pub fn new(budget: Arc<PdBudget>, user: Arc<ArenaQuota>) -> Result<Self, RdmaError> {
        let mut table = Box::new(ResourceTable::new());
        let device = table.create_device()?;
        Ok(Self {
            table,
            device,
            context: None,
            pds: Vec::new(),
            budget,
            user,
        })
    }

    /// Whether `GET_CONTEXT` has succeeded on this file.
    pub fn has_context(&self) -> bool {
        self.context.is_some()
    }

    /// Number of live protection domains.
    pub fn pd_count(&self) -> usize {
        self.pds.len()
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

    /// Opens the file's context. A second context is `EINVAL`.
    pub fn open_context(&mut self) -> Result<(), UverbsError> {
        if self.context.is_some() {
            return Err(UverbsError::Inval);
        }
        self.context = Some(self.table.create_context(self.device)?);
        Ok(())
    }

    /// Finishes a `GET_CONTEXT` that [`execute`](Self::execute) accepted, in the order Linux
    /// `ib_uverbs_get_context` uses: reserve the async event fd in `slot`, `copy` the
    /// response naming it to userspace, then publish the fd. If no fd is free or the copy
    /// fails, the reservation is dropped unpublished and the context is undone, so no other
    /// descriptor is ever closed or replaced.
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

        // Declared before `slot` so reverse drop order releases the reserved
        // fd before tearing down the context on error or mid-copy cancellation.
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

    /// Allocates a protection domain and returns its userspace handle. A spent user quota
    /// is `EAGAIN`; a spent device budget or file table is `ENOMEM`.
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
        let key = Key(handle);
        match self.table.kind_of(key) {
            Some(ObjectKind::Pd) => {}
            Some(_) => return Err(UverbsError::Inval),
            None => return Err(UverbsError::NoEnt),
        }
        let pd = Handle::<kind::Pd>::from_key(key);
        self.table.destroy(pd)?;
        self.pds.retain(|live| *live != pd);
        self.refund_pd();
        Ok(())
    }

    /// Destroys every PD and then the context, leaving only the device. Returns the
    /// number of PDs destroyed.
    pub fn teardown(&mut self) -> usize {
        let mut freed = 0;
        for pd in core::mem::take(&mut self.pds) {
            // No command creates PD children yet, so destroy cannot report Busy.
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
                    undo_pd: None,
                }
            }
            Command::QueryPort { response, port_num } => {
                self.context()?;
                let port = dev.query_port(port_num)?;
                Outcome::Reply {
                    reply: Reply::new(response, &port.encode(), core_out),
                    undo_pd: None,
                }
            }
            Command::AllocPd { response, .. } => {
                let pd_handle = self.alloc_pd()?;
                Outcome::Reply {
                    reply: Reply::new(response, &AllocPdResp { pd_handle }.encode(), core_out),
                    undo_pd: Some(pd_handle),
                }
            }
            Command::DeallocPd { pd_handle } => {
                self.dealloc_pd(pd_handle)?;
                Outcome::Done
            }
        })
    }
}

impl Drop for UverbsFile {
    fn drop(&mut self) {
        self.teardown();
    }
}
