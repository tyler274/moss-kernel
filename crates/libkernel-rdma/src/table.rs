//! Acyclic verbs resource DAG.
//!
//! Objects live in a fixed-capacity [`ResourceTable`]. Each live object records its parent
//! edges (the owner first) and how many live objects have an edge to it:
//!
//! ```text
//! Device -> Context -> Pd -> {Mr, Cq, Srq, Ah, Job} -> Qp
//!                       \-> Mw (-> bound Mr)
//! ```
//!
//! Every edge points to a live object of strictly lower [`ObjectKind::rank`], so the graph
//! is acyclic, and an object with dependents cannot be destroyed. A memory region is freed
//! in two steps: [`ResourceTable::revoke_mr`] closes its [`DmaGate`], and
//! [`ResourceTable::destroy_mr`] only succeeds once the gate reached
//! [`PinPhase::Released`], returning the pages to unpin.
//!
//! Freeing a slot bumps its generation, and a slot whose generation would wrap is retired
//! for good, so a stale handle or key can never name a later object.

extern crate alloc;

use crate::RdmaError;
use crate::access::Access;
use crate::handle::{Handle, Key, Kind, ObjectKind, kind};
use crate::pin::{DmaGate, DmaTicket, PinPhase, PinSource, PinnedRegion};
use crate::sge::{IovaRange, Sge};
use alloc::sync::Arc;

/// Parent edges per object: owner, send CQ, receive CQ, SRQ, job.
pub const MAX_EDGES: usize = 5;

/// Kinds destroyed by [`ResourceTable::destroy`]. Memory regions go through
/// [`ResourceTable::revoke_mr`] and [`ResourceTable::destroy_mr`] instead.
pub trait Plain: Kind {}
impl Plain for kind::Device {}
impl Plain for kind::Context {}
impl Plain for kind::Pd {}
impl Plain for kind::Mw {}
impl Plain for kind::Cq {}
impl Plain for kind::Srq {}
impl Plain for kind::Ah {}
impl Plain for kind::Job {}
impl Plain for kind::Qp {}

#[derive(Debug)]
struct MrEntry {
    region: PinnedRegion,
    iova: IovaRange,
    access: Access,
}

#[derive(Clone, Copy, Debug)]
struct MwBinding {
    mr: u16,
    range: IovaRange,
    access: Access,
}

#[derive(Debug)]
enum Payload {
    None,
    Mr(MrEntry),
    Mw(Option<MwBinding>),
}

#[derive(Debug)]
struct Entry {
    kind: ObjectKind,
    edges: [Option<u16>; MAX_EDGES],
    dependents: u32,
    payload: Payload,
}

#[derive(Debug)]
enum SlotState {
    Free,
    Live(Entry),
    Retired,
}

#[derive(Debug)]
struct Slot {
    generation: u16,
    state: SlotState,
}

/// Fixed-capacity table of verbs objects for one device instance.
#[derive(Debug)]
pub struct ResourceTable<const N: usize> {
    slots: [Slot; N],
}

impl<const N: usize> Default for ResourceTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ResourceTable<N> {
    /// Creates an empty table.
    ///
    /// # Panics
    ///
    /// Panics if `N` exceeds `u16::MAX + 1`, the number of indices a key can encode.
    pub fn new() -> Self {
        assert!(
            N <= 1 << 16,
            "ResourceTable capacity exceeds key index space"
        );
        Self {
            slots: core::array::from_fn(|_| Slot {
                generation: 0,
                state: SlotState::Free,
            }),
        }
    }

    fn entry_at(&self, index: u16, generation: u16, kind: ObjectKind) -> Result<&Entry, RdmaError> {
        let slot = self
            .slots
            .get(usize::from(index))
            .ok_or(RdmaError::InvalidHandle)?;
        match &slot.state {
            SlotState::Live(entry) if slot.generation == generation && entry.kind == kind => {
                Ok(entry)
            }
            _ => Err(RdmaError::InvalidHandle),
        }
    }

    fn entry<K: Kind>(&self, h: Handle<K>) -> Result<&Entry, RdmaError> {
        self.entry_at(h.index(), h.generation(), K::KIND)
    }

    fn live_mut(&mut self, index: u16) -> &mut Entry {
        match &mut self.slots[usize::from(index)].state {
            SlotState::Live(entry) => entry,
            _ => unreachable!("edge to a non-live slot"),
        }
    }

    fn live(&self, index: u16) -> &Entry {
        match &self.slots[usize::from(index)].state {
            SlotState::Live(entry) => entry,
            _ => unreachable!("edge to a non-live slot"),
        }
    }

    /// Kind of the live object named by `key`, if any.
    pub fn kind_of(&self, key: Key) -> Option<ObjectKind> {
        let slot = self.slots.get(usize::from(key.index()))?;
        match &slot.state {
            SlotState::Live(entry) if slot.generation == key.generation() => Some(entry.kind),
            _ => None,
        }
    }

    /// Number of live objects with an edge to `h`.
    pub fn dependents<K: Kind>(&self, h: Handle<K>) -> Result<u32, RdmaError> {
        Ok(self.entry(h)?.dependents)
    }

    /// Number of live objects.
    pub fn live_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| matches!(slot.state, SlotState::Live(_)))
            .count()
    }

    fn free_index(&self) -> Result<u16, RdmaError> {
        let index = self
            .slots
            .iter()
            .position(|slot| matches!(slot.state, SlotState::Free))
            .ok_or(RdmaError::TableFull)?;
        u16::try_from(index).map_err(|_| RdmaError::TableFull)
    }

    /// Inserts an object whose parent edges have already been validated as live and of
    /// lower rank. Increments every parent's dependent count, or changes nothing on error.
    fn insert<K: Kind>(
        &mut self,
        edges: [Option<u16>; MAX_EDGES],
        payload: Payload,
    ) -> Result<Handle<K>, (RdmaError, Payload)> {
        let index = match self.free_index() {
            Ok(index) => index,
            Err(err) => return Err((err, payload)),
        };
        for (i, edge) in edges.iter().enumerate() {
            let Some(parent) = *edge else { continue };
            if edges[..i].contains(&Some(parent)) {
                return Err((RdmaError::InvalidArgument, payload));
            }
            if self.live(parent).dependents == u32::MAX {
                return Err((RdmaError::Busy, payload));
            }
        }
        for parent in edges.iter().flatten() {
            self.live_mut(*parent).dependents += 1;
        }
        let slot = &mut self.slots[usize::from(index)];
        slot.state = SlotState::Live(Entry {
            kind: K::KIND,
            edges,
            dependents: 0,
            payload,
        });
        Ok(Handle::new(index, slot.generation))
    }

    fn insert_plain<K: Kind>(
        &mut self,
        edges: [Option<u16>; MAX_EDGES],
        payload: Payload,
    ) -> Result<Handle<K>, RdmaError> {
        self.insert(edges, payload).map_err(|(err, _)| err)
    }

    /// Frees a live slot with no dependents and drops its parent edges.
    fn remove(&mut self, index: u16) -> Entry {
        let slot = &mut self.slots[usize::from(index)];
        let state = match slot.generation.checked_add(1) {
            Some(next) => {
                slot.generation = next;
                SlotState::Free
            }
            None => SlotState::Retired,
        };
        let SlotState::Live(entry) = core::mem::replace(&mut slot.state, state) else {
            unreachable!("remove of a non-live slot");
        };
        for parent in entry.edges.iter().flatten() {
            self.live_mut(*parent).dependents -= 1;
        }
        if let Payload::Mw(Some(binding)) = entry.payload {
            self.live_mut(binding.mr).dependents -= 1;
        }
        entry
    }

    /// Registers a device.
    pub fn create_device(&mut self) -> Result<Handle<kind::Device>, RdmaError> {
        self.insert_plain([None; MAX_EDGES], Payload::None)
    }

    /// Opens a userspace context on `device`.
    pub fn create_context(
        &mut self,
        device: Handle<kind::Device>,
    ) -> Result<Handle<kind::Context>, RdmaError> {
        self.entry(device)?;
        self.insert_plain(owner(device.index()), Payload::None)
    }

    /// Allocates a protection domain in `context`.
    pub fn alloc_pd(
        &mut self,
        context: Handle<kind::Context>,
    ) -> Result<Handle<kind::Pd>, RdmaError> {
        self.entry(context)?;
        self.insert_plain(owner(context.index()), Payload::None)
    }

    fn pd_child<K: Kind>(
        &mut self,
        pd: Handle<kind::Pd>,
        payload: Payload,
    ) -> Result<Handle<K>, RdmaError> {
        self.entry(pd)?;
        self.insert_plain(owner(pd.index()), payload)
    }

    /// Creates a completion queue in `pd`.
    pub fn create_cq(&mut self, pd: Handle<kind::Pd>) -> Result<Handle<kind::Cq>, RdmaError> {
        self.pd_child(pd, Payload::None)
    }

    /// Creates a context-scoped completion queue, matching Linux `ib_uverbs_create_cq`
    /// where CQs belong to `ib_ucontext` rather than a specific protection domain.
    pub fn create_context_cq(
        &mut self,
        context: Handle<kind::Context>,
    ) -> Result<Handle<kind::Cq>, RdmaError> {
        self.entry(context)?;
        self.insert_plain(owner(context.index()), Payload::None)
    }

    /// Creates a shared receive queue in `pd`.
    pub fn create_srq(&mut self, pd: Handle<kind::Pd>) -> Result<Handle<kind::Srq>, RdmaError> {
        self.pd_child(pd, Payload::None)
    }

    /// Creates an address handle in `pd`.
    pub fn create_ah(&mut self, pd: Handle<kind::Pd>) -> Result<Handle<kind::Ah>, RdmaError> {
        self.pd_child(pd, Payload::None)
    }

    /// Creates an Ultra Ethernet Transport job in `pd`.
    pub fn create_job(&mut self, pd: Handle<kind::Pd>) -> Result<Handle<kind::Job>, RdmaError> {
        self.pd_child(pd, Payload::None)
    }

    /// Allocates an unbound memory window in `pd`.
    pub fn alloc_mw(&mut self, pd: Handle<kind::Pd>) -> Result<Handle<kind::Mw>, RdmaError> {
        self.pd_child(pd, Payload::Mw(None))
    }

    /// Registers a mapped region in `pd`. The region's gate must be [`PinPhase::Mapped`],
    /// its pin must be writable if `access` allows any write, and `iova` must not span more
    /// pages than were pinned. On failure the region is handed back for teardown.
    pub fn reg_mr(
        &mut self,
        pd: Handle<kind::Pd>,
        region: PinnedRegion,
        iova: IovaRange,
        access: Access,
    ) -> Result<Handle<kind::Mr>, (RdmaError, PinnedRegion)> {
        if let Err(err) = self.entry(pd) {
            return Err((err, region));
        }
        if region.gate().phase() != PinPhase::Mapped {
            return Err((RdmaError::InvalidTransition, region));
        }
        if iova.pages() > region.source().pages() {
            return Err((RdmaError::OutOfBounds, region));
        }
        if access.needs_writable_pin()
            && matches!(
                region.source(),
                PinSource::UserPages {
                    writable: false,
                    ..
                }
            )
        {
            return Err((RdmaError::AccessDenied, region));
        }
        let payload = Payload::Mr(MrEntry {
            region,
            iova,
            access,
        });
        self.insert(owner(pd.index()), payload)
            .map_err(|(err, payload)| match payload {
                Payload::Mr(mr) => (err, mr.region),
                _ => unreachable!("reg_mr payload changed kind"),
            })
    }

    /// Creates a queue pair in `pd`. Each CQ must belong either to `pd` or to `pd`'s
    /// owning context; the SRQ and the job must belong to `pd`.
    pub fn create_qp(
        &mut self,
        pd: Handle<kind::Pd>,
        send_cq: Handle<kind::Cq>,
        recv_cq: Handle<kind::Cq>,
        srq: Option<Handle<kind::Srq>>,
        job: Option<Handle<kind::Job>>,
    ) -> Result<Handle<kind::Qp>, RdmaError> {
        let pd_context = self.entry(pd)?.edges[0];
        let pd_index = Some(pd.index());
        let cq_ok = |cq_owner: Option<u16>| cq_owner == pd_index || cq_owner == pd_context;
        if !cq_ok(self.entry(send_cq)?.edges[0]) || !cq_ok(self.entry(recv_cq)?.edges[0]) {
            return Err(RdmaError::CrossDomain);
        }
        if let Some(srq) = srq
            && self.entry(srq)?.edges[0] != pd_index
        {
            return Err(RdmaError::CrossDomain);
        }
        if let Some(job) = job
            && self.entry(job)?.edges[0] != pd_index
        {
            return Err(RdmaError::CrossDomain);
        }
        // A QP using one CQ for both directions holds a single edge to it.
        let recv_edge = (recv_cq != send_cq).then_some(recv_cq.index());
        self.insert_plain(
            [
                pd_index,
                Some(send_cq.index()),
                recv_edge,
                srq.map(Handle::index),
                job.map(Handle::index),
            ],
            Payload::None,
        )
    }

    /// Destroys an object with no dependents. An unbound or bound memory window may be
    /// destroyed; a bound one releases its edge to the region.
    pub fn destroy<K: Plain>(&mut self, h: Handle<K>) -> Result<(), RdmaError> {
        if self.entry(h)?.dependents != 0 {
            return Err(RdmaError::Busy);
        }
        self.remove(h.index());
        Ok(())
    }

    /// Closes the region's gate so no new DMA is admitted and returns it for the driver to
    /// unmap, fence, quiesce and release. Fails with [`RdmaError::Busy`] while a memory
    /// window is bound to the region. Calling it again, or after a `dma-buf` eviction
    /// already revoked the gate, is harmless.
    pub fn revoke_mr(&mut self, mr: Handle<kind::Mr>) -> Result<Arc<DmaGate>, RdmaError> {
        let entry = self.entry(mr)?;
        if entry.dependents != 0 {
            return Err(RdmaError::Busy);
        }
        let Payload::Mr(mr) = &entry.payload else {
            unreachable!("Mr entry without Mr payload");
        };
        mr.region.gate().revoke();
        Ok(Arc::clone(mr.region.gate()))
    }

    /// Frees a region whose gate reached [`PinPhase::Released`] and returns its backing
    /// memory for `unpin_user_pages` or `dma-buf` detach. The pin budgets are refunded.
    pub fn destroy_mr(&mut self, mr: Handle<kind::Mr>) -> Result<PinSource, RdmaError> {
        let entry = self.entry(mr)?;
        let Payload::Mr(region) = &entry.payload else {
            unreachable!("Mr entry without Mr payload");
        };
        if entry.dependents != 0 || region.region.gate().phase() != PinPhase::Released {
            return Err(RdmaError::Busy);
        }
        let Payload::Mr(region) = self.remove(mr.index()).payload else {
            unreachable!("Mr entry without Mr payload");
        };
        region
            .region
            .into_unpin()
            .map_err(|_| RdmaError::InvalidTransition)
    }

    /// Binds `mw` to `[addr, addr + len)` of `mr` with remote `access`. Both must belong to
    /// the same PD, the region must allow `MW_BIND`, and `access` may only grant remote
    /// rights the region grants. The window's key changes; the returned handle replaces
    /// `mw` and every earlier `rkey` for it becomes stale.
    pub fn bind_mw(
        &mut self,
        mw: Handle<kind::Mw>,
        mr: Handle<kind::Mr>,
        addr: u64,
        len: u64,
        access: Access,
    ) -> Result<Handle<kind::Mw>, RdmaError> {
        let mw_pd = self.entry(mw)?.edges[0];
        let mr_entry = self.entry(mr)?;
        if mr_entry.edges[0] != mw_pd {
            return Err(RdmaError::CrossDomain);
        }
        let Payload::Mr(region) = &mr_entry.payload else {
            unreachable!("Mr entry without Mr payload");
        };
        let remote = Access::REMOTE_READ
            .union(Access::REMOTE_WRITE)
            .union(Access::REMOTE_ATOMIC);
        if !region.access.contains(Access::MW_BIND)
            || !remote.contains(access)
            || !region.access.contains(access)
        {
            return Err(RdmaError::AccessDenied);
        }
        if region.region.gate().phase() != PinPhase::Mapped {
            return Err(RdmaError::InvalidHandle);
        }
        if !region.iova.contains(addr, len) {
            return Err(RdmaError::OutOfBounds);
        }
        let range = IovaRange::new(addr, len)?;
        if mr_entry.dependents == u32::MAX {
            return Err(RdmaError::Busy);
        }
        let binding = MwBinding {
            mr: mr.index(),
            range,
            access,
        };
        self.rebind(mw, Some(binding))
    }

    /// Returns a cloned [`DmaGate`] handle for a live memory region, e.g. to bind
    /// a `dma-buf` `move_notify` eviction callback.
    pub fn mr_gate(&self, mr: Handle<kind::Mr>) -> Result<Arc<DmaGate>, RdmaError> {
        let entry = self.entry(mr)?;
        let Payload::Mr(mr_entry) = &entry.payload else {
            unreachable!("Mr entry without Mr payload");
        };
        Ok(Arc::clone(mr_entry.region.gate()))
    }

    /// Invalidates a window's binding. Returns the window's new handle.
    pub fn invalidate_mw(&mut self, mw: Handle<kind::Mw>) -> Result<Handle<kind::Mw>, RdmaError> {
        self.entry(mw)?;
        self.rebind(mw, None)
    }

    /// Replaces a window's binding and moves it to a fresh slot generation.
    fn rebind(
        &mut self,
        mw: Handle<kind::Mw>,
        binding: Option<MwBinding>,
    ) -> Result<Handle<kind::Mw>, RdmaError> {
        let slot = &mut self.slots[usize::from(mw.index())];
        let generation = slot.generation.checked_add(1).ok_or(RdmaError::TableFull)?;
        slot.generation = generation;
        let SlotState::Live(entry) = &mut slot.state else {
            unreachable!("rebind of a non-live slot");
        };
        let Payload::Mw(current) = &mut entry.payload else {
            unreachable!("Mw entry without Mw payload");
        };
        let old = core::mem::replace(current, binding);
        if let Some(old) = old {
            self.live_mut(old.mr).dependents -= 1;
        }
        if let Some(new) = binding {
            self.live_mut(new.mr).dependents += 1;
        }
        Ok(Handle::new(mw.index(), generation))
    }

    fn qp_pd(&self, qp: Handle<kind::Qp>) -> Result<Option<u16>, RdmaError> {
        Ok(self.entry(qp)?.edges[0])
    }

    /// Validates a local scatter-gather entry posted on `qp` and admits its DMA. The
    /// `lkey` must name a live region in the QP's PD that covers the entry, and the region
    /// must allow local writes if `write` is set.
    pub fn admit_local(
        &self,
        qp: Handle<kind::Qp>,
        sge: Sge,
        write: bool,
    ) -> Result<DmaTicket, RdmaError> {
        let pd = self.qp_pd(qp)?;
        let entry = self.entry(Handle::<kind::Mr>::from_key(sge.lkey))?;
        if entry.edges[0] != pd {
            return Err(RdmaError::CrossDomain);
        }
        let Payload::Mr(mr) = &entry.payload else {
            unreachable!("Mr entry without Mr payload");
        };
        if !mr.iova.contains(sge.addr, u64::from(sge.length)) {
            return Err(RdmaError::OutOfBounds);
        }
        if write && !mr.access.contains(Access::LOCAL_WRITE) {
            return Err(RdmaError::AccessDenied);
        }
        mr.region.gate().try_begin_dma()
    }

    /// Validates an incoming remote access to `[addr, addr + len)` through `rkey` on `qp`
    /// and admits its DMA. `rkey` may name a region or a bound window; either must belong
    /// to the QP's PD and grant every right in `needed`.
    pub fn admit_remote(
        &self,
        qp: Handle<kind::Qp>,
        rkey: Key,
        addr: u64,
        len: u64,
        needed: Access,
    ) -> Result<DmaTicket, RdmaError> {
        let pd = self.qp_pd(qp)?;
        let (owner_pd, range, access, mr_index) = match self.kind_of(rkey) {
            Some(ObjectKind::Mr) => {
                let entry = self.entry(Handle::<kind::Mr>::from_key(rkey))?;
                let Payload::Mr(mr) = &entry.payload else {
                    unreachable!("Mr entry without Mr payload");
                };
                (entry.edges[0], mr.iova, mr.access, rkey.index())
            }
            Some(ObjectKind::Mw) => {
                let entry = self.entry(Handle::<kind::Mw>::from_key(rkey))?;
                let Payload::Mw(Some(binding)) = &entry.payload else {
                    return Err(RdmaError::InvalidHandle);
                };
                (entry.edges[0], binding.range, binding.access, binding.mr)
            }
            _ => return Err(RdmaError::InvalidHandle),
        };
        if owner_pd != pd {
            return Err(RdmaError::CrossDomain);
        }
        if needed.is_empty() || !access.contains(needed) || !access.is_remote() {
            return Err(RdmaError::AccessDenied);
        }
        if !range.contains(addr, len) {
            return Err(RdmaError::OutOfBounds);
        }
        let Payload::Mr(mr) = &self.live(mr_index).payload else {
            unreachable!("window bound to a non-Mr slot");
        };
        mr.region.gate().try_begin_dma()
    }

    /// Checks the structural invariants: every edge names a live object of strictly lower
    /// rank, every dependent count equals the number of incoming edges, payloads match
    /// kinds, and bound windows lie inside a region of the same PD.
    pub fn check_invariants(&self) -> bool {
        for (index, slot) in self.slots.iter().enumerate() {
            let SlotState::Live(entry) = &slot.state else {
                continue;
            };
            let mut incoming: u64 = 0;
            for other in &self.slots {
                let SlotState::Live(other) = &other.state else {
                    continue;
                };
                incoming += other
                    .edges
                    .iter()
                    .filter(|edge| edge.map(usize::from) == Some(index))
                    .count() as u64;
                if let Payload::Mw(Some(binding)) = &other.payload
                    && usize::from(binding.mr) == index
                {
                    incoming += 1;
                }
            }
            if incoming != u64::from(entry.dependents) {
                return false;
            }
            for parent in entry.edges.iter().flatten() {
                let Some(Slot {
                    state: SlotState::Live(parent),
                    ..
                }) = self.slots.get(usize::from(*parent))
                else {
                    return false;
                };
                if parent.kind.rank() >= entry.kind.rank() {
                    return false;
                }
            }
            let payload_ok = match (&entry.payload, entry.kind) {
                (Payload::Mr(_), ObjectKind::Mr) | (Payload::Mw(None), ObjectKind::Mw) => true,
                (Payload::Mw(Some(binding)), ObjectKind::Mw) => {
                    match self.slots.get(usize::from(binding.mr)) {
                        Some(Slot {
                            state: SlotState::Live(mr),
                            ..
                        }) => match &mr.payload {
                            Payload::Mr(region) => {
                                mr.edges[0] == entry.edges[0]
                                    && region
                                        .iova
                                        .contains(binding.range.start(), binding.range.len())
                            }
                            _ => false,
                        },
                        _ => false,
                    }
                }
                (Payload::None, kind) => !matches!(kind, ObjectKind::Mr | ObjectKind::Mw),
                _ => false,
            };
            if !payload_ok {
                return false;
            }
            let owner_ok = match entry.kind {
                ObjectKind::Device => entry.edges[0].is_none(),
                _ => entry.edges[0].is_some(),
            };
            if !owner_ok {
                return false;
            }
        }
        true
    }
}

const fn owner(index: u16) -> [Option<u16>; MAX_EDGES] {
    [Some(index), None, None, None, None]
}
