//! Pure-Rust (`#![forbid(unsafe_code)]`, `#![no_std]` + `alloc`) concurrent ZFS
//! pipeline primitives:
//! - [`TxgCoordinator`]: 3-phase OpenZFS TXG lifecycle (`Open -> Quiescing -> Syncing -> Idle`)
//!   across a 4-slot TXG ring with zero lost dirty writes across rollovers.
//! - [`ZioFanIn`]: parent/child ZIO completion fan-in with generation-fenced multi-DVA /
//!   RAIDZ failover retry so stale completions from prior attempts never corrupt active retries.
//! - [`ZfsArc`]: adaptive `MRU`/`MFU` cache with strict ascending lock order
//!   (`dir_gate -> mru_gate -> mfu_gate`) and lock-free `pin_count` release guards.
//! - [`MetaslabTxgGuard`]: concurrent CoW allocation vs deferred-free TXG safety guard
//!   ensuring freed extents remain unallocatable until their freeing TXG commits.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::error::ZfsError;
use crate::metrics::ZfsTelemetryCounters;
use crate::sync_prim::{
    Arc, AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering, SpinGate, SpinRwGate,
};

/// Number of TXG ring slots matching OpenZFS `TXG_SIZE` (`4`).
pub const TXG_RING_SLOTS: usize = 4;

/// Lifecycle phase of a TXG slot inside [`TxgCoordinator`].
#[repr(usize)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxgPhase {
    Idle = 0,
    Open = 1,
    Quiescing = 2,
    Syncing = 3,
}

impl TxgPhase {
    const fn from_usize(v: usize) -> Option<Self> {
        match v {
            0 => Some(Self::Idle),
            1 => Some(Self::Open),
            2 => Some(Self::Quiescing),
            3 => Some(Self::Syncing),
            _ => None,
        }
    }
}

#[derive(Debug)]
struct TxgSlot {
    txg: AtomicU64,
    phase: AtomicUsize,
    active_writers: AtomicUsize,
    dirty_count: AtomicU64,
    dirty_bytes: AtomicU64,
}

impl TxgSlot {
    fn new(txg: u64, phase: TxgPhase) -> Self {
        Self {
            txg: AtomicU64::new(txg),
            phase: AtomicUsize::new(phase as usize),
            active_writers: AtomicUsize::new(0),
            dirty_count: AtomicU64::new(0),
            dirty_bytes: AtomicU64::new(0),
        }
    }
}

/// Linear-style write ticket proving an active writer entered an open TXG.
#[must_use]
#[derive(Debug)]
pub struct TxgWriteTicket {
    txg: u64,
}

impl TxgWriteTicket {
    /// Assigned transaction group number for this writer.
    #[must_use]
    pub const fn txg(&self) -> u64 {
        self.txg
    }
}

/// Summary emitted when [`TxgCoordinator::complete_sync`] finishes committing a TXG.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxgSyncRecord {
    pub txg: u64,
    pub dirty_count: u64,
    pub dirty_bytes: u64,
}

/// Pure-safe 3-phase OpenZFS TXG rollover coordinator (`Open -> Quiescing -> Syncing -> Idle`).
#[derive(Debug)]
pub struct TxgCoordinator {
    coord_gate: SpinGate,
    open_txg: AtomicU64,
    committed_txg: AtomicU64,
    slots: [TxgSlot; TXG_RING_SLOTS],
    telemetry: Arc<ZfsTelemetryCounters>,
}

impl TxgCoordinator {
    /// Create a coordinator whose next open TXG is `initial_committed_txg + 1`.
    pub fn new(initial_committed_txg: u64) -> Result<Self, ZfsError> {
        Self::with_telemetry(initial_committed_txg, Arc::new(ZfsTelemetryCounters::new()))
    }

    /// Create a coordinator sharing caller-supplied [`ZfsTelemetryCounters`].
    pub fn with_telemetry(
        initial_committed_txg: u64,
        telemetry: Arc<ZfsTelemetryCounters>,
    ) -> Result<Self, ZfsError> {
        let first_open = initial_committed_txg
            .checked_add(1)
            .ok_or(ZfsError::InvalidConcurrencyState("initial TXG overflow"))?;
        let slots = core::array::from_fn(|idx| {
            if idx == (first_open as usize) & (TXG_RING_SLOTS - 1) {
                TxgSlot::new(first_open, TxgPhase::Open)
            } else {
                TxgSlot::new(0, TxgPhase::Idle)
            }
        });
        Ok(Self {
            coord_gate: SpinGate::new(),
            open_txg: AtomicU64::new(first_open),
            committed_txg: AtomicU64::new(initial_committed_txg),
            slots,
            telemetry,
        })
    }

    /// Shared observability counters for TXG syncs and aborts.
    #[must_use]
    pub const fn telemetry(&self) -> &Arc<ZfsTelemetryCounters> {
        &self.telemetry
    }

    /// Assign an active writer to the currently open TXG (`dmu_tx_assign`).
    pub fn assign_tx(&self) -> Result<TxgWriteTicket, ZfsError> {
        let _g = self.coord_gate.lock();
        let txg = self.open_txg.load(Ordering::Acquire);
        let slot = &self.slots[(txg as usize) & (TXG_RING_SLOTS - 1)];
        if slot.txg.load(Ordering::Acquire) != txg
            || slot.phase.load(Ordering::Acquire) != TxgPhase::Open as usize
        {
            return Err(ZfsError::InvalidConcurrencyState("open TXG slot mismatch"));
        }
        slot.active_writers.fetch_add(1, Ordering::AcqRel);
        Ok(TxgWriteTicket { txg })
    }

    /// Account a writer's dirty operations and bytes and release its open/quiescing hold.
    pub fn finish_tx(
        &self,
        ticket: TxgWriteTicket,
        dirty_ops: u64,
        dirty_bytes: u64,
    ) -> Result<u64, ZfsError> {
        let _g = self.coord_gate.lock();
        let txg = ticket.txg;
        let slot = &self.slots[(txg as usize) & (TXG_RING_SLOTS - 1)];
        let phase = slot.phase.load(Ordering::Acquire);
        if slot.txg.load(Ordering::Acquire) != txg
            || (phase != TxgPhase::Open as usize && phase != TxgPhase::Quiescing as usize)
        {
            return Err(ZfsError::InvalidConcurrencyState(
                "TXG ticket slot mismatch or invalid phase",
            ));
        }
        let mut cur = slot.active_writers.load(Ordering::Acquire);
        loop {
            let next = cur.checked_sub(1).ok_or(ZfsError::InvalidConcurrencyState(
                "active writer count underflow",
            ))?;
            match slot.active_writers.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        slot.dirty_count.fetch_add(dirty_ops, Ordering::Relaxed);
        slot.dirty_bytes.fetch_add(dirty_bytes, Ordering::Relaxed);
        Ok(txg)
    }

    /// Roll the open TXG forward (`Open -> Quiescing`), opening `q_txg + 1` for new writers.
    pub fn begin_quiesce(&self) -> Result<u64, ZfsError> {
        let _g = self.coord_gate.lock();
        let q_txg = self.open_txg.load(Ordering::Acquire);
        let next_txg = q_txg
            .checked_add(1)
            .ok_or(ZfsError::InvalidConcurrencyState("TXG overflow"))?;
        let next_slot = &self.slots[(next_txg as usize) & (TXG_RING_SLOTS - 1)];
        if next_slot.phase.load(Ordering::Acquire) != TxgPhase::Idle as usize {
            return Err(ZfsError::InvalidConcurrencyState(
                "TXG ring full waiting for sync",
            ));
        }
        let q_slot = &self.slots[(q_txg as usize) & (TXG_RING_SLOTS - 1)];
        if q_slot.txg.load(Ordering::Acquire) != q_txg
            || q_slot.phase.load(Ordering::Acquire) != TxgPhase::Open as usize
        {
            return Err(ZfsError::InvalidConcurrencyState("TXG not in Open phase"));
        }
        q_slot
            .phase
            .store(TxgPhase::Quiescing as usize, Ordering::Release);

        next_slot.txg.store(next_txg, Ordering::Release);
        next_slot.active_writers.store(0, Ordering::Release);
        next_slot.dirty_count.store(0, Ordering::Release);
        next_slot.dirty_bytes.store(0, Ordering::Release);
        next_slot
            .phase
            .store(TxgPhase::Open as usize, Ordering::Release);
        self.open_txg.store(next_txg, Ordering::Release);
        Ok(q_txg)
    }

    /// Attempt to transition `q_txg` from `Quiescing` to `Syncing` once all active writers finish.
    pub fn try_start_sync(&self, q_txg: u64) -> Result<bool, ZfsError> {
        let _g = self.coord_gate.lock();
        let slot = &self.slots[(q_txg as usize) & (TXG_RING_SLOTS - 1)];
        if slot.txg.load(Ordering::Acquire) != q_txg
            || slot.phase.load(Ordering::Acquire) != TxgPhase::Quiescing as usize
        {
            return Err(ZfsError::InvalidConcurrencyState(
                "TXG not in Quiescing phase",
            ));
        }
        if slot.active_writers.load(Ordering::Acquire) != 0 {
            return Ok(false);
        }
        slot.phase
            .store(TxgPhase::Syncing as usize, Ordering::Release);
        Ok(true)
    }

    /// Complete syncing of `q_txg`, enforcing strict sequential TXG commit order.
    pub fn complete_sync(&self, q_txg: u64) -> Result<TxgSyncRecord, ZfsError> {
        let _g = self.coord_gate.lock();
        let committed = self.committed_txg.load(Ordering::Acquire);
        if q_txg != committed.saturating_add(1) {
            return Err(ZfsError::InvalidConcurrencyState("out-of-order TXG commit"));
        }
        let slot = &self.slots[(q_txg as usize) & (TXG_RING_SLOTS - 1)];
        if slot.txg.load(Ordering::Acquire) != q_txg
            || slot.phase.load(Ordering::Acquire) != TxgPhase::Syncing as usize
        {
            return Err(ZfsError::InvalidConcurrencyState(
                "TXG not in Syncing phase",
            ));
        }
        if slot.active_writers.load(Ordering::Acquire) != 0 {
            return Err(ZfsError::InvalidConcurrencyState(
                "active writers non-zero during sync completion",
            ));
        }
        let dirty_count = slot.dirty_count.load(Ordering::Acquire);
        let dirty_bytes = slot.dirty_bytes.load(Ordering::Acquire);
        slot.phase.store(TxgPhase::Idle as usize, Ordering::Release);
        self.committed_txg.store(q_txg, Ordering::Release);
        self.telemetry.record_txg_sync();
        Ok(TxgSyncRecord {
            txg: q_txg,
            dirty_count,
            dirty_bytes,
        })
    }

    /// Roll back a failed `Syncing` TXG (`q_txg`) so [`TxgCoordinator`] does not stay
    /// wedged in `Syncing` when persistence fails. Restores `open_txg` to `q_txg` if
    /// `q_txg + 1` has no active or dirty writers yet; otherwise frees `q_txg` to `Idle`.
    pub fn abort_sync(&self, q_txg: u64) -> Result<(), ZfsError> {
        let _g = self.coord_gate.lock();
        let slot = &self.slots[(q_txg as usize) & (TXG_RING_SLOTS - 1)];
        if slot.txg.load(Ordering::Acquire) != q_txg
            || slot.phase.load(Ordering::Acquire) != TxgPhase::Syncing as usize
        {
            return Err(ZfsError::InvalidConcurrencyState(
                "TXG not in Syncing phase",
            ));
        }
        let next_txg = q_txg.saturating_add(1);
        let next_slot = &self.slots[(next_txg as usize) & (TXG_RING_SLOTS - 1)];
        if self.open_txg.load(Ordering::Acquire) == next_txg
            && next_slot.txg.load(Ordering::Acquire) == next_txg
            && next_slot.phase.load(Ordering::Acquire) == TxgPhase::Open as usize
            && next_slot.active_writers.load(Ordering::Acquire) == 0
            && next_slot.dirty_count.load(Ordering::Acquire) == 0
        {
            next_slot
                .phase
                .store(TxgPhase::Idle as usize, Ordering::Release);
            next_slot.txg.store(0, Ordering::Release);
            slot.dirty_count.store(0, Ordering::Release);
            slot.dirty_bytes.store(0, Ordering::Release);
            slot.phase.store(TxgPhase::Open as usize, Ordering::Release);
            self.open_txg.store(q_txg, Ordering::Release);
        } else {
            slot.dirty_count.store(0, Ordering::Release);
            slot.dirty_bytes.store(0, Ordering::Release);
            slot.phase.store(TxgPhase::Idle as usize, Ordering::Release);
        }
        self.telemetry.record_txg_abort();
        Ok(())
    }

    /// Current open TXG.
    #[must_use]
    pub fn open_txg(&self) -> u64 {
        self.open_txg.load(Ordering::Acquire)
    }

    /// Last committed TXG.
    #[must_use]
    pub fn committed_txg(&self) -> u64 {
        self.committed_txg.load(Ordering::Acquire)
    }

    /// Current lifecycle phase for `txg`, if resident in the 4-slot ring.
    #[must_use]
    pub fn slot_phase(&self, txg: u64) -> Option<TxgPhase> {
        let _g = self.coord_gate.lock();
        let slot = &self.slots[(txg as usize) & (TXG_RING_SLOTS - 1)];
        if slot.txg.load(Ordering::Acquire) == txg {
            TxgPhase::from_usize(slot.phase.load(Ordering::Acquire))
        } else {
            None
        }
    }
}

/// Result returned when a child ZIO notifies [`ZioFanIn::complete_child`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZioChildCompletion {
    /// Late or duplicate completion from a superseded attempt generation; ignored fail-closed.
    StaleIgnored,
    /// Child recorded, but `remaining` sibling children are still in flight.
    Pending { remaining: usize },
    /// Exact single final child that completed the attempt (`remaining: 1 -> 0`).
    LastChildWinner { ok_mask: u32, err_mask: u32 },
}

/// Current snapshot of a [`ZioFanIn`] attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZioFanInOutcome {
    pub generation: usize,
    pub done: bool,
    pub remaining: usize,
    pub ok_mask: u32,
    pub err_mask: u32,
    pub winner_count: usize,
}

/// Generation-fenced ZIO child completion fan-in & multi-DVA failover retry coordinator.
#[derive(Debug)]
pub struct ZioFanIn {
    gate: SpinGate,
    generation: AtomicUsize,
    expected_children: AtomicUsize,
    remaining: AtomicUsize,
    ok_mask: AtomicU32,
    err_mask: AtomicU32,
    winner_count: AtomicUsize,
    done: AtomicBool,
}

impl ZioFanIn {
    /// Construct an idle ZIO fan-in coordinator.
    #[must_use]
    pub fn new() -> Self {
        Self {
            gate: SpinGate::new(),
            generation: AtomicUsize::new(0),
            expected_children: AtomicUsize::new(0),
            remaining: AtomicUsize::new(0),
            ok_mask: AtomicU32::new(0),
            err_mask: AtomicU32::new(0),
            winner_count: AtomicUsize::new(0),
            done: AtomicBool::new(false),
        }
    }

    /// Start (or failover-retry) an attempt expecting `n_children` (`0..=32`) child completions.
    ///
    /// Returns the new monotonic `attempt_gen` token that children must present on completion.
    pub fn dispatch_attempt(&self, n_children: usize) -> Result<usize, ZfsError> {
        if n_children > 32 {
            return Err(ZfsError::InvalidConcurrencyState(
                "ZioFanIn supports at most 32 children per attempt",
            ));
        }
        let _g = self.gate.lock();
        let next_gen = self
            .generation
            .load(Ordering::Acquire)
            .checked_add(1)
            .ok_or(ZfsError::InvalidConcurrencyState(
                "ZioFanIn generation overflow",
            ))?;
        self.generation.store(next_gen, Ordering::Release);
        self.expected_children.store(n_children, Ordering::Release);
        self.remaining.store(n_children, Ordering::Release);
        self.ok_mask.store(0, Ordering::Release);
        self.err_mask.store(0, Ordering::Release);
        let immediate_done = n_children == 0;
        self.done.store(immediate_done, Ordering::Release);
        self.winner_count
            .store(usize::from(immediate_done), Ordering::Release);
        Ok(next_gen)
    }

    /// Record completion of child `child_idx` for `attempt_gen`.
    ///
    /// Stale completions after failover to a newer `attempt_gen` and duplicate child
    /// completions are rejected as [`ZioChildCompletion::StaleIgnored`].
    pub fn complete_child(
        &self,
        attempt_gen: usize,
        child_idx: usize,
        ok: bool,
    ) -> Result<ZioChildCompletion, ZfsError> {
        let _g = self.gate.lock();
        if attempt_gen == 0 || self.generation.load(Ordering::Acquire) != attempt_gen {
            return Ok(ZioChildCompletion::StaleIgnored);
        }
        if child_idx >= self.expected_children.load(Ordering::Acquire) {
            return Err(ZfsError::InvalidConcurrencyState(
                "ZioFanIn child index out of bounds",
            ));
        }
        let bit = 1u32 << child_idx;
        let seen = self.ok_mask.load(Ordering::Acquire) | self.err_mask.load(Ordering::Acquire);
        if (seen & bit) != 0 {
            return Ok(ZioChildCompletion::StaleIgnored);
        }
        let rem = self.remaining.load(Ordering::Acquire);
        if rem == 0 {
            return Ok(ZioChildCompletion::StaleIgnored);
        }

        if ok {
            self.ok_mask.fetch_or(bit, Ordering::AcqRel);
        } else {
            self.err_mask.fetch_or(bit, Ordering::AcqRel);
        }
        let new_rem = rem - 1;
        self.remaining.store(new_rem, Ordering::Release);

        if new_rem == 0 {
            self.done.store(true, Ordering::Release);
            self.winner_count.fetch_add(1, Ordering::AcqRel);
            Ok(ZioChildCompletion::LastChildWinner {
                ok_mask: self.ok_mask.load(Ordering::Acquire),
                err_mask: self.err_mask.load(Ordering::Acquire),
            })
        } else {
            Ok(ZioChildCompletion::Pending { remaining: new_rem })
        }
    }

    /// Observe the current fan-in outcome for `attempt_gen` (if still active).
    #[must_use]
    pub fn outcome(&self) -> ZioFanInOutcome {
        let _g = self.gate.lock();
        ZioFanInOutcome {
            generation: self.generation.load(Ordering::Acquire),
            done: self.done.load(Ordering::Acquire),
            remaining: self.remaining.load(Ordering::Acquire),
            ok_mask: self.ok_mask.load(Ordering::Acquire),
            err_mask: self.err_mask.load(Ordering::Acquire),
            winner_count: self.winner_count.load(Ordering::Acquire),
        }
    }
}

impl Default for ZioFanIn {
    fn default() -> Self {
        Self::new()
    }
}

#[repr(usize)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArcList {
    Empty = 0,
    Mru = 1,
    Mfu = 2,
}

#[derive(Debug)]
struct ArcSlot {
    key: AtomicU64,
    tag: AtomicU64,
    list: AtomicUsize,
    pin_count: AtomicUsize,
    touch_seq: AtomicU64,
}

impl ArcSlot {
    fn new() -> Self {
        Self {
            key: AtomicU64::new(0),
            tag: AtomicU64::new(0),
            list: AtomicUsize::new(ArcList::Empty as usize),
            pin_count: AtomicUsize::new(0),
            touch_seq: AtomicU64::new(0),
        }
    }
}

/// Outcome of [`ZfsArc::insert_miss_and_pin`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArcInsertOutcome {
    /// Key was not resident and was inserted into `MRU`.
    InsertedMru,
    /// Key was concurrently inserted by another thread and promoted/pinned cleanly.
    HitExisting,
}

/// Outcome of [`ZfsArc::lookup_and_pin`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArcLookupOutcome {
    pub tag: u64,
    pub promoted_from_mru: bool,
}

/// Snapshot of [`ZfsArc`] residency and invariant counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArcStats {
    pub capacity: usize,
    pub mru_len: usize,
    pub mfu_len: usize,
    pub pinned_slots: usize,
    pub p_target: usize,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub unique_resident_keys: usize,
}

/// RAII pin guard returned by [`ZfsArc`] lookup/insert; releases the slot pin on `Drop`
/// lock-free so dropping a guard never violates the `dir_gate -> mru_gate -> mfu_gate` order.
#[must_use]
#[derive(Debug)]
pub struct ArcPinGuard<'a> {
    arc: &'a ZfsArc,
    slot_idx: usize,
    key: u64,
}

impl ArcPinGuard<'_> {
    /// Cached block key held by this pin guard.
    #[must_use]
    pub const fn key(&self) -> u64 {
        self.key
    }

    /// Physical ARC slot index (`0..arc.capacity()`) currently pinned by this guard.
    #[must_use]
    pub const fn slot_idx(&self) -> usize {
        self.slot_idx
    }
}

impl Drop for ArcPinGuard<'_> {
    fn drop(&mut self) {
        self.arc.slots[self.slot_idx]
            .pin_count
            .fetch_sub(1, Ordering::Release);
    }
}

#[derive(Debug)]
struct ArcGhostSlot {
    valid: AtomicBool,
    key: AtomicU64,
}

impl ArcGhostSlot {
    fn new() -> Self {
        Self {
            valid: AtomicBool::new(false),
            key: AtomicU64::new(0),
        }
    }
}

/// Pure `#![forbid(unsafe_code)]` adaptive replacement cache (`MRU` + `MFU`) with strict
/// ascending lock hierarchy (`dir_gate -> mru_gate -> mfu_gate`).
#[derive(Debug)]
pub struct ZfsArc {
    dir_gate: SpinGate,
    mru_gate: SpinGate,
    mfu_gate: SpinGate,
    capacity: usize,
    slots: Box<[ArcSlot]>,
    mru_len: AtomicUsize,
    mfu_len: AtomicUsize,
    p_target: AtomicUsize,
    ghost_b1: Box<[ArcGhostSlot]>,
    ghost_b2: Box<[ArcGhostSlot]>,
    touch_clock: AtomicU64,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
}

impl ZfsArc {
    /// Construct a bounded ARC cache with `capacity >= 1` resident slots.
    pub fn new(capacity: usize) -> Result<Self, ZfsError> {
        if capacity == 0 {
            return Err(ZfsError::InvalidConcurrencyState(
                "ZfsArc capacity must be non-zero",
            ));
        }
        let mut slots = Vec::with_capacity(capacity);
        let mut ghost_b1 = Vec::with_capacity(capacity);
        let mut ghost_b2 = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            slots.push(ArcSlot::new());
            ghost_b1.push(ArcGhostSlot::new());
            ghost_b2.push(ArcGhostSlot::new());
        }
        Ok(Self {
            dir_gate: SpinGate::new(),
            mru_gate: SpinGate::new(),
            mfu_gate: SpinGate::new(),
            capacity,
            slots: slots.into_boxed_slice(),
            mru_len: AtomicUsize::new(0),
            mfu_len: AtomicUsize::new(0),
            p_target: AtomicUsize::new(capacity / 2),
            ghost_b1: ghost_b1.into_boxed_slice(),
            ghost_b2: ghost_b2.into_boxed_slice(),
            touch_clock: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        })
    }

    fn find_resident_locked(&self, key: u64) -> Option<usize> {
        for (idx, slot) in self.slots.iter().enumerate() {
            if slot.list.load(Ordering::Acquire) != ArcList::Empty as usize
                && slot.key.load(Ordering::Acquire) == key
            {
                return Some(idx);
            }
        }
        None
    }

    fn next_touch_locked(&self) -> u64 {
        self.touch_clock.fetch_add(1, Ordering::AcqRel) + 1
    }

    fn record_ghost(ring: &[ArcGhostSlot], key: u64) {
        let mut target = None;
        for (idx, cell) in ring.iter().enumerate() {
            if !cell.valid.load(Ordering::Acquire) {
                if target.is_none() {
                    target = Some(idx);
                }
            } else if cell.key.load(Ordering::Acquire) == key {
                return;
            }
        }
        let slot_idx = target.unwrap_or_else(|| (key as usize) % ring.len());
        ring[slot_idx].key.store(key, Ordering::Release);
        ring[slot_idx].valid.store(true, Ordering::Release);
    }

    fn take_ghost(ring: &[ArcGhostSlot], key: u64) -> bool {
        for cell in ring {
            if cell.valid.load(Ordering::Acquire) && cell.key.load(Ordering::Acquire) == key {
                cell.valid.store(false, Ordering::Release);
                return true;
            }
        }
        false
    }

    fn has_insert_capacity_locked(&self) -> bool {
        let total_live =
            self.mru_len.load(Ordering::Acquire) + self.mfu_len.load(Ordering::Acquire);
        if total_live < self.capacity {
            return self
                .slots
                .iter()
                .any(|s| s.list.load(Ordering::Acquire) == ArcList::Empty as usize);
        }
        self.slots.iter().any(|s| {
            s.list.load(Ordering::Acquire) != ArcList::Empty as usize
                && s.pin_count.load(Ordering::Acquire) == 0
        })
    }

    fn evict_one_locked(&self, prefer_mru: bool) -> Result<usize, ZfsError> {
        let find_oldest = |list_kind: ArcList| -> Option<usize> {
            let mut best: Option<(usize, u64)> = None;
            for (idx, slot) in self.slots.iter().enumerate() {
                if slot.list.load(Ordering::Acquire) == list_kind as usize
                    && slot.pin_count.load(Ordering::Acquire) == 0
                {
                    let ts = slot.touch_seq.load(Ordering::Acquire);
                    if best.is_none_or(|(_, best_ts)| ts < best_ts) {
                        best = Some((idx, ts));
                    }
                }
            }
            best.map(|(idx, _)| idx)
        };

        let first = if prefer_mru {
            ArcList::Mru
        } else {
            ArcList::Mfu
        };
        let second = if prefer_mru {
            ArcList::Mfu
        } else {
            ArcList::Mru
        };

        let (victim_idx, from_list) = if let Some(idx) = find_oldest(first) {
            (idx, first)
        } else if let Some(idx) = find_oldest(second) {
            (idx, second)
        } else {
            return Err(ZfsError::NoSpace);
        };

        let victim_key = self.slots[victim_idx].key.load(Ordering::Acquire);
        self.slots[victim_idx]
            .list
            .store(ArcList::Empty as usize, Ordering::Release);
        match from_list {
            ArcList::Mru => {
                self.mru_len.fetch_sub(1, Ordering::AcqRel);
                Self::record_ghost(&self.ghost_b1, victim_key);
            }
            ArcList::Mfu => {
                self.mfu_len.fetch_sub(1, Ordering::AcqRel);
                Self::record_ghost(&self.ghost_b2, victim_key);
            }
            ArcList::Empty => {}
        }
        self.evictions.fetch_add(1, Ordering::AcqRel);
        Ok(victim_idx)
    }

    /// Look up `key`, promoting `MRU -> MFU` on hit, and return an RAII pin guard.
    pub fn lookup_and_pin(&self, key: u64) -> Option<(ArcLookupOutcome, ArcPinGuard<'_>)> {
        // Strict ascending lock hierarchy: dir -> mru -> mfu.
        let _dir = self.dir_gate.lock();
        let _mru = self.mru_gate.lock();
        let _mfu = self.mfu_gate.lock();

        let idx = self.find_resident_locked(key)?;
        let slot = &self.slots[idx];
        slot.pin_count.fetch_add(1, Ordering::AcqRel);
        let ts = self.next_touch_locked();
        slot.touch_seq.store(ts, Ordering::Release);
        self.hits.fetch_add(1, Ordering::AcqRel);

        let promoted = if slot.list.load(Ordering::Acquire) == ArcList::Mru as usize {
            self.mru_len.fetch_sub(1, Ordering::AcqRel);
            self.mfu_len.fetch_add(1, Ordering::AcqRel);
            slot.list.store(ArcList::Mfu as usize, Ordering::Release);
            true
        } else {
            false
        };
        let tag = slot.tag.load(Ordering::Acquire);
        Some((
            ArcLookupOutcome {
                tag,
                promoted_from_mru: promoted,
            },
            ArcPinGuard {
                arc: self,
                slot_idx: idx,
                key,
            },
        ))
    }

    /// Insert `key` with `tag` into `MRU` (evicting unpinned entries if full) and pin it.
    pub fn insert_miss_and_pin(
        &self,
        key: u64,
        tag: u64,
    ) -> Result<(ArcInsertOutcome, ArcPinGuard<'_>), ZfsError> {
        // Strict ascending lock hierarchy: dir -> mru -> mfu.
        let _dir = self.dir_gate.lock();
        let _mru = self.mru_gate.lock();
        let _mfu = self.mfu_gate.lock();

        // Race check: another thread may have populated `key` after caller's miss.
        if let Some(existing_idx) = self.find_resident_locked(key) {
            let slot = &self.slots[existing_idx];
            slot.pin_count.fetch_add(1, Ordering::AcqRel);
            let ts = self.next_touch_locked();
            slot.touch_seq.store(ts, Ordering::Release);
            self.hits.fetch_add(1, Ordering::AcqRel);
            if slot.list.load(Ordering::Acquire) == ArcList::Mru as usize {
                self.mru_len.fetch_sub(1, Ordering::AcqRel);
                self.mfu_len.fetch_add(1, Ordering::AcqRel);
                slot.list.store(ArcList::Mfu as usize, Ordering::Release);
            }
            return Ok((
                ArcInsertOutcome::HitExisting,
                ArcPinGuard {
                    arc: self,
                    slot_idx: existing_idx,
                    key,
                },
            ));
        }

        // Ensure an empty or unpinned victim slot exists BEFORE mutating ghost rings / p_target.
        if !self.has_insert_capacity_locked() {
            return Err(ZfsError::NoSpace);
        }

        self.misses.fetch_add(1, Ordering::AcqRel);

        // Adaptive p-tuning on B1/B2 ghost hits.
        if Self::take_ghost(&self.ghost_b1, key) {
            let cur_p = self.p_target.load(Ordering::Acquire);
            self.p_target
                .store((cur_p + 1).min(self.capacity), Ordering::Release);
        } else if Self::take_ghost(&self.ghost_b2, key) {
            let cur_p = self.p_target.load(Ordering::Acquire);
            self.p_target
                .store(cur_p.saturating_sub(1), Ordering::Release);
        }

        let total_live =
            self.mru_len.load(Ordering::Acquire) + self.mfu_len.load(Ordering::Acquire);
        let target_idx = if total_live >= self.capacity {
            let prefer_mru =
                self.mru_len.load(Ordering::Acquire) > self.p_target.load(Ordering::Acquire);
            self.evict_one_locked(prefer_mru)?
        } else {
            self.slots
                .iter()
                .position(|s| s.list.load(Ordering::Acquire) == ArcList::Empty as usize)
                .ok_or(ZfsError::NoSpace)?
        };

        let ts = self.next_touch_locked();
        let slot = &self.slots[target_idx];
        slot.key.store(key, Ordering::Release);
        slot.tag.store(tag, Ordering::Release);
        slot.pin_count.store(1, Ordering::Release);
        slot.touch_seq.store(ts, Ordering::Release);
        slot.list.store(ArcList::Mru as usize, Ordering::Release);
        self.mru_len.fetch_add(1, Ordering::AcqRel);

        Ok((
            ArcInsertOutcome::InsertedMru,
            ArcPinGuard {
                arc: self,
                slot_idx: target_idx,
                key,
            },
        ))
    }

    /// Configured capacity of this ARC instance in resident block slots.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Observe consistent cache residency and unique-key invariants across all lists.
    #[must_use]
    pub fn stats(&self) -> ArcStats {
        let _dir = self.dir_gate.lock();
        let _mru = self.mru_gate.lock();
        let _mfu = self.mfu_gate.lock();

        let mut pinned_slots = 0usize;
        let mut keys = Vec::new();
        for slot in &self.slots {
            if slot.list.load(Ordering::Acquire) != ArcList::Empty as usize {
                if slot.pin_count.load(Ordering::Acquire) > 0 {
                    pinned_slots += 1;
                }
                let k = slot.key.load(Ordering::Acquire);
                if !keys.contains(&k) {
                    keys.push(k);
                }
            }
        }
        ArcStats {
            capacity: self.capacity,
            mru_len: self.mru_len.load(Ordering::Acquire),
            mfu_len: self.mfu_len.load(Ordering::Acquire),
            pinned_slots,
            p_target: self.p_target.load(Ordering::Acquire),
            hits: self.hits.load(Ordering::Acquire),
            misses: self.misses.load(Ordering::Acquire),
            evictions: self.evictions.load(Ordering::Acquire),
            unique_resident_keys: keys.len(),
        }
    }

    /// Observe `(resident, pinned, unpinned_clean)` slot counts atomically under the
    /// ascending lock hierarchy (`dir_gate -> mru_gate -> mfu_gate`).
    #[must_use]
    pub fn pressure_counts(&self) -> (usize, usize, usize) {
        let _dir = self.dir_gate.lock();
        let _mru = self.mru_gate.lock();
        let _mfu = self.mfu_gate.lock();

        let mut resident = 0usize;
        let mut pinned = 0usize;
        let mut unpinned_clean = 0usize;
        for slot in &self.slots {
            if slot.list.load(Ordering::Acquire) != ArcList::Empty as usize {
                resident += 1;
                if slot.pin_count.load(Ordering::Acquire) > 0 {
                    pinned += 1;
                } else {
                    unpinned_clean += 1;
                }
            }
        }
        (resident, pinned, unpinned_clean)
    }

    /// Evict up to `max_evict` unpinned resident slots without reducing total residency below
    /// `min_resident`. Prefers `MRU` cold slots before falling back to `MFU`.
    ///
    /// Returns the exact number of evicted slots.
    #[must_use]
    pub fn shrink_unpinned_above(&self, max_evict: usize, min_resident: usize) -> usize {
        if max_evict == 0 {
            return 0;
        }
        let _dir = self.dir_gate.lock();
        let _mru = self.mru_gate.lock();
        let _mfu = self.mfu_gate.lock();

        let mut evicted = 0usize;
        while evicted < max_evict {
            let total_live =
                self.mru_len.load(Ordering::Acquire) + self.mfu_len.load(Ordering::Acquire);
            if total_live <= min_resident {
                break;
            }
            let prefer_mru = self.mru_len.load(Ordering::Acquire) > 0;
            if self.evict_one_locked(prefer_mru).is_err() {
                break;
            }
            evicted += 1;
        }
        evicted
    }
}

#[repr(usize)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExtentSlotState {
    Free = 0,
    Allocated = 1,
    DeferredFree = 2,
}

#[derive(Debug)]
struct ManagedExtentSlot {
    state: AtomicUsize,
    alloc_txg: AtomicU64,
    free_txg: AtomicU64,
}

impl ManagedExtentSlot {
    fn new() -> Self {
        Self {
            state: AtomicUsize::new(ExtentSlotState::Free as usize),
            alloc_txg: AtomicU64::new(0),
            free_txg: AtomicU64::new(0),
        }
    }
}

/// Snapshot of [`MetaslabTxgGuard`] extent counts and committed watermark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetaslabGuardStats {
    pub free_count: usize,
    pub allocated_count: usize,
    pub deferred_count: usize,
    pub committed_txg: u64,
}

/// Concurrent metaslab extent lifecycle guard enforcing CoW deferred-free non-reuse
/// until the freeing TXG commits (`promote_committed_txg`).
#[derive(Debug)]
pub struct MetaslabTxgGuard {
    gate: SpinRwGate,
    committed_txg: AtomicU64,
    slots: Box<[ManagedExtentSlot]>,
}

impl MetaslabTxgGuard {
    /// Construct a guard managing `num_extents` initially free extents at `initial_committed_txg`.
    pub fn new(num_extents: usize, initial_committed_txg: u64) -> Result<Self, ZfsError> {
        if num_extents == 0 {
            return Err(ZfsError::InvalidConcurrencyState(
                "MetaslabTxgGuard requires at least one extent",
            ));
        }
        let mut slots = Vec::with_capacity(num_extents);
        for _ in 0..num_extents {
            slots.push(ManagedExtentSlot::new());
        }
        Ok(Self {
            gate: SpinRwGate::new(),
            committed_txg: AtomicU64::new(initial_committed_txg),
            slots: slots.into_boxed_slice(),
        })
    }

    /// Allocate one strictly `Free` extent for `txg` (`txg > committed_txg`).
    /// Extents in `DeferredFree` are never reused prior to TXG commit promotion.
    pub fn alloc_extent(&self, txg: u64) -> Result<usize, ZfsError> {
        let _g = self.gate.write();
        if txg <= self.committed_txg.load(Ordering::Acquire) {
            return Err(ZfsError::InvalidConcurrencyState(
                "cannot allocate extent in already-committed TXG",
            ));
        }
        for (idx, slot) in self.slots.iter().enumerate() {
            if slot.state.load(Ordering::Acquire) == ExtentSlotState::Free as usize {
                slot.state
                    .store(ExtentSlotState::Allocated as usize, Ordering::Release);
                slot.alloc_txg.store(txg, Ordering::Release);
                slot.free_txg.store(0, Ordering::Release);
                return Ok(idx);
            }
        }
        Err(ZfsError::NoSpace)
    }

    /// Defer-free an `Allocated` extent inside `txg` (`txg > committed_txg`).
    pub fn defer_free(&self, extent_idx: usize, txg: u64) -> Result<(), ZfsError> {
        if extent_idx >= self.slots.len() {
            return Err(ZfsError::InvalidConcurrencyState(
                "extent index out of bounds",
            ));
        }
        let _g = self.gate.write();
        if txg <= self.committed_txg.load(Ordering::Acquire) {
            return Err(ZfsError::InvalidConcurrencyState(
                "cannot defer-free in already-committed TXG",
            ));
        }
        let slot = &self.slots[extent_idx];
        if slot.state.load(Ordering::Acquire) != ExtentSlotState::Allocated as usize {
            return Err(ZfsError::InvalidConcurrencyState(
                "extent is not in Allocated state",
            ));
        }
        if txg < slot.alloc_txg.load(Ordering::Acquire) {
            return Err(ZfsError::InvalidConcurrencyState(
                "cannot defer-free extent in TXG earlier than alloc_txg",
            ));
        }
        slot.free_txg.store(txg, Ordering::Release);
        slot.state
            .store(ExtentSlotState::DeferredFree as usize, Ordering::Release);
        Ok(())
    }

    /// Promote all `DeferredFree` extents whose `free_txg <= committed_txg` to `Free`.
    pub fn promote_committed_txg(&self, committed_txg: u64) -> Result<usize, ZfsError> {
        let _g = self.gate.write();
        let prev = self.committed_txg.load(Ordering::Acquire);
        if committed_txg < prev {
            return Err(ZfsError::InvalidConcurrencyState(
                "committed TXG cannot move backwards",
            ));
        }
        self.committed_txg.store(committed_txg, Ordering::Release);
        let mut promoted = 0usize;
        for slot in &self.slots {
            if slot.state.load(Ordering::Acquire) == ExtentSlotState::DeferredFree as usize
                && slot.free_txg.load(Ordering::Acquire) <= committed_txg
            {
                slot.state
                    .store(ExtentSlotState::Free as usize, Ordering::Release);
                slot.alloc_txg.store(0, Ordering::Release);
                slot.free_txg.store(0, Ordering::Release);
                promoted += 1;
            }
        }
        Ok(promoted)
    }

    /// Inspect `free_txg` of `extent_idx` if it is currently in `DeferredFree`.
    #[must_use]
    pub fn is_deferred(&self, extent_idx: usize) -> bool {
        let _g = self.gate.read();
        extent_idx < self.slots.len()
            && self.slots[extent_idx].state.load(Ordering::Acquire)
                == ExtentSlotState::DeferredFree as usize
    }

    /// Snapshot counts `(free, allocated, deferred, committed_txg)`.
    #[must_use]
    pub fn stats(&self) -> MetaslabGuardStats {
        let _g = self.gate.read();
        let mut free_count = 0usize;
        let mut allocated_count = 0usize;
        let mut deferred_count = 0usize;
        for slot in &self.slots {
            match slot.state.load(Ordering::Acquire) {
                0 => free_count += 1,
                1 => allocated_count += 1,
                2 => deferred_count += 1,
                _ => {}
            }
        }
        MetaslabGuardStats {
            free_count,
            allocated_count,
            deferred_count,
            committed_txg: self.committed_txg.load(Ordering::Acquire),
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn txg_coordinator_3phase_rollover_and_backpressure() {
        let coord = TxgCoordinator::new(10).unwrap();
        assert_eq!(coord.open_txg(), 11);
        let t1 = coord.assign_tx().unwrap();
        assert_eq!(t1.txg(), 11);

        let q11 = coord.begin_quiesce().unwrap();
        assert_eq!(q11, 11);
        assert_eq!(coord.open_txg(), 12);
        assert_eq!(coord.slot_phase(11), Some(TxgPhase::Quiescing));
        assert!(!coord.try_start_sync(11).unwrap());

        let t2 = coord.assign_tx().unwrap();
        assert_eq!(t2.txg(), 12);
        coord.finish_tx(t1, 3, 4096).unwrap();
        assert!(coord.try_start_sync(11).unwrap());
        let rec = coord.complete_sync(11).unwrap();
        assert_eq!(
            rec,
            TxgSyncRecord {
                txg: 11,
                dirty_count: 3,
                dirty_bytes: 4096,
            }
        );

        coord.finish_tx(t2, 1, 512).unwrap();
        assert_eq!(coord.begin_quiesce().unwrap(), 12);
        assert!(coord.try_start_sync(12).unwrap());
        assert_eq!(coord.complete_sync(12).unwrap().dirty_bytes, 512);
    }

    #[test]
    fn zio_fanin_stale_generation_and_failover() {
        let fanin = ZioFanIn::new();
        let g1 = fanin.dispatch_attempt(2).unwrap();
        assert_eq!(
            fanin.complete_child(g1, 0, false).unwrap(),
            ZioChildCompletion::Pending { remaining: 1 }
        );
        // Failover to attempt 2 before child 1 of attempt 1 arrives late.
        let g2 = fanin.dispatch_attempt(2).unwrap();
        assert_eq!(
            fanin.complete_child(g1, 1, true).unwrap(),
            ZioChildCompletion::StaleIgnored
        );
        assert_eq!(
            fanin.complete_child(g2, 0, true).unwrap(),
            ZioChildCompletion::Pending { remaining: 1 }
        );
        assert_eq!(
            fanin.complete_child(g2, 1, true).unwrap(),
            ZioChildCompletion::LastChildWinner {
                ok_mask: 0b11,
                err_mask: 0,
            }
        );
        assert_eq!(fanin.outcome().winner_count, 1);
    }

    #[test]
    fn zfs_arc_mru_mfu_pin_protection_and_eviction() {
        let arc = ZfsArc::new(2).unwrap();
        let (out1, g1) = arc.insert_miss_and_pin(100, 1).unwrap();
        assert_eq!(out1, ArcInsertOutcome::InsertedMru);
        let (out2, g2) = arc.insert_miss_and_pin(200, 2).unwrap();
        assert_eq!(out2, ArcInsertOutcome::InsertedMru);
        // Both slots pinned -> inserting a third fails closed with NoSpace.
        assert_eq!(
            arc.insert_miss_and_pin(300, 3).unwrap_err(),
            ZfsError::NoSpace
        );
        drop(g1);
        let (lu, g2_hit) = arc.lookup_and_pin(200).unwrap();
        assert!(lu.promoted_from_mru);
        assert_eq!(lu.tag, 2);
        drop(g2_hit);
        drop(g2);

        let (out3, g3) = arc.insert_miss_and_pin(300, 3).unwrap();
        assert_eq!(out3, ArcInsertOutcome::InsertedMru);
        drop(g3);
        let st = arc.stats();
        assert_eq!(st.mru_len + st.mfu_len, 2);
        assert_eq!(st.unique_resident_keys, 2);
    }

    #[test]
    fn metaslab_txg_guard_defers_until_commit() {
        let guard = MetaslabTxgGuard::new(2, 10).unwrap();
        let e0 = guard.alloc_extent(11).unwrap();
        let e1 = guard.alloc_extent(11).unwrap();
        assert_eq!(guard.alloc_extent(11).unwrap_err(), ZfsError::NoSpace);

        guard.defer_free(e0, 11).unwrap();
        assert!(guard.is_deferred(e0));
        // Even in TXG 12, deferred extent e0 stays unallocatable until TXG 11 commits!
        assert_eq!(guard.alloc_extent(12).unwrap_err(), ZfsError::NoSpace);
        assert_eq!(guard.promote_committed_txg(11).unwrap(), 1);
        assert!(!guard.is_deferred(e0));
        let e_reused = guard.alloc_extent(12).unwrap();
        assert_eq!(e_reused, e0);
        let st = guard.stats();
        assert_eq!(
            (st.free_count, st.allocated_count, st.deferred_count),
            (0, 2, 0)
        );
        let _ = e1;
    }

    #[test]
    fn concurrency_edge_cases_from_review_are_fail_closed() {
        // 1. TxgCoordinator::finish_tx rejects stale/unpaired ticket without wrapping or dirtying stats.
        let coord = TxgCoordinator::new(10).unwrap();
        let t = coord.assign_tx().unwrap();
        assert_eq!(coord.finish_tx(t, 2, 128).unwrap(), 11);
        let stale_ticket = coord.assign_tx().unwrap();
        coord.finish_tx(stale_ticket, 1, 64).unwrap();
        // TXG 11 with 0 active writers must fail closed without wrapping active_writers or adding dirty stats.
        let bogus_open = TxgWriteTicket { txg: 11 };
        assert!(matches!(
            coord.finish_tx(bogus_open, 77, 777),
            Err(ZfsError::InvalidConcurrencyState(_))
        ));
        assert!(coord.begin_quiesce().is_ok());
        assert!(coord.try_start_sync(11).unwrap());
        // TXG 11 is now Syncing -> finish_tx must also fail closed without underflowing active_writers.
        let bogus_sync = TxgWriteTicket { txg: 11 };
        assert!(matches!(
            coord.finish_tx(bogus_sync, 99, 9999),
            Err(ZfsError::InvalidConcurrencyState(_))
        ));
        let rec = coord.complete_sync(11).unwrap();
        assert_eq!(rec.dirty_count, 3);
        assert_eq!(rec.dirty_bytes, 192);

        // 2. ZioFanIn rejects child_idx >= expected_children for active gen, while keeping stale gen ignored.
        let fanin = ZioFanIn::new();
        let g1 = fanin.dispatch_attempt(6).unwrap();
        let g2 = fanin.dispatch_attempt(2).unwrap();
        assert_eq!(
            fanin.complete_child(g1, 5, true).unwrap(),
            ZioChildCompletion::StaleIgnored
        );
        assert!(matches!(
            fanin.complete_child(g2, 5, true),
            Err(ZfsError::InvalidConcurrencyState(_))
        ));
        assert_eq!(
            fanin.complete_child(g2, 0, true).unwrap(),
            ZioChildCompletion::Pending { remaining: 1 }
        );
        assert_eq!(
            fanin.complete_child(g2, 1, true).unwrap(),
            ZioChildCompletion::LastChildWinner {
                ok_mask: 0b11,
                err_mask: 0,
            }
        );

        // 3. ZfsArc distinguishes ghost keys 0 and 1, and preserves ghost/p_target on NoSpace.
        let arc = ZfsArc::new(1).unwrap();
        let (_, g0) = arc.insert_miss_and_pin(0, 100).unwrap();
        drop(g0);
        // Evict key 0 into ghost_b1.
        let (_, g9) = arc.insert_miss_and_pin(9, 200).unwrap();
        // While g9 is pinned, inserting key 1 must fail with NoSpace and key 0 must NOT alias key 1.
        assert_eq!(
            arc.insert_miss_and_pin(1, 300).unwrap_err(),
            ZfsError::NoSpace
        );
        assert_eq!(arc.stats().p_target, 0);
        drop(g9);
        // Key 1 is NOT in ghost_b1 -> p_target stays 0.
        let (_, g1) = arc.insert_miss_and_pin(1, 300).unwrap();
        assert_eq!(arc.stats().p_target, 0);
        drop(g1);
        // Preserve ghost state and p_target on NoSpace when all resident slots are pinned.
        let arc2 = ZfsArc::new(1).unwrap();
        let (_, k0) = arc2.insert_miss_and_pin(0, 10).unwrap();
        drop(k0);
        let (_, k2) = arc2.insert_miss_and_pin(2, 20).unwrap();
        // Now key 0 is in ghost_b1 and slot is pinned by k2 -> NoSpace must NOT erase ghost 0 or bump p_target.
        assert_eq!(
            arc2.insert_miss_and_pin(0, 10).unwrap_err(),
            ZfsError::NoSpace
        );
        assert_eq!(arc2.stats().p_target, 0);
        drop(k2);
        let (_, k0_re) = arc2.insert_miss_and_pin(0, 10).unwrap();
        assert_eq!(arc2.stats().p_target, 1);
        drop(k0_re);

        // 4. MetaslabTxgGuard rejects defer_free earlier than slot.alloc_txg.
        let guard = MetaslabTxgGuard::new(1, 10).unwrap();
        let e = guard.alloc_extent(12).unwrap();
        assert!(matches!(
            guard.defer_free(e, 11),
            Err(ZfsError::InvalidConcurrencyState(_))
        ));
        assert!(!guard.is_deferred(e));
        assert_eq!(guard.promote_committed_txg(11).unwrap(), 0);
        guard.defer_free(e, 12).unwrap();
        assert_eq!(guard.promote_committed_txg(12).unwrap(), 1);

        // 5. TxgCoordinator::abort_sync recovers cleanly after a transient Syncing failure.
        let coord2 = TxgCoordinator::new(20).unwrap();
        let tk = coord2.assign_tx().unwrap();
        assert_eq!(coord2.finish_tx(tk, 1, 64).unwrap(), 21);
        assert_eq!(coord2.begin_quiesce().unwrap(), 21);
        assert!(coord2.try_start_sync(21).unwrap());
        coord2.abort_sync(21).unwrap();
        assert_eq!(coord2.open_txg(), 21);
        assert_eq!(coord2.committed_txg(), 20);
        let tk2 = coord2.assign_tx().unwrap();
        assert_eq!(tk2.txg(), 21);
        coord2.finish_tx(tk2, 2, 128).unwrap();
        assert_eq!(coord2.begin_quiesce().unwrap(), 21);
        assert!(coord2.try_start_sync(21).unwrap());
        let rec2 = coord2.complete_sync(21).unwrap();
        assert_eq!(rec2.dirty_count, 2);
        assert_eq!(coord2.committed_txg(), 21);
    }
}
