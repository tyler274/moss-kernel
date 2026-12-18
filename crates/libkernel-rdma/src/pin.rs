//! Monotone revoke-before-free DMA pin state machine.
//!
//! Every memory region owns one [`DmaGate`], shared by `Arc` with the data path (hardware
//! completion handlers, `rxe` workers) and with a `dma-buf` exporter's `move_notify`
//! callback. The gate moves through [`PinPhase`] in one direction only:
//!
//! ```text
//! Pinned -> Mapped -> Revoking -> Unmapped -> Quiesced -> Released
//!    \__________________^
//! ```
//!
//! - DMA is admitted only in `Mapped`, and each admission holds a [`DmaTicket`].
//! - `Revoking` stops new admissions. Both deregistration and `dma-buf` eviction enter it,
//!   and whichever arrives second sees it already revoked.
//! - `Unmapped` records the IOMMU unmap and IOTLB invalidation, or the `rxe` worker fence.
//! - `Quiesced` is reachable only once every ticket has been dropped.
//! - `Released` is reachable only from `Quiesced`, and [`PinnedRegion::into_unpin`] hands the
//!   pages back for `unpin_user_pages` only after it, so backing memory is never unpinned
//!   or freed while a device or worker can still reach it.
//!
//! A revoked gate never returns to `Mapped`: re-attaching an evicted `dma-buf` creates a new
//! region with a new gate and a new key generation.

extern crate alloc;

use crate::RdmaError;
use crate::quota::PinCharge;
use alloc::sync::Arc;

#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering};

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, Ordering};

/// Phase of a pinned DMA region. Phases only ever increase.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum PinPhase {
    /// Pages pinned (`FOLL_LONGTERM`) or `dma-buf` attached, not yet IOMMU mapped.
    Pinned = 0,
    /// IOMMU mapped; DMA may be admitted.
    Mapped = 1,
    /// Revoked; no new DMA is admitted.
    Revoking = 2,
    /// IOMMU unmapped and IOTLB invalidated, or the software worker fenced.
    Unmapped = 3,
    /// No admitted DMA remains in flight.
    Quiesced = 4,
    /// Backing memory may be unpinned or freed.
    Released = 5,
}

impl PinPhase {
    const fn from_bits(bits: u64) -> Self {
        match bits {
            0 => Self::Pinned,
            1 => Self::Mapped,
            2 => Self::Revoking,
            3 => Self::Unmapped,
            4 => Self::Quiesced,
            _ => Self::Released,
        }
    }
}

const PHASE_SHIFT: u32 = 56;
const INFLIGHT_MASK: u64 = (1 << PHASE_SHIFT) - 1;

/// Largest number of DMA tickets a gate admits at once.
pub const MAX_INFLIGHT: u64 = INFLIGHT_MASK;

const fn pack(phase: PinPhase, inflight: u64) -> u64 {
    ((phase as u64) << PHASE_SHIFT) | inflight
}

const fn unpack(state: u64) -> (PinPhase, u64) {
    (
        PinPhase::from_bits(state >> PHASE_SHIFT),
        state & INFLIGHT_MASK,
    )
}

/// Lock-free admission gate packing the [`PinPhase`] and the in-flight DMA count into one
/// atomic word, so admission and revocation are ordered by a single total order.
#[derive(Debug)]
pub struct DmaGate {
    state: AtomicU64,
}

impl Default for DmaGate {
    fn default() -> Self {
        Self::new()
    }
}

impl DmaGate {
    /// Creates a gate in [`PinPhase::Pinned`].
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(pack(PinPhase::Pinned, 0)),
        }
    }

    /// Creates a gate in [`PinPhase::Pinned`].
    #[cfg(loom)]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(pack(PinPhase::Pinned, 0)),
        }
    }

    /// Current phase.
    pub fn phase(&self) -> PinPhase {
        unpack(self.state.load(Ordering::Acquire)).0
    }

    /// Number of admitted DMA operations not yet completed.
    pub fn inflight(&self) -> u64 {
        unpack(self.state.load(Ordering::Acquire)).1
    }

    /// Applies `step` to the current state with a CAS loop. `step` returns the next state
    /// or an error that leaves the gate unchanged.
    fn update(
        &self,
        mut step: impl FnMut(PinPhase, u64) -> Result<u64, RdmaError>,
    ) -> Result<(PinPhase, u64), RdmaError> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (phase, inflight) = unpack(cur);
            let next = step(phase, inflight)?;
            match self
                .state
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok((phase, inflight)),
                Err(actual) => cur = actual,
            }
        }
    }

    /// `Pinned -> Mapped` once the IOMMU mapping is installed.
    pub fn complete_map(&self) -> Result<(), RdmaError> {
        self.update(|phase, inflight| match phase {
            PinPhase::Pinned => Ok(pack(PinPhase::Mapped, inflight)),
            _ => Err(RdmaError::InvalidTransition),
        })
        .map(drop)
    }

    /// Admits one DMA operation. Fails with [`RdmaError::InvalidHandle`] unless the gate is
    /// [`PinPhase::Mapped`], which is what a stale `lkey`/`rkey` reports to userspace.
    pub fn try_begin_dma(self: &Arc<Self>) -> Result<DmaTicket, RdmaError> {
        self.update(|phase, inflight| match phase {
            PinPhase::Mapped if inflight < MAX_INFLIGHT => Ok(pack(phase, inflight + 1)),
            PinPhase::Mapped => Err(RdmaError::Busy),
            _ => Err(RdmaError::InvalidHandle),
        })?;
        Ok(DmaTicket {
            gate: Arc::clone(self),
        })
    }

    fn end_dma(&self) {
        let res = self.update(|phase, inflight| match inflight.checked_sub(1) {
            Some(rest) => Ok(pack(phase, rest)),
            None => Err(RdmaError::InvalidTransition),
        });
        // Tickets are the only way to raise the count, and each is dropped once.
        debug_assert!(res.is_ok(), "DmaGate in-flight count underflow");
    }

    /// Enters [`PinPhase::Revoking`] from `Pinned` or `Mapped`. Returns `true` for the caller
    /// that performed the transition and `false` if the gate was already revoked, so
    /// deregistration and `dma-buf` eviction may race safely.
    pub fn revoke(&self) -> bool {
        self.update(|phase, inflight| match phase {
            PinPhase::Pinned | PinPhase::Mapped => Ok(pack(PinPhase::Revoking, inflight)),
            _ => Err(RdmaError::InvalidTransition),
        })
        .is_ok()
    }

    /// `Revoking -> Unmapped` after the IOMMU unmap and IOTLB invalidation (or the `rxe`
    /// worker fence) have completed.
    pub fn complete_unmap(&self) -> Result<(), RdmaError> {
        self.update(|phase, inflight| match phase {
            PinPhase::Revoking => Ok(pack(PinPhase::Unmapped, inflight)),
            _ => Err(RdmaError::InvalidTransition),
        })
        .map(drop)
    }

    /// `Unmapped -> Quiesced` once no admitted DMA remains. Returns [`RdmaError::Busy`]
    /// while tickets are outstanding.
    pub fn try_quiesce(&self) -> Result<(), RdmaError> {
        self.update(|phase, inflight| match (phase, inflight) {
            (PinPhase::Unmapped, 0) => Ok(pack(PinPhase::Quiesced, 0)),
            (PinPhase::Unmapped, _) => Err(RdmaError::Busy),
            _ => Err(RdmaError::InvalidTransition),
        })
        .map(drop)
    }

    /// `Quiesced -> Released`.
    pub fn release(&self) -> Result<(), RdmaError> {
        self.update(|phase, inflight| match (phase, inflight) {
            (PinPhase::Quiesced, 0) => Ok(pack(PinPhase::Released, 0)),
            _ => Err(RdmaError::InvalidTransition),
        })
        .map(drop)
    }
}

/// One admitted DMA operation. Dropping it completes the operation.
#[must_use = "dropping a DmaTicket completes the DMA operation"]
#[derive(Debug)]
pub struct DmaTicket {
    gate: Arc<DmaGate>,
}

impl Drop for DmaTicket {
    fn drop(&mut self) {
        self.gate.end_dma();
    }
}

/// Backing memory of a region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinSource {
    /// User pages pinned with `pin_user_pages(FOLL_LONGTERM)`.
    UserPages {
        /// Page-aligned start of the pinned range.
        start: u64,
        /// Number of pinned pages.
        pages: u64,
        /// Pinned with `FOLL_WRITE`.
        writable: bool,
    },
    /// Imported `dma-buf` attachment.
    DmaBuf {
        /// Exporter-assigned buffer identifier.
        id: u64,
        /// Attachment size in pages.
        pages: u64,
    },
}

impl PinSource {
    /// Number of pages accounted against the pin budgets.
    pub const fn pages(self) -> u64 {
        match self {
            Self::UserPages { pages, .. } | Self::DmaBuf { pages, .. } => pages,
        }
    }
}

/// A pinned region with its gate and its pin budget charge.
///
/// Dropping a region that has not reached [`PinPhase::Released`] keeps its budget charged:
/// the pages are still pinned, so refunding them would let a tenant pin past its limit.
#[derive(Debug)]
pub struct PinnedRegion {
    gate: Arc<DmaGate>,
    source: PinSource,
    charge: Option<PinCharge>,
}

impl Drop for PinnedRegion {
    fn drop(&mut self) {
        if self.gate.phase() != PinPhase::Released
            && let Some(charge) = self.charge.take()
        {
            core::mem::forget(charge);
        }
    }
}

impl PinnedRegion {
    /// Wraps freshly pinned memory. `charge` must cover exactly `source.pages()`.
    pub fn new(source: PinSource, charge: PinCharge) -> Result<Self, RdmaError> {
        if charge.pages() != source.pages() {
            return Err(RdmaError::InvalidArgument);
        }
        Ok(Self {
            gate: Arc::new(DmaGate::new()),
            source,
            charge: Some(charge),
        })
    }

    /// Gate shared with the data path and the `dma-buf` exporter.
    pub fn gate(&self) -> &Arc<DmaGate> {
        &self.gate
    }

    /// Backing memory description.
    pub fn source(&self) -> PinSource {
        self.source
    }

    /// Consumes a released region and returns the pages to unpin (or the `dma-buf` to
    /// detach). The budget charge is refunded when this returns. Fails, handing the region
    /// back, unless the gate is [`PinPhase::Released`].
    pub fn into_unpin(mut self) -> Result<PinSource, (Self, RdmaError)> {
        if self.gate.phase() != PinPhase::Released {
            return Err((self, RdmaError::Busy));
        }
        drop(self.charge.take());
        Ok(self.source)
    }
}
