//! Pure-safe `#![no_std]` hierarchical cgroup v2 `memory.zswap.*` quota
//! controller for `libkernel-zswap`.
//!
//! Enforces three cgroup v2 interface knobs across an arbitrary parent/child
//! hierarchy without allowing noisy containers to starve siblings or bypass an
//! ancestor policy:
//! - `memory.zswap.current`: live bytes charged to a cgroup **including** all
//!   descendants (`current == self_current + sum(children.current)`).
//! - `memory.zswap.max`: hard byte limit (`None` represents `"max"` / unlimited).
//! - `memory.zswap.writeback`: `false` (`0`) denies writeback for this cgroup
//!   **and every descendant** regardless of a child's own setting.
//!
//! Optionally pairs with `RT-M3` `ArenaQuota`-compatible budgets via
//! [`ZswapArenaQuota`] and [`PartitionArenaQuota`] (zero extra crate dependency).
//! Live cgroupfs sysfs wiring remains a follow-up outside this pure-safe core.

#![forbid(unsafe_code)]

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::codecs::CompressOutcome;

/// Opaque identifier for a node in [`CgroupZswapController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CgroupId(pub u64);

impl CgroupId {
    /// Identifier of the implicit root cgroup present in every controller.
    pub const ROOT: Self = Self(0);
}

/// Errors returned by cgroup v2 `memory.zswap.*` accounting and policy operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CgroupZswapError {
    /// Referenced cgroup or parent does not exist.
    NotFound,
    /// Cannot remove the root cgroup.
    CannotRemoveRoot,
    /// Cannot remove a cgroup that still has child cgroups or live charged bytes.
    Busy,
    /// Byte calculation overflowed `u64` or `usize`.
    Overflow,
    /// Charge would exceed `memory.zswap.max` on the target cgroup or an ancestor.
    LimitExceeded {
        /// The cgroup whose `memory.zswap.max` rejected the charge.
        denied_by: CgroupId,
    },
    /// Charge would exceed the paired `RT-M3` `ArenaQuota` budget on the target
    /// cgroup or an ancestor.
    ArenaQuotaExceeded {
        /// The cgroup whose paired arena quota rejected the charge.
        denied_by: CgroupId,
    },
    /// Writeback was requested while `memory.zswap.writeback=0` on the target
    /// cgroup or an ancestor.
    WritebackDisabled {
        /// The highest/closest ancestor (or target itself) with `writeback=0`.
        denied_by: CgroupId,
    },
    /// Attempted to uncharge more bytes than are currently charged directly to
    /// the target cgroup.
    Underflow,
    /// Invalid cgroupfs text value for `memory.zswap.max` or `memory.zswap.writeback`.
    InvalidValue,
}

/// Action chosen when routing a [`CompressOutcome`] through a cgroup policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CgroupStoreRoute {
    /// Compressed bytes were successfully charged to the cgroup hierarchy.
    ChargedCompressed(usize),
    /// Incompressible page routed directly to backing swap writeback (`writeback=1`).
    RoutedToWriteback,
}

/// Trait mirroring `RT-M3` `elymalloc_core::ArenaQuota` for zero-dependency
/// per-cgroup partition budget enforcement.
pub trait ZswapArenaQuota: Send + Sync {
    /// Attempt to charge `bytes` against this partition budget.
    fn try_charge(&self, bytes: usize) -> bool;

    /// Refund `bytes` previously charged via [`Self::try_charge`].
    fn release(&self, bytes: usize);

    /// Current live charged byte count.
    fn live_bytes(&self) -> usize;

    /// Configured hard byte limit.
    fn limit_bytes(&self) -> usize;
}

/// Overflow-safe lock-free byte budget matching `RT-M3` `ArenaQuota` semantics.
pub struct PartitionArenaQuota {
    limit_bytes: usize,
    live_bytes: AtomicUsize,
    peak_bytes: AtomicUsize,
    denied_count: AtomicU64,
}

impl PartitionArenaQuota {
    /// Creates a new partition quota capped at `limit_bytes`.
    #[must_use]
    pub const fn new(limit_bytes: usize) -> Self {
        Self {
            limit_bytes,
            live_bytes: AtomicUsize::new(0),
            peak_bytes: AtomicUsize::new(0),
            denied_count: AtomicU64::new(0),
        }
    }

    /// High-water mark of live bytes charged since creation.
    #[must_use]
    pub fn peak_bytes(&self) -> usize {
        self.peak_bytes.load(Ordering::Acquire)
    }

    /// Number of denied charge attempts since creation.
    #[must_use]
    pub fn denied_count(&self) -> u64 {
        self.denied_count.load(Ordering::Relaxed)
    }
}

impl ZswapArenaQuota for PartitionArenaQuota {
    fn try_charge(&self, bytes: usize) -> bool {
        let mut cur = self.live_bytes.load(Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_add(bytes) else {
                self.denied_count.fetch_add(1, Ordering::Relaxed);
                return false;
            };
            if next > self.limit_bytes {
                self.denied_count.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            match self.live_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    let mut peak = self.peak_bytes.load(Ordering::Acquire);
                    while next > peak {
                        match self.peak_bytes.compare_exchange_weak(
                            peak,
                            next,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        ) {
                            Ok(_) => break,
                            Err(observed) => peak = observed,
                        }
                    }
                    return true;
                }
                Err(observed) => cur = observed,
            }
        }
    }

    fn release(&self, bytes: usize) {
        let mut cur = self.live_bytes.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(bytes);
            match self.live_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(observed) => cur = observed,
            }
        }
    }

    fn live_bytes(&self) -> usize {
        self.live_bytes.load(Ordering::Acquire)
    }

    fn limit_bytes(&self) -> usize {
        self.limit_bytes
    }
}

/// Configuration knobs for creating a child cgroup in [`CgroupZswapController`].
#[derive(Clone)]
pub struct CgroupZswapConfig {
    /// `memory.zswap.max` (`None` = `"max"` / unlimited).
    pub max_bytes: Option<u64>,
    /// `memory.zswap.writeback` (`true` = `1` / allowed, `false` = `0` / denied).
    pub writeback_enabled: bool,
    /// Optional paired `RT-M3` `ArenaQuota`-compatible partition budget.
    pub arena_quota: Option<Arc<dyn ZswapArenaQuota>>,
}

impl Default for CgroupZswapConfig {
    fn default() -> Self {
        Self {
            max_bytes: None,
            writeback_enabled: true,
            arena_quota: None,
        }
    }
}

/// Snapshot of a single cgroup's `memory.zswap.*` state and counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CgroupZswapStats {
    /// Direct charges belonging to this cgroup (excluding children).
    pub self_current_bytes: u64,
    /// `memory.zswap.current`: hierarchical total including all descendants.
    pub current_bytes: u64,
    /// `memory.zswap.max` configured on this cgroup (`None` = `"max"`).
    pub max_bytes: Option<u64>,
    /// Local `memory.zswap.writeback` setting on this cgroup.
    pub local_writeback_enabled: bool,
    /// Effective writeback permission after AND-ing with every ancestor.
    pub effective_writeback_enabled: bool,
    /// High-water mark observed for `current_bytes`.
    pub peak_bytes: u64,
    /// Charges rejected due to `memory.zswap.max` at this node or an ancestor.
    pub limit_events: u64,
    /// Charges rejected due to paired `ArenaQuota` exhaustion.
    pub arena_quota_events: u64,
    /// Writeback attempts allowed and accounted on this cgroup.
    pub writeback_allowed_events: u64,
    /// Writeback attempts denied because this node or an ancestor had `writeback=0`.
    pub writeback_denied_events: u64,
}

struct CgroupNode {
    parent: Option<CgroupId>,
    children: Vec<CgroupId>,
    self_current_bytes: u64,
    current_bytes: u64,
    max_bytes: Option<u64>,
    writeback_enabled: bool,
    arena_quota: Option<Arc<dyn ZswapArenaQuota>>,
    peak_bytes: u64,
    limit_events: u64,
    arena_quota_events: u64,
    writeback_allowed_events: u64,
    writeback_denied_events: u64,
}

/// Parses a cgroup v2 `memory.zswap.max` text value (`"max"` or unsigned decimal).
pub fn parse_zswap_max(raw: &str) -> Result<Option<u64>, CgroupZswapError> {
    let trimmed = raw.trim();
    if trimmed == "max" {
        return Ok(None);
    }
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CgroupZswapError::InvalidValue);
    }
    trimmed
        .parse::<u64>()
        .map(Some)
        .map_err(|_| CgroupZswapError::InvalidValue)
}

/// Parses a cgroup v2 `memory.zswap.writeback` text value (`"0"` or `"1"`).
pub fn parse_zswap_writeback(raw: &str) -> Result<bool, CgroupZswapError> {
    match raw.trim() {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(CgroupZswapError::InvalidValue),
    }
}

/// Checks whether adding `bytes` to `current` stays within `max` without overflow.
#[cfg(kani)]
pub(crate) const fn check_charge_allowed(
    current: u64,
    max: Option<u64>,
    bytes: u64,
) -> Result<u64, ()> {
    let Some(next) = current.checked_add(bytes) else {
        return Err(());
    };
    if let Some(limit) = max
        && next > limit
    {
        return Err(());
    }
    Ok(next)
}

/// Returns `true` iff every node in an ancestor-chain slice allows writeback.
#[cfg(kani)]
pub(crate) fn chain_writeback_allowed(flags: &[bool]) -> bool {
    flags.iter().all(|&f| f)
}

/// Atomically charges `bytes` across a flat ancestor chain (`currents`/`maxes`).
///
/// Validates every node before mutating any entry so denials leave zero partial state.
#[cfg(kani)]
pub(crate) fn chain_try_charge_in_place(
    currents: &mut [u64],
    maxes: &[Option<u64>],
    bytes: u64,
) -> Result<(), usize> {
    if currents.len() != maxes.len() {
        return Err(0);
    }
    let mut i = 0usize;
    while i < currents.len() {
        if check_charge_allowed(currents[i], maxes[i], bytes).is_err() {
            return Err(i);
        }
        i += 1;
    }
    let mut j = 0usize;
    while j < currents.len() {
        currents[j] += bytes;
        j += 1;
    }
    Ok(())
}

/// Pure-safe hierarchical cgroup v2 `memory.zswap.*` quota controller.
pub struct CgroupZswapController {
    nodes: BTreeMap<CgroupId, CgroupNode>,
    next_id: u64,
}

impl Default for CgroupZswapController {
    fn default() -> Self {
        Self::new(CgroupZswapConfig::default())
    }
}

impl CgroupZswapController {
    /// Creates a new controller containing [`CgroupId::ROOT`] with `root_config`.
    #[must_use]
    pub fn new(root_config: CgroupZswapConfig) -> Self {
        let mut nodes = BTreeMap::new();
        nodes.insert(
            CgroupId::ROOT,
            CgroupNode {
                parent: None,
                children: Vec::new(),
                self_current_bytes: 0,
                current_bytes: 0,
                max_bytes: root_config.max_bytes,
                writeback_enabled: root_config.writeback_enabled,
                arena_quota: root_config.arena_quota,
                peak_bytes: 0,
                limit_events: 0,
                arena_quota_events: 0,
                writeback_allowed_events: 0,
                writeback_denied_events: 0,
            },
        );
        Self { nodes, next_id: 1 }
    }

    /// Creates a child cgroup under `parent` and returns its [`CgroupId`].
    pub fn create_cgroup(
        &mut self,
        parent: CgroupId,
        config: CgroupZswapConfig,
    ) -> Result<CgroupId, CgroupZswapError> {
        if !self.nodes.contains_key(&parent) {
            return Err(CgroupZswapError::NotFound);
        }
        let id = CgroupId(self.next_id);
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or(CgroupZswapError::Overflow)?;
        self.nodes.insert(
            id,
            CgroupNode {
                parent: Some(parent),
                children: Vec::new(),
                self_current_bytes: 0,
                current_bytes: 0,
                max_bytes: config.max_bytes,
                writeback_enabled: config.writeback_enabled,
                arena_quota: config.arena_quota,
                peak_bytes: 0,
                limit_events: 0,
                arena_quota_events: 0,
                writeback_allowed_events: 0,
                writeback_denied_events: 0,
            },
        );
        if let Some(p) = self.nodes.get_mut(&parent) {
            p.children.push(id);
        }
        Ok(id)
    }

    /// Removes an empty cgroup with zero live charges.
    pub fn remove_cgroup(&mut self, id: CgroupId) -> Result<(), CgroupZswapError> {
        if id == CgroupId::ROOT {
            return Err(CgroupZswapError::CannotRemoveRoot);
        }
        let node = self.nodes.get(&id).ok_or(CgroupZswapError::NotFound)?;
        if !node.children.is_empty() || node.current_bytes != 0 || node.self_current_bytes != 0 {
            return Err(CgroupZswapError::Busy);
        }
        let parent_id = node.parent;
        self.nodes.remove(&id);
        if let Some(pid) = parent_id
            && let Some(parent) = self.nodes.get_mut(&pid)
        {
            parent.children.retain(|&c| c != id);
        }
        Ok(())
    }

    /// Updates `memory.zswap.max` on `id` (`None` = `"max"` / unlimited).
    ///
    /// Matching Linux cgroup v2 semantics, lowering `max_bytes` below the current
    /// live usage is permitted and immediately blocks all subsequent charges
    /// until usage falls back within the new limit.
    pub fn set_max(
        &mut self,
        id: CgroupId,
        max_bytes: Option<u64>,
    ) -> Result<(), CgroupZswapError> {
        let node = self.nodes.get_mut(&id).ok_or(CgroupZswapError::NotFound)?;
        node.max_bytes = max_bytes;
        Ok(())
    }

    /// Updates `memory.zswap.writeback` on `id` (`false` = `0`, `true` = `1`).
    pub fn set_writeback(&mut self, id: CgroupId, enabled: bool) -> Result<(), CgroupZswapError> {
        let node = self.nodes.get_mut(&id).ok_or(CgroupZswapError::NotFound)?;
        node.writeback_enabled = enabled;
        Ok(())
    }

    /// Collects `[id, parent, ..., ROOT]`.
    fn ancestor_chain(&self, id: CgroupId) -> Result<Vec<CgroupId>, CgroupZswapError> {
        let mut chain = Vec::new();
        let mut cur = Some(id);
        while let Some(cid) = cur {
            let node = self.nodes.get(&cid).ok_or(CgroupZswapError::NotFound)?;
            chain.push(cid);
            cur = node.parent;
        }
        Ok(chain)
    }

    /// Returns `true` iff `memory.zswap.writeback` is `1` on `id` and every ancestor.
    pub fn effective_writeback_allowed(&self, id: CgroupId) -> Result<bool, CgroupZswapError> {
        Ok(self.first_writeback_denier(id)?.is_none())
    }

    /// Returns the closest node (starting at `id` up to root) with `writeback=0`, if any.
    fn first_writeback_denier(&self, id: CgroupId) -> Result<Option<CgroupId>, CgroupZswapError> {
        for cid in self.ancestor_chain(id)? {
            if !self.nodes[&cid].writeback_enabled {
                return Ok(Some(cid));
            }
        }
        Ok(None)
    }

    /// Returns the tightest `memory.zswap.max` across `id` and all ancestors.
    pub fn effective_max(&self, id: CgroupId) -> Result<Option<u64>, CgroupZswapError> {
        let mut min_max: Option<u64> = None;
        for cid in self.ancestor_chain(id)? {
            if let Some(m) = self.nodes[&cid].max_bytes {
                min_max = Some(min_max.map_or(m, |cur| cur.min(m)));
            }
        }
        Ok(min_max)
    }

    /// Returns the minimum remaining byte headroom across `id` and all ancestors.
    pub fn effective_headroom(&self, id: CgroupId) -> Result<Option<u64>, CgroupZswapError> {
        let mut min_rem: Option<u64> = None;
        for cid in self.ancestor_chain(id)? {
            let node = &self.nodes[&cid];
            if let Some(m) = node.max_bytes {
                let rem = m.saturating_sub(node.current_bytes);
                min_rem = Some(min_rem.map_or(rem, |cur| cur.min(rem)));
            }
        }
        Ok(min_rem)
    }

    /// Atomically charges `bytes` to `id` and every ancestor up to root.
    ///
    /// Checks both `memory.zswap.max` and any paired [`ZswapArenaQuota`] across
    /// the entire chain. If any ancestor denies the charge, all reservations are
    /// rolled back cleanly and no accounting counter is left mutated.
    pub fn try_charge(&mut self, id: CgroupId, bytes: u64) -> Result<(), CgroupZswapError> {
        let chain = self.ancestor_chain(id)?;
        let bytes_usize = usize::try_from(bytes).map_err(|_| CgroupZswapError::Overflow)?;

        // Phase 1: check overflow and memory.zswap.max along entire chain.
        for &cid in &chain {
            let node = &self.nodes[&cid];
            let Some(next) = node.current_bytes.checked_add(bytes) else {
                return Err(CgroupZswapError::Overflow);
            };
            if let Some(max) = node.max_bytes
                && next > max
            {
                if let Some(target) = self.nodes.get_mut(&id) {
                    target.limit_events = target.limit_events.saturating_add(1);
                }
                if cid != id
                    && let Some(denier) = self.nodes.get_mut(&cid)
                {
                    denier.limit_events = denier.limit_events.saturating_add(1);
                }
                return Err(CgroupZswapError::LimitExceeded { denied_by: cid });
            }
        }
        if self.nodes[&id]
            .self_current_bytes
            .checked_add(bytes)
            .is_none()
        {
            return Err(CgroupZswapError::Overflow);
        }

        // Phase 2: atomically charge paired RT-M3 ArenaQuota budgets with rollback.
        let mut charged_arenas: Vec<Arc<dyn ZswapArenaQuota>> = Vec::new();
        for &cid in &chain {
            if let Some(quota) = self.nodes[&cid].arena_quota.clone() {
                if !quota.try_charge(bytes_usize) {
                    for prev in charged_arenas.into_iter().rev() {
                        prev.release(bytes_usize);
                    }
                    if let Some(target) = self.nodes.get_mut(&id) {
                        target.arena_quota_events = target.arena_quota_events.saturating_add(1);
                    }
                    if cid != id
                        && let Some(denier) = self.nodes.get_mut(&cid)
                    {
                        denier.arena_quota_events = denier.arena_quota_events.saturating_add(1);
                    }
                    return Err(CgroupZswapError::ArenaQuotaExceeded { denied_by: cid });
                }
                charged_arenas.push(quota);
            }
        }

        // Phase 3: commit hierarchical memory.zswap.current updates.
        if let Some(target) = self.nodes.get_mut(&id) {
            target.self_current_bytes += bytes;
        }
        for cid in chain {
            if let Some(node) = self.nodes.get_mut(&cid) {
                node.current_bytes += bytes;
                if node.current_bytes > node.peak_bytes {
                    node.peak_bytes = node.current_bytes;
                }
            }
        }
        Ok(())
    }

    /// Refunds `bytes` previously charged directly to `id` and every ancestor.
    pub fn uncharge(&mut self, id: CgroupId, bytes: u64) -> Result<(), CgroupZswapError> {
        let chain = self.ancestor_chain(id)?;
        let bytes_usize = usize::try_from(bytes).map_err(|_| CgroupZswapError::Overflow)?;

        if self.nodes[&id].self_current_bytes < bytes {
            return Err(CgroupZswapError::Underflow);
        }
        for &cid in &chain {
            if self.nodes[&cid].current_bytes < bytes {
                return Err(CgroupZswapError::Underflow);
            }
        }

        if let Some(target) = self.nodes.get_mut(&id) {
            target.self_current_bytes -= bytes;
        }
        for cid in chain {
            if let Some(node) = self.nodes.get_mut(&cid) {
                node.current_bytes -= bytes;
                if let Some(quota) = &node.arena_quota {
                    quota.release(bytes_usize);
                }
            }
        }
        Ok(())
    }

    /// Authorizes a writeback attempt for `id` against the full ancestor chain.
    ///
    /// Fails closed with [`CgroupZswapError::WritebackDisabled`] whenever `id`
    /// or any ancestor has `memory.zswap.writeback == 0`.
    pub fn authorize_writeback(&mut self, id: CgroupId) -> Result<(), CgroupZswapError> {
        if let Some(denier) = self.first_writeback_denier(id)? {
            if let Some(target) = self.nodes.get_mut(&id) {
                target.writeback_denied_events = target.writeback_denied_events.saturating_add(1);
            }
            if denier != id
                && let Some(dnode) = self.nodes.get_mut(&denier)
            {
                dnode.writeback_denied_events = dnode.writeback_denied_events.saturating_add(1);
            }
            return Err(CgroupZswapError::WritebackDisabled { denied_by: denier });
        }
        if let Some(target) = self.nodes.get_mut(&id) {
            target.writeback_allowed_events = target.writeback_allowed_events.saturating_add(1);
        }
        Ok(())
    }

    /// Routes a [`CompressOutcome`] through `id`'s quota and writeback policy.
    ///
    /// - [`CompressOutcome::Compressed(n)`] charges `n` bytes hierarchically.
    /// - [`CompressOutcome::IncompressibleShortCircuit`] bypasses compression
    ///   storage and routes straight to writeback iff every ancestor permits it.
    pub fn charge_or_writeback(
        &mut self,
        id: CgroupId,
        outcome: CompressOutcome,
    ) -> Result<CgroupStoreRoute, CgroupZswapError> {
        match outcome {
            CompressOutcome::Compressed(n) => {
                let bytes = u64::try_from(n).map_err(|_| CgroupZswapError::Overflow)?;
                self.try_charge(id, bytes)?;
                Ok(CgroupStoreRoute::ChargedCompressed(n))
            }
            CompressOutcome::IncompressibleShortCircuit => {
                self.authorize_writeback(id)?;
                Ok(CgroupStoreRoute::RoutedToWriteback)
            }
        }
    }

    /// Returns a snapshot of `id`'s state and counters.
    pub fn stats(&self, id: CgroupId) -> Result<CgroupZswapStats, CgroupZswapError> {
        let node = self.nodes.get(&id).ok_or(CgroupZswapError::NotFound)?;
        let effective_wb = self.effective_writeback_allowed(id)?;
        Ok(CgroupZswapStats {
            self_current_bytes: node.self_current_bytes,
            current_bytes: node.current_bytes,
            max_bytes: node.max_bytes,
            local_writeback_enabled: node.writeback_enabled,
            effective_writeback_enabled: effective_wb,
            peak_bytes: node.peak_bytes,
            limit_events: node.limit_events,
            arena_quota_events: node.arena_quota_events,
            writeback_allowed_events: node.writeback_allowed_events,
            writeback_denied_events: node.writeback_denied_events,
        })
    }

    /// Verifies structural and hierarchical accounting invariants across the tree.
    #[must_use]
    pub fn check_invariants(&self) -> bool {
        let Some(root) = self.nodes.get(&CgroupId::ROOT) else {
            return false;
        };
        if root.parent.is_some() {
            return false;
        }
        for (&id, node) in &self.nodes {
            // Check parent/child symmetry and exact hierarchical byte conservation.
            if let Some(pid) = node.parent {
                let Some(parent) = self.nodes.get(&pid) else {
                    return false;
                };
                if !parent.children.contains(&id) {
                    return false;
                }
            }
            let mut sum_children = 0u64;
            for &cid in &node.children {
                let Some(child) = self.nodes.get(&cid) else {
                    return false;
                };
                if child.parent != Some(id) {
                    return false;
                }
                let Some(next) = sum_children.checked_add(child.current_bytes) else {
                    return false;
                };
                sum_children = next;
            }
            if node.self_current_bytes.checked_add(sum_children) != Some(node.current_bytes) {
                return false;
            }
            // Verify paired arena quota live bytes never exceed its hard cap.
            if let Some(quota) = &node.arena_quota
                && quota.live_bytes() > quota.limit_bytes()
            {
                return false;
            }
            // Verify no cycles reachable from id.
            let mut steps = 0usize;
            let mut cur = node.parent;
            while let Some(pid) = cur {
                steps += 1;
                if steps > self.nodes.len() {
                    return false;
                }
                let Some(pnode) = self.nodes.get(&pid) else {
                    return false;
                };
                cur = pnode.parent;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PAGE_SIZE;
    use crate::codecs::{CodecCapabilities, CodecDispatch, CodecKind};

    #[test]
    fn hierarchical_max_and_sibling_isolation() {
        let mut ctrl = CgroupZswapController::new(CgroupZswapConfig {
            max_bytes: Some(1024),
            writeback_enabled: true,
            arena_quota: None,
        });
        let noisy = ctrl
            .create_cgroup(
                CgroupId::ROOT,
                CgroupZswapConfig {
                    max_bytes: Some(600),
                    writeback_enabled: true,
                    arena_quota: None,
                },
            )
            .expect("noisy");
        let quiet = ctrl
            .create_cgroup(
                CgroupId::ROOT,
                CgroupZswapConfig {
                    max_bytes: Some(600),
                    writeback_enabled: true,
                    arena_quota: None,
                },
            )
            .expect("quiet");

        // Noisy fills up to its own max (600), cannot exceed 600.
        assert_eq!(ctrl.try_charge(noisy, 600), Ok(()));
        assert_eq!(
            ctrl.try_charge(noisy, 1),
            Err(CgroupZswapError::LimitExceeded { denied_by: noisy })
        );
        // Quiet sibling still gets full remaining root headroom (424), cannot starve root.
        assert_eq!(ctrl.try_charge(quiet, 424), Ok(()));
        assert_eq!(
            ctrl.try_charge(quiet, 1),
            Err(CgroupZswapError::LimitExceeded {
                denied_by: CgroupId::ROOT
            })
        );
        assert!(ctrl.check_invariants());
        assert_eq!(
            ctrl.stats(CgroupId::ROOT).expect("root").current_bytes,
            1024
        );
        assert_eq!(ctrl.stats(noisy).expect("noisy").current_bytes, 600);
        assert_eq!(ctrl.stats(quiet).expect("quiet").current_bytes, 424);

        // Noisy releasing memory frees root headroom without touching quiet's balance.
        assert_eq!(ctrl.uncharge(noisy, 200), Ok(()));
        assert_eq!(ctrl.stats(quiet).expect("quiet").current_bytes, 424);
        assert_eq!(ctrl.try_charge(quiet, 176), Ok(()));
        assert_eq!(ctrl.stats(quiet).expect("quiet").current_bytes, 600);
        assert!(ctrl.check_invariants());
    }

    #[test]
    fn writeback_zero_propagates_from_any_ancestor() {
        let mut ctrl = CgroupZswapController::new(CgroupZswapConfig {
            max_bytes: None,
            writeback_enabled: true,
            arena_quota: None,
        });
        let parent = ctrl
            .create_cgroup(
                CgroupId::ROOT,
                CgroupZswapConfig {
                    max_bytes: Some(4096),
                    writeback_enabled: false,
                    arena_quota: None,
                },
            )
            .expect("parent");
        let child = ctrl
            .create_cgroup(
                parent,
                CgroupZswapConfig {
                    max_bytes: Some(4096),
                    writeback_enabled: true, // tries to opt in, blocked by parent!
                    arena_quota: None,
                },
            )
            .expect("child");
        let grandchild = ctrl
            .create_cgroup(
                child,
                CgroupZswapConfig {
                    max_bytes: Some(4096),
                    writeback_enabled: true,
                    arena_quota: None,
                },
            )
            .expect("grandchild");

        assert_eq!(ctrl.effective_writeback_allowed(parent), Ok(false));
        assert_eq!(ctrl.effective_writeback_allowed(child), Ok(false));
        assert_eq!(ctrl.effective_writeback_allowed(grandchild), Ok(false));
        assert_eq!(
            ctrl.authorize_writeback(grandchild),
            Err(CgroupZswapError::WritebackDisabled { denied_by: parent })
        );

        // Short-circuit outcome routes to writeback only when ancestors allow it.
        assert_eq!(
            ctrl.charge_or_writeback(grandchild, CompressOutcome::IncompressibleShortCircuit),
            Err(CgroupZswapError::WritebackDisabled { denied_by: parent })
        );

        // Allowing parent enables grandchild, but disabling root blocks everything again.
        assert_eq!(ctrl.set_writeback(parent, true), Ok(()));
        assert_eq!(
            ctrl.charge_or_writeback(grandchild, CompressOutcome::IncompressibleShortCircuit),
            Ok(CgroupStoreRoute::RoutedToWriteback)
        );
        assert_eq!(ctrl.set_writeback(CgroupId::ROOT, false), Ok(()));
        assert_eq!(
            ctrl.charge_or_writeback(grandchild, CompressOutcome::IncompressibleShortCircuit),
            Err(CgroupZswapError::WritebackDisabled {
                denied_by: CgroupId::ROOT
            })
        );
        assert!(ctrl.check_invariants());
    }

    #[test]
    fn arena_quota_pairing_and_atomic_rollback() {
        let root_arena = Arc::new(PartitionArenaQuota::new(1000));
        let child_arena = Arc::new(PartitionArenaQuota::new(700));
        let mut ctrl = CgroupZswapController::new(CgroupZswapConfig {
            max_bytes: Some(2000),
            writeback_enabled: true,
            arena_quota: Some(root_arena.clone()),
        });
        let child = ctrl
            .create_cgroup(
                CgroupId::ROOT,
                CgroupZswapConfig {
                    max_bytes: Some(2000),
                    writeback_enabled: true,
                    arena_quota: Some(child_arena.clone()),
                },
            )
            .expect("child");

        assert_eq!(ctrl.try_charge(child, 550), Ok(()));
        // Second charge exceeds child_arena (550 + 151 = 701 > 700).
        assert_eq!(
            ctrl.try_charge(child, 151),
            Err(CgroupZswapError::ArenaQuotaExceeded { denied_by: child })
        );
        // Root arena must remain unchanged (atomic rollback / no partial charge).
        assert_eq!(root_arena.live_bytes(), 550);
        assert_eq!(child_arena.live_bytes(), 550);

        // Charge root directly so root has only 50 left (950/1000), while child
        // still has 150 left (550/700). Charging 51 passes child_arena and fails root_arena.
        assert_eq!(ctrl.try_charge(CgroupId::ROOT, 400), Ok(()));
        assert_eq!(
            ctrl.try_charge(child, 51),
            Err(CgroupZswapError::ArenaQuotaExceeded {
                denied_by: CgroupId::ROOT
            })
        );
        // Child arena reservation MUST have been rolled back on root denial!
        assert_eq!(child_arena.live_bytes(), 550);
        assert_eq!(root_arena.live_bytes(), 950);
        assert_eq!(ctrl.uncharge(child, 550), Ok(()));
        assert_eq!(ctrl.uncharge(CgroupId::ROOT, 400), Ok(()));
        assert_eq!(root_arena.live_bytes(), 0);
        assert_eq!(child_arena.live_bytes(), 0);
        assert!(ctrl.check_invariants());
    }

    #[test]
    fn noisy_neighbor_torture_with_short_circuit_routing() {
        let mut ctrl = CgroupZswapController::new(CgroupZswapConfig {
            max_bytes: Some(8 * PAGE_SIZE as u64),
            writeback_enabled: true,
            arena_quota: None,
        });
        let noisy = ctrl
            .create_cgroup(
                CgroupId::ROOT,
                CgroupZswapConfig {
                    max_bytes: Some(2 * PAGE_SIZE as u64),
                    writeback_enabled: false,
                    arena_quota: None,
                },
            )
            .expect("noisy");
        let tenant = ctrl
            .create_cgroup(
                CgroupId::ROOT,
                CgroupZswapConfig {
                    max_bytes: Some(4 * PAGE_SIZE as u64),
                    writeback_enabled: true,
                    arena_quota: None,
                },
            )
            .expect("tenant");

        let codec = CodecDispatch::new(CodecKind::Lz4, CodecCapabilities::default())
            .with_max_ratio_permille(850);
        let len = if cfg!(miri) { 256 } else { PAGE_SIZE };
        let iters = if cfg!(miri) { 16 } else { 100 };
        let mut dst = alloc::vec![0u8; len];

        // Generate pseudo-random incompressible noise.
        let mut x = 0x1234_5678_9ABC_DEF0u64;
        let mut noise = alloc::vec![0u8; len];
        for b in &mut noise {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x >> 16) as u8;
        }
        let zeros = alloc::vec![0x5Au8; len];

        // Noisy neighbor hammers incompressible pages (short-circuit -> writeback denied)
        // and compressed charges (capped at 2 * PAGE_SIZE).
        let noisy_outcome = codec.compress_page(&noise, &mut dst).expect("compress");
        assert_eq!(noisy_outcome, CompressOutcome::IncompressibleShortCircuit);
        for _ in 0..iters {
            assert_eq!(
                ctrl.charge_or_writeback(noisy, noisy_outcome),
                Err(CgroupZswapError::WritebackDisabled { denied_by: noisy })
            );
            let _ = ctrl.try_charge(noisy, 512);
            assert!(ctrl.stats(noisy).expect("noisy").current_bytes <= 2 * PAGE_SIZE as u64);
        }

        // Healthy tenant still compresses and routes short-circuits cleanly.
        let comp_outcome = codec.compress_page(&zeros, &mut dst).expect("compress");
        assert_eq!(
            ctrl.charge_or_writeback(tenant, comp_outcome),
            Ok(CgroupStoreRoute::ChargedCompressed(match comp_outcome {
                CompressOutcome::Compressed(n) => n,
                CompressOutcome::IncompressibleShortCircuit => unreachable!(),
            }))
        );
        let noise_outcome = codec.compress_page(&noise, &mut dst).expect("compress");
        assert_eq!(
            ctrl.charge_or_writeback(tenant, noise_outcome),
            Ok(CgroupStoreRoute::RoutedToWriteback)
        );
        assert!(ctrl.check_invariants());
    }

    #[test]
    fn parse_helpers_and_remove_lifecycle() {
        assert_eq!(parse_zswap_max("max\n"), Ok(None));
        assert_eq!(parse_zswap_max("4096"), Ok(Some(4096)));
        assert_eq!(parse_zswap_max("-1"), Err(CgroupZswapError::InvalidValue));
        assert_eq!(parse_zswap_max(""), Err(CgroupZswapError::InvalidValue));
        assert_eq!(parse_zswap_writeback("0\n"), Ok(false));
        assert_eq!(parse_zswap_writeback("1"), Ok(true));
        assert_eq!(
            parse_zswap_writeback("2"),
            Err(CgroupZswapError::InvalidValue)
        );

        let mut ctrl = CgroupZswapController::default();
        assert_eq!(
            ctrl.remove_cgroup(CgroupId::ROOT),
            Err(CgroupZswapError::CannotRemoveRoot)
        );
        let c = ctrl
            .create_cgroup(CgroupId::ROOT, CgroupZswapConfig::default())
            .expect("child");
        assert_eq!(ctrl.try_charge(c, 64), Ok(()));
        assert_eq!(ctrl.remove_cgroup(c), Err(CgroupZswapError::Busy));
        assert_eq!(ctrl.uncharge(c, 65), Err(CgroupZswapError::Underflow));
        assert_eq!(ctrl.uncharge(c, 64), Ok(()));
        assert_eq!(ctrl.remove_cgroup(c), Ok(()));
        assert_eq!(ctrl.stats(c), Err(CgroupZswapError::NotFound));
        assert!(ctrl.check_invariants());
    }
}
