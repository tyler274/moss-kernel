//! Pure-safe `#![no_std]` nested `sched_ext` sub-scheduler hierarchy,
//! revocable CPU grants, watchdog fail-safe fallback, and hard-RT / safety-core
//! isolation (`DAB-468` / `M7.12e`).
//!
//! Unconditional invariants enforced by this module:
//! 1. `sched_ext` is **never** allowed to attach or dispatch on
//!    [`CoreClass::SafetyIsolated`] cores (`AMC 20-193`), returning
//!    [`ScxError::ForbiddenOnSafetyCore`] on attach and failing back to
//!    [`SchedClass::Eevdf`] if encountered during dispatch.
//! 2. Any runnable hard-RT class ([`SchedClass::Arinc653`],
//!    [`SchedClass::SchedDeadline`], [`SchedClass::SchedFifo`]) strictly
//!    preempts [`SchedClass::SchedExt`] and [`SchedClass::Eevdf`].
//! 3. Child [`ScxGrant`]s in a nested cgroup hierarchy cannot exceed their
//!    parent's CPU quota or core mask, and active sibling quotas never sum
//!    above their parent's quota.
//! 4. Once an [`ScxWatchdog`] trips due to timeout, stall threshold, error
//!    threshold, or invalid dispatch, dispatch unconditionally returns
//!    [`SchedClass::Eevdf`] (when no hard-RT task is runnable) until an
//!    explicit [`ScxWatchdog::reset`].

use core::cmp::Ordering;

/// Maximum CPU share quota in parts-per-million (`100%` of one logical share).
pub const SCX_MAX_QUOTA_PPM: u32 = 1_000_000;
/// Maximum number of nodes tracked by [`ScxHierarchy`].
pub const MAX_SCX_NODES: usize = 16;
/// Maximum nesting depth of a cgroup `sched_ext` sub-scheduler hierarchy.
pub const MAX_SCX_DEPTH: u8 = 8;

/// Hardware isolation classification for a CPU core (`AMC 20-193`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreClass {
    /// General-purpose core where `sched_ext` may be attached under a grant.
    GeneralPurpose,
    /// Safety-isolated core where `sched_ext` is unconditionally forbidden.
    SafetyIsolated,
}

/// Scheduler class precedence hierarchy, ordered from highest to lowest:
/// `Arinc653 > SchedDeadline > SchedFifo > SchedExt > Eevdf`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchedClass {
    /// `ARINC 653` / `INTEGRITY` time-partitioned critical scheduler.
    Arinc653,
    /// POSIX / Linux `SCHED_DEADLINE` (EDF/CBS) hard real-time class.
    SchedDeadline,
    /// POSIX / Linux `SCHED_FIFO` fixed-priority real-time class.
    SchedFifo,
    /// Extensible BPF scheduler (`sched_ext`) confined to non-safety cores.
    SchedExt,
    /// Kernel default fair scheduler (`EEVDF`), also the watchdog fallback.
    Eevdf,
}

impl SchedClass {
    /// Returns the strict numeric priority rank (higher value preempts lower).
    #[inline]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Eevdf => 0,
            Self::SchedExt => 1,
            Self::SchedFifo => 2,
            Self::SchedDeadline => 3,
            Self::Arinc653 => 4,
        }
    }

    /// Returns `true` for hard real-time classes that unconditionally preempt
    /// `sched_ext` and `EEVDF`.
    #[inline]
    pub const fn is_hard_rt(self) -> bool {
        matches!(self, Self::Arinc653 | Self::SchedDeadline | Self::SchedFifo)
    }

    /// Returns `true` if `self` strictly preempts `other`.
    #[inline]
    pub const fn preempts(self, other: Self) -> bool {
        self.rank() > other.rank()
    }
}

impl PartialOrd for SchedClass {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SchedClass {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.rank().cmp(&other.rank())
    }
}

/// Errors returned by `sched_ext` grant, hierarchy, attach, and watchdog checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScxError {
    /// Attempted to attach, grant, or dispatch `sched_ext` on a safety-isolated core.
    ForbiddenOnSafetyCore,
    /// Grant parameters are invalid (`cpu_quota_ppm == 0`, `> SCX_MAX_QUOTA_PPM`, or empty mask).
    InvalidGrant,
    /// Child grant exceeds its parent's quota, sibling budget, or core mask.
    GrantExceedsParent,
    /// Grant or an ancestor grant has been revoked.
    GrantRevoked,
    /// Referenced hierarchy node does not exist.
    NodeNotFound,
    /// Duplicate node identifier in hierarchy.
    DuplicateNodeId,
    /// Fixed node capacity (`MAX_SCX_NODES`) reached.
    CapacityExceeded,
    /// Nesting depth (`MAX_SCX_DEPTH`) exceeded.
    DepthExceeded,
    /// Invalid watchdog configuration (`timeout_ns == 0`).
    InvalidWatchdog,
    /// Watchdog is tripped and requires explicit reset/re-attach.
    WatchdogTripped,
    /// Invalid dispatch request or out-of-range core identifier (`>= 64`).
    CoreNotAllowed,
}

/// Reason why dispatch fell back from `sched_ext` to [`SchedClass::Eevdf`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScxFallbackReason {
    /// Watchdog timer expired without a heartbeat kick.
    Timeout,
    /// Consecutive/accumulated stall count reached the configured limit.
    Stall,
    /// Sub-scheduler error count reached the configured limit.
    ErrorLimit,
    /// Sub-scheduler attempted an invalid dispatch decision.
    InvalidDispatch,
    /// Dispatch targeted a safety-isolated core.
    SafetyCoreViolation,
    /// The node's grant or an ancestor grant was revoked or absent.
    GrantRevoked,
}

/// Snapshot of which scheduler classes currently have a runnable task.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RunnableClasses {
    /// Runnable `ARINC 653` partition task.
    pub arinc653: bool,
    /// Runnable `SCHED_DEADLINE` task.
    pub sched_deadline: bool,
    /// Runnable `SCHED_FIFO` task.
    pub sched_fifo: bool,
    /// Runnable `sched_ext` task.
    pub sched_ext: bool,
    /// Runnable `EEVDF` task.
    pub eevdf: bool,
}

impl RunnableClasses {
    /// Returns the highest-priority runnable hard-RT class, if any.
    #[inline]
    pub const fn highest_hard_rt(self) -> Option<SchedClass> {
        if self.arinc653 {
            Some(SchedClass::Arinc653)
        } else if self.sched_deadline {
            Some(SchedClass::SchedDeadline)
        } else if self.sched_fifo {
            Some(SchedClass::SchedFifo)
        } else {
            None
        }
    }
}

/// Result of a single scheduler class selection decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScxDispatchDecision {
    /// Selected scheduler class to run on the target core.
    pub selected: SchedClass,
    /// Populated when `sched_ext` was bypassed or forced back to `EEVDF`.
    pub fallback_reason: Option<ScxFallbackReason>,
}

/// Revocable CPU grant bounding a `sched_ext` node's share and core affinity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScxGrant {
    /// Unique identifier for this grant.
    pub grant_id: u64,
    /// Maximum CPU share in parts-per-million (`1..=SCX_MAX_QUOTA_PPM`).
    pub cpu_quota_ppm: u32,
    /// Bitmask of general-purpose logical cores (`0..64`) permitted for dispatch.
    pub core_mask: u64,
    /// Whether this grant has been explicitly revoked.
    pub revoked: bool,
    /// Monotonic generation bumped whenever the grant is revoked.
    pub generation: u32,
}

impl ScxGrant {
    /// Constructs a new active grant after validating quota, non-empty mask, and
    /// exclusion of all bits in `safety_core_mask`.
    pub const fn new(
        grant_id: u64,
        cpu_quota_ppm: u32,
        core_mask: u64,
        safety_core_mask: u64,
    ) -> Result<Self, ScxError> {
        if cpu_quota_ppm == 0 || cpu_quota_ppm > SCX_MAX_QUOTA_PPM || core_mask == 0 {
            return Err(ScxError::InvalidGrant);
        }
        if (core_mask & safety_core_mask) != 0 {
            return Err(ScxError::ForbiddenOnSafetyCore);
        }
        Ok(Self {
            grant_id,
            cpu_quota_ppm,
            core_mask,
            revoked: false,
            generation: 1,
        })
    }

    /// Derives a child grant strictly bounded by `self` and disjoint from
    /// `safety_core_mask`.
    pub const fn derive_child(
        &self,
        child_grant_id: u64,
        requested_quota_ppm: u32,
        requested_core_mask: u64,
        safety_core_mask: u64,
    ) -> Result<Self, ScxError> {
        if self.revoked {
            return Err(ScxError::GrantRevoked);
        }
        if requested_quota_ppm == 0
            || requested_quota_ppm > SCX_MAX_QUOTA_PPM
            || requested_core_mask == 0
        {
            return Err(ScxError::InvalidGrant);
        }
        if (requested_core_mask & safety_core_mask) != 0 {
            return Err(ScxError::ForbiddenOnSafetyCore);
        }
        if requested_quota_ppm > self.cpu_quota_ppm || (requested_core_mask & !self.core_mask) != 0
        {
            return Err(ScxError::GrantExceedsParent);
        }
        Ok(Self {
            grant_id: child_grant_id,
            cpu_quota_ppm: requested_quota_ppm,
            core_mask: requested_core_mask,
            revoked: false,
            generation: 1,
        })
    }

    /// Marks this grant as revoked and advances its generation.
    #[inline]
    pub fn revoke(&mut self) {
        self.revoked = true;
        self.generation = self.generation.saturating_add(1);
    }

    /// Returns `true` if `self` is active and permits `core_id`.
    #[inline]
    pub const fn allows_core(&self, core_id: u8, safety_core_mask: u64) -> bool {
        if self.revoked || core_id >= 64 {
            return false;
        }
        let bit = 1u64 << core_id;
        (safety_core_mask & bit) == 0 && (self.core_mask & bit) != 0
    }

    /// Returns `true` if `self` is active and strictly bounded by active `parent`.
    #[inline]
    pub const fn is_bounded_by(&self, parent: &Self, safety_core_mask: u64) -> bool {
        !self.revoked
            && !parent.revoked
            && self.cpu_quota_ppm > 0
            && self.cpu_quota_ppm <= parent.cpu_quota_ppm
            && self.core_mask != 0
            && (self.core_mask & !parent.core_mask) == 0
            && (self.core_mask & safety_core_mask) == 0
    }
}

/// Fail-safe watchdog enforcing automatic fallback to [`SchedClass::Eevdf`] on
/// timeout, stall, error limit, or invalid dispatch.
///
/// Once tripped, the watchdog stays latched until [`Self::reset`] is called.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScxWatchdog {
    timeout_ns: u64,
    last_kick_ns: u64,
    max_errors: u32,
    error_count: u32,
    max_stalls: u32,
    stall_count: u32,
    invalid_dispatch_count: u32,
    tripped: bool,
    trip_reason: Option<ScxFallbackReason>,
}

impl ScxWatchdog {
    /// Creates an armed watchdog. Rejects `timeout_ns == 0`.
    pub const fn new(
        timeout_ns: u64,
        max_errors: u32,
        max_stalls: u32,
        now_ns: u64,
    ) -> Result<Self, ScxError> {
        if timeout_ns == 0 {
            return Err(ScxError::InvalidWatchdog);
        }
        Ok(Self {
            timeout_ns,
            last_kick_ns: now_ns,
            max_errors,
            error_count: 0,
            max_stalls,
            stall_count: 0,
            invalid_dispatch_count: 0,
            tripped: false,
            trip_reason: None,
        })
    }

    /// Returns the configured timeout in nanoseconds.
    #[inline]
    pub const fn timeout_ns(&self) -> u64 {
        self.timeout_ns
    }

    /// Returns the accumulated sub-scheduler error count.
    #[inline]
    pub const fn error_count(&self) -> u32 {
        self.error_count
    }

    /// Returns the accumulated stall count.
    #[inline]
    pub const fn stall_count(&self) -> u32 {
        self.stall_count
    }

    /// Returns the count of invalid dispatch attempts.
    #[inline]
    pub const fn invalid_dispatch_count(&self) -> u32 {
        self.invalid_dispatch_count
    }

    /// Returns the latched fallback reason if the watchdog has tripped.
    #[inline]
    pub const fn trip_reason(&self) -> Option<ScxFallbackReason> {
        self.trip_reason
    }

    /// Pure read-only check whether the watchdog is already tripped or expired
    /// at `now_ns`.
    #[inline]
    pub const fn is_tripped(&self, now_ns: u64) -> bool {
        self.tripped || now_ns.saturating_sub(self.last_kick_ns) >= self.timeout_ns
    }

    /// Latches the watchdog into the tripped state with `reason` (preserving the
    /// first recorded reason).
    #[inline]
    pub fn trip(&mut self, reason: ScxFallbackReason) {
        self.tripped = true;
        if self.trip_reason.is_none() {
            self.trip_reason = Some(reason);
        }
    }

    /// Checks timeout expiry at `now_ns`, latching [`ScxFallbackReason::Timeout`]
    /// if expired. Returns `true` if tripped.
    #[inline]
    pub fn check(&mut self, now_ns: u64) -> bool {
        if !self.tripped && now_ns.saturating_sub(self.last_kick_ns) >= self.timeout_ns {
            self.trip(ScxFallbackReason::Timeout);
        }
        self.tripped
    }

    /// Refreshes the watchdog heartbeat at `now_ns`. Fails closed if already
    /// tripped or already expired.
    pub fn kick(&mut self, now_ns: u64) -> Result<(), ScxError> {
        if self.check(now_ns) {
            return Err(ScxError::WatchdogTripped);
        }
        if now_ns > self.last_kick_ns {
            self.last_kick_ns = now_ns;
        }
        Ok(())
    }

    /// Accounts a sub-scheduler error, tripping the watchdog once
    /// `error_count >= max_errors`.
    pub fn record_error(&mut self) -> bool {
        self.error_count = self.error_count.saturating_add(1);
        if self.error_count >= self.max_errors {
            self.trip(ScxFallbackReason::ErrorLimit);
        }
        self.tripped
    }

    /// Accounts a dispatch stall, tripping the watchdog once
    /// `stall_count >= max_stalls`.
    pub fn record_stall(&mut self) -> bool {
        self.stall_count = self.stall_count.saturating_add(1);
        if self.stall_count >= self.max_stalls {
            self.trip(ScxFallbackReason::Stall);
        }
        self.tripped
    }

    /// Accounts an invalid dispatch and immediately trips the watchdog.
    pub fn record_invalid_dispatch(&mut self) -> bool {
        self.invalid_dispatch_count = self.invalid_dispatch_count.saturating_add(1);
        self.trip(ScxFallbackReason::InvalidDispatch);
        true
    }

    /// Explicitly resets the watchdog and clears all counters (used on explicit
    /// sub-scheduler re-attach).
    pub fn reset(&mut self, now_ns: u64) {
        self.last_kick_ns = now_ns;
        self.error_count = 0;
        self.stall_count = 0;
        self.invalid_dispatch_count = 0;
        self.tripped = false;
        self.trip_reason = None;
    }
}

/// Validates attaching a `sched_ext` sub-scheduler with `grant` to `core_id`.
pub const fn validate_attach(
    core_class: CoreClass,
    core_id: u8,
    grant: &ScxGrant,
    safety_core_mask: u64,
) -> Result<(), ScxError> {
    if matches!(core_class, CoreClass::SafetyIsolated) {
        return Err(ScxError::ForbiddenOnSafetyCore);
    }
    if core_id >= 64 {
        return Err(ScxError::CoreNotAllowed);
    }
    let bit = 1u64 << core_id;
    if (safety_core_mask & bit) != 0 || (grant.core_mask & safety_core_mask) != 0 {
        return Err(ScxError::ForbiddenOnSafetyCore);
    }
    if grant.revoked {
        return Err(ScxError::GrantRevoked);
    }
    if grant.cpu_quota_ppm == 0 || grant.cpu_quota_ppm > SCX_MAX_QUOTA_PPM || grant.core_mask == 0 {
        return Err(ScxError::InvalidGrant);
    }
    if (grant.core_mask & bit) == 0 {
        return Err(ScxError::CoreNotAllowed);
    }
    Ok(())
}

/// Selects the next scheduler class to execute, enforcing:
/// 1. Hard-RT classes always preempt `sched_ext` and `EEVDF`.
/// 2. [`CoreClass::SafetyIsolated`] never executes `sched_ext`.
/// 3. Tripped or expired watchdogs unconditionally force [`SchedClass::Eevdf`]
///    until explicit reset.
pub fn select_next_class(
    core_class: CoreClass,
    runnable: RunnableClasses,
    scx_attached: bool,
    grant_active: bool,
    watchdog: &mut ScxWatchdog,
    now_ns: u64,
) -> ScxDispatchDecision {
    if let Some(rt) = runnable.highest_hard_rt() {
        return ScxDispatchDecision {
            selected: rt,
            fallback_reason: None,
        };
    }

    if core_class == CoreClass::SafetyIsolated {
        return ScxDispatchDecision {
            selected: SchedClass::Eevdf,
            fallback_reason: if scx_attached {
                Some(ScxFallbackReason::SafetyCoreViolation)
            } else {
                None
            },
        };
    }

    if watchdog.check(now_ns) {
        return ScxDispatchDecision {
            selected: SchedClass::Eevdf,
            fallback_reason: watchdog.trip_reason(),
        };
    }

    if scx_attached {
        if !grant_active {
            return ScxDispatchDecision {
                selected: SchedClass::Eevdf,
                fallback_reason: Some(ScxFallbackReason::GrantRevoked),
            };
        }
        if runnable.sched_ext {
            return ScxDispatchDecision {
                selected: SchedClass::SchedExt,
                fallback_reason: None,
            };
        }
    }

    ScxDispatchDecision {
        selected: SchedClass::Eevdf,
        fallback_reason: None,
    }
}

/// One node in a nested cgroup `sched_ext` sub-scheduler hierarchy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScxNode {
    /// Unique identifier for this cgroup sub-scheduler node.
    pub id: u32,
    /// Optional parent node identifier (`None` for a root node).
    pub parent_id: Option<u32>,
    /// Nesting depth (`0` for root, strictly `< MAX_SCX_DEPTH`).
    pub depth: u8,
    /// Revocable CPU grant assigned to this node.
    pub grant: ScxGrant,
    /// Watchdog guarding this node against timeout, stall, and error runaway.
    pub watchdog: ScxWatchdog,
}

/// Fixed-capacity nested cgroup `sched_ext` hierarchy with revocable grants,
/// sibling quota conservation, and automatic `EEVDF` fail-safe fallback.
#[derive(Clone, Debug)]
pub struct ScxHierarchy {
    safety_core_mask: u64,
    nodes: [Option<ScxNode>; MAX_SCX_NODES],
}

impl ScxHierarchy {
    /// Creates an empty hierarchy protecting every core bit in `safety_core_mask`.
    pub const fn new(safety_core_mask: u64) -> Self {
        Self {
            safety_core_mask,
            nodes: [None; MAX_SCX_NODES],
        }
    }

    /// Returns the bitmask of `AMC 20-193` safety-isolated cores.
    #[inline]
    pub const fn safety_core_mask(&self) -> u64 {
        self.safety_core_mask
    }

    /// Returns a reference to the node with identifier `id`, if present.
    pub fn get_node(&self, id: u32) -> Option<&ScxNode> {
        let idx = self.find_index(id)?;
        self.nodes[idx].as_ref()
    }

    fn find_index(&self, id: u32) -> Option<usize> {
        let mut i = 0;
        while i < MAX_SCX_NODES {
            if let Some(node) = &self.nodes[i]
                && node.id == id
            {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    fn find_free_slot(&self) -> Option<usize> {
        let mut i = 0;
        while i < MAX_SCX_NODES {
            if self.nodes[i].is_none() {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Sums the CPU quota (in ppm) of all currently active (non-revoked) direct
    /// children of `parent_id`.
    pub fn active_children_quota_ppm(&self, parent_id: u32) -> u64 {
        let mut total = 0u64;
        let mut i = 0;
        while i < MAX_SCX_NODES {
            if let Some(node) = &self.nodes[i]
                && node.parent_id == Some(parent_id)
                && !node.grant.revoked
            {
                total = total.saturating_add(node.grant.cpu_quota_ppm as u64);
            }
            i += 1;
        }
        total
    }

    /// Attaches a root `sched_ext` node whose grant is disjoint from safety cores.
    pub fn attach_root(
        &mut self,
        id: u32,
        grant: ScxGrant,
        watchdog: ScxWatchdog,
    ) -> Result<usize, ScxError> {
        if self.find_index(id).is_some() {
            return Err(ScxError::DuplicateNodeId);
        }
        if grant.revoked {
            return Err(ScxError::GrantRevoked);
        }
        if grant.cpu_quota_ppm == 0
            || grant.cpu_quota_ppm > SCX_MAX_QUOTA_PPM
            || grant.core_mask == 0
        {
            return Err(ScxError::InvalidGrant);
        }
        if (grant.core_mask & self.safety_core_mask) != 0 {
            return Err(ScxError::ForbiddenOnSafetyCore);
        }
        let slot = self.find_free_slot().ok_or(ScxError::CapacityExceeded)?;
        self.nodes[slot] = Some(ScxNode {
            id,
            parent_id: None,
            depth: 0,
            grant,
            watchdog,
        });
        Ok(slot)
    }

    /// Attaches a child `sched_ext` node under `parent_id`, enforcing:
    /// - active, non-revoked parent within `MAX_SCX_DEPTH`,
    /// - child grant bounded by parent quota and core mask,
    /// - sum of active sibling quotas `<= parent.grant.cpu_quota_ppm`,
    /// - complete exclusion of `safety_core_mask`.
    pub fn attach_child(
        &mut self,
        parent_id: u32,
        id: u32,
        child_grant: ScxGrant,
        watchdog: ScxWatchdog,
    ) -> Result<usize, ScxError> {
        if self.find_index(id).is_some() {
            return Err(ScxError::DuplicateNodeId);
        }
        let parent_idx = self.find_index(parent_id).ok_or(ScxError::NodeNotFound)?;
        let parent = self.nodes[parent_idx].ok_or(ScxError::NodeNotFound)?;
        if parent.grant.revoked {
            return Err(ScxError::GrantRevoked);
        }
        let next_depth = parent.depth.saturating_add(1);
        if next_depth >= MAX_SCX_DEPTH {
            return Err(ScxError::DepthExceeded);
        }
        if child_grant.revoked {
            return Err(ScxError::GrantRevoked);
        }
        if child_grant.cpu_quota_ppm == 0
            || child_grant.cpu_quota_ppm > SCX_MAX_QUOTA_PPM
            || child_grant.core_mask == 0
        {
            return Err(ScxError::InvalidGrant);
        }
        if (child_grant.core_mask & self.safety_core_mask) != 0 {
            return Err(ScxError::ForbiddenOnSafetyCore);
        }
        if !child_grant.is_bounded_by(&parent.grant, self.safety_core_mask) {
            return Err(ScxError::GrantExceedsParent);
        }
        let used = self.active_children_quota_ppm(parent_id);
        let new_total = used
            .checked_add(child_grant.cpu_quota_ppm as u64)
            .ok_or(ScxError::GrantExceedsParent)?;
        if new_total > parent.grant.cpu_quota_ppm as u64 {
            return Err(ScxError::GrantExceedsParent);
        }
        let slot = self.find_free_slot().ok_or(ScxError::CapacityExceeded)?;
        self.nodes[slot] = Some(ScxNode {
            id,
            parent_id: Some(parent_id),
            depth: next_depth,
            grant: child_grant,
            watchdog,
        });
        Ok(slot)
    }

    /// Revokes `id` and cascades revocation to every descendant in the subtree.
    pub fn revoke_subtree(&mut self, id: u32) -> Result<(), ScxError> {
        let root_idx = self.find_index(id).ok_or(ScxError::NodeNotFound)?;
        if let Some(node) = self.nodes[root_idx].as_mut() {
            node.grant.revoke();
        }
        // Iterative fixed-point propagation bounded by MAX_SCX_NODES (zero recursion/alloc).
        let mut changed = true;
        let mut pass = 0usize;
        while changed && pass < MAX_SCX_NODES {
            changed = false;
            let mut i = 0;
            while i < MAX_SCX_NODES {
                let maybe_parent = match &self.nodes[i] {
                    Some(node) if !node.grant.revoked => node.parent_id,
                    _ => None,
                };
                if let Some(pid) = maybe_parent
                    && let Some(pidx) = self.find_index(pid)
                    && let Some(parent) = &self.nodes[pidx]
                    && parent.grant.revoked
                    && let Some(child) = self.nodes[i].as_mut()
                {
                    child.grant.revoke();
                    changed = true;
                }
                i += 1;
            }
            pass += 1;
        }
        Ok(())
    }

    /// Checks whether `id` and every ancestor in its chain are active, not
    /// revoked, allowed on `core_id`, and have non-tripped watchdogs at `now_ns`.
    pub fn is_node_effective(&self, id: u32, core_id: u8, now_ns: u64) -> bool {
        if core_id >= 64 || (self.safety_core_mask & (1u64 << core_id)) != 0 {
            return false;
        }
        let mut cur_id = Some(id);
        let mut hops = 0u8;
        while let Some(nid) = cur_id {
            if hops >= MAX_SCX_DEPTH {
                return false;
            }
            let Some(idx) = self.find_index(nid) else {
                return false;
            };
            let Some(node) = &self.nodes[idx] else {
                return false;
            };
            if !node.grant.allows_core(core_id, self.safety_core_mask)
                || node.watchdog.is_tripped(now_ns)
            {
                return false;
            }
            cur_id = node.parent_id;
            hops += 1;
        }
        true
    }

    /// Performs a dispatch decision for `node_id` on `core_id`, enforcing
    /// safety-core exclusion, hard-RT preemption, ancestor grant revocation,
    /// and ancestor/self watchdog fallback to [`SchedClass::Eevdf`].
    pub fn dispatch(
        &mut self,
        node_id: u32,
        core_id: u8,
        core_class: CoreClass,
        runnable: RunnableClasses,
        now_ns: u64,
    ) -> ScxDispatchDecision {
        if let Some(rt) = runnable.highest_hard_rt() {
            return ScxDispatchDecision {
                selected: rt,
                fallback_reason: None,
            };
        }

        if core_class == CoreClass::SafetyIsolated
            || core_id >= 64
            || (self.safety_core_mask & (1u64 << core_id)) != 0
        {
            return ScxDispatchDecision {
                selected: SchedClass::Eevdf,
                fallback_reason: Some(ScxFallbackReason::SafetyCoreViolation),
            };
        }

        let Some(start_idx) = self.find_index(node_id) else {
            return ScxDispatchDecision {
                selected: SchedClass::Eevdf,
                fallback_reason: Some(ScxFallbackReason::GrantRevoked),
            };
        };

        // Walk up to root checking watchdogs and grant/core eligibility.
        let mut cur_idx = Some(start_idx);
        let mut hops = 0u8;
        while let Some(idx) = cur_idx {
            if hops >= MAX_SCX_DEPTH {
                return ScxDispatchDecision {
                    selected: SchedClass::Eevdf,
                    fallback_reason: Some(ScxFallbackReason::InvalidDispatch),
                };
            }
            let Some(node) = self.nodes[idx].as_mut() else {
                return ScxDispatchDecision {
                    selected: SchedClass::Eevdf,
                    fallback_reason: Some(ScxFallbackReason::GrantRevoked),
                };
            };
            if node.watchdog.check(now_ns) {
                return ScxDispatchDecision {
                    selected: SchedClass::Eevdf,
                    fallback_reason: node.watchdog.trip_reason(),
                };
            }
            if !node.grant.allows_core(core_id, self.safety_core_mask) {
                return ScxDispatchDecision {
                    selected: SchedClass::Eevdf,
                    fallback_reason: Some(ScxFallbackReason::GrantRevoked),
                };
            }
            let parent_id = node.parent_id;
            cur_idx = match parent_id {
                Some(pid) => self.find_index(pid),
                None => None,
            };
            if parent_id.is_some() && cur_idx.is_none() {
                return ScxDispatchDecision {
                    selected: SchedClass::Eevdf,
                    fallback_reason: Some(ScxFallbackReason::GrantRevoked),
                };
            }
            hops += 1;
        }

        if runnable.sched_ext {
            ScxDispatchDecision {
                selected: SchedClass::SchedExt,
                fallback_reason: None,
            }
        } else {
            ScxDispatchDecision {
                selected: SchedClass::Eevdf,
                fallback_reason: None,
            }
        }
    }

    /// Records a sub-scheduler error on `node_id`.
    pub fn record_error(&mut self, node_id: u32) -> Result<bool, ScxError> {
        let idx = self.find_index(node_id).ok_or(ScxError::NodeNotFound)?;
        let node = self.nodes[idx].as_mut().ok_or(ScxError::NodeNotFound)?;
        Ok(node.watchdog.record_error())
    }

    /// Records a dispatch stall on `node_id`.
    pub fn record_stall(&mut self, node_id: u32) -> Result<bool, ScxError> {
        let idx = self.find_index(node_id).ok_or(ScxError::NodeNotFound)?;
        let node = self.nodes[idx].as_mut().ok_or(ScxError::NodeNotFound)?;
        Ok(node.watchdog.record_stall())
    }

    /// Records an invalid dispatch on `node_id`, immediately tripping its watchdog.
    pub fn record_invalid_dispatch(&mut self, node_id: u32) -> Result<bool, ScxError> {
        let idx = self.find_index(node_id).ok_or(ScxError::NodeNotFound)?;
        let node = self.nodes[idx].as_mut().ok_or(ScxError::NodeNotFound)?;
        Ok(node.watchdog.record_invalid_dispatch())
    }

    /// Explicitly resets the watchdog on `node_id` for re-attach.
    pub fn reset_watchdog(&mut self, node_id: u32, now_ns: u64) -> Result<(), ScxError> {
        let idx = self.find_index(node_id).ok_or(ScxError::NodeNotFound)?;
        let node = self.nodes[idx].as_mut().ok_or(ScxError::NodeNotFound)?;
        node.watchdog.reset(now_ns);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sched_class_strict_precedence_and_hard_rt_classification() {
        assert!(SchedClass::Arinc653 > SchedClass::SchedDeadline);
        assert!(SchedClass::SchedDeadline > SchedClass::SchedFifo);
        assert!(SchedClass::SchedFifo > SchedClass::SchedExt);
        assert!(SchedClass::SchedExt > SchedClass::Eevdf);

        assert!(SchedClass::Arinc653.is_hard_rt());
        assert!(SchedClass::SchedDeadline.is_hard_rt());
        assert!(SchedClass::SchedFifo.is_hard_rt());
        assert!(!SchedClass::SchedExt.is_hard_rt());
        assert!(!SchedClass::Eevdf.is_hard_rt());

        assert!(SchedClass::SchedFifo.preempts(SchedClass::SchedExt));
        assert!(!SchedClass::SchedExt.preempts(SchedClass::SchedFifo));
        assert!(SchedClass::SchedExt.preempts(SchedClass::Eevdf));
    }

    #[test]
    fn safety_core_unconditionally_rejects_sched_ext() {
        let safety_mask = 0b0011u64; // cores 0 and 1 isolated
        let gp_grant = ScxGrant::new(1, 500_000, 0b1100, safety_mask).unwrap();

        assert_eq!(
            ScxGrant::new(2, 500_000, 0b0110, safety_mask),
            Err(ScxError::ForbiddenOnSafetyCore)
        );
        assert_eq!(
            validate_attach(CoreClass::SafetyIsolated, 2, &gp_grant, safety_mask),
            Err(ScxError::ForbiddenOnSafetyCore)
        );
        assert_eq!(
            validate_attach(CoreClass::GeneralPurpose, 1, &gp_grant, safety_mask),
            Err(ScxError::ForbiddenOnSafetyCore)
        );
        assert_eq!(
            validate_attach(CoreClass::GeneralPurpose, 2, &gp_grant, safety_mask),
            Ok(())
        );
        assert_eq!(
            validate_attach(CoreClass::GeneralPurpose, 64, &gp_grant, safety_mask),
            Err(ScxError::CoreNotAllowed)
        );

        let mut wd = ScxWatchdog::new(1000, 2, 2, 0).unwrap();
        let d = select_next_class(
            CoreClass::SafetyIsolated,
            RunnableClasses {
                sched_ext: true,
                ..RunnableClasses::default()
            },
            true,
            true,
            &mut wd,
            10,
        );
        assert_eq!(d.selected, SchedClass::Eevdf);
        assert_eq!(
            d.fallback_reason,
            Some(ScxFallbackReason::SafetyCoreViolation)
        );
    }

    #[test]
    fn hard_rt_always_preempts_sched_ext() {
        let mut wd = ScxWatchdog::new(1000, 2, 2, 0).unwrap();
        for (rt, expected) in [
            (
                RunnableClasses {
                    arinc653: true,
                    sched_deadline: true,
                    sched_fifo: true,
                    sched_ext: true,
                    eevdf: true,
                },
                SchedClass::Arinc653,
            ),
            (
                RunnableClasses {
                    sched_deadline: true,
                    sched_fifo: true,
                    sched_ext: true,
                    eevdf: true,
                    ..RunnableClasses::default()
                },
                SchedClass::SchedDeadline,
            ),
            (
                RunnableClasses {
                    sched_fifo: true,
                    sched_ext: true,
                    eevdf: true,
                    ..RunnableClasses::default()
                },
                SchedClass::SchedFifo,
            ),
        ] {
            let d = select_next_class(CoreClass::GeneralPurpose, rt, true, true, &mut wd, 10);
            assert_eq!(d.selected, expected);
            assert_eq!(d.fallback_reason, None);
        }
    }

    #[test]
    fn nested_grants_enforce_parent_bound_siblings_and_cascading_revoke() {
        let safety_mask = 0b0001u64; // core 0 safety isolated
        let mut h = ScxHierarchy::new(safety_mask);
        let wd = ScxWatchdog::new(5000, 3, 2, 0).unwrap();

        let root = ScxGrant::new(10, 600_000, 0b1110, safety_mask).unwrap();
        h.attach_root(1, root, wd).unwrap();

        // Child exceeding parent quota or core mask fails closed.
        let too_wide = ScxGrant::new(11, 200_000, 0b1_1110, safety_mask).unwrap();
        assert_eq!(
            h.attach_child(1, 2, too_wide, wd),
            Err(ScxError::GrantExceedsParent)
        );
        let too_big = ScxGrant::new(12, 700_000, 0b0110, safety_mask).unwrap();
        assert_eq!(
            h.attach_child(1, 2, too_big, wd),
            Err(ScxError::GrantExceedsParent)
        );

        let c1 = root.derive_child(13, 350_000, 0b0110, safety_mask).unwrap();
        h.attach_child(1, 2, c1, wd).unwrap();

        // Sibling summing above parent quota (350k + 300k > 600k) fails closed.
        let c2_over = root.derive_child(14, 300_000, 0b1000, safety_mask).unwrap();
        assert_eq!(
            h.attach_child(1, 3, c2_over, wd),
            Err(ScxError::GrantExceedsParent)
        );

        // Exact fit succeeds.
        let c2 = root.derive_child(15, 250_000, 0b1000, safety_mask).unwrap();
        h.attach_child(1, 3, c2, wd).unwrap();
        assert_eq!(h.active_children_quota_ppm(1), 600_000);

        // Grandchild under c1.
        let gc = c1.derive_child(16, 150_000, 0b0010, safety_mask).unwrap();
        h.attach_child(2, 4, gc, wd).unwrap();

        let only_scx = RunnableClasses {
            sched_ext: true,
            ..RunnableClasses::default()
        };
        assert_eq!(
            h.dispatch(4, 1, CoreClass::GeneralPurpose, only_scx, 100)
                .selected,
            SchedClass::SchedExt
        );
        // Core 0 is safety isolated even though it is not in gc's mask.
        let d_safety = h.dispatch(4, 0, CoreClass::GeneralPurpose, only_scx, 100);
        assert_eq!(d_safety.selected, SchedClass::Eevdf);
        assert_eq!(
            d_safety.fallback_reason,
            Some(ScxFallbackReason::SafetyCoreViolation)
        );

        // Revoking node 2 cascades to grandchild 4 while leaving sibling 3 active.
        h.revoke_subtree(2).unwrap();
        assert!(h.get_node(2).unwrap().grant.revoked);
        assert!(h.get_node(4).unwrap().grant.revoked);
        assert!(!h.get_node(3).unwrap().grant.revoked);
        assert!(!h.is_node_effective(4, 1, 100));
        assert!(h.is_node_effective(3, 3, 100));

        let d_revoked = h.dispatch(4, 1, CoreClass::GeneralPurpose, only_scx, 100);
        assert_eq!(d_revoked.selected, SchedClass::Eevdf);
        assert_eq!(
            d_revoked.fallback_reason,
            Some(ScxFallbackReason::GrantRevoked)
        );
    }

    #[test]
    fn watchdog_trips_on_timeout_stall_error_and_invalid_dispatch_until_reset() {
        let only_scx = RunnableClasses {
            sched_ext: true,
            ..RunnableClasses::default()
        };

        // Timeout fallback remains latched even if time advances later or kick attempted.
        let mut wd = ScxWatchdog::new(100, 3, 2, 10).unwrap();
        assert_eq!(wd.kick(50), Ok(()));
        let d_ok = select_next_class(
            CoreClass::GeneralPurpose,
            only_scx,
            true,
            true,
            &mut wd,
            149,
        );
        assert_eq!(d_ok.selected, SchedClass::SchedExt);
        let d_exp = select_next_class(
            CoreClass::GeneralPurpose,
            only_scx,
            true,
            true,
            &mut wd,
            150,
        );
        assert_eq!(d_exp.selected, SchedClass::Eevdf);
        assert_eq!(d_exp.fallback_reason, Some(ScxFallbackReason::Timeout));
        assert_eq!(wd.kick(151), Err(ScxError::WatchdogTripped));
        // Still EEVDF after another check until explicit reset.
        let d_latched = select_next_class(
            CoreClass::GeneralPurpose,
            only_scx,
            true,
            true,
            &mut wd,
            151,
        );
        assert_eq!(d_latched.selected, SchedClass::Eevdf);
        wd.reset(200);
        let d_restored = select_next_class(
            CoreClass::GeneralPurpose,
            only_scx,
            true,
            true,
            &mut wd,
            210,
        );
        assert_eq!(d_restored.selected, SchedClass::SchedExt);

        // Stall threshold.
        assert!(!wd.record_stall());
        assert!(wd.record_stall());
        assert_eq!(wd.trip_reason(), Some(ScxFallbackReason::Stall));
        assert_eq!(
            select_next_class(
                CoreClass::GeneralPurpose,
                only_scx,
                true,
                true,
                &mut wd,
                215
            )
            .selected,
            SchedClass::Eevdf
        );

        // Error threshold.
        wd.reset(300);
        assert!(!wd.record_error());
        assert!(!wd.record_error());
        assert!(wd.record_error());
        assert_eq!(wd.trip_reason(), Some(ScxFallbackReason::ErrorLimit));

        // Invalid dispatch immediately trips.
        wd.reset(400);
        assert!(wd.record_invalid_dispatch());
        assert_eq!(wd.trip_reason(), Some(ScxFallbackReason::InvalidDispatch));
        assert_eq!(
            select_next_class(
                CoreClass::GeneralPurpose,
                only_scx,
                true,
                true,
                &mut wd,
                401
            )
            .selected,
            SchedClass::Eevdf
        );
    }

    #[test]
    fn hierarchy_propagates_ancestor_watchdog_trip() {
        let mut h = ScxHierarchy::new(0);
        let wd = ScxWatchdog::new(1000, 1, 1, 0).unwrap();
        let root = ScxGrant::new(1, 500_000, 0b11, 0).unwrap();
        let child = root.derive_child(2, 250_000, 0b01, 0).unwrap();
        h.attach_root(1, root, wd).unwrap();
        h.attach_child(1, 2, child, wd).unwrap();

        let only_scx = RunnableClasses {
            sched_ext: true,
            ..RunnableClasses::default()
        };
        assert_eq!(
            h.dispatch(2, 0, CoreClass::GeneralPurpose, only_scx, 10)
                .selected,
            SchedClass::SchedExt
        );
        assert!(h.record_invalid_dispatch(1).unwrap());
        let d = h.dispatch(2, 0, CoreClass::GeneralPurpose, only_scx, 20);
        assert_eq!(d.selected, SchedClass::Eevdf);
        assert_eq!(d.fallback_reason, Some(ScxFallbackReason::InvalidDispatch));

        h.reset_watchdog(1, 30).unwrap();
        assert_eq!(
            h.dispatch(2, 0, CoreClass::GeneralPurpose, only_scx, 40)
                .selected,
            SchedClass::SchedExt
        );
    }
}
