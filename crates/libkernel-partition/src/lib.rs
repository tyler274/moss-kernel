//! Pure-safe INTEGRITY-style partition lifecycle, checkpoint quota guard,
//! CBS dispatch accounting, fault-recovery policy evaluation, and health
//! report formatting.
//!
//! No `Task`, `SpinLock`, `cpuid`, or timer hardware dependencies live here;
//! the kernel facade binds these pure-safe primitives to task handles and MSR
//! programming.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::{
    fmt,
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};
use elymalloc_core::ArenaQuota;
use libkernel_cpu::{
    fault_recovery::{FaultPolicy, RecoveryBudget},
    partition::{HealthStatus, PartitionCaps, PartitionId, PartitionQosPolicy},
};
use libkernel_rt::{
    RtError,
    cache_partition::Criticality,
    cbs::CbsServerState,
    fault_policy::{FaultAction, FaultPolicyConfig},
    partition::PartitionId as RtPartitionId,
};

/// Maximum number of concurrent non-root user partitions retained globally.
pub const MAX_PARTITIONS: usize = 4096;

/// Default per-partition checkpoint arena quota (64 MiB).
pub const DEFAULT_PARTITION_QUOTA_BYTES: usize = 64 * 1024 * 1024;

/// Default recovery-window length for `SafeResumeCheckpoint` (1 second).
pub const CHECKPOINT_WINDOW_NS: u64 = 1_000_000_000;

/// Default recovery-window length for `RestartPartition` (5 seconds).
pub const RESTART_WINDOW_NS: u64 = 5_000_000_000;

/// Outcome of consulting a task's [`FaultPolicy`] on a synchronous fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultRecoveryOutcome {
    /// Task did not override default Linux/POSIX signal delivery.
    DefaultPosixSignal,
    /// Task fault state was recovered within budget; resume directly to userspace.
    HandledAndResume,
    /// Policy is explicitly `FailClosed` or its anti-livelock budget is exhausted.
    EscalateFailClosed,
}

/// Result of charging a CBS dispatch interval on a partition server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CbsChargeResult {
    /// Partition may run, optionally capped to the given remaining budget/window.
    Ready(Option<Duration>),
    /// Partition exhausted its CBS budget and must wait until refill.
    Throttled {
        /// Time until the next CBS period refill.
        until_refill: Duration,
    },
}

/// Normalized error category mapped from [`RtError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartitionRtErrorKind {
    /// `EPERM`: cross-partition denial or quarantined partition.
    NotPermitted,
    /// `EBUSY`: bandwidth exceeded or cache conflict.
    InUse,
    /// `EOPNOTSUPP`: hardware enforcement unavailable.
    OpNotSupported,
    /// `EINVAL`: malformed argument or id.
    InvalidValue,
}

/// Classifies a [`libkernel_rt::RtError`] into a kernel errno category.
#[must_use]
pub const fn classify_rt_error(err: RtError) -> PartitionRtErrorKind {
    match err {
        RtError::CrossPartitionDenied | RtError::Quarantined => PartitionRtErrorKind::NotPermitted,
        RtError::BandwidthExceeded
        | RtError::CacheIsolationViolated
        | RtError::ClosMaskConflict => PartitionRtErrorKind::InUse,
        RtError::CacheIsolationUnenforceable | RtError::MemGuardUnavailable => {
            PartitionRtErrorKind::OpNotSupported
        }
        _ => PartitionRtErrorKind::InvalidValue,
    }
}

/// Converts a raw partition id into a validated `libkernel_rt` partition id.
pub fn to_rt_partition_id(id: u32) -> Result<RtPartitionId, PartitionRtErrorKind> {
    let slot = u16::try_from(id).map_err(|_| PartitionRtErrorKind::InvalidValue)?;
    RtPartitionId::new(slot).map_err(classify_rt_error)
}

/// Maps a partition's cache-exclusivity flag to its CAT [`Criticality`].
#[must_use]
pub const fn criticality_for_exclusive(exclusive: bool) -> Criticality {
    if exclusive {
        Criticality::Safety
    } else {
        Criticality::BestEffort
    }
}

/// Packs `(clos_id, rmid)` into a single `u32` for lock-free context-switch reads.
#[must_use]
pub const fn pack_qos_ids(clos_id: u16, rmid: u16) -> u32 {
    ((clos_id as u32) << 16) | (rmid as u32)
}

/// Unpacks a `(clos_id, rmid)` pair produced by [`pack_qos_ids`].
#[must_use]
pub const fn unpack_qos_ids(packed: u32) -> (u16, u16) {
    ((packed >> 16) as u16, (packed & 0xFFFF) as u16)
}

/// Validates a non-null canonical user-space address for the given upper bound.
#[must_use]
pub const fn is_valid_user_addr(addr: u64, user_limit: u64) -> bool {
    addr != 0 && addr < user_limit
}

/// Clamps the requested maximum checkpoint-recovery faults (`0` -> `8`, max `1024`).
#[must_use]
pub fn clamp_checkpoint_faults(raw: u64) -> u32 {
    if raw == 0 {
        8
    } else {
        u32::try_from(raw.min(1024)).unwrap_or(1024)
    }
}

/// Clamps the requested maximum partition restarts (`0` -> `4`, max `256`).
#[must_use]
pub fn clamp_restart_budget(raw: u64) -> u32 {
    if raw == 0 {
        4
    } else {
        u32::try_from(raw.min(256)).unwrap_or(256)
    }
}

/// Builds the matching [`RecoveryBudget`] and [`FaultPolicyConfig`] for a
/// requested [`FaultPolicy`].
#[must_use]
pub fn build_policy_budgets(
    policy: FaultPolicy,
    raw_limit: u64,
) -> (RecoveryBudget, FaultPolicyConfig) {
    match policy {
        FaultPolicy::FailClosed | FaultPolicy::PosixSigsegv | FaultPolicy::Userfaultfd => (
            RecoveryBudget::fail_closed(),
            FaultPolicyConfig {
                action: FaultAction::KillPartition,
                max_recoveries_in_window: 0,
                window_ns: CHECKPOINT_WINDOW_NS,
            },
        ),
        FaultPolicy::SafeResumeCheckpoint => {
            let max_faults = clamp_checkpoint_faults(raw_limit);
            (
                RecoveryBudget::new(max_faults, CHECKPOINT_WINDOW_NS),
                FaultPolicyConfig {
                    action: FaultAction::TrapToUserHandler,
                    max_recoveries_in_window: max_faults,
                    window_ns: CHECKPOINT_WINDOW_NS,
                },
            )
        }
        FaultPolicy::RestartPartition => {
            let max_restarts = clamp_restart_budget(raw_limit);
            (
                RecoveryBudget::new(max_restarts, RESTART_WINDOW_NS),
                FaultPolicyConfig {
                    action: FaultAction::RestartPartition,
                    max_recoveries_in_window: max_restarts,
                    window_ns: RESTART_WINDOW_NS,
                },
            )
        }
    }
}

/// Charges `elapsed_ns` against a partition's CBS server without applying the
/// arrival rule early. Returns the dispatch decision and whether the mirrored
/// atomic budget should be updated.
pub fn charge_cbs_server(
    srv: &mut CbsServerState,
    now_ns: u64,
    elapsed_ns: u64,
) -> (CbsChargeResult, bool) {
    let expired = now_ns >= srv.deadline_ns;
    let period_start = srv.deadline_ns.saturating_sub(srv.params.period_ns);
    let charge = if expired {
        let since_deadline = now_ns - srv.deadline_ns;
        srv.on_job_arrival(now_ns);
        elapsed_ns.min(since_deadline)
    } else {
        elapsed_ns.min(now_ns.saturating_sub(period_start))
    };
    let throttled = srv.consume_and_check_throttle(charge, now_ns);
    let budget_dirty = expired || charge != 0;
    let until_refill = srv.deadline_ns.saturating_sub(now_ns);
    let decision = if throttled {
        CbsChargeResult::Throttled {
            until_refill: Duration::from_nanos(until_refill),
        }
    } else {
        CbsChargeResult::Ready(Some(Duration::from_nanos(
            srv.remaining_budget_ns.min(until_refill),
        )))
    };
    (decision, budget_dirty)
}

/// Quota charge token released when its owning [`Checkpoint`] drops.
struct Charge {
    quota: Arc<ArenaQuota>,
    bytes: usize,
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.quota.release(self.bytes);
    }
}

/// Error returned when saving a quota-charged [`Checkpoint`] fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointQuotaError;

impl Charge {
    fn reserve(quota: &Arc<ArenaQuota>, bytes: usize) -> Result<Self, CheckpointQuotaError> {
        if !quota.try_charge(bytes) {
            return Err(CheckpointQuotaError);
        }
        Ok(Self {
            quota: quota.clone(),
            bytes,
        })
    }
}

/// One fallibly allocated checkpoint frame charged against a partition's
/// [`ArenaQuota`]. Field order drops `storage` before refunding `charge`.
pub struct Checkpoint<T> {
    storage: Vec<T>,
    charge: Charge,
}

impl<T> Checkpoint<T> {
    /// Saves `value` into `slot`, charging `size_of::<T>()` against `quota`.
    pub fn save(
        slot: &mut Option<Self>,
        quota: &Arc<ArenaQuota>,
        value: T,
    ) -> Result<(), CheckpointQuotaError> {
        Self::save_with(slot, quota, value, |storage| {
            storage
                .try_reserve_exact(1)
                .map_err(|_| CheckpointQuotaError)
        })
    }

    fn save_with(
        slot: &mut Option<Self>,
        quota: &Arc<ArenaQuota>,
        value: T,
        reserve: impl FnOnce(&mut Vec<T>) -> Result<(), CheckpointQuotaError>,
    ) -> Result<(), CheckpointQuotaError> {
        if let Some(frame) = slot.as_mut()
            && Arc::ptr_eq(&frame.charge.quota, quota)
        {
            frame.storage[0] = value;
            return Ok(());
        }
        let charge = Charge::reserve(quota, size_of::<T>())?;
        let mut storage = Vec::new();
        reserve(&mut storage)?;
        storage.push(value);
        *slot = Some(Self { storage, charge });
        Ok(())
    }

    /// Returns a reference to the saved frame.
    #[must_use]
    pub fn get(&self) -> &T {
        &self.storage[0]
    }
}

/// Per-task `RT-M6.4` fault-recovery state parameterized over architecture context `C`.
pub struct TaskFaultRecovery<C> {
    /// Active fault recovery policy.
    pub policy: FaultPolicy,
    /// Whether userspace explicitly configured a policy.
    pub explicit: bool,
    /// Anti-livelock recovery budget.
    pub budget: RecoveryBudget,
    /// Optional quota-charged checkpoint frame.
    pub checkpoint: Option<Checkpoint<C>>,
    /// Recovered context pending resume to userspace.
    pub pending_recovered_ctx: Option<C>,
    /// Whether `RestartPartition` performs a cold restart.
    pub restart_cold: bool,
}

impl<C> Default for TaskFaultRecovery<C> {
    fn default() -> Self {
        Self {
            policy: FaultPolicy::FailClosed,
            explicit: false,
            budget: RecoveryBudget::fail_closed(),
            checkpoint: None,
            pending_recovered_ctx: None,
            restart_cold: false,
        }
    }
}

/// Registry tracking active partitions by raw id, parameterized over a weak handle `W`.
pub struct PartitionTable<W> {
    entries: BTreeMap<u32, W>,
    next_id: AtomicU32,
}

impl<W> Default for PartitionTable<W> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            next_id: AtomicU32::new(1),
        }
    }
}

impl<W> PartitionTable<W> {
    /// Creates an empty partition table starting id allocation at `1`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a partition entry under `id`.
    pub fn insert(&mut self, id: u32, handle: W) {
        self.entries.insert(id, handle);
    }

    /// Reaps dead non-root entries using `is_alive`.
    pub fn reap(&mut self, mut is_alive: impl FnMut(&W) -> bool) {
        self.entries
            .retain(|&id, weak| id == PartitionId::ROOT.raw() || is_alive(weak));
    }

    /// Returns the number of registered entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns whether the table has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns whether the table has reached [`MAX_PARTITIONS`].
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.entries.len() >= MAX_PARTITIONS
    }

    /// Allocates an unused non-zero [`PartitionId`], failing when saturated.
    pub fn alloc_id(&self) -> Option<PartitionId> {
        for _ in 0..=MAX_PARTITIONS {
            let cand = self.next_id.fetch_add(1, Ordering::Relaxed);
            if cand != 0 && !self.entries.contains_key(&cand) {
                return Some(PartitionId(cand));
            }
        }
        None
    }

    /// Collects upgraded live handles using `upgrade`.
    pub fn snapshot_live<T>(&self, upgrade: impl FnMut(&W) -> Option<T>) -> Vec<T> {
        self.entries.values().filter_map(upgrade).collect()
    }
}

/// Snapshot of one partition's telemetry formatted for `/proc/kdebug`.
#[derive(Clone, Copy, Debug)]
pub struct PartitionReportRow<'a> {
    /// Partition identifier.
    pub id: u32,
    /// Partition display name.
    pub name: &'a str,
    /// Owning thread-group id.
    pub owner_tgid: u64,
    /// Health monitor state snapshot.
    pub health: HealthStatus,
    /// Active fault recovery policy.
    pub policy: FaultPolicy,
    /// Partition capability flags.
    pub caps: PartitionCaps,
    /// Active hardware QoS policy.
    pub qos: PartitionQosPolicy,
    /// Whether exclusive L3 CAT isolation is enabled.
    pub cache_exclusive: bool,
    /// Live checkpoint quota bytes charged.
    pub heap_live_bytes: usize,
    /// Maximum checkpoint quota bytes allowed.
    pub heap_max_bytes: usize,
    /// Rejected checkpoint charges.
    pub checkpoint_rejections: u64,
    /// Whether the RT fault state is quarantined.
    pub rt_quarantined: bool,
    /// Total RT faults observed.
    pub rt_faults: u64,
    /// Remaining RT budget in nanoseconds.
    pub rt_budget: u64,
    /// CBS replenishment counter.
    pub cbs_replenishments: u64,
    /// Whether the CBS server is currently throttled.
    pub cbs_throttled: bool,
}

/// Formats a single `/proc/kdebug` partition line.
pub fn format_partition_report_row(
    w: &mut impl fmt::Write,
    row: &PartitionReportRow<'_>,
) -> fmt::Result {
    writeln!(
        w,
        "  part[{}] name={} tgid={} state={} policy={:?} caps=0x{:x} clos={} rmid={} cbm=0x{:x} mba={} recoveries={} escalations={} warm_restarts={} cold_restarts={} cache_excl={} heap={}/{} reclaimed=0 checkpoint_rejections={} rt_quarantined={} rt_faults={} rt_budget={} cbs_repl={} cbs_throttled={}",
        row.id,
        row.name,
        row.owner_tgid,
        row.health.state.as_str(),
        row.policy,
        row.caps.bits(),
        row.qos.clos_id,
        row.qos.rmid,
        row.qos.l3_cbm_mask,
        row.qos.mba_delay_pct,
        row.health.fault_recoveries,
        row.health.escalations,
        row.health.warm_restarts,
        row.health.cold_restarts,
        row.cache_exclusive,
        row.heap_live_bytes,
        row.heap_max_bytes,
        row.checkpoint_rejections,
        row.rt_quarantined,
        row.rt_faults,
        row.rt_budget,
        row.cbs_replenishments,
        row.cbs_throttled,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use elymalloc_core::ArenaConfig;
    use libkernel_rt::cbs::CbsParams;

    #[test]
    fn checkpoint_quota_replacement_and_sibling_isolation() {
        let a = Arc::new(ArenaQuota::new(ArenaConfig::partition(8)));
        let b = Arc::new(ArenaQuota::new(ArenaConfig::partition(8)));
        let (mut first, mut second) = (None, None);
        Checkpoint::save(&mut first, &a, 1u64).unwrap();
        Checkpoint::save(&mut first, &a, 2).unwrap();
        assert_eq!(a.stats().alloc_count, 1);
        assert!(Checkpoint::save(&mut second, &a, 3u64).is_err());
        assert!(second.is_none());
        Checkpoint::save(&mut second, &b, 4).unwrap();
        assert!(Checkpoint::save(&mut first, &b, 5).is_err());
        assert_eq!(*first.as_ref().unwrap().get(), 2);
        assert_eq!(a.stats().live_bytes, 8);
        drop(first);
        assert_eq!(a.stats().live_bytes, 0);
        assert_eq!(b.stats().live_bytes, 8);
        Checkpoint::save(&mut second, &a, 6).unwrap();
        assert_eq!(b.stats().live_bytes, 0);
        drop(second);
        assert_eq!(a.stats().live_bytes, 0);
    }

    #[test]
    fn checkpoint_failed_reservation_rolls_back_charge() {
        let quota = Arc::new(ArenaQuota::new(ArenaConfig::partition(16)));
        let mut live = None;
        Checkpoint::save(&mut live, &quota, 1u64).unwrap();
        let mut pending = None;
        let result = Checkpoint::save_with(&mut pending, &quota, 2u64, |storage| {
            storage
                .try_reserve_exact(usize::MAX)
                .map_err(|_| CheckpointQuotaError)
        });
        assert!(result.is_err());
        assert!(pending.is_none());
        assert_eq!(quota.stats().peak_bytes, 16);
        assert_eq!(quota.stats().live_bytes, 8);
        assert!(Charge::reserve(&quota, 8).is_ok());
    }

    #[test]
    fn rt_error_classification_rejects_aliased_partition_ids_as_einval() {
        assert_eq!(
            classify_rt_error(RtError::CapacityExceeded),
            PartitionRtErrorKind::InvalidValue
        );
        assert_eq!(
            classify_rt_error(RtError::BandwidthExceeded),
            PartitionRtErrorKind::InUse
        );
        assert_eq!(
            classify_rt_error(RtError::CrossPartitionDenied),
            PartitionRtErrorKind::NotPermitted
        );
        assert_eq!(
            to_rt_partition_id(33),
            Err(PartitionRtErrorKind::InvalidValue)
        );
        assert!(to_rt_partition_id(1).is_ok());
    }

    #[test]
    fn policy_budgets_and_qos_packing_and_addr_validation() {
        assert_eq!(unpack_qos_ids(pack_qos_ids(7, 42)), (7, 42));
        assert!(!is_valid_user_addr(0, 0x8000_0000_0000));
        assert!(is_valid_user_addr(0x4000, 0x8000_0000_0000));
        assert!(!is_valid_user_addr(0x8000_0000_0000, 0x8000_0000_0000));

        let (_, cfg_cp) = build_policy_budgets(FaultPolicy::SafeResumeCheckpoint, 0);
        assert_eq!(cfg_cp.max_recoveries_in_window, 8);
        let (_, cfg_cp_hi) = build_policy_budgets(FaultPolicy::SafeResumeCheckpoint, 9999);
        assert_eq!(cfg_cp_hi.max_recoveries_in_window, 1024);
        let (_, cfg_rs) = build_policy_budgets(FaultPolicy::RestartPartition, 0);
        assert_eq!(cfg_rs.max_recoveries_in_window, 4);
        let (_, cfg_rs_hi) = build_policy_budgets(FaultPolicy::RestartPartition, 9999);
        assert_eq!(cfg_rs_hi.max_recoveries_in_window, 256);
    }

    #[test]
    fn cbs_charge_and_partition_table_reap_and_report() {
        let params = CbsParams {
            runtime_ns: 1_000,
            period_ns: 10_000,
        };
        let mut srv = CbsServerState::new(params, 0).unwrap();
        let (res, dirty) = charge_cbs_server(&mut srv, 500, 400);
        assert!(dirty);
        assert_eq!(res, CbsChargeResult::Ready(Some(Duration::from_nanos(600))));
        let (res2, dirty2) = charge_cbs_server(&mut srv, 1_500, 700);
        assert!(dirty2);
        assert!(matches!(res2, CbsChargeResult::Throttled { .. }));

        let mut table = PartitionTable::new();
        table.insert(PartitionId::ROOT.raw(), false);
        let id = table.alloc_id().unwrap();
        table.insert(id.raw(), false);
        assert_eq!(table.len(), 2);
        table.reap(|alive| *alive);
        assert_eq!(table.len(), 1);

        let mut out = String::new();
        format_partition_report_row(
            &mut out,
            &PartitionReportRow {
                id: 1,
                name: "tgid-7",
                owner_tgid: 7,
                health: HealthStatus::default(),
                policy: FaultPolicy::FailClosed,
                caps: PartitionCaps::USER_DEFAULT,
                qos: PartitionQosPolicy::default(),
                cache_exclusive: false,
                heap_live_bytes: 0,
                heap_max_bytes: 1024,
                checkpoint_rejections: 0,
                rt_quarantined: false,
                rt_faults: 0,
                rt_budget: 99,
                cbs_replenishments: 1,
                cbs_throttled: false,
            },
        )
        .unwrap();
        assert!(out.contains("part[1] name=tgid-7 tgid=7"));
    }
}
