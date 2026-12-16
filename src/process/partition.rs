use alloc::{collections::BTreeMap, format, string::String, sync::Arc, vec::Vec};
use core::fmt;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
#[cfg(target_arch = "x86_64")]
use libkernel::cpu_features::CpuFeatureFlags;
use libkernel::error::{KernelError, Result};
use libkernel::fault_recovery::{FaultPolicy, RecoveryBudget, RecoveryDecision};
use libkernel::partition::{
    HealthStatus, PartitionCaps, PartitionId, PartitionQosPolicy, PartitionQuota,
};

use crate::arch::UserContextOps;
use crate::drivers::timer::uptime;
use crate::process::Task;
use crate::process::ctx::UserCtx;
use crate::process::thread_group::signal::{SigId, SigSet};
use crate::sync::{OnceLock, SpinLock};
use libkernel::proc::caps::CapabilitiesFlags;

/// Outcome of consulting a task's `RT-M6.4` [`FaultPolicy`] on a synchronous
/// Ring-3 fault (`#PF`, `#GP`, `#UD`, `#DE`, `#AC`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultRecoveryOutcome {
    /// Task did not override default Linux/POSIX signal delivery.
    DefaultPosixSignal,
    /// Task fault state was recovered into `user_state` (checkpoint rollback or
    /// partition restart) within budget; resume directly to userspace.
    HandledAndResume,
    /// Policy is explicitly `FailClosed` or its anti-livelock budget is exhausted;
    /// terminate immediately without running user signal handlers.
    EscalateFailClosed,
}

/// Per-task `RT-M6.4` fault-recovery state attached to [`Task`].
#[derive(Clone)]
pub struct TaskFaultRecovery {
    pub policy: FaultPolicy,
    pub explicit: bool,
    pub budget: RecoveryBudget,
    pub checkpoint: Option<UserCtx>,
    pub pending_recovered_ctx: Option<UserCtx>,
    pub restart_cold: bool,
}

impl Default for TaskFaultRecovery {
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

/// Registered INTEGRITY-style isolation partition with capability bounds,
/// memory quota, hardware QoS (`M6.5d`), and Health Monitor telemetry (`RT-M5`).
pub struct PartitionRecord {
    pub id: PartitionId,
    pub name: String,
    pub owner_tgid: AtomicU64,
    pub caps: SpinLock<PartitionCaps>,
    pub policy: SpinLock<FaultPolicy>,
    pub qos: SpinLock<PartitionQosPolicy>,
    pub quota: SpinLock<PartitionQuota>,
    pub health: SpinLock<HealthStatus>,
}

impl PartitionRecord {
    fn new(
        id: PartitionId,
        name: String,
        owner_tgid: u64,
        caps: PartitionCaps,
        quota: PartitionQuota,
    ) -> Self {
        Self {
            id,
            name,
            owner_tgid: AtomicU64::new(owner_tgid),
            caps: SpinLock::new(caps),
            policy: SpinLock::new(FaultPolicy::FailClosed),
            qos: SpinLock::new(PartitionQosPolicy::default()),
            quota: SpinLock::new(quota),
            health: SpinLock::new(HealthStatus::default()),
        }
    }
}

static PARTITIONS: OnceLock<SpinLock<BTreeMap<u32, Arc<PartitionRecord>>>> = OnceLock::new();
static NEXT_PARTITION_ID: AtomicU32 = AtomicU32::new(1);

fn registry() -> &'static SpinLock<BTreeMap<u32, Arc<PartitionRecord>>> {
    PARTITIONS.get_or_init(|| {
        let mut map = BTreeMap::new();
        map.insert(
            PartitionId::ROOT.raw(),
            Arc::new(PartitionRecord::new(
                PartitionId::ROOT,
                String::from("kernel-root"),
                0,
                PartitionCaps::ROOT_ALL,
                PartitionQuota::unbounded(),
            )),
        );
        SpinLock::new(map)
    })
}

/// Returns the [`PartitionRecord`] for `id`, falling back to the root partition.
pub fn get_partition(id: PartitionId) -> Arc<PartitionRecord> {
    let reg = registry().lock_save_irq();
    reg.get(&id.raw())
        .cloned()
        .or_else(|| reg.get(&PartitionId::ROOT.raw()).cloned())
        .expect("root partition 0 must exist")
}

/// Returns the partition bound to `task`.
pub fn partition_for_task(task: &Task) -> Arc<PartitionRecord> {
    get_partition(PartitionId(task.partition_id.load(Ordering::Acquire)))
}

/// Returns the active `(clos_id, rmid)` QoS tag for `task`'s partition (`M6.5d`).
#[cfg(target_arch = "x86_64")]
#[inline]
pub fn task_qos_ids(task: &Task) -> (u16, u16) {
    let id = task.partition_id.load(Ordering::Acquire);
    if id == PartitionId::ROOT.raw() {
        return (0, 0);
    }
    let reg = registry().lock_save_irq();
    if let Some(p) = reg.get(&id) {
        let qos = *p.qos.lock_save_irq();
        (qos.clos_id, qos.rmid)
    } else {
        (0, 0)
    }
}

/// Ensures `task` has its own non-root partition record when opting into
/// `RT-M6.4` fault recovery or `M6.5d` QoS control.
pub fn ensure_user_partition(task: &Task) -> Arc<PartitionRecord> {
    let existing = task.partition_id.load(Ordering::Acquire);
    if existing != PartitionId::ROOT.raw() {
        return get_partition(PartitionId(existing));
    }

    let tgid = task.process.tgid.value() as u64;
    let creds = task.creds.lock_save_irq();
    let mut caps = PartitionCaps::USER_DEFAULT;
    if creds.caps().is_capable(CapabilitiesFlags::CAP_SYS_ADMIN) {
        caps = PartitionCaps::ROOT_ALL;
    }
    drop(creds);

    let new_id = PartitionId(NEXT_PARTITION_ID.fetch_add(1, Ordering::Relaxed));
    let name = format!("tgid-{tgid}");
    // Default per-partition telemetry quota (64 MiB soft tracking budget).
    let quota = PartitionQuota::bounded(64 * 1024 * 1024);
    let rec = Arc::new(PartitionRecord::new(new_id, name, tgid, caps, quota));

    registry().lock_save_irq().insert(new_id.raw(), rec.clone());
    task.partition_id.store(new_id.raw(), Ordering::Release);
    rec
}

#[inline]
fn monotonic_now_ns() -> u64 {
    u64::try_from(uptime().as_nanos()).unwrap_or(u64::MAX)
}

#[inline]
fn is_valid_user_addr(addr: u64) -> bool {
    if addr == 0 {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    {
        addr < 0x0000_8000_0000_0000
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        addr < 0x0001_0000_0000_0000
    }
}

/// Configures `RT-M6.4` fault recovery policy and optional checkpoint/budget for
/// `task` via `prctl(PR_MOSS_SET_FAULT_POLICY, policy, arg2, arg3, arg4)`.
pub fn configure_fault_policy(
    task: &Task,
    mut snapshot: UserCtx,
    raw_policy: u32,
    arg2: u64,
    arg3: u64,
    arg4: u64,
) -> Result<usize> {
    let policy = FaultPolicy::from_raw(raw_policy).ok_or(KernelError::InvalidValue)?;
    let part = ensure_user_partition(task);
    if policy.allows_recovery()
        && !part
            .caps
            .lock_save_irq()
            .contains(PartitionCaps::FAULT_RECOVERY)
    {
        return Err(KernelError::NotPermitted);
    }

    let mut fr = task.fault_recovery.lock_save_irq();

    match policy {
        FaultPolicy::FailClosed | FaultPolicy::PosixSigsegv | FaultPolicy::Userfaultfd => {
            fr.policy = policy;
            fr.explicit = true;
            fr.checkpoint = None;
            fr.restart_cold = false;
            fr.budget = RecoveryBudget::fail_closed();
        }
        FaultPolicy::SafeResumeCheckpoint => {
            if arg2 != 0 {
                if !is_valid_user_addr(arg2) {
                    return Err(KernelError::InvalidValue);
                }
                set_user_ip(&mut snapshot, arg2);
            }
            if arg3 != 0 {
                if !is_valid_user_addr(arg3) {
                    return Err(KernelError::InvalidValue);
                }
                snapshot.set_stack_pointer(arg3 as usize);
            }
            let max_faults = if arg4 == 0 {
                8
            } else {
                u32::try_from(arg4.min(1024)).unwrap_or(1024)
            };
            fr.policy = policy;
            fr.explicit = true;
            fr.checkpoint = Some(snapshot);
            fr.restart_cold = false;
            fr.budget = RecoveryBudget::new(max_faults, 1_000_000_000);
        }
        FaultPolicy::RestartPartition => {
            // `arg2 != 0` selects cold restart; `arg3` (optional) overrides restart IP.
            let cold = (arg2 & 1) != 0;
            if arg3 != 0 {
                if !is_valid_user_addr(arg3) {
                    return Err(KernelError::InvalidValue);
                }
                set_user_ip(&mut snapshot, arg3);
            }
            let max_restarts = if arg4 == 0 {
                4
            } else {
                u32::try_from(arg4.min(256)).unwrap_or(256)
            };
            fr.policy = policy;
            fr.explicit = true;
            fr.checkpoint = Some(snapshot);
            fr.restart_cold = cold;
            fr.budget = RecoveryBudget::new(max_restarts, 5_000_000_000);
        }
    }

    *part.policy.lock_save_irq() = policy;
    Ok(0)
}

/// Captures an explicit `SafeResumeCheckpoint` frame for `task` (`PR_MOSS_SET_CHECKPOINT`).
pub fn arm_checkpoint(
    task: &Task,
    mut snapshot: UserCtx,
    custom_rip: u64,
    custom_rsp: u64,
) -> Result<usize> {
    if custom_rip != 0 {
        if !is_valid_user_addr(custom_rip) {
            return Err(KernelError::InvalidValue);
        }
        set_user_ip(&mut snapshot, custom_rip);
    }
    if custom_rsp != 0 {
        if !is_valid_user_addr(custom_rsp) {
            return Err(KernelError::InvalidValue);
        }
        snapshot.set_stack_pointer(custom_rsp as usize);
    }
    let mut fr = task.fault_recovery.lock_save_irq();
    fr.checkpoint = Some(snapshot);
    Ok(0)
}

/// Configures `M6.5d` hardware QoS (`CLOSID`, `RMID`, `CAT_L3` CBM, `MBA` throttle)
/// on `task`'s partition (`prctl(PR_MOSS_SET_PARTITION_QOS, clos, rmid, cbm_mask, mba_pct)`).
pub fn configure_partition_qos(
    task: &Task,
    clos_id: u16,
    rmid: u16,
    raw_cbm_mask: u32,
    mba_delay_pct: u16,
) -> Result<usize> {
    {
        let creds = task.creds.lock_save_irq();
        creds
            .caps()
            .check_capable(CapabilitiesFlags::CAP_SYS_ADMIN)?;
    }

    let part = ensure_user_partition(task);
    if !part
        .caps
        .lock_save_irq()
        .contains(PartitionCaps::QOS_CONTROL)
    {
        return Err(KernelError::NotPermitted);
    }

    #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut))]
    let mut policy = PartitionQosPolicy {
        clos_id,
        rmid,
        l3_cbm_mask: raw_cbm_mask,
        mba_delay_pct,
    };

    #[cfg(target_arch = "x86_64")]
    {
        let features = crate::arch::x86_64::cpu_ops::cpu_features();
        if let Some(eff_clos) = features.effective_clos_id(clos_id) {
            policy.clos_id = eff_clos;
            let sanitized_cbm = if raw_cbm_mask != 0 {
                features.sanitize_cat_l3_mask(raw_cbm_mask)
            } else {
                None
            };
            if let Some(mask) = sanitized_cbm {
                policy.l3_cbm_mask = mask;
            }
            crate::arch::x86_64::cpu_ops::program_qos_policy(
                eff_clos,
                rmid,
                sanitized_cbm,
                (mba_delay_pct != 0 && features.flags.contains(CpuFeatureFlags::MBA))
                    .then_some(mba_delay_pct),
            );
        }
    }

    *part.qos.lock_save_irq() = policy;
    {
        let mut h = part.health.lock_save_irq();
        h.qos_updates = h.qos_updates.saturating_add(1);
        h.last_transition_ns = monotonic_now_ns();
    }
    Ok(0)
}

#[inline]
fn set_user_ip(ctx: &mut UserCtx, ip: u64) {
    #[cfg(target_arch = "x86_64")]
    {
        ctx.rip = ip;
    }
    #[cfg(target_arch = "aarch64")]
    {
        ctx.elr_el1 = ip;
    }
}

/// Evaluates `task`'s `RT-M6.4` policy on a synchronous Ring-3 fault and applies
/// either `SafeResumeCheckpoint` rollback, warm/cold `RestartPartition`, or
/// fail-closed escalation.
pub fn try_recover_sync_fault(
    task: &Arc<Task>,
    vector: u32,
    fault_addr: u64,
) -> FaultRecoveryOutcome {
    let mut fr = task.fault_recovery.lock_save_irq();
    if !fr.explicit {
        return FaultRecoveryOutcome::DefaultPosixSignal;
    }

    let now_ns = monotonic_now_ns();
    let part = partition_for_task(task);

    match fr.policy {
        FaultPolicy::FailClosed => {
            part.health
                .lock_save_irq()
                .record_escalation(vector, fault_addr, now_ns);
            FaultRecoveryOutcome::EscalateFailClosed
        }
        FaultPolicy::PosixSigsegv | FaultPolicy::Userfaultfd => {
            FaultRecoveryOutcome::DefaultPosixSignal
        }
        FaultPolicy::SafeResumeCheckpoint => {
            #[allow(clippy::clone_on_copy)]
            let Some(mut cp) = fr.checkpoint.clone() else {
                part.health
                    .lock_save_irq()
                    .record_escalation(vector, fault_addr, now_ns);
                return FaultRecoveryOutcome::EscalateFailClosed;
            };
            match fr.budget.record_fault(now_ns) {
                RecoveryDecision::Allow => {
                    cp.set_return_value(1);
                    fr.pending_recovered_ctx = Some(cp);
                    let _ = task
                        .pending_signals
                        .take_signal(SigSet::from(SigId::SIGSEGV));
                    part.health
                        .lock_save_irq()
                        .record_recovery(vector, fault_addr, now_ns);
                    FaultRecoveryOutcome::HandledAndResume
                }
                RecoveryDecision::EscalateFailClosed => {
                    part.health
                        .lock_save_irq()
                        .record_escalation(vector, fault_addr, now_ns);
                    FaultRecoveryOutcome::EscalateFailClosed
                }
            }
        }
        FaultPolicy::RestartPartition => {
            let cold = fr.restart_cold;
            #[allow(clippy::clone_on_copy)]
            let Some(mut cp) = fr.checkpoint.clone() else {
                part.health
                    .lock_save_irq()
                    .record_escalation(vector, fault_addr, now_ns);
                return FaultRecoveryOutcome::EscalateFailClosed;
            };
            match fr.budget.record_fault(now_ns) {
                RecoveryDecision::Allow => {
                    let _reclaimed = part.quota.lock_save_irq().reclaim_all();
                    if cold {
                        *task.robust_list.lock_save_irq() = None;
                        *task.last_fault_info.lock_save_irq() = None;
                        for sig in [SigId::SIGSEGV, SigId::SIGBUS, SigId::SIGILL, SigId::SIGFPE] {
                            let _ = task.pending_signals.take_signal(SigSet::from(sig));
                        }
                    }
                    cp.set_return_value(if cold { 3 } else { 2 });
                    fr.pending_recovered_ctx = Some(cp);
                    part.health
                        .lock_save_irq()
                        .record_restart(cold, vector, fault_addr, now_ns);
                    FaultRecoveryOutcome::HandledAndResume
                }
                RecoveryDecision::EscalateFailClosed => {
                    part.health
                        .lock_save_irq()
                        .record_escalation(vector, fault_addr, now_ns);
                    FaultRecoveryOutcome::EscalateFailClosed
                }
            }
        }
    }
}

/// Formats INTEGRITY partition table, health telemetry, and `M6.5d` CPU QoS
/// status for `/proc/kdebug` (`RT-M4` / `RT-M5` / `M6.5d`).
pub fn format_partition_health_report(w: &mut impl fmt::Write) -> fmt::Result {
    #[cfg(target_arch = "x86_64")]
    {
        let f = crate::arch::x86_64::cpu_ops::cpu_features();
        writeln!(
            w,
            "qos: pqe={} pqm={} cat_l3={} mba={} cbm_bits={} cat_cos_max={} mba_cos_max={}",
            f.flags.contains(CpuFeatureFlags::PQE),
            f.flags.contains(CpuFeatureFlags::PQM),
            f.flags.contains(CpuFeatureFlags::CAT_L3),
            f.flags.contains(CpuFeatureFlags::MBA),
            f.cat_l3_cbm_bits,
            f.cat_l3_cos_max,
            f.mba_cos_max,
        )?;
    }

    let snapshot: Vec<Arc<PartitionRecord>> =
        registry().lock_save_irq().values().cloned().collect();
    writeln!(w, "partitions: count={}", snapshot.len())?;
    for part in snapshot {
        let policy = *part.policy.lock_save_irq();
        let caps = *part.caps.lock_save_irq();
        let qos = *part.qos.lock_save_irq();
        let quota = *part.quota.lock_save_irq();
        let health = *part.health.lock_save_irq();
        writeln!(
            w,
            "  part[{}] name={} tgid={} state={} policy={:?} caps=0x{:x} clos={} rmid={} cbm=0x{:x} mba={} recoveries={} escalations={} warm_restarts={} cold_restarts={} heap={}/{} reclaimed={}",
            part.id.raw(),
            part.name,
            part.owner_tgid.load(Ordering::Relaxed),
            health.state.as_str(),
            policy,
            caps.bits(),
            qos.clos_id,
            qos.rmid,
            qos.l3_cbm_mask,
            qos.mba_delay_pct,
            health.fault_recoveries,
            health.escalations,
            health.warm_restarts,
            health.cold_restarts,
            quota.heap_used_bytes,
            quota.heap_limit_bytes,
            quota.heap_reclaimed_bytes,
        )?;
    }
    Ok(())
}
