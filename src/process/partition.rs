use alloc::{
    collections::BTreeMap,
    format,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use elymalloc_core::{ArenaConfig, ArenaQuota};
#[cfg(target_arch = "x86_64")]
use libkernel::cpu_features::CpuFeatureFlags;
use libkernel::error::{KernelError, Result};
use libkernel::fault_recovery::{FaultPolicy, RecoveryBudget, RecoveryDecision};
use libkernel::partition::{HealthStatus, PartitionCaps, PartitionId, PartitionQosPolicy};

mod quota;
use quota::Checkpoint;

use crate::arch::UserContextOps;
use crate::drivers::timer::uptime;
use crate::process::Task;
use crate::process::ctx::UserCtx;
use crate::process::thread_group::signal::{SigId, SigSet};
use crate::sync::{OnceLock, SpinLock};
use libkernel::proc::caps::CapabilitiesFlags;
#[cfg(target_arch = "x86_64")]
use libkernel_rt::cache_partition::{
    CatCapabilities, ClosMember, ClosRequest, l3_domains, l3_sharing_from_cache_leaf,
};
use libkernel_rt::{
    RtError,
    cache_partition::{CatEnforcement, ClosMasks, Criticality},
    cbs::{CBS_BANDWIDTH_SCALE, CbsParams, CbsServerState, admission_check},
    fault_policy::{
        AtomicPartitionBudget, FaultAction, FaultOutcome, FaultPolicyConfig, PartitionFaultState,
    },
    partition::{PartitionAclMatrix, PartitionId as RtPartitionId},
};

/// Maximum number of concurrent non-root user partitions retained globally.
const MAX_PARTITIONS: usize = 4096;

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
pub struct TaskFaultRecovery {
    pub policy: FaultPolicy,
    pub explicit: bool,
    pub budget: RecoveryBudget,
    checkpoint: Option<Checkpoint<UserCtx>>,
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
    /// Packed `(clos_id << 16) | rmid` for lock-free `context_switch` reads.
    pub qos_packed: AtomicU32,
    /// `RT-M8.1` safety partition: its L3 ways may not overlap any other partition's.
    pub cache_exclusive: AtomicBool,
    quota: Arc<ArenaQuota>,
    pub health: SpinLock<HealthStatus>,
    pub rt_id: Option<RtPartitionId>,
    pub rt_fault_state: SpinLock<Option<PartitionFaultState>>,
    rt_cbs: SpinLock<PartitionCbs>,
    pub rt_budget: AtomicPartitionBudget,
}

#[derive(Default)]
struct PartitionCbs {
    server: Option<CbsServerState>,
    // Conservative until the next replacement: a timer may already have
    // resumed a waiter, in which case the extra recheck is harmless.
    waiters: crate::sched::sched_task::CpuMask,
}

impl PartitionRecord {
    fn new(
        id: PartitionId,
        name: String,
        owner_tgid: u64,
        caps: PartitionCaps,
        quota: ArenaConfig,
    ) -> Self {
        let rt_id = u16::try_from(id.raw())
            .ok()
            .and_then(|v| RtPartitionId::new(v).ok());
        Self {
            id,
            name,
            owner_tgid: AtomicU64::new(owner_tgid),
            caps: SpinLock::new(caps),
            policy: SpinLock::new(FaultPolicy::FailClosed),
            qos: SpinLock::new(PartitionQosPolicy::default()),
            qos_packed: AtomicU32::new(0),
            cache_exclusive: AtomicBool::new(false),
            quota: Arc::new(ArenaQuota::new(quota)),
            health: SpinLock::new(HealthStatus::default()),
            rt_id,
            rt_fault_state: SpinLock::new(None),
            rt_cbs: SpinLock::new(PartitionCbs::default()),
            rt_budget: AtomicPartitionBudget::new(u64::MAX),
        }
    }
}

static ROOT_PARTITION: OnceLock<Arc<PartitionRecord>> = OnceLock::new();
static PARTITIONS: OnceLock<SpinLock<BTreeMap<u32, Weak<PartitionRecord>>>> = OnceLock::new();
static PARTITION_ACL: OnceLock<SpinLock<PartitionAclMatrix>> = OnceLock::new();
static NEXT_PARTITION_ID: AtomicU32 = AtomicU32::new(1);
/// L3 masks programmed per CLOS (`RT-M8.1`); holding it serialises CAT admission
/// with programming and publishing what it admitted.
static CAT_ADMISSION: SpinLock<ClosMasks> = SpinLock::new(ClosMasks::new());

fn map_rt_err(err: RtError) -> KernelError {
    match err {
        RtError::CrossPartitionDenied | RtError::Quarantined => KernelError::NotPermitted,
        RtError::BandwidthExceeded => KernelError::InUse,
        RtError::CacheIsolationViolated | RtError::ClosMaskConflict => KernelError::InUse,
        RtError::CacheIsolationUnenforceable | RtError::MemGuardUnavailable => {
            KernelError::OpNotSupported
        }
        _ => KernelError::InvalidValue,
    }
}

fn acl_matrix() -> &'static SpinLock<PartitionAclMatrix> {
    PARTITION_ACL.get_or_init(|| SpinLock::new(PartitionAclMatrix::deny_all()))
}

fn to_rt_part_id(id: u32) -> Result<RtPartitionId> {
    let slot = u16::try_from(id).map_err(|_| KernelError::InvalidValue)?;
    RtPartitionId::new(slot).map_err(map_rt_err)
}

/// Authorizes or checks cross-partition IPC using `libkernel_rt::partition::PartitionAclMatrix`.
pub fn partition_acl_op(task: &Task, op: u32, dst_part_id: u32) -> Result<usize> {
    match op {
        // 3 = query current task partition id (ensures non-root partition if requested).
        3 => {
            let part = ensure_user_partition(task)?;
            Ok(part.id.raw() as usize)
        }
        // 0 = check IPC from caller partition -> dst_part_id
        0 => {
            let src = to_rt_part_id(partition_for_task(task).id.raw())?;
            let dst = to_rt_part_id(dst_part_id)?;
            acl_matrix()
                .lock_save_irq()
                .check_ipc(src, dst)
                .map_err(map_rt_err)?;
            Ok(0)
        }
        // 1 = authorize, 2 = revoke (CAP_SYS_ADMIN required)
        1 | 2 => {
            {
                let creds = task.creds.lock_save_irq();
                creds
                    .caps()
                    .check_capable(CapabilitiesFlags::CAP_SYS_ADMIN)?;
            }
            let src = to_rt_part_id(partition_for_task(task).id.raw())?;
            let dst = to_rt_part_id(dst_part_id)?;
            let mut acl = acl_matrix().lock_save_irq();
            if op == 1 {
                acl.authorize(src, dst).map_err(map_rt_err)?;
            } else {
                acl.revoke(src, dst).map_err(map_rt_err)?;
            }
            Ok(0)
        }
        _ => Err(KernelError::InvalidValue),
    }
}

/// Configures CBS server parameters and partition budget via `libkernel_rt::cbs`.
pub fn configure_partition_cbs(task: &Task, runtime_ns: u64, period_ns: u64) -> Result<usize> {
    {
        let creds = task.creds.lock_save_irq();
        creds
            .caps()
            .check_capable(CapabilitiesFlags::CAP_SYS_ADMIN)?;
    }
    let part = ensure_user_partition(task)?;
    let params = CbsParams {
        runtime_ns,
        period_ns,
    };
    let _ = admission_check(&[params], (CBS_BANDWIDTH_SCALE * 95) / 100).map_err(map_rt_err)?;
    let waiters = replace_cbs(&part, params)?;
    crate::sched::recheck_cbs(waiters);
    // Recompute the preemption timer after this syscall's future completes:
    // the new budget may be shorter than the current scheduler slice.
    crate::sched::request_yield();
    Ok(0)
}

/// Return the CPUs to notify after releasing the server lock.
pub fn replace_cbs(
    part: &PartitionRecord,
    params: CbsParams,
) -> Result<crate::sched::sched_task::CpuMask> {
    let mut cbs = part.rt_cbs.lock_save_irq();
    let srv = CbsServerState::new(params, monotonic_now_ns()).map_err(map_rt_err)?;
    part.rt_budget
        .replenish(params.runtime_ns)
        .map_err(map_rt_err)?;
    cbs.server = Some(srv);
    Ok(core::mem::take(&mut cbs.waiters))
}

pub enum CbsDispatch {
    Ready(Option<core::time::Duration>),
    Throttled(core::time::Duration),
}

/// Charge a completed dispatch interval, or check eligibility with zero elapsed.
/// Serialize the shared server and budget mirror across all member CPUs.
pub fn charge_cbs_runtime(task: &Task, elapsed_ns: u64) -> CbsDispatch {
    use core::time::Duration;
    let part = task.partition_handle.lock_save_irq();
    if part.id == PartitionId::ROOT {
        return CbsDispatch::Ready(None);
    }
    let mut server = part.rt_cbs.lock_save_irq();
    let Some(srv) = server.server.as_mut() else {
        return CbsDispatch::Ready(None);
    };
    let now = monotonic_now_ns();
    // Split a dispatch crossing a period boundary. Never apply the arrival
    // rule early: frequent syscalls would keep refilling a running server.
    let expired = now >= srv.deadline_ns;
    let period_start = srv.deadline_ns.saturating_sub(srv.params.period_ns);
    let charge = if expired {
        let since_deadline = now - srv.deadline_ns;
        srv.on_job_arrival(now);
        elapsed_ns.min(since_deadline)
    } else {
        // Another CPU may already have advanced this shared server.
        elapsed_ns.min(now.saturating_sub(period_start))
    };
    let throttled = srv.consume_and_check_throttle(charge, now);
    if expired || charge != 0 {
        let _ = part.rt_budget.replenish(srv.remaining_budget_ns);
    }
    let until_refill = srv.deadline_ns.saturating_sub(now);
    if throttled {
        // Register under the same lock as replacement, before publishing
        // the deferred task to the CPU-private queue. No wakeup can be lost.
        let cpu = crate::kernel::cpu_id::CpuId::this().value();
        server.waiters[cpu / 8] |= 1 << (cpu % 8);
        CbsDispatch::Throttled(Duration::from_nanos(until_refill))
    } else {
        CbsDispatch::Ready(Some(Duration::from_nanos(
            srv.remaining_budget_ns.min(until_refill),
        )))
    }
}

/// Returns the shared system root partition (`PartitionId(0)`).
pub fn root_partition() -> Arc<PartitionRecord> {
    ROOT_PARTITION
        .get_or_init(|| {
            Arc::new(PartitionRecord::new(
                PartitionId::ROOT,
                String::from("kernel-root"),
                0,
                PartitionCaps::ROOT_ALL,
                ArenaConfig::unlimited(),
            ))
        })
        .clone()
}

fn registry() -> &'static SpinLock<BTreeMap<u32, Weak<PartitionRecord>>> {
    PARTITIONS.get_or_init(|| {
        let mut map = BTreeMap::new();
        map.insert(PartitionId::ROOT.raw(), Arc::downgrade(&root_partition()));
        SpinLock::new(map)
    })
}

fn alloc_partition_id(reg: &BTreeMap<u32, Weak<PartitionRecord>>) -> Result<PartitionId> {
    for _ in 0..=MAX_PARTITIONS {
        let cand = NEXT_PARTITION_ID.fetch_add(1, Ordering::Relaxed);
        if cand != 0 && !reg.contains_key(&cand) {
            return Ok(PartitionId(cand));
        }
    }
    Err(KernelError::NoMemory)
}

/// Returns the partition bound to `task`.
#[inline]
pub fn partition_for_task(task: &Task) -> Arc<PartitionRecord> {
    task.partition_handle.lock_save_irq().clone()
}

/// Lock-free O(1) `(clos_id, rmid)` QoS read for x86_64 `context_switch` (`M6.5d`).
#[cfg(target_arch = "x86_64")]
#[inline]
pub fn task_qos_ids(task: &Task) -> (u16, u16) {
    let packed = task.qos_packed.load(Ordering::Relaxed);
    ((packed >> 16) as u16, (packed & 0xFFFF) as u16)
}

/// Ensures `task` has its own non-root partition record when opting into
/// `RT-M6.4` fault recovery or `M6.5d` QoS control, automatically reaping
/// exited partitions and bounding active partitions to `MAX_PARTITIONS`.
pub fn ensure_user_partition(task: &Task) -> Result<Arc<PartitionRecord>> {
    {
        let current = task.partition_handle.lock_save_irq();
        if current.id != PartitionId::ROOT {
            return Ok(current.clone());
        }
    }

    let tgid = task.process.tgid.value() as u64;
    let mut caps = PartitionCaps::USER_DEFAULT;
    {
        let creds = task.creds.lock_save_irq();
        if creds.caps().is_capable(CapabilitiesFlags::CAP_SYS_ADMIN) {
            caps = PartitionCaps::ROOT_ALL;
        }
    }

    let mut reg = registry().lock_save_irq();
    // Reap dead Weak partition entries left by exited tasks before admitting a new one.
    reg.retain(|&id, weak| id == PartitionId::ROOT.raw() || weak.strong_count() > 0);
    if reg.len() >= MAX_PARTITIONS {
        return Err(KernelError::NoMemory);
    }

    let new_id = alloc_partition_id(&reg)?;
    let name = format!("tgid-{tgid}");
    // Hard payload limit for partition-owned recovery checkpoints only.
    let quota = ArenaConfig::partition(64 * 1024 * 1024);
    let rec = Arc::new(PartitionRecord::new(new_id, name, tgid, caps, quota));
    reg.insert(new_id.raw(), Arc::downgrade(&rec));
    drop(reg);

    *task.partition_handle.lock_save_irq() = rec.clone();
    task.qos_packed.store(0, Ordering::Release);
    Ok(rec)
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
    let part = ensure_user_partition(task)?;
    if policy.allows_recovery()
        && !part
            .caps
            .lock_save_irq()
            .contains(PartitionCaps::FAULT_RECOVERY)
    {
        return Err(KernelError::NotPermitted);
    }

    if part.rt_budget.snapshot().1
        || part
            .rt_fault_state
            .lock_save_irq()
            .as_ref()
            .is_some_and(PartitionFaultState::is_quarantined)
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
            #[cfg(target_arch = "x86_64")]
            crate::arch::x86_64::cpu_ops::sanitize_fpu_area(&mut snapshot.fpu.bytes);
            Checkpoint::save(&mut fr.checkpoint, &part.quota, snapshot)
                .map_err(|_| KernelError::NoMemory)?;
            fr.policy = policy;
            fr.explicit = true;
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
            #[cfg(target_arch = "x86_64")]
            crate::arch::x86_64::cpu_ops::sanitize_fpu_area(&mut snapshot.fpu.bytes);
            Checkpoint::save(&mut fr.checkpoint, &part.quota, snapshot)
                .map_err(|_| KernelError::NoMemory)?;
            fr.policy = policy;
            fr.explicit = true;
            fr.restart_cold = cold;
            fr.budget = RecoveryBudget::new(max_restarts, 5_000_000_000);
        }
    }

    // Only discard pending recovery after a successful transition.
    fr.pending_recovered_ctx = None;
    let now_ns = monotonic_now_ns();
    let rt_cfg = match policy {
        FaultPolicy::FailClosed | FaultPolicy::PosixSigsegv | FaultPolicy::Userfaultfd => {
            Some(FaultPolicyConfig {
                action: FaultAction::KillPartition,
                max_recoveries_in_window: 0,
                window_ns: 1_000_000_000,
            })
        }
        FaultPolicy::SafeResumeCheckpoint => Some(FaultPolicyConfig {
            action: FaultAction::TrapToUserHandler,
            max_recoveries_in_window: if arg4 == 0 {
                8
            } else {
                u32::try_from(arg4.min(1024)).unwrap_or(1024)
            },
            window_ns: 1_000_000_000,
        }),
        FaultPolicy::RestartPartition => Some(FaultPolicyConfig {
            action: FaultAction::RestartPartition,
            max_recoveries_in_window: if arg4 == 0 {
                4
            } else {
                u32::try_from(arg4.min(256)).unwrap_or(256)
            },
            window_ns: 5_000_000_000,
        }),
    };
    if let Some(cfg) = rt_cfg
        && let Ok(rt_state) = PartitionFaultState::new(cfg, now_ns)
    {
        *part.rt_fault_state.lock_save_irq() = Some(rt_state);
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
    let part = ensure_user_partition(task)?;
    if !part
        .caps
        .lock_save_irq()
        .contains(PartitionCaps::FAULT_RECOVERY)
    {
        return Err(KernelError::NotPermitted);
    }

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
    if part.rt_budget.snapshot().1
        || part
            .rt_fault_state
            .lock_save_irq()
            .as_ref()
            .is_some_and(PartitionFaultState::is_quarantined)
    {
        return Err(KernelError::NotPermitted);
    }

    #[cfg(target_arch = "x86_64")]
    crate::arch::x86_64::cpu_ops::sanitize_fpu_area(&mut snapshot.fpu.bytes);
    let mut fr = task.fault_recovery.lock_save_irq();
    Checkpoint::save(&mut fr.checkpoint, &part.quota, snapshot)
        .map_err(|_| KernelError::NoMemory)?;
    Ok(0)
}

#[cfg(target_arch = "x86_64")]
fn cat_capabilities(f: &libkernel::cpu_features::CpuFeatures) -> CatCapabilities {
    CatCapabilities {
        cbm_len: f.cat_l3_cbm_bits,
        num_clos: u8::try_from(f.cat_l3_cos_max.saturating_add(1)).unwrap_or(u8::MAX),
        contiguous_cbm: !f.cat_l3_noncontiguous_cbm,
        cdp: false,
    }
}

/// How far L3 CAT way masks hold on this machine (`RT-M8.1`).
///
/// Safety partitions are admitted only on bare metal with a single L3 domain:
/// under a hypervisor the host owns the LLC, and with several L3 domains the
/// mask MSRs written by `program_qos_policy` reach only the calling CPU's
/// domain. A topology that cannot be read counts as several domains.
#[cfg(target_arch = "x86_64")]
fn cat_enforcement(f: &libkernel::cpu_features::CpuFeatures) -> CatEnforcement {
    use crate::arch::x86_64::{acpi, cpu_ops::cpuid};
    use libkernel::cpu_features::CpuVendor;

    let hypervisor = cpuid(1, 0).ecx & (1 << 31) != 0;
    let cache_leaf = match f.vendor {
        CpuVendor::Intel if cpuid(0, 0).eax >= 4 => Some(4),
        CpuVendor::Amd if cpuid(0x8000_0000, 0).eax >= 0x8000_001d => Some(0x8000_001d),
        _ => None,
    };
    let sharing = cache_leaf.and_then(|leaf| {
        (0..8)
            .map(|sub| cpuid(leaf, sub).eax)
            .take_while(|eax| eax & 0x1f != 0)
            .find_map(l3_sharing_from_cache_leaf)
    });
    let topo = acpi::topology();
    let domains = match (sharing, topo.source) {
        (None, _) | (_, acpi::TopologySource::SingleCpuFallback) => None,
        (Some(sharing), _) => l3_domains(topo.apic_ids(), sharing),
    };
    CatEnforcement::classify(
        f.flags.contains(CpuFeatureFlags::CAT_L3),
        hypervisor,
        domains,
    )
}

#[cfg(target_arch = "x86_64")]
fn current_cat_enforcement() -> CatEnforcement {
    cat_enforcement(&crate::arch::x86_64::cpu_ops::cpu_features())
}

#[cfg(not(target_arch = "x86_64"))]
fn current_cat_enforcement() -> CatEnforcement {
    CatEnforcement::Unavailable
}

#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
fn criticality(exclusive: bool) -> Criticality {
    if exclusive {
        Criticality::Safety
    } else {
        Criticality::BestEffort
    }
}

/// Admits `part` onto `req.clos` against every other live partition with
/// [`ClosMasks::admit`], returning the mask the CLOS holds afterwards. Callers
/// hold `CAT_ADMISSION` and pass its table as `masks`.
#[cfg(target_arch = "x86_64")]
fn admit_clos(
    masks: &ClosMasks,
    part: &Arc<PartitionRecord>,
    req: ClosRequest,
    f: &libkernel::cpu_features::CpuFeatures,
) -> Result<u32> {
    let live: Vec<Arc<PartitionRecord>> = {
        let reg = registry().lock_save_irq();
        reg.values()
            .filter_map(Weak::upgrade)
            .filter(|p| p.id != part.id)
            .collect()
    };
    let others: Vec<ClosMember> = live
        .iter()
        .map(|p| ClosMember {
            clos: p.qos.lock_save_irq().clos_id,
            criticality: criticality(p.cache_exclusive.load(Ordering::Acquire)),
        })
        .collect();
    masks
        .admit(cat_capabilities(f), cat_enforcement(f), req, &others)
        .map_err(|e| match e {
            // Out of free CLOS: the hardware is busy, not the request invalid.
            RtError::CapacityExceeded => KernelError::InUse,
            e => map_rt_err(e),
        })
}

/// Marks `task`'s partition as a cache-safety partition (`RT-M8.1`): from now on
/// no other partition may be given L3 ways overlapping its CBM, and it may not be
/// given ways another partition, or `CLOS 0`, already holds
/// (`prctl(PR_MOSS_SET_CACHE_EXCLUSIVE, 0|1)`).
///
/// Enabling fails with `EOPNOTSUPP` unless CAT can enforce exclusivity (bare
/// metal with one L3 domain), and re-validates the partition's current CLOS so
/// the flag is never set on a configuration that already violates it. Clearing
/// the flag always succeeds.
pub fn configure_cache_exclusive(task: &Task, exclusive: bool) -> Result<usize> {
    {
        let creds = task.creds.lock_save_irq();
        creds
            .caps()
            .check_capable(CapabilitiesFlags::CAP_SYS_ADMIN)?;
    }
    let part = ensure_user_partition(task)?;
    if !part
        .caps
        .lock_save_irq()
        .contains(PartitionCaps::QOS_CONTROL)
    {
        return Err(KernelError::NotPermitted);
    }
    #[cfg_attr(not(target_arch = "x86_64"), allow(unused_variables))]
    let masks = CAT_ADMISSION.lock_save_irq();
    if exclusive && !current_cat_enforcement().enforces_exclusivity() {
        return Err(KernelError::OpNotSupported);
    }
    #[cfg(target_arch = "x86_64")]
    if exclusive {
        let features = crate::arch::x86_64::cpu_ops::cpu_features();
        let clos = part.qos.lock_save_irq().clos_id;
        // On `CLOS 0` the partition holds no ways of its own yet; admission
        // runs when it is given a CLOS.
        if clos != 0 {
            let req = ClosRequest {
                clos,
                cbm: None,
                criticality: Criticality::Safety,
            };
            admit_clos(&masks, &part, req, &features)?;
        }
    }
    part.cache_exclusive.store(exclusive, Ordering::Release);
    Ok(0)
}

/// Configures `M6.5d` hardware QoS (`CLOSID`, `RMID`, `CAT_L3` CBM, `MBA` throttle)
/// on `task`'s partition (`prctl(PR_MOSS_SET_PARTITION_QOS, clos, rmid, cbm_mask, mba_pct)`).
///
/// With L3 CAT, a partition's CLOS is fixed once it leaves `CLOS 0` (moving
/// returns `EBUSY`), and every assignment passes `RT-M8.1` CAT admission.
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

    let part = ensure_user_partition(task)?;
    if !part
        .caps
        .lock_save_irq()
        .contains(PartitionCaps::QOS_CONTROL)
    {
        return Err(KernelError::NotPermitted);
    }

    // Serialises CAT admission with programming and publishing what it admitted.
    #[cfg_attr(not(target_arch = "x86_64"), allow(unused_variables, unused_mut))]
    let mut masks = CAT_ADMISSION.lock_save_irq();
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
        if raw_cbm_mask != 0 && features.flags.contains(CpuFeatureFlags::CAT_L3) {
            let mask = features
                .sanitize_cat_l3_mask(raw_cbm_mask)
                .ok_or(KernelError::InvalidValue)?;
            policy.l3_cbm_mask = mask;
        }
        // Any CLOS change is admitted, including a zero mask, which joins the
        // CLOS with the ways it already holds; the policy then records those
        // ways, not zero.
        if features.flags.contains(CpuFeatureFlags::CAT_L3)
            && let Some(eff_clos) = features.effective_clos_id(clos_id)
        {
            // Only the calling task is retagged; siblings and earlier children
            // keep the old CLOS in `qos_packed`. Keeping the CLOS fixed while
            // the record (held by all of them) lives keeps it visible here.
            let current = part.qos.lock_save_irq().clos_id;
            if current != 0 && current != eff_clos {
                return Err(KernelError::InUse);
            }
            let req = ClosRequest {
                clos: eff_clos,
                cbm: (raw_cbm_mask != 0).then_some(policy.l3_cbm_mask),
                criticality: criticality(part.cache_exclusive.load(Ordering::Acquire)),
            };
            policy.l3_cbm_mask = admit_clos(&masks, &part, req, &features)?;
        }
        if let Some(eff_clos) = features.effective_clos_id(clos_id) {
            let eff_rmid = features.clamp_rmid(rmid);
            policy.clos_id = eff_clos;
            policy.rmid = eff_rmid;
            let sanitized_cbm = (raw_cbm_mask != 0
                && features.flags.contains(CpuFeatureFlags::CAT_L3))
            .then_some(policy.l3_cbm_mask);
            let clamped_mba = if mba_delay_pct != 0 && features.mba_msr_base().is_some() {
                let d = mba_delay_pct.min(features.mba_max_delay_pct);
                policy.mba_delay_pct = d;
                Some(d)
            } else {
                None
            };
            crate::arch::x86_64::cpu_ops::program_qos_policy(
                eff_clos,
                eff_rmid,
                sanitized_cbm,
                clamped_mba,
            );
            if let Some(cbm) = sanitized_cbm {
                masks.record(eff_clos, cbm);
            }
        } else {
            policy.clos_id = 0;
            policy.rmid = 0;
        }
    }

    let packed = ((policy.clos_id as u32) << 16) | (policy.rmid as u32);
    *part.qos.lock_save_irq() = policy;
    part.qos_packed.store(packed, Ordering::Release);
    task.qos_packed.store(packed, Ordering::Release);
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

    if let Some(ref mut rt_state) = *part.rt_fault_state.lock_save_irq() {
        let outcome = rt_state.record_fault(now_ns);
        if matches!(outcome, FaultOutcome::Quarantined | FaultOutcome::Killed) {
            part.rt_budget.quarantine();
            part.health
                .lock_save_irq()
                .record_escalation(vector, fault_addr, now_ns);
            return FaultRecoveryOutcome::EscalateFailClosed;
        }
    }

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
            let Some(mut cp) = fr.checkpoint.as_ref().map(Checkpoint::get).cloned() else {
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
            let Some(mut cp) = fr.checkpoint.as_ref().map(Checkpoint::get).cloned() else {
                part.health
                    .lock_save_irq()
                    .record_escalation(vector, fault_addr, now_ns);
                return FaultRecoveryOutcome::EscalateFailClosed;
            };
            match fr.budget.record_fault(now_ns) {
                RecoveryDecision::Allow => {
                    // Restart retains live checkpoints, including those of sibling tasks.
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
            "qos: vendor={:?} pqe={} pqm={} pqm_l3={} max_rmid={} cat_l3={} mba={} cbm_bits={} cat_cos_max={} mba_cos_max={}",
            f.vendor,
            f.flags.contains(CpuFeatureFlags::PQE),
            f.flags.contains(CpuFeatureFlags::PQM),
            f.pqm_l3_supported,
            f.pqm_max_rmid,
            f.flags.contains(CpuFeatureFlags::CAT_L3),
            f.flags.contains(CpuFeatureFlags::MBA),
            f.cat_l3_cbm_bits,
            f.cat_l3_cos_max,
            f.mba_cos_max,
        )?;
    }

    writeln!(w, "cat: enforce={}", current_cat_enforcement().as_str())?;

    let snapshot: Vec<Arc<PartitionRecord>> = {
        let mut reg = registry().lock_save_irq();
        reg.retain(|&id, weak| id == PartitionId::ROOT.raw() || weak.strong_count() > 0);
        reg.values().filter_map(Weak::upgrade).collect()
    };
    writeln!(w, "partitions: count={}", snapshot.len())?;
    for part in snapshot {
        let policy = *part.policy.lock_save_irq();
        let caps = *part.caps.lock_save_irq();
        let qos = *part.qos.lock_save_irq();
        let quota = part.quota.stats();
        let health = *part.health.lock_save_irq();
        let (rt_budget, rt_quarantined, cbs_repl, cbs_throttled) = {
            let server = part.rt_cbs.lock_save_irq();
            let (budget, quarantined) = part.rt_budget.snapshot();
            let (repl, throttled) = server
                .server
                .as_ref()
                .map_or((0, false), |c| (c.replenishments, c.throttled));
            (budget, quarantined, repl, throttled)
        };
        let rt_faults = part
            .rt_fault_state
            .lock_save_irq()
            .as_ref()
            .map_or(0, |s| s.total_faults());
        writeln!(
            w,
            "  part[{}] name={} tgid={} state={} policy={:?} caps=0x{:x} clos={} rmid={} cbm=0x{:x} mba={} recoveries={} escalations={} warm_restarts={} cold_restarts={} cache_excl={} heap={}/{} reclaimed=0 checkpoint_rejections={} rt_quarantined={} rt_faults={} rt_budget={} cbs_repl={} cbs_throttled={}",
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
            part.cache_exclusive.load(Ordering::Relaxed),
            quota.live_bytes,
            part.quota.max_bytes(),
            quota.quota_rejections,
            rt_quarantined,
            rt_faults,
            rt_budget,
            cbs_repl,
            cbs_throttled,
        )?;
    }
    Ok(())
}
