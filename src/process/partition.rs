//! INTEGRITY-style isolation partition kernel facade backed by the pure-safe
//! `#![forbid(unsafe_code)]` crate [`libkernel_partition`].

use alloc::{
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
use libkernel::fault_recovery::{FaultPolicy, RecoveryDecision};
use libkernel::partition::{HealthStatus, PartitionCaps, PartitionId, PartitionQosPolicy};
use libkernel::proc::caps::CapabilitiesFlags;
pub use libkernel_partition::FaultRecoveryOutcome;
use libkernel_partition::{
    CbsChargeResult, Checkpoint, DEFAULT_PARTITION_QUOTA_BYTES, PartitionReportRow,
    PartitionRtErrorKind, PartitionTable, build_policy_budgets, charge_cbs_server,
    classify_rt_error, format_partition_report_row, is_valid_user_addr, pack_qos_ids,
    to_rt_partition_id,
};
#[cfg(target_arch = "x86_64")]
use libkernel_partition::{criticality_for_exclusive, unpack_qos_ids};
#[cfg(target_arch = "x86_64")]
use libkernel_rt::cache_partition::{
    CatCapabilities, ClosMember, ClosRequest, Criticality, l3_domains, l3_sharing_from_cache_leaf,
};
use libkernel_rt::{
    RtError,
    cache_partition::{CatEnforcement, ClosMasks},
    cbs::{CBS_BANDWIDTH_SCALE, CbsParams, CbsServerState, admission_check},
    fault_policy::{AtomicPartitionBudget, FaultOutcome, PartitionFaultState},
    partition::{PartitionAclMatrix, PartitionId as RtPartitionId},
};

use crate::arch::UserContextOps;
use crate::drivers::timer::uptime;
use crate::process::Task;
use crate::process::ctx::UserCtx;
use crate::process::thread_group::signal::{SigId, SigSet};
use crate::sync::{OnceLock, SpinLock};

#[cfg(target_arch = "x86_64")]
const USER_ADDR_LIMIT: u64 = 0x0000_8000_0000_0000;
#[cfg(not(target_arch = "x86_64"))]
const USER_ADDR_LIMIT: u64 = 0x0001_0000_0000_0000;

/// Per-task `RT-M6.4` fault-recovery state attached to [`Task`].
pub type TaskFaultRecovery = libkernel_partition::TaskFaultRecovery<UserCtx>;

/// Registered INTEGRITY-style isolation partition with capability bounds,
/// memory quota, hardware QoS (`M6.5d`), and Health Monitor telemetry (`RT-M5`).
pub struct PartitionRecord {
    pub id: PartitionId,
    pub name: String,
    pub owner_tgid: AtomicU64,
    pub caps: SpinLock<PartitionCaps>,
    pub policy: SpinLock<FaultPolicy>,
    pub qos: SpinLock<PartitionQosPolicy>,
    pub qos_packed: AtomicU32,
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
static PARTITIONS: OnceLock<SpinLock<PartitionTable<Weak<PartitionRecord>>>> = OnceLock::new();
static PARTITION_ACL: OnceLock<SpinLock<PartitionAclMatrix>> = OnceLock::new();
static CAT_ADMISSION: SpinLock<ClosMasks> = SpinLock::new(ClosMasks::new());

fn map_rt_kind(kind: PartitionRtErrorKind) -> KernelError {
    match kind {
        PartitionRtErrorKind::NotPermitted => KernelError::NotPermitted,
        PartitionRtErrorKind::InUse => KernelError::InUse,
        PartitionRtErrorKind::OpNotSupported => KernelError::OpNotSupported,
        PartitionRtErrorKind::InvalidValue => KernelError::InvalidValue,
    }
}

fn map_rt_err(err: RtError) -> KernelError {
    map_rt_kind(classify_rt_error(err))
}

fn acl_matrix() -> &'static SpinLock<PartitionAclMatrix> {
    PARTITION_ACL.get_or_init(|| SpinLock::new(PartitionAclMatrix::deny_all()))
}

fn to_rt_id(id: u32) -> Result<RtPartitionId> {
    to_rt_partition_id(id).map_err(map_rt_kind)
}

pub fn partition_acl_op(task: &Task, op: u32, dst_part_id: u32) -> Result<usize> {
    match op {
        3 => Ok(ensure_user_partition(task)?.id.raw() as usize),
        0 => {
            let src = to_rt_id(partition_for_task(task).id.raw())?;
            let dst = to_rt_id(dst_part_id)?;
            acl_matrix()
                .lock_save_irq()
                .check_ipc(src, dst)
                .map_err(map_rt_err)?;
            Ok(0)
        }
        1 | 2 => {
            task.creds
                .lock_save_irq()
                .caps()
                .check_capable(CapabilitiesFlags::CAP_SYS_ADMIN)?;
            let src = to_rt_id(partition_for_task(task).id.raw())?;
            let dst = to_rt_id(dst_part_id)?;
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

pub fn configure_partition_cbs(task: &Task, runtime_ns: u64, period_ns: u64) -> Result<usize> {
    task.creds
        .lock_save_irq()
        .caps()
        .check_capable(CapabilitiesFlags::CAP_SYS_ADMIN)?;
    let part = ensure_user_partition(task)?;
    let params = CbsParams {
        runtime_ns,
        period_ns,
    };
    let _ = admission_check(&[params], (CBS_BANDWIDTH_SCALE * 95) / 100).map_err(map_rt_err)?;
    let waiters = replace_cbs(&part, params)?;
    crate::sched::recheck_cbs(waiters);
    crate::sched::request_yield();
    Ok(0)
}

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

pub fn charge_cbs_runtime(task: &Task, elapsed_ns: u64) -> CbsDispatch {
    let part = task.partition_handle.lock_save_irq();
    if part.id == PartitionId::ROOT {
        return CbsDispatch::Ready(None);
    }
    let mut server = part.rt_cbs.lock_save_irq();
    let Some(srv) = server.server.as_mut() else {
        return CbsDispatch::Ready(None);
    };
    let (decision, budget_dirty) = charge_cbs_server(srv, monotonic_now_ns(), elapsed_ns);
    if budget_dirty {
        let _ = part.rt_budget.replenish(srv.remaining_budget_ns);
    }
    match decision {
        CbsChargeResult::Throttled { until_refill } => {
            let cpu = crate::kernel::cpu_id::CpuId::this().value();
            server.waiters[cpu / 8] |= 1 << (cpu % 8);
            CbsDispatch::Throttled(until_refill)
        }
        CbsChargeResult::Ready(window) => CbsDispatch::Ready(window),
    }
}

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

fn registry() -> &'static SpinLock<PartitionTable<Weak<PartitionRecord>>> {
    PARTITIONS.get_or_init(|| {
        let mut table = PartitionTable::new();
        table.insert(PartitionId::ROOT.raw(), Arc::downgrade(&root_partition()));
        SpinLock::new(table)
    })
}

#[inline]
pub fn partition_for_task(task: &Task) -> Arc<PartitionRecord> {
    task.partition_handle.lock_save_irq().clone()
}

#[cfg(target_arch = "x86_64")]
#[inline]
pub fn task_qos_ids(task: &Task) -> (u16, u16) {
    unpack_qos_ids(task.qos_packed.load(Ordering::Relaxed))
}

pub fn ensure_user_partition(task: &Task) -> Result<Arc<PartitionRecord>> {
    {
        let current = task.partition_handle.lock_save_irq();
        if current.id != PartitionId::ROOT {
            return Ok(current.clone());
        }
    }
    let tgid = task.process.tgid.value() as u64;
    let caps = if task
        .creds
        .lock_save_irq()
        .caps()
        .is_capable(CapabilitiesFlags::CAP_SYS_ADMIN)
    {
        PartitionCaps::ROOT_ALL
    } else {
        PartitionCaps::USER_DEFAULT
    };

    let mut reg = registry().lock_save_irq();
    reg.reap(|w| w.strong_count() > 0);
    if reg.is_full() {
        return Err(KernelError::NoMemory);
    }
    let new_id = reg.alloc_id().ok_or(KernelError::NoMemory)?;
    let rec = Arc::new(PartitionRecord::new(
        new_id,
        format!("tgid-{tgid}"),
        tgid,
        caps,
        ArenaConfig::partition(DEFAULT_PARTITION_QUOTA_BYTES),
    ));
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

fn check_quarantined(part: &PartitionRecord) -> Result<()> {
    if part.rt_budget.snapshot().1
        || part
            .rt_fault_state
            .lock_save_irq()
            .as_ref()
            .is_some_and(PartitionFaultState::is_quarantined)
    {
        return Err(KernelError::NotPermitted);
    }
    Ok(())
}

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
    check_quarantined(&part)?;

    let (budget, rt_cfg) = build_policy_budgets(policy, arg4);
    let mut fr = task.fault_recovery.lock_save_irq();
    match policy {
        FaultPolicy::FailClosed | FaultPolicy::PosixSigsegv | FaultPolicy::Userfaultfd => {
            fr.checkpoint = None;
            fr.restart_cold = false;
        }
        FaultPolicy::SafeResumeCheckpoint => {
            if arg2 != 0 {
                if !is_valid_user_addr(arg2, USER_ADDR_LIMIT) {
                    return Err(KernelError::InvalidValue);
                }
                set_user_ip(&mut snapshot, arg2);
            }
            if arg3 != 0 {
                if !is_valid_user_addr(arg3, USER_ADDR_LIMIT) {
                    return Err(KernelError::InvalidValue);
                }
                snapshot.set_stack_pointer(arg3 as usize);
            }
            #[cfg(target_arch = "x86_64")]
            crate::arch::x86_64::cpu_ops::sanitize_fpu_area(&mut snapshot.fpu.bytes);
            Checkpoint::save(&mut fr.checkpoint, &part.quota, snapshot)
                .map_err(|_| KernelError::NoMemory)?;
            fr.restart_cold = false;
        }
        FaultPolicy::RestartPartition => {
            if arg3 != 0 {
                if !is_valid_user_addr(arg3, USER_ADDR_LIMIT) {
                    return Err(KernelError::InvalidValue);
                }
                set_user_ip(&mut snapshot, arg3);
            }
            #[cfg(target_arch = "x86_64")]
            crate::arch::x86_64::cpu_ops::sanitize_fpu_area(&mut snapshot.fpu.bytes);
            Checkpoint::save(&mut fr.checkpoint, &part.quota, snapshot)
                .map_err(|_| KernelError::NoMemory)?;
            fr.restart_cold = (arg2 & 1) != 0;
        }
    }
    fr.policy = policy;
    fr.explicit = true;
    fr.budget = budget;
    fr.pending_recovered_ctx = None;

    if let Ok(rt_state) = PartitionFaultState::new(rt_cfg, monotonic_now_ns()) {
        *part.rt_fault_state.lock_save_irq() = Some(rt_state);
    }
    *part.policy.lock_save_irq() = policy;
    Ok(0)
}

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
        if !is_valid_user_addr(custom_rip, USER_ADDR_LIMIT) {
            return Err(KernelError::InvalidValue);
        }
        set_user_ip(&mut snapshot, custom_rip);
    }
    if custom_rsp != 0 {
        if !is_valid_user_addr(custom_rsp, USER_ADDR_LIMIT) {
            return Err(KernelError::InvalidValue);
        }
        snapshot.set_stack_pointer(custom_rsp as usize);
    }
    check_quarantined(&part)?;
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

#[cfg(target_arch = "x86_64")]
fn admit_clos(
    masks: &ClosMasks,
    part: &Arc<PartitionRecord>,
    req: ClosRequest,
    f: &libkernel::cpu_features::CpuFeatures,
) -> Result<u32> {
    let others: Vec<ClosMember> = registry()
        .lock_save_irq()
        .snapshot_live(Weak::upgrade)
        .into_iter()
        .filter(|p| p.id != part.id)
        .map(|p| ClosMember {
            clos: p.qos.lock_save_irq().clos_id,
            criticality: criticality_for_exclusive(p.cache_exclusive.load(Ordering::Acquire)),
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

pub fn configure_cache_exclusive(task: &Task, exclusive: bool) -> Result<usize> {
    task.creds
        .lock_save_irq()
        .caps()
        .check_capable(CapabilitiesFlags::CAP_SYS_ADMIN)?;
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

pub fn configure_partition_qos(
    task: &Task,
    clos_id: u16,
    rmid: u16,
    raw_cbm_mask: u32,
    mba_delay_pct: u16,
) -> Result<usize> {
    task.creds
        .lock_save_irq()
        .caps()
        .check_capable(CapabilitiesFlags::CAP_SYS_ADMIN)?;
    let part = ensure_user_partition(task)?;
    if !part
        .caps
        .lock_save_irq()
        .contains(PartitionCaps::QOS_CONTROL)
    {
        return Err(KernelError::NotPermitted);
    }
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
            policy.l3_cbm_mask = features
                .sanitize_cat_l3_mask(raw_cbm_mask)
                .ok_or(KernelError::InvalidValue)?;
        }
        if features.flags.contains(CpuFeatureFlags::CAT_L3)
            && let Some(eff_clos) = features.effective_clos_id(clos_id)
        {
            let current = part.qos.lock_save_irq().clos_id;
            if current != 0 && current != eff_clos {
                return Err(KernelError::InUse);
            }
            let req = ClosRequest {
                clos: eff_clos,
                cbm: (raw_cbm_mask != 0).then_some(policy.l3_cbm_mask),
                criticality: criticality_for_exclusive(
                    part.cache_exclusive.load(Ordering::Acquire),
                ),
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

    let packed = pack_qos_ids(policy.clos_id, policy.rmid);
    *part.qos.lock_save_irq() = policy;
    part.qos_packed.store(packed, Ordering::Release);
    task.qos_packed.store(packed, Ordering::Release);
    let mut h = part.health.lock_save_irq();
    h.qos_updates = h.qos_updates.saturating_add(1);
    h.last_transition_ns = monotonic_now_ns();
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

    if let Some(ref mut rt_state) = *part.rt_fault_state.lock_save_irq()
        && matches!(
            rt_state.record_fault(now_ns),
            FaultOutcome::Quarantined | FaultOutcome::Killed
        )
    {
        part.rt_budget.quarantine();
        part.health
            .lock_save_irq()
            .record_escalation(vector, fault_addr, now_ns);
        return FaultRecoveryOutcome::EscalateFailClosed;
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
        reg.reap(|w| w.strong_count() > 0);
        reg.snapshot_live(Weak::upgrade)
    };
    writeln!(w, "partitions: count={}", snapshot.len())?;
    for part in snapshot {
        let quota = part.quota.stats();
        let (rt_budget, rt_quarantined) = part.rt_budget.snapshot();
        let (cbs_replenishments, cbs_throttled) = part
            .rt_cbs
            .lock_save_irq()
            .server
            .as_ref()
            .map_or((0, false), |c| (c.replenishments, c.throttled));
        let rt_faults = part
            .rt_fault_state
            .lock_save_irq()
            .as_ref()
            .map_or(0, |s| s.total_faults());
        format_partition_report_row(
            w,
            &PartitionReportRow {
                id: part.id.raw(),
                name: &part.name,
                owner_tgid: part.owner_tgid.load(Ordering::Relaxed),
                health: *part.health.lock_save_irq(),
                policy: *part.policy.lock_save_irq(),
                caps: *part.caps.lock_save_irq(),
                qos: *part.qos.lock_save_irq(),
                cache_exclusive: part.cache_exclusive.load(Ordering::Relaxed),
                heap_live_bytes: quota.live_bytes,
                heap_max_bytes: part.quota.max_bytes(),
                checkpoint_rejections: quota.quota_rejections,
                rt_quarantined,
                rt_faults,
                rt_budget,
                cbs_replenishments,
                cbs_throttled,
            },
        )?;
    }
    Ok(())
}
