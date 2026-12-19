use vstd::prelude::*;

verus! {

/// Maximum CPU share quota in parts-per-million (`SCX_MAX_QUOTA_PPM`).
pub spec const SCX_MAX_QUOTA_PPM: u32 = 1_000_000u32;

/// Core isolation classification (`AMC 20-193`).
#[derive(PartialEq, Eq)]
pub enum SpecCoreClass {
    GeneralPurpose,
    SafetyIsolated,
}

/// Scheduler class precedence hierarchy.
#[derive(PartialEq, Eq)]
pub enum SpecSchedClass {
    Arinc653,
    SchedDeadline,
    SchedFifo,
    SchedExt,
    Eevdf,
}

pub open spec fn spec_rank(c: SpecSchedClass) -> nat {
    match c {
        SpecSchedClass::Eevdf => 0,
        SpecSchedClass::SchedExt => 1,
        SpecSchedClass::SchedFifo => 2,
        SpecSchedClass::SchedDeadline => 3,
        SpecSchedClass::Arinc653 => 4,
    }
}

pub open spec fn spec_is_hard_rt(c: SpecSchedClass) -> bool {
    match c {
        SpecSchedClass::Arinc653 | SpecSchedClass::SchedDeadline | SpecSchedClass::SchedFifo => true,
        SpecSchedClass::SchedExt | SpecSchedClass::Eevdf => false,
    }
}

pub open spec fn spec_preempts(a: SpecSchedClass, b: SpecSchedClass) -> bool {
    spec_rank(a) > spec_rank(b)
}

/// Runnable class flags for a single dispatch decision.
pub struct SpecRunnable {
    pub arinc653: bool,
    pub sched_deadline: bool,
    pub sched_fifo: bool,
    pub sched_ext: bool,
    pub eevdf: bool,
}

pub open spec fn spec_any_hard_rt_runnable(r: SpecRunnable) -> bool {
    r.arinc653 || r.sched_deadline || r.sched_fifo
}

/// Watchdog state model.
pub struct SpecWatchdog {
    pub timeout_ns: u64,
    pub last_kick_ns: u64,
    pub tripped: bool,
}

pub open spec fn spec_sat_sub(now_ns: u64, last_ns: u64) -> u64 {
    if now_ns >= last_ns { (now_ns - last_ns) as u64 } else { 0u64 }
}

pub open spec fn spec_wd_tripped(wd: SpecWatchdog, now_ns: u64) -> bool {
    wd.tripped || spec_sat_sub(now_ns, wd.last_kick_ns) >= wd.timeout_ns
}

pub open spec fn spec_wd_check(wd: SpecWatchdog, now_ns: u64) -> SpecWatchdog {
    SpecWatchdog {
        timeout_ns: wd.timeout_ns,
        last_kick_ns: wd.last_kick_ns,
        tripped: spec_wd_tripped(wd, now_ns),
    }
}

pub open spec fn spec_wd_reset(wd: SpecWatchdog, now_ns: u64) -> SpecWatchdog {
    SpecWatchdog {
        timeout_ns: wd.timeout_ns,
        last_kick_ns: now_ns,
        tripped: false,
    }
}

/// Class selection specification matching `libkernel_rt::sched_ext::select_next_class`.
pub open spec fn spec_select_next(
    core_class: SpecCoreClass,
    r: SpecRunnable,
    scx_attached: bool,
    grant_active: bool,
    wd: SpecWatchdog,
    now_ns: u64,
) -> SpecSchedClass {
    if r.arinc653 {
        SpecSchedClass::Arinc653
    } else if r.sched_deadline {
        SpecSchedClass::SchedDeadline
    } else if r.sched_fifo {
        SpecSchedClass::SchedFifo
    } else if core_class == SpecCoreClass::SafetyIsolated {
        SpecSchedClass::Eevdf
    } else if spec_wd_tripped(wd, now_ns) {
        SpecSchedClass::Eevdf
    } else if scx_attached && grant_active && r.sched_ext {
        SpecSchedClass::SchedExt
    } else {
        SpecSchedClass::Eevdf
    }
}

/// Prove priority ceiling and strict precedence: every hard-RT class strictly
/// preempts `SchedExt`, and `SchedExt` never preempts any hard-RT class.
pub proof fn lemma_priority_ceiling_order(c: SpecSchedClass)
    ensures
        spec_is_hard_rt(c) ==> spec_preempts(c, SpecSchedClass::SchedExt),
        spec_is_hard_rt(c) ==> !spec_preempts(SpecSchedClass::SchedExt, c),
        spec_preempts(SpecSchedClass::Arinc653, SpecSchedClass::SchedDeadline),
        spec_preempts(SpecSchedClass::SchedDeadline, SpecSchedClass::SchedFifo),
        spec_preempts(SpecSchedClass::SchedFifo, SpecSchedClass::SchedExt),
        spec_preempts(SpecSchedClass::SchedExt, SpecSchedClass::Eevdf),
{
}

/// Prove `SafetyIsolated` cores never execute `SchedExt` under any runnable set,
/// attach state, grant state, or watchdog state.
pub proof fn lemma_safety_core_excludes_sched_ext(
    r: SpecRunnable,
    scx_attached: bool,
    grant_active: bool,
    wd: SpecWatchdog,
    now_ns: u64,
)
    ensures
        spec_select_next(SpecCoreClass::SafetyIsolated, r, scx_attached, grant_active, wd, now_ns)
            != SpecSchedClass::SchedExt,
{
}

/// Prove any runnable hard-RT task unconditionally preempts `SchedExt` and `EEVDF`.
pub proof fn lemma_hard_rt_preempts_sched_ext(
    core_class: SpecCoreClass,
    r: SpecRunnable,
    scx_attached: bool,
    grant_active: bool,
    wd: SpecWatchdog,
    now_ns: u64,
)
    requires
        spec_any_hard_rt_runnable(r),
    ensures
        spec_is_hard_rt(spec_select_next(core_class, r, scx_attached, grant_active, wd, now_ns)),
        spec_select_next(core_class, r, scx_attached, grant_active, wd, now_ns)
            != SpecSchedClass::SchedExt,
        spec_preempts(
            spec_select_next(core_class, r, scx_attached, grant_active, wd, now_ns),
            SpecSchedClass::SchedExt,
        ),
{
}

/// Prove that once a watchdog trips (or expires), dispatch unconditionally
/// falls back to `EEVDF` when no hard-RT task is runnable, and remains latched
/// across any subsequent timestamp until explicit reset.
pub proof fn lemma_watchdog_fallback_latched(
    r: SpecRunnable,
    scx_attached: bool,
    grant_active: bool,
    wd: SpecWatchdog,
    t_trip: u64,
    t_later: u64,
)
    requires
        !spec_any_hard_rt_runnable(r),
        spec_wd_tripped(wd, t_trip),
    ensures
        spec_select_next(SpecCoreClass::GeneralPurpose, r, scx_attached, grant_active, wd, t_trip)
            == SpecSchedClass::Eevdf,
        spec_wd_check(wd, t_trip).tripped,
        spec_wd_tripped(spec_wd_check(wd, t_trip), t_later),
        spec_select_next(
            SpecCoreClass::GeneralPurpose,
            r,
            true,
            true,
            spec_wd_check(wd, t_trip),
            t_later,
        ) == SpecSchedClass::Eevdf,
        !spec_wd_reset(spec_wd_check(wd, t_trip), t_later).tripped,
{
}

/// Revocable CPU grant specification.
pub struct SpecGrant {
    pub cpu_quota_ppm: u32,
    pub core_mask: u64,
    pub revoked: bool,
}

pub open spec fn spec_grant_valid(g: SpecGrant, safety_mask: u64) -> bool {
    !g.revoked
        && g.cpu_quota_ppm > 0u32
        && g.cpu_quota_ppm <= SCX_MAX_QUOTA_PPM
        && g.core_mask != 0u64
        && (g.core_mask & safety_mask) == 0u64
}

pub open spec fn spec_grant_bounded_by(child: SpecGrant, parent: SpecGrant, safety_mask: u64) -> bool {
    spec_grant_valid(child, safety_mask)
        && !parent.revoked
        && child.cpu_quota_ppm <= parent.cpu_quota_ppm
        && (child.core_mask & !parent.core_mask) == 0u64
}

pub open spec fn spec_attach_allowed(
    core_class: SpecCoreClass,
    core_id: u8,
    grant: SpecGrant,
    safety_mask: u64,
) -> bool {
    core_class == SpecCoreClass::GeneralPurpose
        && core_id < 64u8
        && ((safety_mask & (1u64 << core_id)) == 0u64)
        && spec_grant_valid(grant, safety_mask)
        && ((grant.core_mask & (1u64 << core_id)) != 0u64)
}

proof fn lemma_bv_subset_transitive(a: u64, b: u64, c: u64)
    by (bit_vector)
    requires
        (a & !b) == 0u64,
        (b & !c) == 0u64,
    ensures
        (a & !c) == 0u64,
{
}

proof fn lemma_bv_disjoint_subset(a: u64, b: u64, safety: u64)
    by (bit_vector)
    requires
        (a & !b) == 0u64,
        (b & safety) == 0u64,
    ensures
        (a & safety) == 0u64,
{
}

proof fn lemma_bv_disjoint_bit(mask: u64, safety: u64, core_id: u8)
    by (bit_vector)
    requires
        core_id < 64u8,
        (mask & safety) == 0u64,
        (mask & (1u64 << core_id)) != 0u64,
    ensures
        (safety & (1u64 << core_id)) == 0u64,
{
}

/// Prove grant non-amplification across a two-step hierarchy (`root -> child -> grandchild`):
/// quota never exceeds parent or root, core masks stay subsets, and safety cores
/// remain excluded.
pub proof fn lemma_grant_chain_non_amplification(
    root: SpecGrant,
    child: SpecGrant,
    grandchild: SpecGrant,
    safety_mask: u64,
)
    requires
        spec_grant_valid(root, safety_mask),
        spec_grant_bounded_by(child, root, safety_mask),
        spec_grant_bounded_by(grandchild, child, safety_mask),
    ensures
        spec_grant_bounded_by(grandchild, root, safety_mask),
        grandchild.cpu_quota_ppm <= child.cpu_quota_ppm,
        grandchild.cpu_quota_ppm <= root.cpu_quota_ppm,
        (grandchild.core_mask & safety_mask) == 0u64,
{
    lemma_bv_subset_transitive(grandchild.core_mask, child.core_mask, root.core_mask);
    lemma_bv_disjoint_subset(grandchild.core_mask, root.core_mask, safety_mask);
}

/// Prove attach admission implies general-purpose core outside `safety_mask`.
pub proof fn lemma_attach_excludes_safety_core(
    core_class: SpecCoreClass,
    core_id: u8,
    grant: SpecGrant,
    safety_mask: u64,
)
    ensures
        spec_attach_allowed(core_class, core_id, grant, safety_mask) ==> (
            core_class == SpecCoreClass::GeneralPurpose
                && core_id < 64u8
                && (safety_mask & (1u64 << core_id)) == 0u64
                && (grant.core_mask & safety_mask) == 0u64
        ),
{
    if spec_attach_allowed(core_class, core_id, grant, safety_mask) {
        lemma_bv_disjoint_bit(grant.core_mask, safety_mask, core_id);
    }
}

/// Prove sibling quota conservation: if `used + child_quota <= parent_quota`,
/// adding `child_quota` cannot exceed `parent_quota` or overflow `u64`.
pub proof fn lemma_sibling_quota_conserved(used: u64, child_quota: u32, parent_quota: u32)
    requires
        used + (child_quota as u64) <= (parent_quota as u64),
    ensures
        used <= (parent_quota as u64),
        (child_quota as u64) <= (parent_quota as u64),
        used + (child_quota as u64) <= (SCX_MAX_QUOTA_PPM as u64) || parent_quota > SCX_MAX_QUOTA_PPM,
{
}

} // verus!
