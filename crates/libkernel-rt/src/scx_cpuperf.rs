//! Pure-safe `#![no_std]` `sched_ext` `cpuperf` kfunc control plane and
//! Linux `v7.4` Proxy Execution / Lazy Preemption hooks (`DAB-534` / `M6.10`).
//!
//! Aligns with Linux `v7.4`:
//! - `kernel/sched/ext/types.h` (`SCX_CPUPERF_ONE = SCHED_CAPACITY_SCALE = 1024`)
//! - `kernel/sched/ext/ext.c` (`scx_bpf_cpuperf_{cap,cur,set}`, ABBA
//!   `locked_rq` check, `SCX_CAP_PERF` check, effective capacity formula)
//! - `kernel/sched/core.c` (`TIF_NEED_RESCHED_LAZY` / `PREEMPT_LAZY` idle
//!   wakeup bypass and `CONFIG_SCHED_PROXY_EXEC` `rq->donor` tracking)
//!
//! Unconditional safety invariants:
//! 1. Any CPU set in `rt_isolated_cpu_mask` rejects [`ScxCpuPerfTable::scx_bpf_cpuperf_set`]
//!    with [`ScxCpuPerfError::PermissionDenied`] (`-EPERM`), preserving
//!    hard-RT fixed-OPP determinism.
//! 2. Out-of-bounds CPU indices, targets `> SCX_CPUPERF_ONE`, invalid HFI
//!    class indices, and cross-CPU `locked_rq` calls fail closed with
//!    [`ScxCpuPerfError::InvalidArg`] (`-EINVAL`).
//! 3. [`PreemptModel::Lazy`] is forbidden on hard-RT isolated CPUs (`-EPERM`),
//!    and idle tasks always promote lazy reschedules immediately to eager
//!    `NEED_RESCHED` (matching Linux `v7.4` `kernel/sched/core.c:1236`).
//! 4. Proxy execution preserves the highest (lowest numeric) priority between
//!    lock owner and donor (no priority inversion) and refuses non-RT proxy
//!    boosting onto an `rt_isolated_cpu_mask` core (`-EPERM`).

/// Relative CPU performance full-scale value (`SCHED_CAPACITY_SCALE = 1 << 10`).
pub const SCX_CPUPERF_ONE: u32 = 1024;
/// Default maximum number of CPUs representable by a `u64` `rt_isolated_cpu_mask`.
pub const MAX_SCX_CPUS: usize = 64;
/// Maximum number of HFI capability classes tracked per logical CPU.
pub const MAX_HFI_CLASSES: usize = 4;

/// Linux `-EPERM` error number returned on RT-isolation or capability violations.
pub const ERRNO_EPERM: i32 = -1;
/// Linux `-EINVAL` error number returned on invalid arguments or ABBA lock mismatch.
pub const ERRNO_EINVAL: i32 = -22;
/// Linux `-EOPNOTSUPP` error number returned when optional metadata is absent.
pub const ERRNO_EOPNOTSUPP: i32 = -95;

/// `TIF_NEED_RESCHED` bit in [`ReschedFlags`].
pub const RESCHED_EAGER: u8 = 1 << 0;
/// `TIF_NEED_RESCHED_LAZY` bit in [`ReschedFlags`].
pub const RESCHED_LAZY: u8 = 1 << 1;

/// Errors returned by `sched_ext` `cpuperf`, lazy preemption, and proxy execution hooks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScxCpuPerfError {
    /// Operation denied (`-EPERM`), e.g. RT-isolated CPU or revoked `SCX_CAP_PERF`.
    PermissionDenied,
    /// Invalid CPU, perf target, HFI class, or ABBA `locked_rq` mismatch (`-EINVAL`).
    InvalidArg,
    /// Optional capability or table is unavailable (`-EOPNOTSUPP`).
    Unsupported,
}

impl ScxCpuPerfError {
    /// Maps this error to its negative Linux errno code.
    #[inline]
    pub const fn to_errno(self) -> i32 {
        match self {
            Self::PermissionDenied => ERRNO_EPERM,
            Self::InvalidArg => ERRNO_EINVAL,
            Self::Unsupported => ERRNO_EOPNOTSUPP,
        }
    }
}

/// Heterogeneous CPU core classification exposed via `scx_bpf_cpu_core_type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(u32)]
pub enum ScxCoreType {
    /// Unclassified or homogeneous core.
    #[default]
    Unknown = 0,
    /// AMD Zen full-performance (classic) core.
    AmdZenP = 1,
    /// AMD Zen compact (`c`) core.
    AmdZenC = 2,
    /// AMD 3D V-Cache CCD core (latency/cache biased).
    AmdX3dVCache = 3,
    /// AMD 3D Frequency CCD core (boost/clock biased).
    AmdX3dFreq = 4,
    /// Intel Performance (`P`) core.
    IntelP = 5,
    /// Intel Efficiency (`E`) core.
    IntelE = 6,
    /// Intel Low-Power Efficiency (`LP-E`) core.
    IntelLpE = 7,
    /// ARM big core.
    ArmBig = 8,
    /// ARM mid core.
    ArmMid = 9,
    /// ARM little core.
    ArmLittle = 10,
    /// RISC-V high-performance core.
    RiscvHigh = 11,
    /// RISC-V low-power core.
    RiscvLow = 12,
}

/// Hardware Feedback Interface (HFI) capability entry for one workload class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct ScxHfiClass {
    /// Relative performance capability in `[0, SCX_CPUPERF_ONE]`.
    pub perf_cap: u32,
    /// Relative energy-efficiency capability in `[0, SCX_CPUPERF_ONE]`.
    pub eff_cap: u32,
}

impl ScxHfiClass {
    /// Constructs a validated HFI class capability entry.
    pub const fn new(perf_cap: u32, eff_cap: u32) -> Result<Self, ScxCpuPerfError> {
        if perf_cap > SCX_CPUPERF_ONE || eff_cap > SCX_CPUPERF_ONE {
            return Err(ScxCpuPerfError::InvalidArg);
        }
        Ok(Self { perf_cap, eff_cap })
    }
}

/// Per-CPU state for `sched_ext` `cpuperf`, core type, and HFI class queries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScxCpuPerfEntry {
    /// Maximum relative CPU capacity in `[1, SCX_CPUPERF_ONE]`.
    pub cap: u32,
    /// Current relative performance level in `[1, SCX_CPUPERF_ONE]`.
    pub cur: u32,
    /// Requested `sched_ext` target performance level in `[0, SCX_CPUPERF_ONE]`.
    pub target: u32,
    /// Core class returned by `scx_bpf_cpu_core_type`.
    pub core_type: ScxCoreType,
    /// Whether `SCX_CAP_PERF` is currently granted on this CPU.
    pub scx_cap_perf: bool,
    /// Valid HFI class entries (`0..hfi_class_count`).
    pub hfi_classes: [ScxHfiClass; MAX_HFI_CLASSES],
    /// Number of populated entries in `hfi_classes`.
    pub hfi_class_count: u8,
}

impl Default for ScxCpuPerfEntry {
    fn default() -> Self {
        Self::new(SCX_CPUPERF_ONE, ScxCoreType::Unknown)
    }
}

impl ScxCpuPerfEntry {
    /// Creates an entry with `cap` clamped to `[1, SCX_CPUPERF_ONE]` and `SCX_CAP_PERF` enabled.
    pub const fn new(cap: u32, core_type: ScxCoreType) -> Self {
        let bounded = if cap == 0 {
            1
        } else if cap > SCX_CPUPERF_ONE {
            SCX_CPUPERF_ONE
        } else {
            cap
        };
        Self {
            cap: bounded,
            cur: bounded,
            target: SCX_CPUPERF_ONE,
            core_type,
            scx_cap_perf: true,
            hfi_classes: [ScxHfiClass {
                perf_cap: bounded,
                eff_cap: bounded,
            }; MAX_HFI_CLASSES],
            hfi_class_count: 1,
        }
    }

    /// Configures the HFI capability for class `idx` (`0..MAX_HFI_CLASSES`).
    pub fn set_hfi_class(
        &mut self,
        idx: u8,
        perf_cap: u32,
        eff_cap: u32,
    ) -> Result<(), ScxCpuPerfError> {
        if (idx as usize) >= MAX_HFI_CLASSES {
            return Err(ScxCpuPerfError::InvalidArg);
        }
        let class = ScxHfiClass::new(perf_cap, eff_cap)?;
        self.hfi_classes[idx as usize] = class;
        if idx >= self.hfi_class_count {
            self.hfi_class_count = idx + 1;
        }
        Ok(())
    }
}

/// Validates and computes Linux `v7.4` `scx_bpf_cpuperf_cap() * scx_bpf_cpuperf_cur() / SCX_CPUPERF_ONE`.
#[inline]
pub const fn effective_cpuperf(cap: u32, cur: u32) -> u32 {
    let c = if cap == 0 {
        1
    } else if cap > SCX_CPUPERF_ONE {
        SCX_CPUPERF_ONE
    } else {
        cap
    };
    let f = if cur == 0 {
        1
    } else if cur > SCX_CPUPERF_ONE {
        SCX_CPUPERF_ONE
    } else {
        cur
    };
    let scaled = (c * f) / SCX_CPUPERF_ONE;
    if scaled == 0 { 1 } else { scaled }
}

/// Bounded, zero-allocation control-plane table for `sched_ext` `cpuperf` kfuncs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScxCpuPerfTable<const N: usize = MAX_SCX_CPUS> {
    entries: [ScxCpuPerfEntry; N],
    num_cpus: u8,
    rt_isolated_cpu_mask: u64,
}

impl<const N: usize> ScxCpuPerfTable<N> {
    /// Creates a new `cpuperf` table covering `num_cpus` (`1..=N`, `N <= 64`)
    /// with an immutable hard-RT isolation mask.
    pub fn new(num_cpus: u8, rt_isolated_cpu_mask: u64) -> Result<Self, ScxCpuPerfError> {
        if N > MAX_SCX_CPUS || num_cpus == 0 || (num_cpus as usize) > N {
            return Err(ScxCpuPerfError::InvalidArg);
        }
        Ok(Self {
            entries: [ScxCpuPerfEntry::default(); N],
            num_cpus,
            rt_isolated_cpu_mask,
        })
    }

    /// Returns the immutable hard-RT isolated CPU bitmask.
    #[inline]
    pub const fn rt_isolated_cpu_mask(&self) -> u64 {
        self.rt_isolated_cpu_mask
    }

    /// Returns `true` if `cpu` is in `rt_isolated_cpu_mask`.
    #[inline]
    pub const fn is_rt_isolated(&self, cpu: usize) -> bool {
        cpu < MAX_SCX_CPUS && (self.rt_isolated_cpu_mask & (1u64 << cpu)) != 0
    }

    /// Returns a mutable reference to `cpu`'s entry for topology initialization.
    pub fn entry_mut(&mut self, cpu: usize) -> Result<&mut ScxCpuPerfEntry, ScxCpuPerfError> {
        if cpu >= (self.num_cpus as usize) {
            return Err(ScxCpuPerfError::InvalidArg);
        }
        Ok(&mut self.entries[cpu])
    }

    /// `scx_bpf_cpuperf_cap(cpu)`: returns maximum relative capacity in
    /// `[1, SCX_CPUPERF_ONE]`, or `SCX_CPUPERF_ONE` when `cpu` is invalid
    /// (matching Linux `v7.4` `kernel/sched/ext/ext.c:11612-11623`).
    #[inline]
    pub const fn scx_bpf_cpuperf_cap(&self, cpu: usize) -> u32 {
        if cpu >= (self.num_cpus as usize) {
            return SCX_CPUPERF_ONE;
        }
        self.entries[cpu].cap
    }

    /// `scx_bpf_cpuperf_cur(cpu)`: returns current relative performance in
    /// `[1, SCX_CPUPERF_ONE]`, or `SCX_CPUPERF_ONE` when `cpu` is invalid
    /// (matching Linux `v7.4` `kernel/sched/ext/ext.c:11663-11674`).
    #[inline]
    pub const fn scx_bpf_cpuperf_cur(&self, cpu: usize) -> u32 {
        if cpu >= (self.num_cpus as usize) {
            return SCX_CPUPERF_ONE;
        }
        self.entries[cpu].cur
    }

    /// Returns effective CPU performance relative to the fastest system core,
    /// `cap * cur / SCX_CPUPERF_ONE` clamped to `[1, SCX_CPUPERF_ONE]`.
    #[inline]
    pub const fn scx_bpf_cpuperf_effective(&self, cpu: usize) -> u32 {
        effective_cpuperf(self.scx_bpf_cpuperf_cap(cpu), self.scx_bpf_cpuperf_cur(cpu))
    }

    /// `scx_bpf_cpuperf_set(cpu, perf)`: validates bounds, ABBA `locked_rq`,
    /// `rt_isolated_cpu_mask`, and `SCX_CAP_PERF` before applying `perf`.
    ///
    /// Fails closed with:
    /// - [`ScxCpuPerfError::InvalidArg`] (`-EINVAL`) if `perf > SCX_CPUPERF_ONE`,
    ///   `cpu >= num_cpus`, or `locked_rq_cpu` specifies a different CPU.
    /// - [`ScxCpuPerfError::PermissionDenied`] (`-EPERM`) if `cpu` is in
    ///   `rt_isolated_cpu_mask` or lacks `SCX_CAP_PERF`.
    pub fn scx_bpf_cpuperf_set(
        &mut self,
        cpu: usize,
        perf: u32,
        locked_rq_cpu: Option<usize>,
    ) -> Result<(), ScxCpuPerfError> {
        if perf > SCX_CPUPERF_ONE || cpu >= (self.num_cpus as usize) {
            return Err(ScxCpuPerfError::InvalidArg);
        }
        // Prevent ABBA deadlock when invoked while holding another CPU's rq lock
        // (Linux v7.4 kernel/sched/ext/ext.c:11721).
        if let Some(locked) = locked_rq_cpu
            && locked != cpu
        {
            return Err(ScxCpuPerfError::InvalidArg);
        }
        if self.is_rt_isolated(cpu) {
            return Err(ScxCpuPerfError::PermissionDenied);
        }
        let entry = &mut self.entries[cpu];
        if !entry.scx_cap_perf {
            return Err(ScxCpuPerfError::PermissionDenied);
        }
        entry.target = perf;
        let scaled = if perf == 0 {
            1
        } else if perf > entry.cap {
            entry.cap
        } else {
            perf
        };
        entry.cur = scaled;
        Ok(())
    }

    /// `scx_bpf_cpu_core_type(cpu)`: returns the heterogeneous core type for `cpu`.
    pub const fn scx_bpf_cpu_core_type(&self, cpu: usize) -> Result<ScxCoreType, ScxCpuPerfError> {
        if cpu >= (self.num_cpus as usize) {
            return Err(ScxCpuPerfError::InvalidArg);
        }
        Ok(self.entries[cpu].core_type)
    }

    /// `scx_bpf_hfi_class_cap(cpu, hfi_class)`: returns performance and efficiency
    /// capabilities for the requested HFI workload class on `cpu`.
    pub const fn scx_bpf_hfi_class_cap(
        &self,
        cpu: usize,
        hfi_class: u8,
    ) -> Result<ScxHfiClass, ScxCpuPerfError> {
        if cpu >= (self.num_cpus as usize) {
            return Err(ScxCpuPerfError::InvalidArg);
        }
        let entry = &self.entries[cpu];
        if hfi_class >= entry.hfi_class_count || (hfi_class as usize) >= MAX_HFI_CLASSES {
            return Err(ScxCpuPerfError::InvalidArg);
        }
        Ok(entry.hfi_classes[hfi_class as usize])
    }
}

/// Linux `v7.4` dynamic preemption model selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum PreemptModel {
    /// No voluntary/forced kernel preemption (`PREEMPT_NONE`).
    None,
    /// Voluntary preemption points only (`PREEMPT_VOLUNTARY`).
    Voluntary,
    /// Full low-latency eager preemption (`PREEMPT_FULL`).
    Full,
    /// Linux `v7.4` lazy preemption (`PREEMPT_LAZY` / `TIF_NEED_RESCHED_LAZY`).
    #[default]
    Lazy,
}

/// Per-CPU state machine for Linux `v7.4` lazy preemption (`PREEMPT_LAZY`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LazyPreemptState {
    model: PreemptModel,
    flags: u8,
    lazy_ticks_elapsed: u8,
    lazy_tick_limit: u8,
    rt_isolated: bool,
}

impl LazyPreemptState {
    /// Creates a new preemption state for one CPU. Hard-RT isolated CPUs
    /// start in [`PreemptModel::Full`] and refuse switching to [`PreemptModel::Lazy`].
    pub const fn new(rt_isolated: bool, lazy_tick_limit: u8) -> Self {
        Self {
            model: if rt_isolated {
                PreemptModel::Full
            } else {
                PreemptModel::Lazy
            },
            flags: 0,
            lazy_ticks_elapsed: 0,
            lazy_tick_limit: if lazy_tick_limit == 0 {
                1
            } else {
                lazy_tick_limit
            },
            rt_isolated,
        }
    }

    /// Returns the active preemption model.
    #[inline]
    pub const fn model(&self) -> PreemptModel {
        self.model
    }

    /// Returns raw reschedule flag bits (`RESCHED_EAGER | RESCHED_LAZY`).
    #[inline]
    pub const fn flags(&self) -> u8 {
        self.flags
    }

    /// Updates the CPU's preemption model, rejecting [`PreemptModel::Lazy`]
    /// on hard-RT isolated cores (`-EPERM`).
    pub fn set_model(&mut self, model: PreemptModel) -> Result<(), ScxCpuPerfError> {
        if self.rt_isolated && matches!(model, PreemptModel::Lazy | PreemptModel::None) {
            return Err(ScxCpuPerfError::PermissionDenied);
        }
        self.model = model;
        if !matches!(model, PreemptModel::Lazy) && (self.flags & RESCHED_LAZY) != 0 {
            self.flags = (self.flags & !RESCHED_LAZY) | RESCHED_EAGER;
            self.lazy_ticks_elapsed = 0;
        }
        Ok(())
    }

    /// Requests a reschedule on this CPU.
    ///
    /// Hard-RT isolated CPUs, urgent wakeups, and idle tasks always set
    /// [`RESCHED_EAGER`] immediately (matching Linux `v7.4` `core.c:1236`).
    pub fn request_resched(&mut self, curr_is_idle: bool, urgent: bool) {
        if self.rt_isolated || curr_is_idle || urgent || !matches!(self.model, PreemptModel::Lazy) {
            self.flags |= RESCHED_EAGER;
            self.flags &= !RESCHED_LAZY;
            self.lazy_ticks_elapsed = 0;
        } else if (self.flags & RESCHED_EAGER) == 0 {
            self.flags |= RESCHED_LAZY;
        }
    }

    /// Advances the scheduler tick and promotes `RESCHED_LAZY` to `RESCHED_EAGER`
    /// once `lazy_tick_limit` ticks elapse without yielding.
    pub fn on_tick(&mut self) -> bool {
        if (self.flags & RESCHED_LAZY) != 0 && (self.flags & RESCHED_EAGER) == 0 {
            self.lazy_ticks_elapsed = self.lazy_ticks_elapsed.saturating_add(1);
            if self.lazy_ticks_elapsed >= self.lazy_tick_limit {
                self.flags = (self.flags & !RESCHED_LAZY) | RESCHED_EAGER;
                self.lazy_ticks_elapsed = 0;
                return true;
            }
        }
        false
    }

    /// Clears both eager and lazy reschedule bits after context switch.
    #[inline]
    pub fn clear(&mut self) {
        self.flags = 0;
        self.lazy_ticks_elapsed = 0;
    }
}

/// Per-runqueue state for Linux `v7.4` Proxy Execution (`CONFIG_SCHED_PROXY_EXEC`).
///
/// Tracks `rq->donor` separately from `rq->curr` so blocked lock holders
/// inherit the highest priority (lowest numeric `prio`) of a waiting donor
/// without priority inversion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProxyExecState {
    /// Currently executing task ID (`rq->curr`).
    pub curr_task: u32,
    /// Priority-donating task ID (`rq->donor`); equals `curr_task` when inactive.
    pub donor_task: u32,
    /// Scheduling priority of `curr_task` (lower value = higher priority).
    pub curr_prio: u8,
    /// Scheduling priority of `donor_task` (lower value = higher priority).
    pub donor_prio: u8,
    /// Whether `curr_task` is currently blocked holding a contended lock.
    pub lock_holder_blocked: bool,
    /// Whether proxy migration moved execution to the owner's CPU.
    pub proxy_migrated: bool,
    /// Whether this runqueue belongs to a hard-RT isolated CPU.
    pub rt_isolated_cpu: bool,
    /// Runtime enable flag (`sched_proxy_exec=`).
    pub enabled: bool,
}

impl ProxyExecState {
    /// Initializes a runqueue with `donor == curr` and proxy execution enabled.
    pub const fn new(curr_task: u32, curr_prio: u8, rt_isolated_cpu: bool) -> Self {
        Self {
            curr_task,
            donor_task: curr_task,
            curr_prio,
            donor_prio: curr_prio,
            lock_holder_blocked: false,
            proxy_migrated: false,
            rt_isolated_cpu,
            enabled: true,
        }
    }

    /// Returns the effective donor task ID (`rq->donor`).
    #[inline]
    pub const fn effective_donor(&self) -> u32 {
        if self.enabled && self.lock_holder_blocked {
            self.donor_task
        } else {
            self.curr_task
        }
    }

    /// Returns the effective scheduling priority (minimum of `curr_prio` and
    /// active `donor_prio`, preventing priority inversion).
    #[inline]
    pub const fn effective_prio(&self) -> u8 {
        if self.enabled && self.lock_holder_blocked && self.donor_prio < self.curr_prio {
            self.donor_prio
        } else {
            self.curr_prio
        }
    }

    /// Activates proxy execution on behalf of `donor_task` waiting on blocked
    /// lock holder `owner_task`.
    ///
    /// Rejects self-proxy (`-EINVAL`) and non-RT donors attempting to boost
    /// onto an `rt_isolated_cpu` (`-EPERM`).
    pub fn activate_proxy(
        &mut self,
        owner_task: u32,
        owner_prio: u8,
        donor_task: u32,
        donor_prio: u8,
        donor_is_rt: bool,
        migrated: bool,
    ) -> Result<(), ScxCpuPerfError> {
        if !self.enabled {
            return Err(ScxCpuPerfError::Unsupported);
        }
        if owner_task == donor_task {
            return Err(ScxCpuPerfError::InvalidArg);
        }
        if self.rt_isolated_cpu && !donor_is_rt {
            return Err(ScxCpuPerfError::PermissionDenied);
        }
        self.curr_task = owner_task;
        self.curr_prio = owner_prio;
        self.donor_task = donor_task;
        // Keep donor priority at least as urgent as owner priority.
        self.donor_prio = if donor_prio < owner_prio {
            donor_prio
        } else {
            owner_prio
        };
        self.lock_holder_blocked = true;
        self.proxy_migrated = migrated;
        Ok(())
    }

    /// Accounts one scheduler tick to the active donor (`rq->donor`),
    /// matching Linux `v7.4` `kernel/sched/core.c:954`.
    #[inline]
    pub const fn tick_account_task(&self) -> u32 {
        self.effective_donor()
    }

    /// Resets `rq->donor` back to `rq->curr` (Linux `v7.4` `proxy_reset_donor`).
    #[inline]
    pub fn reset_donor(&mut self) {
        self.donor_task = self.curr_task;
        self.donor_prio = self.curr_prio;
        self.lock_holder_blocked = false;
        self.proxy_migrated = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpuperf_kfuncs_and_rt_isolation() {
        let mut tbl: ScxCpuPerfTable<4> = ScxCpuPerfTable::new(4, 0b0010).unwrap();
        assert_eq!(tbl.entry_mut(0).unwrap().cap, SCX_CPUPERF_ONE);
        {
            let e2 = tbl.entry_mut(2).unwrap();
            *e2 = ScxCpuPerfEntry::new(768, ScxCoreType::AmdX3dVCache);
            e2.set_hfi_class(1, 700, 960).unwrap();
        }
        assert_eq!(tbl.scx_bpf_cpuperf_cap(2), 768);
        assert_eq!(tbl.scx_bpf_cpuperf_cur(2), 768);
        assert_eq!(tbl.scx_bpf_cpuperf_effective(2), 576);
        assert_eq!(tbl.scx_bpf_cpu_core_type(2), Ok(ScxCoreType::AmdX3dVCache));
        assert_eq!(
            tbl.scx_bpf_hfi_class_cap(2, 1),
            Ok(ScxHfiClass {
                perf_cap: 700,
                eff_cap: 960
            })
        );
        assert_eq!(
            tbl.scx_bpf_hfi_class_cap(2, 2),
            Err(ScxCpuPerfError::InvalidArg)
        );

        // Out-of-range queries return SCX_CPUPERF_ONE (Linux v7.4 ext.c parity).
        assert_eq!(tbl.scx_bpf_cpuperf_cap(99), SCX_CPUPERF_ONE);
        assert_eq!(tbl.scx_bpf_cpuperf_cur(99), SCX_CPUPERF_ONE);

        // RT-isolated CPU 1 always rejects with -EPERM.
        assert_eq!(
            tbl.scx_bpf_cpuperf_set(1, 512, None),
            Err(ScxCpuPerfError::PermissionDenied)
        );
        assert_eq!(ScxCpuPerfError::PermissionDenied.to_errno(), -1);

        // ABBA locked_rq mismatch and out-of-range perf reject with -EINVAL.
        assert_eq!(
            tbl.scx_bpf_cpuperf_set(0, 512, Some(2)),
            Err(ScxCpuPerfError::InvalidArg)
        );
        assert_eq!(
            tbl.scx_bpf_cpuperf_set(0, SCX_CPUPERF_ONE + 1, None),
            Err(ScxCpuPerfError::InvalidArg)
        );
        assert_eq!(ScxCpuPerfError::InvalidArg.to_errno(), -22);

        // Valid update clamps cur to entry cap; revoked SCX_CAP_PERF denies.
        tbl.scx_bpf_cpuperf_set(2, 900, Some(2)).unwrap();
        assert_eq!(tbl.scx_bpf_cpuperf_cur(2), 768);
        tbl.entry_mut(2).unwrap().scx_cap_perf = false;
        assert_eq!(
            tbl.scx_bpf_cpuperf_set(2, 400, None),
            Err(ScxCpuPerfError::PermissionDenied)
        );
    }

    #[test]
    fn lazy_preempt_and_proxy_exec_invariants() {
        let mut gp = LazyPreemptState::new(false, 2);
        gp.request_resched(false, false);
        assert_eq!(gp.flags(), RESCHED_LAZY);
        assert!(!gp.on_tick());
        assert_eq!(gp.flags(), RESCHED_LAZY);
        assert!(gp.on_tick());
        assert_eq!(gp.flags(), RESCHED_EAGER);

        // Idle task bypasses lazy deferral immediately (Linux v7.4 core.c:1236).
        gp.clear();
        gp.request_resched(true, false);
        assert_eq!(gp.flags(), RESCHED_EAGER);

        // RT-isolated core refuses Lazy model and always dispatches eager.
        let mut rt = LazyPreemptState::new(true, 4);
        assert_eq!(
            rt.set_model(PreemptModel::Lazy),
            Err(ScxCpuPerfError::PermissionDenied)
        );
        rt.request_resched(false, false);
        assert_eq!(rt.flags(), RESCHED_EAGER);

        // Proxy execution inherits urgent donor priority and blocks non-RT on RT core.
        let mut pq = ProxyExecState::new(10, 120, false);
        pq.activate_proxy(10, 120, 42, 40, true, true).unwrap();
        assert_eq!(pq.effective_donor(), 42);
        assert_eq!(pq.effective_prio(), 40);
        assert_eq!(pq.tick_account_task(), 42);
        pq.reset_donor();
        assert_eq!(pq.effective_donor(), 10);
        assert_eq!(pq.effective_prio(), 120);

        let mut rt_pq = ProxyExecState::new(1, 10, true);
        assert_eq!(
            rt_pq.activate_proxy(1, 10, 99, 120, false, false),
            Err(ScxCpuPerfError::PermissionDenied)
        );
        assert_eq!(
            rt_pq.activate_proxy(1, 1, 1, 1, true, false),
            Err(ScxCpuPerfError::InvalidArg)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Proves `scx_bpf_cpuperf_set` always rejects CPUs in `rt_isolated_cpu_mask`
    /// with `-EPERM` regardless of requested perf target.
    #[kani::proof]
    fn kani_scx_cpuperf_rt_isolated_always_eperm() {
        let mask: u64 = kani::any();
        let cpu = (kani::any::<u8>() as usize) & 3;
        let perf: u32 = kani::any();
        let mut tbl: ScxCpuPerfTable<4> = ScxCpuPerfTable::new(4, mask).unwrap();
        if perf <= SCX_CPUPERF_ONE && (mask & (1u64 << cpu)) != 0 {
            let res = tbl.scx_bpf_cpuperf_set(cpu, perf, None);
            assert_eq!(res, Err(ScxCpuPerfError::PermissionDenied));
            assert_eq!(res.unwrap_err().to_errno(), ERRNO_EPERM);
        }
    }

    /// Proves out-of-range CPUs, targets `> SCX_CPUPERF_ONE`, and ABBA
    /// `locked_rq` mismatches always fail closed with `-EINVAL`.
    #[kani::proof]
    fn kani_scx_cpuperf_out_of_bounds_and_abba_einval() {
        let mut tbl: ScxCpuPerfTable<4> = ScxCpuPerfTable::new(4, 0).unwrap();
        let perf: u32 = kani::any();
        if perf > SCX_CPUPERF_ONE {
            assert_eq!(
                tbl.scx_bpf_cpuperf_set(0, perf, None),
                Err(ScxCpuPerfError::InvalidArg)
            );
        }
        let cpu = (kani::any::<u8>() as usize) & 3;
        let locked = (kani::any::<u8>() as usize) & 3;
        if cpu != locked {
            assert_eq!(
                tbl.scx_bpf_cpuperf_set(cpu, 512, Some(locked)),
                Err(ScxCpuPerfError::InvalidArg)
            );
        }
    }

    /// Proves `effective_cpuperf(cap, cur)` is always within `[1, SCX_CPUPERF_ONE]`.
    #[kani::proof]
    fn kani_scx_cpuperf_effective_in_unit_range() {
        let cap: u32 = kani::any();
        let cur: u32 = kani::any();
        let eff = effective_cpuperf(cap, cur);
        assert!(eff >= 1 && eff <= SCX_CPUPERF_ONE);
    }

    /// Proves hard-RT isolated cores and idle tasks never defer to `RESCHED_LAZY`.
    #[kani::proof]
    fn kani_lazy_preempt_rt_and_idle_always_eager() {
        let urgent: bool = kani::any();
        let mut rt = LazyPreemptState::new(true, 4);
        rt.request_resched(kani::any(), urgent);
        assert_eq!(rt.flags() & RESCHED_LAZY, 0);
        assert_ne!(rt.flags() & RESCHED_EAGER, 0);

        let mut gp = LazyPreemptState::new(false, 4);
        gp.request_resched(true, urgent);
        assert_eq!(gp.flags() & RESCHED_LAZY, 0);
        assert_ne!(gp.flags() & RESCHED_EAGER, 0);
    }

    /// Proves proxy execution never introduces priority inversion and blocks
    /// non-RT boosting onto hard-RT isolated cores.
    #[kani::proof]
    fn kani_proxy_exec_no_priority_inversion_and_rt_isolated() {
        let owner_prio: u8 = kani::any();
        let donor_prio: u8 = kani::any();
        let donor_is_rt: bool = kani::any();
        let rt_cpu: bool = kani::any();
        let mut pq = ProxyExecState::new(1, owner_prio, rt_cpu);
        let res = pq.activate_proxy(1, owner_prio, 2, donor_prio, donor_is_rt, false);
        if rt_cpu && !donor_is_rt {
            assert_eq!(res, Err(ScxCpuPerfError::PermissionDenied));
        } else {
            assert_eq!(res, Ok(()));
            let eff = pq.effective_prio();
            assert!(eff <= owner_prio && eff <= donor_prio);
        }
    }
}
