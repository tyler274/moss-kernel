//! Core topology descriptors, workload classes, and HFI/AMD-HFI class ratings.

/// Linux `SCHED_CAPACITY_SCALE` (1024 = 100% capacity of the fastest core).
pub const SCHED_CAPACITY_SCALE: u32 = 1024;

/// Maximum number of workload classes stored in [`CpuClassTable`].
pub const MAX_WORKLOAD_CLASSES: usize = 8;

/// Architectural role / microarchitectural class of a logical CPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum CoreKind {
    /// Unclassified core.
    Unknown = 0,
    /// AMD 3D V-Cache CCD core (larger L3, slightly lower peak boost).
    VCache = 1,
    /// AMD Frequency CCD core (higher peak boost, standard L3).
    Frequency = 2,
    /// Intel / x86 hybrid Performance core (P-core).
    Perf = 3,
    /// Intel / x86 hybrid Efficiency core (E-core).
    Efficiency = 4,
    /// Intel low-power island Efficiency core (LP-E core).
    LowPowerEfficiency = 5,
    /// ARM64 big core (prime / performance cluster).
    Big = 6,
    /// ARM64 medium / mid core.
    Medium = 7,
    /// ARM64 LITTLE / efficiency core.
    Little = 8,
}

/// Hardware-assisted workload class index (matching Intel HFI / AMD HFI concepts).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum WorkloadClass {
    /// General scalar integer/branch workload (class 0).
    Scalar = 0,
    /// SIMD / vector / AVX-512 / SVE compute workload (class 1).
    Vector = 1,
    /// Cache-footprint sensitive workload favoring 3D V-Cache or large LLC (class 2).
    CacheSensitive = 2,
    /// Background / throughput-oriented workload suitable for E-cores (class 3).
    Background = 3,
    /// Pinned real-time workload (handled exclusively by RT policy).
    RtPinned = 4,
}

impl WorkloadClass {
    /// Return the zero-based table slot index for this workload class.
    #[inline]
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }
}

/// Per-CPU capability rating for a specific [`WorkloadClass`].
///
/// Ratings are normalized to `0..=SCHED_CAPACITY_SCALE` (1024).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassRating {
    /// Workload class described by this entry.
    pub workload_class: WorkloadClass,
    /// Relative performance score (`0..=1024`; higher is faster).
    pub perf_rating: u16,
    /// Relative energy efficiency score (`0..=1024`; higher is more efficient).
    pub efficiency_rating: u16,
    /// Whether hardware telemetry marks this class as supported on this CPU.
    pub supported: bool,
}

impl ClassRating {
    /// Construct a clamped [`ClassRating`].
    #[inline]
    #[must_use]
    pub const fn new(
        workload_class: WorkloadClass,
        perf_rating: u16,
        efficiency_rating: u16,
        supported: bool,
    ) -> Self {
        let max = SCHED_CAPACITY_SCALE as u16;
        Self {
            workload_class,
            perf_rating: if perf_rating > max { max } else { perf_rating },
            efficiency_rating: if efficiency_rating > max {
                max
            } else {
                efficiency_rating
            },
            supported,
        }
    }

    /// Return a neutral fallback rating when firmware HFI data is absent.
    #[inline]
    #[must_use]
    pub const fn neutral(workload_class: WorkloadClass) -> Self {
        Self::new(workload_class, 512, 512, true)
    }

    /// Effective score for scheduling arbitration (`0` if unsupported).
    #[inline]
    #[must_use]
    pub const fn effective_perf(self) -> u16 {
        if self.supported { self.perf_rating } else { 0 }
    }

    /// Effective efficiency score for scheduling arbitration (`0` if unsupported).
    #[inline]
    #[must_use]
    pub const fn effective_efficiency(self) -> u16 {
        if self.supported {
            self.efficiency_rating
        } else {
            0
        }
    }
}

/// Fixed-size no-alloc table of [`ClassRating`] entries for a single CPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuClassTable {
    entries: [Option<ClassRating>; MAX_WORKLOAD_CLASSES],
}

impl Default for CpuClassTable {
    fn default() -> Self {
        Self::empty()
    }
}

impl CpuClassTable {
    /// Create an empty class-rating table.
    #[inline]
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            entries: [None; MAX_WORKLOAD_CLASSES],
        }
    }

    /// Insert or replace the rating for `rating.workload_class`.
    #[inline]
    pub fn set(&mut self, rating: ClassRating) {
        let idx = rating.workload_class.index();
        if idx < self.entries.len() {
            self.entries[idx] = Some(rating);
        }
    }

    /// Look up the rating for `class`, returning `None` if absent.
    #[inline]
    #[must_use]
    pub const fn get(&self, class: WorkloadClass) -> Option<ClassRating> {
        let idx = class.index();
        if idx < self.entries.len() {
            self.entries[idx]
        } else {
            None
        }
    }

    /// Return the effective performance rating for `class` (falls back to `fallback`).
    #[inline]
    #[must_use]
    pub const fn perf_or(&self, class: WorkloadClass, fallback: u16) -> u16 {
        match self.get(class) {
            Some(r) => r.effective_perf(),
            None => fallback,
        }
    }

    /// Return the effective efficiency rating for `class` (falls back to `fallback`).
    #[inline]
    #[must_use]
    pub const fn efficiency_or(&self, class: WorkloadClass, fallback: u16) -> u16 {
        match self.get(class) {
            Some(r) => r.effective_efficiency(),
            None => fallback,
        }
    }
}

/// Normalized firmware-assisted descriptor for one logical CPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoreDescriptor {
    /// Logical CPU identifier (`0..MAX_CPUS`).
    pub cpu_id: u16,
    /// Physical package / socket identifier.
    pub package_id: u16,
    /// CCD (AMD), cluster (ARM/Intel), or L3-sharing group identifier.
    pub ccd_or_cluster_id: u16,
    /// Energy Model performance domain identifier.
    pub perf_domain_id: u16,
    /// Microarchitectural core role.
    pub core_kind: CoreKind,
    /// Uncapped architectural capacity (`1..=SCHED_CAPACITY_SCALE`).
    pub capacity_orig: u32,
    /// Current available capacity after thermal/power/RT capping (`0..=capacity_orig`).
    pub capacity_curr: u32,
    /// Firmware asymmetric packing priority (AMD `prefcore` / Intel ITMT; higher is preferred).
    pub asym_priority: u16,
    /// Relative energy cost weight (Q8 fixed-point; lower is cheaper).
    pub energy_cost_q8: u32,
    /// True when this CPU is reserved in `rt_isolated_cpu_mask` (hard-RT determinism lock).
    pub rt_isolated: bool,
    /// True when this CPU belongs to an L3 V-Cache complex (e.g. AMD 9950X3D CCD0).
    pub has_vcache: bool,
    /// Optional SMT sibling logical CPU identifier.
    pub smt_sibling: Option<u16>,
    /// Optional firmware class-rating table (HFI / AMD-HFI).
    pub class_table: CpuClassTable,
}

impl CoreDescriptor {
    /// Construct a sanitized [`CoreDescriptor`] clamping capacities to valid bounds.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        cpu_id: u16,
        package_id: u16,
        ccd_or_cluster_id: u16,
        perf_domain_id: u16,
        core_kind: CoreKind,
        capacity_orig: u32,
        asym_priority: u16,
        energy_cost_q8: u32,
    ) -> Self {
        let orig = if capacity_orig > SCHED_CAPACITY_SCALE {
            SCHED_CAPACITY_SCALE
        } else if capacity_orig == 0 {
            1
        } else {
            capacity_orig
        };
        Self {
            cpu_id,
            package_id,
            ccd_or_cluster_id,
            perf_domain_id,
            core_kind,
            capacity_orig: orig,
            capacity_curr: orig,
            asym_priority,
            energy_cost_q8,
            rt_isolated: false,
            has_vcache: matches!(core_kind, CoreKind::VCache),
            smt_sibling: None,
            class_table: CpuClassTable::empty(),
        }
    }

    /// Return a copy with `capacity_curr` clamped to `0..=self.capacity_orig`.
    #[inline]
    #[must_use]
    pub const fn with_thermal_cap(mut self, capacity_curr: u32) -> Self {
        self.capacity_curr = if capacity_curr > self.capacity_orig {
            self.capacity_orig
        } else {
            capacity_curr
        };
        self
    }

    /// Return a copy marked as hard-RT isolated (`rt_isolated_cpu_mask`).
    #[inline]
    #[must_use]
    pub const fn with_rt_isolated(mut self, rt_isolated: bool) -> Self {
        self.rt_isolated = rt_isolated;
        self
    }

    /// Return a copy with an explicit V-Cache complex flag.
    #[inline]
    #[must_use]
    pub const fn with_vcache(mut self, has_vcache: bool) -> Self {
        self.has_vcache = has_vcache;
        self
    }

    /// Return a copy with an SMT sibling logical CPU ID.
    #[inline]
    #[must_use]
    pub const fn with_smt_sibling(mut self, sibling: Option<u16>) -> Self {
        self.smt_sibling = sibling;
        self
    }

    /// Return a copy with the provided [`CpuClassTable`].
    #[inline]
    #[must_use]
    pub const fn with_class_table(mut self, class_table: CpuClassTable) -> Self {
        self.class_table = class_table;
        self
    }

    /// Effective current capacity (`<= capacity_orig`, `0` if fully throttled).
    #[inline]
    #[must_use]
    pub const fn effective_capacity(&self) -> u32 {
        if self.capacity_curr > self.capacity_orig {
            self.capacity_orig
        } else {
            self.capacity_curr
        }
    }

    /// Returns true if ordinary fair/asymmetric placement may target this CPU.
    #[inline]
    #[must_use]
    pub const fn is_eligible_for_fair(&self) -> bool {
        !self.rt_isolated && self.effective_capacity() > 0
    }
}
