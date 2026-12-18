//! Last-level cache partitioning policy model (`RT-M8.1`).
//!
//! Two mechanisms keep safety partitions from sharing LLC capacity with anyone else:
//! - [`CatPlan`]: hardware Cache Allocation Technology. Each partition gets a class
//!   of service (CLOS) with a capacity bitmask (CBM) of LLC ways, optionally split
//!   into code and data masks (CDP).
//! - [`ColourPlan`]: software page colouring for LLCs without CAT. Physical frames
//!   are grouped by the LLC set-index bits above the page offset, and each partition
//!   may only be given frames of its own colours.
//! - [`ClosMasks`]: per-CLOS admission against the masks the kernel actually
//!   programmed, with `CLOS 0` as an always-present best-effort member, gated on
//!   what the platform can enforce ([`CatEnforcement`]).
//!
//! This module only validates plans. Writing `IA32_L3_QOS_MASK_n`/`PQR_ASSOC` (or
//! the AMD equivalents) and filtering the frame allocator are kernel work.

use crate::RtError;
use crate::partition::PartitionId;

/// Maximum number of partitions in one plan.
pub const MAX_CACHE_PARTITIONS: usize = 16;

/// Maximum page colours tracked (one bit per colour in a `u64`).
pub const MAX_COLOURS: u32 = 64;

/// Whether a partition must have LLC capacity no other partition can touch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Criticality {
    /// DAL-A / SIL-4 style partition: its cache share is exclusive.
    Safety,
    /// Best-effort partition: may share capacity with other best-effort partitions.
    BestEffort,
}

/// CAT capabilities reported by `CPUID` leaf `0x10` (or the AMD equivalent).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CatCapabilities {
    /// Length of the capacity bitmask in ways (`1..=32`).
    pub cbm_len: u8,
    /// Number of classes of service, including the default `CLOS 0`.
    pub num_clos: u8,
    /// Whether set bits in a CBM must be contiguous (Intel requires it).
    pub contiguous_cbm: bool,
    /// Whether Code and Data Prioritization is available.
    pub cdp: bool,
}

/// LLC ways assigned to one partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WayMask {
    /// Shared code and data mask.
    Unified(u32),
    /// Separate code and data masks (requires CDP).
    Split {
        /// Ways used for instruction fills.
        code: u32,
        /// Ways used for data fills.
        data: u32,
    },
}

impl WayMask {
    /// Union of all ways the partition may allocate into.
    #[inline]
    pub const fn footprint(self) -> u32 {
        match self {
            Self::Unified(m) => m,
            Self::Split { code, data } => code | data,
        }
    }
}

/// CAT assignment requested for one partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CatRequest {
    /// Partition the assignment applies to.
    pub partition: PartitionId,
    /// Isolation requirement.
    pub criticality: Criticality,
    /// Requested ways.
    pub ways: WayMask,
}

const EMPTY_CAT: CatRequest = CatRequest {
    partition: PartitionId(0),
    criticality: Criticality::BestEffort,
    ways: WayMask::Unified(0),
};

/// Validated CAT plan: entry `i` uses `CLOS i + 1`, leaving `CLOS 0` for the kernel default.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatPlan {
    caps: CatCapabilities,
    entries: [CatRequest; MAX_CACHE_PARTITIONS],
    count: usize,
}

fn cbm_valid(mask: u32, caps: CatCapabilities) -> bool {
    let full = if caps.cbm_len >= 32 {
        u32::MAX
    } else {
        (1u32 << caps.cbm_len) - 1
    };
    if mask == 0 || mask & !full != 0 {
        return false;
    }
    if caps.contiguous_cbm {
        let shifted = mask >> mask.trailing_zeros();
        if shifted & shifted.wrapping_add(1) != 0 {
            return false;
        }
    }
    true
}

impl CatPlan {
    /// Validates `requests` against `caps`.
    ///
    /// Rejects empty, out-of-range or (when required) non-contiguous masks, split
    /// masks without CDP, duplicate partitions, more partitions than free CLOS, and
    /// any overlap between a safety partition's footprint and another partition's.
    pub fn new(caps: CatCapabilities, requests: &[CatRequest]) -> Result<Self, RtError> {
        if caps.cbm_len == 0 || caps.cbm_len > 32 || caps.num_clos < 2 {
            return Err(RtError::InvalidCachePlan);
        }
        if requests.len() > MAX_CACHE_PARTITIONS || requests.len() >= usize::from(caps.num_clos) {
            return Err(RtError::CapacityExceeded);
        }
        let mut entries = [EMPTY_CAT; MAX_CACHE_PARTITIONS];
        for (idx, r) in requests.iter().enumerate() {
            let ok = match r.ways {
                WayMask::Unified(m) => cbm_valid(m, caps),
                WayMask::Split { code, data } => {
                    caps.cdp && cbm_valid(code, caps) && cbm_valid(data, caps)
                }
            };
            if !ok {
                return Err(RtError::InvalidCachePlan);
            }
            for prev in &requests[..idx] {
                if prev.partition == r.partition {
                    return Err(RtError::DuplicatePartitionId);
                }
                let shared = prev.ways.footprint() & r.ways.footprint() != 0;
                let exclusive =
                    prev.criticality == Criticality::Safety || r.criticality == Criticality::Safety;
                if shared && exclusive {
                    return Err(RtError::CacheIsolationViolated);
                }
            }
            entries[idx] = *r;
        }
        Ok(Self {
            caps,
            entries,
            count: requests.len(),
        })
    }

    /// Capabilities the plan was validated against.
    #[inline]
    pub const fn capabilities(&self) -> CatCapabilities {
        self.caps
    }

    /// Validated entries; entry `i` is programmed into `CLOS i + 1`.
    #[inline]
    pub fn entries(&self) -> &[CatRequest] {
        &self.entries[..self.count]
    }

    /// CLOS number and ways for `partition`, if it has an entry.
    pub fn clos_for(&self, partition: PartitionId) -> Option<(u8, WayMask)> {
        self.entries()
            .iter()
            .position(|e| e.partition == partition)
            .map(|i| ((i + 1) as u8, self.entries[i].ways))
    }
}

/// Number of CLOS tracked by [`ClosMasks`] (`CatCapabilities::num_clos` is a `u8`).
pub const MAX_CLOS: usize = 256;

/// How far CAT way masks can be relied on for safety exclusivity on this platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatEnforcement {
    /// No L3 CAT: way masks are not enforced at all.
    Unavailable,
    /// Running under a hypervisor: the host owns real LLC allocation, and guest
    /// mask writes may be ignored, emulated or shared with other guests.
    Guest,
    /// Bare metal with several L3 domains, or a topology that could not be read.
    /// Mask MSRs are per L3 domain and the kernel writes them only on the calling
    /// CPU, so a mask holds on that CPU's domain alone.
    LocalDomainOnly,
    /// Bare metal with one L3 domain: a mask written on any CPU applies to every
    /// CPU. This is the only mode that admits safety partitions, and it has not
    /// been validated on CAT hardware.
    SingleDomainUntested,
}

impl CatEnforcement {
    /// Classifies the platform. `l3_domains` is `None` when the topology is unknown,
    /// which is treated like several domains (fail closed).
    pub const fn classify(cat_l3: bool, hypervisor: bool, l3_domains: Option<usize>) -> Self {
        if !cat_l3 {
            Self::Unavailable
        } else if hypervisor {
            Self::Guest
        } else if matches!(l3_domains, Some(1)) {
            Self::SingleDomainUntested
        } else {
            Self::LocalDomainOnly
        }
    }

    /// Whether a safety partition may be admitted.
    #[inline]
    pub const fn enforces_exclusivity(self) -> bool {
        matches!(self, Self::SingleDomainUntested)
    }

    /// Short label for diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => "none",
            Self::Guest => "guest",
            Self::LocalDomainOnly => "local-domain",
            Self::SingleDomainUntested => "single-domain-untested",
        }
    }
}

/// Number of logical processors sharing the L3 described by one deterministic
/// cache parameters leaf (`CPUID.04H` on Intel, `CPUID.8000_001DH` on AMD), or
/// `None` if `eax` describes no cache or a level other than 3.
pub const fn l3_sharing_from_cache_leaf(eax: u32) -> Option<u32> {
    let cache_type = eax & 0x1f;
    let level = (eax >> 5) & 0x7;
    if cache_type == 0 || level != 3 {
        return None;
    }
    Some(((eax >> 14) & 0xfff) + 1)
}

/// Counts distinct L3 domains among `apic_ids`, where `sharing` logical
/// processors share one L3 (the domain is the APIC ID with its low
/// `ceil(log2(sharing))` bits cleared). Returns `None` for an empty list or `sharing == 0`.
pub fn l3_domains(apic_ids: &[u32], sharing: u32) -> Option<usize> {
    if apic_ids.is_empty() || sharing == 0 {
        return None;
    }
    let shift = sharing.next_power_of_two().trailing_zeros();
    let domain = |id: u32| id.checked_shr(shift).unwrap_or(0);
    let mut count = 0;
    for (i, &id) in apic_ids.iter().enumerate() {
        if !apic_ids[..i].iter().any(|&prev| domain(prev) == domain(id)) {
            count += 1;
        }
    }
    Some(count)
}

/// Another live partition's CLOS, as seen by [`ClosMasks::admit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClosMember {
    /// CLOS the partition's tasks are tagged with.
    pub clos: u16,
    /// Isolation requirement of the partition.
    pub criticality: Criticality,
}

/// A partition's request to run in `clos`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClosRequest {
    /// Target CLOS.
    pub clos: u16,
    /// Mask to program, or `None` to keep whatever the CLOS already holds.
    pub cbm: Option<u32>,
    /// Isolation requirement of the requesting partition.
    pub criticality: Criticality,
}

/// The L3 masks the kernel has programmed, one per CLOS.
///
/// A mask MSR keeps its value after the partitions that set it exit, so this
/// table, not the live partitions' records, is what a CLOS holds. A CLOS that
/// was never programmed is assumed to hold every way, which over-approximates
/// whatever firmware left there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosMasks {
    programmed: [u32; MAX_CLOS],
}

impl Default for ClosMasks {
    fn default() -> Self {
        Self::new()
    }
}

impl ClosMasks {
    /// Table with no CLOS programmed.
    pub const fn new() -> Self {
        Self {
            programmed: [0; MAX_CLOS],
        }
    }

    /// Mask last recorded for `clos`, if any.
    #[inline]
    pub fn programmed(&self, clos: u16) -> Option<u32> {
        self.programmed
            .get(usize::from(clos))
            .copied()
            .filter(|&m| m != 0)
    }

    /// Ways `clos` currently allocates into: its programmed mask, or all ways.
    pub fn effective(&self, clos: u16, caps: CatCapabilities) -> u32 {
        self.programmed(clos).unwrap_or_else(|| all_ways(caps))
    }

    /// Records that `mask` was written to `clos`. Zero masks and out-of-range CLOS are ignored.
    pub fn record(&mut self, clos: u16, mask: u32) {
        if let Some(slot) = self.programmed.get_mut(usize::from(clos))
            && mask != 0
        {
            *slot = mask;
        }
    }

    /// Admits `req` against `others`, returning the mask `req.clos` holds afterwards.
    ///
    /// - A safety request needs [`CatEnforcement::enforces_exclusivity`]
    ///   ([`RtError::CacheIsolationUnenforceable`]) and a CLOS other than 0.
    /// - Sharing a CLOS with another partition is sharing its ways, so it is
    ///   refused when either side is safety; a shared CLOS (other than 0) also keeps
    ///   its mask ([`RtError::ClosMaskConflict`]).
    /// - `CLOS 0` runs every untagged task, so it is always present as a
    ///   best-effort member with its effective mask: no safety CLOS may overlap
    ///   it, and narrowing it may not overlap a safety CLOS.
    /// - The remaining CLOS go through [`CatPlan::new`].
    pub fn admit(
        &self,
        caps: CatCapabilities,
        enforcement: CatEnforcement,
        req: ClosRequest,
        others: &[ClosMember],
    ) -> Result<u32, RtError> {
        if caps.cbm_len == 0 || caps.cbm_len > 32 || caps.num_clos < 2 {
            return Err(RtError::InvalidCachePlan);
        }
        if req.clos >= u16::from(caps.num_clos) {
            return Err(RtError::InvalidCachePlan);
        }
        let safety = req.criticality == Criticality::Safety;
        if safety && !enforcement.enforces_exclusivity() {
            return Err(RtError::CacheIsolationUnenforceable);
        }
        if safety && req.clos == 0 {
            return Err(RtError::CacheIsolationViolated);
        }
        let current = self.effective(req.clos, caps);
        let mine = match req.cbm {
            None => current,
            Some(m) if cbm_valid(m, caps) => m,
            Some(_) => return Err(RtError::InvalidCachePlan),
        };

        // Distinct CLOS other than 0 and `req.clos`, with whether any member is safety.
        let mut groups = [(0u16, false); MAX_CACHE_PARTITIONS];
        let mut n = 0;
        for o in others {
            // Everyone on `CLOS 0` is best-effort there, whatever their flag says:
            // a safety partition holds no ways of its own until it leaves it.
            if o.clos == 0 {
                continue;
            }
            let other_safety = o.criticality == Criticality::Safety;
            if o.clos == req.clos {
                if safety || other_safety {
                    return Err(RtError::CacheIsolationViolated);
                }
                if mine != current {
                    return Err(RtError::ClosMaskConflict);
                }
                continue;
            }
            match groups[..n].iter_mut().find(|g| g.0 == o.clos) {
                Some(g) => g.1 |= other_safety,
                None if n < MAX_CACHE_PARTITIONS => {
                    groups[n] = (o.clos, other_safety);
                    n += 1;
                }
                None => return Err(RtError::CapacityExceeded),
            }
        }

        let clos0 = if req.clos == 0 {
            mine
        } else {
            self.effective(0, caps)
        };
        let mut requests = [EMPTY_CAT; MAX_CACHE_PARTITIONS];
        let mut count = 0;
        let mut push = |criticality: Criticality, ways: u32| -> Result<(), RtError> {
            if criticality == Criticality::Safety && ways & clos0 != 0 {
                return Err(RtError::CacheIsolationViolated);
            }
            let slot = requests.get_mut(count).ok_or(RtError::CapacityExceeded)?;
            *slot = CatRequest {
                partition: PartitionId(count as u16),
                criticality,
                ways: WayMask::Unified(ways),
            };
            count += 1;
            Ok(())
        };
        if req.clos != 0 {
            push(req.criticality, mine)?;
        }
        for &(clos, group_safety) in &groups[..n] {
            let criticality = if group_safety {
                Criticality::Safety
            } else {
                Criticality::BestEffort
            };
            push(criticality, self.effective(clos, caps))?;
        }
        CatPlan::new(caps, &requests[..count])?;
        Ok(mine)
    }
}

fn all_ways(caps: CatCapabilities) -> u32 {
    if caps.cbm_len >= 32 {
        u32::MAX
    } else {
        (1u32 << caps.cbm_len) - 1
    }
}

/// LLC geometry for page colouring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LlcGeometry {
    /// Total LLC size in bytes.
    pub size_bytes: u64,
    /// Associativity (ways).
    pub ways: u32,
    /// Page size in bytes (power of two).
    pub page_bytes: u64,
}

impl LlcGeometry {
    /// Number of page colours: `size / (ways * page)`, i.e. distinct set-index
    /// values above the page offset. Must be a power of two in `1..=MAX_COLOURS`.
    pub fn colours(self) -> Result<u32, RtError> {
        if self.ways == 0 || !self.page_bytes.is_power_of_two() {
            return Err(RtError::InvalidCachePlan);
        }
        let way_bytes = self.size_bytes / u64::from(self.ways);
        if way_bytes == 0 || !way_bytes.is_multiple_of(self.page_bytes) {
            return Err(RtError::InvalidCachePlan);
        }
        let colours = way_bytes / self.page_bytes;
        if !colours.is_power_of_two() || colours > u64::from(MAX_COLOURS) {
            return Err(RtError::InvalidCachePlan);
        }
        Ok(colours as u32)
    }
}

/// Colour request for one partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColourRequest {
    /// Partition the colours apply to.
    pub partition: PartitionId,
    /// Isolation requirement.
    pub criticality: Criticality,
    /// Bit `c` allows frames of colour `c`.
    pub colours: u64,
}

const EMPTY_COLOUR: ColourRequest = ColourRequest {
    partition: PartitionId(0),
    criticality: Criticality::BestEffort,
    colours: 0,
};

/// Validated page-colouring plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColourPlan {
    colours: u32,
    page_shift: u32,
    entries: [ColourRequest; MAX_CACHE_PARTITIONS],
    count: usize,
}

impl ColourPlan {
    /// Validates `requests` for `geometry`, with the same exclusivity rule as [`CatPlan::new`].
    pub fn new(geometry: LlcGeometry, requests: &[ColourRequest]) -> Result<Self, RtError> {
        let colours = geometry.colours()?;
        if requests.len() > MAX_CACHE_PARTITIONS {
            return Err(RtError::CapacityExceeded);
        }
        let all = if colours >= 64 {
            u64::MAX
        } else {
            (1u64 << colours) - 1
        };
        let mut entries = [EMPTY_COLOUR; MAX_CACHE_PARTITIONS];
        for (idx, r) in requests.iter().enumerate() {
            if r.colours == 0 || r.colours & !all != 0 {
                return Err(RtError::InvalidCachePlan);
            }
            for prev in &requests[..idx] {
                if prev.partition == r.partition {
                    return Err(RtError::DuplicatePartitionId);
                }
                let exclusive =
                    prev.criticality == Criticality::Safety || r.criticality == Criticality::Safety;
                if exclusive && prev.colours & r.colours != 0 {
                    return Err(RtError::CacheIsolationViolated);
                }
            }
            entries[idx] = *r;
        }
        Ok(Self {
            colours,
            page_shift: geometry.page_bytes.trailing_zeros(),
            entries,
            count: requests.len(),
        })
    }

    /// Number of colours.
    #[inline]
    pub const fn colours(&self) -> u32 {
        self.colours
    }

    /// Validated entries.
    #[inline]
    pub fn entries(&self) -> &[ColourRequest] {
        &self.entries[..self.count]
    }

    /// Colour of the frame containing physical address `paddr`.
    #[inline]
    pub const fn colour_of(&self, paddr: u64) -> u32 {
        ((paddr >> self.page_shift) % self.colours as u64) as u32
    }

    /// Returns `true` if `partition` may be given the frame at `paddr`.
    ///
    /// Partitions without an entry get no frames (fail closed).
    pub fn frame_allowed(&self, partition: PartitionId, paddr: u64) -> bool {
        let colour = self.colour_of(paddr);
        self.entries()
            .iter()
            .find(|e| e.partition == partition)
            .is_some_and(|e| e.colours & (1u64 << colour) != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAPS: CatCapabilities = CatCapabilities {
        cbm_len: 16,
        num_clos: 8,
        contiguous_cbm: true,
        cdp: false,
    };

    #[test]
    fn full_32_way_mask_is_contiguous() {
        let caps = CatCapabilities {
            cbm_len: 32,
            ..CAPS
        };
        let req = [cat(0, Criticality::Safety, WayMask::Unified(u32::MAX))];
        assert!(CatPlan::new(caps, &req).is_ok());
        let req = [cat(0, Criticality::Safety, WayMask::Unified(0xFFFF_FFFD))];
        assert_eq!(
            CatPlan::new(caps, &req).err(),
            Some(RtError::InvalidCachePlan)
        );
    }

    fn cat(p: u16, c: Criticality, ways: WayMask) -> CatRequest {
        CatRequest {
            partition: PartitionId(p),
            criticality: c,
            ways,
        }
    }

    #[test]
    fn safety_ways_are_exclusive_best_effort_may_share() {
        let plan = CatPlan::new(
            CAPS,
            &[
                cat(1, Criticality::Safety, WayMask::Unified(0x00f0)),
                cat(2, Criticality::BestEffort, WayMask::Unified(0xff00)),
                cat(3, Criticality::BestEffort, WayMask::Unified(0x0f00)),
            ],
        )
        .unwrap();
        assert_eq!(
            plan.clos_for(PartitionId(3)),
            Some((3, WayMask::Unified(0x0f00)))
        );
        assert_eq!(plan.clos_for(PartitionId(9)), None);
        assert_eq!(
            CatPlan::new(
                CAPS,
                &[
                    cat(1, Criticality::Safety, WayMask::Unified(0x00f0)),
                    cat(2, Criticality::BestEffort, WayMask::Unified(0x0180)),
                ],
            ),
            Err(RtError::CacheIsolationViolated)
        );
    }

    #[test]
    fn masks_are_checked_against_capabilities() {
        for m in [0u32, 0x1_0000, 0b101] {
            assert_eq!(
                CatPlan::new(CAPS, &[cat(1, Criticality::Safety, WayMask::Unified(m))]),
                Err(RtError::InvalidCachePlan)
            );
        }
        let split = WayMask::Split {
            code: 0x3,
            data: 0xc,
        };
        assert_eq!(
            CatPlan::new(CAPS, &[cat(1, Criticality::Safety, split)]),
            Err(RtError::InvalidCachePlan)
        );
        let cdp = CatCapabilities { cdp: true, ..CAPS };
        assert!(CatPlan::new(cdp, &[cat(1, Criticality::Safety, split)]).is_ok());
        let amd = CatCapabilities {
            contiguous_cbm: false,
            ..CAPS
        };
        assert!(CatPlan::new(amd, &[cat(1, Criticality::Safety, WayMask::Unified(0b101))]).is_ok());
    }

    #[test]
    fn clos_capacity_and_duplicates() {
        let small = CatCapabilities {
            num_clos: 2,
            ..CAPS
        };
        assert_eq!(
            CatPlan::new(
                small,
                &[
                    cat(1, Criticality::BestEffort, WayMask::Unified(1)),
                    cat(2, Criticality::BestEffort, WayMask::Unified(1)),
                ],
            ),
            Err(RtError::CapacityExceeded)
        );
        assert_eq!(
            CatPlan::new(
                CAPS,
                &[
                    cat(1, Criticality::BestEffort, WayMask::Unified(1)),
                    cat(1, Criticality::BestEffort, WayMask::Unified(2)),
                ],
            ),
            Err(RtError::DuplicatePartitionId)
        );
    }

    const BARE: CatEnforcement = CatEnforcement::SingleDomainUntested;

    fn req(clos: u16, cbm: Option<u32>, criticality: Criticality) -> ClosRequest {
        ClosRequest {
            clos,
            cbm,
            criticality,
        }
    }

    fn member(clos: u16, criticality: Criticality) -> ClosMember {
        ClosMember { clos, criticality }
    }

    /// Makes room for safety ways by narrowing `CLOS 0` to the top byte.
    fn narrowed_clos0() -> ClosMasks {
        let mut masks = ClosMasks::new();
        let m = masks
            .admit(
                CAPS,
                BARE,
                req(0, Some(0xff00), Criticality::BestEffort),
                &[],
            )
            .unwrap();
        masks.record(0, m);
        masks
    }

    #[test]
    fn zero_cbm_keeps_the_programmed_mask() {
        let mut masks = narrowed_clos0();
        let m = masks
            .admit(
                CAPS,
                BARE,
                req(2, Some(0x00f0), Criticality::BestEffort),
                &[],
            )
            .unwrap();
        masks.record(2, m);
        // A zero-mask re-call joins with the hardware's mask; it must not read as
        // "never programmed" (all ways), and recording zero must not clear it.
        let others = [member(2, Criticality::BestEffort)];
        assert_eq!(
            masks.admit(CAPS, BARE, req(2, None, Criticality::BestEffort), &others),
            Ok(0x00f0)
        );
        masks.record(2, 0);
        assert_eq!(masks.programmed(2), Some(0x00f0));
        // Admission sees CLOS 2 as 0x00f0, not all ways: a safety partition on
        // 0x000f is admitted and one on 0x0030 is refused.
        assert_eq!(
            masks.admit(
                CAPS,
                BARE,
                req(3, Some(0x000f), Criticality::Safety),
                &others
            ),
            Ok(0x000f)
        );
        assert_eq!(
            masks.admit(
                CAPS,
                BARE,
                req(3, Some(0x0030), Criticality::Safety),
                &others
            ),
            Err(RtError::CacheIsolationViolated)
        );
        // A shared CLOS keeps one mask.
        assert_eq!(
            masks.admit(
                CAPS,
                BARE,
                req(2, Some(0x0030), Criticality::BestEffort),
                &others
            ),
            Err(RtError::ClosMaskConflict)
        );
    }

    #[test]
    fn clos0_overlap_breaks_exclusivity() {
        // Untagged tasks run on CLOS 0 with every way until it is narrowed.
        let masks = ClosMasks::new();
        assert_eq!(
            masks.admit(CAPS, BARE, req(1, Some(0x000f), Criticality::Safety), &[]),
            Err(RtError::CacheIsolationViolated)
        );
        let mut masks = narrowed_clos0();
        let m = masks
            .admit(CAPS, BARE, req(1, Some(0x000f), Criticality::Safety), &[])
            .unwrap();
        masks.record(1, m);
        // Widening CLOS 0 back over the safety ways is refused.
        let safety = [member(1, Criticality::Safety)];
        assert_eq!(
            masks.admit(
                CAPS,
                BARE,
                req(0, Some(0xffff), Criticality::BestEffort),
                &safety
            ),
            Err(RtError::CacheIsolationViolated)
        );
        assert_eq!(
            masks.admit(
                CAPS,
                BARE,
                req(0, Some(0xf000), Criticality::BestEffort),
                &safety
            ),
            Ok(0xf000)
        );
        // Safety partitions never run on CLOS 0, and nobody joins a safety CLOS.
        assert_eq!(
            masks.admit(CAPS, BARE, req(0, None, Criticality::Safety), &[]),
            Err(RtError::CacheIsolationViolated)
        );
        assert_eq!(
            masks.admit(CAPS, BARE, req(1, None, Criticality::BestEffort), &safety),
            Err(RtError::CacheIsolationViolated)
        );
        // A safety partition still waiting on CLOS 0 holds no ways of its own.
        assert_eq!(
            masks.admit(
                CAPS,
                BARE,
                req(0, Some(0xff00), Criticality::BestEffort),
                &[member(0, Criticality::Safety)]
            ),
            Ok(0xff00)
        );
    }

    #[test]
    fn safety_needs_single_domain_bare_metal() {
        let masks = narrowed_clos0();
        let safety = req(1, Some(0x000f), Criticality::Safety);
        for e in [
            CatEnforcement::Unavailable,
            CatEnforcement::Guest,
            CatEnforcement::LocalDomainOnly,
        ] {
            assert!(!e.enforces_exclusivity());
            assert_eq!(
                masks.admit(CAPS, e, safety, &[]),
                Err(RtError::CacheIsolationUnenforceable)
            );
            // Best-effort QoS is still allowed; it promises no isolation.
            assert!(
                masks
                    .admit(CAPS, e, req(2, Some(0x00f0), Criticality::BestEffort), &[])
                    .is_ok()
            );
        }
        assert_eq!(masks.admit(CAPS, BARE, safety, &[]), Ok(0x000f));

        assert_eq!(
            CatEnforcement::classify(false, false, Some(1)),
            CatEnforcement::Unavailable
        );
        assert_eq!(
            CatEnforcement::classify(true, true, Some(1)),
            CatEnforcement::Guest
        );
        assert_eq!(
            CatEnforcement::classify(true, false, Some(2)),
            CatEnforcement::LocalDomainOnly
        );
        assert_eq!(
            CatEnforcement::classify(true, false, None),
            CatEnforcement::LocalDomainOnly
        );
        assert_eq!(CatEnforcement::classify(true, false, Some(1)), BARE);
    }

    #[test]
    fn l3_domains_from_cpuid_and_apic_ids() {
        // CPUID.04H subleaf 3 on a part whose L3 is shared by 32 threads:
        // type 3 (unified), level 3, 31 in bits 25:14.
        let eax = 3 | (3 << 5) | (31 << 14);
        assert_eq!(l3_sharing_from_cache_leaf(eax), Some(32));
        assert_eq!(l3_sharing_from_cache_leaf(1 | (1 << 5)), None);
        assert_eq!(l3_sharing_from_cache_leaf(0), None);

        let one_socket: [u32; 4] = [0, 1, 2, 3];
        assert_eq!(l3_domains(&one_socket, 32), Some(1));
        // Second socket starts at APIC ID 32.
        let two_sockets: [u32; 4] = [0, 1, 32, 33];
        assert_eq!(l3_domains(&two_sockets, 32), Some(2));
        // Zen CCX: 16 threads per L3, so IDs 0 and 16 are different domains.
        assert_eq!(l3_domains(&[0, 16], 16), Some(2));
        // Non-power-of-two sharing rounds up, as the APIC ID layout does.
        assert_eq!(l3_domains(&[0, 11, 12], 12), Some(1));
        assert_eq!(l3_domains(&[], 32), None);
        assert_eq!(l3_domains(&[0], 0), None);
    }

    #[test]
    fn clos_admission_rejects_bad_requests() {
        let masks = ClosMasks::new();
        let small = CatCapabilities {
            num_clos: 4,
            ..CAPS
        };
        assert_eq!(
            masks.admit(small, BARE, req(4, None, Criticality::BestEffort), &[]),
            Err(RtError::InvalidCachePlan)
        );
        assert_eq!(
            masks.admit(
                small,
                BARE,
                req(1, Some(0b101), Criticality::BestEffort),
                &[]
            ),
            Err(RtError::InvalidCachePlan)
        );
        // Joining a CLOS other partitions already use takes no extra CLOS.
        let busy = [
            member(1, Criticality::BestEffort),
            member(2, Criticality::BestEffort),
            member(3, Criticality::BestEffort),
        ];
        assert!(
            masks
                .admit(small, BARE, req(1, None, Criticality::BestEffort), &busy)
                .is_ok()
        );
    }

    #[test]
    fn page_colours_follow_geometry_and_fail_closed() {
        // 2 MiB, 16-way, 4 KiB pages: 128 KiB per way, 32 colours.
        let geo = LlcGeometry {
            size_bytes: 2 << 20,
            ways: 16,
            page_bytes: 4096,
        };
        assert_eq!(geo.colours(), Ok(32));
        let plan = ColourPlan::new(
            geo,
            &[
                ColourRequest {
                    partition: PartitionId(1),
                    criticality: Criticality::Safety,
                    colours: 0x0000_ffff,
                },
                ColourRequest {
                    partition: PartitionId(2),
                    criticality: Criticality::BestEffort,
                    colours: 0xffff_0000,
                },
            ],
        )
        .unwrap();
        assert_eq!(plan.colour_of(0), 0);
        assert_eq!(plan.colour_of(31 * 4096 + 12), 31);
        assert_eq!(plan.colour_of(32 * 4096), 0);
        assert!(plan.frame_allowed(PartitionId(1), 3 * 4096));
        assert!(!plan.frame_allowed(PartitionId(1), 16 * 4096));
        assert!(plan.frame_allowed(PartitionId(2), 16 * 4096));
        assert!(!plan.frame_allowed(PartitionId(3), 0));

        let overlap = [
            ColourRequest {
                partition: PartitionId(1),
                criticality: Criticality::Safety,
                colours: 0b11,
            },
            ColourRequest {
                partition: PartitionId(2),
                criticality: Criticality::BestEffort,
                colours: 0b10,
            },
        ];
        assert_eq!(
            ColourPlan::new(geo, &overlap),
            Err(RtError::CacheIsolationViolated)
        );
        let out_of_range = [ColourRequest {
            partition: PartitionId(1),
            criticality: Criticality::Safety,
            colours: 1 << 40,
        }];
        assert_eq!(
            ColourPlan::new(geo, &out_of_range),
            Err(RtError::InvalidCachePlan)
        );
        let bad = LlcGeometry {
            size_bytes: 3 << 20,
            ways: 16,
            page_bytes: 4096,
        };
        assert_eq!(bad.colours(), Err(RtError::InvalidCachePlan));
    }
}
