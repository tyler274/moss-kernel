//! Last-level cache partitioning policy model (`RT-M8.1`).
//!
//! Two mechanisms keep safety partitions from sharing LLC capacity with anyone else:
//! - [`CatPlan`]: hardware Cache Allocation Technology. Each partition gets a class
//!   of service (CLOS) with a capacity bitmask (CBM) of LLC ways, optionally split
//!   into code and data masks (CDP).
//! - [`ColourPlan`]: software page colouring for LLCs without CAT. Physical frames
//!   are grouped by the LLC set-index bits above the page offset, and each partition
//!   may only be given frames of its own colours.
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
