//! Linux `gfp_t` allocation flag representation and validation.

/// Internal bitmask for GFP flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct GfpFlags(u32);

impl GfpFlags {
    /// Non-blocking allocation without reclaim or waiting.
    pub const NOWAIT: Self = Self(0);
    /// Direct reclaim allowed (`___GFP_DIRECT_RECLAIM`).
    pub const DIRECT_RECLAIM: Self = Self(1 << 0);
    /// Background kswapd reclaim allowed (`___GFP_KSWAPD_RECLAIM`).
    pub const KSWAP_RECLAIM: Self = Self(1 << 1);
    /// May issue filesystem/block I/O (`___GFP_IO`).
    pub const IO: Self = Self(1 << 2);
    /// May enter filesystem code (`___GFP_FS`).
    pub const FS: Self = Self(1 << 3);
    /// High-priority emergency reserve access (`___GFP_HIGH`).
    pub const HIGH: Self = Self(1 << 4);
    /// Zero-initialize returned memory (`___GFP_ZERO`).
    pub const ZERO: Self = Self(1 << 5);
    /// Suppress allocation failure warnings (`___GFP_NOWARN`).
    pub const NOWARN: Self = Self(1 << 6);
    /// Retry allocation while making progress (`___GFP_RETRY_MAYFAIL`).
    pub const RETRY_MAYFAIL: Self = Self(1 << 7);
    /// Restrict physical memory below 4 GiB (`___GFP_DMA32`).
    pub const DMA32: Self = Self(1 << 8);
    /// High-memory user page pool (`___GFP_HIGHMEM`).
    pub const HIGHMEM: Self = Self(1 << 9);

    /// Standard atomic context mask (`GFP_ATOMIC`).
    pub const ATOMIC: Self = Self(Self::HIGH.0 | Self::KSWAP_RECLAIM.0);
    /// Standard sleepable kernel allocation (`GFP_KERNEL`).
    pub const KERNEL: Self =
        Self(Self::DIRECT_RECLAIM.0 | Self::KSWAP_RECLAIM.0 | Self::IO.0 | Self::FS.0);
    /// Standard zeroed kernel allocation (`GFP_KERNEL | __GFP_ZERO`).
    pub const KERNEL_ZERO: Self = Self(Self::KERNEL.0 | Self::ZERO.0);
    /// User-space movable highmem allocation (`GFP_HIGHUSER`).
    pub const HIGHUSER: Self = Self(Self::KERNEL.0 | Self::HIGHMEM.0);

    /// Mask of all recognized flag bits.
    pub const ALL_VALID: u32 = (1 << 10) - 1;

    /// Constructs flags from a raw bitmask, rejecting unknown bits.
    #[must_use]
    pub const fn from_raw(bits: u32) -> Option<Self> {
        if bits & !Self::ALL_VALID == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Returns the raw flag bits.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Combines two flag sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` when `other` bits are all set.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` if allocation may sleep (direct reclaim enabled).
    #[must_use]
    pub const fn may_sleep(self) -> bool {
        self.contains(Self::DIRECT_RECLAIM)
    }

    /// Returns `true` if returned pages must be zeroed.
    #[must_use]
    pub const fn must_zero(self) -> bool {
        self.contains(Self::ZERO)
    }

    /// Validates cross-flag compatibility (e.g. `DMA32` and `HIGHMEM` conflict).
    #[must_use]
    pub const fn is_consistent(self) -> bool {
        if (self.0 & !Self::ALL_VALID) != 0 {
            return false;
        }
        if self.contains(Self::DMA32) && self.contains(Self::HIGHMEM) {
            return false;
        }
        // `FS` without `IO` violates Linux reclaim ordering rules.
        if self.contains(Self::FS) && !self.contains(Self::IO) {
            return false;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gfp_presets_and_conflicts() {
        assert!(GfpFlags::KERNEL.is_consistent());
        assert!(GfpFlags::KERNEL.may_sleep());
        assert!(!GfpFlags::KERNEL.must_zero());
        assert!(GfpFlags::KERNEL_ZERO.must_zero());
        assert!(GfpFlags::ATOMIC.is_consistent());
        assert!(!GfpFlags::ATOMIC.may_sleep());
        assert!(GfpFlags::NOWAIT.is_consistent());
        assert!(GfpFlags::HIGHUSER.is_consistent());
        assert!(!GfpFlags::DMA32.union(GfpFlags::HIGHMEM).is_consistent());
        assert!(!GfpFlags::FS.is_consistent());
        assert_eq!(GfpFlags::from_raw(1 << 31), None);
    }
}
