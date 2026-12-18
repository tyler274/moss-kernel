//! `ib_access_flags` validation.

use crate::RdmaError;
use bitflags::bitflags;

bitflags! {
    /// Linux `enum ib_access_flags` bits accepted by memory registration and window binding.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Access: u32 {
        /// `IB_ACCESS_LOCAL_WRITE`.
        const LOCAL_WRITE = 1 << 0;
        /// `IB_ACCESS_REMOTE_WRITE`.
        const REMOTE_WRITE = 1 << 1;
        /// `IB_ACCESS_REMOTE_READ`.
        const REMOTE_READ = 1 << 2;
        /// `IB_ACCESS_REMOTE_ATOMIC`.
        const REMOTE_ATOMIC = 1 << 3;
        /// `IB_ACCESS_MW_BIND`.
        const MW_BIND = 1 << 4;
        /// `IB_ZERO_BASED`.
        const ZERO_BASED = 1 << 5;
        /// `IB_ACCESS_ON_DEMAND`.
        const ON_DEMAND = 1 << 6;
        /// `IB_ACCESS_HUGETLB`.
        const HUGETLB = 1 << 7;
        /// `IB_ACCESS_RELAXED_ORDERING`.
        const RELAXED_ORDERING = 1 << 20;
    }
}

impl Access {
    /// Decodes userspace access flags, rejecting unknown bits and combinations Linux
    /// `ib_check_mr_access` rejects: remote write or atomic without local write.
    pub const fn decode(raw: u32) -> Result<Self, RdmaError> {
        let Some(access) = Self::from_bits(raw) else {
            return Err(RdmaError::AccessDenied);
        };
        if access.intersects(Self::REMOTE_WRITE.union(Self::REMOTE_ATOMIC))
            && !access.contains(Self::LOCAL_WRITE)
        {
            return Err(RdmaError::AccessDenied);
        }
        Ok(access)
    }

    /// True if the region may be exposed to a remote peer through an `rkey`.
    pub const fn is_remote(self) -> bool {
        self.intersects(
            Self::REMOTE_READ
                .union(Self::REMOTE_WRITE)
                .union(Self::REMOTE_ATOMIC),
        )
    }

    /// True if DMA into the region requires a writable pin.
    pub const fn needs_writable_pin(self) -> bool {
        self.intersects(
            Self::LOCAL_WRITE
                .union(Self::REMOTE_WRITE)
                .union(Self::REMOTE_ATOMIC),
        )
    }
}
