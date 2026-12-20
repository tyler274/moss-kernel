//! Unified, pure-safe paging architecture traits and `W^X` invariants.
//!
//! This module wraps the existing `x86_64` and `arm64` page-table descriptor
//! types behind a shared [`PagingArch`] / [`PteTrait`] contract so generic
//! walkers, verification harnesses, and future translation domains (`riscv64`,
//! AMD SVM Nested Page Tables, and AMD-Vi I/O page tables) can share canonical
//! address validation, huge-page alignment checks, descriptor encode/decode
//! round-trips, and strict `W^X` enforcement without writing `unsafe`.

#![forbid(unsafe_code)]

use libkernel_memory::address::{PA, TPA};
use libkernel_memory::paging::{
    PaMapper, PageTableEntry, TableMapper, permissions::PtePermissions,
};

use crate::arm64::memory::pg_descriptors::{
    L0Descriptor, L1Descriptor, L2Descriptor, L3Descriptor, MemoryType as Arm64MemType,
};
use crate::x86_64::memory::pg_descriptors::{MemoryType as X86MemType, PDE, PDPE, PML4E, PTE};

/// 4 KiB base page size.
pub const BASE_PAGE_SIZE: usize = 1 << 12;

/// Architecture-independent cacheability / memory-ordering attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchMemType {
    /// Normal write-back cacheable memory.
    Normal,
    /// Strongly ordered / uncacheable device MMIO memory.
    Device,
    /// Write-combining memory (maps to `WC` on x86_64, `Device` on arm64).
    WriteCombining,
    /// Write-through cacheable memory (maps to `WT` on x86_64, `Normal` on arm64).
    WriteThrough,
}

/// 4-level translation table depth (48-bit VA, 4 KiB granule).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PageLevel {
    /// Root table level (PML4 / L0, 512 GiB per entry; table-only).
    L0,
    /// Level 1 (PDPT / L1, 1 GiB huge page or table).
    L1,
    /// Level 2 (PD / L2, 2 MiB huge page or table).
    L2,
    /// Leaf table level (PT / L3, 4 KiB page only).
    L3,
}

impl PageLevel {
    /// Bit shift corresponding to one entry's virtual/physical coverage.
    #[inline]
    pub const fn shift(self) -> usize {
        match self {
            Self::L0 => 39,
            Self::L1 => 30,
            Self::L2 => 21,
            Self::L3 => 12,
        }
    }

    /// Size in bytes covered by one entry at this level.
    #[inline]
    pub const fn page_size(self) -> usize {
        1usize << self.shift()
    }

    /// Returns `true` if entries at this level may map physical memory directly.
    #[inline]
    pub const fn is_leaf_capable(self) -> bool {
        !matches!(self, Self::L0)
    }

    /// Returns `true` if entries at this level may point to a next-level table.
    #[inline]
    pub const fn is_table_capable(self) -> bool {
        !matches!(self, Self::L3)
    }
}

/// Errors produced when validating or encoding a page-table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagingError {
    /// Virtual address fails the architecture's canonical sign-extension check.
    NonCanonicalAddress,
    /// Virtual address is not aligned to the requested [`PageLevel`].
    MisalignedVirtual,
    /// Physical address is not aligned to the requested [`PageLevel`] (or 4 KiB for tables).
    MisalignedPhysical,
    /// Physical address exceeds the architecture's supported `PA_BITS`.
    PhysicalOutOfRange,
    /// Permissions grant both write and execute, violating strict `W^X`.
    WxViolation,
    /// Requested operation (leaf or table) is invalid at the given [`PageLevel`].
    UnsupportedLevel,
}

/// Returns `true` iff `perms` satisfies strict `W^X` (never both writable and executable).
#[inline]
pub const fn is_wx_safe(perms: PtePermissions) -> bool {
    !(perms.is_write() && perms.is_execute())
}

/// Checks whether a 64-bit virtual address is canonical for a `va_bits`-wide
/// sign-extended address space (e.g., `va_bits = 48` for 4-level x86_64/arm64).
#[inline]
pub const fn is_canonical_va_bits(va: u64, va_bits: u32) -> bool {
    debug_assert!(va_bits > 0 && va_bits < 64);
    let sign_shift = 64 - va_bits;
    ((va as i64) << sign_shift >> sign_shift) as u64 == va
}

/// Checks whether `addr` is aligned to `1 << shift`.
#[inline]
pub const fn is_aligned_to_shift(addr: u64, shift: usize) -> bool {
    if shift >= 64 {
        return addr == 0;
    }
    (addr & ((1u64 << shift) - 1)) == 0
}

/// Checks whether `pa` fits within `pa_bits` physical address bits.
#[inline]
pub const fn pa_in_range(pa: u64, pa_bits: u32) -> bool {
    if pa_bits >= 64 {
        return true;
    }
    (pa >> pa_bits) == 0
}

/// Shared contract for an architecture-specific page-table descriptor at a
/// known [`PageLevel`].
pub trait PteTrait: Copy + Eq + core::fmt::Debug {
    /// Translation level this descriptor belongs to.
    fn level(self) -> PageLevel;

    /// Raw 64-bit hardware descriptor value.
    fn raw(self) -> u64;

    /// Wraps a raw 64-bit descriptor value at the given translation level.
    fn from_raw(level: PageLevel, raw: u64) -> Self;

    /// Returns `true` if the valid/present bit(s) are set.
    fn is_present(self) -> bool;

    /// Returns `true` if this entry points to a next-level page table.
    fn is_table(self) -> bool;

    /// Returns `true` if this entry maps a physical block or page directly.
    fn is_leaf(self) -> bool;

    /// Physical address mapped by a leaf descriptor, or `None` if not a leaf.
    fn mapped_pa(self) -> Option<u64>;

    /// Physical address of the next-level page table, or `None` if not a table.
    fn next_table_pa(self) -> Option<u64>;

    /// Decoded permissions for a leaf descriptor, or `None` if not a leaf.
    fn permissions(self) -> Option<PtePermissions>;

    /// Returns `true` if this descriptor is a leaf mapping that is both writable
    /// and executable.
    #[inline]
    fn violates_wx(self) -> bool {
        self.permissions().is_some_and(|p| !is_wx_safe(p))
    }
}

/// Unified architecture-level paging operations and invariants.
pub trait PagingArch {
    /// Human-readable architecture identifier.
    const NAME: &'static str;
    /// Virtual address width in bits for the canonical check.
    const VA_BITS: u32;
    /// Maximum physical address width in bits encoded by descriptors.
    const PA_BITS: u32;
    /// Descriptor wrapper type implementing [`PteTrait`].
    type Entry: PteTrait;

    /// Validates that `va` is canonical for this architecture.
    #[inline]
    fn is_canonical_va(va: u64) -> bool {
        is_canonical_va_bits(va, Self::VA_BITS)
    }

    /// Validates virtual/physical address bounds, huge-page alignment, level
    /// capability, and strict `W^X` before installing a leaf mapping.
    fn validate_mapping(
        va: u64,
        pa: u64,
        level: PageLevel,
        perms: PtePermissions,
    ) -> Result<(), PagingError> {
        if !level.is_leaf_capable() {
            return Err(PagingError::UnsupportedLevel);
        }
        if !Self::is_canonical_va(va) {
            return Err(PagingError::NonCanonicalAddress);
        }
        if !is_aligned_to_shift(va, level.shift()) {
            return Err(PagingError::MisalignedVirtual);
        }
        if !is_aligned_to_shift(pa, level.shift()) {
            return Err(PagingError::MisalignedPhysical);
        }
        if !pa_in_range(pa, Self::PA_BITS) {
            return Err(PagingError::PhysicalOutOfRange);
        }
        if !is_wx_safe(perms) {
            return Err(PagingError::WxViolation);
        }
        Ok(())
    }

    /// Validates and encodes a leaf (block or page) descriptor, rejecting
    /// non-leaf levels, misaligned/out-of-range physical addresses, and `W+X`.
    fn encode_leaf(
        level: PageLevel,
        pa: u64,
        mem_type: ArchMemType,
        perms: PtePermissions,
    ) -> Result<Self::Entry, PagingError>;

    /// Validates and encodes a table descriptor pointing to a 4 KiB-aligned
    /// next-level page table.
    fn encode_table(level: PageLevel, next_table_pa: u64) -> Result<Self::Entry, PagingError>;
}

/// Level-tagged x86_64 4-level page-table entry wrapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct X86_64Entry {
    level: PageLevel,
    raw: u64,
}

impl PteTrait for X86_64Entry {
    #[inline]
    fn level(self) -> PageLevel {
        self.level
    }

    #[inline]
    fn raw(self) -> u64 {
        self.raw
    }

    #[inline]
    fn from_raw(level: PageLevel, raw: u64) -> Self {
        Self { level, raw }
    }

    #[inline]
    fn is_present(self) -> bool {
        match self.level {
            PageLevel::L0 => PML4E::from_raw(self.raw).is_valid(),
            PageLevel::L1 => PDPE::from_raw(self.raw).is_valid(),
            PageLevel::L2 => PDE::from_raw(self.raw).is_valid(),
            PageLevel::L3 => PTE::from_raw(self.raw).is_valid(),
        }
    }

    #[inline]
    fn is_table(self) -> bool {
        self.next_table_pa().is_some()
    }

    #[inline]
    fn is_leaf(self) -> bool {
        self.mapped_pa().is_some()
    }

    fn mapped_pa(self) -> Option<u64> {
        match self.level {
            PageLevel::L0 => None,
            PageLevel::L1 => PDPE::from_raw(self.raw)
                .mapped_address()
                .map(|pa| pa.value() as u64),
            PageLevel::L2 => PDE::from_raw(self.raw)
                .mapped_address()
                .map(|pa| pa.value() as u64),
            PageLevel::L3 => PTE::from_raw(self.raw)
                .mapped_address()
                .map(|pa| pa.value() as u64),
        }
    }

    fn next_table_pa(self) -> Option<u64> {
        match self.level {
            PageLevel::L0 => PML4E::from_raw(self.raw)
                .next_table_address()
                .map(|pa| pa.value() as u64),
            PageLevel::L1 => PDPE::from_raw(self.raw)
                .next_table_address()
                .map(|pa| pa.value() as u64),
            PageLevel::L2 => PDE::from_raw(self.raw)
                .next_table_address()
                .map(|pa| pa.value() as u64),
            PageLevel::L3 => None,
        }
    }

    fn permissions(self) -> Option<PtePermissions> {
        if !self.is_leaf() {
            return None;
        }
        let perms = match self.level {
            PageLevel::L0 => return None,
            PageLevel::L1 => PDPE::from_raw(self.raw).permissions(),
            PageLevel::L2 => PDE::from_raw(self.raw).permissions(),
            PageLevel::L3 => PTE::from_raw(self.raw).permissions(),
        };
        Some(perms)
    }
}

/// x86_64 4-level paging implementation backed by `x86_64::memory::pg_descriptors`.
pub struct X86_64Paging;

impl X86_64Paging {
    #[inline]
    const fn map_mem_type(mem_type: ArchMemType) -> X86MemType {
        match mem_type {
            ArchMemType::Normal => X86MemType::WB,
            ArchMemType::Device => X86MemType::UC,
            ArchMemType::WriteCombining => X86MemType::WC,
            ArchMemType::WriteThrough => X86MemType::WT,
        }
    }
}

impl PagingArch for X86_64Paging {
    const NAME: &'static str = "x86_64-4level";
    const VA_BITS: u32 = 48;
    const PA_BITS: u32 = 52;
    type Entry = X86_64Entry;

    fn encode_leaf(
        level: PageLevel,
        pa: u64,
        mem_type: ArchMemType,
        perms: PtePermissions,
    ) -> Result<Self::Entry, PagingError> {
        if !level.is_leaf_capable() {
            return Err(PagingError::UnsupportedLevel);
        }
        if !is_aligned_to_shift(pa, level.shift()) {
            return Err(PagingError::MisalignedPhysical);
        }
        if !pa_in_range(pa, Self::PA_BITS) {
            return Err(PagingError::PhysicalOutOfRange);
        }
        if !is_wx_safe(perms) {
            return Err(PagingError::WxViolation);
        }
        let pa_typed = PA::from_value(pa as usize);
        let mt = Self::map_mem_type(mem_type);
        let raw = match level {
            PageLevel::L0 => return Err(PagingError::UnsupportedLevel),
            PageLevel::L1 => PDPE::new_map_pa(pa_typed, mt, perms).as_raw(),
            PageLevel::L2 => PDE::new_map_pa(pa_typed, mt, perms).as_raw(),
            PageLevel::L3 => PTE::new_map_pa(pa_typed, mt, perms).as_raw(),
        };
        Ok(X86_64Entry { level, raw })
    }

    fn encode_table(level: PageLevel, next_table_pa: u64) -> Result<Self::Entry, PagingError> {
        if !level.is_table_capable() {
            return Err(PagingError::UnsupportedLevel);
        }
        if !is_aligned_to_shift(next_table_pa, PageLevel::L3.shift()) {
            return Err(PagingError::MisalignedPhysical);
        }
        if !pa_in_range(next_table_pa, Self::PA_BITS) {
            return Err(PagingError::PhysicalOutOfRange);
        }
        let pa = next_table_pa as usize;
        let raw = match level {
            PageLevel::L0 => PML4E::new_next_table(TPA::from_value(pa)).as_raw(),
            PageLevel::L1 => PDPE::new_next_table(TPA::from_value(pa)).as_raw(),
            PageLevel::L2 => PDE::new_next_table(TPA::from_value(pa)).as_raw(),
            PageLevel::L3 => return Err(PagingError::UnsupportedLevel),
        };
        Ok(X86_64Entry { level, raw })
    }
}

/// Level-tagged AArch64 4-level (4 KiB granule) page-table entry wrapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arm64Entry {
    level: PageLevel,
    raw: u64,
}

impl PteTrait for Arm64Entry {
    #[inline]
    fn level(self) -> PageLevel {
        self.level
    }

    #[inline]
    fn raw(self) -> u64 {
        self.raw
    }

    #[inline]
    fn from_raw(level: PageLevel, raw: u64) -> Self {
        Self { level, raw }
    }

    #[inline]
    fn is_present(self) -> bool {
        match self.level {
            PageLevel::L0 => L0Descriptor::from_raw(self.raw).is_valid(),
            PageLevel::L1 => L1Descriptor::from_raw(self.raw).is_valid(),
            PageLevel::L2 => L2Descriptor::from_raw(self.raw).is_valid(),
            PageLevel::L3 => L3Descriptor::from_raw(self.raw).is_valid(),
        }
    }

    #[inline]
    fn is_table(self) -> bool {
        self.next_table_pa().is_some()
    }

    #[inline]
    fn is_leaf(self) -> bool {
        self.mapped_pa().is_some()
    }

    fn mapped_pa(self) -> Option<u64> {
        match self.level {
            PageLevel::L0 => None,
            PageLevel::L1 => L1Descriptor::from_raw(self.raw)
                .mapped_address()
                .map(|pa| pa.value() as u64),
            PageLevel::L2 => L2Descriptor::from_raw(self.raw)
                .mapped_address()
                .map(|pa| pa.value() as u64),
            PageLevel::L3 => L3Descriptor::from_raw(self.raw)
                .mapped_address()
                .map(|pa| pa.value() as u64),
        }
    }

    fn next_table_pa(self) -> Option<u64> {
        match self.level {
            PageLevel::L0 => L0Descriptor::from_raw(self.raw)
                .next_table_address()
                .map(|pa| pa.value() as u64),
            PageLevel::L1 => L1Descriptor::from_raw(self.raw)
                .next_table_address()
                .map(|pa| pa.value() as u64),
            PageLevel::L2 => L2Descriptor::from_raw(self.raw)
                .next_table_address()
                .map(|pa| pa.value() as u64),
            PageLevel::L3 => None,
        }
    }

    fn permissions(self) -> Option<PtePermissions> {
        match self.level {
            PageLevel::L0 => None,
            PageLevel::L1 => L1Descriptor::from_raw(self.raw).permissions(),
            PageLevel::L2 => L2Descriptor::from_raw(self.raw).permissions(),
            PageLevel::L3 => L3Descriptor::from_raw(self.raw).permissions(),
        }
    }
}

/// AArch64 4-level (4 KiB granule, 48-bit VA/PA) paging implementation backed by
/// `arm64::memory::pg_descriptors`.
pub struct Arm64Paging;

impl Arm64Paging {
    #[inline]
    const fn map_mem_type(mem_type: ArchMemType) -> Arm64MemType {
        match mem_type {
            ArchMemType::Normal | ArchMemType::WriteThrough => Arm64MemType::Normal,
            ArchMemType::Device | ArchMemType::WriteCombining => Arm64MemType::Device,
        }
    }
}

impl PagingArch for Arm64Paging {
    const NAME: &'static str = "arm64-4level-4k";
    const VA_BITS: u32 = 48;
    const PA_BITS: u32 = 48;
    type Entry = Arm64Entry;

    fn encode_leaf(
        level: PageLevel,
        pa: u64,
        mem_type: ArchMemType,
        perms: PtePermissions,
    ) -> Result<Self::Entry, PagingError> {
        if !level.is_leaf_capable() {
            return Err(PagingError::UnsupportedLevel);
        }
        if !is_aligned_to_shift(pa, level.shift()) {
            return Err(PagingError::MisalignedPhysical);
        }
        if !pa_in_range(pa, Self::PA_BITS) {
            return Err(PagingError::PhysicalOutOfRange);
        }
        if !is_wx_safe(perms) {
            return Err(PagingError::WxViolation);
        }
        let pa_typed = PA::from_value(pa as usize);
        let mt = Self::map_mem_type(mem_type);
        let raw = match level {
            PageLevel::L0 => return Err(PagingError::UnsupportedLevel),
            PageLevel::L1 => L1Descriptor::new_map_pa(pa_typed, mt, perms).as_raw(),
            PageLevel::L2 => L2Descriptor::new_map_pa(pa_typed, mt, perms).as_raw(),
            PageLevel::L3 => L3Descriptor::new_map_pa(pa_typed, mt, perms).as_raw(),
        };
        Ok(Arm64Entry { level, raw })
    }

    fn encode_table(level: PageLevel, next_table_pa: u64) -> Result<Self::Entry, PagingError> {
        if !level.is_table_capable() {
            return Err(PagingError::UnsupportedLevel);
        }
        if !is_aligned_to_shift(next_table_pa, PageLevel::L3.shift()) {
            return Err(PagingError::MisalignedPhysical);
        }
        if !pa_in_range(next_table_pa, Self::PA_BITS) {
            return Err(PagingError::PhysicalOutOfRange);
        }
        let pa = next_table_pa as usize;
        let raw = match level {
            PageLevel::L0 => L0Descriptor::new_next_table(TPA::from_value(pa)).as_raw(),
            PageLevel::L1 => L1Descriptor::new_next_table(TPA::from_value(pa)).as_raw(),
            PageLevel::L2 => L2Descriptor::new_next_table(TPA::from_value(pa)).as_raw(),
            PageLevel::L3 => return Err(PagingError::UnsupportedLevel),
        };
        Ok(Arm64Entry { level, raw })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip_arch<A: PagingArch>(pa_limit_bits: u32) {
        assert!(A::is_canonical_va(0));
        assert!(A::is_canonical_va(0x0000_7FFF_FFFF_FFFF));
        assert!(!A::is_canonical_va(0x0000_8000_0000_0000));
        assert!(!A::is_canonical_va(0xFFFF_7FFF_FFFF_FFFF));
        assert!(A::is_canonical_va(0xFFFF_8000_0000_0000));
        assert!(A::is_canonical_va(u64::MAX));

        // L0 never maps leaves; L3 never points to tables.
        assert_eq!(
            A::encode_leaf(
                PageLevel::L0,
                0,
                ArchMemType::Normal,
                PtePermissions::ro(false)
            ),
            Err(PagingError::UnsupportedLevel)
        );
        assert_eq!(
            A::encode_table(PageLevel::L3, 0x1000),
            Err(PagingError::UnsupportedLevel)
        );

        // Strict W^X rejection on all leaf levels.
        for level in [PageLevel::L1, PageLevel::L2, PageLevel::L3] {
            for user in [false, true] {
                assert_eq!(
                    A::encode_leaf(level, 0, ArchMemType::Normal, PtePermissions::rwx(user)),
                    Err(PagingError::WxViolation)
                );
                assert_eq!(
                    A::validate_mapping(0, 0, level, PtePermissions::rwx(user)),
                    Err(PagingError::WxViolation)
                );
            }
        }

        // Alignment and PA range checks.
        let one_gib = 1u64 << 30;
        let two_mib = 1u64 << 21;
        let four_kib = 1u64 << 12;
        assert_eq!(
            A::encode_leaf(
                PageLevel::L1,
                two_mib,
                ArchMemType::Normal,
                PtePermissions::ro(false)
            ),
            Err(PagingError::MisalignedPhysical)
        );
        assert_eq!(
            A::encode_leaf(
                PageLevel::L2,
                four_kib,
                ArchMemType::Normal,
                PtePermissions::ro(false)
            ),
            Err(PagingError::MisalignedPhysical)
        );
        assert_eq!(
            A::validate_mapping(0x1000, two_mib, PageLevel::L2, PtePermissions::ro(false)),
            Err(PagingError::MisalignedVirtual)
        );
        assert_eq!(
            A::encode_table(PageLevel::L0, 0x1001),
            Err(PagingError::MisalignedPhysical)
        );
        let too_high = 1u64 << pa_limit_bits;
        assert_eq!(
            A::encode_leaf(
                PageLevel::L3,
                too_high,
                ArchMemType::Normal,
                PtePermissions::ro(false)
            ),
            Err(PagingError::PhysicalOutOfRange)
        );
        assert_eq!(
            A::encode_table(PageLevel::L0, too_high),
            Err(PagingError::PhysicalOutOfRange)
        );

        // Full encode/decode round-trip across levels, memory types, and W^X-safe perms.
        for (level, pa) in [
            (PageLevel::L1, one_gib),
            (PageLevel::L2, two_mib * 3),
            (PageLevel::L3, four_kib * 0x123),
        ] {
            for mt in [
                ArchMemType::Normal,
                ArchMemType::Device,
                ArchMemType::WriteCombining,
                ArchMemType::WriteThrough,
            ] {
                for perms in [
                    PtePermissions::ro(false),
                    PtePermissions::ro(true),
                    PtePermissions::rw(false),
                    PtePermissions::rw(true),
                    PtePermissions::rx(false),
                    PtePermissions::rx(true),
                ] {
                    A::validate_mapping(0xFFFF_8000_0000_0000, pa, level, perms).unwrap();
                    let entry = A::encode_leaf(level, pa, mt, perms).unwrap();
                    assert_eq!(entry.level(), level);
                    assert!(entry.is_present());
                    assert!(entry.is_leaf());
                    assert!(!entry.is_table());
                    assert!(!entry.violates_wx());
                    assert_eq!(entry.mapped_pa(), Some(pa));
                    assert_eq!(entry.next_table_pa(), None);
                    assert_eq!(entry.permissions(), Some(perms));
                    let decoded = A::Entry::from_raw(level, entry.raw());
                    assert_eq!(decoded, entry);
                }
            }
        }

        // Table entry round-trip.
        for level in [PageLevel::L0, PageLevel::L1, PageLevel::L2] {
            let table_pa = 0x20_0000;
            let entry = A::encode_table(level, table_pa).unwrap();
            assert!(entry.is_present());
            assert!(entry.is_table());
            assert!(!entry.is_leaf());
            assert!(!entry.violates_wx());
            assert_eq!(entry.next_table_pa(), Some(table_pa));
            assert_eq!(entry.mapped_pa(), None);
            assert_eq!(entry.permissions(), None);
        }
    }

    #[test]
    fn x86_64_and_arm64_paging_arch_roundtrip() {
        roundtrip_arch::<X86_64Paging>(52);
        roundtrip_arch::<Arm64Paging>(48);
    }

    #[test]
    fn raw_descriptors_match_existing_arch_builders() {
        let pa = 0x0040_0000u64;
        let perms = PtePermissions::rx(true);
        let x86_entry =
            X86_64Paging::encode_leaf(PageLevel::L3, pa, ArchMemType::Normal, perms).unwrap();
        assert_eq!(
            x86_entry.raw(),
            PTE::new_map_pa(PA::from_value(pa as usize), X86MemType::WB, perms).as_raw()
        );
        let arm_entry =
            Arm64Paging::encode_leaf(PageLevel::L3, pa, ArchMemType::Normal, perms).unwrap();
        assert_eq!(
            arm_entry.raw(),
            L3Descriptor::new_map_pa(PA::from_value(pa as usize), Arm64MemType::Normal, perms)
                .as_raw()
        );

        let wc = X86_64Paging::encode_leaf(
            PageLevel::L2,
            0x20_0000,
            ArchMemType::WriteCombining,
            PtePermissions::rw(false),
        )
        .unwrap();
        assert_eq!(PDE::from_raw(wc.raw()).memory_type(), X86MemType::WC);
    }

    #[test]
    fn detects_raw_wx_violation() {
        let raw_x86 = PTE::new_map_pa(
            PA::from_value(0x1000),
            X86MemType::WB,
            PtePermissions::rwx(false),
        )
        .as_raw();
        assert!(X86_64Entry::from_raw(PageLevel::L3, raw_x86).violates_wx());

        let raw_arm = L3Descriptor::new_map_pa(
            PA::from_value(0x1000),
            Arm64MemType::Normal,
            PtePermissions::rwx(true),
        )
        .as_raw();
        assert!(Arm64Entry::from_raw(PageLevel::L3, raw_arm).violates_wx());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_perms() -> PtePermissions {
        let read: bool = kani::any();
        let write: bool = kani::any();
        let exec: bool = kani::any();
        let user: bool = kani::any();
        // `PtePermissions::from_raw_bits` forbids simultaneous write + CoW.
        let cow = if write { false } else { kani::any() };
        PtePermissions::from_raw_bits(read, write, exec, user, cow)
    }

    #[kani::proof]
    fn paging_arch_canonical_va_sign_extension() {
        let va: u64 = kani::any();
        let canonical = is_canonical_va_bits(va, 48);
        let top = va >> 47;
        assert_eq!(canonical, top == 0 || top == 0x1_FFFF);
    }

    #[kani::proof]
    fn paging_arch_wx_enforced_x86_64() {
        let perms = any_perms();
        let res = X86_64Paging::encode_leaf(PageLevel::L3, 0x1000, ArchMemType::Normal, perms);
        if perms.is_write() && perms.is_execute() {
            assert_eq!(res, Err(PagingError::WxViolation));
        } else {
            let entry = res.expect("valid W^X perms must encode");
            assert!(!entry.violates_wx());
        }
    }

    #[kani::proof]
    fn paging_arch_wx_enforced_arm64() {
        let perms = any_perms();
        let res = Arm64Paging::encode_leaf(PageLevel::L3, 0x1000, ArchMemType::Normal, perms);
        if perms.is_write() && perms.is_execute() {
            assert_eq!(res, Err(PagingError::WxViolation));
        } else {
            let entry = res.expect("valid W^X perms must encode");
            assert!(!entry.violates_wx());
        }
    }

    #[kani::proof]
    fn paging_arch_x86_64_leaf_roundtrip() {
        let pfn: u64 = kani::any();
        let pa = (pfn & ((1u64 << 40) - 1)) << 12;
        let user: bool = kani::any();
        let write: bool = kani::any();
        let perms = if write {
            PtePermissions::rw(user)
        } else {
            PtePermissions::ro(user)
        };
        let entry =
            X86_64Paging::encode_leaf(PageLevel::L3, pa, ArchMemType::Normal, perms).unwrap();
        assert_eq!(entry.mapped_pa(), Some(pa));
        assert_eq!(entry.permissions(), Some(perms));
        assert!(!entry.violates_wx());
    }

    #[kani::proof]
    fn paging_arch_arm64_leaf_roundtrip() {
        let pfn: u64 = kani::any();
        let pa = (pfn & ((1u64 << 36) - 1)) << 12;
        let user: bool = kani::any();
        let exec: bool = kani::any();
        let perms = if exec {
            PtePermissions::rx(user)
        } else {
            PtePermissions::rw(user)
        };
        let entry =
            Arm64Paging::encode_leaf(PageLevel::L3, pa, ArchMemType::Normal, perms).unwrap();
        assert_eq!(entry.mapped_pa(), Some(pa));
        assert_eq!(entry.permissions(), Some(perms));
        assert!(!entry.violates_wx());
    }
}
