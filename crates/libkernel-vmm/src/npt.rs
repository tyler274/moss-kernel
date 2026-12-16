//! 4-level Nested Page Table (`NPT`) guest-physical containment and `W^X`
//! validation (`M8a`).

use alloc::vec::Vec;

use crate::VmmError;

/// 4 KiB page size for NPT mappings.
pub const NPT_PAGE_SIZE: u64 = 4096;
/// Page-offset mask for 4 KiB alignment checks.
pub const NPT_PAGE_MASK: u64 = NPT_PAGE_SIZE - 1;
/// Exclusive 48-bit architectural guest-physical upper bound for 4-level NPT.
pub const MAX_NPT_GPA_END: u64 = 1u64 << 48;
/// Exclusive 52-bit architectural host-physical upper bound for x86_64 PTEs.
pub const MAX_NPT_HPA_END: u64 = 1u64 << 52;

/// NPT leaf PTE Present bit.
pub const NPT_PTE_PRESENT: u64 = 1 << 0;
/// NPT leaf PTE Writable bit.
pub const NPT_PTE_WRITE: u64 = 1 << 1;
/// NPT leaf PTE User bit (required for guest access in AMD SVM NPT).
pub const NPT_PTE_USER: u64 = 1 << 2;
/// NPT leaf PTE No-Execute bit (bit 63).
pub const NPT_PTE_NX: u64 = 1 << 63;

/// Access permissions for a 4 KiB NPT leaf mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NptPerm {
    /// Readable.
    pub read: bool,
    /// Writable.
    pub write: bool,
    /// Executable.
    pub exec: bool,
}

impl NptPerm {
    /// Read-only permissions.
    pub const RO: Self = Self {
        read: true,
        write: false,
        exec: false,
    };
    /// Read-write (non-executable) permissions.
    pub const RW: Self = Self {
        read: true,
        write: true,
        exec: false,
    };
    /// Read-execute (non-writable) permissions.
    pub const RX: Self = Self {
        read: true,
        write: false,
        exec: true,
    };

    /// Returns `true` iff `!(self.write && self.exec)` (`W^X`).
    #[inline]
    pub const fn is_wx_safe(self) -> bool {
        !(self.write && self.exec)
    }
}

/// Registered guest-physical memory slot backed by a contiguous host physical
/// range `[host_phys_base, host_phys_base + memory_size)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NptSlot {
    /// Slot identifier.
    pub slot_id: u32,
    /// Guest-physical base address (4 KiB aligned).
    pub guest_phys_addr: u64,
    /// Slot length in bytes (non-zero, 4 KiB aligned).
    pub memory_size: u64,
    /// Host-physical backing base address (4 KiB aligned).
    pub host_phys_base: u64,
}

impl NptSlot {
    /// Validates alignment and architectural bounds for `NptSlot`.
    pub fn validate(&self) -> Result<(), VmmError> {
        if self.memory_size == 0
            || (self.guest_phys_addr & NPT_PAGE_MASK) != 0
            || (self.memory_size & NPT_PAGE_MASK) != 0
            || (self.host_phys_base & NPT_PAGE_MASK) != 0
        {
            return Err(VmmError::UnalignedOrEmpty);
        }
        let Some(gpa_end) = self.guest_phys_addr.checked_add(self.memory_size) else {
            return Err(VmmError::AddressOverflow);
        };
        let Some(hpa_end) = self.host_phys_base.checked_add(self.memory_size) else {
            return Err(VmmError::AddressOverflow);
        };
        if gpa_end > MAX_NPT_GPA_END || hpa_end > MAX_NPT_HPA_END {
            return Err(VmmError::AddressOverflow);
        }
        Ok(())
    }

    /// Returns `true` if `[self.guest_phys_addr, +self.memory_size)` overlaps `other`.
    #[inline]
    pub fn overlaps_gpa(&self, other: &Self) -> bool {
        let a_end = self.guest_phys_addr.saturating_add(self.memory_size);
        let b_end = other.guest_phys_addr.saturating_add(other.memory_size);
        self.guest_phys_addr < b_end && other.guest_phys_addr < a_end
    }

    /// Returns `true` if `[self.host_phys_base, +self.memory_size)` overlaps `other`.
    #[inline]
    pub fn overlaps_hpa(&self, other: &Self) -> bool {
        let a_end = self.host_phys_base.saturating_add(self.memory_size);
        let b_end = other.host_phys_base.saturating_add(other.memory_size);
        self.host_phys_base < b_end && other.host_phys_base < a_end
    }

    /// Resolves a 4 KiB-aligned `gpa` inside this slot to its backing `hpa`.
    #[inline]
    pub fn translate_page(&self, gpa: u64) -> Option<u64> {
        if (gpa & NPT_PAGE_MASK) != 0 || gpa < self.guest_phys_addr {
            return None;
        }
        let off = gpa - self.guest_phys_addr;
        let end_off = off.checked_add(NPT_PAGE_SIZE)?;
        if end_off > self.memory_size {
            return None;
        }
        self.host_phys_base.checked_add(off)
    }
}

/// 4-level x86_64 NPT table indices `(pml4, pdpt, pd, pt)` for a GPA.
#[inline]
pub const fn npt_indices(gpa: u64) -> (usize, usize, usize, usize) {
    (
        ((gpa >> 39) & 0x1FF) as usize,
        ((gpa >> 30) & 0x1FF) as usize,
        ((gpa >> 21) & 0x1FF) as usize,
        ((gpa >> 12) & 0x1FF) as usize,
    )
}

/// Encodes a 4 KiB NPT leaf PTE for `hpa` and `perm`, enforcing `W^X` and
/// 52-bit host-physical bounds.
pub fn encode_npt_leaf_pte(hpa: u64, perm: NptPerm) -> Result<u64, VmmError> {
    if (hpa & NPT_PAGE_MASK) != 0 {
        return Err(VmmError::UnalignedOrEmpty);
    }
    if hpa >= MAX_NPT_HPA_END {
        return Err(VmmError::AddressOverflow);
    }
    if !perm.is_wx_safe() {
        return Err(VmmError::WxViolation);
    }
    let mut pte = (hpa & 0x000F_FFFF_FFFF_F000) | NPT_PTE_USER;
    if perm.read || perm.write || perm.exec {
        pte |= NPT_PTE_PRESENT;
    }
    if perm.write {
        pte |= NPT_PTE_WRITE;
    }
    if !perm.exec {
        pte |= NPT_PTE_NX;
    }
    Ok(pte)
}

/// Single validated 4 KiB NPT leaf mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NptMapping {
    /// Guest-physical page address.
    pub gpa: u64,
    /// Host-physical backing page address.
    pub hpa: u64,
    /// Page permissions (`W^X` enforced).
    pub perm: NptPerm,
    /// Encoded hardware NPT leaf PTE.
    pub pte: u64,
}

/// Validated guest-physical memory space & NPT leaf mapping set.
#[derive(Clone, Debug, Default)]
pub struct NptSpace {
    slots: Vec<NptSlot>,
    mappings: Vec<NptMapping>,
}

impl NptSpace {
    /// Creates an empty `NptSpace`.
    pub const fn new() -> Self {
        Self {
            slots: Vec::new(),
            mappings: Vec::new(),
        }
    }

    /// Registers a guest-physical memory slot with disjoint GPA and HPA ranges.
    pub fn add_slot(&mut self, slot: NptSlot) -> Result<(), VmmError> {
        slot.validate()?;
        if self
            .slots
            .iter()
            .any(|s| s.slot_id == slot.slot_id || s.overlaps_gpa(&slot) || s.overlaps_hpa(&slot))
        {
            return Err(VmmError::SlotConflict);
        }
        self.slots.push(slot);
        Ok(())
    }

    /// Maps a 4 KiB guest page `[gpa, gpa + 4096)` enforcing strict slot
    /// containment and `W^X`.
    pub fn map_page(&mut self, gpa: u64, perm: NptPerm) -> Result<NptMapping, VmmError> {
        if (gpa & NPT_PAGE_MASK) != 0 {
            return Err(VmmError::UnalignedOrEmpty);
        }
        if !perm.is_wx_safe() {
            return Err(VmmError::WxViolation);
        }
        let hpa = self
            .slots
            .iter()
            .find_map(|s| s.translate_page(gpa))
            .ok_or(VmmError::UnmappedGpa)?;
        let pte = encode_npt_leaf_pte(hpa, perm)?;
        let entry = NptMapping {
            gpa,
            hpa,
            perm,
            pte,
        };
        if let Some(existing) = self.mappings.iter_mut().find(|m| m.gpa == gpa) {
            *existing = entry;
        } else {
            self.mappings.push(entry);
        }
        Ok(entry)
    }

    /// Unmaps the 4 KiB guest page at `gpa` if mapped.
    pub fn unmap_page(&mut self, gpa: u64) -> bool {
        if let Some(pos) = self.mappings.iter().position(|m| m.gpa == gpa) {
            self.mappings.swap_remove(pos);
            true
        } else {
            false
        }
    }

    /// Looks up the active mapping for `gpa`.
    pub fn lookup(&self, gpa: u64) -> Option<&NptMapping> {
        self.mappings.iter().find(|m| m.gpa == gpa)
    }

    /// Returns all registered guest-physical slots.
    pub fn slots(&self) -> &[NptSlot] {
        &self.slots
    }

    /// Returns all active NPT leaf mappings.
    pub fn mappings(&self) -> &[NptMapping] {
        &self.mappings
    }
}
