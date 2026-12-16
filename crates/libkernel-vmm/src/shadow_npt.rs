//! Two-level Shadow Nested Page Table (`ShadowNptTable`: `L2 GPA -> L1 GPA -> L0 HPA`)
//! enforcing permission intersection, strict `W^X`, L0 slot containment, and
//! `FLUSH_BY_ASID`-aware TLB invalidation (`M8.5`).

use alloc::vec::Vec;

use crate::VmmError;
use crate::npt::{MAX_NPT_GPA_END, NPT_PAGE_MASK, NptPerm, NptSpace, encode_npt_leaf_pte};
use crate::vmcb::{TLB_CONTROL_DO_NOTHING, TLB_CONTROL_FLUSH_ALL_ASID, TLB_CONTROL_FLUSH_ASID};

/// Computes the strict permission intersection `a ∩ b`.
///
/// If either `a` or `b` satisfies `W^X` (`!(write && exec)`), the returned
/// permission also satisfies `W^X` and can never escalate any access right.
#[inline]
#[must_use]
pub const fn intersect_perms(a: NptPerm, b: NptPerm) -> NptPerm {
    NptPerm {
        read: a.read && b.read,
        write: a.write && b.write,
        exec: a.exec && b.exec,
    }
}

/// Validated two-level shadow NPT leaf entry (`L2 GPA -> L1 GPA -> L0 HPA`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShadowNptMapping {
    /// L2 guest-physical 4 KiB page address.
    pub l2_gpa: u64,
    /// L1 guest-physical 4 KiB page address resolved via L1's NPT.
    pub l1_gpa: u64,
    /// L0 host-physical 4 KiB page address resolved via L0's `NptSpace`.
    pub l0_hpa: u64,
    /// Composed permissions `L0_perm ∩ L2_perm` (`W^X` enforced).
    pub effective_perm: NptPerm,
    /// Encoded hardware shadow NPT leaf PTE pointing to `l0_hpa`.
    pub pte: u64,
}

/// Shadow Nested Page Table tracking composed `L2 GPA -> L1 GPA -> L0 HPA`
/// mappings and pending hardware ASID/TLB flushes.
#[derive(Clone, Debug, Default)]
pub struct ShadowNptTable {
    mappings: Vec<ShadowNptMapping>,
    generation: u64,
    pending_asid_flush: bool,
    pending_all_flush: bool,
}

impl ShadowNptTable {
    /// Creates an empty `ShadowNptTable`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            mappings: Vec::new(),
            generation: 0,
            pending_asid_flush: false,
            pending_all_flush: false,
        }
    }

    /// Number of active shadow NPT page mappings.
    #[must_use]
    pub fn len(&self) -> usize {
        self.mappings.len()
    }

    /// Returns `true` if no shadow mappings exist.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.mappings.is_empty()
    }

    /// Monotonic shadow table update generation.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Looks up the active shadow mapping for `l2_gpa`.
    #[must_use]
    pub fn lookup(&self, l2_gpa: u64) -> Option<&ShadowNptMapping> {
        self.mappings.iter().find(|m| m.l2_gpa == l2_gpa)
    }

    /// Installs or updates a shadow leaf mapping `l2_gpa -> l1_gpa -> l0_hpa`,
    /// failing closed if `l1_gpa` is unmapped in `l0_npt`, unaligned, out of
    /// 48-bit GPA bounds, or if `l2_perm` violates `W^X`.
    pub fn map_l2_page(
        &mut self,
        l0_npt: &NptSpace,
        l2_gpa: u64,
        l1_gpa: u64,
        l2_perm: NptPerm,
    ) -> Result<ShadowNptMapping, VmmError> {
        if (l2_gpa & NPT_PAGE_MASK) != 0 || (l1_gpa & NPT_PAGE_MASK) != 0 {
            return Err(VmmError::UnalignedOrEmpty);
        }
        if l2_gpa >= MAX_NPT_GPA_END || l1_gpa >= MAX_NPT_GPA_END {
            return Err(VmmError::AddressOverflow);
        }
        if !l2_perm.is_wx_safe() {
            return Err(VmmError::WxViolation);
        }

        let l0_mapping = l0_npt.lookup(l1_gpa).ok_or(VmmError::UnmappedGpa)?;
        if !l0_mapping.perm.is_wx_safe() {
            return Err(VmmError::WxViolation);
        }
        let effective_perm = intersect_perms(l0_mapping.perm, l2_perm);
        let pte = encode_npt_leaf_pte(l0_mapping.hpa, effective_perm)?;
        let entry = ShadowNptMapping {
            l2_gpa,
            l1_gpa,
            l0_hpa: l0_mapping.hpa,
            effective_perm,
            pte,
        };

        if let Some(existing) = self.mappings.iter_mut().find(|m| m.l2_gpa == l2_gpa) {
            *existing = entry;
        } else {
            self.mappings.push(entry);
        }
        self.generation = self.generation.wrapping_add(1);
        self.pending_asid_flush = true;
        Ok(entry)
    }

    /// Removes the shadow mapping for `l2_gpa` if present and requests an ASID flush.
    pub fn invalidate_l2_gpa(&mut self, l2_gpa: u64) -> bool {
        if let Some(pos) = self.mappings.iter().position(|m| m.l2_gpa == l2_gpa) {
            self.mappings.swap_remove(pos);
            self.generation = self.generation.wrapping_add(1);
            self.pending_asid_flush = true;
            true
        } else {
            false
        }
    }

    /// Re-validates all shadow entries against the live L0 `NptSpace`, dropping
    /// any entry whose `l1_gpa` was unmapped or whose backing `l0_hpa` changed,
    /// and monotonically tightening permissions if L0 narrowed access.
    ///
    /// Returns the number of entries removed or tightened.
    pub fn sync_with_l0(&mut self, l0_npt: &NptSpace) -> usize {
        let mut changed = 0usize;
        let mut idx = 0usize;
        while idx < self.mappings.len() {
            let cur = self.mappings[idx];
            match l0_npt.lookup(cur.l1_gpa) {
                Some(l0_map) if l0_map.hpa == cur.l0_hpa && l0_map.perm.is_wx_safe() => {
                    let tightened = intersect_perms(l0_map.perm, cur.effective_perm);
                    if tightened != cur.effective_perm {
                        if let Ok(pte) = encode_npt_leaf_pte(cur.l0_hpa, tightened) {
                            self.mappings[idx].effective_perm = tightened;
                            self.mappings[idx].pte = pte;
                            changed += 1;
                            idx += 1;
                        } else {
                            self.mappings.swap_remove(idx);
                            changed += 1;
                        }
                    } else {
                        idx += 1;
                    }
                }
                _ => {
                    self.mappings.swap_remove(idx);
                    changed += 1;
                }
            }
        }
        if changed > 0 {
            self.generation = self.generation.wrapping_add(1);
            self.pending_asid_flush = true;
        }
        changed
    }

    /// Drops all shadow mappings (e.g. upon L1 `nCR3` write) and schedules a
    /// full TLB flush.
    pub fn flush_all(&mut self) {
        self.mappings.clear();
        self.generation = self.generation.wrapping_add(1);
        self.pending_asid_flush = false;
        self.pending_all_flush = true;
    }

    /// Consumes and clears pending TLB invalidation flags, returning the exact
    /// hardware `vmcb02.control.tlb_control` byte for the next `VMRUN`.
    #[must_use]
    pub fn consume_tlb_control(&mut self, flush_by_asid: bool) -> u8 {
        if self.pending_all_flush {
            self.pending_all_flush = false;
            self.pending_asid_flush = false;
            TLB_CONTROL_FLUSH_ALL_ASID
        } else if self.pending_asid_flush {
            self.pending_asid_flush = false;
            if flush_by_asid {
                TLB_CONTROL_FLUSH_ASID
            } else {
                TLB_CONTROL_FLUSH_ALL_ASID
            }
        } else {
            TLB_CONTROL_DO_NOTHING
        }
    }
}
