//! 4-level AMD SVM Nested Page Table (`nCR3`) hardware table backed by
//! pinned guest memory pages and strict `W^X` leaf PTEs from `libkernel-vmm`.

use alloc::{collections::BTreeMap, vec, vec::Vec};
use core::{
    ptr,
    sync::atomic::{AtomicU64, Ordering, fence},
};

use libkernel::{
    error::{KernelError, Result},
    memory::{PAGE_SIZE, address::PA, allocators::phys::PageAllocation},
};
use libkernel_vmm::{
    VmmError,
    npt::{
        MAX_NPT_GPA_END, MAX_NPT_HPA_END, NPT_PAGE_MASK, NPT_PTE_PRESENT, NPT_PTE_USER,
        NPT_PTE_WRITE, NptPerm, encode_npt_leaf_pte, npt_indices,
    },
};

use crate::{
    arch::x86_64::X86_64,
    drivers::{
        dma::DmaBuffer,
        iommu::amd_vi::{self, AmdViDomain},
    },
    memory::PageOffsetTranslator,
};

fn vmm_err_to_kernel(err: VmmError) -> KernelError {
    match err {
        VmmError::UnalignedOrEmpty | VmmError::InvalidKvmArg | VmmError::InvalidVmcb(_) => {
            KernelError::InvalidValue
        }
        VmmError::AddressOverflow | VmmError::UnmappedGpa => KernelError::Fault,
        VmmError::SlotConflict => KernelError::InUse,
        VmmError::WxViolation => KernelError::NotPermitted,
    }
}

/// Pinned guest-physical memory slot registered via `KVM_SET_USER_MEMORY_REGION`.
pub struct KvmMemorySlot {
    pub slot_id: u32,
    pub readonly: bool,
    pub guest_phys_addr: u64,
    pub memory_size: u64,
    pub pages: Vec<PageAllocation<'static, X86_64>>,
}

impl KvmMemorySlot {
    #[inline]
    pub fn overlaps_gpa(&self, start: u64, size: u64) -> bool {
        let a_end = self.guest_phys_addr.saturating_add(self.memory_size);
        let b_end = start.saturating_add(size);
        self.guest_phys_addr < b_end && start < a_end
    }

    /// Resolves a 4 KiB-aligned `gpa` inside this slot to its backing host PA.
    #[inline]
    pub fn translate_page(&self, gpa: u64) -> Option<u64> {
        if (gpa & NPT_PAGE_MASK) != 0 || gpa < self.guest_phys_addr {
            return None;
        }
        let off = gpa - self.guest_phys_addr;
        let end = off.checked_add(PAGE_SIZE as u64)?;
        if end > self.memory_size {
            return None;
        }
        let idx = (off as usize) / PAGE_SIZE;
        self.pages
            .get(idx)
            .map(|p| p.region().start_address().value() as u64)
    }
}

/// Frees `slot`'s guest pages only when no device can still reach them;
/// otherwise the pages are leaked.
fn free_slot_if(slot: KvmMemorySlot, flushed: bool) {
    if !flushed {
        log::warn!(
            "npt: leaking {} guest pages of slot {} after a failed IOTLB flush",
            slot.pages.len(),
            slot.slot_id
        );
        core::mem::forget(slot.pages);
    }
}

/// Hardware 4-level AMD Nested Page Table + slot registry for one KVM VM.
pub struct NptPageTable {
    tables: Vec<DmaBuffer>,
    pa_to_idx: BTreeMap<u64, usize>,
    slots: Vec<KvmMemorySlot>,
    generation: u64,
    /// Optional strict-isolation AMD-Vi domain shadowing guest memory for passthrough.
    iommu_domain: Option<AmdViDomain>,
}

impl Drop for NptPageTable {
    /// VM teardown: revoke device access through the IOMMU domain before the
    /// guest pages in `slots` are freed. If revocation fails the pages are
    /// leaked rather than handed back while a device may still reach them.
    fn drop(&mut self) {
        let Some(dom) = self.iommu_domain.as_mut() else {
            return;
        };
        if let Err(e) = dom.revoke() {
            log::warn!(
                "npt: revoking IOMMU domain {} failed ({e}); leaking guest memory",
                dom.domain_id()
            );
            for slot in self.slots.drain(..) {
                free_slot_if(slot, false);
            }
        }
    }
}

impl NptPageTable {
    pub fn new(iommu_domain: Option<AmdViDomain>) -> Result<Self> {
        let root = DmaBuffer::alloc_zeroed(PAGE_SIZE)?;
        let root_pa = root.phys_addr();
        let mut pa_to_idx = BTreeMap::new();
        pa_to_idx.insert(root_pa, 0);
        Ok(Self {
            tables: vec![root],
            pa_to_idx,
            slots: Vec::new(),
            generation: 1,
            iommu_domain,
        })
    }

    #[inline]
    pub fn root_pa(&self) -> u64 {
        self.tables[0].phys_addr()
    }

    #[inline]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    #[inline]
    pub fn iommu_domain(&self) -> Option<&AmdViDomain> {
        self.iommu_domain.as_ref()
    }

    /// Resolves a 4 KiB-aligned guest `gpa` to `(hpa, readonly)` if backed by a slot.
    pub fn translate_gpa(&self, gpa: u64) -> Option<(u64, bool)> {
        let page_gpa = gpa & !NPT_PAGE_MASK;
        self.slots
            .iter()
            .find_map(|s| s.translate_page(page_gpa).map(|hpa| (hpa, s.readonly)))
    }

    /// An L1 NPT entry is a guest address, never a host table pointer. Keep
    /// the slot pin alive for the entire atomic read or A/D compare-exchange.
    fn guest_entry(&self, gpa: u64, write: bool) -> Option<&AtomicU64> {
        let (hpa, readonly) = self.translate_gpa(gpa)?;
        if gpa & 7 != 0 || (write && readonly) {
            return None;
        }
        let addr = hpa | (gpa & NPT_PAGE_MASK);
        let ptr = PA::from_value(addr as usize)
            .to_va::<PageOffsetTranslator>()
            .as_ptr_mut();
        // SAFETY: An aligned u64 fits in this pinned page. The returned borrow
        // cannot outlive the slot lock and all entry accesses here are atomic.
        Some(unsafe { AtomicU64::from_ptr(ptr.cast()) })
    }

    pub fn read_guest_entry(&self, gpa: u64) -> Option<u64> {
        Some(self.guest_entry(gpa, false)?.load(Ordering::Acquire))
    }

    pub fn mark_guest_entry(&self, gpa: u64, old: u64, new: u64) -> bool {
        self.guest_entry(gpa, true).is_some_and(|entry| {
            entry
                .compare_exchange(old, new, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        })
    }

    /// Reads one 4 KiB guest page at `gpa` into `dst` via the kernel direct map.
    pub fn read_guest_page(&self, gpa: u64, dst: &mut [u8; PAGE_SIZE]) -> Result<()> {
        if (gpa & NPT_PAGE_MASK) != 0 {
            return Err(KernelError::InvalidValue);
        }
        let (hpa, _) = self.translate_gpa(gpa).ok_or(KernelError::Fault)?;
        let ptr = PA::from_value(hpa as usize)
            .to_va::<PageOffsetTranslator>()
            .as_ptr() as *const u8;
        // SAFETY: `hpa` belongs to a pinned `PageAllocation` inside `self.slots` and `PAGE_SIZE == 4096`.
        unsafe {
            ptr::copy_nonoverlapping(ptr, dst.as_mut_ptr(), PAGE_SIZE);
        }
        Ok(())
    }

    /// Writes one 4 KiB guest page at `gpa` from `src`, rejecting read-only slots.
    pub fn write_guest_page(&self, gpa: u64, src: &[u8; PAGE_SIZE]) -> Result<()> {
        if (gpa & NPT_PAGE_MASK) != 0 {
            return Err(KernelError::InvalidValue);
        }
        let (hpa, readonly) = self.translate_gpa(gpa).ok_or(KernelError::Fault)?;
        if readonly {
            return Err(KernelError::NotPermitted);
        }
        let ptr = PA::from_value(hpa as usize)
            .to_va::<PageOffsetTranslator>()
            .as_ptr_mut() as *mut u8;
        // SAFETY: `hpa` belongs to a pinned writable `PageAllocation` inside `self.slots`.
        unsafe {
            ptr::copy_nonoverlapping(src.as_ptr(), ptr, PAGE_SIZE);
        }
        Ok(())
    }

    #[inline]
    fn read_entry(&self, table_idx: usize, slot: usize) -> u64 {
        let raw: u64 = self.tables[table_idx]
            .read_volatile(slot * size_of::<u64>())
            .expect("NPT slot is within its 4 KiB table");
        u64::from_le(raw)
    }

    #[inline]
    fn write_entry(&mut self, table_idx: usize, slot: usize, val: u64) {
        self.tables[table_idx]
            .write_volatile(slot * size_of::<u64>(), val.to_le())
            .expect("NPT slot is within its 4 KiB table");
    }

    /// Discard a stopped vCPU's private shadow mappings, retaining its root PA.
    pub fn clear_shadow(&mut self) {
        debug_assert!(self.slots.is_empty() && self.iommu_domain.is_none());
        self.tables[0].as_mut_slice().fill(0);
        self.tables.truncate(1);
        let root = self.root_pa();
        self.pa_to_idx.retain(|pa, _| *pa == root);
    }

    /// Installs or updates a 4 KiB NPT leaf PTE (`W^X` enforced via `libkernel_vmm`).
    pub fn map_4k(&mut self, gpa: u64, hpa: u64, perm: NptPerm) -> Result<()> {
        if (gpa & NPT_PAGE_MASK) != 0 || gpa >= MAX_NPT_GPA_END || hpa >= MAX_NPT_HPA_END {
            return Err(KernelError::InvalidValue);
        }
        let leaf_pte = encode_npt_leaf_pte(hpa, perm).map_err(vmm_err_to_kernel)?;
        let (i4, i3, i2, i1) = npt_indices(gpa);
        let mut cur_idx = 0usize;

        for idx in [i4, i3, i2] {
            let entry = self.read_entry(cur_idx, idx);
            if (entry & NPT_PTE_PRESENT) != 0 {
                let next_pa = entry & 0x000F_FFFF_FFFF_F000;
                cur_idx = *self.pa_to_idx.get(&next_pa).ok_or(KernelError::Fault)?;
            } else {
                let child = DmaBuffer::alloc_zeroed(PAGE_SIZE)?;
                let child_pa = child.phys_addr();
                let child_idx = self.tables.len();
                self.tables.push(child);
                self.pa_to_idx.insert(child_pa, child_idx);
                let pde = (child_pa & 0x000F_FFFF_FFFF_F000)
                    | NPT_PTE_PRESENT
                    | NPT_PTE_WRITE
                    | NPT_PTE_USER;
                fence(Ordering::SeqCst);
                self.write_entry(cur_idx, idx, pde);
                cur_idx = child_idx;
            }
        }

        fence(Ordering::SeqCst);
        self.write_entry(cur_idx, i1, leaf_pte);
        fence(Ordering::SeqCst);
        Ok(())
    }

    /// Unmaps a 4 KiB NPT leaf PTE at `gpa` if mapped.
    pub fn unmap_4k(&mut self, gpa: u64) -> Result<()> {
        if (gpa & NPT_PAGE_MASK) != 0 || gpa >= MAX_NPT_GPA_END {
            return Err(KernelError::InvalidValue);
        }
        let (i4, i3, i2, i1) = npt_indices(gpa);
        let mut cur_idx = 0usize;

        for idx in [i4, i3, i2] {
            let entry = self.read_entry(cur_idx, idx);
            if (entry & NPT_PTE_PRESENT) == 0 {
                return Ok(());
            }
            let next_pa = entry & 0x000F_FFFF_FFFF_F000;
            cur_idx = *self.pa_to_idx.get(&next_pa).ok_or(KernelError::Fault)?;
        }

        fence(Ordering::SeqCst);
        self.write_entry(cur_idx, i1, 0);
        fence(Ordering::SeqCst);
        Ok(())
    }

    /// Unmaps `page_count` pages from both the NPT and the IOMMU domain.
    /// Returns `false` if the IOTLB could not be flushed, in which case a
    /// device may still reach the pages and they must not be freed.
    #[must_use]
    fn unmap_gpa_range(&mut self, base_gpa: u64, page_count: usize) -> bool {
        for idx in 0..page_count {
            let gpa = base_gpa + (idx as u64) * (PAGE_SIZE as u64);
            let _ = self.unmap_4k(gpa);
            if let Some(dom) = self.iommu_domain.as_mut() {
                let _ = dom.unmap_4k(gpa);
            }
        }
        let Some(dom) = self.iommu_domain.as_ref() else {
            return true;
        };
        match amd_vi::invalidate_domain_all(dom.domain_id()) {
            Ok(()) | Err(KernelError::NotSupported) => true,
            Err(e) => {
                log::warn!("npt: IOTLB flush of domain {} failed: {e}", dom.domain_id());
                false
            }
        }
    }

    /// Registers a pinned memory slot and initially maps its pages `RX` (or
    /// `RO` when `readonly`) so real-mode code can fetch & read immediately
    /// while strict `W^X` flips `RX <-> RW` cleanly on nested write faults.
    pub fn set_slot(&mut self, slot: KvmMemorySlot) -> Result<()> {
        if slot.memory_size == 0
            || (slot.guest_phys_addr & NPT_PAGE_MASK) != 0
            || (slot.memory_size & NPT_PAGE_MASK) != 0
            || slot.pages.len() != (slot.memory_size as usize) / PAGE_SIZE
        {
            return Err(KernelError::InvalidValue);
        }
        let Some(gpa_end) = slot.guest_phys_addr.checked_add(slot.memory_size) else {
            return Err(KernelError::InvalidValue);
        };
        if gpa_end > MAX_NPT_GPA_END {
            return Err(KernelError::InvalidValue);
        }
        if self.slots.iter().any(|s| {
            s.slot_id != slot.slot_id && s.overlaps_gpa(slot.guest_phys_addr, slot.memory_size)
        }) {
            return Err(KernelError::InUse);
        }

        // Unmap and invalidate any replaced slot BEFORE dropping its PageAllocations.
        if let Some(old_pos) = self.slots.iter().position(|s| s.slot_id == slot.slot_id) {
            let old_slot = self.slots.remove(old_pos);
            let flushed = self.unmap_gpa_range(old_slot.guest_phys_addr, old_slot.pages.len());
            self.generation = self.generation.wrapping_add(1);
            free_slot_if(old_slot, flushed);
        }

        let initial_perm = if slot.readonly {
            NptPerm::RO
        } else {
            NptPerm::RX
        };

        let pages_len = slot.pages.len();
        for idx in 0..pages_len {
            let gpa = slot.guest_phys_addr + (idx as u64) * (PAGE_SIZE as u64);
            let hpa = slot.pages[idx].region().start_address().value() as u64;
            if let Err(err) = self.map_4k(gpa, hpa, initial_perm) {
                let flushed = self.unmap_gpa_range(slot.guest_phys_addr, idx);
                free_slot_if(slot, flushed);
                return Err(err);
            }
            if let Some(dom) = self.iommu_domain.as_mut()
                && let Err(err) = dom.map_4k(gpa, hpa, true, !slot.readonly)
            {
                let flushed = self.unmap_gpa_range(slot.guest_phys_addr, idx + 1);
                free_slot_if(slot, flushed);
                return Err(err);
            }
        }

        self.slots.push(slot);
        self.generation = self.generation.wrapping_add(1);
        Ok(())
    }

    /// Resolves a Nested Page Fault at `gpa`, toggling strict `W^X` (`RX <-> RW`)
    /// when `gpa` lies inside a registered guest slot. Returns `Ok(true)` if
    /// resolved in-kernel, or `Ok(false)` if `gpa` is outside any slot (MMIO).
    pub fn handle_npf(&mut self, gpa: u64, is_write: bool, is_exec: bool) -> Result<bool> {
        let page_gpa = gpa & !NPT_PAGE_MASK;
        let Some((hpa, readonly)) = self
            .slots
            .iter()
            .find_map(|s| s.translate_page(page_gpa).map(|pa| (pa, s.readonly)))
        else {
            return Ok(false);
        };

        if is_write && readonly {
            return Err(KernelError::NotPermitted);
        }
        let new_perm = if is_write && !is_exec {
            NptPerm::RW
        } else if is_exec && !is_write {
            NptPerm::RX
        } else if is_write {
            NptPerm::RW
        } else {
            NptPerm::RX
        };
        self.map_4k(page_gpa, hpa, new_perm)?;
        self.generation = self.generation.wrapping_add(1);
        Ok(true)
    }
}
