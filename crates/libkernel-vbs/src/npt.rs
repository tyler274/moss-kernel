//! Dual independent NPT / Stage-2 address-space separation state machine.
//!
//! Tracks per-frame ownership (`L0Private`, `Vtl1Private`, `Vtl0Ram`, `BounceShared`,
//! `Wiping`, `Free`) and enforces that every `L0Private` and `Vtl1Private` physical frame
//! is **never mapped** in [`Vtl0Npt`]. Frame reclamation requires an explicit L0 zeroing
//! transition (`Wiping` -> `Free`).

use crate::backend::{TrapReason, VbsError, VsmBackend, VtlId};

/// Standard 4 KiB physical page size used by NPT / Stage-2 policy tables.
pub const PAGE_SIZE: u64 = 4096;

/// Log2 shift corresponding to [`PAGE_SIZE`].
pub const PAGE_SHIFT: u32 = 12;

/// Page alignment mask (`PAGE_SIZE - 1`).
pub const PAGE_OFFSET_MASK: u64 = PAGE_SIZE - 1;

/// Returns `true` if `addr` is 4 KiB page-aligned.
#[inline]
pub const fn is_page_aligned(addr: u64) -> bool {
    (addr & PAGE_OFFSET_MASK) == 0
}

/// Checks whether two half-open byte ranges `[a_start, a_start + a_len)` and
/// `[b_start, b_start + b_len)` overlap, rejecting `u64` overflow.
///
/// Empty ranges (`len == 0`) overlap nothing.
pub fn ranges_overlap(
    a_start: u64,
    a_len: u64,
    b_start: u64,
    b_len: u64,
) -> Result<bool, VbsError> {
    let a_end = a_start
        .checked_add(a_len)
        .ok_or(VbsError::AddressOverflow)?;
    let b_end = b_start
        .checked_add(b_len)
        .ok_or(VbsError::AddressOverflow)?;
    if a_len == 0 || b_len == 0 {
        return Ok(false);
    }
    Ok(a_start < b_end && b_start < a_end)
}

/// Ownership classification for a single 4 KiB host physical frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageOwner {
    /// Unassigned frame available for allocation after a completed L0 wipe.
    Free,
    /// L0 thin-hypervisor private state (VMCB, NPT roots, L0 stack/secrets).
    L0Private,
    /// `VTL1` secure-kernel private memory (never accessible to `VTL0`).
    Vtl1Private,
    /// `VTL0` normal-kernel physical RAM.
    Vtl0Ram,
    /// Explicit data-only bounce buffer memory shared for bounded `VMCALL` exchange.
    BounceShared,
    /// Transitional state while L0 scrubs the frame before returning it to [`Self::Free`].
    Wiping,
}

impl PageOwner {
    /// Returns `true` if the frame is strictly private to L0 or `VTL1` (or being wiped).
    #[inline]
    pub const fn is_protected_from_vtl0(self) -> bool {
        matches!(
            self,
            Self::L0Private | Self::Vtl1Private | Self::Wiping | Self::Free
        )
    }

    /// Returns `true` if the frame holds active private L0 or `VTL1` contents.
    #[inline]
    pub const fn is_private(self) -> bool {
        matches!(self, Self::L0Private | Self::Vtl1Private | Self::Wiping)
    }

    /// Returns `true` if the frame may be mapped into [`Vtl0Npt`].
    #[inline]
    pub const fn allowed_in_vtl0(self) -> bool {
        matches!(self, Self::Vtl0Ram | Self::BounceShared)
    }

    /// Returns `true` if the frame may be mapped into [`Vtl1Npt`].
    #[inline]
    pub const fn allowed_in_vtl1(self) -> bool {
        matches!(self, Self::Vtl1Private | Self::Vtl0Ram | Self::BounceShared)
    }
}

/// Requested memory access kind for [`VsmMemoryMap::check_vtl_access`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessKind {
    /// Data read access.
    Read,
    /// Data write access.
    Write,
    /// Instruction fetch access.
    Execute,
}

/// NPT / Stage-2 page permission triple.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccessPerm {
    /// Read permission.
    pub read: bool,
    /// Write permission.
    pub write: bool,
    /// Execute permission.
    pub exec: bool,
}

impl AccessPerm {
    /// No permissions (unmapped / inaccessible).
    pub const NONE: Self = Self {
        read: false,
        write: false,
        exec: false,
    };
    /// Read-only permission.
    pub const RO: Self = Self {
        read: true,
        write: false,
        exec: false,
    };
    /// Read-write, non-executable permission.
    pub const RW: Self = Self {
        read: true,
        write: true,
        exec: false,
    };
    /// Read-execute, non-writable permission.
    pub const RX: Self = Self {
        read: true,
        write: false,
        exec: true,
    };
    /// Simultaneously read, write, and execute (rejected by `W^X`).
    pub const RWX: Self = Self {
        read: true,
        write: true,
        exec: true,
    };

    /// Returns `true` if write and execute are not simultaneously granted (`W^X`).
    #[inline]
    pub const fn is_wx_safe(self) -> bool {
        !(self.write && self.exec)
    }

    /// Returns `true` if this permission triple satisfies `kind`.
    #[inline]
    pub const fn allows(self, kind: AccessKind) -> bool {
        match kind {
            AccessKind::Read => self.read,
            AccessKind::Write => self.write,
            AccessKind::Execute => self.exec,
        }
    }
}

/// Single 4 KiB translation entry inside an NPT / Stage-2 table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NptEntry {
    /// Guest physical page base address (4 KiB aligned).
    pub gpa: u64,
    /// Host physical page base address (4 KiB aligned).
    pub hpa: u64,
    /// Effective `R`/`W`/`X` permissions.
    pub perm: AccessPerm,
}

/// Metadata entry tracking one registered 4 KiB host physical frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FrameRecord {
    hpa: u64,
    owner: PageOwner,
    wipe_completed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NptTable<const MAX_ENTRIES: usize> {
    entries: [Option<NptEntry>; MAX_ENTRIES],
}

impl<const MAX_ENTRIES: usize> NptTable<MAX_ENTRIES> {
    const fn new() -> Self {
        Self {
            entries: [None; MAX_ENTRIES],
        }
    }

    fn lookup_gpa(&self, gpa_page: u64) -> Option<NptEntry> {
        let mut i = 0;
        while i < MAX_ENTRIES {
            if let Some(entry) = self.entries[i]
                && entry.gpa == gpa_page
            {
                return Some(entry);
            }
            i += 1;
        }
        None
    }

    fn insert(&mut self, entry: NptEntry) -> Result<(), VbsError> {
        if self.lookup_gpa(entry.gpa).is_some() {
            return Err(VbsError::RangeConflict);
        }
        let mut i = 0;
        while i < MAX_ENTRIES {
            if self.entries[i].is_none() {
                self.entries[i] = Some(entry);
                return Ok(());
            }
            i += 1;
        }
        Err(VbsError::CapacityExceeded)
    }

    fn remove_gpa(&mut self, gpa_page: u64) -> Result<(), VbsError> {
        let mut i = 0;
        while i < MAX_ENTRIES {
            if let Some(entry) = self.entries[i]
                && entry.gpa == gpa_page
            {
                self.entries[i] = None;
                return Ok(());
            }
            i += 1;
        }
        Err(VbsError::FrameNotFound)
    }

    fn unmap_all_for_hpa(&mut self, hpa: u64) {
        let mut i = 0;
        while i < MAX_ENTRIES {
            if let Some(entry) = self.entries[i]
                && entry.hpa == hpa
            {
                self.entries[i] = None;
            }
            i += 1;
        }
    }

    fn len(&self) -> usize {
        let mut count = 0;
        let mut i = 0;
        while i < MAX_ENTRIES {
            if self.entries[i].is_some() {
                count += 1;
            }
            i += 1;
        }
        count
    }
}

/// Distinct Nested Page Table wrapper for the untrusted `VTL0` world.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vtl0Npt<const MAX_ENTRIES: usize = 64> {
    inner: NptTable<MAX_ENTRIES>,
}

impl<const MAX_ENTRIES: usize> Vtl0Npt<MAX_ENTRIES> {
    /// Creates an empty `VTL0` NPT table.
    pub const fn new() -> Self {
        Self {
            inner: NptTable::new(),
        }
    }

    /// Looks up the page-aligned guest physical address in `VTL0`'s NPT.
    pub fn lookup(&self, gpa_page: u64) -> Option<NptEntry> {
        self.inner.lookup_gpa(gpa_page)
    }

    /// Returns the number of active mappings in `VTL0`'s NPT.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if `VTL0`'s NPT has no active mappings.
    pub fn is_empty(&self) -> bool {
        self.inner.len() == 0
    }
}

impl<const MAX_ENTRIES: usize> Default for Vtl0Npt<MAX_ENTRIES> {
    fn default() -> Self {
        Self::new()
    }
}

/// Distinct Nested Page Table wrapper for the isolated `VTL1` world.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vtl1Npt<const MAX_ENTRIES: usize = 64> {
    inner: NptTable<MAX_ENTRIES>,
}

impl<const MAX_ENTRIES: usize> Vtl1Npt<MAX_ENTRIES> {
    /// Creates an empty `VTL1` NPT table.
    pub const fn new() -> Self {
        Self {
            inner: NptTable::new(),
        }
    }

    /// Looks up the page-aligned guest physical address in `VTL1`'s NPT.
    pub fn lookup(&self, gpa_page: u64) -> Option<NptEntry> {
        self.inner.lookup_gpa(gpa_page)
    }

    /// Returns the number of active mappings in `VTL1`'s NPT.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if `VTL1`'s NPT has no active mappings.
    pub fn is_empty(&self) -> bool {
        self.inner.len() == 0
    }
}

impl<const MAX_ENTRIES: usize> Default for Vtl1Npt<MAX_ENTRIES> {
    fn default() -> Self {
        Self::new()
    }
}

/// Dual independent NPT / Stage-2 memory map enforcing strict `VTL0` vs `VTL1` separation.
///
/// Invariant: every frame owned by [`PageOwner::L0Private`], [`PageOwner::Vtl1Private`],
/// [`PageOwner::Wiping`], or [`PageOwner::Free`] is **never** present in `vtl0_npt`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VsmMemoryMap<const MAX_FRAMES: usize = 64> {
    frames: [Option<FrameRecord>; MAX_FRAMES],
    vtl0_npt: Vtl0Npt<MAX_FRAMES>,
    vtl1_npt: Vtl1Npt<MAX_FRAMES>,
}

impl<const MAX_FRAMES: usize> Default for VsmMemoryMap<MAX_FRAMES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_FRAMES: usize> VsmMemoryMap<MAX_FRAMES> {
    /// Creates an empty `VsmMemoryMap` with no registered frames or NPT entries.
    pub const fn new() -> Self {
        Self {
            frames: [None; MAX_FRAMES],
            vtl0_npt: Vtl0Npt::new(),
            vtl1_npt: Vtl1Npt::new(),
        }
    }

    /// Read-only view of the `VTL0` NPT table.
    pub const fn vtl0_npt(&self) -> &Vtl0Npt<MAX_FRAMES> {
        &self.vtl0_npt
    }

    /// Read-only view of the `VTL1` NPT table.
    pub const fn vtl1_npt(&self) -> &Vtl1Npt<MAX_FRAMES> {
        &self.vtl1_npt
    }

    fn find_frame_idx(&self, hpa: u64) -> Option<usize> {
        let mut i = 0;
        while i < MAX_FRAMES {
            if let Some(rec) = self.frames[i]
                && rec.hpa == hpa
            {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Returns the current ownership state of `hpa`, if registered.
    pub fn frame_owner(&self, hpa: u64) -> Option<PageOwner> {
        if !is_page_aligned(hpa) {
            return None;
        }
        let idx = self.find_frame_idx(hpa)?;
        self.frames[idx].map(|rec| rec.owner)
    }

    /// Registers a 4 KiB page-aligned physical frame with an initial ownership state.
    ///
    /// Frames cannot be registered directly as [`PageOwner::Wiping`]; that state is only
    /// reachable via [`Self::begin_reclaim`].
    pub fn register_frame(&mut self, hpa: u64, owner: PageOwner) -> Result<(), VbsError> {
        if !is_page_aligned(hpa) {
            return Err(VbsError::UnalignedOrEmpty);
        }
        hpa.checked_add(PAGE_SIZE)
            .ok_or(VbsError::AddressOverflow)?;
        if owner == PageOwner::Wiping {
            return Err(VbsError::InvalidTransition);
        }
        if self.find_frame_idx(hpa).is_some() {
            return Err(VbsError::RangeConflict);
        }
        let mut i = 0;
        while i < MAX_FRAMES {
            if self.frames[i].is_none() {
                self.frames[i] = Some(FrameRecord {
                    hpa,
                    owner,
                    wipe_completed: false,
                });
                return Ok(());
            }
            i += 1;
        }
        Err(VbsError::CapacityExceeded)
    }

    /// Maps a 4 KiB frame into `VTL0`'s NPT.
    ///
    /// Fails closed with [`VbsError::IsolationViolation`] if:
    /// - the frame is `L0Private`, `Vtl1Private`, `Wiping`, or `Free`;
    /// - `perm` grants simultaneous write and execute (`W^X` violation);
    /// - a `BounceShared` frame is requested with execute permission.
    pub fn map_vtl0(&mut self, gpa: u64, hpa: u64, perm: AccessPerm) -> Result<(), VbsError> {
        if !is_page_aligned(gpa) || !is_page_aligned(hpa) {
            return Err(VbsError::UnalignedOrEmpty);
        }
        gpa.checked_add(PAGE_SIZE)
            .ok_or(VbsError::AddressOverflow)?;
        hpa.checked_add(PAGE_SIZE)
            .ok_or(VbsError::AddressOverflow)?;
        if !perm.is_wx_safe() {
            return Err(VbsError::IsolationViolation);
        }
        let idx = self.find_frame_idx(hpa).ok_or(VbsError::FrameNotFound)?;
        let owner = self.frames[idx].ok_or(VbsError::FrameNotFound)?.owner;
        if !owner.allowed_in_vtl0() {
            return Err(VbsError::IsolationViolation);
        }
        if owner == PageOwner::BounceShared && perm.exec {
            return Err(VbsError::IsolationViolation);
        }
        self.vtl0_npt.inner.insert(NptEntry { gpa, hpa, perm })
    }

    /// Maps a 4 KiB frame into `VTL1`'s NPT.
    ///
    /// Fails closed with [`VbsError::IsolationViolation`] if:
    /// - the frame is `L0Private`, `Wiping`, or `Free`;
    /// - `perm` violates `W^X`;
    /// - a `BounceShared` frame is requested with execute permission.
    pub fn map_vtl1(&mut self, gpa: u64, hpa: u64, perm: AccessPerm) -> Result<(), VbsError> {
        if !is_page_aligned(gpa) || !is_page_aligned(hpa) {
            return Err(VbsError::UnalignedOrEmpty);
        }
        gpa.checked_add(PAGE_SIZE)
            .ok_or(VbsError::AddressOverflow)?;
        hpa.checked_add(PAGE_SIZE)
            .ok_or(VbsError::AddressOverflow)?;
        if !perm.is_wx_safe() {
            return Err(VbsError::IsolationViolation);
        }
        let idx = self.find_frame_idx(hpa).ok_or(VbsError::FrameNotFound)?;
        let owner = self.frames[idx].ok_or(VbsError::FrameNotFound)?.owner;
        if !owner.allowed_in_vtl1() {
            return Err(VbsError::IsolationViolation);
        }
        if owner == PageOwner::BounceShared && perm.exec {
            return Err(VbsError::IsolationViolation);
        }
        self.vtl1_npt.inner.insert(NptEntry { gpa, hpa, perm })
    }

    /// Unmaps a 4 KiB page from `VTL0`'s NPT.
    pub fn unmap_vtl0(&mut self, gpa: u64) -> Result<(), VbsError> {
        if !is_page_aligned(gpa) {
            return Err(VbsError::UnalignedOrEmpty);
        }
        self.vtl0_npt.inner.remove_gpa(gpa)
    }

    /// Unmaps a 4 KiB page from `VTL1`'s NPT.
    pub fn unmap_vtl1(&mut self, gpa: u64) -> Result<(), VbsError> {
        if !is_page_aligned(gpa) {
            return Err(VbsError::UnalignedOrEmpty);
        }
        self.vtl1_npt.inner.remove_gpa(gpa)
    }

    /// Validates a guest-physical access from `vtl` and returns the translated host physical address.
    ///
    /// Returns `Err(TrapReason::Npf)` immediately if the GPA is unmapped, lacks `access`
    /// permission, or targets an `L0Private`/`Vtl1Private`/`Wiping`/`Free` frame from `VTL0`.
    pub fn check_vtl_access(
        &self,
        vtl: VtlId,
        gpa: u64,
        access: AccessKind,
    ) -> Result<u64, TrapReason> {
        let gpa_page = gpa & !PAGE_OFFSET_MASK;
        let offset = gpa & PAGE_OFFSET_MASK;

        let entry = match vtl {
            VtlId::Vtl0 => self.vtl0_npt.lookup(gpa_page),
            VtlId::Vtl1 => self.vtl1_npt.lookup(gpa_page),
        }
        .ok_or(TrapReason::Npf)?;

        let idx = self.find_frame_idx(entry.hpa).ok_or(TrapReason::Npf)?;
        let owner = self.frames[idx].ok_or(TrapReason::Npf)?.owner;

        let allowed = match vtl {
            VtlId::Vtl0 => owner.allowed_in_vtl0(),
            VtlId::Vtl1 => owner.allowed_in_vtl1(),
        };
        if !allowed {
            return Err(TrapReason::Npf);
        }
        if owner == PageOwner::BounceShared && access == AccessKind::Execute {
            return Err(TrapReason::Npf);
        }
        if !entry.perm.allows(access) {
            return Err(TrapReason::Npf);
        }

        entry.hpa.checked_add(offset).ok_or(TrapReason::Npf)
    }

    /// Begins explicit reclamation of `hpa`: unmaps it from both NPTs and moves it to
    /// [`PageOwner::Wiping`] with `wipe_completed = false`.
    pub fn begin_reclaim(&mut self, hpa: u64) -> Result<(), VbsError> {
        if !is_page_aligned(hpa) {
            return Err(VbsError::UnalignedOrEmpty);
        }
        let idx = self.find_frame_idx(hpa).ok_or(VbsError::FrameNotFound)?;
        let rec = self.frames[idx].as_mut().ok_or(VbsError::FrameNotFound)?;
        match rec.owner {
            PageOwner::L0Private
            | PageOwner::Vtl1Private
            | PageOwner::Vtl0Ram
            | PageOwner::BounceShared => {
                rec.owner = PageOwner::Wiping;
                rec.wipe_completed = false;
                self.vtl0_npt.inner.unmap_all_for_hpa(hpa);
                self.vtl1_npt.inner.unmap_all_for_hpa(hpa);
                Ok(())
            }
            PageOwner::Free | PageOwner::Wiping => Err(VbsError::InvalidTransition),
        }
    }

    /// Records that L0 has finished zeroing `hpa` while in [`PageOwner::Wiping`].
    pub fn mark_wiped(&mut self, hpa: u64) -> Result<(), VbsError> {
        if !is_page_aligned(hpa) {
            return Err(VbsError::UnalignedOrEmpty);
        }
        let idx = self.find_frame_idx(hpa).ok_or(VbsError::FrameNotFound)?;
        let rec = self.frames[idx].as_mut().ok_or(VbsError::FrameNotFound)?;
        if rec.owner != PageOwner::Wiping {
            return Err(VbsError::InvalidTransition);
        }
        rec.wipe_completed = true;
        Ok(())
    }

    /// Completes frame reclamation, transitioning `Wiping` (after wipe) -> [`PageOwner::Free`].
    pub fn finish_reclaim(&mut self, hpa: u64) -> Result<(), VbsError> {
        if !is_page_aligned(hpa) {
            return Err(VbsError::UnalignedOrEmpty);
        }
        let idx = self.find_frame_idx(hpa).ok_or(VbsError::FrameNotFound)?;
        let rec = self.frames[idx].as_mut().ok_or(VbsError::FrameNotFound)?;
        if rec.owner != PageOwner::Wiping || !rec.wipe_completed {
            return Err(VbsError::InvalidTransition);
        }
        rec.owner = PageOwner::Free;
        rec.wipe_completed = false;
        Ok(())
    }

    /// Full L0-mediated frame reclamation: unmap from both NPTs, transition to `Wiping`,
    /// zero via `backend.zero_frame`, flush TLBs for both VTLs, and transition to `Free`.
    pub fn reclaim_and_free(
        &mut self,
        hpa: u64,
        backend: &mut impl VsmBackend,
    ) -> Result<(), VbsError> {
        self.begin_reclaim(hpa)?;
        backend.zero_frame(hpa >> PAGE_SHIFT)?;
        self.mark_wiped(hpa)?;
        backend.invalidate_tlb(VtlId::Vtl0)?;
        backend.invalidate_tlb(VtlId::Vtl1)?;
        self.finish_reclaim(hpa)
    }

    /// Reassigns a wiped [`PageOwner::Free`] frame to a new active owner.
    pub fn assign_free_frame(&mut self, hpa: u64, new_owner: PageOwner) -> Result<(), VbsError> {
        if !is_page_aligned(hpa) {
            return Err(VbsError::UnalignedOrEmpty);
        }
        if matches!(new_owner, PageOwner::Free | PageOwner::Wiping) {
            return Err(VbsError::InvalidTransition);
        }
        let idx = self.find_frame_idx(hpa).ok_or(VbsError::FrameNotFound)?;
        let rec = self.frames[idx].as_mut().ok_or(VbsError::FrameNotFound)?;
        if rec.owner != PageOwner::Free {
            return Err(VbsError::InvalidTransition);
        }
        rec.owner = new_owner;
        rec.wipe_completed = false;
        Ok(())
    }

    /// Checks whether the byte range `[start, start + len)` overlaps any frame owned by
    /// `L0Private`, `Vtl1Private`, or `Wiping`.
    pub fn range_overlaps_private(&self, start: u64, len: u64) -> Result<bool, VbsError> {
        start.checked_add(len).ok_or(VbsError::AddressOverflow)?;
        if len == 0 {
            return Ok(false);
        }
        let mut i = 0;
        while i < MAX_FRAMES {
            if let Some(rec) = self.frames[i]
                && rec.owner.is_private()
                && ranges_overlap(start, len, rec.hpa, PAGE_SIZE)?
            {
                return Ok(true);
            }
            i += 1;
        }
        Ok(false)
    }

    /// Returns `true` if `VTL0`'s NPT satisfies the global isolation invariant:
    /// no mapped entry points to a frame forbidden to `VTL0`, violates `W^X`, or grants
    /// execute permission on `BounceShared`.
    pub fn vtl0_isolation_invariant_holds(&self) -> bool {
        let mut i = 0;
        while i < MAX_FRAMES {
            if let Some(entry) = self.vtl0_npt.inner.entries[i] {
                if !entry.perm.is_wx_safe() {
                    return false;
                }
                let Some(idx) = self.find_frame_idx(entry.hpa) else {
                    return false;
                };
                let Some(rec) = self.frames[idx] else {
                    return false;
                };
                if rec.owner.is_protected_from_vtl0() {
                    return false;
                }
                if rec.owner == PageOwner::BounceShared && entry.perm.exec {
                    return false;
                }
            }
            i += 1;
        }
        true
    }
}
