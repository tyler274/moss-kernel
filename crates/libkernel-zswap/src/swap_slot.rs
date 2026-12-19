//! Virtual swap slot table decoupling logical swap offsets from physical
//! backing slots, with `same_filled` inline deduplication and large anonymous
//! folio (`order > 0`) multi-page entry tracking.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::zsmalloc::Handle;
use crate::{MAX_FOLIO_ORDER, PAGE_SIZE, ZswapError};

/// Logical swap offset (in `PAGE_SIZE` units) presented to the VM subsystem.
pub type SwapOffset = u64;

/// Physical swap backing slot (in `PAGE_SIZE` units) assigned lazily for
/// writeback, decoupled from [`SwapOffset`].
pub type BackingSlot = u64;

/// Identifier grouping all constituent swap offsets of a large anonymous folio.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FolioId(pub u64);

/// Storage representation for a single virtual swap slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwapEntryKind {
    /// Page consists solely of a repeated 8-byte little-endian word stored
    /// inline with zero slab allocation.
    SameFilled {
        /// Repeated 8-byte little-endian pattern word.
        pattern: u64,
    },
    /// Page payload lives inside a [`crate::zsmalloc::ZsPool`] object.
    Compressed {
        /// Generation-tagged slab handle.
        handle: Handle,
        /// Number of bytes stored in the slab slot.
        stored_len: usize,
        /// Original uncompressed page length.
        original_len: usize,
        /// `true` when stored uncompressed as a fallback for incompressible data.
        raw: bool,
    },
}

/// Metadata stored for a single virtual swap offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapSlotEntry {
    /// Logical swap offset.
    pub logical_offset: SwapOffset,
    /// Optional physical backing slot bound for writeback.
    pub backing_slot: Option<BackingSlot>,
    /// Inline `same_filled` pattern or slab-backed compressed handle.
    pub kind: SwapEntryKind,
    /// Parent folio ID for multi-page anonymous folio members.
    pub folio_id: Option<FolioId>,
    /// Folio order (`0` for single pages, `1..=MAX_FOLIO_ORDER` for large folios).
    pub folio_order: u8,
    /// Head logical offset of the owning folio.
    pub folio_head: SwapOffset,
    /// Subpage index within the owning folio (`0..(1 << folio_order)`).
    pub folio_page_index: u16,
    /// Monotonic sequence number used for LRU writeback selection.
    pub lru_seq: u64,
    /// `true` while pinned by an in-flight writeback batch.
    pub writeback_pinned: bool,
}

/// Tracking descriptor for a large anonymous folio (`order > 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FolioDescriptor {
    /// Unique folio identifier.
    pub id: FolioId,
    /// First logical swap offset belonging to the folio.
    pub head_offset: SwapOffset,
    /// Folio order (`1..=MAX_FOLIO_ORDER`).
    pub order: u8,
    /// Total number of `PAGE_SIZE` subpages (`1 << order`).
    pub total_pages: usize,
    /// Number of constituent subpages currently mapped in the slot table.
    pub live_pages: usize,
}

/// Detects whether `page` consists entirely of a repeated 8-byte little-endian
/// word (which also captures every single-byte constant page, including zero
/// pages).
pub fn detect_same_filled(page: &[u8]) -> Option<u64> {
    if page.is_empty() || !page.len().is_multiple_of(8) {
        return None;
    }
    let first = u64::from_le_bytes([
        page[0], page[1], page[2], page[3], page[4], page[5], page[6], page[7],
    ]);
    let mut off = 8usize;
    while off < page.len() {
        let word = u64::from_le_bytes([
            page[off],
            page[off + 1],
            page[off + 2],
            page[off + 3],
            page[off + 4],
            page[off + 5],
            page[off + 6],
            page[off + 7],
        ]);
        if word != first {
            return None;
        }
        off += 8;
    }
    Some(first)
}

/// Reconstructs a `same_filled` page by repeating `pattern` across `out`.
pub fn fill_same_filled(pattern: u64, out: &mut [u8]) -> Result<(), ZswapError> {
    if out.is_empty() || !out.len().is_multiple_of(8) {
        return Err(ZswapError::InvalidSize);
    }
    let bytes = pattern.to_le_bytes();
    for chunk in out.as_chunks_mut::<8>().0 {
        chunk.copy_from_slice(&bytes);
    }
    Ok(())
}

/// Computes the page count for `order`, rejecting orders above [`MAX_FOLIO_ORDER`].
pub fn folio_page_count(order: u8) -> Result<usize, ZswapError> {
    if order > MAX_FOLIO_ORDER {
        return Err(ZswapError::InvalidOrder);
    }
    1usize
        .checked_shl(u32::from(order))
        .ok_or(ZswapError::InvalidOrder)
}

/// Validates that a folio byte buffer matches `(1 << order) * PAGE_SIZE`.
pub fn folio_byte_len(order: u8) -> Result<usize, ZswapError> {
    let pages = folio_page_count(order)?;
    pages.checked_mul(PAGE_SIZE).ok_or(ZswapError::InvalidOrder)
}

/// Counts of inline `same_filled` versus slab-backed `compressed` entries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SlotKindAccounting {
    pub same_filled: usize,
    pub compressed: usize,
}

impl SlotKindAccounting {
    pub(crate) const fn total(self) -> usize {
        self.same_filled + self.compressed
    }

    pub(crate) fn record_insert(&mut self, is_same_filled: bool) {
        if is_same_filled {
            self.same_filled += 1;
        } else {
            self.compressed += 1;
        }
    }

    pub(crate) fn record_remove(&mut self, is_same_filled: bool) {
        if is_same_filled {
            self.same_filled -= 1;
        } else {
            self.compressed -= 1;
        }
    }
}

/// Virtual swap slot table decoupling logical swap offsets from physical
/// backing slots and tracking `same_filled` entries and large anonymous folios.
#[derive(Default)]
pub struct VirtualSwapTable {
    entries: BTreeMap<SwapOffset, SwapSlotEntry>,
    backing_to_logical: BTreeMap<BackingSlot, SwapOffset>,
    folios: BTreeMap<FolioId, FolioDescriptor>,
    next_backing_slot: BackingSlot,
    free_backing_slots: Vec<BackingSlot>,
    next_folio_id: u64,
    counts: SlotKindAccounting,
}

impl VirtualSwapTable {
    /// Creates an empty virtual swap slot table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of currently mapped virtual swap offsets.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no virtual swap offsets are mapped.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Number of entries currently stored inline as `same_filled`.
    #[inline]
    pub const fn same_filled_count(&self) -> usize {
        self.counts.same_filled
    }

    /// Number of entries currently backed by a slab handle.
    #[inline]
    pub const fn compressed_count(&self) -> usize {
        self.counts.compressed
    }

    /// Number of currently tracked large anonymous folios.
    #[inline]
    pub fn folio_count(&self) -> usize {
        self.folios.len()
    }

    /// Looks up a virtual swap entry by logical offset.
    #[inline]
    pub fn get(&self, offset: SwapOffset) -> Option<&SwapSlotEntry> {
        self.entries.get(&offset)
    }

    /// Looks up a mutable virtual swap entry by logical offset.
    #[inline]
    pub fn get_mut(&mut self, offset: SwapOffset) -> Option<&mut SwapSlotEntry> {
        self.entries.get_mut(&offset)
    }

    /// Resolves a physical backing slot back to its logical swap offset.
    #[inline]
    pub fn lookup_by_backing(&self, backing_slot: BackingSlot) -> Option<SwapOffset> {
        self.backing_to_logical.get(&backing_slot).copied()
    }

    /// Looks up a tracked folio descriptor.
    #[inline]
    pub fn folio(&self, id: FolioId) -> Option<&FolioDescriptor> {
        self.folios.get(&id)
    }

    /// Returns all currently mapped logical offsets belonging to `id`, in
    /// ascending subpage order.
    pub fn folio_offsets(&self, id: FolioId) -> Vec<SwapOffset> {
        let Some(desc) = self.folios.get(&id) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(desc.live_pages);
        for i in 0..desc.total_pages {
            let off = desc.head_offset.saturating_add(i as u64);
            if let Some(entry) = self.entries.get(&off)
                && entry.folio_id == Some(id)
            {
                out.push(off);
            }
        }
        out
    }

    /// Registers a new large anonymous folio covering `head_offset..head_offset + (1 << order)`.
    pub fn register_folio(
        &mut self,
        head_offset: SwapOffset,
        order: u8,
    ) -> Result<FolioDescriptor, ZswapError> {
        let total_pages = folio_page_count(order)?;
        let span = (total_pages as u64) - 1;
        head_offset
            .checked_add(span)
            .ok_or(ZswapError::InvalidSwapOffset)?;
        self.next_folio_id = self
            .next_folio_id
            .checked_add(1)
            .ok_or(ZswapError::InvalidOrder)?;
        let id = FolioId(self.next_folio_id);
        let desc = FolioDescriptor {
            id,
            head_offset,
            order,
            total_pages,
            live_pages: 0,
        };
        self.folios.insert(id, desc);
        Ok(desc)
    }

    /// Removes a folio descriptor if it has no remaining live subpages.
    pub fn unregister_folio_if_empty(&mut self, id: FolioId) {
        if let Some(desc) = self.folios.get(&id)
            && desc.live_pages == 0
        {
            self.folios.remove(&id);
        }
    }

    /// Inserts or replaces a virtual swap entry, maintaining exact kind,
    /// backing-slot, and folio counts.
    pub fn insert(&mut self, entry: SwapSlotEntry) -> Result<Option<SwapSlotEntry>, ZswapError> {
        if let Some(backing) = entry.backing_slot
            && let Some(&owner) = self.backing_to_logical.get(&backing)
            && owner != entry.logical_offset
        {
            return Err(ZswapError::SlotAlreadyMapped);
        }

        let prev = self.entries.insert(entry.logical_offset, entry);
        if let Some(old) = prev {
            self.decrement_entry_accounting(&old);
        }

        self.increment_entry_accounting(&entry);
        Ok(prev)
    }

    /// Removes a virtual swap entry by logical offset, returning its backing
    /// slot (if any) to the free list.
    pub fn remove(&mut self, offset: SwapOffset) -> Option<SwapSlotEntry> {
        let old = self.entries.remove(&offset)?;
        self.decrement_entry_accounting(&old);
        Some(old)
    }

    /// Lazily assigns a decoupled physical backing slot to `logical_offset`.
    pub fn allocate_backing_slot(
        &mut self,
        logical_offset: SwapOffset,
    ) -> Result<BackingSlot, ZswapError> {
        if let Some(entry) = self.entries.get(&logical_offset) {
            if let Some(existing) = entry.backing_slot {
                return Ok(existing);
            }
        } else {
            return Err(ZswapError::SlotNotFound);
        }

        let backing = if let Some(reused) = self.free_backing_slots.pop() {
            reused
        } else {
            let slot = self.next_backing_slot;
            self.next_backing_slot = slot.checked_add(1).ok_or(ZswapError::InvalidSwapOffset)?;
            slot
        };

        self.backing_to_logical.insert(backing, logical_offset);
        if let Some(entry) = self.entries.get_mut(&logical_offset) {
            entry.backing_slot = Some(backing);
        }
        Ok(backing)
    }

    /// Explicitly binds `backing_slot` to `logical_offset`, rejecting bindings
    /// that collide with a different live logical offset.
    pub fn bind_backing_slot(
        &mut self,
        logical_offset: SwapOffset,
        backing_slot: BackingSlot,
    ) -> Result<Option<BackingSlot>, ZswapError> {
        if !self.entries.contains_key(&logical_offset) {
            return Err(ZswapError::SlotNotFound);
        }
        if let Some(&owner) = self.backing_to_logical.get(&backing_slot)
            && owner != logical_offset
        {
            return Err(ZswapError::SlotAlreadyMapped);
        }

        let prev = self
            .entries
            .get_mut(&logical_offset)
            .and_then(|e| e.backing_slot.replace(backing_slot));
        if let Some(old_backing) = prev
            && old_backing != backing_slot
        {
            self.backing_to_logical.remove(&old_backing);
        }
        self.backing_to_logical.insert(backing_slot, logical_offset);
        Ok(prev)
    }

    /// Returns up to `max_count` oldest unpinned logical offsets ordered by
    /// `(lru_seq, logical_offset)`.
    pub fn lru_candidates(&self, max_count: usize) -> Vec<SwapOffset> {
        if max_count == 0 {
            return Vec::new();
        }
        let mut candidates: Vec<(u64, SwapOffset)> = self
            .entries
            .values()
            .filter(|e| !e.writeback_pinned)
            .map(|e| (e.lru_seq, e.logical_offset))
            .collect();
        candidates.sort_unstable();
        candidates.truncate(max_count);
        candidates.into_iter().map(|(_, off)| off).collect()
    }

    /// Iterates over all live entries in logical offset order.
    pub fn iter(&self) -> impl Iterator<Item = &SwapSlotEntry> {
        self.entries.values()
    }

    /// Rewrites matching slab handles in place (used after pool compaction).
    pub fn rewrite_handles(&mut self, relocated: &[(Handle, Handle)]) {
        if relocated.is_empty() {
            return;
        }
        let mut remap = BTreeMap::new();
        for &(old, new) in relocated {
            let key = (
                old.class_idx(),
                old.page_idx(),
                old.slot_idx(),
                old.page_gen(),
                old.slot_gen(),
            );
            remap.insert(key, new);
        }
        for entry in self.entries.values_mut() {
            if let SwapEntryKind::Compressed { handle, .. } = &mut entry.kind {
                let key = (
                    handle.class_idx(),
                    handle.page_idx(),
                    handle.slot_idx(),
                    handle.page_gen(),
                    handle.slot_gen(),
                );
                if let Some(&new_handle) = remap.get(&key) {
                    *handle = new_handle;
                }
            }
        }
    }

    /// Checks all accounting, exclusivity, backing-bijection, and folio invariants.
    pub fn check_invariants(&self) -> bool {
        let mut same = 0usize;
        let mut comp = 0usize;
        let mut folio_counts: BTreeMap<FolioId, usize> = BTreeMap::new();

        for (&off, entry) in &self.entries {
            if entry.logical_offset != off {
                return false;
            }
            match entry.kind {
                SwapEntryKind::SameFilled { .. } => same += 1,
                SwapEntryKind::Compressed { .. } => comp += 1,
            }
            if let Some(backing) = entry.backing_slot
                && self.backing_to_logical.get(&backing).copied() != Some(off)
            {
                return false;
            }
            if let Some(fid) = entry.folio_id {
                if !self.folios.contains_key(&fid) {
                    return false;
                }
                *folio_counts.entry(fid).or_insert(0) += 1;
            }
        }

        if same != self.counts.same_filled || comp != self.counts.compressed {
            return false;
        }
        if self.counts.total() != self.entries.len() {
            return false;
        }
        for (&backing, &logical) in &self.backing_to_logical {
            if self.entries.get(&logical).and_then(|e| e.backing_slot) != Some(backing) {
                return false;
            }
        }
        for (&fid, desc) in &self.folios {
            let live = folio_counts.get(&fid).copied().unwrap_or(0);
            if desc.live_pages != live {
                return false;
            }
        }
        true
    }

    fn increment_entry_accounting(&mut self, entry: &SwapSlotEntry) {
        self.counts
            .record_insert(matches!(entry.kind, SwapEntryKind::SameFilled { .. }));
        if let Some(backing) = entry.backing_slot {
            self.backing_to_logical
                .insert(backing, entry.logical_offset);
        }
        if let Some(fid) = entry.folio_id
            && let Some(desc) = self.folios.get_mut(&fid)
        {
            desc.live_pages += 1;
        }
    }

    fn decrement_entry_accounting(&mut self, entry: &SwapSlotEntry) {
        self.counts
            .record_remove(matches!(entry.kind, SwapEntryKind::SameFilled { .. }));
        if let Some(backing) = entry.backing_slot {
            if self.backing_to_logical.get(&backing).copied() == Some(entry.logical_offset) {
                self.backing_to_logical.remove(&backing);
            }
            self.free_backing_slots.push(backing);
        }
        if let Some(fid) = entry.folio_id {
            let remove_folio = if let Some(desc) = self.folios.get_mut(&fid) {
                desc.live_pages -= 1;
                desc.live_pages == 0
            } else {
                false
            };
            if remove_folio {
                self.folios.remove(&fid);
            }
        }
    }
}
