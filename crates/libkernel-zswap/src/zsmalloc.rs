//! `zsmalloc`-style slab and size-class compressed object pool.
//!
//! Each size class manages a vector of fixed-size `zspage` slabs divided into
//! uniform object slots. Handles carry `(class_idx, page_idx, slot_idx,
//! page_gen, slot_gen)` tags so freed or reclaimed slots never alias live
//! objects (preventing use-after-free and double-free without `unsafe` code).

use alloc::vec;
use alloc::vec::Vec;

use crate::{PAGE_SIZE, ZswapError};

/// Default ascending size classes (bytes) covering small compressed payloads up
/// to a full 4 KiB page.
pub const DEFAULT_SIZE_CLASSES: &[usize] = &[
    16, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096,
];

/// Generation-tagged handle referencing an allocated compressed object inside a
/// [`ZsPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Handle {
    class_idx: u16,
    page_idx: u16,
    slot_idx: u16,
    page_gen: u32,
    slot_gen: u32,
}

impl Handle {
    /// Size-class index within the pool.
    #[inline]
    pub const fn class_idx(self) -> u16 {
        self.class_idx
    }

    /// Page index within the size class.
    #[inline]
    pub const fn page_idx(self) -> u16 {
        self.page_idx
    }

    /// Slot index within the `zspage`.
    #[inline]
    pub const fn slot_idx(self) -> u16 {
        self.slot_idx
    }

    /// Monotonic page generation assigned when the backing `zspage` was allocated.
    #[inline]
    pub const fn page_gen(self) -> u32 {
        self.page_gen
    }

    /// Monotonic slot generation assigned to this allocation lifetime.
    #[inline]
    pub const fn slot_gen(self) -> u32 {
        self.slot_gen
    }
}

/// Summary returned by [`ZsPool::free_batch`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatchFreeReport {
    /// Number of handles successfully freed.
    pub freed_objects: usize,
    /// Total live payload bytes released.
    pub freed_payload_bytes: usize,
    /// Number of empty `zspage` slabs reclaimed back to quota.
    pub reclaimed_pages: usize,
    /// Number of handles rejected as double-free.
    pub double_frees: usize,
    /// Number of handles rejected as stale or invalid.
    pub invalid_or_stale: usize,
}

/// Summary returned by [`ZsPool::compact`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionReport {
    /// Relocated `(old_handle, new_handle)` pairs so callers can rewrite handle tables.
    pub relocated: Vec<(Handle, Handle)>,
    /// Number of empty `zspage` slabs reclaimed by compaction.
    pub reclaimed_pages: usize,
}

/// Point-in-time accounting and fragmentation snapshot for a [`ZsPool`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ZsPoolStats {
    /// Configured maximum number of allocated `zspage` slabs.
    pub max_pages: usize,
    /// Configured maximum number of allocated slab bytes.
    pub max_bytes: usize,
    /// Bytes per `zspage` slab.
    pub zspage_bytes: usize,
    /// Currently allocated `zspage` slabs.
    pub allocated_pages: usize,
    /// Currently allocated slab bytes (`allocated_pages * zspage_bytes`).
    pub allocated_bytes: usize,
    /// Currently live compressed objects.
    pub live_objects: usize,
    /// Sum of exact payload lengths for all live objects.
    pub live_payload_bytes: usize,
    /// Sum of slot sizes reserved for all live objects.
    pub live_slot_bytes: usize,
    /// Total allocated slab bytes not occupied by live payload (`allocated_bytes - live_payload_bytes`).
    pub internal_fragmentation_bytes: usize,
    /// Per-slot slack within live objects (`live_slot_bytes - live_payload_bytes`).
    pub slab_slack_bytes: usize,
    /// Fragmentation ratio in permille (`0..=1000`), or `0` when empty.
    pub fragmentation_ratio_permille: u16,
    /// High-water mark of allocated `zspage` slabs.
    pub peak_pages: usize,
    /// High-water mark of allocated slab bytes.
    pub peak_bytes: usize,
    /// Count of allocations rejected due to page or byte quota exhaustion.
    pub oom_rejections: u64,
    /// Cumulative number of objects relocated during compaction.
    pub compacted_objects: u64,
    /// Cumulative number of empty `zspage` slabs reclaimed.
    pub reclaimed_pages: u64,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct SlotMeta {
    allocated: bool,
    generation: u32,
    last_freed_gen: u32,
    payload_len: usize,
}

impl SlotMeta {
    pub(crate) const fn new() -> Self {
        Self {
            allocated: false,
            generation: 1,
            last_freed_gen: 0,
            payload_len: 0,
        }
    }

    pub(crate) fn alloc(&mut self, payload_len: usize) -> u32 {
        debug_assert!(!self.allocated);
        let slot_gen = self.generation;
        self.allocated = true;
        self.payload_len = payload_len;
        slot_gen
    }

    pub(crate) fn check_live(&self, slot_gen: u32) -> Result<(), ZswapError> {
        if !self.allocated || self.generation != slot_gen {
            return Err(ZswapError::StaleHandle);
        }
        Ok(())
    }

    /// Frees this slot for `slot_gen`, returning `(freed_len, reusable)`.
    pub(crate) fn free(&mut self, slot_gen: u32) -> Result<(usize, bool), ZswapError> {
        if !self.allocated {
            if self.last_freed_gen != 0 && slot_gen == self.last_freed_gen {
                return Err(ZswapError::DoubleFree);
            }
            return Err(ZswapError::StaleHandle);
        }
        if self.generation != slot_gen {
            return Err(ZswapError::StaleHandle);
        }
        let freed_len = self.payload_len;
        self.allocated = false;
        self.payload_len = 0;
        self.last_freed_gen = self.generation;
        let reusable = if self.generation < u32::MAX {
            self.generation += 1;
            true
        } else {
            false
        };
        Ok((freed_len, reusable))
    }
}

/// Checked page and byte quota tracker for [`ZsPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct QuotaState {
    pub max_pages: usize,
    pub max_bytes: usize,
    pub zspage_bytes: usize,
    pub allocated_pages: usize,
    pub allocated_bytes: usize,
}

impl QuotaState {
    #[cfg_attr(not(kani), allow(dead_code))]
    pub(crate) const fn new(zspage_bytes: usize, max_pages: usize, max_bytes: usize) -> Self {
        Self {
            max_pages,
            max_bytes,
            zspage_bytes,
            allocated_pages: 0,
            allocated_bytes: 0,
        }
    }

    pub(crate) fn check_reserve(&self) -> Result<(usize, usize), ZswapError> {
        let next_pages = self
            .allocated_pages
            .checked_add(1)
            .ok_or(ZswapError::OutOfMemory)?;
        let next_bytes = self
            .allocated_bytes
            .checked_add(self.zspage_bytes)
            .ok_or(ZswapError::OutOfMemory)?;
        if next_pages > self.max_pages || next_bytes > self.max_bytes {
            return Err(ZswapError::OutOfMemory);
        }
        Ok((next_pages, next_bytes))
    }

    #[cfg_attr(not(kani), allow(dead_code))]
    pub(crate) fn commit_reserve(&mut self, next_pages: usize, next_bytes: usize) {
        self.allocated_pages = next_pages;
        self.allocated_bytes = next_bytes;
    }

    #[cfg_attr(not(kani), allow(dead_code))]
    pub(crate) fn release(&mut self, pages: usize) {
        self.allocated_pages = self.allocated_pages.saturating_sub(pages);
        self.allocated_bytes = self
            .allocated_bytes
            .saturating_sub(pages.saturating_mul(self.zspage_bytes));
    }
}

struct ZsPage {
    page_gen: u32,
    obj_size: usize,
    data: Vec<u8>,
    slots: Vec<SlotMeta>,
    free_slots: Vec<u16>,
    live_count: usize,
    live_payload_bytes: usize,
    retired_count: usize,
}

impl ZsPage {
    fn new(page_gen: u32, obj_size: usize, slots_per_page: usize) -> Self {
        let mut free_slots = Vec::with_capacity(slots_per_page);
        let mut idx = slots_per_page;
        while idx > 0 {
            idx -= 1;
            free_slots.push(idx as u16);
        }
        Self {
            page_gen,
            obj_size,
            data: vec![0u8; slots_per_page * obj_size],
            slots: vec![SlotMeta::new(); slots_per_page],
            free_slots,
            live_count: 0,
            live_payload_bytes: 0,
            retired_count: 0,
        }
    }

    fn slot_range(&self, slot_idx: usize) -> (usize, usize) {
        let start = slot_idx * self.obj_size;
        (start, start + self.obj_size)
    }

    fn alloc_and_write(&mut self, data: &[u8]) -> Option<(u16, u32)> {
        let slot_idx = self.free_slots.pop()?;
        let idx = usize::from(slot_idx);
        let (start, end) = self.slot_range(idx);
        let slot_gen = self.slots[idx].alloc(data.len());
        debug_assert!(data.len() <= self.obj_size);

        let dest = &mut self.data[start..end];
        dest[..data.len()].copy_from_slice(data);
        dest[data.len()..].fill(0);

        self.live_count += 1;
        self.live_payload_bytes += data.len();
        Some((slot_idx, slot_gen))
    }

    fn read(&self, handle: Handle, out: &mut [u8]) -> Result<usize, ZswapError> {
        if handle.page_gen != self.page_gen {
            return Err(ZswapError::StaleHandle);
        }
        let slot_idx = usize::from(handle.slot_idx);
        let slot = self.slots.get(slot_idx).ok_or(ZswapError::InvalidHandle)?;
        slot.check_live(handle.slot_gen)?;
        if out.len() < slot.payload_len {
            return Err(ZswapError::BufferTooSmall);
        }
        let (start, _) = self.slot_range(slot_idx);
        out[..slot.payload_len].copy_from_slice(&self.data[start..start + slot.payload_len]);
        Ok(slot.payload_len)
    }

    fn read_to_vec(&self, handle: Handle) -> Result<Vec<u8>, ZswapError> {
        if handle.page_gen != self.page_gen {
            return Err(ZswapError::StaleHandle);
        }
        let slot_idx = usize::from(handle.slot_idx);
        let slot = self.slots.get(slot_idx).ok_or(ZswapError::InvalidHandle)?;
        slot.check_live(handle.slot_gen)?;
        let (start, _) = self.slot_range(slot_idx);
        Ok(self.data[start..start + slot.payload_len].to_vec())
    }

    fn write(&mut self, handle: Handle, data: &[u8]) -> Result<isize, ZswapError> {
        if handle.page_gen != self.page_gen {
            return Err(ZswapError::StaleHandle);
        }
        let slot_idx = usize::from(handle.slot_idx);
        let slot = self
            .slots
            .get_mut(slot_idx)
            .ok_or(ZswapError::InvalidHandle)?;
        slot.check_live(handle.slot_gen)?;
        if data.is_empty() || data.len() > self.obj_size {
            return Err(ZswapError::InvalidSize);
        }
        let old_len = slot.payload_len;
        slot.payload_len = data.len();

        let start = slot_idx * self.obj_size;
        let end = start + self.obj_size;
        let dest = &mut self.data[start..end];
        dest[..data.len()].copy_from_slice(data);
        crate::zram::zeroize_bytes(&mut dest[data.len()..]);

        self.live_payload_bytes = self.live_payload_bytes - old_len + data.len();
        Ok(data.len() as isize - old_len as isize)
    }

    fn free(&mut self, handle: Handle) -> Result<usize, ZswapError> {
        if handle.page_gen != self.page_gen {
            return Err(ZswapError::StaleHandle);
        }
        let slot_idx = usize::from(handle.slot_idx);
        let slot = self
            .slots
            .get_mut(slot_idx)
            .ok_or(ZswapError::InvalidHandle)?;
        let (freed_len, reusable) = slot.free(handle.slot_gen)?;
        if reusable {
            self.free_slots.push(handle.slot_idx);
        } else {
            self.retired_count += 1;
        }

        let start = slot_idx * self.obj_size;
        let end = start + self.obj_size;
        crate::zram::zeroize_bytes(&mut self.data[start..end]);

        self.live_count -= 1;
        self.live_payload_bytes -= freed_len;
        Ok(freed_len)
    }

    fn is_invariants_ok(&self) -> bool {
        if self.data.len() != self.slots.len() * self.obj_size {
            return false;
        }
        if self.live_count + self.free_slots.len() + self.retired_count != self.slots.len() {
            return false;
        }
        let mut live = 0usize;
        let mut payload = 0usize;
        for slot in &self.slots {
            if slot.allocated {
                if slot.payload_len == 0 || slot.payload_len > self.obj_size {
                    return false;
                }
                live += 1;
                payload += slot.payload_len;
            }
        }
        if live != self.live_count || payload != self.live_payload_bytes {
            return false;
        }
        for (pos, &idx_a) in self.free_slots.iter().enumerate() {
            let Some(slot) = self.slots.get(usize::from(idx_a)) else {
                return false;
            };
            if slot.allocated || slot.generation == u32::MAX {
                return false;
            }
            for &idx_b in &self.free_slots[pos + 1..] {
                if idx_a == idx_b {
                    return false;
                }
            }
        }
        true
    }
}

struct PageSlot {
    next_page_gen: u32,
    last_reclaimed_gen: u32,
    last_reclaimed_slot: u16,
    last_reclaimed_slot_gen: u32,
    page: Option<ZsPage>,
}

impl PageSlot {
    const fn new() -> Self {
        Self {
            next_page_gen: 1,
            last_reclaimed_gen: 0,
            last_reclaimed_slot: 0,
            last_reclaimed_slot_gen: 0,
            page: None,
        }
    }
}

struct SizeClassPool {
    class_idx: u16,
    obj_size: usize,
    slots_per_page: usize,
    pages: Vec<PageSlot>,
    partial_pages: Vec<u16>,
    free_page_indices: Vec<u16>,
    allocated_pages: usize,
    live_objects: usize,
    live_payload_bytes: usize,
}

impl SizeClassPool {
    fn new(class_idx: u16, obj_size: usize, zspage_bytes: usize) -> Self {
        let slots_per_page = zspage_bytes / obj_size;
        Self {
            class_idx,
            obj_size,
            slots_per_page,
            pages: Vec::new(),
            partial_pages: Vec::new(),
            free_page_indices: Vec::new(),
            allocated_pages: 0,
            live_objects: 0,
            live_payload_bytes: 0,
        }
    }

    fn has_partial_page(&self) -> bool {
        !self.partial_pages.is_empty()
    }

    fn allocate_page(&mut self) -> Result<u16, ZswapError> {
        let page_idx = if let Some(idx) = self.free_page_indices.pop() {
            idx
        } else {
            let raw = self.pages.len();
            let idx = u16::try_from(raw).map_err(|_| ZswapError::OutOfMemory)?;
            self.pages.push(PageSlot::new());
            idx
        };
        let slot = &mut self.pages[usize::from(page_idx)];
        let page_gen = slot.next_page_gen;
        slot.page = Some(ZsPage::new(page_gen, self.obj_size, self.slots_per_page));
        self.allocated_pages += 1;
        self.partial_pages.push(page_idx);
        Ok(page_idx)
    }

    fn alloc_from_partial(&mut self, data: &[u8]) -> Option<Handle> {
        while let Some(&page_idx) = self.partial_pages.last() {
            let page = self.pages[usize::from(page_idx)].page.as_mut()?;
            if let Some((slot_idx, slot_gen)) = page.alloc_and_write(data) {
                let page_gen = page.page_gen;
                if page.free_slots.is_empty() {
                    self.partial_pages.pop();
                }
                self.live_objects += 1;
                self.live_payload_bytes += data.len();
                return Some(Handle {
                    class_idx: self.class_idx,
                    page_idx,
                    slot_idx,
                    page_gen,
                    slot_gen,
                });
            }
            self.partial_pages.pop();
        }
        None
    }

    fn reclaim_page_if_empty(&mut self, page_idx: u16, last_slot: u16, last_slot_gen: u32) -> bool {
        let idx = usize::from(page_idx);
        let slot = &mut self.pages[idx];
        let Some(page) = slot.page.as_ref() else {
            return false;
        };
        if page.live_count != 0 {
            return false;
        }
        slot.last_reclaimed_gen = page.page_gen;
        slot.last_reclaimed_slot = last_slot;
        slot.last_reclaimed_slot_gen = last_slot_gen;
        slot.page = None;
        self.allocated_pages -= 1;
        self.partial_pages.retain(|&p| p != page_idx);
        if slot.next_page_gen < u32::MAX {
            slot.next_page_gen += 1;
            self.free_page_indices.push(page_idx);
        }
        true
    }

    fn free(&mut self, handle: Handle) -> Result<(usize, bool), ZswapError> {
        let idx = usize::from(handle.page_idx);
        let slot = self.pages.get_mut(idx).ok_or(ZswapError::InvalidHandle)?;
        let Some(page) = slot.page.as_mut() else {
            if slot.last_reclaimed_gen != 0
                && handle.page_gen == slot.last_reclaimed_gen
                && handle.slot_idx == slot.last_reclaimed_slot
                && handle.slot_gen == slot.last_reclaimed_slot_gen
            {
                return Err(ZswapError::DoubleFree);
            }
            return Err(ZswapError::StaleHandle);
        };
        let was_full = page.free_slots.is_empty();
        let freed_len = page.free(handle)?;
        self.live_objects -= 1;
        self.live_payload_bytes -= freed_len;
        let has_free_now = !page.free_slots.is_empty();
        let is_empty = page.live_count == 0;
        if is_empty {
            let reclaimed =
                self.reclaim_page_if_empty(handle.page_idx, handle.slot_idx, handle.slot_gen);
            return Ok((freed_len, reclaimed));
        }
        if was_full && has_free_now && !self.partial_pages.contains(&handle.page_idx) {
            self.partial_pages.push(handle.page_idx);
        }
        Ok((freed_len, false))
    }

    /// Relocates live objects out of under-filled tail pages into denser pages
    /// within the same size class, reclaiming newly emptied pages.
    fn compact(&mut self) -> (Vec<(Handle, Handle)>, usize) {
        let mut relocated = Vec::new();
        let mut reclaimed = 0usize;
        if self.slots_per_page <= 1 || self.allocated_pages <= 1 {
            return (relocated, reclaimed);
        }

        // Gather live page indices sorted by ascending live_count (sparsest first).
        let mut order: Vec<(usize, u16)> = self
            .pages
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.page.as_ref().map(|p| (p.live_count, i as u16)))
            .collect();
        order.sort_by_key(|&(live, idx)| (live, idx));

        let mut src_cursor = 0usize;
        while src_cursor < order.len() {
            let (_, src_idx) = order[src_cursor];
            src_cursor += 1;

            let src_page_gen = match self.pages[usize::from(src_idx)].page.as_ref() {
                Some(p) => p.page_gen,
                None => continue,
            };

            // Only move if total free slots in *other* pages can accommodate all
            // live objects on this page, guaranteeing the source page is freed.
            let src_live = self.pages[usize::from(src_idx)]
                .page
                .as_ref()
                .map_or(0, |p| p.live_count);
            if src_live == 0 {
                continue;
            }
            let other_free: usize = self
                .pages
                .iter()
                .enumerate()
                .filter_map(|(i, s)| {
                    if i == usize::from(src_idx) {
                        None
                    } else {
                        s.page.as_ref().map(|p| p.free_slots.len())
                    }
                })
                .sum();
            if other_free < src_live {
                break;
            }

            // Collect live handles on `src_idx`.
            let live_handles: Vec<(Handle, Vec<u8>)> = {
                let Some(page) = self.pages[usize::from(src_idx)].page.as_ref() else {
                    continue;
                };
                page.slots
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| s.allocated)
                    .map(|(slot_idx, s)| {
                        let start = slot_idx * page.obj_size;
                        let bytes = page.data[start..start + s.payload_len].to_vec();
                        let h = Handle {
                            class_idx: self.class_idx,
                            page_idx: src_idx,
                            slot_idx: slot_idx as u16,
                            page_gen: src_page_gen,
                            slot_gen: s.generation,
                        };
                        (h, bytes)
                    })
                    .collect()
            };

            for (old_handle, payload) in live_handles {
                // Find a destination page other than `src_idx` with a free slot.
                let dst_idx = self.pages.iter().enumerate().find_map(|(i, s)| {
                    if i == usize::from(src_idx) {
                        return None;
                    }
                    s.page
                        .as_ref()
                        .filter(|p| !p.free_slots.is_empty())
                        .map(|_| i as u16)
                });
                let Some(dst_idx) = dst_idx else {
                    break;
                };
                let new_handle = {
                    let dst_page = self.pages[usize::from(dst_idx)]
                        .page
                        .as_mut()
                        .expect("destination page verified live");
                    let Some((slot_idx, slot_gen)) = dst_page.alloc_and_write(&payload) else {
                        continue;
                    };
                    let page_gen = dst_page.page_gen;
                    if dst_page.free_slots.is_empty() {
                        self.partial_pages.retain(|&p| p != dst_idx);
                    }
                    Handle {
                        class_idx: self.class_idx,
                        page_idx: dst_idx,
                        slot_idx,
                        page_gen,
                        slot_gen,
                    }
                };
                self.live_objects += 1;
                self.live_payload_bytes += payload.len();

                if let Ok((_, did_reclaim)) = self.free(old_handle) {
                    if did_reclaim {
                        reclaimed += 1;
                    }
                    relocated.push((old_handle, new_handle));
                }
                let mut tmp = payload;
                crate::zram::zeroize_bytes(&mut tmp);
            }
        }
        (relocated, reclaimed)
    }

    fn is_invariants_ok(&self) -> bool {
        let mut alloc_pages = 0usize;
        let mut live_objs = 0usize;
        let mut live_bytes = 0usize;
        for page_slot in &self.pages {
            if let Some(page) = page_slot.page.as_ref() {
                if !page.is_invariants_ok() || page.obj_size != self.obj_size {
                    return false;
                }
                if page.slots.len() != self.slots_per_page {
                    return false;
                }
                if page.page_gen != page_slot.next_page_gen {
                    return false;
                }
                alloc_pages += 1;
                live_objs += page.live_count;
                live_bytes += page.live_payload_bytes;
            }
        }
        if alloc_pages != self.allocated_pages
            || live_objs != self.live_objects
            || live_bytes != self.live_payload_bytes
        {
            return false;
        }
        for (pos, &p_idx) in self.partial_pages.iter().enumerate() {
            let Some(slot) = self.pages.get(usize::from(p_idx)) else {
                return false;
            };
            let Some(page) = slot.page.as_ref() else {
                return false;
            };
            if page.free_slots.is_empty() {
                return false;
            }
            for &other in &self.partial_pages[pos + 1..] {
                if p_idx == other {
                    return false;
                }
            }
        }
        true
    }
}

/// Pure-safe `zsmalloc`-style compressed object slab pool with strict byte and
/// page quota enforcement.
pub struct ZsPool {
    zspage_bytes: usize,
    max_pages: usize,
    max_bytes: usize,
    classes: Vec<SizeClassPool>,
    allocated_pages: usize,
    allocated_bytes: usize,
    live_objects: usize,
    live_payload_bytes: usize,
    live_slot_bytes: usize,
    peak_pages: usize,
    peak_bytes: usize,
    oom_rejections: u64,
    compacted_objects: u64,
    reclaimed_pages: u64,
}

impl ZsPool {
    /// Creates a pool using [`DEFAULT_SIZE_CLASSES`] and [`PAGE_SIZE`]-byte slabs.
    pub fn new(max_pages: usize, max_bytes: usize) -> Self {
        Self::with_config(PAGE_SIZE, DEFAULT_SIZE_CLASSES, max_pages, max_bytes)
            .expect("default zsmalloc configuration is valid")
    }

    /// Creates a pool with explicit slab size, strictly ascending size classes,
    /// and page/byte quotas.
    pub fn with_config(
        zspage_bytes: usize,
        size_classes: &[usize],
        max_pages: usize,
        max_bytes: usize,
    ) -> Result<Self, ZswapError> {
        if zspage_bytes == 0 || size_classes.is_empty() {
            return Err(ZswapError::InvalidSize);
        }
        if u16::try_from(size_classes.len()).is_err() {
            return Err(ZswapError::InvalidSize);
        }
        let mut prev = 0usize;
        let mut classes = Vec::with_capacity(size_classes.len());
        for (i, &obj_size) in size_classes.iter().enumerate() {
            if obj_size == 0 || obj_size > zspage_bytes || obj_size <= prev {
                return Err(ZswapError::InvalidSize);
            }
            if zspage_bytes / obj_size > usize::from(u16::MAX) {
                return Err(ZswapError::InvalidSize);
            }
            prev = obj_size;
            classes.push(SizeClassPool::new(i as u16, obj_size, zspage_bytes));
        }
        Ok(Self {
            zspage_bytes,
            max_pages,
            max_bytes,
            classes,
            allocated_pages: 0,
            allocated_bytes: 0,
            live_objects: 0,
            live_payload_bytes: 0,
            live_slot_bytes: 0,
            peak_pages: 0,
            peak_bytes: 0,
            oom_rejections: 0,
            compacted_objects: 0,
            reclaimed_pages: 0,
        })
    }

    fn select_class(&self, len: usize) -> Result<usize, ZswapError> {
        if len == 0 {
            return Err(ZswapError::InvalidSize);
        }
        for (i, class) in self.classes.iter().enumerate() {
            if len <= class.obj_size {
                return Ok(i);
            }
        }
        Err(ZswapError::InvalidSize)
    }

    /// Bytes per `zspage` slab.
    #[inline]
    pub const fn zspage_bytes(&self) -> usize {
        self.zspage_bytes
    }

    /// Currently allocated `zspage` slabs.
    #[inline]
    pub const fn allocated_pages(&self) -> usize {
        self.allocated_pages
    }

    /// Currently allocated slab bytes.
    #[inline]
    pub const fn allocated_bytes(&self) -> usize {
        self.allocated_bytes
    }

    /// Currently live compressed objects.
    #[inline]
    pub const fn live_objects(&self) -> usize {
        self.live_objects
    }

    /// Configured maximum `zspage` count.
    #[inline]
    pub const fn max_pages(&self) -> usize {
        self.max_pages
    }

    /// Configured maximum slab byte quota.
    #[inline]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Updates the pool's page and byte quotas at runtime.
    pub(crate) fn set_limits(&mut self, max_pages: usize, max_bytes: usize) {
        self.max_pages = max_pages;
        self.max_bytes = max_bytes;
    }

    /// Returns `true` if `needle` appears anywhere in live slab storage bytes.
    #[cfg(test)]
    pub(crate) fn raw_bytes_contains(&self, needle: &[u8]) -> bool {
        if needle.is_empty() {
            return false;
        }
        for class in &self.classes {
            for slot in &class.pages {
                if let Some(page) = slot.page.as_ref()
                    && page.data.windows(needle.len()).any(|w| w == needle)
                {
                    return true;
                }
            }
        }
        false
    }

    /// Allocates a slot in the smallest fitting size class and copies `data`
    /// into it, enforcing both page and byte quotas.
    pub fn alloc_and_write(&mut self, data: &[u8]) -> Result<Handle, ZswapError> {
        let class_idx = self.select_class(data.len())?;
        let obj_size = self.classes[class_idx].obj_size;

        if !self.classes[class_idx].has_partial_page() {
            let quota = QuotaState {
                max_pages: self.max_pages,
                max_bytes: self.max_bytes,
                zspage_bytes: self.zspage_bytes,
                allocated_pages: self.allocated_pages,
                allocated_bytes: self.allocated_bytes,
            };
            let (next_pages, next_bytes) = match quota.check_reserve() {
                Ok(pair) => pair,
                Err(err) => {
                    self.oom_rejections += 1;
                    return Err(err);
                }
            };
            if let Err(err) = self.classes[class_idx].allocate_page() {
                self.oom_rejections += 1;
                return Err(err);
            }
            self.allocated_pages = next_pages;
            self.allocated_bytes = next_bytes;
            if self.allocated_pages > self.peak_pages {
                self.peak_pages = self.allocated_pages;
            }
            if self.allocated_bytes > self.peak_bytes {
                self.peak_bytes = self.allocated_bytes;
            }
        }

        let handle = self.classes[class_idx]
            .alloc_from_partial(data)
            .ok_or(ZswapError::OutOfMemory)?;
        self.live_objects += 1;
        self.live_payload_bytes += data.len();
        self.live_slot_bytes += obj_size;
        Ok(handle)
    }

    /// Reads the exact stored payload for `handle` into `out`, returning the
    /// number of bytes copied.
    pub fn read(&self, handle: Handle, out: &mut [u8]) -> Result<usize, ZswapError> {
        let class = self
            .classes
            .get(usize::from(handle.class_idx))
            .ok_or(ZswapError::InvalidHandle)?;
        let slot = class
            .pages
            .get(usize::from(handle.page_idx))
            .ok_or(ZswapError::InvalidHandle)?;
        let page = slot.page.as_ref().ok_or(ZswapError::StaleHandle)?;
        page.read(handle, out)
    }

    /// Reads the exact stored payload for `handle` into a newly allocated `Vec<u8>`.
    pub fn read_to_vec(&self, handle: Handle) -> Result<Vec<u8>, ZswapError> {
        let class = self
            .classes
            .get(usize::from(handle.class_idx))
            .ok_or(ZswapError::InvalidHandle)?;
        let slot = class
            .pages
            .get(usize::from(handle.page_idx))
            .ok_or(ZswapError::InvalidHandle)?;
        let page = slot.page.as_ref().ok_or(ZswapError::StaleHandle)?;
        page.read_to_vec(handle)
    }

    /// Overwrites the payload stored at `handle` in-place if `data` fits in its
    /// existing size class.
    pub fn write(&mut self, handle: Handle, data: &[u8]) -> Result<(), ZswapError> {
        let class = self
            .classes
            .get_mut(usize::from(handle.class_idx))
            .ok_or(ZswapError::InvalidHandle)?;
        let slot = class
            .pages
            .get_mut(usize::from(handle.page_idx))
            .ok_or(ZswapError::InvalidHandle)?;
        let page = slot.page.as_mut().ok_or(ZswapError::StaleHandle)?;
        let delta = page.write(handle, data)?;
        if delta >= 0 {
            let d = delta as usize;
            class.live_payload_bytes += d;
            self.live_payload_bytes += d;
        } else {
            let d = (-delta) as usize;
            class.live_payload_bytes -= d;
            self.live_payload_bytes -= d;
        }
        Ok(())
    }

    /// Frees `handle`, zeroes its backing slot, bumps its generation, and
    /// reclaims its `zspage` back to quota when it becomes empty.
    pub fn free(&mut self, handle: Handle) -> Result<usize, ZswapError> {
        let class = self
            .classes
            .get_mut(usize::from(handle.class_idx))
            .ok_or(ZswapError::InvalidHandle)?;
        let obj_size = class.obj_size;
        let (freed_len, reclaimed) = class.free(handle)?;
        self.live_objects -= 1;
        self.live_payload_bytes -= freed_len;
        self.live_slot_bytes -= obj_size;
        if reclaimed {
            self.allocated_pages -= 1;
            self.allocated_bytes -= self.zspage_bytes;
            self.reclaimed_pages += 1;
        }
        Ok(freed_len)
    }

    /// Frees a slice of handles in batch, accumulating released bytes, reclaimed
    /// pages, and per-handle errors.
    pub fn free_batch(&mut self, handles: &[Handle]) -> BatchFreeReport {
        let pages_before = self.allocated_pages;
        let mut report = BatchFreeReport::default();
        for &handle in handles {
            match self.free(handle) {
                Ok(freed_len) => {
                    report.freed_objects += 1;
                    report.freed_payload_bytes += freed_len;
                }
                Err(ZswapError::DoubleFree) => {
                    report.double_frees += 1;
                }
                Err(_) => {
                    report.invalid_or_stale += 1;
                }
            }
        }
        report.reclaimed_pages = pages_before.saturating_sub(self.allocated_pages);
        report
    }

    /// Compacts sparse `zspage` slabs across all size classes, returning
    /// relocated `(old, new)` handle pairs so callers can update swap tables.
    pub fn compact(&mut self) -> CompactionReport {
        let mut report = CompactionReport {
            relocated: Vec::new(),
            reclaimed_pages: 0,
        };
        for class in &mut self.classes {
            let (relocated, reclaimed) = class.compact();
            if reclaimed > 0 {
                self.allocated_pages -= reclaimed;
                self.allocated_bytes -= reclaimed * self.zspage_bytes;
                self.reclaimed_pages += reclaimed as u64;
                report.reclaimed_pages += reclaimed;
            }
            self.compacted_objects += relocated.len() as u64;
            report.relocated.extend(relocated);
        }
        report
    }

    /// Returns a snapshot of pool utilization, quota, and fragmentation metrics.
    pub fn stats(&self) -> ZsPoolStats {
        let internal_fragmentation_bytes =
            self.allocated_bytes.saturating_sub(self.live_payload_bytes);
        let slab_slack_bytes = self.live_slot_bytes.saturating_sub(self.live_payload_bytes);
        let fragmentation_ratio_permille = if self.allocated_bytes == 0 {
            0
        } else {
            ((internal_fragmentation_bytes as u128 * 1000) / self.allocated_bytes as u128) as u16
        };
        ZsPoolStats {
            max_pages: self.max_pages,
            max_bytes: self.max_bytes,
            zspage_bytes: self.zspage_bytes,
            allocated_pages: self.allocated_pages,
            allocated_bytes: self.allocated_bytes,
            live_objects: self.live_objects,
            live_payload_bytes: self.live_payload_bytes,
            live_slot_bytes: self.live_slot_bytes,
            internal_fragmentation_bytes,
            slab_slack_bytes,
            fragmentation_ratio_permille,
            peak_pages: self.peak_pages,
            peak_bytes: self.peak_bytes,
            oom_rejections: self.oom_rejections,
            compacted_objects: self.compacted_objects,
            reclaimed_pages: self.reclaimed_pages,
        }
    }

    /// Checks all internal slab, quota, and free-list invariants.
    pub fn check_invariants(&self) -> bool {
        if self.allocated_pages > self.max_pages || self.allocated_bytes > self.max_bytes {
            return false;
        }
        if self.allocated_bytes != self.allocated_pages * self.zspage_bytes {
            return false;
        }
        let mut alloc_pages = 0usize;
        let mut live_objs = 0usize;
        let mut live_payload = 0usize;
        let mut live_slot = 0usize;
        for class in &self.classes {
            if !class.is_invariants_ok() {
                return false;
            }
            alloc_pages += class.allocated_pages;
            live_objs += class.live_objects;
            live_payload += class.live_payload_bytes;
            live_slot += class.live_objects * class.obj_size;
        }
        alloc_pages == self.allocated_pages
            && live_objs == self.live_objects
            && live_payload == self.live_payload_bytes
            && live_slot == self.live_slot_bytes
    }
}
