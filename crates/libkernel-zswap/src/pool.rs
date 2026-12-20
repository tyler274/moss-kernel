//! High-level `ZswapPool` combining [`ZsPool`] and [`VirtualSwapTable`] with
//! split load/store state and accounting, batched freeing, LRU writeback BIO
//! coalescing, and a pluggable [`Compressor`] codec.

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::swap_slot::{
    BackingSlot, FolioDescriptor, FolioId, SwapEntryKind, SwapOffset, SwapSlotEntry,
    VirtualSwapTable, detect_same_filled, fill_same_filled, folio_byte_len, folio_page_count,
};
use crate::zsmalloc::{CompactionReport, ZsPool, ZsPoolStats};
use crate::{PAGE_SIZE, ZswapError};

/// Pluggable compression codec used by [`ZswapPool`].
pub trait Compressor {
    /// Human-readable codec name (for example `"rle"`, `"lz4"`, or `"zstd"`).
    fn name(&self) -> &'static str;

    /// Compresses `src` into `dst`, returning the number of compressed bytes written.
    fn compress(&self, src: &[u8], dst: &mut [u8]) -> Result<usize, ZswapError>;

    /// Decompresses `src` into `dst`, returning the number of bytes written.
    fn decompress(&self, src: &[u8], dst: &mut [u8]) -> Result<usize, ZswapError>;
}

/// Pure-safe `#![no_std]` PackBits-style run-length codec used as the default
/// fallback compressor and test codec.
///
/// Control byte encoding:
/// - `0..=127`: literal sequence of `ctrl + 1` bytes follows (`1..=128` bytes).
/// - `128..=255`: single byte repeated `(ctrl - 128) + 2` times (`2..=129` bytes).
#[derive(Debug, Clone, Copy, Default)]
pub struct RleCompressor;

impl Compressor for RleCompressor {
    fn name(&self) -> &'static str {
        "rle"
    }

    fn compress(&self, src: &[u8], dst: &mut [u8]) -> Result<usize, ZswapError> {
        let mut i = 0usize;
        let mut out = 0usize;

        while i < src.len() {
            // Check for a repeat run of length >= 2 (up to 129).
            let mut run = 1usize;
            while i + run < src.len() && run < 129 && src[i + run] == src[i] {
                run += 1;
            }
            if run >= 2 {
                if out + 2 > dst.len() {
                    return Err(ZswapError::BufferTooSmall);
                }
                dst[out] = 128 + (run - 2) as u8;
                dst[out + 1] = src[i];
                out += 2;
                i += run;
                continue;
            }

            // Otherwise accumulate a literal span (up to 128 bytes), stopping
            // when a repeat run of >= 3 bytes begins.
            let lit_start = i;
            let mut lit_len = 0usize;
            while i < src.len() && lit_len < 128 {
                if i + 2 < src.len() && src[i] == src[i + 1] && src[i] == src[i + 2] {
                    break;
                }
                i += 1;
                lit_len += 1;
            }
            if out + 1 + lit_len > dst.len() {
                return Err(ZswapError::BufferTooSmall);
            }
            dst[out] = (lit_len - 1) as u8;
            dst[out + 1..out + 1 + lit_len].copy_from_slice(&src[lit_start..lit_start + lit_len]);
            out += 1 + lit_len;
        }
        Ok(out)
    }

    fn decompress(&self, src: &[u8], dst: &mut [u8]) -> Result<usize, ZswapError> {
        let mut i = 0usize;
        let mut out = 0usize;

        while i < src.len() {
            let ctrl = src[i];
            i += 1;
            if ctrl < 128 {
                let lit_len = usize::from(ctrl) + 1;
                if i + lit_len > src.len() {
                    return Err(ZswapError::DecompressionFailed);
                }
                if out + lit_len > dst.len() {
                    return Err(ZswapError::BufferTooSmall);
                }
                dst[out..out + lit_len].copy_from_slice(&src[i..i + lit_len]);
                i += lit_len;
                out += lit_len;
            } else {
                let run_len = usize::from(ctrl - 128) + 2;
                if i >= src.len() {
                    return Err(ZswapError::DecompressionFailed);
                }
                let byte = src[i];
                i += 1;
                if out + run_len > dst.len() {
                    return Err(ZswapError::BufferTooSmall);
                }
                dst[out..out + run_len].fill(byte);
                out += run_len;
            }
        }
        Ok(out)
    }
}

/// Configuration for [`ZswapPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZswapConfig {
    /// Maximum number of `zspage` slabs allocated in the backing pool.
    pub max_pages: usize,
    /// Maximum number of slab bytes allocated in the backing pool.
    pub max_bytes: usize,
    /// When `true`, reject pages whose compressed representation does not save
    /// space instead of storing them raw.
    pub reject_incompressible: bool,
}

impl Default for ZswapConfig {
    fn default() -> Self {
        Self {
            max_pages: 1024,
            max_bytes: 1024 * PAGE_SIZE,
            reject_incompressible: false,
        }
    }
}

/// Atomic load-side accounting updated through `&self` so loads never block on
/// store or writeback state.
#[derive(Default)]
struct LoadAccounting {
    loads_total: AtomicU64,
    loads_hit_same_filled: AtomicU64,
    loads_hit_compressed: AtomicU64,
    loads_hit_raw: AtomicU64,
    loads_miss: AtomicU64,
    loads_during_writeback: AtomicU64,
    load_errors: AtomicU64,
    bytes_loaded: AtomicU64,
}

impl LoadAccounting {
    fn snapshot(&self) -> LoadStats {
        LoadStats {
            loads_total: self.loads_total.load(Ordering::Relaxed),
            loads_hit_same_filled: self.loads_hit_same_filled.load(Ordering::Relaxed),
            loads_hit_compressed: self.loads_hit_compressed.load(Ordering::Relaxed),
            loads_hit_raw: self.loads_hit_raw.load(Ordering::Relaxed),
            loads_miss: self.loads_miss.load(Ordering::Relaxed),
            loads_during_writeback: self.loads_during_writeback.load(Ordering::Relaxed),
            load_errors: self.load_errors.load(Ordering::Relaxed),
            bytes_loaded: self.bytes_loaded.load(Ordering::Relaxed),
        }
    }
}

/// Snapshot of load-side counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LoadStats {
    /// Total load attempts.
    pub loads_total: u64,
    /// Loads satisfied inline from `same_filled` entries.
    pub loads_hit_same_filled: u64,
    /// Loads decompressed from slab storage.
    pub loads_hit_compressed: u64,
    /// Loads copied from raw fallback slab entries.
    pub loads_hit_raw: u64,
    /// Loads that missed the swap slot table.
    pub loads_miss: u64,
    /// Loads that succeeded immediately while the target entry was pinned for writeback.
    pub loads_during_writeback: u64,
    /// Loads that returned an error (buffer size or corruption).
    pub load_errors: u64,
    /// Total uncompressed bytes returned by successful loads.
    pub bytes_loaded: u64,
}

/// Snapshot of store-, free-, and writeback-side counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StoreStats {
    /// Total successful page stores.
    pub stores_total: u64,
    /// Pages deduplicated inline via `same_filled` with zero slab allocation.
    pub stores_same_filled: u64,
    /// Pages stored compressed in `zsmalloc` slabs.
    pub stores_compressed: u64,
    /// Incompressible pages stored raw in `zsmalloc` slabs.
    pub stores_raw: u64,
    /// Stores rejected because the slab pool hit its page or byte quota.
    pub stores_rejected_oom: u64,
    /// Stores rejected because compression did not shrink the page.
    pub stores_rejected_incompressible: u64,
    /// Existing mapped entries replaced by a newer store.
    pub stores_replaced: u64,
    /// Large anonymous folio stores (`order > 0`).
    pub folio_stores: u64,
    /// Total individual entries freed.
    pub frees_total: u64,
    /// Total batched free invocations.
    pub batched_frees_total: u64,
    /// Number of writeback batches planned.
    pub writeback_batches_planned: u64,
    /// Total swap entries pinned across planned writeback batches.
    pub writeback_entries_planned: u64,
    /// Total coalesced BIO extents emitted across planned writeback batches.
    pub writeback_bios_planned: u64,
    /// Total uncompressed bytes planned for writeback.
    pub writeback_bytes_planned: u64,
    /// Cumulative logical bytes submitted to successful stores.
    pub bytes_stored_logical: u64,
    /// Cumulative slab bytes written by successful compressed/raw stores.
    pub bytes_stored_compressed: u64,
}

/// Combined snapshot of load, store, slot-table, and slab-pool metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ZswapStats {
    /// Load-side counters (split from store state).
    pub load: LoadStats,
    /// Store-, free-, and writeback-side counters.
    pub store: StoreStats,
    /// Slab pool utilization and fragmentation snapshot.
    pub slab: ZsPoolStats,
    /// Currently mapped virtual swap offsets.
    pub mapped_entries: usize,
    /// Currently mapped `same_filled` entries (zero slab usage).
    pub same_filled_entries: usize,
    /// Currently mapped slab-backed entries.
    pub compressed_entries: usize,
    /// Currently tracked large anonymous folios.
    pub active_folios: usize,
}

/// Summary returned by [`ZswapPool::free_batch`] and [`ZswapPool::complete_writeback`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PoolBatchFreeReport {
    /// Number of virtual swap entries removed.
    pub freed_entries: usize,
    /// Removed entries that were stored inline as `same_filled`.
    pub freed_same_filled: usize,
    /// Removed entries that were backed by a slab handle.
    pub freed_compressed: usize,
    /// Slab payload bytes released.
    pub freed_payload_bytes: usize,
    /// Empty `zspage` slabs reclaimed back to quota.
    pub reclaimed_pages: usize,
    /// Requested offsets that were not mapped.
    pub missing_entries: usize,
    /// Requested offsets skipped because they are pinned for writeback.
    pub pinned_skipped: usize,
}

/// Contiguous physical backing-slot extent planned for a single writeback BIO.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WritebackExtent {
    /// First physical backing slot in this contiguous BIO extent.
    pub start_backing_slot: BackingSlot,
    /// Number of contiguous `PAGE_SIZE` pages in this BIO extent.
    pub page_count: usize,
    /// Logical swap offsets covered by this extent, ordered by ascending backing slot.
    pub logical_offsets: Vec<SwapOffset>,
}

/// Planned LRU writeback batch with entries pinned against premature eviction
/// and coalesced into contiguous BIO extents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WritebackBatch {
    /// Monotonic batch identifier.
    pub batch_id: u64,
    /// All logical swap offsets pinned by this batch.
    pub entries: Vec<SwapOffset>,
    /// Merged contiguous BIO extents ready for submission to block storage.
    pub bios: Vec<WritebackExtent>,
    /// Total number of `PAGE_SIZE` pages in this batch.
    pub total_pages: usize,
}

enum PreparedPayload {
    SameFilled(u64),
    Compressed { buf: Vec<u8>, raw: bool },
}

/// Pure-safe `no_std` zswap pool combining `zsmalloc` slab storage, a virtual
/// swap slot table with `same_filled` dedup and large anonymous folios, split
/// load/store accounting, batched freeing, and LRU writeback coalescing.
pub struct ZswapPool<C: Compressor = RleCompressor> {
    config: ZswapConfig,
    compressor: C,
    slab: ZsPool,
    slots: VirtualSwapTable,
    load_stats: LoadAccounting,
    store_stats: StoreStats,
    next_lru_seq: u64,
    next_batch_id: u64,
}

impl ZswapPool<RleCompressor> {
    /// Creates a pool using the built-in [`RleCompressor`].
    pub fn with_rle(config: ZswapConfig) -> Self {
        Self::new(config, RleCompressor)
    }
}

impl<C: Compressor> ZswapPool<C> {
    /// Creates a new [`ZswapPool`] with the given quota configuration and compressor.
    pub fn new(config: ZswapConfig, compressor: C) -> Self {
        let slab = ZsPool::new(config.max_pages, config.max_bytes);
        Self::with_slab(config, compressor, slab)
    }

    /// Creates a [`ZswapPool`] backed by a caller-configured [`ZsPool`] (for
    /// example with extended size classes for AEAD tags).
    pub(crate) fn with_slab(config: ZswapConfig, compressor: C, slab: ZsPool) -> Self {
        Self {
            config,
            compressor,
            slab,
            slots: VirtualSwapTable::new(),
            load_stats: LoadAccounting::default(),
            store_stats: StoreStats::default(),
            next_lru_seq: 1,
            next_batch_id: 1,
        }
    }

    /// Returns a shared reference to the configured compressor.
    pub(crate) fn compressor(&self) -> &C {
        &self.compressor
    }

    /// Replaces the active compressor when no entries depend on the old format.
    pub(crate) fn set_compressor(&mut self, compressor: C) {
        self.compressor = compressor;
    }

    /// Updates the backing slab pool's page and byte quotas.
    pub(crate) fn set_limits(&mut self, max_pages: usize, max_bytes: usize) {
        self.config.max_pages = max_pages;
        self.config.max_bytes = max_bytes;
        self.slab.set_limits(max_pages, max_bytes);
    }

    /// Stores an already-encoded (e.g. compressed and/or encrypted) payload
    /// directly into the slab pool under `offset`.
    pub(crate) fn store_slab_entry(
        &mut self,
        offset: SwapOffset,
        payload: &[u8],
        original_len: usize,
        raw: bool,
    ) -> Result<(), ZswapError> {
        if let Some(existing) = self.slots.get(offset)
            && existing.writeback_pinned
        {
            return Err(ZswapError::WritebackInProgress);
        }
        let handle = match self.slab.alloc_and_write(payload) {
            Ok(h) => h,
            Err(ZswapError::OutOfMemory) => {
                self.store_stats.stores_rejected_oom += 1;
                return Err(ZswapError::OutOfMemory);
            }
            Err(err) => return Err(err),
        };
        let stored_len = payload.len();
        let entry = SwapSlotEntry {
            logical_offset: offset,
            backing_slot: None,
            kind: SwapEntryKind::Compressed {
                handle,
                stored_len,
                original_len,
                raw,
            },
            folio_id: None,
            folio_order: 0,
            folio_head: offset,
            folio_page_index: 0,
            lru_seq: self.next_seq(),
            writeback_pinned: false,
        };
        let prev = match self.slots.insert(entry) {
            Ok(old) => old,
            Err(err) => {
                let _ = self.slab.free(handle);
                return Err(err);
            }
        };
        if let Some(old) = prev {
            self.store_stats.stores_replaced += 1;
            if let SwapEntryKind::Compressed { handle, .. } = old.kind {
                let _ = self.slab.free(handle);
            }
        }
        self.store_stats.stores_total += 1;
        self.store_stats.bytes_stored_logical += original_len as u64;
        self.store_stats.bytes_stored_compressed += stored_len as u64;
        if raw {
            self.store_stats.stores_raw += 1;
        } else {
            self.store_stats.stores_compressed += 1;
        }
        Ok(())
    }

    /// Reads the raw stored slab bytes for a slab-backed entry at `offset`.
    pub(crate) fn read_slab_entry(
        &self,
        offset: SwapOffset,
        out: &mut [u8],
    ) -> Result<(usize, bool), ZswapError> {
        let entry = self.slots.get(offset).ok_or(ZswapError::SlotNotFound)?;
        match entry.kind {
            SwapEntryKind::Compressed { handle, raw, .. } => {
                let n = self.slab.read(handle, out)?;
                Ok((n, raw))
            }
            SwapEntryKind::SameFilled { .. } => Err(ZswapError::InvalidHandle),
        }
    }

    /// Returns up to `max_count` oldest unpinned logical offsets in LRU order.
    pub(crate) fn lru_candidates(&self, max_count: usize) -> Vec<SwapOffset> {
        self.slots.lru_candidates(max_count)
    }

    /// Returns `true` if `needle` appears anywhere in live slab storage bytes.
    #[cfg(test)]
    pub(crate) fn slab_raw_contains(&self, needle: &[u8]) -> bool {
        self.slab.raw_bytes_contains(needle)
    }

    /// Returns the name of the configured compressor.
    pub fn compressor_name(&self) -> &'static str {
        self.compressor.name()
    }

    /// Returns a snapshot of split load, store, slot-table, and slab metrics.
    pub fn stats(&self) -> ZswapStats {
        ZswapStats {
            load: self.load_stats.snapshot(),
            store: self.store_stats,
            slab: self.slab.stats(),
            mapped_entries: self.slots.len(),
            same_filled_entries: self.slots.same_filled_count(),
            compressed_entries: self.slots.compressed_count(),
            active_folios: self.slots.folio_count(),
        }
    }

    /// Looks up metadata for a logical swap offset.
    pub fn entry(&self, offset: SwapOffset) -> Option<&SwapSlotEntry> {
        self.slots.get(offset)
    }

    /// Looks up a tracked large anonymous folio descriptor.
    pub fn folio(&self, id: FolioId) -> Option<&FolioDescriptor> {
        self.slots.folio(id)
    }

    /// Resolves a physical backing slot back to its logical swap offset.
    pub fn lookup_by_backing(&self, backing_slot: BackingSlot) -> Option<SwapOffset> {
        self.slots.lookup_by_backing(backing_slot)
    }

    /// Explicitly binds a decoupled physical backing slot to `logical_offset`.
    pub fn bind_backing_slot(
        &mut self,
        logical_offset: SwapOffset,
        backing_slot: BackingSlot,
    ) -> Result<Option<BackingSlot>, ZswapError> {
        self.slots.bind_backing_slot(logical_offset, backing_slot)
    }

    fn next_seq(&mut self) -> u64 {
        let seq = self.next_lru_seq;
        self.next_lru_seq = seq.saturating_add(1);
        seq
    }

    fn prepare_page(&self, page: &[u8]) -> Result<PreparedPayload, ZswapError> {
        if page.len() != PAGE_SIZE {
            return Err(ZswapError::InvalidSize);
        }
        if let Some(pattern) = detect_same_filled(page) {
            return Ok(PreparedPayload::SameFilled(pattern));
        }
        let mut scratch = vec![0u8; PAGE_SIZE];
        match self.compressor.compress(page, &mut scratch) {
            Ok(comp_len) if comp_len > 0 && comp_len < PAGE_SIZE => {
                let buf = scratch[..comp_len].to_vec();
                crate::zram::zeroize_bytes(&mut scratch);
                Ok(PreparedPayload::Compressed { buf, raw: false })
            }
            Ok(_) | Err(ZswapError::BufferTooSmall) => {
                crate::zram::zeroize_bytes(&mut scratch);
                if self.config.reject_incompressible {
                    Err(ZswapError::CompressionFailed)
                } else {
                    Ok(PreparedPayload::Compressed {
                        buf: page.to_vec(),
                        raw: true,
                    })
                }
            }
            Err(err) => {
                crate::zram::zeroize_bytes(&mut scratch);
                Err(err)
            }
        }
    }

    fn store_page_internal(
        &mut self,
        offset: SwapOffset,
        page: &[u8],
        folio_meta: Option<(FolioId, u8, SwapOffset, u16)>,
    ) -> Result<(), ZswapError> {
        if let Some(existing) = self.slots.get(offset)
            && existing.writeback_pinned
        {
            return Err(ZswapError::WritebackInProgress);
        }

        let prepared = match self.prepare_page(page) {
            Ok(p) => p,
            Err(ZswapError::CompressionFailed) => {
                self.store_stats.stores_rejected_incompressible += 1;
                return Err(ZswapError::CompressionFailed);
            }
            Err(err) => return Err(err),
        };

        let lru_seq = self.next_seq();
        let (kind, stored_bytes_delta) = match prepared {
            PreparedPayload::SameFilled(pattern) => (SwapEntryKind::SameFilled { pattern }, 0usize),
            PreparedPayload::Compressed { buf, raw } => {
                let handle = match self.slab.alloc_and_write(&buf) {
                    Ok(h) => h,
                    Err(ZswapError::OutOfMemory) => {
                        self.store_stats.stores_rejected_oom += 1;
                        return Err(ZswapError::OutOfMemory);
                    }
                    Err(err) => return Err(err),
                };
                let stored_len = buf.len();
                (
                    SwapEntryKind::Compressed {
                        handle,
                        stored_len,
                        original_len: PAGE_SIZE,
                        raw,
                    },
                    stored_len,
                )
            }
        };

        let (folio_id, folio_order, folio_head, folio_page_index) = match folio_meta {
            Some((id, order, head, idx)) => (Some(id), order, head, idx),
            None => (None, 0, offset, 0),
        };

        let entry = SwapSlotEntry {
            logical_offset: offset,
            backing_slot: None,
            kind,
            folio_id,
            folio_order,
            folio_head,
            folio_page_index,
            lru_seq,
            writeback_pinned: false,
        };

        let prev = match self.slots.insert(entry) {
            Ok(old) => old,
            Err(err) => {
                if let SwapEntryKind::Compressed { handle, .. } = kind {
                    let _ = self.slab.free(handle);
                }
                return Err(err);
            }
        };

        if let Some(old) = prev {
            self.store_stats.stores_replaced += 1;
            if let SwapEntryKind::Compressed { handle, .. } = old.kind {
                let _ = self.slab.free(handle);
            }
        }

        self.store_stats.stores_total += 1;
        self.store_stats.bytes_stored_logical += PAGE_SIZE as u64;
        self.store_stats.bytes_stored_compressed += stored_bytes_delta as u64;
        match kind {
            SwapEntryKind::SameFilled { .. } => self.store_stats.stores_same_filled += 1,
            SwapEntryKind::Compressed { raw: false, .. } => self.store_stats.stores_compressed += 1,
            SwapEntryKind::Compressed { raw: true, .. } => self.store_stats.stores_raw += 1,
        }
        Ok(())
    }

    /// Stores a single `PAGE_SIZE` page at `offset`.
    pub fn store(&mut self, offset: SwapOffset, page: &[u8]) -> Result<(), ZswapError> {
        self.store_page_internal(offset, page, None)
    }

    /// Stores a large anonymous folio spanning `1 << order` contiguous logical
    /// offsets starting at `head_offset`.
    ///
    /// Constituent subpages still benefit individually from `same_filled`
    /// inline deduplication. If any subpage fails (for example due to quota
    /// exhaustion), previously stored subpages from this call are rolled back.
    pub fn store_folio(
        &mut self,
        head_offset: SwapOffset,
        order: u8,
        data: &[u8],
    ) -> Result<FolioDescriptor, ZswapError> {
        let num_pages = folio_page_count(order)?;
        let expected_bytes = folio_byte_len(order)?;
        if data.len() != expected_bytes {
            return Err(ZswapError::InvalidOrder);
        }
        let end_span = (num_pages as u64) - 1;
        head_offset
            .checked_add(end_span)
            .ok_or(ZswapError::InvalidSwapOffset)?;

        // Fail closed before mutating if any target offset is pinned for writeback.
        for i in 0..num_pages {
            let off = head_offset + i as u64;
            if let Some(existing) = self.slots.get(off)
                && existing.writeback_pinned
            {
                return Err(ZswapError::WritebackInProgress);
            }
        }

        let desc = self.slots.register_folio(head_offset, order)?;
        let mut stored_offsets = Vec::with_capacity(num_pages);
        for i in 0..num_pages {
            let off = head_offset + i as u64;
            let start = i * PAGE_SIZE;
            let slice = &data[start..start + PAGE_SIZE];
            if let Err(err) =
                self.store_page_internal(off, slice, Some((desc.id, order, head_offset, i as u16)))
            {
                let _ = self.free_batch(&stored_offsets);
                self.slots.unregister_folio_if_empty(desc.id);
                return Err(err);
            }
            stored_offsets.push(off);
        }

        self.store_stats.folio_stores += 1;
        Ok(self.slots.folio(desc.id).copied().unwrap_or(desc))
    }

    /// Loads the page at `offset` into `out` through a shared `&self` reference.
    ///
    /// Loads never mutate store or writeback state and succeed immediately even
    /// when the entry is pinned in an active [`WritebackBatch`].
    pub fn load(&self, offset: SwapOffset, out: &mut [u8]) -> Result<usize, ZswapError> {
        self.load_stats.loads_total.fetch_add(1, Ordering::Relaxed);
        let Some(entry) = self.slots.get(offset) else {
            self.load_stats.loads_miss.fetch_add(1, Ordering::Relaxed);
            return Err(ZswapError::SlotNotFound);
        };
        if entry.writeback_pinned {
            self.load_stats
                .loads_during_writeback
                .fetch_add(1, Ordering::Relaxed);
        }

        match entry.kind {
            SwapEntryKind::SameFilled { pattern } => {
                if out.len() < PAGE_SIZE {
                    self.load_stats.load_errors.fetch_add(1, Ordering::Relaxed);
                    return Err(ZswapError::BufferTooSmall);
                }
                fill_same_filled(pattern, &mut out[..PAGE_SIZE])?;
                self.load_stats
                    .loads_hit_same_filled
                    .fetch_add(1, Ordering::Relaxed);
                self.load_stats
                    .bytes_loaded
                    .fetch_add(PAGE_SIZE as u64, Ordering::Relaxed);
                Ok(PAGE_SIZE)
            }
            SwapEntryKind::Compressed {
                handle,
                stored_len,
                original_len,
                raw,
            } => {
                if out.len() < original_len {
                    self.load_stats.load_errors.fetch_add(1, Ordering::Relaxed);
                    return Err(ZswapError::BufferTooSmall);
                }
                if raw {
                    let read_len = match self.slab.read(handle, &mut out[..original_len]) {
                        Ok(n) => n,
                        Err(err) => {
                            self.load_stats.load_errors.fetch_add(1, Ordering::Relaxed);
                            return Err(err);
                        }
                    };
                    if read_len != original_len {
                        self.load_stats.load_errors.fetch_add(1, Ordering::Relaxed);
                        return Err(ZswapError::DecompressionFailed);
                    }
                    self.load_stats
                        .loads_hit_raw
                        .fetch_add(1, Ordering::Relaxed);
                    self.load_stats
                        .bytes_loaded
                        .fetch_add(read_len as u64, Ordering::Relaxed);
                    Ok(read_len)
                } else {
                    let mut comp = vec![0u8; stored_len];
                    let read_len = match self.slab.read(handle, &mut comp) {
                        Ok(n) => n,
                        Err(err) => {
                            crate::zram::zeroize_bytes(&mut comp);
                            self.load_stats.load_errors.fetch_add(1, Ordering::Relaxed);
                            return Err(err);
                        }
                    };
                    let decoded = match self
                        .compressor
                        .decompress(&comp[..read_len], &mut out[..original_len])
                    {
                        Ok(n) => {
                            crate::zram::zeroize_bytes(&mut comp);
                            n
                        }
                        Err(err) => {
                            crate::zram::zeroize_bytes(&mut comp);
                            self.load_stats.load_errors.fetch_add(1, Ordering::Relaxed);
                            return Err(err);
                        }
                    };
                    if decoded != original_len {
                        self.load_stats.load_errors.fetch_add(1, Ordering::Relaxed);
                        return Err(ZswapError::DecompressionFailed);
                    }
                    self.load_stats
                        .loads_hit_compressed
                        .fetch_add(1, Ordering::Relaxed);
                    self.load_stats
                        .bytes_loaded
                        .fetch_add(decoded as u64, Ordering::Relaxed);
                    Ok(decoded)
                }
            }
        }
    }

    /// Loads all live subpages of a large anonymous folio into `out`.
    pub fn load_folio(&self, id: FolioId, out: &mut [u8]) -> Result<usize, ZswapError> {
        let desc = self.slots.folio(id).ok_or(ZswapError::SlotNotFound)?;
        let required = desc
            .total_pages
            .checked_mul(PAGE_SIZE)
            .ok_or(ZswapError::InvalidOrder)?;
        if out.len() < required {
            return Err(ZswapError::BufferTooSmall);
        }
        if desc.live_pages != desc.total_pages {
            return Err(ZswapError::SlotNotFound);
        }
        for i in 0..desc.total_pages {
            let off = desc.head_offset + i as u64;
            let start = i * PAGE_SIZE;
            self.load(off, &mut out[start..start + PAGE_SIZE])?;
        }
        Ok(required)
    }

    /// Frees a single virtual swap entry and its slab handle (if any).
    pub fn free(&mut self, offset: SwapOffset) -> Result<(), ZswapError> {
        if let Some(existing) = self.slots.get(offset)
            && existing.writeback_pinned
        {
            return Err(ZswapError::WritebackInProgress);
        }
        let Some(entry) = self.slots.remove(offset) else {
            return Err(ZswapError::SlotNotFound);
        };
        if let SwapEntryKind::Compressed { handle, .. } = entry.kind {
            let _ = self.slab.free(handle)?;
        }
        self.store_stats.frees_total += 1;
        Ok(())
    }

    /// Frees a batch of virtual swap offsets, skipping entries currently pinned
    /// for writeback and reclaiming emptied `zspage` slabs in bulk.
    pub fn free_batch(&mut self, offsets: &[SwapOffset]) -> PoolBatchFreeReport {
        let mut report = PoolBatchFreeReport::default();
        let mut handles_to_free = Vec::new();

        for &off in offsets {
            if let Some(existing) = self.slots.get(off) {
                if existing.writeback_pinned {
                    report.pinned_skipped += 1;
                    continue;
                }
            } else {
                report.missing_entries += 1;
                continue;
            }
            if let Some(entry) = self.slots.remove(off) {
                report.freed_entries += 1;
                match entry.kind {
                    SwapEntryKind::SameFilled { .. } => {
                        report.freed_same_filled += 1;
                    }
                    SwapEntryKind::Compressed { handle, .. } => {
                        report.freed_compressed += 1;
                        handles_to_free.push(handle);
                    }
                }
            }
        }

        if !handles_to_free.is_empty() {
            let slab_report = self.slab.free_batch(&handles_to_free);
            report.freed_payload_bytes = slab_report.freed_payload_bytes;
            report.reclaimed_pages = slab_report.reclaimed_pages;
        }
        self.store_stats.frees_total += report.freed_entries as u64;
        self.store_stats.batched_frees_total += 1;
        report
    }

    /// Frees all currently mapped offsets belonging to folio `id`.
    pub fn free_folio(&mut self, id: FolioId) -> Result<PoolBatchFreeReport, ZswapError> {
        if self.slots.folio(id).is_none() {
            return Err(ZswapError::SlotNotFound);
        }
        let offsets = self.slots.folio_offsets(id);
        Ok(self.free_batch(&offsets))
    }

    /// Selects up to `max_pages` oldest unpinned entries (LRU), assigns
    /// decoupled physical backing slots lazily, pins them against eviction, and
    /// coalesces contiguous backing slots into merged BIO extents capped at
    /// `max_bio_pages`.
    pub fn plan_writeback(
        &mut self,
        max_pages: usize,
        max_bio_pages: usize,
    ) -> Result<WritebackBatch, ZswapError> {
        if max_bio_pages == 0 {
            return Err(ZswapError::InvalidSize);
        }
        let candidates = self.slots.lru_candidates(max_pages);
        let mut pairs: Vec<(BackingSlot, SwapOffset)> = Vec::with_capacity(candidates.len());

        for &off in &candidates {
            let backing = self.slots.allocate_backing_slot(off)?;
            if let Some(entry) = self.slots.get_mut(off) {
                entry.writeback_pinned = true;
            }
            pairs.push((backing, off));
        }

        pairs.sort_unstable_by_key(|&(backing, off)| (backing, off));

        let mut bios: Vec<WritebackExtent> = Vec::new();
        for (backing, off) in pairs {
            let can_merge = if let Some(last) = bios.last() {
                last.page_count < max_bio_pages
                    && last.start_backing_slot.checked_add(last.page_count as u64) == Some(backing)
            } else {
                false
            };
            if can_merge {
                let last = bios.last_mut().expect("verified non-empty");
                last.page_count += 1;
                last.logical_offsets.push(off);
            } else {
                bios.push(WritebackExtent {
                    start_backing_slot: backing,
                    page_count: 1,
                    logical_offsets: vec![off],
                });
            }
        }

        let batch_id = self.next_batch_id;
        self.next_batch_id = batch_id.saturating_add(1);
        let total_pages = candidates.len();

        self.store_stats.writeback_batches_planned += 1;
        self.store_stats.writeback_entries_planned += total_pages as u64;
        self.store_stats.writeback_bios_planned += bios.len() as u64;
        self.store_stats.writeback_bytes_planned += (total_pages as u64) * (PAGE_SIZE as u64);

        Ok(WritebackBatch {
            batch_id,
            entries: candidates,
            bios,
            total_pages,
        })
    }

    /// Completes a previously planned writeback batch, unpinning its entries
    /// and optionally evicting them from memory in batch.
    pub fn complete_writeback(
        &mut self,
        batch: &WritebackBatch,
        evict_from_pool: bool,
    ) -> PoolBatchFreeReport {
        for &off in &batch.entries {
            if let Some(entry) = self.slots.get_mut(off) {
                entry.writeback_pinned = false;
            }
        }
        if evict_from_pool {
            self.free_batch(&batch.entries)
        } else {
            PoolBatchFreeReport::default()
        }
    }

    /// Aborts a previously planned writeback batch, unpinning its entries while
    /// leaving them safely readable in the pool.
    pub fn abort_writeback(&mut self, batch: &WritebackBatch) {
        for &off in &batch.entries {
            if let Some(entry) = self.slots.get_mut(off) {
                entry.writeback_pinned = false;
            }
        }
    }

    /// Compacts sparse `zspage` slabs and updates all relocated handles in the
    /// virtual swap slot table atomically.
    pub fn compact(&mut self) -> CompactionReport {
        let report = self.slab.compact();
        self.slots.rewrite_handles(&report.relocated);
        report
    }

    /// Checks all slab-pool and virtual-swap-table invariants.
    pub fn check_invariants(&self) -> bool {
        self.slab.check_invariants() && self.slots.check_invariants()
    }
}
