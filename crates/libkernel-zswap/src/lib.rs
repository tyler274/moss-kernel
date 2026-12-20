//! Pure-safe `#![no_std]` zswap compressed swap pool primitives for Moss:
//! - `zsmalloc`-style slab and size-class object allocator with generation-tagged
//!   handles and strict page/byte quota enforcement (`zsmalloc`),
//! - Virtual swap slot table decoupling logical offsets from physical backing
//!   slots, with `same_filled` inline deduplication and large anonymous folio
//!   tracking (`swap_slot`),
//! - Split load/store `ZswapPool` with pluggable compression, built-in RLE
//!   fallback codec, batched freeing, and LRU writeback BIO coalescing (`pool`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod cgroup;
pub mod codecs;
pub mod mglru;
pub mod pool;
pub mod shrinker;
pub mod swap_slot;
pub mod sysfs;
pub mod uapi;
pub mod watermark;
pub mod zram;
pub mod zsmalloc;

#[cfg(kani)]
mod kani_proofs;

pub use cgroup::{
    CgroupId, CgroupStoreRoute, CgroupZswapConfig, CgroupZswapController, CgroupZswapError,
    CgroupZswapStats, PartitionArenaQuota, ZswapArenaQuota, parse_zswap_max, parse_zswap_writeback,
};
pub use codecs::{
    CodecBackend, CodecCapabilities, CodecDispatch, CodecKind, CompressCodec, CompressOutcome,
    DEFAULT_MAX_RATIO_PERMILLE, Lz4ScalarCodec, MAX_RATIO_PERMILLE, PoolCodecAdapter, RleSameCodec,
    ZstdLightCodec, exceeds_ratio_threshold, max_compressed_bytes,
};
pub use mglru::{
    AnyReclaimer, ClassicLruReclaimer, DEFAULT_ACTIVE_RATIO_PERMILLE, DEFAULT_MIN_TTL_MS,
    DEFAULT_NR_GENS, DEFAULT_SCAN_BUDGET, MAX_NR_GENS, MAX_REF_TIER, MIN_NR_GENS, MglruReclaimer,
    ReclaimCandidate, ReclaimConfig, ReclaimMode, ReclaimPolicy, ReclaimPolicyStats,
    bounded_scan_limit, can_advance_max_seq, gen_ring_index, is_gen_count_valid, is_ttl_protected,
    ref_tier_from_hits,
};
pub use pool::{
    Compressor, LoadStats, PoolBatchFreeReport, RleCompressor, StoreStats, WritebackBatch,
    WritebackExtent, ZswapConfig, ZswapPool, ZswapStats,
};
pub use shrinker::{
    AcceptThresholdConfig, AcceptThresholdHysteresis, AcceptThresholdStats,
    DEFAULT_ACCEPT_THRESHOLD_PERCENT, DEFAULT_HIGH_PERCENT, DEFAULT_MAX_BIO_PAGES,
    DEFAULT_MAX_PAGES_PER_PASS, DEFAULT_SHRINK_SCAN_BUDGET, MergedBio, ShrinkPassReport,
    ShrinkerConfig, ShrinkerStats, ZswapShrinker, can_merge_bio_slot, coalesce_writeback_bios,
    next_accepting_state, usage_percent,
};
pub use swap_slot::{
    BackingSlot, FolioDescriptor, FolioId, SwapEntryKind, SwapOffset, SwapSlotEntry,
    VirtualSwapTable, detect_same_filled, fill_same_filled, folio_byte_len, folio_page_count,
};
pub use sysfs::{
    ADVERTISED_COMP_ALGORITHMS, ZramMmStat, parse_comp_algorithm_attr, parse_disksize_attr,
    parse_mem_limit_attr, parse_reset_attr, render_comp_algorithm_attr, render_disksize_attr,
    render_initstate_attr, render_mem_limit_attr,
};
pub use uapi::{
    AnonSwapMeta, DEFAULT_ZRAM_CODEC, DEFAULT_ZRAM_DISKSIZE_PAGES, DEFAULT_ZRAM_MEM_LIMIT_PAGES,
    MEMFD_SECRET_VMA_NAME, PressureCoordinationReport, ZRAM_BACKING_CHECK_REQ_SIZE,
    ZRAM_CODEC_REQ_SIZE, ZRAM_DISCARD_REQ_SIZE, ZRAM_DISKSIZE_REQ_SIZE, ZRAM_IOC_CHECK_BACKING,
    ZRAM_IOC_DISCARD, ZRAM_IOC_EVAL_WATERMARK, ZRAM_IOC_GET_STATS, ZRAM_IOC_READ_PAGE,
    ZRAM_IOC_RESET, ZRAM_IOC_SET_CODEC, ZRAM_IOC_SET_DISKSIZE, ZRAM_IOC_SET_MEM_LIMIT,
    ZRAM_IOC_SHRINK, ZRAM_IOC_WRITE_PAGE, ZRAM_IOCTL_MAGIC, ZRAM_MEM_LIMIT_REQ_SIZE,
    ZRAM_PAGE_FLAG_MLOCKED, ZRAM_PAGE_REQ_HEADER_SIZE, ZRAM_PAGE_REQ_SIZE, ZRAM_SHRINK_REQ_SIZE,
    ZRAM_SHRINK_RESULT_SIZE, ZRAM_STATS_SNAPSHOT_SIZE, ZRAM_WATERMARK_REQ_SIZE,
    ZRAM_WATERMARK_RESULT_SIZE, ZramCodecReq, ZramController, ZramDiscardReq, ZramDisksizeReq,
    ZramMemLimitReq, ZramPageHeader, ZramShrinkReq, ZramShrinkResult, ZramStatsSnapshot,
    ZramWatermarkReq, ZramWatermarkResult, anon_page_swappable, bounded_writeback_budget,
    check_swap_eligible, classify_anon_page, decode_backing_kind, decode_codec_kind,
    decode_sensitivity, encode_codec_kind, encode_pressure_level, encode_sensitivity,
};
pub use watermark::{
    MemoryTelemetry, PressureLevel, ReclaimDirective, WatermarkConfig, WatermarkCoordinator,
    compute_deficit_pages, next_pressure_level, used_permille,
};
pub use zram::{
    BackingDeviceKind, BackingStore, DiscardSlotState, EncryptionPolicy, InMemoryBackingStore,
    KeyedTestCipher, MAX_TAG_LEN, PageSensitivity, SECTOR_SIZE, SECTORS_PER_PAGE, SwapCipher,
    SwapEligibility, SwapNonce, ZramConfig, ZramDevice, ZramError, ZramStats,
    check_swap_backing_allowed, zeroize_bytes,
};
pub use zsmalloc::{
    BatchFreeReport, CompactionReport, DEFAULT_SIZE_CLASSES, Handle, ZsPool, ZsPoolStats,
};

/// Standard base page size (4 KiB) used by `libkernel-zswap`.
pub const PAGE_SIZE: usize = 4096;

/// Maximum supported anonymous folio order (`order = 9` -> 512 pages / 2 MiB).
pub const MAX_FOLIO_ORDER: u8 = 9;

/// Error returned by `libkernel-zswap` pool, slab, codec, and slot-table operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZswapError {
    /// Backing slab page or byte quota would be exceeded.
    OutOfMemory,
    /// Handle class, page, or slot index is outside pool bounds.
    InvalidHandle,
    /// Handle generation no longer matches the target allocation lifetime.
    StaleHandle,
    /// Handle references a slot that has already been freed.
    DoubleFree,
    /// Logical swap offset is not currently mapped in the virtual slot table.
    SlotNotFound,
    /// Target physical backing slot is already bound to a different logical offset.
    SlotAlreadyMapped,
    /// Logical swap offset range overflows or is invalid.
    InvalidSwapOffset,
    /// Folio order exceeds [`MAX_FOLIO_ORDER`] or buffer size does not match order.
    InvalidOrder,
    /// Payload or configuration size is zero, unaligned, or exceeds slab limits.
    InvalidSize,
    /// Caller-supplied output buffer is too small for the requested payload.
    BufferTooSmall,
    /// Compression failed or failed to reduce size under `reject_incompressible`.
    CompressionFailed,
    /// Compressed payload is malformed or decoded length mismatched.
    DecompressionFailed,
    /// Mutation or free was rejected because the entry is pinned for writeback.
    WritebackInProgress,
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    fn pattern_page(seed: u8) -> Vec<u8> {
        let mut page = vec![0u8; PAGE_SIZE];
        for (i, byte) in page.iter_mut().enumerate() {
            // Mix repeating blocks (compressible by RLE) with seed variation.
            *byte = seed.wrapping_add(((i / 16) % 7) as u8);
        }
        page
    }

    fn incompressible_page(seed: u64) -> Vec<u8> {
        let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
        let mut page = vec![0u8; PAGE_SIZE];
        for chunk in page.as_chunks_mut::<8>().0 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            chunk.copy_from_slice(&x.to_le_bytes());
        }
        page
    }

    #[test]
    fn zsmalloc_store_read_write_free_double_free_and_stale() {
        let mut pool = ZsPool::with_config(64, &[16, 32, 64], 2, 128).expect("valid config");
        let h1 = pool.alloc_and_write(&[1, 2, 3, 4, 5]).expect("alloc h1");
        assert!(pool.check_invariants());

        let mut buf = [0u8; 16];
        assert_eq!(pool.read(h1, &mut buf), Ok(5));
        assert_eq!(&buf[..5], &[1, 2, 3, 4, 5]);

        assert_eq!(pool.write(h1, &[9, 8, 7]), Ok(()));
        assert_eq!(pool.read(h1, &mut buf), Ok(3));
        assert_eq!(&buf[..3], &[9, 8, 7]);
        assert!(pool.check_invariants());

        // Free and immediately reject double-free.
        assert_eq!(pool.free(h1), Ok(3));
        assert_eq!(pool.free(h1), Err(ZswapError::DoubleFree));
        assert_eq!(pool.read(h1, &mut buf), Err(ZswapError::StaleHandle));
        assert_eq!(pool.allocated_pages(), 0);
        assert!(pool.check_invariants());

        // Re-allocate same slot -> new generation; old handle is stale.
        let h2 = pool.alloc_and_write(&[0xAA; 8]).expect("alloc h2");
        assert_ne!(h1, h2);
        assert_eq!(pool.read(h1, &mut buf), Err(ZswapError::StaleHandle));
        assert_eq!(pool.write(h1, &[0xBB; 4]), Err(ZswapError::StaleHandle));
        assert_eq!(pool.free(h1), Err(ZswapError::StaleHandle));
        assert_eq!(pool.read(h2, &mut buf), Ok(8));
        assert_eq!(&buf[..8], &[0xAA; 8]);
        assert!(pool.check_invariants());
    }

    #[test]
    fn zsmalloc_quota_exhaustion_and_reclaim() {
        let mut pool = ZsPool::with_config(64, &[32, 64], 1, 64).expect("valid config");
        let h1 = pool.alloc_and_write(&[1u8; 32]).expect("slot 1");
        let h2 = pool.alloc_and_write(&[2u8; 32]).expect("slot 2");
        assert_eq!(pool.allocated_pages(), 1);
        assert_eq!(pool.allocated_bytes(), 64);

        // Next object requires a second zspage, exceeding max_pages=1.
        assert_eq!(
            pool.alloc_and_write(&[3u8; 32]),
            Err(ZswapError::OutOfMemory)
        );
        let stats = pool.stats();
        assert_eq!(stats.oom_rejections, 1);
        assert_eq!(stats.allocated_pages, 1);

        // Free both objects -> page reclaimed back to quota.
        assert_eq!(pool.free(h1), Ok(32));
        assert_eq!(pool.free(h2), Ok(32));
        assert_eq!(pool.allocated_pages(), 0);
        assert_eq!(pool.stats().reclaimed_pages, 1);

        // Allocation now succeeds again.
        let h3 = pool
            .alloc_and_write(&[4u8; 64])
            .expect("fits after reclaim");
        assert_eq!(pool.allocated_pages(), 1);
        assert_eq!(pool.free(h3), Ok(64));
        assert!(pool.check_invariants());
    }

    #[test]
    fn same_filled_uses_zero_slab_allocation_and_roundtrips() {
        let mut zswap = ZswapPool::with_rle(ZswapConfig {
            max_pages: 0,
            max_bytes: 0,
            reject_incompressible: true,
        });

        let zeros = vec![0u8; PAGE_SIZE];
        let ones = vec![0xFFu8; PAGE_SIZE];
        let mut word_page = vec![0u8; PAGE_SIZE];
        let word = 0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes();
        for chunk in word_page.as_chunks_mut::<8>().0 {
            chunk.copy_from_slice(&word);
        }

        // Zero-quota slab pool still accepts arbitrarily many same_filled pages.
        assert_eq!(zswap.store(10, &zeros), Ok(()));
        assert_eq!(zswap.store(11, &ones), Ok(()));
        assert_eq!(zswap.store(12, &word_page), Ok(()));
        assert!(zswap.check_invariants());

        let stats = zswap.stats();
        assert_eq!(stats.slab.allocated_pages, 0);
        assert_eq!(stats.same_filled_entries, 3);
        assert_eq!(stats.compressed_entries, 0);

        let mut out = vec![0x55u8; PAGE_SIZE];
        assert_eq!(zswap.load(10, &mut out), Ok(PAGE_SIZE));
        assert_eq!(out, zeros);
        assert_eq!(zswap.load(11, &mut out), Ok(PAGE_SIZE));
        assert_eq!(out, ones);
        assert_eq!(zswap.load(12, &mut out), Ok(PAGE_SIZE));
        assert_eq!(out, word_page);

        let stats = zswap.stats();
        assert_eq!(stats.load.loads_hit_same_filled, 3);
        assert_eq!(stats.load.loads_hit_compressed, 0);
    }

    #[test]
    fn compressed_and_incompressible_roundtrip_and_split_accounting() {
        let mut zswap = ZswapPool::with_rle(ZswapConfig {
            max_pages: 4,
            max_bytes: 4 * PAGE_SIZE,
            reject_incompressible: false,
        });

        let compressible = pattern_page(0x20);
        let random = incompressible_page(0x1234_5678);
        assert_eq!(zswap.store(0, &compressible), Ok(()));
        assert_eq!(zswap.store(1, &random), Ok(()));
        assert!(zswap.check_invariants());

        let mut out = vec![0u8; PAGE_SIZE];
        assert_eq!(zswap.load(0, &mut out), Ok(PAGE_SIZE));
        assert_eq!(out, compressible);
        assert_eq!(zswap.load(1, &mut out), Ok(PAGE_SIZE));
        assert_eq!(out, random);

        let stats = zswap.stats();
        assert_eq!(stats.store.stores_compressed, 1);
        assert_eq!(stats.store.stores_raw, 1);
        assert_eq!(stats.load.loads_hit_compressed, 1);
        assert_eq!(stats.load.loads_hit_raw, 1);
        assert!(stats.store.bytes_stored_compressed < stats.store.bytes_stored_logical);

        // With reject_incompressible = true, random page fails cleanly without leaking.
        let mut strict = ZswapPool::with_rle(ZswapConfig {
            max_pages: 2,
            max_bytes: 2 * PAGE_SIZE,
            reject_incompressible: true,
        });
        assert_eq!(strict.store(0, &random), Err(ZswapError::CompressionFailed));
        assert_eq!(strict.stats().slab.allocated_pages, 0);
        assert_eq!(strict.stats().store.stores_rejected_incompressible, 1);
    }

    #[test]
    fn large_anonymous_folio_tracking_dedup_and_rollback() {
        let mut zswap = ZswapPool::with_rle(ZswapConfig {
            max_pages: 1,
            max_bytes: PAGE_SIZE,
            reject_incompressible: false,
        });

        // Order-2 folio (4 pages): 2 same_filled + 2 compressible pages.
        let mut folio_data = vec![0u8; 4 * PAGE_SIZE];
        folio_data[PAGE_SIZE..2 * PAGE_SIZE].copy_from_slice(&pattern_page(1));
        folio_data[2 * PAGE_SIZE..3 * PAGE_SIZE].fill(0xAB);
        folio_data[3 * PAGE_SIZE..4 * PAGE_SIZE].copy_from_slice(&pattern_page(2));

        let desc = zswap.store_folio(100, 2, &folio_data).expect("folio fits");
        assert_eq!(desc.order, 2);
        assert_eq!(desc.total_pages, 4);
        assert_eq!(desc.live_pages, 4);
        assert_eq!(zswap.stats().same_filled_entries, 2);
        assert_eq!(zswap.stats().compressed_entries, 2);
        assert!(zswap.check_invariants());

        let mut loaded = vec![0u8; 4 * PAGE_SIZE];
        assert_eq!(zswap.load_folio(desc.id, &mut loaded), Ok(4 * PAGE_SIZE));
        assert_eq!(loaded, folio_data);

        // Attempt a second order-1 folio of incompressible pages that exceeds max_pages=1.
        let mut big_random = vec![0u8; 2 * PAGE_SIZE];
        big_random[..PAGE_SIZE].copy_from_slice(&incompressible_page(11));
        big_random[PAGE_SIZE..].copy_from_slice(&incompressible_page(22));
        assert_eq!(
            zswap.store_folio(200, 1, &big_random),
            Err(ZswapError::OutOfMemory)
        );
        // Rollback left only the first folio mapped.
        assert_eq!(zswap.stats().mapped_entries, 4);
        assert_eq!(zswap.stats().active_folios, 1);
        assert!(zswap.check_invariants());

        let report = zswap.free_folio(desc.id).expect("free folio");
        assert_eq!(report.freed_entries, 4);
        assert_eq!(report.freed_same_filled, 2);
        assert_eq!(report.freed_compressed, 2);
        assert_eq!(zswap.stats().mapped_entries, 0);
        assert_eq!(zswap.stats().active_folios, 0);
        assert_eq!(zswap.stats().slab.allocated_pages, 0);
        assert!(zswap.check_invariants());
    }

    #[test]
    fn writeback_coalescing_decoupled_backing_and_nonblocking_loads() {
        let mut zswap = ZswapPool::with_rle(ZswapConfig {
            max_pages: 8,
            max_bytes: 8 * PAGE_SIZE,
            reject_incompressible: false,
        });

        // Store 4 pages at non-contiguous logical offsets (oldest first).
        for (i, off) in [500u64, 12, 999, 42].iter().enumerate() {
            let page = pattern_page(0x30 + i as u8);
            zswap.store(*off, &page).expect("store");
        }
        // Explicitly bind physical backing slots to exercise coalescing & splitting.
        assert_eq!(zswap.bind_backing_slot(500, 10), Ok(None));
        assert_eq!(zswap.bind_backing_slot(12, 11), Ok(None));
        assert_eq!(zswap.bind_backing_slot(999, 12), Ok(None));
        assert_eq!(zswap.bind_backing_slot(42, 30), Ok(None));
        assert_eq!(zswap.lookup_by_backing(11), Some(12));
        // Duplicate physical backing slot rejected.
        assert_eq!(
            zswap.bind_backing_slot(42, 11),
            Err(ZswapError::SlotAlreadyMapped)
        );

        // Plan writeback with max_bio_pages = 2:
        // Backing slots [10, 11, 12] split into [10..12] (2 pages) + [12..13] (1 page),
        // plus [30..31] (1 page) => 3 BIOs total.
        let batch = zswap.plan_writeback(4, 2).expect("plan writeback");
        assert_eq!(batch.total_pages, 4);
        assert_eq!(batch.entries, vec![500, 12, 999, 42]);
        assert_eq!(batch.bios.len(), 3);
        assert_eq!(batch.bios[0].start_backing_slot, 10);
        assert_eq!(batch.bios[0].page_count, 2);
        assert_eq!(batch.bios[0].logical_offsets, vec![500, 12]);
        assert_eq!(batch.bios[1].start_backing_slot, 12);
        assert_eq!(batch.bios[1].page_count, 1);
        assert_eq!(batch.bios[1].logical_offsets, vec![999]);
        assert_eq!(batch.bios[2].start_backing_slot, 30);
        assert_eq!(batch.bios[2].page_count, 1);
        assert_eq!(batch.bios[2].logical_offsets, vec![42]);

        // Loads succeed immediately through `&self` while writeback is pinned!
        let mut out = vec![0u8; PAGE_SIZE];
        assert_eq!(zswap.load(500, &mut out), Ok(PAGE_SIZE));
        assert_eq!(out, pattern_page(0x30));
        assert_eq!(zswap.stats().load.loads_during_writeback, 1);

        // Free and overwrite reject while pinned.
        assert_eq!(zswap.free(500), Err(ZswapError::WritebackInProgress));
        assert_eq!(
            zswap.store(500, &pattern_page(0x99)),
            Err(ZswapError::WritebackInProgress)
        );
        let skip_report = zswap.free_batch(&[500, 12345]);
        assert_eq!(skip_report.pinned_skipped, 1);
        assert_eq!(skip_report.missing_entries, 1);

        // Completing writeback with eviction releases all entries & slab pages.
        let done = zswap.complete_writeback(&batch, true);
        assert_eq!(done.freed_entries, 4);
        assert_eq!(done.reclaimed_pages, zswap.stats().slab.peak_pages);
        assert_eq!(zswap.stats().mapped_entries, 0);
        assert_eq!(zswap.stats().slab.allocated_pages, 0);
        assert!(zswap.check_invariants());
    }

    #[test]
    fn batched_free_and_compaction_preserve_data() {
        let mut zswap = ZswapPool::with_rle(ZswapConfig {
            max_pages: 8,
            max_bytes: 8 * PAGE_SIZE,
            reject_incompressible: false,
        });

        for i in 0u64..16 {
            zswap.store(i, &pattern_page(i as u8)).expect("store");
        }
        // Free even offsets in batch, leaving sparse odd offsets.
        let evens: Vec<u64> = (0..16).step_by(2).collect();
        let report = zswap.free_batch(&evens);
        assert_eq!(report.freed_entries, 8);
        assert!(zswap.check_invariants());

        let compact = zswap.compact();
        let _ = compact.reclaimed_pages;
        assert!(zswap.check_invariants());

        // All odd offsets still decode verbatim after handle relocation.
        let mut out = vec![0u8; PAGE_SIZE];
        for i in (1u64..16).step_by(2) {
            assert_eq!(zswap.load(i, &mut out), Ok(PAGE_SIZE));
            assert_eq!(out, pattern_page(i as u8));
        }
    }
}
