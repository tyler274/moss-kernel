//! Host-only stress, property-based model, and large-folio integration tests
//! for `libkernel-zswap`.
//!
//! Gated out of `no_std` targets and Miri so CI keeps Miri Tree Borrows checks
//! fast while exercising full randomized models, multi-threaded load/store
//! concurrency, and 2 MiB (order-9) THP folio round-trips on Linux hosts.

#![cfg(all(not(target_os = "none"), not(miri)))]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use libkernel_zswap::{
    Compressor, PAGE_SIZE, RleCompressor, SwapOffset, WritebackBatch, ZswapConfig, ZswapError,
    ZswapPool, detect_same_filled, folio_byte_len, folio_page_count,
};
use proptest::prelude::*;

const MAX_MODEL_OFFSET: SwapOffset = 48;

fn zero_page() -> Vec<u8> {
    vec![0u8; PAGE_SIZE]
}

fn same_filled_word_page(word: u64) -> Vec<u8> {
    let mut page = vec![0u8; PAGE_SIZE];
    let bytes = word.to_le_bytes();
    for chunk in page.as_chunks_mut::<8>().0 {
        chunk.copy_from_slice(&bytes);
    }
    page
}

/// Deterministic compressible page that is never constant across all 8-byte words.
fn compressible_page(seed: u8, stride: u8) -> Vec<u8> {
    let run = usize::from(stride % 4) * 8 + 16; // 16, 24, 32, or 40 bytes per run
    let modulo = (stride % 5) + 3; // 3..=7 distinct block values
    let mut page = vec![0u8; PAGE_SIZE];
    for (i, byte) in page.iter_mut().enumerate() {
        *byte = seed.wrapping_add(((i / run) % usize::from(modulo)) as u8);
    }
    debug_assert!(
        detect_same_filled(&page).is_none(),
        "compressible test page must not collapse to same_filled"
    );
    page
}

/// Deterministic high-entropy page that RLE cannot shrink.
fn incompressible_page(seed: u64) -> Vec<u8> {
    let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
    if x == 0 {
        x = 0xD1B5_4A32_D192_ED03;
    }
    let mut page = vec![0u8; PAGE_SIZE];
    for chunk in page.as_chunks_mut::<8>().0 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        chunk.copy_from_slice(&x.to_le_bytes());
    }
    debug_assert!(
        detect_same_filled(&page).is_none(),
        "incompressible test page must not collapse to same_filled"
    );
    page
}

fn assert_pool_conservation<C: Compressor>(
    pool: &ZswapPool<C>,
    oracle: &BTreeMap<SwapOffset, Vec<u8>>,
    cfg: ZswapConfig,
) {
    assert!(pool.check_invariants(), "pool internal invariants violated");

    let stats = pool.stats();
    let oracle_same = oracle
        .values()
        .filter(|page| detect_same_filled(page).is_some())
        .count();
    let oracle_comp = oracle.len() - oracle_same;

    assert_eq!(stats.mapped_entries, oracle.len());
    assert_eq!(stats.same_filled_entries, oracle_same);
    assert_eq!(stats.compressed_entries, oracle_comp);
    assert_eq!(
        stats.same_filled_entries + stats.compressed_entries,
        stats.mapped_entries
    );
    assert_eq!(stats.slab.live_objects, stats.compressed_entries);
    assert!(stats.slab.allocated_pages <= cfg.max_pages);
    assert!(stats.slab.allocated_bytes <= cfg.max_bytes);
    assert_eq!(
        stats.slab.allocated_bytes,
        stats.slab.allocated_pages * stats.slab.zspage_bytes
    );
    assert_eq!(
        stats.slab.internal_fragmentation_bytes,
        stats
            .slab
            .allocated_bytes
            .saturating_sub(stats.slab.live_payload_bytes)
    );
    assert_eq!(
        stats.slab.slab_slack_bytes,
        stats
            .slab
            .live_slot_bytes
            .saturating_sub(stats.slab.live_payload_bytes)
    );

    assert_eq!(
        stats.store.stores_total,
        stats.store.stores_same_filled + stats.store.stores_compressed + stats.store.stores_raw
    );
    assert_eq!(
        stats.store.stores_total,
        stats.mapped_entries as u64 + stats.store.frees_total + stats.store.stores_replaced
    );
    assert_eq!(
        stats.load.loads_total,
        stats.load.loads_hit_same_filled
            + stats.load.loads_hit_compressed
            + stats.load.loads_hit_raw
            + stats.load.loads_miss
            + stats.load.load_errors
    );
}

#[derive(Debug, Clone)]
enum ModelOp {
    StoreCompressible {
        offset: SwapOffset,
        seed: u8,
        stride: u8,
    },
    StoreIncompressible {
        offset: SwapOffset,
        seed: u64,
    },
    StoreSameFilled {
        offset: SwapOffset,
        word: u64,
    },
    Load {
        offset: SwapOffset,
    },
    Free {
        offset: SwapOffset,
    },
    BatchFree {
        offsets: Vec<SwapOffset>,
    },
    Compact,
    PlanAndCompleteWriteback {
        max_pages: usize,
        max_bio_pages: usize,
        compact_while_pinned: bool,
        evict: bool,
    },
}

fn arb_model_op() -> impl Strategy<Value = ModelOp> {
    prop_oneof![
        3 => (0..MAX_MODEL_OFFSET, any::<u8>(), any::<u8>()).prop_map(|(offset, seed, stride)| {
            ModelOp::StoreCompressible {
                offset,
                seed,
                stride,
            }
        }),
        2 => (0..MAX_MODEL_OFFSET, any::<u64>()).prop_map(|(offset, seed)| {
            ModelOp::StoreIncompressible { offset, seed }
        }),
        2 => (
            0..MAX_MODEL_OFFSET,
            prop_oneof![Just(0u64), Just(u64::MAX), any::<u64>()],
        )
            .prop_map(|(offset, word)| ModelOp::StoreSameFilled { offset, word }),
        3 => (0..MAX_MODEL_OFFSET).prop_map(|offset| ModelOp::Load { offset }),
        2 => (0..MAX_MODEL_OFFSET).prop_map(|offset| ModelOp::Free { offset }),
        2 => prop::collection::vec(0..MAX_MODEL_OFFSET, 0..10)
            .prop_map(|offsets| ModelOp::BatchFree { offsets }),
        1 => Just(ModelOp::Compact),
        2 => (1usize..=8, 1usize..=4, any::<bool>(), any::<bool>()).prop_map(
            |(max_pages, max_bio_pages, compact_while_pinned, evict)| {
                ModelOp::PlanAndCompleteWriteback {
                    max_pages,
                    max_bio_pages,
                    compact_while_pinned,
                    evict,
                }
            }
        ),
    ]
}

fn run_store_against_oracle(
    pool: &mut ZswapPool<RleCompressor>,
    oracle: &mut BTreeMap<SwapOffset, Vec<u8>>,
    freed_offsets: &mut BTreeSet<SwapOffset>,
    offset: SwapOffset,
    page: Vec<u8>,
    is_same_filled: bool,
) {
    let oom_before = pool.stats().store.stores_rejected_oom;
    let res = pool.store(offset, &page);
    match res {
        Ok(()) => {
            oracle.insert(offset, page);
            freed_offsets.remove(&offset);
        }
        Err(ZswapError::OutOfMemory) => {
            assert!(
                !is_same_filled,
                "same_filled store must never fail with OutOfMemory"
            );
            assert_eq!(pool.stats().store.stores_rejected_oom, oom_before + 1);
        }
        Err(other) => panic!("unexpected store error at offset {offset}: {other:?}"),
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn stateful_reference_model_conserves_data_and_accounting(
        max_pages in 2usize..=10,
        ops in prop::collection::vec(arb_model_op(), 1..96),
    ) {
        let cfg = ZswapConfig {
            max_pages,
            max_bytes: max_pages * PAGE_SIZE,
            reject_incompressible: false,
        };
        let mut pool = ZswapPool::with_rle(cfg);
        let mut oracle: BTreeMap<SwapOffset, Vec<u8>> = BTreeMap::new();
        let mut freed_offsets: BTreeSet<SwapOffset> = BTreeSet::new();
        let mut read_buf = vec![0u8; PAGE_SIZE];

        for op in ops {
            match op {
                ModelOp::StoreCompressible { offset, seed, stride } => {
                    let page = compressible_page(seed, stride);
                    run_store_against_oracle(
                        &mut pool,
                        &mut oracle,
                        &mut freed_offsets,
                        offset,
                        page,
                        false,
                    );
                }
                ModelOp::StoreIncompressible { offset, seed } => {
                    let page = incompressible_page(seed);
                    run_store_against_oracle(
                        &mut pool,
                        &mut oracle,
                        &mut freed_offsets,
                        offset,
                        page,
                        false,
                    );
                }
                ModelOp::StoreSameFilled { offset, word } => {
                    let page = same_filled_word_page(word);
                    run_store_against_oracle(
                        &mut pool,
                        &mut oracle,
                        &mut freed_offsets,
                        offset,
                        page,
                        true,
                    );
                }
                ModelOp::Load { offset } => {
                    read_buf.fill(0xA5);
                    match oracle.get(&offset) {
                        Some(expected) => {
                            assert_eq!(pool.load(offset, &mut read_buf), Ok(PAGE_SIZE));
                            assert_eq!(&read_buf[..], expected.as_slice());
                        }
                        None => {
                            assert_eq!(
                                pool.load(offset, &mut read_buf),
                                Err(ZswapError::SlotNotFound)
                            );
                        }
                    }
                }
                ModelOp::Free { offset } => {
                    match oracle.remove(&offset) {
                        Some(_) => {
                            assert_eq!(pool.free(offset), Ok(()));
                            freed_offsets.insert(offset);
                            // Freed offset must immediately reject repeat free and load.
                            assert_eq!(pool.free(offset), Err(ZswapError::SlotNotFound));
                            assert_eq!(
                                pool.load(offset, &mut read_buf),
                                Err(ZswapError::SlotNotFound)
                            );
                        }
                        None => {
                            assert_eq!(pool.free(offset), Err(ZswapError::SlotNotFound));
                        }
                    }
                }
                ModelOp::BatchFree { offsets } => {
                    let mut expected_freed = 0usize;
                    let mut expected_same = 0usize;
                    let mut expected_comp = 0usize;
                    let mut expected_missing = 0usize;
                    for &off in &offsets {
                        match oracle.remove(&off) {
                            Some(page) => {
                                expected_freed += 1;
                                if detect_same_filled(&page).is_some() {
                                    expected_same += 1;
                                } else {
                                    expected_comp += 1;
                                }
                                freed_offsets.insert(off);
                            }
                            None => expected_missing += 1,
                        }
                    }
                    let report = pool.free_batch(&offsets);
                    assert_eq!(report.freed_entries, expected_freed);
                    assert_eq!(report.freed_same_filled, expected_same);
                    assert_eq!(report.freed_compressed, expected_comp);
                    assert_eq!(report.missing_entries, expected_missing);
                    assert_eq!(report.pinned_skipped, 0);
                }
                ModelOp::Compact => {
                    let _ = pool.compact();
                    for (&off, expected) in &oracle {
                        read_buf.fill(0x5A);
                        assert_eq!(pool.load(off, &mut read_buf), Ok(PAGE_SIZE));
                        assert_eq!(&read_buf[..], expected.as_slice());
                    }
                }
                ModelOp::PlanAndCompleteWriteback {
                    max_pages: wb_pages,
                    max_bio_pages,
                    compact_while_pinned,
                    evict,
                } => {
                    let expected_wb_pages = oracle.len().min(wb_pages);
                    let batch = pool
                        .plan_writeback(wb_pages, max_bio_pages)
                        .expect("valid writeback parameters");
                    assert_eq!(batch.total_pages, expected_wb_pages);
                    assert_eq!(batch.entries.len(), expected_wb_pages);
                    for bio in &batch.bios {
                        assert!(bio.page_count >= 1 && bio.page_count <= max_bio_pages);
                        assert_eq!(bio.logical_offsets.len(), bio.page_count);
                    }

                    // Every pinned entry must remain readable and reject free/overwrite.
                    let wb_loads_before = pool.stats().load.loads_during_writeback;
                    for &off in &batch.entries {
                        let expected = oracle.get(&off).expect("pinned entry exists in oracle");
                        read_buf.fill(0xCC);
                        assert_eq!(pool.load(off, &mut read_buf), Ok(PAGE_SIZE));
                        assert_eq!(&read_buf[..], expected.as_slice());
                        assert_eq!(pool.free(off), Err(ZswapError::WritebackInProgress));
                        assert_eq!(
                            pool.store(off, expected),
                            Err(ZswapError::WritebackInProgress)
                        );
                    }
                    assert_eq!(
                        pool.stats().load.loads_during_writeback,
                        wb_loads_before + batch.entries.len() as u64
                    );

                    if compact_while_pinned {
                        let _ = pool.compact();
                        for &off in &batch.entries {
                            let expected = oracle.get(&off).expect("pinned entry still in oracle");
                            assert_eq!(pool.load(off, &mut read_buf), Ok(PAGE_SIZE));
                            assert_eq!(&read_buf[..], expected.as_slice());
                        }
                    }

                    let report = pool.complete_writeback(&batch, evict);
                    if evict {
                        assert_eq!(report.freed_entries, batch.entries.len());
                        assert_eq!(report.pinned_skipped, 0);
                        for &off in &batch.entries {
                            assert!(oracle.remove(&off).is_some());
                            freed_offsets.insert(off);
                            assert_eq!(
                                pool.load(off, &mut read_buf),
                                Err(ZswapError::SlotNotFound)
                            );
                        }
                    } else {
                        assert_eq!(report.freed_entries, 0);
                        // Unpinned entries can be read and overwritten again.
                        for &off in &batch.entries {
                            let expected = oracle.get(&off).expect("non-evicted entry remains");
                            assert_eq!(pool.load(off, &mut read_buf), Ok(PAGE_SIZE));
                            assert_eq!(&read_buf[..], expected.as_slice());
                        }
                    }
                }
            }

            assert_pool_conservation(&pool, &oracle, cfg);
        }

        // Verify all currently freed offsets remain rejected.
        for &off in &freed_offsets {
            assert_eq!(pool.load(off, &mut read_buf), Err(ZswapError::SlotNotFound));
            assert_eq!(pool.free(off), Err(ZswapError::SlotNotFound));
        }

        // Drain all remaining entries and verify exact zero-leak state.
        let remaining: Vec<SwapOffset> = oracle.keys().copied().collect();
        let drain_report = pool.free_batch(&remaining);
        assert_eq!(drain_report.freed_entries, remaining.len());
        oracle.clear();

        assert_pool_conservation(&pool, &oracle, cfg);
        let final_stats = pool.stats();
        assert_eq!(final_stats.mapped_entries, 0);
        assert_eq!(final_stats.same_filled_entries, 0);
        assert_eq!(final_stats.compressed_entries, 0);
        assert_eq!(final_stats.active_folios, 0);
        assert_eq!(final_stats.slab.allocated_pages, 0);
        assert_eq!(final_stats.slab.allocated_bytes, 0);
        assert_eq!(final_stats.slab.live_objects, 0);
        assert_eq!(final_stats.slab.live_payload_bytes, 0);
        assert_eq!(final_stats.slab.live_slot_bytes, 0);
    }
}

/// Test-only compressor that wraps [`RleCompressor`] and injects a configurable
/// sleep on `compress` while keeping `decompress` fast and lock-free.
struct SlowStoreCompressor {
    delay_enabled: Arc<AtomicBool>,
    delay: Duration,
    slow_compress_calls: Arc<AtomicU64>,
}

impl Compressor for SlowStoreCompressor {
    fn name(&self) -> &'static str {
        "rle-slow-store"
    }

    fn compress(&self, src: &[u8], dst: &mut [u8]) -> Result<usize, ZswapError> {
        if self.delay_enabled.load(Ordering::Relaxed) {
            thread::sleep(self.delay);
            self.slow_compress_calls.fetch_add(1, Ordering::Relaxed);
        }
        RleCompressor.compress(src, dst)
    }

    fn decompress(&self, src: &[u8], dst: &mut [u8]) -> Result<usize, ZswapError> {
        RleCompressor.decompress(src, dst)
    }
}

fn percentile_us(sorted_us: &[u64], pct: usize) -> u64 {
    if sorted_us.is_empty() {
        return 0;
    }
    let idx = ((sorted_us.len() - 1) * pct) / 100;
    sorted_us[idx]
}

#[test]
fn concurrent_loads_do_not_block_behind_slow_stores_and_writeback() {
    const ACTIVE_ENTRIES: usize = 48;
    const PINNED_ENTRIES: usize = 24;
    const READER_THREADS: usize = 4;
    const STORE_THREADS: usize = 2;
    const STORES_PER_THREAD: usize = 8;
    const INJECTED_STORE_DELAY: Duration = Duration::from_millis(25);

    let delay_enabled = Arc::new(AtomicBool::new(false));
    let slow_compress_calls = Arc::new(AtomicU64::new(0));

    let make_codec = || SlowStoreCompressor {
        delay_enabled: Arc::clone(&delay_enabled),
        delay: INJECTED_STORE_DELAY,
        slow_compress_calls: Arc::clone(&slow_compress_calls),
    };

    let mut active_pool = ZswapPool::new(
        ZswapConfig {
            max_pages: 64,
            max_bytes: 64 * PAGE_SIZE,
            reject_incompressible: false,
        },
        make_codec(),
    );

    let mut expected_pages: Vec<Vec<u8>> = Vec::with_capacity(ACTIVE_ENTRIES);
    for i in 0..ACTIVE_ENTRIES {
        let page = match i % 4 {
            0 => zero_page(),
            1 => same_filled_word_page(0xDEAD_BEEF_0000_0000u64 + i as u64),
            2 => compressible_page(i as u8, (i % 7) as u8),
            _ => incompressible_page(0x1000 + i as u64),
        };
        active_pool
            .store(i as SwapOffset, &page)
            .expect("seed active pool");
        expected_pages.push(page);
    }

    // Pin the oldest half for writeback before sharing `&ZswapPool` across readers.
    let active_wb: WritebackBatch = active_pool
        .plan_writeback(PINNED_ENTRIES, 4)
        .expect("pin writeback batch");
    let pinned_set: BTreeSet<SwapOffset> = active_wb.entries.iter().copied().collect();
    assert_eq!(pinned_set.len(), PINNED_ENTRIES);

    // Enable the injected compression delay for all background store workers.
    delay_enabled.store(true, Ordering::Release);

    let shared_pool = Arc::new(active_pool);
    let expected_pages = Arc::new(expected_pages);
    let pinned_set = Arc::new(pinned_set);
    let stop_readers = Arc::new(AtomicBool::new(false));

    let mut reader_handles = Vec::with_capacity(READER_THREADS);
    for tid in 0..READER_THREADS {
        let pool = Arc::clone(&shared_pool);
        let expected = Arc::clone(&expected_pages);
        let pinned = Arc::clone(&pinned_set);
        let stop = Arc::clone(&stop_readers);

        reader_handles.push(thread::spawn(move || {
            let mut out = vec![0u8; PAGE_SIZE];
            let mut latencies_us = Vec::with_capacity(4096);
            let mut loads = 0u64;
            let mut pinned_loads = 0u64;
            let mut idx = tid;

            while !stop.load(Ordering::Relaxed) || loads < 256 {
                let off = (idx % ACTIVE_ENTRIES) as SwapOffset;
                idx = idx.wrapping_add(3);
                if pinned.contains(&off) {
                    pinned_loads += 1;
                }
                let start = Instant::now();
                let n = pool
                    .load(off, &mut out)
                    .expect("concurrent load must succeed");
                let elapsed_us = start.elapsed().as_micros() as u64;
                assert_eq!(n, PAGE_SIZE);
                assert_eq!(out, expected[off as usize]);
                latencies_us.push(elapsed_us);
                loads += 1;
            }
            (latencies_us, loads, pinned_loads)
        }));
    }

    // Hold the active writeback batch in a separate thread sleeping through I/O.
    let wb_io_handle = thread::spawn(move || {
        let io_start = Instant::now();
        let sleep_total = INJECTED_STORE_DELAY * (STORES_PER_THREAD as u32);
        thread::sleep(sleep_total);
        (active_wb, io_start.elapsed())
    });

    // Background store/writeback workers suffer the full injected store delay.
    let mut store_handles = Vec::with_capacity(STORE_THREADS);
    for sid in 0..STORE_THREADS {
        let codec = make_codec();
        store_handles.push(thread::spawn(move || {
            let mut store_pool = ZswapPool::new(
                ZswapConfig {
                    max_pages: 32,
                    max_bytes: 32 * PAGE_SIZE,
                    reject_incompressible: false,
                },
                codec,
            );
            let mut store_durations_us = Vec::with_capacity(STORES_PER_THREAD);
            let worker_start = Instant::now();
            for j in 0..STORES_PER_THREAD {
                let page = compressible_page((sid * 31 + j) as u8, (j % 5) as u8);
                let t0 = Instant::now();
                store_pool
                    .store(j as SwapOffset, &page)
                    .expect("background slow store");
                store_durations_us.push(t0.elapsed().as_micros() as u64);
                if (j + 1) % 4 == 0 {
                    let wb = store_pool
                        .plan_writeback(4, 2)
                        .expect("background plan_writeback");
                    assert_eq!(wb.total_pages, 4);
                    let done = store_pool.complete_writeback(&wb, true);
                    assert_eq!(done.freed_entries, 4);
                }
            }
            assert!(store_pool.check_invariants());
            (store_durations_us, worker_start.elapsed())
        }));
    }

    let mut all_store_us = Vec::new();
    let mut max_store_worker_ms = 0u128;
    for handle in store_handles {
        let (durations, total) = handle.join().expect("store worker panicked");
        all_store_us.extend(durations);
        max_store_worker_ms = max_store_worker_ms.max(total.as_millis());
    }

    let (returned_wb, wb_io_elapsed) = wb_io_handle.join().expect("writeback io thread panicked");

    // Signal readers to wind down now that slow stores and writeback I/O completed.
    stop_readers.store(true, Ordering::Release);

    let mut all_reader_us = Vec::new();
    let mut total_reader_loads = 0u64;
    let mut total_pinned_loads = 0u64;
    for handle in reader_handles {
        let (latencies, loads, pinned) = handle.join().expect("reader thread panicked");
        all_reader_us.extend(latencies);
        total_reader_loads += loads;
        total_pinned_loads += pinned;
    }

    all_reader_us.sort_unstable();
    all_store_us.sort_unstable();

    let reader_p50_us = percentile_us(&all_reader_us, 50);
    let reader_p99_us = percentile_us(&all_reader_us, 99);
    let reader_max_us = *all_reader_us.last().unwrap_or(&0);
    let store_p50_us = percentile_us(&all_store_us, 50);
    let store_max_us = *all_store_us.last().unwrap_or(&0);
    let slow_calls = slow_compress_calls.load(Ordering::Relaxed);

    println!(
        "AC2 latency report: loads={total_reader_loads} (pinned={total_pinned_loads}) \
         reader_p50={reader_p50_us}us reader_p99={reader_p99_us}us reader_max={reader_max_us}us | \
         slow_compress_calls={slow_calls} store_p50={store_p50_us}us store_max={store_max_us}us \
         store_worker_total={max_store_worker_ms}ms wb_io_window={}ms",
        wb_io_elapsed.as_millis()
    );

    assert_eq!(slow_calls, (STORE_THREADS * STORES_PER_THREAD) as u64);
    assert!(
        store_p50_us >= (INJECTED_STORE_DELAY.as_micros() as u64) * 9 / 10,
        "expected slow stores to take ~{}us, got p50={store_p50_us}us",
        INJECTED_STORE_DELAY.as_micros()
    );
    assert!(
        reader_p99_us < (INJECTED_STORE_DELAY.as_micros() as u64) / 2,
        "reader p99 ({reader_p99_us}us) must stay far below injected store delay ({}us)",
        INJECTED_STORE_DELAY.as_micros()
    );
    assert!(total_reader_loads >= (READER_THREADS * 256) as u64);
    assert!(total_pinned_loads > 0);

    // Verify exact atomic load accounting across all concurrent readers.
    let mut final_pool = Arc::try_unwrap(shared_pool)
        .ok()
        .expect("all reader Arc references dropped");
    let stats = final_pool.stats();
    assert_eq!(stats.load.loads_total, total_reader_loads);
    assert_eq!(stats.load.loads_during_writeback, total_pinned_loads);
    assert_eq!(stats.load.loads_miss, 0);
    assert_eq!(stats.load.load_errors, 0);
    assert_eq!(
        stats.load.loads_hit_same_filled
            + stats.load.loads_hit_compressed
            + stats.load.loads_hit_raw,
        total_reader_loads
    );
    assert_eq!(
        stats.load.bytes_loaded,
        total_reader_loads * PAGE_SIZE as u64
    );

    let done = final_pool.complete_writeback(&returned_wb, true);
    assert_eq!(done.freed_entries, PINNED_ENTRIES);
    assert_eq!(
        final_pool.stats().mapped_entries,
        ACTIVE_ENTRIES - PINNED_ENTRIES
    );
    assert!(final_pool.check_invariants());
}

fn build_mixed_folio(order: u8, variant_offset: usize) -> (Vec<u8>, usize, usize) {
    let pages = folio_page_count(order).expect("supported folio order");
    let bytes = folio_byte_len(order).expect("supported folio byte len");
    let mut data = vec![0u8; bytes];
    let mut same_filled = 0usize;
    let mut compressed = 0usize;

    for i in 0..pages {
        let start = i * PAGE_SIZE;
        let page = match (i + variant_offset) % 4 {
            0 => {
                same_filled += 1;
                zero_page()
            }
            1 => {
                same_filled += 1;
                same_filled_word_page(
                    0xCAFE_BABE_0000_0000u64 ^ (u64::from(order) << 16) ^ i as u64,
                )
            }
            2 => {
                compressed += 1;
                compressible_page(order.wrapping_mul(17).wrapping_add(i as u8), i as u8)
            }
            _ => {
                compressed += 1;
                incompressible_page((u64::from(order) << 32) | i as u64)
            }
        };
        data[start..start + PAGE_SIZE].copy_from_slice(&page);
    }

    (data, same_filled, compressed)
}

#[test]
fn large_folio_order_matrix_roundtrip_compaction_and_oom_rollback() {
    const ORDERS: [u8; 5] = [0, 2, 3, 4, 9];

    for order in ORDERS {
        let pages = folio_page_count(order).expect("valid order");
        let bytes = folio_byte_len(order).expect("valid byte len");

        // Order 0 has a single page: cover every page class independently.
        let variants = if order == 0 { 4 } else { 1 };
        for variant in 0..variants {
            let max_pages = pages + 8;
            let mut pool = ZswapPool::with_rle(ZswapConfig {
                max_pages,
                max_bytes: max_pages * PAGE_SIZE,
                reject_incompressible: false,
            });

            // Seed sparse decoy entries so compaction has work to relocate.
            let decoy_offsets: Vec<SwapOffset> = (0..6u64).map(|i| 10_000 + i).collect();
            for (i, &off) in decoy_offsets.iter().enumerate() {
                pool.store(off, &compressible_page(0x70 + i as u8, 0))
                    .expect("store decoy");
            }
            let free_decoys = [decoy_offsets[0], decoy_offsets[2], decoy_offsets[4]];
            let _ = pool.free_batch(&free_decoys);

            let (folio_data, expected_same, expected_comp) = build_mixed_folio(order, variant);
            let head: SwapOffset = 20_000 + u64::from(order) * 1024;
            let desc = pool
                .store_folio(head, order, &folio_data)
                .expect("store folio");
            assert_eq!(desc.order, order);
            assert_eq!(desc.total_pages, pages);
            assert_eq!(desc.live_pages, pages);
            assert_eq!(pool.stats().active_folios, 1);
            assert_eq!(pool.stats().same_filled_entries, expected_same);
            assert_eq!(pool.stats().compressed_entries, expected_comp + 3);
            assert!(pool.check_invariants());

            // Full bit-exact folio readback.
            let mut loaded = vec![0xEEu8; bytes];
            assert_eq!(pool.load_folio(desc.id, &mut loaded), Ok(bytes));
            assert_eq!(loaded, folio_data);

            // Partial reads on first, middle, and last subpages.
            let mut sample_indices = vec![0usize, pages / 2, pages - 1];
            sample_indices.dedup();
            let mut page_buf = vec![0x33u8; PAGE_SIZE];
            for idx in sample_indices.iter().copied() {
                let start = idx * PAGE_SIZE;
                assert_eq!(pool.load(head + idx as u64, &mut page_buf), Ok(PAGE_SIZE));
                assert_eq!(&page_buf[..], &folio_data[start..start + PAGE_SIZE]);
            }

            // Compact sparse slab pages and re-verify full and partial readback.
            let _ = pool.compact();
            assert!(pool.check_invariants());
            loaded.fill(0x11);
            assert_eq!(pool.load_folio(desc.id, &mut loaded), Ok(bytes));
            assert_eq!(loaded, folio_data);
            for idx in sample_indices {
                let start = idx * PAGE_SIZE;
                assert_eq!(pool.load(head + idx as u64, &mut page_buf), Ok(PAGE_SIZE));
                assert_eq!(&page_buf[..], &folio_data[start..start + PAGE_SIZE]);
            }

            // Free folio and verify exact per-kind counters and clean decoys.
            let folio_report = pool.free_folio(desc.id).expect("free folio");
            assert_eq!(folio_report.freed_entries, pages);
            assert_eq!(folio_report.freed_same_filled, expected_same);
            assert_eq!(folio_report.freed_compressed, expected_comp);
            assert_eq!(pool.stats().active_folios, 0);
            assert_eq!(pool.stats().mapped_entries, 3);
            assert!(pool.check_invariants());

            let decoy_report =
                pool.free_batch(&[decoy_offsets[1], decoy_offsets[3], decoy_offsets[5]]);
            assert_eq!(decoy_report.freed_entries, 3);

            let stats = pool.stats();
            assert_eq!(stats.mapped_entries, 0);
            assert_eq!(stats.same_filled_entries, 0);
            assert_eq!(stats.compressed_entries, 0);
            assert_eq!(stats.active_folios, 0);
            assert_eq!(stats.slab.allocated_pages, 0);
            assert_eq!(stats.slab.allocated_bytes, 0);
            assert_eq!(stats.slab.live_objects, 0);
            assert_eq!(stats.slab.live_payload_bytes, 0);
            assert_eq!(stats.slab.live_slot_bytes, 0);
            assert!(pool.check_invariants());
        }
    }

    // OOM rollback mid-store for every multi-page order (and order-0 incompressible).
    for order in ORDERS {
        let pages = folio_page_count(order).expect("valid order");
        let quota_pages = if order == 0 {
            1
        } else if order == 9 {
            // Order-9 has 128 incompressible 4 KiB pages; allow partial progress then OOM.
            32
        } else {
            // Orders 2, 3, 4 have 1, 2, 4 incompressible pages; keep quota strictly smaller
            // than the total slab pages required for the mixed folio.
            1
        };

        let mut pool = ZswapPool::with_rle(ZswapConfig {
            max_pages: quota_pages,
            max_bytes: quota_pages * PAGE_SIZE,
            reject_incompressible: false,
        });

        // Pre-fill one incompressible sentinel page so order-0 (quota=1) and multi-page
        // orders must leave existing mappings intact on rollback.
        let sentinel_off: SwapOffset = 99_999;
        let sentinel_page = incompressible_page(0xDEAD_1234);
        pool.store(sentinel_off, &sentinel_page)
            .expect("store sentinel");
        let pre_stats = pool.stats();

        let (folio_data, _, _) = if order == 0 {
            build_mixed_folio(0, 3) // incompressible
        } else {
            build_mixed_folio(order, 0)
        };
        let head: SwapOffset = 50_000 + u64::from(order) * 1024;
        assert_eq!(
            pool.store_folio(head, order, &folio_data),
            Err(ZswapError::OutOfMemory),
            "expected mid-store OOM for order {order} (pages={pages}, quota={quota_pages})"
        );

        let post_stats = pool.stats();
        assert_eq!(post_stats.mapped_entries, pre_stats.mapped_entries);
        assert_eq!(
            post_stats.same_filled_entries,
            pre_stats.same_filled_entries
        );
        assert_eq!(post_stats.compressed_entries, pre_stats.compressed_entries);
        assert_eq!(post_stats.active_folios, pre_stats.active_folios);
        assert_eq!(
            post_stats.slab.allocated_pages,
            pre_stats.slab.allocated_pages
        );
        assert_eq!(
            post_stats.slab.allocated_bytes,
            pre_stats.slab.allocated_bytes
        );
        assert_eq!(post_stats.slab.live_objects, pre_stats.slab.live_objects);
        assert_eq!(
            post_stats.slab.live_payload_bytes,
            pre_stats.slab.live_payload_bytes
        );
        assert_eq!(
            post_stats.slab.live_slot_bytes,
            pre_stats.slab.live_slot_bytes
        );
        assert_eq!(
            post_stats.store.stores_rejected_oom,
            pre_stats.store.stores_rejected_oom + 1
        );
        assert!(pool.check_invariants());

        // No dangling swap slots from the failed folio.
        let mut page_buf = vec![0u8; PAGE_SIZE];
        for i in 0..pages {
            assert_eq!(
                pool.load(head + i as u64, &mut page_buf),
                Err(ZswapError::SlotNotFound)
            );
        }

        // Sentinel page remains bit-exact after rollback.
        assert_eq!(pool.load(sentinel_off, &mut page_buf), Ok(PAGE_SIZE));
        assert_eq!(page_buf, sentinel_page);
    }
}
