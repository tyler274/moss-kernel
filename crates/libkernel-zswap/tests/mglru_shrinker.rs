use libkernel_zswap::{
    AcceptThresholdConfig, AcceptThresholdHysteresis, AnyReclaimer, ClassicLruReclaimer,
    DEFAULT_ACCEPT_THRESHOLD_PERCENT, DEFAULT_HIGH_PERCENT, MAX_NR_GENS, MIN_NR_GENS,
    MglruReclaimer, PAGE_SIZE, ReclaimCandidate, ReclaimConfig, ReclaimMode, ReclaimPolicy,
    ShrinkerConfig, ZswapError, ZswapShrinker, coalesce_writeback_bios, usage_percent,
};

fn default_cfg() -> ReclaimConfig {
    ReclaimConfig {
        nr_gens: MAX_NR_GENS,
        min_ttl_ms: 500,
        scan_budget: 64,
        active_ratio_permille: 500,
    }
}

#[test]
fn reclaim_config_and_shrinker_config_validation() {
    let mut bad = default_cfg();
    bad.nr_gens = MIN_NR_GENS - 1;
    assert_eq!(
        MglruReclaimer::new(bad).err(),
        Some(ZswapError::InvalidSize)
    );

    bad = default_cfg();
    bad.nr_gens = MAX_NR_GENS + 1;
    assert_eq!(
        MglruReclaimer::new(bad).err(),
        Some(ZswapError::InvalidSize)
    );

    bad = default_cfg();
    bad.scan_budget = 0;
    assert_eq!(
        MglruReclaimer::new(bad).err(),
        Some(ZswapError::InvalidSize)
    );
    assert_eq!(
        ClassicLruReclaimer::new(bad).err(),
        Some(ZswapError::InvalidSize)
    );

    bad = default_cfg();
    bad.active_ratio_permille = 1001;
    assert_eq!(
        ClassicLruReclaimer::new(bad).err(),
        Some(ZswapError::InvalidSize)
    );

    let bad_hyst = AcceptThresholdConfig {
        high_percent: 0,
        accept_threshold_percent: 90,
    };
    assert_eq!(
        AcceptThresholdHysteresis::new(bad_hyst),
        Err(ZswapError::InvalidSize)
    );

    let inverted_hyst = AcceptThresholdConfig {
        high_percent: 80,
        accept_threshold_percent: 85,
    };
    assert_eq!(
        AcceptThresholdHysteresis::new(inverted_hyst),
        Err(ZswapError::InvalidSize)
    );

    assert_eq!(
        coalesce_writeback_bios(Vec::new(), 0),
        Err(ZswapError::InvalidSize)
    );
    assert_eq!(
        ZswapShrinker::new(ShrinkerConfig {
            max_bio_pages: 0,
            ..ShrinkerConfig::default()
        })
        .err(),
        Some(ZswapError::InvalidSize)
    );
}

#[test]
fn mglru_aging_ttl_guard_and_emergency_override() {
    let cfg = ReclaimConfig {
        nr_gens: 4,
        min_ttl_ms: 1000,
        scan_budget: 16,
        active_ratio_permille: 500,
    };
    let mut mglru = MglruReclaimer::new(cfg).expect("valid config");

    // Insert 4 cold pages and 2 hot pages at t = 100ms.
    for i in 0u64..4 {
        mglru.insert(i, 100 + i, 1024, 100).expect("insert cold");
    }
    for i in 10u64..12 {
        mglru.insert(i, 200 + i, 1024, 100).expect("insert hot");
        assert!(mglru.record_access(i, 150));
    }
    assert!(mglru.check_invariants());
    // Duplicate offset rejected cleanly.
    assert_eq!(
        mglru.insert(0, 999, 512, 160),
        Err(ZswapError::SlotAlreadyMapped)
    );

    // Aging pass promotes hot pages into a newer generation while cold pages stay behind.
    let promoted = mglru.age_generations(200);
    assert_eq!(promoted, 2);
    assert!(mglru.generation_of(10).expect("hot 10") > mglru.generation_of(0).expect("cold 0"));
    assert!(mglru.check_invariants());

    // Non-emergency eviction before min_ttl_ms refuses to evict young gen.
    let refused = mglru.evict_coldest(2, 16, 500, false);
    assert!(refused.is_empty());
    assert_eq!(mglru.stats().ttl_refusals, 1);
    assert_eq!(mglru.len(), 6);

    // Emergency eviction bypasses min_ttl_ms and evicts oldest cold entries first.
    let emerg = mglru.evict_coldest(2, 16, 500, true);
    assert_eq!(emerg.len(), 2);
    assert!(emerg.iter().all(|c| c.offset < 4));
    assert!(mglru.contains(10) && mglru.contains(11));
    assert!(mglru.check_invariants());

    // After min_ttl_ms has elapsed, non-emergency eviction reclaims remaining cold entries.
    let aged_out = mglru.evict_coldest(2, 16, 1200, false);
    assert_eq!(aged_out.len(), 2);
    assert!(aged_out.iter().all(|c| c.offset < 4));
    assert!(mglru.contains(10) && mglru.contains(11));
    assert_eq!(mglru.len(), 2);
    assert!(mglru.check_invariants());
}

#[test]
fn mglru_bounds_per_pass_scan_budget() {
    let cfg = ReclaimConfig {
        nr_gens: 4,
        min_ttl_ms: 0,
        scan_budget: 4,
        active_ratio_permille: 500,
    };
    let mut mglru = MglruReclaimer::new(cfg).expect("valid config");
    for i in 0u64..16 {
        mglru.insert(i, i, 512, 0).expect("insert");
    }

    let before_scan = mglru.stats().scanned;
    let evicted = mglru.evict_coldest(16, 4, 100, false);
    let delta_scan = mglru.stats().scanned - before_scan;

    assert!(delta_scan <= 4);
    assert!(evicted.len() <= 4);
    assert!(mglru.check_invariants());
}

#[test]
fn runtime_reclaim_mode_dispatch_works() {
    let cfg = ReclaimConfig {
        nr_gens: 4,
        min_ttl_ms: 0,
        scan_budget: 32,
        active_ratio_permille: 500,
    };
    for mode in [ReclaimMode::Mglru, ReclaimMode::ClassicLru] {
        let mut policy = AnyReclaimer::new(mode, cfg).expect("valid policy");
        assert_eq!(policy.mode(), mode);
        for i in 0u64..8 {
            policy.insert(i, i * 2, 1024, 0).expect("insert");
        }
        assert!(policy.record_access(0, 10));
        let _ = policy.age_generations(20);
        let evicted = policy.evict_coldest(3, 32, 30, false);
        assert_eq!(evicted.len(), 3);
        assert_eq!(policy.len(), 5);
        assert!(policy.check_invariants());
    }
}

#[test]
fn comparative_working_set_shift_mglru_vs_classic_lru() {
    // Keep trace fast under Miri while exercising a larger trace natively.
    let (hot_count, scan_count, hot_rounds, evict_count) = if cfg!(miri) {
        (8u64, 24u64, 3u64, 20usize)
    } else {
        (16u64, 96u64, 3u64, 80usize)
    };

    let cfg = ReclaimConfig {
        nr_gens: 4,
        min_ttl_ms: 500,
        scan_budget: (hot_count + scan_count) as usize,
        active_ratio_permille: 500,
    };

    let mut mglru = MglruReclaimer::new(cfg).expect("mglru");
    let mut classic = ClassicLruReclaimer::new(cfg).expect("classic");

    let run_trace = |policy: &mut dyn ReclaimPolicy| -> (usize, usize) {
        let mut now_ms = 0u64;

        // Phase 1: Establish hot working set A with repeated accesses.
        for h in 0..hot_count {
            policy.insert(h, h, 1024, now_ms).expect("insert hot A");
        }
        for _ in 0..hot_rounds {
            now_ms += 100;
            for h in 0..hot_count {
                assert!(policy.record_access(h, now_ms));
            }
            let _ = policy.age_generations(now_ms);
        }

        // Phase 2: Cold streaming scan touches each cold page exactly once,
        // followed by a background aging walk before reclaim.
        now_ms += 100;
        let scan_base = 1000u64;
        for s in 0..scan_count {
            let off = scan_base + s;
            policy.insert(off, off, 1024, now_ms).expect("insert scan");
            assert!(policy.record_access(off, now_ms));
        }
        let _ = policy.age_generations(now_ms);

        // Phase 3: Reclaim cold pages after min_ttl_ms has elapsed.
        now_ms += 1000;
        let evicted = policy.evict_coldest(
            evict_count,
            (hot_count + scan_count) as usize,
            now_ms,
            false,
        );
        assert!(policy.check_invariants());

        let hot_evicted = evicted.iter().filter(|c| c.offset < hot_count).count();
        let hot_retained = (0..hot_count).filter(|&h| policy.contains(h)).count();
        assert_eq!(hot_evicted + hot_retained, hot_count as usize);
        (hot_evicted, hot_retained)
    };

    let (mglru_hot_evicted, mglru_hot_retained) = run_trace(&mut mglru);
    let (classic_hot_evicted, classic_hot_retained) = run_trace(&mut classic);

    // MGLRU must preserve strictly more of the hot working set than Classic 2-list LRU.
    assert!(
        mglru_hot_evicted < classic_hot_evicted,
        "expected MGLRU hot evictions ({mglru_hot_evicted}) < Classic LRU ({classic_hot_evicted})"
    );
    assert!(
        mglru_hot_retained > classic_hot_retained,
        "expected MGLRU hot retention ({mglru_hot_retained}) > Classic LRU ({classic_hot_retained})"
    );
    assert_eq!(mglru_hot_evicted, 0);

    // Phase 4 (working-set shift): hot set A goes silent, new hot set B arrives.
    // After aging and TTL expiry, retired set A ages out while set B survives.
    let shift_base = 5000u64;
    let mut now_ms = 2000u64;
    for b in 0..hot_count {
        let off = shift_base + b;
        mglru.insert(off, off, 1024, now_ms).expect("insert hot B");
        assert!(mglru.record_access(off, now_ms));
    }
    for _ in 0..4 {
        now_ms += 400;
        for b in 0..hot_count {
            assert!(mglru.record_access(shift_base + b, now_ms));
        }
        let _ = mglru.age_generations(now_ms);
    }
    now_ms += 1000;
    let live_before = mglru.len();
    let retired = mglru.evict_coldest(live_before, live_before, now_ms, false);
    assert!(!retired.is_empty());
    assert!(retired.iter().all(|c| c.offset < shift_base));
    for b in 0..hot_count {
        assert!(mglru.contains(shift_base + b));
    }
    assert!(mglru.check_invariants());
}

#[test]
fn accept_threshold_hysteresis_prevents_oscillation_storm() {
    let mut hyst = AcceptThresholdHysteresis::new(AcceptThresholdConfig {
        high_percent: DEFAULT_HIGH_PERCENT,
        accept_threshold_percent: DEFAULT_ACCEPT_THRESHOLD_PERCENT,
    })
    .expect("valid hysteresis");
    assert!(hyst.is_accepting());
    assert_eq!(hyst.hysteresis_band(), 10);

    // Ramp to 99%: stays accepting with zero transitions.
    for pct in [0u8, 50, 90, 95, 99] {
        assert!(hyst.update_percent(pct));
    }
    assert_eq!(hyst.transition_count(), 0);

    // Hit 100%: single transition to rejecting.
    assert!(!hyst.update_percent(100));
    assert_eq!(hyst.transition_count(), 1);

    // Hovering inside 91..=99% (just below 100% cap) triggers ZERO transitions.
    let rounds = if cfg!(miri) { 8 } else { 200 };
    for i in 0..rounds {
        let hovering = 91u8 + (i % 9) as u8;
        assert!(!hyst.update_percent(hovering));
    }
    assert_eq!(hyst.transition_count(), 1);

    // Dropping to exact accept_threshold_percent (90%) resumes accepting once.
    assert!(hyst.update_percent(90));
    assert_eq!(hyst.transition_count(), 2);

    // Rebounding inside 91..=99% stays accepting with ZERO transitions.
    for i in 0..rounds {
        let hovering = 91u8 + (i % 9) as u8;
        assert!(hyst.update_percent(hovering));
    }
    assert_eq!(hyst.transition_count(), 2);
    assert!(hyst.check_invariants());

    // Overflow edge cases in usage_percent.
    assert_eq!(usage_percent(0, 0), 0);
    assert_eq!(usage_percent(1, 0), 100);
    assert_eq!(usage_percent(u64::MAX, u64::MAX), 100);
    assert_eq!(usage_percent(u64::MAX / 2, u64::MAX), 49);
}

#[test]
fn shrinker_coalesces_merged_bios_and_bounds_passes() {
    let policy_cfg = ReclaimConfig {
        nr_gens: 4,
        min_ttl_ms: 0,
        scan_budget: 32,
        active_ratio_permille: 500,
    };
    let mut policy = MglruReclaimer::new(policy_cfg).expect("policy");

    let shrinker_cfg = ShrinkerConfig {
        max_pages_per_pass: 6,
        scan_budget_per_pass: 32,
        max_bio_pages: 3,
        pool_capacity_bytes: 10 * 1024,
        accept_threshold: AcceptThresholdConfig {
            high_percent: 100,
            accept_threshold_percent: 80,
        },
    };
    let mut shrinker = ZswapShrinker::new(shrinker_cfg).expect("shrinker");

    // Insert 10 entries: contiguous runs [10..=13] (4 pages), [20..=21] (2 pages),
    // and [40..=43] (4 pages).
    let layout: &[(u64, u64)] = &[
        (0, 10),
        (1, 11),
        (2, 12),
        (3, 13),
        (4, 20),
        (5, 21),
        (6, 40),
        (7, 41),
        (8, 42),
        (9, 43),
    ];
    for &(off, slot) in layout {
        policy.insert(off, slot, 1024, 0).expect("insert");
        let _ = shrinker.record_store_bytes(1024);
    }
    assert!(!shrinker.is_accepting()); // 10 KiB / 10 KiB == 100%

    // Pass 1: bounded to max_pages_per_pass = 6 -> slots [10, 11, 12, 13, 20, 21].
    // With max_bio_pages = 3, coalesces into [10..13] (3p), [13..14] (1p), [20..22] (2p).
    let report = shrinker.run_pass(&mut policy, 100, false).expect("pass 1");
    assert_eq!(report.pages_written, 6);
    assert_eq!(report.bios_issued, 3);
    assert_eq!(report.bios_merged, 3);
    assert_eq!(report.bios[0].start_backing_slot, 10);
    assert_eq!(report.bios[0].page_count, 3);
    assert_eq!(report.bios[0].byte_len, 3 * PAGE_SIZE as u64);
    assert_eq!(report.bios[1].start_backing_slot, 13);
    assert_eq!(report.bios[1].page_count, 1);
    assert_eq!(report.bios[2].start_backing_slot, 20);
    assert_eq!(report.bios[2].page_count, 2);
    assert_eq!(report.compressed_bytes_reclaimed, 6 * 1024);
    // Pool dropped to 4 KiB / 10 KiB = 40% <= 80% -> resumes accepting!
    assert!(report.pool_accepting);
    assert!(shrinker.check_invariants());

    // run_if_pressured skips work while pool is well below accept_threshold_percent.
    let idle = shrinker
        .run_if_pressured(&mut policy, 200, false)
        .expect("idle pass");
    assert_eq!(idle.pages_written, 0);
    assert_eq!(shrinker.stats().passes, 1);

    // Emergency pass reclaims remaining 4 contiguous entries [40..=43] -> 2 BIOs (3p + 1p).
    let emerg = shrinker
        .run_if_pressured(&mut policy, 250, true)
        .expect("emergency pass");
    assert_eq!(emerg.pages_written, 4);
    assert_eq!(emerg.bios_issued, 2);
    assert_eq!(emerg.bios_merged, 2);
    assert!(policy.is_empty());

    let stats = shrinker.stats();
    assert_eq!(stats.passes, 2);
    assert_eq!(stats.emergency_passes, 1);
    assert_eq!(stats.pages_written, 10);
    assert_eq!(stats.bios_issued, 5);
    assert_eq!(stats.bios_merged, 5);
    assert_eq!(stats.bytes_written, 10 * PAGE_SIZE as u64);
    assert_eq!(stats.compressed_bytes_reclaimed, 10 * 1024);
    assert_eq!(stats.max_pass_items, 6);
    assert!(shrinker.check_invariants());

    // Standalone coalesce_writeback_bios conservation check for unsorted slots.
    let items = vec![
        ReclaimCandidate {
            offset: 100,
            backing_slot: 50,
            compressed_bytes: 300,
            generation: 0,
            ref_tier: 0,
        },
        ReclaimCandidate {
            offset: 101,
            backing_slot: 52,
            compressed_bytes: 400,
            generation: 0,
            ref_tier: 0,
        },
        ReclaimCandidate {
            offset: 102,
            backing_slot: 51,
            compressed_bytes: 500,
            generation: 0,
            ref_tier: 0,
        },
    ];
    let merged = coalesce_writeback_bios(items, 8).expect("coalesce");
    assert_eq!(merged.len(), 1);
    assert_eq!(merged[0].start_backing_slot, 50);
    assert_eq!(merged[0].page_count, 3);
    assert_eq!(merged[0].byte_len, 3 * PAGE_SIZE as u64);
    assert_eq!(merged[0].compressed_bytes, 1200);
    assert_eq!(merged[0].logical_offsets, vec![100, 102, 101]);
}
