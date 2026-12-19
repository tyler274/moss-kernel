//! Zero-escape bounded Kani CBMC harnesses for `libkernel-zswap`.
//!
//! All symbolic inputs are bounded by construction rather than `kani::assume`.
//! Each harness directly exercises the crate's production `SlotMeta`,
//! `QuotaState`, `SlotKindAccounting`, `detect_same_filled`/`fill_same_filled`,
//! and folio-order bounds helpers without unwinding `alloc::collections::BTreeMap`.

use crate::swap_slot::{
    SlotKindAccounting, detect_same_filled, fill_same_filled, folio_byte_len, folio_page_count,
};
use crate::watermark::{
    MemoryTelemetry, PressureLevel, WatermarkConfig, WatermarkCoordinator, next_pressure_level,
};
use crate::zsmalloc::{QuotaState, SlotMeta};
use crate::{MAX_FOLIO_ORDER, PAGE_SIZE, ZswapError};

#[kani::proof]
fn kani_zsmalloc_generation_handle_prevents_uaf_and_double_free() {
    let mut slot = SlotMeta::new();
    let len_a = usize::from(kani::any::<u8>() % 64) + 1;
    let len_b = usize::from(kani::any::<u8>() % 64) + 1;

    let g1 = slot.alloc(len_a);
    assert_eq!(g1, 1);
    assert_eq!(slot.check_live(g1), Ok(()));

    // Wrong generation rejected while live.
    let bad_gen = kani::any::<u32>();
    if bad_gen != g1 {
        assert_eq!(slot.check_live(bad_gen), Err(ZswapError::StaleHandle));
        assert_eq!(slot.free(bad_gen), Err(ZswapError::StaleHandle));
    }

    // Free once succeeds; immediate repeat is DoubleFree.
    assert_eq!(slot.free(g1), Ok((len_a, true)));
    assert_eq!(slot.check_live(g1), Err(ZswapError::StaleHandle));
    assert_eq!(slot.free(g1), Err(ZswapError::DoubleFree));

    // Reallocation yields strictly newer generation; old handle stays stale.
    let g2 = slot.alloc(len_b);
    assert_ne!(g1, g2);
    assert_eq!(slot.check_live(g1), Err(ZswapError::StaleHandle));
    assert_eq!(slot.free(g1), Err(ZswapError::StaleHandle));
    assert_eq!(slot.check_live(g2), Ok(()));
    assert_eq!(slot.free(g2), Ok((len_b, true)));
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_zsmalloc_quota_never_exceeded() {
    let zspage_bytes = (usize::from(kani::any::<u8>() % 4) + 1) * 16;
    let max_pages = usize::from(kani::any::<u8>() % 4);
    let max_bytes = usize::from(kani::any::<u8>() % 4) * zspage_bytes;
    let mut quota = QuotaState::new(zspage_bytes, max_pages, max_bytes);

    let max_allowed = max_pages.min(max_bytes / zspage_bytes);
    let mut granted = 0usize;

    for _ in 0..4 {
        match quota.check_reserve() {
            Ok((next_pages, next_bytes)) => {
                quota.commit_reserve(next_pages, next_bytes);
                granted += 1;
            }
            Err(ZswapError::OutOfMemory) => {}
            Err(_) => unreachable!("QuotaState::check_reserve only returns OutOfMemory"),
        }
        assert!(quota.allocated_pages <= max_pages);
        assert!(quota.allocated_bytes <= max_bytes);
        assert_eq!(quota.allocated_bytes, quota.allocated_pages * zspage_bytes);
    }
    assert_eq!(granted, max_allowed);

    // Releasing everything restores zero usage cleanly.
    quota.release(granted);
    assert_eq!(quota.allocated_pages, 0);
    assert_eq!(quota.allocated_bytes, 0);
}

#[kani::proof]
#[kani::unwind(18)]
fn kani_same_filled_roundtrip() {
    let word: u64 = kani::any();
    let bytes = word.to_le_bytes();
    let mut page = [0u8; 16];
    page[..8].copy_from_slice(&bytes);
    page[8..16].copy_from_slice(&bytes);

    let detected = detect_same_filled(&page);
    assert_eq!(detected, Some(word));

    let mut restored = [0u8; 16];
    assert_eq!(fill_same_filled(word, &mut restored), Ok(()));
    assert_eq!(restored, page);

    // Flipping any single byte deterministically breaks uniformity.
    let flip_idx = usize::from(kani::any::<u8>() % 16);
    page[flip_idx] ^= 1;
    assert_eq!(detect_same_filled(&page), None);
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_slab_and_swap_slot_accounting_invariants() {
    const SLOTS: usize = 4;
    let mut counts = SlotKindAccounting::default();
    let mut kind_per_slot = [0u8; SLOTS]; // 0 = empty, 1 = same_filled, 2 = compressed
    let mut slab_live = 0usize;
    let mut slab_free = SLOTS;

    for _ in 0..4 {
        let idx = usize::from(kani::any::<u8>() % SLOTS as u8);
        let op = kani::any::<u8>() % 3; // 0 = store same_filled, 1 = store compressed, 2 = free
        match op {
            0 => {
                if kind_per_slot[idx] == 2 {
                    counts.record_remove(false);
                    slab_live -= 1;
                    slab_free += 1;
                } else if kind_per_slot[idx] == 1 {
                    counts.record_remove(true);
                }
                counts.record_insert(true);
                kind_per_slot[idx] = 1;
            }
            1 => {
                if kind_per_slot[idx] == 1 {
                    counts.record_remove(true);
                } else if kind_per_slot[idx] == 2 {
                    counts.record_remove(false);
                    slab_live -= 1;
                    slab_free += 1;
                }
                counts.record_insert(false);
                slab_live += 1;
                slab_free -= 1;
                kind_per_slot[idx] = 2;
            }
            _ => {
                if kind_per_slot[idx] == 1 {
                    counts.record_remove(true);
                } else if kind_per_slot[idx] == 2 {
                    counts.record_remove(false);
                    slab_live -= 1;
                    slab_free += 1;
                }
                kind_per_slot[idx] = 0;
            }
        }
        assert_eq!(counts.compressed, slab_live);
        assert_eq!(slab_live + slab_free, SLOTS);
        assert!(counts.total() <= SLOTS);
    }

    let order: u8 = kani::any();
    match folio_page_count(order) {
        Ok(pages) => {
            assert!(order <= MAX_FOLIO_ORDER);
            assert_eq!(pages, 1usize << order);
            assert_eq!(folio_byte_len(order), Ok(pages * PAGE_SIZE));
        }
        Err(ZswapError::InvalidOrder) => {
            assert!(order > MAX_FOLIO_ORDER);
        }
        Err(_) => unreachable!("folio_page_count only returns InvalidOrder"),
    }
}

fn bounded_watermark_config() -> WatermarkConfig {
    let elev = u16::from(kani::any::<u8>() % 200) + 500; // 500..=699
    let high = elev + u16::from(kani::any::<u8>() % 150); // elev..=848
    let crit = high + u16::from(kani::any::<u8>() % 150); // high..=997
    let hyst = u16::from(kani::any::<u8>() % 100); // 0..=99 < elev
    WatermarkConfig {
        elevated_water_permille: elev,
        high_water_permille: high,
        critical_water_permille: crit,
        hysteresis_permille: hyst,
        arc_min_pages: u64::from(kani::any::<u16>()),
        cooldown_ticks: u32::from(kani::any::<u8>() % 4),
        max_arc_shrink_per_tick: u64::from(kani::any::<u16>()),
        max_zswap_compress_per_tick: u64::from(kani::any::<u16>()),
        max_zswap_writeback_per_tick: u64::from(kani::any::<u16>()),
        swap_backing_reserve_pages: u64::from(kani::any::<u16>()),
    }
}

fn bounded_telemetry() -> MemoryTelemetry {
    let total_pages = if kani::any::<bool>() {
        u64::from(kani::any::<u16>())
    } else {
        // Exercise near-MAX and zero edges without slow arbitrary u128 division.
        match kani::any::<u8>() % 3 {
            0 => 0,
            1 => u64::MAX,
            _ => u64::MAX - u64::from(kani::any::<u16>()),
        }
    };
    let free_pages = if total_pages == 0 {
        u64::from(kani::any::<u16>())
    } else if kani::any::<bool>() {
        u64::from(kani::any::<u16>())
    } else {
        total_pages.saturating_sub(u64::from(kani::any::<u16>()))
    };
    MemoryTelemetry {
        total_pages,
        free_pages,
        arc_pages: u64::from(kani::any::<u16>()),
        arc_clean_pages: u64::from(kani::any::<u16>()),
        anon_cold_pages: u64::from(kani::any::<u16>()),
        zswap_pages: u64::from(kani::any::<u16>()),
        zswap_max_pages: u64::from(kani::any::<u16>()),
        swap_backing_free_pages: u64::from(kani::any::<u16>()),
    }
}

#[kani::proof]
fn kani_watermark_nominal_emits_zero_and_no_overflow() {
    let cfg = bounded_watermark_config();
    let mut coord = WatermarkCoordinator::new(cfg).expect("valid bounded config");
    let t = bounded_telemetry();
    let d = coord.evaluate(t);

    if d.level == PressureLevel::Nominal {
        assert_eq!(d.arc_shrink_pages, 0);
        assert_eq!(d.zswap_compress_pages, 0);
        assert_eq!(d.zswap_writeback_pages, 0);
    }
    let sum = d
        .arc_shrink_pages
        .checked_add(d.zswap_compress_pages)
        .and_then(|s| s.checked_add(d.zswap_writeback_pages));
    assert!(sum.is_some());
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_watermark_floor_and_conservation_bounds() {
    let cfg = bounded_watermark_config();
    let mut coord = WatermarkCoordinator::new(cfg).expect("valid bounded config");

    for _ in 0..3 {
        let t = bounded_telemetry();
        let d = coord.evaluate(t);

        // ARC floor and clean bounds.
        assert!(d.arc_shrink_pages <= t.arc_pages.saturating_sub(cfg.arc_min_pages));
        assert!(d.arc_shrink_pages <= t.arc_clean_pages);
        assert!(d.arc_shrink_pages <= t.arc_pages);
        assert!(d.arc_shrink_pages <= cfg.max_arc_shrink_per_tick);

        // zswap compression bounds and cap conservation.
        assert!(d.zswap_compress_pages <= t.anon_cold_pages);
        assert!(d.zswap_compress_pages <= cfg.max_zswap_compress_per_tick);
        if t.zswap_pages <= t.zswap_max_pages {
            assert!(t.zswap_pages + d.zswap_compress_pages <= t.zswap_max_pages);
        } else {
            assert_eq!(d.zswap_compress_pages, 0);
        }

        // zswap writeback bounds and exhausted backing-swap guard.
        assert!(d.zswap_writeback_pages <= t.zswap_pages);
        assert!(d.zswap_writeback_pages <= cfg.max_zswap_writeback_per_tick);
        if t.swap_backing_free_pages <= cfg.swap_backing_reserve_pages {
            assert_eq!(d.zswap_writeback_pages, 0);
        }

        // Exact non-overflowing sum and Nominal zero guarantee.
        let sum = d
            .arc_shrink_pages
            .checked_add(d.zswap_compress_pages)
            .and_then(|s| s.checked_add(d.zswap_writeback_pages));
        assert!(sum.is_some());
        if d.level == PressureLevel::Nominal {
            assert!(d.is_idle());
        }
    }
}

#[kani::proof]
fn kani_watermark_hysteresis_no_premature_drop() {
    let cfg = bounded_watermark_config();
    let permille = u16::from(kani::any::<u16>() % 1001);
    let current = match kani::any::<u8>() % 4 {
        0 => PressureLevel::Nominal,
        1 => PressureLevel::Elevated,
        2 => PressureLevel::High,
        _ => PressureLevel::Critical,
    };
    let next = next_pressure_level(&cfg, current, permille);

    match current {
        PressureLevel::Critical => {
            if permille >= cfg.critical_low_permille() {
                assert_eq!(next, PressureLevel::Critical);
            }
        }
        PressureLevel::High => {
            if permille >= cfg.high_low_permille() {
                assert!(next >= PressureLevel::High);
            }
        }
        PressureLevel::Elevated => {
            if permille >= cfg.elevated_low_permille() {
                assert!(next >= PressureLevel::Elevated);
            }
        }
        PressureLevel::Nominal => {
            if permille < cfg.elevated_water_permille {
                assert_eq!(next, PressureLevel::Nominal);
            }
        }
    }
}
