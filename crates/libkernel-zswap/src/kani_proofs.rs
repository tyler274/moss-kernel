//! Zero-escape bounded Kani CBMC harnesses for `libkernel-zswap`.
//!
//! All symbolic inputs are bounded by construction rather than `kani::assume`.
//! Each harness directly exercises the crate's production `SlotMeta`,
//! `QuotaState`, `SlotKindAccounting`, `detect_same_filled`/`fill_same_filled`,
//! and folio-order bounds helpers without unwinding `alloc::collections::BTreeMap`.

use crate::cgroup::{chain_try_charge_in_place, chain_writeback_allowed, check_charge_allowed};
use crate::codecs::{
    CompressOutcome, RleSameCodec, classify_compress_len, exceeds_ratio_threshold,
    max_compressed_bytes, validate_lz4_literals, validate_lz4_match,
};
use crate::mglru::{
    MAX_NR_GENS, MAX_REF_TIER, MIN_NR_GENS, bounded_scan_limit, can_advance_max_seq,
    gen_ring_index, is_gen_count_valid, is_ttl_protected, ref_tier_from_hits,
};
use crate::shrinker::{
    AcceptThresholdConfig, AcceptThresholdHysteresis, can_merge_bio_slot, next_accepting_state,
    usage_percent,
};
use crate::swap_slot::{
    SlotKindAccounting, detect_same_filled, fill_same_filled, folio_byte_len, folio_page_count,
};
use crate::watermark::{
    MemoryTelemetry, PressureLevel, WatermarkConfig, WatermarkCoordinator, next_pressure_level,
};
use crate::zram::{
    BackingDeviceKind, DiscardSlotState, EncryptionPolicy, PageSensitivity, SwapEligibility,
    ZramError, check_swap_backing_allowed,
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

#[kani::proof]
fn kani_protected_page_classes_always_refused() {
    let tag = kani::any::<u8>() % 5;
    let sensitivity = match tag {
        0 => PageSensitivity::Normal,
        1 => PageSensitivity::MemfdSecret,
        2 => PageSensitivity::Vtl1Private,
        3 => PageSensitivity::DmaPinned,
        _ => PageSensitivity::HardRtPartition,
    };
    let eligibility = SwapEligibility::new(sensitivity);
    if matches!(sensitivity, PageSensitivity::Normal) {
        assert!(sensitivity.is_swappable());
        assert!(eligibility.is_swappable());
        assert_eq!(sensitivity.check_swappable(), Ok(()));
        assert_eq!(eligibility.evaluate(), Ok(()));
    } else {
        assert!(!sensitivity.is_swappable());
        assert!(!eligibility.is_swappable());
        assert_eq!(sensitivity.check_swappable(), Err(ZramError::NonSwappable));
        assert_eq!(eligibility.evaluate(), Err(ZramError::NonSwappable));
    }

    // Explicitly check all four protected classes unconditionally.
    assert_eq!(
        PageSensitivity::MemfdSecret.check_swappable(),
        Err(ZramError::NonSwappable)
    );
    assert_eq!(
        PageSensitivity::Vtl1Private.check_swappable(),
        Err(ZramError::NonSwappable)
    );
    assert_eq!(
        PageSensitivity::DmaPinned.check_swappable(),
        Err(ZramError::NonSwappable)
    );
    assert_eq!(
        PageSensitivity::HardRtPartition.check_swappable(),
        Err(ZramError::NonSwappable)
    );
}

#[kani::proof]
fn kani_anti_stacking_rejects_zram_backing() {
    let tag = kani::any::<u8>() % 3;
    let kind = match tag {
        0 => BackingDeviceKind::RawBlock,
        1 => BackingDeviceKind::Nvme,
        _ => BackingDeviceKind::Zram,
    };
    match kind {
        BackingDeviceKind::Zram => {
            assert!(!kind.allows_swap_backing());
            assert_eq!(
                check_swap_backing_allowed(kind),
                Err(ZramError::DoubleCompressionDisallowed)
            );
        }
        BackingDeviceKind::RawBlock | BackingDeviceKind::Nvme => {
            assert!(kind.allows_swap_backing());
            assert_eq!(check_swap_backing_allowed(kind), Ok(()));
        }
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn kani_discard_and_slab_free_never_leave_readable_data() {
    let mut slot = SlotMeta::new();
    let mut data: [u8; 8] = kani::any();
    let len = usize::from(kani::any::<u8>() % 8) + 1;

    let gen1 = slot.alloc(len);
    let mut state = DiscardSlotState::Live;
    assert!(state.is_readable());
    assert_eq!(slot.check_live(gen1), Ok(()));

    // BLKDISCARD / slab free scrubs backing bytes, marks slot discarded, and
    // invalidates the generation handle.
    state.discard_and_zeroize(&mut data);
    assert_eq!(slot.free(gen1), Ok((len, true)));

    assert!(!state.is_readable());
    assert_eq!(slot.check_live(gen1), Err(ZswapError::StaleHandle));
    assert_eq!(slot.free(gen1), Err(ZswapError::DoubleFree));

    let mut idx = 0usize;
    while idx < data.len() {
        assert_eq!(data[idx], 0u8);
        idx += 1;
    }

    let mut out = [0xAAu8; 8];
    let readable = state.read_into(&data, &mut out);
    assert!(!readable);
    let mut out_idx = 0usize;
    while out_idx < out.len() {
        assert_eq!(out[out_idx], 0u8);
        out_idx += 1;
    }

    // EncryptionPolicy::Required must fail closed when no cipher is configured.
    assert_eq!(
        EncryptionPolicy::Required.check_store_allowed(false),
        Err(ZramError::EncryptionRequired)
    );
    assert_eq!(EncryptionPolicy::Required.check_store_allowed(true), Ok(()));
}

#[kani::proof]
fn kani_codec_short_circuit_ratio_bounds() {
    let src_len = usize::from(kani::any::<u16>() % 4097);
    let max_ratio = kani::any::<u16>() % 1200;
    let out_len = usize::from(kani::any::<u16>() % 4097);
    let dst_len = usize::from(kani::any::<u16>() % 4097);

    let budget = max_compressed_bytes(src_len, max_ratio);
    let exceeds = exceeds_ratio_threshold(out_len, src_len, max_ratio);
    assert_eq!(exceeds, out_len > budget);

    let clamped = if max_ratio > 1000 { 1000 } else { max_ratio };
    assert!(budget <= src_len);
    if clamped == 0 {
        assert_eq!(budget, 0);
    }

    match classify_compress_len(out_len, src_len, dst_len, max_ratio) {
        Ok(CompressOutcome::Compressed(n)) => {
            assert_eq!(n, out_len);
            assert!(n <= budget);
            assert!(n <= dst_len);
        }
        Ok(CompressOutcome::IncompressibleShortCircuit) => {
            assert!(out_len > budget);
        }
        Err(ZswapError::BufferTooSmall) => {
            assert!(out_len <= budget);
            assert!(out_len > dst_len);
        }
        Err(_) => unreachable!("classify_compress_len only returns BufferTooSmall"),
    }
}

#[kani::proof]
fn kani_codec_short_circuit_lz4_rejects_malformed() {
    let ip: usize = kani::any();
    let op: usize = kani::any();
    let lit_len: usize = kani::any();
    let src_len: usize = kani::any();
    let dst_len: usize = kani::any();
    let offset: u16 = kani::any();
    let match_len: usize = kani::any();

    match validate_lz4_literals(ip, op, lit_len, src_len, dst_len) {
        Ok((lit_end, dst_lit_end)) => {
            assert_eq!(lit_end, ip + lit_len);
            assert_eq!(dst_lit_end, op + lit_len);
            assert!(lit_end <= src_len);
            assert!(dst_lit_end <= dst_len);
        }
        Err(ZswapError::DecompressionFailed) => {
            assert!(
                ip.checked_add(lit_len).is_none_or(|e| e > src_len)
                    || op.checked_add(lit_len).is_none()
            );
        }
        Err(ZswapError::BufferTooSmall) => {
            assert!(op.checked_add(lit_len).is_some_and(|e| e > dst_len));
        }
        Err(_) => unreachable!("unexpected literal validation error"),
    }

    match validate_lz4_match(offset, op, match_len, dst_len) {
        Ok(end) => {
            assert!(offset >= 1);
            assert!(usize::from(offset) <= op);
            assert_eq!(end, op + match_len);
            assert!(end <= dst_len);
        }
        Err(ZswapError::DecompressionFailed) => {
            assert!(offset == 0 || usize::from(offset) > op || op.checked_add(match_len).is_none());
        }
        Err(ZswapError::BufferTooSmall) => {
            assert!(offset >= 1);
            assert!(usize::from(offset) <= op);
            assert!(op.checked_add(match_len).is_some_and(|e| e > dst_len));
        }
        Err(_) => unreachable!("unexpected match validation error"),
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_codec_short_circuit_early_abort() {
    use crate::codecs::CompressCodec;

    let src: [u8; 2] = kani::any();
    let max_ratio = kani::any::<u16>() % 1001;
    let mut dst = [0u8; 4];

    let budget = max_compressed_bytes(src.len(), max_ratio);
    if let Ok(CompressOutcome::Compressed(n)) =
        RleSameCodec.compress_with_limit(&src, &mut dst, max_ratio)
    {
        assert!(n <= budget);
        assert!(n <= dst.len());
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_cgroup_zswap_hierarchy_quota_conservation() {
    let root_max = if kani::any::<bool>() {
        Some(u64::from(kani::any::<u16>()))
    } else {
        None
    };
    let a_max = if kani::any::<bool>() {
        Some(u64::from(kani::any::<u16>()))
    } else {
        None
    };
    let b_max = if kani::any::<bool>() {
        Some(u64::from(kani::any::<u16>()))
    } else {
        None
    };

    let mut root_cur = 0u64;
    let mut a_cur = 0u64;
    let mut b_cur = 0u64;

    for _ in 0..3 {
        let charge_a = kani::any::<bool>();
        let bytes = u64::from(kani::any::<u16>());
        let prev_root = root_cur;
        let prev_a = a_cur;
        let prev_b = b_cur;

        if charge_a {
            let mut currents = [a_cur, root_cur];
            let maxes = [a_max, root_max];
            let res = chain_try_charge_in_place(&mut currents, &maxes, bytes);
            if res.is_ok() {
                a_cur = currents[0];
                root_cur = currents[1];
                assert_eq!(a_cur, prev_a + bytes);
                assert_eq!(root_cur, prev_root + bytes);
                assert_eq!(b_cur, prev_b); // Sibling strictly untouched!
            } else {
                // Atomic rollback: zero partial mutation on denial.
                assert_eq!(currents[0], prev_a);
                assert_eq!(currents[1], prev_root);
            }
        } else {
            let mut currents = [b_cur, root_cur];
            let maxes = [b_max, root_max];
            let res = chain_try_charge_in_place(&mut currents, &maxes, bytes);
            if res.is_ok() {
                b_cur = currents[0];
                root_cur = currents[1];
                assert_eq!(b_cur, prev_b + bytes);
                assert_eq!(root_cur, prev_root + bytes);
                assert_eq!(a_cur, prev_a); // Sibling strictly untouched!
            } else {
                assert_eq!(currents[0], prev_b);
                assert_eq!(currents[1], prev_root);
            }
        }

        // Exact hierarchical conservation and limit bounds hold after every step.
        assert_eq!(root_cur, a_cur + b_cur);
        if let Some(m) = root_max {
            assert!(root_cur <= m);
        }
        if let Some(m) = a_max {
            assert!(a_cur <= m);
        }
        if let Some(m) = b_max {
            assert!(b_cur <= m);
        }
    }

    // Overflow guard verified explicitly against u64::MAX.
    assert!(check_charge_allowed(u64::MAX, None, 1).is_err());
    assert!(check_charge_allowed(10, Some(15), 6).is_err());
    assert_eq!(check_charge_allowed(10, Some(15), 5), Ok(15));
}

#[kani::proof]
fn kani_cgroup_zswap_writeback_ancestor_propagation() {
    let flags: [bool; 4] = kani::any();
    let allowed = chain_writeback_allowed(&flags);
    let expected = flags[0] && flags[1] && flags[2] && flags[3];
    assert_eq!(allowed, expected);

    // Any single ancestor setting writeback=0 strictly forces denial.
    let idx = usize::from(kani::any::<u8>() % 4);
    let mut blocked = flags;
    blocked[idx] = false;
    assert!(!chain_writeback_allowed(&blocked));
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_mglru_ring_bounds_and_ttl_guard() {
    let nr_gens = usize::from(kani::any::<u8>() % 3) + MIN_NR_GENS; // 2..=4
    assert!(is_gen_count_valid(nr_gens));
    assert!(nr_gens <= MAX_NR_GENS);

    let mut min_seq = u64::from(kani::any::<u16>());
    let mut max_seq = min_seq;

    // Simulate bounded ring advancement and pruning without aliasing.
    for _ in 0..4 {
        let do_advance = kani::any::<bool>();
        if do_advance {
            if can_advance_max_seq(max_seq, min_seq, nr_gens) {
                max_seq += 1;
            }
        } else if min_seq < max_seq {
            min_seq += 1;
        }
        assert!(min_seq <= max_seq);
        assert!(max_seq - min_seq < nr_gens as u64);
        assert!(gen_ring_index(min_seq, nr_gens) < nr_gens);
        assert!(gen_ring_index(max_seq, nr_gens) < nr_gens);
        if max_seq > min_seq {
            assert_ne!(
                gen_ring_index(min_seq, nr_gens),
                gen_ring_index(max_seq, nr_gens)
            );
        }
    }

    // Verify TTL thrash guard and emergency override semantics.
    let birth_ms = u64::from(kani::any::<u16>());
    let now_ms = u64::from(kani::any::<u16>());
    let min_ttl_ms = u64::from(kani::any::<u16>());
    assert!(!is_ttl_protected(birth_ms, now_ms, min_ttl_ms, true));
    assert!(!is_ttl_protected(birth_ms, now_ms, 0, false));
    if now_ms.saturating_sub(birth_ms) < min_ttl_ms {
        assert!(is_ttl_protected(birth_ms, now_ms, min_ttl_ms, false));
    } else {
        assert!(!is_ttl_protected(birth_ms, now_ms, min_ttl_ms, false));
    }

    // Verify scan budget clamping and reference tier saturation.
    let budget = usize::from(kani::any::<u16>());
    let live = usize::from(kani::any::<u16>());
    let clamped = bounded_scan_limit(budget, live);
    assert!(clamped <= budget);
    assert!(clamped <= live);
    let hits: u32 = kani::any();
    assert!(ref_tier_from_hits(hits) <= MAX_REF_TIER);
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_accept_threshold_hysteresis_no_oscillation() {
    let high_percent = (kani::any::<u8>() % 100) + 1; // 1..=100
    let accept_percent = (kani::any::<u8>() % high_percent) + 1; // 1..=high_percent
    let cfg = AcceptThresholdConfig {
        high_percent,
        accept_threshold_percent: accept_percent,
    };
    let mut hyst = AcceptThresholdHysteresis::new(cfg).expect("valid bounded config");
    assert!(hyst.check_invariants());

    // Verify usage_percent stays within 0..=100 and never overflows.
    let used = u64::from(kani::any::<u16>());
    let cap = u64::from(kani::any::<u16>());
    let pct = usage_percent(used, cap);
    assert!(pct <= 100);
    if cap > 0 && used >= cap {
        assert_eq!(pct, 100);
    }
    if cap == 0 && used == 0 {
        assert_eq!(pct, 0);
    }

    // Verify deadband preservation across arbitrary sequences.
    for _ in 0..4 {
        let prev = hyst.is_accepting();
        let prev_transitions = hyst.transition_count();
        let sample = kani::any::<u8>() % 101; // 0..=100
        let expected = next_accepting_state(prev, sample, accept_percent, high_percent);
        let next = hyst.update_percent(sample);
        assert_eq!(next, expected);

        if sample > accept_percent && sample < high_percent {
            assert_eq!(next, prev);
            assert_eq!(hyst.transition_count(), prev_transitions);
        } else if prev && sample < high_percent {
            assert!(next);
            assert_eq!(hyst.transition_count(), prev_transitions);
        } else if !prev && sample > accept_percent {
            assert!(!next);
            assert_eq!(hyst.transition_count(), prev_transitions);
        }
        assert!(hyst.check_invariants());
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_merged_bio_coalescing_conservation() {
    let max_bio_pages = usize::from(kani::any::<u8>() % 4) + 1; // 1..=4
    let base = u64::from(kani::any::<u16>());
    // Construct 4 non-decreasing backing slots by bounded deltas (0..=2).
    let d0 = u64::from(kani::any::<u8>() % 3);
    let d1 = u64::from(kani::any::<u8>() % 3);
    let d2 = u64::from(kani::any::<u8>() % 3);
    let slots = [base, base + d0, base + d0 + d1, base + d0 + d1 + d2];

    let mut cur_start = slots[0];
    let mut cur_pages = 1usize;
    let mut bios_issued = 1usize;
    let mut bios_merged = 0usize;
    let mut total_pages = 1usize;

    for i in 1..4 {
        let next_slot = slots[i];
        if can_merge_bio_slot(cur_start, cur_pages, next_slot, max_bio_pages) {
            cur_pages += 1;
            bios_merged += 1;
        } else {
            assert!(cur_pages >= 1 && cur_pages <= max_bio_pages);
            cur_start = next_slot;
            cur_pages = 1;
            bios_issued += 1;
        }
        total_pages += 1;
        assert!(cur_pages >= 1 && cur_pages <= max_bio_pages);
    }

    assert_eq!(total_pages, 4);
    assert_eq!(bios_issued + bios_merged, total_pages);
    assert!(bios_issued >= 1 && bios_issued <= total_pages);
    // Overflow edge check on BackingSlot::MAX.
    assert!(!can_merge_bio_slot(u64::MAX, 1, 0, max_bio_pages));
}

#[kani::proof]
fn kani_mlock_and_sensitivity_always_refuse_protected() {
    let tag: u8 = kani::any();
    let mlocked: bool = kani::any();
    let sensitivity = match tag % 5 {
        0 => PageSensitivity::Normal,
        1 => PageSensitivity::MemfdSecret,
        2 => PageSensitivity::Vtl1Private,
        3 => PageSensitivity::DmaPinned,
        _ => PageSensitivity::HardRtPartition,
    };

    let res = crate::uapi::check_swap_eligible(sensitivity, mlocked);
    if sensitivity == PageSensitivity::Normal && !mlocked {
        assert_eq!(res, Ok(()));
    } else {
        assert_eq!(res, Err(ZramError::NonSwappable));
    }
}

#[kani::proof]
fn kani_arc_pressure_writeback_cap_and_non_swappable_guard() {
    let cfg = WatermarkConfig::default();
    let mut coord = match WatermarkCoordinator::new(cfg) {
        Ok(c) => c,
        Err(_) => panic!("default watermark config must be valid"),
    };
    let total = u64::from(kani::any::<u16>());
    let free = u64::from(kani::any::<u16>());
    let zswap_pages = u64::from(kani::any::<u16>());
    let zswap_max_pages = u64::from(kani::any::<u16>());
    let swap_free = u64::from(kani::any::<u16>());
    let shrinker_max = usize::from(kani::any::<u8>());

    let telemetry = MemoryTelemetry {
        total_pages: total,
        free_pages: free,
        arc_pages: u64::from(kani::any::<u16>()),
        arc_clean_pages: u64::from(kani::any::<u16>()),
        anon_cold_pages: u64::from(kani::any::<u16>()),
        zswap_pages,
        zswap_max_pages,
        swap_backing_free_pages: swap_free,
    };
    let directive = coord.evaluate(telemetry);
    let budget =
        crate::uapi::bounded_writeback_budget(directive.zswap_writeback_pages, shrinker_max);

    assert!(budget <= shrinker_max);
    assert!(budget as u64 <= directive.zswap_writeback_pages);
    assert!(budget as u64 <= zswap_pages);
    if directive.level == PressureLevel::Nominal || swap_free <= cfg.swap_backing_reserve_pages {
        assert_eq!(budget, 0);
    }
}

#[kani::proof]
fn kani_anon_page_classify_and_swap_eligibility() {
    let tag: u8 = kani::any();
    let use_explicit: bool = kani::any();
    let secret_name: bool = kani::any();
    let mlocked: bool = kani::any();
    let is_hard_rt: bool = kani::any();
    let is_dma_pinned: bool = kani::any();
    let is_vtl1_private: bool = kani::any();

    let sensitivity = if use_explicit {
        Some(match tag % 5 {
            0 => PageSensitivity::Normal,
            1 => PageSensitivity::MemfdSecret,
            2 => PageSensitivity::Vtl1Private,
            3 => PageSensitivity::DmaPinned,
            _ => PageSensitivity::HardRtPartition,
        })
    } else {
        None
    };

    let meta = crate::uapi::AnonSwapMeta {
        vma_name: if secret_name {
            Some(crate::uapi::MEMFD_SECRET_VMA_NAME)
        } else {
            None
        },
        sensitivity,
        mlocked,
        is_hard_rt,
        is_dma_pinned,
        is_vtl1_private,
    };

    let explicit_protected = matches!(
        sensitivity,
        Some(s) if !matches!(s, PageSensitivity::Normal)
    );
    let protected = explicit_protected
        || secret_name
        || mlocked
        || is_hard_rt
        || is_dma_pinned
        || is_vtl1_private;
    let res = crate::uapi::anon_page_swappable(meta);
    if protected {
        assert_eq!(res, Err(ZramError::NonSwappable));
    } else {
        assert_eq!(res, Ok(()));
    }
}
