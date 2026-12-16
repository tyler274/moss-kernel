//! Bounded Kani formal verification proofs for `libkernel-perf`.

use crate::PerfError;
use crate::abi::PerfEventHeader;
use crate::hist::{
    AtomicHistCore, NUM_BUCKETS, bucket_bounds, bucket_for_ns, find_percentile_bucket, rank_for_ppm,
};
use crate::pmu::{IbsOpSample, PERF_EVT_SEL_RESERVED_MASK, PerfEvtSel};
use crate::ring::PerfRingBuf;

#[kani::proof]
fn kani_perfevtsel_reserved_bits_and_roundtrip() {
    let raw: u64 = kani::any();
    match PerfEvtSel::decode(raw) {
        Ok(cfg) => {
            assert_eq!(raw & PERF_EVT_SEL_RESERVED_MASK, 0);
            let reencoded = cfg.encode().expect("decoded PerfEvtSel always re-encodes");
            assert_eq!(reencoded, raw);
            assert_eq!(reencoded & PERF_EVT_SEL_RESERVED_MASK, 0);
        }
        Err(PerfError::ReservedBitSet) => {
            assert_ne!(raw & PERF_EVT_SEL_RESERVED_MASK, 0);
        }
        Err(_) => unreachable!("PerfEvtSel::decode only returns ReservedBitSet on error"),
    }

    let event_id: u16 = kani::any();
    let cfg = PerfEvtSel {
        event_id,
        unit_mask: kani::any(),
        user: kani::any(),
        os: kani::any(),
        edge: kani::any(),
        pin_control: kani::any(),
        interrupt: kani::any(),
        enable: kani::any(),
        invert: kani::any(),
        cmask: kani::any(),
        host_only: kani::any(),
        guest_only: kani::any(),
    };
    match cfg.encode() {
        Ok(enc) => {
            assert!(event_id <= 0x0FFF);
            assert_eq!(enc & PERF_EVT_SEL_RESERVED_MASK, 0);
            assert_eq!(PerfEvtSel::decode(enc), Ok(cfg));
        }
        Err(PerfError::InvalidValue) => {
            assert!(event_id > 0x0FFF);
        }
        Err(_) => unreachable!("PerfEvtSel::encode only returns InvalidValue on error"),
    }
}

#[kani::proof]
fn kani_ibs_op_sample_decode_and_attribution() {
    let op_ctl: u64 = kani::any();
    let op_rip: u64 = kani::any();
    let op_data1: u64 = kani::any();
    let op_data2: u64 = kani::any();
    let op_data3: u64 = kani::any();
    let dc_lin_ad: u64 = kani::any();
    let dc_phys_ad: u64 = kani::any();

    let sample = IbsOpSample::from_msrs(
        op_ctl, op_rip, op_data1, op_data2, op_data3, dc_lin_ad, dc_phys_ad,
    );
    let attr = sample.cache_miss_attribution();
    assert_eq!(attr.l1_dc_miss, sample.dc_miss);
    assert_eq!(attr.tag_to_retire_cycles, sample.tag_to_retire_cycles);
    assert_eq!(attr.dc_miss_latency_cycles, sample.dc_miss_latency_cycles);
}

#[kani::proof]
#[kani::unwind(18)]
fn kani_perf_ring_wraparound_and_bounds() {
    let ring: PerfRingBuf<32> = PerfRingBuf::new();
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    let b2: u8 = kani::any();
    let kind0: u32 = kani::any();
    let kind1: u32 = kani::any();

    // Record 1: 8-byte header + 4-byte payload = 12 bytes.
    assert_eq!(ring.try_push_record(kind0, 1, &[b0, b1, b2, 0]), Ok(()));
    // Record 2: 8 + 8 = 16 bytes (total 28 <= 32).
    assert_eq!(ring.try_push_record(kind1, 2, &[b2; 8]), Ok(()));
    // Record 3: 12 bytes would exceed remaining 4 bytes -> RingFull, cursors preserved.
    assert_eq!(
        ring.try_push_record(99, 3, &[0xAA; 4]),
        Err(PerfError::RingFull)
    );
    assert_eq!(ring.dropped_records(), 1);
    assert_eq!(ring.head(), 28);
    assert_eq!(ring.tail(), 0);

    // Pop record 1, freeing 12 bytes -> wraparound push of 12 bytes now fits!
    let mut out = [0u8; 8];
    let (hdr0, len0): (PerfEventHeader, usize) = ring.try_pop_record(&mut out).unwrap().unwrap();
    assert_eq!(hdr0.kind, kind0);
    assert_eq!(len0, 4);
    assert_eq!(out[..3], [b0, b1, b2]);

    assert_eq!(ring.try_push_record(77, 4, &[b1, b0, 0x55, 0x66]), Ok(()));
    let (hdr1, len1) = ring.try_pop_record(&mut out).unwrap().unwrap();
    assert_eq!(hdr1.kind, kind1);
    assert_eq!(len1, 8);
    assert_eq!(out[0], b2);

    let (hdr2, len2) = ring.try_pop_record(&mut out).unwrap().unwrap();
    assert_eq!(hdr2.kind, 77);
    assert_eq!(len2, 4);
    assert_eq!(out[..4], [b1, b0, 0x55, 0x66]);
    assert_eq!(ring.try_pop_record(&mut out), Ok(None));
}

#[kani::proof]
fn kani_latency_hist_bucket_containment_and_bounds_monotone() {
    let ns: u64 = kani::any();
    let b = bucket_for_ns(ns);
    assert!(b < NUM_BUCKETS);
    let (lo, hi) = bucket_bounds(b);
    assert!(ns >= lo && ns <= hi);

    let b_lo: usize = kani::any();
    let b_hi: usize = kani::any();
    kani::assume(b_lo <= b_hi && b_hi < NUM_BUCKETS);
    assert!(bucket_bounds(b_lo).1 <= bucket_bounds(b_hi).1);
}

#[kani::proof]
#[kani::unwind(10)]
fn kani_latency_hist_record_snapshot_invariants() {
    let b0: usize = kani::any();
    let b1: usize = kani::any();
    kani::assume(b0 < 8 && b1 < 8);
    let ns0: u64 = kani::any();
    let ns1: u64 = kani::any();

    let hist: AtomicHistCore<8> = AtomicHistCore::new();
    hist.record_in_bucket(b0, ns0);
    hist.record_in_bucket(b1, ns1);
    let (buckets, bucket_total, recorded_count, sum_ns, min_ns, max_ns) = hist.snapshot_raw();
    assert_eq!(bucket_total, 2);
    assert_eq!(recorded_count, 2);
    assert_eq!(sum_ns, ns0.wrapping_add(ns1));
    assert_eq!(min_ns, Some(ns0.min(ns1)));
    assert_eq!(max_ns, ns0.max(ns1));
    assert_eq!(buckets[b0] + if b0 == b1 { 0 } else { buckets[b1] }, 2);
}

#[kani::proof]
#[kani::unwind(10)]
fn kani_latency_hist_percentile_bucket_scan_monotone() {
    let mut buckets = [0u64; 8];
    let mut i = 0usize;
    let mut sum = 0u64;
    while i < 8 {
        let c: u16 = kani::any();
        buckets[i] = c as u64;
        sum += c as u64;
        i += 1;
    }
    kani::assume(sum > 0);
    let rank_a: u64 = kani::any();
    let rank_b: u64 = kani::any();
    kani::assume(rank_a >= 1 && rank_a <= rank_b && rank_b <= sum);
    assert!(find_percentile_bucket(&buckets, rank_a) <= find_percentile_bucket(&buckets, rank_b));
}

#[kani::proof]
fn kani_latency_hist_rank_monotone() {
    let total: u64 = kani::any();
    kani::assume(total > 0 && total <= 4096);
    let r50 = rank_for_ppm(total, 500_000);
    let r95 = rank_for_ppm(total, 950_000);
    let r99 = rank_for_ppm(total, 990_000);
    let r999 = rank_for_ppm(total, 999_000);
    assert!(r50 >= 1 && r50 <= r95 && r95 <= r99 && r99 <= r999 && r999 <= total);
}
