//! Stateful differential `proptest` suites for `PerfRingBuf` and `LatencyHist`.

use crate::PerfError;
use crate::hist::{LatencyHist, bucket_bounds, bucket_for_ns};
use crate::ring::PerfRingBuf;
use proptest::prelude::*;
use std::collections::VecDeque;

#[derive(Debug, Clone)]
enum RingOp {
    Push(u32, u16, Vec<u8>),
    Pop(usize),
}

fn ring_op_strategy() -> impl Strategy<Value = RingOp> {
    prop_oneof![
        (
            any::<u32>(),
            any::<u16>(),
            prop::collection::vec(any::<u8>(), 0..=40),
        )
            .prop_map(|(k, m, p)| RingOp::Push(k, m, p)),
        (0usize..=48).prop_map(RingOp::Pop),
    ]
}

proptest! {
    #[test]
    fn proptest_ring_stateful_model_matches_vecdeque(
        ops in prop::collection::vec(ring_op_strategy(), 1..=80)
    ) {
        const CAP: usize = 64;
        let ring: PerfRingBuf<CAP> = PerfRingBuf::new();
        let mut model: VecDeque<(u32, u16, Vec<u8>)> = VecDeque::new();
        let mut used_bytes: usize = 0;
        let mut expected_drops: u64 = 0;

        for op in ops {
            match op {
                RingOp::Push(kind, misc, payload) => {
                    let frame_len = 8 + payload.len();
                    let res = ring.try_push_record(kind, misc, &payload);
                    if frame_len > CAP {
                        prop_assert_eq!(res, Err(PerfError::InvalidValue));
                    } else if used_bytes + frame_len > CAP {
                        prop_assert_eq!(res, Err(PerfError::RingFull));
                        expected_drops += 1;
                    } else {
                        prop_assert_eq!(res, Ok(()));
                        used_bytes += frame_len;
                        model.push_back((kind, misc, payload));
                    }
                }
                RingOp::Pop(buf_len) => {
                    let mut out = vec![0u8; buf_len];
                    let res = ring.try_pop_record(&mut out);
                    match model.front() {
                        None => prop_assert_eq!(res, Ok(None)),
                        Some((exp_k, exp_m, exp_payload)) => {
                            if buf_len < exp_payload.len() {
                                prop_assert_eq!(res, Err(PerfError::BufferTooSmall));
                            } else {
                                let (hdr, len) = res.unwrap().unwrap();
                                prop_assert_eq!(hdr.kind, *exp_k);
                                prop_assert_eq!(hdr.misc, *exp_m);
                                prop_assert_eq!(len, exp_payload.len());
                                prop_assert_eq!(&out[..len], exp_payload.as_slice());
                                used_bytes -= 8 + exp_payload.len();
                                model.pop_front();
                            }
                        }
                    }
                }
            }
            prop_assert_eq!(ring.len(), used_bytes);
            prop_assert_eq!(ring.dropped_records(), expected_drops);
        }
    }

    #[test]
    fn proptest_hist_percentiles_monotone_and_bounded(
        samples in prop::collection::vec(any::<u64>(), 1..=200)
    ) {
        let hist = LatencyHist::new();
        let mut expected_min = u64::MAX;
        let mut expected_max = 0u64;
        for &ns in &samples {
            let b = bucket_for_ns(ns);
            let (lo, hi) = bucket_bounds(b);
            prop_assert!(ns >= lo && ns <= hi);
            hist.record(ns);
            expected_min = expected_min.min(ns);
            expected_max = expected_max.max(ns);
        }

        let snap = hist.snapshot();
        prop_assert_eq!(snap.count(), samples.len() as u64);
        prop_assert_eq!(snap.min(), Some(expected_min));
        prop_assert_eq!(snap.max(), expected_max);

        let p50 = snap.p50();
        let p95 = snap.p95();
        let p99 = snap.p99();
        let p99_9 = snap.p99_9();
        prop_assert!(expected_min <= p50);
        prop_assert!(p50 <= p95);
        prop_assert!(p95 <= p99);
        prop_assert!(p99 <= p99_9);
        prop_assert!(p99_9 <= expected_max);
    }
}
