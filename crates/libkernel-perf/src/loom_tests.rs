//! Loom exhaustive concurrency models for `PerfRingBuf` SPSC and `LatencyHist`.

use crate::PerfError;
use crate::hist::LatencyHist;
use crate::ring::PerfRingBuf;
use loom::sync::Arc;
use loom::thread;

#[test]
fn loom_perf_ring_spsc_producer_consumer_wraparound() {
    loom::model(|| {
        // 32-byte ring; each 8-byte header + 4-byte payload is 12 bytes.
        // Pushing 3 records (36 bytes total) forces wraparound once consumer pops record 1.
        let ring = Arc::new(PerfRingBuf::<32>::new());

        let prod_ring = Arc::clone(&ring);
        let producer = thread::spawn(move || {
            let mut pushed = 0u32;
            for seq in 1u8..=3u8 {
                let payload = [seq, seq.wrapping_add(10), seq.wrapping_add(20), 0xAA];
                if prod_ring
                    .try_push_record(9, u16::from(seq), &payload)
                    .is_ok()
                {
                    pushed += 1;
                }
            }
            pushed
        });

        let cons_ring = Arc::clone(&ring);
        let consumer = thread::spawn(move || {
            let mut out = [0u8; 8];
            let mut seen = [0u8; 3];
            let mut count = 0usize;
            for _ in 0..4 {
                match cons_ring.try_pop_record(&mut out) {
                    Ok(Some((hdr, len))) => {
                        assert_eq!(hdr.kind, 9);
                        assert_eq!(len, 4);
                        let seq = hdr.misc as u8;
                        assert_eq!(
                            out[..4],
                            [seq, seq.wrapping_add(10), seq.wrapping_add(20), 0xAA]
                        );
                        seen[count] = seq;
                        count += 1;
                    }
                    Ok(None) => {}
                    Err(PerfError::RingFull) => unreachable!(),
                    Err(e) => panic!("unexpected consumer error: {e:?}"),
                }
            }
            (count, seen)
        });

        let pushed = producer.join().unwrap();
        let (mut popped, mut seen) = consumer.join().unwrap();

        // Drain any remaining items written after the consumer finished its polling pass.
        let mut out = [0u8; 8];
        while let Some((hdr, len)) = ring.try_pop_record(&mut out).unwrap() {
            assert_eq!(len, 4);
            let seq = hdr.misc as u8;
            assert_eq!(
                out[..4],
                [seq, seq.wrapping_add(10), seq.wrapping_add(20), 0xAA]
            );
            seen[popped] = seq;
            popped += 1;
        }

        assert_eq!(popped as u32, pushed);
        // Verify strictly increasing FIFO sequence numbers for every accepted record.
        for i in 1..popped {
            assert!(seen[i - 1] < seen[i]);
        }
        assert_eq!(ring.head(), ring.tail());
    });
}

#[test]
fn loom_latency_hist_concurrent_record_and_snapshot() {
    loom::model(|| {
        let hist = Arc::new(LatencyHist::new());

        let h1 = Arc::clone(&hist);
        let t1 = thread::spawn(move || {
            h1.record(120);
        });

        let h2 = Arc::clone(&hist);
        let t2 = thread::spawn(move || {
            h2.record(5000);
        });

        // Concurrent reader snapshot mid-flight.
        let mid = hist.snapshot();
        if mid.count() > 0 {
            let min = mid.min().unwrap();
            assert!(min <= mid.p50());
            assert!(mid.p50() <= mid.p95());
            assert!(mid.p95() <= mid.p99());
            assert!(mid.p99() <= mid.max());
        }

        t1.join().unwrap();
        t2.join().unwrap();

        let final_snap = hist.snapshot();
        assert_eq!(final_snap.count(), 2);
        assert_eq!(final_snap.recorded_count(), 2);
        assert_eq!(final_snap.min(), Some(120));
        assert_eq!(final_snap.max(), 5000);
        assert!(final_snap.p50() <= final_snap.p99());
        assert!(final_snap.p99() <= final_snap.max());
    });
}
