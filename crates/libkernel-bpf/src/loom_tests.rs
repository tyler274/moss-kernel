//! Loom DPOR concurrency tests for `BpfRingBuf`, `BpfStream`, `RcuEpoch`, and `BpfQuota`.

use loom::sync::Arc;
use loom::thread;

use crate::maps::{BpfQuota, BpfRingBuf, QuotaAccount, RcuEpoch};
use crate::stream::{BpfStream, BpfStreamId};

#[test]
fn loom_bpf_ringbuf_spsc_no_torn_reads() {
    loom::model(|| {
        let rb = Arc::new(BpfRingBuf::with_capacity(32, false).unwrap());
        let prod = Arc::clone(&rb);
        let t = thread::spawn(move || {
            prod.output(b"abcd").unwrap();
        });
        let mut received = None;
        for _ in 0..4 {
            if let Some(msg) = rb.consume().unwrap() {
                received = Some(msg);
                break;
            }
            thread::yield_now();
        }
        t.join().unwrap();
        if received.is_none() {
            received = rb.consume().unwrap();
        }
        assert_eq!(received.as_deref(), Some(b"abcd".as_slice()));
    });
}

#[test]
fn loom_bpf_stream_spsc_ordered_bytes() {
    loom::model(|| {
        let s = Arc::new(BpfStream::with_capacity(BpfStreamId::Stdout, 8).unwrap());
        let prod = Arc::clone(&s);
        let t = thread::spawn(move || {
            assert_eq!(prod.write(b"moss").unwrap(), 4);
        });
        let mut out = [0u8; 4];
        let mut got = 0;
        for _ in 0..6 {
            let r = s.read(&mut out[got..]).unwrap();
            got += r.bytes_read;
            if got == 4 {
                break;
            }
            thread::yield_now();
        }
        t.join().unwrap();
        while got < 4 {
            let r = s.read(&mut out[got..]).unwrap();
            got += r.bytes_read;
            if r.bytes_read == 0 {
                break;
            }
        }
        assert_eq!(&out[..got], b"moss");
    });
}

#[test]
fn loom_rcu_epoch_never_reclaims_active_reader() {
    loom::model(|| {
        let epoch = Arc::new(RcuEpoch::<2>::new());
        let r = Arc::clone(&epoch);
        let reader = thread::spawn(move || {
            let pinned = r.reader_enter(0).unwrap();
            assert!(pinned >= 1);
            let can_free = r.can_reclaim(pinned);
            assert!(!can_free);
            r.reader_exit(0).unwrap();
        });
        let _next = epoch.advance_epoch();
        reader.join().unwrap();
    });
}

#[test]
fn loom_quota_concurrent_charge_respects_cap() {
    loom::model(|| {
        let q = Arc::new(BpfQuota::new(16));
        let q1 = Arc::clone(&q);
        let q2 = Arc::clone(&q);
        let t1 = thread::spawn(move || q1.try_charge(12));
        let t2 = thread::spawn(move || q2.try_charge(12));
        let a = t1.join().unwrap();
        let b = t2.join().unwrap();
        assert!(a || b);
        assert!(!(a && b));
        assert_eq!(q.live_bytes(), 12);
    });
}
