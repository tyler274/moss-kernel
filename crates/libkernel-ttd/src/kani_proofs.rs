//! Bounded Kani formal verification proofs for `libkernel-ttd` (`M7.7a` / `M7.7e`).

use crate::trace::{MemWriteEntry, TRACE_RECORD_LEN, TraceEventKind, TraceRecord, WriteIndex};
use crate::wire::{cobs_decode, cobs_encode};

#[kani::proof]
#[kani::unwind(8)]
fn kani_cobs_encode_decode_bijection_and_no_zero() {
    let raw: [u8; 4] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 4);

    let mut enc = [0u8; 8];
    let enc_len = cobs_encode(&raw[..len], &mut enc).expect("8B dst fits 4B input");
    assert!(enc_len >= 1 && enc_len <= 8);
    for &b in &enc[..enc_len] {
        assert_ne!(b, 0, "COBS output must never contain 0x00");
    }

    let mut dec = [0u8; 4];
    let dec_len = cobs_decode(&enc[..enc_len], &mut dec).expect("valid COBS must decode");
    assert_eq!(dec_len, len);
    assert_eq!(&dec[..dec_len], &raw[..len]);
}

#[kani::proof]
#[kani::unwind(8)]
fn kani_cobs_decode_arbitrary_bytes_no_panic() {
    let raw: [u8; 4] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 4);

    let mut dec = [0u8; 4];
    let _ = cobs_decode(&raw[..len], &mut dec);
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_write_index_last_mem_write_exact_and_monotone() {
    let mut idx = WriteIndex::new();
    let a1: u64 = kani::any();
    let a2: u64 = kani::any();
    let s1: u64 = kani::any();
    let s2: u64 = kani::any();
    let v1: u64 = kani::any();
    let v2: u64 = kani::any();
    kani::assume(!(a1 == a2 && s1 == s2));

    let e1 = MemWriteEntry {
        addr: a1,
        seq: s1,
        val: v1,
        size: 8,
        cpu: 0,
    };
    let e2 = MemWriteEntry {
        addr: a2,
        seq: s2,
        val: v2,
        size: 4,
        cpu: 1,
    };
    assert!(idx.record_mem_write(e1).is_ok());
    assert!(idx.record_mem_write(e2).is_ok());

    let query_addr: u64 = kani::any();
    let query_seq: u64 = kani::any();
    let got = idx.last_mem_write(query_addr, query_seq);

    let m1 = e1.addr == query_addr && e1.seq <= query_seq;
    let m2 = e2.addr == query_addr && e2.seq <= query_seq;
    match (m1, m2) {
        (false, false) => assert!(got.is_none()),
        (true, false) => assert_eq!(got, Some(&e1)),
        (false, true) => assert_eq!(got, Some(&e2)),
        (true, true) => {
            let expected = if e1.seq >= e2.seq { &e1 } else { &e2 };
            assert_eq!(got, Some(expected));
        }
    }
}

#[kani::proof]
fn kani_trace_record_le_roundtrip() {
    let kind_raw: u8 = kani::any();
    let Some(kind) = TraceEventKind::from_u8(kind_raw) else {
        return;
    };
    let rec = TraceRecord {
        seq: kani::any(),
        timestamp_ns: kani::any(),
        cpu: kani::any(),
        kind,
        flags: kani::any(),
        pid: kani::any(),
        arg0: kani::any(),
        arg1: kani::any(),
    };
    let mut buf = [0u8; TRACE_RECORD_LEN];
    rec.encode_le(&mut buf);
    let dec = TraceRecord::decode_le(&buf).expect("encoded TraceRecord must decode");
    assert_eq!(dec, rec);
}
