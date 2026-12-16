//! Property-based and stateful differential tests for `libkernel-ttd` (`M7.7a` / `M7.7e`).

use crate::gdb_rsp::{
    GdbCommand, WatchKind, decode_hex, encode_hex, encode_packet_alloc, parse_packet,
};
use crate::trace::{
    MemWriteEntry, RegWriteEntry, TRACE_RECORD_LEN, TraceEventKind, TraceRecord, WriteIndex,
};
use crate::wire::{
    MAX_COBS_FRAME_LEN, MAX_RAW_FRAME_LEN, WireChannel, WireError, WireStreamDecoder, cobs_decode,
    cobs_encode, cobs_max_encoded_len, decode_frame, encode_frame_alloc,
};
use proptest::prelude::*;

fn channel_strategy() -> impl Strategy<Value = WireChannel> {
    prop_oneof![
        Just(WireChannel::Console),
        Just(WireChannel::Telemetry),
        Just(WireChannel::GdbRsp),
        Just(WireChannel::McpRpc),
    ]
}

fn event_kind_strategy() -> impl Strategy<Value = TraceEventKind> {
    prop_oneof![
        Just(TraceEventKind::SchedSwitch),
        Just(TraceEventKind::DeadlineAdmit),
        Just(TraceEventKind::PiBoost),
        Just(TraceEventKind::FaultRecover),
        Just(TraceEventKind::IrqEnterExit),
        Just(TraceEventKind::ZioStage),
        Just(TraceEventKind::BranchCheckpoint),
    ]
}

proptest! {
    #[test]
    fn cobs_roundtrip_and_no_zero_bytes(raw in proptest::collection::vec(any::<u8>(), 0..600)) {
        let mut enc = vec![0u8; cobs_max_encoded_len(raw.len())];
        let enc_len = cobs_encode(&raw, &mut enc).unwrap();
        prop_assert!(!enc[..enc_len].contains(&0));

        let mut dec = vec![0u8; raw.len()];
        let dec_len = cobs_decode(&enc[..enc_len], &mut dec).unwrap();
        prop_assert_eq!(&dec[..dec_len], raw.as_slice());
    }

    #[test]
    fn cobs_decode_arbitrary_bytes_never_panics(raw in proptest::collection::vec(any::<u8>(), 0..256)) {
        let mut dec = vec![0u8; 256];
        let _ = cobs_decode(&raw, &mut dec);
    }

    #[test]
    fn wire_frame_roundtrip_stream_and_bitflip_rejected(
        ch in channel_strategy(),
        flags in any::<u8>(),
        seq in any::<u32>(),
        payload in proptest::collection::vec(any::<u8>(), 0..300),
        flip_idx in any::<usize>(),
    ) {
        let pkt = encode_frame_alloc(ch, flags, seq, &payload).unwrap();
        prop_assert_eq!(pkt.last().copied(), Some(0));
        prop_assert!(!pkt[..pkt.len() - 1].contains(&0));
        prop_assert!(pkt.len() - 1 <= MAX_COBS_FRAME_LEN);

        let mut scratch = vec![0u8; MAX_RAW_FRAME_LEN];
        let frame = decode_frame(&pkt, &mut scratch).unwrap();
        prop_assert_eq!(frame.header.channel, ch);
        prop_assert_eq!(frame.header.flags, flags);
        prop_assert_eq!(frame.header.seq, seq);
        prop_assert_eq!(frame.payload, payload.as_slice());

        // Stream decoder round-trip.
        let mut stream = WireStreamDecoder::new();
        let mut scratch2 = vec![0u8; MAX_RAW_FRAME_LEN];
        let mut decoded_count = 0usize;
        for &b in &pkt {
            if let Some(res) = stream.push_byte(b, &mut scratch2) {
                let f = res.unwrap();
                prop_assert_eq!(f.header.seq, seq);
                prop_assert_eq!(f.payload, payload.as_slice());
                decoded_count += 1;
            }
        }
        prop_assert_eq!(decoded_count, 1);

        // Single-byte corruption inside the COBS body must fail cleanly.
        let mut bad = pkt.clone();
        let idx = flip_idx % (bad.len() - 1);
        bad[idx] ^= 0x01;
        let mut scratch3 = vec![0u8; MAX_RAW_FRAME_LEN];
        let err = decode_frame(&bad, &mut scratch3).unwrap_err();
        prop_assert!(matches!(
            err,
            WireError::CrcMismatch
                | WireError::CobsInvalidZero
                | WireError::CobsUnexpectedEof
                | WireError::InvalidMagic
                | WireError::UnsupportedVersion
                | WireError::UnknownChannel
                | WireError::InvalidLength
                | WireError::Truncated
        ));
    }

    #[test]
    fn gdb_rsp_hex_and_watchpoint_roundtrip(
        data in proptest::collection::vec(any::<u8>(), 0..64),
        addr in any::<u64>(),
        len in 1u32..1024,
        kind in prop_oneof![
            Just(WatchKind::SwBreakpoint),
            Just(WatchKind::HwBreakpoint),
            Just(WatchKind::WriteWatch),
            Just(WatchKind::ReadWatch),
            Just(WatchKind::AccessWatch),
        ],
    ) {
        let mut hex = vec![0u8; data.len() * 2];
        let n = encode_hex(&data, &mut hex).unwrap();
        let mut out = vec![0u8; data.len()];
        let m = decode_hex(&hex[..n], &mut out).unwrap();
        prop_assert_eq!(&out[..m], data.as_slice());

        let body = format!("Z{},{addr:x},{len:x}", kind as u8);
        let pkt = encode_packet_alloc(body.as_bytes());
        let (parsed, consumed) = parse_packet(&pkt).unwrap();
        prop_assert_eq!(consumed, pkt.len());
        prop_assert_eq!(
            parsed.command,
            GdbCommand::InsertWatchpoint { kind, addr, len }
        );
    }

    #[test]
    fn gdb_rsp_arbitrary_bytes_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..128)) {
        let _ = parse_packet(&raw);
    }

    #[test]
    fn trace_record_roundtrip_and_arbitrary_bytes(
        seq in any::<u64>(),
        timestamp_ns in any::<u64>(),
        cpu in any::<u16>(),
        kind in event_kind_strategy(),
        flags in any::<u8>(),
        pid in any::<u32>(),
        arg0 in any::<u64>(),
        arg1 in any::<u64>(),
        garbage in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let rec = TraceRecord {
            seq,
            timestamp_ns,
            cpu,
            kind,
            flags,
            pid,
            arg0,
            arg1,
        };
        let mut buf = [0u8; TRACE_RECORD_LEN];
        rec.encode_le(&mut buf);
        prop_assert_eq!(TraceRecord::decode_le(&buf), Ok(rec));
        let _ = TraceRecord::decode_le(&garbage);
    }

    #[test]
    fn write_index_matches_linear_scan_model(
        mem_ops in proptest::collection::vec((0u64..8, 0u64..32, any::<u64>(), prop_oneof![Just(1u8), Just(2), Just(4), Just(8)], 0u16..4), 0..48),
        reg_ops in proptest::collection::vec((0u16..3, 0u16..4, 0u64..32, any::<u64>()), 0..48),
        mem_queries in proptest::collection::vec((0u64..9, 0u64..35), 0..24),
        reg_queries in proptest::collection::vec((0u16..4, 0u16..5, 0u64..35), 0..24),
    ) {
        let mut idx = WriteIndex::new();
        let mut mem_model: Vec<MemWriteEntry> = Vec::new();
        let mut reg_model: Vec<RegWriteEntry> = Vec::new();

        for (addr, seq, val, size, cpu) in mem_ops {
            let entry = MemWriteEntry { addr, seq, val, size, cpu };
            let dup = mem_model.iter().any(|e| e.addr == addr && e.seq == seq);
            let res = idx.record_mem_write(entry);
            prop_assert_eq!(res.is_ok(), !dup);
            if !dup {
                mem_model.push(entry);
            }
        }

        for (cpu, reg, seq, val) in reg_ops {
            let entry = RegWriteEntry { cpu, reg, seq, val };
            let dup = reg_model.iter().any(|e| e.cpu == cpu && e.reg == reg && e.seq == seq);
            let res = idx.record_reg_write(entry);
            prop_assert_eq!(res.is_ok(), !dup);
            if !dup {
                reg_model.push(entry);
            }
        }

        prop_assert_eq!(idx.mem_len(), mem_model.len());
        prop_assert_eq!(idx.reg_len(), reg_model.len());

        for (q_addr, q_seq) in mem_queries {
            let expected = mem_model
                .iter()
                .filter(|e| e.addr == q_addr && e.seq <= q_seq)
                .max_by_key(|e| e.seq);
            prop_assert_eq!(idx.last_mem_write(q_addr, q_seq), expected);
        }

        for (q_cpu, q_reg, q_seq) in reg_queries {
            let expected = reg_model
                .iter()
                .filter(|e| e.cpu == q_cpu && e.reg == q_reg && e.seq <= q_seq)
                .max_by_key(|e| e.seq);
            prop_assert_eq!(idx.last_reg_write(q_cpu, q_reg, q_seq), expected);
        }
    }
}
