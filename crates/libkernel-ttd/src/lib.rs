//! Pure-safe `#![no_std]` Time-Travel Debugging (`M7.7a` / `M7.7e`) primitives
//! for Moss:
//! - [`wire`]: `moss-wire` multiplexed `COBS` + `CRC32` serial framing (`Ch0..Ch3`).
//! - [`gdb_rsp`]: GDB Remote Serial Protocol parser/encoder with UndoDB/TimeMachine
//!   reverse extensions (`bc`, `bs`, `Z2`/`Z3`/`Z4`).
//! - [`trace`]: `.mosstrace` binary event records and `WriteIndex` binary-search
//!   reverse-watchpoint queries.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod gdb_rsp;
pub mod trace;
pub mod wire;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, not(miri)))]
mod proptest_tests;

#[cfg(test)]
mod tests {
    use crate::gdb_rsp::{
        GdbCommand, RspError, WatchKind, encode_packet_alloc, parse_packet, reverse_supported_reply,
    };
    use crate::trace::{
        MemWriteEntry, RegWriteEntry, TRACE_RECORD_LEN, TraceEventKind, TraceRecord, WriteIndex,
    };
    use crate::wire::{
        MAX_RAW_FRAME_LEN, WireChannel, WireError, WireStreamDecoder, decode_frame,
        encode_frame_alloc,
    };

    #[test]
    fn wire_multiplex_channels_and_stream_decoder() {
        let mut stream = WireStreamDecoder::new();
        let mut scratch = [0u8; MAX_RAW_FRAME_LEN];
        for (seq, ch) in [
            WireChannel::Console,
            WireChannel::Telemetry,
            WireChannel::GdbRsp,
            WireChannel::McpRpc,
        ]
        .into_iter()
        .enumerate()
        {
            let payload = [0u8, seq as u8, 0xAA, 0x00, 0xFF];
            let pkt = encode_frame_alloc(ch, 0x03, seq as u32, &payload).unwrap();
            let direct = decode_frame(&pkt, &mut scratch).unwrap();
            assert_eq!(direct.header.channel, ch);
            assert_eq!(direct.header.seq, seq as u32);
            assert_eq!(direct.payload, &payload);

            let mut got = None;
            for &b in &pkt {
                if let Some(res) = stream.push_byte(b, &mut scratch) {
                    got = Some(res.unwrap().header.channel);
                }
            }
            assert_eq!(got, Some(ch));
        }

        // Empty packet fails cleanly.
        assert_eq!(
            decode_frame(&[0], &mut scratch),
            Err(WireError::CobsUnexpectedEof)
        );

        // COBS 254-byte block boundary regression tests.
        for input in [
            alloc::vec![0x41u8; 254],
            {
                let mut v = alloc::vec![0x41u8; 254];
                v.push(0x00);
                v
            },
            alloc::vec![0x41u8; 255],
            alloc::vec![0x41u8; 508],
        ] {
            let mut enc = alloc::vec![0u8; crate::wire::cobs_max_encoded_len(input.len())];
            let enc_len = crate::wire::cobs_encode(&input, &mut enc).unwrap();
            assert!(!enc[..enc_len].contains(&0));
            let mut dec = alloc::vec![0u8; input.len()];
            let dec_len = crate::wire::cobs_decode(&enc[..enc_len], &mut dec).unwrap();
            assert_eq!(&dec[..dec_len], input.as_slice());
        }

        // moss-wire frame with >= 254 non-zero payload bytes.
        let big_payload = alloc::vec![0x5Au8; 260];
        let pkt = encode_frame_alloc(WireChannel::Telemetry, 0, 99, &big_payload).unwrap();
        let frame = decode_frame(&pkt, &mut scratch).unwrap();
        assert_eq!(frame.payload, big_payload.as_slice());
    }

    #[test]
    fn gdb_rsp_reverse_commands_and_acks() {
        for (cmd_bytes, expected) in [
            (&b"bc"[..], GdbCommand::ReverseContinue),
            (&b"bs"[..], GdbCommand::ReverseStep),
            (
                &b"Z2,deadbeef,8"[..],
                GdbCommand::InsertWatchpoint {
                    kind: WatchKind::WriteWatch,
                    addr: 0xdead_beef,
                    len: 8,
                },
            ),
            (
                &b"z3,1000,4"[..],
                GdbCommand::RemoveWatchpoint {
                    kind: WatchKind::ReadWatch,
                    addr: 0x1000,
                    len: 4,
                },
            ),
        ] {
            let mut raw = alloc::vec![b'+'];
            raw.extend_from_slice(&encode_packet_alloc(cmd_bytes));
            let (pkt, consumed) = parse_packet(&raw).unwrap();
            assert_eq!(consumed, raw.len());
            assert_eq!(pkt.command, expected);
        }

        let sup = reverse_supported_reply(4096);
        let (pkt, _) = parse_packet(&sup).unwrap();
        assert!(matches!(pkt.command, GdbCommand::Other(b) if b.starts_with(b"PacketSize=")));

        assert_eq!(parse_packet(b"$bc#00").unwrap_err(), RspError::BadChecksum);
        assert_eq!(
            parse_packet(&encode_packet_alloc(b"Z")).unwrap_err(),
            RspError::InvalidPayload
        );
        assert_eq!(
            parse_packet(&encode_packet_alloc(b"z")).unwrap_err(),
            RspError::InvalidPayload
        );
    }

    #[test]
    fn write_index_and_trace_record_queries() {
        let rec = TraceRecord {
            seq: 42,
            timestamp_ns: 1_000_000,
            cpu: 3,
            kind: TraceEventKind::BranchCheckpoint,
            flags: 1,
            pid: 7,
            arg0: 0x1234,
            arg1: 0x5678,
        };
        let mut raw = [0u8; TRACE_RECORD_LEN];
        rec.encode_le(&mut raw);
        assert_eq!(TraceRecord::decode_le(&raw), Ok(rec));

        let mut idx = WriteIndex::new();
        idx.record_mem_write(MemWriteEntry {
            addr: 0x2000,
            seq: 10,
            val: 1,
            size: 8,
            cpu: 0,
        })
        .unwrap();
        idx.record_mem_write(MemWriteEntry {
            addr: 0x2000,
            seq: 20,
            val: 2,
            size: 8,
            cpu: 1,
        })
        .unwrap();
        idx.record_reg_write(RegWriteEntry {
            cpu: 1,
            reg: 5,
            seq: 15,
            val: 0xABCD,
        })
        .unwrap();

        assert_eq!(idx.last_mem_write(0x2000, 9), None);
        assert_eq!(idx.last_mem_write(0x2000, 10).map(|e| e.val), Some(1));
        assert_eq!(idx.last_mem_write(0x2000, 19).map(|e| e.val), Some(1));
        assert_eq!(idx.last_mem_write(0x2000, 20).map(|e| e.val), Some(2));
        assert_eq!(idx.last_mem_write(0x3000, 100), None);
        assert_eq!(idx.last_reg_write(1, 5, 15).map(|e| e.val), Some(0xABCD));
    }
}
