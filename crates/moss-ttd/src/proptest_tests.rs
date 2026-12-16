//! Property-based tests for `moss-ttd` (`M7.7b`).

use crate::replay::{
    CHECKPOINT_FLAG_MEM_WRITE, CHECKPOINT_FLAG_REG_WRITE, ReplayCursor, StopReason, TraceStream,
    demux_wire_bytes,
};
use crate::timeline::{EventAnalyzer, export_folded_stacks, export_perfetto_json};
use libkernel_ttd::gdb_rsp::WatchKind;
use libkernel_ttd::trace::{TraceEventKind, TraceRecord};
use libkernel_ttd::wire::{WireChannel, encode_frame_alloc};
use proptest::prelude::*;

fn channel_strategy() -> impl Strategy<Value = WireChannel> {
    prop_oneof![
        Just(WireChannel::Console),
        Just(WireChannel::Telemetry),
        Just(WireChannel::GdbRsp),
        Just(WireChannel::McpRpc),
    ]
}

proptest! {
    #[test]
    fn wire_mux_demux_preserves_per_channel_concatenation(
        frames in proptest::collection::vec((channel_strategy(), proptest::collection::vec(any::<u8>(), 0..64)), 0..32)
    ) {
        let mut wire = Vec::new();
        let mut exp_ch0 = Vec::new();
        let mut exp_ch1 = Vec::new();
        let mut exp_ch2 = Vec::new();
        let mut exp_ch3 = Vec::new();

        for (seq, (ch, payload)) in frames.iter().enumerate() {
            let pkt = encode_frame_alloc(*ch, 0, seq as u32, payload).unwrap();
            wire.extend_from_slice(&pkt);
            match ch {
                WireChannel::Console => exp_ch0.extend_from_slice(payload),
                WireChannel::Telemetry => exp_ch1.extend_from_slice(payload),
                WireChannel::GdbRsp => exp_ch2.extend_from_slice(payload),
                WireChannel::McpRpc => exp_ch3.extend_from_slice(payload),
            }
        }

        let muxed = demux_wire_bytes(&wire);
        prop_assert_eq!(muxed.frames_decoded, frames.len());
        prop_assert_eq!(muxed.bad_frames, 0);
        prop_assert_eq!(muxed.console, exp_ch0);
        prop_assert_eq!(muxed.telemetry, exp_ch1);
        prop_assert_eq!(muxed.gdb_rsp, exp_ch2);
        prop_assert_eq!(muxed.mcp_rpc, exp_ch3);
    }

    #[test]
    fn trace_stream_history_and_reverse_step_invariants(
        writes in proptest::collection::vec((0u64..6, any::<u64>(), any::<bool>()), 1..40),
        watch_addr in 0u64..6,
    ) {
        let mut records = Vec::new();
        for (i, &(slot, val, is_reg)) in writes.iter().enumerate() {
            let seq = (i as u64 + 1) * 10;
            records.push(TraceRecord {
                seq,
                timestamp_ns: seq * 100,
                cpu: (i % 2) as u16,
                kind: TraceEventKind::BranchCheckpoint,
                flags: if is_reg { CHECKPOINT_FLAG_REG_WRITE } else { CHECKPOINT_FLAG_MEM_WRITE },
                pid: 1,
                arg0: if is_reg { slot } else { 0x1000 + slot * 8 },
                arg1: val,
            });
        }

        let bytes = TraceStream::encode_mosstrace(&records);
        let stream = TraceStream::from_mosstrace_bytes(&bytes).unwrap();
        let summary = EventAnalyzer::summarize(&stream);
        prop_assert_eq!(summary.total_records, records.len());
        prop_assert_eq!(summary.mem_writes + summary.reg_writes, records.len());
        let json = export_perfetto_json(&stream);
        let ok_start = json.starts_with("{\"traceEvents\":[");
        let ok_end = json.ends_with("],\"displayTimeUnit\":\"ns\"}");
        prop_assert!(ok_start && ok_end);
        let folded = export_folded_stacks(&stream);
        let folded_total: usize = folded
            .lines()
            .map(|l| l.rsplit_once(' ').unwrap().1.parse::<usize>().unwrap())
            .sum();
        prop_assert_eq!(folded_total, records.len());
        let q_addr = 0x1000 + watch_addr * 8;

        // Verify history_of_addr matches a linear scan over records.
        let expected_seqs: Vec<u64> = records
            .iter()
            .filter(|r| r.flags == CHECKPOINT_FLAG_MEM_WRITE && r.arg0 == q_addr)
            .map(|r| r.seq)
            .collect();
        let got_seqs: Vec<u64> = stream.history_of_addr(q_addr).iter().map(|e| e.seq).collect();
        prop_assert_eq!(&got_seqs, &expected_seqs);

        // Verify reverse-continue (`bc`) with Z2 hits the exact last write seq.
        let mut cursor = ReplayCursor::new_at_end(stream);
        cursor.insert_watchpoint(WatchKind::WriteWatch, q_addr, 8);
        let stop = cursor.continue_backward();
        let last_prior = expected_seqs.iter().copied().filter(|&s| s < records.last().unwrap().seq).max();
        match (stop, last_prior) {
            (StopReason::WatchpointHit { addr, seq }, Some(exp_seq)) => {
                prop_assert_eq!(addr, q_addr);
                prop_assert_eq!(seq, exp_seq);
            }
            (StopReason::BeginningOfTrace { .. }, None) => {}
            (other, exp) => prop_assert!(false, "unexpected stop {other:?} vs {exp:?}"),
        }
    }
}
