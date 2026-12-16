//! End-to-end integration tests for `moss-ttd` (`M7.7b`).

use libkernel_ttd::gdb_rsp::{encode_packet_alloc, parse_packet};
use libkernel_ttd::trace::{TraceEventKind, TraceRecord};
use libkernel_ttd::wire::{WireChannel, encode_frame_alloc};
use moss_ttd::replay::{
    CHECKPOINT_FLAG_MEM_WRITE, CHECKPOINT_FLAG_REG_WRITE, TraceStream, demux_wire_bytes,
};
use moss_ttd::rsp_server::RspServer;
use std::io::Cursor;

fn build_sample_trace() -> TraceStream {
    let records = vec![
        TraceRecord {
            seq: 10,
            timestamp_ns: 1000,
            cpu: 0,
            kind: TraceEventKind::BranchCheckpoint,
            flags: 0,
            pid: 1,
            arg0: 0xFFFF_8000_0000_1000,
            arg1: 0xFFFF_8000_0001_0000,
        },
        TraceRecord {
            seq: 20,
            timestamp_ns: 2000,
            cpu: 0,
            kind: TraceEventKind::BranchCheckpoint,
            flags: CHECKPOINT_FLAG_MEM_WRITE,
            pid: 1,
            arg0: 0x4000,
            arg1: 0x1122_3344_5566_7788,
        },
        TraceRecord {
            seq: 30,
            timestamp_ns: 3000,
            cpu: 0,
            kind: TraceEventKind::BranchCheckpoint,
            flags: CHECKPOINT_FLAG_REG_WRITE,
            pid: 1,
            arg0: 0, // RAX
            arg1: 0xCAFE_BABE,
        },
        TraceRecord {
            seq: 40,
            timestamp_ns: 4000,
            cpu: 0,
            kind: TraceEventKind::BranchCheckpoint,
            flags: CHECKPOINT_FLAG_MEM_WRITE,
            pid: 1,
            arg0: 0x4000,
            arg1: 0xDEAD_BEEF_F00D_CAFE,
        },
        TraceRecord {
            seq: 50,
            timestamp_ns: 5000,
            cpu: 0,
            kind: TraceEventKind::SchedSwitch,
            flags: 0,
            pid: 1,
            arg0: 1,
            arg1: 2,
        },
    ];
    let bytes = TraceStream::encode_mosstrace(&records);
    TraceStream::from_mosstrace_bytes(&bytes).expect("valid MOSSTRC1")
}

#[test]
fn demux_wire_extracts_trace_and_console_channels() {
    let trace_bytes = TraceStream::encode_mosstrace(build_sample_trace().records());
    let mut wire = Vec::new();
    wire.extend_from_slice(&encode_frame_alloc(WireChannel::Console, 0, 1, b"boot ok\n").unwrap());
    wire.extend_from_slice(
        &encode_frame_alloc(WireChannel::Telemetry, 0, 2, &trace_bytes).unwrap(),
    );
    wire.extend_from_slice(&encode_frame_alloc(WireChannel::GdbRsp, 0, 3, b"$bc#c5").unwrap());
    wire.extend_from_slice(&encode_frame_alloc(WireChannel::McpRpc, 0, 4, b"{}").unwrap());

    let muxed = demux_wire_bytes(&wire);
    assert_eq!(muxed.frames_decoded, 4);
    assert_eq!(muxed.bad_frames, 0);
    assert_eq!(muxed.console, b"boot ok\n");
    assert_eq!(muxed.gdb_rsp, b"$bc#c5");
    assert_eq!(muxed.mcp_rpc, b"{}");

    let reloaded = TraceStream::from_mosstrace_bytes(&muxed.telemetry).unwrap();
    assert_eq!(reloaded.records().len(), 5);
    assert_eq!(reloaded.history_of_addr(0x4000).len(), 2);
    assert_eq!(
        reloaded.last_writer_before(0x4000, 35).map(|e| e.val),
        Some(0x1122_3344_5566_7788)
    );
}

#[test]
fn rsp_server_in_memory_reverse_watchpoint_and_step() {
    let stream = build_sample_trace();
    let mut input = Vec::new();
    for cmd in [
        &b"qSupported:multiprocess+"[..],
        b"Z2,4004,4",
        b"bc",
        b"m4000,8",
        b"bs",
        b"p0",
        b"p10000",
        b"qMossLastWriter:4000",
        b"D",
    ] {
        input.extend_from_slice(&encode_packet_alloc(cmd));
    }

    let mut out = Vec::new();
    let mut server = RspServer::new(Cursor::new(input), &mut out, stream);
    server.run().unwrap();

    // Parse every reply packet in `out`.
    let mut replies = Vec::new();
    let mut pos = 0usize;
    while pos < out.len() {
        let (pkt, consumed) = parse_packet(&out[pos..]).unwrap();
        replies.push(String::from_utf8_lossy(pkt.raw_body).into_owned());
        pos += consumed;
    }

    assert!(replies[0].contains("ReverseContinue+"));
    assert!(replies[0].contains("ReverseStep+"));
    assert_eq!(replies[1], "OK"); // Z2,4004,4 (sub-word overlap on 0x4000..0x4008)
    assert_eq!(replies[2], "T05watch:4004;thread:1;"); // bc hit seq=40
    assert_eq!(replies[3], "feca0df0efbeadde"); // LE 0xDEAD_BEEF_F00D_CAFE at seq=40
    assert_eq!(replies[4], "T05thread:1;"); // bs -> seq=30
    assert_eq!(replies[5], "bebafeca00000000"); // p0 (RAX = 0xCAFE_BABE) at seq=30
    assert_eq!(replies[6], "E01"); // p10000 rejected without u16 wrap
    assert_eq!(replies[7], "14,0,1122334455667788"); // last write to 0x4000 at/before seq=30 is seq=20 (0x14)
    assert_eq!(replies[8], "OK"); // D
}

#[cfg(not(miri))]
#[test]
fn rsp_server_tcp_end_to_end_reverse_debug() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    let stream = build_sample_trace();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server_thread = thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        let reader = sock.try_clone().unwrap();
        let mut srv = RspServer::new(reader, sock, stream);
        srv.run().unwrap();
    });

    let mut client = TcpStream::connect(addr).unwrap();
    let mut rx_buf = [0u8; 512];

    let send_and_recv = |c: &mut TcpStream, body: &[u8], buf: &mut [u8]| -> String {
        c.write_all(&encode_packet_alloc(body)).unwrap();
        c.flush().unwrap();
        let mut acc = Vec::new();
        loop {
            let n = c.read(buf).unwrap();
            assert!(n > 0);
            acc.extend_from_slice(&buf[..n]);
            if let Ok((pkt, _)) = parse_packet(&acc) {
                return String::from_utf8_lossy(pkt.raw_body).into_owned();
            }
        }
    };

    let sup = send_and_recv(&mut client, b"qSupported", &mut rx_buf);
    assert!(sup.contains("ReverseContinue+") && sup.contains("ReverseStep+"));
    assert_eq!(send_and_recv(&mut client, b"Z2,4000,8", &mut rx_buf), "OK");
    assert_eq!(
        send_and_recv(&mut client, b"bc", &mut rx_buf),
        "T05watch:4000;thread:1;"
    );
    assert_eq!(
        send_and_recv(&mut client, b"bs", &mut rx_buf),
        "T05thread:1;"
    );
    assert_eq!(send_and_recv(&mut client, b"D", &mut rx_buf), "OK");

    server_thread.join().unwrap();
}

#[test]
fn wire_mux_bridge_incremental_trace_perfetto_and_folded() {
    use moss_ttd::bridge::{BridgeConfig, WireMuxBridge};
    use moss_ttd::timeline::{EventAnalyzer, export_folded_stacks, export_perfetto_json};
    use std::io;

    let stream = build_sample_trace();
    let trace_bytes = TraceStream::encode_mosstrace(stream.records());
    // Split Ch1 .mosstrace across two frames to test incremental buffering.
    let split = 25;
    let mut wire = Vec::new();
    wire.extend_from_slice(&encode_frame_alloc(WireChannel::Console, 0, 1, b"boot\n").unwrap());
    wire.extend_from_slice(
        &encode_frame_alloc(WireChannel::Telemetry, 0, 2, &trace_bytes[..split]).unwrap(),
    );
    wire.extend_from_slice(
        &encode_frame_alloc(WireChannel::Telemetry, 0, 3, &trace_bytes[split..]).unwrap(),
    );

    let mut console_out = Vec::new();
    let mut trace_out = Vec::new();
    let mut bridge = WireMuxBridge::new(
        &mut console_out,
        &mut trace_out,
        io::sink(),
        io::sink(),
        BridgeConfig::default(),
    );
    let stats = bridge.pump(Cursor::new(wire)).unwrap();
    assert_eq!(stats.frames_decoded, 3);
    assert_eq!(stats.bad_frames, 0);
    assert_eq!(stats.trace_records_written, 5);
    assert_eq!(console_out, b"boot\n");

    let reloaded = TraceStream::from_mosstrace_bytes(&trace_out).unwrap();
    let summary = EventAnalyzer::summarize(&reloaded);
    assert_eq!(summary.total_records, 5);
    assert_eq!(summary.mem_writes, 2);
    assert_eq!(summary.reg_writes, 1);
    assert_eq!(summary.checkpoints, 1);
    assert_eq!(summary.sched_switches, 1);
    assert_eq!(summary.duration_ns, 4000);

    let json = export_perfetto_json(&reloaded);
    assert!(json.contains("\"name\":\"process_name\""));
    assert!(json.contains("\"name\":\"mem_write\""));
    assert!(json.contains("\"name\":\"sched_switch\""));
    let folded = export_folded_stacks(&reloaded);
    assert!(folded.contains("cpu0;pid1;ttd;mem_write;0x4000 2"));
}
