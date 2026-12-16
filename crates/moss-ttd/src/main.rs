//! `moss-ttd` host Time-Travel Debugging CLI (`M7.7b`).

use libkernel_ttd::gdb_rsp::{encode_packet_alloc, parse_packet};
use libkernel_ttd::trace::{TraceEventKind, TraceRecord};
use libkernel_ttd::wire::{WireChannel, encode_frame_alloc};
use moss_ttd::bridge::{BridgeConfig, WireMuxBridge, capture_tcp_once};
use moss_ttd::replay::{
    CHECKPOINT_FLAG_MEM_WRITE, CHECKPOINT_FLAG_REG_WRITE, TraceStream, TtdError, demux_wire_bytes,
};
use moss_ttd::rsp_server::{RspServer, serve_tcp_once};
use moss_ttd::timeline::{EventAnalyzer, export_folded_stacks, export_perfetto_json};
use std::env;
use std::fs;
use std::io::{self, Cursor, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process;
use std::thread;

fn parse_hex_or_dec_u64(s: &str) -> Result<u64, TtdError> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
            .map_err(|_| TtdError::InvalidArgument(format!("invalid hex u64: {s}")))
    } else {
        s.parse::<u64>()
            .map_err(|_| TtdError::InvalidArgument(format!("invalid u64: {s}")))
    }
}

fn usage() -> &'static str {
    "Usage:
  moss-ttd inspect <trace> [--json]
  moss-ttd reverse-watch <trace> --addr 0x<hex> --seq <N>
  moss-ttd serve --trace <trace> --listen <host:port>
  moss-ttd demux-wire --input <bin> --out-trace <mosstrace> [--out-console <path>] [--out-gdb <path>] [--out-mcp <path>]
  moss-ttd export-perfetto --trace <path> --out <file.json>
  moss-ttd folded --trace <path> [--out <file.folded>]
  moss-ttd capture --listen <host:port> --out-trace <path> [--console-log <path>] [--max-frames <N>]
  moss-ttd --tcp-smoke"
}

fn cmd_inspect(args: &[String]) -> Result<(), TtdError> {
    let mut trace_path: Option<PathBuf> = None;
    let mut json = false;
    for arg in args {
        if arg == "--json" {
            json = true;
        } else if arg.starts_with('-') {
            return Err(TtdError::InvalidArgument(format!("unknown flag: {arg}")));
        } else if trace_path.is_none() {
            trace_path = Some(PathBuf::from(arg));
        } else {
            return Err(TtdError::InvalidArgument(format!("unexpected arg: {arg}")));
        }
    }
    let path = trace_path.ok_or_else(|| TtdError::InvalidArgument("missing <trace>".into()))?;
    let stream = TraceStream::from_file(&path)?;
    let recs = stream.records();
    let min_seq = recs.first().map_or(0, |r| r.seq);
    let max_seq = recs.last().map_or(0, |r| r.seq);
    if json {
        println!(
            "{{\"records\":{},\"checkpoints\":{},\"mem_writes\":{},\"reg_writes\":{},\"min_seq\":{},\"max_seq\":{}}}",
            recs.len(),
            stream.checkpoints().len(),
            stream.write_index().mem_len(),
            stream.write_index().reg_len(),
            min_seq,
            max_seq
        );
    } else {
        println!(
            "records={} checkpoints={} mem_writes={} reg_writes={} seq=[{}..={}]",
            recs.len(),
            stream.checkpoints().len(),
            stream.write_index().mem_len(),
            stream.write_index().reg_len(),
            min_seq,
            max_seq
        );
    }
    Ok(())
}

fn cmd_reverse_watch(args: &[String]) -> Result<(), TtdError> {
    let mut trace_path: Option<PathBuf> = None;
    let mut addr: Option<u64> = None;
    let mut seq: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--addr" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| TtdError::InvalidArgument("missing --addr value".into()))?;
                addr = Some(parse_hex_or_dec_u64(v)?);
            }
            "--seq" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| TtdError::InvalidArgument("missing --seq value".into()))?;
                seq = Some(parse_hex_or_dec_u64(v)?);
            }
            a if a.starts_with('-') => {
                return Err(TtdError::InvalidArgument(format!("unknown flag: {a}")));
            }
            a => {
                if trace_path.is_none() {
                    trace_path = Some(PathBuf::from(a));
                } else {
                    return Err(TtdError::InvalidArgument(format!("unexpected arg: {a}")));
                }
            }
        }
        i += 1;
    }
    let path = trace_path.ok_or_else(|| TtdError::InvalidArgument("missing <trace>".into()))?;
    let addr = addr.ok_or_else(|| TtdError::InvalidArgument("missing --addr".into()))?;
    let seq = seq.ok_or_else(|| TtdError::InvalidArgument("missing --seq".into()))?;

    let stream = TraceStream::from_file(&path)?;
    match stream.last_writer_before(addr, seq) {
        Some(entry) => {
            println!(
                "addr=0x{:x} seq={} val=0x{:x} size={} cpu={}",
                entry.addr, entry.seq, entry.val, entry.size, entry.cpu
            );
            Ok(())
        }
        None => Err(TtdError::InvalidArgument(format!(
            "no write to 0x{addr:x} at or before seq {seq}"
        ))),
    }
}

fn cmd_serve(args: &[String]) -> Result<(), TtdError> {
    let mut trace_path: Option<PathBuf> = None;
    let mut listen: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--trace" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| TtdError::InvalidArgument("missing --trace value".into()))?;
                trace_path = Some(PathBuf::from(v));
            }
            "--listen" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| TtdError::InvalidArgument("missing --listen value".into()))?;
                listen = Some(v.clone());
            }
            other => {
                return Err(TtdError::InvalidArgument(format!("unknown arg: {other}")));
            }
        }
        i += 1;
    }
    let path = trace_path.ok_or_else(|| TtdError::InvalidArgument("missing --trace".into()))?;
    let listen = listen.ok_or_else(|| TtdError::InvalidArgument("missing --listen".into()))?;
    let stream = TraceStream::from_file(&path)?;
    serve_tcp_once(&listen, stream)
}

fn cmd_demux_wire(args: &[String]) -> Result<(), TtdError> {
    let mut input: Option<PathBuf> = None;
    let mut out_trace: Option<PathBuf> = None;
    let mut out_console: Option<PathBuf> = None;
    let mut out_gdb: Option<PathBuf> = None;
    let mut out_mcp: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" => {
                i += 1;
                input = Some(PathBuf::from(args.get(i).ok_or_else(|| {
                    TtdError::InvalidArgument("missing --input value".into())
                })?));
            }
            "--out-trace" => {
                i += 1;
                out_trace = Some(PathBuf::from(args.get(i).ok_or_else(|| {
                    TtdError::InvalidArgument("missing --out-trace value".into())
                })?));
            }
            "--out-console" => {
                i += 1;
                out_console = Some(PathBuf::from(args.get(i).ok_or_else(|| {
                    TtdError::InvalidArgument("missing --out-console value".into())
                })?));
            }
            "--out-gdb" => {
                i += 1;
                out_gdb = Some(PathBuf::from(args.get(i).ok_or_else(|| {
                    TtdError::InvalidArgument("missing --out-gdb value".into())
                })?));
            }
            "--out-mcp" => {
                i += 1;
                out_mcp = Some(PathBuf::from(args.get(i).ok_or_else(|| {
                    TtdError::InvalidArgument("missing --out-mcp value".into())
                })?));
            }
            other => {
                return Err(TtdError::InvalidArgument(format!("unknown arg: {other}")));
            }
        }
        i += 1;
    }
    let input = input.ok_or_else(|| TtdError::InvalidArgument("missing --input".into()))?;
    let out_trace =
        out_trace.ok_or_else(|| TtdError::InvalidArgument("missing --out-trace".into()))?;

    let raw = fs::read(&input)?;
    let muxed = demux_wire_bytes(&raw);
    fs::write(&out_trace, &muxed.telemetry)?;
    if let Some(p) = out_console {
        fs::write(p, &muxed.console)?;
    }
    if let Some(p) = out_gdb {
        fs::write(p, &muxed.gdb_rsp)?;
    }
    if let Some(p) = out_mcp {
        fs::write(p, &muxed.mcp_rpc)?;
    }
    println!(
        "frames={} bad={} ch0={} ch1={} ch2={} ch3={}",
        muxed.frames_decoded,
        muxed.bad_frames,
        muxed.console.len(),
        muxed.telemetry.len(),
        muxed.gdb_rsp.len(),
        muxed.mcp_rpc.len()
    );
    Ok(())
}

fn cmd_export_perfetto(args: &[String]) -> Result<(), TtdError> {
    let mut trace_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--trace" => {
                i += 1;
                trace_path = Some(PathBuf::from(args.get(i).ok_or_else(|| {
                    TtdError::InvalidArgument("missing --trace value".into())
                })?));
            }
            "--out" => {
                i += 1;
                out_path = Some(PathBuf::from(args.get(i).ok_or_else(|| {
                    TtdError::InvalidArgument("missing --out value".into())
                })?));
            }
            other => return Err(TtdError::InvalidArgument(format!("unknown arg: {other}"))),
        }
        i += 1;
    }
    let trace_path =
        trace_path.ok_or_else(|| TtdError::InvalidArgument("missing --trace".into()))?;
    let out_path = out_path.ok_or_else(|| TtdError::InvalidArgument("missing --out".into()))?;
    let stream = TraceStream::from_file(&trace_path)?;
    let json = export_perfetto_json(&stream);
    fs::write(&out_path, json)?;
    let summary = EventAnalyzer::summarize(&stream);
    println!(
        "exported_records={} duration_ns={}",
        summary.total_records, summary.duration_ns
    );
    Ok(())
}

fn cmd_folded(args: &[String]) -> Result<(), TtdError> {
    let mut trace_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--trace" => {
                i += 1;
                trace_path = Some(PathBuf::from(args.get(i).ok_or_else(|| {
                    TtdError::InvalidArgument("missing --trace value".into())
                })?));
            }
            "--out" => {
                i += 1;
                out_path = Some(PathBuf::from(args.get(i).ok_or_else(|| {
                    TtdError::InvalidArgument("missing --out value".into())
                })?));
            }
            other => return Err(TtdError::InvalidArgument(format!("unknown arg: {other}"))),
        }
        i += 1;
    }
    let trace_path =
        trace_path.ok_or_else(|| TtdError::InvalidArgument("missing --trace".into()))?;
    let stream = TraceStream::from_file(&trace_path)?;
    let folded = export_folded_stacks(&stream);
    match out_path {
        Some(p) => fs::write(p, folded)?,
        None => print!("{folded}"),
    }
    Ok(())
}

fn cmd_capture(args: &[String]) -> Result<(), TtdError> {
    let mut listen: Option<String> = None;
    let mut out_trace: Option<PathBuf> = None;
    let mut console_log: Option<PathBuf> = None;
    let mut max_frames: Option<usize> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" => {
                i += 1;
                listen = Some(
                    args.get(i)
                        .ok_or_else(|| TtdError::InvalidArgument("missing --listen value".into()))?
                        .clone(),
                );
            }
            "--out-trace" => {
                i += 1;
                out_trace = Some(PathBuf::from(args.get(i).ok_or_else(|| {
                    TtdError::InvalidArgument("missing --out-trace value".into())
                })?));
            }
            "--console-log" => {
                i += 1;
                console_log = Some(PathBuf::from(args.get(i).ok_or_else(|| {
                    TtdError::InvalidArgument("missing --console-log value".into())
                })?));
            }
            "--max-frames" => {
                i += 1;
                let raw = args.get(i).ok_or_else(|| {
                    TtdError::InvalidArgument("missing --max-frames value".into())
                })?;
                max_frames = Some(
                    raw.parse::<usize>()
                        .map_err(|_| TtdError::InvalidArgument(format!("invalid u64: {raw}")))?,
                );
            }
            other => return Err(TtdError::InvalidArgument(format!("unknown arg: {other}"))),
        }
        i += 1;
    }
    let listen = listen.ok_or_else(|| TtdError::InvalidArgument("missing --listen".into()))?;
    let out_trace =
        out_trace.ok_or_else(|| TtdError::InvalidArgument("missing --out-trace".into()))?;
    let cfg = BridgeConfig {
        max_frames,
        ..BridgeConfig::default()
    };
    let stats = capture_tcp_once(&listen, &out_trace, console_log.as_deref(), cfg)?;
    println!(
        "frames={} bad={} trace_records={} console_bytes={}",
        stats.frames_decoded, stats.bad_frames, stats.trace_records_written, stats.console_bytes
    );
    Ok(())
}

fn cmd_tcp_smoke() -> Result<(), TtdError> {
    let records = vec![
        TraceRecord {
            seq: 10,
            timestamp_ns: 1_000,
            cpu: 0,
            kind: TraceEventKind::IrqEnterExit,
            flags: 0,
            pid: 1,
            arg0: 32,
            arg1: 0,
        },
        TraceRecord {
            seq: 20,
            timestamp_ns: 2_500,
            cpu: 0,
            kind: TraceEventKind::BranchCheckpoint,
            flags: CHECKPOINT_FLAG_MEM_WRITE,
            pid: 1,
            arg0: 0x4000,
            arg1: 0x1122_3344_5566_7788,
        },
        TraceRecord {
            seq: 30,
            timestamp_ns: 4_000,
            cpu: 0,
            kind: TraceEventKind::BranchCheckpoint,
            flags: CHECKPOINT_FLAG_REG_WRITE,
            pid: 1,
            arg0: 0,
            arg1: 0xCAFE_BABE,
        },
        TraceRecord {
            seq: 40,
            timestamp_ns: 5_000,
            cpu: 0,
            kind: TraceEventKind::IrqEnterExit,
            flags: 1,
            pid: 1,
            arg0: 32,
            arg1: 0,
        },
    ];
    let trace_bytes = TraceStream::encode_mosstrace(&records);
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;

    let sender = thread::spawn(move || -> Result<(), TtdError> {
        let mut sock = TcpStream::connect(addr)?;
        sock.write_all(&encode_frame_alloc(
            WireChannel::Console,
            0,
            1,
            b"moss ok\n",
        )?)?;
        sock.write_all(&encode_frame_alloc(
            WireChannel::Telemetry,
            0,
            2,
            &trace_bytes,
        )?)?;
        sock.flush()?;
        Ok(())
    });

    let (sock, _) = listener.accept()?;
    let mut console_buf = Vec::new();
    let mut trace_buf = Vec::new();
    let mut bridge = WireMuxBridge::new(
        &mut console_buf,
        &mut trace_buf,
        io::sink(),
        io::sink(),
        BridgeConfig::default(),
    );
    let stats = bridge.pump(sock)?;
    sender
        .join()
        .map_err(|_| TtdError::InvalidArgument("sender thread panicked".into()))??;

    let stream = TraceStream::from_mosstrace_bytes(&trace_buf)?;
    let perfetto = export_perfetto_json(&stream);
    let folded = export_folded_stacks(&stream);

    let mut rsp_in = Vec::new();
    for pkt in [&b"Z2,4000,8"[..], b"bc", b"D"] {
        rsp_in.extend_from_slice(&encode_packet_alloc(pkt));
    }
    let mut rsp_out = Vec::new();
    let mut srv = RspServer::new(Cursor::new(rsp_in), &mut rsp_out, stream);
    srv.run()?;
    let (_, c1) =
        parse_packet(&rsp_out).map_err(|e| TtdError::InvalidArgument(format!("{e:?}")))?;
    let (bc_pkt, _) =
        parse_packet(&rsp_out[c1..]).map_err(|e| TtdError::InvalidArgument(format!("{e:?}")))?;
    let bc_reply = String::from_utf8_lossy(bc_pkt.raw_body);

    println!(
        "{{\"frames\":{},\"records\":{},\"perfetto_bytes\":{},\"folded_lines\":{},\"bc_reply\":\"{}\"}}",
        stats.frames_decoded,
        stats.trace_records_written,
        perfetto.len(),
        folded.lines().count(),
        bc_reply
    );
    Ok(())
}

fn run() -> Result<(), TtdError> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("{}", usage());
        return Err(TtdError::InvalidArgument("missing subcommand".into()));
    }
    match args[1].as_str() {
        "inspect" => cmd_inspect(&args[2..]),
        "reverse-watch" => cmd_reverse_watch(&args[2..]),
        "serve" => cmd_serve(&args[2..]),
        "demux-wire" => cmd_demux_wire(&args[2..]),
        "export-perfetto" => cmd_export_perfetto(&args[2..]),
        "folded" => cmd_folded(&args[2..]),
        "capture" => cmd_capture(&args[2..]),
        "--tcp-smoke" | "tcp-smoke" => cmd_tcp_smoke(),
        "-h" | "--help" | "help" => {
            println!("{}", usage());
            Ok(())
        }
        other => {
            eprintln!("{}", usage());
            Err(TtdError::InvalidArgument(format!(
                "unknown subcommand: {other}"
            )))
        }
    }
}

fn main() {
    if let Err(err) = run() {
        eprintln!("moss-ttd error: {err}");
        process::exit(1);
    }
}
