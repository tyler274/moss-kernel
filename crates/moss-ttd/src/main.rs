//! `moss-ttd` host Time-Travel Debugging CLI (`M7.7b`).

#![forbid(unsafe_code)]

use clap::error::ErrorKind;
use clap::{Parser, Subcommand};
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

fn parse_hex_or_dec_u64(s: &str) -> Result<u64, String> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| format!("invalid hex u64: {s}"))
    } else {
        s.parse::<u64>().map_err(|_| format!("invalid u64: {s}"))
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "moss-ttd",
    about = "Host time-travel debugging engine, Pernosco WriteIndex queries, GDB RSP reverse server, and moss-wire demux CLI",
    disable_version_flag = true,
    subcommand_negates_reqs = true,
    args_conflicts_with_subcommands = true
)]
struct Cli {
    /// Run an in-process TCP wire-mux + RSP reverse-watchpoint smoke check.
    #[arg(long = "tcp-smoke")]
    tcp_smoke: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Summarize records, checkpoints, and WriteIndex bounds in a `.mosstrace` file.
    Inspect {
        /// Path to the `.mosstrace` file.
        trace: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Query the last memory write to `--addr` at or before `--seq`.
    ReverseWatch {
        /// Path to the `.mosstrace` file.
        trace: PathBuf,
        /// Target address (decimal or `0x`-prefixed hex).
        #[arg(long, value_parser = parse_hex_or_dec_u64)]
        addr: u64,
        /// Maximum sequence number (decimal or `0x`-prefixed hex).
        #[arg(long, value_parser = parse_hex_or_dec_u64)]
        seq: u64,
    },
    /// Serve a single GDB RSP reverse-debugging session over TCP.
    Serve {
        /// Path to the `.mosstrace` file.
        #[arg(long)]
        trace: PathBuf,
        /// Listen address (`host:port`).
        #[arg(long)]
        listen: String,
    },
    /// Demux a raw `moss-wire` binary stream into per-channel files.
    DemuxWire {
        /// Path to the raw `moss-wire` binary input.
        #[arg(long)]
        input: PathBuf,
        /// Output path for the `.mosstrace` telemetry channel.
        #[arg(long = "out-trace")]
        out_trace: PathBuf,
        /// Optional output path for the console channel.
        #[arg(long = "out-console")]
        out_console: Option<PathBuf>,
        /// Optional output path for the GDB RSP channel.
        #[arg(long = "out-gdb")]
        out_gdb: Option<PathBuf>,
        /// Optional output path for the MCP RPC channel.
        #[arg(long = "out-mcp")]
        out_mcp: Option<PathBuf>,
    },
    /// Export a `.mosstrace` file as Chrome/Perfetto JSON.
    ExportPerfetto {
        /// Path to the `.mosstrace` file.
        #[arg(long)]
        trace: PathBuf,
        /// Output JSON file path.
        #[arg(long)]
        out: PathBuf,
    },
    /// Export folded stack samples from a `.mosstrace` file.
    Folded {
        /// Path to the `.mosstrace` file.
        #[arg(long)]
        trace: PathBuf,
        /// Optional output file path (writes to stdout when omitted).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Capture one live `moss-wire` TCP session to disk.
    Capture {
        /// Listen address (`host:port`).
        #[arg(long)]
        listen: String,
        /// Output path for the `.mosstrace` telemetry channel.
        #[arg(long = "out-trace")]
        out_trace: PathBuf,
        /// Optional output path for the console log.
        #[arg(long = "console-log")]
        console_log: Option<PathBuf>,
        /// Optional limit on decoded frames.
        #[arg(long = "max-frames")]
        max_frames: Option<usize>,
    },
    /// Run an in-process TCP wire-mux + RSP reverse-watchpoint smoke check.
    #[command(name = "tcp-smoke")]
    TcpSmoke,
}

fn cmd_inspect(trace: PathBuf, json: bool) -> Result<(), TtdError> {
    let stream = TraceStream::from_file(&trace)?;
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

fn cmd_reverse_watch(trace: PathBuf, addr: u64, seq: u64) -> Result<(), TtdError> {
    let stream = TraceStream::from_file(&trace)?;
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

fn cmd_serve(trace: PathBuf, listen: String) -> Result<(), TtdError> {
    let stream = TraceStream::from_file(&trace)?;
    serve_tcp_once(&listen, stream)
}

fn cmd_demux_wire(
    input: PathBuf,
    out_trace: PathBuf,
    out_console: Option<PathBuf>,
    out_gdb: Option<PathBuf>,
    out_mcp: Option<PathBuf>,
) -> Result<(), TtdError> {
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

fn cmd_export_perfetto(trace: PathBuf, out: PathBuf) -> Result<(), TtdError> {
    let stream = TraceStream::from_file(&trace)?;
    let json = export_perfetto_json(&stream);
    fs::write(&out, json)?;
    let summary = EventAnalyzer::summarize(&stream);
    println!(
        "exported_records={} duration_ns={}",
        summary.total_records, summary.duration_ns
    );
    Ok(())
}

fn cmd_folded(trace: PathBuf, out: Option<PathBuf>) -> Result<(), TtdError> {
    let stream = TraceStream::from_file(&trace)?;
    let folded = export_folded_stacks(&stream);
    match out {
        Some(p) => fs::write(p, folded)?,
        None => print!("{folded}"),
    }
    Ok(())
}

fn cmd_capture(
    listen: String,
    out_trace: PathBuf,
    console_log: Option<PathBuf>,
    max_frames: Option<usize>,
) -> Result<(), TtdError> {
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

fn parse_cli<I, T>(args: I) -> Result<Option<Cli>, TtdError>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    match Cli::try_parse_from(args) {
        Ok(cli) => Ok(Some(cli)),
        Err(err) => match err.kind() {
            ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                print!("{err}");
                Ok(None)
            }
            _ => Err(TtdError::InvalidArgument(err.to_string())),
        },
    }
}

fn run() -> Result<(), TtdError> {
    let Some(cli) = parse_cli(env::args_os())? else {
        return Ok(());
    };
    if cli.tcp_smoke {
        return cmd_tcp_smoke();
    }
    match cli.command {
        Some(Command::Inspect { trace, json }) => cmd_inspect(trace, json),
        Some(Command::ReverseWatch { trace, addr, seq }) => cmd_reverse_watch(trace, addr, seq),
        Some(Command::Serve { trace, listen }) => cmd_serve(trace, listen),
        Some(Command::DemuxWire {
            input,
            out_trace,
            out_console,
            out_gdb,
            out_mcp,
        }) => cmd_demux_wire(input, out_trace, out_console, out_gdb, out_mcp),
        Some(Command::ExportPerfetto { trace, out }) => cmd_export_perfetto(trace, out),
        Some(Command::Folded { trace, out }) => cmd_folded(trace, out),
        Some(Command::Capture {
            listen,
            out_trace,
            console_log,
            max_frames,
        }) => cmd_capture(listen, out_trace, console_log, max_frames),
        Some(Command::TcpSmoke) => cmd_tcp_smoke(),
        None => Err(TtdError::InvalidArgument("missing subcommand".into())),
    }
}

fn main() {
    if let Err(err) = run() {
        eprintln!("moss-ttd error: {err}");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_inspect_and_json_flag() {
        let cli = parse_cli(["moss-ttd", "inspect", "a.mosstrace", "--json"])
            .unwrap()
            .unwrap();
        match cli.command {
            Some(Command::Inspect { trace, json }) => {
                assert_eq!(trace, PathBuf::from("a.mosstrace"));
                assert!(json);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parse_reverse_watch_hex_and_decimal() {
        let cli = parse_cli([
            "moss-ttd",
            "reverse-watch",
            "t.mosstrace",
            "--addr",
            "0x4000",
            "--seq",
            "42",
        ])
        .unwrap()
        .unwrap();
        match cli.command {
            Some(Command::ReverseWatch { trace, addr, seq }) => {
                assert_eq!(trace, PathBuf::from("t.mosstrace"));
                assert_eq!(addr, 0x4000);
                assert_eq!(seq, 42);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parse_demux_wire_and_capture_and_exports() {
        let demux = parse_cli([
            "moss-ttd",
            "demux-wire",
            "--input",
            "wire.bin",
            "--out-trace",
            "t.mosstrace",
            "--out-console",
            "c.log",
            "--out-gdb",
            "g.bin",
            "--out-mcp",
            "m.bin",
        ])
        .unwrap()
        .unwrap();
        assert!(matches!(
            demux.command,
            Some(Command::DemuxWire {
                out_console: Some(_),
                out_gdb: Some(_),
                out_mcp: Some(_),
                ..
            })
        ));

        let cap = parse_cli([
            "moss-ttd",
            "capture",
            "--listen",
            "127.0.0.1:9000",
            "--out-trace",
            "out.mosstrace",
            "--max-frames",
            "16",
        ])
        .unwrap()
        .unwrap();
        assert!(matches!(
            cap.command,
            Some(Command::Capture {
                max_frames: Some(16),
                console_log: None,
                ..
            })
        ));

        assert!(matches!(
            parse_cli([
                "moss-ttd",
                "serve",
                "--trace",
                "t",
                "--listen",
                "127.0.0.1:1"
            ])
            .unwrap()
            .unwrap()
            .command,
            Some(Command::Serve { .. })
        ));
        assert!(matches!(
            parse_cli([
                "moss-ttd",
                "export-perfetto",
                "--trace",
                "t",
                "--out",
                "o.json"
            ])
            .unwrap()
            .unwrap()
            .command,
            Some(Command::ExportPerfetto { .. })
        ));
        assert!(matches!(
            parse_cli(["moss-ttd", "folded", "--trace", "t"])
                .unwrap()
                .unwrap()
                .command,
            Some(Command::Folded { out: None, .. })
        ));
    }

    #[test]
    fn parse_tcp_smoke_variants_and_errors() {
        let flag = parse_cli(["moss-ttd", "--tcp-smoke"]).unwrap().unwrap();
        assert!(flag.tcp_smoke);
        assert!(flag.command.is_none());

        let sub = parse_cli(["moss-ttd", "tcp-smoke"]).unwrap().unwrap();
        assert!(matches!(sub.command, Some(Command::TcpSmoke)));

        assert!(parse_cli(["moss-ttd", "--unknown"]).is_err());
        assert!(
            parse_cli([
                "moss-ttd",
                "reverse-watch",
                "t",
                "--addr",
                "0xzz",
                "--seq",
                "1"
            ])
            .is_err()
        );
        assert!(parse_cli(["moss-ttd", "inspect"]).is_err());
        assert!(parse_cli(["moss-ttd", "--tcp-smoke", "inspect", "t"]).is_err());
    }
}
