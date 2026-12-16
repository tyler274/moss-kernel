//! `moss-ttd` host Time-Travel Debugging CLI (`M7.7b`).

use moss_ttd::replay::{TraceStream, TtdError, demux_wire_bytes};
use moss_ttd::rsp_server::serve_tcp_once;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;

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
  moss-ttd demux-wire --input <bin> --out-trace <mosstrace> [--out-console <path>] [--out-gdb <path>] [--out-mcp <path>]"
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
