//! Standalone OpenZFS `2.4.5` `zinject` fault-injection CLI applet.
//!
//! Reuses [`inject`] (`crates/moss-zfs/src/inject.rs`) as the single owner for rule
//! validation, fixed-point frequency sampling, label bounds, and ZIO evaluation.
//! Not wired into `crates/moss-zfs-cli/src/main.rs` until the integration pass.

#![forbid(unsafe_code)]

#[path = "../../moss-zfs/src/inject.rs"]
pub mod inject;

use std::io::Write;
use std::process::ExitCode;
use std::sync::Mutex;

use clap::Parser;
use inject::{
    DeviceActionKind, FREQ_SCALE, FaultEngine, FaultErrno, InjectError, InjectRule, LabelRegion,
    MosType, PoolDelayOp, TargetKind, ZioType, format_freq_ppm, parse_bookmark, parse_delay_spec,
    parse_dva_mask, parse_freq_ppm, parse_range_spec,
};

static GLOBAL_ENGINE: Mutex<FaultEngine> = Mutex::new(FaultEngine::new());

/// Pure-Rust OpenZFS `zinject` fault-injection CLI.
#[derive(Debug, Parser)]
#[command(
    name = "zinject",
    about = "Inject faults into ZFS pools, devices, objects, and labels",
    disable_help_subcommand = true
)]
struct ZinjectArgs {
    /// List active injection records.
    #[arg(long = "list")]
    list: bool,

    /// Clear handler by numeric ID or `all`.
    #[arg(short = 'c', value_name = "id|all")]
    cancel: Option<String>,

    /// Inject a fault or delay into a specific device.
    #[arg(short = 'd', value_name = "device")]
    device: Option<String>,

    /// Error kind (`nxio`, `io`, `dtl`, `corrupt`, `io-prefail`, `noop`, `checksum`,
    /// `decompress`, `decrypt`).
    #[arg(short = 'e', value_name = "errno")]
    errno: Option<String>,

    /// Label region (`nvlist`, `uber`, `pad1`, `pad2`).
    #[arg(short = 'L', value_name = "region")]
    label: Option<String>,

    /// Enable failfast flag for device errors.
    #[arg(short = 'F')]
    failfast: bool,

    /// I/O type (`read`, `write`, `free`, `claim`, `flush`, `all`).
    #[arg(short = 'T', value_name = "iotype")]
    io_type: Option<String>,

    /// Error injection frequency percentage (`0.0001..=100.0`).
    #[arg(short = 'f', value_name = "frequency")]
    frequency: Option<String>,

    /// Device action (`degrade`, `fault`).
    #[arg(short = 'A', value_name = "action")]
    action: Option<String>,

    /// Device delay (`latency:lanes`) or action delay seconds.
    #[arg(short = 'D', value_name = "delay")]
    delay: Option<String>,

    /// Panic fault function name.
    #[arg(short = 'p', value_name = "function")]
    panic_fn: Option<String>,

    /// Pool operation delay (`import`, `export`).
    #[arg(short = 'P', value_name = "op")]
    pool_delay: Option<String>,

    /// Duration in seconds for `-P` or `-I`.
    #[arg(short = 's', value_name = "seconds")]
    seconds: Option<u64>,

    /// Duration in TXGs for `-I`.
    #[arg(short = 'g', value_name = "txgs")]
    txgs: Option<u64>,

    /// Pipeline ready-stage delay in milliseconds.
    #[arg(short = 'E', value_name = "delay_ms")]
    ready_delay: Option<u64>,

    /// Ignore writes (simulate lost flush).
    #[arg(short = 'I')]
    ignore_writes: bool,

    /// Bookmark tuple (`objset:object:level:blkid` in hex).
    #[arg(short = 'b', value_name = "bookmark")]
    bookmark: Option<String>,

    /// Object type (`data`, `dnode`, `mos`, `mosdir`, `config`, `bpobj`, `spacemap`,
    /// `metaslab`, `errlog`).
    #[arg(short = 't', value_name = "type")]
    obj_type: Option<String>,

    /// Comma-separated 0-indexed DVA list (e.g. `0,2`).
    #[arg(short = 'C', value_name = "dvas")]
    dvas: Option<String>,

    /// Block level (default `0`).
    #[arg(short = 'l', value_name = "level")]
    level: Option<u8>,

    /// Logical range (`start,end`).
    #[arg(short = 'r', value_name = "range")]
    range: Option<String>,

    /// Quiet mode: print only the numeric handler ID.
    #[arg(short = 'q')]
    quiet: bool,

    /// Flush ARC cache (accepted metadata flag).
    #[arg(short = 'a')]
    flush_arc: bool,

    /// Remount underlying filesystem (accepted metadata flag).
    #[arg(short = 'm')]
    remount: bool,

    /// Unload associated pool (accepted metadata flag).
    #[arg(short = 'u')]
    unload: bool,

    /// Target pool name or object path.
    #[arg(value_name = "pool_or_object")]
    target: Option<String>,
}

fn format_list(engine: &FaultEngine, out: &mut dyn Write) {
    if engine.is_empty() {
        let _ = writeln!(out, "No handlers registered.");
        return;
    }
    let _ = writeln!(
        out,
        "{:<4} {:<13} {:<10} {:<10} {:<8} {:<10} TARGET",
        "ID", "TYPE", "ERROR", "IOTYPE", "FREQ", "HITS"
    );
    for rule in engine.list() {
        let _ = writeln!(
            out,
            "{:<4} {:<13} {:<10} {:<10} {:<8} {:<10} {}",
            rule.id,
            rule.target.type_label(),
            rule.error.as_str(),
            rule.io_type.as_str(),
            format_freq_ppm(rule.freq_ppm),
            rule.hits,
            rule.target.pool()
        );
    }
}

fn pool_from_path(object_path: &str) -> &str {
    let trimmed = object_path.trim_start_matches('/');
    trimmed.split('/').next().unwrap_or(trimmed)
}

fn build_rule(args: &ZinjectArgs) -> Result<InjectRule, InjectError> {
    let freq_ppm = match args.frequency.as_deref() {
        Some(f) => parse_freq_ppm(f)?,
        None => FREQ_SCALE,
    };
    let io_type = match args.io_type.as_deref() {
        Some(t) => ZioType::parse(t)?,
        None => ZioType::All,
    };
    let dva_mask = match args.dvas.as_deref() {
        Some(c) => parse_dva_mask(c)?,
        None => 0,
    };
    let range = match args.range.as_deref() {
        Some(r) => Some(parse_range_spec(r)?),
        None => None,
    };
    let level = args.level.unwrap_or(0);
    let target_str = args
        .target
        .as_deref()
        .ok_or(InjectError::InvalidArgument("missing pool or object name"))?;

    if let Some(func) = args.panic_fn.as_deref() {
        return Ok(InjectRule {
            id: 0,
            target: TargetKind::Panic {
                pool: target_str.to_owned(),
                function: func.to_owned(),
            },
            io_type,
            error: FaultErrno::Io,
            freq_ppm,
            hits: 0,
            active: true,
        });
    }

    if let Some(op_s) = args.pool_delay.as_deref() {
        let op = PoolDelayOp::parse(op_s)?;
        let seconds = args
            .seconds
            .ok_or(InjectError::InvalidArgument("-P requires -s <seconds>"))?;
        return Ok(InjectRule {
            id: 0,
            target: TargetKind::PoolDelay {
                pool: target_str.to_owned(),
                op,
                seconds,
            },
            io_type,
            error: FaultErrno::Noop,
            freq_ppm,
            hits: 0,
            active: true,
        });
    }

    if args.ignore_writes {
        let (duration_secs, txgs) = match (args.seconds, args.txgs) {
            (Some(_), Some(_)) => {
                return Err(InjectError::InvalidArgument(
                    "-s and -g are mutually exclusive with -I",
                ));
            }
            (Some(s), None) => (s, 0),
            (None, Some(g)) => (0, g),
            (None, None) => (30, 0),
        };
        return Ok(InjectRule {
            id: 0,
            target: TargetKind::IgnoreWrites {
                pool: target_str.to_owned(),
                duration_secs,
                txgs,
            },
            io_type: ZioType::Write,
            error: FaultErrno::Noop,
            freq_ppm,
            hits: 0,
            active: true,
        });
    }

    if let Some(dev) = args.device.as_deref() {
        if let Some(act_s) = args.action.as_deref() {
            let action = DeviceActionKind::parse(act_s)?;
            let delay_secs = args
                .delay
                .as_deref()
                .ok_or(InjectError::InvalidArgument("-A requires -D <delay secs>"))?
                .parse()
                .map_err(|_| InjectError::InvalidDelay)?;
            return Ok(InjectRule {
                id: 0,
                target: TargetKind::DeviceAction {
                    pool: target_str.to_owned(),
                    vdev_guid: 0,
                    device_name: dev.to_owned(),
                    action,
                    delay_secs,
                },
                io_type,
                error: FaultErrno::Noop,
                freq_ppm,
                hits: 0,
                active: true,
            });
        }
        if let Some(delay_s) = args.delay.as_deref() {
            let (latency_ms, lanes) = parse_delay_spec(delay_s)?;
            return Ok(InjectRule {
                id: 0,
                target: TargetKind::Delay {
                    pool: target_str.to_owned(),
                    vdev_guid: 0,
                    device_name: dev.to_owned(),
                    latency_ms,
                    lanes,
                },
                io_type,
                error: FaultErrno::Noop,
                freq_ppm,
                hits: 0,
                active: true,
            });
        }
        let label = match args.label.as_deref() {
            Some(l) => LabelRegion::parse(l)?,
            None => LabelRegion::None,
        };
        let error = match args.errno.as_deref() {
            Some(e) => FaultErrno::parse_device(e)?,
            None => FaultErrno::Nxio,
        };
        return Ok(InjectRule {
            id: 0,
            target: TargetKind::Device {
                pool: target_str.to_owned(),
                vdev_guid: 0,
                device_name: dev.to_owned(),
                label,
                failfast: args.failfast,
            },
            io_type,
            error,
            freq_ppm,
            hits: 0,
            active: true,
        });
    }

    if let Some(delay_ms) = args.ready_delay {
        return Ok(InjectRule {
            id: 0,
            target: TargetKind::ReadyDelay {
                pool: pool_from_path(target_str).to_owned(),
                object_path: target_str.to_owned(),
                range,
                level,
                delay_ms,
            },
            io_type,
            error: FaultErrno::Noop,
            freq_ppm,
            hits: 0,
            active: true,
        });
    }

    if let Some(bm) = args.bookmark.as_deref() {
        let (objset, object, b_level, blkid) = parse_bookmark(bm)?;
        let error = match args.errno.as_deref() {
            Some(e) => FaultErrno::parse_object(e)?,
            None => FaultErrno::Io,
        };
        return Ok(InjectRule {
            id: 0,
            target: TargetKind::Bookmark {
                pool: target_str.to_owned(),
                objset,
                object,
                level: b_level,
                blkid,
            },
            io_type,
            error,
            freq_ppm,
            hits: 0,
            active: true,
        });
    }

    if let Some(ot) = args.obj_type.as_deref() {
        let error = match args.errno.as_deref() {
            Some(e) => FaultErrno::parse_object(e)?,
            None => FaultErrno::Io,
        };
        return match ot {
            "data" => Ok(InjectRule {
                id: 0,
                target: TargetKind::Data {
                    pool: pool_from_path(target_str).to_owned(),
                    object_path: target_str.to_owned(),
                    objset: 0,
                    object: 0,
                    level,
                    range,
                    dva_mask,
                },
                io_type,
                error,
                freq_ppm,
                hits: 0,
                active: true,
            }),
            "dnode" => {
                if range.is_some() {
                    return Err(InjectError::InvalidArgument(
                        "-r is incompatible with -t dnode",
                    ));
                }
                Ok(InjectRule {
                    id: 0,
                    target: TargetKind::Dnode {
                        pool: pool_from_path(target_str).to_owned(),
                        object_path: target_str.to_owned(),
                        objset: 0,
                        object: 0,
                        level,
                        dva_mask,
                    },
                    io_type,
                    error,
                    freq_ppm,
                    hits: 0,
                    active: true,
                })
            }
            other => {
                let mos_type = MosType::parse(other)?;
                Ok(InjectRule {
                    id: 0,
                    target: TargetKind::Mos {
                        pool: target_str.to_owned(),
                        mos_type,
                    },
                    io_type,
                    error,
                    freq_ppm,
                    hits: 0,
                    active: true,
                })
            }
        };
    }

    Err(InjectError::InvalidArgument(
        "must specify one of -c, -d, -b, -t, -p, -P, -E, -I, or -l",
    ))
}

/// Runs `zinject` against an explicit [`FaultEngine`] instance.
pub fn run_with_engine(
    args: &[String],
    engine: &mut FaultEngine,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> ExitCode {
    // Support bare `zinject`, `zinject --list`, and `zinject -l` (list shorthand)
    // while keeping `-l <level>` available for object injection commands.
    if args.is_empty() || (args.len() == 1 && matches!(args[0].as_str(), "-l" | "--list")) {
        format_list(engine, out);
        return ExitCode::SUCCESS;
    }

    let argv = std::iter::once("zinject").chain(args.iter().map(String::as_str));
    let parsed = match ZinjectArgs::try_parse_from(argv) {
        Ok(p) => p,
        Err(e) => {
            if matches!(
                e.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                let _ = write!(out, "{e}");
                return ExitCode::SUCCESS;
            }
            let _ = write!(err, "{e}");
            return ExitCode::from(2);
        }
    };

    if parsed.list {
        format_list(engine, out);
        return ExitCode::SUCCESS;
    }

    if let Some(cancel) = parsed.cancel.as_deref() {
        if cancel == "all" {
            let n = engine.cancel_all();
            let _ = writeln!(out, "removed all {n} registered handlers");
            return ExitCode::SUCCESS;
        }
        let Ok(id) = cancel.parse::<u64>() else {
            let _ = writeln!(err, "invalid handler id '{cancel}'");
            return ExitCode::FAILURE;
        };
        return match engine.cancel(id) {
            Ok(_) => {
                let _ = writeln!(out, "removed handler {id}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                let _ = writeln!(err, "cannot remove handler {id}: {e}");
                ExitCode::FAILURE
            }
        };
    }

    let rule = match build_rule(&parsed) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(err, "zinject: {e}");
            return ExitCode::FAILURE;
        }
    };
    match engine.add_rule(rule) {
        Ok(id) => {
            if parsed.quiet {
                let _ = writeln!(out, "{id}");
            } else {
                let _ = writeln!(out, "Added handler {id}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            let _ = writeln!(err, "zinject: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Runs `zinject` against the process-local [`FaultEngine`].
pub fn run(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> ExitCode {
    let mut engine = GLOBAL_ENGINE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    run_with_engine(args, &mut engine, out, err)
}
