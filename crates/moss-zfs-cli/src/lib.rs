#![forbid(unsafe_code)]

pub mod bench_simd;
pub mod dev_zfs;
pub mod format;
pub mod key;
pub mod redteam;
pub mod zdb;
pub mod zfs;
pub mod zhack;
pub mod zinject;
pub mod zpool;
pub mod zstream;
pub mod ztest;
pub mod zts;

use std::env;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use clap::error::ErrorKind;
use clap::{ArgMatches, CommandFactory, Parser};
use moss_zfs::{BlockDevice, BlockDeviceMut, FileDevice, ZfsError};

/// Parse `args` with `clap` without panicking or coloring output.
///
/// Returns `Ok(None)` when `-h`/`--help` or `-V`/`--version` was rendered to `out`.
pub(crate) fn parse_clap<T: Parser>(
    bin: &str,
    args: &[String],
    out: &mut dyn Write,
) -> Result<Option<T>, String> {
    let argv = std::iter::once(bin).chain(args.iter().map(String::as_str));
    match T::try_parse_from(argv) {
        Ok(parsed) => Ok(Some(parsed)),
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            let _ = write!(out, "{err}");
            Ok(None)
        }
        Err(err) => Err(err.to_string()),
    }
}

/// Parse `args` with `clap` and return both the typed struct and raw [`ArgMatches`]
/// (used to recover exact interleaved positions via `indices_of`).
pub(crate) fn parse_clap_with_matches<T: Parser + CommandFactory>(
    bin: &str,
    args: &[String],
    out: &mut dyn Write,
) -> Result<Option<(T, ArgMatches)>, String> {
    let argv = std::iter::once(bin).chain(args.iter().map(String::as_str));
    let cmd = T::command().no_binary_name(false);
    let matches = match cmd.try_get_matches_from(argv) {
        Ok(m) => m,
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            let _ = write!(out, "{err}");
            return Ok(None);
        }
        Err(err) => return Err(err.to_string()),
    };
    let parsed = T::from_arg_matches(&matches).map_err(|e| e.to_string())?;
    Ok(Some((parsed, matches)))
}

/// Reconstruct interleaved `-s` (ascending) and `-S` (descending) sort keys in exact CLI order.
pub(crate) fn ordered_sort_keys(
    matches: &ArgMatches,
    asc_id: &str,
    desc_id: &str,
    normalize: fn(&str) -> Result<String, String>,
) -> Result<Vec<(String, bool)>, String> {
    let mut indexed: Vec<(usize, &str, bool)> = Vec::new();
    for (id, desc) in [(asc_id, false), (desc_id, true)] {
        if let (Some(indices), Some(vals)) =
            (matches.indices_of(id), matches.get_many::<String>(id))
        {
            for (idx, val) in indices.zip(vals) {
                indexed.push((idx, val.as_str(), desc));
            }
        }
    }
    indexed.sort_by_key(|&(idx, _, _)| idx);
    indexed
        .into_iter()
        .map(|(_, val, desc)| Ok((normalize(val)?, desc)))
        .collect()
}

/// Read-only wrapper around [`FileDevice`] implementing [`BlockDeviceMut`] fail-closed so
/// non-repair scrub / `zdb -bbcc` works on `0444` / read-only pool images.
pub struct ReadOnlyScrubDevice(pub FileDevice);

impl BlockDevice for ReadOnlyScrubDevice {
    fn size(&self) -> u64 {
        self.0.size()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ZfsError> {
        self.0.read_at(offset, buf)
    }
}

impl BlockDeviceMut for ReadOnlyScrubDevice {
    fn write_at(&mut self, _offset: u64, _data: &[u8]) -> Result<(), ZfsError> {
        Err(ZfsError::ReadOnlyDataset)
    }

    fn flush(&mut self) -> Result<(), ZfsError> {
        Ok(())
    }
}

/// Run the multi-call `moss-zfs` CLI using process arguments.
pub fn run_from_env() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let stdin_bytes = if should_read_stdin(&args) {
        use std::io::Read;
        let mut buf = Vec::new();
        let _ = io::stdin().lock().read_to_end(&mut buf);
        buf
    } else {
        Vec::new()
    };
    match dispatch_with_stdin(&args, &stdin_bytes, &mut stdout, &mut stderr) {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => code,
    }
}

fn should_read_stdin(args: &[String]) -> bool {
    let prog = args
        .first()
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("moss-zfs");
    let (applet, rest) = if matches!(prog, "zstream" | "zstreamdump") {
        (prog, args.get(1..).unwrap_or(&[]))
    } else if matches!(
        args.get(1).map(String::as_str),
        Some("zstream" | "zstreamdump")
    ) {
        (args[1].as_str(), args.get(2..).unwrap_or(&[]))
    } else {
        return false;
    };
    if rest.is_empty()
        || rest
            .iter()
            .any(|a| matches!(a.as_str(), "-h" | "--help" | "-V" | "--version"))
    {
        return false;
    }
    if applet == "zstream" && matches!(rest.first().map(String::as_str), Some("token")) {
        return false;
    }
    // Skip reading stdin when `zstreamdump` / `zstream dump` receives a file path.
    if applet == "zstreamdump" {
        return !rest.iter().any(|a| !a.starts_with('-'));
    }
    if matches!(rest.first().map(String::as_str), Some("dump" | "redup")) {
        return !rest[1..].iter().any(|a| !a.starts_with('-'));
    }
    true
}

/// Dispatch `args` (including `argv[0]`) with an empty stdin slice.
pub fn dispatch(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> Result<(), ExitCode> {
    dispatch_with_stdin(args, &[], out, err)
}

/// Dispatch `args` (including `argv[0]`) into all 8 OpenZFS multicall applets
/// (`zdb`, `zpool`, `zfs`, `ztest`, `zhack`, `zinject`, `zstream`, `zstreamdump`)
/// plus Moss utility applets (`redteam-audit`, `zts-suite`, `bench-simd`, `dev-zfs-frame`).
pub fn dispatch_with_stdin(
    args: &[String],
    stdin: &[u8],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<(), ExitCode> {
    let prog = args
        .first()
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("moss-zfs");

    let (applet, rest) = match prog {
        "zdb" | "zpool" | "zfs" | "ztest" | "zhack" | "zinject" | "zstream" | "zstreamdump"
        | "redteam-audit" | "zts-suite" | "bench-simd" | "dev-zfs-frame" => {
            (prog, args.get(1..).unwrap_or(&[]))
        }
        _ => {
            let Some(sub) = args.get(1).map(String::as_str) else {
                let _ = writeln!(err, "{}", usage());
                return Err(ExitCode::from(2));
            };
            match sub {
                "-h" | "--help" => {
                    let _ = writeln!(out, "{}", usage());
                    return Ok(());
                }
                "-V" | "--version" => {
                    let _ = writeln!(out, "moss-zfs {}", env!("CARGO_PKG_VERSION"));
                    return Ok(());
                }
                "zdb" | "zpool" | "zfs" | "ztest" | "zhack" | "zinject" | "zstream"
                | "zstreamdump" | "redteam-audit" | "zts-suite" | "bench-simd"
                | "dev-zfs-frame" => (sub, args.get(2..).unwrap_or(&[])),
                other => {
                    let _ = writeln!(err, "unknown subcommand `{other}`\n{}", usage());
                    return Err(ExitCode::from(2));
                }
            }
        }
    };

    let res = match applet {
        "zdb" => zdb::run(rest, out),
        "zpool" => zpool::run(rest, out),
        "zfs" => zfs::run(rest, out),
        "ztest" => ztest::run(rest, out),
        "zhack" => zhack::run(rest, out),
        "zinject" => {
            let code = zinject::run(rest, out, err);
            return if code == ExitCode::SUCCESS {
                Ok(())
            } else {
                Err(code)
            };
        }
        "zstream" => {
            let code = zstream::run_zstream(rest, stdin, out, err);
            return if code == ExitCode::SUCCESS {
                Ok(())
            } else {
                Err(code)
            };
        }
        "zstreamdump" => {
            let code = zstream::run_zstreamdump(rest, stdin, out, err);
            return if code == ExitCode::SUCCESS {
                Ok(())
            } else {
                Err(code)
            };
        }
        "redteam-audit" => redteam::run(rest, out),
        "zts-suite" => zts::run(rest, out),
        "bench-simd" => bench_simd::run(rest, out),
        "dev-zfs-frame" => dev_zfs::run(rest, out),
        _ => unreachable!(),
    };

    match res {
        Ok(()) => Ok(()),
        Err(msg) => {
            let _ = writeln!(err, "{applet}: {msg}");
            // OpenZFS ZTS `zpool_get_001_pos` / `zpool_set_001_pos` require exit 2 on usage.
            if applet == "zpool"
                && (msg.starts_with("usage: zpool get ")
                    || msg.starts_with("usage: zpool set ")
                    || msg.contains("Usage: zpool get")
                    || msg.contains("Usage: zpool set"))
            {
                Err(ExitCode::from(2))
            } else {
                Err(ExitCode::FAILURE)
            }
        }
    }
}

/// Format byte counts either as exact integer (`parseable == true`) or human-readable IEC units.
#[must_use]
pub fn format_bytes(bytes: u64, parseable: bool) -> String {
    if parseable {
        return format!("{bytes}");
    }
    const UNITS: [&str; 5] = ["B", "K", "M", "G", "T"];
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes}B")
    } else {
        format!("{val:.1}{}", UNITS[idx])
    }
}

fn usage() -> &'static str {
    "usage: moss-zfs <zdb|zpool|zfs|ztest|zhack|zinject|zstream|zstreamdump|redteam-audit|zts-suite|bench-simd|dev-zfs-frame> [args...]"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clap_multicall_exit_codes_and_interleaved_sort_keys() {
        // 1. argv[0] multi-call dispatch and help output to stdout with exit 0 for all 8 applets.
        for applet in [
            "zdb",
            "zpool",
            "zfs",
            "ztest",
            "zhack",
            "zinject",
            "zstream",
            "zstreamdump",
        ] {
            let args = vec![String::from(applet), String::from("--help")];
            let mut out = Vec::new();
            let mut err = Vec::new();
            assert!(
                dispatch(&args, &mut out, &mut err).is_ok(),
                "{applet} --help"
            );
            assert!(!out.is_empty(), "{applet} --help should print to stdout");
            assert!(err.is_empty(), "{applet} --help should not print to stderr");
        }

        // 2. Exit code 2 for zpool get / zpool set usage errors vs exit code 1 for others.
        let mut out = Vec::new();
        let mut err = Vec::new();
        let get_args = vec![String::from("zpool"), String::from("get")];
        assert_eq!(
            dispatch(&get_args, &mut out, &mut err),
            Err(ExitCode::from(2))
        );
        let set_args = vec![String::from("zpool"), String::from("set")];
        assert_eq!(
            dispatch(&set_args, &mut out, &mut err),
            Err(ExitCode::from(2))
        );
        let bad_zdb = vec![
            String::from("zdb"),
            String::from("-Aqu"),
            String::from("x.img"),
        ];
        assert_eq!(
            dispatch(&bad_zdb, &mut out, &mut err),
            Err(ExitCode::FAILURE)
        );

        // 3. Interleaved `-s` / `-S` order reconstruction via ArgMatches::indices_of.
        #[derive(Parser)]
        struct SortProbe {
            #[arg(short = 's', id = "sort_asc", action = clap::ArgAction::Append)]
            _asc: Vec<String>,
            #[arg(short = 'S', id = "sort_desc", action = clap::ArgAction::Append)]
            _desc: Vec<String>,
        }
        let matches = SortProbe::command()
            .try_get_matches_from(["probe", "-s", "used", "-S", "name", "-s", "creation"])
            .expect("parse interleaved sort flags");
        let ordered = ordered_sort_keys(&matches, "sort_asc", "sort_desc", |s| Ok(String::from(s)))
            .expect("ordered sort keys");
        assert_eq!(
            ordered,
            vec![
                (String::from("used"), false),
                (String::from("name"), true),
                (String::from("creation"), false),
            ]
        );
    }
}
