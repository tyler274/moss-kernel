#![forbid(unsafe_code)]

pub mod bench_simd;
pub mod dev_zfs;
pub mod format;
pub mod key;
pub mod redteam;
pub mod zdb;
pub mod zfs;
pub mod zpool;
pub mod ztest;
pub mod zts;

use std::env;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use moss_zfs::{BlockDevice, BlockDeviceMut, FileDevice, ZfsError};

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
    match dispatch(&args, &mut stdout, &mut stderr) {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => code,
    }
}

/// Dispatch `args` (including `argv[0]`) into `zdb`, `zpool`, `zfs`, or `ztest`.
pub fn dispatch(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> Result<(), ExitCode> {
    let prog = args
        .first()
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("moss-zfs");

    let (applet, rest) = match prog {
        "zdb" | "zpool" | "zfs" | "ztest" | "redteam-audit" | "zts-suite" | "bench-simd"
        | "dev-zfs-frame" => (prog, args.get(1..).unwrap_or(&[])),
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
                "zdb" | "zpool" | "zfs" | "ztest" | "redteam-audit" | "zts-suite"
                | "bench-simd" | "dev-zfs-frame" => (sub, args.get(2..).unwrap_or(&[])),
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
                && (msg.starts_with("usage: zpool get ") || msg.starts_with("usage: zpool set "))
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
    "usage: moss-zfs <zdb|zpool|zfs|ztest|redteam-audit|zts-suite|bench-simd|dev-zfs-frame> [args...]"
}
