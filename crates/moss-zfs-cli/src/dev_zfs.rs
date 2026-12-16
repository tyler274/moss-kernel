//! `dev-zfs-frame` applet: builds, decodes, and round-trip verifies
//! `DevZfsTransportCodec` frames matching Moss's `/dev/zfs` (`ReservedMajors::Zfs = 230`)
//! `write`+`read` / `ioctl` wire protocol.

use std::fs;
use std::io::Write;
use std::path::Path;

use moss_zfs_ioctl::{
    DevZfsTransportCodec, PoolExportReq, PoolImportReq, PoolScanReq, PoolStatsReq, ScanMode,
    ZfsIoctlRequest,
};

/// Execute `moss-zfs dev-zfs-frame (--encode <cmd> --pool <name> | --roundtrip <hex-or-file>) [--json]`.
pub fn run(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let mut encode_cmd: Option<String> = None;
    let mut pool_name: Option<String> = None;
    let mut roundtrip_input: Option<String> = None;
    let mut json = false;
    let mut seq: u32 = 1;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--encode" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| String::from("--encode requires a command name"))?;
                encode_cmd = Some(v.clone());
            }
            "--pool" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| String::from("--pool requires a pool/dataset name"))?;
                pool_name = Some(v.clone());
            }
            "--roundtrip" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    String::from("--roundtrip requires a hex string or file path")
                })?;
                roundtrip_input = Some(v.clone());
            }
            "--seq" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| String::from("--seq requires a u32"))?;
                seq = v.parse().map_err(|_| format!("invalid --seq `{v}`"))?;
            }
            "-h" | "--help" => {
                writeln!(
                    out,
                    "usage: dev-zfs-frame (--encode <cmd> --pool <name> | --roundtrip <hex-or-file>) [--seq <n>] [--json]"
                )
                .map_err(|e| format!("write: {e}"))?;
                return Ok(());
            }
            other => return Err(format!("unknown dev-zfs-frame flag `{other}`")),
        }
        i += 1;
    }

    match (encode_cmd, roundtrip_input) {
        (Some(cmd), None) => {
            let pool = pool_name.ok_or_else(|| String::from("--encode requires --pool <name>"))?;
            let req = build_request(&cmd, &pool)?;
            let frame = DevZfsTransportCodec::encode_request(&req, seq, 0)
                .map_err(|e| format!("encode_request: {e:?}"))?;
            let (hdr, decoded) = DevZfsTransportCodec::decode_request(&frame)
                .map_err(|e| format!("decode_request self-check: {e:?}"))?;
            let reencoded = DevZfsTransportCodec::encode_request(&decoded, hdr.seq, hdr.flags)
                .map_err(|e| format!("re-encode self-check: {e:?}"))?;
            let roundtrip_ok = reencoded == frame;
            if !roundtrip_ok {
                return Err(String::from("dev-zfs-frame self-roundtrip mismatch"));
            }
            emit_frame(
                out,
                &format!("{:?}", decoded.cmd()),
                decoded.cmd() as u32,
                hdr.seq,
                &frame,
                roundtrip_ok,
                json,
            )
        }
        (None, Some(input)) => {
            let raw = load_hex_or_file(&input)?;
            let (hdr, decoded) = DevZfsTransportCodec::decode_request(&raw)
                .map_err(|e| format!("decode_request: {e:?}"))?;
            let reencoded = DevZfsTransportCodec::encode_request(&decoded, hdr.seq, hdr.flags)
                .map_err(|e| format!("encode_request: {e:?}"))?;
            let roundtrip_ok = reencoded == raw;
            if !roundtrip_ok {
                return Err(String::from("dev-zfs-frame roundtrip byte mismatch"));
            }
            emit_frame(
                out,
                &format!("{:?}", decoded.cmd()),
                decoded.cmd() as u32,
                hdr.seq,
                &raw,
                roundtrip_ok,
                json,
            )
        }
        (Some(_), Some(_)) => Err(String::from(
            "specify either --encode or --roundtrip, not both",
        )),
        (None, None) => Err(String::from(
            "usage: dev-zfs-frame (--encode <cmd> --pool <name> | --roundtrip <hex-or-file>) [--json]",
        )),
    }
}

fn build_request(cmd: &str, pool: &str) -> Result<ZfsIoctlRequest, String> {
    let norm = cmd.to_ascii_lowercase().replace('-', "_");
    match norm.as_str() {
        "pool_import" | "import" | "zfs_ioc_pool_import" => {
            Ok(ZfsIoctlRequest::PoolImport(PoolImportReq {
                pool_name: pool.to_string(),
                pool_guid: 0,
                readonly: true,
            }))
        }
        "pool_export" | "export" | "zfs_ioc_pool_export" => {
            Ok(ZfsIoctlRequest::PoolExport(PoolExportReq {
                pool_name: pool.to_string(),
                force: false,
            }))
        }
        "pool_stats" | "stats" | "zfs_ioc_pool_stats" => {
            Ok(ZfsIoctlRequest::PoolStats(PoolStatsReq {
                pool_name: pool.to_string(),
            }))
        }
        "pool_scrub" | "scrub" | "zfs_ioc_pool_scrub" => {
            Ok(ZfsIoctlRequest::PoolScrub(PoolScanReq {
                pool_name: pool.to_string(),
                mode: ScanMode::ScrubVerify,
            }))
        }
        "objset_stats" | "zfs_ioc_objset_stats" => {
            Ok(ZfsIoctlRequest::ObjsetStats(pool.to_string()))
        }
        "dataset_list_next" | "zfs_ioc_dataset_list_next" => {
            Ok(ZfsIoctlRequest::DatasetListNext(pool.to_string()))
        }
        "snapshot_list_next" | "zfs_ioc_snapshot_list_next" => {
            Ok(ZfsIoctlRequest::SnapshotListNext(pool.to_string()))
        }
        "destroy" | "zfs_ioc_destroy" => Ok(ZfsIoctlRequest::Destroy(pool.to_string())),
        "unload_key" | "zfs_ioc_unload_key" => Ok(ZfsIoctlRequest::UnloadKey(pool.to_string())),
        _ => Err(format!(
            "unsupported dev-zfs-frame --encode command `{cmd}`"
        )),
    }
}

fn load_hex_or_file(input: &str) -> Result<Vec<u8>, String> {
    let p = Path::new(input);
    if p.is_file() {
        return fs::read(p).map_err(|e| format!("read `{input}`: {e}"));
    }
    let clean: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.is_empty() || !clean.len().is_multiple_of(2) {
        return Err(format!("invalid hex frame `{input}`"));
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).map_err(|_| String::from("non-utf8 hex"))?;
        let b = u8::from_str_radix(s, 16).map_err(|_| format!("invalid hex byte `{s}`"))?;
        out.push(b);
    }
    Ok(out)
}

fn emit_frame(
    out: &mut dyn Write,
    cmd_name: &str,
    cmd_code: u32,
    seq: u32,
    frame: &[u8],
    roundtrip_ok: bool,
    json: bool,
) -> Result<(), String> {
    let mut hex = String::with_capacity(frame.len() * 2);
    for b in frame {
        hex.push_str(&format!("{b:02x}"));
    }
    if json {
        writeln!(
            out,
            "{{\"cmd\":\"{cmd_name}\",\"cmd_code\":{cmd_code},\"seq\":{seq},\"frame_len\":{},\"roundtrip_ok\":{roundtrip_ok},\"hex\":\"{hex}\"}}",
            frame.len()
        )
        .map_err(|e| format!("write: {e}"))
    } else {
        writeln!(
            out,
            "cmd={cmd_name} cmd_code=0x{cmd_code:04x} seq={seq} len={} roundtrip_ok={roundtrip_ok} hex={hex}",
            frame.len()
        )
        .map_err(|e| format!("write: {e}"))
    }
}
