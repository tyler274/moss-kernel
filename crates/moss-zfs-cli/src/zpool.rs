//! `zpool` applet: `list`, `status`, `import`, `scrub`, and `get`.

use std::io::Write;

use clap::{ArgAction, ArgMatches, CommandFactory, FromArgMatches, Parser, Subcommand};
use moss_zfs::{
    BlockDevice, BlockDeviceMut, DatasetInfo, DatasetKey, FileDevice, FileDeviceMut, RaidzVdev,
    ScrubReport, ZfsDatasetWriter, ZfsError, ZfsPool, probe_vdev, scrub_pool, scrub_pool_with_keys,
    vdev_label_offset,
};
use moss_zfs_ioctl::{
    DevZfsTransportCodec, PoolImportReq, PoolScanFunc, PoolScanReq, PoolTrimReq, TrimCmd,
    ZfsIoctlRequest,
};

use crate::key::SecretKeyMaterial;
use crate::{ReadOnlyScrubDevice, format_bytes, ordered_sort_keys, parse_clap};

#[derive(Debug, Parser)]
#[command(name = "zpool", about = "Manage OpenZFS pool images")]
struct ZpoolCli {
    #[command(subcommand)]
    cmd: ZpoolCmd,
}

#[derive(Debug, Subcommand)]
enum ZpoolCmd {
    Create(CreateArgs),
    List(ListArgs),
    Status(StatusArgs),
    Import(ImportArgs),
    Export(ExportArgs),
    Iostat(IostatArgs),
    Trim(TrimArgs),
    #[command(disable_help_flag = true)]
    Scrub(ScrubArgs),
    Get(GetArgs),
    Set(SetArgs),
    History(HistoryArgs),
    Labelclear(LabelclearArgs),
}

#[derive(Debug, Parser)]
#[command(name = "zpool list")]
struct ListArgs {
    #[arg(short = 'H')]
    scripted: bool,
    #[arg(short = 'p')]
    parseable: bool,
    #[arg(short = 'o')]
    columns: Option<String>,
    #[arg(short = 's', id = "sort_asc", action = ArgAction::Append)]
    sort_asc: Vec<String>,
    #[arg(short = 'S', id = "sort_desc", action = ArgAction::Append)]
    sort_desc: Vec<String>,
    #[arg(required = true)]
    images: Vec<String>,
}

#[derive(Debug, Parser)]
struct StatusArgs {
    #[arg(short = 'x')]
    only_unhealthy: bool,
    #[arg(short = 'v')]
    verbose: bool,
    #[arg(short = 'D')]
    dedup_status: bool,
    #[arg(short = 'L')]
    _deref: bool,
    #[arg(required = true)]
    images: Vec<String>,
}

#[derive(Debug, Parser)]
struct CreateArgs {
    #[arg(short = 'f')]
    force: bool,
    #[arg(short = 'o', action = ArgAction::Append)]
    pool_opts: Vec<String>,
    #[arg(short = 'O', action = ArgAction::Append)]
    _fs_opts: Vec<String>,
    #[arg(short = 'm')]
    _mountpoint: Option<String>,
    pos: Vec<String>,
}

#[derive(Debug, Parser)]
struct ImportArgs {
    #[arg(short = 'N')]
    no_mount: bool,
    #[arg(short = 'a')]
    import_all: bool,
    #[arg(long)]
    json: bool,
    #[arg(short = 'f')]
    _force: bool,
    #[arg(short = 'd')]
    search_dir: Option<String>,
    #[arg(short = 'o', action = ArgAction::Append)]
    _opts: Vec<String>,
    images: Vec<String>,
}

#[derive(Debug, Parser)]
struct ScrubArgs {
    #[arg(long)]
    repair: bool,
    #[arg(short = 'p')]
    pause: bool,
    #[arg(short = 's')]
    stop: bool,
    #[arg(short = 'w')]
    wait: bool,
    #[arg(long)]
    json: bool,
    #[arg(long = "key", visible_alias = "raw-key-file")]
    raw_key_path: Option<String>,
    #[arg(long)]
    passphrase: Option<String>,
    #[arg(required = true)]
    images: Vec<String>,
}

#[derive(Debug, Parser)]
struct GetArgs {
    #[arg(short = 'H')]
    scripted: bool,
    #[arg(short = 'p')]
    parseable: bool,
    #[arg(short = 'o')]
    fields: Option<String>,
    pos: Vec<String>,
}

#[derive(Debug, Parser)]
struct SetArgs {
    pos: Vec<String>,
}

#[derive(Debug, Parser)]
struct ExportArgs {
    #[arg(short = 'f')]
    force: bool,
    #[arg(required = true)]
    images: Vec<String>,
}

#[derive(Debug, Parser)]
struct IostatArgs {
    #[arg(short = 'H')]
    scripted: bool,
    #[arg(short = 'p')]
    parseable: bool,
    #[arg(short = 'v')]
    _verbose: bool,
    #[arg(required = true)]
    images: Vec<String>,
}

#[derive(Debug, Parser)]
struct TrimArgs {
    #[arg(short = 'c')]
    cancel: bool,
    #[arg(short = 's')]
    suspend: bool,
    #[arg(short = 'w')]
    _wait: bool,
    #[arg(short = 'r')]
    rate: Option<String>,
    pos: Vec<String>,
}

#[derive(Debug, Parser)]
struct HistoryArgs {
    #[arg(short = 'l', action = ArgAction::Count)]
    long_fmt: u8,
    #[arg(short = 'i', action = ArgAction::Count)]
    internal_fmt: u8,
    #[arg(required = true)]
    images: Vec<String>,
}

#[derive(Debug, Parser)]
struct LabelclearArgs {
    #[arg(short = 'f')]
    force: bool,
    #[arg(required = true)]
    vdevs: Vec<String>,
}

pub fn run(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    if args.is_empty() {
        return Err(String::from(
            "usage: zpool <create|list|status|import|export|iostat|trim|scrub|get|set|history|labelclear> [args...] <pool.img...>",
        ));
    }
    // Preserve exact interleaved `-s`/`-S` order on `zpool list` via `ArgMatches::indices_of`.
    if args.first().map(String::as_str) == Some("list") {
        let cmd = ListArgs::command().no_binary_name(false);
        let argv = std::iter::once("zpool list").chain(args[1..].iter().map(String::as_str));
        let matches: ArgMatches = match cmd.try_get_matches_from(argv) {
            Ok(m) => m,
            Err(err)
                if matches!(
                    err.kind(),
                    clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
                ) =>
            {
                let _ = write!(out, "{err}");
                return Ok(());
            }
            Err(err) => return Err(err.to_string()),
        };
        let parsed = ListArgs::from_arg_matches(&matches).map_err(|e| e.to_string())?;
        let sort_keys = ordered_sort_keys(&matches, "sort_asc", "sort_desc", pool_list_property)?;
        return cmd_list(parsed, sort_keys, out);
    }
    let Some(cli) = parse_clap::<ZpoolCli>("zpool", args, out)? else {
        return Ok(());
    };
    match cli.cmd {
        ZpoolCmd::Create(a) => cmd_create(a, out),
        ZpoolCmd::List(_) => unreachable!("handled above"),
        ZpoolCmd::Status(a) => cmd_status(a, out),
        ZpoolCmd::Import(a) => cmd_import(a, out),
        ZpoolCmd::Export(a) => cmd_export(a, out),
        ZpoolCmd::Iostat(a) => cmd_iostat(a, out),
        ZpoolCmd::Trim(a) => cmd_trim(a, out),
        ZpoolCmd::Scrub(a) => cmd_scrub(a, out),
        ZpoolCmd::Get(a) => cmd_get(a, out),
        ZpoolCmd::Set(a) => cmd_set(a, out),
        ZpoolCmd::History(a) => cmd_history(a, out),
        ZpoolCmd::Labelclear(a) => cmd_labelclear(a, out),
    }
}

fn pool_size_alloc_free(pool: &ZfsPool<&FileDevice>) -> (u64, u64, u64) {
    let asize = pool
        .probe()
        .best_label()
        .config
        .vdev_tree
        .asize
        .unwrap_or(0);
    let pool_name = &pool.probe().best_label().config.name;
    let alloc = pool
        .list_datasets()
        .ok()
        .and_then(|ds| ds.into_iter().find(|d| d.name == *pool_name))
        .map_or(0, |d| d.used_bytes);
    let free = asize.saturating_sub(alloc);
    (asize, alloc, free)
}

fn pool_list_property(property: &str) -> Result<String, String> {
    let key = property.trim().to_ascii_lowercase();
    match key.as_str() {
        "name" | "size" | "alloc" | "free" | "cap" | "capacity" | "health" | "guid" | "txg"
        | "ashift" | "altroot" => Ok(key),
        _ => Err(format!("unsupported zpool property `{property}`")),
    }
}

struct PoolListRow {
    name: String,
    size: u64,
    alloc: u64,
    free: u64,
    cap: u64,
    health: &'static str,
    guid: u64,
    txg: u64,
    ashift: u64,
    altroot: String,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum PoolListValue<'a> {
    Text(&'a str),
    Num(u64),
}

impl PoolListRow {
    fn value(&self, col: &str) -> PoolListValue<'_> {
        match col {
            "name" => PoolListValue::Text(&self.name),
            "size" => PoolListValue::Num(self.size),
            "alloc" => PoolListValue::Num(self.alloc),
            "free" => PoolListValue::Num(self.free),
            "cap" | "capacity" => PoolListValue::Num(self.cap),
            "health" => PoolListValue::Text(self.health),
            "guid" => PoolListValue::Num(self.guid),
            "txg" => PoolListValue::Num(self.txg),
            "ashift" => PoolListValue::Num(self.ashift),
            "altroot" => PoolListValue::Text(&self.altroot),
            _ => unreachable!("validated zpool list property"),
        }
    }
}

fn cmd_list(
    parsed: ListArgs,
    sort_keys: Vec<(String, bool)>,
    out: &mut dyn Write,
) -> Result<(), String> {
    let scripted = parsed.scripted;
    let parseable = parsed.parseable;
    let cols: Vec<String> = match parsed.columns {
        Some(spec) => spec
            .split(',')
            .map(pool_list_property)
            .collect::<Result<_, _>>()?,
        None => vec![
            "name".into(),
            "size".into(),
            "alloc".into(),
            "free".into(),
            "health".into(),
        ],
    };
    let images = parsed.images;

    if !scripted {
        let headers: Vec<String> = cols.iter().map(|c| c.to_uppercase()).collect();
        let _ = writeln!(out, "{}", headers.join("\t"));
    }

    let mut rows: Vec<PoolListRow> = Vec::with_capacity(images.len());
    for img in &images {
        let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
        let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
        let cfg = &pool.probe().best_label().config;
        let (size, alloc, free) = pool_size_alloc_free(&pool);
        let cap = (alloc * 100).checked_div(size).unwrap_or(0);
        let health = if pool.probe().valid_label_count() == 4 {
            "ONLINE"
        } else {
            "DEGRADED"
        };
        let altroot = pool
            .pool_props()
            .ok()
            .and_then(|props| props.get("altroot").cloned())
            .unwrap_or_else(|| String::from("-"));
        rows.push(PoolListRow {
            name: cfg.name.clone(),
            size,
            alloc,
            free,
            cap,
            health,
            guid: cfg.pool_guid,
            txg: pool.probe().active_uberblock.uberblock.txg,
            ashift: pool.probe().ashift,
            altroot,
        });
    }

    if !sort_keys.is_empty() {
        rows.sort_by(|a, b| {
            for (key, descending) in &sort_keys {
                let ord = if *descending {
                    b.value(key).cmp(&a.value(key))
                } else {
                    a.value(key).cmp(&b.value(key))
                };
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
            a.name.cmp(&b.name)
        });
    }

    for row in rows {
        let mut fields = Vec::with_capacity(cols.len());
        for col in &cols {
            let val = match col.as_str() {
                "name" => row.name.clone(),
                "size" => format_bytes(row.size, parseable),
                "alloc" => format_bytes(row.alloc, parseable),
                "free" => format_bytes(row.free, parseable),
                "cap" | "capacity" => {
                    if parseable {
                        format!("{}", row.cap)
                    } else {
                        format!("{}%", row.cap)
                    }
                }
                "health" => String::from(row.health),
                "guid" => format!("{}", row.guid),
                "txg" => format!("{}", row.txg),
                "ashift" => format!("{}", row.ashift),
                "altroot" => row.altroot.clone(),
                _ => unreachable!("validated zpool list property"),
            };
            fields.push(val);
        }
        let _ = writeln!(out, "{}", fields.join("\t"));
    }
    Ok(())
}

fn cmd_status(parsed: StatusArgs, out: &mut dyn Write) -> Result<(), String> {
    let only_unhealthy = parsed.only_unhealthy;
    let verbose = parsed.verbose;
    let dedup_status = parsed.dedup_status;
    let images = parsed.images;
    let mut any_unhealthy = false;
    for img in &images {
        let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
        let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
        let cfg = &pool.probe().best_label().config;
        let pool_name = cfg.name.clone();
        let vdev_name = cfg.vdev_tree.path.clone().unwrap_or_else(|| img.clone());
        let labels_ok = pool.probe().valid_label_count() == 4;
        let datasets = pool
            .list_datasets()
            .map_err(|e| format!("list datasets `{img}`: {e}"))?;
        drop(pool);

        let scrub_rep = if verbose || dedup_status {
            let mut ro_dev = ReadOnlyScrubDevice(dev);
            Some(scrub_pool(&mut ro_dev, false).map_err(|e| format!("status -v `{img}`: {e}"))?)
        } else {
            None
        };
        let err_count = scrub_rep.as_ref().map_or(0, |r| {
            r.checksum_errors + r.io_errors + r.unrecoverable_errors
        });
        let healthy = labels_ok && err_count == 0;
        if only_unhealthy && healthy {
            continue;
        }
        if !healthy {
            any_unhealthy = true;
        }
        let state = if healthy { "ONLINE" } else { "DEGRADED" };

        let _ = writeln!(out, "  pool: {pool_name}");
        let _ = writeln!(out, " state: {state}");
        let _ = writeln!(out, "config:\n");
        let _ = writeln!(out, "\tNAME        STATE     READ WRITE CKSUM");
        let _ = writeln!(
            out,
            "\t{pool_name:<11} {state:<9}    0     0 {err_count:>5}"
        );
        let _ = writeln!(
            out,
            "\t  {vdev_name:<9} {state:<9}    0     0 {err_count:>5}\n"
        );
        if let Some(rep) = scrub_rep {
            let _ = writeln!(
                out,
                "  scan: scrub repaired {} in 00:00:00 with {} errors (blocks={})",
                rep.repaired_bytes, rep.checksum_errors, rep.blocks_examined
            );
            if dedup_status {
                let _ = writeln!(out, "  dedup: no DDT entries");
            }
            if err_count > 0 {
                let _ = writeln!(
                    out,
                    "errors: Permanent errors have been detected in the following files:"
                );
                for ds in &datasets {
                    let _ = writeln!(
                        out,
                        "        {}:<metadata> (blocks={} checksum_errors={} io_errors={} unrecoverable={})",
                        ds.name,
                        rep.blocks_examined,
                        rep.checksum_errors,
                        rep.io_errors,
                        rep.unrecoverable_errors
                    );
                }
            }
        }
        if err_count == 0 {
            let _ = writeln!(out, "errors: No known data errors");
        }
    }
    if only_unhealthy && !any_unhealthy {
        let _ = writeln!(out, "all pools are healthy");
    }
    Ok(())
}

fn cmd_create(parsed: CreateArgs, out: &mut dyn Write) -> Result<(), String> {
    let force = parsed.force;
    let mut ashift = 12u8;
    for opt in &parsed.pool_opts {
        if let Some(val) = opt.strip_prefix("ashift=") {
            ashift = val
                .parse::<u8>()
                .map_err(|_| format!("invalid ashift `{val}`"))?;
        }
    }
    let pos = parsed.pos;

    if pos.len() < 2 {
        return Err(String::from(
            "usage: zpool create [-f] [-o ashift=N] <pool> [raidz|raidz1|raidz2] <img...>",
        ));
    }
    let pool_name = &pos[0];
    let (nparity, disks) = match pos[1].as_str() {
        "raidz" | "raidz1" => (1u8, &pos[2..]),
        "raidz2" => (2u8, &pos[2..]),
        _ => (0u8, &pos[1..]),
    };
    if disks.is_empty() {
        return Err(String::from("at least one disk image path is required"));
    }
    let (guid, count) = crate::format::format_pool(pool_name, ashift, nparity, disks, force)?;
    let _ = writeln!(
        out,
        "created pool `{pool_name}` (guid={guid}, nparity={nparity}, ashift={ashift}, disks={count})"
    );
    Ok(())
}

fn cmd_import(parsed: ImportArgs, out: &mut dyn Write) -> Result<(), String> {
    let no_mount = parsed.no_mount;
    let import_all = parsed.import_all;
    let json = parsed.json;
    let search_dir = parsed.search_dir;
    let images = parsed.images;

    if import_all || search_dir.is_some() {
        let selector = match images.as_slice() {
            [] => None,
            [pool] if !import_all => Some(pool.as_str()),
            _ if import_all => return Err(String::from("-a cannot be combined with a pool")),
            _ => return Err(String::from("-d accepts at most one pool name or GUID")),
        };
        let dir = search_dir.as_deref().unwrap_or(".");
        return cmd_import_dir(dir, selector, no_mount, json, out);
    }

    if images.is_empty() {
        return Err(String::from(
            "usage: zpool import [-N] [--json] (-a [-d <dir>] | -d <dir> [<pool|guid>] | <pool.img...>)",
        ));
    }
    let mut json_entries = Vec::new();
    for img in &images {
        let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
        let pool = ZfsPool::open(&dev).map_err(|e| format!("import `{img}`: {e}"))?;
        let cfg = &pool.probe().best_label().config;
        let datasets = pool
            .list_datasets()
            .map_err(|e| format!("list datasets `{img}`: {e}"))?;
        let state = if pool.probe().valid_label_count() == 4 {
            "ONLINE"
        } else {
            "DEGRADED"
        };
        let txg = pool.probe().active_uberblock.uberblock.txg;
        let req = ZfsIoctlRequest::PoolImport(PoolImportReq {
            pool_name: cfg.name.clone(),
            pool_guid: cfg.pool_guid,
            readonly: true,
        });
        let frame = DevZfsTransportCodec::encode_request(&req, 0, 0)
            .map_err(|e| format!("encode ZFS_IOC_POOL_IMPORT: {e:?}"))?;
        let _ = DevZfsTransportCodec::decode_request(&frame)
            .map_err(|e| format!("decode ZFS_IOC_POOL_IMPORT: {e:?}"))?;
        if json {
            json_entries.push(format!(
                "{{\"name\":\"{}\",\"id\":{},\"state\":\"{state}\",\"datasets\":{},\"txg\":{txg},\"nomount\":{no_mount},\"devices\":[\"{}\"]}}",
                json_escape(&cfg.name),
                cfg.pool_guid,
                datasets.len(),
                json_escape(img)
            ));
        } else {
            let _ = writeln!(
                out,
                "   pool: {}\n     id: {}\n  state: {state}\n datasets: {} (txg={txg}, nomount={no_mount})",
                cfg.name,
                cfg.pool_guid,
                datasets.len(),
            );
        }
    }
    if json {
        let _ = writeln!(out, "{{\"pools\":[{}]}}", json_entries.join(","));
    }
    Ok(())
}

struct DiscoveredVdev {
    path: String,
    pool_name: String,
    pool_guid: u64,
    vdev_guid: u64,
    vdev_tree: moss_zfs::VdevTreeConfig,
    valid_labels: usize,
    txg: u64,
}

fn cmd_import_dir(
    dir: &str,
    selector: Option<&str>,
    no_mount: bool,
    json: bool,
    out: &mut dyn Write,
) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("read_dir `{dir}`: {e}"))?;
    let mut paths: Vec<std::path::PathBuf> = entries
        .filter_map(|e| e.ok().map(|ent| ent.path()))
        .filter(|p| p.is_file() && p.extension().is_some_and(|ext| ext == "img"))
        .collect();
    paths.sort();

    let mut groups: std::collections::BTreeMap<u64, Vec<DiscoveredVdev>> =
        std::collections::BTreeMap::new();
    for path in paths {
        let Ok(dev) = FileDevice::open(&path) else {
            continue;
        };
        let Ok(probe) = probe_vdev(&dev) else {
            continue;
        };
        let cfg = &probe.best_label().config;
        groups
            .entry(cfg.pool_guid)
            .or_default()
            .push(DiscoveredVdev {
                path: path.display().to_string(),
                pool_name: cfg.name.clone(),
                pool_guid: cfg.pool_guid,
                vdev_guid: cfg.guid,
                vdev_tree: cfg.vdev_tree.clone(),
                valid_labels: probe.valid_label_count(),
                txg: probe.active_uberblock.uberblock.txg,
            });
    }

    // Resolve names using the winning label, not a stale member from before a rename.
    // Check uniqueness before opening any pool or emitting partial results.
    let mut selected = Vec::new();
    for (&pool_guid, members) in &groups {
        let best = members
            .iter()
            .max_by_key(|m| (m.txg, m.valid_labels))
            .ok_or_else(|| String::from("empty vdev group"))?;
        if let Some(pool) = selector
            && pool
                .parse::<u64>()
                .map_or_else(|_| pool != best.pool_name, |id| id != pool_guid)
        {
            continue;
        }
        selected.push((pool_guid, members, best));
    }
    if let Some(pool) = selector {
        match selected.len() {
            0 => return Err(format!("cannot import `{pool}`: no such pool available")),
            1 => {}
            _ => {
                return Err(format!(
                    "multiple pools named `{pool}`; specify a pool GUID"
                ));
            }
        }
    }

    let mut json_entries = Vec::new();
    for (pool_guid, members, best) in selected {
        let is_raidz = best.vdev_tree.vdev_type == "raidz";
        if !is_raidz && best.vdev_tree.children.len() > 1 {
            return Err(format!(
                "unsupported multi-child vdev topology `{}` for `{}`",
                best.vdev_tree.vdev_type, best.pool_name
            ));
        }
        let (ds_count, state, dev_paths) = if is_raidz {
            let mut ordered_paths = Vec::new();
            let mut selected_online = true;
            let mut disks: Vec<Option<FileDevice>> =
                Vec::with_capacity(best.vdev_tree.children.len());
            for child in &best.vdev_tree.children {
                if let Some(m) = members
                    .iter()
                    .filter(|m| m.vdev_guid == child.guid && m.pool_guid == pool_guid)
                    .max_by_key(|m| (m.txg, m.valid_labels))
                {
                    if m.valid_labels != 4 {
                        selected_online = false;
                    }
                    ordered_paths.push(m.path.clone());
                    disks.push(FileDevice::open(&m.path).ok());
                } else {
                    selected_online = false;
                    disks.push(None);
                }
            }
            let raidz = RaidzVdev::open(disks)
                .map_err(|e| format!("open raidz pool `{}`: {e}", best.pool_name))?;
            let pool = ZfsPool::open(&raidz)
                .map_err(|e| format!("import raidz pool `{}`: {e}", best.pool_name))?;
            let datasets = pool
                .list_datasets()
                .map_err(|e| format!("list datasets `{}`: {e}", best.pool_name))?;
            let online = selected_online && ordered_paths.len() == best.vdev_tree.children.len();
            (
                datasets.len(),
                if online { "ONLINE" } else { "DEGRADED" },
                ordered_paths,
            )
        } else {
            let dev =
                FileDevice::open(&best.path).map_err(|e| format!("open `{}`: {e}", best.path))?;
            let pool = ZfsPool::open(&dev).map_err(|e| format!("import `{}`: {e}", best.path))?;
            let datasets = pool
                .list_datasets()
                .map_err(|e| format!("list datasets `{}`: {e}", best.path))?;
            (
                datasets.len(),
                if best.valid_labels == 4 {
                    "ONLINE"
                } else {
                    "DEGRADED"
                },
                vec![best.path.clone()],
            )
        };

        let req = ZfsIoctlRequest::PoolImport(PoolImportReq {
            pool_name: best.pool_name.clone(),
            pool_guid,
            readonly: true,
        });
        let frame = DevZfsTransportCodec::encode_request(&req, 0, 0)
            .map_err(|e| format!("encode ZFS_IOC_POOL_IMPORT: {e:?}"))?;
        let _ = DevZfsTransportCodec::decode_request(&frame)
            .map_err(|e| format!("decode ZFS_IOC_POOL_IMPORT: {e:?}"))?;

        if json {
            let devs_json: Vec<String> = dev_paths
                .iter()
                .map(|p| format!("\"{}\"", json_escape(p)))
                .collect();
            json_entries.push(format!(
                "{{\"name\":\"{}\",\"id\":{pool_guid},\"state\":\"{state}\",\"datasets\":{ds_count},\"txg\":{},\"nomount\":{no_mount},\"devices\":[{}]}}",
                json_escape(&best.pool_name),
                best.txg,
                devs_json.join(",")
            ));
        } else {
            let _ = writeln!(
                out,
                "   pool: {}\n     id: {pool_guid}\n  state: {state}\n datasets: {ds_count} (txg={}, nomount={no_mount}, devices={})",
                best.pool_name,
                best.txg,
                dev_paths.len()
            );
        }
    }

    if json {
        let _ = writeln!(out, "{{\"pools\":[{}]}}", json_entries.join(","));
    }
    Ok(())
}

fn cmd_scrub(parsed: ScrubArgs, out: &mut dyn Write) -> Result<(), String> {
    let repair = parsed.repair;
    let pause = parsed.pause;
    let stop = parsed.stop;
    let wait = parsed.wait;
    let json = parsed.json;
    let raw_key_path = parsed.raw_key_path;
    let passphrase = parsed.passphrase;
    let images = parsed.images;

    if pause && stop {
        return Err(String::from("cannot specify both -p (pause) and -s (stop)"));
    }
    // Image scrubs already run to completion; only control requests cannot wait.
    if wait && (pause || stop) {
        return Err(String::from("cannot combine -w (wait) with -p or -s"));
    }
    if images.is_empty() {
        return Err(String::from("missing pool image path"));
    }

    let key_mat = SecretKeyMaterial::from_flags(raw_key_path.as_deref(), passphrase.as_deref())?;

    for img in &images {
        let (pool_name, datasets) = {
            let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
            let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
            let pool_name = pool.probe().best_label().config.name.clone();
            let datasets = pool
                .list_datasets()
                .map_err(|e| format!("list datasets `{img}`: {e}"))?;
            (pool_name, datasets)
        };

        if pause || stop {
            let mode = if pause {
                PoolScanFunc::ScrubPause
            } else {
                PoolScanFunc::None
            };
            let req = ZfsIoctlRequest::PoolScan(PoolScanReq {
                pool_name: pool_name.clone(),
                mode,
            });
            let wire = DevZfsTransportCodec::encode_request(&req, 1, 0)
                .map_err(|e| format!("encode PoolScanReq: {e:?}"))?;
            let (_, decoded) = DevZfsTransportCodec::decode_request(&wire)
                .map_err(|e| format!("decode PoolScanReq: {e:?}"))?;
            if decoded != req {
                return Err(String::from("PoolScanReq roundtrip mismatch"));
            }
            let (action, status) = if pause {
                ("pause", "paused")
            } else {
                ("stop", "stopped")
            };
            if json {
                let _ = writeln!(
                    out,
                    "{{\"pool\":\"{}\",\"action\":\"{action}\",\"scan_mode\":{},\"status\":\"{status}\"}}",
                    json_escape(&pool_name),
                    mode as u32,
                );
            } else {
                let _ = writeln!(out, "scrub {status} on `{pool_name}`");
            }
            continue;
        }

        let report = if repair {
            let mut dev = FileDeviceMut::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
            run_scrub(&mut dev, true, key_mat.as_dataset_key(), &datasets)
        } else {
            let mut dev = ReadOnlyScrubDevice(
                FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?,
            );
            run_scrub(&mut dev, false, key_mat.as_dataset_key(), &datasets)
        }
        .map_err(|e| format!("scrub `{img}`: {e}"))?;

        if json {
            let status = if report.checksum_errors == 0 {
                "clean"
            } else {
                "errors"
            };
            let _ = writeln!(
                out,
                "{{\"pool\":\"{}\",\"valid_labels\":{},\"repaired_labels\":{},\"blocks_examined\":{},\"bytes_examined\":{},\"dvas_checked\":{},\"checksum_errors\":{},\"status\":\"{}\"}}",
                json_escape(&pool_name),
                report.valid_labels,
                report.repaired_labels,
                report.blocks_examined,
                report.bytes_examined,
                report.dvas_checked,
                report.checksum_errors,
                status,
            );
        } else {
            let _ = writeln!(
                out,
                "scrub {pool_name}: labels={}/4 repaired={} blocks={} bytes={} dvas={} checksum_errors={}",
                report.valid_labels,
                report.repaired_labels,
                report.blocks_examined,
                report.bytes_examined,
                report.dvas_checked,
                report.checksum_errors,
            );
        }
        if report.checksum_errors > 0 {
            return Err(format!(
                "scrub detected {} checksum error(s) in `{pool_name}`",
                report.checksum_errors
            ));
        }
    }
    Ok(())
}

fn run_scrub<D: BlockDeviceMut>(
    dev: &mut D,
    repair: bool,
    key: DatasetKey<'_>,
    datasets: &[DatasetInfo],
) -> Result<ScrubReport, ZfsError> {
    match key {
        DatasetKey::None => scrub_pool(dev, repair),
        k => {
            let keys: Vec<(String, DatasetKey<'_>)> = datasets
                .iter()
                .filter(|d| d.is_encrypted)
                .map(|d| (d.name.clone(), k))
                .collect();
            let refs: Vec<(&str, DatasetKey<'_>)> =
                keys.iter().map(|(n, k)| (n.as_str(), *k)).collect();
            scrub_pool_with_keys(dev, repair, &refs)
        }
    }
}

fn validate_pool_get_props(prop_arg: &str) -> Result<(), String> {
    // `name` is a `zpool list` column, not a queryable `zpool get` property
    // (OpenZFS ZTS `cli_root/zpool_get/zpool_get_004_neg.ksh`), and duplicate
    // property names are rejected.
    const VALID_POOL_PROPS: &[&str] = &[
        "size",
        "alloc",
        "allocated",
        "free",
        "capacity",
        "altroot",
        "health",
        "guid",
        "load_guid",
        "version",
        "ashift",
        "txg",
        "bootfs",
        "delegation",
        "autoreplace",
        "cachefile",
        "checkpoint",
        "failmode",
        "listsnapshots",
        "autoexpand",
        "dedupratio",
        "dedup_table_quota",
        "dedup_table_size",
        "readonly",
        "comment",
        "expandsize",
        "freeing",
        "fragmentation",
        "leaked",
        "multihost",
        "autotrim",
        "compatibility",
        "bcloneused",
        "bclonesaved",
        "bcloneratio",
        "last_scrubbed_txg",
    ];
    if prop_arg != "all" {
        let mut seen: Vec<&str> = Vec::new();
        for p in prop_arg.split(',').map(str::trim) {
            let is_known_feature = p
                .strip_prefix("feature@")
                .is_some_and(|short| moss_zfs::feature_guid_for_short_name(short).is_some());
            let is_valid = VALID_POOL_PROPS.contains(&p)
                || is_known_feature
                || moss_zfs::props::is_user_prop(p);
            if !is_valid {
                return Err(format!("unknown zpool property `{p}`"));
            }
            if seen.contains(&p) {
                return Err(format!("duplicate zpool property `{p}`"));
            }
            seen.push(p);
        }
    }
    Ok(())
}

fn cmd_get(parsed: GetArgs, out: &mut dyn Write) -> Result<(), String> {
    let scripted = parsed.scripted;
    let parseable = parsed.parseable;
    let fields: Vec<String> = match parsed.fields {
        Some(cols) => cols.split(',').map(|s| s.trim().to_lowercase()).collect(),
        None => vec![
            String::from("name"),
            String::from("property"),
            String::from("value"),
            String::from("source"),
        ],
    };
    let pos = parsed.pos;
    if pos.len() < 2 {
        return Err(String::from(
            "usage: zpool get [-H] [-p] [-o fields] <prop|all> <pool.img...>",
        ));
    }
    for f in &fields {
        match f.as_str() {
            "name" | "property" | "value" | "source" => {}
            other => return Err(format!("unknown zpool get field `{other}`")),
        }
    }
    let prop_arg = pos[0].to_lowercase();
    validate_pool_get_props(&prop_arg)?;
    if !scripted {
        let hdr: Vec<String> = fields.iter().map(|f| f.to_uppercase()).collect();
        let _ = writeln!(out, "{}", hdr.join("\t"));
    }
    for img in &pos[1..] {
        let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
        let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
        let cfg = &pool.probe().best_label().config;
        let (size, alloc, free) = pool_size_alloc_free(&pool);
        let cap = (alloc * 100).checked_div(size).unwrap_or(0);
        let health = if pool.probe().valid_label_count() == 4 {
            "ONLINE"
        } else {
            "DEGRADED"
        };
        let disk_props = pool.pool_props().unwrap_or_default();
        let resolve_pool_prop = |name: &str, default_val: &str| -> (String, String) {
            disk_props
                .get(name)
                .map(|v| (v.clone(), String::from("local")))
                .unwrap_or_else(|| (String::from(default_val), String::from("default")))
        };
        let (autoreplace_v, autoreplace_s) = resolve_pool_prop("autoreplace", "off");
        let (autoexpand_v, autoexpand_s) = resolve_pool_prop("autoexpand", "off");
        let (listsnaps_v, listsnaps_s) = resolve_pool_prop("listsnapshots", "off");
        let (autotrim_v, autotrim_s) = resolve_pool_prop("autotrim", "off");
        let (failmode_v, failmode_s) = resolve_pool_prop("failmode", "wait");
        let (comment_v, comment_s) = resolve_pool_prop("comment", "-");
        let (altroot_v, altroot_s) = resolve_pool_prop("altroot", "-");
        let (delegation_v, delegation_s) = resolve_pool_prop("delegation", "on");
        let (cachefile_v, cachefile_s) = resolve_pool_prop("cachefile", "-");
        let (multihost_v, multihost_s) = resolve_pool_prop("multihost", "off");
        let (compat_v, compat_s) = resolve_pool_prop("compatibility", "off");
        let zero_bytes = if parseable {
            String::from("0")
        } else {
            String::from("0B")
        };
        let alloc_str = format_bytes(alloc, parseable);
        let mut props: Vec<(String, String, String)> = vec![
            (
                String::from("size"),
                format_bytes(size, parseable),
                String::from("-"),
            ),
            (String::from("alloc"), alloc_str.clone(), String::from("-")),
            (String::from("allocated"), alloc_str, String::from("-")),
            (
                String::from("free"),
                format_bytes(free, parseable),
                String::from("-"),
            ),
            (
                String::from("capacity"),
                if parseable {
                    format!("{cap}")
                } else {
                    format!("{cap}%")
                },
                String::from("-"),
            ),
            (String::from("altroot"), altroot_v, altroot_s),
            (
                String::from("health"),
                String::from(health),
                String::from("-"),
            ),
            (
                String::from("guid"),
                format!("{}", cfg.pool_guid),
                String::from("-"),
            ),
            (
                String::from("load_guid"),
                format!("{}", cfg.pool_guid),
                String::from("-"),
            ),
            (
                String::from("version"),
                format!("{}", cfg.version),
                String::from("-"),
            ),
            (
                String::from("ashift"),
                format!("{}", pool.probe().ashift),
                String::from("-"),
            ),
            (
                String::from("txg"),
                format!("{}", pool.probe().active_uberblock.uberblock.txg),
                String::from("-"),
            ),
            (String::from("delegation"), delegation_v, delegation_s),
            (String::from("autoreplace"), autoreplace_v, autoreplace_s),
            (String::from("cachefile"), cachefile_v, cachefile_s),
            (
                String::from("checkpoint"),
                String::from("-"),
                String::from("-"),
            ),
            (String::from("autoexpand"), autoexpand_v, autoexpand_s),
            (String::from("listsnapshots"), listsnaps_v, listsnaps_s),
            (
                String::from("dedupratio"),
                String::from("1.00x"),
                String::from("-"),
            ),
            (
                String::from("dedup_table_quota"),
                String::from("auto"),
                String::from("default"),
            ),
            (
                String::from("dedup_table_size"),
                zero_bytes.clone(),
                String::from("-"),
            ),
            (
                String::from("readonly"),
                String::from("off"),
                String::from("-"),
            ),
            (
                String::from("expandsize"),
                String::from("-"),
                String::from("-"),
            ),
            (
                String::from("freeing"),
                zero_bytes.clone(),
                String::from("-"),
            ),
            (
                String::from("fragmentation"),
                String::from("-"),
                String::from("-"),
            ),
            (
                String::from("leaked"),
                zero_bytes.clone(),
                String::from("-"),
            ),
            (String::from("multihost"), multihost_v, multihost_s),
            (String::from("autotrim"), autotrim_v, autotrim_s),
            (String::from("compatibility"), compat_v, compat_s),
            (
                String::from("bcloneused"),
                zero_bytes.clone(),
                String::from("-"),
            ),
            (String::from("bclonesaved"), zero_bytes, String::from("-")),
            (
                String::from("bcloneratio"),
                String::from("1.00x"),
                String::from("-"),
            ),
            (
                String::from("last_scrubbed_txg"),
                String::from("0"),
                String::from("-"),
            ),
            (String::from("failmode"), failmode_v, failmode_s),
            (String::from("comment"), comment_v, comment_s),
        ];
        let wants_features = prop_arg == "all"
            || prop_arg
                .split(',')
                .any(|p| p.trim().starts_with("feature@"));
        if wants_features {
            let feats = pool.pool_features().unwrap_or_default();
            for &(short, guid) in moss_zfs::ZFS_FEATURE_GUIDS {
                let state = match feats.get(guid) {
                    None => "disabled",
                    Some(&0) => "enabled",
                    Some(_) => "active",
                };
                props.push((
                    format!("feature@{short}"),
                    String::from(state),
                    String::from("local"),
                ));
            }
        }
        if prop_arg == "all" || prop_arg.split(',').any(|p| p.trim() == "bootfs") {
            let bootfs = pool
                .bootfs()
                .map_err(|e| format!("resolve bootfs `{img}`: {e}"))?;
            let (v, s) = match bootfs {
                Some(b) => (b, String::from("local")),
                None => (String::from("-"), String::from("default")),
            };
            props.push((String::from("bootfs"), v, s));
        }
        for (k, v) in &disk_props {
            if moss_zfs::props::is_user_prop(k) {
                props.push((k.clone(), v.clone(), String::from("local")));
            }
        }
        if prop_arg != "all" {
            for req in prop_arg.split(',').map(str::trim) {
                if moss_zfs::props::is_user_prop(req) && !props.iter().any(|(k, _, _)| k == req) {
                    props.push((
                        String::from(req),
                        String::from("-"),
                        String::from("default"),
                    ));
                }
            }
        }
        for (k, v, src) in &props {
            if prop_arg == "all" || prop_arg.split(',').any(|p| p.trim() == k.as_str()) {
                let mut row = Vec::with_capacity(fields.len());
                for f in &fields {
                    let cell = match f.as_str() {
                        "name" => cfg.name.as_str(),
                        "property" => k.as_str(),
                        "value" => v.as_str(),
                        "source" => src.as_str(),
                        _ => unreachable!(),
                    };
                    row.push(cell);
                }
                let _ = writeln!(out, "{}", row.join("\t"));
            }
        }
    }
    Ok(())
}

fn validate_pool_set_kv(prop_kv: &str) -> Result<(&str, &str), String> {
    let (prop, val) = prop_kv
        .split_once('=')
        .ok_or_else(|| format!("property `{prop_kv}` must be `<prop>=<value>`"))?;
    moss_zfs_ioctl::validate_prop_name(prop)
        .map_err(|_| format!("invalid property name `{prop}`"))?;
    let allow_empty = prop == "comment" || moss_zfs::props::is_user_prop(prop);
    if !(allow_empty && val.is_empty()) {
        moss_zfs_ioctl::validate_prop_value(val)
            .map_err(|_| format!("invalid property value for `{prop}`"))?;
    }
    if moss_zfs_ioctl::is_readonly_pool_prop(prop) {
        return Err(format!("cannot set '{prop}': property is read-only"));
    }
    Ok((prop, val))
}

fn cmd_set(parsed: SetArgs, _out: &mut dyn Write) -> Result<(), String> {
    let args = parsed.pos;
    if args.len() != 2 {
        return Err(String::from("usage: zpool set <prop=value> <pool.img>"));
    }
    let (prop, val) = validate_pool_set_kv(&args[0])?;
    let img = &args[1];
    let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
    let name = pool.probe().best_label().config.name.clone();
    drop(pool);
    drop(dev);
    if !val.is_empty() {
        let req = moss_zfs_ioctl::ZfsIoctlRequest::PoolSetProps(moss_zfs_ioctl::PoolSetPropsReq {
            pool_name: name.clone(),
            prop_name: String::from(prop),
            prop_value: String::from(val),
        });
        moss_zfs_ioctl::DevZfsTransportCodec::encode_request(&req, 0, 0)
            .map_err(|e| format!("encode ZFS_IOC_POOL_SET_PROPS: {e:?}"))?;
    }
    let rw_dev = FileDeviceMut::open(img).map_err(|e| format!("open `{img}` rw: {e}"))?;
    let mut writer =
        ZfsDatasetWriter::open(rw_dev, &name).map_err(|e| format!("open writer `{name}`: {e}"))?;
    writer
        .set_pool_property(prop, val)
        .map_err(|e| format!("set pool property `{prop}={val}` on `{name}`: {e}"))?;
    Ok(())
}

fn cmd_export(parsed: ExportArgs, out: &mut dyn Write) -> Result<(), String> {
    let force = parsed.force;
    let images = parsed.images;
    for img in &images {
        let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
        let pool = ZfsPool::open(&dev).map_err(|e| format!("export `{img}`: {e}"))?;
        let name = pool.probe().best_label().config.name.clone();
        let _ = writeln!(out, "exported {name} (force={force})");
    }
    Ok(())
}

fn cmd_iostat(parsed: IostatArgs, out: &mut dyn Write) -> Result<(), String> {
    let scripted = parsed.scripted;
    let parseable = parsed.parseable;
    let images = parsed.images;
    if !scripted {
        let _ = writeln!(out, "              capacity     operations     bandwidth");
        let _ = writeln!(out, "pool        alloc   free   read  write   read  write");
        let _ = writeln!(out, "----------  -----  -----  -----  -----  -----  -----");
    }
    for img in &images {
        let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
        let pool = ZfsPool::open(&dev).map_err(|e| format!("iostat `{img}`: {e}"))?;
        let name = &pool.probe().best_label().config.name;
        let (_size, alloc, free) = pool_size_alloc_free(&pool);
        let alloc_s = format_bytes(alloc, parseable);
        let free_s = format_bytes(free, parseable);
        let zero_bw = format_bytes(0, parseable);
        if scripted {
            let _ = writeln!(
                out,
                "{name}\t{alloc_s}\t{free_s}\t0\t0\t{zero_bw}\t{zero_bw}"
            );
        } else {
            let _ = writeln!(
                out,
                "{name:<10}  {alloc_s:>5}  {free_s:>5}  {rd_ops:>5}  {wr_ops:>5}  {zero_bw:>5}  {zero_bw:>5}",
                rd_ops = 0,
                wr_ops = 0
            );
        }
    }
    Ok(())
}

fn cmd_trim(parsed: TrimArgs, out: &mut dyn Write) -> Result<(), String> {
    let cancel = parsed.cancel;
    let suspend = parsed.suspend;
    let rate = match parsed.rate {
        Some(r_str) => r_str
            .parse::<u64>()
            .map_err(|_| format!("invalid trim rate `{r_str}`"))?,
        None => 0u64,
    };
    let pos = parsed.pos;
    if cancel && suspend {
        return Err(String::from("-c and -s are mutually exclusive"));
    }
    let Some(img) = pos.first() else {
        return Err(String::from(
            "usage: zpool trim [-c|-s] [-r <rate>] [-w] <pool.img> [vdev]",
        ));
    };
    let vdev_name = pos.get(1).cloned().unwrap_or_default();
    let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let pool = ZfsPool::open(&dev).map_err(|e| format!("trim `{img}`: {e}"))?;
    let pool_name = pool.probe().best_label().config.name.clone();
    let cmd = if cancel {
        TrimCmd::Cancel
    } else if suspend {
        TrimCmd::Suspend
    } else {
        TrimCmd::Start
    };
    let req = ZfsIoctlRequest::PoolTrim(PoolTrimReq {
        pool_name: pool_name.clone(),
        vdev_name: vdev_name.clone(),
        cmd,
        rate,
        secure: false,
    });
    let frame = DevZfsTransportCodec::encode_request(&req, 0, 0)
        .map_err(|e| format!("encode ZFS_IOC_POOL_TRIM: {e:?}"))?;
    let (_, _) = DevZfsTransportCodec::decode_request(&frame)
        .map_err(|e| format!("decode ZFS_IOC_POOL_TRIM: {e:?}"))?;
    let action = match cmd {
        TrimCmd::Start => "started",
        TrimCmd::Cancel => "canceled",
        TrimCmd::Suspend => "suspended",
    };
    let vdev_disp = if vdev_name.is_empty() {
        "all"
    } else {
        vdev_name.as_str()
    };
    let _ = writeln!(out, "trim {action} {pool_name} (vdev={vdev_disp})");
    Ok(())
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn cmd_history(parsed: HistoryArgs, out: &mut dyn Write) -> Result<(), String> {
    let long_fmt = parsed.long_fmt > 0 || parsed.internal_fmt > 0;
    let images = parsed.images;
    for img in &images {
        let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
        let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
        let probe = pool.probe();
        let cfg = &probe.best_label().config;
        let ub = &probe.active_uberblock.uberblock;
        let _ = writeln!(out, "History for '{}':", cfg.name);
        if long_fmt {
            let _ = writeln!(
                out,
                "ts={} zpool create {} guid={} ashift={} labels={}/4",
                ub.timestamp,
                cfg.name,
                cfg.pool_guid,
                probe.ashift,
                probe.valid_label_count()
            );
            let _ = writeln!(out, "ts={} active_txg={}", ub.timestamp, ub.txg);
        } else {
            let _ = writeln!(
                out,
                "ts={} zpool create {} (guid={})",
                ub.timestamp, cfg.name, cfg.pool_guid
            );
            let _ = writeln!(out, "ts={} active_txg={}", ub.timestamp, ub.txg);
        }
    }
    Ok(())
}

fn cmd_labelclear(parsed: LabelclearArgs, out: &mut dyn Write) -> Result<(), String> {
    let force = parsed.force;
    let vdevs = parsed.vdevs;
    for vdev in &vdevs {
        let ro = FileDevice::open(vdev).map_err(|e| format!("open `{vdev}`: {e}"))?;
        let dev_size = ro.size();
        if !force
            && let Ok(probe) = probe_vdev(&ro)
            && probe.valid_label_count() > 0
        {
            let cfg = &probe.best_label().config;
            return Err(format!(
                "labelclear: `{vdev}` has {} valid label(s) for pool `{}` (state={}); use -f to force",
                probe.valid_label_count(),
                cfg.name,
                cfg.state
            ));
        }
        drop(ro);

        let mut rw = FileDeviceMut::open(vdev).map_err(|e| format!("open `{vdev}`: {e}"))?;
        let zeros = vec![0u8; 256 * 1024];
        for idx in 0..4 {
            let off = vdev_label_offset(dev_size, idx, 0)
                .map_err(|e| format!("label {idx} offset `{vdev}`: {e}"))?;
            rw.write_at(off, &zeros)
                .map_err(|e| format!("clear label {idx} `{vdev}`: {e}"))?;
        }
        rw.flush().map_err(|e| format!("flush `{vdev}`: {e}"))?;
        let _ = writeln!(out, "cleared 4 vdev label(s) on {vdev}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zpool_get_rejects_duplicate_and_name_properties() {
        assert!(validate_pool_get_props("all").is_ok());
        assert!(validate_pool_get_props("bootfs,size").is_ok());
        assert!(validate_pool_get_props("bootfs,bootfs").is_err());
        assert!(validate_pool_get_props("name").is_err());
        assert!(validate_pool_get_props("size,name").is_err());
    }

    #[test]
    fn zpool_get_no_args_exits_2_with_usage() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let args: Vec<String> = ["moss-zfs", "zpool", "get"]
            .into_iter()
            .map(String::from)
            .collect();
        let rc = crate::dispatch(&args, &mut out, &mut err);
        assert_eq!(rc, Err(std::process::ExitCode::from(2)));
        assert!(
            String::from_utf8_lossy(&err)
                .to_ascii_lowercase()
                .contains("usage")
        );
    }

    #[test]
    fn zpool_set_validates_syntax_and_rejects_readonly_props() {
        assert_eq!(
            validate_pool_set_kv("bootfs=tank/root"),
            Ok(("bootfs", "tank/root"))
        );
        for bad in ["noeq", "=val", "bootfs=", "Bootfs=tank", "foo bar=1"] {
            assert!(
                validate_pool_set_kv(bad).is_err(),
                "expected invalid zpool set kv: {bad}"
            );
        }
        for ro in ["available=100", "capacity=10", "guid=123", "size=10"] {
            let err = validate_pool_set_kv(ro).unwrap_err();
            assert!(
                err.contains("read-only"),
                "expected read-only for {ro}: {err}"
            );
        }
    }
}
