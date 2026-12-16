//! `zpool` applet: `list`, `status`, `import`, `scrub`, and `get`.

use std::io::Write;

use moss_zfs::{
    BlockDeviceMut, DatasetInfo, DatasetKey, FileDevice, FileDeviceMut, ScrubReport, ZfsError,
    ZfsPool, scrub_pool, scrub_pool_with_keys,
};

use crate::key::SecretKeyMaterial;
use crate::{ReadOnlyScrubDevice, format_bytes};

pub fn run(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(String::from(
            "usage: zpool <list|status|import|scrub|get|history> [args...] <pool.img...>",
        ));
    };
    let rest = &args[1..];
    match sub {
        "-h" | "--help" => {
            let _ = writeln!(
                out,
                "usage: zpool <list|status|import|scrub|get|history> [args...] <pool.img...>"
            );
            Ok(())
        }
        "list" => cmd_list(rest, out),
        "status" => cmd_status(rest, out),
        "import" => cmd_import(rest, out),
        "scrub" => cmd_scrub(rest, out),
        "get" => cmd_get(rest, out),
        "history" => cmd_history(rest, out),
        other => Err(format!("unknown zpool subcommand `{other}`")),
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

fn cmd_list(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let mut scripted = false;
    let mut parseable = false;
    let mut cols: Vec<String> = vec![
        "name".into(),
        "size".into(),
        "alloc".into(),
        "free".into(),
        "health".into(),
    ];
    let mut images: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-H" => scripted = true,
            "-p" => parseable = true,
            "-o" => {
                i += 1;
                let spec = args
                    .get(i)
                    .ok_or_else(|| String::from("-o requires column list"))?;
                cols = spec.split(',').map(|s| s.trim().to_lowercase()).collect();
            }
            s if s.starts_with('-') => return Err(format!("unknown zpool list flag `{s}`")),
            img => images.push(img.to_string()),
        }
        i += 1;
    }

    if images.is_empty() {
        return Err(String::from("missing pool image path"));
    }

    if !scripted {
        let headers: Vec<String> = cols.iter().map(|c| c.to_uppercase()).collect();
        let _ = writeln!(out, "{}", headers.join("\t"));
    }

    for img in &images {
        let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
        let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
        let cfg = &pool.probe().best_label().config;
        let (size, alloc, free) = pool_size_alloc_free(&pool);
        let health = if pool.probe().valid_label_count() == 4 {
            "ONLINE"
        } else {
            "DEGRADED"
        };

        let mut fields = Vec::with_capacity(cols.len());
        for col in &cols {
            let val = match col.as_str() {
                "name" => cfg.name.clone(),
                "size" => format_bytes(size, parseable),
                "alloc" => format_bytes(alloc, parseable),
                "free" => format_bytes(free, parseable),
                "health" => String::from(health),
                "guid" => format!("{}", cfg.pool_guid),
                "txg" => format!("{}", pool.probe().active_uberblock.uberblock.txg),
                "ashift" => format!("{}", pool.probe().ashift),
                other => return Err(format!("unsupported zpool property `{other}`")),
            };
            fields.push(val);
        }
        let _ = writeln!(out, "{}", fields.join("\t"));
    }
    Ok(())
}

fn cmd_status(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let mut only_unhealthy = false;
    let mut images: Vec<String> = Vec::new();
    for arg in args {
        match arg.as_str() {
            "-x" => only_unhealthy = true,
            "-v" | "-L" => {}
            s if s.starts_with('-') => return Err(format!("unknown zpool status flag `{s}`")),
            img => images.push(img.to_string()),
        }
    }
    if images.is_empty() {
        return Err(String::from("missing pool image path"));
    }
    let mut any_unhealthy = false;
    for img in &images {
        let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
        let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
        let cfg = &pool.probe().best_label().config;
        let healthy = pool.probe().valid_label_count() == 4;
        if only_unhealthy && healthy {
            continue;
        }
        if !healthy {
            any_unhealthy = true;
        }
        let state = if healthy { "ONLINE" } else { "DEGRADED" };
        let vdev_name = cfg.vdev_tree.path.as_deref().unwrap_or(img.as_str());

        let _ = writeln!(out, "  pool: {}", cfg.name);
        let _ = writeln!(out, " state: {state}");
        let _ = writeln!(out, "config:\n");
        let _ = writeln!(out, "\tNAME        STATE     READ WRITE CKSUM");
        let _ = writeln!(out, "\t{:<11} {:<9}    0     0     0", cfg.name, state);
        let _ = writeln!(out, "\t  {vdev_name:<9} {state:<9}    0     0     0\n");
        let _ = writeln!(out, "errors: No known data errors");
    }
    if only_unhealthy && !any_unhealthy {
        let _ = writeln!(out, "all pools are healthy");
    }
    Ok(())
}

fn cmd_import(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let mut no_mount = false;
    let mut images: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-N" => no_mount = true,
            "-f" => {}
            "-o" => {
                i += 1;
                if args.get(i).is_none() {
                    return Err(String::from("-o requires a property=value argument"));
                }
            }
            s if s.starts_with('-') => return Err(format!("unknown zpool import flag `{s}`")),
            img => images.push(img.to_string()),
        }
        i += 1;
    }
    if images.is_empty() {
        return Err(String::from("missing pool image path"));
    }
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
        let _ = writeln!(
            out,
            "   pool: {}\n     id: {}\n  state: {state}\n datasets: {} (txg={}, nomount={no_mount})",
            cfg.name,
            cfg.pool_guid,
            datasets.len(),
            pool.probe().active_uberblock.uberblock.txg
        );
    }
    Ok(())
}

fn cmd_scrub(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let mut repair = false;
    let mut json = false;
    let mut raw_key_path: Option<String> = None;
    let mut passphrase: Option<String> = None;
    let mut images: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repair" => repair = true,
            "--json" => json = true,
            "--key" | "--raw-key-file" => {
                i += 1;
                raw_key_path = Some(
                    args.get(i)
                        .ok_or_else(|| String::from("--key requires a file path"))?
                        .clone(),
                );
            }
            "--passphrase" => {
                i += 1;
                passphrase = Some(
                    args.get(i)
                        .ok_or_else(|| String::from("--passphrase requires a value"))?
                        .clone(),
                );
            }
            s if s.starts_with('-') => return Err(format!("unknown zpool scrub flag `{s}`")),
            img => images.push(img.to_string()),
        }
        i += 1;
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

fn cmd_get(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    if args.len() < 2 {
        return Err(String::from("usage: zpool get <prop|all> <pool.img...>"));
    }
    let prop_arg = args[0].to_lowercase();
    for img in &args[1..] {
        let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
        let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
        let cfg = &pool.probe().best_label().config;
        let (size, alloc, free) = pool_size_alloc_free(&pool);
        let props: Vec<(&str, String)> = vec![
            ("name", cfg.name.clone()),
            ("size", format!("{size}")),
            ("alloc", format!("{alloc}")),
            ("free", format!("{free}")),
            ("guid", format!("{}", cfg.pool_guid)),
            ("version", format!("{}", cfg.version)),
            ("ashift", format!("{}", pool.probe().ashift)),
            (
                "txg",
                format!("{}", pool.probe().active_uberblock.uberblock.txg),
            ),
        ];
        for (k, v) in &props {
            if prop_arg == "all" || prop_arg.split(',').any(|p| p.trim() == *k) {
                let _ = writeln!(out, "{}\t{k}\t{v}\t-", cfg.name);
            }
        }
    }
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

fn cmd_history(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let mut long_fmt = false;
    let mut images: Vec<String> = Vec::new();
    for arg in args {
        match arg.as_str() {
            "-l" | "-i" => long_fmt = true,
            s if s.starts_with('-') => return Err(format!("unknown zpool history flag `{s}`")),
            img => images.push(img.to_string()),
        }
    }
    if images.is_empty() {
        return Err(String::from("usage: zpool history [-l] <pool.img...>"));
    }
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
