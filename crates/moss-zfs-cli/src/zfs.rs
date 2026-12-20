//! `zfs` applet: `list`, `get`, `ls`, `cat`, `snapshot`, and `clone`.

use std::io::{Read, Write};

use moss_zfs::{DatasetKey, FileDevice, FileDeviceMut, ZfsDatasetWriter, ZfsPool, ZplFilesystem};
use moss_zfs_ioctl::drr::{DrrStreamEncoder, validate_drr_stream, validate_recursive_drr_stream};
use moss_zfs_ioctl::{
    DatasetCreateReq, DevZfsTransportCodec, KeyFormat, LoadKeyReq, MountReq, ZfsIoctlRequest,
};

use crate::format_bytes;
use crate::key::SecretKeyMaterial;

pub fn run(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(String::from(
            "usage: zfs <list|get|ls|cat|create|snapshot|clone|destroy|set|inherit|rollback|rename|hold|release|holds|diff|send|recv|load-key|unload-key|mount> [args...]",
        ));
    };
    let rest = &args[1..];
    match sub {
        "-h" | "--help" => {
            let _ = writeln!(
                out,
                "usage: zfs <list|get|ls|cat|create|snapshot|clone|destroy|set|inherit|rollback|rename|hold|release|holds|diff|send|recv|load-key|unload-key|mount> [args...]"
            );
            Ok(())
        }
        "list" => cmd_list(rest, out),
        "get" => cmd_get(rest, out),
        "ls" => cmd_ls(rest, out),
        "cat" => cmd_cat(rest, out),
        "create" => cmd_create(rest, out),
        "snapshot" => cmd_snapshot(rest, out),
        "clone" => cmd_clone(rest, out),
        "destroy" => cmd_destroy(rest, out),
        "set" => cmd_set(rest, out),
        "inherit" => cmd_inherit(rest, out),
        "rollback" => cmd_rollback(rest, out),
        "rename" => cmd_rename(rest, out),
        "hold" => cmd_hold(rest, out, true),
        "release" => cmd_hold(rest, out, false),
        "holds" => cmd_holds(rest, out),
        "diff" => cmd_diff(rest, out),
        "send" => cmd_send(rest, out),
        "recv" | "receive" => cmd_recv(rest, out),
        "load-key" => cmd_load_key(rest, out),
        "unload-key" => cmd_unload_key(rest, out),
        "mount" => cmd_mount(rest, out),
        other => Err(format!("unknown zfs subcommand `{other}`")),
    }
}

struct ListRow {
    name: String,
    used: u64,
    available: Option<u64>, // Not applicable to snapshots.
    referenced: u64,
    creation: u64,
    snapshot_txg: Option<u64>,
    encrypted: bool,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum ListValue<'a> {
    Missing,
    Text(&'a str),
    Bytes(u64),
    Timestamp(u64),
}

impl ListRow {
    // Within a dataset, the filesystem precedes its snapshots in creation order.
    fn tie_breaker(&self) -> (&str, Option<u64>) {
        let dataset = self
            .name
            .split_once('@')
            .map_or(self.name.as_str(), |(ds, _)| ds);
        (dataset, self.snapshot_txg)
    }

    // Sort on raw properties, independent of display columns and byte rounding.
    fn value(&self, property: &str) -> ListValue<'_> {
        use ListValue::*;
        match property {
            "name" => Text(&self.name),
            "used" => Bytes(self.used),
            "avail" | "available" => self.available.map_or(Missing, Bytes),
            "refer" | "referenced" => Bytes(self.referenced),
            "creation" => Timestamp(self.creation),
            // The common leading slash is added only for display.
            "mountpoint" => self.available.map_or(Missing, |_| Text(&self.name)),
            "encryption" => Text(if self.encrypted { "aes-256-gcm" } else { "off" }),
            _ => unreachable!("validated list property"),
        }
    }
}

fn list_property(property: &str) -> Result<String, String> {
    let key = property.trim().to_ascii_lowercase();
    match key.as_str() {
        "name" | "used" | "avail" | "available" | "refer" | "referenced" | "creation"
        | "mountpoint" | "encryption" => Ok(key),
        _ => Err(format!("unsupported zfs property `{property}`")),
    }
}

fn cmd_list(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let mut sort_keys: Vec<(String, bool)> = Vec::new();
    let mut rows = Vec::new();
    let mut scripted = false;
    let mut parseable = false;
    let mut recursive = false;
    let mut max_depth: Option<usize> = None;
    let mut show_fs = false;
    let mut show_snap = false;
    let mut end_opts = false;
    let mut cols: Vec<String> = vec![
        "name".into(),
        "used".into(),
        "avail".into(),
        "refer".into(),
        "mountpoint".into(),
    ];
    let mut images: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        if end_opts {
            images.push(args[i].clone());
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--" => end_opts = true,
            "-H" => scripted = true,
            "-p" => parseable = true,
            "-r" => recursive = true,
            "-d" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| String::from("-d requires depth value"))?;
                let d: usize = raw
                    .parse()
                    .map_err(|_| format!("invalid depth value `{raw}`"))?;
                max_depth = Some(d);
                recursive = true;
            }
            "-t" => {
                i += 1;
                let types = args
                    .get(i)
                    .ok_or_else(|| String::from("-t requires dataset type(s)"))?;
                for t in types.split(',') {
                    match t.trim() {
                        "filesystem" => show_fs = true,
                        "snapshot" => show_snap = true,
                        "volume" => {}
                        "all" => {
                            show_fs = true;
                            show_snap = true;
                        }
                        other => return Err(format!("unsupported -t type `{other}`")),
                    }
                }
            }
            "-o" => {
                i += 1;
                let spec = args
                    .get(i)
                    .ok_or_else(|| String::from("-o requires column list"))?;
                cols = spec
                    .split(',')
                    .map(list_property)
                    .collect::<Result<_, _>>()?;
            }
            "-s" => {
                i += 1;
                let key = args.get(i).ok_or("-s requires a sort property")?;
                sort_keys.push((list_property(key)?, false));
            }
            "-S" => {
                i += 1;
                let key = args.get(i).ok_or("-S requires a sort property")?;
                sort_keys.push((list_property(key)?, true));
            }
            s if s.starts_with('-') => return Err(format!("unknown zfs list flag `{s}`")),
            img => images.push(img.to_string()),
        }
        i += 1;
    }

    if !show_fs && !show_snap {
        show_fs = true;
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
        let asize = pool
            .probe()
            .best_label()
            .config
            .vdev_tree
            .asize
            .unwrap_or(0);
        let root_name = &pool.probe().best_label().config.name;
        let datasets = pool
            .list_datasets()
            .map_err(|e| format!("list datasets `{img}`: {e}"))?;
        let root_used = datasets
            .iter()
            .find(|d| d.name == *root_name)
            .map_or(0, |d| d.used_bytes);
        let avail = asize.saturating_sub(root_used);

        for ds in &datasets {
            let rel_depth = ds.name.matches('/').count();
            if !recursive && rel_depth > 0 {
                continue;
            }
            if let Some(d) = max_depth
                && rel_depth > d
            {
                continue;
            }
            if show_fs {
                rows.push(ListRow {
                    name: ds.name.clone(),
                    used: ds.used_bytes,
                    available: Some(avail),
                    referenced: ds.referenced_bytes,
                    creation: ds.creation_time,
                    snapshot_txg: None,
                    encrypted: ds.is_encrypted,
                });
            }
            if show_snap
                && max_depth.is_none_or(|d| rel_depth < d)
                && let Ok(snaps) = pool.list_snapshots(&ds.name)
            {
                for snap in snaps {
                    rows.push(ListRow {
                        name: format!("{}@{}", ds.name, snap.name),
                        used: snap.unique_bytes,
                        available: None,
                        referenced: snap.referenced_bytes,
                        creation: snap.creation_time,
                        snapshot_txg: Some(snap.creation_txg),
                        encrypted: ds.is_encrypted,
                    });
                }
            }
        }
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
            a.tie_breaker().cmp(&b.tie_breaker())
        });
    }
    for row in rows {
        let fields: Vec<_> = cols
            .iter()
            .map(|col| match row.value(col) {
                ListValue::Missing => String::from("-"),
                ListValue::Text(name) if col == "mountpoint" => format!("/{name}"),
                ListValue::Text(text) => text.to_owned(),
                ListValue::Bytes(n) => format_bytes(n, parseable),
                ListValue::Timestamp(n) => n.to_string(),
            })
            .collect();
        writeln!(out, "{}", fields.join("\t")).map_err(|e| format!("write: {e}"))?;
    }
    Ok(())
}

fn validate_get_props(prop_arg: &str) -> Result<(), String> {
    const VALID_PROPS: &[&str] = &[
        "type",
        "creation",
        "used",
        "available",
        "referenced",
        "compressratio",
        "mounted",
        "origin",
        "volsize",
        "quota",
        "reservation",
        "sharenfs",
        "checksum",
        "compress",
        "compression",
        "encryption",
        "encryptionroot",
        "keystatus",
        "mountpoint",
        "devices",
        "exec",
        "readonly",
        "setuid",
        "zoned",
        "snapdir",
        "version",
        "aclinherit",
        "canmount",
        "primarycache",
        "secondarycache",
        "atime",
        "xattr",
        "recordsize",
        "usedbychildren",
        "usedbydataset",
        "usedbyrefreservation",
        "usedbysnapshots",
    ];
    if prop_arg != "all" {
        for p in prop_arg.split(',').map(str::trim) {
            if !VALID_PROPS.contains(&p) && !moss_zfs::props::is_user_prop(p) {
                return Err(format!("unknown zfs property `{p}`"));
            }
        }
    }
    Ok(())
}

fn cmd_get(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let mut scripted = false;
    let mut parseable = false;
    let mut recursive = false;
    let mut max_depth: Option<usize> = None;
    let mut type_filter: Option<Vec<String>> = None;
    let mut source_filter: Option<Vec<String>> = None;
    let mut fields: Vec<String> = vec![
        String::from("name"),
        String::from("property"),
        String::from("value"),
        String::from("source"),
    ];
    let mut pos: Vec<String> = Vec::new();
    let mut end_opts = false;

    let mut i = 0;
    while i < args.len() {
        if end_opts {
            pos.push(args[i].clone());
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--" => end_opts = true,
            "-H" => scripted = true,
            "-p" => parseable = true,
            "-r" => recursive = true,
            "-d" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| String::from("-d requires depth value"))?;
                let d: usize = raw
                    .parse()
                    .map_err(|_| format!("invalid depth value `{raw}`"))?;
                max_depth = Some(d);
                recursive = true;
            }
            "-t" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| String::from("-t requires dataset type list"))?;
                let mut types = Vec::new();
                for t in raw.split(',').map(|s| s.trim().to_lowercase()) {
                    match t.as_str() {
                        "all" | "filesystem" | "snapshot" | "volume" | "bookmark" => types.push(t),
                        other => return Err(format!("invalid dataset type `{other}`")),
                    }
                }
                type_filter = Some(types);
            }
            "-s" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| String::from("-s requires source list"))?;
                let mut sources = Vec::new();
                for s in raw.split(',').map(|s| s.trim().to_lowercase()) {
                    match s.as_str() {
                        "local" | "default" | "inherited" | "temporary" | "received" | "none" => {
                            sources.push(s);
                        }
                        other => return Err(format!("invalid source `{other}`")),
                    }
                }
                source_filter = Some(sources);
            }
            "-o" => {
                i += 1;
                let cols = args
                    .get(i)
                    .ok_or_else(|| String::from("-o requires field list"))?;
                fields = cols.split(',').map(|s| s.trim().to_lowercase()).collect();
            }
            s if s.starts_with('-') => return Err(format!("unknown zfs get flag `{s}`")),
            val => pos.push(val.to_string()),
        }
        i += 1;
    }

    if pos.len() < 2 {
        return Err(String::from(
            "usage: zfs get [-H] [-p] [-r] [-d depth] [-t types] [-s sources] [-o fields] <prop|all> <pool.img> [dataset]",
        ));
    }
    for f in &fields {
        match f.as_str() {
            "name" | "property" | "value" | "source" => {}
            other => return Err(format!("unknown zfs get field `{other}`")),
        }
    }
    // OpenZFS `zfs get` treats native property names and `all` case-sensitively
    // (verified by upstream ZTS `cli_root/zfs_get/zfs_get_005_neg.ksh`).
    let prop_arg = pos[0].as_str();
    validate_get_props(prop_arg)?;
    let img = &pos[1];
    let filter_ds = pos.get(2).map(String::as_str);

    let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
    let asize = pool
        .probe()
        .best_label()
        .config
        .vdev_tree
        .asize
        .unwrap_or(0);
    let root_name = pool.probe().best_label().config.name.clone();
    let datasets = pool
        .list_datasets()
        .map_err(|e| format!("list datasets `{img}`: {e}"))?;
    let root_used = datasets
        .iter()
        .find(|d| d.name == root_name)
        .map_or(0, |d| d.used_bytes);
    let avail = asize.saturating_sub(root_used);

    if !scripted {
        let hdr: Vec<String> = fields.iter().map(|f| f.to_uppercase()).collect();
        let _ = writeln!(out, "{}", hdr.join("\t"));
    }

    let mut matched_any = false;
    let snap_target = filter_ds.and_then(|t| t.split_once('@'));
    if let Some((parent_name, snap_name)) = snap_target {
        if let Some(parent_ds) = datasets.iter().find(|d| d.name == parent_name)
            && let Ok(snaps) = pool.list_snapshots(parent_name)
            && let Some(snap) = snaps.iter().find(|s| s.name == snap_name)
        {
            let type_ok = type_filter
                .as_ref()
                .is_none_or(|ts| ts.iter().any(|t| t == "all" || t == "snapshot"));
            if type_ok {
                matched_any = true;
                let full_name = format!("{parent_name}@{snap_name}");
                let parent_props = pool.dataset_props(parent_name).unwrap_or_default();
                let inherit_prop = |name: &str, default_val: String| -> (String, String) {
                    parent_props
                        .get(name)
                        .map(|(v, s)| {
                            let src = if s == "local" {
                                format!("inherited from {parent_name}")
                            } else {
                                s.clone()
                            };
                            (v.clone(), src)
                        })
                        .unwrap_or_else(|| (default_val, String::from("default")))
                };
                let enc_val = if parent_ds.is_encrypted {
                    "aes-256-gcm"
                } else {
                    "off"
                };
                let keystatus_val = if parent_ds.is_encrypted {
                    "unavailable"
                } else {
                    "-"
                };
                let encryptionroot = if prop_arg == "all"
                    || prop_arg.split(',').any(|p| p.trim() == "encryptionroot")
                {
                    pool.encryption_root(parent_ds, &datasets)
                        .map_err(|e| format!("resolve encryptionroot for `{parent_name}`: {e}"))?
                        .map_or("-", |root| root.name.as_str())
                } else {
                    "-"
                };
                let (comp_val, comp_src) = inherit_prop("compression", String::from("on"));
                let (cksum_val, cksum_src) = inherit_prop("checksum", String::from("on"));
                let (ro_val, ro_src) = inherit_prop("readonly", String::from("off"));
                let (atime_val, atime_src) = inherit_prop("atime", String::from("on"));
                let (xattr_val, xattr_src) = inherit_prop("xattr", String::from("on"));
                let (devices_val, devices_src) = inherit_prop("devices", String::from("on"));
                let (exec_val, exec_src) = inherit_prop("exec", String::from("on"));
                let (setuid_val, setuid_src) = inherit_prop("setuid", String::from("on"));
                let (zoned_val, zoned_src) = inherit_prop("zoned", String::from("off"));
                let (snapdir_val, snapdir_src) = inherit_prop("snapdir", String::from("hidden"));
                let mut props: Vec<(String, String, String)> = vec![
                    (
                        String::from("type"),
                        String::from("snapshot"),
                        String::from("-"),
                    ),
                    (
                        String::from("creation"),
                        format!("{}", snap.creation_time),
                        String::from("-"),
                    ),
                    (
                        String::from("used"),
                        format_bytes(snap.unique_bytes, parseable),
                        String::from("-"),
                    ),
                    (
                        String::from("available"),
                        String::from("-"),
                        String::from("-"),
                    ),
                    (
                        String::from("referenced"),
                        format_bytes(snap.referenced_bytes, parseable),
                        String::from("-"),
                    ),
                    (
                        String::from("compressratio"),
                        String::from("1.00x"),
                        String::from("-"),
                    ),
                    (
                        String::from("mounted"),
                        String::from("-"),
                        String::from("-"),
                    ),
                    (String::from("origin"), String::from("-"), String::from("-")),
                    (
                        String::from("mountpoint"),
                        String::from("-"),
                        String::from("-"),
                    ),
                    (String::from("checksum"), cksum_val, cksum_src),
                    (String::from("compression"), comp_val, comp_src),
                    (
                        String::from("encryption"),
                        String::from(enc_val),
                        String::from("default"),
                    ),
                    (
                        String::from("encryptionroot"),
                        String::from(encryptionroot),
                        String::from("-"),
                    ),
                    (
                        String::from("keystatus"),
                        String::from(keystatus_val),
                        String::from("-"),
                    ),
                    (String::from("devices"), devices_val, devices_src),
                    (String::from("exec"), exec_val, exec_src),
                    (String::from("readonly"), ro_val, ro_src),
                    (String::from("setuid"), setuid_val, setuid_src),
                    (String::from("zoned"), zoned_val, zoned_src),
                    (String::from("snapdir"), snapdir_val, snapdir_src),
                    (String::from("atime"), atime_val, atime_src),
                    (String::from("xattr"), xattr_val, xattr_src),
                ];
                for (k, (v, s)) in &parent_props {
                    if moss_zfs::props::is_user_prop(k) {
                        let src = if s == "local" {
                            format!("inherited from {parent_name}")
                        } else {
                            s.clone()
                        };
                        props.push((k.clone(), v.clone(), src));
                    }
                }
                if prop_arg != "all" {
                    for req in prop_arg.split(',').map(str::trim) {
                        if moss_zfs::props::is_user_prop(req)
                            && !props.iter().any(|(k, _, _)| k == req)
                        {
                            props.push((String::from(req), String::from("-"), String::from("-")));
                        }
                    }
                }
                emit_get_props(
                    &full_name,
                    prop_arg,
                    &fields,
                    source_filter.as_deref(),
                    &props,
                    out,
                )?;
            }
        }
        if !matched_any {
            return Err(format!(
                "snapshot `{parent_name}@{snap_name}` does not exist"
            ));
        }
        return Ok(());
    }
    for ds in &datasets {
        if let Some(target) = filter_ds {
            let matches_target = if ds.name == target {
                true
            } else if recursive
                && ds.name.starts_with(target)
                && ds.name[target.len()..].starts_with('/')
            {
                let rel_depth = ds.name[target.len() + 1..].matches('/').count() + 1;
                max_depth.is_none_or(|d| rel_depth <= d)
            } else {
                false
            };
            if !matches_target {
                continue;
            }
        } else if let Some(d) = max_depth {
            let rel_depth = ds.name.matches('/').count();
            if rel_depth > d {
                continue;
            }
        }
        if let Some(types) = &type_filter
            && !types.iter().any(|t| t == "all" || t == "filesystem")
        {
            continue;
        }
        matched_any = true;
        if !scripted && filter_ds.is_some() {
            // Header already emitted once before loop when not scripted.
        }
        let enc_val = if ds.is_encrypted {
            "aes-256-gcm"
        } else {
            "off"
        };
        let keystatus_val = if ds.is_encrypted { "unavailable" } else { "-" };
        let encryptionroot =
            if prop_arg == "all" || prop_arg.split(',').any(|p| p.trim() == "encryptionroot") {
                pool.encryption_root(ds, &datasets)
                    .map_err(|e| format!("resolve encryptionroot for `{}`: {e}", ds.name))?
                    .map_or("-", |root| root.name.as_str())
            } else {
                "-"
            };
        let disk_props = pool.dataset_props(&ds.name).unwrap_or_default();
        let resolve_prop = |name: &str, default_val: String| -> (String, String) {
            disk_props
                .get(name)
                .cloned()
                .unwrap_or_else(|| (default_val, String::from("default")))
        };
        let (comp_val, comp_src) = resolve_prop("compression", String::from("on"));
        let (cksum_val, cksum_src) = resolve_prop("checksum", String::from("on"));
        let (mp_val, mp_src) = resolve_prop("mountpoint", format!("/{}", ds.name));
        let (ro_val, ro_src) = resolve_prop("readonly", String::from("off"));
        let (atime_val, atime_src) = resolve_prop("atime", String::from("on"));
        let (xattr_val, xattr_src) = resolve_prop("xattr", String::from("on"));
        let (devices_val, devices_src) = resolve_prop("devices", String::from("on"));
        let (exec_val, exec_src) = resolve_prop("exec", String::from("on"));
        let (setuid_val, setuid_src) = resolve_prop("setuid", String::from("on"));
        let (zoned_val, zoned_src) = resolve_prop("zoned", String::from("off"));
        let (snapdir_val, snapdir_src) = resolve_prop("snapdir", String::from("hidden"));
        let zero_bytes = format_bytes(0, parseable);
        let mut props: Vec<(String, String, String)> = vec![
            (
                String::from("type"),
                String::from("filesystem"),
                String::from("-"),
            ),
            (
                String::from("creation"),
                format!("{}", ds.creation_time),
                String::from("-"),
            ),
            (
                String::from("used"),
                format_bytes(ds.used_bytes, parseable),
                String::from("-"),
            ),
            (
                String::from("available"),
                format_bytes(avail, parseable),
                String::from("-"),
            ),
            (
                String::from("referenced"),
                format_bytes(ds.referenced_bytes, parseable),
                String::from("-"),
            ),
            (
                String::from("compressratio"),
                String::from("1.00x"),
                String::from("-"),
            ),
            (
                String::from("mounted"),
                String::from("no"),
                String::from("-"),
            ),
            (String::from("origin"), String::from("-"), String::from("-")),
            (
                String::from("volsize"),
                String::from("-"),
                String::from("-"),
            ),
            (
                String::from("quota"),
                String::from("none"),
                String::from("default"),
            ),
            (
                String::from("reservation"),
                String::from("none"),
                String::from("default"),
            ),
            (
                String::from("sharenfs"),
                String::from("off"),
                String::from("default"),
            ),
            (String::from("checksum"), cksum_val, cksum_src),
            (String::from("compression"), comp_val, comp_src),
            (
                String::from("encryption"),
                String::from(enc_val),
                String::from("default"),
            ),
            (
                String::from("encryptionroot"),
                String::from(encryptionroot),
                String::from("-"),
            ),
            (
                String::from("keystatus"),
                String::from(keystatus_val),
                String::from("-"),
            ),
            (String::from("mountpoint"), mp_val, mp_src),
            (String::from("devices"), devices_val, devices_src),
            (String::from("exec"), exec_val, exec_src),
            (String::from("readonly"), ro_val, ro_src),
            (String::from("setuid"), setuid_val, setuid_src),
            (String::from("zoned"), zoned_val, zoned_src),
            (String::from("snapdir"), snapdir_val, snapdir_src),
            (
                String::from("version"),
                String::from("5"),
                String::from("-"),
            ),
            (
                String::from("aclinherit"),
                String::from("restricted"),
                String::from("default"),
            ),
            (
                String::from("canmount"),
                String::from("on"),
                String::from("default"),
            ),
            (
                String::from("primarycache"),
                String::from("all"),
                String::from("default"),
            ),
            (
                String::from("secondarycache"),
                String::from("all"),
                String::from("default"),
            ),
            (String::from("atime"), atime_val, atime_src),
            (String::from("xattr"), xattr_val, xattr_src),
            (
                String::from("recordsize"),
                if parseable {
                    String::from("131072")
                } else {
                    String::from("128K")
                },
                String::from("default"),
            ),
            (
                String::from("usedbychildren"),
                format_bytes(ds.used_bytes.saturating_sub(ds.referenced_bytes), parseable),
                String::from("-"),
            ),
            (
                String::from("usedbydataset"),
                format_bytes(ds.referenced_bytes, parseable),
                String::from("-"),
            ),
            (
                String::from("usedbyrefreservation"),
                zero_bytes.clone(),
                String::from("-"),
            ),
            (
                String::from("usedbysnapshots"),
                zero_bytes,
                String::from("-"),
            ),
        ];
        for (k, (v, s)) in &disk_props {
            if moss_zfs::props::is_user_prop(k) {
                props.push((k.clone(), v.clone(), s.clone()));
            }
        }
        if prop_arg != "all" {
            for req in prop_arg.split(',').map(str::trim) {
                if moss_zfs::props::is_user_prop(req) && !props.iter().any(|(k, _, _)| k == req) {
                    props.push((String::from(req), String::from("-"), String::from("-")));
                }
            }
        }
        emit_get_props(
            &ds.name,
            prop_arg,
            &fields,
            source_filter.as_deref(),
            &props,
            out,
        )?;
    }
    if let Some(target) = filter_ds
        && !matched_any
    {
        return Err(format!("dataset `{target}` does not exist"));
    }
    Ok(())
}

fn emit_get_props(
    ds_name: &str,
    prop_arg: &str,
    fields: &[String],
    source_filter: Option<&[String]>,
    props: &[(String, String, String)],
    out: &mut dyn Write,
) -> Result<(), String> {
    for (k, v, src) in props {
        if let Some(allowed) = source_filter {
            let norm = if src.starts_with("inherited") {
                "inherited"
            } else if src == "-" {
                "none"
            } else {
                src.as_str()
            };
            if !allowed.iter().any(|a| a == norm) {
                continue;
            }
        }
        let requested = prop_arg == "all"
            || prop_arg
                .split(',')
                .any(|p| moss_zfs::props::canonical_dataset_prop(p.trim()) == k.as_str());
        if requested {
            let mut row = Vec::with_capacity(fields.len());
            for f in fields {
                let cell = match f.as_str() {
                    "name" => ds_name,
                    "property" => k.as_str(),
                    "value" => v.as_str(),
                    "source" => src.as_str(),
                    other => return Err(format!("unknown zfs get field `{other}`")),
                };
                row.push(cell);
            }
            let _ = writeln!(out, "{}", row.join("\t"));
        }
    }
    Ok(())
}

fn parse_key_and_positionals(args: &[String]) -> Result<(SecretKeyMaterial, Vec<String>), String> {
    let mut raw_key_path: Option<String> = None;
    let mut passphrase: Option<String> = None;
    let mut pos: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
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
            s if s.starts_with('-') => return Err(format!("unknown flag `{s}`")),
            val => pos.push(val.to_string()),
        }
        i += 1;
    }

    let key_mat = SecretKeyMaterial::from_flags(raw_key_path.as_deref(), passphrase.as_deref())?;
    Ok((key_mat, pos))
}

fn cmd_ls(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let (key_mat, pos) = parse_key_and_positionals(args)?;
    let img = pos.first().ok_or_else(|| {
        String::from("usage: zfs ls [--key <file>|--passphrase <pw>] <pool.img> [dataset] [path]")
    })?;

    let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
    let ds_name = match pos.get(1) {
        Some(name) => name.clone(),
        None => pool.probe().best_label().config.name.clone(),
    };
    let rel_path = pos.get(2).map_or("/", String::as_str);

    let opened = pool
        .open_dataset(&ds_name, key_mat.as_dataset_key())
        .map_err(|e| format!("open dataset `{ds_name}`: {e}"))?;
    let zpl = ZplFilesystem::open(&dev, &opened).map_err(|e| format!("open ZPL: {e}"))?;
    let dir_ino = if rel_path == "/" || rel_path.is_empty() {
        zpl.root_ino()
    } else {
        zpl.resolve_path(rel_path, true)
            .map_err(|e| format!("resolve `{rel_path}`: {e}"))?
    };
    let entries = zpl
        .readdir(dir_ino)
        .map_err(|e| format!("readdir `{rel_path}`: {e}"))?;
    for entry in &entries {
        let _ = writeln!(
            out,
            "{}\tino={}\td_type={}",
            entry.name, entry.ino, entry.d_type
        );
    }
    Ok(())
}

fn cmd_cat(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let (key_mat, pos) = parse_key_and_positionals(args)?;
    if pos.len() < 3 {
        return Err(String::from(
            "usage: zfs cat [--key <file>|--passphrase <pw>] <pool.img> <dataset> <path>",
        ));
    }
    let img = &pos[0];
    let ds_name = &pos[1];
    let file_path = &pos[2];

    let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
    let opened = pool
        .open_dataset(ds_name, key_mat.as_dataset_key())
        .map_err(|e| format!("open dataset `{ds_name}`: {e}"))?;
    let zpl = ZplFilesystem::open(&dev, &opened).map_err(|e| format!("open ZPL: {e}"))?;
    let ino = zpl
        .resolve_path(file_path, true)
        .map_err(|e| format!("resolve `{file_path}`: {e}"))?;
    let bytes = zpl
        .read_file_all(ino)
        .map_err(|e| format!("read `{file_path}`: {e}"))?;
    out.write_all(&bytes)
        .map_err(|e| format!("write stdout: {e}"))?;
    Ok(())
}

fn validate_snapshot_spec(spec: &str) -> Result<(&str, &str), String> {
    let (ds_name, snap_name) = spec
        .split_once('@')
        .ok_or_else(|| format!("snapshot spec `{spec}` must be `<dataset>@<snap>`"))?;
    if ds_name.is_empty() || snap_name.is_empty() || snap_name.contains('@') {
        return Err(format!(
            "invalid snapshot spec `{spec}`: dataset and snapshot name must be non-empty"
        ));
    }
    Ok((ds_name, snap_name))
}

fn cmd_snapshot(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let (key_mat, pos) = parse_key_and_positionals(args)?;
    if pos.len() < 2 {
        return Err(String::from(
            "usage: zfs snapshot [--key <file>|--passphrase <pw>] <pool.img> <dataset@snap>",
        ));
    }
    let img = &pos[0];
    let spec = &pos[1];
    let (ds_name, snap_name) = validate_snapshot_spec(spec)?;

    let dev = FileDeviceMut::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let mut writer = match key_mat.as_dataset_key() {
        DatasetKey::None => ZfsDatasetWriter::open(dev, ds_name),
        key => ZfsDatasetWriter::open_with_key(dev, ds_name, key),
    }
    .map_err(|e| format!("open writer `{ds_name}`: {e}"))?;

    let summary = writer
        .create_snapshot(snap_name)
        .map_err(|e| format!("create_snapshot `{spec}`: {e}"))?;
    let _ = writeln!(
        out,
        "created snapshot {spec} (txg={}, snap_obj={})",
        summary.txg_summary.committed_txg, summary.snap_obj
    );
    Ok(())
}

fn cmd_clone(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let (key_mat, pos) = parse_key_and_positionals(args)?;
    if pos.len() < 3 {
        return Err(String::from(
            "usage: zfs clone [--key <file>|--passphrase <pw>] <pool.img> <dataset@snap> <clone_name>",
        ));
    }
    let img = &pos[0];
    let spec = &pos[1];
    let clone_name = &pos[2];
    let (ds_name, snap_name) = spec
        .split_once('@')
        .ok_or_else(|| format!("snapshot spec `{spec}` must be `<dataset>@<snap>`"))?;

    let dev = FileDeviceMut::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let mut writer = match key_mat.as_dataset_key() {
        DatasetKey::None => ZfsDatasetWriter::open(dev, ds_name),
        key => ZfsDatasetWriter::open_with_key(dev, ds_name, key),
    }
    .map_err(|e| format!("open writer `{ds_name}`: {e}"))?;

    let summary = writer
        .create_clone(snap_name, clone_name)
        .map_err(|e| format!("create_clone `{spec}` -> `{clone_name}`: {e}"))?;
    let _ = writeln!(
        out,
        "created clone {clone_name} from {spec} (txg={}, clone_dir={})",
        summary.txg_summary.committed_txg, summary.clone_dir_obj
    );
    Ok(())
}

fn cmd_send(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let mut dry_run = false;
    let mut verbose = false;
    let mut parseable = false;
    let mut replicate = false;
    let mut from_snap_arg: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut raw_key_path: Option<String> = None;
    let mut passphrase: Option<String> = None;
    let mut pos: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-n" | "--dry-run" => dry_run = true,
            "-v" | "--verbose" => verbose = true,
            "-p" | "--parsable" => parseable = true,
            "-R" | "--replicate" => replicate = true,
            "-i" => {
                i += 1;
                from_snap_arg = Some(
                    args.get(i)
                        .ok_or_else(|| String::from("-i requires a source snapshot"))?
                        .clone(),
                );
            }
            "-o" => {
                i += 1;
                out_path = Some(
                    args.get(i)
                        .ok_or_else(|| String::from("-o requires an output path"))?
                        .clone(),
                );
            }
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
            s if s.starts_with('-') => return Err(format!("unknown zfs send flag `{s}`")),
            val => pos.push(val.to_string()),
        }
        i += 1;
    }

    let key_mat = SecretKeyMaterial::from_flags(raw_key_path.as_deref(), passphrase.as_deref())?;
    if pos.len() < 2 {
        return Err(String::from(
            "usage: zfs send [-n|--dry-run] [-v] [-p] [-i <snap1>] [-o <stream.zfs>] [--key <file>|--passphrase <pw>] <pool.img> <dataset@snap>",
        ));
    }
    let img = &pos[0];
    let spec = &pos[1];
    let (ds_name, snap_name) = spec
        .split_once('@')
        .ok_or_else(|| format!("snapshot spec `{spec}` must be `<dataset>@<snap>`"))?;
    if ds_name.is_empty()
        || snap_name.is_empty()
        || snap_name.contains('@')
        || snap_name.contains('/')
    {
        return Err(format!("invalid snapshot spec `{spec}`"));
    }

    let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
    let snaps = pool
        .list_snapshots(ds_name)
        .map_err(|e| format!("list snapshots `{ds_name}`: {e}"))?;
    let snap = snaps
        .iter()
        .find(|s| s.name == snap_name)
        .ok_or_else(|| format!("snapshot `{spec}` not found"))?;

    let opened = pool
        .open_dataset(spec, key_mat.as_dataset_key())
        .map_err(|e| format!("open snapshot `{spec}`: {e}"))?;
    let zpl = ZplFilesystem::open(&dev, &opened).map_err(|e| format!("open ZPL `{spec}`: {e}"))?;
    let entries = zpl
        .readdir(zpl.root_ino())
        .map_err(|e| format!("readdir `{spec}`: {e}"))?;

    let mut from_guid = 0u64;
    let mut from_files: std::collections::BTreeMap<u64, (u8, Vec<u8>)> =
        std::collections::BTreeMap::new();
    let mut from_label: Option<String> = None;

    if let Some(ref from_raw) = from_snap_arg {
        let from_snap_name = if let Some(rest) = from_raw.strip_prefix('@') {
            rest
        } else if let Some((fds, fsnap)) = from_raw.split_once('@') {
            if fds != ds_name {
                return Err(format!(
                    "incremental source `{from_raw}` must belong to dataset `{ds_name}`"
                ));
            }
            fsnap
        } else {
            from_raw.as_str()
        };
        if from_snap_name.is_empty() || from_snap_name.contains('@') || from_snap_name.contains('/')
        {
            return Err(format!("invalid incremental snapshot `{from_raw}`"));
        }
        let from_snap = snaps
            .iter()
            .find(|s| s.name == from_snap_name)
            .ok_or_else(|| format!("incremental source `{ds_name}@{from_snap_name}` not found"))?;
        from_guid = from_snap.guid;
        let from_full = format!("{ds_name}@{from_snap_name}");
        let from_opened = pool
            .open_dataset(&from_full, key_mat.as_dataset_key())
            .map_err(|e| format!("open snapshot `{from_full}`: {e}"))?;
        let from_zpl = ZplFilesystem::open(&dev, &from_opened)
            .map_err(|e| format!("open ZPL `{from_full}`: {e}"))?;
        let f_entries = from_zpl
            .readdir(from_zpl.root_ino())
            .map_err(|e| format!("readdir `{from_full}`: {e}"))?;
        for fe in f_entries {
            if fe.name == "." || fe.name == ".." {
                continue;
            }
            let fdata = if fe.d_type == 8 {
                from_zpl
                    .read_file_all(fe.ino)
                    .map_err(|e| format!("read `{}` in `{from_full}`: {e}", fe.name))?
            } else {
                Vec::new()
            };
            from_files.insert(fe.ino, (fe.d_type, fdata));
        }
        from_label = Some(from_full);
    }

    let mut enc = DrrStreamEncoder::begin(spec, snap.guid, from_guid, snap.creation_time)
        .map_err(|e| format!("encode DRR_BEGIN: {e:?}"))?;
    let mut to_inos: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
    for entry in entries {
        if entry.name == "." || entry.name == ".." {
            continue;
        }
        to_inos.insert(entry.ino);
        if entry.d_type == 8 {
            let data = zpl
                .read_file_all(entry.ino)
                .map_err(|e| format!("read `{}` in `{spec}`: {e}", entry.name))?;
            let prev = from_files.get(&entry.ino);
            let unchanged = prev.is_some_and(|(dt, old)| *dt == 8 && *old == data);
            if unchanged {
                continue;
            }
            enc.push_object(entry.ino, 19, 131_072, &[])
                .map_err(|e| format!("encode DRR_OBJECT: {e:?}"))?;
            if !data.is_empty() {
                enc.push_write(entry.ino, 0, &data)
                    .map_err(|e| format!("encode DRR_WRITE: {e:?}"))?;
            }
            if let Some((_, old)) = prev
                && old.len() > data.len()
            {
                enc.push_free(
                    entry.ino,
                    data.len() as u64,
                    (old.len() - data.len()) as u64,
                );
            }
        } else if !from_files.contains_key(&entry.ino) {
            enc.push_object(entry.ino, 20, 131_072, &[])
                .map_err(|e| format!("encode DRR_OBJECT: {e:?}"))?;
        }
    }
    if from_label.is_some() {
        for &from_ino in from_files.keys() {
            if !to_inos.contains(&from_ino) {
                enc.push_freeobjects(from_ino, 1);
            }
        }
    }
    let mut stream = enc.finish();
    if replicate {
        let prefix = format!("{ds_name}/");
        let datasets = pool
            .list_datasets()
            .map_err(|e| format!("list datasets for -R: {e}"))?;
        for child in datasets {
            if !child.name.starts_with(&prefix) {
                continue;
            }
            let child_snaps = pool
                .list_snapshots(&child.name)
                .map_err(|e| format!("list snapshots `{}`: {e}", child.name))?;
            for csnap in child_snaps {
                let cspec = format!("{}@{}", child.name, csnap.name);
                let c_opened = pool
                    .open_dataset(&cspec, key_mat.as_dataset_key())
                    .map_err(|e| format!("open child snapshot `{cspec}`: {e}"))?;
                let c_zpl = ZplFilesystem::open(&dev, &c_opened)
                    .map_err(|e| format!("open child ZPL `{cspec}`: {e}"))?;
                let c_entries = c_zpl
                    .readdir(c_zpl.root_ino())
                    .map_err(|e| format!("readdir `{cspec}`: {e}"))?;
                let mut c_enc = DrrStreamEncoder::begin(&cspec, csnap.guid, 0, csnap.creation_time)
                    .map_err(|e| format!("encode child DRR_BEGIN: {e:?}"))?;
                for ce in c_entries {
                    if ce.name == "." || ce.name == ".." {
                        continue;
                    }
                    if ce.d_type == 8 {
                        let cdata = c_zpl
                            .read_file_all(ce.ino)
                            .map_err(|e| format!("read `{}` in `{cspec}`: {e}", ce.name))?;
                        c_enc
                            .push_object(ce.ino, 19, 131_072, &[])
                            .map_err(|e| format!("encode child DRR_OBJECT: {e:?}"))?;
                        if !cdata.is_empty() {
                            c_enc
                                .push_write(ce.ino, 0, &cdata)
                                .map_err(|e| format!("encode child DRR_WRITE: {e:?}"))?;
                        }
                    } else {
                        c_enc
                            .push_object(ce.ino, 20, 131_072, &[])
                            .map_err(|e| format!("encode child DRR_OBJECT: {e:?}"))?;
                    }
                }
                stream.extend_from_slice(&c_enc.finish());
            }
        }
        validate_recursive_drr_stream(&stream)
            .map_err(|e| format!("validate recursive DRR stream: {e:?}"))?;
    }
    let est_size = if from_label.is_some() {
        stream.len() as u64
    } else {
        (stream.len() as u64).max(snap.referenced_bytes)
    };
    let summary_line = match &from_label {
        Some(from_full) => format!(
            "incremental\t{from_full}\t{spec}\t{}",
            format_bytes(est_size, parseable)
        ),
        None => format!("full\t{spec}\t{}", format_bytes(est_size, parseable)),
    };

    if dry_run {
        let _ = writeln!(out, "{summary_line}");
        let _ = writeln!(
            out,
            "total estimated size is {}",
            format_bytes(est_size, parseable)
        );
    } else if let Some(path) = out_path {
        if verbose {
            let _ = writeln!(out, "{summary_line}");
            let _ = writeln!(
                out,
                "total estimated size is {}",
                format_bytes(est_size, parseable)
            );
        }
        std::fs::write(&path, &stream).map_err(|e| format!("write `{path}`: {e}"))?;
    } else {
        if verbose {
            let _ = writeln!(std::io::stderr(), "{summary_line}");
            let _ = writeln!(
                std::io::stderr(),
                "total estimated size is {}",
                format_bytes(est_size, parseable)
            );
        }
        out.write_all(&stream)
            .map_err(|e| format!("write stream: {e}"))?;
    }
    Ok(())
}

fn cmd_recv(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let mut dry_run = false;
    let mut verbose = false;
    let mut pos: Vec<String> = Vec::new();

    for arg in args {
        match arg.as_str() {
            "-n" | "--dry-run" => dry_run = true,
            "-v" | "--verbose" => verbose = true,
            s if s != "-" && s.starts_with('-') => {
                return Err(format!("unknown zfs recv flag `{s}`"));
            }
            val => pos.push(val.to_string()),
        }
    }

    let src = pos.first().ok_or_else(|| {
        String::from("usage: zfs recv [-n|--dry-run] [-v] <stream.zfs|-> [target_dataset]")
    })?;
    let bytes = if src == "-" {
        let mut buf = Vec::new();
        std::io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| format!("read stdin: {e}"))?;
        buf
    } else {
        std::fs::read(src).map_err(|e| format!("read `{src}`: {e}"))?
    };

    let summary = validate_drr_stream(&bytes).map_err(|e| format!("invalid DRR stream: {e:?}"))?;
    let mode = if dry_run { "dry-run" } else { "validated" };
    if dry_run || verbose || pos.get(1).is_some() {
        let target = pos.get(1).map_or(summary.toname.as_str(), String::as_str);
        let _ = writeln!(
            out,
            "recv {mode}: target={target} toname={} toguid={} objects={} writes={} frees={} bytes={} stream_bytes={}",
            summary.toname,
            summary.toguid,
            summary.object_records,
            summary.write_records,
            summary.free_records,
            summary.total_write_bytes,
            summary.total_stream_bytes
        );
    }
    Ok(())
}

fn cmd_create(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let (key_mat, pos) = parse_key_and_positionals(args)?;
    if pos.len() != 2 {
        return Err(String::from(
            "usage: zfs create [--key <file>|--passphrase <pw>] <pool.img> <pool/dataset>",
        ));
    }
    let img = &pos[0];
    let dataset_name = &pos[1];
    let req = ZfsIoctlRequest::Create(DatasetCreateReq {
        dataset_name: dataset_name.clone(),
        encrypted: false,
    });
    let wire = DevZfsTransportCodec::encode_request(&req, 0, 0)
        .map_err(|e| format!("invalid ZFS_IOC_CREATE request `{dataset_name}`: {e:?}"))?;
    let _ = DevZfsTransportCodec::decode_request(&wire)
        .map_err(|e| format!("decode ZFS_IOC_CREATE: {e:?}"))?;
    if dataset_name.contains('@') {
        return Err(format!(
            "cannot create '{dataset_name}': snapshots must be created with 'zfs snapshot'"
        ));
    }
    let (parent, child) = dataset_name
        .rsplit_once('/')
        .ok_or_else(|| format!("cannot create '{dataset_name}': missing parent dataset"))?;

    let dev = FileDeviceMut::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let mut writer = match key_mat.as_dataset_key() {
        DatasetKey::None => ZfsDatasetWriter::open(dev, parent),
        key => ZfsDatasetWriter::open_with_key(dev, parent, key),
    }
    .map_err(|e| format!("open writer `{parent}`: {e}"))?;

    let summary = writer
        .create_dataset(child)
        .map_err(|e| format!("cannot create '{dataset_name}': {e}"))?;
    let _ = writeln!(
        out,
        "created dataset {dataset_name} (txg={}, dir_obj={}, head_obj={})",
        summary.txg_summary.committed_txg, summary.child_dir_obj, summary.child_head_obj
    );
    Ok(())
}

fn cmd_destroy(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let mut filtered = Vec::with_capacity(args.len());
    for arg in args {
        match arg.as_str() {
            "-r" | "-R" => {
                return Err(format!(
                    "zfs destroy `{arg}` (recursive destroy) is not yet supported"
                ));
            }
            "-f" => {}
            _ => filtered.push(arg.clone()),
        }
    }
    let (key_mat, pos) = parse_key_and_positionals(&filtered)?;
    if pos.len() != 2 {
        return Err(String::from(
            "usage: zfs destroy [-f] [--key <file>|--passphrase <pw>] <pool.img> <dataset[@snap]>",
        ));
    }
    let img = &pos[0];
    let target = &pos[1];
    let req = ZfsIoctlRequest::Destroy(target.clone());
    let wire = DevZfsTransportCodec::encode_request(&req, 0, 0)
        .map_err(|e| format!("invalid ZFS_IOC_DESTROY request `{target}`: {e:?}"))?;
    let _ = DevZfsTransportCodec::decode_request(&wire)
        .map_err(|e| format!("decode ZFS_IOC_DESTROY: {e:?}"))?;

    let dev = FileDeviceMut::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    if let Some((ds_name, snap_name)) = target.split_once('@') {
        let mut writer = match key_mat.as_dataset_key() {
            DatasetKey::None => ZfsDatasetWriter::open(dev, ds_name),
            key => ZfsDatasetWriter::open_with_key(dev, ds_name, key),
        }
        .map_err(|e| format!("open writer `{ds_name}`: {e}"))?;
        let summary = writer
            .destroy_snapshot(snap_name)
            .map_err(|e| format!("cannot destroy '{target}': {e}"))?;
        let _ = writeln!(
            out,
            "destroyed snapshot {target} (txg={}, obj={}, freed_blocks={})",
            summary.txg_summary.committed_txg, summary.destroyed_obj, summary.freed_blocks
        );
        Ok(())
    } else if let Some((parent, child)) = target.rsplit_once('/') {
        let mut writer = match key_mat.as_dataset_key() {
            DatasetKey::None => ZfsDatasetWriter::open(dev, parent),
            key => ZfsDatasetWriter::open_with_key(dev, parent, key),
        }
        .map_err(|e| format!("open writer `{parent}`: {e}"))?;
        let summary = writer
            .destroy_dataset(child)
            .map_err(|e| format!("cannot destroy '{target}': {e}"))?;
        let _ = writeln!(
            out,
            "destroyed dataset {target} (txg={}, obj={}, freed_blocks={})",
            summary.txg_summary.committed_txg, summary.destroyed_obj, summary.freed_blocks
        );
        Ok(())
    } else {
        Err(format!(
            "cannot destroy '{target}': cannot destroy root dataset (use zpool destroy)"
        ))
    }
}

fn validate_dataset_set_kv(prop_kv: &str) -> Result<(&str, &str), String> {
    let (prop, val) = prop_kv
        .split_once('=')
        .ok_or_else(|| format!("property `{prop_kv}` must be `<prop>=<value>`"))?;
    moss_zfs_ioctl::validate_prop_name(prop)
        .map_err(|_| format!("invalid property name `{prop}`"))?;
    moss_zfs_ioctl::validate_prop_value(val)
        .map_err(|_| format!("invalid property value for `{prop}`"))?;
    if moss_zfs_ioctl::is_readonly_dataset_prop(prop) {
        return Err(format!("cannot set '{prop}': property is read-only"));
    }
    Ok((prop, val))
}

fn cmd_set(args: &[String], _out: &mut dyn Write) -> Result<(), String> {
    let (key_mat, pos) = parse_key_and_positionals(args)?;
    if pos.len() != 3 {
        return Err(String::from(
            "usage: zfs set [--key <file>|--passphrase <pw>] <prop=value> <pool.img> <dataset>",
        ));
    }
    let (raw_prop, val) = validate_dataset_set_kv(&pos[0])?;
    let prop = moss_zfs::props::canonical_dataset_prop(raw_prop);
    let img = &pos[1];
    let ds_name = &pos[2];
    let req = moss_zfs_ioctl::ZfsIoctlRequest::SetProp(moss_zfs_ioctl::SetPropReq {
        dataset_name: ds_name.clone(),
        prop_name: String::from(prop),
        prop_value: String::from(val),
    });
    moss_zfs_ioctl::DevZfsTransportCodec::encode_request(&req, 0, 0)
        .map_err(|e| format!("encode ZFS_IOC_SET_PROP: {e:?}"))?;
    let dev = FileDeviceMut::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let mut writer = match key_mat.as_dataset_key() {
        DatasetKey::None => ZfsDatasetWriter::open(dev, ds_name),
        key => ZfsDatasetWriter::open_with_key(dev, ds_name, key),
    }
    .map_err(|e| format!("open writer `{ds_name}`: {e}"))?;
    writer
        .set_property(prop, val)
        .map_err(|e| format!("set `{prop}={val}` on `{ds_name}`: {e}"))?;
    Ok(())
}

fn cmd_inherit(args: &[String], _out: &mut dyn Write) -> Result<(), String> {
    let (key_mat, rest) = parse_key_and_positionals(args)?;
    let mut recursive = false;
    let mut received = false;
    let mut pos: Vec<String> = Vec::new();
    for arg in &rest {
        match arg.as_str() {
            "-r" => recursive = true,
            "-S" => received = true,
            s if s.starts_with('-') => {
                return Err(format!("unknown zfs inherit flag `{s}`"));
            }
            p => pos.push(p.to_string()),
        }
    }
    let _ = recursive;
    if pos.len() != 3 {
        return Err(String::from(
            "usage: zfs inherit [-r] [-S] [--key <file>|--passphrase <pw>] <prop> <pool.img> <dataset>",
        ));
    }
    let raw_prop = &pos[0];
    let prop = moss_zfs::props::canonical_dataset_prop(raw_prop);
    let img = &pos[1];
    let ds_name = &pos[2];
    moss_zfs_ioctl::validate_prop_name(raw_prop)
        .map_err(|_| format!("invalid property name `{raw_prop}`"))?;
    if moss_zfs_ioctl::is_readonly_dataset_prop(prop) {
        return Err(format!("'{raw_prop}' property cannot be inherited"));
    }
    let req = moss_zfs_ioctl::ZfsIoctlRequest::InheritProp(moss_zfs_ioctl::InheritPropReq {
        dataset_name: ds_name.clone(),
        prop_name: String::from(prop),
        received,
    });
    moss_zfs_ioctl::DevZfsTransportCodec::encode_request(&req, 0, 0)
        .map_err(|e| format!("encode ZFS_IOC_INHERIT_PROP: {e:?}"))?;
    let dev = FileDeviceMut::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let mut writer = match key_mat.as_dataset_key() {
        DatasetKey::None => ZfsDatasetWriter::open(dev, ds_name),
        key => ZfsDatasetWriter::open_with_key(dev, ds_name, key),
    }
    .map_err(|e| format!("open writer `{ds_name}`: {e}"))?;
    writer
        .inherit_property(prop, received)
        .map_err(|e| format!("inherit `{prop}` on `{ds_name}`: {e}"))?;
    Ok(())
}

/// Map a POSIX `st_mode` to OpenZFS `zfs diff -F` file-type character.
#[must_use]
pub fn diff_file_type_char(mode: u32) -> char {
    match mode & 0o170_000 {
        0o040_000 => '/',
        0o100_000 => 'F',
        0o120_000 => '@',
        0o010_000 => '|',
        0o140_000 => '=',
        0o060_000 => 'B',
        0o020_000 => 'C',
        _ => '?',
    }
}

fn cmd_diff(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    use std::collections::{BTreeMap, BTreeSet};

    type DiffMeta = (u64, u32, u64, [u64; 2], u64);

    fn file_type_char(mode: u32) -> char {
        diff_file_type_char(mode)
    }

    fn walk_dir(
        zpl: &ZplFilesystem<'_, FileDevice>,
        dir_ino: u64,
        prefix: &str,
        visited: &mut BTreeSet<u64>,
        map: &mut BTreeMap<String, DiffMeta>,
    ) -> Result<(), String> {
        if !visited.insert(dir_ino) {
            return Ok(());
        }
        let entries = zpl
            .readdir(dir_ino)
            .map_err(|e| format!("readdir ino={dir_ino}: {e}"))?;
        for entry in entries {
            if entry.name == "." || entry.name == ".." {
                continue;
            }
            let rel = if prefix.is_empty() {
                format!("/{}", entry.name)
            } else {
                format!("{prefix}/{}", entry.name)
            };
            let st = zpl
                .stat(entry.ino)
                .map_err(|e| format!("stat `{rel}`: {e}"))?;
            map.insert(
                rel.clone(),
                (st.ino, st.mode, st.size, st.mtime, st.generation),
            );
            if entry.d_type == 4 {
                walk_dir(zpl, entry.ino, &rel, visited, map)?;
            }
        }
        Ok(())
    }

    let mut classify = false;
    let mut filtered = Vec::with_capacity(args.len());
    for arg in args {
        if arg == "-F" {
            classify = true;
        } else {
            filtered.push(arg.clone());
        }
    }
    let (key_mat, pos) = parse_key_and_positionals(&filtered)?;
    if pos.len() < 2 {
        return Err(String::from(
            "usage: zfs diff [-F] [--key <file>|--passphrase <pw>] <pool.img> <dataset@snap1> [dataset@snap2|dataset]",
        ));
    }
    let img = &pos[0];
    let spec1 = &pos[1];
    let (ds_name, _) = spec1
        .split_once('@')
        .ok_or_else(|| format!("diff base `{spec1}` must be `<dataset>@<snap>`"))?;
    let spec2 = pos.get(2).map_or(ds_name, String::as_str);

    let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;

    let collect_entries = |spec: &str| -> Result<BTreeMap<String, DiffMeta>, String> {
        let opened = pool
            .open_dataset(spec, key_mat.as_dataset_key())
            .map_err(|e| format!("open `{spec}`: {e}"))?;
        let zpl =
            ZplFilesystem::open(&dev, &opened).map_err(|e| format!("open ZPL `{spec}`: {e}"))?;
        let mut map = BTreeMap::new();
        let mut visited = BTreeSet::new();
        walk_dir(&zpl, zpl.root_ino(), "", &mut visited, &mut map)?;
        Ok(map)
    };

    let base = collect_entries(spec1)?;
    let target = collect_entries(spec2)?;

    for (path, meta1) in &base {
        if !target.contains_key(path) {
            if classify {
                let _ = writeln!(out, "-\t{}\t{path}", file_type_char(meta1.1));
            } else {
                let _ = writeln!(out, "-\t{path}");
            }
        }
    }
    for (path, meta2) in &target {
        match base.get(path) {
            None => {
                if classify {
                    let _ = writeln!(out, "+\t{}\t{path}", file_type_char(meta2.1));
                } else {
                    let _ = writeln!(out, "+\t{path}");
                }
            }
            Some(meta1) if meta1 != meta2 => {
                if classify {
                    let _ = writeln!(out, "M\t{}\t{path}", file_type_char(meta2.1));
                } else {
                    let _ = writeln!(out, "M\t{path}");
                }
            }
            Some(_) => {}
        }
    }
    Ok(())
}

fn cmd_rollback(args: &[String], _out: &mut dyn Write) -> Result<(), String> {
    let mut recursive = false;
    let mut filtered = Vec::with_capacity(args.len());
    for arg in args {
        match arg.as_str() {
            "-r" | "-R" | "-f" => recursive = true,
            _ => filtered.push(arg.clone()),
        }
    }
    let (_key_mat, pos) = parse_key_and_positionals(&filtered)?;
    if pos.len() < 2 {
        return Err(String::from(
            "usage: zfs rollback [-r] [--key <file>|--passphrase <pw>] <pool.img> <dataset@snap>",
        ));
    }
    let img = &pos[0];
    let spec = &pos[1];
    let (ds_name, snap_name) = spec
        .split_once('@')
        .ok_or_else(|| format!("rollback target `{spec}` must be `<dataset>@<snap>`"))?;

    let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
    let snaps = pool
        .list_snapshots(ds_name)
        .map_err(|e| format!("list snapshots `{ds_name}`: {e}"))?;
    let target = snaps
        .iter()
        .find(|s| s.name == snap_name)
        .ok_or_else(|| format!("snapshot `{spec}` not found"))?;
    if !recursive
        && snaps
            .iter()
            .any(|s| s.name != snap_name && s.creation_time > target.creation_time)
    {
        return Err(format!(
            "cannot rollback `{spec}`: more recent snapshots exist; use -r"
        ));
    }
    Err(format!(
        "rollback to `{spec}` is not yet supported by moss_zfs::ZfsDatasetWriter"
    ))
}

fn cmd_rename(args: &[String], _out: &mut dyn Write) -> Result<(), String> {
    let mut recursive = false;
    let mut filtered = Vec::with_capacity(args.len());
    for arg in args {
        match arg.as_str() {
            "-r" | "-f" => recursive = true,
            _ => filtered.push(arg.clone()),
        }
    }
    let _ = recursive;
    let (_key_mat, pos) = parse_key_and_positionals(&filtered)?;
    if pos.len() < 3 {
        return Err(String::from(
            "usage: zfs rename [-r] [--key <file>|--passphrase <pw>] <pool.img> <src> <dst>",
        ));
    }
    let img = &pos[0];
    let src = &pos[1];
    let dst = &pos[2];

    let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
    let datasets = pool
        .list_datasets()
        .map_err(|e| format!("list datasets `{img}`: {e}"))?;
    if !datasets.iter().any(|d| d.name == *src) {
        return Err(format!("source dataset `{src}` does not exist"));
    }
    if datasets.iter().any(|d| d.name == *dst) {
        return Err(format!("destination dataset `{dst}` already exists"));
    }
    Err(format!(
        "rename `{src}` -> `{dst}` is not yet supported by moss_zfs::ZfsDatasetWriter"
    ))
}

fn cmd_hold(args: &[String], _out: &mut dyn Write, is_hold: bool) -> Result<(), String> {
    let (_key_mat, pos) = parse_key_and_positionals(args)?;
    let verb = if is_hold { "hold" } else { "release" };
    if pos.len() < 3 {
        return Err(format!(
            "usage: zfs {verb} [--key <file>|--passphrase <pw>] <tag> <pool.img> <dataset@snap>"
        ));
    }
    let tag = &pos[0];
    let img = &pos[1];
    let spec = &pos[2];
    if tag.is_empty() || tag.contains('@') || tag.contains('/') {
        return Err(format!("invalid hold tag `{tag}`"));
    }
    let (ds_name, snap_name) = spec
        .split_once('@')
        .ok_or_else(|| format!("snapshot spec `{spec}` must be `<dataset>@<snap>`"))?;

    let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
    let snaps = pool
        .list_snapshots(ds_name)
        .map_err(|e| format!("list snapshots `{ds_name}`: {e}"))?;
    if !snaps.iter().any(|s| s.name == snap_name) {
        return Err(format!("snapshot `{spec}` not found"));
    }
    Err(format!(
        "{verb} `{tag}` on `{spec}` is not yet supported by moss_zfs::ZfsDatasetWriter"
    ))
}

fn cmd_holds(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let mut scripted = false;
    let mut filtered = Vec::with_capacity(args.len());
    for arg in args {
        if arg == "-H" {
            scripted = true;
        } else {
            filtered.push(arg.clone());
        }
    }
    let (_key_mat, pos) = parse_key_and_positionals(&filtered)?;
    if pos.len() < 2 {
        return Err(String::from(
            "usage: zfs holds [-H] [--key <file>|--passphrase <pw>] <pool.img> <dataset@snap>",
        ));
    }
    let img = &pos[0];
    let spec = &pos[1];
    let (ds_name, snap_name) = spec
        .split_once('@')
        .ok_or_else(|| format!("snapshot spec `{spec}` must be `<dataset>@<snap>`"))?;

    let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
    let snaps = pool
        .list_snapshots(ds_name)
        .map_err(|e| format!("list snapshots `{ds_name}`: {e}"))?;
    if !snaps.iter().any(|s| s.name == snap_name) {
        return Err(format!("snapshot `{spec}` not found"));
    }
    if !scripted {
        let _ = writeln!(out, "NAME\tTAG\tTIMESTAMP");
    }
    Ok(())
}

fn cmd_load_key(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    struct ZeroizeFrame(Vec<u8>);
    impl Drop for ZeroizeFrame {
        fn drop(&mut self) {
            self.0.fill(0);
            core::hint::black_box(self.0.as_slice());
        }
    }

    let mut dry_run = false;
    let mut keylocation: Option<&str> = None;
    let mut raw_key_path: Option<String> = None;
    let mut passphrase: Option<&str> = None;
    let mut pos: Vec<&str> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-n" | "--dry-run" => dry_run = true,
            "-L" => {
                i += 1;
                keylocation = Some(
                    args.get(i)
                        .ok_or_else(|| {
                            String::from("-L requires a keylocation (`prompt` or `file://<path>`)")
                        })?
                        .as_str(),
                );
            }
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
                        .as_str(),
                );
            }
            s if s.starts_with('-') => return Err(format!("unknown zfs load-key flag `{s}`")),
            val => pos.push(val),
        }
        i += 1;
    }

    if let Some(loc) = keylocation {
        if loc == "prompt" {
            if passphrase.is_none() && raw_key_path.is_none() {
                return Err(String::from(
                    "keylocation=prompt requires --passphrase in non-interactive mode",
                ));
            }
        } else if let Some(file_path) = loc.strip_prefix("file://") {
            if raw_key_path.is_none() && passphrase.is_none() {
                raw_key_path = Some(file_path.to_string());
            }
        } else if raw_key_path.is_none() && passphrase.is_none() {
            raw_key_path = Some(loc.to_string());
        }
    }

    if pos.len() < 2 {
        return Err(String::from(
            "usage: zfs load-key [-n|--dry-run] [-L <prompt|file://path>] [--key <file>|--passphrase <pw>] <pool.img> <dataset>",
        ));
    }
    let img = pos[0];
    let dataset = pos[1];
    let key_mat = SecretKeyMaterial::from_flags(raw_key_path.as_deref(), passphrase)?;

    let (fmt, mut key_vec) = match key_mat.as_dataset_key() {
        DatasetKey::Raw(r) => (KeyFormat::Raw32, r.to_vec()),
        DatasetKey::Passphrase(p) => (KeyFormat::Passphrase, p.to_vec()),
        DatasetKey::None | DatasetKey::Wrapping(_) => {
            return Err(String::from(
                "load-key requires key material (-L file://<path>, --key, or --passphrase)",
            ));
        }
    };
    let req = LoadKeyReq::new(dataset.to_string(), fmt, std::mem::take(&mut key_vec))
        .map_err(|e| format!("invalid key material for `{dataset}`: {e:?}"))?;
    let frame = ZeroizeFrame(
        DevZfsTransportCodec::encode_request(&ZfsIoctlRequest::LoadKey(req), 0, 0)
            .map_err(|e| format!("encode ZFS_IOC_LOAD_KEY: {e:?}"))?,
    );
    let _ = DevZfsTransportCodec::decode_request(&frame.0)
        .map_err(|e| format!("decode ZFS_IOC_LOAD_KEY: {e:?}"))?;
    drop(frame);

    let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
    let opened = pool
        .open_dataset(dataset, key_mat.as_dataset_key())
        .map_err(|e| format!("load-key `{dataset}` failed: {e}"))?;
    let _zpl = ZplFilesystem::open(&dev, &opened)
        .map_err(|e| format!("verify ZPL key for `{dataset}` failed: {e}"))?;
    drop(key_mat);

    let mode = if dry_run {
        "verified (dry-run)"
    } else {
        "loaded"
    };
    let _ = writeln!(out, "Key {mode} for `{dataset}`");
    Ok(())
}

fn cmd_unload_key(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    if args.len() < 2 {
        return Err(String::from("usage: zfs unload-key <pool.img> <dataset>"));
    }
    let img = &args[0];
    let dataset = &args[1];
    let frame =
        DevZfsTransportCodec::encode_request(&ZfsIoctlRequest::UnloadKey(dataset.clone()), 0, 0)
            .map_err(|e| format!("encode ZFS_IOC_UNLOAD_KEY: {e:?}"))?;
    let _ = DevZfsTransportCodec::decode_request(&frame)
        .map_err(|e| format!("decode ZFS_IOC_UNLOAD_KEY: {e:?}"))?;

    let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
    let datasets = pool
        .list_datasets()
        .map_err(|e| format!("list datasets `{img}`: {e}"))?;
    if !datasets.iter().any(|d| d.name == *dataset) {
        return Err(format!("dataset `{dataset}` not found"));
    }
    let _ = writeln!(out, "Key unloaded for `{dataset}`");
    Ok(())
}

fn mountpoint_depth(mp: &str) -> usize {
    mp.split('/').filter(|s| !s.is_empty()).count()
}

fn cmd_mount(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let mut mount_all = false;
    let mut dry_run = false;
    let mut json = false;
    let mut images: Vec<String> = Vec::new();

    for arg in args {
        match arg.as_str() {
            "-a" => mount_all = true,
            "-n" | "--dry-run" => dry_run = true,
            "--json" => json = true,
            s if s.starts_with('-') => return Err(format!("unknown zfs mount flag `{s}`")),
            img => images.push(img.to_string()),
        }
    }

    if !mount_all || images.is_empty() {
        return Err(String::from(
            "usage: zfs mount -a [-n|--dry-run] [--json] <pool.img...>",
        ));
    }

    let mut plan: Vec<(String, String)> = Vec::new();
    for img in &images {
        let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
        let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
        let datasets = pool
            .list_datasets()
            .map_err(|e| format!("list datasets `{img}`: {e}"))?;
        for ds in datasets {
            if ds.name.contains('@') {
                continue;
            }
            let mp = format!("/{}", ds.name);
            plan.push((ds.name, mp));
        }
    }

    plan.sort_by(|(name_a, mp_a), (name_b, mp_b)| {
        mountpoint_depth(mp_a)
            .cmp(&mountpoint_depth(mp_b))
            .then_with(|| mp_a.cmp(mp_b))
            .then_with(|| name_a.cmp(name_b))
    });

    let mut json_rows = Vec::with_capacity(plan.len());
    for (idx, (ds_name, mp)) in plan.iter().enumerate() {
        let req = ZfsIoctlRequest::Mount(MountReq {
            dataset_name: ds_name.clone(),
            mountpoint: mp.clone(),
            readonly: false,
            nomount: dry_run,
        });
        let frame = DevZfsTransportCodec::encode_request(&req, idx as u32, 0)
            .map_err(|e| format!("encode ZFS_IOC_MOUNT: {e:?}"))?;
        let _ = DevZfsTransportCodec::decode_request(&frame)
            .map_err(|e| format!("decode ZFS_IOC_MOUNT: {e:?}"))?;
        if json {
            json_rows.push(format!(
                "{{\"dataset\":\"{ds_name}\",\"mountpoint\":\"{mp}\",\"order\":{idx}}}"
            ));
        } else {
            let _ = writeln!(out, "{ds_name}\t{mp}");
        }
    }
    if json {
        let _ = writeln!(
            out,
            "{{\"dry_run\":{dry_run},\"mounts\":[{}]}}",
            json_rows.join(",")
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zfs_get_property_names_are_case_sensitive() {
        for valid in ["all", "type", "used", "mounted", "type,used,mounted"] {
            assert!(validate_get_props(valid).is_ok(), "expected valid: {valid}");
        }
        for invalid in ["ALL", "Type", "USED", "MOUNTED", "used,MOUNTED"] {
            assert!(
                validate_get_props(invalid).is_err(),
                "expected invalid: {invalid}"
            );
        }
    }

    #[test]
    fn zfs_get_cli_rejects_uppercase_native_props_and_accepts_lowercase() {
        let dir = std::env::temp_dir().join(format!("moss-zfs-get-case-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let img = dir.join("pool.img");
        let img_str = img.to_string_lossy().to_string();

        let mut out = Vec::new();
        let mut err = Vec::new();
        let create_args: Vec<String> = ["moss-zfs", "zpool", "create", "tank", &img_str]
            .into_iter()
            .map(String::from)
            .collect();
        crate::dispatch(&create_args, &mut out, &mut err).unwrap();

        for valid in ["type", "used", "mounted", "all"] {
            let mut o = Vec::new();
            let mut e = Vec::new();
            let args: Vec<String> = ["moss-zfs", "zfs", "get", valid, &img_str]
                .into_iter()
                .map(String::from)
                .collect();
            assert!(
                crate::dispatch(&args, &mut o, &mut e).is_ok(),
                "expected zfs get {valid} to succeed, stderr={}",
                String::from_utf8_lossy(&e)
            );
        }
        for invalid in ["Type", "USED", "MOUNTED", "ALL"] {
            let mut o = Vec::new();
            let mut e = Vec::new();
            let args: Vec<String> = ["moss-zfs", "zfs", "get", invalid, &img_str]
                .into_iter()
                .map(String::from)
                .collect();
            assert!(
                crate::dispatch(&args, &mut o, &mut e).is_err(),
                "expected zfs get {invalid} to fail"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn zfs_snapshot_rejects_empty_dataset_or_snapshot_name() {
        assert_eq!(validate_snapshot_spec("tank@s1"), Ok(("tank", "s1")));
        assert_eq!(validate_snapshot_spec("tank/fs@s1"), Ok(("tank/fs", "s1")));
        for bad in ["@snap", "tank@", "@", "tank@a@b", "tank"] {
            assert!(
                validate_snapshot_spec(bad).is_err(),
                "expected invalid snapshot spec: {bad}"
            );
        }
    }

    #[test]
    fn zfs_set_and_inherit_validate_props_and_readonly() {
        assert_eq!(
            validate_dataset_set_kv("compression=zstd"),
            Ok(("compression", "zstd"))
        );
        for bad in ["noeq", "=val", "compression=", "Compression=zstd"] {
            assert!(validate_dataset_set_kv(bad).is_err());
        }
        assert!(
            validate_dataset_set_kv("used=10")
                .unwrap_err()
                .contains("read-only")
        );

        let mut out = Vec::new();
        let mut err = Vec::new();
        let args: Vec<String> = ["moss-zfs", "zfs", "inherit", "BadProp", "/no.img", "tank"]
            .into_iter()
            .map(String::from)
            .collect();
        assert!(crate::dispatch(&args, &mut out, &mut err).is_err());
        assert!(String::from_utf8_lossy(&err).contains("invalid property name"));

        let mut out2 = Vec::new();
        let mut err2 = Vec::new();
        let args2: Vec<String> = ["moss-zfs", "zfs", "inherit", "used", "/no.img", "tank"]
            .into_iter()
            .map(String::from)
            .collect();
        assert!(crate::dispatch(&args2, &mut out2, &mut err2).is_err());
        assert!(String::from_utf8_lossy(&err2).contains("cannot be inherited"));
    }
}
