//! `zfs` applet: `list`, `get`, `ls`, `cat`, `snapshot`, and `clone`.

use std::io::Write;

use moss_zfs::{DatasetKey, FileDevice, FileDeviceMut, ZfsDatasetWriter, ZfsPool, ZplFilesystem};

use crate::format_bytes;
use crate::key::SecretKeyMaterial;

pub fn run(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(String::from(
            "usage: zfs <list|get|ls|cat|snapshot|clone> [args...]",
        ));
    };
    let rest = &args[1..];
    match sub {
        "-h" | "--help" => {
            let _ = writeln!(out, "usage: zfs <list|get|ls|cat|snapshot|clone> [args...]");
            Ok(())
        }
        "list" => cmd_list(rest, out),
        "get" => cmd_get(rest, out),
        "ls" => cmd_ls(rest, out),
        "cat" => cmd_cat(rest, out),
        "snapshot" => cmd_snapshot(rest, out),
        "clone" => cmd_clone(rest, out),
        other => Err(format!("unknown zfs subcommand `{other}`")),
    }
}

fn cmd_list(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let mut scripted = false;
    let mut parseable = false;
    let mut recursive = false;
    let mut show_fs = false;
    let mut show_snap = false;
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
        match args[i].as_str() {
            "-H" => scripted = true,
            "-p" => parseable = true,
            "-r" => recursive = true,
            "-t" => {
                i += 1;
                let types = args
                    .get(i)
                    .ok_or_else(|| String::from("-t requires dataset type(s)"))?;
                for t in types.split(',') {
                    match t.trim() {
                        "filesystem" => show_fs = true,
                        "snapshot" => show_snap = true,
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
                cols = spec.split(',').map(|s| s.trim().to_lowercase()).collect();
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
        let datasets = pool
            .list_datasets()
            .map_err(|e| format!("list datasets `{img}`: {e}"))?;
        let root_used = datasets.first().map_or(0, |d| d.used_bytes);
        let avail = asize.saturating_sub(root_used);

        for ds in &datasets {
            if !recursive && ds.name.contains('/') {
                continue;
            }
            if show_fs {
                let mut fields = Vec::with_capacity(cols.len());
                for col in &cols {
                    let val = match col.as_str() {
                        "name" => ds.name.clone(),
                        "used" => format_bytes(ds.used_bytes, parseable),
                        "avail" => format_bytes(avail, parseable),
                        "refer" => format_bytes(ds.referenced_bytes, parseable),
                        "mountpoint" => format!("/{}", ds.name),
                        "encryption" => {
                            if ds.is_encrypted {
                                String::from("aes-256-gcm")
                            } else {
                                String::from("off")
                            }
                        }
                        other => return Err(format!("unsupported zfs property `{other}`")),
                    };
                    fields.push(val);
                }
                let _ = writeln!(out, "{}", fields.join("\t"));
            }

            if show_snap && let Ok(snaps) = pool.list_snapshots(&ds.name) {
                for snap in &snaps {
                    let full_name = format!("{}@{}", ds.name, snap.name);
                    let mut fields = Vec::with_capacity(cols.len());
                    for col in &cols {
                        let val = match col.as_str() {
                            "name" => full_name.clone(),
                            "used" => format_bytes(snap.unique_bytes, parseable),
                            "avail" => String::from("-"),
                            "refer" => format_bytes(snap.referenced_bytes, parseable),
                            "mountpoint" => String::from("-"),
                            "encryption" => {
                                if ds.is_encrypted {
                                    String::from("aes-256-gcm")
                                } else {
                                    String::from("off")
                                }
                            }
                            other => return Err(format!("unsupported zfs property `{other}`")),
                        };
                        fields.push(val);
                    }
                    let _ = writeln!(out, "{}", fields.join("\t"));
                }
            }
        }
    }

    Ok(())
}

fn cmd_get(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    if args.len() < 2 {
        return Err(String::from(
            "usage: zfs get <prop|all> <pool.img> [dataset]",
        ));
    }
    let prop_arg = args[0].to_lowercase();
    let img = &args[1];
    let filter_ds = args.get(2).map(String::as_str);

    let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
    let datasets = pool
        .list_datasets()
        .map_err(|e| format!("list datasets `{img}`: {e}"))?;

    for ds in &datasets {
        if let Some(target) = filter_ds
            && ds.name != target
        {
            continue;
        }
        let props: Vec<(&str, String)> = vec![
            ("type", String::from("filesystem")),
            ("used", format!("{}", ds.used_bytes)),
            ("referenced", format!("{}", ds.referenced_bytes)),
            (
                "encryption",
                if ds.is_encrypted {
                    String::from("aes-256-gcm")
                } else {
                    String::from("off")
                },
            ),
            ("creation", format!("{}", ds.creation_time)),
        ];
        for (k, v) in &props {
            if prop_arg == "all" || prop_arg.split(',').any(|p| p.trim() == *k) {
                let _ = writeln!(out, "{}\t{k}\t{v}\t-", ds.name);
            }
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

    let key_mat = if let Some(ref path) = raw_key_path {
        SecretKeyMaterial::from_raw_key_file(path)?
    } else if let Some(ref pw) = passphrase {
        SecretKeyMaterial::from_passphrase(pw)
    } else {
        SecretKeyMaterial::none()
    };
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

fn cmd_snapshot(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let (key_mat, pos) = parse_key_and_positionals(args)?;
    if pos.len() < 2 {
        return Err(String::from(
            "usage: zfs snapshot [--key <file>|--passphrase <pw>] <pool.img> <dataset@snap>",
        ));
    }
    let img = &pos[0];
    let spec = &pos[1];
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
