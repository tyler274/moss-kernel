//! `zdb` applet: VDEV labels (`-l`), uberblock ring (`-u`), MOS/DSL/DMU/ZAP (`-d`/`-dd`), and
//! block accounting + checksum verification (`-bbcc`).

use std::io::Write;

use moss_zfs::{
    DatasetKey, FileDevice, VdevProbe, ZfsPool, ZplFilesystem, probe_vdev, read_mos_directory_info,
    scrub_pool, scrub_pool_with_keys,
};

use crate::ReadOnlyScrubDevice;
use crate::key::SecretKeyMaterial;

pub fn run(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let mut show_labels = false;
    let mut show_uberblocks = false;
    let mut dump_datasets: u8 = 0;
    let mut check_blocks = false;
    let mut raw_key_path: Option<String> = None;
    let mut passphrase: Option<String> = None;
    let mut images: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-h" | "--help" => {
                let _ = writeln!(
                    out,
                    "usage: zdb [-l] [-u] [-d|-dd|-ddd|-dddd] [-bbcc] [--key <file>] [--passphrase <pw>] <pool.img...>"
                );
                return Ok(());
            }
            "-l" => show_labels = true,
            "-u" => show_uberblocks = true,
            "-d" => dump_datasets = dump_datasets.max(1),
            "-dd" => dump_datasets = dump_datasets.max(2),
            "-ddd" => dump_datasets = dump_datasets.max(3),
            "-dddd" => dump_datasets = 4,
            "-b" | "-bb" | "-bc" | "-bcc" | "-bbcc" => check_blocks = true,
            "--key" | "--raw-key-file" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| format!("{arg} requires a file path"))?;
                raw_key_path = Some(val.clone());
            }
            "--passphrase" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| format!("{arg} requires a passphrase"))?;
                passphrase = Some(val.clone());
            }
            s if s.starts_with('-') => {
                return Err(format!("unsupported zdb flag `{s}`"));
            }
            img => images.push(img.to_string()),
        }
        i += 1;
    }

    if images.is_empty() {
        return Err(String::from("missing pool image path"));
    }

    if !show_labels && !show_uberblocks && dump_datasets == 0 && !check_blocks {
        dump_datasets = 1;
    }

    let key_mat = SecretKeyMaterial::from_flags(raw_key_path.as_deref(), passphrase.as_deref())?;

    for img in &images {
        if show_labels {
            dump_labels(img, out)?;
        }
        if show_uberblocks {
            dump_uberblocks(img, out)?;
        }
        if dump_datasets > 0 {
            dump_mos_and_datasets(img, dump_datasets, &key_mat, out)?;
        }
        if check_blocks {
            run_bbcc(img, &key_mat, out)?;
        }
    }

    Ok(())
}

fn dump_labels(path: &str, out: &mut dyn Write) -> Result<(), String> {
    let dev = FileDevice::open(path).map_err(|e| format!("open `{path}`: {e}"))?;
    let probe: VdevProbe = probe_vdev(&dev).map_err(|e| format!("probe `{path}`: {e}"))?;

    for (idx, res) in probe.label_results.iter().enumerate() {
        let _ = writeln!(out, "------------------------------------");
        match res {
            Ok(lbl) => {
                let _ = writeln!(out, "LABEL {idx}");
                let _ = writeln!(out, "------------------------------------");
                let c = &lbl.config;
                let _ = writeln!(out, "    version: {}", c.version);
                let _ = writeln!(out, "    name: '{}'", c.name);
                let _ = writeln!(out, "    state: {}", c.state);
                let _ = writeln!(out, "    txg: {}", c.txg);
                let _ = writeln!(out, "    pool_guid: {}", c.pool_guid);
                let _ = writeln!(out, "    top_guid: {}", c.top_guid);
                let _ = writeln!(out, "    guid: {}", c.guid);
                if let Some(children) = c.vdev_children {
                    let _ = writeln!(out, "    vdev_children: {children}");
                }
                let vt = &c.vdev_tree;
                let _ = writeln!(out, "    vdev_tree:");
                let _ = writeln!(out, "        type: '{}'", vt.vdev_type);
                let _ = writeln!(out, "        id: {}", vt.id);
                let _ = writeln!(out, "        guid: {}", vt.guid);
                if let Some(ref p) = vt.path {
                    let _ = writeln!(out, "        path: '{p}'");
                }
                if let Some(ashift) = vt.ashift {
                    let _ = writeln!(out, "        ashift: {ashift}");
                }
                if let Some(asize) = vt.asize {
                    let _ = writeln!(out, "        asize: {asize}");
                }
                if let Some(ms_arr) = vt.metaslab_array {
                    let _ = writeln!(out, "        metaslab_array: {ms_arr}");
                }
                if let Some(ms_shift) = vt.metaslab_shift {
                    let _ = writeln!(out, "        metaslab_shift: {ms_shift}");
                }
                if !c.features_for_read.is_empty() {
                    let _ = writeln!(out, "    features_for_read:");
                    for feat in &c.features_for_read {
                        let _ = writeln!(out, "        {feat}");
                    }
                }
            }
            Err(e) => {
                let _ = writeln!(out, "LABEL {idx} (failed to unpack: {e})");
                let _ = writeln!(out, "------------------------------------");
            }
        }
    }

    Ok(())
}

fn dump_uberblocks(path: &str, out: &mut dyn Write) -> Result<(), String> {
    let dev = FileDevice::open(path).map_err(|e| format!("open `{path}`: {e}"))?;
    let probe = probe_vdev(&dev).map_err(|e| format!("probe `{path}`: {e}"))?;
    let ub = &probe.active_uberblock;
    let bp = &ub.uberblock.rootbp;
    let _ = writeln!(
        out,
        "Uberblock[{}] (label=L{}, off={:#x}):",
        ub.slot_index, ub.label_index, ub.physical_offset
    );
    let _ = writeln!(out, "    magic = {:016x}", ub.uberblock.magic);
    let _ = writeln!(out, "    version = {}", ub.uberblock.version);
    let _ = writeln!(out, "    txg = {}", ub.uberblock.txg);
    let _ = writeln!(out, "    guid_sum = {}", ub.uberblock.guid_sum);
    let _ = writeln!(out, "    timestamp = {}", ub.uberblock.timestamp);
    let _ = writeln!(
        out,
        "    rootbp = lsize={} psize={} comp={:?} cksum={:?} birth={}L/{}P",
        bp.lsize(),
        bp.psize(),
        bp.compression(),
        bp.checksum(),
        bp.logical_birth(),
        bp.physical_birth(),
    );
    let _ = writeln!(
        out,
        "    scan: valid={} corrupted={} empty={}",
        probe.scan_stats.valid_uberblocks,
        probe.scan_stats.corrupted_slots,
        probe.scan_stats.empty_slots,
    );
    Ok(())
}

fn dump_mos_and_datasets(
    path: &str,
    detail: u8,
    key_mat: &SecretKeyMaterial,
    out: &mut dyn Write,
) -> Result<(), String> {
    let dev = FileDevice::open(path).map_err(|e| format!("open `{path}`: {e}"))?;
    let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{path}`: {e}"))?;
    let (root_dataset_obj, checksum_salt) = read_mos_directory_info(&dev, pool.mos())
        .map_err(|e| format!("MOS directory `{path}`: {e}"))?;

    let _ = writeln!(
        out,
        "MOS: root_dataset={} has_salt={} txgs={}..{}",
        root_dataset_obj,
        checksum_salt.is_some(),
        pool.probe().best_label().config.txg,
        pool.probe().active_uberblock.uberblock.txg
    );

    let datasets = pool
        .list_datasets()
        .map_err(|e| format!("list datasets `{path}`: {e}"))?;
    for ds in &datasets {
        let _ = writeln!(
            out,
            "Dataset {}: dsl_dir={} head_obj={} origin_snap={} encrypted={} used={} refer={}",
            ds.name,
            ds.dsl_dir_obj,
            ds.head_dataset_obj,
            ds.origin_snap_obj,
            ds.is_encrypted,
            ds.used_bytes,
            ds.referenced_bytes,
        );
        if detail >= 2 {
            let key = if ds.is_encrypted {
                key_mat.as_dataset_key()
            } else {
                DatasetKey::None
            };
            if detail >= 3
                && let Ok(snaps) = pool.list_snapshots(&ds.name)
            {
                for snap in snaps {
                    let _ = writeln!(
                        out,
                        "  Snapshot {}@{}: guid={} ctime={} used={} refer={}",
                        ds.name,
                        snap.name,
                        snap.guid,
                        snap.creation_time,
                        snap.unique_bytes,
                        snap.referenced_bytes
                    );
                }
            }
            if let Ok(opened) = pool.open_dataset(&ds.name, key)
                && let Ok(zpl) = ZplFilesystem::open(&dev, &opened)
                && let Ok(entries) = zpl.readdir(zpl.root_ino())
            {
                let _ = writeln!(
                    out,
                    "  ZPL root_ino={} zpl_version={} root_entries={}",
                    zpl.root_ino(),
                    zpl.zpl_version(),
                    entries.len()
                );
                if detail >= 3 {
                    for entry in entries {
                        if entry.name == "." || entry.name == ".." {
                            continue;
                        }
                        if let Ok(st) = zpl.stat(entry.ino)
                            && let Ok(dn) = zpl.read_inode_dnode(entry.ino)
                        {
                            let _ = writeln!(
                                out,
                                "    Object {}: name='{}' type={} mode={:o} uid={} gid={} size={} links={} gen={} blksz={}",
                                entry.ino,
                                entry.name,
                                dn.dn_type,
                                st.mode,
                                st.uid,
                                st.gid,
                                st.size,
                                st.nlink,
                                st.generation,
                                u64::from(dn.dn_datablkszsec) * 512
                            );
                        }
                        if detail >= 4 {
                            if entry.d_type == 4
                                && let Ok(sub) = zpl.readdir(entry.ino)
                            {
                                let _ = writeln!(out, "      ZAP dir_entries={}", sub.len());
                            }
                            if let Ok(xattrs) = zpl.list_xattrs(entry.ino)
                                && !xattrs.is_empty()
                            {
                                let _ = writeln!(out, "      SA xattrs={xattrs:?}");
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn run_bbcc(path: &str, key_mat: &SecretKeyMaterial, out: &mut dyn Write) -> Result<(), String> {
    let raw_dev = FileDevice::open(path).map_err(|e| format!("open `{path}`: {e}"))?;
    let pool = ZfsPool::open(&raw_dev).map_err(|e| format!("open pool `{path}`: {e}"))?;
    let datasets = pool
        .list_datasets()
        .map_err(|e| format!("list datasets `{path}`: {e}"))?;
    drop(pool);

    let mut dev = ReadOnlyScrubDevice(raw_dev);

    let report = match key_mat.as_dataset_key() {
        DatasetKey::None => scrub_pool(&mut dev, false),
        key => {
            let keys: Vec<(String, DatasetKey<'_>)> = datasets
                .iter()
                .filter(|d| d.is_encrypted)
                .map(|d| (d.name.clone(), key))
                .collect();
            let refs: Vec<(&str, DatasetKey<'_>)> =
                keys.iter().map(|(n, k)| (n.as_str(), *k)).collect();
            scrub_pool_with_keys(&mut dev, false, &refs)
        }
    }
    .map_err(|e| format!("scrub `{path}`: {e}"))?;

    let _ = writeln!(
        out,
        "blocks_examined={} bytes_examined={} dvas_checked={} checksum_errors={} valid_labels={}/4",
        report.blocks_examined,
        report.bytes_examined,
        report.dvas_checked,
        report.checksum_errors,
        report.valid_labels,
    );
    if report.checksum_errors > 0 {
        return Err(format!(
            "checksum verification failed with {} error(s)",
            report.checksum_errors
        ));
    }
    Ok(())
}
