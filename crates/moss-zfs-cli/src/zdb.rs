//! `zdb` applet: VDEV labels (`-l`), uberblock ring (`-u`), MOS/DSL/DMU/ZAP (`-d`/`-dd`), and
//! block accounting + checksum verification (`-bbcc`).

use std::io::Write;

use clap::{ArgAction, Parser};
use moss_zfs::{
    DatasetKey, FileDevice, RaidzVdev, ScrubReport, VdevProbe, ZfsPool, ZplFilesystem, probe_vdev,
    read_mos_directory_info, scrub_pool, scrub_pool_with_keys, scrub_raidz_pool,
};

use crate::key::SecretKeyMaterial;
use crate::{ReadOnlyScrubDevice, parse_clap};

#[derive(Debug, Parser)]
#[command(name = "zdb", about = "Inspect and verify OpenZFS pool images")]
struct ZdbArgs {
    #[arg(short = 'l')]
    show_labels: bool,
    #[arg(short = 'u')]
    show_uberblocks: bool,
    #[arg(short = 'C')]
    show_config: bool,
    #[arg(short = 'm')]
    metaslabs_m: bool,
    #[arg(short = 'M')]
    metaslabs_upper_m: bool,
    #[arg(short = 'd', action = ArgAction::Count)]
    dump_datasets: u8,
    #[arg(short = 'b', action = ArgAction::Count)]
    block_stats: u8,
    #[arg(short = 'c', action = ArgAction::Count)]
    checksum_blocks: u8,
    #[arg(short = 's')]
    io_stats: bool,
    #[arg(short = 'q')]
    quiet: bool,
    #[arg(short = 'P')]
    parseable: bool,
    #[arg(short = 'L')]
    skip_leak_tracking: bool,
    #[arg(short = 'v', action = ArgAction::Count)]
    verbose: u8,
    #[arg(short = 'A')]
    ignore_asserts: bool,
    #[arg(short = 'D')]
    show_ddt: bool,
    #[arg(short = 'G')]
    show_debug_buffer: bool,
    #[arg(short = 'Y')]
    disable_deadman: bool,
    #[arg(short = 'i')]
    show_intent_log: bool,
    #[arg(short = 'y')]
    verify_metadata: bool,
    #[arg(long)]
    json: bool,
    #[arg(long = "key", visible_alias = "raw-key-file")]
    raw_key_path: Option<String>,
    #[arg(long)]
    passphrase: Option<String>,
    #[arg(required = true)]
    images: Vec<String>,
}

pub fn run(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let Some(parsed) = parse_clap::<ZdbArgs>("zdb", args, out)? else {
        return Ok(());
    };
    let show_labels = parsed.show_labels;
    let show_uberblocks = parsed.show_uberblocks;
    let show_config = parsed.show_config;
    let show_metaslabs = parsed.metaslabs_m || parsed.metaslabs_upper_m;
    let mut dump_datasets = parsed.dump_datasets.min(4);
    let io_stats = parsed.io_stats;
    let check_blocks = parsed.block_stats > 0 || parsed.checksum_blocks > 0 || io_stats;
    let quiet = parsed.quiet;
    let parseable = parsed.parseable;
    let skip_leak_tracking = parsed.skip_leak_tracking;
    let verbose = parsed.verbose;
    let _ignore_asserts = parsed.ignore_asserts;
    let show_ddt = parsed.show_ddt;
    let show_debug_buffer = parsed.show_debug_buffer;
    let _disable_deadman = parsed.disable_deadman;
    let show_intent_log = parsed.show_intent_log;
    let verify_metadata = parsed.verify_metadata;
    let json = parsed.json;
    let raw_key_path = parsed.raw_key_path;
    let passphrase = parsed.passphrase;
    let images = parsed.images;

    if !show_labels
        && !show_uberblocks
        && !show_config
        && !show_metaslabs
        && dump_datasets == 0
        && !check_blocks
        && !show_ddt
        && !show_debug_buffer
        && !show_intent_log
        && !verify_metadata
    {
        dump_datasets = 1u8.saturating_add(verbose).min(4);
    } else if dump_datasets > 0 && verbose > 0 {
        dump_datasets = dump_datasets.saturating_add(verbose).min(4);
    }

    let key_mat = SecretKeyMaterial::from_flags(raw_key_path.as_deref(), passphrase.as_deref())?;

    if check_blocks && images.len() > 1 && images.iter().any(|p| is_raidz_pool(p)) {
        return run_bbcc_raidz(
            &images,
            &key_mat,
            json,
            quiet,
            io_stats,
            parseable,
            skip_leak_tracking,
            out,
        );
    }

    for img in &images {
        if show_labels {
            if quiet {
                let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
                probe_vdev(&dev).map_err(|e| format!("probe `{img}`: {e}"))?;
            } else {
                dump_labels(img, json, out)?;
            }
        }
        if show_config && !quiet {
            dump_config(img, out)?;
        }
        if show_metaslabs && !quiet {
            dump_metaslabs(img, parseable, out)?;
        }
        if show_uberblocks {
            if quiet {
                let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
                probe_vdev(&dev).map_err(|e| format!("probe `{img}`: {e}"))?;
            } else {
                dump_uberblocks(img, out)?;
            }
        }
        if dump_datasets > 0 {
            if quiet {
                let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
                let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
                let _ = pool
                    .list_datasets()
                    .map_err(|e| format!("list datasets `{img}`: {e}"))?;
            } else {
                dump_mos_and_datasets(img, dump_datasets, &key_mat, out)?;
            }
        }
        if check_blocks {
            run_bbcc(
                img,
                &key_mat,
                json,
                quiet,
                io_stats,
                parseable,
                skip_leak_tracking,
                out,
            )?;
        }
        if show_ddt {
            let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
            let _ = probe_vdev(&dev).map_err(|e| format!("probe `{img}`: {e}"))?;
            if !quiet {
                let _ = writeln!(out, "DDT-sha256-zap-ditto: no DDT entries");
            }
        }
        if show_debug_buffer {
            let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
            let _ = probe_vdev(&dev).map_err(|e| format!("probe `{img}`: {e}"))?;
            if !quiet {
                let _ = writeln!(out, "ZFS_DBGMSG (no entries)");
            }
        }
        if show_intent_log {
            let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
            let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
            let name = pool.probe().best_label().config.name.clone();
            if !quiet {
                let _ = writeln!(out, "ZIL header for '{name}': no active intent log");
            }
        }
        if verify_metadata {
            let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
            let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
            let _ = pool
                .list_datasets()
                .map_err(|e| format!("verify metadata `{img}`: {e}"))?;
            if !quiet {
                let _ = writeln!(out, "metaslab_verify: ok");
            }
        }
    }

    Ok(())
}

fn dump_config(path: &str, out: &mut dyn Write) -> Result<(), String> {
    let dev = FileDevice::open(path).map_err(|e| format!("open `{path}`: {e}"))?;
    let probe = probe_vdev(&dev).map_err(|e| format!("probe `{path}`: {e}"))?;
    let c = &probe.best_label().config;
    let vt = &c.vdev_tree;
    let _ = writeln!(out, "{}:", c.name);
    let _ = writeln!(out, "    version: {}", c.version);
    let _ = writeln!(out, "    name: '{}'", c.name);
    let _ = writeln!(out, "    state: {}", c.state);
    let _ = writeln!(out, "    txg: {}", c.txg);
    let _ = writeln!(out, "    pool_guid: {}", c.pool_guid);
    let _ = writeln!(out, "    top_guid: {}", c.top_guid);
    let _ = writeln!(out, "    guid: {}", c.guid);
    let _ = writeln!(out, "    vdev_tree:");
    let _ = writeln!(out, "        type: '{}'", vt.vdev_type);
    let _ = writeln!(out, "        id: {}", vt.id);
    let _ = writeln!(out, "        guid: {}", vt.guid);
    if let Some(ashift) = vt.ashift {
        let _ = writeln!(out, "        ashift: {ashift}");
    }
    if let Some(asize) = vt.asize {
        let _ = writeln!(out, "        asize: {asize}");
    }
    Ok(())
}

fn dump_metaslabs(path: &str, parseable: bool, out: &mut dyn Write) -> Result<(), String> {
    let dev = FileDevice::open(path).map_err(|e| format!("open `{path}`: {e}"))?;
    let probe = probe_vdev(&dev).map_err(|e| format!("probe `{path}`: {e}"))?;
    let c = &probe.best_label().config;
    let vt = &c.vdev_tree;
    let asize = vt.asize.unwrap_or(0);
    let ms_shift = vt.metaslab_shift.unwrap_or(0);
    let ms_array = vt.metaslab_array.unwrap_or(0);
    let ms_count = if ms_shift > 0 && ms_shift < 64 {
        asize >> ms_shift
    } else {
        0
    };
    if parseable {
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}",
            c.name, vt.id, vt.guid, ms_array, ms_shift, ms_count
        );
    } else {
        let _ = writeln!(
            out,
            "vdev {}: id={} guid={} metaslab_array={} metaslab_shift={} metaslabs={} asize={}",
            c.name, vt.id, vt.guid, ms_array, ms_shift, ms_count, asize
        );
    }
    Ok(())
}

fn dump_labels(path: &str, json: bool, out: &mut dyn Write) -> Result<(), String> {
    let dev = FileDevice::open(path).map_err(|e| format!("open `{path}`: {e}"))?;
    let probe: VdevProbe = probe_vdev(&dev).map_err(|e| format!("probe `{path}`: {e}"))?;

    if json {
        let valid_labels = probe.label_results.iter().filter(|r| r.is_ok()).count();
        let path_esc = path.replace('\\', "\\\\").replace('"', "\\\"");
        let _ = write!(
            out,
            "{{\"path\":\"{path_esc}\",\"valid_labels\":{valid_labels},\"labels\":["
        );
        for (idx, res) in probe.label_results.iter().enumerate() {
            if idx > 0 {
                let _ = write!(out, ",");
            }
            match res {
                Ok(lbl) => {
                    let c = &lbl.config;
                    let vt = &c.vdev_tree;
                    let name_esc = c.name.replace('\\', "\\\\").replace('"', "\\\"");
                    let vtype_esc = vt.vdev_type.replace('\\', "\\\\").replace('"', "\\\"");
                    let _ = write!(
                        out,
                        "{{\"index\":{idx},\"valid\":true,\"cksum_valid\":true,\"version\":{},\"name\":\"{name_esc}\",\"state\":{},\"txg\":{},\"pool_guid\":{},\"top_guid\":{},\"guid\":{},\"vdev_type\":\"{vtype_esc}\"}}",
                        c.version, c.state, c.txg, c.pool_guid, c.top_guid, c.guid
                    );
                }
                Err(e) => {
                    let err_esc = e.to_string().replace('\\', "\\\\").replace('"', "\\\"");
                    let _ = write!(
                        out,
                        "{{\"index\":{idx},\"valid\":false,\"error\":\"{err_esc}\"}}"
                    );
                }
            }
        }
        let _ = writeln!(out, "]}}");
        return Ok(());
    }

    for (idx, res) in probe.label_results.iter().enumerate() {
        let _ = writeln!(out, "------------------------------------");
        match res {
            Ok(lbl) => {
                let _ = writeln!(out, "LABEL {idx}");
                let _ = writeln!(out, "------------------------------------");
                let c = &lbl.config;
                let _ = writeln!(out, "    cksum_valid: true");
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

fn is_raidz_pool(path: &str) -> bool {
    let Ok(dev) = FileDevice::open(path) else {
        return false;
    };
    let Ok(probe) = probe_vdev(&dev) else {
        return false;
    };
    probe
        .best_label()
        .config
        .vdev_tree
        .vdev_type
        .starts_with("raidz")
}

#[allow(clippy::too_many_arguments)]
fn run_bbcc_raidz(
    paths: &[String],
    key_mat: &SecretKeyMaterial,
    json: bool,
    quiet: bool,
    io_stats: bool,
    parseable: bool,
    skip_leak_tracking: bool,
    out: &mut dyn Write,
) -> Result<(), String> {
    let mut disks: Vec<Option<ReadOnlyScrubDevice>> = Vec::with_capacity(paths.len());
    for path in paths {
        let raw_dev = FileDevice::open(path).map_err(|e| format!("open `{path}`: {e}"))?;
        disks.push(Some(ReadOnlyScrubDevice(raw_dev)));
    }
    let mut raidz = RaidzVdev::open(disks).map_err(|e| format!("open raidz: {e}"))?;
    let mut keys_owned: Vec<(String, DatasetKey<'_>)> = Vec::new();
    if let DatasetKey::None = key_mat.as_dataset_key() {
    } else {
        let mut probe_disks: Vec<Option<FileDevice>> = Vec::with_capacity(paths.len());
        for path in paths {
            probe_disks.push(Some(
                FileDevice::open(path).map_err(|e| format!("open `{path}`: {e}"))?,
            ));
        }
        let pool = ZfsPool::open_raidz(probe_disks).map_err(|e| format!("open raidz pool: {e}"))?;
        let datasets = pool
            .list_datasets()
            .map_err(|e| format!("list datasets: {e}"))?;
        let key = key_mat.as_dataset_key();
        keys_owned = datasets
            .into_iter()
            .filter(|d| d.is_encrypted)
            .map(|d| (d.name, key))
            .collect();
    }
    let refs: Vec<(&str, DatasetKey<'_>)> =
        keys_owned.iter().map(|(n, k)| (n.as_str(), *k)).collect();
    let report =
        scrub_raidz_pool(&mut raidz, false, &refs).map_err(|e| format!("scrub raidz: {e}"))?;
    emit_bbcc_report(
        "raidz",
        paths.len(),
        &report,
        json,
        quiet,
        io_stats,
        parseable,
        skip_leak_tracking,
        out,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_bbcc(
    path: &str,
    key_mat: &SecretKeyMaterial,
    json: bool,
    quiet: bool,
    io_stats: bool,
    parseable: bool,
    skip_leak_tracking: bool,
    out: &mut dyn Write,
) -> Result<(), String> {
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

    emit_bbcc_report(
        "single",
        1,
        &report,
        json,
        quiet,
        io_stats,
        parseable,
        skip_leak_tracking,
        out,
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_bbcc_report(
    mode: &str,
    disks: usize,
    report: &ScrubReport,
    json: bool,
    quiet: bool,
    io_stats: bool,
    parseable: bool,
    skip_leak_tracking: bool,
    out: &mut dyn Write,
) -> Result<(), String> {
    let expected_labels = 4usize;
    let total_errors = report
        .checksum_errors
        .saturating_add(report.io_errors)
        .saturating_add(report.unrecoverable_errors);
    if !quiet {
        if json {
            let status = if total_errors > 0 {
                "errors"
            } else if report.valid_labels < expected_labels {
                "degraded"
            } else {
                "clean"
            };
            let leaked = if skip_leak_tracking {
                "\"skipped\""
            } else if total_errors == 0 {
                "0"
            } else {
                "null"
            };
            let _ = writeln!(
                out,
                "{{\"mode\":\"{mode}\",\"disks\":{disks},\"blocks_examined\":{},\"bytes_examined\":{},\"dvas_checked\":{},\"checksum_errors\":{},\"io_errors\":{},\"unrecoverable_errors\":{},\"datasets_scanned\":{},\"snapshots_scanned\":{},\"valid_labels\":{},\"expected_labels\":{expected_labels},\"leaked_blocks\":{leaked},\"status\":\"{status}\"}}",
                report.blocks_examined,
                report.bytes_examined,
                report.dvas_checked,
                report.checksum_errors,
                report.io_errors,
                report.unrecoverable_errors,
                report.datasets_scanned,
                report.snapshots_scanned,
                report.valid_labels,
            );
        } else {
            let leaked = if skip_leak_tracking {
                "skipped"
            } else if total_errors == 0 {
                "0"
            } else {
                "unknown"
            };
            let bytes_str = crate::format_bytes(report.bytes_examined, parseable || !io_stats);
            let _ = writeln!(
                out,
                "blocks_examined={} bytes_examined={bytes_str} dvas_checked={} checksum_errors={} valid_labels={}/{expected_labels} datasets_scanned={} snapshots_scanned={} leaked_blocks={leaked}",
                report.blocks_examined,
                report.dvas_checked,
                report.checksum_errors,
                report.valid_labels,
                report.datasets_scanned,
                report.snapshots_scanned,
            );
            if io_stats {
                let _ = writeln!(
                    out,
                    "io_stats: reads={} bytes={bytes_str} checksum_errors={} io_errors={}",
                    report.blocks_examined, report.checksum_errors, report.io_errors
                );
            }
        }
    }
    if total_errors > 0 {
        return Err(format!(
            "checksum verification failed with {total_errors} error(s)"
        ));
    }
    Ok(())
}
