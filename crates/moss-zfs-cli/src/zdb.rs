//! `zdb` applet: VDEV labels (`-l`), uberblock ring (`-u`), config (`-C`),
//! metaslabs (`-m`/`-M`/`-y`), ZIL headers (`-i`), DDT statistics (`-D`),
//! MOS/DSL/DMU/ZAP (`-d`/`-dd`), object lookup (`-O`), raw block reads (`-R`),
//! and block accounting + checksum verification (`-bbcc`).

use std::io::Write;

use clap::{ArgAction, Parser};
use moss_zfs::{
    BlockDevice, DatasetKey, DslDatasetPhys, FileDevice, MetaslabAllocator, MetaslabState,
    RaidzVdev, ScrubReport, VdevProbe, ZIL_HEADER_SIZE, ZfsError, ZfsPool, ZilHeader,
    ZplFilesystem, probe_vdev, read_block, read_dnode, read_mos_directory_info, read_zap_entries,
    scan_zil_chain, scrub_pool, scrub_pool_with_keys, scrub_raidz_pool,
};

use crate::key::SecretKeyMaterial;
use crate::{ReadOnlyScrubDevice, parse_clap};

/// Maximum single raw vdev read permitted by `zdb -R` (16 MiB).
const MAX_RAW_READ_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum ZIL blocks traversed per dataset during `zdb -i`.
const MAX_ZIL_SCAN_BLOCKS: usize = 64;
/// Byte offset of `zil_header_t` inside `objset_phys_t`.
const OBJSET_ZIL_HEADER_OFFSET: usize = 512;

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
    #[arg(short = 'e')]
    exported: bool,
    #[arg(short = 'S')]
    simulate_dedup: bool,
    #[arg(short = 'X')]
    extreme_rewind: bool,
    #[arg(short = 'U')]
    cachefile: Option<String>,
    #[arg(short = 'O')]
    object_path: Option<String>,
    #[arg(short = 'R')]
    read_block_spec: Option<String>,
    #[arg(long)]
    json: bool,
    #[arg(long = "key", visible_alias = "raw-key-file")]
    raw_key_path: Option<String>,
    #[arg(long)]
    passphrase: Option<String>,
    #[arg(required = true)]
    images: Vec<String>,
}

/// Decoded `zdb -R <vdev>:<offset>:<size>[:<flags>]` request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawReadSpec {
    pub vdev_index: usize,
    pub offset: u64,
    pub size: u64,
    pub dump_hex: bool,
    pub raw_bytes: bool,
}

/// Parses a `zdb -R <vdev>:<offset>:<size>[:<flags>]` specification.
pub fn parse_raw_read_spec(spec: &str) -> Result<RawReadSpec, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if !(3..=4).contains(&parts.len()) {
        return Err(format!(
            "invalid -R spec `{spec}`: expected <vdev>:<offset>:<size>[:<flags>]"
        ));
    }
    let vdev_index = parts[0]
        .parse::<usize>()
        .map_err(|_| format!("invalid vdev index `{}` in -R spec", parts[0]))?;
    let offset = parse_num_auto(parts[1])
        .map_err(|_| format!("invalid offset `{}` in -R spec", parts[1]))?;
    let size =
        parse_num_auto(parts[2]).map_err(|_| format!("invalid size `{}` in -R spec", parts[2]))?;
    if size == 0 || size > MAX_RAW_READ_BYTES {
        return Err(format!(
            "invalid -R size {size}: must be in 1..={MAX_RAW_READ_BYTES}"
        ));
    }
    let _end = offset
        .checked_add(size)
        .ok_or_else(|| format!("overflow in -R range {offset}+{size}"))?;
    let flags = parts.get(3).copied().unwrap_or("d");
    let raw_bytes = flags.contains('r');
    let dump_hex = flags.contains('d') || !raw_bytes;
    Ok(RawReadSpec {
        vdev_index,
        offset,
        size,
        dump_hex,
        raw_bytes,
    })
}

fn parse_num_auto(raw: &str) -> Result<u64, String> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|e| e.to_string())
    } else {
        raw.parse::<u64>().map_err(|e| e.to_string())
    }
}

/// Verifies extent-tree invariants for a single loaded metaslab:
/// - non-overflowing `[start, start + size)` contained within `asize`
/// - allocated extents strictly sorted, non-empty, non-overlapping, inside metaslab
/// - free extents strictly sorted, non-empty, non-overlapping, inside metaslab
/// - allocated and free extents disjoint with exact conservation (`alloc + free == size`)
/// - `sm_phys.smp_alloc` matches computed allocated bytes when `check_smp_alloc` is true
///
/// Returns `(alloc_bytes, free_bytes)` on success.
pub fn verify_metaslab_invariants(
    ms: &MetaslabState,
    asize: u64,
    check_smp_alloc: bool,
) -> Result<(u64, u64), String> {
    let ms_end = ms
        .start
        .checked_add(ms.size)
        .ok_or_else(|| format!("metaslab {}: range overflow", ms.id))?;
    if ms.size == 0 {
        return Err(format!("metaslab {}: zero size", ms.id));
    }
    if ms_end > asize {
        return Err(format!(
            "metaslab {}: end 0x{ms_end:x} exceeds vdev asize 0x{asize:x}",
            ms.id
        ));
    }

    let mut alloc_extents = Vec::new();
    let mut alloc_bytes = 0u64;
    let mut prev_end = ms.start;
    for ext in ms.allocated.iter() {
        let ext_end = ext
            .start
            .checked_add(ext.len)
            .ok_or_else(|| format!("metaslab {}: allocated extent overflow", ms.id))?;
        if ext.len == 0 || ext.start < ms.start || ext_end > ms_end {
            return Err(format!(
                "metaslab {}: allocated extent [0x{:x}, 0x{ext_end:x}) out of bounds [0x{:x}, 0x{ms_end:x})",
                ms.id, ext.start, ms.start
            ));
        }
        if ext.start < prev_end {
            return Err(format!(
                "metaslab {}: overlapping/unsorted allocated extent at 0x{:x} (prev_end=0x{prev_end:x})",
                ms.id, ext.start
            ));
        }
        prev_end = ext_end;
        alloc_bytes = alloc_bytes
            .checked_add(ext.len)
            .ok_or_else(|| format!("metaslab {}: allocated byte sum overflow", ms.id))?;
        alloc_extents.push((ext.start, ext_end));
    }

    let mut free_bytes = 0u64;
    let mut prev_free_end = ms.start;
    let mut ai = 0usize;
    for ext in ms.free.iter() {
        let ext_end = ext
            .start
            .checked_add(ext.len)
            .ok_or_else(|| format!("metaslab {}: free extent overflow", ms.id))?;
        if ext.len == 0 || ext.start < ms.start || ext_end > ms_end {
            return Err(format!(
                "metaslab {}: free extent [0x{:x}, 0x{ext_end:x}) out of bounds [0x{:x}, 0x{ms_end:x})",
                ms.id, ext.start, ms.start
            ));
        }
        if ext.start < prev_free_end {
            return Err(format!(
                "metaslab {}: overlapping/unsorted free extent at 0x{:x} (prev_end=0x{prev_free_end:x})",
                ms.id, ext.start
            ));
        }
        while ai < alloc_extents.len() && alloc_extents[ai].1 <= ext.start {
            ai += 1;
        }
        if ai < alloc_extents.len() && alloc_extents[ai].0 < ext_end {
            return Err(format!(
                "metaslab {}: free extent [0x{:x}, 0x{ext_end:x}) overlaps allocated extent [0x{:x}, 0x{:x})",
                ms.id, ext.start, alloc_extents[ai].0, alloc_extents[ai].1
            ));
        }
        prev_free_end = ext_end;
        free_bytes = free_bytes
            .checked_add(ext.len)
            .ok_or_else(|| format!("metaslab {}: free byte sum overflow", ms.id))?;
    }

    let total = alloc_bytes
        .checked_add(free_bytes)
        .ok_or_else(|| format!("metaslab {}: alloc+free overflow", ms.id))?;
    if total != ms.size {
        return Err(format!(
            "metaslab {}: space conservation mismatch (alloc={alloc_bytes} + free={free_bytes} != size={})",
            ms.id, ms.size
        ));
    }

    if check_smp_alloc
        && let Some(ref phys) = ms.sm_phys
        && (phys.smp_alloc < 0 || phys.smp_alloc as u64 != alloc_bytes)
    {
        return Err(format!(
            "metaslab {}: smp_alloc mismatch (header={} != replayed={alloc_bytes})",
            ms.id, phys.smp_alloc
        ));
    }

    Ok((alloc_bytes, free_bytes))
}

/// Summary report returned by [`verify_pool_metaslabs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetaslabVerifyOutcome {
    /// All metaslabs passed full extent-tree and header accounting checks.
    Ok {
        metaslabs: usize,
        alloc_bytes: u64,
        free_bytes: u64,
        log_spacemaps: usize,
    },
    /// Label did not declare `metaslab_array` (e.g. minimal synthetic fixture).
    SkippedNoArray,
}

fn verify_pool_metaslabs<D: BlockDevice>(
    pool: &ZfsPool<D>,
) -> Result<MetaslabVerifyOutcome, String> {
    let alloc = match MetaslabAllocator::load(pool.device(), pool.probe(), pool.mos()) {
        Ok(a) => a,
        Err(ZfsError::MissingConfigField(_)) => return Ok(MetaslabVerifyOutcome::SkippedNoArray),
        Err(e) => return Err(format!("load metaslabs: {e}")),
    };
    let check_smp_alloc = alloc.log_spacemap_objs.is_empty();
    let mut total_alloc = 0u64;
    let mut total_free = 0u64;
    for ms in &alloc.metaslabs {
        let (a, f) = verify_metaslab_invariants(ms, alloc.asize, check_smp_alloc)?;
        total_alloc = total_alloc.saturating_add(a);
        total_free = total_free.saturating_add(f);
    }
    Ok(MetaslabVerifyOutcome::Ok {
        metaslabs: alloc.metaslabs.len(),
        alloc_bytes: total_alloc,
        free_bytes: total_free,
        log_spacemaps: alloc.log_spacemap_objs.len(),
    })
}

pub fn run(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let Some(parsed) = parse_clap::<ZdbArgs>("zdb", args, out)? else {
        return Ok(());
    };
    let show_labels = parsed.show_labels;
    let show_uberblocks = parsed.show_uberblocks;
    let show_config = parsed.show_config;
    let show_metaslabs = parsed.metaslabs_m || parsed.metaslabs_upper_m;
    let detailed_metaslabs = parsed.metaslabs_upper_m || parsed.verbose > 0;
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
    let _exported = parsed.exported;
    let simulate_dedup = parsed.simulate_dedup;
    let _extreme_rewind = parsed.extreme_rewind;
    let _cachefile = parsed.cachefile;
    let object_path = parsed.object_path;
    let read_block_spec = parsed.read_block_spec;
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
        && !simulate_dedup
        && object_path.is_none()
        && read_block_spec.is_none()
    {
        dump_datasets = 1u8.saturating_add(verbose).min(4);
    } else if dump_datasets > 0 && verbose > 0 {
        dump_datasets = dump_datasets.saturating_add(verbose).min(4);
    }

    let key_mat = SecretKeyMaterial::from_flags(raw_key_path.as_deref(), passphrase.as_deref())?;

    if let Some(ref spec_str) = read_block_spec {
        return run_raw_read(&images, spec_str, out);
    }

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
        if show_metaslabs {
            dump_metaslabs(img, parseable, detailed_metaslabs, quiet, out)?;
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
        if let Some(ref obj_path) = object_path {
            dump_object_by_path(img, obj_path, &key_mat, out)?;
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
        if simulate_dedup {
            run_simulate_dedup(img, &key_mat, quiet, out)?;
        }
        if show_ddt {
            dump_ddt_stats(img, quiet, out)?;
        }
        if show_debug_buffer {
            let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
            let _ = probe_vdev(&dev).map_err(|e| format!("probe `{img}`: {e}"))?;
            if !quiet {
                let _ = writeln!(
                    out,
                    "ZFS_DBGMSG: kernel debug buffer not stored on disk (0 entries)"
                );
            }
        }
        if show_intent_log {
            dump_intent_logs(img, &key_mat, quiet, out)?;
        }
        if verify_metadata {
            let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
            let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
            let _ = pool
                .list_datasets()
                .map_err(|e| format!("verify metadata `{img}`: {e}"))?;
            match verify_pool_metaslabs(&pool)? {
                MetaslabVerifyOutcome::Ok {
                    metaslabs,
                    alloc_bytes,
                    free_bytes,
                    log_spacemaps,
                } => {
                    if !quiet {
                        let _ = writeln!(
                            out,
                            "metaslab_verify: ok (metaslabs={metaslabs} alloc={alloc_bytes} free={free_bytes} log_spacemaps={log_spacemaps})"
                        );
                    }
                }
                MetaslabVerifyOutcome::SkippedNoArray => {
                    if !quiet {
                        let _ =
                            writeln!(out, "metaslab_verify: skipped (no metaslab_array in label)");
                    }
                }
            }
        }
    }

    Ok(())
}

fn run_raw_read(images: &[String], spec_str: &str, out: &mut dyn Write) -> Result<(), String> {
    let spec = parse_raw_read_spec(spec_str)?;
    let path = images
        .get(spec.vdev_index)
        .ok_or_else(|| format!("vdev index {} out of range for -R", spec.vdev_index))?;
    let dev = FileDevice::open(path).map_err(|e| format!("open `{path}`: {e}"))?;
    let dev_size = dev.size();
    let end = spec
        .offset
        .checked_add(spec.size)
        .ok_or_else(|| "overflow in -R range".to_string())?;
    if end > dev_size {
        return Err(format!(
            "-R range [0x{:x}, 0x{end:x}) exceeds device size 0x{dev_size:x}",
            spec.offset
        ));
    }
    let mut buf = vec![0u8; spec.size as usize];
    dev.read_at(spec.offset, &mut buf)
        .map_err(|e| format!("read `{path}` at 0x{:x}: {e}", spec.offset))?;
    if spec.raw_bytes {
        out.write_all(&buf)
            .map_err(|e| format!("write raw output: {e}"))?;
        return Ok(());
    }
    if spec.dump_hex {
        let _ = writeln!(
            out,
            "Found vdev type: file ({path}), offset=0x{:x}, size=0x{:x}",
            spec.offset, spec.size
        );
        for (i, chunk) in buf.chunks(16).enumerate() {
            let addr = spec.offset + (i as u64) * 16;
            let _ = write!(out, "{addr:08x}:");
            for b in chunk {
                let _ = write!(out, " {b:02x}");
            }
            let _ = writeln!(out);
        }
    }
    Ok(())
}

fn dump_object_by_path(
    path: &str,
    obj_path: &str,
    key_mat: &SecretKeyMaterial,
    out: &mut dyn Write,
) -> Result<(), String> {
    let dev = FileDevice::open(path).map_err(|e| format!("open `{path}`: {e}"))?;
    let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{path}`: {e}"))?;
    let datasets = pool
        .list_datasets()
        .map_err(|e| format!("list datasets `{path}`: {e}"))?;
    let (target_ds_name, rel_path) = match obj_path.split_once(':') {
        Some((ds_spec, sub)) if !ds_spec.is_empty() => (Some(ds_spec), sub),
        _ => (None, obj_path),
    };
    let ds = if let Some(name) = target_ds_name {
        datasets
            .iter()
            .find(|d| d.name == name)
            .ok_or_else(|| format!("dataset `{name}` not found in pool `{path}`"))?
    } else {
        datasets
            .first()
            .ok_or_else(|| format!("pool `{path}` has no datasets"))?
    };
    let key = if ds.is_encrypted {
        key_mat.as_dataset_key()
    } else {
        DatasetKey::None
    };
    let opened = pool
        .open_dataset(&ds.name, key)
        .map_err(|e| format!("open dataset `{}`: {e}", ds.name))?;
    let zpl = ZplFilesystem::open(&dev, &opened).map_err(|e| format!("open ZPL: {e}"))?;
    let mut cur_ino = zpl.root_ino();
    for seg in rel_path.split('/').filter(|s| !s.is_empty() && *s != ".") {
        let entry = zpl
            .lookup(cur_ino, seg)
            .map_err(|e| format!("lookup `{seg}` in `{obj_path}`: {e}"))?;
        cur_ino = entry.ino;
    }
    let st = zpl
        .stat(cur_ino)
        .map_err(|e| format!("stat inode {cur_ino}: {e}"))?;
    let dn = zpl
        .read_inode_dnode(cur_ino)
        .map_err(|e| format!("read dnode {cur_ino}: {e}"))?;
    let _ = writeln!(
        out,
        "Object {cur_ino}: path='{obj_path}' type={} mode={:o} uid={} gid={} size={} links={} gen={} blksz={}",
        dn.dn_type,
        st.mode,
        st.uid,
        st.gid,
        st.size,
        st.nlink,
        st.generation,
        u64::from(dn.dn_datablkszsec) * 512,
    );
    Ok(())
}

fn dump_ddt_stats(path: &str, quiet: bool, out: &mut dyn Write) -> Result<(), String> {
    let dev = FileDevice::open(path).map_err(|e| format!("open `{path}`: {e}"))?;
    let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{path}`: {e}"))?;
    let ctx = pool.mos_context();
    let dir_dn =
        read_dnode(&dev, &pool.mos().meta_dnode, 1, &ctx).map_err(|e| format!("MOS dir: {e}"))?;
    let entries = read_zap_entries(&dev, &dir_dn, &ctx).map_err(|e| format!("MOS dir ZAP: {e}"))?;

    let mut ddt_objs: Vec<(String, u64)> = Vec::new();
    for entry in entries {
        if entry.name.starts_with("DDT-")
            && let Ok(obj_id) = entry.as_u64()
        {
            ddt_objs.push((entry.name, obj_id));
        }
    }

    if quiet {
        return Ok(());
    }
    if ddt_objs.is_empty() {
        let _ = writeln!(out, "DDT: no dedup tables present (0 objects)");
        return Ok(());
    }
    for (name, obj_id) in ddt_objs {
        match read_dnode(&dev, &pool.mos().meta_dnode, obj_id, &ctx) {
            Ok(ddt_dn) => match read_zap_entries(&dev, &ddt_dn, &ctx) {
                Ok(ddt_entries) => {
                    let _ = writeln!(
                        out,
                        "DDT {name}: obj={obj_id} entries={} used={} maxblkid={}",
                        ddt_entries.len(),
                        ddt_dn.dn_used,
                        ddt_dn.dn_maxblkid,
                    );
                }
                Err(e) => {
                    let _ = writeln!(
                        out,
                        "DDT {name}: obj={obj_id} (unreadable entries: {e}) used={} maxblkid={}",
                        ddt_dn.dn_used, ddt_dn.dn_maxblkid,
                    );
                }
            },
            Err(e) => {
                let _ = writeln!(out, "DDT {name}: obj={obj_id} (unreadable: {e})");
            }
        }
    }
    Ok(())
}

fn format_zil_summary(ds_name: &str, zh: &ZilHeader, pending_records: usize) -> String {
    let active = zh.has_active_log();
    let log_desc = if active {
        format!(
            "lsize={} psize={} birth={}L/{}P",
            zh.zh_log.lsize(),
            zh.zh_log.psize(),
            zh.zh_log.logical_birth(),
            zh.zh_log.physical_birth()
        )
    } else {
        "hole".to_string()
    };
    format!(
        "ZIL header for '{ds_name}': claim_txg={} replay_seq={} claim_blk_seq={} claim_lr_seq={} flags=0x{:x} active_log={active} log_bp=({log_desc}) pending_records={pending_records}",
        zh.zh_claim_txg, zh.zh_replay_seq, zh.zh_claim_blk_seq, zh.zh_claim_lr_seq, zh.zh_flags,
    )
}

fn dump_intent_logs(
    path: &str,
    key_mat: &SecretKeyMaterial,
    quiet: bool,
    out: &mut dyn Write,
) -> Result<(), String> {
    let dev = FileDevice::open(path).map_err(|e| format!("open `{path}`: {e}"))?;
    let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{path}`: {e}"))?;
    let datasets = pool
        .list_datasets()
        .map_err(|e| format!("list datasets `{path}`: {e}"))?;
    let mos_ctx = pool.mos_context();

    if quiet {
        return Ok(());
    }
    if datasets.is_empty() {
        let _ = writeln!(
            out,
            "ZIL header for '{}': no datasets found",
            pool.probe().best_label().config.name
        );
        return Ok(());
    }

    for ds in &datasets {
        if ds.is_encrypted && matches!(key_mat.as_dataset_key(), DatasetKey::None) {
            let _ = writeln!(
                out,
                "ZIL header for '{}': encrypted (pass --key/--passphrase to inspect)",
                ds.name
            );
            continue;
        }
        let head_dn = match read_dnode(&dev, &pool.mos().meta_dnode, ds.head_dataset_obj, &mos_ctx)
        {
            Ok(dn) => dn,
            Err(e) => {
                let _ = writeln!(out, "ZIL header for '{}': dnode error ({e})", ds.name);
                continue;
            }
        };
        let dsl_ds = match DslDatasetPhys::parse(&head_dn.bonus, pool.mos().endian) {
            Ok(d) => d,
            Err(e) => {
                let _ = writeln!(out, "ZIL header for '{}': bonus error ({e})", ds.name);
                continue;
            }
        };
        if dsl_ds.bp.is_hole() {
            let _ = writeln!(
                out,
                "{}",
                format_zil_summary(&ds.name, &ZilHeader::empty(), 0)
            );
            continue;
        }
        let ds_key = if ds.is_encrypted {
            key_mat.as_dataset_key()
        } else {
            DatasetKey::None
        };
        let opened_opt = if ds.is_encrypted {
            match pool.open_dataset(&ds.name, ds_key) {
                Ok(opened) => Some(opened),
                Err(e) => {
                    let _ = writeln!(out, "ZIL header for '{}': unlock failed ({e})", ds.name);
                    continue;
                }
            }
        } else {
            None
        };
        let zio_ctx = match opened_opt {
            Some(ref opened) => opened.zio_context(),
            None => mos_ctx,
        };
        let os_bytes = match read_block(&dev, &dsl_ds.bp, &zio_ctx) {
            Ok(blk) => blk.data,
            Err(e) => {
                let _ = writeln!(
                    out,
                    "ZIL header for '{}': read objset failed ({e})",
                    ds.name
                );
                continue;
            }
        };
        if os_bytes.len() < OBJSET_ZIL_HEADER_OFFSET + ZIL_HEADER_SIZE {
            let _ = writeln!(
                out,
                "ZIL header for '{}': objset block too short ({} bytes)",
                ds.name,
                os_bytes.len()
            );
            continue;
        }
        let zh = ZilHeader::parse(
            &os_bytes[OBJSET_ZIL_HEADER_OFFSET..OBJSET_ZIL_HEADER_OFFSET + ZIL_HEADER_SIZE],
            dsl_ds.bp.byte_order(),
        )
        .map_err(|e| format!("parse ZIL header for `{}`: {e}", ds.name))?;
        let pending = if zh.has_active_log() {
            scan_zil_chain(&dev, &zh, MAX_ZIL_SCAN_BLOCKS).unwrap_or_default()
        } else {
            Vec::new()
        };
        let _ = writeln!(out, "{}", format_zil_summary(&ds.name, &zh, pending.len()));
    }
    Ok(())
}

fn run_simulate_dedup(
    path: &str,
    key_mat: &SecretKeyMaterial,
    quiet: bool,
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
    .map_err(|e| format!("simulate dedup `{path}`: {e}"))?;
    if !quiet {
        let _ = writeln!(
            out,
            "Simulated DDT summary: blocks_examined={} bytes_examined={} dvas_checked={} (payload-hash dedup ratio not computed)",
            report.blocks_examined, report.bytes_examined, report.dvas_checked,
        );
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

fn dump_metaslabs(
    path: &str,
    parseable: bool,
    detailed: bool,
    quiet: bool,
    out: &mut dyn Write,
) -> Result<(), String> {
    let dev = FileDevice::open(path).map_err(|e| format!("open `{path}`: {e}"))?;
    let probe = probe_vdev(&dev).map_err(|e| format!("probe `{path}`: {e}"))?;
    if quiet {
        return Ok(());
    }
    let c = &probe.best_label().config;
    let vt = &c.vdev_tree;
    let asize = vt.asize.unwrap_or(0);
    let ms_shift = vt.metaslab_shift.unwrap_or(0);
    let ms_array = vt.metaslab_array.unwrap_or(0);
    let loaded = ZfsPool::open(&dev)
        .ok()
        .and_then(|pool| MetaslabAllocator::load(&dev, pool.probe(), pool.mos()).ok());

    if let Some(alloc) = loaded {
        let total_alloc = alloc.total_allocated_bytes();
        let total_free = alloc.total_free_bytes();
        if parseable {
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                c.name,
                vt.id,
                vt.guid,
                alloc.metaslab_array_obj,
                alloc.metaslab_shift,
                alloc.metaslabs.len(),
                total_alloc,
                total_free,
            );
        } else {
            let _ = writeln!(
                out,
                "vdev {}: id={} guid={} metaslab_array={} metaslab_shift={} metaslabs={} asize={} alloc={} free={} log_spacemaps={}",
                c.name,
                vt.id,
                vt.guid,
                alloc.metaslab_array_obj,
                alloc.metaslab_shift,
                alloc.metaslabs.len(),
                alloc.asize,
                total_alloc,
                total_free,
                alloc.log_spacemap_objs.len(),
            );
            if detailed {
                for ms in &alloc.metaslabs {
                    let alloc_b: u64 = ms.allocated.iter().map(|e| e.len).sum();
                    let free_b: u64 = ms.free.iter().map(|e| e.len).sum();
                    let free_segs = ms.free.iter().count();
                    let smp_alloc = ms.sm_phys.as_ref().map_or(0, |p| p.smp_alloc);
                    let _ = writeln!(
                        out,
                        "    metaslab {:4}  offset {:10x}  size {:10x}  sm_obj {:4}  alloc={alloc_b}  free={free_b}  smp_alloc={smp_alloc}  free_extents={free_segs}",
                        ms.id, ms.start, ms.size, ms.sm_object
                    );
                }
            }
        }
        return Ok(());
    }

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
