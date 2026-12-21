//! `zhack` applet: OpenZFS `2.4.5` pool feature, vdev label repair, and import inspection CLI
//! backed by `moss-zfs` (`DAB-489`).
//!
//! Standalone module ready for multicall registration in `lib.rs` / `main.rs` (Track `18M`).
//!
//! Mutation note:
//! - `label repair` performs real on-disk vdev label checksum/config repair via
//!   `moss_zfs::scrub_pool` and `moss_zfs::format_vdev_phys`.
//! - `feature enable` and `feature ref` validate exact OpenZFS `2.4.5` CLI syntax, feature GUID
//!   format, duplicate/missing states, and refcount underflow preconditions, then fail closed
//!   explicitly because `moss-zfs::txg` does not yet expose a raw MOS feature ZAP commit API.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::error::ErrorKind;
use clap::{Args, Parser, Subcommand};
use moss_zfs::label::{VDEV_PHYS_OFFSET, aligned_vdev_size, format_vdev_phys};
use moss_zfs::{
    BlockDevice, BlockDeviceMut, Endianness, FileDevice, FileDeviceMut, VDEV_LABELS, ZfsError,
    ZfsPool, read_dnode, read_vdev_label, read_zap_entries, scrub_pool, vdev_label_offset,
    zap_lookup,
};

const DMU_POOL_DIRECTORY_OBJECT: u64 = 1;
const MAX_FEATURE_GUID_LEN: usize = 128;
const MAX_FEATURE_DESC_LEN: usize = 256;

/// OpenZFS `2.4.5` `zhack` CLI arguments.
#[derive(Debug, Parser)]
#[command(
    name = "zhack",
    about = "Inspect and repair OpenZFS pool features and vdev labels",
    disable_help_subcommand = true
)]
struct ZhackCli {
    /// Read pool configuration from the given cachefile.
    #[arg(short = 'c', value_name = "cachefile")]
    cachefile: Option<PathBuf>,

    /// Directory containing vdev files/images for pool import lookup.
    #[arg(short = 'd', value_name = "dir", action = clap::ArgAction::Append)]
    dirs: Vec<PathBuf>,

    /// Set a global tunable (`var=value`, unsigned 32-bit integer).
    #[arg(short = 'o', value_name = "var=value", action = clap::ArgAction::Append)]
    options: Vec<String>,

    /// Dump debug message buffer before exiting.
    #[arg(short = 'G')]
    dump_dbgmsg: bool,

    #[command(subcommand)]
    command: ZhackCommand,
}

#[derive(Debug, Subcommand)]
enum ZhackCommand {
    /// Perform pool lifecycle actions (`idle`).
    Action {
        #[command(subcommand)]
        action: ActionSubcmd,
    },
    /// Inspect or validate MOS pool feature flags.
    Feature {
        #[command(subcommand)]
        op: Option<FeatureSubcmd>,
    },
    /// Repair or restore vdev labels on a device image.
    Label {
        #[command(subcommand)]
        op: Option<LabelSubcmd>,
    },
    /// Discover and validate pool import metadata from `-d <dir>` or a direct image path.
    Import {
        /// Pool name, GUID, or image path.
        pool: String,
    },
    /// Manual multi-host protection reclaim (unsupported in userspace).
    Mmp {
        #[command(subcommand)]
        op: MmpSubcmd,
    },
    /// Metaslab debugging utilities (unsupported in userspace).
    Metaslab {
        #[command(subcommand)]
        op: MetaslabSubcmd,
    },
}

#[derive(Debug, Subcommand)]
enum ActionSubcmd {
    /// Import the pool for a set duration and cleanly release it.
    Idle {
        /// Pool name or image path.
        pool: String,
        /// Force import even if checks warn.
        #[arg(short = 'f')]
        force: bool,
        /// Hold time in seconds.
        #[arg(short = 't', default_value_t = 0)]
        seconds: u64,
    },
}

#[derive(Debug, Subcommand)]
enum FeatureSubcmd {
    /// Print enabled features, descriptions, enabled TXGs, and label config.
    Stat {
        /// Pool name or image path.
        pool: String,
    },
    /// Validate enabling a new feature GUID on the pool.
    Enable(FeatureEnableArgs),
    /// Validate incrementing or decrementing a feature refcount.
    Ref(FeatureRefArgs),
}

#[derive(Debug, Args)]
struct FeatureEnableArgs {
    /// Set read-only compatible flag for the feature.
    #[arg(short = 'r')]
    readonly_compat: bool,
    /// Human-readable description for the feature.
    #[arg(short = 'd', value_name = "desc")]
    desc: Option<String>,
    /// Pool name or image path.
    pool: String,
    /// Feature GUID (`<domain>:<name>`).
    feature: String,
}

#[derive(Debug, Args)]
struct FeatureRefArgs {
    /// Add the feature to the vdev label if increasing refcount.
    #[arg(short = 'm')]
    label_add: bool,
    /// Decrease instead of increase the refcount.
    #[arg(short = 'd')]
    decrease: bool,
    /// Pool name or image path.
    pool: String,
    /// Feature GUID (`<domain>:<name>`).
    feature: String,
}

#[derive(Debug, Subcommand)]
enum LabelSubcmd {
    /// Repair corrupted vdev label checksums or restore detached labels.
    Repair {
        /// Repair corrupted label checksums from healthy replica labels.
        #[arg(short = 'c')]
        repair_checksums: bool,
        /// Restore label configuration onto a damaged/detached label slot.
        #[arg(short = 'u')]
        restore_label: bool,
        /// Path to the vdev device or pool image file.
        device: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum MmpSubcmd {
    /// Reclaim a pool whose MMP claim cannot reach every mirror leg.
    Reclaim {
        /// Pool name or image path.
        pool: String,
    },
}

#[derive(Debug, Subcommand)]
enum MetaslabSubcmd {
    /// Apply an allocation map from `zdb` to the specified pool.
    Leak {
        /// Pool name or image path.
        pool: String,
    },
}

/// Complete OpenZFS `zhack feature stat` snapshot read from the MOS and vdev label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureStatSnapshot {
    /// `features_for_read` MOS ZAP (`guid -> refcount`).
    pub for_read: BTreeMap<String, u64>,
    /// `features_for_write` MOS ZAP (`guid -> refcount`).
    pub for_write: BTreeMap<String, u64>,
    /// `feature_descriptions` MOS ZAP (`guid -> description`).
    pub descriptions: BTreeMap<String, String>,
    /// `feature_enabled_txg` MOS ZAP (`guid -> txg`).
    pub enabled_txg: BTreeMap<String, u64>,
    /// Active read-only-incompatible feature GUIDs stored in vdev label `features_for_read`.
    pub label_config: Vec<String>,
}

/// Execute the `zhack` CLI with `args` (excluding `argv[0]`).
pub fn run(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let argv = std::iter::once("zhack").chain(args.iter().map(String::as_str));
    let parsed = match ZhackCli::try_parse_from(argv) {
        Ok(p) => p,
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            let _ = write!(out, "{err}");
            return Ok(());
        }
        Err(err) => return Err(err.to_string()),
    };

    let mut dbgmsg: Vec<String> = Vec::new();
    for spec in &parsed.options {
        let (k, v) = parse_tunable_u32(spec)?;
        dbgmsg.push(format!("tunable {k}={v}"));
    }
    if let Some(ref cf) = parsed.cachefile {
        if !cf.exists() {
            return Err(format!(
                "cannot open cachefile `{}`: not found",
                cf.display()
            ));
        }
        dbgmsg.push(format!("cachefile={}", cf.display()));
    }

    let result = match parsed.command {
        ZhackCommand::Action {
            action:
                ActionSubcmd::Idle {
                    pool,
                    force: _,
                    seconds,
                },
        } => {
            let path = resolve_pool_path(&pool, &parsed.dirs)?;
            let opened = open_pool_file(&path)?;
            dbgmsg.push(format!(
                "action idle pool={} txg={} seconds={seconds}",
                opened.name(),
                opened.txg()
            ));
            let _ = writeln!(
                out,
                "pool '{}' opened at txg {} (idle {seconds}s)",
                opened.name(),
                opened.txg()
            );
            Ok(())
        }
        ZhackCommand::Feature { op: None } => {
            Err(String::from("error: no feature operation specified"))
        }
        ZhackCommand::Feature {
            op: Some(FeatureSubcmd::Stat { pool }),
        } => {
            let path = resolve_pool_path(&pool, &parsed.dirs)?;
            let snap = read_feature_stat(&path)?;
            write_feature_stat(&snap, out);
            dbgmsg.push(format!(
                "feature stat pool={pool} read={} write={}",
                snap.for_read.len(),
                snap.for_write.len()
            ));
            Ok(())
        }
        ZhackCommand::Feature {
            op: Some(FeatureSubcmd::Enable(args)),
        } => run_feature_enable(&args, &parsed.dirs, &mut dbgmsg),
        ZhackCommand::Feature {
            op: Some(FeatureSubcmd::Ref(args)),
        } => run_feature_ref(&args, &parsed.dirs, &mut dbgmsg),
        ZhackCommand::Label { op: None } => {
            Err(String::from("error: no label operation specified"))
        }
        ZhackCommand::Label {
            op:
                Some(LabelSubcmd::Repair {
                    repair_checksums,
                    restore_label,
                    device,
                }),
        } => run_label_repair(&device, repair_checksums, restore_label, out, &mut dbgmsg),
        ZhackCommand::Import { pool } => {
            let path = resolve_pool_path(&pool, &parsed.dirs)?;
            run_import(&path, out, &mut dbgmsg)
        }
        ZhackCommand::Mmp {
            op: MmpSubcmd::Reclaim { pool },
        } => Err(format!(
            "mmp reclaim for pool `{pool}` is not supported in userspace moss-zfs"
        )),
        ZhackCommand::Metaslab {
            op: MetaslabSubcmd::Leak { pool },
        } => Err(format!(
            "metaslab leak for pool `{pool}` is not supported in userspace moss-zfs"
        )),
    };

    if parsed.dump_dbgmsg {
        for line in &dbgmsg {
            let _ = writeln!(out, "dbgmsg: {line}");
        }
    }
    result
}

/// Validate a `zhack -o var=value` tunable (`value` must be an unsigned 32-bit integer).
pub fn parse_tunable_u32(spec: &str) -> Result<(&str, u32), String> {
    let (key, val) = spec
        .split_once('=')
        .ok_or_else(|| format!("invalid -o tunable `{spec}`: expected var=value"))?;
    let key = key.trim();
    if key.is_empty() || key.contains(char::is_whitespace) {
        return Err(format!("invalid -o tunable name `{key}`"));
    }
    let val = val.trim();
    let parsed = if let Some(hex) = val.strip_prefix("0x").or_else(|| val.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16)
    } else {
        val.parse::<u32>()
    }
    .map_err(|e| format!("invalid -o tunable value `{val}` for `{key}`: {e}"))?;
    Ok((key, parsed))
}

/// Validate an OpenZFS feature GUID (`<domain>:<name>`).
pub fn validate_feature_guid(guid: &str) -> Result<(), String> {
    if guid.is_empty() || guid.len() > MAX_FEATURE_GUID_LEN {
        return Err(format!(
            "invalid feature guid `{guid}`: length must be 1..={MAX_FEATURE_GUID_LEN}"
        ));
    }
    if guid.chars().any(|c| c.is_whitespace() || c == '\0') {
        return Err(format!(
            "invalid feature guid `{guid}`: must not contain whitespace or NUL"
        ));
    }
    let Some((domain, name)) = guid.split_once(':') else {
        return Err(format!(
            "invalid feature guid `{guid}`: expected `<domain>:<name>`"
        ));
    };
    if domain.is_empty() || name.is_empty() || name.contains(':') {
        return Err(format!(
            "invalid feature guid `{guid}`: expected single `:` separating non-empty parts"
        ));
    }
    Ok(())
}

/// Resolve `<pool>` either directly as an image path or by scanning `-d <dir>` entries.
pub fn resolve_pool_path(pool: &str, dirs: &[PathBuf]) -> Result<PathBuf, String> {
    let direct = Path::new(pool);
    if direct.is_file() {
        return Ok(direct.to_path_buf());
    }

    let wanted_guid = pool.parse::<u64>().ok();
    let mut search_dirs: Vec<PathBuf> = dirs.to_vec();
    if search_dirs.is_empty() {
        search_dirs.push(PathBuf::from("."));
    }

    for dir in search_dirs {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        paths.sort();

        for path in paths {
            let Ok(dev) = FileDevice::open(&path) else {
                continue;
            };
            let Ok(opened) = ZfsPool::open(dev) else {
                continue;
            };
            if opened.name() == pool || wanted_guid == Some(opened.pool_guid()) {
                return Ok(path);
            }
        }
    }

    Err(format!("cannot import '{pool}': no such pool available"))
}

fn open_pool_file(path: &Path) -> Result<ZfsPool<FileDevice>, String> {
    let dev =
        FileDevice::open(path).map_err(|e| format!("cannot open `{}`: {e}", path.display()))?;
    ZfsPool::open(dev).map_err(|e| format!("cannot open pool `{}`: {e}", path.display()))
}

/// Read all four MOS feature ZAP objects plus vdev label `features_for_read`.
pub fn read_feature_stat(path: &Path) -> Result<FeatureStatSnapshot, String> {
    let dev =
        FileDevice::open(path).map_err(|e| format!("cannot open `{}`: {e}", path.display()))?;
    let pool =
        ZfsPool::open(&dev).map_err(|e| format!("cannot open pool `{}`: {e}", path.display()))?;
    let mos = pool.mos();
    let ctx = pool.mos_context();
    let dir_dn = read_dnode(&dev, &mos.meta_dnode, DMU_POOL_DIRECTORY_OBJECT, &ctx)
        .map_err(|e| format!("read MOS directory: {e}"))?;

    let read_u64_zap = |key: &str| -> Result<BTreeMap<String, u64>, String> {
        let obj = match zap_lookup(&dev, &dir_dn, key, &ctx) {
            Ok(ent) => ent.as_u64().map_err(|e| format!("{key}: {e}"))?,
            Err(ZfsError::ZapKeyNotFound) => return Ok(BTreeMap::new()),
            Err(e) => return Err(format!("lookup {key}: {e}")),
        };
        if obj == 0 {
            return Ok(BTreeMap::new());
        }
        let dn = read_dnode(&dev, &mos.meta_dnode, obj, &ctx)
            .map_err(|e| format!("read {key} dnode {obj}: {e}"))?;
        let mut map = BTreeMap::new();
        for ent in read_zap_entries(&dev, &dn, &ctx).map_err(|e| format!("read {key} zap: {e}"))? {
            if let Ok(v) = ent.as_u64() {
                map.insert(ent.name, v);
            }
        }
        Ok(map)
    };

    let read_str_zap = |key: &str| -> Result<BTreeMap<String, String>, String> {
        let obj = match zap_lookup(&dev, &dir_dn, key, &ctx) {
            Ok(ent) => ent.as_u64().map_err(|e| format!("{key}: {e}"))?,
            Err(ZfsError::ZapKeyNotFound) => return Ok(BTreeMap::new()),
            Err(e) => return Err(format!("lookup {key}: {e}")),
        };
        if obj == 0 {
            return Ok(BTreeMap::new());
        }
        let dn = read_dnode(&dev, &mos.meta_dnode, obj, &ctx)
            .map_err(|e| format!("read {key} dnode {obj}: {e}"))?;
        let mut map = BTreeMap::new();
        for ent in read_zap_entries(&dev, &dn, &ctx).map_err(|e| format!("read {key} zap: {e}"))? {
            if let Ok(bytes) = ent.as_bytes() {
                let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
                let text = String::from_utf8_lossy(&bytes[..end]).into_owned();
                map.insert(ent.name, text);
            }
        }
        Ok(map)
    };

    let for_read = read_u64_zap("features_for_read")?;
    let for_write = read_u64_zap("features_for_write")?;
    let descriptions = read_str_zap("feature_descriptions")?;
    let enabled_txg = read_u64_zap("feature_enabled_txg")?;

    let mut label_config = Vec::new();
    if let Some(lbl_feats) = pool
        .probe()
        .best_label()
        .raw_nvlist
        .get_nvlist("features_for_read")
    {
        for pair in &lbl_feats.pairs {
            label_config.push(pair.name.clone());
        }
    }

    Ok(FeatureStatSnapshot {
        for_read,
        for_write,
        descriptions,
        enabled_txg,
        label_config,
    })
}

/// Format a [`FeatureStatSnapshot`] using exact OpenZFS `2.4.5` `zhack feature stat` layout.
pub fn write_feature_stat(snap: &FeatureStatSnapshot, out: &mut dyn Write) {
    let _ = writeln!(out, "for_read_obj:");
    for (k, v) in &snap.for_read {
        let _ = writeln!(out, "\t{k} = {v}");
    }
    let _ = writeln!(out, "for_write_obj:");
    for (k, v) in &snap.for_write {
        let _ = writeln!(out, "\t{k} = {v}");
    }
    let _ = writeln!(out, "descriptions_obj:");
    for (k, v) in &snap.descriptions {
        let _ = writeln!(out, "\t{k} = {v}");
    }
    let _ = writeln!(out, "enabled_txg_obj:");
    for (k, v) in &snap.enabled_txg {
        let _ = writeln!(out, "\t{k} = {v}");
    }
    let _ = writeln!(out, "label config:");
    for k in &snap.label_config {
        let _ = writeln!(out, "\t{k}");
    }
}

fn run_feature_enable(
    args: &FeatureEnableArgs,
    dirs: &[PathBuf],
    dbgmsg: &mut Vec<String>,
) -> Result<(), String> {
    validate_feature_guid(&args.feature)?;
    if let Some(ref desc) = args.desc
        && desc.len() > MAX_FEATURE_DESC_LEN
    {
        return Err(format!(
            "feature description too long ({} > {MAX_FEATURE_DESC_LEN})",
            desc.len()
        ));
    }
    let path = resolve_pool_path(&args.pool, dirs)?;
    let snap = read_feature_stat(&path)?;
    if snap.for_read.contains_key(&args.feature) || snap.for_write.contains_key(&args.feature) {
        return Err(format!(
            "error: feature '{}' is already enabled",
            args.feature
        ));
    }
    dbgmsg.push(format!(
        "validated feature enable {} (ro_compat={}) on {}",
        args.feature, args.readonly_compat, args.pool
    ));
    Err(format!(
        "cannot enable feature '{}' on '{}': MOS feature ZAP writeback is not yet exposed by moss-zfs::txg",
        args.feature, args.pool
    ))
}

fn run_feature_ref(
    args: &FeatureRefArgs,
    dirs: &[PathBuf],
    dbgmsg: &mut Vec<String>,
) -> Result<(), String> {
    validate_feature_guid(&args.feature)?;
    if args.label_add && args.decrease {
        return Err(String::from(
            "error: -m (add to label) cannot be combined with -d (decrease refcount)",
        ));
    }
    let path = resolve_pool_path(&args.pool, dirs)?;
    let snap = read_feature_stat(&path)?;
    let current = snap
        .for_read
        .get(&args.feature)
        .or_else(|| snap.for_write.get(&args.feature))
        .copied()
        .ok_or_else(|| format!("error: feature '{}' is not enabled", args.feature))?;
    if args.decrease && current == 0 {
        return Err(format!(
            "error: cannot decrease refcount of '{}' below 0",
            args.feature
        ));
    }
    dbgmsg.push(format!(
        "validated feature ref {} (current={current}, dec={}, label_add={}) on {}",
        args.feature, args.decrease, args.label_add, args.pool
    ));
    Err(format!(
        "cannot adjust refcount for feature '{}' on '{}': MOS feature ZAP writeback is not yet exposed by moss-zfs::txg",
        args.feature, args.pool
    ))
}

fn run_label_repair(
    device: &Path,
    repair_checksums: bool,
    restore_label: bool,
    out: &mut dyn Write,
    dbgmsg: &mut Vec<String>,
) -> Result<(), String> {
    if !repair_checksums && !restore_label {
        return Err(String::from(
            "error: specify at least one of -c (checksum repair) or -u (restore label)",
        ));
    }
    let mut dev = FileDeviceMut::open(device)
        .map_err(|e| format!("cannot open `{}` for repair: {e}", device.display()))?;

    let mut repaired_slots = 0usize;
    if restore_label {
        let dev_size = dev.size();
        let mut healthy_cfg = None;
        let mut healthy_endian = Endianness::Little;
        let mut damaged = Vec::new();
        for idx in 0..VDEV_LABELS {
            match read_vdev_label(&dev, idx) {
                Ok(lbl) => {
                    if healthy_cfg.is_none() {
                        healthy_cfg = Some(lbl.raw_nvlist);
                        healthy_endian = lbl.endian;
                    }
                }
                Err(_) => damaged.push(idx),
            }
        }
        let Some(ref nvl) = healthy_cfg else {
            return Err(format!(
                "cannot restore labels on `{}`: no valid replica label found",
                device.display()
            ));
        };
        let aligned_size =
            aligned_vdev_size(dev_size).map_err(|e| format!("aligned_vdev_size: {e}"))?;
        for idx in damaged {
            let phys_off = vdev_label_offset(aligned_size, idx, VDEV_PHYS_OFFSET as u64)
                .map_err(|e| format!("vdev_label_offset label {idx}: {e}"))?;
            let encoded = format_vdev_phys(nvl, phys_off, healthy_endian)
                .map_err(|e| format!("format_vdev_phys label {idx}: {e}"))?;
            dev.write_at(phys_off, &encoded)
                .map_err(|e| format!("write label {idx}: {e}"))?;
            repaired_slots += 1;
        }
        if repaired_slots > 0 {
            dev.flush()
                .map_err(|e| format!("flush repaired labels: {e}"))?;
        }
    }

    let report = scrub_pool(&mut dev, true)
        .map_err(|e| format!("label repair scrub failed on `{}`: {e}", device.display()))?;
    let total_repaired = repaired_slots.max(report.repaired_labels);
    dbgmsg.push(format!(
        "label repair device={} valid={} repaired={total_repaired} checksum_errors={}",
        device.display(),
        report.valid_labels,
        report.checksum_errors
    ));

    if report.valid_labels != VDEV_LABELS || report.checksum_errors > 0 {
        return Err(format!(
            "label repair incomplete on `{}`: valid_labels={}/{} checksum_errors={}",
            device.display(),
            report.valid_labels,
            VDEV_LABELS,
            report.checksum_errors
        ));
    }
    let _ = writeln!(
        out,
        "repaired labels on '{}': valid_labels={}/{}, repaired={total_repaired}",
        device.display(),
        report.valid_labels,
        VDEV_LABELS
    );
    Ok(())
}

fn run_import(path: &Path, out: &mut dyn Write, dbgmsg: &mut Vec<String>) -> Result<(), String> {
    let pool = open_pool_file(path)?;
    let feat_count = pool.pool_features().map(|m| m.len()).unwrap_or(0);
    dbgmsg.push(format!(
        "import pool={} guid={} txg={} valid_labels={}",
        pool.name(),
        pool.pool_guid(),
        pool.txg(),
        pool.probe().valid_label_count()
    ));
    let _ = writeln!(out, "   pool: {}", pool.name());
    let _ = writeln!(out, "     id: {}", pool.pool_guid());
    let _ = writeln!(out, "    txg: {}", pool.txg());
    let _ = writeln!(out, " ashift: {}", pool.ashift());
    let _ = writeln!(
        out,
        " labels: {}/{}",
        pool.probe().valid_label_count(),
        VDEV_LABELS
    );
    let _ = writeln!(out, "features: {feat_count}");
    let _ = writeln!(out, " device: {}", path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_feature_guids_and_tunables() {
        assert!(validate_feature_guid("org.illumos:lz4_compress").is_ok());
        assert!(validate_feature_guid("com.delphix:extensible_dataset").is_ok());
        assert!(validate_feature_guid("").is_err());
        assert!(validate_feature_guid("no_colon").is_err());
        assert!(validate_feature_guid(":missing_domain").is_err());
        assert!(validate_feature_guid("missing_name:").is_err());
        assert!(validate_feature_guid("a:b:c").is_err());
        assert!(validate_feature_guid("a:b c").is_err());

        assert_eq!(
            parse_tunable_u32("zfs_txg_timeout=5"),
            Ok(("zfs_txg_timeout", 5))
        );
        assert_eq!(
            parse_tunable_u32("spa_config_flags=0x10"),
            Ok(("spa_config_flags", 16))
        );
        assert!(parse_tunable_u32("missing_equals").is_err());
        assert!(parse_tunable_u32("neg=-1").is_err());
        assert!(parse_tunable_u32("big=4294967296").is_err());
    }

    #[test]
    fn rejects_missing_suboperations_and_bad_repair_flags() {
        let mut out = Vec::new();
        let err = run(&[String::from("feature")], &mut out).unwrap_err();
        assert!(err.contains("no feature operation specified"));
        let err = run(&[String::from("label")], &mut out).unwrap_err();
        assert!(err.contains("no label operation specified"));
        let err = run(
            &[
                String::from("label"),
                String::from("repair"),
                String::from("/nonexistent"),
            ],
            &mut out,
        )
        .unwrap_err();
        assert!(err.contains("specify at least one of -c"));
    }
}
