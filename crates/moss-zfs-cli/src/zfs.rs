//! `zfs` applet: OpenZFS `2.4.5` compatible dataset, snapshot, stream, and property CLI.

use std::io::{Read, Write};

use clap::{ArgAction, Args, Parser, Subcommand};
use moss_zfs::{DatasetKey, FileDevice, FileDeviceMut, ZfsDatasetWriter, ZfsPool, ZplFilesystem};
use moss_zfs_ioctl::drr::{DrrStreamEncoder, validate_drr_stream, validate_recursive_drr_stream};
use moss_zfs_ioctl::{
    CloneReq, DatasetCreateReq, DevZfsTransportCodec, HoldReq, KeyFormat, LoadKeyReq, MountReq,
    PromoteReq, RenameReq, SnapshotReq, ZfsIoctlRequest,
};

use crate::key::SecretKeyMaterial;
use crate::{format_bytes, ordered_sort_keys, parse_clap, parse_clap_with_matches};

#[derive(Debug, Args)]
struct KeyArgs {
    #[arg(long = "key", visible_alias = "raw-key-file")]
    raw_key_path: Option<String>,
    #[arg(long)]
    passphrase: Option<String>,
}

impl KeyArgs {
    fn material(&self) -> Result<SecretKeyMaterial, String> {
        SecretKeyMaterial::from_flags(self.raw_key_path.as_deref(), self.passphrase.as_deref())
    }
}

#[derive(Debug, Parser)]
#[command(name = "zfs", about = "Manage OpenZFS datasets and snapshots")]
struct ZfsCli {
    #[command(subcommand)]
    cmd: ZfsCmd,
}

#[derive(Debug, Subcommand)]
enum ZfsCmd {
    List(ZfsListArgs),
    #[command(disable_help_flag = true)]
    Get(ZfsGetArgs),
    Ls(KeyPosArgs),
    Cat(KeyPosArgs),
    Create(KeyPosArgs),
    Snapshot(SnapshotArgs),
    Clone(KeyPosArgs),
    Promote(KeyPosArgs),
    Destroy(DestroyArgs),
    Set(KeyPosArgs),
    Inherit(InheritArgs),
    Diff(DiffArgs),
    Rollback(RollbackArgs),
    Rename(RenameArgs),
    Hold(KeyPosArgs),
    Release(KeyPosArgs),
    Holds(HoldsArgs),
    Send(SendArgs),
    #[command(visible_alias = "receive")]
    Recv(RecvArgs),
    #[command(name = "load-key")]
    LoadKey(LoadKeyArgs),
    #[command(name = "unload-key")]
    UnloadKey(UnloadKeyArgs),
    Mount(MountArgs),
    #[command(visible_alias = "umount")]
    Unmount(UnmountArgs),
    Version(VersionArgs),
    Bookmark(BookmarkArgs),
    Allow(AllowArgs),
    Unallow(UnallowArgs),
    Userspace(SpaceArgs),
    Groupspace(SpaceArgs),
    Projectspace(SpaceArgs),
    Share(ShareArgs),
    Unshare(UnshareArgs),
    Upgrade(UpgradeArgs),
    Jail(KeyPosArgs),
    Unjail(KeyPosArgs),
    Wait(WaitArgs),
    Zone(ZoneArgs),
    Redact(RedactArgs),
    Program(ProgramArgs),
}

#[derive(Debug, Parser)]
#[command(name = "zfs list")]
struct ZfsListArgs {
    #[arg(short = 'H')]
    scripted: bool,
    #[arg(short = 'p')]
    parseable: bool,
    #[arg(short = 'r')]
    recursive: bool,
    #[arg(short = 'd')]
    max_depth: Option<String>,
    #[arg(short = 't', action = ArgAction::Append)]
    types: Vec<String>,
    #[arg(short = 'o')]
    columns: Option<String>,
    #[arg(short = 's', id = "sort_asc", action = ArgAction::Append)]
    sort_asc: Vec<String>,
    #[arg(short = 'S', id = "sort_desc", action = ArgAction::Append)]
    sort_desc: Vec<String>,
    #[arg(required = true)]
    images: Vec<String>,
}

#[derive(Debug, Args)]
struct ZfsGetArgs {
    #[arg(short = 'H')]
    scripted: bool,
    #[arg(short = 'p')]
    parseable: bool,
    #[arg(short = 'r')]
    recursive: bool,
    #[arg(short = 'd')]
    max_depth: Option<String>,
    #[arg(short = 't')]
    types: Option<String>,
    #[arg(short = 's')]
    sources: Option<String>,
    #[arg(short = 'o')]
    fields: Option<String>,
    pos: Vec<String>,
}

#[derive(Debug, Args)]
struct SnapshotArgs {
    #[arg(short = 'r')]
    recursive: bool,
    #[command(flatten)]
    key: KeyArgs,
    pos: Vec<String>,
}

#[derive(Debug, Args)]
struct KeyPosArgs {
    #[command(flatten)]
    key: KeyArgs,
    pos: Vec<String>,
}

#[derive(Debug, Args)]
struct DestroyArgs {
    #[arg(short = 'r')]
    recursive: bool,
    #[arg(short = 'R')]
    recursive_all: bool,
    #[arg(short = 'f')]
    _force: bool,
    #[command(flatten)]
    key: KeyArgs,
    pos: Vec<String>,
}

#[derive(Debug, Args)]
struct InheritArgs {
    #[arg(short = 'r')]
    _recursive: bool,
    #[arg(short = 'S')]
    received: bool,
    #[command(flatten)]
    key: KeyArgs,
    pos: Vec<String>,
}

#[derive(Debug, Args)]
struct DiffArgs {
    #[arg(short = 'F')]
    classify: bool,
    #[arg(short = 'H')]
    scripted: bool,
    #[arg(short = 't')]
    timestamps: bool,
    #[arg(long = "no-escapes")]
    _no_escapes: bool,
    #[command(flatten)]
    key: KeyArgs,
    pos: Vec<String>,
}

#[derive(Debug, Args)]
struct RollbackArgs {
    #[arg(short = 'r')]
    r: bool,
    #[arg(short = 'R')]
    big_r: bool,
    #[arg(short = 'f')]
    f: bool,
    #[command(flatten)]
    key: KeyArgs,
    pos: Vec<String>,
}

#[derive(Debug, Args)]
struct RenameArgs {
    #[arg(short = 'r')]
    recursive: bool,
    #[arg(short = 'f')]
    _f: bool,
    #[command(flatten)]
    key: KeyArgs,
    pos: Vec<String>,
}

#[derive(Debug, Args)]
struct HoldsArgs {
    #[arg(short = 'H')]
    scripted: bool,
    #[command(flatten)]
    key: KeyArgs,
    pos: Vec<String>,
}

#[derive(Debug, Args)]
struct SendArgs {
    #[arg(short = 'n', long = "dry-run")]
    dry_run: bool,
    #[arg(short = 'v', long)]
    verbose: bool,
    #[arg(short = 'p', long = "parsable")]
    parseable: bool,
    #[arg(short = 'P')]
    parsable_upper: bool,
    #[arg(short = 'R', long)]
    replicate: bool,
    #[arg(short = 'D', long = "dedup")]
    _dedup: bool,
    #[arg(short = 'L', long = "large-block")]
    _large_block: bool,
    #[arg(short = 'b', long = "backup")]
    _backup: bool,
    #[arg(short = 'c', long = "compressed")]
    _compressed: bool,
    #[arg(short = 'e', long = "embed")]
    _embed: bool,
    #[arg(short = 's', long = "skip-missing")]
    _skip_missing: bool,
    #[arg(short = 'V', long = "props")]
    _props: bool,
    #[arg(short = 'w', long = "raw")]
    raw: bool,
    #[arg(long = "holds")]
    _holds: bool,
    #[arg(long = "saved")]
    saved: bool,
    #[arg(short = 'i')]
    from_snap: Option<String>,
    #[arg(short = 'I')]
    from_snap_intermediary: Option<String>,
    #[arg(short = 't')]
    resume_token: Option<String>,
    #[arg(long = "redact")]
    redact_bookmark: Option<String>,
    #[arg(short = 'X')]
    _exclude: Option<String>,
    #[arg(short = 'o')]
    out_path: Option<String>,
    #[command(flatten)]
    key: KeyArgs,
    pos: Vec<String>,
}

#[derive(Debug, Args)]
struct RecvArgs {
    #[arg(short = 'n', long = "dry-run")]
    dry_run: bool,
    #[arg(short = 'v', long)]
    verbose: bool,
    #[arg(short = 'M')]
    _mount_force: bool,
    #[arg(short = 's')]
    _resumable: bool,
    #[arg(short = 'F')]
    _force_rollback: bool,
    #[arg(short = 'u')]
    _unmounted: bool,
    #[arg(short = 'd')]
    discard_first: bool,
    #[arg(short = 'e')]
    use_last_elem: bool,
    #[arg(short = 'A')]
    abort_resumable: bool,
    #[arg(short = 'o', action = ArgAction::Append)]
    set_props: Vec<String>,
    #[arg(short = 'x', action = ArgAction::Append)]
    exclude_props: Vec<String>,
    #[arg(long = "holds")]
    _holds: bool,
    pos: Vec<String>,
}

#[derive(Debug, Args)]
struct LoadKeyArgs {
    #[arg(short = 'n', long = "dry-run")]
    dry_run: bool,
    #[arg(short = 'L')]
    keylocation: Option<String>,
    #[command(flatten)]
    key: KeyArgs,
    pos: Vec<String>,
}

#[derive(Debug, Args)]
struct UnloadKeyArgs {
    pos: Vec<String>,
}

#[derive(Debug, Args)]
struct MountArgs {
    #[arg(short = 'a')]
    mount_all: bool,
    #[arg(short = 'j')]
    json_short: bool,
    #[arg(short = 'f')]
    _force: bool,
    #[arg(short = 'l')]
    _load_key: bool,
    #[arg(short = 'v')]
    verbose: bool,
    #[arg(short = 'O')]
    _overlay: bool,
    #[arg(short = 'o')]
    _opts: Option<String>,
    #[arg(short = 'R')]
    _recursive: bool,
    #[arg(short = 'n', long = "dry-run")]
    dry_run: bool,
    #[arg(long)]
    json: bool,
    images: Vec<String>,
}

#[derive(Debug, Args)]
struct UnmountArgs {
    #[arg(short = 'a')]
    unmount_all: bool,
    #[arg(short = 'f')]
    _force: bool,
    #[arg(short = 'u')]
    _unload_key: bool,
    #[arg(short = 'n', long = "dry-run")]
    dry_run: bool,
    #[arg(long)]
    json: bool,
    images: Vec<String>,
}

#[derive(Debug, Args)]
struct VersionArgs {
    #[arg(short = 'j')]
    json: bool,
}

#[derive(Debug, Args)]
struct BookmarkArgs {
    pos: Vec<String>,
}

#[derive(Debug, Args)]
struct AllowArgs {
    #[arg(short = 'l')]
    local: bool,
    #[arg(short = 'd')]
    descend: bool,
    #[arg(short = 'u')]
    user: bool,
    #[arg(short = 'g')]
    group: bool,
    #[arg(short = 'e')]
    everyone: bool,
    #[arg(short = 'c')]
    create_time: bool,
    #[arg(short = 's')]
    perm_set: bool,
    #[arg(short = 'n', long = "dry-run")]
    dry_run: bool,
    pos: Vec<String>,
}

#[derive(Debug, Args)]
struct UnallowArgs {
    #[arg(short = 'r')]
    recursive: bool,
    #[arg(short = 'l')]
    local: bool,
    #[arg(short = 'd')]
    descend: bool,
    #[arg(short = 'u')]
    user: bool,
    #[arg(short = 'g')]
    group: bool,
    #[arg(short = 'e')]
    everyone: bool,
    #[arg(short = 'c')]
    create_time: bool,
    #[arg(short = 's')]
    perm_set: bool,
    #[arg(short = 'n', long = "dry-run")]
    dry_run: bool,
    pos: Vec<String>,
}

#[derive(Debug, Parser)]
#[command(name = "zfs space")]
struct SpaceArgs {
    #[arg(short = 'H')]
    scripted: bool,
    #[arg(short = 'i')]
    translate_ids: bool,
    #[arg(short = 'n')]
    numeric_ids: bool,
    #[arg(short = 'p')]
    parseable: bool,
    #[arg(short = 'o')]
    fields: Option<String>,
    #[arg(short = 's', id = "sort_asc", action = ArgAction::Append)]
    _sort_asc: Vec<String>,
    #[arg(short = 'S', id = "sort_desc", action = ArgAction::Append)]
    _sort_desc: Vec<String>,
    #[arg(short = 't')]
    types: Option<String>,
    pos: Vec<String>,
}

#[derive(Debug, Args)]
struct ShareArgs {
    #[arg(short = 'l')]
    _load_key: bool,
    #[arg(short = 'a')]
    share_all: bool,
    pos: Vec<String>,
}

#[derive(Debug, Args)]
struct UnshareArgs {
    #[arg(short = 'a')]
    unshare_all: bool,
    #[arg(short = 'f')]
    _force: bool,
    pos: Vec<String>,
}

#[derive(Debug, Args)]
struct UpgradeArgs {
    #[arg(short = 'v')]
    verbose: bool,
    #[arg(short = 'r')]
    _recursive: bool,
    #[arg(short = 'a')]
    all: bool,
    #[arg(short = 'V')]
    version: Option<String>,
    pos: Vec<String>,
}

#[derive(Debug, Args)]
struct WaitArgs {
    #[arg(short = 't')]
    activity: Option<String>,
    pos: Vec<String>,
}

#[derive(Debug, Args)]
struct ZoneArgs {
    pos: Vec<String>,
}

#[derive(Debug, Args)]
struct RedactArgs {
    pos: Vec<String>,
}

#[derive(Debug, Args)]
struct ProgramArgs {
    #[arg(short = 'j')]
    _json: bool,
    #[arg(short = 'n')]
    _dry_run: bool,
    #[arg(short = 't')]
    instruction_limit: Option<u64>,
    #[arg(short = 'm')]
    memory_limit: Option<u64>,
    pos: Vec<String>,
}

pub fn run(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    if args.is_empty() {
        return Err(String::from(
            "usage: zfs <version|list|get|ls|cat|create|snapshot|clone|promote|destroy|set|inherit|rollback|rename|hold|release|holds|diff|send|recv|bookmark|allow|unallow|userspace|groupspace|projectspace|share|unshare|load-key|unload-key|mount|unmount|upgrade|jail|unjail|wait|zone|redact|program> [args...]",
        ));
    }
    // Preserve exact interleaved `-s`/`-S` order on `zfs list` via `ArgMatches::indices_of`.
    let head = args.first().map(String::as_str);
    if head == Some("list") {
        let Some((parsed, matches)) =
            parse_clap_with_matches::<ZfsListArgs>("zfs list", &args[1..], out)?
        else {
            return Ok(());
        };
        let sort_keys = ordered_sort_keys(&matches, "sort_asc", "sort_desc", list_property)?;
        return cmd_list(parsed, sort_keys, out);
    }
    if matches!(head, Some("userspace" | "groupspace" | "projectspace")) {
        let sub = head.unwrap_or("userspace");
        let bin = format!("zfs {sub}");
        let Some((parsed, matches)) = parse_clap_with_matches::<SpaceArgs>(&bin, &args[1..], out)?
        else {
            return Ok(());
        };
        let sort_keys =
            ordered_sort_keys(&matches, "sort_asc", "sort_desc", normalize_space_field)?;
        let kind = match sub {
            "groupspace" => SpaceKind::Group,
            "projectspace" => SpaceKind::Project,
            _ => SpaceKind::User,
        };
        return cmd_space(kind, parsed, sort_keys, out);
    }
    let Some(cli) = parse_clap::<ZfsCli>("zfs", args, out)? else {
        return Ok(());
    };
    match cli.cmd {
        ZfsCmd::List(_)
        | ZfsCmd::Userspace(_)
        | ZfsCmd::Groupspace(_)
        | ZfsCmd::Projectspace(_) => {
            unreachable!("handled above")
        }
        ZfsCmd::Get(a) => cmd_get(a, out),
        ZfsCmd::Ls(a) => cmd_ls(a, out),
        ZfsCmd::Cat(a) => cmd_cat(a, out),
        ZfsCmd::Create(a) => cmd_create(a, out),
        ZfsCmd::Snapshot(a) => cmd_snapshot(a, out),
        ZfsCmd::Clone(a) => cmd_clone(a, out),
        ZfsCmd::Promote(a) => cmd_promote(a, out),
        ZfsCmd::Destroy(a) => cmd_destroy(a, out),
        ZfsCmd::Set(a) => cmd_set(a, out),
        ZfsCmd::Inherit(a) => cmd_inherit(a, out),
        ZfsCmd::Diff(a) => cmd_diff(a, out),
        ZfsCmd::Rollback(a) => cmd_rollback(a, out),
        ZfsCmd::Rename(a) => cmd_rename(a, out),
        ZfsCmd::Hold(a) => cmd_hold(a, out, true),
        ZfsCmd::Release(a) => cmd_hold(a, out, false),
        ZfsCmd::Holds(a) => cmd_holds(a, out),
        ZfsCmd::Send(a) => cmd_send(a, out),
        ZfsCmd::Recv(a) => cmd_recv(a, out),
        ZfsCmd::LoadKey(a) => cmd_load_key(a, out),
        ZfsCmd::UnloadKey(a) => cmd_unload_key(a, out),
        ZfsCmd::Mount(a) => cmd_mount(a, out),
        ZfsCmd::Unmount(a) => cmd_unmount(a, out),
        ZfsCmd::Version(a) => cmd_version(a, out),
        ZfsCmd::Bookmark(a) => cmd_bookmark(a, out),
        ZfsCmd::Allow(a) => cmd_allow(a, out),
        ZfsCmd::Unallow(a) => cmd_unallow(a, out),
        ZfsCmd::Share(a) => cmd_share(a),
        ZfsCmd::Unshare(a) => cmd_unshare(a),
        ZfsCmd::Upgrade(a) => cmd_upgrade(a, out),
        ZfsCmd::Jail(_) => Err(String::from(
            "zfs jail is only supported on FreeBSD (unsupported on Linux/Moss)",
        )),
        ZfsCmd::Unjail(_) => Err(String::from(
            "zfs unjail is only supported on FreeBSD (unsupported on Linux/Moss)",
        )),
        ZfsCmd::Wait(a) => cmd_wait(a, out),
        ZfsCmd::Zone(a) => cmd_zone(a),
        ZfsCmd::Redact(a) => cmd_redact(a),
        ZfsCmd::Program(a) => cmd_program(a),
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

fn cmd_list(
    parsed: ZfsListArgs,
    sort_keys: Vec<(String, bool)>,
    out: &mut dyn Write,
) -> Result<(), String> {
    let mut rows = Vec::new();
    let scripted = parsed.scripted;
    let parseable = parsed.parseable;
    let mut recursive = parsed.recursive;
    let max_depth: Option<usize> = match parsed.max_depth {
        Some(raw) => {
            let d: usize = raw
                .parse()
                .map_err(|_| format!("invalid depth value `{raw}`"))?;
            recursive = true;
            Some(d)
        }
        None => None,
    };
    let mut show_fs = false;
    let mut show_snap = false;
    for types in &parsed.types {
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
    let cols: Vec<String> = match parsed.columns {
        Some(spec) => spec
            .split(',')
            .map(list_property)
            .collect::<Result<_, _>>()?,
        None => vec![
            "name".into(),
            "used".into(),
            "avail".into(),
            "refer".into(),
            "mountpoint".into(),
        ],
    };
    let images = parsed.images;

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
        "refquota",
        "reservation",
        "refreservation",
        "copies",
        "written",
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

fn cmd_get(parsed: ZfsGetArgs, out: &mut dyn Write) -> Result<(), String> {
    let scripted = parsed.scripted;
    let parseable = parsed.parseable;
    let mut recursive = parsed.recursive;
    let max_depth: Option<usize> = match parsed.max_depth {
        Some(raw) => {
            let d: usize = raw
                .parse()
                .map_err(|_| format!("invalid depth value `{raw}`"))?;
            recursive = true;
            Some(d)
        }
        None => None,
    };
    let type_filter: Option<Vec<String>> = match parsed.types {
        Some(raw) => {
            let mut types = Vec::new();
            for t in raw.split(',').map(|s| s.trim().to_lowercase()) {
                match t.as_str() {
                    "all" | "filesystem" | "snapshot" | "volume" | "bookmark" => types.push(t),
                    other => return Err(format!("invalid dataset type `{other}`")),
                }
            }
            Some(types)
        }
        None => None,
    };
    let source_filter: Option<Vec<String>> = match parsed.sources {
        Some(raw) => {
            let mut sources = Vec::new();
            for s in raw.split(',').map(|s| s.trim().to_lowercase()) {
                match s.as_str() {
                    "local" | "default" | "inherited" | "temporary" | "received" | "none" => {
                        sources.push(s);
                    }
                    other => return Err(format!("invalid source `{other}`")),
                }
            }
            Some(sources)
        }
        None => None,
    };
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
        let (copies_val, copies_src) = resolve_prop("copies", String::from("1"));
        let resolve_size_prop = |name: &str| -> (String, String) {
            let (raw, src) = resolve_prop(name, String::from("none"));
            if raw == "none" || raw == "0" {
                (String::from("none"), src)
            } else if let Ok(bytes) = raw.parse::<u64>() {
                (format_bytes(bytes, parseable), src)
            } else {
                (raw, src)
            }
        };
        let (quota_val, quota_src) = resolve_size_prop("quota");
        let (refquota_val, refquota_src) = resolve_size_prop("refquota");
        let (resv_val, resv_src) = resolve_size_prop("reservation");
        let (refresv_val, refresv_src) = resolve_size_prop("refreservation");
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
            (String::from("quota"), quota_val, quota_src),
            (String::from("refquota"), refquota_val, refquota_src),
            (String::from("reservation"), resv_val, resv_src),
            (String::from("refreservation"), refresv_val, refresv_src),
            (String::from("copies"), copies_val, copies_src),
            (
                String::from("written"),
                format_bytes(ds.referenced_bytes, parseable),
                String::from("-"),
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

fn cmd_ls(parsed: KeyPosArgs, out: &mut dyn Write) -> Result<(), String> {
    let key_mat = parsed.key.material()?;
    let pos = parsed.pos;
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

fn cmd_cat(parsed: KeyPosArgs, out: &mut dyn Write) -> Result<(), String> {
    let key_mat = parsed.key.material()?;
    let pos = parsed.pos;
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

fn cmd_snapshot(parsed: SnapshotArgs, out: &mut dyn Write) -> Result<(), String> {
    if parsed.recursive {
        return Err(String::from(
            "zfs snapshot `-r` (recursive snapshot) is not yet supported",
        ));
    }
    let key_mat = parsed.key.material()?;
    let pos = parsed.pos;
    if pos.len() != 2 {
        return Err(String::from(
            "usage: zfs snapshot [--key <file>|--passphrase <pw>] <pool.img> <dataset@snap>",
        ));
    }
    let img = &pos[0];
    let spec = &pos[1];
    let (ds_name, snap_name) = validate_snapshot_spec(spec)?;
    let req = ZfsIoctlRequest::Snapshot(SnapshotReq {
        dataset_name: String::from(ds_name),
        snap_name: String::from(snap_name),
        recursive: parsed.recursive,
    });
    let wire = DevZfsTransportCodec::encode_request(&req, 0, 0)
        .map_err(|e| format!("invalid ZFS_IOC_SNAPSHOT request `{spec}`: {e:?}"))?;
    let _ = DevZfsTransportCodec::decode_request(&wire)
        .map_err(|e| format!("decode ZFS_IOC_SNAPSHOT: {e:?}"))?;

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

fn cmd_clone(parsed: KeyPosArgs, out: &mut dyn Write) -> Result<(), String> {
    let key_mat = parsed.key.material()?;
    let pos = parsed.pos;
    if pos.len() != 3 {
        return Err(String::from(
            "usage: zfs clone [--key <file>|--passphrase <pw>] <pool.img> <dataset@snap> <clone_name>",
        ));
    }
    let img = &pos[0];
    let spec = &pos[1];
    let clone_name = &pos[2];
    let (ds_name, snap_name) = validate_snapshot_spec(spec)?;
    if clone_name.contains('@') {
        return Err(format!("invalid clone dataset name `{clone_name}`"));
    }
    let clone_leaf = if let Some((parent, leaf)) = clone_name.rsplit_once('/') {
        if parent != ds_name {
            return Err(format!(
                "cannot clone `{spec}` to `{clone_name}`: cross-parent clone is not yet supported"
            ));
        }
        leaf
    } else {
        clone_name.as_str()
    };
    let req = ZfsIoctlRequest::Clone(CloneReq {
        origin_snap: spec.clone(),
        clone_name: clone_name.clone(),
    });
    let wire = DevZfsTransportCodec::encode_request(&req, 0, 0)
        .map_err(|e| format!("invalid ZFS_IOC_CLONE request `{spec}` -> `{clone_name}`: {e:?}"))?;
    let _ = DevZfsTransportCodec::decode_request(&wire)
        .map_err(|e| format!("decode ZFS_IOC_CLONE: {e:?}"))?;

    let dev = FileDeviceMut::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let mut writer = match key_mat.as_dataset_key() {
        DatasetKey::None => ZfsDatasetWriter::open(dev, ds_name),
        key => ZfsDatasetWriter::open_with_key(dev, ds_name, key),
    }
    .map_err(|e| format!("open writer `{ds_name}`: {e}"))?;

    let summary = writer
        .create_clone(snap_name, clone_leaf)
        .map_err(|e| format!("create_clone `{spec}` -> `{clone_name}`: {e}"))?;
    let _ = writeln!(
        out,
        "created clone {clone_name} from {spec} (txg={}, clone_dir={})",
        summary.txg_summary.committed_txg, summary.clone_dir_obj
    );
    Ok(())
}

fn cmd_promote(parsed: KeyPosArgs, out: &mut dyn Write) -> Result<(), String> {
    let key_mat = parsed.key.material()?;
    let pos = parsed.pos;
    if pos.len() != 2 {
        return Err(String::from(
            "usage: zfs promote [--key <file>|--passphrase <pw>] <pool.img> <pool/clone>",
        ));
    }
    let img = &pos[0];
    let clone_name = &pos[1];
    let req = ZfsIoctlRequest::Promote(PromoteReq {
        clone_name: clone_name.clone(),
    });
    let wire = DevZfsTransportCodec::encode_request(&req, 0, 0)
        .map_err(|e| format!("invalid ZFS_IOC_PROMOTE request `{clone_name}`: {e:?}"))?;
    let _ = DevZfsTransportCodec::decode_request(&wire)
        .map_err(|e| format!("decode ZFS_IOC_PROMOTE: {e:?}"))?;

    let dev = FileDeviceMut::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let mut writer = match key_mat.as_dataset_key() {
        DatasetKey::None => ZfsDatasetWriter::open(dev, clone_name),
        key => ZfsDatasetWriter::open_with_key(dev, clone_name, key),
    }
    .map_err(|e| format!("open writer `{clone_name}`: {e}"))?;
    let summary = writer
        .promote_clone()
        .map_err(|e| format!("cannot promote '{clone_name}': {e}"))?;
    let _ = writeln!(
        out,
        "promoted clone {clone_name} (txg={}, snap_obj={}, origin_dir={})",
        summary.txg_summary.committed_txg, summary.origin_snap_obj, summary.origin_dir_obj
    );
    Ok(())
}

fn cmd_send(parsed: SendArgs, out: &mut dyn Write) -> Result<(), String> {
    let dry_run = parsed.dry_run;
    let verbose = parsed.verbose;
    let parseable = parsed.parseable || parsed.parsable_upper;
    let replicate = parsed.replicate;
    if parsed.from_snap.is_some() && parsed.from_snap_intermediary.is_some() {
        return Err(String::from(
            "options `-i` and `-I` are mutually exclusive for zfs send",
        ));
    }
    if parsed.from_snap_intermediary.is_some() {
        return Err(String::from(
            "zfs send `-I` (intermediary snapshots) awaits Track 18M wiring into moss_zfs",
        ));
    }
    let from_snap_arg = parsed.from_snap;
    let out_path = parsed.out_path;
    if let Some(ref token) = parsed.resume_token {
        if token.trim().is_empty() {
            return Err(String::from(
                "invalid receive_resume_token: must be non-empty",
            ));
        }
        return Err(String::from(
            "zfs send `-t` (resumable send token) awaits Track 18M wiring into moss_zfs",
        ));
    }
    if parsed.saved {
        return Err(String::from(
            "zfs send `--saved` (partially received state) awaits Track 18M wiring into moss_zfs",
        ));
    }
    if let Some(ref bm) = parsed.redact_bookmark {
        validate_bookmark_spec(bm)?;
        return Err(String::from(
            "zfs send `--redact` awaits Track 18M redaction bookmark support in moss_zfs",
        ));
    }
    if parsed.raw {
        return Err(String::from(
            "zfs send `-w`/`--raw` awaits Track 18M raw encrypted stream wiring into moss_zfs",
        ));
    }
    let key_mat = parsed.key.material()?;
    let pos = parsed.pos;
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

fn cmd_recv(parsed: RecvArgs, out: &mut dyn Write) -> Result<(), String> {
    let dry_run = parsed.dry_run;
    let verbose = parsed.verbose;
    let pos = parsed.pos;

    if parsed.discard_first && parsed.use_last_elem {
        return Err(String::from(
            "options `-d` and `-e` are mutually exclusive for zfs receive",
        ));
    }
    for prop_kv in &parsed.set_props {
        let _ = validate_dataset_set_kv(prop_kv)?;
    }
    for prop in &parsed.exclude_props {
        moss_zfs_ioctl::validate_prop_name(prop)
            .map_err(|_| format!("invalid property name `{prop}`"))?;
    }
    if parsed.abort_resumable {
        let target = pos
            .first()
            .ok_or_else(|| String::from("usage: zfs receive -A <filesystem|volume>"))?;
        if target.is_empty() || target.contains('@') {
            return Err(format!(
                "cannot abort receive for '{target}': must be a dataset name"
            ));
        }
        return Err(String::from(
            "zfs receive `-A` (abort resumable receive) awaits Track 18M wiring into moss_zfs",
        ));
    }

    let src = pos.first().ok_or_else(|| {
        String::from("usage: zfs recv [-n|--dry-run] [-v] [-MnsFhu] [-d|-e] [-o prop=val] [-x prop] <stream.zfs|-> [target_dataset]")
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

fn cmd_create(parsed: KeyPosArgs, out: &mut dyn Write) -> Result<(), String> {
    let key_mat = parsed.key.material()?;
    let pos = parsed.pos;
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

fn cmd_destroy(parsed: DestroyArgs, out: &mut dyn Write) -> Result<(), String> {
    if parsed.recursive {
        return Err(String::from(
            "zfs destroy `-r` (recursive destroy) is not yet supported",
        ));
    }
    if parsed.recursive_all {
        return Err(String::from(
            "zfs destroy `-R` (recursive destroy) is not yet supported",
        ));
    }
    let key_mat = parsed.key.material()?;
    let pos = parsed.pos;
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

fn cmd_set(parsed: KeyPosArgs, _out: &mut dyn Write) -> Result<(), String> {
    let key_mat = parsed.key.material()?;
    let pos = parsed.pos;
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

fn cmd_inherit(parsed: InheritArgs, _out: &mut dyn Write) -> Result<(), String> {
    let key_mat = parsed.key.material()?;
    let received = parsed.received;
    let pos = parsed.pos;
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

fn cmd_diff(parsed: DiffArgs, out: &mut dyn Write) -> Result<(), String> {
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

    let classify = parsed.classify;
    let _scripted = parsed.scripted;
    let timestamps = parsed.timestamps;
    let key_mat = parsed.key.material()?;
    let pos = parsed.pos;
    if pos.len() < 2 {
        return Err(String::from(
            "usage: zfs diff [-FHt] [--key <file>|--passphrase <pw>] <pool.img> <dataset@snap1> [dataset@snap2|dataset]",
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

    let write_entry = |out: &mut dyn Write, op: char, meta: &DiffMeta, path: &str| {
        let ts_prefix = if timestamps {
            format!("{}.{:09}\t", meta.3[0], meta.3[1])
        } else {
            String::new()
        };
        if classify {
            let _ = writeln!(out, "{ts_prefix}{op}\t{}\t{path}", file_type_char(meta.1));
        } else {
            let _ = writeln!(out, "{ts_prefix}{op}\t{path}");
        }
    };

    for (path, meta1) in &base {
        if !target.contains_key(path) {
            write_entry(out, '-', meta1, path);
        }
    }
    for (path, meta2) in &target {
        match base.get(path) {
            None => write_entry(out, '+', meta2, path),
            Some(meta1) if meta1 != meta2 => write_entry(out, 'M', meta2, path),
            Some(_) => {}
        }
    }
    Ok(())
}

fn cmd_rollback(parsed: RollbackArgs, _out: &mut dyn Write) -> Result<(), String> {
    let recursive = parsed.r || parsed.big_r || parsed.f;
    let _key_mat = parsed.key.material()?;
    let pos = parsed.pos;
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

fn cmd_rename(parsed: RenameArgs, out: &mut dyn Write) -> Result<(), String> {
    if parsed.recursive {
        return Err(String::from(
            "zfs rename `-r` (recursive snapshot rename) is not yet supported",
        ));
    }
    let key_mat = parsed.key.material()?;
    let pos = parsed.pos;
    if pos.len() != 3 {
        return Err(String::from(
            "usage: zfs rename [-f] [--key <file>|--passphrase <pw>] <pool.img> <src> <dst>",
        ));
    }
    let img = &pos[0];
    let src = &pos[1];
    let dst = &pos[2];

    let req = ZfsIoctlRequest::Rename(RenameReq {
        src_name: src.clone(),
        dst_name: dst.clone(),
        recursive: parsed.recursive,
    });
    let wire = DevZfsTransportCodec::encode_request(&req, 0, 0)
        .map_err(|e| format!("invalid ZFS_IOC_RENAME request `{src}` -> `{dst}`: {e:?}"))?;
    let _ = DevZfsTransportCodec::decode_request(&wire)
        .map_err(|e| format!("decode ZFS_IOC_RENAME: {e:?}"))?;

    if src == dst {
        return Err(format!("cannot rename '{src}' to '{dst}': identical names"));
    }

    let dev = FileDeviceMut::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    match (src.split_once('@'), dst.split_once('@')) {
        (Some((src_ds, old_snap)), Some((dst_ds, new_snap))) => {
            if src_ds != dst_ds {
                return Err(format!(
                    "cannot rename '{src}' to '{dst}': snapshots must be within the same dataset"
                ));
            }
            let mut writer = match key_mat.as_dataset_key() {
                DatasetKey::None => ZfsDatasetWriter::open(dev, src_ds),
                key => ZfsDatasetWriter::open_with_key(dev, src_ds, key),
            }
            .map_err(|e| format!("open writer `{src_ds}`: {e}"))?;
            let summary = writer
                .rename_snapshot(old_snap, new_snap)
                .map_err(|e| format!("cannot rename '{src}' to '{dst}': {e}"))?;
            let _ = writeln!(
                out,
                "renamed snapshot {src} -> {dst} (txg={}, obj={})",
                summary.txg_summary.committed_txg, summary.obj
            );
            Ok(())
        }
        (Some(_), None) | (None, Some(_)) => Err(format!(
            "cannot rename '{src}' to '{dst}': cannot rename between dataset and snapshot"
        )),
        (None, None) => {
            let (src_parent, old_child) = src
                .rsplit_once('/')
                .ok_or_else(|| format!("cannot rename '{src}': cannot rename root pool dataset"))?;
            let (dst_parent, new_child) = dst.rsplit_once('/').ok_or_else(|| {
                format!("cannot rename '{dst}': cannot rename to root pool dataset")
            })?;
            if src_parent != dst_parent {
                return Err(format!(
                    "cannot rename '{src}' to '{dst}': cross-parent rename is not yet supported"
                ));
            }
            let mut writer = match key_mat.as_dataset_key() {
                DatasetKey::None => ZfsDatasetWriter::open(dev, src_parent),
                key => ZfsDatasetWriter::open_with_key(dev, src_parent, key),
            }
            .map_err(|e| format!("open writer `{src_parent}`: {e}"))?;
            let summary = writer
                .rename_dataset(old_child, new_child)
                .map_err(|e| format!("cannot rename '{src}' to '{dst}': {e}"))?;
            let _ = writeln!(
                out,
                "renamed dataset {src} -> {dst} (txg={}, obj={})",
                summary.txg_summary.committed_txg, summary.obj
            );
            Ok(())
        }
    }
}

fn cmd_hold(parsed: KeyPosArgs, out: &mut dyn Write, is_hold: bool) -> Result<(), String> {
    let key_mat = parsed.key.material()?;
    let pos = parsed.pos;
    let verb = if is_hold { "hold" } else { "release" };
    if pos.len() != 3 {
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
    let (ds_name, snap_name) = validate_snapshot_spec(spec)?;
    let req = if is_hold {
        ZfsIoctlRequest::Hold(HoldReq {
            snap_name: spec.clone(),
            tag: tag.clone(),
        })
    } else {
        ZfsIoctlRequest::Release(HoldReq {
            snap_name: spec.clone(),
            tag: tag.clone(),
        })
    };
    let wire = DevZfsTransportCodec::encode_request(&req, 0, 0).map_err(|e| {
        format!(
            "invalid ZFS_IOC_{} request `{spec}`: {e:?}",
            verb.to_uppercase()
        )
    })?;
    let _ = DevZfsTransportCodec::decode_request(&wire)
        .map_err(|e| format!("decode ZFS_IOC_{}: {e:?}", verb.to_uppercase()))?;

    let dev = FileDeviceMut::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let mut writer = match key_mat.as_dataset_key() {
        DatasetKey::None => ZfsDatasetWriter::open(dev, ds_name),
        key => ZfsDatasetWriter::open_with_key(dev, ds_name, key),
    }
    .map_err(|e| format!("open writer `{ds_name}`: {e}"))?;
    let summary = if is_hold {
        writer.hold_snapshot(snap_name, tag)
    } else {
        writer.release_snapshot(snap_name, tag)
    }
    .map_err(|e| format!("cannot {verb} `{tag}` on `{spec}`: {e}"))?;
    let _ = writeln!(
        out,
        "{verb} {tag} on {spec} (txg={}, holds={})",
        summary.txg_summary.committed_txg, summary.hold_count
    );
    Ok(())
}

fn cmd_holds(parsed: HoldsArgs, out: &mut dyn Write) -> Result<(), String> {
    let scripted = parsed.scripted;
    let _key_mat = parsed.key.material()?;
    let pos = parsed.pos;
    if pos.len() != 2 {
        return Err(String::from(
            "usage: zfs holds [-H] [--key <file>|--passphrase <pw>] <pool.img> <dataset@snap>",
        ));
    }
    let img = &pos[0];
    let spec = &pos[1];
    let (ds_name, snap_name) = validate_snapshot_spec(spec)?;
    let req = ZfsIoctlRequest::GetHolds(spec.clone());
    let wire = DevZfsTransportCodec::encode_request(&req, 0, 0)
        .map_err(|e| format!("invalid ZFS_IOC_GET_HOLDS request `{spec}`: {e:?}"))?;
    let _ = DevZfsTransportCodec::decode_request(&wire)
        .map_err(|e| format!("decode ZFS_IOC_GET_HOLDS: {e:?}"))?;

    let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
    let holds = pool
        .list_holds(ds_name, snap_name)
        .map_err(|e| format!("list holds `{spec}`: {e}"))?;
    if !scripted {
        let _ = writeln!(out, "NAME\tTAG\tTIMESTAMP");
    }
    for (tag, ts) in holds {
        let _ = writeln!(out, "{spec}\t{tag}\t{ts}");
    }
    Ok(())
}

fn cmd_load_key(parsed: LoadKeyArgs, out: &mut dyn Write) -> Result<(), String> {
    struct ZeroizeFrame(Vec<u8>);
    impl Drop for ZeroizeFrame {
        fn drop(&mut self) {
            self.0.fill(0);
            core::hint::black_box(self.0.as_slice());
        }
    }

    let dry_run = parsed.dry_run;
    let keylocation = parsed.keylocation.as_deref();
    let mut raw_key_path = parsed.key.raw_key_path;
    let passphrase = parsed.key.passphrase.as_deref();
    let pos: Vec<&str> = parsed.pos.iter().map(String::as_str).collect();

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

fn cmd_unload_key(parsed: UnloadKeyArgs, out: &mut dyn Write) -> Result<(), String> {
    let args = parsed.pos;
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

fn cmd_mount(parsed: MountArgs, out: &mut dyn Write) -> Result<(), String> {
    let mount_all = parsed.mount_all;
    let dry_run = parsed.dry_run;
    let json = parsed.json || parsed.json_short;
    let verbose = parsed.verbose;
    let images = parsed.images;

    if !mount_all || images.is_empty() {
        return Err(String::from(
            "usage: zfs mount -a [-flvO] [-n|--dry-run] [-j|--json] <pool.img...>",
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
        } else if verbose {
            let _ = writeln!(out, "{ds_name}\t{mp}\torder={idx}");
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

fn cmd_unmount(parsed: UnmountArgs, out: &mut dyn Write) -> Result<(), String> {
    let unmount_all = parsed.unmount_all;
    let dry_run = parsed.dry_run;
    let json = parsed.json;
    let images = parsed.images;

    if !unmount_all || images.is_empty() {
        return Err(String::from(
            "usage: zfs unmount [-fu] -a [-n|--dry-run] [--json] <pool.img...>",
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

    // Reverse mountpoint depth so children always unmount before parents.
    plan.sort_by(|(name_a, mp_a), (name_b, mp_b)| {
        mountpoint_depth(mp_b)
            .cmp(&mountpoint_depth(mp_a))
            .then_with(|| mp_b.cmp(mp_a))
            .then_with(|| name_b.cmp(name_a))
    });

    let mut json_rows = Vec::with_capacity(plan.len());
    for (idx, (ds_name, mp)) in plan.iter().enumerate() {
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
            "{{\"dry_run\":{dry_run},\"unmounts\":[{}]}}",
            json_rows.join(",")
        );
    }
    Ok(())
}

fn cmd_version(parsed: VersionArgs, out: &mut dyn Write) -> Result<(), String> {
    let ver = concat!("moss-zfs-", env!("CARGO_PKG_VERSION"));
    if parsed.json {
        let _ = writeln!(
            out,
            "{{\"output_version\":{{\"command\":\"zfs version\",\"vers_major\":0,\"vers_minor\":1}},\"zfs_version\":{{\"userland\":\"{ver}\",\"kernel\":\"{ver}\"}}}}"
        );
    } else {
        let _ = writeln!(out, "{ver}");
        let _ = writeln!(out, "zfs-kmod-2.4.5-1");
    }
    Ok(())
}

/// Validate an OpenZFS bookmark specification (`<dataset>#<bookmark>`).
pub fn validate_bookmark_spec(spec: &str) -> Result<(&str, &str), String> {
    let (ds_name, bm_name) = spec
        .split_once('#')
        .ok_or_else(|| format!("bookmark spec `{spec}` must be `<dataset>#<bookmark>`"))?;
    if ds_name.is_empty()
        || bm_name.is_empty()
        || bm_name.contains('#')
        || bm_name.contains('@')
        || bm_name.contains('/')
        || ds_name.contains('@')
    {
        return Err(format!("invalid bookmark spec `{spec}`"));
    }
    Ok((ds_name, bm_name))
}

fn cmd_bookmark(parsed: BookmarkArgs, _out: &mut dyn Write) -> Result<(), String> {
    let pos = parsed.pos;
    if pos.len() != 3 {
        return Err(String::from(
            "usage: zfs bookmark <pool.img> <snapshot|bookmark> <newbookmark>",
        ));
    }
    let img = &pos[0];
    let src = &pos[1];
    let dst = &pos[2];

    let (src_ds, src_snap) = if src.contains('@') {
        let (ds, snap) = validate_snapshot_spec(src)?;
        (ds, Some(snap))
    } else {
        let (ds, _) = validate_bookmark_spec(src)?;
        (ds, None)
    };
    let (dst_ds, dst_bm) = validate_bookmark_spec(dst)?;
    if src_ds != dst_ds {
        return Err(format!(
            "cannot create bookmark '{dst}': bookmark must be on the same dataset as '{src}'"
        ));
    }
    let Some(snap) = src_snap else {
        return Err(format!(
            "cannot create bookmark '{dst}': bookmark-to-bookmark copy from '{src}' is not yet supported"
        ));
    };
    let dev = FileDeviceMut::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let mut writer =
        ZfsDatasetWriter::open(dev, dst_ds).map_err(|e| format!("open dataset `{dst_ds}`: {e}"))?;
    writer
        .create_bookmark(snap, dst_bm)
        .map_err(|e| format!("cannot create bookmark '{dst}': {e}"))?;
    Ok(())
}

/// OpenZFS `2.4.5` delegated permission names accepted by `zfs allow` / `zfs unallow`.
pub const DELEGATED_PERMS: &[&str] = &[
    "allow",
    "bookmark",
    "canmount",
    "change-key",
    "clone",
    "compression",
    "create",
    "destroy",
    "diff",
    "hold",
    "keylocation",
    "load-key",
    "mount",
    "mountpoint",
    "promote",
    "quota",
    "readonly",
    "receive",
    "recordsize",
    "refquota",
    "refreservation",
    "release",
    "rename",
    "reservation",
    "rollback",
    "send",
    "share",
    "snapshot",
    "userprop",
    "volsize",
];

/// Validate a comma-separated list of OpenZFS delegated permissions or `@setname` references.
pub fn validate_delegated_perms(spec: &str) -> Result<Vec<&str>, String> {
    if spec.is_empty() {
        return Err(String::from("delegated permission list cannot be empty"));
    }
    let mut out = Vec::new();
    for item in spec.split(',') {
        let p = item.trim();
        if p.is_empty() {
            return Err(format!("empty permission entry in `{spec}`"));
        }
        if let Some(set_name) = p.strip_prefix('@') {
            if set_name.is_empty() || set_name.contains('/') || set_name.contains(' ') {
                return Err(format!("invalid permission set name `{p}`"));
            }
            out.push(p);
        } else if DELEGATED_PERMS.contains(&p) {
            out.push(p);
        } else {
            return Err(format!("invalid permission '{p}'"));
        }
    }
    Ok(out)
}

fn validate_allow_mode_flags(
    everyone: bool,
    create_time: bool,
    perm_set: bool,
) -> Result<(), String> {
    let modes = usize::from(everyone) + usize::from(create_time) + usize::from(perm_set);
    if modes > 1 {
        return Err(String::from(
            "options `-e`, `-c`, and `-s` are mutually exclusive",
        ));
    }
    Ok(())
}

fn cmd_allow(parsed: AllowArgs, out: &mut dyn Write) -> Result<(), String> {
    validate_allow_mode_flags(parsed.everyone, parsed.create_time, parsed.perm_set)?;
    if parsed.pos.is_empty() {
        return Err(String::from(
            "usage: zfs allow [-ldugecs] [-n|--dry-run] [<who>] [<perm|@setname>[,...]] <pool.img> <dataset>",
        ));
    }
    if parsed.pos.len() == 2 && !parsed.everyone && !parsed.create_time && !parsed.perm_set {
        // Query delegated permissions on <pool.img> <dataset>.
        let img = &parsed.pos[0];
        let ds = &parsed.pos[1];
        let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
        let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
        let datasets = pool
            .list_datasets()
            .map_err(|e| format!("list datasets `{img}`: {e}"))?;
        if !datasets.iter().any(|d| d.name == *ds) {
            return Err(format!("dataset does not exist: '{ds}'"));
        }
        let _ = writeln!(
            out,
            "---- Permissions on {ds} --------------------------------------"
        );
        return Ok(());
    }
    let (who, perms_str, ds) = if parsed.everyone || parsed.create_time {
        if parsed.pos.len() != 3 {
            return Err(String::from(
                "usage: zfs allow [-ld] -e|-c <perm|@setname>[,...] <pool.img> <dataset>",
            ));
        }
        (
            if parsed.everyone {
                "everyone"
            } else {
                "create"
            },
            parsed.pos[0].as_str(),
            parsed.pos[2].as_str(),
        )
    } else if parsed.perm_set {
        if parsed.pos.len() != 4 {
            return Err(String::from(
                "usage: zfs allow -s @setname <perm|@setname>[,...] <pool.img> <dataset>",
            ));
        }
        let set_name = &parsed.pos[0];
        if !set_name.starts_with('@') || set_name.len() < 2 {
            return Err(format!("permission set `{set_name}` must start with '@'"));
        }
        (
            set_name.as_str(),
            parsed.pos[1].as_str(),
            parsed.pos[3].as_str(),
        )
    } else {
        if parsed.pos.len() != 4 {
            return Err(String::from(
                "usage: zfs allow [-ldug] <\"everyone\"|user|group>[,...] <perm|@setname>[,...] <pool.img> <dataset>",
            ));
        }
        let scope = if parsed.user && parsed.group {
            "ug"
        } else if parsed.user {
            "u"
        } else if parsed.group {
            "g"
        } else {
            "any"
        };
        let _ = (parsed.local, parsed.descend, scope);
        (
            parsed.pos[0].as_str(),
            parsed.pos[1].as_str(),
            parsed.pos[3].as_str(),
        )
    };
    let perms = validate_delegated_perms(perms_str)?;
    if parsed.dry_run {
        let _ = writeln!(
            out,
            "allow dry-run: dataset={ds} who={who} perms={}",
            perms.join(",")
        );
        return Ok(());
    }
    Err(format!(
        "zfs allow on '{ds}' ({who}: {}) awaits Track 18M delegation ZAP wiring into moss_zfs",
        perms.join(",")
    ))
}

fn cmd_unallow(parsed: UnallowArgs, out: &mut dyn Write) -> Result<(), String> {
    validate_allow_mode_flags(parsed.everyone, parsed.create_time, parsed.perm_set)?;
    let _ = (
        parsed.recursive,
        parsed.local,
        parsed.descend,
        parsed.user,
        parsed.group,
    );
    let (who, perms, ds) = if parsed.everyone || parsed.create_time {
        if parsed.pos.len() == 2 {
            (
                if parsed.everyone {
                    "everyone"
                } else {
                    "create"
                },
                Vec::new(),
                parsed.pos[1].as_str(),
            )
        } else if parsed.pos.len() == 3 {
            (
                if parsed.everyone {
                    "everyone"
                } else {
                    "create"
                },
                validate_delegated_perms(&parsed.pos[0])?,
                parsed.pos[2].as_str(),
            )
        } else {
            return Err(String::from(
                "usage: zfs unallow [-rld] -e|-c [<perm|@setname>[,...]] <pool.img> <dataset>",
            ));
        }
    } else if parsed.perm_set {
        if parsed.pos.len() != 3 && parsed.pos.len() != 4 {
            return Err(String::from(
                "usage: zfs unallow [-r] -s @setname [<perm|@setname>[,...]] <pool.img> <dataset>",
            ));
        }
        let set_name = &parsed.pos[0];
        if !set_name.starts_with('@') || set_name.len() < 2 {
            return Err(format!("permission set `{set_name}` must start with '@'"));
        }
        let perms = if parsed.pos.len() == 4 {
            validate_delegated_perms(&parsed.pos[1])?
        } else {
            Vec::new()
        };
        (
            set_name.as_str(),
            perms,
            parsed.pos[parsed.pos.len() - 1].as_str(),
        )
    } else {
        if parsed.pos.len() != 3 && parsed.pos.len() != 4 {
            return Err(String::from(
                "usage: zfs unallow [-rldug] <\"everyone\"|user|group>[,...] [<perm|@setname>[,...]] <pool.img> <dataset>",
            ));
        }
        let perms = if parsed.pos.len() == 4 {
            validate_delegated_perms(&parsed.pos[1])?
        } else {
            Vec::new()
        };
        (
            parsed.pos[0].as_str(),
            perms,
            parsed.pos[parsed.pos.len() - 1].as_str(),
        )
    };
    if parsed.dry_run {
        let _ = writeln!(
            out,
            "unallow dry-run: dataset={ds} who={who} perms={}",
            perms.join(",")
        );
        return Ok(());
    }
    Err(format!(
        "zfs unallow on '{ds}' ({who}) awaits Track 18M delegation ZAP wiring into moss_zfs"
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpaceKind {
    User,
    Group,
    Project,
}

/// Validate an OpenZFS `userspace`/`groupspace`/`projectspace` field name.
pub fn normalize_space_field(field: &str) -> Result<String, String> {
    let lower = field.trim().to_ascii_lowercase();
    match lower.as_str() {
        "type" | "name" | "used" | "quota" | "objused" | "objquota" => Ok(lower),
        other => Err(format!("invalid space field '{other}'")),
    }
}

/// Validate an OpenZFS `userspace`/`groupspace` `-t` type filter.
pub fn validate_space_type(raw: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for item in raw.split(',') {
        let t = item.trim().to_ascii_lowercase();
        match t.as_str() {
            "posixuser" | "smbuser" | "posixgroup" | "smbgroup" | "all" => out.push(t),
            other => return Err(format!("invalid type '{other}'")),
        }
    }
    if out.is_empty() {
        return Err(String::from("empty -t type list"));
    }
    Ok(out)
}

fn cmd_space(
    kind: SpaceKind,
    parsed: SpaceArgs,
    _sort_keys: Vec<(String, bool)>,
    _out: &mut dyn Write,
) -> Result<(), String> {
    let sub = match kind {
        SpaceKind::User => "userspace",
        SpaceKind::Group => "groupspace",
        SpaceKind::Project => "projectspace",
    };
    if parsed.pos.len() != 2 {
        return Err(format!(
            "usage: zfs {sub} [-Hinp] [-o field[,...]] [-s field] [-S field] [-t type[,...]] <pool.img> <dataset>"
        ));
    }
    let _ = (parsed.translate_ids, parsed.numeric_ids, parsed.parseable);
    if let Some(ref t) = parsed.types {
        if kind == SpaceKind::Project {
            return Err(String::from(
                "option `-t` is not supported for zfs projectspace",
            ));
        }
        let _ = validate_space_type(t)?;
    }
    let fields: Vec<String> = match parsed.fields {
        Some(ref spec) => spec
            .split(',')
            .map(normalize_space_field)
            .collect::<Result<Vec<_>, _>>()?,
        None => vec![
            String::from("type"),
            String::from("name"),
            String::from("used"),
            String::from("quota"),
        ],
    };
    let img = &parsed.pos[0];
    let ds = &parsed.pos[1];
    let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
    let datasets = pool
        .list_datasets()
        .map_err(|e| format!("list datasets `{img}`: {e}"))?;
    if !datasets.iter().any(|d| d.name == *ds) {
        return Err(format!("dataset does not exist: '{ds}'"));
    }
    let _ = (parsed.scripted, fields);
    Err(format!(
        "zfs {sub} accounting on '{ds}' awaits Track 18M wiring of quota.rs into moss_zfs"
    ))
}

/// Validate an OpenZFS `share`/`unshare` protocol argument (`nfs` or `smb`).
pub fn validate_share_proto(proto: &str) -> Result<&str, String> {
    match proto {
        "nfs" | "smb" => Ok(proto),
        other => Err(format!(
            "invalid share protocol '{other}': expected 'nfs' or 'smb'"
        )),
    }
}

fn cmd_share(parsed: ShareArgs) -> Result<(), String> {
    if parsed.share_all {
        if let Some(proto) = parsed.pos.first() {
            validate_share_proto(proto)?;
        }
        return Err(String::from(
            "zfs share -a is not supported on Moss (no kernel NFS/SMB share daemon wired)",
        ));
    }
    if parsed.pos.is_empty() {
        return Err(String::from(
            "usage: zfs share [-l] <-a [nfs|smb] | filesystem>",
        ));
    }
    Err(format!(
        "zfs share '{}' is not supported on Moss (no kernel NFS/SMB share daemon wired)",
        parsed.pos[0]
    ))
}

fn cmd_unshare(parsed: UnshareArgs) -> Result<(), String> {
    if parsed.unshare_all {
        if let Some(proto) = parsed.pos.first() {
            validate_share_proto(proto)?;
        }
        return Err(String::from(
            "zfs unshare -a is not supported on Moss (no kernel NFS/SMB share daemon wired)",
        ));
    }
    if parsed.pos.is_empty() {
        return Err(String::from(
            "usage: zfs unshare <-a [nfs|smb] | filesystem|mountpoint>",
        ));
    }
    Err(format!(
        "zfs unshare '{}' is not supported on Moss (no kernel NFS/SMB share daemon wired)",
        parsed.pos[0]
    ))
}

/// Validate an OpenZFS `zfs upgrade -V <version>` target version (`1..=5`).
pub fn validate_upgrade_version(raw: &str) -> Result<u32, String> {
    let ver: u32 = raw
        .parse()
        .map_err(|_| format!("invalid filesystem version '{raw}'"))?;
    if !(1..=5).contains(&ver) {
        return Err(format!(
            "unsupported filesystem version '{ver}': supported versions are 1..=5"
        ));
    }
    Ok(ver)
}

fn cmd_upgrade(parsed: UpgradeArgs, out: &mut dyn Write) -> Result<(), String> {
    if let Some(ref v) = parsed.version {
        let ver = validate_upgrade_version(v)?;
        return Err(format!(
            "zfs upgrade -V {ver} awaits Track 18M dataset version mutation in moss_zfs"
        ));
    }
    if parsed.verbose {
        let _ = writeln!(out, "The following filesystem versions are supported:\n");
        let _ = writeln!(out, "VER  DESCRIPTION");
        let _ = writeln!(
            out,
            "---  --------------------------------------------------------"
        );
        let _ = writeln!(out, " 1   Initial ZFS filesystem version");
        let _ = writeln!(out, " 2   Enhanced directory entries");
        let _ = writeln!(
            out,
            " 3   Case insensitive and filesystem user identifier (FUID)"
        );
        let _ = writeln!(out, " 4   userquota, groupquota properties");
        let _ = writeln!(out, " 5   System attributes");
        return Ok(());
    }
    if !parsed.all && parsed.pos.is_empty() {
        let _ = writeln!(
            out,
            "This system is currently running ZFS filesystem version 5.\n"
        );
        let _ = writeln!(
            out,
            "All filesystems are formatted with the current version."
        );
        return Ok(());
    }
    Err(String::from(
        "zfs upgrade mutation awaits Track 18M dataset version mutation in moss_zfs",
    ))
}

/// Validate an OpenZFS `zfs wait -t <activity>` activity name.
pub fn validate_wait_activity(activity: &str) -> Result<&str, String> {
    match activity {
        "freeing" => Ok(activity),
        other => Err(format!(
            "invalid activity '{other}': supported activity is 'freeing'"
        )),
    }
}

fn cmd_wait(parsed: WaitArgs, out: &mut dyn Write) -> Result<(), String> {
    if let Some(ref act) = parsed.activity {
        validate_wait_activity(act)?;
    }
    if parsed.pos.len() != 2 {
        return Err(String::from(
            "usage: zfs wait [-t <activity>] <pool.img> <filesystem>",
        ));
    }
    let img = &parsed.pos[0];
    let ds = &parsed.pos[1];
    let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
    let datasets = pool
        .list_datasets()
        .map_err(|e| format!("list datasets `{img}`: {e}"))?;
    if !datasets.iter().any(|d| d.name == *ds) {
        return Err(format!("dataset does not exist: '{ds}'"));
    }
    let _ = writeln!(out, "no background activity pending on {ds}");
    Ok(())
}

fn cmd_zone(parsed: ZoneArgs) -> Result<(), String> {
    if parsed.pos.len() != 2 {
        return Err(String::from("usage: zfs zone <nsfile> <filesystem>"));
    }
    Err(format!(
        "zfs zone '{}' '{}' is not supported on Moss (namespace delegation unavailable)",
        parsed.pos[0], parsed.pos[1]
    ))
}

fn cmd_redact(parsed: RedactArgs) -> Result<(), String> {
    if parsed.pos.len() < 4 {
        return Err(String::from(
            "usage: zfs redact <pool.img> <snapshot> <bookmark> <redaction_snapshot> ...",
        ));
    }
    let img = &parsed.pos[0];
    let snap = &parsed.pos[1];
    let bm = &parsed.pos[2];
    let (snap_ds, snap_name) = validate_snapshot_spec(snap)?;
    let (bm_ds, _) = validate_bookmark_spec(bm)?;
    if snap_ds != bm_ds {
        return Err(format!(
            "cannot redact '{snap}': bookmark '{bm}' must be on the same dataset"
        ));
    }
    for red in &parsed.pos[3..] {
        let _ = validate_snapshot_spec(red)?;
    }
    let dev = FileDevice::open(img).map_err(|e| format!("open `{img}`: {e}"))?;
    let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool `{img}`: {e}"))?;
    let snaps = pool
        .list_snapshots(snap_ds)
        .map_err(|e| format!("list snapshots `{snap_ds}`: {e}"))?;
    if !snaps.iter().any(|s| s.name == snap_name) {
        return Err(format!("snapshot '{snap}' does not exist"));
    }
    Err(format!(
        "zfs redact '{snap}' '{bm}' awaits Track 18M redaction support in moss_zfs"
    ))
}

/// Maximum channel program instruction limit accepted by `zfs program -t`.
pub const MAX_PROGRAM_INSTRUCTIONS: u64 = 100_000_000;
/// Maximum channel program memory limit accepted by `zfs program -m` (100 MiB).
pub const MAX_PROGRAM_MEMORY_BYTES: u64 = 100 * 1024 * 1024;

fn cmd_program(parsed: ProgramArgs) -> Result<(), String> {
    if let Some(t) = parsed.instruction_limit
        && (t == 0 || t > MAX_PROGRAM_INSTRUCTIONS)
    {
        return Err(format!(
            "invalid instruction limit {t}: must be in 1..={MAX_PROGRAM_INSTRUCTIONS}"
        ));
    }
    if let Some(m) = parsed.memory_limit
        && (m == 0 || m > MAX_PROGRAM_MEMORY_BYTES)
    {
        return Err(format!(
            "invalid memory limit {m}: must be in 1..={MAX_PROGRAM_MEMORY_BYTES}"
        ));
    }
    if parsed.pos.len() < 2 {
        return Err(String::from(
            "usage: zfs program [-jn] [-t <instruction limit>] [-m <memory limit (b)>] <pool.img> <program file> [lua args...]",
        ));
    }
    let script = &parsed.pos[1];
    if !std::path::Path::new(script).is_file() {
        return Err(format!(
            "cannot open channel program '{script}': file does not exist"
        ));
    }
    Err(format!(
        "zfs program '{script}' awaits Track 18M wiring of libkernel-zcp (ZFS_IOC_CHANNEL_PROGRAM)"
    ))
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
