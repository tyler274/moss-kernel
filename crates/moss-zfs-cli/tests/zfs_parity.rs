//! OpenZFS `2.4.5` CLI parity tests for `moss-zfs-cli`'s `zfs` applet (Wave 18 Track 18D).

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use moss_zfs_cli::dispatch;
use moss_zfs_cli::zfs::{
    DELEGATED_PERMS, MAX_PROGRAM_INSTRUCTIONS, MAX_PROGRAM_MEMORY_BYTES, normalize_space_field,
    validate_bookmark_spec, validate_delegated_perms, validate_share_proto, validate_space_type,
    validate_upgrade_version, validate_wait_activity,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("moss-zfs-parity-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_zfs(args: &[&str]) -> (bool, String, String) {
    let argv: Vec<String> = std::iter::once("zfs")
        .chain(args.iter().copied())
        .map(String::from)
        .collect();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let ok = dispatch(&argv, &mut out, &mut err).is_ok();
    (
        ok,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

fn run_zpool(args: &[&str]) -> (bool, String, String) {
    let argv: Vec<String> = std::iter::once("zpool")
        .chain(args.iter().copied())
        .map(String::from)
        .collect();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let ok = dispatch(&argv, &mut out, &mut err).is_ok();
    (
        ok,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

#[test]
fn pure_safe_validators_match_openzfs_245_contracts() {
    assert_eq!(validate_bookmark_spec("tank#bm1"), Ok(("tank", "bm1")));
    assert_eq!(
        validate_bookmark_spec("tank/child#bm_2"),
        Ok(("tank/child", "bm_2"))
    );
    for bad in [
        "tank@snap",
        "#bm",
        "tank#",
        "tank#a#b",
        "tank#a@b",
        "tank#a/b",
        "tank@s#b",
    ] {
        assert!(
            validate_bookmark_spec(bad).is_err(),
            "expected invalid bookmark: {bad}"
        );
    }

    assert!(DELEGATED_PERMS.contains(&"send"));
    assert!(DELEGATED_PERMS.contains(&"receive"));
    assert!(DELEGATED_PERMS.contains(&"bookmark"));
    assert_eq!(
        validate_delegated_perms("create,snapshot,@myset"),
        Ok(vec!["create", "snapshot", "@myset"])
    );
    for bad in ["", "create,", "bogusperm", "@", "@bad/set", "@a b"] {
        assert!(
            validate_delegated_perms(bad).is_err(),
            "expected invalid perm spec: {bad}"
        );
    }

    for f in ["type", "name", "used", "quota", "objused", "objquota"] {
        assert_eq!(normalize_space_field(&f.to_ascii_uppercase()), Ok(f.into()));
    }
    assert!(normalize_space_field("bogus").is_err());

    assert!(validate_space_type("posixuser,smbgroup").is_ok());
    assert!(validate_space_type("all").is_ok());
    assert!(validate_space_type("kernel").is_err());

    assert_eq!(validate_share_proto("nfs"), Ok("nfs"));
    assert_eq!(validate_share_proto("smb"), Ok("smb"));
    assert!(validate_share_proto("iscsi").is_err());

    for v in ["1", "2", "3", "4", "5"] {
        assert!(validate_upgrade_version(v).is_ok());
    }
    for bad in ["0", "6", "abc", "-1"] {
        assert!(validate_upgrade_version(bad).is_err());
    }

    assert_eq!(validate_wait_activity("freeing"), Ok("freeing"));
    assert!(validate_wait_activity("scrub").is_err());
    const {
        assert!(MAX_PROGRAM_INSTRUCTIONS > 0);
        assert!(MAX_PROGRAM_MEMORY_BYTES > 0);
    }
}

#[test]
fn zfs_cli_parity_subcommands_against_real_pool_image() {
    let dir = TempDir::new("pool");
    let img = dir.0.join("tank.img");
    let img_s = img.to_string_lossy().into_owned();
    let script = dir.0.join("prog.lua");
    fs::write(&script, "return {}\n").expect("write lua script");
    let script_s = script.to_string_lossy().into_owned();

    let (ok, _, err) = run_zpool(&["create", "tank", &img_s]);
    assert!(ok, "zpool create failed: {err}");

    let (ok, _, err) = run_zfs(&["create", &img_s, "tank/data"]);
    assert!(ok, "zfs create tank/data failed: {err}");
    let (ok, _, err) = run_zfs(&["snapshot", &img_s, "tank/data@s1"]);
    assert!(ok, "zfs snapshot tank/data@s1 failed: {err}");

    // version (text and -j JSON matching OpenZFS 2.4.5 schema)
    let (ok, out, _) = run_zfs(&["version"]);
    assert!(ok);
    assert!(out.contains("moss-zfs-"));
    assert!(out.contains("zfs-kmod-2.4.5-1"));

    let (ok, out, _) = run_zfs(&["version", "-j"]);
    assert!(ok);
    assert!(out.contains("\"command\":\"zfs version\""));
    assert!(out.contains("\"zfs_version\""));
    assert!(out.contains("\"userland\""));
    assert!(out.contains("\"kernel\""));

    // upgrade -v matches OpenZFS 2.4.5 version table (1..=5)
    let (ok, out, _) = run_zfs(&["upgrade", "-v"]);
    assert!(ok);
    for expected in [
        "Initial ZFS filesystem version",
        "Enhanced directory entries",
        "Case insensitive and filesystem user identifier (FUID)",
        "userquota, groupquota properties",
        "System attributes",
    ] {
        assert!(out.contains(expected), "missing upgrade line: {expected}");
    }
    let (ok, _, err) = run_zfs(&["upgrade", "-V", "99"]);
    assert!(!ok);
    assert!(err.contains("unsupported filesystem version"));

    // mount -a -j -v and unmount -a --json (reverse depth ordering)
    let (ok, out, err) = run_zfs(&["mount", "-a", "-j", "-n", &img_s]);
    assert!(ok, "mount -a -j failed: {err}");
    assert!(out.contains("\"mounts\""));
    let (ok, out, err) = run_zfs(&["mount", "-a", "-v", "-n", &img_s]);
    assert!(ok, "mount -a -v failed: {err}");
    let tank_pos = out.find("tank\t/tank\torder=").unwrap();
    let child_pos = out.find("tank/data\t/tank/data\torder=").unwrap();
    assert!(tank_pos < child_pos, "parent must mount before child");

    let (ok, out, err) = run_zfs(&["unmount", "-a", "-n", &img_s]);
    assert!(ok, "unmount -a failed: {err}");
    let child_u = out.find("tank/data\t/tank/data").unwrap();
    let tank_u = out.find("\ntank\t/tank").unwrap();
    assert!(child_u < tank_u, "child must unmount before parent");
    let (ok, out, _) = run_zfs(&["umount", "-a", "--json", &img_s]);
    assert!(ok);
    assert!(out.contains("\"unmounts\""));

    // diff -FHt
    let (ok, _, err) = run_zfs(&["diff", "-F", "-H", "-t", &img_s, "tank/data@s1"]);
    assert!(ok, "diff -FHt failed: {err}");

    // send new flags (fail closed cleanly, never conflate -I with -i)
    for extra in [
        &["send", "-w", &img_s, "tank/data@s1"][..],
        &["send", "-t", "abc123"][..],
        &["send", "--saved", "tank/data"][..],
        &["send", "--redact", "tank/data#r1", &img_s, "tank/data@s1"][..],
        &["send", "-I", "tank/data@s0", &img_s, "tank/data@s1"][..],
    ] {
        let (ok, _, err) = run_zfs(extra);
        assert!(!ok, "expected fail-closed for {extra:?}");
        assert!(
            err.contains("Track 18M"),
            "expected honest wiring message for {extra:?}, got: {err}"
        );
    }
    let (ok, _, err) = run_zfs(&[
        "send",
        "-i",
        "tank/data@s0",
        "-I",
        "tank/data@s0",
        &img_s,
        "tank/data@s1",
    ]);
    assert!(!ok);
    assert!(err.contains("mutually exclusive"));

    // receive new flags (-d and -e mutually exclusive, -A validates target, -o validates prop)
    let (ok, _, err) = run_zfs(&["receive", "-d", "-e", "x.zfs"]);
    assert!(!ok);
    assert!(err.contains("mutually exclusive"));
    let (ok, _, err) = run_zfs(&["receive", "-A", "tank/data"]);
    assert!(!ok);
    assert!(err.contains("Track 18M"));
    let (ok, _, err) = run_zfs(&["receive", "-o", "used=10", "x.zfs"]);
    assert!(!ok);
    assert!(err.contains("read-only"));

    // bookmark (persists bookmark; rejects missing snapshot, duplicate, & cross-dataset)
    let (ok, _, err) = run_zfs(&["bookmark", &img_s, "tank/data@s1", "tank/data#bm1"]);
    assert!(ok, "zfs bookmark failed: {err}");
    let (ok, _, err) = run_zfs(&["bookmark", &img_s, "tank/data@s1", "tank/data#bm1"]);
    assert!(!ok);
    assert!(err.contains("cannot create bookmark"), "{err}");
    let (ok, _, err) = run_zfs(&["bookmark", &img_s, "tank/data@missing", "tank/data#bm2"]);
    assert!(!ok);
    assert!(err.contains("cannot create bookmark"), "{err}");
    let (ok, _, err) = run_zfs(&["bookmark", &img_s, "tank/data@s1", "tank#bm1"]);
    assert!(!ok);
    assert!(err.contains("same dataset"));

    // allow / unallow (query + dry-run + mutual exclusion + invalid perm)
    let (ok, out, err) = run_zfs(&["allow", &img_s, "tank/data"]);
    assert!(ok, "zfs allow query failed: {err}");
    assert!(out.contains("Permissions on tank/data"));
    let (ok, out, err) = run_zfs(&[
        "allow",
        "-n",
        "alice",
        "create,snapshot",
        &img_s,
        "tank/data",
    ]);
    assert!(ok, "zfs allow -n failed: {err}");
    assert!(out.contains("dataset=tank/data who=alice perms=create,snapshot"));
    let (ok, out, err) = run_zfs(&["allow", "-n", "-e", "snapshot", &img_s, "tank/data"]);
    assert!(ok, "zfs allow -n -e failed: {err}");
    assert!(out.contains("dataset=tank/data who=everyone perms=snapshot"));
    let (ok, out, err) = run_zfs(&["allow", "-n", "-c", "destroy", &img_s, "tank/data"]);
    assert!(ok, "zfs allow -n -c failed: {err}");
    assert!(out.contains("dataset=tank/data who=create perms=destroy"));
    let (ok, out, err) = run_zfs(&[
        "allow",
        "-n",
        "-s",
        "@ops",
        "send,receive",
        &img_s,
        "tank/data",
    ]);
    assert!(ok, "zfs allow -n -s failed: {err}");
    assert!(out.contains("dataset=tank/data who=@ops perms=send,receive"));
    let (ok, _, _) = run_zfs(&["allow", "-e", "-c", "snapshot", &img_s, "tank/data"]);
    assert!(!ok);
    let (ok, out, err) = run_zfs(&["unallow", "-n", "alice", "snapshot", &img_s, "tank/data"]);
    assert!(ok, "zfs unallow -n failed: {err}");
    assert!(out.contains("dataset=tank/data who=alice perms=snapshot"));
    let (ok, out, err) = run_zfs(&["unallow", "-n", "-e", "snapshot", &img_s, "tank/data"]);
    assert!(ok, "zfs unallow -n -e failed: {err}");
    assert!(out.contains("dataset=tank/data who=everyone perms=snapshot"));
    let (ok, out, err) = run_zfs(&["unallow", "-n", "-c", &img_s, "tank/data"]);
    assert!(ok, "zfs unallow -n -c failed: {err}");
    assert!(out.contains("dataset=tank/data who=create perms="));
    let (ok, out, err) = run_zfs(&["unallow", "-n", "-s", "@ops", &img_s, "tank/data"]);
    assert!(ok, "zfs unallow -n -s failed: {err}");
    assert!(out.contains("dataset=tank/data who=@ops perms="));

    // userspace / groupspace / projectspace (validate args, then fail closed until Track 18M)
    let (ok, _, err) = run_zfs(&["userspace", &img_s, "tank/data"]);
    assert!(!ok);
    assert!(err.contains("Track 18M"));
    let (ok, _, err) = run_zfs(&["groupspace", "-H", &img_s, "tank/data"]);
    assert!(!ok);
    assert!(err.contains("Track 18M"));
    let (ok, _, err) = run_zfs(&[
        "projectspace",
        "-o",
        "name,used,objused",
        "-s",
        "used",
        "-S",
        "name",
        &img_s,
        "tank/data",
    ]);
    assert!(!ok);
    assert!(err.contains("Track 18M"));
    let (ok, _, _) = run_zfs(&["projectspace", "-t", "posixuser", &img_s, "tank/data"]);
    assert!(!ok);

    // share / unshare
    let (ok, _, err) = run_zfs(&["share", "-a", "nfs"]);
    assert!(!ok);
    assert!(err.contains("not supported on Moss"));
    let (ok, _, err) = run_zfs(&["share", "-a", "bogus"]);
    assert!(!ok);
    assert!(err.contains("invalid share protocol"));
    let (ok, _, err) = run_zfs(&["unshare", "-a", "smb"]);
    assert!(!ok);
    assert!(err.contains("not supported on Moss"));

    // jail / unjail / zone (honest platform errors)
    let (ok, _, err) = run_zfs(&["jail", "j1", "tank/data"]);
    assert!(!ok);
    assert!(err.contains("FreeBSD"));
    let (ok, _, err) = run_zfs(&["unjail", "j1", "tank/data"]);
    assert!(!ok);
    assert!(err.contains("FreeBSD"));
    let (ok, _, err) = run_zfs(&["zone", "/var/run/ns", "tank/data"]);
    assert!(!ok);
    assert!(err.contains("namespace delegation"));

    // wait
    let (ok, out, err) = run_zfs(&["wait", "-t", "freeing", &img_s, "tank/data"]);
    assert!(ok, "wait failed: {err}");
    assert!(out.contains("no background activity"));
    let (ok, _, _) = run_zfs(&["wait", "-t", "bogus", &img_s, "tank/data"]);
    assert!(!ok);

    // redact
    let (ok, _, err) = run_zfs(&[
        "redact",
        &img_s,
        "tank/data@s1",
        "tank/data#r1",
        "tank/data@s1",
    ]);
    assert!(!ok);
    assert!(err.contains("Track 18M"));

    // program
    let (ok, _, err) = run_zfs(&["program", "-t", "0", &img_s, &script_s]);
    assert!(!ok);
    assert!(err.contains("instruction limit"));
    let (ok, _, err) = run_zfs(&["program", "-m", "0", &img_s, &script_s]);
    assert!(!ok);
    assert!(err.contains("memory limit"));
    let (ok, _, err) = run_zfs(&["program", "-n", "-t", "10000", &img_s, &script_s]);
    assert!(!ok);
    assert!(err.contains("libkernel-zcp"));
}

#[test]
fn upgrade_verbose_matches_host_openzfs_when_available() {
    let Ok(host) = Command::new("zfs").args(["upgrade", "-v"]).output() else {
        return;
    };
    if !host.status.success() {
        return;
    }
    let host_out = String::from_utf8_lossy(&host.stdout);
    let (ok, our_out, err) = run_zfs(&["upgrade", "-v"]);
    assert!(ok, "moss-zfs upgrade -v failed: {err}");
    for ver_num in 1..=5 {
        let marker = format!(" {ver_num}   ");
        let host_line = host_out
            .lines()
            .find(|l| l.starts_with(&marker))
            .expect("host zfs upgrade -v has version row");
        assert!(
            our_out.lines().any(|l| l == host_line),
            "version {ver_num} row mismatch: expected `{host_line}` in `{our_out}`"
        );
    }
}
