#![forbid(unsafe_code)]

//! Comprehensive OpenZFS `2.4.5` `zpool` CLI parity tests (Wave 18 Track 18C).

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};

use moss_zfs_cli::dispatch;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "moss-zpool-parity-{tag}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn run_zpool(args: &[&str]) -> Result<(String, String), (ExitCode, String, String)> {
    let argv: Vec<String> = std::iter::once("zpool")
        .chain(args.iter().copied())
        .map(String::from)
        .collect();
    let mut out = Vec::new();
    let mut err = Vec::new();
    match dispatch(&argv, &mut out, &mut err) {
        Ok(()) => Ok((
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&err).into_owned(),
        )),
        Err(code) => Err((
            code,
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&err).into_owned(),
        )),
    }
}

#[test]
fn zpool_help_lists_all_wave18_subcommands() {
    let (out, err) = run_zpool(&["--help"]).expect("zpool --help");
    assert!(err.is_empty());
    for sub in [
        "create",
        "destroy",
        "add",
        "remove",
        "attach",
        "detach",
        "replace",
        "split",
        "clear",
        "online",
        "offline",
        "reopen",
        "reguid",
        "checkpoint",
        "initialize",
        "wait",
        "list",
        "status",
        "import",
        "export",
        "iostat",
        "events",
        "sync",
        "upgrade",
        "trim",
        "scrub",
        "get",
        "set",
        "history",
        "labelclear",
    ] {
        assert!(out.contains(sub), "missing `{sub}` in zpool --help:\n{out}");
    }
}

#[test]
fn zpool_create_dry_run_and_all_subcommands_against_real_pool_image() {
    let dir = temp_dir("real-pool");
    let img = dir.join("tank.img");
    let img2 = dir.join("disk2.img");
    fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&img)
        .unwrap()
        .set_len(64 * 1024 * 1024)
        .unwrap();
    let img_s = img.to_str().unwrap();
    let img2_s = img2.to_str().unwrap();

    // `create -n` dry-run must not write labels; invalid ashift rejected.
    let (dry, _) = run_zpool(&["create", "-n", "tank", "mirror", img_s, img2_s]).unwrap();
    assert!(dry.contains("would create 'tank'"), "{dry}");
    assert!(dry.contains("mirror-0"), "{dry}");
    assert!(run_zpool(&["create", "-n", "-o", "ashift=3", "tank", img_s]).is_err());
    // Non-dry-run `mirror` creation must fail closed rather than formatting nparity=0.
    let (_, _, mirror_err) =
        run_zpool(&["create", "-f", "tank", "mirror", img_s, img2_s]).unwrap_err();
    assert!(
        mirror_err.contains("mirror vdev formatting is not yet implemented"),
        "{mirror_err}"
    );

    // Real pool creation on sparse 64 MiB image.
    let (created, _) = run_zpool(&["create", "-f", "tank", img_s]).unwrap();
    assert!(created.contains("created pool `tank`"), "{created}");

    // `status -j` emits structured JSON.
    let (st_json, _) = run_zpool(&["status", "-j", img_s]).unwrap();
    assert!(
        st_json.contains("\"command\":\"zpool status\""),
        "{st_json}"
    );
    assert!(st_json.contains("\"tank\""), "{st_json}");
    assert!(st_json.contains("\"ONLINE\""), "{st_json}");

    // `iostat -h` must not collide with clap's `-h` help flag.
    let (io_h, _) = run_zpool(&["iostat", "-h", "-H", "-p", img_s]).unwrap();
    assert!(io_h.starts_with("tank\t"), "{io_h}");

    // `reopen`, `clear`, `sync`, `wait`, `events`, `upgrade`, `export`, `trim`, `import` flags.
    let (reopen, _) = run_zpool(&["reopen", "-n", img_s]).unwrap();
    assert!(reopen.contains("reopened tank"), "{reopen}");

    let (_, _, clear_err) = run_zpool(&["clear", img_s]).unwrap_err();
    assert!(
        clear_err.contains("requires kernel /dev/zfs"),
        "{clear_err}"
    );
    assert!(run_zpool(&["clear", "-n", img_s]).is_err());
    assert!(run_zpool(&["clear", "--power", "-F", img_s]).is_err());

    let (_, _, sync_err) = run_zpool(&["sync", img_s]).unwrap_err();
    assert!(sync_err.contains("requires kernel /dev/zfs"), "{sync_err}");
    let (_, _, sync_empty_err) = run_zpool(&["sync"]).unwrap_err();
    assert!(
        sync_empty_err.contains("requires kernel /dev/zfs"),
        "{sync_empty_err}"
    );

    let (waited, _) = run_zpool(&["wait", "-t", "scrub,trim", img_s, "1"]).unwrap();
    assert!(
        waited.contains("no active background operations"),
        "{waited}"
    );
    assert!(run_zpool(&["wait", "-t", "bogus", img_s]).is_err());
    assert!(run_zpool(&["wait", img_s, "0"]).is_err());

    let (ev_hdr, _) = run_zpool(&["events"]).unwrap();
    assert!(ev_hdr.contains("CLASS"), "{ev_hdr}");
    let (ev_h, _) = run_zpool(&["events", "-H"]).unwrap();
    assert!(ev_h.is_empty(), "{ev_h}");
    assert!(run_zpool(&["events", "-c", "-v"]).is_err());
    assert!(run_zpool(&["events", "-c"]).is_err());

    let (up_v, _) = run_zpool(&["upgrade", "-v"]).unwrap();
    assert!(up_v.contains("lz4_compress"), "{up_v}");
    let (_, _, up_pool_err) = run_zpool(&["upgrade", img_s]).unwrap_err();
    assert!(
        up_pool_err.contains("requires kernel /dev/zfs"),
        "{up_pool_err}"
    );
    assert!(run_zpool(&["upgrade", "-V", "99", img_s]).is_err());
    let (_, _, up_all_err) = run_zpool(&["upgrade", "-V", "5000", "-a"]).unwrap_err();
    assert!(
        up_all_err.contains("requires kernel /dev/zfs"),
        "{up_all_err}"
    );
    assert!(run_zpool(&["upgrade", "-a", img_s]).is_err());

    let (_, _, exp_all_err) = run_zpool(&["export", "-a"]).unwrap_err();
    assert!(
        exp_all_err.contains("requires kernel /dev/zfs"),
        "{exp_all_err}"
    );
    assert!(run_zpool(&["export", "-a", img_s]).is_err());
    let (exp_one, _) = run_zpool(&["export", "-f", img_s]).unwrap();
    assert!(exp_one.contains("exported tank (force=true)"), "{exp_one}");

    let (_, _, trim_all_err) = run_zpool(&["trim", "-a"]).unwrap_err();
    assert!(
        trim_all_err.contains("requires kernel /dev/zfs"),
        "{trim_all_err}"
    );
    assert!(run_zpool(&["trim", "-a", img_s]).is_err());

    assert!(run_zpool(&["import", "-d", "/tmp", "-c", "/tmp/cache"]).is_err());
    assert!(run_zpool(&["import", "-n", img_s]).is_err());

    // Dry-run previews for topology mutations.
    let (add_n, _) = run_zpool(&["add", "-n", img_s, img2_s]).unwrap();
    assert!(add_n.contains("would update 'tank'"), "{add_n}");
    let (rm_n, _) = run_zpool(&["remove", "-n", img_s, img2_s]).unwrap();
    assert!(rm_n.contains("would remove from 'tank'"), "{rm_n}");
    assert!(run_zpool(&["remove", "-s", "-w", img_s, img2_s]).is_err());
    let (sp_n, _) = run_zpool(&["split", "-n", img_s, "tank2"]).unwrap();
    assert!(sp_n.contains("would split 'tank' into 'tank2'"), "{sp_n}");

    // Honest fail-closed live mutations requiring kernel /dev/zfs.
    for cmd in [
        vec!["destroy", "-f", img_s],
        vec!["add", img_s, img2_s],
        vec!["remove", img_s, img2_s],
        vec!["attach", img_s, img_s, img2_s],
        vec!["detach", img_s, img2_s],
        vec!["replace", img_s, img_s, img2_s],
        vec!["split", img_s, "tank2"],
        vec!["online", "-e", img_s, img_s],
        vec!["offline", "-t", img_s, img_s],
        vec!["offline", "--power", "-f", img_s, img_s],
        vec!["reguid", img_s],
        vec!["reguid", "-g", "0", img_s],
        vec!["reguid", "-g", "0xdeadbeef", img_s],
        vec!["checkpoint"],
        vec!["checkpoint", img_s],
        vec!["checkpoint", "-w", img_s],
        vec!["initialize", img_s],
        vec!["initialize", "-c", "-s", img_s],
        vec!["initialize", "-a"],
    ] {
        let res = run_zpool(&cmd);
        assert!(res.is_err(), "expected fail-closed error for {cmd:?}");
    }

    // `labelclear` still refuses valid labels without `-f` and succeeds with `-f`.
    assert!(run_zpool(&["labelclear", img_s]).is_err());
    let (cleared_lbl, _) = run_zpool(&["labelclear", "-f", img_s]).unwrap();
    assert!(
        cleared_lbl.contains("cleared 4 vdev label(s)"),
        "{cleared_lbl}"
    );

    let _ = fs::remove_dir_all(&dir);
}
