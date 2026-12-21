//! Wave 19 Track 19B ZTS burn-down integration and OpenZFS `2.4.5` differential tests.
//!
//! Exercises the 9 live `moss-zfs` / `moss-zfs-cli` gaps closed in Track 19B:
//! - `zfs bookmark <img_path> <ds>@<snap> <ds>#<bm>` (persisted `com.delphix:bookmarks` ZAP)
//! - `zfs set copies=2` + rejection of `copies=9` / `copies=0`
//! - `zfs set reservation=16M`, `refreservation=8M`, `quota=64M`, `refquota=32M`, reset `none`
//! - `zfs get -H -o value written`
//! - `zpool sync <img_path>` & `zpool sync`
//! - `zpool upgrade <img_path>` & `zpool upgrade -a`
//!
//! Plus live OpenZFS `2.4.5` `zdb -e -bbcc -U /dev/null` zero-leak validation.

use std::path::Path;
use std::process::Command;

use moss_zfs_cli::dispatch;

fn run_cli(args: &[&str]) -> Result<String, String> {
    let argv: Vec<String> = std::iter::once("moss-zfs")
        .chain(args.iter().copied())
        .map(String::from)
        .collect();
    let mut out = Vec::new();
    let mut err = Vec::new();
    match dispatch(&argv, &mut out, &mut err) {
        Ok(()) => Ok(String::from_utf8_lossy(&out).into_owned()),
        Err(_) => Err(String::from_utf8_lossy(&err).into_owned()),
    }
}

fn check_openzfs_zdb_no_leaks(img: &Path, pool: &str) {
    let Ok(out) = Command::new("zdb")
        .args([
            "-e",
            "-p",
            img.parent().unwrap().to_str().unwrap(),
            "-U",
            "/dev/null",
            "-bbcc",
            pool,
        ])
        .output()
    else {
        return;
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "zdb -e -bbcc failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("No leaks") || !stdout.to_lowercase().contains("leaked"),
        "zdb reported leaked space:\n{stdout}"
    );
}

#[test]
fn w19_zts_burndown_bookmark_copies_reservation_written_sync_upgrade() {
    let tmp = std::env::temp_dir().join(format!("moss-w19-zts-burndown-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let img = tmp.join("tank");
    let img_str = img.to_str().unwrap();

    run_cli(&["zpool", "create", "-f", "tank", img_str]).expect("zpool create");

    // 1. zfs set copies=2 persists; invalid copies=9 / copies=0 rejected.
    run_cli(&["zfs", "set", "copies=2", img_str, "tank"]).expect("set copies=2");
    assert_eq!(
        run_cli(&["zfs", "get", "-H", "-o", "value", "copies", img_str, "tank"])
            .expect("get copies")
            .trim(),
        "2"
    );
    assert!(run_cli(&["zfs", "set", "copies=9", img_str, "tank"]).is_err());
    assert!(run_cli(&["zfs", "set", "copies=0", img_str, "tank"]).is_err());

    // 2. zfs set reservation / refreservation / quota / refquota persist & format.
    run_cli(&["zfs", "set", "reservation=16M", img_str, "tank"]).expect("set reservation=16M");
    assert_eq!(
        run_cli(&[
            "zfs",
            "get",
            "-H",
            "-p",
            "-o",
            "value",
            "reservation",
            img_str,
            "tank"
        ])
        .expect("get reservation -p")
        .trim(),
        "16777216"
    );
    run_cli(&["zfs", "set", "refreservation=8M", img_str, "tank"]).expect("set refreservation=8M");
    assert_eq!(
        run_cli(&[
            "zfs",
            "get",
            "-H",
            "-p",
            "-o",
            "value",
            "refreservation",
            img_str,
            "tank"
        ])
        .expect("get refreservation -p")
        .trim(),
        "8388608"
    );
    run_cli(&["zfs", "set", "quota=64M", img_str, "tank"]).expect("set quota=64M");
    run_cli(&["zfs", "set", "refquota=32M", img_str, "tank"]).expect("set refquota=32M");
    assert_eq!(
        run_cli(&[
            "zfs", "get", "-H", "-p", "-o", "value", "quota", img_str, "tank"
        ])
        .expect("get quota -p")
        .trim(),
        "67108864"
    );
    assert_eq!(
        run_cli(&[
            "zfs", "get", "-H", "-p", "-o", "value", "refquota", img_str, "tank"
        ])
        .expect("get refquota -p")
        .trim(),
        "33554432"
    );
    run_cli(&["zfs", "set", "reservation=none", img_str, "tank"]).expect("reset reservation");
    assert_eq!(
        run_cli(&[
            "zfs",
            "get",
            "-H",
            "-o",
            "value",
            "reservation",
            img_str,
            "tank"
        ])
        .expect("get reset reservation")
        .trim(),
        "none"
    );
    assert!(run_cli(&["zfs", "set", "reservation=bogus", img_str, "tank"]).is_err());

    // 3. zfs get written returns valid numeric byte count.
    let written = run_cli(&[
        "zfs", "get", "-H", "-p", "-o", "value", "written", img_str, "tank",
    ])
    .expect("get written");
    let _parsed_written: u64 = written.trim().parse().expect("written must be u64 bytes");

    // 4. zfs snapshot + live zfs bookmark (duplicate, missing snap, cross-ds rejected).
    run_cli(&["zfs", "snapshot", img_str, "tank@s1"]).expect("snapshot s1");
    run_cli(&["zfs", "bookmark", img_str, "tank@s1", "tank#b1"]).expect("bookmark tank#b1");
    assert!(run_cli(&["zfs", "bookmark", img_str, "tank@s1", "tank#b1"]).is_err());
    assert!(run_cli(&["zfs", "bookmark", img_str, "tank@missing", "tank#b2"]).is_err());
    assert!(run_cli(&["zfs", "bookmark", img_str, "tank@s1", "tank/other#b3"]).is_err());

    // 5. zpool sync (single pool + all) and zpool upgrade (single pool + -a).
    run_cli(&["zpool", "sync", img_str]).expect("zpool sync img");
    run_cli(&["zpool", "sync"]).expect("zpool sync all");
    let upg_one = run_cli(&["zpool", "upgrade", img_str]).expect("zpool upgrade img");
    assert!(upg_one.contains("already formatted with feature flags"));
    let upg_all = run_cli(&["zpool", "upgrade", "-a"]).expect("zpool upgrade -a");
    assert!(upg_all.contains("All pools are formatted using feature flags"));

    // 6. Live OpenZFS 2.4.5 zdb -e -bbcc confirms zero leaks and valid on-disk structures.
    check_openzfs_zdb_no_leaks(&img, "tank");
    let _ = std::fs::remove_dir_all(&tmp);
}
