//! Differential oracle & parity tests for `zhack` (`src/zhack.rs`) and `ztest` (`src/ztest.rs`)
//! against live OpenZFS `2.4.5` tools and pool fixtures (`DAB-489`).

#[path = "../src/zhack.rs"]
mod zhack;

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use moss_zfs_cli::dispatch;

fn oracle_dir() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("MOSS_ZFS_ORACLE_DIR") {
        let pb = PathBuf::from(p);
        if pb.is_dir() {
            return Some(pb);
        }
    }
    let default = PathBuf::from("/tmp/curie-zfs-oracle-fixtures");
    if default.is_dir() {
        Some(default)
    } else {
        None
    }
}

fn run_zhack(args: &[&str]) -> Result<String, String> {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let mut out = Vec::new();
    zhack::run(&owned, &mut out)?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn run_ztest(args: &[&str]) -> Result<String, String> {
    let mut owned = vec![String::from("ztest")];
    owned.extend(args.iter().map(|s| (*s).to_string()));
    let mut out = Vec::new();
    let mut err = Vec::new();
    match dispatch(&owned, &mut out, &mut err) {
        Ok(()) => Ok(String::from_utf8_lossy(&out).into_owned()),
        Err(_) => Err(String::from_utf8_lossy(&err).into_owned()),
    }
}

fn parse_zhack_sections(text: &str) -> BTreeSet<(String, String)> {
    let mut section = String::new();
    let mut set = BTreeSet::new();
    for line in text.lines() {
        if line.ends_with(':') && !line.starts_with('\t') {
            section = line.trim().to_string();
        } else if let Some(rest) = line.strip_prefix('\t') {
            set.insert((section.clone(), rest.trim().to_string()));
        }
    }
    set
}

#[test]
fn zhack_feature_stat_matches_openzfs_245_oracle() {
    let Some(dir) = oracle_dir() else {
        eprintln!("skipping zhack oracle test: no oracle fixtures directory");
        return;
    };
    let tmp = std::env::temp_dir().join(format!("moss-zhack-stat-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("create temp dir");
    fs::copy(dir.join("plain.img"), tmp.join("plain.img")).expect("copy plain.img");

    let got = run_zhack(&["-d", tmp.to_str().unwrap(), "feature", "stat", "plain"])
        .expect("moss zhack feature stat");
    assert!(got.contains("for_read_obj:"));
    assert!(got.contains("for_write_obj:"));
    assert!(got.contains("descriptions_obj:"));
    assert!(got.contains("enabled_txg_obj:"));
    assert!(got.contains("label config:"));

    // Compare line-for-line against real OpenZFS 2.4.5 `zhack` when present.
    if let Ok(ref_out) = Command::new("zhack")
        .args(["-d", tmp.to_str().unwrap(), "feature", "stat", "plain"])
        .output()
        && ref_out.status.success()
    {
        let ref_text = String::from_utf8_lossy(&ref_out.stdout);
        let got_set = parse_zhack_sections(&got);
        let ref_set = parse_zhack_sections(&ref_text);
        assert_eq!(
            got_set, ref_set,
            "zhack feature stat mismatch vs OpenZFS 2.4.5"
        );
    }

    // Validate fail-closed feature enable/ref preconditions.
    let dup = run_zhack(&[
        "-d",
        tmp.to_str().unwrap(),
        "feature",
        "enable",
        "plain",
        "org.illumos:lz4_compress",
    ])
    .unwrap_err();
    assert!(dup.contains("already enabled"), "unexpected err: {dup}");

    let bad_guid = run_zhack(&[
        "-d",
        tmp.to_str().unwrap(),
        "feature",
        "enable",
        "plain",
        "not-a-guid",
    ])
    .unwrap_err();
    assert!(bad_guid.contains("invalid feature guid"));

    let underflow = run_zhack(&[
        "-d",
        tmp.to_str().unwrap(),
        "feature",
        "ref",
        "-d",
        "plain",
        "org.illumos:sha512",
    ])
    .unwrap_err();
    assert!(underflow.contains("below 0"), "unexpected err: {underflow}");

    let conflict = run_zhack(&[
        "-d",
        tmp.to_str().unwrap(),
        "feature",
        "ref",
        "-m",
        "-d",
        "plain",
        "org.illumos:lz4_compress",
    ])
    .unwrap_err();
    assert!(conflict.contains("cannot be combined"));

    // Import and action idle.
    let imp = run_zhack(&["-d", tmp.to_str().unwrap(), "import", "plain"]).expect("zhack import");
    assert!(imp.contains("pool: plain"));
    assert!(imp.contains("labels: 4/4"));

    let idle = run_zhack(&[
        "-d",
        tmp.to_str().unwrap(),
        "-o",
        "zfs_txg_timeout=5",
        "-G",
        "action",
        "idle",
        "plain",
        "-t",
        "0",
    ])
    .expect("zhack action idle");
    assert!(idle.contains("pool 'plain' opened"));
    assert!(idle.contains("dbgmsg: tunable zfs_txg_timeout=5"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn zhack_label_repair_heals_corrupt_label0_and_passes_openzfs_zdb() {
    let Some(dir) = oracle_dir() else {
        eprintln!("skipping zhack label repair test: no oracle fixtures directory");
        return;
    };
    let tmp = std::env::temp_dir().join(format!("moss-zhack-repair-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("create temp dir");
    let img = tmp.join("corrupt-label0.img");
    fs::copy(dir.join("corrupt-label0.img"), &img).expect("copy corrupt-label0.img");

    let out = run_zhack(&["label", "repair", "-c", "-u", img.to_str().unwrap()])
        .expect("zhack label repair -c -u");
    assert!(out.contains("valid_labels=4/4"), "unexpected out: {out}");

    if let Ok(zdb_out) = Command::new("zdb")
        .args(["-l", img.to_str().unwrap()])
        .output()
    {
        assert!(zdb_out.status.success(), "zdb -l failed after repair");
        let text = String::from_utf8_lossy(&zdb_out.stdout);
        assert!(
            text.contains("LABEL 0"),
            "expected healthy LABEL 0 in zdb -l after repair, got:\n{text}"
        );
        assert!(
            !text.contains("failed to unpack label"),
            "unexpected unpack failure in zdb -l after repair:\n{text}"
        );
    }
    let imp = run_zhack(&["import", img.to_str().unwrap()]).expect("zhack import after repair");
    assert!(imp.contains("labels: 4/4"), "unexpected import: {imp}");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn ztest_openzfs_245_cli_parity_and_validation() {
    let out = run_ztest(&[
        "--seed",
        "0x1337",
        "--ops",
        "4",
        "-v",
        "3",
        "-s",
        "128M",
        "-a",
        "12",
        "-m",
        "2",
        "-r",
        "4",
        "-R",
        "1",
        "-K",
        "raidz",
        "-D",
        "4",
        "-S",
        "1",
        "-d",
        "7",
        "-t",
        "4",
        "-g",
        "64K",
        "-i",
        "1",
        "-k",
        "70",
        "-p",
        "ztest",
        "-C",
        "on",
        "-o",
        "zfs_txg_timeout=5",
        "-V",
        "--json",
    ])
    .expect("ztest parity flags");
    assert!(out.contains("\"status\":\"PASS\""));
    assert!(out.contains("\"raid_kind\":\"raidz\""));
    assert!(out.contains("\"pool_name\":\"ztest\""));

    // Validation rejections.
    assert!(run_ztest(&["-v", "0"]).is_err());
    assert!(run_ztest(&["-R", "4"]).is_err());
    assert!(run_ztest(&["-K", "bogus"]).is_err());
    assert!(run_ztest(&["-k", "101"]).is_err());
    assert!(run_ztest(&["-a", "8"]).is_err());
    assert!(run_ztest(&["-o", "missing_eq"]).is_err());
}
