//! Unit and OpenZFS 2.4.5 differential integration tests for `moss-zfs-cli`.

use std::path::PathBuf;

use moss_zfs_cli::key::SecretKeyMaterial;
use moss_zfs_cli::{dispatch, format_bytes};

use moss_zfs as zfs_root;
#[path = "../../moss-zfs/tests/common/mod.rs"]
mod common;

#[test]
fn zpool_get_bootfs_resolves_nested_head_or_fails_closed() {
    let img = std::env::temp_dir().join(format!("moss-bootfs-{}.img", std::process::id()));
    let get = |bytes: Vec<u8>| {
        std::fs::write(&img, bytes).unwrap();
        let result = run_cli(&[
            "zpool",
            "get",
            "-H",
            "-o",
            "value",
            "bootfs",
            img.to_str().unwrap(),
        ]);
        std::fs::remove_file(&img).unwrap();
        result
    };
    assert_eq!(
        get(common::build_boot_pool(18)).unwrap(),
        "testpool/ROOT/curie\n"
    );
    assert_eq!(get(common::build_boot_pool(3)).unwrap(), "testpool\n");
    assert_eq!(get(common::build_minimal_synthetic_pool()).unwrap(), "-\n");
    assert_eq!(get(common::build_boot_pool(0)).unwrap(), "-\n");
    assert!(get(common::build_boot_pool(17)).is_err());
}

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

fn run_cli(args: &[&str]) -> Result<String, String> {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let mut out = Vec::new();
    let mut err = Vec::new();
    match dispatch(&owned, &mut out, &mut err) {
        Ok(()) => Ok(String::from_utf8_lossy(&out).into_owned()),
        Err(_) => Err(String::from_utf8_lossy(&err).into_owned()),
    }
}

#[test]
fn format_bytes_units_and_parseable() {
    assert_eq!(format_bytes(512, true), "512");
    assert_eq!(format_bytes(512, false), "512B");
    assert_eq!(format_bytes(64 * 1024 * 1024, false), "64.0M");
}

#[test]
fn secret_key_material_parses_passphrase_and_hex_and_zeroizes_on_drop() {
    let pw = SecretKeyMaterial::from_passphrase("test-passphrase");
    assert!(matches!(
        pw.as_dataset_key(),
        moss_zfs::DatasetKey::Passphrase(b"test-passphrase")
    ));
    drop(pw);

    let mut tmp = std::env::temp_dir();
    tmp.push(format!("moss-zfs-cli-hex-key-{}.txt", std::process::id()));
    let hex_key = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n";
    std::fs::write(&tmp, hex_key).unwrap();
    let mat = SecretKeyMaterial::from_raw_key_file(&tmp).unwrap();
    let _ = std::fs::remove_file(&tmp);
    assert!(matches!(
        mat.as_dataset_key(),
        moss_zfs::DatasetKey::Raw(b) if b.len() == 32
    ));
    assert!(SecretKeyMaterial::from_flags(Some("a"), Some("b")).is_err());
}

#[test]
fn readonly_pool_inspection_works_on_0444_image() {
    use std::os::unix::fs::PermissionsExt;
    let Some(dir) = oracle_dir() else {
        eprintln!("skipping 0444 read-only test: no oracle fixtures directory");
        return;
    };
    let ro_path = std::env::temp_dir().join(format!("moss-zfs-cli-ro-{}.img", std::process::id()));
    std::fs::copy(dir.join("plain.img"), &ro_path).unwrap();
    let mut perms = std::fs::metadata(&ro_path).unwrap().permissions();
    perms.set_mode(0o444);
    std::fs::set_permissions(&ro_path, perms).unwrap();

    let ro_str = ro_path.to_str().unwrap();
    let zdb_out = run_cli(&["zdb", "-bbcc", ro_str]).unwrap();
    assert!(zdb_out.contains("checksum_errors=0 valid_labels=4/4"));
    let scrub_out = run_cli(&["zpool", "scrub", "-w", ro_str]).unwrap();
    assert!(scrub_out.contains("checksum_errors=0"));
    let used = run_cli(&[
        "zfs", "list", "-r", "-S", "used", "-t", "all", "-H", "-p", "-o", "used", ro_str,
    ])
    .unwrap();
    let bytes: Vec<u64> = used.lines().map(|n| n.parse().unwrap()).collect();
    assert!(
        bytes.len() >= 3 && bytes.first() > bytes.last(),
        "{bytes:?}"
    );
    assert!(bytes.windows(2).all(|p| p[0] >= p[1]), "{bytes:?}");

    let mut perms_w = std::fs::metadata(&ro_path).unwrap().permissions();
    perms_w.set_mode(0o644);
    let _ = std::fs::set_permissions(&ro_path, perms_w);
    let _ = std::fs::remove_file(&ro_path);
}

#[test]
fn multicall_dispatch_and_ztest_seed_pass() {
    let out_sub = run_cli(&["moss-zfs", "ztest", "--seed", "0x1234", "--ops", "8"]).unwrap();
    assert!(out_sub.contains("ztest PASS: seed=0x1234 ops=8"));

    let out_argv0 = run_cli(&["ztest", "--seed", "42", "--ops", "6"]).unwrap();
    assert!(out_argv0.contains("ztest PASS: seed=0x2a ops=6"));
}

#[test]
fn differential_openzfs_oracle_plain_and_encrypted_pools() {
    let Some(dir) = oracle_dir() else {
        eprintln!("skipping OpenZFS differential test: no oracle fixtures directory");
        return;
    };

    let plain_img = dir.join("plain.img");
    let plain_str = plain_img.to_str().unwrap();

    // 1. zdb -l vs OpenZFS zdb-l-plain.txt
    let zdb_l_ref = std::fs::read_to_string(dir.join("zdb-l-plain.txt")).unwrap();
    let zdb_l_out = run_cli(&["zdb", "-l", plain_str]).unwrap();
    for label_idx in 0..4 {
        assert!(
            zdb_l_out.contains(&format!("LABEL {label_idx}")),
            "missing LABEL {label_idx}"
        );
    }
    assert!(zdb_l_out.contains("name: 'plain'"));
    assert!(zdb_l_ref.contains("name: 'plain'"));
    for needle in ["pool_guid:", "top_guid:", "vdev_tree:", "ashift: 12"] {
        assert!(zdb_l_out.contains(needle), "missing `{needle}` in zdb -l");
    }

    // 2. zdb -u, -dd, -bbcc
    let zdb_u = run_cli(&["zdb", "-u", plain_str]).unwrap();
    assert!(zdb_u.contains("magic = 0000000000bab10c"));
    let zdb_dd = run_cli(&["zdb", "-dd", plain_str]).unwrap();
    assert!(zdb_dd.contains("Dataset plain:"));
    assert!(zdb_dd.contains("Dataset plain/nested:"));
    assert!(zdb_dd.contains("Dataset plain/clone1:"));
    let zdb_bbcc = run_cli(&["zdb", "-bbcc", plain_str]).unwrap();
    assert!(zdb_bbcc.contains("checksum_errors=0 valid_labels=4/4"));

    // 3. zpool list -H -p & zpool status vs zpool-status-plain.txt
    let zpool_list = run_cli(&["zpool", "list", "-H", "-p", plain_str]).unwrap();
    let cols: Vec<&str> = zpool_list.trim().split('\t').collect();
    assert_eq!(cols.len(), 5);
    assert_eq!(cols[0], "plain");
    assert_eq!(cols[4], "ONLINE");
    assert!(cols[1].parse::<u64>().unwrap() > 0);

    let zpool_status = run_cli(&["zpool", "status", plain_str]).unwrap();
    let zpool_ref = std::fs::read_to_string(dir.join("zpool-status-plain.txt")).unwrap();
    assert!(zpool_status.contains("pool: plain"));
    assert!(zpool_ref.contains("pool: plain"));
    assert!(zpool_status.contains("state: ONLINE"));
    assert!(zpool_status.contains("errors: No known data errors"));

    // 4. zfs list -H -p -r -t filesystem,snapshot
    let zfs_list = run_cli(&[
        "zfs",
        "list",
        "-H",
        "-p",
        "-r",
        "-t",
        "filesystem,snapshot",
        plain_str,
    ])
    .unwrap();
    assert!(zfs_list.contains("plain\t"));
    assert!(zfs_list.contains("plain/nested\t"));
    assert!(zfs_list.contains("plain/clone1\t"));

    // 5. Encrypted pools: encraw.img + encpass.img
    let encraw_img = dir.join("encraw.img");
    let raw_key = dir.join("encrypted-raw.key");
    if encraw_img.is_file() && raw_key.is_file() {
        let zdb_enc = run_cli(&[
            "zdb",
            "-bbcc",
            "--key",
            raw_key.to_str().unwrap(),
            encraw_img.to_str().unwrap(),
        ])
        .unwrap();
        assert!(zdb_enc.contains("checksum_errors=0 valid_labels=4/4"));
        let ls_out = run_cli(&[
            "zfs",
            "ls",
            "--key",
            raw_key.to_str().unwrap(),
            encraw_img.to_str().unwrap(),
            "encraw",
        ])
        .unwrap();
        assert!(ls_out.contains("secret.txt"));
        let cat_out = run_cli(&[
            "zfs",
            "cat",
            "--key",
            raw_key.to_str().unwrap(),
            encraw_img.to_str().unwrap(),
            "encraw",
            "secret.txt",
        ])
        .unwrap();
        assert_eq!(cat_out.len(), 24);
    }

    let encpass_img = dir.join("encpass.img");
    let pw_file = dir.join("encrypted-passphrase.txt");
    if encpass_img.is_file() && pw_file.is_file() {
        let pw = std::fs::read_to_string(&pw_file).unwrap();
        let pw = pw.trim_end_matches(&['\r', '\n'][..]);
        let zdb_enc = run_cli(&[
            "zdb",
            "-bbcc",
            "--passphrase",
            pw,
            encpass_img.to_str().unwrap(),
        ])
        .unwrap();
        assert!(zdb_enc.contains("checksum_errors=0 valid_labels=4/4"));
    }

    // 6. ztest --seed with in-memory CoW TXG + snapshot + clone + L0 bit-flip self-healing
    let ztest_pool = run_cli(&[
        "ztest",
        "--seed",
        "0x9e3779b9",
        "--ops",
        "6",
        "--chaos-flips",
        "4",
        "--pool",
        plain_str,
    ])
    .unwrap();
    assert!(ztest_pool.contains("ztest PASS:"));
    assert!(ztest_pool.contains("cow_ops=6"));
    assert!(ztest_pool.contains("healed_labels=1"));

    // 7. zpool scrub --json & zfs get -H -p property completeness
    let scrub_json = run_cli(&["zpool", "scrub", "--json", plain_str]).unwrap();
    assert!(scrub_json.contains("\"pool\":\"plain\""));
    assert!(scrub_json.contains("\"valid_labels\":4"));
    assert!(scrub_json.contains("\"checksum_errors\":0"));
    assert!(scrub_json.contains("\"status\":\"clean\""));

    let zfs_get = run_cli(&["zfs", "get", "-H", "-p", "all", plain_str, "plain"]).unwrap();
    assert!(!zfs_get.contains("NAME\tPROPERTY"));
    assert!(zfs_get.contains("plain\trecordsize\t131072\tdefault"));
    assert!(zfs_get.contains("plain\tencryption\toff\tdefault"));
    assert!(zfs_get.contains("plain\tcompression\toff\tlocal"));
    assert!(zfs_get.contains("plain\tavailable\t"));
    assert!(run_cli(&["zfs", "get", "all", plain_str, "nonexistent_ds"]).is_err());
    assert!(run_cli(&["zfs", "get", "bogus_prop", plain_str, "plain"]).is_err());
    assert!(run_cli(&["zfs", "get", "-o", "bogus_field", "all", plain_str, "plain"]).is_err());

    // 8. zfs snapshot + zfs send --dry-run / -o + zfs recv --dry-run
    let tmp_img =
        std::env::temp_dir().join(format!("moss-zfs-m6b-send-{}.img", std::process::id()));
    let tmp_stream =
        std::env::temp_dir().join(format!("moss-zfs-m6b-send-{}.zfs", std::process::id()));
    std::fs::copy(&plain_img, &tmp_img).unwrap();
    let tmp_img_str = tmp_img.to_str().unwrap();
    let tmp_stream_str = tmp_stream.to_str().unwrap();

    run_cli(&["zfs", "snapshot", tmp_img_str, "plain@m6b"]).unwrap();
    let dry = run_cli(&["zfs", "send", "--dry-run", "-p", tmp_img_str, "plain@m6b"]).unwrap();
    assert!(dry.contains("full\tplain@m6b\t"));
    assert!(dry.contains("total estimated size is "));

    run_cli(&[
        "zfs",
        "send",
        "-o",
        tmp_stream_str,
        tmp_img_str,
        "plain@m6b",
    ])
    .unwrap();
    let recv_out = run_cli(&["zfs", "recv", "--dry-run", tmp_stream_str]).unwrap();
    assert!(recv_out.contains("recv dry-run:"));
    assert!(recv_out.contains("toname=plain@m6b"));

    if encpass_img.is_file() {
        assert!(
            run_cli(&[
                "zfs",
                "send",
                "--dry-run",
                encpass_img.to_str().unwrap(),
                "encpass@s1"
            ])
            .is_err()
        );
    }

    // 9. zdb -dddd, zpool import -N, zpool status -x, zfs clone, and fail-closed destroy/set
    let status_x = run_cli(&["zpool", "status", "-x", plain_str]).unwrap();
    assert_eq!(status_x.trim(), "all pools are healthy");

    let import_n = run_cli(&["zpool", "import", "-N", plain_str]).unwrap();
    assert!(import_n.contains("nomount=true"));

    run_cli(&["zfs", "clone", tmp_img_str, "plain@m6b", "m6c_clone"]).unwrap();
    let zdb_dddd = run_cli(&["zdb", "-dddd", tmp_img_str]).unwrap();
    assert!(zdb_dddd.contains("Snapshot plain@m6b:"));
    assert!(zdb_dddd.contains("Object "));
    assert!(zdb_dddd.contains("Dataset plain/m6c_clone:"));

    assert!(run_cli(&["zfs", "destroy", tmp_img_str, "plain@m6b"]).is_err());
    run_cli(&["zfs", "set", "quota=1G", tmp_img_str, "plain"]).unwrap();
    assert!(run_cli(&["zfs", "set", "used=1", tmp_img_str, "plain"]).is_err());
    assert!(run_cli(&["zfs", "set", "unsupported_prop=1", tmp_img_str, "plain"]).is_err());

    // 10. ZFS-M6d: zdb -bbcc --json, zpool history, zfs diff, and ztest --raidz --json
    let zdb_json = run_cli(&["zdb", "-bbcc", "--json", tmp_img_str]).unwrap();
    assert!(zdb_json.contains("\"mode\":\"single\""));
    assert!(zdb_json.contains("\"leaked_blocks\":0"));
    assert!(zdb_json.contains("\"status\":\"clean\""));

    let history = run_cli(&["zpool", "history", "-l", tmp_img_str]).unwrap();
    assert!(history.contains("History for 'plain':"));
    assert!(history.contains("zpool create plain"));

    let diff_out = run_cli(&["zfs", "diff", tmp_img_str, "plain@m6b", "plain"]).unwrap();
    assert!(diff_out.is_empty());

    // Mutate a subdirectory file after plain@m6b and verify recursive zfs diff detects `+` and `M`.
    {
        let rw_dev = moss_zfs::FileDeviceMut::open(tmp_img_str).unwrap();
        let mut writer = moss_zfs::ZfsDatasetWriter::open(rw_dev, "plain").unwrap();
        let root_ino = writer.root_ino();
        let dir_ino = writer.create_dir(root_ino, "m6d_sub", 0o755, 0, 0).unwrap();
        let _file_ino = writer
            .create_file(dir_ino, "added.txt", 0o644, 0, 0, b"m6d-diff-payload")
            .unwrap();
        writer.commit_txg().unwrap();
    }
    let diff_mut = run_cli(&["zfs", "diff", tmp_img_str, "plain@m6b", "plain"]).unwrap();
    assert!(diff_mut.contains("+\t/m6d_sub"));
    assert!(diff_mut.contains("+\t/m6d_sub/added.txt"));

    let ztest_json = run_cli(&[
        "ztest", "--seed", "0x5eed", "--ops", "4", "--raidz", "--json",
    ])
    .unwrap();
    assert!(ztest_json.contains("\"status\":\"PASS\""));
    assert!(ztest_json.contains("\"raidz\":true"));
    assert!(ztest_json.contains("\"drr_send_recv_ok\":true"));

    // 11. ZFS-M6e: zpool status -v, zfs holds/hold/release/rollback/rename, and fail-closed zpool labelclear [-f]
    let status_v = run_cli(&["zpool", "status", "-v", plain_str]).unwrap();
    assert!(status_v.contains("errors: No known data errors"));

    let holds_out = run_cli(&["zfs", "holds", tmp_img_str, "plain@m6b"]).unwrap();
    assert!(holds_out.contains("NAME\tTAG\tTIMESTAMP"));
    run_cli(&["zfs", "hold", "keep", tmp_img_str, "plain@m6b"]).unwrap();
    let held_out = run_cli(&["zfs", "holds", "-H", tmp_img_str, "plain@m6b"]).unwrap();
    assert!(held_out.starts_with("plain@m6b\tkeep\t"), "{held_out}");
    assert!(run_cli(&["zfs", "hold", "keep", tmp_img_str, "plain@m6b"]).is_err());
    run_cli(&["zfs", "release", "keep", tmp_img_str, "plain@m6b"]).unwrap();
    assert!(run_cli(&["zfs", "release", "keep", tmp_img_str, "plain@m6b"]).is_err());
    assert!(run_cli(&["zfs", "rollback", tmp_img_str, "plain@m6b"]).is_err());
    run_cli(&[
        "zfs",
        "rename",
        tmp_img_str,
        "plain/m6c_clone",
        "plain/m6e_renamed",
    ])
    .unwrap();
    run_cli(&[
        "zfs",
        "rename",
        tmp_img_str,
        "plain/m6e_renamed",
        "plain/m6c_clone",
    ])
    .unwrap();
    assert!(
        run_cli(&[
            "zfs",
            "rename",
            tmp_img_str,
            "plain/m6c_clone",
            "plain/other/m6e_renamed"
        ])
        .is_err()
    );

    assert!(run_cli(&["zpool", "labelclear", tmp_img_str]).is_err());

    // 12. ZFS-M6f: zpool get -H -p all, zpool set/export, zfs list -H -p -t all, redteam-audit --json
    let zp_get = run_cli(&["zpool", "get", "-H", "-p", "all", plain_str]).unwrap();
    assert!(!zp_get.contains("NAME\tPROPERTY"));
    assert!(zp_get.contains("plain\tsize\t"));
    assert!(zp_get.contains("plain\thealth\tONLINE\t-"));
    assert!(run_cli(&["zpool", "set", "readonly=on", plain_str]).is_err());

    let zp_exp = run_cli(&["zpool", "export", plain_str]).unwrap();
    assert!(zp_exp.contains("exported plain"));

    let zfs_list_all = run_cli(&[
        "zfs",
        "list",
        "-H",
        "-p",
        "-t",
        "filesystem,snapshot,volume",
        "-o",
        "name,used,refer",
        tmp_img_str,
    ])
    .unwrap();
    assert!(zfs_list_all.contains("plain\t"));
    assert!(zfs_list_all.contains("plain@m6b\t"));

    let rt_json = run_cli(&["redteam-audit", "--json"]).unwrap();
    assert!(rt_json.contains("\"status\":\"PASS\""));
    assert!(rt_json.contains("\"checks_passed\":12"));

    // 13. ZFS-M6g: zpool iostat, zpool trim, zfs send -i + live OpenZFS zstream dump -v validation
    let iostat_hp = run_cli(&["zpool", "iostat", "-H", "-p", plain_str]).unwrap();
    assert!(iostat_hp.starts_with("plain\t"));
    assert!(!iostat_hp.contains("capacity"));
    let iostat_hdr = run_cli(&["zpool", "iostat", plain_str]).unwrap();
    assert!(iostat_hdr.contains("capacity"));
    assert!(iostat_hdr.contains("plain"));

    let trim_start = run_cli(&["zpool", "trim", plain_str]).unwrap();
    assert!(trim_start.contains("trim started plain"));
    let trim_cancel = run_cli(&["zpool", "trim", "-c", plain_str]).unwrap();
    assert!(trim_cancel.contains("trim canceled plain"));
    let trim_suspend = run_cli(&["zpool", "trim", "-s", plain_str]).unwrap();
    assert!(trim_suspend.contains("trim suspended plain"));
    assert!(run_cli(&["zpool", "trim", "-c", "-s", plain_str]).is_err());

    run_cli(&["zfs", "snapshot", tmp_img_str, "plain@m6g"]).unwrap();
    let inc_dry = run_cli(&[
        "zfs",
        "send",
        "-n",
        "-v",
        "-i",
        "@m6b",
        tmp_img_str,
        "plain@m6g",
    ])
    .unwrap();
    assert!(inc_dry.contains("incremental\tplain@m6b\tplain@m6g\t"));

    let tmp_inc = std::env::temp_dir().join(format!(
        "moss-zfs-m6g-inc-{}-{:?}.zfs",
        std::process::id(),
        std::thread::current().id()
    ));
    let tmp_inc_str = tmp_inc.to_str().unwrap();
    run_cli(&[
        "zfs",
        "send",
        "-i",
        "@m6b",
        "-o",
        tmp_inc_str,
        tmp_img_str,
        "plain@m6g",
    ])
    .unwrap();
    let inc_bytes = std::fs::read(&tmp_inc).unwrap();
    let inc_sum = moss_zfs_ioctl::drr::validate_drr_stream(&inc_bytes).unwrap();
    assert_eq!(inc_sum.toname, "plain@m6g");
    assert_ne!(inc_sum.fromguid, 0);
    assert_ne!(inc_sum.fromguid, inc_sum.toguid);

    if let Ok(mut child) = std::process::Command::new("zstream")
        .args(["dump", "-v"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
    {
        use std::io::Write as _;
        child.stdin.take().unwrap().write_all(&inc_bytes).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "zstream dump -v failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let zout = String::from_utf8_lossy(&output.stdout);
        assert!(zout.contains("DRR_BEGIN"), "zstream output: {zout}");
        assert!(zout.contains("DRR_END"), "zstream output: {zout}");
    }
    let _ = std::fs::remove_file(&tmp_inc);

    // 14. ZFS-M6h: Cyrene initrd recovery CLI parity (zpool import -a -d, zfs load-key/unload-key, zfs mount -a)
    let import_all_json = run_cli(&[
        "zpool",
        "import",
        "-a",
        "-d",
        dir.to_str().unwrap(),
        "-N",
        "--json",
    ])
    .unwrap();
    assert!(import_all_json.contains("\"name\":\"plain\""));
    assert!(import_all_json.contains("\"state\":\"ONLINE\""));
    assert!(import_all_json.contains("plain.img"));
    assert!(!import_all_json.contains("corrupt-label0.img"));
    assert!(import_all_json.contains("\"nomount\":true"));

    let m5b_dir = std::path::PathBuf::from("/tmp/curie-zfs-oracle-m5b");
    if m5b_dir.is_dir() {
        let import_raidz = run_cli(&[
            "zpool",
            "import",
            "-a",
            "-d",
            m5b_dir.to_str().unwrap(),
            "-N",
            "--json",
        ])
        .unwrap();
        assert!(import_raidz.contains("\"pools\":[{"));
        assert!(import_raidz.contains("\"state\":\"ONLINE\""));
    }

    if encraw_img.is_file() && raw_key.is_file() {
        let loc = format!("file://{}", raw_key.to_str().unwrap());
        let lk_raw = run_cli(&[
            "zfs",
            "load-key",
            "-n",
            "-L",
            &loc,
            encraw_img.to_str().unwrap(),
            "encraw",
        ])
        .unwrap();
        assert!(lk_raw.contains("Key verified (dry-run) for `encraw`"));
    }
    if encpass_img.is_file() && pw_file.is_file() {
        let pw = std::fs::read_to_string(&pw_file).unwrap();
        let pw = pw.trim_end_matches(&['\r', '\n'][..]);
        let lk_pw = run_cli(&[
            "zfs",
            "load-key",
            "-L",
            "prompt",
            "--passphrase",
            pw,
            encpass_img.to_str().unwrap(),
            "encpass",
        ])
        .unwrap();
        assert!(lk_pw.contains("Key loaded for `encpass`"));
        assert!(
            run_cli(&[
                "zfs",
                "load-key",
                "-L",
                "prompt",
                "--passphrase",
                "definitely-wrong-passphrase",
                encpass_img.to_str().unwrap(),
                "encpass",
            ])
            .is_err()
        );
        let uk = run_cli(&[
            "zfs",
            "unload-key",
            encpass_img.to_str().unwrap(),
            "encpass",
        ])
        .unwrap();
        assert!(uk.contains("Key unloaded for `encpass`"));
    }

    let mount_json = run_cli(&["zfs", "mount", "-a", "--dry-run", "--json", plain_str]).unwrap();
    assert!(mount_json.contains("\"dry_run\":true"));
    assert!(mount_json.contains("\"dataset\":\"plain\""));

    // 15. ZFS-M6i: zpool create (single-disk + raidz1), zpool status -D, and live OpenZFS 2.4.5 zdb -bbcc
    let m6i_dir = std::env::temp_dir().join(format!(
        "moss-zfs-m6i-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&m6i_dir);
    std::fs::create_dir_all(&m6i_dir).unwrap();
    let d0 = m6i_dir.join("disk0.img");
    let d0_str = d0.to_str().unwrap();
    let cr_single = run_cli(&[
        "zpool",
        "create",
        "-f",
        "-o",
        "ashift=12",
        "m6ipool",
        d0_str,
    ])
    .unwrap();
    assert!(cr_single.contains("created pool `m6ipool`"));

    let st_dedup = run_cli(&["zpool", "status", "-D", d0_str]).unwrap();
    assert!(st_dedup.contains("dedup: no DDT entries"));
    assert!(st_dedup.contains("errors: No known data errors"));

    let rz0 = m6i_dir.join("rz0.img");
    let rz1 = m6i_dir.join("rz1.img");
    let rz2 = m6i_dir.join("rz2.img");
    let cr_rz = run_cli(&[
        "zpool",
        "create",
        "-f",
        "-o",
        "ashift=12",
        "m6iraidz",
        "raidz1",
        rz0.to_str().unwrap(),
        rz1.to_str().unwrap(),
        rz2.to_str().unwrap(),
    ])
    .unwrap();
    assert!(cr_rz.contains("created pool `m6iraidz`"));
    assert!(cr_rz.contains("nparity=1"));

    let m6i_imp = run_cli(&[
        "zpool",
        "import",
        "-a",
        "-d",
        m6i_dir.to_str().unwrap(),
        "-N",
        "--json",
    ])
    .unwrap();
    assert!(m6i_imp.contains("\"name\":\"m6ipool\""));
    assert!(m6i_imp.contains("\"name\":\"m6iraidz\""));
    assert!(m6i_imp.contains("\"state\":\"ONLINE\""));

    let z2_0 = m6i_dir.join("z2_0.img");
    let z2_1 = m6i_dir.join("z2_1.img");
    let z2_2 = m6i_dir.join("z2_2.img");
    let z2_3 = m6i_dir.join("z2_3.img");
    let cr_z2 = run_cli(&[
        "zpool",
        "create",
        "-f",
        "-o",
        "ashift=12",
        "m6iraidz2",
        "raidz2",
        z2_0.to_str().unwrap(),
        z2_1.to_str().unwrap(),
        z2_2.to_str().unwrap(),
        z2_3.to_str().unwrap(),
    ])
    .unwrap();
    assert!(cr_z2.contains("created pool `m6iraidz2`"));
    assert!(cr_z2.contains("nparity=2"));

    for pool_name in ["m6ipool", "m6iraidz", "m6iraidz2"] {
        if let Ok(zdb_out) = std::process::Command::new("zdb")
            .args(["-e", "-p", m6i_dir.to_str().unwrap(), "-bbcc", pool_name])
            .output()
        {
            let stdout = String::from_utf8_lossy(&zdb_out.stdout);
            let stderr = String::from_utf8_lossy(&zdb_out.stderr);
            assert!(
                zdb_out.status.success(),
                "OpenZFS zdb -e -bbcc {pool_name} failed ({}): stdout={stdout} stderr={stderr}",
                zdb_out.status
            );
            assert!(
                !stderr.contains("ASSERT") && !stdout.contains("checksum error"),
                "OpenZFS zdb -e -bbcc {pool_name} error: stdout={stdout} stderr={stderr}"
            );
            assert!(
                stdout.contains("No leaks (block sum matches space maps exactly)"),
                "OpenZFS zdb leak check failed for {pool_name}: stdout={stdout} stderr={stderr}"
            );
        }
        if let Ok(zdb_d_out) = std::process::Command::new("zdb")
            .args(["-e", "-p", m6i_dir.to_str().unwrap(), "-d", pool_name])
            .output()
        {
            let stdout = String::from_utf8_lossy(&zdb_d_out.stdout);
            let stderr = String::from_utf8_lossy(&zdb_d_out.stderr);
            assert!(
                zdb_d_out.status.success(),
                "OpenZFS zdb -e -d {pool_name} failed ({}): stdout={stdout} stderr={stderr}",
                zdb_d_out.status
            );
        }
    }
    let _ = std::fs::remove_dir_all(&m6i_dir);

    let lc_ok = run_cli(&["zpool", "labelclear", "-f", tmp_img_str]).unwrap();
    assert!(lc_ok.contains("cleared 4 vdev label(s)"));
    assert!(run_cli(&["zdb", "-l", tmp_img_str]).is_err());

    let _ = std::fs::remove_file(&tmp_img);
    let _ = std::fs::remove_file(&tmp_stream);
}

#[test]
fn raidz_zdb_bbcc_json_and_ztest_raidz_oracle() {
    let m5b_dir = std::path::PathBuf::from("/tmp/curie-zfs-oracle-m5b");
    let d0 = m5b_dir.join("raidz1-d0.img");
    let d1 = m5b_dir.join("raidz1-d1.img");
    let d2 = m5b_dir.join("raidz1-d2.img");
    if !d0.is_file() || !d1.is_file() || !d2.is_file() {
        eprintln!("skipping raidz m5b oracle test: /tmp/curie-zfs-oracle-m5b missing");
        return;
    }
    let s0 = d0.to_str().unwrap();
    let s1 = d1.to_str().unwrap();
    let s2 = d2.to_str().unwrap();

    let zdb_raidz = run_cli(&["zdb", "-bbcc", "--json", s0, s1, s2]).unwrap();
    assert!(zdb_raidz.contains("\"mode\":\"raidz\""));
    assert!(zdb_raidz.contains("\"disks\":3"));
    assert!(zdb_raidz.contains("\"valid_labels\":4"));
    assert!(zdb_raidz.contains("\"expected_labels\":4"));
    assert!(zdb_raidz.contains("\"leaked_blocks\":0"));
    assert!(zdb_raidz.contains("\"status\":\"clean\""));

    let ztest_raidz = run_cli(&[
        "ztest",
        "--seed",
        "0x1234",
        "--ops",
        "4",
        "--chaos-flips",
        "4",
        "--raidz",
        "--json",
        s0,
        s1,
        s2,
    ])
    .unwrap();
    assert!(ztest_raidz.contains("\"status\":\"PASS\""));
    assert!(ztest_raidz.contains("\"healed_labels\":1"));

    // Zero disk 0 on a temp copy of m5b_raidz1 and verify zdb -bbcc --json detects RAIDZ,
    // reports unrecoverable_errors=0 (parity-reconstructed) and status=errors with null leaked_blocks.
    let tmp_d0 = std::env::temp_dir().join(format!("moss-zfs-m6d-d0-{}.img", std::process::id()));
    let d0_len = std::fs::metadata(&d0).unwrap().len();
    std::fs::write(&tmp_d0, vec![0u8; d0_len as usize]).unwrap();
    let mut deg_buf = Vec::new();
    let mut deg_err = Vec::new();
    let deg_args: Vec<String> = [
        "moss-zfs",
        "zdb",
        "-bbcc",
        "--json",
        tmp_d0.to_str().unwrap(),
        s1,
        s2,
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    let deg_exit = moss_zfs_cli::dispatch(&deg_args, &mut deg_buf, &mut deg_err);
    let _ = std::fs::remove_file(&tmp_d0);
    assert!(deg_exit.is_err());
    let zdb_deg = String::from_utf8(deg_buf).unwrap();
    assert!(zdb_deg.contains("\"mode\":\"raidz\""));
    assert!(zdb_deg.contains("\"unrecoverable_errors\":0"));
    assert!(zdb_deg.contains("\"status\":\"errors\""));
    assert!(zdb_deg.contains("\"leaked_blocks\":null"));
}

#[test]
fn send_recv_drr_stream_roundtrip_and_fail_closed() {
    let mut enc =
        moss_zfs_ioctl::drr::DrrStreamEncoder::begin("tank/fs@s1", 0xCAFE_BABE, 0, 1_700_000_000)
            .unwrap();
    enc.push_object(7, 19, 131_072, &[]).unwrap();
    enc.push_write(7, 0, b"hello-zfs-m6b").unwrap();
    enc.push_free(7, 131_072, 4096);
    let stream = enc.finish();

    let path = std::env::temp_dir().join(format!("moss-zfs-cli-drr-{}.zfs", std::process::id()));
    let path_str = path.to_str().unwrap();
    std::fs::write(&path, &stream).unwrap();

    let ok = run_cli(&["zfs", "recv", "--dry-run", path_str]).unwrap();
    assert!(ok.contains("recv dry-run:"));
    assert!(ok.contains("toname=tank/fs@s1"));
    assert!(ok.contains("writes=1"));
    assert!(ok.contains("bytes=13"));

    // Truncated stream must fail closed.
    std::fs::write(&path, &stream[..stream.len() - 16]).unwrap();
    assert!(run_cli(&["zfs", "recv", "--dry-run", path_str]).is_err());

    let _ = std::fs::remove_file(&path);
}

#[test]
fn zts_suite_and_bench_simd_and_openzfs_zdb_oracle() {
    let zts_dir = std::env::temp_dir().join(format!("moss-zfs-m6j-zts-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&zts_dir);
    let zts_dir_str = zts_dir.to_str().unwrap();

    let zts_json = run_cli(&["zts-suite", "--keep-dir", zts_dir_str, "--json"]).unwrap();
    assert!(
        zts_json.contains("\"status\":\"PASS\"")
            && zts_json.contains("\"stages_passed\":13,\"stages_total\":13")
            && !zts_json.contains("\"passed\":false"),
        "zts-suite unexpected output: {zts_json}"
    );

    // Live OpenZFS 2.4.5 differential verification on all 4 surviving zts-suite pools.
    for pool_name in ["zts_single", "zts_raidz1", "zts_enc", "zts_enc_pass"] {
        if let Ok(zdb_bbcc) = std::process::Command::new("zdb")
            .args(["-e", "-p", zts_dir_str, "-bbcc", pool_name])
            .output()
        {
            let stdout = String::from_utf8_lossy(&zdb_bbcc.stdout);
            let stderr = String::from_utf8_lossy(&zdb_bbcc.stderr);
            assert!(
                zdb_bbcc.status.success(),
                "OpenZFS zdb -e -bbcc {pool_name} failed ({}): stdout={stdout} stderr={stderr}",
                zdb_bbcc.status
            );
            assert!(
                stdout.contains("No leaks (block sum matches space maps exactly)"),
                "OpenZFS zdb -e -bbcc {pool_name} leak check failed: stdout={stdout} stderr={stderr}"
            );
        }
        if let Ok(zdb_d) = std::process::Command::new("zdb")
            .args(["-e", "-p", zts_dir_str, "-d", pool_name])
            .output()
        {
            let stdout = String::from_utf8_lossy(&zdb_d.stdout);
            let stderr = String::from_utf8_lossy(&zdb_d.stderr);
            assert!(
                zdb_d.status.success(),
                "OpenZFS zdb -e -d {pool_name} failed ({}): stdout={stdout} stderr={stderr}",
                zdb_d.status
            );
        }
    }
    let _ = std::fs::remove_dir_all(&zts_dir);

    let bench_json = run_cli(&["bench-simd", "--bytes", "65536", "--json"]).unwrap();
    assert!(
        bench_json.contains("\"verified\":true")
            && bench_json.contains("\"name\":\"fletcher4_native\"")
            && bench_json.contains("\"name\":\"sha256_zio\"")
            && bench_json.contains("\"name\":\"blake3_zio\"")
            && bench_json.contains("\"name\":\"raidz1_p_erasure\"")
            && bench_json.contains("\"name\":\"raidz2_pq_erasure\"")
            && !bench_json.contains("\"match\":false"),
        "bench-simd unexpected output: {bench_json}"
    );
}

#[test]
fn dev_zfs_frame_and_zfs_diff_f_coverage() {
    for cmd in ["pool_import", "pool_stats", "pool_scrub", "objset_stats"] {
        let enc_json =
            run_cli(&["dev-zfs-frame", "--encode", cmd, "--pool", "tank", "--json"]).unwrap();
        assert!(enc_json.contains("\"roundtrip_ok\":true"), "{enc_json}");
        let hex_start = enc_json.find("\"hex\":\"").unwrap() + 7;
        let hex_end = hex_start + enc_json[hex_start..].find('"').unwrap();
        let hex = &enc_json[hex_start..hex_end];
        let rt_json = run_cli(&["dev-zfs-frame", "--roundtrip", hex, "--json"]).unwrap();
        assert!(rt_json.contains("\"roundtrip_ok\":true"), "{rt_json}");
    }
    assert!(run_cli(&["dev-zfs-frame", "--roundtrip", "deadbeef"]).is_err());

    let diff_img =
        std::env::temp_dir().join(format!("moss-zfs-m6k-diff-{}.img", std::process::id()));
    let diff_img_str = diff_img.to_str().unwrap();
    {
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&diff_img)
            .unwrap();
        f.set_len(128 * 1024 * 1024).unwrap();
    }
    run_cli(&["zpool", "create", "-f", "m6kdiff", diff_img_str]).unwrap();
    let root_ino = {
        let dev = moss_zfs::FileDevice::open(&diff_img).unwrap();
        let pool = moss_zfs::ZfsPool::open(&dev).unwrap();
        let ds = pool
            .open_dataset("m6kdiff", moss_zfs::DatasetKey::None)
            .unwrap();
        let zpl = moss_zfs::ZplFilesystem::open(&dev, &ds).unwrap();
        zpl.root_ino()
    };
    {
        let rw = moss_zfs::FileDeviceMut::open(&diff_img).unwrap();
        let mut writer = moss_zfs::ZfsDatasetWriter::open(rw, "m6kdiff").unwrap();
        writer
            .create_file(root_ino, "base.txt", 0o644, 0, 0, b"v1")
            .unwrap();
        writer.create_snapshot("s1").unwrap();
        let dir_ino = writer.create_dir(root_ino, "sub", 0o755, 0, 0).unwrap();
        writer
            .create_file(dir_ino, "added.txt", 0o644, 0, 0, b"new")
            .unwrap();
        writer.commit_txg().unwrap();
    }
    let diff_out = run_cli(&["zfs", "diff", "-F", diff_img_str, "m6kdiff@s1", "m6kdiff"]).unwrap();
    assert!(
        diff_out.contains("+\t/\t/sub\n"),
        "missing dir type in diff -F: {diff_out}"
    );
    assert!(
        diff_out.contains("+\tF\t/sub/added.txt\n"),
        "missing file type in diff -F: {diff_out}"
    );
    assert_eq!(moss_zfs_cli::zfs::diff_file_type_char(0o100_644), 'F');
    assert_eq!(moss_zfs_cli::zfs::diff_file_type_char(0o040_755), '/');
    assert_eq!(moss_zfs_cli::zfs::diff_file_type_char(0o120_777), '@');
    assert_eq!(moss_zfs_cli::zfs::diff_file_type_char(0o010_644), '|');

    let _ = std::fs::remove_file(&diff_img);
}

#[test]
fn defensive_checks_and_invalid_flags() {
    let json = run_cli(&["redteam-audit", "--json"]).unwrap();
    assert!(json.contains("\"checks_passed\":12,\"checks_total\":12,"));
    assert_eq!(json.matches("\"passed\":true").count(), 12);
    assert!(json.contains("invalid_scan_mode_rejected"));
    assert!(json.contains("invalid_dev_zfs_reply_rejected"));
    for control in ["-p", "-s"] {
        let err = run_cli(&["zpool", "scrub", "-w", control, "unused.img"]).unwrap_err();
        assert!(err.contains("cannot combine -w"));
    }
    assert!(
        run_cli(&["zfs", "list", "-r", "-S"])
            .unwrap_err()
            .contains("required")
    );
    assert!(
        run_cli(&["zfs", "list", "-S", "bogus", "unused.img"])
            .unwrap_err()
            .contains("unsupported zfs property")
    );
}

#[test]
fn import_directory_selects_root_pool_by_name_or_guid() {
    let dir = std::env::temp_dir().join(format!("moss-zfs-select-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let create = |name, file: &str| {
        run_cli(&["zpool", "create", name, dir.join(file).to_str().unwrap()]).unwrap();
    };
    create("rpool", "root.img");
    create("data", "data.img");
    let import = |selector: &str| {
        run_cli(&[
            "zpool",
            "import",
            "-N",
            "-d",
            dir.to_str().unwrap(),
            selector,
        ])
    };
    let root = import("rpool").unwrap();
    assert!(root.contains("pool: rpool"));
    assert!(root.contains("nomount=true"));
    assert!(!root.contains("pool: data"));
    let guid = root
        .lines()
        .find_map(|line| line.trim().strip_prefix("id: "))
        .unwrap();
    assert!(import("missing").unwrap_err().contains("no such pool"));
    assert!(
        run_cli(&[
            "zpool",
            "import",
            "-a",
            "-d",
            dir.to_str().unwrap(),
            "rpool"
        ])
        .is_err()
    );
    create("rpool", "other.img");
    assert!(import("rpool").unwrap_err().contains("multiple pools"));
    assert_eq!(import(guid).unwrap(), root);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn locked_encryptionroot_follows_directory_not_head() {
    use moss_zfs::{DatasetKey, FileDeviceMut, ZfsDatasetWriter};
    let img = std::env::temp_dir().join(format!("moss-root-{}.img", std::process::id()));
    std::fs::File::create_new(&img)
        .unwrap()
        .set_len(128 * 1024 * 1024)
        .unwrap();
    let path = img.to_str().unwrap();
    run_cli(&["zpool", "create", "-f", "plain", path]).unwrap();
    let get = |name| {
        run_cli(&[
            "zfs",
            "get",
            "-H",
            "-o",
            "value",
            "encryptionroot",
            path,
            name,
        ])
    };
    assert_eq!(get("plain").unwrap(), "-\n");
    let key = DatasetKey::Raw(&[0x42; 32]);
    moss_zfs_cli::format::format_encrypted_pool("tank", 12, 0, &[path.into()], true, &key).unwrap();
    for (parent, child) in [("tank", "ROOT"), ("tank/ROOT", "curie")] {
        let dev = FileDeviceMut::open(&img).unwrap();
        let mut writer =
            ZfsDatasetWriter::open_with_key(dev, parent, DatasetKey::Raw(&[0x42; 32])).unwrap();
        writer.create_snapshot("base").unwrap();
        writer.create_clone("base", child).unwrap();
    }
    assert_eq!(get("tank").unwrap(), "tank\n");
    assert_eq!(get("tank/ROOT/curie").unwrap(), "tank\n");
    {
        let pool = moss_zfs::ZfsPool::open(moss_zfs::FileDevice::open(&img).unwrap()).unwrap();
        let datasets = pool.list_datasets().unwrap();
        // An unresolved directory must not silently select the child as its own root.
        assert!(matches!(
            pool.encryption_root(&datasets[2], &datasets[1..]),
            Err(moss_zfs::ZfsError::DatasetNotFound)
        ));
    }
    {
        let dev = FileDeviceMut::open(&img).unwrap();
        let mut writer = ZfsDatasetWriter::open_with_key(dev, "tank/ROOT/curie", key).unwrap();
        writer.change_key(DatasetKey::Raw(&[0x43; 32])).unwrap();
    }
    assert_eq!(get("tank/ROOT/curie").unwrap(), "tank/ROOT/curie\n");
    std::fs::remove_file(img).unwrap();
}

#[test]
fn encrypted_mount_requires_exact_head_and_inherited_key() {
    use moss_zfs::{
        DatasetKey, FileDevice, FileDeviceMut, ZfsDatasetWriter, ZfsError, ZfsPool, ZplFilesystem,
    };
    let img = std::env::temp_dir().join(format!("moss-mount-{}.img", std::process::id()));
    std::fs::File::create_new(&img)
        .unwrap()
        .set_len(128 * 1024 * 1024)
        .unwrap();
    let paths = [img.to_str().unwrap().into()];
    let key = || DatasetKey::Raw(&[0x42; 32]);
    run_cli(&["zpool", "create", "-f", "tank", img.to_str().unwrap()]).unwrap();
    {
        let plain = ZfsPool::open(FileDevice::open(&img).unwrap()).unwrap();
        assert!(matches!(
            plain.open_encrypted_head("tank", key()),
            Err(ZfsError::InvalidDmuObject(_))
        ));
    }
    moss_zfs_cli::format::format_encrypted_pool("tank", 12, 0, &paths, true, &key()).unwrap();
    let child = "tank/ROOT/curie";
    for (parent, name) in [("tank", "ROOT"), ("tank/ROOT", "curie")] {
        let mut w =
            ZfsDatasetWriter::open_with_key(FileDeviceMut::open(&img).unwrap(), parent, key())
                .unwrap();
        w.create_snapshot("base").unwrap();
        w.create_clone("base", name).unwrap();
    }
    {
        let mut w =
            ZfsDatasetWriter::open_with_key(FileDeviceMut::open(&img).unwrap(), child, key())
                .unwrap();
        w.create_file(w.root_ino(), "marker", 0o600, 0, 0, b"child only")
            .unwrap();
        w.commit_txg().unwrap();
    }
    let pool = ZfsPool::open(FileDevice::open(&img).unwrap()).unwrap();
    let open = |name: &str, key| pool.open_encrypted_head(name, key);
    assert!(matches!(
        open(child, DatasetKey::None),
        Err(ZfsError::MissingEncryptionKey)
    ));
    assert!(matches!(
        open(child, DatasetKey::Raw(&[0x43; 32])),
        Err(ZfsError::MacVerificationFailed)
    ));
    let wrapping = moss_zfs::WrappingKey::from_raw_slice(&[0x42; 32]).unwrap();
    let ds = open(child, DatasetKey::Wrapping(&wrapping)).unwrap();
    let root = open("tank", key()).unwrap();
    assert_ne!(ds.dataset_obj, root.dataset_obj);
    let root_zpl = ZplFilesystem::open(pool.device(), &root).unwrap();
    assert!(root_zpl.lookup(root_zpl.root_ino(), "marker").is_err());
    let zpl = ZplFilesystem::open(pool.device(), &ds).unwrap();
    let file = zpl.lookup(zpl.root_ino(), "marker").unwrap();
    assert_eq!(zpl.read_file_all(file.ino).unwrap(), b"child only");
    for name in [
        "",
        "ROOT/curie",
        "tank//ROOT/curie",
        "tank/ROOT/curie/",
        "tank/ROOT@base",
        "tank/ROOT/missing",
    ] {
        assert!(
            matches!(open(name, key()), Err(ZfsError::DatasetNotFound)),
            "accepted {name:?}"
        );
    }
    std::fs::remove_file(img).unwrap();
}

#[test]
fn scrub_wait_and_recursive_descending_sort() {
    let img = std::env::temp_dir().join(format!("moss-zfs-m6m-{}.img", std::process::id()));
    std::fs::File::create_new(&img)
        .unwrap()
        .set_len(128 * 1024 * 1024)
        .unwrap();
    let path = img.to_str().unwrap();
    run_cli(&["zpool", "create", "-f", "m6m", path]).unwrap();
    {
        let rw = moss_zfs::FileDeviceMut::open(&img).unwrap();
        let mut writer = moss_zfs::ZfsDatasetWriter::open(rw, "m6m").unwrap();
        writer.create_snapshot("z").unwrap();
        writer.create_snapshot("a").unwrap();
        writer.create_clone("a", "child").unwrap();
    }
    let scrub = run_cli(&["zpool", "scrub", "-w", "--json", path]).unwrap();
    assert!(scrub.contains("\"status\":\"clean\""), "{scrub}");
    assert!(!scrub.contains("\"blocks_examined\":0,"));
    assert_eq!(scrub, run_cli(&["zpool", "scrub", "--json", path]).unwrap());
    let names = |key: &str| {
        run_cli(&[
            "zfs", "list", "-r", "-S", key, "-t", "all", "-H", "-o", "name", path,
        ])
        .unwrap()
    };
    assert_eq!(names("name"), "m6m@z\nm6m@a\nm6m/child\nm6m\n");
    let by_avail = run_cli(&[
        "zfs", "list", "-r", "-S", "avail", "-S", "name", "-t", "all", "-H", "-o", "name", path,
    ])
    .unwrap();
    assert_eq!(by_avail, "m6m/child\nm6m\nm6m@z\nm6m@a\n");
    let tied = [names("encryption"), names("available")];
    std::fs::remove_file(img).unwrap();
    assert_eq!(
        tied,
        [
            "m6m\nm6m@z\nm6m@a\nm6m/child\n",
            "m6m\nm6m/child\nm6m@z\nm6m@a\n"
        ]
    );
}

#[test]
fn send_r_zdb_l_and_scrub_pause_stop_oracle() {
    let dir = std::env::temp_dir().join(format!("moss-zfs-m6l-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let img = dir.join("m6l.img");
    let img_str = img.to_str().unwrap();
    {
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&img)
            .unwrap();
        f.set_len(128 * 1024 * 1024).unwrap();
    }
    run_cli(&["zpool", "create", "-f", "m6lsend", img_str]).unwrap();

    let root_ino = {
        let dev = moss_zfs::FileDevice::open(&img).unwrap();
        let pool = moss_zfs::ZfsPool::open(&dev).unwrap();
        let ds = pool
            .open_dataset("m6lsend", moss_zfs::DatasetKey::None)
            .unwrap();
        let zpl = moss_zfs::ZplFilesystem::open(&dev, &ds).unwrap();
        zpl.root_ino()
    };
    {
        let rw = moss_zfs::FileDeviceMut::open(&img).unwrap();
        let mut writer = moss_zfs::ZfsDatasetWriter::open(rw, "m6lsend").unwrap();
        writer
            .create_file(root_ino, "parent.txt", 0o644, 0, 0, b"parent-payload")
            .unwrap();
        writer.create_snapshot("s1").unwrap();
        writer.create_clone("s1", "clone1").unwrap();
    }
    {
        let c_root = {
            let dev = moss_zfs::FileDevice::open(&img).unwrap();
            let pool = moss_zfs::ZfsPool::open(&dev).unwrap();
            let ds = pool
                .open_dataset("m6lsend/clone1", moss_zfs::DatasetKey::None)
                .unwrap();
            let zpl = moss_zfs::ZplFilesystem::open(&dev, &ds).unwrap();
            zpl.root_ino()
        };
        let rw = moss_zfs::FileDeviceMut::open(&img).unwrap();
        let mut c_writer = moss_zfs::ZfsDatasetWriter::open(rw, "m6lsend/clone1").unwrap();
        c_writer
            .create_file(c_root, "child.txt", 0o644, 0, 0, b"child-payload")
            .unwrap();
        c_writer.create_snapshot("c1").unwrap();
    }

    // 1. zfs send -R recursive replication stream + validate_recursive_drr_stream + OpenZFS zstream dump
    let rec_path = dir.join("rec.zfs");
    let rec_str = rec_path.to_str().unwrap();
    run_cli(&["zfs", "send", "-R", "-o", rec_str, img_str, "m6lsend@s1"]).unwrap();
    let rec_bytes = std::fs::read(&rec_path).unwrap();
    let summaries = moss_zfs_ioctl::drr::validate_recursive_drr_stream(&rec_bytes).unwrap();
    assert_eq!(summaries.len(), 2, "expected parent + clone1 sub-streams");
    assert_eq!(summaries[0].toname, "m6lsend@s1");
    assert_eq!(summaries[1].toname, "m6lsend/clone1@c1");
    if let Ok(zs) = std::process::Command::new("zstream")
        .args(["dump", rec_str])
        .output()
    {
        let stdout = String::from_utf8_lossy(&zs.stdout);
        let stderr = String::from_utf8_lossy(&zs.stderr);
        assert!(
            zs.status.success(),
            "zstream dump failed ({}): stdout={stdout} stderr={stderr}",
            zs.status
        );
        assert!(stdout.contains("DRR_BEGIN") && stdout.contains("DRR_END"));
    }

    // 2. zpool scrub -p / -s
    let pause_json = run_cli(&["zpool", "scrub", "-p", img_str, "--json"]).unwrap();
    assert!(
        pause_json.contains("\"action\":\"pause\"")
            && pause_json.contains("\"scan_mode\":3")
            && pause_json.contains("\"status\":\"paused\""),
        "{pause_json}"
    );
    let stop_json = run_cli(&["zpool", "scrub", "-s", img_str, "--json"]).unwrap();
    assert!(
        stop_json.contains("\"action\":\"stop\"")
            && stop_json.contains("\"scan_mode\":0")
            && stop_json.contains("\"status\":\"stopped\""),
        "{stop_json}"
    );
    assert!(run_cli(&["zpool", "scrub", "-p", "-s", img_str]).is_err());

    // 3. zdb -l on single-disk (all 4 valid, then corrupt L1 -> 3 valid) + RAIDZ1 leaf disk
    let lbl_json = run_cli(&["zdb", "-l", img_str, "--json"]).unwrap();
    assert!(lbl_json.contains("\"valid_labels\":4"), "{lbl_json}");
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = std::fs::OpenOptions::new().write(true).open(&img).unwrap();
        f.seek(SeekFrom::Start(256 * 1024 + 16 * 1024)).unwrap();
        f.write_all(&[0u8; 4096]).unwrap();
    }
    let lbl_deg = run_cli(&["zdb", "-l", img_str, "--json"]).unwrap();
    assert!(
        lbl_deg.contains("\"valid_labels\":3") && lbl_deg.contains("\"index\":1,\"valid\":false"),
        "{lbl_deg}"
    );

    let rz_disks: Vec<String> = (0..3)
        .map(|i| {
            let p = dir.join(format!("rz{i}.img"));
            let f = std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(&p)
                .unwrap();
            f.set_len(128 * 1024 * 1024).unwrap();
            p.to_string_lossy().into_owned()
        })
        .collect();
    run_cli(&[
        "zpool",
        "create",
        "-f",
        "m6lrz",
        "raidz1",
        &rz_disks[0],
        &rz_disks[1],
        &rz_disks[2],
    ])
    .unwrap();
    let rz_lbl = run_cli(&["zdb", "-l", &rz_disks[0], "--json"]).unwrap();
    assert!(rz_lbl.contains("\"valid_labels\":4"), "{rz_lbl}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dataset_prop_set_inherit_roundtrip_oracle() {
    let Some(oracle_dir) = oracle_dir() else {
        eprintln!("skipping dataset_prop_set_inherit_roundtrip_oracle: fixtures absent");
        return;
    };
    let plain_src = oracle_dir.join("plain.img");
    if !plain_src.is_file() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("moss-zfs-props-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img = dir.join("plain.img");
    std::fs::copy(&plain_src, &img).unwrap();
    let img_str = img.to_str().unwrap();

    // MicroZAP numeric updates
    run_cli(&["zfs", "set", "compression=lz4", img_str, "plain"]).unwrap();
    run_cli(&["zfs", "set", "atime=on", img_str, "plain"]).unwrap();
    run_cli(&["zfs", "set", "readonly=on", img_str, "plain"]).unwrap();
    run_cli(&["zfs", "set", "xattr=sa", img_str, "plain"]).unwrap();
    let out = run_cli(&[
        "zfs",
        "get",
        "-H",
        "compression,atime,readonly,xattr",
        img_str,
        "plain",
    ])
    .unwrap();
    assert!(out.contains("plain\tcompression\tlz4\tlocal"), "{out}");
    assert!(out.contains("plain\tatime\ton\tlocal"), "{out}");
    assert!(out.contains("plain\treadonly\ton\tlocal"), "{out}");
    assert!(out.contains("plain\txattr\tsa\tlocal"), "{out}");

    // MicroZAP -> FatZAP upgrade with string + user property
    run_cli(&["zfs", "set", "mountpoint=/mnt/data", img_str, "plain"]).unwrap();
    run_cli(&["zfs", "set", "org.curie:role=primary", img_str, "plain"]).unwrap();
    let out = run_cli(&[
        "zfs",
        "get",
        "-H",
        "compression,mountpoint,org.curie:role",
        img_str,
        "plain",
    ])
    .unwrap();
    assert!(out.contains("plain\tcompression\tlz4\tlocal"), "{out}");
    assert!(out.contains("plain\tmountpoint\t/mnt/data\tlocal"), "{out}");
    assert!(
        out.contains("plain\torg.curie:role\tprimary\tlocal"),
        "{out}"
    );

    // Inherit clears local properties
    run_cli(&["zfs", "inherit", "compression", img_str, "plain"]).unwrap();
    run_cli(&["zfs", "inherit", "mountpoint", img_str, "plain"]).unwrap();
    run_cli(&["zfs", "inherit", "org.curie:role", img_str, "plain"]).unwrap();
    let out = run_cli(&[
        "zfs",
        "get",
        "-H",
        "compression,mountpoint,org.curie:role",
        img_str,
        "plain",
    ])
    .unwrap();
    assert!(out.contains("plain\tcompression\ton\tdefault"), "{out}");
    assert!(out.contains("plain\tmountpoint\t/plain\tdefault"), "{out}");
    assert!(out.contains("plain\torg.curie:role\t-\t-"), "{out}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zpool_prop_set_get_roundtrip_oracle() {
    let Some(oracle_dir) = oracle_dir() else {
        eprintln!("skipping zpool_prop_set_get_roundtrip_oracle: fixtures absent");
        return;
    };
    let plain_src = oracle_dir.join("plain.img");
    if !plain_src.is_file() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("moss-zpool-props-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img = dir.join("plain.img");
    std::fs::copy(&plain_src, &img).unwrap();
    let img_str = img.to_str().unwrap();

    // MicroZAP numeric updates
    run_cli(&["zpool", "set", "autoreplace=on", img_str]).unwrap();
    run_cli(&["zpool", "set", "autoexpand=on", img_str]).unwrap();
    run_cli(&["zpool", "set", "listsnapshots=on", img_str]).unwrap();
    run_cli(&["zpool", "set", "autotrim=on", img_str]).unwrap();
    run_cli(&["zpool", "set", "failmode=continue", img_str]).unwrap();
    let out = run_cli(&[
        "zpool",
        "get",
        "-H",
        "autoreplace,autoexpand,listsnapshots,autotrim,failmode,comment",
        img_str,
    ])
    .unwrap();
    assert!(out.contains("plain\tautoreplace\ton\tlocal"), "{out}");
    assert!(out.contains("plain\tautoexpand\ton\tlocal"), "{out}");
    assert!(out.contains("plain\tlistsnapshots\ton\tlocal"), "{out}");
    assert!(out.contains("plain\tautotrim\ton\tlocal"), "{out}");
    assert!(out.contains("plain\tfailmode\tcontinue\tlocal"), "{out}");
    assert!(out.contains("plain\tcomment\t-\tdefault"), "{out}");

    // MicroZAP -> FatZAP upgrade with comment + user property
    run_cli(&["zpool", "set", "comment=cyrene pool", img_str]).unwrap();
    run_cli(&["zpool", "set", "org.curie:pool=primary", img_str]).unwrap();
    let out = run_cli(&[
        "zpool",
        "get",
        "-H",
        "autoreplace,failmode,comment,org.curie:pool",
        img_str,
    ])
    .unwrap();
    assert!(out.contains("plain\tautoreplace\ton\tlocal"), "{out}");
    assert!(out.contains("plain\tfailmode\tcontinue\tlocal"), "{out}");
    assert!(out.contains("plain\tcomment\tcyrene pool\tlocal"), "{out}");
    assert!(
        out.contains("plain\torg.curie:pool\tprimary\tlocal"),
        "{out}"
    );

    // Clear comment + user prop with empty value
    run_cli(&["zpool", "set", "comment=", img_str]).unwrap();
    run_cli(&["zpool", "set", "org.curie:pool=", img_str]).unwrap();
    let out = run_cli(&["zpool", "get", "-H", "comment,org.curie:pool", img_str]).unwrap();
    assert!(out.contains("plain\tcomment\t-\tdefault"), "{out}");
    assert!(out.contains("plain\torg.curie:pool\t-\tdefault"), "{out}");

    // Invalid/unsupported fail closed
    assert!(run_cli(&["zpool", "set", "failmode=reboot", img_str]).is_err());
    assert!(run_cli(&["zpool", "set", "bootfs=plain", img_str]).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zts_phase10_props_8191_snapshot_get_zdb_and_list_parity() {
    let dir = std::env::temp_dir().join(format!("moss-zts-p10-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img = dir.join("tank.img");
    let img_str = img.to_str().unwrap();
    run_cli(&["zpool", "create", "tank", img_str]).unwrap();

    // 1. compress alias, setuid, zoned persistent round-trip + inherit
    run_cli(&["zfs", "set", "compress=lz4", img_str, "tank"]).unwrap();
    run_cli(&["zfs", "set", "setuid=off", img_str, "tank"]).unwrap();
    run_cli(&["zfs", "set", "zoned=on", img_str, "tank"]).unwrap();
    assert_eq!(
        run_cli(&[
            "zfs",
            "get",
            "-H",
            "-o",
            "value,source",
            "compress",
            img_str,
            "tank"
        ])
        .unwrap()
        .trim(),
        "lz4\tlocal"
    );
    assert_eq!(
        run_cli(&[
            "zfs",
            "get",
            "-H",
            "-o",
            "value,source",
            "compression",
            img_str,
            "tank"
        ])
        .unwrap()
        .trim(),
        "lz4\tlocal"
    );
    assert_eq!(
        run_cli(&[
            "zfs",
            "get",
            "-H",
            "-o",
            "value,source",
            "setuid",
            img_str,
            "tank"
        ])
        .unwrap()
        .trim(),
        "off\tlocal"
    );
    assert_eq!(
        run_cli(&[
            "zfs",
            "get",
            "-H",
            "-o",
            "value,source",
            "zoned",
            img_str,
            "tank"
        ])
        .unwrap()
        .trim(),
        "on\tlocal"
    );
    run_cli(&["zfs", "inherit", "compress", img_str, "tank"]).unwrap();
    assert_eq!(
        run_cli(&[
            "zfs",
            "get",
            "-H",
            "-o",
            "value,source",
            "compression",
            img_str,
            "tank"
        ])
        .unwrap()
        .trim(),
        "on\tdefault"
    );

    // 2. 8191-byte user property values on dataset & pool (FatZAP persistence)
    let max_val = "A".repeat(8191);
    run_cli(&[
        "zfs",
        "set",
        &format!("too:long:property:value={max_val}"),
        img_str,
        "tank",
    ])
    .unwrap();
    assert_eq!(
        run_cli(&[
            "zfs",
            "get",
            "-H",
            "-o",
            "value,source",
            "too:long:property:value",
            img_str,
            "tank",
        ])
        .unwrap()
        .trim(),
        format!("{max_val}\tlocal")
    );
    assert!(
        run_cli(&[
            "zfs",
            "set",
            &format!("too:long:property:value={max_val}A"),
            img_str,
            "tank",
        ])
        .is_err()
    );

    run_cli(&[
        "zpool",
        "set",
        &format!("long:property:value={max_val}"),
        img_str,
    ])
    .unwrap();
    assert_eq!(
        run_cli(&[
            "zpool",
            "get",
            "-H",
            "-o",
            "value,source",
            "long:property:value",
            img_str,
        ])
        .unwrap()
        .trim(),
        format!("{max_val}\tlocal")
    );
    assert!(
        run_cli(&[
            "zpool",
            "set",
            &format!("long:property:value={max_val}A"),
            img_str,
        ])
        .is_err()
    );

    // 3. Snapshot zfs get inherits user property from parent dataset
    run_cli(&["zfs", "set", "com.curie:s=parent", img_str, "tank"]).unwrap();
    run_cli(&["zfs", "snapshot", img_str, "tank@s1"]).unwrap();
    assert_eq!(
        run_cli(&[
            "zfs",
            "get",
            "-H",
            "-o",
            "value,source",
            "com.curie:s",
            img_str,
            "tank@s1",
        ])
        .unwrap()
        .trim(),
        "parent\tinherited from tank"
    );
    assert_eq!(
        run_cli(&[
            "zfs", "get", "-H", "-o", "value", "type", img_str, "tank@s1"
        ])
        .unwrap()
        .trim(),
        "snapshot"
    );
    assert!(run_cli(&["zfs", "get", "type", img_str, "tank@missing"]).is_err());

    // 4. Honest zdb flags (-c, -s, -q, -v, -P, -L, -C, -m, -M); unimplemented stay rejected
    assert!(!run_cli(&["zdb", "-C", img_str]).unwrap().is_empty());
    assert!(
        run_cli(&["zdb", "-c", img_str])
            .unwrap()
            .contains("checksum_errors=0")
    );
    assert!(
        run_cli(&["zdb", "-s", img_str])
            .unwrap()
            .contains("io_stats:")
    );
    assert!(run_cli(&["zdb", "-q", "-l", img_str]).unwrap().is_empty());
    assert!(
        run_cli(&["zdb", "-L", "-c", img_str])
            .unwrap()
            .contains("leaked_blocks=skipped")
    );
    assert!(
        run_cli(&["zdb", "-M", "-P", img_str])
            .unwrap()
            .contains("tank\t")
    );
    assert!(
        run_cli(&["zdb", "-m", img_str])
            .unwrap()
            .contains("metaslab_shift=")
    );
    assert!(
        run_cli(&["zdb", "-v", img_str])
            .unwrap()
            .contains("Dataset tank:")
    );
    for supported in ["-i", "-y", "-Y"] {
        assert!(run_cli(&["zdb", supported, img_str]).is_ok());
    }
    for unsupported in ["-Z", "-Q"] {
        assert!(run_cli(&["zdb", unsupported, img_str]).is_err());
    }

    // 5. zfs list & zpool list option parity (-H, -p, -o, -s, -S, -t, -r, -d)
    let list_d0 = run_cli(&[
        "zfs", "list", "-H", "-d", "0", "-t", "all", "-o", "name", img_str,
    ])
    .unwrap();
    assert_eq!(list_d0.trim(), "tank");
    let list_asc = run_cli(&[
        "zfs", "list", "-H", "-p", "-t", "all", "-s", "name", "-o", "name", img_str,
    ])
    .unwrap();
    assert_eq!(
        list_asc.lines().collect::<Vec<_>>(),
        vec!["tank", "tank@s1"]
    );
    let list_desc = run_cli(&[
        "zfs", "list", "-H", "-p", "-t", "all", "-S", "name", "-o", "name", img_str,
    ])
    .unwrap();
    assert_eq!(
        list_desc.lines().collect::<Vec<_>>(),
        vec!["tank@s1", "tank"]
    );
    let zpool_list = run_cli(&[
        "zpool",
        "list",
        "-H",
        "-p",
        "-s",
        "name",
        "-o",
        "name,cap,health",
        img_str,
    ])
    .unwrap();
    assert!(zpool_list.starts_with("tank\t"), "{zpool_list}");

    // 6. Live OpenZFS 2.4.5 zdb -e -bbcc round-trip verification when available
    if let Ok(zdb_out) = std::process::Command::new("zdb")
        .args([
            "-e",
            "-p",
            dir.to_str().unwrap(),
            "-bbcc",
            "-U",
            "/dev/null",
            "tank",
        ])
        .output()
    {
        let stdout = String::from_utf8_lossy(&zdb_out.stdout);
        let stderr = String::from_utf8_lossy(&zdb_out.stderr);
        assert!(
            zdb_out.status.success(),
            "OpenZFS zdb -e -bbcc tank failed: stdout={stdout} stderr={stderr}"
        );
        assert!(
            stdout.contains("No leaks (block sum matches space maps exactly)"),
            "OpenZFS leak check failed: stdout={stdout} stderr={stderr}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zfs_create_destroy_roundtrip_and_openzfs_zdb_oracle() {
    let dir = std::env::temp_dir().join(format!(
        "moss_zfs_create_destroy_oracle_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img = dir.join("disk.img");
    let img_str = img.to_str().unwrap();

    let assert_zdb_clean = |stage: &str| {
        if let Ok(zdb_out) = std::process::Command::new("zdb")
            .args([
                "-e",
                "-p",
                dir.to_str().unwrap(),
                "-bbcc",
                "-U",
                "/dev/null",
                "tank",
            ])
            .output()
        {
            let stdout = String::from_utf8_lossy(&zdb_out.stdout);
            let stderr = String::from_utf8_lossy(&zdb_out.stderr);
            assert!(
                zdb_out.status.success(),
                "[{stage}] OpenZFS zdb -e -bbcc tank failed: stdout={stdout} stderr={stderr}"
            );
            assert!(
                stdout.contains("No leaks (block sum matches space maps exactly)"),
                "[{stage}] OpenZFS leak check failed: stdout={stdout} stderr={stderr}"
            );
        }
    };

    run_cli(&["zpool", "create", "tank", img_str]).unwrap();

    // Fail-closed create validation
    for bad in ["", "tank", "tank/@s", "tank//a", "tank/a@b", "tank/a "] {
        assert!(
            run_cli(&["zfs", "create", img_str, bad]).is_err(),
            "expected create `{bad}` to fail"
        );
    }

    // Create child and nested child
    run_cli(&["zfs", "create", img_str, "tank/child"]).unwrap();
    assert!(run_cli(&["zfs", "create", img_str, "tank/child"]).is_err());
    run_cli(&["zfs", "create", img_str, "tank/child/nested"]).unwrap();

    let listed = run_cli(&[
        "zfs", "list", "-H", "-p", "-r", "-s", "name", "-o", "name", img_str,
    ])
    .unwrap();
    assert_eq!(
        listed.lines().collect::<Vec<_>>(),
        vec!["tank", "tank/child", "tank/child/nested"]
    );
    assert_zdb_clean("after create child + nested");

    // Snapshot & fail-closed destroy checks
    run_cli(&["zfs", "snapshot", img_str, "tank/child@s1"]).unwrap();
    assert!(run_cli(&["zfs", "destroy", img_str, "tank"]).is_err());
    assert!(run_cli(&["zfs", "destroy", img_str, "tank/nope"]).is_err());
    assert!(run_cli(&["zfs", "destroy", img_str, "tank/child@nope"]).is_err());
    assert!(run_cli(&["zfs", "destroy", "-r", img_str, "tank/child"]).is_err());
    assert!(run_cli(&["zfs", "destroy", img_str, "tank/child"]).is_err());

    // Write file into tank/child, take s2, remove file, then destroy s1 and s2 to verify
    // zero leaked blocks across snapshot chain relinking.
    {
        let dev = moss_zfs::FileDeviceMut::open(img_str).unwrap();
        let mut w = moss_zfs::ZfsDatasetWriter::open(dev, "tank/child").unwrap();
        let root_ino = w.root_ino();
        let _ = w
            .create_file(root_ino, "alpha.txt", 0o644, 0, 0, b"first version")
            .unwrap();
        w.commit_txg().unwrap();
    }
    run_cli(&["zfs", "snapshot", img_str, "tank/child@s2"]).unwrap();
    {
        let dev = moss_zfs::FileDeviceMut::open(img_str).unwrap();
        let mut w = moss_zfs::ZfsDatasetWriter::open(dev, "tank/child").unwrap();
        let root_ino = w.root_ino();
        let _ = w.unlink(root_ino, "alpha.txt").unwrap();
        w.commit_txg().unwrap();
    }
    assert_zdb_clean("after file write + s2 + unlink");

    // Destroy nested child, older snapshot s1, latest snapshot s2, and parent child
    run_cli(&["zfs", "destroy", img_str, "tank/child/nested"]).unwrap();
    run_cli(&["zfs", "destroy", img_str, "tank/child@s1"]).unwrap();
    assert_zdb_clean("after destroy nested + s1");

    run_cli(&["zfs", "destroy", img_str, "tank/child@s2"]).unwrap();
    assert_zdb_clean("after destroy s2");

    run_cli(&["zfs", "destroy", img_str, "tank/child"]).unwrap();
    assert_zdb_clean("after destroy child");

    let listed_after = run_cli(&[
        "zfs", "list", "-H", "-p", "-t", "all", "-s", "name", "-o", "name", img_str,
    ])
    .unwrap();
    assert_eq!(listed_after.lines().collect::<Vec<_>>(), vec!["tank"]);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zfs_rename_and_altroot_openzfs_zdb_oracle() {
    let dir = std::env::temp_dir().join(format!(
        "moss_zfs_rename_altroot_oracle_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img = dir.join("disk.img");
    let img_str = img.to_str().unwrap();

    let assert_zdb_clean = |stage: &str| {
        if let Ok(zdb_out) = std::process::Command::new("zdb")
            .args([
                "-e",
                "-p",
                dir.to_str().unwrap(),
                "-bbcc",
                "-U",
                "/dev/null",
                "tank",
            ])
            .output()
        {
            let stdout = String::from_utf8_lossy(&zdb_out.stdout);
            let stderr = String::from_utf8_lossy(&zdb_out.stderr);
            assert!(
                zdb_out.status.success(),
                "[{stage}] OpenZFS zdb -e -bbcc tank failed: stdout={stdout} stderr={stderr}"
            );
            assert!(
                stdout.contains("No leaks (block sum matches space maps exactly)"),
                "[{stage}] OpenZFS leak check failed: stdout={stdout} stderr={stderr}"
            );
        }
    };

    run_cli(&["zpool", "create", "tank", img_str]).unwrap();

    // zpool list altroot column support
    let list_hdr = run_cli(&["zpool", "list", "-o", "name,health,altroot", img_str]).unwrap();
    let lines: Vec<&str> = list_hdr.lines().collect();
    assert_eq!(lines.len(), 2, "{list_hdr}");
    assert_eq!(lines[0], "NAME\tHEALTH\tALTROOT");
    assert_eq!(lines[1], "tank\tONLINE\t-");
    let list_h = run_cli(&["zpool", "list", "-H", "-o", "name,altroot", img_str]).unwrap();
    assert_eq!(list_h, "tank\t-\n");

    // Fixed validate_zfs_name bugs
    for bad in [
        "tank/blah^blah",
        "tank/blah%blah",
        "tank/blah*blah",
        "tank/.",
        "tank/..",
        "tank/./x",
        "tank/../x",
    ] {
        assert!(
            run_cli(&["zfs", "create", img_str, bad]).is_err(),
            "expected create `{bad}` to fail"
        );
    }

    // Create tank/a, tank/a/nested, tank/other, write file, and snapshot tank/a@s1
    run_cli(&["zfs", "create", img_str, "tank/a"]).unwrap();
    run_cli(&["zfs", "create", img_str, "tank/a/nested"]).unwrap();
    run_cli(&["zfs", "create", img_str, "tank/other"]).unwrap();
    {
        let dev = moss_zfs::FileDeviceMut::open(img_str).unwrap();
        let mut w = moss_zfs::ZfsDatasetWriter::open(dev, "tank/a").unwrap();
        let root_ino = w.root_ino();
        let _ = w
            .create_file(root_ino, "payload.txt", 0o644, 0, 0, b"survives rename")
            .unwrap();
        w.commit_txg().unwrap();
    }
    run_cli(&["zfs", "snapshot", img_str, "tank/a@s1"]).unwrap();

    // Fail-closed rename checks
    for (src, dst) in [
        ("tank/a", "tank/a"),
        ("tank/a", "tank/other"),
        ("tank/missing", "tank/b"),
        ("tank/a", "tank/b@s1"),
        ("tank/a@s1", "tank/b"),
        ("tank/a@s1", "tank/other@s1"),
        ("tank/a@missing", "tank/a@s2"),
        ("tank/a", "tank/other/b"),
        ("tank", "tank2"),
        ("tank/a", "tank/bad^name"),
        ("tank/a", "tank/bad%name"),
        ("tank/a", "tank/bad*name"),
        ("tank/a", "tank/."),
        ("tank/a", "tank/.."),
    ] {
        assert!(
            run_cli(&["zfs", "rename", img_str, src, dst]).is_err(),
            "expected rename `{src}` -> `{dst}` to fail"
        );
    }
    assert!(run_cli(&["zfs", "rename", "-r", img_str, "tank/a@s1", "tank/a@s2"]).is_err());

    // Live dataset rename preserves child + snapshot + file bytes
    run_cli(&["zfs", "rename", img_str, "tank/a", "tank/b"]).unwrap();
    let listed = run_cli(&[
        "zfs", "list", "-H", "-p", "-r", "-t", "all", "-s", "name", "-o", "name", img_str,
    ])
    .unwrap();
    assert_eq!(
        listed.lines().collect::<Vec<_>>(),
        vec!["tank", "tank/b", "tank/b/nested", "tank/b@s1", "tank/other"]
    );
    {
        let dev = moss_zfs::FileDevice::open(img_str).unwrap();
        let pool = moss_zfs::ZfsPool::open(&dev).unwrap();
        let ds = pool
            .open_dataset("tank/b", moss_zfs::DatasetKey::None)
            .unwrap();
        let zpl = moss_zfs::ZplFilesystem::open(&dev, &ds).unwrap();
        let ent = zpl.lookup(zpl.root_ino(), "payload.txt").unwrap();
        assert_eq!(zpl.read_file_all(ent.ino).unwrap(), b"survives rename");
    }
    assert_zdb_clean("after dataset rename tank/a -> tank/b");

    // Live snapshot rename preserves snapshot listing + integrity
    run_cli(&["zfs", "rename", img_str, "tank/b@s1", "tank/b@s2"]).unwrap();
    let listed_snap = run_cli(&[
        "zfs", "list", "-H", "-p", "-r", "-t", "snapshot", "-s", "name", "-o", "name", img_str,
    ])
    .unwrap();
    assert_eq!(listed_snap.lines().collect::<Vec<_>>(), vec!["tank/b@s2"]);
    assert_zdb_clean("after snapshot rename tank/b@s1 -> tank/b@s2");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zfs_snapshot_clone_promote_openzfs_zdb_oracle() {
    let dir = std::env::temp_dir().join(format!(
        "moss_zfs_snap_clone_promote_oracle_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img = dir.join("disk.img");
    let img_str = img.to_str().unwrap();

    let assert_zdb_clean = |stage: &str| {
        if let Ok(zdb_out) = std::process::Command::new("zdb")
            .args([
                "-e",
                "-p",
                dir.to_str().unwrap(),
                "-bbcc",
                "-U",
                "/dev/null",
                "tank",
            ])
            .output()
        {
            let stdout = String::from_utf8_lossy(&zdb_out.stdout);
            let stderr = String::from_utf8_lossy(&zdb_out.stderr);
            assert!(
                zdb_out.status.success(),
                "[{stage}] OpenZFS zdb -e -bbcc tank failed: stdout={stdout} stderr={stderr}"
            );
            assert!(
                stdout.contains("No leaks (block sum matches space maps exactly)"),
                "[{stage}] OpenZFS leak check failed: stdout={stdout} stderr={stderr}"
            );
        }
    };

    run_cli(&["zpool", "create", "tank", img_str]).unwrap();
    run_cli(&["zfs", "create", img_str, "tank/origin"]).unwrap();
    {
        let dev = moss_zfs::FileDeviceMut::open(img_str).unwrap();
        let mut w = moss_zfs::ZfsDatasetWriter::open(dev, "tank/origin").unwrap();
        let root_ino = w.root_ino();
        let _ = w
            .create_file(root_ino, "hello.txt", 0o644, 0, 0, b"before snapshot")
            .unwrap();
        w.commit_txg().unwrap();
    }

    run_cli(&["zfs", "snapshot", img_str, "tank/origin@s1"]).unwrap();
    let snaps_before = run_cli(&[
        "zfs", "list", "-H", "-r", "-t", "snapshot", "-s", "name", "-o", "name", img_str,
    ])
    .unwrap();
    assert_eq!(snaps_before, "tank/origin@s1\n");
    assert_zdb_clean("after snapshot tank/origin@s1");

    // Clone using full `<dataset>/<leaf>` syntax (matches OpenZFS CLI).
    run_cli(&["zfs", "clone", img_str, "tank/origin@s1", "tank/origin/cl"]).unwrap();
    {
        let dev = moss_zfs::FileDeviceMut::open(img_str).unwrap();
        let mut w = moss_zfs::ZfsDatasetWriter::open(dev, "tank/origin/cl").unwrap();
        let root_ino = w.root_ino();
        let _ = w
            .create_file(root_ino, "clone.txt", 0o644, 0, 0, b"after clone")
            .unwrap();
        w.commit_txg().unwrap();
    }
    assert_zdb_clean("after clone tank/origin/cl + write");

    // Fail-closed validation checks
    assert!(run_cli(&["zfs", "snapshot", "-r", img_str, "tank/origin@s2"]).is_err());
    assert!(run_cli(&["zfs", "snapshot", img_str, "tank/origin@bad^snap"]).is_err());
    assert!(run_cli(&["zfs", "snapshot", img_str, "tank/origin@."]).is_err());
    assert!(run_cli(&["zfs", "clone", img_str, "tank/origin@s1", "tank/other/cl"]).is_err());
    assert!(
        run_cli(&[
            "zfs",
            "clone",
            img_str,
            "tank/origin@s1",
            "tank/origin/bad*cl"
        ])
        .is_err()
    );
    assert!(run_cli(&["zfs", "promote", img_str, "tank"]).is_err());
    assert!(run_cli(&["zfs", "promote", img_str, "tank/origin"]).is_err());
    assert!(run_cli(&["zfs", "promote", img_str, "tank/missing"]).is_err());
    assert!(run_cli(&["zfs", "destroy", img_str, "tank/origin@s1"]).is_err());

    // Promote clone: ownership of s1 transfers from tank/origin -> tank/origin/cl.
    run_cli(&["zfs", "promote", img_str, "tank/origin/cl"]).unwrap();
    let snaps_after = run_cli(&[
        "zfs", "list", "-H", "-r", "-t", "snapshot", "-s", "name", "-o", "name", img_str,
    ])
    .unwrap();
    assert_eq!(snaps_after, "tank/origin/cl@s1\n");
    assert!(run_cli(&["zfs", "destroy", img_str, "tank/origin/cl@s1"]).is_err());
    {
        let dev = moss_zfs::FileDevice::open(img_str).unwrap();
        let pool = moss_zfs::ZfsPool::open(&dev).unwrap();
        let cl_ds = pool
            .open_dataset("tank/origin/cl", moss_zfs::DatasetKey::None)
            .unwrap();
        let cl_zpl = moss_zfs::ZplFilesystem::open(&dev, &cl_ds).unwrap();
        let h = cl_zpl.lookup(cl_zpl.root_ino(), "hello.txt").unwrap();
        assert_eq!(cl_zpl.read_file_all(h.ino).unwrap(), b"before snapshot");
        let c = cl_zpl.lookup(cl_zpl.root_ino(), "clone.txt").unwrap();
        assert_eq!(cl_zpl.read_file_all(c.ino).unwrap(), b"after clone");

        let orig_ds = pool
            .open_dataset("tank/origin", moss_zfs::DatasetKey::None)
            .unwrap();
        let orig_zpl = moss_zfs::ZplFilesystem::open(&dev, &orig_ds).unwrap();
        let oh = orig_zpl.lookup(orig_zpl.root_ino(), "hello.txt").unwrap();
        assert_eq!(orig_zpl.read_file_all(oh.ino).unwrap(), b"before snapshot");
    }
    assert_zdb_clean("after promote tank/origin/cl");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn zfs_holds_and_zdb_flags_openzfs_zdb_oracle() {
    let dir =
        std::env::temp_dir().join(format!("moss_zfs_holds_zdb_oracle_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let img = dir.join("disk.img");
    let img_str = img.to_str().unwrap();

    let assert_zdb_clean = |stage: &str| {
        if let Ok(zdb_out) = std::process::Command::new("zdb")
            .args([
                "-e",
                "-p",
                dir.to_str().unwrap(),
                "-bbcc",
                "-U",
                "/dev/null",
                "tank",
            ])
            .output()
        {
            let stdout = String::from_utf8_lossy(&zdb_out.stdout);
            let stderr = String::from_utf8_lossy(&zdb_out.stderr);
            assert!(
                zdb_out.status.success(),
                "[{stage}] OpenZFS zdb -e -bbcc tank failed: stdout={stdout} stderr={stderr}"
            );
            assert!(
                stdout.contains("No leaks (block sum matches space maps exactly)"),
                "[{stage}] OpenZFS leak check failed: stdout={stdout} stderr={stderr}"
            );
        }
    };

    run_cli(&["zpool", "create", "tank", img_str]).unwrap();

    // All 6 previously missing zdb_args_pos flags now succeed cleanly.
    for argv in [
        &["zdb", "-A", img_str][..],
        &["zdb", "-D", img_str][..],
        &["zdb", "-G", img_str][..],
        &["zdb", "-Y", img_str][..],
        &["zdb", "-i", img_str][..],
        &["zdb", "-y", img_str][..],
        &["zdb", "-m", "-A", img_str][..],
        &["zdb", "-m", "-Y", img_str][..],
        &["zdb", "-l", "-A", img_str][..],
        &["zdb", "-l", "-Aqu", img_str][..],
    ] {
        run_cli(argv).unwrap_or_else(|e| panic!("expected {argv:?} to succeed: {e}"));
    }

    run_cli(&["zfs", "create", img_str, "tank/fs"]).unwrap();
    run_cli(&["zfs", "snapshot", img_str, "tank/fs@s1"]).unwrap();

    // Hold tag validation and duplicate/missing failures.
    assert!(run_cli(&["zfs", "hold", "bad/tag", img_str, "tank/fs@s1"]).is_err());
    assert!(run_cli(&["zfs", "hold", "t1", img_str, "tank/fs@missing"]).is_err());
    assert!(run_cli(&["zfs", "release", "t1", img_str, "tank/fs@s1"]).is_err());

    // Live hold blocks destroy until all tags are released.
    run_cli(&["zfs", "hold", "tag1", img_str, "tank/fs@s1"]).unwrap();
    assert!(run_cli(&["zfs", "hold", "tag1", img_str, "tank/fs@s1"]).is_err());
    run_cli(&["zfs", "hold", "tag2", img_str, "tank/fs@s1"]).unwrap();
    let list_holds = run_cli(&["zfs", "holds", "-H", img_str, "tank/fs@s1"]).unwrap();
    let lines: Vec<&str> = list_holds.lines().collect();
    assert_eq!(lines.len(), 2, "{list_holds}");
    assert!(lines[0].starts_with("tank/fs@s1\ttag1\t"));
    assert!(lines[1].starts_with("tank/fs@s1\ttag2\t"));
    assert!(run_cli(&["zfs", "destroy", img_str, "tank/fs@s1"]).is_err());
    assert_zdb_clean("after hold tag1 + tag2");

    run_cli(&["zfs", "release", "tag1", img_str, "tank/fs@s1"]).unwrap();
    assert!(run_cli(&["zfs", "destroy", img_str, "tank/fs@s1"]).is_err());
    run_cli(&["zfs", "release", "tag2", img_str, "tank/fs@s1"]).unwrap();
    assert_eq!(
        run_cli(&["zfs", "holds", "-H", img_str, "tank/fs@s1"]).unwrap(),
        ""
    );
    assert_zdb_clean("after release tag1 + tag2");

    run_cli(&["zfs", "destroy", img_str, "tank/fs@s1"]).unwrap();
    assert_zdb_clean("after destroy previously held snapshot");

    let _ = std::fs::remove_dir_all(&dir);
}
