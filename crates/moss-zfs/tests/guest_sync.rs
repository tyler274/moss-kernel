//! Build `cargo build --release --target x86_64-unknown-none` at the kernel root, then run
//! `cargo test --manifest-path crates/moss-zfs/Cargo.toml --target x86_64-unknown-linux-gnu --test guest_sync -- --ignored --nocapture`.
//! Requires KVM, Firecracker, Python 3, binutils and mkfs.ext4.

use moss_zfs as zfs_root;
use std::io::Write;
use std::process::{Command, Stdio};

mod common;

#[test]
#[ignore = "requires Firecracker and a built x86_64 Moss kernel"]
fn guest_sync_survives_restart() {
    // Creating an inode can cause an implicit getattr/commit. Start each run
    // from the same committed empty file so only the write needs flushing.
    let dev = moss_zfs::VecDevice::new(common::build_minimal_synthetic_pool());
    let mut writer = moss_zfs::ZfsDatasetWriter::open(dev, "testpool").unwrap();
    writer
        .create_file(writer.root_ino(), "sentinel", 0o600, 0, 0, &[])
        .unwrap();
    writer.commit_txg().unwrap();
    let image = writer.into_device().into_inner();
    let mut child = Command::new("python3")
        .arg("tests/guest_sync/run.py")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&image).unwrap();
    assert!(child.wait().unwrap().success());
}

/// Loads the fixture key over `/dev/zfs`, writes and fsyncs a file on an encrypted
/// child dataset, kills the VM, verifies after a fresh boot, then checks the image
/// with OpenZFS `zdb -e -bbcc` and `zdb -e -d` and reads the file back through
/// OpenZFS. The keys are the test-only ones `curie-zfs-oracle generate` writes
/// next to the images. Also requires gcc, OpenZFS `zdb`, `curie-zfs-oracle`
/// (or `CURIE_ZFS_ORACLE`) and `MOSS_ZFS_ORACLE_DIR` (default
/// `/tmp/curie-zfs-oracle-fixtures-v2`).
#[test]
#[ignore = "requires Firecracker, OpenZFS fixtures and a built x86_64 Moss kernel"]
fn guest_encrypted_child_survives_restart() {
    let fixtures = std::env::var("MOSS_ZFS_ORACLE_DIR")
        .unwrap_or_else(|_| String::from("/tmp/curie-zfs-oracle-fixtures-v2"));
    let fixtures = std::path::Path::new(&fixtures);
    for (pool, format, key) in [
        ("encraw", "raw", "encrypted-raw.key"),
        ("encpass", "pass", "encrypted-passphrase.txt"),
    ] {
        let out =
            std::env::temp_dir().join(format!("moss-zfs-enc-out-{}-{pool}", std::process::id()));
        std::fs::create_dir_all(&out).unwrap();
        let status = Command::new("python3")
            .arg("tests/guest_sync/enc_run.py")
            .arg(fixtures)
            .arg(pool)
            .arg(format!("{pool}/child"))
            .arg(format)
            .arg(fixtures.join(key))
            .arg(&out)
            .status()
            .unwrap();
        assert!(status.success(), "{pool}: guest phases failed");
        for args in [&["-bbcc"][..], &["-d"][..]] {
            let zdb = Command::new("zdb")
                .args(["-e", "-p"])
                .arg(&out)
                .args(args)
                .arg(pool)
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&zdb.stdout);
            assert!(zdb.status.success(), "{pool}: zdb {args:?} failed:\n{text}");
            if args == ["-bbcc"] {
                assert!(
                    text.contains("No leaks"),
                    "{pool}: zdb reported leaks:\n{text}"
                );
            }
        }
        openzfs_reads_sentinel(&out, pool, format, &fixtures.join(key));
        std::fs::remove_dir_all(&out).unwrap();
    }
}

/// What `enc_init.c` writes to `/pool/moss-sentinel` on the encrypted child.
const SENTINEL: &[u8] = b"moss-encrypted-zfs-restart";

/// Reads the guest-written sentinel back through OpenZFS on the host, once with
/// `zdb -K ... -r` and once with `zfs load-key` and `zfs mount -a` inside the
/// unprivileged `curie-zfs-oracle` VM, which also scrubs the pool.
fn openzfs_reads_sentinel(out: &std::path::Path, pool: &str, format: &str, key: &std::path::Path) {
    // zdb takes a raw key as a file path and a passphrase as the argument itself.
    let key_arg = if format == "raw" {
        key.as_os_str().to_owned()
    } else {
        std::fs::read_to_string(key).unwrap().trim_end().into()
    };
    let copy = out.join("sentinel");
    let zdb = Command::new("zdb")
        .args(["-e", "-p"])
        .arg(out)
        .arg("-K")
        .arg(key_arg)
        .args(["-r", &format!("{pool}/child"), "moss-sentinel"])
        .arg(&copy)
        .output()
        .unwrap();
    assert!(
        zdb.status.success(),
        "{pool}: zdb -r failed:\n{}",
        String::from_utf8_lossy(&zdb.stderr)
    );
    assert_eq!(std::fs::read(&copy).unwrap(), SENTINEL, "{pool}: zdb -r");

    let oracle = std::env::var("CURIE_ZFS_ORACLE").unwrap_or_else(|_| "curie-zfs-oracle".into());
    let report = out.join("verify-report.json");
    let mut cmd = Command::new(oracle);
    cmd.arg("verify")
        .arg(out.join(format!("{pool}.img")))
        .args(["--pool-name", pool])
        .arg("--out")
        .arg(&report);
    if format == "raw" {
        cmd.arg("--key").arg(key);
    } else {
        cmd.arg("--passphrase")
            .arg(std::fs::read_to_string(key).unwrap().trim_end());
    }
    let status = cmd.stdout(Stdio::null()).status().unwrap();
    let report = std::fs::read_to_string(&report).unwrap_or_default();
    assert!(
        status.success(),
        "{pool}: curie-zfs-oracle verify failed:\n{report}"
    );
    let digest: String = moss_zfs::checksum::sha256_digest(SENTINEL)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let entry = report
        .split("\"path\": ")
        .find(|e| e.starts_with("\"child/moss-sentinel\""))
        .unwrap_or_else(|| panic!("{pool}: OpenZFS mount lacks child/moss-sentinel"));
    assert!(
        entry.contains(&format!("\"sha256\": \"{digest}\"")),
        "{pool}: OpenZFS read different sentinel bytes:\n{entry}"
    );
    println!("{pool}: OpenZFS zdb -r and zfs load-key read back sha256 {digest}");
}
