//! Build `cargo build --release --target x86_64-unknown-none` at the kernel root, then run
//! `cargo test --manifest-path crates/moss-zfs/Cargo.toml --target x86_64-unknown-linux-gnu --test guest_sync -- --ignored --nocapture`.
//! Requires KVM, Firecracker, Python 3, binutils and mkfs.ext4.

use moss_zfs as zfs_root;
use moss_zfs::DatasetKey;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

mod common;

struct ZeroizeBytes(Vec<u8>);

impl ZeroizeBytes {
    fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for ZeroizeBytes {
    fn drop(&mut self) {
        self.0.fill(0);
        core::hint::black_box(&self.0);
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

struct TempKeyFile {
    path: PathBuf,
    len: usize,
}

impl TempKeyFile {
    fn create(path: PathBuf, bytes: &[u8]) -> Self {
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&path).unwrap();
        file.write_all(bytes).unwrap();
        file.sync_all().unwrap();
        Self {
            path,
            len: bytes.len(),
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempKeyFile {
    fn drop(&mut self) {
        if let Ok(mut file) = OpenOptions::new().write(true).open(&self.path) {
            let zeros = vec![0u8; self.len];
            let _ = file.seek(SeekFrom::Start(0));
            let _ = file.write_all(&zeros);
            let _ = file.sync_all();
        }
        let _ = fs::remove_file(&self.path);
    }
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut buf)
        .unwrap();
    buf
}

fn generate_child_key_bytes(format: &str) -> ZeroizeBytes {
    match format {
        "raw" => ZeroizeBytes(random_bytes::<32>().to_vec()),
        "pass" => {
            let entropy = random_bytes::<16>();
            let mut hex = Vec::with_capacity(32);
            for byte in entropy {
                hex.extend_from_slice(format!("{byte:02x}").as_bytes());
            }
            ZeroizeBytes(hex)
        }
        other => panic!("unsupported encryption format: {other}"),
    }
}

fn dataset_key_from_bytes<'a>(format: &str, bytes: &'a [u8]) -> DatasetKey<'a> {
    if format == "raw" {
        DatasetKey::Raw(bytes)
    } else {
        let end = bytes
            .iter()
            .position(|&b| b == b'\n' || b == b'\r')
            .unwrap_or(bytes.len());
        DatasetKey::Passphrase(&bytes[..end])
    }
}

fn rekey_child_image(
    image: Vec<u8>,
    dataset: &str,
    old_key: DatasetKey<'_>,
    new_key: DatasetKey<'_>,
) -> Vec<u8> {
    let mut writer = moss_zfs::ZfsDatasetWriter::open_with_key(
        moss_zfs::VecDevice::new(image),
        dataset,
        old_key,
    )
    .expect("open child dataset with fixture key");
    writer
        .change_key(new_key)
        .expect("re-key child dataset with fresh random key");
    let rekeyed = writer.into_device().into_inner();
    assert!(
        moss_zfs::ZfsDatasetWriter::open_with_key(
            moss_zfs::VecDevice::new(rekeyed.clone()),
            dataset,
            old_key,
        )
        .is_err(),
        "{dataset}: old fixture key unexpectedly still opens re-keyed child"
    );
    let _ = moss_zfs::ZfsDatasetWriter::open_with_key(
        moss_zfs::VecDevice::new(rekeyed.clone()),
        dataset,
        new_key,
    )
    .expect("re-keyed child must reopen under fresh random key");
    rekeyed
}

fn enc_run_args(
    fixtures: &Path,
    pool: &str,
    dataset: &str,
    format: &str,
    child_key_file: &Path,
    out_dir: &Path,
    old_key_file: &Path,
) -> Vec<OsString> {
    vec![
        OsString::from("tests/guest_sync/enc_run.py"),
        fixtures.as_os_str().to_owned(),
        OsString::from(pool),
        OsString::from(dataset),
        OsString::from(format),
        child_key_file.as_os_str().to_owned(),
        out_dir.as_os_str().to_owned(),
        old_key_file.as_os_str().to_owned(),
    ]
}

fn verify_oracle_args(
    image: &Path,
    pool: &str,
    format: &str,
    root_key_file: &Path,
    child_dataset: &str,
    child_key_file: &Path,
    report_path: &Path,
) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("verify"),
        image.as_os_str().to_owned(),
        OsString::from("--pool-name"),
        OsString::from(pool),
        OsString::from("--out"),
        report_path.as_os_str().to_owned(),
    ];
    if format == "raw" {
        args.push(OsString::from("--key"));
        args.push(root_key_file.as_os_str().to_owned());
    } else {
        args.push(OsString::from("--passphrase-file"));
        args.push(root_key_file.as_os_str().to_owned());
    }
    args.push(OsString::from("--child-key"));
    args.push(OsString::from(format!(
        "{child_dataset}={}",
        child_key_file.display()
    )));
    args
}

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

/// Re-keys the child dataset under a fresh random key on each run, loads that
/// key over `/dev/zfs`, writes and fsyncs a file on the encrypted child, kills
/// the VM, verifies after a fresh boot (and verifies the old fixture key fails),
/// then checks the image with OpenZFS `zdb -e -bbcc` and `zdb -e -d` and reads
/// the file back through OpenZFS (`zdb -K -r` and `curie-zfs-oracle verify
/// --child-key`). Requires gcc, OpenZFS `zdb`, `curie-zfs-oracle` (or
/// `CURIE_ZFS_ORACLE`) and `MOSS_ZFS_ORACLE_DIR` (default
/// `/tmp/curie-zfs-oracle-fixtures-v2`).
#[test]
#[ignore = "requires Firecracker, OpenZFS fixtures and a built x86_64 Moss kernel"]
fn guest_encrypted_child_survives_restart() {
    let fixtures = std::env::var("MOSS_ZFS_ORACLE_DIR")
        .unwrap_or_else(|_| String::from("/tmp/curie-zfs-oracle-fixtures-v2"));
    let fixtures = Path::new(&fixtures);
    for (pool, format, key_name) in [
        ("encraw", "raw", "encrypted-raw.key"),
        ("encpass", "pass", "encrypted-passphrase.txt"),
    ] {
        let out =
            std::env::temp_dir().join(format!("moss-zfs-enc-out-{}-{pool}", std::process::id()));
        let staged_fixtures = out.join("fixtures");
        fs::create_dir_all(&staged_fixtures).unwrap();
        let root_key_path = fixtures.join(key_name);
        let old_key_bytes = fs::read(&root_key_path).unwrap();
        let child_key_bytes = generate_child_key_bytes(format);
        let child_key_file = TempKeyFile::create(
            out.join(format!("{pool}-child.key")),
            child_key_bytes.as_slice(),
        );

        let child_dataset = format!("{pool}/child");
        let orig_img = fs::read(fixtures.join(format!("{pool}.img"))).unwrap();
        let rekeyed_img = rekey_child_image(
            orig_img,
            &child_dataset,
            dataset_key_from_bytes(format, &old_key_bytes),
            dataset_key_from_bytes(format, child_key_bytes.as_slice()),
        );
        fs::write(staged_fixtures.join(format!("{pool}.img")), rekeyed_img).unwrap();
        fs::copy(
            fixtures.join("manifest.json"),
            staged_fixtures.join("manifest.json"),
        )
        .unwrap();

        let status = Command::new("python3")
            .args(enc_run_args(
                &staged_fixtures,
                pool,
                &child_dataset,
                format,
                child_key_file.path(),
                &out,
                &root_key_path,
            ))
            .status()
            .unwrap();
        assert!(status.success(), "{pool}: guest phases failed");
        for args in [&["-bbcc"][..], &["-d"][..]] {
            let zdb = Command::new("zdb")
                .args(["-e", "-U", "/dev/null", "-p"])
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
        openzfs_reads_sentinel(
            &out,
            pool,
            format,
            &root_key_path,
            child_key_file.path(),
            child_key_bytes.as_slice(),
        );
        drop(child_key_file);
        fs::remove_dir_all(&out).unwrap();
    }
}

/// What `enc_init.c` writes to `/pool/moss-sentinel` on the encrypted child.
const SENTINEL: &[u8] = b"moss-encrypted-zfs-restart";

fn report_contains_secret(report: &str, format: &str, secret_bytes: &[u8]) -> bool {
    if format == "raw" {
        let hex: String = secret_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let lower = report.to_ascii_lowercase();
        lower.contains(&hex)
    } else {
        let text = String::from_utf8_lossy(secret_bytes);
        report.contains(text.trim_end())
    }
}

/// Runs `zdb -K <key> -r` expecting OpenZFS to reject the key for `child_dataset`.
/// Uses a bounded wait because OpenZFS 2.4.5 `zdb` can deadlock in `futex_do_wait`
/// on the error path after printing `couldn't load encryption key for ...: Permission denied`
/// (reproduced on the untouched oracle fixtures as well).
fn assert_zdb_rejects_old_key(
    out: &Path,
    child_dataset: &str,
    file_name: &str,
    key_arg: OsString,
    copy_old: &Path,
) {
    let stderr_path = out.join("zdb-old-key.stderr");
    let stderr_file = File::create(&stderr_path).unwrap();
    let mut child = Command::new("zdb")
        .args(["-e", "-U", "/dev/null", "-p"])
        .arg(out)
        .arg("-K")
        .arg(key_arg)
        .args(["-r", child_dataset, file_name])
        .arg(copy_old)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .unwrap();

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut timed_out = false;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            timed_out = true;
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };

    let stderr = fs::read_to_string(&stderr_path).unwrap_or_default();
    let _ = fs::remove_file(&stderr_path);
    if let Some(st) = status {
        assert!(
            !st.success(),
            "{child_dataset}: zdb -r unexpectedly accepted the old fixture key"
        );
    }
    assert!(
        !copy_old.exists(),
        "{child_dataset}: zdb -r unexpectedly created output file under old fixture key"
    );
    let expected = format!("couldn't load encryption key for {child_dataset}: Permission denied");
    assert!(
        stderr.contains(&expected),
        "{child_dataset}: zdb -r did not reject old key as expected (timed_out={timed_out}):\n{stderr}"
    );
}

/// Reads the guest-written sentinel back through OpenZFS on the host, once with
/// `zdb -K ... -r` (also asserting the old fixture key is rejected) and once
/// with `zfs load-key` (root + `--child-key`) and `zfs mount -a` inside the
/// unprivileged `curie-zfs-oracle` VM, which also scrubs the pool.
fn openzfs_reads_sentinel(
    out: &Path,
    pool: &str,
    format: &str,
    root_key: &Path,
    child_key: &Path,
    child_key_bytes: &[u8],
) {
    // zdb takes a raw key as a file path and a passphrase as the argument itself.
    let key_arg_for = |path: &Path| -> OsString {
        if format == "raw" {
            path.as_os_str().to_owned()
        } else {
            fs::read_to_string(path).unwrap().trim_end().into()
        }
    };
    let child_dataset = format!("{pool}/child");
    let copy = out.join("sentinel");
    let zdb = Command::new("zdb")
        .args(["-e", "-U", "/dev/null", "-p"])
        .arg(out)
        .arg("-K")
        .arg(key_arg_for(child_key))
        .args(["-r", &child_dataset, "moss-sentinel"])
        .arg(&copy)
        .output()
        .unwrap();
    assert!(
        zdb.status.success(),
        "{pool}: zdb -r with random child key failed (exit {:?})",
        zdb.status.code()
    );
    assert_eq!(fs::read(&copy).unwrap(), SENTINEL, "{pool}: zdb -r");

    let copy_old = out.join("sentinel-old-key");
    assert_zdb_rejects_old_key(
        out,
        &child_dataset,
        "moss-sentinel",
        key_arg_for(root_key),
        &copy_old,
    );

    let oracle = std::env::var("CURIE_ZFS_ORACLE").unwrap_or_else(|_| "curie-zfs-oracle".into());
    let report_path = out.join("verify-report.json");
    let status = Command::new(oracle)
        .args(verify_oracle_args(
            &out.join(format!("{pool}.img")),
            pool,
            format,
            root_key,
            &child_dataset,
            child_key,
            &report_path,
        ))
        .stdout(Stdio::null())
        .status()
        .unwrap();
    let report = fs::read_to_string(&report_path).unwrap_or_default();
    assert!(
        !report_contains_secret(&report, format, child_key_bytes),
        "{pool}: verify-report.json leaked random child key material"
    );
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
    println!("{pool}: OpenZFS zdb -r and zfs load-key (--child-key) read back sha256 {digest}");
}

#[test]
fn temp_key_file_sets_0600_and_cleans_up_on_drop() {
    let dir = std::env::temp_dir().join(format!("moss-zfs-key-test-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("child.key");
    let secret = b"0123456789abcdef0123456789abcdef";
    let guard = TempKeyFile::create(path.clone(), secret);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    assert_eq!(fs::read(&path).unwrap(), secret);
    drop(guard);
    assert!(!path.exists(), "temp key file must be removed on drop");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn random_keys_are_distinct_and_non_empty() {
    let raw_a = generate_child_key_bytes("raw");
    let raw_b = generate_child_key_bytes("raw");
    assert_eq!(raw_a.as_slice().len(), 32);
    assert_eq!(raw_b.as_slice().len(), 32);
    assert_ne!(raw_a.as_slice(), raw_b.as_slice());

    let pass_a = generate_child_key_bytes("pass");
    let pass_b = generate_child_key_bytes("pass");
    assert_eq!(pass_a.as_slice().len(), 32);
    assert_eq!(pass_b.as_slice().len(), 32);
    assert_ne!(pass_a.as_slice(), pass_b.as_slice());
    assert!(pass_a.as_slice().iter().all(|b| b.is_ascii_hexdigit()));
    assert!(pass_b.as_slice().iter().all(|b| b.is_ascii_hexdigit()));
}

#[test]
fn verify_command_args_never_embed_child_key() {
    let child_raw = ZeroizeBytes((0u8..32).collect());
    let child_raw_hex: String = child_raw
        .as_slice()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let child_pass = generate_child_key_bytes("pass");
    let child_pass_str = std::str::from_utf8(child_pass.as_slice()).unwrap();

    let dir = Path::new("/tmp/fake-stage");
    let enc_args = enc_run_args(
        dir,
        "encraw",
        "encraw/child",
        "raw",
        &dir.join("child.key"),
        &dir.join("out"),
        &dir.join("old.key"),
    );
    assert!(
        enc_args
            .iter()
            .all(|a| !a.to_string_lossy().contains(&child_raw_hex))
    );
    assert_eq!(enc_args.len(), 8);

    let oracle_raw = verify_oracle_args(
        &dir.join("encraw.img"),
        "encraw",
        "raw",
        &dir.join("root.key"),
        "encraw/child",
        &dir.join("child.key"),
        &dir.join("report.json"),
    );
    assert!(
        oracle_raw
            .iter()
            .any(|a| a == &OsString::from("encraw/child=/tmp/fake-stage/child.key"))
    );
    assert!(
        oracle_raw
            .iter()
            .all(|a| !a.to_string_lossy().contains(&child_raw_hex))
    );

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let tmp_dir = TempDirGuard(
        std::env::temp_dir().join(format!("moss-zfs-verify-args-{}", std::process::id())),
    );
    fs::create_dir_all(&tmp_dir.0).unwrap();
    let root_pass_file = TempKeyFile::create(
        tmp_dir.0.join("encrypted-passphrase.txt"),
        b"fixture-root-passphrase\n",
    );

    let oracle_pass = verify_oracle_args(
        &dir.join("encpass.img"),
        "encpass",
        "pass",
        root_pass_file.path(),
        "encpass/child",
        &dir.join("pass-child.key"),
        &dir.join("report.json"),
    );
    let pass_flag_idx = oracle_pass
        .iter()
        .position(|a| a == &OsString::from("--passphrase-file"))
        .expect("oracle_pass must include --passphrase-file");
    assert_eq!(
        oracle_pass.get(pass_flag_idx + 1),
        Some(&root_pass_file.path().as_os_str().to_owned())
    );
    assert!(
        oracle_pass
            .iter()
            .all(|a| a != &OsString::from("--passphrase"))
    );
    assert!(
        oracle_pass
            .iter()
            .all(|a| !a.to_string_lossy().contains("fixture-root-passphrase"))
    );
    assert!(
        oracle_pass
            .iter()
            .any(|a| a == &OsString::from("encpass/child=/tmp/fake-stage/pass-child.key"))
    );
    assert!(
        oracle_pass
            .iter()
            .all(|a| !a.to_string_lossy().contains(child_pass_str))
    );
    drop(root_pass_file);
    drop(tmp_dir);
}

#[test]
#[ignore = "requires OpenZFS fixtures and host zdb"]
fn rekey_child_image_passes_openzfs_zdb() {
    let fixtures = std::env::var("MOSS_ZFS_ORACLE_DIR")
        .unwrap_or_else(|_| String::from("/tmp/curie-zfs-oracle-fixtures-v2"));
    let fixtures = Path::new(&fixtures);
    for (pool, format, key_name) in [
        ("encraw", "raw", "encrypted-raw.key"),
        ("encpass", "pass", "encrypted-passphrase.txt"),
    ] {
        let out = std::env::temp_dir().join(format!(
            "moss-zfs-rekey-check-{}-{pool}",
            std::process::id()
        ));
        fs::create_dir_all(&out).unwrap();
        let root_key_path = fixtures.join(key_name);
        let old_key_bytes = fs::read(&root_key_path).unwrap();
        let child_key_bytes = generate_child_key_bytes(format);
        let child_key_file = TempKeyFile::create(
            out.join(format!("{pool}-child.key")),
            child_key_bytes.as_slice(),
        );
        let child_dataset = format!("{pool}/child");
        let orig_img = fs::read(fixtures.join(format!("{pool}.img"))).unwrap();
        let rekeyed_img = rekey_child_image(
            orig_img,
            &child_dataset,
            dataset_key_from_bytes(format, &old_key_bytes),
            dataset_key_from_bytes(format, child_key_bytes.as_slice()),
        );
        fs::write(out.join(format!("{pool}.img")), rekeyed_img).unwrap();

        for args in [&["-bbcc"][..], &["-d"][..]] {
            let zdb = Command::new("zdb")
                .args(["-e", "-U", "/dev/null", "-p"])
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

        let key_arg_for = |path: &Path| -> OsString {
            if format == "raw" {
                path.as_os_str().to_owned()
            } else {
                fs::read_to_string(path).unwrap().trim_end().into()
            }
        };
        let copy_new = out.join("child_secret.new");
        let zdb_new = Command::new("zdb")
            .args(["-e", "-U", "/dev/null", "-p"])
            .arg(&out)
            .arg("-K")
            .arg(key_arg_for(child_key_file.path()))
            .args(["-r", &child_dataset, "child_secret.bin"])
            .arg(&copy_new)
            .output()
            .unwrap();
        assert!(
            zdb_new.status.success(),
            "{pool}: zdb -r with random child key failed (exit {:?})",
            zdb_new.status.code()
        );
        assert_eq!(fs::metadata(&copy_new).unwrap().len(), 65536);

        let copy_old = out.join("child_secret.old");
        assert_zdb_rejects_old_key(
            &out,
            &child_dataset,
            "child_secret.bin",
            key_arg_for(&root_key_path),
            &copy_old,
        );

        drop(child_key_file);
        fs::remove_dir_all(&out).unwrap();
    }
}
