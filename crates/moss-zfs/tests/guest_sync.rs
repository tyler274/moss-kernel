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
