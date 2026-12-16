//! Replays every checked-in seed corpus entry through its harness under plain
//! `cargo test`, so CI covers the fuzz code paths without libFuzzer.

use std::{fs, path::Path};

fn replay(target: &str, run: fn(&[u8])) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("corpus")
        .join(target);
    let mut entries: Vec<_> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("missing corpus {}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file())
        .collect();
    entries.sort();
    assert!(!entries.is_empty(), "corpus {target} is empty");
    for path in entries {
        let data = fs::read(&path).unwrap();
        eprintln!("replay {target}: {} ({} bytes)", path.display(), data.len());
        run(&data);
        // Derived inputs: every truncation length class and a bit-flip sweep keep
        // the replay deterministic while reaching error paths beyond the seeds.
        for cut in [0, 1, 7, 64, 511, 512, 1024, data.len() / 2] {
            run(&data[..cut.min(data.len())]);
        }
        let mut flipped = data.clone();
        for i in (0..flipped.len().min(4096)).step_by(13) {
            flipped[i] ^= 0xFF;
            run(&flipped);
            flipped[i] ^= 0xFF;
        }
    }
}

#[test]
fn squashfs_mount_corpus() {
    replay("squashfs_mount", libkernel_fuzz::squashfs_mount);
}

#[test]
fn fat32_mount_corpus() {
    replay("fat32_mount", libkernel_fuzz::fat32_mount);
}

#[test]
fn ext4_mount_corpus() {
    replay("ext4_mount", libkernel_fuzz::ext4_mount);
}

#[test]
fn pci_ecam_corpus() {
    replay("pci_ecam", libkernel_fuzz::pci_ecam);
}
