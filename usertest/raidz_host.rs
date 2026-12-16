//! Run with `rustc --edition=2024 --test usertest/raidz_host.rs --extern moss_zfs=...`.
//! Set MOSS_ZFS_M5B_ORACLE_DIR to the directory containing the RAIDZ1 oracle images.

#[path = "../src/drivers/fs/zfs/vdev.rs"]
mod vdev;

use moss_zfs::{DatasetKey, SliceDevice, ZplFilesystem, checksum::sha256_digest};
use vdev::SharedDev;

#[test]
fn single_leaf_keeps_direct_access() {
    use moss_zfs::BlockDevice;
    let leaf = SharedDev::Leaf(std::sync::Arc::new(SliceDevice::new(b"012345")));
    let mut buf = [0; 3];
    leaf.clone().read_at(2, &mut buf).unwrap();
    assert_eq!(&buf, b"234");
    assert!(leaf.read_at(4, &mut buf).is_err());
}

#[test]
fn invalid_sources_never_resolve_as_degraded() {
    for source in [
        "raidz:",
        "raidz:vdb",
        "raidz:vdb::vdc",
        "raidz:missing:missing",
        "raidz:unknown:vdb:vdc",
    ] {
        assert!(SharedDev::<SliceDevice>::open_raidz(source, |_| None).is_err());
    }
    assert!(
        SharedDev::<SliceDevice>::open_raidz(
            &format!("raidz:{}vdb", "vdc:".repeat(32)),
            |_| panic!()
        )
        .is_err()
    );
}

#[test]
fn shuffled_and_degraded_vfs_devices_read_the_same_verified_file() {
    let dir = std::path::PathBuf::from(
        std::env::var_os("MOSS_ZFS_M5B_ORACLE_DIR").expect("RAIDZ1 oracle fixture directory"),
    );
    let disks = [0, 1, 2].map(|i| std::fs::read(dir.join(format!("raidz1-d{i}.img"))).unwrap());
    let resolve = |name: &str| match name {
        "vdb" => Some(SliceDevice::new(&disks[0])),
        "vdc" => Some(SliceDevice::new(&disks[1])),
        "vdd" => Some(SliceDevice::new(&disks[2])),
        _ => None,
    };
    for source in [
        "raidz:vdd:vdb:vdc",
        "raidz:missing:vdc:vdd",
        "raidz:vdb:missing:vdd",
        "raidz:vdc:vdb:missing",
    ] {
        let dev = SharedDev::open_raidz(source, resolve).unwrap();
        let SharedDev::Raidz(v) = &dev else {
            panic!("expected RAIDZ")
        };
        let scan = v.verify_all_leaves_parity().unwrap();
        assert_eq!(scan.is_clean(), !source.contains("missing"));
        assert!(scan.stripes_verified > 0);
        let pool = dev.open_pool().unwrap();
        assert_eq!(pool.name(), "m5b_raidz1");
        let dataset = pool.open_dataset(pool.name(), DatasetKey::None).unwrap();
        let fs = ZplFilesystem::open(&dev, &dataset).unwrap();
        let file = fs
            .read_file_all(fs.resolve_path("/sub/pattern.bin", true).unwrap())
            .unwrap();
        let hash: String = sha256_digest(&file)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            hash,
            "a8f1cabe40297c09275e2e91851ba89479e3799f8e787ff82578f0496d59eb4a"
        );
    }
    for source in [
        "raidz:vdb:vdb:vdd",
        "raidz:vdb:missing:missing",
        "raidz:vdb:vdc:unknown",
    ] {
        assert!(SharedDev::open_raidz(source, resolve).is_err());
    }
}
