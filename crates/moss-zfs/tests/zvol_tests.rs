//! Standalone host, Miri Tree Borrows, and Kani verification harness for
//! `crates/moss-zfs/src/zvol.rs` (loaded via `#[path]` without editing
//! `crates/moss-zfs/src/lib.rs`, which Track 18M wires).

#![forbid(unsafe_code)]

extern crate alloc;

#[path = "../src/zvol.rs"]
mod zvol;

use alloc::string::String;
use zvol::{
    DMU_OST_ZVOL, DMU_OT_ZVOL, DMU_OT_ZVOL_PROP, SECTOR_SIZE, ZVOL_DEFAULT_BLOCKSIZE, ZVOL_OBJ,
    ZVOL_OLD_MAX_BLOCKSIZE, ZVOL_ZAP_OBJ, ZvolDevice, ZvolDmuMetadata, ZvolError, ZvolMode,
    compute_thick_refreservation, parse_create_volume_args, parse_size_bytes, split_zvol_dataset,
    validate_volblocksize, validate_volsize, zvol_dev_path, zvol_snap_dev_path,
};

#[test]
fn zvol_openzfs_constants_and_dmu_metadata_roundtrip() {
    assert_eq!(DMU_OT_ZVOL, 23);
    assert_eq!(DMU_OT_ZVOL_PROP, 24);
    assert_eq!(DMU_OST_ZVOL, 3);
    assert_eq!(ZVOL_OBJ, 1);
    assert_eq!(ZVOL_ZAP_OBJ, 2);
    assert_eq!(ZVOL_DEFAULT_BLOCKSIZE, 16_384);
    assert_eq!(SECTOR_SIZE, 512);

    let meta = ZvolDmuMetadata::new(64 * 1024, 16 * 1024, false).expect("valid metadata");
    assert_eq!(meta.datablkszsec(), 32);
    let pairs = meta.encode_zap_pairs();
    let decoded = ZvolDmuMetadata::decode_zap_pairs(&pairs, 16 * 1024).expect("decode metadata");
    assert_eq!(decoded, meta);

    assert_eq!(
        ZvolDmuMetadata::decode_zap_pairs(&[(String::from("wce"), 1)], 16 * 1024),
        Err(ZvolError::InvalidMetadata("missing ZVOL 'size' ZAP key"))
    );
}

#[test]
fn zvol_size_and_create_args_parsing() {
    assert_eq!(parse_size_bytes("512"), Ok(512));
    assert_eq!(parse_size_bytes("16K"), Ok(16 * 1024));
    assert_eq!(parse_size_bytes("4MiB"), Ok(4 * 1024 * 1024));
    assert_eq!(parse_size_bytes("1g"), Ok(1024 * 1024 * 1024));
    assert!(parse_size_bytes("").is_err());
    assert!(parse_size_bytes("10Z").is_err());
    assert!(parse_size_bytes("99999999999999999999999").is_err());
    assert!(parse_size_bytes("16E").is_err());

    let sparse = parse_create_volume_args(&[
        "-s",
        "-p",
        "-b",
        "8K",
        "-o",
        "volmode=dev",
        "-o",
        "compression=lz4",
        "-V",
        "1M",
        "tank/vms/disk0",
    ])
    .expect("sparse create spec");
    assert_eq!(sparse.pool, "tank");
    assert_eq!(sparse.volume, "vms/disk0");
    assert_eq!(sparse.volsize, 1024 * 1024);
    assert_eq!(sparse.volblocksize, 8 * 1024);
    assert!(sparse.sparse);
    assert!(sparse.create_parents);
    assert_eq!(sparse.volmode, ZvolMode::Dev);
    assert_eq!(sparse.compression.as_deref(), Some("lz4"));
    assert_eq!(sparse.effective_refreservation(), Ok(0));

    let thick =
        parse_create_volume_args(&["-V256K", "tank/swap0"]).expect("thick create spec default bs");
    assert!(!thick.sparse);
    assert_eq!(thick.volblocksize, ZVOL_DEFAULT_BLOCKSIZE);
    let expected_res =
        compute_thick_refreservation(256 * 1024, ZVOL_DEFAULT_BLOCKSIZE).expect("thick res");
    assert!(expected_res > 256 * 1024);
    assert_eq!(thick.effective_refreservation(), Ok(expected_res));

    // Misaligned / zero / snapshot target / bad prop must fail cleanly.
    assert!(parse_create_volume_args(&["-V", "0", "tank/v"]).is_err());
    assert!(parse_create_volume_args(&["-b", "16K", "-V", "20K", "tank/v"]).is_err());
    assert!(parse_create_volume_args(&["-V", "16K", "tank/v@snap"]).is_err());
    assert!(parse_create_volume_args(&["-V", "16K", "tank/../evil"]).is_err());
    assert!(parse_create_volume_args(&["-o", "unknown=1", "-V", "16K", "tank/v"]).is_err());
}

#[test]
fn zvol_validation_and_path_traversal_rejection() {
    assert_eq!(
        validate_volblocksize(256, false, ZVOL_OLD_MAX_BLOCKSIZE),
        Err(ZvolError::InvalidVolblocksize(256))
    );
    assert_eq!(
        validate_volblocksize(12 * 1024, false, ZVOL_OLD_MAX_BLOCKSIZE),
        Err(ZvolError::InvalidVolblocksize(12 * 1024))
    );
    assert_eq!(
        validate_volblocksize(256 * 1024, false, 1024 * 1024),
        Err(ZvolError::LargeBlocksDisabled(256 * 1024))
    );
    assert!(validate_volblocksize(256 * 1024, true, 1024 * 1024).is_ok());
    assert_eq!(
        validate_volblocksize(2 * 1024 * 1024, true, 1024 * 1024),
        Err(ZvolError::VolblocksizeTooLarge {
            volblocksize: 2 * 1024 * 1024,
            max_recordsize: 1024 * 1024,
        })
    );
    assert_eq!(validate_volsize(0, 16_384), Err(ZvolError::ZeroVolsize));
    assert_eq!(
        validate_volsize(16_385, 16_384),
        Err(ZvolError::UnalignedVolsize {
            volsize: 16_385,
            volblocksize: 16_384,
        })
    );

    assert_eq!(
        zvol_dev_path("tank", "vol0"),
        Ok(String::from("/dev/zvol/tank/vol0"))
    );
    assert_eq!(
        zvol_snap_dev_path("tank", "nested/vol0", "s1"),
        Ok(String::from("/dev/zvol/tank/nested/vol0@s1"))
    );
    assert_eq!(
        split_zvol_dataset("tank/a/b@snap1"),
        Ok(("tank", "a/b", Some("snap1")))
    );
    for bad in [
        "",
        "tank",
        "tank/",
        "tank//v",
        "tank/../v",
        "tank/v@a@b",
        "tank/v\0x",
    ] {
        assert!(
            split_zvol_dataset(bad).is_err(),
            "expected reject for {bad:?}"
        );
    }
}

#[test]
fn zvol_thick_reservation_and_sparse_rw_zero_hole_preservation() {
    let thick_spec = parse_create_volume_args(&["-b", "4K", "-V", "16K", "tank/thick"]).unwrap();
    let need = thick_spec.effective_refreservation().unwrap();
    assert_eq!(
        ZvolDevice::new(thick_spec.clone(), need - 1, false).unwrap_err(),
        ZvolError::NoSpace {
            required: need,
            available: need - 1,
        }
    );
    let _ok = ZvolDevice::new(thick_spec, need, false).expect("exact reservation succeeds");

    let sparse_spec =
        parse_create_volume_args(&["-s", "-b", "4K", "-V", "32K", "tank/sparse"]).unwrap();
    let mut dev = ZvolDevice::new(sparse_spec, 0, false).expect("sparse ignores free space");
    assert!(dev.is_sparse());

    // All-zero writes to unallocated holes do not allocate blocks.
    assert_eq!(dev.write_at(0, &[0u8; 4096]), Ok(4096));
    assert_eq!(dev.stats().total_unique_blocks, 0);
    assert_eq!(dev.stats().referenced_bytes, 0);

    // Unaligned write crossing a block boundary allocates only touched blocks.
    let pattern = [0xA5u8; 2048];
    assert_eq!(dev.write_at(3072, &pattern), Ok(2048));
    assert_eq!(dev.stats().total_unique_blocks, 2);
    assert_eq!(dev.stats().referenced_bytes, 8192);

    let mut out = [0xFFu8; 4096];
    assert_eq!(dev.read_at(2048, &mut out), Ok(4096));
    assert!(out[..1024].iter().all(|&b| b == 0));
    assert!(out[1024..3072].iter().all(|&b| b == 0xA5));
    assert!(out[3072..].iter().all(|&b| b == 0));

    // OOB and overflow refused cleanly.
    assert!(dev.read_at(32 * 1024, &mut out[..1]).is_err());
    assert_eq!(
        dev.write_at(u64::MAX, &[1u8; 2]),
        Err(ZvolError::InvalidRange)
    );
    assert!(dev.check_invariants());
}

#[test]
fn zvol_cow_snapshots_trim_discard_resize_and_readonly() {
    let spec = parse_create_volume_args(&["-s", "-b", "4K", "-V", "16K", "tank/vm0"]).unwrap();
    let mut dev = ZvolDevice::new(spec, 0, false).unwrap();

    // Populate blocks 0 and 1.
    let b0 = [0x11u8; 4096];
    let b1 = [0x22u8; 4096];
    dev.write_at(0, &b0).unwrap();
    dev.write_at(4096, &b1).unwrap();

    // Snapshot shares both blocks in O(1) per block.
    dev.create_snapshot("s1").unwrap();
    assert_eq!(dev.create_snapshot("s1"), Err(ZvolError::SnapshotExists));
    assert_eq!(dev.snapshot_names(), vec![String::from("s1")]);
    let st_snap = dev.stats();
    assert_eq!(st_snap.shared_head_blocks, 2);
    assert_eq!(st_snap.total_unique_blocks, 2);
    assert_eq!(st_snap.unique_head_bytes, 0);

    // Mutate block 0 on head -> CoW clone creates a 3rd unique block; snapshot stays intact.
    dev.write_at(0, &[0x99u8; 4096]).unwrap();
    let st_cow = dev.stats();
    assert_eq!(st_cow.shared_head_blocks, 1);
    assert_eq!(st_cow.total_unique_blocks, 3);
    assert_eq!(st_cow.unique_head_bytes, 4096);

    let mut view = dev.open_snapshot_view("s1").unwrap();
    assert_eq!(view.dev_path(), "/dev/zvol/tank/vm0@s1");
    assert_eq!(view.write_at(0, &[1u8; 4]), Err(ZvolError::ReadOnly));
    assert_eq!(view.trim_discard(0, 4096), Err(ZvolError::ReadOnly));
    let mut snap_buf = [0u8; 4096];
    view.read_at(0, &mut snap_buf).unwrap();
    assert_eq!(snap_buf, b0);

    // Full-block discard on block 1 frees head reference without corrupting snapshot s1.
    assert_eq!(dev.trim_discard(4096, 4096), Ok(4096));
    let mut zero_check = [0xFFu8; 4096];
    dev.read_at(4096, &mut zero_check).unwrap();
    assert!(zero_check.iter().all(|&b| b == 0));
    view.read_at(4096, &mut snap_buf).unwrap();
    assert_eq!(snap_buf, b1);

    // Partial-block discard on block 0 zeroes only the discarded slice.
    assert_eq!(dev.trim_discard(1024, 512), Ok(512));
    let mut partial = [0u8; 4096];
    dev.read_at(0, &mut partial).unwrap();
    assert!(partial[..1024].iter().all(|&b| b == 0x99));
    assert!(partial[1024..1536].iter().all(|&b| b == 0));
    assert!(partial[1536..].iter().all(|&b| b == 0x99));

    // Held snapshot refuses destroy with Busy until released.
    dev.set_snapshot_hold("s1", true).unwrap();
    assert_eq!(dev.destroy_snapshot("s1"), Err(ZvolError::Busy));
    dev.set_snapshot_hold("s1", false).unwrap();
    dev.destroy_snapshot("s1").unwrap();
    assert!(!dev.has_snapshot("s1"));

    // Shrink drops out-of-range head blocks; read-only refuses mutations.
    dev.write_at(12 * 1024, &[0x77u8; 4096]).unwrap();
    dev.resize(8 * 1024, 0).unwrap();
    assert_eq!(dev.volsize(), 8 * 1024);
    assert!(dev.check_invariants());
    dev.set_readonly(true);
    assert_eq!(dev.write_at(0, &[0x01]), Err(ZvolError::ReadOnly));
    assert_eq!(dev.trim_discard(0, 512), Err(ZvolError::ReadOnly));
    assert_eq!(dev.resize(16 * 1024, 0), Err(ZvolError::ReadOnly));
}
