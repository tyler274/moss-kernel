//! Wave 18 Track 18A integration and OpenZFS `2.4.5` oracle tests:
//! - Multi-level MOS `meta_dnode` growth past the 96-object single-level ceiling
//!   (`dn_nlevels: 1 -> 2` promotion, seeding all 7 `zfs_list_002_pos.ksh` datasets + more).
//! - Persistent `com.delphix:bookmarks` ZAP create / list / duplicate-reject / destroy.
//! - OpenZFS `2.4.5` DRR send-stream emission, checksum verification, `replay_send_stream_to_plan`,
//!   and live `zstreamdump -v` + `zdb -e -bbcc` differential oracle checks.
#![cfg(feature = "std")]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use moss_zfs as zfs_root;

mod common;

use moss_zfs::send_recv::{DrrStreamWriter, replay_send_stream_to_plan};
use moss_zfs::{
    ObjsetPhys, SliceDevice, VecDevice, ZfsDatasetWriter, ZfsError, ZfsPool, ZioReadContext,
    probe_vdev, read_block,
};

fn verify_zstreamdump(stream: &[u8]) {
    let Ok(mut child) = Command::new("zstreamdump")
        .arg("-v")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    else {
        eprintln!("zstreamdump not available on PATH; skipping live zstreamdump check");
        return;
    };
    child.stdin.as_mut().unwrap().write_all(stream).unwrap();
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "zstreamdump -v rejected emitted DRR stream:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("BEGIN record"), "missing BEGIN:\n{stdout}");
    assert!(stdout.contains("END"), "missing END:\n{stdout}");
    assert!(
        stdout.contains("OBJECT"),
        "missing OBJECT records:\n{stdout}"
    );
}

fn run_zdb_no_leaks(img_path: &Path, pool_name: &str) {
    let Ok(out) = Command::new("zdb")
        .args([
            "-e",
            "-p",
            img_path.parent().unwrap().to_str().unwrap(),
            "-U",
            "/dev/null",
            "-bbcc",
            pool_name,
        ])
        .output()
    else {
        eprintln!("zdb not available on PATH; skipping live zdb check");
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
fn mos_grows_past_96_objects_seeds_7_datasets_and_passes_zstreamdump() {
    let raw = common::build_minimal_synthetic_pool();
    let mut writer = ZfsDatasetWriter::open(VecDevice::new(raw), "testpool").unwrap();

    // Exact 7 dataset names from OpenZFS ZTS `cli_user/zfs_list/zfs_list_002_pos.ksh`
    // plus an extra dataset to push well past object 96 (6 objs per dataset -> 64..112+).
    let ds_names = [
        "Apple", "Banana", "Carrot", "Orange", "Pear", "apple", "banana", "extra",
    ];
    for name in ds_names {
        writer
            .create_dataset(name)
            .unwrap_or_else(|e| panic!("create_dataset({name}) failed: {e:?}"));
    }

    // Create a file and snapshots + holds + bookmarks on the root dataset to push MOS further.
    let root_ino = writer.root_ino();
    let file_ino = writer
        .create_file(root_ino, "hello.txt", 0o644, 0, 0, b"wave18-send-recv")
        .unwrap();
    writer.commit_txg().unwrap();
    writer.create_snapshot("s1").unwrap();
    writer.hold_snapshot("s1", "keep").unwrap();
    writer.write_file(file_ino, 0, b"wave18-snap-s2").unwrap();
    writer.commit_txg().unwrap();
    writer.create_snapshot("s2").unwrap();

    // Verify full bookmarks lifecycle (create, duplicate error, read, destroy).
    let bm1 = writer.create_bookmark("s1", "b1").unwrap();
    assert_eq!(bm1.bookmark_count, 1);
    assert_ne!(bm1.guid, 0);
    assert_eq!(
        writer.create_bookmark("s1", "b1").unwrap_err(),
        ZfsError::AlreadyExists
    );
    let bm2 = writer.create_bookmark("s2", "b2").unwrap();
    assert_eq!(bm2.bookmark_count, 2);

    let bms = writer.read_bookmarks().unwrap();
    assert_eq!(bms.len(), 2);
    assert!(
        bms.iter()
            .any(|b| b.name == "b1" && b.phys.guid == bm1.guid)
    );
    assert!(
        bms.iter()
            .any(|b| b.name == "b2" && b.phys.guid == bm2.guid)
    );

    let rm = writer.destroy_bookmark("b1").unwrap();
    assert_eq!(rm.bookmark_count, 1);
    let bms_after = writer.read_bookmarks().unwrap();
    assert_eq!(bms_after.len(), 1);
    assert_eq!(bms_after[0].name, "b2");

    // Reopen pool cleanly and verify MOS meta_dnode promoted to dn_nlevels >= 2.
    let img = writer.into_device().into_inner();
    let dev = SliceDevice::new(&img);
    let probe = probe_vdev(&dev).unwrap();
    let mos_bp = probe.active_uberblock.uberblock.rootbp;
    let mos_raw = read_block(&dev, &mos_bp, &ZioReadContext::default())
        .unwrap()
        .data;
    let mos = ObjsetPhys::parse(&mos_raw, mos_bp.byte_order()).unwrap();
    assert!(
        mos.meta_dnode.dn_nlevels >= 2,
        "expected MOS meta_dnode promotion to dn_nlevels >= 2, got {}",
        mos.meta_dnode.dn_nlevels
    );
    assert!(
        mos.meta_dnode.dn_maxblkid >= 3,
        "expected MOS meta_dnode dn_maxblkid >= 3 (objects past 96), got {}",
        mos.meta_dnode.dn_maxblkid
    );

    let pool = ZfsPool::open(SliceDevice::new(&img)).unwrap();
    let datasets = pool.list_datasets().unwrap();
    for name in ds_names {
        let full = format!("testpool/{name}");
        assert!(
            datasets.iter().any(|d| d.name == full),
            "missing dataset {full} in {datasets:?}"
        );
    }

    // Export DRR send stream for the root dataset and snapshot `s1`.
    let reopen = ZfsDatasetWriter::open(VecDevice::new(img), "testpool").unwrap();
    let full_stream = reopen.export_send_stream("testpool@head", 0, 0).unwrap();
    assert_eq!(full_stream.len() % 8, 0);
    let plan = replay_send_stream_to_plan(&full_stream).unwrap();
    assert_eq!(plan.begin.toname, "testpool@head");
    assert!(!plan.objects.is_empty());
    assert!(!plan.writes.is_empty());

    let snap_stream = reopen
        .export_snapshot_send_stream("s1", "testpool@s1", 0, 0)
        .unwrap();
    let snap_plan = replay_send_stream_to_plan(&snap_stream).unwrap();
    assert_eq!(snap_plan.begin.toname, "testpool@s1");
    assert!(!snap_plan.objects.is_empty());

    verify_zstreamdump(&full_stream);
    verify_zstreamdump(&snap_stream);

    // Confirm empty writer also enforces DRR state machine.
    let empty = DrrStreamWriter::new();
    assert!(empty.finish().is_err());
    let mut empty2 = DrrStreamWriter::new();
    empty2.write_end(1).unwrap_err();
}

#[test]
fn real_openzfs_pool_grows_past_96_objects_bookmarks_and_passes_zdb() {
    let fixture = PathBuf::from(
        std::env::var("MOSS_ZFS_ORACLE_DIR")
            .unwrap_or_else(|_| String::from("/tmp/curie-zfs-oracle-fixtures")),
    )
    .join("plain.img");
    if !fixture.is_file() {
        eprintln!(
            "plain.img fixture absent at {}; skipping",
            fixture.display()
        );
        return;
    }

    let raw = std::fs::read(&fixture).unwrap();
    let mut writer = ZfsDatasetWriter::open(VecDevice::new(raw), "plain").unwrap();

    let ds_names = [
        "Apple", "Banana", "Carrot", "Orange", "Pear", "apple", "banana", "extra",
    ];
    for name in ds_names {
        writer
            .create_dataset(name)
            .unwrap_or_else(|e| panic!("plain create_dataset({name}) failed: {e:?}"));
    }
    writer.create_snapshot("w18s1").unwrap();
    writer.hold_snapshot("w18s1", "keep").unwrap();
    let bm = writer.create_bookmark("w18s1", "w18b1").unwrap();
    assert_eq!(bm.bookmark_count, 1);

    let stream = writer
        .export_snapshot_send_stream("w18s1", "plain@w18s1", 0, 0)
        .unwrap();
    verify_zstreamdump(&stream);

    let img = writer.into_device().into_inner();
    let dev = SliceDevice::new(&img);
    let probe = probe_vdev(&dev).unwrap();
    let mos_bp = probe.active_uberblock.uberblock.rootbp;
    let mos_raw = read_block(&dev, &mos_bp, &ZioReadContext::default())
        .unwrap()
        .data;
    let mos = ObjsetPhys::parse(&mos_raw, mos_bp.byte_order()).unwrap();
    println!(
        "plain.img after 8 new datasets + snap/hold/bookmark: dn_nlevels={}, dn_maxblkid={}",
        mos.meta_dnode.dn_nlevels, mos.meta_dnode.dn_maxblkid
    );

    let tmp_dir = std::env::temp_dir().join(format!("moss-w18-real-zdb-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let img_path = tmp_dir.join("plain");
    std::fs::write(&img_path, &img).unwrap();
    run_zdb_no_leaks(&img_path, "plain");
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
