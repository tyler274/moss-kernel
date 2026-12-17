//! Mid-TXG crash-prefix chaos harness for `moss-zfs`.
//!
//! Intercepts every block write issued by `ZfsDatasetWriter` during Copy-on-Write TXG commits,
//! replays partial crash prefixes and torn half-block writes against the pre-TXG disk image,
//! and verifies:
//! - Before uberblock commit: `ZfsPool::open` cleanly elects the prior committed TXG with
//!   bit-exact file/snapshot recovery, clean `scrub_pool`, and a healthy subsequent TXG commit.
//! - After first uberblock write (since payload/MOS precede uberblocks): `ZfsPool::open`
//!   recovers the new committed TXG cleanly, while `ZfsPool::open_at_txg` preserves prior TXGs.
//! - Torn active uberblock slots fall back cleanly to the prior committed TXG.

use moss_zfs as zfs_root;

mod common;

use moss_zfs::{
    BlockDevice, BlockDeviceMut, DatasetKey, SliceDevice, VecDevice, ZfsDatasetWriter, ZfsError,
    ZfsPool, ZplFilesystem, scrub_pool, vdev_label_offset,
};

#[derive(Debug, Clone)]
struct RecordedWrite {
    offset: u64,
    data: Vec<u8>,
}

/// Fault-injecting block device wrapper that records all writes and optionally tears/drops
/// writes during a Copy-on-Write TXG commit.
struct RecordingDevice {
    inner: VecDevice,
    writes: Vec<RecordedWrite>,
    barriers: Vec<usize>,
    fail_barrier: Option<usize>,
    drop_labels: bool,
}

impl RecordingDevice {
    fn new(img: Vec<u8>) -> Self {
        Self {
            inner: VecDevice::new(img),
            writes: Vec::new(),
            barriers: Vec::new(),
            fail_barrier: None,
            drop_labels: false,
        }
    }

    fn take_writes(&mut self) -> Vec<RecordedWrite> {
        std::mem::take(&mut self.writes)
    }

    fn into_inner(self) -> Vec<u8> {
        self.inner.into_inner()
    }
}

impl BlockDevice for RecordingDevice {
    fn size(&self) -> u64 {
        self.inner.size()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ZfsError> {
        self.inner.read_at(offset, buf)
    }
}

impl BlockDeviceMut for RecordingDevice {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), ZfsError> {
        self.writes.push(RecordedWrite {
            offset,
            data: data.to_vec(),
        });
        if self.drop_labels && is_uberblock_ring_write(self.size(), offset) {
            return Ok(());
        }
        self.inner.write_at(offset, data)
    }

    fn flush(&mut self) -> Result<(), ZfsError> {
        self.barriers.push(self.writes.len());
        if self.fail_barrier == Some(self.barriers.len()) {
            return Err(ZfsError::IoError(-5));
        }
        self.inner.flush()
    }
}

#[test]
fn sync_plain_head_checks_both_barriers_and_reimport() {
    for (fail_barrier, drop_labels) in [
        (None, false),
        (Some(1), false),
        (Some(2), false),
        (None, true),
    ] {
        let mut dev = RecordingDevice::new(common::build_minimal_synthetic_pool());
        dev.fail_barrier = fail_barrier;
        dev.drop_labels = drop_labels;
        let old_txg = ZfsPool::open(&dev).unwrap().txg();
        let mut writer = ZfsDatasetWriter::open(dev, "testpool").unwrap();
        let root = writer.root_ino();
        let dir = writer.create_dir(root, "dir", 0o755, 0, 0).unwrap();
        let ino = writer.create_file(dir, "tmp", 0o644, 0, 0, &[]).unwrap();
        writer.write_file(ino, 0, b"durable").unwrap();
        writer.rename(dir, "tmp", dir, "ready").unwrap();
        writer.create_file(dir, "gone", 0o644, 0, 0, &[]).unwrap();
        writer.unlink(dir, "gone").unwrap();
        let result = writer.commit_and_reopen();
        if fail_barrier.is_some() {
            assert!(matches!(result, Err(ZfsError::IoError(-5))));
        } else if drop_labels {
            assert!(matches!(result, Err(ZfsError::InvalidDmuObject(_))));
        } else {
            result.unwrap();
        }
        let dev = writer.into_device();
        let first = dev.barriers[0];
        assert!(first > 0);
        assert!(
            dev.writes[..first]
                .iter()
                .all(|w| !is_uberblock_ring_write(dev.size(), w.offset))
        );
        if fail_barrier == Some(1) {
            assert_eq!(dev.writes.len(), first);
        } else {
            assert_eq!(dev.barriers, [first, first + 4]);
            assert!(
                dev.writes[first..]
                    .iter()
                    .all(|w| is_uberblock_ring_write(dev.size(), w.offset))
            );
        }
        // This memory device retains submitted writes even on a failed final flush.
        let bytes = dev.into_inner();
        let pool = ZfsPool::open(SliceDevice::new(&bytes)).unwrap();
        let ds = pool.open_dataset("testpool", DatasetKey::None).unwrap();
        let fs = ZplFilesystem::open(pool.device(), &ds).unwrap();
        if fail_barrier == Some(1) || drop_labels {
            assert_eq!(pool.txg(), old_txg);
            assert!(matches!(
                fs.lookup(root, "dir"),
                Err(ZfsError::PathNotFound)
            ));
        } else {
            assert_eq!(pool.txg(), old_txg + 1);
            let ready = fs.resolve_path("/dir/ready", true).unwrap();
            assert_eq!(fs.read_file_all(ready).unwrap(), b"durable");
            for name in ["tmp", "gone"] {
                assert!(matches!(fs.lookup(dir, name), Err(ZfsError::PathNotFound)));
            }
        }
    }
}

fn is_uberblock_ring_write(dev_size: u64, offset: u64) -> bool {
    let ring_off = moss_zfs::label::VDEV_UBERBLOCK_RING_OFFSET as u64;
    let ring_len = moss_zfs::label::VDEV_UBERBLOCK_RING as u64;
    (0..moss_zfs::VDEV_LABELS).any(|l| {
        let base = vdev_label_offset(dev_size, l, ring_off).unwrap_or(u64::MAX);
        offset >= base && offset < base + ring_len
    })
}

fn verify_txg1_intact(bytes: &[u8], expected_txg: u64, ds_name: &str) {
    let pool = ZfsPool::open(SliceDevice::new(bytes)).expect("open recovered pool");
    assert_eq!(pool.txg(), expected_txg, "elected TXG mismatch");
    let ds = pool
        .open_dataset(ds_name, DatasetKey::None)
        .expect("open head dataset");
    let fs = ZplFilesystem::open(pool.device(), &ds).expect("mount ZPL");
    let ino_a = fs.resolve_path("/stable_a.bin", true).expect("stable_a");
    let data_a = fs.read_file_all(ino_a).expect("read stable_a");
    assert_eq!(data_a, vec![0x41u8; 4096]);

    let ino_b = fs
        .resolve_path("/dir1/stable_b.txt", true)
        .expect("stable_b");
    let data_b = fs.read_file_all(ino_b).expect("read stable_b");
    assert_eq!(data_b, b"committed in TXG N+1\n");

    // Prior snapshot must also remain 100% readable.
    let snap_spec = format!("{ds_name}@snap_before");
    let snap_ds = pool
        .open_dataset(&snap_spec, DatasetKey::None)
        .expect("open snapshot");
    let snap_fs = ZplFilesystem::open(pool.device(), &snap_ds).expect("mount snap ZPL");
    let sino = snap_fs
        .resolve_path("/stable_a.bin", true)
        .expect("snap stable_a");
    assert_eq!(snap_fs.read_file_all(sino).unwrap(), vec![0x41u8; 4096]);

    let mut check_dev = VecDevice::new(bytes.to_vec());
    let report = scrub_pool(&mut check_dev, false).expect("scrub recovered pool");
    assert!(
        report.is_clean(),
        "recovered pool scrub must be clean, got {report:?}"
    );
}

fn verify_txg2_intact(bytes: &[u8], expected_txg2: u64, expected_txg1: u64, ds_name: &str) {
    let pool = ZfsPool::open(SliceDevice::new(bytes)).expect("open committed TXG2 pool");
    assert_eq!(pool.txg(), expected_txg2);
    let ds = pool
        .open_dataset(ds_name, DatasetKey::None)
        .expect("open head dataset");
    let fs = ZplFilesystem::open(pool.device(), &ds).expect("mount ZPL");

    let ino_a = fs.resolve_path("/stable_a.bin", true).expect("stable_a");
    let data_a = fs.read_file_all(ino_a).expect("read overwritten stable_a");
    assert_eq!(&data_a[..16], b"TXG2-OVERWRITE!!");
    assert_eq!(&data_a[16..], &vec![0x41u8; 4096 - 16][..]);

    let ino_c = fs.resolve_path("/new_c.bin", true).expect("new_c");
    assert_eq!(fs.read_file_all(ino_c).unwrap(), vec![0x7cu8; 6144]);

    let mut check_dev = VecDevice::new(bytes.to_vec());
    let report = scrub_pool(&mut check_dev, false).expect("scrub TXG2 pool");
    assert!(report.is_clean(), "TXG2 scrub not clean: {report:?}");

    // Historical TXG rewind must still cleanly open TXG N+1!
    let rewound = ZfsPool::open_at_txg(SliceDevice::new(bytes), expected_txg1)
        .expect("open_at_txg(TXG1) succeeds");
    assert_eq!(rewound.txg(), expected_txg1);
    let rds = rewound
        .open_dataset(ds_name, DatasetKey::None)
        .expect("open rewound head");
    let rfs = ZplFilesystem::open(rewound.device(), &rds).expect("mount rewound ZPL");
    let rino = rfs.resolve_path("/stable_a.bin", true).unwrap();
    assert_eq!(rfs.read_file_all(rino).unwrap(), vec![0x41u8; 4096]);
}

fn run_crash_prefix_suite(init_img: Vec<u8>, ds_name: &str) {
    // 1. Setup committed TXG N+1 + snapshot.
    let mut writer =
        ZfsDatasetWriter::open(RecordingDevice::new(init_img), ds_name).expect("open writer");
    let root = writer.root_ino();
    let base_payload = vec![0x41u8; 4096];
    let ino_a = writer
        .create_file(root, "stable_a.bin", 0o644, 0, 0, &base_payload)
        .expect("create stable_a");
    let dir1 = writer
        .create_dir(root, "dir1", 0o755, 0, 0)
        .expect("create dir1");
    writer
        .create_file(dir1, "stable_b.txt", 0o644, 0, 0, b"committed in TXG N+1\n")
        .expect("create stable_b");
    let snap1 = writer
        .create_snapshot("snap_before")
        .expect("commit snap_before");
    let txg1 = snap1.txg_summary.committed_txg;

    let mut rec = writer.into_device();
    let _ = rec.take_writes();
    let stable_img = rec.into_inner();
    verify_txg1_intact(&stable_img, txg1, ds_name);

    // 2. Execute TXG N+2 on a fresh RecordingDevice so every single write offset/payload is captured.
    let mut writer2 = ZfsDatasetWriter::open(RecordingDevice::new(stable_img.clone()), ds_name)
        .expect("reopen writer for TXG2");
    let root2 = writer2.root_ino();
    writer2
        .write_file(ino_a, 0, b"TXG2-OVERWRITE!!")
        .expect("overwrite stable_a");
    writer2
        .create_file(root2, "new_c.bin", 0o644, 0, 0, &vec![0x7cu8; 6144])
        .expect("create new_c");
    writer2
        .create_file(dir1, "ephemeral.txt", 0o644, 0, 0, b"temp")
        .expect("create ephemeral");
    writer2.unlink(dir1, "ephemeral.txt").expect("unlink");
    let sum2 = writer2.commit_txg().expect("commit TXG2");
    let txg2 = sum2.committed_txg;
    assert_eq!(txg2, txg1 + 1);

    let mut rec2 = writer2.into_device();
    let writes = rec2.take_writes();
    assert!(!writes.is_empty(), "TXG2 must emit device writes");

    let dev_size = stable_img.len() as u64;
    let first_ub_idx = writes
        .iter()
        .position(|w| is_uberblock_ring_write(dev_size, w.offset))
        .expect("TXG2 must emit uberblock writes");
    assert!(
        first_ub_idx > 0,
        "payload/MOS writes must precede uberblock commit"
    );

    // 3. Exhaustive prefix replay at EVERY intermediate block-write offset before uberblock commit,
    //    plus torn half-block tail truncation at every write before uberblock!
    for prefix in 0..=first_ub_idx {
        let mut crashed = stable_img.clone();
        for w in &writes[..prefix] {
            let off = w.offset as usize;
            crashed[off..off + w.data.len()].copy_from_slice(&w.data);
        }
        // Check pure prefix drop:
        verify_txg1_intact(&crashed, txg1, ds_name);

        // Also check torn partial write of `writes[prefix]` if non-uberblock (e.g. half block or 511B):
        if prefix < first_ub_idx {
            let torn_w = &writes[prefix];
            let cut = (torn_w.data.len() / 2).max(1).min(torn_w.data.len() - 1);
            let mut torn_img = crashed.clone();
            let off = torn_w.offset as usize;
            torn_img[off..off + cut].copy_from_slice(&torn_w.data[..cut]);
            verify_txg1_intact(&torn_img, txg1, ds_name);

            // Furthermore, ensure recovery is writable forward (zero leaked/corrupt allocator state)!
            if prefix == first_ub_idx - 1 || prefix == 0 || prefix == first_ub_idx / 2 {
                let mut follow = ZfsDatasetWriter::open(VecDevice::new(torn_img), ds_name)
                    .expect("reopen after crash");
                let r = follow.root_ino();
                follow
                    .create_file(r, "post_recovery.txt", 0o644, 0, 0, b"recovered ok\n")
                    .expect("stage post-crash file");
                let s = follow.commit_txg().expect("commit after crash recovery");
                assert_eq!(s.committed_txg, txg1 + 1);
                let after = follow.into_device().into_inner();
                let mut scrub_dev = VecDevice::new(after);
                assert!(scrub_pool(&mut scrub_dev, false).unwrap().is_clean());
            }
        }
    }

    // 4. Torn first uberblock write: write all pre-uberblock payload/MOS blocks, then write a
    //    half-torn first uberblock slot (corrupting checksum tail) -> MUST fall back to TXG N+1!
    {
        let mut torn_ub = stable_img.clone();
        for w in &writes[..first_ub_idx] {
            let off = w.offset as usize;
            torn_ub[off..off + w.data.len()].copy_from_slice(&w.data);
        }
        let ub_w = &writes[first_ub_idx];
        let cut = ub_w.data.len() / 2;
        let off = ub_w.offset as usize;
        torn_ub[off..off + cut].copy_from_slice(&ub_w.data[..cut]);
        verify_txg1_intact(&torn_ub, txg1, ds_name);
    }

    // 5. Prefix AFTER 1st..last uberblock write: payload/MOS was already flushed, so electing TXG2
    //    must recover TXG2 bit-exact, AND `open_at_txg(txg1)` must still recover TXG1 bit-exact!
    for prefix in (first_ub_idx + 1)..=writes.len() {
        let mut post_ub = stable_img.clone();
        for w in &writes[..prefix] {
            let off = w.offset as usize;
            post_ub[off..off + w.data.len()].copy_from_slice(&w.data);
        }
        verify_txg2_intact(&post_ub, txg2, txg1, ds_name);
    }
}

#[test]
fn crash_prefix_sweep_recovers_prior_committed_txg() {
    let img = common::build_minimal_synthetic_pool();
    run_crash_prefix_suite(img, "testpool");
}

#[test]
fn crash_chaos_on_real_openzfs_plain_if_present() {
    let candidate = std::path::Path::new("/tmp/curie-zfs-oracle-fixtures/plain.img");
    if !candidate.exists() {
        return;
    }
    let img = std::fs::read(candidate).expect("read plain.img fixture");
    run_crash_prefix_suite(img, "plain");
}

#[derive(Debug, Clone)]
struct DiskWrite {
    disk_idx: usize,
    offset: u64,
    data: Vec<u8>,
}

struct SharedRaidzRecorder {
    disk_idx: usize,
    inner: VecDevice,
    log: std::sync::Arc<std::sync::Mutex<Vec<DiskWrite>>>,
}

impl BlockDevice for SharedRaidzRecorder {
    fn size(&self) -> u64 {
        self.inner.size()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ZfsError> {
        self.inner.read_at(offset, buf)
    }
}

impl BlockDeviceMut for SharedRaidzRecorder {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), ZfsError> {
        self.log.lock().unwrap().push(DiskWrite {
            disk_idx: self.disk_idx,
            offset,
            data: data.to_vec(),
        });
        self.inner.write_at(offset, data)
    }

    fn flush(&mut self) -> Result<(), ZfsError> {
        self.inner.flush()
    }
}

#[test]
fn crash_chaos_raidz2_mid_txg_recovery() {
    use moss_zfs::{RaidzParity, RaidzVdev, scrub_raidz_pool};
    use std::sync::{Arc, Mutex};

    let init_disks = common::build_minimal_synthetic_raidz_pool(RaidzParity::Raidz2, 4);
    // Commit baseline TXG N+1 across 4-disk RAIDZ2 pool.
    let mut writer = ZfsDatasetWriter::open(
        RaidzVdev::open(
            init_disks
                .into_iter()
                .map(|b| Some(VecDevice::new(b)))
                .collect(),
        )
        .expect("open baseline raidz2"),
        "testpool",
    )
    .expect("open baseline raidz2 writer");
    let root = writer.root_ino();
    let base_ino = writer
        .create_file(root, "raidz2_stable.bin", 0o644, 0, 0, &vec![0x33u8; 4096])
        .expect("create baseline file");
    let snap1 = writer
        .create_snapshot("rz2_snap1")
        .expect("commit rz2 snap1");
    let txg1 = snap1.txg_summary.committed_txg;
    let rz1 = writer.into_device();
    let stable_disks: Vec<Vec<u8>> = (0..4)
        .map(|i| rz1.disk(i).unwrap().as_slice().to_vec())
        .collect();

    // Run TXG N+2 with ordered write recording across all 4 RAIDZ2 leaf columns.
    let log = Arc::new(Mutex::new(Vec::<DiskWrite>::new()));
    let rec_disks: Vec<Option<SharedRaidzRecorder>> = stable_disks
        .iter()
        .enumerate()
        .map(|(disk_idx, bytes)| {
            Some(SharedRaidzRecorder {
                disk_idx,
                inner: VecDevice::new(bytes.clone()),
                log: Arc::clone(&log),
            })
        })
        .collect();
    let mut writer2 = ZfsDatasetWriter::open(
        RaidzVdev::open(rec_disks).expect("open recorded raidz2"),
        "testpool",
    )
    .expect("open raidz2 writer2");
    let root2 = writer2.root_ino();
    writer2
        .write_file(base_ino, 0, b"RAIDZ2-TXG2-OVERWRITE")
        .expect("overwrite file");
    writer2
        .create_file(root2, "rz2_new.bin", 0o644, 0, 0, &vec![0x99u8; 8192])
        .expect("create rz2_new");
    let sum2 = writer2.commit_txg().expect("commit rz2 TXG2");
    assert_eq!(sum2.committed_txg, txg1 + 1);

    let writes = log.lock().unwrap().clone();
    assert!(!writes.is_empty());
    let dev_size = stable_disks[0].len() as u64;
    let first_ub_idx = writes
        .iter()
        .position(|w| is_uberblock_ring_write(dev_size, w.offset))
        .expect("raidz2 TXG2 must write uberblocks");
    assert!(first_ub_idx > 0);

    // Sample pre-uberblock write prefixes (0, every 4th write, last pre-UB, + torn half strip)
    // verifying intact TXG N+1 recovery across all 4 RAIDZ2 parity columns + clean scrub.
    let mut sample_prefixes: Vec<usize> = (0..=first_ub_idx).step_by(4).collect();
    if *sample_prefixes.last().unwrap() != first_ub_idx {
        sample_prefixes.push(first_ub_idx);
    }
    for prefix in sample_prefixes {
        let mut crashed: Vec<Vec<u8>> = stable_disks.clone();
        for w in &writes[..prefix] {
            let off = w.offset as usize;
            crashed[w.disk_idx][off..off + w.data.len()].copy_from_slice(&w.data);
        }
        if prefix < first_ub_idx {
            let w = &writes[prefix];
            let cut = (w.data.len() / 2).max(1).min(w.data.len() - 1);
            let off = w.offset as usize;
            crashed[w.disk_idx][off..off + cut].copy_from_slice(&w.data[..cut]);
        }

        let mut rz = RaidzVdev::open(
            crashed
                .into_iter()
                .map(|b| Some(VecDevice::new(b)))
                .collect(),
        )
        .expect("open crashed raidz2");
        assert_eq!(rz.leaf_probe().active_uberblock.uberblock.txg, txg1);
        {
            let pool = ZfsPool::open_with_probe(&rz, rz.leaf_probe().clone()).unwrap();
            let ds = pool.open_dataset("testpool", DatasetKey::None).unwrap();
            let fs = ZplFilesystem::open(pool.device(), &ds).unwrap();
            let ino = fs.resolve_path("/raidz2_stable.bin", true).unwrap();
            assert_eq!(fs.read_file_all(ino).unwrap(), vec![0x33u8; 4096]);
            assert!(fs.resolve_path("/rz2_new.bin", true).is_err());
        }
        let report = scrub_raidz_pool(&mut rz, false, &[]).expect("scrub crashed raidz2");
        assert!(
            report.is_clean(),
            "crashed raidz2 prefix {prefix} must scrub clean: {report:?}"
        );
    }
}

#[test]
fn crash_prefix_atomic_snapshot_rollback() {
    let init_img = common::build_minimal_synthetic_pool();
    let mut writer =
        ZfsDatasetWriter::open(VecDevice::new(init_img), "testpool").expect("open writer");
    let root = writer.root_ino();
    let ino_a = writer
        .create_file(root, "keep.txt", 0o644, 0, 0, b"snapshot_s1_data\n")
        .expect("create keep.txt");
    let s1 = writer.create_snapshot("s1").expect("create s1");

    // Intermediate writes + s2 + more writes
    writer
        .write_file(ino_a, 0, b"mutated_in_s2_!!!\n")
        .expect("overwrite keep.txt");
    let dir_post = writer
        .create_dir(root, "post_s1_dir", 0o755, 0, 0)
        .expect("create post_s1_dir");
    writer
        .create_file(dir_post, "orphan.bin", 0o644, 0, 0, &vec![0xabu8; 4096])
        .expect("create orphan.bin");
    let s2 = writer.create_snapshot("s2").expect("create s2");
    writer
        .create_file(root, "after_s2.txt", 0o644, 0, 0, b"after s2\n")
        .expect("create after_s2");
    let txg_pre_rb = writer.commit_txg().expect("commit after_s2").committed_txg;
    assert_eq!(
        s1.txg_summary.committed_txg + 1,
        s2.txg_summary.committed_txg
    );

    let pre_rb_img = writer.into_device().into_inner();
    let mut rec_writer =
        ZfsDatasetWriter::open(RecordingDevice::new(pre_rb_img.clone()), "testpool")
            .expect("open recording writer");
    // Fail-closed check: non-recursive rollback when s2 exists must leave image untouched.
    assert!(rec_writer.rollback_to_snapshot("s1", false).is_err());
    assert!(rec_writer.into_device().take_writes().is_empty());

    let mut rec_writer =
        ZfsDatasetWriter::open(RecordingDevice::new(pre_rb_img.clone()), "testpool")
            .expect("reopen recording writer");
    let rb = rec_writer
        .rollback_to_snapshot("s1", true)
        .expect("recursive rollback to s1");
    assert_eq!(rb.destroyed_snapshots, 1);
    assert!(rb.freed_blocks > 0);
    let rb_txg = rb.txg_summary.committed_txg;
    assert_eq!(rb_txg, txg_pre_rb + 1);

    let mut rec = rec_writer.into_device();
    let writes = rec.take_writes();
    assert!(!writes.is_empty());
    let dev_size = pre_rb_img.len() as u64;
    let first_ub_idx = writes
        .iter()
        .position(|w| is_uberblock_ring_write(dev_size, w.offset))
        .expect("rollback TXG must write uberblocks");
    assert!(first_ub_idx > 0);

    // Every prefix BEFORE uberblock commit must recover pre-rollback state (TXG txg_pre_rb, s2 + post_s1_dir intact).
    for prefix in 0..=first_ub_idx {
        let mut crashed = pre_rb_img.clone();
        for w in &writes[..prefix] {
            let off = w.offset as usize;
            crashed[off..off + w.data.len()].copy_from_slice(&w.data);
        }
        if prefix < first_ub_idx {
            let torn = &writes[prefix];
            let cut = (torn.data.len() / 2).max(1).min(torn.data.len() - 1);
            let off = torn.offset as usize;
            crashed[off..off + cut].copy_from_slice(&torn.data[..cut]);
        }
        let pool = ZfsPool::open(SliceDevice::new(&crashed)).expect("open pre-rb crashed");
        assert_eq!(pool.txg(), txg_pre_rb);
        let snaps = pool.list_snapshots("testpool").unwrap();
        assert_eq!(snaps.len(), 2);
        let ds = pool.open_dataset("testpool", DatasetKey::None).unwrap();
        let fs = ZplFilesystem::open(pool.device(), &ds).unwrap();
        assert!(fs.resolve_path("/post_s1_dir/orphan.bin", true).is_ok());
        assert!(fs.resolve_path("/after_s2.txt", true).is_ok());
        let mut sc = VecDevice::new(crashed);
        assert!(scrub_pool(&mut sc, false).unwrap().is_clean());
    }

    // Post-uberblock commit must elect rb_txg with s1 restored, s2 destroyed, post-snap files gone, and writable forward.
    let mut committed = pre_rb_img;
    for w in &writes[..=first_ub_idx] {
        let off = w.offset as usize;
        committed[off..off + w.data.len()].copy_from_slice(&w.data);
    }
    let pool = ZfsPool::open(SliceDevice::new(&committed)).expect("open committed rollback");
    assert_eq!(pool.txg(), rb_txg);
    let snaps = pool.list_snapshots("testpool").unwrap();
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].name, "s1");
    let ds = pool.open_dataset("testpool", DatasetKey::None).unwrap();
    let fs = ZplFilesystem::open(pool.device(), &ds).unwrap();
    let k_ino = fs.resolve_path("/keep.txt", true).unwrap();
    assert_eq!(fs.read_file_all(k_ino).unwrap(), b"snapshot_s1_data\n");
    assert!(fs.resolve_path("/post_s1_dir", true).is_err());
    assert!(fs.resolve_path("/after_s2.txt", true).is_err());

    let mut follow = ZfsDatasetWriter::open(VecDevice::new(committed), "testpool")
        .expect("reopen rolled-back pool");
    let r = follow.root_ino();
    follow
        .create_file(r, "post_rb.txt", 0o644, 0, 0, b"clean forward TXG\n")
        .unwrap();
    follow.commit_txg().unwrap();
    let mut final_dev = follow.into_device();
    assert!(scrub_pool(&mut final_dev, false).unwrap().is_clean());
}
