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
}

impl RecordingDevice {
    fn new(img: Vec<u8>) -> Self {
        Self {
            inner: VecDevice::new(img),
            writes: Vec::new(),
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
        self.inner.write_at(offset, data)
    }

    fn flush(&mut self) -> Result<(), ZfsError> {
        self.inner.flush()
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
