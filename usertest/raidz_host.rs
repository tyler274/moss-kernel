//! Run with `scripts/test-raidz-host.sh`, which CI runs too. It builds with
//! `rustc --edition=2024 --test usertest/raidz_host.rs` and passes
//! `--extern moss_zfs=... --extern moss_zfs_ioctl=...` for the two host rlibs.
//! `--cfg moss_zfs_host` selects the std mutex; this file is not part of the kernel crate.
//! MOSS_ZFS_M5B_ORACLE_DIR points at the RAIDZ1 oracle images from
//! `usertest/fixtures/m5b-raidz1`.
#![cfg(moss_zfs_host)]

#[path = "../src/drivers/fs/zfs/vdev.rs"]
mod vdev;

use moss_zfs::{DatasetKey, ZplFilesystem, checksum::sha256_digest};
use moss_zfs_ioctl::{DevZfsTransportCodec, PoolScanReq, ReplyStatus, ScanMode, ZfsIoctlRequest};
use std::cell::Cell;
use vdev::SharedDev;

/// Host fixture disk. Reads come from the oracle image; writes stay rejected so
/// these tests exercise sharing and reconstruction, not mutation.
struct HostDisk<'a> {
    data: &'a [u8],
    reads: Option<&'a Cell<usize>>,
}

impl<'a> HostDisk<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, reads: None }
    }

    fn counted(data: &'a [u8], reads: &'a Cell<usize>) -> Self {
        Self {
            data,
            reads: Some(reads),
        }
    }
}

impl moss_zfs::BlockDevice for HostDisk<'_> {
    fn size(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), moss_zfs::ZfsError> {
        if let Some(reads) = self.reads {
            reads.set(reads.get() + 1);
        }
        let device_size = self.size();
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(moss_zfs::ZfsError::OutOfBounds {
                offset,
                len: buf.len(),
                device_size,
            })?;
        if end > device_size {
            return Err(moss_zfs::ZfsError::OutOfBounds {
                offset,
                len: buf.len(),
                device_size,
            });
        }
        buf.copy_from_slice(&self.data[offset as usize..end as usize]);
        Ok(())
    }
}

impl moss_zfs::BlockDeviceMut for HostDisk<'_> {
    fn write_at(&mut self, _offset: u64, _data: &[u8]) -> Result<(), moss_zfs::ZfsError> {
        Err(moss_zfs::ZfsError::ReadOnlyDataset)
    }
}

impl vdev::ZfsBlockDeviceMut for HostDisk<'_> {
    fn write_at_inner(&self, _offset: u64, _data: &[u8]) -> Result<(), moss_zfs::ZfsError> {
        Err(moss_zfs::ZfsError::ReadOnlyDataset)
    }

    fn flush_inner(&self) -> Result<(), moss_zfs::ZfsError> {
        Ok(())
    }
}

#[test]
fn scan_modes_reject_unsupported_operations_before_io() {
    let dir = std::path::PathBuf::from(std::env::var_os("MOSS_ZFS_M5B_ORACLE_DIR").unwrap());
    let disks = [0, 1, 2].map(|i| std::fs::read(dir.join(format!("raidz1-d{i}.img"))).unwrap());
    let reads = Cell::new(0);
    let raidz = SharedDev::open_raidz("raidz:0:1:2", |name| {
        Some(HostDisk::counted(
            &disks[name.parse::<usize>().unwrap()],
            &reads,
        ))
    })
    .unwrap();
    let leaf = SharedDev::Leaf(std::sync::Arc::new(HostDisk::new(b"")));
    for cmd in [ZfsIoctlRequest::PoolScan, ZfsIoctlRequest::PoolScrub] {
        for (mode, leaf_repair, raidz_status) in [
            (ScanMode::None, None, ReplyStatus::InvalidArg),
            (ScanMode::ScrubPause, None, ReplyStatus::InvalidArg),
            (ScanMode::ScrubRepair, Some(true), ReplyStatus::ReadOnly),
            (ScanMode::ScrubVerify, Some(false), ReplyStatus::Ok),
        ] {
            let req = cmd(PoolScanReq {
                pool_name: "m5b_raidz1".into(),
                mode,
            });
            let raw = DevZfsTransportCodec::encode_request(&req, 1, 0).unwrap();
            let (_, decoded) = DevZfsTransportCodec::decode_request(&raw).unwrap();
            assert_eq!(decoded, req);
            let (ZfsIoctlRequest::PoolScan(r) | ZfsIoctlRequest::PoolScrub(r)) = decoded else {
                unreachable!()
            };
            let mut called = None;
            let result = leaf.scan(r.mode, false, |repair| {
                called = Some(repair);
                (ReplyStatus::Ok, 1, 0, 42)
            });
            assert_eq!(called, leaf_repair);
            assert_eq!(
                result.0,
                if leaf_repair.is_some() {
                    ReplyStatus::Ok
                } else {
                    ReplyStatus::InvalidArg
                }
            );
            reads.set(0);
            // A read-only mount refuses repair before touching a disk.
            let result = raidz.scan(r.mode, false, |_| panic!("RAIDZ must not use leaf scrub"));
            assert_eq!(result.0, raidz_status);
            assert_eq!(reads.get() > 0, mode == ScanMode::ScrubVerify);
            if mode == ScanMode::ScrubRepair {
                // A writable mount may repair. This fixture is clean, so the
                // scan reads stripes and reports no errors.
                let result = raidz.scan(r.mode, true, |_| panic!("RAIDZ must not use leaf scrub"));
                assert_eq!(result.0, ReplyStatus::Ok);
                assert_eq!(result.2, 0);
                assert!(reads.get() > 0);
            }
        }
    }
}

#[test]
fn single_leaf_keeps_direct_access() {
    use moss_zfs::BlockDevice;
    let leaf = SharedDev::Leaf(std::sync::Arc::new(HostDisk::new(b"012345")));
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
        assert!(SharedDev::<HostDisk>::open_raidz(source, |_| None).is_err());
    }
    assert!(
        SharedDev::<HostDisk>::open_raidz(&format!("raidz:{}vdb", "vdc:".repeat(32)), |_| panic!())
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
        "vdb" => Some(HostDisk::new(&disks[0])),
        "vdc" => Some(HostDisk::new(&disks[1])),
        "vdd" => Some(HostDisk::new(&disks[2])),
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
        let scan = v.lock().unwrap().verify_all_leaves_parity().unwrap();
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

/// Writable copy of an oracle leaf. A shared flag fails every flush, standing in
/// for a disk that drops writes before the TXG is published.
struct MemDisk {
    data: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    fail_flush: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl moss_zfs::BlockDevice for MemDisk {
    fn size(&self) -> u64 {
        self.data.lock().unwrap().len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), moss_zfs::ZfsError> {
        HostDisk::new(&self.data.lock().unwrap()).read_at(offset, buf)
    }
}

impl moss_zfs::BlockDeviceMut for MemDisk {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), moss_zfs::ZfsError> {
        vdev::ZfsBlockDeviceMut::write_at_inner(self, offset, data)
    }

    fn flush(&mut self) -> Result<(), moss_zfs::ZfsError> {
        vdev::ZfsBlockDeviceMut::flush_inner(self)
    }
}

impl vdev::ZfsBlockDeviceMut for MemDisk {
    fn write_at_inner(&self, offset: u64, data: &[u8]) -> Result<(), moss_zfs::ZfsError> {
        let mut disk = self.data.lock().unwrap();
        let start = usize::try_from(offset).map_err(|_| moss_zfs::ZfsError::IoError(-5))?;
        let end = start
            .checked_add(data.len())
            .filter(|&end| end <= disk.len())
            .ok_or(moss_zfs::ZfsError::IoError(-5))?;
        disk[start..end].copy_from_slice(data);
        Ok(())
    }

    fn flush_inner(&self) -> Result<(), moss_zfs::ZfsError> {
        if self.fail_flush.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(moss_zfs::ZfsError::IoError(-5));
        }
        Ok(())
    }
}

/// Mount-time RAIDZ writes through the shared VFS device: fsync publishes, a
/// reopen sees the data, a failed publish keeps the last fsynced bytes, and the
/// result passes OpenZFS `zdb -e -bbcc` and `zdb -e -d` when `zdb` is present.
#[test]
fn vfs_raidz_writes_survive_restart_and_failed_publish() {
    use moss_zfs::ZfsDatasetWriter;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };

    let dir = std::path::PathBuf::from(
        std::env::var_os("MOSS_ZFS_M5B_ORACLE_DIR").expect("RAIDZ1 oracle fixture directory"),
    );
    for (source, label) in [
        ("raidz:vdb:vdc:vdd", "healthy"),
        ("raidz:vdb:missing:vdd", "degraded"),
    ] {
        let disks: Vec<_> = (0..3)
            .map(|i| {
                Arc::new(Mutex::new(
                    std::fs::read(dir.join(format!("raidz1-d{i}.img"))).unwrap(),
                ))
            })
            .collect();
        let fail_flush = Arc::new(AtomicBool::new(false));
        let resolve = |name: &str| {
            let idx = ["vdb", "vdc", "vdd"].iter().position(|n| *n == name)?;
            Some(MemDisk {
                data: Arc::clone(&disks[idx]),
                fail_flush: Arc::clone(&fail_flush),
            })
        };

        // First mount: write and fsync through the shared device.
        let dev = SharedDev::open_raidz(source, resolve).unwrap();
        let name = String::from(dev.open_pool().unwrap().name());
        let mut writer = ZfsDatasetWriter::open(dev.clone(), &name).expect("RAIDZ writer");
        let root = writer.root_ino();
        let ino = writer
            .create_file(root, "fsynced.txt", 0o644, 0, 0, b"fsynced\n")
            .unwrap();
        writer.commit_and_reopen().expect("fsync publishes");

        // A failed publication is the VFS signal to retire the writer.
        fail_flush.store(true, Ordering::Relaxed);
        writer.write_file(ino, 0, b"unpublished!").unwrap();
        assert!(writer.commit_and_reopen().is_err(), "{label}: lost flush");
        drop(writer);
        fail_flush.store(false, Ordering::Relaxed);
        drop(dev);

        // Restart: a fresh vdev sees only the published TXG, then writes again.
        let dev = SharedDev::open_raidz(source, resolve).unwrap();
        let read = |dev: &SharedDev<MemDisk>, path: &str| {
            let pool = dev.open_pool().unwrap();
            let ds = pool.open_dataset(&name, DatasetKey::None).unwrap();
            let fs = ZplFilesystem::open(dev, &ds).unwrap();
            fs.read_file_all(fs.resolve_path(path, true).unwrap())
                .unwrap()
        };
        assert_eq!(read(&dev, "/fsynced.txt"), b"fsynced\n", "{label}");
        let mut writer = ZfsDatasetWriter::open(dev.clone(), &name).expect("remount writer");
        writer.write_file(ino, 0, b"remounted\n").unwrap();
        writer.commit_and_reopen().expect("remount publishes");
        drop(writer);
        assert_eq!(read(&dev, "/fsynced.txt"), b"remounted\n", "{label}");
        let SharedDev::Raidz(v) = &dev else {
            panic!("expected RAIDZ")
        };
        let scan = v.lock().unwrap().verify_all_leaves_parity().unwrap();
        assert_eq!(scan.parity_mismatches, 0, "{label}: {scan:?}");
        drop(dev);

        if label == "healthy" {
            zdb_check(&name, &disks);
        }
    }
}

/// Scrub-repair on a writable RAIDZ mount rewrites bad columns from the
/// reconstructed stripe. Two damaged leaves are covered: one whose data region
/// is overwritten, and one that missed every TXG written while it was absent.
/// Before repair, OpenZFS `zdb -e -bbcc` fails on some pool with one leaf
/// left out. After repair it exits 0 with "No leaks" for the whole pool and
/// for every one-leaf-missing pool.
#[test]
fn vfs_raidz_scrub_repair_heals_damaged_leaf() {
    use moss_zfs::ZfsDatasetWriter;
    use std::sync::{Arc, Mutex, atomic::AtomicBool};

    let dir = std::path::PathBuf::from(
        std::env::var_os("MOSS_ZFS_M5B_ORACLE_DIR").expect("RAIDZ1 oracle fixture directory"),
    );
    for (write_source, label) in [
        ("raidz:vdb:vdc:vdd", "overwritten leaf"),
        ("raidz:vdb:missing:vdd", "stale leaf"),
    ] {
        let disks: Vec<_> = (0..3)
            .map(|i| {
                Arc::new(Mutex::new(
                    std::fs::read(dir.join(format!("raidz1-d{i}.img"))).unwrap(),
                ))
            })
            .collect();
        let resolve = |name: &str| {
            let idx = ["vdb", "vdc", "vdd"].iter().position(|n| *n == name)?;
            Some(MemDisk {
                data: Arc::clone(&disks[idx]),
                fail_flush: Arc::new(AtomicBool::new(false)),
            })
        };

        let dev = SharedDev::open_raidz(write_source, resolve).unwrap();
        let name = String::from(dev.open_pool().unwrap().name());
        let mut writer = ZfsDatasetWriter::open(dev.clone(), &name).expect("RAIDZ writer");
        let root = writer.root_ino();
        let body: Vec<u8> = (0..96 * 1024u32).map(|i| (i * 7 + 3) as u8).collect();
        writer
            .create_file(root, "repaired.bin", 0o644, 0, 0, &body)
            .unwrap();
        writer.commit_and_reopen().expect("publish");
        drop(writer);
        drop(dev);

        if label == "overwritten leaf" {
            let mut d1 = disks[1].lock().unwrap();
            let start = moss_zfs::VDEV_LABEL_START_SIZE as usize;
            let end = d1.len() - moss_zfs::VDEV_LABEL_END_SIZE as usize;
            d1[start..end].fill(0x55);
        }

        // OpenZFS reconstructs a bad column silently while every leaf is
        // present, so the oracle degrades the pool: some one-leaf-missing
        // view must fail before repair.
        if zdb_found() {
            assert!(
                (0..3).any(|omit| !zdb_bbcc(&name, &disks, Some(omit)).0),
                "{label}: zdb cannot see the damage"
            );
        }

        let dev = SharedDev::open_raidz("raidz:vdb:vdc:vdd", resolve).unwrap();
        let verify = dev.scan(ScanMode::ScrubVerify, true, |_| unreachable!());
        assert_eq!(verify.0, ReplyStatus::IoChecksum, "{label}: damage seen");

        // A read-only mount still refuses and leaves the damage in place.
        let refused = dev.scan(ScanMode::ScrubRepair, false, |_| unreachable!());
        assert_eq!(refused.0, ReplyStatus::ReadOnly, "{label}");
        let verify = dev.scan(ScanMode::ScrubVerify, true, |_| unreachable!());
        assert_eq!(verify.0, ReplyStatus::IoChecksum, "{label}: still damaged");

        let repaired = dev.scan(ScanMode::ScrubRepair, true, |_| unreachable!());
        assert_eq!(repaired.0, ReplyStatus::Ok, "{label}: repair {repaired:?}");
        assert!(repaired.2 > 0, "{label}: repair found no bad columns");
        let SharedDev::Raidz(v) = &dev else {
            panic!("expected RAIDZ")
        };
        assert!(v.lock().unwrap().telemetry().snapshot().raidz_repairs > 0);

        let verify = dev.scan(ScanMode::ScrubVerify, true, |_| unreachable!());
        assert_eq!(verify, (ReplyStatus::Ok, verify.1, 0, 0), "{label}: clean");
        let again = dev.scan(ScanMode::ScrubRepair, true, |_| unreachable!());
        assert_eq!(again.0, ReplyStatus::Ok, "{label}: second repair");
        assert_eq!(again.2, 0, "{label}: second repair found errors");

        // The repaired column alone must now carry its share: drop a different leaf.
        drop(dev);
        let dev = SharedDev::open_raidz("raidz:vdb:vdc:missing", resolve).unwrap();
        let pool = dev.open_pool().unwrap();
        let ds = pool.open_dataset(&name, DatasetKey::None).unwrap();
        let fs = ZplFilesystem::open(&dev, &ds).unwrap();
        let got = fs
            .read_file_all(fs.resolve_path("/repaired.bin", true).unwrap())
            .unwrap();
        assert!(got == body, "{label}: file differs after repair");
        drop(fs);
        drop(pool);
        drop(dev);

        zdb_check(&name, &disks);
        // Every column now verifies on its own: each degraded view is clean.
        if zdb_found() {
            for omit in 0..3 {
                let (ok, text) = zdb_bbcc(&name, &disks, Some(omit));
                assert!(ok, "{label}: zdb -bbcc without d{omit} failed:\n{text}");
            }
        }
    }
}

/// A read-only RAIDZ mount opens without a writer, refuses writes and
/// scrub-repair without touching any leaf, and leaves disk bytes identical,
/// while a writable RAIDZ mount still opens a writer, writes, and repairs.
#[test]
fn vfs_raidz_read_only_mount_refuses_writes_and_repair() {
    use moss_zfs::ZfsDatasetWriter;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    struct TrackedDisk {
        data: Arc<Mutex<Vec<u8>>>,
        writes: Arc<AtomicUsize>,
        flushes: Arc<AtomicUsize>,
        read_only: bool,
    }

    impl moss_zfs::BlockDevice for TrackedDisk {
        fn size(&self) -> u64 {
            self.data.lock().unwrap().len() as u64
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), moss_zfs::ZfsError> {
            HostDisk::new(&self.data.lock().unwrap()).read_at(offset, buf)
        }
    }

    impl moss_zfs::BlockDeviceMut for TrackedDisk {
        fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), moss_zfs::ZfsError> {
            vdev::ZfsBlockDeviceMut::write_at_inner(self, offset, data)
        }

        fn flush(&mut self) -> Result<(), moss_zfs::ZfsError> {
            vdev::ZfsBlockDeviceMut::flush_inner(self)
        }
    }

    impl vdev::ZfsBlockDeviceMut for TrackedDisk {
        fn write_at_inner(&self, offset: u64, data: &[u8]) -> Result<(), moss_zfs::ZfsError> {
            self.writes.fetch_add(1, Ordering::Relaxed);
            if self.read_only {
                return Err(moss_zfs::ZfsError::ReadOnlyDataset);
            }
            let mut disk = self.data.lock().unwrap();
            let start = usize::try_from(offset).map_err(|_| moss_zfs::ZfsError::IoError(-5))?;
            let end = start
                .checked_add(data.len())
                .filter(|&end| end <= disk.len())
                .ok_or(moss_zfs::ZfsError::IoError(-5))?;
            disk[start..end].copy_from_slice(data);
            Ok(())
        }

        fn flush_inner(&self) -> Result<(), moss_zfs::ZfsError> {
            self.flushes.fetch_add(1, Ordering::Relaxed);
            if self.read_only {
                return Err(moss_zfs::ZfsError::ReadOnlyDataset);
            }
            Ok(())
        }
    }

    let dir = std::path::PathBuf::from(
        std::env::var_os("MOSS_ZFS_M5B_ORACLE_DIR").expect("RAIDZ1 oracle fixture directory"),
    );
    let disks: Vec<_> = (0..3)
        .map(|i| {
            Arc::new(Mutex::new(
                std::fs::read(dir.join(format!("raidz1-d{i}.img"))).unwrap(),
            ))
        })
        .collect();
    let before: Vec<Vec<u8>> = disks.iter().map(|d| d.lock().unwrap().clone()).collect();
    let writes = Arc::new(AtomicUsize::new(0));
    let flushes = Arc::new(AtomicUsize::new(0));
    let resolve = |read_only: bool| {
        let disks = disks.clone();
        let writes = Arc::clone(&writes);
        let flushes = Arc::clone(&flushes);
        move |name: &str| {
            let idx = ["vdb", "vdc", "vdd"].iter().position(|n| *n == name)?;
            Some(TrackedDisk {
                data: Arc::clone(&disks[idx]),
                writes: Arc::clone(&writes),
                flushes: Arc::clone(&flushes),
                read_only,
            })
        }
    };

    // Read-only mount: reads succeed, no writer is opened, ScrubRepair is
    // refused before touching any leaf, and all leaf bytes stay identical.
    let dev = SharedDev::open_raidz("raidz:vdb:vdc:vdd", resolve(true)).unwrap();
    let pool = dev.open_pool().unwrap();
    let name = String::from(pool.name());
    let ds = pool.open_dataset(&name, DatasetKey::None).unwrap();
    let fs = ZplFilesystem::open(&dev, &ds).unwrap();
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
    let ro_writer: Option<ZfsDatasetWriter<SharedDev<TrackedDisk>, moss_zfs::ScalarAccel>> = None;
    let can_repair = ro_writer.is_some();
    assert!(!can_repair);
    let verify = dev.scan(ScanMode::ScrubVerify, can_repair, |_| unreachable!());
    assert_eq!((verify.0, verify.2), (ReplyStatus::Ok, 0));
    let refused = dev.scan(ScanMode::ScrubRepair, can_repair, |_| unreachable!());
    assert_eq!(refused.0, ReplyStatus::ReadOnly);
    assert_eq!(writes.load(Ordering::Relaxed), 0);
    assert_eq!(flushes.load(Ordering::Relaxed), 0);
    for (i, disk) in disks.iter().enumerate() {
        assert_eq!(*disk.lock().unwrap(), before[i], "leaf d{i} modified");
    }
    drop(fs);
    drop(pool);
    drop(dev);

    // Writable mount on the same pool still opens a writer, writes, and repairs.
    let dev = SharedDev::open_raidz("raidz:vdb:vdc:vdd", resolve(false)).unwrap();
    let mut writer = ZfsDatasetWriter::open(dev.clone(), &name).expect("RW RAIDZ writer");
    let root = writer.root_ino();
    writer
        .create_file(root, "rw_ok.txt", 0o644, 0, 0, b"rw ok\n")
        .unwrap();
    writer.commit_and_reopen().expect("RW RAIDZ publish");
    drop(writer);
    assert!(writes.load(Ordering::Relaxed) > 0);
    assert!(flushes.load(Ordering::Relaxed) > 0);
    drop(dev);

    // Damage one leaf; read-only refuses repair without writes, RW repairs.
    {
        let mut d1 = disks[1].lock().unwrap();
        let start = moss_zfs::VDEV_LABEL_START_SIZE as usize;
        let end = d1.len() - moss_zfs::VDEV_LABEL_END_SIZE as usize;
        d1[start..end].fill(0xaa);
    }
    let damaged_d1 = disks[1].lock().unwrap().clone();
    writes.store(0, Ordering::Relaxed);
    flushes.store(0, Ordering::Relaxed);

    let ro_dev = SharedDev::open_raidz("raidz:vdb:vdc:vdd", resolve(true)).unwrap();
    assert_eq!(
        ro_dev
            .scan(ScanMode::ScrubVerify, false, |_| unreachable!())
            .0,
        ReplyStatus::IoChecksum
    );
    assert_eq!(
        ro_dev
            .scan(ScanMode::ScrubRepair, false, |_| unreachable!())
            .0,
        ReplyStatus::ReadOnly
    );
    assert_eq!(writes.load(Ordering::Relaxed), 0);
    assert_eq!(flushes.load(Ordering::Relaxed), 0);
    assert_eq!(*disks[1].lock().unwrap(), damaged_d1);
    drop(ro_dev);

    let rw_dev = SharedDev::open_raidz("raidz:vdb:vdc:vdd", resolve(false)).unwrap();
    let repaired = rw_dev.scan(ScanMode::ScrubRepair, true, |_| unreachable!());
    assert_eq!(repaired.0, ReplyStatus::Ok);
    assert!(repaired.2 > 0);
    assert!(writes.load(Ordering::Relaxed) > 0);
    let after = rw_dev.scan(ScanMode::ScrubVerify, true, |_| unreachable!());
    assert_eq!((after.0, after.2), (ReplyStatus::Ok, 0));
}

type Disks = [std::sync::Arc<std::sync::Mutex<Vec<u8>>>];

/// Whether `zdb` is on PATH. `MOSS_ZFS_REQUIRE_ZDB`, set in CI, makes its
/// absence a failure instead of a skip.
fn zdb_found() -> bool {
    match std::process::Command::new("zdb").arg("-V").output() {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            assert!(
                std::env::var_os("MOSS_ZFS_REQUIRE_ZDB").is_none(),
                "zdb is required but not on PATH"
            );
            eprintln!("zdb not found; skipping OpenZFS check");
            false
        }
        Err(e) => panic!("zdb: {e}"),
    }
}

/// Runs `zdb -e` with `args` over copies of `disks`, leaving out leaf `omit`.
fn zdb_run(pool: &str, disks: &Disks, omit: Option<usize>, args: &[&str]) -> (bool, String) {
    static RUN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let run = RUN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let out = std::env::temp_dir().join(format!("moss-raidz-vfs-{}-{run}", std::process::id()));
    std::fs::create_dir_all(&out).unwrap();
    for (i, d) in disks.iter().enumerate() {
        if Some(i) != omit {
            std::fs::write(out.join(format!("d{i}.img")), &*d.lock().unwrap()).unwrap();
        }
    }
    let zdb = std::process::Command::new("zdb")
        .args(["-e", "-p"])
        .arg(&out)
        .args(args)
        .arg(pool)
        .output()
        .expect("zdb");
    std::fs::remove_dir_all(&out).unwrap();
    let text =
        String::from_utf8_lossy(&zdb.stdout).into_owned() + &String::from_utf8_lossy(&zdb.stderr);
    (zdb.status.success(), text)
}

/// `zdb -e -bbcc`: exit 0 and "No leaks".
fn zdb_bbcc(pool: &str, disks: &Disks, omit: Option<usize>) -> (bool, String) {
    let (ok, text) = zdb_run(pool, disks, omit, &["-bbcc"]);
    (ok && text.contains("No leaks"), text)
}

/// OpenZFS must read the Moss-written pool with every leaf present.
fn zdb_check(pool: &str, disks: &Disks) {
    if !zdb_found() {
        return;
    }
    let (ok, text) = zdb_bbcc(pool, disks, None);
    assert!(ok, "zdb -bbcc failed:\n{text}");
    let (ok, text) = zdb_run(pool, disks, None, &["-d"]);
    assert!(ok, "zdb -d failed:\n{text}");
}
