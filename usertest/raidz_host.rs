//! Build with `rustc --edition=2024 --test usertest/raidz_host.rs` and pass
//! `--extern moss_zfs=... --extern moss_zfs_ioctl=...` for the two host rlibs.
//! `--cfg moss_zfs_host` selects the std mutex; this file is not part of the kernel crate.
//! Set MOSS_ZFS_M5B_ORACLE_DIR to the directory containing the RAIDZ1 oracle images.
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
            let result = leaf.scan(r.mode, |repair| {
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
            let result = raidz.scan(r.mode, |_| panic!("RAIDZ must not use leaf scrub"));
            assert_eq!(result.0, raidz_status);
            assert_eq!(reads.get() > 0, mode == ScanMode::ScrubVerify);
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

/// OpenZFS must read the Moss-written pool. Skipped only when `zdb` is absent.
fn zdb_check(pool: &str, disks: &[std::sync::Arc<std::sync::Mutex<Vec<u8>>>]) {
    let out = std::env::temp_dir().join(format!("moss-raidz-vfs-{}", std::process::id()));
    std::fs::create_dir_all(&out).unwrap();
    for (i, d) in disks.iter().enumerate() {
        std::fs::write(out.join(format!("d{i}.img")), &*d.lock().unwrap()).unwrap();
    }
    for args in [&["-bbcc"][..], &["-d"][..]] {
        let zdb = match std::process::Command::new("zdb")
            .args(["-e", "-p"])
            .arg(&out)
            .args(args)
            .arg(pool)
            .output()
        {
            Ok(zdb) => zdb,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("zdb not found; skipping OpenZFS check");
                break;
            }
            Err(e) => panic!("zdb: {e}"),
        };
        let text = String::from_utf8_lossy(&zdb.stdout);
        assert!(zdb.status.success(), "zdb {args:?} failed:\n{text}");
        if args == ["-bbcc"] {
            assert!(text.contains("No leaks"), "zdb reported leaks:\n{text}");
        }
    }
    std::fs::remove_dir_all(&out).unwrap();
}
