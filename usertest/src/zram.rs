//! Live `/dev/zram0` and `/sys/block/zram0/*` integration test.
//!
//! Exercises:
//! - `/sys/block/zram0/{initstate,disksize,comp_algorithm,mem_limit,mm_stat,reset}`
//! - `ZRAM_IOC_GET_STATS`, `ZRAM_IOC_WRITE_PAGE`, `ZRAM_IOC_READ_PAGE`,
//!   `ZRAM_IOC_DISCARD`, `ZRAM_IOC_CHECK_BACKING`
//! - Non-swappable refusal (`EPERM`) for `MemfdSecret`, `Vtl1Private`,
//!   `DmaPinned`, `HardRtPartition`, and `ZRAM_PAGE_FLAG_MLOCKED`
//! - Anti-double-compression guard (`EINVAL` for `BackingDeviceKind::Zram`)
//! - Sector `pread`/`pwrite` and `ZRAM_IOC_DISCARD` zeroization.

use crate::register_test;
use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::FileExt;
use std::os::unix::io::AsRawFd;

const PAGE_SIZE: usize = 4096;
const ZRAM_PAGE_HEADER_SIZE: usize = 24;
const ZRAM_PAGE_REQ_SIZE: usize = ZRAM_PAGE_HEADER_SIZE + PAGE_SIZE;
const ZRAM_STATS_SNAPSHOT_SIZE: usize = 192;

const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;
const ZRAM_MAGIC: u32 = b'Z' as u32;

const fn zram_ioc(dir: u32, nr: u32, size: usize) -> libc::c_ulong {
    ((dir << 30) | (ZRAM_MAGIC << 8) | nr | (((size as u32) & 0x3FFF) << 16)) as libc::c_ulong
}

const ZRAM_IOC_GET_STATS: libc::c_ulong = zram_ioc(IOC_READ, 0x03, ZRAM_STATS_SNAPSHOT_SIZE);
const ZRAM_IOC_WRITE_PAGE: libc::c_ulong = zram_ioc(IOC_WRITE, 0x05, ZRAM_PAGE_REQ_SIZE);
const ZRAM_IOC_READ_PAGE: libc::c_ulong = zram_ioc(IOC_READ | IOC_WRITE, 0x06, ZRAM_PAGE_REQ_SIZE);
const ZRAM_IOC_DISCARD: libc::c_ulong = zram_ioc(IOC_WRITE, 0x07, 16);
const ZRAM_IOC_CHECK_BACKING: libc::c_ulong = zram_ioc(IOC_WRITE, 0x0B, 4);

const ZRAM_PAGE_FLAG_MLOCKED: u8 = 0x01;

fn pattern_page(seed: u8) -> [u8; PAGE_SIZE] {
    let mut page = [0u8; PAGE_SIZE];
    for (i, b) in page.iter_mut().enumerate() {
        *b = seed.wrapping_add(((i / 16) % 7) as u8);
    }
    page
}

fn encode_page_req(page_idx: u64, sensitivity: u8, flags: u8, now_ms: u64, data: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; ZRAM_PAGE_REQ_SIZE];
    buf[0..8].copy_from_slice(&page_idx.to_le_bytes());
    buf[8] = sensitivity;
    buf[9] = flags;
    buf[16..24].copy_from_slice(&now_ms.to_le_bytes());
    buf[ZRAM_PAGE_HEADER_SIZE..].copy_from_slice(data);
    buf
}

fn zram_ioctl(fd: i32, req: libc::c_ulong, ptr: *mut libc::c_void) -> Result<i64, i32> {
    let rc = unsafe { libc::ioctl(fd, req as _, ptr) };
    if rc < 0 {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    } else {
        Ok(rc as i64)
    }
}

fn read_non_swappable_rejections(fd: i32) -> u64 {
    let mut stats = [0u8; ZRAM_STATS_SNAPSHOT_SIZE];
    zram_ioctl(fd, ZRAM_IOC_GET_STATS, stats.as_mut_ptr().cast()).expect("ZRAM_IOC_GET_STATS");
    u64::from_le_bytes(stats[88..96].try_into().unwrap())
}

fn read_mapped_pages(fd: i32) -> u64 {
    let mut stats = [0u8; ZRAM_STATS_SNAPSHOT_SIZE];
    zram_ioctl(fd, ZRAM_IOC_GET_STATS, stats.as_mut_ptr().cast()).expect("ZRAM_IOC_GET_STATS");
    u64::from_le_bytes(stats[24..32].try_into().unwrap())
}

fn test_zram_sysfs_attrs() {
    let initstate = match fs::read_to_string("/sys/block/zram0/initstate") {
        Ok(s) => s,
        Err(e) if e.kind() == ErrorKind::NotFound => return,
        Err(e) => panic!("read /sys/block/zram0/initstate: {e}"),
    };
    assert_eq!(initstate, "1\n");

    let algo = fs::read_to_string("/sys/block/zram0/comp_algorithm").expect("read comp_algorithm");
    assert!(algo.contains("[lz4]"), "unexpected comp_algorithm: {algo}");

    let disksize: u64 = fs::read_to_string("/sys/block/zram0/disksize")
        .expect("read disksize")
        .trim()
        .parse()
        .expect("numeric disksize");
    assert!(disksize > 0 && disksize.is_multiple_of(PAGE_SIZE as u64));

    let _mem_limit: u64 = fs::read_to_string("/sys/block/zram0/mem_limit")
        .expect("read mem_limit")
        .trim()
        .parse()
        .expect("numeric mem_limit");

    let mm_stat = fs::read_to_string("/sys/block/zram0/mm_stat").expect("read mm_stat");
    let fields: Vec<u64> = mm_stat
        .split_whitespace()
        .map(|s| s.parse::<u64>().expect("numeric mm_stat field"))
        .collect();
    assert_eq!(fields.len(), 9, "expected 9 mm_stat fields: {mm_stat}");

    // Bad disksize must be rejected cleanly with EINVAL.
    let err =
        fs::write("/sys/block/zram0/disksize", "512\n").expect_err("unaligned disksize must fail");
    assert_eq!(err.raw_os_error(), Some(libc::EINVAL));

    // Switch comp_algorithm while empty and restore.
    fs::write("/sys/block/zram0/comp_algorithm", "zstd-light\n").expect("switch to zstd-light");
    let updated =
        fs::read_to_string("/sys/block/zram0/comp_algorithm").expect("read updated comp_algorithm");
    assert!(updated.contains("[zstd-light]"), "got {updated}");
    fs::write("/sys/block/zram0/comp_algorithm", "lz4\n").expect("restore lz4");
}

register_test!(test_zram_sysfs_attrs);

fn test_zram_chardev_io_and_secret_refusal() {
    let file = match OpenOptions::new().read(true).write(true).open("/dev/zram0") {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return,
        Err(e) => panic!("open /dev/zram0: {e}"),
    };
    let fd = file.as_raw_fd();

    let baseline_refusals = read_non_swappable_rejections(fd);
    let page = pattern_page(0x3A);
    let mut write_req = encode_page_req(0, 0, 0, 100, &page);
    zram_ioctl(fd, ZRAM_IOC_WRITE_PAGE, write_req.as_mut_ptr().cast())
        .expect("normal page write must succeed");
    assert!(read_mapped_pages(fd) >= 1);

    let mut read_req = encode_page_req(0, 0, 0, 101, &[0u8; PAGE_SIZE]);
    let n = zram_ioctl(fd, ZRAM_IOC_READ_PAGE, read_req.as_mut_ptr().cast())
        .expect("normal page read must succeed");
    assert_eq!(n as usize, PAGE_SIZE);
    assert_eq!(&read_req[ZRAM_PAGE_HEADER_SIZE..], &page[..]);

    // Verify mm_stat reflects stored compressed page.
    let mm_stat = fs::read_to_string("/sys/block/zram0/mm_stat").expect("read mm_stat");
    let fields: Vec<u64> = mm_stat
        .split_whitespace()
        .map(|s| s.parse::<u64>().expect("numeric mm_stat field"))
        .collect();
    assert_eq!(fields.len(), 9);
    assert!(fields[0] >= PAGE_SIZE as u64);
    assert!(fields[1] > 0 && fields[1] < fields[0]);

    // All 4 protected classes plus mlock flag must fail with EPERM.
    for (sens, flags) in [(1, 0), (2, 0), (3, 0), (4, 0), (0, ZRAM_PAGE_FLAG_MLOCKED)] {
        let mut req = encode_page_req(1, sens, flags, 102, &page);
        let err = zram_ioctl(fd, ZRAM_IOC_WRITE_PAGE, req.as_mut_ptr().cast())
            .expect_err("protected/mlocked page must be refused");
        assert_eq!(err, libc::EPERM);
    }
    assert_eq!(read_non_swappable_rejections(fd), baseline_refusals + 5);

    // Anti-double-compression guard: RawBlock(0)/Nvme(1) allowed, Zram(2) rejected (EINVAL).
    for ok_kind in [0u32, 1u32] {
        let mut raw = ok_kind.to_le_bytes();
        zram_ioctl(fd, ZRAM_IOC_CHECK_BACKING, raw.as_mut_ptr().cast())
            .expect("raw/nvme backing allowed");
    }
    let mut zram_kind = 2u32.to_le_bytes();
    assert_eq!(
        zram_ioctl(fd, ZRAM_IOC_CHECK_BACKING, zram_kind.as_mut_ptr().cast()),
        Err(libc::EINVAL)
    );

    // Plain pwrite/pread round-trip + ZRAM_IOC_DISCARD zeroization.
    let page2 = pattern_page(0x55);
    file.write_all_at(&page2, PAGE_SIZE as u64)
        .expect("pwrite page 1");
    let mut out = [0u8; PAGE_SIZE];
    file.read_exact_at(&mut out, PAGE_SIZE as u64)
        .expect("pread page 1");
    assert_eq!(out, page2);

    let mut discard = [0u8; 16];
    discard[0..8].copy_from_slice(&8u64.to_le_bytes());
    discard[8..16].copy_from_slice(&8u64.to_le_bytes());
    zram_ioctl(fd, ZRAM_IOC_DISCARD, discard.as_mut_ptr().cast()).expect("ZRAM_IOC_DISCARD");
    file.read_exact_at(&mut out, PAGE_SIZE as u64)
        .expect("pread discarded page 1");
    assert!(out.iter().all(|&b| b == 0));

    // Reset via sysfs and confirm empty state.
    fs::write("/sys/block/zram0/reset", "1\n").expect("reset via sysfs");
    assert_eq!(read_mapped_pages(fd), 0);
}

register_test!(test_zram_chardev_io_and_secret_refusal);
