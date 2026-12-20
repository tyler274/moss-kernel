//! Live tests for VFS `casefold` (`FS_IOC_GETFLAGS`/`FS_IOC_SETFLAGS` +
//! `FS_CASEFOLD_FL` on `tmpfs`) and `x86_64` `FSGSBASE`/TEB `ARCH_SET_FS` /
//! `ARCH_GET_FS` switching (`DAB-280`).

use crate::register_test;
use std::ffi::CString;

const FS_IOC_GETFLAGS: libc::c_ulong = 0x8008_6601;
const FS_IOC_SETFLAGS: libc::c_ulong = 0x4008_6602;
const FS_CASEFOLD_FL: u64 = 0x4000_0000;

fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn test_tmpfs_casefold_ioctl_and_lookup() {
    let dir_path = CString::new("/tmp/moss_casefold_test").unwrap();
    let orig_file = CString::new("/tmp/moss_casefold_test/ReadMe.TXT").unwrap();
    let lower_file = CString::new("/tmp/moss_casefold_test/readme.txt").unwrap();
    let upper_file = CString::new("/tmp/moss_casefold_test/README.TXT").unwrap();

    // Clean any leftover directory from an aborted prior run.
    // SAFETY: Static C string paths.
    unsafe {
        let _ = libc::unlink(orig_file.as_ptr());
        let _ = libc::rmdir(dir_path.as_ptr());
        assert_eq!(
            libc::mkdir(dir_path.as_ptr(), 0o755),
            0,
            "mkdir failed: errno={}",
            last_errno()
        );
    }

    // SAFETY: Valid directory path opened read-only.
    let dfd = unsafe { libc::open(dir_path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
    assert!(dfd >= 0, "open dir failed: errno={}", last_errno());

    let mut flags: u64 = 0xDEAD_BEEF;
    // SAFETY: `dfd` is a valid directory fd and `flags` is a live `u64`.
    let rc = unsafe { libc::ioctl(dfd, FS_IOC_GETFLAGS as _, &mut flags) };
    assert_eq!(rc, 0, "FS_IOC_GETFLAGS failed: errno={}", last_errno());
    assert_eq!(flags, 0);

    let enable = FS_CASEFOLD_FL;
    // SAFETY: `dfd` is an empty directory fd and `enable` is a live `u64`.
    let rc = unsafe { libc::ioctl(dfd, FS_IOC_SETFLAGS as _, &enable) };
    assert_eq!(rc, 0, "FS_IOC_SETFLAGS(casefold) failed: {}", last_errno());

    let mut after: u64 = 0;
    // SAFETY: `dfd` is a valid directory fd and `after` is a live `u64`.
    assert_eq!(
        unsafe { libc::ioctl(dfd, FS_IOC_GETFLAGS as _, &mut after) },
        0
    );
    assert_eq!(after, FS_CASEFOLD_FL);

    // Create `ReadMe.TXT` and write payload.
    // SAFETY: Valid C string path and stack buffer.
    let fd = unsafe {
        libc::open(
            orig_file.as_ptr(),
            libc::O_CREAT | libc::O_EXCL | libc::O_RDWR,
            0o644,
        )
    };
    assert!(fd >= 0, "create ReadMe.TXT failed: {}", last_errno());
    let payload = b"CF";
    // SAFETY: `fd` and `payload` are valid.
    assert_eq!(
        unsafe { libc::write(fd, payload.as_ptr().cast(), payload.len()) },
        payload.len() as isize
    );
    // SAFETY: `fd` is valid.
    unsafe { assert_eq!(libc::close(fd), 0) };

    // Case-insensitive lookup reads the exact file created as `ReadMe.TXT`.
    // SAFETY: Valid C string path.
    let rfd = unsafe { libc::open(lower_file.as_ptr(), libc::O_RDONLY) };
    assert!(
        rfd >= 0,
        "casefold open(readme.txt) failed: errno={}",
        last_errno()
    );
    let mut buf = [0u8; 2];
    // SAFETY: `rfd` and `buf` are valid.
    assert_eq!(
        unsafe { libc::read(rfd, buf.as_mut_ptr().cast(), buf.len()) },
        2
    );
    assert_eq!(&buf, b"CF");
    // SAFETY: `rfd` is valid.
    unsafe { assert_eq!(libc::close(rfd), 0) };

    // Creating a case-colliding file must fail with EEXIST.
    // SAFETY: Valid C string path.
    let dup = unsafe {
        libc::open(
            upper_file.as_ptr(),
            libc::O_CREAT | libc::O_EXCL | libc::O_RDWR,
            0o644,
        )
    };
    assert_eq!(dup, -1);
    assert_eq!(last_errno(), libc::EEXIST);

    // Toggling casefold off on a non-empty directory must fail with ENOTEMPTY.
    let disable: u64 = 0;
    // SAFETY: `dfd` is non-empty; testing ENOTEMPTY rejection.
    assert_eq!(
        unsafe { libc::ioctl(dfd, FS_IOC_SETFLAGS as _, &disable) },
        -1
    );
    assert_eq!(last_errno(), libc::ENOTEMPTY);

    // Casefolded unlink empties the directory, permitting toggle back to 0.
    // SAFETY: Valid C string path.
    assert_eq!(unsafe { libc::unlink(lower_file.as_ptr()) }, 0);
    // SAFETY: `dfd` is now empty.
    assert_eq!(
        unsafe { libc::ioctl(dfd, FS_IOC_SETFLAGS as _, &disable) },
        0
    );
    // SAFETY: `dfd` and `dir_path` are valid.
    unsafe {
        assert_eq!(libc::close(dfd), 0);
        assert_eq!(libc::rmdir(dir_path.as_ptr()), 0);
    }
}

register_test!(test_tmpfs_casefold_ioctl_and_lookup);

#[cfg(target_arch = "x86_64")]
fn test_arch_prctl_teb_switching() {
    const ARCH_SET_FS: libc::c_ulong = 0x1002;
    const ARCH_GET_FS: libc::c_ulong = 0x1003;

    let mut orig_fs: u64 = 0;
    // SAFETY: `ARCH_GET_FS` writes one `u64` into `orig_fs`.
    assert_eq!(
        unsafe { libc::syscall(libc::SYS_arch_prctl, ARCH_GET_FS, &mut orig_fs) },
        0
    );

    let teb_a: u64 = 0x1122_3344_5566_7788;
    let teb_b: u64 = 0x8877_6655_4433_2211;
    let read_fs0 = || -> u64 {
        let val: u64;
        // SAFETY: `FS` base points to a valid live stack `u64` when called below.
        unsafe {
            core::arch::asm!("mov {}, fs:[0]", out(reg) val, options(nostack, readonly, preserves_flags));
        }
        val
    };

    for (slot, expected) in [(&teb_a, teb_a), (&teb_b, teb_b)] {
        let addr = (slot as *const u64) as u64;
        // Restore `orig_fs` before invoking `assert_eq!` or any TLS-touching libc helper.
        // SAFETY: `addr` points to a live canonical user `u64`; `orig_fs` is saved above.
        let (rc_set, rc_get, queried, observed, rc_restore) = unsafe {
            let rc_set = libc::syscall(libc::SYS_arch_prctl, ARCH_SET_FS, addr);
            let mut queried: u64 = 0;
            let rc_get = libc::syscall(libc::SYS_arch_prctl, ARCH_GET_FS, &mut queried);
            let observed = if rc_set == 0 { read_fs0() } else { 0 };
            let rc_restore = libc::syscall(libc::SYS_arch_prctl, ARCH_SET_FS, orig_fs);
            (rc_set, rc_get, queried, observed, rc_restore)
        };
        assert_eq!(rc_restore, 0);
        assert_eq!(rc_set, 0);
        assert_eq!(rc_get, 0);
        assert_eq!(queried, addr);
        assert_eq!(observed, expected);
    }

    // Non-canonical and kernel-range `FS` bases must fail with EINVAL.
    for bad in [0x0000_8000_0000_0000u64, 0xffff_8000_0000_0000u64] {
        // SAFETY: Testing kernel validation rejection of invalid `FS` base.
        assert_eq!(
            unsafe { libc::syscall(libc::SYS_arch_prctl, ARCH_SET_FS, bad) },
            -1
        );
        assert_eq!(last_errno(), libc::EINVAL);
    }
}

#[cfg(target_arch = "x86_64")]
register_test!(test_arch_prctl_teb_switching);
