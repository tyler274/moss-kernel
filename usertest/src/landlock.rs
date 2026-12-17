use crate::register_test;
use std::{fs, io, os::fd::AsRawFd};

fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap()
}

fn test_landlock_make_dir() {
    const MAKE_DIR: u64 = 1 << 7;
    fs::create_dir("/tmp/ll-allowed").unwrap();
    let allowed = fs::File::open("/tmp/ll-allowed").unwrap();
    fs::create_dir("/tmp/ll-other").unwrap();
    let other = fs::File::open("/tmp/ll-other").unwrap();
    let mut attr = [0u8; 12];
    attr[..8].copy_from_slice(&MAKE_DIR.to_ne_bytes());
    attr[8..].copy_from_slice(&allowed.as_raw_fd().to_ne_bytes());
    // SAFETY: all buffers cover the corresponding ABI structures. The suite
    // runs this test in its own process; the fork child exits without unwinding.
    unsafe {
        assert_eq!(libc::syscall(444, 0usize, 0usize, 1), -1);
        assert_eq!(errno(), libc::ENOSYS);
        assert_eq!(libc::syscall(444, &4u64, 8usize, 0), -1);
        assert_eq!(errno(), libc::EINVAL);
        let fd = libc::syscall(444, &MAKE_DIR, 8usize, 0);
        assert!(fd >= 0);
        assert_eq!(libc::syscall(446, fd, 0), -1);
        assert_eq!(errno(), libc::EPERM);
        assert_eq!(libc::syscall(445, fd, 1, attr.as_ptr(), 0), 0);
        assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
        assert_eq!(libc::syscall(446, fd, 0), 0);
        attr[8..].copy_from_slice(&other.as_raw_fd().to_ne_bytes());
        assert_eq!(libc::syscall(445, fd, 1, attr.as_ptr(), 0), 0);
        assert_eq!(libc::close(fd as i32), 0);
        assert_eq!(
            libc::mkdirat(allowed.as_raw_fd(), c"ll-ok".as_ptr(), 0o700),
            0
        );
        assert_eq!(
            libc::mkdirat(other.as_raw_fd(), c"denied".as_ptr(), 0o700),
            -1
        );
        assert_eq!(errno(), libc::EACCES);
        assert!(!std::path::Path::new("/tmp/ll-other/denied").exists());
        assert_eq!(
            libc::mkdirat(allowed.as_raw_fd(), c"/tmp/ll-other/escape".as_ptr(), 0o700),
            -1
        );
        assert_eq!(errno(), libc::EACCES);
        assert_eq!(
            libc::rename(
                c"/tmp/ll-allowed/ll-ok".as_ptr(),
                c"/tmp/ll-other/moved".as_ptr()
            ),
            -1
        );
        assert_eq!(errno(), libc::EPERM);
        let child = libc::fork();
        assert!(child >= 0);
        if child == 0 {
            let denied = libc::mkdir(c"/tmp/ll-other/inherited".as_ptr(), 0o700) == -1
                && errno() == libc::EACCES;
            let empty = libc::syscall(444, &MAKE_DIR, 8usize, 0);
            let stacked = empty >= 0
                && libc::syscall(446, empty, 0) == 0
                && libc::mkdirat(allowed.as_raw_fd(), c"stacked".as_ptr(), 0o700) == -1
                && errno() == libc::EACCES;
            libc::_exit(i32::from(!(denied && stacked)));
        }
        let mut status = 0;
        assert_eq!(libc::waitpid(child, &mut status, 0), child);
        assert_eq!(status, 0);
        assert_eq!(
            libc::mkdirat(allowed.as_raw_fd(), c"ll-parent".as_ptr(), 0o700),
            0
        );
    }
    for name in [
        "/tmp/ll-allowed/ll-parent",
        "/tmp/ll-allowed/ll-ok",
        "/tmp/ll-allowed",
        "/tmp/ll-other",
    ] {
        fs::remove_dir(name).unwrap();
    }
}

register_test!(test_landlock_make_dir);
