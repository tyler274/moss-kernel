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

pub(crate) const EXEC_PROBE: &str = "--probe-landlock-exec";
// Distinguish the probe from a successful ordinary suite invocation.
const PROBE_OK: u8 = 42;

pub(crate) fn exec_probe() -> std::process::ExitCode {
    let mut args = std::env::args().skip(2);
    let parent: i32 = args.next().unwrap().parse().unwrap();
    let rules: i32 = args.next().unwrap().parse().unwrap();
    // SAFETY: these calls take integer descriptors and static C strings only.
    unsafe {
        assert_eq!(libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0), 1);
        assert_eq!(libc::fcntl(rules, libc::F_GETFD), -1);
        assert_eq!(errno(), libc::EBADF);
        assert_eq!(libc::mkdirat(parent, c"created".as_ptr(), 0o700), 0);
        assert_eq!(libc::mkdir(c"/tmp/ll-moved/direct".as_ptr(), 0o700), 0);
        assert_eq!(libc::mkdirat(parent, c"outside/denied".as_ptr(), 0o700), -1);
        assert_eq!(errno(), libc::EACCES);
        assert_eq!(libc::mkdir(c"/tmp/ll-original/denied".as_ptr(), 0o700), -1);
        assert_eq!(errno(), libc::EACCES);
        assert_eq!(
            libc::mkdir(c"/tmp/ll-moved-sibling/denied".as_ptr(), 0o700),
            -1
        );
        assert_eq!(errno(), libc::EACCES);
    }
    std::process::ExitCode::from(PROBE_OK)
}

fn test_landlock_exec_identity() {
    use std::ffi::CString;
    const MAKE_DIR: u64 = 1 << 7;
    fs::create_dir("/tmp/ll-original").unwrap();
    fs::create_dir("/tmp/ll-moved-sibling").unwrap();
    std::os::unix::fs::symlink("/tmp/ll-moved-sibling", "/tmp/ll-original/outside").unwrap();
    let parent = fs::File::open("/tmp/ll-original").unwrap();
    let mut attr = [0u8; 12];
    attr[..8].copy_from_slice(&MAKE_DIR.to_ne_bytes());
    attr[8..].copy_from_slice(&parent.as_raw_fd().to_ne_bytes());
    // SAFETY: the ABI buffers live through each call. Preserve only the
    // directory descriptor across exec; the ruleset must close by default.
    let rules = unsafe {
        assert_eq!(libc::fcntl(parent.as_raw_fd(), libc::F_SETFD, 0), 0);
        let fd = libc::syscall(444, &MAKE_DIR, 8usize, 0);
        assert!(fd >= 0);
        assert_eq!(libc::syscall(445, fd, 1, attr.as_ptr(), 0), 0);
        fd as i32
    };
    // The grant must follow the directory object, not its original pathname.
    fs::rename("/tmp/ll-original", "/tmp/ll-moved").unwrap();
    fs::create_dir("/tmp/ll-original").unwrap();
    let probe = CString::new(EXEC_PROBE).unwrap();
    let dir_arg = CString::new(parent.as_raw_fd().to_string()).unwrap();
    let rules_arg = CString::new(rules.to_string()).unwrap();
    let argv = [
        c"/bin/usertest".as_ptr(),
        probe.as_ptr(),
        dir_arg.as_ptr(),
        rules_arg.as_ptr(),
        core::ptr::null(),
    ];
    // SAFETY: argv and envp are null-terminated; all argument storage is live
    // until exec. The child performs only execve or _exit after fork.
    unsafe {
        assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
        assert_eq!(libc::syscall(446, rules, 0), 0);
        let pid = libc::fork();
        assert!(pid >= 0);
        if pid == 0 {
            libc::execve(argv[0], argv.as_ptr(), [core::ptr::null()].as_ptr());
            libc::_exit(127);
        }
        assert_eq!(libc::close(rules), 0);
        let mut status = 0;
        assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), i32::from(PROBE_OK));
    }
    fs::remove_file("/tmp/ll-moved/outside").unwrap();
    fs::remove_dir("/tmp/ll-moved/direct").unwrap();
    fs::remove_dir("/tmp/ll-moved/created").unwrap();
    for path in ["/tmp/ll-original", "/tmp/ll-moved-sibling", "/tmp/ll-moved"] {
        fs::remove_dir(path).unwrap();
    }
}

register_test!(test_landlock_exec_identity);
