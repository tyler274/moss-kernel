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
        assert_eq!(libc::syscall(444, &(1u64 << 13), 8usize, 0), -1);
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

const READ_FILE: u64 = 1 << 2;
const WRITE_FILE: u64 = 1 << 1;
const READ_DIR: u64 = 1 << 3;
const EXECUTE: u64 = 1 << 0;
const MAKE_REG: u64 = 1 << 8;

/// Restrict the calling thread to `grants`, each a directory and its rights.
fn restrict(handled: u64, grants: &[(&fs::File, u64)]) {
    // SAFETY: the ABI buffers live through each call; descriptors are owned.
    unsafe {
        let fd = libc::syscall(444, &handled, 8usize, 0);
        assert!(fd >= 0);
        for (dir, rights) in grants {
            let mut attr = [0u8; 12];
            attr[..8].copy_from_slice(&rights.to_ne_bytes());
            attr[8..].copy_from_slice(&dir.as_raw_fd().to_ne_bytes());
            assert_eq!(libc::syscall(445, fd, 1, attr.as_ptr(), 0), 0);
        }
        assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
        assert_eq!(libc::syscall(446, fd, 0), 0);
        assert_eq!(libc::close(fd as i32), 0);
    }
}

fn open_errno(path: &std::ffi::CStr, flags: i32) -> i32 {
    // SAFETY: `path` is a valid C string; the descriptor is closed at once.
    unsafe {
        let fd = libc::open(path.as_ptr(), flags | libc::O_CLOEXEC, 0o600);
        if fd >= 0 {
            libc::close(fd);
            return 0;
        }
    }
    errno()
}

fn test_landlock_file_rights() {
    fs::create_dir_all("/tmp/llf-ok/sub").unwrap();
    fs::create_dir("/tmp/llf-deny").unwrap();
    fs::write("/tmp/llf-ok/sub/a", b"a").unwrap();
    fs::write("/tmp/llf-deny/b", b"b").unwrap();
    let ok = fs::File::open("/tmp/llf-ok").unwrap();
    // SAFETY: the child only makes raw syscalls and leaves through _exit.
    unsafe {
        let pid = libc::fork();
        assert!(pid >= 0);
        if pid == 0 {
            let handled = READ_FILE | WRITE_FILE | READ_DIR | EXECUTE | MAKE_REG;
            restrict(handled, &[(&ok, READ_FILE | READ_DIR | MAKE_REG)]);
            let checks = [
                open_errno(c"/tmp/llf-ok/sub/a", libc::O_RDONLY) == 0,
                open_errno(c"/tmp/llf-ok/sub", libc::O_RDONLY | libc::O_DIRECTORY) == 0,
                open_errno(c"/tmp/llf-ok/sub/a", libc::O_WRONLY) == libc::EACCES,
                open_errno(c"/tmp/llf-ok/sub/a", libc::O_RDWR) == libc::EACCES,
                open_errno(c"/tmp/llf-deny/b", libc::O_RDONLY) == libc::EACCES,
                open_errno(c"/tmp/llf-deny", libc::O_RDONLY | libc::O_DIRECTORY) == libc::EACCES,
                // tmpfs lacks `..` entries (ENOENT); either way it must not open.
                matches!(
                    open_errno(c"/tmp/llf-ok/../llf-deny/b", libc::O_RDONLY),
                    libc::EACCES | libc::ENOENT
                ),
                // MAKE_REG without WRITE_FILE: denied before anything is created.
                open_errno(c"/tmp/llf-ok/new", libc::O_WRONLY | libc::O_CREAT) == libc::EACCES,
                open_errno(c"/tmp/llf-deny/new", libc::O_RDONLY | libc::O_CREAT) == libc::EACCES,
                // Access mode 3 needs both read and write.
                open_errno(c"/tmp/llf-deny/b", libc::O_ACCMODE) == libc::EACCES,
                open_errno(c"/tmp/llf-ok/sub/a", libc::O_ACCMODE) == libc::EACCES,
                open_errno(c"/tmp/llf-ok/sub", libc::O_RDWR) == libc::EISDIR,
                libc::execve(
                    c"/bin/usertest".as_ptr(),
                    [c"/bin/usertest".as_ptr(), core::ptr::null()].as_ptr(),
                    [core::ptr::null()].as_ptr(),
                ) == -1
                    && errno() == libc::EACCES,
            ];
            // A second, empty layer drops the read grant for good.
            restrict(READ_FILE, &[]);
            let dropped = open_errno(c"/tmp/llf-ok/sub/a", libc::O_RDONLY) == libc::EACCES;
            let first = checks.iter().position(|ok| !ok).map_or(0, |i| i + 1);
            libc::_exit(if dropped { first as i32 } else { 100 });
        }
        let mut status = 0;
        assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0, "failed check (100: drop)");
    }
    assert!(!std::path::Path::new("/tmp/llf-ok/new").exists());
    assert!(!std::path::Path::new("/tmp/llf-deny/new").exists());
    fs::remove_file("/tmp/llf-ok/sub/a").unwrap();
    fs::remove_file("/tmp/llf-deny/b").unwrap();
    for path in ["/tmp/llf-ok/sub", "/tmp/llf-ok", "/tmp/llf-deny"] {
        fs::remove_dir(path).unwrap();
    }
}

register_test!(test_landlock_file_rights);

/// A restricted thread races an unrestricted sibling that keeps moving a
/// directory in and out of the granted tree. The denied path must never open,
/// whatever the interleaving of the walk and the moves.
fn test_landlock_concurrent_move() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    fs::create_dir_all("/tmp/llm-ok/x").unwrap();
    fs::create_dir("/tmp/llm-deny").unwrap();
    fs::write("/tmp/llm-ok/x/f", b"f").unwrap();
    let ok = fs::File::open("/tmp/llm-ok").unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let moves = Arc::new(AtomicUsize::new(0));
    let mover = {
        let (stop, moves) = (stop.clone(), moves.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                fs::rename("/tmp/llm-ok/x", "/tmp/llm-deny/x").unwrap();
                fs::rename("/tmp/llm-deny/x", "/tmp/llm-ok/x").unwrap();
                moves.fetch_add(1, Ordering::Relaxed);
            }
        })
    };
    let checker = std::thread::spawn(move || {
        restrict(READ_FILE | READ_DIR, &[(&ok, READ_FILE | READ_DIR)]);
        let (mut granted, mut leaked) = (0, 0);
        for _ in 0..4000 {
            match open_errno(c"/tmp/llm-deny/x/f", libc::O_RDONLY) {
                0 => leaked += 1,
                libc::EACCES | libc::ENOENT => {}
                e => panic!("denied path: errno {e}"),
            }
            match open_errno(c"/tmp/llm-ok/x/f", libc::O_RDONLY) {
                0 => granted += 1,
                libc::ENOENT => {}
                e => panic!("granted path: errno {e}"),
            }
        }
        (granted, leaked)
    });
    let (granted, leaked) = checker.join().unwrap();
    stop.store(true, Ordering::Relaxed);
    mover.join().unwrap();
    assert_eq!(leaked, 0, "a move widened access");
    assert!(granted > 0, "the granted path never opened");
    assert!(moves.load(Ordering::Relaxed) > 0, "no move raced the walks");
    fs::remove_file("/tmp/llm-ok/x/f").unwrap();
    for path in ["/tmp/llm-ok/x", "/tmp/llm-ok", "/tmp/llm-deny"] {
        fs::remove_dir(path).unwrap();
    }
}

register_test!(test_landlock_concurrent_move);
