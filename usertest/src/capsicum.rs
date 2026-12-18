use crate::register_test;
use std::{fs, io, os::fd::AsRawFd};

const PR_MOSS_CAP_ENTER: i32 = 0x4d4f_5360;
const PR_MOSS_CAP_GETMODE: i32 = 0x4d4f_5361;
const PR_MOSS_CAP_RIGHTS_LIMIT: i32 = 0x4d4f_5362;
const PR_MOSS_CAP_IOCTLS_LIMIT: i32 = 0x4d4f_5363;
const PR_MOSS_CAP_RIGHTS_GET: i32 = 0x4d4f_5364;

const ECAPMODE: i32 = 134;
const ENOTCAPABLE: i32 = 135;

const CAP_READ: u64 = 1 << 0;
const CAP_WRITE: u64 = 1 << 1;
const CAP_SEEK: u64 = 1 << 2;
const CAP_FSTAT: u64 = 1 << 8;

fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap()
}

/// Raw `prctl`, passing every argument as a full register.
unsafe fn prctl(op: i32, a: u64, b: u64, c: u64) -> i64 {
    unsafe { libc::syscall(libc::SYS_prctl, op, a, b, c, 0u64) }
}

/// Runs `f` in a forked child and asserts it exits 0. `f` returns the 1-based
/// number of the first failed step, or 0. Capability mode can't be left, so
/// each check that enters it does so in its own child.
fn in_child(f: impl FnOnce() -> i32) {
    // SAFETY: the child only makes syscalls and then `_exit`s without
    // unwinding or returning into the test harness.
    unsafe {
        let child = libc::fork();
        assert!(child >= 0);
        if child == 0 {
            libc::_exit(f());
        }
        let mut status = 0;
        assert_eq!(libc::waitpid(child, &mut status, 0), child);
        assert!(libc::WIFEXITED(status), "child status {status:#x}");
        assert_eq!(libc::WEXITSTATUS(status), 0, "capsicum step failed");
    }
}

fn test_capsicum_rights_limit() {
    fs::write("/tmp/cap-rights", b"hello").unwrap();
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/tmp/cap-rights")
        .unwrap();
    let fd = file.as_raw_fd();
    let mut buf = [0u8; 5];
    // SAFETY: `buf` outlives every call that writes to it.
    unsafe {
        assert_eq!(
            prctl(PR_MOSS_CAP_RIGHTS_LIMIT, fd as u64, CAP_READ | CAP_FSTAT, 0),
            0
        );
        assert_eq!(
            prctl(PR_MOSS_CAP_RIGHTS_GET, fd as u64, 0, 0) as u64,
            CAP_READ | CAP_FSTAT
        );
        assert_eq!(libc::read(fd, buf.as_mut_ptr().cast(), 5), 5);
        assert_eq!(&buf, b"hello");
        assert_eq!(libc::write(fd, buf.as_ptr().cast(), 5), -1);
        assert_eq!(errno(), ENOTCAPABLE);
        assert_eq!(libc::lseek(fd, 0, libc::SEEK_SET), -1);
        assert_eq!(errno(), ENOTCAPABLE);
        let mut st: libc::stat = core::mem::zeroed();
        assert_eq!(libc::fstat(fd, &mut st), 0);
        // Rights never grow back.
        assert_eq!(
            prctl(PR_MOSS_CAP_RIGHTS_LIMIT, fd as u64, CAP_READ | CAP_WRITE, 0),
            -1
        );
        assert_eq!(errno(), ENOTCAPABLE);
        // `dup` keeps the narrowed rights.
        let dup = libc::dup(fd);
        assert!(dup >= 0);
        assert_eq!(libc::write(dup, buf.as_ptr().cast(), 5), -1);
        assert_eq!(errno(), ENOTCAPABLE);
        assert_eq!(libc::close(dup), 0);
        // A positional read needs SEEK too.
        assert_eq!(libc::pread(fd, buf.as_mut_ptr().cast(), 5, 0), -1);
        assert_eq!(errno(), ENOTCAPABLE);
    }
    drop(file);
    fs::remove_file("/tmp/cap-rights").unwrap();
}

register_test!(test_capsicum_rights_limit);

fn test_capsicum_ioctl_allow_list() {
    let file = fs::File::open("/dev/null").unwrap();
    let fd = file.as_raw_fd();
    let allowed: [u32; 1] = [libc::FIONREAD as u32];
    // SAFETY: `allowed` and `n` outlive the calls that use them.
    unsafe {
        assert_eq!(
            prctl(
                PR_MOSS_CAP_IOCTLS_LIMIT,
                fd as u64,
                allowed.as_ptr() as u64,
                1
            ),
            0
        );
        let mut n: libc::c_int = 0;
        assert_eq!(libc::ioctl(fd, libc::TIOCGPGRP, &mut n), -1);
        assert_eq!(errno(), ENOTCAPABLE);
        // Widening the allow-list is refused.
        let wider: [u32; 2] = [libc::FIONREAD as u32, libc::TIOCGPGRP as u32];
        assert_eq!(
            prctl(
                PR_MOSS_CAP_IOCTLS_LIMIT,
                fd as u64,
                wider.as_ptr() as u64,
                2
            ),
            -1
        );
        assert_eq!(errno(), ENOTCAPABLE);
        // Dropping IOCTL refuses even listed commands.
        assert_eq!(prctl(PR_MOSS_CAP_RIGHTS_LIMIT, fd as u64, CAP_READ, 0), 0);
        assert_eq!(libc::ioctl(fd, libc::FIONREAD, &mut n), -1);
        assert_eq!(errno(), ENOTCAPABLE);
    }
}

register_test!(test_capsicum_ioctl_allow_list);

fn test_capsicum_cap_enter() {
    fs::create_dir_all("/tmp/cap-dir/sub").unwrap();
    fs::write("/tmp/cap-dir/sub/f", b"x").unwrap();
    fs::write("/tmp/cap-outside", b"y").unwrap();
    let dir = fs::File::open("/tmp/cap-dir").unwrap();
    let dirfd = dir.as_raw_fd();
    let ro = fs::File::open("/tmp/cap-dir/sub/f").unwrap();
    let rofd = ro.as_raw_fd();

    in_child(|| unsafe {
        let steps: [&dyn Fn() -> bool; 23] = [
            &|| prctl(PR_MOSS_CAP_GETMODE, 0, 0, 0) == 0,
            &|| prctl(PR_MOSS_CAP_RIGHTS_LIMIT, rofd as u64, CAP_READ, 0) == 0,
            &|| prctl(PR_MOSS_CAP_ENTER, 0, 0, 0) == 0,
            &|| prctl(PR_MOSS_CAP_GETMODE, 0, 0, 0) == 1,
            // Global namespaces are gone.
            &|| {
                libc::open(c"/tmp/cap-outside".as_ptr(), libc::O_RDONLY) == -1
                    && errno() == ECAPMODE
            },
            &|| {
                libc::openat(libc::AT_FDCWD, c"cap-outside".as_ptr(), libc::O_RDONLY) == -1
                    && errno() == ECAPMODE
            },
            &|| libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) == -1 && errno() == ECAPMODE,
            &|| libc::chdir(c"/".as_ptr()) == -1 && errno() == ECAPMODE,
            &|| libc::kill(1, 0) == -1 && errno() == ECAPMODE,
            &|| {
                let mut st: libc::stat = core::mem::zeroed();
                libc::stat(c"/tmp/cap-outside".as_ptr(), &mut st) == -1 && errno() == ECAPMODE
            },
            &|| {
                let mut st: libc::stat = core::mem::zeroed();
                libc::fstatat(libc::AT_FDCWD, c"cap-outside".as_ptr(), &mut st, 0) == -1
                    && errno() == ECAPMODE
            },
            &|| {
                let mut v = [0u8; 8];
                libc::lgetxattr(
                    c"/tmp/cap-outside".as_ptr(),
                    c"user.x".as_ptr(),
                    v.as_mut_ptr().cast(),
                    v.len(),
                ) == -1
                    && errno() == ECAPMODE
            },
            &|| {
                libc::lsetxattr(
                    c"/tmp/cap-outside".as_ptr(),
                    c"user.x".as_ptr(),
                    b"y".as_ptr().cast(),
                    1,
                    0,
                ) == -1
                    && errno() == ECAPMODE
            },
            &|| {
                let mut v = [0u8; 64];
                libc::llistxattr(c"/tmp/cap-outside".as_ptr(), v.as_mut_ptr().cast(), v.len()) == -1
                    && errno() == ECAPMODE
            },
            &|| {
                libc::lremovexattr(c"/tmp/cap-outside".as_ptr(), c"user.x".as_ptr()) == -1
                    && errno() == ECAPMODE
            },
            // Lookups beneath a held directory still work, but cannot climb out.
            &|| libc::openat(dirfd, c"sub/f".as_ptr(), libc::O_RDONLY) >= 0,
            &|| {
                libc::openat(dirfd, c"../cap-outside".as_ptr(), libc::O_RDONLY) == -1
                    && errno() == ENOTCAPABLE
            },
            &|| {
                libc::openat(dirfd, c"/tmp/cap-outside".as_ptr(), libc::O_RDONLY) == -1
                    && errno() == ECAPMODE
            },
            // Held descriptors keep their rights; narrowed ones stay narrowed.
            &|| {
                let mut b = [0u8; 1];
                libc::read(rofd, b.as_mut_ptr().cast(), 1) == 1
            },
            &|| libc::write(rofd, c"z".as_ptr().cast(), 1) == -1 && errno() == ENOTCAPABLE,
            // A directory fd without LOOKUP can't be used for lookups.
            &|| {
                prctl(
                    PR_MOSS_CAP_RIGHTS_LIMIT,
                    dirfd as u64,
                    CAP_READ | CAP_SEEK,
                    0,
                ) == 0
            },
            &|| {
                libc::openat(dirfd, c"sub/f".as_ptr(), libc::O_RDONLY) == -1
                    && errno() == ENOTCAPABLE
            },
            // Capability mode is inherited and can't be left.
            &|| {
                let child = libc::fork();
                if child == 0 {
                    let inherited = prctl(PR_MOSS_CAP_GETMODE, 0, 0, 0) == 1
                        && libc::open(c"/tmp/cap-outside".as_ptr(), libc::O_RDONLY) == -1
                        && errno() == ECAPMODE;
                    libc::_exit(i32::from(!inherited));
                }
                let mut status = 0;
                child > 0 && libc::waitpid(child, &mut status, 0) == child && status == 0
            },
        ];
        steps
            .iter()
            .position(|step| !step())
            .map_or(0, |i| i as i32 + 1)
    });

    // The parent was never in capability mode.
    // SAFETY: plain syscall with no pointers.
    assert_eq!(unsafe { prctl(PR_MOSS_CAP_GETMODE, 0, 0, 0) }, 0);
    drop((dir, ro));
    fs::remove_file("/tmp/cap-dir/sub/f").unwrap();
    fs::remove_dir("/tmp/cap-dir/sub").unwrap();
    fs::remove_dir("/tmp/cap-dir").unwrap();
    fs::remove_file("/tmp/cap-outside").unwrap();
}

register_test!(test_capsicum_cap_enter);

fn test_capsicum_scm_rights_keeps_rights() {
    fs::write("/tmp/cap-scm", b"z").unwrap();
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/tmp/cap-scm")
        .unwrap();
    let fd = file.as_raw_fd();
    // SAFETY: every buffer passed to the kernel outlives the call, and the
    // control buffer is sized with `CMSG_SPACE` for one descriptor.
    unsafe {
        assert_eq!(prctl(PR_MOSS_CAP_RIGHTS_LIMIT, fd as u64, CAP_READ, 0), 0);
        let mut sv = [0i32; 2];
        assert_eq!(
            libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()),
            0
        );

        let space = libc::CMSG_SPACE(size_of::<i32>() as u32) as usize;
        let mut ctrl = vec![0u8; space];
        let mut byte = [b'x'];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: 1,
        };
        let mut msg: libc::msghdr = core::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctrl.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<i32>() as u32) as _;
        libc::CMSG_DATA(cmsg).cast::<i32>().write_unaligned(fd);
        assert_eq!(libc::sendmsg(sv[0], &msg, 0), 1);

        let mut rctrl = vec![0u8; space];
        let mut rbyte = [0u8];
        let mut riov = libc::iovec {
            iov_base: rbyte.as_mut_ptr().cast(),
            iov_len: 1,
        };
        let mut rmsg: libc::msghdr = core::mem::zeroed();
        rmsg.msg_iov = &mut riov;
        rmsg.msg_iovlen = 1;
        rmsg.msg_control = rctrl.as_mut_ptr().cast();
        rmsg.msg_controllen = space as _;
        assert_eq!(libc::recvmsg(sv[1], &mut rmsg, 0), 1);
        let rcmsg = libc::CMSG_FIRSTHDR(&rmsg);
        assert!(!rcmsg.is_null());
        let got = libc::CMSG_DATA(rcmsg).cast::<i32>().read_unaligned();
        assert!(got >= 0 && got != fd);

        assert_eq!(
            prctl(PR_MOSS_CAP_RIGHTS_GET, got as u64, 0, 0) as u64,
            CAP_READ
        );
        assert_eq!(libc::write(got, c"w".as_ptr().cast(), 1), -1);
        assert_eq!(errno(), ENOTCAPABLE);
        for fd in [got, sv[0], sv[1]] {
            assert_eq!(libc::close(fd), 0);
        }
    }
    drop(file);
    fs::remove_file("/tmp/cap-scm").unwrap();
}

register_test!(test_capsicum_scm_rights_keeps_rights);
