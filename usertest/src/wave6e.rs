use crate::register_test;
use std::ffi::CString;
use std::io::Read;

#[cfg(target_arch = "x86_64")]
const SYS_PERF_EVENT_OPEN: libc::c_long = 298;
#[cfg(target_arch = "aarch64")]
const SYS_PERF_EVENT_OPEN: libc::c_long = 241;

fn test_uaccess_and_dumpable_hardening() {
    unsafe {
        let null_p = CString::new("/dev/null").unwrap();
        let nfd = libc::open(null_p.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        assert!(nfd >= 0);
        let w1 = libc::write(nfd, 0x4141_4141_4141_4141usize as *const libc::c_void, 16);
        assert_eq!(w1, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EFAULT)
        );
        let w2 = libc::write(nfd, 0xFFFF_8000_0000_0000usize as *const libc::c_void, 16);
        assert_eq!(w2, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EFAULT)
        );
        libc::close(nfd);

        let zero_p = CString::new("/dev/zero").unwrap();
        let zfd = libc::open(zero_p.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
        assert!(zfd >= 0);
        let r1 = libc::read(zfd, 0xFFFF_8000_0000_1000usize as *mut libc::c_void, 16);
        assert_eq!(r1, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EFAULT)
        );
        libc::close(zfd);

        // PR_SET_DUMPABLE=0 isolation across same-UID sibling processes
        let mut pfd = [0i32; 2];
        assert_eq!(libc::pipe2(pfd.as_mut_ptr(), libc::O_CLOEXEC), 0);
        let target = libc::fork();
        assert!(target >= 0);
        if target == 0 {
            libc::close(pfd[0]);
            if libc::setgid(1000) != 0 || libc::setuid(1000) != 0 {
                libc::_exit(2);
            }
            if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
                libc::_exit(3);
            }
            if libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) != 0 {
                libc::_exit(4);
            }
            let secret: u64 = 0xCAFE_BABE_1234_5678;
            let addr = (&raw const secret) as usize;
            let _ = libc::write(pfd[1], (&raw const addr).cast(), size_of::<usize>());
            libc::close(pfd[1]);
            libc::usleep(300_000);
            libc::_exit(0);
        }
        libc::close(pfd[1]);
        let mut target_addr: usize = 0;
        assert_eq!(
            libc::read(pfd[0], (&raw mut target_addr).cast(), size_of::<usize>()),
            size_of::<usize>() as isize
        );
        libc::close(pfd[0]);

        let attacker = libc::fork();
        assert!(attacker >= 0);
        if attacker == 0 {
            if libc::setgid(1000) != 0 || libc::setuid(1000) != 0 {
                libc::_exit(10);
            }
            if libc::ptrace(
                libc::PTRACE_ATTACH,
                target,
                std::ptr::null_mut::<libc::c_void>(),
                std::ptr::null_mut::<libc::c_void>(),
            ) != -1
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
            {
                libc::_exit(11);
            }
            let mut buf = [0u8; 8];
            let local = libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: 8,
            };
            let remote = libc::iovec {
                iov_base: target_addr as *mut libc::c_void,
                iov_len: 8,
            };
            if libc::process_vm_readv(target, &local, 1, &remote, 1, 0) != -1
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
            {
                libc::_exit(12);
            }
            libc::_exit(0);
        }

        let mut st = 0;
        assert_eq!(libc::waitpid(attacker, &mut st, 0), attacker);
        assert!(libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0);
        libc::kill(target, libc::SIGKILL);
        libc::waitpid(target, std::ptr::null_mut(), 0);

        // Unaligned futex addresses must fail closed with EINVAL before sleeping.
        let mut futex_buf = [0u64; 2];
        let unaligned = (&raw mut futex_buf).cast::<u8>().add(1);
        let futex_wait = libc::syscall(
            libc::SYS_futex,
            unaligned,
            libc::FUTEX_WAIT | libc::FUTEX_PRIVATE_FLAG,
            0u32,
            std::ptr::null::<libc::timespec>(),
            std::ptr::null::<u32>(),
            0u32,
        );
        assert_eq!(futex_wait, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EINVAL)
        );
        let futex_wake = libc::syscall(
            libc::SYS_futex,
            unaligned,
            libc::FUTEX_WAKE | libc::FUTEX_PRIVATE_FLAG,
            1u32,
            0usize,
            0usize,
            0u32,
        );
        assert_eq!(futex_wake, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EINVAL)
        );

        // PR_SET_DUMPABLE must reject suidsafe (2) and upper-bit non-boolean values.
        assert_eq!(libc::prctl(libc::PR_SET_DUMPABLE, 2, 0, 0, 0), -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EINVAL)
        );
        assert_eq!(
            libc::prctl(libc::PR_SET_DUMPABLE, 1usize << 32, 0, 0, 0),
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EINVAL)
        );
    }
}

fn test_userns_maps_and_overlayfs() {
    unsafe {
        let pid = libc::fork();
        assert!(pid >= 0);
        if pid == 0 {
            if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) != 0 {
                libc::_exit(2);
            }
            if std::fs::write("/proc/self/setgroups", "deny").is_err() {
                libc::_exit(3);
            }
            let map = "0 0 1\n";
            if std::fs::write("/proc/self/uid_map", map).is_err() {
                libc::_exit(4);
            }
            if std::fs::write("/proc/self/gid_map", map).is_err() {
                libc::_exit(5);
            }
            let base = std::path::Path::new("/tmp/ut_userns_ovl");
            let _ = std::fs::remove_dir_all(base);
            let lower = base.join("lower");
            let upper = base.join("upper");
            let work = base.join("work");
            let merged = base.join("merged");
            if std::fs::create_dir_all(&lower).is_err()
                || std::fs::create_dir_all(&upper).is_err()
                || std::fs::create_dir_all(&work).is_err()
                || std::fs::create_dir_all(&merged).is_err()
            {
                libc::_exit(6);
            }
            if std::fs::write(lower.join("ok.txt"), b"OVL_OK").is_err() {
                libc::_exit(7);
            }
            let src = CString::new("overlay").unwrap();
            let tgt = CString::new(merged.to_str().unwrap()).unwrap();
            let fst = CString::new("overlay").unwrap();
            let opts = CString::new(format!(
                "lowerdir={},upperdir={},workdir={}",
                lower.display(),
                upper.display(),
                work.display()
            ))
            .unwrap();
            if libc::mount(
                src.as_ptr(),
                tgt.as_ptr(),
                fst.as_ptr(),
                0,
                opts.as_ptr().cast(),
            ) != 0
            {
                libc::_exit(8);
            }
            let read_back = std::fs::read(merged.join("ok.txt")).unwrap_or_default();
            let _ = libc::umount(tgt.as_ptr());
            let _ = std::fs::remove_dir_all(base);
            if read_back != b"OVL_OK" {
                libc::_exit(9);
            }
            libc::_exit(0);
        }
        let mut st = 0;
        assert_eq!(libc::waitpid(pid, &mut st, 0), pid);
        assert!(
            libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0,
            "userns overlay child exited status={st:#x}"
        );
    }
}

fn test_perf_event_open_and_moss_trace() {
    #[repr(C)]
    #[derive(Default)]
    struct PerfAttrMin {
        kind: u32,
        size: u32,
        config: u64,
        rest: [u64; 15],
    }

    unsafe {
        let attr = PerfAttrMin {
            kind: 1, // PERF_TYPE_SOFTWARE
            size: size_of::<PerfAttrMin>() as u32,
            config: 0, // PERF_COUNT_SW_CPU_CLOCK
            rest: [0; 15],
        };
        let pfd = libc::syscall(
            SYS_PERF_EVENT_OPEN,
            &raw const attr,
            0i32,
            -1i32,
            -1i32,
            8usize, // PERF_FLAG_FD_CLOEXEC
        ) as i32;
        assert!(pfd >= 0, "perf_event_open failed");

        let page = libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            pfd,
            0,
        );
        assert_ne!(page, libc::MAP_FAILED);
        let version = std::ptr::read_volatile(page.cast::<u32>());
        assert_eq!(version, 1);
        libc::munmap(page, 4096);

        let mut val: u64 = 0;
        assert_eq!(libc::read(pfd, (&raw mut val).cast(), 8), 8);

        // Verify PERF_EVENT_IOC_DISABLE freezes elapsed counts rather than discarding them.
        const PERF_EVENT_IOC_ENABLE: libc::Ioctl = 0x2400;
        const PERF_EVENT_IOC_DISABLE: libc::Ioctl = 0x2401;
        assert_eq!(libc::ioctl(pfd, PERF_EVENT_IOC_ENABLE, 0), 0);
        libc::usleep(5_000);
        assert_eq!(libc::ioctl(pfd, PERF_EVENT_IOC_DISABLE, 0), 0);
        let mut frozen: u64 = 0;
        assert_eq!(libc::read(pfd, (&raw mut frozen).cast(), 8), 8);
        assert!(frozen > 0, "disabled counter discarded elapsed progress");
        libc::usleep(5_000);
        let mut frozen_after: u64 = 0;
        assert_eq!(libc::read(pfd, (&raw mut frozen_after).cast(), 8), 8);
        assert_eq!(frozen_after, frozen, "disabled counter kept advancing");
        libc::close(pfd);

        // Unprivileged system-wide perf_event_open(pid = -1, cpu = 0) must return EPERM.
        let unpriv = libc::fork();
        assert!(unpriv >= 0);
        if unpriv == 0 {
            if libc::setgid(1000) != 0 || libc::setuid(1000) != 0 {
                libc::_exit(20);
            }
            let r = libc::syscall(
                SYS_PERF_EVENT_OPEN,
                &raw const attr,
                -1i32,
                0i32,
                -1i32,
                8usize,
            );
            if r != -1 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
                libc::_exit(21);
            }
            libc::_exit(0);
        }
        let mut st = 0;
        assert_eq!(libc::waitpid(unpriv, &mut st, 0), unpriv);
        assert!(libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0);
    }

    let mut trace = Vec::new();
    std::fs::File::open("/proc/moss_trace")
        .unwrap()
        .read_to_end(&mut trace)
        .unwrap();
    assert!(trace.len() >= 48);
    assert_eq!(&trace[0..8], b"MOSSTRC1");
    assert_eq!((trace.len() - 8) % 40, 0);

    let perf_txt = std::fs::read_to_string("/proc/moss_perf").unwrap();
    assert!(perf_txt.contains("syscall:"));
}

fn test_zfs_chardev_transport() {
    unsafe {
        let p = CString::new("/dev/zfs").unwrap();
        let fd = libc::open(p.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        assert!(fd >= 0, "open /dev/zfs failed");

        // Invalid magic frame must fail closed with EINVAL.
        let bad = [0u8; 24];
        assert_eq!(libc::write(fd, bad.as_ptr().cast(), bad.len()), -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EINVAL)
        );

        // Valid ZFS_IOC_POOL_STATS envelope ("nonexistent" -> ReplyStatus::NotFound = 2).
        let name = b"nonexistent";
        let payload_len = (2 + name.len()) as u32;
        let mut frame = Vec::with_capacity(24 + payload_len as usize);
        frame.extend_from_slice(&0x4D5A_4653u32.to_le_bytes()); // ZFS_IOCTL_MAGIC
        frame.extend_from_slice(&1u32.to_le_bytes()); // version 1
        frame.extend_from_slice(&0x5A05u32.to_le_bytes()); // ZFS_IOC_POOL_STATS
        frame.extend_from_slice(&0u32.to_le_bytes()); // flags
        frame.extend_from_slice(&payload_len.to_le_bytes());
        frame.extend_from_slice(&77u32.to_le_bytes()); // seq
        frame.extend_from_slice(&(name.len() as u16).to_le_bytes());
        frame.extend_from_slice(name);

        assert_eq!(
            libc::write(fd, frame.as_ptr().cast(), frame.len()),
            frame.len() as isize
        );

        let mut reply = [0u8; 52];
        assert_eq!(libc::read(fd, reply.as_mut_ptr().cast(), reply.len()), 52);
        assert_eq!(&reply[0..4], &0x4D5A_4653u32.to_le_bytes());
        assert_eq!(&reply[8..12], &0x5A05u32.to_le_bytes());
        assert_eq!(&reply[20..24], &77u32.to_le_bytes());
        let status = u32::from_le_bytes(reply[24..28].try_into().unwrap());
        assert_eq!(status, 2); // ReplyStatus::NotFound

        libc::close(fd);
    }
}

#[cfg(target_arch = "x86_64")]
fn test_clone_settls_rejects_non_canonical() {
    let bad_tls_values = [
        0x0000_8000_0000_0000usize,
        0xffff_7fff_ffff_ffffusize,
        0x4141_4141_4141_4141usize,
    ];
    let flags = (libc::CLONE_SETTLS | libc::SIGCHLD) as libc::c_long;

    for tls in bad_tls_values {
        let ret = unsafe { libc::syscall(libc::SYS_clone, flags, 0usize, 0usize, 0usize, tls) };
        if ret == 0 {
            unsafe { libc::_exit(2) };
        }
        if ret > 0 {
            let mut status = 0;
            unsafe { libc::waitpid(ret as libc::pid_t, &mut status, 0) };
            panic!("clone(CLONE_SETTLS, {tls:#x}) unexpectedly succeeded with pid {ret}");
        }
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EINVAL),
            "clone(CLONE_SETTLS, {tls:#x}) did not return EINVAL"
        );
    }
}

fn test_copy_user_partial_fault_rep_movsb() {
    unsafe {
        let page_size = libc::sysconf(libc::_SC_PAGESIZE) as usize;
        assert!(page_size >= 4096);

        let zero_p = CString::new("/dev/zero").unwrap();
        let zfd = libc::open(zero_p.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
        assert!(zfd >= 0);

        // Exercise buffers >= 64B so x86_64 ERMS and FSRM `rep movsb` paths are hit.
        for len in [64usize, 128, 256] {
            let half = len / 2;
            let pattern: Vec<u8> = (0..len).map(|i| ((i * 37 + 0x5A) & 0xFF) as u8).collect();

            let mfd = libc::memfd_create(c"uaccess-partial".as_ptr(), libc::MFD_CLOEXEC);
            assert!(mfd >= 0);
            assert_eq!(
                libc::pwrite(mfd, pattern.as_ptr().cast(), len, 0),
                len as isize
            );

            // 1. Mapped page straddling an unmapped page (AbortDenied -> EFAULT).
            let map = libc::mmap(
                std::ptr::null_mut(),
                2 * page_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(map, libc::MAP_FAILED);
            let base = map as *mut u8;
            assert_eq!(libc::munmap(base.add(page_size).cast(), page_size), 0);

            let straddle = base.add(page_size - half);
            for i in 0..half {
                std::ptr::write_volatile(straddle.add(i), 0xEE);
            }

            // Read-from-user (`copy_from_user`) fault mid-copy leaves file intact.
            assert_eq!(libc::pwrite(mfd, straddle.cast(), len, 0), -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EFAULT)
            );
            let mut check = vec![0u8; len];
            assert_eq!(
                libc::pread(mfd, check.as_mut_ptr().cast(), len, 0),
                len as isize
            );
            assert_eq!(check, pattern);

            // Write-to-user (`copy_to_user`) fault mid-copy returns EFAULT.
            assert_eq!(libc::pread(mfd, straddle.cast(), len, 0), -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EFAULT)
            );
            assert_eq!(libc::read(zfd, straddle.cast(), len), -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EFAULT)
            );

            assert_eq!(libc::munmap(base.cast(), page_size), 0);

            // 2. Write-to-user demand-paged boundary fault & resume (AbortDeferred).
            let lazy_dst_map = libc::mmap(
                std::ptr::null_mut(),
                2 * page_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(lazy_dst_map, libc::MAP_FAILED);
            let lazy_dst_base = lazy_dst_map as *mut u8;
            let lazy_dst = lazy_dst_base.add(page_size - half);
            for i in 0..half {
                std::ptr::write_volatile(lazy_dst.add(i), 0xCC);
            }
            assert_eq!(libc::pread(mfd, lazy_dst.cast(), len, 0), len as isize);
            let got = std::slice::from_raw_parts(lazy_dst, len);
            assert_eq!(got, pattern.as_slice());
            assert_eq!(libc::munmap(lazy_dst_base.cast(), 2 * page_size), 0);

            // 3. Read-from-user demand-paged boundary fault & resume (AbortDeferred).
            let lazy_src_map = libc::mmap(
                std::ptr::null_mut(),
                2 * page_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(lazy_src_map, libc::MAP_FAILED);
            let lazy_src_base = lazy_src_map as *mut u8;
            let lazy_src = lazy_src_base.add(page_size - half);
            for (i, &byte) in pattern.iter().enumerate().take(half) {
                std::ptr::write_volatile(lazy_src.add(i), byte);
            }
            let mfd2 = libc::memfd_create(c"uaccess-lazy-src".as_ptr(), libc::MFD_CLOEXEC);
            assert!(mfd2 >= 0);
            assert_eq!(libc::pwrite(mfd2, lazy_src.cast(), len, 0), len as isize);
            let mut got2 = vec![0xFFu8; len];
            assert_eq!(
                libc::pread(mfd2, got2.as_mut_ptr().cast(), len, 0),
                len as isize
            );
            assert_eq!(&got2[..half], &pattern[..half]);
            assert!(got2[half..].iter().all(|&b| b == 0));
            assert_eq!(libc::munmap(lazy_src_base.cast(), 2 * page_size), 0);

            libc::close(mfd2);
            libc::close(mfd);
        }

        libc::close(zfd);
    }
}

register_test!(test_uaccess_and_dumpable_hardening);
#[cfg(target_arch = "x86_64")]
register_test!(test_clone_settls_rejects_non_canonical);
register_test!(test_copy_user_partial_fault_rep_movsb);
register_test!(test_userns_maps_and_overlayfs);
register_test!(test_perf_event_open_and_moss_trace);
register_test!(test_zfs_chardev_transport);
