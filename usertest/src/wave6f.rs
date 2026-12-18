use crate::register_test;
use std::ffi::CString;
use std::fs;
use std::io::Read;

const PR_MOSS_SET_FAULT_POLICY: u64 = 0x4d4f_5353;
const PR_MOSS_PARTITION_ACL: u64 = 0x4d4f_5357;
const PR_MOSS_SET_CACHE_EXCLUSIVE: u64 = 0x4d4f_5359;
const PR_MOSS_SET_CBS_BUDGET: u64 = 0x4d4f_5358;

#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn raw_syscall0(nr: u64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") nr => ret,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn raw_syscall0(nr: u64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "svc #0",
            in("x8") nr,
            lateout("x0") ret,
            options(nostack),
        );
    }
    ret
}

fn test_seccomp_abi_confusion_and_stacking() {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        _pad: [u16; 3],
        filter: *const SockFilter,
    }

    const SECCOMP_SET_MODE_FILTER: usize = 1;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;

    unsafe {
        let pid = libc::fork();
        assert!(pid >= 0);
        if pid == 0 {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                libc::_exit(2);
            }
            // Filter 1: allow everything.
            let allow_prog_insns = [SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            }];
            let p1 = SockFprog {
                len: 1,
                _pad: [0; 3],
                filter: allow_prog_insns.as_ptr(),
            };
            if libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                0usize,
                &raw const p1,
            ) != 0
            {
                libc::_exit(3);
            }

            // Normal getuid must succeed.
            if raw_syscall0(libc::SYS_getuid as u64) < 0 {
                libc::_exit(4);
            }

            // x32 & upper-bit ABI confusion must be rejected fail-closed with -EPERM.
            let upper = raw_syscall0((1u64 << 32) | (libc::SYS_getuid as u64));
            if upper != -(libc::EPERM as i64) {
                libc::_exit(5);
            }
            #[cfg(target_arch = "x86_64")]
            {
                let x32 = raw_syscall0(0x4000_0000u64 | (libc::SYS_getuid as u64));
                if x32 != -(libc::EPERM as i64) {
                    libc::_exit(6);
                }
            }

            // Filter 2: deny getppid with EACCES; Filter 3: return ALLOW.
            // Monotone `stack_results` must keep EACCES!
            let deny_ppid_insns = [
                SockFilter {
                    code: BPF_LD | BPF_W | BPF_ABS,
                    jt: 0,
                    jf: 0,
                    k: 0,
                },
                SockFilter {
                    code: BPF_JMP | BPF_JEQ | BPF_K,
                    jt: 0,
                    jf: 1,
                    k: libc::SYS_getppid as u32,
                },
                SockFilter {
                    code: BPF_RET | BPF_K,
                    jt: 0,
                    jf: 0,
                    k: SECCOMP_RET_ERRNO | (libc::EACCES as u32),
                },
                SockFilter {
                    code: BPF_RET | BPF_K,
                    jt: 0,
                    jf: 0,
                    k: SECCOMP_RET_ALLOW,
                },
            ];
            let p2 = SockFprog {
                len: deny_ppid_insns.len() as u16,
                _pad: [0; 3],
                filter: deny_ppid_insns.as_ptr(),
            };
            if libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                0usize,
                &raw const p2,
            ) != 0
            {
                libc::_exit(7);
            }
            if libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                0usize,
                &raw const p1,
            ) != 0
            {
                libc::_exit(8);
            }
            if raw_syscall0(libc::SYS_getppid as u64) != -(libc::EACCES as i64) {
                libc::_exit(9);
            }

            // Fail-closed SECCOMP_RET_USER_NOTIF without supervisor -> -ENOSYS.
            let notif_egid_insns = [
                SockFilter {
                    code: BPF_LD | BPF_W | BPF_ABS,
                    jt: 0,
                    jf: 0,
                    k: 0,
                },
                SockFilter {
                    code: BPF_JMP | BPF_JEQ | BPF_K,
                    jt: 0,
                    jf: 1,
                    k: libc::SYS_getegid as u32,
                },
                SockFilter {
                    code: BPF_RET | BPF_K,
                    jt: 0,
                    jf: 0,
                    k: SECCOMP_RET_USER_NOTIF,
                },
                SockFilter {
                    code: BPF_RET | BPF_K,
                    jt: 0,
                    jf: 0,
                    k: SECCOMP_RET_ALLOW,
                },
            ];
            let p_notif = SockFprog {
                len: notif_egid_insns.len() as u16,
                _pad: [0; 3],
                filter: notif_egid_insns.as_ptr(),
            };
            if libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                0usize,
                &raw const p_notif,
            ) != 0
            {
                libc::_exit(10);
            }
            if raw_syscall0(libc::SYS_getegid as u64) != -(libc::ENOSYS as i64) {
                libc::_exit(11);
            }
            libc::_exit(0);
        }
        let mut st = 0;
        assert_eq!(libc::waitpid(pid, &mut st, 0), pid);
        assert!(
            libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0,
            "seccomp child failed status={st:#x}"
        );
    }
}

fn test_nvidia_rm_control_and_drm_gem_single_fetch() {
    #[repr(C)]
    struct NvRmApiVersion {
        cmd: u32,
        reply: u32,
        version_string: [u8; 64],
    }

    #[repr(C)]
    #[derive(Default)]
    struct NvIoctlCardInfo {
        valid: u32,
        domain: u32,
        bus: u8,
        slot: u8,
        function: u8,
        _pad0: u8,
        vendor_id: u16,
        device_id: u16,
        gpu_id: u32,
        interrupt_line: u32,
        reg_address: u64,
        reg_size: u64,
        fb_address: u64,
        fb_size: u64,
        minor_number: u32,
        _pad1: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct NvOs54ControlParams {
        h_client: u32,
        h_object: u32,
        cmd: u32,
        flags: u32,
        params: u64,
        params_size: u32,
        status: u32,
    }

    const fn ioc_rw(nr: u32, size: usize) -> libc::Ioctl {
        ((3u32 << 30) | ((size as u32) << 16) | ((b'F' as u32) << 8) | nr) as libc::Ioctl
    }

    unsafe {
        let ctl = CString::new("/dev/nvidiactl").unwrap();
        let fd = libc::open(ctl.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        assert!(fd >= 0, "open /dev/nvidiactl failed");

        let mut ver = NvRmApiVersion {
            cmd: 0,
            reply: 0,
            version_string: [0; 64],
        };
        assert_eq!(
            libc::ioctl(fd, ioc_rw(210, size_of::<NvRmApiVersion>()), &raw mut ver),
            0
        );
        assert_eq!(ver.reply, 1);
        assert!(ver.version_string.starts_with(b"570.00.00"));

        let mut card = NvIoctlCardInfo::default();
        assert_eq!(
            libc::ioctl(fd, ioc_rw(200, size_of::<NvIoctlCardInfo>()), &raw mut card),
            0
        );
        let attached = std::path::Path::new("/dev/nvidia0").exists();
        assert_eq!(card.valid, u32::from(attached));
        if attached {
            assert_eq!(card.vendor_id, 0x10de);
        }
        for nr in [201, 206] {
            let mut value = 0u32;
            assert_eq!(
                libc::ioctl(fd, ioc_rw(nr, size_of::<u32>()), &raw mut value),
                -1
            );
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EOPNOTSUPP)
            );
        }

        let mut rm = NvOs54ControlParams {
            h_client: 1,
            h_object: 1,
            cmd: 0x0000_0100,
            flags: 0,
            params: 0,
            params_size: 0,
            status: 0,
        };
        assert_eq!(
            libc::ioctl(
                fd,
                ioc_rw(0x2A, size_of::<NvOs54ControlParams>()),
                &raw mut rm
            ),
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(if attached {
                libc::EOPNOTSUPP
            } else {
                libc::ENODEV
            })
        );
        libc::close(fd);

        if std::path::Path::new("/dev/dri/card0").exists() {
            #[repr(C)]
            #[derive(Default)]
            struct DrmModeCreateDumb {
                height: u32,
                width: u32,
                bpp: u32,
                flags: u32,
                handle: u32,
                pitch: u32,
                size: u64,
            }
            #[repr(C)]
            #[derive(Default)]
            struct DrmGemFlink {
                handle: u32,
                name: u32,
            }
            #[repr(C)]
            #[derive(Default)]
            struct DrmGemOpen {
                name: u32,
                handle: u32,
                size: u64,
            }
            #[repr(C)]
            #[derive(Default)]
            struct DrmGemClose {
                handle: u32,
                pad: u32,
            }

            let drm_p = CString::new("/dev/dri/card0").unwrap();
            let dfd = libc::open(drm_p.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
            assert!(dfd >= 0);
            let mut dumb = DrmModeCreateDumb {
                height: 64,
                width: 64,
                bpp: 32,
                ..Default::default()
            };
            assert_eq!(
                libc::ioctl(dfd, 0xC020_64B2u32 as libc::Ioctl, &raw mut dumb),
                0
            );
            let mut flink = DrmGemFlink {
                handle: dumb.handle,
                name: 0,
            };
            assert_eq!(
                libc::ioctl(dfd, 0xC008_640Au32 as libc::Ioctl, &raw mut flink),
                0
            );
            assert_ne!(flink.name, 0);
            let mut gopen = DrmGemOpen {
                name: flink.name,
                ..Default::default()
            };
            assert_eq!(
                libc::ioctl(dfd, 0xC010_640Bu32 as libc::Ioctl, &raw mut gopen),
                0
            );
            assert_eq!(gopen.size, dumb.size);
            let gclose = DrmGemClose {
                handle: dumb.handle,
                pad: 0,
            };
            assert_eq!(
                libc::ioctl(dfd, 0x4008_6409u32 as libc::Ioctl, &raw const gclose),
                0
            );
            libc::close(dfd);
        }
    }
}

fn test_libkernel_rt_acl_cbs_and_quarantine() {
    unsafe {
        let part_id = libc::syscall(
            libc::SYS_prctl,
            PR_MOSS_PARTITION_ACL,
            3u64,
            0u64,
            0u64,
            0u64,
        );
        assert!(
            part_id >= 1,
            "expected non-root partition id, got {part_id}"
        );
        let peer_id = (part_id as u64) + 1;

        // Cross-partition IPC denied by default.
        assert_eq!(
            libc::syscall(
                libc::SYS_prctl,
                PR_MOSS_PARTITION_ACL,
                0u64,
                peer_id,
                0u64,
                0u64
            ),
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );

        // Partition ID aliasing via % 32 (part_id + 32) must be rejected with EINVAL.
        assert_eq!(
            libc::syscall(
                libc::SYS_prctl,
                PR_MOSS_PARTITION_ACL,
                0u64,
                (part_id as u64) + 32,
                0u64,
                0u64
            ),
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EINVAL)
        );

        // Authorize -> allowed -> revoke -> denied.
        assert_eq!(
            libc::syscall(
                libc::SYS_prctl,
                PR_MOSS_PARTITION_ACL,
                1u64,
                peer_id,
                0u64,
                0u64
            ),
            0
        );
        assert_eq!(
            libc::syscall(
                libc::SYS_prctl,
                PR_MOSS_PARTITION_ACL,
                0u64,
                peer_id,
                0u64,
                0u64
            ),
            0
        );
        assert_eq!(
            libc::syscall(
                libc::SYS_prctl,
                PR_MOSS_PARTITION_ACL,
                2u64,
                peer_id,
                0u64,
                0u64
            ),
            0
        );
        assert_eq!(
            libc::syscall(
                libc::SYS_prctl,
                PR_MOSS_PARTITION_ACL,
                0u64,
                peer_id,
                0u64,
                0u64
            ),
            -1
        );

        // CBS admission: 50ms / 200ms accepted; burn a bounded slice and confirm
        // elapsed_ns decreases rt_budget monotonically without instant 0-drain;
        // 9.6ms / 10ms (>95%) rejected with EBUSY.
        assert_eq!(
            libc::syscall(
                libc::SYS_prctl,
                PR_MOSS_SET_CBS_BUDGET,
                50_000_000u64,
                200_000_000u64,
                0u64,
                0u64
            ),
            0
        );
        let part_prefix = format!("part[{part_id}] ");
        let parse_rt_budget = |text: &str| -> u64 {
            let line = text
                .lines()
                .find(|l| l.trim_start().starts_with(&part_prefix))
                .expect("partition line in /proc/kdebug");
            line.split_whitespace()
                .find_map(|tok| tok.strip_prefix("rt_budget="))
                .expect("rt_budget token")
                .parse::<u64>()
                .expect("rt_budget numeric")
        };
        let mut observed_budget = 50_000_000u64;
        let mut start_ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        assert_eq!(
            libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut start_ts),
            0
        );
        let start_ns = (start_ts.tv_sec as u64) * 1_000_000_000 + (start_ts.tv_nsec as u64);
        let mut last_probe_ns = start_ns;
        loop {
            let mut now_ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            assert_eq!(
                libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut now_ts),
                0
            );
            let now_ns = (now_ts.tv_sec as u64) * 1_000_000_000 + (now_ts.tv_nsec as u64);
            if now_ns.saturating_sub(last_probe_ns) >= 5_000_000 {
                last_probe_ns = now_ns;
                let kdbg = fs::read_to_string("/proc/kdebug").unwrap();
                observed_budget = parse_rt_budget(&kdbg);
                if observed_budget < 50_000_000 {
                    break;
                }
            }
            if now_ns.saturating_sub(start_ns) >= 80_000_000 {
                break;
            }
        }
        assert!(
            observed_budget > 0 && observed_budget < 50_000_000,
            "expected bounded CBS drain (0 < rt_budget < 50_000_000), got {observed_budget}"
        );
        assert_eq!(
            libc::syscall(
                libc::SYS_prctl,
                PR_MOSS_SET_CBS_BUDGET,
                9_600_000u64,
                10_000_000u64,
                0u64,
                0u64
            ),
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EBUSY)
        );

        // Fault policy kill triggers immediate PartitionFaultState quarantine.
        let pid = libc::fork();
        assert!(pid >= 0);
        if pid == 0 {
            if libc::syscall(
                libc::SYS_prctl,
                PR_MOSS_SET_FAULT_POLICY,
                0u64,
                0u64,
                0u64,
                0u64,
            ) != 0
            {
                libc::_exit(2);
            }
            let _ = core::ptr::read_volatile(core::ptr::null::<u64>());
            libc::_exit(3);
        }
        let mut st = 0;
        assert_eq!(libc::waitpid(pid, &mut st, 0), pid);
        assert!(libc::WIFSIGNALED(st) && libc::WTERMSIG(st) == libc::SIGSEGV);

        // Re-arming a fault policy on an already-quarantined partition must fail with EPERM.
        assert_eq!(
            libc::syscall(
                libc::SYS_prctl,
                PR_MOSS_SET_FAULT_POLICY,
                0u64,
                0u64,
                0u64,
                0u64,
            ),
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
    }

    let kdebug = fs::read_to_string("/proc/kdebug").unwrap();
    assert!(kdebug.contains("rt_quarantined="));
    assert!(kdebug.contains("rt_faults="));
}

fn test_moss_wire_frame_decode() {
    fn ieee_crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    fn cobs_decode(src: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut i = 0usize;
        while i < src.len() {
            let code = src[i];
            assert!(code > 0);
            i += 1;
            let len = (code as usize) - 1;
            out.extend_from_slice(&src[i..i + len]);
            i += len;
            if code < 0xFF && i < src.len() {
                out.push(0);
            }
        }
        out
    }

    let mut wire = Vec::new();
    fs::File::open("/proc/moss_wire")
        .unwrap()
        .read_to_end(&mut wire)
        .unwrap();
    assert!(!wire.is_empty());

    let mut ch1_trace = Vec::new();
    let mut ch2_perf = Vec::new();
    for pkt in wire.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let raw = cobs_decode(pkt);
        assert!(raw.len() >= 16);
        assert_eq!(u16::from_le_bytes([raw[0], raw[1]]), 0x4D57);
        assert_eq!(raw[2], 1);
        let channel = raw[3];
        let payload_len = u16::from_le_bytes([raw[6], raw[7]]) as usize;
        assert_eq!(raw.len(), 12 + payload_len + 4);
        let expected_crc = ieee_crc32(&raw[..12 + payload_len]);
        let actual_crc = u32::from_le_bytes(raw[12 + payload_len..].try_into().unwrap());
        assert_eq!(actual_crc, expected_crc);
        match channel {
            1 => ch1_trace.extend_from_slice(&raw[12..12 + payload_len]),
            2 => ch2_perf.extend_from_slice(&raw[12..12 + payload_len]),
            _ => {}
        }
    }

    assert!(ch1_trace.len() >= 48);
    assert_eq!(&ch1_trace[..8], b"MOSSTRC1");
    assert_eq!((ch1_trace.len() - 8) % 40, 0);
    let perf_txt = String::from_utf8(ch2_perf).unwrap();
    assert!(perf_txt.contains("pmu:") && perf_txt.contains("syscall:"));
}

fn test_fd_table_nofile_and_large_fd_dos_bounds() {
    unsafe {
        // Huge target FD in dup2 / dup3 / F_DUPFD must fail closed without OOM/panic.
        assert_eq!(libc::dup2(0, 10_000_000), -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EBADF)
        );
        assert_eq!(libc::dup2(0, -1), -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EBADF)
        );
        assert_eq!(libc::dup3(0, 10_000_000, 0), -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EBADF)
        );
        assert_eq!(libc::fcntl(0, libc::F_DUPFD, 10_000_000), -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EINVAL)
        );

        let mut old_rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut old_rlim), 0);
        let low = libc::rlimit {
            rlim_cur: 16,
            rlim_max: old_rlim.rlim_max,
        };
        assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &raw const low), 0);

        // dup2 at or above soft RLIMIT_NOFILE must fail with EBADF.
        assert_eq!(libc::dup2(0, 16), -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EBADF)
        );

        let mut opened = Vec::new();
        let mut hit_emfile = false;
        for _ in 0..32 {
            let fd = libc::dup(0);
            if fd < 0 {
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EMFILE)
                );
                hit_emfile = true;
                break;
            }
            assert!(fd < 16);
            opened.push(fd);
        }
        assert!(hit_emfile, "expected dup(0) to enforce RLIMIT_NOFILE=16");
        for fd in opened {
            libc::close(fd);
        }
        assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &raw const old_rlim), 0);
    }
}

register_test!(test_seccomp_abi_confusion_and_stacking);
register_test!(test_nvidia_rm_control_and_drm_gem_single_fetch);
register_test!(test_libkernel_rt_acl_cbs_and_quarantine);
register_test!(test_cache_exclusive_partition_flag);
register_test!(test_moss_wire_frame_decode);
register_test!(test_fd_table_nofile_and_large_fd_dos_bounds);

fn test_cache_exclusive_partition_flag() {
    unsafe {
        // Only 0 and 1 are accepted, with the other arguments zero.
        assert_eq!(
            libc::syscall(
                libc::SYS_prctl,
                PR_MOSS_SET_CACHE_EXCLUSIVE,
                2u64,
                0u64,
                0u64,
                0u64
            ),
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EINVAL)
        );
        assert_eq!(
            libc::syscall(
                libc::SYS_prctl,
                PR_MOSS_SET_CACHE_EXCLUSIVE,
                1u64,
                1u64,
                0u64,
                0u64
            ),
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EINVAL)
        );
        // Exclusivity is only admitted where CAT can enforce it (bare metal, one
        // L3 domain). Guests, multi-domain hosts and machines without CAT fail
        // closed with EOPNOTSUPP and leave the flag clear.
        let report = std::fs::read_to_string("/proc/kdebug").expect("read /proc/kdebug");
        let enforceable = report.contains("cat: enforce=single-domain-untested");
        assert!(
            enforceable
                || report.contains("cat: enforce=none")
                || report.contains("cat: enforce=guest")
                || report.contains("cat: enforce=local-domain"),
            "{report}"
        );
        let ret = libc::syscall(
            libc::SYS_prctl,
            PR_MOSS_SET_CACHE_EXCLUSIVE,
            1u64,
            0u64,
            0u64,
            0u64,
        );
        let report = std::fs::read_to_string("/proc/kdebug").expect("read /proc/kdebug");
        if enforceable {
            // With no L3 CBM assigned there is nothing to conflict with.
            assert_eq!(ret, 0);
            assert!(report.contains("cache_excl=true"), "{report}");
        } else {
            assert_eq!(ret, -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EOPNOTSUPP)
            );
            assert!(!report.contains("cache_excl=true"), "{report}");
        }
        assert_eq!(
            libc::syscall(
                libc::SYS_prctl,
                PR_MOSS_SET_CACHE_EXCLUSIVE,
                0u64,
                0u64,
                0u64,
                0u64
            ),
            0
        );
    }
}
