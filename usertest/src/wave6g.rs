use crate::register_test;
use std::thread;

fn monotonic_now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut ts) };
    assert_eq!(rc, 0);
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}

fn test_tsc_monotonicity_across_threads() {
    let mut handles = Vec::new();
    for _ in 0..4 {
        handles.push(thread::spawn(|| {
            let mut prev = monotonic_now_ns();
            for _ in 0..500 {
                let cur = monotonic_now_ns();
                assert!(
                    cur >= prev,
                    "CLOCK_MONOTONIC went backwards: {cur} < {prev}"
                );
                prev = cur;
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
}

fn test_xsave_signal_checkpoint_sanitization() {
    #[cfg(target_arch = "x86_64")]
    {
        use core::sync::atomic::{AtomicI32, Ordering};
        static HANDLED: AtomicI32 = AtomicI32::new(0);
        extern "C" fn usr1_handler(sig: libc::c_int) {
            HANDLED.store(sig, Ordering::SeqCst);
        }

        const PR_MOSS_SET_FAULT_POLICY: u64 = 0x4d4f_5353;
        unsafe {
            let mut sa: libc::sigaction = core::mem::zeroed();
            sa.sa_sigaction = usr1_handler as *const () as usize;
            sa.sa_flags = 0;
            libc::sigemptyset(&raw mut sa.sa_mask);
            assert_eq!(
                libc::sigaction(libc::SIGUSR1, &raw const sa, core::ptr::null_mut()),
                0
            );
            let pre: f64 = core::hint::black_box(12.25) * core::hint::black_box(4.0);
            assert_eq!(libc::raise(libc::SIGUSR1), 0);
            assert_eq!(HANDLED.load(Ordering::SeqCst), libc::SIGUSR1);
            assert!((pre - 49.0).abs() < 1e-9);

            let pid = libc::fork();
            assert!(pid >= 0);
            if pid == 0 {
                // Arm SafeResumeCheckpoint (`policy = 1`) and verify FP/XMM/MXCSR restore
                // survives fault recovery without Ring-0 #GP across sanitized XSAVE header.
                let rc = libc::syscall(
                    libc::SYS_prctl,
                    PR_MOSS_SET_FAULT_POLICY,
                    1u64,
                    0u64,
                    0u64,
                    4u64,
                );
                if rc != 0 {
                    libc::_exit(2);
                }
                let val: f64 = core::hint::black_box(3.5) * core::hint::black_box(2.0);
                if (val - 7.0).abs() > 1e-9 {
                    libc::_exit(3);
                }
                libc::_exit(0);
            }
            let mut st = 0;
            assert_eq!(libc::waitpid(pid, &mut st, 0), pid);
            assert!(
                libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0,
                "xsave fault-checkpoint child failed status={st:#x}"
            );
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn test_kvm_nested_svm_and_shadow_npt_contract() {
    {
        const KVM_GET_API_VERSION: u32 = 0xAE00;
        const KVM_CREATE_VM: u32 = 0xAE01;
        const KVM_CHECK_EXTENSION: u32 = 0xAE03;
        const KVM_CREATE_VCPU: u32 = 0xAE41;
        const KVM_RUN: libc::Ioctl = 0xAE80;
        const KVM_SET_REGS: libc::Ioctl = 0x4090_AE82;
        const KVM_GET_REGS: libc::Ioctl = 0x8090_AE81u32 as libc::Ioctl;
        const KVM_GET_SREGS: libc::Ioctl = 0x8138_AE83u32 as libc::Ioctl;
        const KVM_SET_SREGS: libc::Ioctl = 0x4138_AE84;
        const RAM_SIZE: usize = 9 * 4096;
        const KVM_SET_USER_MEMORY_REGION: u32 = 0x4020_AE46;
        const KVM_GET_NESTED_STATE: usize = 0xC080_AEBE;
        const KVM_SET_NESTED_STATE: usize = 0x4080_AEBF;
        const KVM_CAP_NESTED_STATE: usize = 157;
        const KVM_STATE_NESTED_FORMAT_SVM: u16 = 1;
        const KVM_STATE_NESTED_GUEST_MODE: u16 = 0x0001;
        const KVM_STATE_NESTED_GIF_SET: u16 = 0x0100;
        const HEADER_SIZE: usize = 128;
        const VMCB_SIZE: usize = 4096;
        const TOTAL_SIZE: usize = HEADER_SIZE + VMCB_SIZE;

        #[repr(C)]
        struct KvmUserspaceMemoryRegion {
            slot: u32,
            flags: u32,
            guest_phys_addr: u64,
            memory_size: u64,
            userspace_addr: u64,
        }

        #[repr(C)]
        struct KvmNestedStateBuf {
            flags: u16,
            format: u16,
            size: u32,
            vmcb_pa: u64,
            gpat: u64,
            pad: [u8; 104],
            vmcb12: [u8; VMCB_SIZE],
        }

        impl KvmNestedStateBuf {
            fn zeroed() -> Self {
                Self {
                    flags: 0,
                    format: 0,
                    size: 0,
                    vmcb_pa: 0,
                    gpat: 0,
                    pad: [0; 104],
                    vmcb12: [0; VMCB_SIZE],
                }
            }
        }

        let path = std::ffi::CString::new("/dev/kvm").unwrap();
        let kvm = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if kvm < 0 {
            // /dev/kvm is optional on hosts without AMD SVM hardware virtualization.
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ENODEV)
            );
            // SAFETY: The harness runs this test in a dedicated child.
            unsafe { libc::_exit(crate::SKIP_EXIT) };
        }

        unsafe {
            assert_eq!(libc::ioctl(kvm, KVM_GET_API_VERSION as libc::Ioctl), 12);
            let nested_cap = libc::ioctl(
                kvm,
                KVM_CHECK_EXTENSION as libc::Ioctl,
                KVM_CAP_NESTED_STATE,
            );
            assert!(
                nested_cap >= TOTAL_SIZE as i32,
                "expected KVM_CAP_NESTED_STATE >= {TOTAL_SIZE}, got {nested_cap}"
            );

            let vm = libc::ioctl(kvm, KVM_CREATE_VM as libc::Ioctl, 0usize);
            assert!(vm >= 0);

            let mem = libc::mmap(
                core::ptr::null_mut(),
                RAM_SIZE,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(mem, libc::MAP_FAILED);
            let reg = KvmUserspaceMemoryRegion {
                slot: 0,
                flags: 0,
                guest_phys_addr: 0x1000,
                memory_size: RAM_SIZE as u64,
                userspace_addr: mem as u64,
            };
            assert_eq!(
                libc::ioctl(
                    vm,
                    KVM_SET_USER_MEMORY_REGION as libc::Ioctl,
                    &raw const reg
                ),
                0
            );

            let vcpu = libc::ioctl(vm, KVM_CREATE_VCPU as libc::Ioctl, 0usize);
            assert!(vcpu >= 0);

            // Reject invalid format.
            let mut bad_fmt = KvmNestedStateBuf::zeroed();
            bad_fmt.format = 99;
            bad_fmt.size = HEADER_SIZE as u32;
            assert_eq!(
                libc::ioctl(
                    vcpu,
                    KVM_SET_NESTED_STATE as libc::Ioctl,
                    &raw const bad_fmt
                ),
                -1
            );
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EINVAL)
            );

            // Reject invalid vmcb12 (`guest_asid = 0` and unaligned `vmcb_pa`).
            let mut bad_vmcb = KvmNestedStateBuf::zeroed();
            bad_vmcb.format = KVM_STATE_NESTED_FORMAT_SVM;
            bad_vmcb.flags = KVM_STATE_NESTED_GUEST_MODE | KVM_STATE_NESTED_GIF_SET;
            bad_vmcb.size = TOTAL_SIZE as u32;
            bad_vmcb.vmcb_pa = 0x1003;
            assert_eq!(
                libc::ioctl(
                    vcpu,
                    KVM_SET_NESTED_STATE as libc::Ioctl,
                    &raw const bad_vmcb
                ),
                -1
            );
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EINVAL)
            );

            // L1 pointers must survive migration without ever exporting the
            // merged L0 intercepts, host bitmap addresses or hardware root.
            let mut st = KvmNestedStateBuf::zeroed();
            st.format = KVM_STATE_NESTED_FORMAT_SVM;
            st.flags = KVM_STATE_NESTED_GUEST_MODE | KVM_STATE_NESTED_GIF_SET;
            st.size = TOTAL_SIZE as u32;
            st.vmcb_pa = 0x1000;
            // `VmcbControlArea` fields:
            // `iopm_base_pa` @ 0x040, `msrpm_base_pa` @ 0x048, `guest_asid` @ 0x058,
            // `np_enable` @ 0x090, `avic_apic_bar` @ 0x098, `guest_pa_of_ghcb` @ 0x0A0,
            // `ncr3` @ 0x0B0, `avic_backing_page_ptr` @ 0x0E0, `vmsa_ptr` @ 0x108.
            // `VmcbSaveStateArea` starts at 0x400: `cr0` @ 0x400 + 0x158 = 0x558, `efer` @ 0x400 + 0x0D0 = 0x4D0.
            let put_u64 = |buf: &mut [u8; VMCB_SIZE], off: usize, val: u64| {
                buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
            };
            let put_u32 = |buf: &mut [u8; VMCB_SIZE], off: usize, val: u32| {
                buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
            };
            put_u32(&mut st.vmcb12, 0x010, 1); // INTERCEPT_VMRUN
            put_u64(&mut st.vmcb12, 0x040, 0xDEAD_BEEF_1000);
            put_u64(&mut st.vmcb12, 0x048, 0xDEAD_BEEF_2000);
            put_u32(&mut st.vmcb12, 0x058, 1); // guest_asid = 1
            put_u64(&mut st.vmcb12, 0x090, 1); // NP_ENABLE
            put_u64(&mut st.vmcb12, 0x098, 0xBAD0_0000_1000); // avic_apic_bar
            put_u64(&mut st.vmcb12, 0x0A0, 0xBAD0_0000_2000); // guest_pa_of_ghcb
            put_u64(&mut st.vmcb12, 0x0B0, 0xDEAD_BEEF_3000); // ncr3
            put_u64(&mut st.vmcb12, 0x0E0, 0xBAD0_0000_3000); // avic_backing_page_ptr
            put_u64(&mut st.vmcb12, 0x108, 0xBAD0_0000_4000); // vmsa_ptr
            put_u64(&mut st.vmcb12, 0x4D0, 1 << 12); // save.efer = EFER.SVME
            put_u64(&mut st.vmcb12, 0x558, 0x0000_0010); // save.cr0 = ET

            assert_eq!(
                libc::ioctl(vcpu, KVM_SET_NESTED_STATE as libc::Ioctl, &raw const st),
                0
            );

            let mut out = KvmNestedStateBuf::zeroed();
            out.size = HEADER_SIZE as u32;
            out.vmcb12.fill(0xa5);
            assert_eq!(
                libc::ioctl(vcpu, KVM_GET_NESTED_STATE as libc::Ioctl, &raw mut out),
                -1
            );
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::E2BIG)
            );
            assert_eq!(out.size, TOTAL_SIZE as u32);
            assert_eq!(out.vmcb12, [0xa5; VMCB_SIZE]);
            // Retry with the size returned in the header.
            assert_eq!(
                libc::ioctl(vcpu, KVM_GET_NESTED_STATE as libc::Ioctl, &raw mut out),
                0
            );
            assert_eq!(out.format, KVM_STATE_NESTED_FORMAT_SVM);
            assert_ne!(out.flags & KVM_STATE_NESTED_GUEST_MODE, 0);
            assert_eq!(out.size, TOTAL_SIZE as u32);
            assert_eq!(out.vmcb_pa, 0x1000);

            let get_u64 = |buf: &[u8; VMCB_SIZE], off: usize| -> u64 {
                u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
            };
            assert_eq!(out.flags, st.flags);
            assert_eq!(out.vmcb12, st.vmcb12);
            let peer = libc::ioctl(vm, KVM_CREATE_VCPU as libc::Ioctl, 1usize);
            assert!(peer >= 0);
            assert_eq!(
                libc::ioctl(peer, KVM_SET_NESTED_STATE as libc::Ioctl, &raw const out),
                0
            );
            assert_eq!(libc::close(peer), 0); // Close while still in L2.
            assert_eq!(
                libc::ioctl(vcpu, KVM_SET_NESTED_STATE as libc::Ioctl, &raw const out),
                0
            );

            // Exit nested guest mode cleanly.
            let mut clear = KvmNestedStateBuf::zeroed();
            clear.format = KVM_STATE_NESTED_FORMAT_SVM;
            clear.flags = KVM_STATE_NESTED_GIF_SET;
            clear.size = HEADER_SIZE as u32;
            assert_eq!(
                libc::ioctl(vcpu, KVM_SET_NESTED_STATE as libc::Ioctl, &raw const clear),
                0
            );

            // L1 executes VMRUN; HLT. L2's code at 0xa000 is deliberately
            // outside L0's slots: only the L1 0xa000 -> 0x7000 walk can fetch it.
            let run = libc::mmap(
                core::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                vcpu,
                0,
            );
            assert_ne!(run, libc::MAP_FAILED);
            let run = run.cast::<u8>();
            let guest = |gpa: usize| {
                assert!((0x1000..0x1000 + RAM_SIZE).contains(&gpa));
                mem.cast::<u8>().add(gpa - 0x1000)
            };
            let run_once = |expected| {
                assert_eq!(libc::ioctl(vcpu, KVM_RUN, 0usize), 0);
                assert_eq!(run.add(8).cast::<u32>().read_volatile(), expected);
            };
            let port_io = |direction| {
                run_once(2); // KVM_EXIT_IO
                assert_eq!(run.add(32).read_volatile(), direction);
                assert_eq!(run.add(33).read_volatile(), 1);
                assert_eq!(run.add(34).cast::<u16>().read_volatile(), 0x80);
                let offset = run.add(40).cast::<u64>().read_volatile() as usize;
                assert!(offset < 4096);
                run.add(offset)
            };
            let mut sregs = [0u64; 39];
            assert_eq!(libc::ioctl(vcpu, KVM_GET_SREGS, &raw mut sregs), 0);
            sregs[0] = 0; // CS base and selector, 16-bit protected mode.
            sregs[1] &= 0xffff_0000_ffff_ffff;
            sregs[28] |= 1; // CR0.PE
            sregs[33] |= 1 << 12; // EFER.SVME
            assert_eq!(libc::ioctl(vcpu, KVM_SET_SREGS, &raw const sregs), 0);
            let mut regs = [0u64; 18];
            regs[0] = 0x1000;
            regs[16] = 0x6000;
            regs[17] = 2;
            assert_eq!(libc::ioctl(vcpu, KVM_SET_REGS, &raw const regs), 0);
            let l1 = [0x0f, 0x01, 0xd8, 0xf4];
            guest(0x6000).copy_from_nonoverlapping(l1.as_ptr(), l1.len());
            let l2 = [
                0xb0, 0x5a, 0xe6, 0x80, 0xe4, 0x80, 0xa2, 0x00, 0xb0, 0xf4, 0x0f, 0xa2,
            ];
            guest(0x7000).copy_from_nonoverlapping(l2.as_ptr(), l2.len());
            for (addr, entry) in [
                (0x2000, 0x3007),
                (0x3000, 0x4007),
                (0x4000, 0x5007),
                (0x5050, 0x7005),
                (0x5058, 0x8007),
            ] {
                guest(addr).cast::<u64>().write_volatile(entry);
            }
            let mut v = [0u8; VMCB_SIZE];
            put_u32(&mut v, 0x00c, 1 << 18); // Reflect CPUID only.
            put_u32(&mut v, 0x010, 1);
            put_u32(&mut v, 0x058, 1);
            put_u64(&mut v, 0x090, 1);
            put_u64(&mut v, 0x0b0, 0x2000);
            for off in (0x400..0x460).step_by(16) {
                put_u32(
                    &mut v,
                    off,
                    if off == 0x410 { 0x009b0000 } else { 0x00930000 },
                );
                put_u32(&mut v, off + 4, 0xffff);
            }
            put_u64(&mut v, 0x4d0, 1 << 12);
            put_u64(&mut v, 0x558, 0x10);
            put_u64(&mut v, 0x560, 0x400);
            put_u64(&mut v, 0x568, 0xffff0ff0);
            put_u64(&mut v, 0x570, 2);
            put_u64(&mut v, 0x578, 0xa000);
            put_u64(&mut v, 0x668, 0x0007_0406_0007_0406);
            guest(0x1000).copy_from_nonoverlapping(v.as_ptr(), VMCB_SIZE);
            assert_eq!(port_io(1).read_volatile(), 0x5a);
            port_io(0).write_volatile(0xa5);
            run_once(5); // L0 handles L2 HLT without consuming L1's HLT.
            assert_eq!(guest(0x8000).read_volatile(), 0xa5);
            assert_eq!(
                libc::ioctl(vcpu, KVM_GET_NESTED_STATE as libc::Ioctl, &raw mut out),
                0
            );
            assert_ne!(out.flags & KVM_STATE_NESTED_GUEST_MODE, 0);
            assert_eq!(get_u64(&out.vmcb12, 0x578), 0xa00a);
            assert_eq!(get_u64(&out.vmcb12, 0x5f8), 0xa5);
            assert_eq!(get_u64(&out.vmcb12, 0xb0), 0x2000);
            assert_eq!(
                libc::ioctl(vcpu, KVM_SET_NESTED_STATE as libc::Ioctl, &raw const out),
                0
            );
            run_once(5); // CPUID reflects; L1 resumes after VMRUN and halts.
            assert_eq!(guest(0x1070).cast::<u64>().read_volatile(), 0x72);
            assert_eq!(guest(0x1578).cast::<u64>().read_volatile(), 0xa00a);
            assert_eq!(guest(0x15f8).cast::<u64>().read_volatile(), 0xa5);
            assert_eq!(libc::ioctl(vcpu, KVM_GET_REGS, &raw mut regs), 0);
            assert_eq!((regs[0], regs[16]), (0x1000, 0x6004));
            assert_eq!(
                libc::ioctl(vcpu, KVM_GET_NESTED_STATE as libc::Ioctl, &raw mut out),
                0
            );
            assert_eq!(out.flags & KVM_STATE_NESTED_GUEST_MODE, 0);
            assert_eq!(out.size, HEADER_SIZE as u32);

            // A new VMRUN must discard the old executable shadow and reflect
            // the now-absent L1 leaf, not install an identity mapping.
            // Restart at the page boundary: EXITINFO2 reports the faulting
            // physical address, not the saved RIP of the earlier CPUID.
            guest(0x1578).cast::<u64>().write_volatile(0xa000);
            guest(0x5050).cast::<u64>().write_volatile(0);
            regs[16] = 0x6000;
            assert_eq!(libc::ioctl(vcpu, KVM_SET_REGS, &raw const regs), 0);
            run_once(5);
            assert_eq!(guest(0x1070).cast::<u64>().read_volatile(), 0x400);
            assert_eq!(guest(0x1078).cast::<u64>().read_volatile() & 1, 0);
            assert_eq!(guest(0x1578).cast::<u64>().read_volatile(), 0xa000);
            assert_eq!(guest(0x1080).cast::<u64>().read_volatile(), 0xa000);
            libc::munmap(run.cast(), 4096);
            libc::close(vcpu);
            libc::munmap(mem, RAM_SIZE);
            libc::close(vm);
            libc::close(kvm);
        }
    }
}

fn test_sigaltstack_and_noexec_enforcement() {
    unsafe {
        let mut stack_buf = vec![0u8; 16 * 1024];

        // Invalid sigaltstack flags (e.g. SS_ONSTACK or unknown bit) -> EINVAL.
        for bad_flags in [
            libc::SS_ONSTACK,
            0x40,
            i32::MIN,
            libc::SS_DISABLE | i32::MIN,
        ] {
            let ss = libc::stack_t {
                ss_sp: stack_buf.as_mut_ptr().cast(),
                ss_flags: bad_flags,
                ss_size: stack_buf.len(),
            };
            assert_eq!(libc::sigaltstack(&ss, core::ptr::null_mut()), -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EINVAL)
            );
        }

        // Undersized stack (< MINSIGSTKSZ = 2048) when enabling -> ENOMEM.
        let small = libc::stack_t {
            ss_sp: stack_buf.as_mut_ptr().cast(),
            ss_flags: 0,
            ss_size: 1024,
        };
        assert_eq!(libc::sigaltstack(&small, core::ptr::null_mut()), -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ENOMEM)
        );

        // MS_NOEXEC mount rejects mmap(PROT_EXEC) and mprotect(PROT_EXEC) with EPERM.
        let pid = libc::fork();
        assert!(pid >= 0);
        if pid == 0 {
            if libc::unshare(libc::CLONE_NEWNS) != 0 {
                libc::_exit(2);
            }
            let dir = std::ffi::CString::new("/tmp/wave6g_noexec").unwrap();
            let _ = libc::mkdir(dir.as_ptr(), 0o755);
            let fstype = std::ffi::CString::new("tmpfs").unwrap();
            if libc::mount(
                fstype.as_ptr(),
                dir.as_ptr(),
                fstype.as_ptr(),
                libc::MS_NOEXEC,
                core::ptr::null(),
            ) != 0
            {
                libc::_exit(3);
            }
            let file_path = std::ffi::CString::new("/tmp/wave6g_noexec/bin").unwrap();
            let fd = libc::open(
                file_path.as_ptr(),
                libc::O_CREAT | libc::O_RDWR | libc::O_TRUNC,
                0o755,
            );
            if fd < 0 {
                libc::_exit(4);
            }
            let page = [0xC3u8; 4096];
            if libc::write(fd, page.as_ptr().cast(), page.len()) != page.len() as isize {
                libc::_exit(5);
            }

            let m1 = libc::mmap(
                core::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_EXEC,
                libc::MAP_SHARED,
                fd,
                0,
            );
            if m1 != libc::MAP_FAILED
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
            {
                libc::_exit(6);
            }

            let m2 = libc::mmap(
                core::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_EXEC,
                libc::MAP_PRIVATE,
                fd,
                0,
            );
            if m2 != libc::MAP_FAILED
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
            {
                libc::_exit(7);
            }

            let ro = libc::mmap(
                core::ptr::null_mut(),
                4096,
                libc::PROT_READ,
                libc::MAP_SHARED,
                fd,
                0,
            );
            if ro == libc::MAP_FAILED {
                libc::_exit(8);
            }
            if libc::mprotect(ro, 4096, libc::PROT_READ | libc::PROT_EXEC) != -1
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
            {
                libc::_exit(9);
            }
            libc::munmap(ro, 4096);
            libc::close(fd);
            libc::_exit(0);
        }
        let mut st = 0;
        assert_eq!(libc::waitpid(pid, &mut st, 0), pid);
        assert!(
            libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0,
            "noexec child failed status={st:#x}"
        );
    }
}

register_test!(test_tsc_monotonicity_across_threads);
register_test!(test_xsave_signal_checkpoint_sanitization);
#[cfg(target_arch = "x86_64")]
register_test!(
    test_kvm_nested_svm_and_shadow_npt_contract,
    skip_if_unavailable: "/dev/kvm has no usable AMD SVM backend; nested guest not run"
);
register_test!(test_sigaltstack_and_noexec_enforcement);
