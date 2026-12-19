use crate::register_test;
use std::{
    ptr,
    sync::atomic::{AtomicBool, Ordering},
};

static SIGNAL_CAUGHT: AtomicBool = AtomicBool::new(false);

fn test_sigaltstack_disable_and_query() {
    unsafe {
        let mut previous: libc::stack_t = std::mem::zeroed();
        assert_eq!(libc::sigaltstack(ptr::null(), &mut previous), 0);
        // Rust may already have installed its stack-overflow signal stack.
        // Explicitly disable it instead of assuming the initial state.
        let disabled = libc::stack_t {
            ss_sp: ptr::null_mut(),
            ss_flags: libc::SS_DISABLE,
            ss_size: 0,
        };
        assert_eq!(libc::sigaltstack(&disabled, ptr::null_mut()), 0);
        let mut initial: libc::stack_t = std::mem::zeroed();
        assert_eq!(libc::sigaltstack(ptr::null(), &mut initial), 0);
        assert_ne!(initial.ss_flags & libc::SS_DISABLE, 0);

        let mut memory = vec![0u8; 64 * 1024];
        let enabled = libc::stack_t {
            ss_sp: memory.as_mut_ptr().cast(),
            ss_flags: 0,
            ss_size: memory.len(),
        };
        assert_eq!(libc::sigaltstack(&enabled, ptr::null_mut()), 0);
        let mut queried: libc::stack_t = std::mem::zeroed();
        assert_eq!(libc::sigaltstack(ptr::null(), &mut queried), 0);
        assert_eq!(queried.ss_flags, 0);
        assert_eq!(queried.ss_sp, enabled.ss_sp);
        assert_eq!(queried.ss_size, enabled.ss_size);

        let disabled = libc::stack_t {
            ss_sp: ptr::null_mut(),
            ss_flags: libc::SS_DISABLE,
            ss_size: 0,
        };
        assert_eq!(libc::sigaltstack(&disabled, ptr::null_mut()), 0);
        assert_eq!(libc::sigaltstack(ptr::null(), &mut queried), 0);
        assert_ne!(queried.ss_flags & libc::SS_DISABLE, 0);
        assert_eq!(libc::sigaltstack(&previous, ptr::null_mut()), 0);
    }
}

register_test!(test_sigaltstack_disable_and_query);

extern "C" fn signal_handler(_: libc::c_int) {
    SIGNAL_CAUGHT.store(true, Ordering::Relaxed);
}

fn register_handler(signum: libc::c_int, restart: bool) {
    unsafe {
        SIGNAL_CAUGHT.store(false, Ordering::Relaxed);
        let mut action: libc::sigaction = std::mem::zeroed();

        action.sa_sigaction = signal_handler as *const () as usize;

        action.sa_flags = if restart { libc::SA_RESTART } else { 0 };

        libc::sigemptyset(&mut action.sa_mask);

        if libc::sigaction(signum, &action, std::ptr::null_mut()) != 0 {
            panic!("Failed to register signal handler");
        }
    }
}

fn test_interruptible_nanosleep() {
    register_handler(libc::SIGALRM, false);

    unsafe {
        let pid = libc::getpid();

        if libc::fork() == 0 {
            // in child.
            let req = libc::timespec {
                tv_sec: 1,
                tv_nsec: 0,
            };

            libc::nanosleep(&req, ptr::null_mut());
            libc::kill(pid, libc::SIGALRM);
            libc::exit(0);
        };

        // Sleep for 5 seconds (much longer than the alarm)
        let req = libc::timespec {
            tv_sec: 5,
            tv_nsec: 0,
        };
        let mut rem = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };

        let ret = libc::nanosleep(&req, &mut rem);
        let err = std::io::Error::last_os_error();

        // Nanosleep should return -1
        assert_eq!(ret, -1);

        // Errno should be EINTR
        assert_eq!(err.raw_os_error(), Some(libc::EINTR));

        // The signal handler should have run
        assert!(SIGNAL_CAUGHT.load(Ordering::Relaxed));

        // The remaining time should be updated (approx 4 seconds left)
        assert!(rem.tv_sec >= 3 && rem.tv_sec <= 5);
    }
}

register_test!(test_interruptible_nanosleep);

fn test_interruptible_read_pipe() {
    register_handler(libc::SIGALRM, false);

    unsafe {
        let mut fds: [libc::c_int; 2] = [0; 2];
        if libc::pipe(fds.as_mut_ptr()) != 0 {
            panic!("pipe failed");
        }

        let pid = libc::getpid();

        if libc::fork() == 0 {
            // in child.
            let req = libc::timespec {
                tv_sec: 1,
                tv_nsec: 0,
            };

            libc::nanosleep(&req, ptr::null_mut());
            libc::kill(pid, libc::SIGALRM);
            libc::exit(0);
        };

        let mut buf = [0u8; 10];
        // Try to read from empty pipe (blocking)
        let ret = libc::read(fds[0], buf.as_mut_ptr() as *mut libc::c_void, 10);
        let err = std::io::Error::last_os_error();

        libc::close(fds[0]);
        libc::close(fds[1]);

        assert_eq!(ret, -1);
        assert_eq!(err.raw_os_error(), Some(libc::EINTR));
        assert!(SIGNAL_CAUGHT.load(Ordering::SeqCst));
    }
}

register_test!(test_interruptible_read_pipe);

fn test_interruptible_waitpid() {
    register_handler(libc::SIGALRM, false);

    unsafe {
        let ppid = libc::getpid();
        let cpid = libc::fork();

        if cpid == 0 {
            // in child.
            let req = libc::timespec {
                tv_sec: 1,
                tv_nsec: 0,
            };

            libc::nanosleep(&req, ptr::null_mut());
            libc::kill(ppid, libc::SIGALRM);
            let req = libc::timespec {
                tv_sec: 10,
                tv_nsec: 0,
            };
            libc::nanosleep(&req, ptr::null_mut());
            libc::exit(0);
        };

        // parent.
        let mut status = 0;
        let ret = libc::waitpid(cpid, &mut status, 0); // Blocking wait
        let err = std::io::Error::last_os_error();

        if ret == -1 && err.raw_os_error() == Some(libc::EINTR) {
            // Now we must actually kill/wait the child to clean up zombies
            libc::kill(cpid, libc::SIGKILL);
            libc::waitpid(cpid, &mut status, 0);
        } else {
            panic!(
                "waitpid returned {:?} (errno: {:?}) instead of -1/EINTR",
                ret,
                err.raw_os_error()
            );
        }
    }
}

register_test!(test_interruptible_waitpid);

fn segfault_child(inner: impl FnOnce()) {
    unsafe {
        let pid = libc::fork();
        if pid < 0 {
            panic!("fork failed");
        } else if pid == 0 {
            // Child process
            inner()
        } else {
            // Parent process
            let mut status = 0;
            let rusage = std::ptr::null_mut();
            libc::wait4(pid, &mut status, 0, rusage);

            assert!(libc::WIFSIGNALED(status));
            assert_eq!(libc::WTERMSIG(status), libc::SIGSEGV);
        }
    }
}

fn test_segfault_read() {
    segfault_child(|| {
        let addr: *const u8 = std::hint::black_box(std::ptr::null());
        // Use a volatile read so the compiler can't elide the (dead) load.
        let _ = std::hint::black_box(unsafe { std::ptr::read_volatile(addr) });
    });
    segfault_child(|| {
        // Ensure reading from kernel stack fails
        let addr = std::hint::black_box(0xffff_ba00_0000_0000 as *const u8);
        let _ = std::hint::black_box(unsafe { std::ptr::read_volatile(addr) });
    });
}

register_test!(test_segfault_read);

fn test_segfault_write() {
    segfault_child(|| {
        let addr: *mut u8 = std::hint::black_box(std::ptr::null_mut());
        // Use a volatile write so the compiler can't elide the UB store.
        unsafe { std::ptr::write_volatile(addr, 42) };
    });
    segfault_child(|| {
        let addr = std::hint::black_box(0xffff_ba00_0000_0000 as *mut u8);
        unsafe { std::ptr::write_volatile(addr, 42) };
    });
}

register_test!(test_segfault_write);

fn rust_stack_overflow() {
    segfault_child(|| {
        #[allow(unconditional_recursion)]
        fn recurse(n: usize) -> usize {
            let m = std::hint::black_box(n) + 1;
            recurse(m)
        }
        recurse(0);
    });
}

register_test!(rust_stack_overflow);

#[cfg(target_arch = "aarch64")]
mod arm64_rt_sigframe {
    use crate::register_test;
    use core::mem::{offset_of, size_of};
    use std::{
        arch::asm,
        ptr,
        sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    };

    const FPSIMD_MAGIC: u32 = 0x4650_8001;
    const SIGCONTEXT_RESERVED_OFFSET: usize = 288;
    const FPSIMD_CONTEXT_SIZE: u32 = 528;
    const SEGV_ACCERR: i32 = 2;
    const ILL_ILLOPC: i32 = 1;
    const BUS_ADRALN: i32 = 1;
    const GPR_SENTINEL: u64 = 0x1234_5678_9abc_def0;
    const Q0_SENTINEL: [u64; 2] = [0x1122_3344_5566_7788, 0x99aa_bbcc_ddee_ff00];

    const _: () = {
        assert!(offset_of!(libc::ucontext_t, uc_flags) == 0);
        assert!(offset_of!(libc::ucontext_t, uc_link) == 8);
        assert!(offset_of!(libc::ucontext_t, uc_stack) == 16);
        assert!(offset_of!(libc::ucontext_t, uc_sigmask) == 40);
        assert!(offset_of!(libc::ucontext_t, uc_mcontext) == 176);
        assert!(offset_of!(libc::mcontext_t, fault_address) == 0);
        assert!(offset_of!(libc::mcontext_t, regs) == 8);
        assert!(offset_of!(libc::mcontext_t, sp) == 256);
        assert!(offset_of!(libc::mcontext_t, pc) == 264);
        assert!(offset_of!(libc::mcontext_t, pstate) == 272);
        assert!(size_of::<libc::mcontext_t>() == 4384);
        assert!(size_of::<libc::ucontext_t>() == 4560);
    };

    static HANDLER_RAN: AtomicBool = AtomicBool::new(false);
    static TARGET_PC: AtomicU64 = AtomicU64::new(0);
    static OBSERVED_SIGNO: AtomicI32 = AtomicI32::new(0);
    static OBSERVED_SI_CODE: AtomicI32 = AtomicI32::new(0);
    static OBSERVED_SI_ADDR: AtomicU64 = AtomicU64::new(0);
    static OBSERVED_FAULT_ADDR: AtomicU64 = AtomicU64::new(0);
    static OBSERVED_FPSIMD_MAGIC: AtomicU32 = AtomicU32::new(0);
    static OBSERVED_FPSIMD_SIZE: AtomicU32 = AtomicU32::new(0);
    static OBSERVED_END_MAGIC: AtomicU32 = AtomicU32::new(u32::MAX);
    static OBSERVED_END_SIZE: AtomicU32 = AtomicU32::new(u32::MAX);
    static OBSERVED_SP: AtomicUsize = AtomicUsize::new(0);
    static OBSERVED_UC_PTR: AtomicUsize = AtomicUsize::new(0);
    static OBSERVED_SS_SP: AtomicUsize = AtomicUsize::new(0);
    static OBSERVED_SS_FLAGS: AtomicI32 = AtomicI32::new(-1);
    static OBSERVED_SS_SIZE: AtomicUsize = AtomicUsize::new(0);
    static OBSERVED_ACTIVE_MASK_OK: AtomicBool = AtomicBool::new(false);
    static OBSERVED_OLD_MASK_OK: AtomicBool = AtomicBool::new(false);
    static GUARD_PAGE_ADDR: AtomicUsize = AtomicUsize::new(0);
    static PAGE_SIZE: AtomicUsize = AtomicUsize::new(4096);

    unsafe fn read_si_fields(info: *mut libc::siginfo_t) -> (i32, i32, u64) {
        let raw = info.cast::<u8>();
        unsafe {
            let signo = raw.cast::<i32>().read();
            let code = raw.add(8).cast::<i32>().read();
            let addr = raw.add(16).cast::<u64>().read();
            (signo, code, addr)
        }
    }

    extern "C" fn mutate_ucontext_handler(
        sig: libc::c_int,
        info: *mut libc::siginfo_t,
        uc_ptr: *mut libc::c_void,
    ) {
        let sp: usize;
        unsafe {
            asm!("mov {}, sp", out(reg) sp, options(nostack, nomem));
        }
        OBSERVED_SP.store(sp, Ordering::SeqCst);
        OBSERVED_UC_PTR.store(uc_ptr as usize, Ordering::SeqCst);

        let (si_signo, si_code, _) = unsafe { read_si_fields(info) };
        OBSERVED_SIGNO.store(si_signo, Ordering::SeqCst);
        OBSERVED_SI_CODE.store(si_code, Ordering::SeqCst);
        assert_eq!(sig, libc::SIGUSR1);

        let uc = uc_ptr.cast::<libc::ucontext_t>();
        unsafe {
            let old_has_usr2 = libc::sigismember(&(*uc).uc_sigmask, libc::SIGUSR2);
            OBSERVED_OLD_MASK_OK.store(old_has_usr2 == 0, Ordering::SeqCst);

            let mut active: libc::sigset_t = core::mem::zeroed();
            assert_eq!(
                libc::sigprocmask(libc::SIG_SETMASK, ptr::null(), &mut active),
                0
            );
            let active_has_usr1 = libc::sigismember(&active, libc::SIGUSR1);
            let active_has_usr2 = libc::sigismember(&active, libc::SIGUSR2);
            OBSERVED_ACTIVE_MASK_OK.store(
                active_has_usr1 == 1 && active_has_usr2 == 1,
                Ordering::SeqCst,
            );

            assert_eq!(libc::sigaddset(&mut (*uc).uc_sigmask, libc::SIGALRM), 0);

            let reserved = (&raw mut (*uc).uc_mcontext)
                .cast::<u8>()
                .add(SIGCONTEXT_RESERVED_OFFSET);
            let magic = reserved.cast::<u32>().read();
            let size = reserved.add(4).cast::<u32>().read();
            let end_magic = reserved
                .add(FPSIMD_CONTEXT_SIZE as usize)
                .cast::<u32>()
                .read();
            let end_size = reserved
                .add(FPSIMD_CONTEXT_SIZE as usize + 4)
                .cast::<u32>()
                .read();
            OBSERVED_FPSIMD_MAGIC.store(magic, Ordering::SeqCst);
            OBSERVED_FPSIMD_SIZE.store(size, Ordering::SeqCst);
            OBSERVED_END_MAGIC.store(end_magic, Ordering::SeqCst);
            OBSERVED_END_SIZE.store(end_size, Ordering::SeqCst);

            if magic == FPSIMD_MAGIC && size == FPSIMD_CONTEXT_SIZE {
                reserved.add(16).cast::<[u64; 2]>().write(Q0_SENTINEL);
            }

            (*uc).uc_mcontext.regs[12] = GPR_SENTINEL;
            (*uc).uc_mcontext.pc = TARGET_PC.load(Ordering::SeqCst);
        }
        HANDLER_RAN.store(true, Ordering::SeqCst);
    }

    fn test_arm64_sa_siginfo_ucontext_mutation_and_sigmask() {
        HANDLER_RAN.store(false, Ordering::SeqCst);
        OBSERVED_OLD_MASK_OK.store(false, Ordering::SeqCst);
        OBSERVED_ACTIVE_MASK_OK.store(false, Ordering::SeqCst);

        unsafe {
            let mut empty: libc::sigset_t = core::mem::zeroed();
            libc::sigemptyset(&mut empty);
            assert_eq!(
                libc::sigprocmask(libc::SIG_SETMASK, &empty, ptr::null_mut()),
                0
            );

            let mut action: libc::sigaction = core::mem::zeroed();
            action.sa_sigaction = mutate_ucontext_handler as *const () as usize;
            action.sa_flags = libc::SA_SIGINFO;
            libc::sigemptyset(&mut action.sa_mask);
            assert_eq!(libc::sigaddset(&mut action.sa_mask, libc::SIGUSR2), 0);
            assert_eq!(libc::sigaction(libc::SIGUSR1, &action, ptr::null_mut()), 0);

            let pid = libc::getpid();
            let obs_x12: u64;
            let skipped: u64;
            let mut q0_out = [0u64; 2];

            asm!(
                "adr x9, 2f",
                "str x9, [{target_slot}]",
                "mov x12, xzr",
                "mov x13, xzr",
                "mov x8, {sys_kill}",
                "mov x0, {pid}",
                "mov x1, {sig}",
                "svc #0",
                "mov x13, #1",
                "2:",
                "str q0, [{q0_out}]",
                target_slot = in(reg) TARGET_PC.as_ptr(),
                sys_kill = const libc::SYS_kill,
                pid = in(reg) i64::from(pid),
                sig = const libc::SIGUSR1,
                q0_out = in(reg) q0_out.as_mut_ptr(),
                out("x0") _,
                out("x1") _,
                out("x8") _,
                out("x9") _,
                out("x12") obs_x12,
                out("x13") skipped,
                out("v0") _,
            );

            assert!(HANDLER_RAN.load(Ordering::SeqCst));
            assert_eq!(OBSERVED_SIGNO.load(Ordering::SeqCst), libc::SIGUSR1);
            assert_eq!(OBSERVED_SI_CODE.load(Ordering::SeqCst), 0);
            assert_eq!(OBSERVED_SP.load(Ordering::SeqCst) % 16, 0);
            assert_ne!(OBSERVED_UC_PTR.load(Ordering::SeqCst), 0);
            assert_eq!(OBSERVED_UC_PTR.load(Ordering::SeqCst) % 16, 0);
            assert_eq!(OBSERVED_FPSIMD_MAGIC.load(Ordering::SeqCst), FPSIMD_MAGIC);
            assert_eq!(
                OBSERVED_FPSIMD_SIZE.load(Ordering::SeqCst),
                FPSIMD_CONTEXT_SIZE
            );
            assert_eq!(OBSERVED_END_MAGIC.load(Ordering::SeqCst), 0);
            assert_eq!(OBSERVED_END_SIZE.load(Ordering::SeqCst), 0);
            assert!(OBSERVED_OLD_MASK_OK.load(Ordering::SeqCst));
            assert!(OBSERVED_ACTIVE_MASK_OK.load(Ordering::SeqCst));
            assert_eq!(
                skipped, 0,
                "mutated uc_mcontext.pc must skip post-svc store"
            );
            assert_eq!(obs_x12, GPR_SENTINEL, "mutated GPR x12 must persist");
            assert_eq!(q0_out, Q0_SENTINEL, "mutated fpsimd v0 must persist");

            let mut after: libc::sigset_t = core::mem::zeroed();
            assert_eq!(
                libc::sigprocmask(libc::SIG_SETMASK, ptr::null(), &mut after),
                0
            );
            assert_eq!(libc::sigismember(&after, libc::SIGUSR2), 0);
            assert_eq!(libc::sigismember(&after, libc::SIGALRM), 1);
        }
    }

    register_test!(test_arm64_sa_siginfo_ucontext_mutation_and_sigmask);

    extern "C" fn escalate_pstate_handler(
        _: libc::c_int,
        _: *mut libc::siginfo_t,
        uc_ptr: *mut libc::c_void,
    ) {
        let uc = uc_ptr.cast::<libc::ucontext_t>();
        unsafe {
            // Attempt to switch from EL0t (0) to EL1h (0b0101).
            (*uc).uc_mcontext.pstate |= 0x5;
        }
    }

    fn test_arm64_pstate_escalation_rejected() {
        unsafe {
            let pid = libc::fork();
            assert!(pid >= 0);
            if pid == 0 {
                let mut action: libc::sigaction = core::mem::zeroed();
                action.sa_sigaction = escalate_pstate_handler as *const () as usize;
                action.sa_flags = libc::SA_SIGINFO;
                libc::sigemptyset(&mut action.sa_mask);
                libc::sigaction(libc::SIGUSR1, &action, ptr::null_mut());
                libc::kill(libc::getpid(), libc::SIGUSR1);
                libc::_exit(0);
            }
            let mut status = 0;
            libc::waitpid(pid, &mut status, 0);
            assert!(libc::WIFSIGNALED(status));
            assert_eq!(libc::WTERMSIG(status), libc::SIGSEGV);
        }
    }

    register_test!(test_arm64_pstate_escalation_rejected);

    extern "C" fn guard_sigsegv_handler(
        sig: libc::c_int,
        info: *mut libc::siginfo_t,
        uc_ptr: *mut libc::c_void,
    ) {
        let sp: usize;
        unsafe {
            asm!("mov {}, sp", out(reg) sp, options(nostack, nomem));
        }
        OBSERVED_SP.store(sp, Ordering::SeqCst);

        let (si_signo, si_code, si_addr) = unsafe { read_si_fields(info) };
        OBSERVED_SIGNO.store(si_signo, Ordering::SeqCst);
        OBSERVED_SI_CODE.store(si_code, Ordering::SeqCst);
        OBSERVED_SI_ADDR.store(si_addr, Ordering::SeqCst);
        assert_eq!(sig, libc::SIGSEGV);

        let uc = uc_ptr.cast::<libc::ucontext_t>();
        unsafe {
            OBSERVED_FAULT_ADDR.store((*uc).uc_mcontext.fault_address, Ordering::SeqCst);
            OBSERVED_SS_SP.store((*uc).uc_stack.ss_sp as usize, Ordering::SeqCst);
            OBSERVED_SS_FLAGS.store((*uc).uc_stack.ss_flags, Ordering::SeqCst);
            OBSERVED_SS_SIZE.store((*uc).uc_stack.ss_size, Ordering::SeqCst);

            let guard = GUARD_PAGE_ADDR.load(Ordering::SeqCst) as *mut libc::c_void;
            let page_size = PAGE_SIZE.load(Ordering::SeqCst);
            assert_eq!(
                libc::mprotect(guard, page_size, libc::PROT_READ | libc::PROT_WRITE),
                0
            );
        }
        HANDLER_RAN.store(true, Ordering::SeqCst);
    }

    fn test_arm64_guard_page_sigsegv_recovery() {
        HANDLER_RAN.store(false, Ordering::SeqCst);

        unsafe {
            let page_size = libc::sysconf(libc::_SC_PAGESIZE) as usize;
            assert!(page_size > 0);
            PAGE_SIZE.store(page_size, Ordering::SeqCst);

            let base = libc::mmap(
                ptr::null_mut(),
                page_size * 2,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(base, libc::MAP_FAILED);
            let guard = base.cast::<u8>().add(page_size);
            GUARD_PAGE_ADDR.store(guard as usize, Ordering::SeqCst);
            assert_eq!(libc::mprotect(guard.cast(), page_size, libc::PROT_NONE), 0);

            let mut alt_mem = vec![0u8; 64 * 1024];
            let alt = libc::stack_t {
                ss_sp: alt_mem.as_mut_ptr().cast(),
                ss_flags: 0,
                ss_size: alt_mem.len(),
            };
            let mut old_alt: libc::stack_t = core::mem::zeroed();
            assert_eq!(libc::sigaltstack(&alt, &mut old_alt), 0);

            let mut action: libc::sigaction = core::mem::zeroed();
            action.sa_sigaction = guard_sigsegv_handler as *const () as usize;
            action.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
            libc::sigemptyset(&mut action.sa_mask);
            assert_eq!(libc::sigaction(libc::SIGSEGV, &action, ptr::null_mut()), 0);

            let fault_ptr = guard.add(0x40);
            ptr::write_volatile(fault_ptr, 0x5a);
            assert_eq!(ptr::read_volatile(fault_ptr), 0x5a);

            assert!(HANDLER_RAN.load(Ordering::SeqCst));
            let sp = OBSERVED_SP.load(Ordering::SeqCst);
            let alt_start = alt.ss_sp as usize;
            assert_eq!(sp % 16, 0);
            assert!((alt_start..alt_start + alt.ss_size).contains(&sp));
            assert_eq!(OBSERVED_SS_SP.load(Ordering::SeqCst), alt_start);
            assert_eq!(OBSERVED_SS_FLAGS.load(Ordering::SeqCst), 0);
            assert_eq!(OBSERVED_SS_SIZE.load(Ordering::SeqCst), alt.ss_size);
            assert_eq!(OBSERVED_SIGNO.load(Ordering::SeqCst), libc::SIGSEGV);
            assert_eq!(OBSERVED_SI_CODE.load(Ordering::SeqCst), SEGV_ACCERR);
            assert_eq!(OBSERVED_SI_ADDR.load(Ordering::SeqCst), fault_ptr as u64);
            assert_eq!(OBSERVED_FAULT_ADDR.load(Ordering::SeqCst), fault_ptr as u64);

            let disabled = libc::stack_t {
                ss_sp: ptr::null_mut(),
                ss_flags: libc::SS_DISABLE,
                ss_size: 0,
            };
            assert_eq!(libc::sigaltstack(&disabled, ptr::null_mut()), 0);
            assert_eq!(libc::sigaltstack(&old_alt, ptr::null_mut()), 0);
            assert_eq!(libc::munmap(base, page_size * 2), 0);
        }
    }

    register_test!(test_arm64_guard_page_sigsegv_recovery);

    extern "C" fn sync_fault_recover_handler(
        _: libc::c_int,
        info: *mut libc::siginfo_t,
        uc_ptr: *mut libc::c_void,
    ) {
        let (si_signo, si_code, si_addr) = unsafe { read_si_fields(info) };
        OBSERVED_SIGNO.store(si_signo, Ordering::SeqCst);
        OBSERVED_SI_CODE.store(si_code, Ordering::SeqCst);
        OBSERVED_SI_ADDR.store(si_addr, Ordering::SeqCst);

        let uc = uc_ptr.cast::<libc::ucontext_t>();
        unsafe {
            if si_signo == libc::SIGILL {
                (*uc).uc_mcontext.pc += 4;
            } else if si_signo == libc::SIGBUS {
                (*uc).uc_mcontext.pc = TARGET_PC.load(Ordering::SeqCst);
            }
        }
        HANDLER_RAN.store(true, Ordering::SeqCst);
    }

    fn test_arm64_sync_fault_sigill_and_sigbus() {
        unsafe {
            let mut action: libc::sigaction = core::mem::zeroed();
            action.sa_sigaction = sync_fault_recover_handler as *const () as usize;
            action.sa_flags = libc::SA_SIGINFO;
            libc::sigemptyset(&mut action.sa_mask);
            assert_eq!(libc::sigaction(libc::SIGILL, &action, ptr::null_mut()), 0);
            assert_eq!(libc::sigaction(libc::SIGBUS, &action, ptr::null_mut()), 0);

            HANDLER_RAN.store(false, Ordering::SeqCst);
            let udf_pc: u64;
            asm!(
                "adr {pc}, 2f",
                "2:",
                "udf #0",
                pc = out(reg) udf_pc,
            );
            assert!(HANDLER_RAN.load(Ordering::SeqCst));
            assert_eq!(OBSERVED_SIGNO.load(Ordering::SeqCst), libc::SIGILL);
            assert_eq!(OBSERVED_SI_CODE.load(Ordering::SeqCst), ILL_ILLOPC);
            assert_eq!(OBSERVED_SI_ADDR.load(Ordering::SeqCst), udf_pc);

            HANDLER_RAN.store(false, Ordering::SeqCst);
            asm!(
                "adr x9, 2f",
                "str x9, [{target_slot}]",
                "orr x10, x9, #2",
                "br x10",
                "2:",
                target_slot = in(reg) TARGET_PC.as_ptr(),
                out("x9") _,
                out("x10") _,
            );
            assert!(HANDLER_RAN.load(Ordering::SeqCst));
            assert_eq!(OBSERVED_SIGNO.load(Ordering::SeqCst), libc::SIGBUS);
            assert_eq!(OBSERVED_SI_CODE.load(Ordering::SeqCst), BUS_ADRALN);
        }
    }

    register_test!(test_arm64_sync_fault_sigill_and_sigbus);
}
