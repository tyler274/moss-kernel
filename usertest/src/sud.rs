//! `PR_SET_SYSCALL_USER_DISPATCH` coverage, modeled on Linux's
//! `tools/testing/selftests/syscall_user_dispatch`.

use crate::register_test;
use core::sync::atomic::{AtomicI32, AtomicU8, AtomicU32, AtomicU64, Ordering};

const PR_SET_SYSCALL_USER_DISPATCH: libc::c_int = 59;
const PR_SYS_DISPATCH_OFF: u64 = 0;
const PR_SYS_DISPATCH_EXCLUSIVE_ON: u64 = 1;
const PR_SYS_DISPATCH_INCLUSIVE_ON: u64 = 2;
const SYSCALL_DISPATCH_FILTER_ALLOW: u8 = 0;
const SYSCALL_DISPATCH_FILTER_BLOCK: u8 = 1;
const SYS_USER_DISPATCH: i32 = 2;
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7;
#[cfg(target_arch = "x86_64")]
const SYSCALL_INSN_LEN: u64 = 2;
#[cfg(target_arch = "aarch64")]
const SYSCALL_INSN_LEN: u64 = 4;

static SELECTOR: AtomicU8 = AtomicU8::new(SYSCALL_DISPATCH_FILTER_ALLOW);
static HITS: AtomicU32 = AtomicU32::new(0);
static SI_CODE: AtomicI32 = AtomicI32::new(0);
static SI_CALL_ADDR: AtomicU64 = AtomicU64::new(0);
static SI_SYSCALL: AtomicI32 = AtomicI32::new(0);
static SI_ARCH: AtomicU32 = AtomicU32::new(0);

fn sud_prctl(mode: u64, offset: u64, len: u64, selector: u64) -> Result<(), i32> {
    let ret = unsafe { libc::prctl(PR_SET_SYSCALL_USER_DISPATCH, mode, offset, len, selector) };
    if ret == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    }
}

fn selector_addr() -> u64 {
    SELECTOR.as_ptr() as u64
}

/// Raw `getppid`. Returns the raw result register and the address right after
/// the syscall instruction, which is what `si_call_addr` must report.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn raw_getppid() -> (i64, u64) {
    let ret: i64;
    let ip: u64;
    unsafe {
        core::arch::asm!(
            "lea {ip}, [rip + 2f]",
            "syscall",
            "2:",
            ip = out(reg) ip,
            inlateout("rax") libc::SYS_getppid => ret,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    (ret, ip)
}

/// Raw `getppid` via `svc #0`. `x8` must still hold the syscall number after a
/// dispatch, matching Linux's rollback.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
fn raw_getppid() -> (i64, u64) {
    let ret: i64;
    let nr: i64;
    let ip: u64;
    unsafe {
        core::arch::asm!(
            "adr {ip}, 2f",
            "svc #0",
            "2:",
            ip = out(reg) ip,
            inlateout("x8") libc::SYS_getppid => nr,
            inlateout("x0") libc::SYS_getppid => ret,
            options(nostack),
        );
    }
    assert_eq!(nr, libc::SYS_getppid, "x8 must preserve syscall number");
    (ret, ip)
}

extern "C" fn sigsys_handler(sig: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    assert_eq!(sig, libc::SIGSYS);
    let raw = info.cast::<u8>();
    unsafe {
        SI_CODE.store(raw.add(8).cast::<i32>().read(), Ordering::SeqCst);
        SI_CALL_ADDR.store(raw.add(16).cast::<u64>().read(), Ordering::SeqCst);
        SI_SYSCALL.store(raw.add(24).cast::<i32>().read(), Ordering::SeqCst);
        SI_ARCH.store(raw.add(28).cast::<u32>().read(), Ordering::SeqCst);
    }
    HITS.fetch_add(1, Ordering::SeqCst);
    // Let the handler's own `rt_sigreturn` through.
    SELECTOR.store(SYSCALL_DISPATCH_FILTER_ALLOW, Ordering::SeqCst);
}

fn install_sigsys_handler() {
    unsafe {
        let mut action: libc::sigaction = core::mem::zeroed();
        action.sa_sigaction = sigsys_handler as *const () as usize;
        action.sa_flags = libc::SA_SIGINFO;
        libc::sigemptyset(&mut action.sa_mask);
        assert_eq!(
            libc::sigaction(libc::SIGSYS, &action, core::ptr::null_mut()),
            0
        );
    }
}

fn reset_observations() {
    HITS.store(0, Ordering::SeqCst);
    SI_CODE.store(0, Ordering::SeqCst);
    SI_CALL_ADDR.store(0, Ordering::SeqCst);
    SI_SYSCALL.store(0, Ordering::SeqCst);
    SI_ARCH.store(0, Ordering::SeqCst);
}

fn wait_child(pid: libc::pid_t) -> libc::c_int {
    let mut status = 0;
    loop {
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        if waited == pid {
            return status;
        }
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EINTR)
        );
    }
}

fn test_sud_rejects_bad_args() {
    let sel = selector_addr();
    assert_eq!(sud_prctl(3, 0, 0, sel), Err(libc::EINVAL));
    assert_eq!(sud_prctl(PR_SYS_DISPATCH_OFF, 1, 0, 0), Err(libc::EINVAL));
    assert_eq!(sud_prctl(PR_SYS_DISPATCH_OFF, 0, 1, 0), Err(libc::EINVAL));
    assert_eq!(sud_prctl(PR_SYS_DISPATCH_OFF, 0, 0, sel), Err(libc::EINVAL));
    assert_eq!(
        sud_prctl(PR_SYS_DISPATCH_EXCLUSIVE_ON, u64::MAX, 2, sel),
        Err(libc::EINVAL)
    );
    assert_eq!(
        sud_prctl(PR_SYS_DISPATCH_INCLUSIVE_ON, 0x1000, 0, sel),
        Err(libc::EINVAL)
    );
    assert_eq!(
        sud_prctl(PR_SYS_DISPATCH_EXCLUSIVE_ON, 0, 0, 0x8000_0000_0000_0000),
        Err(libc::EFAULT)
    );
    assert_eq!(sud_prctl(PR_SYS_DISPATCH_OFF, 0, 0, 0), Ok(()));
}
register_test!(test_sud_rejects_bad_args);

fn test_sud_dispatches_sigsys() {
    install_sigsys_handler();
    reset_observations();
    SELECTOR.store(SYSCALL_DISPATCH_FILTER_ALLOW, Ordering::SeqCst);
    sud_prctl(PR_SYS_DISPATCH_EXCLUSIVE_ON, 0, 0, selector_addr()).unwrap();

    // Selector ALLOW: the syscall runs normally.
    let (ppid, _) = raw_getppid();
    assert_eq!(ppid, i64::from(unsafe { libc::getppid() }));
    assert_eq!(HITS.load(Ordering::SeqCst), 0);

    // Selector BLOCK: SIGSYS with the syscall rolled back (`rax` = nr).
    SELECTOR.store(SYSCALL_DISPATCH_FILTER_BLOCK, Ordering::SeqCst);
    let (ret, ip) = raw_getppid();
    assert_eq!(HITS.load(Ordering::SeqCst), 1);
    assert_eq!(ret, libc::SYS_getppid);
    assert_eq!(SI_CODE.load(Ordering::SeqCst), SYS_USER_DISPATCH);
    assert_eq!(SI_CALL_ADDR.load(Ordering::SeqCst), ip);
    assert_eq!(
        i64::from(SI_SYSCALL.load(Ordering::SeqCst)),
        libc::SYS_getppid
    );
    assert_eq!(SI_ARCH.load(Ordering::SeqCst), AUDIT_ARCH);

    sud_prctl(PR_SYS_DISPATCH_OFF, 0, 0, 0).unwrap();
}
register_test!(test_sud_dispatches_sigsys);

fn test_sud_range_bypasses_selector() {
    install_sigsys_handler();
    reset_observations();
    let (_, ip) = raw_getppid();

    // Exclusive range covering the syscall site: always runs directly.
    SELECTOR.store(SYSCALL_DISPATCH_FILTER_ALLOW, Ordering::SeqCst);
    sud_prctl(
        PR_SYS_DISPATCH_EXCLUSIVE_ON,
        ip - SYSCALL_INSN_LEN,
        SYSCALL_INSN_LEN + 1,
        selector_addr(),
    )
    .unwrap();
    SELECTOR.store(SYSCALL_DISPATCH_FILTER_BLOCK, Ordering::SeqCst);
    let (ret, _) = raw_getppid();
    SELECTOR.store(SYSCALL_DISPATCH_FILTER_ALLOW, Ordering::SeqCst);
    assert_eq!(HITS.load(Ordering::SeqCst), 0);
    assert_eq!(ret, i64::from(unsafe { libc::getppid() }));

    // Inclusive range covering only the syscall site: dispatched there.
    sud_prctl(
        PR_SYS_DISPATCH_INCLUSIVE_ON,
        ip - SYSCALL_INSN_LEN,
        SYSCALL_INSN_LEN + 1,
        selector_addr(),
    )
    .unwrap();
    SELECTOR.store(SYSCALL_DISPATCH_FILTER_BLOCK, Ordering::SeqCst);
    let (ret, _) = raw_getppid();
    assert_eq!(HITS.load(Ordering::SeqCst), 1);
    assert_eq!(ret, libc::SYS_getppid);

    sud_prctl(PR_SYS_DISPATCH_OFF, 0, 0, 0).unwrap();
}
register_test!(test_sud_range_bypasses_selector);

fn test_sud_bad_selector_kills() {
    // Invalid selector byte: SIGSYS kill.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        SELECTOR.store(SYSCALL_DISPATCH_FILTER_ALLOW, Ordering::SeqCst);
        if sud_prctl(PR_SYS_DISPATCH_EXCLUSIVE_ON, 0, 0, selector_addr()).is_err() {
            unsafe { libc::_exit(2) };
        }
        SELECTOR.store(0x7f, Ordering::SeqCst);
        raw_getppid();
        unsafe { libc::_exit(1) };
    }
    let status = wait_child(pid);
    assert!(libc::WIFSIGNALED(status), "status {status:#x}");
    assert_eq!(libc::WTERMSIG(status), libc::SIGSYS);

    // Unmapped selector: SIGSEGV kill.
    let page = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(page, libc::MAP_FAILED);
    assert_eq!(unsafe { libc::munmap(page, 4096) }, 0);
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        if sud_prctl(PR_SYS_DISPATCH_EXCLUSIVE_ON, 0, 0, page as u64).is_err() {
            unsafe { libc::_exit(2) };
        }
        raw_getppid();
        unsafe { libc::_exit(1) };
    }
    let status = wait_child(pid);
    assert!(libc::WIFSIGNALED(status), "status {status:#x}");
    assert_eq!(libc::WTERMSIG(status), libc::SIGSEGV);
}
register_test!(test_sud_bad_selector_kills);

extern "C" fn sigsys_keep_blocked(_: libc::c_int, _: *mut libc::siginfo_t, _: *mut libc::c_void) {
    HITS.fetch_add(1, Ordering::SeqCst);
}

/// Kernel `struct sigaction` without `SA_RESTORER`, so the handler returns
/// through the Moss signal trampoline rather than musl's restorer.
#[repr(C)]
struct KernelSigaction {
    handler: usize,
    flags: u64,
    restorer: usize,
    mask: u64,
}

fn test_sud_trampoline_sigreturn_bypasses() {
    let action = KernelSigaction {
        handler: sigsys_keep_blocked as *const () as usize,
        flags: libc::SA_SIGINFO as u64,
        restorer: 0,
        mask: 0,
    };
    let ret = unsafe {
        libc::syscall(
            libc::SYS_rt_sigaction,
            libc::SIGSYS,
            &action as *const KernelSigaction,
            core::ptr::null_mut::<KernelSigaction>(),
            8usize,
        )
    };
    assert_eq!(ret, 0);
    reset_observations();
    SELECTOR.store(SYSCALL_DISPATCH_FILTER_ALLOW, Ordering::SeqCst);
    sud_prctl(PR_SYS_DISPATCH_EXCLUSIVE_ON, 0, 0, selector_addr()).unwrap();

    // The handler leaves the selector at BLOCK, so its return only works if
    // the trampoline's `rt_sigreturn` is exempt from dispatch.
    SELECTOR.store(SYSCALL_DISPATCH_FILTER_BLOCK, Ordering::SeqCst);
    let (ret, _) = raw_getppid();
    SELECTOR.store(SYSCALL_DISPATCH_FILTER_ALLOW, Ordering::SeqCst);
    assert_eq!(HITS.load(Ordering::SeqCst), 1);
    assert_eq!(ret, libc::SYS_getppid);

    sud_prctl(PR_SYS_DISPATCH_OFF, 0, 0, 0).unwrap();
}
register_test!(test_sud_trampoline_sigreturn_bypasses);

/// Raw `execve`, kept in its own function so the bypass range can cover it.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn raw_execve(path: *const libc::c_char, argv: *const *const libc::c_char) -> i64 {
    let ret: i64;
    let envp: [*const libc::c_char; 1] = [core::ptr::null()];
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") libc::SYS_execve => ret,
            in("rdi") path,
            in("rsi") argv,
            in("rdx") envp.as_ptr(),
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret
}

/// Raw `execve` via `svc #0`, kept in its own function so the bypass range can
/// cover it.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
fn raw_execve(path: *const libc::c_char, argv: *const *const libc::c_char) -> i64 {
    let ret: i64;
    let envp: [*const libc::c_char; 1] = [core::ptr::null()];
    unsafe {
        core::arch::asm!(
            "svc #0",
            in("x8") libc::SYS_execve,
            inlateout("x0") path as usize => ret,
            in("x1") argv,
            in("x2") envp.as_ptr(),
            options(nostack),
        );
    }
    ret
}

fn test_sud_cleared_on_exec() {
    static TRUE_PATH: &[u8] = b"/bin/true\0";
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        let path = TRUE_PATH.as_ptr().cast::<libc::c_char>();
        let argv = [path, core::ptr::null()];
        // No selector: every syscall outside `raw_execve` is dispatched, so
        // `/bin/true` dies with SIGSYS unless exec cleared the configuration.
        let start = raw_execve as *const () as u64;
        if sud_prctl(PR_SYS_DISPATCH_EXCLUSIVE_ON, start, 256, 0).is_err() {
            unsafe { libc::_exit(2) };
        }
        raw_execve(path, argv.as_ptr());
        unsafe { libc::_exit(3) };
    }
    let status = wait_child(pid);
    assert!(libc::WIFEXITED(status), "status {status:#x}");
    assert_eq!(libc::WEXITSTATUS(status), 0);
}
register_test!(test_sud_cleared_on_exec);

fn test_sud_cleared_on_fork() {
    install_sigsys_handler();
    reset_observations();
    SELECTOR.store(SYSCALL_DISPATCH_FILTER_ALLOW, Ordering::SeqCst);
    sud_prctl(PR_SYS_DISPATCH_EXCLUSIVE_ON, 0, 0, selector_addr()).unwrap();
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        // The child inherits memory but not the dispatch configuration.
        SELECTOR.store(SYSCALL_DISPATCH_FILTER_BLOCK, Ordering::SeqCst);
        let (ret, _) = raw_getppid();
        let ok = HITS.load(Ordering::SeqCst) == 0 && ret != libc::SYS_getppid;
        unsafe { libc::_exit(if ok { 0 } else { 1 }) };
    }
    let status = wait_child(pid);
    sud_prctl(PR_SYS_DISPATCH_OFF, 0, 0, 0).unwrap();
    assert!(libc::WIFEXITED(status), "status {status:#x}");
    assert_eq!(libc::WEXITSTATUS(status), 0);
}
register_test!(test_sud_cleared_on_fork);

const PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG: libc::c_long = 0x4210;
const PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG: libc::c_long = 0x4211;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PtraceSudConfig {
    mode: u64,
    selector: u64,
    offset: u64,
    len: u64,
}

fn ptrace_raw(
    req: libc::c_long,
    pid: libc::pid_t,
    addr: usize,
    data: usize,
) -> Result<libc::c_long, i32> {
    let ret = unsafe { libc::syscall(libc::SYS_ptrace, req, pid, addr, data) };
    if ret == 0 {
        Ok(ret)
    } else {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    }
}

fn test_ptrace_sud_config_round_trip() {
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        if ptrace_raw(libc::PTRACE_TRACEME as libc::c_long, 0, 0, 0).is_err() {
            unsafe { libc::_exit(2) };
        }
        unsafe { libc::raise(libc::SIGSTOP) };
        unsafe { libc::_exit(0) };
    }

    let status = wait_child(pid);
    assert!(libc::WIFSTOPPED(status), "status {status:#x}");

    let sz = core::mem::size_of::<PtraceSudConfig>();
    assert_eq!(sz, 32);

    // Initially disarmed.
    let mut got = PtraceSudConfig {
        mode: 9,
        selector: 9,
        offset: 9,
        len: 9,
    };
    assert_eq!(
        ptrace_raw(
            PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG,
            pid,
            sz,
            (&mut got as *mut PtraceSudConfig) as usize
        ),
        Ok(0)
    );
    assert_eq!(got, PtraceSudConfig::default());

    // Wrong size, bad mode, non-zero OFF, and kernel-space selector rejected.
    let bad_mode = PtraceSudConfig {
        mode: 3,
        selector: 0,
        offset: 0,
        len: 0,
    };
    assert_eq!(
        ptrace_raw(
            PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG,
            pid,
            sz - 1,
            (&mut got as *mut PtraceSudConfig) as usize
        ),
        Err(libc::EINVAL)
    );
    assert_eq!(
        ptrace_raw(
            PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG,
            pid,
            sz,
            (&bad_mode as *const PtraceSudConfig) as usize
        ),
        Err(libc::EINVAL)
    );
    let bad_off = PtraceSudConfig {
        mode: PR_SYS_DISPATCH_OFF,
        selector: selector_addr(),
        offset: 0,
        len: 0,
    };
    assert_eq!(
        ptrace_raw(
            PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG,
            pid,
            sz,
            (&bad_off as *const PtraceSudConfig) as usize
        ),
        Err(libc::EINVAL)
    );
    let bad_sel = PtraceSudConfig {
        mode: PR_SYS_DISPATCH_EXCLUSIVE_ON,
        selector: 0x8000_0000_0000_0000,
        offset: 0,
        len: 0,
    };
    assert_eq!(
        ptrace_raw(
            PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG,
            pid,
            sz,
            (&bad_sel as *const PtraceSudConfig) as usize
        ),
        Err(libc::EFAULT)
    );

    // Round-trip EXCLUSIVE and INCLUSIVE configurations verbatim.
    for want in [
        PtraceSudConfig {
            mode: PR_SYS_DISPATCH_EXCLUSIVE_ON,
            selector: selector_addr(),
            offset: 0x4000,
            len: 0x100,
        },
        PtraceSudConfig {
            mode: PR_SYS_DISPATCH_INCLUSIVE_ON,
            selector: selector_addr(),
            offset: 0x4000,
            len: 0x100,
        },
        PtraceSudConfig::default(),
    ] {
        assert_eq!(
            ptrace_raw(
                PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG,
                pid,
                sz,
                (&want as *const PtraceSudConfig) as usize
            ),
            Ok(0)
        );
        got = PtraceSudConfig {
            mode: 9,
            selector: 9,
            offset: 9,
            len: 9,
        };
        assert_eq!(
            ptrace_raw(
                PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG,
                pid,
                sz,
                (&mut got as *mut PtraceSudConfig) as usize
            ),
            Ok(0)
        );
        assert_eq!(got, want);
    }

    assert_eq!(
        ptrace_raw(libc::PTRACE_CONT as libc::c_long, pid, 0, 0),
        Ok(0)
    );
    let done = wait_child(pid);
    assert!(libc::WIFEXITED(done), "status {done:#x}");
    assert_eq!(libc::WEXITSTATUS(done), 0);
}
register_test!(test_ptrace_sud_config_round_trip);
