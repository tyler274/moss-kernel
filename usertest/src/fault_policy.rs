use crate::register_test;
use core::sync::atomic::{AtomicU32, Ordering};
use std::fs;

const PR_MOSS_SET_FAULT_POLICY: u64 = 0x4d4f_5353;
const PR_MOSS_GET_FAULT_POLICY: u64 = 0x4d4f_5354;

const FAULT_POLICY_FAIL_CLOSED: u64 = 0;
const FAULT_POLICY_SAFE_RESUME_CHECKPOINT: u64 = 3;
const FAULT_POLICY_RESTART_PARTITION: u64 = 4;

/// Issues `SYS_prctl` directly via `syscall` at the caller's instruction
/// boundary so rollback resumes right after `syscall` without clobbering
/// a shared wrapper's `[rsp]` return slot.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn raw_prctl(op: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") libc::SYS_prctl as u64 => ret,
            in("rdi") op,
            in("rsi") arg1,
            in("rdx") arg2,
            in("r10") arg3,
            in("r8") arg4,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn raw_prctl(op: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "svc #0",
            inlateout("x0") op as i64 => ret,
            in("x1") arg1,
            in("x2") arg2,
            in("x3") arg3,
            in("x4") arg4,
            in("x8") libc::SYS_prctl as u64,
            options(nostack),
        );
    }
    ret
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[inline(always)]
unsafe fn raw_prctl(op: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64) -> i64 {
    unsafe { libc::syscall(libc::SYS_prctl, op, arg1, arg2, arg3, arg4) as i64 }
}

static RECOVERY_LANDING_COUNT: AtomicU32 = AtomicU32::new(0);

extern "C" fn explicit_recovery_landing() -> ! {
    RECOVERY_LANDING_COUNT.fetch_add(1, Ordering::SeqCst);
    unsafe { libc::_exit(77) };
}

fn test_fault_policy_checkpoint_and_restart() {
    let shared_ptr = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(shared_ptr, libc::MAP_FAILED);
    let attempts = unsafe { &*(shared_ptr.cast::<AtomicU32>()) };
    attempts.store(0, Ordering::SeqCst);

    // 1. SafeResumeCheckpoint: 2 intra-budget rollbacks, 3rd escalates fail-closed.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        let rc = unsafe {
            raw_prctl(
                PR_MOSS_SET_FAULT_POLICY,
                FAULT_POLICY_SAFE_RESUME_CHECKPOINT,
                0,
                0,
                2,
            )
        };
        if rc < 0 {
            unsafe { libc::_exit(91) };
        }
        let got = unsafe { raw_prctl(PR_MOSS_GET_FAULT_POLICY, 0, 0, 0, 0) };
        if got != 3 {
            unsafe { libc::_exit(92) };
        }
        let n = attempts.fetch_add(1, Ordering::SeqCst);
        if (rc == 0 && n == 0) || (rc == 1 && n <= 2) {
            unsafe {
                let _ = core::ptr::read_volatile(core::ptr::null::<u64>());
                libc::_exit(93);
            }
        }
        unsafe { libc::_exit(94) };
    }
    let mut status = 0;
    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(waited, pid);
    assert!(
        libc::WIFSIGNALED(status),
        "expected fail-closed signal escalation, got status={status:#x}"
    );
    assert_eq!(libc::WTERMSIG(status), libc::SIGSEGV);
    assert_eq!(attempts.load(Ordering::SeqCst), 3);

    // 2. SafeResumeCheckpoint with explicit (rip, rsp) landing pad.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        let mut landing_stack = [0u64; 1024];
        let stack_top = (landing_stack.as_mut_ptr() as u64 + 8192) & !0xFu64;
        let rc = unsafe {
            raw_prctl(
                PR_MOSS_SET_FAULT_POLICY,
                FAULT_POLICY_SAFE_RESUME_CHECKPOINT,
                explicit_recovery_landing as *const () as usize as u64,
                stack_top,
                1,
            )
        };
        if rc != 0 {
            unsafe { libc::_exit(95) };
        }
        unsafe {
            let _ = core::ptr::read_volatile(core::ptr::null::<u64>());
            libc::_exit(96);
        }
    }
    let mut status = 0;
    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(waited, pid);
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 77);

    // 3. RestartPartition warm (return 2) and cold (return 3).
    for (cold_flag, expected_ret, exit_ok) in [(0u64, 2i64, 20i32), (1u64, 3i64, 30i32)] {
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let rc = unsafe {
                raw_prctl(
                    PR_MOSS_SET_FAULT_POLICY,
                    FAULT_POLICY_RESTART_PARTITION,
                    cold_flag,
                    0,
                    2,
                )
            };
            if rc == 0 {
                unsafe {
                    let _ = core::ptr::read_volatile(core::ptr::null::<u64>());
                    libc::_exit(97);
                }
            }
            if rc == expected_ret {
                unsafe { libc::_exit(exit_ok) };
            }
            unsafe { libc::_exit(98) };
        }
        let mut status = 0;
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(waited, pid);
        assert!(
            libc::WIFEXITED(status),
            "expected clean restart exit, got status={status:#x}"
        );
        assert_eq!(libc::WEXITSTATUS(status), exit_ok);
    }

    // 4. Explicit FailClosed kills immediately.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        let rc = unsafe { raw_prctl(PR_MOSS_SET_FAULT_POLICY, FAULT_POLICY_FAIL_CLOSED, 0, 0, 0) };
        if rc != 0 {
            unsafe { libc::_exit(99) };
        }
        unsafe {
            let _ = core::ptr::read_volatile(core::ptr::null::<u64>());
            libc::_exit(100);
        }
    }
    let mut status = 0;
    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(waited, pid);
    assert!(libc::WIFSIGNALED(status));
    assert_eq!(libc::WTERMSIG(status), libc::SIGSEGV);

    unsafe {
        libc::munmap(shared_ptr, 4096);
    }
}

register_test!(test_fault_policy_checkpoint_and_restart);

fn test_kdebug_partition_telemetry() {
    let kdebug = fs::read_to_string("/proc/kdebug").expect("read /proc/kdebug");
    let policy = kdebug
        .lines()
        .find(|line| line.starts_with("slab_quarantine: "))
        .expect("quarantine policy");
    let value = |key| {
        policy
            .split_whitespace()
            .find_map(|field| field.strip_prefix(key))
            .unwrap()
    };
    let cap = value("per_cpu_cap_bytes=").parse::<usize>().unwrap();
    assert_eq!(value("enabled=").parse::<bool>().unwrap(), cap != 0);
    assert!(value("zero_on_free=").parse::<bool>().is_ok());
    assert!(
        kdebug.contains("partitions: count="),
        "missing partition health section in /proc/kdebug:\n{kdebug}"
    );
    assert!(
        kdebug.contains("part[0] name=kernel-root"),
        "missing root partition entry in /proc/kdebug:\n{kdebug}"
    );
    #[cfg(target_arch = "x86_64")]
    assert!(
        kdebug.contains("qos: vendor=") && kdebug.contains("pqe="),
        "missing x86_64 CPU QoS line in /proc/kdebug:\n{kdebug}"
    );
}

register_test!(test_kdebug_partition_telemetry);
