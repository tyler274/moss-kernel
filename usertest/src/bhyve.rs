use crate::register_test;

/// Runs `/bin/moss-bhyve` with `arg` and returns its exit status. Exits the
/// test child as skipped when the binary reports no usable `/dev/kvm`.
fn run_bhyve(arg: Option<&core::ffi::CStr>) -> i32 {
    let argv = [
        c"/bin/moss-bhyve".as_ptr(),
        arg.map_or(core::ptr::null(), |a| a.as_ptr()),
        core::ptr::null(),
    ];
    let envp = [core::ptr::null()];
    // SAFETY: argv and envp are null-terminated and outlive the exec; the
    // child only calls `execve` and `_exit`.
    unsafe {
        let pid = libc::fork();
        assert!(pid >= 0);
        if pid == 0 {
            libc::execve(argv[0], argv.as_ptr(), envp.as_ptr());
            libc::_exit(127);
        }
        let mut status = 0;
        assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
        assert!(libc::WIFEXITED(status), "moss-bhyve status {status:#x}");
        let code = libc::WEXITSTATUS(status);
        if code == crate::SKIP_EXIT {
            libc::_exit(crate::SKIP_EXIT);
        }
        code
    }
}

/// `moss-bhyve` creates a VM, enters capability mode and boots its guest
/// to the serial banner.
fn test_bhyve_boots_sandboxed_guest() {
    assert_eq!(run_bhyve(None), 0, "moss-bhyve failed to boot its guest");
}

/// After the guest runs, `moss-bhyve --probe` acts as a compromised VMM:
/// opening host files, creating sockets, reopening `/dev/kvm`, rewriting
/// vCPU registers, signalling `init` and exec must all fail.
fn test_bhyve_compromised_vmm_is_contained() {
    assert_eq!(run_bhyve(Some(c"--probe")), 0, "a sandbox escape succeeded");
}

register_test!(
    test_bhyve_boots_sandboxed_guest,
    skip_if_unavailable: "/dev/kvm has no usable AMD SVM backend; guest not run"
);
register_test!(
    test_bhyve_compromised_vmm_is_contained,
    skip_if_unavailable: "/dev/kvm has no usable AMD SVM backend; guest not run"
);
