//! Bounded Kani formal verification proofs for `libkernel-security` (`M7.8e`).

use crate::mitigations::{CpuMitigationCaps, KptrRestrict, MitigationPolicy, scrub_kptr};
use crate::ptrace::{CredSnapshot, DumpableState, PtraceMode, can_ptrace_or_vm_access};
use crate::seccomp::{
    AUDIT_ARCH_AARCH64, AUDIT_ARCH_X86_64, SeccompData, SockFilter, X32_SYSCALL_BIT, action_rank,
    run_program, stack_results, validate_abi_syscall, validate_program,
};
use crate::toctou::{CopyOnceSlice, SingleFetchGuard};
use crate::uaccess::{
    CANONICAL_USER_END, USER_VA_MAX, UserIovec, validate_user_iovecs, validate_user_slice,
};

#[kani::proof]
fn kani_validate_user_slice_never_reaches_kernel_or_wraps() {
    let addr: u64 = kani::any();
    let len: usize = kani::any();

    if let Ok(slice) = validate_user_slice(addr, len) {
        assert!(slice.start() > 0);
        assert!(slice.start() < USER_VA_MAX);
        assert!(slice.end() <= USER_VA_MAX);
        assert!(slice.end() < CANONICAL_USER_END);
        assert!(addr.checked_add(len as u64).is_some());
    } else {
        let valid = addr > 0
            && addr < USER_VA_MAX
            && matches!(addr.checked_add(len as u64), Some(end) if end <= USER_VA_MAX);
        assert!(!valid);
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn kani_validate_user_iovecs_bounded_and_canonical() {
    let b0: u64 = kani::any();
    let l0: usize = kani::any();
    let b1: u64 = kani::any();
    let l1: usize = kani::any();
    let iovs = [
        UserIovec { base: b0, len: l0 },
        UserIovec { base: b1, len: l1 },
    ];

    if let Ok(total) = validate_user_iovecs(&iovs) {
        assert_eq!(total, l0 + l1);
        if l0 > 0 {
            assert!(b0 > 0 && b0 + (l0 as u64) <= USER_VA_MAX);
        }
        if l1 > 0 {
            assert!(b1 > 0 && b1 + (l1 as u64) <= USER_VA_MAX);
        }
    }
}

#[kani::proof]
fn kani_ptrace_fail_closed_on_non_dumpable_and_cross_partition() {
    let caller = CredSnapshot {
        uid: kani::any(),
        euid: kani::any(),
        suid: kani::any(),
        gid: kani::any(),
        egid: kani::any(),
        sgid: kani::any(),
        cap_sys_ptrace: kani::any(),
        partition_id: kani::any(),
    };
    let target = CredSnapshot {
        uid: kani::any(),
        euid: kani::any(),
        suid: kani::any(),
        gid: kani::any(),
        egid: kani::any(),
        sgid: kani::any(),
        cap_sys_ptrace: kani::any(),
        partition_id: kani::any(),
    };
    let dump_raw: u32 = kani::any();
    let Some(dumpable) = DumpableState::from_raw(dump_raw) else {
        return;
    };

    let res = can_ptrace_or_vm_access(&caller, &target, dumpable, PtraceMode::Attach);
    if !caller.cap_sys_ptrace {
        if caller.partition_id != target.partition_id || dumpable != DumpableState::User {
            assert!(res.is_err());
        }
    } else {
        assert!(res.is_ok());
    }
}

#[kani::proof]
fn kani_scrub_kptr_zeroes_unprivileged_and_level2() {
    let addr: u64 = kani::any();
    let lvl_raw: u8 = kani::any();
    let has_cap: bool = kani::any();
    let Some(level) = KptrRestrict::from_u8(lvl_raw) else {
        return;
    };

    let out = scrub_kptr(addr, level, has_cap);
    match level {
        KptrRestrict::Off => assert_eq!(out, addr),
        KptrRestrict::CapSyslogOnly => {
            if !has_cap {
                assert_eq!(out, 0);
            } else {
                assert_eq!(out, addr);
            }
        }
        KptrRestrict::ZeroAlways => assert_eq!(out, 0),
    }
}

#[kani::proof]
fn kani_mitigation_policy_hardened_requires_smap_smep_nx() {
    let caps = CpuMitigationCaps {
        smap: kani::any(),
        smep: kani::any(),
        nx: kani::any(),
        umip: kani::any(),
        pku: kani::any(),
        ibrs: kani::any(),
        stibp: kani::any(),
        ssbd: kani::any(),
        md_clear: kani::any(),
    };
    let policy = MitigationPolicy::from_caps(caps);
    if policy.is_baseline_hardened() {
        assert!(caps.smap && caps.smep && caps.nx && caps.umip && caps.ibrs && caps.ssbd);
    }
}

#[kani::proof]
fn kani_validate_abi_syscall_rejects_x32_and_upper_bits() {
    let expected: u32 = kani::any();
    let raw_arch: u32 = kani::any();
    let raw_nr: u64 = kani::any();
    let res = validate_abi_syscall(expected, raw_arch, raw_nr);
    if (expected != AUDIT_ARCH_X86_64 && expected != AUDIT_ARCH_AARCH64)
        || raw_arch != expected
        || (raw_nr >> 32) != 0
        || (raw_nr & (X32_SYSCALL_BIT as u64)) != 0
    {
        assert!(res.is_err());
    } else {
        assert_eq!(res, Ok(raw_nr as u32));
    }
}

#[kani::proof]
fn kani_stack_results_monotone_and_associative() {
    let a: u32 = kani::any();
    let b: u32 = kani::any();
    let c: u32 = kani::any();
    let ab = stack_results(a, b);
    assert!(action_rank(ab) <= action_rank(a));
    assert!(action_rank(ab) <= action_rank(b));
    let abc_left = stack_results(ab, c);
    let abc_right = stack_results(a, stack_results(b, c));
    assert_eq!(action_rank(abc_left), action_rank(abc_right));
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_validate_program_enforces_acyclic_and_ret() {
    let prog = [
        SockFilter {
            code: kani::any(),
            jt: kani::any(),
            jf: kani::any(),
            k: kani::any(),
        },
        SockFilter {
            code: kani::any(),
            jt: kani::any(),
            jf: kani::any(),
            k: kani::any(),
        },
        SockFilter {
            code: kani::any(),
            jt: kani::any(),
            jf: kani::any(),
            k: kani::any(),
        },
        SockFilter {
            code: kani::any(),
            jt: kani::any(),
            jf: kani::any(),
            k: kani::any(),
        },
    ];
    if validate_program(&prog).is_ok() {
        // Every validated program must have at least one reachable BPF_RET.
        assert!(
            prog.iter()
                .any(|i| (i.code & 0x07) == crate::seccomp::BPF_RET)
        );
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_validate_program_and_run_bounded() {
    let insn0 = SockFilter {
        code: kani::any(),
        jt: kani::any(),
        jf: kani::any(),
        k: kani::any(),
    };
    let insn1 = SockFilter {
        code: crate::seccomp::BPF_RET | crate::seccomp::BPF_K,
        jt: 0,
        jf: 0,
        k: kani::any(),
    };
    let prog = [insn0, insn1];
    let data = SeccompData {
        nr: kani::any(),
        arch: kani::any(),
        instruction_pointer: kani::any(),
        args: [0; 6],
    };
    if validate_program(&prog).is_ok() {
        assert!(run_program(&prog, &data).is_ok());
    }
}

#[kani::proof]
fn kani_copy_once_slice_and_guard_no_overread() {
    let buf: [u8; 16] = kani::any();
    let len1: usize = kani::any();
    let len2: usize = kani::any();
    kani::assume(len1 <= 20 && len2 <= 20);
    let mut slice = CopyOnceSlice::from_kernel_snapshot(&buf);
    let r1 = slice.take_bytes(len1);
    if len1 <= 16 {
        assert_eq!(r1.unwrap().len(), len1);
        assert_eq!(slice.remaining(), 16 - len1);
        let r2 = slice.take_bytes(len2);
        if len2 <= 16 - len1 {
            assert_eq!(r2.unwrap().len(), len2);
            assert_eq!(slice.remaining(), 16 - len1 - len2);
        } else {
            assert!(r2.is_err());
        }
    } else {
        assert!(r1.is_err());
        assert_eq!(slice.remaining(), 16);
    }

    let val: u32 = kani::any();
    let guard = SingleFetchGuard::from_single_copy(val);
    let validated = guard.validate(|v| {
        if *v < 1024 {
            Ok(())
        } else {
            Err(crate::SecurityError::Einval)
        }
    });
    if val < 1024 {
        assert_eq!(validated.unwrap().consume(), val);
    } else {
        assert!(validated.is_err());
    }
}

fn any_rights() -> crate::capsicum::Rights {
    let bits: u64 = kani::any();
    kani::assume(bits & !crate::capsicum::Rights::ALL.bits() == 0);
    crate::capsicum::Rights::from_bits(bits).unwrap()
}

#[kani::proof]
fn kani_capsicum_rights_never_increase() {
    use crate::capsicum::{CapError, FdRights};

    let mut fd = FdRights::UNLIMITED;
    let first = any_rights();
    let _ = fd.limit(first);
    let before = fd;
    let res = fd.limit(any_rights());
    assert!(before.rights().contains(fd.rights()));
    if res.is_err() {
        assert_eq!(res, Err(CapError::NotCapable));
        assert_eq!(fd, before);
    }
    let needed = any_rights();
    if fd.check(needed).is_ok() {
        assert!(before.check(needed).is_ok());
        assert!(first.contains(needed));
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_capsicum_ioctl_list_never_grows() {
    use crate::capsicum::{CapError, FdRights, IoctlList};

    let a: [u32; 2] = kani::any();
    let b: [u32; 2] = kani::any();
    let mut fd = FdRights::UNLIMITED;
    fd.limit_ioctls(IoctlList::new(&a).unwrap()).unwrap();
    let res = fd.limit_ioctls(IoctlList::new(&b).unwrap());
    let cmd: u32 = kani::any();
    if fd.check_ioctl(cmd as usize).is_ok() {
        assert!(a.contains(&cmd));
        if res.is_ok() {
            assert!(b.contains(&cmd));
        }
    }
    if res.is_err() {
        assert_eq!(res, Err(CapError::NotCapable));
        // The failed limit left the first list in place.
        assert!(fd.check_ioctl(a[0] as usize).is_ok());
        assert!(fd.check_ioctl(a[1] as usize).is_ok());
    }
}

#[kani::proof]
fn kani_capsicum_mode_is_one_way() {
    use crate::capsicum::{CapError, CapMode};

    let mut mode = CapMode::default();
    let enter_first: bool = kani::any();
    if enter_first {
        mode.enter();
    }
    let entered_again: bool = kani::any();
    if entered_again {
        mode.enter();
    }
    if enter_first || entered_again {
        assert_eq!(mode.check_global(), Err(CapError::CapMode));
    } else {
        assert!(mode.check_global().is_ok());
    }
}
