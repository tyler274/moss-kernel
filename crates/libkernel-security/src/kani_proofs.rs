//! Bounded Kani formal verification proofs for `libkernel-security` (`M7.8e`).

use crate::mitigations::{CpuMitigationCaps, KptrRestrict, MitigationPolicy, scrub_kptr};
use crate::ptrace::{CredSnapshot, DumpableState, PtraceMode, can_ptrace_or_vm_access};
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
