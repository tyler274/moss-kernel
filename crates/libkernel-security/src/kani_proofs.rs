//! Bounded Kani formal verification proofs for `libkernel-security` (`M7.8e`).

use crate::bpf_cap::{
    BpfAuthRequest, BpfCapRights, BpfKeyOrigin, BpfSigAlg, BpfSigEnforcement, BpfSigError,
    BpfSigStatus, BpfTokenPolicy, authorize_bpf, effective_rights,
};
use crate::capsicum::CapMode;
use crate::mitigations::{CpuMitigationCaps, KptrRestrict, MitigationPolicy, scrub_kptr};
use crate::pinsyscalls::{
    MAP_STACK, MapStackPolicy, PAGE_SIZE, PinDecision, PinError, PinSyscallsTable, RipRange,
    SIGABRT, SIGSEGV, StackDecision, StackKind, StackVma,
};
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

#[kani::proof]
fn kani_bpf_token_delegation_never_amplifies() {
    let root = BpfTokenPolicy::new(kani::any(), kani::any(), kani::any(), kani::any());
    let req1 = BpfTokenPolicy::new(kani::any(), kani::any(), kani::any(), kani::any());
    let req2 = BpfTokenPolicy::new(kani::any(), kani::any(), kani::any(), kani::any());

    let child = root.delegate_child(&req1);
    let grandchild = child.delegate_child(&req2);

    assert!(child.is_subset_of(&root));
    assert!(child.is_subset_of(&req1));
    assert!(grandchild.is_subset_of(&child));
    assert!(grandchild.is_subset_of(&root));
    assert!(grandchild.is_subset_of(&req1));
    assert!(grandchild.is_subset_of(&req2));

    let cmd: u32 = kani::any();
    let prog: u32 = kani::any();
    let map: u32 = kani::any();
    let attach: u32 = kani::any();
    if cmd >= 64 {
        assert!(!grandchild.permits_cmd(cmd));
    }
    if prog >= 64 {
        assert!(!grandchild.permits_prog(prog));
    }
    if map >= 64 {
        assert!(!grandchild.permits_map(map));
    }
    if attach >= 128 {
        assert!(!grandchild.permits_attach(attach));
    }
}

#[kani::proof]
fn kani_bpf_cap_derive_and_effective_rights_never_amplify() {
    let token_r = BpfCapRights::from_bits_truncate(kani::any());
    let fd_r = BpfCapRights::from_bits_truncate(kani::any());
    let ceiling_r = BpfCapRights::from_bits_truncate(kani::any());
    let req_r = BpfCapRights::from_bits_truncate(kani::any());

    let derived = fd_r.derive(req_r);
    assert!(fd_r.contains(derived));
    assert!(req_r.contains(derived));
    assert!(BpfCapRights::ALL.contains(derived));

    let eff = effective_rights(token_r, derived, ceiling_r);
    assert!(token_r.contains(eff));
    assert!(fd_r.contains(eff));
    assert!(req_r.contains(eff));
    assert!(ceiling_r.contains(eff));
    assert!(BpfCapRights::ALL.contains(eff));
}

#[kani::proof]
fn kani_bpf_sig_enforce_rejects_unsigned_and_tampered() {
    let kind: u8 = kani::any();
    let status = match kind % 9 {
        0 => BpfSigStatus::Valid {
            alg: BpfSigAlg::Ed25519,
            origin: BpfKeyOrigin::SproutSbctl,
            vtl1_attested: kani::any(),
        },
        1 => BpfSigStatus::Unsigned,
        2 => BpfSigStatus::MalformedEnvelope(BpfSigError::Truncated),
        3 => BpfSigStatus::UnknownKey,
        4 => BpfSigStatus::RevokedKey,
        5 => BpfSigStatus::AlgorithmMismatch,
        6 => BpfSigStatus::MissingVtl1Attestation,
        7 => BpfSigStatus::NoVerifierConfigured,
        _ => BpfSigStatus::InvalidSignature,
    };

    let decision = BpfSigEnforcement::Enforce.evaluate(status);
    let is_valid = matches!(status, BpfSigStatus::Valid { .. });
    assert_eq!(decision.allowed, is_valid);
    if !is_valid {
        assert!(decision.error.is_some());
        assert!(decision.audit_event.is_some());
    } else {
        assert!(decision.error.is_none());
        assert!(decision.audit_event.is_none());
    }

    let token = BpfTokenPolicy::ALL;
    let auth = authorize_bpf(&BpfAuthRequest {
        cmd: 1,
        prog_type: None,
        map_type: None,
        attach_type: None,
        required_rights: BpfCapRights::CAP_BPF_LOAD,
        sig_status: status,
        sig_enforcement: BpfSigEnforcement::Enforce,
        token: &token,
        token_rights: BpfCapRights::ALL,
        fd_caps: BpfCapRights::ALL,
        cap_mode: CapMode::Off,
        cap_mode_ceiling: BpfCapRights::ALL,
    });
    if !is_valid {
        assert!(!auth.is_allowed());
    }
}

#[kani::proof]
fn kani_io_uring_cbpf_unknown_and_disallowed_fail_closed() {
    use crate::io_uring_cbpf::{IORING_OP_LAST, IoUringOp, IoUringOpcodePolicy};
    use crate::seccomp::SeccompAction;

    let allowed_a: u64 = kani::any();
    let logged_a: u64 = kani::any();
    let denied_a: u64 = kani::any();
    let deny_action_a = SeccompAction::from_raw(kani::any());
    let unknown_action_a = SeccompAction::from_raw(kani::any());

    let policy_a = IoUringOpcodePolicy::from_masks(
        allowed_a,
        logged_a,
        denied_a,
        deny_action_a,
        unknown_action_a,
    );
    let policy_b = IoUringOpcodePolicy::from_masks(
        kani::any(),
        kani::any(),
        kani::any(),
        SeccompAction::from_raw(kani::any()),
        SeccompAction::from_raw(kani::any()),
    );
    let opcode: u8 = kani::any();
    let verdict = policy_a.evaluate(opcode);

    if opcode >= IORING_OP_LAST || IoUringOp::from_u8(opcode).is_none() {
        assert!(!verdict.is_allow());
    } else {
        let bit = 1u64 << opcode;
        if (denied_a & bit) != 0 || (allowed_a & bit) == 0 {
            assert!(!verdict.is_allow());
        }
    }

    let stacked = policy_a.stack(&policy_b);
    assert!(stacked.evaluate(opcode).rank() <= verdict.rank());
    assert!(stacked.evaluate(opcode).rank() <= policy_b.evaluate(opcode).rank());
}

#[kani::proof]
#[kani::unwind(17)]
fn kani_binfmt_recursion_never_exceeds_max_depth() {
    use crate::io_uring_cbpf::{
        BinfmtError, BinfmtPolicy, BinfmtRule, BinfmtTarget, MAX_BINFMT_DEPTH,
    };

    let allowed_mask: u8 = kani::any();
    let requested_depth: usize = kani::any();
    let mut policy = BinfmtPolicy::new(allowed_mask, requested_depth);
    assert!(policy.max_depth() <= MAX_BINFMT_DEPTH);

    let target = match kani::any::<u8>() % 5 {
        0 => BinfmtTarget::NixOsRelocatableLoader,
        1 => BinfmtTarget::WineProton,
        2 => BinfmtTarget::Fex,
        3 => BinfmtTarget::Rosetta,
        _ => BinfmtTarget::Custom(kani::any()),
    };
    let magic: [u8; 2] = kani::any();
    let rule = BinfmtRule::new_magic(1, 0, &magic, None, target).unwrap();
    let _ = policy.register(rule);

    let header: [u8; 4] = kani::any();
    let current_depth: usize = kani::any();
    let res = policy.match_binary(b"bin", &header, current_depth);

    if current_depth >= MAX_BINFMT_DEPTH || current_depth >= policy.max_depth() {
        assert_eq!(res, Err(BinfmtError::DepthExceeded));
    } else if let Ok(Some(dispatch)) = res {
        assert!(dispatch.next_depth <= MAX_BINFMT_DEPTH);
        assert!(dispatch.next_depth <= policy.max_depth());
        assert_eq!(dispatch.target, target);
        assert_ne!(allowed_mask & target.policy_bit(), 0);
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_pinsyscalls_seal_is_monotonic_and_immutable() {
    let mut table = PinSyscallsTable::<2>::empty();
    let nr0: u32 = kani::any();
    let start0: u64 = kani::any();
    let len0: u64 = kani::any();
    let enable_first: bool = kani::any();

    let added_range = RipRange::new(start0, len0);
    if let Ok(r) = added_range {
        let _ = table.add_rip_range(nr0, r);
    }
    if enable_first {
        let _ = table.enable();
    }

    table.seal();
    assert!(table.is_sealed());
    table.seal();
    assert!(table.is_sealed());

    let snapshot = table.clone();
    let q_nr: u32 = kani::any();
    let q_rip: u64 = kani::any();
    let q_len: u64 = kani::any();

    assert_eq!(table.add_pin(q_nr, q_rip), Err(PinError::Sealed));
    assert_eq!(table.add_range(q_nr, q_rip, q_len), Err(PinError::Sealed));
    if let Ok(r) = RipRange::new(q_rip, q_len) {
        assert_eq!(table.add_rip_range(q_nr, r), Err(PinError::Sealed));
        assert_eq!(table.remove_pin(q_nr, r), Err(PinError::Sealed));
    }
    assert_eq!(table.remove_syscall(q_nr), Err(PinError::Sealed));
    assert_eq!(table.clear(), Err(PinError::Sealed));
    assert_eq!(table.enable(), Err(PinError::Sealed));
    assert_eq!(table.disable(), Err(PinError::Sealed));
    assert_eq!(table, snapshot);
    assert!(table.is_sealed());
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_pinsyscalls_allow_implies_exact_pinned_match_when_enabled() {
    let mut table = PinSyscallsTable::<2>::empty();
    let nr0: u32 = kani::any();
    let s0: u64 = kani::any();
    let l0: u64 = kani::any();
    let r0 = RipRange::new(s0, l0).ok();
    if let Some(r) = r0 {
        let _ = table.add_rip_range(nr0, r);
    }
    let nr1: u32 = kani::any();
    let s1: u64 = kani::any();
    let l1: u64 = kani::any();
    let r1 = RipRange::new(s1, l1).ok();
    if let Some(r) = r1 {
        let _ = table.add_rip_range(nr1, r);
    }
    let _ = table.enable();
    table.seal();

    let query_nr: u32 = kani::any();
    let query_rip: u64 = kani::any();
    let decision = table.check_syscall(query_nr, query_rip);

    let m0 = matches!(r0, Some(r) if nr0 == query_nr && r.contains(query_rip));
    let m1 = matches!(r1, Some(r) if nr1 == query_nr && r.contains(query_rip));
    let canonical = crate::uaccess::is_canonical_user_va(query_rip);
    let expected_allow = canonical && (m0 || m1);

    if expected_allow {
        assert_eq!(decision, PinDecision::Allow);
        assert_eq!(decision.signal(), None);
    } else {
        assert_eq!(decision, PinDecision::DenySigAbrt);
        assert_eq!(decision.signal(), Some(SIGABRT));
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_map_stack_guard_page_excluded_and_non_overlapping() {
    let base: u64 = kani::any();
    let len: u64 = kani::any();
    let guard_pages: u64 = kani::any();
    let flags: u64 = kani::any();
    let probe_rsp: u64 = kani::any();

    if let Ok(vma) = StackVma::new_with_flags(base, len, guard_pages, StackKind::ThreadStack, flags)
    {
        assert_ne!(flags & MAP_STACK, 0);
        assert!(vma.is_map_stack());
        assert!(vma.base() > 0);
        assert!(vma.end() <= USER_VA_MAX);
        assert!(vma.base() % PAGE_SIZE == 0);
        assert!(vma.end() % PAGE_SIZE == 0);
        assert!(vma.usable_start() >= vma.base());
        assert!(vma.usable_start() < vma.end());
        assert_eq!(
            guard_pages.checked_mul(PAGE_SIZE),
            Some(vma.usable_start() - vma.base())
        );

        // Guard region is strictly excluded from usable stack checks.
        if probe_rsp >= vma.base() && probe_rsp < vma.usable_start() {
            assert!(!vma.contains_usable_rsp(probe_rsp));
        }

        // Overlap check rejects any second VMA colliding even on guard pages.
        let mut policy = MapStackPolicy::<2>::empty();
        assert!(policy.register_vma(vma).is_ok());
        policy.enable_enforcement();
        assert!(policy.is_enforced());

        if probe_rsp >= vma.base() && probe_rsp < vma.usable_start() {
            assert_eq!(
                policy.check_syscall_rsp(probe_rsp),
                StackDecision::DenySigSegv
            );
            assert_eq!(policy.check_syscall_rsp(probe_rsp).signal(), Some(SIGSEGV));
        }

        if let Ok(other) = StackVma::new(
            kani::any(),
            kani::any(),
            kani::any(),
            StackKind::ThreadStack,
        ) {
            let res = policy.register_vma(other);
            if res.is_ok() {
                assert!(!vma.overlaps(other));
            } else {
                assert!(vma.overlaps(other));
            }
        }
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_map_stack_signal_frame_overflow_free_containment() {
    let mut policy = MapStackPolicy::<1>::empty();
    let thread = StackVma::new(
        kani::any(),
        kani::any(),
        kani::any(),
        StackKind::ThreadStack,
    )
    .ok();
    if let Some(v) = thread {
        let _ = policy.register_vma(v);
    }
    let alt = StackVma::new(
        kani::any(),
        kani::any(),
        kani::any(),
        StackKind::SigAltStack,
    )
    .ok();
    let installed_alt = if let Some(a) = alt
        && policy.set_sigaltstack(a).is_ok()
    {
        Some(a)
    } else {
        None
    };

    policy.enable_enforcement();
    assert!(policy.is_enforced());

    let rsp: u64 = kani::any();
    let frame_size: u64 = kani::any();
    let down = policy.check_signal_frame(rsp, frame_size);
    if down == StackDecision::Allow {
        assert!(frame_size > 0);
        assert!(rsp <= USER_VA_MAX);
        let start = rsp.checked_sub(frame_size);
        assert!(start.is_some());
        if let Some(s) = start {
            assert!(crate::uaccess::is_canonical_user_va(s));
            let in_thread = matches!(thread, Some(v) if v.contains_usable_span(s, rsp));
            let in_alt = matches!(installed_alt, Some(a) if a.contains_usable_span(s, rsp));
            assert!(in_thread || in_alt);
        }
    } else {
        assert_eq!(down.signal(), Some(SIGSEGV));
    }

    let span_start: u64 = kani::any();
    let span_len: u64 = kani::any();
    let up = policy.check_signal_frame_span(span_start, span_len);
    if up == StackDecision::Allow {
        assert!(span_len > 0);
        assert!(crate::uaccess::is_canonical_user_va(span_start));
        let end = span_start.checked_add(span_len);
        assert!(end.is_some());
        if let Some(e) = end {
            assert!(e <= USER_VA_MAX);
            let in_thread = matches!(thread, Some(v) if v.contains_usable_span(span_start, e));
            let in_alt = matches!(installed_alt, Some(a) if a.contains_usable_span(span_start, e));
            assert!(in_thread || in_alt);
        }
    } else {
        assert_eq!(up.signal(), Some(SIGSEGV));
    }
}

#[kani::proof]
fn kani_mitigation_mmap_and_mprotect_enforce_nx_stack_and_mseal() {
    use crate::SecurityError;
    use crate::mitigations::PROT_EXEC;

    let enable_nx: bool = kani::any();
    let mut policy = MitigationPolicy::default();
    policy.enable_nx = enable_nx;

    let flags: u64 = kani::any();
    let prot: u64 = kani::any();
    let is_sealed: bool = kani::any();
    let is_stack: bool = kani::any();

    let mmap_res = policy.check_mmap_prot(flags, prot);
    if enable_nx && (flags & MAP_STACK) != 0 && (prot & PROT_EXEC) != 0 {
        assert_eq!(mmap_res, Err(SecurityError::Eperm));
    } else {
        assert_eq!(mmap_res, Ok(()));
    }

    let mprotect_res = policy.check_mprotect(prot, is_sealed, is_stack);
    if is_sealed || (enable_nx && is_stack && (prot & PROT_EXEC) != 0) {
        assert_eq!(mprotect_res, Err(SecurityError::Eperm));
    } else {
        assert_eq!(mprotect_res, Ok(()));
    }
}

#[kani::proof]
fn kani_map_stack_mmap_fixed_validation_sound() {
    let base: u64 = kani::any();
    let len: u64 = kani::any();
    let flags: u64 = kani::any();

    let res = StackVma::new_with_flags(base, len, 0, StackKind::ThreadStack, flags);
    if let Ok(vma) = res {
        assert_ne!(flags & MAP_STACK, 0);
        assert!(len > 0);
        assert!(base % PAGE_SIZE == 0);
        assert!(len % PAGE_SIZE == 0);
        assert!(crate::uaccess::is_canonical_user_va(base));
        assert_eq!(base.checked_add(len), Some(vma.end()));
        assert!(vma.end() <= USER_VA_MAX);
        assert_eq!(vma.usable_start(), base);
        assert_eq!(vma.usable_end(), vma.end());
    } else {
        let valid = (flags & MAP_STACK) != 0
            && len > 0
            && base % PAGE_SIZE == 0
            && len % PAGE_SIZE == 0
            && crate::uaccess::is_canonical_user_va(base)
            && matches!(base.checked_add(len), Some(end) if end <= USER_VA_MAX);
        assert!(!valid);
    }
}

#[kani::proof]
#[kani::solver(cadical)]
fn kani_landlock_refer_eacces_precedes_exdev_and_no_escalation() {
    use crate::landlock::{
        FS_V2, MAKE_DIR, MAKE_REG, REFER, REMOVE_DIR, REMOVE_FILE, ReferError, ReferKind,
        check_refer_masks,
    };

    let handled: u64 = kani::any::<u64>() & FS_V2;
    let src_grant: u64 = kani::any::<u64>() & FS_V2;
    let dst_grant: u64 = kani::any::<u64>() & FS_V2;
    let is_rename: bool = kani::any();
    let file_is_dir: bool = kani::any();
    let same_parent: bool = kani::any();

    let kind = if is_rename {
        ReferKind::Rename
    } else {
        ReferKind::Link
    };
    let res = check_refer_masks(
        handled,
        src_grant,
        dst_grant,
        kind,
        file_is_dir,
        same_parent,
    );

    if handled == 0 {
        assert_eq!(res, Ok(()));
        return;
    }
    let make_right = if file_is_dir { MAKE_DIR } else { MAKE_REG };
    let remove_right = if file_is_dir { REMOVE_DIR } else { REMOVE_FILE };
    let missing_make = (make_right & handled) != 0 && (dst_grant & make_right) == 0;
    let missing_rm = is_rename && (remove_right & handled) != 0 && (src_grant & remove_right) == 0;
    if missing_make || missing_rm {
        assert_eq!(res, Err(ReferError::PermissionDenied));
    } else if same_parent {
        assert_eq!(res, Ok(()));
    } else if (src_grant & REFER) == 0 || (dst_grant & REFER) == 0 {
        assert_eq!(res, Err(ReferError::CrossDevice));
    } else if ((dst_grant & handled) & !(src_grant & handled)) != 0 {
        assert_eq!(res, Err(ReferError::CrossDevice));
    } else {
        assert_eq!(res, Ok(()));
    }
}

#[kani::proof]
#[kani::solver(cadical)]
#[kani::unwind(18)]
fn kani_landlock_v74_ns_and_cap_stacking_monotonic() {
    use crate::landlock::{
        CAP_LAST_CAP, CAP_VALID_MASK, CLONE_NS_ALL, CapabilityAttr, Domain, NamespaceAttr,
        PERMISSION_CAPABILITY_USE, PERMISSION_NAMESPACE_USE, PERMISSIONS_V74, Ruleset,
    };

    let ns_allow1: u64 = kani::any();
    let ns_allow2: u64 = kani::any();
    let cap_allow1: u64 = kani::any();
    let cap_allow2: u64 = kani::any();
    let query_ns: u64 = kani::any();
    let query_cap: u32 = kani::any();

    let mut l1 = Ruleset::<u8, 1>::create_v74(0, PERMISSIONS_V74, 0).unwrap();
    l1.add_namespace_rule(NamespaceAttr {
        permissions: PERMISSION_NAMESPACE_USE,
        allowed_namespace_types: ns_allow1,
        quiet_namespace_types: 0,
    })
    .unwrap();
    l1.add_capability_rule(CapabilityAttr {
        permissions: PERMISSION_CAPABILITY_USE,
        allowed_capabilities: cap_allow1,
        quiet_capabilities: 0,
    })
    .unwrap();

    let mut dom = Domain::UNRESTRICTED;
    dom.restrict_self(l1, true, 0).unwrap();
    let ns1 = dom.allows_namespace(query_ns);
    let cap1 = dom.allows_capability(query_cap);
    if query_cap > CAP_LAST_CAP {
        assert!(!cap1);
    }

    let mut l2 = Ruleset::<u8, 1>::create_v74(0, PERMISSIONS_V74, 0).unwrap();
    l2.add_namespace_rule(NamespaceAttr {
        permissions: PERMISSION_NAMESPACE_USE,
        allowed_namespace_types: ns_allow2,
        quiet_namespace_types: 0,
    })
    .unwrap();
    l2.add_capability_rule(CapabilityAttr {
        permissions: PERMISSION_CAPABILITY_USE,
        allowed_capabilities: cap_allow2,
        quiet_capabilities: 0,
    })
    .unwrap();
    dom.restrict_self(l2, true, 0).unwrap();

    let ns2 = dom.allows_namespace(query_ns);
    let cap2 = dom.allows_capability(query_cap);
    assert!(!ns2 || ns1);
    assert!(!cap2 || cap1);
    if (query_ns & CLONE_NS_ALL) == 0 {
        assert!(ns1 && ns2);
    }
    let _ = CAP_VALID_MASK;
}
