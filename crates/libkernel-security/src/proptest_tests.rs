//! Property-based tests for `libkernel-security` (`M7.8e`).

use crate::bpf_cap::{
    BPF_SIG_DIGEST_LEN, BPF_SIG_HEADER_LEN, BPF_SIG_KNOWN_FLAGS, BPF_SIG_MAGIC, BPF_SIG_VERSION_V1,
    BpfAuthDecision, BpfAuthRequest, BpfCapRights, BpfKeyOrigin, BpfSigAlg, BpfSigEnforcement,
    BpfSigEnvelope, BpfSigError, BpfSigStatus, BpfTokenPolicy, authorize_bpf, effective_rights,
};
use crate::capsicum::CapMode;
use crate::mitigations::{KptrRestrict, scrub_kptr};
use crate::ptrace::{CredSnapshot, DumpableState, PtraceMode, can_ptrace_or_vm_access};
use crate::seccomp::{
    AUDIT_ARCH_AARCH64, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT, action_rank, stack_results,
    validate_abi_syscall,
};
use crate::toctou::CopyOnceSlice;
use crate::uaccess::{
    CANONICAL_USER_END, MAX_IOV_COUNT, MAX_IOV_TOTAL_BYTES, USER_VA_MAX, UserIovec,
    validate_user_iovecs, validate_user_slice,
};
use proptest::prelude::*;

fn addr_strategy() -> impl Strategy<Value = u64> {
    prop_oneof![
        Just(0u64),
        0x1000u64..0x1000_0000,
        (USER_VA_MAX - 64)..=(CANONICAL_USER_END + 64),
        0xFFFF_8000_0000_0000u64..=u64::MAX,
        any::<u64>(),
    ]
}

fn dumpable_strategy() -> impl Strategy<Value = DumpableState> {
    prop_oneof![
        Just(DumpableState::NotDumpable),
        Just(DumpableState::User),
        Just(DumpableState::Suidsafe),
    ]
}

proptest! {
    #[test]
    fn user_slice_validation_matches_canonical_spec(addr in addr_strategy(), len in any::<usize>()) {
        let got = validate_user_slice(addr, len);
        let expect_ok = addr > 0
            && addr < USER_VA_MAX
            && matches!(addr.checked_add(len as u64), Some(end) if end <= USER_VA_MAX);
        prop_assert_eq!(got.is_ok(), expect_ok);
        if let Ok(s) = got {
            prop_assert!(s.end() < CANONICAL_USER_END);
        }
    }

    #[test]
    fn user_iovecs_enforces_count_and_total_byte_caps(
        items in proptest::collection::vec((addr_strategy(), 0usize..(1 << 24)), 0..16),
    ) {
        let iovs: Vec<UserIovec> = items
            .iter()
            .map(|&(base, len)| UserIovec { base, len })
            .collect();
        let got = validate_user_iovecs(&iovs);
        let mut expected_total = 0usize;
        let mut expect_ok = iovs.len() <= MAX_IOV_COUNT;
        for &iov in &iovs {
            if (iov.len > 0 || iov.base != 0) && validate_user_slice(iov.base, iov.len).is_err() {
                expect_ok = false;
                break;
            }
            match expected_total.checked_add(iov.len) {
                Some(t) if t <= MAX_IOV_TOTAL_BYTES => expected_total = t,
                _ => {
                    expect_ok = false;
                    break;
                }
            }
        }
        prop_assert_eq!(got.is_ok(), expect_ok);
        if let Ok(t) = got {
            prop_assert_eq!(t, expected_total);
        }
    }

    #[test]
    fn ptrace_enforces_dumpable_partition_and_creds(
        uid0 in 0u32..4,
        uid1 in 0u32..4,
        gid0 in 0u32..4,
        gid1 in 0u32..4,
        part0 in 0u32..3,
        part1 in 0u32..3,
        cap in any::<bool>(),
        dumpable in dumpable_strategy(),
    ) {
        let mut caller = CredSnapshot::unprivileged(uid0, gid0, part0);
        caller.cap_sys_ptrace = cap;
        let target = CredSnapshot::unprivileged(uid1, gid1, part1);
        let got = can_ptrace_or_vm_access(&caller, &target, dumpable, PtraceMode::Attach);
        let expect_ok = cap || (part0 == part1 && dumpable == DumpableState::User && uid0 == uid1 && gid0 == gid1);
        prop_assert_eq!(got.is_ok(), expect_ok);
    }

    #[test]
    fn scrub_kptr_never_leaks_when_restricted(
        addr in any::<u64>(),
        level in prop_oneof![Just(KptrRestrict::Off), Just(KptrRestrict::CapSyslogOnly), Just(KptrRestrict::ZeroAlways)],
        has_cap in any::<bool>(),
    ) {
        let got = scrub_kptr(addr, level, has_cap);
        match level {
            KptrRestrict::Off => prop_assert_eq!(got, addr),
            KptrRestrict::CapSyslogOnly => prop_assert_eq!(got, if has_cap { addr } else { 0 }),
            KptrRestrict::ZeroAlways => prop_assert_eq!(got, 0),
        }
    }

    #[test]
    fn abi_syscall_rejects_mismatch_x32_and_upper_bits(
        expected in prop_oneof![Just(AUDIT_ARCH_X86_64), Just(AUDIT_ARCH_AARCH64)],
        raw_arch in any::<u32>(),
        raw_nr in any::<u64>(),
    ) {
        let got = validate_abi_syscall(expected, raw_arch, raw_nr);
        let expect_ok = raw_arch == expected
            && (raw_nr >> 32) == 0
            && (raw_nr & (X32_SYSCALL_BIT as u64)) == 0;
        prop_assert_eq!(got.is_ok(), expect_ok);
    }

    #[test]
    fn stack_results_is_monotone(a in any::<u32>(), b in any::<u32>(), c in any::<u32>()) {
        let ab = stack_results(a, b);
        prop_assert!(action_rank(ab) <= action_rank(a));
        prop_assert!(action_rank(ab) <= action_rank(b));
        let abc = stack_results(ab, c);
        prop_assert_eq!(action_rank(abc), action_rank(stack_results(a, stack_results(b, c))));
    }

    #[test]
    fn copy_once_slice_monotonic_cursor(
        buf in prop::collection::vec(any::<u8>(), 0..=64),
        take1 in 0usize..=70,
        take2 in 0usize..=70,
    ) {
        let total = buf.len();
        let mut slice = CopyOnceSlice::from_kernel_snapshot(&buf);
        let r1 = slice.take_bytes(take1);
        if take1 <= total {
            prop_assert_eq!(r1.unwrap().len(), take1);
            prop_assert_eq!(slice.remaining(), total - take1);
            let r2 = slice.take_bytes(take2);
            if take2 <= total - take1 {
                prop_assert_eq!(r2.unwrap().len(), take2);
                prop_assert_eq!(slice.remaining(), total - take1 - take2);
            } else {
                prop_assert!(r2.is_err());
            }
        } else {
            prop_assert!(r1.is_err());
            prop_assert_eq!(slice.remaining(), total);
        }
    }

    #[test]
    fn bpf_sig_envelope_parser_rejects_truncation_and_trailing_bytes(
        key_len in 1usize..=32,
        sig_len in 64usize..=72,
        flags in 0u32..=BPF_SIG_KNOWN_FLAGS,
        cut in 1usize..=20,
        extra in 1usize..=16,
    ) {
        let mut raw = Vec::with_capacity(BPF_SIG_HEADER_LEN + key_len + BPF_SIG_DIGEST_LEN + sig_len);
        raw.extend_from_slice(&BPF_SIG_MAGIC);
        raw.extend_from_slice(&BPF_SIG_VERSION_V1.to_le_bytes());
        raw.extend_from_slice(&(BpfSigAlg::EcdsaP256Sha256 as u16).to_le_bytes());
        raw.extend_from_slice(&flags.to_le_bytes());
        raw.extend_from_slice(&(key_len as u16).to_le_bytes());
        raw.extend_from_slice(&(BPF_SIG_DIGEST_LEN as u16).to_le_bytes());
        raw.extend_from_slice(&(sig_len as u16).to_le_bytes());
        raw.resize(raw.len() + key_len, 0xAB);
        raw.resize(raw.len() + BPF_SIG_DIGEST_LEN, 0xCD);
        raw.resize(raw.len() + sig_len, 0xEF);

        let parsed = BpfSigEnvelope::parse(&raw).unwrap();
        prop_assert_eq!(parsed.key_id.len(), key_len);
        prop_assert_eq!(parsed.signature.len(), sig_len);

        let truncated_len = raw.len().saturating_sub(cut);
        prop_assert_eq!(BpfSigEnvelope::parse(&raw[..truncated_len]), Err(BpfSigError::Truncated));

        let mut trailing = raw;
        trailing.resize(trailing.len() + extra, 0x01);
        prop_assert_eq!(BpfSigEnvelope::parse(&trailing), Err(BpfSigError::TrailingBytes));
    }

    #[test]
    fn bpf_sig_envelope_parser_never_panics_on_arbitrary_bytes(
        buf in prop::collection::vec(any::<u8>(), 0..=160),
    ) {
        let _ = BpfSigEnvelope::parse(&buf);
    }

    #[test]
    fn bpf_token_delegation_chain_never_amplifies(
        root_c in any::<u64>(),
        root_p in any::<u64>(),
        root_m in any::<u64>(),
        root_a in any::<u128>(),
        req1_c in any::<u64>(),
        req1_p in any::<u64>(),
        req1_m in any::<u64>(),
        req1_a in any::<u128>(),
        req2_c in any::<u64>(),
        req2_p in any::<u64>(),
        req2_m in any::<u64>(),
        req2_a in any::<u128>(),
    ) {
        let root = BpfTokenPolicy::new(root_c, root_p, root_m, root_a);
        let req1 = BpfTokenPolicy::new(req1_c, req1_p, req1_m, req1_a);
        let req2 = BpfTokenPolicy::new(req2_c, req2_p, req2_m, req2_a);
        let child = root.delegate_child(&req1);
        let grandchild = child.delegate_child(&req2);
        prop_assert!(child.is_subset_of(&root));
        prop_assert!(child.is_subset_of(&req1));
        prop_assert!(grandchild.is_subset_of(&child));
        prop_assert!(grandchild.is_subset_of(&root));
        prop_assert!(grandchild.is_subset_of(&req2));
    }

    #[test]
    fn bpf_cap_effective_rights_and_authorize_fail_closed(
        token_bits in any::<u64>(),
        fd_bits in any::<u64>(),
        ceiling_bits in any::<u64>(),
        req_bits in any::<u64>(),
        cmd in 0u32..80,
        cap_on in any::<bool>(),
        sig_valid in any::<bool>(),
    ) {
        let token_r = BpfCapRights::from_bits_truncate(token_bits);
        let fd_r = BpfCapRights::from_bits_truncate(fd_bits);
        let ceiling_r = BpfCapRights::from_bits_truncate(ceiling_bits);
        let req_r = BpfCapRights::from_bits_truncate(req_bits);

        let derived = token_r.derive(fd_r);
        prop_assert!(token_r.contains(derived));
        prop_assert!(fd_r.contains(derived));

        let eff = effective_rights(token_r, fd_r, ceiling_r);
        prop_assert!(token_r.contains(eff));
        prop_assert!(fd_r.contains(eff));
        prop_assert!(ceiling_r.contains(eff));
        prop_assert!(BpfCapRights::ALL.contains(eff));

        let token = BpfTokenPolicy::new(u64::MAX, u64::MAX, u64::MAX, u128::MAX);
        let sig_status = if sig_valid {
            BpfSigStatus::Valid {
                alg: BpfSigAlg::Ed25519,
                origin: BpfKeyOrigin::SproutSbctl,
                vtl1_attested: true,
            }
        } else {
            BpfSigStatus::InvalidSignature
        };
        let decision = authorize_bpf(&BpfAuthRequest {
            cmd,
            prog_type: None,
            map_type: None,
            attach_type: None,
            required_rights: req_r,
            sig_status,
            sig_enforcement: BpfSigEnforcement::Enforce,
            token: &token,
            token_rights: token_r,
            fd_caps: fd_r,
            cap_mode: if cap_on { CapMode::On } else { CapMode::Off },
            cap_mode_ceiling: ceiling_r,
        });
        let eff_mode = if cap_on { ceiling_r } else { BpfCapRights::ALL };
        let expected_eff = effective_rights(token_r, fd_r, eff_mode);
        let should_allow = sig_valid
            && cmd < 64
            && !(cap_on && ceiling_r == BpfCapRights::NONE)
            && expected_eff.contains(req_r);
        prop_assert_eq!(matches!(decision, BpfAuthDecision::Allow { .. }), should_allow);
    }
}
