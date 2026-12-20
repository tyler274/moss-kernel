//! Bounded Kani formal verification proofs for `libkernel-bpf-jit` (`M7.12b`).
//!
//! Zero `kani::assume` calls: all preconditions use explicit early returns.

use crate::backend::{
    blind_imm32_add, blind_imm32_xor, blind_imm64_xor, unblind_imm32_add, unblind_imm32_xor,
    unblind_imm64_xor, validate_branch_disp_i32, validate_reloc_target_pc,
};
use crate::policy::{BpfJitPolicy, JitConfig, WxSealState};

fn any_policy() -> BpfJitPolicy {
    match kani::any::<u8>() {
        0 => BpfJitPolicy::Strict,
        1 => BpfJitPolicy::Fast,
        2 => BpfJitPolicy::InterpreterOnly,
        _ => BpfJitPolicy::Off,
    }
}

fn any_seal_state() -> WxSealState {
    match kani::any::<u8>() {
        0 => WxSealState::Writable,
        1 => WxSealState::SealedRx,
        _ => WxSealState::Rejected,
    }
}

#[kani::proof]
fn kani_policy_fail_closed_gating() {
    let policy = any_policy();
    match policy {
        BpfJitPolicy::Off => {
            assert!(!policy.allows_jit());
            assert!(!policy.allows_interpreter());
            assert!(!policy.requires_hardening());
        }
        BpfJitPolicy::InterpreterOnly => {
            assert!(!policy.allows_jit());
            assert!(policy.allows_interpreter());
            assert!(!policy.requires_hardening());
        }
        BpfJitPolicy::Strict => {
            assert!(policy.allows_jit());
            assert!(!policy.allows_interpreter());
            assert!(policy.requires_hardening());
        }
        BpfJitPolicy::Fast => {
            assert!(policy.allows_jit());
            assert!(!policy.allows_interpreter());
            assert!(!policy.requires_hardening());
        }
    }
    // Mutually exclusive: no policy enables both JIT and interpreter simultaneously.
    assert!(!(policy.allows_jit() && policy.allows_interpreter()));

    // Default config is hardened Strict and requires VTL1 sign-off.
    let cfg = JitConfig::default();
    assert_eq!(cfg.policy, BpfJitPolicy::Strict);
    assert!(cfg.vtl1_signoff_required);
}

#[kani::proof]
fn kani_wx_seal_never_rwx_and_monotone() {
    let from = any_seal_state();
    let to = any_seal_state();

    let perms = from.permissions();
    assert!(perms.is_wx_safe());
    assert!(!(perms.write && perms.exec));

    let res = from.transition(to);
    match (from, to) {
        (WxSealState::Writable, WxSealState::SealedRx)
        | (WxSealState::Writable, WxSealState::Rejected)
        | (WxSealState::SealedRx, WxSealState::Rejected) => {
            assert_eq!(res, Ok(to));
            assert!(to.permissions().is_wx_safe());
        }
        _ => {
            assert!(res.is_err());
        }
    }

    // No transition ever returns to Writable, and Rejected is terminal.
    if res.is_ok() {
        assert_ne!(to, WxSealState::Writable);
    }
    if from == WxSealState::Rejected {
        assert!(res.is_err());
    }
    // SealedRx is never writable.
    if from == WxSealState::SealedRx {
        assert!(!from.is_writable());
        assert!(from.is_executable());
    }
}

#[kani::proof]
fn kani_constant_blinding_roundtrip_xor_and_add() {
    let imm32: u32 = kani::any();
    let blind32: u32 = kani::any();

    let (bx, mx) = blind_imm32_xor(imm32, blind32);
    assert_eq!(unblind_imm32_xor(bx, mx), imm32);
    if blind32 != 0 {
        assert_ne!(bx, imm32);
    }

    let (ba, ma) = blind_imm32_add(imm32, blind32);
    assert_eq!(unblind_imm32_add(ba, ma), imm32);
    assert_eq!(ba.wrapping_add(ma), imm32);
    if blind32 != 0 {
        assert_ne!(ba, imm32);
    }

    let imm64: u64 = kani::any();
    let blind64: u64 = kani::any();
    let (bx64, mx64) = blind_imm64_xor(imm64, blind64);
    assert_eq!(unblind_imm64_xor(bx64, mx64), imm64);
    if blind64 != 0 {
        assert_ne!(bx64, imm64);
    }
}

#[kani::proof]
fn kani_branch_disp_and_reloc_bounds() {
    let from_end: usize = kani::any();
    let to: usize = kani::any();
    let pc: usize = kani::any();
    let target: usize = kani::any();

    let expected = (to as i128) - (from_end as i128);
    match validate_branch_disp_i32(pc, target, from_end, to) {
        Ok(disp) => {
            assert!(expected >= i32::MIN as i128 && expected <= i32::MAX as i128);
            assert_eq!(disp as i128, expected);
            assert_eq!((from_end as i128) + (disp as i128), to as i128);
        }
        Err(_) => {
            assert!(expected < i32::MIN as i128 || expected > i32::MAX as i128);
        }
    }

    let target_pc: usize = kani::any();
    let insn_count: usize = kani::any();
    match validate_reloc_target_pc(target_pc, insn_count) {
        Ok(()) => assert!(target_pc < insn_count),
        Err(_) => assert!(target_pc >= insn_count),
    }
}

#[kani::proof]
fn kani_hvci_jit_gate_fail_closed() {
    let policy = any_policy();
    let seal = any_seal_state();
    let hvci_enforced: bool = kani::any();
    let vtl1_attested: bool = kani::any();

    match policy.evaluate_hvci_gate(hvci_enforced, seal, vtl1_attested) {
        Ok(true) => {
            assert!(policy.allows_jit());
            assert_eq!(seal, WxSealState::SealedRx);
            assert!(seal.permissions().is_wx_safe());
            assert!(!hvci_enforced || vtl1_attested);
        }
        Ok(false) => {
            assert_eq!(policy, BpfJitPolicy::InterpreterOnly);
        }
        Err(_) => {
            assert!(
                policy == BpfJitPolicy::Off
                    || (policy.allows_jit()
                        && (seal != WxSealState::SealedRx || (hvci_enforced && !vtl1_attested)))
            );
        }
    }
}
