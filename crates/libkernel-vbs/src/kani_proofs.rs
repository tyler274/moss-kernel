//! Bounded Kani CBMC verification proofs for `libkernel-vbs` (`M8.6a`).
//!
//! Zero `kani::assume` calls: every proof uses total domains or explicit early returns.

use crate::backend::{TrapReason, VbsError, VsmArch, VtlId};
use crate::hvci::{
    CodePageState, DriverBlocklist, ExecModeCaps, ExecPriv, HvciError, HvciPolicyEngine,
    KeyringOrigin, PageSize, SigStatus, SigVerification, SignatureVerifier, Stage2ExecModel,
    Stage2ExecPerm,
};
use crate::npt::{AccessKind, AccessPerm, PAGE_SIZE, PageOwner, VsmMemoryMap};
use crate::pinned::{
    CR0_WP, CR4_CET, CR4_SMAP, CR4_SMEP, EFER_NXE, PINNED_CR0_SECURITY_BITS,
    PINNED_CR4_SECURITY_BITS, PINNED_EFER_SECURITY_BITS, PinnedCr, PinnedMsr, PinnedRegGuard,
};
use crate::vmcall::{
    BounceChannel, DEFAULT_BOUNCE_ALIGN, PhysRange, VmcallId, VmcallRequestHeader, VmcallState,
};
use crate::zfs_vault::{
    BoundedBytes, KEY_HANDLE_WIRE_LEN, KeyHandle, PcrBinding, SealParams, VAULT_KEY_LEN,
    VAULT_NONCE_LEN, VAULT_TAG_LEN, VaultCallContext, VaultCipher, VaultError, VaultResponse,
    VaultRpc, Vtl1ZfsKeyVault,
};

/// Lightweight `VaultCipher` strictly for Kani policy verification so CBMC verifies
/// dataset isolation, expiry/use bounds, revocation, and bounce scrubbing without
/// bit-blasting `ModelTestCipher`'s 64-bit SplitMix multiplications (tested on host).
struct KaniPolicyCipher;

impl VaultCipher for KaniPolicyCipher {
    fn seal(
        key: &[u8; VAULT_KEY_LEN],
        nonce: &[u8; VAULT_NONCE_LEN],
        aad: &[u8; 32],
        plaintext: &[u8],
        out_ct: &mut [u8],
        out_tag: &mut [u8; VAULT_TAG_LEN],
    ) -> Result<(), VaultError> {
        if out_ct.len() < plaintext.len() {
            return Err(VaultError::PayloadTooLarge);
        }
        let mut i = 0;
        while i < plaintext.len() {
            out_ct[i] = plaintext[i] ^ key[i & 31] ^ nonce[i % VAULT_NONCE_LEN] ^ aad[i & 31];
            i += 1;
        }
        *out_tag = [0xA7; VAULT_TAG_LEN];
        Ok(())
    }

    fn open(
        key: &[u8; VAULT_KEY_LEN],
        nonce: &[u8; VAULT_NONCE_LEN],
        aad: &[u8; 32],
        ciphertext: &[u8],
        tag: &[u8; VAULT_TAG_LEN],
        out_pt: &mut [u8],
    ) -> Result<(), VaultError> {
        if out_pt.len() < ciphertext.len() {
            return Err(VaultError::PayloadTooLarge);
        }
        let mut diff = 0u8;
        let mut j = 0;
        while j < VAULT_TAG_LEN {
            diff |= tag[j] ^ 0xA7;
            j += 1;
        }
        if diff != 0 {
            return Err(VaultError::AuthFailed);
        }
        let mut i = 0;
        while i < ciphertext.len() {
            out_pt[i] = ciphertext[i] ^ key[i & 31] ^ nonce[i % VAULT_NONCE_LEN] ^ aad[i & 31];
            i += 1;
        }
        Ok(())
    }
}

fn any_owner() -> PageOwner {
    match kani::any::<u8>() {
        0 => PageOwner::Free,
        1 => PageOwner::L0Private,
        2 => PageOwner::Vtl1Private,
        3 => PageOwner::Vtl0Ram,
        4 => PageOwner::BounceShared,
        _ => PageOwner::Wiping,
    }
}

fn any_access_kind() -> AccessKind {
    match kani::any::<u8>() {
        0 => AccessKind::Read,
        1 => AccessKind::Write,
        _ => AccessKind::Execute,
    }
}

fn any_perm() -> AccessPerm {
    AccessPerm {
        read: kani::any(),
        write: kani::any(),
        exec: kani::any(),
    }
}

fn any_vtl() -> VtlId {
    if kani::any() {
        VtlId::Vtl0
    } else {
        VtlId::Vtl1
    }
}

fn any_vmcall_id() -> VmcallId {
    match kani::any::<u8>() {
        0 => VmcallId::Ping,
        1 => VmcallId::GetCapability,
        2 => VmcallId::VerifyModule,
        3 => VmcallId::SealPolicy,
        _ => VmcallId::ReadTpmQuote,
    }
}

#[kani::proof]
fn kani_vtl0_never_maps_or_accesses_private_frames() {
    let mut map = VsmMemoryMap::<4>::new();
    let owner = any_owner();
    let hpa: u64 = 0x1000_0000;
    let gpa: u64 = 0x0020_0000;
    let perm = any_perm();
    let access = any_access_kind();
    let offset: u64 = (kani::any::<u16>() as u64) & (PAGE_SIZE - 1);

    let reg = map.register_frame(hpa, owner);
    if owner == PageOwner::Wiping {
        assert_eq!(reg, Err(VbsError::InvalidTransition));
        assert_eq!(
            map.check_vtl_access(VtlId::Vtl0, gpa + offset, access),
            Err(TrapReason::Npf)
        );
        return;
    }
    assert!(reg.is_ok());

    let mapped = map.map_vtl0(gpa, hpa, perm);
    if owner.is_protected_from_vtl0() {
        assert_eq!(mapped, Err(VbsError::IsolationViolation));
        assert_eq!(
            map.check_vtl_access(VtlId::Vtl0, gpa + offset, access),
            Err(TrapReason::Npf)
        );
    } else if !perm.is_wx_safe() || (owner == PageOwner::BounceShared && perm.exec) {
        assert_eq!(mapped, Err(VbsError::IsolationViolation));
        assert_eq!(
            map.check_vtl_access(VtlId::Vtl0, gpa + offset, access),
            Err(TrapReason::Npf)
        );
    } else {
        assert!(mapped.is_ok());
        let res = map.check_vtl_access(VtlId::Vtl0, gpa + offset, access);
        if perm.allows(access) {
            assert_eq!(res, Ok(hpa + offset));
        } else {
            assert_eq!(res, Err(TrapReason::Npf));
        }
    }

    assert!(map.vtl0_isolation_invariant_holds());
}

#[kani::proof]
fn kani_frame_reclaim_requires_wipe_step() {
    let mut map = VsmMemoryMap::<2>::new();
    let hpa: u64 = 0x2000_0000;
    let gpa: u64 = 0x0040_0000;
    let is_vtl1 = kani::any::<bool>();
    let owner = if is_vtl1 {
        PageOwner::Vtl1Private
    } else {
        PageOwner::L0Private
    };

    assert!(map.register_frame(hpa, owner).is_ok());
    if is_vtl1 {
        assert!(map.map_vtl1(gpa, hpa, AccessPerm::RW).is_ok());
    }

    // Direct finish_reclaim or mark_wiped before begin_reclaim fails closed.
    assert_eq!(map.finish_reclaim(hpa), Err(VbsError::InvalidTransition));
    assert_eq!(map.mark_wiped(hpa), Err(VbsError::InvalidTransition));
    assert_eq!(
        map.assign_free_frame(hpa, PageOwner::Vtl0Ram),
        Err(VbsError::InvalidTransition)
    );

    assert!(map.begin_reclaim(hpa).is_ok());
    assert_eq!(map.frame_owner(hpa), Some(PageOwner::Wiping));
    // Reclaimed frame is immediately unmapped from VTL1 and cannot be mapped into VTL0.
    assert_eq!(
        map.check_vtl_access(VtlId::Vtl1, gpa, AccessKind::Read),
        Err(TrapReason::Npf)
    );
    assert_eq!(
        map.map_vtl0(gpa, hpa, AccessPerm::RW),
        Err(VbsError::IsolationViolation)
    );
    // Cannot finish before mark_wiped.
    assert_eq!(map.finish_reclaim(hpa), Err(VbsError::InvalidTransition));

    assert!(map.mark_wiped(hpa).is_ok());
    assert!(map.finish_reclaim(hpa).is_ok());
    assert_eq!(map.frame_owner(hpa), Some(PageOwner::Free));
    // Free frame still cannot be mapped into VTL0 until explicitly reassigned.
    assert_eq!(
        map.map_vtl0(gpa, hpa, AccessPerm::RW),
        Err(VbsError::IsolationViolation)
    );
    assert!(map.vtl0_isolation_invariant_holds());
}

#[kani::proof]
#[kani::unwind(12)]
fn kani_bounce_bounds_non_overlap_and_single_fetch() {
    let mut map = VsmMemoryMap::<4>::new();
    let vtl1_hpa: u64 = 0x3000_0000;
    let bounce_hpa: u64 = 0x3001_0000;
    let req_hpa: u64 = 0x3002_0000;
    let resp_hpa: u64 = 0x3003_0000;

    assert!(map.register_frame(vtl1_hpa, PageOwner::Vtl1Private).is_ok());
    assert!(
        map.register_frame(bounce_hpa, PageOwner::BounceShared)
            .is_ok()
    );
    assert!(map.register_frame(req_hpa, PageOwner::Vtl0Ram).is_ok());
    assert!(map.register_frame(resp_hpa, PageOwner::Vtl0Ram).is_ok());

    let bounce_range = PhysRange::new(bounce_hpa, 8).unwrap();
    // Bounce buffer overlapping Vtl1Private is rejected.
    let bad_range = PhysRange::new(vtl1_hpa, 8).unwrap();
    assert_eq!(
        BounceChannel::<8>::new(8, DEFAULT_BOUNCE_ALIGN, bad_range, &map),
        Err(VbsError::IsolationViolation)
    );

    let mut ch = BounceChannel::<8>::new(8, DEFAULT_BOUNCE_ALIGN, bounce_range, &map).unwrap();
    let mut src: [u8; 8] = kani::any();
    let expected = src;

    let req_len = (kani::any::<u8>() as usize) & 0x0f;
    let resp_cap = (kani::any::<u8>() as usize) & 0x0f;
    let caller = any_vtl();
    let req_gpa = if kani::any::<bool>() {
        req_hpa
    } else if kani::any::<bool>() {
        vtl1_hpa
    } else {
        req_hpa + 1 // unaligned
    };
    let header = VmcallRequestHeader {
        id: any_vmcall_id(),
        req_gpa,
        req_len,
        resp_gpa: resp_hpa,
        resp_cap,
    };

    let slice_len = if req_len <= 8 { req_len } else { 8 };
    let res = ch.begin_vmcall(caller, header, &src[..slice_len], &map);

    if caller != VtlId::Vtl0 {
        assert_eq!(res, Err(VbsError::Trap(TrapReason::InvalidVmcall)));
        assert_eq!(ch.state(), VmcallState::Idle);
        return;
    }
    if req_len > 8 || resp_cap > 8 {
        assert_eq!(res, Err(VbsError::PayloadTooLarge));
        assert_eq!(ch.state(), VmcallState::Idle);
        return;
    }
    if req_gpa != req_hpa && req_len > 0 {
        assert_eq!(res, Err(VbsError::Trap(TrapReason::BounceViolation)));
        assert_eq!(ch.state(), VmcallState::Idle);
        return;
    }
    if req_gpa == req_hpa + 1 {
        assert_eq!(res, Err(VbsError::Trap(TrapReason::BounceViolation)));
        assert_eq!(ch.state(), VmcallState::Idle);
        return;
    }

    assert!(res.is_ok());
    assert_eq!(ch.state(), VmcallState::RequestCaptured);
    assert_eq!(ch.snapshot_fetches(), 1);

    // Mutate caller buffer after single-fetch capture (TOCTOU simulation).
    for byte in src.iter_mut() {
        *byte ^= 0xFF;
    }

    let (_, snap) = ch.enter_vtl1().unwrap();
    assert_eq!(snap.len(), req_len);
    for (i, exp) in expected.iter().enumerate() {
        if i < req_len {
            assert_eq!(snap[i], *exp);
        }
    }
    assert_eq!(ch.state(), VmcallState::InVtl1);
    // VTL0 cannot complete on behalf of VTL1.
    assert_eq!(
        ch.complete_vtl1(VtlId::Vtl0, &[]),
        Err(VbsError::Trap(TrapReason::InvalidVmcall))
    );
}

#[kani::proof]
fn kani_pinned_cr_and_msr_cannot_be_weakened() {
    let base_cr0: u64 = kani::any::<u64>() | CR0_WP;
    let base_cr4: u64 = kani::any::<u64>() | CR4_SMEP | CR4_SMAP | CR4_CET;
    let base_efer: u64 = kani::any::<u64>() | EFER_NXE;
    let base_lstar: u64 = kani::any();
    let base_cstar: u64 = kani::any();

    let mut guard = PinnedRegGuard::new();
    let vtl = any_vtl();
    let new_val: u64 = kani::any();

    // Unlocked guard rejects writes fail-closed.
    assert_eq!(
        guard.write_cr(vtl, PinnedCr::Cr0, new_val),
        Err(TrapReason::PinnedCrWrite)
    );
    assert_eq!(
        guard.write_msr(vtl, PinnedMsr::Lstar, new_val),
        Err(TrapReason::PinnedMsrWrite)
    );

    assert!(
        guard
            .lock_from_l0(base_cr0, base_cr4, base_efer, base_lstar, base_cstar)
            .is_ok()
    );
    assert!(guard.security_bits_intact());
    assert_eq!(
        guard.lock_from_l0(base_cr0, base_cr4, base_efer, base_lstar, base_cstar),
        Err(VbsError::AlreadyLocked)
    );

    let r0 = guard.write_cr(vtl, PinnedCr::Cr0, new_val);
    if (new_val & PINNED_CR0_SECURITY_BITS) != PINNED_CR0_SECURITY_BITS {
        assert_eq!(r0, Err(TrapReason::PinnedCrWrite));
        assert_eq!(guard.read_cr(PinnedCr::Cr0), base_cr0);
    } else {
        assert_eq!(r0, Ok(new_val));
        assert_eq!(guard.read_cr(PinnedCr::Cr0), new_val);
    }

    let r4 = guard.write_cr(vtl, PinnedCr::Cr4, new_val);
    if (new_val & PINNED_CR4_SECURITY_BITS) != PINNED_CR4_SECURITY_BITS {
        assert_eq!(r4, Err(TrapReason::PinnedCrWrite));
        assert_eq!(guard.read_cr(PinnedCr::Cr4), base_cr4);
    } else {
        assert_eq!(r4, Ok(new_val));
        assert_eq!(guard.read_cr(PinnedCr::Cr4), new_val);
    }

    let re = guard.write_cr(vtl, PinnedCr::Efer, new_val);
    if (new_val & PINNED_EFER_SECURITY_BITS) != PINNED_EFER_SECURITY_BITS {
        assert_eq!(re, Err(TrapReason::PinnedCrWrite));
        assert_eq!(guard.read_cr(PinnedCr::Efer), base_efer);
    } else {
        assert_eq!(re, Ok(new_val));
        assert_eq!(guard.read_cr(PinnedCr::Efer), new_val);
    }

    let rl = guard.write_msr(vtl, PinnedMsr::Lstar, new_val);
    if new_val != base_lstar {
        assert_eq!(rl, Err(TrapReason::PinnedMsrWrite));
    } else {
        assert_eq!(rl, Ok(base_lstar));
    }
    assert_eq!(guard.read_msr(PinnedMsr::Lstar), base_lstar);

    let rc = guard.write_msr(vtl, PinnedMsr::Cstar, new_val);
    if new_val != base_cstar {
        assert_eq!(rc, Err(TrapReason::PinnedMsrWrite));
    } else {
        assert_eq!(rc, Ok(base_cstar));
    }
    assert_eq!(guard.read_msr(PinnedMsr::Cstar), base_cstar);

    assert!(guard.security_bits_intact());
}

#[kani::proof]
#[kani::unwind(36)]
fn kani_vault_cross_dataset_replay_always_rejected() {
    let mut map = VsmMemoryMap::<4>::new();
    let vault_hpa: u64 = 0x4000_0000;
    assert!(
        map.register_frame(vault_hpa, PageOwner::Vtl1Private)
            .is_ok()
    );

    let mut vault: Vtl1ZfsKeyVault<2, 24, KaniPolicyCipher> =
        Vtl1ZfsKeyVault::new(vault_hpa, PAGE_SIZE, &map).unwrap();

    let owner_tag: u8 = kani::any();
    let caller_tag: u8 = kani::any();
    let owner_dataset = [owner_tag; 32];
    let caller_dataset = [caller_tag; 32];
    let pcr = PcrBinding {
        sprout_tpm2_digest: [0x11; 32],
        skinit_pcr17_19_digest: Some([0x22; 32]),
    };

    let mut key_buf = [0xA5u8; VAULT_KEY_LEN];
    let handle = vault
        .seal_and_register(
            SealParams {
                dataset_hash: owner_dataset,
                pcr_binding: pcr,
                max_uses: 4,
                expires_at_tick: 100,
            },
            VAULT_KEY_LEN,
            &mut key_buf,
            &map,
        )
        .unwrap();
    // Ingress buffer is always scrubbed on return.
    assert!(key_buf.iter().all(|&b| b == 0));

    let pt = BoundedBytes::<24>::empty();
    let nonce = [0x01; VAULT_NONCE_LEN];
    let ctx = VaultCallContext {
        dataset_hash: caller_dataset,
        current_pcr: pcr,
        now_tick: 10,
    };
    let enc_res = vault.encrypt_block(handle, ctx, nonce, pt, &map);
    let rev_res = vault.revoke_handle(handle, caller_dataset, &map);

    if caller_tag != owner_tag {
        assert_eq!(enc_res, Err(VaultError::DatasetMismatch));
        assert_eq!(rev_res, Err(VaultError::DatasetMismatch));
        assert!(vault.slot_is_active(handle.slot));
    } else {
        assert!(enc_res.is_ok());
        assert!(rev_res.is_ok());
        assert!(!vault.slot_is_active(handle.slot));
    }
}

#[kani::proof]
#[kani::unwind(36)]
fn kani_vault_expired_exhausted_or_revoked_always_rejected() {
    let mut map = VsmMemoryMap::<4>::new();
    let vault_hpa: u64 = 0x5000_0000;
    assert!(
        map.register_frame(vault_hpa, PageOwner::Vtl1Private)
            .is_ok()
    );

    let mut vault: Vtl1ZfsKeyVault<2, 24, KaniPolicyCipher> =
        Vtl1ZfsKeyVault::new(vault_hpa, PAGE_SIZE, &map).unwrap();

    let dataset = [0x33; 32];
    let pcr = PcrBinding {
        sprout_tpm2_digest: [0x12; 32],
        skinit_pcr17_19_digest: None,
    };
    let expires_at: u64 = kani::any::<u8>() as u64;
    let now_tick: u64 = kani::any::<u8>() as u64;
    let do_revoke: bool = kani::any();

    let mut key_buf = [0x77u8; VAULT_KEY_LEN];
    let handle = vault
        .seal_and_register(
            SealParams {
                dataset_hash: dataset,
                pcr_binding: pcr,
                max_uses: 1,
                expires_at_tick: expires_at,
            },
            VAULT_KEY_LEN,
            &mut key_buf,
            &map,
        )
        .unwrap();
    let ctx = VaultCallContext {
        dataset_hash: dataset,
        current_pcr: pcr,
        now_tick,
    };

    if do_revoke {
        let new_gen = vault.revoke_handle(handle, dataset, &map).unwrap();
        assert!(new_gen > handle.generation);
        assert!(
            vault
                .slot_key_raw(handle.slot)
                .unwrap()
                .iter()
                .all(|&b| b == 0)
        );
        let res = vault.encrypt_block(
            handle,
            ctx,
            [0u8; VAULT_NONCE_LEN],
            BoundedBytes::<24>::empty(),
            &map,
        );
        assert_eq!(res, Err(VaultError::InvalidHandle));
        return;
    }

    let first = vault.encrypt_block(
        handle,
        ctx,
        [0u8; VAULT_NONCE_LEN],
        BoundedBytes::<24>::empty(),
        &map,
    );
    if now_tick > expires_at {
        assert_eq!(first, Err(VaultError::HandleExpired));
    } else {
        assert!(first.is_ok());
        // Second call exceeds max_uses == 1 and must always fail.
        let second = vault.encrypt_block(
            handle,
            ctx,
            [0u8; VAULT_NONCE_LEN],
            BoundedBytes::<24>::empty(),
            &map,
        );
        assert_eq!(second, Err(VaultError::UsesExhausted));
    }
}

#[kani::proof]
#[kani::unwind(100)]
fn kani_vault_seal_scrubs_bounce_and_returns_only_handle() {
    let mut map = VsmMemoryMap::<4>::new();
    let vault_hpa: u64 = 0x6000_0000;
    let bounce_hpa: u64 = 0x6000_1000;
    let req_gpa: u64 = 0x6000_2000;
    let resp_gpa: u64 = 0x6000_3000;
    assert!(
        map.register_frame(vault_hpa, PageOwner::Vtl1Private)
            .is_ok()
    );
    assert!(
        map.register_frame(bounce_hpa, PageOwner::BounceShared)
            .is_ok()
    );
    assert!(map.register_frame(req_gpa, PageOwner::Vtl0Ram).is_ok());
    assert!(map.register_frame(resp_gpa, PageOwner::Vtl0Ram).is_ok());

    let mut vault: Vtl1ZfsKeyVault<1, 24, KaniPolicyCipher> =
        Vtl1ZfsKeyVault::new(vault_hpa, PAGE_SIZE, &map).unwrap();
    let mut ch = BounceChannel::<96>::new(
        96,
        DEFAULT_BOUNCE_ALIGN,
        PhysRange::new(bounce_hpa, 96).unwrap(),
        &map,
    )
    .unwrap();

    // Symbolic non-zero pattern repeated across 32 bytes so key material is distinct from handle.
    let raw_key_byte: u8 = kani::any();
    let raw_key = [raw_key_byte; VAULT_KEY_LEN];
    let dataset = [0x01; 32];
    let pcr = PcrBinding {
        sprout_tpm2_digest: [0x02; 32],
        skinit_pcr17_19_digest: Some([0x03; 32]),
    };

    let hdr = VmcallRequestHeader {
        id: VmcallId::ZfsVaultRpc,
        req_gpa,
        req_len: VAULT_KEY_LEN,
        resp_gpa,
        resp_cap: KEY_HANDLE_WIRE_LEN,
    };
    ch.begin_vmcall(VtlId::Vtl0, hdr, &raw_key, &map).unwrap();

    let resp = vault
        .dispatch_bounce(
            VaultRpc::SealAndRegister {
                dataset_hash: dataset,
                pcr_binding: pcr,
                max_uses: 2,
                expires_at_tick: 50,
                key_len: VAULT_KEY_LEN,
            },
            &mut ch,
            &map,
        )
        .unwrap();

    let handle = match resp {
        VaultResponse::Registered { handle } => handle,
        _ => panic!("expected Registered handle response"),
    };

    // BounceChannel request buffer MUST be completely zeroized immediately after SealAndRegister.
    let req_raw = ch.request_buf_raw();
    let mut i = 0;
    while i < req_raw.len() {
        assert_eq!(req_raw[i], 0);
        i += 1;
    }

    // BounceChannel response buffer contains ONLY the serialized opaque KeyHandle.
    let expected_wire = handle.to_bytes();
    let resp_raw = ch.response_buf_raw();
    let mut j = 0;
    while j < KEY_HANDLE_WIRE_LEN {
        assert_eq!(resp_raw[j], expected_wire[j]);
        j += 1;
    }
    assert_eq!(
        KeyHandle::from_bytes(&resp_raw[..KEY_HANDLE_WIRE_LEN]),
        Ok(handle)
    );
}

struct KaniStubVerifier {
    verdict: SigVerification,
}

impl SignatureVerifier for KaniStubVerifier {
    fn verify_image(
        &self,
        _image_sha256: &[u8; 32],
        _signature: &[u8],
        _trusted_pki_digest: &[u8; 32],
    ) -> SigVerification {
        self.verdict
    }
}

fn any_arch() -> VsmArch {
    match kani::any::<u8>() {
        0 => VsmArch::AmdSvm,
        1 => VsmArch::IntelEpt,
        _ => VsmArch::Arm64El2,
    }
}

fn any_page_size() -> PageSize {
    match kani::any::<u8>() {
        0 => PageSize::KiB4,
        1 => PageSize::MiB2,
        _ => PageSize::GiB1,
    }
}

fn any_exec_priv() -> ExecPriv {
    if kani::any() {
        ExecPriv::Supervisor
    } else {
        ExecPriv::User
    }
}

fn any_sig_status() -> SigStatus {
    match kani::any::<u8>() {
        0 => SigStatus::Valid,
        1 => SigStatus::Missing,
        2 => SigStatus::Invalid,
        _ => SigStatus::WrongKeyring,
    }
}

fn any_keyring() -> KeyringOrigin {
    if kani::any() {
        KeyringOrigin::SproutSbctl
    } else {
        KeyringOrigin::Unknown
    }
}

#[kani::proof]
#[kani::unwind(36)]
fn kani_hvci_immutable_text_never_writable() {
    let pki = [0x11u8; 32];
    let mut engine = HvciPolicyEngine::<2, 1>::new(
        any_arch(),
        ExecModeCaps {
            amd_gmet: kani::any(),
            intel_mbec: kani::any(),
            arm64_stage2_xn: kani::any(),
        },
        pki,
        DriverBlocklist::new(),
    );

    let page_size = any_page_size();
    let text_gpa: u64 = 0x4000_0000; // 1 GiB aligned for all PageSize variants
    assert!(engine.register_kernel_text(text_gpa, page_size).is_ok());

    let guest_cr3: u64 = kani::any();
    let offset: u64 = (kani::any::<u16>() as u64) & (PAGE_SIZE - 1);
    let exec_priv = any_exec_priv();

    assert_eq!(
        engine.check_access(text_gpa + offset, AccessKind::Write, exec_priv, guest_cr3),
        Err(TrapReason::Npf)
    );

    let v = KaniStubVerifier {
        verdict: SigVerification {
            status: SigStatus::Valid,
            keyring: KeyringOrigin::SproutSbctl,
            signer_digest: pki,
            image_sha256: [0x22; 32],
        },
    };
    let caller = any_vtl();
    let seal_res = engine.seal_dynamic_code(caller, text_gpa, [0x22; 32], &[], &v);
    if caller == VtlId::Vtl1 {
        assert_eq!(seal_res, Err(HvciError::ImmutableKernelText));
    } else {
        assert_eq!(seal_res, Err(HvciError::UnauthorizedVtl));
    }

    let region = engine.region_for_gpa(text_gpa).unwrap();
    assert_eq!(region.state, CodePageState::KernelTextRxImmutable);
    assert!(!region.perm().write);
    assert!(region.perm().is_wx_safe());
    assert!(engine.invariants_hold());
}

#[kani::proof]
#[kani::unwind(36)]
fn kani_hvci_data_nx_never_executable() {
    let pki = [0x33u8; 32];
    let mut engine = HvciPolicyEngine::<2, 1>::new(
        any_arch(),
        ExecModeCaps::amd_zen5_gmet(),
        pki,
        DriverBlocklist::new(),
    );

    let page_size = any_page_size();
    let is_vram = kani::any::<bool>();
    let data_gpa: u64 = 0x8000_0000; // 1 GiB aligned for all PageSize variants
    if is_vram {
        assert!(engine.register_vram_bar_nx(data_gpa, page_size).is_ok());
    } else {
        assert!(engine.register_data_nx(data_gpa, page_size).is_ok());
    }

    let guest_cr3: u64 = kani::any();
    let offset: u64 = (kani::any::<u16>() as u64) & (PAGE_SIZE - 1);
    let exec_priv = any_exec_priv();

    assert_eq!(
        engine.check_access(data_gpa + offset, AccessKind::Execute, exec_priv, guest_cr3),
        Err(TrapReason::Npf)
    );

    let v = KaniStubVerifier {
        verdict: SigVerification {
            status: SigStatus::Valid,
            keyring: KeyringOrigin::SproutSbctl,
            signer_digest: pki,
            image_sha256: [0x44; 32],
        },
    };
    let caller = any_vtl();
    let seal_res = engine.seal_dynamic_code(caller, data_gpa, [0x44; 32], &[], &v);
    if caller == VtlId::Vtl1 {
        assert_eq!(seal_res, Err(HvciError::InvalidStateTransition));
    } else {
        assert_eq!(seal_res, Err(HvciError::UnauthorizedVtl));
    }

    let region = engine.region_for_gpa(data_gpa).unwrap();
    assert_eq!(region.state, CodePageState::DataNx);
    assert!(!region.perm().exec);
    assert!(region.perm().is_wx_safe());
    assert!(engine.invariants_hold());
}

#[kani::proof]
#[kani::unwind(36)]
fn kani_hvci_dynamic_staging_never_rwx() {
    let pki = [0xAAu8; 32];
    let img_tag: u8 = kani::any();
    let img_hash = [img_tag; 32];
    let blocked = kani::any::<bool>();
    let mut blocklist = DriverBlocklist::<1>::new();
    if blocked {
        assert!(blocklist.insert(img_hash).is_ok());
    }

    let mut engine = HvciPolicyEngine::<2, 1>::new(
        VsmArch::AmdSvm,
        ExecModeCaps::amd_zen5_gmet(),
        pki,
        blocklist,
    );
    let dyn_gpa: u64 = 0x1000_0000;
    assert!(engine.register_dynamic_staging(dyn_gpa).is_ok());

    let before = engine.region_for_gpa(dyn_gpa).unwrap();
    assert!(before.perm().is_wx_safe());
    assert!(before.perm().write);
    assert!(!before.perm().exec);

    let signer_byte: u8 = kani::any();
    let hash_byte: u8 = kani::any();
    let v = KaniStubVerifier {
        verdict: SigVerification {
            status: any_sig_status(),
            keyring: any_keyring(),
            signer_digest: [signer_byte; 32],
            image_sha256: [hash_byte; 32],
        },
    };
    let _ = engine.seal_dynamic_code(any_vtl(), dyn_gpa, img_hash, &[], &v);

    let after = engine.region_for_gpa(dyn_gpa).unwrap();
    assert!(after.perm().is_wx_safe());
    assert!(!(after.perm().write && after.perm().exec));
    assert!(engine.invariants_hold());
}

#[kani::proof]
#[kani::unwind(36)]
fn kani_hvci_unsigned_or_blocklisted_never_seals() {
    let pki_byte: u8 = 0x42;
    let pki = [pki_byte; 32];
    let img_byte: u8 = 0x55;
    let img_hash = [img_byte; 32];
    let blocked = kani::any::<bool>();
    let mut blocklist = DriverBlocklist::<1>::new();
    if blocked {
        assert!(blocklist.insert(img_hash).is_ok());
    }

    let mut engine = HvciPolicyEngine::<2, 1>::new(
        VsmArch::AmdSvm,
        ExecModeCaps::amd_zen5_gmet(),
        pki,
        blocklist,
    );
    let dyn_gpa: u64 = 0x1000_0000;
    assert!(engine.register_dynamic_staging(dyn_gpa).is_ok());

    let caller = any_vtl();
    let status = any_sig_status();
    let keyring = any_keyring();
    let signer_byte: u8 = kani::any();
    let verdict_hash_byte: u8 = kani::any();
    let v = KaniStubVerifier {
        verdict: SigVerification {
            status,
            keyring,
            signer_digest: [signer_byte; 32],
            image_sha256: [verdict_hash_byte; 32],
        },
    };

    let res = engine.seal_dynamic_code(caller, dyn_gpa, img_hash, &[], &v);
    let region = engine.region_for_gpa(dyn_gpa).unwrap();

    if caller != VtlId::Vtl1 {
        assert_eq!(res, Err(HvciError::UnauthorizedVtl));
        assert_eq!(region.state, CodePageState::DynamicStagingRwNx);
    } else if blocked {
        assert_eq!(res, Err(HvciError::DriverBlocklisted));
        assert_eq!(region.state, CodePageState::Quarantined);
        assert_eq!(
            engine.check_access(dyn_gpa, AccessKind::Execute, ExecPriv::Supervisor, 0),
            Err(TrapReason::Npf)
        );
    } else if status != SigStatus::Valid
        || keyring != KeyringOrigin::SproutSbctl
        || signer_byte != pki_byte
        || verdict_hash_byte != img_byte
    {
        assert_eq!(res, Err(HvciError::SignatureInvalid));
        assert_eq!(region.state, CodePageState::Quarantined);
        assert_eq!(
            engine.check_access(dyn_gpa, AccessKind::Execute, ExecPriv::Supervisor, 0),
            Err(TrapReason::Npf)
        );
    } else {
        assert!(res.is_ok());
        assert_eq!(region.state, CodePageState::DynamicSealedRx);
        assert!(!region.perm().write);
        assert!(region.perm().exec);
    }
    assert!(engine.invariants_hold());
}

#[kani::proof]
fn kani_hvci_gmet_exec_mode_isolation() {
    let arch = any_arch();
    let caps = ExecModeCaps {
        amd_gmet: kani::any(),
        intel_mbec: kani::any(),
        arm64_stage2_xn: kani::any(),
    };
    let model = caps.select_model(arch);
    match arch {
        VsmArch::AmdSvm if caps.amd_gmet => assert_eq!(model, Stage2ExecModel::AmdGmet),
        VsmArch::IntelEpt if caps.intel_mbec => assert_eq!(model, Stage2ExecModel::IntelMbec),
        VsmArch::Arm64El2 if caps.arm64_stage2_xn => {
            assert_eq!(model, Stage2ExecModel::Arm64Stage2Xn)
        }
        _ => assert_eq!(model, Stage2ExecModel::SoftwareSplit),
    }

    let perm = Stage2ExecPerm {
        supervisor_exec: kani::any(),
        user_exec: kani::any(),
    };
    let mode = any_exec_priv();
    let check = model.check_exec(perm, mode);
    match mode {
        ExecPriv::Supervisor => assert_eq!(check.is_ok(), perm.supervisor_exec),
        ExecPriv::User => assert_eq!(check.is_ok(), perm.user_exec),
    }
    if !perm.allows(mode) {
        assert_eq!(check, Err(TrapReason::Npf));
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_hvci_hugepage_preserved_unless_split() {
    let mut engine = HvciPolicyEngine::<2, 1>::new(
        VsmArch::AmdSvm,
        ExecModeCaps::amd_zen5_gmet(),
        [0x77; 32],
        DriverBlocklist::new(),
    );
    let page_size = if kani::any::<bool>() {
        PageSize::MiB2
    } else {
        PageSize::GiB1
    };
    let is_vram = kani::any::<bool>();
    let base_gpa: u64 = 0x4000_0000;
    if is_vram {
        assert!(engine.register_vram_bar_nx(base_gpa, page_size).is_ok());
    } else {
        assert!(engine.register_data_nx(base_gpa, page_size).is_ok());
    }
    assert!(
        engine
            .region_for_gpa(base_gpa)
            .unwrap()
            .hugepage_preserved()
    );

    let split_gpa = base_gpa + PAGE_SIZE;
    let res = engine.split_hugepage_for_dynamic(split_gpa);
    if is_vram {
        assert_eq!(res, Err(HvciError::VramSplitForbidden));
        assert!(
            engine
                .region_for_gpa(base_gpa)
                .unwrap()
                .hugepage_preserved()
        );
    } else {
        assert!(res.is_ok());
        assert_eq!(
            engine.region_for_gpa(split_gpa).unwrap().state,
            CodePageState::DynamicStagingRwNx
        );
        assert_eq!(
            engine.region_for_gpa(base_gpa).unwrap().state,
            CodePageState::DataNx
        );
        assert!(engine.region_for_gpa(base_gpa).unwrap().split_for_dynamic);
    }
    assert!(engine.invariants_hold());
}
