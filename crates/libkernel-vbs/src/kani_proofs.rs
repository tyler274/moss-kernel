//! Bounded Kani CBMC verification proofs for `libkernel-vbs` (`M8.6a`).
//!
//! Zero `kani::assume` calls: every proof uses total domains or explicit early returns.

use crate::backend::{TrapReason, VbsError, VsmArch, VtlId};
use crate::dma_drtm::{
    AmdSkinitDrtm, CetGuardError, DmaDeviceClass, DmaFaultReason, DmaGuardError, DrtmError,
    DrtmHash, DrtmPcr, IommuDmaGuard, IommuLockState, KernelCetGuard, ProtectedFrameKind,
    REQUIRED_S_CET_BITS, S_CET_ENDBR_EN, S_CET_SH_STK_EN, S_CET_WR_SHSTK_EN, SbatDriverBlocklist,
    SbatDriverMetadata, SbatRevocationReason,
};
use crate::enclave::{
    ENCLAVE_HANDLE_WIRE_LEN, ENCLAVE_KEY_LEN, ENCLAVE_NONCE_LEN, ENCLAVE_TAG_LEN, EnclaveCrypto,
    EnclaveError, EnclaveId, EnclaveKeyHandle, EnclaveResponse, EnclaveRpc, KeyOpMask,
    ProvisionParams, SecretClass, UnwrapChildPolicy, VbsEnclaveRuntime,
};
use crate::hvci::{
    CodePageState, DriverBlocklist, ExecModeCaps, ExecPriv, HvciError, HvciPolicyEngine,
    KeyringOrigin, PageSize, SigStatus, SigVerification, SignatureVerifier, Stage2ExecModel,
    Stage2ExecPerm,
};
use crate::lsa_guard::{
    IntrospectionOp, LoadKind, LsaDaemonGuard, LsaGuardError, MemMutationOp, ProtFlags,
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

#[kani::proof]
#[kani::unwind(100)]
fn kani_vault_unwrap_handle_only_and_never_leaks_key() {
    let mut map = VsmMemoryMap::<4>::new();
    let vault_hpa: u64 = 0x6100_0000;
    let bounce_hpa: u64 = 0x6100_1000;
    let req_gpa: u64 = 0x6100_2000;
    let resp_gpa: u64 = 0x6100_3000;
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

    let mut vault: Vtl1ZfsKeyVault<2, 24, KaniPolicyCipher> =
        Vtl1ZfsKeyVault::new(vault_hpa, PAGE_SIZE, &map).unwrap();
    let mut ch = BounceChannel::<96>::new(
        96,
        DEFAULT_BOUNCE_ALIGN,
        PhysRange::new(bounce_hpa, 96).unwrap(),
        &map,
    )
    .unwrap();

    let master_byte: u8 = kani::any();
    let data_byte: u8 = kani::any();
    let master_key = [master_byte; VAULT_KEY_LEN];
    let data_key = [data_byte; VAULT_KEY_LEN];
    let dataset = [0x42; 32];
    let pcr = PcrBinding {
        sprout_tpm2_digest: [0x11; 32],
        skinit_pcr17_19_digest: Some([0x22; 32]),
    };

    let mut key_buf = master_key;
    let parent = vault
        .seal_and_register(
            SealParams {
                dataset_hash: dataset,
                pcr_binding: pcr,
                max_uses: 2,
                expires_at_tick: 50,
            },
            VAULT_KEY_LEN,
            &mut key_buf,
            &map,
        )
        .unwrap();
    assert_eq!(vault.active_slots(), 1);

    let wrapped = crate::zfs_vault::wrap_data_key::<KaniPolicyCipher>(
        &master_key,
        [0x05; 12],
        &dataset,
        &data_key,
    )
    .unwrap();
    let hdr = VmcallRequestHeader {
        id: VmcallId::ZfsVaultRpc,
        req_gpa,
        req_len: 0,
        resp_gpa,
        resp_cap: KEY_HANDLE_WIRE_LEN,
    };
    ch.begin_vmcall(VtlId::Vtl0, hdr, &[], &map).unwrap();

    let resp = vault
        .dispatch_bounce(
            VaultRpc::UnwrapDataKey {
                handle: parent,
                dataset_hash: dataset,
                current_pcr: pcr,
                now_tick: 10,
                wrapped_key: wrapped,
            },
            &mut ch,
            &map,
        )
        .unwrap();
    let child = match resp {
        VaultResponse::UnwrappedHandle { handle } => handle,
        _ => panic!("expected UnwrappedHandle response"),
    };

    assert_ne!(child.slot, parent.slot);
    assert_eq!(child.dataset_hash, parent.dataset_hash);
    assert_eq!(child.pcr_policy_digest, parent.pcr_policy_digest);
    assert_eq!(vault.active_slots(), 2);

    let req_raw = ch.request_buf_raw();
    let mut i = 0;
    while i < req_raw.len() {
        assert_eq!(req_raw[i], 0);
        i += 1;
    }

    let expected_wire = child.to_bytes();
    let resp_raw = ch.response_buf_raw();
    let mut j = 0;
    while j < KEY_HANDLE_WIRE_LEN {
        assert_eq!(resp_raw[j], expected_wire[j]);
        j += 1;
    }
    assert_eq!(
        KeyHandle::from_bytes(&resp_raw[..KEY_HANDLE_WIRE_LEN]),
        Ok(child)
    );
}

#[kani::proof]
#[kani::unwind(36)]
fn kani_vault_unwrap_rejects_tamper_dataset_pcr_expiry_and_keeps_slots() {
    let mut map = VsmMemoryMap::<4>::new();
    let vault_hpa: u64 = 0x6200_0000;
    assert!(
        map.register_frame(vault_hpa, PageOwner::Vtl1Private)
            .is_ok()
    );

    let mut vault: Vtl1ZfsKeyVault<2, 24, KaniPolicyCipher> =
        Vtl1ZfsKeyVault::new(vault_hpa, PAGE_SIZE, &map).unwrap();

    let dataset = [0x33; 32];
    let pcr = PcrBinding {
        sprout_tpm2_digest: [0x12; 32],
        skinit_pcr17_19_digest: Some([0x34; 32]),
    };
    let master_key = [0x55; VAULT_KEY_LEN];
    let data_key = [0xAA; VAULT_KEY_LEN];
    let mut key_buf = master_key;
    let parent = vault
        .seal_and_register(
            SealParams {
                dataset_hash: dataset,
                pcr_binding: pcr,
                max_uses: 2,
                expires_at_tick: 100,
            },
            VAULT_KEY_LEN,
            &mut key_buf,
            &map,
        )
        .unwrap();

    let mut wrapped = crate::zfs_vault::wrap_data_key::<KaniPolicyCipher>(
        &master_key,
        [0x01; 12],
        &dataset,
        &data_key,
    )
    .unwrap();
    let mode = kani::any::<u8>() % 4;
    let mut ctx = VaultCallContext {
        dataset_hash: dataset,
        current_pcr: pcr,
        now_tick: 10,
    };
    let expected_err = match mode {
        0 => {
            ctx.dataset_hash = [0x99; 32];
            VaultError::DatasetMismatch
        }
        1 => {
            ctx.current_pcr.skinit_pcr17_19_digest = None;
            VaultError::PcrMismatch
        }
        2 => {
            ctx.now_tick = 101;
            VaultError::HandleExpired
        }
        _ => {
            wrapped.tag[0] ^= 0x01;
            VaultError::AuthFailed
        }
    };

    assert_eq!(
        vault.unwrap_data_key(parent, ctx, wrapped, &map),
        Err(expected_err)
    );
    assert_eq!(vault.active_slots(), 1);
}

#[kani::proof]
fn kani_hvci_all_code_page_states_wx_safe() {
    let state = match kani::any::<u8>() % 5 {
        0 => CodePageState::KernelTextRxImmutable,
        1 => CodePageState::DataNx,
        2 => CodePageState::DynamicStagingRwNx,
        3 => CodePageState::DynamicSealedRx,
        _ => CodePageState::Quarantined,
    };
    let perm = state.perm();
    assert!(perm.is_wx_safe());
    assert!(!(perm.allows(AccessKind::Write) && perm.allows(AccessKind::Execute)));
}

#[kani::proof]
#[kani::unwind(36)]
fn kani_hvci_split_seal_quarantine_wx_and_gmet_invariants() {
    let pki = [0x66u8; 32];
    let img = [0x77u8; 32];
    let arch = any_arch();
    let caps = ExecModeCaps {
        amd_gmet: kani::any(),
        intel_mbec: kani::any(),
        arm64_stage2_xn: kani::any(),
    };
    let mut engine = HvciPolicyEngine::<2, 1>::new(arch, caps, pki, DriverBlocklist::new());
    let base_gpa: u64 = 0x4000_0000;
    let dyn_gpa = base_gpa + PAGE_SIZE;
    assert!(engine.register_data_nx(base_gpa, PageSize::MiB2).is_ok());
    assert!(engine.split_hugepage_for_dynamic(dyn_gpa).is_ok());

    let guest_cr3: u64 = kani::any();
    let exec_priv = any_exec_priv();
    assert_eq!(
        engine.check_access(dyn_gpa, AccessKind::Execute, exec_priv, guest_cr3),
        Err(TrapReason::Npf)
    );

    let v = KaniStubVerifier {
        verdict: SigVerification {
            status: SigStatus::Valid,
            keyring: KeyringOrigin::SproutSbctl,
            signer_digest: pki,
            image_sha256: img,
        },
    };
    assert!(
        engine
            .seal_dynamic_code(VtlId::Vtl1, dyn_gpa, img, &[], &v)
            .is_ok()
    );
    let sealed = engine.region_for_gpa(dyn_gpa).unwrap();
    assert_eq!(sealed.state, CodePageState::DynamicSealedRx);
    assert!(sealed.perm().is_wx_safe());
    assert_eq!(
        engine.check_access(dyn_gpa, AccessKind::Write, exec_priv, guest_cr3),
        Err(TrapReason::Npf)
    );
    let exec_res = engine.check_access(dyn_gpa, AccessKind::Execute, exec_priv, guest_cr3);
    if exec_priv == ExecPriv::User {
        assert_eq!(exec_res, Err(TrapReason::Npf));
    } else {
        assert_eq!(exec_res, Ok(CodePageState::DynamicSealedRx));
    }

    let q_caller = any_vtl();
    let q_res = engine.quarantine_region(q_caller, dyn_gpa);
    if q_caller == VtlId::Vtl0 {
        assert_eq!(q_res, Err(HvciError::UnauthorizedVtl));
        assert_eq!(
            engine.region_for_gpa(dyn_gpa).unwrap().state,
            CodePageState::DynamicSealedRx
        );
    } else {
        assert!(q_res.is_ok());
        assert_eq!(
            engine.region_for_gpa(dyn_gpa).unwrap().state,
            CodePageState::Quarantined
        );
        assert_eq!(
            engine.check_access(dyn_gpa, AccessKind::Execute, exec_priv, guest_cr3),
            Err(TrapReason::Npf)
        );
    }
    assert!(engine.invariants_hold());
}

#[kani::proof]
#[kani::unwind(36)]
fn kani_hvci_quarantine_data_and_vram_preserves_invariants() {
    let mut engine = HvciPolicyEngine::<2, 1>::new(
        VsmArch::AmdSvm,
        ExecModeCaps::amd_zen5_gmet(),
        [0x88; 32],
        DriverBlocklist::new(),
    );
    let is_vram = kani::any::<bool>();
    let page_size = any_page_size();
    let gpa: u64 = 0x8000_0000;
    if is_vram {
        assert!(engine.register_vram_bar_nx(gpa, page_size).is_ok());
    } else {
        assert!(engine.register_data_nx(gpa, page_size).is_ok());
    }

    let caller = any_vtl();
    let res = engine.quarantine_region(caller, gpa);
    let access = any_access_kind();
    let exec_priv = any_exec_priv();
    let guest_cr3: u64 = kani::any();

    if caller == VtlId::Vtl0 {
        assert_eq!(res, Err(HvciError::UnauthorizedVtl));
        assert_eq!(
            engine.region_for_gpa(gpa).unwrap().state,
            CodePageState::DataNx
        );
    } else {
        assert!(res.is_ok());
        assert_eq!(
            engine.region_for_gpa(gpa).unwrap().state,
            CodePageState::Quarantined
        );
        assert_eq!(
            engine.check_access(gpa, access, exec_priv, guest_cr3),
            Err(TrapReason::Npf)
        );
    }
    if is_vram && page_size.is_huge() {
        assert!(engine.region_for_gpa(gpa).unwrap().hugepage_preserved());
    }
    assert!(engine.invariants_hold());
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

impl EnclaveCrypto for KaniPolicyCipher {
    fn mac(
        key: &[u8; ENCLAVE_KEY_LEN],
        secret_class: u8,
        message: &[u8],
        out_tag: &mut [u8; ENCLAVE_TAG_LEN],
    ) -> Result<(), EnclaveError> {
        let mut i = 0;
        while i < ENCLAVE_TAG_LEN {
            let m = if i < message.len() { message[i] } else { 0 };
            out_tag[i] = key[i] ^ secret_class ^ m ^ 0x5C;
            i += 1;
        }
        Ok(())
    }
}

fn any_secret_class() -> SecretClass {
    match kani::any::<u8>() & 3 {
        0 => SecretClass::ZfsWrapKey,
        1 => SecretClass::Tpm2HmacKey,
        2 => SecretClass::SshFido2Token,
        _ => SecretClass::SwapEphemeralKey,
    }
}

fn any_load_kind() -> LoadKind {
    match kani::any::<u8>() & 3 {
        0 => LoadKind::Executable,
        1 => LoadKind::SharedLibrary,
        2 => LoadKind::DynamicDlopen,
        _ => LoadKind::LdPreload,
    }
}

fn any_introspection_op() -> IntrospectionOp {
    match kani::any::<u8>() {
        0 => IntrospectionOp::Ptrace,
        1 => IntrospectionOp::ProcessVmReadv,
        2 => IntrospectionOp::ProcessVmWritev,
        3 => IntrospectionOp::ProcMemOpen,
        4 => IntrospectionOp::ProcMemRead,
        _ => IntrospectionOp::ProcMemWrite,
    }
}

fn any_mem_mutation_op() -> MemMutationOp {
    match kani::any::<u8>() {
        0 => MemMutationOp::Unmap,
        1 => MemMutationOp::Remap,
        2 => MemMutationOp::ProtectRelax,
        3 => MemMutationOp::WriteProtectClear,
        4 => MemMutationOp::ExecEnable,
        _ => MemMutationOp::MadviseDontNeed,
    }
}

#[kani::proof]
fn kani_enclave_wire_handle_rejects_truncation_and_mutation() {
    let valid = EnclaveKeyHandle {
        enclave_id: EnclaveId {
            slot: 0,
            generation: 1,
        },
        slot: 0,
        generation: 1,
        secret_class: any_secret_class(),
        allowed_ops: KeyOpMask::SIGN_ONLY,
        max_uses: 4,
        expires_at_tick: 100,
    };
    let wire = valid.to_bytes();
    assert_eq!(EnclaveKeyHandle::from_bytes(&wire), Ok(valid));

    let mut mutated = wire;
    let idx = (kani::any::<u8>() as usize) % ENCLAVE_HANDLE_WIRE_LEN;
    let flip = kani::any::<u8>() | 1;
    mutated[idx] ^= flip;
    if let Ok(decoded) = EnclaveKeyHandle::from_bytes(&mutated) {
        assert_ne!(decoded, valid);
    }

    let trunc = (kani::any::<u8>() as usize) % ENCLAVE_HANDLE_WIRE_LEN;
    assert_eq!(
        EnclaveKeyHandle::from_bytes(&wire[..trunc]),
        Err(EnclaveError::MalformedFrame)
    );
}

#[kani::proof]
#[kani::unwind(34)]
fn kani_enclave_cross_enclave_class_and_op_rejected() {
    let mut map = VsmMemoryMap::<1>::new();
    let enclave_hpa: u64 = 0x7000_0000;
    assert!(
        map.register_frame(enclave_hpa, PageOwner::Vtl1Private)
            .is_ok()
    );

    let mut rt: VbsEnclaveRuntime<2, 1, 20, KaniPolicyCipher> =
        VbsEnclaveRuntime::new(enclave_hpa, PAGE_SIZE, &map).unwrap();
    let enc_a = rt.create_enclave([0x11; 32], &map).unwrap();
    let enc_b = rt.create_enclave([0x22; 32], &map).unwrap();

    let class = any_secret_class();
    let mut secret = [0xA3; ENCLAVE_KEY_LEN];
    let valid = rt
        .provision_key(
            ProvisionParams {
                enclave_id: enc_a,
                secret_class: class,
                allowed_ops: KeyOpMask::SIGN_ONLY,
                max_uses: 4,
                expires_at_tick: 100,
            },
            &mut secret,
            &map,
        )
        .unwrap();
    assert!(secret.iter().all(|&b| b == 0));

    let msg = BoundedBytes::<20>::from_slice(b"m").unwrap();
    assert_eq!(
        rt.sign(enc_b, valid, class, 1, msg, &map),
        Err(EnclaveError::CrossEnclaveHandle)
    );
    assert_eq!(
        rt.seal(
            enc_a,
            valid,
            class,
            1,
            [0; ENCLAVE_NONCE_LEN],
            [0; 32],
            msg,
            &map,
        ),
        Err(EnclaveError::OperationNotPermitted)
    );
    let other_class = any_secret_class();
    if other_class != class {
        assert_eq!(
            rt.sign(enc_a, valid, other_class, 1, msg, &map),
            Err(EnclaveError::SecretClassMismatch)
        );
    }
    let mut forged = valid;
    forged.max_uses = 99;
    assert_eq!(
        rt.sign(enc_a, forged, class, 1, msg, &map),
        Err(EnclaveError::HandleMetadataMismatch)
    );
}

#[kani::proof]
#[kani::unwind(50)]
fn kani_enclave_rpc_zero_key_leakage_and_scrub() {
    let mut map = VsmMemoryMap::<4>::new();
    let enclave_hpa: u64 = 0x7100_0000;
    let bounce_hpa: u64 = 0x7100_1000;
    let req_gpa: u64 = 0x7100_2000;
    let resp_gpa: u64 = 0x7100_3000;
    assert!(
        map.register_frame(enclave_hpa, PageOwner::Vtl1Private)
            .is_ok()
    );
    assert!(
        map.register_frame(bounce_hpa, PageOwner::BounceShared)
            .is_ok()
    );
    assert!(map.register_frame(req_gpa, PageOwner::Vtl0Ram).is_ok());
    assert!(map.register_frame(resp_gpa, PageOwner::Vtl0Ram).is_ok());

    let mut rt: VbsEnclaveRuntime<1, 1, 48, KaniPolicyCipher> =
        VbsEnclaveRuntime::new(enclave_hpa, PAGE_SIZE, &map).unwrap();
    let mut ch = BounceChannel::<48>::new(
        48,
        DEFAULT_BOUNCE_ALIGN,
        PhysRange::new(bounce_hpa, 48).unwrap(),
        &map,
    )
    .unwrap();
    let enc = rt.create_enclave([0x55; 32], &map).unwrap();

    let key_byte: u8 = kani::any();
    let secret = [key_byte; ENCLAVE_KEY_LEN];
    let hdr = VmcallRequestHeader {
        id: VmcallId::ZfsVaultRpc,
        req_gpa,
        req_len: ENCLAVE_KEY_LEN,
        resp_gpa,
        resp_cap: ENCLAVE_HANDLE_WIRE_LEN,
    };
    ch.begin_vmcall(VtlId::Vtl0, hdr, &secret, &map).unwrap();

    let resp = rt
        .dispatch_bounce(
            EnclaveRpc::ProvisionKey {
                params: ProvisionParams {
                    enclave_id: enc,
                    secret_class: SecretClass::ZfsWrapKey,
                    allowed_ops: KeyOpMask::UNWRAP_AND_SEAL,
                    max_uses: 4,
                    expires_at_tick: 100,
                },
                key_len: ENCLAVE_KEY_LEN,
            },
            &mut ch,
            &map,
        )
        .unwrap();

    // Ingress bounce buffer is always zeroized before returning.
    let req_raw = ch.request_buf_raw();
    let mut i = 0;
    while i < req_raw.len() {
        assert_eq!(req_raw[i], 0);
        i += 1;
    }

    let handle = match resp {
        EnclaveResponse::Provisioned { handle } => handle,
        _ => panic!("expected Provisioned"),
    };
    // Response wire payload contains only the serialized opaque handle.
    let expected_wire = handle.to_bytes();
    let resp_raw = ch.response_buf_raw();
    let mut j = 0;
    while j < ENCLAVE_HANDLE_WIRE_LEN {
        assert_eq!(resp_raw[j], expected_wire[j]);
        j += 1;
    }
    assert_eq!(
        EnclaveKeyHandle::from_bytes(&resp_raw[..ENCLAVE_HANDLE_WIRE_LEN]),
        Ok(handle)
    );
}

#[kani::proof]
#[kani::unwind(34)]
fn kani_enclave_teardown_zeroizes_and_blocks_handle() {
    let mut map = VsmMemoryMap::<1>::new();
    let enclave_hpa: u64 = 0x7200_0000;
    assert!(
        map.register_frame(enclave_hpa, PageOwner::Vtl1Private)
            .is_ok()
    );
    let mut rt: VbsEnclaveRuntime<2, 1, 20, KaniPolicyCipher> =
        VbsEnclaveRuntime::new(enclave_hpa, PAGE_SIZE, &map).unwrap();

    let enc_a = rt.create_enclave([0x01; 32], &map).unwrap();
    let enc_b = rt.create_enclave([0x02; 32], &map).unwrap();

    let mut key_a = [0xD1; ENCLAVE_KEY_LEN];
    let handle_a = rt
        .provision_key(
            ProvisionParams {
                enclave_id: enc_a,
                secret_class: SecretClass::SshFido2Token,
                allowed_ops: KeyOpMask::SIGN_ONLY,
                max_uses: 2,
                expires_at_tick: 50,
            },
            &mut key_a,
            &map,
        )
        .unwrap();

    assert_eq!(rt.teardown_enclave(enc_a, &map), Ok(1));
    assert!(!rt.slot_is_active(handle_a.slot));
    let stored_a = rt.slot_key_raw(handle_a.slot).unwrap();
    let mut i = 0;
    while i < ENCLAVE_KEY_LEN {
        assert_eq!(stored_a[i], 0);
        i += 1;
    }
    assert_eq!(
        rt.revoke(enc_a, handle_a, SecretClass::SshFido2Token, &map),
        Err(EnclaveError::EnclaveTerminated)
    );
    assert_eq!(rt.active_enclaves(), 1);
    assert_ne!(enc_a, enc_b);
    let _ = UnwrapChildPolicy {
        allowed_ops: KeyOpMask::SEAL_ONLY,
        max_uses: 1,
        expires_at_tick: 10,
    };
}

#[kani::proof]
#[kani::unwind(34)]
fn kani_enclave_revoke_zeroizes_and_rejects_replay() {
    let mut map = VsmMemoryMap::<1>::new();
    let enclave_hpa: u64 = 0x7300_0000;
    assert!(
        map.register_frame(enclave_hpa, PageOwner::Vtl1Private)
            .is_ok()
    );
    let mut rt: VbsEnclaveRuntime<1, 1, 20, KaniPolicyCipher> =
        VbsEnclaveRuntime::new(enclave_hpa, PAGE_SIZE, &map).unwrap();

    let enc = rt.create_enclave([0x44; 32], &map).unwrap();
    let mut key = [kani::any::<u8>(); ENCLAVE_KEY_LEN];
    let handle = rt
        .provision_key(
            ProvisionParams {
                enclave_id: enc,
                secret_class: SecretClass::SwapEphemeralKey,
                allowed_ops: KeyOpMask::SEAL_ONLY,
                max_uses: 2,
                expires_at_tick: 50,
            },
            &mut key,
            &map,
        )
        .unwrap();

    assert!(
        rt.revoke(enc, handle, SecretClass::SwapEphemeralKey, &map)
            .is_ok()
    );
    assert!(!rt.slot_is_active(handle.slot));
    let stored = rt.slot_key_raw(handle.slot).unwrap();
    let mut i = 0;
    while i < ENCLAVE_KEY_LEN {
        assert_eq!(stored[i], 0);
        i += 1;
    }
    assert_eq!(
        rt.revoke(enc, handle, SecretClass::SwapEphemeralKey, &map),
        Err(EnclaveError::InvalidHandle)
    );
}

#[kani::proof]
#[kani::unwind(36)]
fn kani_lsa_guard_denies_introspection_and_unsigned_loads() {
    let pki_byte: u8 = 0x5A;
    let hash_byte: u8 = 0xC3;
    let pki = [pki_byte; 32];
    let hash = [hash_byte; 32];

    let mut guard = LsaDaemonGuard::<2, 2>::new();
    let protected_pid: u32 = 42;
    assert!(guard.protect_daemon(protected_pid, pki).is_ok());

    let caller_pid: u32 = kani::any();
    let op = any_introspection_op();
    let introspect = guard.check_introspection(caller_pid, protected_pid, op);
    if caller_pid != protected_pid {
        assert_eq!(introspect, Err(LsaGuardError::IntrospectionDenied));
    } else {
        assert_eq!(introspect, Ok(()));
    }

    let kind = any_load_kind();
    let status = any_sig_status();
    let keyring = any_keyring();
    let signer_byte: u8 = kani::any();
    let verdict_hash_byte: u8 = kani::any();
    let has_sig: bool = kani::any();
    let v = KaniStubVerifier {
        verdict: SigVerification {
            status,
            keyring,
            signer_digest: [signer_byte; 32],
            image_sha256: [verdict_hash_byte; 32],
        },
    };
    let sig: &[u8] = if has_sig { b"s" } else { b"" };
    let res = guard.check_load(protected_pid, kind, &hash, sig, &v);

    if kind == LoadKind::LdPreload {
        assert_eq!(res, Err(LsaGuardError::LdPreloadDenied));
    } else if !has_sig || status != SigStatus::Valid || verdict_hash_byte != hash_byte {
        assert!(res.is_err());
    } else if keyring != KeyringOrigin::SproutSbctl || signer_byte != pki_byte {
        assert_eq!(res, Err(LsaGuardError::UntrustedSigner));
    } else {
        assert_eq!(res, Ok(()));
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_lsa_guard_mseal_monotonic_and_denies_mutations() {
    let mut guard = LsaDaemonGuard::<1, 1>::new();
    let pid: u32 = 9;
    assert!(guard.protect_daemon(pid, [0x77; 32]).is_ok());

    let seal_start: u64 = 0x0040_0000;
    let seal_len: u64 = PAGE_SIZE * 2;
    assert!(guard.seal_region(pid, seal_start, seal_len).is_ok());
    assert!(guard.is_range_sealed(pid, seal_start, PAGE_SIZE));

    // Re-sealing the same region stays sealed (idempotent monotonic latch).
    assert!(guard.seal_region(pid, seal_start, seal_len).is_ok());
    assert!(guard.is_range_sealed(pid, seal_start, seal_len));

    let page_off = (kani::any::<u8>() & 3) as u64;
    let addr = seal_start + page_off * PAGE_SIZE;
    let op = any_mem_mutation_op();
    let res = guard.check_mem_mutation(pid, addr, PAGE_SIZE, op);
    if page_off < 2 {
        assert_eq!(res, Err(LsaGuardError::MemorySealed));
    } else {
        assert_eq!(res, Ok(()));
    }

    let prot = ProtFlags {
        read: kani::any(),
        write: kani::any(),
        exec: kani::any(),
    };
    let mp = guard.check_mprotect(pid, addr, PAGE_SIZE, prot);
    if page_off < 2 {
        assert_eq!(mp, Err(LsaGuardError::MemorySealed));
    } else if prot.write && prot.exec {
        assert_eq!(mp, Err(LsaGuardError::WxTransitionDenied));
    } else {
        assert_eq!(mp, Ok(()));
    }
    assert!(guard.invariants_hold());
}

// ---------------------------------------------------------------------------
// M8.6d: DMA protection, SBAT blocklist, Kernel CET & AMD SKINIT DRTM proofs
// ---------------------------------------------------------------------------

/// Lightweight injective-byte `DrtmHash` strictly for bounded Kani state-machine proofs,
/// avoiding bit-blasting 64 SHA-256 compression rounds per extend (NIST vectors are verified
/// in unit tests).
struct KaniDrtmHash;

impl DrtmHash for KaniDrtmHash {
    fn hash_bytes(input: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        if !input.is_empty() {
            out[0] = input[0];
        }
        if input.len() > 1 {
            out[1] = input[1];
        }
        if input.len() > 2 {
            out[2] = input[2];
        }
        if input.len() > 3 {
            out[3] = input[3];
        }
        out[31] = input.len() as u8;
        out
    }

    fn extend(current: &[u8; 32], measurement: &[u8; 32]) -> [u8; 32] {
        [
            current[0] ^ measurement[0] ^ 0x5A,
            current[1] ^ measurement[1] ^ 0xA5,
            current[2] ^ measurement[2] ^ 0x3C,
            current[3] ^ measurement[3] ^ 0xC3,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            current[31] ^ measurement[31],
        ]
    }
}

fn any_dma_device() -> DmaDeviceClass {
    match kani::any::<u8>() & 3 {
        0 => DmaDeviceClass::Pcie,
        1 => DmaDeviceClass::Thunderbolt,
        2 => DmaDeviceClass::Usb4,
        _ => DmaDeviceClass::ProprietaryGpu,
    }
}

fn any_protected_kind() -> ProtectedFrameKind {
    match kani::any::<u8>() & 3 {
        0 => ProtectedFrameKind::L0Hypervisor,
        1 => ProtectedFrameKind::Vtl1Private,
        2 => ProtectedFrameKind::KernelText,
        _ => ProtectedFrameKind::KernelShadowStack,
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_dma_guard_monotonic_lock_and_blocks_protected() {
    let mut map = VsmMemoryMap::<2>::new();
    let priv_hpa: u64 = 0x1000_0000;
    let ram_hpa: u64 = 0x1000_1000;
    assert!(map.register_frame(priv_hpa, PageOwner::Vtl1Private).is_ok());
    assert!(map.register_frame(ram_hpa, PageOwner::Vtl0Ram).is_ok());

    let mut guard = IommuDmaGuard::<2, 2>::new();
    let kind = any_protected_kind();
    let prot_hpa: u64 = 0x2000_0000;
    assert!(guard.protect_range(prot_hpa, PAGE_SIZE, kind).is_ok());

    // Cannot skip Sprout pre-boot lock.
    assert_eq!(
        guard.transition_to_amd_vi(),
        Err(DmaGuardError::InvalidTransition)
    );
    assert!(guard.lock_sprout_preboot().is_ok());
    assert_eq!(guard.lock_state(), IommuLockState::SproutPreBootLocked);
    assert_eq!(guard.unlock(), Err(DmaGuardError::UnlockForbidden));

    assert!(guard.transition_to_amd_vi().is_ok());
    assert_eq!(guard.lock_state(), IommuLockState::RuntimeAmdViLocked);
    assert_eq!(guard.unlock(), Err(DmaGuardError::UnlockForbidden));
    assert_eq!(
        guard.lock_sprout_preboot(),
        Err(DmaGuardError::UnlockForbidden)
    );

    let dev = any_dma_device();
    let is_write: bool = kani::any();
    let target_sel = kani::any::<u8>() & 3;
    let target_hpa = match target_sel {
        0 => prot_hpa,
        1 => priv_hpa,
        _ => ram_hpa,
    };

    let res = guard.check_dma(0x0100, dev, target_hpa, 64, is_write, &map);
    if target_sel == 0 {
        let ev = res.unwrap_err();
        assert_eq!(ev.device_class, dev);
        assert_eq!(ev.reason, DmaFaultReason::ProtectedRegion(kind));
        assert_eq!(guard.total_faults(), 1);
        assert_eq!(guard.audit_len(), 1);
    } else if target_sel == 1 {
        let ev = res.unwrap_err();
        assert_eq!(ev.reason, DmaFaultReason::VsmPrivateFrame);
        assert_eq!(guard.total_faults(), 1);
    } else {
        assert!(res.is_ok());
        assert_eq!(guard.total_faults(), 0);
    }
}

#[kani::proof]
#[kani::unwind(34)]
fn kani_dma_sbat_blocklist_revokes_all_dimensions() {
    let bad_hash = [0xDE; 32];
    let bad_serial: u64 = 0x99;
    let bad_build = [0xFE; 16];
    let min_epoch: u32 = 5;

    let mut sbat = SbatDriverBlocklist::<1, 1, 1>::new(min_epoch);
    assert!(sbat.revoke_sha256(bad_hash).is_ok());
    assert!(sbat.revoke_serial(bad_serial).is_ok());
    assert!(sbat.revoke_build_id(bad_build).is_ok());
    assert!(sbat.raise_min_epoch(4).is_err());

    let hash_bad: bool = kani::any();
    let serial: u64 = if kani::any() { bad_serial } else { 0x11 };
    let epoch: u32 = kani::any::<u8>() as u32;
    let build_bad: bool = kani::any();

    let meta = SbatDriverMetadata {
        sha256: if hash_bad { bad_hash } else { [0x11; 32] },
        signer_serial: serial,
        version_epoch: epoch,
        build_id: if build_bad { bad_build } else { [0x22; 16] },
    };

    let res = sbat.check_driver(&meta);
    if hash_bad {
        assert_eq!(res, Err(SbatRevocationReason::Sha256Blocklisted));
    } else if serial == bad_serial {
        assert_eq!(res, Err(SbatRevocationReason::SignerSerialRevoked));
    } else if epoch < min_epoch {
        assert_eq!(
            res,
            Err(SbatRevocationReason::EpochTooOld {
                driver_epoch: epoch,
                min_epoch,
            })
        );
    } else if build_bad {
        assert_eq!(res, Err(SbatRevocationReason::BuildIdRevoked));
    } else {
        assert_eq!(res, Ok(()));
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_dma_kernel_cet_pin_and_shadow_stack_wp() {
    let base_cr4: u64 = kani::any::<u64>() | CR4_CET;
    let base_s_cet: u64 = (kani::any::<u64>() | REQUIRED_S_CET_BITS) & !S_CET_WR_SHSTK_EN;
    let mut cet = KernelCetGuard::<1>::new();

    let new_cr4: u64 = kani::any();
    let new_s_cet: u64 = kani::any();
    let vtl = any_vtl();

    // Unlocked writes fail closed.
    assert_eq!(cet.write_cr4(vtl, new_cr4), Err(TrapReason::PinnedCrWrite));
    assert_eq!(
        cet.write_s_cet(vtl, new_s_cet),
        Err(TrapReason::PinnedMsrWrite)
    );

    assert!(cet.lock_from_l0(base_cr4, base_s_cet).is_ok());
    assert!(cet.cet_bits_intact());
    assert_eq!(
        cet.lock_from_l0(base_cr4, base_s_cet),
        Err(CetGuardError::AlreadyLocked)
    );

    let cr_res = cet.write_cr4(vtl, new_cr4);
    if (new_cr4 & CR4_CET) != CR4_CET {
        assert_eq!(cr_res, Err(TrapReason::PinnedCrWrite));
        assert_eq!(cet.cr4(), base_cr4);
    } else {
        assert_eq!(cr_res, Ok(new_cr4));
        assert_eq!(cet.cr4(), new_cr4);
    }

    let msr_res = cet.write_s_cet(vtl, new_s_cet);
    if new_s_cet != base_s_cet {
        assert_eq!(msr_res, Err(TrapReason::PinnedMsrWrite));
    } else {
        assert_eq!(msr_res, Ok(base_s_cet));
    }
    assert_eq!(cet.s_cet(), base_s_cet);

    let ss_gpa: u64 = 0x5000_0000;
    let ss_hpa: u64 = 0x6000_0000;
    assert!(
        cet.register_shadow_stack(VtlId::Vtl1, ss_gpa, ss_hpa, PAGE_SIZE)
            .is_ok()
    );
    let access = any_access_kind();
    let acc_res = cet.check_shadow_stack_access(vtl, ss_gpa + 8, 8, access);
    if access == AccessKind::Execute || (access == AccessKind::Write && vtl == VtlId::Vtl0) {
        assert_eq!(acc_res, Err(TrapReason::Npf));
    } else {
        assert_eq!(acc_res, Ok(()));
    }
    let _ = S_CET_SH_STK_EN | S_CET_ENDBR_EN;
}

#[kani::proof]
fn kani_dma_skinit_drtm_deterministic_and_sensitive() {
    let mut a = AmdSkinitDrtm::<KaniDrtmHash>::new();
    let mut b = AmdSkinitDrtm::<KaniDrtmHash>::new();
    assert!(matches!(a.bank(), Err(DrtmError::NotLaunched)));

    let l0: [u8; 4] = kani::any();
    let vtl1: [u8; 4] = kani::any();
    let bank_a = a.skinit_launch(&l0, &vtl1);
    let bank_b = b.skinit_launch(&l0, &vtl1);
    assert_eq!(bank_a.pcr17[0], bank_b.pcr17[0]);
    assert_eq!(bank_a.pcr17[1], bank_b.pcr17[1]);
    assert_eq!(bank_a.pcr17[2], bank_b.pcr17[2]);
    assert_eq!(bank_a.pcr17[3], bank_b.pcr17[3]);
    assert_eq!(bank_a.pcr17[31], bank_b.pcr17[31]);
    assert_eq!(bank_a.pcr18[0], bank_b.pcr18[0]);
    assert_eq!(bank_a.pcr18[1], bank_b.pcr18[1]);
    assert_eq!(bank_a.pcr18[2], bank_b.pcr18[2]);
    assert_eq!(bank_a.pcr18[3], bank_b.pcr18[3]);
    assert_eq!(bank_a.pcr18[31], bank_b.pcr18[31]);
    assert_eq!(bank_a.pcr19[0], 0);
    assert_eq!(a.extension_count(DrtmPcr::Pcr17), 1);
    assert_eq!(a.extension_count(DrtmPcr::Pcr18), 1);
    assert_eq!(a.extension_count(DrtmPcr::Pcr19), 0);

    // Flipping any byte in L0 changes PCR 17 and leaves PCR 18 untouched.
    let mut l0_mod = l0;
    let flip_idx = (kani::any::<u8>() & 3) as usize;
    let mask = kani::any::<u8>() | 1;
    l0_mod[flip_idx] ^= mask;
    let bank_mod = b.skinit_launch(&l0_mod, &vtl1);
    assert_ne!(bank_mod.pcr17[flip_idx], bank_a.pcr17[flip_idx]);
    assert_eq!(bank_mod.pcr18[0], bank_a.pcr18[0]);
    assert_eq!(bank_mod.pcr18[1], bank_a.pcr18[1]);
    assert_eq!(bank_mod.pcr18[2], bank_a.pcr18[2]);
    assert_eq!(bank_mod.pcr18[3], bank_a.pcr18[3]);
    assert_eq!(bank_mod.pcr18[31], bank_a.pcr18[31]);

    // Extend on PCR 19 increments counter monotonically without altering PCR 17/18.
    let ext = [kani::any::<u8>(); 32];
    assert!(a.extend_pcr(DrtmPcr::Pcr19, &ext).is_ok());
    assert_eq!(a.extension_count(DrtmPcr::Pcr19), 1);
    assert_eq!(a.pcr_value(DrtmPcr::Pcr17).unwrap()[0], bank_a.pcr17[0]);
    assert_eq!(a.pcr_value(DrtmPcr::Pcr18).unwrap()[0], bank_a.pcr18[0]);
    assert_eq!(b.launch_epoch(), 2);
}

// ---------------------------------------------------------------------------
// Wave 19 Track 19H: AMD Zen 5 GMET execute-trap & 2 MiB NPT packing proofs
// ---------------------------------------------------------------------------

#[kani::proof]
fn kani_gmet_npt_encode_decode_wx_and_cpl() {
    let is_2m: bool = kani::any();
    let pfn: u64 = kani::any();
    let hpa = (pfn & 0xFFFF) << if is_2m { 21 } else { 12 };
    let perm = AccessPerm {
        read: kani::any(),
        write: kani::any(),
        exec: kani::any(),
    };
    let exec_perm = Stage2ExecPerm {
        supervisor_exec: kani::any(),
        user_exec: kani::any(),
    };
    let cpl: u8 = kani::any();

    let res = crate::gmet_npt::encode_gmet_npt_entry(hpa, perm, exec_perm, is_2m);
    let any_exec = exec_perm.supervisor_exec || exec_perm.user_exec;
    let user_only = exec_perm.user_exec && !exec_perm.supervisor_exec;
    if !perm.is_wx_safe() || perm.exec != any_exec || user_only {
        assert_eq!(res, Err(VbsError::IsolationViolation));
        return;
    }
    let raw = res.unwrap();
    if !perm.read && !perm.write && !perm.exec {
        assert_eq!(raw, 0);
        assert_eq!(
            crate::gmet_npt::check_gmet_execute_trap(raw, true, cpl),
            Err(TrapReason::Npf)
        );
        return;
    }
    let decoded = crate::gmet_npt::decode_gmet_npt_entry(raw, true);
    assert!(decoded.present);
    assert_eq!(decoded.is_2m, is_2m);
    assert_eq!(decoded.hpa, hpa);
    assert!(decoded.perm.is_wx_safe());
    assert_eq!(decoded.perm.write, perm.write);
    assert_eq!(decoded.exec_perm, exec_perm);

    let gmet_fetch = crate::gmet_npt::check_gmet_execute_trap(raw, true, cpl);
    let expect_ok = if cpl >= 3 {
        exec_perm.user_exec
    } else {
        exec_perm.supervisor_exec
    };
    assert_eq!(gmet_fetch.is_ok(), expect_ok);

    // Without GMET, supervisor-only entries (U=0) trap all CPLs.
    let no_gmet_fetch = crate::gmet_npt::check_gmet_execute_trap(raw, false, cpl);
    if !exec_perm.user_exec {
        assert_eq!(no_gmet_fetch, Err(TrapReason::Npf));
    }
}

#[kani::proof]
fn kani_gmet_erratum_1218_exact() {
    let exit_info1: u64 = kani::any();
    let misc_ctl: u64 = kani::any();
    let guest_cpl: u8 = kani::any();
    let is_sev_es: bool = kani::any();

    let out =
        crate::gmet_npt::normalize_gmet_exit_info1(exit_info1, misc_ctl, guest_cpl, is_sev_es);
    // All bits except PFERR_USER are strictly preserved.
    assert_eq!(
        out & !crate::gmet_npt::PFERR_USER,
        exit_info1 & !crate::gmet_npt::PFERR_USER
    );
    if !is_sev_es
        && (misc_ctl & crate::gmet_npt::SVM_MISC_ENABLE_GMET) != 0
        && (exit_info1 & crate::gmet_npt::PFERR_FETCH) != 0
    {
        assert_eq!((out & crate::gmet_npt::PFERR_USER) != 0, guest_cpl == 3);
    } else {
        assert_eq!(out, exit_info1);
    }
}

#[kani::proof]
fn kani_gmet_packed_subpage_roundtrip_and_isolation() {
    let perm = AccessPerm {
        read: kani::any(),
        write: kani::any(),
        exec: kani::any(),
    };
    let exec_perm = Stage2ExecPerm {
        supervisor_exec: kani::any(),
        user_exec: kani::any(),
    };
    let any_exec = exec_perm.supervisor_exec || exec_perm.user_exec;
    let user_only = exec_perm.user_exec && !exec_perm.supervisor_exec;

    match crate::gmet_npt::PackedSubpagePerm::pack(perm, exec_perm) {
        Ok(packed) => {
            assert!(perm.is_wx_safe());
            assert_eq!(perm.exec, any_exec);
            assert!(!user_only);
            assert_eq!(packed.perm(), perm);
            assert_eq!(packed.exec_perm(), exec_perm);
        }
        Err(err) => {
            assert_eq!(err, VbsError::IsolationViolation);
            assert!(!perm.is_wx_safe() || perm.exec != any_exec || user_only);
        }
    }
}
