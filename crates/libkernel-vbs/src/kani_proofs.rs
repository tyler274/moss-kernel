//! Bounded Kani CBMC verification proofs for `libkernel-vbs` (`M8.6a`).
//!
//! Zero `kani::assume` calls: every proof uses total domains or explicit early returns.

use crate::backend::{TrapReason, VbsError, VtlId};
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
