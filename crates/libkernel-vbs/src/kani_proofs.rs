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
