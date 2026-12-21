//! Pure-safe `#![no_std]` VBS & VSM (`VTL0` vs `VTL1`) thin-hypervisor isolation policy crate.
//!
//! Provides hardware-neutral policy state machines ready for integration into an L0
//! resident hypervisor (`AMD SVM NPT`, `Intel EPT`, or `ARM64 EL2 Stage-2`):
//! - [`backend`]: arch-neutral [`VsmBackend`] trait, [`VsmArch`], [`VtlId`], [`TrapReason`],
//!   and explicit [`VbsError`].
//! - [`npt`]: dual independent [`Vtl0Npt`] / [`Vtl1Npt`] separation state machine
//!   ([`VsmMemoryMap`]) ensuring `L0Private` and `Vtl1Private` frames are never mapped
//!   into `VTL0` and requiring an explicit L0 wipe step (`Wiping` -> `Free`) on reclaim.
//! - [`vmcall`]: bounded, schema-validated `VMCALL` VTL-switch ABI and single-fetch
//!   [`BounceChannel`] outside `VTL1` private pages (TOCTOU / double-fetch immune).
//! - [`pinned`]: [`PinnedRegGuard`] locking `CR0.WP`, `CR4.SMEP`, `CR4.SMAP`, `CR4.CET`,
//!   `EFER.NXE`, `MSR_LSTAR`, and `MSR_CSTAR` against weakening writes.
//! - [`hvci`]: pure-safe HVCI / KMCI policy engine, NPT `W^X`, AMD Zen 5 `GMET` model,
//!   hugepage preservation, and Vulnerable Driver Blocklist (`M8.6b`).
//! - [`zfs_vault`]: [`Vtl1ZfsKeyVault`] handle-only Moss-ZFS key vault and RPC policy
//!   enforcing `VTL1`-private storage, PCR/dataset binding, lifetime/use bounds, and
//!   ingress bounce scrubbing (`M8.6c.1`).
//! - [`enclave`]: [`VbsEnclaveRuntime`] general-purpose `VTL1` enclave & Credential/Key Guard
//!   runtime managing opaque generation-stamped key handles across secret classes (`M8.6c`).
//! - [`lsa_guard`]: [`LsaDaemonGuard`] pure-safe policy guard for LSA-style protected auth/key
//!   daemons enforcing signed loads, introspection denial, and monotonic `mseal(2)` (`M8.6c`).
//! - [`dma_drtm`]: [`IommuDmaGuard`], [`SbatDriverBlocklist`], [`KernelCetGuard`], and
//!   [`AmdSkinitDrtm`] covering `Sprout` + `AMD-Vi` DMA isolation, SBAT revocation, CET/shadow-stack
//!   pinning, and `AMD SKINIT` TPM2 PCR 17–19 DRTM (`M8.6d`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod backend;
pub mod dma_drtm;
pub mod enclave;
pub mod gmet_npt;
pub mod hvci;
pub mod lsa_guard;
pub mod npt;
pub mod pinned;
pub mod vmcall;
pub mod zfs_vault;

#[cfg(kani)]
mod kani_proofs;

pub use backend::{TrapReason, VbsError, VsmArch, VsmBackend, VtlId};
pub use dma_drtm::{
    AmdSkinitDrtm, CetGuardError, DEFAULT_DMA_AUDIT_CAPACITY, DEFAULT_MAX_DMA_PROTECTED,
    DEFAULT_MAX_REVOKED_BUILDS, DEFAULT_MAX_REVOKED_SERIALS, DEFAULT_MAX_SHADOW_STACKS,
    DmaDeviceClass, DmaFaultEvent, DmaFaultReason, DmaGuardError, DrtmError, DrtmHash, DrtmPcr,
    IommuDmaGuard, IommuLockState, KernelCetGuard, MSR_S_CET, ProtectedFrameKind,
    REQUIRED_S_CET_BITS, S_CET_ENDBR_EN, S_CET_SH_STK_EN, S_CET_WR_SHSTK_EN, SbatDriverBlocklist,
    SbatDriverMetadata, SbatRevocationReason, Sha256DrtmHash, SkinitPcrBank,
};
pub use enclave::{
    DEFAULT_MAX_ENCLAVE_PAYLOAD, DEFAULT_MAX_ENCLAVE_SLOTS, DEFAULT_MAX_ENCLAVES,
    ENCLAVE_HANDLE_WIRE_LEN, ENCLAVE_KEY_LEN, ENCLAVE_NONCE_LEN, ENCLAVE_REVOKED_WIRE_LEN,
    ENCLAVE_TAG_LEN, EnclaveCrypto, EnclaveError, EnclaveId, EnclaveKeyHandle, EnclaveResponse,
    EnclaveRpc, KeyOp, KeyOpMask, ProvisionParams, SecretClass, UnwrapChildPolicy,
    VbsEnclaveRuntime,
};
pub use gmet_npt::{
    CPUID_8000_000A_EDX_GMET, DecodedNptEntry, GmetHardwareState, GmetHugepage2M, Hugepage2MState,
    NPT_2M_OFFSET_MASK, NPT_2M_PHYS_ADDR_MASK, NPT_2M_SHIFT, NPT_MAX_PHYS_ADDR, NPT_NX,
    NPT_PAGE_SIZE, NPT_PAGES_PER_2M, NPT_PHYS_ADDR_MASK, NPT_PRESENT, NPT_USER, NPT_WRITABLE,
    PFERR_FETCH, PFERR_PRESENT, PFERR_USER, PFERR_WRITE, PackedSubpagePerm, SVM_MISC_ENABLE_GMET,
    SVM_MISC_ENABLE_NP, check_gmet_execute_trap, decode_gmet_npt_entry, encode_gmet_npt_entry,
    is_2m_aligned, normalize_gmet_exit_info1,
};
pub use hvci::{
    CodePageState, DEFAULT_MAX_BLOCKLIST_ENTRIES, DEFAULT_MAX_HVCI_REGIONS, DriverBlocklist,
    ExecModeCaps, ExecPriv, HvciError, HvciPolicyEngine, HvciRegion, KeyringOrigin, PAGE_SIZE_1G,
    PAGE_SIZE_2M, PageSize, RegionKind, SigStatus, SigVerification, SignatureVerifier,
    Stage2ExecModel, Stage2ExecPerm, digests_equal,
};
pub use lsa_guard::{
    DEFAULT_MAX_MSEAL_REGIONS, DEFAULT_MAX_PROTECTED_DAEMONS, IntrospectionOp, LoadKind,
    LsaDaemonGuard, LsaGuardError, MemMutationOp, MsealRegion, ProtFlags,
};
pub use npt::{
    AccessKind, AccessPerm, NptEntry, PAGE_OFFSET_MASK, PAGE_SHIFT, PAGE_SIZE, PageOwner,
    VsmMemoryMap, Vtl0Npt, Vtl1Npt, is_page_aligned, ranges_overlap,
};
pub use pinned::{
    CR0_WP, CR4_CET, CR4_SMAP, CR4_SMEP, EFER_NXE, MSR_CSTAR, MSR_EFER, MSR_LSTAR,
    PINNED_CR0_SECURITY_BITS, PINNED_CR4_SECURITY_BITS, PINNED_EFER_SECURITY_BITS, PinnedCr,
    PinnedMsr, PinnedRegGuard,
};
pub use vmcall::{
    BounceChannel, DEFAULT_BOUNCE_ALIGN, DEFAULT_MAX_BOUNCE_LEN, PhysRange, VmcallId,
    VmcallRequestHeader, VmcallState, zeroize_bytes,
};
pub use zfs_vault::{
    BoundedBytes, DEFAULT_MAX_BLOCK_LEN, DEFAULT_MAX_VAULT_SLOTS, KEY_HANDLE_WIRE_LEN, KeyHandle,
    ModelTestCipher, PcrBinding, REVOKED_WIRE_LEN, SealParams, VAULT_KEY_LEN, VAULT_NONCE_LEN,
    VAULT_TAG_LEN, VaultCallContext, VaultCipher, VaultError, VaultResponse, VaultRpc,
    Vtl1ZfsKeyVault, WrappedKey, wrap_data_key,
};

#[cfg(test)]
mod tests {
    use super::*;

    struct MockBackend {
        arch: VsmArch,
        current: VtlId,
        zeroed_pfns: [Option<u64>; 8],
        zeroed_count: usize,
        tlb_flushes: [Option<VtlId>; 8],
        flush_count: usize,
        traps: [Option<TrapReason>; 8],
        trap_count: usize,
        guard: PinnedRegGuard,
    }

    impl MockBackend {
        fn new(arch: VsmArch) -> Self {
            Self {
                arch,
                current: VtlId::Vtl0,
                zeroed_pfns: [None; 8],
                zeroed_count: 0,
                tlb_flushes: [None; 8],
                flush_count: 0,
                traps: [None; 8],
                trap_count: 0,
                guard: PinnedRegGuard::new(),
            }
        }
    }

    impl VsmBackend for MockBackend {
        fn arch(&self) -> VsmArch {
            self.arch
        }

        fn current_vtl(&self) -> VtlId {
            self.current
        }

        fn enter_vtl(&mut self, target: VtlId) -> Result<(), VbsError> {
            self.current = target;
            Ok(())
        }

        fn invalidate_tlb(&mut self, vtl: VtlId) -> Result<(), VbsError> {
            self.tlb_flushes[self.flush_count] = Some(vtl);
            self.flush_count += 1;
            Ok(())
        }

        fn zero_frame(&mut self, pfn: u64) -> Result<(), VbsError> {
            self.zeroed_pfns[self.zeroed_count] = Some(pfn);
            self.zeroed_count += 1;
            Ok(())
        }

        fn read_pinned_cr(&self, reg: PinnedCr) -> u64 {
            self.guard.read_cr(reg)
        }

        fn read_pinned_msr(&self, msr: PinnedMsr) -> u64 {
            self.guard.read_msr(msr)
        }

        fn raise_trap(&mut self, reason: TrapReason) {
            self.traps[self.trap_count] = Some(reason);
            self.trap_count += 1;
        }
    }

    #[test]
    fn vtl_other_and_display_formatting() {
        assert_eq!(VtlId::Vtl0.other(), VtlId::Vtl1);
        assert_eq!(VtlId::Vtl1.other(), VtlId::Vtl0);
        assert_eq!(VmcallId::from_raw(0x0001), Ok(VmcallId::Ping));
        assert_eq!(VmcallId::from_raw(0x0010), Ok(VmcallId::VerifyModule));
        assert_eq!(VmcallId::from_raw(0xFFFF), Err(VbsError::InvalidVmcallId));
        assert_eq!(PinnedMsr::from_address(MSR_LSTAR), Some(PinnedMsr::Lstar));
        assert_eq!(PinnedMsr::from_address(MSR_CSTAR), Some(PinnedMsr::Cstar));
        assert_eq!(PinnedMsr::from_address(MSR_EFER), None);
        assert_eq!(PinnedMsr::Lstar.address(), MSR_LSTAR);
        assert_eq!(PinnedMsr::Cstar.address(), MSR_CSTAR);
    }

    #[test]
    fn dual_npt_isolates_l0_and_vtl1_private_frames() {
        let mut map = VsmMemoryMap::<16>::new();
        let l0_hpa = 0x1000_0000;
        let vtl1_hpa = 0x1000_1000;
        let vtl0_hpa = 0x1000_2000;
        let bounce_hpa = 0x1000_3000;

        map.register_frame(l0_hpa, PageOwner::L0Private).unwrap();
        map.register_frame(vtl1_hpa, PageOwner::Vtl1Private)
            .unwrap();
        map.register_frame(vtl0_hpa, PageOwner::Vtl0Ram).unwrap();
        map.register_frame(bounce_hpa, PageOwner::BounceShared)
            .unwrap();

        // Duplicate and unaligned registrations fail closed.
        assert_eq!(
            map.register_frame(l0_hpa, PageOwner::Vtl0Ram),
            Err(VbsError::RangeConflict)
        );
        assert_eq!(
            map.register_frame(0x1000_4001, PageOwner::Vtl0Ram),
            Err(VbsError::UnalignedOrEmpty)
        );
        assert_eq!(
            map.register_frame(0x1000_5000, PageOwner::Wiping),
            Err(VbsError::InvalidTransition)
        );

        // VTL0 can never map L0Private or Vtl1Private frames.
        assert_eq!(
            map.map_vtl0(0x0010_0000, l0_hpa, AccessPerm::RW),
            Err(VbsError::IsolationViolation)
        );
        assert_eq!(
            map.map_vtl0(0x0010_1000, vtl1_hpa, AccessPerm::RO),
            Err(VbsError::IsolationViolation)
        );
        // VTL1 also cannot map L0Private frames.
        assert_eq!(
            map.map_vtl1(0x0010_0000, l0_hpa, AccessPerm::RW),
            Err(VbsError::IsolationViolation)
        );
        // W^X enforced on both NPTs, and BounceShared is strictly non-executable.
        assert_eq!(
            map.map_vtl0(0x0010_2000, vtl0_hpa, AccessPerm::RWX),
            Err(VbsError::IsolationViolation)
        );
        assert_eq!(
            map.map_vtl0(0x0010_3000, bounce_hpa, AccessPerm::RX),
            Err(VbsError::IsolationViolation)
        );
        assert_eq!(
            map.map_vtl1(0x0010_3000, bounce_hpa, AccessPerm::RX),
            Err(VbsError::IsolationViolation)
        );

        // Valid mappings succeed.
        map.map_vtl0(0x0010_2000, vtl0_hpa, AccessPerm::RW).unwrap();
        map.map_vtl0(0x0010_3000, bounce_hpa, AccessPerm::RW)
            .unwrap();
        map.map_vtl1(0x0020_1000, vtl1_hpa, AccessPerm::RX).unwrap();
        map.map_vtl1(0x0020_3000, bounce_hpa, AccessPerm::RW)
            .unwrap();

        // Access checks: VTL0 succeeds on Vtl0Ram/BounceShared, traps NPF on private or wrong perm.
        assert_eq!(
            map.check_vtl_access(VtlId::Vtl0, 0x0010_2040, AccessKind::Write),
            Ok(vtl0_hpa + 0x40)
        );
        assert_eq!(
            map.check_vtl_access(VtlId::Vtl0, 0x0010_2040, AccessKind::Execute),
            Err(TrapReason::Npf)
        );
        assert_eq!(
            map.check_vtl_access(VtlId::Vtl0, 0x0010_0000, AccessKind::Read),
            Err(TrapReason::Npf)
        );
        assert_eq!(
            map.check_vtl_access(VtlId::Vtl0, 0x0020_1000, AccessKind::Read),
            Err(TrapReason::Npf)
        );
        assert_eq!(
            map.check_vtl_access(VtlId::Vtl1, 0x0020_1010, AccessKind::Execute),
            Ok(vtl1_hpa + 0x10)
        );
        assert_eq!(
            map.check_vtl_access(VtlId::Vtl1, 0x0020_1010, AccessKind::Write),
            Err(TrapReason::Npf)
        );
        assert_eq!(map.vtl0_npt().len(), 2);
        assert_eq!(map.vtl1_npt().len(), 2);
        assert!(map.vtl0_isolation_invariant_holds());
    }

    #[test]
    fn frame_reclamation_enforces_wiping_before_free_and_reassign() {
        let mut map = VsmMemoryMap::<8>::new();
        let mut backend = MockBackend::new(VsmArch::AmdSvm);
        let hpa = 0x2000_0000;
        let gpa = 0x0040_0000;

        map.register_frame(hpa, PageOwner::Vtl1Private).unwrap();
        map.map_vtl1(gpa, hpa, AccessPerm::RW).unwrap();

        // Cannot skip Wiping.
        assert_eq!(map.mark_wiped(hpa), Err(VbsError::InvalidTransition));
        assert_eq!(map.finish_reclaim(hpa), Err(VbsError::InvalidTransition));
        assert_eq!(
            map.assign_free_frame(hpa, PageOwner::Vtl0Ram),
            Err(VbsError::InvalidTransition)
        );

        // Full backend-mediated reclaim sequence.
        map.reclaim_and_free(hpa, &mut backend).unwrap();
        assert_eq!(map.frame_owner(hpa), Some(PageOwner::Free));
        assert_eq!(backend.zeroed_count, 1);
        assert_eq!(backend.zeroed_pfns[0], Some(hpa >> PAGE_SHIFT));
        assert_eq!(backend.flush_count, 2);
        assert_eq!(backend.tlb_flushes[0], Some(VtlId::Vtl0));
        assert_eq!(backend.tlb_flushes[1], Some(VtlId::Vtl1));
        assert_eq!(
            map.check_vtl_access(VtlId::Vtl1, gpa, AccessKind::Read),
            Err(TrapReason::Npf)
        );

        // After wipe+free, frame can be explicitly reassigned to Vtl0Ram and mapped.
        map.assign_free_frame(hpa, PageOwner::Vtl0Ram).unwrap();
        map.map_vtl0(gpa, hpa, AccessPerm::RW).unwrap();
        assert_eq!(
            map.check_vtl_access(VtlId::Vtl0, gpa, AccessKind::Write),
            Ok(hpa)
        );
        assert!(map.vtl0_isolation_invariant_holds());
    }

    #[test]
    fn vmcall_bounce_validates_bounds_non_overlap_and_single_fetch() {
        let mut map = VsmMemoryMap::<8>::new();
        let l0_hpa = 0x3000_0000;
        let vtl1_hpa = 0x3000_1000;
        let bounce_hpa = 0x3000_2000;
        let req_gpa = 0x3000_3000;
        let resp_gpa = 0x3000_4000;

        map.register_frame(l0_hpa, PageOwner::L0Private).unwrap();
        map.register_frame(vtl1_hpa, PageOwner::Vtl1Private)
            .unwrap();
        map.register_frame(bounce_hpa, PageOwner::BounceShared)
            .unwrap();
        map.register_frame(req_gpa, PageOwner::Vtl0Ram).unwrap();
        map.register_frame(resp_gpa, PageOwner::Vtl0Ram).unwrap();

        // Bounce channel cannot overlap L0Private or Vtl1Private.
        assert_eq!(
            BounceChannel::<64>::new(
                64,
                DEFAULT_BOUNCE_ALIGN,
                PhysRange::new(l0_hpa, 64).unwrap(),
                &map,
            ),
            Err(VbsError::IsolationViolation)
        );
        assert_eq!(
            BounceChannel::<64>::new(
                64,
                DEFAULT_BOUNCE_ALIGN,
                PhysRange::new(vtl1_hpa, 64).unwrap(),
                &map,
            ),
            Err(VbsError::IsolationViolation)
        );

        let mut ch = BounceChannel::<64>::new(
            32,
            DEFAULT_BOUNCE_ALIGN,
            PhysRange::new(bounce_hpa, 64).unwrap(),
            &map,
        )
        .unwrap();

        // Oversized payload rejected.
        let big_hdr = VmcallRequestHeader {
            id: VmcallId::VerifyModule,
            req_gpa,
            req_len: 33,
            resp_gpa,
            resp_cap: 16,
        };
        assert_eq!(
            ch.begin_vmcall(VtlId::Vtl0, big_hdr, &[0u8; 33], &map),
            Err(VbsError::PayloadTooLarge)
        );

        // Overlapping request buffer with Vtl1Private rejected.
        let overlap_hdr = VmcallRequestHeader {
            id: VmcallId::VerifyModule,
            req_gpa: vtl1_hpa,
            req_len: 8,
            resp_gpa,
            resp_cap: 8,
        };
        assert_eq!(
            ch.begin_vmcall(VtlId::Vtl0, overlap_hdr, &[1u8; 8], &map),
            Err(VbsError::Trap(TrapReason::BounceViolation))
        );

        // Unaligned response buffer rejected.
        let unaligned_hdr = VmcallRequestHeader {
            id: VmcallId::Ping,
            req_gpa,
            req_len: 4,
            resp_gpa: resp_gpa + 2,
            resp_cap: 8,
        };
        assert_eq!(
            ch.begin_vmcall(VtlId::Vtl0, unaligned_hdr, b"ping", &map),
            Err(VbsError::Trap(TrapReason::BounceViolation))
        );

        // Wrong caller VTL rejected.
        let valid_hdr = VmcallRequestHeader {
            id: VmcallId::SealPolicy,
            req_gpa,
            req_len: 8,
            resp_gpa,
            resp_cap: 16,
        };
        assert_eq!(
            ch.begin_vmcall(VtlId::Vtl1, valid_hdr, b"policy01", &map),
            Err(VbsError::Trap(TrapReason::InvalidVmcall))
        );

        // Valid single-fetch round-trip: mutating caller buffer after begin_vmcall has no effect.
        let mut caller_req = *b"policy01";
        ch.begin_vmcall(VtlId::Vtl0, valid_hdr, &caller_req, &map)
            .unwrap();
        assert_eq!(ch.state(), VmcallState::RequestCaptured);
        assert_eq!(ch.snapshot_fetches(), 1);
        caller_req.copy_from_slice(b"EVIL9999");

        // Nested begin_vmcall rejected.
        assert_eq!(
            ch.begin_vmcall(VtlId::Vtl0, valid_hdr, b"policy02", &map),
            Err(VbsError::Trap(TrapReason::InvalidVmcall))
        );

        let (id, snap) = ch.enter_vtl1().unwrap();
        assert_eq!(id, VmcallId::SealPolicy);
        assert_eq!(snap, b"policy01");
        assert_eq!(ch.state(), VmcallState::InVtl1);

        // Cannot copy out before VTL1 completion.
        let mut out = [0u8; 16];
        assert_eq!(
            ch.copy_out_response(VtlId::Vtl0, &mut out),
            Err(VbsError::Trap(TrapReason::InvalidVmcall))
        );
        // Oversized response rejected.
        assert_eq!(
            ch.complete_vtl1(VtlId::Vtl1, &[0xAA; 17]),
            Err(VbsError::PayloadTooLarge)
        );
        // VTL0 cannot impersonate VTL1 completion.
        assert_eq!(
            ch.complete_vtl1(VtlId::Vtl0, b"ok"),
            Err(VbsError::Trap(TrapReason::InvalidVmcall))
        );

        ch.complete_vtl1(VtlId::Vtl1, b"sealed-ok").unwrap();
        assert_eq!(ch.state(), VmcallState::ResponseReady);
        let n = ch.copy_out_response(VtlId::Vtl0, &mut out).unwrap();
        assert_eq!(&out[..n], b"sealed-ok");
        assert_eq!(ch.state(), VmcallState::Idle);
        assert_eq!(ch.snapshot_fetches(), 0);
    }

    #[test]
    fn pinned_cr_and_msr_guard_rejects_weakening_writes() {
        let mut guard = PinnedRegGuard::new();
        let base_cr0 = 0x8000_0001 | CR0_WP;
        let base_cr4 = 0x0000_0020 | CR4_SMEP | CR4_SMAP | CR4_CET;
        let base_efer = 0x0000_0500 | EFER_NXE;
        let base_lstar = 0xFFFF_FFFF_8100_0000;
        let base_cstar = 0xFFFF_FFFF_8100_0100;

        // Locking without required security bits fails closed.
        assert_eq!(
            guard.lock_from_l0(
                base_cr0 & !CR0_WP,
                base_cr4,
                base_efer,
                base_lstar,
                base_cstar
            ),
            Err(VbsError::IsolationViolation)
        );
        assert!(!guard.is_locked());

        guard
            .lock_from_l0(base_cr0, base_cr4, base_efer, base_lstar, base_cstar)
            .unwrap();
        assert!(guard.is_locked());
        assert!(guard.security_bits_intact());
        assert_eq!(
            guard.lock_from_l0(base_cr0, base_cr4, base_efer, base_lstar, base_cstar),
            Err(VbsError::AlreadyLocked)
        );

        // Clearing each pinned bit fails and leaves effective value unchanged.
        for (reg, clear_mask, expected) in [
            (PinnedCr::Cr0, CR0_WP, base_cr0),
            (PinnedCr::Cr4, CR4_SMEP, base_cr4),
            (PinnedCr::Cr4, CR4_SMAP, base_cr4),
            (PinnedCr::Cr4, CR4_CET, base_cr4),
            (PinnedCr::Efer, EFER_NXE, base_efer),
        ] {
            assert_eq!(
                guard.write_cr(VtlId::Vtl0, reg, expected & !clear_mask),
                Err(TrapReason::PinnedCrWrite)
            );
            assert_eq!(guard.read_cr(reg), expected);
        }

        // Setting non-pinned bits while keeping pinned bits set is allowed.
        let new_cr4 = base_cr4 | (1 << 7); // PGE
        assert_eq!(
            guard.write_cr(VtlId::Vtl0, PinnedCr::Cr4, new_cr4),
            Ok(new_cr4)
        );
        assert_eq!(guard.read_cr(PinnedCr::Cr4), new_cr4);

        // Altering MSR_LSTAR or MSR_CSTAR fails and leaves values unchanged.
        assert_eq!(
            guard.write_msr(VtlId::Vtl0, PinnedMsr::Lstar, base_lstar + 0x10),
            Err(TrapReason::PinnedMsrWrite)
        );
        assert_eq!(guard.read_msr(PinnedMsr::Lstar), base_lstar);
        assert_eq!(
            guard.write_msr(VtlId::Vtl0, PinnedMsr::Cstar, base_cstar ^ 1),
            Err(TrapReason::PinnedMsrWrite)
        );
        assert_eq!(guard.read_msr(PinnedMsr::Cstar), base_cstar);

        // Writing identical pinned MSR value is a benign no-op.
        assert_eq!(
            guard.write_msr(VtlId::Vtl0, PinnedMsr::Lstar, base_lstar),
            Ok(base_lstar)
        );
        assert!(guard.security_bits_intact());
    }
}

#[cfg(all(test, not(target_os = "none"), not(miri)))]
mod proptest_tests {
    use proptest::prelude::*;

    use super::*;

    fn arb_owner() -> impl Strategy<Value = PageOwner> {
        prop_oneof![
            Just(PageOwner::Free),
            Just(PageOwner::L0Private),
            Just(PageOwner::Vtl1Private),
            Just(PageOwner::Vtl0Ram),
            Just(PageOwner::BounceShared),
        ]
    }

    fn arb_perm() -> impl Strategy<Value = AccessPerm> {
        (any::<bool>(), any::<bool>(), any::<bool>()).prop_map(|(read, write, exec)| AccessPerm {
            read,
            write,
            exec,
        })
    }

    fn arb_access() -> impl Strategy<Value = AccessKind> {
        prop_oneof![
            Just(AccessKind::Read),
            Just(AccessKind::Write),
            Just(AccessKind::Execute),
        ]
    }

    proptest! {
        #[test]
        fn prop_vtl0_never_maps_private_or_rwx(
            owner in arb_owner(),
            perm in arb_perm(),
            access in arb_access(),
            page_idx in 0u64..1024,
            offset in 0u64..PAGE_SIZE,
        ) {
            let mut map = VsmMemoryMap::<4>::new();
            let hpa = 0x4000_0000 + page_idx * PAGE_SIZE;
            let gpa = 0x0080_0000 + page_idx * PAGE_SIZE;
            map.register_frame(hpa, owner).unwrap();

            let res = map.map_vtl0(gpa, hpa, perm);
            let should_reject = owner.is_protected_from_vtl0()
                || !perm.is_wx_safe()
                || (owner == PageOwner::BounceShared && perm.exec);
            if should_reject {
                prop_assert_eq!(res, Err(VbsError::IsolationViolation));
                prop_assert_eq!(
                    map.check_vtl_access(VtlId::Vtl0, gpa + offset, access),
                    Err(TrapReason::Npf)
                );
            } else {
                prop_assert!(res.is_ok());
                let access_res = map.check_vtl_access(VtlId::Vtl0, gpa + offset, access);
                if perm.allows(access) {
                    prop_assert_eq!(access_res, Ok(hpa + offset));
                } else {
                    prop_assert_eq!(access_res, Err(TrapReason::Npf));
                }
            }
            prop_assert!(map.vtl0_isolation_invariant_holds());
        }

        #[test]
        fn prop_pinned_regs_preserve_security_bits(
            base_cr0 in any::<u64>(),
            base_cr4 in any::<u64>(),
            base_efer in any::<u64>(),
            base_lstar in any::<u64>(),
            base_cstar in any::<u64>(),
            write_val in any::<u64>(),
        ) {
            let cr0 = base_cr0 | PINNED_CR0_SECURITY_BITS;
            let cr4 = base_cr4 | PINNED_CR4_SECURITY_BITS;
            let efer = base_efer | PINNED_EFER_SECURITY_BITS;

            let mut guard = PinnedRegGuard::new();
            guard.lock_from_l0(cr0, cr4, efer, base_lstar, base_cstar).unwrap();

            let r0 = guard.write_cr(VtlId::Vtl0, PinnedCr::Cr0, write_val);
            prop_assert_eq!(
                r0.is_ok(),
                (write_val & PINNED_CR0_SECURITY_BITS) == PINNED_CR0_SECURITY_BITS
            );
            let r4 = guard.write_cr(VtlId::Vtl0, PinnedCr::Cr4, write_val);
            prop_assert_eq!(
                r4.is_ok(),
                (write_val & PINNED_CR4_SECURITY_BITS) == PINNED_CR4_SECURITY_BITS
            );
            let re = guard.write_cr(VtlId::Vtl0, PinnedCr::Efer, write_val);
            prop_assert_eq!(
                re.is_ok(),
                (write_val & PINNED_EFER_SECURITY_BITS) == PINNED_EFER_SECURITY_BITS
            );

            let rl = guard.write_msr(VtlId::Vtl0, PinnedMsr::Lstar, write_val);
            prop_assert_eq!(rl.is_ok(), write_val == base_lstar);
            prop_assert_eq!(guard.read_msr(PinnedMsr::Lstar), base_lstar);

            let rc = guard.write_msr(VtlId::Vtl0, PinnedMsr::Cstar, write_val);
            prop_assert_eq!(rc.is_ok(), write_val == base_cstar);
            prop_assert_eq!(guard.read_msr(PinnedMsr::Cstar), base_cstar);

            prop_assert!(guard.security_bits_intact());
        }

        #[test]
        fn prop_bounce_single_fetch_ignores_post_capture_mutation(
            payload in prop::collection::vec(any::<u8>(), 0..=32),
            mut_mask in any::<u8>(),
            response in prop::collection::vec(any::<u8>(), 0..=32),
        ) {
            let mut map = VsmMemoryMap::<8>::new();
            let vtl1_hpa = 0x5000_0000;
            let bounce_hpa = 0x5000_1000;
            let req_gpa = 0x5000_2000;
            let resp_gpa = 0x5000_3000;
            map.register_frame(vtl1_hpa, PageOwner::Vtl1Private).unwrap();
            map.register_frame(bounce_hpa, PageOwner::BounceShared).unwrap();
            map.register_frame(req_gpa, PageOwner::Vtl0Ram).unwrap();
            map.register_frame(resp_gpa, PageOwner::Vtl0Ram).unwrap();

            let mut ch = BounceChannel::<32>::new(
                32,
                DEFAULT_BOUNCE_ALIGN,
                PhysRange::new(bounce_hpa, 64).unwrap(),
                &map,
            )
            .unwrap();

            let mut caller_buf = payload.clone();
            let hdr = VmcallRequestHeader {
                id: VmcallId::VerifyModule,
                req_gpa,
                req_len: caller_buf.len(),
                resp_gpa,
                resp_cap: 32,
            };
            ch.begin_vmcall(VtlId::Vtl0, hdr, &caller_buf, &map).unwrap();
            prop_assert_eq!(ch.snapshot_fetches(), 1);

            for b in caller_buf.iter_mut() {
                *b ^= mut_mask | 1;
            }
            let (_, snap) = ch.enter_vtl1().unwrap();
            prop_assert_eq!(snap, payload.as_slice());

            ch.complete_vtl1(VtlId::Vtl1, &response).unwrap();
            let mut out = [0u8; 32];
            let written = ch.copy_out_response(VtlId::Vtl0, &mut out).unwrap();
            prop_assert_eq!(&out[..written], response.as_slice());
            prop_assert_eq!(ch.state(), VmcallState::Idle);
        }
    }
}
