//! Pure-safe `#![no_std]` hypervisor & AMD SVM primitives for Moss (`M8a` + `M8.5`).
//!
//! Provides exact AMD APM Vol. 2 `VMCB` layout, `VMEXIT` decoding, 4-level
//! Nested Page Table (`NPT`) guest-physical containment + `W^X` validation,
//! L0->L1->L2 nested SVM `Vmcb12`/`Vmcb02` state + two-level `ShadowNptTable`,
//! Linux KVM ABI descriptors, and concurrent vCPU/slot state coordination.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod kvm_abi;
pub mod nested;
pub mod npt;
pub mod shadow_npt;
pub mod vcpu_sync;
pub mod vmcb;
pub mod vmexit;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;
#[cfg(all(test, not(target_os = "none"), not(loom), not(miri)))]
mod proptest_tests;

/// Errors returned by `libkernel-vmm` validation and mapping operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmmError {
    /// Address or size is not 4 KiB page-aligned, or size is zero.
    UnalignedOrEmpty,
    /// Arithmetic overflow on guest or host physical address range.
    AddressOverflow,
    /// Guest physical slot overlaps an existing slot or slot table is full.
    SlotConflict,
    /// Requested GPA range is not contained within any registered guest slot.
    UnmappedGpa,
    /// Mapping violates `W^X` (simultaneously writable and executable).
    WxViolation,
    /// Invalid `VMCB` control or save-state field.
    InvalidVmcb(&'static str),
    /// Invalid KVM ABI argument or slot index.
    InvalidKvmArg,
}

#[cfg(test)]
mod tests {
    use crate::VmmError;
    use crate::kvm_abi::{KVM_API_VERSION, KvmRun, KvmUserspaceMemoryRegion, exit_reason};
    use crate::npt::{NPT_PAGE_SIZE, NptPerm, NptSlot, NptSpace, npt_indices};
    use crate::vcpu_sync::{VcpuRunCoordinator, VcpuState};
    use crate::vmcb::{CR0_PG, Vmcb};
    use crate::vmexit::{VmExitReason, codes};

    #[test]
    fn vmcb_validation_and_vmexit_decode() {
        let mut vmcb = Vmcb::default();
        assert!(vmcb.validate().is_ok());

        vmcb.control.guest_asid = 0;
        assert!(matches!(vmcb.validate(), Err(VmmError::InvalidVmcb(_))));

        vmcb.control.guest_asid = 1;
        vmcb.save.cr0 = CR0_PG; // PG without PE
        assert!(matches!(vmcb.validate(), Err(VmmError::InvalidVmcb(_))));

        let io = VmExitReason::decode(codes::IOIO, (0x03F8u64 << 16) | (1 << 4), 0, 0x1005);
        assert_eq!(
            io,
            VmExitReason::Ioio {
                port: 0x03F8,
                is_out: true,
                size: 1,
                rep: false,
                str_op: false,
                next_rip: 0x1005,
            }
        );

        let npf = VmExitReason::decode(codes::NPF, 0x12, 0x2000_0000, 0);
        assert_eq!(
            npf,
            VmExitReason::NestedPageFault {
                gpa: 0x2000_0000,
                error_code: 0x12,
                is_write: true,
                is_exec: true,
                is_present: false,
            }
        );
    }

    #[test]
    fn npt_space_and_kvm_abi_smoke() {
        let mut space = NptSpace::new();
        space
            .add_slot(NptSlot {
                slot_id: 0,
                guest_phys_addr: 0x10_0000,
                memory_size: 4 * NPT_PAGE_SIZE,
                host_phys_base: 0x8000_0000,
            })
            .unwrap();
        assert_eq!(
            space.add_slot(NptSlot {
                slot_id: 1,
                guest_phys_addr: 0x20_0000,
                memory_size: NPT_PAGE_SIZE,
                host_phys_base: 0x8000_0000,
            }),
            Err(VmmError::SlotConflict)
        );
        assert_eq!(
            space.map_page(
                0x10_0000,
                NptPerm {
                    read: true,
                    write: true,
                    exec: true,
                }
            ),
            Err(VmmError::WxViolation)
        );
        let m = space.map_page(0x10_1000, NptPerm::RX).unwrap();
        assert_eq!(m.hpa, 0x8000_1000);
        assert_eq!(npt_indices(0x10_1000), (0, 0, 0, 0x101));
        assert!(space.unmap_page(0x10_1000));

        let coord = VcpuRunCoordinator::new();
        let observed = coord.try_enter_guest().unwrap();
        assert_eq!(observed, 1);
        coord.exit_guest(true, observed);
        assert_eq!(coord.state(), VcpuState::Halted);
        assert_eq!(coord.bump_npt_and_kick(), 2);
        assert_eq!(coord.state(), VcpuState::Idle);

        let run = KvmRun::default();
        assert_eq!(run.exit_reason, exit_reason::UNKNOWN);
        let _reg = KvmUserspaceMemoryRegion::default();
        assert_eq!(KVM_API_VERSION, 12);
    }

    #[test]
    fn nested_svm_merge_reflection_and_shadow_npt() {
        use crate::nested::{
            NestedExitDecision, NestedSvmState, SvmFeatures, Vmcb12, classify_nested_exit,
        };
        use crate::shadow_npt::{ShadowNptTable, intersect_perms};
        use crate::vmcb::{
            INTERCEPT_CLGI, INTERCEPT_CPUID, INTERCEPT_HLT, INTERCEPT_STGI, INTERCEPT_VMLOAD,
            INTERCEPT_VMMCALL, INTERCEPT_VMSAVE, TLB_CONTROL_DO_NOTHING,
            TLB_CONTROL_FLUSH_ALL_ASID, TLB_CONTROL_FLUSH_ASID, V_GIF_ENABLE_MASK, V_GIF_MASK,
            VIRTUAL_VMLOAD_VMSAVE_ENABLE_MASK,
        };

        let zen5 = SvmFeatures::from_cpuid(
            1,
            64,
            0,
            (1 << 0) | (1 << 3) | (1 << 5) | (1 << 6) | (1 << 15) | (1 << 16),
        );
        assert!(zen5.np && zen5.nrips && zen5.flush_by_asid && zen5.v_vmsave_vmload && zen5.vgif);

        let mut vmcb01 = Vmcb::default();
        vmcb01.control.guest_asid = 1;
        vmcb01.control.tsc_offset = 1000;
        vmcb01.control.intercept_misc2 &=
            !(INTERCEPT_STGI | INTERCEPT_CLGI | INTERCEPT_VMLOAD | INTERCEPT_VMSAVE);
        vmcb01.control.next_rip = 0x4000_1003;
        vmcb01.save.rip = 0x4000_1000;

        let mut raw12 = Vmcb::default();
        raw12.control.guest_asid = 2;
        raw12.control.tsc_offset = 500;
        raw12.control.intercept_misc1 = INTERCEPT_HLT; // clears CPUID/IOIO/MSR from default, union must keep L0's!
        raw12.control.v_tpr_int_ctl = (1 << 31) | (1 << 30) | V_GIF_ENABLE_MASK | V_GIF_MASK;
        raw12.control.lbr_virt_enable = u64::MAX;
        raw12.control.avic_apic_bar = 0xFEE0_0000;
        raw12.control.guest_pa_of_ghcb = 0x1234_5000;
        raw12.control.avic_backing_page_ptr = 0x1111_0000;
        raw12.control.avic_logical_table_ptr = 0x2222_0000;
        raw12.control.avic_physical_table_ptr = 0x3333_0000;
        raw12.control.vmsa_ptr = 0x4444_0000;
        raw12.save.rip = 0x8000_0000;

        let vmcb12 = Vmcb12::new(0x10_0000, raw12, zen5).unwrap();
        let mut state = NestedSvmState::new(zen5);

        let mut vmcb02 = state
            .enter_l2(&vmcb01, &vmcb12, 0x9000_0000, 3, TLB_CONTROL_FLUSH_ASID)
            .unwrap();
        assert!(state.in_guest_mode);
        assert_eq!(vmcb02.control.tsc_offset, 1500);
        assert_eq!(vmcb02.control.ncr3, 0x9000_0000);
        assert_eq!(vmcb02.control.tlb_control, TLB_CONTROL_FLUSH_ASID);
        // L1 HPA pointers & AVIC/upper control bits stripped:
        assert_eq!(vmcb02.control.avic_apic_bar, 0);
        assert_eq!(vmcb02.control.guest_pa_of_ghcb, 0);
        assert_eq!(vmcb02.control.avic_backing_page_ptr, 0);
        assert_eq!(vmcb02.control.avic_logical_table_ptr, 0);
        assert_eq!(vmcb02.control.avic_physical_table_ptr, 0);
        assert_eq!(vmcb02.control.vmsa_ptr, 0);
        assert_eq!(vmcb02.control.v_tpr_int_ctl & ((1 << 31) | (1 << 30)), 0);
        assert_eq!(vmcb02.control.lbr_virt_enable & !0b11, 0);
        // L0 union intercept dominance preserved:
        assert_ne!(vmcb02.control.intercept_misc1 & INTERCEPT_CPUID, 0);
        assert_ne!(vmcb02.control.intercept_misc1 & INTERCEPT_HLT, 0);
        assert_ne!(vmcb02.control.v_tpr_int_ctl & V_GIF_ENABLE_MASK, 0);
        assert_ne!(
            vmcb02.control.lbr_virt_enable & VIRTUAL_VMLOAD_VMSAVE_ENABLE_MASK,
            0
        );

        // When L0 intercepts STGI/CLGI on a VGIF-capable CPU, vmcb02 clears V_GIF_ENABLE_MASK
        // and reflect_vmexit_to_l1 must not clobber vmcb12's V_GIF_MASK.
        let mut vmcb01_gif_trap = vmcb01;
        vmcb01_gif_trap.control.intercept_misc2 |= INTERCEPT_STGI | INTERCEPT_CLGI;
        let mut gif_state = NestedSvmState::new(zen5);
        let gif02 = gif_state
            .enter_l2(
                &vmcb01_gif_trap,
                &vmcb12,
                0x9000_0000,
                3,
                TLB_CONTROL_FLUSH_ASID,
            )
            .unwrap();
        assert_eq!(
            gif02.control.v_tpr_int_ctl & (V_GIF_ENABLE_MASK | V_GIF_MASK),
            0
        );
        let mut raw12_preserve = raw12;
        gif_state
            .reflect_vmexit_to_l1(&mut vmcb01_gif_trap, &mut raw12_preserve, &gif02)
            .unwrap();
        assert_ne!(raw12_preserve.control.v_tpr_int_ctl & V_GIF_MASK, 0);

        // Capability fallback when VGIF/VLS/FLUSH_BY_ASID are absent:
        let legacy = SvmFeatures::from_cpuid(1, 32, 0, 1 << 0);
        let mut legacy_state = NestedSvmState::new(legacy);
        let legacy02 = legacy_state
            .enter_l2(&vmcb01, &vmcb12, 0x9000_0000, 3, TLB_CONTROL_FLUSH_ASID)
            .unwrap();
        assert_eq!(legacy02.control.tlb_control, TLB_CONTROL_FLUSH_ALL_ASID);
        assert_eq!(
            legacy02.control.v_tpr_int_ctl & (V_GIF_ENABLE_MASK | V_GIF_MASK),
            0
        );
        assert_ne!(
            legacy02.control.intercept_misc2 & (INTERCEPT_STGI | INTERCEPT_CLGI),
            0
        );
        assert_eq!(
            legacy02.control.lbr_virt_enable & VIRTUAL_VMLOAD_VMSAVE_ENABLE_MASK,
            0
        );
        assert_ne!(
            legacy02.control.intercept_misc2 & (INTERCEPT_VMLOAD | INTERCEPT_VMSAVE),
            0
        );

        // Exit routing: NPF missing only in shadow -> HandleInL0; L1-intercepted VMMCALL -> HandleInL0 if L0 also intercepts, or ReflectToL1 if only L1 intercepts:
        assert_eq!(
            classify_nested_exit(
                &vmcb01,
                &raw12,
                VmExitReason::NestedPageFault {
                    gpa: 0x2000,
                    error_code: 0,
                    is_write: false,
                    is_exec: false,
                    is_present: false
                },
                true
            ),
            NestedExitDecision::HandleInL0
        );
        assert_eq!(
            classify_nested_exit(
                &vmcb01,
                &raw12,
                VmExitReason::NestedPageFault {
                    gpa: 0x2000,
                    error_code: 0,
                    is_write: false,
                    is_exec: false,
                    is_present: false
                },
                false
            ),
            NestedExitDecision::ReflectToL1
        );
        let mut vmcb01_no_vmmcall = vmcb01;
        vmcb01_no_vmmcall.control.intercept_misc2 &= !INTERCEPT_VMMCALL;
        assert_eq!(
            classify_nested_exit(&vmcb01_no_vmmcall, &raw12, VmExitReason::Vmmcall, false),
            NestedExitDecision::ReflectToL1
        );

        // Reflect VMEXIT back to L1: updates vmcb12.save, exit fields, GIF=0, advances L1 RIP.
        vmcb02.control.exit_code = codes::HLT;
        vmcb02.control.next_rip = 0x8000_0001;
        vmcb02.save.rax = 0xCAFE_BABE;
        let mut raw12_mut = raw12;
        state
            .reflect_vmexit_to_l1(&mut vmcb01, &mut raw12_mut, &vmcb02)
            .unwrap();
        assert!(!state.in_guest_mode);
        assert!(!state.l1_gif);
        assert_eq!(raw12_mut.control.exit_code, codes::HLT);
        assert_eq!(raw12_mut.control.next_rip, 0x8000_0001);
        assert_eq!(raw12_mut.save.rax, 0xCAFE_BABE);
        assert_eq!(vmcb01.save.rip, 0x4000_1003);

        // Shadow NPT two-level mapping, permission intersection, W^X, sync_with_l0, and TLB flush.
        let mut l0 = NptSpace::new();
        l0.add_slot(NptSlot {
            slot_id: 0,
            guest_phys_addr: 0x20_0000,
            memory_size: 4 * NPT_PAGE_SIZE,
            host_phys_base: 0x1_0000_0000,
        })
        .unwrap();
        l0.map_page(0x20_0000, NptPerm::RO).unwrap();
        l0.map_page(0x20_1000, NptPerm::RX).unwrap();

        let mut shadow = ShadowNptTable::new();
        assert_eq!(
            shadow.map_l2_page(&l0, 0x1000, 0x30_0000, NptPerm::RO),
            Err(VmmError::UnmappedGpa)
        );
        assert_eq!(
            shadow.map_l2_page(
                &l0,
                0x1000,
                0x20_0000,
                NptPerm {
                    read: true,
                    write: true,
                    exec: true,
                }
            ),
            Err(VmmError::WxViolation)
        );
        let s0 = shadow
            .map_l2_page(&l0, 0x1000, 0x20_0000, NptPerm::RW)
            .unwrap();
        assert_eq!(s0.l0_hpa, 0x1_0000_0000);
        // L0 RO ∩ L2 RW = RO (cannot escalate write!).
        assert_eq!(s0.effective_perm, intersect_perms(NptPerm::RO, NptPerm::RW));
        assert_eq!(s0.effective_perm, NptPerm::RO);
        assert_eq!(shadow.consume_tlb_control(true), TLB_CONTROL_FLUSH_ASID);
        assert_eq!(shadow.consume_tlb_control(true), TLB_CONTROL_DO_NOTHING);

        // Unmapping L1 GPA from L0 drops stale shadow entry on sync_with_l0.
        assert!(l0.unmap_page(0x20_0000));
        assert_eq!(shadow.sync_with_l0(&l0), 1);
        assert!(shadow.lookup(0x1000).is_none());
        assert_eq!(
            shadow.consume_tlb_control(false),
            TLB_CONTROL_FLUSH_ALL_ASID
        );
    }
}
