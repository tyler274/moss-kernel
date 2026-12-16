use crate::nested::{
    ALLOWED_NESTED_V_TPR_INT_CTL_MASK, ALLOWED_NESTED_VIRT_EXT_MASK, SvmFeatures,
    merge_vmcb01_to_vmcb02, normalize_tlb_control,
};
use crate::npt::{NPT_PAGE_SIZE, NPT_PTE_NX, NPT_PTE_WRITE, NptPerm, NptSlot, encode_npt_leaf_pte};
use crate::shadow_npt::intersect_perms;
use crate::vmcb::{
    CR0_PE, CR0_PG, EFER_SVME, INTERCEPT_CLGI, INTERCEPT_STGI, INTERCEPT_VMLOAD, INTERCEPT_VMRUN,
    INTERCEPT_VMSAVE, NP_ENABLE_BIT, TLB_CONTROL_DO_NOTHING, TLB_CONTROL_FLUSH_ALL_ASID,
    TLB_CONTROL_FLUSH_ASID, V_GIF_ENABLE_MASK, V_GIF_MASK, VIRTUAL_VMLOAD_VMSAVE_ENABLE_MASK, Vmcb,
    is_canonical_va,
};
use crate::vmexit::VmExitReason;

#[kani::proof]
fn kani_vmcb_layout_and_validation_sound() {
    let mut vmcb = Vmcb::default();
    vmcb.control.guest_asid = kani::any();
    vmcb.control.intercept_misc1 = kani::any();
    vmcb.control.intercept_misc2 = kani::any();
    vmcb.control.iopm_base_pa = kani::any();
    vmcb.control.msrpm_base_pa = kani::any();
    vmcb.control.np_enable = kani::any();
    vmcb.control.ncr3 = kani::any();
    vmcb.save.efer = kani::any();
    vmcb.save.cr0 = kani::any();
    vmcb.save.rip = kani::any();
    vmcb.save.rsp = kani::any();

    if vmcb.validate().is_ok() {
        assert!(vmcb.control.guest_asid != 0);
        assert!((vmcb.save.efer & EFER_SVME) != 0);
        assert!((vmcb.save.cr0 & CR0_PG) == 0 || (vmcb.save.cr0 & CR0_PE) != 0);
        assert!((vmcb.control.np_enable & NP_ENABLE_BIT) == 0 || (vmcb.control.ncr3 & 0xFFF) == 0);
        assert!(is_canonical_va(vmcb.save.rip));
        assert!(is_canonical_va(vmcb.save.rsp));
    }
}

#[kani::proof]
fn kani_npt_slot_containment_and_wx_enforced() {
    let slot = NptSlot {
        slot_id: kani::any(),
        guest_phys_addr: kani::any(),
        memory_size: kani::any(),
        host_phys_base: kani::any(),
    };
    let gpa: u64 = kani::any();
    let perm = NptPerm {
        read: kani::any(),
        write: kani::any(),
        exec: kani::any(),
    };

    if slot.validate().is_ok() {
        if let Some(hpa) = slot.translate_page(gpa) {
            assert!(gpa >= slot.guest_phys_addr);
            assert!(gpa + NPT_PAGE_SIZE <= slot.guest_phys_addr + slot.memory_size);
            assert!(hpa >= slot.host_phys_base);
            assert!(hpa + NPT_PAGE_SIZE <= slot.host_phys_base + slot.memory_size);
            if let Ok(pte) = encode_npt_leaf_pte(hpa, perm) {
                assert!(perm.is_wx_safe());
                assert_eq!(pte & 0x000F_FFFF_FFFF_F000, hpa);
                let is_w = (pte & NPT_PTE_WRITE) != 0;
                let is_x = (pte & NPT_PTE_NX) == 0;
                assert!(!(is_w && is_x));
            } else {
                assert!(!perm.is_wx_safe());
            }
        }
    }
}

#[kani::proof]
fn kani_vmexit_decode_panic_free() {
    let exit_code: u64 = kani::any();
    let info1: u64 = kani::any();
    let info2: u64 = kani::any();
    let next_rip: u64 = kani::any();

    let decoded = VmExitReason::decode(exit_code, info1, info2, next_rip);
    if let VmExitReason::Ioio { size, .. } = decoded {
        assert!(size == 1 || size == 2 || size == 4);
    }
}

#[kani::proof]
fn kani_nested_intercept_merge_dominance_and_caps() {
    let mut vmcb01 = Vmcb::default();
    vmcb01.control.intercept_cr_rw = kani::any();
    vmcb01.control.intercept_dr_rw = kani::any();
    vmcb01.control.intercept_exceptions = kani::any();
    vmcb01.control.intercept_misc1 = kani::any();
    vmcb01.control.intercept_misc2 = kani::any();
    vmcb01.control.intercept_misc3 = kani::any();
    vmcb01.control.tsc_offset = kani::any();
    vmcb01.control.v_tpr_int_ctl = kani::any();

    let mut vmcb12 = Vmcb::default();
    vmcb12.control.intercept_cr_rw = kani::any();
    vmcb12.control.intercept_dr_rw = kani::any();
    vmcb12.control.intercept_exceptions = kani::any();
    vmcb12.control.intercept_misc1 = kani::any();
    vmcb12.control.intercept_misc2 = kani::any();
    vmcb12.control.intercept_misc3 = kani::any();
    vmcb12.control.tsc_offset = kani::any();
    vmcb12.control.v_tpr_int_ctl = kani::any();
    vmcb12.control.lbr_virt_enable = kani::any();
    vmcb12.control.avic_apic_bar = kani::any();
    vmcb12.control.guest_pa_of_ghcb = kani::any();
    vmcb12.control.avic_backing_page_ptr = kani::any();
    vmcb12.control.avic_logical_table_ptr = kani::any();
    vmcb12.control.avic_physical_table_ptr = kani::any();
    vmcb12.control.vmsa_ptr = kani::any();

    let shadow_ncr3: u64 = kani::any();
    let l2_asid: u32 = kani::any();
    let tlb_flush: u8 = kani::any();
    let features = SvmFeatures {
        svm_rev: 1,
        nasid: 64,
        np: kani::any(),
        lbr_virt: kani::any(),
        svm_lock: true,
        nrips: kani::any(),
        tsc_rate_msr: true,
        vmcb_clean: true,
        flush_by_asid: kani::any(),
        decode_assists: true,
        pause_filter: false,
        pause_filter_threshold: false,
        v_vmsave_vmload: kani::any(),
        vgif: kani::any(),
    };

    if let Ok(vmcb02) =
        merge_vmcb01_to_vmcb02(&vmcb01, &vmcb12, shadow_ncr3, l2_asid, features, tlb_flush)
    {
        // Intercept dominance: union of L0 and L1 intercepts always preserved.
        assert_eq!(
            vmcb02.control.intercept_cr_rw & vmcb01.control.intercept_cr_rw,
            vmcb01.control.intercept_cr_rw
        );
        assert_eq!(
            vmcb02.control.intercept_misc1 & vmcb01.control.intercept_misc1,
            vmcb01.control.intercept_misc1
        );
        assert_eq!(
            vmcb02.control.intercept_misc1 & vmcb12.control.intercept_misc1,
            vmcb12.control.intercept_misc1
        );
        assert_ne!(vmcb02.control.intercept_misc2 & INTERCEPT_VMRUN, 0);
        // L0 shadow nCR3 & L0 IOPM/MSRPM never replaced by L1 addresses, and
        // AVIC / GHCB / VMSA / upper control bits are strictly zeroed.
        assert_eq!(vmcb02.control.ncr3, shadow_ncr3);
        assert_eq!(vmcb02.control.iopm_base_pa, vmcb01.control.iopm_base_pa);
        assert_eq!(vmcb02.control.msrpm_base_pa, vmcb01.control.msrpm_base_pa);
        assert_eq!(vmcb02.control.avic_apic_bar, 0);
        assert_eq!(vmcb02.control.guest_pa_of_ghcb, 0);
        assert_eq!(vmcb02.control.avic_backing_page_ptr, 0);
        assert_eq!(vmcb02.control.avic_logical_table_ptr, 0);
        assert_eq!(vmcb02.control.avic_physical_table_ptr, 0);
        assert_eq!(vmcb02.control.vmsa_ptr, 0);
        assert_eq!(
            vmcb02.control.v_tpr_int_ctl & !ALLOWED_NESTED_V_TPR_INT_CTL_MASK,
            0
        );
        assert_eq!(
            vmcb02.control.lbr_virt_enable & !ALLOWED_NESTED_VIRT_EXT_MASK,
            0
        );
        // Capability gating for VGIF, V_VMSAVE_VMLOAD, and FLUSH_BY_ASID.
        if !features.vgif {
            assert_eq!(
                vmcb02.control.v_tpr_int_ctl & (V_GIF_ENABLE_MASK | V_GIF_MASK),
                0
            );
            assert_ne!(
                vmcb02.control.intercept_misc2 & (INTERCEPT_STGI | INTERCEPT_CLGI),
                0
            );
        }
        if !features.v_vmsave_vmload {
            assert_eq!(
                vmcb02.control.lbr_virt_enable & VIRTUAL_VMLOAD_VMSAVE_ENABLE_MASK,
                0
            );
            assert_ne!(
                vmcb02.control.intercept_misc2 & (INTERCEPT_VMLOAD | INTERCEPT_VMSAVE),
                0
            );
        }
        if !features.flush_by_asid && tlb_flush != TLB_CONTROL_DO_NOTHING {
            assert_eq!(vmcb02.control.tlb_control, TLB_CONTROL_FLUSH_ALL_ASID);
        } else {
            assert_eq!(
                vmcb02.control.tlb_control,
                normalize_tlb_control(tlb_flush, features.flush_by_asid)
            );
        }
        assert!(vmcb02.control.tlb_control != TLB_CONTROL_FLUSH_ASID || features.flush_by_asid);
    }
}

#[kani::proof]
fn kani_shadow_npt_perm_intersection_and_wx() {
    let l1_perm = NptPerm {
        read: kani::any(),
        write: kani::any(),
        exec: kani::any(),
    };
    let l2_perm = NptPerm {
        read: kani::any(),
        write: kani::any(),
        exec: kani::any(),
    };
    kani::assume(l1_perm.is_wx_safe() && l2_perm.is_wx_safe());

    let eff = intersect_perms(l1_perm, l2_perm);
    assert!(eff.is_wx_safe());
    assert!(!eff.read || (l1_perm.read && l2_perm.read));
    assert!(!eff.write || (l1_perm.write && l2_perm.write));
    assert!(!eff.exec || (l1_perm.exec && l2_perm.exec));

    let hpa: u64 = kani::any();
    if let Ok(pte) = encode_npt_leaf_pte(hpa, eff) {
        let is_w = (pte & NPT_PTE_WRITE) != 0;
        let is_x = (pte & NPT_PTE_NX) == 0;
        assert!(!(is_w && is_x));
    }
}
