use alloc::collections::BTreeMap;

use proptest::prelude::*;

use crate::VmmError;
use crate::nested::{
    ALLOWED_NESTED_V_TPR_INT_CTL_MASK, ALLOWED_NESTED_VIRT_EXT_MASK, SvmFeatures,
    merge_vmcb01_to_vmcb02,
};
use crate::npt::{NPT_PAGE_SIZE, NPT_PTE_NX, NPT_PTE_WRITE, NptPerm, NptSlot, NptSpace};
use crate::shadow_npt::{ShadowNptTable, intersect_perms};
use crate::vmcb::{INTERCEPT_VMRUN, TLB_CONTROL_DO_NOTHING, TLB_CONTROL_FLUSH_ASID, Vmcb};
use crate::vmexit::VmExitReason;

proptest! {
    #[test]
    fn proptest_npt_space_containment_and_wx(
        slot_gpa_pages in 1u64..1024,
        slot_len_pages in 1u64..64,
        host_base_pages in 1u64..4096,
        offset_pages in 0u64..128,
        write in any::<bool>(),
        exec in any::<bool>(),
    ) {
        let slot = NptSlot {
            slot_id: 0,
            guest_phys_addr: slot_gpa_pages * NPT_PAGE_SIZE,
            memory_size: slot_len_pages * NPT_PAGE_SIZE,
            host_phys_base: host_base_pages * NPT_PAGE_SIZE,
        };
        let mut space = NptSpace::new();
        space.add_slot(slot).unwrap();

        let target_gpa = slot.guest_phys_addr + offset_pages * NPT_PAGE_SIZE;
        let perm = NptPerm { read: true, write, exec };
        let res = space.map_page(target_gpa, perm);

        if write && exec {
            prop_assert_eq!(res, Err(VmmError::WxViolation));
        } else if offset_pages >= slot_len_pages {
            prop_assert_eq!(res, Err(VmmError::UnmappedGpa));
        } else {
            let mapping = res.unwrap();
            prop_assert_eq!(mapping.hpa, slot.host_phys_base + offset_pages * NPT_PAGE_SIZE);
            prop_assert!((mapping.pte & NPT_PTE_WRITE) == 0 || (mapping.pte & NPT_PTE_NX) != 0);
        }
    }

    #[test]
    fn proptest_vmexit_decode_and_vmcb_validate(
        exit_code in any::<u64>(),
        info1 in any::<u64>(),
        info2 in any::<u64>(),
        next_rip in any::<u64>(),
        guest_asid in any::<u32>(),
    ) {
        let reason = VmExitReason::decode(exit_code, info1, info2, next_rip);
        if let VmExitReason::Ioio { size, .. } = reason {
            prop_assert!(size == 1 || size == 2 || size == 4);
        }

        let mut vmcb = Vmcb::default();
        vmcb.control.guest_asid = guest_asid;
        if guest_asid == 0 {
            prop_assert!(vmcb.validate().is_err());
        } else {
            prop_assert!(vmcb.validate().is_ok());
        }
    }

    #[test]
    fn proptest_shadow_npt_differential_model(
        ops in prop::collection::vec((0u8..5, 0u64..8, 0u64..8, any::<bool>(), any::<bool>()), 1..40),
        flush_by_asid in any::<bool>(),
    ) {
        let mut l0 = NptSpace::new();
        l0.add_slot(NptSlot {
            slot_id: 0,
            guest_phys_addr: 0x10_0000,
            memory_size: 8 * NPT_PAGE_SIZE,
            host_phys_base: 0x2_0000_0000,
        }).unwrap();
        let mut l0_ref: BTreeMap<u64, (u64, NptPerm)> = BTreeMap::new();

        let mut shadow = ShadowNptTable::new();
        let mut shadow_ref: BTreeMap<u64, (u64, u64, NptPerm)> = BTreeMap::new();

        for (op, l2_idx, l1_idx, write, exec) in ops {
            let l2_gpa = 0x40_0000 + l2_idx * NPT_PAGE_SIZE;
            let l1_gpa = 0x10_0000 + l1_idx * NPT_PAGE_SIZE;
            let perm = NptPerm { read: true, write, exec };
            match op {
                0 => {
                    let r = l0.map_page(l1_gpa, perm);
                    if write && exec {
                        prop_assert_eq!(r, Err(VmmError::WxViolation));
                    } else {
                        let m = r.unwrap();
                        l0_ref.insert(l1_gpa, (m.hpa, perm));
                    }
                }
                1 => {
                    prop_assert_eq!(l0.unmap_page(l1_gpa), l0_ref.remove(&l1_gpa).is_some());
                    shadow.sync_with_l0(&l0);
                    shadow_ref.retain(|_, (rl1, rhpa, rperm)| {
                        if let Some(&(lhpa, lperm)) = l0_ref.get(rl1) {
                            if lhpa == *rhpa {
                                *rperm = intersect_perms(lperm, *rperm);
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    });
                }
                2 => {
                    let res = shadow.map_l2_page(&l0, l2_gpa, l1_gpa, perm);
                    if write && exec {
                        prop_assert_eq!(res, Err(VmmError::WxViolation));
                    } else if let Some(&(hpa, l0_perm)) = l0_ref.get(&l1_gpa) {
                        let eff = intersect_perms(l0_perm, perm);
                        let m = res.unwrap();
                        prop_assert_eq!(m.l0_hpa, hpa);
                        prop_assert_eq!(m.effective_perm, eff);
                        shadow_ref.insert(l2_gpa, (l1_gpa, hpa, eff));
                    } else {
                        prop_assert_eq!(res, Err(VmmError::UnmappedGpa));
                    }
                }
                3 => {
                    prop_assert_eq!(
                        shadow.invalidate_l2_gpa(l2_gpa),
                        shadow_ref.remove(&l2_gpa).is_some()
                    );
                }
                _ => {
                    shadow.flush_all();
                    shadow_ref.clear();
                    let tlb = shadow.consume_tlb_control(flush_by_asid);
                    prop_assert_ne!(tlb, TLB_CONTROL_DO_NOTHING);
                    prop_assert_eq!(shadow.consume_tlb_control(flush_by_asid), TLB_CONTROL_DO_NOTHING);
                }
            }

            prop_assert_eq!(shadow.len(), shadow_ref.len());
            for (&g2, &(g1, hpa, eff)) in &shadow_ref {
                let got = shadow.lookup(g2).unwrap();
                prop_assert_eq!(got.l1_gpa, g1);
                prop_assert_eq!(got.l0_hpa, hpa);
                prop_assert_eq!(got.effective_perm, eff);
                prop_assert!(got.effective_perm.is_wx_safe());
            }
        }
    }

    #[test]
    fn proptest_nested_vmcb_merge_dominance(
        m1_01 in any::<u32>(),
        m2_01 in any::<u32>(),
        m1_12 in any::<u32>(),
        m2_12 in any::<u32>(),
        tsc01 in any::<u64>(),
        tsc12 in any::<u64>(),
        vgif in any::<bool>(),
        vls in any::<bool>(),
        flush_by_asid in any::<bool>(),
    ) {
        let mut vmcb01 = Vmcb::default();
        vmcb01.control.intercept_misc1 = m1_01;
        vmcb01.control.intercept_misc2 = m2_01 | INTERCEPT_VMRUN;
        vmcb01.control.tsc_offset = tsc01;

        let mut vmcb12 = Vmcb::default();
        vmcb12.control.intercept_misc1 = m1_12;
        vmcb12.control.intercept_misc2 = m2_12 | INTERCEPT_VMRUN;
        vmcb12.control.tsc_offset = tsc12;
        vmcb12.control.avic_apic_bar = tsc01;
        vmcb12.control.avic_backing_page_ptr = 0xDEAD_BEEF_0000;
        vmcb12.control.vmsa_ptr = 0xCAFE_0000;
        vmcb12.control.v_tpr_int_ctl = (1 << 31) | (1 << 30) | 0x20;
        vmcb12.control.lbr_virt_enable = u64::MAX;

        let features = SvmFeatures {
            svm_rev: 1,
            nasid: 64,
            np: true,
            lbr_virt: true,
            svm_lock: true,
            nrips: true,
            tsc_rate_msr: true,
            vmcb_clean: true,
            flush_by_asid,
            decode_assists: true,
            pause_filter: false,
            pause_filter_threshold: false,
            v_vmsave_vmload: vls,
            vgif,
        };
        let vmcb02 = merge_vmcb01_to_vmcb02(
            &vmcb01,
            &vmcb12,
            0x4000_0000,
            5,
            features,
            TLB_CONTROL_FLUSH_ASID,
        ).unwrap();
        prop_assert_eq!(vmcb02.control.intercept_misc1, m1_01 | m1_12);
        prop_assert_eq!(vmcb02.control.tsc_offset, tsc01.wrapping_add(tsc12));
        prop_assert_eq!(vmcb02.control.ncr3, 0x4000_0000);
        prop_assert_ne!(vmcb02.control.intercept_misc2 & INTERCEPT_VMRUN, 0);
        prop_assert_eq!(vmcb02.control.avic_apic_bar, 0);
        prop_assert_eq!(vmcb02.control.guest_pa_of_ghcb, 0);
        prop_assert_eq!(vmcb02.control.avic_backing_page_ptr, 0);
        prop_assert_eq!(vmcb02.control.avic_logical_table_ptr, 0);
        prop_assert_eq!(vmcb02.control.avic_physical_table_ptr, 0);
        prop_assert_eq!(vmcb02.control.vmsa_ptr, 0);
        prop_assert_eq!(vmcb02.control.v_tpr_int_ctl & !ALLOWED_NESTED_V_TPR_INT_CTL_MASK, 0);
        prop_assert_eq!(vmcb02.control.lbr_virt_enable & !ALLOWED_NESTED_VIRT_EXT_MASK, 0);
    }
}
