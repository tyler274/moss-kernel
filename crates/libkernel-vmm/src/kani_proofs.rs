use crate::npt::{NPT_PAGE_SIZE, NPT_PTE_NX, NPT_PTE_WRITE, NptPerm, NptSlot, encode_npt_leaf_pte};
use crate::vmcb::{CR0_PE, CR0_PG, EFER_SVME, NP_ENABLE_BIT, Vmcb, is_canonical_va};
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
