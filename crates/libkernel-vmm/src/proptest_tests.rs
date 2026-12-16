use proptest::prelude::*;

use crate::VmmError;
use crate::npt::{NPT_PAGE_SIZE, NPT_PTE_NX, NPT_PTE_WRITE, NptPerm, NptSlot, NptSpace};
use crate::vmcb::Vmcb;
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
}
