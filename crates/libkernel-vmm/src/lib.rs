//! Pure-safe `#![no_std]` hypervisor & AMD SVM primitives for Moss (`M8a`).
//!
//! Provides exact AMD APM Vol. 2 `VMCB` layout, `VMEXIT` decoding, 4-level
//! Nested Page Table (`NPT`) guest-physical containment + `W^X` validation,
//! Linux KVM ABI descriptors, and concurrent vCPU/slot state coordination.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod kvm_abi;
pub mod npt;
pub mod vcpu_sync;
pub mod vmcb;
pub mod vmexit;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;
#[cfg(all(test, not(target_os = "none")))]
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
}
