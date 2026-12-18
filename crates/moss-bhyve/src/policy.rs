//! The rights each descriptor keeps once the VMM is sandboxed.
//!
//! The VMM closes `/dev/kvm` and the VM descriptor after setup. The vCPU
//! keeps only `KVM_RUN`: its run page is already mapped, so it needs no
//! `mmap` right, and it cannot change guest registers or memory slots.
//! Standard output and standard error keep `write`, for the guest console
//! and diagnostics. Standard input keeps nothing.

use libkernel_security::capsicum::Rights;
use libkernel_vmm::kvm_abi::KVM_RUN;

/// Rights for the vCPU descriptor.
pub const VCPU_RIGHTS: Rights = Rights::IOCTL;
/// The only `ioctl` the vCPU descriptor may issue.
pub const VCPU_IOCTLS: &[u32] = &[KVM_RUN];
/// Rights for standard output and standard error.
pub const OUTPUT_RIGHTS: Rights = Rights::WRITE;
/// Rights for standard input.
pub const STDIN_RIGHTS: Rights = Rights::NONE;

#[cfg(test)]
mod tests {
    use super::*;
    use libkernel_security::capsicum::FdRights;
    use libkernel_vmm::kvm_abi::{KVM_SET_REGS, KVM_SET_USER_MEMORY_REGION};

    fn vcpu() -> FdRights {
        let mut fd = FdRights::UNLIMITED;
        fd.limit(VCPU_RIGHTS).unwrap();
        fd.limit_ioctls(libkernel_security::capsicum::IoctlList::new(VCPU_IOCTLS).unwrap())
            .unwrap();
        fd
    }

    #[test]
    fn vcpu_may_only_run() {
        let fd = vcpu();
        assert!(fd.check_ioctl(KVM_RUN as usize).is_ok());
        assert!(fd.check_ioctl(KVM_SET_REGS as usize).is_err());
        assert!(fd.check_ioctl(KVM_SET_USER_MEMORY_REGION as usize).is_err());
        assert!(fd.check(Rights::READ).is_err());
        assert!(fd.check(Rights::LOOKUP).is_err());
        assert!(fd.check_mmap(true, true, false, true).is_err());
    }

    #[test]
    fn output_may_only_write() {
        let mut fd = FdRights::UNLIMITED;
        fd.limit(OUTPUT_RIGHTS).unwrap();
        assert!(fd.check(Rights::WRITE).is_ok());
        assert!(fd.check(Rights::READ).is_err());
        assert!(fd.check_ioctl(0x5401).is_err());
        assert!(fd.limit(Rights::ALL).is_err());
    }
}
