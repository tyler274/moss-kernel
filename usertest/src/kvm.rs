use crate::register_test;
use std::ffi::CString;

const KVM_GET_API_VERSION: libc::Ioctl = 0xAE00;
const KVM_CREATE_VM: libc::Ioctl = 0xAE01;
const KVM_CHECK_EXTENSION: libc::Ioctl = 0xAE03;
const KVM_GET_VCPU_MMAP_SIZE: libc::Ioctl = 0xAE04;
const KVM_SET_USER_MEMORY_REGION: libc::Ioctl = 0x4020_AE46u32 as libc::Ioctl;

#[repr(C)]
struct KvmUserspaceMemoryRegion {
    slot: u32,
    flags: u32,
    guest_phys_addr: u64,
    memory_size: u64,
    userspace_addr: u64,
}

fn test_kvm_device_contract() {
    unsafe {
        let path = CString::new("/dev/kvm").unwrap();
        let fd = libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        if fd < 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            assert!(
                err == libc::ENODEV || err == libc::ENOENT,
                "unexpected open(/dev/kvm) failure errno={err}"
            );
            return;
        }

        let api = libc::ioctl(fd, KVM_GET_API_VERSION, 0);
        assert_eq!(api, 12, "KVM_GET_API_VERSION must return 12");
        assert_eq!(libc::ioctl(fd, KVM_CHECK_EXTENSION, 3usize), 1);
        assert_eq!(libc::ioctl(fd, KVM_CHECK_EXTENSION, 0usize), 0);
        let mmap_sz = libc::ioctl(fd, KVM_GET_VCPU_MMAP_SIZE, 0);
        assert!(
            mmap_sz >= 4096,
            "KVM_GET_VCPU_MMAP_SIZE too small: {mmap_sz}"
        );

        let vm_fd = libc::ioctl(fd, KVM_CREATE_VM, 0usize);
        assert!(vm_fd >= 0, "KVM_CREATE_VM failed");

        // Reject upper-half kernel addresses and NULL userspace_addr.
        for bad_uaddr in [0u64, 0xFFFF_8000_0000_0000u64] {
            let mut reg = KvmUserspaceMemoryRegion {
                slot: 0,
                flags: 0,
                guest_phys_addr: 0x1000,
                memory_size: 4096,
                userspace_addr: bad_uaddr,
            };
            assert_eq!(
                libc::ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, &raw mut reg),
                -1
            );
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EINVAL)
            );
        }

        libc::close(vm_fd);
        libc::close(fd);
    }
}

register_test!(test_kvm_device_contract);
