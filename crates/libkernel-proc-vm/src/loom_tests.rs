use libkernel_core::test::MockCpuOps;
use libkernel_memory::{PAGE_SIZE, address::VA, region::VirtMemoryRegion};
use libkernel_sync::spinlock::SpinLockIrq;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicUsize, Ordering};
use loom::thread;

use crate::memory_map::{AddressRequest, MemoryMap, tests::MockAddressSpace};
use crate::vmarea::{VMAPermissions, VMAreaKind};

#[test]
fn loom_memory_map_concurrent_mmap_mprotect_munmap() {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(1);
    builder.max_branches = 10_000;
    builder.check(|| {
        let addr_spc = MockAddressSpace {
            ops_log: std::sync::Mutex::new(Vec::new()),
        };
        let mm = Arc::new(SpinLockIrq::<MemoryMap<MockAddressSpace>, MockCpuOps>::new(
            MemoryMap::with_addr_spc(addr_spc),
        ));

        let m1 = Arc::clone(&mm);
        let t1 = thread::spawn(move || {
            let mut guard = m1.lock_save_irq();
            let va = guard
                .mmap(
                    AddressRequest::Any,
                    2 * PAGE_SIZE,
                    VMAPermissions::rw(),
                    VMAreaKind::Anon,
                    "loom-t1".to_string(),
                )
                .unwrap();
            let reg = VirtMemoryRegion::new(va, 2 * PAGE_SIZE);
            guard.mprotect(reg, VMAPermissions::ro()).unwrap();
            reg
        });

        let m2 = Arc::clone(&mm);
        let t2 = thread::spawn(move || {
            let mut guard = m2.lock_save_irq();
            let va = guard
                .mmap(
                    AddressRequest::Any,
                    PAGE_SIZE,
                    VMAPermissions::rw(),
                    VMAreaKind::Anon,
                    "loom-t2".to_string(),
                )
                .unwrap();
            let reg = VirtMemoryRegion::new(va, PAGE_SIZE);
            guard.munmap(reg).unwrap();
        });

        let reg1 = t1.join().unwrap();
        t2.join().unwrap();

        let mut guard = mm.lock_save_irq();
        let found = guard.find_vma(reg1.start_address()).unwrap();
        assert_eq!(found.permissions(), VMAPermissions::ro());
        guard.munmap(reg1).unwrap();
    });
}

#[test]
fn loom_cow_page_refcount_split_vs_munmap() {
    loom::model(|| {
        // Shared physical page refcount (2 mappings sharing one CoW page) and
        // a VMA presence flag guarded by SpinLockIrq (modeling page-table/VMA lock).
        let refcount = Arc::new(AtomicUsize::new(2));
        let mapped = Arc::new(SpinLockIrq::<bool, MockCpuOps>::new(true));

        let r_fault = Arc::clone(&refcount);
        let m_fault = Arc::clone(&mapped);
        let fault_thread = thread::spawn(move || {
            let is_mapped = m_fault.lock_save_irq();
            if *is_mapped {
                let prev = r_fault.fetch_sub(1, Ordering::AcqRel);
                assert!(prev >= 1);
                if prev == 1 {
                    // Sole owner: upgrade in-place without allocating a copy.
                    r_fault.store(1, Ordering::Release);
                } else {
                    // Shared: split onto a new private page with refcount 1.
                    assert!(r_fault.load(Ordering::Acquire) >= 1);
                }
            }
        });

        let r_unmap = Arc::clone(&refcount);
        let m_unmap = Arc::clone(&mapped);
        let unmap_thread = thread::spawn(move || {
            let mut is_mapped = m_unmap.lock_save_irq();
            if *is_mapped {
                *is_mapped = false;
                let prev = r_unmap.fetch_sub(1, Ordering::AcqRel);
                assert!(prev >= 1);
            }
        });

        fault_thread.join().unwrap();
        unmap_thread.join().unwrap();

        // No underflow or double-drop of the shared CoW page refcount.
        assert!(refcount.load(Ordering::Acquire) <= 2);
        let _ = VirtMemoryRegion::new(VA::from_value(0x1000), PAGE_SIZE);
    });
}
