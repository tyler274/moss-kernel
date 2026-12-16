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

#[derive(Clone, Copy, PartialEq, Eq)]
enum MappingState {
    Unmapped,
    Shared,
    Private,
}

#[test]
fn loom_cow_page_refcount_split_vs_munmap() {
    loom::model(|| {
        // Shared physical page refcount (this VMA + 1 external sibling process)
        // and this VMA's mapping state guarded by SpinLockIrq.
        let refcount = Arc::new(AtomicUsize::new(2));
        let mapping = Arc::new(SpinLockIrq::<MappingState, MockCpuOps>::new(
            MappingState::Shared,
        ));

        let r_fault = Arc::clone(&refcount);
        let m_fault = Arc::clone(&mapping);
        let fault_thread = thread::spawn(move || {
            let mut state = m_fault.lock_save_irq();
            if *state == MappingState::Shared {
                *state = MappingState::Private;
                let prev = r_fault.fetch_sub(1, Ordering::AcqRel);
                assert_eq!(prev, 2);
            }
        });

        let r_unmap = Arc::clone(&refcount);
        let m_unmap = Arc::clone(&mapping);
        let unmap_thread = thread::spawn(move || {
            let mut state = m_unmap.lock_save_irq();
            match *state {
                MappingState::Shared => {
                    *state = MappingState::Unmapped;
                    let prev = r_unmap.fetch_sub(1, Ordering::AcqRel);
                    assert_eq!(prev, 2);
                }
                MappingState::Private => {
                    *state = MappingState::Unmapped;
                }
                MappingState::Unmapped => {}
            }
        });

        fault_thread.join().unwrap();
        unmap_thread.join().unwrap();

        // Sibling's share of the CoW page must remain exactly 1 (never underflowed).
        assert_eq!(refcount.load(Ordering::Acquire), 1);
        let _ = VirtMemoryRegion::new(VA::from_value(0x1000), PAGE_SIZE);
    });
}
