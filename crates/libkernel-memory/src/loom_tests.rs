use core::mem::MaybeUninit;

use libkernel_core::test::MockCpuOps;
use loom::future::block_on;
use loom::sync::Arc;
use loom::thread;
use ringbuf::storage::Heap;

use crate::PAGE_SIZE;
use crate::allocators::phys::tests::TestFixture;
use crate::kbuf::KBufCore;

#[test]
fn loom_frame_allocator_concurrent_alloc_free() {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(1);
    builder.max_branches = 10_000;
    builder.check(|| {
        let fixture = Arc::new(TestFixture::new(&[(0, 4096 * PAGE_SIZE)], &[]));
        let initial_free = fixture.allocator.free_pages();

        let f1 = Arc::clone(&fixture);
        let t1 = thread::spawn(move || {
            let alloc = f1.allocator.alloc_frames(0).unwrap();
            let pfn = alloc.region().start_address().to_pfn();
            drop(alloc);
            pfn
        });

        let f2 = Arc::clone(&fixture);
        let t2 = thread::spawn(move || {
            let alloc = f2.allocator.alloc_frames(0).unwrap();
            let pfn = alloc.region().start_address().to_pfn();
            drop(alloc);
            pfn
        });

        let _ = t1.join().unwrap();
        let _ = t2.join().unwrap();

        assert_eq!(fixture.allocator.free_pages(), initial_free);
    });
}

#[test]
fn loom_kbuf_core_concurrent_write_read_no_lost_wakeup() {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(1);
    builder.max_branches = 10_000;
    builder.check(|| {
        let storage = Heap::<u8>::new(8);
        let kbuf = KBufCore::<u8, Heap<u8>, MockCpuOps>::new(storage);

        let prod_buf = kbuf.clone();
        let producer = thread::spawn(move || {
            let pushed = prod_buf.try_push_slice(&[10, 20, 30, 40]);
            assert_eq!(pushed, 4);
        });

        let cons_buf = kbuf.clone();
        let consumer = thread::spawn(move || {
            block_on(cons_buf.read_ready());
            let mut out = [0u8; 4];
            let mut read = 0;
            while read < 4 {
                read += cons_buf.try_pop_slice(&mut out[read..]);
                if read < 4 {
                    block_on(cons_buf.read_ready());
                }
            }
            out
        });

        producer.join().unwrap();
        assert_eq!(consumer.join().unwrap(), [10, 20, 30, 40]);
        let _ = MaybeUninit::<u8>::uninit();
    });
}
