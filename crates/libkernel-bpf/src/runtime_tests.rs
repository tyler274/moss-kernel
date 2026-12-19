//! Host unit tests for `uapi`, `maps`, `arena`, `stream`, and `bpffs`.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arena::{ARENA_MAX_VIRTUAL_SIZE, ARENA_PAGE_SIZE, ArenaMap, arena_page_range};
use crate::bpffs::{BpffsObject, BpffsTable, validate_pin_path};
use crate::maps::{
    BPF_RINGBUF_MIN_UAPI_SIZE, BpfMap, BpfQuota, BpfRingBuf, PercpuDataDesc, PercpuDataStore,
    RcuEpoch, RcuRetiredList,
};
use crate::stream::{
    BPF_STREAM_MAX_CAP, BpfStream, BpfStreamId, BpfStreamSet, MOSSTRACE_KIND_BPF_STREAM,
    MOSSTRACE_RECORD_LEN, StreamTraceRecord, StreamTraceSink,
};
use crate::uapi::{
    BPF_ANY, BPF_COMMON_ATTR_SIZE_V1, BPF_EXIST, BPF_F_NO_PREALLOC, BPF_F_RDONLY_PROG,
    BPF_F_WRONLY_PROG, BPF_NOEXIST, BPF_OBJ_NAME_LEN, BpfCmd, BpfCommonAttr, BpfError,
    BpfMapCreateAttr, BpfMapType, BpfSyscallRequest, MAX_BPF_ATTR_SIZE, validate_extensible_attr,
};

fn mk_attr(
    map_type: BpfMapType,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
) -> BpfMapCreateAttr {
    BpfMapCreateAttr {
        map_type,
        key_size,
        value_size,
        max_entries,
        map_flags,
        numa_node: 0,
        map_extra: 0,
        map_name: [0u8; BPF_OBJ_NAME_LEN],
    }
}

#[test]
fn uapi_common_attrs_extensible_contract() {
    let valid = BpfCommonAttr {
        log_buf: 0x1000,
        log_size: 4096,
        log_level: 3,
        log_true_size: 0,
        flags: 0,
    };
    let encoded = valid.encode_le();
    assert_eq!(BpfCommonAttr::decode(&encoded).unwrap(), valid);

    // Shorter buffer zero-extends cleanly.
    assert_eq!(
        BpfCommonAttr::decode(&[]).unwrap(),
        BpfCommonAttr::default()
    );
    assert_eq!(BpfCommonAttr::decode(&encoded[..16]).unwrap(), valid);

    // Longer buffer with zeroed tail succeeds.
    let mut zero_tail = [0u8; BPF_COMMON_ATTR_SIZE_V1 + 16];
    zero_tail[..BPF_COMMON_ATTR_SIZE_V1].copy_from_slice(&encoded);
    assert_eq!(BpfCommonAttr::decode(&zero_tail).unwrap(), valid);

    // Longer buffer with any non-zero unknown tail byte fails with -E2BIG.
    let mut bad_tail = zero_tail;
    bad_tail[BPF_COMMON_ATTR_SIZE_V1 + 5] = 0x01;
    assert_eq!(BpfCommonAttr::decode(&bad_tail), Err(BpfError::TooBig));
    assert_eq!(BpfError::TooBig.to_errno(), -7);

    // Oversize attribute buffer rejected.
    let huge = vec![0u8; MAX_BPF_ATTR_SIZE + 1];
    assert_eq!(
        validate_extensible_attr(&huge, BPF_COMMON_ATTR_SIZE_V1),
        Err(BpfError::InvalidArg)
    );

    // Mismatched log_buf / log_size / flags rejected.
    assert_eq!(
        BpfCommonAttr {
            log_buf: 0,
            log_size: 64,
            ..Default::default()
        }
        .validate(),
        Err(BpfError::InvalidArg)
    );
    assert_eq!(
        BpfCommonAttr {
            flags: 1,
            ..Default::default()
        }
        .validate(),
        Err(BpfError::InvalidArg)
    );

    // Command decoding covers all required commands.
    for raw in [0u32, 1, 2, 3, 4, 5, 6, 7, 10, 28, 36, 39] {
        assert!(BpfCmd::from_raw(raw).is_ok());
    }
    assert_eq!(BpfCmd::from_raw(999), Err(BpfError::InvalidArg));

    let req = BpfSyscallRequest::decode(BpfCmd::MapCreate as u32, 72, &encoded).unwrap();
    assert_eq!(req.cmd, BpfCmd::MapCreate);
    assert_eq!(req.attr_size, 72);

    // MapCreateAttr round-trip and invalid flag combinations.
    let ma = mk_attr(
        BpfMapType::Hash,
        4,
        8,
        16,
        BPF_F_RDONLY_PROG | BPF_F_WRONLY_PROG,
    );
    assert_eq!(
        BpfMapCreateAttr::decode(&ma.encode_le()),
        Err(BpfError::InvalidArg)
    );
    let good_ma = mk_attr(BpfMapType::Hash, 4, 8, 16, 0);
    assert_eq!(
        BpfMapCreateAttr::decode(&good_ma.encode_le()).unwrap(),
        good_ma
    );
}

#[test]
fn maps_all_types_crud_and_iteration() {
    let quota = Arc::new(BpfQuota::new(1024 * 1024));

    // Hash
    let mut hash =
        BpfMap::create(&mk_attr(BpfMapType::Hash, 4, 8, 4, 0), 4, quota.clone()).unwrap();
    hash.update(&1u32.to_le_bytes(), &10u64.to_le_bytes(), BPF_NOEXIST)
        .unwrap();
    assert_eq!(
        hash.update(&1u32.to_le_bytes(), &20u64.to_le_bytes(), BPF_NOEXIST),
        Err(BpfError::Exist)
    );
    hash.update(&1u32.to_le_bytes(), &20u64.to_le_bytes(), BPF_EXIST)
        .unwrap();
    assert_eq!(
        hash.lookup(&1u32.to_le_bytes()).unwrap(),
        Some(20u64.to_le_bytes().to_vec())
    );
    assert_eq!(
        hash.get_next_key(None).unwrap(),
        Some(1u32.to_le_bytes().to_vec())
    );
    assert_eq!(hash.get_next_key(Some(&1u32.to_le_bytes())).unwrap(), None);
    hash.delete(&1u32.to_le_bytes()).unwrap();
    assert_eq!(hash.lookup(&1u32.to_le_bytes()).unwrap(), None);
    assert!(hash.pending_rcu_bytes() > 0);
    assert_eq!(hash.advance_and_reclaim(2), 12);
    assert_eq!(hash.pending_rcu_bytes(), 0);

    // Array, DevMap, SockMap, XskMap
    for mt in [
        BpfMapType::Array,
        BpfMapType::DevMap,
        BpfMapType::SockMap,
        BpfMapType::XskMap,
    ] {
        let mut m = BpfMap::create(&mk_attr(mt, 4, 4, 4, 0), 4, quota.clone()).unwrap();
        m.update(&2u32.to_le_bytes(), &42u32.to_le_bytes(), BPF_ANY)
            .unwrap();
        assert_eq!(
            m.lookup(&2u32.to_le_bytes()).unwrap(),
            Some(42u32.to_le_bytes().to_vec())
        );
        assert_eq!(m.delete(&2u32.to_le_bytes()), Err(BpfError::InvalidArg));
    }

    // PercpuArray & PercpuHash & LruPercpuHash cross-CPU isolation
    let mut pa = BpfMap::create(
        &mk_attr(BpfMapType::PercpuArray, 4, 8, 2, 0),
        4,
        quota.clone(),
    )
    .unwrap();
    pa.update_cpu(&0u32.to_le_bytes(), &100u64.to_le_bytes(), 0, BPF_ANY)
        .unwrap();
    pa.update_cpu(&0u32.to_le_bytes(), &300u64.to_le_bytes(), 3, BPF_ANY)
        .unwrap();
    assert_eq!(
        pa.lookup_cpu(&0u32.to_le_bytes(), 0).unwrap(),
        Some(100u64.to_le_bytes().to_vec())
    );
    assert_eq!(
        pa.lookup_cpu(&0u32.to_le_bytes(), 3).unwrap(),
        Some(300u64.to_le_bytes().to_vec())
    );
    assert_eq!(
        pa.lookup_cpu(&0u32.to_le_bytes(), 1).unwrap(),
        Some(0u64.to_le_bytes().to_vec())
    );
    assert_eq!(
        pa.lookup_cpu(&0u32.to_le_bytes(), 4),
        Err(BpfError::InvalidArg)
    );

    let mut ph = BpfMap::create(
        &mk_attr(BpfMapType::PercpuHash, 4, 8, 4, 0),
        4,
        quota.clone(),
    )
    .unwrap();
    ph.update_cpu(&7u32.to_le_bytes(), &77u64.to_le_bytes(), 2, BPF_ANY)
        .unwrap();
    assert_eq!(
        ph.lookup_cpu(&7u32.to_le_bytes(), 2).unwrap(),
        Some(77u64.to_le_bytes().to_vec())
    );
    assert_eq!(
        ph.lookup_cpu(&7u32.to_le_bytes(), 0).unwrap(),
        Some(0u64.to_le_bytes().to_vec())
    );

    let mut lph = BpfMap::create(
        &mk_attr(BpfMapType::LruPercpuHash, 4, 8, 2, 0),
        2,
        quota.clone(),
    )
    .unwrap();
    lph.update_cpu(&1u32.to_le_bytes(), &11u64.to_le_bytes(), 1, BPF_ANY)
        .unwrap();
    lph.update_cpu(&2u32.to_le_bytes(), &22u64.to_le_bytes(), 0, BPF_ANY)
        .unwrap();
    // Touch key 1 so key 2 is evicted on inserting key 3.
    let _ = lph.lookup_cpu(&1u32.to_le_bytes(), 1).unwrap();
    lph.update_cpu(&3u32.to_le_bytes(), &33u64.to_le_bytes(), 0, BPF_ANY)
        .unwrap();
    assert!(lph.lookup_cpu(&1u32.to_le_bytes(), 1).unwrap().is_some());
    assert!(lph.lookup_cpu(&2u32.to_le_bytes(), 0).unwrap().is_none());
    assert!(lph.lookup_cpu(&3u32.to_le_bytes(), 0).unwrap().is_some());

    // LruHash eviction
    let mut lru =
        BpfMap::create(&mk_attr(BpfMapType::LruHash, 4, 4, 2, 0), 1, quota.clone()).unwrap();
    lru.update(&1u32.to_le_bytes(), &10u32.to_le_bytes(), BPF_ANY)
        .unwrap();
    lru.update(&2u32.to_le_bytes(), &20u32.to_le_bytes(), BPF_ANY)
        .unwrap();
    let _ = lru.lookup(&1u32.to_le_bytes()).unwrap();
    lru.update(&3u32.to_le_bytes(), &30u32.to_le_bytes(), BPF_ANY)
        .unwrap();
    assert_eq!(lru.lookup(&2u32.to_le_bytes()).unwrap(), None);
    assert_eq!(
        lru.lookup(&1u32.to_le_bytes()).unwrap(),
        Some(10u32.to_le_bytes().to_vec())
    );
    assert_eq!(
        lru.lookup(&3u32.to_le_bytes()).unwrap(),
        Some(30u32.to_le_bytes().to_vec())
    );

    // LpmTrie longest prefix match
    let mut lpm = BpfMap::create(
        &mk_attr(BpfMapType::LpmTrie, 8, 4, 8, BPF_F_NO_PREALLOC),
        1,
        quota.clone(),
    )
    .unwrap();
    let mk_lpm = |plen: u32, ip: [u8; 4]| -> Vec<u8> {
        let mut k = plen.to_le_bytes().to_vec();
        k.extend_from_slice(&ip);
        k
    };
    lpm.update(&mk_lpm(8, [10, 0, 0, 0]), &1u32.to_le_bytes(), BPF_ANY)
        .unwrap();
    lpm.update(&mk_lpm(24, [10, 20, 30, 0]), &2u32.to_le_bytes(), BPF_ANY)
        .unwrap();
    assert_eq!(
        lpm.lookup(&mk_lpm(32, [10, 20, 30, 42])).unwrap(),
        Some(2u32.to_le_bytes().to_vec())
    );
    assert_eq!(
        lpm.lookup(&mk_lpm(32, [10, 99, 1, 1])).unwrap(),
        Some(1u32.to_le_bytes().to_vec())
    );
    assert_eq!(lpm.lookup(&mk_lpm(32, [192, 168, 0, 1])).unwrap(), None);

    // Local storage maps (TaskStorage, InodeStorage, SkStorage)
    for mt in [
        BpfMapType::TaskStorage,
        BpfMapType::InodeStorage,
        BpfMapType::SkStorage,
    ] {
        let mut ls =
            BpfMap::create(&mk_attr(mt, 8, 8, 4, BPF_F_NO_PREALLOC), 1, quota.clone()).unwrap();
        ls.update(&99u64.to_le_bytes(), &1234u64.to_le_bytes(), BPF_ANY)
            .unwrap();
        assert_eq!(
            ls.lookup(&99u64.to_le_bytes()).unwrap(),
            Some(1234u64.to_le_bytes().to_vec())
        );
        assert!(ls.remove_object(99).unwrap());
        assert_eq!(ls.lookup(&99u64.to_le_bytes()).unwrap(), None);
    }

    // RingBuf & UserRingBuf
    for mt in [BpfMapType::RingBuf, BpfMapType::UserRingBuf] {
        let rb_map = BpfMap::create(
            &mk_attr(mt, 0, 0, BPF_RINGBUF_MIN_UAPI_SIZE as u32, 0),
            1,
            quota.clone(),
        )
        .unwrap();
        let rb = rb_map.as_ringbuf().unwrap();
        let r1 = rb.reserve(5).unwrap();
        assert_eq!(rb.consume().unwrap(), None); // BUSY
        rb.submit(r1, b"hello").unwrap();
        let r2 = rb.reserve(3).unwrap();
        rb.discard(r2);
        rb.output(b"world!").unwrap();
        assert_eq!(rb.consume().unwrap(), Some(b"hello".to_vec()));
        assert_eq!(rb.consume().unwrap(), Some(b"world!".to_vec()));
        assert_eq!(rb.consume().unwrap(), None);
    }

    drop((hash, pa, ph, lph, lru, lpm));
    assert_eq!(quota.live_bytes(), 0);
}

#[test]
fn quota_partition_isolation_and_rcu_reclaim() {
    let qa = Arc::new(BpfQuota::new(32));
    let qb = Arc::new(BpfQuota::new(32));

    let mut ma = BpfMap::create(&mk_attr(BpfMapType::Hash, 4, 12, 4, 0), 1, qa.clone()).unwrap();
    let mut mb = BpfMap::create(&mk_attr(BpfMapType::Hash, 4, 12, 4, 0), 1, qb.clone()).unwrap();

    ma.update(&1u32.to_le_bytes(), &[1u8; 12], BPF_ANY).unwrap();
    ma.update(&2u32.to_le_bytes(), &[2u8; 12], BPF_ANY).unwrap();
    // Third entry (16 bytes) exceeds qa=32 -> -ENOMEM.
    assert_eq!(
        ma.update(&3u32.to_le_bytes(), &[3u8; 12], BPF_ANY),
        Err(BpfError::NoMem)
    );
    assert_eq!(qa.denied_count(), 1);
    assert_eq!(qb.live_bytes(), 0);
    assert_eq!(qb.denied_count(), 0);

    // Partition B remains completely unaffected.
    mb.update(&1u32.to_le_bytes(), &[9u8; 12], BPF_ANY).unwrap();
    mb.update(&2u32.to_le_bytes(), &[8u8; 12], BPF_ANY).unwrap();
    assert_eq!(qb.live_bytes(), 32);

    // RCU epoch reclamation holds bytes until reader exits.
    let epoch = RcuEpoch::<4>::new();
    let e0 = epoch.reader_enter(0).unwrap();
    let mut retired = RcuRetiredList::new();
    retired.retire(e0, 16);
    epoch.advance_epoch();
    // Active reader still in e0 -> cannot reclaim.
    assert_eq!(retired.reclaim_with(epoch.reclaim_watermark(), &*qa), 0);
    assert_eq!(retired.pending_bytes(), 16);
    epoch.reader_exit(0).unwrap();
    assert_eq!(retired.reclaim_with(epoch.reclaim_watermark(), &*qa), 16);
    assert_eq!(qa.live_bytes(), 16);
}

#[test]
fn linux73_percpu_data_direct_offset_isolation() {
    let quota = Arc::new(BpfQuota::new(4096));
    let desc = PercpuDataDesc::new(".percpu", 24, 16, 4).unwrap();
    assert_eq!(desc.stride, 32);
    assert_eq!(desc.total_bytes(), Some(128));
    assert_eq!(desc.resolve_offset(2, 8, 8).unwrap(), 72);
    assert_eq!(desc.resolve_offset(4, 0, 8), Err(BpfError::InvalidArg));
    assert_eq!(desc.resolve_offset(0, 20, 8), Err(BpfError::Fault));

    let mut store = PercpuDataStore::new(desc, quota.clone()).unwrap();
    assert_eq!(quota.live_bytes(), 128);
    store.write_u64(0, 0, 0xAAAA_BBBB).unwrap();
    store.write_u64(3, 0, 0x1111_2222).unwrap();
    assert_eq!(store.read_u64(0, 0).unwrap(), 0xAAAA_BBBB);
    assert_eq!(store.read_u64(1, 0).unwrap(), 0);
    assert_eq!(store.read_u64(3, 0).unwrap(), 0x1111_2222);
    drop(store);
    assert_eq!(quota.live_bytes(), 0);
}

#[test]
fn arena_4gib_sparse_bounds_and_atomic_quota_cap() {
    let qa = Arc::new(BpfQuota::new(ARENA_PAGE_SIZE * 2));
    let qb = Arc::new(BpfQuota::new(ARENA_PAGE_SIZE));

    let mut a = ArenaMap::new(ARENA_MAX_VIRTUAL_SIZE, 4, qa.clone()).unwrap();
    let mut b = ArenaMap::new(ARENA_MAX_VIRTUAL_SIZE, 2, qb.clone()).unwrap();

    // Unfaulted sparse read near 4 GiB returns zeros without charging quota.
    let mut buf = [0xFFu8; 16];
    a.read(ARENA_MAX_VIRTUAL_SIZE - 16, &mut buf).unwrap();
    assert_eq!(buf, [0u8; 16]);
    assert_eq!(a.faulted_pages(), 0);
    assert_eq!(qa.live_bytes(), 0);

    // Out-of-bounds and overflow rejected.
    assert_eq!(
        a.read(ARENA_MAX_VIRTUAL_SIZE - 4, &mut buf),
        Err(BpfError::Fault)
    );
    assert_eq!(
        arena_page_range(ARENA_MAX_VIRTUAL_SIZE, u64::MAX, 2),
        Err(BpfError::Overflow)
    );

    // Write crossing two pages faults exactly 2 pages.
    let payload = [0xABu8; 16];
    let cross_off = (ARENA_PAGE_SIZE as u64) - 8;
    a.write(cross_off, &payload).unwrap();
    assert_eq!(a.faulted_pages(), 2);
    assert_eq!(qa.live_bytes(), ARENA_PAGE_SIZE * 2);

    // Third page fails atomically with -ENOMEM and leaves partition B untouched.
    assert_eq!(
        a.write((ARENA_PAGE_SIZE as u64) * 5, b"nope"),
        Err(BpfError::NoMem)
    );
    assert_eq!(a.faulted_pages(), 2);
    b.write((ARENA_PAGE_SIZE as u64) * 100, b"ok").unwrap();
    assert_eq!(b.faulted_pages(), 1);
    assert_eq!(qb.live_bytes(), ARENA_PAGE_SIZE);

    // Punching hole refunds exact quota bytes.
    assert_eq!(a.punch_hole(0, (ARENA_PAGE_SIZE as u64) * 2).unwrap(), 2);
    assert_eq!(a.faulted_pages(), 0);
    assert_eq!(qa.live_bytes(), 0);
    a.read(cross_off, &mut buf).unwrap();
    assert_eq!(buf, [0u8; 16]);
}

#[derive(Default)]
struct CountingSink {
    count: AtomicU64,
    last_written: AtomicU64,
    last_dropped: AtomicU64,
}

impl StreamTraceSink for CountingSink {
    fn on_record(&self, record: StreamTraceRecord) {
        let mut encoded = [0u8; MOSSTRACE_RECORD_LEN];
        record.encode_mosstrace_le(&mut encoded);
        assert_eq!(encoded[18], MOSSTRACE_KIND_BPF_STREAM);
        self.count.fetch_add(1, Ordering::Relaxed);
        self.last_written.store(record.arg0, Ordering::Relaxed);
        self.last_dropped.store(record.arg1, Ordering::Relaxed);
    }
}

#[test]
fn bpf_stream_partial_read_zero_write_and_saturation() {
    assert_eq!(
        BpfStream::with_capacity(BpfStreamId::Stdout, BPF_STREAM_MAX_CAP * 2).err(),
        Some(BpfError::InvalidArg)
    );
    let streams = BpfStreamSet::with_capacity(8).unwrap();
    let sink = CountingSink::default();

    // Zero-length write is a no-op with zero trace events.
    assert_eq!(
        streams
            .stream(BpfStreamId::Stdout)
            .write_with_trace(&[], 10, 0, 1, Some(&sink))
            .unwrap(),
        0
    );
    assert_eq!(sink.count.load(Ordering::Relaxed), 0);
    assert_eq!(streams.stream(BpfStreamId::Stdout).dropped_bytes(), 0);

    // Saturation accounts exact dropped bytes.
    let written = streams
        .stream(BpfStreamId::Stdout)
        .write_with_trace(b"0123456789AB", 20, 1, 42, Some(&sink))
        .unwrap();
    assert_eq!(written, 8);
    assert_eq!(streams.stream(BpfStreamId::Stdout).dropped_bytes(), 4);
    assert_eq!(sink.count.load(Ordering::Relaxed), 1);
    assert_eq!(sink.last_written.load(Ordering::Relaxed), 8);
    assert_eq!(sink.last_dropped.load(Ordering::Relaxed), 4);

    // Partial reads drain cleanly.
    let mut part = [0u8; 3];
    let r1 = streams
        .prog_stream_read(BpfStreamId::Stdout as u32, &mut part, 0)
        .unwrap();
    assert_eq!(r1.bytes_read, 3);
    assert_eq!(r1.dropped_bytes, 4);
    assert_eq!(&part, b"012");

    // Zero-length read is safe.
    let r0 = streams
        .prog_stream_read(BpfStreamId::Stdout as u32, &mut [], 0)
        .unwrap();
    assert_eq!(r0.bytes_read, 0);

    // Non-zero flags and bad stream IDs rejected.
    assert_eq!(
        streams.prog_stream_read(BpfStreamId::Stdout as u32, &mut part, 1),
        Err(BpfError::InvalidArg)
    );
    assert_eq!(
        streams.prog_stream_read(99, &mut part, 0),
        Err(BpfError::InvalidArg)
    );

    // Ring wrap-around.
    assert_eq!(
        streams.stream(BpfStreamId::Stdout).write(b"XYZ").unwrap(),
        3
    );
    let mut rest = [0u8; 16];
    let r2 = streams
        .prog_stream_read(BpfStreamId::Stdout as u32, &mut rest, 0)
        .unwrap();
    assert_eq!(r2.bytes_read, 8);
    assert_eq!(&rest[..8], b"34567XYZ");
}

#[test]
fn bpffs_path_validation_pin_refcount_and_arena_size() {
    for bad in [
        "",
        "/abs/path",
        "trailing/",
        "double//slash",
        ".",
        "..",
        "a/../b",
        "a/./b",
        "bad\\slash",
        "nul\0byte",
    ] {
        assert!(
            validate_pin_path(bad).is_err(),
            "expected error for {bad:?}"
        );
    }
    let too_long_comp = "a".repeat(129);
    assert_eq!(
        validate_pin_path(&too_long_comp),
        Err(BpfError::NameTooLong)
    );

    let mut table = BpffsTable::new();
    table.pin("progs/demo", BpffsObject::Prog(1)).unwrap();
    table.pin("maps/state", BpffsObject::Map(2)).unwrap();
    table.pin("links/xdp", BpffsObject::Link(3)).unwrap();
    table
        .pin("tokens/default", BpffsObject::TokenMount(4))
        .unwrap();
    table
        .pin(
            "arenas/shared",
            BpffsObject::Arena {
                id: 5,
                size: ARENA_MAX_VIRTUAL_SIZE,
            },
        )
        .unwrap();

    assert_eq!(
        table.pin("maps/state", BpffsObject::Map(99)),
        Err(BpfError::Exist)
    );
    assert_eq!(
        table.stat_size("arenas/shared").unwrap(),
        ARENA_MAX_VIRTUAL_SIZE
    );
    assert_eq!(table.stat_size("maps/state").unwrap(), 0);
    assert_eq!(table.len(), 5);

    // Open handle prevents unpin until put().
    assert_eq!(table.get("maps/state").unwrap(), BpffsObject::Map(2));
    assert_eq!(table.refcount("maps/state").unwrap(), 2);
    assert_eq!(table.unpin("maps/state"), Err(BpfError::Busy));
    assert_eq!(table.put("maps/state").unwrap(), 1);
    assert_eq!(table.unpin("maps/state").unwrap(), BpffsObject::Map(2));
    assert_eq!(table.lookup("maps/state"), Err(BpfError::NoEnt));
}

#[test]
fn ringbuf_wraparound_and_saturation_accounting() {
    let rb = BpfRingBuf::with_capacity(32, false).unwrap();
    for i in 0u8..10 {
        let msg = [i, i + 1, i + 2, i + 3];
        rb.output(&msg).unwrap();
        assert_eq!(rb.consume().unwrap(), Some(msg.to_vec()));
    }
    // Fill to capacity (8 hdr + 24 payload = 32).
    rb.output(&[0xAA; 24]).unwrap();
    assert_eq!(rb.reserve(1), Err(BpfError::Again));
    assert_eq!(rb.dropped_count(), 1);
    assert_eq!(rb.consume().unwrap(), Some(vec![0xAA; 24]));
}
