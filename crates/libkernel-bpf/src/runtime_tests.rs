//! Host unit tests for `uapi`, `maps`, `arena`, `stream`, and `bpffs`.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arena::{
    ARENA_MAX_VIRTUAL_SIZE, ARENA_PAGE_SIZE, ArenaMap, arena_page_range, validate_arena_mmap_range,
};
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
    BPF_F_WRONLY_PROG, BPF_LINK_CREATE_ATTR_SIZE_V1, BPF_MAP_ELEM_ATTR_SIZE_V1, BPF_NOEXIST,
    BPF_OBJ_ATTR_SIZE_V1, BPF_OBJ_NAME_LEN, BPF_PROG_LOAD_ATTR_SIZE_V1,
    BPF_PROG_STREAM_READ_ATTR_SIZE_V1, BPF_PROG_TEST_RUN_ATTR_SIZE_V1,
    BPF_TOKEN_CREATE_ATTR_SIZE_V1, BpfCmd, BpfCommonAttr, BpfError, BpfJitGateMode,
    BpfLinkCreateAttr, BpfMapCreateAttr, BpfMapElemAttr, BpfMapType, BpfObjAttr, BpfProgLoadAttr,
    BpfProgStreamReadAttr, BpfProgTestRunAttr, BpfSyscallRequest, BpfTokenCreateAttr,
    MAX_BPF_ATTR_SIZE, MAX_BPF_PROG_INSNS, MAX_BPF_STREAM_READ_LEN, MAX_BPF_TEST_RUN_CTX_SIZE,
    MAX_BPF_TEST_RUN_DATA_SIZE, MAX_BPF_TEST_RUN_REPEAT, MAX_SCX_SLICE_NS, ScxDispatchRequest,
    check_jit_exec_gate, check_lsm_attach_policy, check_scx_rt_isolation, validate_extensible_attr,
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

#[test]
fn uapi_elem_prog_token_link_attr_roundtrip_and_validation() {
    // 1. BpfMapElemAttr roundtrips & per-op contracts.
    let elem = BpfMapElemAttr {
        map_fd: 7,
        key: 0x1000,
        value_or_next_key: 0x2000,
        flags: BPF_NOEXIST,
    };
    let elem_raw = elem.encode_le();
    assert_eq!(elem_raw.len(), BPF_MAP_ELEM_ATTR_SIZE_V1);
    assert_eq!(BpfMapElemAttr::decode_update(&elem_raw), Ok(elem));
    assert_eq!(
        BpfMapElemAttr::decode_lookup(&elem_raw),
        Err(BpfError::InvalidArg)
    );
    assert_eq!(
        BpfMapElemAttr::decode_delete(&elem_raw),
        Err(BpfError::InvalidArg)
    );
    assert_eq!(
        BpfMapElemAttr::decode_get_next_key(&elem_raw),
        Err(BpfError::InvalidArg)
    );

    let lookup_attr = BpfMapElemAttr {
        map_fd: 7,
        key: 0x1000,
        value_or_next_key: 0x2000,
        flags: 0,
    };
    assert_eq!(
        BpfMapElemAttr::decode_lookup(&lookup_attr.encode_le()),
        Ok(lookup_attr)
    );
    let next_first = BpfMapElemAttr {
        map_fd: 7,
        key: 0,
        value_or_next_key: 0x2000,
        flags: 0,
    };
    assert_eq!(
        BpfMapElemAttr::decode_get_next_key(&next_first.encode_le()),
        Ok(next_first)
    );
    assert_eq!(
        BpfMapElemAttr::decode_lookup(&next_first.encode_le()),
        Err(BpfError::InvalidArg)
    );
    let del_attr = BpfMapElemAttr {
        map_fd: 7,
        key: 0x1000,
        value_or_next_key: 0,
        flags: 0,
    };
    assert_eq!(
        BpfMapElemAttr::decode_delete(&del_attr.encode_le()),
        Ok(del_attr)
    );
    // Non-zero padding byte 4..8 rejected.
    let mut bad_pad = lookup_attr.encode_le();
    bad_pad[4] = 1;
    assert_eq!(
        BpfMapElemAttr::decode_lookup(&bad_pad),
        Err(BpfError::InvalidArg)
    );
    // Extended zero tail accepted; non-zero tail rejected with -E2BIG.
    let mut ext_elem = vec![0u8; BPF_MAP_ELEM_ATTR_SIZE_V1 + 8];
    ext_elem[..BPF_MAP_ELEM_ATTR_SIZE_V1].copy_from_slice(&lookup_attr.encode_le());
    assert_eq!(BpfMapElemAttr::decode_lookup(&ext_elem), Ok(lookup_attr));
    ext_elem[BPF_MAP_ELEM_ATTR_SIZE_V1 + 3] = 0x42;
    assert_eq!(
        BpfMapElemAttr::decode_lookup(&ext_elem),
        Err(BpfError::TooBig)
    );

    // 2. BpfProgLoadAttr roundtrip, bounds, and log buffer pairing.
    let mut name = [0u8; BPF_OBJ_NAME_LEN];
    name[..4].copy_from_slice(b"test");
    let prog = BpfProgLoadAttr {
        prog_type: 1,
        insn_cnt: 4,
        insns: 0x4000,
        license: 0x5000,
        log_level: 1,
        log_size: 256,
        log_buf: 0x6000,
        kern_version: 0x0007_0200,
        prog_flags: 0,
        prog_name: name,
        prog_ifindex: 0,
        expected_attach_type: 2,
        attach_btf_id: 9,
        attach_prog_fd: 3,
    };
    let prog_raw = prog.encode_le();
    assert_eq!(prog_raw.len(), BPF_PROG_LOAD_ATTR_SIZE_V1);
    assert_eq!(BpfProgLoadAttr::decode(&prog_raw), Ok(prog));

    let mut bad_prog = prog;
    bad_prog.insn_cnt = 0;
    assert_eq!(
        BpfProgLoadAttr::decode(&bad_prog.encode_le()),
        Err(BpfError::InvalidArg)
    );
    bad_prog = prog;
    bad_prog.insn_cnt = MAX_BPF_PROG_INSNS + 1;
    assert_eq!(
        BpfProgLoadAttr::decode(&bad_prog.encode_le()),
        Err(BpfError::InvalidArg)
    );
    bad_prog = prog;
    bad_prog.log_buf = 0;
    assert_eq!(
        BpfProgLoadAttr::decode(&bad_prog.encode_le()),
        Err(BpfError::InvalidArg)
    );
    bad_prog = prog;
    bad_prog.prog_flags = 1;
    assert_eq!(
        BpfProgLoadAttr::decode(&bad_prog.encode_le()),
        Err(BpfError::InvalidArg)
    );
    // Extended non-zero tail rejected with -E2BIG.
    let mut ext_prog = vec![0u8; BPF_PROG_LOAD_ATTR_SIZE_V1 + 16];
    ext_prog[..BPF_PROG_LOAD_ATTR_SIZE_V1].copy_from_slice(&prog_raw);
    assert_eq!(BpfProgLoadAttr::decode(&ext_prog), Ok(prog));
    ext_prog[BPF_PROG_LOAD_ATTR_SIZE_V1] = 1;
    assert_eq!(BpfProgLoadAttr::decode(&ext_prog), Err(BpfError::TooBig));

    // 3. BpfTokenCreateAttr roundtrip & validation.
    let tok = BpfTokenCreateAttr {
        flags: 0,
        bpffs_fd: 5,
    };
    let tok_raw = tok.encode_le();
    assert_eq!(tok_raw.len(), BPF_TOKEN_CREATE_ATTR_SIZE_V1);
    assert_eq!(BpfTokenCreateAttr::decode(&tok_raw), Ok(tok));
    let mut bad_tok = tok_raw;
    bad_tok[0] = 1;
    assert_eq!(
        BpfTokenCreateAttr::decode(&bad_tok),
        Err(BpfError::InvalidArg)
    );
    let mut ext_tok = vec![0u8; BPF_TOKEN_CREATE_ATTR_SIZE_V1 + 4];
    ext_tok[..BPF_TOKEN_CREATE_ATTR_SIZE_V1].copy_from_slice(&tok_raw);
    assert_eq!(BpfTokenCreateAttr::decode(&ext_tok), Ok(tok));
    ext_tok[BPF_TOKEN_CREATE_ATTR_SIZE_V1 + 3] = 0xFF;
    assert_eq!(BpfTokenCreateAttr::decode(&ext_tok), Err(BpfError::TooBig));

    // 4. BpfLinkCreateAttr roundtrip & validation.
    let link = BpfLinkCreateAttr {
        prog_fd: 8,
        target_fd: 9,
        attach_type: 12,
        flags: 0,
        target_btf_id: 42,
    };
    let link_raw = link.encode_le();
    assert_eq!(link_raw.len(), BPF_LINK_CREATE_ATTR_SIZE_V1);
    assert_eq!(BpfLinkCreateAttr::decode(&link_raw), Ok(link));
    let mut bad_link = link_raw;
    bad_link[12] = 2; // non-zero flags
    assert_eq!(
        BpfLinkCreateAttr::decode(&bad_link),
        Err(BpfError::InvalidArg)
    );
    let mut bad_link_pad = link_raw;
    bad_link_pad[20] = 1; // non-zero trailing pad
    assert_eq!(
        BpfLinkCreateAttr::decode(&bad_link_pad),
        Err(BpfError::InvalidArg)
    );
    let mut ext_link = vec![0u8; BPF_LINK_CREATE_ATTR_SIZE_V1 + 8];
    ext_link[..BPF_LINK_CREATE_ATTR_SIZE_V1].copy_from_slice(&link_raw);
    assert_eq!(BpfLinkCreateAttr::decode(&ext_link), Ok(link));
    ext_link[BPF_LINK_CREATE_ATTR_SIZE_V1] = 7;
    assert_eq!(BpfLinkCreateAttr::decode(&ext_link), Err(BpfError::TooBig));
}

#[test]
fn uapi_obj_and_prog_test_run_attrs_and_arena_stats() {
    // BpfObjAttr roundtrips and per-op validation.
    let pin = BpfObjAttr {
        pathname: 0x3000,
        bpf_fd: 9,
        file_flags: 0,
        path_fd: 0,
    };
    let pin_raw = pin.encode_le();
    assert_eq!(pin_raw.len(), BPF_OBJ_ATTR_SIZE_V1);
    assert_eq!(BpfObjAttr::decode_pin(&pin_raw), Ok(pin));
    assert_eq!(BpfObjAttr::decode_get(&pin_raw), Err(BpfError::InvalidArg));
    let get = BpfObjAttr { bpf_fd: 0, ..pin };
    assert_eq!(BpfObjAttr::decode_get(&get.encode_le()), Ok(get));
    let mut bad_obj = pin_raw;
    bad_obj[12] = 1;
    assert_eq!(BpfObjAttr::decode_pin(&bad_obj), Err(BpfError::InvalidArg));
    let mut ext_obj = vec![0u8; BPF_OBJ_ATTR_SIZE_V1 + 4];
    ext_obj[..BPF_OBJ_ATTR_SIZE_V1].copy_from_slice(&pin_raw);
    assert_eq!(BpfObjAttr::decode_pin(&ext_obj), Ok(pin));
    ext_obj[BPF_OBJ_ATTR_SIZE_V1 + 1] = 0x5A;
    assert_eq!(BpfObjAttr::decode_pin(&ext_obj), Err(BpfError::TooBig));

    // BpfProgTestRunAttr roundtrip, pairing, and repeat bounds.
    let tr = BpfProgTestRunAttr {
        prog_fd: 4,
        retval: 0,
        data_size_in: 64,
        data_size_out: 64,
        data_in: 0x1000,
        data_out: 0x2000,
        repeat: 0,
        duration: 0,
        ctx_size_in: 32,
        ctx_size_out: 32,
        ctx_in: 0x3000,
        ctx_out: 0x4000,
    };
    let tr_raw = tr.encode_le();
    assert_eq!(tr_raw.len(), BPF_PROG_TEST_RUN_ATTR_SIZE_V1);
    assert_eq!(BpfProgTestRunAttr::decode(&tr_raw), Ok(tr));
    assert_eq!(tr.effective_repeat(), 1);
    let mut bad_tr = tr;
    bad_tr.data_size_in = MAX_BPF_TEST_RUN_DATA_SIZE + 1;
    assert_eq!(
        BpfProgTestRunAttr::decode(&bad_tr.encode_le()),
        Err(BpfError::InvalidArg)
    );
    bad_tr = tr;
    bad_tr.ctx_size_out = MAX_BPF_TEST_RUN_CTX_SIZE + 1;
    assert_eq!(
        BpfProgTestRunAttr::decode(&bad_tr.encode_le()),
        Err(BpfError::InvalidArg)
    );
    bad_tr = tr;
    bad_tr.repeat = MAX_BPF_TEST_RUN_REPEAT + 1;
    assert_eq!(
        BpfProgTestRunAttr::decode(&bad_tr.encode_le()),
        Err(BpfError::InvalidArg)
    );
    bad_tr = tr;
    bad_tr.ctx_in = 0;
    assert_eq!(
        BpfProgTestRunAttr::decode(&bad_tr.encode_le()),
        Err(BpfError::InvalidArg)
    );
    let mut ext_tr = vec![0u8; BPF_PROG_TEST_RUN_ATTR_SIZE_V1 + 8];
    ext_tr[..BPF_PROG_TEST_RUN_ATTR_SIZE_V1].copy_from_slice(&tr_raw);
    assert_eq!(BpfProgTestRunAttr::decode(&ext_tr), Ok(tr));
    ext_tr[BPF_PROG_TEST_RUN_ATTR_SIZE_V1] = 1;
    assert_eq!(BpfProgTestRunAttr::decode(&ext_tr), Err(BpfError::TooBig));

    // ArenaMap::stats snapshot tracks sparse demand-paging and hole punch.
    let quota = Arc::new(BpfQuota::new(8192));
    let mut arena = ArenaMap::new(16 * 4096, 4, Arc::clone(&quota)).unwrap();
    let s0 = arena.stats();
    assert_eq!(s0.virtual_size, 16 * 4096);
    assert_eq!(s0.max_physical_pages, 4);
    assert_eq!(s0.faulted_pages, 0);
    assert_eq!(s0.backed_bytes, 0);
    arena.write(8192, &[0xAB; 16]).unwrap();
    let s1 = arena.stats();
    assert_eq!(s1.faulted_pages, 1);
    assert_eq!(s1.backed_bytes, ARENA_PAGE_SIZE);
    arena.punch_hole(8192, 4096).unwrap();
    let s2 = arena.stats();
    assert_eq!(s2.faulted_pages, 0);
    assert_eq!(s2.backed_bytes, 0);
}

#[test]
fn uapi_stream_read_lsm_scx_isolation_and_jit_gate() {
    let sr = BpfProgStreamReadAttr {
        stream_id: 2,
        prog_fd: 5,
        len: 128,
        flags: 0,
        stream_buf: 0x7000,
    };
    let sr_raw = sr.encode_le();
    assert_eq!(sr_raw.len(), BPF_PROG_STREAM_READ_ATTR_SIZE_V1);
    assert_eq!(BpfProgStreamReadAttr::decode(&sr_raw), Ok(sr));
    let mut bad_sr = sr;
    bad_sr.stream_id = 3;
    assert_eq!(
        BpfProgStreamReadAttr::decode(&bad_sr.encode_le()),
        Err(BpfError::InvalidArg)
    );
    bad_sr = sr;
    bad_sr.len = MAX_BPF_STREAM_READ_LEN + 1;
    assert_eq!(
        BpfProgStreamReadAttr::decode(&bad_sr.encode_le()),
        Err(BpfError::InvalidArg)
    );
    bad_sr = sr;
    bad_sr.stream_buf = 0;
    assert_eq!(
        BpfProgStreamReadAttr::decode(&bad_sr.encode_le()),
        Err(BpfError::InvalidArg)
    );
    let mut ext_sr = vec![0u8; BPF_PROG_STREAM_READ_ATTR_SIZE_V1 + 4];
    ext_sr[..BPF_PROG_STREAM_READ_ATTR_SIZE_V1].copy_from_slice(&sr_raw);
    assert_eq!(BpfProgStreamReadAttr::decode(&ext_sr), Ok(sr));
    ext_sr[BPF_PROG_STREAM_READ_ATTR_SIZE_V1] = 0xAA;
    assert_eq!(
        BpfProgStreamReadAttr::decode(&ext_sr),
        Err(BpfError::TooBig)
    );

    // sched_ext RT-M3 isolation checks.
    assert_eq!(
        check_scx_rt_isolation(ScxDispatchRequest {
            rt_isolated_mask: 0b0011,
            target_cpu_mask: 0b1100,
            slice_ns: 1_000_000,
            ops_flags: 0,
        }),
        Ok(())
    );
    assert_eq!(
        check_scx_rt_isolation(ScxDispatchRequest {
            rt_isolated_mask: 0b0011,
            target_cpu_mask: 0b0110,
            slice_ns: 1_000_000,
            ops_flags: 0,
        }),
        Err(BpfError::Perm)
    );
    assert_eq!(
        check_scx_rt_isolation(ScxDispatchRequest {
            rt_isolated_mask: 0,
            target_cpu_mask: 0b0001,
            slice_ns: MAX_SCX_SLICE_NS + 1,
            ops_flags: 0,
        }),
        Err(BpfError::InvalidArg)
    );

    // LSM attach checks.
    assert_eq!(check_lsm_attach_policy(42, true), Ok(()));
    assert_eq!(check_lsm_attach_policy(0, true), Err(BpfError::InvalidArg));
    assert_eq!(check_lsm_attach_policy(42, false), Err(BpfError::Perm));

    // OpenBSD interpreter-only & HVCI W^X JIT gate.
    assert_eq!(
        check_jit_exec_gate(BpfJitGateMode::Off, true, true, true),
        Err(BpfError::Perm)
    );
    assert_eq!(
        check_jit_exec_gate(BpfJitGateMode::InterpreterOnly, true, false, false),
        Ok(false)
    );
    assert_eq!(
        check_jit_exec_gate(BpfJitGateMode::WxSealedJit, true, false, true),
        Err(BpfError::Perm)
    );
    assert_eq!(
        check_jit_exec_gate(BpfJitGateMode::WxSealedJit, true, true, false),
        Err(BpfError::Perm)
    );
    assert_eq!(
        check_jit_exec_gate(BpfJitGateMode::WxSealedJit, true, true, true),
        Ok(true)
    );
}

#[test]
fn test_arena_mmap_range_and_external_quota() {
    let page = ARENA_PAGE_SIZE as u64;
    let vsize = 8 * page;
    // Reject zero length, unaligned offset, overflow, OOB, and > max_physical_pages.
    assert_eq!(
        validate_arena_mmap_range(vsize, 4, 0, 0),
        Err(BpfError::InvalidArg)
    );
    assert_eq!(
        validate_arena_mmap_range(vsize, 4, 1, page),
        Err(BpfError::InvalidArg)
    );
    assert_eq!(
        validate_arena_mmap_range(vsize, 4, u64::MAX - page + 1, 2 * page),
        Err(BpfError::Overflow)
    );
    assert_eq!(
        validate_arena_mmap_range(vsize, 4, vsize, page),
        Err(BpfError::Fault)
    );
    assert_eq!(
        validate_arena_mmap_range(vsize, 4, 0, 5 * page),
        Err(BpfError::NoMem)
    );
    assert_eq!(
        validate_arena_mmap_range(vsize, 4, page, 2 * page),
        Ok((1, 3))
    );

    // External reservation charges once, respects cumulative max_physical_pages + quota,
    // promotes cleanly on write/fault_page without double-charging, and refunds on drop.
    let quota = Arc::new(BpfQuota::new(3 * ARENA_PAGE_SIZE));
    {
        let mut arena = ArenaMap::new(vsize, 4, quota.clone()).unwrap();
        assert_eq!(arena.reserve_external_range(0, 2 * page), Ok(2));
        assert_eq!(arena.faulted_pages(), 2);
        assert_eq!(arena.backed_bytes(), 2 * ARENA_PAGE_SIZE);
        assert_eq!(quota.live_bytes(), 2 * ARENA_PAGE_SIZE);

        // Overlapping reservation charges zero extra pages.
        assert_eq!(arena.reserve_external_range(page, page), Ok(0));
        assert_eq!(quota.live_bytes(), 2 * ARENA_PAGE_SIZE);

        // Exceeding quota fails atomically with zero mutation.
        assert_eq!(
            arena.reserve_external_range(2 * page, 2 * page),
            Err(BpfError::NoMem)
        );
        assert_eq!(arena.faulted_pages(), 2);
        assert!(!arena.is_page_faulted(2));

        // Promoting an externally reserved page via write does not double-charge.
        arena.write(0, b"hi").unwrap();
        assert_eq!(arena.faulted_pages(), 2);
        assert_eq!(quota.live_bytes(), 2 * ARENA_PAGE_SIZE);

        // Punching hole over an externally reserved page refunds quota.
        assert_eq!(arena.punch_hole(page, page), Ok(1));
        assert_eq!(arena.faulted_pages(), 1);
        assert_eq!(quota.live_bytes(), ARENA_PAGE_SIZE);
    }
    assert_eq!(quota.live_bytes(), 0);
}

#[test]
fn linux74_stream_open_btf_loc_and_arena_fetch_atomics() {
    use crate::btf::{BTF_LOC_ENTRY_SIZE, BtfKind, BtfLocEntry};
    use crate::interp::{ExecContext, ExecResult, NoopDispatcher, execute};
    use crate::isa::{
        BPF_ATOMIC, BPF_ATOMIC_AND, BPF_ATOMIC_FETCH, BPF_ATOMIC_OR, BPF_ATOMIC_XOR, BPF_DW,
        BPF_EXIT, BPF_JMP, BPF_REG_0, BPF_REG_1, BPF_REG_2, BPF_STX, BPF_W, BpfInsn,
    };
    use crate::uapi::{
        BPF_F_STREAM_NONBLOCK, BPF_PROG_STREAM_OPEN_ATTR_SIZE_V1, BpfProgStreamOpenAttr,
    };

    // Linux v7.4 enum bpf_cmd values.
    assert_eq!(BpfCmd::from_raw(37), Ok(BpfCmd::ProgStreamReadByFd));
    assert_eq!(BpfCmd::from_raw(39), Ok(BpfCmd::ProgStreamOpen));

    let open = BpfProgStreamOpenAttr {
        prog_fd: 5,
        stream_id: 1,
        flags: BPF_F_STREAM_NONBLOCK,
    };
    let raw = open.encode_le();
    assert_eq!(BpfProgStreamOpenAttr::decode(&raw), Ok(open));
    let mut bad_ext = [0u8; BPF_PROG_STREAM_OPEN_ATTR_SIZE_V1 + 1];
    bad_ext[..BPF_PROG_STREAM_OPEN_ATTR_SIZE_V1].copy_from_slice(&raw);
    bad_ext[BPF_PROG_STREAM_OPEN_ATTR_SIZE_V1] = 1;
    assert_eq!(
        BpfProgStreamOpenAttr::decode(&bad_ext),
        Err(BpfError::TooBig)
    );
    let bad_flag = BpfProgStreamOpenAttr {
        prog_fd: 5,
        stream_id: 2,
        flags: 2,
    };
    assert_eq!(
        BpfProgStreamOpenAttr::decode(&bad_flag.encode_le()),
        Err(BpfError::InvalidArg)
    );

    // Linux v7.4 BTF_KIND_LOC_{PARAM,PROTO,SEC}.
    assert_eq!(BtfKind::from_raw(20), Some(BtfKind::LocParam));
    assert_eq!(BtfKind::from_raw(21), Some(BtfKind::LocProto));
    assert_eq!(BtfKind::from_raw(22), Some(BtfKind::LocSec));
    assert_eq!(BtfKind::LocParam.payload_len(3), Some(16));
    assert_eq!(BtfKind::LocProto.payload_len(3), Some(12));
    assert_eq!(BtfKind::LocSec.payload_len(2), Some(24));
    let mut loc_raw = [0u8; BTF_LOC_ENTRY_SIZE];
    loc_raw[0..4].copy_from_slice(&7u32.to_le_bytes());
    loc_raw[4..8].copy_from_slice(&21u32.to_le_bytes());
    loc_raw[8..12].copy_from_slice(&0x100u32.to_le_bytes());
    assert_eq!(
        BtfLocEntry::decode_le(&loc_raw),
        Some(BtfLocEntry {
            func: 7,
            loc_proto: 21,
            offset: 0x100,
        })
    );

    // Fetch AND/OR/XOR atomics (64-bit DW and 32-bit W) via execute() on CtxPtr
    // (same `apply_atomic` helper used by CtxPtr, ArenaPtr, and StackPtr in interp.rs).
    for (size_flag, imm_op, init, arg, expected_old, expected_new) in [
        (
            BPF_DW,
            BPF_ATOMIC_OR | BPF_ATOMIC_FETCH,
            0x0F0F_u64,
            0x00FF_u64,
            0x0F0F_u64,
            0x0FFF_u64,
        ),
        (
            BPF_DW,
            BPF_ATOMIC_AND | BPF_ATOMIC_FETCH,
            0x0FFF_u64,
            0x00FF_u64,
            0x0FFF_u64,
            0x00FF_u64,
        ),
        (
            BPF_DW,
            BPF_ATOMIC_XOR | BPF_ATOMIC_FETCH,
            0x00FF_u64,
            0x0F0F_u64,
            0x00FF_u64,
            0x0FF0_u64,
        ),
        (
            BPF_W,
            BPF_ATOMIC_OR | BPF_ATOMIC_FETCH,
            0x0000_00F0_u64,
            0x0000_000F_u64,
            0x0000_00F0_u64,
            0x0000_00FF_u64,
        ),
    ] {
        let mut ctx = [0u8; 16];
        ctx[0..8].copy_from_slice(&init.to_le_bytes());
        let mut arena = [0u8; 0];
        let prog = [
            BpfInsn::new(0xB7, BPF_REG_2, 0, 0, arg as i32), // mov64 r2, arg
            BpfInsn::new(
                BPF_STX | BPF_ATOMIC | size_flag,
                BPF_REG_1,
                BPF_REG_2,
                0,
                imm_op,
            ),
            BpfInsn::new(0xBF, BPF_REG_0, BPF_REG_2, 0, 0), // mov64 r0, r2
            BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
        ];
        let mut env = ExecContext::new(&mut ctx, &mut arena);
        assert_eq!(
            execute(&prog, &mut env, &mut NoopDispatcher),
            Ok(ExecResult::Returned(expected_old))
        );
        let stored = u64::from_le_bytes(ctx[0..8].try_into().unwrap());
        assert_eq!(stored, expected_new);
    }
}
