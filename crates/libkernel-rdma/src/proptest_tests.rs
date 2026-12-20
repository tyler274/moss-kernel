//! Property-based tests for the resource DAG, pin gate, and SGE bounds.

extern crate alloc;

use crate::RdmaError;
use crate::access::Access;
use crate::handle::{Handle, Key, kind};
use crate::pin::{DmaGate, PinPhase, PinSource, PinnedRegion};
use crate::quota::{MemlockAccount, PAGE_SIZE, PinCharge, PinLimits};
use crate::sge::{IovaRange, MAX_MSG_LEN, MAX_SGE, Sge, decode_sge_list};
use crate::table::ResourceTable;
use alloc::sync::Arc;
use alloc::vec::Vec;
use elymalloc_core::{ArenaConfig, ArenaQuota};
use libkernel_security::toctou::CopyOnceSlice;
use proptest::prelude::*;

const UNLIMITED: PinLimits = PinLimits {
    memlock_bytes: None,
    cap_ipc_lock: false,
};

#[derive(Clone, Debug)]
enum Op {
    Device,
    Context(usize),
    Pd(usize),
    Cq(usize),
    Srq(usize),
    Ah(usize),
    Job(usize),
    Mw(usize),
    Mr(usize, u8),
    Qp(usize, usize, usize, Option<usize>),
    Bind(usize, usize),
    Revoke(usize),
    Drain(usize),
    DestroyMr(usize),
    Destroy(usize),
    Admit(usize, usize, u16),
}

fn op() -> impl Strategy<Value = Op> {
    let i = || 0usize..12;
    prop_oneof![
        Just(Op::Device),
        i().prop_map(Op::Context),
        i().prop_map(Op::Pd),
        i().prop_map(Op::Cq),
        i().prop_map(Op::Srq),
        i().prop_map(Op::Ah),
        i().prop_map(Op::Job),
        i().prop_map(Op::Mw),
        (i(), 1u8..4).prop_map(|(a, p)| Op::Mr(a, p)),
        (i(), i(), i(), proptest::option::of(i())).prop_map(|(a, b, c, d)| Op::Qp(a, b, c, d)),
        (i(), i()).prop_map(|(a, b)| Op::Bind(a, b)),
        i().prop_map(Op::Revoke),
        i().prop_map(Op::Drain),
        i().prop_map(Op::DestroyMr),
        i().prop_map(Op::Destroy),
        (i(), i(), any::<u16>()).prop_map(|(a, b, c)| Op::Admit(a, b, c)),
    ]
}

/// Every key the model has ever seen, including stale ones, so ops also exercise
/// generation checks and kind confusion.
#[derive(Default)]
struct Keys(Vec<Key>);

impl Keys {
    fn pick<K: crate::handle::Kind>(&self, i: usize) -> Handle<K> {
        if self.0.is_empty() {
            Handle::from_key(Key(0))
        } else {
            Handle::from_key(self.0[i % self.0.len()])
        }
    }

    fn push<K: crate::handle::Kind>(&mut self, h: Result<Handle<K>, RdmaError>) {
        if let Ok(h) = h {
            self.0.push(h.key());
        }
    }
}

fn destroy_any(table: &mut ResourceTable<24>, key: Key) -> Result<(), RdmaError> {
    use crate::handle::ObjectKind as K;
    match table.kind_of(key) {
        Some(K::Device) => table.destroy(Handle::<kind::Device>::from_key(key)),
        Some(K::Context) => table.destroy(Handle::<kind::Context>::from_key(key)),
        Some(K::Pd) => table.destroy(Handle::<kind::Pd>::from_key(key)),
        Some(K::Cq) => table.destroy(Handle::<kind::Cq>::from_key(key)),
        Some(K::Srq) => table.destroy(Handle::<kind::Srq>::from_key(key)),
        Some(K::Ah) => table.destroy(Handle::<kind::Ah>::from_key(key)),
        Some(K::Job) => table.destroy(Handle::<kind::Job>::from_key(key)),
        Some(K::Mw) => table.destroy(Handle::<kind::Mw>::from_key(key)),
        Some(K::Qp) => table.destroy(Handle::<kind::Qp>::from_key(key)),
        Some(K::Mr) | None => Err(RdmaError::InvalidHandle),
    }
}

proptest! {
    #[test]
    fn random_verbs_sequences_preserve_dag_and_pin_invariants(
        ops in proptest::collection::vec(op(), 1..80),
    ) {
        let memlock = Arc::new(MemlockAccount::new());
        let partition = Arc::new(ArenaQuota::new(ArenaConfig::partition(64 * PAGE_SIZE as usize)));
        let mut table = ResourceTable::<24>::new();
        let mut keys = Keys::default();
        let mut gates: Vec<(Key, Arc<DmaGate>, u64)> = Vec::new();

        for op in ops {
            match op {
                Op::Device => keys.push(table.create_device()),
                Op::Context(a) => keys.push(table.create_context(keys.pick(a))),
                Op::Pd(a) => keys.push(table.alloc_pd(keys.pick(a))),
                Op::Cq(a) => keys.push(table.create_cq(keys.pick(a))),
                Op::Srq(a) => keys.push(table.create_srq(keys.pick(a))),
                Op::Ah(a) => keys.push(table.create_ah(keys.pick(a))),
                Op::Job(a) => keys.push(table.create_job(keys.pick(a))),
                Op::Mw(a) => keys.push(table.alloc_mw(keys.pick(a))),
                Op::Mr(a, pages) => {
                    let pages = u64::from(pages);
                    let Ok(charge) = PinCharge::try_new(&memlock, &partition, pages, UNLIMITED) else {
                        continue;
                    };
                    let region = PinnedRegion::new(
                        PinSource::UserPages { start: 0, pages, writable: true },
                        charge,
                    ).unwrap();
                    region.gate().complete_map().unwrap();
                    let gate = Arc::clone(region.gate());
                    let access = Access::LOCAL_WRITE | Access::REMOTE_READ | Access::MW_BIND;
                    let iova = IovaRange::new(0, pages * PAGE_SIZE).unwrap();
                    match table.reg_mr(keys.pick(a), region, iova, access) {
                        Ok(mr) => {
                            keys.0.push(mr.key());
                            gates.push((mr.key(), gate, pages));
                        }
                        Err((_, region)) => {
                            region.gate().revoke();
                            region.gate().complete_unmap().unwrap();
                            region.gate().try_quiesce().unwrap();
                            region.gate().release().unwrap();
                            region.into_unpin().unwrap();
                        }
                    }
                }
                Op::Qp(a, b, c, d) => {
                    let srq = d.map(|d| keys.pick(d));
                    keys.push(table.create_qp(keys.pick(a), keys.pick(b), keys.pick(c), srq, None));
                }
                Op::Bind(a, b) => {
                    keys.push(table.bind_mw(keys.pick(a), keys.pick(b), 0, 64, Access::REMOTE_READ));
                }
                Op::Revoke(a) => {
                    let _ = table.revoke_mr(keys.pick(a));
                }
                Op::Drain(a) => {
                    if let Some((_, gate, _)) = gates.get(a % gates.len().max(1)) {
                        let _ = gate.complete_unmap();
                        let _ = gate.try_quiesce();
                        let _ = gate.release();
                    }
                }
                Op::DestroyMr(a) => {
                    let mr: Handle<kind::Mr> = keys.pick(a);
                    let phase = gates
                        .iter()
                        .find(|(k, _, _)| *k == mr.key())
                        .map(|(_, g, _)| g.phase());
                    let res = table.destroy_mr(mr);
                    if res.is_ok() {
                        prop_assert_eq!(phase, Some(PinPhase::Released));
                    }
                }
                Op::Destroy(a) => {
                    let key = keys.pick::<kind::Device>(a).key();
                    if destroy_any(&mut table, key).is_ok() {
                        prop_assert!(table.kind_of(key).is_none());
                    }
                }
                Op::Admit(a, b, off) => {
                    let sge = Sge { addr: u64::from(off), length: 64, lkey: keys.pick::<kind::Mr>(b).key() };
                    if let Ok(ticket) = table.admit_local(keys.pick(a), sge, true) {
                        let (_, gate, _) = gates.iter().find(|(k, _, _)| *k == sge.lkey).unwrap();
                        prop_assert_eq!(gate.phase(), PinPhase::Mapped);
                        prop_assert!(u64::from(off) + 64 <= 3 * PAGE_SIZE);
                        drop(ticket);
                    }
                }
            }
            prop_assert!(table.check_invariants());
            let live_mr_pages: u64 = gates
                .iter()
                .filter(|(k, _, _)| table.kind_of(*k).is_some())
                .map(|(_, _, pages)| pages)
                .sum();
            prop_assert_eq!(memlock.pinned_pages(), live_mr_pages);
            prop_assert_eq!(partition.stats().live_bytes as u64, live_mr_pages * PAGE_SIZE);
        }
    }

    #[test]
    fn gate_never_admits_after_revoke(steps in proptest::collection::vec(0u8..6, 1..40)) {
        let gate = Arc::new(DmaGate::new());
        let mut tickets = Vec::new();
        let mut max_phase = PinPhase::Pinned;
        for step in steps {
            match step {
                0 => { let _ = gate.complete_map(); }
                1 => if let Ok(t) = gate.try_begin_dma() { tickets.push(t); },
                2 => { tickets.pop(); }
                3 => { gate.revoke(); }
                4 => { let _ = gate.complete_unmap(); }
                _ => { let _ = gate.try_quiesce(); let _ = gate.release(); }
            }
            let phase = gate.phase();
            prop_assert!(phase >= max_phase);
            max_phase = phase;
            prop_assert_eq!(gate.inflight(), tickets.len() as u64);
            if phase >= PinPhase::Quiesced {
                prop_assert!(tickets.is_empty());
            }
            if phase > PinPhase::Mapped {
                prop_assert!(gate.try_begin_dma().is_err());
            }
        }
    }

    #[test]
    fn iova_contains_matches_wide_arithmetic(
        start in any::<u64>(),
        len in any::<u64>(),
        addr in any::<u64>(),
        alen in any::<u64>(),
    ) {
        match IovaRange::new(start, len) {
            Ok(range) => {
                let expect = u128::from(addr) >= u128::from(start)
                    && u128::from(addr) + u128::from(alen) <= u128::from(start) + u128::from(len);
                prop_assert_eq!(range.contains(addr, alen), expect);
                let first = start / PAGE_SIZE;
                let last = (u128::from(start) + u128::from(len) - 1) / u128::from(PAGE_SIZE);
                prop_assert_eq!(u128::from(range.pages()), last - u128::from(first) + 1);
            }
            Err(_) => prop_assert!(len == 0 || start.checked_add(len).is_none()),
        }
    }

    #[test]
    fn sge_decoder_accepts_exactly_the_bounded_lists(
        entries in proptest::collection::vec((any::<u64>(), any::<u32>(), any::<u32>()), 0..40),
        num_sge in 0u32..40,
    ) {
        let mut buf = Vec::new();
        for (addr, len, lkey) in &entries {
            buf.extend_from_slice(&addr.to_le_bytes());
            buf.extend_from_slice(&len.to_le_bytes());
            buf.extend_from_slice(&lkey.to_le_bytes());
        }
        let mut out = [Sge { addr: 0, length: 0, lkey: Key(0) }; MAX_SGE];
        let mut src = CopyOnceSlice::from_kernel_snapshot(&buf);
        let res = decode_sge_list(&mut src, num_sge, &mut out);

        let n = num_sge as usize;
        let mut expect = if n > MAX_SGE || n > entries.len() { None } else { Some(0u128) };
        if let Some(total) = expect.as_mut() {
            for (addr, len, _) in &entries[..n] {
                *total += u128::from(*len);
                if u128::from(*addr) + u128::from(*len) > u128::from(u64::MAX)
                    || *total > u128::from(MAX_MSG_LEN)
                {
                    expect = None;
                    break;
                }
            }
        }
        match (res, expect) {
            (Ok((count, total)), Some(want)) => {
                prop_assert_eq!(count, n);
                prop_assert_eq!(u128::from(total), want);
                for (i, (addr, len, lkey)) in entries[..n].iter().enumerate() {
                    prop_assert_eq!(out[i], Sge { addr: *addr, length: *len, lkey: Key(*lkey) });
                }
            }
            (Err(_), None) => {}
            (res, expect) => prop_assert!(false, "decoder {:?} vs model {:?}", res, expect),
        }
    }

    #[test]
    fn pin_charges_never_exceed_either_budget(
        requests in proptest::collection::vec((1u64..8, any::<bool>()), 1..30),
        memlock_pages in 0u64..32,
        partition_pages in 0usize..32,
        cap in any::<bool>(),
    ) {
        let memlock = Arc::new(MemlockAccount::new());
        let partition = Arc::new(ArenaQuota::new(ArenaConfig::partition(partition_pages * PAGE_SIZE as usize)));
        let limits = PinLimits { memlock_bytes: Some(memlock_pages * PAGE_SIZE), cap_ipc_lock: cap };
        let mut held = Vec::new();
        for (pages, release) in requests {
            if release && !held.is_empty() {
                held.remove(0);
            } else if let Ok(c) = PinCharge::try_new(&memlock, &partition, pages, limits) {
                held.push(c);
            }
            let total: u64 = held.iter().map(PinCharge::pages).sum();
            prop_assert_eq!(memlock.pinned_pages(), total);
            prop_assert_eq!(partition.stats().live_bytes as u64, total * PAGE_SIZE);
            prop_assert!(total <= partition_pages as u64);
            if !cap {
                prop_assert!(total <= memlock_pages);
            }
        }
        drop(held);
        prop_assert_eq!(memlock.pinned_pages(), 0);
        prop_assert_eq!(partition.stats().live_bytes, 0);
    }

    #[test]
    fn roce_bth_reth_roundtrip_and_post_send_layout_never_panic(
        op_idx in 0usize..11,
        solicited in any::<bool>(),
        pad_count in 0u8..4,
        pkey in any::<u16>(),
        dest_qp in 0u32..(1 << 24),
        ack_req in any::<bool>(),
        psn in 0u32..(1 << 24),
        vaddr in any::<u64>(),
        rkey in any::<u32>(),
        dma_len in any::<u32>(),
        payload in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        use crate::loopback::{BthHeader, RethHeader, RoceFrame, RoceOpcode, next_psn};
        const OPS: [RoceOpcode; 11] = [
            RoceOpcode::RcSendOnly,
            RoceOpcode::RcSendOnlyWithImm,
            RoceOpcode::RcRdmaWriteOnly,
            RoceOpcode::RcRdmaWriteOnlyWithImm,
            RoceOpcode::RcRdmaReadRequest,
            RoceOpcode::UcSendOnly,
            RoceOpcode::UcSendOnlyWithImm,
            RoceOpcode::UcRdmaWriteOnly,
            RoceOpcode::UcRdmaWriteOnlyWithImm,
            RoceOpcode::UdSendOnly,
            RoceOpcode::UdSendOnlyWithImm,
        ];
        let opcode = OPS[op_idx];
        let bth = BthHeader { opcode, solicited, pad_count, pkey, dest_qp, ack_req, psn };
        prop_assert_eq!(BthHeader::decode(bth.encode()), Some(bth));
        prop_assert!(next_psn(psn) <= 0x00ff_ffff);
        let reth = RethHeader { vaddr, rkey, dma_len };
        prop_assert_eq!(RethHeader::decode(reth.encode()), reth);
        let frame = RoceFrame::build(opcode, dest_qp, psn, solicited, Some(reth), &payload);
        prop_assert!(frame.verify_icrc(&payload));
    }

    #[test]
    fn arbitrary_post_send_payload_never_panics(
        wr_count in 0u32..4,
        sge_count in 0u32..4,
        wqe_size in any::<u32>(),
        bytes in proptest::collection::vec(any::<u8>(), 0..256),
    ) {
        use crate::loopback::{SEND_WR_SIZE, decode_send_wrs};
        let res = decode_send_wrs(&bytes, wr_count, sge_count, wqe_size);
        if let Ok(wrs) = res {
            prop_assert!(wqe_size >= SEND_WR_SIZE as u32);
            prop_assert_eq!(wrs.len(), wr_count as usize);
        }
    }

    #[test]
    fn arbitrary_post_recv_payload_never_panics(
        wr_count in 0u32..4,
        sge_count in 0u32..4,
        wqe_size in any::<u32>(),
        bytes in proptest::collection::vec(any::<u8>(), 0..160),
    ) {
        use crate::loopback::{RECV_WR_SIZE, decode_recv_wrs};
        if let Ok(wrs) = decode_recv_wrs(&bytes, wr_count, sge_count, wqe_size) {
            prop_assert!(wqe_size >= RECV_WR_SIZE as u32);
            prop_assert_eq!(wrs.len(), wr_count as usize);
        }
    }
}
