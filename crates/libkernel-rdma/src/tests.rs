//! Unit tests for the resource DAG, pin state machine, SGE decoding and pin quotas.

extern crate alloc;

use crate::RdmaError;
use crate::access::Access;
use crate::handle::{Handle, Key, ObjectKind, kind};
use crate::pin::{DmaGate, PinPhase, PinSource, PinnedRegion};
use crate::quota::{MemlockAccount, PAGE_SIZE, PinCharge, PinLimits};
use crate::sge::{IovaRange, MAX_MSG_LEN, MAX_SGE, Sge, decode_sge_list};
use crate::table::ResourceTable;
use alloc::sync::Arc;
use elymalloc_core::{ArenaConfig, ArenaQuota};
use libkernel_security::toctou::CopyOnceSlice;

const UNLIMITED: PinLimits = PinLimits {
    memlock_bytes: None,
    cap_ipc_lock: false,
};

struct Budgets {
    memlock: Arc<MemlockAccount>,
    partition: Arc<ArenaQuota>,
}

impl Budgets {
    fn new(partition_bytes: usize) -> Self {
        Self {
            memlock: Arc::new(MemlockAccount::new()),
            partition: Arc::new(ArenaQuota::new(ArenaConfig::partition(partition_bytes))),
        }
    }

    fn region(&self, start: u64, pages: u64, writable: bool) -> PinnedRegion {
        let charge = PinCharge::try_new(&self.memlock, &self.partition, pages, UNLIMITED).unwrap();
        let region = PinnedRegion::new(
            PinSource::UserPages {
                start,
                pages,
                writable,
            },
            charge,
        )
        .unwrap();
        region.gate().complete_map().unwrap();
        region
    }
}

struct Fixture {
    table: ResourceTable<32>,
    device: Handle<kind::Device>,
    ctx: Handle<kind::Context>,
    pd: Handle<kind::Pd>,
    cq: Handle<kind::Cq>,
}

impl Fixture {
    fn new() -> Self {
        let mut table = ResourceTable::new();
        let device = table.create_device().unwrap();
        let ctx = table.create_context(device).unwrap();
        let pd = table.alloc_pd(ctx).unwrap();
        let cq = table.create_cq(pd).unwrap();
        Self {
            table,
            device,
            ctx,
            pd,
            cq,
        }
    }

    fn qp(&mut self) -> Handle<kind::Qp> {
        self.table
            .create_qp(self.pd, self.cq, self.cq, None, None)
            .unwrap()
    }
}

fn drain(gate: &DmaGate) {
    gate.complete_unmap().unwrap();
    gate.try_quiesce().unwrap();
    gate.release().unwrap();
}

#[test]
fn dag_refuses_parent_teardown_until_children_are_gone() {
    let mut f = Fixture::new();
    let srq = f.table.create_srq(f.pd).unwrap();
    let qp = f
        .table
        .create_qp(f.pd, f.cq, f.cq, Some(srq), None)
        .unwrap();
    assert!(f.table.check_invariants());

    assert_eq!(f.table.destroy(f.device), Err(RdmaError::Busy));
    assert_eq!(f.table.destroy(f.ctx), Err(RdmaError::Busy));
    assert_eq!(f.table.destroy(f.pd), Err(RdmaError::Busy));
    assert_eq!(f.table.destroy(f.cq), Err(RdmaError::Busy));
    assert_eq!(f.table.destroy(srq), Err(RdmaError::Busy));
    assert_eq!(f.table.dependents(f.cq), Ok(1));

    f.table.destroy(qp).unwrap();
    f.table.destroy(srq).unwrap();
    f.table.destroy(f.cq).unwrap();
    f.table.destroy(f.pd).unwrap();
    f.table.destroy(f.ctx).unwrap();
    f.table.destroy(f.device).unwrap();
    assert_eq!(f.table.live_count(), 0);
    assert!(f.table.check_invariants());
}

#[test]
fn stale_handles_and_wrong_kinds_are_rejected() {
    let mut f = Fixture::new();
    let ah = f.table.create_ah(f.pd).unwrap();
    f.table.destroy(ah).unwrap();
    assert_eq!(f.table.destroy(ah), Err(RdmaError::InvalidHandle));

    let reused = f.table.create_ah(f.pd).unwrap();
    assert_eq!(reused.index(), ah.index());
    assert_ne!(reused.generation(), ah.generation());
    assert_eq!(f.table.kind_of(ah.key()), None);

    let forged = Handle::<kind::Cq>::from_key(reused.key());
    assert_eq!(f.table.dependents(forged), Err(RdmaError::InvalidHandle));
    assert_eq!(
        f.table
            .dependents(Handle::<kind::Pd>::from_key(Key(u32::MAX))),
        Err(RdmaError::InvalidHandle)
    );
}

#[test]
fn qp_rejects_cross_pd_queues() {
    let mut f = Fixture::new();
    let other_pd = f.table.alloc_pd(f.ctx).unwrap();
    let other_cq = f.table.create_cq(other_pd).unwrap();
    let other_job = f.table.create_job(other_pd).unwrap();
    assert_eq!(
        f.table.create_qp(f.pd, f.cq, other_cq, None, None),
        Err(RdmaError::CrossDomain)
    );
    assert_eq!(
        f.table.create_qp(f.pd, f.cq, f.cq, None, Some(other_job)),
        Err(RdmaError::CrossDomain)
    );
    let second_cq = f.table.create_cq(f.pd).unwrap();
    let qp = f
        .table
        .create_qp(f.pd, f.cq, second_cq, None, None)
        .unwrap();
    assert_eq!(f.table.dependents(second_cq), Ok(1));
    assert!(f.table.check_invariants());
    f.table.destroy(qp).unwrap();
    assert_eq!(f.table.dependents(second_cq), Ok(0));
}

#[test]
fn mr_teardown_requires_revoke_unmap_quiesce_release() {
    let budgets = Budgets::new(1 << 20);
    let mut f = Fixture::new();
    let qp = f.qp();
    let region = budgets.region(0x10_0000, 2, true);
    let iova = IovaRange::new(0x10_0000, 2 * PAGE_SIZE).unwrap();
    let mr = f
        .table
        .reg_mr(f.pd, region, iova, Access::LOCAL_WRITE)
        .unwrap();
    assert_eq!(budgets.memlock.pinned_pages(), 2);

    let sge = Sge {
        addr: 0x10_0100,
        length: 64,
        lkey: mr.key(),
    };
    let ticket = f.table.admit_local(qp, sge, true).unwrap();

    assert_eq!(f.table.destroy_mr(mr), Err(RdmaError::Busy));
    let gate = f.table.revoke_mr(mr).unwrap();
    assert_eq!(gate.phase(), PinPhase::Revoking);
    assert_eq!(
        f.table.admit_local(qp, sge, true).map(drop),
        Err(RdmaError::InvalidHandle)
    );
    gate.complete_unmap().unwrap();
    assert_eq!(gate.try_quiesce(), Err(RdmaError::Busy));
    assert_eq!(gate.release(), Err(RdmaError::InvalidTransition));
    assert_eq!(f.table.destroy_mr(mr), Err(RdmaError::Busy));

    drop(ticket);
    gate.try_quiesce().unwrap();
    gate.release().unwrap();
    assert_eq!(budgets.memlock.pinned_pages(), 2);
    let source = f.table.destroy_mr(mr).unwrap();
    assert!(matches!(source, PinSource::UserPages { pages: 2, .. }));
    assert_eq!(budgets.memlock.pinned_pages(), 0);
    assert_eq!(budgets.partition.stats().live_bytes, 0);
    assert!(f.table.check_invariants());
}

#[test]
fn dma_buf_eviction_and_dereg_race_is_idempotent() {
    let budgets = Budgets::new(1 << 20);
    let mut f = Fixture::new();
    let charge = PinCharge::try_new(&budgets.memlock, &budgets.partition, 4, UNLIMITED).unwrap();
    let region = PinnedRegion::new(PinSource::DmaBuf { id: 7, pages: 4 }, charge).unwrap();
    region.gate().complete_map().unwrap();
    let exporter_gate = Arc::clone(region.gate());
    let mr = f
        .table
        .reg_mr(
            f.pd,
            region,
            IovaRange::new(0, 4 * PAGE_SIZE).unwrap(),
            Access::LOCAL_WRITE,
        )
        .unwrap();

    assert!(exporter_gate.revoke());
    assert!(!exporter_gate.revoke());
    let gate = f.table.revoke_mr(mr).unwrap();
    assert!(Arc::ptr_eq(&gate, &exporter_gate));
    assert_eq!(gate.complete_map(), Err(RdmaError::InvalidTransition));
    drain(&gate);
    assert_eq!(
        f.table.destroy_mr(mr),
        Ok(PinSource::DmaBuf { id: 7, pages: 4 })
    );
}

#[test]
fn reg_mr_rejects_unmapped_overlong_and_readonly_write() {
    let budgets = Budgets::new(1 << 20);
    let mut f = Fixture::new();

    let charge = PinCharge::try_new(&budgets.memlock, &budgets.partition, 1, UNLIMITED).unwrap();
    let unmapped = PinnedRegion::new(
        PinSource::UserPages {
            start: 0x1000,
            pages: 1,
            writable: true,
        },
        charge,
    )
    .unwrap();
    let iova = IovaRange::new(0x1000, PAGE_SIZE).unwrap();
    let (err, unmapped) = f
        .table
        .reg_mr(f.pd, unmapped, iova, Access::LOCAL_WRITE)
        .unwrap_err();
    assert_eq!(err, RdmaError::InvalidTransition);
    drop(unmapped);
    // A region dropped before release stays charged: its pages were never unpinned.
    assert_eq!(budgets.memlock.pinned_pages(), 1);

    let small = budgets.region(0x2000, 1, true);
    let straddle = IovaRange::new(0x2800, PAGE_SIZE).unwrap();
    let (err, _) = f
        .table
        .reg_mr(f.pd, small, straddle, Access::LOCAL_WRITE)
        .unwrap_err();
    assert_eq!(err, RdmaError::OutOfBounds);

    let readonly = budgets.region(0x3000, 1, false);
    let (err, _) = f
        .table
        .reg_mr(
            f.pd,
            readonly,
            IovaRange::new(0x3000, PAGE_SIZE).unwrap(),
            Access::LOCAL_WRITE,
        )
        .unwrap_err();
    assert_eq!(err, RdmaError::AccessDenied);
}

#[test]
fn remote_access_checks_pd_rights_and_bounds() {
    let budgets = Budgets::new(1 << 20);
    let mut f = Fixture::new();
    let qp = f.qp();
    let access = Access::LOCAL_WRITE | Access::REMOTE_READ;
    let mr = f
        .table
        .reg_mr(
            f.pd,
            budgets.region(0x4000, 1, true),
            IovaRange::new(0x4000, PAGE_SIZE).unwrap(),
            access,
        )
        .unwrap();

    drop(
        f.table
            .admit_remote(qp, mr.key(), 0x4000, 128, Access::REMOTE_READ)
            .unwrap(),
    );
    assert_eq!(
        f.table
            .admit_remote(qp, mr.key(), 0x4000, 128, Access::REMOTE_WRITE)
            .map(drop),
        Err(RdmaError::AccessDenied)
    );
    assert_eq!(
        f.table
            .admit_remote(qp, mr.key(), 0x4F00, 0x200, Access::REMOTE_READ)
            .map(drop),
        Err(RdmaError::OutOfBounds)
    );
    assert_eq!(
        f.table
            .admit_remote(qp, mr.key(), u64::MAX, 2, Access::REMOTE_READ)
            .map(drop),
        Err(RdmaError::OutOfBounds)
    );

    let other_pd = f.table.alloc_pd(f.ctx).unwrap();
    let other_cq = f.table.create_cq(other_pd).unwrap();
    let other_qp = f
        .table
        .create_qp(other_pd, other_cq, other_cq, None, None)
        .unwrap();
    assert_eq!(
        f.table
            .admit_remote(other_qp, mr.key(), 0x4000, 8, Access::REMOTE_READ)
            .map(drop),
        Err(RdmaError::CrossDomain)
    );
    assert_eq!(
        f.table
            .admit_remote(qp, f.cq.key(), 0x4000, 8, Access::REMOTE_READ)
            .map(drop),
        Err(RdmaError::InvalidHandle)
    );
}

#[test]
fn memory_window_bind_pins_region_and_rotates_rkey() {
    let budgets = Budgets::new(1 << 20);
    let mut f = Fixture::new();
    let qp = f.qp();
    let mr = f
        .table
        .reg_mr(
            f.pd,
            budgets.region(0x8000, 2, true),
            IovaRange::new(0x8000, 2 * PAGE_SIZE).unwrap(),
            Access::LOCAL_WRITE | Access::REMOTE_WRITE | Access::MW_BIND,
        )
        .unwrap();
    let mw = f.table.alloc_mw(f.pd).unwrap();

    assert_eq!(
        f.table
            .bind_mw(mw, mr, 0x8000, PAGE_SIZE, Access::REMOTE_READ)
            .map(drop),
        Err(RdmaError::AccessDenied)
    );
    assert_eq!(
        f.table
            .bind_mw(mw, mr, 0x9800, PAGE_SIZE, Access::REMOTE_WRITE)
            .map(drop),
        Err(RdmaError::OutOfBounds)
    );
    let bound = f
        .table
        .bind_mw(mw, mr, 0x8800, 0x100, Access::REMOTE_WRITE)
        .unwrap();
    assert_eq!(f.table.dependents(mw), Err(RdmaError::InvalidHandle));
    assert_eq!(f.table.dependents(mr), Ok(1));
    assert!(f.table.check_invariants());

    drop(
        f.table
            .admit_remote(qp, bound.key(), 0x8800, 0x100, Access::REMOTE_WRITE)
            .unwrap(),
    );
    assert_eq!(
        f.table
            .admit_remote(qp, bound.key(), 0x8000, 8, Access::REMOTE_WRITE)
            .map(drop),
        Err(RdmaError::OutOfBounds)
    );
    assert_eq!(f.table.revoke_mr(mr).map(drop), Err(RdmaError::Busy));

    let unbound = f.table.invalidate_mw(bound).unwrap();
    assert_eq!(
        f.table
            .admit_remote(qp, bound.key(), 0x8800, 8, Access::REMOTE_WRITE)
            .map(drop),
        Err(RdmaError::InvalidHandle)
    );
    assert_eq!(f.table.dependents(mr), Ok(0));
    f.table.destroy(unbound).unwrap();
    let gate = f.table.revoke_mr(mr).unwrap();
    drain(&gate);
    f.table.destroy_mr(mr).unwrap();
    assert!(f.table.check_invariants());
}

#[test]
fn destroying_bound_window_releases_region() {
    let budgets = Budgets::new(1 << 20);
    let mut f = Fixture::new();
    let mr = f
        .table
        .reg_mr(
            f.pd,
            budgets.region(0, 1, true),
            IovaRange::new(0, PAGE_SIZE).unwrap(),
            Access::LOCAL_WRITE | Access::REMOTE_READ | Access::MW_BIND,
        )
        .unwrap();
    let mw = f.table.alloc_mw(f.pd).unwrap();
    let bound = f.table.bind_mw(mw, mr, 0, 16, Access::REMOTE_READ).unwrap();
    f.table.destroy(bound).unwrap();
    assert_eq!(f.table.dependents(mr), Ok(0));
    assert!(f.table.check_invariants());
}

#[test]
fn table_full_rejects_insert() {
    let mut table = ResourceTable::<2>::new();
    let dev = table.create_device().unwrap();
    let ctx = table.create_context(dev).unwrap();
    assert_eq!(table.alloc_pd(ctx), Err(RdmaError::TableFull));
}

#[test]
#[cfg_attr(miri, ignore = "walks all 65536 slot generations")]
fn exhausted_slot_generation_is_retired() {
    let mut tiny = ResourceTable::<1>::new();
    let mut last = tiny.create_device().unwrap();
    for _ in 0..u16::MAX {
        tiny.destroy(last).unwrap();
        match tiny.create_device() {
            Ok(h) => last = h,
            Err(err) => {
                assert_eq!(err, RdmaError::TableFull);
                return;
            }
        }
    }
    tiny.destroy(last).unwrap();
    assert_eq!(tiny.create_device(), Err(RdmaError::TableFull));
}

#[test]
fn pin_gate_is_monotone() {
    let gate = Arc::new(DmaGate::new());
    assert_eq!(
        gate.try_begin_dma().map(drop),
        Err(RdmaError::InvalidHandle)
    );
    assert_eq!(gate.complete_unmap(), Err(RdmaError::InvalidTransition));
    gate.complete_map().unwrap();
    assert_eq!(gate.complete_map(), Err(RdmaError::InvalidTransition));
    let ticket = gate.try_begin_dma().unwrap();
    assert_eq!(gate.inflight(), 1);
    assert!(gate.revoke());
    assert_eq!(gate.phase(), PinPhase::Revoking);
    assert_eq!(gate.try_quiesce(), Err(RdmaError::InvalidTransition));
    gate.complete_unmap().unwrap();
    assert_eq!(gate.try_quiesce(), Err(RdmaError::Busy));
    drop(ticket);
    assert_eq!(gate.inflight(), 0);
    gate.try_quiesce().unwrap();
    gate.release().unwrap();
    assert!(!gate.revoke());
    assert_eq!(gate.phase(), PinPhase::Released);
}

#[test]
fn pin_charge_enforces_memlock_and_partition_quota() {
    let budgets = Budgets::new(4 * PAGE_SIZE as usize);
    let limits = PinLimits {
        memlock_bytes: Some(3 * PAGE_SIZE),
        cap_ipc_lock: false,
    };
    let a = PinCharge::try_new(&budgets.memlock, &budgets.partition, 2, limits).unwrap();
    assert_eq!(
        PinCharge::try_new(&budgets.memlock, &budgets.partition, 2, limits).map(drop),
        Err(RdmaError::QuotaExceeded)
    );
    let privileged = PinLimits {
        memlock_bytes: Some(0),
        cap_ipc_lock: true,
    };
    let b = PinCharge::try_new(&budgets.memlock, &budgets.partition, 2, privileged).unwrap();
    assert_eq!(
        PinCharge::try_new(&budgets.memlock, &budgets.partition, 1, privileged).map(drop),
        Err(RdmaError::QuotaExceeded)
    );
    // The partition rejection must not leak the memlock charge.
    assert_eq!(budgets.memlock.pinned_pages(), 4);
    drop(a);
    drop(b);
    assert_eq!(budgets.memlock.pinned_pages(), 0);
    assert_eq!(budgets.partition.stats().live_bytes, 0);
    assert_eq!(
        PinCharge::try_new(&budgets.memlock, &budgets.partition, 0, UNLIMITED).map(drop),
        Err(RdmaError::InvalidArgument)
    );
    assert_eq!(
        PinCharge::try_new(&budgets.memlock, &budgets.partition, u64::MAX, UNLIMITED).map(drop),
        Err(RdmaError::QuotaExceeded)
    );
}

#[test]
fn sge_list_decoding_is_bounded() {
    let mut buf = [0u8; 3 * 16];
    for (i, chunk) in buf.as_chunks_mut::<16>().0.iter_mut().enumerate() {
        chunk[..8].copy_from_slice(&(0x1000u64 * (i as u64 + 1)).to_le_bytes());
        chunk[8..12].copy_from_slice(&256u32.to_le_bytes());
        chunk[12..].copy_from_slice(&(i as u32).to_le_bytes());
    }
    let mut out = [Sge {
        addr: 0,
        length: 0,
        lkey: Key(0),
    }; MAX_SGE];
    let mut src = CopyOnceSlice::from_kernel_snapshot(&buf);
    assert_eq!(decode_sge_list(&mut src, 3, &mut out), Ok((3, 768)));
    assert_eq!(out[2].addr, 0x3000);
    assert_eq!(out[2].lkey, Key(2));

    let mut src = CopyOnceSlice::from_kernel_snapshot(&buf);
    assert_eq!(
        decode_sge_list(&mut src, 4, &mut out),
        Err(RdmaError::InvalidArgument)
    );
    let mut src = CopyOnceSlice::from_kernel_snapshot(&buf);
    assert_eq!(
        decode_sge_list(&mut src, MAX_SGE as u32 + 1, &mut out),
        Err(RdmaError::InvalidArgument)
    );

    let mut wrap = [0u8; 16];
    wrap[..8].copy_from_slice(&(u64::MAX - 4).to_le_bytes());
    wrap[8..12].copy_from_slice(&16u32.to_le_bytes());
    let mut src = CopyOnceSlice::from_kernel_snapshot(&wrap);
    assert_eq!(
        decode_sge_list(&mut src, 1, &mut out),
        Err(RdmaError::OutOfBounds)
    );

    let mut big = [0u8; 32];
    for chunk in big.as_chunks_mut::<16>().0 {
        chunk[8..12].copy_from_slice(&((MAX_MSG_LEN / 2 + 1) as u32).to_le_bytes());
    }
    let mut src = CopyOnceSlice::from_kernel_snapshot(&big);
    assert_eq!(
        decode_sge_list(&mut src, 2, &mut out),
        Err(RdmaError::OutOfBounds)
    );
}

#[test]
fn iova_and_access_validation() {
    assert_eq!(IovaRange::new(0, 0), Err(RdmaError::OutOfBounds));
    assert_eq!(IovaRange::new(u64::MAX, 2), Err(RdmaError::OutOfBounds));
    assert_eq!(IovaRange::user(0, 8), Err(RdmaError::OutOfBounds));
    assert_eq!(
        IovaRange::user(0xFFFF_8000_0000_0000, 8),
        Err(RdmaError::OutOfBounds)
    );
    assert!(IovaRange::user(0x40_0000, 8).is_ok());
    assert_eq!(IovaRange::new(0xFFF, 2).unwrap().pages(), 2);
    assert_eq!(IovaRange::new(0x1000, 0x1000).unwrap().pages(), 1);

    assert_eq!(Access::decode(1 << 30), Err(RdmaError::AccessDenied));
    assert_eq!(
        Access::decode(Access::REMOTE_WRITE.bits()),
        Err(RdmaError::AccessDenied)
    );
    assert!(Access::decode((Access::REMOTE_WRITE | Access::LOCAL_WRITE).bits()).is_ok());
}

#[test]
fn ranks_make_every_edge_point_down() {
    use ObjectKind::*;
    let edges = [
        (Device, Context),
        (Context, Pd),
        (Pd, Mr),
        (Pd, Mw),
        (Pd, Cq),
        (Pd, Srq),
        (Pd, Ah),
        (Pd, Job),
        (Pd, Qp),
        (Cq, Qp),
        (Srq, Qp),
        (Job, Qp),
        (Mr, Mw),
    ];
    for (parent, child) in edges {
        assert!(parent.rank() < child.rank(), "{parent:?} -> {child:?}");
    }
}

#[test]
fn errno_mapping_matches_linux() {
    assert_eq!(RdmaError::Busy.errno(), 16);
    assert_eq!(RdmaError::QuotaExceeded.errno(), 12);
    assert_eq!(RdmaError::AccessDenied.errno(), 13);
    assert_eq!(RdmaError::InvalidHandle.errno(), 22);
}
