//! Zero-`kani::assume` Kani CBMC harnesses for `moss-recover`.

use crate::abi::{
    FaultAccessFlags, FaultKind, FaultReport, MOSS_FAULT_INFO_SIZE, MOSS_FAULT_INFO_VERSION,
    MossFaultPolicy,
};
use crate::cow::CowVmaRegion;
use crate::scope::{FaultDisposition, RecoverController, RecoveryBudget};

#[kani::proof]
#[kani::unwind(65)]
fn kani_fault_report_roundtrip_and_strict_validation() {
    let raw: [u8; MOSS_FAULT_INFO_SIZE] = kani::any();
    if let Ok(report) = FaultReport::decode(&raw) {
        assert!(report.version == MOSS_FAULT_INFO_VERSION);
        assert!(report.struct_size == MOSS_FAULT_INFO_SIZE as u32);
        assert!(FaultKind::from_raw(report.fault_kind).is_some());
        assert!(MossFaultPolicy::from_raw(report.policy).is_some());
        assert!(FaultAccessFlags::from_bits(report.access_flags).is_ok());
        assert!(report.reserved == 0);

        let mut encoded = [0u8; MOSS_FAULT_INFO_SIZE];
        assert!(report.encode(&mut encoded).is_ok());
        assert!(encoded == raw);
    }
}

#[kani::proof]
fn kani_recover_controller_default_fail_closed_and_monotone_quarantine() {
    let mut ctrl = RecoverController::fail_closed();
    let kind_raw: u32 = kani::any();
    let kind = FaultKind::from_raw(kind_raw).unwrap_or(FaultKind::Unknown);
    let report = FaultReport::new(
        kind,
        MossFaultPolicy::FailClosed,
        kani::any(),
        kani::any(),
        kani::any(),
        FaultAccessFlags::default(),
        0,
        kani::any(),
    );
    let first = ctrl.on_fault(report).unwrap();
    assert!(first == FaultDisposition::EscalateFailClosed);
    assert!(ctrl.is_quarantined());

    // Monotonicity: once quarantined, all subsequent faults stay quarantined.
    let second = ctrl.on_fault(report).unwrap();
    assert!(second == FaultDisposition::Quarantined);
    assert!(ctrl.is_quarantined());
}

#[kani::proof]
fn kani_recovery_budget_never_exceeds_max_within_window() {
    let mut budget = RecoveryBudget::new(2, 1_000);
    let t0: u64 = 100;
    let a1 = budget.try_consume(t0);
    let a2 = budget.try_consume(t0 + 10);
    let a3 = budget.try_consume(t0 + 20);
    assert!(a1 == Some(1));
    assert!(a2 == Some(2));
    assert!(a3.is_none());
    assert!(budget.count() == 2);

    // After window elapses, counter resets cleanly.
    let a4 = budget.try_consume(t0 + 1_000);
    assert!(a4 == Some(1));
}

fn assert_bytes_eq_8(lhs: &[u8], rhs: &[u8; 8]) {
    assert!(lhs.len() == 8);
    assert!(lhs[0] == rhs[0]);
    assert!(lhs[1] == rhs[1]);
    assert!(lhs[2] == rhs[2]);
    assert!(lhs[3] == rhs[3]);
    assert!(lhs[4] == rhs[4]);
    assert!(lhs[5] == rhs[5]);
    assert!(lhs[6] == rhs[6]);
    assert!(lhs[7] == rhs[7]);
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_cow_checkpoint_rollback_restores_exact_original_bytes() {
    let mut region = CowVmaRegion::new(4, 2).unwrap();
    let orig: [u8; 8] = kani::any();
    assert!(region.write_slice(0, &orig).is_ok());

    assert!(region.begin_checkpoint(42, 2).is_ok());
    let dirty_byte: u8 = kani::any();
    let idx: usize = kani::any();
    if idx < 8 {
        assert!(region.write_slice(idx, &[dirty_byte]).is_ok());
        // Overwriting the same page again must preserve the original snapshot.
        assert!(
            region
                .write_slice(idx, &[dirty_byte.wrapping_add(1)])
                .is_ok()
        );
    }
    let stats = region.rollback().unwrap();
    assert!(stats.scope_id == 42);
    assert_bytes_eq_8(region.as_bytes(), &orig);
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_cow_checkpoint_quota_fails_closed_without_mutation() {
    let mut region = CowVmaRegion::new(4, 2).unwrap();
    let orig: [u8; 8] = kani::any();
    assert!(region.write_slice(0, &orig).is_ok());

    // Only 1 dirty page permitted; writing across both pages must fail closed.
    assert!(region.begin_checkpoint(7, 1).is_ok());
    let payload: [u8; 6] = kani::any();
    assert!(region.write_slice(2, &payload).is_err());
    assert!(region.dirty_page_count() == 0);
    assert_bytes_eq_8(region.as_bytes(), &orig);
}
