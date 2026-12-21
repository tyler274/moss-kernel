#![forbid(unsafe_code)]

use moss_recover::{
    CowError, CowVmaRegion, FaultAccessFlags, FaultDisposition, FaultKind, FaultReport,
    MOSS_FAULT_INFO_SIZE, MOSS_FAULT_INFO_VERSION, MOSS_RECOVER_ARMED, MOSS_RECOVER_CHECKPOINT,
    MOSS_RECOVER_RESTART_COLD, MOSS_RECOVER_RESTART_WARM, MossFaultPolicy, PR_MOSS_CHECKPOINT_COW,
    PR_MOSS_GET_FAULT_POLICY, PR_MOSS_SET_CHECKPOINT, PR_MOSS_SET_FAULT_POLICY, RecoverController,
    RecoverError, RecoverOutcome, RecoveryBudget, VMA_CHECKPOINT_ACTIVE, VMA_CHECKPOINT_COMMITTED,
    VMA_CHECKPOINT_COW, catch_segv, catch_segv_with_cow,
};

#[test]
fn fault_report_abi_roundtrip_and_strict_rejection() {
    assert_eq!(PR_MOSS_SET_FAULT_POLICY, 0x4D4F_5353);
    assert_eq!(PR_MOSS_GET_FAULT_POLICY, 0x4D4F_5354);
    assert_eq!(PR_MOSS_SET_CHECKPOINT, 0x4D4F_5355);
    assert_eq!(PR_MOSS_CHECKPOINT_COW, 0x4D4F_5366);
    assert_eq!(MOSS_RECOVER_ARMED, 0);
    assert_eq!(MOSS_RECOVER_CHECKPOINT, 1);
    assert_eq!(MOSS_RECOVER_RESTART_WARM, 2);
    assert_eq!(MOSS_RECOVER_RESTART_COLD, 3);
    assert_eq!(MOSS_FAULT_INFO_SIZE, 64);
    assert_eq!(MOSS_FAULT_INFO_VERSION, 1);

    let flags = FaultAccessFlags::from_bits(FaultAccessFlags::WRITE | FaultAccessFlags::USER)
        .expect("valid flags");
    let report = FaultReport::new(
        FaultKind::SegvAccErr,
        MossFaultPolicy::SafeResumeCheckpoint,
        0xDEAD_BEEF_1000,
        0x0040_1234,
        0x7FFF_0000_0F00,
        flags,
        1,
        123_456_789,
    );
    let mut buf = [0u8; MOSS_FAULT_INFO_SIZE];
    report.encode(&mut buf).expect("encode");
    let decoded = FaultReport::decode(&buf).expect("decode");
    assert_eq!(decoded, report);

    assert_eq!(
        FaultReport::decode(&buf[..32]),
        Err(RecoverError::BufferTooShort)
    );

    let mut bad_ver = buf;
    bad_ver[0..4].copy_from_slice(&2u32.to_le_bytes());
    assert_eq!(
        FaultReport::decode(&bad_ver),
        Err(RecoverError::VersionMismatch)
    );

    let mut bad_sz = buf;
    bad_sz[4..8].copy_from_slice(&32u32.to_le_bytes());
    assert_eq!(
        FaultReport::decode(&bad_sz),
        Err(RecoverError::InvalidStructSize)
    );

    let mut bad_kind = buf;
    bad_kind[8..12].copy_from_slice(&99u32.to_le_bytes());
    assert_eq!(
        FaultReport::decode(&bad_kind),
        Err(RecoverError::InvalidFaultKind)
    );

    let mut bad_pol = buf;
    bad_pol[12..16].copy_from_slice(&99u32.to_le_bytes());
    assert_eq!(
        FaultReport::decode(&bad_pol),
        Err(RecoverError::InvalidPolicy)
    );

    let mut bad_flags = buf;
    bad_flags[0x28..0x2C].copy_from_slice(&0x10u32.to_le_bytes());
    assert_eq!(
        FaultReport::decode(&bad_flags),
        Err(RecoverError::InvalidAccessFlags)
    );

    let mut bad_res = buf;
    bad_res[0x38..0x40].copy_from_slice(&1u64.to_le_bytes());
    assert_eq!(
        FaultReport::decode(&bad_res),
        Err(RecoverError::NonZeroReserved)
    );
}

#[test]
fn recover_controller_fail_closed_budget_and_quarantine() {
    let sample = |ts| {
        FaultReport::new(
            FaultKind::NullDeref,
            MossFaultPolicy::SafeResumeCheckpoint,
            0,
            0x4000,
            0x8000,
            FaultAccessFlags::from_bits(FaultAccessFlags::READ).unwrap(),
            0,
            ts,
        )
    };

    // Default controller is strictly FailClosed.
    let mut fc = RecoverController::default();
    assert_eq!(fc.policy(), MossFaultPolicy::FailClosed);
    let out: RecoverOutcome<()> = catch_segv(&mut fc, || Err(sample(10))).unwrap();
    assert!(matches!(
        out,
        RecoverOutcome::Escalated {
            disposition: FaultDisposition::EscalateFailClosed,
            rollback: None,
            ..
        }
    ));
    assert!(fc.is_quarantined());
    assert_eq!(
        catch_segv(&mut fc, || Ok(42)),
        Err(RecoverError::Quarantined)
    );

    // SafeResumeCheckpoint recovers twice within window, escalates on 3rd.
    let mut ctrl = RecoverController::new(
        MossFaultPolicy::SafeResumeCheckpoint,
        RecoveryBudget::new(2, 1_000),
        false,
    );
    assert!(matches!(
        catch_segv(&mut ctrl, || Ok(7)).unwrap(),
        RecoverOutcome::Completed(7)
    ));
    assert!(matches!(
        catch_segv(&mut ctrl, || Err::<i32, _>(sample(100))).unwrap(),
        RecoverOutcome::Recovered {
            disposition: FaultDisposition::ResumeCheckpoint { attempt: 1 },
            ..
        }
    ));
    assert!(matches!(
        catch_segv(&mut ctrl, || Err::<i32, _>(sample(200))).unwrap(),
        RecoverOutcome::Recovered {
            disposition: FaultDisposition::ResumeCheckpoint { attempt: 2 },
            ..
        }
    ));
    assert!(matches!(
        catch_segv(&mut ctrl, || Err::<i32, _>(sample(300))).unwrap(),
        RecoverOutcome::Escalated {
            disposition: FaultDisposition::Quarantined,
            ..
        }
    ));
    assert!(ctrl.is_quarantined());
    assert_eq!(ctrl.total_faults(), 3);

    // Window rollover allows recovery after window expires.
    let mut rollover = RecoverController::new(
        MossFaultPolicy::RestartPartition,
        RecoveryBudget::new(1, 500),
        true,
    );
    assert!(matches!(
        catch_segv(&mut rollover, || Err::<i32, _>(sample(100))).unwrap(),
        RecoverOutcome::Recovered {
            disposition: FaultDisposition::RestartCold { attempt: 1 },
            ..
        }
    ));
    assert!(matches!(
        catch_segv(&mut rollover, || Err::<i32, _>(sample(700))).unwrap(),
        RecoverOutcome::Recovered {
            disposition: FaultDisposition::RestartCold { attempt: 1 },
            ..
        }
    ));
}

#[test]
fn cow_vma_region_rollback_commit_and_quota_enforcement() {
    let mut region = CowVmaRegion::new(64, 4).expect("valid geometry");
    assert_eq!(region.flags(), VMA_CHECKPOINT_COW);
    assert_eq!(region.len(), 256);
    assert!(CowVmaRegion::new(0, 4).is_err());
    assert!(CowVmaRegion::new(48, 4).is_err());
    assert!(CowVmaRegion::new(64, 0).is_err());

    let baseline: Vec<u8> = (0u8..=255u8).collect();
    region.write_slice(0, &baseline).unwrap();

    // Scoped fault triggers full byte-for-byte rollback of dirtied pages.
    let mut ctrl = RecoverController::new(
        MossFaultPolicy::SafeResumeCheckpoint,
        RecoveryBudget::new(2, 10_000),
        false,
    );
    let report = FaultReport::new(
        FaultKind::SegvMapErr,
        MossFaultPolicy::SafeResumeCheckpoint,
        0xCAFE_0000,
        0x4010,
        0x9000,
        FaultAccessFlags::from_bits(FaultAccessFlags::WRITE).unwrap(),
        0,
        50,
    );
    let res: RecoverOutcome<()> = catch_segv_with_cow(&mut ctrl, &mut region, 1, 2, |r| {
        assert_ne!(r.flags() & VMA_CHECKPOINT_ACTIVE, 0);
        assert_eq!(r.begin_checkpoint(2, 1), Err(CowError::AlreadyActive));
        r.write_slice(0, &[0xAA; 16]).unwrap();
        // Second write to same page must NOT overwrite original snapshot.
        r.write_slice(8, &[0xBB; 16]).unwrap();
        // Cross-page write exceeding max_dirty_pages=2 must fail atomically.
        assert_eq!(
            r.write_slice(60, &[0xCC; 128]),
            Err(CowError::DirtyQuotaExceeded)
        );
        assert_eq!(r.dirty_page_count(), 1);
        // Second allowed dirty page succeeds.
        r.write_slice(128, &[0xDD; 32]).unwrap();
        assert_eq!(r.dirty_page_count(), 2);
        Err(report)
    })
    .unwrap();
    match res {
        RecoverOutcome::Recovered {
            disposition: FaultDisposition::ResumeCheckpoint { attempt: 1 },
            rollback: Some(stats),
            ..
        } => {
            assert_eq!(stats.scope_id, 1);
            assert_eq!(stats.restored_pages, 2);
            assert_eq!(stats.restored_bytes, 128);
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
    assert_eq!(region.as_bytes(), baseline.as_slice());
    assert_eq!(region.flags() & VMA_CHECKPOINT_ACTIVE, 0);

    // Clean completion commits writes permanently.
    let ok = catch_segv_with_cow(&mut ctrl, &mut region, 2, 1, |r| {
        r.write_slice(10, b"MOSS").unwrap();
        Ok("committed")
    })
    .unwrap();
    assert_eq!(ok, RecoverOutcome::Completed("committed"));
    assert_ne!(region.flags() & VMA_CHECKPOINT_COMMITTED, 0);
    let mut check = [0u8; 4];
    region.read_slice(10, &mut check).unwrap();
    assert_eq!(&check, b"MOSS");
    assert_eq!(region.commit(), Err(CowError::NotActive));
    assert_eq!(region.rollback(), Err(CowError::NotActive));
}
