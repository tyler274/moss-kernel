#![forbid(unsafe_code)]

#[allow(dead_code)]
#[path = "../src/inject.rs"]
mod inject;

use inject::{
    DeviceActionKind, FREQ_SCALE, FaultEngine, FaultErrno, InjectDecision, InjectError,
    InjectRequest, InjectRule, LABEL_NVLIST_START, LABEL_PAD_SIZE, LABEL_UBER_START, LabelRegion,
    MAX_INJECT_RULES, MosType, PoolDelayOp, TargetKind, VDEV_LABEL_SIZE, ZioType, format_freq_ppm,
    label_offset_in_region, match_freq_ppm, parse_bookmark, parse_delay_spec, parse_dva_mask,
    parse_freq_ppm, parse_range_spec, validate_rule_bounds,
};

#[test]
fn parse_freq_dva_bookmark_delay_range() {
    assert_eq!(parse_freq_ppm("0.0001"), Ok(1));
    assert_eq!(parse_freq_ppm("50"), Ok(500_000));
    assert_eq!(parse_freq_ppm("50.25"), Ok(502_500));
    assert_eq!(parse_freq_ppm("100"), Ok(FREQ_SCALE));
    assert_eq!(parse_freq_ppm("100.0000"), Ok(FREQ_SCALE));
    assert_eq!(parse_freq_ppm("0"), Err(InjectError::InvalidFrequency));
    assert_eq!(
        parse_freq_ppm("100.0001"),
        Err(InjectError::InvalidFrequency)
    );
    assert_eq!(
        parse_freq_ppm("1.12345"),
        Err(InjectError::InvalidFrequency)
    );
    assert_eq!(parse_freq_ppm(""), Err(InjectError::InvalidFrequency));
    assert_eq!(format_freq_ppm(1), "0.0001%");
    assert_eq!(format_freq_ppm(502_500), "50.2500%");
    assert_eq!(format_freq_ppm(FREQ_SCALE), "100%");

    assert_eq!(parse_dva_mask("0"), Ok(0b001));
    assert_eq!(parse_dva_mask("0,2"), Ok(0b101));
    assert_eq!(parse_dva_mask("0,1,2"), Ok(0b111));
    assert_eq!(parse_dva_mask("3"), Err(InjectError::InvalidDvaMask));
    assert_eq!(parse_dva_mask(""), Err(InjectError::InvalidDvaMask));

    assert_eq!(parse_bookmark("1a:2b:0:ff"), Ok((0x1a, 0x2b, 0, 0xff)));
    assert_eq!(parse_bookmark("1:2:3"), Err(InjectError::InvalidBookmark));
    assert_eq!(
        parse_bookmark("1:2:3:4:5"),
        Err(InjectError::InvalidBookmark)
    );

    assert_eq!(parse_delay_spec("10:2"), Ok((10, 2)));
    assert_eq!(parse_delay_spec("10:0"), Err(InjectError::InvalidDelay));
    assert_eq!(parse_delay_spec("10"), Err(InjectError::InvalidDelay));

    assert_eq!(parse_range_spec("4,16"), Ok((4, 16)));
    assert_eq!(parse_range_spec("16,4"), Err(InjectError::InvalidRange));

    assert!(validate_rule_bounds(1, Some((0, 1)), 0b101, Some(1)).is_ok());
    assert!(validate_rule_bounds(0, None, 0, None).is_err());
    assert!(validate_rule_bounds(FREQ_SCALE, None, 0b1000, None).is_err());
    assert!(validate_rule_bounds(FREQ_SCALE, None, 0, Some(0)).is_err());
    assert!(!match_freq_ppm(0, 0));
    assert!(match_freq_ppm(FREQ_SCALE, 999_999));
    assert!(match_freq_ppm(10, 9));
    assert!(!match_freq_ppm(10, 10));
}

#[test]
fn label_region_matches_all_four_labels() {
    let size = 16 * 1024 * 1024u64;
    // L0
    assert!(label_offset_in_region(LabelRegion::Pad1, 0, size));
    assert!(label_offset_in_region(
        LabelRegion::Pad2,
        LABEL_PAD_SIZE,
        size
    ));
    assert!(label_offset_in_region(
        LabelRegion::Nvlist,
        LABEL_NVLIST_START + 100,
        size
    ));
    assert!(label_offset_in_region(
        LabelRegion::Uber,
        LABEL_UBER_START + 1024,
        size
    ));
    assert!(!label_offset_in_region(
        LabelRegion::Uber,
        LABEL_NVLIST_START,
        size
    ));
    // L1
    assert!(label_offset_in_region(
        LabelRegion::Uber,
        VDEV_LABEL_SIZE + LABEL_UBER_START,
        size
    ));
    // L2 and L3
    let l2 = size - 2 * VDEV_LABEL_SIZE;
    let l3 = size - VDEV_LABEL_SIZE;
    assert!(label_offset_in_region(
        LabelRegion::Nvlist,
        l2 + LABEL_NVLIST_START,
        size
    ));
    assert!(label_offset_in_region(
        LabelRegion::Uber,
        l3 + LABEL_UBER_START + 4096,
        size
    ));
    // Tiny / unaligned vdev never panics or underflows.
    assert!(!label_offset_in_region(LabelRegion::Uber, 0, 0));
    assert!(!label_offset_in_region(
        LabelRegion::Uber,
        u64::MAX,
        u64::MAX
    ));
}

#[test]
fn fault_engine_evaluates_rules_corruption_cancel_and_limits() {
    let mut eng = FaultEngine::new();
    let vdev_size = 8 * 1024 * 1024u64;

    let id_dev = eng
        .add_rule(InjectRule {
            id: 0,
            target: TargetKind::Device {
                pool: "tank".to_owned(),
                vdev_guid: 0,
                device_name: "vdev0".to_owned(),
                label: LabelRegion::Uber,
                failfast: true,
            },
            io_type: ZioType::Write,
            error: FaultErrno::Nxio,
            freq_ppm: FREQ_SCALE,
            hits: 0,
            active: true,
        })
        .unwrap();
    assert_eq!(id_dev, 1);

    // Non-matching I/O type and non-matching label offset.
    let read_req = InjectRequest::device(
        "tank",
        "vdev0",
        0,
        vdev_size,
        LABEL_UBER_START,
        ZioType::Read,
        0,
    );
    assert_eq!(eng.evaluate(&read_req), InjectDecision::None);
    let nv_req = InjectRequest::device(
        "tank",
        "vdev0",
        0,
        vdev_size,
        LABEL_NVLIST_START,
        ZioType::Write,
        0,
    );
    assert_eq!(eng.evaluate(&nv_req), InjectDecision::None);

    // Matching write to L0 uberblock region.
    let hit_req = InjectRequest::device(
        "tank",
        "vdev0",
        0,
        vdev_size,
        LABEL_UBER_START + 8,
        ZioType::Write,
        0,
    );
    assert_eq!(
        eng.evaluate(&hit_req),
        InjectDecision::Error {
            rule_id: id_dev,
            errno: FaultErrno::Nxio,
            failfast: true,
        }
    );
    assert_eq!(eng.get(id_dev).unwrap().hits, 1);

    // Bit-flip corruption rule.
    let id_corrupt = eng
        .add_rule(InjectRule {
            id: 0,
            target: TargetKind::Device {
                pool: "tank".to_owned(),
                vdev_guid: 0,
                device_name: "vdev1".to_owned(),
                label: LabelRegion::None,
                failfast: false,
            },
            io_type: ZioType::Read,
            error: FaultErrno::Corrupt,
            freq_ppm: 500_000,
            hits: 0,
            active: true,
        })
        .unwrap();
    let mut buf = [0u8; 8];
    let miss_corrupt =
        InjectRequest::device("tank", "vdev1", 0, vdev_size, 0, ZioType::Read, 600_000);
    assert_eq!(eng.apply_corruption(&miss_corrupt, &mut buf), None);
    assert_eq!(buf, [0u8; 8]);
    let hit_corrupt = InjectRequest::device("tank", "vdev1", 0, vdev_size, 0, ZioType::Read, 17);
    assert_eq!(
        eng.apply_corruption(&hit_corrupt, &mut buf),
        Some(id_corrupt)
    );
    assert_eq!(buf.iter().map(|b| b.count_ones()).sum::<u32>(), 1);
    assert_eq!(eng.apply_corruption(&hit_corrupt, &mut []), None);

    // MOS / Bookmark / Data / Dnode / Action / Delay / Panic / PoolDelay / IgnoreWrites.
    let id_bm = eng
        .add_rule(InjectRule {
            id: 0,
            target: TargetKind::Bookmark {
                pool: "tank".to_owned(),
                objset: 0x10,
                object: 0x20,
                level: 0,
                blkid: 3,
            },
            io_type: ZioType::Read,
            error: FaultErrno::Checksum,
            freq_ppm: FREQ_SCALE,
            hits: 0,
            active: true,
        })
        .unwrap();
    let bm_req = InjectRequest {
        pool: "tank",
        vdev_guid: 0,
        device_name: "",
        vdev_size,
        vdev_offset: 0,
        objset: 0x10,
        object: 0x20,
        object_path: "",
        level: 0,
        blkid: 3,
        mos_type: None,
        is_dnode: false,
        io_type: ZioType::Read,
        dva_index: 0,
        entropy: 0,
    };
    assert_eq!(
        eng.evaluate(&bm_req),
        InjectDecision::Error {
            rule_id: id_bm,
            errno: FaultErrno::Checksum,
            failfast: false,
        }
    );

    let id_mos = eng
        .add_rule(InjectRule {
            id: 0,
            target: TargetKind::Mos {
                pool: "tank".to_owned(),
                mos_type: MosType::Spacemap,
            },
            io_type: ZioType::All,
            error: FaultErrno::Io,
            freq_ppm: FREQ_SCALE,
            hits: 0,
            active: true,
        })
        .unwrap();
    let mos_req = InjectRequest {
        mos_type: Some(MosType::Spacemap),
        ..bm_req.clone()
    };
    assert_eq!(
        eng.evaluate(&mos_req),
        InjectDecision::Error {
            rule_id: id_bm,
            errno: FaultErrno::Checksum,
            failfast: false,
        }
    );
    eng.cancel(id_bm).unwrap();
    assert_eq!(
        eng.evaluate(&mos_req),
        InjectDecision::Error {
            rule_id: id_mos,
            errno: FaultErrno::Io,
            failfast: false,
        }
    );
    assert_eq!(eng.cancel(id_bm), Err(InjectError::NotFound(id_bm)));

    let id_act = eng
        .add_rule(InjectRule {
            id: 0,
            target: TargetKind::DeviceAction {
                pool: "p".to_owned(),
                vdev_guid: 9,
                device_name: "".to_owned(),
                action: DeviceActionKind::Fault,
                delay_secs: 5,
            },
            io_type: ZioType::All,
            error: FaultErrno::Noop,
            freq_ppm: FREQ_SCALE,
            hits: 0,
            active: true,
        })
        .unwrap();
    assert_eq!(
        eng.evaluate(&InjectRequest::device(
            "p",
            "",
            9,
            vdev_size,
            0,
            ZioType::Flush,
            0
        )),
        InjectDecision::Action {
            rule_id: id_act,
            action: DeviceActionKind::Fault,
            delay_secs: 5,
        }
    );

    let id_pd = eng
        .add_rule(InjectRule {
            id: 0,
            target: TargetKind::PoolDelay {
                pool: "p2".to_owned(),
                op: PoolDelayOp::Export,
                seconds: 2,
            },
            io_type: ZioType::All,
            error: FaultErrno::Noop,
            freq_ppm: FREQ_SCALE,
            hits: 0,
            active: true,
        })
        .unwrap();
    assert_eq!(
        eng.evaluate(&InjectRequest::device("p2", "", 0, 0, 0, ZioType::All, 0)),
        InjectDecision::Delay {
            rule_id: id_pd,
            latency_ms: 2000,
            lanes: 1,
        }
    );

    assert!(eng.cancel_all() >= 4);
    assert!(eng.is_empty());

    // Bounded table cap.
    for _ in 0..MAX_INJECT_RULES {
        eng.add_rule(InjectRule {
            id: 0,
            target: TargetKind::Panic {
                pool: "tank".to_owned(),
                function: "spa_vdev_exit".to_owned(),
            },
            io_type: ZioType::All,
            error: FaultErrno::Io,
            freq_ppm: FREQ_SCALE,
            hits: 0,
            active: true,
        })
        .unwrap();
    }
    assert_eq!(
        eng.add_rule(InjectRule {
            id: 0,
            target: TargetKind::Panic {
                pool: "tank".to_owned(),
                function: "spa_vdev_exit".to_owned(),
            },
            io_type: ZioType::All,
            error: FaultErrno::Io,
            freq_ppm: FREQ_SCALE,
            hits: 0,
            active: true,
        }),
        Err(InjectError::TableFull)
    );
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Zero-`assume` proof: `validate_rule_bounds` accepts iff all four bounds hold.
    #[kani::proof]
    fn kani_validate_rule_bounds_sound() {
        let freq_ppm: u32 = kani::any();
        let has_range: bool = kani::any();
        let start: u64 = kani::any();
        let end: u64 = kani::any();
        let dva_mask: u8 = kani::any();
        let has_lanes: bool = kani::any();
        let lanes: u32 = kani::any();
        let range = if has_range { Some((start, end)) } else { None };
        let lanes_opt = if has_lanes { Some(lanes) } else { None };
        let expected_ok = freq_ppm >= 1
            && freq_ppm <= FREQ_SCALE
            && (!has_range || start <= end)
            && (dva_mask == 0 || (dva_mask & !0b111) == 0)
            && (!has_lanes || lanes >= 1);
        assert_eq!(
            validate_rule_bounds(freq_ppm, range, dva_mask, lanes_opt).is_ok(),
            expected_ok
        );
    }

    /// Zero-`assume` proof: fixed-point `match_freq_ppm` boundary behavior.
    #[kani::proof]
    fn kani_match_freq_ppm_exact_boundaries() {
        let freq_ppm: u32 = kani::any();
        let entropy: u32 = kani::any();
        let matched = match_freq_ppm(freq_ppm, entropy);
        if freq_ppm == 0 {
            assert!(!matched);
        } else if freq_ppm >= FREQ_SCALE {
            assert!(matched);
        } else {
            assert_eq!(matched, (entropy % FREQ_SCALE) < freq_ppm);
        }
    }

    /// Zero-`assume` proof: `label_offset_in_region` never overflows or panics for any
    /// `(region, offset, vdev_size)` and matches exact `u128` region intervals.
    #[kani::proof]
    fn kani_label_offset_in_region_no_overflow() {
        let tag: u8 = kani::any();
        let region = match tag % 5 {
            0 => LabelRegion::None,
            1 => LabelRegion::Pad1,
            2 => LabelRegion::Pad2,
            3 => LabelRegion::Nvlist,
            _ => LabelRegion::Uber,
        };
        let offset: u64 = kani::any();
        let vdev_size: u64 = kani::any();
        let res = label_offset_in_region(region, offset, vdev_size);
        let (start, end) = match region {
            LabelRegion::None => {
                assert!(res);
                return;
            }
            LabelRegion::Pad1 => (0u128, LABEL_PAD_SIZE as u128),
            LabelRegion::Pad2 => (LABEL_PAD_SIZE as u128, LABEL_NVLIST_START as u128),
            LabelRegion::Nvlist => (LABEL_NVLIST_START as u128, LABEL_UBER_START as u128),
            LabelRegion::Uber => (LABEL_UBER_START as u128, VDEV_LABEL_SIZE as u128),
        };
        let off = offset as u128;
        let lbl = VDEV_LABEL_SIZE as u128;
        let in_l0 = off >= start && off < end;
        let in_l1 = off >= lbl + start && off < lbl + end;
        let aligned = ((vdev_size as u128) / lbl) * lbl;
        let in_tail = if aligned >= 4 * lbl {
            let l2 = aligned - 2 * lbl;
            let l3 = aligned - lbl;
            (off >= l2 + start && off < l2 + end) || (off >= l3 + start && off < l3 + end)
        } else {
            false
        };
        assert_eq!(res, in_l0 || in_l1 || in_tail);
    }
}
