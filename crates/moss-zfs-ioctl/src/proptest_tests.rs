//! Host unit and `proptest` property tests for `moss-zfs-ioctl`.

use proptest::prelude::*;

use crate::drr::{DrrError, DrrStreamEncoder, validate_drr_stream};
use crate::{
    IoctlError, KeyFormat, KeyLoadReq, PoolImportReq, PoolScanReq, ReplyStatus, ScanMode,
    SnapshotReq, ZfsIoctlCmd, ZfsIoctlReply, ZfsIoctlRequest,
};

proptest! {
    #[test]
    fn ioctl_request_roundtrip_and_truncation_fail_closed(
        name in "[a-zA-Z][a-zA-Z0-9_-]{0,30}",
        guid in any::<u64>(),
        readonly in any::<bool>(),
        seq in any::<u32>(),
        flags in any::<u32>(),
    ) {
        let req = ZfsIoctlRequest::PoolImport(PoolImportReq {
            pool_name: name,
            pool_guid: guid,
            readonly,
        });
        let wire = req.encode(seq, flags).expect("encode");
        let (hdr, dec) = ZfsIoctlRequest::decode(&wire).expect("decode");
        prop_assert_eq!(hdr.seq, seq);
        prop_assert_eq!(hdr.flags, flags);
        prop_assert_eq!(dec, req);

        if wire.len() > 1 {
            prop_assert!(ZfsIoctlRequest::decode(&wire[..wire.len() - 1]).is_err());
        }
        let mut with_trailing = wire.clone();
        with_trailing.push(0);
        prop_assert_eq!(ZfsIoctlRequest::decode(&with_trailing), Err(IoctlError::TrailingBytes));
    }

    #[test]
    fn ioctl_reply_roundtrip_and_arbitrary_bytes_fail_closed(
        seq in any::<u32>(),
        txg in any::<u64>(),
        errs in any::<u64>(),
        bytes in any::<u64>(),
        garbage in proptest::collection::vec(any::<u8>(), 0..128),
    ) {
        let reply = ZfsIoctlReply {
            cmd: ZfsIoctlCmd::PoolScan,
            seq,
            status: ReplyStatus::Ok,
            txg,
            checksum_errors: errs,
            bytes,
        };
        let wire = reply.encode();
        prop_assert_eq!(ZfsIoctlReply::decode(&wire), Ok(reply));
        // Arbitrary bytes that do not start with MZFS magic must fail closed.
        if !garbage.starts_with(&crate::ZFS_IOCTL_MAGIC.to_le_bytes()) {
            prop_assert!(ZfsIoctlReply::decode(&garbage).is_err());
        }
    }

    #[test]
    fn drr_stream_roundtrip_and_corruption_rejected(
        ds in "[a-z][a-z0-9]{0,12}/[a-z][a-z0-9]{0,12}@[a-z][a-z0-9]{0,8}",
        toguid in 1u64..u64::MAX,
        bonus in proptest::collection::vec(any::<u8>(), 0..32),
        payload in proptest::collection::vec(any::<u8>(), 1..512),
    ) {
        let mut enc = DrrStreamEncoder::begin(&ds, toguid, 0, 1_700_000_000).expect("begin");
        enc.push_object(1, 19, 131_072, &bonus).expect("obj");
        enc.push_write(1, 0, &payload).expect("write");
        enc.push_free(1, 131_072, 4096);
        let stream = enc.finish();

        let summary = validate_drr_stream(&stream).expect("valid stream");
        prop_assert_eq!(summary.toname, ds);
        prop_assert_eq!(summary.toguid, toguid);
        prop_assert_eq!(summary.write_records, 1);
        prop_assert_eq!(summary.total_write_bytes, payload.len() as u64);

        // Truncating the stream must fail closed.
        prop_assert!(validate_drr_stream(&stream[..stream.len() - 8]).is_err());

        // Flipping a byte in a record header/payload must fail Fletcher4 checksum.
        let mut bad = stream;
        bad[crate::drr::DRR_RECORD_SIZE + 8] ^= 1;
        prop_assert_eq!(validate_drr_stream(&bad), Err(DrrError::ChecksumMismatch));
    }
}

#[test]
fn key_load_and_snapshot_validation_rules() {
    assert_eq!(
        KeyLoadReq::new("tank".into(), KeyFormat::Raw32, vec![0u8; 16]),
        Err(IoctlError::InvalidKeyMaterial)
    );
    let ok_key = KeyLoadReq::new("tank".into(), KeyFormat::Raw32, vec![0xAB; 32]).unwrap();
    assert_eq!(ok_key.key_bytes().len(), 32);
    let dbg = format!("{ok_key:?}");
    assert!(dbg.contains("<redacted>"));
    assert!(!dbg.contains("171"));
    let pass_key = KeyLoadReq::new(
        "tank/enc".into(),
        KeyFormat::Passphrase,
        b"super-secret-pass".to_vec(),
    )
    .unwrap();
    let pass_dbg = format!("{pass_key:?}");
    assert!(pass_dbg.contains("<redacted>"));
    assert!(!pass_dbg.contains("super-secret-pass"));

    let snap = ZfsIoctlRequest::Snapshot(SnapshotReq {
        dataset_name: "tank/fs".into(),
        snap_name: "s1".into(),
        recursive: true,
    });
    let wire = snap.encode(7, 0).unwrap();
    let (_, dec) = ZfsIoctlRequest::decode(&wire).unwrap();
    assert_eq!(dec, snap);

    let scan = ZfsIoctlRequest::PoolScan(PoolScanReq {
        pool_name: "tank".into(),
        mode: ScanMode::ScrubVerify,
    });
    let swire = scan.encode(8, 0).unwrap();
    let (_, sdec) = ZfsIoctlRequest::decode(&swire).unwrap();
    assert_eq!(sdec, scan);

    assert_eq!(validate_drr_stream(&[]), Err(DrrError::MissingBegin));

    // Verify all 14 ZfsIoctlCmd variants encode/decode round-trip cleanly.
    let all_reqs = [
        ZfsIoctlRequest::PoolCreate(crate::PoolCreateReq {
            pool_name: "tank".into(),
            ashift: 12,
            nparity: 1,
            disk_size: 64 * 1024 * 1024,
            child_guids: vec![101, 102, 103],
        }),
        ZfsIoctlRequest::PoolImport(PoolImportReq {
            pool_name: "tank".into(),
            pool_guid: 99,
            readonly: true,
        }),
        ZfsIoctlRequest::PoolStats(crate::PoolStatsReq {
            pool_name: "tank".into(),
        }),
        ZfsIoctlRequest::PoolScan(PoolScanReq {
            pool_name: "tank".into(),
            mode: ScanMode::ScrubRepair,
        }),
        ZfsIoctlRequest::PoolScan(PoolScanReq {
            pool_name: "tank".into(),
            mode: crate::PoolScanFunc::ScrubPause,
        }),
        ZfsIoctlRequest::PoolScan(PoolScanReq {
            pool_name: "tank".into(),
            mode: crate::PoolScanFunc::None,
        }),
        ZfsIoctlRequest::PoolScrub(PoolScanReq {
            pool_name: "tank".into(),
            mode: ScanMode::ScrubVerify,
        }),
        ZfsIoctlRequest::ObjsetStats("tank/fs".into()),
        ZfsIoctlRequest::DatasetListNext("tank".into()),
        ZfsIoctlRequest::SnapshotListNext("tank/fs".into()),
        ZfsIoctlRequest::Create(crate::DatasetCreateReq {
            dataset_name: "tank/child".into(),
            encrypted: true,
        }),
        ZfsIoctlRequest::Destroy("tank/child".into()),
        ZfsIoctlRequest::Snapshot(SnapshotReq {
            dataset_name: "tank/fs".into(),
            snap_name: "s1".into(),
            recursive: false,
        }),
        ZfsIoctlRequest::Clone(crate::CloneReq {
            origin_snap: "tank/fs@s1".into(),
            clone_name: "tank/cl".into(),
        }),
        ZfsIoctlRequest::Send(crate::SendDryRunReq {
            snap_name: "tank/fs@s1".into(),
            dry_run: true,
        }),
        ZfsIoctlRequest::Recv(crate::RecvDryRunReq {
            target_dataset: "tank/dst".into(),
            dry_run: true,
        }),
        ZfsIoctlRequest::LoadKey(ok_key),
        ZfsIoctlRequest::UnloadKey("tank".into()),
        ZfsIoctlRequest::Rollback(crate::RollbackReq {
            snap_name: "tank/fs@s1".into(),
            recursive: true,
        }),
        ZfsIoctlRequest::Rename(crate::RenameReq {
            src_name: "tank/fs".into(),
            dst_name: "tank/fs2".into(),
            recursive: false,
        }),
        ZfsIoctlRequest::Hold(crate::HoldReq {
            snap_name: "tank/fs@s1".into(),
            tag: "keep".into(),
        }),
        ZfsIoctlRequest::Release(crate::HoldReq {
            snap_name: "tank/fs@s1".into(),
            tag: "keep".into(),
        }),
        ZfsIoctlRequest::GetHolds("tank/fs@s1".into()),
        ZfsIoctlRequest::PoolLabelClear(crate::PoolLabelClearReq {
            vdev_path: "/dev/vda".into(),
            force: false,
        }),
        ZfsIoctlRequest::PoolExport(crate::PoolExportReq {
            pool_name: "tank".into(),
            force: true,
        }),
        ZfsIoctlRequest::Promote(crate::PromoteReq {
            clone_name: "tank/cl".into(),
        }),
        ZfsIoctlRequest::PoolTrim(crate::PoolTrimReq {
            pool_name: "tank".into(),
            vdev_name: "/dev/nvme0n1".into(),
            cmd: crate::TrimCmd::Start,
            rate: 1024 * 1024,
            secure: false,
        }),
        ZfsIoctlRequest::ChangeKey(
            crate::LoadKeyReq::new("tank/enc".into(), KeyFormat::Raw32, vec![0xAB; 32]).unwrap(),
        ),
        ZfsIoctlRequest::Mount(crate::MountReq {
            dataset_name: "tank/root".into(),
            mountpoint: "/".into(),
            readonly: false,
            nomount: true,
        }),
        ZfsIoctlRequest::PoolDestroy(crate::PoolDestroyReq {
            pool_name: "tank".into(),
            force: true,
        }),
        ZfsIoctlRequest::PoolConfigs(crate::PoolConfigsReq { generation: 42 }),
        ZfsIoctlRequest::PoolTryImport(crate::PoolTryImportReq {
            pool_name: String::new(),
            pool_guid: 0,
        }),
        ZfsIoctlRequest::PoolTryImport(crate::PoolTryImportReq {
            pool_name: "tank".into(),
            pool_guid: 0xDEAD_BEEF,
        }),
        ZfsIoctlRequest::SetProp(crate::SetPropReq {
            dataset_name: "tank/fs".into(),
            prop_name: "compression".into(),
            prop_value: "zstd".into(),
        }),
        ZfsIoctlRequest::PoolSetProps(crate::PoolSetPropsReq {
            pool_name: "tank".into(),
            prop_name: "bootfs".into(),
            prop_value: "tank/root".into(),
        }),
        ZfsIoctlRequest::PoolGetProps(crate::PoolGetPropsReq {
            pool_name: "tank".into(),
            prop_name: String::new(),
        }),
        ZfsIoctlRequest::PoolGetProps(crate::PoolGetPropsReq {
            pool_name: "tank".into(),
            prop_name: "feature@encryption".into(),
        }),
        ZfsIoctlRequest::InheritProp(crate::InheritPropReq {
            dataset_name: "tank/fs".into(),
            prop_name: "atime".into(),
            received: true,
        }),
    ];
    for (idx, req) in all_reqs.iter().enumerate() {
        let wire =
            crate::DevZfsTransportCodec::encode_request(req, idx as u32, 0).expect("encode all");
        let (hdr, dec) = crate::DevZfsTransportCodec::decode_request(&wire).expect("decode all");
        assert_eq!(hdr.cmd, req.cmd());
        assert_eq!(&dec, req);
    }

    // Property name/value validation must reject invalid inputs fail-closed.
    assert!(crate::validate_prop_name("bootfs").is_ok());
    assert!(crate::validate_prop_name("feature@async_destroy").is_ok());
    assert!(crate::validate_prop_name("org.openzfs:tag-1.0").is_ok());
    for bad in [
        "",
        "Bootfs",
        "foo=bar",
        "foo@bar:baz",
        "feature@",
        "feature@foo:bar",
        "has space",
        "bad/slash",
        "bad\0nul",
    ] {
        assert_eq!(
            crate::validate_prop_name(bad),
            Err(IoctlError::InvalidName),
            "expected invalid prop name: {bad:?}"
        );
    }
    assert!(crate::validate_prop_value("zstd").is_ok());
    assert_eq!(crate::validate_prop_value(""), Err(IoctlError::InvalidName));
    assert_eq!(
        crate::validate_prop_value("bad\nval"),
        Err(IoctlError::InvalidName)
    );
    assert_eq!(
        crate::validate_prop_value(&"a".repeat(crate::ZFS_MAX_PROP_VALUE_LEN + 1)),
        Err(IoctlError::InvalidName)
    );

    // Incremental DRR stream with fromguid != 0, DRR_OBJECT, DRR_WRITE, DRR_FREE, DRR_FREEOBJECTS.
    let mut inc = DrrStreamEncoder::begin("tank/fs@s2", 0x2222, 0x1111, 1_700_000_100).unwrap();
    assert_eq!(inc.fromguid(), 0x1111);
    inc.push_object(10, 19, 131_072, &[]).unwrap();
    inc.push_write(10, 0, b"delta-data").unwrap();
    inc.push_free(10, 4096, 4096);
    inc.push_freeobjects(11, 1);
    let inc_bytes = inc.finish();
    let inc_summary = validate_drr_stream(&inc_bytes).unwrap();
    assert_eq!(inc_summary.fromguid, 0x1111);
    assert_eq!(inc_summary.toguid, 0x2222);
    assert_eq!(inc_summary.freeobjects_records, 1);
    assert_eq!(inc_summary.free_records, 1);
    assert_eq!(inc_summary.write_records, 1);

    // Recursive DRR stream framing: parent + child sub-streams.
    let mut parent = DrrStreamEncoder::begin("tank@s1", 0x3333, 0, 1_700_000_200).unwrap();
    parent.push_object(2, 19, 131_072, &[]).unwrap();
    parent.push_write(2, 0, b"parent-data").unwrap();
    let mut rec_stream = parent.finish();
    rec_stream.extend_from_slice(&inc_bytes);
    let rec_summaries = crate::drr::validate_recursive_drr_stream(&rec_stream).unwrap();
    assert_eq!(rec_summaries.len(), 2);
    assert_eq!(rec_summaries[0].toname, "tank@s1");
    assert_eq!(rec_summaries[1].toname, "tank/fs@s2");
    assert_eq!(rec_summaries[1].fromguid, 0x1111);
}

#[test]
fn reply_status_busy_roundtrips_as_ebusy() {
    assert_eq!(ReplyStatus::Busy as u32, 16);
    assert_eq!(ReplyStatus::from_raw(16), Ok(ReplyStatus::Busy));
    assert_eq!(ReplyStatus::from_raw(95), Ok(ReplyStatus::NotSupported));
    let nsup = ZfsIoctlReply {
        cmd: ZfsIoctlCmd::PoolSetProps,
        seq: 100,
        status: ReplyStatus::NotSupported,
        txg: 0,
        checksum_errors: 0,
        bytes: 0,
    };
    let nsup_wire = nsup.encode();
    assert_eq!(ZfsIoctlReply::decode(&nsup_wire).unwrap(), nsup);
    assert!(crate::is_readonly_pool_prop("available"));
    assert!(!crate::is_readonly_pool_prop("bootfs"));
    assert!(crate::is_readonly_dataset_prop("used"));
    assert!(!crate::is_readonly_dataset_prop("compression"));
    let reply = ZfsIoctlReply {
        cmd: ZfsIoctlCmd::UnloadKey,
        seq: 7,
        status: ReplyStatus::Busy,
        txg: 0,
        checksum_errors: 0,
        bytes: 0,
    };
    assert_eq!(ZfsIoctlReply::decode(&reply.encode()), Ok(reply));
}

#[test]
fn create_destroy_request_roundtrip_and_invalid_names() {
    for bad in [
        "",
        "/a",
        "a/",
        "a//b",
        "a/@b",
        "a@b@c",
        "a@b/c",
        "a b",
        "tank/blah^blah",
        "tank/blah%blah",
        "tank/blah*blah",
        "tank/.",
        "tank/..",
        "tank/./a",
        "tank/../a",
        "tank/a/./b",
        "tank/a/../b",
        "tank@.",
        "tank@..",
    ] {
        assert_eq!(crate::validate_zfs_name(bad), Err(IoctlError::InvalidName));
        let create_req = ZfsIoctlRequest::Create(crate::DatasetCreateReq {
            dataset_name: bad.into(),
            encrypted: false,
        });
        assert!(create_req.encode(1, 0).is_err());
        let destroy_req = ZfsIoctlRequest::Destroy(bad.into());
        assert!(destroy_req.encode(1, 0).is_err());
    }

    for encrypted in [false, true] {
        let req = ZfsIoctlRequest::Create(crate::DatasetCreateReq {
            dataset_name: "tank/child".into(),
            encrypted,
        });
        let wire = req.encode(42, 0).unwrap();
        let (hdr, dec) = ZfsIoctlRequest::decode(&wire).unwrap();
        assert_eq!(hdr.cmd, ZfsIoctlCmd::Create);
        assert_eq!(hdr.seq, 42);
        assert_eq!(dec, req);
        assert_eq!(
            ZfsIoctlRequest::decode(&wire[..wire.len() - 1]),
            Err(IoctlError::Truncated)
        );
    }

    for target in ["tank/child", "tank/child@s1"] {
        let req = ZfsIoctlRequest::Destroy(target.into());
        let wire = req.encode(99, 0).unwrap();
        let (hdr, dec) = ZfsIoctlRequest::decode(&wire).unwrap();
        assert_eq!(hdr.cmd, ZfsIoctlCmd::Destroy);
        assert_eq!(hdr.seq, 99);
        assert_eq!(dec, req);
        assert_eq!(
            ZfsIoctlRequest::decode(&wire[..wire.len() - 1]),
            Err(IoctlError::Truncated)
        );
    }
}
