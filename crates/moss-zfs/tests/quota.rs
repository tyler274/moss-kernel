#![forbid(unsafe_code)]

extern crate alloc;

#[path = "../src/quota.rs"]
mod quota;

use quota::{
    DD_USED_CHILD, DD_USED_CHILD_RSRV, DD_USED_HEAD, DD_USED_REFRSRV, DD_USED_SNAP, DatasetKind,
    DatasetQuotaProps, DefaultSpaceQuotas, IdSpace, QuotaError, QuotaTree, SpacePropKey,
    SpaceQuotaKind, UsedBreakdown, check_count_limit, check_id_quota_admission,
    compute_node_available, dmu_space_ot, format_id_zap_key, parse_id_zap_key, parse_limit_value,
    parse_quota_value, parse_space_prop_name,
};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

#[test]
fn parse_quota_and_limit_values() {
    assert_eq!(parse_quota_value("none"), Ok(0));
    assert_eq!(parse_quota_value("NONE"), Ok(0));
    assert_eq!(parse_quota_value("0"), Ok(0));
    assert_eq!(parse_quota_value("4096"), Ok(4096));
    assert_eq!(parse_quota_value("64B"), Ok(64));
    assert_eq!(parse_quota_value("2K"), Ok(2048));
    assert_eq!(parse_quota_value("4MiB"), Ok(4 * MIB));
    assert_eq!(parse_quota_value("10G"), Ok(10 * GIB));
    assert_eq!(parse_quota_value("1TB"), Ok(1024 * GIB));
    assert_eq!(parse_quota_value("1P"), Ok(1u64 << 50));
    assert_eq!(parse_quota_value("1E"), Ok(1u64 << 60));

    assert_eq!(parse_quota_value(""), Err(QuotaError::InvalidValue));
    assert_eq!(parse_quota_value("-5G"), Err(QuotaError::InvalidValue));
    assert_eq!(parse_quota_value("10X"), Err(QuotaError::InvalidValue));
    assert_eq!(parse_quota_value("100E"), Err(QuotaError::Overflow));
    assert_eq!(QuotaError::QuotaExceeded.to_errno(), 122);
    assert_eq!(QuotaError::NoSpace.to_errno(), 28);
    assert_eq!(QuotaError::InvalidValue.to_errno(), 22);
    assert_eq!(QuotaError::Overflow.to_errno(), 75);

    assert_eq!(parse_limit_value("none"), Ok(None));
    assert_eq!(parse_limit_value("0"), Ok(Some(0)));
    assert_eq!(parse_limit_value("42"), Ok(Some(42)));
    assert_eq!(parse_limit_value("10K"), Err(QuotaError::InvalidValue));
    assert_eq!(parse_limit_value(""), Err(QuotaError::InvalidValue));
}

#[test]
fn space_prop_name_and_zap_key_roundtrip() {
    assert_eq!(dmu_space_ot::USERGROUP_USED, 39);
    assert_eq!(dmu_space_ot::USERGROUP_QUOTA, 40);
    assert_eq!(dmu_space_ot::USERUSED_OBJECT, u64::MAX);
    assert_eq!(dmu_space_ot::GROUPUSED_OBJECT, u64::MAX - 1);
    assert_eq!(dmu_space_ot::PROJECTUSED_OBJECT, u64::MAX - 2);
    assert_eq!(dmu_space_ot::OBJACCT_PREFIX, "obj-");
    assert_eq!(dmu_space_ot::OBJACCT_PREFIX_LEN, 4);

    let cases = [
        (
            "userquota@1000",
            IdSpace::User,
            SpaceQuotaKind::Bytes,
            true,
            1000u64,
            dmu_space_ot::USERGROUP_QUOTA,
            None,
        ),
        (
            "groupquota@100",
            IdSpace::Group,
            SpaceQuotaKind::Bytes,
            true,
            100,
            dmu_space_ot::USERGROUP_QUOTA,
            None,
        ),
        (
            "projectquota@42",
            IdSpace::Project,
            SpaceQuotaKind::Bytes,
            true,
            42,
            dmu_space_ot::USERGROUP_QUOTA,
            None,
        ),
        (
            "userobjquota@0",
            IdSpace::User,
            SpaceQuotaKind::Objects,
            true,
            0,
            dmu_space_ot::USERGROUP_QUOTA,
            None,
        ),
        (
            "groupobjquota@7",
            IdSpace::Group,
            SpaceQuotaKind::Objects,
            true,
            7,
            dmu_space_ot::USERGROUP_QUOTA,
            None,
        ),
        (
            "projectobjquota@99",
            IdSpace::Project,
            SpaceQuotaKind::Objects,
            true,
            99,
            dmu_space_ot::USERGROUP_QUOTA,
            None,
        ),
        (
            "userused@1000",
            IdSpace::User,
            SpaceQuotaKind::Bytes,
            false,
            1000,
            dmu_space_ot::USERGROUP_USED,
            Some(dmu_space_ot::USERUSED_OBJECT),
        ),
        (
            "groupused@200",
            IdSpace::Group,
            SpaceQuotaKind::Bytes,
            false,
            200,
            dmu_space_ot::USERGROUP_USED,
            Some(dmu_space_ot::GROUPUSED_OBJECT),
        ),
        (
            "projectused@77",
            IdSpace::Project,
            SpaceQuotaKind::Bytes,
            false,
            77,
            dmu_space_ot::USERGROUP_USED,
            Some(dmu_space_ot::PROJECTUSED_OBJECT),
        ),
        (
            "userobjused@5",
            IdSpace::User,
            SpaceQuotaKind::Objects,
            false,
            5,
            dmu_space_ot::USERGROUP_USED,
            Some(dmu_space_ot::USERUSED_OBJECT),
        ),
        (
            "groupobjused@6",
            IdSpace::Group,
            SpaceQuotaKind::Objects,
            false,
            6,
            dmu_space_ot::USERGROUP_USED,
            Some(dmu_space_ot::GROUPUSED_OBJECT),
        ),
        (
            "projectobjused@8",
            IdSpace::Project,
            SpaceQuotaKind::Objects,
            false,
            8,
            dmu_space_ot::USERGROUP_USED,
            Some(dmu_space_ot::PROJECTUSED_OBJECT),
        ),
    ];

    for (name, space, kind, is_quota, id, ot, used_obj) in cases {
        let parsed = parse_space_prop_name(name).unwrap();
        assert_eq!(
            parsed,
            SpacePropKey {
                space,
                kind,
                is_quota,
                id,
            }
        );
        assert_eq!(parsed.format_prop_name(), name);
        assert_eq!(parsed.zap_object_type(), ot);
        assert_eq!(parsed.used_object_id(), used_obj);
        let zkey = parsed.format_zap_key();
        let hex_part = if !is_quota && kind == SpaceQuotaKind::Objects {
            zkey.strip_prefix(dmu_space_ot::OBJACCT_PREFIX).unwrap()
        } else {
            zkey.as_str()
        };
        assert_eq!(hex_part, format_id_zap_key(id));
        assert_eq!(parse_id_zap_key(hex_part), Ok(id));
    }

    assert_eq!(
        parse_space_prop_name("userquota@alice"),
        Err(QuotaError::InvalidValue)
    );
    assert_eq!(
        parse_space_prop_name("userquota@"),
        Err(QuotaError::InvalidValue)
    );
    assert_eq!(
        parse_space_prop_name("unknown@1"),
        Err(QuotaError::InvalidValue)
    );
    assert_eq!(parse_id_zap_key(""), Err(QuotaError::InvalidValue));
    assert_eq!(parse_id_zap_key("zzzz"), Err(QuotaError::InvalidValue));
}

#[test]
fn quota_reservation_and_usedby_accounting() {
    // Pool root = 100 MiB usable.
    let mut tree = QuotaTree::new(1, 100 * MIB);
    assert_eq!(tree.root_id(), 1);
    assert_eq!(tree.pool_total_usable(), 100 * MIB);

    // Parent /tank/team quota = 80 MiB.
    tree.create_filesystem(
        1,
        2,
        DatasetQuotaProps {
            quota: 80 * MIB,
            ..DatasetQuotaProps::default()
        },
    )
    .unwrap();

    // Child /tank/team/alice reservation = 50 MiB.
    tree.create_filesystem(
        2,
        3,
        DatasetQuotaProps {
            reservation: 50 * MIB,
            ..DatasetQuotaProps::default()
        },
    )
    .unwrap();

    // Child /tank/team/bob with no reservation.
    tree.create_filesystem(2, 4, DatasetQuotaProps::default())
        .unwrap();

    // Root: child_rsrv = 50 MiB, avail = 50 MiB.
    let r1 = tree.used_by_report(1).unwrap();
    assert_eq!(r1.used, 50 * MIB);
    assert_eq!(r1.used_by_children, 50 * MIB);
    assert_eq!(r1.available, 50 * MIB);

    // Team: quota = 80 MiB, child_rsrv = 50 MiB, avail = 30 MiB.
    let r2 = tree.used_by_report(2).unwrap();
    assert_eq!(r2.used, 50 * MIB);
    assert_eq!(r2.available, 30 * MIB);

    // Alice owns 50 MiB reservation + 30 MiB remaining under team quota = 80 MiB.
    let r3 = tree.used_by_report(3).unwrap();
    assert_eq!(r3.available, 80 * MIB);

    // Bob cannot consume Alice's 50 MiB reservation: only 30 MiB available.
    let r4 = tree.used_by_report(4).unwrap();
    assert_eq!(r4.available, 30 * MIB);

    // Alice writes 20 MiB: consumes 20 MiB of her reservation (30 MiB unconsumed remains).
    tree.commit_write(3, 1000, 1000, 10, 20 * MIB, 5, 40 * MIB)
        .unwrap();
    let r3 = tree.used_by_report(3).unwrap();
    assert_eq!(r3.used, 20 * MIB);
    assert_eq!(r3.referenced, 20 * MIB);
    assert_eq!(r3.logical_used, 40 * MIB);
    assert_eq!(r3.written, 20 * MIB);
    assert_eq!(r3.available, 60 * MIB);

    // Team total stays 50 MiB (20 MiB used + 30 MiB unconsumed child_rsrv).
    let r2 = tree.used_by_report(2).unwrap();
    assert_eq!(r2.used, 50 * MIB);
    assert_eq!(r2.available, 30 * MIB);

    // Bob tries to write 31 MiB -> rejected atomically with QuotaExceeded.
    assert_eq!(
        tree.commit_write(4, 1001, 1001, 20, 31 * MIB, 1, 31 * MIB),
        Err(QuotaError::QuotaExceeded)
    );
    assert_eq!(tree.used_by_report(4).unwrap().used, 0);

    // Bob writes 30 MiB -> succeeds, leaving 0 MiB under team quota.
    tree.commit_write(4, 1001, 1001, 20, 30 * MIB, 2, 30 * MIB)
        .unwrap();
    assert_eq!(tree.used_by_report(2).unwrap().available, 0);
    assert_eq!(tree.used_by_report(3).unwrap().available, 30 * MIB);
    assert_eq!(tree.used_by_report(4).unwrap().available, 0);

    // Freeing 10 MiB from Alice restores her unconsumed reservation back to 40 MiB.
    tree.record_free(3, 1000, 1000, 10, 10 * MIB, 2, 20 * MIB)
        .unwrap();
    assert_eq!(tree.used_by_report(3).unwrap().used, 10 * MIB);
    assert_eq!(tree.used_by_report(3).unwrap().available, 40 * MIB);
    assert_eq!(tree.used_by_report(2).unwrap().used, 80 * MIB);

    // Full bottom-up reconciliation agrees with incremental accounting.
    let before_r1 = tree.used_by_report(1).unwrap();
    let before_r2 = tree.used_by_report(2).unwrap();
    tree.reconcile_all().unwrap();
    assert_eq!(tree.used_by_report(1).unwrap().used, before_r1.used);
    assert_eq!(tree.used_by_report(2).unwrap().used, before_r2.used);
}

#[test]
fn refquota_refreservation_and_volume_rules() {
    let mut tree = QuotaTree::new(1, 100 * MIB);

    // Dataset with quota=20 MiB, refreservation=20 MiB.
    tree.create_filesystem(
        1,
        2,
        DatasetQuotaProps {
            quota: 20 * MIB,
            refreservation: 20 * MIB,
            ..DatasetQuotaProps::default()
        },
    )
    .unwrap();

    // Child dataset cannot steal parent's refreservation!
    tree.create_filesystem(2, 3, DatasetQuotaProps::default())
        .unwrap();
    let r2 = tree.used_by_report(2).unwrap();
    assert_eq!(r2.used, 20 * MIB);
    assert_eq!(r2.used_by_refreservation, 20 * MIB);
    assert_eq!(r2.dir_available, 0);
    assert_eq!(r2.available, 20 * MIB);
    assert_eq!(tree.used_by_report(3).unwrap().available, 0);

    // Parent head writes 5 MiB: refrsrv drops to 15 MiB, head still has 15 MiB available.
    tree.commit_write(2, 0, 0, 0, 5 * MIB, 1, 5 * MIB).unwrap();
    let r2 = tree.used_by_report(2).unwrap();
    assert_eq!(r2.used_by_dataset, 5 * MIB);
    assert_eq!(r2.used_by_refreservation, 15 * MIB);
    assert_eq!(r2.available, 15 * MIB);

    // Setting refquota below referenced fails.
    assert_eq!(tree.set_refquota(2, 4 * MIB), Err(QuotaError::NoSpace));
    // Setting refquota below refreservation fails.
    assert_eq!(
        tree.set_refquota(2, 10 * MIB),
        Err(QuotaError::InvalidValue)
    );
    // Raising refquota to 20 MiB succeeds; lowering quota below used fails.
    tree.set_refquota(2, 20 * MIB).unwrap();
    assert_eq!(tree.set_quota(2, 10 * MIB), Err(QuotaError::NoSpace));

    // Thick ZVOL reserves full volsize upfront and rejects refquota/limits.
    assert_eq!(
        tree.create_volume(
            1,
            10,
            10 * MIB,
            DatasetQuotaProps {
                refquota: 20 * MIB,
                ..DatasetQuotaProps::default()
            }
        ),
        Err(QuotaError::NotSupportedOnVolume)
    );
    tree.create_volume(1, 10, 10 * MIB, DatasetQuotaProps::default())
        .unwrap();
    assert_eq!(
        tree.set_refquota(10, 20 * MIB),
        Err(QuotaError::NotSupportedOnVolume)
    );
    assert_eq!(
        tree.set_filesystem_limit(10, Some(1)),
        Err(QuotaError::NotSupportedOnVolume)
    );
    assert_eq!(
        tree.used_by_report(10).unwrap().available,
        10 * MIB + 70 * MIB
    );

    // Verify UsedBreakdown array slot ordering matches OpenZFS dd_used_breakdown[].
    let b = UsedBreakdown {
        head: 1,
        snap: 2,
        child: 3,
        child_rsrv: 4,
        refrsrv: 5,
    };
    let arr = b.to_array();
    assert_eq!(arr[DD_USED_HEAD], 1);
    assert_eq!(arr[DD_USED_SNAP], 2);
    assert_eq!(arr[DD_USED_CHILD], 3);
    assert_eq!(arr[DD_USED_CHILD_RSRV], 4);
    assert_eq!(arr[DD_USED_REFRSRV], 5);
    assert!(b.is_balanced(15));
    assert!(!b.is_balanced(14));
}

#[test]
fn user_group_project_quotas_and_defaults() {
    let mut tree = QuotaTree::new(1, 100 * MIB);
    tree.set_default_space_quota(1, IdSpace::User, SpaceQuotaKind::Bytes, 10 * MIB)
        .unwrap();
    tree.set_default_space_quota(1, IdSpace::User, SpaceQuotaKind::Objects, 3)
        .unwrap();
    // Explicit override for uid 2000 raises quota to 25 MiB.
    tree.set_space_quota(1, IdSpace::User, SpaceQuotaKind::Bytes, 2000, 25 * MIB)
        .unwrap();
    // Project 42 limit = 15 MiB.
    tree.set_space_quota(1, IdSpace::Project, SpaceQuotaKind::Bytes, 42, 15 * MIB)
        .unwrap();
    // Group 500 object limit = 2.
    tree.set_space_quota(1, IdSpace::Group, SpaceQuotaKind::Objects, 500, 2)
        .unwrap();

    // uid 1000 hits default user byte quota (10 MiB).
    assert_eq!(
        tree.commit_write(1, 1000, 10, 1, 11 * MIB, 1, 11 * MIB),
        Err(QuotaError::QuotaExceeded)
    );
    tree.commit_write(1, 1000, 10, 1, 10 * MIB, 3, 10 * MIB)
        .unwrap();
    // 4th object exceeds defaultuserobjquota=3.
    assert_eq!(
        tree.commit_write(1, 1000, 10, 1, 0, 1, 0),
        Err(QuotaError::QuotaExceeded)
    );

    // uid 2000 uses explicit 25 MiB override, but project 42 caps at 15 MiB.
    assert_eq!(
        tree.commit_write(1, 2000, 10, 42, 16 * MIB, 1, 16 * MIB),
        Err(QuotaError::QuotaExceeded)
    );
    tree.commit_write(1, 2000, 500, 42, 15 * MIB, 2, 15 * MIB)
        .unwrap();
    // Group 500 object limit=2 blocks 3rd object.
    assert_eq!(
        tree.commit_write(1, 2000, 500, 42, 0, 1, 0),
        Err(QuotaError::QuotaExceeded)
    );

    assert_eq!(
        tree.space_used(1, IdSpace::User, SpaceQuotaKind::Bytes, 1000),
        Ok(10 * MIB)
    );
    assert_eq!(
        tree.space_used(1, IdSpace::Project, SpaceQuotaKind::Bytes, 42),
        Ok(15 * MIB)
    );
    assert_eq!(
        tree.space_used(1, IdSpace::Group, SpaceQuotaKind::Objects, 500),
        Ok(2)
    );

    // Clearing explicit quota with 0 falls back to default (10 MiB).
    tree.set_space_quota(1, IdSpace::User, SpaceQuotaKind::Bytes, 2000, 0)
        .unwrap();
    assert_eq!(
        tree.check_write(1, 2000, 10, 1, 1, 0),
        Err(QuotaError::QuotaExceeded)
    );

    // Direct helper smoke check.
    assert_eq!(check_id_quota_admission(5, 5, None, 10), Ok(()));
    assert_eq!(
        check_id_quota_admission(5, 6, None, 10),
        Err(QuotaError::QuotaExceeded)
    );
    assert_eq!(check_id_quota_admission(u64::MAX, 1, Some(0), 10), Ok(()));
    let mut defs = DefaultSpaceQuotas::default();
    defs.set(IdSpace::Project, SpaceQuotaKind::Objects, 99);
    assert_eq!(defs.get(IdSpace::Project, SpaceQuotaKind::Objects), 99);
}

#[test]
fn filesystem_and_snapshot_limits_enforced_hierarchically() {
    let mut tree = QuotaTree::new(1, 100 * MIB);
    tree.set_filesystem_limit(1, Some(2)).unwrap();
    tree.set_snapshot_limit(1, Some(2)).unwrap();

    tree.create_filesystem(1, 2, DatasetQuotaProps::default())
        .unwrap();
    tree.create_filesystem(2, 3, DatasetQuotaProps::default())
        .unwrap();
    // Third descendant filesystem hits root filesystem_limit=2.
    assert_eq!(
        tree.create_filesystem(1, 4, DatasetQuotaProps::default()),
        Err(QuotaError::NoSpace)
    );
    assert_eq!(tree.used_by_report(1).unwrap().filesystem_count, 2);

    // Snapshot count rolls up across descendants.
    tree.create_snapshot(2, 100).unwrap();
    tree.create_snapshot(3, 101).unwrap();
    assert_eq!(tree.used_by_report(1).unwrap().snapshot_count, 2);
    assert_eq!(tree.create_snapshot(2, 102), Err(QuotaError::NoSpace));

    // Snapshots reject mutable quota/reservation/limit/write operations.
    assert_eq!(
        tree.set_quota(100, MIB),
        Err(QuotaError::NotSupportedOnSnapshot)
    );
    assert_eq!(
        tree.commit_write(100, 0, 0, 0, 1, 0, 1),
        Err(QuotaError::NotSupportedOnSnapshot)
    );
    assert_eq!(
        tree.create_snapshot(100, 103),
        Err(QuotaError::NotSupportedOnSnapshot)
    );

    assert!(check_count_limit(1, Some(2)));
    assert!(!check_count_limit(2, Some(2)));
    assert!(check_count_limit(u64::MAX, None));

    // Sanity check compute_node_available boundary math.
    let props = DatasetQuotaProps {
        quota: 50,
        refquota: 30,
        reservation: 0,
        refreservation: 20,
        filesystem_limit: None,
        snapshot_limit: None,
        defaults: DefaultSpaceQuotas::default(),
    };
    let br = UsedBreakdown {
        head: 10,
        snap: 0,
        child: 0,
        child_rsrv: 0,
        refrsrv: 10,
    };
    assert_eq!(compute_node_available(100, &props, &br, 10), (30, 20));
    assert_eq!(DatasetKind::Filesystem, DatasetKind::Filesystem);
}

#[test]
fn reservation_exceeding_available_space_rejected_atomically() {
    let mut tree = QuotaTree::new(1, 50 * MIB);
    tree.create_filesystem(1, 2, DatasetQuotaProps::default())
        .unwrap();
    assert_eq!(tree.set_reservation(2, 60 * MIB), Err(QuotaError::NoSpace));
    assert_eq!(tree.used_by_report(2).unwrap().reservation, 0);
    assert_eq!(tree.used_by_report(1).unwrap().used, 0);

    tree.set_reservation(2, 40 * MIB).unwrap();
    assert_eq!(tree.used_by_report(1).unwrap().used, 40 * MIB);
    assert_eq!(tree.used_by_report(1).unwrap().available, 10 * MIB);

    // Lowering reservation returns space cleanly.
    tree.set_reservation(2, 10 * MIB).unwrap();
    assert_eq!(tree.used_by_report(1).unwrap().used, 10 * MIB);
    assert_eq!(tree.used_by_report(1).unwrap().available, 40 * MIB);

    // Refreservation update also propagates atomically.
    assert_eq!(
        tree.set_refreservation(2, 60 * MIB),
        Err(QuotaError::NoSpace)
    );
    tree.set_refreservation(2, 20 * MIB).unwrap();
    assert_eq!(tree.used_by_report(2).unwrap().used, 20 * MIB);
    assert_eq!(tree.used_by_report(1).unwrap().used, 20 * MIB);
    assert_eq!(tree.used_by_report(1).unwrap().available, 30 * MIB);
}
