//! Tests for OpenZFS `2.4.5` delegation ZAP permissions and vdev allocation
//! classes (`DAB-489`, Track `18L4`).

#[path = "../src/delegation_vdev.rs"]
mod delegation_vdev;

use delegation_vdev::{
    DelegEntry, DelegPerm, DelegPrincipal, DelegScope, DelegVdevError, DelegZapTable,
    MAX_DELEG_GRANTS, PoolVdevClassTable, VdevAllocClass, VdevClassSpec, decode_zap_key,
    encode_zap_key, route_block_to_class, validate_set_name, validate_special_small_blocks,
};

#[test]
fn zap_key_codec_and_validation() {
    for (principal, scope, expected) in [
        (DelegPrincipal::User(1000), DelegScope::Local, "u$1000@l"),
        (
            DelegPrincipal::Group(100),
            DelegScope::Descendent,
            "g$100@d",
        ),
        (DelegPrincipal::Everyone, DelegScope::Local, "e$@l"),
        (DelegPrincipal::Create, DelegScope::Create, "c$@c"),
        (
            DelegPrincipal::Set("@backup".into()),
            DelegScope::Local,
            "s$@backup",
        ),
    ] {
        let encoded = encode_zap_key(&principal, scope).unwrap();
        assert_eq!(encoded, expected);
        let (dec_p, dec_s) = decode_zap_key(&encoded).unwrap();
        assert_eq!(dec_p, principal);
        assert_eq!(dec_s, scope);
    }

    for bad in [
        "",
        "u$abc@l",
        "u$100@x",
        "g$@d",
        "c$@l",
        "s$nosig",
        "s$@",
        "s$@bad name",
        "u$100\0@l",
    ] {
        assert!(decode_zap_key(bad).is_err(), "must reject {bad:?}");
    }
    assert_eq!(
        validate_set_name("nosig"),
        Err(DelegVdevError::InvalidSetName)
    );
    assert_eq!(DelegPerm::parse("recv"), Ok(DelegPerm::Receive));
    assert_eq!(
        DelegPerm::parse("nonexistent"),
        Err(DelegVdevError::InvalidPermission)
    );
}

#[test]
fn delegation_inheritance_sets_cycles_and_create_time() {
    let mut parent = DelegZapTable::new();
    parent
        .define_set(
            "@snap",
            &[
                DelegEntry::Perm(DelegPerm::Snapshot),
                DelegEntry::Perm(DelegPerm::Hold),
            ],
        )
        .unwrap();
    parent
        .allow(
            DelegPrincipal::User(1000),
            DelegScope::Local,
            &[DelegEntry::Perm(DelegPerm::Destroy)],
        )
        .unwrap();
    parent
        .allow(
            DelegPrincipal::Group(200),
            DelegScope::Descendent,
            &[DelegEntry::SetRef("@snap".into())],
        )
        .unwrap();
    parent
        .allow(
            DelegPrincipal::Create,
            DelegScope::Create,
            &[DelegEntry::Perm(DelegPerm::Mount)],
        )
        .unwrap();

    // Local grant works on parent.
    assert!(parent.grant_count() >= 4);
    assert!(parent.check_permission(1000, &[], DelegPerm::Destroy, &[]));

    // Child inherits `Descendent` group grant via ancestor `@snap`, NOT parent's `Local` grant.
    let mut child = DelegZapTable::derive_create_time_grants(&[&parent], 1001);
    assert!(child.check_permission(1001, &[], DelegPerm::Mount, &[&parent]));
    assert!(!child.check_permission(1000, &[], DelegPerm::Destroy, &[&parent]));
    assert!(child.check_permission(999, &[200], DelegPerm::Snapshot, &[&parent]));
    assert!(child.check_permission(999, &[200], DelegPerm::Hold, &[&parent]));
    assert!(!child.check_permission(999, &[201], DelegPerm::Snapshot, &[&parent]));

    // Round-trip through ZAP entries.
    let raw = parent.to_zap_entries().unwrap();
    let roundtrip = DelegZapTable::from_zap_entries(&raw).unwrap();
    assert_eq!(roundtrip, parent);

    // Unallow removes single entry cleanly.
    assert_eq!(
        parent.unallow(
            &DelegPrincipal::User(1000),
            Some(DelegScope::Local),
            Some(&[DelegEntry::Perm(DelegPerm::Destroy)]),
        ),
        1
    );
    assert!(!parent.check_permission(1000, &[], DelegPerm::Destroy, &[]));

    // Cyclic `@a -> @b -> @a` terminates returning `false`.
    child
        .define_set("@a", &[DelegEntry::SetRef("@b".into())])
        .unwrap();
    child
        .define_set("@b", &[DelegEntry::SetRef("@a".into())])
        .unwrap();
    child
        .allow(
            DelegPrincipal::User(500),
            DelegScope::Local,
            &[DelegEntry::SetRef("@a".into())],
        )
        .unwrap();
    assert!(!child.check_permission(500, &[], DelegPerm::Send, &[]));

    // Enforces `MAX_DELEG_GRANTS`.
    let mut full = DelegZapTable::new();
    for uid in 0..MAX_DELEG_GRANTS as u32 {
        full.allow(
            DelegPrincipal::User(uid),
            DelegScope::Local,
            &[DelegEntry::Perm(DelegPerm::Send)],
        )
        .unwrap();
    }
    assert_eq!(
        full.allow(
            DelegPrincipal::User(MAX_DELEG_GRANTS as u32),
            DelegScope::Local,
            &[DelegEntry::Perm(DelegPerm::Send)],
        ),
        Err(DelegVdevError::TooManyEntries)
    );
}

#[test]
fn vdev_classes_routing_capacity_and_removal() {
    assert_eq!(
        VdevAllocClass::parse("special"),
        Ok(VdevAllocClass::Special)
    );
    assert_eq!(VdevAllocClass::Special.as_str(), "special");
    assert!(VdevAllocClass::Normal.counts_toward_pool_data_capacity());
    assert!(!VdevAllocClass::Special.counts_toward_pool_data_capacity());
    assert!(VdevAllocClass::Special.is_pool_critical());
    assert!(!VdevAllocClass::Cache.is_pool_critical());
    assert_eq!(
        VdevAllocClass::parse("bogus"),
        Err(DelegVdevError::InvalidVdevClass)
    );
    assert!(validate_special_small_blocks(0, 128 * 1024).is_ok());
    assert!(validate_special_small_blocks(32 * 1024, 128 * 1024).is_ok());
    assert_eq!(
        validate_special_small_blocks(128 * 1024, 128 * 1024),
        Err(DelegVdevError::InvalidSmallBlocksThreshold)
    );

    assert_eq!(
        route_block_to_class(4096, 32768, false, false, true, true, true, true),
        VdevAllocClass::Log
    );
    assert_eq!(
        route_block_to_class(4096, 32768, false, true, false, true, true, true),
        VdevAllocClass::Dedup
    );
    assert_eq!(
        route_block_to_class(4096, 32768, false, true, false, true, false, true),
        VdevAllocClass::Special
    );
    assert_eq!(
        route_block_to_class(16384, 32768, false, false, false, true, false, false),
        VdevAllocClass::Special
    );
    assert_eq!(
        route_block_to_class(65536, 32768, false, false, false, true, false, false),
        VdevAllocClass::Normal
    );

    let mut pool = PoolVdevClassTable::new();
    for spec in [
        VdevClassSpec {
            vdev_id: 0,
            guid: 1000,
            class: VdevAllocClass::Normal,
            asize: 1000,
            ashift: 12,
            is_mirrored: true,
            faulted: false,
        },
        VdevClassSpec {
            vdev_id: 1,
            guid: 1001,
            class: VdevAllocClass::Special,
            asize: 200,
            ashift: 12,
            is_mirrored: true,
            faulted: false,
        },
        VdevClassSpec {
            vdev_id: 2,
            guid: 1002,
            class: VdevAllocClass::Log,
            asize: 64,
            ashift: 12,
            is_mirrored: true,
            faulted: false,
        },
        VdevClassSpec {
            vdev_id: 3,
            guid: 1003,
            class: VdevAllocClass::Cache,
            asize: 512,
            ashift: 12,
            is_mirrored: false,
            faulted: false,
        },
        VdevClassSpec {
            vdev_id: 4,
            guid: 1004,
            class: VdevAllocClass::Spare,
            asize: 1024,
            ashift: 12,
            is_mirrored: false,
            faulted: false,
        },
    ] {
        pool.add_vdev(spec).unwrap();
    }

    let sum = pool.summary();
    assert_eq!(sum.data_capacity_bytes, 1000);
    assert_eq!(sum.special_capacity_bytes, 200);
    assert_eq!(sum.log_capacity_bytes, 64);
    assert_eq!(sum.cache_capacity_bytes, 512);
    assert_eq!(sum.spare_vdevs, 1);

    // Duplicate guid rejected; sole normal refused; auxiliary & evacuable special allowed.
    assert_eq!(
        pool.add_vdev(VdevClassSpec {
            vdev_id: 9,
            guid: 1000,
            class: VdevAllocClass::Normal,
            asize: 1000,
            ashift: 12,
            is_mirrored: false,
            faulted: false,
        }),
        Err(DelegVdevError::DuplicateVdev)
    );
    assert_eq!(pool.validate_remove(0), Err(DelegVdevError::RemovalRefused));
    assert_eq!(pool.validate_remove(1), Ok(()));
    assert_eq!(pool.validate_remove(2), Ok(()));
    assert_eq!(pool.validate_remove(3), Ok(()));
    assert_eq!(pool.validate_remove(4), Ok(()));
    assert_eq!(pool.vdevs().len(), 5);
    assert_eq!(pool.select_spare_for_faulted(0), Some(4));
}
