#![forbid(unsafe_code)]

extern crate alloc;

use moss_zfs::{checksum, crypto, error, nvlist};

#[path = "../src/crypto_keys.rs"]
mod crypto_keys;

use crypto_keys::{
    DEFAULT_PBKDF2_ITERATIONS, DMU_BACKUP_FEATURE_RAW, DRR_OBJECT_SPILL, DRR_RAW_BYTESWAP,
    DSL_CRYPTO_KEY_REFCOUNT, DSL_CRYPTO_KEY_ROOT_DDOBJ, DatasetCryptoNode, KeyChangeSpec,
    MIN_PASSPHRASE_LEN, MIN_PBKDF2_ITERATIONS, RawCryptKeyData, RawObjectRangeRecord,
    RawWriteRecord, ZFS_IOC_CHANGE_KEY, ZFS_IOC_LOAD_KEY, ZFS_IOC_UNLOAD_KEY, ZfsEncryptionAlgo,
    ZfsKeyFormat, ZfsKeyLocation, ZfsKeyStatus, ZfsKeyStore, derive_wrapping_key,
    validate_pbkdf2_params, validate_raw_send_begin,
};
use moss_zfs::checksum::Endianness;
use moss_zfs::crypto::{WrappingKey, ZioCryptKey, ZioCryptSuite};
use moss_zfs::error::ZfsError;
use moss_zfs::nvlist::{decode_xdr_nvlist, encode_xdr_nvlist};

const SYNTH_MASTER_KEY: [u8; 32] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
    0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89, 0x9a, 0xab, 0xbc, 0xcd, 0xde, 0xef, 0xf0, 0x02,
];

const SYNTH_HMAC_KEY: [u8; 64] = [0x5Au8; 64];

const SYNTH_RAW_KEY_1: [u8; 32] = [0xA5u8; 32];
const SYNTH_HEX_KEY_2: &[u8] =
    b"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1F\n";
const SYNTH_RAW_KEY_2: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];

#[allow(clippy::too_many_arguments)]
fn make_wrapped_node(
    dataset: &str,
    ddobj: u64,
    enc_root: &str,
    root_ddobj: u64,
    format: ZfsKeyFormat,
    location: ZfsKeyLocation,
    wkey: &WrappingKey,
    iv: [u8; 12],
) -> DatasetCryptoNode {
    let key = ZioCryptKey::from_unwrapped(
        ZioCryptSuite::Aes256Gcm,
        1,
        0xCAFE_BABE_1234_5678,
        SYNTH_MASTER_KEY,
        SYNTH_HMAC_KEY,
    );
    let wrapped = key.wrap(wkey, iv).unwrap();
    DatasetCryptoNode::new_unloaded(
        dataset.to_string(),
        ddobj,
        enc_root.to_string(),
        root_ddobj,
        format,
        location,
        None,
        None,
        ZioCryptSuite::Aes256Gcm,
        0xCAFE_BABE_1234_5678,
        Some(wrapped),
    )
}

#[test]
fn openzfs_2_4_5_constants_and_enums_match_headers() {
    assert_eq!(ZFS_IOC_LOAD_KEY, 0x5A49);
    assert_eq!(ZFS_IOC_UNLOAD_KEY, 0x5A4A);
    assert_eq!(ZFS_IOC_CHANGE_KEY, 0x5A4B);
    assert_eq!(DEFAULT_PBKDF2_ITERATIONS, 350_000);
    assert_eq!(MIN_PBKDF2_ITERATIONS, 100_000);
    assert_eq!(MIN_PASSPHRASE_LEN, 8);
    assert_eq!(DMU_BACKUP_FEATURE_RAW, 1 << 24);
    assert_eq!(DRR_RAW_BYTESWAP, 1 << 1);
    assert_eq!(DRR_OBJECT_SPILL, 1 << 2);
    assert_eq!(DSL_CRYPTO_KEY_ROOT_DDOBJ, "DSL_CRYPTO_ROOT_DDOBJ");
    assert_eq!(DSL_CRYPTO_KEY_REFCOUNT, "DSL_CRYPTO_REFCOUNT");

    assert_eq!(ZfsKeyFormat::from_u64(0), Ok(ZfsKeyFormat::None));
    assert_eq!(ZfsKeyFormat::from_u64(1), Ok(ZfsKeyFormat::Raw));
    assert_eq!(ZfsKeyFormat::from_u64(2), Ok(ZfsKeyFormat::Hex));
    assert_eq!(ZfsKeyFormat::from_u64(3), Ok(ZfsKeyFormat::Passphrase));
    assert!(ZfsKeyFormat::from_u64(4).is_err());
    for fmt in [
        ZfsKeyFormat::None,
        ZfsKeyFormat::Raw,
        ZfsKeyFormat::Hex,
        ZfsKeyFormat::Passphrase,
    ] {
        assert_eq!(ZfsKeyFormat::parse(fmt.as_str()), Ok(fmt));
    }

    assert_eq!(ZfsKeyStatus::from_u64(0), Ok(ZfsKeyStatus::None));
    assert_eq!(ZfsKeyStatus::from_u64(1), Ok(ZfsKeyStatus::Unavailable));
    assert_eq!(ZfsKeyStatus::from_u64(2), Ok(ZfsKeyStatus::Available));
    assert_eq!(ZfsKeyStatus::Available.as_str(), "available");
    assert!(ZfsKeyStatus::from_u64(3).is_err());

    assert!(ZfsEncryptionAlgo::Inherit.to_gcm_suite().is_err());

    assert_eq!(
        ZfsEncryptionAlgo::parse("on").unwrap().to_gcm_suite(),
        Ok(Some(ZioCryptSuite::Aes256Gcm))
    );
    assert_eq!(
        ZfsEncryptionAlgo::parse("off").unwrap().to_gcm_suite(),
        Ok(None)
    );
    assert_eq!(
        ZfsEncryptionAlgo::parse("aes-256-ccm")
            .unwrap()
            .to_gcm_suite(),
        Err(ZfsError::UnsupportedCryptoSuite(5))
    );
}

#[test]
fn key_derivation_and_keylocation_validation() {
    // Raw key rejects wrong length and PBKDF2 params.
    assert!(
        derive_wrapping_key(ZfsKeyFormat::Raw, &SYNTH_RAW_KEY_1[..16], None, None, true).is_err()
    );
    assert!(derive_wrapping_key(ZfsKeyFormat::Raw, &SYNTH_RAW_KEY_1, Some(1), None, true).is_err());
    let wk1 = derive_wrapping_key(ZfsKeyFormat::Raw, &SYNTH_RAW_KEY_1, None, None, true).unwrap();
    assert_eq!(wk1.as_bytes(), &SYNTH_RAW_KEY_1);

    // Hex key handles uppercase + single trailing newline and rejects invalid chars.
    let wk2 = derive_wrapping_key(ZfsKeyFormat::Hex, SYNTH_HEX_KEY_2, None, None, true).unwrap();
    assert_eq!(wk2.as_bytes(), &SYNTH_RAW_KEY_2);
    let bad_hex = b"zz0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    assert!(derive_wrapping_key(ZfsKeyFormat::Hex, bad_hex, None, None, true).is_err());

    // Passphrase rejects short/long inputs and enforces MIN_PBKDF2_ITERATIONS when strict.
    assert!(
        derive_wrapping_key(
            ZfsKeyFormat::Passphrase,
            b"short",
            Some(42),
            Some(100_000),
            true
        )
        .is_err()
    );
    assert!(
        validate_pbkdf2_params(ZfsKeyFormat::Passphrase, Some(42), Some(99_999), true).is_err()
    );
    assert!(validate_pbkdf2_params(ZfsKeyFormat::Passphrase, None, Some(100_000), true).is_err());
    assert!(
        validate_pbkdf2_params(ZfsKeyFormat::Passphrase, Some(42), Some(350_000), true).is_ok()
    );

    let wk_pass = derive_wrapping_key(
        ZfsKeyFormat::Passphrase,
        b"synthetic-pass\n",
        Some(7),
        Some(2),
        false,
    )
    .unwrap();
    let wk_pass_same = derive_wrapping_key(
        ZfsKeyFormat::Passphrase,
        b"synthetic-pass",
        Some(7),
        Some(2),
        false,
    )
    .unwrap();
    assert_eq!(wk_pass.as_bytes(), wk_pass_same.as_bytes());

    // keylocation rules.
    assert_eq!(
        ZfsKeyLocation::parse_and_validate("prompt", true).unwrap(),
        ZfsKeyLocation::Prompt
    );
    assert!(ZfsKeyLocation::parse_and_validate("file:///run/keys/root.key", true).is_ok());
    assert!(ZfsKeyLocation::parse_and_validate("https://keys.invalid/root", true).is_ok());
    assert!(ZfsKeyLocation::parse_and_validate("none", true).is_err());
    assert!(ZfsKeyLocation::parse_and_validate("prompt", false).is_err());
    assert!(ZfsKeyLocation::parse_and_validate("file:///run/../etc/shadow", true).is_err());
    assert!(ZfsKeyLocation::parse_and_validate("file://relative/path", true).is_err());
    assert!(ZfsKeyLocation::parse_and_validate("ftp://example.invalid/k", true).is_err());
    assert!(ZfsKeyLocation::parse_and_validate("file:///a b", true).is_err());
}

#[test]
fn keystore_load_unload_change_key_and_inherit_lifecycle() {
    let wkey1 = WrappingKey::from_raw(SYNTH_RAW_KEY_1);
    let mut store = ZfsKeyStore::new();
    store.insert_node(make_wrapped_node(
        "tank/enc",
        10,
        "tank/enc",
        10,
        ZfsKeyFormat::Raw,
        ZfsKeyLocation::Prompt,
        &wkey1,
        [1u8; 12],
    ));
    let mut child = make_wrapped_node(
        "tank/enc/child",
        11,
        "tank/enc",
        10,
        ZfsKeyFormat::None,
        ZfsKeyLocation::None,
        &wkey1,
        [1u8; 12],
    );
    let _ = &mut child;
    store.insert_node(child);

    assert_eq!(store.encryptionroot("tank/enc"), Some("tank/enc"));
    assert_eq!(store.encryptionroot("tank/enc/child"), Some("tank/enc"));
    assert_eq!(store.keystatus("tank/enc"), ZfsKeyStatus::Unavailable);
    assert_eq!(store.keystatus("tank/enc/child"), ZfsKeyStatus::Unavailable);
    assert_eq!(store.keystatus("tank/plain"), ZfsKeyStatus::None);

    // Loading on child or with wrong key fails closed.
    assert!(
        store
            .load_key("tank/enc/child", ZfsKeyFormat::Raw, &SYNTH_RAW_KEY_1, true)
            .is_err()
    );
    assert_eq!(
        store.load_key("tank/enc", ZfsKeyFormat::Raw, &SYNTH_RAW_KEY_2, true),
        Err(ZfsError::MacVerificationFailed)
    );
    assert_eq!(store.keystatus("tank/enc"), ZfsKeyStatus::Unavailable);

    // Format mismatch rejected.
    assert!(
        store
            .load_key("tank/enc", ZfsKeyFormat::Hex, SYNTH_HEX_KEY_2, true)
            .is_err()
    );

    // Valid load unlocks both root and inheriting child.
    store
        .load_key("tank/enc", ZfsKeyFormat::Raw, &SYNTH_RAW_KEY_1, true)
        .unwrap();
    assert_eq!(store.keystatus("tank/enc"), ZfsKeyStatus::Available);
    assert_eq!(store.keystatus("tank/enc/child"), ZfsKeyStatus::Available);
    assert!(store.active_key("tank/enc/child").is_some());
    let _ = DatasetCryptoNode::has_loaded_key;

    // Duplicate load rejected.
    assert_eq!(
        store.load_key("tank/enc", ZfsKeyFormat::Raw, &SYNTH_RAW_KEY_1, true),
        Err(ZfsError::AlreadyExists)
    );

    // IV reuse on change-key must be rejected.
    let spec_reuse = KeyChangeSpec {
        inherit: false,
        new_format: Some(ZfsKeyFormat::Hex),
        new_location: Some(ZfsKeyLocation::FileUri("file:///run/test.hex".to_string())),
        new_pbkdf2_salt: None,
        new_pbkdf2_iters: None,
        new_key_material: SYNTH_HEX_KEY_2,
        enforce_min_iters: true,
    };
    assert!(
        store
            .change_key("tank/enc", &spec_reuse, [1u8; 12])
            .is_err()
    );

    // Debug output must redact key material.
    let spec_dbg = format!("{spec_reuse:?}");
    assert!(spec_dbg.contains("<redacted>"));
    assert!(!spec_dbg.contains("00010203"));

    // Change key raw -> hex with fresh IV.
    let plan = store
        .change_key("tank/enc", &spec_reuse, [2u8; 12])
        .unwrap();
    assert_eq!(plan.keyformat, ZfsKeyFormat::Hex);
    assert_eq!(plan.wrapped.iv, [2u8; 12]);

    // Unload zeroizes and flips both root and child back to unavailable.
    store.unload_key("tank/enc").unwrap();
    assert_eq!(store.keystatus("tank/enc"), ZfsKeyStatus::Unavailable);
    assert_eq!(store.keystatus("tank/enc/child"), ZfsKeyStatus::Unavailable);

    // Old raw key no longer unwraps; new hex key succeeds.
    assert!(
        store
            .load_key("tank/enc", ZfsKeyFormat::Raw, &SYNTH_RAW_KEY_1, true)
            .is_err()
    );
    store
        .load_key("tank/enc", ZfsKeyFormat::Hex, SYNTH_HEX_KEY_2, true)
        .unwrap();
    assert_eq!(store.keystatus("tank/enc"), ZfsKeyStatus::Available);

    // Convert child back to separate encryption root, then test change-key -i.
    let child_own = make_wrapped_node(
        "tank/enc/sub",
        12,
        "tank/enc/sub",
        12,
        ZfsKeyFormat::Raw,
        ZfsKeyLocation::Prompt,
        &wkey1,
        [3u8; 12],
    );
    store.insert_node(child_own);
    store
        .load_key("tank/enc/sub", ZfsKeyFormat::Raw, &SYNTH_RAW_KEY_1, true)
        .unwrap();
    let inherit_spec = KeyChangeSpec {
        inherit: true,
        new_format: None,
        new_location: None,
        new_pbkdf2_salt: None,
        new_pbkdf2_iters: None,
        new_key_material: &[],
        enforce_min_iters: true,
    };
    let iplan = store
        .change_key("tank/enc/sub", &inherit_spec, [4u8; 12])
        .unwrap();
    assert_eq!(iplan.new_encryption_root, "tank/enc");
    assert_eq!(store.encryptionroot("tank/enc/sub"), Some("tank/enc"));
    assert_eq!(store.keystatus("tank/enc/sub"), ZfsKeyStatus::Available);
}

#[test]
fn raw_send_recv_keydata_nvlist_ivset_and_mac_verification() {
    let wkey = WrappingKey::from_raw(SYNTH_RAW_KEY_1);
    let key = ZioCryptKey::from_unwrapped(
        ZioCryptSuite::Aes256Gcm,
        1,
        0x1234_5678,
        SYNTH_MASTER_KEY,
        SYNTH_HMAC_KEY,
    );
    let wrapped = key.wrap(&wkey, [9u8; 12]).unwrap();
    let kd = RawCryptKeyData {
        wrapped,
        keyformat: ZfsKeyFormat::Raw,
        pbkdf2_salt: None,
        pbkdf2_iters: None,
        to_ivset_guid: 0xAAAA_0002,
        from_ivset_guid: Some(0xAAAA_0001),
    };

    // XDR nvlist round-trip.
    let nvl = kd.to_nvlist().unwrap();
    let encoded = encode_xdr_nvlist(&nvl);
    let (decoded_nvl, consumed) = decode_xdr_nvlist(&encoded).unwrap();
    assert_eq!(consumed, encoded.len());
    let decoded_kd = RawCryptKeyData::from_nvlist(&decoded_nvl).unwrap();
    assert_eq!(decoded_kd, kd);

    // Feature bit and IVset chain checks.
    assert!(validate_raw_send_begin(0, false, None, &kd).is_err());
    assert!(validate_raw_send_begin(DMU_BACKUP_FEATURE_RAW, false, None, &kd).is_ok());
    assert!(validate_raw_send_begin(DMU_BACKUP_FEATURE_RAW, true, Some(0xAAAA_0001), &kd).is_ok());
    assert!(validate_raw_send_begin(DMU_BACKUP_FEATURE_RAW, true, Some(0xBBBB_0001), &kd).is_err());
    assert!(validate_raw_send_begin(DMU_BACKUP_FEATURE_RAW, true, None, &kd).is_err());

    // Raw DRR_WRITE ciphertext MAC verification (loaded & unloaded).
    let salt = [0x10u8; 8];
    let iv = [0x20u8; 12];
    let plaintext = b"OpenZFS raw send ciphertext authentication payload!!";
    let (mut ciphertext, mac) = key.encrypt_normal_block(&salt, &iv, plaintext).unwrap();
    let rec = RawWriteRecord {
        object: 7,
        offset: 0,
        logical_size: plaintext.len() as u64,
        compressed_size: 0,
        toguid: 99,
        flags: 0,
        salt,
        iv,
        mac,
    };
    assert!(rec.verify_ciphertext(&ciphertext, None).is_ok());
    assert!(rec.verify_ciphertext(&ciphertext, Some(&key)).is_ok());
    ciphertext[0] ^= 0x01;
    assert_eq!(
        rec.verify_ciphertext(&ciphertext, Some(&key)),
        Err(ZfsError::MacVerificationFailed)
    );

    // Raw DRR_OBJECT_RANGE dnode block MAC verification.
    let dnode_plain = [0u8; 512];
    let (mut dnode_cipher, dnode_mac) = key
        .encrypt_dnode_block(&salt, &iv, Endianness::Little, &dnode_plain)
        .unwrap();
    let obj_rec = RawObjectRangeRecord {
        first_obj: 0,
        num_slots: 1,
        toguid: 99,
        salt,
        iv,
        mac: dnode_mac,
        flags: 0,
    };
    assert!(obj_rec.verify_dnode_block(&dnode_cipher, &key).is_ok());
    assert!(obj_rec.mac_matches(&dnode_mac));
    dnode_cipher[0] ^= 0xFF;
    assert_eq!(
        obj_rec.verify_dnode_block(&dnode_cipher, &key),
        Err(ZfsError::MacVerificationFailed)
    );
}
