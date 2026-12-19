//! Integration and real OpenZFS differential oracle tests for `moss-zfs` (ZFS-M1 + ZFS-M2).
#![cfg(feature = "std")]

use std::path::PathBuf;

use moss_zfs as zfs_root;

mod common;

use moss_zfs::{
    Blkptr, BlockDevice, ChecksumAlgorithm, CompressionAlgo, DslDatasetPhys, DslDirPhys,
    Endianness, FileDevice, NvList, NvValue, ObjsetPhys, OnDiskCryptoKey, SliceDevice, Uberblock,
    ZfsError, ZioReadContext, checksum::sha256_digest, compute_block_checksum, probe_vdev,
    read_block, read_dnode, read_dnode_block, read_mos_directory_info, read_vdev_label,
    read_zap_entries, resolve_dnode_blkptr, vdev_label_offset, zap_lookup,
};

fn oracle_dir() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("MOSS_ZFS_ORACLE_DIR") {
        let pb = PathBuf::from(p);
        if pb.is_dir() {
            return Some(pb);
        }
    }
    let default = PathBuf::from("/tmp/curie-zfs-oracle-fixtures");
    if default.is_dir() {
        Some(default)
    } else {
        None
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(LUT[(b >> 4) as usize] as char);
        s.push(LUT[(b & 0x0f) as usize] as char);
    }
    s
}

/// Extract a simple `"key": <u64>` field from a JSON slice.
fn json_extract_u64_after(haystack: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\":");
    let pos = haystack.find(&needle)?;
    let rest = haystack[pos + needle.len()..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse::<u64>().ok()
}

fn json_extract_str_after<'a>(haystack: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\":");
    let pos = haystack.find(&needle)?;
    let rest = haystack[pos + needle.len()..].trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(&rest[..end])
}

struct ReadFileResult {
    bytes: Vec<u8>,
    comps: Vec<CompressionAlgo>,
    cksums: Vec<ChecksumAlgorithm>,
}

/// Read an entire ZFS plain file (object ID inside `dataset_os`) using its SA/znode size or
/// `expected_size`, returning the exact file bytes after ZIO checksum + decrypt + decompress.
fn read_dataset_file_bytes<D: BlockDevice>(
    dev: &D,
    dataset_os: &ObjsetPhys,
    obj_id: u64,
    expected_size: usize,
    ctx: &ZioReadContext<'_>,
) -> Result<ReadFileResult, ZfsError> {
    let dnode = read_dnode(dev, &dataset_os.meta_dnode, obj_id, ctx)?;
    let blksz = dnode.data_block_size();
    assert!(blksz > 0, "file dnode must have positive data block size");

    let mut out = Vec::with_capacity(expected_size);
    let mut comps = Vec::new();
    let mut cksums = Vec::new();
    let num_blocks = if expected_size == 0 {
        0
    } else {
        expected_size.div_ceil(blksz) as u64
    };
    for blkid in 0..num_blocks {
        let bp = resolve_dnode_blkptr(dev, &dnode, blkid, ctx)?;
        if let Some(c) = bp.compression() {
            comps.push(c);
        }
        if let Some(ck) = bp.checksum() {
            cksums.push(ck);
        }
        let blk = if bp.is_hole() {
            vec![0u8; blksz]
        } else {
            read_block(dev, &bp, ctx)?.data
        };
        let rem = expected_size - out.len();
        let take = rem.min(blk.len());
        out.extend_from_slice(&blk[..take]);
    }
    Ok(ReadFileResult {
        bytes: out,
        comps,
        cksums,
    })
}

/// Resolve a file object ID inside a ZPL dataset's root directory by filename.
fn lookup_root_dir_file<D: BlockDevice>(
    dev: &D,
    dataset_os: &ObjsetPhys,
    filename: &str,
    ctx: &ZioReadContext<'_>,
) -> Result<u64, ZfsError> {
    // Object 1 in a ZPL objset is the ZFS Master Node ZAP (`ROOT` -> root dir object ID).
    let master_dn = read_dnode(dev, &dataset_os.meta_dnode, 1, ctx)?;
    let root_dir_obj = zap_lookup(dev, &master_dn, "ROOT", ctx)?.as_u64()?;
    let root_dir_dn = read_dnode(dev, &dataset_os.meta_dnode, root_dir_obj, ctx)?;
    let raw_entry = zap_lookup(dev, &root_dir_dn, filename, ctx)?.as_u64()?;
    // ZPL directory ZAP values encode `(dirent_type << 60) | object_id`.
    Ok(raw_entry & ((1u64 << 48) - 1))
}

/// Open a child dataset's `dsl_dir` object ID under `parent_dsl_dir_obj` in the MOS.
fn lookup_child_dsl_dir<D: BlockDevice>(
    dev: &D,
    mos: &ObjsetPhys,
    parent_dsl_dir_obj: u64,
    child_name: &str,
    mos_ctx: &ZioReadContext<'_>,
) -> Result<u64, ZfsError> {
    let parent_dn = read_dnode(dev, &mos.meta_dnode, parent_dsl_dir_obj, mos_ctx)?;
    let parent_dd = DslDirPhys::parse(&parent_dn.bonus, parent_dn.endian)?;
    let child_map_dn = read_dnode(dev, &mos.meta_dnode, parent_dd.child_dir_zapobj, mos_ctx)?;
    zap_lookup(dev, &child_map_dn, child_name, mos_ctx)?.as_u64()
}

/// Open the active head `ObjsetPhys` for a `dsl_dir` object in the MOS.
fn open_dataset_objset<D: BlockDevice>(
    dev: &D,
    mos: &ObjsetPhys,
    dsl_dir_obj: u64,
    mos_ctx: &ZioReadContext<'_>,
    ds_ctx: &ZioReadContext<'_>,
) -> Result<(DslDatasetPhys, ObjsetPhys), ZfsError> {
    let dd_dn = read_dnode(dev, &mos.meta_dnode, dsl_dir_obj, mos_ctx)?;
    let dd = DslDirPhys::parse(&dd_dn.bonus, dd_dn.endian)?;
    let ds_dn = read_dnode(dev, &mos.meta_dnode, dd.head_dataset_obj, mos_ctx)?;
    let ds = DslDatasetPhys::parse(&ds_dn.bonus, ds_dn.endian)?;
    let os_res = read_block(dev, &ds.bp, ds_ctx)?;
    let os = ObjsetPhys::parse(&os_res.data, ds.bp.byte_order())?;
    Ok((ds, os))
}

#[test]
fn oracle_real_openzfs_pools_and_negative_fixtures() {
    let Some(dir) = oracle_dir() else {
        return;
    };

    let manifest_path = dir.join("manifest.json");
    let manifest = std::fs::read_to_string(&manifest_path)
        .expect("manifest.json must be readable in oracle fixture directory");

    for pool_name in ["plain", "compressed", "encraw", "encpass"] {
        let img_path = dir.join(format!("{pool_name}.img"));
        let dev = FileDevice::open(&img_path)
            .unwrap_or_else(|e| panic!("failed to open {}: {e}", img_path.display()));
        let probe = probe_vdev(&dev)
            .unwrap_or_else(|e| panic!("probe_vdev failed on {}: {e}", img_path.display()));

        assert_eq!(
            probe.valid_label_count(),
            4,
            "{pool_name}: all 4 labels must verify"
        );
        assert_eq!(probe.ashift, 12, "{pool_name}: expected ashift=12");

        let cfg = &probe.best_label().config;
        assert_eq!(cfg.name, pool_name);
        assert_eq!(cfg.version, 5000);
        assert_eq!(cfg.ashift(), Some(12));

        let pool_marker = format!("\"pool_name\": \"{pool_name}\"");
        let section_start = manifest
            .find(&pool_marker)
            .unwrap_or_else(|| panic!("pool {pool_name} missing from manifest.json"));
        let section = &manifest[section_start..];
        let expected_pool_guid = json_extract_u64_after(section, "pool_guid").unwrap();
        let expected_vdev_guid = json_extract_u64_after(section, "vdev_guid").unwrap();
        let expected_label_txg = json_extract_u64_after(section, "label_txg").unwrap();
        let expected_ub_count = json_extract_u64_after(section, "uberblock_count").unwrap();
        let active_idx = section.find("\"active_uberblock\"").unwrap();
        let active_sec = &section[active_idx..];
        let expected_slot = json_extract_u64_after(active_sec, "slot").unwrap();
        let expected_txg = json_extract_u64_after(active_sec, "txg").unwrap();
        let expected_guid_sum = json_extract_u64_after(active_sec, "guid_sum").unwrap();
        let expected_timestamp = json_extract_u64_after(active_sec, "timestamp").unwrap();
        let expected_rootbp_str = json_extract_str_after(active_sec, "rootbp").unwrap();

        assert_eq!(cfg.pool_guid, expected_pool_guid, "{pool_name}: pool_guid");
        assert_eq!(cfg.guid, expected_vdev_guid, "{pool_name}: vdev_guid");
        assert_eq!(cfg.txg, expected_label_txg, "{pool_name}: label_txg");
        assert_eq!(
            probe.scan_stats.valid_uberblocks,
            (expected_ub_count as usize) * 4,
            "{pool_name}: valid uberblocks across L0..L3"
        );

        let ub = &probe.active_uberblock;
        assert_eq!(ub.slot_index as u64, expected_slot, "{pool_name}: ub slot");
        assert_eq!(ub.uberblock.txg, expected_txg, "{pool_name}: ub_txg");
        assert_eq!(
            ub.uberblock.guid_sum, expected_guid_sum,
            "{pool_name}: ub_guid_sum"
        );
        assert_eq!(
            ub.uberblock.timestamp, expected_timestamp,
            "{pool_name}: ub_timestamp"
        );

        let bp = &ub.uberblock.rootbp;
        let cksum_hex = format!(
            "cksum={:016x}:{:016x}:{:016x}:{:016x}",
            bp.cksum.words[0], bp.cksum.words[1], bp.cksum.words[2], bp.cksum.words[3]
        );
        assert!(
            expected_rootbp_str.contains(&cksum_hex),
            "{pool_name}: rootbp cksum mismatch: ours={cksum_hex}, zdb={expected_rootbp_str}"
        );

        let psize = bp.psize() as usize;
        assert!(psize > 0 && psize <= 128 * 1024);
        let algo = bp
            .checksum()
            .expect("rootbp checksum algorithm must be known");
        for (dva_idx, dva) in bp.dva.iter().enumerate() {
            if !dva.is_valid() {
                continue;
            }
            let phys = dva
                .physical_offset()
                .expect("rootbp DVA physical offset must not overflow");
            let mut block = vec![0u8; psize];
            dev.read_at(phys, &mut block).unwrap_or_else(|e| {
                panic!("{pool_name}: failed reading rootbp DVA[{dva_idx}]: {e}")
            });
            let computed = compute_block_checksum(algo, bp.byte_order(), &block, None)
                .unwrap_or_else(|e| panic!("{pool_name}: checksum error: {e}"));
            assert_eq!(
                computed, bp.cksum,
                "{pool_name}: MOS objset_phys_t DVA[{dva_idx}] checksum mismatch against OpenZFS"
            );
        }
    }

    // Negative fixture 1: corrupt-label0.img
    {
        let dev = FileDevice::open(dir.join("corrupt-label0.img")).unwrap();
        assert!(matches!(
            read_vdev_label(&dev, 0),
            Err(ZfsError::ChecksumMismatch { .. })
        ));
        let probe = probe_vdev(&dev).unwrap();
        assert_eq!(probe.valid_label_count(), 3);
        assert_eq!(probe.best_label().config.name, "plain");
        assert_eq!(
            probe.active_uberblock.uberblock.txg,
            probe.best_label().config.txg
        );
    }

    // Negative fixture 2: corrupt-uberblock.img
    {
        let clean_probe = probe_vdev(&FileDevice::open(dir.join("plain.img")).unwrap()).unwrap();
        let corrupt_dev = FileDevice::open(dir.join("corrupt-uberblock.img")).unwrap();
        let corrupt_probe = probe_vdev(&corrupt_dev).unwrap();
        assert_eq!(corrupt_probe.valid_label_count(), 4);
        assert!(
            corrupt_probe.active_uberblock.uberblock.txg
                < clean_probe.active_uberblock.uberblock.txg
        );
        assert_eq!(
            corrupt_probe.scan_stats.corrupted_slots,
            clean_probe.scan_stats.corrupted_slots + 4
        );
    }

    // Negative fixture 3: corrupt-all-labels.img
    {
        let dev = FileDevice::open(dir.join("corrupt-all-labels.img")).unwrap();
        assert_eq!(probe_vdev(&dev), Err(ZfsError::NoValidLabel));
    }
}

/// ZFS-M2 Real OpenZFS 2.4.5 End-to-End Differential Oracle:
/// - `plain.img`: live multi-DVA failover on real MOS `rootbp` + sparse & multi-block file reads.
/// - `compressed.img`: real OpenZFS `lz4 + sha256` and `zstd + keyed blake3` decompression & SHA-256 verification.
/// - `encraw.img`: real OpenZFS `aes-256-gcm` (`keyformat=raw`) key unwrapping, `objset_phys_t` HMACs,
///   encrypted `DMU_OT_DNODE` decryption, encrypted `zstd + blake3` file decryption, and fail-closed rejection.
/// - `encpass.img`: real OpenZFS `aes-256-gcm` (`keyformat=passphrase`, PBKDF2-HMAC-SHA1) key unwrapping,
///   encrypted `lz4 + sha256` file decryption, and wrong-passphrase fail-closed rejection.
#[test]
fn oracle_m2_zio_compression_and_native_encryption_end_to_end() {
    let Some(dir) = oracle_dir() else {
        return;
    };

    // ------------------------------------------------------------------
    // 1. plain.img: ZIO multi-DVA failover on real MOS rootbp + file reads
    // ------------------------------------------------------------------
    {
        let mut img_bytes = std::fs::read(dir.join("plain.img")).unwrap();
        let clean_dev = SliceDevice::new(&img_bytes);
        let probe = probe_vdev(&clean_dev).unwrap();
        let rootbp = probe.active_uberblock.uberblock.rootbp;
        let mos_ctx = ZioReadContext::default();

        let clean_mos = read_block(&clean_dev, &rootbp, &mos_ctx).unwrap();
        assert_eq!(clean_mos.dva_used, Some(0));
        assert_eq!(clean_mos.failover_count, 0);

        // Corrupt DVA[0] of rootbp on disk -> ZIO pipeline must fail over to DVA[1] seamlessly!
        let dva0_phys = rootbp.dva[0].physical_offset().unwrap() as usize;
        img_bytes[dva0_phys + 16] ^= 0xff;
        let failover_dev = SliceDevice::new(&img_bytes);
        let recovered_mos = read_block(&failover_dev, &rootbp, &mos_ctx).unwrap();
        assert_eq!(recovered_mos.dva_used, Some(1));
        assert_eq!(recovered_mos.failover_count, 1);
        assert_eq!(recovered_mos.data, clean_mos.data);

        // Verify sparse.bin (1,048,587 bytes with hole BPs) & multi_block.bin (300,000 bytes)
        let mos = ObjsetPhys::parse(&clean_mos.data, rootbp.byte_order()).unwrap();
        let (root_ds_dir, _salt) = read_mos_directory_info(&failover_dev, &mos).unwrap();
        let (_ds, plain_os) =
            open_dataset_objset(&failover_dev, &mos, root_ds_dir, &mos_ctx, &mos_ctx).unwrap();

        let hello_obj =
            lookup_root_dir_file(&failover_dev, &plain_os, "hello.txt", &mos_ctx).unwrap();
        let hello =
            read_dataset_file_bytes(&failover_dev, &plain_os, hello_obj, 40, &mos_ctx).unwrap();
        assert_eq!(
            hex_lower(&sha256_digest(&hello.bytes)),
            "6fd1d572beb131cfb04848214d719cae58705b022720dfb8ad513d299c571913"
        );

        let multi_obj =
            lookup_root_dir_file(&failover_dev, &plain_os, "multi_block.bin", &mos_ctx).unwrap();
        let multi = read_dataset_file_bytes(&failover_dev, &plain_os, multi_obj, 300_000, &mos_ctx)
            .unwrap();
        assert_eq!(
            hex_lower(&sha256_digest(&multi.bytes)),
            "1bb182f649a789fda17412a4839e9d5dd50b4068089bc334655f78e6db797370"
        );

        let sparse_obj =
            lookup_root_dir_file(&failover_dev, &plain_os, "sparse.bin", &mos_ctx).unwrap();
        let sparse =
            read_dataset_file_bytes(&failover_dev, &plain_os, sparse_obj, 1_048_587, &mos_ctx)
                .unwrap();
        assert_eq!(
            hex_lower(&sha256_digest(&sparse.bytes)),
            "3129ba338129ac3f64a3992358e33a542b60b15e8169e10a634d86e388b6a8d6"
        );
    }

    // ------------------------------------------------------------------
    // 2. compressed.img: real OpenZFS lz4+sha256 AND zstd+keyed-blake3!
    // ------------------------------------------------------------------
    {
        let dev = FileDevice::open(dir.join("compressed.img")).unwrap();
        let probe = probe_vdev(&dev).unwrap();
        let rootbp = probe.active_uberblock.uberblock.rootbp;
        let base_ctx = ZioReadContext::default();
        let mos_bytes = read_block(&dev, &rootbp, &base_ctx).unwrap().data;
        let mos = ObjsetPhys::parse(&mos_bytes, rootbp.byte_order()).unwrap();
        let (root_ds_dir, salt) = read_mos_directory_info(&dev, &mos).unwrap();
        assert!(
            salt.is_some(),
            "compressed.img with blake3 dataset must store org.illumos:checksum_salt in MOS"
        );
        let ctx = ZioReadContext {
            checksum_salt: salt,
            crypt_key: None,
        };

        // Dataset `compressed/lz4`: lz4 + sha256
        let lz4_dd = lookup_child_dsl_dir(&dev, &mos, root_ds_dir, "lz4", &ctx).unwrap();
        let (_ds, lz4_os) = open_dataset_objset(&dev, &mos, lz4_dd, &ctx, &ctx).unwrap();
        let txt_obj = lookup_root_dir_file(&dev, &lz4_os, "text_lz4.txt", &ctx).unwrap();
        let txt = read_dataset_file_bytes(&dev, &lz4_os, txt_obj, 122_880, &ctx).unwrap();
        assert!(txt.comps.contains(&CompressionAlgo::Lz4));
        assert!(txt.cksums.contains(&ChecksumAlgorithm::Sha256));
        assert_eq!(
            hex_lower(&sha256_digest(&txt.bytes)),
            "e16e9cd6e1d522504d5c00c8231774477f90eb58d1bd29b11adb8185a31e434b"
        );

        // Dataset `compressed/zstd`: zstd + keyed blake3!
        let zstd_dd = lookup_child_dsl_dir(&dev, &mos, root_ds_dir, "zstd", &ctx).unwrap();
        let (_ds, zstd_os) = open_dataset_objset(&dev, &mos, zstd_dd, &ctx, &ctx).unwrap();
        // Verify metadata blocks in `compressed/zstd` are verified with keyed BLAKE3:
        let zstd_meta_bp0 = resolve_dnode_blkptr(&dev, &zstd_os.meta_dnode, 0, &ctx).unwrap();
        assert_eq!(zstd_meta_bp0.checksum(), Some(ChecksumAlgorithm::Blake3));
        // Wrong checksum salt must fail closed on keyed BLAKE3 block!
        let bad_salt_ctx = ZioReadContext {
            checksum_salt: Some([0x55u8; 32]),
            crypt_key: None,
        };
        assert!(matches!(
            read_block(&dev, &zstd_meta_bp0, &bad_salt_ctx),
            Err(ZfsError::ChecksumMismatch { .. })
        ));

        let ztxt_obj = lookup_root_dir_file(&dev, &zstd_os, "text_zstd.txt", &ctx).unwrap();
        let ztxt = read_dataset_file_bytes(&dev, &zstd_os, ztxt_obj, 122_880, &ctx).unwrap();
        assert!(ztxt.comps.contains(&CompressionAlgo::Zstd));
        assert_eq!(
            hex_lower(&sha256_digest(&ztxt.bytes)),
            "e16e9cd6e1d522504d5c00c8231774477f90eb58d1bd29b11adb8185a31e434b"
        );

        // Also verify incompressible.bin (ZSTD + embedded BP or normal block)
        let inc_obj = lookup_root_dir_file(&dev, &zstd_os, "incompressible.bin", &ctx).unwrap();
        let inc = read_dataset_file_bytes(&dev, &zstd_os, inc_obj, 32_768, &ctx).unwrap();
        assert_eq!(
            hex_lower(&sha256_digest(&inc.bytes)),
            "368ff891f6f3a4e2a34313d18b824b1f692e7c1b0615f07bc01663e50c930b24"
        );
    }

    // ------------------------------------------------------------------
    // 3. encraw.img: real OpenZFS aes-256-gcm (keyformat=raw, zstd+blake3)
    // ------------------------------------------------------------------
    {
        let dev = FileDevice::open(dir.join("encraw.img")).unwrap();
        let raw_key = std::fs::read(dir.join("encrypted-raw.key")).unwrap();
        assert_eq!(raw_key.len(), 32);

        let probe = probe_vdev(&dev).unwrap();
        let rootbp = probe.active_uberblock.uberblock.rootbp;
        let base_ctx = ZioReadContext::default();
        let mos_bytes = read_block(&dev, &rootbp, &base_ctx).unwrap().data;
        let mos = ObjsetPhys::parse(&mos_bytes, rootbp.byte_order()).unwrap();
        let (root_ds_dir, salt) = read_mos_directory_info(&dev, &mos).unwrap();
        let mos_ctx = ZioReadContext {
            checksum_salt: salt,
            crypt_key: None,
        };

        let on_disk_key = OnDiskCryptoKey::load_for_dsl_dir(&dev, &mos, root_ds_dir, &mos_ctx)
            .expect("encraw root dsl_dir must have com.datto:crypto_key_obj");

        // Fail-closed: wrong raw key must fail with MacVerificationFailed!
        let mut bad_key = raw_key.clone();
        bad_key[0] ^= 0x01;
        assert_eq!(
            on_disk_key.unwrap_with_raw(&bad_key).err(),
            Some(ZfsError::MacVerificationFailed)
        );

        // Unwrap with real raw key
        let crypt_key = on_disk_key
            .unwrap_with_raw(&raw_key)
            .expect("real encrypted-raw.key must unwrap encraw DSL_CRYPTO_KEY");
        let ds_ctx = ZioReadContext {
            checksum_salt: salt,
            crypt_key: Some(&crypt_key),
        };

        // Open root encrypted dataset (verifies os_portable_mac & os_local_mac!)
        let (_ds, enc_os) =
            open_dataset_objset(&dev, &mos, root_ds_dir, &mos_ctx, &ds_ctx).unwrap();

        // Reading encrypted dnode block WITHOUT crypt_key must fail closed with MissingEncryptionKey!
        let dnode_bp0 = resolve_dnode_blkptr(&dev, &enc_os.meta_dnode, 0, &mos_ctx).unwrap();
        assert_eq!(
            read_block(&dev, &dnode_bp0, &mos_ctx),
            Err(ZfsError::MissingEncryptionKey)
        );

        // Read & decrypt secret.txt (24 bytes) in `encraw` root dataset
        let secret_obj = lookup_root_dir_file(&dev, &enc_os, "secret.txt", &ds_ctx).unwrap();
        let secret = read_dataset_file_bytes(&dev, &enc_os, secret_obj, 24, &ds_ctx).unwrap();
        assert_eq!(
            hex_lower(&sha256_digest(&secret.bytes)),
            "0e1c6a823a526f5bcef6d246bbecd05cf967ecd795756dc4a76534278e85ab36"
        );

        // Read & decrypt child/child_secret.bin (65,536 bytes, child dataset's own DSL_CRYPTO_KEY wrapped by raw_key!)
        let child_dd = lookup_child_dsl_dir(&dev, &mos, root_ds_dir, "child", &mos_ctx).unwrap();
        let child_key = OnDiskCryptoKey::load_for_dsl_dir(&dev, &mos, child_dd, &mos_ctx)
            .unwrap()
            .unwrap_with_raw(&raw_key)
            .unwrap();
        let child_ctx = ZioReadContext {
            checksum_salt: salt,
            crypt_key: Some(&child_key),
        };
        let (_cds, child_os) =
            open_dataset_objset(&dev, &mos, child_dd, &mos_ctx, &child_ctx).unwrap();
        let csec_obj =
            lookup_root_dir_file(&dev, &child_os, "child_secret.bin", &child_ctx).unwrap();
        let csec = read_dataset_file_bytes(&dev, &child_os, csec_obj, 65_536, &child_ctx).unwrap();
        assert_eq!(
            hex_lower(&sha256_digest(&csec.bytes)),
            "f779dbe3aeaa609beb32212579f3aea441f244621d13c977cb8b52d7ec3016d9"
        );

        // Tamper MAC bit on encrypted data block BP -> must fail closed with MacVerificationFailed!
        let csec_dn = read_dnode(&dev, &child_os.meta_dnode, csec_obj, &child_ctx).unwrap();
        let mut tampered_bp = resolve_dnode_blkptr(&dev, &csec_dn, 0, &child_ctx).unwrap();
        tampered_bp.cksum.words[2] ^= 1;
        assert_eq!(
            read_block(&dev, &tampered_bp, &child_ctx),
            Err(ZfsError::MacVerificationFailed)
        );
    }

    // ------------------------------------------------------------------
    // 4. encpass.img: real OpenZFS aes-256-gcm (keyformat=passphrase, PBKDF2-HMAC-SHA1)
    // ------------------------------------------------------------------
    {
        let dev = FileDevice::open(dir.join("encpass.img")).unwrap();
        let pass_raw = std::fs::read_to_string(dir.join("encrypted-passphrase.txt")).unwrap();
        let passphrase = pass_raw.trim_end_matches(['\r', '\n']);

        let probe = probe_vdev(&dev).unwrap();
        let rootbp = probe.active_uberblock.uberblock.rootbp;
        let mos_ctx = ZioReadContext::default();
        let mos_bytes = read_block(&dev, &rootbp, &mos_ctx).unwrap().data;
        let mos = ObjsetPhys::parse(&mos_bytes, rootbp.byte_order()).unwrap();
        let (root_ds_dir, salt) = read_mos_directory_info(&dev, &mos).unwrap();
        let mos_ctx = ZioReadContext {
            checksum_salt: salt,
            crypt_key: None,
        };

        let on_disk_key = OnDiskCryptoKey::load_for_dsl_dir(&dev, &mos, root_ds_dir, &mos_ctx)
            .expect("encpass root dsl_dir must have com.datto:crypto_key_obj");
        assert!(on_disk_key.pbkdf2_salt.is_some());
        assert!(on_disk_key.pbkdf2_iters.unwrap_or(0) >= 100_000);

        // Fail-closed: wrong passphrase must fail with MacVerificationFailed!
        assert_eq!(
            on_disk_key
                .unwrap_with_passphrase(b"wrong-passphrase")
                .err(),
            Some(ZfsError::MacVerificationFailed)
        );

        // Unwrap with real passphrase via PBKDF2-HMAC-SHA1
        let crypt_key = on_disk_key
            .unwrap_with_passphrase(passphrase.as_bytes())
            .expect("real passphrase must unwrap encpass DSL_CRYPTO_KEY");
        let ds_ctx = ZioReadContext {
            checksum_salt: salt,
            crypt_key: Some(&crypt_key),
        };

        let (_ds, enc_os) =
            open_dataset_objset(&dev, &mos, root_ds_dir, &mos_ctx, &ds_ctx).unwrap();
        let secret_obj = lookup_root_dir_file(&dev, &enc_os, "secret.txt", &ds_ctx).unwrap();
        let secret = read_dataset_file_bytes(&dev, &enc_os, secret_obj, 31, &ds_ctx).unwrap();
        assert_eq!(
            hex_lower(&sha256_digest(&secret.bytes)),
            "d37e9b2452263dbed7dfce540e7d4838457698164788960e2786a182f8d28e56"
        );

        let child_dd = lookup_child_dsl_dir(&dev, &mos, root_ds_dir, "child", &mos_ctx).unwrap();
        let child_on_disk =
            OnDiskCryptoKey::load_for_dsl_dir(&dev, &mos, child_dd, &mos_ctx).unwrap();
        // Child dataset inherits pbkdf2salt/pbkdf2iters from its encryption root (`encpass`)!
        let wkey = moss_zfs::WrappingKey::from_passphrase(
            passphrase.as_bytes(),
            on_disk_key.pbkdf2_salt.unwrap(),
            on_disk_key.pbkdf2_iters.unwrap(),
        )
        .unwrap();
        let child_key = moss_zfs::ZioCryptKey::unwrap(&wkey, &child_on_disk.wrapped).unwrap();
        let child_ctx = ZioReadContext {
            checksum_salt: salt,
            crypt_key: Some(&child_key),
        };
        let (_cds, child_os) =
            open_dataset_objset(&dev, &mos, child_dd, &mos_ctx, &child_ctx).unwrap();
        let csec_obj =
            lookup_root_dir_file(&dev, &child_os, "child_secret.bin", &child_ctx).unwrap();
        let csec = read_dataset_file_bytes(&dev, &child_os, csec_obj, 65_536, &child_ctx).unwrap();
        assert_eq!(
            hex_lower(&sha256_digest(&csec.bytes)),
            "f779dbe3aeaa609beb32212579f3aea441f244621d13c977cb8b52d7ec3016d9"
        );
    }

    let _ = (
        read_dnode_block::<FileDevice>,
        read_zap_entries::<FileDevice>,
    );
}

#[test]
fn big_endian_synthetic_vdev_cross_endian_probe() {
    let dev_size = 2 * 1024 * 1024usize;
    let mut img = vec![0u8; dev_size];

    let mut vdev_tree = NvList::new();
    vdev_tree.insert("type", NvValue::String("disk".into()));
    vdev_tree.insert("id", NvValue::Uint64(0));
    vdev_tree.insert("guid", NvValue::Uint64(0xfeed_face_cafe_babe));
    vdev_tree.insert("ashift", NvValue::Uint64(10));

    let mut cfg = NvList::new();
    cfg.insert("version", NvValue::Uint64(5000));
    cfg.insert("name", NvValue::String("be_pool".into()));
    cfg.insert("state", NvValue::Uint64(0));
    cfg.insert("txg", NvValue::Uint64(7));
    cfg.insert("pool_guid", NvValue::Uint64(0x0123_4567_89ab_cdef));
    cfg.insert("top_guid", NvValue::Uint64(0xfeed_face_cafe_babe));
    cfg.insert("guid", NvValue::Uint64(0xfeed_face_cafe_babe));
    cfg.insert("vdev_tree", NvValue::NvList(vdev_tree));

    let mut rootbp = Blkptr::zero();
    rootbp.prop = Blkptr::pack_prop(
        4096,
        4096,
        CompressionAlgo::Lz4,
        ChecksumAlgorithm::Sha256,
        11,
        0,
        false,
        false,
        Endianness::Big,
    );
    rootbp.birth_word = [0, 7];

    let ub = Uberblock {
        magic: moss_zfs::UBERBLOCK_MAGIC,
        version: moss_zfs::SPA_VERSION_FEATURES,
        txg: 7,
        guid_sum: 0xfeed_face_cafe_babe,
        timestamp: 1_797_372_000,
        rootbp,
        software_version: moss_zfs::SPA_VERSION_FEATURES,
        mmp_magic: 0,
        mmp_delay: 0,
        mmp_config: 0,
        checkpoint_txg: 0,
        raidz_reflow_info: 0,
    };

    for l in 0..4 {
        let phys_off =
            vdev_label_offset(dev_size as u64, l, moss_zfs::label::VDEV_PHYS_OFFSET as u64)
                .unwrap();
        let phys = moss_zfs::label::format_vdev_phys(&cfg, phys_off, Endianness::Big).unwrap();
        img[phys_off as usize..phys_off as usize + phys.len()].copy_from_slice(&phys);

        let slot_off = vdev_label_offset(
            dev_size as u64,
            l,
            (moss_zfs::label::VDEV_UBERBLOCK_RING_OFFSET + 7 * 1024) as u64,
        )
        .unwrap();
        let mut slot = vec![0u8; 1024];
        ub.write_slot(&mut slot, slot_off, Endianness::Big).unwrap();
        img[slot_off as usize..slot_off as usize + 1024].copy_from_slice(&slot);
    }

    let probe = probe_vdev(&SliceDevice::new(&img)).unwrap();
    assert_eq!(probe.valid_label_count(), 4);
    assert_eq!(probe.best_label().endian, Endianness::Big);
    assert_eq!(probe.best_label().config.name, "be_pool");
    assert_eq!(probe.ashift, 10);
    assert_eq!(probe.scan_stats.slots_per_label, 128);
    assert_eq!(probe.active_uberblock.endian, Endianness::Big);
    assert_eq!(probe.active_uberblock.uberblock.txg, 7);
    assert_eq!(
        probe.active_uberblock.uberblock.rootbp.byte_order(),
        Endianness::Big
    );
}

fn oracle_v2_dir() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("MOSS_ZFS_ORACLE_V2_DIR") {
        let pb = PathBuf::from(p);
        if pb.is_dir() {
            return Some(pb);
        }
    }
    let default = PathBuf::from("/tmp/curie-zfs-oracle-fixtures-v2");
    if default.is_dir() {
        Some(default)
    } else {
        None
    }
}

#[test]
fn oracle_m3a_full_pool_datasets_snapshots_and_zpl_posix() {
    use moss_zfs::{DatasetKey, ZfsPool, ZplFilesystem, ZplNodeType};

    let Some(dir) = oracle_v2_dir() else {
        return;
    };

    // ------------------------------------------------------------------
    // 1. plain.img (v2): 3-level nested datasets, diverged snapshots,
    //    CoW clone, cross-dir hardlinks (nlink=3), modes, short + 320B spill
    //    SA xattrs (file & dir), 80-entry fatZAP dir, symlinks, multi-hole sparse!
    // ------------------------------------------------------------------
    {
        let pool = ZfsPool::open(FileDevice::open(dir.join("plain.img")).unwrap()).unwrap();
        assert_eq!(pool.name(), "plain");
        assert_eq!(pool.ashift(), 12);

        let ds_names: Vec<String> = pool
            .list_datasets()
            .unwrap()
            .into_iter()
            .map(|d| d.name)
            .collect();
        assert_eq!(
            ds_names,
            vec!["plain", "plain/clone1", "plain/nested", "plain/nested/deep"]
        );

        let nested_snaps = pool.list_snapshots("plain/nested").unwrap();
        let snap_names: Vec<&str> = nested_snaps.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(snap_names, vec!["snap1", "snap2"]);

        // Verify CoW clone origin_snap_obj matches plain/nested@snap1!
        let clone_info = pool
            .list_datasets()
            .unwrap()
            .into_iter()
            .find(|d| d.name == "plain/clone1")
            .unwrap();
        let snap1_info = nested_snaps.iter().find(|s| s.name == "snap1").unwrap();
        assert_eq!(clone_info.origin_snap_obj, snap1_info.dataset_obj);

        // Mount root `plain` ZPL filesystem
        let root_ds = pool.open_dataset("plain", DatasetKey::None).unwrap();
        let fs = ZplFilesystem::open(pool.device(), &root_ds).unwrap();

        // Cross-directory hardlinks: hardlink_a.txt, hardlink_b.txt, dir/hardlink_c.txt
        let ino_a = fs.resolve_path("/hardlink_a.txt", true).unwrap();
        let ino_b = fs.resolve_path("/hardlink_b.txt", true).unwrap();
        let ino_c = fs.resolve_path("/dir/hardlink_c.txt", true).unwrap();
        assert_eq!(ino_a, ino_b);
        assert_eq!(ino_a, ino_c);
        let st_a = fs.stat(ino_a).unwrap();
        assert_eq!(st_a.node_type, ZplNodeType::RegularFile);
        assert_eq!(st_a.nlink, 3);
        assert_eq!(st_a.mode & 0o7777, 0o644);
        assert_eq!(st_a.size, 33);
        assert_eq!(
            hex_lower(&sha256_digest(&fs.read_file_all(ino_a).unwrap())),
            "bfe4459b8b0645832cad692aa83461c97d04bbb3836a6b9c3ada200733b5b40c"
        );

        // Explicit POSIX modes
        let exec_st = fs
            .stat(fs.resolve_path("/executable.sh", true).unwrap())
            .unwrap();
        assert_eq!(exec_st.mode & 0o7777, 0o755);
        assert_eq!(
            hex_lower(&sha256_digest(&fs.read_file_all(exec_st.ino).unwrap())),
            "b4d644d4279594903f1a9911956432d9473041f2984fc6014c14d7402c7d126c"
        );
        let ro_st = fs
            .stat(fs.resolve_path("/readonly.txt", true).unwrap())
            .unwrap();
        assert_eq!(ro_st.mode & 0o7777, 0o444);
        assert_eq!(
            hex_lower(&sha256_digest(&fs.read_file_all(ro_st.ino).unwrap())),
            "ae9b5fb5b6f0693d8eaf250aa9a0688b10032e1c8af70d5bc32027abf9f3a9cf"
        );

        // Short + 320-byte spill SA xattrs on hello.txt AND directory SA xattr on dir/
        let hello_ino = fs.resolve_path("/hello.txt", true).unwrap();
        assert_eq!(
            fs.get_xattr(hello_ino, "user.curie_oracle").unwrap(),
            Some(b"openzfs-sa-xattr".to_vec())
        );
        assert_eq!(
            fs.get_xattr(hello_ino, "user.curie_long").unwrap(),
            Some(vec![b'X'; 320])
        );
        let dir_ino = fs.resolve_path("/dir", true).unwrap();
        assert_eq!(
            fs.get_xattr(dir_ino, "user.dir_tag").unwrap(),
            Some(b"zpl-dir-sa-xattr".to_vec())
        );

        // Symlinks: readlink + symlink-following resolve_path
        let link_hello_ino = fs.resolve_path("/link_hello", false).unwrap();
        assert_eq!(
            fs.stat(link_hello_ino).unwrap().node_type,
            ZplNodeType::Symlink
        );
        assert_eq!(fs.readlink(link_hello_ino).unwrap(), "hello.txt");
        assert_eq!(fs.resolve_path("/link_hello", true).unwrap(), hello_ino);
        let link_abs_ino = fs.resolve_path("/link_abs", false).unwrap();
        assert_eq!(fs.readlink(link_abs_ino).unwrap(), "/nix/store");

        // 80-entry Fat-ZAP directory
        let fz_ino = fs.resolve_path("/fat_zap_dir", true).unwrap();
        let fz_entries = fs.readdir(fz_ino).unwrap();
        assert_eq!(fz_entries.len(), 80);
        let e0_ino = fs
            .resolve_path(
                "/fat_zap_dir/entry_000_long_filename_to_promote_microzap_to_fatzap.txt",
                true,
            )
            .unwrap();
        assert_eq!(
            hex_lower(&sha256_digest(&fs.read_file_all(e0_ino).unwrap())),
            "cf4c99550fb3b1e86f57c5815546eea9ebc9612331c9bf5ec707b3f76fb1f284"
        );
        let e79_ino = fs
            .resolve_path(
                "/fat_zap_dir/entry_079_long_filename_to_promote_microzap_to_fatzap.txt",
                true,
            )
            .unwrap();
        assert_eq!(
            hex_lower(&sha256_digest(&fs.read_file_all(e79_ino).unwrap())),
            "2046a8322ad9d244259a2e5af82458fe7311ddd4f51158e31f40897146f6101d"
        );

        // Multi-hole indirect sparse file (`sparse_multi.bin`: 1,310,737 bytes)
        let sm_ino = fs.resolve_path("/sparse_multi.bin", true).unwrap();
        let sm_bytes = fs.read_file_all(sm_ino).unwrap();
        assert_eq!(sm_bytes.len(), 1_310_737);
        assert_eq!(
            hex_lower(&sha256_digest(&sm_bytes)),
            "d68423ce52426e56a19466eac9557ba4f2fec8f259b344340c8073676e236f5e"
        );
        // Arbitrary-offset read spanning a hole boundary
        let mut slice_buf = [0u8; 64];
        let n = fs.read_file(sm_ino, 131_056, &mut slice_buf).unwrap();
        assert_eq!(n, 64);
        assert_eq!(&slice_buf[..], &sm_bytes[131_056..131_120]);

        // Diverged snapshots: plain/nested@snap1 vs @snap2 vs live HEAD
        let snap1_ds = pool
            .open_dataset("plain/nested@snap1", DatasetKey::None)
            .unwrap();
        assert!(snap1_ds.is_snapshot());
        let snap1_fs = ZplFilesystem::open(pool.device(), &snap1_ds).unwrap();
        let eph_ino = snap1_fs
            .resolve_path("/ephemeral_in_snap1.txt", true)
            .unwrap();
        assert_eq!(
            hex_lower(&sha256_digest(&snap1_fs.read_file_all(eph_ino).unwrap())),
            "41d0215569b928ff5374f5f4ac5c9247df31469bcf7e19b933b1648ed986348b"
        );
        let base_s1 = snap1_fs.resolve_path("/base.txt", true).unwrap();
        assert_eq!(
            hex_lower(&sha256_digest(&snap1_fs.read_file_all(base_s1).unwrap())),
            "82d37c25827f0c2281f5df4b1f7b3c99e68f56cff3585a30092e897ae97076cb"
        );

        let snap2_ds = pool
            .open_dataset("plain/nested@snap2", DatasetKey::None)
            .unwrap();
        let snap2_fs = ZplFilesystem::open(pool.device(), &snap2_ds).unwrap();
        assert_eq!(
            snap2_fs.resolve_path("/ephemeral_in_snap1.txt", true),
            Err(ZfsError::PathNotFound)
        );
        let base_s2 = snap2_fs.resolve_path("/base.txt", true).unwrap();
        assert_eq!(
            hex_lower(&sha256_digest(&snap2_fs.read_file_all(base_s2).unwrap())),
            "455679e140a938063a9936df541678b9e215f855c54932e6c5929ed250454475"
        );

        // 3rd-level nested dataset `plain/nested/deep`
        let deep_ds = pool
            .open_dataset("plain/nested/deep", DatasetKey::None)
            .unwrap();
        let deep_fs = ZplFilesystem::open(pool.device(), &deep_ds).unwrap();
        let deep_file = deep_fs.resolve_path("/deep_file.txt", true).unwrap();
        assert_eq!(
            hex_lower(&sha256_digest(&deep_fs.read_file_all(deep_file).unwrap())),
            "15674433f60f9ec6f31f5482185388cd557b09dff9d386899faa2d7a27b8d652"
        );
        let lpb = deep_fs.resolve_path("/link_parent_base", false).unwrap();
        assert_eq!(deep_fs.readlink(lpb).unwrap(), "../base.txt");

        // CoW clone `plain/clone1`
        let clone_ds = pool.open_dataset("plain/clone1", DatasetKey::None).unwrap();
        let clone_fs = ZplFilesystem::open(pool.device(), &clone_ds).unwrap();
        let delta_ino = clone_fs.resolve_path("/clone_delta.txt", true).unwrap();
        assert_eq!(
            hex_lower(&sha256_digest(&clone_fs.read_file_all(delta_ino).unwrap())),
            "d97010455e2b1bdb55480d63ea5ca56551ae85c401f8be274833ef00a0d87d26"
        );
    }

    // ------------------------------------------------------------------
    // 2. compressed.img (v2): ZSTD snapshot `compressed/zstd@s1` + clone
    // ------------------------------------------------------------------
    {
        let pool = ZfsPool::open(FileDevice::open(dir.join("compressed.img")).unwrap()).unwrap();
        let s1_ds = pool
            .open_dataset("compressed/zstd@s1", DatasetKey::None)
            .unwrap();
        let s1_fs = ZplFilesystem::open(pool.device(), &s1_ds).unwrap();
        let ztxt = s1_fs.resolve_path("/text_zstd.txt", true).unwrap();
        assert_eq!(
            hex_lower(&sha256_digest(&s1_fs.read_file_all(ztxt).unwrap())),
            "e16e9cd6e1d522504d5c00c8231774477f90eb58d1bd29b11adb8185a31e434b"
        );

        let clone_ds = pool
            .open_dataset("compressed/zstd_clone", DatasetKey::None)
            .unwrap();
        let clone_fs = ZplFilesystem::open(pool.device(), &clone_ds).unwrap();
        let extra = clone_fs.resolve_path("/extra.txt", true).unwrap();
        assert_eq!(
            hex_lower(&sha256_digest(&clone_fs.read_file_all(extra).unwrap())),
            "4df215e449b8a897e026914500fc60385a0bad845c1835fd8fae9c9e696fd1c5"
        );
    }

    // ------------------------------------------------------------------
    // 3. encraw.img (v2): encrypted hardlink, symlink, SA xattr, & snapshot!
    // ------------------------------------------------------------------
    {
        let raw_key = std::fs::read(dir.join("encrypted-raw.key")).unwrap();
        let pool = ZfsPool::open(FileDevice::open(dir.join("encraw.img")).unwrap()).unwrap();

        let root_ds = pool
            .open_dataset("encraw", DatasetKey::Raw(&raw_key))
            .unwrap();
        let fs = ZplFilesystem::open(pool.device(), &root_ds).unwrap();
        let sec = fs.resolve_path("/secret.txt", true).unwrap();
        let sec_hl = fs.resolve_path("/secret_hardlink.txt", true).unwrap();
        assert_eq!(sec, sec_hl);
        assert_eq!(fs.stat(sec).unwrap().nlink, 2);
        assert_eq!(
            fs.get_xattr(sec, "user.enc_xattr").unwrap(),
            Some(b"encrypted-sa-raw".to_vec())
        );
        let sec_link = fs.resolve_path("/secret_link", false).unwrap();
        assert_eq!(fs.readlink(sec_link).unwrap(), "secret.txt");
        assert_eq!(fs.resolve_path("/secret_link", true).unwrap(), sec);

        // Encrypted snapshot `encraw/child@enc1`
        let snap_ds = pool
            .open_dataset("encraw/child@enc1", DatasetKey::Raw(&raw_key))
            .unwrap();
        let snap_fs = ZplFilesystem::open(pool.device(), &snap_ds).unwrap();
        let csec = snap_fs.resolve_path("/child_secret.bin", true).unwrap();
        assert_eq!(
            hex_lower(&sha256_digest(&snap_fs.read_file_all(csec).unwrap())),
            "f779dbe3aeaa609beb32212579f3aea441f244621d13c977cb8b52d7ec3016d9"
        );
    }

    // ------------------------------------------------------------------
    // 4. encpass.img (v2): passphrase encryption-root inheritance + encrypted snapshot!
    // ------------------------------------------------------------------
    {
        let pass_raw = std::fs::read_to_string(dir.join("encrypted-passphrase.txt")).unwrap();
        let pass = pass_raw.trim_end_matches(['\r', '\n']).as_bytes();
        let pool = ZfsPool::open(FileDevice::open(dir.join("encpass.img")).unwrap()).unwrap();

        let root_ds = pool
            .open_dataset("encpass", DatasetKey::Passphrase(pass))
            .unwrap();
        let fs = ZplFilesystem::open(pool.device(), &root_ds).unwrap();
        let sec = fs.resolve_path("/secret.txt", true).unwrap();
        assert_eq!(fs.stat(sec).unwrap().nlink, 2);
        assert_eq!(
            fs.get_xattr(sec, "user.enc_xattr").unwrap(),
            Some(b"encrypted-sa-passphrase".to_vec())
        );

        // Encrypted child snapshot automatically inherits PBKDF2 params from `encpass`!
        let snap_ds = pool
            .open_dataset("encpass/child@enc1", DatasetKey::Passphrase(pass))
            .unwrap();
        let snap_fs = ZplFilesystem::open(pool.device(), &snap_ds).unwrap();
        let csec = snap_fs.resolve_path("/child_secret.bin", true).unwrap();
        assert_eq!(
            hex_lower(&sha256_digest(&snap_fs.read_file_all(csec).unwrap())),
            "f779dbe3aeaa609beb32212579f3aea441f244621d13c977cb8b52d7ec3016d9"
        );

        // A wrapping key derived once (inheriting PBKDF2 params) reopens the child.
        let wkey = pool
            .wrapping_key_for("encpass/child", DatasetKey::Passphrase(pass))
            .unwrap()
            .expect("encrypted dataset yields a wrapping key");
        let child = pool
            .open_dataset("encpass/child", DatasetKey::Wrapping(&wkey))
            .unwrap();
        assert!(child.crypt_key.is_some());
        // A wrong passphrase fails at the DSL crypto key unwrap, before any object set is read.
        assert!(matches!(
            pool.wrapping_key_for(
                "encpass/child",
                DatasetKey::Passphrase(b"not-the-passphrase"),
            ),
            Err(moss_zfs::ZfsError::MacVerificationFailed)
        ));
        assert!(matches!(
            pool.wrapping_key_for("encpass/child", DatasetKey::None),
            Ok(None)
        ));
    }
}

#[test]
fn oracle_m4a_cow_txg_writer_and_zil_roundtrip() {
    use moss_zfs::{DatasetKey, ZfsPool, ZplFilesystem};

    let Some(dir) = oracle_dir() else {
        return;
    };
    let src_path = dir.join("plain.img");
    let raw = std::fs::read(&src_path).expect("read plain.img");
    let orig_pool = ZfsPool::open(moss_zfs::SliceDevice::new(&raw)).unwrap();
    let orig_txg = orig_pool.probe().active_uberblock.uberblock.txg;
    let orig_guid = orig_pool.pool_guid();
    drop(orig_pool);

    // 1. Open mutable copy of real OpenZFS 2.4.5 `plain.img` and run 2 CoW TXGs:
    //    TXG N+1: create_file, write_file (append/extend), create_dir, nested create_file, ephemeral file
    //    TXG N+2: rename across dirs + unlink ephemeral file
    let dev = moss_zfs::VecDevice::new(raw);
    let mut writer = moss_zfs::ZfsDatasetWriter::open(dev, "plain").unwrap();
    let root = writer.root_ino();

    let created_ino = writer
        .create_file(
            root,
            "moss_m4a.txt",
            0o644,
            0,
            0,
            b"Hello from Moss-ZFS M4a CoW TXG writer!\n",
        )
        .unwrap();
    writer
        .write_file(created_ino, 40, b"Appended atomically in TXG N+1.\n")
        .unwrap();
    let subdir_ino = writer.create_dir(root, "moss_dir", 0o755, 0, 0).unwrap();
    let nested_payload = vec![0x5au8; 8192];
    let _nested_ino = writer
        .create_file(subdir_ino, "nested.bin", 0o600, 0, 0, &nested_payload)
        .unwrap();
    let _ephem_ino = writer
        .create_file(root, "ephemeral.tmp", 0o644, 0, 0, b"temporary data")
        .unwrap();

    let s1 = writer.commit_txg().unwrap();
    assert_eq!(s1.committed_txg, orig_txg + 1);

    writer
        .rename(root, "moss_m4a.txt", subdir_ino, "renamed_m4a.txt")
        .unwrap();
    writer.unlink(root, "ephemeral.tmp").unwrap();

    let s2 = writer.commit_txg().unwrap();
    assert_eq!(s2.committed_txg, orig_txg + 2);

    let modified_bytes = writer.into_device().into_inner();

    // 2. Re-open with moss-zfs read path at latest TXG (N+2) and verify all mutations!
    let pool_new = ZfsPool::open(moss_zfs::SliceDevice::new(&modified_bytes)).unwrap();
    assert_eq!(
        pool_new.probe().active_uberblock.uberblock.txg,
        orig_txg + 2
    );
    let ds_new = pool_new.open_dataset("plain", DatasetKey::None).unwrap();
    let fs_new = ZplFilesystem::open(pool_new.device(), &ds_new).unwrap();

    // Old name and unlinked ephemeral file must be gone
    assert_eq!(
        fs_new.resolve_path("/moss_m4a.txt", true).err(),
        Some(ZfsError::PathNotFound)
    );
    assert_eq!(
        fs_new.resolve_path("/ephemeral.tmp", true).err(),
        Some(ZfsError::PathNotFound)
    );

    // Renamed file in new subdir must have exact concatenated contents
    let ren_ino = fs_new
        .resolve_path("/moss_dir/renamed_m4a.txt", true)
        .unwrap();
    assert_eq!(ren_ino, created_ino);
    assert_eq!(
        fs_new.read_file_all(ren_ino).unwrap(),
        b"Hello from Moss-ZFS M4a CoW TXG writer!\nAppended atomically in TXG N+1.\n"
    );

    // Nested 8 KiB file must match byte-for-byte
    let n_ino = fs_new.resolve_path("/moss_dir/nested.bin", true).unwrap();
    assert_eq!(fs_new.read_file_all(n_ino).unwrap(), nested_payload);

    // Existing OpenZFS files must remain completely intact
    let hello_ino = fs_new.resolve_path("/hello.txt", true).unwrap();
    let hello_bytes = fs_new.read_file_all(hello_ino).unwrap();
    assert!(!hello_bytes.is_empty());

    // 3. CoW crash-consistency proof: opening at `orig_txg` MUST still see the untouched pre-write tree!
    let pool_old =
        ZfsPool::open_at_txg(moss_zfs::SliceDevice::new(&modified_bytes), orig_txg).unwrap();
    assert_eq!(pool_old.probe().active_uberblock.uberblock.txg, orig_txg);
    let ds_old = pool_old.open_dataset("plain", DatasetKey::None).unwrap();
    let fs_old = ZplFilesystem::open(pool_old.device(), &ds_old).unwrap();
    assert_eq!(
        fs_old.resolve_path("/moss_dir", true).err(),
        Some(ZfsError::PathNotFound)
    );

    // 4. Reload MetaslabAllocator on the committed image (verifies space map + log_spacemap parity!)
    let alloc_reloaded =
        moss_zfs::MetaslabAllocator::load(pool_new.device(), pool_new.probe(), pool_new.mos())
            .unwrap();
    assert_eq!(
        alloc_reloaded.total_allocated_bytes(),
        s2.total_allocated_bytes
    );

    // 5. ZIL block format & verify roundtrip (ZIO_CHECKSUM_ZILOG2 + ZilRecord encode/decode)
    let zil_recs = vec![
        moss_zfs::ZilRecord {
            txg: orig_txg + 3,
            seq: 1,
            intent: moss_zfs::ZilIntent::CreateFile {
                parent_ino: root,
                ino: created_ino,
                mode: 0o100644,
                uid: 0,
                gid: 0,
                name: String::from("zil_sync.txt"),
            },
        },
        moss_zfs::ZilRecord {
            txg: orig_txg + 3,
            seq: 2,
            intent: moss_zfs::ZilIntent::Write {
                ino: created_ino,
                offset: 0,
                data: b"synchronous ZIL payload".to_vec(),
            },
        },
    ];
    let zil_verifier = moss_zfs::ZioCksum::new([orig_guid, 1, 0, 0]);
    let zil_blk = moss_zfs::format_zil_block(
        &zil_recs,
        moss_zfs::Blkptr::zero(),
        4096,
        zil_verifier,
        moss_zfs::Endianness::Little,
    )
    .unwrap();
    let (next_bp, decoded_recs) =
        moss_zfs::parse_and_verify_zil_block(&zil_blk, zil_verifier, moss_zfs::Endianness::Little)
            .unwrap();
    assert!(next_bp.is_hole());
    assert_eq!(decoded_recs, zil_recs);

    // Optional live export for external `curie-zfs-oracle verify` when MOSS_ZFS_M4A_OUT is set.
    if let Ok(out_path) = std::env::var("MOSS_ZFS_M4A_OUT") {
        std::fs::write(&out_path, &modified_bytes).expect("write MOSS_ZFS_M4A_OUT");
    }
}

#[test]
fn oracle_m5_snapshots_clones_zil_replay_and_self_healing_scrub() {
    use moss_zfs::{
        BlockDeviceMut, DatasetKey, MetaslabAllocator, SliceDevice, VecDevice, ZfsDatasetWriter,
        ZfsPool, ZilIntent, ZplFilesystem, scrub_pool,
    };

    let Some(dir) = oracle_dir() else {
        return;
    };
    let raw = std::fs::read(dir.join("plain.img")).expect("read plain.img");
    let mut writer = ZfsDatasetWriter::open(VecDevice::new(raw), "plain").unwrap();
    let root = writer.root_ino();

    // 1. TXG N+1: create base file before taking snapshot.
    let base_ino = writer
        .create_file(root, "snap_base.txt", 0o644, 0, 0, b"v1-immutable")
        .unwrap();
    writer.commit_txg().unwrap();

    // 2. TXG N+2: atomically create CoW snapshot `plain@snap_m5`.
    let snap_sum = writer.create_snapshot("snap_m5").unwrap();
    assert_ne!(snap_sum.snap_obj, 0);

    // 3. TXG N+3: CoW-overwrite `snap_base.txt` and add `head_only.txt` on `plain`.
    writer
        .write_file(base_ino, 0, b"v2-diverged-live-dataset")
        .unwrap();
    writer
        .create_file(root, "head_only.txt", 0o644, 0, 0, b"only-in-head")
        .unwrap();
    writer.commit_txg().unwrap();

    // 4. TXG N+4: atomically create CoW clone `plain/clone_m5` from `plain@snap_m5`.
    let clone_sum = writer.create_clone("snap_m5", "clone_m5").unwrap();
    assert_eq!(clone_sum.origin_snap_obj, snap_sum.snap_obj);

    // 5. TXG N+5: write an independent file inside `plain/clone_m5`.
    let mut dev = writer.into_device();
    {
        let mut clone_writer = ZfsDatasetWriter::open(dev, "plain/clone_m5").unwrap();
        let croot = clone_writer.root_ino();
        clone_writer
            .create_file(croot, "clone_extra.txt", 0o644, 0, 0, b"from-cow-clone")
            .unwrap();
        clone_writer.commit_txg().unwrap();
        dev = clone_writer.into_device();
    }

    // Verify independent divergence across live `plain`, read-only `plain@snap_m5`, and `plain/clone_m5`!
    {
        let pool = ZfsPool::open(SliceDevice::new(dev.as_slice())).unwrap();
        let snaps = pool.list_snapshots("plain").unwrap();
        let snap_info = snaps
            .iter()
            .find(|s| s.name == "snap_m5")
            .expect("plain@snap_m5 present");
        assert_eq!(snap_info.dataset_obj, snap_sum.snap_obj);

        let dsets = pool.list_datasets().unwrap();
        let clone_ds = dsets
            .iter()
            .find(|d| d.name == "plain/clone_m5")
            .expect("plain/clone_m5 present");
        assert_eq!(clone_ds.origin_snap_obj, snap_sum.snap_obj);

        let ds_head = pool.open_dataset("plain", DatasetKey::None).unwrap();
        let ds_snap = pool
            .open_dataset("plain@snap_m5", DatasetKey::None)
            .unwrap();
        let ds_clone = pool
            .open_dataset("plain/clone_m5", DatasetKey::None)
            .unwrap();
        let fs_head = ZplFilesystem::open(pool.device(), &ds_head).unwrap();
        let fs_snap = ZplFilesystem::open(pool.device(), &ds_snap).unwrap();
        let fs_clone = ZplFilesystem::open(pool.device(), &ds_clone).unwrap();

        let head_base = fs_head.resolve_path("/snap_base.txt", true).unwrap();
        assert_eq!(
            fs_head.read_file_all(head_base).unwrap(),
            b"v2-diverged-live-dataset"
        );
        let snap_base = fs_snap.resolve_path("/snap_base.txt", true).unwrap();
        assert_eq!(fs_snap.read_file_all(snap_base).unwrap(), b"v1-immutable");
        assert_eq!(
            fs_snap.resolve_path("/head_only.txt", true).err(),
            Some(ZfsError::PathNotFound)
        );
        let clone_base = fs_clone.resolve_path("/snap_base.txt", true).unwrap();
        assert_eq!(fs_clone.read_file_all(clone_base).unwrap(), b"v1-immutable");
        let clone_extra = fs_clone.resolve_path("/clone_extra.txt", true).unwrap();
        assert_eq!(
            fs_clone.read_file_all(clone_extra).unwrap(),
            b"from-cow-clone"
        );
    }

    // 6. Write dirty ZIL chain (simulating crash after fsync before ZPL TXG sync),
    //    then re-open and replay_zil_and_commit()!
    {
        let mut zil_writer = ZfsDatasetWriter::open(dev, "plain").unwrap();
        let zroot = zil_writer.root_ino();
        let sym_file_ino = 0x1_0000_0001u64;
        let sym_dir_ino = 0x1_0000_0002u64;
        zil_writer
            .write_dirty_zil(&[
                ZilIntent::CreateFile {
                    parent_ino: zroot,
                    ino: sym_file_ino,
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                    name: String::from("zil_recovered.txt"),
                },
                ZilIntent::Write {
                    ino: sym_file_ino,
                    offset: 0,
                    data: b"Crash-safe ZIL replay payload!".to_vec(),
                },
                ZilIntent::Mkdir {
                    parent_ino: zroot,
                    ino: sym_dir_ino,
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    name: String::from("zil_dir"),
                },
                ZilIntent::Commit,
            ])
            .unwrap();
        dev = zil_writer.into_device();
    }

    // Confirm dirty ZIL is visible on-disk & scrubs cleanly BEFORE replay, then replay + commit.
    let pre_replay_scrub = scrub_pool(&mut dev, false).unwrap();
    assert!(pre_replay_scrub.is_clean());

    let (replay_sum, _txg_after_zil) = {
        let mut replay_writer = ZfsDatasetWriter::open(dev, "plain").unwrap();
        let out = replay_writer.replay_zil_and_commit().unwrap();
        dev = replay_writer.into_device();
        out
    };
    assert_eq!(replay_sum.records_replayed, 4);
    assert_eq!(replay_sum.zil_blocks_freed, 1);

    {
        let pool = ZfsPool::open(SliceDevice::new(dev.as_slice())).unwrap();
        let ds = pool.open_dataset("plain", DatasetKey::None).unwrap();
        let fs = ZplFilesystem::open(pool.device(), &ds).unwrap();
        let rino = fs.resolve_path("/zil_recovered.txt", true).unwrap();
        assert_eq!(
            fs.read_file_all(rino).unwrap(),
            b"Crash-safe ZIL replay payload!"
        );
        fs.resolve_path("/zil_dir", true).unwrap();
        // Verify zero-leak space map parity after ZIL block freeing
        MetaslabAllocator::load(pool.device(), pool.probe(), pool.mos()).unwrap();
    }

    // 7. Online Pool Scrub + Self-Healing Repair of both corrupted vdev label L0 AND
    //    corrupted MOS rootbp DVA[0]!
    let clean_report = scrub_pool(&mut dev, false).unwrap();
    assert!(clean_report.is_clean());
    assert_eq!(clean_report.valid_labels, 4);
    assert!(clean_report.blocks_examined >= 10);

    let mut damaged = VecDevice::new(dev.as_slice().to_vec());
    // Corrupt L0 vl_vdev_phys checksum & payload
    let l0_phys_off = moss_zfs::label::VDEV_PHYS_OFFSET;
    damaged
        .write_at(l0_phys_off as u64, &[0xde, 0xad, 0xbe, 0xef])
        .unwrap();
    // Corrupt rootbp DVA[0] (MOS objset_phys_t has 3 DVA copies)
    let root_dva0_phys = {
        let pool = ZfsPool::open(SliceDevice::new(dev.as_slice())).unwrap();
        pool.probe().active_uberblock.uberblock.rootbp.dva[0]
            .physical_offset()
            .unwrap()
    };
    damaged
        .write_at(root_dva0_phys, &[0xba, 0xad, 0xf0, 0x0d])
        .unwrap();

    // Read-only scrub detects both corruptions
    let ro_damaged = scrub_pool(&mut damaged, false).unwrap();
    assert_eq!(ro_damaged.valid_labels, 3);
    assert!(ro_damaged.checksum_errors >= 1);
    assert_eq!(ro_damaged.repaired_dvas, 0);
    assert!(!ro_damaged.is_clean());

    // Self-healing scrub repairs both L0 and DVA[0] from healthy siblings!
    let healed = scrub_pool(&mut damaged, true).unwrap();
    assert_eq!(healed.valid_labels, 4);
    assert_eq!(healed.repaired_labels, 1);
    assert!(healed.repaired_dvas >= 1);
    assert!(healed.is_clean());

    // Post-heal read-only scrub must report 100% clean!
    let post_heal = scrub_pool(&mut damaged, false).unwrap();
    assert!(post_heal.is_clean());
    assert_eq!(post_heal.checksum_errors, 0);
    assert_eq!(post_heal.valid_labels, 4);

    // Optional live exports for external `curie-zfs-oracle verify` when env vars are set.
    if let Ok(out_path) = std::env::var("MOSS_ZFS_M5_OUT") {
        std::fs::write(&out_path, dev.as_slice()).expect("write MOSS_ZFS_M5_OUT");
    }
    if let Ok(out_path) = std::env::var("MOSS_ZFS_M5_HEALED_OUT") {
        std::fs::write(&out_path, damaged.as_slice()).expect("write MOSS_ZFS_M5_HEALED_OUT");
    }
}

#[test]
fn oracle_m5b_encrypted_cow_txg_snapshots_clones_and_raidz() {
    use moss_zfs::{
        BlockDeviceMut, DatasetKey, MetaslabAllocator, RaidzParity, ZfsDatasetWriter, ZfsPool,
        ZplFilesystem, raidz_generate_parity, raidz_reconstruct_slices, scrub_pool_with_keys,
        vdev_raidz_map_alloc,
    };

    // Prefer v2 fixtures when present because they include `encraw.img` and `encpass.img`.
    let dir = if let Ok(p) = std::env::var("MOSS_ZFS_ORACLE_DIR") {
        let pb = PathBuf::from(p);
        if pb.is_dir() { Some(pb) } else { None }
    } else if PathBuf::from("/tmp/curie-zfs-oracle-fixtures-v2").is_dir() {
        Some(PathBuf::from("/tmp/curie-zfs-oracle-fixtures-v2"))
    } else {
        oracle_dir()
    };

    let Some(dir) = dir else {
        return;
    };

    // -------------------------------------------------------------------------
    // Part A: Encrypted CoW TXG writes, snapshots, clones & scrub on `encraw.img`
    // -------------------------------------------------------------------------
    let raw_key = std::fs::read(dir.join("encrypted-raw.key")).expect("read encrypted-raw.key");
    let raw_img = std::fs::read(dir.join("encraw.img")).expect("read encraw.img");

    // Wrong / missing key must fail closed before mutating anything.
    assert!(
        ZfsDatasetWriter::open_with_key(
            moss_zfs::VecDevice::new(raw_img.clone()),
            "encraw",
            DatasetKey::None,
        )
        .is_err()
    );
    let wrong_key = [0xaau8; 32];
    assert!(
        ZfsDatasetWriter::open_with_key(
            moss_zfs::VecDevice::new(raw_img.clone()),
            "encraw",
            DatasetKey::Raw(&wrong_key),
        )
        .is_err()
    );

    let mut dev = moss_zfs::VecDevice::new(raw_img);
    let multi_payload: Vec<u8> = (0..16_384u32)
        .map(|i| (i.wrapping_mul(17) ^ 0x5c) as u8)
        .collect();
    let cloned_payload = b"Hello from encraw/clone_m5b encrypted CoW TXG!\n";
    let child_payload = b"Child dataset with dn_nlevels=6 encrypted write!\n";

    {
        let mut writer =
            ZfsDatasetWriter::open_with_key(dev, "encraw", DatasetKey::Raw(&raw_key)).unwrap();
        assert!(writer.is_encrypted());
        let root = writer.root_ino();

        let f_ino = writer
            .create_file(
                root,
                "moss_m5b_raw.txt",
                0o644,
                0,
                0,
                b"Hello from Moss-ZFS M5b encrypted TXG! ",
            )
            .unwrap();
        writer
            .write_file(f_ino, 39, b"Appended under AES-256-GCM.\n")
            .unwrap();

        let dir_ino = writer
            .create_dir(root, "moss_m5b_dir", 0o755, 0, 0)
            .unwrap();
        let _nested = writer
            .create_file(dir_ino, "nested.bin", 0o600, 0, 0, &multi_payload)
            .unwrap();

        let ephem_ino = writer
            .create_file(root, "ephemeral_enc.tmp", 0o644, 0, 0, b"unlink-me")
            .unwrap();
        let mv_ino = writer
            .create_file(root, "move_me.txt", 0o644, 0, 0, b"moved encrypted file")
            .unwrap();
        let s1 = writer.commit_txg().unwrap();
        assert!(s1.committed_txg >= 1);

        // TXG 2: rename + unlink
        writer
            .rename(root, "move_me.txt", dir_ino, "moved.txt")
            .unwrap();
        writer.unlink(root, "ephemeral_enc.tmp").unwrap();
        let _ = ephem_ino;
        let _ = mv_ino;
        let s2 = writer.commit_txg().unwrap();
        assert!(s2.committed_txg > s1.committed_txg);

        // TXG 3: snapshot `encraw@m5b_snap`
        let snap_sum = writer.create_snapshot("m5b_snap").unwrap();
        assert!(snap_sum.txg_summary.committed_txg > s2.committed_txg);

        // TXG 4: clone `encraw@m5b_snap` -> `encraw/clone_m5b`
        let clone_sum = writer.create_clone("m5b_snap", "clone_m5b").unwrap();
        assert_eq!(clone_sum.origin_snap_obj, snap_sum.snap_obj);
        dev = writer.into_device();
    }

    // TXG 4: Write into the newly created encrypted clone `encraw/clone_m5b`!
    {
        let mut clone_writer =
            ZfsDatasetWriter::open_with_key(dev, "encraw/clone_m5b", DatasetKey::Raw(&raw_key))
                .unwrap();
        assert!(clone_writer.is_encrypted());
        let croot = clone_writer.root_ino();
        clone_writer
            .create_file(croot, "clone_only.txt", 0o644, 0, 0, cloned_payload)
            .unwrap();
        clone_writer.commit_txg().unwrap();
        dev = clone_writer.into_device();
    }

    // TXG 5: Write into existing encrypted child `encraw/child` (`dn_nlevels = 6`)
    // AND clone `encraw/child@enc1` -> `encraw/child/child_clone_m5b` in a separate session
    // to verify wrapping IVs never collide across sibling clones under the same `wkey`.
    {
        let mut child_writer =
            ZfsDatasetWriter::open_with_key(dev, "encraw/child", DatasetKey::Raw(&raw_key))
                .unwrap();
        assert!(child_writer.is_encrypted());
        let chroot = child_writer.root_ino();
        child_writer
            .create_file(chroot, "child_m5b.txt", 0o644, 0, 0, child_payload)
            .unwrap();
        child_writer.commit_txg().unwrap();
        child_writer
            .create_clone("enc1", "child_clone_m5b")
            .unwrap();
        dev = child_writer.into_device();
    }

    if let Ok(out_path) = std::env::var("MOSS_ZFS_M5B_ENCRAW_OUT") {
        std::fs::write(&out_path, dev.as_slice()).expect("write MOSS_ZFS_M5B_ENCRAW_OUT");
    }

    // Read back everything cleanly, verify space maps, and verify wrong key fails on clone!
    {
        let pool = ZfsPool::open(SliceDevice::new(dev.as_slice())).unwrap();
        let ds = pool
            .open_dataset("encraw", DatasetKey::Raw(&raw_key))
            .unwrap();
        let fs = ZplFilesystem::open(pool.device(), &ds).unwrap();
        assert_eq!(
            fs.read_file_all(fs.resolve_path("/moss_m5b_raw.txt", true).unwrap())
                .unwrap(),
            b"Hello from Moss-ZFS M5b encrypted TXG! Appended under AES-256-GCM.\n"
        );
        assert_eq!(
            fs.read_file_all(fs.resolve_path("/moss_m5b_dir/nested.bin", true).unwrap())
                .unwrap(),
            multi_payload
        );
        assert_eq!(
            fs.read_file_all(fs.resolve_path("/moss_m5b_dir/moved.txt", true).unwrap())
                .unwrap(),
            b"moved encrypted file"
        );
        assert!(fs.resolve_path("/ephemeral_enc.tmp", true).is_err());
        assert_eq!(
            fs.read_file_all(fs.resolve_path("/secret.txt", true).unwrap())
                .unwrap(),
            b"encrypted payload (raw)\n"
        );

        let snap_ds = pool
            .open_dataset("encraw@m5b_snap", DatasetKey::Raw(&raw_key))
            .unwrap();
        let snap_fs = ZplFilesystem::open(pool.device(), &snap_ds).unwrap();
        assert!(snap_fs.resolve_path("/moss_m5b_raw.txt", true).is_ok());

        assert!(
            pool.open_dataset("encraw/clone_m5b", DatasetKey::Raw(&wrong_key))
                .is_err()
        );
        let clone_ds = pool
            .open_dataset("encraw/clone_m5b", DatasetKey::Raw(&raw_key))
            .unwrap();
        let clone_fs = ZplFilesystem::open(pool.device(), &clone_ds).unwrap();
        assert_eq!(
            clone_fs
                .read_file_all(clone_fs.resolve_path("/clone_only.txt", true).unwrap())
                .unwrap(),
            cloned_payload
        );
        assert_eq!(
            clone_fs
                .read_file_all(
                    clone_fs
                        .resolve_path("/moss_m5b_dir/nested.bin", true)
                        .unwrap()
                )
                .unwrap(),
            multi_payload
        );

        let child_ds = pool
            .open_dataset("encraw/child", DatasetKey::Raw(&raw_key))
            .unwrap();
        let child_fs = ZplFilesystem::open(pool.device(), &child_ds).unwrap();
        assert_eq!(
            child_fs
                .read_file_all(child_fs.resolve_path("/child_m5b.txt", true).unwrap())
                .unwrap(),
            child_payload
        );
        assert!(child_fs.resolve_path("/child_secret.bin", true).is_ok());

        let child_clone_ds = pool
            .open_dataset("encraw/child/child_clone_m5b", DatasetKey::Raw(&raw_key))
            .unwrap();
        let child_clone_fs = ZplFilesystem::open(pool.device(), &child_clone_ds).unwrap();
        assert!(
            child_clone_fs
                .resolve_path("/child_secret.bin", true)
                .is_ok()
        );

        // Verify distinct `DSL_CRYPTO_IV` wrapping nonces across sibling clones under the same `wkey`.
        let mos_ctx = ZioReadContext::default();
        let read_dck_iv = |ds_info: &moss_zfs::DslDatasetPhys| -> [u8; 12] {
            OnDiskCryptoKey::load_for_dsl_dir(pool.device(), pool.mos(), ds_info.dir_obj, &mos_ctx)
                .unwrap()
                .wrapped
                .iv
        };
        let iv_root = read_dck_iv(&ds.dsl_dataset);
        let iv_clone1 = read_dck_iv(&clone_ds.dsl_dataset);
        let iv_clone2 = read_dck_iv(&child_clone_ds.dsl_dataset);
        assert_ne!(iv_clone1, [0u8; 12]);
        assert_ne!(iv_clone2, [0u8; 12]);
        assert_ne!(iv_clone1, iv_root);
        assert_ne!(iv_clone2, iv_root);
        assert_ne!(iv_clone1, iv_clone2);

        MetaslabAllocator::load(pool.device(), pool.probe(), pool.mos()).unwrap();
    }

    // Encrypted scrub + self-healing repair of corrupted MOS rootbp DVA[0]
    let keys_raw = [
        ("encraw", DatasetKey::Raw(&raw_key)),
        ("encraw@m5b_snap", DatasetKey::Raw(&raw_key)),
        ("encraw/clone_m5b", DatasetKey::Raw(&raw_key)),
        ("encraw/child", DatasetKey::Raw(&raw_key)),
        ("encraw/child@enc1", DatasetKey::Raw(&raw_key)),
        ("encraw/child/child_clone_m5b", DatasetKey::Raw(&raw_key)),
    ];
    let enc_scrub = scrub_pool_with_keys(&mut dev, false, &keys_raw).unwrap();
    assert!(enc_scrub.is_clean(), "encraw scrub errors: {enc_scrub:?}");

    let mut damaged_enc = moss_zfs::VecDevice::new(dev.as_slice().to_vec());
    let root_dva0_phys = {
        let pool = ZfsPool::open(SliceDevice::new(dev.as_slice())).unwrap();
        pool.probe().active_uberblock.uberblock.rootbp.dva[0]
            .physical_offset()
            .unwrap()
    };
    damaged_enc
        .write_at(root_dva0_phys, &[0xba, 0xad, 0xf0, 0x0d])
        .unwrap();
    let healed_enc = scrub_pool_with_keys(&mut damaged_enc, true, &keys_raw).unwrap();
    assert!(healed_enc.repaired_dvas >= 1);
    assert!(healed_enc.is_clean());
    let post_enc = scrub_pool_with_keys(&mut damaged_enc, false, &keys_raw).unwrap();
    assert!(post_enc.is_clean());

    // -------------------------------------------------------------------------
    // Part B: Passphrase-wrapped encrypted TXGs + clone on `encpass.img`
    // -------------------------------------------------------------------------
    let pass_raw = std::fs::read_to_string(dir.join("encrypted-passphrase.txt"))
        .expect("read encrypted-passphrase.txt");
    let pass = pass_raw.trim_end_matches(['\r', '\n']).as_bytes();
    let pass_img = std::fs::read(dir.join("encpass.img")).expect("read encpass.img");
    let mut pass_dev = moss_zfs::VecDevice::new(pass_img);
    let pass_multi = vec![0x3du8; 12_288];

    {
        let mut pw =
            ZfsDatasetWriter::open_with_key(pass_dev, "encpass", DatasetKey::Passphrase(pass))
                .unwrap();
        let proot = pw.root_ino();
        pw.create_file(
            proot,
            "moss_m5b_pass.txt",
            0o644,
            0,
            0,
            b"Passphrase encrypted TXG\n",
        )
        .unwrap();
        pw.create_file(proot, "pass_multi.bin", 0o600, 0, 0, &pass_multi)
            .unwrap();
        pw.commit_txg().unwrap();
        pw.create_snapshot("m5b_pass_snap").unwrap();
        pw.create_clone("m5b_pass_snap", "clone_pass").unwrap();
        pass_dev = pw.into_device();
    }
    {
        let mut cpw = ZfsDatasetWriter::open_with_key(
            pass_dev,
            "encpass/clone_pass",
            DatasetKey::Passphrase(pass),
        )
        .unwrap();
        let cproot = cpw.root_ino();
        cpw.create_file(
            cproot,
            "pass_clone.txt",
            0o644,
            0,
            0,
            b"Inside passphrase clone\n",
        )
        .unwrap();
        cpw.commit_txg().unwrap();
        pass_dev = cpw.into_device();
    }

    if let Ok(out_path) = std::env::var("MOSS_ZFS_M5B_ENCPASS_OUT") {
        std::fs::write(&out_path, pass_dev.as_slice()).expect("write MOSS_ZFS_M5B_ENCPASS_OUT");
    }

    {
        let pool = ZfsPool::open(SliceDevice::new(pass_dev.as_slice())).unwrap();
        let pclone = pool
            .open_dataset("encpass/clone_pass", DatasetKey::Passphrase(pass))
            .unwrap();
        let pfs = ZplFilesystem::open(pool.device(), &pclone).unwrap();
        assert_eq!(
            pfs.read_file_all(pfs.resolve_path("/pass_clone.txt", true).unwrap())
                .unwrap(),
            b"Inside passphrase clone\n"
        );
        assert_eq!(
            pfs.read_file_all(pfs.resolve_path("/pass_multi.bin", true).unwrap())
                .unwrap(),
            pass_multi
        );
        MetaslabAllocator::load(pool.device(), pool.probe(), pool.mos()).unwrap();
    }
    let keys_pass = [
        ("encpass", DatasetKey::Passphrase(pass)),
        ("encpass@m5b_pass_snap", DatasetKey::Passphrase(pass)),
        ("encpass/clone_pass", DatasetKey::Passphrase(pass)),
        ("encpass/child", DatasetKey::Passphrase(pass)),
        ("encpass/child@enc1", DatasetKey::Passphrase(pass)),
    ];
    let pass_scrub = scrub_pool_with_keys(&mut pass_dev, false, &keys_pass).unwrap();
    assert!(
        pass_scrub.is_clean(),
        "encpass scrub errors: {pass_scrub:?}"
    );

    // -------------------------------------------------------------------------
    // Part C: Pure-Rust RAIDZ1 & RAIDZ2 sector mapping, parity & reconstruction
    // -------------------------------------------------------------------------
    for (parity, dcols) in [
        (RaidzParity::Raidz1, 3usize),
        (RaidzParity::Raidz1, 4usize),
        (RaidzParity::Raidz2, 4usize),
        (RaidzParity::Raidz2, 5usize),
        (RaidzParity::Raidz2, 6usize),
    ] {
        for (offset, size) in [
            (0u64, 512u64),
            (4096, 4096),
            (8192, 32_768),
            (1u64 << 20, 4096),
            ((1u64 << 20) + 4096, 8192),
        ] {
            let map = vdev_raidz_map_alloc(offset, size, 9, dcols, parity).unwrap();
            let unit = (parity.nparity() + 1) << 9;
            assert_eq!(map.asize % unit as u64, 0);
            let data_sum: u64 = map.cols.iter().skip(map.firstdatacol).map(|c| c.size).sum();
            assert_eq!(data_sum, size);
            let mut seen_devs = Vec::new();
            for col in &map.cols {
                assert!(col.devidx < dcols);
                assert!(!seen_devs.contains(&col.devidx));
                seen_devs.push(col.devidx);
            }
            let first_col = ((offset >> 9) % (dcols as u64)) as usize;
            let second_col = (first_col + 1) % dcols;
            if (offset & (1u64 << 20)) != 0 {
                match parity {
                    RaidzParity::Raidz1 => {
                        assert_eq!(map.cols[0].devidx, second_col);
                        assert_eq!(map.cols[1].devidx, first_col);
                        assert_eq!(map.cols[0].size, map.cols[1].size);
                    }
                    RaidzParity::Raidz2 => {
                        assert_eq!(map.cols[0].devidx, first_col);
                        assert_eq!(map.cols[1].devidx, second_col);
                    }
                }
            } else {
                assert_eq!(map.cols[0].devidx, first_col);
                assert_eq!(map.cols[1].devidx, second_col);
            }
        }

        // Full stripe parity + exhaustive 1-disk & 2-disk erasure reconstruction
        let stripe_len = 4096usize;
        let nparity = parity.nparity();
        let ndata = dcols - nparity;
        let orig_data: Vec<Vec<u8>> = (0..ndata)
            .map(|col| {
                (0..stripe_len)
                    .map(|i| ((col * 53 + i * 19 + 7) & 0xff) as u8)
                    .collect()
            })
            .collect();
        let data_refs: Vec<&[u8]> = orig_data.iter().map(Vec::as_slice).collect();
        let mut p = vec![0u8; stripe_len];
        let mut q = vec![0u8; stripe_len];
        raidz_generate_parity(
            parity,
            &data_refs,
            &mut p,
            if nparity == 2 { Some(&mut q) } else { None },
        )
        .unwrap();

        let orig_all: Vec<Vec<u8>> = match parity {
            RaidzParity::Raidz1 => std::iter::once(p.clone())
                .chain(orig_data.iter().cloned())
                .collect(),
            RaidzParity::Raidz2 => [p.clone(), q.clone()]
                .into_iter()
                .chain(orig_data.iter().cloned())
                .collect(),
        };

        // Single-column failures
        for f in 0..dcols {
            let mut cols = orig_all.clone();
            cols[f].fill(0xA5);
            let mut slices: Vec<&mut [u8]> = cols.iter_mut().map(Vec::as_mut_slice).collect();
            raidz_reconstruct_slices(parity, &mut slices, &[f]).unwrap();
            assert_eq!(cols, orig_all, "single fail col {f} parity {parity:?}");
        }

        // Double-column failures (RAIDZ2 succeeds; RAIDZ1 rejects fail-closed)
        for f1 in 0..dcols {
            for f2 in (f1 + 1)..dcols {
                let mut cols = orig_all.clone();
                cols[f1].fill(0x5A);
                cols[f2].fill(0xC3);
                let mut slices: Vec<&mut [u8]> = cols.iter_mut().map(Vec::as_mut_slice).collect();
                let res = raidz_reconstruct_slices(parity, &mut slices, &[f1, f2]);
                match parity {
                    RaidzParity::Raidz1 => {
                        assert_eq!(res, Err(moss_zfs::ZfsError::RaidzReconstructionFailed));
                    }
                    RaidzParity::Raidz2 => {
                        res.unwrap();
                        assert_eq!(cols, orig_all, "double fail ({f1},{f2}) dcols {dcols}");
                    }
                }
            }
        }
    }
}

fn m5b_raidz_oracle_dir() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("MOSS_ZFS_M5B_ORACLE_DIR") {
        let pb = PathBuf::from(p);
        if pb.join("raidz1-d0.img").is_file() {
            return Some(pb);
        }
    }
    for candidate in [
        "/tmp/curie-zfs-oracle-m5b",
        "/tmp/curie-zfs-oracle-fixtures-v2",
        "/tmp/curie-zfs-oracle-fixtures",
    ] {
        let pb = PathBuf::from(candidate);
        if pb.join("raidz1-d0.img").is_file() {
            return Some(pb);
        }
    }
    None
}

fn raidz_probe_clone(img: &[u8]) -> moss_zfs::VdevProbe {
    probe_vdev(&SliceDevice::new(img)).unwrap()
}

#[test]
fn oracle_m5d_live_raidz1_degraded_reconstruction_and_scrub() {
    use moss_zfs::{DatasetKey, RaidzParity, RaidzVdev, ZfsPool, ZplFilesystem, scrub_raidz_pool};

    let Some(dir) = m5b_raidz_oracle_dir() else {
        eprintln!(
            "SKIP oracle_m5d_live_raidz1_degraded_reconstruction_and_scrub (no m5b RAIDZ1 fixtures)"
        );
        return;
    };

    let d0_bytes = std::fs::read(dir.join("raidz1-d0.img")).unwrap();
    let d1_bytes = std::fs::read(dir.join("raidz1-d1.img")).unwrap();
    let d2_bytes = std::fs::read(dir.join("raidz1-d2.img")).unwrap();
    let raw_disks = [&d0_bytes, &d1_bytes, &d2_bytes];

    let expected_hello_sha = "1e718452b242991c3ef7a71ea8bd1e53f69757bdb4751d08fac9b9ba17d67f01";
    let expected_pattern_sha = "a8f1cabe40297c09275e2e91851ba89479e3799f8e787ff82578f0496d59eb4a";

    // 1. Healthy 3-disk RAIDZ1 pool (including shuffled disk input order to verify GUID matching).
    {
        let raidz = RaidzVdev::open(vec![
            Some(SliceDevice::new(&d2_bytes)),
            Some(SliceDevice::new(&d0_bytes)),
            Some(SliceDevice::new(&d1_bytes)),
        ])
        .unwrap();
        assert_eq!(raidz.parity(), RaidzParity::Raidz1);
        assert_eq!(raidz.dcols(), 3);
        assert_eq!(raidz.ashift(), 12);
        assert_eq!(raidz.degraded_mask(), 0);

        let pool = ZfsPool::open_with_probe(raidz, raidz_probe_clone(&d0_bytes)).unwrap();
        assert_eq!(pool.name(), "m5b_raidz1");
        let ds = pool.open_dataset("m5b_raidz1", DatasetKey::None).unwrap();
        let fs = ZplFilesystem::open(pool.device(), &ds).unwrap();
        let hello = fs
            .read_file_all(fs.resolve_path("/hello.txt", true).unwrap())
            .unwrap();
        assert_eq!(hex_lower(&sha256_digest(&hello)), expected_hello_sha);
        let pattern = fs
            .read_file_all(fs.resolve_path("/sub/pattern.bin", true).unwrap())
            .unwrap();
        assert_eq!(pattern.len(), 16384);
        assert_eq!(hex_lower(&sha256_digest(&pattern)), expected_pattern_sha);
    }

    // 2. Degraded 1-disk-missing reconstruction for each of disks 0, 1, 2 in three failure modes:
    //    (a) absent disk (None), (b) completely zeroed disk, (c) label-intact data-corrupted disk.
    for failed_col in 0..3usize {
        // 2a: Absent disk (`None`) + scrub.
        {
            let inputs = (0..3)
                .map(|idx| {
                    if idx == failed_col {
                        None
                    } else {
                        Some(moss_zfs::VecDevice::new(raw_disks[idx].to_vec()))
                    }
                })
                .collect();
            let mut raidz = RaidzVdev::open(inputs).unwrap();
            assert_eq!(raidz.degraded_mask(), 1u32 << failed_col);
            let scrub = scrub_raidz_pool(&mut raidz, false, &[]).unwrap();
            assert_eq!(scrub.valid_labels, 0);
            assert_eq!(scrub.unrecoverable_errors, 0);
            assert!(
                scrub.io_errors > 0,
                "degraded None col {failed_col} must report io_errors: {scrub:?}"
            );
            assert!(!scrub.is_clean());

            let pool = ZfsPool::open_raidz(
                (0..3)
                    .map(|idx| {
                        if idx == failed_col {
                            None
                        } else {
                            Some(SliceDevice::new(raw_disks[idx]))
                        }
                    })
                    .collect(),
            )
            .unwrap();
            let ds = pool.open_dataset("m5b_raidz1", DatasetKey::None).unwrap();
            let fs = ZplFilesystem::open(pool.device(), &ds).unwrap();
            let hello = fs
                .read_file_all(fs.resolve_path("/hello.txt", true).unwrap())
                .unwrap();
            assert_eq!(hex_lower(&sha256_digest(&hello)), expected_hello_sha);
            let pattern = fs
                .read_file_all(fs.resolve_path("/sub/pattern.bin", true).unwrap())
                .unwrap();
            assert_eq!(hex_lower(&sha256_digest(&pattern)), expected_pattern_sha);
        }

        // 2b: Completely zeroed disk image still passed as Some(...) -> audit detects errors,
        //     repair=true heals all 4 labels (with per-leaf GUID) + damaged data/parity stripes.
        {
            let zeroed = vec![0u8; raw_disks[failed_col].len()];
            let mut raidz = RaidzVdev::open(
                (0..3)
                    .map(|idx| {
                        let buf = if idx == failed_col {
                            zeroed.clone()
                        } else {
                            raw_disks[idx].to_vec()
                        };
                        Some(moss_zfs::VecDevice::new(buf))
                    })
                    .collect(),
            )
            .unwrap();
            let audit = scrub_raidz_pool(&mut raidz, false, &[]).unwrap();
            assert_eq!(audit.valid_labels, 0);
            assert!(
                audit.checksum_errors > 0,
                "zeroed col {failed_col} audit must detect checksum_errors: {audit:?}"
            );
            assert_eq!(audit.repaired_dvas, 0);
            assert_eq!(audit.unrecoverable_errors, 0);
            assert!(!audit.is_clean());

            let heal = scrub_raidz_pool(&mut raidz, true, &[]).unwrap();
            assert_eq!(heal.repaired_labels, 4);
            assert_eq!(heal.valid_labels, 4);
            assert!(heal.repaired_dvas > 0);
            assert_eq!(heal.checksum_errors, heal.repaired_dvas);
            assert!(heal.repaired_bytes > 0);
            assert!(heal.is_clean(), "zeroed col {failed_col} heal: {heal:?}");

            // Follow-up read-only scrub must now be 100% clean.
            let verify_clean = scrub_raidz_pool(&mut raidz, false, &[]).unwrap();
            assert!(
                verify_clean.is_clean(),
                "post-repair verify scrub failed: {verify_clean:?}"
            );
            assert_eq!(verify_clean.checksum_errors, 0);

            // Prove repaired disk actually holds valid data + parity by dropping a sibling disk!
            let sibling_drop = (failed_col + 1) % 3;
            let repaired_slice = raidz.disk(failed_col).unwrap().as_slice().to_vec();
            let reopened = ZfsPool::open_raidz(
                (0..3)
                    .map(|idx| {
                        if idx == sibling_drop {
                            None
                        } else if idx == failed_col {
                            Some(SliceDevice::new(&repaired_slice))
                        } else {
                            Some(SliceDevice::new(raw_disks[idx]))
                        }
                    })
                    .collect(),
            )
            .unwrap();
            let ds = reopened
                .open_dataset("m5b_raidz1", DatasetKey::None)
                .unwrap();
            let fs = ZplFilesystem::open(reopened.device(), &ds).unwrap();
            let hello = fs
                .read_file_all(fs.resolve_path("/hello.txt", true).unwrap())
                .unwrap();
            assert_eq!(hex_lower(&sha256_digest(&hello)), expected_hello_sha);
            let pattern = fs
                .read_file_all(fs.resolve_path("/sub/pattern.bin", true).unwrap())
                .unwrap();
            assert_eq!(hex_lower(&sha256_digest(&pattern)), expected_pattern_sha);

            // Export repaired set for col 2 if requested for live OpenZFS `curie-zfs-oracle verify`.
            if failed_col == 2
                && let Ok(out_dir) = std::env::var("MOSS_ZFS_M5D_REPAIRED_DIR")
            {
                let out = std::path::Path::new(&out_dir);
                std::fs::create_dir_all(out).unwrap();
                for idx in 0..3 {
                    std::fs::write(
                        out.join(format!("raidz1-d{idx}.img")),
                        raidz.disk(idx).unwrap().as_slice(),
                    )
                    .unwrap();
                }
            }
        }

        // 2c: Label-intact disk whose data region (`>= 4 MiB`) is corrupted with 0x5A.
        {
            let mut corrupted = raw_disks[failed_col].to_vec();
            let start = moss_zfs::VDEV_LABEL_START_SIZE as usize;
            let end = corrupted.len() - (moss_zfs::VDEV_LABEL_END_SIZE as usize);
            corrupted[start..end].fill(0x5A);

            let mut raidz = RaidzVdev::open(
                (0..3)
                    .map(|idx| {
                        let buf = if idx == failed_col {
                            corrupted.clone()
                        } else {
                            raw_disks[idx].to_vec()
                        };
                        Some(moss_zfs::VecDevice::new(buf))
                    })
                    .collect(),
            )
            .unwrap();
            let audit = scrub_raidz_pool(&mut raidz, false, &[]).unwrap();
            assert_eq!(audit.valid_labels, 4);
            assert!(audit.checksum_errors > 0);
            assert!(!audit.is_clean());

            let heal = scrub_raidz_pool(&mut raidz, true, &[]).unwrap();
            assert!(
                heal.is_clean(),
                "silent-corrupt col {failed_col} heal: {heal:?}"
            );

            let pool = ZfsPool::open_raidz(
                (0..3)
                    .map(|idx| {
                        if idx == failed_col {
                            Some(SliceDevice::new(&corrupted))
                        } else {
                            Some(SliceDevice::new(raw_disks[idx]))
                        }
                    })
                    .collect(),
            )
            .unwrap();
            let ds = pool.open_dataset("m5b_raidz1", DatasetKey::None).unwrap();
            let fs = ZplFilesystem::open(pool.device(), &ds).unwrap();
            let hello = fs
                .read_file_all(fs.resolve_path("/hello.txt", true).unwrap())
                .unwrap();
            assert_eq!(hex_lower(&sha256_digest(&hello)), expected_hello_sha);
            let pattern = fs
                .read_file_all(fs.resolve_path("/sub/pattern.bin", true).unwrap())
                .unwrap();
            assert_eq!(hex_lower(&sha256_digest(&pattern)), expected_pattern_sha);
        }
    }

    // 3. Per-leaf L0 corruption + repair preserves distinct child GUIDs across all 3 leaves.
    {
        let mut d0_bad_l0 = d0_bytes.clone();
        d0_bad_l0[0x4000 + 64] ^= 0xFF;
        let mut raidz = RaidzVdev::open(vec![
            Some(moss_zfs::VecDevice::new(d0_bad_l0)),
            Some(moss_zfs::VecDevice::new(d1_bytes.clone())),
            Some(moss_zfs::VecDevice::new(d2_bytes.clone())),
        ])
        .unwrap();
        let pre = scrub_raidz_pool(&mut raidz, false, &[]).unwrap();
        assert_eq!(pre.valid_labels, 3);
        assert!(!pre.is_clean());

        let repaired = scrub_raidz_pool(&mut raidz, true, &[]).unwrap();
        assert_eq!(repaired.repaired_labels, 1);
        assert!(repaired.is_clean(), "L0 repair failed: {repaired:?}");

        let guids: Vec<u64> = (0..3)
            .map(|c| {
                read_vdev_label(raidz.disk(c).unwrap(), 0)
                    .unwrap()
                    .config
                    .guid
            })
            .collect();
        assert_ne!(guids[0], guids[1]);
        assert_ne!(guids[1], guids[2]);
        assert_ne!(guids[0], guids[2]);

        // Re-opening the repaired 3-disk set must succeed with zero duplicate-GUID errors.
        let d0_r = raidz.disk(0).unwrap().as_slice().to_vec();
        let d1_r = raidz.disk(1).unwrap().as_slice().to_vec();
        let d2_r = raidz.disk(2).unwrap().as_slice().to_vec();
        let reopened = ZfsPool::open_raidz(vec![
            Some(SliceDevice::new(&d0_r)),
            Some(SliceDevice::new(&d1_r)),
            Some(SliceDevice::new(&d2_r)),
        ])
        .unwrap();
        assert_eq!(reopened.name(), "m5b_raidz1");
    }

    // 4. Foreign pool / non-member disk must be rejected fail-closed.
    let plain_bytes = std::fs::read(dir.join("plain.img")).unwrap();
    let foreign = ZfsPool::open_raidz(vec![
        Some(SliceDevice::new(&d0_bytes)),
        Some(SliceDevice::new(&d1_bytes)),
        Some(SliceDevice::new(&plain_bytes)),
    ]);
    assert!(matches!(foreign, Err(ZfsError::InvalidRaidz(_))));

    // 5. Double failure on RAIDZ1 (`2` absent disks) must fail closed.
    let two_missing = ZfsPool::open_raidz(vec![None, None, Some(SliceDevice::new(&d2_bytes))]);
    assert!(matches!(
        two_missing,
        Err(ZfsError::RaidzReconstructionFailed)
    ));
}

#[test]
fn oracle_m5d_arc_cache_and_txg_coordinator_integration() {
    use moss_zfs::{
        ConcurrentZfsArcCache, DatasetKey, MetaslabTxgGuard, TxgCoordinator, ZfsDatasetWriter,
        ZfsPool, ZplFilesystem, resolve_dnode_blkptr, scrub_pool,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingSlice<'a> {
        inner: SliceDevice<'a>,
        reads: AtomicUsize,
    }

    impl BlockDevice for CountingSlice<'_> {
        fn size(&self) -> u64 {
            self.inner.size()
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ZfsError> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            self.inner.read_at(offset, buf)
        }
    }

    let Some(dir) = oracle_dir() else {
        eprintln!("SKIP oracle_m5d_arc_cache_and_txg_coordinator_integration (no fixture dir)");
        return;
    };

    // Part A: Concurrent ZfsArc block caching over real OpenZFS `plain.img`.
    let plain_bytes = std::fs::read(dir.join("plain.img")).unwrap();
    {
        let dev = CountingSlice {
            inner: SliceDevice::new(&plain_bytes),
            reads: AtomicUsize::new(0),
        };
        let pool = ZfsPool::open(&dev).unwrap();
        let ds = pool.open_dataset("plain", DatasetKey::None).unwrap();
        let fs = ZplFilesystem::open(&dev, &ds).unwrap();
        let ino = fs
            .resolve_path("/large_comp.bin", true)
            .unwrap_or_else(|_| fs.resolve_path("/hello.txt", true).unwrap());
        let dnode = read_dnode(&dev, &ds.objset.meta_dnode, ino, &ds.zio_context()).unwrap();
        let bp0 = resolve_dnode_blkptr(&dev, &dnode, 0, &ds.zio_context()).unwrap();

        let meta_bp = ds.dsl_dataset.bp;
        let ctx = ds.zio_context();
        let cache = ConcurrentZfsArcCache::new(2).unwrap();

        // Warm miss, then concurrent hits across 4 threads without further physical I/O.
        let first = cache.read_block_cached(&dev, &bp0, &ctx).unwrap();
        assert!(!first.cache_hit);
        let reads_after_warm = dev.reads.load(Ordering::Relaxed);

        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    for _ in 0..6 {
                        let got = cache.read_block_cached(&dev, &bp0, &ctx).unwrap();
                        assert!(got.cache_hit);
                        assert_eq!(got.data, first.data);
                    }
                });
            }
        });
        assert_eq!(dev.reads.load(Ordering::Relaxed), reads_after_warm);

        // Touch two more distinct blocks (`meta_bp` and MOS `rootbp`) to exercise eviction.
        let root_bp = pool.probe().active_uberblock.uberblock.rootbp;
        let _ = cache.read_block_cached(&dev, &meta_bp, &ctx).unwrap();
        let _ = cache
            .read_block_cached(&dev, &root_bp, &ZioReadContext::default())
            .unwrap();
        let st = cache.stats();
        assert!(st.hits >= 24);
        assert!(st.evictions >= 1);
        assert_eq!(st.pinned_slots, 0);
        assert!(st.unique_resident_keys <= 2);

        let tel = cache.telemetry().snapshot();
        assert_eq!(tel.arc_hits, st.hits);
        assert_eq!(tel.arc_misses, st.misses);
        assert_eq!(tel.arc_evictions, st.evictions);
    }

    // Part B: TxgCoordinator + MetaslabTxgGuard driven by ZfsDatasetWriter::commit_txg_coordinated.
    {
        let mut mut_dev = moss_zfs::VecDevice::new(plain_bytes);
        let shared_tel = std::sync::Arc::new(moss_zfs::ZfsTelemetryCounters::new());
        let mut writer = ZfsDatasetWriter::open(mut_dev, "plain")
            .unwrap()
            .with_telemetry(std::sync::Arc::clone(&shared_tel));
        let committed_before = writer.next_txg() - 1;
        let coord =
            TxgCoordinator::with_telemetry(committed_before, std::sync::Arc::clone(&shared_tel))
                .unwrap();
        let ms_guard = MetaslabTxgGuard::new(4, committed_before).unwrap();
        let ext0 = ms_guard.alloc_extent(committed_before + 1).unwrap();
        ms_guard.defer_free(ext0, committed_before + 1).unwrap();
        assert!(ms_guard.is_deferred(ext0));

        let root_ino = writer.root_ino();
        writer
            .create_file(
                root_ino,
                "arc_txg.txt",
                0o644,
                0,
                0,
                b"TXG coordinated write\n",
            )
            .unwrap();
        let summary = writer
            .commit_txg_coordinated(&coord, Some(&ms_guard), 1, 22)
            .unwrap();
        assert_eq!(summary.committed_txg, committed_before + 1);
        assert_eq!(coord.committed_txg(), summary.committed_txg);
        assert!(!ms_guard.is_deferred(ext0));
        assert_eq!(ms_guard.stats().free_count, 4);
        assert_eq!(shared_tel.snapshot().txg_syncs, 2); // 1 from writer commit + 1 from coordinator complete_sync

        mut_dev = writer.into_device();
        let scrub = scrub_pool(&mut mut_dev, false).unwrap();
        assert!(scrub.is_clean(), "coordinated TXG scrub failed: {scrub:?}");

        let pool = ZfsPool::open(SliceDevice::new(mut_dev.as_slice())).unwrap();
        let ds = pool.open_dataset("plain", DatasetKey::None).unwrap();
        let fs = ZplFilesystem::open(pool.device(), &ds).unwrap();
        let new_ino = fs.resolve_path("/arc_txg.txt", true).unwrap();
        assert_eq!(
            fs.read_file_all(new_ino).unwrap(),
            b"TXG coordinated write\n"
        );
    }
}

#[test]
fn oracle_m5f_raidz1_and_raidz2_rw_cow_txg_and_telemetry() {
    use moss_zfs::{
        DatasetKey, RaidzParity, RaidzVdev, VecDevice, ZfsDatasetWriter, ZfsPool,
        ZfsTelemetryCounters, ZplFilesystem, scrub_raidz_pool,
    };
    use std::sync::Arc;

    // 1. Self-contained 4-disk RAIDZ2 RW CoW TXG + Snapshot + Clone + Dual-Disk Failure + Scrub + Telemetry
    //    (Always executes in CI without external fixtures).
    {
        let disks = common::build_minimal_synthetic_raidz_pool(RaidzParity::Raidz2, 4);
        let tel = Arc::new(ZfsTelemetryCounters::new());
        let rz = RaidzVdev::open(disks.into_iter().map(|b| Some(VecDevice::new(b))).collect())
            .expect("open synthetic 4-disk RAIDZ2");
        let mut writer = ZfsDatasetWriter::open(rz, "testpool")
            .expect("open RAIDZ2 writer")
            .with_telemetry(Arc::clone(&tel));
        let root = writer.root_ino();

        let dir = writer.create_dir(root, "rz2_dir", 0o755, 0, 0).unwrap();
        let payload_a = vec![0x6au8; 8192];
        let ino_a = writer
            .create_file(dir, "alpha.bin", 0o644, 0, 0, &payload_a)
            .unwrap();
        writer.commit_txg().unwrap();

        writer.write_file(ino_a, 1024, b"RAIDZ2-PATCH").unwrap();
        writer.create_snapshot("rz2_snap").unwrap();
        writer.create_clone("rz2_snap", "rz2_clone").unwrap();

        // Trigger a preflight abort (`AlreadyExists` duplicate snapshot) and verify telemetry tracks `txg_aborts`.
        assert!(writer.create_snapshot("rz2_snap").is_err());

        let tsnap = tel.snapshot();
        assert_eq!(tsnap.txg_syncs, 3);
        assert_eq!(tsnap.txg_aborts, 1);

        let rz_written = writer.into_device();
        assert!(rz_written.latency_hist().snapshot().count > 0);
        let mut final_disks: Vec<Vec<u8>> = (0..4)
            .map(|i| rz_written.disk(i).unwrap().as_slice().to_vec())
            .collect();

        // Destroy disk 0 (`None`) AND silently zero disk 3 data region (2 simultaneous failures!).
        let start = moss_zfs::VDEV_LABEL_START_SIZE as usize;
        let end = final_disks[3].len() - (moss_zfs::VDEV_LABEL_END_SIZE as usize);
        final_disks[3][start..end].fill(0);

        let mut degraded_rz = RaidzVdev::open(vec![
            None,
            Some(VecDevice::new(final_disks[1].clone())),
            Some(VecDevice::new(final_disks[2].clone())),
            Some(VecDevice::new(final_disks[3].clone())),
        ])
        .expect("open dual-degraded RAIDZ2");

        {
            let pool = ZfsPool::open_with_probe(&degraded_rz, degraded_rz.leaf_probe().clone())
                .expect("mount dual-degraded RAIDZ2 pool");
            for ds_spec in ["testpool", "testpool@rz2_snap", "testpool/rz2_clone"] {
                let ds = pool.open_dataset(ds_spec, DatasetKey::None).unwrap();
                let fs = ZplFilesystem::open(pool.device(), &ds).unwrap();
                let p = fs
                    .read_file_all(fs.resolve_path("/rz2_dir/alpha.bin", true).unwrap())
                    .unwrap();
                assert_eq!(&p[1024..1036], b"RAIDZ2-PATCH");
                assert_eq!(&p[..1024], &vec![0x6au8; 1024][..]);
            }
        }

        let heal = scrub_raidz_pool(&mut degraded_rz, true, &[]).expect("scrub + heal disk 3");
        assert!(heal.repaired_bytes > 0 || heal.checksum_errors > 0);
        assert!(heal.io_errors > 0); // disk 0 was absent (`None`)
        let rtel = degraded_rz.telemetry().snapshot();
        assert!(rtel.raidz_reconstructs > 0);
        assert!(rtel.raidz_repairs > 0);
        assert!(rtel.scrub_checksum_errors > 0);
    }

    // 2. Live 3-disk OpenZFS 2.4.5 `m5b_raidz1` RW CoW TXG + Optional Oracle Export
    let m5b_dir = std::path::PathBuf::from("/tmp/curie-zfs-oracle-m5b");
    if !m5b_dir.join("raidz1-d0.img").is_file() {
        return;
    }
    let disks: Vec<Option<VecDevice>> = (0..3)
        .map(|i| {
            Some(VecDevice::new(
                std::fs::read(m5b_dir.join(format!("raidz1-d{i}.img"))).unwrap(),
            ))
        })
        .collect();
    let rz = RaidzVdev::open(disks).expect("open m5b_raidz1 RaidzVdev");
    let mut writer = ZfsDatasetWriter::open(rz, "m5b_raidz1").expect("open m5b_raidz1 writer");
    let root = writer.root_ino();
    let ino = writer
        .create_file(
            root,
            "moss_m5f_raidz1.txt",
            0o644,
            0,
            0,
            b"Written natively to OpenZFS RAIDZ1 by Moss-ZFS M5f!\n",
        )
        .unwrap();
    writer.write_file(ino, 52, b"Appended in TXG 2.\n").unwrap();
    writer.commit_txg().unwrap();
    writer.create_snapshot("m5f_snap").unwrap();
    assert_eq!(writer.telemetry().snapshot().txg_syncs, 2);

    let mut rz = writer.into_device();
    // Optional export for live Linux OpenZFS 2.4.5 `curie-zfs-oracle verify`.
    if let Ok(out_dir) = std::env::var("MOSS_ZFS_M5F_ORACLE_DIR") {
        let out = std::path::Path::new(&out_dir);
        std::fs::create_dir_all(out).unwrap();
        for idx in 0..3 {
            std::fs::write(
                out.join(format!("raidz1-d{idx}.img")),
                rz.disk(idx).unwrap().as_slice(),
            )
            .unwrap();
        }
    }
    let report = scrub_raidz_pool(&mut rz, false, &[]).expect("scrub written m5b_raidz1");
    assert!(
        report.is_clean(),
        "written m5b_raidz1 must scrub clean: {report:?}"
    );

    // Corrupt col 1 data region and prove self-healing + telemetry over freshly written TXGs!
    if let Some(d1) = rz.disk_mut(1) {
        let start = moss_zfs::VDEV_LABEL_START_SIZE as usize;
        let end = d1.as_slice().len() - (moss_zfs::VDEV_LABEL_END_SIZE as usize);
        let mut wiped = d1.as_slice().to_vec();
        wiped[start..end].fill(0x55);
        *d1 = VecDevice::new(wiped);
    }
    let heal = scrub_raidz_pool(&mut rz, true, &[]).expect("heal written m5b_raidz1");
    assert!(heal.is_clean(), "healed m5b_raidz1 scrub failed: {heal:?}");
    let tel = rz.telemetry().snapshot();
    assert!(tel.raidz_reconstructs > 0);
    assert!(tel.raidz_repairs > 0);
    assert!(tel.scrub_checksum_errors > 0);

    let pool = ZfsPool::open_with_probe(&rz, rz.leaf_probe().clone()).unwrap();
    let ds = pool.open_dataset("m5b_raidz1", DatasetKey::None).unwrap();
    let fs = ZplFilesystem::open(pool.device(), &ds).unwrap();
    let got = fs
        .read_file_all(fs.resolve_path("/moss_m5f_raidz1.txt", true).unwrap())
        .unwrap();
    assert_eq!(
        got,
        b"Written natively to OpenZFS RAIDZ1 by Moss-ZFS M5f!\nAppended in TXG 2.\n"
    );
}

/// A RAIDZ writer that cannot publish a TXG is retired, the same way a leaf
/// writer is. Later mutations stay refused and the last committed bytes remain.
///
/// The writer owns its vdev, so the failure is injected through a leaf flush
/// flag rather than by reaching into the disks. RAIDZ `flush` fails the TXG
/// when any healthy leaf flush fails, matching the VFS path that drops the
/// writer and keeps the last committed file.
#[test]
fn raidz_failed_writer_stays_retired_until_reopen() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use moss_zfs::{
        BlockDevice, BlockDeviceMut, DatasetKey, RaidzParity, RaidzVdev, VecDevice,
        ZfsDatasetWriter, ZfsError, ZfsPool, ZplFilesystem,
    };

    struct FaultInjectingLeaf {
        inner: VecDevice,
        fail_flush: Arc<AtomicBool>,
    }

    impl BlockDevice for FaultInjectingLeaf {
        fn size(&self) -> u64 {
            self.inner.size()
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ZfsError> {
            self.inner.read_at(offset, buf)
        }
    }

    impl BlockDeviceMut for FaultInjectingLeaf {
        fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), ZfsError> {
            self.inner.write_at(offset, data)
        }

        fn flush(&mut self) -> Result<(), ZfsError> {
            if self.fail_flush.load(Ordering::Relaxed) {
                return Err(ZfsError::IoError(-5));
            }
            self.inner.flush()
        }
    }

    for (parity, width) in [(RaidzParity::Raidz1, 3usize), (RaidzParity::Raidz2, 4usize)] {
        let disks = common::build_minimal_synthetic_raidz_pool(parity, width);
        let fail_flush = Arc::new(AtomicBool::new(false));
        let rz = RaidzVdev::open(
            disks
                .into_iter()
                .map(|b| {
                    Some(FaultInjectingLeaf {
                        inner: VecDevice::new(b),
                        fail_flush: Arc::clone(&fail_flush),
                    })
                })
                .collect(),
        )
        .expect("open synthetic RAIDZ");
        let mut writer = ZfsDatasetWriter::open(rz, "testpool").expect("open RAIDZ writer");
        let root = writer.root_ino();
        let ino = writer
            .create_file(root, "kept.txt", 0o644, 0, 0, b"committed\n")
            .unwrap();
        writer.commit_and_reopen().expect("first publication");

        fail_flush.store(true, Ordering::Relaxed);
        writer
            .write_file(ino, 0, b"lost-on-failed-publish")
            .unwrap();
        let Err(err) = writer.commit_and_reopen() else {
            panic!("a failed leaf flush cannot publish");
        };
        assert!(
            matches!(err, ZfsError::IoError(-5)),
            "{parity:?}: unexpected publish error {err:?}"
        );

        fail_flush.store(false, Ordering::Relaxed);
        let dev = writer.into_device();
        let probe = dev.leaf_probe().clone();
        let kept = {
            let pool = ZfsPool::open_with_probe(&dev, probe).expect("import last published pool");
            let ds = pool.open_dataset("testpool", DatasetKey::None).unwrap();
            let fs = ZplFilesystem::open(pool.device(), &ds).unwrap();
            fs.read_file_all(fs.resolve_path("/kept.txt", true).unwrap())
                .unwrap()
        };
        assert_eq!(kept, b"committed\n");
        let mut reopened = ZfsDatasetWriter::open(dev, "testpool").expect("reopen after failure");
        reopened
            .write_file(ino, 0, b"after remount\n")
            .expect("a fresh writer is not sticky");
        reopened
            .commit_and_reopen()
            .expect("a cleared leaf flush publishes again");
    }
}

#[test]
fn encrypted_raidz_scrub_checks_dataset_and_snapshot_keys() {
    use moss_zfs::{
        DatasetKey, RaidzParity, RaidzVdev, VecDevice, ZfsDatasetWriter, scrub_raidz_pool,
    };

    let key = DatasetKey::Raw(&[0x42; 32]);
    let wrong = DatasetKey::Raw(&[0xee; 32]);
    let disks = common::build_minimal_synthetic_encrypted_raidz_pool(RaidzParity::Raidz1, 3, key);
    let rz = RaidzVdev::open(disks.into_iter().map(|d| Some(VecDevice::new(d))).collect()).unwrap();
    let mut writer = ZfsDatasetWriter::open_with_key(rz, "testpool", key).unwrap();
    writer.create_snapshot("boot").unwrap();
    let mut rz = writer.into_device();

    assert!(scrub_raidz_pool(&mut rz, false, &[("testpool", wrong)]).is_err());
    for keys in [
        [("testpool", key), ("testpool@boot", wrong)],
        [("testpool@boot", wrong), ("testpool", key)],
    ] {
        assert!(scrub_raidz_pool(&mut rz, false, &keys).is_err());
    }
    let locked = scrub_raidz_pool(&mut rz, false, &[]).unwrap();
    assert!(!locked.is_clean());
    assert_eq!(locked.locked_objsets, 2);
    assert_eq!((locked.datasets_scanned, locked.snapshots_scanned), (0, 0));
    let unlocked = scrub_raidz_pool(&mut rz, false, &[("testpool", key)]).unwrap();
    assert!(unlocked.is_clean());
    assert_eq!(
        (unlocked.datasets_scanned, unlocked.snapshots_scanned),
        (1, 1)
    );
}

#[test]
fn oracle_m5h_encrypted_raidz1_and_raidz2_rw_cow_txg_clones_self_heal() {
    use moss_zfs::{
        DatasetKey, OnDiskCryptoKey, RaidzParity, RaidzVdev, VecDevice, ZfsDatasetWriter, ZfsPool,
        ZioReadContext, ZplFilesystem, scrub_pool_with_keys, scrub_raidz_pool,
    };

    // -------------------------------------------------------------------------
    // Part 1: 3-disk Encrypted RAIDZ1 (`DatasetKey::Raw`) RW CoW TXGs, sibling
    // clones (unique DSL_CRYPTO_IV), `change_key` epoch rotation, & self-heal.
    // -------------------------------------------------------------------------
    let key1 = [0x42u8; 32];
    let key2 = [0x84u8; 32];
    let wrong_key = [0xeeu8; 32];
    let rz1_disks = common::build_minimal_synthetic_encrypted_raidz_pool(
        RaidzParity::Raidz1,
        3,
        DatasetKey::Raw(&key1),
    );

    // Fail-closed before mutating anything on wrong or missing key.
    assert!(
        ZfsDatasetWriter::open_with_key(
            RaidzVdev::open(
                rz1_disks
                    .iter()
                    .map(|b| Some(VecDevice::new(b.clone())))
                    .collect()
            )
            .unwrap(),
            "testpool",
            DatasetKey::None,
        )
        .is_err()
    );
    assert!(
        ZfsDatasetWriter::open_with_key(
            RaidzVdev::open(
                rz1_disks
                    .iter()
                    .map(|b| Some(VecDevice::new(b.clone())))
                    .collect()
            )
            .unwrap(),
            "testpool",
            DatasetKey::Raw(&wrong_key),
        )
        .is_err()
    );

    let secret_marker = b"M5H-ENCRYPTED-RAIDZ1-SECRET-PAYLOAD!";
    let clone_marker = b"M5H-CLONE1-ENCRYPTED-LINEAGE!";
    let rz1 = RaidzVdev::open(
        rz1_disks
            .into_iter()
            .map(|b| Some(VecDevice::new(b)))
            .collect(),
    )
    .expect("open encrypted 3-disk RAIDZ1");
    let mut writer =
        ZfsDatasetWriter::open_with_key(rz1, "testpool", DatasetKey::Raw(&key1)).unwrap();
    assert!(writer.is_encrypted());
    assert_eq!(writer.key_epoch(), 1);

    let root = writer.root_ino();
    let dir = writer.create_dir(root, "vault", 0o700, 0, 0).unwrap();
    let mut large_enc = vec![0u8; 10_240];
    large_enc[..secret_marker.len()].copy_from_slice(secret_marker);
    for (i, b) in large_enc[secret_marker.len()..].iter_mut().enumerate() {
        *b = ((i * 31 + 7) & 0xff) as u8;
    }
    let fin = writer
        .create_file(dir, "secret.bin", 0o600, 0, 0, &large_enc)
        .unwrap();
    writer.commit_txg().unwrap();

    writer.create_snapshot("m5h_s1").unwrap();
    writer.create_clone("m5h_s1", "m5h_c1").unwrap();
    writer.create_clone("m5h_s1", "m5h_c2").unwrap();

    // Key rotation: Raw(key1) -> Passphrase -> Raw(key2)
    let kc1 = writer
        .change_key(DatasetKey::Passphrase(b"raidz1-m5h-pass"))
        .unwrap();
    assert_eq!(kc1.key_epoch, 2);
    assert_eq!(kc1.new_keyformat, 3);
    let kc2 = writer.change_key(DatasetKey::Raw(&key2)).unwrap();
    assert_eq!(kc2.key_epoch, 3);
    assert_eq!(kc2.new_keyformat, 1);
    assert_ne!(kc1.new_wrap_iv, kc2.new_wrap_iv);

    // Mutate encrypted clone `testpool/m5h_c1` (still wrapped with `key1`).
    let mut rz1 = writer.into_device();
    // Old root key must fail closed while rotated `key2` succeeds.
    assert!(
        ZfsDatasetWriter::open_with_key(
            RaidzVdev::open(
                (0..3)
                    .map(|i| Some(VecDevice::new(rz1.disk(i).unwrap().as_slice().to_vec())))
                    .collect()
            )
            .unwrap(),
            "testpool",
            DatasetKey::Raw(&key1),
        )
        .is_err()
    );
    {
        let mut clone_w =
            ZfsDatasetWriter::open_with_key(rz1, "testpool/m5h_c1", DatasetKey::Raw(&key1))
                .unwrap();
        let croot = clone_w.root_ino();
        clone_w
            .create_file(croot, "clone_note.txt", 0o600, 0, 0, clone_marker)
            .unwrap();
        clone_w.commit_txg().unwrap();
        rz1 = clone_w.into_device();
    }

    // Verify ciphertext differs from plaintext on every leaf disk (`zero plaintext fallback`).
    for idx in 0..3 {
        let raw_disk = rz1.disk(idx).unwrap().as_slice();
        assert!(
            !raw_disk
                .windows(secret_marker.len())
                .any(|w| w == secret_marker),
            "plaintext leaked onto leaf disk {idx}"
        );
    }

    // Verify DSL_CRYPTO_IV wrapping nonce separation across parent (`key2`) & sibling clones (`key1`).
    {
        let pool = ZfsPool::open_with_probe(&rz1, rz1.leaf_probe().clone()).unwrap();
        let mos_ctx = ZioReadContext::default();
        let d_root = pool
            .open_dataset("testpool", DatasetKey::Raw(&key2))
            .unwrap();
        let d_c1 = pool
            .open_dataset("testpool/m5h_c1", DatasetKey::Raw(&key1))
            .unwrap();
        let d_c2 = pool
            .open_dataset("testpool/m5h_c2", DatasetKey::Raw(&key1))
            .unwrap();
        let iv_root = OnDiskCryptoKey::load_for_dsl_dir(
            &rz1,
            pool.mos(),
            d_root.dsl_dataset.dir_obj,
            &mos_ctx,
        )
        .unwrap()
        .wrapped
        .iv;
        let iv_c1 =
            OnDiskCryptoKey::load_for_dsl_dir(&rz1, pool.mos(), d_c1.dsl_dataset.dir_obj, &mos_ctx)
                .unwrap()
                .wrapped
                .iv;
        let iv_c2 =
            OnDiskCryptoKey::load_for_dsl_dir(&rz1, pool.mos(), d_c2.dsl_dataset.dir_obj, &mos_ctx)
                .unwrap()
                .wrapped
                .iv;
        assert_ne!(iv_root, iv_c1);
        assert_ne!(iv_root, iv_c2);
        assert_ne!(iv_c1, iv_c2);
        assert_ne!(iv_root, kc1.new_wrap_iv);
        assert_eq!(iv_root, kc2.new_wrap_iv);
    }

    // Wipe disk 1 data region completely -> self-heal encrypted RAIDZ1 via scrub_raidz_pool!
    if let Some(d1) = rz1.disk_mut(1) {
        let start = moss_zfs::VDEV_LABEL_START_SIZE as usize;
        let end = d1.as_slice().len() - (moss_zfs::VDEV_LABEL_END_SIZE as usize);
        let mut wiped = d1.as_slice().to_vec();
        wiped[start..end].fill(0x5A);
        *d1 = VecDevice::new(wiped);
    }
    let keys_rz1 = [
        ("testpool", DatasetKey::Raw(&key2)),
        ("testpool/m5h_c1", DatasetKey::Raw(&key1)),
        ("testpool/m5h_c2", DatasetKey::Raw(&key1)),
    ];
    let heal1 = scrub_raidz_pool(&mut rz1, true, &keys_rz1).expect("heal encrypted RAIDZ1");
    assert!(heal1.repaired_bytes > 0);
    assert_eq!(heal1.unrecoverable_errors, 0);
    assert_eq!(heal1.io_errors, 0);
    let tel1 = rz1.telemetry().snapshot();
    assert!(tel1.raidz_reconstructs > 0);
    assert!(tel1.raidz_repairs > 0);

    // Re-scrub clean & read back files from root, snapshot, and clone.
    let rescrub1 = scrub_raidz_pool(&mut rz1, false, &keys_rz1).unwrap();
    assert!(
        rescrub1.is_clean(),
        "healed encrypted RAIDZ1 not clean: {rescrub1:?}"
    );
    let _ = fin;
    {
        let pool = ZfsPool::open_with_probe(&rz1, rz1.leaf_probe().clone()).unwrap();
        let ds_r = pool
            .open_dataset("testpool", DatasetKey::Raw(&key2))
            .unwrap();
        let fs_r = ZplFilesystem::open(pool.device(), &ds_r).unwrap();
        assert_eq!(
            fs_r.read_file_all(fs_r.resolve_path("/vault/secret.bin", true).unwrap())
                .unwrap(),
            large_enc
        );
        let ds_c = pool
            .open_dataset("testpool/m5h_c1", DatasetKey::Raw(&key1))
            .unwrap();
        let fs_c = ZplFilesystem::open(pool.device(), &ds_c).unwrap();
        assert_eq!(
            fs_c.read_file_all(fs_c.resolve_path("/clone_note.txt", true).unwrap())
                .unwrap(),
            clone_marker
        );
    }

    // -------------------------------------------------------------------------
    // Part 2: 4-disk Encrypted RAIDZ2 (`DatasetKey::Passphrase`) + Dual-Disk Failure
    // -------------------------------------------------------------------------
    let pass1 = b"moss-zfs-m5h-raidz2-pass1";
    let pass2 = b"moss-zfs-m5h-raidz2-pass2";
    let rz2_disks = common::build_minimal_synthetic_encrypted_raidz_pool(
        RaidzParity::Raidz2,
        4,
        DatasetKey::Passphrase(pass1),
    );
    let rz2 = RaidzVdev::open(
        rz2_disks
            .into_iter()
            .map(|b| Some(VecDevice::new(b)))
            .collect(),
    )
    .expect("open encrypted 4-disk RAIDZ2");
    let mut w2 =
        ZfsDatasetWriter::open_with_key(rz2, "testpool", DatasetKey::Passphrase(pass1)).unwrap();
    let r2 = w2.root_ino();
    w2.create_file(
        r2,
        "rz2_enc.txt",
        0o644,
        0,
        0,
        b"Encrypted RAIDZ2 M5h OK!\n",
    )
    .unwrap();
    w2.commit_txg().unwrap();
    w2.create_snapshot("rz2_snap").unwrap();
    w2.change_key(DatasetKey::Passphrase(pass2)).unwrap();
    let rz2 = w2.into_device();

    let mut rz2_final: Vec<Vec<u8>> = (0..4)
        .map(|i| rz2.disk(i).unwrap().as_slice().to_vec())
        .collect();
    // Destroy disk 0 (`None`) AND silently zero disk 2 data region (2 simultaneous failures!).
    let start = moss_zfs::VDEV_LABEL_START_SIZE as usize;
    let end = rz2_final[2].len() - (moss_zfs::VDEV_LABEL_END_SIZE as usize);
    rz2_final[2][start..end].fill(0);

    let mut deg_rz2 = RaidzVdev::open(vec![
        None,
        Some(VecDevice::new(rz2_final[1].clone())),
        Some(VecDevice::new(rz2_final[2].clone())),
        Some(VecDevice::new(rz2_final[3].clone())),
    ])
    .expect("open dual-degraded encrypted RAIDZ2");
    {
        let pool = ZfsPool::open_with_probe(&deg_rz2, deg_rz2.leaf_probe().clone()).unwrap();
        assert!(
            pool.open_dataset("testpool", DatasetKey::Passphrase(pass1))
                .is_err()
        );
        for spec in ["testpool", "testpool@rz2_snap"] {
            let ds = pool
                .open_dataset(spec, DatasetKey::Passphrase(pass2))
                .unwrap();
            let fs = ZplFilesystem::open(pool.device(), &ds).unwrap();
            assert_eq!(
                fs.read_file_all(fs.resolve_path("/rz2_enc.txt", true).unwrap())
                    .unwrap(),
                b"Encrypted RAIDZ2 M5h OK!\n"
            );
        }
    }
    let heal2 = scrub_raidz_pool(
        &mut deg_rz2,
        true,
        &[("testpool", DatasetKey::Passphrase(pass2))],
    )
    .expect("heal dual-degraded encrypted RAIDZ2");
    assert_eq!(heal2.unrecoverable_errors, 0);
    assert!(heal2.repaired_bytes > 0 || heal2.checksum_errors > 0);
    assert!(heal2.io_errors > 0);
    assert!(deg_rz2.telemetry().snapshot().raidz_reconstructs > 0);

    // -------------------------------------------------------------------------
    // Part 3: Live OpenZFS 2.4.5 `encraw.img` key rotation (`change_key`) + scrub
    // -------------------------------------------------------------------------
    let v2_dir = PathBuf::from("/tmp/curie-zfs-oracle-fixtures-v2");
    if v2_dir.join("encraw.img").is_file() {
        let orig_raw_key = std::fs::read(v2_dir.join("encrypted-raw.key")).unwrap();
        let encraw_bytes = std::fs::read(v2_dir.join("encraw.img")).unwrap();
        let rotated_key = [0x6du8; 32];
        let mut ew = ZfsDatasetWriter::open_with_key(
            VecDevice::new(encraw_bytes),
            "encraw",
            DatasetKey::Raw(&orig_raw_key),
        )
        .unwrap();
        let e_root = ew.root_ino();
        ew.create_file(
            e_root,
            "m5h_rotated.txt",
            0o600,
            0,
            0,
            b"OpenZFS 2.4.5 encraw rotated via change_key!\n",
        )
        .unwrap();
        let kc = ew.change_key(DatasetKey::Raw(&rotated_key)).unwrap();
        assert_eq!(kc.key_epoch, 2);
        let mut edev = ew.into_device();

        if let (Ok(out_img), Ok(out_key)) = (
            std::env::var("MOSS_ZFS_M5H_ENCRAW_OUT"),
            std::env::var("MOSS_ZFS_M5H_KEY_OUT"),
        ) {
            std::fs::write(&out_img, edev.as_slice()).unwrap();
            std::fs::write(&out_key, rotated_key).unwrap();
        }

        let sc = scrub_pool_with_keys(
            &mut edev,
            false,
            &[
                ("encraw", DatasetKey::Raw(&rotated_key)),
                ("encraw/child", DatasetKey::Raw(&orig_raw_key)),
            ],
        )
        .unwrap();
        assert!(sc.is_clean(), "rotated encraw scrub failed: {sc:?}");
        let pool = ZfsPool::open(moss_zfs::SliceDevice::new(edev.as_slice())).unwrap();
        assert!(
            pool.open_dataset("encraw", DatasetKey::Raw(&orig_raw_key))
                .is_err()
        );
        let ds = pool
            .open_dataset("encraw", DatasetKey::Raw(&rotated_key))
            .unwrap();
        let fs = ZplFilesystem::open(pool.device(), &ds).unwrap();
        assert_eq!(
            fs.read_file_all(fs.resolve_path("/m5h_rotated.txt", true).unwrap())
                .unwrap(),
            b"OpenZFS 2.4.5 encraw rotated via change_key!\n"
        );
    }
}

#[test]
fn oracle_m5i_snapshot_rollback_and_openzfs_zdb_oracle() {
    use moss_zfs::{
        DatasetKey, RaidzParity, RaidzVdev, SliceDevice, VecDevice, ZfsDatasetWriter, ZfsError,
        ZfsPool, ZplFilesystem, scrub_pool, scrub_pool_with_keys, scrub_raidz_pool,
    };
    use std::path::PathBuf;
    // 1. Plain dataset: non-recursive fail-closed past newer snap, recursive rollback +
    //    intermediate snap destruction + orphan cleanup + forward TXG + snapshot immutability.
    {
        let init = common::build_minimal_synthetic_pool();
        let mut w = ZfsDatasetWriter::open(VecDevice::new(init), "testpool").unwrap();
        let root = w.root_ino();
        let keep_ino = w
            .create_file(root, "keep.txt", 0o644, 0, 0, b"immutable_s1_payload\n")
            .unwrap();
        let s1 = w.create_snapshot("s1").unwrap();

        w.write_file(keep_ino, 0, b"overwritten_in_s2!!\n").unwrap();
        let pdir = w.create_dir(root, "orphan_dir", 0o755, 0, 0).unwrap();
        w.create_file(pdir, "orphan.bin", 0o644, 0, 0, &vec![0xc3u8; 4096])
            .unwrap();
        let _s2 = w.create_snapshot("s2").unwrap();
        w.create_file(root, "post_s2.txt", 0o644, 0, 0, b"post s2 orphan")
            .unwrap();
        w.commit_txg().unwrap();

        assert_eq!(
            w.rollback_to_snapshot("no_such_snap", false).unwrap_err(),
            ZfsError::SnapshotNotFound
        );
        assert!(w.rollback_to_snapshot("s1", false).is_err());

        let rb = w.rollback_to_snapshot("s1", true).unwrap();
        assert_eq!(rb.target_snap_obj, s1.snap_obj);
        assert_eq!(rb.destroyed_snapshots, 1);
        assert!(rb.freed_blocks > 0);

        // Subsequent forward writes after rollback must preserve s1 immutably.
        let r_after = w.root_ino();
        w.create_file(
            r_after,
            "forward.txt",
            0o644,
            0,
            0,
            b"post rollback forward\n",
        )
        .unwrap();
        w.create_snapshot("s3").unwrap();

        let mut dev = w.into_device();
        assert!(scrub_pool(&mut dev, false).unwrap().is_clean());
        let pool = ZfsPool::open(SliceDevice::new(dev.as_slice())).unwrap();
        let snaps = pool.list_snapshots("testpool").unwrap();
        let snap_names: Vec<&str> = snaps.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(snap_names, vec!["s1", "s3"]);
        assert!(pool.open_dataset("testpool@s2", DatasetKey::None).is_err());

        let ds_head = pool.open_dataset("testpool", DatasetKey::None).unwrap();
        let fs_head = ZplFilesystem::open(pool.device(), &ds_head).unwrap();
        assert_eq!(
            fs_head
                .read_file_all(fs_head.resolve_path("/keep.txt", true).unwrap())
                .unwrap(),
            b"immutable_s1_payload\n"
        );
        assert_eq!(
            fs_head
                .read_file_all(fs_head.resolve_path("/forward.txt", true).unwrap())
                .unwrap(),
            b"post rollback forward\n"
        );
        assert!(fs_head.resolve_path("/orphan_dir", true).is_err());
        assert!(fs_head.resolve_path("/post_s2.txt", true).is_err());

        let ds_s1 = pool.open_dataset("testpool@s1", DatasetKey::None).unwrap();
        let fs_s1 = ZplFilesystem::open(pool.device(), &ds_s1).unwrap();
        assert_eq!(
            fs_s1
                .read_file_all(fs_s1.resolve_path("/keep.txt", true).unwrap())
                .unwrap(),
            b"immutable_s1_payload\n"
        );
        assert!(fs_s1.resolve_path("/forward.txt", true).is_err());
    }

    // 2. Fail-closed clone protection: rollback past a snapshot with an active clone fails,
    //    while rollback to that cloned snapshot itself succeeds and preserves the clone.
    {
        let init = common::build_minimal_synthetic_pool();
        let mut w = ZfsDatasetWriter::open(VecDevice::new(init), "testpool").unwrap();
        let root = w.root_ino();
        w.create_file(root, "f1.txt", 0o644, 0, 0, b"v1").unwrap();
        w.create_snapshot("s1").unwrap();
        w.create_file(root, "f2.txt", 0o644, 0, 0, b"v2").unwrap();
        w.create_snapshot("s2").unwrap();
        w.create_clone("s2", "c2").unwrap();
        w.create_file(root, "f3.txt", 0o644, 0, 0, b"v3").unwrap();
        w.commit_txg().unwrap();

        assert!(w.rollback_to_snapshot("s1", true).is_err());
        let rb2 = w.rollback_to_snapshot("s2", false).unwrap();
        assert_eq!(rb2.destroyed_snapshots, 0);

        let mut dev = w.into_device();
        assert!(scrub_pool(&mut dev, false).unwrap().is_clean());
        let pool = ZfsPool::open(SliceDevice::new(dev.as_slice())).unwrap();
        let c2_ds = pool.open_dataset("testpool/c2", DatasetKey::None).unwrap();
        let c2_fs = ZplFilesystem::open(pool.device(), &c2_ds).unwrap();
        assert!(c2_fs.resolve_path("/f2.txt", true).is_ok());
        let h_ds = pool.open_dataset("testpool", DatasetKey::None).unwrap();
        let h_fs = ZplFilesystem::open(pool.device(), &h_ds).unwrap();
        assert!(h_fs.resolve_path("/f3.txt", true).is_err());
    }

    // 3. Encrypted dataset: rollback across change_key preserves new wrapping key & rejects old key.
    {
        let key1 = [0x19u8; 32];
        let key2 = [0x91u8; 32];
        let disks = common::build_minimal_synthetic_encrypted_raidz_pool(
            RaidzParity::Raidz1,
            3,
            DatasetKey::Raw(&key1),
        );
        let rz =
            RaidzVdev::open(disks.into_iter().map(|b| Some(VecDevice::new(b))).collect()).unwrap();
        let mut ew =
            ZfsDatasetWriter::open_with_key(rz, "testpool", DatasetKey::Raw(&key1)).unwrap();
        let root = ew.root_ino();
        ew.create_file(root, "secret_s1.txt", 0o600, 0, 0, b"secret s1\n")
            .unwrap();
        ew.create_snapshot("enc_s1").unwrap();
        ew.create_file(root, "secret_post.txt", 0o600, 0, 0, b"secret post\n")
            .unwrap();
        ew.change_key(DatasetKey::Raw(&key2)).unwrap();
        let rb = ew.rollback_to_snapshot("enc_s1", false).unwrap();
        assert_eq!(rb.destroyed_snapshots, 0);

        let mut rz_out = ew.into_device();
        let sc =
            scrub_raidz_pool(&mut rz_out, false, &[("testpool", DatasetKey::Raw(&key2))]).unwrap();
        assert!(sc.is_clean(), "encrypted RAIDZ1 rollback scrub: {sc:?}");
        let pool = ZfsPool::open_with_probe(&rz_out, rz_out.leaf_probe().clone()).unwrap();
        assert!(
            pool.open_dataset("testpool", DatasetKey::Raw(&key1))
                .is_err()
        );
        let ds = pool
            .open_dataset("testpool", DatasetKey::Raw(&key2))
            .unwrap();
        let fs = ZplFilesystem::open(pool.device(), &ds).unwrap();
        assert_eq!(
            fs.read_file_all(fs.resolve_path("/secret_s1.txt", true).unwrap())
                .unwrap(),
            b"secret s1\n"
        );
        assert!(fs.resolve_path("/secret_post.txt", true).is_err());
    }

    // 4. Live OpenZFS 2.4.5 images (`plain.img` + `encraw.img`) rollback + optional export for
    //    live OpenZFS `zdb -e -bbcc` / `zdb -e -d` / `curie-zfs-oracle verify`.
    let v2_dir = PathBuf::from("/tmp/curie-zfs-oracle-fixtures-v2");
    if v2_dir.join("plain.img").is_file() {
        let plain_bytes = std::fs::read(v2_dir.join("plain.img")).unwrap();
        let mut pw = ZfsDatasetWriter::open(VecDevice::new(plain_bytes), "plain").unwrap();
        let root = pw.root_ino();
        pw.create_file(root, "m5i_keep.txt", 0o644, 0, 0, b"OpenZFS plain s1\n")
            .unwrap();
        pw.create_snapshot("m5i_s1").unwrap();
        pw.create_file(root, "m5i_drop.txt", 0o644, 0, 0, &vec![0x5au8; 8192])
            .unwrap();
        pw.create_snapshot("m5i_s2").unwrap();
        pw.create_file(root, "m5i_drop2.txt", 0o644, 0, 0, b"drop2\n")
            .unwrap();
        pw.commit_txg().unwrap();

        assert!(pw.rollback_to_snapshot("m5i_s1", false).is_err());
        let rb = pw.rollback_to_snapshot("m5i_s1", true).unwrap();
        assert_eq!(rb.destroyed_snapshots, 1);
        let r2 = pw.root_ino();
        pw.create_file(r2, "m5i_forward.txt", 0o644, 0, 0, b"forward ok\n")
            .unwrap();
        pw.commit_txg().unwrap();
        let mut pdev = pw.into_device();
        if let Ok(out) = std::env::var("MOSS_ZFS_M5I_PLAIN_OUT") {
            std::fs::write(&out, pdev.as_slice()).unwrap();
        }
        assert!(scrub_pool(&mut pdev, false).unwrap().is_clean());
    }

    if v2_dir.join("encraw.img").is_file() {
        let orig_key = std::fs::read(v2_dir.join("encrypted-raw.key")).unwrap();
        let enc_bytes = std::fs::read(v2_dir.join("encraw.img")).unwrap();
        let rotated = [0x4eu8; 32];
        let mut ew = ZfsDatasetWriter::open_with_key(
            VecDevice::new(enc_bytes),
            "encraw",
            DatasetKey::Raw(&orig_key),
        )
        .unwrap();
        let root = ew.root_ino();
        ew.create_file(root, "m5i_enc_keep.txt", 0o600, 0, 0, b"OpenZFS enc s1\n")
            .unwrap();
        ew.create_snapshot("m5i_enc_s1").unwrap();
        ew.create_file(root, "m5i_enc_drop.txt", 0o600, 0, 0, &vec![0x7eu8; 8192])
            .unwrap();
        ew.create_snapshot("m5i_enc_s2").unwrap();
        ew.change_key(DatasetKey::Raw(&rotated)).unwrap();

        assert!(ew.rollback_to_snapshot("m5i_enc_s1", false).is_err());
        let rb = ew.rollback_to_snapshot("m5i_enc_s1", true).unwrap();
        assert_eq!(rb.destroyed_snapshots, 1);
        let mut edev = ew.into_device();
        if let (Ok(out_img), Ok(out_key)) = (
            std::env::var("MOSS_ZFS_M5I_ENCRAW_OUT"),
            std::env::var("MOSS_ZFS_M5I_KEY_OUT"),
        ) {
            std::fs::write(&out_img, edev.as_slice()).unwrap();
            std::fs::write(&out_key, rotated).unwrap();
        }
        let sc = scrub_pool_with_keys(
            &mut edev,
            false,
            &[
                ("encraw", DatasetKey::Raw(&rotated)),
                ("encraw/child", DatasetKey::Raw(&orig_key)),
            ],
        )
        .unwrap();
        assert!(sc.is_clean(), "encraw rollback scrub failed: {sc:?}");
    }
}

/// Synthetic wrapping key generated at test time; never persisted.
fn random_test_key() -> [u8; 32] {
    use std::io::Read;
    let mut key = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut key))
        .expect("read /dev/urandom");
    key
}

/// The VFS flush path (`commit_and_reopen`) must republish encrypted heads with the
/// retained wrapping key, for a nested child below the encryption root.
#[test]
fn encrypted_commit_and_reopen_nested_child() {
    use moss_zfs::{DatasetKey, VecDevice, ZfsDatasetWriter, ZfsPool, ZplFilesystem};

    let mut key = random_test_key();
    let image = common::build_encrypted_boot_pool(18, DatasetKey::Raw(&key));
    let mut w = ZfsDatasetWriter::open_with_key(
        VecDevice::new(image),
        "testpool/ROOT/curie",
        DatasetKey::Raw(&key),
    )
    .unwrap();
    assert!(w.is_encrypted());
    let root = w.root_ino();
    let ino = w
        .create_file(root, "sentinel", 0o600, 0, 0, b"enc-commit-1")
        .unwrap();
    let ds = w.commit_and_reopen().unwrap();
    assert!(ds.crypt_key.is_some());
    w.write_file(ino, 0, b"enc-commit-2").unwrap();
    w.commit_and_reopen().unwrap();

    let dev = w.into_device();
    let pool = ZfsPool::open(&dev).unwrap();
    assert!(
        pool.open_dataset("testpool/ROOT/curie", DatasetKey::None)
            .is_err()
    );
    let mut wrong = key;
    wrong[0] ^= 1;
    assert!(
        pool.open_dataset("testpool/ROOT/curie", DatasetKey::Raw(&wrong))
            .is_err()
    );
    let ds = pool
        .open_dataset("testpool/ROOT/curie", DatasetKey::Raw(&key))
        .unwrap();
    let fs = ZplFilesystem::open(&dev, &ds).unwrap();
    let ino = fs.resolve_path("/sentinel", true).unwrap();
    assert_eq!(fs.read_file_all(ino).unwrap(), b"enc-commit-2");
    key.fill(0);
}

/// Same, on a real OpenZFS 2.4.5 `aes-256-gcm` raw-key child dataset, when fixtures exist.
#[test]
fn encrypted_commit_and_reopen_openzfs_child() {
    use moss_zfs::{DatasetKey, VecDevice, ZfsDatasetWriter, ZfsPool, ZplFilesystem};

    let dir = PathBuf::from(
        std::env::var("MOSS_ZFS_ORACLE_DIR")
            .unwrap_or_else(|_| String::from("/tmp/curie-zfs-oracle-fixtures-v2")),
    );
    let Ok(image) = std::fs::read(dir.join("encraw.img")) else {
        eprintln!("skipping: no encraw.img in {}", dir.display());
        return;
    };
    let key = std::fs::read(dir.join("encrypted-raw.key")).unwrap();
    let mut w = ZfsDatasetWriter::open_with_key(
        VecDevice::new(image),
        "encraw/child",
        DatasetKey::Raw(&key),
    )
    .unwrap();
    let root = w.root_ino();
    w.create_file(
        root,
        "moss-enc-child",
        0o600,
        0,
        0,
        b"moss writable encrypted child\n",
    )
    .unwrap();
    w.commit_and_reopen().unwrap();
    let dev = w.into_device();
    if let Ok(out) = std::env::var("MOSS_ZFS_ENC_CHILD_OUT") {
        std::fs::write(out, dev.as_slice()).unwrap();
    }
    let pool = ZfsPool::open(&dev).unwrap();
    let ds = pool
        .open_dataset("encraw/child", DatasetKey::Raw(&key))
        .unwrap();
    let fs = ZplFilesystem::open(&dev, &ds).unwrap();
    let ino = fs.resolve_path("/moss-enc-child", true).unwrap();
    assert_eq!(
        fs.read_file_all(ino).unwrap(),
        b"moss writable encrypted child\n"
    );
}
