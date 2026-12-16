//! Live OpenZFS 2.4.5 oracle differential parity tests for `moss-zfs-simd`.
#![cfg(feature = "std")]

use std::path::PathBuf;

use moss_zfs::checksum::{
    ChecksumAlgorithm, fletcher4_byteswap, fletcher4_native, zio_checksum_blake3_native,
    zio_checksum_sha256,
};
use moss_zfs::{DatasetKey, FileDevice, ZfsPool, ZplFilesystem};
use moss_zfs_simd::{
    CpuSimdCaps, aes_gcm_decrypt_simd, aes_gcm_encrypt_simd, fletcher4_byteswap_simd,
    fletcher4_native_simd, zio_checksum_blake3_native_simd, zio_checksum_sha256_simd,
};

fn oracle_dir() -> Option<PathBuf> {
    let v2 = PathBuf::from("/tmp/curie-zfs-oracle-fixtures-v2");
    if v2.is_dir() {
        return Some(v2);
    }
    let v1 = PathBuf::from("/tmp/curie-zfs-oracle-fixtures");
    if v1.is_dir() { Some(v1) } else { None }
}

#[test]
fn simd_parity_on_real_openzfs_blocks() {
    let caps = CpuSimdCaps::detect();
    eprintln!("moss-zfs-simd detected host caps: {caps:?}");

    let Some(dir) = oracle_dir() else {
        return;
    };

    // 1. Verify Fletcher-4 & SHA-256 SIMD against real OpenZFS pool blocks (`plain.img`)
    {
        let pool = ZfsPool::open(FileDevice::open(dir.join("plain.img")).unwrap()).unwrap();
        let root_ds = pool.open_dataset("plain", DatasetKey::None).unwrap();
        let fs = ZplFilesystem::open(pool.device(), &root_ds).unwrap();
        let multi = fs
            .read_file_all(fs.resolve_path("/multi_block.bin", true).unwrap())
            .unwrap();
        assert_eq!(multi.len(), 300_000);

        assert_eq!(
            fletcher4_native_simd(&multi, caps).unwrap(),
            fletcher4_native(&multi).unwrap()
        );
        assert_eq!(
            fletcher4_byteswap_simd(&multi, caps).unwrap(),
            fletcher4_byteswap(&multi).unwrap()
        );
        assert_eq!(
            zio_checksum_sha256_simd(&multi, caps),
            zio_checksum_sha256(&multi)
        );
    }

    // 2. Verify keyed BLAKE3 16-way AVX-512F against real OpenZFS `compressed.img` checksum salt
    {
        let pool = ZfsPool::open(FileDevice::open(dir.join("compressed.img")).unwrap()).unwrap();
        let salt = pool
            .checksum_salt()
            .expect("compressed.img must have checksum_salt");
        let zstd_ds = pool
            .open_dataset("compressed/zstd", DatasetKey::None)
            .unwrap();
        let fs = ZplFilesystem::open(pool.device(), &zstd_ds).unwrap();
        let txt = fs
            .read_file_all(fs.resolve_path("/text_zstd.txt", true).unwrap())
            .unwrap();
        assert_eq!(txt.len(), 122_880);
        assert_eq!(
            zio_checksum_blake3_native_simd(&salt, &txt, caps),
            zio_checksum_blake3_native(&salt, &txt)
        );
        let _ = ChecksumAlgorithm::Blake3;
    }

    // 3. Verify VAES + PCLMULQDQ AES-256-GCM on real OpenZFS `encraw.img` decrypted payload
    {
        let raw_key = std::fs::read(dir.join("encrypted-raw.key")).unwrap();
        let pool = ZfsPool::open(FileDevice::open(dir.join("encraw.img")).unwrap()).unwrap();
        let child_ds = pool
            .open_dataset("encraw/child", DatasetKey::Raw(&raw_key))
            .unwrap();
        let fs = ZplFilesystem::open(pool.device(), &child_ds).unwrap();
        let secret = fs
            .read_file_all(fs.resolve_path("/child_secret.bin", true).unwrap())
            .unwrap();
        assert_eq!(secret.len(), 65_536);

        let iv = [0x24u8; 12];
        let mut ct = vec![0u8; secret.len()];
        let tag =
            aes_gcm_encrypt_simd(&raw_key, &iv, b"encraw/child", &secret, &mut ct, caps).unwrap();
        let mut pt = vec![0u8; secret.len()];
        aes_gcm_decrypt_simd(&raw_key, &iv, b"encraw/child", &ct, &tag, &mut pt, caps).unwrap();
        assert_eq!(pt, secret);
    }
}

#[test]
fn simd_accel_trait_drives_encrypted_txg_writer_and_reader() {
    use moss_zfs::{SliceDevice, VecDevice, ZfsDatasetWriter, scrub_pool_with_keys};
    use moss_zfs_simd::SimdAccel;

    let Some(dir) = oracle_dir() else {
        return;
    };
    let raw_key = std::fs::read(dir.join("encrypted-raw.key")).unwrap();
    let encraw_img = std::fs::read(dir.join("encraw.img")).unwrap();
    let accel = SimdAccel::detect();

    let payload: Vec<u8> = (0..16_384u32)
        .map(|i| (i.wrapping_mul(31) ^ 0xa7) as u8)
        .collect();

    let mut dev = {
        let mut writer = ZfsDatasetWriter::open_with_key(
            VecDevice::new(encraw_img),
            "encraw",
            DatasetKey::Raw(&raw_key),
        )
        .unwrap()
        .with_accel(accel);
        let root = writer.root_ino();
        let ino = writer
            .create_file(root, "simd_txg.bin", 0o644, 0, 0, &payload)
            .unwrap();
        writer.write_file(ino, 16_384, b"simd-tail").unwrap();
        writer.commit_txg().unwrap();
        writer.create_snapshot("simd_snap").unwrap();
        writer.create_clone("simd_snap", "simd_clone").unwrap();
        writer.into_device()
    };

    let mut expected = payload;
    expected.extend_from_slice(b"simd-tail");

    {
        let pool = ZfsPool::open(SliceDevice::new(dev.as_slice())).unwrap();
        let ds = pool
            .open_dataset("encraw/simd_clone", DatasetKey::Raw(&raw_key))
            .unwrap();
        let fs = ZplFilesystem::open(pool.device(), &ds).unwrap();
        let ino = fs.resolve_path("/simd_txg.bin", true).unwrap();
        assert_eq!(fs.read_file_all(ino).unwrap(), expected);
    }

    let report = scrub_pool_with_keys(
        &mut dev,
        false,
        &[
            ("encraw", DatasetKey::Raw(&raw_key)),
            ("encraw@simd_snap", DatasetKey::Raw(&raw_key)),
            ("encraw/simd_clone", DatasetKey::Raw(&raw_key)),
            ("encraw/child", DatasetKey::Raw(&raw_key)),
        ],
    )
    .unwrap();
    assert!(
        report.is_clean(),
        "SIMD encrypted TXG scrub errors: {report:?}"
    );
}
