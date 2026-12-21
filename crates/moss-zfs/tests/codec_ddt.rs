//! Integration tests for `crates/moss-zfs/src/codec_ddt.rs`.
//!
//! Includes `../src/codec_ddt.rs` directly so Wave 18 Track `18L3` stays
//! strictly disjoint from `crates/moss-zfs/src/lib.rs` until `18M` wires
//! `pub mod codec_ddt;`.

#![forbid(unsafe_code)]

extern crate alloc;

pub use moss_zfs::{blkptr, checksum, compress, error};

#[path = "../src/codec_ddt.rs"]
pub mod codec_ddt;

use codec_ddt::{
    CHECKSUM_MATRIX, CompressionSpec, DDT_ENTRY_SIZE, DDT_KEY_SIZE, DDT_PHYS_SIZE, DDT_PHYS_TYPES,
    DdtClass, DdtEntry, DdtHistogram, DdtKey, DdtPhys, DdtPhysSlot, DdtRemoveOutcome, DdtTable,
    DdtWriteOutcome, ZFS_ZSTD_HEADER_VERSION, ZstdLevel, compress_block, compute_matrix_checksum,
    crc32_ieee, decompress_block, encode_zfs_zstd_header, is_dedup_strong, lz4_compress_block,
    parse_zstd_level_meta, sha512_256_digest, skein512_256_digest, zfs_gzip_compress_level,
    zfs_gzip_decompress, zfs_lz4_compress, zfs_zle_compress, zfs_zstd_compress_level,
    zio_checksum_sha512_256, zio_checksum_skein,
};
use moss_zfs::blkptr::{CompressionAlgo, Dva};
use moss_zfs::checksum::{ChecksumAlgorithm, Endianness, ZioCksum};
use moss_zfs::compress::{lz4_decompress_block, zfs_lz4_decompress, zfs_zle_decompress};
use moss_zfs::error::ZfsError;

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[test]
fn compression_spec_matrix_roundtrip_and_invalid() {
    let cases = [
        ("inherit", CompressionAlgo::Inherit, "inherit", None),
        ("on", CompressionAlgo::On, "on", None),
        ("off", CompressionAlgo::Off, "off", None),
        ("lzjb", CompressionAlgo::Lzjb, "lzjb", None),
        ("empty", CompressionAlgo::Empty, "empty", None),
        ("zle", CompressionAlgo::Zle, "zle", None),
        ("lz4", CompressionAlgo::Lz4, "lz4", None),
        ("gzip", CompressionAlgo::Gzip6, "gzip", None),
        ("gzip-1", CompressionAlgo::Gzip1, "gzip-1", None),
        ("gzip-6", CompressionAlgo::Gzip6, "gzip", None),
        ("gzip-9", CompressionAlgo::Gzip9, "gzip-9", None),
        ("zstd", CompressionAlgo::Zstd, "zstd", Some(3)),
        ("zstd-1", CompressionAlgo::Zstd, "zstd-1", Some(1)),
        ("zstd-3", CompressionAlgo::Zstd, "zstd", Some(3)),
        ("zstd-19", CompressionAlgo::Zstd, "zstd-19", Some(19)),
        ("zstd-fast", CompressionAlgo::Zstd, "zstd-fast-1", Some(103)),
        (
            "zstd-fast-1",
            CompressionAlgo::Zstd,
            "zstd-fast-1",
            Some(103),
        ),
        (
            "zstd-fast-10",
            CompressionAlgo::Zstd,
            "zstd-fast-10",
            Some(112),
        ),
        (
            "zstd-fast-20",
            CompressionAlgo::Zstd,
            "zstd-fast-20",
            Some(113),
        ),
        (
            "zstd-fast-100",
            CompressionAlgo::Zstd,
            "zstd-fast-100",
            Some(121),
        ),
        (
            "zstd-fast-500",
            CompressionAlgo::Zstd,
            "zstd-fast-500",
            Some(122),
        ),
        (
            "zstd-fast-1000",
            CompressionAlgo::Zstd,
            "zstd-fast-1000",
            Some(123),
        ),
    ];
    for (input, algo, canon, zcode) in cases {
        let spec = CompressionSpec::parse(input).unwrap();
        assert_eq!(spec.algo(), algo, "algo for {input}");
        assert_eq!(spec.as_str(), canon, "canon for {input}");
        assert_eq!(spec.zstd_level_code(), zcode, "zcode for {input}");
        let back = CompressionSpec::from_algo_and_level(algo, zcode);
        assert_eq!(back, spec, "roundtrip for {input}");
    }

    for bad in [
        "",
        "gzip-0",
        "gzip-10",
        "zstd-0",
        "zstd-20",
        "zstd-fast-0",
        "zstd-fast-15",
        "zstd-fast-200",
        "brotli",
    ] {
        assert!(
            CompressionSpec::parse(bad).is_err(),
            "expected error for {bad}"
        );
    }
    assert!(ZstdLevel::normal(0).is_none());
    assert!(ZstdLevel::normal(20).is_none());
    assert!(ZstdLevel::fast(11).is_none());
}

#[test]
fn zle_lz4_zstd_gzip_roundtrips() {
    // 1. ZLE (zeros + literals + mixed)
    let mut zle_src = vec![0u8; 600];
    zle_src[10..15].copy_from_slice(b"hello");
    zle_src[300..380].fill(0x5a);
    let zle_enc = zfs_zle_compress(&zle_src);
    assert!(zle_enc.len() < zle_src.len());
    let mut zle_dec = vec![0u8; zle_src.len()];
    zfs_zle_decompress(&zle_enc, &mut zle_dec).unwrap();
    assert_eq!(zle_dec, zle_src);

    // 2. LZ4 (empty, short, repetitive, multi-KB)
    assert!(lz4_compress_block(&[]).is_empty());
    let short = b"short!";
    let short_enc = lz4_compress_block(short);
    let mut short_dec = vec![0u8; short.len()];
    assert_eq!(
        lz4_decompress_block(&short_enc, &mut short_dec).unwrap(),
        short.len()
    );
    assert_eq!(short_dec, short);

    let pattern = b"OpenZFS-LZ4-roundtrip-block-pattern!0123456789";
    let mut lz4_src = Vec::new();
    for _ in 0..100 {
        lz4_src.extend_from_slice(pattern);
    }
    let lz4_enc = zfs_lz4_compress(&lz4_src);
    assert!(lz4_enc.len() < lz4_src.len() / 5);
    let mut lz4_dec = vec![0u8; lz4_src.len()];
    zfs_lz4_decompress(&lz4_enc, &mut lz4_dec).unwrap();
    assert_eq!(lz4_dec, lz4_src);

    // 3. ZSTD across normal and fast levels + RLE uniform + multi-chunk > 128 KiB
    let levels = [
        ZstdLevel::normal(1).unwrap(),
        ZstdLevel::DEFAULT,
        ZstdLevel::normal(19).unwrap(),
        ZstdLevel::fast(1).unwrap(),
        ZstdLevel::fast(20).unwrap(),
        ZstdLevel::fast(1000).unwrap(),
    ];
    let uniform = vec![0x42u8; 4096];
    for level in levels {
        let enc = zfs_zstd_compress_level(&uniform, level);
        assert!(enc.len() < 32, "uniform RLE block must stay tiny");
        let (meta, parsed_level) = parse_zstd_level_meta(&enc).unwrap();
        assert_eq!(meta.version, ZFS_ZSTD_HEADER_VERSION);
        assert_eq!(parsed_level, Some(level));
        let dec = decompress_block(CompressionAlgo::Zstd, &enc, uniform.len()).unwrap();
        assert_eq!(dec, uniform);
    }
    let big_len = 130 * 1024;
    let big: Vec<u8> = (0usize..big_len)
        .map(|i| (i.wrapping_mul(37)) as u8)
        .collect();
    let big_enc = zfs_zstd_compress_level(&big, ZstdLevel::normal(6).unwrap());
    let big_dec = decompress_block(CompressionAlgo::Zstd, &big_enc, big.len()).unwrap();
    assert_eq!(big_dec, big);
    let empty_zstd = zfs_zstd_compress_level(&[], ZstdLevel::DEFAULT);
    assert_eq!(
        decompress_block(CompressionAlgo::Zstd, &empty_zstd, 0).unwrap(),
        Vec::<u8>::new()
    );
    let _ = encode_zfs_zstd_header(12, ZstdLevel::DEFAULT, ZFS_ZSTD_HEADER_VERSION);

    // 4. GZIP across levels 1..=9 + multi-chunk (> 65535B) + integrity failures
    assert_eq!(crc32_ieee(b"123456789"), 0xcbf4_3926);
    assert!(zfs_gzip_compress_level(b"x", 0).is_err());
    assert!(zfs_gzip_compress_level(b"x", 10).is_err());
    let gz_empty = zfs_gzip_compress_level(&[], 6).unwrap();
    assert_eq!(zfs_gzip_decompress(&gz_empty, 0).unwrap(), Vec::<u8>::new());
    let multi_gz: Vec<u8> = (0..70_000).map(|i| (i & 0xff) as u8).collect();
    for level in 1..=9u8 {
        let enc = zfs_gzip_compress_level(&multi_gz, level).unwrap();
        let dec = zfs_gzip_decompress(&enc, multi_gz.len()).unwrap();
        assert_eq!(dec, multi_gz);
    }
    let mut bad_crc = zfs_gzip_compress_level(b"checksum check", 6).unwrap();
    let last = bad_crc.len() - 8;
    bad_crc[last] ^= 0xff;
    assert!(zfs_gzip_decompress(&bad_crc, 14).is_err());
    let mut bad_magic = zfs_gzip_compress_level(b"magic", 1).unwrap();
    bad_magic[0] = 0x00;
    assert!(zfs_gzip_decompress(&bad_magic, 5).is_err());
    let mut bad_nlen = zfs_gzip_compress_level(b"nlen", 9).unwrap();
    bad_nlen[13] ^= 0x01;
    assert!(zfs_gzip_decompress(&bad_nlen, 4).is_err());
}

#[test]
fn compress_block_empty_collapse_and_incompressible_fallback() {
    let zeros = vec![0u8; 4096];
    let collapsed = compress_block(CompressionSpec::Lz4, &zeros).unwrap();
    assert_eq!(collapsed.algo, CompressionAlgo::Empty);
    assert_eq!(collapsed.psize, 0);
    assert_eq!(
        decompress_block(collapsed.algo, &collapsed.data, collapsed.lsize).unwrap(),
        zeros
    );

    // Pseudo-random incompressible bytes fall back to CompressionAlgo::Off.
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut noise = vec![0u8; 512];
    for byte in &mut noise {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        *byte = (state >> 33) as u8;
    }
    let fallback = compress_block(CompressionSpec::Gzip(6), &noise).unwrap();
    assert_eq!(fallback.algo, CompressionAlgo::Off);
    assert_eq!(fallback.psize, noise.len());
    assert_eq!(
        decompress_block(fallback.algo, &fallback.data, fallback.lsize).unwrap(),
        noise
    );

    assert_eq!(
        compress_block(CompressionSpec::Lzjb, &noise),
        Err(ZfsError::UnsupportedCompression(
            CompressionAlgo::Lzjb as u8
        ))
    );
}

#[test]
fn checksum_matrix_kats_and_edonr_honesty() {
    // FIPS 180-4 SHA-512/256 KATs (verified with Python hashlib sha512_256).
    assert_eq!(
        to_hex(&sha512_256_digest(b"")),
        "c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a"
    );
    assert_eq!(
        to_hex(&sha512_256_digest(b"abc")),
        "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23"
    );
    // Multi-block padding boundary (112 bytes and 128 bytes).
    let b112 = vec![0x61u8; 112];
    assert_ne!(
        zio_checksum_sha512_256(&b112),
        zio_checksum_sha512_256(&b112[..111])
    );
    assert_eq!(
        compute_matrix_checksum(ChecksumAlgorithm::Sha512, Endianness::Little, b"abc", None)
            .unwrap(),
        zio_checksum_sha512_256(b"abc")
    );

    // Skein 1.3 Skein-512-256 official empty-string KAT.
    assert_eq!(
        to_hex(&skein512_256_digest(None, b"")),
        "39ccc4554a8b31853b9de7a1fe638a24cce6b35a55f2431009e18780335d2621"
    );
    let salt_a = [0x11u8; 32];
    let salt_b = [0x22u8; 32];
    let payload = [0xa5u8; 512];
    let sk_a = compute_matrix_checksum(
        ChecksumAlgorithm::Skein,
        Endianness::Little,
        &payload,
        Some(&salt_a),
    )
    .unwrap();
    let sk_b = compute_matrix_checksum(
        ChecksumAlgorithm::Skein,
        Endianness::Little,
        &payload,
        Some(&salt_b),
    )
    .unwrap();
    assert_ne!(sk_a, sk_b);
    assert_eq!(
        sk_a,
        zio_checksum_skein(Some(&salt_a), &payload, Endianness::Little)
    );
    assert_eq!(
        compute_matrix_checksum(ChecksumAlgorithm::Skein, Endianness::Little, &payload, None),
        Err(ZfsError::MissingChecksumSalt)
    );

    // Existing algorithms route cleanly through compute_matrix_checksum.
    for algo in [
        ChecksumAlgorithm::Off,
        ChecksumAlgorithm::NoParity,
        ChecksumAlgorithm::Fletcher2,
        ChecksumAlgorithm::Fletcher4,
        ChecksumAlgorithm::Sha256,
        ChecksumAlgorithm::Blake3,
    ] {
        let res = compute_matrix_checksum(algo, Endianness::Little, &payload, Some(&salt_a));
        assert!(res.is_ok(), "{algo:?} failed: {res:?}");
    }

    // Edon-R is honestly marked unimplemented while keeping matrix/dedup metadata intact.
    assert_eq!(
        compute_matrix_checksum(
            ChecksumAlgorithm::Edonr,
            Endianness::Little,
            &payload,
            Some(&salt_a)
        ),
        Err(ZfsError::UnsupportedChecksum(
            ChecksumAlgorithm::Edonr as u8
        ))
    );
    let edonr = CHECKSUM_MATRIX
        .iter()
        .find(|e| e.algo == ChecksumAlgorithm::Edonr)
        .unwrap();
    assert!(!edonr.digest_implemented);
    assert!(edonr.dedup_capable);
    assert!(edonr.salted);
    assert!(is_dedup_strong(ChecksumAlgorithm::Edonr));
    assert!(!is_dedup_strong(ChecksumAlgorithm::Fletcher4));
}

#[test]
fn ddt_entry_codec_histogram_and_accounting() {
    assert_eq!(DDT_KEY_SIZE, 40);
    assert_eq!(DDT_PHYS_SIZE, 64);
    assert_eq!(DDT_ENTRY_SIZE, 296);

    let key = DdtKey::from_byte_sizes(
        ZioCksum::new([1, 2, 3, 4]),
        4096,
        1024,
        CompressionAlgo::Zstd,
        true,
    )
    .unwrap();
    // OpenZFS include/sys/ddt.h:111-125 exact bit layout verification.
    assert_eq!(key.prop & 0xffff, (4096 >> 9) - 1);
    assert_eq!((key.prop >> 16) & 0xffff, (1024 >> 9) - 1);
    assert_eq!((key.prop >> 32) & 0x7f, CompressionAlgo::Zstd as u64);
    assert_eq!((key.prop >> 39) & 1, 1);
    assert_eq!(key.prop >> 40, 0);
    assert_eq!(key.compression(), Some(CompressionAlgo::Zstd));
    assert!(key.encrypted());
    assert!(
        DdtKey::from_byte_sizes(ZioCksum::zero(), 0, 512, CompressionAlgo::Off, false).is_err()
    );
    assert!(
        DdtKey::from_byte_sizes(ZioCksum::zero(), 513, 512, CompressionAlgo::Off, false).is_err()
    );
    let mut entry = DdtEntry {
        key,
        phys: [DdtPhys::default(); DDT_PHYS_TYPES],
    };
    entry.phys[DdtPhysSlot::Single as usize] = DdtPhys {
        dvas: [
            Dva { words: [10, 20] },
            Dva { words: [0, 0] },
            Dva { words: [0, 0] },
        ],
        refcnt: 3,
        phys_birth: 42,
    };
    assert_eq!(entry.class(), DdtClass::Duplicate);

    for endian in [Endianness::Little, Endianness::Big] {
        let bytes = entry.to_bytes(endian);
        let decoded = DdtEntry::from_bytes(&bytes, endian).unwrap();
        assert_eq!(decoded, entry);
        assert_eq!(decoded.key.lsize(), 4096);
        assert_eq!(decoded.key.psize(), 1024);
        assert_eq!(decoded.key.compression(), Some(CompressionAlgo::Zstd));
        assert!(decoded.key.encrypted());
    }
    assert!(DdtEntry::from_bytes(&[0u8; 16], Endianness::Little).is_err());

    // Logarithmic histogram bucket mapping.
    assert_eq!(DdtHistogram::bucket_for_refcnt(0), None);
    assert_eq!(DdtHistogram::bucket_for_refcnt(1), Some(0));
    assert_eq!(DdtHistogram::bucket_for_refcnt(2), Some(1));
    assert_eq!(DdtHistogram::bucket_for_refcnt(3), Some(1));
    assert_eq!(DdtHistogram::bucket_for_refcnt(4), Some(2));
    assert_eq!(DdtHistogram::bucket_for_refcnt(1024), Some(10));
    assert_eq!(DdtHistogram::bucket_for_refcnt(u64::MAX), Some(63));

    // DDT write / dedup=verify collision / refcnt-gated free lifecycle.
    let mut table = DdtTable::new();
    let k1 = DdtKey::new(
        zio_checksum_sha512_256(b"payload-A"),
        4096,
        512,
        CompressionAlgo::Lz4,
        false,
    );
    let k2 = DdtKey::new(
        zio_checksum_sha512_256(b"payload-B"),
        8192,
        1024,
        CompressionAlgo::Zstd,
        false,
    );
    let dva1 = Dva { words: [100, 200] };
    let dva2 = Dva { words: [300, 400] };

    assert_eq!(
        table
            .insert_or_dedup(k1, DdtPhysSlot::Single, dva1, 4096, 10, Some(b"payload-A"))
            .unwrap(),
        DdtWriteOutcome::Inserted {
            dva: dva1,
            refcnt: 1
        }
    );
    assert_eq!(
        table
            .insert_or_dedup(k1, DdtPhysSlot::Single, dva1, 4096, 11, Some(b"payload-A"))
            .unwrap(),
        DdtWriteOutcome::Deduplicated {
            dva: dva1,
            refcnt: 2
        }
    );
    // Simulated hash collision under dedup=verify must NOT bump refcnt.
    assert_eq!(
        table
            .insert_or_dedup(k1, DdtPhysSlot::Single, dva2, 4096, 12, Some(b"COLLISION"))
            .unwrap(),
        DdtWriteOutcome::CollisionFallback
    );
    assert_eq!(table.lookup(&k1).unwrap().total_refcnt(), 2);

    assert_eq!(
        table
            .insert_or_dedup(k2, DdtPhysSlot::Ditto, dva2, 8192, 13, None)
            .unwrap(),
        DdtWriteOutcome::Inserted {
            dva: dva2,
            refcnt: 1
        }
    );
    assert_eq!(table.lookup(&k2).unwrap().class(), DdtClass::Ditto);

    let stats = table.stats();
    assert_eq!(stats.unique_blocks, 2);
    assert_eq!(stats.referenced_blocks, 3);
    assert_eq!(stats.allocated_dsize, 12_288);
    assert_eq!(stats.referenced_dsize, 16_384);
    assert_eq!(stats.saved_dsize_bytes(), 4096);
    assert_eq!(stats.dedup_ratio_x100(), 133);
    assert_eq!(stats.verify_collisions, 1);
    assert_eq!(stats.class_counts[DdtClass::Ditto as usize], 1);
    assert_eq!(stats.class_counts[DdtClass::Duplicate as usize], 1);
    assert_eq!(stats.class_counts[DdtClass::Unique as usize], 0);

    let hist = table.histogram();
    assert_eq!(hist.total_blocks(), 2);
    assert_eq!(hist.total_allocated_dsize(), 12_288);
    assert_eq!(hist.bins[0].blocks, 1); // refcnt = 1 (k2)
    assert_eq!(hist.bins[1].blocks, 1); // refcnt = 2 (k1)

    // Refcount-gated free: first remove on k1 must NOT free.
    assert_eq!(
        table.remove(&k1, DdtPhysSlot::Single).unwrap(),
        DdtRemoveOutcome::Decremented { refcnt: 1 }
    );
    assert_eq!(
        table.remove(&k1, DdtPhysSlot::Single).unwrap(),
        DdtRemoveOutcome::Freed {
            dva: dva1,
            dsize: 4096
        }
    );
    assert!(table.remove(&k1, DdtPhysSlot::Single).is_err());
    assert_eq!(
        table.remove(&k2, DdtPhysSlot::Ditto).unwrap(),
        DdtRemoveOutcome::Freed {
            dva: dva2,
            dsize: 8192
        }
    );
    assert!(table.is_empty());
}
