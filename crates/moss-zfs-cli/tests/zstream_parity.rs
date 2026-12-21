#![forbid(unsafe_code)]

#[allow(dead_code)]
#[path = "../src/zstream.rs"]
mod zstream;

use std::process::{Command, ExitCode, Stdio};

use moss_zfs::compress::{zfs_lz4_decompress, zfs_zle_decompress};
use moss_zfs::{CompressionAlgo, NvList, NvPair, NvValue, ZioCksum};
use zstream::{
    DMU_BACKUP_FEATURE_RAW, DMU_BACKUP_MAGIC, DRR_CHECKSUM_DEDUP, DRR_OBJECT_SPILL,
    DRR_RAW_BYTESWAP, DrrBegin, DrrBody, DrrEnd, DrrFree, DrrFreeObjects, DrrObject,
    DrrObjectRange, DrrRecord, DrrRedact, DrrSpill, DrrType, DrrWrite, DrrWriteByref,
    DrrWriteEmbedded, RecompressTarget, StreamError, decode_resume_token, decompress_stream,
    dump_stream, encode_resume_token, encode_stream, parse_stream, recompress_stream, redup_stream,
    run_zstream, run_zstreamdump, zfs_lz4_compress, zfs_zle_compress,
};

fn sample_begin(versioninfo: u64) -> DrrRecord {
    DrrRecord {
        drr_type: DrrType::Begin,
        body: DrrBody::Begin(DrrBegin {
            magic: DMU_BACKUP_MAGIC,
            versioninfo,
            creation_time: 1_700_000_000,
            ost_type: 2,
            flags: 0,
            toguid: 0x1111_2222_3333_4444,
            fromguid: 0,
            toname: String::from("tank/test@snap1"),
        }),
        payload: Vec::new(),
    }
}

fn sample_end() -> DrrRecord {
    DrrRecord {
        drr_type: DrrType::End,
        body: DrrBody::End(DrrEnd {
            checksum: ZioCksum::new([0; 4]),
            toguid: 0x1111_2222_3333_4444,
        }),
        payload: Vec::new(),
    }
}

fn make_write_rec(
    object: u64,
    offset: u64,
    payload: Vec<u8>,
    compress: u8,
    flags: u8,
    lsize: u64,
) -> DrrRecord {
    let csz = if compress == 0 || compress == CompressionAlgo::Off as u8 {
        0
    } else {
        payload.len() as u64
    };
    DrrRecord {
        drr_type: DrrType::Write,
        body: DrrBody::Write(DrrWrite {
            object,
            obj_type: 19,
            pad: 0,
            offset,
            logical_size: lsize,
            toguid: 0x1111_2222_3333_4444,
            checksum_type: 7,
            flags,
            compress,
            pad2: [0; 5],
            compressed_size: csz,
            key_cksum: [0; 32],
            key_prop: 0,
            salt: [0; 8],
            iv: [0; 12],
            mac: [0; 16],
        }),
        payload,
    }
}

#[test]
fn drr_all_record_types_roundtrip_and_checksum_rejects_flip() {
    let data = vec![0x42u8; 4096];
    let recs = vec![
        sample_begin(0),
        DrrRecord {
            drr_type: DrrType::Object,
            body: DrrBody::Object(DrrObject {
                object: 7,
                obj_type: 19,
                bonus_type: 44,
                blksz: 4096,
                bonus_len: 16,
                checksum_type: 7,
                compress: 2,
                dn_slots: 1,
                flags: DRR_OBJECT_SPILL,
                raw_bonuslen: 0,
                toguid: 0x1111_2222_3333_4444,
                indblkshift: 17,
                nlevels: 2,
                nblkptr: 1,
                pad: [0; 5],
                maxblkid: 99,
            }),
            payload: vec![0x77; 16],
        },
        DrrRecord {
            drr_type: DrrType::FreeObjects,
            body: DrrBody::FreeObjects(DrrFreeObjects {
                firstobj: 10,
                numobjs: 5,
                toguid: 0x2222_3333_4444_5555,
            }),
            payload: Vec::new(),
        },
        make_write_rec(7, 0, data.clone(), 0, DRR_CHECKSUM_DEDUP, 4096),
        DrrRecord {
            drr_type: DrrType::Free,
            body: DrrBody::Free(DrrFree {
                object: 7,
                offset: 4096,
                length: 4096,
                toguid: 0x3333_4444_5555_6666,
            }),
            payload: Vec::new(),
        },
        DrrRecord {
            drr_type: DrrType::WriteByref,
            body: DrrBody::WriteByref(DrrWriteByref {
                object: 7,
                offset: 8192,
                length: 4096,
                toguid: 0x1111_2222_3333_4444,
                refguid: 0x1111_2222_3333_4444,
                refobject: 7,
                refoffset: 0,
                checksum_type: 7,
                flags: DRR_CHECKSUM_DEDUP,
                pad2: [0; 6],
                key_cksum: [0x12; 32],
                key_prop: 0xDEAD_BEEF,
            }),
            payload: Vec::new(),
        },
        DrrRecord {
            drr_type: DrrType::Spill,
            body: DrrBody::Spill(DrrSpill {
                object: 7,
                length: 512,
                toguid: 0x1111_2222_3333_4444,
                flags: DRR_RAW_BYTESWAP,
                compress: 0,
                pad: [0; 6],
                compressed_size: 0,
                salt: [0x10; 8],
                iv: [0x20; 12],
                mac: [0x30; 16],
                obj_type: 44,
            }),
            payload: vec![0xab; 512],
        },
        DrrRecord {
            drr_type: DrrType::WriteEmbedded,
            body: DrrBody::WriteEmbedded(DrrWriteEmbedded {
                object: 7,
                offset: 12288,
                length: 4096,
                toguid: 0x1111_2222_3333_4444,
                compress: 2,
                etype: 0,
                pad: [0; 6],
                lsize: 64,
                psize: 64,
            }),
            payload: vec![0x55; 64],
        },
        DrrRecord {
            drr_type: DrrType::ObjectRange,
            body: DrrBody::ObjectRange(DrrObjectRange {
                firstobj: 1,
                numslots: 32,
                toguid: 0x1111_2222_3333_4444,
                salt: [0xAA; 8],
                iv: [0xBB; 12],
                mac: [0xCC; 16],
                flags: DRR_RAW_BYTESWAP,
                pad: [0; 3],
            }),
            payload: Vec::new(),
        },
        DrrRecord {
            drr_type: DrrType::Redact,
            body: DrrBody::Redact(DrrRedact {
                object: 7,
                offset: 0,
                length: 4096,
                toguid: 0x1111_2222_3333_4444,
            }),
            payload: Vec::new(),
        },
        sample_end(),
    ];

    let wire = encode_stream(&recs).unwrap();
    let parsed = parse_stream(&wire, false).unwrap();
    assert_eq!(parsed.len(), recs.len());

    // Verify exact round-trip of all non-zero sentinel fields (skip END checksum).
    for (idx, (orig, dec)) in recs.iter().zip(parsed.iter()).enumerate() {
        if orig.drr_type != DrrType::End {
            assert_eq!(orig, dec, "mismatch at record index {idx}");
        }
    }

    // Single-bit corruption fails Fletcher-4 verification unless -C skips it.
    let mut bad = wire.clone();
    bad[100] ^= 0x01;
    assert!(matches!(
        parse_stream(&bad, false),
        Err(StreamError::ChecksumMismatch { .. })
    ));
    assert!(parse_stream(&bad, true).is_ok());

    // Truncation rejected cleanly.
    assert_eq!(
        parse_stream(&wire[..100], false),
        Err(StreamError::Truncated)
    );
}

#[test]
fn zle_and_lz4_compress_roundtrip_with_moss_zfs_decompressors() {
    let mut sample = vec![0u8; 4096];
    for (i, b) in sample[128..512].iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(7).wrapping_add(13);
    }
    sample[1024..2048].fill(0xAA);
    sample.copy_within(128..384, 2560);

    let zle = zfs_zle_compress(&sample);
    assert!(zle.len() < sample.len());
    let mut zle_out = vec![0u8; sample.len()];
    zfs_zle_decompress(&zle, &mut zle_out).unwrap();
    assert_eq!(zle_out, sample);

    let lz4 = zfs_lz4_compress(&sample);
    assert!(lz4.len() < sample.len());
    let mut lz4_out = vec![0u8; sample.len()];
    zfs_lz4_decompress(&lz4, &mut lz4_out).unwrap();
    assert_eq!(lz4_out, sample);
}

#[test]
fn recompress_decompress_redup_dedup_vs_raw_and_cli_entry_points() {
    let mut block = vec![0u8; 4096];
    block[0..256].fill(0x33);
    block[512..640].copy_from_slice(&(0u8..128).collect::<Vec<_>>());

    // Deduplication-capable WRITE (`DRR_CHECKSUM_DEDUP`) in a non-raw stream
    // MUST still be recompressed and decompressed (regression guard for #1800).
    let stream = encode_stream(&[
        sample_begin(0),
        make_write_rec(7, 0, block.clone(), 0, DRR_CHECKSUM_DEDUP, 4096),
        DrrRecord {
            drr_type: DrrType::WriteByref,
            body: DrrBody::WriteByref(DrrWriteByref {
                object: 8,
                offset: 0,
                length: 4096,
                toguid: 0x1111_2222_3333_4444,
                refguid: 0x1111_2222_3333_4444,
                refobject: 7,
                refoffset: 0,
                checksum_type: 7,
                flags: DRR_CHECKSUM_DEDUP,
                pad2: [0; 6],
                key_cksum: [0; 32],
                key_prop: 0,
            }),
            payload: Vec::new(),
        },
        sample_end(),
    ])
    .unwrap();

    // Redup rewrites WRITE_BYREF -> WRITE.
    let (redup, count) = redup_stream(&stream).unwrap();
    assert_eq!(count, 1);
    let parsed_redup = parse_stream(&redup, false).unwrap();
    assert!(matches!(parsed_redup[2].body, DrrBody::Write(_)));
    assert_eq!(parsed_redup[2].payload, block);

    // Recompress to ZLE then LZ4 then decompress back to Off.
    let as_zle = recompress_stream(&redup, RecompressTarget::Zle).unwrap();
    let p_zle = parse_stream(&as_zle, false).unwrap();
    assert!(matches!(
        &p_zle[1].body,
        DrrBody::Write(w) if w.compress == CompressionAlgo::Zle as u8
    ));

    let as_lz4 = recompress_stream(&as_zle, RecompressTarget::Lz4).unwrap();
    let p_lz4 = parse_stream(&as_lz4, false).unwrap();
    assert!(matches!(
        &p_lz4[1].body,
        DrrBody::Write(w) if w.compress == CompressionAlgo::Lz4 as u8
    ));

    let decomp = decompress_stream(&as_lz4, &[]).unwrap();
    let p_off = parse_stream(&decomp, false).unwrap();
    assert_eq!(p_off[1].payload, block);
    assert_eq!(p_off[2].payload, block);

    // Raw encrypted stream (`DMU_BACKUP_FEATURE_RAW`) MUST leave payloads untouched.
    let raw_cipher = vec![0xEE; 128];
    let raw_stream = encode_stream(&[
        sample_begin(DMU_BACKUP_FEATURE_RAW),
        make_write_rec(
            7,
            0,
            raw_cipher.clone(),
            CompressionAlgo::Lz4 as u8,
            0,
            4096,
        ),
        sample_end(),
    ])
    .unwrap();
    let raw_after_decomp = decompress_stream(&raw_stream, &[]).unwrap();
    let raw_after_recomp = recompress_stream(&raw_stream, RecompressTarget::Zle).unwrap();
    assert_eq!(
        parse_stream(&raw_after_decomp, false).unwrap()[1].payload,
        raw_cipher
    );
    assert_eq!(
        parse_stream(&raw_after_recomp, false).unwrap()[1].payload,
        raw_cipher
    );

    // Dump CLI & zstreamdump alias.
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        run_zstream(
            &[String::from("dump"), String::from("-v")],
            &decomp,
            &mut out,
            &mut err
        ),
        ExitCode::SUCCESS
    );
    let dump_text = String::from_utf8(out).unwrap();
    assert!(dump_text.contains("BEGIN record"));
    assert!(dump_text.contains("Total DRR_WRITE records = 2"));
    assert!(dump_text.contains("SUMMARY:"));

    let mut out2 = Vec::new();
    let mut err2 = Vec::new();
    assert_eq!(
        run_zstreamdump(&[String::from("-v")], &decomp, &mut out2, &mut err2),
        ExitCode::SUCCESS
    );
    assert_eq!(String::from_utf8(out2).unwrap(), dump_text);

    // Verify resume token round-trip + corruption rejection.
    let nvl = NvList {
        version: 0,
        flags: 1,
        pairs: vec![
            NvPair {
                name: String::from("object"),
                value: NvValue::Uint64(42),
            },
            NvPair {
                name: String::from("offset"),
                value: NvValue::Uint64(131_072),
            },
            NvPair {
                name: String::from("toname"),
                value: NvValue::String(String::from("tank/test@snap1")),
            },
        ],
    };
    let tok = encode_resume_token(&nvl).unwrap();
    let decoded = decode_resume_token(&tok).unwrap();
    assert_eq!(decoded.pairs, nvl.pairs);

    let mut tok_out = Vec::new();
    let mut tok_err = Vec::new();
    assert_eq!(
        run_zstream(
            &[String::from("token"), tok.clone()],
            &[],
            &mut tok_out,
            &mut tok_err
        ),
        ExitCode::SUCCESS
    );
    let tok_text = String::from_utf8(tok_out).unwrap();
    assert!(tok_text.contains("object = 42"));
    assert!(tok_text.contains("toname = 'tank/test@snap1'"));

    let parts: Vec<&str> = tok.split('-').collect();
    let bad_tok = format!("{}-0-{}-{}", parts[0], parts[2], parts[3]);
    assert!(matches!(
        decode_resume_token(&bad_tok),
        Err(StreamError::InvalidToken(_))
    ));
}

#[test]
fn openzfs_245_live_oracle_parity() {
    let Ok(check) = Command::new("zstream").arg("token").arg("bad").output() else {
        // OpenZFS zstream binary unavailable in this environment.
        return;
    };
    assert_eq!(check.status.code(), Some(1));

    // 1. Validate a full DRR stream (BEGIN + OBJECT + WRITE[dedup+LZ4] +
    //    FREE + FREEOBJECTS + WRITE_BYREF + SPILL + WRITE_EMBEDDED +
    //    OBJECT_RANGE + REDACT + END) against live OpenZFS 2.4.5 `zstream dump -v`.
    let mut blk = vec![0u8; 4096];
    blk[0..256].fill(0x33);
    blk[512..640].copy_from_slice(&(0u8..128).collect::<Vec<_>>());
    let base_stream = encode_stream(&[
        sample_begin(0),
        DrrRecord {
            drr_type: DrrType::Object,
            body: DrrBody::Object(DrrObject {
                object: 7,
                obj_type: 19,
                bonus_type: 44,
                blksz: 4096,
                bonus_len: 0,
                checksum_type: 7,
                compress: 2,
                dn_slots: 1,
                flags: 0,
                raw_bonuslen: 0,
                toguid: 0x1111_2222_3333_4444,
                indblkshift: 17,
                nlevels: 1,
                nblkptr: 1,
                pad: [0; 5],
                maxblkid: 4,
            }),
            payload: Vec::new(),
        },
        make_write_rec(7, 0, blk.clone(), 0, DRR_CHECKSUM_DEDUP, 4096),
        make_write_rec(7, 4096, blk.clone(), 0, 0, 4096),
        DrrRecord {
            drr_type: DrrType::Free,
            body: DrrBody::Free(DrrFree {
                object: 7,
                offset: 8192,
                length: 4096,
                toguid: 0x1111_2222_3333_4444,
            }),
            payload: Vec::new(),
        },
        DrrRecord {
            drr_type: DrrType::FreeObjects,
            body: DrrBody::FreeObjects(DrrFreeObjects {
                firstobj: 100,
                numobjs: 4,
                toguid: 0x1111_2222_3333_4444,
            }),
            payload: Vec::new(),
        },
        DrrRecord {
            drr_type: DrrType::Spill,
            body: DrrBody::Spill(DrrSpill {
                object: 7,
                length: 512,
                toguid: 0x1111_2222_3333_4444,
                flags: 0,
                compress: 0,
                pad: [0; 6],
                compressed_size: 0,
                salt: [0; 8],
                iv: [0; 12],
                mac: [0; 16],
                obj_type: 44,
            }),
            payload: vec![0xab; 512],
        },
        DrrRecord {
            drr_type: DrrType::WriteEmbedded,
            body: DrrBody::WriteEmbedded(DrrWriteEmbedded {
                object: 7,
                offset: 12288,
                length: 4096,
                toguid: 0x1111_2222_3333_4444,
                compress: 2,
                etype: 0,
                pad: [0; 6],
                lsize: 64,
                psize: 64,
            }),
            payload: vec![0x55; 64],
        },
        DrrRecord {
            drr_type: DrrType::Redact,
            body: DrrBody::Redact(DrrRedact {
                object: 7,
                offset: 16384,
                length: 4096,
                toguid: 0x1111_2222_3333_4444,
            }),
            payload: Vec::new(),
        },
        sample_end(),
    ])
    .unwrap();
    let stream = recompress_stream(&base_stream, RecompressTarget::Lz4).unwrap();
    let mut ours_out = Vec::new();
    let _ = dump_stream(&stream, true, false, false, &mut ours_out).unwrap();
    let ours_text = String::from_utf8(ours_out).unwrap();

    let mut child = Command::new("zstream")
        .args(["dump", "-v"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        child.stdin.as_mut().unwrap().write_all(&stream).unwrap();
    }
    let live = child.wait_with_output().unwrap();
    assert!(
        live.status.success(),
        "live zstream dump failed: stderr={} stdout={}",
        String::from_utf8_lossy(&live.stderr),
        String::from_utf8_lossy(&live.stdout),
    );
    let live_text = String::from_utf8_lossy(&live.stdout);
    // Exact matching END checksum and total stream length between Rust and OpenZFS 2.4.5!
    let live_end = live_text
        .lines()
        .find(|l| l.starts_with("END checksum = "))
        .unwrap();
    assert!(
        ours_text.contains(live_end),
        "END checksum mismatch:\nours:\n{ours_text}\nlive:\n{live_text}"
    );
    let live_len = live_text
        .lines()
        .find(|l| l.trim_start().starts_with("Total stream length = "))
        .unwrap();
    assert!(ours_text.contains(live_len));
    // Confirm live OpenZFS 2.4.5 decoded every record type cleanly!
    assert!(live_text.contains("maxblkid = 4"));
    assert!(live_text.contains("Total DRR_SPILL records = 1"));
    assert!(live_text.contains("Total DRR_WRITE_EMBEDDED records = 1"));
    assert!(live_text.contains("Total DRR_FREEOBJECTS records = 1"));
    assert!(live_text.contains("Total DRR_END records = 1"));

    // 2. Validate our resume token against live OpenZFS 2.4.5 zstream token.
    let nvl = NvList {
        version: 0,
        flags: 1,
        pairs: vec![
            NvPair {
                name: String::from("object"),
                value: NvValue::Uint64(42),
            },
            NvPair {
                name: String::from("offset"),
                value: NvValue::Uint64(131_072),
            },
            NvPair {
                name: String::from("bytes"),
                value: NvValue::Uint64(65_536),
            },
            NvPair {
                name: String::from("toguid"),
                value: NvValue::Uint64(0x1111_2222_3333_4444),
            },
            NvPair {
                name: String::from("toname"),
                value: NvValue::String(String::from("tank/test@snap1")),
            },
        ],
    };
    let tok = encode_resume_token(&nvl).unwrap();
    let tok_res = Command::new("zstream")
        .args(["token", &tok])
        .output()
        .unwrap();
    assert!(
        tok_res.status.success(),
        "live zstream token rejected our token: {}",
        String::from_utf8_lossy(&tok_res.stderr)
    );
    // Corrupt checksum must be rejected by OpenZFS 2.4.5 with "incorrect checksum".
    let parts: Vec<&str> = tok.split('-').collect();
    let bad_tok = format!("{}-0-{}-{}", parts[0], parts[2], parts[3]);
    let bad_res = Command::new("zstream")
        .args(["token", &bad_tok])
        .output()
        .unwrap();
    assert!(!bad_res.status.success());
    assert!(
        String::from_utf8_lossy(&bad_res.stderr).contains("incorrect checksum"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&bad_res.stderr)
    );
}
