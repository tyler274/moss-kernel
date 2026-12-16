//! `redteam-audit` applet (`M7.8a`): deterministic adversarial ZFS resilience suite.
//!
//! Exercises fail-closed resistance (zero panics, bounded memory, explicit typed
//! errors) against malformed `nvlist` bombs, truncated ZAP/dnode/blkptr headers,
//! malicious LZ4/ZSTD length-overflow payloads, tampered encrypted blocks, forged
//! `DRR_END` checksums, and beyond-parity RAIDZ1/2 column corruption.

use std::io::Write;

use moss_zfs::{
    Blkptr, BlockDevice, CompressionAlgo, DnodePhys, Endianness, RaidzParity, RaidzVdev, ZfsError,
    ZfsPool, aes_gcm_decrypt, aes_gcm_encrypt, decode_xdr_nvlist, decompress, parse_fat_zap_leaf,
    parse_micro_zap, raidz_reconstruct_slices,
};
use moss_zfs_ioctl::drr::{
    DRR_RECORD_SIZE, DrrError, DrrStreamEncoder, DrrType, MAX_DRR_PAYLOAD_LEN, validate_drr_stream,
};
use moss_zfs_ioctl::{
    DevZfsTransportCodec, IoctlError, KeyFormat, LoadKeyReq, PoolCreateReq, PoolScanReq,
    PoolTrimReq, ReplyStatus, ScanMode, TrimCmd, ZFS_IOCTL_ABI_VERSION, ZFS_IOCTL_HEADER_SIZE,
    ZFS_IOCTL_MAGIC, ZFS_IOCTL_MAX_PAYLOAD, ZfsIoctlCmd, ZfsIoctlReply, ZfsIoctlRequest,
};

struct MemBuf(Vec<u8>);

impl BlockDevice for MemBuf {
    fn size(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ZfsError> {
        let start = usize::try_from(offset).map_err(|_| ZfsError::OutOfBounds {
            offset,
            len: buf.len(),
            device_size: self.size(),
        })?;
        let end = start.checked_add(buf.len()).ok_or(ZfsError::OutOfBounds {
            offset,
            len: buf.len(),
            device_size: self.size(),
        })?;
        if end > self.0.len() {
            return Err(ZfsError::OutOfBounds {
                offset,
                len: buf.len(),
                device_size: self.size(),
            });
        }
        buf.copy_from_slice(&self.0[start..end]);
        Ok(())
    }
}

pub fn run(args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => {
                let _ = writeln!(out, "usage: redteam-audit [--json]");
                return Ok(());
            }
            "--json" => json = true,
            other => return Err(format!("unknown redteam-audit flag `{other}`")),
        }
    }

    let checks = [
        ("nvlist_depth_and_count_bomb", check_nvlist_bomb()),
        ("truncated_zap_dnode_blkptr", check_truncated_dnode_blkptr()),
        ("malicious_lz4_zstd_overflow", check_lz4_zstd_overflow()),
        ("wrong_key_and_tampered_iv", check_tampered_crypto()),
        ("forged_drr_end_checksum", check_forged_drr_checksum()),
        (
            "beyond_parity_raidz_corruption",
            check_beyond_parity_raidz(),
        ),
        (
            "malformed_dev_zfs_ioctl_frames",
            check_malformed_ioctl_frames(),
        ),
        (
            "truncated_and_oversized_drr_frames",
            check_truncated_oversized_drr_frames(),
        ),
        (
            "malformed_pool_create_ioctl_rejected",
            check_malformed_pool_create(),
        ),
        (
            "malformed_load_key_ioctl_bomb_rejected",
            check_malformed_load_key(),
        ),
        ("invalid_scan_mode_rejected", check_scan_mode()),
        ("invalid_dev_zfs_reply_rejected", check_reply()),
    ];

    let mut passed = 0usize;
    let mut results_json = Vec::with_capacity(checks.len());
    for (name, res) in &checks {
        match res {
            Ok(()) => {
                passed += 1;
                results_json.push(format!("{{\"name\":\"{name}\",\"passed\":true}}"));
            }
            Err(e) => {
                results_json.push(format!(
                    "{{\"name\":\"{name}\",\"passed\":false,\"error\":\"{}\"}}",
                    e.replace('"', "\\\"")
                ));
            }
        }
    }

    if json {
        let status = if passed == checks.len() {
            "PASS"
        } else {
            "FAIL"
        };
        let _ = writeln!(
            out,
            "{{\"status\":\"{status}\",\"checks_passed\":{passed},\"checks_total\":{},\"checks\":[{}]}}",
            checks.len(),
            results_json.join(",")
        );
    } else {
        let _ = writeln!(
            out,
            "redteam-audit {}: {passed}/{} checks failed closed (0 panics)",
            if passed == checks.len() {
                "PASS"
            } else {
                "FAIL"
            },
            checks.len()
        );
    }

    if passed != checks.len() {
        return Err(format!(
            "redteam-audit failed: {passed}/{} checks passed",
            checks.len()
        ));
    }
    Ok(())
}

fn check_nvlist_bomb() -> Result<(), String> {
    // 1. Huge encoded_size / nelem count bomb in XDR nvlist.
    let mut count_bomb = Vec::new();
    count_bomb.extend_from_slice(&[0x01, 0x01, 0x00, 0x00]); // XDR encoding=1, endian=1
    count_bomb.extend_from_slice(&0u32.to_be_bytes()); // version=0
    count_bomb.extend_from_slice(&1u32.to_be_bytes()); // nvl_flag=1
    count_bomb.extend_from_slice(&0x7FFF_FFFFu32.to_be_bytes()); // encoded_size
    count_bomb.extend_from_slice(&0x7FFF_FFFFu32.to_be_bytes()); // decoded_size
    if decode_xdr_nvlist(&count_bomb).is_ok() {
        return Err(String::from(
            "nvlist size/count bomb unexpectedly succeeded",
        ));
    }

    // 2. Huge array nelem bomb (DATA_TYPE_UINT64_ARRAY = 8, nelem = 0x7FFF_FFFF).
    let mut nelem_bomb = Vec::new();
    nelem_bomb.extend_from_slice(&[0x01, 0x01, 0x00, 0x00]);
    nelem_bomb.extend_from_slice(&0u32.to_be_bytes());
    nelem_bomb.extend_from_slice(&1u32.to_be_bytes());
    nelem_bomb.extend_from_slice(&64u32.to_be_bytes()); // encoded_size
    nelem_bomb.extend_from_slice(&64u32.to_be_bytes()); // decoded_size
    nelem_bomb.extend_from_slice(&1u32.to_be_bytes()); // name_len
    nelem_bomb.extend_from_slice(b"a\0\0\0");
    nelem_bomb.extend_from_slice(&8u32.to_be_bytes()); // DATA_TYPE_UINT64_ARRAY
    nelem_bomb.extend_from_slice(&0x7FFF_FFFFu32.to_be_bytes()); // nelem
    if decode_xdr_nvlist(&nelem_bomb).is_ok() {
        return Err(String::from("nvlist nelem bomb unexpectedly succeeded"));
    }

    // 3. Deeply nested XDR nvlist exceeding MAX_RECURSION_DEPTH (16).
    let mut nested = Vec::new();
    nested.extend_from_slice(&[0x01, 0x01, 0x00, 0x00]);
    for _ in 0..20 {
        nested.extend_from_slice(&0u32.to_be_bytes()); // version=0
        nested.extend_from_slice(&1u32.to_be_bytes()); // nvl_flag=1
        nested.extend_from_slice(&1024u32.to_be_bytes()); // encoded_size
        nested.extend_from_slice(&1024u32.to_be_bytes()); // decoded_size
        nested.extend_from_slice(&1u32.to_be_bytes()); // name_len
        nested.extend_from_slice(b"n\0\0\0");
        nested.extend_from_slice(&19u32.to_be_bytes()); // DATA_TYPE_NVLIST
        nested.extend_from_slice(&1u32.to_be_bytes()); // nelem=1
    }
    nested.extend_from_slice(&0u32.to_be_bytes());
    nested.extend_from_slice(&1u32.to_be_bytes());
    nested.extend_from_slice(&0u32.to_be_bytes());
    nested.extend_from_slice(&0u32.to_be_bytes());
    if decode_xdr_nvlist(&nested).is_ok() {
        return Err(String::from(
            "deeply nested nvlist bomb unexpectedly succeeded",
        ));
    }
    Ok(())
}

fn check_truncated_dnode_blkptr() -> Result<(), String> {
    let tiny = MemBuf(vec![0xAAu8; 512]);
    if ZfsPool::open(&tiny).is_ok() {
        return Err(String::from("truncated 512B image unexpectedly opened"));
    }
    let bad_dnode = [0xFFu8; 64];
    if DnodePhys::parse(&bad_dnode, Endianness::Little).is_ok() {
        return Err(String::from("truncated 64B dnode unexpectedly parsed"));
    }
    let bad_mzap = [0xFFu8; 32];
    if parse_micro_zap(&bad_mzap, Endianness::Little).is_ok() {
        return Err(String::from("truncated 32B microZAP unexpectedly parsed"));
    }
    let mut zap_entries = Vec::new();
    let bad_fzap_short = [0xFFu8; 256];
    if parse_fat_zap_leaf(&bad_fzap_short, Endianness::Little, &mut zap_entries).is_ok() {
        return Err(String::from(
            "truncated 256B fatZAP leaf unexpectedly parsed",
        ));
    }
    let bad_fzap_hdr = [0xFFu8; 512];
    if parse_fat_zap_leaf(&bad_fzap_hdr, Endianness::Little, &mut zap_entries).is_ok() {
        return Err(String::from(
            "malformed 512B fatZAP leaf unexpectedly parsed",
        ));
    }
    let bad_bp = Blkptr::from_bytes(&[0xFFu8; 128], Endianness::Little);
    if bad_bp.is_hole() {
        return Err(String::from("non-zero Blkptr unexpectedly treated as hole"));
    }
    Ok(())
}

fn check_lz4_zstd_overflow() -> Result<(), String> {
    // LZ4 ZFS header claiming 0x7FFF_FFFF compressed bytes inside a 16-byte buffer.
    let mut lz4_bomb = vec![0u8; 16];
    lz4_bomb[0..4].copy_from_slice(&0x7FFF_FFFFu32.to_be_bytes());
    if decompress(CompressionAlgo::Lz4, &lz4_bomb, 4096).is_ok() {
        return Err(String::from(
            "LZ4 length-overflow bomb unexpectedly succeeded",
        ));
    }
    // ZSTD ZFS header claiming 0x7FFF_FFFF compressed bytes inside a 16-byte buffer.
    let mut zstd_bomb = vec![0u8; 16];
    zstd_bomb[0..4].copy_from_slice(&0x7FFF_FFFFu32.to_be_bytes());
    if decompress(CompressionAlgo::Zstd, &zstd_bomb, 4096).is_ok() {
        return Err(String::from(
            "ZSTD length-overflow bomb unexpectedly succeeded",
        ));
    }
    Ok(())
}

fn check_tampered_crypto() -> Result<(), String> {
    let key = [0x42u8; 32];
    let iv = [0x13u8; 12];
    let aad = b"moss-zfs-redteam-aad";
    let plaintext = b"confidential-zfs-block-payload-0123456789";
    let mut ciphertext = vec![0u8; plaintext.len()];
    let tag = aes_gcm_encrypt(&key, &iv, aad, plaintext, &mut ciphertext)
        .map_err(|e| format!("aes_gcm_encrypt failed: {e:?}"))?;

    // Valid round-trip must succeed.
    let mut decrypted = vec![0u8; plaintext.len()];
    aes_gcm_decrypt(&key, &iv, aad, &ciphertext, &tag, &mut decrypted)
        .map_err(|e| format!("valid aes_gcm_decrypt failed: {e:?}"))?;
    if decrypted != plaintext {
        return Err(String::from("valid AES-GCM decrypt plaintext mismatch"));
    }

    // (a) Wrong key must fail closed.
    let mut bad_key = key;
    bad_key[0] ^= 0x01;
    let mut out = vec![0u8; plaintext.len()];
    if aes_gcm_decrypt(&bad_key, &iv, aad, &ciphertext, &tag, &mut out).is_ok() {
        return Err(String::from("AES-GCM decrypt with wrong key succeeded"));
    }

    // (b) 1-bit tampered IV must fail closed.
    let mut bad_iv = iv;
    bad_iv[0] ^= 0x01;
    if aes_gcm_decrypt(&key, &bad_iv, aad, &ciphertext, &tag, &mut out).is_ok() {
        return Err(String::from("AES-GCM decrypt with tampered IV succeeded"));
    }

    // (c) 1-bit tampered ciphertext and 1-bit tampered MAC tag must fail closed.
    let mut bad_ct = ciphertext.clone();
    bad_ct[0] ^= 0x01;
    if aes_gcm_decrypt(&key, &iv, aad, &bad_ct, &tag, &mut out).is_ok() {
        return Err(String::from(
            "AES-GCM decrypt with tampered ciphertext succeeded",
        ));
    }
    let mut bad_tag = tag;
    bad_tag[0] ^= 0x01;
    if aes_gcm_decrypt(&key, &iv, aad, &ciphertext, &bad_tag, &mut out).is_ok() {
        return Err(String::from("AES-GCM decrypt with tampered tag succeeded"));
    }
    Ok(())
}

fn check_forged_drr_checksum() -> Result<(), String> {
    let mut enc = DrrStreamEncoder::begin("redteam/ds@s1", 0x1122_3344, 0, 1_700_000_000)
        .map_err(|e| format!("drr begin: {e:?}"))?;
    enc.push_object(1, 19, 131_072, b"abc")
        .map_err(|e| format!("drr obj: {e:?}"))?;
    enc.push_write(1, 0, b"payload-redteam")
        .map_err(|e| format!("drr write: {e:?}"))?;
    let mut stream = enc.finish();
    // Forge DRR_END.drr_checksum (located at stream.len() - 312 + 8).
    let end_cksum_off = stream.len() - 312 + 8;
    stream[end_cksum_off] ^= 0xFF;
    match validate_drr_stream(&stream) {
        Err(DrrError::ChecksumMismatch) => Ok(()),
        other => Err(format!("expected ChecksumMismatch, got {other:?}")),
    }
}

fn check_beyond_parity_raidz() -> Result<(), String> {
    // RAIDZ1 tolerates 1 missing/corrupted column; 2 missing columns must fail closed.
    let mut c0 = vec![0x11u8; 64];
    let mut c1 = vec![0x22u8; 64];
    let mut p = vec![0x33u8; 64];
    let mut stripes: [&mut [u8]; 3] = [p.as_mut_slice(), c0.as_mut_slice(), c1.as_mut_slice()];
    if raidz_reconstruct_slices(RaidzParity::Raidz1, &mut stripes, &[1, 2]).is_ok() {
        return Err(String::from(
            "RAIDZ1 with 2 erasures unexpectedly succeeded",
        ));
    }
    // RAIDZ2 tolerates 2 missing/corrupted columns; 3 missing columns must fail closed.
    let mut z2_p = vec![0x11u8; 64];
    let mut z2_q = vec![0x22u8; 64];
    let mut z2_d0 = vec![0x33u8; 64];
    let mut z2_d1 = vec![0x44u8; 64];
    let mut z2_d2 = vec![0x55u8; 64];
    let mut stripes_z2: [&mut [u8]; 5] = [
        z2_p.as_mut_slice(),
        z2_q.as_mut_slice(),
        z2_d0.as_mut_slice(),
        z2_d1.as_mut_slice(),
        z2_d2.as_mut_slice(),
    ];
    if raidz_reconstruct_slices(RaidzParity::Raidz2, &mut stripes_z2, &[2, 3, 4]).is_ok() {
        return Err(String::from(
            "RAIDZ2 with 3 erasures unexpectedly succeeded",
        ));
    }
    let disks: Vec<Option<MemBuf>> = vec![None, None, Some(MemBuf(vec![0u8; 1024 * 1024]))];
    if RaidzVdev::open(disks).is_ok() {
        return Err(String::from(
            "RaidzVdev::open with 2 missing disks succeeded",
        ));
    }
    Ok(())
}

fn check_malformed_ioctl_frames() -> Result<(), String> {
    // 1. Truncated header.
    if DevZfsTransportCodec::decode_request(&[0u8; 8]).is_ok() {
        return Err(String::from("truncated 8B ioctl header decoded"));
    }
    // 2. Bad magic & unsupported version.
    let valid = DevZfsTransportCodec::encode_request(
        &ZfsIoctlRequest::PoolTrim(PoolTrimReq {
            pool_name: String::from("tank"),
            vdev_name: String::new(),
            cmd: TrimCmd::Start,
            rate: 0,
            secure: false,
        }),
        1,
        0,
    )
    .map_err(|e| format!("encode valid PoolTrim: {e:?}"))?;

    let mut bad_magic = valid.clone();
    bad_magic[0..4].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    if DevZfsTransportCodec::decode_request(&bad_magic).is_ok() {
        return Err(String::from("bad magic ioctl frame decoded"));
    }

    let mut bad_ver = valid.clone();
    bad_ver[4..8].copy_from_slice(&(ZFS_IOCTL_ABI_VERSION + 1).to_le_bytes());
    if DevZfsTransportCodec::decode_request(&bad_ver).is_ok() {
        return Err(String::from("unsupported ABI version ioctl frame decoded"));
    }

    // 3. Unknown command & oversized payload_len.
    let mut bad_cmd = valid.clone();
    bad_cmd[8..12].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    if DevZfsTransportCodec::decode_request(&bad_cmd).is_ok() {
        return Err(String::from("unknown ZFS_IOC command decoded"));
    }

    let mut huge_len = valid.clone();
    huge_len[16..20].copy_from_slice(&((ZFS_IOCTL_MAX_PAYLOAD + 1) as u32).to_le_bytes());
    if DevZfsTransportCodec::decode_request(&huge_len).is_ok() {
        return Err(String::from("oversized payload_len ioctl frame decoded"));
    }

    // 4. Oversized outer buffer > ZFS_IOCTL_HEADER_SIZE + ZFS_IOCTL_MAX_PAYLOAD.
    let mut huge_buf = vec![0u8; ZFS_IOCTL_HEADER_SIZE + ZFS_IOCTL_MAX_PAYLOAD + 1];
    huge_buf[0..4].copy_from_slice(&ZFS_IOCTL_MAGIC.to_le_bytes());
    if DevZfsTransportCodec::decode_request(&huge_buf).is_ok() {
        return Err(String::from("oversized ioctl buffer decoded"));
    }

    // 5. Trailing bytes & truncated response.
    let mut trailing = valid;
    trailing.push(0xAA);
    if DevZfsTransportCodec::decode_request(&trailing).is_ok() {
        return Err(String::from("ioctl frame with trailing bytes decoded"));
    }
    if DevZfsTransportCodec::decode_response(&[0u8; 16]).is_ok() {
        return Err(String::from("truncated ioctl response decoded"));
    }
    Ok(())
}

fn check_truncated_oversized_drr_frames() -> Result<(), String> {
    // 1. Empty & mid-header truncated DRR streams.
    if validate_drr_stream(&[]) != Err(DrrError::MissingBegin) {
        return Err(String::from("empty DRR stream did not return MissingBegin"));
    }
    if validate_drr_stream(&[0u8; 16]) != Err(DrrError::Truncated) {
        return Err(String::from("16B DRR stream did not return Truncated"));
    }

    // 2. Bad DRR_BEGIN magic.
    let mut bad_magic = [0u8; DRR_RECORD_SIZE];
    bad_magic[0..4].copy_from_slice(&(DrrType::Begin as u32).to_le_bytes());
    bad_magic[8..16].copy_from_slice(&0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes());
    if validate_drr_stream(&bad_magic).is_ok() {
        return Err(String::from("DRR_BEGIN with bad magic accepted"));
    }

    // 3. Oversized DRR_OBJECT bonus_len (> MAX_DRR_PAYLOAD_LEN).
    let mut enc = DrrStreamEncoder::begin("tank/ds@s1", 0x1111, 0, 1_700_000_000)
        .map_err(|e| format!("drr begin: {e:?}"))?;
    enc.push_object(1, 19, 131_072, b"ok")
        .map_err(|e| format!("drr obj: {e:?}"))?;
    let mut stream = enc.finish();

    // Missing DRR_END (truncated before trailer).
    let no_end = &stream[..stream.len() - DRR_RECORD_SIZE];
    if validate_drr_stream(no_end) != Err(DrrError::MissingEnd) {
        return Err(String::from("DRR stream without DRR_END accepted"));
    }

    // Trailing garbage after DRR_END.
    stream.extend_from_slice(&[0u8; 32]);
    if validate_drr_stream(&stream) != Err(DrrError::TrailingAfterEnd) {
        return Err(String::from("DRR stream with trailing bytes accepted"));
    }

    // Oversized DRR_WRITE payloadlen in header.
    let mut oversized = [0u8; DRR_RECORD_SIZE * 2];
    oversized[0..4].copy_from_slice(&(DrrType::Begin as u32).to_le_bytes());
    oversized[8..16].copy_from_slice(&moss_zfs_ioctl::drr::DMU_BACKUP_MAGIC.to_le_bytes());
    oversized[40..48].copy_from_slice(&0x1111u64.to_le_bytes());
    oversized[56..60].copy_from_slice(b"t@s\0");
    let rec2 = DRR_RECORD_SIZE;
    oversized[rec2..rec2 + 4].copy_from_slice(&(DrrType::Write as u32).to_le_bytes());
    oversized[rec2 + 4..rec2 + 8]
        .copy_from_slice(&((MAX_DRR_PAYLOAD_LEN as u32) + 1).to_le_bytes());
    if validate_drr_stream(&oversized).is_ok() {
        return Err(String::from("oversized DRR_WRITE payloadlen accepted"));
    }

    // Equal non-zero fromguid/toguid rejected.
    if DrrStreamEncoder::begin("tank/ds@s2", 0x9999, 0x9999, 1_700_000_000).is_ok() {
        return Err(String::from("equal non-zero fromguid/toguid accepted"));
    }
    Ok(())
}

fn check_scan_mode() -> Result<(), String> {
    let scan = PoolScanReq {
        pool_name: "fixture".into(),
        mode: ScanMode::ScrubVerify,
    };
    for req in [
        ZfsIoctlRequest::PoolScan(scan.clone()),
        ZfsIoctlRequest::PoolScrub(scan),
    ] {
        let mut frame = DevZfsTransportCodec::encode_request(&req, 1, 0)
            .map_err(|e| format!("encode scan: {e:?}"))?;
        if !matches!(DevZfsTransportCodec::decode_request(&frame), Ok((_, decoded)) if decoded == req)
        {
            return Err(String::from("scan request roundtrip failed"));
        }
        // The final u32 is the mode, immediately after the length-prefixed pool name.
        frame
            .last_chunk_mut::<4>()
            .unwrap()
            .copy_from_slice(&4u32.to_le_bytes());
        if DevZfsTransportCodec::decode_request(&frame) != Err(IoctlError::InvalidScanMode) {
            return Err(String::from("expected InvalidScanMode"));
        }
    }
    Ok(())
}

fn check_reply() -> Result<(), String> {
    let reply = ZfsIoctlReply {
        cmd: ZfsIoctlCmd::PoolStats,
        seq: 42,
        status: ReplyStatus::NotFound,
        txg: 0,
        checksum_errors: 0,
        bytes: 0,
    };
    let mut wire = DevZfsTransportCodec::encode_response(&reply);
    if DevZfsTransportCodec::decode_response(&wire) != Ok(reply) {
        return Err(String::from("PoolStats reply roundtrip failed"));
    }
    wire.push(0);
    if DevZfsTransportCodec::decode_response(&wire) != Err(IoctlError::TrailingBytes) {
        return Err(String::from("expected TrailingBytes on extended reply"));
    }
    wire.pop();
    wire[ZFS_IOCTL_HEADER_SIZE..ZFS_IOCTL_HEADER_SIZE + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    if DevZfsTransportCodec::decode_response(&wire) != Err(IoctlError::InvalidStatus) {
        return Err(String::from(
            "expected InvalidStatus on unknown reply status",
        ));
    }
    Ok(())
}

fn check_malformed_pool_create() -> Result<(), String> {
    // 1. Zero-size disk rejected.
    let zero_sz = PoolCreateReq {
        pool_name: String::from("tank"),
        ashift: 12,
        nparity: 0,
        disk_size: 0,
        child_guids: vec![1],
    };
    if DevZfsTransportCodec::encode_request(&ZfsIoctlRequest::PoolCreate(zero_sz), 0, 0).is_ok() {
        return Err(String::from("zero-size PoolCreateReq accepted"));
    }

    // 2. Duplicate child GUIDs rejected.
    let dup_guid = PoolCreateReq {
        pool_name: String::from("tank"),
        ashift: 12,
        nparity: 1,
        disk_size: 16 * 1024 * 1024,
        child_guids: vec![42, 42, 43],
    };
    if DevZfsTransportCodec::encode_request(&ZfsIoctlRequest::PoolCreate(dup_guid), 0, 0).is_ok() {
        return Err(String::from("duplicate child_guid PoolCreateReq accepted"));
    }

    // 3. Oversized child_guids (> 64) rejected.
    let oversized = PoolCreateReq {
        pool_name: String::from("tank"),
        ashift: 12,
        nparity: 1,
        disk_size: 16 * 1024 * 1024,
        child_guids: (1..=65).collect(),
    };
    if DevZfsTransportCodec::encode_request(&ZfsIoctlRequest::PoolCreate(oversized), 0, 0).is_ok() {
        return Err(String::from("oversized child_guids PoolCreateReq accepted"));
    }

    // 4. Too few disks for parity (1 disk for raidz1) rejected.
    let bad_parity = PoolCreateReq {
        pool_name: String::from("tank"),
        ashift: 12,
        nparity: 1,
        disk_size: 16 * 1024 * 1024,
        child_guids: vec![1],
    };
    if DevZfsTransportCodec::encode_request(&ZfsIoctlRequest::PoolCreate(bad_parity), 0, 0).is_ok()
    {
        return Err(String::from("1-disk raidz1 PoolCreateReq accepted"));
    }
    Ok(())
}

fn check_malformed_load_key() -> Result<(), String> {
    // 1. Wrong Raw32 key length (31 bytes).
    if LoadKeyReq::new(String::from("tank/enc"), KeyFormat::Raw32, vec![0xAA; 31]).is_ok() {
        return Err(String::from("31-byte Raw32 LoadKeyReq accepted"));
    }
    // 2. Empty and >512B passphrase rejected.
    if LoadKeyReq::new(String::from("tank/enc"), KeyFormat::Passphrase, Vec::new()).is_ok() {
        return Err(String::from("empty passphrase LoadKeyReq accepted"));
    }
    if LoadKeyReq::new(
        String::from("tank/enc"),
        KeyFormat::Passphrase,
        vec![b'a'; 513],
    )
    .is_ok()
    {
        return Err(String::from("513-byte passphrase LoadKeyReq accepted"));
    }
    // 3. Dataset name containing NUL byte rejected.
    if LoadKeyReq::new(
        String::from("tank/enc\0bad"),
        KeyFormat::Raw32,
        vec![0xBB; 32],
    )
    .is_ok()
    {
        return Err(String::from("NUL-byte dataset name LoadKeyReq accepted"));
    }
    // 4. Wire frame with invalid KeyFormat byte (99) rejected on decode.
    let valid = LoadKeyReq::new(String::from("tank/enc"), KeyFormat::Raw32, vec![0xCC; 32])
        .map_err(|e| format!("valid LoadKeyReq: {e:?}"))?;
    let mut wire = DevZfsTransportCodec::encode_request(&ZfsIoctlRequest::LoadKey(valid), 0, 0)
        .map_err(|e| format!("encode LoadKey: {e:?}"))?;
    // payload starts at ZFS_IOCTL_HEADER_SIZE: 2B name_len + 8B "tank/enc" -> format byte at +10
    let fmt_off = ZFS_IOCTL_HEADER_SIZE + 2 + "tank/enc".len();
    wire[fmt_off] = 99;
    if DevZfsTransportCodec::decode_request(&wire).is_ok() {
        return Err(String::from("invalid KeyFormat wire LoadKeyReq decoded"));
    }
    Ok(())
}
