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
use moss_zfs_ioctl::drr::{DrrError, DrrStreamEncoder, validate_drr_stream};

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

    let checks: [(&str, Result<(), String>); 6] = [
        ("nvlist_depth_and_count_bomb", check_nvlist_bomb()),
        ("truncated_zap_dnode_blkptr", check_truncated_dnode_blkptr()),
        ("malicious_lz4_zstd_overflow", check_lz4_zstd_overflow()),
        ("wrong_key_and_tampered_iv", check_tampered_crypto()),
        ("forged_drr_end_checksum", check_forged_drr_checksum()),
        (
            "beyond_parity_raidz_corruption",
            check_beyond_parity_raidz(),
        ),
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
