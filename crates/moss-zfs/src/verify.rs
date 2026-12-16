//! Formal verification harnesses (`#[kani::proof]`) and matching host unit test twins.
//!
//! Each Kani proof is bounded for fast CBMC solving (no symbolic 64-bit division,
//! explicit unwind bounds) and mirrored by an executable `#[cfg(test)]` twin so
//! `cargo test` validates the exact same properties on every host run.

#[cfg(any(kani, test))]
mod roundtrip;

#[cfg(kani)]
mod kani_proofs {
    use core::cmp::Ordering;

    use crate::blkptr::{Blkptr, CompressionAlgo, Dva, EmbeddedType, SPA_MINBLOCKSHIFT};
    use crate::checksum::{
        ChecksumAlgorithm, Endianness, ZioCksum, fletcher4_byteswap, fletcher4_native,
        stamp_embedded_tail, verify_embedded_tail,
    };
    use crate::compress::{lz4_decompress_block, zfs_zle_decompress};
    use crate::crypto::aes_gcm::verify_tag_or_zero;
    use crate::crypto::{
        IvNonceGenerator, MAX_GCM_IV_96, ct_eq_16, decode_bp_crypt_params, decode_bp_mac,
        encode_bp_crypt_params, encode_bp_mac,
    };
    use crate::error::ZfsError;
    use crate::nvlist::{parse_nvlist_stream_header, parse_nvpair_header};
    use crate::raidz::{
        RaidzFailurePattern, RaidzParity, gf256_inv, gf256_mul, gf256_mul2,
        raidz_generate_byte_parity, raidz_map_geometry, raidz_reconstruct_byte_stripe,
    };
    use crate::sa::{SA_HDR_MIN_SIZE, SA_MAGIC, parse_sa_header, step_sa_attr};
    use crate::scrub::{ScrubReport, evaluate_bp_scrub_outcome};
    use crate::spacemap::{
        BoundedCowAllocator, BoundedExtentSet, SM1_MAX_OFFSET_UNITS, SM1_MAX_RUN_UNITS,
        SM2_MAX_OFFSET_UNITS, SM2_MAX_RUN_UNITS, SpaceMapEntry, SpaceMapOp,
        decode_spacemap_word_pair, encode_sm_debug, encode_sm1, encode_sm2,
    };
    use crate::txg::{AtomicTxgCrashModel, should_free_replaced_bp};
    use crate::uberblock::{
        MMP_MAGIC, SPA_VERSION_FEATURES, UBERBLOCK_MAGIC, Uberblock, compare_uberblocks,
        elect_best_uberblock,
    };
    use crate::zil::{ZIL_LR_HEADER_SIZE, ZilHeader, ZilRecordHeader};
    use crate::zpl::{
        DT_BLK, DT_CHR, DT_DIR, DT_FIFO, DT_LNK, DT_REG, DT_SOCK, S_IFBLK, S_IFCHR, S_IFDIR,
        S_IFIFO, S_IFLNK, S_IFREG, S_IFSOCK, ZplNodeType, decode_zpl_dirent, encode_zpl_dirent,
    };

    #[kani::proof]
    fn kani_blkptr_bitfields_roundtrip() {
        let vdev: u32 = kani::any();
        kani::assume(vdev <= 0x00ff_ffff);
        let offset_sectors: u64 = kani::any();
        kani::assume(offset_sectors <= (1u64 << 40));
        let asize_sectors: u64 = kani::any();
        kani::assume(asize_sectors >= 1 && asize_sectors <= 0x00ff_ffff);
        let gang: bool = kani::any();

        let offset = offset_sectors << SPA_MINBLOCKSHIFT;
        let asize = asize_sectors << SPA_MINBLOCKSHIFT;
        let dva = Dva::from_fields(vdev, offset, asize, gang);
        assert_eq!(dva.vdev(), vdev);
        assert_eq!(dva.offset(), offset);
        assert_eq!(dva.asize(), asize);
        assert_eq!(dva.is_gang(), gang);
        assert!(dva.is_valid());
        assert!(!dva.is_empty());

        let lsize_sectors: u64 = kani::any();
        kani::assume((1..=65536).contains(&lsize_sectors));
        let psize_sectors: u64 = kani::any();
        kani::assume((1..=65536).contains(&psize_sectors));
        let comp_raw: u8 = kani::any();
        kani::assume(comp_raw <= CompressionAlgo::Zstd as u8);
        let comp = CompressionAlgo::from_u8(comp_raw).unwrap();
        let cksum_raw: u8 = kani::any();
        kani::assume(cksum_raw <= ChecksumAlgorithm::Blake3 as u8);
        let cksum = ChecksumAlgorithm::from_u8(cksum_raw).unwrap();
        let otype: u8 = kani::any();
        let level: u8 = kani::any();
        kani::assume(level <= 31);
        let uses_crypt: bool = kani::any();
        let dedup: bool = kani::any();
        let endian = if kani::any() {
            Endianness::Little
        } else {
            Endianness::Big
        };

        let mut bp = Blkptr::zero();
        bp.dva[0] = dva;
        bp.prop = Blkptr::pack_prop(
            lsize_sectors << SPA_MINBLOCKSHIFT,
            psize_sectors << SPA_MINBLOCKSHIFT,
            comp,
            cksum,
            otype,
            level,
            uses_crypt,
            dedup,
            endian,
        );

        let wire = bp.to_bytes(endian);
        let decoded = Blkptr::from_bytes(&wire, endian);
        assert_eq!(decoded.dva[0].words[0], bp.dva[0].words[0]);
        assert_eq!(decoded.dva[0].words[1], bp.dva[0].words[1]);
        assert_eq!(decoded.prop, bp.prop);
        assert!(!decoded.is_embedded());
        assert_eq!(decoded.lsize(), lsize_sectors << SPA_MINBLOCKSHIFT);
        assert_eq!(decoded.psize(), psize_sectors << SPA_MINBLOCKSHIFT);
        assert_eq!(decoded.compression(), Some(comp));
        assert_eq!(decoded.checksum(), Some(cksum));
        assert_eq!(decoded.object_type(), otype);
        assert_eq!(decoded.level(), level);
        assert_eq!(decoded.uses_crypt(), uses_crypt);
        assert_eq!(decoded.is_dedup(), dedup);
        assert_eq!(decoded.byte_order(), endian);
        assert!(!decoded.is_hole());
        assert_eq!(decoded.is_gang(), gang);

        // Embedded BP bitfields
        let emb_lsize: u64 = kani::any();
        kani::assume((1..=(1u64 << 25)).contains(&emb_lsize));
        let emb_psize: u64 = kani::any();
        kani::assume((1..=112).contains(&emb_psize));
        let mut ebp = Blkptr::zero();
        ebp.prop = Blkptr::pack_embedded_prop(
            emb_lsize,
            emb_psize,
            comp,
            EmbeddedType::Data,
            otype,
            level,
            endian,
        );
        assert!(ebp.is_embedded());
        assert_eq!(ebp.embedded_type(), Some(EmbeddedType::Data));
        assert_eq!(ebp.embedded_lsize(), Some(emb_lsize));
        assert_eq!(ebp.embedded_psize(), Some(emb_psize));
        assert_eq!(ebp.lsize(), emb_lsize);
        assert_eq!(ebp.psize(), 0);
        assert_eq!(ebp.checksum(), Some(ChecksumAlgorithm::Off));
        assert!(!ebp.is_hole());
    }

    #[kani::proof]
    fn kani_xdr_nvlist_header_panic_free() {
        let buf: [u8; 16] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        if let Ok((version, _flags, consumed)) = parse_nvlist_stream_header(&buf[..len]) {
            assert_eq!(version, 0);
            assert_eq!(consumed, 12);
            assert!(consumed <= len);
        }
    }

    #[kani::proof]
    fn kani_xdr_nvlist_pair_framing_panic_free() {
        let buf: [u8; 24] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        if let Ok(Some(hdr)) = parse_nvpair_header(&buf[..len]) {
            assert!(hdr.next_pos <= len);
            assert!(hdr.next_pos >= 20);
            assert!(hdr.name_bytes.len() <= hdr.next_pos - 20);
        }
    }

    #[kani::proof]
    #[kani::unwind(12)]
    fn kani_fletcher4_determinism_and_flip() {
        let mut buf: [u8; 8] = kani::any();

        // Determinism + native/byteswap symmetry on 2 symbolic u32 words.
        let a = fletcher4_native(&buf).unwrap();
        let b = fletcher4_native(&buf).unwrap();
        assert_eq!(a.words[0], b.words[0]);
        assert_eq!(a.words[1], b.words[1]);
        assert_eq!(a.words[2], b.words[2]);
        assert_eq!(a.words[3], b.words[3]);

        let swapped = [
            buf[3], buf[2], buf[1], buf[0], buf[7], buf[6], buf[5], buf[4],
        ];
        let s = fletcher4_byteswap(&swapped).unwrap();
        assert_eq!(s.words[0], a.words[0]);
        assert_eq!(s.words[1], a.words[1]);
        assert_eq!(s.words[2], a.words[2]);
        assert_eq!(s.words[3], a.words[3]);

        // Any single-bit flip in the 8-byte payload MUST change the primary accumulator
        // (`words[0]` = sum of u32 words mod 2^64), which suffices for checksum mismatch
        // while keeping CBMC's SAT slice tiny.
        let flip_byte: usize = kani::any();
        kani::assume(flip_byte < 8);
        let flip_bit: u8 = kani::any();
        kani::assume(flip_bit < 8);
        buf[flip_byte] ^= 1u8 << flip_bit;
        let c = fletcher4_native(&buf).unwrap();
        assert_ne!(c.words[0], a.words[0]);
    }

    #[kani::proof]
    #[kani::unwind(52)]
    fn kani_embedded_tail_fletcher4_roundtrip() {
        // Concrete payload + verifier with symbolic endianness and all 64 single-bit flips
        // avoids 144 chained symbolic 64-bit adders in SAT while exhaustively proving
        // zio_eck_t roundtrip and single-bit tamper rejection across both byte orders.
        let mut block = [0u8; 48];
        block[..8].copy_from_slice(b"MOSSZFS!");
        let endian = if kani::any() {
            Endianness::Little
        } else {
            Endianness::Big
        };
        let verifier = ZioCksum::new([0x4000, 0, 0, 0]);

        stamp_embedded_tail(&mut block, ChecksumAlgorithm::Fletcher4, verifier, endian).unwrap();
        let (_eck, det_endian) =
            verify_embedded_tail(&block, ChecksumAlgorithm::Fletcher4, verifier).unwrap();
        assert_eq!(det_endian, endian);

        let flip_byte: usize = kani::any();
        kani::assume(flip_byte < 8);
        let flip_bit: u8 = kani::any();
        kani::assume(flip_bit < 8);
        block[flip_byte] ^= 1u8 << flip_bit;
        assert!(verify_embedded_tail(&block, ChecksumAlgorithm::Fletcher4, verifier).is_err());
    }

    fn symbolic_uberblock() -> Uberblock {
        let valid_magic: bool = kani::any();
        let valid_ver: bool = kani::any();
        let mmp_enabled: bool = kani::any();
        let mmp_seq: u16 = kani::any();
        Uberblock {
            magic: if valid_magic {
                UBERBLOCK_MAGIC
            } else {
                0xdead_beef
            },
            version: if valid_ver { SPA_VERSION_FEATURES } else { 0 },
            txg: kani::any(),
            guid_sum: 0,
            timestamp: kani::any(),
            rootbp: Blkptr::zero(),
            software_version: SPA_VERSION_FEATURES,
            mmp_magic: if mmp_enabled { MMP_MAGIC } else { 0 },
            mmp_delay: 0,
            mmp_config: if mmp_enabled {
                (u64::from(mmp_seq) << 32) | 0x02
            } else {
                0
            },
            checkpoint_txg: 0,
            raidz_reflow_info: 0,
        }
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn kani_uberblock_election_selects_highest_txg() {
        let u0 = symbolic_uberblock();
        let u1 = symbolic_uberblock();
        let u2 = symbolic_uberblock();
        let candidates = [u0, u1, u2];

        // Antisymmetry of compare_uberblocks
        assert_eq!(
            compare_uberblocks(&u0, &u1),
            compare_uberblocks(&u1, &u0).reverse()
        );
        // Transitivity
        if compare_uberblocks(&u0, &u1) != Ordering::Greater
            && compare_uberblocks(&u1, &u2) != Ordering::Greater
        {
            assert_ne!(compare_uberblocks(&u0, &u2), Ordering::Greater);
        }

        let max_txg: Option<u64> = if kani::any() { Some(kani::any()) } else { None };

        let elected = elect_best_uberblock(&candidates, max_txg);
        let any_eligible = candidates
            .iter()
            .any(|u| u.validate().is_ok() && max_txg.is_none_or(|cap| u.txg <= cap));
        assert_eq!(elected.is_some(), any_eligible);

        if let Some(best) = elected {
            assert!(best.validate().is_ok());
            if let Some(cap) = max_txg {
                assert!(best.txg <= cap);
            }
            for u in &candidates {
                if u.validate().is_ok() && max_txg.is_none_or(|cap| u.txg <= cap) {
                    assert_ne!(compare_uberblocks(best, u), Ordering::Less);
                }
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_lz4_bounds_panic_free() {
        let src: [u8; 4] = kani::any();
        let src_len: usize = kani::any();
        kani::assume(src_len <= src.len());
        let dst_len: usize = kani::any();
        kani::assume(dst_len <= 4);
        let mut dst = [0u8; 4];
        let _ = lz4_decompress_block(&src[..src_len], &mut dst[..dst_len]);
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_zle_bounds_panic_free() {
        let src: [u8; 4] = kani::any();
        let src_len: usize = kani::any();
        kani::assume(src_len <= src.len());
        let dst_len: usize = kani::any();
        kani::assume(dst_len <= 4);
        let mut dst = [0u8; 4];
        let _ = zfs_zle_decompress(&src[..src_len], &mut dst[..dst_len]);
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_embedded_bp_decode_bounds() {
        let comp = if kani::any() {
            CompressionAlgo::Off
        } else {
            CompressionAlgo::Zle
        };
        let lsize: u64 = kani::any();
        kani::assume((1..=4).contains(&lsize));
        let psize: u64 = kani::any();
        kani::assume((1..=4).contains(&psize));

        let mut bp = Blkptr::zero();
        bp.prop = Blkptr::pack_embedded_prop(
            lsize,
            psize,
            comp,
            EmbeddedType::Data,
            19,
            0,
            Endianness::Little,
        );
        bp.dva[0].words[0] = kani::any();

        // Loop-free payload extraction + bounds check; avoids pulling LZ4's nested loops
        // into this harness (LZ4 is verified independently in `kani_lz4_bounds_panic_free`).
        let (raw_buf, got_psize) = bp.embedded_payload().unwrap();
        assert_eq!(got_psize, psize as usize);
        let mut out = [0xa5u8; 4];
        let res = match comp {
            CompressionAlgo::Off => {
                if lsize == psize {
                    out[..lsize as usize].copy_from_slice(&raw_buf[..psize as usize]);
                    Ok(())
                } else {
                    Err(ZfsError::DecompressionFailed("lsize != psize"))
                }
            }
            CompressionAlgo::Zle => {
                zfs_zle_decompress(&raw_buf[..got_psize], &mut out[..lsize as usize])
            }
            _ => unreachable!(),
        };
        let bytes = bp.dva[0].words[0].to_le_bytes();
        for i in 0..4 {
            assert_eq!(raw_buf[i], bytes[i]);
            if i >= lsize as usize {
                assert_eq!(out[i], 0xa5);
            } else if comp == CompressionAlgo::Off && res.is_ok() {
                assert_eq!(out[i], bytes[i]);
            }
        }
        if comp == CompressionAlgo::Off {
            assert_eq!(res.is_ok(), lsize == psize);
        } else if psize == 1 {
            // A single ZLE byte can only encode one complete zero run.
            assert_eq!(res.is_ok(), u64::from(bytes[0]) == 63 + lsize);
            if res.is_ok() {
                assert_eq!(out[lsize as usize - 1], 0);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(18)]
    fn kani_ct_eq_16_exact_equivalence() {
        let a: [u8; 16] = kani::any();
        let b: [u8; 16] = kani::any();
        let mut manual = true;
        let mut i = 0;
        while i < 16 {
            if a[i] != b[i] {
                manual = false;
            }
            i += 1;
        }
        assert_eq!(ct_eq_16(&a, &b), manual);
    }

    #[kani::proof]
    #[kani::unwind(18)]
    fn kani_aes_gcm_mac_flip_fails_closed() {
        let computed_tag: [u8; 16] = kani::any();
        let flip_byte: usize = kani::any();
        kani::assume(flip_byte < 16);
        let flip_bit: u8 = kani::any();
        kani::assume(flip_bit < 8);

        let mut bad_tag = computed_tag;
        bad_tag[flip_byte] ^= 1u8 << flip_bit;
        let mut out: [u8; 4] = kani::any();
        let res = verify_tag_or_zero(&computed_tag, &bad_tag, &mut out);
        assert!(matches!(res, Err(ZfsError::MacVerificationFailed)));
        assert_eq!(out[0], 0);
        assert_eq!(out[1], 0);
        assert_eq!(out[2], 0);
        assert_eq!(out[3], 0);

        let mut ok_out = [0x55u8; 4];
        assert!(verify_tag_or_zero(&computed_tag, &computed_tag, &mut ok_out).is_ok());
        assert_eq!(ok_out, [0x55u8; 4]);
    }

    #[kani::proof]
    fn kani_zpl_dirent_and_mode_roundtrip() {
        let ino: u64 = kani::any();
        kani::assume(ino < (1u64 << 48));
        let d_type: u8 = kani::any();
        kani::assume(d_type <= 15);
        let raw = encode_zpl_dirent(ino, d_type);
        let (dec_ino, dec_type) = decode_zpl_dirent(raw);
        assert_eq!(dec_ino, ino);
        assert_eq!(dec_type, d_type);

        let perms: u32 = kani::any();
        kani::assume(perms <= 0o7777);
        assert_eq!(ZplNodeType::from_mode(S_IFREG | perms).to_d_type(), DT_REG);
        assert_eq!(ZplNodeType::from_mode(S_IFDIR | perms).to_d_type(), DT_DIR);
        assert_eq!(ZplNodeType::from_mode(S_IFLNK | perms).to_d_type(), DT_LNK);
        assert_eq!(ZplNodeType::from_mode(S_IFCHR | perms).to_d_type(), DT_CHR);
        assert_eq!(ZplNodeType::from_mode(S_IFBLK | perms).to_d_type(), DT_BLK);
        assert_eq!(ZplNodeType::from_mode(S_IFIFO | perms).to_d_type(), DT_FIFO);
        assert_eq!(
            ZplNodeType::from_mode(S_IFSOCK | perms).to_d_type(),
            DT_SOCK
        );
    }

    #[kani::proof]
    fn kani_sa_header_bounds_panic_free() {
        let mut buf: [u8; 24] = kani::any();
        // Force SA_MAGIC in half the paths so the parser reaches layout & length stepping.
        let use_magic: bool = kani::any();
        let endian = if kani::any() {
            Endianness::Little
        } else {
            Endianness::Big
        };
        if use_magic {
            let m = match endian {
                Endianness::Little => SA_MAGIC.to_le_bytes(),
                Endianness::Big => SA_MAGIC.to_be_bytes(),
            };
            buf[0] = m[0];
            buf[1] = m[1];
            buf[2] = m[2];
            buf[3] = m[3];
        }
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let slice = &buf[..len];
        if let Ok(Some((layout_num, hdr_size))) = parse_sa_header(slice, endian) {
            assert!(layout_num >= 1 && layout_num < 1024);
            assert!(hdr_size >= SA_HDR_MIN_SIZE && hdr_size <= len);
            assert_eq!(hdr_size % 8, 0);

            let mut var_idx = 0usize;
            let mut off = hdr_size;
            if let Ok(fixed) = step_sa_attr(slice, endian, hdr_size, 8, &mut var_idx, &mut off) {
                assert_eq!(fixed.len(), 8);
                assert_eq!(var_idx, 0);
                assert_eq!(off % 8, 0);
                if let Ok(var) = step_sa_attr(slice, endian, hdr_size, 0, &mut var_idx, &mut off) {
                    assert_eq!(var_idx, 1);
                    assert!(var.len() <= len);
                    assert_eq!(off % 8, 0);
                }
            }
        }
    }

    #[kani::proof]
    fn kani_spacemap_sm1_and_sm2_roundtrip() {
        let op = if kani::any() {
            SpaceMapOp::Alloc
        } else {
            SpaceMapOp::Free
        };
        let off1: u64 = kani::any();
        kani::assume(off1 <= SM1_MAX_OFFSET_UNITS);
        let run1: u64 = kani::any();
        kani::assume(run1 >= 1 && run1 <= SM1_MAX_RUN_UNITS);
        let w1 = encode_sm1(op, off1, run1).unwrap();
        let (dec1, consumed1) = decode_spacemap_word_pair(w1, None).unwrap();
        assert_eq!(consumed1, 1);
        assert_eq!(
            dec1,
            SpaceMapEntry::OneWord {
                op,
                offset_units: off1,
                run_units: run1,
            }
        );

        let vdev: u32 = kani::any();
        kani::assume(vdev <= 0x00ff_ffff);
        let off2: u64 = kani::any();
        kani::assume(off2 <= SM2_MAX_OFFSET_UNITS);
        let run2: u64 = kani::any();
        kani::assume(run2 >= 1 && run2 <= SM2_MAX_RUN_UNITS);
        let [s0, s1] = encode_sm2(vdev, op, off2, run2).unwrap();
        let (dec2, consumed2) = decode_spacemap_word_pair(s0, Some(s1)).unwrap();
        assert_eq!(consumed2, 2);
        assert_eq!(
            dec2,
            SpaceMapEntry::TwoWord {
                vdev_id: vdev,
                op,
                offset_units: off2,
                run_units: run2,
            }
        );

        let action: u8 = kani::any();
        kani::assume(action < 4);
        let pass: u16 = kani::any();
        kani::assume(pass < 1024);
        let txg: u64 = kani::any();
        kani::assume(txg < (1u64 << 50));
        let dw = encode_sm_debug(action, pass, txg);
        let (decd, consumed_d) = decode_spacemap_word_pair(dw, None).unwrap();
        assert_eq!(consumed_d, 1);
        assert_eq!(
            decd,
            SpaceMapEntry::Debug {
                action,
                sync_pass: pass,
                txg,
            }
        );
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_bounded_extent_set_alloc_free_coalesce() {
        let total = 64 * 4096u64;
        let mut set = BoundedExtentSet::<4>::new_single(0, total);
        let s1_pages: u64 = kani::any();
        kani::assume((1..=8).contains(&s1_pages));
        let s2_pages: u64 = kani::any();
        kani::assume((1..=8).contains(&s2_pages));

        let a1 = set.alloc_aligned(s1_pages * 4096, 4096).unwrap();
        let a2 = set.alloc_aligned(s2_pages * 4096, 4096).unwrap();
        assert_eq!(a1 % 4096, 0);
        assert_eq!(a2 % 4096, 0);
        // Allocated extents must be strictly disjoint
        assert!(a1 + s1_pages * 4096 <= a2 || a2 + s2_pages * 4096 <= a1);
        assert_eq!(set.total_bytes, total - (s1_pages + s2_pages) * 4096);

        // Free in either order -> must coalesce back to single full segment
        if kani::any() {
            set.free_and_coalesce(a1, s1_pages * 4096).unwrap();
            set.free_and_coalesce(a2, s2_pages * 4096).unwrap();
        } else {
            set.free_and_coalesce(a2, s2_pages * 4096).unwrap();
            set.free_and_coalesce(a1, s1_pages * 4096).unwrap();
        }
        assert_eq!(set.total_bytes, total);
        assert_eq!(set.count, 1);
        assert_eq!(set.slots[0].start, 0);
        assert_eq!(set.slots[0].len, total);
    }

    #[kani::proof]
    fn kani_zil_record_header_parse_bounded() {
        let buf: [u8; 32] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let endian = if kani::any() {
            Endianness::Little
        } else {
            Endianness::Big
        };
        if let Ok(hdr) = ZilRecordHeader::parse_bounded(&buf[..len], endian) {
            assert!(hdr.lrc_reclen as usize >= ZIL_LR_HEADER_SIZE);
            assert_eq!(hdr.lrc_reclen % 8, 0);
        }
    }

    #[kani::proof]
    #[kani::unwind(18)]
    fn kani_zil_header_roundtrip() {
        let endian = if kani::any() {
            Endianness::Little
        } else {
            Endianness::Big
        };
        let hdr = ZilHeader {
            zh_claim_txg: kani::any(),
            zh_replay_seq: kani::any(),
            zh_log: Blkptr::zero(),
            zh_claim_blk_seq: kani::any(),
            zh_flags: kani::any(),
            zh_claim_lr_seq: kani::any(),
            zh_pad: [0; 3],
        };
        let raw = hdr.to_bytes(endian);
        let parsed = ZilHeader::parse(&raw, endian).unwrap();
        assert_eq!(parsed.zh_claim_txg, hdr.zh_claim_txg);
        assert_eq!(parsed.zh_replay_seq, hdr.zh_replay_seq);
        assert!(parsed.zh_log.is_hole());
        assert_eq!(parsed.zh_claim_blk_seq, hdr.zh_claim_blk_seq);
        assert_eq!(parsed.zh_flags, hdr.zh_flags);
        assert_eq!(parsed.zh_claim_lr_seq, hdr.zh_claim_lr_seq);
        assert_eq!(parsed.zh_pad[0], 0);
        assert_eq!(parsed.zh_pad[1], 0);
        assert_eq!(parsed.zh_pad[2], 0);
    }

    // ---- ZFS-FV Specification-First Proofs ----

    #[kani::proof]
    fn kani_fv_snapshot_immutability_never_frees_pinned_blocks() {
        let birth: u64 = kani::any();
        let prev_snap_txg: u64 = kani::any();
        let is_hole: bool = kani::any();
        let is_embedded: bool = kani::any();

        let mut bp = Blkptr::zero();
        if !is_hole {
            if is_embedded {
                bp.prop = Blkptr::pack_embedded_prop(
                    64,
                    32,
                    CompressionAlgo::Off,
                    crate::blkptr::EmbeddedType::Data,
                    19,
                    0,
                    Endianness::Little,
                );
            } else {
                bp.dva[0] = Dva::from_fields(0, 0x10_0000, 4096, false);
                bp.prop = Blkptr::pack_prop(
                    4096,
                    4096,
                    CompressionAlgo::Off,
                    ChecksumAlgorithm::Fletcher4,
                    19,
                    0,
                    false,
                    false,
                    Endianness::Little,
                );
            }
            bp.birth_word = [0, birth];
        }

        let can_free = !bp.is_hole()
            && !bp.is_embedded()
            && should_free_replaced_bp(bp.logical_birth(), prev_snap_txg);

        if birth <= prev_snap_txg || bp.is_hole() || bp.is_embedded() {
            assert!(!can_free);
        } else {
            assert!(can_free);
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_fv_deferred_free_cow_non_reuse_in_txg() {
        // Free pool covers [0, 64 KiB); committed-in-old-TXG block lives at [64 KiB, 72 KiB).
        let old_start = 16 * 4096u64;
        let old_len = 2 * 4096u64;
        let old_end = old_start + old_len;
        let mut alloc = BoundedCowAllocator::<4>::new_single(0, old_start);

        // Quarantining the replaced block MUST NOT return it to free space in the open TXG.
        alloc.defer_free_in_txg(old_start, old_len).unwrap();
        assert_eq!(alloc.deferred_count, 1);
        assert_eq!(alloc.deferred_bytes, old_len);
        assert_eq!(alloc.free.total_bytes, old_start);

        // Reject duplicate deferred free or deferred free overlapping currently free space.
        assert!(alloc.defer_free_in_txg(old_start, 4096).is_err());
        assert!(alloc.defer_free_in_txg(0, 4096).is_err());

        let s1_pages: u64 = kani::any();
        kani::assume((1..=8).contains(&s1_pages));
        let s2_pages: u64 = kani::any();
        kani::assume((1..=8).contains(&s2_pages));

        let a1 = alloc.alloc_in_txg(s1_pages * 4096, 4096).unwrap();
        let a2 = alloc.alloc_in_txg(s2_pages * 4096, 4096).unwrap();

        // New CoW allocations inside this TXG are strictly disjoint from quarantined old_block
        // and from each other.
        assert!(a1 + s1_pages * 4096 <= old_start || a1 >= old_end);
        assert!(a2 + s2_pages * 4096 <= old_start || a2 >= old_end);
        assert!(a1 + s1_pages * 4096 <= a2 || a2 + s2_pages * 4096 <= a1);

        // Post-uberblock TXG finalization safely releases old_block into free space for TXG N+1.
        alloc.finalize_txg().unwrap();
        assert_eq!(alloc.deferred_count, 0);
        assert_eq!(alloc.deferred_bytes, 0);
        assert_eq!(
            alloc.free.total_bytes,
            old_start - (s1_pages + s2_pages) * 4096 + old_len
        );
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_fv_atomic_txg_crash_prefix_safety() {
        let old_txg: u64 = kani::any();
        kani::assume(old_txg >= 1 && old_txg < u64::MAX);

        let mut model = AtomicTxgCrashModel::new(old_txg);
        assert!(model.crash_recovery_is_consistent());
        assert_eq!(model.elected_txg(), old_txg);

        // Barrier checks: cannot stamp uberblock before CoW payloads or before flush().
        assert!(model.stamp_uberblock_label().is_err());
        assert!(model.write_cow_payloads(false).is_err());

        model.write_cow_payloads(true).unwrap();
        assert!(model.crash_recovery_is_consistent());
        assert_eq!(model.elected_txg(), old_txg);
        assert!(model.stamp_uberblock_label().is_err());

        model.flush_payloads().unwrap();
        assert!(model.crash_recovery_is_consistent());
        assert_eq!(model.elected_txg(), old_txg);

        let labels_written: u8 = kani::any();
        kani::assume(labels_written <= 4);
        let mut i = 0u8;
        while i < labels_written {
            model.stamp_uberblock_label().unwrap();
            assert!(model.crash_recovery_is_consistent());
            assert_eq!(model.elected_txg(), old_txg + 1);
            i += 1;
        }
        if labels_written == 0 {
            assert_eq!(model.elected_txg(), old_txg);
        } else {
            assert_eq!(model.elected_txg(), old_txg + 1);
        }
    }

    #[kani::proof]
    #[kani::unwind(16)]
    fn kani_fv_encrypted_iv_non_reuse_strictly_monotonic() {
        let bad_iv: u128 = kani::any();
        kani::assume(bad_iv > MAX_GCM_IV_96);
        assert!(IvNonceGenerator::new(1, bad_iv).is_err());

        let salt: u64 = kani::any();
        let iv0: u128 = kani::any();
        kani::assume(iv0 < MAX_GCM_IV_96);
        let mut g = IvNonceGenerator::new(salt, iv0).unwrap();

        let a = g.next_iv_strict().unwrap();
        let b = g.next_iv_strict().unwrap();
        let mut same = true;
        let mut i = 0usize;
        while i < 12 {
            if a[i] != b[i] {
                same = false;
            }
            i += 1;
        }
        assert!(!same);
        assert_eq!(g.next_iv_counter(), iv0 + 2);

        // Exhaustion of 96-bit IV counter MUST fail closed (never wrap to 0).
        let mut sat = IvNonceGenerator::new(salt, MAX_GCM_IV_96).unwrap();
        let _last = sat.next_iv_strict().unwrap();
        assert!(sat.next_iv_strict().is_err());

        // Salt rotation must yield strictly different salt or fail closed at u64::MAX.
        if salt < u64::MAX {
            let (new_salt, first_iv) = sat.next_salt_and_iv().unwrap();
            assert_eq!(u64::from_le_bytes(new_salt), salt + 1);
            let mut j = 0usize;
            while j < 12 {
                assert_eq!(first_iv[j], 0);
                j += 1;
            }
        } else {
            assert!(sat.next_salt_and_iv().is_err());
        }
    }

    #[kani::proof]
    fn kani_fv_scrub_progress_monotonic_and_sound() {
        let v1: u8 = kani::any();
        let g1: u8 = kani::any();
        let v2: u8 = kani::any();
        let g2: u8 = kani::any();
        let lsize1: u64 = kani::any();
        let psize1: u64 = kani::any();
        let lsize2: u64 = kani::any();
        let psize2: u64 = kani::any();
        kani::assume(lsize1 <= 16 * 1024 * 1024 && psize1 <= 16 * 1024 * 1024);
        kani::assume(lsize2 <= 16 * 1024 * 1024 && psize2 <= 16 * 1024 * 1024);
        let repair: bool = kani::any();

        let (c1, b1, r1, u1) = evaluate_bp_scrub_outcome(v1, g1, repair);
        assert!(r1 <= b1 && b1 <= c1 && u1 <= 1);
        if repair && (g1 & v1 & 0x07) != 0 {
            assert_eq!(r1, b1);
            assert_eq!(u1, 0);
        }

        let mut report = ScrubReport {
            valid_labels: 4,
            ..ScrubReport::default()
        };
        report.apply_bp_outcome(v1, g1, lsize1, psize1, repair);
        assert!(report.invariants_hold());

        let prev_blocks = report.blocks_examined;
        let prev_bytes = report.bytes_examined;
        let prev_dvas = report.dvas_checked;
        let prev_cksum = report.checksum_errors;
        let prev_rep = report.repaired_dvas;
        let prev_rep_bytes = report.repaired_bytes;
        let prev_unrec = report.unrecoverable_errors;

        report.apply_bp_outcome(v2, g2, lsize2, psize2, repair);
        assert!(report.invariants_hold());
        assert!(report.blocks_examined >= prev_blocks);
        assert!(report.bytes_examined >= prev_bytes);
        assert!(report.dvas_checked >= prev_dvas);
        assert!(report.checksum_errors >= prev_cksum);
        assert!(report.repaired_dvas >= prev_rep);
        assert!(report.repaired_bytes >= prev_rep_bytes);
        assert!(report.unrecoverable_errors >= prev_unrec);

        if repair
            && (v1 & 0x07) != 0
            && (g1 & v1 & 0x07) != 0
            && (v2 & 0x07) != 0
            && (g2 & v2 & 0x07) != 0
        {
            assert!(report.is_clean());
        }
    }

    #[kani::proof]
    fn kani_fv_gf256_field_axioms_and_inv() {
        let a: u8 = kani::any();
        let b: u8 = kani::any();

        assert_eq!(gf256_mul(a, 0), 0);
        assert_eq!(gf256_mul(0, a), 0);
        assert_eq!(gf256_mul(a, 1), a);
        assert_eq!(gf256_mul(1, a), a);
        assert_eq!(gf256_mul(a, 2), gf256_mul2(a));
        assert_eq!(gf256_mul(a, b), gf256_mul(b, a));
        if a != 0 {
            let inv = gf256_inv(a);
            assert_eq!(gf256_mul(a, inv), 1);
            assert_eq!(gf256_mul(inv, a), 1);
        } else {
            assert_eq!(gf256_inv(0), 0);
        }
    }

    #[kani::proof]
    fn kani_fv_raidz1_reconstruction_bijection() {
        let data: [u8; 3] = kani::any();
        let fail_col: usize = kani::any();
        kani::assume(fail_col < 4);
        let corrupt: u8 = kani::any();

        let (p_orig, _) = raidz_generate_byte_parity(data);
        let mut p = p_orig;
        let mut q = 0u8;
        let mut d = data;

        if fail_col == 0 {
            p = corrupt;
        } else {
            d[fail_col - 1] = corrupt;
        }

        let pat = RaidzFailurePattern::from_failed_cols(RaidzParity::Raidz1, 3, &[fail_col])
            .expect("valid single RAIDZ1 failure");
        raidz_reconstruct_byte_stripe(RaidzParity::Raidz1, &mut p, &mut q, &mut d, pat)
            .expect("single RAIDZ1 reconstruction succeeds");
        assert_eq!(d, data);
        assert_eq!(p, p_orig);

        let f1: usize = kani::any();
        let f2: usize = kani::any();
        kani::assume(f1 < f2 && f2 < 4);
        assert_eq!(
            RaidzFailurePattern::from_failed_cols(RaidzParity::Raidz1, 3, &[f1, f2]),
            Err(ZfsError::RaidzReconstructionFailed)
        );
    }

    #[kani::proof]
    fn kani_fv_raidz2_single_and_double_reconstruction_bijection() {
        let data: [u8; 3] = kani::any();
        let f1: usize = kani::any();
        let f2: usize = kani::any();
        kani::assume(f1 < 5 && f2 < 5);
        let corrupt1: u8 = kani::any();
        let corrupt2: u8 = kani::any();

        let (p_orig, q_orig) = raidz_generate_byte_parity(data);

        // Single-disk reconstruction across P, Q, and D0..D2.
        {
            let mut p = p_orig;
            let mut q = q_orig;
            let mut d = data;
            match f1 {
                0 => p = corrupt1,
                1 => q = corrupt1,
                idx => d[idx - 2] = corrupt1,
            }
            let pat = RaidzFailurePattern::from_failed_cols(RaidzParity::Raidz2, 3, &[f1])
                .expect("valid single RAIDZ2 failure");
            raidz_reconstruct_byte_stripe(RaidzParity::Raidz2, &mut p, &mut q, &mut d, pat)
                .expect("single RAIDZ2 reconstruction succeeds");
            assert_eq!(d, data);
            assert_eq!(p, p_orig);
            assert_eq!(q, q_orig);
        }

        // Double-disk reconstruction across all 2-of-5 pairs: (P,Q), (P,Dx), (Q,Dx), (Dx,Dy).
        if f1 < f2 {
            let mut p = p_orig;
            let mut q = q_orig;
            let mut d = data;
            for (fc, cval) in [(f1, corrupt1), (f2, corrupt2)] {
                match fc {
                    0 => p = cval,
                    1 => q = cval,
                    idx => d[idx - 2] = cval,
                }
            }
            let pat = RaidzFailurePattern::from_failed_cols(RaidzParity::Raidz2, 3, &[f1, f2])
                .expect("valid double RAIDZ2 failure");
            raidz_reconstruct_byte_stripe(RaidzParity::Raidz2, &mut p, &mut q, &mut d, pat)
                .expect("double RAIDZ2 reconstruction succeeds");
            assert_eq!(d, data);
            assert_eq!(p, p_orig);
            assert_eq!(q, q_orig);
        }
    }

    #[kani::proof]
    fn kani_fv_raidz_map_geometry_disjoint_and_aligned() {
        let is_z2: bool = kani::any();
        let parity = if is_z2 {
            RaidzParity::Raidz2
        } else {
            RaidzParity::Raidz1
        };
        let extra_col: bool = kani::any();
        let dcols = if is_z2 {
            if extra_col { 5 } else { 4 }
        } else if extra_col {
            4
        } else {
            3
        };
        let ashift_off: u32 = kani::any();
        kani::assume(ashift_off <= 3);
        let ashift = 9 + ashift_off;
        let odd_mib: bool = kani::any();
        let off_sec: u64 = kani::any();
        let sz_sec: u64 = kani::any();
        kani::assume(off_sec <= 15);
        kani::assume((1..=8).contains(&sz_sec));

        let offset = (if odd_mib { 1u64 << 20 } else { 0u64 }) + (off_sec << ashift);
        let size = sz_sec << ashift;
        let geom = raidz_map_geometry(offset, size, ashift, dcols, parity)
            .expect("valid bounded RAIDZ geometry");
        let unit = ((parity.nparity() as u64) + 1) << ashift;
        assert_eq!(geom.asize % unit, 0);
        assert!(geom.scols <= dcols);
        assert!(geom.nskip <= parity.nparity());
        assert_eq!(
            geom.swap_p_d0,
            matches!(parity, RaidzParity::Raidz1) && odd_mib
        );

        let col0 = geom.col_at(0).expect("col 0");
        let col1 = geom.col_at(1).expect("col 1");
        let b = offset >> ashift;
        let first_col = match dcols {
            3 => (b % 3) as usize,
            4 => (b % 4) as usize,
            _ => (b % 5) as usize,
        };
        let second_col = match dcols {
            3 => (first_col + 1) % 3,
            4 => (first_col + 1) % 4,
            _ => (first_col + 1) % 5,
        };
        if matches!(parity, RaidzParity::Raidz1) && odd_mib {
            // Odd-1 MiB RAIDZ1 swaps (devidx, offset) of col 0 (P) and col 1 (D0).
            assert_eq!(col0.devidx, second_col);
            assert_eq!(col1.devidx, first_col);
            assert_eq!(col0.size, col1.size);
        } else {
            assert_eq!(col0.devidx, first_col);
            assert_eq!(col1.devidx, second_col);
        }

        let mut data_bytes = 0u64;
        let mut dev_mask = 0u32;
        let mut c = 0usize;
        while c < 5 {
            if c < geom.scols {
                let col = geom.col_at(c).expect("col within scols");
                assert!(col.devidx < dcols);
                let bit = 1u32 << col.devidx;
                assert_eq!(dev_mask & bit, 0);
                dev_mask |= bit;
                assert_eq!(col.size & ((1u64 << ashift) - 1), 0);
                if c >= geom.firstdatacol {
                    data_bytes += col.size;
                }
            }
            c += 1;
        }
        assert_eq!(data_bytes, size);
    }

    #[kani::proof]
    fn kani_fv_encrypted_bp_dva2_and_fill_invariants() {
        let asize_w = (8u64 << 24) | 8; // 1 sector = 512B + 1 sector
        let d0 = Dva {
            words: [asize_w, 0x100],
        };
        let d1 = Dva {
            words: [asize_w, 0x200],
        };
        let salt: [u8; 8] = kani::any();
        let iv: [u8; 12] = kani::any();
        let mac: [u8; 16] = kani::any();
        let fill_low: u32 = kani::any();
        kani::assume(fill_low > 0);
        let le: bool = kani::any();

        let endian = if le {
            Endianness::Little
        } else {
            Endianness::Big
        };
        let prop = Blkptr::pack_prop(
            4096,
            4096,
            CompressionAlgo::Off,
            ChecksumAlgorithm::Sha256,
            19, // DMU_OT_PLAIN_FILE_CONTENTS (encrypted L0 data)
            0,
            true,
            false,
            endian,
        );
        let mut bp = Blkptr {
            dva: [d0, d1, Dva::new(0, 0)],
            prop,
            prop2: 0,
            pad: 0,
            birth_word: [10, 10],
            fill: u64::from(fill_low),
            cksum: ZioCksum::new([0x1111_2222, 0x3333_4444, 0, 0]),
        };

        assert!(bp.is_encrypted());
        assert_eq!(bp.ndvas(true), 2);
        assert_eq!(bp.asize(true), d0.asize() + d1.asize());

        encode_bp_crypt_params(&mut bp, &salt, &iv, &mac);
        assert_eq!(decode_bp_crypt_params(&bp), (salt, iv, mac));
        assert_eq!(bp.fill_count(true), u64::from(fill_low));
        assert_eq!(bp.ndvas(true), 2);
        assert_eq!(bp.asize(true), d0.asize() + d1.asize());
    }

    #[kani::proof]
    fn kani_fv_encrypted_bp_mac_and_fill_non_enc_roundtrip() {
        let d2 = Dva {
            words: [0x1234, 0x5678],
        };
        let mac: [u8; 16] = kani::any();
        let fill64: u64 = kani::any();
        let le: bool = kani::any();
        let level: u8 = kani::any();
        kani::assume(level <= 7);

        let prop = (u64::from(le) << 63) | (u64::from(level) << 56);
        let mut bp = Blkptr {
            dva: [Dva { words: [8, 0x40] }, Dva::new(0, 0), d2],
            prop,
            prop2: 0,
            pad: 0,
            birth_word: [20, 20],
            fill: fill64,
            cksum: ZioCksum::new([0xaaaa, 0xbbbb, 0, 0]),
        };

        assert!(!bp.is_encrypted());
        encode_bp_mac(&mut bp, &mac);
        assert_eq!(decode_bp_mac(&bp), mac);
        assert_eq!(bp.fill_count(false), fill64);
        assert_eq!(bp.dva[2], d2);
        assert_eq!(bp.cksum.words[0], 0xaaaa);
        assert_eq!(bp.cksum.words[1], 0xbbbb);
    }

    #[kani::proof]
    fn kani_fv_raidz_failure_pattern_rejects_excess_and_dups() {
        let is_z2: bool = kani::any();
        let parity = if is_z2 {
            RaidzParity::Raidz2
        } else {
            RaidzParity::Raidz1
        };
        let dcols: usize = kani::any();
        kani::assume((3..=6).contains(&dcols) && dcols > parity.nparity());
        let ndata = dcols - parity.nparity();

        assert_eq!(
            RaidzFailurePattern::from_failed_cols(parity, ndata, &[]),
            Ok(RaidzFailurePattern::Healthy)
        );

        let c0: usize = kani::any();
        let c1: usize = kani::any();
        let c2: usize = kani::any();
        kani::assume(c0 < dcols && c1 < dcols && c2 < dcols);

        if c0 == c1 {
            assert!(RaidzFailurePattern::from_failed_cols(parity, ndata, &[c0, c1]).is_err());
        }
        assert_eq!(
            RaidzFailurePattern::from_failed_cols(parity, ndata, &[c0, c1, c2]),
            Err(ZfsError::RaidzReconstructionFailed)
        );

        let oob: usize = kani::any();
        kani::assume(oob >= dcols && oob <= 16);
        assert!(RaidzFailurePattern::from_failed_cols(parity, ndata, &[oob]).is_err());
    }
}

#[cfg(test)]
mod host_twins {
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::cmp::Ordering;

    use crate::SliceDevice;
    use crate::blkptr::{Blkptr, CompressionAlgo, Dva, EmbeddedType};
    use crate::checksum::{
        ChecksumAlgorithm, Endianness, ZEC_MAGIC, ZioCksum, blake3_hash, blake3_keyed_hash,
        compute_block_checksum, fletcher2_byteswap, fletcher2_native, fletcher4_byteswap,
        fletcher4_native, sha256_digest, stamp_embedded_tail, stamp_label_eck,
        verify_embedded_tail, verify_label_eck, zio_checksum_blake3_byteswap,
        zio_checksum_blake3_native, zio_checksum_sha256,
    };
    use crate::compress::{
        zfs_lz4_decompress, zfs_zle_decompress, zfs_zstd_parse_header, zstd_decompress_frame,
    };
    use crate::crypto::{
        WrappingKey, ZioCryptKey, ZioCryptSuite, aes_gcm_decrypt, aes_gcm_encrypt, hkdf_sha256,
        hkdf_sha512, pbkdf2_hmac_sha1, sha1::sha1_digest, sha512::sha512_digest,
    };
    use crate::error::ZfsError;
    use crate::label::{
        VDEV_LABEL_SIZE, VDEV_LABEL_START_SIZE, VDEV_PHYS_OFFSET, VDEV_UBERBLOCK_RING_OFFSET,
        format_vdev_phys, probe_vdev, probe_vdev_with_max_txg, read_vdev_label, vdev_label_bases,
        vdev_label_offset,
    };
    use crate::nvlist::{NvList, NvValue, VdevLabelConfig, decode_xdr_nvlist, encode_xdr_nvlist};
    use crate::uberblock::{
        MMP_MAGIC, SPA_VERSION_FEATURES, UBERBLOCK_MAGIC, Uberblock, compare_uberblocks,
        elect_best_uberblock, uberblock_count_for_ashift, uberblock_shift_for_ashift,
        uberblock_size_for_ashift,
    };
    use crate::zio::{ZioReadContext, format_gang_header, read_block, read_embedded_bp};

    fn hex(bytes: &[u8]) -> String {
        const LUT: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            s.push(LUT[(b >> 4) as usize] as char);
            s.push(LUT[(b & 0x0f) as usize] as char);
        }
        s
    }

    // ---- Twin 1: Blkptr bitfield roundtrip & edge cases ----

    #[test]
    fn twin_blkptr_bitfields_roundtrip() {
        let cases = [
            (0u32, 0u64, 512u64, false, Endianness::Little),
            (3, 0x1234_0000, 4096, false, Endianness::Little),
            (
                0x00ff_ffff,
                0x7fff_ffe0_0000,
                0x00ff_fe00,
                true,
                Endianness::Big,
            ),
        ];

        for (vdev, offset, asize, gang, endian) in cases {
            let dva = Dva::from_fields(vdev, offset, asize, gang);
            assert_eq!(dva.vdev(), vdev);
            assert_eq!(dva.offset(), offset);
            assert_eq!(dva.asize(), asize);
            assert_eq!(dva.is_gang(), gang);
            assert_eq!(dva.physical_offset(), Some(offset + 4 * 1024 * 1024));

            let mut bp = Blkptr::zero();
            bp.dva[0] = dva;
            bp.prop = Blkptr::pack_prop(
                128 * 1024,
                4096,
                CompressionAlgo::Zstd,
                ChecksumAlgorithm::Blake3,
                19,
                2,
                true,
                true,
                endian,
            );
            bp.prop2 = 1u64 << 63; // rewrite
            bp.birth_word = [42, 10];
            bp.fill = (0xdead_beefu64 << 32) | 7;
            bp.cksum = ZioCksum::new([1, 2, 3, 4]);

            let bytes = bp.to_bytes(endian);
            let decoded = Blkptr::from_bytes(&bytes, endian);
            assert_eq!(decoded, bp);
            assert_eq!(decoded.lsize(), 128 * 1024);
            assert_eq!(decoded.psize(), 4096);
            assert_eq!(decoded.compression(), Some(CompressionAlgo::Zstd));
            assert_eq!(decoded.checksum(), Some(ChecksumAlgorithm::Blake3));
            assert_eq!(decoded.object_type(), 19);
            assert_eq!(decoded.level(), 2);
            assert!(decoded.uses_crypt());
            assert!(decoded.has_indirect_mac_cksum());
            assert!(decoded.is_dedup());
            assert_eq!(decoded.byte_order(), endian);
            assert!(decoded.is_rewrite());
            assert_eq!(decoded.logical_birth(), 10);
            assert_eq!(decoded.physical_birth(), 42);
            assert_eq!(decoded.birth(), 42);
            assert_eq!(decoded.crypt_iv2(), 0xdead_beef);
            assert_eq!(decoded.fill_count(true), 7);
            assert_eq!(decoded.fill_count(false), (0xdead_beefu64 << 32) | 7);
            assert_eq!(decoded.crypt_mac(), [3, 4]);
        }

        // Embedded BP payload extraction roundtrip
        let mut ebp = Blkptr::zero();
        ebp.prop = Blkptr::pack_embedded_prop(
            48,
            16,
            CompressionAlgo::Lz4,
            EmbeddedType::Data,
            19,
            0,
            Endianness::Little,
        );
        ebp.dva[0].words[0] = u64::from_le_bytes(*b"hello mo");
        ebp.dva[0].words[1] = u64::from_le_bytes(*b"ss-zfs!!");
        ebp.birth_word[1] = 99;
        assert!(ebp.is_embedded());
        assert_eq!(ebp.lsize(), 48);
        assert_eq!(ebp.psize(), 0);
        assert_eq!(ebp.embedded_lsize(), Some(48));
        assert_eq!(ebp.embedded_psize(), Some(16));
        assert_eq!(ebp.checksum(), Some(ChecksumAlgorithm::Off));
        assert_eq!(ebp.logical_birth(), 99);
        assert_eq!(ebp.physical_birth(), 0);
        let (payload, len) = ebp.embedded_payload().unwrap();
        assert_eq!(len, 16);
        assert_eq!(&payload[..len], b"hello moss-zfs!!");
    }

    // ---- Twin 2: XDR nvlist panic-freedom, recursion guard, & roundtrip ----

    #[test]
    fn twin_xdr_nvlist_panic_free_and_roundtrip() {
        // Adversarial & truncated inputs must never panic.
        let fuzz_inputs: &[&[u8]] = &[
            &[],
            &[1],
            &[1, 1, 0, 0],
            &[99, 1, 0, 0, 0, 0, 0, 0],
            &[1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1], // bad version
            // Huge string length / nelem attack
            &[
                1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 20, 0, 0, 0, 20, 0xff, 0xff, 0xff,
                0xff,
            ],
            // Huge UINT64_ARRAY nelem
            &[
                1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 40, 0, 0, 0, 40, 0, 0, 0, 1, b'a', 0,
                0, 0, 0, 0, 0, 16, 0x7f, 0xff, 0xff, 0xff, 0x7f, 0xff, 0xff, 0xff,
            ],
        ];
        for sample in fuzz_inputs {
            let _ = decode_xdr_nvlist(sample);
        }

        // Deterministic PRNG byte fuzz (1000 arbitrary slices).
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut buf = [0u8; 64];
        for i in 0..1000usize {
            let len = i % (buf.len() + 1);
            for b in &mut buf[..len] {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (state >> 56) as u8;
            }
            if let Ok((_nvl, consumed)) = decode_xdr_nvlist(&buf[..len]) {
                assert!(consumed <= len);
            }
        }

        // Excessive nesting (> MAX_RECURSION_DEPTH = 16) must fail cleanly.
        let mut deep = NvList::new();
        for _ in 0..20 {
            let mut outer = NvList::new();
            outer.insert("child", NvValue::NvList(deep));
            deep = outer;
        }
        let encoded_deep = encode_xdr_nvlist(&deep);
        assert_eq!(
            decode_xdr_nvlist(&encoded_deep),
            Err(ZfsError::RecursionLimitExceeded { max_depth: 16 })
        );

        // Full realistic OpenZFS vdev label config roundtrip.
        let mut features = NvList::new();
        features.insert("com.delphix:hole_birth", NvValue::Boolean);
        features.insert("org.openzfs:blake3", NvValue::Boolean);
        features.insert("com.datto:encryption", NvValue::Boolean);

        let mut vdev_tree = NvList::new();
        vdev_tree.insert("type", NvValue::String(String::from("file")));
        vdev_tree.insert("id", NvValue::Uint64(0));
        vdev_tree.insert("guid", NvValue::Uint64(0x1122_3344_5566_7788));
        vdev_tree.insert("path", NvValue::String(String::from("/dev/vda")));
        vdev_tree.insert("ashift", NvValue::Uint64(12));
        vdev_tree.insert("asize", NvValue::Uint64(64 * 1024 * 1024));
        vdev_tree.insert("metaslab_array", NvValue::Uint64(64));
        vdev_tree.insert("metaslab_shift", NvValue::Uint64(24));

        let mut root = NvList::new();
        root.insert("version", NvValue::Uint64(5000));
        root.insert("name", NvValue::String(String::from("cyrene")));
        root.insert("state", NvValue::Uint64(0));
        root.insert("txg", NvValue::Uint64(42));
        root.insert("pool_guid", NvValue::Uint64(0xabcd_ef01_2345_6789));
        root.insert("top_guid", NvValue::Uint64(0x1122_3344_5566_7788));
        root.insert("guid", NvValue::Uint64(0x1122_3344_5566_7788));
        root.insert("vdev_children", NvValue::Uint64(1));
        root.insert("vdev_tree", NvValue::NvList(vdev_tree));
        root.insert("features_for_read", NvValue::NvList(features));
        root.insert("bytes", NvValue::ByteArray(vec![1, 2, 3, 4, 5]));
        root.insert("u64s", NvValue::Uint64Array(vec![10, 20, 30]));
        root.insert(
            "strs",
            NvValue::StringArray(vec![String::from("one"), String::from("two")]),
        );

        let encoded = encode_xdr_nvlist(&root);
        let (decoded, consumed) = decode_xdr_nvlist(&encoded).unwrap();
        assert_eq!(consumed, encoded.len());
        assert_eq!(decoded, root);

        let cfg = VdevLabelConfig::from_nvlist(&decoded).unwrap();
        assert_eq!(cfg.version, 5000);
        assert_eq!(cfg.name, "cyrene");
        assert_eq!(cfg.txg, 42);
        assert_eq!(cfg.pool_guid, 0xabcd_ef01_2345_6789);
        assert_eq!(cfg.ashift(), Some(12));
        assert_eq!(cfg.features_for_read.len(), 3);
        assert!(
            cfg.features_for_read
                .iter()
                .any(|f| f == "org.openzfs:blake3")
        );
    }

    // ---- Twin 3: Checksums (Fletcher2/4, SHA-256, BLAKE3) & zio_eck_t tail ----

    #[test]
    fn twin_checksums_and_tail_verification() {
        // NIST FIPS 180-4 SHA-256 test vectors
        assert_eq!(
            hex(&sha256_digest(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256_digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256_digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // OpenZFS SHA-256 packs digest as four big-endian u64 words
        let zsha = zio_checksum_sha256(b"abc");
        assert_eq!(
            zsha.words,
            [
                0xba78_16bf_8f01_cfea,
                0x4141_40de_5dae_2223,
                0xb003_61a3_9617_7a9c,
                0xb410_ff61_f200_15ad,
            ]
        );

        // Official BLAKE3 test vectors (unkeyed & multi-chunk Merkle tree)
        // Input pattern: byte i = (i % 251) as u8
        let pattern = |len: usize| -> Vec<u8> { (0..len).map(|i| (i % 251) as u8).collect() };
        assert_eq!(
            hex(&blake3_hash(&pattern(0))),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(
            hex(&blake3_hash(&pattern(1))),
            "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"
        );
        assert_eq!(
            hex(&blake3_hash(&pattern(64))),
            "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"
        );
        assert_eq!(
            hex(&blake3_hash(&pattern(1024))),
            "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"
        );
        assert_eq!(
            hex(&blake3_hash(&pattern(1025))),
            "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"
        );
        assert_eq!(
            hex(&blake3_hash(&pattern(2048))),
            "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"
        );
        assert_eq!(
            hex(&blake3_hash(&pattern(2049))),
            "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030"
        );

        // Official BLAKE3 keyed test vectors ("whats the Elvish word for friend")
        let key = *b"whats the Elvish word for friend";
        assert_eq!(
            hex(&blake3_keyed_hash(&key, &pattern(0))),
            "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26"
        );
        assert_eq!(
            hex(&blake3_keyed_hash(&key, &pattern(1025))),
            "357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69"
        );
        assert_eq!(
            hex(&blake3_keyed_hash(&key, &pattern(2048))),
            "879cf1fa2ea0e79126cb1063617a05b6ad9d0b696d0d757cf053439f60a99dd1"
        );
        assert_eq!(
            hex(&blake3_keyed_hash(&key, &pattern(2049))),
            "9f29700902f7c86e514ddc4df1e3049f258b2472b6dd5267f61bf13983b78dd5"
        );
        let b3_nat = zio_checksum_blake3_native(&key, &pattern(64));
        let b3_swap = zio_checksum_blake3_byteswap(&key, &pattern(64));
        assert_eq!(b3_nat.swap_bytes(), b3_swap);
        assert_eq!(
            compute_block_checksum(
                ChecksumAlgorithm::Blake3,
                Endianness::host(),
                &pattern(64),
                Some(&key)
            ),
            Ok(b3_nat)
        );
        assert_eq!(
            compute_block_checksum(
                ChecksumAlgorithm::Blake3,
                Endianness::host(),
                &pattern(64),
                None
            ),
            Err(ZfsError::MissingChecksumSalt)
        );

        // Fletcher-2 & Fletcher-4 exact recurrence + native/byteswap symmetry
        let mut f4_in = [0u8; 16];
        for i in 0..4u32 {
            f4_in[i as usize * 4..i as usize * 4 + 4].copy_from_slice(&(i + 1).to_ne_bytes());
        }
        // f = [1, 2, 3, 4] => a=10, b=1+3+6+10=20, c=1+4+10+20=35, d=1+5+15+35=56
        assert_eq!(fletcher4_native(&f4_in).unwrap().words, [10, 20, 35, 56]);
        let mut f4_swapped = [0u8; 16];
        for i in 0..4u32 {
            f4_swapped[i as usize * 4..i as usize * 4 + 4]
                .copy_from_slice(&(i + 1).swap_bytes().to_ne_bytes());
        }
        assert_eq!(
            fletcher4_byteswap(&f4_swapped).unwrap().words,
            [10, 20, 35, 56]
        );

        let mut f2_in = [0u8; 32];
        f2_in[0..8].copy_from_slice(&1u64.to_ne_bytes());
        f2_in[8..16].copy_from_slice(&2u64.to_ne_bytes());
        f2_in[16..24].copy_from_slice(&3u64.to_ne_bytes());
        f2_in[24..32].copy_from_slice(&4u64.to_ne_bytes());
        // pair0=(1,2) => a0=1,a1=2,b0=1,b1=2; pair1=(3,4) => a0=4,a1=6,b0=5,b1=8
        assert_eq!(fletcher2_native(&f2_in).unwrap().words, [4, 6, 5, 8]);
        let mut f2_swapped = [0u8; 32];
        f2_swapped[0..8].copy_from_slice(&1u64.swap_bytes().to_ne_bytes());
        f2_swapped[8..16].copy_from_slice(&2u64.swap_bytes().to_ne_bytes());
        f2_swapped[16..24].copy_from_slice(&3u64.swap_bytes().to_ne_bytes());
        f2_swapped[24..32].copy_from_slice(&4u64.swap_bytes().to_ne_bytes());
        assert_eq!(fletcher2_byteswap(&f2_swapped).unwrap().words, [4, 6, 5, 8]);

        // Embedded tail checksums (SHA-256 label & Fletcher-4) in both LE and BE + bitflip detection
        for endian in [Endianness::Little, Endianness::Big] {
            let mut blk = [0x5au8; 1024];
            let offset = 0x4000u64;
            let eck = stamp_label_eck(&mut blk, offset, endian).unwrap();
            assert_eq!(eck.magic, ZEC_MAGIC);
            let (verified, det) = verify_label_eck(&blk, offset).unwrap();
            assert_eq!(verified, eck);
            assert_eq!(det, endian);
            // Wrong offset must fail!
            assert!(verify_label_eck(&blk, offset + 4096).is_err());
            // Flip 1 bit in payload -> must fail!
            blk[17] ^= 0x04;
            assert!(matches!(
                verify_label_eck(&blk, offset),
                Err(ZfsError::ChecksumMismatch { .. })
            ));

            let mut f4_blk = [0xa5u8; 128];
            let ver = ZioCksum::new([0x1234, 0, 0, 0]);
            stamp_embedded_tail(&mut f4_blk, ChecksumAlgorithm::Fletcher4, ver, endian).unwrap();
            assert!(verify_embedded_tail(&f4_blk, ChecksumAlgorithm::Fletcher4, ver).is_ok());
            f4_blk[3] ^= 1;
            assert!(verify_embedded_tail(&f4_blk, ChecksumAlgorithm::Fletcher4, ver).is_err());
        }
    }

    // ---- Twin 4: Uberblock election & synthetic 4-label vdev probe ----

    #[test]
    fn twin_uberblock_election_and_synthetic_vdev_probe() {
        assert_eq!(uberblock_shift_for_ashift(9), 10);
        assert_eq!(uberblock_shift_for_ashift(10), 10);
        assert_eq!(uberblock_shift_for_ashift(12), 12);
        assert_eq!(uberblock_shift_for_ashift(16), 13);
        assert_eq!(uberblock_size_for_ashift(12), 4096);
        assert_eq!(uberblock_count_for_ashift(12), 32);
        assert_eq!(uberblock_size_for_ashift(9), 1024);
        assert_eq!(uberblock_count_for_ashift(9), 128);

        let make_ub = |txg: u64, ts: u64, mmp_seq: Option<u16>| Uberblock {
            magic: UBERBLOCK_MAGIC,
            version: SPA_VERSION_FEATURES,
            txg,
            guid_sum: 0xdead_beef,
            timestamp: ts,
            rootbp: Blkptr::zero(),
            software_version: SPA_VERSION_FEATURES,
            mmp_magic: if mmp_seq.is_some() { MMP_MAGIC } else { 0 },
            mmp_delay: 0,
            mmp_config: mmp_seq.map_or(0, |s| (u64::from(s) << 32) | 0x02),
            checkpoint_txg: 0,
            raidz_reflow_info: 0,
        };

        let u1 = make_ub(10, 1000, None);
        let u2 = make_ub(10, 1001, Some(1));
        let u3 = make_ub(10, 1001, Some(5));
        let u4 = make_ub(15, 900, None);
        let mut invalid = make_ub(99, 9999, None);
        invalid.magic = 0;

        assert_eq!(compare_uberblocks(&u1, &u2), Ordering::Less);
        assert_eq!(compare_uberblocks(&u2, &u3), Ordering::Less);
        assert_eq!(compare_uberblocks(&u3, &u4), Ordering::Less);
        assert_eq!(
            elect_best_uberblock(&[u1, u2, u3, u4, invalid], None),
            Some(&u4)
        );
        assert_eq!(
            elect_best_uberblock(&[u1, u2, u3, u4, invalid], Some(10)),
            Some(&u3)
        );

        // Build a minimal 2 MiB synthetic vdev image with all 4 labels (L0..L3) and ashift=12.
        let dev_size = 2 * 1024 * 1024usize;
        let mut img = vec![0u8; dev_size];
        let bases = vdev_label_bases(dev_size as u64).unwrap();
        assert_eq!(bases, [0, 0x4_0000, 0x18_0000, 0x1c_0000]);

        let mut vdev_tree = NvList::new();
        vdev_tree.insert("type", NvValue::String(String::from("file")));
        vdev_tree.insert("id", NvValue::Uint64(0));
        vdev_tree.insert("guid", NvValue::Uint64(12345));
        vdev_tree.insert("ashift", NvValue::Uint64(12));

        let mut cfg_nvl = NvList::new();
        cfg_nvl.insert("version", NvValue::Uint64(5000));
        cfg_nvl.insert("name", NvValue::String(String::from("synth")));
        cfg_nvl.insert("state", NvValue::Uint64(0));
        cfg_nvl.insert("txg", NvValue::Uint64(4));
        cfg_nvl.insert("pool_guid", NvValue::Uint64(99999));
        cfg_nvl.insert("top_guid", NvValue::Uint64(12345));
        cfg_nvl.insert("guid", NvValue::Uint64(12345));
        cfg_nvl.insert("vdev_tree", NvValue::NvList(vdev_tree));

        let ub_old = make_ub(12, 1_700_000_012, None);
        let ub_best = make_ub(19, 1_700_000_019, None);

        for l in 0..4 {
            let phys_off = vdev_label_offset(dev_size as u64, l, VDEV_PHYS_OFFSET as u64).unwrap();
            let phys = format_vdev_phys(&cfg_nvl, phys_off, Endianness::Little).unwrap();
            img[phys_off as usize..phys_off as usize + phys.len()].copy_from_slice(&phys);

            let slot12_off = vdev_label_offset(
                dev_size as u64,
                l,
                (VDEV_UBERBLOCK_RING_OFFSET + 12 * 4096) as u64,
            )
            .unwrap();
            let mut slot_buf = vec![0u8; 4096];
            ub_old
                .write_slot(&mut slot_buf, slot12_off, Endianness::Little)
                .unwrap();
            img[slot12_off as usize..slot12_off as usize + 4096].copy_from_slice(&slot_buf);

            let slot19_off = vdev_label_offset(
                dev_size as u64,
                l,
                (VDEV_UBERBLOCK_RING_OFFSET + 19 * 4096) as u64,
            )
            .unwrap();
            ub_best
                .write_slot(&mut slot_buf, slot19_off, Endianness::Little)
                .unwrap();
            img[slot19_off as usize..slot19_off as usize + 4096].copy_from_slice(&slot_buf);
        }

        let dev = SliceDevice::new(&img);
        let probe = probe_vdev(&dev).unwrap();
        assert_eq!(probe.valid_label_count(), 4);
        assert_eq!(probe.ashift, 12);
        assert_eq!(probe.best_label().config.name, "synth");
        assert_eq!(probe.best_label().config.pool_guid, 99999);
        assert_eq!(probe.active_uberblock.uberblock.txg, 19);
        assert_eq!(probe.active_uberblock.slot_index, 19);
        assert_eq!(probe.scan_stats.valid_uberblocks, 8);
        assert_eq!(probe.scan_stats.corrupted_slots, 0);

        // Any one complete label suffices, including either trailing label.
        for (index, &base) in bases.iter().enumerate() {
            let mut single = vec![0u8; dev_size];
            let start = base as usize;
            let end = start + crate::VDEV_LABEL_SIZE;
            single[start..end].copy_from_slice(&img[start..end]);
            let recovered = probe_vdev(&SliceDevice::new(&single)).unwrap();
            assert_eq!(recovered.valid_label_count(), 1);
            assert_eq!(recovered.best_label().label_index, index);
            assert_eq!(recovered.best_label().config, probe.best_label().config);
            assert_eq!(recovered.active_uberblock.uberblock, ub_best);
        }

        // Capped election selects TXG 12
        let capped = probe_vdev_with_max_txg(&dev, Some(15)).unwrap();
        assert_eq!(capped.active_uberblock.uberblock.txg, 12);

        // Corrupt L0 nvlist -> L0 rejected, probe still succeeds with 3 valid labels!
        img[VDEV_PHYS_OFFSET + 32] ^= 0x80;
        let dev_l0_bad = SliceDevice::new(&img);
        assert!(matches!(
            read_vdev_label(&dev_l0_bad, 0),
            Err(ZfsError::ChecksumMismatch { .. })
        ));
        let probe_l0_bad = probe_vdev(&dev_l0_bad).unwrap();
        assert_eq!(probe_l0_bad.valid_label_count(), 3);
        assert_eq!(probe_l0_bad.active_uberblock.uberblock.txg, 19);

        // Corrupt slot 19 across all 4 labels -> falls back cleanly to TXG 12!
        for l in 0..4 {
            let slot19_off = vdev_label_offset(
                dev_size as u64,
                l,
                (VDEV_UBERBLOCK_RING_OFFSET + 19 * 4096) as u64,
            )
            .unwrap() as usize;
            img[slot19_off + 24] ^= 0x01;
        }
        let dev_ub_bad = SliceDevice::new(&img);
        let probe_ub_bad = probe_vdev(&dev_ub_bad).unwrap();
        assert_eq!(probe_ub_bad.active_uberblock.uberblock.txg, 12);
        assert_eq!(probe_ub_bad.scan_stats.corrupted_slots, 4);

        // Corrupt all remaining labels L1..L3 -> probe fails with NoValidLabel!
        for l in 1..4 {
            let phys_off =
                vdev_label_offset(dev_size as u64, l, VDEV_PHYS_OFFSET as u64).unwrap() as usize;
            img[phys_off + 32] ^= 0x80;
        }
        assert_eq!(
            probe_vdev(&SliceDevice::new(&img)),
            Err(ZfsError::NoValidLabel)
        );

        let _ = VDEV_LABEL_SIZE;
    }

    // ---- Twin 5: LZ4, ZLE, ZSTD, and Embedded BP decoding ----

    #[test]
    fn twin_compression_and_embedded_bp() {
        // LZ4: 4-byte BE length + literal "abcd" + overlapping RLE match (offset=4, len=8) => "abcdabcdabcd"
        let lz4_payload: [u8; 11] = [
            0, 0, 0, 7,    // BE compressed length = 7
            0x44, // token: 4 literals, match_len = 4 + 4 = 8
            b'a', b'b', b'c', b'd', // 4 literals
            4, 0, // LE offset = 4
        ];
        let mut lz4_out = [0u8; 12];
        zfs_lz4_decompress(&lz4_payload, &mut lz4_out).unwrap();
        assert_eq!(&lz4_out, b"abcdabcdabcd");
        // Truncated or malformed LZ4 must fail cleanly (never panic)
        assert!(zfs_lz4_decompress(&lz4_payload[..3], &mut lz4_out).is_err());
        assert!(zfs_lz4_decompress(&lz4_payload, &mut [0u8; 10]).is_err());

        // ZLE (n=64): 3 literals "xyz" (b=2), then 5 zeros (b = 64 + 5 - 1 = 68)
        let zle_payload: [u8; 5] = [2, b'x', b'y', b'z', 68];
        let mut zle_out = [0xffu8; 8];
        zfs_zle_decompress(&zle_payload, &mut zle_out).unwrap();
        assert_eq!(&zle_out, b"xyz\0\0\0\0\0");
        assert!(zfs_zle_decompress(&zle_payload, &mut [0u8; 7]).is_err());

        // Embedded BP with LZ4 payload
        let mut ebp = Blkptr::zero();
        ebp.prop = Blkptr::pack_embedded_prop(
            12,
            lz4_payload.len() as u64,
            CompressionAlgo::Lz4,
            EmbeddedType::Data,
            19,
            0,
            Endianness::Little,
        );
        let mut w0 = [0u8; 8];
        w0.copy_from_slice(&lz4_payload[..8]);
        let mut w1 = [0u8; 8];
        w1[..3].copy_from_slice(&lz4_payload[8..11]);
        ebp.dva[0].words[0] = u64::from_le_bytes(w0);
        ebp.dva[0].words[1] = u64::from_le_bytes(w1);
        let emb_res = read_embedded_bp(&ebp).unwrap();
        assert_eq!(emb_res.data, b"abcdabcdabcd");
        assert!(emb_res.dva_used.is_none());

        // ZSTD header parsing (level 3, version 1.4.5 = 10405 = 0x0028A5)
        let zhdr = [0, 0, 0, 12, 0x03, 0x00, 0x28, 0xa5];
        let meta = zfs_zstd_parse_header(&zhdr).unwrap();
        assert_eq!(meta.compressed_len, 12);
        assert_eq!(meta.level, 3);
        assert_eq!(meta.version, 10405);

        // Minimal RFC 8878 ZSTD frame: magic + FHD(single_segment=1, fcs=1B) + fcs=5 + Raw block("hello")
        let zframe: [u8; 14] = [
            0x28,
            0xb5,
            0x2f,
            0xfd, // ZSTD magic
            0x20, // FHD: single_segment=1, fcs_flag=0 (1-byte FCS)
            5,    // FCS = 5
            (5 << 3) | 1,
            0,
            0, // last_block=1, type=Raw(0), size=5
            b'h',
            b'e',
            b'l',
            b'l',
            b'o',
        ];
        assert_eq!(zstd_decompress_frame(&zframe, 64).unwrap(), b"hello");

        // RLE ZSTD frame: 10 x 'Z'
        let zrle: [u8; 10] = [
            0x28,
            0xb5,
            0x2f,
            0xfd,
            0x20,
            10,
            (10 << 3) | (1 << 1) | 1,
            0,
            0,
            b'Z',
        ];
        assert_eq!(zstd_decompress_frame(&zrle, 64).unwrap(), [b'Z'; 10]);
    }

    // ---- Twin 6: NIST/RFC Crypto Vectors & Fail-Closed AES-256-GCM ----

    #[test]
    fn twin_crypto_vectors_and_fail_closed() {
        // FIPS 180-4 SHA-1 & SHA-512
        assert_eq!(
            hex(&sha1_digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex(&sha512_digest(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );

        // RFC 6070 PBKDF2-HMAC-SHA1 Test Vectors
        let mut dk = [0u8; 20];
        pbkdf2_hmac_sha1(b"password", b"salt", 1, &mut dk);
        assert_eq!(hex(&dk), "0c60c80f961f0e71f3a9b524af6012062fe037a6");
        pbkdf2_hmac_sha1(b"password", b"salt", 2, &mut dk);
        assert_eq!(hex(&dk), "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957");

        // RFC 5869 HKDF-SHA256 Test Case 1
        let ikm = [0x0bu8; 22];
        let salt: [u8; 13] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let info: [u8; 10] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let mut okm = [0u8; 42];
        hkdf_sha256(&ikm, &salt, &info, &mut okm).unwrap();
        assert_eq!(
            hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );

        // HKDF-SHA512 determinism
        let mut okm512 = [0u8; 32];
        hkdf_sha512(&ikm, &[], b"12345678", &mut okm512).unwrap();
        let mut okm512_2 = [0u8; 32];
        hkdf_sha512(&ikm, &[], b"12345678", &mut okm512_2).unwrap();
        assert_eq!(okm512, okm512_2);

        // NIST SP 800-38D AES-256-GCM Test Case 13 (all-zero key, IV, empty PT/AAD)
        let key0 = [0u8; 32];
        let iv0 = [0u8; 12];
        let mut empty_ct = [];
        let tag13 = aes_gcm_encrypt(&key0, &iv0, &[], &[], &mut empty_ct).unwrap();
        assert_eq!(hex(&tag13), "530f8afbc74536b9a963b4f1c4cb738b");

        // NIST SP 800-38D AES-256-GCM Test Case 14 (all-zero 16B PT)
        let pt14 = [0u8; 16];
        let mut ct14 = [0u8; 16];
        let tag14 = aes_gcm_encrypt(&key0, &iv0, &[], &pt14, &mut ct14).unwrap();
        assert_eq!(hex(&ct14), "cea7403d4d606b6e074ec5d3baf39d18");
        assert_eq!(hex(&tag14), "d0d1c8a799996bf0265b98b5d48ab919");

        let mut dec14 = [0xffu8; 16];
        aes_gcm_decrypt(&key0, &iv0, &[], &ct14, &tag14, &mut dec14).unwrap();
        assert_eq!(dec14, pt14);

        // Flip any bit in MAC -> fail closed AND wipe plaintext buffer!
        let mut bad_tag = tag14;
        bad_tag[7] ^= 0x08;
        let mut wiped = [0xaau8; 16];
        assert_eq!(
            aes_gcm_decrypt(&key0, &iv0, &[], &ct14, &bad_tag, &mut wiped),
            Err(ZfsError::MacVerificationFailed)
        );
        assert_eq!(wiped, [0u8; 16]);

        // ZioCryptKey wrap/unwrap + normal block encrypt/decrypt roundtrip
        let wkey =
            WrappingKey::from_passphrase(b"moss-zfs-test", 0x1122_3344_5566_7788, 10).unwrap();
        let orig_key = ZioCryptKey::from_unwrapped(
            ZioCryptSuite::Aes256Gcm,
            1,
            0xdead_beef_cafe_1234,
            [0x33u8; 32],
            [0x77u8; 64],
        );
        let wrapped = orig_key.wrap(&wkey, [0x99u8; 12]).unwrap();
        let unwrapped = ZioCryptKey::unwrap(&wkey, &wrapped).unwrap();

        let (ct_blk, mac_blk) = unwrapped
            .encrypt_normal_block(&[1, 2, 3, 4, 5, 6, 7, 8], &[9; 12], b"secret zfs payload")
            .unwrap();
        let pt_blk = unwrapped
            .decrypt_normal_block(&[1, 2, 3, 4, 5, 6, 7, 8], &[9; 12], &mac_blk, &ct_blk)
            .unwrap();
        assert_eq!(pt_blk, b"secret zfs payload");

        // Wrong wrapping key must fail closed
        let wrong_wkey = WrappingKey::from_raw([0xffu8; 32]);
        assert_eq!(
            ZioCryptKey::unwrap(&wrong_wkey, &wrapped).err(),
            Some(ZfsError::MacVerificationFailed)
        );
    }

    // ---- Twin 7: ZIO Multi-DVA Failover & Gang Block Assembly ----

    #[test]
    fn twin_zio_dva_failover_and_gang_assembly() {
        let dev_size = (VDEV_LABEL_START_SIZE as usize) + 64 * 1024;
        let mut disk = vec![0u8; dev_size];
        let base = VDEV_LABEL_START_SIZE as usize;

        // Place 3 copies of a 1024-byte block at offsets 0x1000, 0x2000, 0x3000.
        let payload: Vec<u8> = (0..1024usize).map(|i| (i.wrapping_mul(37)) as u8).collect();
        disk[base + 0x1000..base + 0x1400].copy_from_slice(&payload);
        disk[base + 0x2000..base + 0x2400].copy_from_slice(&payload);
        disk[base + 0x3000..base + 0x3400].copy_from_slice(&payload);

        let cksum = compute_block_checksum(
            ChecksumAlgorithm::Fletcher4,
            Endianness::Little,
            &payload,
            None,
        )
        .unwrap();

        let mut bp = Blkptr::zero();
        bp.dva[0] = Dva::from_fields(0, 0x1000, 1024, false);
        bp.dva[1] = Dva::from_fields(0, 0x2000, 1024, false);
        bp.dva[2] = Dva::from_fields(0, 0x3000, 1024, false);
        bp.prop = Blkptr::pack_prop(
            1024,
            1024,
            CompressionAlgo::Off,
            ChecksumAlgorithm::Fletcher4,
            19,
            0,
            false,
            false,
            Endianness::Little,
        );
        bp.cksum = cksum;

        let ctx = ZioReadContext::default();

        // Corrupt DVA[0] -> fails over to DVA[1]
        disk[base + 0x1000] ^= 0x01;
        let r1 = read_block(&SliceDevice::new(&disk), &bp, &ctx).unwrap();
        assert_eq!(r1.dva_used, Some(1));
        assert_eq!(r1.failover_count, 1);
        assert_eq!(r1.data, payload);

        // Corrupt DVA[1] -> fails over to DVA[2]
        disk[base + 0x2000] ^= 0x02;
        let r2 = read_block(&SliceDevice::new(&disk), &bp, &ctx).unwrap();
        assert_eq!(r2.dva_used, Some(2));
        assert_eq!(r2.failover_count, 2);
        assert_eq!(r2.data, payload);

        // Corrupt DVA[2] -> all 3 copies bad -> ChecksumMismatch
        disk[base + 0x3000] ^= 0x04;
        assert!(matches!(
            read_block(&SliceDevice::new(&disk), &bp, &ctx),
            Err(ZfsError::ChecksumMismatch { .. })
        ));

        // Gang block test: split the 1024-byte payload into two 512-byte child blocks
        // at offsets 0x5000 and 0x6000, with gang header at 0x4000.
        disk[base + 0x5000..base + 0x5200].copy_from_slice(&payload[..512]);
        disk[base + 0x6000..base + 0x6200].copy_from_slice(&payload[512..1024]);

        let mut c0 = Blkptr::zero();
        c0.dva[0] = Dva::from_fields(0, 0x5000, 512, false);
        c0.prop = Blkptr::pack_prop(
            512,
            512,
            CompressionAlgo::Off,
            ChecksumAlgorithm::Off,
            19,
            0,
            false,
            false,
            Endianness::Little,
        );

        let mut c1 = Blkptr::zero();
        c1.dva[0] = Dva::from_fields(0, 0x6000, 512, false);
        c1.prop = c0.prop;

        let gbh = format_gang_header(&[c0, c1], 0, 0x4000, 77, Endianness::Little).unwrap();
        disk[base + 0x4000..base + 0x4200].copy_from_slice(&gbh);

        let mut gang_bp = Blkptr::zero();
        gang_bp.dva[0] = Dva::from_fields(0, 0x4000, 1536, true);
        gang_bp.prop = bp.prop;
        gang_bp.birth_word = [0, 77];
        gang_bp.cksum = cksum;

        let gr = read_block(&SliceDevice::new(&disk), &gang_bp, &ctx).unwrap();
        assert_eq!(gr.gang_headers_read, 1);
        assert_eq!(gr.data, payload);

        // Corrupt gang header -> zio_eck_t rejects it!
        disk[base + 0x4000] ^= 0x80;
        assert!(read_block(&SliceDevice::new(&disk), &gang_bp, &ctx).is_err());
    }

    // ---- Twin 8 (ZFS-M3a): SA layout alignment, DXATTR nvlist, microZAP, & ZPL dirents ----

    #[test]
    fn twin_sa_microzap_and_zpl_dirents() {
        use crate::dmu::parse_micro_zap;
        use crate::sa::{SA_MAGIC, SaDecoded, SaTable, decode_sa_dxattrs};
        use crate::zpl::{
            DT_DIR, DT_LNK, DT_REG, S_IFDIR, S_IFLNK, S_IFREG, ZplNodeType, decode_zpl_dirent,
            encode_zpl_dirent,
        };

        // Dirent roundtrip & POSIX mode classification
        for (ino, dt) in [(1u64, DT_DIR), (135, DT_REG), ((1u64 << 48) - 1, DT_LNK)] {
            assert_eq!(decode_zpl_dirent(encode_zpl_dirent(ino, dt)), (ino, dt));
        }
        assert_eq!(ZplNodeType::from_mode(S_IFREG | 0o755).to_d_type(), DT_REG);
        assert_eq!(ZplNodeType::from_mode(S_IFDIR | 0o755).to_d_type(), DT_DIR);
        assert_eq!(ZplNodeType::from_mode(S_IFLNK | 0o777).to_d_type(), DT_LNK);

        // SA buffer with fixed + variable-length attribute + 8-byte alignment + XDR dxattr
        let mut table = SaTable::new();
        table.register_attr(0, 8, 0, "ZPL_MODE");
        table.register_attr(1, 0, 3, "ZPL_SYMLINK");
        table.register_attr(2, 0, 3, "ZPL_DXATTR");
        table.register_layout(2, vec![0, 1, 2]);

        let mut xattr_nvl = NvList::new();
        xattr_nvl.insert("user.test", NvValue::ByteArray(b"hello-sa".to_vec()));
        let dxattr_bytes = encode_xdr_nvlist(&xattr_nvl);

        let sym = b"target.txt";
        // Header: 4B magic + 2B layout_info + 2*2B lengths = 10B -> aligned to 16B (hdr_size = 2*8)
        let mut buf = vec![0u8; 16];
        buf[0..4].copy_from_slice(&SA_MAGIC.to_le_bytes());
        let layout_info: u16 = 2 | (2 << 10);
        buf[4..6].copy_from_slice(&layout_info.to_le_bytes());
        buf[6..8].copy_from_slice(&(sym.len() as u16).to_le_bytes());
        buf[8..10].copy_from_slice(&(dxattr_bytes.len() as u16).to_le_bytes());
        // Attr 0: ZPL_MODE (8B)
        buf.extend_from_slice(&u64::from(S_IFLNK | 0o777).to_le_bytes());
        // Attr 1: ZPL_SYMLINK (10B -> padded to 16B)
        buf.extend_from_slice(sym);
        while !buf.len().is_multiple_of(8) {
            buf.push(0);
        }
        // Attr 2: ZPL_DXATTR
        buf.extend_from_slice(&dxattr_bytes);

        let mut decoded = SaDecoded::default();
        table
            .parse_sa_buffer(&buf, Endianness::Little, &mut decoded)
            .unwrap();
        assert_eq!(
            decoded.values.get(&1).map(Vec::as_slice),
            Some(sym.as_slice())
        );
        let parsed_xattrs = decode_sa_dxattrs(decoded.values.get(&2).unwrap()).unwrap();
        assert_eq!(
            parsed_xattrs,
            vec![(String::from("user.test"), b"hello-sa".to_vec())]
        );

        // Truncated SA buffer must error cleanly (never panic)
        assert!(
            table
                .parse_sa_buffer(
                    &buf[..buf.len() - 1],
                    Endianness::Little,
                    &mut SaDecoded::default()
                )
                .is_err()
        );

        // MicroZAP synthetic parse + panic-freedom on short slice
        assert!(parse_micro_zap(&[0u8; 16], Endianness::Little).is_err());
        let mut mzap = vec![0u8; 128];
        mzap[64..72].copy_from_slice(&42u64.to_le_bytes());
        mzap[78..82].copy_from_slice(b"ROOT");
        let entries = parse_micro_zap(&mzap, Endianness::Little).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "ROOT");
        assert_eq!(entries[0].as_u64().unwrap(), 42);
    }

    // ---- Twin 9: Space Map SM1/SM2, ExtentTree Coalescing, and ZIL Block Tamper Rejection ----

    #[test]
    fn twin_spacemap_extent_tree_and_zil_roundtrip() {
        use crate::spacemap::{
            BoundedExtentSet, ExtentTree, SpaceMapEntry, SpaceMapOp, SpaceMapPhys,
            decode_spacemap_stream, encode_sm_debug, encode_sm1, encode_sm2,
        };
        use crate::zil::{
            ZilHeader, ZilIntent, ZilRecord, format_zil_block, parse_and_verify_zil_block,
        };

        // SpaceMap stream encode/decode roundtrip (SM_DEBUG + SM1 + SM2)
        let w_dbg = encode_sm_debug(0, 1, 42);
        let w_sm1 = encode_sm1(SpaceMapOp::Alloc, 16, 4).unwrap();
        let [w_sm2_0, w_sm2_1] = encode_sm2(0, SpaceMapOp::Free, 16, 4).unwrap();
        let mut raw = Vec::new();
        for w in [w_dbg, w_sm1, w_sm2_0, w_sm2_1] {
            raw.extend_from_slice(&w.to_le_bytes());
        }
        let stream = decode_spacemap_stream(&raw, Endianness::Little).unwrap();
        assert_eq!(stream.len(), 3);
        assert_eq!(
            stream[0],
            SpaceMapEntry::Debug {
                action: 0,
                sync_pass: 1,
                txg: 42
            }
        );

        // SpaceMapPhys parse/serialize roundtrip
        let smp = SpaceMapPhys {
            smp_object: 75,
            smp_length: 1024,
            smp_alloc: 65536,
            smp_pad: [0; 5],
            smp_histogram: [0; 32],
            raw_len: 320,
        };
        let ser = smp.serialize(Endianness::Little);
        assert_eq!(SpaceMapPhys::parse(&ser, Endianness::Little).unwrap(), smp);

        // ExtentTree add/remove/coalesce/histogram + double-free rejection
        let mut tree = ExtentTree::new();
        tree.add(0, 16 * 4096).unwrap();
        let a = tree.alloc_aligned(4 * 4096, 4096).unwrap();
        let b = tree.alloc_aligned(4 * 4096, 4096).unwrap();
        assert_eq!(a, 0);
        assert_eq!(b, 4 * 4096);
        assert_eq!(tree.total_bytes(), 8 * 4096);
        tree.add(b, 4 * 4096).unwrap();
        tree.add(a, 4 * 4096).unwrap();
        assert_eq!(tree.total_bytes(), 16 * 4096);
        assert!(tree.add(0, 4096).is_err());

        // BoundedExtentSet host twin matching Kani proof
        let mut bset = BoundedExtentSet::<4>::new_single(0, 64 * 4096);
        let ba = bset.alloc_aligned(4 * 4096, 4096).unwrap();
        let bb = bset.alloc_aligned(8 * 4096, 4096).unwrap();
        assert_eq!(bset.total_bytes, 52 * 4096);
        bset.free_and_coalesce(bb, 8 * 4096).unwrap();
        bset.free_and_coalesce(ba, 4 * 4096).unwrap();
        assert_eq!(bset.total_bytes, 64 * 4096);
        assert_eq!(bset.count, 1);
        assert!(bset.free_and_coalesce(0, 4096).is_err());

        // ZIL header & block roundtrip + 1-bit tamper rejection
        let hdr = ZilHeader::empty();
        assert!(!hdr.has_active_log());
        let hbytes = hdr.to_bytes(Endianness::Little);
        assert_eq!(ZilHeader::parse(&hbytes, Endianness::Little).unwrap(), hdr);

        let recs = vec![
            ZilRecord {
                txg: 44,
                seq: 1,
                intent: ZilIntent::Mkdir {
                    parent_ino: 34,
                    ino: 99,
                    mode: 0o40755,
                    uid: 0,
                    gid: 0,
                    name: String::from("zil_dir"),
                },
            },
            ZilRecord {
                txg: 44,
                seq: 2,
                intent: ZilIntent::Commit,
            },
        ];
        let verifier = ZioCksum::new([0x1234, 1, 0, 0]);
        let mut zblk =
            format_zil_block(&recs, Blkptr::zero(), 4096, verifier, Endianness::Little).unwrap();
        let (next, dec) = parse_and_verify_zil_block(&zblk, verifier, Endianness::Little).unwrap();
        assert!(next.is_hole());
        assert_eq!(dec, recs);

        // Flip 1 bit -> ZIO_CHECKSUM_ZILOG2 zio_eck_t rejects it!
        zblk[200] ^= 0x01;
        assert!(parse_and_verify_zil_block(&zblk, verifier, Endianness::Little).is_err());
    }

    #[test]
    fn twin_zfs_fv_five_invariants() {
        use crate::crypto::{IvNonceGenerator, MAX_GCM_IV_96};
        use crate::scrub::{ScrubReport, evaluate_bp_scrub_outcome};
        use crate::spacemap::BoundedCowAllocator;
        use crate::txg::{AtomicTxgCrashModel, should_free_replaced_bp};

        // 1. Snapshot Immutability
        assert!(!should_free_replaced_bp(41, 41));
        assert!(!should_free_replaced_bp(10, 41));
        assert!(should_free_replaced_bp(42, 41));

        // 2. Deferred-Free CoW Non-Reuse
        let old_start = 16 * 4096;
        let old_len = 2 * 4096;
        let mut cow = BoundedCowAllocator::<4>::new_single(0, old_start);
        cow.defer_free_in_txg(old_start, old_len).unwrap();
        let a1 = cow.alloc_in_txg(4 * 4096, 4096).unwrap();
        let a2 = cow.alloc_in_txg(8 * 4096, 4096).unwrap();
        assert!(a1 + 4 * 4096 <= old_start);
        assert!(a2 + 8 * 4096 <= old_start);
        cow.finalize_txg().unwrap();
        assert_eq!(cow.free.total_bytes, 6 * 4096);

        // 3. Atomic TXG Crash-Prefix Safety
        let mut crash = AtomicTxgCrashModel::new(41);
        assert!(crash.stamp_uberblock_label().is_err());
        crash.write_cow_payloads(true).unwrap();
        assert_eq!(crash.elected_txg(), 41);
        assert!(crash.stamp_uberblock_label().is_err());
        crash.flush_payloads().unwrap();
        assert_eq!(crash.elected_txg(), 41);
        crash.stamp_uberblock_label().unwrap();
        assert_eq!(crash.elected_txg(), 42);
        assert!(crash.crash_recovery_is_consistent());

        // 4. Encrypted IV Non-Reuse
        let mut nonce = IvNonceGenerator::new(7, MAX_GCM_IV_96 - 1).unwrap();
        let n0 = nonce.next_iv_strict().unwrap();
        let n1 = nonce.next_iv_strict().unwrap();
        assert_ne!(n0, n1);
        assert!(nonce.next_iv_strict().is_err());
        let (s_rot, iv_rot) = nonce.next_salt_and_iv().unwrap();
        assert_eq!(u64::from_le_bytes(s_rot), 8);
        assert_eq!(iv_rot, [0u8; 12]);
        let mut max_nonce = IvNonceGenerator::new(u64::MAX, MAX_GCM_IV_96).unwrap();
        assert!(max_nonce.next_salt_and_iv().is_ok());
        assert!(max_nonce.next_salt_and_iv().is_err());

        // 5. Scrub Monotonicity & Self-Healing Soundness
        assert_eq!(evaluate_bp_scrub_outcome(0b011, 0b010, true), (2, 1, 1, 0));
        assert_eq!(evaluate_bp_scrub_outcome(0b011, 0b000, true), (2, 2, 0, 1));
        let mut report = ScrubReport {
            valid_labels: 4,
            ..ScrubReport::default()
        };
        report.apply_bp_outcome(0b111, 0b101, 4096, 4096, true);
        assert!(report.invariants_hold());
        assert!(report.is_clean());
        report.apply_bp_outcome(0b011, 0b000, 8192, 8192, true);
        assert!(report.invariants_hold());
        assert!(!report.is_clean());
        assert_eq!(report.unrecoverable_errors, 1);
    }

    #[test]
    fn twin_gf256_field_axioms_and_inv() {
        use crate::raidz::{gf256_inv, gf256_mul, gf256_mul2};

        for a in 0u8..=255 {
            assert_eq!(gf256_mul(a, 0), 0);
            assert_eq!(gf256_mul(a, 1), a);
            assert_eq!(gf256_mul(a, 2), gf256_mul2(a));
            if a != 0 {
                let inv = gf256_inv(a);
                assert_eq!(gf256_mul(a, inv), 1);
                assert_eq!(gf256_mul(inv, a), 1);
            } else {
                assert_eq!(gf256_inv(0), 0);
            }
            for b in [0u8, 1, 2, 3, 0x1d, 0x55, 0xa5, 0xff] {
                assert_eq!(gf256_mul(a, b), gf256_mul(b, a));
            }
        }
    }

    #[test]
    fn twin_raidz1_and_raidz2_reconstruction_bijection() {
        use crate::raidz::{
            RaidzFailurePattern, RaidzParity, raidz_generate_byte_parity,
            raidz_reconstruct_byte_stripe,
        };

        let samples: [[u8; 3]; 4] = [
            [0x00, 0x00, 0x00],
            [0xff, 0xff, 0xff],
            [0x12, 0x34, 0x56],
            [0x80, 0x55, 0x01],
        ];
        for data in samples {
            let (p_orig, q_orig) = raidz_generate_byte_parity(data);

            // RAIDZ1 single failures across P + D0..D2
            for f in 0..4usize {
                let mut p = p_orig;
                let mut q = 0u8;
                let mut d = data;
                if f == 0 {
                    p ^= 0x5a;
                } else {
                    d[f - 1] ^= 0x5a;
                }
                let pat =
                    RaidzFailurePattern::from_failed_cols(RaidzParity::Raidz1, 3, &[f]).unwrap();
                raidz_reconstruct_byte_stripe(RaidzParity::Raidz1, &mut p, &mut q, &mut d, pat)
                    .unwrap();
                assert_eq!(d, data);
                assert_eq!(p, p_orig);
            }

            // RAIDZ2 single + all double failures across P, Q, D0..D2
            for f1 in 0..5usize {
                let mut p = p_orig;
                let mut q = q_orig;
                let mut d = data;
                match f1 {
                    0 => p ^= 0xa5,
                    1 => q ^= 0xa5,
                    idx => d[idx - 2] ^= 0xa5,
                }
                let pat =
                    RaidzFailurePattern::from_failed_cols(RaidzParity::Raidz2, 3, &[f1]).unwrap();
                raidz_reconstruct_byte_stripe(RaidzParity::Raidz2, &mut p, &mut q, &mut d, pat)
                    .unwrap();
                assert_eq!(d, data);
                assert_eq!(p, p_orig);
                assert_eq!(q, q_orig);

                for f2 in (f1 + 1)..5usize {
                    let mut p = p_orig;
                    let mut q = q_orig;
                    let mut d = data;
                    for fc in [f1, f2] {
                        match fc {
                            0 => p ^= 0xc3,
                            1 => q ^= 0xc3,
                            idx => d[idx - 2] ^= 0xc3,
                        }
                    }
                    let pat =
                        RaidzFailurePattern::from_failed_cols(RaidzParity::Raidz2, 3, &[f1, f2])
                            .unwrap();
                    raidz_reconstruct_byte_stripe(RaidzParity::Raidz2, &mut p, &mut q, &mut d, pat)
                        .unwrap();
                    assert_eq!(d, data);
                    assert_eq!(p, p_orig);
                    assert_eq!(q, q_orig);
                }
            }
        }
    }

    #[test]
    fn twin_raidz_map_geometry_and_failure_pattern_guards() {
        use crate::raidz::{RaidzFailurePattern, RaidzParity, raidz_map_geometry};

        for (parity, dcols) in [
            (RaidzParity::Raidz1, 3usize),
            (RaidzParity::Raidz1, 4),
            (RaidzParity::Raidz2, 4),
            (RaidzParity::Raidz2, 5),
        ] {
            for odd_mib in [false, true] {
                for off_sec in 0u64..=12 {
                    for sz_sec in 1u64..=8 {
                        let ashift = 12u32;
                        let base_off = off_sec << ashift;
                        let offset = if odd_mib {
                            (1u64 << 20) + base_off
                        } else {
                            base_off
                        };
                        let size = sz_sec << ashift;
                        let geom = raidz_map_geometry(offset, size, ashift, dcols, parity).unwrap();
                        let unit = ((parity.nparity() as u64) + 1) << ashift;
                        assert_eq!(geom.asize % unit, 0);
                        assert!(geom.scols <= dcols);
                        assert!(geom.nskip <= parity.nparity());
                        assert_eq!(
                            geom.swap_p_d0,
                            matches!(parity, RaidzParity::Raidz1) && odd_mib
                        );
                        let c0 = geom.col_at(0).unwrap();
                        let c1 = geom.col_at(1).unwrap();
                        let first_col = ((offset >> ashift) % (dcols as u64)) as usize;
                        let second_col = (first_col + 1) % dcols;
                        if matches!(parity, RaidzParity::Raidz1) && odd_mib {
                            assert_eq!(c0.devidx, second_col);
                            assert_eq!(c1.devidx, first_col);
                            assert_eq!(c0.size, c1.size);
                        } else {
                            assert_eq!(c0.devidx, first_col);
                            assert_eq!(c1.devidx, second_col);
                        }
                        let mut data_bytes = 0u64;
                        let mut dev_mask = 0u32;
                        for c in 0..geom.scols {
                            let col = geom.col_at(c).unwrap();
                            assert!(col.devidx < dcols);
                            let bit = 1u32 << col.devidx;
                            assert_eq!(dev_mask & bit, 0);
                            dev_mask |= bit;
                            if c >= geom.firstdatacol {
                                data_bytes += col.size;
                            }
                        }
                        assert_eq!(data_bytes, size);
                    }
                }
            }
            let ndata = dcols - parity.nparity();
            assert_eq!(
                RaidzFailurePattern::from_failed_cols(parity, ndata, &[]),
                Ok(RaidzFailurePattern::Healthy)
            );
            assert!(RaidzFailurePattern::from_failed_cols(parity, ndata, &[0, 0]).is_err());
            assert!(RaidzFailurePattern::from_failed_cols(parity, ndata, &[dcols]).is_err());
            assert_eq!(
                RaidzFailurePattern::from_failed_cols(parity, ndata, &[0, 1, 2]),
                Err(ZfsError::RaidzReconstructionFailed)
            );
        }
    }

    #[test]
    fn twin_encrypted_bp_dva2_mac_and_fill_invariants() {
        use crate::crypto::{
            decode_bp_crypt_params, decode_bp_mac, encode_bp_crypt_params, encode_bp_mac,
        };

        let asize_w = (8u64 << 24) | 8;
        let d0 = Dva {
            words: [asize_w, 0x100],
        };
        let d1 = Dva {
            words: [asize_w, 0x200],
        };
        let salt = [1, 2, 3, 4, 5, 6, 7, 8];
        let iv = [10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21];
        let mac = [0xa1u8; 16];

        for le in [true, false] {
            let endian = if le {
                Endianness::Little
            } else {
                Endianness::Big
            };
            let prop = Blkptr::pack_prop(
                4096,
                4096,
                CompressionAlgo::Off,
                ChecksumAlgorithm::Sha256,
                19, // DMU_OT_PLAIN_FILE_CONTENTS (encrypted L0 data)
                0,
                true,
                false,
                endian,
            );
            let mut bp = Blkptr {
                dva: [d0, d1, Dva::new(0, 0)],
                prop,
                prop2: 0,
                pad: 0,
                birth_word: [10, 10],
                fill: 42,
                cksum: ZioCksum::new([0x1111_2222, 0x3333_4444, 0, 0]),
            };
            encode_bp_crypt_params(&mut bp, &salt, &iv, &mac);
            assert_eq!(decode_bp_crypt_params(&bp), (salt, iv, mac));
            assert_eq!(bp.fill_count(true), 42);
            assert_eq!(bp.ndvas(true), 2);
            assert_eq!(bp.asize(true), d0.asize() + d1.asize());

            let d2 = Dva {
                words: [0x1234, 0x5678],
            };
            let mut auth_bp = Blkptr {
                dva: [d0, Dva::new(0, 0), d2],
                prop: u64::from(le) << 63,
                prop2: 0,
                pad: 0,
                birth_word: [20, 20],
                fill: 0x1234_5678_9abc_def0,
                cksum: ZioCksum::new([0xaaaa, 0xbbbb, 0, 0]),
            };
            encode_bp_mac(&mut auth_bp, &mac);
            assert_eq!(decode_bp_mac(&auth_bp), mac);
            assert_eq!(auth_bp.fill_count(false), 0x1234_5678_9abc_def0);
            assert_eq!(auth_bp.dva[2], d2);
        }
    }
}
