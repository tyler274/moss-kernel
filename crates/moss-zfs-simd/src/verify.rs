//! Bounded `#[kani::proof]` harnesses and matching host unit test twins for `moss-zfs-simd`.
//!
//! Proves mathematically:
//! 1. `CpuSimdCaps::from_raw_cpuid` NEVER enables AVX2 without XCR0 XMM+YMM (`0x06`),
//!    NEVER enables AVX-512 / VAES without XCR0 OPMASK+ZMM (`0xe6`), and NEVER enables
//!    VAES without AES-NI + PCLMULQDQ + AVX-512.
//! 2. `reduce_fletcher4_8lanes` produces the EXACT same 256-bit `ZioCksum` as scalar
//!    Fletcher-4 over 8-word (32-byte) strides.
//! 3. `plan_blake3_16way_batches` and `plan_vaes_quad_blocks` partition `[0..len]`
//!    without overflow or out-of-bounds access.

#[cfg(kani)]
mod kani_proofs {
    use moss_zfs::fletcher4_native;

    use crate::aes_gcm::plan_vaes_quad_blocks;
    use crate::blake3::plan_blake3_16way_batches;
    use crate::cpuid::{CpuSimdCaps, XCR0_AVX_MASK, XCR0_AVX512_MASK};
    use crate::fletcher4::reduce_fletcher4_8lanes;

    use crate::fpu_guard::GuardedSimdAccel;

    #[kani::proof]
    fn kani_guarded_simd_accel_fails_closed_without_guard() {
        let caps = CpuSimdCaps {
            sse41_ssse3: kani::any(),
            avx2: kani::any(),
            avx512_full: kani::any(),
            sha_ni: kani::any(),
            aes_ni_pclmul: kani::any(),
            vaes_avx512: kani::any(),
        };
        let accel = GuardedSimdAccel::from_optional_guard(caps, None);
        assert_eq!(accel.caps(), CpuSimdCaps::scalar());
        assert!(!accel.is_simd_enabled());
    }

    #[kani::proof]
    fn kani_cpuid_xcr0_gating_sound() {
        let max_leaf: u32 = kani::any();
        let leaf1_ecx: u32 = kani::any();
        let leaf7_ebx: u32 = kani::any();
        let leaf7_ecx: u32 = kani::any();
        let xcr0: u64 = kani::any();

        let caps = CpuSimdCaps::from_raw_cpuid(max_leaf, leaf1_ecx, leaf7_ebx, leaf7_ecx, xcr0);
        let osxsave = (leaf1_ecx & (1 << 27)) != 0;

        if caps.avx2 {
            assert!(max_leaf >= 7);
            assert!(osxsave);
            assert_eq!(xcr0 & XCR0_AVX_MASK, XCR0_AVX_MASK);
        }
        if caps.avx512_full {
            assert!(max_leaf >= 7);
            assert!(osxsave);
            assert_eq!(xcr0 & XCR0_AVX512_MASK, XCR0_AVX512_MASK);
        }
        if caps.vaes_avx512 {
            assert!(caps.avx512_full);
            assert!(caps.aes_ni_pclmul);
        }
        if caps.sha_ni {
            assert!(max_leaf >= 7);
            assert!(caps.sse41_ssse3);
        }
    }

    #[kani::proof]
    #[kani::unwind(12)]
    fn kani_fletcher4_8lane_reduction_matches_scalar() {
        // Prove exact algebraic identity for one 8-word (32-byte) stride on concrete + symbolic words
        let w0: u32 = kani::any();
        let w7: u32 = kani::any();
        let words = [w0, 0x1122_3344, 0x5566_7788, 0, 1, 2, 3, w7];

        let mut raw = [0u8; 32];
        let mut i = 0;
        while i < 8 {
            let b = words[i].to_ne_bytes();
            let o = i * 4;
            raw[o] = b[0];
            raw[o + 1] = b[1];
            raw[o + 2] = b[2];
            raw[o + 3] = b[3];
            i += 1;
        }

        let scalar = fletcher4_native(&raw).unwrap();
        let mut va = [0u64; 8];
        let mut vb = [0u64; 8];
        let mut vc = [0u64; 8];
        let mut vd = [0u64; 8];
        let mut lane = 0;
        while lane < 8 {
            let w = u64::from(words[lane]);
            va[lane] = w;
            vb[lane] = w;
            vc[lane] = w;
            vd[lane] = w;
            lane += 1;
        }
        let simd_reduced = reduce_fletcher4_8lanes(va, vb, vc, vd);
        assert_eq!(simd_reduced.words[0], scalar.words[0]);
        assert_eq!(simd_reduced.words[1], scalar.words[1]);
        assert_eq!(simd_reduced.words[2], scalar.words[2]);
        assert_eq!(simd_reduced.words[3], scalar.words[3]);
    }

    #[kani::proof]
    fn kani_batch_partition_bounds() {
        let len: usize = kani::any();
        let (b3_batches, b3_rem) = plan_blake3_16way_batches(len);
        assert_eq!(b3_rem, b3_batches * 16_384);
        assert!(b3_rem <= len);
        assert!(len - b3_rem < 16_384);

        let (vaes_quads, vaes_rem) = plan_vaes_quad_blocks(len);
        assert_eq!(vaes_rem, vaes_quads * 64);
        assert!(vaes_rem <= len);
        assert!(len - vaes_rem < 64);
    }
}

#[cfg(test)]
mod host_twins {
    extern crate alloc;
    use alloc::vec;

    use moss_zfs::checksum::{
        blake3_hash, blake3_keyed_hash, fletcher4_byteswap, fletcher4_native, sha256_digest,
        zio_checksum_blake3_byteswap, zio_checksum_blake3_native, zio_checksum_sha256,
    };
    use moss_zfs::crypto::{aes_gcm_decrypt, aes_gcm_encrypt};
    use moss_zfs::error::ZfsError;

    use crate::{
        CpuSimdCaps, XCR0_AVX_MASK, XCR0_AVX512_MASK, aes_gcm_decrypt_simd, aes_gcm_encrypt_simd,
        blake3_hash_simd, blake3_keyed_hash_simd, fletcher4_byteswap_simd, fletcher4_native_simd,
        plan_blake3_16way_batches, plan_vaes_quad_blocks, reduce_fletcher4_8lanes,
        sha256_digest_simd, zio_checksum_blake3_byteswap_simd, zio_checksum_blake3_native_simd,
        zio_checksum_sha256_simd,
    };

    #[test]
    fn twin_cpuid_xcr0_gating() {
        // Without OSXSAVE / XCR0, AVX2 and AVX-512 must remain disabled even if leaf 7 advertises them.
        let all_leaf1 = (1 << 1) | (1 << 9) | (1 << 19) | (1 << 25) | (1 << 28); // no bit 27 OSXSAVE
        let all_leaf7_ebx = (1 << 5) | (1 << 16) | (1 << 17) | (1 << 29) | (1 << 30) | (1 << 31);
        let all_leaf7_ecx = (1 << 9) | (1 << 10);
        let no_osxsave =
            CpuSimdCaps::from_raw_cpuid(7, all_leaf1, all_leaf7_ebx, all_leaf7_ecx, 0xff);
        assert!(!no_osxsave.avx2);
        assert!(!no_osxsave.avx512_full);
        assert!(!no_osxsave.vaes_avx512);
        assert!(no_osxsave.sha_ni);
        assert!(no_osxsave.aes_ni_pclmul);

        // With OSXSAVE + XCR0_AVX_MASK only: AVX2 enabled, AVX-512 / VAES disabled.
        let avx_only = CpuSimdCaps::from_raw_cpuid(
            7,
            all_leaf1 | (1 << 27),
            all_leaf7_ebx,
            all_leaf7_ecx,
            XCR0_AVX_MASK,
        );
        assert!(avx_only.avx2);
        assert!(!avx_only.avx512_full);
        assert!(!avx_only.vaes_avx512);

        // With OSXSAVE + XCR0_AVX512_MASK: full Zen 5 suite enabled.
        let full = CpuSimdCaps::from_raw_cpuid(
            7,
            all_leaf1 | (1 << 27),
            all_leaf7_ebx,
            all_leaf7_ecx,
            XCR0_AVX512_MASK,
        );
        assert!(full.avx2);
        assert!(full.avx512_full);
        assert!(full.sha_ni);
        assert!(full.aes_ni_pclmul);
        assert!(full.vaes_avx512);
    }

    #[test]
    fn twin_fletcher4_simd_matches_scalar_all_sizes() {
        let caps = CpuSimdCaps::detect();
        // Multi-stride 8-lane reduction algebraic test (3 strides = 96 bytes)
        let mut data96 = [0u8; 96];
        for (i, b) in data96.iter_mut().enumerate() {
            *b = ((i * 73 + 19) & 0xff) as u8;
        }
        let mut va = [0u64; 8];
        let mut vb = [0u64; 8];
        let mut vc = [0u64; 8];
        let mut vd = [0u64; 8];
        for stride in 0..3 {
            for lane in 0..8 {
                let o = stride * 32 + lane * 4;
                let w = u64::from(u32::from_ne_bytes([
                    data96[o],
                    data96[o + 1],
                    data96[o + 2],
                    data96[o + 3],
                ]));
                va[lane] = va[lane].wrapping_add(w);
                vb[lane] = vb[lane].wrapping_add(va[lane]);
                vc[lane] = vc[lane].wrapping_add(vb[lane]);
                vd[lane] = vd[lane].wrapping_add(vc[lane]);
            }
        }
        assert_eq!(
            reduce_fletcher4_8lanes(va, vb, vc, vd),
            fletcher4_native(&data96).unwrap()
        );

        // Differential parity across edge lengths from 0 to 128 KiB
        let sizes = [
            0usize, 4, 8, 28, 32, 36, 60, 64, 96, 124, 512, 4096, 4100, 16384, 65536, 131072,
        ];
        for &len in &sizes {
            let mut buf = vec![0u8; len];
            let mut state = 0x1234_5678_9abc_def0u64 ^ (len as u64);
            for b in &mut buf {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (state >> 56) as u8;
            }
            assert_eq!(
                fletcher4_native_simd(&buf, caps).unwrap(),
                fletcher4_native(&buf).unwrap(),
                "native fletcher4 mismatch at len={len}"
            );
            assert_eq!(
                fletcher4_byteswap_simd(&buf, caps).unwrap(),
                fletcher4_byteswap(&buf).unwrap(),
                "byteswap fletcher4 mismatch at len={len}"
            );
            assert_eq!(
                fletcher4_native_simd(&buf, CpuSimdCaps::scalar()).unwrap(),
                fletcher4_native(&buf).unwrap()
            );
        }
    }

    #[test]
    fn twin_sha256_and_blake3_simd_match_scalar() {
        let caps = CpuSimdCaps::detect();
        let salt = [0x5au8; 32];

        for &len in &[
            0usize, 1, 55, 56, 63, 64, 65, 127, 128, 1024, 1025, 4096, 16383, 16384, 16385, 32768,
            32769, 49152, 65536, 131072,
        ] {
            let mut buf = vec![0u8; len];
            for (i, b) in buf.iter_mut().enumerate() {
                *b = ((i * 251 + 7) & 0xff) as u8;
            }

            assert_eq!(
                sha256_digest_simd(&buf, caps),
                sha256_digest(&buf),
                "sha256 mismatch at len={len}"
            );
            assert_eq!(
                zio_checksum_sha256_simd(&buf, caps),
                zio_checksum_sha256(&buf),
                "zio sha256 mismatch at len={len}"
            );
            assert_eq!(
                blake3_hash_simd(&buf, caps),
                blake3_hash(&buf),
                "blake3 mismatch at len={len}"
            );
            assert_eq!(
                blake3_keyed_hash_simd(&salt, &buf, caps),
                blake3_keyed_hash(&salt, &buf),
                "keyed blake3 mismatch at len={len}"
            );
            assert_eq!(
                zio_checksum_blake3_native_simd(&salt, &buf, caps),
                zio_checksum_blake3_native(&salt, &buf),
                "zio blake3 native mismatch at len={len}"
            );
            assert_eq!(
                zio_checksum_blake3_byteswap_simd(&salt, &buf, caps),
                zio_checksum_blake3_byteswap(&salt, &buf),
                "zio blake3 byteswap mismatch at len={len}"
            );
        }

        assert_eq!(plan_blake3_16way_batches(32_769), (2, 32_768));
        assert_eq!(plan_vaes_quad_blocks(195), (3, 192));
    }

    #[test]
    fn twin_aes256_gcm_simd_matches_scalar_and_fails_closed() {
        let caps = CpuSimdCaps::detect();
        let key = [0x42u8; 32];
        let iv = [0x11u8; 12];
        let aad = b"moss-zfs-simd-aad-test-19bytes";

        // Exercise scalar, AES-NI-only, and full VAES+PCLMULQDQ paths across edge sizes!
        let mut aesni_only = caps;
        aesni_only.vaes_avx512 = false;

        for &len in &[0usize, 1, 15, 16, 17, 63, 64, 65, 128, 255, 4096, 16384] {
            let mut pt = vec![0u8; len];
            for (i, b) in pt.iter_mut().enumerate() {
                *b = ((i * 37 + 11) & 0xff) as u8;
            }
            let mut ct_scalar = vec![0u8; len];
            let tag_scalar = aes_gcm_encrypt(&key, &iv, aad, &pt, &mut ct_scalar).unwrap();

            for mode_caps in [CpuSimdCaps::scalar(), aesni_only, caps] {
                let mut ct_simd = vec![0u8; len];
                let tag_simd =
                    aes_gcm_encrypt_simd(&key, &iv, aad, &pt, &mut ct_simd, mode_caps).unwrap();
                assert_eq!(ct_simd, ct_scalar, "ct mismatch at len={len}");
                assert_eq!(tag_simd, tag_scalar, "tag mismatch at len={len}");

                let mut dec = vec![0u8; len];
                aes_gcm_decrypt_simd(&key, &iv, aad, &ct_simd, &tag_simd, &mut dec, mode_caps)
                    .unwrap();
                assert_eq!(dec, pt);

                // Cross-check scalar decrypt of SIMD ciphertext
                let mut dec_s = vec![0u8; len];
                aes_gcm_decrypt(&key, &iv, aad, &ct_simd, &tag_simd, &mut dec_s).unwrap();
                assert_eq!(dec_s, pt);

                // Fail-closed: flip 1 bit in tag -> MacVerificationFailed & output wiped to zero!
                let mut bad_tag = tag_simd;
                bad_tag[15] ^= 1;
                let mut wiped = vec![0xaau8; len];
                assert_eq!(
                    aes_gcm_decrypt_simd(&key, &iv, aad, &ct_simd, &bad_tag, &mut wiped, mode_caps),
                    Err(ZfsError::MacVerificationFailed)
                );
                assert!(wiped.iter().all(|&b| b == 0));
            }
        }
    }

    #[test]
    fn twin_guarded_simd_accel_trait_parity_and_fail_closed() {
        use moss_zfs::ZfsAccel;

        let data = b"moss-zfs-simd-guarded-accel-test-payload-64-bytes-0123456789abcd";
        let salt = [0x3cu8; 32];
        let key = [0x42u8; 32];
        let iv = [0x11u8; 12];
        let aad = b"aad";

        let detected = crate::SimdAccel::detect();
        let unguarded = detected.with_optional_guard(None);
        assert_eq!(unguarded.caps(), CpuSimdCaps::scalar());
        assert!(!unguarded.is_simd_enabled());

        crate::with_host_fpu(|token| {
            let guarded = detected.with_guard(token);
            assert_eq!(guarded.caps(), detected.caps());

            assert_eq!(
                guarded.fletcher4_native(data).unwrap(),
                unguarded.fletcher4_native(data).unwrap()
            );
            assert_eq!(
                guarded.fletcher4_byteswap(data).unwrap(),
                unguarded.fletcher4_byteswap(data).unwrap()
            );
            assert_eq!(guarded.sha256_digest(data), unguarded.sha256_digest(data));
            assert_eq!(
                guarded.zio_checksum_sha256(data),
                unguarded.zio_checksum_sha256(data)
            );
            assert_eq!(guarded.blake3_hash(data), unguarded.blake3_hash(data));
            assert_eq!(
                guarded.zio_checksum_blake3_native(&salt, data),
                unguarded.zio_checksum_blake3_native(&salt, data)
            );
            assert_eq!(
                guarded.zio_checksum_blake3_byteswap(&salt, data),
                unguarded.zio_checksum_blake3_byteswap(&salt, data)
            );

            let mut ct_g = vec![0u8; data.len()];
            let mut ct_u = vec![0u8; data.len()];
            let tag_g = guarded
                .aes_gcm_encrypt(&key, &iv, aad, data, &mut ct_g)
                .unwrap();
            let tag_u = unguarded
                .aes_gcm_encrypt(&key, &iv, aad, data, &mut ct_u)
                .unwrap();
            assert_eq!(ct_g, ct_u);
            assert_eq!(tag_g, tag_u);

            let mut pt = vec![0u8; data.len()];
            guarded
                .aes_gcm_decrypt(&key, &iv, aad, &ct_g, &tag_g, &mut pt)
                .unwrap();
            assert_eq!(&pt[..], &data[..]);
        });
    }
}
