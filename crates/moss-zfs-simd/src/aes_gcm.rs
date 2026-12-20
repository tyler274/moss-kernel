//! Hardware `AES-NI` / `VAES` (4-block 512-bit CTR) + `PCLMULQDQ` GHASH AES-GCM.
//!
//! Preserves exact NIST SP 800-38D and OpenZFS `aes-{128,192,256}-gcm` semantics:
//! constant-time tag comparison and fail-closed `plaintext_out` zeroing on
//! `ZfsError::MacVerificationFailed`.

use moss_zfs::crypto::{aes_gcm_decrypt, aes_gcm_encrypt};
use moss_zfs::error::ZfsError;

use crate::cpuid::CpuSimdCaps;

/// AES-GCM encrypt using `VAES`/`AES-NI` + `PCLMULQDQ` when available in `caps`.
pub fn aes_gcm_encrypt_simd(
    key: &[u8],
    iv: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
    ciphertext_out: &mut [u8],
    caps: CpuSimdCaps,
) -> Result<[u8; 16], ZfsError> {
    if plaintext.len() != ciphertext_out.len() {
        return Err(ZfsError::InvalidBufferLength {
            expected: plaintext.len(),
            actual: ciphertext_out.len(),
        });
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if key.len() == 32 && caps.aes_ni_pclmul {
        let mut k32 = [0u8; 32];
        k32.copy_from_slice(key);
        if caps.vaes_avx512 && plaintext.len() >= 64 {
            // SAFETY: `caps.vaes_avx512` guarantees VAES + VPCLMULQDQ + AVX-512F/VL/BW/DQ + XCR0 ZMM.
            return Ok(unsafe {
                aes256_gcm_encrypt_vaes(&k32, iv, aad, plaintext, ciphertext_out)
            });
        }
        // SAFETY: `caps.aes_ni_pclmul` guarantees AES-NI + PCLMULQDQ + SSE4.1 + SSSE3.
        return Ok(unsafe { aes256_gcm_encrypt_aesni(&k32, iv, aad, plaintext, ciphertext_out) });
    }
    let _ = caps;
    aes_gcm_encrypt(key, iv, aad, plaintext, ciphertext_out)
}

/// AES-GCM decrypt using `VAES`/`AES-NI` + `PCLMULQDQ` when available in `caps`.
///
/// Fail-closed: verifies the 16-byte authentication tag in constant time BEFORE
/// writing plaintext, and wipes `plaintext_out` to zero on any MAC mismatch.
pub fn aes_gcm_decrypt_simd(
    key: &[u8],
    iv: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
    plaintext_out: &mut [u8],
    caps: CpuSimdCaps,
) -> Result<(), ZfsError> {
    if ciphertext.len() != plaintext_out.len() {
        return Err(ZfsError::InvalidBufferLength {
            expected: ciphertext.len(),
            actual: plaintext_out.len(),
        });
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if key.len() == 32 && caps.aes_ni_pclmul {
        let mut k32 = [0u8; 32];
        k32.copy_from_slice(key);
        let ok = if caps.vaes_avx512 && ciphertext.len() >= 64 {
            // SAFETY: `caps.vaes_avx512` guarantees VAES + VPCLMULQDQ + AVX-512F/VL/BW/DQ + XCR0 ZMM.
            unsafe { aes256_gcm_decrypt_vaes(&k32, iv, aad, ciphertext, tag, plaintext_out) }
        } else {
            // SAFETY: `caps.aes_ni_pclmul` guarantees AES-NI + PCLMULQDQ + SSE4.1 + SSSE3.
            unsafe { aes256_gcm_decrypt_aesni(&k32, iv, aad, ciphertext, tag, plaintext_out) }
        };
        if !ok {
            plaintext_out.fill(0);
            return Err(ZfsError::MacVerificationFailed);
        }
        return Ok(());
    }
    let _ = caps;
    aes_gcm_decrypt(key, iv, aad, ciphertext, tag, plaintext_out)
}

/// Pure CTR 4-block batch planner (Kani-verifiable): returns `(quad_blocks, tail_offset)`.
#[must_use]
pub const fn plan_vaes_quad_blocks(len: usize) -> (usize, usize) {
    let quads = len / 64;
    (quads, quads * 64)
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
mod hw {
    use core::arch::x86_64::{
        __m128i, _mm_aesenc_si128, _mm_aesenclast_si128, _mm_aeskeygenassist_si128, _mm_and_si128,
        _mm_clmulepi64_si128, _mm_loadu_si128, _mm_set_epi32, _mm_setr_epi8, _mm_setzero_si128,
        _mm_shuffle_epi8, _mm_shuffle_epi32, _mm_slli_epi32, _mm_slli_si128, _mm_srli_epi32,
        _mm_srli_si128, _mm_storeu_si128, _mm_xor_si128,
    };

    use moss_zfs::crypto::ct_eq_16;

    #[target_feature(enable = "aes,sse4.1,ssse3")]
    pub(super) unsafe fn expand_aes256_keys(key: &[u8; 32]) -> [__m128i; 15] {
        #[target_feature(enable = "aes,sse4.1,ssse3")]
        #[inline]
        unsafe fn assist1(a: __m128i, b: __m128i) -> __m128i {
            let b = _mm_shuffle_epi32(b, 0xff);
            let mut t = _mm_slli_si128(a, 4);
            let mut a = _mm_xor_si128(a, t);
            t = _mm_slli_si128(t, 4);
            a = _mm_xor_si128(a, t);
            t = _mm_slli_si128(t, 4);
            a = _mm_xor_si128(a, t);
            _mm_xor_si128(a, b)
        }

        #[target_feature(enable = "aes,sse4.1,ssse3")]
        #[inline]
        unsafe fn assist2(a: __m128i, b: __m128i) -> __m128i {
            let g = _mm_aeskeygenassist_si128::<0x00>(a);
            let g = _mm_shuffle_epi32(g, 0xaa);
            let mut t = _mm_slli_si128(b, 4);
            let mut b = _mm_xor_si128(b, t);
            t = _mm_slli_si128(t, 4);
            b = _mm_xor_si128(b, t);
            t = _mm_slli_si128(t, 4);
            b = _mm_xor_si128(b, t);
            _mm_xor_si128(b, g)
        }

        let mut rk = [_mm_setzero_si128(); 15];
        // SAFETY: `key` is 32 bytes (`2 * 16B`), `_mm_loadu_si128` allows
        // unaligned reads, and `assist1`/`assist2` require `aes,sse4.1,ssse3`
        // which this function enables via `#[target_feature]`.
        unsafe {
            rk[0] = _mm_loadu_si128(key.as_ptr().cast());
            rk[1] = _mm_loadu_si128(key.as_ptr().add(16).cast());

            rk[2] = assist1(rk[0], _mm_aeskeygenassist_si128::<0x01>(rk[1]));
            rk[3] = assist2(rk[2], rk[1]);
            rk[4] = assist1(rk[2], _mm_aeskeygenassist_si128::<0x02>(rk[3]));
            rk[5] = assist2(rk[4], rk[3]);
            rk[6] = assist1(rk[4], _mm_aeskeygenassist_si128::<0x04>(rk[5]));
            rk[7] = assist2(rk[6], rk[5]);
            rk[8] = assist1(rk[6], _mm_aeskeygenassist_si128::<0x08>(rk[7]));
            rk[9] = assist2(rk[8], rk[7]);
            rk[10] = assist1(rk[8], _mm_aeskeygenassist_si128::<0x10>(rk[9]));
            rk[11] = assist2(rk[10], rk[9]);
            rk[12] = assist1(rk[10], _mm_aeskeygenassist_si128::<0x20>(rk[11]));
            rk[13] = assist2(rk[12], rk[11]);
            rk[14] = assist1(rk[12], _mm_aeskeygenassist_si128::<0x40>(rk[13]));
        }
        rk
    }

    #[target_feature(enable = "aes,sse4.1,ssse3")]
    #[inline]
    unsafe fn aes256_encrypt_block(rk: &[__m128i; 15], block: __m128i) -> __m128i {
        let mut s = _mm_xor_si128(block, rk[0]);
        for k in &rk[1..14] {
            s = _mm_aesenc_si128(s, *k);
        }
        _mm_aesenclast_si128(s, rk[14])
    }

    /// Hardware `PCLMULQDQ` carry-less multiply + GCM reduction in `GF(2^128)` (reflected form).
    ///
    /// Exact Intel whitepaper ("Intel Carry-Less Multiplication Instruction and its Usage
    /// for Computing the GCM Mode", Gueron & Kounavis) reflected Karatsuba multiplication.
    #[target_feature(enable = "pclmulqdq,sse4.1,ssse3")]
    #[inline]
    unsafe fn ghash_mul(a: __m128i, b: __m128i) -> __m128i {
        // Karatsuba 128x128 carry-less product -> 256-bit result (tmp6:tmp3)
        let mut tmp3 = _mm_clmulepi64_si128::<0x00>(a, b);
        let mut tmp4 = _mm_clmulepi64_si128::<0x10>(a, b);
        let tmp5 = _mm_clmulepi64_si128::<0x01>(a, b);
        let mut tmp6 = _mm_clmulepi64_si128::<0x11>(a, b);

        tmp4 = _mm_xor_si128(tmp4, tmp5);
        let tmp5_hi = _mm_slli_si128(tmp4, 8);
        let tmp4_lo = _mm_srli_si128(tmp4, 8);
        tmp3 = _mm_xor_si128(tmp3, tmp5_hi);
        tmp6 = _mm_xor_si128(tmp6, tmp4_lo);

        // Shift the 256-bit product left by 1 bit to account for GCM bit reflection
        let tmp7 = _mm_srli_epi32(tmp3, 31);
        let tmp8 = _mm_srli_epi32(tmp6, 31);
        tmp3 = _mm_slli_epi32(tmp3, 1);
        tmp6 = _mm_slli_epi32(tmp6, 1);

        let mut tmp9 = _mm_srli_si128(tmp7, 12);
        let tmp8_s = _mm_slli_si128(tmp8, 4);
        let tmp7_s = _mm_slli_si128(tmp7, 4);
        tmp3 = _mm_xor_si128(tmp3, tmp7_s);
        tmp6 = _mm_xor_si128(tmp6, tmp8_s);
        tmp6 = _mm_xor_si128(tmp6, tmp9);

        // First phase of Montgomery-style reduction modulo x^128 + x^7 + x^2 + x + 1
        let t7 = _mm_slli_epi32(tmp3, 31);
        let t8 = _mm_slli_epi32(tmp3, 30);
        let t9 = _mm_slli_epi32(tmp3, 25);
        let t7 = _mm_xor_si128(t7, t8);
        let t7 = _mm_xor_si128(t7, t9);
        tmp9 = _mm_srli_si128(t7, 4);
        let t7_hi = _mm_slli_si128(t7, 12);
        tmp3 = _mm_xor_si128(tmp3, t7_hi);

        // Second phase of reduction
        let t2 = _mm_srli_epi32(tmp3, 1);
        let t4 = _mm_srli_epi32(tmp3, 2);
        let t5 = _mm_srli_epi32(tmp3, 7);
        let t2 = _mm_xor_si128(t2, t4);
        let t2 = _mm_xor_si128(t2, t5);
        let t2 = _mm_xor_si128(t2, tmp9);
        tmp3 = _mm_xor_si128(tmp3, t2);
        let _ = _mm_and_si128(tmp3, tmp3);
        _mm_xor_si128(tmp6, tmp3)
    }

    #[target_feature(enable = "pclmulqdq,sse4.1,ssse3")]
    unsafe fn compute_ghash(h_be: __m128i, aad: &[u8], ct: &[u8]) -> [u8; 16] {
        let bswap = _mm_setr_epi8(15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0);
        let h = _mm_shuffle_epi8(h_be, bswap);
        let mut y = _mm_setzero_si128();

        // Feed AAD blocks
        let (aad_blocks, aad_tail) = aad.as_chunks::<16>();
        for blk in aad_blocks {
            // SAFETY: `blk` is a 16-byte chunk and `_mm_loadu_si128` supports unaligned reads.
            let x = _mm_shuffle_epi8(unsafe { _mm_loadu_si128(blk.as_ptr().cast()) }, bswap);
            // SAFETY: This function enables `pclmulqdq,sse4.1,ssse3` via `#[target_feature]`.
            y = unsafe { ghash_mul(_mm_xor_si128(y, x), h) };
        }
        if !aad_tail.is_empty() {
            let mut pad = [0u8; 16];
            pad[..aad_tail.len()].copy_from_slice(aad_tail);
            // SAFETY: `pad` is a 16-byte buffer; `_mm_loadu_si128` supports unaligned reads.
            let x = _mm_shuffle_epi8(unsafe { _mm_loadu_si128(pad.as_ptr().cast()) }, bswap);
            // SAFETY: This function enables `pclmulqdq,sse4.1,ssse3` via `#[target_feature]`.
            y = unsafe { ghash_mul(_mm_xor_si128(y, x), h) };
        }

        // Feed ciphertext blocks
        let (ct_blocks, ct_tail) = ct.as_chunks::<16>();
        for blk in ct_blocks {
            // SAFETY: `blk` is a 16-byte chunk and `_mm_loadu_si128` supports unaligned reads.
            let x = _mm_shuffle_epi8(unsafe { _mm_loadu_si128(blk.as_ptr().cast()) }, bswap);
            // SAFETY: This function enables `pclmulqdq,sse4.1,ssse3` via `#[target_feature]`.
            y = unsafe { ghash_mul(_mm_xor_si128(y, x), h) };
        }
        if !ct_tail.is_empty() {
            let mut pad = [0u8; 16];
            pad[..ct_tail.len()].copy_from_slice(ct_tail);
            // SAFETY: `pad` is a 16-byte buffer; `_mm_loadu_si128` supports unaligned reads.
            let x = _mm_shuffle_epi8(unsafe { _mm_loadu_si128(pad.as_ptr().cast()) }, bswap);
            // SAFETY: This function enables `pclmulqdq,sse4.1,ssse3` via `#[target_feature]`.
            y = unsafe { ghash_mul(_mm_xor_si128(y, x), h) };
        }

        // Feed 64-bit big-endian bit lengths `(aad_bits || ct_bits)`
        let mut len_blk = [0u8; 16];
        len_blk[0..8].copy_from_slice(&((aad.len() as u64).wrapping_mul(8)).to_be_bytes());
        len_blk[8..16].copy_from_slice(&((ct.len() as u64).wrapping_mul(8)).to_be_bytes());
        // SAFETY: `len_blk` is a 16-byte buffer; `_mm_loadu_si128` supports unaligned reads.
        let x = _mm_shuffle_epi8(unsafe { _mm_loadu_si128(len_blk.as_ptr().cast()) }, bswap);
        // SAFETY: This function enables `pclmulqdq,sse4.1,ssse3` via `#[target_feature]`.
        y = unsafe { ghash_mul(_mm_xor_si128(y, x), h) };

        let y_be = _mm_shuffle_epi8(y, bswap);
        let mut out = [0u8; 16];
        // SAFETY: `out` is 16 bytes.
        unsafe { _mm_storeu_si128(out.as_mut_ptr().cast(), y_be) };
        out
    }

    #[target_feature(enable = "aes,sse4.1,ssse3")]
    unsafe fn ctr_xor_aesni(
        rk: &[__m128i; 15],
        iv: &[u8; 12],
        start_ctr: u32,
        src: &[u8],
        dst: &mut [u8],
    ) {
        let mut ctr = start_ctr;
        let mut j = [0u8; 16];
        j[..12].copy_from_slice(iv);

        let mut off = 0usize;
        while off + 16 <= src.len() {
            j[12..16].copy_from_slice(&ctr.to_be_bytes());
            ctr = ctr.wrapping_add(1);
            // SAFETY: `j` is 16 bytes, `off + 16 <= src.len() == dst.len()`, and
            // this function enables `aes,sse4.1,ssse3` via `#[target_feature]`.
            unsafe {
                let cb = _mm_loadu_si128(j.as_ptr().cast());
                let ks = aes256_encrypt_block(rk, cb);
                let inp = _mm_loadu_si128(src.as_ptr().add(off).cast());
                let out = _mm_xor_si128(inp, ks);
                _mm_storeu_si128(dst.as_mut_ptr().add(off).cast(), out);
            }
            off += 16;
        }
        if off < src.len() {
            j[12..16].copy_from_slice(&ctr.to_be_bytes());
            let mut ks_bytes = [0u8; 16];
            // SAFETY: `j` and `ks_bytes` are 16-byte buffers, and this function
            // enables `aes,sse4.1,ssse3` via `#[target_feature]`.
            unsafe {
                let cb = _mm_loadu_si128(j.as_ptr().cast());
                let ks = aes256_encrypt_block(rk, cb);
                _mm_storeu_si128(ks_bytes.as_mut_ptr().cast(), ks);
            }
            for i in 0..(src.len() - off) {
                dst[off + i] = src[off + i] ^ ks_bytes[i];
            }
        }
    }

    /// 4-block parallel 512-bit `VAES` CTR XOR (`_mm512_aesenc_epi128` / `_mm512_aesenclast_epi128`).
    #[target_feature(enable = "vaes,avx512f,avx512bw,avx512dq,avx512vl,aes,sse4.1,ssse3")]
    unsafe fn ctr_xor_vaes(rk: &[__m128i; 15], iv: &[u8; 12], src: &[u8], dst: &mut [u8]) {
        use core::arch::x86_64::{
            _mm512_aesenc_epi128, _mm512_aesenclast_epi128, _mm512_broadcast_i32x4,
            _mm512_loadu_si512, _mm512_storeu_si512, _mm512_xor_si512,
        };

        let rk512: [_; 15] = core::array::from_fn(|i| _mm512_broadcast_i32x4(rk[i]));

        let (quads, tail_off) = super::plan_vaes_quad_blocks(src.len());
        let mut ctr = 2u32;
        let mut cbs = [0u8; 64];
        for lane in 0..4 {
            cbs[lane * 16..lane * 16 + 12].copy_from_slice(iv);
        }

        for q in 0..quads {
            for lane in 0..4 {
                cbs[lane * 16 + 12..lane * 16 + 16].copy_from_slice(&ctr.to_be_bytes());
                ctr = ctr.wrapping_add(1);
            }
            // SAFETY: `cbs` is 64 bytes; `q * 64 + 64 <= src.len() == dst.len()`.
            let mut s =
                _mm512_xor_si512(unsafe { _mm512_loadu_si512(cbs.as_ptr().cast()) }, rk512[0]);
            for k in &rk512[1..14] {
                s = _mm512_aesenc_epi128(s, *k);
            }
            let ks = _mm512_aesenclast_epi128(s, rk512[14]);
            let off = q * 64;
            // SAFETY: `plan_vaes_quad_blocks` guarantees `off + 64 <= src.len() == dst.len()`,
            // and unaligned 512-bit loads/stores are valid for any byte alignment.
            unsafe {
                let inp = _mm512_loadu_si512(src.as_ptr().add(off).cast());
                let out = _mm512_xor_si512(inp, ks);
                _mm512_storeu_si512(dst.as_mut_ptr().add(off).cast(), out);
            }
        }

        if tail_off < src.len() {
            // SAFETY: This function enables `aes,sse4.1,ssse3` via `#[target_feature]`
            // and `src`/`dst` slices share the same tail bounds.
            unsafe { ctr_xor_aesni(rk, iv, ctr, &src[tail_off..], &mut dst[tail_off..]) };
        }
    }

    #[target_feature(enable = "aes,pclmulqdq,sse4.1,ssse3")]
    pub(super) unsafe fn aes256_gcm_encrypt_aesni(
        key: &[u8; 32],
        iv: &[u8; 12],
        aad: &[u8],
        pt: &[u8],
        ct_out: &mut [u8],
    ) -> [u8; 16] {
        // SAFETY: This function enables `aes,pclmulqdq,sse4.1,ssse3` via
        // `#[target_feature]`; callers ensure `pt.len() == ct_out.len()` and
        // `j0`/`mask` are 16-byte buffers.
        let tag = unsafe {
            let rk = expand_aes256_keys(key);
            let h_be = aes256_encrypt_block(&rk, _mm_setzero_si128());
            ctr_xor_aesni(&rk, iv, 2, pt, ct_out);

            let mut j0 = [0u8; 16];
            j0[..12].copy_from_slice(iv);
            j0[15] = 1;
            let j0_enc = aes256_encrypt_block(&rk, _mm_loadu_si128(j0.as_ptr().cast()));
            let mut mask = [0u8; 16];
            _mm_storeu_si128(mask.as_mut_ptr().cast(), j0_enc);

            let mut tag = compute_ghash(h_be, aad, ct_out);
            for i in 0..16 {
                tag[i] ^= mask[i];
            }
            tag
        };
        let _ = _mm_set_epi32(0, 0, 0, 0);
        tag
    }

    #[target_feature(enable = "aes,pclmulqdq,sse4.1,ssse3")]
    pub(super) unsafe fn aes256_gcm_decrypt_aesni(
        key: &[u8; 32],
        iv: &[u8; 12],
        aad: &[u8],
        ct: &[u8],
        tag: &[u8; 16],
        pt_out: &mut [u8],
    ) -> bool {
        // SAFETY: This function enables `aes,pclmulqdq,sse4.1,ssse3` via
        // `#[target_feature]`; callers ensure `ct.len() == pt_out.len()` and
        // `j0`/`mask` are 16-byte buffers.
        unsafe {
            let rk = expand_aes256_keys(key);
            let h_be = aes256_encrypt_block(&rk, _mm_setzero_si128());

            let mut j0 = [0u8; 16];
            j0[..12].copy_from_slice(iv);
            j0[15] = 1;
            let j0_enc = aes256_encrypt_block(&rk, _mm_loadu_si128(j0.as_ptr().cast()));
            let mut mask = [0u8; 16];
            _mm_storeu_si128(mask.as_mut_ptr().cast(), j0_enc);

            let mut expected = compute_ghash(h_be, aad, ct);
            for i in 0..16 {
                expected[i] ^= mask[i];
            }
            if !ct_eq_16(&expected, tag) {
                return false;
            }
            ctr_xor_aesni(&rk, iv, 2, ct, pt_out);
            true
        }
    }

    #[target_feature(
        enable = "vaes,vpclmulqdq,avx512f,avx512bw,avx512dq,avx512vl,aes,pclmulqdq,sse4.1,ssse3"
    )]
    pub(super) unsafe fn aes256_gcm_encrypt_vaes(
        key: &[u8; 32],
        iv: &[u8; 12],
        aad: &[u8],
        pt: &[u8],
        ct_out: &mut [u8],
    ) -> [u8; 16] {
        // SAFETY: This function enables the full VAES/AVX-512/AES-NI/PCLMULQDQ
        // feature set via `#[target_feature]`; callers ensure `pt.len() == ct_out.len()`.
        unsafe {
            let rk = expand_aes256_keys(key);
            let h_be = aes256_encrypt_block(&rk, _mm_setzero_si128());
            ctr_xor_vaes(&rk, iv, pt, ct_out);

            let mut j0 = [0u8; 16];
            j0[..12].copy_from_slice(iv);
            j0[15] = 1;
            let j0_enc = aes256_encrypt_block(&rk, _mm_loadu_si128(j0.as_ptr().cast()));
            let mut mask = [0u8; 16];
            _mm_storeu_si128(mask.as_mut_ptr().cast(), j0_enc);

            let mut tag = compute_ghash(h_be, aad, ct_out);
            for i in 0..16 {
                tag[i] ^= mask[i];
            }
            tag
        }
    }

    #[target_feature(
        enable = "vaes,vpclmulqdq,avx512f,avx512bw,avx512dq,avx512vl,aes,pclmulqdq,sse4.1,ssse3"
    )]
    pub(super) unsafe fn aes256_gcm_decrypt_vaes(
        key: &[u8; 32],
        iv: &[u8; 12],
        aad: &[u8],
        ct: &[u8],
        tag: &[u8; 16],
        pt_out: &mut [u8],
    ) -> bool {
        // SAFETY: This function enables the full VAES/AVX-512/AES-NI/PCLMULQDQ
        // feature set via `#[target_feature]`; callers ensure `ct.len() == pt_out.len()`.
        unsafe {
            let rk = expand_aes256_keys(key);
            let h_be = aes256_encrypt_block(&rk, _mm_setzero_si128());

            let mut j0 = [0u8; 16];
            j0[..12].copy_from_slice(iv);
            j0[15] = 1;
            let j0_enc = aes256_encrypt_block(&rk, _mm_loadu_si128(j0.as_ptr().cast()));
            let mut mask = [0u8; 16];
            _mm_storeu_si128(mask.as_mut_ptr().cast(), j0_enc);

            let mut expected = compute_ghash(h_be, aad, ct);
            for i in 0..16 {
                expected[i] ^= mask[i];
            }
            if !ct_eq_16(&expected, tag) {
                return false;
            }
            ctr_xor_vaes(&rk, iv, ct, pt_out);
            true
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
use hw::{
    aes256_gcm_decrypt_aesni, aes256_gcm_decrypt_vaes, aes256_gcm_encrypt_aesni,
    aes256_gcm_encrypt_vaes,
};
