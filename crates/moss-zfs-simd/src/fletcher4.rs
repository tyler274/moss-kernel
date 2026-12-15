//! AVX-512F 8-lane parallel OpenZFS Fletcher-4 checksum (native and byteswapped).
//!
//! Implements the exact 8-lane recurrence and polynomial lane reduction used in
//! OpenZFS `module/zcommon/zfs_fletcher_avx512.c`, producing bit-for-bit identical
//! 256-bit `ZioCksum` results to `moss_zfs::fletcher4_native` and
//! `moss_zfs::fletcher4_byteswap`.

use moss_zfs::checksum::{ZioCksum, fletcher4_byteswap, fletcher4_native};
use moss_zfs::error::ZfsError;

use crate::cpuid::CpuSimdCaps;

/// Exact 8-lane polynomial reduction from 8 strided Fletcher-4 accumulators
/// `(va[0..8], vb[0..8], vc[0..8], vd[0..8])` into scalar `(a, b, c, d)`.
///
/// Matches the closed-form stride-8 recurrence of OpenZFS `zfs_fletcher_avx512.c`
/// and is verified by `#[kani::proof]` against scalar Fletcher-4:
///
/// - `A = sum_i va[i]`
/// - `B = sum_i (8 * vb[i] - i * va[i])`
/// - `C = sum_i (64 * vc[i] - (8*i + 28) * vb[i] + (i*(i-1)/2) * va[i])`
/// - `D = sum_i (512 * vd[i] - (64*i + 448) * vc[i] + (4*i^2 + 24*i + 56) * vb[i] - (i*(i-1)*(i-2)/6) * va[i])`
#[must_use]
pub const fn reduce_fletcher4_8lanes(
    va: [u64; 8],
    vb: [u64; 8],
    vc: [u64; 8],
    vd: [u64; 8],
) -> ZioCksum {
    let mut a = 0u64;
    let mut b = 0u64;
    let mut c = 0u64;
    let mut d = 0u64;

    let mut i = 0usize;
    while i < 8 {
        let iu = i as u64;
        let ai = va[i];
        let bi = vb[i];
        let ci = vc[i];
        let di = vd[i];

        // A += va[i]
        a = a.wrapping_add(ai);

        // B += 8*vb[i] - i*va[i]
        b = b
            .wrapping_add(bi.wrapping_mul(8))
            .wrapping_sub(ai.wrapping_mul(iu));

        // C += 64*vc[i] - (8*i + 28)*vb[i] + (i*(i-1)/2)*va[i]
        let c_a = if i >= 2 { (iu * (iu - 1)) / 2 } else { 0 };
        let c_b = 8 * iu + 28;
        c = c
            .wrapping_add(ci.wrapping_mul(64))
            .wrapping_sub(bi.wrapping_mul(c_b))
            .wrapping_add(ai.wrapping_mul(c_a));

        // D += 512*vd[i] - (64*i + 448)*vc[i] + (4*i^2 + 24*i + 56)*vb[i] - (i*(i-1)*(i-2)/6)*va[i]
        let d_a = if i >= 3 {
            (iu * (iu - 1) * (iu - 2)) / 6
        } else {
            0
        };
        let d_b = 4 * iu * iu + 24 * iu + 56;
        let d_c = 64 * iu + 448;
        d = d
            .wrapping_add(di.wrapping_mul(512))
            .wrapping_sub(ci.wrapping_mul(d_c))
            .wrapping_add(bi.wrapping_mul(d_b))
            .wrapping_sub(ai.wrapping_mul(d_a));

        i += 1;
    }

    ZioCksum::new([a, b, c, d])
}

/// Compute native-endian OpenZFS Fletcher-4 using `AVX-512F` when available in `caps`,
/// falling back to scalar `moss_zfs::fletcher4_native`.
pub fn fletcher4_native_simd(data: &[u8], caps: CpuSimdCaps) -> Result<ZioCksum, ZfsError> {
    if !data.len().is_multiple_of(4) {
        return Err(ZfsError::InvalidBufferLength {
            expected: data.len() + (4 - (data.len() % 4)),
            actual: data.len(),
        });
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if caps.avx512_full && data.len() >= 32 {
        // SAFETY: `caps.avx512_full` guarantees CPUID AVX-512F/DQ/BW/VL and OS XCR0 ZMM state.
        return Ok(unsafe { fletcher4_avx512(data, false) });
    }
    let _ = caps;
    fletcher4_native(data)
}

/// Compute byteswapped OpenZFS Fletcher-4 using `AVX-512F` when available in `caps`,
/// falling back to scalar `moss_zfs::fletcher4_byteswap`.
pub fn fletcher4_byteswap_simd(data: &[u8], caps: CpuSimdCaps) -> Result<ZioCksum, ZfsError> {
    if !data.len().is_multiple_of(4) {
        return Err(ZfsError::InvalidBufferLength {
            expected: data.len() + (4 - (data.len() % 4)),
            actual: data.len(),
        });
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if caps.avx512_full && data.len() >= 32 {
        // SAFETY: `caps.avx512_full` guarantees CPUID AVX-512F/DQ/BW/VL and OS XCR0 ZMM state.
        return Ok(unsafe { fletcher4_avx512(data, true) });
    }
    let _ = caps;
    fletcher4_byteswap(data)
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx512f,avx512bw,avx512dq,avx512vl")]
unsafe fn fletcher4_avx512(data: &[u8], byteswap: bool) -> ZioCksum {
    use core::arch::x86_64::{
        __m256i, _mm256_loadu_si256, _mm256_setr_epi8, _mm256_shuffle_epi8, _mm512_add_epi64,
        _mm512_cvtepu32_epi64, _mm512_setzero_si512, _mm512_storeu_si512,
    };

    let mut va = _mm512_setzero_si512();
    let mut vb = _mm512_setzero_si512();
    let mut vc = _mm512_setzero_si512();
    let mut vd = _mm512_setzero_si512();

    let bswap_mask = _mm256_setr_epi8(
        3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12, // lane 0 (16B)
        3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12, // lane 1 (16B)
    );

    let (chunks32, tail) = data.as_chunks::<32>();
    for chunk in chunks32 {
        // SAFETY: `chunk` is 32 bytes; `_mm256_loadu_si256` supports unaligned reads.
        let mut raw = unsafe { _mm256_loadu_si256(chunk.as_ptr().cast::<__m256i>()) };
        if byteswap {
            raw = _mm256_shuffle_epi8(raw, bswap_mask);
        }
        let w = _mm512_cvtepu32_epi64(raw);
        va = _mm512_add_epi64(va, w);
        vb = _mm512_add_epi64(vb, va);
        vc = _mm512_add_epi64(vc, vb);
        vd = _mm512_add_epi64(vd, vc);
    }

    let mut sa = [0u64; 8];
    let mut sb = [0u64; 8];
    let mut sc = [0u64; 8];
    let mut sd = [0u64; 8];
    // SAFETY: Each array is 64 bytes (`[u64; 8]`), valid for unaligned 512-bit store.
    unsafe {
        _mm512_storeu_si512(sa.as_mut_ptr().cast(), va);
        _mm512_storeu_si512(sb.as_mut_ptr().cast(), vb);
        _mm512_storeu_si512(sc.as_mut_ptr().cast(), vc);
        _mm512_storeu_si512(sd.as_mut_ptr().cast(), vd);
    }

    let reduced = reduce_fletcher4_8lanes(sa, sb, sc, sd);
    if tail.is_empty() {
        return reduced;
    }

    // Finish the `< 32`-byte tail by continuing the scalar recurrence from `reduced`.
    let mut a = reduced.words[0];
    let mut b = reduced.words[1];
    let mut c = reduced.words[2];
    let mut d = reduced.words[3];
    let (words, _) = tail.as_chunks::<4>();
    for w_bytes in words {
        let w = if byteswap {
            u64::from(u32::from_ne_bytes(*w_bytes).swap_bytes())
        } else {
            u64::from(u32::from_ne_bytes(*w_bytes))
        };
        a = a.wrapping_add(w);
        b = b.wrapping_add(a);
        c = c.wrapping_add(b);
        d = d.wrapping_add(c);
    }
    ZioCksum::new([a, b, c, d])
}
