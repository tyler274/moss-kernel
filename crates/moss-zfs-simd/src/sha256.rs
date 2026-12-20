//! Hardware `SHA-NI` (`sha` + `sse4.1` + `ssse3`) SHA-256 and OpenZFS `ZIO_CHECKSUM_SHA256`.
//!
//! Uses Intel/AMD SHA Extensions (`_mm_sha256rnds2_epu32`, `_mm_sha256msg1_epu32`,
//! `_mm_sha256msg2_epu32`) when `caps.sha_ni` is set, falling back to scalar
//! `moss_zfs::checksum::sha256_digest` otherwise.

use moss_zfs::checksum::{ZioCksum, sha256_digest, zio_checksum_sha256};

use crate::cpuid::CpuSimdCaps;

/// Compute a 32-byte FIPS 180-4 SHA-256 digest using `SHA-NI` when available in `caps`.
#[must_use]
pub fn sha256_digest_simd(data: &[u8], caps: CpuSimdCaps) -> [u8; 32] {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if caps.sha_ni {
        // SAFETY: `caps.sha_ni` guarantees CPUID `SHA_NI` + `SSE4.1` + `SSSE3`.
        return unsafe { sha256_shani(data) };
    }
    let _ = caps;
    sha256_digest(data)
}

/// Compute an OpenZFS `ZIO_CHECKSUM_SHA256` (`BE_64` word packing) using `SHA-NI` when available.
#[must_use]
pub fn zio_checksum_sha256_simd(data: &[u8], caps: CpuSimdCaps) -> ZioCksum {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if caps.sha_ni {
        let digest = sha256_digest_simd(data, caps);
        let w0 = u64::from_be_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ]);
        let w1 = u64::from_be_bytes([
            digest[8], digest[9], digest[10], digest[11], digest[12], digest[13], digest[14],
            digest[15],
        ]);
        let w2 = u64::from_be_bytes([
            digest[16], digest[17], digest[18], digest[19], digest[20], digest[21], digest[22],
            digest[23],
        ]);
        let w3 = u64::from_be_bytes([
            digest[24], digest[25], digest[26], digest[27], digest[28], digest[29], digest[30],
            digest[31],
        ]);
        return ZioCksum::new([w0, w1, w2, w3]);
    }
    let _ = caps;
    zio_checksum_sha256(data)
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "sha,sse4.1,ssse3")]
unsafe fn sha256_shani(data: &[u8]) -> [u8; 32] {
    use core::arch::x86_64::{
        __m128i, _mm_add_epi32, _mm_alignr_epi8, _mm_loadu_si128, _mm_set_epi32, _mm_set_epi64x,
        _mm_setr_epi8, _mm_sha256msg1_epu32, _mm_sha256msg2_epu32, _mm_sha256rnds2_epu32,
        _mm_shuffle_epi8, _mm_shuffle_epi32, _mm_storeu_si128, _mm_unpackhi_epi64,
        _mm_unpacklo_epi64,
    };

    #[target_feature(enable = "sha,sse4.1,ssse3")]
    #[inline]
    unsafe fn compress_block(state0: &mut __m128i, state1: &mut __m128i, block: &[u8; 64]) {
        let shuf_mask = _mm_setr_epi8(3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12);

        let abef_save = *state0;
        let cdgh_save = *state1;
        let mut s0 = *state0;
        let mut s1 = *state1;

        // SAFETY: `block` is 64 bytes (`4 * 16B`); `_mm_loadu_si128` supports unaligned reads.
        let (mut msg0, mut msg1, mut msg2, mut msg3) = unsafe {
            (
                _mm_shuffle_epi8(_mm_loadu_si128(block.as_ptr().cast::<__m128i>()), shuf_mask),
                _mm_shuffle_epi8(
                    _mm_loadu_si128(block.as_ptr().add(16).cast::<__m128i>()),
                    shuf_mask,
                ),
                _mm_shuffle_epi8(
                    _mm_loadu_si128(block.as_ptr().add(32).cast::<__m128i>()),
                    shuf_mask,
                ),
                _mm_shuffle_epi8(
                    _mm_loadu_si128(block.as_ptr().add(48).cast::<__m128i>()),
                    shuf_mask,
                ),
            )
        };

        macro_rules! rounds4 {
            ($m:expr, $k0:expr, $k1:expr, $k2:expr, $k3:expr) => {{
                let k = _mm_set_epi32($k3 as i32, $k2 as i32, $k1 as i32, $k0 as i32);
                let msg = _mm_add_epi32($m, k);
                s1 = _mm_sha256rnds2_epu32(s1, s0, msg);
                let msg = _mm_shuffle_epi32(msg, 0x0e);
                s0 = _mm_sha256rnds2_epu32(s0, s1, msg);
            }};
        }

        macro_rules! msg_update {
            ($m0:expr, $m1:expr, $m2:expr, $m3:expr) => {{
                $m0 = _mm_sha256msg1_epu32($m0, $m1);
                let tmp = _mm_alignr_epi8($m3, $m2, 4);
                $m0 = _mm_add_epi32($m0, tmp);
                $m0 = _mm_sha256msg2_epu32($m0, $m3);
            }};
        }

        // Rounds 0..3
        rounds4!(
            msg0,
            0x428a2f98u32,
            0x71374491u32,
            0xb5c0fbcfu32,
            0xe9b5dba5u32
        );
        // Rounds 4..7
        rounds4!(
            msg1,
            0x3956c25bu32,
            0x59f111f1u32,
            0x923f82a4u32,
            0xab1c5ed5u32
        );
        msg_update!(msg0, msg1, msg2, msg3);
        // Rounds 8..11
        rounds4!(
            msg2,
            0xd807aa98u32,
            0x12835b01u32,
            0x243185beu32,
            0x550c7dc3u32
        );
        msg_update!(msg1, msg2, msg3, msg0);
        // Rounds 12..15
        rounds4!(
            msg3,
            0x72be5d74u32,
            0x80deb1feu32,
            0x9bdc06a7u32,
            0xc19bf174u32
        );
        msg_update!(msg2, msg3, msg0, msg1);
        // Rounds 16..19
        rounds4!(
            msg0,
            0xe49b69c1u32,
            0xefbe4786u32,
            0x0fc19dc6u32,
            0x240ca1ccu32
        );
        msg_update!(msg3, msg0, msg1, msg2);
        // Rounds 20..23
        rounds4!(
            msg1,
            0x2de92c6fu32,
            0x4a7484aau32,
            0x5cb0a9dcu32,
            0x76f988dau32
        );
        msg_update!(msg0, msg1, msg2, msg3);
        // Rounds 24..27
        rounds4!(
            msg2,
            0x983e5152u32,
            0xa831c66du32,
            0xb00327c8u32,
            0xbf597fc7u32
        );
        msg_update!(msg1, msg2, msg3, msg0);
        // Rounds 28..31
        rounds4!(
            msg3,
            0xc6e00bf3u32,
            0xd5a79147u32,
            0x06ca6351u32,
            0x14292967u32
        );
        msg_update!(msg2, msg3, msg0, msg1);
        // Rounds 32..35
        rounds4!(
            msg0,
            0x27b70a85u32,
            0x2e1b2138u32,
            0x4d2c6dfcu32,
            0x53380d13u32
        );
        msg_update!(msg3, msg0, msg1, msg2);
        // Rounds 36..39
        rounds4!(
            msg1,
            0x650a7354u32,
            0x766a0abbu32,
            0x81c2c92eu32,
            0x92722c85u32
        );
        msg_update!(msg0, msg1, msg2, msg3);
        // Rounds 40..43
        rounds4!(
            msg2,
            0xa2bfe8a1u32,
            0xa81a664bu32,
            0xc24b8b70u32,
            0xc76c51a3u32
        );
        msg_update!(msg1, msg2, msg3, msg0);
        // Rounds 44..47
        rounds4!(
            msg3,
            0xd192e819u32,
            0xd6990624u32,
            0xf40e3585u32,
            0x106aa070u32
        );
        msg_update!(msg2, msg3, msg0, msg1);
        // Rounds 48..51
        rounds4!(
            msg0,
            0x19a4c116u32,
            0x1e376c08u32,
            0x2748774cu32,
            0x34b0bcb5u32
        );
        msg_update!(msg3, msg0, msg1, msg2);
        // Rounds 52..55
        rounds4!(
            msg1,
            0x391c0cb3u32,
            0x4ed8aa4au32,
            0x5b9cca4fu32,
            0x682e6ff3u32
        );
        // Rounds 56..59
        rounds4!(
            msg2,
            0x748f82eeu32,
            0x78a5636fu32,
            0x84c87814u32,
            0x8cc70208u32
        );
        // Rounds 60..63
        rounds4!(
            msg3,
            0x90befffau32,
            0xa4506cebu32,
            0xbef9a3f7u32,
            0xc67178f2u32
        );

        *state0 = _mm_add_epi32(s0, abef_save);
        *state1 = _mm_add_epi32(s1, cdgh_save);
    }

    // SHA-NI state layout:
    // state0 = [f, e, b, a] (low..high u32 lanes -> a in bits 96..127, b in 64..95, e in 32..63, f in 0..31)
    // state1 = [h, g, d, c] (c in bits 96..127, d in 64..95, g in 32..63, h in 0..31)
    let mut state0 = _mm_set_epi32(
        0x6a09e667u32 as i32,
        0xbb67ae85u32 as i32,
        0x510e527fu32 as i32,
        0x9b05688cu32 as i32,
    );
    let mut state1 = _mm_set_epi32(
        0x3c6ef372u32 as i32,
        0xa54ff53au32 as i32,
        0x1f83d9abu32 as i32,
        0x5be0cd19u32 as i32,
    );

    let (blocks, tail) = data.as_chunks::<64>();
    for blk in blocks {
        // SAFETY: `blk` is a 64-byte slice.
        unsafe { compress_block(&mut state0, &mut state1, blk) };
    }

    // FIPS 180-4 padding: 0x80 + zeros + 64-bit big-endian bit length
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut pad = [0u8; 128];
    pad[..tail.len()].copy_from_slice(tail);
    pad[tail.len()] = 0x80;
    let total_pad_len = if tail.len() < 56 { 64 } else { 128 };
    pad[total_pad_len - 8..total_pad_len].copy_from_slice(&bit_len.to_be_bytes());

    let mut blk0 = [0u8; 64];
    blk0.copy_from_slice(&pad[..64]);
    // SAFETY: `blk0` is 64 bytes.
    unsafe { compress_block(&mut state0, &mut state1, &blk0) };
    if total_pad_len == 128 {
        let mut blk1 = [0u8; 64];
        blk1.copy_from_slice(&pad[64..128]);
        // SAFETY: `blk1` is 64 bytes.
        unsafe { compress_block(&mut state0, &mut state1, &blk1) };
    }

    // Rearrange [f, e, b, a] & [h, g, d, c] back into [a, b, c, d] and [e, f, g, h]
    let tmp = _mm_shuffle_epi32(state0, 0x1b); // [a, b, e, f]
    let state1_rev = _mm_shuffle_epi32(state1, 0x1b); // [c, d, g, h]
    let abcd = _mm_unpacklo_epi64(tmp, state1_rev); // [a, b, c, d]
    let efgh = _mm_unpackhi_epi64(tmp, state1_rev); // [e, f, g, h]

    // Convert each u32 lane to big-endian digest bytes
    let bswap = _mm_setr_epi8(3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12);
    let out0 = _mm_shuffle_epi8(abcd, bswap);
    let out1 = _mm_shuffle_epi8(efgh, bswap);
    let _ = _mm_set_epi64x(0, 0);

    let mut digest = [0u8; 32];
    // SAFETY: `digest` is 32 bytes (`2 * 16B`).
    unsafe {
        _mm_storeu_si128(digest.as_mut_ptr().cast::<__m128i>(), out0);
        _mm_storeu_si128(digest.as_mut_ptr().add(16).cast::<__m128i>(), out1);
    }
    digest
}
