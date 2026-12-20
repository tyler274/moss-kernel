//! AVX-512F 16-way parallel chunk compression for BLAKE3 (unkeyed and OpenZFS keyed).
//!
//! Processes 16 × 1024-byte BLAKE3 chunks (16 KiB) simultaneously in 16×`u32` `__m512i`
//! lanes using Zen 5 native single-cycle `VPRORD` (`_mm512_ror_epi32`), then folds the
//! resulting 16 chunk chaining values into the exact BLAKE3 Merkle parent tree.
//!
//! Produces bit-for-bit identical digests to `moss_zfs::checksum::blake3_hash` and
//! `moss_zfs::checksum::zio_checksum_blake3_{native,byteswap}`.

use moss_zfs::checksum::{
    ZioCksum, blake3_hash, blake3_keyed_hash, zio_checksum_blake3_byteswap,
    zio_checksum_blake3_native,
};

use crate::cpuid::CpuSimdCaps;

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
const CHUNK_START: u32 = 1 << 0;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
const CHUNK_END: u32 = 1 << 1;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
const PARENT: u32 = 1 << 2;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
const ROOT: u32 = 1 << 3;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
const KEYED_HASH: u32 = 1 << 4;

const CHUNK_LEN: usize = 1024;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
const BLOCK_LEN: usize = 64;
const BATCH_CHUNKS: usize = 16;
const BATCH_BYTES: usize = CHUNK_LEN * BATCH_CHUNKS;

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
const MSG_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

/// Compute a 32-byte unkeyed BLAKE3 hash using `AVX-512F` 16-way chunk compression when available.
#[must_use]
pub fn blake3_hash_simd(input: &[u8], caps: CpuSimdCaps) -> [u8; 32] {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if caps.avx512_full && input.len() >= BATCH_BYTES {
        // SAFETY: `caps.avx512_full` guarantees AVX-512F/DQ/BW/VL and OS XCR0 ZMM state.
        return unsafe { blake3_hash_avx512(&IV, 0, input) };
    }
    let _ = caps;
    blake3_hash(input)
}

/// Compute a 32-byte keyed BLAKE3 hash using `AVX-512F` 16-way chunk compression when available.
#[must_use]
pub fn blake3_keyed_hash_simd(key: &[u8; 32], input: &[u8], caps: CpuSimdCaps) -> [u8; 32] {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if caps.avx512_full && input.len() >= BATCH_BYTES {
        let mut kw = [0u32; 8];
        for (i, slot) in kw.iter_mut().enumerate() {
            let b = i * 4;
            *slot = u32::from_le_bytes([key[b], key[b + 1], key[b + 2], key[b + 3]]);
        }
        // SAFETY: `caps.avx512_full` guarantees AVX-512F/DQ/BW/VL and OS XCR0 ZMM state.
        return unsafe { blake3_hash_avx512(&kw, KEYED_HASH, input) };
    }
    let _ = caps;
    blake3_keyed_hash(key, input)
}

/// OpenZFS native-endian keyed `ZIO_CHECKSUM_BLAKE3` with `AVX-512F` 16-way acceleration.
#[must_use]
pub fn zio_checksum_blake3_native_simd(
    salt: &[u8; 32],
    data: &[u8],
    caps: CpuSimdCaps,
) -> ZioCksum {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if caps.avx512_full && data.len() >= BATCH_BYTES {
        let h = blake3_keyed_hash_simd(salt, data, caps);
        let (chunks, _) = h.as_chunks::<8>();
        return ZioCksum::new([
            u64::from_ne_bytes(chunks[0]),
            u64::from_ne_bytes(chunks[1]),
            u64::from_ne_bytes(chunks[2]),
            u64::from_ne_bytes(chunks[3]),
        ]);
    }
    let _ = caps;
    zio_checksum_blake3_native(salt, data)
}

/// OpenZFS cross-endian keyed `ZIO_CHECKSUM_BLAKE3` with `AVX-512F` 16-way acceleration.
#[must_use]
pub fn zio_checksum_blake3_byteswap_simd(
    salt: &[u8; 32],
    data: &[u8],
    caps: CpuSimdCaps,
) -> ZioCksum {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if caps.avx512_full && data.len() >= BATCH_BYTES {
        let native = zio_checksum_blake3_native_simd(salt, data, caps);
        return ZioCksum::new([
            native.words[0].swap_bytes(),
            native.words[1].swap_bytes(),
            native.words[2].swap_bytes(),
            native.words[3].swap_bytes(),
        ]);
    }
    let _ = caps;
    zio_checksum_blake3_byteswap(salt, data)
}

/// Pure partition planner (Kani-verifiable): splits `total_len` into
/// `(full_16k_batches, remainder_offset)` for 16-way BLAKE3 processing.
#[must_use]
pub const fn plan_blake3_16way_batches(total_len: usize) -> (usize, usize) {
    // Always leave at least 1 byte for the final chunk/root node if `total_len` is an exact
    // multiple of 16 KiB and `total_len == BATCH_BYTES`? No: even if `total_len == BATCH_BYTES`,
    // all 16 chunks are non-root children of a 16-leaf Merkle tree (since > 1 chunk)!
    let batches = total_len / BATCH_BYTES;
    (batches, batches * BATCH_BYTES)
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[inline]
fn compress_scalar(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut s = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut m = *block_words;

    #[inline(always)]
    fn g(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
        s[a] = s[a].wrapping_add(s[b]).wrapping_add(mx);
        s[d] = (s[d] ^ s[a]).rotate_right(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_right(12);
        s[a] = s[a].wrapping_add(s[b]).wrapping_add(my);
        s[d] = (s[d] ^ s[a]).rotate_right(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_right(7);
    }

    for r in 0..7 {
        g(&mut s, 0, 4, 8, 12, m[0], m[1]);
        g(&mut s, 1, 5, 9, 13, m[2], m[3]);
        g(&mut s, 2, 6, 10, 14, m[4], m[5]);
        g(&mut s, 3, 7, 11, 15, m[6], m[7]);
        g(&mut s, 0, 5, 10, 15, m[8], m[9]);
        g(&mut s, 1, 6, 11, 12, m[10], m[11]);
        g(&mut s, 2, 7, 8, 13, m[12], m[13]);
        g(&mut s, 3, 4, 9, 14, m[14], m[15]);
        if r < 6 {
            let mut next = [0u32; 16];
            for i in 0..16 {
                next[i] = m[MSG_PERM[i]];
            }
            m = next;
        }
    }

    for i in 0..8 {
        s[i] ^= s[i + 8];
        s[i + 8] ^= cv[i];
    }
    s
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
fn first_8_words(s: [u32; 16]) -> [u32; 8] {
    [s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
fn parent_cv(left: &[u32; 8], right: &[u32; 8], key_words: &[u32; 8], flags: u32) -> [u32; 8] {
    let mut bw = [0u32; 16];
    bw[..8].copy_from_slice(left);
    bw[8..16].copy_from_slice(right);
    first_8_words(compress_scalar(
        key_words,
        &bw,
        0,
        BLOCK_LEN as u32,
        PARENT | flags,
    ))
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
fn parent_root_bytes(
    left: &[u32; 8],
    right: &[u32; 8],
    key_words: &[u32; 8],
    flags: u32,
) -> [u8; 32] {
    let mut bw = [0u32; 16];
    bw[..8].copy_from_slice(left);
    bw[8..16].copy_from_slice(right);
    let out = compress_scalar(key_words, &bw, 0, BLOCK_LEN as u32, PARENT | ROOT | flags);
    let mut bytes = [0u8; 32];
    for i in 0..8 {
        bytes[i * 4..(i + 1) * 4].copy_from_slice(&out[i].to_le_bytes());
    }
    bytes
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
fn hash_single_chunk_cv(
    key_words: &[u32; 8],
    base_flags: u32,
    chunk_counter: u64,
    chunk: &[u8],
) -> [u32; 8] {
    let mut cv = *key_words;
    let num_blocks = if chunk.is_empty() {
        1
    } else {
        chunk.len().div_ceil(BLOCK_LEN)
    };
    for blk_idx in 0..num_blocks {
        let start = blk_idx * BLOCK_LEN;
        let end = (start + BLOCK_LEN).min(chunk.len());
        let mut block = [0u8; BLOCK_LEN];
        let blen = end - start;
        block[..blen].copy_from_slice(&chunk[start..end]);
        let mut bw = [0u32; 16];
        for (i, slot) in bw.iter_mut().enumerate() {
            let b = i * 4;
            *slot = u32::from_le_bytes([block[b], block[b + 1], block[b + 2], block[b + 3]]);
        }
        let mut flags = base_flags;
        if blk_idx == 0 {
            flags |= CHUNK_START;
        }
        if blk_idx + 1 == num_blocks {
            flags |= CHUNK_END;
        }
        cv = first_8_words(compress_scalar(&cv, &bw, chunk_counter, blen as u32, flags));
    }
    cv
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx512f,avx512bw,avx512dq,avx512vl")]
unsafe fn hash_16_chunks_avx512(
    key_words: &[u32; 8],
    base_flags: u32,
    first_chunk_counter: u64,
    batch: &[u8; BATCH_BYTES],
) -> [[u32; 8]; BATCH_CHUNKS] {
    use core::arch::x86_64::{
        __m512i, _mm512_add_epi32, _mm512_loadu_si512, _mm512_ror_epi32, _mm512_set1_epi32,
        _mm512_storeu_si512, _mm512_xor_si512,
    };

    let mut cv: [__m512i; 8] = core::array::from_fn(|i| _mm512_set1_epi32(key_words[i] as i32));

    let mut cnt_lo_arr = [0u32; 16];
    let mut cnt_hi_arr = [0u32; 16];
    for lane in 0..16 {
        let c = first_chunk_counter + lane as u64;
        cnt_lo_arr[lane] = c as u32;
        cnt_hi_arr[lane] = (c >> 32) as u32;
    }
    // SAFETY: `cnt_lo_arr` and `cnt_hi_arr` are each 64 bytes (`16 * 4B`);
    // `_mm512_loadu_si512` supports unaligned reads.
    let (v_cnt_lo, v_cnt_hi) = unsafe {
        (
            _mm512_loadu_si512(cnt_lo_arr.as_ptr().cast()),
            _mm512_loadu_si512(cnt_hi_arr.as_ptr().cast()),
        )
    };
    let v_block_len = _mm512_set1_epi32(BLOCK_LEN as i32);

    let iv0 = _mm512_set1_epi32(IV[0] as i32);
    let iv1 = _mm512_set1_epi32(IV[1] as i32);
    let iv2 = _mm512_set1_epi32(IV[2] as i32);
    let iv3 = _mm512_set1_epi32(IV[3] as i32);

    macro_rules! g_avx512 {
        ($s:ident, $a:expr, $b:expr, $c:expr, $d:expr, $mx:expr, $my:expr) => {
            $s[$a] = _mm512_add_epi32(_mm512_add_epi32($s[$a], $s[$b]), $mx);
            $s[$d] = _mm512_ror_epi32::<16>(_mm512_xor_si512($s[$d], $s[$a]));
            $s[$c] = _mm512_add_epi32($s[$c], $s[$d]);
            $s[$b] = _mm512_ror_epi32::<12>(_mm512_xor_si512($s[$b], $s[$c]));
            $s[$a] = _mm512_add_epi32(_mm512_add_epi32($s[$a], $s[$b]), $my);
            $s[$d] = _mm512_ror_epi32::<8>(_mm512_xor_si512($s[$d], $s[$a]));
            $s[$c] = _mm512_add_epi32($s[$c], $s[$d]);
            $s[$b] = _mm512_ror_epi32::<7>(_mm512_xor_si512($s[$b], $s[$c]));
        };
    }

    // 16 blocks per 1024-byte chunk, all 16 chunks compressed in lockstep across 16 SIMD lanes.
    let mut transposed = [[0u32; 16]; 16];
    for blk_idx in 0..16 {
        let blk_off = blk_idx * BLOCK_LEN;
        for (w, row) in transposed.iter_mut().enumerate() {
            for (lane, cell) in row.iter_mut().enumerate() {
                let p = lane * CHUNK_LEN + blk_off + w * 4;
                *cell = u32::from_le_bytes([batch[p], batch[p + 1], batch[p + 2], batch[p + 3]]);
            }
        }

        let mut m: [__m512i; 16] = core::array::from_fn(|w| {
            // SAFETY: `transposed[w]` is `[u32; 16]` (64 bytes).
            unsafe { _mm512_loadu_si512(transposed[w].as_ptr().cast()) }
        });

        let mut flags = base_flags;
        if blk_idx == 0 {
            flags |= CHUNK_START;
        }
        if blk_idx == 15 {
            flags |= CHUNK_END;
        }
        let v_flags = _mm512_set1_epi32(flags as i32);

        let mut s = [
            cv[0],
            cv[1],
            cv[2],
            cv[3],
            cv[4],
            cv[5],
            cv[6],
            cv[7],
            iv0,
            iv1,
            iv2,
            iv3,
            v_cnt_lo,
            v_cnt_hi,
            v_block_len,
            v_flags,
        ];

        for r in 0..7 {
            g_avx512!(s, 0, 4, 8, 12, m[0], m[1]);
            g_avx512!(s, 1, 5, 9, 13, m[2], m[3]);
            g_avx512!(s, 2, 6, 10, 14, m[4], m[5]);
            g_avx512!(s, 3, 7, 11, 15, m[6], m[7]);
            g_avx512!(s, 0, 5, 10, 15, m[8], m[9]);
            g_avx512!(s, 1, 6, 11, 12, m[10], m[11]);
            g_avx512!(s, 2, 7, 8, 13, m[12], m[13]);
            g_avx512!(s, 3, 4, 9, 14, m[14], m[15]);
            if r < 6 {
                let next = [
                    m[2], m[6], m[3], m[10], m[7], m[0], m[4], m[13], m[1], m[11], m[12], m[5],
                    m[9], m[14], m[15], m[8],
                ];
                m = next;
            }
        }

        for i in 0..8 {
            cv[i] = _mm512_xor_si512(s[i], s[i + 8]);
        }
    }

    // Untranspose 8×16 lanes -> 16 chunk chaining values (`[[u32; 8]; 16]`).
    let mut rows = [[0u32; 16]; 8];
    for w in 0..8 {
        // SAFETY: `rows[w]` is `[u32; 16]` (64 bytes).
        unsafe { _mm512_storeu_si512(rows[w].as_mut_ptr().cast(), cv[w]) };
    }
    let mut out = [[0u32; 8]; BATCH_CHUNKS];
    for (lane, dst) in out.iter_mut().enumerate() {
        for (w, cell) in dst.iter_mut().enumerate() {
            *cell = rows[w][lane];
        }
    }
    out
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx512f,avx512bw,avx512dq,avx512vl")]
unsafe fn blake3_hash_avx512(key_words: &[u32; 8], base_flags: u32, input: &[u8]) -> [u8; 32] {
    // Caller guarantees `input.len() >= BATCH_BYTES` (> 1 chunk, so tree always has >= 2 leaves).
    let mut cv_stack = [[0u32; 8]; 54];
    let mut cv_stack_len = 0usize;
    let mut total_chunks = 0u64;

    let push_cv = |cv: [u32; 8],
                   chunk_count_after: u64,
                   stack: &mut [[u32; 8]; 54],
                   stack_len: &mut usize| {
        let mut cur = cv;
        let mut n = chunk_count_after;
        while (n & 1) == 0 {
            *stack_len -= 1;
            let left = stack[*stack_len];
            cur = parent_cv(&left, &cur, key_words, base_flags);
            n >>= 1;
        }
        stack[*stack_len] = cur;
        *stack_len += 1;
    };

    let (batches, rem_off) = plan_blake3_16way_batches(input.len());
    for b in 0..batches {
        let slice = &input[b * BATCH_BYTES..(b + 1) * BATCH_BYTES];
        let mut batch_arr = [0u8; BATCH_BYTES];
        batch_arr.copy_from_slice(slice);
        // SAFETY: Caller verified AVX-512F/DQ/BW/VL.
        let cvs = unsafe { hash_16_chunks_avx512(key_words, base_flags, total_chunks, &batch_arr) };
        let is_last_batch = (b + 1 == batches) && (rem_off == input.len());
        for (i, cv) in cvs.iter().enumerate() {
            total_chunks += 1;
            if is_last_batch && i == BATCH_CHUNKS - 1 {
                // Keep final leaf unmerged so the final root merge emits `ROOT` flag!
                cv_stack[cv_stack_len] = *cv;
                cv_stack_len += 1;
            } else {
                push_cv(*cv, total_chunks, &mut cv_stack, &mut cv_stack_len);
            }
        }
    }

    // Process remaining chunks (< 16 KiB) with scalar chunk compression
    let mut pos = rem_off;
    while pos < input.len() {
        let end = (pos + CHUNK_LEN).min(input.len());
        let cv = hash_single_chunk_cv(key_words, base_flags, total_chunks, &input[pos..end]);
        total_chunks += 1;
        pos = end;
        if pos == input.len() {
            cv_stack[cv_stack_len] = cv;
            cv_stack_len += 1;
        } else {
            push_cv(cv, total_chunks, &mut cv_stack, &mut cv_stack_len);
        }
    }

    // Merge remaining stack entries down to root (guaranteed `cv_stack_len >= 2` since input >= 16 KiB).
    let mut right = cv_stack[cv_stack_len - 1];
    cv_stack_len -= 1;
    while cv_stack_len > 1 {
        cv_stack_len -= 1;
        let left = cv_stack[cv_stack_len];
        right = parent_cv(&left, &right, key_words, base_flags);
    }
    let left = cv_stack[0];
    parent_root_bytes(&left, &right, key_words, base_flags)
}
