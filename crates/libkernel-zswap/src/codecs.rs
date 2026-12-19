//! Pure-safe `#![no_std]` compression codec abstraction, portable scalar
//! reference codecs (`RleSame`, `Lz4`, `Zstd`-light), early incompressibility
//! short-circuiting, and backend dispatch for `libkernel-zswap`.
//!
//! # Honest Scope Note
//! - [`Lz4ScalarCodec`] implements the standard LZ4 block format with full
//!   bounds-checked decoding.
//! - [`ZstdLightCodec`] is a **portable scalar L1-L3 LZ77/RLE framed baseline**
//!   using its own `"ZSL1"` frame header. It is **not** RFC 8878 Zstd and does
//!   not claim FSE or Huffman entropy coding tables.
//! - [`CodecDispatch`] cleanly isolates portable [`CodecBackend::ScalarRef`]
//!   kernels from future Zen 5 `AVX-512` `KernelFpuGuard` SIMD kernels, which
//!   remain follow-up work. This module is strictly `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

use alloc::vec;
use alloc::vec::Vec;

use crate::ZswapError;
use crate::pool::{Compressor, RleCompressor};
use crate::swap_slot::{detect_same_filled, fill_same_filled};

/// Default early incompressibility cutoff in permille (`850` = 85.0% of source size).
///
/// Pages whose compressed stream would exceed this fraction of `src.len()` abort
/// early with [`CompressOutcome::IncompressibleShortCircuit`] so callers can
/// route them directly to writeback instead of wasting CPU or slab bytes.
pub const DEFAULT_MAX_RATIO_PERMILLE: u16 = 850;

/// Maximum valid compression ratio threshold in permille (`1000` = 100.0%).
pub const MAX_RATIO_PERMILLE: u16 = 1000;

/// Minimum match length used by LZ4 and Zstd-light encoders.
const MIN_MATCH: usize = 4;

/// Maximum backward match distance encodable in a 16-bit LE offset (`65535`).
const MAX_OFFSET: usize = u16::MAX as usize;

/// Standard LZ4 block trailing literal margin.
const LZ4_LAST_LITERALS: usize = 5;

/// Fixed stack hash-table size for scalar LZ77 encoders (power of two).
#[cfg(not(kani))]
const HASH_TABLE_LEN: usize = 256;
#[cfg(kani)]
const HASH_TABLE_LEN: usize = 8;

/// Frame tag byte for `same_filled` payloads inside [`RleSameCodec`].
const RLE_SAME_TAG_UNIFORM: u8 = 0x00;

/// Frame tag byte for PackBits RLE payloads inside [`RleSameCodec`].
const RLE_SAME_TAG_RLE: u8 = 0x01;

/// Fixed header size for [`RleSameCodec`] uniform-word frames:
/// `tag(1) + orig_len_le(4) + pattern_le(8)`.
const RLE_SAME_UNIFORM_FRAME_LEN: usize = 13;

/// Frame magic for [`ZstdLightCodec`] (distinct from RFC 8878 `0xFD2FB528`).
const ZSL1_MAGIC: [u8; 4] = *b"ZSL1";

/// Fixed frame header length for [`ZstdLightCodec`]:
/// `magic(4) + level(1) + flags(1) + orig_len_le(4)`.
const ZSL1_HEADER_LEN: usize = 10;

/// Identifier for supported `libkernel-zswap` compression codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CodecKind {
    /// Uniform `u64` `same_filled` inline fast path falling back to PackBits RLE.
    RleSame,
    /// Portable scalar standard LZ4 block format codec.
    Lz4,
    /// Portable scalar framed L1-L3 LZ77/RLE baseline (not full RFC 8878).
    Zstd,
}

impl CodecKind {
    /// Human-readable static codec name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RleSame => "rle-same",
            Self::Lz4 => "lz4",
            Self::Zstd => "zstd-light",
        }
    }
}

/// Execution backend selected by [`CodecDispatch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecBackend {
    /// Portable `#![forbid(unsafe_code)]` scalar reference implementation.
    ScalarRef,
}

/// Host capability descriptor consumed by [`CodecDispatch::select_backend`].
///
/// Hardware Zen 5 `AVX-512` `KernelFpuGuard` kernels are not yet implemented;
/// selection currently always resolves to [`CodecBackend::ScalarRef`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CodecCapabilities {
    /// True when the CPU advertises `AVX-512F`.
    pub has_avx512f: bool,
    /// True when the CPU advertises `AVX-512BW`.
    pub has_avx512bw: bool,
    /// True when kernel FPU state guarding (`KernelFpuGuard`) is active.
    pub kernel_fpu_guard_available: bool,
}

/// Outcome of a ratio-guarded compression attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressOutcome {
    /// Compression succeeded within `max_ratio_permille`, writing `n` bytes.
    Compressed(usize),
    /// Compression aborted early because output would exceed `max_ratio_permille`.
    /// Callers should route the uncompressed page straight to writeback.
    IncompressibleShortCircuit,
}

/// Computes the exact integer maximum compressed byte count permitted for
/// `src_len` under `max_ratio_permille` (`floor(src_len * clamped / 1000)`).
#[must_use]
pub const fn max_compressed_bytes(src_len: usize, max_ratio_permille: u16) -> usize {
    let permille = if max_ratio_permille > MAX_RATIO_PERMILLE {
        MAX_RATIO_PERMILLE
    } else {
        max_ratio_permille
    };
    let scaled = (src_len as u128).saturating_mul(permille as u128);
    (scaled / 1000) as usize
}

/// Returns `true` when `out_len` strictly exceeds the compression budget for
/// `src_len` at `max_ratio_permille`.
///
/// Mathematically equivalent to `out_len > max_compressed_bytes(src_len, max_ratio_permille)`
/// without intermediate truncation loss.
#[must_use]
pub const fn exceeds_ratio_threshold(
    out_len: usize,
    src_len: usize,
    max_ratio_permille: u16,
) -> bool {
    let permille = if max_ratio_permille > MAX_RATIO_PERMILLE {
        MAX_RATIO_PERMILLE
    } else {
        max_ratio_permille
    };
    (out_len as u128).saturating_mul(1000) > (src_len as u128).saturating_mul(permille as u128)
}

/// Classifies a completed or candidate output length against ratio and buffer limits.
#[cfg(any(test, kani))]
pub(crate) const fn classify_compress_len(
    out_len: usize,
    src_len: usize,
    dst_len: usize,
    max_ratio_permille: u16,
) -> Result<CompressOutcome, ZswapError> {
    if exceeds_ratio_threshold(out_len, src_len, max_ratio_permille) {
        Ok(CompressOutcome::IncompressibleShortCircuit)
    } else if out_len > dst_len {
        Err(ZswapError::BufferTooSmall)
    } else {
        Ok(CompressOutcome::Compressed(out_len))
    }
}

/// Pure-safe compression codec trait supporting early incompressibility
/// short-circuiting via `max_ratio_permille`.
pub trait CompressCodec {
    /// Returns the codec kind implemented by `self`.
    fn kind(&self) -> CodecKind;

    /// Returns the backend executing this codec.
    fn backend(&self) -> CodecBackend {
        CodecBackend::ScalarRef
    }

    /// Compresses `src` into `dst`, aborting early with
    /// [`CompressOutcome::IncompressibleShortCircuit`] as soon as the output
    /// would exceed `max_ratio_permille` permille of `src.len()`.
    fn compress_with_limit(
        &self,
        src: &[u8],
        dst: &mut [u8],
        max_ratio_permille: u16,
    ) -> Result<CompressOutcome, ZswapError>;

    /// Decompresses `src` into `dst`, returning the number of decoded bytes.
    fn decompress(&self, src: &[u8], dst: &mut [u8]) -> Result<usize, ZswapError>;

    /// Convenience wrapper using [`DEFAULT_MAX_RATIO_PERMILLE`].
    fn compress(&self, src: &[u8], dst: &mut [u8]) -> Result<CompressOutcome, ZswapError> {
        self.compress_with_limit(src, dst, DEFAULT_MAX_RATIO_PERMILLE)
    }
}

/// Adapter exposing any [`CompressCodec`] through the existing [`Compressor`] trait.
///
/// [`CompressOutcome::IncompressibleShortCircuit`] is mapped to
/// [`ZswapError::BufferTooSmall`] so [`crate::ZswapPool`] handles rejection or
/// raw fallback using its existing configuration.
#[derive(Debug, Clone, Copy)]
pub struct PoolCodecAdapter<C: CompressCodec> {
    codec: C,
    max_ratio_permille: u16,
}

impl<C: CompressCodec> PoolCodecAdapter<C> {
    /// Wraps `codec` with the given `max_ratio_permille` cutoff.
    #[must_use]
    pub const fn new(codec: C, max_ratio_permille: u16) -> Self {
        Self {
            codec,
            max_ratio_permille,
        }
    }

    /// Returns a reference to the wrapped codec.
    #[must_use]
    pub const fn codec(&self) -> &C {
        &self.codec
    }

    /// Returns the configured early short-circuit cutoff in permille.
    #[must_use]
    pub const fn max_ratio_permille(&self) -> u16 {
        self.max_ratio_permille
    }
}

impl<C: CompressCodec> Compressor for PoolCodecAdapter<C> {
    fn name(&self) -> &'static str {
        self.codec.kind().as_str()
    }

    fn compress(&self, src: &[u8], dst: &mut [u8]) -> Result<usize, ZswapError> {
        match self
            .codec
            .compress_with_limit(src, dst, self.max_ratio_permille)?
        {
            CompressOutcome::Compressed(n) => Ok(n),
            CompressOutcome::IncompressibleShortCircuit => Err(ZswapError::BufferTooSmall),
        }
    }

    fn decompress(&self, src: &[u8], dst: &mut [u8]) -> Result<usize, ZswapError> {
        self.codec.decompress(src, dst)
    }
}

/// Codec wrapping [`RleCompressor`] with an inline `same_filled` `u64` fast path.
#[derive(Debug, Clone, Copy, Default)]
pub struct RleSameCodec;

impl CompressCodec for RleSameCodec {
    fn kind(&self) -> CodecKind {
        CodecKind::RleSame
    }

    fn compress_with_limit(
        &self,
        src: &[u8],
        dst: &mut [u8],
        max_ratio_permille: u16,
    ) -> Result<CompressOutcome, ZswapError> {
        if src.is_empty() {
            return Ok(CompressOutcome::Compressed(0));
        }
        // Compute the exact integer budget once outside the loop.
        // Mathematically equivalent to `exceeds_ratio_threshold(out, src.len(), max_ratio_permille)`.
        let max_out = max_compressed_bytes(src.len(), max_ratio_permille);

        // Fast path for uniform 8-byte-aligned buffers (e.g. 4 KiB pages).
        if src.len() >= 8
            && src.len().is_multiple_of(8)
            && let Ok(orig_len_u32) = u32::try_from(src.len())
            && let Some(pattern) = detect_same_filled(src)
        {
            if RLE_SAME_UNIFORM_FRAME_LEN > max_out {
                return Ok(CompressOutcome::IncompressibleShortCircuit);
            }
            if dst.len() < RLE_SAME_UNIFORM_FRAME_LEN {
                return Err(ZswapError::BufferTooSmall);
            }
            dst[0] = RLE_SAME_TAG_UNIFORM;
            dst[1..5].copy_from_slice(&orig_len_u32.to_le_bytes());
            dst[5..13].copy_from_slice(&pattern.to_le_bytes());
            return Ok(CompressOutcome::Compressed(RLE_SAME_UNIFORM_FRAME_LEN));
        }

        // PackBits RLE payload prefixed by RLE_SAME_TAG_RLE, checking ratio early.
        if 1 > max_out {
            return Ok(CompressOutcome::IncompressibleShortCircuit);
        }
        if dst.is_empty() {
            return Err(ZswapError::BufferTooSmall);
        }
        dst[0] = RLE_SAME_TAG_RLE;
        let mut i = 0usize;
        let mut out = 1usize;

        while i < src.len() {
            let mut run = 1usize;
            while i + run < src.len() && run < 129 && src[i + run] == src[i] {
                run += 1;
            }
            if run >= 2 {
                let next_out = out.checked_add(2).ok_or(ZswapError::BufferTooSmall)?;
                if next_out > max_out {
                    return Ok(CompressOutcome::IncompressibleShortCircuit);
                }
                if next_out > dst.len() {
                    return Err(ZswapError::BufferTooSmall);
                }
                dst[out] = 128 + (run - 2) as u8;
                dst[out + 1] = src[i];
                out = next_out;
                i += run;
                continue;
            }

            let lit_start = i;
            let mut lit_len = 0usize;
            while i < src.len() && lit_len < 128 {
                if i + 2 < src.len() && src[i] == src[i + 1] && src[i] == src[i + 2] {
                    break;
                }
                i += 1;
                lit_len += 1;
            }
            let next_out = out
                .checked_add(1)
                .and_then(|v| v.checked_add(lit_len))
                .ok_or(ZswapError::BufferTooSmall)?;
            if next_out > max_out {
                return Ok(CompressOutcome::IncompressibleShortCircuit);
            }
            if next_out > dst.len() {
                return Err(ZswapError::BufferTooSmall);
            }
            dst[out] = (lit_len - 1) as u8;
            dst[out + 1..next_out].copy_from_slice(&src[lit_start..lit_start + lit_len]);
            out = next_out;
        }
        Ok(CompressOutcome::Compressed(out))
    }

    fn decompress(&self, src: &[u8], dst: &mut [u8]) -> Result<usize, ZswapError> {
        if src.is_empty() {
            return Ok(0);
        }
        match src[0] {
            RLE_SAME_TAG_UNIFORM => {
                if src.len() != RLE_SAME_UNIFORM_FRAME_LEN {
                    return Err(ZswapError::DecompressionFailed);
                }
                let orig_len = u32::from_le_bytes([src[1], src[2], src[3], src[4]]) as usize;
                let pattern = u64::from_le_bytes([
                    src[5], src[6], src[7], src[8], src[9], src[10], src[11], src[12],
                ]);
                if orig_len < 8 || !orig_len.is_multiple_of(8) {
                    return Err(ZswapError::DecompressionFailed);
                }
                if orig_len > dst.len() {
                    return Err(ZswapError::BufferTooSmall);
                }
                fill_same_filled(pattern, &mut dst[..orig_len])?;
                Ok(orig_len)
            }
            RLE_SAME_TAG_RLE => RleCompressor.decompress(&src[1..], dst),
            _ => Err(ZswapError::DecompressionFailed),
        }
    }
}

/// Computes a 4-byte multiplicative hash into `[0, HASH_TABLE_LEN)`.
#[inline]
fn hash4(data: &[u8], pos: usize) -> usize {
    let val = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
    ((val.wrapping_mul(2_654_435_761) >> 24) as usize) & (HASH_TABLE_LEN - 1)
}

/// Returns the number of matching bytes starting at `a` and `b` up to `limit`.
#[inline]
fn match_len_at(data: &[u8], a: usize, b: usize, limit: usize) -> usize {
    let mut len = 0usize;
    while len < limit && data[a + len] == data[b + len] {
        len += 1;
    }
    len
}

/// Computes the encoded byte count of an LZ4 extended length field (`len >= 15`).
#[inline]
const fn lz4_ext_len_bytes(extra: usize) -> usize {
    extra / 255 + 1
}

/// Writes an LZ4 extended length (`val` after the nibble already recorded `15`).
fn lz4_write_ext_len(dst: &mut [u8], out: &mut usize, mut extra: usize) -> Result<(), ZswapError> {
    while extra >= 255 {
        if *out >= dst.len() {
            return Err(ZswapError::BufferTooSmall);
        }
        dst[*out] = 255;
        *out += 1;
        extra -= 255;
    }
    if *out >= dst.len() {
        return Err(ZswapError::BufferTooSmall);
    }
    dst[*out] = extra as u8;
    *out += 1;
    Ok(())
}

/// Emits a literal-only sequence (used at end of an LZ4 block) with ratio check.
fn lz4_emit_last_literals(
    literals: &[u8],
    dst: &mut [u8],
    out: &mut usize,
    max_out: usize,
) -> Result<bool, ZswapError> {
    let lit_len = literals.len();
    let ext_bytes = if lit_len >= 15 {
        lz4_ext_len_bytes(lit_len - 15)
    } else {
        0
    };
    let next_out = out
        .checked_add(1)
        .and_then(|v| v.checked_add(ext_bytes))
        .and_then(|v| v.checked_add(lit_len))
        .ok_or(ZswapError::BufferTooSmall)?;
    if next_out > max_out {
        return Ok(false);
    }
    if next_out > dst.len() {
        return Err(ZswapError::BufferTooSmall);
    }
    let lit_nibble = lit_len.min(15) as u8;
    dst[*out] = lit_nibble << 4;
    *out += 1;
    if lit_len >= 15 {
        lz4_write_ext_len(dst, out, lit_len - 15)?;
    }
    dst[*out..*out + lit_len].copy_from_slice(literals);
    *out += lit_len;
    Ok(true)
}

/// Validates an LZ4 backward match offset and output span without overflow or OOB.
#[inline]
pub(crate) const fn validate_lz4_match(
    offset: u16,
    op: usize,
    match_len: usize,
    dst_len: usize,
) -> Result<usize, ZswapError> {
    let off = offset as usize;
    if off == 0 || off > op {
        return Err(ZswapError::DecompressionFailed);
    }
    let Some(dst_match_end) = op.checked_add(match_len) else {
        return Err(ZswapError::DecompressionFailed);
    };
    if dst_match_end > dst_len {
        return Err(ZswapError::BufferTooSmall);
    }
    Ok(dst_match_end)
}

/// Validates an LZ4 literal copy range across `src` and `dst` without overflow or OOB.
#[inline]
pub(crate) const fn validate_lz4_literals(
    ip: usize,
    op: usize,
    lit_len: usize,
    src_len: usize,
    dst_len: usize,
) -> Result<(usize, usize), ZswapError> {
    let Some(lit_end) = ip.checked_add(lit_len) else {
        return Err(ZswapError::DecompressionFailed);
    };
    if lit_end > src_len {
        return Err(ZswapError::DecompressionFailed);
    }
    let Some(dst_lit_end) = op.checked_add(lit_len) else {
        return Err(ZswapError::DecompressionFailed);
    };
    if dst_lit_end > dst_len {
        return Err(ZswapError::BufferTooSmall);
    }
    Ok((lit_end, dst_lit_end))
}

/// Portable pure-safe scalar codec implementing the standard **LZ4 block format**.
///
/// Format per sequence:
/// - `token`: `(lit_len_nibble << 4) | match_len_nibble`
/// - optional extended literal length bytes (`255` continuation encoding)
/// - `lit_len` raw literal bytes
/// - optional (omitted on final sequence): 16-bit LE match `offset` (`1..=65535`),
///   optional extended match length bytes (`match_len = 4 + nibble [+ ext]`).
#[derive(Debug, Clone, Copy, Default)]
pub struct Lz4ScalarCodec;

impl CompressCodec for Lz4ScalarCodec {
    fn kind(&self) -> CodecKind {
        CodecKind::Lz4
    }

    fn compress_with_limit(
        &self,
        src: &[u8],
        dst: &mut [u8],
        max_ratio_permille: u16,
    ) -> Result<CompressOutcome, ZswapError> {
        let src_len = src.len();
        if src_len == 0 {
            return Ok(CompressOutcome::Compressed(0));
        }
        let max_out = max_compressed_bytes(src_len, max_ratio_permille);

        let mut out = 0usize;
        if src_len <= LZ4_LAST_LITERALS + MIN_MATCH {
            return if lz4_emit_last_literals(src, dst, &mut out, max_out)? {
                Ok(CompressOutcome::Compressed(out))
            } else {
                Ok(CompressOutcome::IncompressibleShortCircuit)
            };
        }

        let mut table = [usize::MAX; HASH_TABLE_LEN];
        let mut anchor = 0usize;
        let mut ip = 0usize;
        let mflimit = src_len - LZ4_LAST_LITERALS - MIN_MATCH;
        let match_limit = src_len - LZ4_LAST_LITERALS;

        while ip <= mflimit {
            let h = hash4(src, ip);
            let candidate = table[h];
            table[h] = ip;

            let valid_match = candidate != usize::MAX
                && ip > candidate
                && (ip - candidate) <= MAX_OFFSET
                && src[candidate..candidate + 4] == src[ip..ip + 4];

            if !valid_match {
                // Periodically guard against pathological incompressible scans that emit
                // zero matches before reaching the end of the page.
                let pending_lits = ip - anchor;
                if out.saturating_add(1).saturating_add(pending_lits) > max_out {
                    return Ok(CompressOutcome::IncompressibleShortCircuit);
                }
                ip += 1;
                continue;
            }

            let offset = ip - candidate;
            let max_m = match_limit.saturating_sub(ip + MIN_MATCH);
            let mlen = MIN_MATCH + match_len_at(src, candidate + MIN_MATCH, ip + MIN_MATCH, max_m);

            let literals = &src[anchor..ip];
            let lit_len = literals.len();
            let lit_ext = if lit_len >= 15 {
                lz4_ext_len_bytes(lit_len - 15)
            } else {
                0
            };
            let match_adj = mlen - MIN_MATCH;
            let match_ext = if match_adj >= 15 {
                lz4_ext_len_bytes(match_adj - 15)
            } else {
                0
            };
            let next_out = out
                .checked_add(1)
                .and_then(|v| v.checked_add(lit_ext))
                .and_then(|v| v.checked_add(lit_len))
                .and_then(|v| v.checked_add(2))
                .and_then(|v| v.checked_add(match_ext))
                .ok_or(ZswapError::BufferTooSmall)?;

            if next_out > max_out {
                return Ok(CompressOutcome::IncompressibleShortCircuit);
            }
            if next_out > dst.len() {
                return Err(ZswapError::BufferTooSmall);
            }

            let token = ((lit_len.min(15) as u8) << 4) | (match_adj.min(15) as u8);
            dst[out] = token;
            out += 1;
            if lit_len >= 15 {
                lz4_write_ext_len(dst, &mut out, lit_len - 15)?;
            }
            dst[out..out + lit_len].copy_from_slice(literals);
            out += lit_len;
            dst[out..out + 2].copy_from_slice(&(offset as u16).to_le_bytes());
            out += 2;
            if match_adj >= 15 {
                lz4_write_ext_len(dst, &mut out, match_adj - 15)?;
            }

            ip += mlen;
            anchor = ip;
        }

        if anchor < src_len && !lz4_emit_last_literals(&src[anchor..], dst, &mut out, max_out)? {
            return Ok(CompressOutcome::IncompressibleShortCircuit);
        }

        Ok(CompressOutcome::Compressed(out))
    }

    fn decompress(&self, src: &[u8], dst: &mut [u8]) -> Result<usize, ZswapError> {
        let mut ip = 0usize;
        let mut op = 0usize;

        while ip < src.len() {
            let token = src[ip];
            ip += 1;

            // Literal length.
            let mut lit_len = usize::from(token >> 4);
            if lit_len == 15 {
                let mut terminated = false;
                while ip < src.len() {
                    let b = src[ip];
                    ip += 1;
                    lit_len = lit_len
                        .checked_add(usize::from(b))
                        .ok_or(ZswapError::DecompressionFailed)?;
                    if b != 255 {
                        terminated = true;
                        break;
                    }
                }
                if !terminated {
                    return Err(ZswapError::DecompressionFailed);
                }
            }

            let (lit_end, dst_lit_end) =
                validate_lz4_literals(ip, op, lit_len, src.len(), dst.len())?;
            dst[op..dst_lit_end].copy_from_slice(&src[ip..lit_end]);
            ip = lit_end;
            op = dst_lit_end;

            // Last sequence has no offset/match section.
            if ip == src.len() {
                break;
            }

            // 16-bit LE match offset (must be non-zero and within already-decoded output).
            let off_end = ip.checked_add(2).ok_or(ZswapError::DecompressionFailed)?;
            if off_end > src.len() {
                return Err(ZswapError::DecompressionFailed);
            }
            let offset_u16 = u16::from_le_bytes([src[ip], src[ip + 1]]);
            let offset = usize::from(offset_u16);
            ip = off_end;
            if offset == 0 || offset > op {
                return Err(ZswapError::DecompressionFailed);
            }

            // Match length.
            let mut match_len = usize::from(token & 0x0F)
                .checked_add(MIN_MATCH)
                .ok_or(ZswapError::DecompressionFailed)?;
            if (token & 0x0F) == 15 {
                let mut terminated = false;
                while ip < src.len() {
                    let b = src[ip];
                    ip += 1;
                    match_len = match_len
                        .checked_add(usize::from(b))
                        .ok_or(ZswapError::DecompressionFailed)?;
                    if b != 255 {
                        terminated = true;
                        break;
                    }
                }
                if !terminated {
                    return Err(ZswapError::DecompressionFailed);
                }
            }

            let _dst_match_end = validate_lz4_match(offset_u16, op, match_len, dst.len())?;

            // Byte-by-byte copy handles valid overlapping matches (e.g. offset == 1).
            for _ in 0..match_len {
                let b = dst[op - offset];
                dst[op] = b;
                op += 1;
            }
        }

        Ok(op)
    }
}

/// Framed pure-safe L1-L3 LZ77/RLE scalar baseline codec (`"ZSL1"` frame).
///
/// This is explicitly a portable scalar baseline for `libkernel-zswap` — it is
/// **not** full RFC 8878 Zstd and does not implement FSE or Huffman entropy tables.
/// Levels `1..=3` tune match search depth:
/// - `1`: single-probe hash lookup (fastest)
/// - `2`: 2-candidate hash chain (previous + current slot)
/// - `3`: 2-candidate hash chain plus 1-byte lazy lookahead
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZstdLightCodec {
    level: u8,
}

impl Default for ZstdLightCodec {
    fn default() -> Self {
        Self::l1()
    }
}

impl ZstdLightCodec {
    /// Creates a `ZstdLightCodec` at compression level `1`, `2`, or `3`.
    pub const fn new(level: u8) -> Result<Self, ZswapError> {
        if level < 1 || level > 3 {
            return Err(ZswapError::InvalidSize);
        }
        Ok(Self { level })
    }

    /// Level-1 (fast single-probe) codec constructor.
    #[must_use]
    pub const fn l1() -> Self {
        Self { level: 1 }
    }

    /// Level-2 (2-candidate hash chain) codec constructor.
    #[must_use]
    pub const fn l2() -> Self {
        Self { level: 2 }
    }

    /// Level-3 (2-candidate hash chain + 1-byte lazy matching) codec constructor.
    #[must_use]
    pub const fn l3() -> Self {
        Self { level: 3 }
    }

    /// Returns the configured compression level (`1..=3`).
    #[must_use]
    pub const fn level(&self) -> u8 {
        self.level
    }

    fn best_match(&self, src: &[u8], pos: usize, cand_a: usize, cand_b: usize) -> (usize, usize) {
        let mut best_len = 0usize;
        let mut best_off = 0usize;
        let max_len = (src.len() - pos).min(67);
        let probes = if self.level == 1 {
            [cand_a, usize::MAX]
        } else {
            [cand_a, cand_b]
        };

        for cand in probes {
            if cand == usize::MAX || pos <= cand || (pos - cand) > MAX_OFFSET {
                continue;
            }
            if max_len < MIN_MATCH || src[cand..cand + 4] != src[pos..pos + 4] {
                continue;
            }
            let len = match_len_at(src, cand, pos, max_len);
            if len > best_len {
                best_len = len;
                best_off = pos - cand;
            }
        }
        (best_off, best_len)
    }
}

fn zsl_flush_literals(
    lits: &[u8],
    dst: &mut [u8],
    out: &mut usize,
    max_out: usize,
) -> Result<bool, ZswapError> {
    let mut off = 0usize;
    while off < lits.len() {
        let chunk = (lits.len() - off).min(128);
        let next_out = out
            .checked_add(1)
            .and_then(|v| v.checked_add(chunk))
            .ok_or(ZswapError::BufferTooSmall)?;
        if next_out > max_out {
            return Ok(false);
        }
        if next_out > dst.len() {
            return Err(ZswapError::BufferTooSmall);
        }
        dst[*out] = (chunk - 1) as u8;
        dst[*out + 1..next_out].copy_from_slice(&lits[off..off + chunk]);
        *out = next_out;
        off += chunk;
    }
    Ok(true)
}

impl CompressCodec for ZstdLightCodec {
    fn kind(&self) -> CodecKind {
        CodecKind::Zstd
    }

    fn compress_with_limit(
        &self,
        src: &[u8],
        dst: &mut [u8],
        max_ratio_permille: u16,
    ) -> Result<CompressOutcome, ZswapError> {
        let src_len = src.len();
        let orig_len_u32 = u32::try_from(src_len).map_err(|_| ZswapError::InvalidSize)?;
        let max_out = max_compressed_bytes(src_len, max_ratio_permille);

        if ZSL1_HEADER_LEN > max_out {
            return Ok(CompressOutcome::IncompressibleShortCircuit);
        }
        if dst.len() < ZSL1_HEADER_LEN {
            return Err(ZswapError::BufferTooSmall);
        }

        dst[0..4].copy_from_slice(&ZSL1_MAGIC);
        dst[4] = self.level;
        dst[5] = 0; // reserved flags
        dst[6..10].copy_from_slice(&orig_len_u32.to_le_bytes());

        let mut out = ZSL1_HEADER_LEN;
        let mut h_primary = [usize::MAX; HASH_TABLE_LEN];
        let mut h_secondary = [usize::MAX; HASH_TABLE_LEN];
        let mut pos = 0usize;
        let mut lit_start = 0usize;

        while pos < src_len {
            // Check RLE repeat run first (3..=66 identical bytes -> 2 bytes encoded).
            let mut rle_len = 1usize;
            while pos + rle_len < src_len && rle_len < 66 && src[pos + rle_len] == src[pos] {
                rle_len += 1;
            }
            if rle_len >= 3 {
                if !zsl_flush_literals(&src[lit_start..pos], dst, &mut out, max_out)? {
                    return Ok(CompressOutcome::IncompressibleShortCircuit);
                }
                let next_out = out.checked_add(2).ok_or(ZswapError::BufferTooSmall)?;
                if next_out > max_out {
                    return Ok(CompressOutcome::IncompressibleShortCircuit);
                }
                if next_out > dst.len() {
                    return Err(ZswapError::BufferTooSmall);
                }
                dst[out] = 0x80 | ((rle_len - 3) as u8);
                dst[out + 1] = src[pos];
                out = next_out;
                if pos + MIN_MATCH <= src_len {
                    let h = hash4(src, pos);
                    h_secondary[h] = h_primary[h];
                    h_primary[h] = pos;
                }
                pos += rle_len;
                lit_start = pos;
                continue;
            }

            // Try LZ77 match when at least MIN_MATCH bytes remain.
            if pos + MIN_MATCH <= src_len {
                let h = hash4(src, pos);
                let cand_a = h_primary[h];
                let cand_b = h_secondary[h];
                h_secondary[h] = cand_a;
                h_primary[h] = pos;

                let (mut m_off, mut m_len) = self.best_match(src, pos, cand_a, cand_b);

                // Level 3: 1-byte lazy lookahead.
                if self.level >= 3 && m_len >= MIN_MATCH && pos + 1 + MIN_MATCH <= src_len {
                    let h2 = hash4(src, pos + 1);
                    let (n_off, n_len) =
                        self.best_match(src, pos + 1, h_primary[h2], h_secondary[h2]);
                    if n_len > m_len + 1 {
                        // Emit current byte as literal and take the better match next tick.
                        m_off = 0;
                        m_len = 0;
                        let _ = n_off;
                    }
                }

                if m_len >= MIN_MATCH {
                    if !zsl_flush_literals(&src[lit_start..pos], dst, &mut out, max_out)? {
                        return Ok(CompressOutcome::IncompressibleShortCircuit);
                    }
                    let next_out = out.checked_add(3).ok_or(ZswapError::BufferTooSmall)?;
                    if next_out > max_out {
                        return Ok(CompressOutcome::IncompressibleShortCircuit);
                    }
                    if next_out > dst.len() {
                        return Err(ZswapError::BufferTooSmall);
                    }
                    dst[out] = 0xC0 | ((m_len - MIN_MATCH) as u8);
                    dst[out + 1..out + 3].copy_from_slice(&(m_off as u16).to_le_bytes());
                    out = next_out;
                    pos += m_len;
                    lit_start = pos;
                    continue;
                }
            }

            // Early abort check for accumulating literals on incompressible data.
            let pending = (pos + 1) - lit_start;
            let lit_hdrs = pending.div_ceil(128);
            if out.saturating_add(pending).saturating_add(lit_hdrs) > max_out {
                return Ok(CompressOutcome::IncompressibleShortCircuit);
            }
            pos += 1;
        }

        if !zsl_flush_literals(&src[lit_start..src_len], dst, &mut out, max_out)? {
            return Ok(CompressOutcome::IncompressibleShortCircuit);
        }

        Ok(CompressOutcome::Compressed(out))
    }

    fn decompress(&self, src: &[u8], dst: &mut [u8]) -> Result<usize, ZswapError> {
        if src.len() < ZSL1_HEADER_LEN {
            return Err(ZswapError::DecompressionFailed);
        }
        if src[0..4] != ZSL1_MAGIC {
            return Err(ZswapError::DecompressionFailed);
        }
        let level = src[4];
        let flags = src[5];
        if !(1..=3).contains(&level) || flags != 0 {
            return Err(ZswapError::DecompressionFailed);
        }
        let orig_len = u32::from_le_bytes([src[6], src[7], src[8], src[9]]) as usize;
        if orig_len > dst.len() {
            return Err(ZswapError::BufferTooSmall);
        }

        let mut ip = ZSL1_HEADER_LEN;
        let mut op = 0usize;

        while ip < src.len() {
            let tag = src[ip];
            ip += 1;
            if tag < 0x80 {
                let lit_len = usize::from(tag) + 1;
                let ip_end = ip
                    .checked_add(lit_len)
                    .ok_or(ZswapError::DecompressionFailed)?;
                let op_end = op
                    .checked_add(lit_len)
                    .ok_or(ZswapError::DecompressionFailed)?;
                if ip_end > src.len() || op_end > orig_len {
                    return Err(ZswapError::DecompressionFailed);
                }
                dst[op..op_end].copy_from_slice(&src[ip..ip_end]);
                ip = ip_end;
                op = op_end;
            } else if tag < 0xC0 {
                let run_len = usize::from(tag & 0x3F) + 3;
                let byte = *src.get(ip).ok_or(ZswapError::DecompressionFailed)?;
                ip += 1;
                let op_end = op
                    .checked_add(run_len)
                    .ok_or(ZswapError::DecompressionFailed)?;
                if op_end > orig_len {
                    return Err(ZswapError::DecompressionFailed);
                }
                dst[op..op_end].fill(byte);
                op = op_end;
            } else {
                let match_len = usize::from(tag & 0x3F) + MIN_MATCH;
                let off_end = ip.checked_add(2).ok_or(ZswapError::DecompressionFailed)?;
                if off_end > src.len() {
                    return Err(ZswapError::DecompressionFailed);
                }
                let offset = usize::from(u16::from_le_bytes([src[ip], src[ip + 1]]));
                ip = off_end;
                let op_end = op
                    .checked_add(match_len)
                    .ok_or(ZswapError::DecompressionFailed)?;
                if offset == 0 || offset > op || op_end > orig_len {
                    return Err(ZswapError::DecompressionFailed);
                }
                for _ in 0..match_len {
                    let b = dst[op - offset];
                    dst[op] = b;
                    op += 1;
                }
            }
        }

        if op != orig_len {
            return Err(ZswapError::DecompressionFailed);
        }
        Ok(op)
    }
}

/// Dispatch wrapper decoupling callers from concrete portable scalar vs future
/// Zen 5 `AVX-512` `KernelFpuGuard` codec kernels.
///
/// Hardware SIMD assembly kernels are not yet implemented; all selections
/// currently execute on [`CodecBackend::ScalarRef`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodecDispatch {
    kind: CodecKind,
    zstd_level: u8,
    max_ratio_permille: u16,
    backend: CodecBackend,
}

impl CodecDispatch {
    /// Selects the execution backend for the supplied host capabilities.
    ///
    /// Always returns [`CodecBackend::ScalarRef`] until Zen 5 `AVX-512`
    /// `KernelFpuGuard` kernels land in a follow-up change.
    #[must_use]
    pub const fn select_backend(_caps: CodecCapabilities) -> CodecBackend {
        CodecBackend::ScalarRef
    }

    /// Creates a new dispatcher for `kind` with [`DEFAULT_MAX_RATIO_PERMILLE`].
    #[must_use]
    pub const fn new(kind: CodecKind, caps: CodecCapabilities) -> Self {
        Self {
            kind,
            zstd_level: 1,
            max_ratio_permille: DEFAULT_MAX_RATIO_PERMILLE,
            backend: Self::select_backend(caps),
        }
    }

    /// Configures the `ZstdLightCodec` level (`1..=3`).
    pub const fn with_zstd_level(mut self, level: u8) -> Result<Self, ZswapError> {
        if level < 1 || level > 3 {
            return Err(ZswapError::InvalidSize);
        }
        self.zstd_level = level;
        Ok(self)
    }

    /// Configures the early incompressibility short-circuit ratio cutoff (`0..=1000`).
    #[must_use]
    pub const fn with_max_ratio_permille(mut self, max_ratio_permille: u16) -> Self {
        self.max_ratio_permille = if max_ratio_permille > MAX_RATIO_PERMILLE {
            MAX_RATIO_PERMILLE
        } else {
            max_ratio_permille
        };
        self
    }

    /// Returns the configured [`CodecKind`].
    #[must_use]
    pub const fn kind(&self) -> CodecKind {
        self.kind
    }

    /// Returns the active [`CodecBackend`].
    #[must_use]
    pub const fn backend(&self) -> CodecBackend {
        self.backend
    }

    /// Returns the configured early short-circuit cutoff in permille.
    #[must_use]
    pub const fn max_ratio_permille(&self) -> u16 {
        self.max_ratio_permille
    }

    /// Compresses `src` into `dst` using the configured codec and cutoff.
    pub fn compress_page(&self, src: &[u8], dst: &mut [u8]) -> Result<CompressOutcome, ZswapError> {
        self.compress_with_limit(src, dst, self.max_ratio_permille)
    }

    /// Compresses `src` into an owned buffer or returns `None` if short-circuited
    /// for direct writeback.
    pub fn compress_or_writeback(&self, src: &[u8]) -> Result<Option<Vec<u8>>, ZswapError> {
        let mut scratch = vec![0u8; src.len()];
        match self.compress_page(src, &mut scratch)? {
            CompressOutcome::Compressed(n) => {
                scratch.truncate(n);
                Ok(Some(scratch))
            }
            CompressOutcome::IncompressibleShortCircuit => Ok(None),
        }
    }
}

impl CompressCodec for CodecDispatch {
    fn kind(&self) -> CodecKind {
        self.kind
    }

    fn backend(&self) -> CodecBackend {
        self.backend
    }

    fn compress_with_limit(
        &self,
        src: &[u8],
        dst: &mut [u8],
        max_ratio_permille: u16,
    ) -> Result<CompressOutcome, ZswapError> {
        match self.kind {
            CodecKind::RleSame => RleSameCodec.compress_with_limit(src, dst, max_ratio_permille),
            CodecKind::Lz4 => Lz4ScalarCodec.compress_with_limit(src, dst, max_ratio_permille),
            CodecKind::Zstd => {
                let codec = ZstdLightCodec::new(self.zstd_level)?;
                codec.compress_with_limit(src, dst, max_ratio_permille)
            }
        }
    }

    fn decompress(&self, src: &[u8], dst: &mut [u8]) -> Result<usize, ZswapError> {
        match self.kind {
            CodecKind::RleSame => RleSameCodec.decompress(src, dst),
            CodecKind::Lz4 => Lz4ScalarCodec.decompress(src, dst),
            CodecKind::Zstd => {
                let codec = ZstdLightCodec::new(self.zstd_level)?;
                codec.decompress(src, dst)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;
    use crate::PAGE_SIZE;
    use crate::pool::{ZswapConfig, ZswapPool};

    fn prng_page(seed: u64, len: usize) -> Vec<u8> {
        let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
        let mut out = vec![0u8; len];
        for b in &mut out {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x >> 24) as u8;
        }
        out
    }

    fn text_corpus_page(len: usize) -> Vec<u8> {
        let sample = b"moss-kernel zswap codecs compress repetitive log lines and kernel structs efficiently! ";
        let mut page = vec![0u8; len];
        for (i, b) in page.iter_mut().enumerate() {
            *b = sample[i % sample.len()];
        }
        page
    }

    fn mixed_runs_page(len: usize) -> Vec<u8> {
        let mut page = vec![0u8; len];
        for (i, b) in page.iter_mut().enumerate() {
            *b = match (i / 64) % 4 {
                0 => 0x00,
                1 => 0xAA,
                2 => (i % 16) as u8,
                _ => ((i * 3) % 251) as u8,
            };
        }
        page
    }

    fn roundtrip_with<C: CompressCodec>(codec: &C, input: &[u8], ratio: u16) -> CompressOutcome {
        let mut comp = vec![0u8; input.len().saturating_add(256)];
        let outcome = codec
            .compress_with_limit(input, &mut comp, ratio)
            .expect("compress ok");
        if let CompressOutcome::Compressed(n) = outcome {
            assert!(!exceeds_ratio_threshold(n, input.len(), ratio));
            let mut decoded = vec![0u8; input.len().max(1)];
            let dec_len = codec
                .decompress(&comp[..n], &mut decoded[..input.len()])
                .expect("decompress ok");
            assert_eq!(dec_len, input.len());
            assert_eq!(&decoded[..dec_len], input);
        }
        outcome
    }

    #[test]
    fn roundtrip_corpus_and_randomized_all_codecs() {
        let len = if cfg!(miri) { 256 } else { PAGE_SIZE };
        let zeros = vec![0u8; len];
        let pattern_u64 = {
            let mut p = vec![0u8; len];
            let w = 0xCAFE_BABE_1234_5678u64.to_le_bytes();
            for c in p.as_chunks_mut::<8>().0 {
                c.copy_from_slice(&w);
            }
            p
        };
        let text = text_corpus_page(len);
        let mixed = mixed_runs_page(len);
        let tiny = b"hello hello hello hello world".to_vec();
        let semi_rand = {
            let mut p = prng_page(42, len);
            for b in &mut p[64..128] {
                *b = 0x7E;
            }
            p
        };

        let corpus: [&[u8]; 6] = [&zeros, &pattern_u64, &text, &mixed, &tiny, &semi_rand];
        let codecs: [CodecDispatch; 5] = [
            CodecDispatch::new(CodecKind::RleSame, CodecCapabilities::default())
                .with_max_ratio_permille(1000),
            CodecDispatch::new(CodecKind::Lz4, CodecCapabilities::default())
                .with_max_ratio_permille(1000),
            CodecDispatch::new(CodecKind::Zstd, CodecCapabilities::default())
                .with_zstd_level(1)
                .expect("l1")
                .with_max_ratio_permille(1000),
            CodecDispatch::new(CodecKind::Zstd, CodecCapabilities::default())
                .with_zstd_level(2)
                .expect("l2")
                .with_max_ratio_permille(1000),
            CodecDispatch::new(CodecKind::Zstd, CodecCapabilities::default())
                .with_zstd_level(3)
                .expect("l3")
                .with_max_ratio_permille(1000),
        ];

        for codec in &codecs {
            assert_eq!(codec.backend(), CodecBackend::ScalarRef);
            for input in &corpus {
                let _ = roundtrip_with(codec, input, 1000);
            }
            // Verify zero-filled pages compress well below 25% for all codecs,
            // and repeating text compresses well below 50% for LZ77 codecs
            // (RLE only collapses adjacent identical bytes).
            assert!(matches!(
                roundtrip_with(codec, &zeros, 500),
                CompressOutcome::Compressed(n) if n < len / 4
            ));
            if matches!(codec.kind(), CodecKind::Lz4 | CodecKind::Zstd) {
                assert!(matches!(
                    roundtrip_with(codec, &text, 500),
                    CompressOutcome::Compressed(n) if n < len / 2
                ));
            }
        }
    }

    #[test]
    fn early_incompressibility_short_circuit_all_codecs() {
        let len = if cfg!(miri) { 256 } else { PAGE_SIZE };
        let noise = prng_page(0xDEAD_BEEF, len);
        let codecs: [CodecDispatch; 3] = [
            CodecDispatch::new(CodecKind::RleSame, CodecCapabilities::default())
                .with_max_ratio_permille(850),
            CodecDispatch::new(CodecKind::Lz4, CodecCapabilities::default())
                .with_max_ratio_permille(850),
            CodecDispatch::new(CodecKind::Zstd, CodecCapabilities::default())
                .with_zstd_level(2)
                .expect("l2")
                .with_max_ratio_permille(850),
        ];

        for codec in &codecs {
            // Even with a buffer sized to the source, short-circuit triggers cleanly.
            let mut dst = vec![0u8; len];
            let outcome = codec
                .compress_page(&noise, &mut dst)
                .expect("short-circuit is Ok");
            assert_eq!(outcome, CompressOutcome::IncompressibleShortCircuit);
            assert_eq!(codec.compress_or_writeback(&noise), Ok(None));
        }
    }

    #[test]
    fn lz4_decoder_rejects_malformed_truncated_and_oob_offsets() {
        let lz4 = Lz4ScalarCodec;
        let mut dst = vec![0u8; 64];

        // Truncated literal payload (claims 5 literals, provides 2).
        assert_eq!(
            lz4.decompress(&[0x50, b'a', b'b'], &mut dst),
            Err(ZswapError::DecompressionFailed)
        );
        // Truncated extended literal length.
        assert_eq!(
            lz4.decompress(&[0xF0], &mut dst),
            Err(ZswapError::DecompressionFailed)
        );
        // Truncated offset (1 byte left after literals).
        assert_eq!(
            lz4.decompress(&[0x10, b'a', 0x01], &mut dst),
            Err(ZswapError::DecompressionFailed)
        );
        // Zero offset is illegal.
        assert_eq!(
            lz4.decompress(&[0x10, b'a', 0x00, 0x00], &mut dst),
            Err(ZswapError::DecompressionFailed)
        );
        // Out-of-bounds backward offset (offset=2 when only 1 byte emitted).
        assert_eq!(
            lz4.decompress(&[0x10, b'a', 0x02, 0x00], &mut dst),
            Err(ZswapError::DecompressionFailed)
        );
        // Truncated extended match length.
        assert_eq!(
            lz4.decompress(&[0x1F, b'a', 0x01, 0x00], &mut dst),
            Err(ZswapError::DecompressionFailed)
        );
        // Valid overlapping RLE-style match (offset=1, match_len=4+2=6 -> "aaaaaaa").
        let n = lz4
            .decompress(&[0x12, b'a', 0x01, 0x00], &mut dst)
            .expect("valid overlapping match");
        assert_eq!(n, 7);
        assert_eq!(&dst[..7], b"aaaaaaa");
    }

    #[test]
    fn zstd_light_decoder_rejects_bad_header_and_corrupt_tokens() {
        let zsl = ZstdLightCodec::l1();
        let mut dst = vec![0u8; 64];

        // Short header / wrong magic / bad level / non-zero flags.
        assert_eq!(
            zsl.decompress(b"ZSL", &mut dst),
            Err(ZswapError::DecompressionFailed)
        );
        assert_eq!(
            zsl.decompress(b"NOPE\x01\x00\x04\x00\x00\x00", &mut dst),
            Err(ZswapError::DecompressionFailed)
        );
        assert_eq!(
            zsl.decompress(b"ZSL1\x09\x00\x04\x00\x00\x00", &mut dst),
            Err(ZswapError::DecompressionFailed)
        );
        assert_eq!(
            zsl.decompress(b"ZSL1\x01\x01\x04\x00\x00\x00", &mut dst),
            Err(ZswapError::DecompressionFailed)
        );
        // Invalid zero offset match token.
        assert_eq!(
            zsl.decompress(b"ZSL1\x01\x00\x04\x00\x00\x00\xC0\x00\x00", &mut dst),
            Err(ZswapError::DecompressionFailed)
        );
        assert_eq!(ZstdLightCodec::new(0), Err(ZswapError::InvalidSize));
        assert_eq!(ZstdLightCodec::new(4), Err(ZswapError::InvalidSize));
    }

    #[test]
    fn rle_same_decoder_rejects_malformed_uniform_frames() {
        let codec = RleSameCodec;
        let mut dst = vec![0u8; 64];
        // Truncated uniform frame.
        assert_eq!(
            codec.decompress(&[0x00, 1, 2, 3], &mut dst),
            Err(ZswapError::DecompressionFailed)
        );
        // Unknown frame tag.
        assert_eq!(
            codec.decompress(&[0x7F, 0x00], &mut dst),
            Err(ZswapError::DecompressionFailed)
        );
    }

    #[test]
    fn dispatch_integrates_with_zswap_pool_adapter() {
        let adapter = PoolCodecAdapter::new(Lz4ScalarCodec, DEFAULT_MAX_RATIO_PERMILLE);
        let mut pool = ZswapPool::new(
            ZswapConfig {
                max_pages: 4,
                max_bytes: 4 * PAGE_SIZE,
                reject_incompressible: true,
            },
            adapter,
        );
        let text = text_corpus_page(if cfg!(miri) { 256 } else { PAGE_SIZE });
        let noise = prng_page(99, if cfg!(miri) { 256 } else { PAGE_SIZE });
        if !cfg!(miri) {
            assert_eq!(pool.store(1, &text), Ok(()));
            assert_eq!(pool.store(2, &noise), Err(ZswapError::CompressionFailed));

            let mut out = vec![0u8; PAGE_SIZE];
            assert_eq!(pool.load(1, &mut out), Ok(PAGE_SIZE));
            assert_eq!(out, text);
        } else {
            let mut dst = vec![0u8; text.len()];
            let comp = adapter.compress(&text, &mut dst).expect("miri compress");
            let mut dec = vec![0u8; text.len()];
            let n = adapter
                .decompress(&dst[..comp], &mut dec)
                .expect("miri decompress");
            assert_eq!(&dec[..n], &text[..]);
            assert_eq!(
                adapter.compress(&noise, &mut dst),
                Err(ZswapError::BufferTooSmall)
            );
        }
    }

    #[test]
    fn ratio_helper_matches_floor_budget() {
        for &src_len in &[0usize, 1, 7, 13, 64, 4096] {
            for &ratio in &[0u16, 1, 333, 500, 850, 999, 1000, 1500] {
                let budget = max_compressed_bytes(src_len, ratio);
                for out_len in [budget.saturating_sub(1), budget, budget.saturating_add(1)] {
                    assert_eq!(
                        exceeds_ratio_threshold(out_len, src_len, ratio),
                        out_len > budget,
                        "src={src_len} ratio={ratio} out={out_len} budget={budget}"
                    );
                    assert_eq!(
                        classify_compress_len(out_len, src_len, budget, ratio),
                        if out_len > budget {
                            Ok(CompressOutcome::IncompressibleShortCircuit)
                        } else {
                            Ok(CompressOutcome::Compressed(out_len))
                        }
                    );
                }
            }
        }
    }

    #[test]
    fn avx512_caps_still_dispatch_to_scalar_ref() {
        let caps = CodecCapabilities {
            has_avx512f: true,
            has_avx512bw: true,
            kernel_fpu_guard_available: true,
        };
        assert_eq!(CodecDispatch::select_backend(caps), CodecBackend::ScalarRef);
    }
}
