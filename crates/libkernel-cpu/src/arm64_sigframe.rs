//! Pure-safe `#![no_std]` Linux AArch64 `rt_sigframe` ABI validation,
//! `fpsimd_context` codec, `pstate` sanitization, and `FPSR` -> `si_code`
//! decoding (`DAB-114`).
//!
//! All helpers operate on byte slices and primitive values with zero `unsafe`,
//! so they can be exhaustively verified under host tests, Miri, and Kani.

/// Linux AArch64 `FPSIMD_MAGIC` identifier for `struct fpsimd_context`.
pub const FPSIMD_MAGIC: u32 = 0x4650_8001;
/// Size of `struct _aarch64_ctx` header (`magic: u32, size: u32`).
pub const AARCH64_CTX_HEADER_SIZE: usize = 8;
/// Size of `struct fpsimd_context` (8-byte header + `fpsr` + `fpcr` + 32x128b `vregs`).
pub const FPSIMD_CONTEXT_SIZE: usize = 528;
/// Size of `sigcontext.__reserved` buffer in Linux AArch64 `ucontext_t`.
pub const SIGCONTEXT_RESERVED_LEN: usize = 4096;
/// Required AAPCS64 stack-pointer and `rt_sigframe` alignment in bytes.
pub const SIGFRAME_ALIGN: usize = 16;

// AArch64 SPSR_EL1 / PSTATE bit definitions (ARMv8-A C5.2.18).
/// Execution mode mask (`EL0t = 0`).
pub const PSR_MODE_MASK: u64 = 0x0000_000f;
/// AArch32 execution state bit.
pub const PSR_MODE32_BIT: u64 = 0x0000_0010;
/// `D`, `A`, `I`, `F` interrupt/debug mask bits.
pub const PSR_DAIF_MASK: u64 = 0x0000_03c0;
/// Branch Type Identification state bits.
pub const PSR_BTYPE_MASK: u64 = 0x0000_0c00;
/// Speculative Store Bypass Safe bit.
pub const PSR_SSBS_BIT: u64 = 0x0000_1000;
/// Illegal Execution state bit.
pub const PSR_IL_BIT: u64 = 0x0010_0000;
/// Privileged Access Never bit.
pub const PSR_PAN_BIT: u64 = 0x0040_0000;
/// User Access Override bit.
pub const PSR_UAO_BIT: u64 = 0x0080_0000;
/// Data Independent Timing bit.
pub const PSR_DIT_BIT: u64 = 0x0100_0000;
/// Tag Check Override bit.
pub const PSR_TCO_BIT: u64 = 0x0200_0000;
/// Condition flag bits (`N`, `Z`, `C`, `V`).
pub const PSR_NZCV_MASK: u64 = 0xf000_0000;

/// Bits that must remain zero for AArch64 EL0t `pstate` on `rt_sigreturn`.
pub const PSTATE_FORBIDDEN_MASK: u64 =
    PSR_MODE_MASK | PSR_MODE32_BIT | PSR_DAIF_MASK | PSR_IL_BIT | PSR_PAN_BIT | PSR_UAO_BIT;

/// User-modifiable/preserved `pstate` bits permitted across signal transitions.
pub const USER_PSTATE_MASK: u64 =
    PSR_NZCV_MASK | PSR_TCO_BIT | PSR_DIT_BIT | PSR_SSBS_BIT | PSR_BTYPE_MASK;

// Linux `SIGFPE` `si_code` values.
/// Floating-point divide by zero (`FPE_FLTDIV`).
pub const FPE_FLTDIV: i32 = 3;
/// Floating-point overflow (`FPE_FLTOVF`).
pub const FPE_FLTOVF: i32 = 4;
/// Floating-point underflow (`FPE_FLTUND`).
pub const FPE_FLTUND: i32 = 5;
/// Floating-point inexact result (`FPE_FLTRES`).
pub const FPE_FLTRES: i32 = 6;
/// Floating-point invalid operation (`FPE_FLTINV`).
pub const FPE_FLTINV: i32 = 7;

/// Decoded contents of a Linux AArch64 `struct fpsimd_context` record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FpsimdRecord {
    /// Floating-point Status Register (`FPSR`).
    pub fpsr: u32,
    /// Floating-point Control Register (`FPCR`).
    pub fpcr: u32,
    /// 32 NEON/FP 128-bit vector registers (`v0..v31`) as little-endian `[lo, hi]` lanes.
    pub vregs: [[u64; 2]; 32],
}

/// Validation failure returned by AArch64 `rt_sigframe` helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigFrameError {
    /// Malformed `_aarch64_ctx` header or terminator.
    InvalidRecord,
    /// `FPSIMD_MAGIC` record had a size other than [`FPSIMD_CONTEXT_SIZE`].
    InvalidFpsimdSize,
    /// Reached end of `__reserved` without encountering `{ magic: 0, size: 0 }`.
    MissingTerminator,
    /// Handler attempted to set a forbidden privileged/mode/DAIF `pstate` bit.
    ForbiddenPstate,
}

/// Maps AArch64 `FPSR` exception status bits to Linux `SIGFPE` `si_code`.
#[inline]
pub const fn fpsr_to_fpe_code(fpsr: u32) -> i32 {
    if (fpsr & (1 << 0)) != 0 || (fpsr & (1 << 7)) != 0 {
        FPE_FLTINV
    } else if (fpsr & (1 << 1)) != 0 {
        FPE_FLTDIV
    } else if (fpsr & (1 << 2)) != 0 {
        FPE_FLTOVF
    } else if (fpsr & (1 << 3)) != 0 {
        FPE_FLTUND
    } else if (fpsr & (1 << 4)) != 0 {
        FPE_FLTRES
    } else {
        FPE_FLTINV
    }
}

/// Fails closed if `pstate` contains any forbidden EL0t/AArch32/DAIF/IL/PAN/UAO
/// bit; otherwise masks to [`USER_PSTATE_MASK`].
#[inline]
pub const fn validate_sigreturn_pstate(pstate: u64) -> Result<u64, SigFrameError> {
    if (pstate & PSTATE_FORBIDDEN_MASK) != 0 {
        return Err(SigFrameError::ForbiddenPstate);
    }
    Ok(pstate & USER_PSTATE_MASK)
}

/// Returns `true` iff `[addr, addr + len)` is non-null, overflow-free, and
/// contained in `[0, user_va_limit]`.
#[inline]
pub const fn is_valid_user_range(addr: usize, len: usize, user_va_limit: usize) -> bool {
    addr != 0
        && match addr.checked_add(len) {
            Some(end) => end <= user_va_limit,
            None => false,
        }
}

/// Returns `true` iff `[addr, addr + len)` is a valid user range and 16-byte
/// aligned per AAPCS64 `rt_sigframe` rules.
#[inline]
pub const fn is_valid_aligned_frame(addr: usize, len: usize, user_va_limit: usize) -> bool {
    addr.is_multiple_of(SIGFRAME_ALIGN) && is_valid_user_range(addr, len, user_va_limit)
}

/// Returns `true` iff `pc` lies below `user_va_limit` or inside `[vdso_start, vdso_end)`.
#[inline]
pub const fn is_valid_user_pc(
    pc: u64,
    user_va_limit: usize,
    vdso_start: u64,
    vdso_end: u64,
) -> bool {
    pc < (user_va_limit as u64) || (pc >= vdso_start && pc < vdso_end)
}

/// Encodes a [`FpsimdRecord`] followed by the `{ magic: 0, size: 0 }` terminator
/// into `reserved` using little-endian byte writes.
pub fn write_fpsimd_context(reserved: &mut [u8; SIGCONTEXT_RESERVED_LEN], record: &FpsimdRecord) {
    reserved[0..4].copy_from_slice(&FPSIMD_MAGIC.to_le_bytes());
    reserved[4..8].copy_from_slice(&(FPSIMD_CONTEXT_SIZE as u32).to_le_bytes());
    reserved[8..12].copy_from_slice(&record.fpsr.to_le_bytes());
    reserved[12..16].copy_from_slice(&record.fpcr.to_le_bytes());

    let mut off = 16;
    for pair in &record.vregs {
        reserved[off..off + 8].copy_from_slice(&pair[0].to_le_bytes());
        reserved[off + 8..off + 16].copy_from_slice(&pair[1].to_le_bytes());
        off += 16;
    }

    // Write explicit end-of-records marker `{ magic: 0, size: 0 }`.
    reserved[FPSIMD_CONTEXT_SIZE..FPSIMD_CONTEXT_SIZE + AARCH64_CTX_HEADER_SIZE].fill(0);
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let bytes: [u8; 8] = buf.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

/// Classification of a single `_aarch64_ctx` record header inside
/// `sigcontext.__reserved`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CtxRecordKind {
    /// End-of-list marker `{ magic: 0, size: 0 }`.
    Terminator,
    /// Valid [`FPSIMD_MAGIC`] record of size [`FPSIMD_CONTEXT_SIZE`].
    Fpsimd,
    /// Well-formed unknown record to skip by `size` bytes.
    Skip(usize),
}

/// Validates a single `_aarch64_ctx` header `(magic, size)` at `offset` inside
/// a buffer of `buf_len` bytes, failing closed on invalid size, alignment, or
/// bounds.
pub const fn classify_ctx_header(
    magic: u32,
    size: u32,
    offset: usize,
    buf_len: usize,
) -> Result<CtxRecordKind, SigFrameError> {
    let size = size as usize;
    if magic == 0 {
        return if size == 0 {
            Ok(CtxRecordKind::Terminator)
        } else {
            Err(SigFrameError::InvalidRecord)
        };
    }
    let end = match offset.checked_add(size) {
        Some(end) => end,
        None => return Err(SigFrameError::InvalidRecord),
    };
    if size < AARCH64_CTX_HEADER_SIZE || !size.is_multiple_of(SIGFRAME_ALIGN) || end > buf_len {
        return Err(SigFrameError::InvalidRecord);
    }
    if magic == FPSIMD_MAGIC {
        return if size == FPSIMD_CONTEXT_SIZE {
            Ok(CtxRecordKind::Fpsimd)
        } else {
            Err(SigFrameError::InvalidFpsimdSize)
        };
    }
    Ok(CtxRecordKind::Skip(size))
}

/// Walks `_aarch64_ctx` records inside `reserved` and decodes the first
/// [`FPSIMD_MAGIC`] record. Returns `Ok(None)` if the list terminates cleanly
/// with `{ magic: 0, size: 0 }` before any FPSIMD record appears.
pub fn parse_fpsimd_context(
    reserved: &[u8; SIGCONTEXT_RESERVED_LEN],
) -> Result<Option<FpsimdRecord>, SigFrameError> {
    let mut offset = 0usize;
    while offset + AARCH64_CTX_HEADER_SIZE <= reserved.len() {
        let magic = read_u32_le(reserved, offset).ok_or(SigFrameError::InvalidRecord)?;
        let size = read_u32_le(reserved, offset + 4).ok_or(SigFrameError::InvalidRecord)?;

        match classify_ctx_header(magic, size, offset, reserved.len())? {
            CtxRecordKind::Terminator => return Ok(None),
            CtxRecordKind::Fpsimd => {
                let fpsr = read_u32_le(reserved, offset + 8).ok_or(SigFrameError::InvalidRecord)?;
                let fpcr =
                    read_u32_le(reserved, offset + 12).ok_or(SigFrameError::InvalidRecord)?;
                let mut vregs = [[0u64; 2]; 32];
                let mut voff = offset + 16;
                for pair in &mut vregs {
                    pair[0] = read_u64_le(reserved, voff).ok_or(SigFrameError::InvalidRecord)?;
                    pair[1] =
                        read_u64_le(reserved, voff + 8).ok_or(SigFrameError::InvalidRecord)?;
                    voff += 16;
                }
                return Ok(Some(FpsimdRecord { fpsr, fpcr, vregs }));
            }
            CtxRecordKind::Skip(step) => {
                offset += step;
            }
        }
    }

    Err(SigFrameError::MissingTerminator)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fpsimd_context_roundtrip_and_skip_unknown() {
        let mut buf = [0u8; SIGCONTEXT_RESERVED_LEN];
        let mut expected = FpsimdRecord {
            fpsr: 0x0800_0015,
            fpcr: 0x0040_0000,
            vregs: [[0; 2]; 32],
        };
        for (i, pair) in expected.vregs.iter_mut().enumerate() {
            pair[0] = 0x1111_0000_0000_0000u64.wrapping_add(i as u64);
            pair[1] = 0x2222_0000_0000_0000u64.wrapping_add((i as u64) * 3);
        }

        write_fpsimd_context(&mut buf, &expected);
        assert_eq!(parse_fpsimd_context(&buf), Ok(Some(expected)));

        // Shift forward by a 16-byte unknown record and ensure it is skipped cleanly.
        let mut prefixed = [0u8; SIGCONTEXT_RESERVED_LEN];
        prefixed[0..4].copy_from_slice(&0x4553_5201u32.to_le_bytes()); // ESR_MAGIC
        prefixed[4..8].copy_from_slice(&16u32.to_le_bytes());
        prefixed[16..16 + FPSIMD_CONTEXT_SIZE + AARCH64_CTX_HEADER_SIZE]
            .copy_from_slice(&buf[0..FPSIMD_CONTEXT_SIZE + AARCH64_CTX_HEADER_SIZE]);
        assert_eq!(parse_fpsimd_context(&prefixed), Ok(Some(expected)));

        // Immediate `{0, 0}` terminator yields `Ok(None)`.
        let empty = [0u8; SIGCONTEXT_RESERVED_LEN];
        assert_eq!(parse_fpsimd_context(&empty), Ok(None));
    }

    #[test]
    fn fpsimd_context_rejects_malformed_records() {
        let mut buf = [0u8; SIGCONTEXT_RESERVED_LEN];
        // magic == 0 with non-zero size
        buf[4..8].copy_from_slice(&16u32.to_le_bytes());
        assert_eq!(
            parse_fpsimd_context(&buf),
            Err(SigFrameError::InvalidRecord)
        );

        // Unaligned size
        buf[0..4].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        buf[4..8].copy_from_slice(&12u32.to_le_bytes());
        assert_eq!(
            parse_fpsimd_context(&buf),
            Err(SigFrameError::InvalidRecord)
        );

        // Wrong FPSIMD record size
        buf[0..4].copy_from_slice(&FPSIMD_MAGIC.to_le_bytes());
        buf[4..8].copy_from_slice(&512u32.to_le_bytes());
        assert_eq!(
            parse_fpsimd_context(&buf),
            Err(SigFrameError::InvalidFpsimdSize)
        );

        // Missing terminator when unknown records fill the whole buffer
        let mut no_term = [0u8; SIGCONTEXT_RESERVED_LEN];
        let mut off = 0;
        while off < SIGCONTEXT_RESERVED_LEN {
            no_term[off..off + 4].copy_from_slice(&0x5555_0001u32.to_le_bytes());
            no_term[off + 4..off + 8].copy_from_slice(&16u32.to_le_bytes());
            off += 16;
        }
        assert_eq!(
            parse_fpsimd_context(&no_term),
            Err(SigFrameError::MissingTerminator)
        );
    }

    #[test]
    fn pstate_bounds_and_fpsr_codes() {
        assert_eq!(
            validate_sigreturn_pstate(PSR_NZCV_MASK | PSR_TCO_BIT),
            Ok(PSR_NZCV_MASK | PSR_TCO_BIT)
        );
        for bit in [
            1u64 << 0, // EL0h/EL1
            PSR_MODE32_BIT,
            1u64 << 6, // F
            1u64 << 7, // I
            PSR_IL_BIT,
            PSR_PAN_BIT,
            PSR_UAO_BIT,
        ] {
            assert_eq!(
                validate_sigreturn_pstate(bit),
                Err(SigFrameError::ForbiddenPstate)
            );
        }

        assert!(is_valid_aligned_frame(0x1000, 4704, 0x8000_0000));
        assert!(!is_valid_aligned_frame(0x1008, 4704, 0x8000_0000));
        assert!(!is_valid_aligned_frame(0, 4704, 0x8000_0000));
        assert!(!is_valid_aligned_frame(usize::MAX - 15, 4704, usize::MAX));
        assert!(is_valid_user_pc(0x4000, 0x8000, 0x9000, 0xa000));
        assert!(is_valid_user_pc(0x9000, 0x8000, 0x9000, 0xa000));
        assert!(!is_valid_user_pc(0x8000, 0x8000, 0x9000, 0xa000));

        assert_eq!(fpsr_to_fpe_code(1 << 0), FPE_FLTINV);
        assert_eq!(fpsr_to_fpe_code(1 << 7), FPE_FLTINV);
        assert_eq!(fpsr_to_fpe_code(1 << 1), FPE_FLTDIV);
        assert_eq!(fpsr_to_fpe_code(1 << 2), FPE_FLTOVF);
        assert_eq!(fpsr_to_fpe_code(1 << 3), FPE_FLTUND);
        assert_eq!(fpsr_to_fpe_code(1 << 4), FPE_FLTRES);
        assert_eq!(fpsr_to_fpe_code(0), FPE_FLTINV);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_arm64_sigreturn_pstate_never_escalates() {
        let pstate: u64 = kani::any();
        match validate_sigreturn_pstate(pstate) {
            Ok(sanitized) => {
                assert_eq!(pstate & PSTATE_FORBIDDEN_MASK, 0);
                assert_eq!(sanitized & PSTATE_FORBIDDEN_MASK, 0);
                assert_eq!(sanitized & !USER_PSTATE_MASK, 0);
                assert_eq!(sanitized, pstate & USER_PSTATE_MASK);
            }
            Err(SigFrameError::ForbiddenPstate) => {
                assert_ne!(pstate & PSTATE_FORBIDDEN_MASK, 0);
            }
            Err(_) => unreachable!(),
        }
    }

    #[kani::proof]
    fn kani_arm64_fpsr_to_fpe_code_total_and_exact() {
        let fpsr: u32 = kani::any();
        let code = fpsr_to_fpe_code(fpsr);
        assert!(matches!(
            code,
            FPE_FLTINV | FPE_FLTDIV | FPE_FLTOVF | FPE_FLTUND | FPE_FLTRES
        ));
        if (fpsr & ((1 << 0) | (1 << 7))) != 0 {
            assert_eq!(code, FPE_FLTINV);
        } else if (fpsr & (1 << 1)) != 0 {
            assert_eq!(code, FPE_FLTDIV);
        } else if (fpsr & (1 << 2)) != 0 {
            assert_eq!(code, FPE_FLTOVF);
        } else if (fpsr & (1 << 3)) != 0 {
            assert_eq!(code, FPE_FLTUND);
        } else if (fpsr & (1 << 4)) != 0 {
            assert_eq!(code, FPE_FLTRES);
        } else {
            assert_eq!(code, FPE_FLTINV);
        }
    }

    #[kani::proof]
    fn kani_arm64_frame_bounds_and_alignment() {
        let addr: usize = kani::any();
        let len: usize = kani::any();
        let limit: usize = kani::any();
        if is_valid_aligned_frame(addr, len, limit) {
            assert_ne!(addr, 0);
            assert!(addr.is_multiple_of(SIGFRAME_ALIGN));
            assert!(addr.checked_add(len).is_some_and(|end| end <= limit));
        }
    }

    #[kani::proof]
    fn kani_arm64_parse_fpsimd_header_fail_closed() {
        let magic: u32 = kani::any();
        let size: u32 = kani::any();
        let offset: usize = kani::any();

        match classify_ctx_header(magic, size, offset, SIGCONTEXT_RESERVED_LEN) {
            Ok(CtxRecordKind::Terminator) => {
                assert_eq!(magic, 0);
                assert_eq!(size, 0);
            }
            Ok(CtxRecordKind::Fpsimd) => {
                assert_eq!(magic, FPSIMD_MAGIC);
                assert_eq!(size as usize, FPSIMD_CONTEXT_SIZE);
                assert!(
                    offset
                        .checked_add(FPSIMD_CONTEXT_SIZE)
                        .is_some_and(|end| end <= SIGCONTEXT_RESERVED_LEN)
                );
            }
            Ok(CtxRecordKind::Skip(step)) => {
                assert_ne!(magic, 0);
                assert_ne!(magic, FPSIMD_MAGIC);
                assert_eq!(step, size as usize);
                assert!(step >= AARCH64_CTX_HEADER_SIZE);
                assert!(step.is_multiple_of(SIGFRAME_ALIGN));
                assert!(
                    offset
                        .checked_add(step)
                        .is_some_and(|end| end <= SIGCONTEXT_RESERVED_LEN)
                );
            }
            Err(SigFrameError::InvalidFpsimdSize) => {
                assert_eq!(magic, FPSIMD_MAGIC);
                assert_ne!(size as usize, FPSIMD_CONTEXT_SIZE);
            }
            Err(SigFrameError::InvalidRecord) => {
                let bad_term = magic == 0 && size != 0;
                let bad_size = (size as usize) < AARCH64_CTX_HEADER_SIZE
                    || !(size as usize).is_multiple_of(SIGFRAME_ALIGN)
                    || offset
                        .checked_add(size as usize)
                        .is_none_or(|end| end > SIGCONTEXT_RESERVED_LEN);
                assert!(bad_term || bad_size);
            }
            Err(SigFrameError::MissingTerminator | SigFrameError::ForbiddenPstate) => {
                unreachable!();
            }
        }
    }
}
