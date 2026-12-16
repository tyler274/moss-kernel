//! Pure `#![no_std]` Zen 5 `CPUID.0x0D` / `XCR0` / `IA32_XSS` validation,
//! `XSAVE`/`XSAVEC`/`XSAVES` buffer sizing, and `XSTATE_BV` / `MXCSR` frame
//! sanitization (zero `unsafe`).

/// `XCR0` bit 0: x87 FPU state.
pub const XCR0_X87: u64 = 1 << 0;
/// `XCR0` bit 1: SSE (`XMM0..15` + `MXCSR`).
pub const XCR0_SSE: u64 = 1 << 1;
/// `XCR0` bit 2: AVX (`YMM_Hi128`).
pub const XCR0_AVX: u64 = 1 << 2;
/// `XCR0` bit 3: Intel MPX bound registers (`BNDREGS`).
pub const XCR0_BNDREGS: u64 = 1 << 3;
/// `XCR0` bit 4: Intel MPX configuration/status (`BNDCSR`).
pub const XCR0_BNDCSR: u64 = 1 << 4;
/// `XCR0` bit 5: AVX-512 opmask registers (`k0..k7`).
pub const XCR0_OPMASK: u64 = 1 << 5;
/// `XCR0` bit 6: AVX-512 upper 256 bits of `ZMM0..15`.
pub const XCR0_ZMM_HI256: u64 = 1 << 6;
/// `XCR0` bit 7: AVX-512 `ZMM16..31`.
pub const XCR0_HI16_ZMM: u64 = 1 << 7;
/// `IA32_XSS` bit 8: Intel Processor Trace (supervisor-only).
pub const XSS_PT: u64 = 1 << 8;
/// `XCR0` bit 9: Protection Keys for Userspace (`PKRU`).
pub const XCR0_PKRU: u64 = 1 << 9;

/// Base `XCR0` mask for x87 + SSE.
pub const XCR0_SSE_MASK: u64 = XCR0_X87 | XCR0_SSE;
/// Minimum `XCR0` mask required for AVX / AVX2.
pub const XCR0_AVX_MASK: u64 = XCR0_SSE_MASK | XCR0_AVX;
/// Combined AVX-512 component bits (`k0..k7`, `ZMM0..15` high halves, `ZMM16..31`).
pub const XCR0_AVX512_COMPONENTS: u64 = XCR0_OPMASK | XCR0_ZMM_HI256 | XCR0_HI16_ZMM;
/// Minimum `XCR0` mask required for AVX-512F/DQ/BW/VL.
pub const XCR0_AVX512_MASK: u64 = XCR0_AVX_MASK | XCR0_AVX512_COMPONENTS;
/// Canonical AMD Zen 5 user-visible `XCR0` feature mask (AVX-512 + PKU).
pub const XCR0_ZEN5_USER_MASK: u64 = XCR0_AVX512_MASK | XCR0_PKRU;

/// Legacy 512-byte FXSAVE region at offset 0 of every XSAVE buffer.
pub const XSAVE_LEGACY_SIZE: usize = 512;
/// 64-byte XSAVE header immediately following the legacy region.
pub const XSAVE_HEADER_SIZE: usize = 64;
/// Byte offset of `XSTATE_BV` (`u64` little-endian) inside an XSAVE area.
pub const XSAVE_HEADER_OFFSET: usize = XSAVE_LEGACY_SIZE;
/// Total size of legacy FXSAVE area + XSAVE header before extended components.
pub const XSAVE_HEADER_END: usize = XSAVE_LEGACY_SIZE + XSAVE_HEADER_SIZE;
/// Required byte alignment for `XSAVE*`/`XRSTOR*` memory operands.
pub const XSAVE_ALIGNMENT: usize = 64;
/// Offset of `MXCSR` (`u32`) in the legacy region.
pub const XSAVE_MXCSR_OFFSET: usize = 24;
/// Offset of `MXCSR_MASK` (`u32`) in the legacy region.
pub const XSAVE_MXCSR_MASK_OFFSET: usize = 28;
/// Default architectural `MXCSR` value matching IEEE-754 masked exceptions.
pub const DEFAULT_MXCSR: u32 = 0x1F80;
/// Default architectural writable `MXCSR` bitmask when `MXCSR_MASK` reads as zero.
pub const DEFAULT_MXCSR_MASK: u32 = 0xFFFF;
/// `XCOMP_BV` bit 63 indicates a compacted `XSAVEC`/`XSAVES` buffer format.
pub const XCOMP_BV_COMPACTED_FLAG: u64 = 1u64 << 63;

/// Maximum inline XSAVE buffer capacity supported per task frame in Moss.
pub const MOSS_MAX_XSAVE_BYTES: usize = 3072;

/// Raw `CPUID.0x0D` subleaf 0 snapshot (user `XCR0` support and standard sizes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cpuid0dSubleaf0 {
    /// `EAX`: Lower 32 bits of hardware-supported `XCR0`.
    pub eax: u32,
    /// `EBX`: Standard XSAVE area size required for currently active `XCR0`.
    pub ebx: u32,
    /// `ECX`: Maximum standard XSAVE area size for all hardware-supported `XCR0` bits.
    pub ecx: u32,
    /// `EDX`: Upper 32 bits of hardware-supported `XCR0`.
    pub edx: u32,
}

impl Cpuid0dSubleaf0 {
    /// Returns the 64-bit hardware-supported `XCR0` bitmask (`(EDX << 32) | EAX`).
    #[inline]
    pub const fn supported_xcr0(self) -> u64 {
        ((self.edx as u64) << 32) | (self.eax as u64)
    }

    /// Returns the standard area size in bytes reported for active `XCR0` (`EBX`).
    #[inline]
    pub const fn current_standard_size(self) -> usize {
        self.ebx as usize
    }

    /// Returns the maximum standard area size in bytes reported for all `XCR0` bits (`ECX`).
    #[inline]
    pub const fn max_standard_size(self) -> usize {
        self.ecx as usize
    }
}

/// Raw `CPUID.0x0D` subleaf 1 snapshot (compacted `XSAVEC`/`XSAVES` & `IA32_XSS`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cpuid0dSubleaf1 {
    /// `EAX`: Instruction capability bits (`0=XSAVEOPT, 1=XSAVEC, 2=XGETBV_1, 3=XSAVES`).
    pub eax: u32,
    /// `EBX`: Compacted XSAVE area size required for `XCR0 | IA32_XSS`.
    pub ebx: u32,
    /// `ECX`: Lower 32 bits of hardware-supported `IA32_XSS`.
    pub ecx: u32,
    /// `EDX`: Upper 32 bits of hardware-supported `IA32_XSS`.
    pub edx: u32,
}

impl Cpuid0dSubleaf1 {
    /// `XSAVEOPT` supported (`EAX[0]`).
    #[inline]
    pub const fn has_xsaveopt(self) -> bool {
        (self.eax & (1 << 0)) != 0
    }

    /// `XSAVEC` (compacted save) supported (`EAX[1]`).
    #[inline]
    pub const fn has_xsavec(self) -> bool {
        (self.eax & (1 << 1)) != 0
    }

    /// `XGETBV` with `ECX=1` (`XINUSE` read) supported (`EAX[2]`).
    #[inline]
    pub const fn has_xgetbv_xinu(self) -> bool {
        (self.eax & (1 << 2)) != 0
    }

    /// `XSAVES`/`XRSTORS` supervisor state instructions supported (`EAX[3]`).
    #[inline]
    pub const fn has_xsaves(self) -> bool {
        (self.eax & (1 << 3)) != 0
    }

    /// Returns the 64-bit hardware-supported `IA32_XSS` supervisor mask (`(EDX << 32) | ECX`).
    #[inline]
    pub const fn supported_xss(self) -> u64 {
        ((self.edx as u64) << 32) | (self.ecx as u64)
    }

    /// Returns the compacted area size in bytes reported for active `XCR0 | IA32_XSS` (`EBX`).
    #[inline]
    pub const fn current_compacted_size(self) -> usize {
        self.ebx as usize
    }
}

/// Descriptor for an extended `XSAVE` state component (`index >= 2`) from `CPUID.0x0D.index`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XsaveComponentDesc {
    /// Component bit index (`2..=62`).
    pub index: u8,
    /// Component byte length (`CPUID.0x0D.n:EAX`).
    pub size: u32,
    /// Standard (uncompacted) offset from start of XSAVE area (`CPUID.0x0D.n:EBX`).
    pub standard_offset: u32,
    /// `true` if managed via `IA32_XSS` rather than `XCR0` (`CPUID.0x0D.n:ECX[0]`).
    pub supervisor: bool,
    /// `true` if compacted layout requires 64-byte alignment (`CPUID.0x0D.n:ECX[1]`).
    pub align_64: bool,
}

impl XsaveComponentDesc {
    /// Decodes a component descriptor from raw `CPUID.0x0D` subleaf `index` registers.
    #[inline]
    pub const fn from_cpuid(index: u8, eax: u32, ebx: u32, ecx: u32) -> Self {
        Self {
            index,
            size: eax,
            standard_offset: ebx,
            supervisor: (ecx & (1 << 0)) != 0,
            align_64: (ecx & (1 << 1)) != 0,
        }
    }
}

/// Canonical AMD Zen 5 `CPUID.0x0D` component geometry (`YMM`, `OPMASK`, `ZMM_Hi256`, `Hi16_ZMM`, `PKRU`).
pub const ZEN5_USER_COMPONENTS: [XsaveComponentDesc; 5] = [
    XsaveComponentDesc {
        index: 2,
        size: 256,
        standard_offset: 576,
        supervisor: false,
        align_64: false,
    },
    XsaveComponentDesc {
        index: 5,
        size: 64,
        standard_offset: 1088,
        supervisor: false,
        align_64: false,
    },
    XsaveComponentDesc {
        index: 6,
        size: 512,
        standard_offset: 1152,
        supervisor: false,
        align_64: true,
    },
    XsaveComponentDesc {
        index: 7,
        size: 1024,
        standard_offset: 1664,
        supervisor: false,
        align_64: true,
    },
    XsaveComponentDesc {
        index: 9,
        size: 8,
        standard_offset: 2688,
        supervisor: false,
        align_64: false,
    },
];

/// Errors returned when validating `XCR0` or `IA32_XSS` against architectural rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Xcr0ValidationError {
    /// Bit 0 (`XCR0_X87`) must be set in any non-empty `XCR0` mask.
    MissingX87Bit,
    /// Mask enables bits not advertised by hardware CPUID.
    UnsupportedHardwareBits,
    /// User `XCR0` attempts to set a supervisor-only `IA32_XSS` bit or vice versa.
    PrivilegePartitionConflict,
    /// `XCR0_AVX` requires `XCR0_X87 | XCR0_SSE`.
    AvxMissingSsePrerequisite,
    /// AVX-512 bits (`5..=7`) require all three bits together plus `XCR0_AVX_MASK`.
    IncompleteAvx512Hierarchy,
    /// MPX bits (`3..=4`) must either both be set or both be clear.
    IncompleteMpxHierarchy,
}

/// Validates a requested `XCR0` mask against hardware-supported `XCR0`/`IA32_XSS` bits and
/// Intel/AMD prerequisite rules so `XSETBV` cannot fault with `#GP`.
pub const fn validate_xcr0(
    requested: u64,
    hw_supported_xcr0: u64,
    hw_supported_xss: u64,
) -> Result<u64, Xcr0ValidationError> {
    if (requested & XCOMP_BV_COMPACTED_FLAG) != 0 {
        return Err(Xcr0ValidationError::UnsupportedHardwareBits);
    }
    if (requested & XCR0_X87) == 0 {
        return Err(Xcr0ValidationError::MissingX87Bit);
    }
    if (requested & hw_supported_xss) != 0 {
        return Err(Xcr0ValidationError::PrivilegePartitionConflict);
    }
    if (requested & !hw_supported_xcr0) != 0 {
        return Err(Xcr0ValidationError::UnsupportedHardwareBits);
    }
    if (requested & XCR0_AVX) != 0 && (requested & XCR0_SSE_MASK) != XCR0_SSE_MASK {
        return Err(Xcr0ValidationError::AvxMissingSsePrerequisite);
    }
    let avx512 = requested & XCR0_AVX512_COMPONENTS;
    if avx512 != 0 && (avx512 != XCR0_AVX512_COMPONENTS || (requested & XCR0_AVX) == 0) {
        return Err(Xcr0ValidationError::IncompleteAvx512Hierarchy);
    }
    let mpx = requested & (XCR0_BNDREGS | XCR0_BNDCSR);
    if mpx != 0 && mpx != (XCR0_BNDREGS | XCR0_BNDCSR) {
        return Err(Xcr0ValidationError::IncompleteMpxHierarchy);
    }
    Ok(requested)
}

/// Validates a requested `IA32_XSS` supervisor mask against hardware capabilities and user `XCR0`.
pub const fn validate_xss(
    requested_xss: u64,
    hw_supported_xss: u64,
    hw_supported_xcr0: u64,
) -> Result<u64, Xcr0ValidationError> {
    if (requested_xss & XCOMP_BV_COMPACTED_FLAG) != 0 {
        return Err(Xcr0ValidationError::UnsupportedHardwareBits);
    }
    if (requested_xss & hw_supported_xcr0) != 0 {
        return Err(Xcr0ValidationError::PrivilegePartitionConflict);
    }
    if (requested_xss & !hw_supported_xss) != 0 {
        return Err(Xcr0ValidationError::UnsupportedHardwareBits);
    }
    Ok(requested_xss)
}

/// Selects the strongest valid Zen 5 user `XCR0` mask supported by `hw_supported_xcr0` within
/// `hw_supported_xss` exclusivity.
pub const fn derive_zen5_xcr0(hw_supported_xcr0: u64, hw_supported_xss: u64) -> u64 {
    let candidates = hw_supported_xcr0 & !hw_supported_xss;
    let mut xcr0 = candidates & XCR0_SSE_MASK;
    if (xcr0 & XCR0_SSE_MASK) != XCR0_SSE_MASK {
        return 0;
    }
    if (candidates & XCR0_AVX_MASK) == XCR0_AVX_MASK {
        xcr0 |= XCR0_AVX;
        if (candidates & XCR0_AVX512_MASK) == XCR0_AVX512_MASK {
            xcr0 |= XCR0_AVX512_COMPONENTS;
        }
    }
    if (candidates & XCR0_PKRU) != 0 {
        xcr0 |= XCR0_PKRU;
    }
    xcr0
}

/// Errors returned while computing or validating XSAVE buffer sizes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XsaveLayoutError {
    /// Component descriptor is missing for a requested state bit.
    MissingComponent(u8),
    /// Component index `< 2` or `>= 63` cannot appear as an extended component.
    InvalidComponentIndex(u8),
    /// Standard component offset overlaps the 576-byte legacy/header prefix.
    OverlapsHeader(u8),
    /// Component attempts to mix user/supervisor privilege across `XCR0`/`IA32_XSS`.
    PrivilegeMismatch(u8),
    /// Byte offset calculation overflowed `usize`.
    ArithmeticOverflow,
    /// Computed XSAVE area exceeds the caller's maximum buffer capacity.
    ExceedsMaxBuffer {
        /// Bytes required by the selected state mask.
        required: usize,
        /// Caller capacity limit.
        limit: usize,
    },
}

#[inline]
const fn align_up_64_checked(value: usize) -> Option<usize> {
    match value.checked_add(XSAVE_ALIGNMENT - 1) {
        Some(v) => Some(v & !(XSAVE_ALIGNMENT - 1)),
        None => None,
    }
}

/// Computes the exact standard (uncompacted `XSAVE`/`XSAVEOPT`) area size for `active_xcr0`
/// from component descriptors, enforcing header non-overlap and `max_buffer_bytes`.
pub fn calc_standard_area_size(
    active_xcr0: u64,
    components: &[XsaveComponentDesc],
    max_buffer_bytes: usize,
) -> Result<usize, XsaveLayoutError> {
    if (active_xcr0 & XCOMP_BV_COMPACTED_FLAG) != 0 {
        return Err(XsaveLayoutError::InvalidComponentIndex(63));
    }
    let mut required = XSAVE_HEADER_END;
    if required > max_buffer_bytes {
        return Err(XsaveLayoutError::ExceedsMaxBuffer {
            required,
            limit: max_buffer_bytes,
        });
    }

    let max_bit = 63u8.min((64 - (active_xcr0 & !XCR0_SSE_MASK).leading_zeros()) as u8);
    let mut bit = 2u8;
    while bit < max_bit {
        let mask = 1u64 << bit;
        if (active_xcr0 & mask) != 0 {
            let desc = components
                .iter()
                .find(|c| c.index == bit && !c.supervisor)
                .ok_or(XsaveLayoutError::MissingComponent(bit))?;
            let off = desc.standard_offset as usize;
            let sz = desc.size as usize;
            if sz > 0 && off < XSAVE_HEADER_END {
                return Err(XsaveLayoutError::OverlapsHeader(bit));
            }
            let end = off
                .checked_add(sz)
                .ok_or(XsaveLayoutError::ArithmeticOverflow)?;
            if end > required {
                required = end;
            }
        }
        bit += 1;
    }

    if required > max_buffer_bytes {
        return Err(XsaveLayoutError::ExceedsMaxBuffer {
            required,
            limit: max_buffer_bytes,
        });
    }
    Ok(required)
}

/// Computes the exact compacted (`XSAVEC`/`XSAVES`) buffer size in bytes for `requested_mask`
/// given `active_xcr0` and `active_xss`, checking alignment, overflow, and `max_buffer_bytes`.
pub fn calc_compacted_area_size(
    requested_mask: u64,
    active_xcr0: u64,
    active_xss: u64,
    components: &[XsaveComponentDesc],
    max_buffer_bytes: usize,
) -> Result<usize, XsaveLayoutError> {
    if (requested_mask & XCOMP_BV_COMPACTED_FLAG) != 0 {
        return Err(XsaveLayoutError::InvalidComponentIndex(63));
    }
    let allowed = active_xcr0 | active_xss;
    if (requested_mask & !allowed) != 0 {
        // Identify the first disallowed component index deterministically.
        let disallowed = requested_mask & !allowed;
        let idx = disallowed.trailing_zeros() as u8;
        if !(2..63).contains(&idx) {
            return Err(XsaveLayoutError::InvalidComponentIndex(idx));
        }
        return Err(XsaveLayoutError::MissingComponent(idx));
    }

    let mut cursor = XSAVE_HEADER_END;
    if cursor > max_buffer_bytes {
        return Err(XsaveLayoutError::ExceedsMaxBuffer {
            required: cursor,
            limit: max_buffer_bytes,
        });
    }

    let max_bit = 63u8.min((64 - (requested_mask & !XCR0_SSE_MASK).leading_zeros()) as u8);
    let mut bit = 2u8;
    while bit < max_bit {
        let mask = 1u64 << bit;
        if (requested_mask & mask) != 0 {
            let is_supervisor = (active_xss & mask) != 0;
            let desc = components
                .iter()
                .find(|c| c.index == bit)
                .ok_or(XsaveLayoutError::MissingComponent(bit))?;
            if desc.supervisor != is_supervisor {
                return Err(XsaveLayoutError::PrivilegeMismatch(bit));
            }
            if desc.align_64 {
                cursor = align_up_64_checked(cursor).ok_or(XsaveLayoutError::ArithmeticOverflow)?;
            }
            cursor = cursor
                .checked_add(desc.size as usize)
                .ok_or(XsaveLayoutError::ArithmeticOverflow)?;
        }
        bit += 1;
    }

    if cursor > max_buffer_bytes {
        return Err(XsaveLayoutError::ExceedsMaxBuffer {
            required: cursor,
            limit: max_buffer_bytes,
        });
    }
    Ok(cursor)
}

/// Sanitizes a `MXCSR` value loaded from untrusted frame memory against `mxcsr_mask` so `#GP`
/// cannot occur on `LDMXCSR`/`XRSTOR`.
#[inline]
pub const fn sanitize_mxcsr(raw_mxcsr: u32, mxcsr_mask: u32) -> u32 {
    let eff = if mxcsr_mask == 0 {
        DEFAULT_MXCSR_MASK
    } else {
        mxcsr_mask
    };
    raw_mxcsr & eff
}

/// Sanitizes an untrusted user `XSTATE_BV` (`sigcontext` / `PR_MOSS_SET_FAULT_POLICY`) bitmask
/// against `active_xcr0`, stripping reserved, hardware-unsupported, and supervisor `XSS` bits.
#[inline]
pub const fn sanitize_user_xstate_bv(raw_xstate_bv: u64, active_xcr0: u64) -> u64 {
    raw_xstate_bv & active_xcr0 & !XCOMP_BV_COMPACTED_FLAG
}

/// Decoded header values returned after validating/sanitizing an in-memory XSAVE frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SanitizedXsaveHeader {
    /// Sanitized `XSTATE_BV` bitmask (`header[0..8]`).
    pub xstate_bv: u64,
    /// Validated/sanitized `XCOMP_BV` bitmask (`header[8..16]`).
    pub xcomp_bv: u64,
    /// `true` if `XCOMP_BV[63]` indicates compacted format.
    pub compacted: bool,
    /// Sanitized `MXCSR` value (`legacy[24..28]`).
    pub mxcsr: u32,
}

/// Errors returned when validating an untrusted XSAVE restore frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XsaveRestoreError {
    /// Buffer shorter than the 576-byte legacy + XSAVE header minimum.
    BufferTooSmall,
    /// Frame uses compacted `XCOMP_BV[63]` when compacted restore is disabled.
    CompactedFormatDisallowed,
    /// Reserved bytes `header[16..64]` or unsupported `XCOMP_BV` bits are non-zero.
    NonZeroReservedHeaderBytes,
    /// Untrusted `XSTATE_BV` sets bits outside `XCOMP_BV` in compacted format or outside allowed mask.
    InvalidStateMask,
    /// `MXCSR` contains reserved bits outside `mxcsr_mask`.
    InvalidMxcsrBits,
}

/// Validates and optionally sanitizes an in-memory `XSAVE`/`sigcontext` buffer prior to
/// `XRSTOR`/`XRSTORS`.
///
/// When `sanitize` is `true`, untrusted `XSTATE_BV` is masked to `active_xcr0` (stripping
/// reserved/supervisor bits), `XCOMP_BV` (if non-compacted) and reserved bytes `header[16..64]`
/// are zeroed, and `MXCSR` is masked to `mxcsr_mask`. When `sanitize` is `false`, any invalid
/// bit fails closed with [`XsaveRestoreError`].
pub fn prepare_user_restore_frame(
    frame: &mut [u8],
    active_xcr0: u64,
    active_xss: u64,
    mxcsr_mask: u32,
    compacted_allowed: bool,
    sanitize: bool,
) -> Result<SanitizedXsaveHeader, XsaveRestoreError> {
    if frame.len() < XSAVE_HEADER_END {
        return Err(XsaveRestoreError::BufferTooSmall);
    }

    let raw_mxcsr = u32::from_le_bytes([
        frame[XSAVE_MXCSR_OFFSET],
        frame[XSAVE_MXCSR_OFFSET + 1],
        frame[XSAVE_MXCSR_OFFSET + 2],
        frame[XSAVE_MXCSR_OFFSET + 3],
    ]);
    let clean_mxcsr = sanitize_mxcsr(raw_mxcsr, mxcsr_mask);
    if !sanitize && clean_mxcsr != raw_mxcsr {
        return Err(XsaveRestoreError::InvalidMxcsrBits);
    }

    let header = &mut frame[XSAVE_HEADER_OFFSET..XSAVE_HEADER_END];
    let raw_xstate_bv = u64::from_le_bytes([
        header[0], header[1], header[2], header[3], header[4], header[5], header[6], header[7],
    ]);
    let raw_xcomp_bv = u64::from_le_bytes([
        header[8], header[9], header[10], header[11], header[12], header[13], header[14],
        header[15],
    ]);
    let compacted = (raw_xcomp_bv & XCOMP_BV_COMPACTED_FLAG) != 0;

    if compacted && !compacted_allowed {
        return Err(XsaveRestoreError::CompactedFormatDisallowed);
    }

    let reserved_nonzero = header[16..64].iter().any(|&b| b != 0);
    if !sanitize && reserved_nonzero {
        return Err(XsaveRestoreError::NonZeroReservedHeaderBytes);
    }

    let mut clean_xstate_bv = sanitize_user_xstate_bv(raw_xstate_bv, active_xcr0 & !active_xss);
    if !sanitize && clean_xstate_bv != raw_xstate_bv {
        return Err(XsaveRestoreError::InvalidStateMask);
    }

    let clean_xcomp_bv = if compacted {
        // In compacted format, `XCOMP_BV[62:0]` defines the saved component slot offsets in
        // `frame`. Mutating it would either shift offsets or advertise unsaved OOB slots to
        // `XRSTOR`/`XRSTORS`. Supervisor `IA32_XSS` bits are also forbidden in user frames.
        let allowed_comp = XCOMP_BV_COMPACTED_FLAG | (active_xcr0 & !active_xss);
        if (raw_xcomp_bv & !allowed_comp) != 0 || (raw_xcomp_bv & active_xss) != 0 {
            return Err(XsaveRestoreError::NonZeroReservedHeaderBytes);
        }
        let comp_slots = raw_xcomp_bv & !XCOMP_BV_COMPACTED_FLAG;
        if (clean_xstate_bv & !comp_slots) != 0 {
            if !sanitize {
                return Err(XsaveRestoreError::InvalidStateMask);
            }
            // Safely mask XSTATE_BV down to components actually present in XCOMP_BV.
            clean_xstate_bv &= comp_slots;
        }
        raw_xcomp_bv
    } else {
        if !sanitize && raw_xcomp_bv != 0 {
            return Err(XsaveRestoreError::NonZeroReservedHeaderBytes);
        }
        0
    };

    if sanitize {
        frame[XSAVE_MXCSR_OFFSET..XSAVE_MXCSR_OFFSET + 4]
            .copy_from_slice(&clean_mxcsr.to_le_bytes());
        let h = &mut frame[XSAVE_HEADER_OFFSET..XSAVE_HEADER_END];
        h[0..8].copy_from_slice(&clean_xstate_bv.to_le_bytes());
        h[8..16].copy_from_slice(&clean_xcomp_bv.to_le_bytes());
        h[16..64].fill(0);
    }

    Ok(SanitizedXsaveHeader {
        xstate_bv: clean_xstate_bv,
        xcomp_bv: clean_xcomp_bv,
        compacted,
        mxcsr: clean_mxcsr,
    })
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_validate_xcr0_enforces_full_hierarchy() {
        let req: u64 = kani::any();
        let hw_xcr0: u64 = kani::any();
        let hw_xss: u64 = kani::any();
        kani::assume((hw_xcr0 & hw_xss) == 0);

        if let Ok(validated) = validate_xcr0(req, hw_xcr0, hw_xss) {
            assert_eq!(validated, req);
            assert!((validated & XCR0_X87) != 0);
            assert!((validated & hw_xss) == 0);
            assert!((validated & !hw_xcr0) == 0);
            if (validated & XCR0_AVX) != 0 {
                assert_eq!(validated & XCR0_AVX_MASK, XCR0_AVX_MASK);
            }
            if (validated & XCR0_AVX512_COMPONENTS) != 0 {
                assert_eq!(validated & XCR0_AVX512_MASK, XCR0_AVX512_MASK);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(12)]
    fn kani_compacted_area_size_fits_zen5_within_moss_cap() {
        let req: u64 = kani::any();
        let active_xcr0 = XCR0_ZEN5_USER_MASK;
        let result = calc_compacted_area_size(
            req,
            active_xcr0,
            0,
            &ZEN5_USER_COMPONENTS,
            MOSS_MAX_XSAVE_BYTES,
        );
        if (req & !active_xcr0) == 0 {
            let size = result.expect("valid Zen 5 subset must fit in MOSS_MAX_XSAVE_BYTES");
            assert!(size >= XSAVE_HEADER_END);
            assert!(size <= MOSS_MAX_XSAVE_BYTES);
        } else {
            assert!(result.is_err());
        }
    }

    #[kani::proof]
    #[kani::unwind(52)]
    fn kani_prepare_user_restore_frame_strips_illegal_bits() {
        let raw_bv: u64 = kani::any();
        let raw_comp: u64 = kani::any();
        let raw_mxcsr: u32 = kani::any();
        let mut frame = [0xAAu8; XSAVE_HEADER_END];
        frame[XSAVE_MXCSR_OFFSET..XSAVE_MXCSR_OFFSET + 4].copy_from_slice(&raw_mxcsr.to_le_bytes());
        frame[XSAVE_HEADER_OFFSET..XSAVE_HEADER_OFFSET + 8].copy_from_slice(&raw_bv.to_le_bytes());
        frame[XSAVE_HEADER_OFFSET + 8..XSAVE_HEADER_OFFSET + 16]
            .copy_from_slice(&raw_comp.to_le_bytes());

        if let Ok(info) = prepare_user_restore_frame(
            &mut frame,
            XCR0_ZEN5_USER_MASK,
            XSS_PT,
            DEFAULT_MXCSR_MASK,
            true,
            true,
        ) {
            assert!((info.xstate_bv & !XCR0_ZEN5_USER_MASK) == 0);
            assert!((info.xstate_bv & XSS_PT) == 0);
            assert!((info.xcomp_bv & XSS_PT) == 0);
            if info.compacted {
                let comp_slots = info.xcomp_bv & !XCOMP_BV_COMPACTED_FLAG;
                assert!((comp_slots & !XCR0_ZEN5_USER_MASK) == 0);
                assert!((info.xstate_bv & !comp_slots) == 0);
                assert_eq!(info.xcomp_bv, raw_comp);
            } else {
                assert_eq!(info.xcomp_bv, 0);
            }
            assert!((info.mxcsr & !DEFAULT_MXCSR_MASK) == 0);
            assert!(
                frame[XSAVE_HEADER_OFFSET + 16..XSAVE_HEADER_END]
                    .iter()
                    .all(|&b| b == 0)
            );
        } else {
            // Compacted frames reject corrupted or supervisor XCOMP_BV bits fail-closed.
            let compacted = (raw_comp & XCOMP_BV_COMPACTED_FLAG) != 0;
            let allowed_comp = XCOMP_BV_COMPACTED_FLAG | (XCR0_ZEN5_USER_MASK & !XSS_PT);
            assert!(compacted && ((raw_comp & !allowed_comp) != 0 || (raw_comp & XSS_PT) != 0));
        }
    }
}

#[cfg(all(test, not(target_os = "none"), not(miri), not(loom)))]
mod proptest_tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn proptest_validate_xcr0_matches_hierarchy_and_hw_mask(
            req in any::<u64>(),
            hw_xcr0 in any::<u64>(),
            hw_xss in any::<u64>(),
        ) {
            let hw_xss_disjoint = hw_xss & !hw_xcr0;
            match validate_xcr0(req, hw_xcr0, hw_xss_disjoint) {
                Ok(v) => {
                    prop_assert_eq!(v, req);
                    prop_assert_ne!(v & XCR0_X87, 0);
                    prop_assert_eq!(v & !hw_xcr0, 0);
                    prop_assert_eq!(v & hw_xss_disjoint, 0);
                    if (v & XCR0_AVX) != 0 {
                        prop_assert_eq!(v & XCR0_AVX_MASK, XCR0_AVX_MASK);
                    }
                    if (v & XCR0_AVX512_COMPONENTS) != 0 {
                        prop_assert_eq!(v & XCR0_AVX512_MASK, XCR0_AVX512_MASK);
                    }
                }
                Err(_) => {
                    // Rejections must correspond to at least one violated invariant.
                    let all_ok = (req & XCOMP_BV_COMPACTED_FLAG) == 0
                        && (req & XCR0_X87) != 0
                        && (req & hw_xss_disjoint) == 0
                        && (req & !hw_xcr0) == 0
                        && ((req & XCR0_AVX) == 0 || (req & XCR0_SSE_MASK) == XCR0_SSE_MASK)
                        && ((req & XCR0_AVX512_COMPONENTS) == 0
                            || ((req & XCR0_AVX512_COMPONENTS) == XCR0_AVX512_COMPONENTS
                                && (req & XCR0_AVX) != 0))
                        && ((req & (XCR0_BNDREGS | XCR0_BNDCSR)) == 0
                            || (req & (XCR0_BNDREGS | XCR0_BNDCSR)) == (XCR0_BNDREGS | XCR0_BNDCSR));
                    prop_assert!(!all_ok);
                }
            }
        }

        #[test]
        fn proptest_sanitize_restore_frame_never_panics_and_clears_reserved(
            mut bytes in proptest::collection::vec(any::<u8>(), XSAVE_HEADER_END..=MOSS_MAX_XSAVE_BYTES),
            mxcsr_mask in any::<u32>(),
            compacted_allowed in any::<bool>(),
        ) {
            let info = prepare_user_restore_frame(
                &mut bytes,
                XCR0_ZEN5_USER_MASK,
                XSS_PT,
                mxcsr_mask,
                compacted_allowed,
                true,
            );
            if let Ok(hdr) = info {
                prop_assert_eq!(hdr.xstate_bv & !XCR0_ZEN5_USER_MASK, 0);
                prop_assert_eq!(hdr.xstate_bv & XSS_PT, 0);
                prop_assert_eq!(hdr.xcomp_bv & XSS_PT, 0);
                if hdr.compacted {
                    let comp_slots = hdr.xcomp_bv & !XCOMP_BV_COMPACTED_FLAG;
                    prop_assert_eq!(comp_slots & !XCR0_ZEN5_USER_MASK, 0);
                    prop_assert_eq!(hdr.xstate_bv & !comp_slots, 0);
                } else {
                    prop_assert_eq!(hdr.xcomp_bv, 0);
                }
                prop_assert!(
                    bytes[XSAVE_HEADER_OFFSET + 16..XSAVE_HEADER_END]
                        .iter()
                        .all(|&b| b == 0)
                );
                let eff_mask = if mxcsr_mask == 0 { DEFAULT_MXCSR_MASK } else { mxcsr_mask };
                prop_assert_eq!(hdr.mxcsr & !eff_mask, 0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zen5_avx512_and_pku_layout_sizes_exact() {
        assert_eq!(
            validate_xcr0(XCR0_ZEN5_USER_MASK, XCR0_ZEN5_USER_MASK, XSS_PT),
            Ok(XCR0_ZEN5_USER_MASK)
        );
        let std_sz = calc_standard_area_size(
            XCR0_ZEN5_USER_MASK,
            &ZEN5_USER_COMPONENTS,
            MOSS_MAX_XSAVE_BYTES,
        )
        .unwrap();
        // Hi16_ZMM ends at 1664 + 1024 = 2688; PKRU (+8) = 2696.
        assert_eq!(std_sz, 2696);

        let comp_sz = calc_compacted_area_size(
            XCR0_ZEN5_USER_MASK,
            XCR0_ZEN5_USER_MASK,
            0,
            &ZEN5_USER_COMPONENTS,
            MOSS_MAX_XSAVE_BYTES,
        )
        .unwrap();
        // 576 + 256 (YMM) + 64 (OPMASK) = 896 (64B aligned) + 512 + 1024 + 8 = 2440.
        assert_eq!(comp_sz, 2440);
    }

    #[test]
    fn xcr0_rejects_partial_avx512_xss_and_bit63() {
        assert_eq!(
            validate_xcr0(XCR0_AVX_MASK | XCR0_OPMASK, XCR0_ZEN5_USER_MASK, XSS_PT),
            Err(Xcr0ValidationError::IncompleteAvx512Hierarchy)
        );
        assert_eq!(
            validate_xcr0(XCR0_SSE_MASK | XSS_PT, XCR0_ZEN5_USER_MASK | XSS_PT, XSS_PT),
            Err(Xcr0ValidationError::PrivilegePartitionConflict)
        );
        assert_eq!(
            validate_xcr0(XCR0_SSE, XCR0_ZEN5_USER_MASK, XSS_PT),
            Err(Xcr0ValidationError::MissingX87Bit)
        );
        assert_eq!(
            validate_xcr0(XCR0_SSE_MASK | XCOMP_BV_COMPACTED_FLAG, u64::MAX, 0),
            Err(Xcr0ValidationError::UnsupportedHardwareBits)
        );
        assert_eq!(
            calc_standard_area_size(
                XCOMP_BV_COMPACTED_FLAG,
                &ZEN5_USER_COMPONENTS,
                MOSS_MAX_XSAVE_BYTES
            ),
            Err(XsaveLayoutError::InvalidComponentIndex(63))
        );
        assert_eq!(
            calc_compacted_area_size(
                XCOMP_BV_COMPACTED_FLAG,
                u64::MAX,
                0,
                &ZEN5_USER_COMPONENTS,
                MOSS_MAX_XSAVE_BYTES
            ),
            Err(XsaveLayoutError::InvalidComponentIndex(63))
        );
    }

    #[test]
    fn strict_restore_rejects_reserved_and_compacted_never_mutates_xcomp_bv() {
        let mut frame = [0xFFu8; 640];
        let err = prepare_user_restore_frame(
            &mut frame,
            XCR0_ZEN5_USER_MASK,
            XSS_PT,
            DEFAULT_MXCSR_MASK,
            false,
            false,
        )
        .unwrap_err();
        assert_eq!(err, XsaveRestoreError::InvalidMxcsrBits);

        // Corrupted compacted XCOMP_BV (reserved + XSS_PT bits) must fail closed even on sanitize.
        let corrupt_comp_err = prepare_user_restore_frame(
            &mut frame,
            XCR0_ZEN5_USER_MASK,
            XSS_PT,
            DEFAULT_MXCSR_MASK,
            true,
            true,
        )
        .unwrap_err();
        assert_eq!(
            corrupt_comp_err,
            XsaveRestoreError::NonZeroReservedHeaderBytes
        );

        // Compacted frame retaining XSS_PT in XCOMP_BV must be rejected even if active_xcr0 set it.
        let mut xss_comp = [0u8; 640];
        let xcomp_with_xss = XCOMP_BV_COMPACTED_FLAG | XCR0_SSE_MASK | XSS_PT;
        xss_comp[XSAVE_HEADER_OFFSET + 8..XSAVE_HEADER_OFFSET + 16]
            .copy_from_slice(&xcomp_with_xss.to_le_bytes());
        assert_eq!(
            prepare_user_restore_frame(
                &mut xss_comp,
                XCR0_ZEN5_USER_MASK | XSS_PT,
                XSS_PT,
                DEFAULT_MXCSR_MASK,
                true,
                true,
            )
            .unwrap_err(),
            XsaveRestoreError::NonZeroReservedHeaderBytes
        );

        // Valid compacted XCOMP_BV preserves exact slot layout while masking XSTATE_BV down.
        let valid_comp_xcomp = XCOMP_BV_COMPACTED_FLAG | XCR0_AVX_MASK;
        let mut valid_comp = [0u8; 832];
        valid_comp[XSAVE_MXCSR_OFFSET..XSAVE_MXCSR_OFFSET + 4]
            .copy_from_slice(&u32::MAX.to_le_bytes());
        valid_comp[XSAVE_HEADER_OFFSET..XSAVE_HEADER_OFFSET + 8]
            .copy_from_slice(&u64::MAX.to_le_bytes());
        valid_comp[XSAVE_HEADER_OFFSET + 8..XSAVE_HEADER_OFFSET + 16]
            .copy_from_slice(&valid_comp_xcomp.to_le_bytes());
        valid_comp[XSAVE_HEADER_OFFSET + 16..XSAVE_HEADER_END].fill(0xAA);
        let info = prepare_user_restore_frame(
            &mut valid_comp,
            XCR0_ZEN5_USER_MASK,
            XSS_PT,
            0x0000_FFBF,
            true,
            true,
        )
        .unwrap();
        assert_eq!(info.xcomp_bv, valid_comp_xcomp);
        assert_eq!(info.xstate_bv, XCR0_AVX_MASK);
        assert_eq!(info.mxcsr, 0x0000_FFBF);
        assert!(
            valid_comp[XSAVE_HEADER_OFFSET + 16..XSAVE_HEADER_END]
                .iter()
                .all(|&b| b == 0)
        );
    }
}
