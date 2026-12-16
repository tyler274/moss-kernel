//! Pure `#![no_std]` x86_64 CPUID / XCR0 feature lattice and hardware policy
//! selection (`M6.5a` / `RT-M1`).
//!
//! All feature decoding, `XCR0` masking, `XSAVE` mode selection, and one-shot
//! timer mode selection are pure `const fn` / value transforms over raw CPUID
//! register snapshots so they can be exhaustively verified with Kani and unit
//! tests on any host.

use core::ops::{BitAnd, BitOr, BitOrAssign};

/// `XCR0` bit 0: x87 FPU state.
pub const XCR0_X87: u64 = 1 << 0;
/// `XCR0` bit 1: SSE (`XMM0..15` + `MXCSR`).
pub const XCR0_SSE: u64 = 1 << 1;
/// `XCR0` bit 2: AVX (`YMM_Hi128`).
pub const XCR0_AVX: u64 = 1 << 2;
/// `XCR0` bit 5: AVX-512 opmask registers (`k0..k7`).
pub const XCR0_OPMASK: u64 = 1 << 5;
/// `XCR0` bit 6: AVX-512 upper 256 bits of `ZMM0..15`.
pub const XCR0_ZMM_HI256: u64 = 1 << 6;
/// `XCR0` bit 7: AVX-512 `ZMM16..31`.
pub const XCR0_HI16_ZMM: u64 = 1 << 7;

/// Minimum `XCR0` mask required for AVX / AVX2 instructions.
pub const XCR0_AVX_MASK: u64 = XCR0_X87 | XCR0_SSE | XCR0_AVX;

/// Minimum `XCR0` mask required for AVX-512F/DQ/BW/VL instructions.
pub const XCR0_AVX512_MASK: u64 = XCR0_AVX_MASK | XCR0_OPMASK | XCR0_ZMM_HI256 | XCR0_HI16_ZMM;

/// Maximum `XSAVE` / compacted `XSAVES` state buffer size supported inline in
/// per-task context frames (64-byte aligned; Zen 5 AVX-512 is 2440B compacted /
/// 2696B standard).
pub const MAX_XSAVE_SIZE: usize = 3072;

/// Legacy 512-byte `FXSAVE64` area size.
pub const FXSAVE_SIZE: usize = 512;

/// Decoded x86_64 ISA & hardware capability flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuFeatureFlags(u64);

#[allow(missing_docs)]
impl CpuFeatureFlags {
    pub const SSE2: Self = Self(1 << 0);
    pub const XSAVE: Self = Self(1 << 1);
    pub const OSXSAVE: Self = Self(1 << 2);
    pub const XSAVEOPT: Self = Self(1 << 3);
    pub const XSAVEC: Self = Self(1 << 4);
    pub const XSAVES: Self = Self(1 << 5);
    pub const AVX: Self = Self(1 << 6);
    pub const AVX2: Self = Self(1 << 7);
    pub const AVX512F: Self = Self(1 << 8);
    pub const AVX512DQ: Self = Self(1 << 9);
    pub const AVX512BW: Self = Self(1 << 10);
    pub const AVX512VL: Self = Self(1 << 11);
    pub const VAES: Self = Self(1 << 12);
    pub const VPCLMULQDQ: Self = Self(1 << 13);
    pub const SHA_NI: Self = Self(1 << 14);
    pub const ARAT: Self = Self(1 << 15);
    pub const TSC_DEADLINE: Self = Self(1 << 16);
    pub const INVARIANT_TSC: Self = Self(1 << 17);
    pub const RDTSCP: Self = Self(1 << 18);
    pub const RDPID: Self = Self(1 << 19);
    pub const CLZERO: Self = Self(1 << 20);
    pub const ERMS: Self = Self(1 << 21);
    pub const FSRM: Self = Self(1 << 22);
    pub const FSGSBASE: Self = Self(1 << 23);
    pub const INVPCID: Self = Self(1 << 24);
    pub const PKU: Self = Self(1 << 25);
    pub const OSPKE: Self = Self(1 << 26);
    pub const RDRAND: Self = Self(1 << 27);
    pub const RDSEED: Self = Self(1 << 28);
    pub const MOVDIRI: Self = Self(1 << 29);
    pub const MOVDIR64B: Self = Self(1 << 30);
    pub const SMEP: Self = Self(1 << 31);
    pub const SMAP: Self = Self(1 << 32);
    pub const UMIP: Self = Self(1 << 33);
    pub const PDPE1GB: Self = Self(1 << 34);

    const ALL_BITS: u64 = (1u64 << 35) - 1;

    /// Returns the raw bitmask.
    #[inline]
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Constructs flags from raw bits, masking off unknown bits.
    #[inline]
    pub const fn from_bits_truncate(bits: u64) -> Self {
        Self(bits & Self::ALL_BITS)
    }

    /// Returns `true` if all bits in `other` are present in `self`.
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

impl BitOr for CpuFeatureFlags {
    type Output = Self;
    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for CpuFeatureFlags {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for CpuFeatureFlags {
    type Output = Self;
    #[inline]
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

/// Raw CPUID register snapshot consumed by [`CpuFeatures::from_cpuid_raw`].
#[allow(missing_docs)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuidRaw {
    pub max_leaf: u32,
    pub max_ext_leaf: u32,
    pub leaf1_ebx: u32,
    pub leaf1_ecx: u32,
    pub leaf1_edx: u32,
    pub leaf6_eax: u32,
    pub leaf7_0_ebx: u32,
    pub leaf7_0_ecx: u32,
    pub leaf7_0_edx: u32,
    pub leaf0d_0_eax: u32,
    pub leaf0d_0_ebx: u32,
    pub leaf0d_0_ecx: u32,
    pub leaf0d_0_edx: u32,
    pub leaf0d_1_eax: u32,
    pub leaf0d_1_ebx: u32,
    pub ext8000_0001_edx: u32,
    pub ext8000_0007_edx: u32,
    pub ext8000_0008_ebx: u32,
}

/// Selected FPU/SIMD save/restore mechanism for context switches and signals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XsaveMode {
    /// Legacy 512-byte `FXSAVE64` / `FXRSTOR64`.
    FxSave,
    /// Standard `XSAVE64` / `XRSTOR64` with `size` bytes.
    XSave {
        /// Active save-area size in bytes.
        size: usize,
    },
    /// Optimized `XSAVEOPT64` / `XRSTOR64` with `size` bytes.
    XSaveOpt {
        /// Active save-area size in bytes.
        size: usize,
    },
    /// Compacted supervisor/user `XSAVES64` / `XRSTORS64` with `size` bytes.
    XSaveS {
        /// Active compacted save-area size in bytes.
        size: usize,
    },
}

impl XsaveMode {
    /// Returns the save-area size in bytes.
    #[inline]
    pub const fn area_size(self) -> usize {
        match self {
            Self::FxSave => FXSAVE_SIZE,
            Self::XSave { size } | Self::XSaveOpt { size } | Self::XSaveS { size } => size,
        }
    }

    /// Returns `true` if compacted `XSAVES` / `XRSTORS` format is active.
    #[inline]
    pub const fn is_compacted(self) -> bool {
        matches!(self, Self::XSaveS { .. })
    }
}

/// One-shot hardware timer mode selected from CPUID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OneShotTimerMode {
    /// Intel/KVM `IA32_TSC_DEADLINE` MSR (`CPUID.01H:ECX[24]`).
    TscDeadline,
    /// AMD Zen 5 Always-Running APIC Timer (`CPUID.06H:EAX[2]`) calibrated
    /// against Invariant TSC.
    AratApicOneShot,
    /// Legacy Local APIC one-shot timer (no ARAT / no TSC-Deadline).
    LegacyApicOneShot,
}

/// Decoded x86_64 CPU feature set and XSAVE geometry.
#[allow(missing_docs)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuFeatures {
    pub flags: CpuFeatureFlags,
    pub clflush_size: u16,
    pub hw_xcr0_mask: u64,
    pub xsave_max_size: usize,
    pub xsaves_compacted_size: usize,
}

impl CpuFeatures {
    /// Decodes a [`CpuidRaw`] snapshot into a validated [`CpuFeatures`] record.
    pub const fn from_cpuid_raw(raw: CpuidRaw) -> Self {
        let mut bits: u64 = 0;

        let clflush_size = if raw.max_leaf >= 1 {
            (((raw.leaf1_ebx >> 8) & 0xFF) as u16) * 8
        } else {
            0
        };

        if raw.max_leaf >= 1 {
            if (raw.leaf1_edx & (1 << 26)) != 0 {
                bits |= CpuFeatureFlags::SSE2.bits();
            }
            if (raw.leaf1_ecx & (1 << 24)) != 0 {
                bits |= CpuFeatureFlags::TSC_DEADLINE.bits();
            }
            if (raw.leaf1_ecx & (1 << 26)) != 0 {
                bits |= CpuFeatureFlags::XSAVE.bits();
            }
            if (raw.leaf1_ecx & (1 << 27)) != 0 {
                bits |= CpuFeatureFlags::OSXSAVE.bits();
            }
            if (raw.leaf1_ecx & (1 << 28)) != 0 {
                bits |= CpuFeatureFlags::AVX.bits();
            }
            if (raw.leaf1_ecx & (1 << 30)) != 0 {
                bits |= CpuFeatureFlags::RDRAND.bits();
            }
        }

        if raw.max_leaf >= 6 && (raw.leaf6_eax & (1 << 2)) != 0 {
            bits |= CpuFeatureFlags::ARAT.bits();
        }

        if raw.max_leaf >= 7 {
            let ebx = raw.leaf7_0_ebx;
            let ecx = raw.leaf7_0_ecx;
            let edx = raw.leaf7_0_edx;

            if (ebx & (1 << 0)) != 0 {
                bits |= CpuFeatureFlags::FSGSBASE.bits();
            }
            if (ebx & (1 << 5)) != 0 {
                bits |= CpuFeatureFlags::AVX2.bits();
            }
            if (ebx & (1 << 7)) != 0 {
                bits |= CpuFeatureFlags::SMEP.bits();
            }
            if (ebx & (1 << 9)) != 0 {
                bits |= CpuFeatureFlags::ERMS.bits();
            }
            if (ebx & (1 << 10)) != 0 {
                bits |= CpuFeatureFlags::INVPCID.bits();
            }
            if (ebx & (1 << 16)) != 0 {
                bits |= CpuFeatureFlags::AVX512F.bits();
            }
            if (ebx & (1 << 17)) != 0 {
                bits |= CpuFeatureFlags::AVX512DQ.bits();
            }
            if (ebx & (1 << 18)) != 0 {
                bits |= CpuFeatureFlags::RDSEED.bits();
            }
            if (ebx & (1 << 20)) != 0 {
                bits |= CpuFeatureFlags::SMAP.bits();
            }
            if (ebx & (1 << 29)) != 0 {
                bits |= CpuFeatureFlags::SHA_NI.bits();
            }
            if (ebx & (1 << 30)) != 0 {
                bits |= CpuFeatureFlags::AVX512BW.bits();
            }
            if (ebx & (1 << 31)) != 0 {
                bits |= CpuFeatureFlags::AVX512VL.bits();
            }

            if (ecx & (1 << 2)) != 0 {
                bits |= CpuFeatureFlags::UMIP.bits();
            }
            if (ecx & (1 << 3)) != 0 {
                bits |= CpuFeatureFlags::PKU.bits();
            }
            if (ecx & (1 << 4)) != 0 {
                bits |= CpuFeatureFlags::OSPKE.bits();
            }
            if (ecx & (1 << 9)) != 0 {
                bits |= CpuFeatureFlags::VAES.bits();
            }
            if (ecx & (1 << 10)) != 0 {
                bits |= CpuFeatureFlags::VPCLMULQDQ.bits();
            }
            if (ecx & (1 << 22)) != 0 {
                bits |= CpuFeatureFlags::RDPID.bits();
            }
            if (ecx & (1 << 27)) != 0 {
                bits |= CpuFeatureFlags::MOVDIRI.bits();
            }
            if (ecx & (1 << 28)) != 0 {
                bits |= CpuFeatureFlags::MOVDIR64B.bits();
            }

            if (edx & (1 << 4)) != 0 {
                bits |= CpuFeatureFlags::FSRM.bits();
            }
        }

        let mut hw_xcr0_mask: u64 = 0;
        let mut xsave_max_size: usize = FXSAVE_SIZE;
        let mut xsaves_compacted_size: usize = 0;

        if raw.max_leaf >= 0x0D && (bits & CpuFeatureFlags::XSAVE.bits()) != 0 {
            hw_xcr0_mask = ((raw.leaf0d_0_edx as u64) << 32) | (raw.leaf0d_0_eax as u64);
            if raw.leaf0d_0_ecx as usize >= FXSAVE_SIZE {
                xsave_max_size = raw.leaf0d_0_ecx as usize;
            }
            if (raw.leaf0d_1_eax & (1 << 0)) != 0 {
                bits |= CpuFeatureFlags::XSAVEOPT.bits();
            }
            if (raw.leaf0d_1_eax & (1 << 1)) != 0 {
                bits |= CpuFeatureFlags::XSAVEC.bits();
            }
            if (raw.leaf0d_1_eax & (1 << 3)) != 0 {
                bits |= CpuFeatureFlags::XSAVES.bits();
                xsaves_compacted_size = raw.leaf0d_1_ebx as usize;
            }
        }

        if raw.max_ext_leaf >= 0x8000_0001 {
            if (raw.ext8000_0001_edx & (1 << 26)) != 0 {
                bits |= CpuFeatureFlags::PDPE1GB.bits();
            }
            if (raw.ext8000_0001_edx & (1 << 27)) != 0 {
                bits |= CpuFeatureFlags::RDTSCP.bits();
            }
        }

        if raw.max_ext_leaf >= 0x8000_0007 && (raw.ext8000_0007_edx & (1 << 8)) != 0 {
            bits |= CpuFeatureFlags::INVARIANT_TSC.bits();
        }

        // AMD CLZERO zeroes one 64-byte cache line; gate strictly on CLFLUSH == 64.
        if raw.max_ext_leaf >= 0x8000_0008
            && (raw.ext8000_0008_ebx & (1 << 0)) != 0
            && clflush_size == 64
        {
            bits |= CpuFeatureFlags::CLZERO.bits();
        }

        Self {
            flags: CpuFeatureFlags::from_bits_truncate(bits),
            clflush_size,
            hw_xcr0_mask,
            xsave_max_size,
            xsaves_compacted_size,
        }
    }

    /// Computes the maximal legal `XCR0` value supported by hardware that fits
    /// within [`MAX_XSAVE_SIZE`]. Returns `0` when `XSAVE` is unsupported.
    pub const fn desired_xcr0(&self) -> u64 {
        if !self.flags.contains(CpuFeatureFlags::XSAVE) {
            return 0;
        }
        let base = XCR0_X87 | XCR0_SSE;
        if (self.hw_xcr0_mask & base) != base {
            return 0;
        }

        let mut xcr0 = base;
        if self.flags.contains(CpuFeatureFlags::AVX)
            && (self.hw_xcr0_mask & XCR0_AVX_MASK) == XCR0_AVX_MASK
        {
            xcr0 |= XCR0_AVX;

            // AVX-512 requires all three state components (opmask, ZMM_Hi256,
            // Hi16_ZMM) together; never enable a partial subset.
            if self.flags.contains(CpuFeatureFlags::AVX512F)
                && (self.hw_xcr0_mask & XCR0_AVX512_MASK) == XCR0_AVX512_MASK
            {
                let needed = if self.flags.contains(CpuFeatureFlags::XSAVES)
                    && self.xsaves_compacted_size >= FXSAVE_SIZE
                {
                    self.xsaves_compacted_size
                } else {
                    self.xsave_max_size
                };
                if needed <= MAX_XSAVE_SIZE {
                    xcr0 |= XCR0_OPMASK | XCR0_ZMM_HI256 | XCR0_HI16_ZMM;
                }
            }
        }

        xcr0 & self.hw_xcr0_mask
    }

    /// Selects the FPU/SIMD save/restore instruction mode for `active_xcr0`.
    pub const fn active_xsave_mode(&self, active_xcr0: u64) -> XsaveMode {
        if !self.flags.contains(CpuFeatureFlags::XSAVE)
            || (active_xcr0 & (XCR0_X87 | XCR0_SSE)) != (XCR0_X87 | XCR0_SSE)
        {
            return XsaveMode::FxSave;
        }

        if self.flags.contains(CpuFeatureFlags::XSAVES) && self.xsaves_compacted_size >= FXSAVE_SIZE
        {
            // CPUID.(0Dh, 1):EBX reports the compacted size for the *currently*
            // active XCR0|IA32_XSS. If probed before XSETBV enables AVX/AVX-512
            // (so compacted_size is still the 576B legacy header), bound by
            // `xsave_max_size` (CPUID.(0Dh, 0):ECX).
            let sz = if self.xsaves_compacted_size <= 576
                && (active_xcr0 & !(XCR0_X87 | XCR0_SSE)) != 0
                && self.xsave_max_size > self.xsaves_compacted_size
            {
                self.xsave_max_size
            } else {
                self.xsaves_compacted_size
            };
            if sz <= MAX_XSAVE_SIZE {
                return XsaveMode::XSaveS { size: sz };
            }
        }

        if self.xsave_max_size >= FXSAVE_SIZE && self.xsave_max_size <= MAX_XSAVE_SIZE {
            if self.flags.contains(CpuFeatureFlags::XSAVEOPT) {
                return XsaveMode::XSaveOpt {
                    size: self.xsave_max_size,
                };
            }
            return XsaveMode::XSave {
                size: self.xsave_max_size,
            };
        }

        XsaveMode::FxSave
    }

    /// Returns the SIMD capability subset that is *both* advertised by CPUID
    /// and enabled by `active_xcr0`.
    pub const fn active_simd_caps(&self, active_xcr0: u64) -> CpuFeatureFlags {
        let mut bits = self.flags.bits();

        let avx_ok = (active_xcr0 & XCR0_AVX_MASK) == XCR0_AVX_MASK;
        let avx512_ok = (active_xcr0 & XCR0_AVX512_MASK) == XCR0_AVX512_MASK;

        if !avx_ok {
            bits &= !(CpuFeatureFlags::AVX.bits()
                | CpuFeatureFlags::AVX2.bits()
                | CpuFeatureFlags::VAES.bits()
                | CpuFeatureFlags::VPCLMULQDQ.bits());
        }
        if !avx512_ok {
            bits &= !(CpuFeatureFlags::AVX512F.bits()
                | CpuFeatureFlags::AVX512DQ.bits()
                | CpuFeatureFlags::AVX512BW.bits()
                | CpuFeatureFlags::AVX512VL.bits());
        }

        CpuFeatureFlags::from_bits_truncate(bits)
    }

    /// Selects the one-shot hardware timer mode (`RT-M1` / `M6.5a`).
    ///
    /// AMD Zen 5 advertises `ARAT` (`CPUID.06H:EAX[2]`) without Intel's
    /// `TSC_DEADLINE` (`CPUID.01H:ECX[24]`), so we use `TscDeadline` when
    /// advertised (Intel/KVM) and TSC-calibrated `AratApicOneShot` on AMD Zen 5.
    pub const fn select_oneshot_timer_mode(&self) -> OneShotTimerMode {
        if self.flags.contains(CpuFeatureFlags::TSC_DEADLINE) {
            OneShotTimerMode::TscDeadline
        } else if self.flags.contains(CpuFeatureFlags::ARAT) {
            OneShotTimerMode::AratApicOneShot
        } else {
            OneShotTimerMode::LegacyApicOneShot
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zen5_raw() -> CpuidRaw {
        CpuidRaw {
            max_leaf: 0x10,
            max_ext_leaf: 0x8000_0026,
            leaf1_ebx: 8 << 8, // 64-byte CLFLUSH
            leaf1_ecx: (1 << 26) | (1 << 27) | (1 << 28) | (1 << 30), // XSAVE|OSXSAVE|AVX|RDRAND (no TSC_DEADLINE)
            leaf1_edx: 1 << 26,                                       // SSE2
            leaf6_eax: 1 << 2,                                        // ARAT
            leaf7_0_ebx: (1 << 0)
                | (1 << 5)
                | (1 << 7)
                | (1 << 9)
                | (1 << 10)
                | (1 << 16)
                | (1 << 17)
                | (1 << 18)
                | (1 << 20)
                | (1 << 29)
                | (1 << 30)
                | (1 << 31),
            leaf7_0_ecx: (1 << 2) | (1 << 3) | (1 << 9) | (1 << 10) | (1 << 22),
            leaf7_0_edx: 1 << 4, // FSRM
            leaf0d_0_eax: 0x2E7,
            leaf0d_0_ebx: 2696,
            leaf0d_0_ecx: 2696,
            leaf0d_0_edx: 0,
            leaf0d_1_eax: (1 << 0) | (1 << 1) | (1 << 3), // XSAVEOPT|XSAVEC|XSAVES
            leaf0d_1_ebx: 2440,
            ext8000_0001_edx: (1 << 26) | (1 << 27), // PDPE1GB|RDTSCP
            ext8000_0007_edx: 1 << 8,                // Invariant TSC
            ext8000_0008_ebx: 1 << 0,                // CLZERO
        }
    }

    #[test]
    fn zen5_decodes_full_avx512_xsaves_and_arat_timer() {
        let f = CpuFeatures::from_cpuid_raw(zen5_raw());
        assert!(f.flags.contains(CpuFeatureFlags::AVX512F));
        assert!(f.flags.contains(CpuFeatureFlags::AVX512DQ));
        assert!(f.flags.contains(CpuFeatureFlags::AVX512BW));
        assert!(f.flags.contains(CpuFeatureFlags::AVX512VL));
        assert!(f.flags.contains(CpuFeatureFlags::CLZERO));
        assert!(f.flags.contains(CpuFeatureFlags::ARAT));
        assert!(!f.flags.contains(CpuFeatureFlags::TSC_DEADLINE));
        assert_eq!(
            f.select_oneshot_timer_mode(),
            OneShotTimerMode::AratApicOneShot
        );

        let xcr0 = f.desired_xcr0();
        assert_eq!(xcr0, XCR0_AVX512_MASK);
        assert_eq!(f.active_xsave_mode(xcr0), XsaveMode::XSaveS { size: 2440 });
        assert!(f.active_simd_caps(xcr0).contains(CpuFeatureFlags::AVX512F));
        assert!(
            !f.active_simd_caps(XCR0_AVX_MASK)
                .contains(CpuFeatureFlags::AVX512F)
        );
        assert!(
            !f.active_simd_caps(XCR0_X87 | XCR0_SSE)
                .contains(CpuFeatureFlags::AVX)
        );
    }

    #[test]
    fn clzero_rejected_without_64b_cacheline() {
        let mut raw = zen5_raw();
        raw.leaf1_ebx = 4 << 8; // 32-byte cacheline
        let f = CpuFeatures::from_cpuid_raw(raw);
        assert!(!f.flags.contains(CpuFeatureFlags::CLZERO));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_cpuid_raw() -> CpuidRaw {
        CpuidRaw {
            max_leaf: kani::any(),
            max_ext_leaf: kani::any(),
            leaf1_ebx: kani::any(),
            leaf1_ecx: kani::any(),
            leaf1_edx: kani::any(),
            leaf6_eax: kani::any(),
            leaf7_0_ebx: kani::any(),
            leaf7_0_ecx: kani::any(),
            leaf7_0_edx: kani::any(),
            leaf0d_0_eax: kani::any(),
            leaf0d_0_ebx: kani::any(),
            leaf0d_0_ecx: kani::any(),
            leaf0d_0_edx: kani::any(),
            leaf0d_1_eax: kani::any(),
            leaf0d_1_ebx: kani::any(),
            ext8000_0001_edx: kani::any(),
            ext8000_0007_edx: kani::any(),
            ext8000_0008_ebx: kani::any(),
        }
    }

    #[kani::proof]
    fn kani_cpu_features_xcr0_never_enables_unsupported_simd() {
        let raw = any_cpuid_raw();
        let active_xcr0: u64 = kani::any();
        let f = CpuFeatures::from_cpuid_raw(raw);
        let caps = f.active_simd_caps(active_xcr0);

        if (active_xcr0 & XCR0_AVX_MASK) != XCR0_AVX_MASK {
            assert!(!caps.contains(CpuFeatureFlags::AVX));
            assert!(!caps.contains(CpuFeatureFlags::AVX2));
            assert!(!caps.contains(CpuFeatureFlags::VAES));
            assert!(!caps.contains(CpuFeatureFlags::VPCLMULQDQ));
        }
        if (active_xcr0 & XCR0_AVX512_MASK) != XCR0_AVX512_MASK {
            assert!(!caps.contains(CpuFeatureFlags::AVX512F));
            assert!(!caps.contains(CpuFeatureFlags::AVX512DQ));
            assert!(!caps.contains(CpuFeatureFlags::AVX512BW));
            assert!(!caps.contains(CpuFeatureFlags::AVX512VL));
        }
    }

    #[kani::proof]
    fn kani_cpu_features_desired_xcr0_subset_of_hardware() {
        let raw = any_cpuid_raw();
        let f = CpuFeatures::from_cpuid_raw(raw);
        let xcr0 = f.desired_xcr0();

        assert!((xcr0 & !f.hw_xcr0_mask) == 0);
        // AVX-512 component bits (5, 6, 7) must be all-or-nothing.
        let zmm_bits = xcr0 & (XCR0_OPMASK | XCR0_ZMM_HI256 | XCR0_HI16_ZMM);
        assert!(zmm_bits == 0 || zmm_bits == (XCR0_OPMASK | XCR0_ZMM_HI256 | XCR0_HI16_ZMM));
        // Selected XSAVE mode must never exceed inline buffer capacity.
        assert!(f.active_xsave_mode(xcr0).area_size() <= MAX_XSAVE_SIZE);
    }

    #[kani::proof]
    fn kani_cpu_features_clzero_requires_64b_cacheline() {
        let raw = any_cpuid_raw();
        let f = CpuFeatures::from_cpuid_raw(raw);
        if f.flags.contains(CpuFeatureFlags::CLZERO) {
            assert!(f.clflush_size == 64);
            assert!(raw.max_ext_leaf >= 0x8000_0008);
            assert!((raw.ext8000_0008_ebx & 1) != 0);
        }
    }

    #[kani::proof]
    fn kani_cpu_features_timer_mode_selection() {
        let raw = any_cpuid_raw();
        let f = CpuFeatures::from_cpuid_raw(raw);
        match f.select_oneshot_timer_mode() {
            OneShotTimerMode::TscDeadline => {
                assert!(f.flags.contains(CpuFeatureFlags::TSC_DEADLINE));
            }
            OneShotTimerMode::AratApicOneShot => {
                assert!(!f.flags.contains(CpuFeatureFlags::TSC_DEADLINE));
                assert!(f.flags.contains(CpuFeatureFlags::ARAT));
            }
            OneShotTimerMode::LegacyApicOneShot => {
                assert!(!f.flags.contains(CpuFeatureFlags::TSC_DEADLINE));
                assert!(!f.flags.contains(CpuFeatureFlags::ARAT));
            }
        }
    }
}
