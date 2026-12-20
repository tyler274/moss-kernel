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

/// `CR4` bit 11: User-Mode Instruction Prevention.
pub const CR4_UMIP: u64 = 1 << 11;
/// `CR4` bit 16: `RDFSBASE`/`WRFSBASE`/`RDGSBASE`/`WRGSBASE` enable.
pub const CR4_FSGSBASE: u64 = 1 << 16;
/// `CR4` bit 17: Process-Context Identifiers enable.
pub const CR4_PCIDE: u64 = 1 << 17;
/// `CR4` bit 20: Supervisor-Mode Execution Prevention.
pub const CR4_SMEP: u64 = 1 << 20;
/// `CR4` bit 21: Supervisor-Mode Access Prevention.
pub const CR4_SMAP: u64 = 1 << 21;

/// Shortest user copy for which `REP MOVSB` beats the byte loop on CPUs with
/// `ERMS` but without `FSRM`.
pub const ERMS_REP_MOVSB_MIN_LEN: usize = 64;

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
    /// Platform Quality of Service Monitoring (`CPUID.07H.0:EBX[12]`).
    pub const PQM: Self = Self(1 << 35);
    /// Platform Quality of Service Enforcement (`CPUID.07H.0:EBX[15]`, `IA32_PQR_ASSOC`).
    pub const PQE: Self = Self(1 << 36);
    /// L3 Cache Allocation Technology (`PQE` + `CPUID.10H.0:EBX[1]`).
    pub const CAT_L3: Self = Self(1 << 37);
    /// Memory Bandwidth Allocation (`PQE` + `CPUID.10H.0:EBX[3]`).
    pub const MBA: Self = Self(1 << 38);
    /// Process-Context Identifiers (`CPUID.01H:ECX[17]`, `CR4.PCIDE`).
    pub const PCID: Self = Self(1 << 39);

    const ALL_BITS: u64 = (1u64 << 40) - 1;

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

/// x86_64 CPU vendor decoded from `CPUID.0` (`EBX`/`EDX`/`ECX`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CpuVendor {
    /// Unknown or unrecognized vendor string.
    #[default]
    Unknown,
    /// `GenuineIntel`.
    Intel,
    /// `AuthenticAMD`.
    Amd,
}

/// Raw CPUID register snapshot consumed by [`CpuFeatures::from_cpuid_raw`].
#[allow(missing_docs)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuidRaw {
    pub max_leaf: u32,
    pub max_ext_leaf: u32,
    pub leaf0_ebx: u32,
    pub leaf0_ecx: u32,
    pub leaf0_edx: u32,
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
    pub leaf0f_0_ebx: u32,
    pub leaf0f_0_edx: u32,
    pub leaf10_0_ebx: u32,
    pub leaf10_1_eax: u32,
    pub leaf10_1_ecx: u32,
    pub leaf10_1_edx: u32,
    pub leaf10_3_eax: u32,
    pub leaf10_3_edx: u32,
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

/// Strategy selected for user/kernel copy loops from `FSRM` / `ERMS` CPUID bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyStrategy {
    /// Fast Short `REP MOVSB` (`FSRM`): use `REP MOVSB` for any length.
    FsrmRepMovsb,
    /// Enhanced `REP MOVSB` (`ERMS` without `FSRM`): use `REP MOVSB` at or above `min_len`.
    ErmsRepMovsb {
        /// Minimum remaining length in bytes.
        min_len: usize,
    },
    /// Portable scalar byte loop fallback.
    ByteLoop,
}

/// Strategy selected for 64-byte cache-line zeroing from `CLZERO` CPUID gating.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZeroLineStrategy {
    /// AMD `CLZERO` + `SFENCE` (requires `CLFLUSH == 64`).
    Clzero64B,
    /// Portable scalar zero-fill fallback.
    ScalarFill,
}

/// Strategy selected for reading/writing user `FS` base (`TLS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsBaseStrategy {
    /// Unprivileged `RDFSBASE`/`WRFSBASE` (requires `CR4.FSGSBASE`).
    FsGsBase,
    /// `RDMSR`/`WRMSR` on `IA32_FS_BASE` fallback.
    MsrFsBase,
}

/// Strategy selected for hardware entropy acquisition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntropyStrategy {
    /// Conditioned `RDSEED` (`CPUID.07H.0:EBX[18]`).
    Rdseed,
    /// `RDRAND` (`CPUID.01H:ECX[30]`) fallback when `RDSEED` is absent.
    Rdrand,
    /// Software/TSC entropy fallback when neither instruction is advertised.
    Fallback,
}

/// Strategy selected for cross-PCID non-global TLB invalidation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlbFlushStrategy {
    /// `INVPCID` type 3 (all non-global entries across all PCIDs).
    InvpcidAllNonGlobal,
    /// Full `CR3` reload fallback.
    Cr3Reload,
}

/// Unified pure-safe Zen 5 CPUID feature/fallback plan (`DAB-332`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Zen5FallbackPlan {
    /// User-copy instruction strategy (`FSRM` -> `ERMS` -> byte loop).
    pub copy: CopyStrategy,
    /// 64-byte cache-line zeroing strategy (`CLZERO` -> scalar fill).
    pub zero_line: ZeroLineStrategy,
    /// User TLS `FS` base access strategy (`FSGSBASE` -> `IA32_FS_BASE` MSR).
    pub tls_base: TlsBaseStrategy,
    /// Hardware entropy instruction strategy (`RDSEED` -> `RDRAND` -> fallback).
    pub entropy: EntropyStrategy,
    /// Non-global TLB invalidation strategy (`INVPCID` -> `CR3` reload).
    pub tlb_flush: TlbFlushStrategy,
    /// Whether `CR4.PCIDE` may be safely enabled (`PCID && INVPCID`).
    pub pcide_enabled: bool,
}

/// Decoded x86_64 CPU feature set and XSAVE geometry.
#[allow(missing_docs)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuFeatures {
    pub vendor: CpuVendor,
    pub flags: CpuFeatureFlags,
    pub clflush_size: u16,
    pub hw_xcr0_mask: u64,
    pub xsave_max_size: usize,
    pub xsaves_compacted_size: usize,
    pub pqm_l3_supported: bool,
    pub pqm_max_rmid: u16,
    pub cat_l3_cbm_bits: u8,
    pub cat_l3_cos_max: u16,
    pub cat_l3_noncontiguous_cbm: bool,
    pub mba_max_delay_pct: u16,
    pub mba_cos_max: u16,
}

impl CpuFeatures {
    /// Decodes a [`CpuidRaw`] snapshot into a validated [`CpuFeatures`] record.
    pub const fn from_cpuid_raw(raw: CpuidRaw) -> Self {
        let vendor = if raw.leaf0_ebx == 0x6874_7541
            && raw.leaf0_edx == 0x6974_6E65
            && raw.leaf0_ecx == 0x444D_4163
        {
            CpuVendor::Amd
        } else if raw.leaf0_ebx == 0x756E_6547
            && raw.leaf0_edx == 0x4965_6E69
            && raw.leaf0_ecx == 0x6C65_746E
        {
            CpuVendor::Intel
        } else {
            CpuVendor::Unknown
        };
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
            if (raw.leaf1_ecx & (1 << 17)) != 0 {
                bits |= CpuFeatureFlags::PCID.bits();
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
            if (ebx & (1 << 12)) != 0 {
                bits |= CpuFeatureFlags::PQM.bits();
            }
            if (ebx & (1 << 15)) != 0 {
                bits |= CpuFeatureFlags::PQE.bits();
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

        // M6.5d: AMD/Intel Platform QoS Monitoring (`CPUID.0FH.0`) & Enforcement
        // (`IA32_PQR_ASSOC`, `CAT_L3`, `MBA`) gated strictly on `CPUID` leaves.
        let mut pqm_l3_supported = false;
        let mut pqm_max_rmid: u16 = 0;
        if (bits & CpuFeatureFlags::PQM.bits()) != 0
            && raw.max_leaf >= 0x0F
            && (raw.leaf0f_0_edx & (1 << 1)) != 0
        {
            pqm_l3_supported = true;
            // `IA32_PQR_ASSOC[9:0]` holds a 10-bit RMID on both AMD and Intel.
            pqm_max_rmid = if raw.leaf0f_0_ebx > 0x3FF {
                0x3FF
            } else {
                raw.leaf0f_0_ebx as u16
            };
        }

        let mut cat_l3_cbm_bits: u8 = 0;
        let mut cat_l3_cos_max: u16 = 0;
        let mut cat_l3_noncontiguous_cbm = false;
        let mut mba_max_delay_pct: u16 = 0;
        let mut mba_cos_max: u16 = 0;
        if (bits & CpuFeatureFlags::PQE.bits()) != 0 && raw.max_leaf >= 0x10 {
            if (raw.leaf10_0_ebx & (1 << 1)) != 0 {
                bits |= CpuFeatureFlags::CAT_L3.bits();
                let cbm_len = ((raw.leaf10_1_eax & 0x1F) + 1) as u8;
                cat_l3_cbm_bits = if cbm_len > 32 { 32 } else { cbm_len };
                cat_l3_cos_max = (raw.leaf10_1_edx & 0xFFFF) as u16;
                cat_l3_noncontiguous_cbm =
                    matches!(vendor, CpuVendor::Amd) || (raw.leaf10_1_ecx & (1 << 3)) != 0;
            }
            if (raw.leaf10_0_ebx & (1 << 3)) != 0 {
                bits |= CpuFeatureFlags::MBA.bits();
                mba_max_delay_pct = ((raw.leaf10_3_eax & 0xFFF) + 1) as u16;
                mba_cos_max = (raw.leaf10_3_edx & 0xFFFF) as u16;
            }
        }

        Self {
            vendor,
            flags: CpuFeatureFlags::from_bits_truncate(bits),
            clflush_size,
            hw_xcr0_mask,
            xsave_max_size,
            xsaves_compacted_size,
            pqm_l3_supported,
            pqm_max_rmid,
            cat_l3_cbm_bits,
            cat_l3_cos_max,
            cat_l3_noncontiguous_cbm,
            mba_max_delay_pct,
            mba_cos_max,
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

    /// Returns the `CR4` protection and ISA bits to set (`M6.5b`), each gated
    /// on its `CPUID` bit. `PCIDE` additionally requires `INVPCID`, so a
    /// PCID-tagged TLB can always be flushed without reloading `CR3`.
    pub const fn supervisor_cr4_bits(&self) -> u64 {
        let f = self.flags;
        let mut cr4 = 0;
        if f.contains(CpuFeatureFlags::UMIP) {
            cr4 |= CR4_UMIP;
        }
        if f.contains(CpuFeatureFlags::FSGSBASE) {
            cr4 |= CR4_FSGSBASE;
        }
        if f.contains(CpuFeatureFlags::SMEP) {
            cr4 |= CR4_SMEP;
        }
        if f.contains(CpuFeatureFlags::SMAP) {
            cr4 |= CR4_SMAP;
        }
        if self.pcid_usable() {
            cr4 |= CR4_PCIDE;
        }
        cr4
    }

    /// Returns `true` when both `PCID` and `INVPCID` are advertised.
    #[inline]
    pub const fn pcid_usable(&self) -> bool {
        self.flags.contains(CpuFeatureFlags::PCID) && self.flags.contains(CpuFeatureFlags::INVPCID)
    }

    /// Returns the shortest remaining length for which `copy_user` uses
    /// `REP MOVSB`: `0` with `FSRM`, [`ERMS_REP_MOVSB_MIN_LEN`] with `ERMS`
    /// only, or `None` to always use the byte loop.
    pub const fn rep_movsb_min_len(&self) -> Option<usize> {
        if self.flags.contains(CpuFeatureFlags::FSRM) {
            Some(0)
        } else if self.flags.contains(CpuFeatureFlags::ERMS) {
            Some(ERMS_REP_MOVSB_MIN_LEN)
        } else {
            None
        }
    }

    /// Computes the pure-safe Zen 5 feature/fallback execution plan covering
    /// `CLZERO`, `ERMS`, `FSRM`, `PCID`, `FSGSBASE`, and `RDSEED` (`DAB-332`).
    pub const fn zen5_fallback_plan(&self) -> Zen5FallbackPlan {
        let copy = if self.flags.contains(CpuFeatureFlags::FSRM) {
            CopyStrategy::FsrmRepMovsb
        } else if self.flags.contains(CpuFeatureFlags::ERMS) {
            CopyStrategy::ErmsRepMovsb {
                min_len: ERMS_REP_MOVSB_MIN_LEN,
            }
        } else {
            CopyStrategy::ByteLoop
        };
        let zero_line = if self.flags.contains(CpuFeatureFlags::CLZERO) && self.clflush_size == 64 {
            ZeroLineStrategy::Clzero64B
        } else {
            ZeroLineStrategy::ScalarFill
        };
        let tls_base = if self.flags.contains(CpuFeatureFlags::FSGSBASE) {
            TlsBaseStrategy::FsGsBase
        } else {
            TlsBaseStrategy::MsrFsBase
        };
        let entropy = if self.flags.contains(CpuFeatureFlags::RDSEED) {
            EntropyStrategy::Rdseed
        } else if self.flags.contains(CpuFeatureFlags::RDRAND) {
            EntropyStrategy::Rdrand
        } else {
            EntropyStrategy::Fallback
        };
        let tlb_flush = if self.flags.contains(CpuFeatureFlags::INVPCID) {
            TlbFlushStrategy::InvpcidAllNonGlobal
        } else {
            TlbFlushStrategy::Cr3Reload
        };
        Zen5FallbackPlan {
            copy,
            zero_line,
            tls_base,
            entropy,
            tlb_flush,
            pcide_enabled: self.pcid_usable(),
        }
    }

    /// Returns `true` when all Zen 5 baseline acceleration features
    /// (`CLZERO`, `ERMS`, `FSRM`, `PCID`, `INVPCID`, `FSGSBASE`, `RDSEED`) are active.
    #[inline]
    pub const fn supports_zen5_baseline(&self) -> bool {
        self.flags.contains(CpuFeatureFlags::CLZERO)
            && self.flags.contains(CpuFeatureFlags::ERMS)
            && self.flags.contains(CpuFeatureFlags::FSRM)
            && self.pcid_usable()
            && self.flags.contains(CpuFeatureFlags::FSGSBASE)
            && self.flags.contains(CpuFeatureFlags::RDSEED)
    }

    /// Returns `true` when `IA32_PQR_ASSOC` (`0x0C8F`) enforcement (`PQE`) is
    /// backed by hardware `CAT_L3` or `MBA`.
    #[inline]
    pub const fn supports_pqr_assoc(&self) -> bool {
        self.flags.contains(CpuFeatureFlags::PQE)
            && (self.flags.contains(CpuFeatureFlags::CAT_L3)
                || self.flags.contains(CpuFeatureFlags::MBA))
    }

    /// Clamps a requested QoS Class of Service (`CLOSID`) to the hardware-supported
    /// range, returning `None` if `PQR_ASSOC` QoS enforcement is unsupported.
    #[inline]
    pub const fn effective_clos_id(&self, requested_clos: u16) -> Option<u16> {
        if !self.supports_pqr_assoc() {
            return None;
        }
        let max_cos = match (
            self.flags.contains(CpuFeatureFlags::CAT_L3),
            self.flags.contains(CpuFeatureFlags::MBA),
        ) {
            (true, true) => {
                if self.cat_l3_cos_max < self.mba_cos_max {
                    self.cat_l3_cos_max
                } else {
                    self.mba_cos_max
                }
            }
            (true, false) => self.cat_l3_cos_max,
            (false, true) => self.mba_cos_max,
            (false, false) => return None,
        };
        Some(if requested_clos > max_cos {
            max_cos
        } else {
            requested_clos
        })
    }

    /// Clamps `rmid` to the hardware-supported `CPUID.0FH.0:EBX` maximum RMID
    /// (returning `0` when L3 PQM monitoring is absent).
    #[inline]
    pub const fn clamp_rmid(&self, rmid: u16) -> u16 {
        if !self.pqm_l3_supported {
            return 0;
        }
        let capped = if rmid > self.pqm_max_rmid {
            self.pqm_max_rmid
        } else {
            rmid
        };
        capped & 0x3FF
    }

    /// Computes the hardware `IA32_PQR_ASSOC` (`MSR 0x0C8F`) value for `(clos_id, rmid)`.
    ///
    /// Both AMD PQoS and Intel RDT place `CLOSID` in `bits [63:32]` and
    /// `RMID` in `bits [9:0]` (clamped to `pqm_max_rmid`, or `0` when PQM is absent).
    #[inline]
    pub const fn encode_pqr_assoc(&self, requested_clos: u16, rmid: u16) -> Option<u64> {
        let Some(clos) = self.effective_clos_id(requested_clos) else {
            return None;
        };
        let eff_rmid = self.clamp_rmid(rmid) as u64;
        Some(((clos as u64) << 32) | eff_rmid)
    }

    /// Returns the vendor-specific MBA throttling MSR base when `MBA` is supported.
    ///
    /// AMD (`AuthenticAMD`) uses `0xC000_0200 + clos_id`; Intel (`GenuineIntel`)
    /// uses `0x0000_0D50 + clos_id`. Unknown vendors return `None`.
    #[inline]
    pub const fn mba_msr_base(&self) -> Option<u32> {
        if !self.flags.contains(CpuFeatureFlags::MBA) {
            return None;
        }
        match self.vendor {
            CpuVendor::Amd => Some(0xC000_0200),
            CpuVendor::Intel => Some(0x0000_0D50),
            CpuVendor::Unknown => None,
        }
    }

    /// Validates and masks an L3 Cache Bitmask (`CAT_L3`) against `cat_l3_cbm_bits`,
    /// enforcing contiguous 1-bits unless AMD or `CPUID.10H.1:ECX[3]` permits
    /// non-contiguous bitmasks.
    #[inline]
    pub const fn sanitize_cat_l3_mask(&self, raw_mask: u32) -> Option<u32> {
        if !self.flags.contains(CpuFeatureFlags::CAT_L3) || self.cat_l3_cbm_bits == 0 {
            return None;
        }
        let valid_bits = if self.cat_l3_cbm_bits >= 32 {
            u32::MAX
        } else {
            (1u32 << self.cat_l3_cbm_bits) - 1
        };
        let masked = raw_mask & valid_bits;
        if masked == 0 {
            return None;
        }
        if !self.cat_l3_noncontiguous_cbm {
            let shifted = masked >> masked.trailing_zeros();
            if (shifted & shifted.wrapping_add(1)) != 0 {
                return None;
            }
        }
        Some(masked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zen5_raw() -> CpuidRaw {
        CpuidRaw {
            max_leaf: 0x10,
            max_ext_leaf: 0x8000_0026,
            leaf0_ebx: 0x6874_7541,                                   // "Auth"
            leaf0_ecx: 0x444D_4163,                                   // "cAMD"
            leaf0_edx: 0x6974_6E65,                                   // "enti"
            leaf1_ebx: 8 << 8,                                        // 64-byte CLFLUSH
            leaf1_ecx: (1 << 26) | (1 << 27) | (1 << 28) | (1 << 30), // XSAVE|OSXSAVE|AVX|RDRAND (no TSC_DEADLINE)
            leaf1_edx: 1 << 26,                                       // SSE2
            leaf6_eax: 1 << 2,                                        // ARAT
            leaf7_0_ebx: (1 << 0)
                | (1 << 5)
                | (1 << 7)
                | (1 << 9)
                | (1 << 10)
                | (1 << 12)
                | (1 << 15)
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
            leaf0f_0_ebx: 0x1FF,               // max_rmid = 511
            leaf0f_0_edx: 1 << 1,              // L3 PQM monitoring
            leaf10_0_ebx: (1 << 1) | (1 << 3), // CAT_L3 | MBA
            leaf10_1_eax: 15,                  // 16 L3 cache ways (16 - 1)
            leaf10_1_ecx: 0,
            leaf10_1_edx: 15,                        // 16 CLOS IDs (0..=15)
            leaf10_3_eax: 89,                        // 90% max MBA delay
            leaf10_3_edx: 7,                         // 8 MBA CLOS IDs (0..=7)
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
    fn zen5_supervisor_cr4_and_copy_policy() {
        let mut raw = zen5_raw();
        raw.leaf1_ecx |= 1 << 17; // PCID
        let f = CpuFeatures::from_cpuid_raw(raw);
        for flag in [
            CpuFeatureFlags::PCID,
            CpuFeatureFlags::INVPCID,
            CpuFeatureFlags::SMAP,
            CpuFeatureFlags::ERMS,
            CpuFeatureFlags::FSRM,
            CpuFeatureFlags::RDSEED,
            CpuFeatureFlags::FSGSBASE,
        ] {
            assert!(f.flags.contains(flag), "{flag:?}");
        }
        assert_eq!(
            f.supervisor_cr4_bits(),
            CR4_UMIP | CR4_FSGSBASE | CR4_SMEP | CR4_SMAP | CR4_PCIDE
        );
        assert_eq!(f.rep_movsb_min_len(), Some(0));

        // ERMS without FSRM uses REP MOVSB only for longer copies.
        raw.leaf7_0_edx &= !(1 << 4);
        let f = CpuFeatures::from_cpuid_raw(raw);
        assert_eq!(f.rep_movsb_min_len(), Some(ERMS_REP_MOVSB_MIN_LEN));
        raw.leaf7_0_ebx &= !(1 << 9);
        let f = CpuFeatures::from_cpuid_raw(raw);
        assert_eq!(f.rep_movsb_min_len(), None);
    }

    #[test]
    fn cr4_bits_fall_back_when_cpuid_bits_absent() {
        // PCID without INVPCID leaves PCIDE clear.
        let mut raw = zen5_raw();
        raw.leaf1_ecx |= 1 << 17;
        raw.leaf7_0_ebx &= !(1 << 10);
        let f = CpuFeatures::from_cpuid_raw(raw);
        assert!(!f.pcid_usable());
        assert_eq!(f.supervisor_cr4_bits() & CR4_PCIDE, 0);

        // No leaf 7 (e.g. `-cpu qemu64`): no SMAP/SMEP/FSGSBASE/UMIP/PCIDE.
        let mut raw = zen5_raw();
        raw.max_leaf = 1;
        raw.leaf1_ecx |= 1 << 17;
        let f = CpuFeatures::from_cpuid_raw(raw);
        assert_eq!(f.supervisor_cr4_bits(), 0);
        assert_eq!(f.rep_movsb_min_len(), None);
    }

    #[test]
    fn clzero_rejected_without_64b_cacheline() {
        let mut raw = zen5_raw();
        raw.leaf1_ebx = 4 << 8; // 32-byte cacheline
        let f = CpuFeatures::from_cpuid_raw(raw);
        assert!(!f.flags.contains(CpuFeatureFlags::CLZERO));
    }

    #[test]
    fn amd_pqos_pqr_assoc_clamping_and_gating() {
        let f = CpuFeatures::from_cpuid_raw(zen5_raw());
        assert_eq!(f.vendor, CpuVendor::Amd);
        assert!(f.supports_pqr_assoc());
        assert_eq!(f.cat_l3_cbm_bits, 16);
        assert_eq!(f.pqm_max_rmid, 0x1FF);
        assert_eq!(f.mba_msr_base(), Some(0xC000_0200));
        assert_eq!(f.effective_clos_id(99), Some(7)); // min(cat=15, mba=7)
        assert_eq!(f.encode_pqr_assoc(5, 0x123), Some((5u64 << 32) | 0x123));
        assert_eq!(f.encode_pqr_assoc(5, 0x3FF), Some((5u64 << 32) | 0x1FF));
        assert_eq!(f.sanitize_cat_l3_mask(0x000F_FFFF), Some(0xFFFF));
        assert_eq!(f.sanitize_cat_l3_mask(0), None);

        // Intel enforces contiguous CBM unless CPUID.10H.1:ECX[3] is set, and uses 0xD50 MBA MSR.
        let mut intel_raw = zen5_raw();
        intel_raw.leaf0_ebx = 0x756E_6547;
        intel_raw.leaf0_edx = 0x4965_6E69;
        intel_raw.leaf0_ecx = 0x6C65_746E;
        let f_intel = CpuFeatures::from_cpuid_raw(intel_raw);
        assert_eq!(f_intel.vendor, CpuVendor::Intel);
        assert_eq!(f_intel.mba_msr_base(), Some(0x0000_0D50));
        assert_eq!(f_intel.sanitize_cat_l3_mask(0b101), None);
        assert_eq!(f_intel.sanitize_cat_l3_mask(0b1110), Some(0b1110));

        let mut no_pqe = zen5_raw();
        no_pqe.leaf7_0_ebx &= !(1 << 15);
        let f_no_pqe = CpuFeatures::from_cpuid_raw(no_pqe);
        assert!(!f_no_pqe.supports_pqr_assoc());
        assert_eq!(f_no_pqe.encode_pqr_assoc(1, 1), None);
        assert_eq!(f_no_pqe.sanitize_cat_l3_mask(0xF), None);
    }

    #[test]
    fn zen5_fallback_plan_degrades_cleanly_across_profiles() {
        // Full Zen 5 baseline (with PCID).
        let mut raw = zen5_raw();
        raw.leaf1_ecx |= 1 << 17;
        let full = CpuFeatures::from_cpuid_raw(raw);
        assert!(full.supports_zen5_baseline());
        assert_eq!(
            full.zen5_fallback_plan(),
            Zen5FallbackPlan {
                copy: CopyStrategy::FsrmRepMovsb,
                zero_line: ZeroLineStrategy::Clzero64B,
                tls_base: TlsBaseStrategy::FsGsBase,
                entropy: EntropyStrategy::Rdseed,
                tlb_flush: TlbFlushStrategy::InvpcidAllNonGlobal,
                pcide_enabled: true,
            }
        );

        // Partial CPU: ERMS without FSRM, RDRAND without RDSEED, PCID without INVPCID,
        // and CLZERO with non-64B cache line.
        let mut partial = raw;
        partial.leaf7_0_edx &= !(1 << 4); // drop FSRM
        partial.leaf7_0_ebx &= !(1 << 18); // drop RDSEED
        partial.leaf7_0_ebx &= !(1 << 10); // drop INVPCID
        partial.leaf1_ebx = 4 << 8; // 32B CLFLUSH disables CLZERO
        let partial_f = CpuFeatures::from_cpuid_raw(partial);
        assert!(!partial_f.supports_zen5_baseline());
        assert_eq!(
            partial_f.zen5_fallback_plan(),
            Zen5FallbackPlan {
                copy: CopyStrategy::ErmsRepMovsb {
                    min_len: ERMS_REP_MOVSB_MIN_LEN,
                },
                zero_line: ZeroLineStrategy::ScalarFill,
                tls_base: TlsBaseStrategy::FsGsBase,
                entropy: EntropyStrategy::Rdrand,
                tlb_flush: TlbFlushStrategy::Cr3Reload,
                pcide_enabled: false,
            }
        );

        // Minimal legacy CPU (`max_leaf = 1`, no RDRAND, no ext 0x8000_0008).
        let minimal = CpuFeatures::from_cpuid_raw(CpuidRaw {
            max_leaf: 1,
            max_ext_leaf: 0x8000_0001,
            leaf1_ebx: 8 << 8,
            leaf1_edx: 1 << 26, // SSE2 only
            ..CpuidRaw::default()
        });
        assert!(!minimal.supports_zen5_baseline());
        assert_eq!(
            minimal.zen5_fallback_plan(),
            Zen5FallbackPlan {
                copy: CopyStrategy::ByteLoop,
                zero_line: ZeroLineStrategy::ScalarFill,
                tls_base: TlsBaseStrategy::MsrFsBase,
                entropy: EntropyStrategy::Fallback,
                tlb_flush: TlbFlushStrategy::Cr3Reload,
                pcide_enabled: false,
            }
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_cpuid_raw() -> CpuidRaw {
        CpuidRaw {
            max_leaf: kani::any(),
            max_ext_leaf: kani::any(),
            leaf0_ebx: kani::any(),
            leaf0_ecx: kani::any(),
            leaf0_edx: kani::any(),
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
            leaf0f_0_ebx: kani::any(),
            leaf0f_0_edx: kani::any(),
            leaf10_0_ebx: kani::any(),
            leaf10_1_eax: kani::any(),
            leaf10_1_ecx: kani::any(),
            leaf10_1_edx: kani::any(),
            leaf10_3_eax: kani::any(),
            leaf10_3_edx: kani::any(),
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
    fn kani_cpu_features_cr4_bits_gated_on_cpuid() {
        let raw = any_cpuid_raw();
        let f = CpuFeatures::from_cpuid_raw(raw);
        let cr4 = f.supervisor_cr4_bits();
        assert_eq!(
            cr4 & !(CR4_UMIP | CR4_FSGSBASE | CR4_PCIDE | CR4_SMEP | CR4_SMAP),
            0
        );
        if (cr4 & (CR4_UMIP | CR4_FSGSBASE | CR4_SMEP | CR4_SMAP)) != 0 {
            assert!(raw.max_leaf >= 7);
        }
        if (cr4 & CR4_SMAP) != 0 {
            assert!((raw.leaf7_0_ebx & (1 << 20)) != 0);
        }
        if (cr4 & CR4_PCIDE) != 0 {
            assert!(raw.max_leaf >= 7);
            assert!((raw.leaf1_ecx & (1 << 17)) != 0);
            assert!((raw.leaf7_0_ebx & (1 << 10)) != 0);
        }
        if let Some(min) = f.rep_movsb_min_len() {
            assert!(raw.max_leaf >= 7);
            assert!(min == 0 || min == ERMS_REP_MOVSB_MIN_LEN);
            if min == 0 {
                assert!((raw.leaf7_0_edx & (1 << 4)) != 0);
            } else {
                assert!((raw.leaf7_0_ebx & (1 << 9)) != 0);
            }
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

    #[kani::proof]
    fn kani_cpu_features_pqr_assoc_strictly_gated_on_cpuid() {
        let raw = any_cpuid_raw();
        let req_clos: u16 = kani::any();
        let rmid: u16 = kani::any();
        let mask: u32 = kani::any();
        let f = CpuFeatures::from_cpuid_raw(raw);

        if let Some(pqr) = f.encode_pqr_assoc(req_clos, rmid) {
            assert!(f.flags.contains(CpuFeatureFlags::PQE));
            assert!(
                f.flags.contains(CpuFeatureFlags::CAT_L3) || f.flags.contains(CpuFeatureFlags::MBA)
            );
            let clos = (pqr >> 32) as u16;
            let eff_rmid = (pqr & 0xFFFF_FFFF) as u16;
            assert!(clos <= req_clos);
            assert!(eff_rmid <= f.pqm_max_rmid);
            assert!(eff_rmid <= 0x3FF);
            if !f.pqm_l3_supported {
                assert_eq!(eff_rmid, 0);
            }
        }
        if let Some(mba_base) = f.mba_msr_base() {
            assert!(f.flags.contains(CpuFeatureFlags::MBA));
            assert!(matches!(f.vendor, CpuVendor::Amd | CpuVendor::Intel));
            assert!(mba_base == 0xC000_0200 || mba_base == 0x0000_0D50);
        }
        if let Some(cbm) = f.sanitize_cat_l3_mask(mask) {
            assert!(f.flags.contains(CpuFeatureFlags::CAT_L3));
            assert_ne!(cbm, 0);
            if !f.cat_l3_noncontiguous_cbm {
                let s = cbm >> cbm.trailing_zeros();
                assert_eq!(s & s.wrapping_add(1), 0);
            }
        }
    }

    #[kani::proof]
    fn kani_zen5_fallback_plan_never_selects_absent_feature() {
        let raw = any_cpuid_raw();
        let f = CpuFeatures::from_cpuid_raw(raw);
        let plan = f.zen5_fallback_plan();

        match plan.copy {
            CopyStrategy::FsrmRepMovsb => {
                assert!(f.flags.contains(CpuFeatureFlags::FSRM));
            }
            CopyStrategy::ErmsRepMovsb { min_len } => {
                assert!(!f.flags.contains(CpuFeatureFlags::FSRM));
                assert!(f.flags.contains(CpuFeatureFlags::ERMS));
                assert_eq!(min_len, ERMS_REP_MOVSB_MIN_LEN);
            }
            CopyStrategy::ByteLoop => {
                assert!(!f.flags.contains(CpuFeatureFlags::FSRM));
                assert!(!f.flags.contains(CpuFeatureFlags::ERMS));
            }
        }
        match plan.zero_line {
            ZeroLineStrategy::Clzero64B => {
                assert!(f.flags.contains(CpuFeatureFlags::CLZERO));
                assert_eq!(f.clflush_size, 64);
            }
            ZeroLineStrategy::ScalarFill => {
                assert!(!f.flags.contains(CpuFeatureFlags::CLZERO) || f.clflush_size != 64);
            }
        }
        match plan.tls_base {
            TlsBaseStrategy::FsGsBase => {
                assert!(f.flags.contains(CpuFeatureFlags::FSGSBASE));
            }
            TlsBaseStrategy::MsrFsBase => {
                assert!(!f.flags.contains(CpuFeatureFlags::FSGSBASE));
            }
        }
        match plan.entropy {
            EntropyStrategy::Rdseed => {
                assert!(f.flags.contains(CpuFeatureFlags::RDSEED));
            }
            EntropyStrategy::Rdrand => {
                assert!(!f.flags.contains(CpuFeatureFlags::RDSEED));
                assert!(f.flags.contains(CpuFeatureFlags::RDRAND));
            }
            EntropyStrategy::Fallback => {
                assert!(!f.flags.contains(CpuFeatureFlags::RDSEED));
                assert!(!f.flags.contains(CpuFeatureFlags::RDRAND));
            }
        }
        match plan.tlb_flush {
            TlbFlushStrategy::InvpcidAllNonGlobal => {
                assert!(f.flags.contains(CpuFeatureFlags::INVPCID));
            }
            TlbFlushStrategy::Cr3Reload => {
                assert!(!f.flags.contains(CpuFeatureFlags::INVPCID));
            }
        }
        if plan.pcide_enabled {
            assert!(f.flags.contains(CpuFeatureFlags::PCID));
            assert!(f.flags.contains(CpuFeatureFlags::INVPCID));
        }
    }
}
