//! Pure `#![no_std]` runtime x86_64 CPUID + `XGETBV` (`OSXSAVE`) SIMD feature detection.
//!
//! Never assumes SIMD support at compile time: callers probe `CpuSimdCaps::detect()`
//! at runtime and fall back to portable `#![forbid(unsafe_code)]` scalar `moss-zfs`
//! implementations whenever a feature or OS XSAVE state bit is absent.

/// Runtime-detected x86_64 SIMD & cryptographic ISA capabilities.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuSimdCaps {
    /// SSE4.1 + SSSE3 (required for SHA-NI and 128-bit AES-NI/PCLMULQDQ).
    pub sse41_ssse3: bool,
    /// AVX2 (requires `OSXSAVE` + `XCR0[2:1] == 0b11`).
    pub avx2: bool,
    /// AVX-512F + DQ + BW + VL (requires `OSXSAVE` + `XCR0[7:5,2:1] == 0xe6`).
    pub avx512_full: bool,
    /// Hardware SHA-256 instructions (`SHA_NI` + `SSE4.1` + `SSSE3`).
    pub sha_ni: bool,
    /// 128-bit `AES-NI` + `PCLMULQDQ` + `SSE4.1` + `SSSE3`.
    pub aes_ni_pclmul: bool,
    /// 512-bit `VAES` + `VPCLMULQDQ` + `AVX-512F/VL/BW/DQ`.
    pub vaes_avx512: bool,
}

/// Required `XCR0` bits for XMM + YMM state (`XCR0.SSE | XCR0.AVX`).
pub const XCR0_AVX_MASK: u64 = 0x06;

/// Required `XCR0` bits for AVX-512 state (`XCR0.SSE | XCR0.AVX | XCR0.OPMASK | XCR0.ZMM_Hi256 | XCR0.Hi16_ZMM`).
pub const XCR0_AVX512_MASK: u64 = 0xe6;

impl CpuSimdCaps {
    /// Pure, Kani-verifiable decoder from raw `CPUID` leaf 0/1/7 registers and `XCR0`.
    #[must_use]
    pub const fn from_raw_cpuid(
        max_leaf: u32,
        leaf1_ecx: u32,
        leaf7_ebx: u32,
        leaf7_ecx: u32,
        xcr0: u64,
    ) -> Self {
        if max_leaf < 1 {
            return Self::scalar();
        }
        let ssse3 = (leaf1_ecx & (1 << 9)) != 0;
        let sse41 = (leaf1_ecx & (1 << 19)) != 0;
        let pclmul = (leaf1_ecx & (1 << 1)) != 0;
        let aes = (leaf1_ecx & (1 << 25)) != 0;
        let osxsave = (leaf1_ecx & (1 << 27)) != 0;
        let avx = (leaf1_ecx & (1 << 28)) != 0;

        let sse41_ssse3 = ssse3 && sse41;
        let aes_ni_pclmul = sse41_ssse3 && aes && pclmul;

        let xmm_ymm_ok = osxsave && avx && ((xcr0 & XCR0_AVX_MASK) == XCR0_AVX_MASK);
        let zmm_ok = osxsave && avx && ((xcr0 & XCR0_AVX512_MASK) == XCR0_AVX512_MASK);

        if max_leaf < 7 {
            return Self {
                sse41_ssse3,
                avx2: false,
                avx512_full: false,
                sha_ni: false,
                aes_ni_pclmul,
                vaes_avx512: false,
            };
        }

        let avx2_bit = (leaf7_ebx & (1 << 5)) != 0;
        let avx512f = (leaf7_ebx & (1 << 16)) != 0;
        let avx512dq = (leaf7_ebx & (1 << 17)) != 0;
        let sha_bit = (leaf7_ebx & (1 << 29)) != 0;
        let avx512bw = (leaf7_ebx & (1 << 30)) != 0;
        let avx512vl = (leaf7_ebx & (1 << 31)) != 0;

        let vaes_bit = (leaf7_ecx & (1 << 9)) != 0;
        let vpclmul_bit = (leaf7_ecx & (1 << 10)) != 0;

        let avx2 = xmm_ymm_ok && avx2_bit;
        let avx512_full = zmm_ok && avx512f && avx512dq && avx512bw && avx512vl;
        let sha_ni = sse41_ssse3 && sha_bit;
        let vaes_avx512 = avx512_full && aes_ni_pclmul && vaes_bit && vpclmul_bit;

        Self {
            sse41_ssse3,
            avx2,
            avx512_full,
            sha_ni,
            aes_ni_pclmul,
            vaes_avx512,
        }
    }

    /// Empty capabilities (forces portable scalar fallbacks everywhere).
    #[must_use]
    pub const fn scalar() -> Self {
        Self {
            sse41_ssse3: false,
            avx2: false,
            avx512_full: false,
            sha_ni: false,
            aes_ni_pclmul: false,
            vaes_avx512: false,
        }
    }

    /// Detect the current CPU's SIMD capabilities at runtime via `CPUID` + `XGETBV`.
    ///
    /// On non-`x86_64` architectures (such as `aarch64`), returns [`Self::scalar()`].
    #[must_use]
    pub fn detect() -> Self {
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: `CPUID` is architecturally guaranteed on all x86_64 CPUs.
            // `XGETBV(0)` is only executed when `CPUID.01H:ECX[27]` (`OSXSAVE`) is set.
            unsafe {
                let leaf0 = core::arch::x86_64::__cpuid(0);
                if leaf0.eax < 1 {
                    return Self::scalar();
                }
                let leaf1 = core::arch::x86_64::__cpuid(1);
                let osxsave = (leaf1.ecx & (1 << 27)) != 0;
                let xcr0 = if osxsave { xgetbv0() } else { 0 };
                let (leaf7_ebx, leaf7_ecx) = if leaf0.eax >= 7 {
                    let leaf7 = core::arch::x86_64::__cpuid_count(7, 0);
                    (leaf7.ebx, leaf7.ecx)
                } else {
                    (0, 0)
                };
                Self::from_raw_cpuid(leaf0.eax, leaf1.ecx, leaf7_ebx, leaf7_ecx, xcr0)
            }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            Self::scalar()
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn xgetbv0() -> u64 {
    let eax: u32;
    let edx: u32;
    // SAFETY: Caller has verified `CPUID.01H:ECX[27]` (`OSXSAVE`) is set.
    unsafe {
        core::arch::asm!(
            "xgetbv",
            in("ecx") 0u32,
            lateout("eax") eax,
            lateout("edx") edx,
            options(nomem, nostack, preserves_flags),
        );
    }
    (u64::from(edx) << 32) | u64::from(eax)
}
