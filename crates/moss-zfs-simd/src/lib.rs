//! `moss-zfs-simd` — Runtime-dispatched x86_64 Zen 5 hardware SIMD & crypto
//! acceleration for `moss-zfs`.
//!
//! Keeps `moss-zfs` 100% `#![forbid(unsafe_code)]` while isolating x86_64 SIMD
//! intrinsics behind runtime `CPUID` + `XGETBV` (`OSXSAVE`) gating with exact
//! bit-for-bit scalar fallbacks:
//! - **`AVX-512F`** 8-lane OpenZFS Fletcher-4 (native & byteswapped)
//! - **`SHA-NI`** hardware SHA-256 & `ZIO_CHECKSUM_SHA256`
//! - **`AVX-512F`** 16-way parallel chunk compression BLAKE3 (unkeyed & keyed OpenZFS)
//! - **`VAES`/`AES-NI` + `PCLMULQDQ`** AES-256-GCM authenticated encryption (fail-closed)
//!
//! **Kernel safety contract**: In soft-float kernel builds (`x86_64-unknown-none`),
//! callers MUST hold a preempt-disabled `KernelFpuGuard` (saving/restoring XSAVE
//! state and zeroizing ZMM registers on drop) before invoking any SIMD-enabled path,
//! or pass [`CpuSimdCaps::scalar()`] when inside IRQ context.

#![no_std]
#![deny(clippy::undocumented_unsafe_blocks)]

pub mod aes_gcm;
pub mod blake3;
pub mod cpuid;
pub mod fletcher4;
pub mod fpu_guard;
pub mod sha256;
pub mod verify;

pub use aes_gcm::{aes_gcm_decrypt_simd, aes_gcm_encrypt_simd, plan_vaes_quad_blocks};
pub use blake3::{
    blake3_hash_simd, blake3_keyed_hash_simd, plan_blake3_16way_batches,
    zio_checksum_blake3_byteswap_simd, zio_checksum_blake3_native_simd,
};
pub use cpuid::{CpuSimdCaps, XCR0_AVX_MASK, XCR0_AVX512_MASK};
pub use fletcher4::{fletcher4_byteswap_simd, fletcher4_native_simd, reduce_fletcher4_8lanes};
#[cfg(any(test, feature = "std"))]
pub use fpu_guard::with_host_fpu;
pub use fpu_guard::{FpuGuardToken, GuardedSimdAccel, with_active_kernel_fpu};
pub use sha256::{sha256_digest_simd, zio_checksum_sha256_simd};

/// Hardware-accelerated [`moss_zfs::ZfsAccel`] backend backed by runtime-probed
/// `CPUID` + `XGETBV` capabilities ([`CpuSimdCaps`]).
///
/// Soft-float kernel callers MUST bind execution to an active
/// [`FpuGuardToken`] via [`Self::with_guard`] or fail closed to scalar via
/// [`Self::with_optional_guard`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SimdAccel {
    caps: CpuSimdCaps,
}

impl SimdAccel {
    /// Probe the current CPU's SIMD features at runtime via `CPUID` + `XGETBV`.
    #[must_use]
    pub fn detect() -> Self {
        Self {
            caps: CpuSimdCaps::detect(),
        }
    }

    /// Construct a backend with explicit capabilities (e.g. [`CpuSimdCaps::scalar()`] in IRQ context).
    #[must_use]
    pub const fn new(caps: CpuSimdCaps) -> Self {
        Self { caps }
    }

    /// Portable scalar-only backend (safe in IRQ / no-FPU context).
    #[must_use]
    pub const fn scalar() -> Self {
        Self {
            caps: CpuSimdCaps::scalar(),
        }
    }

    /// Active CPU SIMD capability flags.
    #[must_use]
    pub const fn caps(self) -> CpuSimdCaps {
        self.caps
    }

    /// Binds this backend to an active [`FpuGuardToken`] lifetime scope.
    #[must_use]
    pub const fn with_guard<'a>(self, guard: &'a FpuGuardToken<'a>) -> GuardedSimdAccel<'a> {
        GuardedSimdAccel::new(self.caps, guard)
    }

    /// Binds this backend to `guard` when present, or fails closed to scalar
    /// execution when `guard` is `None`.
    #[must_use]
    pub const fn with_optional_guard<'a>(
        self,
        guard: Option<&'a FpuGuardToken<'a>>,
    ) -> GuardedSimdAccel<'a> {
        GuardedSimdAccel::from_optional_guard(self.caps, guard)
    }
}

impl moss_zfs::ZfsAccel for SimdAccel {
    fn fletcher4_native(&self, data: &[u8]) -> Result<moss_zfs::ZioCksum, moss_zfs::ZfsError> {
        fletcher4_native_simd(data, self.caps)
    }

    fn fletcher4_byteswap(&self, data: &[u8]) -> Result<moss_zfs::ZioCksum, moss_zfs::ZfsError> {
        fletcher4_byteswap_simd(data, self.caps)
    }

    fn sha256_digest(&self, data: &[u8]) -> [u8; 32] {
        sha256_digest_simd(data, self.caps)
    }

    fn zio_checksum_sha256(&self, data: &[u8]) -> moss_zfs::ZioCksum {
        zio_checksum_sha256_simd(data, self.caps)
    }

    fn blake3_hash(&self, data: &[u8]) -> [u8; 32] {
        blake3_hash_simd(data, self.caps)
    }

    fn blake3_keyed_hash(&self, key: &[u8; 32], data: &[u8]) -> [u8; 32] {
        blake3_keyed_hash_simd(key, data, self.caps)
    }

    fn zio_checksum_blake3_native(&self, salt: &[u8; 32], data: &[u8]) -> moss_zfs::ZioCksum {
        zio_checksum_blake3_native_simd(salt, data, self.caps)
    }

    fn zio_checksum_blake3_byteswap(&self, salt: &[u8; 32], data: &[u8]) -> moss_zfs::ZioCksum {
        zio_checksum_blake3_byteswap_simd(salt, data, self.caps)
    }

    fn aes_gcm_encrypt(
        &self,
        key: &[u8],
        iv: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
        ciphertext_out: &mut [u8],
    ) -> Result<[u8; 16], moss_zfs::ZfsError> {
        aes_gcm_encrypt_simd(key, iv, aad, plaintext, ciphertext_out, self.caps)
    }

    fn aes_gcm_decrypt(
        &self,
        key: &[u8],
        iv: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; 16],
        plaintext_out: &mut [u8],
    ) -> Result<(), moss_zfs::ZfsError> {
        aes_gcm_decrypt_simd(key, iv, aad, ciphertext, tag, plaintext_out, self.caps)
    }
}
