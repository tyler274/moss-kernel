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

pub mod aes_gcm;
pub mod blake3;
pub mod cpuid;
pub mod fletcher4;
pub mod sha256;
pub mod verify;

pub use aes_gcm::{aes_gcm_decrypt_simd, aes_gcm_encrypt_simd, plan_vaes_quad_blocks};
pub use blake3::{
    blake3_hash_simd, blake3_keyed_hash_simd, plan_blake3_16way_batches,
    zio_checksum_blake3_byteswap_simd, zio_checksum_blake3_native_simd,
};
pub use cpuid::{CpuSimdCaps, XCR0_AVX_MASK, XCR0_AVX512_MASK};
pub use fletcher4::{fletcher4_byteswap_simd, fletcher4_native_simd, reduce_fletcher4_8lanes};
pub use sha256::{sha256_digest_simd, zio_checksum_sha256_simd};
