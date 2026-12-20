//! Audited non-`Send`, `!Sync` FPU-guard token boundary for `moss-zfs-simd`.
//!
//! `moss-zfs-simd` is a standalone `#![no_std]` crate (used both by the
//! soft-float kernel and by the host `moss-zfs` CLI) that cannot depend
//! directly on the root-workspace `moss-ostd` crate. [`FpuGuardToken`] and
//! [`GuardedSimdAccel`] enforce the kernel FPU-guard contract in the type
//! system without adding workspace dependencies:
//!
//! - Both [`FpuGuardToken`] and [`GuardedSimdAccel`] carry
//!   `PhantomData<*mut ()>`, making them unconditionally `!Send` and `!Sync` so
//!   they cannot migrate across threads or CPUs.
//! - On `#![no_std]` kernel builds (without `feature = "std"`), acquiring an
//!   [`FpuGuardToken`] requires calling the audited
//!   [`FpuGuardToken::from_active_kernel_fpu_guard`] (or
//!   [`with_active_kernel_fpu`]) inside an active, preempt-disabled
//!   `KernelFpuGuard` (such as `moss_ostd::fpu_simd::KernelFpuGuard` or
//!   `libkernel_cpu::fpu_state::KernelFpuGuard`).
//! - [`GuardedSimdAccel::from_optional_guard`] fails closed to
//!   [`CpuSimdCaps::scalar()`] whenever `guard` is `None` (e.g. hard-IRQ
//!   context or failed FPU save).

use core::marker::PhantomData;

use crate::{
    CpuSimdCaps, aes_gcm_decrypt_simd, aes_gcm_encrypt_simd, blake3_hash_simd,
    blake3_keyed_hash_simd, fletcher4_byteswap_simd, fletcher4_native_simd, sha256_digest_simd,
    zio_checksum_blake3_byteswap_simd, zio_checksum_blake3_native_simd, zio_checksum_sha256_simd,
};

/// Non-`Send`, `!Sync` lifetime-scoped proof that kernel FPU/SIMD state is
/// currently guarded (or that execution is on a userspace host OS that manages
/// XSAVE/AVX-512 state across context switches).
pub struct FpuGuardToken<'a> {
    _marker: PhantomData<(&'a (), *mut ())>,
}

impl<'a> FpuGuardToken<'a> {
    /// Creates a token attesting that the caller holds an active,
    /// preempt-disabled kernel FPU guard for the entire lifetime `'a`.
    ///
    /// # Safety
    ///
    /// The caller must guarantee all of the following for the full lifetime
    /// `'a` of the returned token and any [`GuardedSimdAccel`] derived from it:
    /// 1. Execution is NOT in hard-IRQ or NMI context.
    /// 2. Preemption is disabled on the current CPU (no CPU migration).
    /// 3. Outer FPU/SIMD register state (`XSAVE`/`FXSAVE`) has been saved and
    ///    will be zeroized/restored before preemption is re-enabled.
    #[must_use]
    pub const unsafe fn from_active_kernel_fpu_guard() -> Self {
        Self {
            _marker: PhantomData,
        }
    }

    /// Creates a token for userspace host execution or tests where the host OS
    /// kernel transparently saves and restores FPU/SIMD state on preemption.
    #[cfg(any(test, feature = "std"))]
    #[must_use]
    pub const fn for_userspace_host() -> Self {
        Self {
            _marker: PhantomData,
        }
    }
}

/// Runs `f` with an [`FpuGuardToken`] attested by an active kernel FPU guard.
///
/// # Safety
///
/// Same preconditions as [`FpuGuardToken::from_active_kernel_fpu_guard`] for
/// the full duration of `f`.
#[inline]
pub unsafe fn with_active_kernel_fpu<R>(f: impl FnOnce(&FpuGuardToken<'_>) -> R) -> R {
    // SAFETY: Caller upholds all `FpuGuardToken::from_active_kernel_fpu_guard`
    // invariants for the full execution of `f`.
    let token = unsafe { FpuGuardToken::from_active_kernel_fpu_guard() };
    f(&token)
}

/// Runs `f` with a userspace/host [`FpuGuardToken`].
#[cfg(any(test, feature = "std"))]
#[inline]
pub fn with_host_fpu<R>(f: impl FnOnce(&FpuGuardToken<'_>) -> R) -> R {
    let token = FpuGuardToken::for_userspace_host();
    f(&token)
}

/// Lifetime-guarded, non-`Send`, `!Sync` [`moss_zfs::ZfsAccel`] backend.
///
/// Ties SIMD capability flags to an active [`FpuGuardToken`] borrow so the
/// backend cannot outlive the FPU-guard scope or cross CPU/thread boundaries.
#[derive(Debug, PartialEq, Eq)]
pub struct GuardedSimdAccel<'a> {
    caps: CpuSimdCaps,
    _guard: PhantomData<(&'a FpuGuardToken<'a>, *mut ())>,
}

impl<'a> GuardedSimdAccel<'a> {
    /// Constructs a guarded backend using `caps` bound to `guard`.
    #[must_use]
    pub const fn new(caps: CpuSimdCaps, _guard: &'a FpuGuardToken<'a>) -> Self {
        Self {
            caps,
            _guard: PhantomData,
        }
    }

    /// Probes CPU SIMD features at runtime and binds them to `guard`.
    #[must_use]
    pub fn detect(guard: &'a FpuGuardToken<'a>) -> Self {
        Self::new(CpuSimdCaps::detect(), guard)
    }

    /// Binds `caps` to `guard` when present, or fails closed to
    /// [`CpuSimdCaps::scalar()`] when `guard` is `None` (e.g. IRQ context or
    /// denied `KernelFpuGuard` acquisition).
    #[must_use]
    pub const fn from_optional_guard(
        caps: CpuSimdCaps,
        guard: Option<&'a FpuGuardToken<'a>>,
    ) -> Self {
        let effective = match guard {
            Some(_) => caps,
            None => CpuSimdCaps::scalar(),
        };
        Self {
            caps: effective,
            _guard: PhantomData,
        }
    }

    /// Constructs a portable scalar-only backend (always safe without a guard).
    #[must_use]
    pub const fn scalar() -> Self {
        Self {
            caps: CpuSimdCaps::scalar(),
            _guard: PhantomData,
        }
    }

    /// Returns the effective SIMD capability flags (always all-`false` if
    /// constructed without a guard).
    #[must_use]
    pub const fn caps(&self) -> CpuSimdCaps {
        self.caps
    }

    /// Returns `true` if any hardware SIMD path is enabled on this backend.
    #[must_use]
    pub const fn is_simd_enabled(&self) -> bool {
        self.caps.sse41_ssse3
            || self.caps.avx2
            || self.caps.avx512_full
            || self.caps.sha_ni
            || self.caps.aes_ni_pclmul
            || self.caps.vaes_avx512
    }
}

impl moss_zfs::ZfsAccel for GuardedSimdAccel<'_> {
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

#[cfg(test)]
mod tests {
    use super::*;

    // Zero-dependency compile-time proof that both `FpuGuardToken` and
    // `GuardedSimdAccel` are unconditionally `!Send` and `!Sync`.
    #[test]
    fn token_and_guarded_accel_are_not_send_and_not_sync() {
        struct Invalid;

        trait CheckNotSend<A> {
            fn assert_not_send() {}
        }
        impl<T: ?Sized> CheckNotSend<()> for T {}
        impl<T: ?Sized + Send> CheckNotSend<Invalid> for T {}

        trait CheckNotSync<A> {
            fn assert_not_sync() {}
        }
        impl<T: ?Sized> CheckNotSync<()> for T {}
        impl<T: ?Sized + Sync> CheckNotSync<Invalid> for T {}

        let _ = FpuGuardToken::<'_>::assert_not_send;
        let _ = FpuGuardToken::<'_>::assert_not_sync;
        let _ = GuardedSimdAccel::<'_>::assert_not_send;
        let _ = GuardedSimdAccel::<'_>::assert_not_sync;
    }

    #[test]
    fn optional_guard_fails_closed_to_scalar() {
        let full = CpuSimdCaps {
            sse41_ssse3: true,
            avx2: true,
            avx512_full: true,
            sha_ni: true,
            aes_ni_pclmul: true,
            vaes_avx512: true,
        };

        let unguarded = GuardedSimdAccel::from_optional_guard(full, None);
        assert_eq!(unguarded.caps(), CpuSimdCaps::scalar());
        assert!(!unguarded.is_simd_enabled());

        let scalar = GuardedSimdAccel::scalar();
        assert_eq!(scalar.caps(), CpuSimdCaps::scalar());
        assert!(!scalar.is_simd_enabled());

        with_host_fpu(|token| {
            let guarded = GuardedSimdAccel::from_optional_guard(full, Some(token));
            assert_eq!(guarded.caps(), full);
            assert!(guarded.is_simd_enabled());
        });
    }
}
