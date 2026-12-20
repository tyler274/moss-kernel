//! Pure-safe KVM `pvclock` TSC frequency conversion and sanity checking.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// KVM `MSR_KVM_SYSTEM_TIME_NEW` MSR index.
pub const MSR_KVM_SYSTEM_TIME_NEW: u32 = 0x4B56_4D01;
/// CPUID `0x4000_0001` feature bit for `clocksource2`.
pub const KVM_FEATURE_CLOCKSOURCE2: u32 = 1 << 3;
/// Minimum accepted calibrated TSC frequency (10 MHz).
pub const MIN_SANE_TSC_HZ: u64 = 10_000_000;
/// Maximum accepted calibrated TSC frequency (100 GHz).
pub const MAX_SANE_TSC_HZ: u64 = 100_000_000_000;

/// Returns `true` if `hz` lies within [`MIN_SANE_TSC_HZ`]`..=`[`MAX_SANE_TSC_HZ`].
#[must_use]
pub const fn is_sane_tsc_hz(hz: u64) -> bool {
    hz >= MIN_SANE_TSC_HZ && hz <= MAX_SANE_TSC_HZ
}

/// Converts KVM pvclock `(tsc_to_system_mul, tsc_shift)` factors into a
/// calibrated TSC frequency in Hz, returning `None` for invalid, zero, or
/// out-of-range values.
#[must_use]
pub const fn pvclock_tsc_hz(mul: u32, shift: i8) -> Option<u64> {
    if mul == 0 || shift < -31 || shift > 31 {
        return None;
    }
    let hz_u128 = if shift >= 0 {
        ((1_000_000_000_u128 << 32) / (mul as u128)) >> (shift as u32)
    } else {
        ((1_000_000_000_u128 << 32) << ((-shift) as u32)) / (mul as u128)
    };
    if hz_u128 > u64::MAX as u128 {
        return None;
    }
    let hz = hz_u128 as u64;
    if is_sane_tsc_hz(hz) { Some(hz) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_typical_kvm_factors_and_rejects_bad_inputs() {
        // 2 GHz: 1 ns per 2 cycles => mul = 0.5 * 2^32 = 2^31, shift = 0
        assert_eq!(pvclock_tsc_hz(1 << 31, 0), Some(2_000_000_000));
        // 1 GHz: mul = 2^31, shift = 1 => (1e9 * 2^32 / 2^31) >> 1 = 1e9
        assert_eq!(pvclock_tsc_hz(1 << 31, 1), Some(1_000_000_000));
        // 4 GHz: mul = 2^31, shift = -1 => (1e9 * 2^32 << 1) / 2^31 = 4e9
        assert_eq!(pvclock_tsc_hz(1 << 31, -1), Some(4_000_000_000));
        assert_eq!(pvclock_tsc_hz(0, 0), None);
        assert_eq!(pvclock_tsc_hz(1, -32), None);
        assert_eq!(pvclock_tsc_hz(1, 32), None);
        assert_eq!(pvclock_tsc_hz(1, 0), None); // exceeds MAX_SANE_TSC_HZ
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_pvclock_tsc_hz_sane_and_panic_free() {
        let mul: u32 = kani::any();
        let shift: i8 = kani::any();
        if let Some(hz) = pvclock_tsc_hz(mul, shift) {
            assert!(is_sane_tsc_hz(hz));
        }
    }
}
