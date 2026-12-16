//! Pure `#![no_std]` Invariant TSC capability decoding, `CPUID.0x15`/`0x16`/nominal
//! frequency calibration math (`cycles <-> nanoseconds` via overflow-safe `u128`
//! mul-div), and monotonic per-CPU warp-clamp helpers (zero `unsafe`).

use core::sync::atomic::{AtomicU64, Ordering};

/// Nanoseconds per second.
pub const NS_PER_SEC: u64 = 1_000_000_000;

/// Minimum accepted plausible TSC frequency (1 MHz).
pub const MIN_TSC_HZ: u64 = 1_000_000;

/// Maximum accepted plausible TSC frequency (20 GHz).
pub const MAX_TSC_HZ: u64 = 20_000_000_000;

/// Raw `CPUID.0x15` TSC / Core Crystal Clock leaf.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cpuid15Leaf {
    /// `EAX`: Denominator of `TSC / core crystal clock` ratio.
    pub denom_art: u32,
    /// `EBX`: Numerator of `TSC / core crystal clock` ratio.
    pub num_tsc: u32,
    /// `ECX`: Nominal core crystal clock frequency in Hz (`0` if unenumerated, common on AMD Zen).
    pub crystal_hz: u32,
}

/// Raw `CPUID.0x16` Processor Frequency Information leaf.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cpuid16Leaf {
    /// `EAX`: Processor base frequency in MHz (`0` if unenumerated).
    pub base_mhz: u32,
    /// `EBX`: Processor maximum frequency in MHz.
    pub max_mhz: u32,
    /// `ECX`: Bus/reference frequency in MHz.
    pub bus_mhz: u32,
}

/// Source used to calibrate the TSC frequency.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TscFreqSource {
    /// Derived from `CPUID.0x15` (`crystal_hz * num_tsc / denom_art`).
    Cpuid15Crystal,
    /// Derived from `CPUID.0x16` nominal base frequency (`base_mhz * 1_000_000`).
    Cpuid16Nominal,
    /// Derived from Zen 5 / firmware / timer fallback calibration in Hz.
    CalibratedFallback,
}

/// Decoded hardware TSC feature capabilities.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TscCapabilities {
    /// `CPUID.8000_0007H:EDX[8]`: TSC increments at a constant rate across C/P-states.
    pub invariant_tsc: bool,
    /// `CPUID.8000_0001H:EDX[27]`: `RDTSCP` instruction supported.
    pub rdtscp: bool,
    /// `CPUID.07H.0:ECX[22]`: `RDPID` instruction supported.
    pub rdpid: bool,
    /// `CPUID.01H:ECX[24]`: Local APIC TSC-deadline timer supported.
    pub tsc_deadline: bool,
    /// `CPUID.07H.0:EBX[1]`: `IA32_TSC_ADJUST` MSR supported.
    pub tsc_adjust: bool,
    /// `CPUID.06H:EAX[2]`: Always-Running APIC Timer (`ARAT`).
    pub arat: bool,
}

impl TscCapabilities {
    /// Decodes [`TscCapabilities`] from raw CPUID register values.
    #[inline]
    pub const fn from_cpuid(
        leaf1_ecx: u32,
        leaf6_eax: u32,
        leaf7_ebx: u32,
        leaf7_ecx: u32,
        ext1_edx: u32,
        ext7_edx: u32,
    ) -> Self {
        Self {
            invariant_tsc: (ext7_edx & (1 << 8)) != 0,
            rdtscp: (ext1_edx & (1 << 27)) != 0,
            rdpid: (leaf7_ecx & (1 << 22)) != 0,
            tsc_deadline: (leaf1_ecx & (1 << 24)) != 0,
            tsc_adjust: (leaf7_ebx & (1 << 1)) != 0,
            arat: (leaf6_eax & (1 << 2)) != 0,
        }
    }
}

/// Calibrated TSC frequency and source metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CalibratedTscFreq {
    /// Resolved TSC frequency in Hz (`MIN_TSC_HZ..=MAX_TSC_HZ`).
    pub freq_hz: u64,
    /// Calibration source that produced `freq_hz`.
    pub source: TscFreqSource,
}

/// Resolves TSC frequency in Hz from `CPUID.0x15`, `CPUID.0x16`, or an externally calibrated
/// Zen 5 nominal/fallback frequency, validating plausible architectural bounds (`1 MHz..=20 GHz`).
pub const fn resolve_tsc_frequency(
    leaf15: Cpuid15Leaf,
    leaf16: Cpuid16Leaf,
    fallback_hz: Option<u64>,
) -> Option<CalibratedTscFreq> {
    if leaf15.denom_art > 0 && leaf15.num_tsc > 0 && leaf15.crystal_hz > 0 {
        let num = (leaf15.crystal_hz as u128) * (leaf15.num_tsc as u128);
        let freq = num / (leaf15.denom_art as u128);
        if freq >= (MIN_TSC_HZ as u128) && freq <= (MAX_TSC_HZ as u128) {
            return Some(CalibratedTscFreq {
                freq_hz: freq as u64,
                source: TscFreqSource::Cpuid15Crystal,
            });
        }
    }

    if leaf16.base_mhz > 0 {
        let freq = (leaf16.base_mhz as u64).saturating_mul(1_000_000);
        if freq >= MIN_TSC_HZ && freq <= MAX_TSC_HZ {
            return Some(CalibratedTscFreq {
                freq_hz: freq,
                source: TscFreqSource::Cpuid16Nominal,
            });
        }
    }

    if let Some(hz) = fallback_hz
        && hz >= MIN_TSC_HZ
        && hz <= MAX_TSC_HZ
    {
        return Some(CalibratedTscFreq {
            freq_hz: hz,
            source: TscFreqSource::CalibratedFallback,
        });
    }

    None
}

/// Converts raw `cycles` to nanoseconds at `freq_hz` using exact `u128` mul-div.
///
/// Returns `None` if `freq_hz == 0` or the resulting nanoseconds exceed `u64::MAX`.
#[inline]
pub fn cycles_to_ns_checked(cycles: u64, freq_hz: u64) -> Option<u64> {
    if freq_hz == 0 {
        return None;
    }
    let ns = (u128::from(cycles) * u128::from(NS_PER_SEC)) / u128::from(freq_hz);
    u64::try_from(ns).ok()
}

/// Converts `cycles` to nanoseconds at `freq_hz`, saturating at `u64::MAX` on overflow and
/// returning `0` if `freq_hz == 0`.
#[inline]
pub const fn cycles_to_ns_sat(cycles: u64, freq_hz: u64) -> u64 {
    if freq_hz == 0 {
        return 0;
    }
    let ns = ((cycles as u128) * (NS_PER_SEC as u128)) / (freq_hz as u128);
    if ns > (u64::MAX as u128) {
        u64::MAX
    } else {
        ns as u64
    }
}

/// Converts nanoseconds to TSC cycles at `freq_hz` (rounding up when `round_up` is true).
///
/// Returns `None` if `freq_hz == 0`, `freq_hz > MAX_TSC_HZ`, or the cycle count exceeds `u64::MAX`.
#[inline]
pub fn ns_to_cycles_checked(ns: u64, freq_hz: u64, round_up: bool) -> Option<u64> {
    if freq_hz == 0 || freq_hz > MAX_TSC_HZ {
        return None;
    }
    let prod = u128::from(ns).checked_mul(u128::from(freq_hz))?;
    let adjusted = if round_up {
        prod.checked_add(u128::from(NS_PER_SEC - 1))?
    } else {
        prod
    };
    let cycles = adjusted / u128::from(NS_PER_SEC);
    u64::try_from(cycles).ok()
}

/// Output of clamping a raw per-CPU TSC reading against an anchor baseline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TscDeltaSample {
    /// Sanitized non-negative cycle delta relative to the anchor baseline.
    pub delta_cycles: u64,
    /// `true` if `raw_tsc < base_tsc` triggered a backward warp clamp to `0`.
    pub warped_backward: bool,
    /// `true` if delta exceeded `max_forward_cycles` and was clamped.
    pub clamped_forward: bool,
}

/// Clamps a raw per-CPU TSC reading against `base_tsc` and `max_forward_cycles`, rejecting
/// backward warps (`delta = 0`) and extreme forward hypervisor suspend/resume jumps.
#[inline]
pub const fn clamp_tsc_delta(
    raw_tsc: u64,
    base_tsc: u64,
    max_forward_cycles: u64,
) -> TscDeltaSample {
    if raw_tsc < base_tsc {
        return TscDeltaSample {
            delta_cycles: 0,
            warped_backward: true,
            clamped_forward: false,
        };
    }
    let diff = raw_tsc - base_tsc;
    if diff > max_forward_cycles {
        TscDeltaSample {
            delta_cycles: max_forward_cycles,
            warped_backward: false,
            clamped_forward: true,
        }
    } else {
        TscDeltaSample {
            delta_cycles: diff,
            warped_backward: false,
            clamped_forward: false,
        }
    }
}

/// Clamps a candidate nanosecond timestamp against the previous monotonic reading.
#[inline]
pub const fn clamp_monotonic_ns(candidate_ns: u64, prev_ns: u64) -> u64 {
    if candidate_ns > prev_ns {
        candidate_ns
    } else {
        prev_ns
    }
}

/// Lock-free monotonic timestamp barrier shared across CPUs to prevent cross-core TSC skew from
/// producing non-monotonic `CLOCK_MONOTONIC` readings.
#[derive(Debug, Default)]
pub struct MonotonicClockGuard {
    last_ns: AtomicU64,
}

impl MonotonicClockGuard {
    /// Creates a new monotonic clock barrier starting at `initial_ns`.
    #[inline]
    pub const fn new(initial_ns: u64) -> Self {
        Self {
            last_ns: AtomicU64::new(initial_ns),
        }
    }

    /// Reads the latest committed monotonic nanosecond timestamp.
    #[inline]
    pub fn last_ns(&self) -> u64 {
        self.last_ns.load(Ordering::Acquire)
    }

    /// Advances the global monotonic barrier to `max(last_ns, candidate_ns)` and returns it.
    #[inline]
    pub fn advance_ns(&self, candidate_ns: u64) -> u64 {
        let prev = self.last_ns.fetch_max(candidate_ns, Ordering::AcqRel);
        clamp_monotonic_ns(candidate_ns, prev)
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_resolve_tsc_frequency_and_zero_safe_conversion() {
        let base_mhz: u32 = kani::any();
        let fallback_hz: Option<u64> = if kani::any() { Some(kani::any()) } else { None };
        let l15 = Cpuid15Leaf {
            denom_art: 0,
            num_tsc: 0,
            crystal_hz: 0,
        };
        let l16 = Cpuid16Leaf {
            base_mhz,
            max_mhz: base_mhz,
            bus_mhz: 100,
        };
        if let Some(cal) = resolve_tsc_frequency(l15, l16, fallback_hz) {
            assert!(cal.freq_hz >= MIN_TSC_HZ && cal.freq_hz <= MAX_TSC_HZ);
            assert_eq!(cycles_to_ns_checked(0, cal.freq_hz), Some(0));
            assert_eq!(ns_to_cycles_checked(0, cal.freq_hz, false), Some(0));
        }

        // Zero-frequency calls never divide-by-zero or panic.
        let any_cycles: u64 = kani::any();
        let any_ns: u64 = kani::any();
        assert_eq!(cycles_to_ns_checked(any_cycles, 0), None);
        assert_eq!(cycles_to_ns_sat(any_cycles, 0), 0);
        assert_eq!(ns_to_cycles_checked(any_ns, 0, true), None);

        // Monotonic nanosecond barrier never regresses.
        let a: u64 = kani::any();
        let b: u64 = kani::any();
        let m = clamp_monotonic_ns(a, b);
        assert!(m >= a && m >= b);
    }

    #[kani::proof]
    fn kani_warp_clamp_never_underflows_or_exceeds_cap() {
        let raw: u64 = kani::any();
        let base: u64 = kani::any();
        let max_fwd: u64 = kani::any();
        let sample = clamp_tsc_delta(raw, base, max_fwd);
        assert!(sample.delta_cycles <= max_fwd);
        if raw < base {
            assert_eq!(sample.delta_cycles, 0);
            assert!(sample.warped_backward);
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
        fn proptest_cycles_to_ns_monotone_and_roundtrips_within_one_cycle(
            c1 in 0u64..(1u64 << 50),
            delta in 0u64..(1u64 << 40),
            freq in MIN_TSC_HZ..=MAX_TSC_HZ,
        ) {
            let c2 = c1 + delta;
            let ns1 = cycles_to_ns_checked(c1, freq).expect("50-bit cycles never overflow u64 ns");
            let ns2 = cycles_to_ns_checked(c2, freq).expect("bounded sum never overflows u64 ns");
            prop_assert!(ns1 <= ns2);

            if let Some(back_ceil) = ns_to_cycles_checked(ns1, freq, true) {
                // Due to integer division floor on ns1, back_ceil <= c1 + ceil(freq/NS_PER_SEC).
                let max_step = (freq / NS_PER_SEC) + 1;
                prop_assert!(back_ceil <= c1.saturating_add(max_step));
            }
        }

        #[test]
        fn proptest_monotonic_clock_guard_non_decreasing(samples in proptest::collection::vec(any::<u64>(), 1..64)) {
            let guard = MonotonicClockGuard::new(0);
            let mut prev = 0u64;
            for s in samples {
                let out = guard.advance_ns(s);
                prop_assert!(out >= prev);
                prop_assert!(out >= s);
                prev = out;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zen5_cpuid16_fallback_resolution_when_cpuid15_crystal_zero() {
        // Real AMD Zen 5 pattern: CPUID.0x15 reports crystal_hz = 0, CPUID.0x16 reports 4300 MHz.
        let l15 = Cpuid15Leaf {
            denom_art: 0,
            num_tsc: 0,
            crystal_hz: 0,
        };
        let l16 = Cpuid16Leaf {
            base_mhz: 4300,
            max_mhz: 5700,
            bus_mhz: 100,
        };
        let resolved = resolve_tsc_frequency(l15, l16, Some(4_300_000_000)).unwrap();
        assert_eq!(resolved.freq_hz, 4_300_000_000);
        assert_eq!(resolved.source, TscFreqSource::Cpuid16Nominal);
    }

    #[test]
    fn cpuid15_crystal_calculation_and_conversion() {
        let l15 = Cpuid15Leaf {
            denom_art: 2,
            num_tsc: 344,
            crystal_hz: 25_000_000,
        };
        let resolved = resolve_tsc_frequency(l15, Cpuid16Leaf::default(), None).unwrap();
        assert_eq!(resolved.freq_hz, 4_300_000_000);
        assert_eq!(resolved.source, TscFreqSource::Cpuid15Crystal);
        assert_eq!(
            cycles_to_ns_checked(4_300_000_000, resolved.freq_hz),
            Some(NS_PER_SEC)
        );
        assert_eq!(
            ns_to_cycles_checked(NS_PER_SEC, resolved.freq_hz, false),
            Some(4_300_000_000)
        );
    }

    #[test]
    fn warp_clamp_handles_backward_skew_and_forward_jump() {
        let back = clamp_tsc_delta(995, 1000, 10_000);
        assert!(back.warped_backward);
        assert_eq!(back.delta_cycles, 0);

        let jump = clamp_tsc_delta(50_000, 1000, 10_000);
        assert!(jump.clamped_forward);
        assert_eq!(jump.delta_cycles, 10_000);

        let guard = MonotonicClockGuard::new(500);
        assert_eq!(guard.advance_ns(420), 500);
        assert_eq!(guard.advance_ns(750), 750);
    }
}
