//! Pure-safe `#![no_std]` performance profiling primitives for Moss:
//! - AMD Zen 5 `PerfMonV2`/`LBRv2`/`IBS`/`PQM` capability and MSR codecs (`pmu`),
//! - Linux `perf_event_open(2)` `#[repr(C)]` ABI descriptors (`abi`),
//! - Lock-free Loom-verified SPSC sample ring buffer and zero-alloc folded-stack /
//!   Perfetto JSON trace encoders (`ring`),
//! - `O(1)` atomic log2-bucket latency histogram with percentile queries (`hist`).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod abi;
pub mod hist;
pub mod pmu;
pub mod ring;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

#[cfg(all(test, not(target_os = "none"), not(loom), not(miri)))]
mod proptest_tests;

/// Error returned by pure-safe `libkernel-perf` encoders, decoders, and ring operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PerfError {
    /// A reserved or unsupported architectural bit was set.
    ReservedBitSet,
    /// An event selector, capability field, or size exceeded its valid range.
    InvalidValue,
    /// Sample or payload size exceeded the supported maximum or buffer capacity.
    BufferTooSmall,
    /// The SPSC sample ring buffer is full and the record was dropped.
    RingFull,
    /// A ring record header or length was malformed.
    CorruptRecord,
    /// PQM / IBS hardware reported an error or unavailable state.
    HardwareUnavailable,
    /// Arithmetic overflow occurred while scaling a sample or offset.
    Overflow,
}
