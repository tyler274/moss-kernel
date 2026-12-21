//! Pure-safe `#![no_std]` redundancy voting and agreement primitives for
//! Moss-RT multi-computer fault tolerance (`RT-M8.2`):
//! - [`channel`]: redundant channel identifiers and healthy-channel masks.
//! - [`quorum`]: monotone `2oo3 -> 2oo2 -> 1oo1 -> FailSafe` degradation.
//! - [`exact`]: bitwise and BLAKE3-digest `2oo3` / `2oo2` voters.
//! - [`inexact`]: Mid-Value Select with sliding tolerance and persistence
//!   counters, plus the `COM/MON` comparator.
//! - [`consensus`]: Byzantine `OM(1)` for `N = 4` and signed `SM(1)` for `N = 3`.
//! - [`clock_sync`]: AS6802-style Fault-Tolerant Midpoint and clique detection
//!   (`RT-M8.3`).
//! - [`bus_guardian`]: per-channel arrival-window and byte-budget ingress
//!   policing that records faults for the voter (`RT-M8.3`).
//! - [`replica_ring`]: wait-free typed replica rings bridging `COM/MON`,
//!   `2oo3` TMR, and Byzantine `OM(1)` voting (`RT-M8`).
//!
//! Every transition and vote is a pure function of its inputs, so replicas
//! that see the same inputs reach the same decision. Nothing here talks to
//! hardware: interlocks, fabrics and signature schemes are supplied by callers.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod bus_guardian;
pub mod channel;
pub mod clock_sync;
pub mod consensus;
pub mod exact;
pub mod inexact;
pub mod quorum;
pub mod replica_ring;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, not(miri), not(loom)))]
mod proptest_tests;

#[cfg(loom)]
mod loom_tests;

/// Unified error type returned by `libkernel-ftmr` configuration and state machines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FtmrError {
    /// The quorum is latched in `FailSafe` and cannot be re-entered.
    FailSafeLatched,
    /// The channel is already a healthy member of the quorum.
    AlreadyHealthy,
    /// Reintegration evidence does not meet the configured policy.
    InsufficientEvidence,
    /// A voter configuration parameter is invalid (for example `persistence == 0`).
    InvalidConfig,
}
