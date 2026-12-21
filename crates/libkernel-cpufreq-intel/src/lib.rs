//! Pure-safe `#![no_std]` Intel CPU frequency scaling and Thread Director
//! primitives for Moss (`M6.10` / `DAB-530`):
//! - [`hwp`]: Intel Hardware P-States (`HWP`) MSR encoders, decoders, and capability parsing.
//! - [`itmt`]: Intel Turbo Boost Max Technology 3.0 (`ITMT`) core priority ranking.
//! - [`hfi`]: Intel Hardware Feedback Interface (`HFI`) and Thread Director table parser.
//! - [`thermal`]: Core/package thermal MSRs and Local APIC thermal LVT helpers.
//! - [`snapshot`]: Wait-free double-buffered atomic HFI snapshot table.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod hfi;
pub mod hwp;
pub mod itmt;
pub mod snapshot;
pub mod thermal;

#[cfg(kani)]
mod kani_proofs;

#[cfg(loom)]
mod loom_tests;
