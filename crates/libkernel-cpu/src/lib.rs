//! Architecture-independent CPU feature masks, FPU/XSAVE state invariants,
//! and fault-recovery search helpers.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod arm64_sigframe;
pub mod cpu_features;
pub mod fault_recovery;
pub mod fpu_state;
pub mod partition;
pub mod pkru;

#[cfg(all(test, not(loom), not(miri)))]
mod proptest_tests;
