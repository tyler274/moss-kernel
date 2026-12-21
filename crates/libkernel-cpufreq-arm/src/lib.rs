//! Pure-safe `#![no_std]` ARM CPU frequency, DVFS, and Energy-Aware Scheduling
//! models matching Linux `v7.4` reference definitions:
//! - [`scmi`]: ARM SCMI v3.x/v4.x Performance Protocol (`0x13`) codec and domain state.
//! - [`cppc`]: ACPI CPPC FFH/PCC capabilities, controls, PCC header, and frequency conversion.
//! - [`amu`]: ARMv8.4 Activity Monitors Unit (AMU) sysreg encodings and FIE scale computation.
//! - [`em_eas`]: Energy Model cost/inefficiency calculation and EAS `delta_E` domain selection.
//! - [`apple_dvfs`]: Apple Silicon (`S5L8960X`, `T8103`, `T8112`) cluster DVFS register codecs.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod amu;
pub mod apple_dvfs;
pub mod cppc;
pub mod em_eas;
pub mod scmi;

#[cfg(kani)]
mod kani_proofs;
