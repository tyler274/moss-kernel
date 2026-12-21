//! Offline Cyrene ATG tensor-site placement simulator, RAIDZ MDS cut-rank
//! verifier, and finite-dimensional certificate checker.
//!
//! # Non-TCB Guardrail
//!
//! This crate is strictly offline analysis tooling with **zero kernel TCB
//! impact**. It does not encode unrefereed preprints as trusted axioms: every
//! geometric and coding-theoretic property checked here is finite-dimensional,
//! deterministic integer arithmetic (`i64`/`i128` and `GF(2^8)`), cross-checked
//! directly against `moss_zfs::raidz` and mirrored in the starter Lean 4
//! certificate template at `formal/lean/AtgCyreneCertificate.lean`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cert;
pub mod cyrene;
pub mod raidz_cut_rank;

#[cfg(kani)]
mod kani_proofs;
