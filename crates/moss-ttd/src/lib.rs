//! Host Time-Travel Debugging (`M7.7b`) engine for Moss:
//! - [`replay`]: `.mosstrace` (`MOSSTRC1`) & `moss-wire` mux loader, Pernosco
//!   `WriteIndex` queries (`history_of_addr`, `last_writer_before`), and
//!   forward/reverse deterministic stepping.
//! - [`rsp_server`]: GDB Remote Serial Protocol reverse server (`qSupported`,
//!   `bc`, `bs`, `Z2`..`Z4`, `g`/`p`/`m`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod replay;
pub mod rsp_server;

#[cfg(not(miri))]
#[cfg(test)]
mod proptest_tests;
