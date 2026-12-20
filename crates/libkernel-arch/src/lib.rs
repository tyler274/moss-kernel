//! Architecture-specific paging and memory-translation primitives.

#![cfg_attr(not(any(test, loom)), no_std)]
#![warn(missing_docs)]

#[cfg(all(test, loom))]
mod loom_tests;

pub mod arm64;
pub mod paging_arch;
pub(crate) mod pg_ops;
pub mod x86_64;

pub use x86_64::{tsc, xsave};
