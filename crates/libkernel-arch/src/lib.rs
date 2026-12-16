//! Architecture-specific paging and memory-translation primitives.

#![cfg_attr(not(test), no_std)]
#![warn(missing_docs)]

pub mod arm64;
pub mod x86_64;
