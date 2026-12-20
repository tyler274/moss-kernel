//! Memory management primitives.
//!
//! This crate contains the core building blocks for kernel memory management:
//! typed addresses, memory regions, page frame tracking, page allocators,
//! address-space abstractions, and kernel buffers.
//!
//! The always-available submodules ([`address`], [`page`], [`region`]) require
//! no features. Higher-level subsystems are gated behind their respective
//! feature flags.

#![cfg_attr(not(any(test, loom)), no_std)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![warn(missing_docs)]

#[cfg(any(feature = "alloc", feature = "kbuf", test))]
extern crate alloc;

#[cfg(all(test, loom, feature = "all"))]
mod loom_tests;

pub mod address;
#[cfg(feature = "address_space")]
pub mod address_space;
#[cfg(feature = "alloc")]
pub mod allocators;
#[cfg(feature = "alloc")]
pub mod asi_secret;
#[cfg(feature = "alloc")]
pub mod claimed_page;
#[cfg(feature = "kbuf")]
pub mod kbuf;
#[cfg(feature = "alloc")]
pub mod kva_arena;
pub mod page;
#[cfg(feature = "paging")]
pub mod paging;
pub mod region;

pub use libkernel_core::{PAGE_MASK, PAGE_SHIFT, PAGE_SIZE};
