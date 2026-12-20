//! # moss-ostd
//!
//! The audited hardware-unsafe trusted computing base (TCB) for Moss.
//!
//! Each module wraps one category of hardware access behind a safe API whose
//! invariants are checked here, so drivers built on top of it can be written
//! without `unsafe`:
//!
//! - [`dma`] — physically contiguous, zeroed DMA buffers backed by the buddy
//!   frame allocator and reached through the kernel direct map.
//! - [`dma_typed`] — typestate DMA ownership wrappers and descriptor-ring
//!   index/ownership tracking.
//! - [`mmio`] — bounds- and alignment-checked windows of memory-mapped device
//!   registers.
//! - [`typed_io`] — compile-time permission- and bounds-checked register, MSR,
//!   port I/O, and counter abstractions.
//! - [`typed_frame`] — page-aligned, zeroed single frames typed as a `Pod` value.
//! - [`extable`] — x86_64 Ring-0 loads that report `#PF`/`#GP` as `None`
//!   through the `.__moss_ex_table` exception-fixup section.
//! - [`uaccess`] — pure-safe userspace range validation and trait-based
//!   sequential slice reader/writer over a mockable copy backend.
//! - [`fpu_simd`] — non-`Send`/`!Sync` RAII kernel FPU/SIMD section guard and
//!   [`simd_dispatch!`] macro requiring a scalar reference twin.
//!
//! Every `unsafe` block in this crate carries a `SAFETY:` comment, enforced by
//! `clippy::undocumented_unsafe_blocks` and `scripts/tcb-unsafe-audit.sh`.

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![warn(missing_docs)]

extern crate alloc;

#[doc(hidden)]
pub use libkernel_core as __core;
#[doc(hidden)]
pub use paste as __paste;

pub mod dma;
pub mod dma_typed;
#[cfg(target_arch = "x86_64")]
pub mod extable;
pub mod fpu_simd;
pub mod mmio;
pub mod typed_frame;
pub mod typed_io;
pub mod uaccess;
