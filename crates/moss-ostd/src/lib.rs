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
//! - [`mmio`] — bounds- and alignment-checked windows of memory-mapped device
//!   registers.
//! - [`extable`] — x86_64 Ring-0 loads that report `#PF`/`#GP` as `None`
//!   through the `.__moss_ex_table` exception-fixup section.
//!
//! Every `unsafe` block in this crate carries a `SAFETY:` comment, enforced by
//! `clippy::undocumented_unsafe_blocks` and `scripts/tcb-unsafe-audit.sh`.

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![warn(missing_docs)]

extern crate alloc;

pub mod dma;
#[cfg(target_arch = "x86_64")]
pub mod extable;
pub mod mmio;
