//! Pure-safe `#![no_std]` LinuxKPI compatibility models for Moss driver shims.
//!
//! This crate isolates Linux kernel programming interface (LinuxKPI) contracts
//! from the core unsafe TCB:
//! - [`errno`]: negative errno values and `ERR_PTR` / `IS_ERR` range checks.
//! - [`gfp`]: `gfp_t` allocation flag validation.
//! - [`sync`]: `completion`, `mutex`, `rwlock`, and bounded `wait_queue` state machines.
//! - [`workqueue`]: bounded FIFO deferred-work queue with duplicate suppression and cancellation.
//! - [`dma`]: `dma_addr_t` alignment and bounded `sg_table` validation.
//! - [`mmio`]: `BAR` cache-mode and `io_remap_pfn_range` window bounds checks.
//! - [`chrdev`]: `dev_t` (`MKDEV`/`MAJOR`/`MINOR`), `miscdevice`, and `_IOC` encoding.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod chrdev;
pub mod dma;
pub mod errno;
pub mod gfp;
pub mod mmio;
pub mod sync;
pub mod workqueue;

#[cfg(kani)]
mod kani_proofs;
