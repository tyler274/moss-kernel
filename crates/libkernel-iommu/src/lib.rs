//! Pure-safe `#![no_std]` IOMMU protocol, table, ring, and domain state machines.
//!
//! Hardware MMIO access, coherent DMA page allocation, PCI configuration reads,
//! and locking remain in the kernel facade behind [`amd_vi::IommuPlatform`], so
//! the full controller and domain state machines run under host unit tests and
//! Miri Tree Borrows without hardware.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod amd_vi;
