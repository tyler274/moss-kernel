#![forbid(unsafe_code)]
// Re-export facade staged ahead of live PCIe MMIO/DMA wiring.
#![allow(unused_imports)]

//! Re-export facade for [`libkernel_rtl8126`].

pub use libkernel_rtl8126::*;
