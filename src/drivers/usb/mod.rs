//! USB host controller and class drivers (`M6.8c`).
//!
//! Call [`xhci::probe_pci_xhci`] after `drivers::pci::probe_all` to enumerate
//! and initialize all PCI `0x0c0330` xHCI host controllers.

pub mod hidraw;
pub mod xhci;
