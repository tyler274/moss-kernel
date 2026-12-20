//! `moss-bhyve`: a one-process-per-VM userspace VMM for Moss `/dev/kvm`.
//!
//! Like bhyve under Capsicum, the process sets the VM up with full rights,
//! then narrows each descriptor it keeps and enters capability mode before
//! it runs any guest code. From then on it cannot open files, create
//! sockets or reach other processes, so a guest that compromises the VMM
//! gains only the descriptors and rights listed in [`policy`].
//!
//! This crate holds the parts that need no system calls: the guest image,
//! the serial port model, the sandbox policy and the escape probes. The
//! binary in `main.rs` drives `/dev/kvm` with them.

#![forbid(unsafe_code)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![warn(missing_docs)]

pub mod guest;
pub mod policy;
pub mod probe;
pub mod serial;
