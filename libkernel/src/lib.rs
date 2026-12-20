//! # libkernel
//!
//! Architecture-independent kernel building blocks for operating systems.
//!
//! `libkernel` is a thin compatibility facade re-exporting the modular
//! `libkernel-*` workspace crates behind the traditional feature gates:
//!
//! - [`error`] — Unified kernel error types and POSIX errno mapping (`libkernel-core`).
//! - [`memory`] — Typed addresses, memory regions, page allocators,
//!   address-space management, and process VM (`libkernel-memory`, `libkernel-proc-vm`).
//! - [`sync`] — Async-aware spinlocks, mutexes, rwlocks, condvars, channels,
//!   and per-CPU storage *(feature `sync`, `libkernel-sync`)*.
//! - [`fs`] — VFS traits (`Filesystem`, `Inode`, `BlockDevice`), path
//!   manipulation, and filesystem drivers *(feature `fs`, `libkernel-vfs`,
//!   `libkernel-fs-*`)*.
//! - [`proc`] — Process identity types and Linux-compatible capabilities
//!   *(feature `proc`, `libkernel-proc`)*.
//! - [`arch`] — Architecture-specific paging support *(feature `paging`, `libkernel-arch`)*.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "paging")]
pub use libkernel_arch as arch;
pub use libkernel_core::{CpuOps, error};
#[cfg(feature = "fs")]
pub use libkernel_core::{driver, pod};
pub use libkernel_cpu::{arm64_sigframe, cpu_features, fault_recovery, fpu_state, partition, pkru};
pub use libkernel_pci as pci;
#[cfg(feature = "proc")]
pub use libkernel_proc as proc;
#[cfg(feature = "sync")]
pub use libkernel_sync as sync;

/// Virtual filesystem traits, path utilities, block helpers, and concrete
/// filesystem drivers.
#[cfg(feature = "fs")]
pub mod fs {
    pub use libkernel_vfs::*;

    /// Concrete filesystem implementations.
    pub mod filesystems {
        pub use libkernel_fs_ext4 as ext4;
        pub use libkernel_fs_fat32 as fat32;
        pub use libkernel_fs_squashfs as squashfs;
        pub use libkernel_fs_tmpfs as tmpfs;
    }
}

/// Memory management primitives and (with `proc_vm`) process virtual memory.
pub mod memory {
    pub use libkernel_memory::*;
    #[cfg(feature = "proc_vm")]
    pub use libkernel_proc_vm as proc_vm;
}

#[cfg(test)]
#[allow(missing_docs)]
pub mod test {
    pub use libkernel_core::test::MockCpuOps;
}
