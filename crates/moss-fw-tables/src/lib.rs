//! Pure-safe, `no_std`, zero-allocation firmware table cursor and parsers.
//!
//! Provides a bounds-checked [`TableCursor`] plus overflow- and panic-free
//! parsers for:
//!
//! - ACPI tables ([`acpi`]): `RSDP`, `SDT` header, `RSDT`/`XSDT`, `MADT`,
//!   `MCFG`, `FADT`, `DMAR`, `IVRS`, and `TPM2`.
//! - Intel MultiProcessor specification tables ([`mp`]): `_MP_` floating
//!   pointer and `PCMP` configuration table.
//! - Xen/Firecracker PVH boot descriptors ([`pvh`]): `hvm_start_info`,
//!   `hvm_memmap_table_entry`, `hvm_modlist_entry`, and `MossBootKeyHandoff`.
//! - Flattened Device Tree blobs ([`fdt`]): DTB header, memory reservation
//!   entries, and structure block tokens.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod acpi;
pub mod cursor;
pub mod fdt;
pub mod mp;
pub mod pvh;

#[cfg(kani)]
mod kani_proofs;

pub use cursor::{TableCursor, TableError};
