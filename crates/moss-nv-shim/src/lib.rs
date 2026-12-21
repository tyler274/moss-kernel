//! Pure-safe `#![no_std]` NVIDIA open-gpu-kernel-modules shim ABI and state models.
//!
//! Keeps `nvidia-uvm`, `nvidia-drm` PRIME `dma-buf`, `/proc/driver/nvidia/*`,
//! and `nv_state_t` LinuxKPI contracts isolated from the core unsafe TCB:
//! - [`uvm`]: `/dev/nvidia-uvm` UAPI structs, ioctl numbers, and VA range state machine.
//! - [`prime`]: `nvidia-drm` PRIME `dma-buf` import/export validation and refcount lifecycle.
//! - [`procfs`]: `/proc/driver/nvidia/*` path parsing and zero-alloc text formatters.
//! - [`nv_state`]: PCI identity and `BAR0`/`BAR1` LinuxKPI window validation.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod nv_state;
pub mod prime;
pub mod procfs;
pub mod uvm;

#[cfg(kani)]
mod kani_proofs;
