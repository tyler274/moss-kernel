//! Synchronisation primitives for `no_std` kernel environments.
//!
//! All primitives are generic over [`CpuOps`](libkernel_core::CpuOps) so they
//! can disable/restore interrupts on the local core.

#![cfg_attr(not(any(test, loom)), no_std)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![warn(missing_docs)]

extern crate alloc;

#[cfg(all(test, loom))]
mod loom_tests;

#[cfg(all(test, not(loom), not(miri)))]
mod proptest_tests;

#[cfg(kani)]
mod kani_proofs;

pub mod condvar;
pub mod mpsc;
pub mod mutex;
pub mod once_lock;
pub mod per_cpu;
pub mod rwlock;
pub mod smp_cores;
pub mod spinlock;
mod sync_prim;
pub mod waker_set;
