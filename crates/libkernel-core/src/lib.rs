//! Core abstractions for the `libkernel` crate family.
//!
//! Provides unified kernel error types, POSIX errno mapping, CPU abstraction
//! traits (`CpuOps`), device descriptors, plain-old-data traits (`Pod`), and
//! base page-size geometry constants.

#![cfg_attr(not(test), no_std)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod driver;
pub mod error;
pub mod path;
#[cfg(feature = "alloc")]
pub mod pathbuf;
pub mod pod;

/// The system page size in bytes (4 KiB).
pub const PAGE_SIZE: usize = 4096;
/// The number of bits to shift to convert between byte offsets and page numbers.
pub const PAGE_SHIFT: usize = PAGE_SIZE.trailing_zeros() as usize;
/// Bitmask for extracting the within-page offset from an address.
pub const PAGE_MASK: usize = PAGE_SIZE - 1;

/// Trait abstracting the small set of CPU operations that the
/// architecture-independent kernel code requires.
///
/// Every concrete kernel target must provide an implementation of this trait.
/// The synchronisation primitives in `libkernel-sync` and the memory subsystem
/// in `libkernel-memory` are generic over `CpuOps`, which keeps these crates
/// portable while allowing the real kernel — and unit tests — to supply their
/// own implementations.
///
/// # Example (test mock)
///
/// ```
/// use libkernel_core::CpuOps;
///
/// struct MockCpu;
///
/// impl CpuOps for MockCpu {
///     type InterruptFlags = usize;
///     fn id() -> usize { 0 }
///     fn halt() -> ! { loop { core::hint::spin_loop() } }
///     fn disable_interrupts() -> usize { 0 }
///     fn restore_interrupt_state(_flags: usize) {}
///     fn enable_interrupts() {}
/// }
/// ```
pub trait CpuOps: 'static {
    /// The type of the register that contains the interrupt flag enable state.
    type InterruptFlags: Clone + Copy;

    /// Returns the ID of the currently executing core.
    fn id() -> usize;

    /// Halts the CPU indefinitely.
    fn halt() -> !;

    /// Disables all maskable interrupts on the current CPU core, returning the
    /// previous state prior to masking.
    fn disable_interrupts() -> Self::InterruptFlags;

    /// Restore the previous interrupt state obtained from `disable_interrupts`.
    fn restore_interrupt_state(flags: Self::InterruptFlags);

    /// Explicitly enables maskable interrupts on the current CPU core.
    fn enable_interrupts();
}

#[cfg(any(test, feature = "test-utils"))]
#[allow(missing_docs)]
pub mod test {
    use core::hint::spin_loop;

    use crate::CpuOps;

    /// A CPU mock object that can be used in unit-tests.
    pub struct MockCpuOps {}

    impl CpuOps for MockCpuOps {
        type InterruptFlags = usize;

        fn id() -> usize {
            0
        }

        fn halt() -> ! {
            loop {
                spin_loop();
            }
        }

        fn disable_interrupts() -> usize {
            0
        }

        fn restore_interrupt_state(_flags: usize) {}

        fn enable_interrupts() {}
    }
}
