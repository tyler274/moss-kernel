//! Bounds-checked memory-mapped I/O register windows.
//!
//! An [`MmioRegion`] names a range of device registers that the kernel has
//! mapped as device memory (uncached or write-combining). Once one exists,
//! drivers access registers with [`read`](MmioRegion::read) and
//! [`write`](MmioRegion::write), which check that each access is in bounds and
//! naturally aligned and then perform a single volatile load or store of the
//! register's width. No raw pointers reach driver code.
//!
//! Creating a region is the only `unsafe` step: the caller vouches for the
//! mapping. In Moss that is done once, in the kernel's `map_mmio` helpers,
//! right after the page tables are written.

use core::mem::{align_of, size_of};

use libkernel_core::error::{KernelError, Result};
use libkernel_memory::address::VA;

mod sealed {
    pub trait Sealed {}
    impl Sealed for u8 {}
    impl Sealed for u16 {}
    impl Sealed for u32 {}
    impl Sealed for u64 {}
}

/// Register widths that may be read or written through an [`MmioRegion`].
///
/// Sealed: device registers are accessed as 8-, 16-, 32- or 64-bit unsigned
/// integers, each as one bus transaction.
pub trait MmioValue: sealed::Sealed + Copy {}
impl MmioValue for u8 {}
impl MmioValue for u16 {}
impl MmioValue for u32 {}
impl MmioValue for u64 {}

/// A window of device registers mapped into the kernel address space.
///
/// Every access is checked against the window length and the register
/// width's natural alignment, so a bad offset is reported as
/// [`KernelError::InvalidValue`] instead of touching unrelated memory.
#[derive(Clone, Debug)]
pub struct MmioRegion {
    base: *mut u8,
    len: usize,
}

// SAFETY: `MmioRegion::new` / `from_ptr` require that `base..base + len` be
// mapped device memory (or unaliased exclusive memory in host tests) that is
// safe for unsynchronized volatile access across threads.
unsafe impl Send for MmioRegion {}
// SAFETY: Shared access only performs bounds- and alignment-checked volatile
// loads/stores through `base` per the constructor's safety contract.
unsafe impl Sync for MmioRegion {}

impl MmioRegion {
    /// Wraps an existing mapping of `len` bytes of device registers from a
    /// provenance-bearing pointer `base`.
    ///
    /// # Safety
    ///
    /// For as long as this region or any region derived from it exists:
    ///
    /// - `base..base + len` must stay mapped, valid for reads and writes, and
    ///   carry provenance covering all `len` bytes.
    /// - The range must be device memory, or memory that no other code
    ///   accesses concurrently. Volatile accesses through a shared region
    ///   are not synchronised, which is only sound for device registers.
    /// - No Rust reference may point into the range.
    pub const unsafe fn from_ptr(base: *mut u8, len: usize) -> Self {
        Self { base, len }
    }

    /// Wraps an existing mapping of `len` bytes of device registers at `base`.
    ///
    /// # Safety
    ///
    /// For as long as this region or any region derived from it exists:
    ///
    /// - `base..base + len` must stay mapped and readable and writable,
    ///   and `base` must carry exposed provenance for the whole range (an
    ///   integer address from a page-table mapping does).
    /// - The range must be device memory, or memory that no other code
    ///   accesses concurrently. Volatile accesses through a shared region
    ///   are not synchronised, which is only sound for device registers.
    /// - No Rust reference may point into the range.
    pub unsafe fn new(base: VA, len: usize) -> Self {
        // SAFETY: Forwarded preconditions from `MmioRegion::new`.
        unsafe { Self::from_ptr(core::ptr::with_exposed_provenance_mut(base.value()), len) }
    }

    /// Virtual address of the first register.
    #[inline]
    pub fn base(&self) -> VA {
        VA::from_value(self.base.addr())
    }

    /// Length of the window in bytes.
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the window is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the sub-window `offset..offset + len`.
    ///
    /// Fails if it does not lie entirely within this window.
    pub fn subregion(&self, offset: usize, len: usize) -> Result<Self> {
        let end = offset.checked_add(len).ok_or(KernelError::InvalidValue)?;
        if end > self.len {
            return Err(KernelError::InvalidValue);
        }
        // SAFETY: `offset..end` lies inside `self`, whose contract covers it.
        Ok(unsafe { Self::from_ptr(self.base.byte_add(offset), len) })
    }

    /// Checks that a `V` at `offset` lies inside the window and is aligned,
    /// and returns a provenance-preserving pointer to it.
    fn checked_ptr<V: MmioValue>(&self, offset: usize) -> Result<*mut V> {
        let end = offset
            .checked_add(size_of::<V>())
            .ok_or(KernelError::InvalidValue)?;
        let addr = self.base.addr().wrapping_add(offset);
        if end > self.len || !addr.is_multiple_of(align_of::<V>()) {
            return Err(KernelError::InvalidValue);
        }
        // SAFETY: `end <= self.len` guarantees `offset` stays within the
        // `self.len`-byte allocation referenced by `self.base`.
        Ok(unsafe { self.base.byte_add(offset).cast::<V>() })
    }

    /// Volatile load of the `V`-wide register at byte `offset`.
    ///
    /// Fails if the register is out of bounds or misaligned.
    #[inline]
    pub fn read<V: MmioValue>(&self, offset: usize) -> Result<V> {
        let ptr = self.checked_ptr::<V>(offset)?;
        // SAFETY: `checked_ptr` proved the access lies inside the window and
        // is aligned for `V`; `new`/`from_ptr`'s contract makes the window
        // mapped, valid for unsynchronised volatile access and free of Rust
        // references. `V` is a primitive integer, so every bit pattern is valid.
        Ok(unsafe { ptr.cast_const().read_volatile() })
    }

    /// Volatile store of `val` to the `V`-wide register at byte `offset`.
    ///
    /// Fails if the register is out of bounds or misaligned.
    #[inline]
    pub fn write<V: MmioValue>(&self, offset: usize, val: V) -> Result<()> {
        let ptr = self.checked_ptr::<V>(offset)?;
        // SAFETY: as in `read`; the window is writable by constructor contract.
        unsafe { ptr.write_volatile(val) };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Backs a region with ordinary memory; the tests are single-threaded,
    /// which satisfies the "no concurrent access" arm of `new`'s contract.
    fn region(buf: &mut [u64]) -> MmioRegion {
        // SAFETY: `buf` outlives every use in the test that created it, is
        // only reached through this region, and is accessed from one thread.
        unsafe { MmioRegion::from_ptr(buf.as_mut_ptr().cast(), size_of_val(buf)) }
    }

    #[test]
    fn reads_and_writes_each_width() {
        let mut backing = [0u64; 4];
        let r = region(&mut backing);
        r.write::<u64>(0, 0x1122_3344_5566_7788).unwrap();
        r.write::<u32>(8, 0xdead_beef).unwrap();
        r.write::<u16>(12, 0xcafe).unwrap();
        r.write::<u8>(14, 0x5a).unwrap();
        assert_eq!(r.read::<u64>(0).unwrap(), 0x1122_3344_5566_7788);
        assert_eq!(r.read::<u32>(8).unwrap(), 0xdead_beef);
        assert_eq!(r.read::<u16>(12).unwrap(), 0xcafe);
        assert_eq!(r.read::<u8>(14).unwrap(), 0x5a);
        assert_eq!(r.read::<u32>(4).unwrap(), 0x1122_3344);
    }

    #[test]
    fn rejects_out_of_bounds_and_misaligned() {
        let mut backing = [0u64; 2];
        let r = region(&mut backing);
        assert!(r.read::<u64>(8).is_ok());
        assert!(r.read::<u64>(16).is_err());
        assert!(r.read::<u32>(14).is_err());
        assert!(r.read::<u8>(16).is_err());
        assert!(r.read::<u32>(2).is_err());
        assert!(r.write::<u16>(1, 0).is_err());
        assert!(r.read::<u64>(usize::MAX - 3).is_err());
        assert_eq!(backing, [0, 0]);
    }

    #[test]
    fn subregion_is_bounded_and_offset() {
        let mut backing = [0u64; 4];
        let r = region(&mut backing);
        let sub = r.subregion(16, 16).unwrap();
        assert_eq!(sub.len(), 16);
        assert_eq!(sub.base().value(), r.base().value() + 16);
        sub.write::<u32>(0, 7).unwrap();
        assert_eq!(r.read::<u32>(16).unwrap(), 7);
        assert!(sub.read::<u64>(16).is_err());
        assert!(r.subregion(16, 17).is_err());
        assert!(r.subregion(usize::MAX, 2).is_err());
        assert!(r.subregion(32, 0).unwrap().is_empty());
    }
}
