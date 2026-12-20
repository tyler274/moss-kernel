//! Kernel and user address-space management.
//!
//! Available with the `address_space` feature, independently of process VMAs
//! and filesystems.

use alloc::vec::Vec;
use core::{ops::DerefMut, ptr::NonNull, slice};

use crate::{
    address::VA,
    page::PageFrame,
    paging::permissions::PtePermissions,
    region::{PhysMemoryRegion, VirtMemoryRegion},
};
use libkernel_core::{CpuOps, error::Result};
use libkernel_sync::spinlock::SpinLockIrq;

#[cfg(any(test, feature = "test-utils"))]
enum MappedRegionInner {
    Raw { ptr: NonNull<u8>, len: usize },
    Owned(alloc::boxed::Box<[u8]>),
}

/// Handle to a contiguous region of normal read/write memory mapped into the
/// kernel address space.
///
/// Immutable borrows expose read-only byte slices; mutable borrows expose
/// exclusive read/write byte slices so callers can wrap concurrent access in a
/// synchronization primitive such as [`SpinLockIrq`].
pub struct MappedRegion {
    #[cfg(not(any(test, feature = "test-utils")))]
    ptr: NonNull<u8>,
    #[cfg(not(any(test, feature = "test-utils")))]
    len: usize,
    #[cfg(any(test, feature = "test-utils"))]
    inner: MappedRegionInner,
}

// SAFETY: `MappedRegion` represents exclusively owned normal kernel memory;
// moving it across threads transfers that ownership without creating aliases.
unsafe impl Send for MappedRegion {}
// SAFETY: `&MappedRegion` exposes only shared immutable reads via `as_slice`;
// all writes require `&mut MappedRegion`, preventing data races.
unsafe impl Sync for MappedRegion {}

impl MappedRegion {
    /// Creates a `MappedRegion` from a provenance-preserving pointer and length.
    ///
    /// # Safety
    ///
    /// The caller must guarantee that:
    /// 1. `[ptr, ptr + len)` refers to a single contiguous allocation or mapped
    ///    normal-memory region that stays valid for the lifetime of this value.
    /// 2. All `len` bytes are initialized and readable/writable as `u8`.
    /// 3. No other reference aliases the memory while this handle exists.
    pub unsafe fn from_raw_parts(ptr: NonNull<u8>, len: usize) -> Self {
        #[cfg(not(any(test, feature = "test-utils")))]
        {
            Self { ptr, len }
        }
        #[cfg(any(test, feature = "test-utils"))]
        {
            Self {
                inner: MappedRegionInner::Raw { ptr, len },
            }
        }
    }

    /// Creates a heap-backed zeroed `MappedRegion` for host tests so callers
    /// can test safe abstractions without `unsafe` or leaks.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn from_zeroed_for_test(len: usize) -> Self {
        let backing = alloc::vec![0u8; len].into_boxed_slice();
        Self {
            inner: MappedRegionInner::Owned(backing),
        }
    }

    /// Creates a `MappedRegion` from an already-mapped kernel virtual base
    /// address and byte length, returning `None` if `base` is null.
    ///
    /// # Safety
    ///
    /// The caller must guarantee that `[base, base + len)` is mapped as
    /// initialized, readable/writable normal kernel memory for the lifetime of
    /// this value and is not aliased by any other reference.
    pub unsafe fn from_mapped(base: VA, len: usize) -> Option<Self> {
        let ptr = NonNull::new(base.as_ptr_mut().cast::<u8>())?;
        // SAFETY: Forwarded preconditions from `from_mapped`.
        Some(unsafe { Self::from_raw_parts(ptr, len) })
    }

    /// Returns the length of the mapped region in bytes.
    pub fn len(&self) -> usize {
        #[cfg(not(any(test, feature = "test-utils")))]
        {
            self.len
        }
        #[cfg(any(test, feature = "test-utils"))]
        match &self.inner {
            MappedRegionInner::Raw { len, .. } => *len,
            MappedRegionInner::Owned(b) => b.len(),
        }
    }

    /// Returns `true` if the mapped region has zero length.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns a shared byte slice covering the mapped region.
    pub fn as_slice(&self) -> &[u8] {
        #[cfg(not(any(test, feature = "test-utils")))]
        {
            // SAFETY: `from_raw_parts`/`from_mapped` guarantee that `ptr..ptr+len`
            // is valid, initialized, and not mutably aliased while `&self` is held.
            unsafe { slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
        }
        #[cfg(any(test, feature = "test-utils"))]
        match &self.inner {
            MappedRegionInner::Raw { ptr, len } => {
                // SAFETY: Same preconditions as the non-test branch above.
                unsafe { slice::from_raw_parts(ptr.as_ptr(), *len) }
            }
            MappedRegionInner::Owned(b) => b,
        }
    }

    /// Returns an exclusive mutable byte slice covering the mapped region.
    pub fn as_slice_mut(&mut self) -> &mut [u8] {
        #[cfg(not(any(test, feature = "test-utils")))]
        {
            // SAFETY: `from_raw_parts`/`from_mapped` guarantee that `ptr..ptr+len`
            // is valid, initialized, writable, and unaliased; `&mut self` proves
            // exclusivity for the returned slice lifetime.
            unsafe { slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
        }
        #[cfg(any(test, feature = "test-utils"))]
        match &mut self.inner {
            MappedRegionInner::Raw { ptr, len } => {
                // SAFETY: Same preconditions as the non-test branch above.
                unsafe { slice::from_raw_parts_mut(ptr.as_ptr(), *len) }
            }
            MappedRegionInner::Owned(b) => b,
        }
    }
}

/// Describes the kind of access that occurred during a page fault.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AccessKind {
    /// The CPU attempted to read the faulting address.
    Read,
    /// The CPU attempted to write to the faulting address.
    Write,
    /// The CPU attempted to execute the instruction at the faulting address.
    Execute,
}

/// An architecture-independent representation of a page table entry (PTE).
pub struct PageInfo {
    /// The page frame number identifying the physical page.
    pub pfn: PageFrame,
    /// The permission bits for this page table entry.
    pub perms: PtePermissions,
}

/// Represents a process's memory context, abstracting the hardware-specific
/// details of page tables, address translation, and TLB management.
///
/// This trait defines the fundamental interface that the kernel's
/// architecture-independent memory management code uses to interact with an
/// address space. Each supported architecture must provide a concrete
/// implementation.
pub trait UserAddressSpace: Send + Sync {
    /// Creates a new, empty page table hierarchy for a new process.
    ///
    /// The resulting address space should be configured for user space access
    /// but will initially contain no user mappings. It is the responsibility of
    /// the implementation to also map the kernel's own address space into the
    /// upper region of the virtual address space, making kernel code and data
    /// accessible.
    ///
    /// # Returns
    ///
    /// `Ok(Self)` on success, or an `Err` if memory for the top-level page
    /// table could not be allocated.
    fn new() -> Result<Self>
    where
        Self: Sized;

    /// Activates this address space for the current CPU.
    ///
    /// The implementation must load the address of this space's root page table
    /// into the appropriate CPU register (e.g., `CR3` on x86-64 or `TTBR0_EL1`
    /// on AArch64). This action makes the virtual address mappings defined by
    /// this space active on the current core.
    ///
    /// The implementation must also ensure that any necessary TLB invalidations
    /// occur so that stale translations from the previously active address
    /// space are flushed.
    fn activate(&self);

    /// Deactivate this address space for the current CPU.
    ///
    /// This should be called to leave the CPU without any current process
    /// state. Used on process termination code-paths.
    fn deactivate(&self);

    /// Maps a single physical page frame to a virtual address.
    ///
    /// This function creates a page table entry (PTE) that maps the given
    /// physical `page` to the specified virtual address `va` with the provided
    /// `perms`. The implementation must handle the allocation and setup of any
    /// intermediate page tables (e.g., L1 or L2 tables) if they do not already
    /// exist.
    ///
    /// # Arguments
    ///
    /// * `page`: The `PageFrame` of physical memory to map.
    /// * `va`: The page-aligned virtual address to map to.
    /// * `perms`: The `PtePermissions` to apply to the mapping.
    ///
    /// # Errors
    ///
    /// Returns an error if a mapping already exists at `va` or if memory for
    /// intermediate page tables cannot be allocated.
    fn map_page(&mut self, page: PageFrame, va: VA, perms: PtePermissions) -> Result<()>;

    /// Unmaps a single virtual page, returning the physical page it was mapped
    /// to.
    ///
    /// The implementation must invalidate the PTE for the given `va` and ensure
    /// the corresponding TLB entry is flushed.
    ///
    /// # Returns
    ///
    /// The `PageFrame` that was previously mapped at `va`. This allows the
    /// caller to manage the lifecycle of the physical memory (e.g., decrement a
    /// reference count or free it). Returns an error if no page is mapped at
    /// `va`.
    fn unmap(&mut self, va: VA) -> Result<PageFrame>;

    /// Atomically unmaps a page at `va` and maps a new page in its place.
    ///
    /// # Returns
    ///
    /// The `PageFrame` of the *previously* mapped page, allowing the caller to
    /// manage its lifecycle. Returns an error if no page was originally mapped
    /// at `va`.
    fn remap(&mut self, va: VA, new_page: PageFrame, perms: PtePermissions) -> Result<PageFrame>;

    /// Changes the protection flags for a range of virtual addresses.
    ///
    /// This is the low-level implementation for services like `mprotect`. It
    /// walks the page tables for the given `va_range` and updates the
    /// permissions of each PTE to match `perms`.
    ///
    /// The implementation must ensure that the TLB is invalidated for the
    /// entire range.
    fn protect_range(&mut self, va_range: VirtMemoryRegion, perms: PtePermissions) -> Result<()>;

    /// Unmaps an entire range of virtual addresses.
    ///
    /// This is the low-level implementation for services like `munmap`. It
    /// walks the page tables for the given `va_range` and invalidates all PTEs
    /// within it.
    ///
    /// # Returns
    ///
    /// A `Vec<PageFrame>` containing all the physical frames that were
    /// unmapped. This allows the caller to free all associated physical memory.
    fn unmap_range(&mut self, va_range: VirtMemoryRegion) -> Result<Vec<PageFrame>>;

    /// Translates a virtual address to its corresponding physical mapping
    /// information.
    ///
    /// This function performs a page table walk to find the PTE for the given
    /// `va`. It is a read-only operation used by fault handlers and other
    /// kernel subsystems to inspect the state of a mapping.
    ///
    /// # Returns
    ///
    /// `Some(PageInfo)` containing the mapped physical frame and the *actual*
    /// hardware and software permissions from the PTE, or `None` if no valid
    /// mapping exists for `va`.
    fn translate(&self, va: VA) -> Option<PageInfo>;

    /// Atomically protects a region in the source address space and clones the
    /// mappings into a destination address space.
    ///
    /// This is the core operation for implementing an efficient `fork()` system
    /// call using Copy-on-Write (CoW). It is specifically optimized to perform
    /// the protection of the parent's pages and the creation of the child's
    /// shared mappings in a single, atomic walk of the source page tables.
    ///
    /// ## Operation
    ///
    /// For each present Page Table Entry (PTE) within the `region` of `self`:
    ///
    /// 1. The physical frame's reference count is incremented to reflect the
    ///    new mapping in `other`. This *must* be done by the
    ///    architecture-specific implementation.
    /// 2. The PTE in the `other` (child) address space is created, mapping the
    ///    same physical frame at the same virtual address with the given
    ///    `perms`.
    /// 3. The PTE in the `self` (parent) address space has its permissions
    ///    updated to `perms`.
    ///
    /// # Arguments
    ///
    /// * `&mut self`: The source (parent) address space. Its permissions for
    ///   the region will be modified.
    /// * `region`: The virtual memory region to operate on.
    /// * `other`: The destination (child) address space.
    /// * `perms`: The `PtePermissions` to set for the mappings in both `self`
    ///   and `other`.
    fn protect_and_clone_region(
        &mut self,
        region: VirtMemoryRegion,
        other: &mut Self,
        perms: PtePermissions,
    ) -> Result<()>
    where
        Self: Sized;
}

/// Represents the kernel's memory context.
pub trait KernAddressSpace: Send {
    /// Map the given region as MMIO memory.
    fn map_mmio(&mut self, region: PhysMemoryRegion) -> Result<VA>;

    /// Map the given region as normal memory.
    fn map_normal(
        &mut self,
        phys_range: PhysMemoryRegion,
        virt_range: VirtMemoryRegion,
        perms: PtePermissions,
    ) -> Result<()>;
}

/// The types and functions required for the virtual memory subsystem.
pub trait VirtualMemory: CpuOps + Sized {
    /// The type representing an entry in the top-level page table. For AArch64
    /// this is L0, for x86_64 it's PML4.
    type PageTableRoot;

    /// The address space type used for all user-space processes.
    type ProcessAddressSpace: UserAddressSpace;

    /// The address space type used for the kernel.
    type KernelAddressSpace: KernAddressSpace;

    /// Borrowed guard providing IRQ-safe mutable access to the kernel address space.
    type KernelAddressSpaceGuard<'a>: DerefMut<Target = Self::KernelAddressSpace> + 'a
    where
        Self: 'a;

    /// Obtain a reference to the kernel's address space.
    fn kern_address_space() -> &'static SpinLockIrq<Self::KernelAddressSpace, Self>;

    /// Acquire IRQ-safe mutable access to the kernel address space via the
    /// architecture's GAT guard type.
    fn lock_kern_address_space<'a>() -> Self::KernelAddressSpaceGuard<'a>
    where
        Self: 'a;
}
