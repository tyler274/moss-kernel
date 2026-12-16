//! Coherent DMA and Scatter-Gather buffer allocator backed by Moss's buddy
//! `FrameAllocator` and `PAGE_OFFSET` direct linear mapping.

use alloc::vec::Vec;
use libkernel::{
    error::{KernelError, Result},
    memory::{PAGE_SIZE, address::PA, region::PhysMemoryRegion},
    pci::dma_page_count,
};

use crate::memory::{PAGE_ALLOC, PageOffsetTranslator};

/// Physically contiguous, page-aligned, cache-coherent DMA buffer residing in
/// the kernel direct map (`PAGE_OFFSET`).
pub struct DmaBuffer {
    phys_region: PhysMemoryRegion,
    order: u8,
    virt_ptr: *mut u8,
    len: usize,
}

// SAFETY: `DmaBuffer` owns an exclusive physical frame allocation mapped in the
// global kernel linear map.
unsafe impl Send for DmaBuffer {}
unsafe impl Sync for DmaBuffer {}

impl DmaBuffer {
    /// Allocates and zeroes a physically contiguous DMA buffer of at least
    /// `len` bytes (`len > 0`).
    pub fn alloc_zeroed(len: usize) -> Result<Self> {
        if len == 0 {
            return Err(KernelError::InvalidValue);
        }
        let pages = len.div_ceil(PAGE_SIZE);
        let order = pages.next_power_of_two().ilog2() as u8;
        let alloc = PAGE_ALLOC
            .get()
            .ok_or(KernelError::Other("PAGE_ALLOC not initialized"))?
            .alloc_frames(order)?
            .leak();

        let phys = alloc.start_address();
        let virt_ptr = phys.to_va::<PageOffsetTranslator>().as_ptr_mut() as *mut u8;

        // SAFETY: `alloc` returned `2^order` contiguous 4 KiB frames mapped RW in
        // `PAGE_OFFSET`, and we hold exclusive ownership.
        unsafe {
            core::ptr::write_bytes(virt_ptr, 0, (1usize << order) * PAGE_SIZE);
        }

        Ok(Self {
            phys_region: alloc,
            order,
            virt_ptr,
            len,
        })
    }

    /// Physical address of the start of the DMA buffer.
    #[inline]
    pub fn phys_addr(&self) -> u64 {
        self.phys_region.start_address().value() as u64
    }

    /// Logical byte length requested at allocation time.
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Raw pointer to the virtual address of the DMA buffer.
    #[inline]
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.virt_ptr
    }

    /// Returns a shared byte slice view over `self.len()` bytes.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `virt_ptr` is valid for `(1 << order) * PAGE_SIZE >= len` bytes
        // for the lifetime of `self`.
        unsafe { core::slice::from_raw_parts(self.virt_ptr, self.len) }
    }

    /// Returns a mutable byte slice view over `self.len()` bytes.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: Exclusive `&mut self` guarantees unique access to the owned buffer.
        unsafe { core::slice::from_raw_parts_mut(self.virt_ptr, self.len) }
    }

    /// Builds a 4 KiB page-granularity Scatter-Gather list for `byte_len` bytes
    /// starting at offset `0` in this DMA buffer.
    pub fn scatter_gather_list(&self, byte_len: usize) -> Result<DmaSgList> {
        if byte_len == 0 || byte_len > self.len {
            return Err(KernelError::InvalidValue);
        }
        let base = self.phys_addr();
        let pages = dma_page_count(base, byte_len).ok_or(KernelError::InvalidValue)?;
        let mut segments = Vec::with_capacity(pages);
        let mut remaining = byte_len;
        let mut cur_pa = base;

        while remaining > 0 {
            let chunk = remaining.min(PAGE_SIZE);
            segments.push(DmaSgSegment {
                phys_addr: cur_pa,
                len: chunk,
            });
            cur_pa += chunk as u64;
            remaining -= chunk;
        }

        Ok(DmaSgList { segments })
    }
}

impl Drop for DmaBuffer {
    fn drop(&mut self) {
        let region = PhysMemoryRegion::new(
            PA::from_value(self.phys_region.start_address().value()),
            (1usize << self.order) * PAGE_SIZE,
        );
        if let Some(pa) = PAGE_ALLOC.get() {
            // SAFETY: `alloc_zeroed` leaked this exact frame region from `PAGE_ALLOC`.
            let alloc = unsafe { pa.alloc_from_region(region) };
            drop(alloc);
        }
    }
}

/// One physically contiguous scatter-gather segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaSgSegment {
    pub phys_addr: u64,
    pub len: usize,
}

/// Scatter-Gather descriptor list over a DMA-mapped transfer.
#[derive(Clone, Debug)]
pub struct DmaSgList {
    pub segments: Vec<DmaSgSegment>,
}
