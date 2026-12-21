//! Coherent DMA buffers backed by the buddy frame allocator.
//!
//! A [`DmaBuffer`] owns a physically contiguous, page-aligned block of frames
//! and reaches it through an [`AddressTranslator`] (the kernel direct map in
//! Moss, the identity map in host tests). The frames are returned to the
//! allocator when the buffer is dropped.
//!
//! Device-visible memory is accessed through bounds- and alignment-checked
//! byte slices and volatile loads and stores, so drivers do not need raw
//! pointer arithmetic.

use alloc::vec::Vec;
use core::marker::PhantomData;
use core::mem::{align_of, size_of};

use libkernel_core::{
    CpuOps,
    error::{KernelError, Result},
    pod::Pod,
};
use libkernel_memory::{
    PAGE_SIZE,
    address::AddressTranslator,
    allocators::phys::{PageAllocGetter, PageAllocation},
};
use libkernel_pci::dma_page_count;

/// Physically contiguous, page-aligned, zeroed DMA buffer.
///
/// `C` is the CPU used by the frame allocator, `G` returns the global frame
/// allocator and `T` translates the buffer's physical address to the virtual
/// address the kernel uses to reach it.
pub struct DmaBuffer<C: CpuOps, G: PageAllocGetter<C>, T: AddressTranslator<()>> {
    frames: PageAllocation<'static, C>,
    ptr: *mut u8,
    len: usize,
    _marker: PhantomData<(G, T)>,
}

// SAFETY: `DmaBuffer` exclusively owns its backing `PageAllocation` and `ptr`
// points solely into that allocation for the lifetime of `self`.
unsafe impl<C: CpuOps, G: PageAllocGetter<C>, T: AddressTranslator<()>> Send
    for DmaBuffer<C, G, T>
{
}
// SAFETY: Shared references only expose immutable slices or volatile reads
// through `ptr`; mutation requires `&mut self`.
unsafe impl<C: CpuOps, G: PageAllocGetter<C>, T: AddressTranslator<()>> Sync
    for DmaBuffer<C, G, T>
{
}

impl<C: CpuOps, G: PageAllocGetter<C>, T: AddressTranslator<()>> DmaBuffer<C, G, T> {
    /// Allocates and zeroes a physically contiguous DMA buffer of at least
    /// `len` bytes.
    ///
    /// Returns [`KernelError::InvalidValue`] for `len == 0` and the allocator's
    /// error if no block of `len.div_ceil(PAGE_SIZE).next_power_of_two()`
    /// frames is free.
    pub fn alloc_zeroed(len: usize) -> Result<Self> {
        if len == 0 {
            return Err(KernelError::InvalidValue);
        }
        let pages = len.div_ceil(PAGE_SIZE);
        let order =
            u8::try_from(pages.next_power_of_two().ilog2()).map_err(|_| KernelError::TooLarge)?;
        let frames = G::global_page_alloc().alloc_frames(order)?;
        let ptr = frames.va_ptr_mut::<T>();
        let mut buf = Self {
            frames,
            ptr,
            len,
            _marker: PhantomData,
        };
        buf.capacity_slice_mut().fill(0);
        Ok(buf)
    }

    /// Physical address of the start of the buffer, as programmed into devices.
    #[inline]
    pub fn phys_addr(&self) -> u64 {
        self.frames.region().start_address().value() as u64
    }

    /// Logical byte length requested at allocation time.
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Always `false`: zero-length buffers cannot be allocated.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Raw pointer to the start of the buffer.
    ///
    /// Dereferencing it is the caller's responsibility; prefer
    /// [`as_mut_slice`](Self::as_mut_slice) and
    /// [`write_volatile`](Self::write_volatile).
    #[inline]
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr
    }

    /// Shared byte view over `self.len()` bytes.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `ptr` maps the `frames.region().size() >= len` bytes owned by
        // `frames`, which lives as long as `self`; `&self` forbids mutation
        // through the safe API for the slice's lifetime.
        unsafe { core::slice::from_raw_parts(self.ptr.cast_const(), self.len) }
    }

    /// Mutable byte view over `self.len()` bytes.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        let len = self.len;
        &mut self.capacity_slice_mut()[..len]
    }

    /// Mutable byte view over the whole allocation, including rounding.
    fn capacity_slice_mut(&mut self) -> &mut [u8] {
        let size = self.frames.region().size();
        // SAFETY: `ptr` maps the `size` bytes owned by `frames` for the lifetime
        // of `self`, and `&mut self` guarantees exclusive access.
        unsafe { core::slice::from_raw_parts_mut(self.ptr, size) }
    }

    /// Checks that a `V` at `offset` lies inside the buffer and is aligned.
    fn check_access<V>(&self, offset: usize) -> Result<()> {
        let end = offset
            .checked_add(size_of::<V>())
            .ok_or(KernelError::InvalidValue)?;
        if end > self.len || !offset.is_multiple_of(align_of::<V>()) {
            return Err(KernelError::InvalidValue);
        }
        Ok(())
    }

    /// Volatile load of a `V` at byte `offset`.
    ///
    /// Use this for memory a device may write concurrently, such as completion
    /// queues and event logs. Fails if the value is out of bounds or
    /// misaligned.
    #[inline]
    pub fn read_volatile<V: Pod>(&self, offset: usize) -> Result<V> {
        self.check_access::<V>(offset)?;
        // SAFETY: `check_access` proved `offset..offset + size_of::<V>()` lies
        // within the owned buffer and is aligned for `V` (the buffer is page
        // aligned); `V: Pod` makes every bit pattern a valid `V`.
        Ok(unsafe {
            self.ptr
                .byte_add(offset)
                .cast::<V>()
                .cast_const()
                .read_volatile()
        })
    }

    /// Volatile store of `val` at byte `offset`.
    ///
    /// Use this for descriptors and doorbells a device reads. Fails if the
    /// value is out of bounds or misaligned.
    #[inline]
    pub fn write_volatile<V: Pod>(&mut self, offset: usize, val: V) -> Result<()> {
        self.check_access::<V>(offset)?;
        // SAFETY: `check_access` proved the store is in bounds and aligned, and
        // `&mut self` guarantees no other reference to the buffer exists.
        unsafe { self.ptr.byte_add(offset).cast::<V>().write_volatile(val) };
        Ok(())
    }

    /// Builds a 4 KiB page-granularity scatter-gather list for `byte_len`
    /// bytes starting at offset `0` in this buffer.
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

/// One physically contiguous scatter-gather segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaSgSegment {
    /// Physical address of the segment.
    pub phys_addr: u64,
    /// Length of the segment in bytes.
    pub len: usize,
}

/// Scatter-gather descriptor list over a DMA-mapped transfer.
#[derive(Clone, Debug)]
pub struct DmaSgList {
    /// Segments in transfer order.
    pub segments: Vec<DmaSgSegment>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use libkernel_core::test::MockCpuOps;
    use libkernel_memory::{
        address::IdentityTranslator,
        allocators::phys::{FrameAllocator, tests::TestFixture},
    };
    use libkernel_sync::once_lock::OnceLock;

    static FIXTURE: OnceLock<TestFixture, MockCpuOps> = OnceLock::new();

    struct TestAllocGetter;

    impl PageAllocGetter<MockCpuOps> for TestAllocGetter {
        fn global_page_alloc() -> &'static FrameAllocator<MockCpuOps> {
            &FIXTURE
                .get_or_init(|| TestFixture::new(&[(0, 8 * 1024 * 1024)], &[]))
                .allocator
        }
    }

    type TestDma = DmaBuffer<MockCpuOps, TestAllocGetter, IdentityTranslator>;

    #[test]
    fn rejects_zero_length() {
        assert!(matches!(
            TestDma::alloc_zeroed(0),
            Err(KernelError::InvalidValue)
        ));
    }

    #[test]
    fn allocation_is_page_aligned_and_zeroed() {
        let buf = TestDma::alloc_zeroed(3 * PAGE_SIZE + 1).unwrap();
        assert_eq!(buf.len(), 3 * PAGE_SIZE + 1);
        assert!(!buf.is_empty());
        assert_eq!(buf.phys_addr() % PAGE_SIZE as u64, 0);
        assert!(buf.as_slice().iter().all(|&b| b == 0));
    }

    #[test]
    fn volatile_accesses_round_trip_through_slices() {
        let mut buf = TestDma::alloc_zeroed(PAGE_SIZE).unwrap();
        buf.write_volatile::<u64>(8, 0x1122_3344_5566_7788).unwrap();
        buf.write_volatile::<u32>(PAGE_SIZE - 4, 0xdead_beef)
            .unwrap();
        assert_eq!(buf.read_volatile::<u64>(8).unwrap(), 0x1122_3344_5566_7788);
        assert_eq!(
            &buf.as_slice()[8..16],
            &0x1122_3344_5566_7788u64.to_ne_bytes()
        );
        buf.as_mut_slice()[16..20].copy_from_slice(&7u32.to_ne_bytes());
        assert_eq!(buf.read_volatile::<u32>(16).unwrap(), 7);
        assert_eq!(
            buf.read_volatile::<u32>(PAGE_SIZE - 4).unwrap(),
            0xdead_beef
        );
    }

    #[test]
    fn volatile_accesses_reject_out_of_bounds_and_misaligned() {
        let mut buf = TestDma::alloc_zeroed(64).unwrap();
        // The allocation is a full page, but accesses are bounded by `len`.
        assert!(buf.read_volatile::<u64>(64).is_err());
        assert!(buf.read_volatile::<u64>(60).is_err());
        assert!(buf.read_volatile::<u64>(usize::MAX - 3).is_err());
        assert!(buf.write_volatile::<u32>(2, 1).is_err());
        assert!(buf.read_volatile::<u64>(56).is_ok());
    }

    #[test]
    fn drop_returns_frames_for_reuse() {
        let first = TestDma::alloc_zeroed(PAGE_SIZE).unwrap();
        let pa = first.phys_addr();
        let mut first = first;
        first.as_mut_slice().fill(0xAA);
        drop(first);
        // The buddy allocator reuses the freed block, and it is zeroed again.
        let second = TestDma::alloc_zeroed(PAGE_SIZE).unwrap();
        if second.phys_addr() == pa {
            assert!(second.as_slice().iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn scatter_gather_list_covers_requested_bytes() {
        let buf = TestDma::alloc_zeroed(2 * PAGE_SIZE + 100).unwrap();
        let sg = buf.scatter_gather_list(2 * PAGE_SIZE + 100).unwrap();
        assert_eq!(sg.segments.len(), 3);
        assert_eq!(sg.segments[0].phys_addr, buf.phys_addr());
        assert_eq!(sg.segments[2].len, 100);
        assert_eq!(
            sg.segments.iter().map(|s| s.len).sum::<usize>(),
            2 * PAGE_SIZE + 100
        );
        assert!(buf.scatter_gather_list(0).is_err());
        assert!(buf.scatter_gather_list(3 * PAGE_SIZE).is_err());
    }
}
