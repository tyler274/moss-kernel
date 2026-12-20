//! Page-aligned, zero-initialized single frames typed as a [`Pod`] value.
//!
//! [`TypedFrame`] wraps a single `PAGE_SIZE` [`DmaBuffer`] and enforces at
//! compile time that `V: Pod`, `size_of::<V>() <= PAGE_SIZE`, and
//! `align_of::<V>() <= PAGE_SIZE`. Because `DmaBuffer` allocates page-aligned
//! zeroed physical memory and owns it exclusively, drivers can obtain typed
//! `&V` and `&mut V` views alongside the frame's physical address without
//! writing raw pointer casts.

use core::marker::PhantomData;
use core::mem::{align_of, size_of};

use libkernel_core::{CpuOps, error::Result, pod::Pod};
use libkernel_memory::{PAGE_SIZE, address::AddressTranslator, allocators::phys::PageAllocGetter};

use crate::dma::DmaBuffer;

/// Checks at compile time that `V` fits inside a single page-aligned frame.
const fn assert_fits_in_page<V>() {
    assert!(
        size_of::<V>() <= PAGE_SIZE,
        "TypedFrame value size must not exceed PAGE_SIZE"
    );
    assert!(
        align_of::<V>() <= PAGE_SIZE,
        "TypedFrame value alignment must not exceed PAGE_SIZE"
    );
}

/// Checks whether a value of `size` bytes with alignment `align` fits inside a
/// page-aligned frame of `page_size` bytes.
#[inline]
pub const fn fits_in_page(size: usize, align: usize, page_size: usize) -> bool {
    size <= page_size && align <= page_size && align.is_power_of_two()
}

/// Exclusively owned, zeroed, page-aligned frame storing a [`Pod`] value `V`.
///
/// The backing physical frame is returned to the buddy frame allocator when
/// this value is dropped.
pub struct TypedFrame<V: Pod, C: CpuOps, G: PageAllocGetter<C>, T: AddressTranslator<()>> {
    buf: DmaBuffer<C, G, T>,
    _value: PhantomData<V>,
}

impl<V: Pod, C: CpuOps, G: PageAllocGetter<C>, T: AddressTranslator<()>> TypedFrame<V, C, G, T> {
    /// Allocates and zeroes a single page-aligned frame holding `V`.
    ///
    /// Compile-time assertions verify `size_of::<V>() <= PAGE_SIZE` and
    /// `align_of::<V>() <= PAGE_SIZE`.
    pub fn alloc_zeroed() -> Result<Self> {
        const {
            assert_fits_in_page::<V>();
        }
        let buf = DmaBuffer::alloc_zeroed(PAGE_SIZE)?;
        Ok(Self {
            buf,
            _value: PhantomData,
        })
    }

    /// Physical address of the backing frame.
    #[inline]
    pub fn paddr(&self) -> u64 {
        self.buf.phys_addr()
    }

    /// Shared byte view of the entire `PAGE_SIZE` backing frame.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.as_slice()
    }

    /// Mutable byte view of the entire `PAGE_SIZE` backing frame.
    #[inline]
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        self.buf.as_mut_slice()
    }

    /// Reads the value by copy from the frame.
    #[inline]
    pub fn read_copy(&self) -> V
    where
        V: Copy,
    {
        *self.as_ref()
    }

    /// Overwrites the value in the frame.
    #[inline]
    pub fn write(&mut self, value: V) {
        *self.as_mut() = value;
    }
}

impl<V: Pod, C: CpuOps, G: PageAllocGetter<C>, T: AddressTranslator<()>> AsRef<V>
    for TypedFrame<V, C, G, T>
{
    #[inline]
    fn as_ref(&self) -> &V {
        const {
            assert_fits_in_page::<V>();
        }
        let bytes = self.buf.as_slice();
        debug_assert!(bytes.len() >= size_of::<V>());
        debug_assert!(bytes.as_ptr().cast::<V>().is_aligned());
        // SAFETY: `self.buf` is a live, zero-initialized, `PAGE_SIZE`-aligned
        // allocation owned by `self`. The compile-time assertions guarantee
        // `size_of::<V>() <= PAGE_SIZE` and `align_of::<V>() <= PAGE_SIZE`,
        // `V: Pod` guarantees every bit pattern is valid with no interior
        // mutability, and `&self` prevents concurrent mutation.
        unsafe { &*bytes.as_ptr().cast::<V>() }
    }
}

impl<V: Pod, C: CpuOps, G: PageAllocGetter<C>, T: AddressTranslator<()>> AsMut<V>
    for TypedFrame<V, C, G, T>
{
    #[inline]
    fn as_mut(&mut self) -> &mut V {
        const {
            assert_fits_in_page::<V>();
        }
        let bytes = self.buf.as_mut_slice();
        debug_assert!(bytes.len() >= size_of::<V>());
        debug_assert!(bytes.as_mut_ptr().cast::<V>().is_aligned());
        // SAFETY: `self.buf` is a live, zero-initialized, `PAGE_SIZE`-aligned
        // allocation exclusively owned by `self`. The compile-time assertions
        // guarantee `size_of::<V>() <= PAGE_SIZE` and
        // `align_of::<V>() <= PAGE_SIZE`, `V: Pod` guarantees every bit pattern
        // is valid with no interior mutability, and `&mut self` guarantees
        // unique access.
        unsafe { &mut *bytes.as_mut_ptr().cast::<V>() }
    }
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

    #[repr(C, align(64))]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct AlignedBlock {
        tag: u64,
        seq: u64,
        data: [u8; 48],
    }

    // SAFETY: `AlignedBlock` is `#[repr(C)]` with 8 + 8 + 48 = 64 bytes, no
    // padding, no invalid bit patterns, and no interior mutability.
    unsafe impl Pod for AlignedBlock {}

    #[test]
    fn typed_frame_is_aligned_zeroed_and_round_trips() {
        let mut frame =
            TypedFrame::<AlignedBlock, MockCpuOps, TestAllocGetter, IdentityTranslator>::alloc_zeroed()
                .unwrap();
        assert_eq!(frame.paddr() % PAGE_SIZE as u64, 0);
        assert_eq!(frame.as_bytes().len(), PAGE_SIZE);
        assert_eq!(frame.as_ref().tag, 0);
        assert_eq!(frame.as_ref().seq, 0);
        assert!(frame.as_ref().data.iter().all(|&b| b == 0));

        frame.as_mut().tag = 0x564D_4342;
        frame.as_mut().seq = 42;
        frame.as_mut().data[0] = 0xAB;
        frame.as_mut().data[47] = 0xCD;

        let copied = frame.read_copy();
        assert_eq!(copied.tag, 0x564D_4342);
        assert_eq!(copied.seq, 42);
        assert_eq!(copied.data[0], 0xAB);
        assert_eq!(copied.data[47], 0xCD);
        assert_eq!(&frame.as_bytes()[..8], &0x564D_4342u64.to_ne_bytes());
        assert_eq!(frame.as_bytes()[16], 0xAB);
        assert_eq!(frame.as_bytes()[63], 0xCD);

        frame.as_bytes_mut()[8..16].copy_from_slice(&99u64.to_ne_bytes());
        assert_eq!(frame.as_ref().seq, 99);
    }

    #[test]
    fn typed_frame_supports_full_page_pod() {
        let mut frame = TypedFrame::<
            [u8; PAGE_SIZE],
            MockCpuOps,
            TestAllocGetter,
            IdentityTranslator,
        >::alloc_zeroed()
        .unwrap();
        frame.as_mut()[0] = 0x11;
        frame.as_mut()[PAGE_SIZE - 1] = 0xEE;
        assert_eq!(frame.as_bytes()[0], 0x11);
        assert_eq!(frame.as_bytes()[PAGE_SIZE - 1], 0xEE);
    }

    #[test]
    fn fits_in_page_checks_size_and_alignment() {
        assert!(fits_in_page(0, 1, PAGE_SIZE));
        assert!(fits_in_page(PAGE_SIZE, PAGE_SIZE, PAGE_SIZE));
        assert!(!fits_in_page(PAGE_SIZE + 1, 1, PAGE_SIZE));
        assert!(!fits_in_page(8, PAGE_SIZE * 2, PAGE_SIZE));
        assert!(!fits_in_page(8, 3, PAGE_SIZE));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn typed_frame_fits_in_page_contract() {
        let size: usize = kani::any();
        let align: usize = kani::any();
        let ok = fits_in_page(size, align, PAGE_SIZE);
        if ok {
            assert!(size <= PAGE_SIZE);
            assert!(align <= PAGE_SIZE);
            assert!(align.is_power_of_two());
        } else {
            assert!(size > PAGE_SIZE || align > PAGE_SIZE || !align.is_power_of_two());
        }
    }

    #[kani::proof]
    fn typed_frame_pod_u64_offset_zero_roundtrip() {
        let val: u64 = kani::any();
        let mut buf = [0u8; 16];
        buf[..8].copy_from_slice(&val.to_ne_bytes());
        let decoded = libkernel_core::pod::from_bytes::<u64>(&buf[..8]);
        assert_eq!(decoded, Some(val));
        assert_eq!(libkernel_core::pod::as_bytes(&val), &buf[..8]);
    }
}
