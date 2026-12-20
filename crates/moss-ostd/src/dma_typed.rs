//! Typestate DMA buffer ownership and generic descriptor-ring tracking.
//!
//! [`DmaBuf`] encodes CPU vs. device ownership in its type parameter
//! ([`CpuOwned`] / [`DeviceOwned`]) so callers cannot mutate or read a buffer
//! while a device owns it. Ownership transitions emit explicit
//! [`Release`](Ordering::Release) / [`Acquire`](Ordering::Acquire) memory
//! fences.
//!
//! [`DmaRing`] tracks slot ownership, head/tail wraparound, in-flight count,
//! and cycle bit for power-of-two descriptor rings without `unsafe`.

use core::marker::PhantomData;
use core::sync::atomic::{Ordering, fence};

use libkernel_core::{
    CpuOps,
    error::{KernelError, Result},
};
use libkernel_memory::{address::AddressTranslator, allocators::phys::PageAllocGetter};

use crate::dma::DmaBuffer;

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::CpuOwned {}
    impl Sealed for super::DeviceOwned {}
}

/// Sealed typestate marker describing who currently owns a [`DmaBuf`].
pub trait DmaState: sealed::Sealed {}

/// The CPU owns the buffer and may read or mutate its bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuOwned;

/// A device owns the buffer; CPU slice access is disallowed until reclaimed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeviceOwned;

impl DmaState for CpuOwned {}
impl DmaState for DeviceOwned {}

/// Backing storage wrapped by [`DmaBuf`].
pub trait DmaBacking {
    /// Physical address programmed into device DMA registers.
    fn phys_addr(&self) -> u64;

    /// Logical length of the buffer in bytes.
    fn len(&self) -> usize;

    /// Returns `true` if the buffer has zero length.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Shared byte slice over the buffer contents.
    fn as_slice(&self) -> &[u8];

    /// Exclusive mutable byte slice over the buffer contents.
    fn as_mut_slice(&mut self) -> &mut [u8];
}

impl<C: CpuOps, G: PageAllocGetter<C>, T: AddressTranslator<()>> DmaBacking for DmaBuffer<C, G, T> {
    #[inline]
    fn phys_addr(&self) -> u64 {
        DmaBuffer::phys_addr(self)
    }

    #[inline]
    fn len(&self) -> usize {
        DmaBuffer::len(self)
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        DmaBuffer::as_slice(self)
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        DmaBuffer::as_mut_slice(self)
    }
}

/// Typestate-owned DMA buffer preventing CPU access while handed to a device.
pub struct DmaBuf<B: DmaBacking, S: DmaState> {
    backing: B,
    _state: PhantomData<S>,
}

impl<B: DmaBacking, S: DmaState> DmaBuf<B, S> {
    /// Physical address of the buffer.
    #[inline]
    pub fn phys_addr(&self) -> u64 {
        self.backing.phys_addr()
    }

    /// Logical length of the buffer in bytes.
    #[inline]
    pub fn len(&self) -> usize {
        self.backing.len()
    }

    /// Returns `true` if the buffer has zero length.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.backing.is_empty()
    }
}

impl<B: DmaBacking> DmaBuf<B, CpuOwned> {
    /// Wraps `backing` in the [`CpuOwned`] state.
    #[inline]
    pub fn new_cpu_owned(backing: B) -> Self {
        Self {
            backing,
            _state: PhantomData,
        }
    }

    /// Shared byte view while owned by the CPU.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        self.backing.as_slice()
    }

    /// Exclusive mutable byte view while owned by the CPU.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.backing.as_mut_slice()
    }

    /// Copies `src` into the buffer at byte `offset`, failing if out of bounds.
    #[inline]
    pub fn fill_from(&mut self, offset: usize, src: &[u8]) -> Result<()> {
        let end = offset
            .checked_add(src.len())
            .ok_or(KernelError::InvalidValue)?;
        let dst = self
            .backing
            .as_mut_slice()
            .get_mut(offset..end)
            .ok_or(KernelError::InvalidValue)?;
        dst.copy_from_slice(src);
        Ok(())
    }

    /// Emits a [`Release`](Ordering::Release) barrier and transfers ownership
    /// to the device.
    #[inline]
    pub fn hand_to_device(self) -> DmaBuf<B, DeviceOwned> {
        fence(Ordering::Release);
        DmaBuf {
            backing: self.backing,
            _state: PhantomData,
        }
    }

    /// Unwraps the inner backing storage while CPU-owned.
    #[inline]
    pub fn into_inner(self) -> B {
        self.backing
    }
}

impl<B: DmaBacking> DmaBuf<B, DeviceOwned> {
    /// Emits an [`Acquire`](Ordering::Acquire) barrier and reclaims ownership
    /// for the CPU after device completion is observed.
    #[inline]
    pub fn reclaim_from_device(self) -> DmaBuf<B, CpuOwned> {
        fence(Ordering::Acquire);
        DmaBuf {
            backing: self.backing,
            _state: PhantomData,
        }
    }
}

/// Ownership state of an individual descriptor slot in [`DmaRing`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotOwner {
    /// Available for the CPU to populate and submit.
    Cpu,
    /// Submitted and owned by the device until completed.
    Device,
}

/// Descriptor slot index and cycle bit produced by [`DmaRing::submit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubmitToken {
    /// Ring slot index in `0..N`.
    pub index: usize,
    /// Producer cycle bit at the time of submission.
    pub cycle: bool,
}

/// Power-of-two DMA descriptor ring ownership and index state machine.
///
/// Enforces single-owner discipline per slot, tracks wraparound with a producer
/// cycle bit, and issues [`Release`](Ordering::Release) / [`Acquire`](Ordering::Acquire)
/// fences on submit and complete transitions.
#[derive(Clone, Debug)]
pub struct DmaRing<const N: usize> {
    slots: [SlotOwner; N],
    head: usize,
    tail: usize,
    in_flight: usize,
    cycle: bool,
}

impl<const N: usize> Default for DmaRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> DmaRing<N> {
    /// Creates an empty ring with all `N` slots owned by the CPU.
    pub const fn new() -> Self {
        const {
            assert!(
                N > 0 && N.is_power_of_two(),
                "DmaRing capacity must be a non-zero power of two"
            );
        }
        Self {
            slots: [SlotOwner::Cpu; N],
            head: 0,
            tail: 0,
            in_flight: 0,
            cycle: true,
        }
    }

    /// Ring capacity in descriptors.
    #[inline]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Number of descriptors currently owned by the device.
    #[inline]
    pub fn in_flight(&self) -> usize {
        self.in_flight
    }

    /// Number of descriptors currently free for submission.
    #[inline]
    pub fn available(&self) -> usize {
        N - self.in_flight
    }

    /// Returns `true` if no descriptors are in flight.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.in_flight == 0
    }

    /// Returns `true` if all `N` descriptors are owned by the device.
    #[inline]
    pub fn is_full(&self) -> bool {
        self.in_flight == N
    }

    /// Next descriptor index to be submitted.
    #[inline]
    pub fn head(&self) -> usize {
        self.head
    }

    /// Oldest descriptor index awaiting completion.
    #[inline]
    pub fn tail(&self) -> usize {
        self.tail
    }

    /// Current producer cycle bit (flips on each wrap of `head`).
    #[inline]
    pub fn cycle(&self) -> bool {
        self.cycle
    }

    /// Returns the ownership state of slot `idx`, or `None` if out of bounds.
    #[inline]
    pub fn slot_owner(&self, idx: usize) -> Option<SlotOwner> {
        self.slots.get(idx).copied()
    }

    /// Claims the next CPU-owned slot, emits a [`Release`](Ordering::Release)
    /// barrier, transfers ownership to the device, and advances `head`.
    pub fn submit(&mut self) -> Result<SubmitToken> {
        if self.is_full() || self.slots[self.head] != SlotOwner::Cpu {
            return Err(KernelError::BufferFull);
        }
        let token = SubmitToken {
            index: self.head,
            cycle: self.cycle,
        };
        fence(Ordering::Release);
        self.slots[self.head] = SlotOwner::Device;
        let next = (self.head + 1) & (N - 1);
        if next == 0 {
            self.cycle = !self.cycle;
        }
        self.head = next;
        self.in_flight += 1;
        Ok(token)
    }

    /// Completes the oldest device-owned slot, emits an
    /// [`Acquire`](Ordering::Acquire) barrier, returns ownership to the CPU,
    /// and advances `tail`.
    pub fn complete(&mut self) -> Result<usize> {
        if self.is_empty() || self.slots[self.tail] != SlotOwner::Device {
            return Err(KernelError::InvalidValue);
        }
        fence(Ordering::Acquire);
        let idx = self.tail;
        self.slots[idx] = SlotOwner::Cpu;
        self.tail = (self.tail + 1) & (N - 1);
        self.in_flight -= 1;
        Ok(idx)
    }

    /// Checks all structural invariants of the ring.
    pub fn check_invariants(&self) -> bool {
        if self.head >= N || self.tail >= N || self.in_flight > N {
            return false;
        }
        if (self.tail.wrapping_add(self.in_flight) & (N - 1)) != self.head {
            return false;
        }
        let mut device_count = 0usize;
        let mut i = 0usize;
        while i < N {
            if matches!(self.slots[i], SlotOwner::Device) {
                device_count += 1;
            }
            i += 1;
        }
        if device_count != self.in_flight {
            return false;
        }
        let mut j = 0usize;
        while j < self.in_flight {
            let idx = (self.tail + j) & (N - 1);
            if self.slots[idx] != SlotOwner::Device {
                return false;
            }
            j += 1;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    struct MockBacking {
        pa: u64,
        data: Vec<u8>,
    }

    impl DmaBacking for MockBacking {
        fn phys_addr(&self) -> u64 {
            self.pa
        }

        fn len(&self) -> usize {
            self.data.len()
        }

        fn as_slice(&self) -> &[u8] {
            &self.data
        }

        fn as_mut_slice(&mut self) -> &mut [u8] {
            &mut self.data
        }
    }

    #[test]
    fn dma_buf_typestate_round_trip() {
        let mut cpu = DmaBuf::new_cpu_owned(MockBacking {
            pa: 0x2000_0000,
            data: vec![0u8; 64],
        });
        assert_eq!(cpu.phys_addr(), 0x2000_0000);
        assert_eq!(cpu.len(), 64);
        assert!(!cpu.is_empty());

        cpu.fill_from(4, b"MOSS").unwrap();
        assert!(cpu.fill_from(62, b"OVER").is_err());
        assert!(cpu.fill_from(usize::MAX, b"X").is_err());
        assert_eq!(&cpu.as_slice()[4..8], b"MOSS");

        let dev = cpu.hand_to_device();
        assert_eq!(dev.phys_addr(), 0x2000_0000);
        assert_eq!(dev.len(), 64);

        let cpu = dev.reclaim_from_device();
        assert_eq!(&cpu.as_slice()[4..8], b"MOSS");
        let inner = cpu.into_inner();
        assert_eq!(&inner.data[4..8], b"MOSS");
    }

    #[test]
    fn dma_ring_wraparound_and_ownership() {
        let mut ring = DmaRing::<4>::new();
        assert!(ring.is_empty());
        assert!(!ring.is_full());
        assert_eq!(ring.available(), 4);
        assert!(ring.cycle());
        assert!(ring.check_invariants());
        assert!(ring.complete().is_err());
        assert_eq!(ring.slot_owner(4), None);

        // Fill ring and verify cycle bit flips on wrap from slot 3 -> 0.
        for expected_idx in 0..4 {
            let tok = ring.submit().unwrap();
            assert_eq!(tok.index, expected_idx);
            assert!(tok.cycle);
            assert_eq!(ring.slot_owner(expected_idx), Some(SlotOwner::Device));
            assert!(ring.check_invariants());
        }
        assert!(ring.is_full());
        assert!(!ring.cycle());
        assert!(ring.submit().is_err());

        // Complete two slots and submit two more in the flipped cycle.
        assert_eq!(ring.complete().unwrap(), 0);
        assert_eq!(ring.complete().unwrap(), 1);
        assert_eq!(ring.in_flight(), 2);
        assert!(ring.check_invariants());

        let t0 = ring.submit().unwrap();
        let t1 = ring.submit().unwrap();
        assert_eq!(
            (t0.index, t0.cycle, t1.index, t1.cycle),
            (0, false, 1, false)
        );
        assert!(ring.is_full());
        assert!(ring.check_invariants());

        for expected in [2, 3, 0, 1] {
            assert_eq!(ring.complete().unwrap(), expected);
            assert!(ring.check_invariants());
        }
        assert!(ring.is_empty());
        assert_eq!((ring.head(), ring.tail(), ring.cycle()), (2, 2, false));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(10)]
    fn kani_dma_ring_invariants_across_ops() {
        let mut ring = DmaRing::<4>::new();
        assert!(ring.check_invariants());

        for _ in 0..8 {
            let do_submit: bool = kani::any();
            if do_submit {
                match ring.submit() {
                    Ok(tok) => {
                        assert!(tok.index < 4);
                        assert_eq!(ring.slot_owner(tok.index), Some(SlotOwner::Device));
                    }
                    Err(_) => {
                        assert!(ring.is_full());
                    }
                }
            } else {
                match ring.complete() {
                    Ok(idx) => {
                        assert!(idx < 4);
                        assert_eq!(ring.slot_owner(idx), Some(SlotOwner::Cpu));
                    }
                    Err(_) => {
                        assert!(ring.is_empty());
                    }
                }
            }
            assert!(ring.check_invariants());
        }
    }

    #[kani::proof]
    fn kani_dma_ring_wrap_cycle_flip() {
        let mut ring = DmaRing::<2>::new();
        let a = ring.submit().unwrap();
        let b = ring.submit().unwrap();
        assert_eq!((a.index, a.cycle), (0, true));
        assert_eq!((b.index, b.cycle), (1, true));
        assert!(!ring.cycle());
        assert_eq!(ring.complete().unwrap(), 0);
        let c = ring.submit().unwrap();
        assert_eq!((c.index, c.cycle), (0, false));
        assert!(ring.check_invariants());
    }
}
