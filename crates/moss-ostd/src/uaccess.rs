//! Pure-safe userspace address-range validation and trait-based slice copying.
//!
//! [`UserRange`] enforces non-null, non-overflowing, privilege-boundary-safe
//! virtual address ranges (`[addr, addr + len) ⊆ [1, user_max)` with
//! `addr < user_max` and `addr + len <= user_max`). By default,
//! [`UserRange::new`] validates against [`USER_MAX_X86_64`], leaving a 4 KiB
//! guard page below the x86_64 4-level canonical user boundary
//! ([`CANONICAL_USER_END`]).
//!
//! [`UserSliceReader`] and [`UserSliceWriter`] wrap a mockable
//! [`UserCopyBackend`] so callers perform bounds-checked byte and [`Pod`]
//! transfers without touching raw user pointers. Host tests and Kani proofs
//! substitute pure-safe in-memory backends while kernel code plugs in its
//! architecture copy backend.

#![forbid(unsafe_code)]

use libkernel_core::{
    error::{KernelError, Result},
    pod::{self, Pod},
};

/// First non-canonical / guard address above the x86_64 4-level canonical
/// user half (`0x0000_8000_0000_0000`).
pub const CANONICAL_USER_END: u64 = 0x0000_8000_0000_0000;

/// Exclusive upper bound of valid x86_64 userspace virtual addresses (leaves
/// one 4 KiB guard page below [`CANONICAL_USER_END`]).
pub const USER_MAX_X86_64: u64 = 0x0000_7FFF_FFFF_F000;

/// Returns `true` iff `addr` is non-null and strictly below [`USER_MAX_X86_64`].
#[inline]
pub const fn is_canonical_user_va(addr: u64) -> bool {
    addr > 0 && addr < USER_MAX_X86_64
}

/// Validated non-null, non-overflowing userspace virtual-address byte range.
///
/// # Invariants
///
/// Every instance guarantees:
/// - `start > 0` (non-null)
/// - `start < user_max` (strictly below privilege boundary)
/// - `start + len` does not overflow `u64`
/// - `start + len <= user_max` (cannot cross into guard/kernel/non-canonical space)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserRange {
    start: u64,
    len: usize,
    user_max: u64,
}

impl UserRange {
    /// Validates `[addr, addr + len)` against [`USER_MAX_X86_64`].
    ///
    /// Returns [`KernelError::Fault`] if `addr == 0`, `addr >= USER_MAX_X86_64`,
    /// `addr + len` overflows `u64`, or `addr + len > USER_MAX_X86_64`.
    #[inline]
    pub const fn new(addr: u64, len: usize) -> Result<Self> {
        Self::with_limit(addr, len, USER_MAX_X86_64)
    }

    /// Validates `[addr, addr + len)` against an explicit exclusive upper bound
    /// `user_max`.
    ///
    /// Returns [`KernelError::Fault`] if `addr == 0`, `addr >= user_max`,
    /// `addr + len` overflows `u64`, or `addr + len > user_max`.
    #[inline]
    pub const fn with_limit(addr: u64, len: usize, user_max: u64) -> Result<Self> {
        if addr == 0 || addr >= user_max {
            return Err(KernelError::Fault);
        }
        let Some(end) = addr.checked_add(len as u64) else {
            return Err(KernelError::Fault);
        };
        if end > user_max {
            return Err(KernelError::Fault);
        }
        Ok(Self {
            start: addr,
            len,
            user_max,
        })
    }

    /// Validated starting user virtual address.
    #[inline]
    pub const fn start(self) -> u64 {
        self.start
    }

    /// Validated byte length of the range.
    #[inline]
    pub const fn len(self) -> usize {
        self.len
    }

    /// Returns `true` if `len == 0`.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }

    /// Exclusive upper bound (`start + len`), guaranteed not to overflow.
    #[inline]
    pub const fn end(self) -> u64 {
        self.start + (self.len as u64)
    }

    /// Exclusive privilege-boundary limit this range was validated against.
    #[inline]
    pub const fn user_max(self) -> u64 {
        self.user_max
    }

    /// Returns `true` iff `[addr, addr + len)` lies completely within `self`
    /// without integer overflow.
    #[inline]
    pub const fn contains(self, addr: u64, len: usize) -> bool {
        let Some(end) = addr.checked_add(len as u64) else {
            return false;
        };
        addr >= self.start && end <= self.end()
    }

    /// Returns a validated subrange at byte `offset` of length `len`.
    ///
    /// Fails closed with [`KernelError::Fault`] if `offset + len` overflows,
    /// exceeds `self.len()`, or if the resulting `sub_start` reaches
    /// `self.user_max()` (preserving the `start < user_max` invariant even for
    /// empty subranges at the end of a range that abuts `user_max`).
    #[inline]
    pub const fn subrange(self, offset: usize, len: usize) -> Result<Self> {
        let Some(rel_end) = offset.checked_add(len) else {
            return Err(KernelError::Fault);
        };
        if rel_end > self.len {
            return Err(KernelError::Fault);
        }
        let Some(sub_start) = self.start.checked_add(offset as u64) else {
            return Err(KernelError::Fault);
        };
        Self::with_limit(sub_start, len, self.user_max)
    }
}

/// Backend executing byte copies between kernel slices and validated user
/// virtual addresses.
///
/// Transfers initiated through [`UserSliceReader`] and [`UserSliceWriter`]
/// guarantee that `[addr, addr + slice.len())` has already been validated to
/// lie strictly within the reader/writer's [`UserRange`].
pub trait UserCopyBackend {
    /// Copies `dst.len()` bytes starting at user address `src` into `dst`.
    fn copy_from_user(&self, src: u64, dst: &mut [u8]) -> Result<()>;

    /// Copies `src.len()` bytes into user address `dst`.
    fn copy_to_user(&mut self, dst: u64, src: &[u8]) -> Result<()>;
}

/// Bounds-checked sequential reader over a validated [`UserRange`].
///
/// The internal cursor advances only after a transfer succeeds, so failed or
/// out-of-bounds reads leave the reader position unchanged.
pub struct UserSliceReader<'a, B: UserCopyBackend> {
    backend: &'a B,
    range: UserRange,
    offset: usize,
}

impl<'a, B: UserCopyBackend> UserSliceReader<'a, B> {
    /// Creates a reader over an already-validated [`UserRange`].
    #[inline]
    pub const fn new(backend: &'a B, range: UserRange) -> Self {
        Self {
            backend,
            range,
            offset: 0,
        }
    }

    /// Validates `[addr, addr + len)` against [`USER_MAX_X86_64`] and constructs
    /// a reader.
    #[inline]
    pub const fn from_raw(backend: &'a B, addr: u64, len: usize) -> Result<Self> {
        match UserRange::new(addr, len) {
            Ok(range) => Ok(Self::new(backend, range)),
            Err(e) => Err(e),
        }
    }

    /// Validates `[addr, addr + len)` against `user_max` and constructs a
    /// reader.
    #[inline]
    pub const fn from_raw_with_limit(
        backend: &'a B,
        addr: u64,
        len: usize,
        user_max: u64,
    ) -> Result<Self> {
        match UserRange::with_limit(addr, len, user_max) {
            Ok(range) => Ok(Self::new(backend, range)),
            Err(e) => Err(e),
        }
    }

    /// Underlying validated range.
    #[inline]
    pub const fn range(&self) -> UserRange {
        self.range
    }

    /// Number of bytes already consumed from the start of the range.
    #[inline]
    pub const fn position(&self) -> usize {
        self.offset
    }

    /// Number of unread bytes remaining in the range.
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.range.len().saturating_sub(self.offset)
    }

    /// Returns `true` if no unread bytes remain.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Advances the cursor by `n` bytes without copying.
    ///
    /// Fails closed with [`KernelError::Fault`] if `n > self.remaining()`,
    /// leaving the cursor unchanged.
    #[inline]
    pub fn skip(&mut self, n: usize) -> Result<()> {
        let next = self.offset.checked_add(n).ok_or(KernelError::Fault)?;
        if next > self.range.len() {
            return Err(KernelError::Fault);
        }
        self.offset = next;
        Ok(())
    }

    /// Copies exactly `dst.len()` bytes from the current position into `dst`.
    ///
    /// Returns [`KernelError::Fault`] without calling the backend if
    /// `dst.len() > self.remaining()`. If the backend returns an error, the
    /// cursor is not advanced.
    pub fn read_exact(&mut self, dst: &mut [u8]) -> Result<()> {
        let next = self
            .offset
            .checked_add(dst.len())
            .ok_or(KernelError::Fault)?;
        if next > self.range.len() {
            return Err(KernelError::Fault);
        }
        if dst.is_empty() {
            return Ok(());
        }
        let addr = self
            .range
            .start()
            .checked_add(self.offset as u64)
            .ok_or(KernelError::Fault)?;
        if !self.range.contains(addr, dst.len()) {
            return Err(KernelError::Fault);
        }
        self.backend.copy_from_user(addr, dst)?;
        self.offset = next;
        Ok(())
    }

    /// Reads a [`Pod`] value from the current position.
    ///
    /// Zero-sized `Pod` types succeed without issuing a backend transfer.
    pub fn read_pod<T: Pod>(&mut self) -> Result<T> {
        let mut value = pod::zeroed::<T>();
        self.read_exact(pod::as_bytes_mut(&mut value))?;
        Ok(value)
    }
}

/// Bounds-checked sequential writer over a validated [`UserRange`].
///
/// The internal cursor advances only after a transfer succeeds, so failed or
/// out-of-bounds writes leave the writer position unchanged.
pub struct UserSliceWriter<'a, B: UserCopyBackend> {
    backend: &'a mut B,
    range: UserRange,
    offset: usize,
}

impl<'a, B: UserCopyBackend> UserSliceWriter<'a, B> {
    /// Creates a writer over an already-validated [`UserRange`].
    #[inline]
    pub const fn new(backend: &'a mut B, range: UserRange) -> Self {
        Self {
            backend,
            range,
            offset: 0,
        }
    }

    /// Validates `[addr, addr + len)` against [`USER_MAX_X86_64`] and constructs
    /// a writer.
    #[inline]
    pub const fn from_raw(backend: &'a mut B, addr: u64, len: usize) -> Result<Self> {
        match UserRange::new(addr, len) {
            Ok(range) => Ok(Self::new(backend, range)),
            Err(e) => Err(e),
        }
    }

    /// Validates `[addr, addr + len)` against `user_max` and constructs a
    /// writer.
    #[inline]
    pub const fn from_raw_with_limit(
        backend: &'a mut B,
        addr: u64,
        len: usize,
        user_max: u64,
    ) -> Result<Self> {
        match UserRange::with_limit(addr, len, user_max) {
            Ok(range) => Ok(Self::new(backend, range)),
            Err(e) => Err(e),
        }
    }

    /// Underlying validated range.
    #[inline]
    pub const fn range(&self) -> UserRange {
        self.range
    }

    /// Number of bytes already written from the start of the range.
    #[inline]
    pub const fn position(&self) -> usize {
        self.offset
    }

    /// Number of writable bytes remaining in the range.
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.range.len().saturating_sub(self.offset)
    }

    /// Returns `true` if no writable bytes remain.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Advances the cursor by `n` bytes without writing.
    ///
    /// Fails closed with [`KernelError::Fault`] if `n > self.remaining()`,
    /// leaving the cursor unchanged.
    #[inline]
    pub fn skip(&mut self, n: usize) -> Result<()> {
        let next = self.offset.checked_add(n).ok_or(KernelError::Fault)?;
        if next > self.range.len() {
            return Err(KernelError::Fault);
        }
        self.offset = next;
        Ok(())
    }

    /// Copies all bytes from `src` to the current position in user memory.
    ///
    /// Returns [`KernelError::Fault`] without calling the backend if
    /// `src.len() > self.remaining()`. If the backend returns an error, the
    /// cursor is not advanced.
    pub fn write_all(&mut self, src: &[u8]) -> Result<()> {
        let next = self
            .offset
            .checked_add(src.len())
            .ok_or(KernelError::Fault)?;
        if next > self.range.len() {
            return Err(KernelError::Fault);
        }
        if src.is_empty() {
            return Ok(());
        }
        let addr = self
            .range
            .start()
            .checked_add(self.offset as u64)
            .ok_or(KernelError::Fault)?;
        if !self.range.contains(addr, src.len()) {
            return Err(KernelError::Fault);
        }
        self.backend.copy_to_user(addr, src)?;
        self.offset = next;
        Ok(())
    }

    /// Writes a [`Pod`] value to the current position.
    ///
    /// Zero-sized `Pod` types succeed without issuing a backend transfer.
    pub fn write_pod<T: Pod>(&mut self, value: &T) -> Result<()> {
        self.write_all(pod::as_bytes(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    struct MockUserMem<const N: usize> {
        base: u64,
        bytes: [u8; N],
        read_calls: Cell<usize>,
        write_calls: usize,
        fail_next: bool,
    }

    impl<const N: usize> MockUserMem<N> {
        const fn new(base: u64) -> Self {
            Self {
                base,
                bytes: [0u8; N],
                read_calls: Cell::new(0),
                write_calls: 0,
                fail_next: false,
            }
        }

        fn translate(&self, addr: u64, len: usize) -> Result<(usize, usize)> {
            let rel = addr.checked_sub(self.base).ok_or(KernelError::Fault)?;
            let start = usize::try_from(rel).map_err(|_| KernelError::Fault)?;
            let end = start.checked_add(len).ok_or(KernelError::Fault)?;
            if end > N {
                return Err(KernelError::Fault);
            }
            Ok((start, end))
        }
    }

    impl<const N: usize> UserCopyBackend for MockUserMem<N> {
        fn copy_from_user(&self, src: u64, dst: &mut [u8]) -> Result<()> {
            self.read_calls.set(self.read_calls.get() + 1);
            if self.fail_next {
                return Err(KernelError::Fault);
            }
            let (start, end) = self.translate(src, dst.len())?;
            dst.copy_from_slice(&self.bytes[start..end]);
            Ok(())
        }

        fn copy_to_user(&mut self, dst: u64, src: &[u8]) -> Result<()> {
            self.write_calls += 1;
            if self.fail_next {
                self.fail_next = false;
                return Err(KernelError::Fault);
            }
            let (start, end) = self.translate(dst, src.len())?;
            self.bytes[start..end].copy_from_slice(src);
            Ok(())
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Pod)]
    struct Header {
        magic: u32,
        version: u16,
        flags: u16,
    }

    #[test]
    fn user_range_rejects_null_guard_non_canonical_kernel_and_overflow() {
        // Null rejected even for zero length.
        assert_eq!(UserRange::new(0, 0), Err(KernelError::Fault));
        assert_eq!(UserRange::new(0, 16), Err(KernelError::Fault));

        // Guard page and boundary.
        assert!(UserRange::new(USER_MAX_X86_64 - 1, 1).is_ok());
        assert!(UserRange::new(USER_MAX_X86_64 - 1, 0).is_ok());
        assert_eq!(
            UserRange::new(USER_MAX_X86_64 - 1, 2),
            Err(KernelError::Fault)
        );
        assert_eq!(UserRange::new(USER_MAX_X86_64, 0), Err(KernelError::Fault));
        assert_eq!(
            UserRange::new(CANONICAL_USER_END, 1),
            Err(KernelError::Fault)
        );

        // Non-canonical gap and kernel high half.
        assert_eq!(
            UserRange::new(0x0000_8000_1000_0000, 8),
            Err(KernelError::Fault)
        );
        assert_eq!(
            UserRange::new(0xFFFF_8000_0000_0000, 8),
            Err(KernelError::Fault)
        );
        assert_eq!(
            UserRange::new(0xFFFF_FFFF_FFFF_FFF8, 16),
            Err(KernelError::Fault)
        );

        // Overflow from valid low address.
        assert_eq!(UserRange::new(0x1000, usize::MAX), Err(KernelError::Fault));

        assert!(is_canonical_user_va(0x1000));
        assert!(!is_canonical_user_va(0));
        assert!(!is_canonical_user_va(USER_MAX_X86_64));
        assert!(!is_canonical_user_va(0xFFFF_8000_0000_0000));
    }

    #[test]
    fn user_range_subrange_and_contains() {
        let r = UserRange::with_limit(0x1000, 32, 0x2000).unwrap();
        assert_eq!(r.end(), 0x1020);
        assert!(r.contains(0x1000, 32));
        assert!(r.contains(0x1010, 16));
        assert!(!r.contains(0x1010, 17));
        assert!(!r.contains(0x0FFF, 1));
        assert!(!r.contains(0x1000, usize::MAX));

        let sub = r.subrange(8, 16).unwrap();
        assert_eq!(sub.start(), 0x1008);
        assert_eq!(sub.len(), 16);
        assert_eq!(sub.user_max(), 0x2000);
        assert_eq!(r.subrange(24, 9), Err(KernelError::Fault));
        assert_eq!(r.subrange(usize::MAX, 1), Err(KernelError::Fault));

        // Empty subrange at the end of a range abutting `user_max` fails closed
        // to preserve `start < user_max`.
        let edge = UserRange::with_limit(0x1FF0, 0x10, 0x2000).unwrap();
        assert_eq!(edge.subrange(0x10, 0), Err(KernelError::Fault));
    }

    #[test]
    fn slice_reader_writer_pod_and_bounds() {
        let mut mem = MockUserMem::<32>::new(0x4000);
        let hdr = Header {
            magic: 0x4D4F_5353,
            version: 2,
            flags: 0x00A5,
        };

        {
            let mut w = UserSliceWriter::from_raw_with_limit(&mut mem, 0x4000, 16, 0x5000).unwrap();
            assert_eq!(w.remaining(), 16);
            w.write_pod(&hdr).unwrap();
            w.write_all(&[1, 2, 3, 4]).unwrap();
            assert_eq!(w.position(), 12);
            assert_eq!(w.remaining(), 4);
            // Zero-length write and ZST Pod do not invoke backend.
            let writes_before = w.backend.write_calls;
            w.write_all(&[]).unwrap();
            w.write_pod(&()).unwrap();
            assert_eq!(w.backend.write_calls, writes_before);

            // Out-of-bounds write fails without invoking backend or moving cursor.
            assert_eq!(w.write_all(&[0u8; 5]), Err(KernelError::Fault));
            assert_eq!(w.backend.write_calls, writes_before);
            assert_eq!(w.position(), 12);

            // Backend failure leaves cursor unchanged.
            w.backend.fail_next = true;
            assert_eq!(w.write_all(&[9, 8]), Err(KernelError::Fault));
            assert_eq!(w.position(), 12);

            w.write_all(&[5, 6, 7, 8]).unwrap();
            assert!(w.is_empty());
        }

        let mut r = UserSliceReader::from_raw_with_limit(&mem, 0x4000, 16, 0x5000).unwrap();
        let got: Header = r.read_pod().unwrap();
        assert_eq!(got, hdr);
        let mut tail = [0u8; 8];
        r.read_exact(&mut tail).unwrap();
        assert_eq!(tail, [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(r.remaining(), 0);

        let reads_before = r.backend.read_calls.get();
        r.read_exact(&mut []).unwrap();
        r.read_pod::<()>().unwrap();
        assert_eq!(r.backend.read_calls.get(), reads_before);

        let mut extra = [0u8; 1];
        assert_eq!(r.read_exact(&mut extra), Err(KernelError::Fault));
        assert_eq!(r.backend.read_calls.get(), reads_before);
        assert_eq!(r.skip(1), Err(KernelError::Fault));
    }

    #[test]
    fn reader_backend_failure_does_not_advance_cursor() {
        let mut mem = MockUserMem::<8>::new(0x1000);
        mem.fail_next = true;
        let mut r = UserSliceReader::from_raw(&mem, 0x1000, 8).unwrap();
        let mut dst = [0u8; 4];
        assert_eq!(r.read_exact(&mut dst), Err(KernelError::Fault));
        assert_eq!(r.position(), 0);
        assert_eq!(r.remaining(), 8);
    }

    #[test]
    fn from_raw_rejects_kernel_addresses() {
        let mut mem = MockUserMem::<8>::new(0x1000);
        assert!(UserSliceReader::from_raw(&mem, 0xFFFF_8000_0000_0000, 4).is_err());
        assert!(UserSliceWriter::from_raw(&mut mem, 0xFFFF_8000_0000_0000, 4).is_err());
        assert!(UserSliceReader::from_raw(&mem, 0, 0).is_err());
        assert!(UserSliceWriter::from_raw(&mut mem, 0, 0).is_err());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    struct BoundedMock {
        base: u64,
        bytes: [u8; 8],
        oob_called: core::cell::Cell<bool>,
    }

    impl BoundedMock {
        fn new(base: u64) -> Self {
            Self {
                base,
                bytes: [0xABu8; 8],
                oob_called: core::cell::Cell::new(false),
            }
        }
    }

    impl UserCopyBackend for BoundedMock {
        fn copy_from_user(&self, src: u64, dst: &mut [u8]) -> Result<()> {
            let Some(rel) = src.checked_sub(self.base) else {
                self.oob_called.set(true);
                return Err(KernelError::Fault);
            };
            let Some(end) = (rel as usize).checked_add(dst.len()) else {
                self.oob_called.set(true);
                return Err(KernelError::Fault);
            };
            if end > self.bytes.len() {
                self.oob_called.set(true);
                return Err(KernelError::Fault);
            }
            dst.copy_from_slice(&self.bytes[rel as usize..end]);
            Ok(())
        }

        fn copy_to_user(&mut self, dst: u64, src: &[u8]) -> Result<()> {
            let Some(rel) = dst.checked_sub(self.base) else {
                self.oob_called.set(true);
                return Err(KernelError::Fault);
            };
            let Some(end) = (rel as usize).checked_add(src.len()) else {
                self.oob_called.set(true);
                return Err(KernelError::Fault);
            };
            if end > self.bytes.len() {
                self.oob_called.set(true);
                return Err(KernelError::Fault);
            }
            self.bytes[rel as usize..end].copy_from_slice(src);
            Ok(())
        }
    }

    #[kani::proof]
    fn kani_user_range_validates_bounds_and_privilege() {
        let addr: u64 = kani::any();
        let len: usize = kani::any();
        let user_max: u64 = kani::any();

        let expected_ok = addr > 0
            && addr < user_max
            && addr
                .checked_add(len as u64)
                .is_some_and(|end| end <= user_max);

        match UserRange::with_limit(addr, len, user_max) {
            Ok(range) => {
                assert!(expected_ok);
                assert!(range.start() > 0);
                assert!(range.start() < user_max);
                assert!(range.end() <= user_max);
                assert_eq!(range.end() - range.start(), len as u64);
                assert_eq!(range.user_max(), user_max);
                assert!(range.contains(range.start(), range.len()));
            }
            Err(err) => {
                assert!(!expected_ok);
                assert_eq!(err, KernelError::Fault);
            }
        }
    }

    #[kani::proof]
    fn kani_user_range_new_separates_x86_64_user_and_kernel() {
        let addr: u64 = kani::any();
        let len: usize = kani::any();

        match UserRange::new(addr, len) {
            Ok(range) => {
                assert!(range.start() >= 1);
                assert!(range.start() < USER_MAX_X86_64);
                assert!(range.end() <= USER_MAX_X86_64);
                assert!(range.end() < CANONICAL_USER_END);
                assert_eq!(range.user_max(), USER_MAX_X86_64);
            }
            Err(err) => {
                assert_eq!(err, KernelError::Fault);
                let valid = addr > 0
                    && addr < USER_MAX_X86_64
                    && addr
                        .checked_add(len as u64)
                        .is_some_and(|end| end <= USER_MAX_X86_64);
                assert!(!valid);
            }
        }
    }

    #[kani::proof]
    fn kani_user_range_subrange_stays_within_parent() {
        let start: u64 = kani::any();
        let len: usize = kani::any();
        let user_max: u64 = kani::any();
        let offset: usize = kani::any();
        let sub_len: usize = kani::any();

        if let Ok(parent) = UserRange::with_limit(start, len, user_max) {
            match parent.subrange(offset, sub_len) {
                Ok(sub) => {
                    assert!(sub.start() >= parent.start());
                    assert!(sub.end() <= parent.end());
                    assert_eq!(sub.len(), sub_len);
                    assert_eq!(sub.user_max(), parent.user_max());
                    assert!(parent.contains(sub.start(), sub.len()));
                }
                Err(err) => {
                    assert_eq!(err, KernelError::Fault);
                    let fits = offset
                        .checked_add(sub_len)
                        .is_some_and(|end| end <= parent.len());
                    let sub_start_in_bounds = parent
                        .start()
                        .checked_add(offset as u64)
                        .is_some_and(|s| s < parent.user_max());
                    assert!(!(fits && sub_start_in_bounds));
                }
            }
        }
    }

    #[kani::proof]
    fn kani_user_slice_reader_and_writer_stay_in_bounds() {
        let mut backend = BoundedMock::new(0x1000);
        let range_len_raw: usize = kani::any();
        let range_len = range_len_raw % 9;
        let req1_raw: usize = kani::any();
        let req1 = req1_raw % 9;
        let req2_raw: usize = kani::any();
        let req2 = req2_raw % 9;

        let range = UserRange::with_limit(0x1000, range_len, 0x2000).unwrap();

        {
            let mut writer = UserSliceWriter::new(&mut backend, range);
            let buf = [0x5Au8; 8];
            let pos0 = writer.position();
            let res1 = writer.write_all(&buf[..req1]);
            assert_eq!(res1.is_ok(), req1 <= range_len);
            assert_eq!(writer.position(), if res1.is_ok() { req1 } else { pos0 });

            let pos1 = writer.position();
            let rem1 = writer.remaining();
            let res2 = writer.write_all(&buf[..req2]);
            assert_eq!(res2.is_ok(), req2 <= rem1);
            assert_eq!(
                writer.position(),
                if res2.is_ok() { pos1 + req2 } else { pos1 }
            );
            assert!(writer.position() <= range_len);
        }
        assert!(!backend.oob_called.get());

        {
            let mut reader = UserSliceReader::new(&backend, range);
            let mut out = [0u8; 8];
            let res1 = reader.read_exact(&mut out[..req1]);
            assert_eq!(res1.is_ok(), req1 <= range_len);
            let pos1 = reader.position();
            let rem1 = reader.remaining();
            let res2 = reader.read_exact(&mut out[..req2]);
            assert_eq!(res2.is_ok(), req2 <= rem1);
            assert_eq!(
                reader.position(),
                if res2.is_ok() { pos1 + req2 } else { pos1 }
            );
            assert!(reader.position() <= range_len);
        }
        assert!(!backend.oob_called.get());
    }
}
