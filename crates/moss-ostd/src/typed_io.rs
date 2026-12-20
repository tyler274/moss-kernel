//! Compile-time permission- and bounds-checked register, MSR, port I/O, and
//! architectural counter abstractions.
//!
//! Hardware access goes through small traits ([`MmioBackend`], [`MsrBackend`],
//! [`PortIoBackend`], [`ArchCounter`]) so drivers remain testable on the host
//! with mock backends under Miri Tree Borrows while production code passes real
//! [`MmioRegion`] windows or architecture backends.
//!
//! Register permissions ([`Ro`], [`Wo`], [`Rw`], [`Rw1c`]) are checked at
//! compile time, and [`MmioBank`] enforces natural alignment and bank bounds in
//! inline `const` assertions.

use core::marker::PhantomData;
use core::mem::{align_of, size_of};

use libkernel_core::error::{KernelError, Result};

use crate::mmio::{MmioRegion, MmioValue};

mod sealed {
    pub trait Sealed {}

    impl Sealed for super::Ro {}
    impl Sealed for super::Wo {}
    impl Sealed for super::Rw {}
    impl Sealed for super::Rw1c {}

    impl Sealed for u8 {}
    impl Sealed for u16 {}
    impl Sealed for u32 {}
}

/// Sealed marker trait for register access permissions.
pub trait RegPerm: sealed::Sealed + Copy + 'static {}

/// Read-only register permission.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ro;

/// Write-only register permission.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wo;

/// Read-write register permission.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rw;

/// Read / write-1-to-clear register permission.
///
/// Does not implement [`Writable`] so callers use explicit
/// [`clear_bits`](Reg::clear_bits) rather than read-modify-write, preventing
/// accidental clearing of unrelated latched interrupt bits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rw1c;

impl RegPerm for Ro {}
impl RegPerm for Wo {}
impl RegPerm for Rw {}
impl RegPerm for Rw1c {}

/// Permission marker allowing reads.
pub trait Readable: RegPerm {}
impl Readable for Ro {}
impl Readable for Rw {}
impl Readable for Rw1c {}

/// Permission marker allowing plain writes.
pub trait Writable: RegPerm {}
impl Writable for Wo {}
impl Writable for Rw {}

/// Permission marker allowing write-1-to-clear writes.
pub trait Clearable: RegPerm {}
impl Clearable for Rw1c {}

/// Widths supported by x86-style port I/O (`in`/`out` instructions).
pub trait PortValue: sealed::Sealed + Copy + 'static {}
impl PortValue for u8 {}
impl PortValue for u16 {}
impl PortValue for u32 {}

/// Backend executing single-transaction MMIO reads and writes.
pub trait MmioBackend: Send + Sync {
    /// Total accessible size of the backing MMIO window in bytes.
    fn size(&self) -> usize;

    /// Performs a single volatile read of width `V` at byte `offset`.
    fn read_reg<V: MmioValue>(&self, offset: usize) -> Result<V>;

    /// Performs a single volatile write of width `V` at byte `offset`.
    fn write_reg<V: MmioValue>(&self, offset: usize, val: V) -> Result<()>;
}

impl MmioBackend for MmioRegion {
    #[inline]
    fn size(&self) -> usize {
        self.len()
    }

    #[inline]
    fn read_reg<V: MmioValue>(&self, offset: usize) -> Result<V> {
        self.read::<V>(offset)
    }

    #[inline]
    fn write_reg<V: MmioValue>(&self, offset: usize, val: V) -> Result<()> {
        self.write::<V>(offset, val)
    }
}

/// Zero-sized register descriptor encoding width `T`, byte `OFFSET`, and
/// access permission `Perm` at compile time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reg<T: MmioValue, const OFFSET: usize, Perm: RegPerm>(PhantomData<(T, Perm)>);

impl<T: MmioValue, const OFFSET: usize, Perm: RegPerm> Default for Reg<T, OFFSET, Perm> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: MmioValue, const OFFSET: usize, Perm: RegPerm> Reg<T, OFFSET, Perm> {
    /// Byte offset of the register within its bank.
    pub const OFFSET: usize = OFFSET;
    /// Register access width in bytes.
    pub const WIDTH: usize = size_of::<T>();

    /// Constructs the descriptor after checking natural alignment and
    /// non-overflowing end offset at compile time.
    pub const fn new() -> Self {
        const {
            assert!(
                OFFSET.is_multiple_of(align_of::<T>()),
                "register offset must be naturally aligned"
            );
            assert!(
                OFFSET.checked_add(size_of::<T>()).is_some(),
                "register end offset overflows usize"
            );
        }
        Self(PhantomData)
    }

    /// Returns `true` if `OFFSET..OFFSET + size_of::<T>()` fits inside a bank
    /// of `bank_size` bytes without overflow.
    #[inline]
    pub const fn in_bounds(bank_size: usize) -> bool {
        match OFFSET.checked_add(size_of::<T>()) {
            Some(end) => end <= bank_size,
            None => false,
        }
    }

    /// Reads the register from `backend`.
    #[inline]
    pub fn read<B: MmioBackend>(&self, backend: &B) -> Result<T>
    where
        Perm: Readable,
    {
        backend.read_reg::<T>(OFFSET)
    }

    /// Writes `val` to the register on `backend`.
    #[inline]
    pub fn write<B: MmioBackend>(&self, backend: &B, val: T) -> Result<()>
    where
        Perm: Writable,
    {
        backend.write_reg::<T>(OFFSET, val)
    }

    /// Clears latched bits by writing `mask` directly to a write-1-to-clear
    /// register without a read-modify-write cycle.
    #[inline]
    pub fn clear_bits<B: MmioBackend>(&self, backend: &B, mask: T) -> Result<()>
    where
        Perm: Clearable,
    {
        backend.write_reg::<T>(OFFSET, mask)
    }

    /// Performs a read-modify-write update on a read-write register and returns
    /// the newly written value.
    #[inline]
    pub fn modify<B: MmioBackend>(&self, backend: &B, f: impl FnOnce(T) -> T) -> Result<T>
    where
        Perm: Readable + Writable,
    {
        let next = f(self.read(backend)?);
        self.write(backend, next)?;
        Ok(next)
    }
}

/// Bounds-checked MMIO register bank of compile-time size `SIZE`.
///
/// Construction validates `backend.size() >= SIZE`, and each typed accessor
/// proves at compile time that `OFFSET` is naturally aligned and
/// `OFFSET + size_of::<T>() <= SIZE`.
#[derive(Clone, Debug)]
pub struct MmioBank<B: MmioBackend, const SIZE: usize> {
    backend: B,
}

impl<B: MmioBackend, const SIZE: usize> MmioBank<B, SIZE> {
    /// Wraps `backend`, rejecting windows smaller than `SIZE` bytes.
    pub fn new(backend: B) -> Result<Self> {
        if backend.size() < SIZE {
            return Err(KernelError::InvalidValue);
        }
        Ok(Self { backend })
    }

    /// Declared size of the register bank in bytes.
    #[inline]
    pub const fn size(&self) -> usize {
        SIZE
    }

    /// Shared reference to the underlying backend.
    #[inline]
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Reads register `reg`, proving alignment and bank bounds at compile time.
    #[inline]
    pub fn read<T: MmioValue, const OFFSET: usize, P: Readable>(
        &self,
        reg: Reg<T, OFFSET, P>,
    ) -> Result<T> {
        const {
            assert!(
                OFFSET.is_multiple_of(align_of::<T>()),
                "MMIO register offset must be naturally aligned"
            );
            assert!(
                Reg::<T, OFFSET, P>::in_bounds(SIZE),
                "MMIO register exceeds bank bounds"
            );
        }
        reg.read(&self.backend)
    }

    /// Writes `val` to register `reg`, proving alignment and bank bounds at
    /// compile time.
    #[inline]
    pub fn write<T: MmioValue, const OFFSET: usize, P: Writable>(
        &self,
        reg: Reg<T, OFFSET, P>,
        val: T,
    ) -> Result<()> {
        const {
            assert!(
                OFFSET.is_multiple_of(align_of::<T>()),
                "MMIO register offset must be naturally aligned"
            );
            assert!(
                Reg::<T, OFFSET, P>::in_bounds(SIZE),
                "MMIO register exceeds bank bounds"
            );
        }
        reg.write(&self.backend, val)
    }

    /// Clears bits in a write-1-to-clear register, proving alignment and bank
    /// bounds at compile time.
    #[inline]
    pub fn clear_bits<T: MmioValue, const OFFSET: usize, P: Clearable>(
        &self,
        reg: Reg<T, OFFSET, P>,
        mask: T,
    ) -> Result<()> {
        const {
            assert!(
                OFFSET.is_multiple_of(align_of::<T>()),
                "MMIO register offset must be naturally aligned"
            );
            assert!(
                Reg::<T, OFFSET, P>::in_bounds(SIZE),
                "MMIO register exceeds bank bounds"
            );
        }
        reg.clear_bits(&self.backend, mask)
    }

    /// Performs a read-modify-write update on a read-write register, proving
    /// alignment and bank bounds at compile time.
    #[inline]
    pub fn modify<T: MmioValue, const OFFSET: usize, P: Readable + Writable>(
        &self,
        reg: Reg<T, OFFSET, P>,
        f: impl FnOnce(T) -> T,
    ) -> Result<T> {
        const {
            assert!(
                OFFSET.is_multiple_of(align_of::<T>()),
                "MMIO register offset must be naturally aligned"
            );
            assert!(
                Reg::<T, OFFSET, P>::in_bounds(SIZE),
                "MMIO register exceeds bank bounds"
            );
        }
        reg.modify(&self.backend, f)
    }
}

/// Generates a `Send + Sync` typed register-block wrapper over
/// [`MmioBank<B, SIZE>`] with compile-time permission and bounds checking.
///
/// # Example
///
/// ```
/// use moss_ostd::mmio_regs;
///
/// mmio_regs! {
///     /// Example device register block.
///     pub struct DemoRegs<0x10> {
///         /// Read-only status register.
///         0x00 => status: u32 [Ro],
///         /// Write-only doorbell register.
///         0x04 => doorbell: u32 [Wo],
///         /// Read-write control register.
///         0x08 => ctrl: u32 [Rw],
///         /// Write-1-to-clear interrupt status register.
///         0x0c => irq_status: u32 [Rw1c],
///     }
/// }
/// # fn main() {}
/// ```
#[macro_export]
macro_rules! mmio_regs {
    (
        $(#[$meta:meta])*
        $vis:vis struct $name:ident < $size:literal > {
            $(
                $(#[$rmeta:meta])*
                $offset:literal => $field:ident : $ty:ty [ $perm:ident ]
            ),* $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Debug)]
        $vis struct $name<B: $crate::typed_io::MmioBackend> {
            bank: $crate::typed_io::MmioBank<B, { $size }>,
        }

        impl<B: $crate::typed_io::MmioBackend> $name<B> {
            /// Wraps `backend` after verifying its window is at least `SIZE` bytes.
            #[inline]
            $vis fn new(backend: B) -> $crate::__core::error::Result<Self> {
                Ok(Self {
                    bank: $crate::typed_io::MmioBank::new(backend)?,
                })
            }

            /// Returns the underlying bounds-checked [`MmioBank`]($crate::typed_io::MmioBank).
            #[inline]
            $vis fn bank(&self) -> &$crate::typed_io::MmioBank<B, { $size }> {
                &self.bank
            }

            $(
                $crate::mmio_regs!(@method $vis, $(#[$rmeta])*, $offset, $field, $ty, $perm);
            )*
        }
    };
    (@method $vis:vis, $(#[$rmeta:meta])*, $offset:expr, $field:ident, $ty:ty, Ro) => {
        $crate::__paste::paste! {
            $(#[$rmeta])*
            #[inline]
            $vis fn [<read_ $field>](&self) -> $crate::__core::error::Result<$ty> {
                self.bank.read($crate::typed_io::Reg::<$ty, { $offset }, $crate::typed_io::Ro>::new())
            }
        }
    };
    (@method $vis:vis, $(#[$rmeta:meta])*, $offset:expr, $field:ident, $ty:ty, Wo) => {
        $crate::__paste::paste! {
            $(#[$rmeta])*
            #[inline]
            $vis fn [<write_ $field>](&self, val: $ty) -> $crate::__core::error::Result<()> {
                self.bank.write($crate::typed_io::Reg::<$ty, { $offset }, $crate::typed_io::Wo>::new(), val)
            }
        }
    };
    (@method $vis:vis, $(#[$rmeta:meta])*, $offset:expr, $field:ident, $ty:ty, Rw) => {
        $crate::__paste::paste! {
            $(#[$rmeta])*
            #[inline]
            $vis fn [<read_ $field>](&self) -> $crate::__core::error::Result<$ty> {
                self.bank.read($crate::typed_io::Reg::<$ty, { $offset }, $crate::typed_io::Rw>::new())
            }

            $(#[$rmeta])*
            #[inline]
            $vis fn [<write_ $field>](&self, val: $ty) -> $crate::__core::error::Result<()> {
                self.bank.write($crate::typed_io::Reg::<$ty, { $offset }, $crate::typed_io::Rw>::new(), val)
            }

            $(#[$rmeta])*
            #[inline]
            $vis fn [<modify_ $field>](
                &self,
                f: impl FnOnce($ty) -> $ty,
            ) -> $crate::__core::error::Result<$ty> {
                self.bank.modify($crate::typed_io::Reg::<$ty, { $offset }, $crate::typed_io::Rw>::new(), f)
            }
        }
    };
    (@method $vis:vis, $(#[$rmeta:meta])*, $offset:expr, $field:ident, $ty:ty, Rw1c) => {
        $crate::__paste::paste! {
            $(#[$rmeta])*
            #[inline]
            $vis fn [<read_ $field>](&self) -> $crate::__core::error::Result<$ty> {
                self.bank.read($crate::typed_io::Reg::<$ty, { $offset }, $crate::typed_io::Rw1c>::new())
            }

            $(#[$rmeta])*
            #[inline]
            $vis fn [<clear_ $field>](&self, mask: $ty) -> $crate::__core::error::Result<()> {
                self.bank.clear_bits($crate::typed_io::Reg::<$ty, { $offset }, $crate::typed_io::Rw1c>::new(), mask)
            }
        }
    };
}

/// Backend reading and writing 64-bit model-specific registers (MSRs).
pub trait MsrBackend: Send + Sync {
    /// Reads the 64-bit MSR at `addr`.
    fn read_msr(&self, addr: u32) -> Result<u64>;

    /// Writes `val` to the 64-bit MSR at `addr`.
    fn write_msr(&self, addr: u32, val: u64) -> Result<()>;
}

/// Typed descriptor for a 64-bit MSR at architectural address `ADDR`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Msr<const ADDR: u32, Perm: RegPerm>(PhantomData<Perm>);

impl<const ADDR: u32, Perm: RegPerm> Default for Msr<ADDR, Perm> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const ADDR: u32, Perm: RegPerm> Msr<ADDR, Perm> {
    /// Architectural MSR address.
    pub const ADDR: u32 = ADDR;

    /// Constructs the MSR descriptor.
    pub const fn new() -> Self {
        Self(PhantomData)
    }

    /// Returns the architectural MSR address.
    #[inline]
    pub const fn addr(&self) -> u32 {
        ADDR
    }

    /// Reads the MSR through `backend`.
    #[inline]
    pub fn read<B: MsrBackend>(&self, backend: &B) -> Result<u64>
    where
        Perm: Readable,
    {
        backend.read_msr(ADDR)
    }

    /// Writes `val` to the MSR through `backend`.
    #[inline]
    pub fn write<B: MsrBackend>(&self, backend: &B, val: u64) -> Result<()>
    where
        Perm: Writable,
    {
        backend.write_msr(ADDR, val)
    }

    /// Performs a read-modify-write update on a read-write MSR.
    #[inline]
    pub fn modify<B: MsrBackend>(&self, backend: &B, f: impl FnOnce(u64) -> u64) -> Result<u64>
    where
        Perm: Readable + Writable,
    {
        let next = f(self.read(backend)?);
        self.write(backend, next)?;
        Ok(next)
    }
}

/// Backend executing x86-style port I/O transactions.
pub trait PortIoBackend: Send + Sync {
    /// Reads a value of width `V` from I/O `port`.
    fn port_read<V: PortValue>(&self, port: u16) -> Result<V>;

    /// Writes `val` of width `V` to I/O `port`.
    fn port_write<V: PortValue>(&self, port: u16, val: V) -> Result<()>;
}

/// Typed descriptor for an I/O port carrying width `T` with permission `Perm`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortIo<T: PortValue, Perm: RegPerm> {
    port: u16,
    _marker: PhantomData<(T, Perm)>,
}

impl<T: PortValue, Perm: RegPerm> PortIo<T, Perm> {
    /// Creates a typed port descriptor for `port`.
    pub const fn new(port: u16) -> Self {
        Self {
            port,
            _marker: PhantomData,
        }
    }

    /// Returns the numeric I/O port address.
    #[inline]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Reads from the port via `backend`.
    #[inline]
    pub fn read<B: PortIoBackend>(&self, backend: &B) -> Result<T>
    where
        Perm: Readable,
    {
        backend.port_read::<T>(self.port)
    }

    /// Writes `val` to the port via `backend`.
    #[inline]
    pub fn write<B: PortIoBackend>(&self, backend: &B, val: T) -> Result<()>
    where
        Perm: Writable,
    {
        backend.port_write::<T>(self.port, val)
    }

    /// Performs a read-modify-write update on a read-write port.
    #[inline]
    pub fn modify<B: PortIoBackend>(&self, backend: &B, f: impl FnOnce(T) -> T) -> Result<T>
    where
        Perm: Readable + Writable,
    {
        let next = f(self.read(backend)?);
        self.write(backend, next)?;
        Ok(next)
    }
}

/// Architecture-independent interface for monotonic hardware counters (e.g.
/// x86_64 TSC, ARM64 `CNTVCT_EL0`, RISC-V `time`).
pub trait ArchCounter: Send + Sync {
    /// Reads the current raw counter tick value.
    fn read_counter(&self) -> u64;

    /// Nominal counter frequency in ticks per second (Hz).
    fn frequency_hz(&self) -> u64;

    /// Returns ticks elapsed since `start`, handling 64-bit wraparound.
    #[inline]
    fn elapsed_since(&self, start: u64) -> u64 {
        self.read_counter().wrapping_sub(start)
    }

    /// Converts `cycles` into nanoseconds using checked 128-bit arithmetic.
    ///
    /// Returns `None` if `frequency_hz()` is zero or the result overflows `u64`.
    #[inline]
    fn cycles_to_ns(&self, cycles: u64) -> Option<u64> {
        let freq = self.frequency_hz();
        if freq == 0 {
            return None;
        }
        let ns = (cycles as u128).checked_mul(1_000_000_000u128)? / (freq as u128);
        u64::try_from(ns).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mmio::MmioRegion;
    use libkernel_memory::address::VA;
    use std::sync::Mutex;

    mmio_regs! {
        pub struct TestDevRegs<0x10> {
            0x00 => status: u32 [Ro],
            0x04 => doorbell: u32 [Wo],
            0x08 => ctrl: u32 [Rw],
            0x0c => irq_status: u32 [Rw1c],
        }
    }

    struct MockMmio<const N: usize> {
        bytes: Mutex<[u8; N]>,
        last_write: Mutex<Option<(usize, u64)>>,
    }

    impl<const N: usize> MockMmio<N> {
        fn new() -> Self {
            Self {
                bytes: Mutex::new([0u8; N]),
                last_write: Mutex::new(None),
            }
        }
    }

    impl<const N: usize> MmioBackend for MockMmio<N> {
        fn size(&self) -> usize {
            N
        }

        fn read_reg<V: MmioValue>(&self, offset: usize) -> Result<V> {
            let end = offset
                .checked_add(size_of::<V>())
                .ok_or(KernelError::InvalidValue)?;
            if end > N || !offset.is_multiple_of(align_of::<V>()) {
                return Err(KernelError::InvalidValue);
            }
            let buf = self.bytes.lock().unwrap();
            let raw = &buf[offset..end];
            // SAFETY: `V` is sealed to `{u8, u16, u32, u64}` and `raw.len() == size_of::<V>()`.
            Ok(unsafe { core::ptr::read_unaligned(raw.as_ptr().cast::<V>()) })
        }

        fn write_reg<V: MmioValue>(&self, offset: usize, val: V) -> Result<()> {
            let end = offset
                .checked_add(size_of::<V>())
                .ok_or(KernelError::InvalidValue)?;
            if end > N || !offset.is_multiple_of(align_of::<V>()) {
                return Err(KernelError::InvalidValue);
            }
            let mut buf = self.bytes.lock().unwrap();
            // SAFETY: `V` is sealed to `{u8, u16, u32, u64}` with no padding.
            let src = unsafe {
                core::slice::from_raw_parts(core::ptr::from_ref(&val).cast::<u8>(), size_of::<V>())
            };
            buf[offset..end].copy_from_slice(src);
            let mut tmp = [0u8; 8];
            tmp[..src.len()].copy_from_slice(src);
            let wide = u64::from_ne_bytes(tmp);
            *self.last_write.lock().unwrap() = Some((offset, wide));
            Ok(())
        }
    }

    struct MockMsr {
        val: Mutex<u64>,
    }

    impl MsrBackend for MockMsr {
        fn read_msr(&self, _addr: u32) -> Result<u64> {
            Ok(*self.val.lock().unwrap())
        }

        fn write_msr(&self, _addr: u32, val: u64) -> Result<()> {
            *self.val.lock().unwrap() = val;
            Ok(())
        }
    }

    struct MockPort(Mutex<u32>);

    impl PortIoBackend for MockPort {
        fn port_read<V: PortValue>(&self, _port: u16) -> Result<V> {
            let bytes = self.0.lock().unwrap().to_ne_bytes();
            // SAFETY: `V` is sealed to `{u8, u16, u32}`, all <= 4 bytes.
            Ok(unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast::<V>()) })
        }

        fn port_write<V: PortValue>(&self, _port: u16, val: V) -> Result<()> {
            let mut tmp = [0u8; 4];
            // SAFETY: `V` is sealed to `{u8, u16, u32}` with no padding.
            let src = unsafe {
                core::slice::from_raw_parts(core::ptr::from_ref(&val).cast::<u8>(), size_of::<V>())
            };
            tmp[..src.len()].copy_from_slice(src);
            *self.0.lock().unwrap() = u32::from_ne_bytes(tmp);
            Ok(())
        }
    }

    struct MockCounter {
        ticks: u64,
        freq: u64,
    }

    impl ArchCounter for MockCounter {
        fn read_counter(&self) -> u64 {
            self.ticks
        }

        fn frequency_hz(&self) -> u64 {
            self.freq
        }
    }

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn mmio_regs_macro_and_mock_backend() {
        assert_send_sync::<TestDevRegs<MockMmio<0x10>>>();
        assert_send_sync::<TestDevRegs<MmioRegion>>();

        let backend = MockMmio::<0x10>::new();
        backend.bytes.lock().unwrap()[0..4].copy_from_slice(&0x1234_5678u32.to_ne_bytes());
        backend.bytes.lock().unwrap()[12..16].copy_from_slice(&0x0000_00F0u32.to_ne_bytes());

        let regs = TestDevRegs::new(backend).unwrap();
        assert_eq!(regs.read_status().unwrap(), 0x1234_5678);

        regs.write_doorbell(0xCAFE).unwrap();
        assert_eq!(
            *regs.bank().backend().last_write.lock().unwrap(),
            Some((0x04, 0xCAFE))
        );

        regs.write_ctrl(0x01).unwrap();
        assert_eq!(regs.modify_ctrl(|v| v | 0x08).unwrap(), 0x09);
        assert_eq!(regs.read_ctrl().unwrap(), 0x09);

        // RW1C writes exact mask without modifying unrelated bits.
        assert_eq!(regs.read_irq_status().unwrap(), 0x00F0);
        regs.clear_irq_status(0x0020).unwrap();
        assert_eq!(
            *regs.bank().backend().last_write.lock().unwrap(),
            Some((0x0c, 0x0020))
        );

        // Too-small backend is rejected.
        assert!(TestDevRegs::new(MockMmio::<0x08>::new()).is_err());
    }

    #[test]
    fn mmio_region_backend_works_under_miri() {
        let mut backing = [0u64; 2];
        let base = backing.as_mut_ptr().expose_provenance();
        // SAFETY: `backing` outlives `regs`, is exclusively accessed via `regs`,
        // and this test is single-threaded.
        let region = unsafe { MmioRegion::new(VA::from_value(base), size_of_val(&backing)) };
        let regs = TestDevRegs::new(region).unwrap();
        regs.write_ctrl(0xDEAD_BEEF).unwrap();
        assert_eq!(regs.read_ctrl().unwrap(), 0xDEAD_BEEF);
        assert_eq!(regs.modify_ctrl(|v| v ^ 0xFF).unwrap(), 0xDEAD_BE10);
    }

    #[test]
    fn msr_port_and_counter_typed_ops() {
        let msr_backend = MockMsr {
            val: Mutex::new(0x10),
        };
        let efer = Msr::<0xC000_0080, Rw>::new();
        assert_eq!(efer.addr(), 0xC000_0080);
        assert_eq!(efer.read(&msr_backend).unwrap(), 0x10);
        assert_eq!(efer.modify(&msr_backend, |v| v | 0x800).unwrap(), 0x810);

        let port_backend = MockPort(Mutex::new(0));
        let com1 = PortIo::<u8, Rw>::new(0x3F8);
        assert_eq!(com1.port(), 0x3F8);
        com1.write(&port_backend, b'A').unwrap();
        assert_eq!(com1.read(&port_backend).unwrap(), b'A');
        assert_eq!(com1.modify(&port_backend, |v| v + 1).unwrap(), b'B');

        let ctr = MockCounter {
            ticks: 10,
            freq: 2_000_000_000,
        };
        assert_eq!(ctr.elapsed_since(u64::MAX - 5), 16);
        assert_eq!(ctr.cycles_to_ns(4_000_000_000), Some(2_000_000_000));
        assert_eq!(MockCounter { ticks: 0, freq: 0 }.cycles_to_ns(10), None);
        assert_eq!(
            MockCounter {
                ticks: 0,
                freq: 1_000
            }
            .cycles_to_ns(u64::MAX),
            None
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_reg_in_bounds_no_overflow() {
        assert!(Reg::<u32, 0, Ro>::in_bounds(4));
        assert!(!Reg::<u32, 4, Ro>::in_bounds(4));
        assert!(!Reg::<u64, { usize::MAX - 3 }, Rw>::in_bounds(usize::MAX));
        assert!(Reg::<u8, 0, Wo>::in_bounds(1));
        assert!(!Reg::<u8, 0, Wo>::in_bounds(0));
    }

    #[kani::proof]
    fn kani_arch_counter_cycles_to_ns_no_panic() {
        struct SymCounter {
            ticks: u64,
            freq: u64,
        }
        impl ArchCounter for SymCounter {
            fn read_counter(&self) -> u64 {
                self.ticks
            }
            fn frequency_hz(&self) -> u64 {
                self.freq
            }
        }
        let ticks: u64 = kani::any();
        let start: u64 = kani::any();
        let freq: u64 = kani::any();
        let cycles: u64 = kani::any();
        let ctr = SymCounter { ticks, freq };
        assert_eq!(ctr.elapsed_since(start), ticks.wrapping_sub(start));
        let res = ctr.cycles_to_ns(cycles);
        if freq == 0 {
            assert_eq!(res, None);
        }
    }
}
