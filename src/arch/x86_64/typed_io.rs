//! Concrete `x86_64` [`PortIoBackend`] and [`MsrBackend`] implementations for
//! [`moss_ostd::typed_io`].

use core::any::{Any, TypeId};

use libkernel::error::{KernelError, Result};
use moss_ostd::typed_io::{MsrBackend, PortIoBackend, PortValue};

use super::cpu_ops;

/// Scoped capability backend executing x86 `in`/`out` port I/O instructions.
#[derive(Clone, Copy, Debug)]
pub struct X86PortIo(());

impl X86PortIo {
    /// Creates an x86 port I/O backend token.
    ///
    /// # Safety
    /// Caller must ensure ring-0 privilege and appropriate serialization or
    /// exclusive ownership of the I/O ports accessed through this backend.
    #[inline]
    pub const unsafe fn new() -> Self {
        Self(())
    }
}

impl PortIoBackend for X86PortIo {
    #[inline]
    fn port_read<V: PortValue>(&self, port: u16) -> Result<V> {
        let out: Option<V> = if TypeId::of::<V>() == TypeId::of::<u8>() {
            // SAFETY: Guaranteed by `X86PortIo::new()` precondition.
            let v = unsafe { cpu_ops::inb(port) };
            (&v as &dyn Any).downcast_ref::<V>().copied()
        } else if TypeId::of::<V>() == TypeId::of::<u16>() {
            // SAFETY: Guaranteed by `X86PortIo::new()` precondition.
            let v = unsafe { cpu_ops::inw(port) };
            (&v as &dyn Any).downcast_ref::<V>().copied()
        } else if TypeId::of::<V>() == TypeId::of::<u32>() {
            // SAFETY: Guaranteed by `X86PortIo::new()` precondition.
            let v = unsafe { cpu_ops::inl(port) };
            (&v as &dyn Any).downcast_ref::<V>().copied()
        } else {
            None
        };
        out.ok_or(KernelError::NotSupported)
    }

    #[inline]
    fn port_write<V: PortValue>(&self, port: u16, val: V) -> Result<()> {
        let any: &dyn Any = &val;
        if let Some(&v) = any.downcast_ref::<u8>() {
            // SAFETY: Guaranteed by `X86PortIo::new()` precondition.
            unsafe { cpu_ops::outb(port, v) };
            Ok(())
        } else if let Some(&v) = any.downcast_ref::<u16>() {
            // SAFETY: Guaranteed by `X86PortIo::new()` precondition.
            unsafe { cpu_ops::outw(port, v) };
            Ok(())
        } else if let Some(&v) = any.downcast_ref::<u32>() {
            // SAFETY: Guaranteed by `X86PortIo::new()` precondition.
            unsafe { cpu_ops::outl(port, v) };
            Ok(())
        } else {
            Err(KernelError::NotSupported)
        }
    }
}

/// Scoped capability backend executing x86 `rdmsr`/`wrmsr` instructions.
#[derive(Clone, Copy, Debug)]
pub struct X86Msr(());

impl X86Msr {
    /// Creates an x86 MSR backend token.
    ///
    /// # Safety
    /// Caller must ensure ring-0 privilege and that only valid, architecturally
    /// supported MSR addresses are accessed with safe values.
    #[inline]
    pub const unsafe fn new() -> Self {
        Self(())
    }
}

impl MsrBackend for X86Msr {
    #[inline]
    fn read_msr(&self, addr: u32) -> Result<u64> {
        // SAFETY: Guaranteed by `X86Msr::new()` precondition.
        Ok(unsafe { cpu_ops::rdmsr(addr) })
    }

    #[inline]
    fn write_msr(&self, addr: u32, val: u64) -> Result<()> {
        // SAFETY: Guaranteed by `X86Msr::new()` precondition.
        unsafe { cpu_ops::wrmsr(addr, val) };
        Ok(())
    }
}
