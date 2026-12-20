//! Early and runtime 16550 UART serial console on x86_64 `COM1` (`0x3f8`).
//!
//! Register access uses typed [`PortIo`] descriptors backed by [`X86PortIo`].

use alloc::sync::Weak;
use core::fmt::{self, Write};
use moss_ostd::typed_io::{PortIo, Ro, Wo};

use super::typed_io::X86PortIo;
use crate::{
    console::{Console, tty::TtyInputHandler},
    sync::SpinLock,
};

/// Standard PC/Firecracker COM1 I/O port base address.
pub const COM1_PORT: u16 = 0x3f8;

/// Low-level polling 16550 UART writer.
pub struct Uart16550 {
    io: X86PortIo,
    data: PortIo<u8, Wo>,
    ier: PortIo<u8, Wo>,
    fcr: PortIo<u8, Wo>,
    lcr: PortIo<u8, Wo>,
    mcr: PortIo<u8, Wo>,
    lsr: PortIo<u8, Ro>,
}

impl Uart16550 {
    /// Creates a 16550 UART wrapper for I/O base `base`.
    ///
    /// # Safety
    /// Caller must ensure `base..base + 8` refers to a valid 16550 UART port
    /// range and access is serialized (or emergency panic output).
    pub const unsafe fn new(base: u16) -> Self {
        Self {
            // SAFETY: Caller vouches for port range ownership and ring-0 privilege.
            io: unsafe { X86PortIo::new() },
            data: PortIo::new(base),
            ier: PortIo::new(base + 1),
            fcr: PortIo::new(base + 2),
            lcr: PortIo::new(base + 3),
            mcr: PortIo::new(base + 4),
            lsr: PortIo::new(base + 5),
        }
    }

    /// Initializes the 16550 UART for 115200 baud, 8N1, FIFO enabled, polling mode.
    pub fn init(&self) {
        let _ = self.ier.write(&self.io, 0x00); // Disable interrupts (IER)
        let _ = self.lcr.write(&self.io, 0x80); // Enable DLAB (LCR)
        let _ = self.data.write(&self.io, 0x01); // Divisor low byte = 1 (115200 baud)
        let _ = self.ier.write(&self.io, 0x00); // Divisor high byte = 0
        let _ = self.lcr.write(&self.io, 0x03); // 8 bits, no parity, 1 stop bit (8N1)
        let _ = self.fcr.write(&self.io, 0xC7); // Enable FIFO, clear RX/TX, 14-byte threshold
        let _ = self.mcr.write(&self.io, 0x0B); // IRQs enabled (OUT2), RTS/DSR set
    }

    #[inline]
    fn is_tx_empty(&self) -> bool {
        // Line Status Register (offset +5), bit 5 = Transmitter Holding Register Empty.
        (self.lsr.read(&self.io).unwrap_or(0) & 0x20) != 0
    }

    /// Writes a single raw byte to the UART transmit holding register.
    pub fn write_byte(&self, byte: u8) {
        while !self.is_tx_empty() {
            core::hint::spin_loop();
        }
        let _ = self.data.write(&self.io, byte);
    }

    /// Writes a byte slice to the UART.
    pub fn write_bytes(&self, bytes: &[u8]) {
        for &b in bytes {
            self.write_byte(b);
        }
    }
}

impl Write for Uart16550 {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let mut prev = 0u8;
        for b in s.bytes() {
            if b == b'\n' && prev != b'\r' {
                self.write_byte(b'\r');
            }
            self.write_byte(b);
            prev = b;
        }
        Ok(())
    }
}

// SAFETY: `COM1_PORT` (0x3f8..0x400) is the standard x86 COM1 16550 UART,
// serialized by `COM1`'s IRQ-safe `SpinLock`.
static COM1: SpinLock<Uart16550> = SpinLock::new(unsafe { Uart16550::new(COM1_PORT) });

/// Initializes `COM1` for early boot serial logging.
pub fn init() {
    COM1.lock_save_irq().init();
}

/// Writes formatted output to `COM1` under the IRQ-safe serial spinlock.
pub fn write_fmt(args: fmt::Arguments<'_>) {
    let mut uart = COM1.lock_save_irq();
    let _ = uart.write_fmt(args);
}

/// Lockless emergency writer for panic and fatal exception handlers (e.g. `#DF`),
/// where `COM1` may already be locked on the faulting CPU.
pub fn emergency_write_fmt(args: fmt::Arguments<'_>) {
    // SAFETY: Emergency panic/fault context bypasses `COM1` lock to avoid deadlock.
    let mut uart = unsafe { Uart16550::new(COM1_PORT) };
    let _ = uart.write_fmt(args);
}

/// Moss `Console` implementation backed by `COM1`.
pub struct Com1Console;

impl Console for Com1Console {
    fn write_char(&self, c: char) {
        let mut buf = [0u8; 4];
        let s = c.encode_utf8(&mut buf);
        let mut uart = COM1.lock_save_irq();
        let _ = uart.write_str(s);
    }

    fn write_fmt(&self, args: fmt::Arguments) -> fmt::Result {
        COM1.lock_save_irq().write_fmt(args)
    }

    fn write_buf(&self, buf: &[u8]) {
        COM1.lock_save_irq().write_bytes(buf);
    }

    fn register_input_handler(&self, _handler: Weak<dyn TtyInputHandler>) {}
}

#[macro_export]
macro_rules! serial_print {
    ($($arg:tt)*) => {
        $crate::arch::x86_64::serial::write_fmt(core::format_args!($($arg)*))
    };
}

#[macro_export]
macro_rules! serial_println {
    () => {
        $crate::arch::x86_64::serial::write_fmt(core::format_args!("\n"))
    };
    ($($arg:tt)*) => {
        $crate::arch::x86_64::serial::write_fmt(core::format_args!("{}\n", core::format_args!($($arg)*)))
    };
}
