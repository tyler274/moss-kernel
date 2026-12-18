//! A write-only 16550 UART model for COM1, enough for a polled console.

use crate::guest::COM1;

/// Line status register offset.
const LSR: u16 = 5;
/// LSR: transmit holding register and transmitter empty.
const LSR_THR_EMPTY: u8 = 0x60;

/// COM1 as the guest sees it. Bytes written to the data port go to `out`.
#[derive(Debug, Default)]
pub struct Serial {
    /// Bytes the guest transmitted.
    pub out: Vec<u8>,
}

impl Serial {
    /// Whether `port` belongs to COM1.
    pub fn claims(port: u16) -> bool {
        (COM1..COM1 + 8).contains(&port)
    }

    /// Handles an `OUT` of `byte` to `port`.
    pub fn write(&mut self, port: u16, byte: u8) {
        if port == COM1 {
            self.out.push(byte);
        }
    }

    /// Handles an `IN` from `port`. The transmitter is always ready.
    pub fn read(&self, port: u16) -> u8 {
        if port == COM1 + LSR { LSR_THR_EMPTY } else { 0 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_port_collects_bytes_and_other_ports_do_not() {
        let mut s = Serial::default();
        s.write(COM1, b'h');
        s.write(COM1 + 1, b'x');
        s.write(COM1, b'i');
        assert_eq!(s.out, b"hi");
        assert!(Serial::claims(COM1 + 7));
        assert!(!Serial::claims(COM1 + 8));
        assert!(!Serial::claims(0x80));
    }

    #[test]
    fn lsr_reports_transmitter_ready() {
        let s = Serial::default();
        assert_eq!(s.read(COM1 + LSR) & 0x20, 0x20);
        assert_eq!(s.read(COM1), 0);
    }
}
