//! Pure-safe Linux TTY `termios` flags, ioctl constants, output post-processing
//! (`OPOST` / `ONLCR`), and canonical/raw input line editing state machine.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::vec::Vec;
use bitflags::bitflags;

/// Termios flag word type (`tcflag_t`).
pub type Tcflag = u32;
/// Control character element type (`cc_t`).
pub type Cc = u8;

/// `c_cc` array length on Linux x86_64/aarch64 `struct termios`.
pub const NCCS: usize = 19;

/// Interrupt control character index (`^C`).
pub const VINTR: usize = 0;
/// Quit control character index (`^\`).
pub const VQUIT: usize = 1;
/// Erase control character index (`DEL`).
pub const VERASE: usize = 2;
/// Line kill control character index (`^U`).
pub const VKILL: usize = 3;
/// End-of-file control character index (`^D`).
pub const VEOF: usize = 4;
/// Non-canonical read timeout index.
pub const VTIME: usize = 5;
/// Non-canonical minimum byte count index.
pub const VMIN: usize = 6;
/// Suspend control character index (`^Z`).
pub const VSUSP: usize = 10;

/// Get `struct termios`.
pub const TCGETS: usize = 0x5401;
/// Set `struct termios`.
pub const TCSETS: usize = 0x5402;
/// Drain output then set `struct termios`.
pub const TCSETSW: usize = 0x5403;
/// Get terminal window size.
pub const TIOCGWINSZ: usize = 0x5413;
/// Set terminal window size.
pub const TIOCSWINSZ: usize = 0x5414;
/// Get foreground process group ID.
pub const TIOCGPGRP: usize = 0x540F;
/// Set foreground process group ID.
pub const TIOCSPGRP: usize = 0x5410;
/// Get `struct termios2`.
pub const TCGETS2: usize = 0x802c_542a;
/// Set `struct termios2`.
pub const TCSETS2: usize = 0x402c_542b;
/// Drain output then set `struct termios2`.
pub const TCSETSW2: usize = 0x402c_542c;

/// Default baud rate reported for serial/console TTYs.
pub const DEFAULT_BAUD: u32 = 38400;
/// Default terminal row count.
pub const DEFAULT_WIN_ROWS: u16 = 33;
/// Default terminal column count.
pub const DEFAULT_WIN_COLS: u16 = 136;

bitflags! {
    /// Input mode flags (`c_iflag`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct TermiosInputFlags: Tcflag {
        /// Ignore break condition.
        const IGNBRK = 0x001;
        /// Signal interrupt on break.
        const BRKINT = 0x002;
        /// Ignore framing and parity errors.
        const IGNPAR = 0x004;
        /// Mark parity and framing errors.
        const PARMRK = 0x008;
        /// Enable input parity checking.
        const INPCK  = 0x010;
        /// Strip 8th bit off input characters.
        const ISTRIP = 0x020;
        /// Translate NL to CR on input.
        const INLCR  = 0x040;
        /// Ignore CR on input.
        const IGNCR  = 0x080;
        /// Translate CR to NL on input.
        const ICRNL  = 0x100;
        /// Allow any character to restart stopped output.
        const IXANY  = 0x800;
    }

    /// Control mode flags (`c_cflag`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct TermiosControlFlags: u32 {
        /// 8 bits per character.
        const CS8     = 0x0000_0030;
        /// Send two stop bits.
        const CSTOPB  = 0x0000_0040;
        /// Enable receiver.
        const CREAD   = 0x0000_0080;
        /// Enable parity generation and checking.
        const PARENB  = 0x0000_0100;
        /// Use odd parity instead of even.
        const PARODD  = 0x0000_0200;
        /// Hang up on last close.
        const HUPCL   = 0x0000_0400;
        /// Ignore modem control lines.
        const CLOCAL  = 0x0000_0800;
        /// Extra baud rate selector bit.
        const CBAUDEX = 0x0000_1000;
    }

    /// Output mode flags (`c_oflag`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct TermiosOutputFlags: Tcflag {
        /// Perform implementation-defined output processing.
        const OPOST  = 0x01;
        /// Map NL to CR-NL on output.
        const ONLCR  = 0x04;
        /// Map CR to NL on output.
        const OCRNL  = 0x08;
        /// Do not output CR at column 0.
        const ONOCR  = 0x10;
        /// NL performs CR function.
        const ONLRET = 0x20;
        /// Send fill characters for delay.
        const OFILL  = 0x40;
        /// Fill character is DEL instead of NUL.
        const OFDEL  = 0x80;
    }

    /// Local mode flags (`c_lflag`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct TermiosLocalFlags: Tcflag {
        /// Generate signals for `INTR`, `QUIT`, and `SUSP`.
        const ISIG    = 0x00001;
        /// Enable canonical line-buffered input mode.
        const ICANON  = 0x00002;
        /// Legacy uppercase presentation mode.
        const XCASE   = 0x00004;
        /// Echo input characters.
        const ECHO    = 0x00008;
        /// Echo erase character as BS-SP-BS.
        const ECHOE   = 0x00010;
        /// Echo NL after kill character.
        const ECHOK   = 0x00020;
        /// Echo NL even if `ECHO` is off.
        const ECHONL  = 0x00040;
        /// Disable flushing queues on signal chars.
        const NOFLSH  = 0x00080;
        /// Send `SIGTTOU` for background output.
        const TOSTOP  = 0x00100;
        /// Echo control chars as `^X`.
        const ECHOCTL = 0x00200;
        /// Print erased chars between `\`.
        const ECHOPRT = 0x00400;
        /// Erase killed line by erasing each char.
        const ECHOKE  = 0x00800;
        /// Output is being flushed.
        const FLUSHO  = 0x01000;
        /// Retype pending input on next read.
        const PENDIN  = 0x04000;
        /// Enable extended input processing.
        const IEXTEN  = 0x08000;
        /// External processing mode.
        const EXTPROC = 0x10000;
    }
}

/// Returns the default `c_cc` control character table matching Linux defaults.
#[must_use]
pub const fn default_termios_cc() -> [Cc; NCCS] {
    let mut c_cc = [0; NCCS];
    c_cc[VINTR] = 3; // ^C
    c_cc[VQUIT] = 28; // ^\
    c_cc[VERASE] = 127; // DEL
    c_cc[VKILL] = 21; // ^U
    c_cc[VEOF] = 4; // ^D
    c_cc[VMIN] = 1;
    c_cc[VTIME] = 0;
    c_cc[VSUSP] = 26; // ^Z
    c_cc
}

/// Signal generated by a TTY control character when `ISIG` is enabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TtySignal {
    /// `SIGINT` (`^C`).
    Int,
    /// `SIGQUIT` (`^\`).
    Quit,
    /// `SIGTSTP` (`^Z`).
    Tstp,
}

impl TtySignal {
    /// Returns the echo string displayed when `ECHO` is enabled.
    #[must_use]
    pub const fn echo_bytes(self) -> &'static [u8] {
        match self {
            TtySignal::Int => b"^C\r\n",
            TtySignal::Quit => b"^\\\r\n",
            TtySignal::Tstp => b"^Z\r\n",
        }
    }
}

/// Output action produced by [`LineEditor::process_byte`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditAction {
    /// Send a signal to the foreground process group and optionally echo it.
    Signal {
        /// Signal to raise.
        signal: TtySignal,
        /// Echo sequence to write, if `ECHO` is set.
        echo: Option<&'static [u8]>,
    },
    /// Raw mode byte ready to push into the cooked pipe.
    RawByte {
        /// Input byte.
        byte: u8,
        /// Whether to echo the byte on successful enqueue.
        echo: bool,
    },
    /// Flush the completed line buffer to the cooked pipe and clear it.
    FlushLine {
        /// Whether to echo `\r\n` before flushing.
        echo_crlf: bool,
    },
    /// Erase `count` characters visually with `\x08 \x08`.
    EchoErase {
        /// Number of backspace-space-backspace sequences to emit.
        count: usize,
    },
    /// Signal EOF to blocked readers.
    Eof,
    /// Echo a single accepted canonical character.
    EchoByte(u8),
    /// No external action required.
    None,
}

/// Pure-safe canonical/raw line editing buffer for TTY input cooking.
#[derive(Clone, Debug)]
pub struct LineEditor {
    buf: Vec<u8>,
}

impl LineEditor {
    /// Creates a new line editor with capacity `cap`.
    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    /// Returns the currently buffered canonical line bytes.
    #[must_use]
    pub fn pending(&self) -> &[u8] {
        &self.buf
    }

    /// Clears the pending canonical line buffer.
    pub fn clear(&mut self) {
        self.buf.clear();
    }

    /// Processes a single input byte under the active `c_lflag` and `c_cc`.
    pub fn process_byte(
        &mut self,
        byte: u8,
        lflag: TermiosLocalFlags,
        c_cc: &[Cc; NCCS],
    ) -> EditAction {
        let echo_enabled = lflag.contains(TermiosLocalFlags::ECHO);
        let echoe_enabled = lflag.contains(TermiosLocalFlags::ECHOE);

        if lflag.contains(TermiosLocalFlags::ISIG) {
            let sig = if byte == c_cc[VINTR] {
                Some(TtySignal::Int)
            } else if byte == c_cc[VQUIT] {
                Some(TtySignal::Quit)
            } else if byte == c_cc[VSUSP] {
                Some(TtySignal::Tstp)
            } else {
                None
            };
            if let Some(signal) = sig {
                return EditAction::Signal {
                    signal,
                    echo: echo_enabled.then_some(signal.echo_bytes()),
                };
            }
        }

        if !lflag.contains(TermiosLocalFlags::ICANON) {
            return EditAction::RawByte {
                byte,
                echo: echo_enabled,
            };
        }

        let erase_char = c_cc[VERASE];
        let kill_char = c_cc[VKILL];
        let eof_char = c_cc[VEOF];

        match byte {
            b'\n' | b'\r' => {
                self.buf.push(b'\n');
                EditAction::FlushLine {
                    echo_crlf: echo_enabled,
                }
            }
            b if b == erase_char => {
                if self.buf.pop().is_some() && echoe_enabled {
                    EditAction::EchoErase { count: 1 }
                } else {
                    EditAction::None
                }
            }
            b if b == kill_char => {
                let removed = self.buf.len();
                self.buf.clear();
                if removed > 0 && echoe_enabled {
                    EditAction::EchoErase { count: removed }
                } else {
                    EditAction::None
                }
            }
            b if b == eof_char => {
                if self.buf.is_empty() {
                    EditAction::Eof
                } else {
                    EditAction::FlushLine { echo_crlf: false }
                }
            }
            _ => {
                if self.buf.len() < self.buf.capacity() {
                    self.buf.push(byte);
                    if echo_enabled {
                        return EditAction::EchoByte(byte);
                    }
                }
                EditAction::None
            }
        }
    }
}

/// Applies `OPOST` / `ONLCR` output post-processing to `chunk`, invoking `emit`
/// with raw bytes or translated characters.
pub fn emit_output(
    chunk: &[u8],
    oflag: TermiosOutputFlags,
    mut emit_raw: impl FnMut(&[u8]),
    mut emit_byte: impl FnMut(u8),
) {
    if !oflag.contains(TermiosOutputFlags::OPOST) {
        emit_raw(chunk);
        return;
    }

    let translate_newline = oflag.contains(TermiosOutputFlags::ONLCR);
    for &byte in chunk {
        if translate_newline && byte == b'\n' {
            emit_byte(b'\r');
            emit_byte(b'\n');
        } else {
            emit_byte(byte);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_editing_erase_kill_eof_and_signals() {
        let cc = default_termios_cc();
        let lflag = TermiosLocalFlags::ISIG
            | TermiosLocalFlags::ICANON
            | TermiosLocalFlags::ECHO
            | TermiosLocalFlags::ECHOE;
        let mut ed = LineEditor::with_capacity(8);

        assert_eq!(
            ed.process_byte(b'a', lflag, &cc),
            EditAction::EchoByte(b'a')
        );
        assert_eq!(
            ed.process_byte(b'b', lflag, &cc),
            EditAction::EchoByte(b'b')
        );
        assert_eq!(
            ed.process_byte(cc[VERASE], lflag, &cc),
            EditAction::EchoErase { count: 1 }
        );
        assert_eq!(ed.pending(), b"a");
        assert_eq!(
            ed.process_byte(cc[VKILL], lflag, &cc),
            EditAction::EchoErase { count: 1 }
        );
        assert_eq!(ed.pending(), b"");
        assert_eq!(ed.process_byte(cc[VEOF], lflag, &cc), EditAction::Eof);

        assert_eq!(
            ed.process_byte(b'x', lflag, &cc),
            EditAction::EchoByte(b'x')
        );
        assert_eq!(
            ed.process_byte(cc[VEOF], lflag, &cc),
            EditAction::FlushLine { echo_crlf: false }
        );
        assert_eq!(ed.pending(), b"x");
        ed.clear();

        assert_eq!(
            ed.process_byte(cc[VINTR], lflag, &cc),
            EditAction::Signal {
                signal: TtySignal::Int,
                echo: Some(b"^C\r\n"),
            }
        );
    }

    #[test]
    fn raw_mode_and_output_post_processing() {
        let cc = default_termios_cc();
        let mut ed = LineEditor::with_capacity(4);
        assert_eq!(
            ed.process_byte(b'z', TermiosLocalFlags::ECHO, &cc),
            EditAction::RawByte {
                byte: b'z',
                echo: true
            }
        );

        let out = core::cell::RefCell::new(Vec::new());
        emit_output(
            b"a\nb",
            TermiosOutputFlags::OPOST | TermiosOutputFlags::ONLCR,
            |s| out.borrow_mut().extend_from_slice(s),
            |b| out.borrow_mut().push(b),
        );
        assert_eq!(*out.borrow(), b"a\r\nb");

        out.borrow_mut().clear();
        emit_output(
            b"a\nb",
            TermiosOutputFlags::empty(),
            |s| out.borrow_mut().extend_from_slice(s),
            |b| out.borrow_mut().push(b),
        );
        assert_eq!(*out.borrow(), b"a\nb");
    }

    #[test]
    fn canonical_buffer_respects_capacity() {
        let cc = default_termios_cc();
        let lflag = TermiosLocalFlags::ICANON | TermiosLocalFlags::ECHO;
        let mut ed = LineEditor::with_capacity(2);
        assert_eq!(
            ed.process_byte(b'1', lflag, &cc),
            EditAction::EchoByte(b'1')
        );
        assert_eq!(
            ed.process_byte(b'2', lflag, &cc),
            EditAction::EchoByte(b'2')
        );
        assert_eq!(ed.process_byte(b'3', lflag, &cc), EditAction::None);
        assert_eq!(ed.pending(), b"12");
    }
}
