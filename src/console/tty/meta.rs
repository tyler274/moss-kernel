use crate::{memory::uaccess::UserCopyable, process::thread_group::Pgid};
pub use libkernel_tty::{
    Cc, DEFAULT_BAUD, DEFAULT_WIN_COLS, DEFAULT_WIN_ROWS, NCCS, TCGETS, TCGETS2, TCSETS, TCSETS2,
    TCSETSW, TCSETSW2, TIOCGPGRP, TIOCGWINSZ, TIOCSPGRP, TIOCSWINSZ, TermiosControlFlags,
    TermiosInputFlags, TermiosLocalFlags, TermiosOutputFlags, default_termios_cc,
};

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct WinSize {
    pub ws_row: u16,
    pub ws_col: u16,
    pub ws_xpixel: u16,
    pub ws_ypixel: u16,
}

unsafe impl UserCopyable for WinSize {}

impl Default for WinSize {
    fn default() -> Self {
        Self {
            ws_row: DEFAULT_WIN_ROWS,
            ws_col: DEFAULT_WIN_COLS,
            ws_xpixel: 0,
            ws_ypixel: 0,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Termios {
    pub c_iflag: TermiosInputFlags,   // input mode flags
    pub c_oflag: TermiosOutputFlags,  // output mode flags
    pub c_cflag: TermiosControlFlags, // control mode flags
    pub c_lflag: TermiosLocalFlags,   // local mode flags
    pub c_line: Cc,                   // line discipline
    pub c_cc: [Cc; NCCS],             // control characters
}

unsafe impl UserCopyable for Termios {}

impl From<Termios2> for Termios {
    fn from(value: Termios2) -> Self {
        Self {
            c_iflag: value.c_iflag,
            c_oflag: value.c_oflag,
            c_cflag: value.c_cflag,
            c_lflag: value.c_lflag,
            c_line: value.c_line,
            c_cc: value.c_cc,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Termios2 {
    pub c_iflag: TermiosInputFlags,   // input mode flags
    pub c_oflag: TermiosOutputFlags,  // output mode flags
    pub c_cflag: TermiosControlFlags, // control mode flags
    pub c_lflag: TermiosLocalFlags,   // local mode flags
    pub c_line: Cc,                   // line discipline
    pub c_cc: [Cc; NCCS],             // control characters
    pub i_speed: u32,                 // input speed
    pub o_speed: u32,                 // output speed
}

unsafe impl UserCopyable for Termios2 {}

impl Termios2 {
    pub(super) fn update_from_termios(&mut self, other: &Termios) {
        self.c_iflag = other.c_iflag;
        self.c_oflag = other.c_oflag;
        self.c_cflag = other.c_cflag;
        self.c_lflag = other.c_lflag;
        self.c_line = other.c_line;
        self.c_cc = other.c_cc;
    }
}

impl Default for Termios2 {
    fn default() -> Self {
        Self {
            c_iflag: TermiosInputFlags::ICRNL,
            c_oflag: TermiosOutputFlags::OPOST | TermiosOutputFlags::ONLCR,
            c_cflag: TermiosControlFlags::CREAD | TermiosControlFlags::CS8,
            c_lflag: TermiosLocalFlags::ISIG
                | TermiosLocalFlags::ICANON
                | TermiosLocalFlags::ECHO
                | TermiosLocalFlags::ECHOE
                | TermiosLocalFlags::ECHOK
                | TermiosLocalFlags::ECHONL,
            c_line: 0,
            c_cc: default_termios_cc(),
            i_speed: DEFAULT_BAUD,
            o_speed: DEFAULT_BAUD,
        }
    }
}

#[derive(Debug, Default)]
pub struct TtyMetadata {
    pub winsz: WinSize,
    pub termios: Termios2,
    /// foreground process group.
    pub fg_pg: Option<Pgid>,
}
