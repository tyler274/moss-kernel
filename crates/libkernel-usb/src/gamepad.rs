//! Pure-safe USB HID / XInput gamepad report decoder (`M6.8c`).
//!
//! Supports:
//! - XInput (`FF/5D/01`) 20-byte input reports (`[0x00, 0x14, buttons_lo, buttons_hi, lt, rt, lx, ly, rx, ry, ...]`)
//! - Generic HID gamepad (`03/00/00`) compact reports (`>= 6` bytes: `[buttons_lo, buttons_hi, lx_u8, ly_u8, rx_u8, ry_u8, optional lt_u8, rt_u8]`)
//!
//! Zero allocation, zero `unsafe`, deterministic detach reset.

use crate::hid::HidError;

/// Linux `evdev` event type for key/button events (`EV_KEY`).
pub const EV_KEY: u16 = 0x01;
/// Linux `evdev` event type for absolute axis events (`EV_ABS`).
pub const EV_ABS: u16 = 0x03;

/// Linux `evdev` absolute axis codes for gamepad sticks and triggers.
pub const ABS_X: u16 = 0x00;
/// Left stick Y axis (`ABS_Y`).
pub const ABS_Y: u16 = 0x01;
/// Left trigger axis (`ABS_Z`).
pub const ABS_Z: u16 = 0x02;
/// Right stick X axis (`ABS_RX`).
pub const ABS_RX: u16 = 0x03;
/// Right stick Y axis (`ABS_RY`).
pub const ABS_RY: u16 = 0x04;
/// Right trigger axis (`ABS_RZ`).
pub const ABS_RZ: u16 = 0x05;

/// XInput wire report header byte 0 (input data packet).
pub const XINPUT_REPORT_TYPE_INPUT: u8 = 0x00;
/// XInput wire report length (20 bytes).
pub const XINPUT_INPUT_REPORT_LEN: usize = 20;
/// Minimum generic HID gamepad report length (`buttons: u16` + 4 unsigned 8-bit axes).
pub const GENERIC_GAMEPAD_MIN_REPORT_LEN: usize = 6;

/// Maximum events emitted by a single [`GamepadState::apply_report`] transition:
/// at most 16 button edges (press or release per bit) + 6 axes.
pub const MAX_GAMEPAD_EVENTS: usize = 22;

/// Linux `evdev` `BTN_*` code for XInput button bit `0..=15`.
///
/// Bit layout matches Microsoft XInput `wButtons`:
/// - `0..=3`: D-pad Up/Down/Left/Right
/// - `4..=5`: Start / Back
/// - `6..=7`: Left / Right stick click
/// - `8..=9`: LB / RB
/// - `10`: Guide (`BTN_MODE`)
/// - `11`: unused/reserved (`None`)
/// - `12..=15`: A / B / X / Y
pub const fn xinput_button_to_linux_btn(bit: u8) -> Option<u16> {
    match bit {
        0 => Some(0x220),  // BTN_DPAD_UP
        1 => Some(0x221),  // BTN_DPAD_DOWN
        2 => Some(0x222),  // BTN_DPAD_LEFT
        3 => Some(0x223),  // BTN_DPAD_RIGHT
        4 => Some(0x13b),  // BTN_START
        5 => Some(0x13a),  // BTN_SELECT
        6 => Some(0x13d),  // BTN_THUMBL
        7 => Some(0x13e),  // BTN_THUMBR
        8 => Some(0x136),  // BTN_TL
        9 => Some(0x137),  // BTN_TR
        10 => Some(0x13c), // BTN_MODE
        12 => Some(0x130), // BTN_SOUTH (A)
        13 => Some(0x131), // BTN_EAST (B)
        14 => Some(0x133), // BTN_NORTH (X)
        15 => Some(0x134), // BTN_WEST (Y)
        _ => None,
    }
}

/// Wire format of a parsed USB gamepad report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GamepadReportFormat {
    /// Standard 20-byte XInput input report (`FF/5D/01`).
    XInput,
    /// Compact generic HID gamepad report (`03/00/00`, `>= 6` bytes).
    GenericHid,
}

/// Decoded snapshot of a USB gamepad input report.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GamepadReport {
    /// Held button bitmask (bits match [`xinput_button_to_linux_btn`]).
    pub buttons: u16,
    /// Left analog trigger (`0..=255`).
    pub left_trigger: u8,
    /// Right analog trigger (`0..=255`).
    pub right_trigger: u8,
    /// Left stick X axis (`-32768..=32767`).
    pub left_x: i16,
    /// Left stick Y axis (`-32768..=32767`).
    pub left_y: i16,
    /// Right stick X axis (`-32768..=32767`).
    pub right_x: i16,
    /// Right stick Y axis (`-32768..=32767`).
    pub right_y: i16,
}

impl GamepadReport {
    /// Expand an unsigned centered 8-bit HID axis (`0..=255`, center `128`) into `i16`.
    const fn u8_axis_to_i16(raw: u8) -> i16 {
        ((raw as i16) - 128) * 256
    }

    /// Parse a raw XInput 20-byte input report (`[0x00, 0x14, ...]`).
    pub fn parse_xinput(bytes: &[u8]) -> Result<Self, HidError> {
        if bytes.len() < XINPUT_INPUT_REPORT_LEN {
            return Err(HidError::ReportTooShort {
                expected: XINPUT_INPUT_REPORT_LEN,
                actual: bytes.len(),
            });
        }
        if bytes[0] != XINPUT_REPORT_TYPE_INPUT || usize::from(bytes[1]) != XINPUT_INPUT_REPORT_LEN
        {
            return Err(HidError::InvalidReportId);
        }
        Ok(Self {
            buttons: u16::from_le_bytes([bytes[2], bytes[3]]),
            left_trigger: bytes[4],
            right_trigger: bytes[5],
            left_x: i16::from_le_bytes([bytes[6], bytes[7]]),
            left_y: i16::from_le_bytes([bytes[8], bytes[9]]),
            right_x: i16::from_le_bytes([bytes[10], bytes[11]]),
            right_y: i16::from_le_bytes([bytes[12], bytes[13]]),
        })
    }

    /// Parse a compact generic HID gamepad report (`>= 6` bytes).
    pub fn parse_generic_hid(bytes: &[u8]) -> Result<Self, HidError> {
        if bytes.len() < GENERIC_GAMEPAD_MIN_REPORT_LEN {
            return Err(HidError::ReportTooShort {
                expected: GENERIC_GAMEPAD_MIN_REPORT_LEN,
                actual: bytes.len(),
            });
        }
        let left_trigger = bytes.get(6).copied().unwrap_or(0);
        let right_trigger = bytes.get(7).copied().unwrap_or(0);
        Ok(Self {
            buttons: u16::from_le_bytes([bytes[0], bytes[1]]),
            left_trigger,
            right_trigger,
            left_x: Self::u8_axis_to_i16(bytes[2]),
            left_y: Self::u8_axis_to_i16(bytes[3]),
            right_x: Self::u8_axis_to_i16(bytes[4]),
            right_y: Self::u8_axis_to_i16(bytes[5]),
        })
    }

    /// Auto-detect and parse either an XInput 20-byte report or a generic HID report.
    pub fn parse_auto(bytes: &[u8]) -> Result<(GamepadReportFormat, Self), HidError> {
        if bytes.len() >= XINPUT_INPUT_REPORT_LEN
            && bytes[0] == XINPUT_REPORT_TYPE_INPUT
            && usize::from(bytes[1]) == XINPUT_INPUT_REPORT_LEN
        {
            Ok((GamepadReportFormat::XInput, Self::parse_xinput(bytes)?))
        } else {
            Ok((
                GamepadReportFormat::GenericHid,
                Self::parse_generic_hid(bytes)?,
            ))
        }
    }
}

/// Edge/axis transition event emitted by [`GamepadState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GamepadEvent {
    /// No event (unused slot filler).
    None,
    /// Button bit (`0..=15`) transitioned from released to pressed.
    ButtonPress(u8),
    /// Button bit (`0..=15`) transitioned from pressed to released.
    ButtonRelease(u8),
    /// Absolute axis changed value (`(linux_abs_code, value)`).
    Axis {
        /// Linux `evdev` `ABS_*` axis code.
        code: u16,
        /// New axis value.
        value: i32,
    },
}

impl GamepadEvent {
    /// Translate to a Linux `evdev` `(ev_type, code, value)` triple, if mapped.
    pub const fn to_linux_evdev(self) -> Option<(u16, u16, i32)> {
        match self {
            Self::ButtonPress(bit) => match xinput_button_to_linux_btn(bit) {
                Some(code) => Some((EV_KEY, code, 1)),
                None => None,
            },
            Self::ButtonRelease(bit) => match xinput_button_to_linux_btn(bit) {
                Some(code) => Some((EV_KEY, code, 0)),
                None => None,
            },
            Self::Axis { code, value } => Some((EV_ABS, code, value)),
            Self::None => None,
        }
    }
}

/// Fixed-capacity batch of [`GamepadEvent`]s produced from one report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GamepadEventBatch {
    events: [GamepadEvent; MAX_GAMEPAD_EVENTS],
    len: usize,
}

impl Default for GamepadEventBatch {
    fn default() -> Self {
        Self::new()
    }
}

impl GamepadEventBatch {
    /// Create an empty event batch.
    pub const fn new() -> Self {
        Self {
            events: [GamepadEvent::None; MAX_GAMEPAD_EVENTS],
            len: 0,
        }
    }

    /// Number of populated events.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no events are present.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Slice view of the populated events.
    pub fn as_slice(&self) -> &[GamepadEvent] {
        &self.events[..self.len]
    }

    fn push(&mut self, event: GamepadEvent) {
        if self.len < MAX_GAMEPAD_EVENTS {
            self.events[self.len] = event;
            self.len += 1;
        }
    }
}

/// Stateful USB gamepad decoder with hot-plug detach reset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GamepadState {
    last: GamepadReport,
}

impl GamepadState {
    /// Construct an idle gamepad state (all buttons released, all axes centered/zero).
    pub const fn new() -> Self {
        Self {
            last: GamepadReport {
                buttons: 0,
                left_trigger: 0,
                right_trigger: 0,
                left_x: 0,
                left_y: 0,
                right_x: 0,
                right_y: 0,
            },
        }
    }

    /// Currently held button bitmask.
    pub const fn buttons(&self) -> u16 {
        self.last.buttons
    }

    /// Parse (auto-detecting XInput vs generic HID) and apply one raw report.
    pub fn process_report(&mut self, bytes: &[u8]) -> Result<GamepadEventBatch, HidError> {
        let (_, report) = GamepadReport::parse_auto(bytes)?;
        Ok(self.apply_report(report))
    }

    /// Apply a pre-parsed [`GamepadReport`], emitting button edge and axis delta events.
    pub fn apply_report(&mut self, report: GamepadReport) -> GamepadEventBatch {
        let mut batch = GamepadEventBatch::new();
        let released = self.last.buttons & !report.buttons;
        let pressed = report.buttons & !self.last.buttons;

        let mut bit = 0u8;
        while bit < 16 {
            let mask = 1u16 << bit;
            if (released & mask) != 0 {
                batch.push(GamepadEvent::ButtonRelease(bit));
            } else if (pressed & mask) != 0 {
                batch.push(GamepadEvent::ButtonPress(bit));
            }
            bit += 1;
        }

        if report.left_x != self.last.left_x {
            batch.push(GamepadEvent::Axis {
                code: ABS_X,
                value: i32::from(report.left_x),
            });
        }
        if report.left_y != self.last.left_y {
            batch.push(GamepadEvent::Axis {
                code: ABS_Y,
                value: i32::from(report.left_y),
            });
        }
        if report.left_trigger != self.last.left_trigger {
            batch.push(GamepadEvent::Axis {
                code: ABS_Z,
                value: i32::from(report.left_trigger),
            });
        }
        if report.right_x != self.last.right_x {
            batch.push(GamepadEvent::Axis {
                code: ABS_RX,
                value: i32::from(report.right_x),
            });
        }
        if report.right_y != self.last.right_y {
            batch.push(GamepadEvent::Axis {
                code: ABS_RY,
                value: i32::from(report.right_y),
            });
        }
        if report.right_trigger != self.last.right_trigger {
            batch.push(GamepadEvent::Axis {
                code: ABS_RZ,
                value: i32::from(report.right_trigger),
            });
        }

        self.last = report;
        batch
    }

    /// Reset all held buttons and axes to neutral, emitting release/zero events.
    pub fn detach(&mut self) -> GamepadEventBatch {
        self.apply_report(GamepadReport::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xinput_report_transitions_and_detach() {
        let mut st = GamepadState::new();
        // Press D-pad Up (bit 0) + A (bit 12), LT=128, LX=1000, RY=-2000.
        let mut pkt = [0u8; XINPUT_INPUT_REPORT_LEN];
        pkt[0] = 0x00;
        pkt[1] = 0x14;
        pkt[2..4].copy_from_slice(&0x1001u16.to_le_bytes());
        pkt[4] = 128;
        pkt[6..8].copy_from_slice(&1000i16.to_le_bytes());
        pkt[12..14].copy_from_slice(&(-2000i16).to_le_bytes());

        let batch = st.process_report(&pkt).expect("valid xinput report");
        assert_eq!(st.buttons(), 0x1001);
        assert_eq!(
            batch.as_slice(),
            &[
                GamepadEvent::ButtonPress(0),
                GamepadEvent::ButtonPress(12),
                GamepadEvent::Axis {
                    code: ABS_X,
                    value: 1000
                },
                GamepadEvent::Axis {
                    code: ABS_Z,
                    value: 128
                },
                GamepadEvent::Axis {
                    code: ABS_RY,
                    value: -2000
                },
            ]
        );
        assert_eq!(
            GamepadEvent::ButtonPress(12).to_linux_evdev(),
            Some((EV_KEY, 0x130, 1))
        );
        assert_eq!(GamepadEvent::ButtonPress(11).to_linux_evdev(), None);

        // Detach resets buttons and axes back to zero.
        let reset = st.detach();
        assert_eq!(st.buttons(), 0);
        assert_eq!(reset.len(), 5);
        assert_eq!(reset.as_slice()[0], GamepadEvent::ButtonRelease(0));
        assert_eq!(reset.as_slice()[1], GamepadEvent::ButtonRelease(12));
    }

    #[test]
    fn generic_hid_report_and_error_cases() {
        let mut st = GamepadState::new();
        // Generic HID 8-byte report: button bit 1 (B/Down), centered sticks (128), RT=255.
        let raw = [0x02, 0x00, 128, 128, 255, 0, 10, 255];
        let (fmt, rep) = GamepadReport::parse_auto(&raw).expect("valid generic report");
        assert_eq!(fmt, GamepadReportFormat::GenericHid);
        assert_eq!(rep.left_x, 0);
        assert_eq!(rep.left_y, 0);
        assert_eq!(rep.right_x, 127 * 256);
        assert_eq!(rep.right_y, -128 * 256);
        assert_eq!(rep.left_trigger, 10);
        assert_eq!(rep.right_trigger, 255);

        let batch = st.apply_report(rep);
        assert_eq!(st.buttons(), 0x0002);
        assert!(!batch.is_empty());

        // Short reports rejected.
        assert_eq!(
            GamepadReport::parse_generic_hid(&[0, 1, 2]),
            Err(HidError::ReportTooShort {
                expected: GENERIC_GAMEPAD_MIN_REPORT_LEN,
                actual: 3
            })
        );
        assert_eq!(
            GamepadReport::parse_xinput(&[0x00, 0x14, 0, 0]),
            Err(HidError::ReportTooShort {
                expected: XINPUT_INPUT_REPORT_LEN,
                actual: 4
            })
        );
        let mut bad_id = [0u8; XINPUT_INPUT_REPORT_LEN];
        bad_id[0] = 0x01;
        bad_id[1] = 0x14;
        assert_eq!(
            GamepadReport::parse_xinput(&bad_id),
            Err(HidError::InvalidReportId)
        );
    }
}
