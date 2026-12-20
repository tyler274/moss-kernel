//! Pure-safe `usbhid` boot-protocol keyboard and mouse decoders plus Cyrene HID IDs.
//!
//! Features:
//! - 8-byte boot-protocol keyboard report parsing, modifier & 6-key rollover diffing,
//!   phantom/rollover error (`0x01`) preservation (never drops held keys on overflow),
//!   and duplicate-keycode suppression within a single report.
//! - 3-byte / 4-byte boot-protocol mouse report parsing (buttons + signed `dx`/`dy`/wheel).
//! - Well-known Cyrene HID device table (`Keychron Q6 HE`, `Nulea M504`, `ASRock LED`,
//!   `8BitDo Gamepad`, `CyberPower UPS`).
//! - Safe hot-plug detach state reset synthesizing release events for all held keys/buttons.

/// USB HID keyboard usage code for `ErrorRollOver` (phantom / >6 keys pressed).
pub const KEY_ERR_ROLL_OVER: u8 = 0x01;
/// USB HID keyboard usage code for `POSTFail`.
pub const KEY_POST_FAIL: u8 = 0x02;
/// USB HID keyboard usage code for `ErrorUndefined`.
pub const KEY_ERR_UNDEFINED: u8 = 0x03;

/// Maximum number of keyboard events emitted from one 8-byte boot-protocol diff:
/// up to 8 modifier releases + 8 modifier presses + 6 key releases + 6 key presses.
pub const MAX_KEY_EVENTS: usize = 28;

/// Maximum number of mouse events emitted from one boot-protocol diff:
/// up to 8 button releases + 8 button presses + 1 motion event.
pub const MAX_MOUSE_EVENTS: usize = 17;

/// Errors returned when decoding malformed HID reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HidError {
    /// Report buffer is shorter than the minimum boot-protocol length.
    ReportTooShort {
        /// Minimum required byte length.
        expected: usize,
        /// Actual provided byte length.
        actual: usize,
    },
    /// Report header or report ID byte does not match the expected format.
    InvalidReportId,
}

/// Device class for well-known Cyrene USB HID peripherals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HidDeviceClass {
    /// HID keyboard.
    Keyboard,
    /// HID mouse / pointing device.
    Mouse,
    /// Vendor-specific RGB / LED controller.
    VendorLed,
    /// USB HID / XInput gamepad.
    Gamepad,
    /// Uninterruptible Power Supply (`HID Power Device`).
    UpsPower,
}

/// Entry in [`CYRENE_HID_DEVICES`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HidDeviceEntry {
    /// USB Vendor ID (`idVendor`).
    pub vendor: u16,
    /// USB Product ID (`idProduct`).
    pub product: u16,
    /// Human-readable device name.
    pub name: &'static str,
    /// Functional device class.
    pub class: HidDeviceClass,
}

/// Well-known HID peripherals attached to the Cyrene reference workstation.
pub const CYRENE_HID_DEVICES: &[HidDeviceEntry] = &[
    HidDeviceEntry {
        vendor: 0x3434,
        product: 0x0b60,
        name: "Keychron Q6 HE",
        class: HidDeviceClass::Keyboard,
    },
    HidDeviceEntry {
        vendor: 0x093a,
        product: 0x2533,
        name: "Nulea M504",
        class: HidDeviceClass::Mouse,
    },
    HidDeviceEntry {
        vendor: 0x26ce,
        product: 0x01a2,
        name: "ASRock LED Controller",
        class: HidDeviceClass::VendorLed,
    },
    HidDeviceEntry {
        vendor: 0x2dc8,
        product: 0x3109,
        name: "8BitDo Gamepad",
        class: HidDeviceClass::Gamepad,
    },
    HidDeviceEntry {
        vendor: 0x0764,
        product: 0x0601,
        name: "CyberPower UPS",
        class: HidDeviceClass::UpsPower,
    },
];

/// Look up a well-known Cyrene HID peripheral by USB VID/PID.
pub const fn lookup_cyrene_hid(vendor: u16, product: u16) -> Option<&'static HidDeviceEntry> {
    let mut i = 0;
    while i < CYRENE_HID_DEVICES.len() {
        let entry = &CYRENE_HID_DEVICES[i];
        if entry.vendor == vendor && entry.product == product {
            return Some(entry);
        }
        i += 1;
    }
    None
}

/// Parsed 8-byte USB HID boot-protocol keyboard report.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyboardReport {
    /// Modifier bitmask (bit 0 = LeftCtrl, ..., bit 7 = RightGui).
    pub modifiers: u8,
    /// Reserved byte (byte 1).
    pub reserved: u8,
    /// Up to 6 simultaneous HID keyboard usage codes (bytes 2..8).
    pub keys: [u8; 6],
}

impl KeyboardReport {
    /// Required length of a boot-protocol keyboard report.
    pub const LEN: usize = 8;

    /// Parse an 8-byte (or longer) boot-protocol keyboard report.
    pub fn parse(bytes: &[u8]) -> Result<Self, HidError> {
        if bytes.len() < Self::LEN {
            return Err(HidError::ReportTooShort {
                expected: Self::LEN,
                actual: bytes.len(),
            });
        }
        Ok(Self {
            modifiers: bytes[0],
            reserved: bytes[1],
            keys: [bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]],
        })
    }

    /// Return `true` if the report signals a phantom/rollover or keyboard error
    /// (`0x01`, `0x02`, or `0x03`).
    pub fn is_rollover_error(&self) -> bool {
        let mut i = 0;
        while i < self.keys.len() {
            let k = self.keys[i];
            if k == KEY_ERR_ROLL_OVER || k == KEY_POST_FAIL || k == KEY_ERR_UNDEFINED {
                return true;
            }
            i += 1;
        }
        false
    }
}

/// Synthesized edge event from diffing two boot-protocol keyboard reports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KeyEvent {
    /// Placeholder unused slot inside [`KeyEventBatch`].
    #[default]
    None,
    /// A modifier bit (0..=7) transitioned from 0 to 1.
    ModifierPress(u8),
    /// A modifier bit (0..=7) transitioned from 1 to 0.
    ModifierRelease(u8),
    /// A HID keyboard usage code (`>= 0x04`) was pressed.
    KeyPress(u8),
    /// A HID keyboard usage code (`>= 0x04`) was released.
    KeyRelease(u8),
}

/// Fixed-capacity batch of keyboard edge events (allocation-free).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyEventBatch {
    events: [KeyEvent; MAX_KEY_EVENTS],
    len: usize,
}

impl Default for KeyEventBatch {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyEventBatch {
    /// Create an empty event batch.
    pub const fn new() -> Self {
        Self {
            events: [KeyEvent::None; MAX_KEY_EVENTS],
            len: 0,
        }
    }

    /// Number of valid events stored in this batch (`<= MAX_KEY_EVENTS`).
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Return `true` if no events were recorded.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Slice view of recorded events.
    pub fn as_slice(&self) -> &[KeyEvent] {
        &self.events[..self.len]
    }

    fn push(&mut self, event: KeyEvent) {
        if self.len < MAX_KEY_EVENTS {
            self.events[self.len] = event;
            self.len += 1;
        }
    }
}

/// Check whether `key` appears in `list[..limit]`.
fn contains_key(list: &[u8; 6], limit: usize, key: u8) -> bool {
    let mut i = 0;
    while i < limit {
        if list[i] == key {
            return true;
        }
        i += 1;
    }
    false
}

/// Linux `evdev` `KEY_*` code for a USB HID boot-protocol modifier bit (`0..=7`).
///
/// Mapping follows the USB HID Usage Tables §10 (Keyboard/Keypad page `0x07`):
/// bit 0 = LeftCtrl (`0xE0`), bit 1 = LeftShift (`0xE1`), bit 2 = LeftAlt (`0xE2`),
/// bit 3 = LeftMeta (`0xE3`), bit 4 = RightCtrl (`0xE4`), bit 5 = RightShift (`0xE5`),
/// bit 6 = RightAlt (`0xE6`), bit 7 = RightMeta (`0xE7`).
pub const fn hid_modifier_to_linux_key(bit: u8) -> Option<u16> {
    match bit {
        0 => Some(29),  // KEY_LEFTCTRL
        1 => Some(42),  // KEY_LEFTSHIFT
        2 => Some(56),  // KEY_LEFTALT
        3 => Some(125), // KEY_LEFTMETA
        4 => Some(97),  // KEY_RIGHTCTRL
        5 => Some(54),  // KEY_RIGHTSHIFT
        6 => Some(100), // KEY_RIGHTALT
        7 => Some(126), // KEY_RIGHTMETA
        _ => None,
    }
}

/// Linux `evdev` `KEY_*` code for a USB HID Keyboard/Keypad usage ID (page `0x07`).
///
/// Returns `None` for reserved/error codes (`0x00..=0x03`) or unmapped usages.
pub const fn hid_usage_to_linux_key(usage: u8) -> Option<u16> {
    match usage {
        // Letters A..Z (0x04..=0x1D)
        0x04 => Some(30), // KEY_A
        0x05 => Some(48), // KEY_B
        0x06 => Some(46), // KEY_C
        0x07 => Some(32), // KEY_D
        0x08 => Some(18), // KEY_E
        0x09 => Some(33), // KEY_F
        0x0A => Some(34), // KEY_G
        0x0B => Some(35), // KEY_H
        0x0C => Some(23), // KEY_I
        0x0D => Some(36), // KEY_J
        0x0E => Some(37), // KEY_K
        0x0F => Some(38), // KEY_L
        0x10 => Some(50), // KEY_M
        0x11 => Some(49), // KEY_N
        0x12 => Some(24), // KEY_O
        0x13 => Some(25), // KEY_P
        0x14 => Some(16), // KEY_Q
        0x15 => Some(19), // KEY_R
        0x16 => Some(31), // KEY_S
        0x17 => Some(20), // KEY_T
        0x18 => Some(22), // KEY_U
        0x19 => Some(47), // KEY_V
        0x1A => Some(17), // KEY_W
        0x1B => Some(45), // KEY_X
        0x1C => Some(21), // KEY_Y
        0x1D => Some(44), // KEY_Z
        // Digits 1..0 (0x1E..=0x27)
        0x1E => Some(2),  // KEY_1
        0x1F => Some(3),  // KEY_2
        0x20 => Some(4),  // KEY_3
        0x21 => Some(5),  // KEY_4
        0x22 => Some(6),  // KEY_5
        0x23 => Some(7),  // KEY_6
        0x24 => Some(8),  // KEY_7
        0x25 => Some(9),  // KEY_8
        0x26 => Some(10), // KEY_9
        0x27 => Some(11), // KEY_0
        // Editing / whitespace / punctuation
        0x28 => Some(28), // KEY_ENTER
        0x29 => Some(1),  // KEY_ESC
        0x2A => Some(14), // KEY_BACKSPACE
        0x2B => Some(15), // KEY_TAB
        0x2C => Some(57), // KEY_SPACE
        0x2D => Some(12), // KEY_MINUS
        0x2E => Some(13), // KEY_EQUAL
        0x2F => Some(26), // KEY_LEFTBRACE
        0x30 => Some(27), // KEY_RIGHTBRACE
        0x31 => Some(43), // KEY_BACKSLASH
        0x32 => Some(43), // Non-US # and ~ -> KEY_BACKSLASH
        0x33 => Some(39), // KEY_SEMICOLON
        0x34 => Some(40), // KEY_APOSTROPHE
        0x35 => Some(41), // KEY_GRAVE
        0x36 => Some(51), // KEY_COMMA
        0x37 => Some(52), // KEY_DOT
        0x38 => Some(53), // KEY_SLASH
        0x39 => Some(58), // KEY_CAPSLOCK
        // Function keys F1..F12
        0x3A => Some(59), // KEY_F1
        0x3B => Some(60), // KEY_F2
        0x3C => Some(61), // KEY_F3
        0x3D => Some(62), // KEY_F4
        0x3E => Some(63), // KEY_F5
        0x3F => Some(64), // KEY_F6
        0x40 => Some(65), // KEY_F7
        0x41 => Some(66), // KEY_F8
        0x42 => Some(67), // KEY_F9
        0x43 => Some(68), // KEY_F10
        0x44 => Some(87), // KEY_F11
        0x45 => Some(88), // KEY_F12
        // Navigation cluster
        0x46 => Some(99),  // KEY_SYSRQ
        0x47 => Some(70),  // KEY_SCROLLLOCK
        0x48 => Some(119), // KEY_PAUSE
        0x49 => Some(110), // KEY_INSERT
        0x4A => Some(102), // KEY_HOME
        0x4B => Some(104), // KEY_PAGEUP
        0x4C => Some(111), // KEY_DELETE
        0x4D => Some(107), // KEY_END
        0x4E => Some(109), // KEY_PAGEDOWN
        0x4F => Some(106), // KEY_RIGHT
        0x50 => Some(105), // KEY_LEFT
        0x51 => Some(108), // KEY_DOWN
        0x52 => Some(103), // KEY_UP
        // Keypad
        0x53 => Some(69), // KEY_NUMLOCK
        0x54 => Some(98), // KEY_KPSLASH
        0x55 => Some(55), // KEY_KPASTERISK
        0x56 => Some(74), // KEY_KPMINUS
        0x57 => Some(78), // KEY_KPPLUS
        0x58 => Some(96), // KEY_KPENTER
        0x59 => Some(79), // KEY_KP1
        0x5A => Some(80), // KEY_KP2
        0x5B => Some(81), // KEY_KP3
        0x5C => Some(75), // KEY_KP4
        0x5D => Some(76), // KEY_KP5
        0x5E => Some(77), // KEY_KP6
        0x5F => Some(71), // KEY_KP7
        0x60 => Some(72), // KEY_KP8
        0x61 => Some(73), // KEY_KP9
        0x62 => Some(82), // KEY_KP0
        0x63 => Some(83), // KEY_KPDOT
        // Non-US \ and Menu
        0x64 => Some(86),  // KEY_102ND
        0x65 => Some(127), // KEY_COMPOSE
        _ => None,
    }
}

/// Translate a [`KeyEvent`] into a Linux `evdev` `(code, value)` pair (`value = 1` press, `0` release).
pub const fn key_event_to_linux(event: KeyEvent) -> Option<(u16, i32)> {
    match event {
        KeyEvent::None => None,
        KeyEvent::ModifierPress(bit) => match hid_modifier_to_linux_key(bit) {
            Some(code) => Some((code, 1)),
            None => None,
        },
        KeyEvent::ModifierRelease(bit) => match hid_modifier_to_linux_key(bit) {
            Some(code) => Some((code, 0)),
            None => None,
        },
        KeyEvent::KeyPress(usage) => match hid_usage_to_linux_key(usage) {
            Some(code) => Some((code, 1)),
            None => None,
        },
        KeyEvent::KeyRelease(usage) => match hid_usage_to_linux_key(usage) {
            Some(code) => Some((code, 0)),
            None => None,
        },
    }
}

/// Stateful USB HID boot-protocol keyboard decoder with safe rollover & detach reset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyboardState {
    modifiers: u8,
    keys: [u8; 6],
}

impl KeyboardState {
    /// Create a clean detached/idle keyboard state.
    pub const fn new() -> Self {
        Self {
            modifiers: 0,
            keys: [0; 6],
        }
    }

    /// Currently held modifier bitmask.
    pub const fn modifiers(&self) -> u8 {
        self.modifiers
    }

    /// Currently held keycode slots (zeros mean empty).
    pub const fn held_keys(&self) -> &[u8; 6] {
        &self.keys
    }

    /// Process a raw boot-protocol keyboard report (at least 8 bytes).
    ///
    /// Returns `(batch, rollover_ignored)`. When the report contains
    /// [`KEY_ERR_ROLL_OVER`] (`0x01`), [`KEY_POST_FAIL`] (`0x02`), or
    /// [`KEY_ERR_UNDEFINED`] (`0x03`), the previous held state is preserved
    /// verbatim and `(empty, true)` is returned so no spurious releases occur.
    pub fn process_report(&mut self, bytes: &[u8]) -> Result<(KeyEventBatch, bool), HidError> {
        let report = KeyboardReport::parse(bytes)?;
        Ok(self.apply_report(report))
    }

    /// Apply a pre-parsed [`KeyboardReport`], updating held state and returning edge events.
    pub fn apply_report(&mut self, report: KeyboardReport) -> (KeyEventBatch, bool) {
        let mut batch = KeyEventBatch::new();
        if report.is_rollover_error() {
            return (batch, true);
        }

        // Canonicalize incoming keys: drop 0x00 and deduplicate repeated usages.
        let mut next_keys = [0u8; 6];
        let mut next_count = 0usize;
        let mut i = 0;
        while i < report.keys.len() {
            let k = report.keys[i];
            if k != 0 && !contains_key(&next_keys, next_count, k) {
                next_keys[next_count] = k;
                next_count += 1;
            }
            i += 1;
        }

        // Modifier releases first, then modifier presses.
        let released_mods = self.modifiers & !report.modifiers;
        let pressed_mods = report.modifiers & !self.modifiers;
        let mut bit = 0u8;
        while bit < 8 {
            if (released_mods & (1u8 << bit)) != 0 {
                batch.push(KeyEvent::ModifierRelease(bit));
            }
            bit += 1;
        }
        bit = 0;
        while bit < 8 {
            if (pressed_mods & (1u8 << bit)) != 0 {
                batch.push(KeyEvent::ModifierPress(bit));
            }
            bit += 1;
        }

        // Key releases first (present in old state, absent from new report).
        let mut old_i = 0;
        while old_i < self.keys.len() {
            let old_k = self.keys[old_i];
            if old_k != 0 && !contains_key(&next_keys, next_count, old_k) {
                batch.push(KeyEvent::KeyRelease(old_k));
            }
            old_i += 1;
        }

        // Key presses (present in new report, absent from old state).
        let mut new_i = 0;
        while new_i < next_count {
            let new_k = next_keys[new_i];
            if !contains_key(&self.keys, self.keys.len(), new_k) {
                batch.push(KeyEvent::KeyPress(new_k));
            }
            new_i += 1;
        }

        self.modifiers = report.modifiers;
        self.keys = next_keys;
        (batch, false)
    }

    /// Hot-plug detach reset: synthesizes release events for every held modifier
    /// and keycode, then clears internal state to idle.
    pub fn detach(&mut self) -> KeyEventBatch {
        let mut batch = KeyEventBatch::new();
        let mut bit = 0u8;
        while bit < 8 {
            if (self.modifiers & (1u8 << bit)) != 0 {
                batch.push(KeyEvent::ModifierRelease(bit));
            }
            bit += 1;
        }
        let mut i = 0;
        while i < self.keys.len() {
            let k = self.keys[i];
            if k != 0 {
                batch.push(KeyEvent::KeyRelease(k));
            }
            i += 1;
        }
        self.modifiers = 0;
        self.keys = [0; 6];
        batch
    }
}

/// Parsed 3-byte or 4-byte USB HID boot-protocol mouse report.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MouseReport {
    /// Button bitmask (bit 0 = Left, bit 1 = Right, bit 2 = Middle, bits 3..=7 = extra).
    pub buttons: u8,
    /// Relative X motion (`i8`, signed delta).
    pub dx: i8,
    /// Relative Y motion (`i8`, signed delta).
    pub dy: i8,
    /// Relative scroll wheel delta (`0` for 3-byte reports).
    pub wheel: i8,
}

impl MouseReport {
    /// Minimum boot-protocol mouse report length (buttons, dx, dy).
    pub const MIN_LEN: usize = 3;
    /// Extended boot-protocol mouse report length with scroll wheel.
    pub const WHEEL_LEN: usize = 4;

    /// Parse a 3-byte or 4+-byte boot-protocol mouse report.
    pub fn parse(bytes: &[u8]) -> Result<Self, HidError> {
        if bytes.len() < Self::MIN_LEN {
            return Err(HidError::ReportTooShort {
                expected: Self::MIN_LEN,
                actual: bytes.len(),
            });
        }
        let wheel = if bytes.len() >= Self::WHEEL_LEN {
            bytes[3] as i8
        } else {
            0
        };
        Ok(Self {
            buttons: bytes[0],
            dx: bytes[1] as i8,
            dy: bytes[2] as i8,
            wheel,
        })
    }
}

/// Synthesized event from diffing two boot-protocol mouse reports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MouseEvent {
    /// Placeholder unused slot inside [`MouseEventBatch`].
    #[default]
    None,
    /// A button bit (0..=7) transitioned from 0 to 1.
    ButtonPress(u8),
    /// A button bit (0..=7) transitioned from 1 to 0.
    ButtonRelease(u8),
    /// Non-zero relative motion or scroll wheel delta.
    Motion {
        /// Horizontal delta.
        dx: i8,
        /// Vertical delta.
        dy: i8,
        /// Scroll wheel delta.
        wheel: i8,
    },
}

/// Fixed-capacity batch of mouse events (allocation-free).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MouseEventBatch {
    events: [MouseEvent; MAX_MOUSE_EVENTS],
    len: usize,
}

impl Default for MouseEventBatch {
    fn default() -> Self {
        Self::new()
    }
}

impl MouseEventBatch {
    /// Create an empty mouse event batch.
    pub const fn new() -> Self {
        Self {
            events: [MouseEvent::None; MAX_MOUSE_EVENTS],
            len: 0,
        }
    }

    /// Number of valid events stored in this batch (`<= MAX_MOUSE_EVENTS`).
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Return `true` if no events were recorded.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Slice view of recorded events.
    pub fn as_slice(&self) -> &[MouseEvent] {
        &self.events[..self.len]
    }

    fn push(&mut self, event: MouseEvent) {
        if self.len < MAX_MOUSE_EVENTS {
            self.events[self.len] = event;
            self.len += 1;
        }
    }
}

/// Linux `evdev` relative axis code for horizontal mouse motion (`REL_X`).
pub const REL_X: u16 = 0x00;
/// Linux `evdev` relative axis code for vertical mouse motion (`REL_Y`).
pub const REL_Y: u16 = 0x01;
/// Linux `evdev` relative axis code for scroll wheel (`REL_WHEEL`).
pub const REL_WHEEL: u16 = 0x08;

/// Linux `evdev` `BTN_*` code for a USB HID boot-protocol mouse button bit (`0..=7`).
pub const fn mouse_button_to_linux_btn(bit: u8) -> Option<u16> {
    match bit {
        0 => Some(0x110), // BTN_LEFT
        1 => Some(0x111), // BTN_RIGHT
        2 => Some(0x112), // BTN_MIDDLE
        3 => Some(0x113), // BTN_SIDE
        4 => Some(0x114), // BTN_EXTRA
        5 => Some(0x115), // BTN_FORWARD
        6 => Some(0x116), // BTN_BACK
        7 => Some(0x117), // BTN_TASK
        _ => None,
    }
}

/// Stateful USB HID boot-protocol mouse decoder with safe hot-plug detach reset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MouseState {
    buttons: u8,
}

impl MouseState {
    /// Create an idle mouse state with no buttons pressed.
    pub const fn new() -> Self {
        Self { buttons: 0 }
    }

    /// Currently held button bitmask.
    pub const fn buttons(&self) -> u8 {
        self.buttons
    }

    /// Parse and apply a raw 3-byte or 4+-byte boot-protocol mouse report.
    pub fn process_report(&mut self, bytes: &[u8]) -> Result<MouseEventBatch, HidError> {
        let report = MouseReport::parse(bytes)?;
        Ok(self.apply_report(report))
    }

    /// Apply a pre-parsed [`MouseReport`], emitting button edge and motion events.
    pub fn apply_report(&mut self, report: MouseReport) -> MouseEventBatch {
        let mut batch = MouseEventBatch::new();
        let released = self.buttons & !report.buttons;
        let pressed = report.buttons & !self.buttons;

        let mut bit = 0u8;
        while bit < 8 {
            if (released & (1u8 << bit)) != 0 {
                batch.push(MouseEvent::ButtonRelease(bit));
            }
            bit += 1;
        }
        bit = 0;
        while bit < 8 {
            if (pressed & (1u8 << bit)) != 0 {
                batch.push(MouseEvent::ButtonPress(bit));
            }
            bit += 1;
        }
        if report.dx != 0 || report.dy != 0 || report.wheel != 0 {
            batch.push(MouseEvent::Motion {
                dx: report.dx,
                dy: report.dy,
                wheel: report.wheel,
            });
        }

        self.buttons = report.buttons;
        batch
    }

    /// Hot-plug detach reset: synthesizes [`MouseEvent::ButtonRelease`] for every
    /// held button and resets `buttons` to `0`.
    pub fn detach(&mut self) -> MouseEventBatch {
        let mut batch = MouseEventBatch::new();
        let mut bit = 0u8;
        while bit < 8 {
            if (self.buttons & (1u8 << bit)) != 0 {
                batch.push(MouseEvent::ButtonRelease(bit));
            }
            bit += 1;
        }
        self.buttons = 0;
        batch
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cyrene_hid_ids_match_exact_table() {
        let kb = lookup_cyrene_hid(0x3434, 0x0b60).expect("Keychron Q6 HE");
        assert_eq!(kb.class, HidDeviceClass::Keyboard);

        let mouse = lookup_cyrene_hid(0x093a, 0x2533).expect("Nulea M504");
        assert_eq!(mouse.class, HidDeviceClass::Mouse);

        let led = lookup_cyrene_hid(0x26ce, 0x01a2).expect("ASRock LED");
        assert_eq!(led.class, HidDeviceClass::VendorLed);

        let pad = lookup_cyrene_hid(0x2dc8, 0x3109).expect("8BitDo Gamepad");
        assert_eq!(pad.class, HidDeviceClass::Gamepad);

        let ups = lookup_cyrene_hid(0x0764, 0x0601).expect("CyberPower UPS");
        assert_eq!(ups.class, HidDeviceClass::UpsPower);

        assert!(lookup_cyrene_hid(0xdead, 0xbeef).is_none());
    }

    #[test]
    fn keyboard_short_report_rejected() {
        let mut kb = KeyboardState::new();
        assert_eq!(
            kb.process_report(&[0, 0, 4, 0, 0, 0, 0]),
            Err(HidError::ReportTooShort {
                expected: 8,
                actual: 7
            })
        );
    }

    #[test]
    fn keyboard_diff_rollover_and_detach() {
        let mut kb = KeyboardState::new();

        // Press LeftShift (bit 1) + 'a' (0x04) + 'b' (0x05)
        let (b1, ro1) = kb
            .process_report(&[0x02, 0x00, 0x04, 0x05, 0x00, 0x00, 0x00, 0x00])
            .unwrap();
        assert!(!ro1);
        assert_eq!(
            b1.as_slice(),
            &[
                KeyEvent::ModifierPress(1),
                KeyEvent::KeyPress(0x04),
                KeyEvent::KeyPress(0x05),
            ]
        );

        // Phantom / ErrorRollOver (0x01) must preserve held state and emit nothing.
        let (b2, ro2) = kb
            .process_report(&[0x00, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01])
            .unwrap();
        assert!(ro2);
        assert!(b2.is_empty());
        assert_eq!(kb.modifiers(), 0x02);
        assert_eq!(kb.held_keys()[0], 0x04);
        assert_eq!(kb.held_keys()[1], 0x05);

        // Release 'a', keep 'b', press duplicate 'c' (0x06) twice -> emit once.
        let (b3, ro3) = kb
            .process_report(&[0x02, 0x00, 0x05, 0x06, 0x06, 0x00, 0x00, 0x00])
            .unwrap();
        assert!(!ro3);
        assert_eq!(
            b3.as_slice(),
            &[KeyEvent::KeyRelease(0x04), KeyEvent::KeyPress(0x06)]
        );

        // Hot-plug detach releases all remaining held modifiers and keys.
        let detached = kb.detach();
        assert_eq!(
            detached.as_slice(),
            &[
                KeyEvent::ModifierRelease(1),
                KeyEvent::KeyRelease(0x05),
                KeyEvent::KeyRelease(0x06),
            ]
        );
        assert_eq!(kb.modifiers(), 0);
        assert_eq!(kb.held_keys(), &[0; 6]);
        assert!(kb.detach().is_empty());
    }

    #[test]
    fn mouse_3byte_4byte_and_detach() {
        let mut mouse = MouseState::new();
        assert_eq!(
            mouse.process_report(&[0x01, 0x02]),
            Err(HidError::ReportTooShort {
                expected: 3,
                actual: 2
            })
        );

        // 3-byte report: Left button + dx=-5 + dy=+12, wheel defaults to 0.
        let b1 = mouse.process_report(&[0x01, 0xfb, 0x0c]).unwrap();
        assert_eq!(
            b1.as_slice(),
            &[
                MouseEvent::ButtonPress(0),
                MouseEvent::Motion {
                    dx: -5,
                    dy: 12,
                    wheel: 0
                }
            ]
        );

        // 4-byte report: release Left, press Right, wheel=-1.
        let b2 = mouse.process_report(&[0x02, 0x00, 0x00, 0xff]).unwrap();
        assert_eq!(
            b2.as_slice(),
            &[
                MouseEvent::ButtonRelease(0),
                MouseEvent::ButtonPress(1),
                MouseEvent::Motion {
                    dx: 0,
                    dy: 0,
                    wheel: -1
                }
            ]
        );

        // Hot-plug detach releases Right button.
        let detached = mouse.detach();
        assert_eq!(detached.as_slice(), &[MouseEvent::ButtonRelease(1)]);
        assert_eq!(mouse.buttons(), 0);
        assert!(mouse.detach().is_empty());
    }

    #[test]
    fn hid_to_linux_evdev_key_mapping() {
        assert_eq!(hid_modifier_to_linux_key(0), Some(29));
        assert_eq!(hid_modifier_to_linux_key(1), Some(42));
        assert_eq!(hid_modifier_to_linux_key(7), Some(126));
        assert_eq!(hid_modifier_to_linux_key(8), None);

        assert_eq!(hid_usage_to_linux_key(0x00), None);
        assert_eq!(hid_usage_to_linux_key(KEY_ERR_ROLL_OVER), None);
        assert_eq!(hid_usage_to_linux_key(0x04), Some(30)); // A
        assert_eq!(hid_usage_to_linux_key(0x1D), Some(44)); // Z
        assert_eq!(hid_usage_to_linux_key(0x1E), Some(2)); // 1
        assert_eq!(hid_usage_to_linux_key(0x27), Some(11)); // 0
        assert_eq!(hid_usage_to_linux_key(0x28), Some(28)); // Enter
        assert_eq!(hid_usage_to_linux_key(0x29), Some(1)); // Esc
        assert_eq!(hid_usage_to_linux_key(0x2C), Some(57)); // Space
        assert_eq!(hid_usage_to_linux_key(0x3A), Some(59)); // F1
        assert_eq!(hid_usage_to_linux_key(0x45), Some(88)); // F12
        assert_eq!(hid_usage_to_linux_key(0x52), Some(103)); // Up
        assert_eq!(hid_usage_to_linux_key(0xFF), None);

        assert_eq!(key_event_to_linux(KeyEvent::None), None);
        assert_eq!(
            key_event_to_linux(KeyEvent::ModifierPress(1)),
            Some((42, 1))
        );
        assert_eq!(
            key_event_to_linux(KeyEvent::ModifierRelease(1)),
            Some((42, 0))
        );
        assert_eq!(key_event_to_linux(KeyEvent::KeyPress(0x04)), Some((30, 1)));
        assert_eq!(
            key_event_to_linux(KeyEvent::KeyRelease(0x04)),
            Some((30, 0))
        );
        assert_eq!(key_event_to_linux(KeyEvent::KeyPress(0x01)), None);
        assert_eq!(mouse_button_to_linux_btn(0), Some(0x110));
        assert_eq!(mouse_button_to_linux_btn(7), Some(0x117));
        assert_eq!(mouse_button_to_linux_btn(8), None);
    }
}
