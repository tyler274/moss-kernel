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
}
