//! Unified `rfkill` soft/hard kill-switch lattice matching Cyrene's `radios.nix` parity.
//!
//! Both Wi-Fi and Bluetooth default to soft-blocked (fail-closed) until explicitly
//! unblocked. A hardware kill switch strictly dominates any software request:
//! toggling soft-block never enables transmission while `hard_blocked` is true.

/// Wireless radio type controlled by the `rfkill` lattice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RadioKind {
    /// Wi-Fi (`MT7925` PCIe `14c3:0717`).
    Wifi,
    /// Bluetooth (`MT7925` USB `0e8d:0717`).
    Bluetooth,
}

/// Effective radio state derived from `(soft_blocked, hard_blocked)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectiveRadioState {
    /// Radio may transmit and receive.
    Unblocked,
    /// Software kill switch blocks transmission.
    SoftBlocked,
    /// Hardware kill switch blocks transmission (dominates soft state).
    HardBlocked,
}

/// Independent soft and hard kill-switch bits for one radio.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KillSwitchState {
    /// Software block flag (default `true`, matching fail-closed `radios.nix`).
    pub soft_blocked: bool,
    /// Hardware block flag (immutable from software toggles).
    pub hard_blocked: bool,
}

impl Default for KillSwitchState {
    fn default() -> Self {
        Self::BLOCKED_BY_DEFAULT
    }
}

impl KillSwitchState {
    /// Fail-closed default state: soft-blocked, no hardware block asserted.
    pub const BLOCKED_BY_DEFAULT: Self = Self {
        soft_blocked: true,
        hard_blocked: false,
    };

    /// Computes the effective lattice state (`hard` dominates `soft`).
    pub const fn effective(&self) -> EffectiveRadioState {
        if self.hard_blocked {
            EffectiveRadioState::HardBlocked
        } else if self.soft_blocked {
            EffectiveRadioState::SoftBlocked
        } else {
            EffectiveRadioState::Unblocked
        }
    }

    /// Returns `true` only when neither soft nor hard kill switch is asserted.
    pub const fn is_tx_allowed(&self) -> bool {
        !self.soft_blocked && !self.hard_blocked
    }
}

/// Unified kill-switch controller managing Wi-Fi and Bluetooth radios.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RfkillController {
    wifi: KillSwitchState,
    bt: KillSwitchState,
    transitions: u64,
}

impl Default for RfkillController {
    fn default() -> Self {
        Self::new()
    }
}

impl RfkillController {
    /// Creates a new controller with both radios soft-blocked by default.
    pub const fn new() -> Self {
        Self {
            wifi: KillSwitchState::BLOCKED_BY_DEFAULT,
            bt: KillSwitchState::BLOCKED_BY_DEFAULT,
            transitions: 0,
        }
    }

    /// Returns the raw kill-switch state for `kind`.
    pub const fn state(&self, kind: RadioKind) -> KillSwitchState {
        match kind {
            RadioKind::Wifi => self.wifi,
            RadioKind::Bluetooth => self.bt,
        }
    }

    /// Returns the effective lattice state for `kind`.
    pub const fn effective(&self, kind: RadioKind) -> EffectiveRadioState {
        self.state(kind).effective()
    }

    /// Returns `true` iff transmission is permitted for `kind`.
    pub const fn is_tx_allowed(&self, kind: RadioKind) -> bool {
        self.state(kind).is_tx_allowed()
    }

    /// Total number of kill-switch state changes observed.
    pub const fn transitions(&self) -> u64 {
        self.transitions
    }

    fn slot_mut(&mut self, kind: RadioKind) -> &mut KillSwitchState {
        match kind {
            RadioKind::Wifi => &mut self.wifi,
            RadioKind::Bluetooth => &mut self.bt,
        }
    }

    /// Sets the software block flag for `kind` and returns its new effective state.
    pub fn set_soft_block(&mut self, kind: RadioKind, blocked: bool) -> EffectiveRadioState {
        let slot = self.slot_mut(kind);
        let changed = slot.soft_blocked != blocked;
        slot.soft_blocked = blocked;
        let eff = slot.effective();
        if changed {
            self.transitions = self.transitions.wrapping_add(1);
        }
        eff
    }

    /// Sets the hardware block flag for `kind` and returns its new effective state.
    pub fn set_hard_block(&mut self, kind: RadioKind, blocked: bool) -> EffectiveRadioState {
        let slot = self.slot_mut(kind);
        let changed = slot.hard_blocked != blocked;
        slot.hard_blocked = blocked;
        let eff = slot.effective();
        if changed {
            self.transitions = self.transitions.wrapping_add(1);
        }
        eff
    }

    /// Toggles the software block flag for `kind`.
    ///
    /// Hard-blocked state still dominates the returned effective state.
    pub fn toggle_soft_block(&mut self, kind: RadioKind) -> EffectiveRadioState {
        let cur = self.state(kind).soft_blocked;
        self.set_soft_block(kind, !cur)
    }

    /// Applies the same software block state to both Wi-Fi and Bluetooth.
    pub fn set_all_soft_block(&mut self, blocked: bool) {
        self.set_soft_block(RadioKind::Wifi, blocked);
        self.set_soft_block(RadioKind::Bluetooth, blocked);
    }
}

/// Size in bytes of the Linux `/dev/rfkill` v0/v1 wire event structure.
pub const RFKILL_EVENT_SIZE_V1: usize = 8;

/// Fixed `/dev/rfkill` device index assigned to the Wi-Fi radio.
pub const RFKILL_IDX_WIFI: u32 = 0;

/// Fixed `/dev/rfkill` device index assigned to the Bluetooth radio.
pub const RFKILL_IDX_BLUETOOTH: u32 = 1;

/// Linux `/dev/rfkill` radio type discriminant (`enum rfkill_type`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RfkillType {
    /// Wildcard targeting all radios (valid for `ChangeAll`).
    All = 0,
    /// IEEE 802.11 Wi-Fi radio.
    Wlan = 1,
    /// Bluetooth radio.
    Bluetooth = 2,
}

impl RfkillType {
    /// Decodes a raw `rfkill_event.type` byte.
    pub const fn from_byte(raw: u8) -> Result<Self, RfkillError> {
        match raw {
            0 => Ok(Self::All),
            1 => Ok(Self::Wlan),
            2 => Ok(Self::Bluetooth),
            _ => Err(RfkillError::InvalidType),
        }
    }

    /// Maps a [`RadioKind`] to its matching [`RfkillType`].
    pub const fn from_radio_kind(kind: RadioKind) -> Self {
        match kind {
            RadioKind::Wifi => Self::Wlan,
            RadioKind::Bluetooth => Self::Bluetooth,
        }
    }
}

/// Linux `/dev/rfkill` event operation (`enum rfkill_operation`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RfkillOp {
    /// Radio registered.
    Add = 0,
    /// Radio removed.
    Del = 1,
    /// Single radio state changed (or requested via write).
    Change = 2,
    /// Bulk state change across all radios (or matching `RfkillType`).
    ChangeAll = 3,
}

impl RfkillOp {
    /// Decodes a raw `rfkill_event.op` byte.
    pub const fn from_byte(raw: u8) -> Result<Self, RfkillError> {
        match raw {
            0 => Ok(Self::Add),
            1 => Ok(Self::Del),
            2 => Ok(Self::Change),
            3 => Ok(Self::ChangeAll),
            _ => Err(RfkillError::InvalidOperation),
        }
    }
}

/// Errors produced when decoding or applying a `/dev/rfkill` wire event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RfkillError {
    /// Input slice is shorter than [`RFKILL_EVENT_SIZE_V1`].
    BufferTooShort,
    /// `type` byte does not correspond to a supported [`RfkillType`].
    InvalidType,
    /// `op` byte does not correspond to a supported [`RfkillOp`].
    InvalidOperation,
    /// `soft` or `hard` byte was neither `0` nor `1`.
    InvalidFlag,
    /// `idx` does not refer to a known radio for `RfkillOp::Change`.
    UnknownIndex,
    /// Operation is not permitted as a userspace write (e.g. `Add` / `Del`).
    UnsupportedWriteOp,
}

/// Decoded Linux `/dev/rfkill` v1 8-byte event (`struct rfkill_event`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RfkillEvent {
    /// Radio index (`0` = Wi-Fi, `1` = Bluetooth).
    pub idx: u32,
    /// Radio type (`All`, `Wlan`, or `Bluetooth`).
    pub kind: RfkillType,
    /// Event operation code.
    pub op: RfkillOp,
    /// Software kill-switch state (`true` = blocked).
    pub soft: bool,
    /// Hardware kill-switch state (`true` = blocked; ignored on userspace writes).
    pub hard: bool,
}

impl RfkillEvent {
    /// Encodes this event into the exact 8-byte little-endian Linux wire format.
    pub const fn encode(&self) -> [u8; RFKILL_EVENT_SIZE_V1] {
        let idx = self.idx.to_le_bytes();
        [
            idx[0],
            idx[1],
            idx[2],
            idx[3],
            self.kind as u8,
            self.op as u8,
            self.soft as u8,
            self.hard as u8,
        ]
    }

    /// Decodes and validates an 8-byte Linux `/dev/rfkill` wire event.
    pub const fn decode(bytes: &[u8]) -> Result<Self, RfkillError> {
        if bytes.len() < RFKILL_EVENT_SIZE_V1 {
            return Err(RfkillError::BufferTooShort);
        }
        let idx = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let kind = match RfkillType::from_byte(bytes[4]) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let op = match RfkillOp::from_byte(bytes[5]) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        let soft = match bytes[6] {
            0 => false,
            1 => true,
            _ => return Err(RfkillError::InvalidFlag),
        };
        let hard = match bytes[7] {
            0 => false,
            1 => true,
            _ => return Err(RfkillError::InvalidFlag),
        };
        Ok(Self {
            idx,
            kind,
            op,
            soft,
            hard,
        })
    }
}

/// Applies a validated userspace `/dev/rfkill` write event to this controller.
///
/// Only `Change` and `ChangeAll` are accepted, and only `soft` is updated:
/// userspace can never clear or modify a hardware kill switch (`hard`).
impl RfkillController {
    /// Produces an [`RfkillEvent`] snapshot for `kind` with operation `op`.
    pub const fn event_for(&self, kind: RadioKind, op: RfkillOp) -> RfkillEvent {
        let idx = match kind {
            RadioKind::Wifi => RFKILL_IDX_WIFI,
            RadioKind::Bluetooth => RFKILL_IDX_BLUETOOTH,
        };
        let state = self.state(kind);
        RfkillEvent {
            idx,
            kind: RfkillType::from_radio_kind(kind),
            op,
            soft: state.soft_blocked,
            hard: state.hard_blocked,
        }
    }

    /// Returns initial `Add` snapshot events for both Wi-Fi and Bluetooth.
    pub const fn snapshot_events(&self) -> [RfkillEvent; 2] {
        [
            self.event_for(RadioKind::Wifi, RfkillOp::Add),
            self.event_for(RadioKind::Bluetooth, RfkillOp::Add),
        ]
    }

    /// Applies a userspace write event, returning `(wifi_blocked, bt_blocked)`
    /// effective flags for teardown enforcement when successful.
    pub fn apply_write_event(&mut self, event: &RfkillEvent) -> Result<(bool, bool), RfkillError> {
        match event.op {
            RfkillOp::Change => {
                let kind = match event.idx {
                    RFKILL_IDX_WIFI => RadioKind::Wifi,
                    RFKILL_IDX_BLUETOOTH => RadioKind::Bluetooth,
                    _ => return Err(RfkillError::UnknownIndex),
                };
                self.set_soft_block(kind, event.soft);
            }
            RfkillOp::ChangeAll => match event.kind {
                RfkillType::All => self.set_all_soft_block(event.soft),
                RfkillType::Wlan => {
                    self.set_soft_block(RadioKind::Wifi, event.soft);
                }
                RfkillType::Bluetooth => {
                    self.set_soft_block(RadioKind::Bluetooth, event.soft);
                }
            },
            RfkillOp::Add | RfkillOp::Del => return Err(RfkillError::UnsupportedWriteOp),
        }
        Ok((
            !self.is_tx_allowed(RadioKind::Wifi),
            !self.is_tx_allowed(RadioKind::Bluetooth),
        ))
    }
}

/// Bounded broadcast ring for `/dev/rfkill` transition events.
///
/// Each open file descriptor holds its own independent sequence cursor so
/// concurrent readers each receive every transition event instead of splitting
/// a single shared queue. Readers that fall behind by more than `N` events
/// advance to the oldest retained slot and receive `dropped = true`.
#[derive(Clone, Debug)]
pub struct RfkillBroadcastRing<const N: usize> {
    slots: [Option<RfkillEvent>; N],
    next_seq: u64,
}

impl<const N: usize> Default for RfkillBroadcastRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> RfkillBroadcastRing<N> {
    /// Creates an empty broadcast ring with capacity `N`.
    pub const fn new() -> Self {
        Self {
            slots: [None; N],
            next_seq: 0,
        }
    }

    /// Returns the total number of events published since creation.
    pub const fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Returns the sequence number of the oldest retained event.
    pub const fn oldest_seq(&self) -> u64 {
        self.next_seq.saturating_sub(N as u64)
    }

    /// Returns the number of events currently retained in the ring (`<= N`).
    pub const fn retained_len(&self) -> usize {
        let len = self.next_seq - self.oldest_seq();
        if len > N as u64 { N } else { len as usize }
    }

    /// Creates a new reader cursor positioned at the current head.
    pub const fn subscribe(&self) -> u64 {
        self.next_seq
    }

    /// Appends `event` to the broadcast ring, overwriting the oldest slot when full.
    pub fn push(&mut self, event: RfkillEvent) {
        if N == 0 {
            return;
        }
        let idx = (self.next_seq % (N as u64)) as usize;
        self.slots[idx] = Some(event);
        self.next_seq = self.next_seq.saturating_add(1);
    }

    /// Reads the next event for `cursor`, advancing `cursor` by 1.
    ///
    /// Returns `Some((event, dropped))` where `dropped` is `true` if `cursor`
    /// lagged behind [`Self::oldest_seq`] and skipped overwritten events.
    pub fn read_next(&self, cursor: &mut u64) -> Option<(RfkillEvent, bool)> {
        if N == 0 || *cursor >= self.next_seq {
            return None;
        }
        let oldest = self.oldest_seq();
        let mut dropped = false;
        if *cursor < oldest {
            *cursor = oldest;
            dropped = true;
        }
        let idx = (*cursor % (N as u64)) as usize;
        let ev = self.slots[idx]?;
        *cursor = cursor.saturating_add(1);
        Some((ev, dropped))
    }

    /// Returns the number of unread retained events pending for `cursor`.
    pub const fn pending_for(&self, cursor: u64) -> usize {
        if cursor >= self.next_seq {
            return 0;
        }
        let oldest = self.oldest_seq();
        let start = if cursor < oldest { oldest } else { cursor };
        (self.next_seq - start) as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocked_by_default_and_independent_toggles() {
        let mut ctrl = RfkillController::new();
        assert_eq!(
            ctrl.effective(RadioKind::Wifi),
            EffectiveRadioState::SoftBlocked
        );
        assert_eq!(
            ctrl.effective(RadioKind::Bluetooth),
            EffectiveRadioState::SoftBlocked
        );
        assert!(!ctrl.is_tx_allowed(RadioKind::Wifi));
        assert!(!ctrl.is_tx_allowed(RadioKind::Bluetooth));

        assert_eq!(
            ctrl.toggle_soft_block(RadioKind::Wifi),
            EffectiveRadioState::Unblocked
        );
        assert!(ctrl.is_tx_allowed(RadioKind::Wifi));
        assert!(!ctrl.is_tx_allowed(RadioKind::Bluetooth));
        assert_eq!(ctrl.transitions(), 1);

        // Idempotent set does not bump transition counter.
        assert_eq!(
            ctrl.set_soft_block(RadioKind::Wifi, false),
            EffectiveRadioState::Unblocked
        );
        assert_eq!(ctrl.transitions(), 1);

        ctrl.set_all_soft_block(true);
        assert!(!ctrl.is_tx_allowed(RadioKind::Wifi));
        assert!(!ctrl.is_tx_allowed(RadioKind::Bluetooth));
    }

    #[test]
    fn hard_block_dominates_soft_toggle() {
        let mut ctrl = RfkillController::new();
        ctrl.set_soft_block(RadioKind::Wifi, false);
        assert!(ctrl.is_tx_allowed(RadioKind::Wifi));

        assert_eq!(
            ctrl.set_hard_block(RadioKind::Wifi, true),
            EffectiveRadioState::HardBlocked
        );
        assert!(!ctrl.is_tx_allowed(RadioKind::Wifi));
        assert_eq!(
            ctrl.toggle_soft_block(RadioKind::Wifi),
            EffectiveRadioState::HardBlocked
        );
        assert_eq!(
            ctrl.set_soft_block(RadioKind::Wifi, false),
            EffectiveRadioState::HardBlocked
        );
        assert!(!ctrl.is_tx_allowed(RadioKind::Wifi));

        // Clearing hard block restores soft-unblocked state.
        assert_eq!(
            ctrl.set_hard_block(RadioKind::Wifi, false),
            EffectiveRadioState::Unblocked
        );
        assert!(ctrl.is_tx_allowed(RadioKind::Wifi));
    }

    #[test]
    fn rfkill_wire_codec_and_hard_block_immutability() {
        let mut ctrl = RfkillController::new();
        let snap = ctrl.snapshot_events();
        assert_eq!(snap[0].idx, RFKILL_IDX_WIFI);
        assert_eq!(snap[0].kind, RfkillType::Wlan);
        assert_eq!(snap[0].op, RfkillOp::Add);
        assert!(snap[0].soft && !snap[0].hard);
        assert_eq!(snap[1].idx, RFKILL_IDX_BLUETOOTH);
        assert_eq!(snap[1].kind, RfkillType::Bluetooth);

        let raw = snap[0].encode();
        assert_eq!(raw.len(), RFKILL_EVENT_SIZE_V1);
        assert_eq!(RfkillEvent::decode(&raw), Ok(snap[0]));
        assert_eq!(
            RfkillEvent::decode(&raw[..7]),
            Err(RfkillError::BufferTooShort)
        );
        let mut bad = raw;
        bad[4] = 9;
        assert_eq!(RfkillEvent::decode(&bad), Err(RfkillError::InvalidType));
        let mut bad_op = raw;
        bad_op[5] = 9;
        assert_eq!(
            RfkillEvent::decode(&bad_op),
            Err(RfkillError::InvalidOperation)
        );
        let mut bad_flag = raw;
        bad_flag[6] = 2;
        assert_eq!(
            RfkillEvent::decode(&bad_flag),
            Err(RfkillError::InvalidFlag)
        );

        // Userspace Add/Del rejected.
        assert_eq!(
            ctrl.apply_write_event(&snap[0]),
            Err(RfkillError::UnsupportedWriteOp)
        );

        // Hard-blocked Wi-Fi cannot be cleared by userspace Change or ChangeAll.
        ctrl.set_hard_block(RadioKind::Wifi, true);
        let unblock_wifi = RfkillEvent {
            idx: RFKILL_IDX_WIFI,
            kind: RfkillType::Wlan,
            op: RfkillOp::Change,
            soft: false,
            hard: false,
        };
        assert_eq!(ctrl.apply_write_event(&unblock_wifi), Ok((true, true)));
        assert_eq!(
            ctrl.effective(RadioKind::Wifi),
            EffectiveRadioState::HardBlocked
        );
        assert!(ctrl.state(RadioKind::Wifi).hard_blocked);

        let unblock_all = RfkillEvent {
            idx: 0,
            kind: RfkillType::All,
            op: RfkillOp::ChangeAll,
            soft: false,
            hard: false,
        };
        assert_eq!(ctrl.apply_write_event(&unblock_all), Ok((true, false)));
        assert!(ctrl.state(RadioKind::Wifi).hard_blocked);
        assert!(!ctrl.state(RadioKind::Wifi).soft_blocked);
        assert!(ctrl.is_tx_allowed(RadioKind::Bluetooth));

        // Unknown index rejected.
        let unknown = RfkillEvent {
            idx: 99,
            kind: RfkillType::Wlan,
            op: RfkillOp::Change,
            soft: true,
            hard: false,
        };
        assert_eq!(
            ctrl.apply_write_event(&unknown),
            Err(RfkillError::UnknownIndex)
        );
    }

    #[test]
    fn broadcast_ring_independent_cursors_and_lag_recovery() {
        let mut ring = RfkillBroadcastRing::<3>::new();
        let mut c1 = ring.subscribe();
        let mut c2 = ring.subscribe();
        assert_eq!(ring.pending_for(c1), 0);
        assert_eq!(ring.read_next(&mut c1), None);

        let ev = |idx: u32, soft: bool| RfkillEvent {
            idx,
            kind: if idx == 0 {
                RfkillType::Wlan
            } else {
                RfkillType::Bluetooth
            },
            op: RfkillOp::Change,
            soft,
            hard: false,
        };

        let e0 = ev(0, false);
        let e1 = ev(1, false);
        let e2 = ev(0, true);
        let e3 = ev(1, true);
        ring.push(e0);
        ring.push(e1);
        ring.push(e2);
        assert_eq!(ring.retained_len(), 3);
        assert_eq!(ring.pending_for(c1), 3);
        assert_eq!(ring.pending_for(c2), 3);

        // Both readers receive e0 and e1 independently without splitting.
        assert_eq!(ring.read_next(&mut c1), Some((e0, false)));
        assert_eq!(ring.read_next(&mut c2), Some((e0, false)));
        assert_eq!(ring.read_next(&mut c1), Some((e1, false)));

        // Overwriting e0 causes c2 to lag? No, c2 already read e0 (cursor=1 >= oldest=1).
        ring.push(e3);
        assert_eq!(ring.oldest_seq(), 1);
        assert_eq!(ring.read_next(&mut c2), Some((e1, false)));
        assert_eq!(ring.read_next(&mut c1), Some((e2, false)));
        assert_eq!(ring.read_next(&mut c1), Some((e3, false)));
        assert_eq!(ring.read_next(&mut c1), None);

        // A slow reader at cursor=0 jumps forward to oldest_seq=1 with dropped=true.
        let mut slow = 0u64;
        assert_eq!(ring.pending_for(slow), 3);
        assert_eq!(ring.read_next(&mut slow), Some((e1, true)));
        assert_eq!(slow, 2);
        assert_eq!(ring.read_next(&mut slow), Some((e2, false)));
        assert_eq!(ring.read_next(&mut slow), Some((e3, false)));
        assert_eq!(ring.read_next(&mut slow), None);
    }
}
