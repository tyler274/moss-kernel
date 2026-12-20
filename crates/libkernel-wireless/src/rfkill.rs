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
}
